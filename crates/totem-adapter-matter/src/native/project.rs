//! Pure cluster <-> standard Totem trait projection for Matter endpoints, including bridged
//! child endpoints.
//!
//! Every schema descriptor comes directly from [`totem_adapter_sdk::schemas`] so Critical
//! safety classes (`lock@1`, `cover@1`) are never downgraded.
//!
//! # Safety invariants
//! - `DoorLock` (`0x0101`) endpoints accept ONLY `lock@1` (`SafetyClass::Critical`), never a
//!   Standard actuation schema, and never emit optimistic Facts.
//! - `WindowCovering` (`0x0102`) endpoints accept ONLY `cover@1` (`SafetyClass::Critical`),
//!   never a Standard actuation schema, and never emit optimistic Facts.
//! - `BooleanState` (`0x0045`) endpoints project `contact@1` or `leak@1` ONLY when the
//!   endpoint's `Descriptor::DeviceTypeList` explicitly declares Contact Sensor (`0x0015`) or
//!   Water Leak Detector (`0x0043`); unknown device types fail closed (mount nothing).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use totem_adapter_sdk::names;
use totem_adapter_sdk::schemas::{
    self, BrightnessState, ColorTempState, CoverState, IdentifyDuration, IdentifyRequest,
    SwitchState, ThermostatState, TypedSchema,
};
use totem_adapter_sdk::totem_core::{SafetyClass, Schema, SchemaName};
use totem_adapter_sdk::{SdkError, SdkResult};
use totem_matter::clusters::basic_information::{self, BasicInformationAttribute};
use totem_matter::clusters::boolean_state::{
    self, BooleanStateAttribute, DEVICE_TYPE_CONTACT_SENSOR, DEVICE_TYPE_WATER_LEAK_DETECTOR,
};
use totem_matter::clusters::bridged_device_basic_information::{
    self, BridgedDeviceBasicInformationAttribute,
};
use totem_matter::clusters::color_control::{
    self, ColorControlAttribute, ColorCoordinate, ColorMode, Hue, Mireds, MoveToColor,
    MoveToColorTemperature, MoveToHueAndSaturation, Saturation, FEATURE_COLOR_TEMPERATURE,
    FEATURE_HUE_SATURATION, FEATURE_XY,
};
use totem_matter::clusters::descriptor::{self, DescriptorAttribute, DeviceType};
use totem_matter::clusters::door_lock::{self, DoorLockAttribute, LockDoor, UnlockDoor};
use totem_matter::clusters::global;
use totem_matter::clusters::identify::{self, Identify};
use totem_matter::clusters::level_control::{
    self, Level, LevelControlAttribute, MoveToLevelFields, MoveToLevelWithOnOff,
};
use totem_matter::clusters::occupancy_sensing::{self, OccupancySensingAttribute};
use totem_matter::clusters::on_off::{self, OnOffAttribute};
use totem_matter::clusters::operational_credentials::{
    self, FabricDescriptor, OperationalCredentialsAttribute,
};
use totem_matter::clusters::power_source::{
    self, BatChargeLevel, BatChargeState, PowerSourceAttribute,
};
use totem_matter::clusters::relative_humidity_measurement::{self, RelativeHumidityAttribute};
use totem_matter::clusters::temperature_measurement::{self, TemperatureMeasurementAttribute};
use totem_matter::clusters::thermostat::{self, SystemMode, ThermostatAttribute};
use totem_matter::clusters::window_covering::{
    self, DownOrClose, GoToLiftPercentage, GoToTiltPercentage, Movement, StopMotion, UpOrOpen,
    WindowCoveringAttribute,
};
use totem_matter::clusters::{ClusterAttribute, Percent100ths, Temperature};
use totem_matter::controller::NodeCommand;
use totem_matter::im::{AttributeId, ClusterId, ConcreteAttributePath, EndpointId};
use totem_matter::tlv::TlvValue;

use crate::schemas::LockState;

/// Matter device type id for an Aggregator endpoint (`0x000E`).
pub const DEVICE_TYPE_AGGREGATOR: u32 = 0x000E;
/// Matter device type id for a Bridged Node endpoint (`0x0013`).
pub const DEVICE_TYPE_BRIDGED_NODE: u32 = 0x0013;

/// Typed payload for `color@1` (`totem_adapter_sdk::schemas::color_schema()`).
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ColorState {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hue: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saturation: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub r: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub g: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub b: Option<u8>,
}

impl TypedSchema for ColorState {
    fn schema_name() -> SchemaName {
        schemas::color()
    }

    fn schema_descriptor() -> Schema {
        schemas::color_schema()
    }
}

/// Typed payload for `availability@1` (`totem_adapter_sdk::schemas::availability_schema()`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvailabilityState {
    pub status: String,
}

impl AvailabilityState {
    /// Device or bridged child is answering.
    pub fn up() -> Self {
        Self {
            status: "up".to_string(),
        }
    }

    /// Device or bridged child is unreachable.
    pub fn down() -> Self {
        Self {
            status: "down".to_string(),
        }
    }

    /// Builds an availability payload from a reachability boolean.
    pub fn from_reachable(reachable: bool) -> Self {
        if reachable {
            Self::up()
        } else {
            Self::down()
        }
    }
}

impl TypedSchema for AvailabilityState {
    fn schema_name() -> SchemaName {
        schemas::availability()
    }

    fn schema_descriptor() -> Schema {
        schemas::availability_schema()
    }
}

/// Returns every canonical [`totem_adapter_sdk::schemas`] descriptor used by the native Matter
/// adapter, preserving every `SafetyClass::Critical` classification verbatim.
pub fn native_matter_schemas() -> Vec<Schema> {
    let mut list = vec![
        schemas::switch_schema(),
        schemas::brightness_schema(),
        schemas::color_schema(),
        schemas::color_temp_schema(),
        schemas::lock_schema(),
        schemas::cover_schema(),
        schemas::thermostat_schema(),
        schemas::temperature_schema(),
        schemas::humidity_schema(),
        schemas::occupancy_schema(),
        schemas::contact_schema(),
        schemas::leak_schema(),
        schemas::battery_schema(),
        schemas::availability_schema(),
        schemas::identify_request_schema(),
        names::name_schema(),
        schemas::adapter_error_schema(),
    ];
    list.extend(crate::native::manage::matter_management_schemas());
    list
}

/// Returns `true` when `schema` is a `SafetyClass::Critical` trait that must never emit
/// optimistic Facts on Request acceptance.
pub fn is_critical_schema(schema: &SchemaName) -> bool {
    *schema == schemas::lock() || *schema == schemas::cover()
}

/// Describes one projected Matter endpoint Thing.
#[derive(Debug, Clone, PartialEq)]
pub struct EndpointProjection {
    pub endpoint_id: EndpointId,
    /// If this endpoint is a bridged child listed in an aggregator or bridged-node `PartsList`,
    /// its parent endpoint id.
    pub parent_endpoint: Option<EndpointId>,
    /// True when this endpoint is a bridged child (either via `BridgedDeviceBasicInformation`
    /// or via a parent `BridgedNode`/`Aggregator` endpoint).
    pub bridged: bool,
    /// Human-readable label from `BridgedDeviceBasicInformation` or `BasicInformation`, if known.
    pub name: Option<String>,
    /// Effective clusters projected on this endpoint (after Critical isolation).
    pub clusters: BTreeSet<ClusterId>,
    /// Schemas emitted as Facts by this Thing.
    pub emitted: Vec<SchemaName>,
    /// Schemas accepted as Requests by this Thing.
    pub accepted: Vec<SchemaName>,
    /// Effective availability (`node_reachable && bridged_reachable`).
    pub available: bool,
    /// Matter endpoint id to target with Identify (`0x0003`) commands, if supported
    /// (either this endpoint itself or root endpoint `0` for non-bridged nodes).
    pub identify_endpoint: Option<EndpointId>,
    /// ColorControl feature map if reported.
    pub color_feature_map: Option<u32>,
    /// Cached ColorControl hue (`0..=254`) if known.
    pub cached_hue: Option<u8>,
    /// Cached ColorControl saturation (`0..=254`) if known.
    pub cached_saturation: Option<u8>,
    /// Cached Thermostat system mode if known.
    pub cached_thermostat_mode: Option<SystemMode>,
    /// Cached Thermostat local temperature in C if known.
    pub cached_thermostat_local_c: Option<f64>,
    /// Cached Thermostat heating setpoint in C if known.
    pub cached_thermostat_heat_c: Option<f64>,
    /// Cached Thermostat cooling setpoint in C if known.
    pub cached_thermostat_cool_c: Option<f64>,
}

impl EndpointProjection {
    /// Returns `true` if the endpoint exposes `cluster` in its projected cluster set.
    pub fn has_cluster(&self, cluster: ClusterId) -> bool {
        self.clusters.contains(&cluster)
    }

    /// Returns `true` if this endpoint carries a Critical actuator (`DoorLock` or `WindowCovering`).
    pub fn is_critical_actuator(&self) -> bool {
        self.clusters.contains(&door_lock::ID) || self.clusters.contains(&window_covering::ID)
    }

    /// Fails closed if a caller tries to actuate a Critical endpoint with an unapproved schema.
    pub fn check_actuation_allowed(&self, schema: &SchemaName) -> SdkResult<()> {
        if *schema == schemas::identify_request() {
            if self.accepted.contains(schema) {
                return Ok(());
            }
            return Err(SdkError::handler(
                "unsupported_schema",
                format!(
                    "endpoint {} does not accept schema '{}'",
                    self.endpoint_id.get(),
                    schema.as_str()
                ),
            ));
        }
        if self.clusters.contains(&door_lock::ID) && *schema != schemas::lock() {
            return Err(SdkError::handler(
                "critical_lock_schema_required",
                format!(
                    "DoorLock endpoint refuses non-lock schema '{}'; use lock@1 (SafetyClass::Critical)",
                    schema.as_str()
                ),
            ));
        }
        if self.clusters.contains(&window_covering::ID) && *schema != schemas::cover() {
            return Err(SdkError::handler(
                "critical_cover_schema_required",
                format!(
                    "WindowCovering endpoint refuses non-cover schema '{}'; use cover@1 (SafetyClass::Critical)",
                    schema.as_str()
                ),
            ));
        }
        if !self.accepted.contains(schema) {
            return Err(SdkError::handler(
                "unsupported_schema",
                format!(
                    "endpoint {} does not accept schema '{}'",
                    self.endpoint_id.get(),
                    schema.as_str()
                ),
            ));
        }
        Ok(())
    }
}

/// Output produced by [`NodeProjectionState::apply_report`].
#[derive(Debug, Clone, Default)]
pub struct ProjectionDelta {
    /// Endpoints whose mount spec should be created or refreshed.
    pub mounts: Vec<EndpointProjection>,
    /// Authoritative Facts to emit on the corresponding endpoint Things.
    pub facts: Vec<(EndpointId, SchemaName, Value)>,
}

#[derive(Debug, Clone, Default)]
struct EndpointRawState {
    device_types: Vec<DeviceType>,
    has_device_type_list: bool,
    server_list: BTreeSet<ClusterId>,
    has_server_list: bool,
    parts_list: Vec<EndpointId>,
    observed_clusters: BTreeSet<ClusterId>,
    attrs: BTreeMap<(ClusterId, AttributeId), TlvValue>,
    bridged_label: Option<String>,
    bridged_product_name: Option<String>,
    bridged_reachable: Option<bool>,
}

impl EndpointRawState {
    fn all_clusters(&self) -> BTreeSet<ClusterId> {
        let mut set = self.server_list.clone();
        set.extend(self.observed_clusters.iter().copied());
        set
    }

    fn has_device_type(&self, id: u32) -> bool {
        self.device_types.iter().any(|dt| dt.device_type == id)
    }

    fn is_bridge_container(&self) -> bool {
        self.has_device_type(DEVICE_TYPE_AGGREGATOR)
            || self.has_device_type(DEVICE_TYPE_BRIDGED_NODE)
    }

    fn attr(&self, cluster: ClusterId, attr: AttributeId) -> Option<&TlvValue> {
        self.attrs.get(&(cluster, attr))
    }

    fn color_feature_map(&self) -> Option<u32> {
        let fm = self
            .attr(color_control::ID, global::FEATURE_MAP)
            .and_then(TlvValue::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        let caps = self
            .attr(color_control::ID, color_control::COLOR_CAPABILITIES)
            .and_then(TlvValue::as_u64)
            .and_then(|v| u32::try_from(v).ok());
        match (fm, caps) {
            (Some(f), Some(c)) if f == 0 && c != 0 => Some(c),
            (Some(f), _) => Some(f),
            (None, c) => c,
        }
    }

    fn color_supports_temp(&self) -> bool {
        if let Some(fm) = self.color_feature_map() {
            (fm & FEATURE_COLOR_TEMPERATURE) != 0
        } else {
            // If feature map has not arrived yet, project color_temp when its attribute is
            // present or when no hue/xy attributes have claimed color-only.
            self.attr(color_control::ID, color_control::COLOR_TEMPERATURE_MIREDS)
                .is_some()
                || (self
                    .attr(color_control::ID, color_control::CURRENT_HUE)
                    .is_none()
                    && self
                        .attr(color_control::ID, color_control::CURRENT_X)
                        .is_none())
        }
    }

    fn color_supports_hs_or_xy(&self) -> bool {
        if let Some(fm) = self.color_feature_map() {
            (fm & (FEATURE_HUE_SATURATION | FEATURE_XY)) != 0
        } else {
            self.attr(color_control::ID, color_control::CURRENT_HUE)
                .is_some()
                || self
                    .attr(color_control::ID, color_control::CURRENT_SATURATION)
                    .is_some()
                || self
                    .attr(color_control::ID, color_control::CURRENT_X)
                    .is_some()
                || self
                    .attr(color_control::ID, color_control::CURRENT_Y)
                    .is_some()
        }
    }

    fn has_battery_attributes(&self) -> bool {
        self.attr(power_source::ID, power_source::BAT_PERCENT_REMAINING)
            .is_some_and(|v| !matches!(v, TlvValue::Null))
            || self
                .attr(power_source::ID, power_source::BAT_CHARGE_LEVEL)
                .is_some()
            || self
                .attr(power_source::ID, power_source::BAT_REPLACEMENT_NEEDED)
                .is_some()
            || self
                .attr(power_source::ID, power_source::BAT_CHARGE_STATE)
                .is_some()
            || self
                .attr(power_source::ID, power_source::BAT_TIME_REMAINING)
                .is_some_and(|v| !matches!(v, TlvValue::Null))
    }
}

/// Cleans a Matter device name / label while preserving valid Unicode characters.
/// Trims outer whitespace, strips control characters, and bounds to `names::MAX_NAME_LEN`
/// bytes on a valid UTF-8 character boundary.
fn sanitize_device_name(raw: &str) -> Option<String> {
    let cleaned: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= names::MAX_NAME_LEN {
        return Some(trimmed.to_string());
    }
    let mut end = 0;
    for (idx, ch) in trimmed.char_indices() {
        let next = idx + ch.len_utf8();
        if next > names::MAX_NAME_LEN {
            break;
        }
        end = next;
    }
    let bounded = trimmed[..end].trim_end();
    (!bounded.is_empty()).then(|| bounded.to_string())
}

/// Per-node attribute cache and pure trait projector.
#[derive(Debug, Clone)]
pub struct NodeProjectionState {
    node_reachable: bool,
    root_label: Option<String>,
    root_vendor_name: Option<String>,
    root_product_name: Option<String>,
    root_fabrics: Vec<FabricDescriptor>,
    supported_fabrics: Option<u8>,
    commissioned_fabrics: Option<u8>,
    custom_label: Option<String>,
    endpoints: BTreeMap<EndpointId, EndpointRawState>,
    mounted: BTreeMap<EndpointId, (Vec<SchemaName>, Vec<SchemaName>)>,
    emitted_once: BTreeMap<EndpointId, BTreeSet<SchemaName>>,
    last_emitted_name: BTreeMap<EndpointId, String>,
}

impl Default for NodeProjectionState {
    fn default() -> Self {
        Self::new()
    }
}

impl NodeProjectionState {
    /// Creates an empty projection state for a node (initially reachable once subscribed).
    pub fn new() -> Self {
        Self {
            node_reachable: true,
            root_label: None,
            root_vendor_name: None,
            root_product_name: None,
            root_fabrics: Vec::new(),
            supported_fabrics: None,
            commissioned_fabrics: None,
            custom_label: None,
            endpoints: BTreeMap::new(),
            mounted: BTreeMap::new(),
            emitted_once: BTreeMap::new(),
            last_emitted_name: BTreeMap::new(),
        }
    }

    /// Attaches a user-supplied custom label (for example from a persisted `NodeRecord`).
    pub fn with_custom_label(mut self, label: Option<String>) -> Self {
        self.custom_label = label.as_deref().and_then(sanitize_device_name);
        self
    }

    /// Updates the user-supplied custom label and emits updated `name@1` Facts for any
    /// mounted endpoint whose resolved name changed.
    pub fn set_custom_label(
        &mut self,
        label: Option<String>,
    ) -> Vec<(EndpointId, SchemaName, Value)> {
        self.custom_label = label.as_deref().and_then(sanitize_device_name);
        let mut facts = Vec::new();
        let mounted_ids: Vec<EndpointId> = self.mounted.keys().copied().collect();
        for ep_id in mounted_ids {
            if let Some(spec) = self.project_endpoint(ep_id) {
                if let Some(resolved) = spec.name {
                    if self.last_emitted_name.get(&ep_id) != Some(&resolved) {
                        self.last_emitted_name.insert(ep_id, resolved.clone());
                        facts.push((ep_id, names::name(), names::name_payload(&resolved)));
                    }
                }
            }
        }
        facts
    }

    /// Returns whether the node itself currently has a live operational session.
    pub fn node_reachable(&self) -> bool {
        self.node_reachable
    }

    /// Returns the node's root BasicInformation vendor name, if reported.
    pub fn vendor_name(&self) -> Option<&str> {
        self.root_vendor_name.as_deref()
    }

    /// Returns the node's root BasicInformation product name, if reported.
    pub fn product_name(&self) -> Option<&str> {
        self.root_product_name.as_deref()
    }

    /// Returns the node's root BasicInformation node label, if reported, else custom label.
    pub fn node_label(&self) -> Option<&str> {
        self.root_label
            .as_deref()
            .or(self.custom_label.as_deref())
    }

    /// Returns the node's reported OperationalCredentials fabrics list, if any.
    pub fn fabrics(&self) -> &[FabricDescriptor] {
        &self.root_fabrics
    }

    /// Returns the node's reported `SupportedFabrics` count, if known.
    pub fn supported_fabrics(&self) -> Option<u8> {
        self.supported_fabrics
    }

    /// Returns the node's reported `CommissionedFabrics` count, if known.
    pub fn commissioned_fabrics(&self) -> Option<u8> {
        self.commissioned_fabrics
    }

    /// Updates node-level reachability and returns `availability@1` Facts for every mounted
    /// endpoint whose effective availability changed or needs reporting.
    pub fn set_node_reachable(&mut self, reachable: bool) -> Vec<(EndpointId, SchemaName, Value)> {
        self.node_reachable = reachable;
        let mut facts = Vec::new();
        let mounted_ids: Vec<EndpointId> = self.mounted.keys().copied().collect();
        for ep_id in mounted_ids {
            if let Some(spec) = self.project_endpoint(ep_id) {
                if spec.emitted.contains(&schemas::availability()) {
                    facts.push((
                        ep_id,
                        schemas::availability(),
                        json!({ "status": if spec.available { "up" } else { "down" } }),
                    ));
                }
            }
        }
        facts
    }

    /// Returns the current projection for `endpoint_id`, if it mounts a Totem Thing.
    pub fn project_endpoint(&self, endpoint_id: EndpointId) -> Option<EndpointProjection> {
        if endpoint_id.get() == 0 {
            return None;
        }
        let raw = self.endpoints.get(&endpoint_id)?;
        // Wait for Descriptor::ServerList (mandatory on every Matter endpoint per Core Spec 9.5)
        // before mounting, so low-numbered clusters (such as OnOff 0x0006) cannot prematurely
        // mount a multi-cluster or Critical endpoint with an incomplete or downgraded schema set.
        if !raw.has_server_list {
            return None;
        }
        let all_clusters = raw.all_clusters();
        if all_clusters.contains(&boolean_state::ID) && !raw.has_device_type_list {
            return None;
        }

        let parent_endpoint = self.parent_of(endpoint_id);
        let bridged = parent_endpoint.is_some()
            || all_clusters.contains(&bridged_device_basic_information::ID)
            || raw.has_device_type(DEVICE_TYPE_BRIDGED_NODE);
        let has_root_battery = self.root_battery_source(bridged, raw).is_some();
        let identify_endpoint = if all_clusters.contains(&identify::ID) {
            Some(endpoint_id)
        } else if !bridged && self.root_exposes_identify() {
            Some(EndpointId::new(0))
        } else {
            None
        };

        // Critical isolation:
        // - DoorLock endpoints accept ONLY `lock@1` for barrier actuation (plus non-actuating
        //   `identify.request@1` when Identify cluster `0x0003` is exposed).
        // - WindowCovering endpoints (without DoorLock) accept ONLY `cover@1` for barrier
        //   actuation (plus non-actuating `identify.request@1` when Identify `0x0003` is exposed).
        let (clusters, emitted, accepted) = compute_endpoint_schemas(
            raw,
            &all_clusters,
            has_root_battery,
            identify_endpoint.is_some(),
        );
        if emitted.is_empty() && accepted.is_empty() {
            return None;
        }

        let bridged_reachable = raw.bridged_reachable.or_else(|| {
            parent_endpoint
                .and_then(|p| self.endpoints.get(&p))
                .and_then(|p| p.bridged_reachable)
        });
        let available = self.node_reachable && bridged_reachable.unwrap_or(true);

        let parent_bridged_name = parent_endpoint.and_then(|p| {
            self.endpoints.get(&p).and_then(|parent| {
                parent
                    .bridged_label
                    .clone()
                    .or_else(|| parent.bridged_product_name.clone())
            })
        });
        let name = if bridged {
            raw.bridged_label
                .clone()
                .or_else(|| raw.bridged_product_name.clone())
                .or(parent_bridged_name)
                .or_else(|| self.custom_label.clone())
        } else {
            self.root_label
                .clone()
                .or_else(|| self.custom_label.clone())
                .or_else(|| self.root_product_name.clone())
        };

        let cached_hue = raw
            .attr(color_control::ID, color_control::CURRENT_HUE)
            .and_then(TlvValue::as_u64)
            .and_then(|v| u8::try_from(v).ok());
        let cached_saturation = raw
            .attr(color_control::ID, color_control::CURRENT_SATURATION)
            .and_then(TlvValue::as_u64)
            .and_then(|v| u8::try_from(v).ok());

        let cached_thermostat_mode = raw
            .attr(thermostat::ID, thermostat::SYSTEM_MODE)
            .and_then(TlvValue::as_u64)
            .and_then(|v| u8::try_from(v).ok())
            .and_then(SystemMode::from_raw);
        let cached_thermostat_local_c = raw
            .attr(thermostat::ID, thermostat::LOCAL_TEMPERATURE)
            .and_then(decode_temp_c);
        let cached_thermostat_heat_c = raw
            .attr(thermostat::ID, thermostat::OCCUPIED_HEATING_SETPOINT)
            .and_then(decode_temp_c);
        let cached_thermostat_cool_c = raw
            .attr(thermostat::ID, thermostat::OCCUPIED_COOLING_SETPOINT)
            .and_then(decode_temp_c);

        Some(EndpointProjection {
            endpoint_id,
            parent_endpoint,
            bridged,
            name,
            clusters,
            emitted,
            accepted,
            available,
            identify_endpoint,
            color_feature_map: raw.color_feature_map(),
            cached_hue,
            cached_saturation,
            cached_thermostat_mode,
            cached_thermostat_local_c,
            cached_thermostat_heat_c,
            cached_thermostat_cool_c,
        })
    }

    /// Returns all currently mountable endpoint projections for this node.
    pub fn projected_endpoints(&self) -> Vec<EndpointProjection> {
        self.endpoints
            .keys()
            .copied()
            .filter_map(|ep| self.project_endpoint(ep))
            .collect()
    }

    /// Applies one Matter attribute report and returns any new/updated endpoint mounts and
    /// authoritative Totem Facts.
    pub fn apply_report(
        &mut self,
        path: ConcreteAttributePath,
        value: TlvValue,
    ) -> ProjectionDelta {
        self.apply_reports(std::iter::once((path, value)))
    }

    /// Applies a batch of Matter attribute reports (such as a single reassembled priming or
    /// subscription `ReportData`) before computing mounts and Facts, ensuring multi-cluster
    /// endpoints mount once with their complete schema set and Critical isolation holds across
    /// any attribute arrival order.
    pub fn apply_reports(
        &mut self,
        reports: impl IntoIterator<Item = (ConcreteAttributePath, TlvValue)>,
    ) -> ProjectionDelta {
        let mut delta = ProjectionDelta::default();
        let mut bridged_reachability_changed: BTreeSet<EndpointId> = BTreeSet::new();
        let mut bridged_name_changed: BTreeSet<EndpointId> = BTreeSet::new();
        let mut root_name_changed = false;
        let mut root_power_changed = false;
        let root_had_identify = self.root_exposes_identify();
        let mut descriptor_changed: BTreeSet<EndpointId> = BTreeSet::new();
        let mut updated_clusters: BTreeMap<EndpointId, BTreeSet<ClusterId>> = BTreeMap::new();

        for (path, value) in reports {
            let ep = path.endpoint;
            let cluster = path.cluster;
            let attr = path.attribute;

            // Root endpoint BasicInformation metadata.
            if ep.get() == 0 && cluster == basic_information::ID {
                if let Ok(Some(decoded)) = BasicInformationAttribute::decode(attr, &value) {
                    match decoded {
                        BasicInformationAttribute::NodeLabel(label) => {
                            let next = sanitize_device_name(label.as_str());
                            if self.root_label != next {
                                self.root_label = next;
                                root_name_changed = true;
                            }
                        }
                        BasicInformationAttribute::VendorName(name) => {
                            self.root_vendor_name = sanitize_device_name(name.as_str());
                        }
                        BasicInformationAttribute::ProductName(name) => {
                            let next = sanitize_device_name(name.as_str());
                            if self.root_product_name != next {
                                self.root_product_name = next;
                                root_name_changed = true;
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Root endpoint OperationalCredentials fabric metadata.
            if ep.get() == 0 && cluster == operational_credentials::ID {
                if let Ok(Some(decoded)) = OperationalCredentialsAttribute::decode(attr, &value) {
                    match decoded {
                        OperationalCredentialsAttribute::Fabrics(fabrics) => {
                            self.root_fabrics = fabrics;
                        }
                        OperationalCredentialsAttribute::SupportedFabrics(count) => {
                            self.supported_fabrics = Some(count);
                        }
                        OperationalCredentialsAttribute::CommissionedFabrics(count) => {
                            self.commissioned_fabrics = Some(count);
                        }
                        _ => {}
                    }
                }
            }

            let entry = self.endpoints.entry(ep).or_default();
            entry.observed_clusters.insert(cluster);
            entry.attrs.insert((cluster, attr), value.clone());

            if cluster == descriptor::ID {
                if let Ok(Some(decoded)) = DescriptorAttribute::decode(attr, &value) {
                    descriptor_changed.insert(ep);
                    match decoded {
                        DescriptorAttribute::DeviceTypeList(types) => {
                            entry.device_types = types;
                            entry.has_device_type_list = true;
                        }
                        DescriptorAttribute::ServerList(servers) => {
                            entry.server_list = servers.into_iter().collect();
                            entry.has_server_list = true;
                        }
                        DescriptorAttribute::PartsList(parts) => {
                            entry.parts_list = parts;
                        }
                        DescriptorAttribute::ClientList(_) => {}
                    }
                }
            } else if cluster == bridged_device_basic_information::ID {
                if let Ok(Some(decoded)) =
                    BridgedDeviceBasicInformationAttribute::decode(attr, &value)
                {
                    match decoded {
                        BridgedDeviceBasicInformationAttribute::NodeLabel(label) => {
                            let next = sanitize_device_name(label.as_str());
                            if entry.bridged_label != next {
                                entry.bridged_label = next;
                                bridged_name_changed.insert(ep);
                            }
                        }
                        BridgedDeviceBasicInformationAttribute::ProductName(name) => {
                            let next = sanitize_device_name(name.as_str());
                            if entry.bridged_product_name != next {
                                entry.bridged_product_name = next;
                                bridged_name_changed.insert(ep);
                            }
                        }
                        BridgedDeviceBasicInformationAttribute::Reachable(r)
                            if entry.bridged_reachable != Some(r) =>
                        {
                            entry.bridged_reachable = Some(r);
                            bridged_reachability_changed.insert(ep);
                        }
                        _ => {}
                    }
                }
            }

            if ep.get() == 0 && cluster == power_source::ID {
                root_power_changed = true;
            } else if ep.get() > 0 {
                updated_clusters.entry(ep).or_default().insert(cluster);
            }
        }

        // Propagate parent bridge reachability, name updates, and PartsList changes to endpoints.
        let mut affected_eps: BTreeSet<EndpointId> = updated_clusters.keys().copied().collect();
        let mut availability_changed: BTreeSet<EndpointId> = BTreeSet::new();
        if root_name_changed || self.root_exposes_identify() != root_had_identify {
            for &ep in self.endpoints.keys() {
                if ep.get() > 0 {
                    affected_eps.insert(ep);
                }
            }
        }
        if root_power_changed {
            for (&ep, raw) in &self.endpoints {
                if ep.get() > 0 && !raw.has_battery_attributes() {
                    affected_eps.insert(ep);
                    updated_clusters
                        .entry(ep)
                        .or_default()
                        .insert(power_source::ID);
                }
            }
        }
        for &parent in &bridged_name_changed {
            if parent.get() > 0 {
                affected_eps.insert(parent);
            }
            for child in self.children_of(parent) {
                if child.get() > 0 {
                    affected_eps.insert(child);
                }
            }
        }
        for &parent in &bridged_reachability_changed {
            if parent.get() > 0 {
                availability_changed.insert(parent);
                affected_eps.insert(parent);
            }
            for child in self.children_of(parent) {
                if child.get() > 0 {
                    availability_changed.insert(child);
                    affected_eps.insert(child);
                }
            }
        }
        for &parent in &descriptor_changed {
            if parent.get() > 0 {
                for child in self.children_of(parent) {
                    if child.get() > 0 {
                        affected_eps.insert(child);
                    }
                }
            }
        }

        for ep in affected_eps {
            let newly_mounted = self.maybe_record_mount(ep, &mut delta);
            let Some(spec) = self.project_endpoint(ep) else {
                continue;
            };

            if (newly_mounted || availability_changed.contains(&ep))
                && spec.emitted.contains(&schemas::availability())
                && !delta
                    .facts
                    .iter()
                    .any(|(e, s, _)| *e == ep && *s == schemas::availability())
            {
                delta.facts.push((
                    ep,
                    schemas::availability(),
                    json!({ "status": if spec.available { "up" } else { "down" } }),
                ));
            }

            if let Some(ref resolved_name) = spec.name {
                if spec.emitted.contains(&names::name())
                    && self.last_emitted_name.get(&ep) != Some(resolved_name)
                {
                    self.last_emitted_name.insert(ep, resolved_name.clone());
                    delta.facts.push((
                        ep,
                        names::name(),
                        names::name_payload(resolved_name),
                    ));
                }
            }

            // If the endpoint just became mountable or its Descriptor changed, emit initial
            // snapshots for schemas that have not yet been emitted for this endpoint.
            if newly_mounted || descriptor_changed.contains(&ep) {
                let mut to_emit = Vec::new();
                if let Some(raw) = self.endpoints.get(&ep) {
                    let already = self.emitted_once.get(&ep);
                    let root_power = self.root_battery_source(spec.bridged, raw);
                    for c in &spec.clusters {
                        if let Some(facts) = project_cluster_facts(raw, root_power, &spec, *c) {
                            for (schema, payload) in facts {
                                let seen = already.is_some_and(|set| set.contains(&schema));
                                if !seen
                                    && !delta.facts.iter().any(|(e, s, _)| *e == ep && *s == schema)
                                {
                                    to_emit.push((schema, payload));
                                }
                            }
                        }
                    }
                }
                let seen_set = self.emitted_once.entry(ep).or_default();
                for (schema, payload) in to_emit {
                    seen_set.insert(schema.clone());
                    delta.facts.push((ep, schema, payload));
                }
            }

            // Emit projected Fact(s) for each updated application cluster, strictly respecting
            // the endpoint's projected cluster set (so e.g. OnOff on a DoorLock never emits
            // switch@1).
            if let Some(clusters) = updated_clusters.get(&ep) {
                let mut to_emit = Vec::new();
                if let Some(raw) = self.endpoints.get(&ep) {
                    for &cluster in clusters {
                        if cluster == descriptor::ID || !spec.clusters.contains(&cluster) {
                            continue;
                        }
                        let root_power = self.root_battery_source(spec.bridged, raw);
                        if let Some(facts) = project_cluster_facts(raw, root_power, &spec, cluster) {
                            for (schema, payload) in facts {
                                if !delta.facts.iter().any(|(e, s, _)| *e == ep && *s == schema)
                                    && !to_emit.iter().any(|(s, _)| *s == schema)
                                {
                                    to_emit.push((schema, payload));
                                }
                            }
                        }
                    }
                }
                let seen_set = self.emitted_once.entry(ep).or_default();
                for (schema, payload) in to_emit {
                    seen_set.insert(schema.clone());
                    delta.facts.push((ep, schema, payload));
                }
            }
        }

        delta
    }

    fn root_battery_source<'a>(
        &'a self,
        bridged: bool,
        raw: &EndpointRawState,
    ) -> Option<&'a EndpointRawState> {
        if bridged || raw.has_battery_attributes() {
            return None;
        }
        self.endpoints
            .get(&EndpointId::new(0))
            .filter(|root| root.has_battery_attributes())
    }

    fn root_exposes_identify(&self) -> bool {
        self.endpoints
            .get(&EndpointId::new(0))
            .is_some_and(|root| root.all_clusters().contains(&identify::ID))
    }

    fn parent_of(&self, child: EndpointId) -> Option<EndpointId> {
        for (ep_id, raw) in &self.endpoints {
            if ep_id.get() == 0 || *ep_id == child {
                continue;
            }
            if raw.is_bridge_container() && raw.parts_list.contains(&child) {
                return Some(*ep_id);
            }
        }
        None
    }

    fn children_of(&self, parent: EndpointId) -> Vec<EndpointId> {
        self.endpoints
            .get(&parent)
            .filter(|raw| raw.is_bridge_container())
            .map(|raw| raw.parts_list.clone())
            .unwrap_or_default()
    }

    fn maybe_record_mount(&mut self, ep: EndpointId, delta: &mut ProjectionDelta) -> bool {
        let Some(spec) = self.project_endpoint(ep) else {
            return false;
        };
        let key = (spec.emitted.clone(), spec.accepted.clone());
        let changed = self.mounted.get(&ep) != Some(&key);
        if changed {
            self.mounted.insert(ep, key);
            delta.mounts.push(spec);
        }
        changed
    }
}

fn compute_endpoint_schemas(
    raw: &EndpointRawState,
    all_clusters: &BTreeSet<ClusterId>,
    has_root_battery: bool,
    has_identify: bool,
) -> (BTreeSet<ClusterId>, Vec<SchemaName>, Vec<SchemaName>) {
    // Critical isolation: a DoorLock endpoint accepts ONLY lock@1 for barrier actuation and emits
    // ONLY lock@1 (plus availability@1, name@1, and battery@1 when battery-powered). No Standard
    // actuation schema can ever be accepted on a DoorLock endpoint; non-actuating
    // identify.request@1 is accepted only when Identify cluster 0x0003 is exposed.
    if all_clusters.contains(&door_lock::ID) {
        let mut clusters = BTreeSet::from([door_lock::ID]);
        let mut emitted = BTreeSet::from([schemas::lock(), schemas::availability(), names::name()]);
        let mut accepted = BTreeSet::from([schemas::lock()]);
        if (all_clusters.contains(&power_source::ID) && raw.has_battery_attributes())
            || has_root_battery
        {
            clusters.insert(power_source::ID);
            emitted.insert(schemas::battery());
        }
        if has_identify {
            clusters.insert(identify::ID);
            accepted.insert(schemas::identify_request());
        }
        return (
            clusters,
            emitted.into_iter().collect(),
            accepted.into_iter().collect(),
        );
    }

    // Critical isolation: a WindowCovering endpoint accepts ONLY cover@1 (SafetyClass::Critical)
    // for barrier actuation; non-actuating identify.request@1 is accepted only when Identify
    // cluster 0x0003 is exposed.
    if all_clusters.contains(&window_covering::ID) {
        let mut clusters = BTreeSet::from([window_covering::ID]);
        let mut emitted = BTreeSet::from([schemas::cover(), schemas::availability(), names::name()]);
        let mut accepted = BTreeSet::from([schemas::cover()]);
        if (all_clusters.contains(&power_source::ID) && raw.has_battery_attributes())
            || has_root_battery
        {
            clusters.insert(power_source::ID);
            emitted.insert(schemas::battery());
        }
        if has_identify {
            clusters.insert(identify::ID);
            accepted.insert(schemas::identify_request());
        }
        return (
            clusters,
            emitted.into_iter().collect(),
            accepted.into_iter().collect(),
        );
    }

    let mut clusters = BTreeSet::new();
    let mut emitted = BTreeSet::new();
    let mut accepted = BTreeSet::new();

    for &cluster in all_clusters {
        if cluster == on_off::ID {
            clusters.insert(cluster);
            emitted.insert(schemas::switch());
            accepted.insert(schemas::switch());
        } else if cluster == level_control::ID {
            clusters.insert(cluster);
            emitted.insert(schemas::brightness());
            accepted.insert(schemas::brightness());
        } else if cluster == color_control::ID {
            let mut projected_any = false;
            if raw.color_supports_temp() {
                emitted.insert(schemas::color_temp());
                accepted.insert(schemas::color_temp());
                projected_any = true;
            }
            if raw.color_supports_hs_or_xy() {
                emitted.insert(schemas::color());
                accepted.insert(schemas::color());
                projected_any = true;
            }
            if projected_any {
                clusters.insert(cluster);
            }
        } else if cluster == thermostat::ID {
            clusters.insert(cluster);
            emitted.insert(schemas::thermostat());
            accepted.insert(schemas::thermostat());
        } else if cluster == temperature_measurement::ID {
            clusters.insert(cluster);
            emitted.insert(schemas::temperature());
        } else if cluster == relative_humidity_measurement::ID {
            clusters.insert(cluster);
            emitted.insert(schemas::humidity());
        } else if cluster == occupancy_sensing::ID {
            clusters.insert(cluster);
            emitted.insert(schemas::occupancy());
        } else if cluster == boolean_state::ID {
            // Fail closed: BooleanState projects ONLY when DeviceType explicitly names
            // Contact Sensor (0x0015) or Water Leak Detector (0x0043).
            if raw.has_device_type(DEVICE_TYPE_CONTACT_SENSOR) {
                clusters.insert(cluster);
                emitted.insert(schemas::contact());
            } else if raw.has_device_type(DEVICE_TYPE_WATER_LEAK_DETECTOR) {
                clusters.insert(cluster);
                emitted.insert(schemas::leak());
            }
        } else if cluster == power_source::ID && raw.has_battery_attributes() {
            clusters.insert(cluster);
            emitted.insert(schemas::battery());
        }
    }

    if !clusters.is_empty() {
        if has_root_battery && !clusters.contains(&power_source::ID) {
            clusters.insert(power_source::ID);
            emitted.insert(schemas::battery());
        }
        if has_identify {
            clusters.insert(identify::ID);
            accepted.insert(schemas::identify_request());
        }
        emitted.insert(schemas::availability());
        emitted.insert(names::name());
    }

    (
        clusters,
        emitted.into_iter().collect(),
        accepted.into_iter().collect(),
    )
}

fn project_cluster_facts(
    raw: &EndpointRawState,
    root_power: Option<&EndpointRawState>,
    spec: &EndpointProjection,
    cluster: ClusterId,
) -> Option<Vec<(SchemaName, Value)>> {
    if cluster == on_off::ID {
        let v = raw.attr(on_off::ID, on_off::ON_OFF)?;
        if let Ok(Some(OnOffAttribute::OnOff(on))) = OnOffAttribute::decode(on_off::ON_OFF, v) {
            return Some(vec![(schemas::switch(), json!({ "on": on }))]);
        }
        return None;
    }

    if cluster == level_control::ID {
        let v = raw.attr(level_control::ID, level_control::CURRENT_LEVEL)?;
        if let Ok(Some(LevelControlAttribute::CurrentLevel(Some(level)))) =
            LevelControlAttribute::decode(level_control::CURRENT_LEVEL, v)
        {
            let normalized = (f64::from(level.get()) / 254.0).clamp(0.0, 1.0);
            let rounded = (normalized * 1000.0).round() / 1000.0;
            return Some(vec![(schemas::brightness(), json!({ "level": rounded }))]);
        }
        return None;
    }

    if cluster == color_control::ID {
        let mut out = Vec::new();
        if spec.emitted.contains(&schemas::color_temp()) {
            if let Some(v) = raw.attr(color_control::ID, color_control::COLOR_TEMPERATURE_MIREDS) {
                if let Ok(Some(ColorControlAttribute::ColorTemperatureMireds(mireds))) =
                    ColorControlAttribute::decode(color_control::COLOR_TEMPERATURE_MIREDS, v)
                {
                    let m = u32::from(mireds);
                    if let Some(raw_k) = (1_000_000u32 + m / 2).checked_div(m) {
                        let kelvin = raw_k.clamp(1000, 20000);
                        let mut obj = Map::new();
                        obj.insert("kelvin".to_string(), json!(kelvin));
                        if (50..=1000).contains(&m) {
                            obj.insert("mireds".to_string(), json!(m));
                        }
                        out.push((schemas::color_temp(), Value::Object(obj)));
                    }
                }
            }
        }
        if spec.emitted.contains(&schemas::color()) {
            if let Some(color_payload) = project_color_payload(raw) {
                out.push((schemas::color(), color_payload));
            }
        }
        return (!out.is_empty()).then_some(out);
    }

    if cluster == door_lock::ID {
        let v = raw.attr(door_lock::ID, door_lock::LOCK_STATE)?;
        if let Ok(Some(DoorLockAttribute::LockState(Some(state)))) =
            DoorLockAttribute::decode(door_lock::LOCK_STATE, v)
        {
            let (locked, label) = match state {
                door_lock::LockState::Locked => (true, "locked"),
                door_lock::LockState::Unlocked => (false, "unlocked"),
                door_lock::LockState::NotFullyLocked => (false, "not_fully_locked"),
                door_lock::LockState::Unlatched => (false, "unlatched"),
            };
            return Some(vec![(
                schemas::lock(),
                json!({ "locked": locked, "state": label }),
            )]);
        }
        return None;
    }

    if cluster == window_covering::ID {
        return project_window_covering(raw).map(|v| vec![(schemas::cover(), v)]);
    }

    if cluster == thermostat::ID {
        return project_thermostat(raw).map(|v| vec![(schemas::thermostat(), v)]);
    }

    if cluster == temperature_measurement::ID {
        let v = raw.attr(
            temperature_measurement::ID,
            temperature_measurement::MEASURED_VALUE,
        )?;
        if let Ok(Some(TemperatureMeasurementAttribute::MeasuredValue(Some(temp)))) =
            TemperatureMeasurementAttribute::decode(temperature_measurement::MEASURED_VALUE, v)
        {
            let celsius = f64::from(temp.get()) / 100.0;
            return Some(vec![(
                schemas::temperature(),
                json!({ "celsius": celsius, "unit": "C" }),
            )]);
        }
        return None;
    }

    if cluster == relative_humidity_measurement::ID {
        let v = raw.attr(
            relative_humidity_measurement::ID,
            relative_humidity_measurement::MEASURED_VALUE,
        )?;
        if let Ok(Some(RelativeHumidityAttribute::MeasuredValue(Some(pct)))) =
            RelativeHumidityAttribute::decode(relative_humidity_measurement::MEASURED_VALUE, v)
        {
            let percent = (f64::from(pct.get()) / 100.0).clamp(0.0, 100.0);
            return Some(vec![(schemas::humidity(), json!({ "percent": percent }))]);
        }
        return None;
    }

    if cluster == occupancy_sensing::ID {
        let v = raw.attr(occupancy_sensing::ID, occupancy_sensing::OCCUPANCY)?;
        if let Ok(Some(OccupancySensingAttribute::Occupancy(occ))) =
            OccupancySensingAttribute::decode(occupancy_sensing::OCCUPANCY, v)
        {
            return Some(vec![(
                schemas::occupancy(),
                json!({ "occupied": occ.occupied() }),
            )]);
        }
        return None;
    }

    if cluster == boolean_state::ID {
        let v = raw.attr(boolean_state::ID, boolean_state::STATE_VALUE)?;
        if let Ok(Some(BooleanStateAttribute::StateValue(state_val))) =
            BooleanStateAttribute::decode(boolean_state::STATE_VALUE, v)
        {
            if raw.has_device_type(DEVICE_TYPE_CONTACT_SENSOR) {
                // Matter Contact Sensor: true = closed/contact, false = open.
                return Some(vec![(
                    schemas::contact(),
                    json!({ "open": !state_val, "contact": state_val }),
                )]);
            }
            if raw.has_device_type(DEVICE_TYPE_WATER_LEAK_DETECTOR) {
                return Some(vec![(schemas::leak(), json!({ "detected": state_val }))]);
            }
        }
        return None;
    }

    if cluster == power_source::ID {
        let source = if raw.has_battery_attributes() {
            Some(raw)
        } else {
            root_power
        }?;
        return project_battery(source).map(|v| vec![(schemas::battery(), v)]);
    }

    None
}

fn project_color_payload(raw: &EndpointRawState) -> Option<Value> {
    let mode = raw
        .attr(color_control::ID, color_control::COLOR_MODE)
        .and_then(|v| {
            ColorControlAttribute::decode(color_control::COLOR_MODE, v)
                .ok()
                .flatten()
        })
        .and_then(|a| match a {
            ColorControlAttribute::ColorMode(m) => Some(m),
            _ => None,
        });

    let hs_pair = || -> Option<(f64, f64)> {
        let hue_v = raw.attr(color_control::ID, color_control::CURRENT_HUE)?;
        let sat_v = raw.attr(color_control::ID, color_control::CURRENT_SATURATION)?;
        let Ok(Some(ColorControlAttribute::CurrentHue(h))) =
            ColorControlAttribute::decode(color_control::CURRENT_HUE, hue_v)
        else {
            return None;
        };
        let Ok(Some(ColorControlAttribute::CurrentSaturation(s))) =
            ColorControlAttribute::decode(color_control::CURRENT_SATURATION, sat_v)
        else {
            return None;
        };
        let hue_deg = ((f64::from(h.get()) / 254.0) * 360.0).clamp(0.0, 360.0);
        let sat = (f64::from(s.get()) / 254.0).clamp(0.0, 1.0);
        Some((
            (hue_deg * 100.0).round() / 100.0,
            (sat * 1000.0).round() / 1000.0,
        ))
    };

    let xy_pair = || -> Option<(f64, f64)> {
        let x_v = raw.attr(color_control::ID, color_control::CURRENT_X)?;
        let y_v = raw.attr(color_control::ID, color_control::CURRENT_Y)?;
        let Ok(Some(ColorControlAttribute::CurrentX(cx))) =
            ColorControlAttribute::decode(color_control::CURRENT_X, x_v)
        else {
            return None;
        };
        let Ok(Some(ColorControlAttribute::CurrentY(cy))) =
            ColorControlAttribute::decode(color_control::CURRENT_Y, y_v)
        else {
            return None;
        };
        let x = f64::from(cx.get()) / 65536.0;
        let y = f64::from(cy.get()) / 65536.0;
        let (h, s) = cie_xy_to_hsv(x, y)?;
        Some(((h * 100.0).round() / 100.0, (s * 1000.0).round() / 1000.0))
    };

    let (hue, saturation) = match mode {
        Some(ColorMode::Xy) => xy_pair().or_else(hs_pair)?,
        Some(ColorMode::HueSaturation) | None => hs_pair().or_else(xy_pair)?,
        Some(ColorMode::Temperature) => hs_pair().or_else(xy_pair)?,
    };

    Some(json!({ "hue": hue, "saturation": saturation }))
}

fn project_window_covering(raw: &EndpointRawState) -> Option<Value> {
    let lift_position = raw
        .attr(
            window_covering::ID,
            window_covering::CURRENT_POSITION_LIFT_PERCENT_100THS,
        )
        .and_then(|v| {
            WindowCoveringAttribute::decode(
                window_covering::CURRENT_POSITION_LIFT_PERCENT_100THS,
                v,
            )
            .ok()
            .flatten()
        })
        .and_then(|a| match a {
            WindowCoveringAttribute::CurrentPositionLiftPercent100ths(Some(p)) => {
                // Matter WindowCovering: 0 = fully open, 10000 = fully closed.
                // Totem cover@1: 1.0 = fully open, 0.0 = fully closed.
                Some((f64::from(10_000u16.saturating_sub(p.get())) / 10_000.0).clamp(0.0, 1.0))
            }
            _ => None,
        })
        .or_else(|| {
            raw.attr(
                window_covering::ID,
                window_covering::CURRENT_POSITION_LIFT_PERCENTAGE,
            )
            .and_then(|v| {
                WindowCoveringAttribute::decode(
                    window_covering::CURRENT_POSITION_LIFT_PERCENTAGE,
                    v,
                )
                .ok()
                .flatten()
            })
            .and_then(|a| match a {
                WindowCoveringAttribute::CurrentPositionLiftPercentage(Some(p)) => {
                    Some((f64::from(100u8.saturating_sub(p.get())) / 100.0).clamp(0.0, 1.0))
                }
                _ => None,
            })
        });

    let tilt_position = raw
        .attr(
            window_covering::ID,
            window_covering::CURRENT_POSITION_TILT_PERCENT_100THS,
        )
        .and_then(|v| {
            WindowCoveringAttribute::decode(
                window_covering::CURRENT_POSITION_TILT_PERCENT_100THS,
                v,
            )
            .ok()
            .flatten()
        })
        .and_then(|a| match a {
            WindowCoveringAttribute::CurrentPositionTiltPercent100ths(Some(p)) => {
                Some((f64::from(10_000u16.saturating_sub(p.get())) / 10_000.0).clamp(0.0, 1.0))
            }
            _ => None,
        });

    let movement = raw
        .attr(window_covering::ID, window_covering::OPERATIONAL_STATUS)
        .and_then(|v| {
            WindowCoveringAttribute::decode(window_covering::OPERATIONAL_STATUS, v)
                .ok()
                .flatten()
        })
        .and_then(|a| match a {
            WindowCoveringAttribute::OperationalStatus(bits) => {
                Movement::from_operational_status(bits)
            }
            _ => None,
        });

    if lift_position.is_none() && tilt_position.is_none() && movement.is_none() {
        return None;
    }

    let mut obj = Map::new();
    if let Some(pos) = lift_position {
        obj.insert("position".to_string(), json!(pos));
    }
    if let Some(tilt) = tilt_position {
        obj.insert("tilt".to_string(), json!(tilt));
    }
    if let Some(mv) = movement {
        let action = match mv {
            Movement::Opening => "opening",
            Movement::Closing => "closing",
            Movement::Stopped => "idle",
        };
        obj.insert("action".to_string(), json!(action));
    }
    let state = match (lift_position, movement) {
        (Some(p), _) if p <= 0.0 => Some("closed"),
        (Some(p), _) if p >= 1.0 => Some("open"),
        (_, Some(Movement::Closing)) => Some("closing"),
        (_, Some(Movement::Opening)) => Some("opening"),
        (Some(_), _) => Some("open"),
        _ => None,
    };
    if let Some(state) = state {
        obj.insert("state".to_string(), json!(state));
    }
    Some(Value::Object(obj))
}

fn project_thermostat(raw: &EndpointRawState) -> Option<Value> {
    let mut obj = Map::new();
    if let Some(c) = raw
        .attr(thermostat::ID, thermostat::LOCAL_TEMPERATURE)
        .and_then(decode_temp_c)
    {
        obj.insert("current_celsius".to_string(), json!(c));
    }

    let mode = raw
        .attr(thermostat::ID, thermostat::SYSTEM_MODE)
        .and_then(|v| {
            ThermostatAttribute::decode(thermostat::SYSTEM_MODE, v)
                .ok()
                .flatten()
        })
        .and_then(|a| match a {
            ThermostatAttribute::SystemMode(m) => Some(m),
            _ => None,
        });

    let heating = raw
        .attr(thermostat::ID, thermostat::OCCUPIED_HEATING_SETPOINT)
        .and_then(decode_temp_c);
    let cooling = raw
        .attr(thermostat::ID, thermostat::OCCUPIED_COOLING_SETPOINT)
        .and_then(decode_temp_c);

    let target = match mode {
        Some(SystemMode::Cool | SystemMode::Precooling) => cooling.or(heating),
        _ => heating.or(cooling),
    };
    if let Some(t) = target {
        obj.insert("target_celsius".to_string(), json!(t));
    }
    if let Some(m) = mode {
        obj.insert("mode".to_string(), json!(system_mode_name(m)));
    }
    if let Some(running) = raw
        .attr(thermostat::ID, thermostat::THERMOSTAT_RUNNING_MODE)
        .and_then(|v| {
            ThermostatAttribute::decode(thermostat::THERMOSTAT_RUNNING_MODE, v)
                .ok()
                .flatten()
        })
        .and_then(|a| match a {
            ThermostatAttribute::ThermostatRunningMode(m) => Some(m),
            _ => None,
        })
    {
        let action = match running {
            SystemMode::Heat | SystemMode::EmergencyHeat => "heating",
            SystemMode::Cool | SystemMode::Precooling => "cooling",
            SystemMode::Off => "idle",
            SystemMode::FanOnly => "fan",
            SystemMode::Dry => "drying",
            SystemMode::Auto | SystemMode::Sleep => "idle",
        };
        obj.insert("hvac_action".to_string(), json!(action));
    }

    (!obj.is_empty()).then_some(Value::Object(obj))
}

fn project_battery(raw: &EndpointRawState) -> Option<Value> {
    let mut obj = Map::new();
    let mut has_percent = false;
    if let Some(v) = raw.attr(power_source::ID, power_source::BAT_PERCENT_REMAINING) {
        if let Ok(Some(PowerSourceAttribute::BatPercentRemaining(Some(hp)))) =
            PowerSourceAttribute::decode(power_source::BAT_PERCENT_REMAINING, v)
        {
            let pct = (f64::from(hp.get()) / 2.0).clamp(0.0, 100.0);
            obj.insert("level".to_string(), json!(pct));
            obj.insert("percent".to_string(), json!(pct));
            has_percent = true;
        }
    }
    if let Some(v) = raw.attr(power_source::ID, power_source::BAT_CHARGE_LEVEL) {
        if let Ok(Some(PowerSourceAttribute::BatChargeLevel(level))) =
            PowerSourceAttribute::decode(power_source::BAT_CHARGE_LEVEL, v)
        {
            let low = matches!(level, BatChargeLevel::Warning | BatChargeLevel::Critical);
            obj.insert("low".to_string(), json!(low));
            if !has_percent {
                let fallback_pct = match level {
                    BatChargeLevel::Ok => 100.0,
                    BatChargeLevel::Warning => 20.0,
                    BatChargeLevel::Critical => 5.0,
                };
                obj.insert("level".to_string(), json!(fallback_pct));
                obj.insert("percent".to_string(), json!(fallback_pct));
            }
        }
    }
    if let Some(v) = raw.attr(power_source::ID, power_source::BAT_REPLACEMENT_NEEDED) {
        if let Ok(Some(PowerSourceAttribute::BatReplacementNeeded(replace))) =
            PowerSourceAttribute::decode(power_source::BAT_REPLACEMENT_NEEDED, v)
        {
            obj.insert("replace".to_string(), json!(replace));
        }
    }
    if let Some(v) = raw.attr(power_source::ID, power_source::BAT_CHARGE_STATE) {
        if let Ok(Some(PowerSourceAttribute::BatChargeState(state))) =
            PowerSourceAttribute::decode(power_source::BAT_CHARGE_STATE, v)
        {
            match state {
                BatChargeState::IsCharging => {
                    obj.insert("charging".to_string(), json!(true));
                }
                BatChargeState::IsAtFullCharge | BatChargeState::IsNotCharging => {
                    obj.insert("charging".to_string(), json!(false));
                }
                BatChargeState::Unknown => {}
            }
        }
    }
    if let Some(v) = raw.attr(power_source::ID, power_source::BAT_TIME_REMAINING) {
        if let Ok(Some(PowerSourceAttribute::BatTimeRemaining(Some(secs)))) =
            PowerSourceAttribute::decode(power_source::BAT_TIME_REMAINING, v)
        {
            obj.insert("runtime_secs".to_string(), json!(secs));
        }
    }
    (!obj.is_empty()).then_some(Value::Object(obj))
}

fn decode_temp_c(v: &TlvValue) -> Option<f64> {
    let raw = v.as_i64()?;
    let raw_i16 = i16::try_from(raw).ok()?;
    let temp = Temperature::new(raw_i16)?;
    Some(f64::from(temp.get()) / 100.0)
}

/// Maps a Matter thermostat [`SystemMode`] to Totem's `thermostat@1` mode string.
pub fn system_mode_name(mode: SystemMode) -> &'static str {
    match mode {
        SystemMode::Off => "off",
        SystemMode::Auto => "auto",
        SystemMode::Cool => "cool",
        SystemMode::Heat => "heat",
        SystemMode::EmergencyHeat => "emergency_heat",
        SystemMode::Precooling => "precooling",
        SystemMode::FanOnly => "fan_only",
        SystemMode::Dry => "dry",
        SystemMode::Sleep => "sleep",
    }
}

/// Parses a Totem `thermostat@1` mode string into a Matter [`SystemMode`].
pub fn parse_system_mode(mode: &str) -> Option<SystemMode> {
    match mode.trim().to_ascii_lowercase().as_str() {
        "off" => Some(SystemMode::Off),
        "auto" => Some(SystemMode::Auto),
        "cool" => Some(SystemMode::Cool),
        "heat" => Some(SystemMode::Heat),
        "emergency_heat" => Some(SystemMode::EmergencyHeat),
        "precooling" => Some(SystemMode::Precooling),
        "fan_only" => Some(SystemMode::FanOnly),
        "dry" => Some(SystemMode::Dry),
        "sleep" => Some(SystemMode::Sleep),
        _ => None,
    }
}

// ---- Request -> Matter NodeCommand translations -------------------------------------------

/// Validates and translates an `identify.request@1` Request payload into a Matter
/// `Identify` (`0x0003` command `0x00`) Invoke command.
pub fn identify_request_to_command(
    endpoint: EndpointId,
    payload: &Value,
) -> SdkResult<(NodeCommand, IdentifyRequest)> {
    let seconds = schemas::parse_identify_duration_s(payload)
        .map_err(|err| SdkError::handler("invalid_duration", err.to_string()))?;
    let duration = IdentifyDuration::new(seconds)
        .map_err(|err| SdkError::handler("invalid_duration", err.to_string()))?;
    let cmd = NodeCommand::invoke(
        endpoint,
        &Identify {
            identify_time: duration.seconds(),
        },
    )
    .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?;
    Ok((
        cmd,
        IdentifyRequest {
            duration_s: duration,
        },
    ))
}

/// Translates a `switch@1` Request into a Matter `On` or `Off` Invoke command.
pub fn switch_request_to_command(
    endpoint: EndpointId,
    desired: &SwitchState,
) -> SdkResult<NodeCommand> {
    let cmd = if desired.on {
        NodeCommand::invoke(endpoint, &on_off::On)
    } else {
        NodeCommand::invoke(endpoint, &on_off::Off)
    };
    cmd.map_err(|e| SdkError::handler("matter_encode", e.to_string()))
}

/// Translates a `brightness@1` Request into a Matter `MoveToLevelWithOnOff` Invoke command.
pub fn brightness_request_to_command(
    endpoint: EndpointId,
    desired: &BrightnessState,
) -> SdkResult<(NodeCommand, BrightnessState)> {
    if !desired.level.is_finite() || !(0.0..=1.0).contains(&desired.level) {
        return Err(SdkError::handler(
            "invalid_level",
            format!(
                "brightness level must be finite and in 0.0..=1.0, got {}",
                desired.level
            ),
        ));
    }
    let raw = (desired.level * 254.0).round().clamp(0.0, 254.0) as u8;
    let level = Level::new(raw)
        .ok_or_else(|| SdkError::handler("invalid_level", "level out of Matter range"))?;
    let cmd = NodeCommand::invoke(
        endpoint,
        &MoveToLevelWithOnOff(MoveToLevelFields {
            level,
            transition_time: Some(0),
            options_mask: 0,
            options_override: 0,
        }),
    )
    .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?;
    let confirmed = BrightnessState {
        level: ((f64::from(raw) / 254.0) * 1000.0).round() / 1000.0,
    };
    Ok((cmd, confirmed))
}

/// Translates a `color_temp@1` Request into a Matter `MoveToColorTemperature` Invoke command.
pub fn color_temp_request_to_command(
    endpoint: EndpointId,
    desired: &ColorTempState,
) -> SdkResult<(NodeCommand, ColorTempState)> {
    if !(1000..=20000).contains(&desired.kelvin) {
        return Err(SdkError::handler(
            "invalid_kelvin",
            format!(
                "color temperature kelvin must be in 1000..=20000, got {}",
                desired.kelvin
            ),
        ));
    }
    let mireds_u16 =
        ((1_000_000.0 / f64::from(desired.kelvin)).round() as u32).clamp(50, 1000) as u16;
    let mireds = Mireds::new(mireds_u16)
        .ok_or_else(|| SdkError::handler("invalid_mireds", "mireds out of Matter range"))?;
    let cmd = NodeCommand::invoke(
        endpoint,
        &MoveToColorTemperature {
            color_temperature_mireds: mireds,
            transition_time: 0,
            options_mask: 0,
            options_override: 0,
        },
    )
    .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?;
    let confirmed = ColorTempState {
        kelvin: desired.kelvin,
        mireds: Some(u32::from(mireds_u16)),
    };
    Ok((cmd, confirmed))
}

/// Translates a `color@1` Request into `MoveToHueAndSaturation` or `MoveToColor` (CIE xy).
pub fn color_request_to_command(
    endpoint: EndpointId,
    desired: &ColorState,
    spec: &EndpointProjection,
) -> SdkResult<(NodeCommand, ColorState)> {
    let (resolved_hue, resolved_sat) = if desired.hue.is_some() || desired.saturation.is_some() {
        (desired.hue, desired.saturation)
    } else {
        match (desired.r, desired.g, desired.b) {
            (Some(r), Some(g), Some(b)) => {
                let (h, s) = schemas::rgb_to_hs(r, g, b);
                (Some(h), Some(s))
            }
            (None, None, None) => {
                return Err(SdkError::handler(
                    "invalid_color",
                    "color@1 request must provide hue/saturation, r/g/b, or hex",
                ));
            }
            _ => {
                return Err(SdkError::handler(
                    "invalid_color",
                    "color@1 RGB request must provide all three channels: r, g, and b",
                ));
            }
        }
    };
    let hue = match resolved_hue {
        Some(h) => {
            if !h.is_finite() || !(0.0..=360.0).contains(&h) {
                return Err(SdkError::handler(
                    "invalid_hue",
                    format!("hue must be finite and in 0.0..=360.0, got {h}"),
                ));
            }
            h
        }
        None => spec
            .cached_hue
            .map(|h| (f64::from(h) / 254.0) * 360.0)
            .unwrap_or(0.0),
    };
    let saturation = match resolved_sat {
        Some(s) => {
            if !s.is_finite() || !(0.0..=1.0).contains(&s) {
                return Err(SdkError::handler(
                    "invalid_saturation",
                    format!("saturation must be finite and in 0.0..=1.0, got {s}"),
                ));
            }
            s
        }
        None => spec
            .cached_saturation
            .map(|s| f64::from(s) / 254.0)
            .unwrap_or(1.0),
    };

    let xy_only = spec
        .color_feature_map
        .is_some_and(|fm| (fm & FEATURE_HUE_SATURATION) == 0 && (fm & FEATURE_XY) != 0);

    let cmd = if xy_only {
        let (x, y) = hsv_to_cie_xy(hue, saturation);
        let cx = ColorCoordinate::new((x * 65536.0).round().clamp(0.0, 65279.0) as u16)
            .ok_or_else(|| SdkError::handler("invalid_color", "CIE x out of range"))?;
        let cy = ColorCoordinate::new((y * 65536.0).round().clamp(0.0, 65279.0) as u16)
            .ok_or_else(|| SdkError::handler("invalid_color", "CIE y out of range"))?;
        NodeCommand::invoke(
            endpoint,
            &MoveToColor {
                color_x: cx,
                color_y: cy,
                transition_time: 0,
                options_mask: 0,
                options_override: 0,
            },
        )
    } else {
        let raw_h = (hue.rem_euclid(360.0) / 360.0 * 254.0)
            .round()
            .clamp(0.0, 254.0) as u8;
        let raw_s = (saturation * 254.0).round().clamp(0.0, 254.0) as u8;
        let mh = Hue::new(raw_h)
            .ok_or_else(|| SdkError::handler("invalid_hue", "hue out of Matter range"))?;
        let ms = Saturation::new(raw_s).ok_or_else(|| {
            SdkError::handler("invalid_saturation", "saturation out of Matter range")
        })?;
        NodeCommand::invoke(
            endpoint,
            &MoveToHueAndSaturation {
                hue: mh,
                saturation: ms,
                transition_time: 0,
                options_mask: 0,
                options_override: 0,
            },
        )
    }
    .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?;

    let confirmed = ColorState {
        hue: Some((hue * 100.0).round() / 100.0),
        saturation: Some((saturation * 1000.0).round() / 1000.0),
        r: None,
        g: None,
        b: None,
    };
    Ok((cmd, confirmed))
}

/// Validates and translates a `lock@1` Request (`SafetyClass::Critical`) into a mandatory
/// timed Matter `LockDoor` or `UnlockDoor` Invoke command.
pub fn lock_request_to_command(
    endpoint: EndpointId,
    desired: &LockState,
) -> SdkResult<(NodeCommand, LockState)> {
    if let Some(state) = desired.state.as_deref() {
        let normalized = state.trim().to_ascii_lowercase();
        let expects_unlocked = match normalized.as_str() {
            "locked" => false,
            "unlocked" | "not_fully_locked" | "unlatched" => true,
            _ => {
                return Err(SdkError::handler(
                    "invalid_lock_state",
                    format!("unsupported lock state '{state}'"),
                ));
            }
        };
        if expects_unlocked == desired.locked {
            return Err(SdkError::handler(
                "contradictory_lock_state",
                format!(
                    "lock payload locked={} contradicts state '{state}'",
                    desired.locked
                ),
            ));
        }
    }

    // `LockDoor::TIMED` and `UnlockDoor::TIMED` are both `true`, so `NodeCommand::invoke`
    // always emits a timed interaction.
    let cmd = if desired.locked {
        NodeCommand::invoke(endpoint, &LockDoor::default())
    } else {
        NodeCommand::invoke(endpoint, &UnlockDoor::default())
    }
    .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?;

    let acknowledged = if desired.locked {
        LockState::locked()
    } else {
        LockState::unlocked()
    };
    Ok((cmd, acknowledged))
}

/// Validates and translates a `cover@1` Request (`SafetyClass::Critical`) into Matter
/// `WindowCovering` commands.
pub fn cover_request_to_commands(
    endpoint: EndpointId,
    desired: &CoverState,
) -> SdkResult<(Vec<NodeCommand>, CoverState)> {
    let mut commands = Vec::new();
    let mut ack = CoverState::default();

    if let Some(action) = desired.action.as_deref() {
        match action.trim().to_ascii_lowercase().as_str() {
            "open" => {
                commands.push(
                    NodeCommand::invoke(endpoint, &UpOrOpen)
                        .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?,
                );
                ack.action = Some("open".to_string());
                ack.position = Some(1.0);
                ack.state = Some("open".to_string());
                return Ok((commands, ack));
            }
            "close" => {
                commands.push(
                    NodeCommand::invoke(endpoint, &DownOrClose)
                        .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?,
                );
                ack.action = Some("close".to_string());
                ack.position = Some(0.0);
                ack.state = Some("closed".to_string());
                return Ok((commands, ack));
            }
            "stop" => {
                commands.push(
                    NodeCommand::invoke(endpoint, &StopMotion)
                        .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?,
                );
                ack.action = Some("stop".to_string());
                return Ok((commands, ack));
            }
            "idle" => {}
            other => {
                return Err(SdkError::handler(
                    "unsupported_cover_action",
                    format!("unsupported cover action '{other}'"),
                ));
            }
        }
    }

    if let Some(pos) = desired.position {
        if !pos.is_finite() || !(0.0..=1.0).contains(&pos) {
            return Err(SdkError::handler(
                "invalid_cover_position",
                format!("cover position must be finite and in 0.0..=1.0, got {pos}"),
            ));
        }
        // Invert Totem (1.0 = open, 0.0 = closed) to Matter (0 = open, 10000 = closed).
        let raw = ((1.0 - pos) * 10_000.0).round().clamp(0.0, 10_000.0) as u16;
        let pct = Percent100ths::new(raw)
            .ok_or_else(|| SdkError::handler("invalid_cover_position", "position out of range"))?;
        commands.push(
            NodeCommand::invoke(
                endpoint,
                &GoToLiftPercentage {
                    lift_percent_100ths: pct,
                },
            )
            .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?,
        );
        ack.position = Some(pos);
    }

    if let Some(tilt) = desired.tilt {
        if !tilt.is_finite() || !(0.0..=1.0).contains(&tilt) {
            return Err(SdkError::handler(
                "invalid_cover_tilt",
                format!("cover tilt must be finite and in 0.0..=1.0, got {tilt}"),
            ));
        }
        let raw = ((1.0 - tilt) * 10_000.0).round().clamp(0.0, 10_000.0) as u16;
        let pct = Percent100ths::new(raw)
            .ok_or_else(|| SdkError::handler("invalid_cover_tilt", "tilt out of range"))?;
        commands.push(
            NodeCommand::invoke(
                endpoint,
                &GoToTiltPercentage {
                    tilt_percent_100ths: pct,
                },
            )
            .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?,
        );
        ack.tilt = Some(tilt);
    }

    if commands.is_empty() {
        match desired.state.as_deref() {
            Some("open") => {
                commands.push(
                    NodeCommand::invoke(endpoint, &UpOrOpen)
                        .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?,
                );
                ack.state = Some("open".to_string());
                ack.position = Some(1.0);
            }
            Some("closed") => {
                commands.push(
                    NodeCommand::invoke(endpoint, &DownOrClose)
                        .map_err(|e| SdkError::handler("matter_encode", e.to_string()))?,
                );
                ack.state = Some("closed".to_string());
                ack.position = Some(0.0);
            }
            _ => {
                return Err(SdkError::handler(
                    "invalid_cover_request",
                    "cover@1 request requires position, tilt, state, or action",
                ));
            }
        }
    }

    Ok((commands, ack))
}

/// Validates and translates a `thermostat@1` Request into Matter `Write` attribute commands.
pub fn thermostat_request_to_commands(
    endpoint: EndpointId,
    desired: &ThermostatState,
    spec: &EndpointProjection,
) -> SdkResult<(Vec<NodeCommand>, ThermostatState)> {
    let requested_mode = match desired.mode.as_deref() {
        Some(raw) => Some(parse_system_mode(raw).ok_or_else(|| {
            SdkError::handler(
                "invalid_mode",
                format!("unsupported thermostat mode '{raw}'"),
            )
        })?),
        None => None,
    };

    let requested_target = match desired.target_celsius {
        Some(target) => {
            if !target.is_finite() || !(-50.0..=100.0).contains(&target) {
                return Err(SdkError::handler(
                    "invalid_setpoint",
                    format!("target_celsius must be finite and in -50.0..=100.0, got {target}"),
                ));
            }
            let raw_hundredths = (target * 100.0).round() as i16;
            let temp = Temperature::new(raw_hundredths).ok_or_else(|| {
                SdkError::handler(
                    "invalid_setpoint",
                    "setpoint out of Matter temperature range",
                )
            })?;
            Some((temp, target))
        }
        None => None,
    };

    if requested_mode.is_none() && requested_target.is_none() {
        return Err(SdkError::handler(
            "empty_request",
            "thermostat@1 request must include mode and/or target_celsius",
        ));
    }

    let effective_mode = requested_mode.or(spec.cached_thermostat_mode);
    let mut commands = Vec::new();
    if let Some(mode) = requested_mode {
        commands.push(NodeCommand::write(
            endpoint,
            &ThermostatAttribute::SystemMode(mode),
        ));
    }
    if let Some((temp, _)) = requested_target {
        let attr = if matches!(
            effective_mode,
            Some(SystemMode::Cool | SystemMode::Precooling)
        ) {
            ThermostatAttribute::OccupiedCoolingSetpoint(temp)
        } else {
            ThermostatAttribute::OccupiedHeatingSetpoint(temp)
        };
        commands.push(NodeCommand::write(endpoint, &attr));
    }

    let state = ThermostatState {
        mode: effective_mode.map(|m| system_mode_name(m).to_string()),
        target_celsius: requested_target
            .map(|(_, c)| c)
            .or(spec.cached_thermostat_heat_c)
            .or(spec.cached_thermostat_cool_c),
        current_celsius: spec.cached_thermostat_local_c,
        hvac_action: None,
    };

    Ok((commands, state))
}

// ---- Colour space helpers (CIE 1931 xy <-> HSV) -------------------------------------------

fn cie_xy_to_hsv(x: f64, y: f64) -> Option<(f64, f64)> {
    if !x.is_finite() || !y.is_finite() || y <= 1e-6 || x < 0.0 || x + y > 1.0 + 1e-6 {
        return None;
    }
    let big_y = 1.0;
    let big_x = (big_y / y) * x;
    let big_z = (big_y / y) * (1.0 - x - y).max(0.0);

    // Wide-gamut / sRGB D65 XYZ -> linear RGB matrix.
    let mut r = 3.2406 * big_x - 1.5372 * big_y - 0.4986 * big_z;
    let mut g = -0.9689 * big_x + 1.8758 * big_y + 0.0415 * big_z;
    let mut b = 0.0557 * big_x - 0.2040 * big_y + 1.0570 * big_z;
    r = r.max(0.0);
    g = g.max(0.0);
    b = b.max(0.0);
    let max_c = r.max(g).max(b);
    if max_c <= 1e-9 {
        return Some((0.0, 0.0));
    }
    let gamma = |u: f64| u.clamp(0.0, 1.0).powf(1.0 / 2.2);
    r = gamma(r / max_c);
    g = gamma(g / max_c);
    b = gamma(b / max_c);
    let min_c = r.min(g).min(b);
    let delta = 1.0 - min_c;
    let sat = delta.clamp(0.0, 1.0);
    let hue = if delta <= 1e-9 {
        0.0
    } else if (r - 1.0).abs() <= 1e-9 {
        60.0 * (((g - b) / delta).rem_euclid(6.0))
    } else if (g - 1.0).abs() <= 1e-9 {
        60.0 * (((b - r) / delta) + 2.0)
    } else {
        60.0 * (((r - g) / delta) + 4.0)
    };
    Some((hue.rem_euclid(360.0), sat))
}

fn hsv_to_cie_xy(hue_deg: f64, sat: f64) -> (f64, f64) {
    let h = hue_deg.rem_euclid(360.0) / 60.0;
    let s = sat.clamp(0.0, 1.0);
    let c = s;
    let x_tmp = c * (1.0 - ((h % 2.0) - 1.0).abs());
    let m = 1.0 - c;
    let (r, g, b) = if h < 1.0 {
        (c + m, x_tmp + m, m)
    } else if h < 2.0 {
        (x_tmp + m, c + m, m)
    } else if h < 3.0 {
        (m, c + m, x_tmp + m)
    } else if h < 4.0 {
        (m, x_tmp + m, c + m)
    } else if h < 5.0 {
        (x_tmp + m, m, c + m)
    } else {
        (c + m, m, x_tmp + m)
    };
    // Linearize approximate sRGB and convert to CIE XYZ (D65).
    let lin = |u: f64| u.powf(2.2);
    let (rl, gl, bl) = (lin(r), lin(g), lin(b));
    let big_x = 0.4124 * rl + 0.3576 * gl + 0.1805 * bl;
    let big_y = 0.2126 * rl + 0.7152 * gl + 0.0722 * bl;
    let big_z = 0.0193 * rl + 0.1192 * gl + 0.9505 * bl;
    let sum = big_x + big_y + big_z;
    if sum <= 1e-9 {
        (0.3127, 0.3290)
    } else {
        ((big_x / sum).clamp(0.0, 1.0), (big_y / sum).clamp(0.0, 1.0))
    }
}

/// Verifies at runtime (used in tests and startup sanity checks) that all Critical schema
/// descriptors from [`native_matter_schemas`] retain [`SafetyClass::Critical`].
pub fn assert_critical_safety_preserved() -> bool {
    let list = native_matter_schemas();
    let lock_ok = list
        .iter()
        .find(|s| s.name == schemas::lock())
        .is_some_and(|s| s.safety == SafetyClass::Critical);
    let cover_ok = list
        .iter()
        .find(|s| s.name == schemas::cover())
        .is_some_and(|s| s.safety == SafetyClass::Critical);
    lock_ok && cover_ok
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_matter::clusters::ClusterCommand;
    use totem_matter::tlv::TlvStructure;

    fn at(ep: u16, cluster: ClusterId, attr: AttributeId) -> ConcreteAttributePath {
        ConcreteAttributePath {
            endpoint: EndpointId::new(ep),
            cluster,
            attribute: attr,
        }
    }

    fn device_type_tlv(dt: u32) -> TlvValue {
        TlvValue::Structure(
            TlvStructure::new()
                .with_context(0, TlvValue::UInt(u64::from(dt)))
                .unwrap()
                .with_context(1, TlvValue::UInt(1))
                .unwrap(),
        )
    }

    #[test]
    fn critical_schemas_never_downgraded() {
        assert!(assert_critical_safety_preserved());
        assert!(is_critical_schema(&schemas::lock()));
        assert!(is_critical_schema(&schemas::cover()));
        assert!(!is_critical_schema(&schemas::switch()));
    }

    fn server_list_tlv(clusters: &[ClusterId]) -> TlvValue {
        TlvValue::Array(
            clusters
                .iter()
                .map(|c| TlvValue::UInt(u64::from(c.get())))
                .collect(),
        )
    }

    #[test]
    fn projects_all_standard_traits_and_critical_isolation() {
        let mut node = NodeProjectionState::new();

        // Ep 1: full color + CT + dimmable light.
        let _ = node.apply_report(
            at(1, descriptor::ID, descriptor::SERVER_LIST),
            server_list_tlv(&[
                on_off::ID,
                level_control::ID,
                color_control::ID,
                descriptor::ID,
            ]),
        );
        let _ = node.apply_report(
            at(1, color_control::ID, global::FEATURE_MAP),
            TlvValue::UInt(u64::from(
                FEATURE_HUE_SATURATION | FEATURE_COLOR_TEMPERATURE,
            )),
        );
        let d_on = node.apply_report(at(1, on_off::ID, on_off::ON_OFF), TlvValue::Bool(true));
        assert!(d_on.facts.iter().any(|(ep, s, v)| *ep == EndpointId::new(1)
            && *s == schemas::switch()
            && *v == json!({ "on": true })));

        let d_lvl = node.apply_report(
            at(1, level_control::ID, level_control::CURRENT_LEVEL),
            TlvValue::UInt(127),
        );
        assert!(d_lvl
            .facts
            .iter()
            .any(|(_, s, v)| *s == schemas::brightness() && *v == json!({ "level": 0.5 })));

        let d_ct = node.apply_report(
            at(
                1,
                color_control::ID,
                color_control::COLOR_TEMPERATURE_MIREDS,
            ),
            TlvValue::UInt(250),
        );
        assert!(d_ct
            .facts
            .iter()
            .any(|(_, s, v)| *s == schemas::color_temp()
                && v["kelvin"] == 4000
                && v["mireds"] == 250));

        let _ = node.apply_report(
            at(1, color_control::ID, color_control::CURRENT_HUE),
            TlvValue::UInt(127),
        );
        let d_col = node.apply_report(
            at(1, color_control::ID, color_control::CURRENT_SATURATION),
            TlvValue::UInt(254),
        );
        assert!(d_col.facts.iter().any(|(_, s, v)| {
            *s == schemas::color()
                && (v["hue"].as_f64().unwrap() - 180.0).abs() < 0.1
                && (v["saturation"].as_f64().unwrap() - 1.0).abs() < 0.01
        }));

        // Ep 2: DoorLock with OnOff also present -> MUST accept ONLY lock@1!
        let _ = node.apply_report(
            at(2, descriptor::ID, descriptor::SERVER_LIST),
            TlvValue::Array(vec![
                TlvValue::UInt(u64::from(door_lock::ID.get())),
                TlvValue::UInt(u64::from(on_off::ID.get())),
            ]),
        );
        let d_lock = node.apply_report(
            at(2, door_lock::ID, door_lock::LOCK_STATE),
            TlvValue::UInt(1),
        );
        assert!(d_lock
            .facts
            .iter()
            .any(|(_, s, v)| *s == schemas::lock()
                && *v == json!({ "locked": true, "state": "locked" })));
        let lock_spec = node.project_endpoint(EndpointId::new(2)).unwrap();
        assert_eq!(lock_spec.accepted, vec![schemas::lock()]);
        assert!(lock_spec
            .check_actuation_allowed(&schemas::switch())
            .is_err());
        assert!(lock_spec.check_actuation_allowed(&schemas::lock()).is_ok());

        // Ep 3: WindowCovering (Critical) with OnOff also present -> MUST accept ONLY cover@1!
        let _ = node.apply_report(
            at(3, descriptor::ID, descriptor::SERVER_LIST),
            TlvValue::Array(vec![
                TlvValue::UInt(u64::from(window_covering::ID.get())),
                TlvValue::UInt(u64::from(on_off::ID.get())),
            ]),
        );
        let d_cov = node.apply_report(
            at(
                3,
                window_covering::ID,
                window_covering::CURRENT_POSITION_LIFT_PERCENT_100THS,
            ),
            TlvValue::UInt(2500),
        );
        assert!(d_cov.facts.iter().any(|(_, s, v)| *s == schemas::cover()
            && v["position"] == 0.75
            && v["state"] == "open"));
        let cover_spec = node.project_endpoint(EndpointId::new(3)).unwrap();
        assert_eq!(cover_spec.accepted, vec![schemas::cover()]);
        assert!(cover_spec
            .check_actuation_allowed(&schemas::switch())
            .is_err());

        // Ep 4: Thermostat + Temperature + Humidity + Occupancy + Battery
        let _ = node.apply_report(
            at(4, descriptor::ID, descriptor::SERVER_LIST),
            server_list_tlv(&[
                thermostat::ID,
                temperature_measurement::ID,
                relative_humidity_measurement::ID,
                occupancy_sensing::ID,
                power_source::ID,
                descriptor::ID,
            ]),
        );
        let _ = node.apply_report(
            at(4, thermostat::ID, thermostat::SYSTEM_MODE),
            TlvValue::UInt(4), // Heat
        );
        let _ = node.apply_report(
            at(4, thermostat::ID, thermostat::OCCUPIED_HEATING_SETPOINT),
            TlvValue::Int(2150),
        );
        let d_th = node.apply_report(
            at(4, thermostat::ID, thermostat::LOCAL_TEMPERATURE),
            TlvValue::Int(2000),
        );
        assert!(d_th
            .facts
            .iter()
            .any(|(_, s, v)| *s == schemas::thermostat()
                && v["mode"] == "heat"
                && v["target_celsius"] == 21.5
                && v["current_celsius"] == 20.0));

        let d_temp = node.apply_report(
            at(
                4,
                temperature_measurement::ID,
                temperature_measurement::MEASURED_VALUE,
            ),
            TlvValue::Int(2234),
        );
        assert!(d_temp
            .facts
            .iter()
            .any(|(_, s, v)| *s == schemas::temperature() && v["celsius"] == 22.34));

        let d_hum = node.apply_report(
            at(
                4,
                relative_humidity_measurement::ID,
                relative_humidity_measurement::MEASURED_VALUE,
            ),
            TlvValue::UInt(4850),
        );
        assert!(d_hum
            .facts
            .iter()
            .any(|(_, s, v)| *s == schemas::humidity() && v["percent"] == 48.5));

        let d_occ = node.apply_report(
            at(4, occupancy_sensing::ID, occupancy_sensing::OCCUPANCY),
            TlvValue::UInt(1),
        );
        assert!(d_occ
            .facts
            .iter()
            .any(|(_, s, v)| *s == schemas::occupancy() && v["occupied"] == true));

        let d_bat = node.apply_report(
            at(4, power_source::ID, power_source::BAT_PERCENT_REMAINING),
            TlvValue::UInt(150),
        );
        assert!(d_bat
            .facts
            .iter()
            .any(|(_, s, v)| *s == schemas::battery() && v["level"] == 75.0));

        // Ep 5: Contact Sensor (BooleanState + Contact Sensor device type)
        let _ = node.apply_report(
            at(5, descriptor::ID, descriptor::SERVER_LIST),
            server_list_tlv(&[boolean_state::ID, descriptor::ID]),
        );
        // Must wait for DeviceTypeList before mounting BooleanState.
        assert!(node.project_endpoint(EndpointId::new(5)).is_none());
        let _ = node.apply_report(
            at(5, descriptor::ID, descriptor::DEVICE_TYPE_LIST),
            TlvValue::Array(vec![device_type_tlv(DEVICE_TYPE_CONTACT_SENSOR)]),
        );
        let d_contact = node.apply_report(
            at(5, boolean_state::ID, boolean_state::STATE_VALUE),
            TlvValue::Bool(false),
        );
        assert!(d_contact
            .facts
            .iter()
            .any(|(_, s, v)| *s == schemas::contact()
                && *v == json!({ "open": true, "contact": false })));

        // Ep 6: BooleanState with unknown device type -> mounts nothing (fail-closed)
        let _ = node.apply_report(
            at(6, descriptor::ID, descriptor::SERVER_LIST),
            server_list_tlv(&[boolean_state::ID, descriptor::ID]),
        );
        let _ = node.apply_report(
            at(6, descriptor::ID, descriptor::DEVICE_TYPE_LIST),
            TlvValue::Array(vec![device_type_tlv(0x00FF)]),
        );
        let _ = node.apply_report(
            at(6, boolean_state::ID, boolean_state::STATE_VALUE),
            TlvValue::Bool(true),
        );
        assert!(node.project_endpoint(EndpointId::new(6)).is_none());
    }

    #[test]
    fn defers_mount_until_descriptor_and_batches_multi_cluster_priming() {
        let mut node = NodeProjectionState::new();

        // OnOff arriving BEFORE Descriptor on a DoorLock endpoint must neither mount nor emit switch@1.
        let early_on_off =
            node.apply_report(at(2, on_off::ID, on_off::ON_OFF), TlvValue::Bool(true));
        assert!(early_on_off.mounts.is_empty());
        assert!(early_on_off.facts.is_empty());
        assert!(node.project_endpoint(EndpointId::new(2)).is_none());

        let rest = node.apply_reports([
            (
                at(2, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[on_off::ID, descriptor::ID, door_lock::ID]),
            ),
            (
                at(2, door_lock::ID, door_lock::LOCK_STATE),
                TlvValue::UInt(1),
            ),
        ]);
        assert_eq!(rest.mounts.len(), 1);
        assert_eq!(rest.mounts[0].accepted, vec![schemas::lock()]);
        assert!(!rest.mounts[0].emitted.contains(&schemas::switch()));
        assert!(rest.facts.iter().all(|(_, s, _)| *s != schemas::switch()));
        assert!(rest.facts.iter().any(|(_, s, _)| *s == schemas::lock()));

        // Multi-cluster light priming in cluster-ID order via apply_reports mounts once with all traits.
        let light_delta = node.apply_reports([
            (at(1, on_off::ID, on_off::ON_OFF), TlvValue::Bool(false)),
            (
                at(1, level_control::ID, level_control::CURRENT_LEVEL),
                TlvValue::UInt(127),
            ),
            (
                at(1, descriptor::ID, descriptor::DEVICE_TYPE_LIST),
                TlvValue::Array(vec![device_type_tlv(0x010D)]),
            ),
            (
                at(1, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[
                    on_off::ID,
                    level_control::ID,
                    descriptor::ID,
                    color_control::ID,
                ]),
            ),
            (
                at(1, color_control::ID, color_control::CURRENT_HUE),
                TlvValue::UInt(0),
            ),
            (
                at(1, color_control::ID, color_control::CURRENT_SATURATION),
                TlvValue::UInt(0),
            ),
            (
                at(
                    1,
                    color_control::ID,
                    color_control::COLOR_TEMPERATURE_MIREDS,
                ),
                TlvValue::UInt(370),
            ),
            (
                at(1, color_control::ID, color_control::COLOR_MODE),
                TlvValue::UInt(2),
            ),
        ]);
        assert_eq!(light_delta.mounts.len(), 1);
        let mount = &light_delta.mounts[0];
        for expected in [
            schemas::switch(),
            schemas::brightness(),
            schemas::color_temp(),
            schemas::color(),
        ] {
            assert!(
                mount.emitted.contains(&expected),
                "missing emitted schema {expected}"
            );
            assert!(
                mount.accepted.contains(&expected),
                "missing accepted schema {expected}"
            );
        }
    }

    #[test]
    fn bridged_child_endpoints_inherit_parent_and_bridged_availability() {
        let mut node = NodeProjectionState::new();

        // Ep 1 is an Aggregator / Bridged Node with PartsList = [2].
        let _ = node.apply_report(
            at(1, descriptor::ID, descriptor::DEVICE_TYPE_LIST),
            TlvValue::Array(vec![device_type_tlv(DEVICE_TYPE_BRIDGED_NODE)]),
        );
        let _ = node.apply_report(
            at(1, descriptor::ID, descriptor::PARTS_LIST),
            TlvValue::Array(vec![TlvValue::UInt(2)]),
        );
        let _ = node.apply_report(
            at(2, descriptor::ID, descriptor::SERVER_LIST),
            server_list_tlv(&[
                on_off::ID,
                descriptor::ID,
                bridged_device_basic_information::ID,
            ]),
        );
        let _ = node.apply_report(
            at(
                2,
                bridged_device_basic_information::ID,
                bridged_device_basic_information::NODE_LABEL,
            ),
            TlvValue::Utf8("Porch Lamp".to_string()),
        );
        let _ = node.apply_report(at(2, on_off::ID, on_off::ON_OFF), TlvValue::Bool(false));

        let child = node.project_endpoint(EndpointId::new(2)).unwrap();
        assert!(child.bridged);
        assert_eq!(child.parent_endpoint, Some(EndpointId::new(1)));
        assert_eq!(child.name.as_deref(), Some("Porch Lamp"));
        assert!(child.available);

        // Parent bridged node goes unreachable -> child availability becomes down.
        let delta = node.apply_report(
            at(
                1,
                bridged_device_basic_information::ID,
                bridged_device_basic_information::REACHABLE,
            ),
            TlvValue::Bool(false),
        );
        assert!(delta.facts.iter().any(|(ep, s, v)| {
            *ep == EndpointId::new(2)
                && *s == schemas::availability()
                && *v == json!({ "status": "down" })
        }));
        assert!(!node.project_endpoint(EndpointId::new(2)).unwrap().available);
    }

    #[test]
    fn lock_command_is_always_timed_and_rejects_contradictory_state() {
        let ep = EndpointId::new(2);
        let (cmd, ack) = lock_request_to_command(ep, &LockState::unlocked()).unwrap();
        assert!(!ack.locked);
        assert!(matches!(cmd, NodeCommand::Invoke { timed: true, .. }));

        let bad = LockState {
            locked: true,
            state: Some("unlocked".to_string()),
        };
        assert!(lock_request_to_command(ep, &bad).is_err());
    }

    #[test]
    fn cover_position_inverts_matter_hundredths_cleanly() {
        let ep = EndpointId::new(3);
        let (cmds, _) = cover_request_to_commands(
            ep,
            &CoverState {
                position: Some(0.25),
                ..CoverState::default()
            },
        )
        .unwrap();
        assert_eq!(cmds.len(), 1);
        let NodeCommand::Invoke { command, .. } = &cmds[0] else {
            panic!("expected Invoke");
        };
        let decoded = GoToLiftPercentage::from_command_data(command).unwrap();
        assert_eq!(decoded.lift_percent_100ths.get(), 7500);
    }

    #[test]
    fn publishes_name_fact_from_basic_information_and_preserves_unicode() {
        use totem_adapter_sdk::names;

        let mut node = NodeProjectionState::new();
        let d1 = node.apply_reports([
            (
                at(0, basic_information::ID, basic_information::PRODUCT_NAME),
                TlvValue::Utf8("Smart Thermostat".to_string()),
            ),
            (
                at(1, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[thermostat::ID, descriptor::ID]),
            ),
            (
                at(1, thermostat::ID, thermostat::LOCAL_TEMPERATURE),
                TlvValue::Int(2100),
            ),
        ]);
        assert!(
            d1.mounts[0].emitted.contains(&names::name()),
            "mounted endpoint must declare name@1 in emitted schemas"
        );
        assert!(
            d1.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(1)
                    && *s == names::name()
                    && *v == json!({ "name": "Smart Thermostat" })
            }),
            "expected ProductName fallback name@1 fact, got {:?}",
            d1.facts
        );

        // Non-empty NodeLabel with Unicode takes precedence over ProductName and re-emits name@1.
        let d2 = node.apply_report(
            at(0, basic_information::ID, basic_information::NODE_LABEL),
            TlvValue::Utf8("Wohnzimmer Heizkörper".to_string()),
        );
        assert!(
            d2.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(1)
                    && *s == names::name()
                    && *v == json!({ "name": "Wohnzimmer Heizkörper" })
            }),
            "expected Unicode NodeLabel name@1 fact, got {:?}",
            d2.facts
        );
    }

    #[test]
    fn publishes_name_fact_from_bridged_device_basic_information_with_unicode() {
        use totem_adapter_sdk::names;

        let mut node = NodeProjectionState::new();
        let d1 = node.apply_reports([
            (
                at(0, basic_information::ID, basic_information::NODE_LABEL),
                TlvValue::Utf8("Bridge Hub".to_string()),
            ),
            (
                at(1, descriptor::ID, descriptor::DEVICE_TYPE_LIST),
                TlvValue::Array(vec![device_type_tlv(DEVICE_TYPE_BRIDGED_NODE)]),
            ),
            (
                at(1, descriptor::ID, descriptor::PARTS_LIST),
                TlvValue::Array(vec![TlvValue::UInt(2)]),
            ),
            (
                at(2, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[
                    on_off::ID,
                    descriptor::ID,
                    bridged_device_basic_information::ID,
                ]),
            ),
            (
                at(
                    2,
                    bridged_device_basic_information::ID,
                    bridged_device_basic_information::PRODUCT_NAME,
                ),
                TlvValue::Utf8("Café Lamp".to_string()),
            ),
            (at(2, on_off::ID, on_off::ON_OFF), TlvValue::Bool(true)),
        ]);
        assert!(
            d1.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(2)
                    && *s == names::name()
                    && *v == json!({ "name": "Café Lamp" })
            }),
            "expected bridged ProductName name@1 fact, got {:?}",
            d1.facts
        );

        let d2 = node.apply_report(
            at(
                2,
                bridged_device_basic_information::ID,
                bridged_device_basic_information::NODE_LABEL,
            ),
            TlvValue::Utf8("寝室のライト".to_string()),
        );
        assert!(
            d2.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(2)
                    && *s == names::name()
                    && *v == json!({ "name": "寝室のライト" })
            }),
            "expected bridged Unicode NodeLabel name@1 fact, got {:?}",
            d2.facts
        );
    }

    #[test]
    fn projects_endpoint_zero_power_source_battery_percent_and_updates() {
        let mut node = NodeProjectionState::new();
        let d1 = node.apply_reports([
            (
                at(0, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[descriptor::ID, basic_information::ID, power_source::ID]),
            ),
            (
                at(0, power_source::ID, power_source::BAT_PERCENT_REMAINING),
                TlvValue::UInt(170), // 85.0%
            ),
            (
                at(1, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[thermostat::ID, descriptor::ID]),
            ),
            (
                at(1, thermostat::ID, thermostat::LOCAL_TEMPERATURE),
                TlvValue::Int(2050),
            ),
        ]);
        assert_eq!(d1.mounts.len(), 1);
        assert!(
            d1.mounts[0].emitted.contains(&schemas::battery()),
            "Ep 1 must inherit battery@1 from root Ep 0 PowerSource"
        );
        assert!(
            d1.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(1)
                    && *s == schemas::battery()
                    && v["level"] == json!(85.0)
                    && v["percent"] == json!(85.0)
            }),
            "expected Ep 1 battery@1 85.0%, got {:?}",
            d1.facts
        );

        // Later update on Ep 0 propagates a fresh battery@1 Fact onto Ep 1.
        let d2 = node.apply_report(
            at(0, power_source::ID, power_source::BAT_PERCENT_REMAINING),
            TlvValue::UInt(120), // 60.0%
        );
        assert!(
            d2.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(1)
                    && *s == schemas::battery()
                    && v["level"] == json!(60.0)
                    && v["percent"] == json!(60.0)
            }),
            "expected updated Ep 1 battery@1 60.0%, got {:?}",
            d2.facts
        );
    }

    #[test]
    fn projects_endpoint_zero_bat_charge_level_fallback_without_percent() {
        let mut node = NodeProjectionState::new();
        // Ep 1 mounts first, then Ep 0 reports BatChargeLevel = Ok without BatPercentRemaining.
        let _ = node.apply_reports([
            (
                at(1, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[thermostat::ID, descriptor::ID]),
            ),
            (
                at(1, thermostat::ID, thermostat::LOCAL_TEMPERATURE),
                TlvValue::Int(2100),
            ),
        ]);
        assert!(
            !node
                .project_endpoint(EndpointId::new(1))
                .unwrap()
                .emitted
                .contains(&schemas::battery())
        );

        let d_ok = node.apply_reports([
            (
                at(0, power_source::ID, power_source::BAT_PERCENT_REMAINING),
                TlvValue::Null,
            ),
            (
                at(0, power_source::ID, power_source::BAT_CHARGE_LEVEL),
                TlvValue::UInt(0), // Ok
            ),
        ]);
        assert!(
            d_ok.mounts.iter().any(|m| {
                m.endpoint_id == EndpointId::new(1) && m.emitted.contains(&schemas::battery())
            }),
            "Ep 1 must refresh mount to advertise battery@1 once Ep 0 reports BatChargeLevel"
        );
        assert!(
            d_ok.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(1)
                    && *s == schemas::battery()
                    && v["low"] == json!(false)
                    && v["level"] == json!(100.0)
                    && v["percent"] == json!(100.0)
            }),
            "expected BatChargeLevel::Ok fallback, got {:?}",
            d_ok.facts
        );

        let d_warn = node.apply_report(
            at(0, power_source::ID, power_source::BAT_CHARGE_LEVEL),
            TlvValue::UInt(1), // Warning
        );
        assert!(
            d_warn.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(1)
                    && *s == schemas::battery()
                    && v["low"] == json!(true)
                    && v["level"] == json!(20.0)
            }),
            "expected BatChargeLevel::Warning fallback, got {:?}",
            d_warn.facts
        );

        let d_crit = node.apply_report(
            at(0, power_source::ID, power_source::BAT_CHARGE_LEVEL),
            TlvValue::UInt(2), // Critical
        );
        assert!(
            d_crit.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(1)
                    && *s == schemas::battery()
                    && v["low"] == json!(true)
                    && v["level"] == json!(5.0)
            }),
            "expected BatChargeLevel::Critical fallback, got {:?}",
            d_crit.facts
        );

        // When exact BatPercentRemaining arrives later, it takes precedence over fallback.
        let d_exact = node.apply_report(
            at(0, power_source::ID, power_source::BAT_PERCENT_REMAINING),
            TlvValue::UInt(150), // 75.0%
        );
        assert!(
            d_exact.facts.iter().any(|(ep, s, v)| {
                *ep == EndpointId::new(1)
                    && *s == schemas::battery()
                    && v["level"] == json!(75.0)
                    && v["percent"] == json!(75.0)
                    && v["low"] == json!(true)
            }),
            "expected exact BatPercentRemaining 75.0%, got {:?}",
            d_exact.facts
        );
    }

    #[test]
    fn endpoint_zero_battery_respects_bridged_isolation_and_critical_lock_rules() {
        let mut node = NodeProjectionState::new();
        let d = node.apply_reports([
            (
                at(0, power_source::ID, power_source::BAT_PERCENT_REMAINING),
                TlvValue::UInt(180), // 90%
            ),
            // Ep 1: direct DoorLock (no local PowerSource) -> inherits Ep 0 battery, keeps Critical isolation.
            (
                at(1, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[door_lock::ID, on_off::ID, descriptor::ID]),
            ),
            (
                at(1, door_lock::ID, door_lock::LOCK_STATE),
                TlvValue::UInt(1),
            ),
            // Ep 2: BridgedNode container -> Ep 3 bridged child must NOT inherit Ep 0 battery.
            (
                at(2, descriptor::ID, descriptor::DEVICE_TYPE_LIST),
                TlvValue::Array(vec![device_type_tlv(DEVICE_TYPE_BRIDGED_NODE)]),
            ),
            (
                at(2, descriptor::ID, descriptor::PARTS_LIST),
                TlvValue::Array(vec![TlvValue::UInt(3)]),
            ),
            (
                at(3, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[on_off::ID, descriptor::ID]),
            ),
            (at(3, on_off::ID, on_off::ON_OFF), TlvValue::Bool(false)),
        ]);

        let lock_spec = node.project_endpoint(EndpointId::new(1)).unwrap();
        assert!(lock_spec.emitted.contains(&schemas::lock()));
        assert!(lock_spec.emitted.contains(&schemas::battery()));
        assert_eq!(lock_spec.accepted, vec![schemas::lock()]);
        assert!(d.facts.iter().any(|(ep, s, v)| {
            *ep == EndpointId::new(1) && *s == schemas::battery() && v["level"] == json!(90.0)
        }));

        let bridged_spec = node.project_endpoint(EndpointId::new(3)).unwrap();
        assert!(bridged_spec.bridged);
        assert!(
            !bridged_spec.emitted.contains(&schemas::battery()),
            "bridged child must not inherit bridge's Ep 0 battery"
        );
    }

    #[test]
    fn native_matter_schemas_registers_sdk_identify_request_schema() {
        let list = native_matter_schemas();
        let expected = schemas::identify_request_schema();
        let registered = list
            .iter()
            .find(|s| s.name == schemas::identify_request())
            .expect("native_matter_schemas must include identify.request@1");
        assert_eq!(registered, &expected);
        assert_eq!(registered.safety, SafetyClass::Standard);
        assert!(!registered.retained);
    }

    #[test]
    fn projects_identify_request_on_endpoints_and_root_endpoint_zero() {
        use totem_matter::clusters::identify;

        let mut node = NodeProjectionState::new();
        let _ = node.apply_reports([
            // Ep 1: light with local Identify cluster 0x0003.
            (
                at(1, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[identify::ID, on_off::ID, descriptor::ID]),
            ),
            (at(1, on_off::ID, on_off::ON_OFF), TlvValue::Bool(true)),
            // Ep 2: temperature sensor with local Identify cluster 0x0003.
            (
                at(2, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[identify::ID, temperature_measurement::ID, descriptor::ID]),
            ),
            (
                at(
                    2,
                    temperature_measurement::ID,
                    temperature_measurement::MEASURED_VALUE,
                ),
                TlvValue::Int(2100),
            ),
            // Ep 3: switch without Identify cluster.
            (
                at(3, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[on_off::ID, descriptor::ID]),
            ),
            (at(3, on_off::ID, on_off::ON_OFF), TlvValue::Bool(false)),
            // Ep 4: DoorLock with Identify + OnOff -> keeps Critical isolation against OnOff,
            // allows lock@1 and identify.request@1.
            (
                at(4, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[identify::ID, door_lock::ID, on_off::ID, descriptor::ID]),
            ),
            (
                at(4, door_lock::ID, door_lock::LOCK_STATE),
                TlvValue::UInt(1),
            ),
            // Ep 5: endpoint with ONLY Identify cluster and no functional cluster -> mounts nothing.
            (
                at(5, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[identify::ID, descriptor::ID]),
            ),
            // Ep 6: BridgedNode container -> Ep 7 bridged child without Identify.
            (
                at(6, descriptor::ID, descriptor::DEVICE_TYPE_LIST),
                TlvValue::Array(vec![device_type_tlv(DEVICE_TYPE_BRIDGED_NODE)]),
            ),
            (
                at(6, descriptor::ID, descriptor::PARTS_LIST),
                TlvValue::Array(vec![TlvValue::UInt(7), TlvValue::UInt(8)]),
            ),
            (
                at(7, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[on_off::ID, descriptor::ID]),
            ),
            (at(7, on_off::ID, on_off::ON_OFF), TlvValue::Bool(false)),
            // Ep 8: Bridged child with its own Identify cluster.
            (
                at(8, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[identify::ID, on_off::ID, descriptor::ID]),
            ),
            (at(8, on_off::ID, on_off::ON_OFF), TlvValue::Bool(true)),
        ]);

        let ep1 = node.project_endpoint(EndpointId::new(1)).unwrap();
        assert!(ep1.accepted.contains(&schemas::identify_request()));
        assert!(!ep1.emitted.contains(&schemas::identify_request()));
        assert_eq!(ep1.identify_endpoint, Some(EndpointId::new(1)));
        assert!(ep1
            .check_actuation_allowed(&schemas::identify_request())
            .is_ok());

        let ep2 = node.project_endpoint(EndpointId::new(2)).unwrap();
        assert_eq!(ep2.accepted, vec![schemas::identify_request()]);
        assert_eq!(ep2.identify_endpoint, Some(EndpointId::new(2)));

        let ep3 = node.project_endpoint(EndpointId::new(3)).unwrap();
        assert!(!ep3.accepted.contains(&schemas::identify_request()));
        assert_eq!(ep3.identify_endpoint, None);
        assert!(ep3
            .check_actuation_allowed(&schemas::identify_request())
            .is_err());

        let ep4 = node.project_endpoint(EndpointId::new(4)).unwrap();
        assert!(ep4.accepted.contains(&schemas::lock()));
        assert!(ep4.accepted.contains(&schemas::identify_request()));
        assert!(!ep4.accepted.contains(&schemas::switch()));
        assert!(!ep4.emitted.contains(&schemas::switch()));
        assert_eq!(ep4.identify_endpoint, Some(EndpointId::new(4)));
        assert!(ep4.check_actuation_allowed(&schemas::switch()).is_err());
        assert!(ep4.check_actuation_allowed(&schemas::lock()).is_ok());
        assert!(ep4
            .check_actuation_allowed(&schemas::identify_request())
            .is_ok());

        assert!(
            node.project_endpoint(EndpointId::new(5)).is_none(),
            "endpoint with only Identify cluster must not mount a phantom Thing"
        );

        let ep7 = node.project_endpoint(EndpointId::new(7)).unwrap();
        assert!(ep7.bridged);
        assert!(!ep7.accepted.contains(&schemas::identify_request()));
        assert_eq!(ep7.identify_endpoint, None);

        let ep8 = node.project_endpoint(EndpointId::new(8)).unwrap();
        assert!(ep8.bridged);
        assert!(ep8.accepted.contains(&schemas::identify_request()));
        assert_eq!(ep8.identify_endpoint, Some(EndpointId::new(8)));

        // When root endpoint 0 exposes Identify (0x0003), non-bridged ep 3 inherits ep 0,
        // ep 1 keeps its own ep 1 target, and bridged ep 7 still does NOT inherit ep 0.
        let root_delta = node.apply_report(
            at(0, descriptor::ID, descriptor::SERVER_LIST),
            server_list_tlv(&[descriptor::ID, basic_information::ID, identify::ID]),
        );
        assert!(
            root_delta
                .mounts
                .iter()
                .any(|m| m.endpoint_id == EndpointId::new(3)
                    && m.accepted.contains(&schemas::identify_request())),
            "ep 3 should refresh mount when root ep 0 advertises Identify"
        );
        let ep3_after = node.project_endpoint(EndpointId::new(3)).unwrap();
        assert!(ep3_after.accepted.contains(&schemas::identify_request()));
        assert_eq!(ep3_after.identify_endpoint, Some(EndpointId::new(0)));

        let ep1_after = node.project_endpoint(EndpointId::new(1)).unwrap();
        assert_eq!(ep1_after.identify_endpoint, Some(EndpointId::new(1)));

        let ep7_after = node.project_endpoint(EndpointId::new(7)).unwrap();
        assert!(!ep7_after.accepted.contains(&schemas::identify_request()));
        assert_eq!(ep7_after.identify_endpoint, None);
    }

    #[test]
    fn identify_request_to_command_validates_bounds_and_encodes_identify_cluster() {
        use totem_matter::clusters::identify;

        let ep = EndpointId::new(1);

        let (default_cmd, default_ack) = identify_request_to_command(ep, &json!({})).unwrap();
        assert_eq!(default_ack.duration_s.seconds(), 10);
        let NodeCommand::Invoke { command, timed } = default_cmd else {
            panic!("expected Invoke");
        };
        assert_eq!(command.path.endpoint, ep);
        assert!(!timed);
        assert_eq!(command.path.cluster, identify::ID);
        assert_eq!(command.path.command, identify::Identify::COMMAND);
        let decoded = identify::Identify::from_command_data(&command).unwrap();
        assert_eq!(decoded.identify_time, 10);

        for secs in [1u16, 15, 60] {
            let (cmd, ack) =
                identify_request_to_command(ep, &json!({ "duration_s": secs })).unwrap();
            assert_eq!(ack.duration_s.seconds(), secs);
            let NodeCommand::Invoke { command, .. } = cmd else {
                panic!("expected Invoke");
            };
            let decoded = identify::Identify::from_command_data(&command).unwrap();
            assert_eq!(decoded.identify_time, secs);
        }

        for bad in [
            json!(null),
            json!([]),
            json!({ "duration_s": 0 }),
            json!({ "duration_s": 61 }),
            json!({ "duration_s": -1 }),
            json!({ "duration_s": 10.5 }),
            json!({ "duration_s": "10" }),
            json!({ "duration_s": true }),
        ] {
            let err = identify_request_to_command(ep, &bad).unwrap_err();
            assert_eq!(err.error_code(), "invalid_duration", "for payload {bad}");
        }
    }

    #[test]
    fn color_request_to_command_accepts_rgb_and_falls_back_to_xy_via_capabilities_for_ff6a00() {
        let ep = EndpointId::new(1);

        // 1. HS-capable bulb accepting { r: 255, g: 106, b: 0 } (#FF6A00).
        let mut hs_node = NodeProjectionState::new();
        hs_node.apply_reports([
            (
                at(1, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[on_off::ID, level_control::ID, color_control::ID]),
            ),
            (
                at(1, color_control::ID, global::FEATURE_MAP),
                TlvValue::UInt(u64::from(FEATURE_HUE_SATURATION | FEATURE_XY)),
            ),
        ]);
        let hs_spec = hs_node.project_endpoint(ep).unwrap();
        let rgb_desired = ColorState {
            hue: None,
            saturation: None,
            r: Some(255),
            g: Some(106),
            b: Some(0),
        };
        let (cmd, confirmed) = color_request_to_command(ep, &rgb_desired, &hs_spec).unwrap();
        assert!((confirmed.hue.unwrap() - 24.94).abs() < 0.05, "{confirmed:?}");
        assert!((confirmed.saturation.unwrap() - 1.0).abs() < 0.01, "{confirmed:?}");
        let NodeCommand::Invoke { command, .. } = cmd else {
            panic!("expected Invoke");
        };
        assert_eq!(command.path.cluster, color_control::ID);
        assert_eq!(command.path.command, MoveToHueAndSaturation::COMMAND);

        // 2. XY-only bulb advertising capabilities via COLOR_CAPABILITIES (no FEATURE_MAP).
        let mut xy_node = NodeProjectionState::new();
        xy_node.apply_reports([
            (
                at(1, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[on_off::ID, color_control::ID]),
            ),
            (
                at(1, color_control::ID, color_control::COLOR_CAPABILITIES),
                TlvValue::UInt(u64::from(FEATURE_XY)),
            ),
        ]);
        let xy_spec = xy_node.project_endpoint(ep).unwrap();
        assert!(xy_spec.accepted.contains(&schemas::color()));
        let (xy_cmd, xy_confirmed) = color_request_to_command(ep, &rgb_desired, &xy_spec).unwrap();
        assert!((xy_confirmed.hue.unwrap() - 24.94).abs() < 0.05);
        let NodeCommand::Invoke { command: xy_c, .. } = xy_cmd else {
            panic!("expected Invoke");
        };
        assert_eq!(xy_c.path.cluster, color_control::ID);
        assert_eq!(xy_c.path.command, MoveToColor::COMMAND);

        // 3. CIE XY round-trip for #FF6A00 must not shift hue by ~16 degrees due to missing gamma.
        let (x, y) = hsv_to_cie_xy(24.94, 1.0);
        let (back_h, back_s) = cie_xy_to_hsv(x, y).expect("valid xy");
        assert!(
            (back_h - 24.94).abs() < 1.0,
            "expected hue near 24.94, got {back_h} (x={x}, y={y})"
        );
        assert!(
            (back_s - 1.0).abs() < 0.05,
            "expected saturation near 1.0, got {back_s}"
        );

        // 4. Incomplete RGB triple is rejected cleanly.
        let partial_rgb = ColorState {
            hue: None,
            saturation: None,
            r: Some(255),
            g: Some(106),
            b: None,
        };
        assert!(color_request_to_command(ep, &partial_rgb, &hs_spec).is_err());
    }
}

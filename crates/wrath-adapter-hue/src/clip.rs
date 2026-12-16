//! Clean-room Philips Hue CLIP v2 wire types and unit conversions.
//!
//! Models the public Signify Hue CLIP v2 local HTTPS REST (`/clip/v2/resource/*`)
//! and Server-Sent Events (`/eventstream/clip/v2`) schemas without copying any
//! third-party source code.

use serde::{Deserialize, Serialize};
use wrath_adapter_sdk::{BrightnessState, ColorTempState, SdkError, SdkResult, SwitchState};

/// Default minimum mirek value for Philips Hue color-temperature lights (~6535 K).
pub const DEFAULT_MIREK_MIN: u32 = 153;
/// Default maximum mirek value for Philips Hue color-temperature lights (2000 K).
pub const DEFAULT_MIREK_MAX: u32 = 500;

/// Minimum Kelvin accepted by Wrath's `color_temp@1` schema.
pub const SCHEMA_KELVIN_MIN: u32 = 1_000;
/// Maximum Kelvin accepted by Wrath's `color_temp@1` schema.
pub const SCHEMA_KELVIN_MAX: u32 = 20_000;

/// Standard CLIP v2 REST envelope `{ "errors": [...], "data": [...] }`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipResponse<T> {
    #[serde(default)]
    pub errors: Vec<ClipError>,
    #[serde(default = "Vec::new")]
    pub data: Vec<T>,
}

impl<T> ClipResponse<T> {
    /// Converts any non-empty CLIP v2 `errors` array into a structured [`SdkError`].
    pub fn into_data(self) -> SdkResult<Vec<T>> {
        if !self.errors.is_empty() {
            let joined = self
                .errors
                .into_iter()
                .map(|e| e.description)
                .collect::<Vec<_>>()
                .join("; ");
            return Err(SdkError::handler("hue_bridge_error", joined));
        }
        Ok(self.data)
    }
}

/// CLIP v2 error item returned inside `errors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipError {
    pub description: String,
}

/// CLIP v2 resource identifier reference (`{ "rid": "...", "rtype": "..." }`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipResourceRef {
    pub rid: String,
    pub rtype: String,
}

/// Common CLIP v2 metadata block carrying human-readable resource names.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipMetadata {
    #[serde(default)]
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub archetype: Option<String>,
    /// Which button of a multi-button remote a CLIP v2 `button` resource is, counting from 1.
    #[serde(
        default,
        deserialize_with = "lenient",
        skip_serializing_if = "Option::is_none"
    )]
    pub control_id: Option<u32>,
}

/// CLIP v2 `on` capability/state block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipOn {
    pub on: bool,
}

/// CLIP v2 `dimming` state block (`brightness` in `0.0..=100.0`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ClipDimming {
    pub brightness: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_dim_level: Option<f64>,
}

/// CLIP v2 `dimming` control payload for `PUT` requests.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ClipDimmingUpdate {
    pub brightness: f64,
}

/// Advertised mirek range for a color-temperature capable bulb.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipMirekSchema {
    pub mirek_minimum: u32,
    pub mirek_maximum: u32,
}

impl Default for ClipMirekSchema {
    fn default() -> Self {
        Self {
            mirek_minimum: DEFAULT_MIREK_MIN,
            mirek_maximum: DEFAULT_MIREK_MAX,
        }
    }
}

/// CLIP v2 `color_temperature` state block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClipColorTemperature {
    #[serde(default)]
    pub mirek: Option<u32>,
    #[serde(default)]
    pub mirek_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mirek_schema: Option<ClipMirekSchema>,
}

impl ClipColorTemperature {
    /// Returns the active mirek value when present and marked valid (or validity omitted).
    pub fn active_mirek(&self) -> Option<u32> {
        if self.mirek_valid == Some(false) {
            return None;
        }
        self.mirek.filter(|&m| m > 0)
    }
}

/// CLIP v2 `color_temperature` control payload for `PUT` requests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipColorTempUpdate {
    pub mirek: u32,
}

/// CLIP v2 `light` resource returned by `GET /clip/v2/resource/light`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClipLight {
    pub id: String,
    #[serde(default)]
    pub owner: Option<ClipResourceRef>,
    #[serde(default)]
    pub metadata: ClipMetadata,
    #[serde(default)]
    pub on: Option<ClipOn>,
    #[serde(default)]
    pub dimming: Option<ClipDimming>,
    #[serde(default)]
    pub color_temperature: Option<ClipColorTemperature>,
    /// CIE `xy` colour and gamut, on colour-capable lights only.
    #[serde(default, deserialize_with = "lenient")]
    pub color: Option<ClipColor>,
}

/// CLIP v2 `room` resource returned by `GET /clip/v2/resource/room`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipRoom {
    pub id: String,
    #[serde(default)]
    pub metadata: ClipMetadata,
    #[serde(default)]
    pub children: Vec<ClipResourceRef>,
    #[serde(default)]
    pub services: Vec<ClipResourceRef>,
}

/// CLIP v2 `device` resource returned by `GET /clip/v2/resource/device`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipDevice {
    pub id: String,
    #[serde(default)]
    pub metadata: ClipMetadata,
    #[serde(default)]
    pub services: Vec<ClipResourceRef>,
}

/// CLIP v2 `alert` control payload for `PUT /clip/v2/resource/light/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipLightAlert {
    pub action: String,
}

/// Outbound CLIP v2 `PUT` payload for `/clip/v2/resource/light/{id}` and `grouped_light/{id}`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ClipLightUpdate {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub on: Option<ClipOn>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dimming: Option<ClipDimmingUpdate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color_temperature: Option<ClipColorTempUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<ClipColorUpdate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alert: Option<ClipLightAlert>,
}

impl ClipLightUpdate {
    pub fn switch(on: bool) -> Self {
        Self {
            on: Some(ClipOn { on }),
            ..Self::default()
        }
    }

    pub fn brightness(hue_brightness: f64) -> Self {
        Self {
            on: Some(ClipOn { on: hue_brightness > 0.0 }),
            dimming: (hue_brightness > 0.0).then_some(ClipDimmingUpdate {
                brightness: hue_brightness,
            }),
            ..Self::default()
        }
    }

    pub fn color_temp(mirek: u32) -> Self {
        Self {
            color_temperature: Some(ClipColorTempUpdate { mirek }),
            ..Self::default()
        }
    }

    /// `{"color":{"xy":{"x":..,"y":..}}}`.
    pub fn color_xy(x: f64, y: f64) -> Self {
        Self {
            color: Some(ClipColorUpdate {
                xy: ClipXy { x, y },
            }),
            ..Self::default()
        }
    }

    /// `{"alert":{"action":"breathe"}}`: fallback identify pulse on a light without a known device RID.
    pub fn alert_breathe() -> Self {
        Self {
            alert: Some(ClipLightAlert {
                action: "breathe".to_string(),
            }),
            ..Self::default()
        }
    }
}

/// CLIP v2 `identify` block of a device `PUT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipDeviceIdentify {
    pub action: String,
}

/// Outbound CLIP v2 `PUT /clip/v2/resource/device/{id}` identify payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipDeviceIdentifyUpdate {
    pub identify: ClipDeviceIdentify,
}

impl ClipDeviceIdentifyUpdate {
    /// `{"identify":{"action":"identify"}}`: official CLIP v2 device identify command.
    pub fn identify() -> Self {
        Self {
            identify: ClipDeviceIdentify {
                action: "identify".to_string(),
            },
        }
    }
}

/// Outbound CLIP v2 `PUT /clip/v2/resource/scene/{id}` payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipSceneUpdate {
    pub recall: ClipSceneRecall,
}

/// The `recall` block of a scene `PUT`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipSceneRecall {
    pub action: String,
}

impl ClipSceneUpdate {
    /// `{"recall":{"action":"active"}}`: recall the scene as saved.
    pub fn recall_active() -> Self {
        Self {
            recall: ClipSceneRecall {
                action: "active".to_string(),
            },
        }
    }
}

/// Single event container inside a CLIP v2 SSE `data:` JSON array.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClipEventContainer {
    #[serde(default)]
    pub id: Option<String>,
    #[serde(rename = "type")]
    pub event_type: String,
    #[serde(default)]
    pub data: Vec<ClipEventItem>,
}

/// Partial or full resource update item carried inside [`ClipEventContainer::data`].
///
/// The same shape reads one item of any `GET /clip/v2/resource/<type>` collection, so sensor,
/// button and scene discovery decode into it too. Every block added for those services is
/// read leniently: a malformed block reads as absent instead of failing the whole frame.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ClipEventItem {
    pub id: String,
    #[serde(rename = "type")]
    pub rtype: String,
    #[serde(default)]
    pub owner: Option<ClipResourceRef>,
    #[serde(default)]
    pub metadata: Option<ClipMetadata>,
    #[serde(default)]
    pub children: Vec<ClipResourceRef>,
    #[serde(default)]
    pub services: Vec<ClipResourceRef>,
    #[serde(default)]
    pub on: Option<ClipOn>,
    #[serde(default)]
    pub dimming: Option<ClipDimming>,
    #[serde(default)]
    pub color_temperature: Option<ClipColorTemperature>,
    /// `light` / `grouped_light` colour.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub color: Option<ClipColor>,
    /// `motion` service state.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub motion: Option<ClipMotion>,
    /// `temperature` service state.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub temperature: Option<ClipTemperature>,
    /// `light_level` service state (the CLIP v2 key is `light`).
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub light: Option<ClipLightLevel>,
    /// `device_power` service state.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub power_state: Option<ClipPowerState>,
    /// `button` service state.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub button: Option<ClipButton>,
    /// `contact` service state.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub contact_report: Option<ClipContactReport>,
    /// Scene state or Zigbee connectivity.
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub status: Option<ClipStatus>,
    /// `scene` group (the room or zone the scene belongs to).
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub group: Option<ClipResourceRef>,
}

impl ClipEventItem {
    /// Converts a CLIP v2 SSE `add` light item into a [`ClipLight`].
    pub fn into_clip_light(self) -> ClipLight {
        ClipLight {
            id: self.id,
            owner: self.owner,
            metadata: self.metadata.unwrap_or_default(),
            on: self.on,
            dimming: self.dimming,
            color_temperature: self.color_temperature,
            color: self.color,
        }
    }

    /// Converts a CLIP v2 SSE `add` room item into a [`ClipRoom`].
    pub fn into_clip_room(self) -> ClipRoom {
        ClipRoom {
            id: self.id,
            metadata: self.metadata.unwrap_or_default(),
            children: self.children,
            services: self.services,
        }
    }
}

/// A raw CIE 1931 `xy` point as a bridge sends it (not yet checked; see `crate::color::CieXy`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ClipXy {
    pub x: f64,
    pub y: f64,
}

/// A raw colour gamut triangle as a bridge sends it.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ClipGamut {
    pub red: ClipXy,
    pub green: ClipXy,
    pub blue: ClipXy,
}

/// CLIP v2 `color` block on a `light` or `grouped_light`.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
pub struct ClipColor {
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub xy: Option<ClipXy>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub gamut: Option<ClipGamut>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub gamut_type: Option<String>,
}

/// CLIP v2 `color` control payload for `PUT` requests.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ClipColorUpdate {
    pub xy: ClipXy,
}

/// CLIP v2 `motion` block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClipMotion {
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub motion: Option<bool>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub motion_valid: Option<bool>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub motion_report: Option<ClipMotionReport>,
}

/// CLIP v2 `motion_report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipMotionReport {
    pub motion: bool,
}

/// CLIP v2 `temperature` block (degrees Celsius).
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct ClipTemperature {
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub temperature: Option<f64>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub temperature_valid: Option<bool>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub temperature_report: Option<ClipTemperatureReport>,
}

/// CLIP v2 `temperature_report`.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct ClipTemperatureReport {
    pub temperature: f64,
}

/// CLIP v2 `light` block of a `light_level` service (`10000 * log10(lux) + 1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClipLightLevel {
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub light_level: Option<u32>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub light_level_valid: Option<bool>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub light_level_report: Option<ClipLightLevelReport>,
}

/// CLIP v2 `light_level_report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipLightLevelReport {
    pub light_level: u32,
}

/// CLIP v2 `power_state` block of a `device_power` service.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClipPowerState {
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub battery_state: Option<String>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub battery_level: Option<u32>,
}

/// CLIP v2 `button` block.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClipButton {
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub last_event: Option<String>,
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub button_report: Option<ClipButtonReport>,
}

/// CLIP v2 `button_report`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipButtonReport {
    pub event: String,
}

/// CLIP v2 `contact_report` of a `contact` service.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClipContactReport {
    pub state: String,
}

/// CLIP uses an object for scene status and a string for Zigbee status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum ClipStatus {
    Scene(ClipSceneStatus),
    Connectivity(String),
}

/// CLIP v2 scene `status`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ClipSceneStatus {
    #[serde(default, deserialize_with = "lenient", skip_serializing_if = "Option::is_none")]
    pub active: Option<String>,
}

/// One field value that either parsed or did not; the second arm swallows anything.
#[derive(Deserialize)]
#[serde(untagged)]
enum Lenient<T> {
    Valid(T),
    Invalid(serde::de::IgnoredAny),
}

/// Reads an optional block, treating a malformed one as absent.
///
/// A bridge is untrusted input: one bad sensor block must not cost every other update in the
/// same SSE frame, so a value of the wrong shape becomes `None` instead of an error.
fn lenient<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    let parsed = Option::<Lenient<T>>::deserialize(deserializer)?;
    Ok(match parsed {
        Some(Lenient::Valid(value)) => Some(value),
        Some(Lenient::Invalid(_)) | None => None,
    })
}

/// Converts Hue CLIP v2 brightness (`0.0..=100.0`) to normalized Wrath `brightness@1` (`0.0..=1.0`).
pub fn hue_brightness_to_level(brightness: f64) -> f64 {
    if !brightness.is_finite() {
        return 0.0;
    }
    ((brightness / 100.0).clamp(0.0, 1.0) * 10_000.0).round() / 10_000.0
}

/// Converts normalized Wrath `brightness@1` (`0.0..=1.0`) to Hue CLIP v2 brightness (`0.0..=100.0`).
pub fn level_to_hue_brightness(level: f64) -> SdkResult<f64> {
    if !level.is_finite() || !(0.0..=1.0).contains(&level) {
        return Err(SdkError::handler(
            "invalid_brightness",
            format!("brightness level {level} must be finite and within [0.0, 1.0]"),
        ));
    }
    // Preserve the distinction between off and a tiny positive level after rounding.
    Ok(if level == 0.0 { 0.0 } else { (level * 10_000.0).round().max(1.0) / 100.0 })
}

/// Converts Hue mirek (`1_000_000 / K`) to Kelvin clamped to Wrath's `color_temp@1` schema range.
pub fn mirek_to_kelvin(mirek: u32) -> u32 {
    if mirek == 0 {
        return SCHEMA_KELVIN_MAX;
    }
    let kelvin = (1_000_000.0 / f64::from(mirek)).round() as u32;
    kelvin.clamp(SCHEMA_KELVIN_MIN, SCHEMA_KELVIN_MAX)
}

/// Converts a requested [`ColorTempState`] into a clamped Hue mirek value and canonical response state.
pub fn color_temp_to_mirek(
    desired: &ColorTempState,
    bounds: ClipMirekSchema,
) -> SdkResult<(u32, ColorTempState)> {
    let raw_mirek = if let Some(m) = desired.mireds {
        if m == 0 {
            return Err(SdkError::handler(
                "invalid_color_temp",
                "mireds must be greater than 0",
            ));
        }
        m
    } else {
        if !(SCHEMA_KELVIN_MIN..=SCHEMA_KELVIN_MAX).contains(&desired.kelvin) {
            return Err(SdkError::handler(
                "invalid_color_temp",
                format!(
                    "kelvin {} must be within [{}, {}]",
                    desired.kelvin, SCHEMA_KELVIN_MIN, SCHEMA_KELVIN_MAX
                ),
            ));
        }
        (1_000_000.0 / f64::from(desired.kelvin)).round() as u32
    };

    // A bridge may advertise an inverted or degenerate mirek schema; normalise it to an
    // ordered, non-empty range before clamping so `clamp` can never see `lo > hi`.
    let lo = bounds.mirek_minimum.min(bounds.mirek_maximum).max(1);
    let hi = bounds.mirek_minimum.max(bounds.mirek_maximum).max(lo);
    let clamped = raw_mirek.clamp(lo, hi);
    let confirmed = ColorTempState {
        kelvin: mirek_to_kelvin(clamped),
        mireds: Some(clamped),
    };
    Ok((clamped, confirmed))
}

/// Builds a normalized [`ColorTempState`] from a Hue mirek reading.
pub fn mirek_to_color_temp_state(mirek: u32) -> ColorTempState {
    ColorTempState {
        kelvin: mirek_to_kelvin(mirek),
        mireds: Some(mirek),
    }
}

/// Extracts any normalized Wrath state payloads present on a CLIP v2 state snapshot or delta.
pub fn extract_state_facts(
    on: Option<ClipOn>,
    dimming: Option<ClipDimming>,
    color_temp: Option<ClipColorTemperature>,
) -> (
    Option<SwitchState>,
    Option<BrightnessState>,
    Option<ColorTempState>,
) {
    let sw = on.map(|o| SwitchState { on: o.on });
    let br = dimming.map(|d| BrightnessState {
        level: hue_brightness_to_level(d.brightness),
    });
    let ct = color_temp
        .and_then(|c| c.active_mirek())
        .map(mirek_to_color_temp_state);
    (sw, br, ct)
}

/// Sanitizes an arbitrary Hue resource name into a valid Wrath [`wrath_adapter_sdk::wrath_core::Path`] segment.
pub fn slugify_segment(name: &str, fallback_id: &str) -> String {
    let slug = sanitize_ascii_slug(name);
    if !slug.is_empty() {
        return slug;
    }
    let fallback = sanitize_ascii_slug(fallback_id);
    if !fallback.is_empty() {
        return fallback;
    }
    "resource".to_string()
}

/// Returns a short lowercase ASCII suffix derived from a CLIP v2 resource ID for collision disambiguation.
pub fn short_id_suffix(id: &str) -> String {
    let cleaned: String = id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    if cleaned.len() <= 6 {
        cleaned
    } else {
        cleaned[cleaned.len() - 6..].to_string()
    }
}

fn sanitize_ascii_slug(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn communication_issues_name_the_light_or_group_without_a_handler_prefix() {
        use crate::pure_codec::HueResourceType::{GroupedLight, Light, Scene};

        for (target, subject) in [
            (Light, "This light"),
            (GroupedLight, "A light in this group"),
            (Scene, "A light in this group"),
        ] {
            let response = ClipResponse::<ClipResourceRef> {
                errors: vec![ClipError { description: "device has communication issues".into() }],
                data: vec![],
            };
            let error = target.check_update(response, crate::pure_codec::UpdateIntent::Other).unwrap_err();
            assert_eq!(error.error_code(), "hue_unreachable");
            assert_eq!(error.to_string(), format!(
                "{subject} is not answering the Hue bridge. Check that its wall switch is on."
            ));
        }
    }

    #[test]
    fn mirek_and_kelvin_conversions_clamp_and_round_cleanly() {
        assert_eq!(mirek_to_kelvin(250), 4000);
        assert_eq!(mirek_to_kelvin(370), 2703);
        assert_eq!(mirek_to_kelvin(500), 2000);
        assert_eq!(mirek_to_kelvin(153), 6536);

        let bounds = ClipMirekSchema::default();
        let (mirek, state) = color_temp_to_mirek(
            &ColorTempState {
                kelvin: 4000,
                mireds: None,
            },
            bounds,
        )
        .unwrap();
        assert_eq!(mirek, 250);
        assert_eq!(state.kelvin, 4000);
        assert_eq!(state.mireds, Some(250));

        // Requests warmer than the bulb's max mirek clamp cleanly to bounds.
        let (clamped, clamped_state) = color_temp_to_mirek(
            &ColorTempState {
                kelvin: 1500,
                mireds: None,
            },
            bounds,
        )
        .unwrap();
        assert_eq!(clamped, DEFAULT_MIREK_MAX);
        assert_eq!(clamped_state.kelvin, 2000);
        assert_eq!(clamped_state.mireds, Some(DEFAULT_MIREK_MAX));

        // Out-of-schema kelvin values are rejected cleanly.
        assert!(color_temp_to_mirek(
            &ColorTempState {
                kelvin: 500,
                mireds: None,
            },
            bounds
        )
        .is_err());
    }

    #[test]
    fn an_inverted_mirek_schema_still_clamps_into_a_valid_range() {
        // A malfunctioning bridge advertised minimum above maximum; the range must still be
        // ordered and usable rather than collapsing the requested value away.
        let inverted = ClipMirekSchema {
            mirek_minimum: 500,
            mirek_maximum: 153,
        };
        let (mirek, state) = color_temp_to_mirek(
            &ColorTempState {
                kelvin: 4000,
                mireds: None,
            },
            inverted,
        )
        .unwrap();
        assert_eq!(mirek, 250);
        assert_eq!(state.kelvin, 4000);
        assert_eq!(state.mireds, Some(250));
    }

    #[test]
    fn brightness_scaling_and_validation() {
        assert_eq!(hue_brightness_to_level(75.0), 0.75);
        assert_eq!(hue_brightness_to_level(100.0), 1.0);
        assert_eq!(hue_brightness_to_level(-5.0), 0.0);
        assert_eq!(level_to_hue_brightness(0.75).unwrap(), 75.0);
        assert_eq!(level_to_hue_brightness(0.3333).unwrap(), 33.33);
        assert!(level_to_hue_brightness(1.2).is_err());
        assert!(level_to_hue_brightness(f64::NAN).is_err());
    }

    #[test]
    fn slugify_produces_valid_path_segments() {
        assert_eq!(slugify_segment("Zone Alpha", "id-1"), "zone-alpha");
        assert_eq!(slugify_segment("  Desk / Lamp #2! ", "id-2"), "desk-lamp-2");
        assert_eq!(slugify_segment("!!!", "abc-123"), "abc-123");
    }

    #[test]
    fn identify_and_alert_payloads_serialize_to_clip_v2_shapes() {
        assert_eq!(
            serde_json::to_value(ClipDeviceIdentifyUpdate::identify()).unwrap(),
            serde_json::json!({ "identify": { "action": "identify" } })
        );
        assert_eq!(
            serde_json::to_value(ClipLightUpdate::alert_breathe()).unwrap(),
            serde_json::json!({ "alert": { "action": "breathe" } })
        );
    }

    #[test]
    fn inactive_mirek_is_ignored_when_in_xy_mode() {
        let ct = ClipColorTemperature {
            mirek: Some(300),
            mirek_valid: Some(false),
            mirek_schema: None,
        };
        assert_eq!(ct.active_mirek(), None);
        let (_, _, parsed_ct) = extract_state_facts(None, None, Some(ct));
        assert!(parsed_ct.is_none());
    }
}

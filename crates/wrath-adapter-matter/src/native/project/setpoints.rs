//! Matter thermostat setpoints. Plan in hundredths so rounding cannot narrow the deadband.
use super::*;
use wrath_adapter_sdk::schemas::ThermostatState;

/// The standard thermostat payload plus its separate heating and cooling targets.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ThermostatSettings {
    #[serde(flatten)]
    pub state: ThermostatState,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub heat_setpoint_celsius: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cool_setpoint_celsius: Option<f64>,
}

impl TypedSchema for ThermostatSettings {
    fn schema_name() -> SchemaName {
        schemas::thermostat()
    }
    fn schema_descriptor() -> Schema {
        schemas::thermostat_schema()
    }
}

impl From<&ThermostatState> for ThermostatSettings {
    fn from(state: &ThermostatState) -> Self {
        Self {
            state: state.clone(),
            ..Self::default()
        }
    }
}

impl EndpointRawState {
    pub(super) fn thermostat_mode(&self) -> Option<SystemMode> {
        let mode = self
            .attr(thermostat::ID, thermostat::SYSTEM_MODE)?
            .as_u64()?;
        SystemMode::from_raw(mode.try_into().ok()?)
    }

    pub(super) fn thermostat_temp(&self, attr: AttributeId) -> Option<f64> {
        decode_temp_c(self.attr(thermostat::ID, attr)?)
    }
}

impl ThermostatSettings {
    pub(super) fn read(raw: &EndpointRawState) -> Self {
        Self::new(
            raw.thermostat_mode(),
            raw.thermostat_temp(thermostat::LOCAL_TEMPERATURE),
            raw.thermostat_temp(thermostat::OCCUPIED_HEATING_SETPOINT),
            raw.thermostat_temp(thermostat::OCCUPIED_COOLING_SETPOINT),
        )
    }

    fn new(
        mode: Option<SystemMode>,
        current: Option<f64>,
        heat: Option<f64>,
        cool: Option<f64>,
    ) -> Self {
        let target_celsius = match mode {
            Some(SystemMode::Heat | SystemMode::EmergencyHeat) => heat,
            Some(SystemMode::Cool | SystemMode::Precooling) => cool,
            Some(SystemMode::Auto) => heat.zip(cool).map(|(h, c)| (h + c) / 2.0),
            _ => None,
        };
        Self {
            state: ThermostatState {
                mode: mode.map(|m| system_mode_name(m).to_owned()),
                current_celsius: current,
                target_celsius,
                hvac_action: None,
            },
            heat_setpoint_celsius: heat,
            cool_setpoint_celsius: cool,
        }
    }
}

/// Thermostat cluster limits, normalized to hundredths of a degree Celsius.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SetpointLimits {
    heat: (i16, i16),
    cool: (i16, i16),
    gap: i16,
}

impl SetpointLimits {
    pub(super) fn read(raw: &EndpointRawState) -> Self {
        let value = |id| {
            raw.attr(thermostat::ID, AttributeId::new(id))
                .and_then(TlvValue::as_i64)
                .and_then(|n| i16::try_from(n).ok())
        };
        // Intersect the configured range with the absolute hardware range.
        let range = |min, max, abs_min, abs_max| {
            (
                value(min)
                    .unwrap_or(-5000)
                    .max(value(abs_min).unwrap_or(-5000))
                    .max(-5000),
                value(max)
                    .unwrap_or(10000)
                    .min(value(abs_max).unwrap_or(10000))
                    .min(10000),
            )
        };
        Self {
            heat: range(0x15, 0x16, 0x03, 0x04),
            cool: range(0x17, 0x18, 0x05, 0x06),
            // MinSetpointDeadBand is in tenths, unlike the four setpoint limits.
            gap: value(0x19).filter(|n| (0..=127).contains(n)).unwrap_or(25) * 10,
        }
    }

    fn centered(self, target: i16) -> SdkResult<(i16, i16)> {
        let (h_min, h_max) = self.heat;
        let (c_min, c_max) = self.cool;
        if h_min > h_max || c_min > c_max || h_min + self.gap > c_max {
            return Err(invalid(
                "The thermostat's limits leave no room for the heating and cooling gap.",
            ));
        }
        let heat = (target - self.gap / 2).clamp(h_min, h_max.min(c_max - self.gap));
        let cool = (target + self.gap / 2).clamp(c_min.max(heat + self.gap), c_max);
        Ok((heat, cool))
    }
}

fn invalid(message: &str) -> SdkError {
    SdkError::handler("invalid_setpoint", message.to_owned())
}

fn hundredths(value: f64) -> i16 {
    (value * 100.0).round() as i16
}

fn setpoint(value: f64) -> SdkResult<i16> {
    if !(-50.0..=100.0).contains(&value) {
        return Err(invalid(
            "Choose a temperature between -50 and 100 degrees Celsius.",
        ));
    }
    Ok(hundredths(value))
}

/// Translate a mode or occupied setpoint change, confirming exactly the values written.
pub fn thermostat_request_to_commands(
    endpoint: EndpointId,
    desired: impl Into<ThermostatSettings>,
    spec: &EndpointProjection,
) -> SdkResult<(Vec<NodeCommand>, ThermostatSettings)> {
    let desired = desired.into();
    let requested_mode = desired
        .state
        .mode
        .as_deref()
        .map(|raw| {
            parse_system_mode(raw).ok_or_else(|| {
                SdkError::handler(
                    "invalid_mode",
                    format!("unsupported thermostat mode '{raw}'"),
                )
            })
        })
        .transpose()?;
    let mode = requested_mode.or(spec.cached_thermostat_mode);
    let limits = spec.setpoint_limits;
    let mut heat = desired.heat_setpoint_celsius.map(setpoint).transpose()?;
    let mut cool = desired.cool_setpoint_celsius.map(setpoint).transpose()?;
    if let Some(target) = desired.state.target_celsius.map(setpoint).transpose()? {
        match mode {
            Some(SystemMode::Heat | SystemMode::EmergencyHeat) => heat = Some(target),
            Some(SystemMode::Cool | SystemMode::Precooling) => cool = Some(target),
            Some(SystemMode::Auto) => {
                if heat.is_none() && cool.is_none() {
                    let (h, c) = limits.centered(target)?;
                    heat = Some(h);
                    cool = Some(c);
                } else if !heat
                    .zip(cool)
                    .is_some_and(|(h, c)| (h + c - 2 * target).abs() <= 1)
                {
                    return Err(invalid(
                        "In Auto, choose one target or a heating and cooling pair.",
                    ));
                }
            }
            _ => {
                return Err(SdkError::handler(
                    "invalid_mode",
                    "Choose heat, cool or auto mode before setting a target temperature.",
                ))
            }
        }
    }
    let final_heat = heat.or_else(|| spec.cached_thermostat_heat_c.map(hundredths));
    let final_cool = cool.or_else(|| spec.cached_thermostat_cool_c.map(hundredths));
    if (heat.is_some() && cool.is_some()
        || mode == Some(SystemMode::Auto) && (heat.is_some() || cool.is_some()))
        && final_heat
            .zip(final_cool)
            .is_some_and(|(h, c)| i32::from(c) - i32::from(h) < i32::from(limits.gap))
    {
        return Err(invalid(
            "Leave more space between the heating and cooling temperatures.",
        ));
    }
    let mut commands = Vec::new();
    if let Some(m) = requested_mode {
        commands.push(NodeCommand::write(
            endpoint,
            &ThermostatAttribute::SystemMode(m),
        ));
    }
    // Move the far edge first so even the intermediate state respects the deadband.
    let mut writes = [
        (
            heat,
            limits.heat,
            ThermostatAttribute::OccupiedHeatingSetpoint as fn(Temperature) -> ThermostatAttribute,
        ),
        (
            cool,
            limits.cool,
            ThermostatAttribute::OccupiedCoolingSetpoint,
        ),
    ];
    if heat
        .zip(spec.cached_thermostat_heat_c)
        .is_some_and(|(h, old)| h > hundredths(old))
    {
        writes.reverse();
    }
    for (value, (min, max), attribute) in writes {
        if let Some(value) = value {
            let temp = Temperature::new(value)
                .filter(|_| (min..=max).contains(&value))
                .ok_or_else(|| invalid("The temperature is outside the thermostat's limits."))?;
            commands.push(NodeCommand::write(endpoint, &attribute(temp)));
        }
    }
    if commands.is_empty() {
        return Err(SdkError::handler(
            "empty_request",
            "Choose a mode or a temperature.",
        ));
    }
    let celsius = |n| f64::from(n) / 100.0;
    Ok((
        commands,
        ThermostatSettings::new(
            mode,
            spec.cached_thermostat_local_c,
            final_heat.map(celsius),
            final_cool.map(celsius),
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::super::tests::{at, server_list_tlv};
    use super::*;
    fn thermostat_node(mode: Option<SystemMode>) -> NodeProjectionState {
        let mut node = NodeProjectionState::new();
        node.apply_reports([
            (
                at(1, descriptor::ID, descriptor::SERVER_LIST),
                server_list_tlv(&[thermostat::ID]),
            ),
            (
                at(1, thermostat::ID, thermostat::OCCUPIED_HEATING_SETPOINT),
                TlvValue::Int(1900),
            ),
            (
                at(1, thermostat::ID, thermostat::OCCUPIED_COOLING_SETPOINT),
                TlvValue::Int(2400),
            ),
        ]);
        if let Some(mode) = mode {
            node.apply_report(
                at(1, thermostat::ID, thermostat::SYSTEM_MODE),
                TlvValue::UInt(mode.raw().into()),
            );
        }
        node
    }

    fn thermostat_write(node: &mut NodeProjectionState, payload: Value) -> SdkResult<Value> {
        let ep = EndpointId::new(1);
        let spec = node.project_endpoint(ep).unwrap();
        let desired: ThermostatSettings = serde_json::from_value(payload).unwrap();
        let (commands, confirmed) = thermostat_request_to_commands(ep, desired, &spec)?;
        let mut reports = Vec::new();
        for command in commands {
            let NodeCommand::Write { attributes, .. } = command else {
                panic!("expected a write")
            };
            reports.extend(
                attributes
                    .into_iter()
                    .map(|a| (a.path.concrete().unwrap(), a.data)),
            );
        }
        let delta = node.apply_reports(reports);
        let (_, _, fact) = delta
            .facts
            .iter()
            .find(|(_, name, _)| *name == schemas::thermostat())
            .unwrap();
        assert_eq!(*fact, serde_json::to_value(confirmed).unwrap());
        Ok(fact.clone())
    }

    #[test]
    fn thermostat_write_uses_the_effective_mode_for_single_setpoints() {
        let mut node = thermostat_node(Some(SystemMode::Off));
        let cool =
            thermostat_write(&mut node, json!({"mode":"cool", "target_celsius":23})).unwrap();
        assert_eq!(cool["cool_setpoint_celsius"], 23.0);
        assert_eq!(cool["heat_setpoint_celsius"], 19.0);
        let heat =
            thermostat_write(&mut node, json!({"mode":"heat", "target_celsius":20})).unwrap();
        assert_eq!(heat["heat_setpoint_celsius"], 20.0);
        assert_eq!(heat["cool_setpoint_celsius"], 23.0);
        let switched = thermostat_write(&mut node, json!({"mode":"cool"})).unwrap();
        assert_eq!(switched["target_celsius"], 23.0);
    }

    #[test]
    fn thermostat_write_centers_auto_and_respects_limits_and_deadband() {
        let mut node = thermostat_node(Some(SystemMode::Auto));
        let auto = thermostat_write(&mut node, json!({"target_celsius":22})).unwrap();
        assert_eq!(auto["target_celsius"], 22.0);
        assert_eq!(auto["heat_setpoint_celsius"], 20.75);
        assert_eq!(auto["cool_setpoint_celsius"], 23.25);
        for (id, value) in [(0x19, 30), (0x15, 1800), (0x18, 2600)] {
            node.apply_report(
                at(1, thermostat::ID, AttributeId::new(id)),
                TlvValue::Int(value),
            );
        }
        for (target, heat, cool) in [(17, 18.0, 21.0), (27, 23.0, 26.0)] {
            let fact = thermostat_write(&mut node, json!({"target_celsius":target})).unwrap();
            assert_eq!(fact["heat_setpoint_celsius"], heat);
            assert_eq!(fact["cool_setpoint_celsius"], cool);
            assert_eq!(fact["target_celsius"], (heat + cool) / 2.0);
        }
    }

    #[test]
    fn thermostat_write_accepts_explicit_auto_bounds() {
        let mut node = thermostat_node(Some(SystemMode::Auto));
        let fact = thermostat_write(
            &mut node,
            json!({"heat_setpoint_celsius":20, "cool_setpoint_celsius":25}),
        )
        .unwrap();
        assert_eq!(fact["target_celsius"], 22.5);
        assert_eq!(fact["heat_setpoint_celsius"], 20.0);
        assert_eq!(fact["cool_setpoint_celsius"], 25.0);
        assert!(thermostat_write(&mut node, json!({"heat_setpoint_celsius":24})).is_err());
    }

    #[test]
    fn thermostat_write_refuses_ambiguous_targets() {
        for mode in [
            None,
            Some(SystemMode::Off),
            Some(SystemMode::FanOnly),
            Some(SystemMode::Dry),
            Some(SystemMode::Sleep),
        ] {
            let mut node = thermostat_node(mode);
            let error = thermostat_write(&mut node, json!({"target_celsius":22})).unwrap_err();
            assert!(error.to_string().contains("mode"));
        }
    }
}

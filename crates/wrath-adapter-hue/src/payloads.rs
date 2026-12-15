//! Binds the pure readings to Wrath's standard schema descriptors.
//!
//! Every reading the Hue adapter publishes is one of the shared definitions in
//! `wrath_adapter_sdk::schemas`; nothing here defines a schema of its own. This module only
//! says which standard descriptor each value is published as, so the shell can emit it typed.

use serde::{Deserialize, Serialize};
use wrath_adapter_sdk::names;
use wrath_adapter_sdk::schemas::{self, TypedSchema};
use wrath_adapter_sdk::wrath_core::{Schema, SchemaName};

use crate::readings::{
    Availability, BatteryReading, ButtonPress, ColorReading, ContactReading, IlluminanceReading, MotionReading,
    TemperatureCelsius,
};

macro_rules! standard_schema {
    ($ty:ty, $name:path, $descriptor:path) => {
        impl TypedSchema for $ty {
            fn schema_name() -> SchemaName {
                $name()
            }

            fn schema_descriptor() -> Schema {
                $descriptor()
            }
        }
    };
}

standard_schema!(Availability, schemas::availability, schemas::availability_schema);
standard_schema!(ColorReading, schemas::color, schemas::color_schema);
standard_schema!(MotionReading, schemas::motion, schemas::motion_schema);
standard_schema!(ContactReading, schemas::contact, schemas::contact_schema);
standard_schema!(
    TemperatureCelsius,
    schemas::temperature,
    schemas::temperature_schema
);
standard_schema!(
    IlluminanceReading,
    schemas::illuminance,
    schemas::illuminance_schema
);
standard_schema!(BatteryReading, schemas::battery, schemas::battery_schema);
standard_schema!(ButtonPress, schemas::button, schemas::button_schema);

/// A `color@1` request: accepts `hue`/`saturation` (either half may be left out to keep the
/// light's current value) and/or 8-bit sRGB channels `r`, `g`, `b`.
#[derive(Debug, Clone, Copy, PartialEq, Default, Serialize, Deserialize)]
pub struct ColorRequest {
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

standard_schema!(ColorRequest, schemas::color, schemas::color_schema);

/// Every standard descriptor the Hue adapter registers, in one place.
pub fn hue_schemas() -> Vec<Schema> {
    vec![
        schemas::switch_schema(),
        schemas::scene_schema(),
        schemas::brightness_schema(),
        schemas::color_temp_schema(),
        schemas::color_schema(),
        schemas::availability_schema(),
        schemas::motion_schema(),
        schemas::contact_schema(),
        schemas::temperature_schema(),
        schemas::illuminance_schema(),
        schemas::battery_schema(),
        schemas::button_schema(),
        schemas::identify_request_schema(),
        names::name_schema(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_reading_is_bound_to_a_standard_descriptor() {
        let pairs = [
            (
                ColorReading::schema_name(),
                ColorReading::schema_descriptor(),
            ),
            (
                MotionReading::schema_name(),
                MotionReading::schema_descriptor(),
            ),
            (
                ContactReading::schema_name(),
                ContactReading::schema_descriptor(),
            ),
            (
                TemperatureCelsius::schema_name(),
                TemperatureCelsius::schema_descriptor(),
            ),
            (
                IlluminanceReading::schema_name(),
                IlluminanceReading::schema_descriptor(),
            ),
            (
                BatteryReading::schema_name(),
                BatteryReading::schema_descriptor(),
            ),
            (ButtonPress::schema_name(), ButtonPress::schema_descriptor()),
            (
                ColorRequest::schema_name(),
                ColorRequest::schema_descriptor(),
            ),
            (
                wrath_adapter_sdk::IdentifyRequest::schema_name(),
                wrath_adapter_sdk::IdentifyRequest::schema_descriptor(),
            ),
        ];
        let registered = hue_schemas();
        for (name, descriptor) in pairs {
            assert_eq!(descriptor.name, name);
            let shared = registered
                .iter()
                .find(|schema| schema.name == name)
                .unwrap_or_else(|| panic!("{name} is not registered"));
            assert_eq!(
                serde_json::to_value(shared).unwrap(),
                serde_json::to_value(&descriptor).unwrap(),
                "{name} must be the SDK's own definition"
            );
        }
    }

    #[test]
    fn readings_serialize_to_the_standard_shapes() {
        assert_eq!(
            serde_json::to_value(TemperatureCelsius { celsius: 21.5 }).unwrap(),
            serde_json::json!({ "celsius": 21.5 })
        );
        assert_eq!(
            serde_json::to_value(BatteryReading {
                level: Some(80.0),
                low: None
            })
            .unwrap(),
            serde_json::json!({ "level": 80.0 })
        );
        assert_eq!(
            serde_json::to_value(ButtonPress {
                action: "press".to_string(),
                button: Some(2)
            })
            .unwrap(),
            serde_json::json!({ "action": "press", "button": 2 })
        );
        let partial: ColorRequest =
            serde_json::from_value(serde_json::json!({ "hue": 30.0 })).unwrap();
        assert_eq!(
            partial,
            ColorRequest {
                hue: Some(30.0),
                saturation: None,
                r: None,
                g: None,
                b: None,
            }
        );
        let rgb: ColorRequest =
            serde_json::from_value(serde_json::json!({ "r": 255, "g": 106, "b": 0 })).unwrap();
        assert_eq!(
            rgb,
            ColorRequest {
                hue: None,
                saturation: None,
                r: Some(255),
                g: Some(106),
                b: Some(0),
            }
        );
    }
}

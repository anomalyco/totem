//! Clean-room weather polling Adapter for Totem.
//!
//! `weather.config@1` configures the HTTPS upstream endpoint and station Path;
//! `clock.tick@1` polls the endpoint using an opaque `secret://weather_api_key`
//! handle (injected exclusively host-side) and publishes canonical
//! `temperature@1` Events onto the bus.

use serde::Deserialize;
use serde_json::json;
use totem_wasm_guest_sdk::{
    host, AdapterError, AdapterResult, EventEnvelope, GuestAdapter, HttpRequest,
    LogLevel,
};

const DEFAULT_ENDPOINT_URL: &str = "https://api.weather.example/v1/current";
const DEFAULT_STATION_PATH: &str = "/adapters/weather/outdoor";
const API_KEY_SECRET: &str = "secret://weather_api_key";
const TEMPERATURE_SCHEMA: &str = "temperature@1";

#[derive(Debug, Deserialize)]
struct WeatherConfig {
    endpoint_url: String,
    station_path: Option<String>,
    /// Explicitly opt into cleartext `http://` for local loopback testing only.
    /// Defaults to `false` so production configs strictly require `https://`.
    #[serde(default)]
    allow_insecure_local_http: bool,
}

#[derive(Debug, Deserialize)]
struct UpstreamReading {
    temp_c: f64,
    #[allow(dead_code)] // parsed for schema completeness; conditions are not published
    condition: Option<String>,
}

pub struct WeatherAdapter {
    endpoint_url: String,
    station_path: String,
}

impl Default for WeatherAdapter {
    fn default() -> Self {
        Self {
            endpoint_url: DEFAULT_ENDPOINT_URL.into(),
            station_path: DEFAULT_STATION_PATH.into(),
        }
    }
}

fn validate_endpoint_url(url: &str, allow_insecure_local_http: bool) -> AdapterResult<()> {
    let rest = if let Some(after) = url.strip_prefix("https://") {
        after
    } else if allow_insecure_local_http {
        url.strip_prefix("http://").ok_or_else(|| {
            AdapterError::new("invalid_config", "endpoint_url must use https:// (or http:// with allow_insecure_local_http)")
        })?
    } else {
        return Err(AdapterError::new(
            "invalid_config",
            "endpoint_url must use https://",
        ));
    };

    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty() || authority.contains('@') || authority.chars().any(char::is_whitespace)
    {
        return Err(AdapterError::new(
            "invalid_config",
            "endpoint_url authority must be non-empty and contain no userinfo or whitespace",
        ));
    }

    Ok(())
}

impl WeatherAdapter {
    fn apply_config(&mut self, event: &EventEnvelope) -> AdapterResult<()> {
        let config: WeatherConfig = event
            .payload()
            .map_err(|e| AdapterError::new("invalid_config", e.to_string()))?;
        validate_endpoint_url(&config.endpoint_url, config.allow_insecure_local_http)?;
        if let Some(path) = config.station_path.as_deref() {
            if path.is_empty() || !path.starts_with('/') {
                return Err(AdapterError::new(
                    "invalid_config",
                    "station_path must be a non-empty absolute Path",
                ));
            }
            self.station_path = path.into();
        }
        self.endpoint_url = config.endpoint_url;
        Ok(())
    }

    fn poll(&mut self, event: &EventEnvelope) -> AdapterResult<()> {
        let request = HttpRequest::get(self.endpoint_url.as_str())
            .header("Authorization", format!("Bearer {API_KEY_SECRET}"))
            .header("Accept", "application/json")
            .timeout_ms(5_000);
        let response = host::http_fetch(&request)?;
        if !response.is_success() {
            let status = response.status;
            return Err(AdapterError::new(
                "upstream_http_error",
                format!("weather upstream returned status {status}"),
            ));
        }
        let reading: UpstreamReading = response
            .json()
            .map_err(|e| AdapterError::new("invalid_response", e.to_string()))?;
        if !reading.temp_c.is_finite() {
            return Err(AdapterError::new(
                "invalid_reading",
                "weather upstream returned a non-finite temperature",
            ));
        }
        let payload = json!({
            "celsius": reading.temp_c,
            "raw_value": reading.temp_c,
            "unit": "C",
        });
        host::emit_json(
            &self.station_path,
            TEMPERATURE_SCHEMA,
            &payload,
            Some(&event.id),
        )?;
        host::log_info(&format!(
            "published {} C at {}",
            reading.temp_c, self.station_path
        ));
        Ok(())
    }
}

impl GuestAdapter for WeatherAdapter {
    fn init(&mut self) -> AdapterResult<()> {
        host::log(LogLevel::Info, "weather adapter initialized");
        Ok(())
    }

    fn on_event(&mut self, event: EventEnvelope) -> AdapterResult<()> {
        match event.schema.as_str() {
            "weather.config@1" => self.apply_config(&event),
            "clock.tick@1" => self.poll(&event),
            _ => Ok(()),
        }
    }
}

// The SDK's export shims expand `unsafe`; the crate denies it everywhere else.
#[allow(unsafe_code)]
mod exports {
    use super::WeatherAdapter;
    use totem_wasm_guest_sdk::export_adapter;

    export_adapter!(WeatherAdapter);
}

//! In-process codecs shaped like five real integrations, the fake devices they talk to, and a
//! scripted transport. Every codec here is pure: it only turns bytes into facts and commands
//! into bytes, as a PsychoScript `codec.js` will.

#![allow(dead_code)]

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use parking_lot::Mutex;
use serde_json::{json, Value};
use totem_plugin_host::codec::{
    CodecContext, CodecError, CodecRequest, CodecRunner, Command, Device, FactMap, Found, HttpCall,
};
use totem_plugin_host::manifest::{Derived, PluginManifest};
use totem_plugin_host::transport::{Reply, Transport, TransportError, Wire};

pub fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/tests/fixtures/{name}/plugin.toml",
        env!("CARGO_MANIFEST_DIR")
    ))
    .expect("fixture exists")
}

/// The fixture derived to reach loopback, with `replace` applied to its text first.
pub fn derive_local(name: &str, replace: &[(&str, &str)]) -> Derived {
    let mut text = fixture(name);
    for (from, to) in replace {
        text = text.replace(from, to);
    }
    PluginManifest::parse(&text)
        .unwrap()
        .derive_with_lan_ranges(&["127.0.0.0/8", "192.168.0.0/16"])
        .unwrap()
}

fn json_of(bytes: &[u8]) -> Result<Value, CodecError> {
    serde_json::from_slice(bytes).map_err(|e| CodecError::Malformed(format!("not JSON: {e}")))
}

pub fn rgb_to_hs(r: u8, g: u8, b: u8) -> (f64, f64) {
    let (r, g, b) = (
        f64::from(r) / 255.0,
        f64::from(g) / 255.0,
        f64::from(b) / 255.0,
    );
    let max = r.max(g).max(b);
    let min = r.min(g).min(b);
    let delta = max - min;
    let hue = if delta == 0.0 {
        0.0
    } else if max == r {
        60.0 * ((g - b) / delta).rem_euclid(6.0)
    } else if max == g {
        60.0 * ((b - r) / delta + 2.0)
    } else {
        60.0 * ((r - g) / delta + 4.0)
    };
    let sat = if max == 0.0 { 0.0 } else { delta / max };
    ((hue * 10.0).round() / 10.0, (sat * 1000.0).round() / 1000.0)
}

pub fn hs_to_rgb(hue: f64, sat: f64) -> [u8; 3] {
    let c = sat;
    let x = c * (1.0 - ((hue / 60.0).rem_euclid(2.0) - 1.0).abs());
    let m = 1.0 - c;
    let (r, g, b) = match (hue.rem_euclid(360.0) / 60.0) as u32 {
        0 => (c, x, 0.0),
        1 => (x, c, 0.0),
        2 => (0.0, c, x),
        3 => (0.0, x, c),
        4 => (x, 0.0, c),
        _ => (c, 0.0, x),
    };
    let byte = |v: f64| ((v + m) * 255.0).round() as u8;
    [byte(r), byte(g), byte(b)]
}

// ---------------------------------------------------------------------------------------------
// WiZ: JSON datagrams on 38899.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
pub struct WizCodec {
    pub encodes: AtomicUsize,
}

fn wiz_profile(module: &str) -> &'static str {
    if module.contains("RGB") {
        "color"
    } else if module.contains("TW") {
        "tunable"
    } else if module.contains("SOCKET") {
        "plug"
    } else {
        "dimmable"
    }
}

impl CodecRunner for WizCodec {
    fn identify(&self, reply: &[u8], _ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
        let v = json_of(reply)?;
        let (Some(mac), Some(module)) = (
            v.pointer("/result/mac").and_then(Value::as_str),
            v.pointer("/result/moduleName").and_then(Value::as_str),
        ) else {
            return Ok(Vec::new());
        };
        Ok(vec![Found::new(mac, wiz_profile(module))])
    }

    fn poll_request(&self, _dev: &Device, _ctx: &CodecContext) -> Option<CodecRequest> {
        None // [poll] request from plugin.toml
    }

    fn decode_state(
        &self,
        _dev: &Device,
        reply: &[u8],
        _ctx: &CodecContext,
    ) -> Result<FactMap, CodecError> {
        let v = json_of(reply)?;
        let mut facts = FactMap::new();
        if v.get("method").and_then(Value::as_str) != Some("getPilot") {
            return Ok(facts);
        }
        let r = &v["result"];
        if let Some(on) = r["state"].as_bool() {
            facts.insert("switch".into(), json!({ "on": on }));
        }
        if let Some(d) = r["dimming"].as_f64() {
            facts.insert("brightness".into(), json!({ "level": d / 100.0 }));
        }
        if let Some(t) = r["temp"].as_u64().filter(|t| *t > 0) {
            facts.insert("color_temp".into(), json!({ "kelvin": t }));
        }
        if let (Some(red), Some(green), Some(blue)) =
            (r["r"].as_u64(), r["g"].as_u64(), r["b"].as_u64())
        {
            let (hue, sat) = rgb_to_hs(red as u8, green as u8, blue as u8);
            facts.insert("color".into(), json!({ "hue": hue, "saturation": sat }));
        }
        Ok(facts)
    }

    fn encode_command(
        &self,
        _dev: &Device,
        cmd: &Command,
        _ctx: &CodecContext,
    ) -> Result<CodecRequest, CodecError> {
        self.encodes.fetch_add(1, Ordering::SeqCst);
        let p = &cmd.payload;
        let params = match cmd.trait_name.as_str() {
            "switch" => json!({ "state": p["on"] }),
            "brightness" => {
                let level = p["level"].as_f64().unwrap_or(0.0);
                json!({ "state": true, "dimming": (level * 100.0).round().max(10.0) as u64 })
            }
            "color_temp" => json!({ "state": true, "temp": p["kelvin"] }),
            "color" => {
                let [r, g, b] = hs_to_rgb(
                    p["hue"].as_f64().unwrap_or(0.0),
                    p["saturation"].as_f64().unwrap_or(1.0),
                );
                json!({ "state": true, "r": r, "g": g, "b": b })
            }
            _ => return Err(CodecError::Unsupported),
        };
        Ok(CodecRequest::Datagram(
            json!({ "method": "setPilot", "params": params })
                .to_string()
                .into_bytes(),
        ))
    }
}

/// A WiZ bulb's behaviour: it floors dimming at 10%.
#[derive(Debug, Clone)]
pub struct FakeWiz {
    pub mac: String,
    pub module: String,
    pub on: bool,
    pub dimming: u64,
    pub temp: u64,
    pub rgb: Option<[u8; 3]>,
}

impl FakeWiz {
    pub fn new(mac: &str, module: &str) -> Self {
        Self {
            mac: mac.into(),
            module: module.into(),
            on: false,
            dimming: 50,
            temp: 2700,
            rgb: None,
        }
    }

    pub fn config(&self) -> Vec<u8> {
        json!({"method": "getSystemConfig", "result": {"mac": self.mac, "moduleName": self.module}})
            .to_string()
            .into_bytes()
    }

    pub fn pilot(&self) -> Vec<u8> {
        let mut result = json!({ "state": self.on, "dimming": self.dimming });
        match self.rgb {
            Some([r, g, b]) => {
                result["r"] = json!(r);
                result["g"] = json!(g);
                result["b"] = json!(b);
            }
            None => result["temp"] = json!(self.temp),
        }
        json!({ "method": "getPilot", "result": result })
            .to_string()
            .into_bytes()
    }

    pub fn answer(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let v: Value = serde_json::from_slice(datagram).ok()?;
        match v["method"].as_str()? {
            "getSystemConfig" => Some(self.config()),
            "getPilot" => Some(self.pilot()),
            "setPilot" => {
                let p = &v["params"];
                if let Some(on) = p["state"].as_bool() {
                    self.on = on;
                }
                if let Some(d) = p["dimming"].as_u64() {
                    self.dimming = d.max(10);
                }
                if let Some(t) = p["temp"].as_u64() {
                    self.temp = t;
                    self.rgb = None;
                }
                if let (Some(r), Some(g), Some(b)) =
                    (p["r"].as_u64(), p["g"].as_u64(), p["b"].as_u64())
                {
                    self.rgb = Some([r as u8, g as u8, b as u8]);
                }
                Some(
                    json!({"method": "setPilot", "result": {"success": true}})
                        .to_string()
                        .into_bytes(),
                )
            }
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Kasa: XOR-autokeyed JSON datagrams on 9999, a binary probe from the codec.
// ---------------------------------------------------------------------------------------------

pub fn kasa_encrypt(plain: &[u8]) -> Vec<u8> {
    let mut key = 171u8;
    plain
        .iter()
        .map(|b| {
            key ^= b;
            key
        })
        .collect()
}

pub fn kasa_decrypt(cipher: &[u8]) -> Vec<u8> {
    let mut key = 171u8;
    cipher
        .iter()
        .map(|b| {
            let plain = key ^ b;
            key = *b;
            plain
        })
        .collect()
}

#[derive(Default)]
pub struct KasaCodec;

impl CodecRunner for KasaCodec {
    fn probe(&self, _ctx: &CodecContext) -> Option<Vec<u8>> {
        Some(kasa_encrypt(br#"{"system":{"get_sysinfo":{}}}"#))
    }

    fn identify(&self, reply: &[u8], _ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
        let v = json_of(&kasa_decrypt(reply))?;
        let info = &v["system"]["get_sysinfo"];
        let Some(id) = info["deviceId"].as_str() else {
            return Ok(Vec::new());
        };
        let metered = info["feature"].as_str().is_some_and(|f| f.contains("ENE"));
        let mut found = Found::new(id, if metered { "metered" } else { "plug" });
        if let Some(alias) = info["alias"].as_str() {
            found = found.name(alias);
        }
        Ok(vec![found])
    }

    fn poll_request(&self, dev: &Device, _ctx: &CodecContext) -> Option<CodecRequest> {
        let query = if dev.profile == "metered" {
            r#"{"system":{"get_sysinfo":{}},"emeter":{"get_realtime":{}}}"#
        } else {
            r#"{"system":{"get_sysinfo":{}}}"#
        };
        Some(CodecRequest::Datagram(kasa_encrypt(query.as_bytes())))
    }

    fn decode_state(
        &self,
        _dev: &Device,
        reply: &[u8],
        _ctx: &CodecContext,
    ) -> Result<FactMap, CodecError> {
        let v = json_of(&kasa_decrypt(reply))?;
        let mut facts = FactMap::new();
        if let Some(state) = v
            .pointer("/system/get_sysinfo/relay_state")
            .and_then(Value::as_u64)
        {
            facts.insert("switch".into(), json!({ "on": state == 1 }));
        }
        if let Some(mw) = v
            .pointer("/emeter/get_realtime/power_mw")
            .and_then(Value::as_f64)
        {
            facts.insert("power".into(), json!({ "watts": mw / 1000.0 }));
        }
        if let Some(wh) = v
            .pointer("/emeter/get_realtime/total_wh")
            .and_then(Value::as_f64)
        {
            facts.insert("energy".into(), json!({ "kwh": wh / 1000.0 }));
        }
        Ok(facts)
    }

    fn encode_command(
        &self,
        _dev: &Device,
        cmd: &Command,
        _ctx: &CodecContext,
    ) -> Result<CodecRequest, CodecError> {
        match cmd.trait_name.as_str() {
            "switch" => {
                let state = u8::from(cmd.payload["on"].as_bool().unwrap_or(false));
                Ok(CodecRequest::Datagram(kasa_encrypt(
                    format!(r#"{{"system":{{"set_relay_state":{{"state":{state}}}}}}}"#).as_bytes(),
                )))
            }
            _ => Err(CodecError::Unsupported),
        }
    }
}

#[derive(Debug, Clone)]
pub struct FakeKasa {
    pub id: String,
    pub alias: String,
    pub on: bool,
    pub metered: bool,
}

impl FakeKasa {
    pub fn answer(&mut self, datagram: &[u8]) -> Option<Vec<u8>> {
        let v: Value = serde_json::from_slice(&kasa_decrypt(datagram)).ok()?;
        let mut out = json!({});
        if let Some(set) = v
            .pointer("/system/set_relay_state/state")
            .and_then(Value::as_u64)
        {
            self.on = set == 1;
            out["system"] = json!({"set_relay_state": {"err_code": 0}});
        }
        if v.pointer("/system/get_sysinfo").is_some() {
            out["system"] = json!({"get_sysinfo": {
                "deviceId": self.id, "alias": self.alias,
                "feature": if self.metered { "TIM:ENE" } else { "TIM" },
                "relay_state": u8::from(self.on),
            }});
        }
        if v.pointer("/emeter/get_realtime").is_some() {
            out["emeter"] = json!({"get_realtime": {"power_mw": if self.on { 12_500 } else { 0 }, "total_wh": 1_500}});
        }
        Some(kasa_encrypt(out.to_string().as_bytes()))
    }
}

// ---------------------------------------------------------------------------------------------
// Shelly Gen2: one `Shelly.GetStatus` per device describes every channel.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
pub struct ShellyCodec;

impl CodecRunner for ShellyCodec {
    fn identify(&self, reply: &[u8], _ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
        let v = json_of(reply)?;
        let mac = v
            .pointer("/sys/mac")
            .and_then(Value::as_str)
            .unwrap_or("shelly");
        let mut found = Vec::new();
        let Some(map) = v.as_object() else {
            return Ok(found);
        };
        for (key, status) in map {
            let Some((component, id)) = key.split_once(':') else {
                continue;
            };
            let profile = match component {
                "switch" if status.get("apower").is_some() => "metered",
                "switch" => "relay",
                "cover" => "shutter",
                _ => continue,
            };
            found.push(
                Found::new(format!("{mac}-{component}{id}"), profile)
                    .data(json!({ "component": component, "id": id.parse::<u64>().unwrap_or(0) })),
            );
        }
        Ok(found)
    }

    fn poll_request(&self, _dev: &Device, _ctx: &CodecContext) -> Option<CodecRequest> {
        Some(CodecRequest::Http(HttpCall::get("/rpc/Shelly.GetStatus")))
    }

    fn decode_state(
        &self,
        dev: &Device,
        reply: &[u8],
        _ctx: &CodecContext,
    ) -> Result<FactMap, CodecError> {
        let v = json_of(reply)?;
        let key = format!(
            "{}:{}",
            dev.data["component"].as_str().unwrap_or(""),
            dev.data["id"]
        );
        let s = &v[&key];
        let mut facts = FactMap::new();
        if let Some(on) = s["output"].as_bool() {
            facts.insert("switch".into(), json!({ "on": on }));
        }
        if let Some(w) = s["apower"].as_f64() {
            facts.insert("power".into(), json!({ "watts": w }));
        }
        if let Some(wh) = s.pointer("/aenergy/total").and_then(Value::as_f64) {
            facts.insert("energy".into(), json!({ "kwh": wh / 1000.0 }));
        }
        if let Some(state) = s["state"].as_str() {
            let mut cover = json!({ "state": state });
            if let Some(pos) = s["current_pos"].as_f64() {
                cover["position"] = json!(pos / 100.0);
            }
            facts.insert("cover".into(), cover);
        }
        Ok(facts)
    }

    fn encode_command(
        &self,
        dev: &Device,
        cmd: &Command,
        _ctx: &CodecContext,
    ) -> Result<CodecRequest, CodecError> {
        let id = dev.data["id"].as_u64().unwrap_or(0).to_string();
        let call = match cmd.trait_name.as_str() {
            "switch" => HttpCall::get("/rpc/Switch.Set").query("id", id).query(
                "on",
                cmd.payload["on"].as_bool().unwrap_or(false).to_string(),
            ),
            "cover" => match (
                cmd.payload["position"].as_f64(),
                cmd.payload["action"].as_str(),
            ) {
                (Some(pos), _) => HttpCall::get("/rpc/Cover.GoToPosition")
                    .query("id", id)
                    .query("pos", ((pos * 100.0).round() as u64).to_string()),
                (None, Some("open")) => HttpCall::get("/rpc/Cover.Open").query("id", id),
                (None, Some("close")) => HttpCall::get("/rpc/Cover.Close").query("id", id),
                (None, Some("stop")) => HttpCall::get("/rpc/Cover.Stop").query("id", id),
                _ => return Err(CodecError::Unsupported),
            },
            _ => return Err(CodecError::Unsupported),
        };
        Ok(CodecRequest::Http(call))
    }
}

/// A two-channel metered Shelly with one shutter.
#[derive(Debug, Clone)]
pub struct FakeShelly {
    pub mac: String,
    pub outputs: [bool; 2],
    pub cover_pos: u64,
    pub cover_state: String,
    pub cover_target: Option<u64>,
}

impl FakeShelly {
    pub fn new(mac: &str) -> Self {
        Self {
            mac: mac.into(),
            outputs: [false, false],
            cover_pos: 0,
            cover_state: "closed".into(),
            cover_target: None,
        }
    }

    pub fn status(&self) -> Value {
        json!({
            "sys": { "mac": self.mac },
            "switch:0": { "output": self.outputs[0], "apower": if self.outputs[0] { 60.5 } else { 0.0 }, "aenergy": { "total": 1234.0 } },
            "switch:1": { "output": self.outputs[1], "apower": if self.outputs[1] { 7.0 } else { 0.0 }, "aenergy": { "total": 10.0 } },
            "cover:0": { "state": self.cover_state, "current_pos": self.cover_pos },
        })
    }

    /// Answers an RPC path and query; a moving shutter reports `opening` or `closing`.
    pub fn rpc(
        &mut self,
        method: &str,
        query: &std::collections::HashMap<String, String>,
    ) -> Value {
        let id: usize = query.get("id").and_then(|i| i.parse().ok()).unwrap_or(0);
        match method {
            "Shelly.GetStatus" => self.status(),
            "Switch.Set" => {
                let was = self.outputs[id];
                self.outputs[id] = query.get("on").map(String::as_str) == Some("true");
                json!({ "was_on": was })
            }
            "Cover.GoToPosition" => {
                let pos: u64 = query.get("pos").and_then(|p| p.parse().ok()).unwrap_or(0);
                self.cover_state = if pos > self.cover_pos {
                    "opening"
                } else {
                    "closing"
                }
                .into();
                self.cover_target = Some(pos);
                json!(null)
            }
            _ => json!({ "code": -105, "message": "unknown method" }),
        }
    }

    /// The shutter arrives.
    pub fn settle(&mut self) {
        if let Some(target) = self.cover_target.take() {
            self.cover_pos = target;
            self.cover_state = if target == 0 { "closed" } else { "open" }.into();
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Govee cloud: one REST API, an API key header injected by the broker.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
pub struct GoveeCodec;

impl CodecRunner for GoveeCodec {
    fn identify(&self, reply: &[u8], _ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
        let v = json_of(reply)?;
        let mut found = Vec::new();
        for d in v["data"].as_array().into_iter().flatten() {
            let (Some(sku), Some(device)) = (d["sku"].as_str(), d["device"].as_str()) else {
                continue;
            };
            let instances: Vec<&str> = d["capabilities"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|c| c["instance"].as_str())
                .collect();
            let profile = if instances.contains(&"colorRgb") {
                "color"
            } else if instances.contains(&"brightness") {
                "dimmable"
            } else {
                "plug"
            };
            let mut item = Found::new(device, profile).data(json!({ "sku": sku }));
            if let Some(name) = d["deviceName"].as_str() {
                item = item.name(name);
            }
            found.push(item);
        }
        Ok(found)
    }

    fn poll_request(&self, dev: &Device, ctx: &CodecContext) -> Option<CodecRequest> {
        Some(CodecRequest::Http(HttpCall::post_json(
            "/router/api/v1/device/state",
            &json!({ "requestId": format!("r{}", ctx.random_seed), "payload": { "sku": dev.data["sku"], "device": dev.id } }),
        )))
    }

    fn decode_state(
        &self,
        _dev: &Device,
        reply: &[u8],
        _ctx: &CodecContext,
    ) -> Result<FactMap, CodecError> {
        let v = json_of(reply)?;
        let mut facts = FactMap::new();
        for cap in v
            .pointer("/payload/capabilities")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
        {
            let value = &cap["state"]["value"];
            match cap["instance"].as_str() {
                Some("powerSwitch") => {
                    facts.insert("switch".into(), json!({ "on": value.as_u64() == Some(1) }));
                }
                Some("brightness") => {
                    if let Some(b) = value.as_f64() {
                        facts.insert("brightness".into(), json!({ "level": b / 100.0 }));
                    }
                }
                Some("online") if value.as_bool() == Some(false) => {
                    facts.insert("availability".into(), json!({ "status": "down" }));
                }
                _ => {}
            }
        }
        Ok(facts)
    }

    fn encode_command(
        &self,
        dev: &Device,
        cmd: &Command,
        ctx: &CodecContext,
    ) -> Result<CodecRequest, CodecError> {
        let capability = match cmd.trait_name.as_str() {
            "switch" => {
                json!({ "type": "devices.capabilities.on_off", "instance": "powerSwitch", "value": u8::from(cmd.payload["on"].as_bool().unwrap_or(false)) })
            }
            "brightness" => {
                json!({ "type": "devices.capabilities.range", "instance": "brightness", "value": (cmd.payload["level"].as_f64().unwrap_or(0.0) * 100.0).round() })
            }
            "color_temp" => {
                json!({ "type": "devices.capabilities.color_setting", "instance": "colorTemperatureK", "value": cmd.payload["kelvin"] })
            }
            _ => return Err(CodecError::Unsupported),
        };
        Ok(CodecRequest::Http(HttpCall::post_json(
            "/router/api/v1/device/control",
            &json!({ "requestId": format!("c{}", ctx.random_seed), "payload": { "sku": dev.data["sku"], "device": dev.id, "capability": capability } }),
        )))
    }
}

// ---------------------------------------------------------------------------------------------
// Nuki: a bridge on the LAN lists its locks; a query token injected by the broker.
// ---------------------------------------------------------------------------------------------

#[derive(Default)]
pub struct NukiCodec;

fn nuki_state(code: u64) -> (bool, &'static str) {
    match code {
        1 => (true, "locked"),
        2 => (false, "unlocking"),
        4 => (true, "locking"),
        _ => (false, "unlocked"),
    }
}

impl CodecRunner for NukiCodec {
    fn identify(&self, reply: &[u8], _ctx: &CodecContext) -> Result<Vec<Found>, CodecError> {
        let v = json_of(reply)?;
        Ok(v.as_array()
            .into_iter()
            .flatten()
            .filter_map(|lock| {
                let id = lock["nukiId"].as_u64()?;
                let mut found = Found::new(format!("nuki-{id}"), "lock")
                    .data(json!({ "nukiId": id, "deviceType": lock["deviceType"] }));
                if let Some(name) = lock["name"].as_str() {
                    found = found.name(name);
                }
                Some(found)
            })
            .collect())
    }

    fn poll_request(&self, _dev: &Device, _ctx: &CodecContext) -> Option<CodecRequest> {
        Some(CodecRequest::Http(HttpCall::get("/list")))
    }

    fn decode_state(
        &self,
        dev: &Device,
        reply: &[u8],
        _ctx: &CodecContext,
    ) -> Result<FactMap, CodecError> {
        let v = json_of(reply)?;
        let mut facts = FactMap::new();
        let Some(lock) = v
            .as_array()
            .into_iter()
            .flatten()
            .find(|l| l["nukiId"] == dev.data["nukiId"])
        else {
            return Ok(facts);
        };
        let s = &lock["lastKnownState"];
        if let Some(code) = s["state"].as_u64() {
            let (locked, word) = nuki_state(code);
            facts.insert("lock".into(), json!({ "locked": locked, "state": word }));
        }
        if let Some(level) = s["batteryChargeState"].as_f64() {
            facts.insert("battery".into(), json!({ "level": level }));
        }
        Ok(facts)
    }

    fn encode_command(
        &self,
        dev: &Device,
        cmd: &Command,
        _ctx: &CodecContext,
    ) -> Result<CodecRequest, CodecError> {
        if cmd.trait_name != "lock" {
            return Err(CodecError::Unsupported);
        }
        let action = if cmd.payload["locked"].as_bool() == Some(true) {
            "2"
        } else {
            "1"
        };
        Ok(CodecRequest::Http(
            HttpCall::get("/lockAction")
                .query("nukiId", dev.data["nukiId"].to_string())
                .query("deviceType", dev.data["deviceType"].to_string())
                .query("action", action),
        ))
    }
}

/// A Nuki bridge with locks by id: state codes 1 locked, 3 unlocked.
#[derive(Debug, Clone)]
pub struct FakeNuki {
    pub locks: Vec<(u64, String, u64, u64)>,
    /// When set, a lock action does nothing (a jammed bolt).
    pub jammed: bool,
}

impl FakeNuki {
    pub fn list(&self) -> Value {
        Value::Array(
            self.locks
                .iter()
                .map(|(id, name, state, battery)| json!({ "nukiId": id, "deviceType": 0, "name": name, "lastKnownState": { "state": state, "batteryChargeState": battery } }))
                .collect(),
        )
    }

    pub fn lock_action(&mut self, id: u64, action: u64) -> Value {
        if !self.jammed {
            for lock in &mut self.locks {
                if lock.0 == id {
                    lock.2 = if action == 2 { 1 } else { 3 };
                }
            }
        }
        json!({ "success": !self.jammed })
    }
}

// ---------------------------------------------------------------------------------------------
// A scripted transport: every wire goes to a closure; every wire sent is logged.
// ---------------------------------------------------------------------------------------------

type Responder = Box<dyn FnMut(&Wire) -> Result<Reply, TransportError> + Send>;
type Broadcaster = Box<dyn FnMut(&[u8]) -> Vec<(String, Vec<u8>)> + Send>;

pub struct Script {
    pub sent: Mutex<Vec<Wire>>,
    pub broadcasts: Mutex<Vec<Vec<u8>>>,
    responder: Mutex<Responder>,
    broadcaster: Mutex<Broadcaster>,
}

impl Script {
    pub fn new(
        responder: impl FnMut(&Wire) -> Result<Reply, TransportError> + Send + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            sent: Mutex::new(Vec::new()),
            broadcasts: Mutex::new(Vec::new()),
            responder: Mutex::new(Box::new(responder)),
            broadcaster: Mutex::new(Box::new(|_| Vec::new())),
        })
    }

    pub fn with_broadcast(
        self: Arc<Self>,
        broadcaster: impl FnMut(&[u8]) -> Vec<(String, Vec<u8>)> + Send + 'static,
    ) -> Arc<Self> {
        *self.broadcaster.lock() = Box::new(broadcaster);
        self
    }

    pub fn take_sent(&self) -> Vec<Wire> {
        std::mem::take(&mut *self.sent.lock())
    }
}

#[async_trait]
impl Transport for Script {
    async fn exchange(&self, wire: &Wire, _timeout: Duration) -> Result<Reply, TransportError> {
        self.sent.lock().push(wire.clone());
        (self.responder.lock())(wire)
    }

    async fn broadcast(
        &self,
        _port: u16,
        payload: &[u8],
        _wait: Duration,
    ) -> Result<Vec<(String, Vec<u8>)>, TransportError> {
        self.broadcasts.lock().push(payload.to_vec());
        Ok((self.broadcaster.lock())(payload))
    }
}

pub fn ok_json(value: &Value) -> Result<Reply, TransportError> {
    Ok(Reply::Http {
        status: 200,
        body: value.to_string().into_bytes(),
    })
}

/// The path and decoded query of an HTTP wire.
pub fn http_parts(wire: &Wire) -> (String, std::collections::HashMap<String, String>) {
    let Wire::Http { url, .. } = wire else {
        panic!("not HTTP: {wire:?}");
    };
    let url = url::Url::parse(url).unwrap();
    (
        url.path().to_string(),
        url.query_pairs().into_owned().collect(),
    )
}

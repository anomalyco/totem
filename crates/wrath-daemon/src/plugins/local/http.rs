//! A request can select a resource on a configured endpoint, never an origin.
//! The same credential and response limits apply to polls and out-of-band stills.
use super::{tls, Endpoint};
use reqwest::{
    header::{HeaderMap, HeaderValue, AUTHORIZATION, COOKIE},
    Method,
};
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

#[derive(Default)]
pub(super) struct Client {
    login: Option<(Zeroizing<String>, Instant)>,
}

pub(super) fn headers(target: &Endpoint) -> Result<HeaderMap, String> {
    let mut headers = HeaderMap::new();
    let Some(secret) = target.credential()? else {
        return Ok(headers);
    };
    let secret = Zeroizing::new(secret);
    let (key, value) = match target.item["auth_kind"].as_str().unwrap_or("api_key") {
        "api_key" => (
            reqwest::header::HeaderName::from_static("x-api-key"),
            secret.to_string(),
        ),
        "session_cookie" => (COOKIE, format!("TOKEN={}", secret.as_str())),
        "bearer" => (AUTHORIZATION, format!("Bearer {}", secret.as_str())),
        _ => return Err("Unknown console credential".into()),
    };
    let mut value = HeaderValue::from_str(&value).map_err(|_| "Invalid credential")?;
    value.set_sensitive(true);
    headers.insert(key, value);
    Ok(headers)
}

fn pair(raw: &str, user: Option<&str>) -> Result<(String, String), String> {
    if let Some(user) = user {
        return Ok((user.into(), raw.into()));
    }
    if let Ok(value) = serde_json::from_str::<Value>(raw) {
        if let (Some(u), Some(p)) = (value["username"].as_str(), value["password"].as_str()) {
            return Ok((u.into(), p.into()));
        }
    }
    raw.split_once(':')
        .map(|(u, p)| (u.into(), p.into()))
        .ok_or("A user name and password are required".into())
}

async fn body(response: reqwest::Response, cap: usize) -> Result<Vec<u8>, String> {
    let mut response = response;
    if response.content_length().is_some_and(|n| n > cap as u64) {
        return Err("Response too large".into());
    }
    let mut data = Vec::new();
    while let Some(part) = response.chunk().await.map_err(|_| "Response interrupted")? {
        if data.len() + part.len() > cap {
            return Err("Response too large".into());
        }
        data.extend_from_slice(&part);
    }
    Ok(data)
}

impl Client {
    async fn token(
        &mut self,
        client: &reqwest::Client,
        origin: &str,
        credentials: (String, String),
    ) -> Result<&str, String> {
        if self
            .login
            .as_ref()
            .is_none_or(|(_, until)| *until <= Instant::now())
        {
            let login = json!([{"cmd":"Login","action":0,"param":{"User":{"Version":"0","userName":credentials.0,"password":credentials.1}}}]);
            let response = client
                .post(format!("{origin}/cgi-bin/api.cgi?cmd=Login"))
                .json(&login)
                .send()
                .await
                .map_err(|_| "Camera login failed")?;
            let result: Value = serde_json::from_slice(&body(response, 65536).await?)
                .map_err(|_| "Invalid camera login")?;
            let data = &result[0]["value"]["Token"];
            let name = data["name"]
                .as_str()
                .filter(|s| {
                    !s.is_empty()
                        && s.len() <= 256
                        && s.bytes()
                            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
                })
                .ok_or("Login refused")?;
            let ttl = data["leaseTime"].as_u64().unwrap_or(300).clamp(31, 86400) - 30;
            self.login = Some((
                Zeroizing::new(name.to_string()),
                Instant::now() + Duration::from_secs(ttl),
            ));
        }
        Ok(self.login.as_ref().expect("login").0.as_str())
    }

    async fn request(
        &mut self,
        target: &Endpoint,
        request: &Value,
        cap: usize,
    ) -> Result<(u16, Vec<u8>), String> {
        let path = request["path"]
            .as_str()
            .filter(|p| {
                p.starts_with('/')
                    && !p.starts_with("//")
                    && !p.contains(['#', '\\'])
                    && !p.contains("..")
                    && p.len() <= 2048
            })
            .ok_or("Bad path")?;
        let item = &target.item;
        let addr = target.address().await?;
        let host = item["host"].as_str().ok_or("Missing host")?.trim();
        let console = target.id == "unifi";
        let secure =
            console && !(item["allow_cleartext_loopback"] == true && addr.ip().is_loopback());
        let name = if secure {
            item["tls_server_name"].as_str().unwrap_or(host)
        } else {
            host
        };
        if name != host {
            config_host(name)?;
        }
        let authority = if name.contains(':') {
            format!("[{name}]")
        } else {
            name.to_string()
        };
        let scheme = if secure { "https" } else { "http" };
        let origin = format!("{scheme}://{authority}:{}", target.port());
        let mut build = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(
                item["connect_timeout_secs"]
                    .as_u64()
                    .unwrap_or(5)
                    .clamp(1, 30),
            ))
            .timeout(Duration::from_secs(
                item["request_timeout_secs"]
                    .as_u64()
                    .unwrap_or(10)
                    .clamp(1, 120),
            ))
            .resolve(name, addr);
        if secure {
            build = build.use_preconfigured_tls(tls::console(item)?);
        }
        let client = build.build().map_err(|_| "Invalid client")?;
        let method = match request["method"].as_str().unwrap_or("GET") {
            "GET" => Method::GET,
            "POST" if !console => Method::POST,
            _ => return Err("Invalid method".into()),
        };
        let mut req = client.request(method, format!("{origin}{path}"));
        if console {
            req = req.headers(headers(target)?);
        } else if let Some(secret) = target.credential()? {
            let secret = Zeroizing::new(secret);
            let user = item["username"].as_str();
            if item["backend"] == "reolink" {
                let token = self.token(&client, &origin, pair(&secret, user)?).await?;
                req = req.query(&[("token", token)]);
            } else if target.id == "ev" {
                let (u, p) = pair(&secret, user)?;
                req = req.basic_auth(u, Some(p));
            } else {
                let token = serde_json::from_str::<Value>(&secret).ok();
                req = req.bearer_auth(
                    token
                        .as_ref()
                        .and_then(|v| v["token"].as_str())
                        .unwrap_or(&secret),
                );
            }
        }
        for key in ["SOAPACTION", "Content-Type", "X-Requested-With", "Accept"] {
            if let Some(value) = request["headers"][key].as_str() {
                req = req.header(key, value);
            }
        }
        if let Some(text) = request["body"].as_str() {
            req = req.body(text.to_owned());
        } else if !request["body"].is_null() {
            req = req.json(&request["body"]);
        }
        let response = req.send().await.map_err(|err| {
            use std::error::Error;
            let mut cause = err.source();
            while let Some(source) = cause {
                if secure
                    && source
                        .to_string()
                        .to_ascii_lowercase()
                        .contains("certificate")
                {
                    return "UniFi console certificate was rejected";
                }
                cause = source.source();
            }
            "Device unavailable"
        })?;
        let status = response.status().as_u16();
        let bytes = body(response, cap).await?;
        if item["backend"] == "reolink"
            && (status == 401
                || serde_json::from_slice::<Value>(&bytes)
                    .ok()
                    .is_some_and(|v| {
                        v.as_array()
                            .into_iter()
                            .flatten()
                            .any(|row| row["error"]["rspCode"] == -6)
                    }))
        {
            self.login = None;
        }
        Ok((status, bytes))
    }

    pub(super) async fn fetch(
        &mut self,
        target: &Endpoint,
        request: Value,
    ) -> Result<Value, String> {
        let mut actual = target.clone();
        if target.id == "sonos" {
            let speaker = target.item["devices"]
                .as_array()
                .and_then(|rows| {
                    rows.iter().find(|r| {
                        r["host"] == request["host"] && r["speaker_id"] == request["speaker"]
                    })
                })
                .ok_or("Unknown speaker")?;
            actual.item["host"] = speaker["host"].clone();
            actual.item["port"] = speaker["port"].clone();
        }
        let cap = target.item["max_response_bytes"]
            .as_u64()
            .unwrap_or(2 << 20)
            .min(4 << 20) as usize;
        let (status, bytes) = self.request(&actual, &request, cap).await?;
        let text = String::from_utf8(bytes).map_err(|_| "Invalid text")?;
        Ok(json!({"status":status,"text":text}))
    }

    pub(super) async fn snapshot(
        &mut self,
        target: &Endpoint,
        path: String,
    ) -> Result<Vec<u8>, String> {
        let cap = target.item["max_response_bytes"]
            .as_u64()
            .unwrap_or(2 << 20)
            .min(wrath_server::MAX_SNAPSHOT_BYTES as u64);
        let (code, data) = self
            .request(target, &json!({"path":path}), cap as usize)
            .await?;
        if code != 200 {
            return Err("No snapshot".into());
        }
        Ok(data)
    }
}

fn config_host(name: &str) -> Result<(), String> {
    if name.parse::<std::net::IpAddr>().is_ok()
        || wrath_plugin_host::script_spec::check_host(name).is_err()
    {
        return Err("Invalid TLS server name".into());
    }
    Ok(())
}

//! End to end: several cameras on a real hub.
//!
//! A hub starts with no integrations. Through the HTTP routes only, two simulated ONVIF
//! cameras are added together with the camera form. Both appear as devices. One is then made
//! unreachable: it reads as not working with a plain reason while the other keeps working.
//! Finally it is removed from the form: its device is gone and the other camera still works.
//!
//! Each simulated camera is a tiny HTTP server on loopback that answers the ONVIF calls the
//! hub makes (device information, capabilities, profiles, stream address). Fixture addresses
//! are loopback; the advertised ones use the RFC 5737 documentation range and are rewritten.

use std::net::SocketAddr;
use std::path::{Path as FsPath, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_0123456789abcdef";
const VAULT_PASSPHRASE: &str = "totem-e2e-vault-passphrase";

/// Long enough for three missed checks at the camera form's five-second poll interval.
const WAIT: Duration = Duration::from_secs(45);

struct TempDir(PathBuf);

impl TempDir {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("totem-cameras-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&path).expect("temporary directory");
        Self(path)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn env(name: &str) -> Option<String> {
    match name {
        "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
        "TOTEM_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
        _ => None,
    }
}

/// A hub with its own parts only: no integration at all.
fn config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let raw = format!(
        r#"
[daemon]
bus_id = "cameras-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"

[vault]
enabled = true
path = "{dir}/vault.bin"
passphrase = "${{TOTEM_VAULT_KEY}}"
"#
    );
    DaemonConfig::from_toml_str_with_env(&raw, env).expect("fixture config")
}

// ---------------------------------------------------------------------------
// A simulated ONVIF camera
// ---------------------------------------------------------------------------

/// Address every fixture below advertises (RFC 5737); rewritten to the camera's own.
const ADVERTISED: &str = "http://192.0.2.10";

const DEVICE_INFORMATION: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetDeviceInformationResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Manufacturer>ExampleVendor</tds:Manufacturer><tds:Model>Model1</tds:Model></tds:GetDeviceInformationResponse></s:Body></s:Envelope>";

const CAPABILITIES: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetCapabilitiesResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Capabilities><tds:Device><tds:XAddr>http://192.0.2.10/onvif/device_service</tds:XAddr></tds:Device><tds:Media><tds:XAddr>http://192.0.2.10/onvif/media_service</tds:XAddr></tds:Media></tds:Capabilities></tds:GetCapabilitiesResponse></s:Body></s:Envelope>";

const PROFILES: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><trt:GetProfilesResponse xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\"><trt:Profiles token=\"profile_1\" fixed=\"true\"><tt:Name xmlns:tt=\"http://www.onvif.org/ver10/schema\">main</tt:Name><tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles></trt:GetProfilesResponse></s:Body></s:Envelope>";

const STREAM_URI: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><trt:GetStreamUriResponse xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\"><trt:MediaUri><tt:Uri xmlns:tt=\"http://www.onvif.org/ver10/schema\">http://192.0.2.10/mjpeg/stream?channel=1</tt:Uri></trt:MediaUri></trt:GetStreamUriResponse></s:Body></s:Envelope>";

/// One simulated camera: answers until it is stopped, then nothing listens at its address.
struct SimulatedCamera {
    addr: SocketAddr,
    requests: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl SimulatedCamera {
    async fn start() -> Self {
        let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("the camera binds a loopback port");
        let addr = listener.local_addr().expect("bound address");
        let base = format!("http://{addr}");
        let requests = Arc::new(AtomicUsize::new(0));
        let counted = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let Ok((stream, _)) = listener.accept().await else {
                    break;
                };
                counted.fetch_add(1, Ordering::SeqCst);
                let base = base.clone();
                tokio::spawn(answer(stream, base));
            }
        });
        Self { addr, requests, task }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    /// Unplugs the camera: its listener is dropped, so connecting is refused.
    async fn unplug(&self) {
        self.task.abort();
        while !self.task.is_finished() {
            tokio::task::yield_now().await;
        }
    }
}

impl Drop for SimulatedCamera {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Reads one request (headers and a `Content-Length` body) and answers the ONVIF call in it.
async fn answer(mut stream: tokio::net::TcpStream, base: String) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let Ok(read) = stream.read(&mut chunk).await else {
            return;
        };
        if read == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..read]);
        let text = String::from_utf8_lossy(&buf).to_string();
        if let Some(end) = text.find("\r\n\r\n") {
            let length = text
                .lines()
                .find_map(|line| line.to_ascii_lowercase().strip_prefix("content-length:").map(|v| v.trim().to_string()))
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(0);
            if buf.len() >= end + 4 + length {
                break;
            }
        }
        if buf.len() > 256 * 1024 {
            return;
        }
    }
    let request = String::from_utf8_lossy(&buf);
    let body = [
        ("GetDeviceInformation", DEVICE_INFORMATION),
        ("GetCapabilities", CAPABILITIES),
        ("GetProfiles", PROFILES),
        ("GetStreamUri", STREAM_URI),
    ]
    .into_iter()
    .find(|(action, _)| request.contains(action))
    .map(|(_, fixture)| fixture.replace(ADVERTISED, &base));
    let response = match body {
        Some(body) => format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/soap+xml\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_string(),
    };
    let _ = stream.write_all(response.as_bytes()).await;
    let _ = stream.shutdown().await;
}

// ---------------------------------------------------------------------------
// The app's side
// ---------------------------------------------------------------------------

struct Api {
    client: reqwest::Client,
    base: String,
}

impl Api {
    fn new(daemon: &RunningDaemon) -> Self {
        Self {
            client: reqwest::Client::new(),
            base: format!("http://{}", daemon.http_addr()),
        }
    }

    async fn call(&self, method: reqwest::Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
        let mut request = self.client.request(method, format!("{}{path}", self.base)).bearer_auth(ROOT_TOKEN);
        if let Some(body) = body {
            request = request.json(&body);
        }
        let response = request.send().await.expect("request");
        let status = response.status();
        let text = response.text().await.expect("body");
        let body = if text.is_empty() { Value::Null } else { serde_json::from_str(&text).expect("json body") };
        (status, body)
    }

    async fn status(&self) -> Value {
        let (status, body) = self.call(reqwest::Method::GET, "/v1/integrations", None).await;
        assert_eq!(status, StatusCode::OK);
        body["integrations"]
            .as_array()
            .and_then(|list| list.iter().find(|entry| entry["id"] == "camera").cloned())
            .unwrap_or(Value::Null)
    }

    /// The camera devices, by path.
    async fn cameras(&self) -> Vec<Value> {
        let (status, body) = self.call(reqwest::Method::GET, "/v1/devices", None).await;
        assert_eq!(status, StatusCode::OK);
        body["devices"]
            .as_array()
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .filter(|device| device["path"].as_str().is_some_and(|path| path.starts_with("/cameras/")))
            .collect()
    }

    /// Waits until `check` holds for the camera devices and the integration's status.
    async fn wait_for(&self, what: &str, check: impl Fn(&[Value], &Value) -> bool) -> (Vec<Value>, Value) {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let cameras = self.cameras().await;
            let status = self.status().await;
            if check(&cameras, &status) {
                return (cameras, status);
            }
            assert!(tokio::time::Instant::now() < deadline, "{what}: {cameras:?} {status}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

fn camera<'a>(cameras: &'a [Value], path: &str) -> Option<&'a Value> {
    cameras.iter().find(|device| device["path"] == path)
}

fn working(cameras: &[Value], path: &str) -> bool {
    camera(cameras, path).is_some_and(|device| device["available"] == true)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_cameras_work_apart_one_that_stops_answering_is_named_and_one_can_be_removed() {
    let dir = TempDir::new();
    let porch = SimulatedCamera::start().await;
    let garden = SimulatedCamera::start().await;
    let daemon = DaemonRuntime::start(config(&dir.0)).await.expect("hub starts");
    let api = Api::new(&daemon);

    // The form takes several cameras.
    let (_, catalog) = api.call(reqwest::Method::GET, "/v1/integrations/catalog", None).await;
    let entry = catalog["integrations"]
        .as_array()
        .and_then(|list| list.iter().find(|entry| entry["id"] == "camera").cloned())
        .expect("camera is in the catalog");
    assert_eq!(entry["fields"][0]["kind"], "group");
    assert_eq!(entry["fields"][0]["max_items"], 32);

    // Two cameras added together.
    let (status, added) = api
        .call(
            reqwest::Method::POST,
            "/v1/integrations/camera",
            Some(json!({"values": {"devices": [
                {"name": "Porch", "host": "127.0.0.1", "port": porch.port()},
                {"name": "Garden", "host": "127.0.0.1", "port": garden.port()}]}})),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");

    // Both appear as devices of the camera integration, each under its own name, and work.
    let (cameras, status) = api
        .wait_for("both cameras work", |cameras, status| {
            working(cameras, "/cameras/porch") && working(cameras, "/cameras/garden") && status["state"] == "running"
        })
        .await;
    let mut listed: Vec<(String, String)> = cameras
        .iter()
        .map(|device| {
            (
                device["name"].as_str().unwrap_or_default().to_string(),
                device["integration"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    listed.sort();
    assert_eq!(
        listed,
        [("Garden".to_string(), "camera".to_string()), ("Porch".to_string(), "camera".to_string())]
    );
    assert!(status.get("message").is_none_or(Value::is_null), "{status}");

    // The porch camera stops answering. It reads as not working, with a plain reason, while
    // the garden camera keeps working.
    porch.unplug().await;
    let garden_before = garden.requests();
    let (cameras, status) = api
        .wait_for("the porch camera reads as not working", |cameras, status| {
            camera(cameras, "/cameras/porch").is_some_and(|device| device["available"] == false)
                && status["message"].as_str().is_some_and(|message| message.starts_with("Porch is not answering"))
        })
        .await;
    assert_eq!(camera(&cameras, "/cameras/porch").unwrap()["summary"], "Not answering");
    assert!(working(&cameras, "/cameras/garden"), "{cameras:?}");
    assert_eq!(status["state"], "running", "{status}");
    assert_eq!(
        status["message"],
        "Porch is not answering: check that it is switched on and connected to the network, and that its address in the integration's settings is right",
        "{status}"
    );
    assert!(garden.requests() > garden_before, "the garden camera is still being checked");

    // The porch camera is removed from the form; the garden camera stays and keeps working.
    let (status, changed) = api
        .call(
            reqwest::Method::PATCH,
            "/v1/integrations/camera",
            Some(json!({"values": {"devices": [{"name": "Garden", "host": "127.0.0.1", "port": garden.port()}]}})),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{changed}");
    let (cameras, status) = api
        .wait_for("only the garden camera is left, working", |cameras, status| {
            cameras.len() == 1 && working(cameras, "/cameras/garden") && status["state"] == "running"
        })
        .await;
    assert!(camera(&cameras, "/cameras/porch").is_none());
    assert!(status.get("message").is_none_or(Value::is_null), "{status}");
    assert!(daemon
        .bus()
        .paths()
        .match_glob(&totem_core::PathGlob::new("/cameras/porch").unwrap())
        .is_empty());
    let (_, settings) = api.call(reqwest::Method::GET, "/v1/integrations/camera/settings", None).await;
    assert_eq!(settings["values"]["devices"].as_array().map(Vec::len), Some(1), "{settings}");
    assert_eq!(settings["values"]["devices"][0]["name"], "Garden", "the name as typed");
    assert_eq!(settings["values"]["devices"][0]["id"], "garden");

    daemon.shutdown().await.expect("clean shutdown");
}

//! A camera whose saved password is missing from the vault fails on its own: the hub's other
//! cameras keep working, and that camera reads as not working with a plain reason.
//!
//! Before, the missing password stopped the whole camera integration, so every camera of the
//! home went dark because one sign-in could not be read.

use std::path::{Path as FsPath, PathBuf};
use std::time::Duration;

use reqwest::StatusCode;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use totem_adapter_vault::VaultStore;
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::{DaemonRuntime, RunningDaemon};

const ROOT_TOKEN: &str = "totem_e2e_root_token_cameras_vault_0123";
const VAULT_PASSPHRASE: &str = "totem-e2e-camera-vault-passphrase";
const WAIT: Duration = Duration::from_secs(30);

fn config(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    DaemonConfig::from_toml_str_with_env(
        &format!(
            "[daemon]\nbus_id = \"camera-password\"\nbind_addr = \"127.0.0.1:0\"\n\
             data_dir = \"{dir}\"\nstate_db = \"{dir}/state.db\"\n\
             root_token = \"${{TOTEM_ROOT_TOKEN}}\"\nlog_level = \"warn\"\n\n\
             [vault]\nenabled = true\npath = \"{dir}/vault.bin\"\n\
             passphrase = \"${{TOTEM_VAULT_KEY}}\"\n"
        ),
        |name| match name {
            "TOTEM_ROOT_TOKEN" => Some(ROOT_TOKEN.to_string()),
            "TOTEM_VAULT_KEY" => Some(VAULT_PASSPHRASE.to_string()),
            _ => None,
        },
    )
    .expect("fixture config")
}

const ADVERTISED: &str = "http://192.0.2.10";
const DEVICE_INFORMATION: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetDeviceInformationResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Manufacturer>ExampleVendor</tds:Manufacturer><tds:Model>Model1</tds:Model></tds:GetDeviceInformationResponse></s:Body></s:Envelope>";
const CAPABILITIES: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><tds:GetCapabilitiesResponse xmlns:tds=\"http://www.onvif.org/ver10/device/wsdl\"><tds:Capabilities><tds:Device><tds:XAddr>http://192.0.2.10/onvif/device_service</tds:XAddr></tds:Device><tds:Media><tds:XAddr>http://192.0.2.10/onvif/media_service</tds:XAddr></tds:Media></tds:Capabilities></tds:GetCapabilitiesResponse></s:Body></s:Envelope>";
const PROFILES: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><trt:GetProfilesResponse xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\"><trt:Profiles token=\"profile_1\" fixed=\"true\"><tt:Name xmlns:tt=\"http://www.onvif.org/ver10/schema\">main</tt:Name><tt:VideoEncoderConfiguration><tt:Encoding>H264</tt:Encoding><tt:Resolution><tt:Width>1920</tt:Width><tt:Height>1080</tt:Height></tt:Resolution></tt:VideoEncoderConfiguration></trt:Profiles></trt:GetProfilesResponse></s:Body></s:Envelope>";
const STREAM_URI: &str = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Body><trt:GetStreamUriResponse xmlns:trt=\"http://www.onvif.org/ver10/media/wsdl\"><trt:MediaUri><tt:Uri xmlns:tt=\"http://www.onvif.org/ver10/schema\">http://192.0.2.10/mjpeg/stream?channel=1</tt:Uri></trt:MediaUri></trt:GetStreamUriResponse></s:Body></s:Envelope>";

/// A simulated ONVIF camera on loopback, with no sign-in.
async fn simulated_camera() -> (u16, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.expect("bind");
    let port = listener.local_addr().expect("address").port();
    let base = format!("http://127.0.0.1:{port}");
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let base = base.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                loop {
                    let Ok(read) = stream.read(&mut chunk).await else { return };
                    if read == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..read]);
                    let text = String::from_utf8_lossy(&buf).to_string();
                    if let Some(end) = text.find("\r\n\r\n") {
                        let length = text
                            .lines()
                            .find_map(|line| {
                                line.to_ascii_lowercase()
                                    .strip_prefix("content-length:")
                                    .map(|v| v.trim().to_string())
                            })
                            .and_then(|v| v.parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + length {
                            break;
                        }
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
            });
        }
    });
    (port, task)
}

async fn call(daemon: &RunningDaemon, method: reqwest::Method, path: &str, body: Option<Value>) -> (StatusCode, Value) {
    let mut request = reqwest::Client::new()
        .request(method, format!("http://{}{path}", daemon.http_addr()))
        .bearer_auth(ROOT_TOKEN);
    if let Some(body) = body {
        request = request.json(&body);
    }
    let response = request.send().await.expect("request");
    let status = response.status();
    let text = response.text().await.expect("body");
    (status, if text.is_empty() { Value::Null } else { serde_json::from_str(&text).expect("json") })
}

async fn cameras_and_status(daemon: &RunningDaemon) -> (Vec<Value>, Value) {
    let (_, devices) = call(daemon, reqwest::Method::GET, "/v1/devices", None).await;
    let cameras = devices["devices"]
        .as_array()
        .cloned()
        .unwrap_or_default()
        .into_iter()
        .filter(|device| device["path"].as_str().is_some_and(|path| path.starts_with("/cameras/")))
        .collect();
    let (_, integrations) = call(daemon, reqwest::Method::GET, "/v1/integrations", None).await;
    let status = integrations["integrations"]
        .as_array()
        .and_then(|list| list.iter().find(|entry| entry["id"] == "camera").cloned())
        .unwrap_or(Value::Null);
    (cameras, status)
}

fn device<'a>(cameras: &'a [Value], path: &str) -> Option<&'a Value> {
    cameras.iter().find(|device| device["path"] == path)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_camera_whose_password_is_missing_fails_alone() {
    let dir: PathBuf = std::env::temp_dir().join(format!("totem-camera-password-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let (garden_port, _garden) = simulated_camera().await;

    // Two cameras from the app: the porch camera has a password, saved in the vault.
    let daemon = DaemonRuntime::start(config(&dir)).await.expect("hub starts");
    let (status, added) = call(
        &daemon,
        reqwest::Method::POST,
        "/v1/integrations/camera",
        Some(json!({"values": {"devices": [
            {"name": "Porch", "host": "127.0.0.1", "port": 9, "username": "admin", "password": "porch-password"},
            {"name": "Garden", "host": "127.0.0.1", "port": garden_port}]}})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    daemon.shutdown().await.expect("hub stops");

    // The porch camera's password goes missing from the vault.
    let vault = VaultStore::encrypted_file(dir.join("vault.bin"), VAULT_PASSPHRASE.as_bytes()).expect("open vault");
    let porch: Vec<_> = vault
        .list_metadata(None)
        .expect("list")
        .into_iter()
        .filter(|meta| meta.adapter_id.as_str().contains("porch"))
        .collect();
    assert!(!porch.is_empty(), "the porch password was saved in the vault");
    for meta in porch {
        assert!(vault.delete(&meta.adapter_id, &meta.secret_name).expect("delete"));
    }
    drop(vault);

    // The garden camera still works; the porch camera reads as not working, with the reason.
    let daemon = DaemonRuntime::start(config(&dir)).await.expect("hub starts again");
    let deadline = tokio::time::Instant::now() + WAIT;
    let (cameras, status) = loop {
        let (cameras, status) = cameras_and_status(&daemon).await;
        let garden_works = device(&cameras, "/cameras/garden").is_some_and(|d| d["available"] == true);
        let porch_down = device(&cameras, "/cameras/porch").is_some_and(|d| d["available"] == false);
        // The integration's message follows the device's state on its next health check.
        let reason_said = status["message"].as_str().is_some_and(|m| m.contains("password"));
        if garden_works && porch_down && status["state"] == "running" && reason_said {
            break (cameras, status);
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the garden camera works and only the porch camera fails, saying its password is missing: {cameras:?} {status}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    let message = status["message"].as_str().unwrap_or_default();
    assert!(!message.contains("secret://") && !message.contains("vault.bin"), "{status}");
    assert_eq!(cameras.len(), 2, "{cameras:?}");
    daemon.shutdown().await.expect("hub stops");
    let _ = std::fs::remove_dir_all(&dir);
}

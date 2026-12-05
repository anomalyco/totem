//! End to end on a real hub: it answers the names in `[daemon] allowed_hosts` and loopback,
//! refuses every other name a web page could point at it, refuses changes sent by another
//! site, and sends its hardening headers on every answer.

use std::path::{Path as FsPath, PathBuf};

use reqwest::header::{HOST, ORIGIN};
use reqwest::{Method, StatusCode};
use serde_json::{json, Value};
use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

const ROOT_TOKEN: &str = "totem_e2e_root_token_0123456789abcdef";

struct TempDir(PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn load(dir: &FsPath) -> DaemonConfig {
    let dir = dir.display();
    let toml = format!(
        r#"
[daemon]
bus_id = "front-door-e2e"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
allowed_hosts = ["totem.home.arpa"]
"#
    );
    DaemonConfig::from_toml_str_with_env(&toml, |name| {
        (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string())
    })
    .expect("fixture config")
}

#[tokio::test]
async fn the_hub_answers_only_its_own_names_and_changes_from_its_own_pages() {
    let dir = TempDir(
        std::env::temp_dir().join(format!("totem-front-door-e2e-{}", uuid::Uuid::now_v7())),
    );
    std::fs::create_dir_all(&dir.0).expect("temporary directory");
    let daemon = DaemonRuntime::start(load(&dir.0))
        .await
        .expect("hub starts");
    let addr = daemon.http_addr();
    let port = addr.port();
    let client = reqwest::Client::new();
    let call =
        |method: Method, path: &str, host: String, origin: Option<String>, body: Option<Value>| {
            let mut request = client
                .request(method, format!("http://{addr}{path}"))
                .bearer_auth(ROOT_TOKEN)
                .header(HOST, host);
            if let Some(origin) = origin {
                request = request.header(ORIGIN, origin);
            }
            if let Some(body) = body {
                request = request.json(&body);
            }
            request.send()
        };

    // A rebound name is refused, with the token or without, for the API and the app alike.
    for path in ["/v1/health", "/v1/hub", "/v1/approvals", "/"] {
        let refused = call(
            Method::GET,
            path,
            format!("evil.example:{port}"),
            None,
            None,
        )
        .await
        .expect("request");
        assert_eq!(refused.status(), StatusCode::MISDIRECTED_REQUEST, "{path}");
        let text = refused.text().await.expect("body");
        assert!(text.contains("allowed_hosts"), "{path}: {text}");
    }

    // The listed name, loopback and the address are answered, with the hardening headers.
    for host in [
        format!("totem.home.arpa:{port}"),
        format!("localhost:{port}"),
        addr.to_string(),
    ] {
        let answered = call(Method::GET, "/v1/approvals", host.clone(), None, None)
            .await
            .expect("request");
        assert_eq!(answered.status(), StatusCode::OK, "{host}");
        assert_eq!(answered.headers()["x-frame-options"], "DENY");
        let page = call(Method::GET, "/", host.clone(), None, None)
            .await
            .expect("request");
        assert_eq!(page.headers()["x-frame-options"], "DENY", "{host}");
        let policy = page.headers()["content-security-policy"]
            .to_str()
            .expect("ascii");
        assert!(
            policy.contains("frame-ancestors 'none'"),
            "{host}: {policy}"
        );
    }

    // A change sent by another site is refused and changes nothing.
    let cross = call(
        Method::POST,
        "/v1/rooms",
        format!("127.0.0.1:{port}"),
        Some("https://evil.example".to_string()),
        Some(json!({ "name": "Den" })),
    )
    .await
    .expect("request");
    assert_eq!(cross.status(), StatusCode::FORBIDDEN);
    let rooms: Value = call(Method::GET, "/v1/rooms", addr.to_string(), None, None)
        .await
        .expect("request")
        .json()
        .await
        .expect("rooms");
    assert_eq!(rooms["rooms"], json!([]), "the refused change made a room");

    // The same change from the hub's own page, opened by its listed name, goes through.
    let own = call(
        Method::POST,
        "/v1/rooms",
        format!("totem.home.arpa:{port}"),
        Some(format!("http://totem.home.arpa:{port}")),
        Some(json!({ "name": "Den" })),
    )
    .await
    .expect("request");
    assert_eq!(own.status(), StatusCode::CREATED);
    assert!(own.headers().get("access-control-allow-origin").is_none());

    daemon.shutdown().await.expect("clean shutdown");
}

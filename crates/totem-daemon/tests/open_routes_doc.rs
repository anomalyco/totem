//! The routes the docs call open answer as the docs say, with no token and with a wrong one.
//!
//! `GET /v1/hub`, `/v1/health` and `/v1/openapi.json` need no token. A token that is sent is
//! still checked, so a wrong one is refused with 401: that is how an app learns its token no
//! longer works. Before, the docs said only "No token needed", and a script that sent an old
//! token to an open route was surprised by a 401.

use std::path::{Path, PathBuf};

use totem_daemon::config::DaemonConfig;
use totem_daemon::runtime::DaemonRuntime;

const ROOT_TOKEN: &str = "totem_e2e_root_token_open_routes_doc_0123456";
const OPEN_ROUTES: [&str; 3] = ["/v1/hub", "/v1/health", "/v1/openapi.json"];

struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn config(dir: &Path) -> DaemonConfig {
    let dir = dir.display();
    let text = format!(
        r#"
[daemon]
bus_id = "open-routes-doc"
bind_addr = "127.0.0.1:0"
data_dir = "{dir}"
state_db = "{dir}/state.db"
root_token = "${{TOTEM_ROOT_TOKEN}}"
log_level = "warn"
"#
    );
    DaemonConfig::from_toml_str_with_env(&text, |name| (name == "TOTEM_ROOT_TOKEN").then(|| ROOT_TOKEN.to_string()))
        .expect("fixture config")
}

fn api_doc() -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs").join("api.md")).expect("the API page")
}

#[tokio::test]
async fn an_open_route_answers_without_a_token_and_refuses_a_wrong_one_as_the_docs_say() {
    let dir = std::env::temp_dir().join(format!("totem-open-routes-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&dir).expect("scratch");
    let scratch = Scratch(dir);
    let daemon = DaemonRuntime::start(config(&scratch.0)).await.expect("the hub starts");
    let client = reqwest::Client::new();
    for route in OPEN_ROUTES {
        let url = format!("http://{}{route}", daemon.http_addr());
        let open = client.get(&url).send().await.expect("request");
        assert_eq!(open.status().as_u16(), 200, "{route} without a token");
        let wrong = client.get(&url).bearer_auth("totem_p_not_a_real_token").send().await.expect("request");
        assert_eq!(wrong.status().as_u16(), 401, "{route} with a wrong token");
    }
    daemon.shutdown().await.expect("the hub stops");

    // The docs say both halves, for every open route they list.
    let doc = api_doc();
    assert!(
        doc.contains("A token that is sent is still checked: a wrong or revoked one is refused with `401`"),
        "docs/api.md must say that an open route refuses a wrong token"
    );
    for route in ["`GET /v1/hub`", "`GET /v1/health`"] {
        let row = doc.lines().find(|line| line.starts_with(&format!("| {route}"))).expect(route);
        assert!(row.contains("No token needed"), "{row}");
    }
}

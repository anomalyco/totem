//! Opt-in smoke test against a live Genie account.
//!
//! Ignored by default: a normal `cargo test` never runs it and never touches the network. Run it
//! by hand with a real account:
//!
//! ```sh
//! GENIE_BASE_URL=https://<partner api origin>/v1 \
//! GENIE_TOKEN=<OAuth2 access token> \
//! GENIE_API_KEY=<partner API key> \
//!   cargo test -p totem-adapter-aladdin --test live_genie_smoke -- --ignored --nocapture
//! ```
//!
//! `GENIE_API_MODE=genie_mobile` selects the mobile gateway surface instead of the partner API.
//!
//! It is read-only on purpose: it performs one `GET /devices`, prints the raw body so it can be
//! scrubbed and saved under `tests/fixtures/genie/`, and checks that the codec decodes it. It
//! never sends a door command, because a test must not move a real garage door with nobody
//! watching it.

use std::time::Duration;

use totem_adapter_aladdin::codec::AladdinCodec;
use totem_adapter_sdk::pure::{PollAdapter, ThingDelta};

fn required(name: &str) -> String {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| panic!("{name} must be set to run the live Genie smoke test"))
}

#[tokio::test]
#[ignore = "live Genie account"]
async fn live_genie_account_poll_decodes() {
    let base_url = required("GENIE_BASE_URL");
    let token = required("GENIE_TOKEN");
    let api_key = required("GENIE_API_KEY");
    let codec = match std::env::var("GENIE_API_MODE").ok().as_deref() {
        None | Some("" | "genie_oauth2") => AladdinCodec::genie_oauth2(),
        Some("genie_mobile") => AladdinCodec::genie_mobile(),
        Some(other) => panic!("GENIE_API_MODE must be genie_oauth2 or genie_mobile, got {other}"),
    };

    let spec = codec.poll_spec();
    spec.validate().expect("the poll spec is host-safe");
    let url = format!("{}{}", base_url.trim_end_matches('/'), spec.relative_path);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .expect("http client builds");
    let response = client
        .get(&url)
        .bearer_auth(&token)
        .header("x-api-key", &api_key)
        .header("accept", "application/json")
        .send()
        .await
        .unwrap_or_else(|err| panic!("GET {url} failed: {err}"));
    let status = response.status().as_u16();
    let body = response.bytes().await.expect("response body reads");

    println!("GET {url} -> HTTP {status}");
    println!("--- raw body (scrub ids, serials and names before saving as a fixture) ---");
    println!("{}", String::from_utf8_lossy(&body));
    println!("--- end raw body ---");

    assert!(
        (200..300).contains(&status),
        "the live account answered HTTP {status}"
    );
    let (_, deltas) = codec
        .decode_poll(&Default::default(), status, &body)
        .unwrap_or_else(|err| panic!("the codec could not decode the live body: {err:?}"));
    for delta in &deltas {
        if let ThingDelta::Upsert { key, state, .. } = delta {
            println!("{} -> {state}", key.as_str());
        }
    }
    assert!(
        !deltas.is_empty(),
        "the live account listed no door this codec could address"
    );
}

//! `wrathd access`: an id whose access was removed can be given access again, and every message
//! names a command that works.
//!
//! Before, `wrathd access mint` refused an id that had been revoked ("already exists ... remove it
//! with `wrathd access revoke`"), and revoking it again said there was nothing to remove: a loop
//! with no way out but choosing another id.

use std::path::Path;
use std::process::{Command, Output};

fn wrathd(home: &Path, config: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_wrathd"))
        .arg("--config")
        .arg(config)
        .args(args)
        .env("HOME", home)
        .env_remove("WRATH_CONFIG")
        .output()
        .expect("run wrathd")
}

fn text(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn token_of(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .find_map(|line| line.trim().strip_prefix("Token").map(|rest| rest.trim().to_string()))
        .expect("the token is printed")
}

#[test]
fn a_revoked_id_is_minted_again_and_the_messages_name_what_works() {
    let home = std::env::temp_dir().join(format!("wrathd-access-again-{}", uuid::Uuid::now_v7()));
    std::fs::create_dir_all(&home).expect("home");
    let config = home.join("wrath.toml");
    let init = Command::new(env!("CARGO_BIN_EXE_wrathd"))
        .args(["init", "--output"])
        .arg(&config)
        .env("HOME", &home)
        .env_remove("WRATH_CONFIG")
        .output()
        .expect("run wrathd init");
    assert!(init.status.success(), "{}", text(&init));

    let mint = ["access", "mint", "--id", "/principals/assistant", "--role", "agent", "--name", "Assistant"];
    let first = wrathd(&home, &config, &mint);
    assert!(first.status.success(), "{}", text(&first));
    let first_token = token_of(&first);

    // An active id is not minted twice, and the fix says how to give it a new token.
    let twice = wrathd(&home, &config, &mint);
    assert!(!twice.status.success());
    let said = text(&twice);
    assert!(said.contains("already has access"), "{said}");
    assert!(
        said.contains("wrathd access revoke --id /principals/assistant") && said.contains("mint it again"),
        "{said}"
    );

    let revoked = wrathd(&home, &config, &["access", "revoke", "--id", "/principals/assistant"]);
    assert!(revoked.status.success(), "{}", text(&revoked));

    // Revoking again says it is already removed and how to give access back.
    let again = wrathd(&home, &config, &["access", "revoke", "--id", "/principals/assistant"]);
    let said = text(&again);
    assert!(said.contains("already removed"), "{said}");
    assert!(said.contains("wrathd access mint --id /principals/assistant"), "{said}");

    // The same id is given access again, with a new token.
    let back = wrathd(&home, &config, &mint);
    assert!(back.status.success(), "minting a revoked id again: {}", text(&back));
    let new_token = token_of(&back);
    assert_ne!(new_token, first_token);

    let listed = wrathd(&home, &config, &["access", "list", "--json"]);
    let listed: serde_json::Value = serde_json::from_slice(&listed.stdout).expect("access list JSON");
    let rows: Vec<_> = listed["principals"]
        .as_array()
        .expect("principals")
        .iter()
        .filter(|row| row["principal"] == "/principals/assistant")
        .collect();
    assert_eq!(rows.len(), 1, "{listed}");
    assert_eq!(rows[0]["revoked"], false, "{listed}");

    let _ = std::fs::remove_dir_all(&home);
}

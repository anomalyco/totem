//! Shared descriptor used by the player adapters' conformance tests.
use wrath_adapter_sdk::wrath_core::{CoreError, Schema};

pub fn media_player_schema() -> Result<Schema, CoreError> {
    Ok(wrath_adapter_sdk::schemas::media_player_schema())
}

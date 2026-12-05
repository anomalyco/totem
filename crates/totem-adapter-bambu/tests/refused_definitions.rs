//! A message definition the hub refuses stops the integration with a reason naming it.

use std::sync::Arc;

use serde_json::json;
use totem_adapter_bambu::{bambu_schemas, build_bambu_adapter_with_vault, BambuConfig, BambuTransport, ChannelTransport};
use totem_adapter_sdk::testing::TestHarness;
use totem_adapter_sdk::totem_core::{Adapter, PrincipalId, Schema};
use totem_adapter_vault::{SecretEntry, SecretKind, SecretValue, VaultStore};

#[tokio::test]
async fn a_definition_another_part_of_the_hub_defines_differently_stops_it_with_its_name() {
    let harness = TestHarness::new();
    // The first of its own definitions the hub does not hold yet, registered differently first.
    let mine = bambu_schemas()
        .into_iter()
        .find(|mine| {
            harness
                .register_schema(Schema::new(mine.name.clone(), json!({"type": "object", "description": "another version"})))
                .is_ok()
        })
        .expect("a definition of its own");
    let vault = Arc::new(VaultStore::in_memory());
    vault
        .put(SecretEntry::new(
            PrincipalId::new("/adapters/bambu").expect("principal"),
            "bambu-access-code",
            Vec::new(),
            SecretKind::StaticToken,
            SecretValue::from_utf8("12345678"),
            None,
        ))
        .expect("sealed access code");
    let config = BambuConfig::new("01S00C123456789")
        .expect("config")
        .with_access_code_handle("secret://bambu-access-code")
        .expect("handle");
    let (transport, _inbound, _outbound) = ChannelTransport::pair();
    let adapter = Arc::new(
        build_bambu_adapter_with_vault(config, Arc::new(transport) as Arc<dyn BambuTransport>, vault)
            .expect("adapter builds"),
    );
    harness.mount_adapter(adapter.clone() as Arc<dyn Adapter>).await.expect("mount");
    let refused = adapter.wait_ready().await.expect_err("it must not run half working");
    let reason = refused.to_string();
    assert!(reason.contains(&format!("{} messages differently", mine.name)), "{reason}");
}

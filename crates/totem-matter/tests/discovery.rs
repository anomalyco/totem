//! `_matterc._udp` TXT records and `_matter._tcp` instance names, valid and hostile.

use std::collections::BTreeMap;

use totem_matter::discovery::{
    CommissionableTxt, CommissioningMode, DiscoveryError, OperationalInstance, MAX_TXT_ENTRIES,
};
use totem_matter::ids::{CompressedFabricId, IdError, NodeId, ProductId, VendorId};
use totem_matter::mrp::{ActiveThreshold, MrpInterval};

fn txt(pairs: &[(&'static str, &'static str)]) -> Result<CommissionableTxt, DiscoveryError> {
    CommissionableTxt::parse(pairs.iter().copied())
}

#[test]
fn a_full_commissionable_record_parses() {
    let record = txt(&[
        ("D", "3840"),
        ("CM", "2"),
        ("VP", "65521+32769"),
        ("DT", "266"),
        ("DN", "Kitchen Plug"),
        ("PH", "33"),
        ("SII", "5000"),
        ("SAI", "300"),
        ("SAT", "4000"),
        ("RI", "0400ABCDEF"),
        ("T", "1"),
    ])
    .unwrap();
    assert_eq!(record.discriminator.get(), 3840);
    assert_eq!(record.commissioning_mode, CommissioningMode::Enhanced);
    let vp = record.vendor_product.unwrap();
    assert_eq!(vp.vendor_id, VendorId::new(0xFFF1));
    assert_eq!(vp.product_id, Some(ProductId::new(0x8001)));
    assert_eq!(record.device_type, Some(266));
    assert_eq!(record.device_name.unwrap().as_str(), "Kitchen Plug");
    assert_eq!(record.pairing_hint, Some(33));
    assert_eq!(record.mrp.idle_interval, MrpInterval::from_millis(5000));
    assert_eq!(record.mrp.active_interval, MrpInterval::from_millis(300));
    assert_eq!(
        record.mrp.active_threshold,
        Some(ActiveThreshold::from_millis(4000))
    );
}

#[test]
fn a_minimal_record_parses_with_defaults() {
    let record = txt(&[("D", "0")]).unwrap();
    assert_eq!(record.discriminator.get(), 0);
    assert_eq!(record.commissioning_mode, CommissioningMode::Disabled);
    assert_eq!(record.vendor_product, None);
    assert_eq!(record.device_name, None);
    assert_eq!(record.mrp, Default::default());

    let vendor_only = txt(&[("D", "1"), ("VP", "4447"), ("CM", "1")]).unwrap();
    assert_eq!(vendor_only.vendor_product.unwrap().product_id, None);
    assert_eq!(vendor_only.commissioning_mode, CommissioningMode::Basic);
}

#[test]
fn the_discovery_crate_map_feeds_the_parser() {
    // `totem-adapter-discovery` hands TXT records over as a BTreeMap<String, String>.
    let map: BTreeMap<String, String> = [("D", "840"), ("CM", "1"), ("dn", "Lamp")]
        .into_iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
    let record =
        CommissionableTxt::parse(map.iter().map(|(k, v)| (k.as_str(), v.as_str()))).unwrap();
    assert_eq!(record.discriminator.get(), 840);
    assert_eq!(
        record.device_name.unwrap().as_str(),
        "Lamp",
        "keys ignore case"
    );
}

#[test]
fn raw_txt_strings_parse_and_the_first_occurrence_wins() {
    let raw: Vec<&[u8]> = vec![
        b"D=100",
        b"CM=1",
        b"D=200",
        b"flag",
        &[0xFF, b'=', b'1'],
        b"",
    ];
    let record = CommissionableTxt::parse_raw(raw).unwrap();
    assert_eq!(record.discriminator.get(), 100);
    let mixed_case = txt(&[("d", "5"), ("D", "6")]).unwrap();
    assert_eq!(mixed_case.discriminator.get(), 5);
}

#[test]
fn hostile_records_are_rejected_with_the_key_named() {
    let cases: Vec<(Vec<(&'static str, &'static str)>, DiscoveryError)> = vec![
        (vec![], DiscoveryError::MissingDiscriminator),
        (vec![("CM", "1")], DiscoveryError::MissingDiscriminator),
        (vec![("D", "4096")], DiscoveryError::InvalidValue("D")),
        (vec![("D", "-1")], DiscoveryError::InvalidValue("D")),
        (vec![("D", "+12")], DiscoveryError::InvalidValue("D")),
        (vec![("D", " 12")], DiscoveryError::InvalidValue("D")),
        (vec![("D", "0x10")], DiscoveryError::InvalidValue("D")),
        (vec![("D", "")], DiscoveryError::InvalidValue("D")),
        (
            vec![("D", "99999999999999999999")],
            DiscoveryError::InvalidValue("D"),
        ),
        (vec![("D", "１２")], DiscoveryError::InvalidValue("D")),
        (
            vec![("D", "1"), ("CM", "3")],
            DiscoveryError::InvalidValue("CM"),
        ),
        (
            vec![("D", "1"), ("VP", "65536")],
            DiscoveryError::InvalidValue("VP"),
        ),
        (
            vec![("D", "1"), ("VP", "1+65536")],
            DiscoveryError::InvalidValue("VP"),
        ),
        (
            vec![("D", "1"), ("VP", "1+")],
            DiscoveryError::InvalidValue("VP"),
        ),
        (
            vec![("D", "1"), ("VP", "+1")],
            DiscoveryError::InvalidValue("VP"),
        ),
        (
            vec![("D", "1"), ("VP", "1+2+3")],
            DiscoveryError::InvalidValue("VP"),
        ),
        (
            vec![("D", "1"), ("DT", "4294967296")],
            DiscoveryError::InvalidValue("DT"),
        ),
        (
            vec![
                ("D", "1"),
                ("DN", "a name that is far longer than thirty-two bytes"),
            ],
            DiscoveryError::InvalidValue("DN"),
        ),
        (
            vec![("D", "1"), ("DN", "bell\u{7}")],
            DiscoveryError::InvalidValue("DN"),
        ),
        (
            vec![("D", "1"), ("DN", "rtl\u{202E}")],
            DiscoveryError::InvalidValue("DN"),
        ),
        (
            vec![("D", "1"), ("DN", "iso\u{2066}late")],
            DiscoveryError::InvalidValue("DN"),
        ),
        (
            vec![("D", "1"), ("SII", "3600001")],
            DiscoveryError::InvalidValue("SII"),
        ),
        (
            vec![("D", "1"), ("SAI", "abc")],
            DiscoveryError::InvalidValue("SAI"),
        ),
        (
            vec![("D", "1"), ("SAT", "65536")],
            DiscoveryError::InvalidValue("SAT"),
        ),
        (
            vec![("D", "1"), ("PH", "1.5")],
            DiscoveryError::InvalidValue("PH"),
        ),
    ];
    for (pairs, expected) in cases {
        assert_eq!(txt(&pairs), Err(expected), "{pairs:?}");
    }
}

#[test]
fn device_names_allow_unicode_text_up_to_32_bytes() {
    let name = "Ålesund Kjøkken Lys 💡";
    assert!(name.len() <= 32);
    assert_eq!(
        txt(&[("D", "1"), ("DN", name)])
            .unwrap()
            .device_name
            .unwrap()
            .as_str(),
        name
    );
}

#[test]
fn too_many_entries_are_refused() {
    let keys: Vec<String> = (0..=MAX_TXT_ENTRIES).map(|i| format!("K{i}")).collect();
    let mut pairs: Vec<(&str, &str)> = vec![("D", "1")];
    pairs.extend(keys.iter().map(|k| (k.as_str(), "x")));
    assert_eq!(
        CommissionableTxt::parse(pairs),
        Err(DiscoveryError::TooManyEntries(MAX_TXT_ENTRIES))
    );
}

#[test]
fn operational_instance_names_round_trip() {
    let label = "2906C908D115D362-8FC7772401CD0696";
    let instance = OperationalInstance::parse(label).unwrap();
    assert_eq!(
        instance.compressed_fabric_id,
        CompressedFabricId::from_bytes([0x29, 0x06, 0xC9, 0x08, 0xD1, 0x15, 0xD3, 0x62])
    );
    assert_eq!(
        instance.node_id,
        NodeId::new(0x8FC7_7724_01CD_0696).unwrap()
    );
    assert_eq!(instance.to_string(), label);
    assert_eq!(
        OperationalInstance::parse(&label.to_lowercase()).unwrap(),
        instance,
        "either hex case is accepted"
    );
    assert_eq!(
        OperationalInstance::parse_fqdn(&format!("{label}._matter._tcp.local.")).unwrap(),
        instance
    );
    assert_eq!(
        OperationalInstance::parse_fqdn(&format!("{label}._matter._tcp")).unwrap(),
        instance
    );
    assert_eq!(label.parse::<OperationalInstance>().unwrap(), instance);
}

#[test]
fn hostile_instance_names_are_rejected() {
    let malformed = [
        "",
        "2906C908D115D362",
        "2906C908D115D362-",
        "2906C908D115D362_8FC7772401CD0696",
        "2906C908D115D362-8FC7772401CD069",
        "2906C908D115D362-8FC7772401CD06960",
        "2906C908D115D36-28FC7772401CD0696",
        "2906C908D115D36G-8FC7772401CD0696",
        "+906C908D115D362-8FC7772401CD0696",
        "2906C908D115D362-8FC7772401CD069\u{e9}",
        "2906C908D115D362--FC7772401CD0696",
    ];
    for name in malformed {
        assert_eq!(
            OperationalInstance::parse(name),
            Err(DiscoveryError::MalformedInstanceName),
            "{name:?}"
        );
    }
    assert_eq!(
        OperationalInstance::parse("2906C908D115D362-0000000000000000"),
        Err(DiscoveryError::Id(IdError::ZeroNodeId))
    );
    assert_eq!(
        OperationalInstance::parse("2906C908D115D362-FFFFFFFD00000001"),
        Err(DiscoveryError::Id(IdError::NotOperationalNodeId(
            0xFFFF_FFFD_0000_0001
        )))
    );
    assert_eq!(
        OperationalInstance::parse_fqdn("2906C908D115D362-8FC7772401CD0696._matterc._udp.local"),
        Err(DiscoveryError::MalformedInstanceName)
    );
}

#[test]
fn random_records_never_panic() {
    let keys = ["D", "CM", "VP", "DT", "DN", "PH", "SII", "SAI", "SAT", "x"];
    let alphabet: Vec<char> = "0123456789+-.xé\u{0} 9999999999".chars().collect();
    let mut s = 0xABCDEFu64;
    for _ in 0..20_000 {
        let mut owned: Vec<(String, String)> = Vec::new();
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        for i in 0..(s % 6) {
            let k = keys[((s >> (i * 4)) % keys.len() as u64) as usize];
            let len = (s >> (i * 3)) % 14;
            let v: String = (0..len)
                .map(|j| alphabet[((s >> ((i + j) % 50)) % alphabet.len() as u64) as usize])
                .collect();
            owned.push((k.to_string(), v));
        }
        let _ = CommissionableTxt::parse(owned.iter().map(|(k, v)| (k.as_str(), v.as_str())));
        let label: String = owned.iter().map(|(_, v)| v.as_str()).collect();
        let _ = OperationalInstance::parse(&label);
        let _ = OperationalInstance::parse_fqdn(&label);
    }
}

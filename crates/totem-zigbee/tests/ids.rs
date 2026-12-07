//! Boundary newtypes: each rejects every value the specification does not allow.

use totem_zigbee::ids::{
    AddressKind, Broadcast, EndpointId, Eui64, ExtendedPanId, IdError, LinkKey, NetworkKey, PanId,
    PermitJoinSecs, ProfileId, RadioChannel, ShortAddr, TxPower, UnicastAddr,
};

#[test]
fn eui64_parses_and_displays_canonical_colon_hex() {
    let eui: Eui64 = "00:0D:6F:00:0A:BC:DE:F0".parse().unwrap();
    assert_eq!(eui.to_string(), "00:0d:6f:00:0a:bc:de:f0");
    assert_eq!(eui.to_string().parse::<Eui64>().unwrap(), eui);
    assert_eq!(eui.as_u64(), 0x000D_6F00_0ABC_DEF0);
    assert_eq!(
        eui.to_le_bytes(),
        [0xF0, 0xDE, 0xBC, 0x0A, 0x00, 0x6F, 0x0D, 0x00]
    );
    assert_eq!(Eui64::from_le_bytes(eui.to_le_bytes()).unwrap(), eui);
    assert_eq!(format!("{eui:?}"), "Eui64(00:0d:6f:00:0a:bc:de:f0)");
}

#[test]
fn eui64_rejects_zero_all_ones_and_malformed_text() {
    assert_eq!(Eui64::from_u64(0), Err(IdError::ZeroEui64));
    assert_eq!(Eui64::from_u64(u64::MAX), Err(IdError::BroadcastEui64));
    for bad in [
        "",
        "00:0d:6f:00:0a:bc:de",
        "00:0d:6f:00:0a:bc:de:f0:11",
        "000d6f000abcdef0",
        "00:0d:6f:00:0a:bc:de:g0",
        "0:0d:6f:00:0a:bc:de:f0",
        "00-0d-6f-00-0a-bc-de-f0",
    ] {
        assert_eq!(
            bad.parse::<Eui64>(),
            Err(IdError::MalformedEui64),
            "{bad:?}"
        );
    }
    assert_eq!(
        "00:00:00:00:00:00:00:00".parse::<Eui64>(),
        Err(IdError::ZeroEui64)
    );
}

#[test]
fn short_addresses_split_unicast_from_broadcast() {
    assert_eq!(
        ShortAddr::new(0x0000).kind(),
        AddressKind::Unicast(UnicastAddr::COORDINATOR)
    );
    assert!(ShortAddr::new(0xFFF7).unicast().is_some());
    assert_eq!(
        ShortAddr::new(0xFFFF).kind(),
        AddressKind::Broadcast(Broadcast::AllDevices)
    );
    assert_eq!(
        ShortAddr::new(0xFFFD).kind(),
        AddressKind::Broadcast(Broadcast::RxOnWhenIdle)
    );
    assert_eq!(
        ShortAddr::new(0xFFFC).kind(),
        AddressKind::Broadcast(Broadcast::RoutersAndCoordinator)
    );
    assert_eq!(
        ShortAddr::new(0xFFF8).kind(),
        AddressKind::Broadcast(Broadcast::Reserved(0xFFF8))
    );
    for raw in 0xFFF8..=0xFFFF {
        assert!(ShortAddr::new(raw).is_broadcast());
        assert_eq!(UnicastAddr::new(raw), Err(IdError::NotUnicast(raw)));
    }
    assert_eq!(
        UnicastAddr::new(0x1234).unwrap().short(),
        ShortAddr::new(0x1234)
    );
}

#[test]
fn pan_ids_exclude_reserved_values() {
    assert_eq!(PanId::new(0), Err(IdError::ReservedPanId(0)));
    assert_eq!(PanId::new(0xFFFF), Err(IdError::ReservedPanId(0xFFFF)));
    assert_eq!(PanId::new(0x1A62).unwrap().get(), 0x1A62);
    assert_eq!(
        ExtendedPanId::new([0; 8]),
        Err(IdError::ReservedExtendedPanId)
    );
    assert_eq!(
        ExtendedPanId::new([0xFF; 8]),
        Err(IdError::ReservedExtendedPanId)
    );
    let ext = ExtendedPanId::new([0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0xDD, 0x01]).unwrap();
    assert_eq!(
        ExtendedPanId::from_le_bytes(ext.to_le_bytes()).unwrap(),
        ext
    );
}

#[test]
fn radio_channels_are_strictly_11_to_26() {
    for raw in 0..=255u8 {
        assert_eq!(
            RadioChannel::new(raw).is_ok(),
            (11..=26).contains(&raw),
            "{raw}"
        );
    }
    assert_eq!(RadioChannel::new(11).unwrap().mask(), 0x0000_0800);
    assert_eq!(RadioChannel::new(26).unwrap().mask(), 0x0400_0000);
}

#[test]
fn endpoints_separate_zdo_application_and_reserved() {
    assert!(EndpointId::new(0).unwrap().is_zdo());
    assert_eq!(
        EndpointId::application(0),
        Err(IdError::NotApplicationEndpoint)
    );
    assert_eq!(EndpointId::application(1).unwrap().get(), 1);
    assert_eq!(EndpointId::application(240).unwrap().get(), 240);
    assert_eq!(
        EndpointId::application(242),
        Err(IdError::EndpointOutOfRange(242))
    );
    assert_eq!(EndpointId::new(255), Err(IdError::EndpointOutOfRange(255)));
}

#[test]
fn permit_join_never_opens_forever() {
    assert_eq!(PermitJoinSecs::new(255), Err(IdError::PermitJoinForever));
    assert_eq!(
        PermitJoinSecs::try_from(255u8),
        Err(IdError::PermitJoinForever)
    );
    assert_eq!(PermitJoinSecs::new(254).unwrap(), PermitJoinSecs::MAX);
    assert!(PermitJoinSecs::new(0).unwrap().is_closed());
    assert!(!PermitJoinSecs::new(60).unwrap().is_closed());
}

#[test]
fn keys_are_redacted_compared_without_early_exit_and_never_zero() {
    let bytes = [
        0x01, 0x03, 0x05, 0x07, 0x09, 0x0B, 0x0D, 0x0F, 0x00, 0x02, 0x04, 0x06, 0x08, 0x0A, 0x0C,
        0x0D,
    ];
    let key = NetworkKey::new(bytes).unwrap();
    let text = format!("{key:?}");
    assert_eq!(text, "NetworkKey(<redacted>)");
    assert!(!text.contains("0d"), "no key byte in Debug");
    assert_eq!(key, NetworkKey::new(bytes).unwrap());
    let mut other = bytes;
    other[15] ^= 1;
    assert_ne!(key, NetworkKey::new(other).unwrap());
    assert_eq!(NetworkKey::new([0; 16]).unwrap_err(), IdError::ZeroKey);
    assert_eq!(
        format!("{:?}", LinkKey::zigbee_alliance_09()),
        "LinkKey(<redacted>)"
    );
    assert_eq!(
        LinkKey::zigbee_alliance_09().expose_secret(),
        b"ZigBeeAlliance09"
    );
}

#[test]
fn profiles_and_tx_power() {
    assert_eq!(ProfileId::HOME_AUTOMATION.get(), 0x0104);
    assert_eq!(ProfileId::ZDO.get(), 0x0000);
    assert!(TxPower::new(21).is_err());
    assert!(TxPower::new(-21).is_err());
    assert_eq!(TxPower::new(8).unwrap().get(), 8);
}

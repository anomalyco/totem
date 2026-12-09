//! Cluster codecs: every command and attribute of the eight clusters round-trips through
//! the Interaction Model wire format, and malformed or out-of-range TLV is refused.

mod support;

use support::TestRng;
use totem_matter::clusters::administrator_commissioning::{
    self as admin, AdministratorCommissioningAttribute, CommissioningTimeout,
    OpenBasicCommissioningWindow, OpenCommissioningWindow, RevokeCommissioning, WindowStatus,
};
use totem_matter::clusters::basic_information::{self as basic, BasicInformationAttribute, Label};
use totem_matter::clusters::color_control::{
    self as color, ColorControlAttribute, ColorCoordinate, ColorMode, Hue, HueDirection, Mireds,
    MoveToColor, MoveToColorTemperature, MoveToHue, MoveToHueAndSaturation, MoveToSaturation,
    Saturation, StopMoveStep,
};
use totem_matter::clusters::descriptor::{self, DescriptorAttribute, DeviceType};
use totem_matter::clusters::identify::{self, Identify, IdentifyAttribute, TriggerEffect};
use totem_matter::clusters::general_commissioning::{
    self as gc, ArmFailSafe, ArmFailSafeResponse, BasicCommissioningInfo, CommissioningComplete,
    CommissioningCompleteResponse, CommissioningError, CountryCode, GeneralCommissioningAttribute,
    RegulatoryLocation, SetRegulatoryConfig, SetRegulatoryConfigResponse,
};
use totem_matter::clusters::level_control::{
    self as level, Direction, Level, LevelControlAttribute, Move, MoveToLevel, MoveToLevelFields,
    MoveToLevelWithOnOff, Step, Stop,
};
use totem_matter::clusters::on_off::{
    self, Off, On, OnOffAttribute, OnWithTimedOff, StartUpOnOff, Toggle,
};
use totem_matter::clusters::operational_credentials::{
    self as opcreds, AddNoc, AddTrustedRootCertificate, AttestationRequest, AttestationResponse,
    CertificateChainRequest, CertificateChainResponse, CertificateType, CsrRequest, CsrResponse,
    FabricDescriptor, NocResponse, NocStatus, OperationalCredentialsAttribute, RemoveFabric,
    UpdateFabricLabel,
};
use totem_matter::clusters::{
    global, BoundedText, ClusterAttribute, ClusterCommand, ClusterError, FabricIndex,
};
use totem_matter::crypto::{PrivateKey, Signer};
use totem_matter::ids::{FabricId, NodeId, ProductId, VendorId};
use totem_matter::im::{AttributeId, ClusterId, CommandId, EndpointId, FieldError, InvokeRequest};
use totem_matter::onboarding::{Discriminator, Passcode};
use totem_matter::secret::Ipk;
use totem_matter::secure_channel::{Pbkdf2Iterations, Pbkdf2Salt};
use totem_matter::spake2p::ProverSecrets;
use totem_matter::tlv::{TlvStructure, TlvValue};

/// Sends `command` through an InvokeRequest on the wire and parses it back, using a
/// TimedWindow when `C::TIMED` is true and an untimed InvokeRequest otherwise.
fn over_the_wire<C: ClusterCommand>(command: &C) -> C {
    let data = command.to_command_data(EndpointId::new(1)).unwrap();
    let request = if C::TIMED {
        // Untimed submission must be refused for timed commands.
        assert!(InvokeRequest::new(vec![data.clone()]).is_err());
        let timeout = core::num::NonZeroU16::new(500).unwrap();
        let t0 = totem_matter::clock::Instant::from_millis(1_000);
        let (pending, _) = totem_matter::im::TimedRequest::start(timeout, t0);
        let ok = totem_matter::im::StatusResponse::SUCCESS.encode();
        let window = pending.on_status_response(&ok, t0).unwrap();
        window.invoke(vec![data], t0).unwrap()
    } else {
        InvokeRequest::new(vec![data]).unwrap()
    };
    assert_eq!(request.is_timed(), C::TIMED);
    let decoded = InvokeRequest::decode(&request.encode()).unwrap();
    let [data] = decoded.commands() else {
        panic!("one command expected")
    };
    assert_eq!(data.path.cluster, C::CLUSTER);
    assert_eq!(data.path.command, C::COMMAND);
    C::from_command_data(data).unwrap()
}

fn round_trip<C: ClusterCommand + PartialEq + core::fmt::Debug>(command: C) {
    assert_eq!(over_the_wire(&command), command);
}

fn attr_round_trip<A: ClusterAttribute + PartialEq + core::fmt::Debug>(values: Vec<A>) {
    for value in values {
        let tlv = value.to_tlv();
        assert_eq!(
            A::decode(value.id(), &tlv).unwrap(),
            Some(value),
            "attribute round trip"
        );
    }
}

fn fields(pairs: &[(u8, TlvValue)]) -> TlvStructure {
    let mut s = TlvStructure::new();
    for (tag, v) in pairs {
        s = s.with_context(*tag, v.clone()).unwrap();
    }
    s
}

fn invalid(tag: u8) -> ClusterError {
    ClusterError::Field(FieldError::Invalid(tag))
}

fn missing(tag: u8) -> ClusterError {
    ClusterError::Field(FieldError::Missing(tag))
}

#[test]
fn cluster_ids_are_the_specified_ones() {
    assert_eq!(descriptor::ID, ClusterId::new(0x001D));
    assert_eq!(basic::ID, ClusterId::new(0x0028));
    assert_eq!(gc::ID, ClusterId::new(0x0030));
    assert_eq!(opcreds::ID, ClusterId::new(0x003E));
    assert_eq!(admin::ID, ClusterId::new(0x003C));
    assert_eq!(on_off::ID, ClusterId::new(0x0006));
    assert_eq!(level::ID, ClusterId::new(0x0008));
    assert_eq!(color::ID, ClusterId::new(0x0300));
    assert_eq!(global::FEATURE_MAP, AttributeId::new(0xFFFC));
    assert_eq!(global::CLUSTER_REVISION, AttributeId::new(0xFFFD));
}

#[test]
fn a_command_for_another_path_is_refused() {
    let data = On.to_command_data(EndpointId::new(1)).unwrap();
    assert_eq!(
        Off::from_command_data(&data).unwrap_err(),
        ClusterError::WrongCommand {
            got_cluster: 0x0006,
            got_command: 0x01
        }
    );
}

#[test]
fn descriptor_attributes_round_trip_and_refuse_bad_values() {
    attr_round_trip(vec![
        DescriptorAttribute::DeviceTypeList(vec![
            DeviceType {
                device_type: 0x0100,
                revision: 3,
            },
            DeviceType {
                device_type: 0x0013,
                revision: 1,
            },
        ]),
        DescriptorAttribute::ServerList(vec![on_off::ID, level::ID, descriptor::ID]),
        DescriptorAttribute::ClientList(vec![]),
        DescriptorAttribute::PartsList(vec![EndpointId::new(1), EndpointId::new(2)]),
    ]);
    // Revision 0, an endpoint that does not fit 16 bits, a scalar where a list belongs.
    let zero_rev = TlvValue::Array(vec![TlvValue::Structure(fields(&[
        (0, TlvValue::UInt(0x100)),
        (1, TlvValue::UInt(0)),
    ]))]);
    assert!(DescriptorAttribute::decode(descriptor::DEVICE_TYPE_LIST, &zero_rev).is_err());
    let wide = TlvValue::Array(vec![TlvValue::UInt(70_000)]);
    assert_eq!(
        DescriptorAttribute::decode(descriptor::PARTS_LIST, &wide).unwrap_err(),
        ClusterError::InvalidAttribute(3)
    );
    assert!(DescriptorAttribute::decode(descriptor::SERVER_LIST, &TlvValue::UInt(6)).is_err());
    // An attribute this codec does not model is tolerated.
    assert_eq!(
        DescriptorAttribute::decode(AttributeId::new(0x0004), &TlvValue::Array(vec![])).unwrap(),
        None
    );
}

#[test]
fn basic_information_attributes_round_trip_and_bound_their_strings() {
    let label = |s: &str| Label::new(s).unwrap();
    attr_round_trip(vec![
        BasicInformationAttribute::DataModelRevision(17),
        BasicInformationAttribute::VendorName(label("Acme")),
        BasicInformationAttribute::VendorId(VendorId::new(0xFFF1)),
        BasicInformationAttribute::ProductName(label("Bulb")),
        BasicInformationAttribute::ProductId(ProductId::new(0x8000)),
        BasicInformationAttribute::NodeLabel(label("Kitchen")),
        BasicInformationAttribute::Location(BoundedText::new("GB").unwrap()),
        BasicInformationAttribute::HardwareVersion(2),
        BasicInformationAttribute::HardwareVersionString(BoundedText::new("rev B").unwrap()),
        BasicInformationAttribute::SoftwareVersion(0x0102_0304),
        BasicInformationAttribute::SoftwareVersionString(BoundedText::new("1.2.3").unwrap()),
        BasicInformationAttribute::SerialNumber(label("SN-1")),
        BasicInformationAttribute::Reachable(true),
        BasicInformationAttribute::UniqueId(label("u-1")),
    ]);
    let too_long = TlvValue::Utf8("x".repeat(33));
    assert_eq!(
        BasicInformationAttribute::decode(basic::NODE_LABEL, &too_long).unwrap_err(),
        ClusterError::InvalidAttribute(5)
    );
    assert!(Label::new("x".repeat(33)).is_none());
    assert!(
        BasicInformationAttribute::decode(basic::VENDOR_ID, &TlvValue::UInt(0x1_0000)).is_err()
    );
    assert!(BasicInformationAttribute::decode(basic::REACHABLE, &TlvValue::UInt(1)).is_err());
}

#[test]
fn general_commissioning_commands_round_trip() {
    round_trip(ArmFailSafe {
        expiry_length_s: 60,
        breadcrumb: 1,
    });
    round_trip(ArmFailSafe {
        expiry_length_s: 0,
        breadcrumb: 0,
    });
    round_trip(SetRegulatoryConfig {
        new_regulatory_config: RegulatoryLocation::IndoorOutdoor,
        country_code: CountryCode::new("XX").unwrap(),
        breadcrumb: 2,
    });
    round_trip(CommissioningComplete);
    for code in [0u8, 1, 2, 3, 4, 77] {
        let text = BoundedText::new("why").unwrap();
        round_trip(ArmFailSafeResponse {
            error_code: CommissioningError::from_raw(code),
            debug_text: text.clone(),
        });
        round_trip(SetRegulatoryConfigResponse {
            error_code: CommissioningError::from_raw(code),
            debug_text: text.clone(),
        });
        round_trip(CommissioningCompleteResponse {
            error_code: CommissioningError::from_raw(code),
            debug_text: text,
        });
    }
    assert!(CommissioningCompleteResponse {
        error_code: CommissioningError::Ok,
        debug_text: BoundedText::new("").unwrap()
    }
    .is_ok());
    assert_eq!(
        CommissioningError::from_raw(77),
        CommissioningError::Other(77)
    );
}

#[test]
fn general_commissioning_refuses_malformed_fields() {
    assert_eq!(
        ArmFailSafe::from_fields(&fields(&[(0, TlvValue::UInt(60))])).unwrap_err(),
        missing(1)
    );
    assert_eq!(
        ArmFailSafe::from_fields(&fields(&[
            (0, TlvValue::UInt(70_000)),
            (1, TlvValue::UInt(0))
        ]))
        .unwrap_err(),
        invalid(0)
    );
    let regulatory = |location: u64, country: &str| {
        fields(&[
            (0, TlvValue::UInt(location)),
            (1, TlvValue::Utf8(country.into())),
            (2, TlvValue::UInt(0)),
        ])
    };
    assert_eq!(
        SetRegulatoryConfig::from_fields(&regulatory(3, "US")).unwrap_err(),
        invalid(0)
    );
    for bad in ["usa", "us", "U", "U1"] {
        assert_eq!(
            SetRegulatoryConfig::from_fields(&regulatory(0, bad)).unwrap_err(),
            invalid(1),
            "{bad}"
        );
    }
    let long_debug = fields(&[(0, TlvValue::UInt(0)), (1, TlvValue::Utf8("d".repeat(129)))]);
    assert_eq!(
        ArmFailSafeResponse::from_fields(&long_debug).unwrap_err(),
        invalid(1)
    );
}

#[test]
fn general_commissioning_attributes_round_trip() {
    attr_round_trip(vec![
        GeneralCommissioningAttribute::Breadcrumb(u64::MAX),
        GeneralCommissioningAttribute::BasicCommissioningInfo(BasicCommissioningInfo {
            fail_safe_expiry_length_s: 60,
            max_cumulative_failsafe_s: 900,
        }),
        GeneralCommissioningAttribute::RegulatoryConfig(RegulatoryLocation::Indoor),
        GeneralCommissioningAttribute::LocationCapability(RegulatoryLocation::Outdoor),
        GeneralCommissioningAttribute::SupportsConcurrentConnection(true),
    ]);
    assert!(
        GeneralCommissioningAttribute::decode(gc::REGULATORY_CONFIG, &TlvValue::UInt(9)).is_err()
    );
}

#[test]
fn operational_credentials_commands_round_trip() {
    let mut rng = TestRng::new(5);
    let key = PrivateKey::generate(&mut rng);
    let signature = key.sign(b"elements").unwrap();
    round_trip(AttestationRequest {
        attestation_nonce: [7; 32],
    });
    round_trip(AttestationResponse {
        attestation_elements: vec![0x15, 0x18],
        attestation_signature: signature,
    });
    round_trip(CertificateChainRequest {
        certificate_type: CertificateType::Dac,
    });
    round_trip(CertificateChainRequest {
        certificate_type: CertificateType::Pai,
    });
    round_trip(CertificateChainResponse {
        certificate: vec![0x30; 400],
    });
    round_trip(CsrRequest {
        csr_nonce: [1; 32],
        is_for_update_noc: None,
    });
    round_trip(CsrRequest {
        csr_nonce: [1; 32],
        is_for_update_noc: Some(false),
    });
    round_trip(CsrResponse {
        nocsr_elements: vec![1, 2, 3],
        attestation_signature: signature,
    });
    round_trip(NocResponse {
        status_code: NocStatus::Ok,
        fabric_index: Some(FabricIndex::new(3).unwrap()),
        debug_text: None,
    });
    round_trip(NocResponse {
        status_code: NocStatus::from_raw(9),
        fabric_index: None,
        debug_text: Some(BoundedText::new("conflict").unwrap()),
    });
    round_trip(UpdateFabricLabel {
        label: BoundedText::new("Totem").unwrap(),
    });
    assert_eq!(UpdateFabricLabel::COMMAND, CommandId::new(0x09));
    round_trip(RemoveFabric {
        fabric_index: FabricIndex::new(254).unwrap(),
    });
    round_trip(AddTrustedRootCertificate {
        root_ca_certificate: vec![0x15; 200],
    });

    let add = AddNoc {
        noc_value: vec![0x15; 250],
        icac_value: None,
        ipk_value: Ipk::from_bytes([0x42; 16]),
        case_admin_subject: 0xFFFF_FFFD_0001_0001,
        admin_vendor_id: VendorId::new(0xFFF1),
    };
    let back = over_the_wire(&add);
    assert_eq!(back.noc_value, add.noc_value);
    assert_eq!(back.icac_value, None);
    assert_eq!(
        back.ipk_value.expose_secret(),
        add.ipk_value.expose_secret()
    );
    assert_eq!(back.case_admin_subject, add.case_admin_subject);
    assert_eq!(back.admin_vendor_id, add.admin_vendor_id);
    // The IPK never shows in Debug output.
    assert!(!format!("{add:?}").contains("66, 66"));
    assert!(format!("{add:?}").contains("<redacted>"));
    assert_eq!(AddNoc::COMMAND, CommandId::new(0x06));
}

#[test]
fn operational_credentials_refuse_malformed_fields() {
    assert_eq!(
        AttestationRequest::from_fields(&fields(&[(0, TlvValue::Bytes(vec![0; 31]))])).unwrap_err(),
        invalid(0)
    );
    assert_eq!(
        CertificateChainRequest::from_fields(&fields(&[(0, TlvValue::UInt(3))])).unwrap_err(),
        invalid(0)
    );
    assert_eq!(
        CertificateChainResponse::from_fields(&fields(&[(0, TlvValue::Bytes(vec![0; 601]))]))
            .unwrap_err(),
        invalid(0)
    );
    assert_eq!(
        CsrResponse::from_fields(&fields(&[
            (0, TlvValue::Bytes(vec![1])),
            (1, TlvValue::Bytes(vec![0; 64]))
        ]))
        .unwrap_err(),
        invalid(1),
        "an all-zero signature is not two scalars in range"
    );
    let add = |ipk: Vec<u8>| {
        fields(&[
            (0, TlvValue::Bytes(vec![1])),
            (2, TlvValue::Bytes(ipk)),
            (3, TlvValue::UInt(1)),
            (4, TlvValue::UInt(0xFFF1)),
        ])
    };
    assert_eq!(
        AddNoc::from_fields(&add(vec![0; 15])).unwrap_err(),
        invalid(2)
    );
    assert!(AddNoc::from_fields(&add(vec![0; 16])).is_ok());
    assert_eq!(
        UpdateFabricLabel::from_fields(&TlvStructure::new()).unwrap_err(),
        ClusterError::Field(FieldError::Missing(0))
    );
    assert_eq!(
        UpdateFabricLabel::from_fields(&fields(&[(0, TlvValue::Utf8("x".repeat(33)))])).unwrap_err(),
        invalid(0)
    );
    for index in [0u64, 255] {
        assert_eq!(
            RemoveFabric::from_fields(&fields(&[(0, TlvValue::UInt(index))])).unwrap_err(),
            invalid(0)
        );
    }
    assert_eq!(
        NocResponse::from_fields(&fields(&[(0, TlvValue::UInt(0)), (1, TlvValue::UInt(0))]))
            .unwrap_err(),
        invalid(1)
    );
}

#[test]
fn operational_credentials_attributes_round_trip() {
    let mut rng = TestRng::new(6);
    let key = PrivateKey::generate(&mut rng);
    attr_round_trip(vec![
        OperationalCredentialsAttribute::Fabrics(vec![FabricDescriptor {
            root_public_key: key.public_key(),
            vendor_id: VendorId::new(0xFFF1),
            fabric_id: FabricId::new(1).unwrap(),
            node_id: NodeId::new(0x22).unwrap(),
            label: BoundedText::new("Totem").unwrap(),
            fabric_index: FabricIndex::new(2).unwrap(),
        }]),
        OperationalCredentialsAttribute::SupportedFabrics(5),
        OperationalCredentialsAttribute::CommissionedFabrics(4),
        OperationalCredentialsAttribute::TrustedRootCertificates(vec![vec![0x15, 0x18]]),
        OperationalCredentialsAttribute::CurrentFabricIndex(0),
    ]);
    assert!(OperationalCredentialsAttribute::decode(
        opcreds::SUPPORTED_FABRICS,
        &TlvValue::UInt(4)
    )
    .is_err());
    let bad_fabric = TlvValue::Array(vec![TlvValue::Structure(fields(&[(
        1,
        TlvValue::Bytes(vec![4; 65]),
    )]))]);
    assert!(OperationalCredentialsAttribute::decode(opcreds::FABRICS, &bad_fabric).is_err());
}

fn verifier_bytes() -> Vec<u8> {
    let salt = Pbkdf2Salt::new(b"SPAKE2P Key Salt").unwrap();
    let iterations = Pbkdf2Iterations::new(1000).unwrap();
    ProverSecrets::derive(Passcode::new(20202021).unwrap(), &salt, iterations)
        .verifier()
        .unwrap()
        .to_bytes()
        .to_vec()
}

#[test]
fn administrator_commissioning_commands_are_timed_and_round_trip() {
    const {
        assert!(OpenCommissioningWindow::TIMED);
        assert!(OpenBasicCommissioningWindow::TIMED);
        assert!(RevokeCommissioning::TIMED);
        assert!(!On::TIMED);
    }

    let verifier = totem_matter::spake2p::VerifierSecrets::from_bytes(&verifier_bytes()).unwrap();
    let open = OpenCommissioningWindow {
        commissioning_timeout: CommissioningTimeout::new(300).unwrap(),
        pake_passcode_verifier: verifier,
        discriminator: Discriminator::new(3840).unwrap(),
        iterations: Pbkdf2Iterations::new(15_000).unwrap(),
        salt: Pbkdf2Salt::new(&[9; 32]).unwrap(),
    };
    let back = over_the_wire(&open);
    assert_eq!(back.commissioning_timeout, open.commissioning_timeout);
    assert_eq!(
        back.pake_passcode_verifier.to_bytes(),
        open.pake_passcode_verifier.to_bytes()
    );
    assert_eq!(back.discriminator, open.discriminator);
    assert_eq!(back.iterations, open.iterations);
    assert_eq!(back.salt, open.salt);

    round_trip(OpenBasicCommissioningWindow {
        commissioning_timeout: CommissioningTimeout::new(180).unwrap(),
    });
    round_trip(RevokeCommissioning);

    assert!(CommissioningTimeout::new(179).is_none());
    assert!(CommissioningTimeout::new(901).is_none());
}

#[test]
fn administrator_commissioning_refuses_malformed_fields() {
    let window =
        |timeout: u64, verifier: Vec<u8>, discriminator: u64, iterations: u64, salt: Vec<u8>| {
            fields(&[
                (0, TlvValue::UInt(timeout)),
                (1, TlvValue::Bytes(verifier)),
                (2, TlvValue::UInt(discriminator)),
                (3, TlvValue::UInt(iterations)),
                (4, TlvValue::Bytes(salt)),
            ])
        };
    let good = verifier_bytes();
    assert!(
        OpenCommissioningWindow::from_fields(&window(300, good.clone(), 1, 1000, vec![0; 16]))
            .is_ok()
    );
    let cases = [
        (window(100, good.clone(), 1, 1000, vec![0; 16]), 0),
        (window(300, good[..96].to_vec(), 1, 1000, vec![0; 16]), 1),
        (window(300, good.clone(), 0x1000, 1000, vec![0; 16]), 2),
        (window(300, good.clone(), 1, 999, vec![0; 16]), 3),
        (window(300, good.clone(), 1, 1000, vec![0; 15]), 4),
    ];
    for (f, tag) in cases {
        assert_eq!(
            OpenCommissioningWindow::from_fields(&f).unwrap_err(),
            invalid(tag)
        );
    }
    // A verifier whose L is not a curve point.
    let mut off_curve = good;
    off_curve[96] ^= 1;
    assert_eq!(
        OpenCommissioningWindow::from_fields(&window(300, off_curve, 1, 1000, vec![0; 16]))
            .unwrap_err(),
        invalid(1)
    );
}

#[test]
fn administrator_commissioning_attributes_round_trip() {
    attr_round_trip(vec![
        AdministratorCommissioningAttribute::WindowStatus(WindowStatus::EnhancedOpen),
        AdministratorCommissioningAttribute::AdminFabricIndex(Some(FabricIndex::new(1).unwrap())),
        AdministratorCommissioningAttribute::AdminFabricIndex(None),
        AdministratorCommissioningAttribute::AdminVendorId(Some(VendorId::new(0xFFF1))),
        AdministratorCommissioningAttribute::AdminVendorId(None),
    ]);
    assert!(
        AdministratorCommissioningAttribute::decode(admin::WINDOW_STATUS, &TlvValue::UInt(3))
            .is_err()
    );
}

#[test]
fn on_off_commands_and_attributes_round_trip() {
    round_trip(Off);
    round_trip(On);
    round_trip(Toggle);
    round_trip(OnWithTimedOff {
        accept_only_when_on: true,
        on_time: 600,
        off_wait_time: 50,
    });
    assert_eq!(
        OnWithTimedOff::from_fields(&fields(&[
            (0, TlvValue::UInt(0x02)),
            (1, TlvValue::UInt(1)),
            (2, TlvValue::UInt(1))
        ]))
        .unwrap_err(),
        invalid(0)
    );
    attr_round_trip(vec![
        OnOffAttribute::OnOff(true),
        OnOffAttribute::GlobalSceneControl(false),
        OnOffAttribute::OnTime(10),
        OnOffAttribute::OffWaitTime(20),
        OnOffAttribute::StartUpOnOff(Some(StartUpOnOff::Toggle)),
        OnOffAttribute::StartUpOnOff(None),
    ]);
    assert!(OnOffAttribute::decode(on_off::ON_OFF, &TlvValue::UInt(1)).is_err());
    assert!(OnOffAttribute::decode(on_off::START_UP_ON_OFF, &TlvValue::UInt(3)).is_err());
    assert_eq!(
        OnOffAttribute::decode(global::FEATURE_MAP, &TlvValue::UInt(1)).unwrap(),
        None
    );
}

#[test]
fn level_control_commands_and_attributes_round_trip() {
    let fields_of = |level: u8, transition: Option<u16>| MoveToLevelFields {
        level: Level::new(level).unwrap(),
        transition_time: transition,
        options_mask: 1,
        options_override: 1,
    };
    round_trip(MoveToLevel(fields_of(0, None)));
    round_trip(MoveToLevel(fields_of(254, Some(10))));
    round_trip(MoveToLevelWithOnOff(fields_of(128, Some(0))));
    assert_ne!(MoveToLevel::COMMAND, MoveToLevelWithOnOff::COMMAND);
    round_trip(Move {
        move_mode: Direction::Down,
        rate: None,
        options_mask: 0,
        options_override: 0,
    });
    round_trip(Step {
        step_mode: Direction::Up,
        step_size: 10,
        transition_time: Some(5),
        options_mask: 0,
        options_override: 0,
    });
    round_trip(Stop {
        options_mask: 0,
        options_override: 0,
    });
    assert!(Level::new(255).is_none());
    let bad_level = fields(&[
        (0, TlvValue::UInt(255)),
        (1, TlvValue::Null),
        (2, TlvValue::UInt(0)),
        (3, TlvValue::UInt(0)),
    ]);
    assert_eq!(
        MoveToLevel::from_fields(&bad_level).unwrap_err(),
        invalid(0)
    );
    let missing_options = fields(&[(0, TlvValue::UInt(10)), (1, TlvValue::Null)]);
    assert_eq!(
        MoveToLevel::from_fields(&missing_options).unwrap_err(),
        missing(2)
    );
    let bad_mode = fields(&[
        (0, TlvValue::UInt(2)),
        (1, TlvValue::Null),
        (2, TlvValue::UInt(0)),
        (3, TlvValue::UInt(0)),
    ]);
    assert_eq!(Move::from_fields(&bad_mode).unwrap_err(), invalid(0));

    attr_round_trip(vec![
        LevelControlAttribute::CurrentLevel(Some(Level::new(200).unwrap())),
        LevelControlAttribute::CurrentLevel(None),
        LevelControlAttribute::RemainingTime(3),
        LevelControlAttribute::MinLevel(Level::new(1).unwrap()),
        LevelControlAttribute::MaxLevel(Level::new(254).unwrap()),
        LevelControlAttribute::Options(1),
        LevelControlAttribute::OnOffTransitionTime(4),
        LevelControlAttribute::OnLevel(None),
        LevelControlAttribute::StartUpCurrentLevel(Some(255)),
    ]);
    assert!(LevelControlAttribute::decode(level::CURRENT_LEVEL, &TlvValue::UInt(255)).is_err());
}

#[test]
fn color_control_commands_and_attributes_round_trip() {
    round_trip(MoveToHue {
        hue: Hue::new(100).unwrap(),
        direction: HueDirection::Shortest,
        transition_time: 10,
        options_mask: 0,
        options_override: 0,
    });
    round_trip(MoveToSaturation {
        saturation: Saturation::new(254).unwrap(),
        transition_time: 0,
        options_mask: 0,
        options_override: 0,
    });
    round_trip(MoveToHueAndSaturation {
        hue: Hue::new(0).unwrap(),
        saturation: Saturation::new(0).unwrap(),
        transition_time: 5,
        options_mask: 1,
        options_override: 1,
    });
    round_trip(MoveToColor {
        color_x: ColorCoordinate::new(0x4CCC).unwrap(),
        color_y: ColorCoordinate::new(0xFEFF).unwrap(),
        transition_time: 5,
        options_mask: 0,
        options_override: 0,
    });
    round_trip(MoveToColorTemperature {
        color_temperature_mireds: Mireds::new(370).unwrap(),
        transition_time: 5,
        options_mask: 0,
        options_override: 0,
    });
    round_trip(StopMoveStep {
        options_mask: 0,
        options_override: 0,
    });
    assert!(Mireds::new(0).is_none());
    assert!(Mireds::new(0xFF00).is_none());
    assert!(ColorCoordinate::new(0xFF00).is_none());
    assert!(Hue::new(255).is_none());
    let bad_mireds = fields(&[
        (0, TlvValue::UInt(0)),
        (1, TlvValue::UInt(0)),
        (2, TlvValue::UInt(0)),
        (3, TlvValue::UInt(0)),
    ]);
    assert_eq!(
        MoveToColorTemperature::from_fields(&bad_mireds).unwrap_err(),
        invalid(0)
    );
    let bad_direction = fields(&[
        (0, TlvValue::UInt(1)),
        (1, TlvValue::UInt(4)),
        (2, TlvValue::UInt(0)),
        (3, TlvValue::UInt(0)),
        (4, TlvValue::UInt(0)),
    ]);
    assert_eq!(
        MoveToHue::from_fields(&bad_direction).unwrap_err(),
        invalid(1)
    );
    let wrong_type = fields(&[
        (0, TlvValue::Utf8("x".into())),
        (1, TlvValue::UInt(1)),
        (2, TlvValue::UInt(0)),
        (3, TlvValue::UInt(0)),
        (4, TlvValue::UInt(0)),
    ]);
    assert_eq!(
        MoveToColor::from_fields(&wrong_type).unwrap_err(),
        invalid(0)
    );

    attr_round_trip(vec![
        ColorControlAttribute::CurrentHue(Hue::new(10).unwrap()),
        ColorControlAttribute::CurrentSaturation(Saturation::new(20).unwrap()),
        ColorControlAttribute::RemainingTime(0),
        ColorControlAttribute::CurrentX(ColorCoordinate::new(100).unwrap()),
        ColorControlAttribute::CurrentY(ColorCoordinate::new(200).unwrap()),
        ColorControlAttribute::ColorTemperatureMireds(250),
        ColorControlAttribute::ColorMode(ColorMode::Temperature),
        ColorControlAttribute::Options(0),
        ColorControlAttribute::EnhancedColorMode(3),
        ColorControlAttribute::ColorCapabilities(0x1F),
        ColorControlAttribute::ColorTempPhysicalMinMireds(153),
        ColorControlAttribute::ColorTempPhysicalMaxMireds(500),
    ]);
    assert!(ColorControlAttribute::decode(color::COLOR_MODE, &TlvValue::UInt(3)).is_err());
    assert!(ColorControlAttribute::decode(color::CURRENT_X, &TlvValue::UInt(0xFF00)).is_err());
}
#[test]
fn identify_cluster_commands_and_attributes_round_trip() {
    assert_eq!(identify::ID, ClusterId::new(0x0003));
    assert_eq!(identify::CLUSTER_ID, ClusterId::new(0x0003));
    assert_eq!(identify::IDENTIFY_TIME, AttributeId::new(0x0000));
    assert_eq!(identify::IDENTIFY_TYPE, AttributeId::new(0x0001));
    assert_eq!(Identify::COMMAND, CommandId::new(0x00));
    assert_eq!(TriggerEffect::COMMAND, CommandId::new(0x40));
    const {
        assert!(!Identify::TIMED);
        assert!(!TriggerEffect::TIMED);
    }

    round_trip(Identify { identify_time: 0 });
    round_trip(Identify { identify_time: 10 });
    round_trip(Identify { identify_time: 60 });
    round_trip(TriggerEffect {
        effect_identifier: 0x00,
        effect_variant: 0x00,
    });
    round_trip(TriggerEffect {
        effect_identifier: 0x0B,
        effect_variant: 0x00,
    });

    // Missing or wrong-type fields are refused.
    assert_eq!(Identify::from_fields(&TlvStructure::new()).unwrap_err(), missing(0));
    assert_eq!(
        Identify::from_fields(&fields(&[(0, TlvValue::UInt(70_000))])).unwrap_err(),
        invalid(0)
    );
    assert_eq!(
        TriggerEffect::from_fields(&fields(&[(0, TlvValue::UInt(1))])).unwrap_err(),
        missing(1)
    );
    assert_eq!(
        TriggerEffect::from_fields(&fields(&[(0, TlvValue::UInt(256)), (1, TlvValue::UInt(0))]))
            .unwrap_err(),
        invalid(0)
    );

    attr_round_trip(vec![
        IdentifyAttribute::IdentifyTime(0),
        IdentifyAttribute::IdentifyTime(30),
        IdentifyAttribute::IdentifyType(0x00),
        IdentifyAttribute::IdentifyType(0x02),
        IdentifyAttribute::IdentifyType(0x05),
    ]);
    assert!(IdentifyAttribute::decode(identify::IDENTIFY_TIME, &TlvValue::UInt(70_000)).is_err());
    assert!(IdentifyAttribute::decode(identify::IDENTIFY_TYPE, &TlvValue::UInt(256)).is_err());
    assert!(IdentifyAttribute::decode(identify::IDENTIFY_TYPE, &TlvValue::Bool(true)).is_err());
    assert_eq!(
        IdentifyAttribute::decode(AttributeId::new(0x0002), &TlvValue::UInt(0)).unwrap(),
        None
    );
}

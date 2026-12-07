//! Onboarding payloads: Verhoeff, base38, the `MT:` QR payload and manual pairing codes.

use totem_matter::ids::{ProductId, VendorId};
use totem_matter::onboarding::base38::{self, Base38Error};
use totem_matter::onboarding::{
    verhoeff, CommissioningFlow, Discriminator, ManualPairingCode, OnboardingError,
    OnboardingPayload, Passcode, QrPayload, RendezvousFlags, SetupDiscriminator,
    ShortDiscriminator,
};
use totem_matter::tlv::{TlvElement, TlvTag, TlvValue};

fn digits(text: &str) -> Vec<u8> {
    text.bytes().map(|b| b - b'0').collect()
}

#[test]
fn verhoeff_matches_the_textbook_example() {
    assert_eq!(verhoeff::check_digit(&digits("236")), Some(3));
    assert!(verhoeff::is_valid(&digits("2363")));
    assert!(!verhoeff::is_valid(&digits("2364")));
    assert_eq!(verhoeff::check_digit(&digits("12345")), Some(1));
    assert!(verhoeff::is_valid(&digits("123451")));
    assert_eq!(verhoeff::check_digit(&[10]), None);
    assert!(!verhoeff::is_valid(&[]));
}

#[test]
fn verhoeff_catches_every_single_digit_error_and_adjacent_transposition() {
    let base = digits("3497011233");
    let check = verhoeff::check_digit(&base).unwrap();
    let mut full = base.clone();
    full.push(check);
    assert!(verhoeff::is_valid(&full));
    for i in 0..full.len() {
        for d in 0..10 {
            if d == full[i] {
                continue;
            }
            let mut bad = full.clone();
            bad[i] = d;
            assert!(!verhoeff::is_valid(&bad), "substitution at {i}");
        }
        if i + 1 < full.len() && full[i] != full[i + 1] {
            let mut bad = full.clone();
            bad.swap(i, i + 1);
            assert!(!verhoeff::is_valid(&bad), "transposition at {i}");
        }
    }
}

#[test]
fn base38_round_trips_every_tail_length() {
    for len in 0..20usize {
        let bytes: Vec<u8> = (0..len as u8)
            .map(|b| b.wrapping_mul(97).wrapping_add(13))
            .collect();
        let text = base38::encode(&bytes);
        assert_eq!(text.len(), len / 3 * 5 + [0, 2, 4][len % 3]);
        assert_eq!(base38::decode(&text).unwrap(), bytes);
    }
    // 0xFFFFFF = 16777215 = 25 + 21*38 + 28*38^2 + 1*38^3 + 8*38^4.
    assert_eq!(base38::encode(&[0xFF, 0xFF, 0xFF]), "PLS18");
    assert_eq!(base38::encode(&[0x00]), "00");
}

#[test]
fn base38_rejects_bad_text() {
    assert_eq!(base38::decode("0"), Err(Base38Error::InvalidLength(1)));
    assert_eq!(base38::decode("000"), Err(Base38Error::InvalidLength(3)));
    assert_eq!(
        base38::decode("0a"),
        Err(Base38Error::InvalidCharacter('a'))
    );
    assert_eq!(
        base38::decode("0*"),
        Err(Base38Error::InvalidCharacter('*'))
    );
    // Two characters can reach 38*38-1 = 1443, more than one byte holds.
    assert_eq!(base38::decode(".."), Err(Base38Error::ChunkOverflow));
    // Five characters can exceed 2^24.
    assert_eq!(base38::decode("....."), Err(Base38Error::ChunkOverflow));
}

/// The example payload printed in the Matter specification and used across the CSA test
/// harness: vendor 0xFFF1, product 0x8000, discriminator 3840, passcode 20202021.
const SPEC_QR: &str = "MT:Y.K9042C00KA0648G00";
const SPEC_MANUAL: &str = "34970112332";

#[test]
fn spec_qr_example_decodes() {
    let qr = QrPayload::parse(SPEC_QR).unwrap();
    assert_eq!(qr.vendor_id, VendorId::new(0xFFF1));
    assert_eq!(qr.product_id, ProductId::new(0x8000));
    assert_eq!(qr.commissioning_flow, CommissioningFlow::Standard);
    assert_eq!(qr.discriminator.get(), 3840);
    assert_eq!(qr.passcode.get(), 20_202_021);
    assert!(qr.rendezvous.contains(RendezvousFlags::BLE));
    assert!(qr.extensions.is_empty());
    assert_eq!(qr.to_string(), SPEC_QR);
}

#[test]
fn spec_qr_and_manual_code_agree() {
    let qr = QrPayload::parse(SPEC_QR).unwrap();
    let manual = qr.manual_code();
    assert_eq!(manual.to_string(), SPEC_MANUAL);
    let parsed = ManualPairingCode::parse(SPEC_MANUAL).unwrap();
    assert_eq!(parsed, manual);
    assert_eq!(parsed.discriminator, ShortDiscriminator::new(15).unwrap());
    assert!(parsed.discriminator.matches(qr.discriminator));
    assert_eq!(parsed.passcode.get(), 20_202_021);
    assert_eq!(parsed.vendor_product, None);
}

#[test]
fn manual_code_accepts_the_printed_grouping() {
    let grouped = ManualPairingCode::parse("3497-011-2332").unwrap();
    let spaced = ManualPairingCode::parse(" 3497 011 2332 ").unwrap();
    let plain = ManualPairingCode::parse(SPEC_MANUAL).unwrap();
    assert_eq!(grouped, plain);
    assert_eq!(spaced, plain);
}

#[test]
fn onboarding_payload_dispatches_on_form() {
    let qr = OnboardingPayload::parse(SPEC_QR).unwrap();
    let manual = OnboardingPayload::parse(SPEC_MANUAL).unwrap();
    assert_eq!(qr.passcode(), manual.passcode());
    assert_eq!(
        qr.discriminator(),
        SetupDiscriminator::Long(Discriminator::new(3840).unwrap())
    );
    assert_eq!(qr.discriminator().short(), manual.discriminator().short());
    assert!(manual
        .discriminator()
        .matches(Discriminator::new(0xF42).unwrap()));
    assert!(!qr
        .discriminator()
        .matches(Discriminator::new(0xF42).unwrap()));
    assert_eq!(
        qr.vendor_product(),
        Some((VendorId::new(0xFFF1), ProductId::new(0x8000)))
    );
    assert_eq!(manual.vendor_product(), None);
    assert_eq!(
        OnboardingPayload::parse("hello"),
        Err(OnboardingError::UnrecognisedFormat)
    );
    assert_eq!(
        "MT:Y.K9042C00KA0648G00"
            .parse::<OnboardingPayload>()
            .unwrap(),
        qr
    );
}

fn sample_qr(flow: CommissioningFlow) -> QrPayload {
    QrPayload {
        vendor_id: VendorId::new(0xFFF2),
        product_id: ProductId::new(0x1234),
        commissioning_flow: flow,
        rendezvous: RendezvousFlags::ON_NETWORK.union(RendezvousFlags::BLE),
        discriminator: Discriminator::new(0xABC).unwrap(),
        passcode: Passcode::new(34_567_890).unwrap(),
        extensions: vec![],
    }
}

#[test]
fn qr_payload_round_trips_with_and_without_tlv_data() {
    for flow in [
        CommissioningFlow::Standard,
        CommissioningFlow::UserIntent,
        CommissioningFlow::Custom,
    ] {
        let mut qr = sample_qr(flow);
        assert_eq!(QrPayload::parse(&qr.to_string()).unwrap(), qr);
        qr.extensions = vec![
            TlvElement::new(TlvTag::Context(0x00), TlvValue::Utf8("SN-0042".into())),
            TlvElement::new(TlvTag::Context(0x80), TlvValue::UInt(7)),
        ];
        let text = qr.to_string();
        assert!(text.starts_with("MT:"));
        assert_eq!(QrPayload::parse(&text).unwrap(), qr);
    }
}

#[test]
fn twenty_one_digit_code_round_trips() {
    let qr = sample_qr(CommissioningFlow::Custom);
    let manual = qr.manual_code();
    let text = manual.to_string();
    assert_eq!(text.len(), 21);
    assert!(
        text.starts_with(|c: char| c >= '4'),
        "vendor flag set: {text}"
    );
    assert!(text.contains("65522"), "vendor id in clear: {text}");
    let parsed = ManualPairingCode::parse(&text).unwrap();
    assert_eq!(parsed, manual);
    assert_eq!(
        parsed.vendor_product,
        Some((VendorId::new(0xFFF2), ProductId::new(0x1234)))
    );
    assert!(parsed.discriminator.matches(qr.discriminator));
    assert_eq!(parsed.passcode, qr.passcode);
}

#[test]
fn every_short_discriminator_and_boundary_passcode_round_trips() {
    for short in 0..=15u8 {
        for passcode in [1, 2, 16_383, 16_384, 20_202_021, 99_999_998] {
            for vendor_product in [None, Some((VendorId::new(65535), ProductId::new(0)))] {
                let code = ManualPairingCode {
                    discriminator: ShortDiscriminator::new(short).unwrap(),
                    passcode: Passcode::new(passcode).unwrap(),
                    vendor_product,
                };
                assert_eq!(ManualPairingCode::parse(&code.to_string()).unwrap(), code);
            }
        }
    }
}

#[test]
fn forbidden_passcodes_are_rejected_everywhere() {
    let forbidden = [
        0,
        11_111_111,
        22_222_222,
        33_333_333,
        44_444_444,
        55_555_555,
        66_666_666,
        77_777_777,
        88_888_888,
        99_999_999,
        12_345_678,
        87_654_321,
        100_000_000,
        (1 << 27) - 1,
    ];
    for raw in forbidden {
        assert_eq!(
            Passcode::new(raw),
            Err(OnboardingError::InvalidPasscode),
            "{raw}"
        );
    }
    assert!(Passcode::new(1).is_ok());
    assert!(Passcode::new(99_999_998).is_ok());
    assert_eq!(
        format!("{:?}", Passcode::new(20_202_021).unwrap()),
        "Passcode(<redacted>)"
    );

    // A manual code carrying 12345678 with a correct check digit is still refused.
    let passcode = 12_345_678u32;
    let short = 5u32;
    let body = format!(
        "{}{:05}{:04}",
        short >> 2,
        ((short & 3) << 14) | (passcode & 0x3FFF),
        passcode >> 14
    );
    let check = verhoeff::check_digit(&digits(&body)).unwrap();
    let code = format!("{body}{check}");
    assert_eq!(
        ManualPairingCode::parse(&code),
        Err(OnboardingError::InvalidPasscode)
    );

    // A QR payload carrying 11111111 is refused.
    let mut bytes = sample_qr(CommissioningFlow::Standard).to_bytes();
    let mut bits = [0u8; 16];
    bits[..11].copy_from_slice(&bytes[..11]);
    let mut value = u128::from_le_bytes(bits);
    value &= !(((1u128 << 27) - 1) << 57);
    value |= 11_111_111u128 << 57;
    bytes[..11].copy_from_slice(&value.to_le_bytes()[..11]);
    let text = format!("MT:{}", base38::encode(&bytes));
    assert_eq!(
        QrPayload::parse(&text),
        Err(OnboardingError::InvalidPasscode)
    );
}

#[test]
fn bad_manual_codes_are_rejected() {
    // One digit changed: the check digit no longer matches.
    assert_eq!(
        ManualPairingCode::parse("34970112333"),
        Err(OnboardingError::ManualCodeChecksum)
    );
    assert_eq!(
        ManualPairingCode::parse("34970112"),
        Err(OnboardingError::ManualCodeLength(8))
    );
    assert_eq!(
        ManualPairingCode::parse("349701123321234567890123"),
        Err(OnboardingError::ManualCodeLength(22))
    );
    assert_eq!(
        ManualPairingCode::parse("3497O112332"),
        Err(OnboardingError::ManualCodeCharacter('O'))
    );
    assert_eq!(
        ManualPairingCode::parse("３497011233２"),
        Err(OnboardingError::ManualCodeCharacter('３'))
    );

    let with_check = |body: &str| {
        let check = verhoeff::check_digit(&digits(body)).unwrap();
        format!("{body}{check}")
    };
    // First digit 8 sets the reserved bit.
    assert_eq!(
        ManualPairingCode::parse(&with_check("8497011233")),
        Err(OnboardingError::ManualCodeReservedBit(8))
    );
    // Vendor flag set in an 11-digit code.
    assert_eq!(
        ManualPairingCode::parse(&with_check("7497011233")),
        Err(OnboardingError::ManualCodeVendorFlagMismatch)
    );
    // Vendor flag clear in a 21-digit code.
    assert_eq!(
        ManualPairingCode::parse(&with_check("34970112336552100001")),
        Err(OnboardingError::ManualCodeVendorFlagMismatch)
    );
    // Chunk 2 above 65535.
    assert_eq!(
        ManualPairingCode::parse(&with_check("3999991233")),
        Err(OnboardingError::ManualCodeChunkOutOfRange(2))
    );
    // Chunk 3 above 8191.
    assert_eq!(
        ManualPairingCode::parse(&with_check("3497019999")),
        Err(OnboardingError::ManualCodeChunkOutOfRange(3))
    );
    // Vendor id above 65535.
    assert_eq!(
        ManualPairingCode::parse(&with_check("74970112339999900001")),
        Err(OnboardingError::ManualCodeChunkOutOfRange(4))
    );
}

#[test]
fn bad_qr_payloads_are_rejected() {
    assert_eq!(
        QrPayload::parse("Y.K9042C00KA0648G00"),
        Err(OnboardingError::UnrecognisedFormat)
    );
    assert_eq!(
        QrPayload::parse("MT:Y.K9042C00KA0648G00*Y.K9042C00KA0648G00"),
        Err(OnboardingError::MultiplePayloads)
    );
    assert_eq!(
        QrPayload::parse("MT:Y.K9042C00KA0648G0"),
        Err(OnboardingError::Base38(Base38Error::InvalidLength(18)))
    );
    assert_eq!(
        QrPayload::parse("MT:y.K9042C00KA0648G00"),
        Err(OnboardingError::Base38(Base38Error::InvalidCharacter('y')))
    );
    assert_eq!(
        QrPayload::parse(&format!("MT:{}", base38::encode(&[0; 10]))),
        Err(OnboardingError::QrTooShort(10))
    );

    let tweak = |f: &dyn Fn(u128) -> u128| {
        let bytes = sample_qr(CommissioningFlow::Standard).to_bytes();
        let mut bits = [0u8; 16];
        bits[..11].copy_from_slice(&bytes[..11]);
        let value = f(u128::from_le_bytes(bits));
        format!("MT:{}", base38::encode(&value.to_le_bytes()[..11]))
    };
    assert_eq!(
        QrPayload::parse(&tweak(&|v| v | 0b001)),
        Err(OnboardingError::UnsupportedVersion(1))
    );
    assert_eq!(
        QrPayload::parse(&tweak(&|v| v | (0b11 << 35))),
        Err(OnboardingError::ReservedCommissioningFlow)
    );
    assert_eq!(
        QrPayload::parse(&tweak(&|v| v | (1 << 84))),
        Err(OnboardingError::NonZeroPadding)
    );
    // Trailing bytes that are not TLV.
    let mut bytes = sample_qr(CommissioningFlow::Standard).to_bytes();
    bytes.push(0x18);
    assert!(matches!(
        QrPayload::parse(&format!("MT:{}", base38::encode(&bytes))),
        Err(OnboardingError::Tlv(_))
    ));
}

#[test]
fn unknown_rendezvous_bits_are_kept() {
    let mut qr = sample_qr(CommissioningFlow::Standard);
    qr.rendezvous = RendezvousFlags::from_bits_retain(0xF4);
    let parsed = QrPayload::parse(&qr.to_string()).unwrap();
    assert_eq!(parsed.rendezvous.bits(), 0xF4);
    assert!(parsed.rendezvous.contains(RendezvousFlags::ON_NETWORK));
    assert!(!parsed.rendezvous.contains(RendezvousFlags::BLE));
}

#[test]
fn discriminators_are_range_checked() {
    assert!(Discriminator::new(4095).is_ok());
    assert_eq!(
        Discriminator::new(4096),
        Err(OnboardingError::InvalidDiscriminator(4096))
    );
    assert_eq!(
        ShortDiscriminator::new(16),
        Err(OnboardingError::InvalidShortDiscriminator(16))
    );
    assert_eq!(Discriminator::new(0xF00).unwrap().short().get(), 0xF);
    assert_eq!(Discriminator::new(0x0FF).unwrap().short().get(), 0x0);
}

#[test]
fn random_text_never_panics() {
    let mut state = 0x1234_5678_9ABC_DEF0u64;
    let alphabet: Vec<char> = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ-.:*MT -é"
        .chars()
        .collect();
    for _ in 0..20_000 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let len = (state % 40) as usize;
        let mut text = String::new();
        let mut s = state;
        for _ in 0..len {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            text.push(alphabet[(s >> 33) as usize % alphabet.len()]);
        }
        let _ = OnboardingPayload::parse(&text);
        let _ = OnboardingPayload::parse(&format!("MT:{text}"));
    }
}

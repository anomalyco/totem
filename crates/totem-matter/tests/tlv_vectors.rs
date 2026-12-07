//! TLV codec against the examples in the CSA Matter Core Specification, Appendix A
//! ("TLV Encoding Examples"), plus round-trip properties and hostile input.

use totem_matter::tlv::{
    decode_sequence, TlvElement, TlvError, TlvLimits, TlvStructure, TlvTag, TlvValue,
};

fn hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|b| b.is_ascii_hexdigit())
        .map(|b| (b as char).to_digit(16).unwrap() as u8)
        .collect();
    assert_eq!(digits.len() % 2, 0, "odd hex in {text}");
    digits.chunks(2).map(|p| p[0] << 4 | p[1]).collect()
}

fn anon(value: TlvValue) -> TlvElement {
    TlvElement::anonymous(value)
}

fn ctx(tag: u8, value: TlvValue) -> TlvElement {
    TlvElement::new(TlvTag::Context(tag), value)
}

fn utf8(s: &str) -> TlvValue {
    TlvValue::Utf8(s.to_string())
}

/// (description, element, encoding) from Appendix A.
fn spec_vectors() -> Vec<(&'static str, TlvElement, &'static str)> {
    use TlvValue::*;
    vec![
        ("false", anon(Bool(false)), "08"),
        ("true", anon(Bool(true)), "09"),
        ("signed 1-octet 42", anon(Int(42)), "00 2a"),
        ("signed 1-octet -17", anon(Int(-17)), "00 ef"),
        ("unsigned 1-octet 42U", anon(UInt(42)), "04 2a"),
        ("signed 2-octet 422", anon(Int(422)), "01 a6 01"),
        (
            "signed 4-octet -170000",
            anon(Int(-170000)),
            "02 f0 67 fd ff",
        ),
        (
            "signed 8-octet 40000000000",
            anon(Int(40_000_000_000)),
            "03 00 90 2f 50 09 00 00 00",
        ),
        (
            "utf8 Hello!",
            anon(utf8("Hello!")),
            "0c 06 48 65 6c 6c 6f 21",
        ),
        (
            "utf8 Tschüs",
            anon(utf8("Tschüs")),
            "0c 07 54 73 63 68 c3 bc 73",
        ),
        (
            "octet string 00..04",
            anon(Bytes(vec![0, 1, 2, 3, 4])),
            "10 05 00 01 02 03 04",
        ),
        ("null", anon(Null), "14"),
        ("f32 0.0", anon(F32(0.0)), "0a 00 00 00 00"),
        ("f32 1/3", anon(F32(1.0 / 3.0)), "0a ab aa aa 3e"),
        ("f32 17.9", anon(F32(17.9)), "0a 33 33 8f 41"),
        ("f32 inf", anon(F32(f32::INFINITY)), "0a 00 00 80 7f"),
        ("f32 -inf", anon(F32(f32::NEG_INFINITY)), "0a 00 00 80 ff"),
        ("f64 0.0", anon(F64(0.0)), "0b 00 00 00 00 00 00 00 00"),
        (
            "f64 1/3",
            anon(F64(1.0 / 3.0)),
            "0b 55 55 55 55 55 55 d5 3f",
        ),
        ("f64 17.9", anon(F64(17.9)), "0b 66 66 66 66 66 e6 31 40"),
        (
            "f64 inf",
            anon(F64(f64::INFINITY)),
            "0b 00 00 00 00 00 00 f0 7f",
        ),
        (
            "f64 -inf",
            anon(F64(f64::NEG_INFINITY)),
            "0b 00 00 00 00 00 00 f0 ff",
        ),
        (
            "empty structure",
            anon(Structure(TlvStructure::new())),
            "15 18",
        ),
        ("empty array", anon(Array(vec![])), "16 18"),
        ("empty list", anon(List(vec![])), "17 18"),
        (
            "structure {0 = 42, 1 = -17}",
            anon(Structure(
                TlvStructure::from_members(vec![ctx(0, Int(42)), ctx(1, Int(-17))]).unwrap(),
            )),
            "15 20 00 2a 20 01 ef 18",
        ),
        (
            "array [0, 1, 2, 3, 4]",
            anon(Array((0..5).map(Int).collect())),
            "16 00 00 00 01 00 02 00 03 00 04 18",
        ),
        (
            "list [[1, 0 = 42, 2, 3, 0 = -17]]",
            anon(List(vec![
                anon(Int(1)),
                ctx(0, Int(42)),
                anon(Int(2)),
                anon(Int(3)),
                ctx(0, Int(-17)),
            ])),
            "17 00 01 20 00 2a 00 02 00 03 20 00 ef 18",
        ),
        (
            "array [42, -170000, {}, 17.9, \"Hello!\"]",
            anon(Array(vec![
                Int(42),
                Int(-170000),
                Structure(TlvStructure::new()),
                F32(17.9),
                utf8("Hello!"),
            ])),
            "16 00 2a 02 f0 67 fd ff 15 18 0a 33 33 8f 41 0c 06 48 65 6c 6c 6f 21 18",
        ),
        ("anonymous 42U", anon(UInt(42)), "04 2a"),
        ("context 1 = 42U", ctx(1, UInt(42)), "24 01 2a"),
        (
            "common profile 1 = 42U",
            TlvElement::new(TlvTag::CommonProfile(1), UInt(42)),
            "44 01 00 2a",
        ),
        (
            "common profile 100000 = 42U",
            TlvElement::new(TlvTag::CommonProfile(100_000), UInt(42)),
            "64 a0 86 01 00 2a",
        ),
        (
            "fully qualified 65521::57069:1 = 42U",
            TlvElement::new(
                TlvTag::FullyQualified {
                    vendor_id: 0xFFF1,
                    profile: 0xDEED,
                    tag: 1,
                },
                UInt(42),
            ),
            "c4 f1 ff ed de 01 00 2a",
        ),
        (
            "fully qualified 65521::57069:2857762541 = 42U",
            TlvElement::new(
                TlvTag::FullyQualified {
                    vendor_id: 0xFFF1,
                    profile: 0xDEED,
                    tag: 0xAA55_FEED,
                },
                UInt(42),
            ),
            "e4 f1 ff ed de ed fe 55 aa 2a",
        ),
        (
            "structure under fully qualified tag",
            TlvElement::new(
                TlvTag::FullyQualified {
                    vendor_id: 0xFFF1,
                    profile: 0xDEED,
                    tag: 1,
                },
                Structure(
                    TlvStructure::new()
                        .with(
                            TlvTag::FullyQualified {
                                vendor_id: 0xFFF1,
                                profile: 0xDEED,
                                tag: 0xAA55,
                            },
                            UInt(42),
                        )
                        .unwrap(),
                ),
            ),
            "d5 f1 ff ed de 01 00 c4 f1 ff ed de 55 aa 2a 18",
        ),
    ]
}

#[test]
fn spec_vectors_encode_exactly() {
    for (name, element, encoding) in spec_vectors() {
        assert_eq!(element.to_bytes(), hex(encoding), "encode {name}");
    }
}

#[test]
fn spec_vectors_decode_exactly() {
    for (name, element, encoding) in spec_vectors() {
        let decoded = TlvElement::decode(&hex(encoding)).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(decoded, element, "decode {name}");
    }
}

#[test]
fn implicit_profile_tags_round_trip_in_both_widths() {
    // Control byte: tag form 4 (two-octet) or 5 (four-octet) over element type 0x09 (true).
    for (tag, encoding) in [(7u32, "89 07 00"), (0x0001_0000, "a9 00 00 01 00")] {
        let element = TlvElement::new(TlvTag::ImplicitProfile(tag), TlvValue::Bool(true));
        let expected = hex(encoding);
        assert_eq!(element.to_bytes(), expected);
        assert_eq!(TlvElement::decode(&expected).unwrap(), element);
    }
}

#[test]
fn non_minimal_widths_decode_to_the_same_value() {
    // Unsigned 42 in a four-octet field and a common-profile tag 1 in the four-octet form.
    let wide = hex("66 01 00 00 00 2a 00 00 00");
    let decoded = TlvElement::decode(&wide).unwrap();
    assert_eq!(
        decoded,
        TlvElement::new(TlvTag::CommonProfile(1), TlvValue::UInt(42))
    );
    // Re-encoding chooses the shortest form.
    assert_eq!(decoded.to_bytes(), hex("44 01 00 2a"));
    // A string with an eight-octet length field.
    let long_len = hex("0f 02 00 00 00 00 00 00 00 68 69");
    assert_eq!(
        TlvElement::decode(&long_len).unwrap().value,
        TlvValue::Utf8("hi".into())
    );
}

#[test]
fn integer_and_length_widths_are_chosen_minimally() {
    let cases: Vec<(TlvValue, &str)> = vec![
        (TlvValue::Int(127), "00 7f"),
        (TlvValue::Int(128), "01 80 00"),
        (TlvValue::Int(-129), "01 7f ff"),
        (TlvValue::Int(i64::from(i16::MAX) + 1), "02 00 80 00 00"),
        (TlvValue::Int(i64::MIN), "03 00 00 00 00 00 00 00 80"),
        (TlvValue::UInt(255), "04 ff"),
        (TlvValue::UInt(256), "05 00 01"),
        (TlvValue::UInt(65536), "06 00 00 01 00"),
        (TlvValue::UInt(u64::MAX), "07 ff ff ff ff ff ff ff ff"),
    ];
    for (value, encoding) in cases {
        let element = TlvElement::anonymous(value);
        assert_eq!(element.to_bytes(), hex(encoding), "{element:?}");
        assert_eq!(TlvElement::decode(&hex(encoding)).unwrap(), element);
    }
    let long = TlvElement::anonymous(TlvValue::Bytes(vec![7; 300]));
    let bytes = long.to_bytes();
    assert_eq!(&bytes[..3], &hex("11 2c 01")[..]);
    assert_eq!(TlvElement::decode(&bytes).unwrap(), long);
}

#[test]
fn every_strict_prefix_of_every_vector_fails_cleanly() {
    for (name, _, encoding) in spec_vectors() {
        let bytes = hex(encoding);
        for cut in 0..bytes.len() {
            let result = TlvElement::decode(&bytes[..cut]);
            assert!(
                matches!(
                    result,
                    Err(TlvError::Truncated) | Err(TlvError::UnterminatedContainer)
                ),
                "{name} cut at {cut}: {result:?}"
            );
        }
    }
}

#[test]
fn malformed_inputs_are_rejected_with_specific_errors() {
    let cases: Vec<(&str, TlvError)> = vec![
        ("19", TlvError::ReservedElementType(0x19)),
        ("1f", TlvError::ReservedElementType(0x1F)),
        ("18", TlvError::UnexpectedEndOfContainer),
        ("15 38 00", TlvError::TaggedEndOfContainer),
        ("0c 02 c3 28", TlvError::InvalidUtf8),
        ("15 00 2a 18", TlvError::AnonymousStructureMember),
        (
            "15 20 01 2a 20 01 2b 18",
            TlvError::DuplicateStructureTag(TlvTag::Context(1)),
        ),
        (
            "16 20 01 2a 18",
            TlvError::TaggedArrayMember(TlvTag::Context(1)),
        ),
        ("09 09", TlvError::TrailingBytes(1)),
        ("15 18 18", TlvError::TrailingBytes(1)),
        ("16 00 01", TlvError::UnterminatedContainer),
    ];
    for (input, expected) in cases {
        assert_eq!(TlvElement::decode(&hex(input)), Err(expected), "{input}");
    }
}

#[test]
fn a_huge_length_prefix_is_rejected_without_allocating() {
    // Eight-octet length of 2^64 - 1 with two bytes of content.
    let bytes = hex("13 ff ff ff ff ff ff ff ff 00 01");
    assert!(matches!(
        TlvElement::decode(&bytes),
        Err(TlvError::Truncated) | Err(TlvError::LengthOverflow)
    ));
    let bytes = hex("12 ff ff ff 7f 00");
    assert_eq!(TlvElement::decode(&bytes), Err(TlvError::Truncated));
}

#[test]
fn nesting_beyond_the_limit_is_rejected() {
    let limits = TlvLimits {
        max_depth: 4,
        max_elements: 1000,
    };
    let mut ok = vec![0x16; 4];
    ok.extend(std::iter::repeat_n(0x18, 4));
    assert!(TlvElement::decode_with(&ok, limits).is_ok());
    let mut deep = vec![0x16; 5];
    deep.extend(std::iter::repeat_n(0x18, 5));
    assert_eq!(
        TlvElement::decode_with(&deep, limits),
        Err(TlvError::TooDeep(4))
    );

    // A million opening brackets with the default limits: an error, not a stack overflow.
    let bomb = vec![0x17; 1_000_000];
    assert!(matches!(
        TlvElement::decode(&bomb),
        Err(TlvError::TooDeep(_))
    ));
}

#[test]
fn element_count_is_bounded() {
    let limits = TlvLimits {
        max_depth: 4,
        max_elements: 10,
    };
    let mut bytes = vec![0x16];
    bytes.extend(std::iter::repeat_n(0x14, 9));
    bytes.push(0x18);
    assert!(TlvElement::decode_with(&bytes, limits).is_ok());
    let mut bytes = vec![0x16];
    bytes.extend(std::iter::repeat_n(0x14, 10));
    bytes.push(0x18);
    assert_eq!(
        TlvElement::decode_with(&bytes, limits),
        Err(TlvError::TooManyElements(10))
    );
}

#[test]
fn structures_enforce_their_invariants_when_built() {
    let mut s = TlvStructure::new();
    s.push(TlvTag::Context(1), TlvValue::Null).unwrap();
    assert_eq!(
        s.push(TlvTag::Context(1), TlvValue::Null),
        Err(TlvError::DuplicateStructureTag(TlvTag::Context(1)))
    );
    assert_eq!(
        s.push(TlvTag::Anonymous, TlvValue::Null),
        Err(TlvError::AnonymousStructureMember)
    );
    assert_eq!(s.len(), 1);
    assert_eq!(s.context(1), Some(&TlvValue::Null));
}

#[test]
fn sequences_decode_and_encode() {
    let bytes = hex("24 01 2a 25 02 00 01");
    let seq = decode_sequence(&bytes, TlvLimits::default()).unwrap();
    assert_eq!(
        seq,
        vec![ctx(1, TlvValue::UInt(42)), ctx(2, TlvValue::UInt(256))]
    );
    let mut out = Vec::new();
    totem_matter::tlv::encode_sequence(&seq, &mut out);
    assert_eq!(out, bytes);
}

/// xorshift64*: a deterministic generator for the property tests.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn random_tag(rng: &mut Rng) -> TlvTag {
    match rng.below(5) {
        0 => TlvTag::Context(rng.next() as u8),
        1 => TlvTag::CommonProfile(rng.next() as u32 >> rng.below(32)),
        2 => TlvTag::ImplicitProfile(rng.next() as u32 >> rng.below(32)),
        3 => TlvTag::FullyQualified {
            vendor_id: rng.next() as u16,
            profile: rng.next() as u16,
            tag: rng.next() as u32 >> rng.below(32),
        },
        _ => TlvTag::Anonymous,
    }
}

fn random_value(rng: &mut Rng, depth: usize) -> TlvValue {
    let kinds = if depth >= 5 { 8 } else { 11 };
    match rng.below(kinds) {
        0 => TlvValue::Int((rng.next() as i64) >> rng.below(64)),
        1 => TlvValue::UInt(rng.next() >> rng.below(64)),
        2 => TlvValue::Bool(rng.below(2) == 0),
        3 => {
            // Finite floats only: NaN never compares equal.
            let v = f32::from_bits(rng.next() as u32);
            TlvValue::F32(if v.is_nan() { 1.5 } else { v })
        }
        4 => {
            let v = f64::from_bits(rng.next());
            TlvValue::F64(if v.is_nan() { -2.25 } else { v })
        }
        5 => {
            let len = rng.below(40) as usize;
            let text: String = (0..len)
                .map(|_| ['a', 'Z', '0', 'é', '中', '🦀', ' '][rng.below(7) as usize])
                .collect();
            TlvValue::Utf8(text)
        }
        6 => {
            let len = if rng.below(10) == 0 {
                300
            } else {
                rng.below(20)
            } as usize;
            TlvValue::Bytes((0..len).map(|_| rng.next() as u8).collect())
        }
        7 => TlvValue::Null,
        8 => {
            let mut s = TlvStructure::new();
            for _ in 0..rng.below(6) {
                let tag = match random_tag(rng) {
                    TlvTag::Anonymous => TlvTag::Context(rng.next() as u8),
                    t => t,
                };
                // Repeated tags are rejected by construction; skip them.
                let _ = s.push(tag, random_value(rng, depth + 1));
            }
            TlvValue::Structure(s)
        }
        9 => TlvValue::Array(
            (0..rng.below(6))
                .map(|_| random_value(rng, depth + 1))
                .collect(),
        ),
        _ => TlvValue::List(
            (0..rng.below(6))
                .map(|_| TlvElement::new(random_tag(rng), random_value(rng, depth + 1)))
                .collect(),
        ),
    }
}

#[test]
fn property_decode_of_encode_is_identity() {
    let mut rng = Rng(0x5EED_0F7E_57AB);
    for _ in 0..5_000 {
        let element = TlvElement::new(random_tag(&mut rng), random_value(&mut rng, 0));
        let bytes = element.to_bytes();
        let decoded = TlvElement::decode(&bytes).unwrap_or_else(|e| panic!("{e}: {element:?}"));
        assert_eq!(decoded, element);
        assert_eq!(decoded.to_bytes(), bytes, "canonical re-encode");
    }
}

#[test]
fn property_random_and_mutated_bytes_never_panic() {
    let mut rng = Rng(0xF0_22_F0_22);
    // Pure noise.
    for _ in 0..20_000 {
        let len = rng.below(64) as usize;
        let bytes: Vec<u8> = (0..len).map(|_| rng.next() as u8).collect();
        let _ = TlvElement::decode(&bytes);
        let _ = decode_sequence(&bytes, TlvLimits::default());
    }
    // Valid encodings with bytes flipped, inserted and removed.
    for _ in 0..5_000 {
        let element = TlvElement::new(random_tag(&mut rng), random_value(&mut rng, 0));
        let mut bytes = element.to_bytes();
        for _ in 0..1 + rng.below(4) {
            if bytes.is_empty() {
                break;
            }
            let at = rng.below(bytes.len() as u64) as usize;
            match rng.below(3) {
                0 => bytes[at] = rng.next() as u8,
                1 => bytes.insert(at, rng.next() as u8),
                _ => {
                    bytes.remove(at);
                }
            }
        }
        if let Ok(decoded) = TlvElement::decode(&bytes) {
            // Whatever decodes must re-encode and decode to itself.
            let again = TlvElement::decode(&decoded.to_bytes()).unwrap();
            assert_eq!(format!("{again:?}"), format!("{decoded:?}"));
        }
    }
}

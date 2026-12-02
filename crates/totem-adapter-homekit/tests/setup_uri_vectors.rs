//! Known-answer vectors, rejection cases and QR validation for
//! `totem_adapter_homekit::setup_uri`.
//!
//! No personal data here: device IDs are documentation-style (`02:AA:BB:CC:DD:EE`) and setup
//! IDs are generic (`TOTM`, `1A2B`, `ZZZZ`).
//!
//! # How the ASCII QR code is validated
//!
//! `SetupPayload::render_ascii_qr` delegates to the `qrcode` crate, so the tests do not take
//! its output on trust:
//!
//! 1. A clean-room QR reader (module [`qr`]) parses the rendered ASCII back into modules,
//!    checks the format-information BCH(15,5) code, unmasks, de-interleaves the data blocks
//!    and reads the payload back out; the decoded text must equal the `X-HM://` URI.
//! 2. Two golden module matrices produced by the unrelated `segno` Python encoder (version 1,
//!    error correction M, masks 2 and 1, alphanumeric mode) are compared module for module
//!    with the rendered output.
//! 3. Finder patterns, timing patterns, the dark module and the quiet zone are checked
//!    structurally.
//!
//! The reader was itself validated against ten `segno`-generated matrices covering versions
//! 1-5, all four error correction levels, byte/alphanumeric/numeric modes and masks 0-7.
//!
//! QR facts used by the reader, with sources read on 2026-12-01:
//!
//! * 15-bit format information = 5 data bits (2 error-correction bits then 3 mask bits) plus
//!   10 BCH bits from generator `10100110111`, all XORed with `101010000010010`; error
//!   correction bits L=01, M=00, Q=11, H=10; a 4-module quiet zone; the dark module at
//!   (8, 4*version+9):
//!   <https://www.thonky.com/qr-code-tutorial/format-version-information>
//! * Mask pattern formulas: <https://www.thonky.com/qr-code-tutorial/data-masking>
//! * Alignment pattern centres: <https://www.thonky.com/qr-code-tutorial/alignment-pattern-locations>
//! * Data/EC block structure: <https://www.thonky.com/qr-code-tutorial/error-correction-table>
//! * Zig-zag module placement: <https://www.thonky.com/qr-code-tutorial/module-placement-matrix>
//! * Alphanumeric alphabet: <https://www.thonky.com/qr-code-tutorial/alphanumeric-table>
//! * The normative text is ISO/IEC 18004, which is not freely readable; the tutorial above is
//!   a public restatement and every table used here was confirmed against `segno`.

use totem_adapter_homekit::mdns::HapServiceAdvertisement;
use totem_adapter_homekit::setup_uri::{
    decode_uri, format_setup_code, is_trivial_setup_code, parse_setup_code, setup_hash,
    validate_setup_code_strength, validate_setup_id, SetupPayload, SetupUriError,
    HAP_SETUP_CATEGORY_BRIDGE, QR_DARK_CHAR, QR_LIGHT_CHAR, QR_MODULE_WIDTH_CHARS, SETUP_CODE_MAX,
    SETUP_PAYLOAD_FLAG_BLE, SETUP_PAYLOAD_FLAG_IP, SETUP_PAYLOAD_FLAG_PAIRED,
    SETUP_PAYLOAD_FLAG_WAC, SETUP_PAYLOAD_URI_LEN, SETUP_PAYLOAD_URI_PREFIX,
};

const DEVICE_ID: &str = "02:AA:BB:CC:DD:EE";

/// Clean-room QR reader, test-only.
mod qr {
    /// A decoded QR symbol.
    pub struct Decoded {
        /// QR version (1-based).
        pub version: usize,
        /// Two format-information error-correction bits (L=01, M=00, Q=11, H=10).
        pub ec_bits: u8,
        /// Mask pattern number 0-7.
        pub mask: u8,
        /// Mode indicator: 1 numeric, 2 alphanumeric, 4 byte.
        pub mode: u8,
        /// Decoded payload text.
        pub text: String,
    }

    fn align_centers(version: usize) -> &'static [usize] {
        match version {
            1 => &[],
            2 => &[6, 18],
            3 => &[6, 22],
            4 => &[6, 26],
            5 => &[6, 30],
            _ => &[],
        }
    }

    /// `(blocks, data codewords per block, EC codewords per block)` for group 1 and an
    /// optional group 2, per version and error-correction level.
    #[allow(clippy::type_complexity)]
    fn blocks(
        version: usize,
        ec_bits: u8,
    ) -> Option<((usize, usize, usize), Option<(usize, usize, usize)>)> {
        let table = match (version, ec_bits) {
            (1, 0b01) => ((1, 19, 7), None),
            (1, 0b00) => ((1, 16, 10), None),
            (1, 0b11) => ((1, 13, 13), None),
            (1, 0b10) => ((1, 9, 17), None),
            (2, 0b01) => ((1, 34, 10), None),
            (2, 0b00) => ((1, 28, 16), None),
            (2, 0b11) => ((1, 22, 22), None),
            (2, 0b10) => ((1, 16, 28), None),
            (3, 0b01) => ((1, 55, 15), None),
            (3, 0b00) => ((1, 44, 26), None),
            (3, 0b11) => ((2, 17, 18), None),
            (3, 0b10) => ((2, 13, 22), None),
            (4, 0b01) => ((1, 80, 20), None),
            (4, 0b00) => ((2, 32, 18), None),
            (4, 0b11) => ((2, 24, 26), None),
            (4, 0b10) => ((4, 9, 16), None),
            (5, 0b01) => ((1, 108, 26), None),
            (5, 0b00) => ((2, 43, 24), None),
            (5, 0b11) => ((2, 15, 18), Some((2, 16, 18))),
            (5, 0b10) => ((2, 11, 22), Some((2, 12, 22))),
            _ => return None,
        };
        Some(table)
    }

    fn mask_bit(mask: u8, row: usize, col: usize) -> bool {
        match mask {
            0 => (row + col).is_multiple_of(2),
            1 => row.is_multiple_of(2),
            2 => col.is_multiple_of(3),
            3 => (row + col).is_multiple_of(3),
            4 => (row / 2 + col / 3).is_multiple_of(2),
            5 => (row * col) % 2 + (row * col) % 3 == 0,
            6 => ((row * col) % 2 + (row * col) % 3).is_multiple_of(2),
            7 => ((row + col) % 2 + (row * col) % 3).is_multiple_of(2),
            _ => false,
        }
    }

    /// Marks every function-pattern module (finders, separators, timing, alignment, format
    /// information, dark module).
    ///
    /// The three finder regions are deliberately different sizes: the top-left one is 9x9
    /// (7x7 finder, separator, plus the format-information row and column), the top-right one
    /// is 8 columns wide and the bottom-left one 8 rows tall.
    fn function_map(size: usize, version: usize) -> Vec<Vec<bool>> {
        let mut map = vec![vec![false; size]; size];
        // Top-left: the 7x7 finder, its separator, and the format-information row and column.
        for row in map.iter_mut().take(9) {
            for cell in row.iter_mut().take(9) {
                *cell = true;
            }
        }
        // Top-right: the last eight columns of the first nine rows.
        for row in map.iter_mut().take(9) {
            for cell in row.iter_mut().skip(size - 8) {
                *cell = true;
            }
        }
        // Bottom-left: the last eight rows of the first nine columns.
        for row in map.iter_mut().skip(size - 8) {
            for cell in row.iter_mut().take(9) {
                *cell = true;
            }
        }
        map[6].fill(true);
        for row in &mut map {
            row[6] = true;
        }
        let centers = align_centers(version);
        let last = centers.last().copied().unwrap_or(0);
        for &row_center in centers {
            for &col_center in centers {
                let overlaps_finder = (row_center == 6 && col_center == 6)
                    || (row_center == 6 && col_center == last)
                    || (col_center == 6 && row_center == last);
                if overlaps_finder {
                    continue;
                }
                for d_row in 0..5usize {
                    for d_col in 0..5usize {
                        let row = row_center + d_row - 2;
                        let col = col_center + d_col - 2;
                        if row < size && col < size {
                            map[row][col] = true;
                        }
                    }
                }
            }
        }
        map
    }

    /// Reads both copies of the format information, checks they agree and that the BCH(15,5)
    /// remainder is zero, then returns `(error-correction bits, mask)`.
    fn read_format(modules: &[Vec<bool>], size: usize) -> Result<(u8, u8), String> {
        let mut copy1: Vec<(usize, usize)> = (0..6).map(|col| (8, col)).collect();
        copy1.push((8, 7));
        copy1.push((8, 8));
        copy1.push((7, 8));
        copy1.extend((0..6).rev().map(|row| (row, 8)));

        let mut copy2: Vec<(usize, usize)> = (size - 7..size).rev().map(|row| (row, 8)).collect();
        copy2.extend((size - 8..size).map(|col| (8, col)));

        let mut first = 0u32;
        for (row, col) in &copy1 {
            first = (first << 1) | u32::from(modules[*row][*col]);
        }
        let mut second = 0u32;
        for (row, col) in &copy2 {
            second = (second << 1) | u32::from(modules[*row][*col]);
        }
        if first != second {
            return Err(format!(
                "format information copies differ: {first:015b} vs {second:015b}"
            ));
        }

        let unmasked = first ^ 0b101_0100_0001_0010;
        let mut remainder = unmasked;
        for shift in (0..5).rev() {
            if remainder & (1 << (shift + 10)) != 0 {
                remainder ^= 0b101_0011_0111 << shift;
            }
        }
        if remainder & 0x3FF != 0 {
            return Err(format!(
                "format information BCH(15,5) check failed ({unmasked:015b})"
            ));
        }
        let data = (unmasked >> 10) as u8;
        Ok((data >> 3, data & 0b111))
    }

    const ALPHANUMERIC: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

    /// Decodes a module matrix (row-major, `true` = dark).
    pub fn decode_modules(modules: &[Vec<bool>]) -> Result<Decoded, String> {
        let size = modules.len();
        if size < 21 || !(size - 17).is_multiple_of(4) {
            return Err(format!("unsupported module count {size}"));
        }
        let version = (size - 17) / 4;
        let (ec_bits, mask) = read_format(modules, size)?;
        let function = function_map(size, version);

        let mut codewords: Vec<u8> = Vec::new();
        let mut accumulator = 0u32;
        let mut bit_count = 0u32;
        let mut col = size as i32 - 1;
        let mut upward = true;
        while col > 0 {
            if col == 6 {
                col -= 1;
            }
            for step in 0..size {
                let row = if upward { size - 1 - step } else { step };
                for offset in [0i32, 1] {
                    let column = (col - offset) as usize;
                    if function[row][column] {
                        continue;
                    }
                    let mut dark = modules[row][column];
                    if mask_bit(mask, row, column) {
                        dark = !dark;
                    }
                    accumulator = (accumulator << 1) | u32::from(dark);
                    bit_count += 1;
                    if bit_count == 8 {
                        codewords.push(accumulator as u8);
                        accumulator = 0;
                        bit_count = 0;
                    }
                }
            }
            col -= 2;
            upward = !upward;
        }

        let ((count1, data1, _ec1), group2) = blocks(version, ec_bits)
            .ok_or_else(|| format!("unsupported version/EC combination {version}/{ec_bits:02b}"))?;
        let mut data_lengths: Vec<usize> = vec![data1; count1];
        if let Some((count2, data2, _ec2)) = group2 {
            data_lengths.extend(std::iter::repeat_n(data2, count2));
        }

        let mut data_blocks: Vec<Vec<u8>> = data_lengths.iter().map(|_| Vec::new()).collect();
        let mut cursor = 0usize;
        let longest = data_lengths.iter().copied().max().unwrap_or(0);
        for index in 0..longest {
            for (block, length) in data_lengths.iter().enumerate() {
                if index < *length {
                    let codeword = *codewords
                        .get(cursor)
                        .ok_or_else(|| "ran out of codewords while de-interleaving".to_string())?;
                    data_blocks[block].push(codeword);
                    cursor += 1;
                }
            }
        }
        let mut data: Vec<u8> = Vec::new();
        for block in &data_blocks {
            data.extend_from_slice(block);
        }

        let mut position = 0usize;
        let take = |width: usize, position: &mut usize| -> Result<u32, String> {
            if *position + width > data.len() * 8 {
                return Err("bit stream overrun".to_string());
            }
            let mut value = 0u32;
            for _ in 0..width {
                let byte = data[*position / 8];
                let bit = (byte >> (7 - (*position % 8))) & 1;
                value = (value << 1) | u32::from(bit);
                *position += 1;
            }
            Ok(value)
        };

        let mode = take(4, &mut position)? as u8;
        let mut text = String::new();
        match mode {
            4 => {
                let count = take(8, &mut position)? as usize;
                for _ in 0..count {
                    text.push(take(8, &mut position)? as u8 as char);
                }
            }
            2 => {
                let count = take(9, &mut position)? as usize;
                let mut index = 0usize;
                while index + 1 < count {
                    let value = take(11, &mut position)? as usize;
                    text.push(ALPHANUMERIC[value / 45] as char);
                    text.push(ALPHANUMERIC[value % 45] as char);
                    index += 2;
                }
                if count % 2 == 1 {
                    let value = take(6, &mut position)? as usize;
                    text.push(ALPHANUMERIC[value] as char);
                }
            }
            1 => {
                let count = take(10, &mut position)? as usize;
                let mut index = 0usize;
                while index + 3 <= count {
                    text.push_str(&format!("{:03}", take(10, &mut position)?));
                    index += 3;
                }
                if count % 3 == 2 {
                    text.push_str(&format!("{:02}", take(7, &mut position)?));
                } else if count % 3 == 1 {
                    text.push_str(&format!("{}", take(4, &mut position)?));
                }
            }
            other => return Err(format!("unsupported QR mode {other}")),
        }

        Ok(Decoded {
            version,
            ec_bits,
            mask,
            mode,
            text,
        })
    }

    /// Parses rendered ASCII rows (`#` dark, space light) into modules, requiring a quiet zone
    /// of at least four modules on every side.
    pub fn parse_ascii(rows: &[String], module_width: usize) -> Result<Vec<Vec<bool>>, String> {
        if rows.is_empty() {
            return Err("no rows".to_string());
        }
        let width = rows[0].chars().count();
        if rows.iter().any(|row| row.chars().count() != width) {
            return Err("rows have different widths".to_string());
        }
        let chars: Vec<Vec<char>> = rows.iter().map(|row| row.chars().collect()).collect();

        let blank_row = |row: &Vec<char>| row.iter().all(|ch| *ch == ' ');
        let blank_col = |col: usize| chars.iter().all(|row| row[col] == ' ');

        let top = chars.iter().take_while(|row| blank_row(row)).count();
        let bottom = chars.iter().rev().take_while(|row| blank_row(row)).count();
        let left = (0..width).take_while(|col| blank_col(*col)).count();
        let right = (0..width).rev().take_while(|col| blank_col(*col)).count();

        if top < 4 || bottom < 4 || left < 4 * module_width || right < 4 * module_width {
            return Err(format!(
                "quiet zone too small: top={top} bottom={bottom} left={left} right={right}"
            ));
        }

        let inner_width = width - left - right;
        if !inner_width.is_multiple_of(module_width) {
            return Err("inner width is not a multiple of the module width".to_string());
        }
        let size = inner_width / module_width;
        let inner_height = chars.len() - top - bottom;
        if size != inner_height {
            return Err(format!("symbol is not square: {size} x {inner_height}"));
        }

        let mut modules = Vec::with_capacity(size);
        for line in &chars[top..top + size] {
            modules.push(
                (0..size)
                    .map(|col| line[left + col * module_width] == '#')
                    .collect(),
            );
        }
        Ok(modules)
    }

    /// Renders modules back to `#`/space strings for golden comparisons.
    pub fn to_strings(modules: &[Vec<bool>]) -> Vec<String> {
        modules
            .iter()
            .map(|row| {
                row.iter()
                    .map(|dark| if *dark { '#' } else { ' ' })
                    .collect::<String>()
            })
            .collect()
    }
}

fn payload(category: u16, flags: u8, setup_code: u32, setup_id: &str) -> SetupPayload {
    SetupPayload::new(category, flags, setup_code, setup_id).expect("valid payload")
}

fn qr_rows(rendered: &str) -> Vec<String> {
    rendered.lines().map(str::to_string).collect()
}

#[test]
fn published_example_uris_are_reproduced() {
    // Category 5 (Lighting) + IP flag + Apple's own example setup code 10148005, with a
    // placeholder setup ID; computed example published at
    // https://docs.barcoder.ai/docs/standards/homekit-setup-code
    assert_eq!(
        payload(5, SETUP_PAYLOAD_FLAG_IP, 10_148_005, "ABCD")
            .encode_uri()
            .unwrap(),
        "X-HM://00526N5B9ABCD"
    );
    // Category 7 (Outlet) + BLE flag + 12345678 + setup ID 1A2B, from
    // https://github.com/lewisbennett/homekit-setup-payload-generator-net
    assert_eq!(
        payload(7, SETUP_PAYLOAD_FLAG_BLE, 12_345_678, "1A2B")
            .encode_uri()
            .unwrap(),
        "X-HM://0075OVT5A1A2B"
    );
}

#[test]
fn known_answer_vectors_encode_and_decode() {
    let vectors: [(u16, u8, u32, &str, &str); 9] = [
        (
            2,
            SETUP_PAYLOAD_FLAG_IP,
            3_145_154,
            "TOTM",
            "X-HM://0023ISYWYTOTM",
        ),
        (2, SETUP_PAYLOAD_FLAG_IP, 0, "0000", "X-HM://0023GXK3K0000"),
        (
            2,
            SETUP_PAYLOAD_FLAG_IP,
            SETUP_CODE_MAX,
            "ZZZZ",
            "X-HM://00254GWLBZZZZ",
        ),
        (
            1,
            SETUP_PAYLOAD_FLAG_PAIRED,
            1,
            "0001",
            "X-HM://0011QGS1T0001",
        ),
        (17, SETUP_PAYLOAD_FLAG_IP, 0, "TOTM", "X-HM://00GW79YWWTOTM"),
        (32, 0x0F, 12_345_678, "ZZZZ", "X-HM://00WHZSRIMZZZZ"),
        (255, 0x0F, SETUP_CODE_MAX, "9999", "X-HM://070JE1M9R9999"),
        (
            5,
            SETUP_PAYLOAD_FLAG_IP,
            10_148_005,
            "ABCD",
            "X-HM://00526N5B9ABCD",
        ),
        (
            7,
            SETUP_PAYLOAD_FLAG_BLE,
            12_345_678,
            "1A2B",
            "X-HM://0075OVT5A1A2B",
        ),
    ];

    for (category, flags, setup_code, setup_id, expected) in vectors {
        let original = payload(category, flags, setup_code, setup_id);
        let uri = original.encode_uri().unwrap();
        assert_eq!(
            uri, expected,
            "encode {category}/{flags}/{setup_code}/{setup_id}"
        );
        assert_eq!(uri.len(), SETUP_PAYLOAD_URI_LEN);
        assert!(uri.starts_with(SETUP_PAYLOAD_URI_PREFIX));

        let decoded = decode_uri(&uri).unwrap();
        assert_eq!(decoded, original, "decode {expected}");
        assert_eq!(decoded.encode_uri().unwrap(), uri, "re-encode {expected}");
    }
}

#[test]
fn round_trip_across_categories_flags_codes_and_setup_ids() {
    let categories = [1u16, 2, 5, 7, 17, 32, 255];
    let flags = [
        0u8,
        SETUP_PAYLOAD_FLAG_PAIRED,
        SETUP_PAYLOAD_FLAG_IP,
        SETUP_PAYLOAD_FLAG_BLE,
        SETUP_PAYLOAD_FLAG_WAC,
        0x0F,
    ];
    let codes = [0u32, 1, 10_148_005, 12_345_678, SETUP_CODE_MAX];
    let setup_ids = ["0000", "TOTM", "ZZZZ", "9999", "1A2B"];

    let mut checked = 0usize;
    for category in categories {
        for flag in flags {
            for code in codes {
                for setup_id in setup_ids {
                    let original = payload(category, flag, code, setup_id);
                    let uri = original.encode_uri().unwrap();
                    let decoded = decode_uri(&uri).unwrap();
                    assert_eq!(decoded, original);
                    assert_eq!(decoded.encode_uri().unwrap(), uri);
                    checked += 1;
                }
            }
        }
    }
    assert_eq!(checked, 7 * 6 * 5 * 5);
}

#[test]
fn boundary_setup_codes_are_accepted_and_round_trip() {
    // Smallest and largest eight-digit codes under the store's validator rules.
    for code in [0u32, SETUP_CODE_MAX] {
        let original = payload(
            HAP_SETUP_CATEGORY_BRIDGE,
            SETUP_PAYLOAD_FLAG_IP,
            code,
            "TOTM",
        );
        let uri = original.encode_uri().unwrap();
        assert_eq!(decode_uri(&uri).unwrap().setup_code, code);
        assert_eq!(format_setup_code(code).unwrap().len(), 10);
    }

    assert_eq!(parse_setup_code("000-00-000").unwrap(), 0);
    assert_eq!(parse_setup_code("00000000").unwrap(), 0);
    assert_eq!(parse_setup_code("999-99-999").unwrap(), SETUP_CODE_MAX);
    assert_eq!(parse_setup_code("99999999").unwrap(), SETUP_CODE_MAX);
    assert_eq!(format_setup_code(0).unwrap(), "000-00-000");
    assert_eq!(format_setup_code(SETUP_CODE_MAX).unwrap(), "999-99-999");

    // HAP R2 Section 4.2.1.2 lists 00000000 and 99999999 as codes that must not be used, but
    // the pairing store's validator accepts them, so parse_setup_code must not reject them.
    assert!(is_trivial_setup_code(0));
    assert!(is_trivial_setup_code(SETUP_CODE_MAX));
    assert!(validate_setup_code_strength(0).is_err());
    assert!(validate_setup_code_strength(SETUP_CODE_MAX).is_err());
    assert!(!is_trivial_setup_code(10_148_005));
    assert!(validate_setup_code_strength(10_148_005).is_ok());
    assert!(is_trivial_setup_code(12_345_678));
    assert!(is_trivial_setup_code(87_654_321));
    assert!(!is_trivial_setup_code(SETUP_CODE_MAX + 1));

    // The error carries the digit count only, never the rejected value: the setup code is the
    // bridge's pairing secret.
    assert_eq!(
        format_setup_code(SETUP_CODE_MAX + 1),
        Err(SetupUriError::SetupCodeOutOfRange { digits: 9 })
    );
    assert_eq!(
        validate_setup_code_strength(SETUP_CODE_MAX + 1),
        Err(SetupUriError::SetupCodeOutOfRange { digits: 9 })
    );
}

#[test]
fn both_setup_code_forms_parse_to_the_same_number() {
    for code in [3_145_154u32, 10_148_005, 12_345_678, 99_999_999] {
        let dashed = format_setup_code(code).unwrap();
        let plain = format!("{code:08}");
        assert_eq!(parse_setup_code(&dashed).unwrap(), code);
        assert_eq!(parse_setup_code(&plain).unwrap(), code);
    }
}

#[test]
fn malformed_uris_are_rejected() {
    let rejected = [
        "",
        "X-HM://",
        "X-HM:/0023OA8L1TOTM",
        "HM://0023OA8L1TOTM",
        "http://0023OA8L1TOTM",
        "0023OA8L1TOTM",
        "X-HM://0023OA8L1TOT",
        "X-HM://0023OA8L1",
        "X-HM://0023OA8L1TOTMX",
        "X-HM://0023OA8L1TOTMEXTRA",
        "X-HM://0023OA8L1TOTM ",
        " X-HM://0023OA8L1TOTM",
        "X-HM://0023OA8L!TOTM",
        "X-HM://0023OA8L_TOTM",
        "X-HM://0023OA8L1TO_M",
        "X-HM://0023OA8L1TO M",
        "X-HM://0023OA8L1TOTé",
        "X-HM://0023OA8L1TÖTM",
        "X-HM://0023OA8L1TOT-",
        "X-HM://-023OA8L1TOTM",
    ];
    for uri in rejected {
        assert!(
            matches!(decode_uri(uri), Err(SetupUriError::InvalidUri { .. })),
            "{uri:?} should be rejected, got {:?}",
            decode_uri(uri)
        );
    }
}

#[test]
fn over_long_input_is_rejected() {
    let mut uri = String::from("X-HM://0023OA8L1TOTM");
    for extra in ["X", "ABC", "0123456789", &"A".repeat(1000)] {
        uri.push_str(extra);
        assert!(matches!(
            decode_uri(&uri),
            Err(SetupUriError::InvalidUri { .. })
        ));
    }
}

#[test]
fn unknown_version_reserved_bits_and_oversized_codes_are_rejected() {
    // base-36 of (version 1 << 43) | (2 << 31) | (2 << 27) | 12345678
    assert_eq!(
        decode_uri("X-HM://34AYYYJIMTOTM"),
        Err(SetupUriError::UnsupportedVersion {
            version: 1,
            reserved: 0
        })
    );
    // base-36 of (reserved 1 << 39) | (2 << 31) | (2 << 27) | 12345678
    assert_eq!(
        decode_uri("X-HM://072NMP6XATOTM"),
        Err(SetupUriError::UnsupportedVersion {
            version: 0,
            reserved: 1
        })
    );
    // base-36 of (2 << 31) | (2 << 27) | 100000000, a 27-bit code that is not 8 digits
    assert_eq!(
        decode_uri("X-HM://00254GWLCTOTM"),
        Err(SetupUriError::SetupCodeOutOfRange { digits: 9 })
    );
}

#[test]
fn lower_case_input_is_normalised() {
    let decoded = decode_uri("x-hm://0023oa8l1totm").unwrap();
    assert_eq!(decoded.setup_id, "TOTM");
    assert_eq!(decoded.category, HAP_SETUP_CATEGORY_BRIDGE);
    assert_eq!(decoded.flags, SETUP_PAYLOAD_FLAG_IP);
    assert_eq!(decoded.setup_code, 12_348_917);
    assert_eq!(decoded.encode_uri().unwrap(), "X-HM://0023OA8L1TOTM");
}

#[test]
fn invalid_setup_codes_are_rejected() {
    let rejected = [
        "",
        "1",
        "1234567",
        "123456789",
        "123-45-67",
        "123-45-6789",
        "12-345-678",
        "12345678-",
        "-12345678",
        "123 45 678",
        "12345 678",
        "1234567a",
        "abc-de-fgh",
        "123-45-67a",
        "1.3-45-678",
        "１２３４５６７８",
        "031_45_154",
    ];
    for code in rejected {
        // The error carries the byte length of the rejected input only, never the code itself.
        assert_eq!(
            parse_setup_code(code),
            Err(SetupUriError::InvalidSetupCode { len: code.len() }),
            "{code:?} should be rejected"
        );
    }
}

#[test]
fn invalid_setup_ids_and_out_of_range_fields_are_rejected() {
    for setup_id in [
        "",
        "TOT",
        "TOTMM",
        "totm",
        "TO-M",
        "TO M",
        "TÖTM",
        "T0T\u{7f}",
    ] {
        assert!(
            matches!(
                validate_setup_id(setup_id),
                Err(SetupUriError::InvalidSetupId(_))
            ),
            "{setup_id:?} should be rejected"
        );
        assert!(SetupPayload::bridge(3_145_154, setup_id).is_err());
    }

    assert!(matches!(
        SetupPayload::new(256, SETUP_PAYLOAD_FLAG_IP, 3_145_154, "TOTM"),
        Err(SetupUriError::CategoryOutOfRange(256))
    ));
    assert!(matches!(
        SetupPayload::new(2, 16, 3_145_154, "TOTM"),
        Err(SetupUriError::FlagsOutOfRange(16))
    ));
    assert!(matches!(
        SetupPayload::new(2, SETUP_PAYLOAD_FLAG_IP, SETUP_CODE_MAX + 1, "TOTM"),
        Err(SetupUriError::SetupCodeOutOfRange { .. })
    ));

    // Fields are public, so encode must re-validate them.
    let mut broken = payload(2, SETUP_PAYLOAD_FLAG_IP, 3_145_154, "TOTM");
    broken.category = 300;
    assert!(broken.encode_uri().is_err());
    assert!(broken.render_ascii_qr().is_err());
    broken.category = 2;
    broken.setup_code = SETUP_CODE_MAX + 1;
    assert!(broken.encode_uri().is_err());
}

#[test]
fn setup_hash_matches_the_mdns_advertisement() {
    for (setup_id, device_id) in [
        ("TOTM", DEVICE_ID),
        ("1A2B", "02:11:22:33:44:55"),
        ("ZZZZ", "06:00:00:00:00:01"),
        ("0000", "0A:BC:DE:F0:12:34"),
    ] {
        let advertisement = HapServiceAdvertisement {
            instance_name: "Totem Bridge".to_string(),
            host_name: "totem-bridge.local.".to_string(),
            port: 51826,
            device_id: device_id.to_string(),
            model: "Totem Bridge".to_string(),
            config_number: 1,
            state_number: 1,
            feature_flags: 0,
            status_flags: 1,
            category_id: HAP_SETUP_CATEGORY_BRIDGE,
            protocol_version: "1.1".to_string(),
            setup_id: Some(setup_id.to_string()),
        };
        assert_eq!(
            setup_hash(setup_id, device_id),
            advertisement.setup_hash().expect("setup hash"),
            "mismatch for {setup_id}/{device_id}"
        );
    }
}

#[test]
fn setup_card_contains_the_uri_code_device_id_and_hash() {
    let setup = payload(
        HAP_SETUP_CATEGORY_BRIDGE,
        SETUP_PAYLOAD_FLAG_IP,
        3_145_154,
        "TOTM",
    );
    let card = setup.render_setup_card(DEVICE_ID, "Totem Bridge");

    assert!(
        card.contains("X-HM://0023ISYWYTOTM"),
        "URI missing:\n{card}"
    );
    assert!(card.contains("031-45-154"), "setup code missing:\n{card}");
    assert!(card.contains(DEVICE_ID), "device ID missing:\n{card}");
    assert!(card.contains("TOTM"), "setup ID missing:\n{card}");
    assert!(
        card.contains(&setup_hash("TOTM", DEVICE_ID)),
        "setup hash missing:\n{card}"
    );
    assert!(card.contains("Totem Bridge"), "name missing:\n{card}");
    // The QR block is part of the card.
    assert!(card.contains(QR_DARK_CHAR), "QR missing:\n{card}");
}

#[test]
fn ascii_qr_is_rectangular_with_a_quiet_zone() {
    let setup = payload(
        HAP_SETUP_CATEGORY_BRIDGE,
        SETUP_PAYLOAD_FLAG_IP,
        3_145_154,
        "TOTM",
    );
    let rendered = setup.render_ascii_qr().unwrap();
    assert!(!rendered.is_empty());

    let rows = qr_rows(&rendered);
    let width = rows[0].chars().count();
    assert!(width > 0);
    for row in &rows {
        assert_eq!(row.chars().count(), width, "ragged row: {row:?}");
        assert!(
            row.chars()
                .all(|ch| ch == QR_DARK_CHAR || ch == QR_LIGHT_CHAR),
            "non-ASCII-art character in {row:?}"
        );
    }

    let modules = qr::parse_ascii(&rows, QR_MODULE_WIDTH_CHARS as usize)
        .expect("quiet zone and square symbol");
    let size = modules.len();
    assert_eq!(rows.len(), size + 8, "expected a 4-module quiet zone");
    assert_eq!(width, (size + 8) * QR_MODULE_WIDTH_CHARS as usize);
    assert_eq!(size, 21, "a 20-character URI fits a version 1 symbol");
}

#[test]
fn ascii_qr_decodes_back_to_the_setup_uri() {
    let uris = [
        "X-HM://0023ISYWYTOTM",
        "X-HM://0023GXK3K0000",
        "X-HM://00254GWLBZZZZ",
        "X-HM://00526N5B9ABCD",
        "X-HM://0075OVT5A1A2B",
        "X-HM://070JE1M9R9999",
    ];
    for uri in uris {
        let setup = decode_uri(uri).unwrap();
        let rendered = setup.render_ascii_qr().unwrap();
        let rows = qr_rows(&rendered);
        let modules = qr::parse_ascii(&rows, QR_MODULE_WIDTH_CHARS as usize).unwrap();
        let decoded = qr::decode_modules(&modules)
            .unwrap_or_else(|err| panic!("{uri} failed to decode: {err}"));
        assert_eq!(decoded.text, uri, "decoded text mismatch for {uri}");
        assert_eq!(decoded.ec_bits, 0b00, "expected error correction level M");
        assert!(decoded.mask <= 7, "mask out of range for {uri}");
        assert!(
            matches!(decoded.mode, 1 | 2 | 4),
            "unexpected QR mode {} for {uri}",
            decoded.mode
        );
        assert!(decoded.version <= 5, "unexpectedly large symbol for {uri}");
    }
}

#[test]
fn ascii_qr_matches_independent_golden_matrices() {
    // Both matrices were produced by the `segno` Python encoder with version 1, error
    // correction M and the mask the `qrcode` crate selects, in alphanumeric mode. They are
    // independent of the `qrcode` crate, so an exact module-for-module match confirms the
    // rendered symbol is a standard QR code carrying the expected payload.
    let golden: [(&str, &[&str; 21]); 2] = [
        (
            "X-HM://0023OA8L1TOTM",
            &[
                "#######  #  # #######",
                "#     #  ###  #     #",
                "# ### # ### # # ### #",
                "# ### # # # # # ### #",
                "# ### # ##  # # ### #",
                "#     # # # # #     #",
                "####### # # # #######",
                "        # #          ",
                "# #####  # #  #####  ",
                "    #  ## ###    ## #",
                "# # # ### ######   # ",
                "     # ###   #### ###",
                "# ###### ##   ##   ##",
                "        ## ### # ### ",
                "#######  ## #### # # ",
                "#     # ## #   # #  #",
                "# ### # ##  # ####  #",
                "# ### # #  ## # #    ",
                "# ### # ######   ##  ",
                "#     #  # ##### #  #",
                "####### ##   #  ##   ",
            ],
        ),
        (
            "X-HM://00254GWLBTOTM",
            &[
                "####### #   # #######",
                "#     #   # # #     #",
                "# ### # # ### # ### #",
                "# ### #  #    # ### #",
                "# ### #  # ## # ### #",
                "#     # # #   #     #",
                "####### # # # #######",
                "            #        ",
                "# #   ##       #  # #",
                "## ##    ### ### #  #",
                "    #### ## ######  #",
                "  ##        # # #  ##",
                "  #  ### # # # ###   ",
                "        ## #  #  # # ",
                "####### # ###  ##   #",
                "#     #  # ####  ## #",
                "# ### #  #######   # ",
                "# ### #    #   ## #  ",
                "# ### # #   # # # ###",
                "#     #     ###  ## #",
                "####### ###   #    ##",
            ],
        ),
    ];

    for (uri, expected) in golden {
        let setup = decode_uri(uri).unwrap();
        let rendered = setup.render_ascii_qr().unwrap();
        let rows = qr_rows(&rendered);
        let modules = qr::parse_ascii(&rows, QR_MODULE_WIDTH_CHARS as usize).unwrap();
        assert_eq!(
            qr::to_strings(&modules),
            expected.to_vec(),
            "golden mismatch for {uri}"
        );
    }
}

#[test]
fn ascii_qr_has_finder_timing_and_dark_module_patterns() {
    let setup = payload(
        HAP_SETUP_CATEGORY_BRIDGE,
        SETUP_PAYLOAD_FLAG_IP,
        3_145_154,
        "TOTM",
    );
    let rendered = setup.render_ascii_qr().unwrap();
    let rows = qr_rows(&rendered);
    let modules = qr::parse_ascii(&rows, QR_MODULE_WIDTH_CHARS as usize).unwrap();
    let size = modules.len();

    let finder = [
        "#######", "#     #", "# ### #", "# ### #", "# ### #", "#     #", "#######",
    ];
    for (row_offset, col_offset) in [(0usize, 0usize), (0, size - 7), (size - 7, 0)] {
        for (row, expected) in finder.iter().enumerate() {
            for (col, ch) in expected.chars().enumerate() {
                assert_eq!(
                    modules[row_offset + row][col_offset + col],
                    ch == '#',
                    "finder pattern mismatch at ({}, {})",
                    row_offset + row,
                    col_offset + col
                );
            }
        }
    }

    for (index, &dark) in modules[6].iter().enumerate().take(size - 8).skip(8) {
        assert_eq!(dark, index % 2 == 0, "row timing at {index}");
    }
    for (index, row) in modules.iter().enumerate().take(size - 8).skip(8) {
        assert_eq!(row[6], index % 2 == 0, "column timing at {index}");
    }

    assert!(modules[size - 8][8], "dark module missing");
    // A version `v` symbol is `4 * v + 17` modules square (ISO/IEC 18004), so version 1 is 21.
    const VERSION_1_MODULES: usize = 4 + 17;
    assert_eq!(size, VERSION_1_MODULES, "expected a version 1 symbol");
}

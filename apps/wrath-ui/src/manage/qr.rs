//! A small QR code encoder for the Apple Home setup link.
//!
//! Written from the QR code standard (ISO/IEC 18004): byte mode, error correction level M,
//! versions 1 to 9 (up to 180 bytes), with the mask chosen by the standard's penalty rules.
//! The setup link is about 20 characters, so version 2 is the usual result.

/// A square grid of modules; `true` is dark.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QrCode {
    size: usize,
    modules: Vec<bool>,
}

/// Error correction codewords per block and the blocks' data lengths, level M, versions 1 to 9.
const LEVEL_M: [(usize, &[usize]); 9] = [
    (10, &[16]),
    (16, &[28]),
    (26, &[44]),
    (18, &[32, 32]),
    (24, &[43, 43]),
    (16, &[27, 27, 27, 27]),
    (18, &[31, 31, 31, 31]),
    (22, &[38, 38, 39, 39]),
    (22, &[36, 36, 36, 37, 37]),
];

/// Alignment pattern coordinates per version (ISO/IEC 18004 Annex E).
const ALIGN: [&[usize]; 9] = [
    &[],
    &[6, 18],
    &[6, 22],
    &[6, 26],
    &[6, 30],
    &[6, 34],
    &[6, 22, 38],
    &[6, 24, 42],
    &[6, 26, 46],
];

/// Format bits for level M: the two level bits are `00`.
const LEVEL_M_BITS: u32 = 0b00;

impl QrCode {
    /// Encodes `data`, or `None` when it does not fit in version 9 (180 bytes at level M).
    pub fn encode(data: &[u8]) -> Option<Self> {
        let version = (1..=LEVEL_M.len()).find(|&v| capacity(v) >= data.len())?;
        let codewords = codewords(version, data);
        let mut best: Option<(u32, QrCode)> = None;
        for mask in 0..8 {
            let mut code = QrCode::blank(version);
            let reserved = code.draw_function_patterns(version);
            code.place(&codewords, &reserved);
            code.apply_mask(mask, &reserved);
            code.draw_format(mask);
            let score = code.penalty();
            if best.as_ref().is_none_or(|(b, _)| score < *b) {
                best = Some((score, code));
            }
        }
        best.map(|(_, code)| code)
    }

    /// One pixel per module, with a four-module white quiet zone on every side.
    pub(crate) fn pixels(&self) -> rune::Pixels {
        let side = self.size + 8;
        let mut rgba = vec![255; side * side * 4];
        for y in 0..self.size {
            for x in 0..self.size {
                if self.dark(x, y) {
                    let i = ((y + 4) * side + x + 4) * 4;
                    rgba[i..i + 3].fill(0);
                }
            }
        }
        let pixels = rune::Pixels::new();
        pixels.set(side as u32, side as u32, rgba);
        pixels
    }

    /// Modules per side.
    pub fn size(&self) -> usize {
        self.size
    }

    /// `true` when the module at column `x`, row `y` is dark.
    pub fn dark(&self, x: usize, y: usize) -> bool {
        x < self.size && y < self.size && self.modules[y * self.size + x]
    }

    fn blank(version: usize) -> Self {
        let size = version * 4 + 17;
        Self {
            size,
            modules: vec![false; size * size],
        }
    }

    fn set(&mut self, x: usize, y: usize, dark: bool) {
        self.modules[y * self.size + x] = dark;
    }

    /// Draws finders, timing, alignment and the dark module; returns which modules they own
    /// (including the format areas, filled in last).
    fn draw_function_patterns(&mut self, version: usize) -> Vec<bool> {
        let size = self.size;
        let mut reserved = vec![false; size * size];
        let mut put = |code: &mut Self, x: usize, y: usize, dark: bool| {
            code.set(x, y, dark);
            reserved[y * size + x] = true;
        };
        // Timing patterns.
        for i in 0..size {
            put(self, 6, i, i % 2 == 0);
            put(self, i, 6, i % 2 == 0);
        }
        // Finders with their light separators.
        for (cx, cy) in [(3, 3), (size - 4, 3), (3, size - 4)] {
            for dy in -4i32..=4 {
                for dx in -4i32..=4 {
                    let (x, y) = (cx as i32 + dx, cy as i32 + dy);
                    if x < 0 || y < 0 || x >= size as i32 || y >= size as i32 {
                        continue;
                    }
                    let ring = dx.abs().max(dy.abs());
                    put(self, x as usize, y as usize, ring != 2 && ring != 4);
                }
            }
        }
        // Alignment patterns (skipping the three corners occupied by finder patterns).
        let centers = ALIGN[version - 1];
        for &cy in centers {
            for &cx in centers {
                let on_finder = (cx == 6 && cy == 6)
                    || (cx == 6 && cy == size - 7)
                    || (cx == size - 7 && cy == 6);
                if on_finder {
                    continue;
                }
                for dy in -2i32..=2 {
                    for dx in -2i32..=2 {
                        let ring = dx.abs().max(dy.abs());
                        put(self, (cx as i32 + dx) as usize, (cy as i32 + dy) as usize, ring != 1);
                    }
                }
            }
        }
        // 18-bit BCH(18, 6) version information (required for versions 7 and up).
        if version >= 7 {
            let bits = version_bits(version);
            for i in 0..18 {
                let dark = ((bits >> i) & 1) == 1;
                let a = i / 3;
                let b = size - 11 + (i % 3);
                put(self, a, b, dark);
                put(self, b, a, dark);
            }
        }
        // Format areas, drawn for real once the mask is chosen.
        for i in (0..9).filter(|i| *i != 6) {
            put(self, 8, i, false);
            put(self, i, 8, false);
        }
        for i in 0..8 {
            put(self, size - 1 - i, 8, false);
            put(self, 8, size - 1 - i, false);
        }
        // The dark module beside the lower-left finder.
        put(self, 8, size - 8, true);
        reserved
    }

    /// Lays the codewords out in the two-column zigzag, skipping function modules.
    fn place(&mut self, codewords: &[u8], reserved: &[bool]) {
        let size = self.size;
        let total_bits = codewords.len() * 8;
        let mut bit = 0;
        let mut right = size as i32 - 1;
        while right >= 1 {
            if right == 6 {
                right = 5;
            }
            let upward = ((right + 1) & 2) == 0;
            for vert in 0..size {
                let y = if upward { size - 1 - vert } else { vert };
                for j in 0..2 {
                    let x = (right - j) as usize;
                    if reserved[y * size + x] {
                        continue;
                    }
                    let dark = bit < total_bits && (codewords[bit / 8] >> (7 - bit % 8)) & 1 == 1;
                    self.set(x, y, dark);
                    bit += 1;
                }
            }
            right -= 2;
        }
    }

    fn apply_mask(&mut self, mask: u8, reserved: &[bool]) {
        let size = self.size;
        for y in 0..size {
            for x in 0..size {
                if reserved[y * size + x] {
                    continue;
                }
                let flip = match mask {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    _ => ((x + y) % 2 + x * y % 3) % 2 == 0,
                };
                if flip {
                    self.modules[y * size + x] ^= true;
                }
            }
        }
    }

    fn draw_format(&mut self, mask: u8) {
        let bits = format_bits(mask);
        let bit = |i: u32| (bits >> i) & 1 == 1;
        let size = self.size;
        for i in 0..=5 {
            self.set(8, i as usize, bit(i));
        }
        self.set(8, 7, bit(6));
        self.set(8, 8, bit(7));
        self.set(7, 8, bit(8));
        for i in 9..15 {
            self.set(14 - i as usize, 8, bit(i));
        }
        for i in 0..8 {
            self.set(size - 1 - i as usize, 8, bit(i));
        }
        for i in 8..15 {
            self.set(8, size - 15 + i as usize, bit(i));
        }
        self.set(8, size - 8, true);
    }

    /// The standard's four penalty rules; the lowest score wins.
    fn penalty(&self) -> u32 {
        let n = self.size;
        let at = |x: usize, y: usize| self.modules[y * n + x];
        let mut score = 0;
        // Rule 1: runs of five or more in a row or column.
        for horizontal in [true, false] {
            for a in 0..n {
                let mut run = 1;
                for b in 1..n {
                    let (cur, prev) = if horizontal {
                        (at(b, a), at(b - 1, a))
                    } else {
                        (at(a, b), at(a, b - 1))
                    };
                    if cur == prev {
                        run += 1;
                    } else {
                        if run >= 5 {
                            score += run - 2;
                        }
                        run = 1;
                    }
                }
                if run >= 5 {
                    score += run - 2;
                }
            }
        }
        // Rule 2: 2 x 2 blocks of one colour.
        for y in 0..n - 1 {
            for x in 0..n - 1 {
                let c = at(x, y);
                if c == at(x + 1, y) && c == at(x, y + 1) && c == at(x + 1, y + 1) {
                    score += 3;
                }
            }
        }
        // Rule 3: finder-like 1:1:3:1:1 runs with four light modules on one side.
        const PATTERNS: [[bool; 11]; 2] = [
            [true, false, true, true, true, false, true, false, false, false, false],
            [false, false, false, false, true, false, true, true, true, false, true],
        ];
        for a in 0..n {
            for b in 0..n.saturating_sub(10) {
                for pattern in &PATTERNS {
                    if (0..11).all(|k| at(b + k, a) == pattern[k]) {
                        score += 40;
                    }
                    if (0..11).all(|k| at(a, b + k) == pattern[k]) {
                        score += 40;
                    }
                }
            }
        }
        // Rule 4: how far the share of dark modules is from half.
        let dark = self.modules.iter().filter(|m| **m).count();
        let percent = dark * 100 / (n * n);
        let off = percent.abs_diff(50) / 5;
        score + off as u32 * 10
    }
}

/// Data bytes that fit at level M in `version`.
fn capacity(version: usize) -> usize {
    let (_, blocks) = LEVEL_M[version - 1];
    let data: usize = blocks.iter().sum();
    // Four mode bits and eight length bits come first.
    data - 2
}

/// The 18 version information bits for versions 7 and up, BCH(18, 6) with generator 0x1F25.
fn version_bits(version: usize) -> u32 {
    let data = version as u32;
    let mut rem = data << 12;
    for shift in (0..6).rev() {
        if (rem >> (shift + 12)) & 1 == 1 {
            rem ^= 0x1F25 << shift;
        }
    }
    (data << 12) | (rem & 0xFFF)
}

/// The 15 format bits for level M and `mask`, BCH-protected and XOR-masked.
fn format_bits(mask: u8) -> u32 {
    let data = (LEVEL_M_BITS << 3) | u32::from(mask);
    let mut rem = data;
    for _ in 0..10 {
        rem = (rem << 1) ^ ((rem >> 9) * 0x537);
    }
    ((data << 10) | (rem & 0x3FF)) ^ 0x5412
}

/// The final codeword sequence: data in byte mode, padded, split into blocks, error
/// correction added, then interleaved.
fn codewords(version: usize, data: &[u8]) -> Vec<u8> {
    let (ec_len, blocks) = LEVEL_M[version - 1];
    let data_len: usize = blocks.iter().sum();

    let mut bits: Vec<bool> = Vec::with_capacity(data_len * 8);
    let mut push = |value: u32, count: u32| {
        for i in (0..count).rev() {
            bits.push((value >> i) & 1 == 1);
        }
    };
    push(0b0100, 4);
    push(data.len() as u32, 8);
    for byte in data {
        push(u32::from(*byte), 8);
    }
    let room = data_len * 8;
    let terminator = (room - bits.len()).min(4);
    bits.extend(std::iter::repeat_n(false, terminator));
    while !bits.len().is_multiple_of(8) {
        bits.push(false);
    }
    let mut bytes: Vec<u8> = bits
        .chunks(8)
        .map(|chunk| chunk.iter().fold(0u8, |acc, b| (acc << 1) | u8::from(*b)))
        .collect();
    for pad in [0xEC, 0x11].into_iter().cycle() {
        if bytes.len() >= data_len {
            break;
        }
        bytes.push(pad);
    }

    let generator = rs_generator(ec_len);
    let mut data_blocks = Vec::with_capacity(blocks.len());
    let mut ec_blocks = Vec::with_capacity(blocks.len());
    let mut offset = 0;
    for len in blocks {
        let block = &bytes[offset..offset + len];
        offset += len;
        ec_blocks.push(rs_remainder(block, &generator));
        data_blocks.push(block.to_vec());
    }
    let longest = blocks.iter().copied().max().unwrap_or(0);
    let mut out = Vec::with_capacity(data_len + ec_len * blocks.len());
    for i in 0..longest {
        for block in &data_blocks {
            if let Some(b) = block.get(i) {
                out.push(*b);
            }
        }
    }
    for i in 0..ec_len {
        for block in &ec_blocks {
            out.push(block[i]);
        }
    }
    out
}

/// Multiplication in GF(256) with the QR polynomial x^8 + x^4 + x^3 + x^2 + 1.
fn gf_mul(a: u8, b: u8) -> u8 {
    let mut product: u16 = 0;
    let (mut a, mut b) = (u16::from(a), b);
    while b != 0 {
        if b & 1 == 1 {
            product ^= a;
        }
        a <<= 1;
        if a & 0x100 != 0 {
            a ^= 0x11D;
        }
        b >>= 1;
    }
    product as u8
}

/// The generator polynomial of degree `degree` (leading 1 left out), highest power first.
fn rs_generator(degree: usize) -> Vec<u8> {
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    poly
}

/// The error correction codewords for `data`.
fn rs_remainder(data: &[u8], generator: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; generator.len()];
    for byte in data {
        let factor = byte ^ rem[0];
        rem.remove(0);
        rem.push(0);
        for (r, g) in rem.iter_mut().zip(generator) {
            *r ^= gf_mul(*g, factor);
        }
    }
    rem
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bits_match_the_standard_table() {
        // Level M, masks 0 to 7, from the standard's format information table.
        let expected = [
            0b101010000010010,
            0b101000100100101,
            0b101111001111100,
            0b101101101001011,
            0b100010111111001,
            0b100000011001110,
            0b100111110010111,
            0b100101010100000,
        ];
        for (mask, want) in expected.into_iter().enumerate() {
            assert_eq!(format_bits(mask as u8), want, "mask {mask}");
        }
    }

    #[test]
    fn reed_solomon_matches_the_standard_example() {
        // "01234567" at version 1-M, from the standard's worked example.
        let data = [
            0x10, 0x20, 0x0C, 0x56, 0x61, 0x80, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11, 0xEC, 0x11,
            0xEC, 0x11,
        ];
        let ec = rs_remainder(&data, &rs_generator(10));
        assert_eq!(ec, [0xA5, 0x24, 0xD4, 0xC1, 0xED, 0x36, 0xC7, 0x87, 0x2C, 0x55]);
    }

    #[test]
    fn the_setup_link_fits_version_2_with_its_fixed_patterns() {
        let code = QrCode::encode(b"X-HM://0023ISYWYTOTM").expect("fits");
        assert_eq!(code.size(), 25);
        // Finder corners and centres.
        for (x, y) in [(0, 0), (6, 6), (3, 3), (24, 0), (18, 6), (0, 24), (6, 18)] {
            assert!(code.dark(x, y), "finder module {x},{y}");
        }
        for (x, y) in [(1, 1), (7, 7), (23, 1), (1, 23)] {
            assert!(!code.dark(x, y), "finder ring or separator {x},{y}");
        }
        // Timing pattern and the dark module.
        assert!(code.dark(8, 6) && !code.dark(9, 6) && code.dark(10, 6));
        assert!(code.dark(8, 25 - 8));
        // Alignment pattern centre at (18, 18) with its light ring.
        assert!(code.dark(18, 18) && !code.dark(17, 18) && code.dark(16, 18));
        // Both copies of the format bits agree.
        let first: Vec<bool> = (0..=5).map(|i| code.dark(8, i)).collect();
        let second: Vec<bool> = (0..=5).map(|i| code.dark(24 - i, 8)).collect();
        assert_eq!(first, second);
    }

    #[test]
    fn longer_data_picks_a_larger_version_and_too_much_is_refused() {
        assert_eq!(version_bits(7), 0x07C94);
        assert_eq!(version_bits(8), 0x085BC);
        assert_eq!(version_bits(9), 0x09A99);
        assert_eq!(QrCode::encode(&[b'a'; 14]).unwrap().size(), 21);
        assert_eq!(QrCode::encode(&[b'a'; 15]).unwrap().size(), 25);
        assert_eq!(QrCode::encode(&[b'a'; 106]).unwrap().size(), 41);
        assert_eq!(QrCode::encode(&[b'a'; 107]).unwrap().size(), 45);
        assert_eq!(QrCode::encode(&[b'a'; 122]).unwrap().size(), 45);
        assert_eq!(QrCode::encode(&[b'a'; 152]).unwrap().size(), 49);
        let v9 = QrCode::encode(&[b'a'; 180]).unwrap();
        assert_eq!(v9.size(), 53);
        // Version 9 alignment pattern centers at (26, 26) and (46, 46).
        assert!(v9.dark(26, 26) && !v9.dark(25, 26) && v9.dark(24, 26));
        assert!(v9.dark(46, 46) && !v9.dark(45, 46) && v9.dark(44, 46));
        assert!(QrCode::encode(&[b'a'; 181]).is_none());
    }
}

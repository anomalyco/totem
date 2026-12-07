//! The Verhoeff check digit (dihedral group D5), used by Matter manual pairing codes.

/// Multiplication table of the dihedral group D5.
const D: [[u8; 10]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
    [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
    [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
    [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
    [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
    [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
];

/// Position permutation table.
const P: [[u8; 10]; 8] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
    [1, 5, 7, 6, 2, 8, 3, 0, 9, 4],
    [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7],
    [9, 4, 5, 3, 1, 2, 6, 8, 7, 0],
    [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5],
    [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
];

/// Multiplicative inverses in D5.
const INV: [u8; 10] = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9];

fn d(a: u8, b: u8) -> Option<u8> {
    D.get(usize::from(a))?.get(usize::from(b)).copied()
}

fn p(position: usize, digit: u8) -> Option<u8> {
    P.get(position % 8)?.get(usize::from(digit)).copied()
}

/// Runs the Verhoeff accumulator over `digits` (values `0..=9`), treating the last digit as
/// position `offset`. Returns `None` when a value is not a decimal digit.
fn accumulate(digits: &[u8], offset: usize) -> Option<u8> {
    let mut c = 0u8;
    for (i, digit) in digits.iter().rev().enumerate() {
        c = d(c, p(i.checked_add(offset)?, *digit)?)?;
    }
    Some(c)
}

/// The check digit to append to `digits` (each `0..=9`), or `None` for a non-digit value.
pub fn check_digit(digits: &[u8]) -> Option<u8> {
    INV.get(usize::from(accumulate(digits, 1)?)).copied()
}

/// True when the last of `digits` is the correct Verhoeff check digit for the rest.
pub fn is_valid(digits: &[u8]) -> bool {
    !digits.is_empty() && accumulate(digits, 0) == Some(0)
}

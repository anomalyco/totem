//! CSPRNG generation of HAP setup material for the simulated bridge.
//!
//! The `X-HM://` payload encoding, the setup hash and the ASCII QR / setup card all live in
//! `totem-adapter-homekit::setup_uri`; this module only generates fresh secrets from the OS
//! CSPRNG and hands them to that public API, so there is exactly one implementation of the
//! payload format in the workspace.

use totem_adapter_homekit::setup_uri::{
    format_setup_code, is_trivial_setup_code, parse_setup_code, validate_setup_id, SetupPayload,
    SetupUriError, HAP_SETUP_CATEGORY_BRIDGE, SETUP_PAYLOAD_FLAG_IP,
};

/// Errors produced while generating setup material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SetupError {
    /// The OS CSPRNG failed.
    Csprng(String),
    /// The generated or supplied setup code is not usable.
    SetupCode(String),
    /// The generated or supplied setup ID is not usable.
    SetupId(String),
    /// The setup payload could not be encoded.
    Payload(String),
}

impl std::fmt::Display for SetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SetupError::Csprng(e) => write!(f, "OS CSPRNG failure: {e}"),
            SetupError::SetupCode(c) => write!(f, "unusable setup code: {c}"),
            SetupError::SetupId(s) => write!(f, "unusable setup id: {s}"),
            SetupError::Payload(p) => write!(f, "setup payload error: {p}"),
        }
    }
}

impl std::error::Error for SetupError {}

impl From<SetupUriError> for SetupError {
    fn from(err: SetupUriError) -> Self {
        SetupError::Payload(err.to_string())
    }
}

fn fill_random(buf: &mut [u8]) -> Result<(), SetupError> {
    getrandom::fill(buf).map_err(|e| SetupError::Csprng(e.to_string()))
}

/// Returns `true` if the eight digits form a strictly ascending or strictly descending run.
///
/// HAP R2 Section 4.2.1.2 lists the trivial codes Apple forbids; Apple's ADK additionally
/// rejects monotonic runs. The broader rule is applied here as a conservative extra check and
/// is inferred from the public ADK source rather than verified against the specification.
pub fn is_monotonic_setup_code(code: u32) -> bool {
    let digits = [
        (code / 10_000_000) % 10,
        (code / 1_000_000) % 10,
        (code / 100_000) % 10,
        (code / 10_000) % 10,
        (code / 1_000) % 10,
        (code / 100) % 10,
        (code / 10) % 10,
        code % 10,
    ];
    let ascending = digits.windows(2).all(|w| w[1] == w[0] + 1);
    let descending = digits.windows(2).all(|w| w[1] + 1 == w[0]);
    ascending || descending
}

/// Returns `true` if `code` is too weak to hand to a pairing controller.
pub fn is_weak_setup_code(code: u32) -> bool {
    is_trivial_setup_code(code) || is_monotonic_setup_code(code)
}

/// Generates a random HAP setup code in `XXX-XX-XXX` form from the OS CSPRNG.
pub fn generate_setup_code() -> Result<String, SetupError> {
    for _ in 0..64 {
        let mut raw = [0u8; 4];
        fill_random(&mut raw)?;
        // 32 CSPRNG bits mapped into 0..=99_999_999 without modulo bias.
        let value = u32::from_be_bytes(raw) % 100_000_000;
        if is_weak_setup_code(value) {
            continue;
        }
        return format_setup_code(value).map_err(|e| SetupError::SetupCode(e.to_string()));
    }
    Err(SetupError::SetupCode(
        "CSPRNG kept producing weak setup codes".to_string(),
    ))
}

/// Generates a random 4-character HAP setup ID (`0`-`9`, `A`-`Z`) from the OS CSPRNG.
pub fn generate_setup_id() -> Result<String, SetupError> {
    const ALPHABET: &[u8; 36] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    for _ in 0..64 {
        let mut raw = [0u8; 4];
        fill_random(&mut raw)?;
        let id: String = raw
            .iter()
            .map(|b| ALPHABET[(*b as usize) % ALPHABET.len()] as char)
            .collect();
        if validate_setup_id(&id).is_ok() {
            return Ok(id);
        }
    }
    Err(SetupError::SetupId(
        "CSPRNG kept producing invalid setup ids".to_string(),
    ))
}

/// Builds the bridge setup payload (category Bridge, HAP over IP) for `setup_code`.
pub fn bridge_payload(setup_code: &str, setup_id: &str) -> Result<SetupPayload, SetupError> {
    let numeric = parse_setup_code(setup_code).map_err(|e| SetupError::SetupCode(e.to_string()))?;
    validate_setup_id(setup_id).map_err(|e| SetupError::SetupId(e.to_string()))?;
    SetupPayload::new(
        HAP_SETUP_CATEGORY_BRIDGE,
        SETUP_PAYLOAD_FLAG_IP,
        numeric,
        setup_id,
    )
    .map_err(SetupError::from)
}

#[cfg(test)]
mod tests {
    use super::*;
    use totem_adapter_homekit::validate_setup_code;

    #[test]
    fn generated_material_is_valid_and_never_weak() {
        for _ in 0..32 {
            let code = generate_setup_code().unwrap();
            validate_setup_code(&code).expect("generated setup code is XXX-XX-XXX");
            let numeric = parse_setup_code(&code).unwrap();
            assert!(!is_weak_setup_code(numeric), "weak code {code}");

            let id = generate_setup_id().unwrap();
            validate_setup_id(&id).expect("generated setup id is 4 alphanumeric chars");

            let payload = bridge_payload(&code, &id).unwrap();
            assert!(payload.encode_uri().unwrap().starts_with("X-HM://"));
        }
    }

    #[test]
    fn weak_codes_are_detected() {
        assert!(is_weak_setup_code(0));
        assert!(is_weak_setup_code(11_111_111));
        assert!(is_weak_setup_code(12_345_678));
        assert!(is_weak_setup_code(87_654_321));
        assert!(!is_weak_setup_code(10_148_005));
    }
}

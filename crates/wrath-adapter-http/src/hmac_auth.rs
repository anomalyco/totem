//! Clean-room constant-time HMAC-SHA256 webhook signature signing, verification,
//! and timestamp + replay-window protection.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashSet};

use hmac::{Hmac, Mac};
use sha2::Sha256;
use subtle::ConstantTimeEq;
use thiserror::Error;

type HmacSha256 = Hmac<Sha256>;

/// Default header carrying the HMAC-SHA256 signature.
pub const DEFAULT_SIGNATURE_HEADER: &str = "x-wrath-signature-256";

/// Default header carrying the Unix epoch timestamp (seconds) bound to the HMAC signature.
pub const DEFAULT_TIMESTAMP_HEADER: &str = "x-wrath-timestamp";

/// Default maximum allowed clock skew / replay window for timestamped webhooks (5 minutes).
pub const DEFAULT_REPLAY_WINDOW_SECS: i64 = 300;

/// Maximum remembered nonces/signatures in the bounded replay cache.
const MAX_REPLAY_CACHE_ENTRIES: usize = 8192;

/// Errors returned when verifying an inbound webhook HMAC signature.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum HmacError {
    #[error("missing webhook signature header")]
    MissingHeader,
    #[error("missing webhook timestamp header")]
    MissingTimestamp,
    #[error("malformed webhook timestamp header: expected Unix epoch seconds")]
    InvalidTimestamp,
    #[error("webhook timestamp outside allowed replay window")]
    TimestampOutOfWindow,
    #[error("duplicate webhook signature replayed within active window")]
    ReplayDetected,
    #[error("webhook replay cache at capacity")]
    CacheFull,
    #[error("malformed webhook signature header: expected hex or 'sha256=<hex>'")]
    InvalidFormat,
    #[error("webhook HMAC-SHA256 signature mismatch")]
    InvalidSignature,
}

/// Computes `sha256=<lowercase-hex>` HMAC-SHA256 signature for raw `body` using `secret`.
pub fn sign_hmac_sha256(secret: &[u8], body: &[u8]) -> String {
    format_tag(compute_tag(secret, &[body]))
}

/// Computes timestamp-bound `sha256=<lowercase-hex>` HMAC-SHA256 over `"{timestamp_secs}.{body}"`.
pub fn sign_hmac_sha256_timestamped(secret: &[u8], timestamp_secs: i64, body: &[u8]) -> String {
    let prefix = format!("{timestamp_secs}.");
    format_tag(compute_tag(secret, &[prefix.as_bytes(), body]))
}

/// Verifies a raw-body HMAC-SHA256 signature header (`sha256=<hex>` or bare `<hex>`) in constant time.
pub fn verify_hmac_sha256(
    secret: &[u8],
    body: &[u8],
    header_value: &str,
) -> Result<(), HmacError> {
    let provided = parse_signature_hex(header_value)?;
    let expected = compute_tag(secret, &[body]);
    verify_constant_time(&provided, &expected)
}

/// Verifies a timestamp-bound HMAC-SHA256 signature (`"{ts}.{body}"`) in constant time
/// and checks that `|now_secs - ts| <= max_skew_secs`.
pub fn verify_hmac_sha256_timestamped(
    secret: &[u8],
    body: &[u8],
    timestamp_header: &str,
    signature_header: &str,
    now_secs: i64,
    max_skew_secs: i64,
) -> Result<i64, HmacError> {
    let ts: i64 = timestamp_header
        .trim()
        .parse()
        .map_err(|_| HmacError::InvalidTimestamp)?;
    ReplayExpiry::checked(ts, now_secs, max_skew_secs)?;

    let provided = parse_signature_hex(signature_header)?;
    let prefix = format!("{ts}.");
    let expected = compute_tag(secret, &[prefix.as_bytes(), body]);
    verify_constant_time(&provided, &expected)?;
    Ok(ts)
}

/// Last second in which this timestamp is accepted, inclusive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ReplayExpiry(i64);

impl ReplayExpiry {
    fn checked(ts: i64, now: i64, window: i64) -> Result<Self, HmacError> {
        let window = window.max(0);
        if now.abs_diff(ts) > window.unsigned_abs() {
            return Err(HmacError::TimestampOutOfWindow);
        }
        Ok(Self(ts.saturating_add(window)))
    }
}

/// Bounded replay cache shared by routes with independent signing windows.
#[derive(Debug, Default)]
pub struct ReplayCache {
    seen: HashSet<String>,
    expiries: BinaryHeap<Reverse<(ReplayExpiry, String)>>,
}

impl ReplayCache {
    /// Record a verified delivery. Never displace a live signature to admit a new one.
    pub fn check_and_record(
        &mut self,
        key: String,
        timestamp_secs: i64,
        now_secs: i64,
        window_secs: i64,
    ) -> Result<(), HmacError> {
        let expires_at = ReplayExpiry::checked(timestamp_secs, now_secs, window_secs)?;
        while let Some(Reverse((expiry, _))) = self.expiries.peek() {
            if expiry.0 >= now_secs {
                break;
            }
            if let Some(Reverse((_, expired))) = self.expiries.pop() {
                self.seen.remove(&expired);
            }
        }
        if self.seen.contains(&key) {
            return Err(HmacError::ReplayDetected);
        }
        if self.seen.len() >= MAX_REPLAY_CACHE_ENTRIES {
            return Err(HmacError::CacheFull);
        }
        self.seen.insert(key.clone());
        self.expiries.push(Reverse((expires_at, key)));
        Ok(())
    }
}

fn parse_signature_hex(header_value: &str) -> Result<Vec<u8>, HmacError> {
    let trimmed = header_value.trim();
    let hex_part = trimmed
        .strip_prefix("sha256=")
        .or_else(|| trimmed.strip_prefix("SHA256="))
        .unwrap_or(trimmed);
    decode_hex(hex_part).ok_or(HmacError::InvalidFormat)
}

fn verify_constant_time(provided: &[u8], expected: &[u8; 32]) -> Result<(), HmacError> {
    if provided.len() != expected.len() {
        return Err(HmacError::InvalidSignature);
    }
    if bool::from(provided.ct_eq(expected)) {
        Ok(())
    } else {
        Err(HmacError::InvalidSignature)
    }
}

fn compute_tag(secret: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(secret).expect("HMAC-SHA256 accepts any key size");
    for part in parts {
        mac.update(part);
    }
    let result = mac.finalize().into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&result);
    out
}

fn format_tag(tag: [u8; 32]) -> String {
    let mut out = String::with_capacity(7 + tag.len() * 2);
    out.push_str("sha256=");
    for b in tag {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn decode_hex(raw: &str) -> Option<Vec<u8>> {
    if raw.is_empty() || !raw.len().is_multiple_of(2) {
        return None;
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(pair[0])?;
        let lo = hex_nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signs_and_verifies_hmac_sha256_in_constant_time() {
        let secret = b"webhook-signing-key";
        let body = br#"{"temp":21.5}"#;
        let sig = sign_hmac_sha256(secret, body);
        assert!(sig.starts_with("sha256="));
        assert!(verify_hmac_sha256(secret, body, &sig).is_ok());
        assert!(verify_hmac_sha256(secret, body, sig.strip_prefix("sha256=").unwrap()).is_ok());
        assert_eq!(
            verify_hmac_sha256(secret, br#"{"temp":99.9}"#, &sig),
            Err(HmacError::InvalidSignature)
        );
        assert_eq!(
            verify_hmac_sha256(secret, body, "not-valid-hex"),
            Err(HmacError::InvalidFormat)
        );
    }

    #[test]
    fn timestamped_hmac_enforces_replay_window_and_dedup_cache() {
        let secret = b"webhook-signing-key";
        let body = br#"{"temp":21.5}"#;
        let now = 1_764_600_000i64;
        let sig = sign_hmac_sha256_timestamped(secret, now, body);

        assert_eq!(
            verify_hmac_sha256_timestamped(secret, body, &now.to_string(), &sig, now + 10, 300),
            Ok(now)
        );
        assert_eq!(
            verify_hmac_sha256_timestamped(secret, body, &now.to_string(), &sig, now + 600, 300),
            Err(HmacError::TimestampOutOfWindow)
        );

        let mut cache = ReplayCache::default();
        assert!(cache.check_and_record(sig.clone(), now, now, 300).is_ok());
        assert_eq!(
            cache.check_and_record(sig, now, now + 10, 300),
            Err(HmacError::ReplayDetected)
        );
    }
    #[test]
    fn mixed_routes_keep_future_signatures_through_the_inclusive_deadline() {
        let mut cache = ReplayCache::default();
        cache
            .check_and_record("long".into(), 1300, 1000, 300)
            .unwrap();
        cache
            .check_and_record("short".into(), 1100, 1100, 5)
            .unwrap();
        for now in [1101, 1301, 1600] {
            assert_eq!(
                cache.check_and_record("long".into(), 1300, now, 300),
                Err(HmacError::ReplayDetected)
            );
        }
        assert!(!cache.seen.contains("short"));
        cache
            .check_and_record("next".into(), 1601, 1601, 5)
            .unwrap();
        assert!(!cache.seen.contains("long"));
    }

    #[test]
    fn full_cache_refuses_new_signatures_without_losing_active_ones() {
        let mut cache = ReplayCache::default();
        for i in 0..MAX_REPLAY_CACHE_ENTRIES {
            cache.check_and_record(i.to_string(), 100, 100, 10).unwrap();
        }
        assert_eq!(
            cache.check_and_record("extra".into(), 100, 100, 10),
            Err(HmacError::CacheFull)
        );
        assert_eq!(
            cache.check_and_record("0".into(), 100, 100, 10),
            Err(HmacError::ReplayDetected)
        );
    }
}

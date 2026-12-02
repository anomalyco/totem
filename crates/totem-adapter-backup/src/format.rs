//! `.totembak` container and plaintext layouts for `totem-adapter-backup`.
//!
//! # Container layout
//!
//! ```text
//! MAGIC(8 = "TOTEMBAK") || format_version (u32 LE) || header_len (u32 LE) || header JSON || ciphertext
//! ```
//!
//! The prefix `MAGIC || format_version || header_len || header JSON` is exactly
//! [`container_prefix`] and is used verbatim as the AEAD Associated Data, so every header field
//! — version, KDF parameters, salt, nonce, label, counts and manifest digest — is authenticated.
//! Tampering with any of them makes the archive fail to open.
//!
//! # Plaintext layout (inside the AEAD)
//!
//! ```text
//! manifest_len (u32 LE) || manifest JSON || raw file bytes concatenated in manifest order
//! ```
//!
//! The manifest lists every file with its relative path, size and SHA-256 digest, in
//! deterministic order, so a restored tree can be re-verified byte for byte.
//!
//! # Fail-closed parsing
//!
//! Every read in this module is bounds-checked and every arithmetic step on untrusted lengths uses
//! checked or `try_from` conversions, so a truncated or hostile input is reported as
//! [`crate::error::BackupError::Malformed`] (or a guard rejection) instead of panicking.

use std::collections::BTreeSet;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::crypto::KdfParams;
use crate::error::{BackupError, BackupResult};
use crate::guard;

/// First eight bytes of every `.totembak` file.
pub const MAGIC: &[u8; 8] = b"TOTEMBAK";

/// Container format version written by this build.
pub const FORMAT_VERSION: u32 = 1;

/// Maximum accepted length in bytes of the JSON header inside a container.
pub const MAX_HEADER_BYTES: usize = 256 * 1024;

/// Number of bytes of the fixed part of the container prefix: magic, version and header length.
const FIXED_PREFIX_BYTES: usize = MAGIC.len() + 4 + 4;

/// Number of bytes of the `manifest_len` field that frames the plaintext payload.
const MANIFEST_LEN_BYTES: usize = 4;

/// Number of bytes of a fixed-width little-endian `u32` field.
const U32_BYTES: usize = 4;

/// Length in bytes of the ChaCha20-Poly1305 authentication tag (RFC 8439, section 2.8).
const AEAD_TAG_BYTES: u64 = 16;

/// Authenticated, cleartext container header.
///
/// Everything in this header is covered by the AEAD Associated Data, so none of it can be
/// altered without failing authentication.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveHeader {
    /// Container format version; must equal [`FORMAT_VERSION`] to be opened.
    pub format_version: u32,
    /// Key-derivation function identifier; must be `"argon2id"`.
    pub kdf: String,
    /// Argon2id parameters used to derive the archive key.
    pub kdf_params: KdfParams,
    /// Base64 of the 32-byte Argon2id salt.
    pub salt_b64: String,
    /// Base64 of the 12-byte ChaCha20-Poly1305 nonce.
    pub nonce_b64: String,
    /// Archive creation timestamp in UTC.
    pub created_at: DateTime<Utc>,
    /// Optional human-readable label.
    pub label: Option<String>,
    /// Number of files recorded in the manifest.
    pub file_count: u32,
    /// Total plaintext bytes of all archived files.
    pub total_plaintext_bytes: u64,
    /// Length in bytes of the AEAD ciphertext, tag included.
    pub ciphertext_len: u64,
    /// Lowercase hex SHA-256 of [`canonical_manifest_bytes`].
    pub manifest_sha256: String,
}

/// One authenticated per-file manifest entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ManifestFile {
    /// Relative path of the file inside the archive, already validated by the path guard.
    pub path: String,
    /// File size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256 of the file contents.
    pub sha256: String,
}

/// The authenticated manifest listing every archived file in deterministic order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchiveManifest {
    /// Manifest entries, sorted by path.
    pub files: Vec<ManifestFile>,
}

/// Builds a [`BackupError::Malformed`] with `reason`.
fn malformed(reason: impl Into<String>) -> BackupError {
    BackupError::Malformed(reason.into())
}

/// Builds a [`BackupError::TooLarge`] with `reason`.
fn too_large(reason: impl Into<String>) -> BackupError {
    BackupError::TooLarge(reason.into())
}

/// Reads a little-endian `u32` at `offset`, failing closed if the buffer is too short.
fn read_u32_le(bytes: &[u8], offset: usize) -> BackupResult<u32> {
    let end = offset
        .checked_add(U32_BYTES)
        .ok_or_else(|| malformed("fixed-width field offset overflows the address space"))?;
    let field = bytes
        .get(offset..end)
        .ok_or_else(|| malformed("input is truncated inside a fixed-width field"))?;
    let raw: [u8; U32_BYTES] = field
        .try_into()
        .map_err(|_| malformed("fixed-width field is not four bytes long"))?;
    Ok(u32::from_le_bytes(raw))
}

/// Converts a byte length into `u64` without ever truncating.
fn len_u64(len: usize, what: &str) -> BackupResult<u64> {
    u64::try_from(len).map_err(|_| too_large(format!("{what} length does not fit in 64 bits")))
}

/// Converts a declared byte length into `usize` without ever truncating.
fn len_usize(len: u64, what: &str) -> BackupResult<usize> {
    usize::try_from(len).map_err(|_| too_large(format!("{what} length does not fit this target")))
}

/// Encodes `header` as JSON.
///
/// Field order follows the struct declaration, so the encoding is deterministic for a given header.
fn header_json(header: &ArchiveHeader) -> BackupResult<Vec<u8>> {
    serde_json::to_vec(header).map_err(BackupError::from)
}

/// Assembles `MAGIC || format_version (u32 LE) || header_len (u32 LE) || header JSON`.
fn assemble_prefix(format_version: u32, header_json: &[u8]) -> BackupResult<Vec<u8>> {
    let header_len = u32::try_from(header_json.len())
        .map_err(|_| too_large("container header does not fit in a 32-bit length field"))?;
    let capacity = FIXED_PREFIX_BYTES
        .checked_add(header_json.len())
        .ok_or_else(|| too_large("container prefix length overflows the address space"))?;
    let mut prefix = Vec::with_capacity(capacity);
    prefix.extend_from_slice(MAGIC.as_slice());
    prefix.extend_from_slice(&format_version.to_le_bytes());
    prefix.extend_from_slice(&header_len.to_le_bytes());
    prefix.extend_from_slice(header_json);
    Ok(prefix)
}

/// Returns the canonical byte encoding of `manifest`.
///
/// This is a deterministic `serde_json` encoding of the manifest, whose entries are already in
/// deterministic order; its SHA-256 is recorded in the header as `manifest_sha256`.
///
/// The entries are sorted by path before encoding, so the digest is a function of the manifest
/// contents alone and never of the order the entries happen to be stored in.
pub fn canonical_manifest_bytes(manifest: &ArchiveManifest) -> BackupResult<Vec<u8>> {
    let mut files = manifest.files.clone();
    files.sort_by(|left, right| left.path.cmp(&right.path));
    let canonical = ArchiveManifest { files };
    serde_json::to_vec(&canonical).map_err(BackupError::from)
}

/// Builds the plaintext payload: `manifest_len (u32 LE) || manifest JSON || file bytes`.
///
/// Validates that `blobs.len()` equals the number of manifest entries and that every blob length
/// equals the size recorded for its file, failing with [`crate::error::BackupError::Malformed`]
/// otherwise. File bytes are concatenated in manifest order.
///
/// The manifest JSON is written in the order given, so each blob stays aligned with its entry;
/// [`canonical_manifest_bytes`] is what the header digest is computed over.
pub fn build_plaintext(manifest: &ArchiveManifest, blobs: &[Vec<u8>]) -> BackupResult<Vec<u8>> {
    if blobs.len() != manifest.files.len() {
        let blobs_len = blobs.len();
        let entries = manifest.files.len();
        return Err(malformed(format!(
            "{blobs_len} blobs supplied for {entries} manifest entries"
        )));
    }

    let manifest_bytes = serde_json::to_vec(manifest).map_err(BackupError::from)?;
    let manifest_len = u32::try_from(manifest_bytes.len())
        .map_err(|_| too_large("manifest does not fit in a 32-bit length field"))?;

    let mut total = len_u64(MANIFEST_LEN_BYTES, "plaintext")?;
    total = total
        .checked_add(len_u64(manifest_bytes.len(), "manifest")?)
        .ok_or_else(|| too_large("plaintext length overflows 64 bits"))?;

    for (entry, blob) in manifest.files.iter().zip(blobs.iter()) {
        let actual = len_u64(blob.len(), "blob")?;
        if actual != entry.size {
            let path = &entry.path;
            let declared = entry.size;
            return Err(malformed(format!(
                "blob for '{path}' is {actual} bytes but the manifest declares {declared}"
            )));
        }
        total = total
            .checked_add(actual)
            .ok_or_else(|| too_large("plaintext length overflows 64 bits"))?;
    }

    guard::check_archive_size(total)?;

    let mut plaintext = Vec::with_capacity(len_usize(total, "plaintext")?);
    plaintext.extend_from_slice(&manifest_len.to_le_bytes());
    plaintext.extend_from_slice(&manifest_bytes);
    for blob in blobs {
        plaintext.extend_from_slice(blob);
    }
    Ok(plaintext)
}

/// Parses a plaintext payload back into its manifest and file blobs.
///
/// Every offset is bounds-checked against the buffer. Every manifest path is re-validated with
/// `guard::validate_relative_path`, duplicate paths are rejected, and a declared size that runs
/// beyond the buffer is rejected. Fails closed with [`crate::error::BackupError::Malformed`].
pub fn parse_plaintext(plaintext: &[u8]) -> BackupResult<(ArchiveManifest, Vec<Vec<u8>>)> {
    let manifest_len = len_usize(
        u64::from(read_u32_le(plaintext, 0)?),
        "manifest length field",
    )?;
    let manifest_end = MANIFEST_LEN_BYTES
        .checked_add(manifest_len)
        .ok_or_else(|| malformed("manifest length overflows the address space"))?;
    let manifest_bytes = plaintext
        .get(MANIFEST_LEN_BYTES..manifest_end)
        .ok_or_else(|| malformed("manifest length runs beyond the plaintext"))?;

    let manifest: ArchiveManifest = serde_json::from_slice(manifest_bytes)
        .map_err(|err| malformed(format!("invalid manifest JSON: {err}")))?;

    guard::check_file_count(manifest.files.len())?;

    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut blobs: Vec<Vec<u8>> = Vec::with_capacity(manifest.files.len());
    let mut cursor = manifest_end;

    for entry in &manifest.files {
        let validated = guard::validate_relative_path(&entry.path)
            .map_err(|err| malformed(format!("unsafe manifest path: {err}")))?;
        if validated != entry.path {
            let path = &entry.path;
            return Err(malformed(format!(
                "manifest path '{path}' is not in canonical form"
            )));
        }
        if !seen.insert(validated) {
            let path = &entry.path;
            return Err(malformed(format!("duplicate manifest path '{path}'")));
        }

        guard::check_file_size(&entry.path, entry.size)?;

        let size = len_usize(entry.size, "declared file size")?;
        let end = cursor
            .checked_add(size)
            .ok_or_else(|| malformed("declared file size overflows the address space"))?;
        let blob = plaintext.get(cursor..end).ok_or_else(|| {
            let path = &entry.path;
            malformed(format!(
                "declared size of '{path}' runs beyond the plaintext"
            ))
        })?;
        blobs.push(blob.to_vec());
        cursor = end;
    }

    if cursor != plaintext.len() {
        let trailing = plaintext.len().saturating_sub(cursor);
        return Err(malformed(format!(
            "{trailing} trailing bytes after the last file"
        )));
    }

    Ok((manifest, blobs))
}

/// Returns the exact authenticated container prefix for `header`.
///
/// This is `MAGIC || format_version (u32 LE) || header_len (u32 LE) || header JSON` and is used
/// verbatim as the AEAD Associated Data by both sealing and opening.
pub fn container_prefix(header: &ArchiveHeader) -> BackupResult<Vec<u8>> {
    let json = header_json(header)?;
    assemble_prefix(header.format_version, &json)
}

/// Encodes a complete container: authenticated prefix followed by `ciphertext`.
///
/// Fails if the encoded header exceeds [`MAX_HEADER_BYTES`] or the total size exceeds
/// `guard::MAX_ARCHIVE_BYTES`.
pub fn encode_container(header: &ArchiveHeader, ciphertext: &[u8]) -> BackupResult<Vec<u8>> {
    let json = header_json(header)?;
    if json.len() > MAX_HEADER_BYTES {
        let len = json.len();
        return Err(too_large(format!(
            "container header of {len} bytes exceeds the {MAX_HEADER_BYTES} byte limit"
        )));
    }
    let prefix = assemble_prefix(header.format_version, &json)?;

    let total = len_u64(prefix.len(), "container")?
        .checked_add(len_u64(ciphertext.len(), "ciphertext")?)
        .ok_or_else(|| too_large("container length overflows 64 bits"))?;
    guard::check_archive_size(total)?;

    let mut container = Vec::with_capacity(len_usize(total, "container")?);
    container.extend_from_slice(&prefix);
    container.extend_from_slice(ciphertext);
    Ok(container)
}

/// A decoded container: its header, the authenticated prefix and the ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecodedContainer {
    /// Parsed container header.
    pub header: ArchiveHeader,
    /// The exact authenticated prefix bytes as they appeared in the file.
    pub prefix: Vec<u8>,
    /// The AEAD ciphertext, tag included.
    pub ciphertext: Vec<u8>,
}

impl DecodedContainer {
    /// Returns the Associated Data to pass to AEAD open: the authenticated prefix.
    pub fn aad(&self) -> &[u8] {
        self.prefix.as_slice()
    }
}

/// Decodes a container, failing closed on any structural problem.
///
/// Rejects a bad magic, an unsupported [`ArchiveHeader::format_version`], a header length above
/// [`MAX_HEADER_BYTES`] or beyond the buffer, invalid header JSON, a ciphertext length that does
/// not equal [`ArchiveHeader::ciphertext_len`], trailing bytes after the ciphertext, and a total
/// size above `guard::MAX_ARCHIVE_BYTES`.
pub fn decode_container(bytes: &[u8]) -> BackupResult<DecodedContainer> {
    guard::check_archive_size(len_u64(bytes.len(), "container")?)?;

    if !bytes.starts_with(MAGIC.as_slice()) {
        return Err(malformed("bad container magic"));
    }

    let prefix_version = read_u32_le(bytes, MAGIC.len())?;
    if prefix_version != FORMAT_VERSION {
        return Err(BackupError::UnsupportedVersion(prefix_version));
    }

    let header_len = len_usize(
        u64::from(read_u32_le(bytes, MAGIC.len() + U32_BYTES)?),
        "header length field",
    )?;
    if header_len > MAX_HEADER_BYTES {
        return Err(too_large(format!(
            "container header of {header_len} bytes exceeds the {MAX_HEADER_BYTES} byte limit"
        )));
    }

    let header_end = FIXED_PREFIX_BYTES
        .checked_add(header_len)
        .ok_or_else(|| malformed("header length overflows the address space"))?;
    let header_bytes = bytes
        .get(FIXED_PREFIX_BYTES..header_end)
        .ok_or_else(|| malformed("header length runs beyond the container"))?;

    let header: ArchiveHeader = serde_json::from_slice(header_bytes)
        .map_err(|err| malformed(format!("invalid header JSON: {err}")))?;
    if header.format_version != FORMAT_VERSION {
        return Err(BackupError::UnsupportedVersion(header.format_version));
    }

    let prefix = bytes
        .get(..header_end)
        .ok_or_else(|| malformed("header length runs beyond the container"))?
        .to_vec();
    let ciphertext = bytes
        .get(header_end..)
        .ok_or_else(|| malformed("ciphertext offset runs beyond the container"))?
        .to_vec();

    let actual = len_u64(ciphertext.len(), "ciphertext")?;
    if actual != header.ciphertext_len {
        if actual > header.ciphertext_len {
            let trailing = actual - header.ciphertext_len;
            return Err(malformed(format!(
                "{trailing} trailing bytes after the ciphertext"
            )));
        }
        let declared = header.ciphertext_len;
        return Err(malformed(format!(
            "ciphertext is {actual} bytes but the header declares {declared}"
        )));
    }
    if actual < AEAD_TAG_BYTES {
        return Err(malformed(
            "ciphertext is shorter than the ChaCha20-Poly1305 tag",
        ));
    }

    Ok(DecodedContainer {
        header,
        prefix,
        ciphertext,
    })
}

#[cfg(test)]
mod tests {
    //! Unit tests for the container and plaintext framing.

    use sha2::{Digest, Sha256};

    use super::*;

    const FIXED_CREATED_AT: &str = "2026-01-02T03:04:05Z";

    fn kdf_params() -> KdfParams {
        KdfParams {
            memory_kib: 19_456,
            iterations: 2,
            parallelism: 1,
        }
    }

    fn created_at() -> DateTime<Utc> {
        FIXED_CREATED_AT
            .parse::<DateTime<Utc>>()
            .expect("the fixed timestamp is valid RFC 3339")
    }

    fn hex(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::with_capacity(bytes.len().saturating_mul(2));
        for byte in bytes {
            let high = usize::from(byte >> 4);
            let low = usize::from(byte & 0x0f);
            out.push(char::from(*DIGITS.get(high).unwrap_or(&b'0')));
            out.push(char::from(*DIGITS.get(low).unwrap_or(&b'0')));
        }
        out
    }

    fn sha256_hex(bytes: &[u8]) -> String {
        hex(Sha256::digest(bytes).as_slice())
    }

    fn entry(path: &str, bytes: &[u8]) -> ManifestFile {
        ManifestFile {
            path: path.to_string(),
            size: u64::try_from(bytes.len()).expect("fixture length fits in u64"),
            sha256: sha256_hex(bytes),
        }
    }

    fn manifest(files: Vec<ManifestFile>) -> ArchiveManifest {
        ArchiveManifest { files }
    }

    /// A small sorted manifest plus its blobs, in manifest order.
    fn sample() -> (ArchiveManifest, Vec<Vec<u8>>) {
        let config = b"{\"thing\":\"/test/thing-a\"}".to_vec();
        let state = b"state-bytes".to_vec();
        let vault = b"vault-bytes".to_vec();
        let files = vec![
            entry("config/a.json", &config),
            entry("state.db", &state),
            entry("vault.bin", &vault),
        ];
        (manifest(files), vec![config, state, vault])
    }

    fn header_for(manifest: &ArchiveManifest, ciphertext_len: u64) -> ArchiveHeader {
        let canonical = canonical_manifest_bytes(manifest).expect("canonical manifest bytes");
        ArchiveHeader {
            format_version: FORMAT_VERSION,
            kdf: "argon2id".to_string(),
            kdf_params: kdf_params(),
            salt_b64: "c2FsdC1zYWx0LXNhbHQtc2FsdC1zYWx0LXNhbHQtc2FsdC1zYWx0LXNhbHQ=".to_string(),
            nonce_b64: "bm9uY2Utbm9uY2Ut".to_string(),
            created_at: created_at(),
            label: Some("test archive".to_string()),
            file_count: u32::try_from(manifest.files.len()).expect("fixture count fits in u32"),
            total_plaintext_bytes: manifest.files.iter().map(|file| file.size).sum(),
            ciphertext_len,
            manifest_sha256: sha256_hex(&canonical),
        }
    }

    /// Deterministic stand-in for an AEAD ciphertext of `len` bytes.
    fn fake_ciphertext(len: usize) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8).collect()
    }

    fn container_for(manifest: &ArchiveManifest, blobs: &[Vec<u8>]) -> (ArchiveHeader, Vec<u8>) {
        let plaintext = build_plaintext(manifest, blobs).expect("plaintext builds");
        let ciphertext = fake_ciphertext(plaintext.len());
        let header = header_for(
            manifest,
            u64::try_from(ciphertext.len()).expect("ciphertext length fits in u64"),
        );
        let bytes = encode_container(&header, &ciphertext).expect("container encodes");
        (header, bytes)
    }

    /// Frames `manifest_json` and `tail` by hand, for inputs `build_plaintext` refuses.
    fn raw_plaintext(manifest_json: &[u8], tail: &[u8]) -> Vec<u8> {
        let len = u32::try_from(manifest_json.len()).expect("fixture manifest length fits in u32");
        let mut out = Vec::new();
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(manifest_json);
        out.extend_from_slice(tail);
        out
    }

    /// Builds a container by hand around `header_json` and `ciphertext`.
    fn raw_container(header_json: &[u8], ciphertext: &[u8]) -> Vec<u8> {
        let len = u32::try_from(header_json.len()).expect("fixture header length fits in u32");
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC.as_slice());
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(header_json);
        out.extend_from_slice(ciphertext);
        out
    }

    fn set_u32_le(bytes: &mut [u8], offset: usize, value: u32) {
        let end = offset + U32_BYTES;
        let field = bytes.get_mut(offset..end).expect("fixture field exists");
        field.copy_from_slice(&value.to_le_bytes());
    }

    /// Deterministic xorshift-style generator for mutation tests.
    fn next(state: &mut u64) -> u64 {
        *state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        *state >> 33
    }

    #[test]
    fn canonical_manifest_bytes_is_deterministic_and_order_independent() {
        let (sorted, _) = sample();
        let mut reversed = sorted.clone();
        reversed.files.reverse();

        let first = canonical_manifest_bytes(&sorted).expect("canonical bytes");
        let second = canonical_manifest_bytes(&sorted).expect("canonical bytes");
        let third = canonical_manifest_bytes(&reversed).expect("canonical bytes");

        assert_eq!(first, second);
        assert_eq!(first, third);

        let text = String::from_utf8(first).expect("canonical bytes are UTF-8");
        let config = text.find("config/a.json").expect("config path present");
        let state = text.find("state.db").expect("state path present");
        let vault = text.find("vault.bin").expect("vault path present");
        assert!(config < state);
        assert!(state < vault);
    }

    #[test]
    fn canonical_manifest_bytes_round_trips_through_json() {
        let (sorted, blobs) = sample();
        let bytes = canonical_manifest_bytes(&sorted).expect("canonical bytes");
        let parsed: ArchiveManifest = serde_json::from_slice(&bytes).expect("round trips");
        assert_eq!(parsed, sorted);
        for (file, blob) in sorted.files.iter().zip(blobs.iter()) {
            assert!(bytes.len() > blob.len());
            assert_eq!(file.sha256, sha256_hex(blob));
        }
    }

    #[test]
    fn build_then_parse_round_trips() {
        let (sorted, blobs) = sample();
        let plaintext = build_plaintext(&sorted, &blobs).expect("plaintext builds");
        let (parsed, parsed_blobs) = parse_plaintext(&plaintext).expect("plaintext parses");
        assert_eq!(parsed, sorted);
        assert_eq!(parsed_blobs, blobs);
    }

    #[test]
    fn build_plaintext_preserves_manifest_order() {
        let zed = b"zzz".to_vec();
        let alpha = b"aa".to_vec();
        let files = vec![entry("z.bin", &zed), entry("a.bin", &alpha)];
        let unsorted = manifest(files);

        let plaintext =
            build_plaintext(&unsorted, &[zed.clone(), alpha.clone()]).expect("plaintext builds");
        let (parsed, blobs) = parse_plaintext(&plaintext).expect("plaintext parses");

        assert_eq!(parsed, unsorted);
        assert_eq!(blobs, vec![zed, alpha]);
    }

    #[test]
    fn build_plaintext_accepts_an_empty_manifest() {
        let empty = manifest(Vec::new());
        let plaintext = build_plaintext(&empty, &[]).expect("plaintext builds");
        let (parsed, blobs) = parse_plaintext(&plaintext).expect("plaintext parses");
        assert_eq!(parsed, empty);
        assert!(blobs.is_empty());
    }

    #[test]
    fn build_plaintext_rejects_a_blob_count_mismatch() {
        let (sorted, blobs) = sample();
        let short = blobs.get(..2).expect("two blobs");
        let err = build_plaintext(&sorted, short).expect_err("count mismatch must fail");
        assert!(matches!(err, BackupError::Malformed(_)));

        let mut extra = blobs.clone();
        extra.push(b"surplus".to_vec());
        let err = build_plaintext(&sorted, &extra).expect_err("count mismatch must fail");
        assert!(matches!(err, BackupError::Malformed(_)));
    }

    #[test]
    fn build_plaintext_rejects_a_size_mismatch() {
        let (sorted, blobs) = sample();
        let mut wrong = blobs.clone();
        if let Some(first) = wrong.first_mut() {
            first.push(b'!');
        }
        let err = build_plaintext(&sorted, &wrong).expect_err("size mismatch must fail");
        assert!(matches!(err, BackupError::Malformed(_)));
    }

    #[test]
    fn build_plaintext_frames_the_manifest_length_little_endian() {
        let (sorted, blobs) = sample();
        let plaintext = build_plaintext(&sorted, &blobs).expect("plaintext builds");
        let json = serde_json::to_vec(&sorted).expect("manifest JSON");
        let declared =
            read_u32_le(&plaintext, 0).expect("manifest length field is readable") as usize;
        assert_eq!(declared, json.len());
        assert_eq!(
            plaintext.get(MANIFEST_LEN_BYTES..MANIFEST_LEN_BYTES + json.len()),
            Some(json.as_slice())
        );
    }

    #[test]
    fn parse_plaintext_rejects_a_truncated_length_field() {
        assert!(matches!(
            parse_plaintext(&[]),
            Err(BackupError::Malformed(_))
        ));
        assert!(matches!(
            parse_plaintext(&[0, 0, 0]),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn parse_plaintext_rejects_a_manifest_length_beyond_the_buffer() {
        let mut hostile = vec![0xff_u8; 4];
        hostile.extend_from_slice(b"{}");
        assert!(matches!(
            parse_plaintext(&hostile),
            Err(BackupError::Malformed(_))
        ));

        let zero_len = raw_plaintext(b"", b"");
        assert!(matches!(
            parse_plaintext(&zero_len),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn parse_plaintext_rejects_invalid_manifest_json() {
        let plaintext = raw_plaintext(b"not json at all", b"");
        assert!(matches!(
            parse_plaintext(&plaintext),
            Err(BackupError::Malformed(_))
        ));

        let trailing = raw_plaintext(b"{\"files\":[]} trailing", b"");
        assert!(matches!(
            parse_plaintext(&trailing),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn parse_plaintext_rejects_a_declared_size_beyond_the_buffer() {
        let files = vec![ManifestFile {
            path: "state.db".to_string(),
            size: 64,
            sha256: "0".repeat(64),
        }];
        let json = serde_json::to_vec(&manifest(files)).expect("manifest JSON");
        let plaintext = raw_plaintext(&json, b"short");
        assert!(matches!(
            parse_plaintext(&plaintext),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn parse_plaintext_rejects_trailing_bytes() {
        let files = vec![entry("state.db", b"ab")];
        let json = serde_json::to_vec(&manifest(files)).expect("manifest JSON");
        let plaintext = raw_plaintext(&json, b"abcd");
        assert!(matches!(
            parse_plaintext(&plaintext),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn parse_plaintext_rejects_duplicate_paths() {
        let files = vec![entry("state.db", b"a"), entry("state.db", b"b")];
        let json = serde_json::to_vec(&manifest(files)).expect("manifest JSON");
        let plaintext = raw_plaintext(&json, b"ab");
        assert!(matches!(
            parse_plaintext(&plaintext),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn parse_plaintext_rejects_unsafe_paths() {
        let hostile = [
            "",
            "/etc/passwd",
            "../escape",
            "a/../../escape",
            "config/../../escape",
            ".",
            "..",
            "a//b",
            "a/",
            "a/./b",
            "a\\b",
            "C:/windows",
            "c:relative",
            "a\u{0}b",
            "a\nb",
        ];
        for path in hostile {
            let files = vec![ManifestFile {
                path: path.to_string(),
                size: 0,
                sha256: "0".repeat(64),
            }];
            let json = serde_json::to_vec(&manifest(files)).expect("manifest JSON");
            let plaintext = raw_plaintext(&json, b"");
            let result = parse_plaintext(&plaintext);
            assert!(
                matches!(result, Err(BackupError::Malformed(_))),
                "path {path:?} must be rejected, got {result:?}"
            );
        }
    }

    #[test]
    fn parse_plaintext_rejects_an_over_long_path() {
        let long = "a".repeat(guard::MAX_PATH_BYTES + 1);
        let files = vec![ManifestFile {
            path: long,
            size: 0,
            sha256: "0".repeat(64),
        }];
        let json = serde_json::to_vec(&manifest(files)).expect("manifest JSON");
        let plaintext = raw_plaintext(&json, b"");
        assert!(matches!(
            parse_plaintext(&plaintext),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn parse_plaintext_rejects_too_many_files() {
        let mut files = Vec::with_capacity(guard::MAX_FILES + 1);
        for index in 0..=guard::MAX_FILES {
            files.push(ManifestFile {
                path: format!("dir/file-{index}"),
                size: 0,
                sha256: "0".repeat(64),
            });
        }
        let json = serde_json::to_vec(&manifest(files)).expect("manifest JSON");
        let plaintext = raw_plaintext(&json, b"");
        assert!(matches!(
            parse_plaintext(&plaintext),
            Err(BackupError::TooLarge(_))
        ));
    }

    #[test]
    fn parse_plaintext_rejects_an_oversized_file_declaration() {
        let files = vec![ManifestFile {
            path: "state.db".to_string(),
            size: guard::MAX_FILE_BYTES + 1,
            sha256: "0".repeat(64),
        }];
        let json = serde_json::to_vec(&manifest(files)).expect("manifest JSON");
        let plaintext = raw_plaintext(&json, b"");
        assert!(matches!(
            parse_plaintext(&plaintext),
            Err(BackupError::TooLarge(_))
        ));
    }

    #[test]
    fn container_prefix_is_magic_version_length_and_header_json() {
        let (sorted, _) = sample();
        let header = header_for(&sorted, 64);
        let prefix = container_prefix(&header).expect("prefix builds");
        let json = serde_json::to_vec(&header).expect("header JSON");

        assert!(prefix.starts_with(MAGIC.as_slice()));
        assert_eq!(
            read_u32_le(&prefix, MAGIC.len()).expect("version field"),
            FORMAT_VERSION
        );
        let declared =
            read_u32_le(&prefix, MAGIC.len() + U32_BYTES).expect("header length field") as usize;
        assert_eq!(declared, json.len());
        assert_eq!(prefix.len(), FIXED_PREFIX_BYTES + json.len());
        assert_eq!(prefix.get(FIXED_PREFIX_BYTES..), Some(json.as_slice()));

        let parsed: ArchiveHeader = serde_json::from_slice(&json).expect("header round trips");
        assert_eq!(parsed, header);
    }

    #[test]
    fn encode_then_decode_round_trips() {
        let (sorted, blobs) = sample();
        let (header, bytes) = container_for(&sorted, &blobs);
        let decoded = decode_container(&bytes).expect("container decodes");

        assert_eq!(decoded.header, header);
        assert_eq!(
            decoded.prefix,
            container_prefix(&header).expect("prefix builds")
        );
        assert_eq!(decoded.aad(), decoded.prefix.as_slice());
        assert_eq!(
            decoded.ciphertext.len() as u64,
            header.ciphertext_len,
            "ciphertext length must match the declared length"
        );
        let ciphertext = fake_ciphertext(decoded.ciphertext.len());
        assert_eq!(decoded.ciphertext, ciphertext);
    }

    #[test]
    fn encode_container_rejects_a_header_above_the_limit() {
        let (sorted, _) = sample();
        let mut header = header_for(&sorted, 32);
        header.label = Some("x".repeat(MAX_HEADER_BYTES + 1));

        assert!(container_prefix(&header).is_ok());
        assert!(matches!(
            encode_container(&header, &[0_u8; 32]),
            Err(BackupError::TooLarge(_))
        ));
    }

    #[test]
    fn decode_container_rejects_bad_magic() {
        let (sorted, blobs) = sample();
        let (_, bytes) = container_for(&sorted, &blobs);
        let mut corrupted = bytes.clone();
        if let Some(first) = corrupted.first_mut() {
            *first = b'X';
        }
        assert!(matches!(
            decode_container(&corrupted),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn decode_container_rejects_an_unsupported_prefix_version() {
        let (sorted, blobs) = sample();
        let (_, bytes) = container_for(&sorted, &blobs);
        let mut future = bytes.clone();
        set_u32_le(&mut future, MAGIC.len(), FORMAT_VERSION + 1);
        assert!(matches!(
            decode_container(&future),
            Err(BackupError::UnsupportedVersion(version)) if version == FORMAT_VERSION + 1
        ));
    }

    #[test]
    fn decode_container_rejects_an_unsupported_header_version() {
        let (sorted, _) = sample();
        let mut header = header_for(&sorted, 32);
        header.format_version = FORMAT_VERSION + 7;
        let json = serde_json::to_vec(&header).expect("header JSON");
        let bytes = raw_container(&json, &[0_u8; 32]);
        assert!(matches!(
            decode_container(&bytes),
            Err(BackupError::UnsupportedVersion(version)) if version == FORMAT_VERSION + 7
        ));
    }

    #[test]
    fn decode_container_rejects_a_header_length_above_the_limit() {
        let (sorted, blobs) = sample();
        let (_, bytes) = container_for(&sorted, &blobs);
        let mut hostile = bytes.clone();
        let declared =
            u32::try_from(MAX_HEADER_BYTES + 1).expect("limit fits in the length field");
        set_u32_le(&mut hostile, MAGIC.len() + U32_BYTES, declared);
        assert!(matches!(
            decode_container(&hostile),
            Err(BackupError::TooLarge(_))
        ));
    }

    #[test]
    fn decode_container_rejects_a_header_length_beyond_the_buffer() {
        let (sorted, blobs) = sample();
        let (_, bytes) = container_for(&sorted, &blobs);
        let mut hostile = bytes.clone();
        let declared = u32::try_from(bytes.len()).expect("length fits in u32");
        set_u32_le(&mut hostile, MAGIC.len() + U32_BYTES, declared);
        assert!(matches!(
            decode_container(&hostile),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn decode_container_rejects_invalid_header_json() {
        let bytes = raw_container(b"{ not json", &[0_u8; 32]);
        assert!(matches!(
            decode_container(&bytes),
            Err(BackupError::Malformed(_))
        ));

        let empty = raw_container(b"", &[0_u8; 32]);
        assert!(matches!(
            decode_container(&empty),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn decode_container_rejects_a_ciphertext_length_mismatch() {
        let (sorted, blobs) = sample();
        let plaintext = build_plaintext(&sorted, &blobs).expect("plaintext builds");
        let ciphertext = fake_ciphertext(plaintext.len());
        let actual = u64::try_from(ciphertext.len()).expect("length fits in u64");

        let mut truncated = header_for(&sorted, actual + 1);
        truncated.ciphertext_len = actual + 1;
        let bytes = encode_container(&truncated, &ciphertext).expect("container encodes");
        assert!(matches!(
            decode_container(&bytes),
            Err(BackupError::Malformed(_))
        ));

        let mut trailing = header_for(&sorted, actual);
        trailing.ciphertext_len = actual - 1;
        let bytes = encode_container(&trailing, &ciphertext).expect("container encodes");
        assert!(matches!(
            decode_container(&bytes),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn decode_container_rejects_a_ciphertext_shorter_than_the_tag() {
        let (sorted, _) = sample();
        let header = header_for(&sorted, 8);
        let bytes = encode_container(&header, &[0_u8; 8]).expect("container encodes");
        assert!(matches!(
            decode_container(&bytes),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn decode_container_rejects_trailing_bytes_after_the_ciphertext() {
        let (sorted, blobs) = sample();
        let plaintext = build_plaintext(&sorted, &blobs).expect("plaintext builds");
        let ciphertext = fake_ciphertext(plaintext.len());
        let actual = u64::try_from(ciphertext.len()).expect("length fits in u64");
        let header = header_for(&sorted, actual);

        let mut bytes = encode_container(&header, &ciphertext).expect("container encodes");
        bytes.extend_from_slice(b"trailing");
        assert!(matches!(
            decode_container(&bytes),
            Err(BackupError::Malformed(_))
        ));
    }

    #[test]
    fn decode_container_binds_the_prefix_as_associated_data() {
        let (sorted, blobs) = sample();
        let (header, bytes) = container_for(&sorted, &blobs);
        let decoded = decode_container(&bytes).expect("container decodes");
        assert_eq!(decoded.aad(), container_prefix(&header).expect("prefix").as_slice());

        // Flipping a header byte changes the prefix, so the AEAD binding changes with it.
        let mut tampered = bytes.clone();
        let index = FIXED_PREFIX_BYTES + 4;
        if let Some(byte) = tampered.get_mut(index) {
            *byte ^= 0x01;
        }
        match decode_container(&tampered) {
            Ok(other) => assert_ne!(other.aad(), decoded.aad()),
            Err(err) => assert!(matches!(err, BackupError::Malformed(_))),
        }
    }

    #[test]
    fn decode_container_never_panics_on_truncated_input() {
        let (sorted, blobs) = sample();
        let (_, bytes) = container_for(&sorted, &blobs);
        for cut in 0..bytes.len() {
            let truncated = bytes.get(..cut).expect("prefix slice");
            let _ = decode_container(truncated);
        }
        let _ = decode_container(&bytes);
    }

    #[test]
    fn decode_container_never_panics_on_mutated_input() {
        let (sorted, blobs) = sample();
        let (_, bytes) = container_for(&sorted, &blobs);
        let total = u64::try_from(bytes.len()).expect("length fits in u64");
        let mut state: u64 = 0x2545_f491_4f6c_dd1d;
        for _ in 0..2048 {
            let mut mutated = bytes.clone();
            let index = usize::try_from(next(&mut state) % total).expect("index fits in usize");
            let flip = (next(&mut state) & 0xff) as u8;
            if let Some(byte) = mutated.get_mut(index) {
                *byte ^= flip;
            }
            let _ = decode_container(&mutated);
        }
    }

    #[test]
    fn parsers_never_panic_on_garbage() {
        let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
        for len in 0..512_usize {
            let mut buffer = Vec::with_capacity(len);
            for _ in 0..len {
                buffer.push((next(&mut state) & 0xff) as u8);
            }
            let _ = decode_container(&buffer);
            let _ = parse_plaintext(&buffer);
        }
    }

    #[test]
    fn parse_plaintext_never_panics_on_mutated_input() {
        let (sorted, blobs) = sample();
        let plaintext = build_plaintext(&sorted, &blobs).expect("plaintext builds");
        let total = u64::try_from(plaintext.len()).expect("length fits in u64");
        let mut state: u64 = 0x1234_5678_9abc_def1;
        for _ in 0..2048 {
            let mut mutated = plaintext.clone();
            let index = usize::try_from(next(&mut state) % total).expect("index fits in usize");
            let flip = (next(&mut state) & 0xff) as u8;
            if let Some(byte) = mutated.get_mut(index) {
                *byte ^= flip;
            }
            let _ = parse_plaintext(&mutated);
        }
    }

    #[test]
    fn parse_plaintext_accepts_an_empty_file_entry() {
        let files = vec![entry("config/empty.json", b"")];
        let json = serde_json::to_vec(&manifest(files.clone())).expect("manifest JSON");
        let plaintext = raw_plaintext(&json, b"");
        let (parsed, blobs) = parse_plaintext(&plaintext).expect("plaintext parses");
        assert_eq!(parsed, manifest(files));
        assert_eq!(blobs, vec![Vec::<u8>::new()]);
    }
}

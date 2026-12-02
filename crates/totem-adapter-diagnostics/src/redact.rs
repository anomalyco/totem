//! Strict secret redactor used by the diagnostics exporter.
//!
//! The exporter never copies event payloads, but metadata strings (paths, schema names, adapter
//! names) can still contain credentials, tokens or network addresses. Every string therefore
//! passes through [`redact_text`], and whole JSON documents pass through [`redact_value`] as a
//! defence-in-depth net. [`contains_secret_like`] is the self-check: if it still matches the
//! produced JSON, the exporter refuses to emit anything.
//!
//! All patterns are compiled once through a [`std::sync::OnceLock`] and every operation is
//! total: no input can panic it, recursion is depth-bounded and truncation is char-safe.
//!
//! # Guarantee
//!
//! [`redact_text`] always returns a fixed point of its own stages: for every input `x`,
//! `contains_secret_like(redact_text(x))` is `false` and `redact_text(redact_text(x))` equals
//! `redact_text(x)`. When the bounded passes cannot reach a fixed point, the whole string is
//! replaced by [`REDACTED`] rather than returning a partly scrubbed residue.
//!
//! # Known limitations
//!
//! - **Hex and base32 secrets are only caught under a sensitive key or as a sensitive
//!   assignment.** The high-entropy stage deliberately requires a digit plus both an uppercase and
//!   a lowercase letter, so a bare 64-character lowercase hex digest - legitimate metadata such as
//!   a content hash - is left alone, as is a base32 seed with no key name next to it. A value
//!   such as `network_key=0102…0f10` *is* scrubbed, because the key name is sensitive
//!   (see [`is_sensitive_key`]). This trade-off is deliberate and pinned by the test suite.
//! - **An unquoted sensitive assignment loses the rest of its line.** `password: hunter2 and
//!   more` becomes `password: [redacted]`, because the value runs to the end of the line (or to
//!   the next `&` in a query string). Over-redaction is preferred to leaking a tail.
//! - **A secret shorter than 40 characters with no known prefix and no sensitive key name is not
//!   detected.** Short opaque values are only caught when they appear under a sensitive key.
//! - **The redactor is not a personal-data filter.** It removes credentials and network
//!   addresses; it does not remove names. Callers must not treat it as a privacy scrubber.

use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde_json::{Map, Value};

/// Replacement text substituted for anything that looks like a secret.
pub const REDACTED: &str = "[redacted]";

/// Longest string kept verbatim by [`redact_text`]; longer survivors are truncated and
/// suffixed with a truncation marker.
pub const MAX_STRING_BYTES: usize = 512;

/// Marker appended to any string longer than [`MAX_STRING_BYTES`].
///
/// The marker starts with `[`, which is outside every pattern alphabet, so truncating can never
/// glue two neighbouring candidates into a new match.
const TRUNCATION_MARKER: &str = "[truncated]";

/// Upper bound on full pattern passes applied to one string.
///
/// Redaction is repeated until the text stops changing, so replacing one match can never leave a
/// second match behind. The bound keeps a hostile input from looping forever; [`redact_text`]
/// checks afterwards that the bound was not reached and replaces the whole string with
/// [`REDACTED`] when it was.
const MAX_PASSES: usize = 8;

/// Upper bound on the passes a single stage applies to its own output.
///
/// A stage anchored on a word boundary with a fixed-length tail (an `AKIA` access key id, for
/// example) only sees one match per pass when the matches are adjacent, because the next one only
/// gains its leading boundary once the previous one has been replaced. Repeating the stage until
/// its own output stops changing consumes a whole run of adjacent matches in one stage.
const MAX_STAGE_PASSES: usize = 32;

/// Deepest nesting level [`redact_value`] walks before replacing a value with [`REDACTED`].
const MAX_DEPTH: usize = 32;

/// Number of stages applied by [`redact_text`], in the documented order.
const STAGE_COUNT: usize = 9;

/// Case-insensitive substrings that mark a field name as sensitive.
///
/// Kept in the documented order so the list can be read next to [`is_sensitive_key`].
///
/// Every multi-word fragment appears in all of its spellings, because the test is a plain
/// substring match on the lowercased key and a single spelling would miss the others:
/// snake_case (`private_key`), concatenated lowercase (`privatekey`), camelCase once lowercased
/// (`privateKey` becomes `privatekey`) and kebab-case (`private-key`). Over-matching is
/// deliberate: a false positive only costs a redacted field, while a false negative leaks a
/// credential. That is why the bare `key`, `pass` and `license` fragments are here: they make
/// `encryption_key`, `network_key`, `psk`, `pwd`, `passcode`, `dsk` and `license_key` sensitive,
/// at the price of also matching `keys`, `monkey` or `passenger`.
const SENSITIVE_KEY_FRAGMENTS: [&str; 36] = [
    "password",
    "passwd",
    "passphrase",
    "secret",
    "token",
    "api_key",
    "apikey",
    "api-key",
    "authorization",
    "auth",
    "credential",
    "cookie",
    "session",
    "private_key",
    "privatekey",
    "private-key",
    "bearer",
    "refresh",
    "access",
    "client_secret",
    "clientsecret",
    "client-secret",
    "vault",
    "pin",
    "otp",
    "totp",
    "signature",
    "seed",
    "mnemonic",
    "key",
    "psk",
    "pwd",
    "pass",
    "passcode",
    "dsk",
    "license",
];

/// Human-readable description of each stage, in application order.
///
/// Every description is deliberately free of secret-like text: the list itself is exported in the
/// bundle and must survive the fail-closed self-check.
const PATTERN_DESCRIPTIONS: [&str; STAGE_COUNT] = [
    "PEM private key blocks",
    "HTTP authorization scheme credentials",
    "JSON web tokens",
    "well-known API key prefixes",
    "URL userinfo credentials",
    "sensitive assignments and query parameters",
    "IPv4 dotted quads",
    "IPv6 addresses",
    "high-entropy token blobs",
];

/// Source of the PEM block pattern: a complete `BEGIN` … `END` private key block.
const PEM_BLOCK_PATTERN: &str =
    r"(?s)-----BEGIN[ A-Za-z0-9]*PRIVATE KEY-----.*?-----END[ A-Za-z0-9]*-----";

/// Source of the PEM fallback pattern: an unterminated private key header, redacted to the end.
const PEM_UNTERMINATED_PATTERN: &str = r"(?s)-----BEGIN[ A-Za-z0-9]*PRIVATE KEY-----.*";

/// Source of the HTTP authorization scheme pattern.
const AUTH_SCHEME_PATTERN: &str = r"(?i)\b(?:bearer|basic)[ \t]+[A-Za-z0-9._~+/=\-]{8,}";

/// Source of the JWT pattern: three base64url segments whose first one starts with `eyJ`.
const JWT_PATTERN: &str =
    r"\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}";

/// Source of the well-known API key prefix pattern.
const API_KEY_PATTERN: &str = concat!(
    r"\b(?:",
    r"sk-[A-Za-z0-9_-]{8,}",
    r"|ghp_[A-Za-z0-9]{16,}",
    r"|gho_[A-Za-z0-9]{16,}",
    r"|github_pat_[A-Za-z0-9_]{16,}",
    r"|xox[abpr]-[A-Za-z0-9-]{8,}",
    r"|AKIA[0-9A-Z]{16}",
    r"|AIza[0-9A-Za-z_-]{20,}",
    r")",
);

/// Source of the URL userinfo pattern: `scheme://user[:pass]@`.
///
/// The password is optional because a bare userinfo is still a credential (for example a
/// personal access token used as the user part of a clone URL).
const URL_USERINFO_PATTERN: &str = r"(?i)([a-z][a-z0-9+.\-]*)://([^\s/@]+(?::[^\s/@]*)?)@";

/// Source of the assignment key pattern: every token that could name a field.
///
/// Only the key is matched by the regex; the separator and the value are located in Rust, so an
/// assignment nested inside another value (`{"note": "token=abc"}`) is still found by a single
/// left-to-right pass.
const ASSIGNMENT_KEY_PATTERN: &str = r"[A-Za-z0-9_.\-]+";

/// Source of the IPv4 candidate pattern: four or more dotted decimal groups.
///
/// The candidate is validated in Rust so that a run such as `192.0.2.10.` (a trailing sentence
/// dot) is still recognised.
const IPV4_CANDIDATE_PATTERN: &str = r"[0-9]{1,3}(?:\.[0-9]{1,3}){3,}";

/// Source of the IPv6 candidate pattern: a maximal run of hex groups and colons.
///
/// The run is validated in Rust, which is what keeps wall-clock times such as `21:40:00` intact.
const IPV6_CANDIDATE_PATTERN: &str = r"[0-9A-Fa-f:]*:[0-9A-Fa-f:]*";

/// Source of the high-entropy token blob pattern: 40 or more characters of the union of the
/// base64, hex and url-safe alphabets. The entropy test itself runs in Rust.
///
/// `/` is deliberately **not** part of the alphabet: with it, a whole path of 40 or more
/// characters that mixes case and digits (a long mixed-case Thing path, for example) would be
/// swallowed and replaced by a single marker. Without it, a blob inside one path segment is
/// redacted on its own and the surrounding path stays readable.
const TOKEN_BLOB_PATTERN: &str = r"[A-Za-z0-9_+=\-]{40,}";

/// Every compiled pattern, built once.
///
/// A pattern that fails to compile is `None`, and every stage that needs it fails closed by
/// replacing its whole input with [`REDACTED`] instead of silently passing text through.
struct Patterns {
    /// Complete PEM private key blocks.
    pem_block: Option<Regex>,
    /// Unterminated PEM private key headers.
    pem_unterminated: Option<Regex>,
    /// HTTP `Bearer` / `Basic` credentials.
    auth_scheme: Option<Regex>,
    /// JSON web tokens.
    jwt: Option<Regex>,
    /// Well-known API key prefixes.
    api_key: Option<Regex>,
    /// URL userinfo credentials.
    url_userinfo: Option<Regex>,
    /// Tokens that could name a field in an assignment.
    assignment_key: Option<Regex>,
    /// IPv4 candidates.
    ipv4: Option<Regex>,
    /// IPv6 candidates.
    ipv6: Option<Regex>,
    /// High-entropy token blobs.
    token_blob: Option<Regex>,
}

impl Patterns {
    /// Compiles every pattern. Compilation failure is recorded, never fatal.
    fn compile() -> Self {
        Self {
            pem_block: compile(PEM_BLOCK_PATTERN),
            pem_unterminated: compile(PEM_UNTERMINATED_PATTERN),
            auth_scheme: compile(AUTH_SCHEME_PATTERN),
            jwt: compile(JWT_PATTERN),
            api_key: compile(API_KEY_PATTERN),
            url_userinfo: compile(URL_USERINFO_PATTERN),
            assignment_key: compile(ASSIGNMENT_KEY_PATTERN),
            ipv4: compile(IPV4_CANDIDATE_PATTERN),
            ipv6: compile(IPV6_CANDIDATE_PATTERN),
            token_blob: compile(TOKEN_BLOB_PATTERN),
        }
    }
}

/// Compiles one pattern, returning `None` when the source is rejected.
fn compile(pattern: &str) -> Option<Regex> {
    Regex::new(pattern).ok()
}

/// Returns the process-wide compiled patterns.
fn patterns() -> &'static Patterns {
    static PATTERNS: OnceLock<Patterns> = OnceLock::new();
    PATTERNS.get_or_init(Patterns::compile)
}

/// Returns `text` with every match of `pattern` replaced by [`REDACTED`].
///
/// `None` means the pattern is unavailable, which fails closed: the whole text is replaced.
fn scrub(pattern: Option<&Regex>, text: &str) -> String {
    match pattern {
        Some(re) => re.replace_all(text, REDACTED).into_owned(),
        None => REDACTED.to_string(),
    }
}

/// Returns `text[start..end]`, or an empty slice when the range is not a safe char range.
///
/// Offsets always come from the regex engine on the same haystack, so the range is valid; the
/// check exists so that no input can ever reach a panicking slice.
fn safe_slice(text: &str, start: usize, end: usize) -> &str {
    if start > end || end > text.len() {
        return "";
    }
    if !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return "";
    }
    &text[start..end]
}

/// Returns `true` when `group` is one decimal IPv4 group: one to three digits, at most 255.
fn is_ipv4_group(group: &str) -> bool {
    if group.is_empty() || group.len() > 3 {
        return false;
    }
    if !group.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    group.parse::<u32>().map(|value| value <= 255).unwrap_or(false)
}

/// Redacts every window of four consecutive valid groups inside `candidate`.
///
/// The candidate pattern takes the longest dotted run, so a run such as `300.192.0.2.20` or
/// `v1.300.198.51.100.7` holds a live address behind a leading group that is out of range. Sliding
/// a four-group window over the run finds it; anything the windows do not cover is copied through
/// unchanged, so `300.1.2.3` (four groups, none of them a valid window) is still kept.
fn redact_ipv4_candidate(candidate: &str) -> String {
    let groups: Vec<&str> = candidate.split('.').collect();
    let mut pieces: Vec<String> = Vec::with_capacity(groups.len());
    let mut index = 0usize;
    while index < groups.len() {
        let window_end = index.saturating_add(4);
        let is_address = match groups.get(index..window_end) {
            Some(window) => window.iter().all(|group| is_ipv4_group(group)),
            None => false,
        };
        if is_address {
            pieces.push(REDACTED.to_string());
            index = window_end;
        } else {
            pieces.push(groups.get(index).copied().unwrap_or("").to_string());
            index = index.saturating_add(1);
        }
    }
    pieces.join(".")
}

/// Returns `true` when `candidate` is an IPv6 address.
///
/// A candidate qualifies when it holds a double colon, or at least six colon-separated hex
/// groups. Every group must be at most four hex digits, which is what keeps `21:40:00` and ISO
/// timestamps out.
fn looks_like_ipv6(candidate: &str) -> bool {
    if candidate.contains("::") {
        return candidate.split(':').all(|group| group.len() <= 4);
    }
    let mut groups = 0usize;
    for group in candidate.split(':') {
        if group.is_empty() || group.len() > 4 {
            return false;
        }
        groups = groups.saturating_add(1);
    }
    groups >= 6
}

/// Returns `candidate` with the leading characters of its first group trimmed to four hex
/// digits, or `None` when the first group already holds four or fewer characters.
///
/// The candidate pattern takes the longest run of hex characters and colons, so an address glued
/// to preceding hex digits (`face2001:db8:1:2:3:4:5:6`) arrives with a first group that is too
/// long to validate. Trimming it back to four digits exposes the address.
fn trimmed_leading_group(candidate: &str) -> Option<String> {
    let (first, rest) = candidate.split_once(':')?;
    if first.len() <= 4 {
        return None;
    }
    // A candidate only ever holds ASCII hex digits and colons, and `get` refuses a range that is
    // not on a char boundary, so this can never panic.
    let kept = first.get(first.len().saturating_sub(4)..)?;
    Some(format!("{kept}:{rest}"))
}

/// Returns `true` when `candidate` holds an IPv6 address, directly or after trimming a leading
/// group that carries more than four hex digits.
fn ipv6_candidate_is_address(candidate: &str) -> bool {
    if looks_like_ipv6(candidate) {
        return true;
    }
    match trimmed_leading_group(candidate) {
        Some(trimmed) => looks_like_ipv6(&trimmed),
        None => false,
    }
}

/// Returns `true` when `candidate` mixes a digit, an uppercase letter and a lowercase letter.
fn looks_like_token_blob(candidate: &str) -> bool {
    candidate.chars().any(|c| c.is_ascii_digit())
        && candidate.chars().any(|c| c.is_ascii_uppercase())
        && candidate.chars().any(|c| c.is_ascii_lowercase())
}

/// Stage 1: PEM private key blocks.
fn stage_private_keys(text: &str) -> String {
    let compiled = patterns();
    let blocked = scrub(compiled.pem_block.as_ref(), text);
    scrub(compiled.pem_unterminated.as_ref(), &blocked)
}

/// Stage 2: HTTP `Authorization` scheme credentials.
fn stage_authorization_schemes(text: &str) -> String {
    scrub(patterns().auth_scheme.as_ref(), text)
}

/// Stage 3: JSON web tokens.
fn stage_json_web_tokens(text: &str) -> String {
    scrub(patterns().jwt.as_ref(), text)
}

/// Stage 4: well-known API key prefixes.
fn stage_api_key_prefixes(text: &str) -> String {
    scrub(patterns().api_key.as_ref(), text)
}

/// Stage 5: URL userinfo, keeping the scheme so the shape of the URL stays readable.
fn stage_url_userinfo(text: &str) -> String {
    match patterns().url_userinfo.as_ref() {
        Some(re) => re
            .replace_all(text, |caps: &Captures<'_>| {
                let scheme = caps.get(1).map(|m| m.as_str()).unwrap_or("");
                format!("{scheme}://{REDACTED}@")
            })
            .into_owned(),
        None => REDACTED.to_string(),
    }
}

/// Returns `true` when `byte` ends an unquoted assignment value.
///
/// Every delimiter is ASCII, so a value span always stops on a char boundary. Whitespace is
/// deliberately not a delimiter: `password: hunter2 and more` must lose the whole tail.
fn is_value_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'\r' | b'\n'
            | b'"'
            | b'\''
            | b'&'
            | b';'
            | b','
            | b'<'
            | b'>'
            | b'('
            | b')'
            | b'['
            | b']'
            | b'{'
            | b'}'
            | b'='
            | b':'
    )
}

/// Returns `true` when `byte` is a delimiter or horizontal whitespace.
fn is_delimiter_or_space(byte: u8) -> bool {
    is_value_delimiter(byte) || byte == b' ' || byte == b'\t'
}

/// Returns `true` when `region` holds nothing but the redaction marker and delimiters.
///
/// This is what makes an already redacted value (`key=[redacted]`, `key=([redacted]`) invisible
/// to the stage, so redaction stays idempotent. A marker with any real text next to it is *not*
/// treated as redacted: `key=[redacted]hunter2` is scrubbed again.
fn is_already_redacted(region: &str) -> bool {
    region
        .split(REDACTED)
        .all(|piece| piece.bytes().all(is_delimiter_or_space))
}

/// Returns `true` when the key starting at `key_start` is a query-string parameter.
///
/// A parameter is preceded by `?` or `&`, and its value ends at the next `&` instead of at the end
/// of the line, so `?token=abc&page=2` keeps its other parameters.
fn looks_like_query_string(text: &str, key_start: usize) -> bool {
    matches!(
        key_start
            .checked_sub(1)
            .and_then(|index| text.as_bytes().get(index)),
        Some(b'?') | Some(b'&')
    )
}

/// Returns the index at which an unquoted value starting at `from` ends.
///
/// The value runs to the end of the line, or to the next `&` when the assignment is a query
/// parameter.
fn value_end(text: &str, from: usize, query: bool) -> usize {
    let bytes = text.as_bytes();
    let mut index = from;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'\n' || byte == b'\r' || (query && byte == b'&') {
            break;
        }
        index = index.saturating_add(1);
    }
    index
}

/// Returns the index of the quote that closes the one opening at `open`, if any.
fn closing_quote(text: &str, open: usize) -> Option<usize> {
    let quote = *text.as_bytes().get(open)?;
    let mut index = open.saturating_add(1);
    while let Some(&byte) = text.as_bytes().get(index) {
        if byte == quote {
            return Some(index);
        }
        index = index.saturating_add(1);
    }
    None
}

/// Locates the value of an assignment whose key spans `key_start..key_end`.
///
/// Accepts `key" : "value"`, `key = value` and `key:value`, with at most one quote on each side
/// of the separator. The span rules are:
///
/// - a value that opens with a quote ends at the matching closing quote, so a secret containing
///   delimiters (`{"password": "abc:def;ghi"}`) loses all of it and a JSON document stays well
///   formed;
/// - otherwise the value runs to the end of the line, or to the next `&` when the key is a query
///   parameter;
/// - a value that opens with a delimiter (`password=(hunter2)`) is not empty: the token that
///   follows the delimiter is the value, and the span still runs to the end of the line so a
///   secret containing delimiters cannot leak its tail.
///
/// Returns `None` when the text after the key is not an assignment, when nothing follows the
/// separator, or when the value is already redacted.
fn assignment_value_span(text: &str, key_start: usize, key_end: usize) -> Option<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut index = key_end;
    if matches!(bytes.get(index), Some(b'"') | Some(b'\'')) {
        index = index.saturating_add(1);
    }
    while matches!(bytes.get(index), Some(b' ') | Some(b'\t')) {
        index = index.saturating_add(1);
    }
    if !matches!(bytes.get(index), Some(b'=') | Some(b':')) {
        return None;
    }
    index = index.saturating_add(1);
    while matches!(bytes.get(index), Some(b' ') | Some(b'\t')) {
        index = index.saturating_add(1);
    }

    // A quoted value ends at its matching closing quote.
    if matches!(bytes.get(index), Some(b'"') | Some(b'\'')) {
        if let Some(close) = closing_quote(text, index) {
            let start = index.saturating_add(1);
            if close > start {
                return Some((start, close));
            }
            // An empty quoted value: whatever follows the closing quote is the value.
            index = close.saturating_add(1);
        }
    }

    let end = value_end(text, index, looks_like_query_string(text, key_start));
    if end <= index {
        return None;
    }
    let region = safe_slice(text, index, end);
    if is_already_redacted(region) {
        return None;
    }
    // Skip the delimiters and spaces the value opens with: the token behind them is the value.
    let mut start = index;
    while start < end {
        match bytes.get(start) {
            Some(&byte) if is_delimiter_or_space(byte) => start = start.saturating_add(1),
            _ => break,
        }
    }
    if start >= end || !text.is_char_boundary(start) || !text.is_char_boundary(end) {
        return None;
    }
    Some((start, end))
}

/// Stage 6: `key=value` secrets in query strings and assignments.
///
/// One left-to-right pass over every candidate key; only the value is replaced, so the key, the
/// separator and any quoting survive and a JSON document stays well formed.
fn stage_sensitive_assignments(text: &str) -> String {
    let re = match patterns().assignment_key.as_ref() {
        Some(re) => re,
        None => return REDACTED.to_string(),
    };
    let mut out = String::with_capacity(text.len());
    let mut emitted = 0usize;
    for key in re.find_iter(text) {
        // A key that starts inside an already replaced span is never revisited, and a key that is
        // not sensitive is never measured: both checks run before the value span is computed, so a
        // hostile string with thousands of candidate keys stays linear.
        if key.start() < emitted || !is_sensitive_key(key.as_str()) {
            continue;
        }
        let Some((value_start, value_end)) = assignment_value_span(text, key.start(), key.end())
        else {
            continue;
        };
        // A value that lies inside an already replaced span is never revisited.
        if value_start < emitted {
            continue;
        }
        if safe_slice(text, value_start, value_end) == REDACTED {
            continue;
        }
        out.push_str(safe_slice(text, emitted, value_start));
        out.push_str(REDACTED);
        emitted = value_end;
    }
    out.push_str(safe_slice(text, emitted, text.len()));
    out
}

/// Stage 7: IPv4 dotted quads.
fn stage_ipv4_addresses(text: &str) -> String {
    match patterns().ipv4.as_ref() {
        Some(re) => {
            let mut out = String::with_capacity(text.len());
            let mut emitted = 0usize;
            for candidate in re.find_iter(text) {
                let scrubbed = redact_ipv4_candidate(candidate.as_str());
                if scrubbed == candidate.as_str() {
                    continue;
                }
                out.push_str(safe_slice(text, emitted, candidate.start()));
                out.push_str(&scrubbed);
                emitted = candidate.end();
            }
            out.push_str(safe_slice(text, emitted, text.len()));
            out
        }
        None => REDACTED.to_string(),
    }
}

/// Stage 8: IPv6 addresses.
fn stage_ipv6_addresses(text: &str) -> String {
    match patterns().ipv6.as_ref() {
        Some(re) => {
            let mut out = String::with_capacity(text.len());
            let mut emitted = 0usize;
            for candidate in re.find_iter(text) {
                if !ipv6_candidate_is_address(candidate.as_str()) {
                    continue;
                }
                out.push_str(safe_slice(text, emitted, candidate.start()));
                out.push_str(REDACTED);
                emitted = candidate.end();
            }
            out.push_str(safe_slice(text, emitted, text.len()));
            out
        }
        None => REDACTED.to_string(),
    }
}

/// Stage 9: high-entropy token blobs.
fn stage_token_blobs(text: &str) -> String {
    match patterns().token_blob.as_ref() {
        Some(re) => re
            .replace_all(text, |caps: &Captures<'_>| {
                let candidate = caps.get(0).map(|m| m.as_str()).unwrap_or("");
                if looks_like_token_blob(candidate) {
                    REDACTED.to_string()
                } else {
                    candidate.to_string()
                }
            })
            .into_owned(),
        None => REDACTED.to_string(),
    }
}

/// Returns the nine stages in application order.
fn stages() -> [fn(&str) -> String; STAGE_COUNT] {
    [
        stage_private_keys,
        stage_authorization_schemes,
        stage_json_web_tokens,
        stage_api_key_prefixes,
        stage_url_userinfo,
        stage_sensitive_assignments,
        stage_ipv4_addresses,
        stage_ipv6_addresses,
        stage_token_blobs,
    ]
}

/// Applies `stage` to `text` until its own output stops changing, up to [`MAX_STAGE_PASSES`].
///
/// A stage anchored on a word boundary with a fixed-length tail only sees one match per pass when
/// the matches are adjacent; repeating it consumes a whole run of them in one stage.
fn until_stable(stage: fn(&str) -> String, text: &str) -> String {
    let mut current = text.to_string();
    for _ in 0..MAX_STAGE_PASSES {
        let next = stage(&current);
        if next == current {
            return current;
        }
        current = next;
    }
    current
}

/// Applies every stage once, in order, each one run to its own fixed point.
fn apply_all(text: &str) -> String {
    let mut current = text.to_string();
    for stage in stages() {
        current = until_stable(stage, &current);
    }
    current
}

/// Truncates `text` to at most [`MAX_STRING_BYTES`] bytes, char-safely.
fn truncate_to_limit(text: &str) -> String {
    if text.len() <= MAX_STRING_BYTES {
        return text.to_string();
    }
    let budget = MAX_STRING_BYTES.saturating_sub(TRUNCATION_MARKER.len());
    let mut end = budget.min(text.len());
    while end > 0 && !text.is_char_boundary(end) {
        end = end.saturating_sub(1);
    }
    let mut out = String::with_capacity(end.saturating_add(TRUNCATION_MARKER.len()));
    out.push_str(safe_slice(text, 0, end));
    out.push_str(TRUNCATION_MARKER);
    out
}

/// Returns `true` when `key` names a field whose value must never be exported.
///
/// Matching is a case-insensitive substring test against: `password`, `passwd`, `passphrase`,
/// `secret`, `token`, `api_key`, `apikey`, `api-key`, `authorization`, `auth`, `credential`,
/// `cookie`, `session`, `private_key`, `privatekey`, `private-key`, `bearer`, `refresh`, `access`,
/// `client_secret`, `clientsecret`, `client-secret`, `vault`, `pin`, `otp`, `totp`, `signature`,
/// `seed`, `mnemonic`, `key`, `psk`, `pwd`, `pass`, `passcode`, `dsk`, `license`.
///
/// Every multi-word fragment therefore matches all of its spellings: snake_case
/// (`private_key`), concatenated lowercase (`privatekey`), camelCase (`privateKey`) and
/// kebab-case (`private-key`). The same holds for the compound names built from the single-word
/// fragments, such as `session_id` / `sessionid` / `session-id`, `access_token` / `accesstoken` /
/// `access-token`, `refresh_token` / `refreshtoken` / `refresh-token` and, through the bare `key`
/// fragment, `encryption_key` / `encryptionkey` / `encryptionKey` / `encryption-key` and
/// `network_key` / `networkkey` / `networkKey` / `network-key`.
///
/// The test is deliberately conservative and over-matches: `author` and `authority` both match
/// `auth`, and `keys`, `monkey` and `passenger` match `key` / `pass`. A false positive costs one
/// redacted field; a false negative would leak a credential.
pub fn is_sensitive_key(key: &str) -> bool {
    let lowered = key.to_lowercase();
    SENSITIVE_KEY_FRAGMENTS
        .iter()
        .any(|fragment| lowered.contains(fragment))
}

/// Scrubs secret-like and address-like substrings out of `input`.
///
/// Applied in this order, each stage replacing matches with [`REDACTED`]:
///
/// 1. PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----` … `-----END ...-----`).
/// 2. HTTP `Authorization` schemes: `Bearer` or `Basic` followed by a token.
/// 3. JWTs: three dot-separated base64url segments whose first segment starts with `eyJ`.
/// 4. Well-known API key prefixes: `sk-`, `ghp_`, `gho_`, `github_pat_`, `xoxb-`, `xoxp-`,
///    `xoxa-`, `xoxr-`, `AKIA` followed by 16 uppercase alphanumerics, and `AIza` followed by
///    20 or more key characters.
/// 5. URL userinfo (`scheme://user:pass@`).
/// 6. `key=value` secrets in query strings or assignments where the key looks sensitive
///    (see [`is_sensitive_key`]). A quoted value ends at its closing quote; an unquoted value
///    runs to the end of the line, or to the next `&` when the key is a query parameter.
/// 7. IPv4 dotted quads. Every window of four consecutive in-range groups inside a dotted run is
///    redacted, so an address glued to an out-of-range group (`300.192.0.2.20`) is still
///    removed.
/// 8. IPv6 addresses. A match requires either a double colon or at least six colon-separated
///    groups, so wall-clock times such as `21:40:00` are never touched; a first group carrying
///    more than four hex digits is trimmed before validating, so an address glued to preceding
///    hex characters is still removed.
/// 9. High-entropy token blobs of 40 or more characters from the base64 / hex / url-safe
///    alphabets that contain at least one digit plus both an uppercase and a lowercase letter.
///    `/` is not part of the alphabet, so a long path is redacted segment by segment.
///
/// Any surviving string longer than [`MAX_STRING_BYTES`] is truncated at a char boundary and
/// suffixed with a truncation marker.
///
/// The result is always a fixed point of the stages: `contains_secret_like(redact_text(x))` is
/// `false` and `redact_text(redact_text(x)) == redact_text(x)` for every `x`. When the bounded
/// passes cannot reach a fixed point, the whole string is replaced by [`REDACTED`] instead of a
/// partly scrubbed residue. The function never panics on any input.
pub fn redact_text(input: &str) -> String {
    let mut current = input.to_string();
    for _ in 0..MAX_PASSES {
        let next = apply_all(&current);
        if next == current {
            break;
        }
        current = next;
    }
    // Truncation can split a candidate in two, so the truncated text is scrubbed again until it
    // stops changing. The loop is bounded, and every pass re-applies the byte cap.
    let mut out = truncate_to_limit(&current);
    for _ in 0..MAX_PASSES {
        let next = truncate_to_limit(&apply_all(&out));
        if next == out {
            break;
        }
        out = next;
    }
    // Fail closed: whatever the bounded loops left behind is never returned. If one more
    // application of every stage would still change the text, the text is not a fixed point, so
    // the whole string is replaced by the marker and `contains_secret_like` is guaranteed false.
    if contains_secret_like(&out) {
        return REDACTED.to_string();
    }
    out
}

/// Returns a redacted deep copy of `value`.
///
/// - Objects: any key for which [`is_sensitive_key`] holds has its **whole** value replaced by
///   the string [`REDACTED`], whatever its type; other values recurse.
/// - Arrays: every element recurses.
/// - Strings: passed through [`redact_text`].
/// - Numbers, booleans and null: unchanged.
///
/// Recursion is bounded (depth 32); anything deeper is replaced by [`REDACTED`], so a hostile
/// or accidentally cyclic payload cannot exhaust the stack.
pub fn redact_value(value: &Value) -> Value {
    redact_at(value, 0)
}

/// Depth-bounded worker for [`redact_value`].
fn redact_at(value: &Value, depth: usize) -> Value {
    if depth >= MAX_DEPTH {
        return Value::String(REDACTED.to_string());
    }
    match value {
        Value::Object(entries) => {
            let mut out = Map::new();
            for (key, entry) in entries {
                let replaced = if is_sensitive_key(key) {
                    Value::String(REDACTED.to_string())
                } else {
                    redact_at(entry, depth.saturating_add(1))
                };
                out.insert(key.clone(), replaced);
            }
            Value::Object(out)
        }
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_at(item, depth.saturating_add(1)))
                .collect(),
        ),
        Value::String(text) => Value::String(redact_text(text)),
        other => other.clone(),
    }
}

/// Returns `true` when any secret or IP-address pattern still matches `text`.
///
/// This runs the same patterns as [`redact_text`] without rewriting anything, and is the
/// exporter's fail-closed self-check. Because [`redact_text`] guarantees a fixed point, the
/// detector is quiet on everything the redactor produced; it exists to catch a string that
/// reached the exporter without going through the redactor at all.
pub fn contains_secret_like(text: &str) -> bool {
    apply_all(text) != text
}

/// Returns the stable, human-readable list of what the redactor scrubs.
///
/// The order matches the application order documented on [`redact_text`]. The list is embedded
/// in the bundle's redaction report so a reader can see exactly which rules were applied.
pub fn redaction_patterns() -> &'static [&'static str] {
    &PATTERN_DESCRIPTIONS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A synthetic JWT: three base64url segments, the first one starting with `eyJ`.
    fn synthetic_jwt() -> String {
        format!(
            "eyJ{}.eyJ{}.{}",
            "a".repeat(20),
            "b".repeat(20),
            "c1".repeat(20)
        )
    }

    /// A synthetic PEM private key block.
    fn synthetic_pem() -> String {
        format!(
            "-----BEGIN RSA PRIVATE KEY-----\n{}\n-----END RSA PRIVATE KEY-----",
            "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu"
        )
    }

    /// A synthetic mixed-case, digit-bearing blob of `len` characters.
    fn synthetic_blob(len: usize) -> String {
        "aB3".repeat(len / 3 + 1).chars().take(len).collect()
    }

    #[test]
    fn sensitive_keys_match_case_insensitively() {
        for key in [
            "password",
            "PassWord",
            "passwd",
            "passphrase",
            "secret",
            "TOKEN",
            "api_key",
            "apikey",
            "api-key",
            "Authorization",
            "auth",
            "credential",
            "cookie",
            "session",
            "private_key",
            "bearer",
            "refresh",
            "access",
            "client_secret",
            "vault",
            "pin",
            "otp",
            "totp",
            "signature",
            "seed",
            "mnemonic",
        ] {
            assert!(is_sensitive_key(key), "{key} should be sensitive");
        }
    }

    #[test]
    fn sensitive_keys_match_as_substrings() {
        assert!(is_sensitive_key("my_api_key_v2"));
        assert!(is_sensitive_key("refresh_token_expires"));
        assert!(is_sensitive_key("X-Auth-Header"));
        assert!(is_sensitive_key("oauth2_client_secret"));
    }

    #[test]
    fn every_multi_word_fragment_matches_all_four_spellings() {
        // snake_case, concatenated lowercase, camelCase and kebab-case, plus a shouted variant.
        for spellings in [
            ["api_key", "apikey", "apiKey", "api-key", "API_KEY"],
            ["private_key", "privatekey", "privateKey", "private-key", "PRIVATE_KEY"],
            [
                "client_secret",
                "clientsecret",
                "clientSecret",
                "client-secret",
                "CLIENT_SECRET",
            ],
            ["session_id", "sessionid", "sessionId", "session-id", "SESSION_ID"],
            [
                "access_token",
                "accesstoken",
                "accessToken",
                "access-token",
                "ACCESS_TOKEN",
            ],
            [
                "refresh_token",
                "refreshtoken",
                "refreshToken",
                "refresh-token",
                "REFRESH_TOKEN",
            ],
            [
                "encryption_key",
                "encryptionkey",
                "encryptionKey",
                "encryption-key",
                "ENCRYPTION_KEY",
            ],
            [
                "network_key",
                "networkkey",
                "networkKey",
                "network-key",
                "NETWORK_KEY",
            ],
            [
                "license_key",
                "licensekey",
                "licenseKey",
                "license-key",
                "LICENSE_KEY",
            ],
        ] {
            for key in spellings {
                assert!(is_sensitive_key(key), "{key} should be sensitive");
            }
        }
    }

    #[test]
    fn network_and_encryption_key_fragments_are_sensitive() {
        for key in [
            "key",
            "KEY",
            "keys",
            "psk",
            "PSK",
            "pre_shared_key",
            "pwd",
            "pass",
            "passcode",
            "passCode",
            "dsk",
            "license",
            "licenseKey",
        ] {
            assert!(is_sensitive_key(key), "{key} should be sensitive");
        }
    }

    #[test]
    fn key_fragment_assignments_are_scrubbed() {
        assert_eq!(redact_text("encryption_key=abc123"), "encryption_key=[redacted]");
        assert_eq!(redact_text("network_key=0102030405"), "network_key=[redacted]");
        assert_eq!(redact_text("psk=hunter2"), "psk=[redacted]");
        assert_eq!(redact_text("pwd=hunter2"), "pwd=[redacted]");
        assert_eq!(redact_text("passcode=123456"), "passcode=[redacted]");
        assert_eq!(redact_text("key=hunter2"), "key=[redacted]");
        assert_eq!(redact_text("dsk=abc"), "dsk=[redacted]");
        assert_eq!(redact_text("license=abc"), "license=[redacted]");
        // A hex network key under a sensitive name is caught even though a bare hex digest is not.
        let hex_key = "0102030405060708090a0b0c0d0e0f10";
        let out = redact_text(&format!("network_key: {hex_key}"));
        assert_eq!(out, "network_key: [redacted]");
        assert!(!out.contains(hex_key), "{out}");
        assert!(contains_secret_like(&format!("network_key: {hex_key}")));
    }

    #[test]
    fn key_fragment_values_are_replaced_wholesale() {
        let value = serde_json::json!({
            "encryption_key": { "nested": "abc" },
            "network_key": [1, 2, 3],
            "psk": 1234,
            "pwd": "abc",
            "passcode": true,
            "dsk": null,
            "license": "abc",
            "subject_path": "/test/thing-a",
        });
        let redacted = redact_value(&value);
        for key in [
            "encryption_key",
            "network_key",
            "psk",
            "pwd",
            "passcode",
            "dsk",
            "license",
        ] {
            assert_eq!(redacted[key], serde_json::json!(REDACTED), "{key}");
        }
        assert_eq!(redacted["subject_path"], serde_json::json!("/test/thing-a"));
    }

    #[test]
    fn a_bare_hex_digest_is_still_left_alone() {
        // Documented limitation: a hex secret is only caught under a sensitive key or as a
        // sensitive assignment, because a bare lowercase digest is legitimate metadata.
        let digest = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(redact_text(digest), digest);
        assert!(!contains_secret_like(digest));
    }

    #[test]
    fn conservative_over_matching_is_kept() {
        // Over-matching fails safe and is documented behaviour, not a bug.
        assert!(is_sensitive_key("author"));
        assert!(is_sensitive_key("authority"));
        assert!(is_sensitive_key("authorization_header"));
        // The bare `key` and `pass` fragments over-match on purpose.
        assert!(is_sensitive_key("keys"));
        assert!(is_sensitive_key("monkey"));
        assert!(is_sensitive_key("passenger"));
    }

    #[test]
    fn private_key_spellings_are_scrubbed_as_assignments() {
        assert_eq!(redact_text("privateKey=abc123"), "privateKey=[redacted]");
        assert_eq!(redact_text("private-key=abc123"), "private-key=[redacted]");
        assert_eq!(redact_text("privatekey=abc123"), "privatekey=[redacted]");
        assert_eq!(redact_text("private_key=abc123"), "private_key=[redacted]");
        assert_eq!(
            redact_text("?privateKey=abc123&page=2"),
            "?privateKey=[redacted]&page=2"
        );
        assert_eq!(
            redact_text(r#"{"privateKey": "abc123", "state": "online"}"#),
            r#"{"privateKey": "[redacted]", "state": "online"}"#
        );
        assert!(contains_secret_like("privateKey=abc123"));
        assert!(contains_secret_like("private-key=abc123"));
        assert!(!contains_secret_like("privateKey=[redacted]"));
        assert!(!contains_secret_like("private-key=[redacted]"));
    }

    #[test]
    fn private_key_spellings_lose_their_whole_value() {
        let value = serde_json::json!({
            "privateKey": { "nested": "abc" },
            "private-key": [1, 2, 3],
            "privatekey": 1234,
            "private_key": "abc",
            "subject_path": "/test/thing-a",
        });
        let redacted = redact_value(&value);
        assert_eq!(redacted["privateKey"], serde_json::json!(REDACTED));
        assert_eq!(redacted["private-key"], serde_json::json!(REDACTED));
        assert_eq!(redacted["privatekey"], serde_json::json!(REDACTED));
        assert_eq!(redacted["private_key"], serde_json::json!(REDACTED));
        assert_eq!(redacted["subject_path"], serde_json::json!("/test/thing-a"));
    }

    #[test]
    fn ordinary_metadata_keys_are_not_sensitive() {
        for key in [
            "subject_path",
            "subject_thing_id",
            "state",
            "last_seen",
            "first_seen",
            "missed_intervals",
            "observed_events",
            "last_schema",
            "schema",
            "path",
            "generated_at",
            "evaluated_at",
            "bundle_version",
            "adapter",
            "adapter_version",
            "policy",
            "online",
            "stale",
            "offline",
            "uptime_ms",
            "distinct_paths",
            "distinct_schemas",
            "tracked_subjects",
            "patterns",
            "redacted_fields",
            "truncated_strings",
        ] {
            assert!(!is_sensitive_key(key), "{key} should not be sensitive");
        }
    }

    #[test]
    fn empty_key_is_not_sensitive() {
        assert!(!is_sensitive_key(""));
    }

    #[test]
    fn pem_blocks_are_removed_whole() {
        let pem = synthetic_pem();
        assert_eq!(redact_text(&pem), REDACTED);
        assert!(!contains_secret_like(&redact_text(&pem)));
    }

    #[test]
    fn unterminated_pem_headers_are_removed() {
        let open = format!("-----BEGIN PRIVATE KEY-----\n{}", "QUJD".repeat(20));
        let out = redact_text(&open);
        assert_eq!(out, REDACTED);
    }

    #[test]
    fn authorization_schemes_are_removed() {
        let bearer = format!("Authorization: Bearer {}", synthetic_blob(40));
        let out = redact_text(&bearer);
        assert!(!out.contains(&synthetic_blob(40)), "{out}");
        assert!(out.contains(REDACTED));

        let basic = format!("Basic {}", "dXNlcjpwYXNzd29yZA==");
        let out = redact_text(&basic);
        assert!(!out.contains("dXNlcjpwYXNzd29yZA=="), "{out}");
        assert!(out.contains(REDACTED));
    }

    #[test]
    fn prose_mentioning_a_scheme_is_kept() {
        // "Bearer" followed by a short word is not a credential.
        assert_eq!(redact_text("the bearer of bad news"), "the bearer of bad news");
    }

    #[test]
    fn json_web_tokens_are_removed() {
        let jwt = synthetic_jwt();
        let out = redact_text(&format!("token is {jwt} here"));
        assert!(!out.contains(&jwt), "{out}");
        assert!(!contains_secret_like(&out));
    }

    #[test]
    fn well_known_api_key_prefixes_are_removed() {
        let samples = [
            format!("sk-{}", synthetic_blob(40)),
            format!("ghp_{}", "a1B2c3D4".repeat(5)),
            format!("gho_{}", "a1B2c3D4".repeat(5)),
            format!("github_pat_{}", "a1B2c3D4".repeat(5)),
            format!("xoxb-{}", "1234567890abcdef".repeat(2)),
            format!("xoxp-{}", "1234567890abcdef".repeat(2)),
            format!("xoxa-{}", "1234567890abcdef".repeat(2)),
            format!("xoxr-{}", "1234567890abcdef".repeat(2)),
            "AKIAIOSFODNN7EXAMPLE".to_string(),
            format!("AIza{}", "a1B2c3D4".repeat(4)),
        ];
        for sample in samples {
            let out = redact_text(&format!("value={sample} end"));
            assert!(!out.contains(&sample), "{sample} survived as {out}");
        }
    }

    #[test]
    fn url_userinfo_is_removed_but_the_scheme_is_kept() {
        let out = redact_text("https://user:pass@example.test/path");
        assert_eq!(out, "https://[redacted]@example.test/path");

        let out = redact_text("https://ghp_abcdefghijklmnop@example.test/x");
        assert!(!out.contains("ghp_abcdefghijklmnop"), "{out}");
    }

    #[test]
    fn sensitive_assignments_are_removed_and_others_are_kept() {
        assert_eq!(redact_text("?token=abc123&page=2"), "?token=[redacted]&page=2");
        assert_eq!(redact_text("password: hunter2"), "password: [redacted]");
        assert_eq!(redact_text("?page=2&limit=10"), "?page=2&limit=10");
        assert_eq!(redact_text("api_key=abc"), "api_key=[redacted]");
    }

    #[test]
    fn quoted_sensitive_assignments_stay_well_formed() {
        let input = r#"{"password": "hunter2", "state": "online"}"#;
        let out = redact_text(input);
        assert_eq!(out, r#"{"password": "[redacted]", "state": "online"}"#);
    }

    #[test]
    fn a_quoted_value_keeps_its_delimiters_inside_the_quotes() {
        let input = r#"{"password": "abc:def;ghi"}"#;
        let out = redact_text(input);
        assert_eq!(out, r#"{"password": "[redacted]"}"#);
        assert!(!out.contains("def"), "{out}");
        assert!(!contains_secret_like(&out), "{out}");
    }

    #[test]
    fn an_unquoted_value_runs_to_the_end_of_the_line() {
        assert_eq!(redact_text("password=abc,def"), "password=[redacted]");
        assert_eq!(redact_text("password=abc;def"), "password=[redacted]");
        assert_eq!(
            redact_text("token=123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11"),
            "token=[redacted]"
        );
        // A value that opens with a delimiter is not empty: the token behind it is the value.
        assert_eq!(redact_text("password=(hunter2)"), "password=([redacted]");
        assert_eq!(redact_text("token=\"\"hunter2"), "token=\"\"[redacted]");
        // Only the first line is affected.
        assert_eq!(
            redact_text("password=abc\nstate=online"),
            "password=[redacted]\nstate=online"
        );
    }

    #[test]
    fn a_query_parameter_stops_at_the_next_ampersand() {
        assert_eq!(redact_text("?token=abc&page=2"), "?token=[redacted]&page=2");
        assert_eq!(
            redact_text("?page=2&token=abc&limit=10"),
            "?page=2&token=[redacted]&limit=10"
        );
    }

    #[test]
    fn an_already_redacted_value_is_never_redacted_again() {
        for input in [
            "token=[redacted]",
            "token=([redacted]",
            "token=[redacted]]",
            "token=[redacted][redacted]",
        ] {
            assert_eq!(redact_text(input), input, "{input}");
            assert!(!contains_secret_like(input), "{input}");
        }
        // A marker with real text next to it is not treated as redacted.
        assert_eq!(redact_text("token=[redacted]hunter2"), "token=[[redacted]");
    }

    #[test]
    fn already_redacted_assignments_are_left_alone() {
        let input = r#"{"password": "[redacted]"}"#;
        assert_eq!(redact_text(input), input);
        assert!(!contains_secret_like(input));
    }

    #[test]
    fn ipv4_quads_are_removed() {
        assert_eq!(redact_text("host 192.0.2.10 port"), "host [redacted] port");
        assert_eq!(redact_text("198.51.100.7"), REDACTED);
        // A trailing sentence dot must not hide the address.
        assert_eq!(redact_text("at 203.0.113.5."), "at [redacted].");
    }

    #[test]
    fn non_addresses_with_dots_are_kept() {
        assert_eq!(redact_text("0.1.0"), "0.1.0");
        assert_eq!(redact_text("1.2.3"), "1.2.3");
        assert_eq!(redact_text("300.1.2.3"), "300.1.2.3");
        assert_eq!(redact_text("device.health@1"), "device.health@1");
        assert_eq!(redact_text("sensor.reading@1"), "sensor.reading@1");
    }

    #[test]
    fn an_address_behind_an_out_of_range_group_is_still_removed() {
        assert_eq!(redact_text("300.192.0.2.20"), "300.[redacted]");
        assert_eq!(redact_text("v1.300.198.51.100.7"), "v1.300.[redacted]");
        for sample in ["300.192.0.2.20", "v1.300.198.51.100.7"] {
            let out = redact_text(sample);
            assert!(!contains_secret_like(&out), "{sample} -> {out}");
            assert_eq!(redact_text(&out), out, "{sample} -> {out}");
        }
    }

    #[test]
    fn ipv6_addresses_are_removed() {
        for sample in [
            "2001:db8::1",
            "::1",
            "fe80::1",
            "2001:db8::8a2e:370:7334",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
        ] {
            let out = redact_text(&format!("addr {sample} end"));
            assert!(!out.contains(sample), "{sample} survived as {out}");
        }
    }

    #[test]
    fn wall_clock_times_and_timestamps_are_kept() {
        assert_eq!(redact_text("21:40:00"), "21:40:00");
        assert_eq!(redact_text("1:2:3:4:5"), "1:2:3:4:5");
        assert_eq!(
            redact_text("2026-12-01T12:34:56.123456789Z"),
            "2026-12-01T12:34:56.123456789Z"
        );
        assert_eq!(
            redact_text("2026-12-01T12:34:56.123456789+00:00"),
            "2026-12-01T12:34:56.123456789+00:00"
        );
    }

    #[test]
    fn six_colon_groups_are_treated_as_an_address() {
        assert_eq!(redact_text("1:2:3:4:5:6"), REDACTED);
    }

    #[test]
    fn an_address_glued_to_leading_hex_digits_is_still_removed() {
        let sample = "face2001:db8:1:2:3:4:5:6";
        let out = redact_text(&format!("addr {sample} end"));
        assert_eq!(out, "addr [redacted] end");
        assert!(!out.contains("2001:db8"), "{out}");
        assert!(!contains_secret_like(&out), "{out}");
        assert_eq!(redact_text(&out), out);
    }

    #[test]
    fn high_entropy_blobs_are_removed() {
        let blob = synthetic_blob(48);
        assert_eq!(redact_text(&blob), REDACTED);
        assert_eq!(redact_text(&format!("prefix {blob} suffix")), "prefix [redacted] suffix");
    }

    #[test]
    fn a_long_mixed_case_path_is_redacted_segment_by_segment() {
        // `/` is not part of the blob alphabet, so only the blob segment is replaced and the
        // surrounding path survives instead of the whole path collapsing into one marker.
        let path = "/test/thing-a/aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5aB3/thing-b";
        let out = redact_text(path);
        assert_eq!(out, "/test/thing-a/[redacted]/thing-b");
        assert!(!contains_secret_like(&out), "{out}");
        assert_eq!(redact_text(&out), out);
    }

    #[test]
    fn adjacent_access_key_ids_are_all_redacted() {
        // A word-boundary anchored pattern with a fixed-length tail only sees one adjacent match
        // per pass; the stage repeats until it is stable, so no residue is left behind.
        for count in [17usize, 20, 32, 64] {
            let text = "AKIAIOSFODNN7EXAMPLE".repeat(count);
            let out = redact_text(&text);
            assert!(!out.contains("AKIA"), "{count} ids left residue: {out}");
            assert!(!contains_secret_like(&out), "{count} ids: {out}");
            assert_eq!(redact_text(&out), out, "{count} ids");
            assert!(out.len() <= MAX_STRING_BYTES, "{count} ids");
        }
    }

    #[test]
    fn a_hand_built_hostile_corpus_always_ends_clean() {
        let corpus = [
            "AKIAIOSFODNN7EXAMPLE".repeat(33),
            "AKIA".repeat(64),
            "token=[redacted]hunter2".to_string(),
            "password=(abc,def)".to_string(),
            "{\"password\": \"abc:def;ghi\"}".to_string(),
            "300.192.0.2.20 and v1.300.198.51.100.7".to_string(),
            "face2001:db8:1:2:3:4:5:6".to_string(),
            "/test/thing-a/aB3cD4eF5gH6iJ7kL8mN9oP0qR1sT2uV3wX4yZ5aB3/thing-b".to_string(),
            format!("{}{}{}", "a".repeat(450), synthetic_blob(120), "b".repeat(400)),
        ];
        for text in &corpus {
            let out = redact_text(text);
            assert!(out.len() <= MAX_STRING_BYTES, "{text:?}");
            assert!(
                !contains_secret_like(&out),
                "secret-like content survived: {text:?} -> {out:?}"
            );
            assert_eq!(redact_text(&out), out, "{text:?} is not idempotent");
        }
    }

    #[test]
    fn low_entropy_or_short_runs_are_kept() {
        let short = synthetic_blob(39);
        assert_eq!(redact_text(&short), short);
        let lowercase = "abcdefghij".repeat(6);
        assert_eq!(redact_text(&lowercase), lowercase);
        let words = "the quick brown fox jumps over the lazy dog again and again";
        assert_eq!(redact_text(words), words);
    }

    #[test]
    fn thing_ids_and_paths_survive_untouched() {
        for sample in [
            "/test/thing-a",
            "/test/thing-b/sensor",
            "0192f3a4-1234-7abc-8def-0123456789ab#1",
            "totem-adapter-diagnostics",
            "0.1.0",
        ] {
            assert_eq!(redact_text(sample), sample);
        }
    }

    #[test]
    fn long_strings_are_truncated_with_a_marker() {
        let long = "a".repeat(2_000);
        let out = redact_text(&long);
        assert!(out.len() <= MAX_STRING_BYTES, "{}", out.len());
        assert!(out.ends_with("[truncated]"), "{out}");
    }

    #[test]
    fn truncation_is_char_safe() {
        let wide = "é".repeat(1_000);
        let out = redact_text(&wide);
        assert!(out.len() <= MAX_STRING_BYTES, "{}", out.len());
        assert!(out.ends_with("[truncated]"));
        assert!(out.chars().all(|c| c == 'é' || "[truncated]".contains(c)));
    }

    #[test]
    fn truncation_never_leaves_a_secret_behind() {
        let mut hostile = "a".repeat(450);
        hostile.push_str(&synthetic_blob(120));
        hostile.push_str(&"b".repeat(400));
        let out = redact_text(&hostile);
        assert!(out.len() <= MAX_STRING_BYTES);
        assert!(!contains_secret_like(&out), "{out}");
    }

    #[test]
    fn redaction_is_idempotent() {
        let inputs = [
            synthetic_pem(),
            synthetic_jwt(),
            format!("Bearer {}", synthetic_blob(40)),
            "https://user:pass@example.test/x".to_string(),
            "?token=abc&x=1".to_string(),
            "2001:db8::1 and 192.0.2.10".to_string(),
            "/test/thing-a".to_string(),
            String::new(),
        ];
        for input in inputs {
            let once = redact_text(&input);
            assert_eq!(redact_text(&once), once, "{input}");
            assert!(!contains_secret_like(&once), "{input} -> {once}");
        }
    }

    #[test]
    fn empty_and_plain_input_is_unchanged() {
        assert_eq!(redact_text(""), "");
        assert!(!contains_secret_like(""));
        assert!(!contains_secret_like("nothing to see here"));
    }

    #[test]
    fn the_self_check_detects_every_stage() {
        let samples = [
            synthetic_pem(),
            format!("Bearer {}", synthetic_blob(40)),
            synthetic_jwt(),
            format!("sk-{}", synthetic_blob(40)),
            "https://user:pass@example.test/x".to_string(),
            "token=abc".to_string(),
            "192.0.2.10".to_string(),
            "2001:db8::1".to_string(),
            synthetic_blob(48),
        ];
        for sample in samples {
            assert!(contains_secret_like(&sample), "{sample}");
            let redacted = redact_text(&sample);
            assert!(!contains_secret_like(&redacted), "{sample} -> {redacted}");
        }
    }

    #[test]
    fn the_self_check_passes_on_a_realistic_bundle() {
        let bundle = r#"{
  "bundle_version": 1,
  "generated_at": "2026-12-01T12:34:56.123456789Z",
  "adapter": "totem-adapter-diagnostics",
  "adapter_version": "0.1.0",
  "policy": {
    "stale_after_ms": 300000,
    "offline_after_ms": 1800000,
    "expected_interval_ms": null,
    "max_tracked": 4096
  },
  "system": {
    "state": "online",
    "tracked_subjects": 1,
    "online": 1,
    "stale": 0,
    "offline": 0,
    "observed_events": 42,
    "uptime_ms": 123456,
    "evaluated_at": "2026-12-01T12:34:56Z"
  },
  "bus": {
    "observed_events": 42,
    "observed_facts": 40,
    "distinct_paths": 3,
    "distinct_schemas": 2,
    "first_seen": "2026-12-01T12:00:00Z",
    "last_seen": "2026-12-01T12:34:56Z"
  },
  "subjects": [
    {
      "subject_path": "/test/thing-a",
      "subject_thing_id": "0192f3a4-1234-7abc-8def-0123456789ab#1",
      "state": "online",
      "last_seen": "2026-12-01T12:34:00Z",
      "missed_intervals": 0,
      "observed_events": 7,
      "last_schema": "sensor.reading@1"
    }
  ],
  "redaction": {
    "policy_version": 1,
    "patterns": [
      "PEM private key blocks"
    ],
    "redacted_fields": 0,
    "truncated_strings": 0
  }
}"#;
        assert!(!contains_secret_like(bundle), "{bundle}");
    }

    #[test]
    fn the_self_check_catches_a_secret_inside_serialized_json() {
        let dirty = r#"{"subject_path": "/test/thing-a", "note": "token=abc123"}"#;
        assert!(contains_secret_like(dirty));
        let dirty_ip = r#"{"subject_path": "/test/thing-a", "host": "192.0.2.10"}"#;
        assert!(contains_secret_like(dirty_ip));
    }

    #[test]
    fn the_pattern_list_is_stable_and_self_clean() {
        let patterns = redaction_patterns();
        assert_eq!(patterns.len(), STAGE_COUNT);
        assert_eq!(patterns, redaction_patterns());
        for pattern in patterns {
            assert!(!pattern.is_empty());
            assert!(!contains_secret_like(pattern), "{pattern}");
            assert_eq!(redact_text(pattern), *pattern);
        }
    }

    #[test]
    fn redact_value_replaces_sensitive_keys_whatever_the_type() {
        let value = serde_json::json!({
            "password": 1234,
            "token": { "nested": "abc" },
            "cookie": [1, 2, 3],
            "subject_path": "/test/thing-a",
            "count": 7,
            "flag": true,
            "nothing": null,
        });
        let redacted = redact_value(&value);
        assert_eq!(redacted["password"], serde_json::json!(REDACTED));
        assert_eq!(redacted["token"], serde_json::json!(REDACTED));
        assert_eq!(redacted["cookie"], serde_json::json!(REDACTED));
        assert_eq!(redacted["subject_path"], serde_json::json!("/test/thing-a"));
        assert_eq!(redacted["count"], serde_json::json!(7));
        assert_eq!(redacted["flag"], serde_json::json!(true));
        assert_eq!(redacted["nothing"], serde_json::Value::Null);
    }

    #[test]
    fn redact_value_recurses_into_arrays_and_strings() {
        let value = serde_json::json!({
            "rows": [
                { "host": "192.0.2.10" },
                { "host": "198.51.100.7" },
                "2001:db8::1",
                12,
            ],
        });
        let redacted = redact_value(&value);
        let rows = redacted["rows"].as_array().cloned().unwrap_or_default();
        assert_eq!(rows.len(), 4);
        assert_eq!(rows[0]["host"], serde_json::json!(REDACTED));
        assert_eq!(rows[1]["host"], serde_json::json!(REDACTED));
        assert_eq!(rows[2], serde_json::json!(REDACTED));
        assert_eq!(rows[3], serde_json::json!(12));
    }

    #[test]
    fn redact_value_does_not_mutate_its_input() {
        let value = serde_json::json!({ "token": "abc", "state": "online" });
        let before = value.clone();
        let _ = redact_value(&value);
        assert_eq!(value, before);
    }

    #[test]
    fn redact_value_is_deterministic() {
        let value = serde_json::json!({
            "b": { "z": "192.0.2.10", "a": "x" },
            "a": [1, 2, { "k": "2001:db8::1" }],
        });
        assert_eq!(redact_value(&value), redact_value(&value));
    }

    #[test]
    fn redact_value_bounds_recursion() {
        let mut value = serde_json::Value::String("leaf".to_string());
        for _ in 0..200 {
            value = serde_json::Value::Array(vec![value]);
        }
        let redacted = redact_value(&value);
        let mut cursor = &redacted;
        let mut depth = 0usize;
        while let serde_json::Value::Array(items) = cursor {
            let Some(first) = items.first() else {
                break;
            };
            cursor = first;
            depth = depth.saturating_add(1);
        }
        assert!(depth <= MAX_DEPTH, "depth {depth}");
        assert_eq!(*cursor, serde_json::json!(REDACTED));
    }

    #[test]
    fn redact_value_leaves_scalars_alone() {
        assert_eq!(redact_value(&serde_json::json!(5)), serde_json::json!(5));
        assert_eq!(redact_value(&serde_json::json!(true)), serde_json::json!(true));
        assert_eq!(
            redact_value(&serde_json::Value::Null),
            serde_json::Value::Null
        );
    }

    /// Deterministic pseudo-random generator, so the fuzz test never varies between runs.
    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self) -> u32 {
            self.0 = self
                .0
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (self.0 >> 33) as u32
        }
    }

    #[test]
    fn hostile_random_input_never_panics_and_ends_clean() {
        let pool = [
            "a", "B", "3", "-", "_", "/", "+", "=", ":", ".", "@", "?", "&", "\"", "'", "[", "]",
            "{", "}", "(", ")", " ", "\n", "\t", "\u{0}", "é", "🦀", "::", "1.2.3.4", "sk-",
            "eyJ", "-----BEGIN", "PRIVATE KEY-----", "bearer ", "token=", "password:", "2001:db8:",
        ];
        let mut rng = Lcg(0x5eed_1234_abcd_ef01);
        for _ in 0..400 {
            let len = (rng.next() % 120) as usize;
            let mut text = String::new();
            for _ in 0..len {
                let index = (rng.next() as usize) % pool.len();
                text.push_str(pool[index]);
            }
            let out = redact_text(&text);
            assert!(out.len() <= MAX_STRING_BYTES, "{text:?}");
            assert!(!contains_secret_like(&out), "{text:?} -> {out:?}");
            assert_eq!(redact_text(&out), out, "{text:?}");
            // `redact_value` on a string is exactly `redact_text`; it must never panic.
            let value = serde_json::Value::String(text.clone());
            assert_eq!(
                redact_value(&value),
                serde_json::Value::String(out.clone()),
                "{text:?}"
            );
        }
    }

    #[test]
    fn deeply_nested_and_huge_input_is_bounded() {
        let huge = "x".repeat(200_000);
        let out = redact_text(&huge);
        assert!(out.len() <= MAX_STRING_BYTES);
        assert!(out.ends_with("[truncated]"));
    }
}


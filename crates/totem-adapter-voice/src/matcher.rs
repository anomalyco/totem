//! Fast offline intent matcher: a pure, deterministic grammar that turns one spoken
//! transcript into one action on one target, with no I/O, no model and no async runtime.
//!
//! # Why it exists
//!
//! Almost every voice command in a home is a short, fully determined phrase: "turn off
//! kitchen lights", "set bedroom to 50%", "is garage open?". Resolving those through an
//! LLM would add hundreds of milliseconds and an unnecessary untrusted hop to the safety
//! story. This module resolves them in microseconds from a configured table of targets
//! and spoken aliases, and deliberately returns `Ok(None)` for everything it cannot
//! resolve *unambiguously*, so the caller can fall back to the guarded agent path
//! ([`crate::guard`]) instead of this module ever guessing.
//!
//! # Grammar
//!
//! 1. **Normalise** ([`IntentMatcher::normalize`]): lowercase, trim, collapse every run of
//!    whitespace to one space, then strip trailing `.`, `!`, `?` and surrounding quotes
//!    (repeatedly, so `"is garage open?"` becomes `is garage open`). Control characters,
//!    empty input, input that normalises to nothing and input longer than
//!    [`MAX_UTTERANCE_CHARS`] are rejected with [`VoiceError::InvalidPayload`]; nothing is
//!    ever silently truncated.
//! 2. **Tokenise**: split the normalised text on single spaces. More than [`MAX_TOKENS`]
//!    tokens is rejected with [`VoiceError::InvalidPayload`].
//! 3. **Resolve the alias**: an alias matches when its normalised token sequence appears as
//!    a *contiguous* subsequence of the utterance tokens. The **longest** matching alias
//!    wins. If two different targets match with the same length the result is `Ok(None)`:
//!    ambiguous, so fall back rather than guess.
//! 4. **Parse the verb**: the winning alias span is collapsed to a single `Alias` element
//!    and the whole utterance must then match one of the patterns below exactly. Patterns
//!    are tried in the order listed; the first one that matches *and* is valid for the
//!    target's [`TargetKind`] wins. A pattern that is not valid for the kind is never
//!    emitted, so a lock target can never receive a cover command.
//!
//! | # | Family | Patterns (alias written `<a>`) | Action | Valid for |
//! | --- | --- | --- | --- | --- |
//! | 1 | Brightness | `set\|dim\|brighten <a> to <N>[%\|percent]`, `set <a> to <N> percent`, `<a> to <N> percent` | [`IntentAction::Brightness`] with `level = N / 100` | [`TargetKind::Brightness`] only |
//! | 2 | Switch | `turn\|switch <a> on\|off`, `turn\|switch on\|off <a>`, `<a> on\|off` | [`IntentAction::Switch`] | [`TargetKind::Switch`], [`TargetKind::Brightness`] |
//! | 3 | Cover | `open <a>`, `close <a>`, `stop <a>` | [`IntentAction::Cover`] | [`TargetKind::Cover`] only |
//! | 4 | Lock | `lock <a>`, `unlock <a>` | [`IntentAction::Lock`] | [`TargetKind::Lock`] only |
//! | 5 | Query | `is\|are <a> <q>`, `<a> <q>` | [`IntentAction::Query`] | see below |
//!
//! `<N>` must be one to three ASCII digits with a value of `0..=100`; a non-integer
//! (`fifty`, `50.5`), a negative number, a value above 100 or a missing value yields
//! `Ok(None)`. `<q>` is one of `open`, `closed`, `on`, `off`, `locked`, `unlocked`, and is
//! accepted for [`TargetKind::Cover`] (`open`/`closed`), [`TargetKind::Lock`]
//! (`locked`/`unlocked`), [`TargetKind::Switch`] and [`TargetKind::Brightness`]
//! (`on`/`off`) and [`TargetKind::State`] (all six).
//!
//! Worked examples, with the alias of each target shown in brackets:
//!
//! ```text
//! "turn off kitchen lights"  [kitchen lights, Switch]     -> Switch { on: false }
//! "set bedroom to 50%"       [bedroom, Brightness]        -> Brightness { level: 0.5 }
//! "is garage open?"          [garage, Cover]              -> Query { question: "open" }
//! "dim bedroom to 0%"        [bedroom, Brightness]        -> Brightness { level: 0.0 }
//! "unlock front door"        [front door, Lock]           -> Lock { locked: false }
//!
//! "what is the weather like"                             -> Ok(None)   (no alias)
//! "turn off"                                             -> Ok(None)   (no alias)
//! "set bedroom to fifty percent"                        -> Ok(None)   (non-numeric)
//! "set bedroom to 150%"                                 -> Ok(None)   (above 100)
//! "open kitchen lights"    [kitchen lights, Switch]      -> Ok(None)   (cover on a switch)
//! two targets both matching a two-token alias           -> Ok(None)   (ambiguous)
//! ```
//!
//! # Invariants this module upholds
//!
//! - **Pure and deterministic.** No clock, no I/O, no randomness, no interior mutability
//!   and no global state, so the same utterance and the same target table always produce
//!   the same answer; a test can assert on it without a runtime.
//! - **Bounded.** Every collection and every string is capped by a documented constant
//!   ([`MAX_TARGETS`], [`MAX_ALIASES_PER_TARGET`], [`MAX_ALIAS_LEN`],
//!   [`MAX_UTTERANCE_CHARS`], [`MAX_TOKENS`]), and the scan is `O(tokens * aliases)` over
//!   those caps. No regex engine and no allocation proportional to unbounded input.
//! - **Never guesses.** Ambiguity is always `Ok(None)`, never a coin flip.
//! - **Never exceeds a declared capability.** An action invalid for the resolved target's
//!   [`TargetKind`] is never produced, and every produced action is re-checked with
//!   [`IntentAction::validate`] before it is returned. [`action_allowed_for_kind`] is public so
//!   a caller handling an action from another source can apply the same restriction.
//! - **Untrusted text is validated before use.** A transcript is untrusted input: it is
//!   length-capped, control-character-free and only ever compared against ASCII keywords
//!   and aliases that passed [`is_valid_alias_label`], so no non-ASCII character in an
//!   utterance can ever contribute to an action.
//! - **No panics, no `unsafe`, no blocking calls.** Indices come from `.get()`, arithmetic
//!   is saturating, and nothing here waits.

use serde::{Deserialize, Serialize};
use totem_adapter_sdk::totem_core::Path;

use crate::error::{VoiceError, VoiceResult};
use crate::schemas::{is_valid_label, CoverCommand, IntentAction, MAX_UTTERANCE_CHARS};

/// Maximum number of targets one [`IntentMatcher`] may hold.
///
/// Bounds the per-utterance scan (and therefore the latency of the local voice path)
/// and the size of the table an operator can push through configuration.
pub const MAX_TARGETS: usize = 64;

/// Maximum number of spoken aliases one target may carry.
pub const MAX_ALIASES_PER_TARGET: usize = 8;

/// Maximum length, in characters, of one alias after normalisation.
pub const MAX_ALIAS_LEN: usize = 64;

/// Maximum number of tokens in one normalised utterance (and in one alias).
pub const MAX_TOKENS: usize = 32;

/// Capability kind of a matcher target: which action families it can legally receive.
///
/// The kind is the only thing that decides whether a pattern may be emitted for a
/// target, so an operator cannot accidentally let a spoken "open" reach a lock.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    /// On/off actuator: accepts [`IntentAction::Switch`] and `on`/`off` queries.
    Switch,
    /// Dimmable actuator: accepts [`IntentAction::Switch`], [`IntentAction::Brightness`]
    /// and `on`/`off` queries.
    Brightness,
    /// Cover actuator: accepts [`IntentAction::Cover`] and `open`/`closed` queries.
    Cover,
    /// Lock actuator: accepts [`IntentAction::Lock`] and `locked`/`unlocked` queries.
    Lock,
    /// Read-only state target: accepts every query word and no actuation at all.
    State,
}

/// One configured target of the offline matcher: a Totem path, its spoken aliases and the
/// capability kind that decides which actions it may receive.
///
/// Not a bus type: it is configuration, validated at construction and never serialised
/// onto the event stream.
#[derive(Debug, Clone, PartialEq)]
pub struct MatcherTarget {
    /// Absolute Totem path of the thing this target names, e.g. `/home/rooms/kitchen/lights`.
    pub path: String,
    /// Spoken aliases for the target, e.g. `["kitchen lights", "kitchen"]`.
    pub aliases: Vec<String>,
    /// Capability kind gating which action families this target accepts.
    pub kind: TargetKind,
}

impl MatcherTarget {
    /// Builds a target and validates it, so an invalid table can never reach the matcher.
    ///
    /// # Errors
    ///
    /// Returns [`VoiceError::InvalidConfig`] when the path is not a valid Totem path, when
    /// there is not at least one and at most [`MAX_ALIASES_PER_TARGET`] aliases, when an
    /// alias is not a valid label of at most [`MAX_ALIAS_LEN`] characters after
    /// normalisation (see [`is_valid_alias_label`]), or when two aliases of the same target
    /// normalise to the same text.
    pub fn new(path: impl Into<String>, kind: TargetKind, aliases: Vec<String>) -> VoiceResult<Self> {
        let target = Self {
            path: path.into(),
            aliases,
            kind,
        };
        target.validate()?;
        Ok(target)
    }

    /// Validates the path, the alias count and every alias.
    ///
    /// # Errors
    ///
    /// Returns [`VoiceError::InvalidConfig`] for an invalid path, an empty or oversized
    /// alias list, an alias that is not a valid label after normalisation (see
    /// [`is_valid_alias_label`]), or a duplicate alias within this target.
    pub fn validate(&self) -> VoiceResult<()> {
        Path::new(self.path.as_str()).map_err(|err| {
            VoiceError::InvalidConfig(format!("matcher target path is not a valid Totem path: {err}"))
        })?;
        if self.aliases.is_empty() {
            return Err(VoiceError::InvalidConfig(format!(
                "matcher target '{}' needs at least one alias",
                self.path
            )));
        }
        if self.aliases.len() > MAX_ALIASES_PER_TARGET {
            return Err(VoiceError::InvalidConfig(format!(
                "matcher target '{}' has {} aliases, the limit is {MAX_ALIASES_PER_TARGET}",
                self.path,
                self.aliases.len()
            )));
        }
        let mut seen: Vec<String> = Vec::with_capacity(self.aliases.len());
        for alias in &self.aliases {
            let normalized = normalize_bounded(alias, MAX_ALIAS_LEN).map_err(|err| {
                VoiceError::InvalidConfig(format!(
                    "matcher target '{}' has an unusable alias: {err}",
                    self.path
                ))
            })?;
            if !is_valid_alias_label(&normalized) {
                return Err(VoiceError::InvalidConfig(format!(
                    "matcher target '{}' has an alias that is not a valid label",
                    self.path
                )));
            }
            if tokenize(&normalized).is_err() {
                return Err(VoiceError::InvalidConfig(format!(
                    "matcher target '{}' has an alias with more than {MAX_TOKENS} tokens",
                    self.path
                )));
            }
            if seen.contains(&normalized) {
                return Err(VoiceError::InvalidConfig(format!(
                    "matcher target '{}' repeats the alias '{normalized}'",
                    self.path
                )));
            }
            seen.push(normalized);
        }
        Ok(())
    }
}

/// A resolved offline intent: one action on one target, plus the normalised utterance it
/// came from (kept so the caller can log or audit exactly what was understood).
#[derive(Debug, Clone, PartialEq)]
pub struct LocalIntent {
    /// Path of the resolved target, copied from its [`MatcherTarget`].
    pub target_path: String,
    /// Action the grammar produced for that target.
    pub action: IntentAction,
    /// The normalised utterance the action was parsed from.
    pub normalized: String,
}

/// One target with its aliases pre-normalised and pre-tokenised at construction time, so
/// the hot path only compares token slices.
#[derive(Debug, Clone)]
struct CompiledTarget {
    path: String,
    kind: TargetKind,
    aliases: Vec<Vec<String>>,
}

/// Offline intent matcher over a validated, bounded table of targets and aliases.
///
/// Cheap to clone and immutable after construction, so it can be shared across tasks
/// without locking.
#[derive(Debug, Clone)]
pub struct IntentMatcher {
    targets: Vec<CompiledTarget>,
}

impl IntentMatcher {
    /// Compiles a target table.
    ///
    /// # Errors
    ///
    /// Returns [`VoiceError::InvalidConfig`] when there are more than [`MAX_TARGETS`]
    /// targets, when two targets share a path, or when any target fails
    /// [`MatcherTarget::validate`].
    pub fn new(targets: Vec<MatcherTarget>) -> VoiceResult<Self> {
        if targets.len() > MAX_TARGETS {
            return Err(VoiceError::InvalidConfig(format!(
                "matcher was given {} targets, the limit is {MAX_TARGETS}",
                targets.len()
            )));
        }
        let mut compiled: Vec<CompiledTarget> = Vec::with_capacity(targets.len());
        for target in &targets {
            target.validate()?;
            if compiled.iter().any(|other| other.path == target.path) {
                return Err(VoiceError::InvalidConfig(format!(
                    "matcher was given two targets for path '{}'",
                    target.path
                )));
            }
            let mut aliases: Vec<Vec<String>> = Vec::with_capacity(target.aliases.len());
            for alias in &target.aliases {
                let normalized = normalize_bounded(alias, MAX_ALIAS_LEN).map_err(|err| {
                    VoiceError::InvalidConfig(format!(
                        "matcher target '{}' has an unusable alias: {err}",
                        target.path
                    ))
                })?;
                let tokens = tokenize(&normalized).map_err(|err| {
                    VoiceError::InvalidConfig(format!(
                        "matcher target '{}' has an unusable alias: {err}",
                        target.path
                    ))
                })?;
                aliases.push(tokens.into_iter().map(String::from).collect());
            }
            compiled.push(CompiledTarget {
                path: target.path.clone(),
                kind: target.kind,
                aliases,
            });
        }
        Ok(Self { targets: compiled })
    }

    /// Number of compiled targets; never more than [`MAX_TARGETS`].
    pub fn target_count(&self) -> usize {
        self.targets.len()
    }

    /// Lowercases, trims, collapses whitespace, strips trailing `.`, `!`, `?` and
    /// surrounding quotes, and rejects control characters, empty input and anything longer
    /// than [`MAX_UTTERANCE_CHARS`].
    ///
    /// Pure: no allocation beyond the returned string, which is at most
    /// [`MAX_UTTERANCE_CHARS`] characters.
    ///
    /// # Errors
    ///
    /// Returns [`VoiceError::InvalidPayload`] for a control character, for input that is
    /// empty or becomes empty after stripping, and for input over the cap.
    pub fn normalize(text: &str) -> VoiceResult<String> {
        normalize_bounded(text, MAX_UTTERANCE_CHARS)
    }

    /// Resolves an utterance to one action on one target, or `Ok(None)` when nothing
    /// matches unambiguously.
    ///
    /// # Errors
    ///
    /// Returns [`VoiceError::InvalidPayload`] when [`IntentMatcher::normalize`] rejects the
    /// utterance or when it has more than [`MAX_TOKENS`] tokens.
    pub fn match_utterance(&self, text: &str) -> VoiceResult<Option<LocalIntent>> {
        let normalized = Self::normalize(text)?;
        let tokens = tokenize(&normalized)?;

        let mut best_len = 0usize;
        let mut best_idx = 0usize;
        let mut ambiguous = false;
        for (idx, target) in self.targets.iter().enumerate() {
            let mut local_best = 0usize;
            for alias in &target.aliases {
                if alias.len() <= tokens.len() && contains_subslice(&tokens, alias) {
                    local_best = local_best.max(alias.len());
                }
            }
            if local_best == 0 {
                continue;
            }
            if local_best > best_len {
                best_len = local_best;
                best_idx = idx;
                ambiguous = false;
            } else if local_best == best_len {
                ambiguous = true;
            }
        }
        if best_len == 0 || ambiguous {
            return Ok(None);
        }
        let Some(target) = self.targets.get(best_idx) else {
            return Ok(None);
        };

        let mut resolved = None;
        let mut conflict = false;
        for alias in target.aliases.iter().filter(|alias| alias.len() == best_len) {
            for (start, window) in tokens.windows(best_len).enumerate() {
                if !window.iter().zip(alias.iter()).all(|(token, word)| *token == word.as_str()) {
                    continue;
                }
                let Some(elems) = collapse(&tokens, start, best_len) else {
                    continue;
                };
                let Some(pattern) = parse_for_kind(&elems, target.kind) else {
                    continue;
                };
                let same_as_resolved = match resolved.as_ref() {
                    Some(existing) => *existing == pattern,
                    None => false,
                };
                if same_as_resolved {
                    continue;
                }
                if resolved.is_none() {
                    resolved = Some(pattern);
                } else {
                    // Two different readings of one utterance: never guess.
                    conflict = true;
                }
            }
        }
        if conflict {
            return Ok(None);
        }
        let Some(pattern) = resolved else {
            return Ok(None);
        };
        let action = pattern.into_action();
        if action.validate().is_err() {
            // Defence in depth: every value this grammar produces comes from a closed set, so
            // this can only fire if the action schema tightens. Fall back rather than emit an
            // action the schema would reject.
            return Ok(None);
        }
        Ok(Some(LocalIntent {
            target_path: target.path.clone(),
            action,
            normalized,
        }))
    }
}

/// Returns `true` when `value` is an acceptable spoken alias.
///
/// [`is_valid_label`] is the allowlist. The apostrophe is accepted in addition, because the
/// intent adapter's own alias allowlist permits it ("spare room's lamp") and its
/// `matcher_target()` projection promises that anything the adapter validated reaches this
/// matcher unchanged. Everything else stays exactly as strict as [`is_valid_label`]: ASCII
/// only, at most [`MAX_ALIAS_LEN`] characters, at least one alphanumeric, and no control
/// character (already rejected during normalisation).
fn is_valid_alias_label(value: &str) -> bool {
    if is_valid_label(value) {
        return true;
    }
    !value.is_empty()
        && value.len() <= MAX_ALIAS_LEN
        && value
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-' | '\''))
        && value.chars().any(|c| c.is_ascii_alphanumeric())
}

/// Normalises untrusted text under an explicit character cap.
///
/// Shared by [`IntentMatcher::normalize`] (utterance cap) and alias validation (alias
/// cap), so an alias can never be longer than the longest utterance it may match.
fn normalize_bounded(raw: &str, max_chars: usize) -> VoiceResult<String> {
    let mut count = 0usize;
    for ch in raw.chars() {
        if ch.is_control() {
            return Err(VoiceError::InvalidPayload(
                "text contains a control character".to_string(),
            ));
        }
        count = count.saturating_add(1);
        if count > max_chars {
            return Err(VoiceError::InvalidPayload(format!(
                "text is longer than {max_chars} characters"
            )));
        }
    }
    let lowered = raw.to_lowercase();
    let mut collapsed = String::with_capacity(lowered.len());
    let mut pending_space = false;
    for ch in lowered.chars() {
        if ch.is_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space && !collapsed.is_empty() {
            collapsed.push(' ');
        }
        pending_space = false;
        collapsed.push(ch);
    }
    let stripped = strip_decorations(&collapsed);
    if stripped.is_empty() {
        return Err(VoiceError::InvalidPayload(
            "text is empty after normalisation".to_string(),
        ));
    }
    Ok(stripped.to_string())
}

/// Returns `true` for the quote characters stripped from around an utterance.
fn is_quote(ch: char) -> bool {
    matches!(ch, '"' | '\'' | '`')
}

/// Strips trailing `.`, `!`, `?` and one or more layers of surrounding quotes, repeating
/// until nothing changes, so `"is garage open?"` ends up as `is garage open`.
fn strip_decorations(input: &str) -> &str {
    let mut out = input.trim();
    loop {
        let stripped = strip_quotes(out.trim_end_matches(['.', '!', '?']).trim_end()).trim();
        if stripped == out {
            return out;
        }
        out = stripped;
    }
}

/// Removes matching quote characters from both ends, one layer at a time.
fn strip_quotes(input: &str) -> &str {
    let mut out = input;
    loop {
        let mut chars = out.chars();
        let Some(first) = chars.next() else {
            return out;
        };
        let Some(last) = chars.next_back() else {
            return out;
        };
        if first != last || !is_quote(first) {
            return out;
        }
        out = chars.as_str();
    }
}

/// Splits normalised text on single spaces and enforces [`MAX_TOKENS`].
fn tokenize(normalized: &str) -> VoiceResult<Vec<&str>> {
    let tokens: Vec<&str> = normalized
        .split(' ')
        .filter(|token| !token.is_empty())
        .collect();
    if tokens.is_empty() {
        return Err(VoiceError::InvalidPayload(
            "text has no tokens".to_string(),
        ));
    }
    if tokens.len() > MAX_TOKENS {
        return Err(VoiceError::InvalidPayload(format!(
            "text has {} tokens, the limit is {MAX_TOKENS}",
            tokens.len()
        )));
    }
    Ok(tokens)
}

/// Returns `true` when `needle` appears as a contiguous run of tokens inside `haystack`.
fn contains_subslice(haystack: &[&str], needle: &[String]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|window| window.iter().zip(needle.iter()).all(|(token, word)| *token == word.as_str()))
}

/// One element of an utterance after the winning alias span has been collapsed.
#[derive(Debug, Clone, Copy)]
enum Elem<'a> {
    /// The place the resolved alias occupied.
    Alias,
    /// Any other token, borrowed from the normalised utterance.
    Word(&'a str),
}

/// Returns the word at `idx`, or `None` when the element is the alias or out of range.
fn word_at<'a>(elems: &[Elem<'a>], idx: usize) -> Option<&'a str> {
    match elems.get(idx) {
        Some(Elem::Word(word)) => Some(*word),
        _ => None,
    }
}

/// Returns `true` when the element at `idx` is the collapsed alias.
fn is_alias_at(elems: &[Elem<'_>], idx: usize) -> bool {
    matches!(elems.get(idx), Some(Elem::Alias))
}

/// Rebuilds the utterance with the alias span `[start, start + len)` collapsed to one
/// element. Returns `None` rather than panicking when the span is out of range.
fn collapse<'a>(tokens: &[&'a str], start: usize, len: usize) -> Option<Vec<Elem<'a>>> {
    let end = start.saturating_add(len);
    tokens.get(start..end)?;
    let before = tokens.get(..start)?;
    let after = tokens.get(end..)?;
    let mut elems = Vec::with_capacity(before.len().saturating_add(after.len()).saturating_add(1));
    elems.extend(before.iter().copied().map(Elem::Word));
    elems.push(Elem::Alias);
    elems.extend(after.iter().copied().map(Elem::Word));
    Some(elems)
}

/// A grammar reading of an utterance, before it is checked against the target kind.
///
/// Everything a reading holds is a primitive (`f64`, `bool`, `&str`), so two readings can
/// be compared without depending on any bus type's derive list.
#[derive(Debug, Clone, PartialEq)]
enum Pattern<'a> {
    /// `<alias> to <N>` family.
    Brightness(f64),
    /// `turn`/`switch` family.
    Switch(bool),
    /// `open`/`close`/`stop` family, holding the validated verb.
    Cover(&'a str),
    /// `lock`/`unlock` family.
    Lock(bool),
    /// `is`/`are` family, carrying the validated question word.
    Query(&'a str),
}

impl Pattern<'_> {
    /// Converts a validated reading into the bus action the intent adapter emits.
    fn into_action(self) -> IntentAction {
        match self {
            Self::Brightness(level) => IntentAction::Brightness { level },
            Self::Switch(on) => IntentAction::Switch { on },
            Self::Cover(verb) => {
                // `match_cover` only ever produces these three verbs, so the fallback arm
                // is unreachable; it exists so this conversion can never panic.
                let command = match verb {
                    "open" => CoverCommand::Open,
                    "close" => CoverCommand::Close,
                    _ => CoverCommand::Stop,
                };
                IntentAction::Cover { command }
            }
            Self::Lock(locked) => IntentAction::Lock { locked },
            Self::Query(question) => IntentAction::Query {
                question: question.to_string(),
            },
        }
    }
}

/// Returns `true` when `kind` may legally receive `pattern`.
fn pattern_allowed(pattern: &Pattern<'_>, kind: TargetKind) -> bool {
    action_allowed_for_kind(&pattern.clone().into_action(), kind)
}

/// Returns `true` when a target of `kind` may legally receive `action`.
///
/// This is the single source of truth for the per-kind restrictions the grammar enforces, and
/// it is public so a caller that receives an action from somewhere other than this grammar —
/// the guarded agent fallback in [`crate::intent`], for example — can apply exactly the same
/// restriction instead of a weaker one. A read-only [`TargetKind::State`] target therefore
/// accepts every query word and no actuation at all.
pub fn action_allowed_for_kind(action: &IntentAction, kind: TargetKind) -> bool {
    match action {
        IntentAction::Brightness { .. } => kind == TargetKind::Brightness,
        IntentAction::Switch { .. } => matches!(kind, TargetKind::Switch | TargetKind::Brightness),
        IntentAction::Cover { .. } => kind == TargetKind::Cover,
        IntentAction::Lock { .. } => kind == TargetKind::Lock,
        IntentAction::Query { question } => match kind {
            TargetKind::Cover => matches!(question.as_str(), "open" | "closed"),
            TargetKind::Lock => matches!(question.as_str(), "locked" | "unlocked"),
            TargetKind::Switch | TargetKind::Brightness => {
                matches!(question.as_str(), "on" | "off")
            }
            TargetKind::State => matches!(
                question.as_str(),
                "open" | "closed" | "on" | "off" | "locked" | "unlocked"
            ),
        },
    }
}

/// Tries the five pattern families in the documented order and returns the first reading
/// that is valid for `kind`. A reading that is not valid for the kind is skipped, never
/// emitted, so the matcher can never actuate beyond a target's declared capability.
fn parse_for_kind<'a>(elems: &[Elem<'a>], kind: TargetKind) -> Option<Pattern<'a>> {
    let families = [
        match_brightness(elems),
        match_switch(elems),
        match_cover(elems),
        match_lock(elems),
        match_query(elems),
    ];
    families
        .into_iter()
        .flatten()
        .find(|pattern| pattern_allowed(pattern, kind))
}

/// `set|dim|brighten <alias> to <N>[%|percent]`, `set <alias> to <N> percent` and
/// `<alias> to <N> percent`.
///
/// The collapsed utterance has exactly one `Alias` element, so the two four-element
/// shapes (verb first, alias first) can never both apply.
fn match_brightness<'a>(elems: &[Elem<'a>]) -> Option<Pattern<'a>> {
    match elems.len() {
        4 => {
            if is_alias_at(elems, 1) {
                if !is_level_verb(word_at(elems, 0)?) || word_at(elems, 2) != Some("to") {
                    return None;
                }
                return parse_level(word_at(elems, 3)?, true).map(Pattern::Brightness);
            }
            if is_alias_at(elems, 0) {
                if word_at(elems, 1) != Some("to") || word_at(elems, 3) != Some("percent") {
                    return None;
                }
                return parse_level(word_at(elems, 2)?, false).map(Pattern::Brightness);
            }
            None
        }
        5 => {
            if word_at(elems, 0) != Some("set")
                || !is_alias_at(elems, 1)
                || word_at(elems, 2) != Some("to")
                || word_at(elems, 4) != Some("percent")
            {
                return None;
            }
            parse_level(word_at(elems, 3)?, false).map(Pattern::Brightness)
        }
        _ => None,
    }
}

/// `turn|switch <alias> on|off`, `turn|switch on|off <alias>` and `<alias> on|off`.
fn match_switch<'a>(elems: &[Elem<'a>]) -> Option<Pattern<'a>> {
    match elems.len() {
        3 => {
            if !is_switch_verb(word_at(elems, 0)?) {
                return None;
            }
            if is_alias_at(elems, 1) {
                return on_off(word_at(elems, 2)?).map(Pattern::Switch);
            }
            if is_alias_at(elems, 2) {
                return on_off(word_at(elems, 1)?).map(Pattern::Switch);
            }
            None
        }
        2 => {
            if !is_alias_at(elems, 0) {
                return None;
            }
            on_off(word_at(elems, 1)?).map(Pattern::Switch)
        }
        _ => None,
    }
}

/// `open <alias>`, `close <alias>` and `stop <alias>`.
fn match_cover<'a>(elems: &[Elem<'a>]) -> Option<Pattern<'a>> {
    if elems.len() != 2 || !is_alias_at(elems, 1) {
        return None;
    }
    match word_at(elems, 0)? {
        verb @ ("open" | "close" | "stop") => Some(Pattern::Cover(verb)),
        _ => None,
    }
}

/// `lock <alias>` and `unlock <alias>`.
fn match_lock<'a>(elems: &[Elem<'a>]) -> Option<Pattern<'a>> {
    if elems.len() != 2 || !is_alias_at(elems, 1) {
        return None;
    }
    match word_at(elems, 0)? {
        "lock" => Some(Pattern::Lock(true)),
        "unlock" => Some(Pattern::Lock(false)),
        _ => None,
    }
}

/// `is|are <alias> <question>` and `<alias> <question>`.
fn match_query<'a>(elems: &[Elem<'a>]) -> Option<Pattern<'a>> {
    let question = match elems.len() {
        3 => {
            let verb = word_at(elems, 0)?;
            if !matches!(verb, "is" | "are") || !is_alias_at(elems, 1) {
                return None;
            }
            word_at(elems, 2)?
        }
        2 => {
            if !is_alias_at(elems, 0) {
                return None;
            }
            word_at(elems, 1)?
        }
        _ => return None,
    };
    if !is_question_word(question) {
        return None;
    }
    Some(Pattern::Query(question))
}

/// Verbs that start a brightness pattern.
fn is_level_verb(verb: &str) -> bool {
    matches!(verb, "set" | "dim" | "brighten")
}

/// Verbs that start a switch pattern.
fn is_switch_verb(verb: &str) -> bool {
    matches!(verb, "turn" | "switch")
}

/// The six accepted query words.
fn is_question_word(word: &str) -> bool {
    matches!(word, "open" | "closed" | "on" | "off" | "locked" | "unlocked")
}

/// Maps `on`/`off` to a boolean; every other token is not a switch state.
fn on_off(word: &str) -> Option<bool> {
    match word {
        "on" => Some(true),
        "off" => Some(false),
        _ => None,
    }
}

/// Parses `<N>`, optionally followed by `%` or `percent`, as a level in `0.0..=1.0`.
///
/// Only one to three ASCII digits are accepted, so a negative number, a decimal, a word
/// or a value above 100 all yield `None` instead of a guess.
fn parse_level(value: &str, allow_unit_suffix: bool) -> Option<f64> {
    let digits = if allow_unit_suffix {
        value
            .strip_suffix('%')
            .or_else(|| value.strip_suffix("percent"))
            .unwrap_or(value)
    } else {
        value
    };
    if digits.is_empty() || digits.len() > 3 || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let parsed: u32 = digits.parse().ok()?;
    if parsed > 100 {
        return None;
    }
    Some(f64::from(parsed) / 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(path: &str, kind: TargetKind, aliases: &[&str]) -> MatcherTarget {
        MatcherTarget::new(
            path,
            kind,
            aliases.iter().map(|alias| (*alias).to_string()).collect(),
        )
        .expect("target is valid")
    }

    fn matcher(targets: Vec<MatcherTarget>) -> IntentMatcher {
        IntentMatcher::new(targets).expect("table is valid")
    }

    fn kitchen_matcher() -> IntentMatcher {
        matcher(vec![
            target("/home/rooms/kitchen/lights", TargetKind::Switch, &["kitchen lights"]),
            target("/home/rooms/bedroom/dimmer", TargetKind::Brightness, &["bedroom"]),
            target("/home/rooms/garage/door", TargetKind::Cover, &["garage"]),
            target("/home/rooms/entry/lock", TargetKind::Lock, &["front door"]),
        ])
    }

    fn action_of(matcher: &IntentMatcher, utterance: &str) -> IntentAction {
        matcher
            .match_utterance(utterance)
            .expect("utterance is valid")
            .expect("utterance resolves")
            .action
    }

    #[test]
    fn normalize_lowercases_trims_and_collapses() {
        assert_eq!(
            IntentMatcher::normalize("  Turn   OFF  Kitchen   Lights  ").expect("normalises"),
            "turn off kitchen lights"
        );
    }

    #[test]
    fn normalize_strips_trailing_punctuation_and_quotes() {
        assert_eq!(
            IntentMatcher::normalize("is garage open?").expect("normalises"),
            "is garage open"
        );
        assert_eq!(
            IntentMatcher::normalize("\"is garage open?\"").expect("normalises"),
            "is garage open"
        );
        assert_eq!(
            IntentMatcher::normalize("'turn off kitchen lights!!'").expect("normalises"),
            "turn off kitchen lights"
        );
        assert_eq!(
            IntentMatcher::normalize("``set bedroom to 50%.``").expect("normalises"),
            "set bedroom to 50%"
        );
    }

    #[test]
    fn normalize_rejects_control_empty_and_oversized_input() {
        assert!(matches!(
            IntentMatcher::normalize("turn off\nkitchen lights"),
            Err(VoiceError::InvalidPayload(_))
        ));
        assert!(matches!(
            IntentMatcher::normalize(""),
            Err(VoiceError::InvalidPayload(_))
        ));
        assert!(matches!(
            IntentMatcher::normalize("   "),
            Err(VoiceError::InvalidPayload(_))
        ));
        assert!(matches!(
            IntentMatcher::normalize("..."),
            Err(VoiceError::InvalidPayload(_))
        ));
        let long = "a".repeat(MAX_UTTERANCE_CHARS + 1);
        assert!(matches!(
            IntentMatcher::normalize(&long),
            Err(VoiceError::InvalidPayload(_))
        ));
        let at_cap = "a".repeat(MAX_UTTERANCE_CHARS);
        assert_eq!(
            IntentMatcher::normalize(&at_cap).expect("at the cap").len(),
            MAX_UTTERANCE_CHARS
        );
    }

    #[test]
    fn required_examples_resolve() {
        let matcher = kitchen_matcher();
        assert_eq!(
            action_of(&matcher, "turn off kitchen lights"),
            IntentAction::Switch { on: false }
        );
        assert_eq!(
            action_of(&matcher, "set bedroom to 50%"),
            IntentAction::Brightness { level: 0.5 }
        );
        assert_eq!(
            action_of(&matcher, "is garage open?"),
            IntentAction::Query {
                question: "open".to_string()
            }
        );
        assert_eq!(matcher.target_count(), 4);
    }

    #[test]
    fn required_examples_return_none() {
        let matcher = kitchen_matcher();
        for utterance in [
            "what is the weather like",
            "turn off",
            "set bedroom to fifty percent",
        ] {
            assert_eq!(
                matcher.match_utterance(utterance).expect("valid utterance"),
                None,
                "{utterance} must not resolve"
            );
        }
    }

    #[test]
    fn switch_forms_all_parse() {
        let matcher = kitchen_matcher();
        for utterance in [
            "turn kitchen lights on",
            "turn on kitchen lights",
            "switch kitchen lights off",
            "switch off kitchen lights",
            "kitchen lights on",
            "kitchen lights off",
        ] {
            assert!(
                matches!(
                    action_of(&matcher, utterance),
                    IntentAction::Switch { .. }
                ),
                "{utterance} must be a switch action"
            );
        }
        assert_eq!(
            action_of(&matcher, "turn kitchen lights on"),
            IntentAction::Switch { on: true }
        );
    }

    #[test]
    fn longest_alias_wins() {
        let matcher = matcher(vec![
            target("/home/rooms/kitchen/lights", TargetKind::Switch, &["kitchen lights"]),
            target("/home/rooms/hall/lights", TargetKind::Switch, &["lights"]),
        ]);
        let intent = matcher
            .match_utterance("turn off kitchen lights")
            .expect("valid")
            .expect("resolves");
        assert_eq!(intent.target_path, "/home/rooms/kitchen/lights");
        let intent = matcher
            .match_utterance("turn off lights")
            .expect("valid")
            .expect("resolves");
        assert_eq!(intent.target_path, "/home/rooms/hall/lights");
    }

    #[test]
    fn equal_length_match_on_two_targets_is_ambiguous() {
        let matcher = matcher(vec![
            target("/home/rooms/kitchen/lights", TargetKind::Switch, &["kitchen lights"]),
            target("/home/rooms/kitchen/lamp", TargetKind::Switch, &["kitchen lights"]),
        ]);
        assert_eq!(
            matcher
                .match_utterance("turn off kitchen lights")
                .expect("valid"),
            None
        );
    }

    #[test]
    fn brightness_patterns_and_bounds() {
        let matcher = kitchen_matcher();
        assert_eq!(
            action_of(&matcher, "set bedroom to 0%"),
            IntentAction::Brightness { level: 0.0 }
        );
        assert_eq!(
            action_of(&matcher, "dim bedroom to 100"),
            IntentAction::Brightness { level: 1.0 }
        );
        assert_eq!(
            action_of(&matcher, "brighten bedroom to 25%"),
            IntentAction::Brightness { level: 0.25 }
        );
        assert_eq!(
            action_of(&matcher, "set bedroom to 25 percent"),
            IntentAction::Brightness { level: 0.25 }
        );
        assert_eq!(
            action_of(&matcher, "bedroom to 75 percent"),
            IntentAction::Brightness { level: 0.75 }
        );
        // The five-token form only accepts `set`, exactly as the grammar states.
        assert_eq!(
            matcher
                .match_utterance("dim bedroom to 25 percent")
                .expect("valid"),
            None
        );
        for utterance in [
            "set bedroom to 101%",
            "set bedroom to 101 percent",
            "set bedroom to -5%",
            "set bedroom to 50.5%",
            "set bedroom to",
            "set bedroom to percent",
            "bedroom to 200 percent",
        ] {
            assert_eq!(
                matcher.match_utterance(utterance).expect("valid"),
                None,
                "{utterance} must not resolve"
            );
        }
    }

    #[test]
    fn per_kind_validity_is_enforced() {
        let matcher = kitchen_matcher();
        // Cover verbs on a switch target.
        assert_eq!(
            matcher.match_utterance("open kitchen lights").expect("valid"),
            None
        );
        // Lock verbs on a lock target only.
        assert_eq!(
            action_of(&matcher, "lock front door"),
            IntentAction::Lock { locked: true }
        );
        assert_eq!(
            action_of(&matcher, "unlock front door"),
            IntentAction::Lock { locked: false }
        );
        // Brightness on a switch target is not assumed.
        assert_eq!(
            matcher
                .match_utterance("set kitchen lights to 50%")
                .expect("valid"),
            None
        );
        // A question word the kind does not support never resolves.
        assert_eq!(
            matcher.match_utterance("is front door open").expect("valid"),
            None
        );
        assert_eq!(
            matcher.match_utterance("is kitchen lights locked").expect("valid"),
            None
        );
    }

    #[test]
    fn cover_and_lock_patterns() {
        let matcher = kitchen_matcher();
        assert_eq!(
            action_of(&matcher, "open garage"),
            IntentAction::Cover {
                command: CoverCommand::Open
            }
        );
        assert_eq!(
            action_of(&matcher, "close garage"),
            IntentAction::Cover {
                command: CoverCommand::Close
            }
        );
        assert_eq!(
            action_of(&matcher, "stop garage"),
            IntentAction::Cover {
                command: CoverCommand::Stop
            }
        );
    }

    #[test]
    fn state_target_accepts_every_question_and_no_actuation() {
        let matcher = matcher(vec![target(
            "/home/rooms/kitchen/sensor",
            TargetKind::State,
            &["kitchen sensor"],
        )]);
        for question in ["open", "closed", "on", "off", "locked", "unlocked"] {
            let utterance = format!("is kitchen sensor {question}");
            assert_eq!(
                action_of(&matcher, &utterance),
                IntentAction::Query {
                    question: question.to_string()
                },
                "{utterance} must resolve"
            );
        }
        assert_eq!(
            matcher
                .match_utterance("turn on kitchen sensor")
                .expect("valid"),
            None
        );
    }

    #[test]
    fn action_allowed_for_kind_matches_the_grammar() {
        let switch = IntentAction::Switch { on: true };
        let brightness = IntentAction::Brightness { level: 0.5 };
        let cover = IntentAction::Cover {
            command: CoverCommand::Open,
        };
        let lock = IntentAction::Lock { locked: true };
        let query = |question: &str| IntentAction::Query {
            question: question.to_string(),
        };

        assert!(action_allowed_for_kind(&switch, TargetKind::Switch));
        assert!(action_allowed_for_kind(&switch, TargetKind::Brightness));
        assert!(!action_allowed_for_kind(&switch, TargetKind::Cover));
        assert!(!action_allowed_for_kind(&switch, TargetKind::Lock));
        assert!(!action_allowed_for_kind(&switch, TargetKind::State));

        assert!(action_allowed_for_kind(&brightness, TargetKind::Brightness));
        assert!(!action_allowed_for_kind(&brightness, TargetKind::Switch));

        assert!(action_allowed_for_kind(&cover, TargetKind::Cover));
        assert!(!action_allowed_for_kind(&cover, TargetKind::Lock));

        assert!(action_allowed_for_kind(&lock, TargetKind::Lock));
        assert!(!action_allowed_for_kind(&lock, TargetKind::Cover));

        assert!(action_allowed_for_kind(&query("open"), TargetKind::Cover));
        assert!(!action_allowed_for_kind(&query("open"), TargetKind::Lock));
        assert!(action_allowed_for_kind(&query("locked"), TargetKind::Lock));
        assert!(!action_allowed_for_kind(&query("locked"), TargetKind::Cover));
        assert!(action_allowed_for_kind(&query("on"), TargetKind::Switch));
        assert!(!action_allowed_for_kind(&query("open"), TargetKind::Switch));
        assert!(action_allowed_for_kind(&query("unlocked"), TargetKind::State));
        assert!(!action_allowed_for_kind(&query("sideways"), TargetKind::State));

        // A read-only State target accepts no actuation at all.
        for action in [switch, brightness, cover, lock] {
            assert!(!action_allowed_for_kind(&action, TargetKind::State));
        }
    }

    #[test]
    fn too_many_tokens_is_rejected() {
        let matcher = kitchen_matcher();
        // 4 tokens repeated 9 times is 36 tokens, over the MAX_TOKENS cap of 32.
        let long = "turn off kitchen lights ".repeat(9);
        assert!(matches!(
            matcher.match_utterance(long.trim()),
            Err(VoiceError::InvalidPayload(_))
        ));
    }

    #[test]
    fn an_alias_may_carry_an_apostrophe() {
        let matcher = matcher(vec![target(
            "/home/rooms/spare/lamp",
            TargetKind::Switch,
            &["spare room's lamp"],
        )]);
        assert_eq!(
            action_of(&matcher, "turn off spare room's lamp"),
            IntentAction::Switch { on: false }
        );
    }

    #[test]
    fn target_validation_rejects_bad_tables() {
        assert!(matches!(
            MatcherTarget::new("home/rooms/kitchen", TargetKind::Switch, vec!["kitchen".to_string()]),
            Err(VoiceError::InvalidConfig(_))
        ));
        assert!(matches!(
            MatcherTarget::new("/home/rooms/kitchen", TargetKind::Switch, Vec::new()),
            Err(VoiceError::InvalidConfig(_))
        ));
        assert!(matches!(
            MatcherTarget::new(
                "/home/rooms/kitchen",
                TargetKind::Switch,
                vec!["a".to_string(); MAX_ALIASES_PER_TARGET + 1]
            ),
            Err(VoiceError::InvalidConfig(_))
        ));
        assert!(matches!(
            MatcherTarget::new(
                "/home/rooms/kitchen",
                TargetKind::Switch,
                vec!["kitchen".to_string(), "Kitchen ".to_string()]
            ),
            Err(VoiceError::InvalidConfig(_))
        ));
        let long_alias = "a".repeat(MAX_ALIAS_LEN + 1);
        assert!(matches!(
            MatcherTarget::new(
                "/home/rooms/kitchen",
                TargetKind::Switch,
                vec![long_alias]
            ),
            Err(VoiceError::InvalidConfig(_))
        ));
    }

    #[test]
    fn matcher_rejects_duplicate_paths_and_oversized_tables() {
        let duplicate = vec![
            target("/home/rooms/kitchen/lights", TargetKind::Switch, &["kitchen"]),
            target("/home/rooms/kitchen/lights", TargetKind::Switch, &["lights"]),
        ];
        assert!(matches!(
            IntentMatcher::new(duplicate),
            Err(VoiceError::InvalidConfig(_))
        ));

        let mut many = Vec::with_capacity(MAX_TARGETS + 1);
        for idx in 0..=MAX_TARGETS {
            many.push(target(
                &format!("/home/rooms/room_{idx}/light"),
                TargetKind::Switch,
                &["light"],
            ));
        }
        assert!(matches!(
            IntentMatcher::new(many),
            Err(VoiceError::InvalidConfig(_))
        ));
    }

    #[test]
    fn matching_stays_on_the_microsecond_path() {
        let matcher = kitchen_matcher();
        let started = std::time::Instant::now();
        for _ in 0..1_000 {
            let intent = matcher
                .match_utterance("turn off kitchen lights")
                .expect("valid utterance");
            assert!(intent.is_some());
        }
        let elapsed = started.elapsed();
        // A performance target, not correctness: checked only on request, in a release build:
        //   TOTEM_PERF_BUDGETS=1 cargo test --release -p totem-adapter-voice matching_stays
        if std::env::var("TOTEM_PERF_BUDGETS").is_ok_and(|v| v == "1") {
            assert!(
                elapsed.as_millis() < 50,
                "1000 matches took {elapsed:?}, the budget is 50 ms"
            );
        }
    }
}

//! Pure wire codec for the Network UPS Tools (NUT) `upsd` line protocol.
//!
//! This module is a total function from bytes-and-text to values. It owns the *shape* of the
//! protocol — how a command line is spelled, how a response line is split into elements, how a
//! quoted element is unescaped and what an error response means — and nothing else. It holds no
//! socket, no clock, no lock, no logger and no way to abort the process, so a recorded transcript
//! replays to exactly the same values every time.
//!
//! # The protocol, in this crate's own words
//!
//! `upsd` speaks an ASCII, line-oriented protocol over TCP. Every line ends with a single `\n`
//! (`0x0A`). A line is a sequence of *elements*:
//!
//! - unescaped whitespace separates elements;
//! - a double quote starts a quoted element **only at the beginning of an element**, and the
//!   closing quote completes that element, so `"one"two` is two elements, `one` and `two`;
//! - single quotes (apostrophes) are ordinary characters and never group words;
//! - outside double quotes an unescaped `=` is an element of its own;
//! - outside double quotes an unescaped `#` starts a comment that runs to the end of the line,
//!   while inside double quotes it is a literal `#`;
//! - a backslash quotes the next character exactly once, inside or outside double quotes, so
//!   `\\` is one backslash, `\"` is one double quote, `\#` is one hash — and `\n` is the
//!   *letter* `n`, not a line break. These are NUT's rules, not shell or JSON string rules.
//!
//! A backslash immediately before a physical newline continues the logical line. This codec
//! refuses such a line ([`NutError::DanglingBackslash`]) rather than guessing where the
//! continuation ends, because a framing layer that guesses is a framing layer that can be
//! desynchronised.
//!
//! # The commands this adapter sends
//!
//! | Command | Line | Reply |
//! | --- | --- | --- |
//! | enumerate units | `LIST UPS` | `BEGIN LIST UPS`, one `UPS <name> "<description>"` per unit, `END LIST UPS` |
//! | read every variable of a unit | `LIST VAR <upsname>` | `BEGIN LIST VAR <upsname>`, one `VAR <upsname> <varname> "<value>"` per variable, `END LIST VAR <upsname>` |
//! | read one variable | `GET VAR <upsname> <varname>` | `VAR <upsname> <varname> "<value>"` |
//! | close politely | `LOGOUT` | `OK Goodbye` |
//!
//! Every other reply shape is modelled as [`NutLine::Other`] so a future `upsd` verb can never
//! make the decoder fail.
//!
//! # Error responses
//!
//! An error reply is `ERR <error-name> [<extra>...]`, where the error name is a single token of
//! `A-Z` and `-`. [`NutErrorCode`] names the codes this adapter reasons about and keeps every
//! other code as [`NutErrorCode::Other`], so an unknown code is data rather than a failure.
//!
//! # Bounds
//!
//! Every input is bounded before it is interpreted: [`MAX_LINE_BYTES`] per line,
//! [`MAX_ELEMENTS`] per line and [`MAX_LINES_PER_RESPONSE`] per decoded block. A device that
//! answers with an unbounded line or an unbounded list is refused, not buffered.
//!
//! # Sources
//!
//! - NUT network protocol reference (command reference, quoting, error responses):
//!   <https://networkupstools.org/docs/developer-guide.chunked/net-protocol.html>
//! - NUT `docs/net-protocol.txt` in the upstream repository:
//!   <https://github.com/networkupstools/nut/blob/master/docs/net-protocol.txt>
//! - RFC 9271, *Uninterruptible Power Supply (UPS) Management Protocol — Commands and
//!   Responses* (the IETF write-up of the same line syntax and error-name grammar):
//!   <https://datatracker.ietf.org/doc/html/rfc9271>
//!
//! No code was copied from any project; the description above is this crate's own reading of the
//! published specifications.

use std::fmt;

use thiserror::Error;

/// Default TCP port `upsd` listens on.
pub const NUT_DEFAULT_PORT: u16 = 3493;

/// Longest response or command line this codec will interpret, in bytes.
///
/// Chosen well above the longest line a real `upsd` emits (a `VAR` line carrying a description)
/// and well below anything that would make a hostile peer expensive to buffer.
pub const MAX_LINE_BYTES: usize = 2_048;

/// Most elements one line may carry.
///
/// The longest modelled line is `VAR <upsname> <varname> "<value>"`, which is four elements.
pub const MAX_ELEMENTS: usize = 16;

/// Most lines one decoded response block may carry.
pub const MAX_LINES_PER_RESPONSE: usize = 512;

/// Longest accepted command token (a UPS name or a variable name), in characters.
pub const MAX_TOKEN_CHARS: usize = 64;

/// Everything that can go wrong turning a line into a value.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NutError {
    /// The line carried no elements at all.
    #[error("line carries no elements")]
    EmptyLine,
    /// The line exceeded [`MAX_LINE_BYTES`].
    #[error("line of {len} bytes exceeds the {limit}-byte limit")]
    LineTooLong {
        /// Length of the offending line, in bytes.
        len: usize,
        /// The limit that was exceeded.
        limit: usize,
    },
    /// The line carried more than [`MAX_ELEMENTS`] elements.
    #[error("line carries {count} elements, more than the {limit} allowed")]
    TooManyElements {
        /// Element count reached.
        count: usize,
        /// The limit that was exceeded.
        limit: usize,
    },
    /// A quoted element was never closed.
    #[error("a quoted element is never closed")]
    UnterminatedQuote,
    /// The line ended with a backslash that quoted nothing.
    #[error("line ends with a backslash that quotes nothing")]
    DanglingBackslash,
    /// A modelled verb was missing an element it always carries.
    #[error("the {verb} line is missing its {expected} element")]
    MissingElement {
        /// The verb whose line was short.
        verb: &'static str,
        /// The element that was missing.
        expected: &'static str,
    },
    /// A decoded response block carried more than [`MAX_LINES_PER_RESPONSE`] lines.
    #[error("response carries {count} lines, more than the {limit} allowed")]
    TooManyLines {
        /// Line count reached.
        count: usize,
        /// The limit that was exceeded.
        limit: usize,
    },
    /// A value this adapter would have to put on the wire is not a safe NUT token.
    #[error("{kind} {value:?} is not a safe NUT token")]
    InvalidToken {
        /// What the token was supposed to be.
        kind: &'static str,
        /// The rejected value.
        value: String,
    },
    /// An `ERR` line carried no error name.
    #[error("error response carries no error name")]
    MissingErrorName,
}

/// One command this adapter is willing to put on the wire.
///
/// A value, not a string: the shell writes [`encode_command`]'s output and never decides what a
/// command looks like.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum NutCommand {
    /// `LIST UPS` — enumerate every unit this `upsd` serves.
    ListUps,
    /// `LIST VAR <upsname>` — read every variable of one unit.
    ListVar {
        /// Unit name, exactly as `upsd` reported it.
        ups: String,
    },
    /// `GET VAR <upsname> <varname>` — read one variable of one unit.
    GetVar {
        /// Unit name.
        ups: String,
        /// Variable name.
        var: String,
    },
    /// `LOGOUT` — close the session politely.
    Logout,
}

impl NutCommand {
    /// Returns the exact command line, newline included, this value puts on the wire.
    ///
    /// # Errors
    ///
    /// [`NutError::InvalidToken`] when a name would not survive the round trip through a NUT
    /// element (a space, a quote, a hash, a control character or an over-long string).
    pub fn encode(&self) -> Result<String, NutError> {
        encode_command(self)
    }
}

/// Returns the command line for `command`, newline included.
///
/// # Errors
///
/// [`NutError::InvalidToken`] for a name that is not a safe NUT token.
pub fn encode_command(command: &NutCommand) -> Result<String, NutError> {
    match command {
        NutCommand::ListUps => Ok("LIST UPS\n".to_string()),
        NutCommand::ListVar { ups } => {
            validate_token("UPS name", ups)?;
            Ok(format!("LIST VAR {ups}\n"))
        }
        NutCommand::GetVar { ups, var } => {
            validate_token("UPS name", ups)?;
            validate_token("variable name", var)?;
            Ok(format!("GET VAR {ups} {var}\n"))
        }
        NutCommand::Logout => Ok("LOGOUT\n".to_string()),
    }
}

/// Returns the `LIST UPS` command line.
pub fn encode_list_ups() -> String {
    "LIST UPS\n".to_string()
}

/// Returns the `LIST VAR <upsname>` command line.
///
/// # Errors
///
/// [`NutError::InvalidToken`] when `ups` is not a safe NUT token.
pub fn encode_list_var(ups: &str) -> Result<String, NutError> {
    encode_command(&NutCommand::ListVar {
        ups: ups.to_string(),
    })
}

/// Returns the `GET VAR <upsname> <varname>` command line.
///
/// # Errors
///
/// [`NutError::InvalidToken`] when either name is not a safe NUT token.
pub fn encode_get_var(ups: &str, var: &str) -> Result<String, NutError> {
    encode_command(&NutCommand::GetVar {
        ups: ups.to_string(),
        var: var.to_string(),
    })
}

/// Returns the `LOGOUT` command line.
pub fn encode_logout() -> String {
    "LOGOUT\n".to_string()
}

/// Returns `Ok(())` when `value` is safe to write as one unquoted NUT element.
///
/// Safe means: non-empty, at most [`MAX_TOKEN_CHARS`] characters, and built only from ASCII
/// letters, digits, `.`, `_` and `-`. That excludes every character the element grammar treats
/// specially, so a token written by this function always reads back as exactly one element.
pub fn validate_token(kind: &'static str, value: &str) -> Result<(), NutError> {
    if value.is_empty() || value.chars().count() > MAX_TOKEN_CHARS {
        return Err(NutError::InvalidToken {
            kind,
            value: value.to_string(),
        });
    }
    for ch in value.chars() {
        if !(ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-')) {
            return Err(NutError::InvalidToken {
                kind,
                value: value.to_string(),
            });
        }
    }
    Ok(())
}

/// Which listing a `BEGIN LIST` / `END LIST` line opened or closed.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum ListKind {
    /// `LIST UPS`.
    Ups,
    /// `LIST VAR <upsname>`.
    Var,
    /// Any other listing this adapter does not model.
    Other(String),
}

/// One decoded response line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NutLine {
    /// `BEGIN LIST <kind> [<upsname>]`.
    BeginList {
        /// Which listing opened.
        kind: ListKind,
        /// Unit name, for a per-unit listing.
        ups: Option<String>,
    },
    /// `END LIST <kind> [<upsname>]`.
    EndList {
        /// Which listing closed.
        kind: ListKind,
        /// Unit name, for a per-unit listing.
        ups: Option<String>,
    },
    /// `UPS <name> "<description>"`.
    Ups {
        /// Unit name.
        name: String,
        /// Human-readable description, already unescaped.
        description: String,
    },
    /// `VAR <upsname> <varname> "<value>"`.
    Var {
        /// Unit name.
        ups: String,
        /// Variable name.
        name: String,
        /// Variable value, already unescaped.
        value: String,
    },
    /// `OK [<extra>...]`.
    Ok {
        /// Elements after `OK`.
        extra: Vec<String>,
    },
    /// `ERR <error-name> [<extra>...]`.
    Err {
        /// The error name.
        code: NutErrorCode,
        /// Elements after the error name.
        extra: Vec<String>,
    },
    /// A well-formed line whose verb this adapter does not model.
    Other {
        /// The first element, verbatim.
        verb: String,
        /// Every element, verbatim.
        elements: Vec<String>,
    },
}

/// The error name carried by an `ERR` response.
///
/// Every name the published list defines is a variant; anything else is kept as
/// [`NutErrorCode::Other`] so an unknown code is data rather than a decode failure.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum NutErrorCode {
    /// The client's host or credentials are not sufficient for the command.
    AccessDenied,
    /// The named unit is not known to `upsd`.
    UnknownUps,
    /// The unit does not expose the requested variable.
    VarNotSupported,
    /// The unit does not support the requested instant command.
    CmdNotSupported,
    /// A command carried an argument that is not valid in this context.
    InvalidArgument,
    /// `upsd` could not deliver an instant command to the driver.
    InstcmdFailed,
    /// `upsd` could not deliver a set request to the driver.
    SetFailed,
    /// The variable is not writable.
    ReadOnly,
    /// The value in a set request was too long.
    TooLong,
    /// This `upsd` does not support the requested feature.
    FeatureNotSupported,
    /// This `upsd` is not configured to allow the requested feature.
    FeatureNotConfigured,
    /// TLS mode is already enabled on this connection.
    AlreadySslMode,
    /// The driver for the unit is not connected.
    DriverNotConnected,
    /// The driver is connected but its data is stale.
    DataStale,
    /// The client already logged in for a unit.
    AlreadyLoggedIn,
    /// The supplied credential was not valid.
    InvalidPassword,
    /// A credential was already supplied on this connection.
    AlreadySetPassword,
    /// The supplied username was not valid.
    InvalidUsername,
    /// A username was already supplied on this connection.
    AlreadySetUsername,
    /// The command needs a username and none was supplied.
    UsernameRequired,
    /// The command needs a credential and none was supplied.
    PasswordRequired,
    /// `upsd` does not recognise the command.
    UnknownCommand,
    /// The value in a set request was not valid.
    InvalidValue,
    /// A name this adapter does not model.
    Other(String),
}

impl NutErrorCode {
    /// Parses an error name, case-insensitively.
    pub fn parse(raw: &str) -> Self {
        let upper = raw.trim().to_ascii_uppercase();
        match upper.as_str() {
            "ACCESS-DENIED" => Self::AccessDenied,
            "UNKNOWN-UPS" => Self::UnknownUps,
            "VAR-NOT-SUPPORTED" => Self::VarNotSupported,
            "CMD-NOT-SUPPORTED" => Self::CmdNotSupported,
            "INVALID-ARGUMENT" => Self::InvalidArgument,
            "INSTCMD-FAILED" => Self::InstcmdFailed,
            "SET-FAILED" => Self::SetFailed,
            "READONLY" => Self::ReadOnly,
            "TOO-LONG" => Self::TooLong,
            "FEATURE-NOT-SUPPORTED" => Self::FeatureNotSupported,
            "FEATURE-NOT-CONFIGURED" => Self::FeatureNotConfigured,
            "ALREADY-SSL-MODE" => Self::AlreadySslMode,
            "DRIVER-NOT-CONNECTED" => Self::DriverNotConnected,
            "DATA-STALE" => Self::DataStale,
            "ALREADY-LOGGED-IN" => Self::AlreadyLoggedIn,
            "INVALID-PASSWORD" => Self::InvalidPassword,
            "ALREADY-SET-PASSWORD" => Self::AlreadySetPassword,
            "INVALID-USERNAME" => Self::InvalidUsername,
            "ALREADY-SET-USERNAME" => Self::AlreadySetUsername,
            "USERNAME-REQUIRED" => Self::UsernameRequired,
            "PASSWORD-REQUIRED" => Self::PasswordRequired,
            "UNKNOWN-COMMAND" => Self::UnknownCommand,
            "INVALID-VALUE" => Self::InvalidValue,
            _ => Self::Other(raw.trim().to_string()),
        }
    }

    /// Returns the canonical spelling of this error name.
    pub fn as_str(&self) -> &str {
        match self {
            Self::AccessDenied => "ACCESS-DENIED",
            Self::UnknownUps => "UNKNOWN-UPS",
            Self::VarNotSupported => "VAR-NOT-SUPPORTED",
            Self::CmdNotSupported => "CMD-NOT-SUPPORTED",
            Self::InvalidArgument => "INVALID-ARGUMENT",
            Self::InstcmdFailed => "INSTCMD-FAILED",
            Self::SetFailed => "SET-FAILED",
            Self::ReadOnly => "READONLY",
            Self::TooLong => "TOO-LONG",
            Self::FeatureNotSupported => "FEATURE-NOT-SUPPORTED",
            Self::FeatureNotConfigured => "FEATURE-NOT-CONFIGURED",
            Self::AlreadySslMode => "ALREADY-SSL-MODE",
            Self::DriverNotConnected => "DRIVER-NOT-CONNECTED",
            Self::DataStale => "DATA-STALE",
            Self::AlreadyLoggedIn => "ALREADY-LOGGED-IN",
            Self::InvalidPassword => "INVALID-PASSWORD",
            Self::AlreadySetPassword => "ALREADY-SET-PASSWORD",
            Self::InvalidUsername => "INVALID-USERNAME",
            Self::AlreadySetUsername => "ALREADY-SET-USERNAME",
            Self::UsernameRequired => "USERNAME-REQUIRED",
            Self::PasswordRequired => "PASSWORD-REQUIRED",
            Self::UnknownCommand => "UNKNOWN-COMMAND",
            Self::InvalidValue => "INVALID-VALUE",
            Self::Other(raw) => raw.as_str(),
        }
    }

    /// Returns `true` when this adapter could not have satisfied the request without a
    /// credential, which this adapter never sends.
    pub fn is_credential_required(&self) -> bool {
        matches!(
            self,
            Self::AccessDenied
                | Self::UsernameRequired
                | Self::PasswordRequired
                | Self::InvalidUsername
                | Self::InvalidPassword
        )
    }

    /// Returns `true` when the unit's data cannot be trusted right now.
    pub fn is_stale(&self) -> bool {
        matches!(self, Self::DataStale | Self::DriverNotConnected)
    }

    /// Returns `true` when `upsd` does not know the unit at all.
    pub fn is_unknown_ups(&self) -> bool {
        matches!(self, Self::UnknownUps)
    }
}

impl fmt::Display for NutErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Splits one line into its elements, applying the quoting rules described in the module docs.
///
/// # Errors
///
/// [`NutError::LineTooLong`], [`NutError::TooManyElements`], [`NutError::UnterminatedQuote`] or
/// [`NutError::DanglingBackslash`].
pub fn tokenize(line: &str) -> Result<Vec<String>, NutError> {
    if line.len() > MAX_LINE_BYTES {
        return Err(NutError::LineTooLong {
            len: line.len(),
            limit: MAX_LINE_BYTES,
        });
    }

    let mut elements: Vec<String> = Vec::new();
    let mut current: Option<String> = None;
    let mut quoted = false;
    let mut chars = line.chars();

    while let Some(ch) = chars.next() {
        if quoted {
            match ch {
                '"' => {
                    quoted = false;
                    // The closing quote completes the element, so a character that follows it
                    // immediately starts the next one.
                    push_element(&mut elements, &mut current)?;
                }
                '\\' => {
                    let Some(next) = chars.next() else {
                        return Err(NutError::DanglingBackslash);
                    };
                    push_char(&mut current, next);
                }
                other => push_char(&mut current, other),
            }
            continue;
        }

        match ch {
            ' ' | '\t' => push_element(&mut elements, &mut current)?,
            '"' => {
                if current.is_some() {
                    // A quote only opens a quoted element at the start of one, so mid-element
                    // it is an ordinary character.
                    push_char(&mut current, '"');
                } else {
                    current = Some(String::new());
                    quoted = true;
                }
            }
            '\\' => {
                let Some(next) = chars.next() else {
                    return Err(NutError::DanglingBackslash);
                };
                push_char(&mut current, next);
            }
            '#' => {
                // An unescaped hash outside quotes starts a comment.
                push_element(&mut elements, &mut current)?;
                break;
            }
            '=' => {
                // An unescaped equals sign outside quotes is an element of its own.
                push_element(&mut elements, &mut current)?;
                push_literal(&mut elements, "=")?;
            }
            other => push_char(&mut current, other),
        }
    }

    if quoted {
        return Err(NutError::UnterminatedQuote);
    }
    push_element(&mut elements, &mut current)?;
    Ok(elements)
}

fn push_char(current: &mut Option<String>, ch: char) {
    current.get_or_insert_with(String::new).push(ch);
}

fn push_element(elements: &mut Vec<String>, current: &mut Option<String>) -> Result<(), NutError> {
    if let Some(done) = current.take() {
        push_literal(elements, &done)?;
    }
    Ok(())
}

fn push_literal(elements: &mut Vec<String>, value: &str) -> Result<(), NutError> {
    if elements.len() >= MAX_ELEMENTS {
        return Err(NutError::TooManyElements {
            count: elements.len().saturating_add(1),
            limit: MAX_ELEMENTS,
        });
    }
    elements.push(value.to_string());
    Ok(())
}

fn tail(elements: &[String], from: usize) -> Vec<String> {
    match elements.get(from..) {
        Some(rest) => rest.to_vec(),
        None => Vec::new(),
    }
}

/// Decodes one response line.
///
/// A single trailing carriage return is tolerated so a peer that answers with CRLF is still
/// understood; every other control byte is data.
///
/// # Errors
///
/// Any [`NutError`] the tokenizer can produce, plus [`NutError::EmptyLine`],
/// [`NutError::MissingElement`] and [`NutError::MissingErrorName`].
pub fn decode_line(line: &str) -> Result<NutLine, NutError> {
    let body = match line.strip_suffix('\r') {
        Some(stripped) => stripped,
        None => line,
    };
    if body.len() > MAX_LINE_BYTES {
        return Err(NutError::LineTooLong {
            len: body.len(),
            limit: MAX_LINE_BYTES,
        });
    }
    if body.trim().is_empty() {
        return Err(NutError::EmptyLine);
    }

    let elements = tokenize(body)?;
    let Some(verb) = elements.first() else {
        return Err(NutError::EmptyLine);
    };
    let upper = verb.to_ascii_uppercase();
    match upper.as_str() {
        "BEGIN" => list_line("BEGIN", &elements),
        "END" => list_line("END", &elements),
        "UPS" => ups_line(&elements),
        "VAR" => var_line(&elements),
        "OK" => Ok(NutLine::Ok {
            extra: tail(&elements, 1),
        }),
        "ERR" => err_line(&elements),
        _ => Ok(NutLine::Other {
            verb: verb.clone(),
            elements,
        }),
    }
}

fn list_line(verb: &'static str, elements: &[String]) -> Result<NutLine, NutError> {
    match elements.get(1) {
        Some(second) if second.eq_ignore_ascii_case("LIST") => {}
        _ => {
            return Err(NutError::MissingElement {
                verb,
                expected: "LIST",
            })
        }
    }
    let Some(kind_token) = elements.get(2) else {
        return Err(NutError::MissingElement {
            verb,
            expected: "list kind",
        });
    };
    let kind = if kind_token.eq_ignore_ascii_case("UPS") {
        ListKind::Ups
    } else if kind_token.eq_ignore_ascii_case("VAR") {
        ListKind::Var
    } else {
        ListKind::Other(kind_token.clone())
    };
    let ups = match (&kind, elements.get(3)) {
        (ListKind::Var, None) => {
            return Err(NutError::MissingElement {
                verb,
                expected: "UPS name",
            })
        }
        (_, Some(name)) => Some(name.clone()),
        (_, None) => None,
    };
    Ok(if verb == "BEGIN" {
        NutLine::BeginList { kind, ups }
    } else {
        NutLine::EndList { kind, ups }
    })
}

fn ups_line(elements: &[String]) -> Result<NutLine, NutError> {
    let Some(name) = elements.get(1) else {
        return Err(NutError::MissingElement {
            verb: "UPS",
            expected: "name",
        });
    };
    let Some(description) = elements.get(2) else {
        return Err(NutError::MissingElement {
            verb: "UPS",
            expected: "description",
        });
    };
    Ok(NutLine::Ups {
        name: name.clone(),
        description: description.clone(),
    })
}

fn var_line(elements: &[String]) -> Result<NutLine, NutError> {
    let Some(ups) = elements.get(1) else {
        return Err(NutError::MissingElement {
            verb: "VAR",
            expected: "UPS name",
        });
    };
    let Some(name) = elements.get(2) else {
        return Err(NutError::MissingElement {
            verb: "VAR",
            expected: "variable name",
        });
    };
    let Some(value) = elements.get(3) else {
        return Err(NutError::MissingElement {
            verb: "VAR",
            expected: "value",
        });
    };
    Ok(NutLine::Var {
        ups: ups.clone(),
        name: name.clone(),
        value: value.clone(),
    })
}

fn err_line(elements: &[String]) -> Result<NutLine, NutError> {
    let Some(code) = elements.get(1) else {
        return Err(NutError::MissingErrorName);
    };
    Ok(NutLine::Err {
        code: NutErrorCode::parse(code),
        extra: tail(elements, 2),
    })
}

/// Decodes a whole response block: one line per `\n`, blank lines skipped.
///
/// # Errors
///
/// [`NutError::TooManyLines`] or any error [`decode_line`] can produce.
pub fn decode_response(text: &str) -> Result<Vec<NutLine>, NutError> {
    let mut lines: Vec<NutLine> = Vec::new();
    for raw in text.split('\n') {
        if lines.len() >= MAX_LINES_PER_RESPONSE {
            return Err(NutError::TooManyLines {
                count: lines.len().saturating_add(1),
                limit: MAX_LINES_PER_RESPONSE,
            });
        }
        if raw.trim().is_empty() {
            continue;
        }
        lines.push(decode_line(raw)?);
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unquoted_whitespace_separates_elements() {
        assert_eq!(
            tokenize("GET VAR su700 ups.status").expect("tokenizes"),
            vec!["GET", "VAR", "su700", "ups.status"]
        );
    }

    #[test]
    fn a_quoted_element_keeps_its_spaces_and_hash() {
        assert_eq!(
            tokenize("UPS su700 \"Outlet #3 rack\"").expect("tokenizes"),
            vec!["UPS", "su700", "Outlet #3 rack"]
        );
    }

    #[test]
    fn a_closing_quote_completes_the_element() {
        assert_eq!(
            tokenize("\"one\"two").expect("tokenizes"),
            vec!["one", "two"]
        );
        assert_eq!(
            tokenize("\"one\" two").expect("tokenizes"),
            vec!["one", "two"]
        );
    }

    #[test]
    fn a_quote_inside_an_element_is_an_ordinary_character() {
        assert_eq!(
            tokenize("one\"two\"").expect("tokenizes"),
            vec!["one\"two\""]
        );
    }

    #[test]
    fn single_quotes_never_group_words() {
        assert_eq!(
            tokenize("VAR ups 'a b'").expect("tokenizes"),
            vec!["VAR", "ups", "'a", "b'"]
        );
    }

    #[test]
    fn a_backslash_quotes_exactly_one_character() {
        assert_eq!(
            tokenize("a\\ b").expect("tokenizes"),
            vec!["a b"],
            "an escaped space does not separate elements"
        );
        assert_eq!(
            tokenize("\"a\\\\b\"").expect("tokenizes"),
            vec!["a\\b"],
            "an escaped backslash is one backslash"
        );
        assert_eq!(
            tokenize("\"a\\\"b\"").expect("tokenizes"),
            vec!["a\"b"],
            "an escaped quote is one quote"
        );
        assert_eq!(
            tokenize("\"a\\nb\"").expect("tokenizes"),
            vec!["anb"],
            "backslash-n is the letter n, not a line break"
        );
        assert_eq!(
            tokenize("\"Outlet \\#3\"").expect("tokenizes"),
            vec!["Outlet #3"],
            "an escaped hash is a literal hash"
        );
    }

    #[test]
    fn an_unescaped_hash_outside_quotes_starts_a_comment() {
        assert_eq!(
            tokenize("VAR ups status # trailing note").expect("tokenizes"),
            vec!["VAR", "ups", "status"]
        );
        assert_eq!(
            tokenize("# whole line").expect("tokenizes"),
            Vec::<String>::new()
        );
    }

    #[test]
    fn an_unescaped_equals_sign_is_its_own_element() {
        assert_eq!(tokenize("a=b").expect("tokenizes"), vec!["a", "=", "b"]);
    }

    #[test]
    fn malformed_lines_are_refused() {
        assert_eq!(tokenize("\"open"), Err(NutError::UnterminatedQuote));
        assert_eq!(tokenize("trailing\\"), Err(NutError::DanglingBackslash));
        assert_eq!(
            tokenize(&"x".repeat(MAX_LINE_BYTES + 1)),
            Err(NutError::LineTooLong {
                len: MAX_LINE_BYTES + 1,
                limit: MAX_LINE_BYTES
            })
        );
        assert_eq!(
            tokenize(&"a ".repeat(MAX_ELEMENTS + 4)),
            Err(NutError::TooManyElements {
                count: MAX_ELEMENTS + 1,
                limit: MAX_ELEMENTS
            })
        );
    }

    #[test]
    fn decodes_the_modelled_lines() {
        assert_eq!(
            decode_line("BEGIN LIST UPS").expect("decodes"),
            NutLine::BeginList {
                kind: ListKind::Ups,
                ups: None
            }
        );
        assert_eq!(
            decode_line("BEGIN LIST VAR su700").expect("decodes"),
            NutLine::BeginList {
                kind: ListKind::Var,
                ups: Some("su700".to_string())
            }
        );
        assert_eq!(
            decode_line("END LIST VAR su700").expect("decodes"),
            NutLine::EndList {
                kind: ListKind::Var,
                ups: Some("su700".to_string())
            }
        );
        assert_eq!(
            decode_line("UPS su700 \"APC Smart-UPS 700\"").expect("decodes"),
            NutLine::Ups {
                name: "su700".to_string(),
                description: "APC Smart-UPS 700".to_string()
            }
        );
        assert_eq!(
            decode_line("VAR su700 ups.status \"OB DISCHRG\"").expect("decodes"),
            NutLine::Var {
                ups: "su700".to_string(),
                name: "ups.status".to_string(),
                value: "OB DISCHRG".to_string()
            }
        );
        assert_eq!(
            decode_line("OK Goodbye").expect("decodes"),
            NutLine::Ok {
                extra: vec!["Goodbye".to_string()]
            }
        );
        assert_eq!(
            decode_line("ERR DATA-STALE").expect("decodes"),
            NutLine::Err {
                code: NutErrorCode::DataStale,
                extra: Vec::new()
            }
        );
    }

    #[test]
    fn tolerates_a_trailing_carriage_return() {
        assert_eq!(
            decode_line("BEGIN LIST UPS\r").expect("decodes"),
            NutLine::BeginList {
                kind: ListKind::Ups,
                ups: None
            }
        );
    }

    #[test]
    fn an_unmodelled_verb_is_data_not_a_failure() {
        assert_eq!(
            decode_line("ALREADY-ATTACHED something").expect("decodes"),
            NutLine::Other {
                verb: "ALREADY-ATTACHED".to_string(),
                elements: vec!["ALREADY-ATTACHED".to_string(), "something".to_string()]
            }
        );
    }

    #[test]
    fn short_lines_are_refused_with_the_missing_element_named() {
        assert_eq!(
            decode_line("BEGIN"),
            Err(NutError::MissingElement {
                verb: "BEGIN",
                expected: "LIST"
            })
        );
        assert_eq!(
            decode_line("BEGIN LIST"),
            Err(NutError::MissingElement {
                verb: "BEGIN",
                expected: "list kind"
            })
        );
        assert_eq!(
            decode_line("BEGIN LIST VAR"),
            Err(NutError::MissingElement {
                verb: "BEGIN",
                expected: "UPS name"
            })
        );
        assert_eq!(
            decode_line("UPS su700"),
            Err(NutError::MissingElement {
                verb: "UPS",
                expected: "description"
            })
        );
        assert_eq!(
            decode_line("VAR su700 ups.status"),
            Err(NutError::MissingElement {
                verb: "VAR",
                expected: "value"
            })
        );
        assert_eq!(decode_line("ERR"), Err(NutError::MissingErrorName));
        assert_eq!(decode_line("   "), Err(NutError::EmptyLine));
    }

    #[test]
    fn every_published_error_name_round_trips() {
        for name in [
            "ACCESS-DENIED",
            "UNKNOWN-UPS",
            "VAR-NOT-SUPPORTED",
            "CMD-NOT-SUPPORTED",
            "INVALID-ARGUMENT",
            "INSTCMD-FAILED",
            "SET-FAILED",
            "READONLY",
            "TOO-LONG",
            "FEATURE-NOT-SUPPORTED",
            "FEATURE-NOT-CONFIGURED",
            "ALREADY-SSL-MODE",
            "DRIVER-NOT-CONNECTED",
            "DATA-STALE",
            "ALREADY-LOGGED-IN",
            "INVALID-PASSWORD",
            "ALREADY-SET-PASSWORD",
            "INVALID-USERNAME",
            "ALREADY-SET-USERNAME",
            "USERNAME-REQUIRED",
            "PASSWORD-REQUIRED",
            "UNKNOWN-COMMAND",
            "INVALID-VALUE",
        ] {
            let code = NutErrorCode::parse(name);
            assert_eq!(code.as_str(), name, "{name} must round trip");
            assert_ne!(code, NutErrorCode::Other(name.to_string()));
        }
        assert_eq!(
            NutErrorCode::parse("access-denied"),
            NutErrorCode::AccessDenied,
            "the name is matched case-insensitively"
        );
        assert_eq!(
            NutErrorCode::parse("SOMETHING-NEW").as_str(),
            "SOMETHING-NEW"
        );
    }

    #[test]
    fn error_classification_matches_the_published_meaning() {
        assert!(NutErrorCode::AccessDenied.is_credential_required());
        assert!(NutErrorCode::UsernameRequired.is_credential_required());
        assert!(NutErrorCode::PasswordRequired.is_credential_required());
        assert!(!NutErrorCode::DataStale.is_credential_required());

        assert!(NutErrorCode::DataStale.is_stale());
        assert!(NutErrorCode::DriverNotConnected.is_stale());
        assert!(!NutErrorCode::UnknownUps.is_stale());

        assert!(NutErrorCode::UnknownUps.is_unknown_ups());
        assert!(!NutErrorCode::VarNotSupported.is_unknown_ups());
    }

    #[test]
    fn commands_encode_to_the_documented_lines() {
        assert_eq!(NutCommand::ListUps.encode().expect("encodes"), "LIST UPS\n");
        assert_eq!(
            NutCommand::ListVar {
                ups: "su700".to_string()
            }
            .encode()
            .expect("encodes"),
            "LIST VAR su700\n"
        );
        assert_eq!(
            NutCommand::GetVar {
                ups: "su700".to_string(),
                var: "ups.status".to_string()
            }
            .encode()
            .expect("encodes"),
            "GET VAR su700 ups.status\n"
        );
        assert_eq!(NutCommand::Logout.encode().expect("encodes"), "LOGOUT\n");
        assert_eq!(encode_list_ups(), "LIST UPS\n");
        assert_eq!(encode_logout(), "LOGOUT\n");
    }

    #[test]
    fn a_name_that_would_break_the_element_grammar_is_refused() {
        for hostile in [
            "",
            "two words",
            "quote\"inside",
            "hash#inside",
            "back\\slash",
            "new\nline",
            "tab\there",
            "eq=uals",
            "nul\u{0}byte",
            "emoji💡",
        ] {
            assert!(
                encode_list_var(hostile).is_err(),
                "{hostile:?} must not become a command argument"
            );
        }
        assert!(encode_list_var(&"a".repeat(MAX_TOKEN_CHARS + 1)).is_err());
        assert!(encode_list_var(&"a".repeat(MAX_TOKEN_CHARS)).is_ok());
    }

    #[test]
    fn a_response_block_decodes_and_is_bounded() {
        let text = "BEGIN LIST UPS\nUPS su700 \"APC Smart-UPS 700\"\nEND LIST UPS\n";
        let lines = decode_response(text).expect("decodes");
        assert_eq!(lines.len(), 3);

        let too_many = "BEGIN LIST UPS\n".repeat(MAX_LINES_PER_RESPONSE + 1);
        assert!(matches!(
            decode_response(&too_many),
            Err(NutError::TooManyLines { .. })
        ));
    }
}

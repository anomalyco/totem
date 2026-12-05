//! What a device's answer to a request means for the person who asked.
//!
//! An integration answers every request it handles. When it could not do what was asked it
//! still answers, with a payload that says `"ok": false` and a short code (`adapter.error@1`).
//! Every client reads that answer the same way: as a refusal, never as done.

/// Why a device did not do what was asked: the one definition every reader of answers uses.
pub use totem_core::answer::Refusal;

/// How a client says a [`Refusal`].
pub trait RefusalWords {
    /// The code a client reports it under.
    fn code(self) -> &'static str;
    /// One plain sentence about it, for the device called `name`.
    fn message(self, name: &str) -> String;
}

impl RefusalWords for Refusal {
    fn code(self) -> &'static str {
        match self {
            Self::Unreachable => "device_unreachable",
            Self::NotAccepted => "not_accepted",
            Self::Failed => "device_failed",
        }
    }

    fn message(self, name: &str) -> String {
        match self {
            Self::Unreachable => format!(
                "{name} didn't answer, so nothing changed. Check that it is powered and on the \
                 network, then try again."
            ),
            Self::NotAccepted => format!(
                "{name} didn't accept that, so nothing changed. Run `totem devices` to see what \
                 it can do."
            ),
            Self::Failed => format!(
                "{name} could not do that, so nothing changed. Run `totem status` to see whether \
                 its integration has a problem."
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_refusal_never_repeats_the_integrations_own_words() {
        for refusal in [Refusal::Unreachable, Refusal::NotAccepted, Refusal::Failed] {
            let message = refusal.message("Strip");
            assert!(message.starts_with("Strip "), "{message}");
            assert!(message.contains("nothing changed"), "{message}");
        }
    }
}

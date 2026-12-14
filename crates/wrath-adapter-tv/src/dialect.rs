//! The five television dialects this adapter speaks, as one small pure value.
//!
//! Every other module keys off [`TvDialect`]: which port a device is reached on, whether the
//! transport is a WebSocket or plain HTTP, which discovery fingerprint identifies it, and which
//! parts of the Wrath vocabulary a device can actually answer. Keeping it here rather than inside
//! the codec means the discovery module and the codec can both name it without depending on each
//! other.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_tv::dialect::TvDialect;
//!
//! assert_eq!(TvDialect::from_word("webos"), Some(TvDialect::Webos));
//! assert_eq!(TvDialect::Roku.default_port(), 8060);
//! assert!(TvDialect::Tizen.is_websocket());
//! assert!(!TvDialect::Bravia.is_websocket());
//! ```

use super::endpoint;

/// One television protocol family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum TvDialect {
    /// LG webOS, over the SSAP WebSocket.
    Webos,
    /// Samsung Tizen, over the remote-control WebSocket.
    Tizen,
    /// Sony Bravia, over local JSON-RPC on HTTP.
    Bravia,
    /// Roku, over the External Control Protocol on HTTP.
    Roku,
    /// Hisense and Vidaa televisions, over the MQTT broker on port 36669.
    Vidaa,
}

impl TvDialect {
    /// Every dialect, in a stable order.
    #[must_use]
    pub const fn all() -> &'static [TvDialect] {
        &[Self::Webos, Self::Tizen, Self::Bravia, Self::Roku, Self::Vidaa]
    }

    /// The wire word for this dialect, as it appears in configuration and in payloads.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Webos => "webos",
            Self::Tizen => "tizen",
            Self::Bravia => "bravia",
            Self::Roku => "roku",
            Self::Vidaa => "vidaa",
        }
    }

    /// Maps a configuration word onto a dialect, ignoring case and surrounding whitespace.
    ///
    /// A vendor spelling (`lg`, `samsung`, `sony`) is accepted alongside the canonical word, and
    /// anything else is refused rather than guessed at.
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        if word.is_empty() || word.len() > 32 {
            return None;
        }
        match word.trim().to_ascii_lowercase().as_str() {
            "webos" | "lg" | "lg-webos" | "webos-tv" => Some(Self::Webos),
            "tizen" | "samsung" | "samsung-tizen" => Some(Self::Tizen),
            "bravia" | "sony" | "sony-bravia" => Some(Self::Bravia),
            "roku" | "ecp" | "roku-ecp" => Some(Self::Roku),
            "vidaa" | "hisense" | "hisense-vidaa" | "vidaa-tv" => Some(Self::Vidaa),
            _ => None,
        }
    }

    /// The port a device of this dialect is reached on by default.
    #[must_use]
    pub const fn default_port(self) -> u16 {
        match self {
            Self::Webos => endpoint::DEFAULT_WEBOS_PORT,
            Self::Tizen => endpoint::DEFAULT_TIZEN_PORT,
            Self::Bravia => endpoint::DEFAULT_BRAVIA_PORT,
            Self::Roku => endpoint::DEFAULT_ROKU_PORT,
            Self::Vidaa => crate::vidaa::DEFAULT_PORT,
        }
    }

    /// The TLS port a device of this dialect is reached on, when it has one.
    #[must_use]
    pub const fn secure_port(self) -> Option<u16> {
        match self {
            Self::Webos => Some(endpoint::DEFAULT_WEBOS_SECURE_PORT),
            Self::Tizen => Some(endpoint::DEFAULT_TIZEN_SECURE_PORT),
            Self::Bravia | Self::Roku => None,
            Self::Vidaa => Some(crate::vidaa::DEFAULT_PORT),
        }
    }

    /// Whether this dialect's control channel is a WebSocket.
    #[must_use]
    pub const fn is_websocket(self) -> bool {
        matches!(self, Self::Webos | Self::Tizen)
    }

    /// Whether this dialect can report its own power state.
    #[must_use]
    pub const fn reports_power(self) -> bool {
        matches!(self, Self::Bravia | Self::Roku | Self::Vidaa)
    }

    /// Whether this dialect can report an absolute volume.
    #[must_use]
    pub const fn reports_volume(self) -> bool {
        matches!(self, Self::Webos | Self::Bravia | Self::Vidaa)
    }

    /// Whether this dialect can report a mute flag.
    #[must_use]
    pub const fn reports_mute(self) -> bool {
        matches!(self, Self::Webos | Self::Bravia)
    }

    /// Whether this dialect can list the inputs or applications it offers.
    #[must_use]
    pub const fn reports_inputs(self) -> bool {
        matches!(self, Self::Webos | Self::Bravia | Self::Roku | Self::Vidaa)
    }

    /// Whether this dialect can report a media transport state.
    #[must_use]
    pub const fn reports_transport(self) -> bool {
        matches!(self, Self::Roku)
    }
}

impl std::fmt::Display for TvDialect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_dialect_has_a_stable_word_and_default_port() {
        assert_eq!(TvDialect::all().len(), 5);
        for dialect in TvDialect::all() {
            assert_eq!(TvDialect::from_word(dialect.as_str()), Some(*dialect));
            assert_eq!(dialect.to_string(), dialect.as_str());
            assert!(dialect.default_port() > 0);
        }
        assert_eq!(TvDialect::Webos.default_port(), 3000);
        assert_eq!(TvDialect::Tizen.default_port(), 8001);
        assert_eq!(TvDialect::Bravia.default_port(), 80);
        assert_eq!(TvDialect::Roku.default_port(), 8060);
        assert_eq!(TvDialect::Vidaa.default_port(), 36669);
    }

    #[test]
    fn vendor_spellings_are_accepted_and_anything_else_is_refused() {
        for (word, expected) in [
            ("webos", TvDialect::Webos),
            ("LG", TvDialect::Webos),
            (" lg-webos ", TvDialect::Webos),
            ("samsung", TvDialect::Tizen),
            ("TIZEN", TvDialect::Tizen),
            ("sony", TvDialect::Bravia),
            ("bravia", TvDialect::Bravia),
            ("roku", TvDialect::Roku),
            ("ecp", TvDialect::Roku),
            ("vidaa", TvDialect::Vidaa),
            ("Hisense", TvDialect::Vidaa),
        ] {
            assert_eq!(TvDialect::from_word(word), Some(expected), "{word}");
        }
        let long = "x".repeat(33);
        for word in ["", "   ", "vizio", "appletv", "firetv", long.as_str()] {
            assert_eq!(TvDialect::from_word(word), None, "{word:?}");
        }
    }

    #[test]
    fn the_capability_flags_describe_what_each_dialect_can_answer() {
        assert!(TvDialect::Webos.is_websocket());
        assert!(TvDialect::Tizen.is_websocket());
        assert!(!TvDialect::Bravia.is_websocket());
        assert!(!TvDialect::Roku.is_websocket());
        assert!(!TvDialect::Vidaa.is_websocket());

        assert_eq!(TvDialect::Webos.secure_port(), Some(3001));
        assert_eq!(TvDialect::Tizen.secure_port(), Some(8002));
        assert_eq!(TvDialect::Bravia.secure_port(), None);
        assert_eq!(TvDialect::Roku.secure_port(), None);
        assert_eq!(TvDialect::Vidaa.secure_port(), Some(36669));

        assert!(TvDialect::Bravia.reports_power());
        assert!(TvDialect::Roku.reports_power());
        assert!(TvDialect::Vidaa.reports_power());
        assert!(!TvDialect::Webos.reports_power());
        assert!(!TvDialect::Tizen.reports_power());

        assert!(TvDialect::Webos.reports_volume());
        assert!(TvDialect::Bravia.reports_volume());
        assert!(TvDialect::Vidaa.reports_volume());
        assert!(!TvDialect::Roku.reports_volume());
        assert!(!TvDialect::Tizen.reports_volume());

        assert!(TvDialect::Webos.reports_mute());
        assert!(TvDialect::Bravia.reports_mute());
        assert!(!TvDialect::Tizen.reports_mute());

        assert!(TvDialect::Webos.reports_inputs());
        assert!(TvDialect::Bravia.reports_inputs());
        assert!(TvDialect::Vidaa.reports_inputs());
        assert!(TvDialect::Roku.reports_inputs());
        assert!(!TvDialect::Tizen.reports_inputs());

        assert!(TvDialect::Roku.reports_transport());
        assert!(!TvDialect::Webos.reports_transport());
    }
}

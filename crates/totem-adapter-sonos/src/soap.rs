//! Pure UPnP SOAP: the calls a Sonos speaker accepts, and the replies it sends back.
//!
//! A Sonos control point is three UPnP services reached over one HTTP `POST` per action:
//!
//! | Service | What it does |
//! | --- | --- |
//! | `AVTransport:1` | transport: play, pause, stop, next, previous, seek, set the URI, report state |
//! | `RenderingControl:1` | volume and mute |
//! | `ZoneGroupTopology:1` | which speakers are grouped, and which one coordinates |
//!
//! Every action is a value ([`SoapCall`]) and every reply is a value ([`SoapOutcome`]). The
//! envelope is built from fixed literals plus arguments that are XML-escaped on the way in, so a
//! track URI or a seek target can never become markup; the reply is read through the bounded
//! parser in [`crate::xml`], matched on local element names so a namespace prefix a speaker
//! happens to use cannot change the meaning.
//!
//! Nothing here opens a socket: the host performs the request this module describes.
//!
//! # Example
//!
//! ```
//! use totem_adapter_sonos::soap::{self, SoapCall, SoapOutcome};
//!
//! let call = SoapCall::set_volume(42);
//! assert_eq!(call.soap_action_header(), "\"urn:schemas-upnp-org:service:RenderingControl:1#SetVolume\"");
//! assert!(call.envelope().contains("<DesiredVolume>42</DesiredVolume>"));
//!
//! let reply = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
//!     <u:GetVolumeResponse xmlns:u="urn:schemas-upnp-org:service:RenderingControl:1">
//!       <CurrentVolume>42</CurrentVolume>
//!     </u:GetVolumeResponse></s:Body></s:Envelope>"#;
//! let outcome = soap::parse_response_for_status("GetVolume", 200, reply)?;
//! assert_eq!(soap::volume_percent(&outcome)?, 42);
//! # Ok::<(), totem_adapter_sdk::pure::AlgebraError>(())
//! ```

use totem_adapter_sdk::pure::AlgebraError;

use super::xml;

/// Service URN of `AVTransport:1`.
pub const AV_TRANSPORT_URN: &str = "urn:schemas-upnp-org:service:AVTransport:1";
/// Service URN of `RenderingControl:1`.
pub const RENDERING_CONTROL_URN: &str = "urn:schemas-upnp-org:service:RenderingControl:1";
/// Service URN of `ZoneGroupTopology:1`.
pub const ZONE_GROUP_TOPOLOGY_URN: &str = "urn:schemas-upnp-org:service:ZoneGroupTopology:1";

/// Control endpoint of `AVTransport:1` on a speaker.
pub const AV_TRANSPORT_CONTROL_PATH: &str = "/MediaRenderer/AVTransport/Control";
/// Event endpoint of `AVTransport:1` on a speaker.
pub const AV_TRANSPORT_EVENT_PATH: &str = "/MediaRenderer/AVTransport/Event";
/// Control endpoint of `RenderingControl:1` on a speaker.
pub const RENDERING_CONTROL_CONTROL_PATH: &str = "/MediaRenderer/RenderingControl/Control";
/// Event endpoint of `RenderingControl:1` on a speaker.
pub const RENDERING_CONTROL_EVENT_PATH: &str = "/MediaRenderer/RenderingControl/Event";
/// Control endpoint of `ZoneGroupTopology:1` on a speaker.
pub const ZONE_GROUP_TOPOLOGY_CONTROL_PATH: &str = "/ZoneGroupTopology/Control";
/// Event endpoint of `ZoneGroupTopology:1` on a speaker.
pub const ZONE_GROUP_TOPOLOGY_EVENT_PATH: &str = "/ZoneGroupTopology/Event";

/// SOAP envelope namespace.
pub const SOAP_ENVELOPE_NS: &str = "http://schemas.xmlsoap.org/soap/envelope/";
/// SOAP encoding style declared on the envelope.
pub const SOAP_ENCODING_STYLE: &str = "http://schemas.xmlsoap.org/soap/encoding/";
/// `Content-Type` a UPnP control request carries.
pub const SOAP_CONTENT_TYPE: &str = "text/xml; charset=\"utf-8\"";

/// The only `InstanceID` a single-zone speaker uses.
pub const DEFAULT_INSTANCE_ID: u32 = 0;
/// The only `Channel` this adapter reads or writes.
pub const MASTER_CHANNEL: &str = "Master";
/// Most arguments one call may carry.
pub const MAX_ARGS: usize = 16;
/// Longest argument value accepted, in bytes.
pub const MAX_ARG_VALUE_BYTES: usize = 8192;
/// Longest `faultstring` copied out of a fault, in characters.
pub const MAX_FAULT_CHARS: usize = 256;

/// One UPnP service this adapter speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SoapService {
    /// Transport control and state.
    AvTransport,
    /// Volume and mute.
    RenderingControl,
    /// Group membership and coordinator.
    ZoneGroupTopology,
}

impl SoapService {
    /// The service URN.
    #[must_use]
    pub const fn urn(self) -> &'static str {
        match self {
            Self::AvTransport => AV_TRANSPORT_URN,
            Self::RenderingControl => RENDERING_CONTROL_URN,
            Self::ZoneGroupTopology => ZONE_GROUP_TOPOLOGY_URN,
        }
    }

    /// The control endpoint path on a speaker.
    #[must_use]
    pub const fn control_path(self) -> &'static str {
        match self {
            Self::AvTransport => AV_TRANSPORT_CONTROL_PATH,
            Self::RenderingControl => RENDERING_CONTROL_CONTROL_PATH,
            Self::ZoneGroupTopology => ZONE_GROUP_TOPOLOGY_CONTROL_PATH,
        }
    }

    /// The GENA event endpoint path on a speaker.
    #[must_use]
    pub const fn event_path(self) -> &'static str {
        match self {
            Self::AvTransport => AV_TRANSPORT_EVENT_PATH,
            Self::RenderingControl => RENDERING_CONTROL_EVENT_PATH,
            Self::ZoneGroupTopology => ZONE_GROUP_TOPOLOGY_EVENT_PATH,
        }
    }

    /// The service named by a URN, if it is one this adapter speaks.
    #[must_use]
    pub fn from_urn(urn: &str) -> Option<Self> {
        match urn {
            AV_TRANSPORT_URN => Some(Self::AvTransport),
            RENDERING_CONTROL_URN => Some(Self::RenderingControl),
            ZONE_GROUP_TOPOLOGY_URN => Some(Self::ZoneGroupTopology),
            _ => None,
        }
    }

    /// The service named by an event endpoint path, if it is one this adapter subscribes to.
    #[must_use]
    pub fn from_event_path(path: &str) -> Option<Self> {
        match path {
            AV_TRANSPORT_EVENT_PATH => Some(Self::AvTransport),
            RENDERING_CONTROL_EVENT_PATH => Some(Self::RenderingControl),
            ZONE_GROUP_TOPOLOGY_EVENT_PATH => Some(Self::ZoneGroupTopology),
            _ => None,
        }
    }
}

/// One SOAP action, described as a value.
///
/// Arguments keep insertion order, so the same call always serializes to the same bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoapCall {
    /// Which service owns the action.
    pub service: SoapService,
    /// The action name, for example `Play` or `SetVolume`.
    pub action: String,
    /// Ordered `(name, value)` arguments. Values are escaped when the envelope is built.
    pub args: Vec<(String, String)>,
}

impl SoapCall {
    /// Builds a call from an action name and ordered arguments.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::Encode`] when the action name is not a plain ASCII identifier, when there
    /// are more than [`MAX_ARGS`] arguments, or when an argument name is not a plain ASCII
    /// identifier.
    pub fn new(
        service: SoapService,
        action: &str,
        args: Vec<(&str, String)>,
    ) -> Result<Self, AlgebraError> {
        if !is_identifier(action) {
            return Err(encode("soap action name must be an ASCII identifier"));
        }
        if args.len() > MAX_ARGS {
            return Err(encode("soap call carries too many arguments"));
        }
        let mut out: Vec<(String, String)> = Vec::with_capacity(args.len());
        for (name, value) in args {
            if !is_identifier(name) {
                return Err(encode("soap argument name must be an ASCII identifier"));
            }
            if value.len() > MAX_ARG_VALUE_BYTES {
                return Err(encode("soap argument value is over the length cap"));
            }
            out.push((name.to_owned(), value));
        }
        Ok(Self {
            service,
            action: action.to_owned(),
            args: out,
        })
    }

    /// `AVTransport` `Play`.
    #[must_use]
    pub fn play() -> Self {
        Self::transport("Play", Vec::new())
    }

    /// `AVTransport` `Pause`.
    #[must_use]
    pub fn pause() -> Self {
        Self::transport("Pause", Vec::new())
    }

    /// `AVTransport` `Stop`.
    #[must_use]
    pub fn stop() -> Self {
        Self::transport("Stop", Vec::new())
    }

    /// `AVTransport` `Next`.
    #[must_use]
    pub fn next() -> Self {
        Self::transport("Next", Vec::new())
    }

    /// `AVTransport` `Previous`.
    #[must_use]
    pub fn previous() -> Self {
        Self::transport("Previous", Vec::new())
    }

    /// `AVTransport` `Seek` in `REL_TIME` (or another unit) to `target`.
    #[must_use]
    pub fn seek(unit: &str, target: &str) -> Self {
        Self::transport(
            "Seek",
            vec![("Unit", unit.to_owned()), ("Target", target.to_owned())],
        )
    }

    /// `AVTransport` `SetAVTransportURI`.
    #[must_use]
    pub fn set_av_transport_uri(uri: &str, metadata: &str) -> Self {
        Self::transport(
            "SetAVTransportURI",
            vec![
                ("CurrentURI", uri.to_owned()),
                ("CurrentURIMetaData", metadata.to_owned()),
            ],
        )
    }

    /// `AVTransport` `GetTransportInfo`.
    #[must_use]
    pub fn get_transport_info() -> Self {
        Self::transport("GetTransportInfo", Vec::new())
    }

    /// `AVTransport` `GetPositionInfo`.
    #[must_use]
    pub fn get_position_info() -> Self {
        Self::transport("GetPositionInfo", Vec::new())
    }

    /// `AVTransport` `BecomeCoordinatorOfStandaloneGroup`, which leaves whatever group the
    /// speaker is in.
    #[must_use]
    pub fn become_coordinator_of_standalone_group() -> Self {
        Self::transport("BecomeCoordinatorOfStandaloneGroup", Vec::new())
    }

    /// `RenderingControl` `GetVolume` on the master channel.
    #[must_use]
    pub fn get_volume() -> Self {
        Self::rendering("GetVolume", Vec::new())
    }

    /// `RenderingControl` `SetVolume` on the master channel, `0..=100`.
    #[must_use]
    pub fn set_volume(percent: u8) -> Self {
        Self::rendering("SetVolume", vec![("DesiredVolume", percent.to_string())])
    }

    /// `RenderingControl` `GetMute` on the master channel.
    #[must_use]
    pub fn get_mute() -> Self {
        Self::rendering("GetMute", Vec::new())
    }

    /// `RenderingControl` `SetMute` on the master channel.
    #[must_use]
    pub fn set_mute(muted: bool) -> Self {
        Self::rendering(
            "SetMute",
            vec![("DesiredMute", bool_word(muted).to_owned())],
        )
    }

    /// `ZoneGroupTopology` `GetZoneGroupState`.
    #[must_use]
    pub fn get_zone_group_state() -> Self {
        Self {
            service: SoapService::ZoneGroupTopology,
            action: "GetZoneGroupState".to_owned(),
            args: Vec::new(),
        }
    }

    /// The value of the `SOAPACTION` header, quoted as UPnP requires.
    #[must_use]
    pub fn soap_action_header(&self) -> String {
        format!("\"{}#{}\"", self.service.urn(), self.action)
    }

    /// Every header a control request carries.
    #[must_use]
    pub fn headers(&self) -> Vec<(String, String)> {
        vec![
            ("SOAPACTION".to_owned(), self.soap_action_header()),
            ("Content-Type".to_owned(), SOAP_CONTENT_TYPE.to_owned()),
        ]
    }

    /// The control endpoint path this call is posted to.
    #[must_use]
    pub fn path(&self) -> &'static str {
        self.service.control_path()
    }

    /// The SOAP envelope for this call.
    #[must_use]
    pub fn envelope(&self) -> String {
        let mut out = String::with_capacity(256);
        out.push_str("<?xml version=\"1.0\" encoding=\"utf-8\"?>");
        out.push_str("<s:Envelope xmlns:s=\"");
        out.push_str(SOAP_ENVELOPE_NS);
        out.push_str("\" s:encodingStyle=\"");
        out.push_str(SOAP_ENCODING_STYLE);
        out.push_str("\"><s:Body><u:");
        out.push_str(&self.action);
        out.push_str(" xmlns:u=\"");
        out.push_str(self.service.urn());
        out.push_str("\">");
        for (name, value) in &self.args {
            out.push('<');
            out.push_str(name);
            out.push('>');
            out.push_str(&xml::escape_text(value));
            out.push_str("</");
            out.push_str(name);
            out.push('>');
        }
        out.push_str("</u:");
        out.push_str(&self.action);
        out.push_str("></s:Body></s:Envelope>");
        out
    }

    /// An `AVTransport` call with the default `InstanceID`.
    fn transport(action: &str, mut args: Vec<(&str, String)>) -> Self {
        let mut all: Vec<(&str, String)> = vec![("InstanceID", DEFAULT_INSTANCE_ID.to_string())];
        all.append(&mut args);
        Self {
            service: SoapService::AvTransport,
            action: action.to_owned(),
            args: all
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        }
    }

    /// A `RenderingControl` call with the default `InstanceID` and master `Channel`.
    fn rendering(action: &str, mut args: Vec<(&str, String)>) -> Self {
        let mut all: Vec<(&str, String)> = vec![
            ("InstanceID", DEFAULT_INSTANCE_ID.to_string()),
            ("Channel", MASTER_CHANNEL.to_owned()),
        ];
        all.append(&mut args);
        Self {
            service: SoapService::RenderingControl,
            action: action.to_owned(),
            args: all
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        }
    }
}

/// One parsed SOAP reply: either the action's response elements or a fault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SoapOutcome {
    /// The response element's direct children, as `(local name, trimmed text)` pairs.
    Response(Vec<(String, String)>),
    /// A SOAP fault. Both fields are bounded copies of device text.
    Fault {
        /// `faultcode`, for example `s:Client`.
        code: String,
        /// `faultstring`, for example `UPnPError`.
        string: String,
    },
}

impl SoapOutcome {
    /// The value of one response element, matched on its local name.
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&str> {
        match self {
            Self::Response(pairs) => pairs
                .iter()
                .find(|(key, _)| key == name)
                .map(|(_, value)| value.as_str()),
            Self::Fault { .. } => None,
        }
    }

    /// Whether the speaker refused the action.
    #[must_use]
    pub fn is_fault(&self) -> bool {
        matches!(self, Self::Fault { .. })
    }

    /// The error a fault becomes, or `None` for a successful response.
    #[must_use]
    pub fn fault_error(&self) -> Option<AlgebraError> {
        match self {
            Self::Fault { code, string } => Some(AlgebraError::UnsupportedCommand {
                message: format!("upnp fault {code}: {string}"),
            }),
            Self::Response(_) => None,
        }
    }

    /// The response pairs, or the fault as an error.
    ///
    /// # Errors
    ///
    /// [`AlgebraError::UnsupportedCommand`] when the speaker answered with a fault.
    pub fn pairs(&self) -> Result<&[(String, String)], AlgebraError> {
        match self {
            Self::Response(pairs) => Ok(pairs.as_slice()),
            Self::Fault { .. } => Err(self.fault_error().expect("fault has an error")),
        }
    }
}

/// Parses a SOAP reply body for `action`.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the body is not a SOAP envelope, or carries neither the
/// action's response element nor a fault.
pub fn parse_response(action: &str, body: &[u8]) -> Result<SoapOutcome, AlgebraError> {
    let document = xml::parse(body)?;
    let soap_body = document
        .descendant("Body")
        .ok_or_else(|| decode("soap reply has no Body element"))?;

    if let Some(fault) = soap_body.child("Fault") {
        let code = bounded(fault.text_of_descendant("faultcode").unwrap_or_default());
        let string = bounded(fault.text_of_descendant("faultstring").unwrap_or_default());
        return Ok(SoapOutcome::Fault { code, string });
    }

    let response_name = format!("{action}Response");
    let response = soap_body
        .child(&response_name)
        .ok_or_else(|| decode(format!("soap reply has no {response_name} element")))?;

    let pairs = response
        .children
        .iter()
        .map(|child| (child.local_name().to_owned(), child.text.trim().to_owned()))
        .collect();
    Ok(SoapOutcome::Response(pairs))
}

/// Parses a reply together with the HTTP status that carried it.
///
/// A speaker answers a refused action with `500` and a fault body, so a fault is read rather
/// than reported as a transport failure. Any other non-2xx status is reported as-is.
///
/// # Errors
///
/// [`AlgebraError::UnexpectedStatus`] for a status that is neither 2xx nor a `500` carrying a
/// parseable fault, and [`AlgebraError::Decode`] for a body that cannot be parsed.
pub fn parse_response_for_status(
    action: &str,
    status: u16,
    body: &[u8],
) -> Result<SoapOutcome, AlgebraError> {
    if (200..300).contains(&status) || status == 500 {
        let outcome = parse_response(action, body)?;
        if status == 500 && !outcome.is_fault() {
            return Err(AlgebraError::UnexpectedStatus {
                status,
                message: format!("{action} returned HTTP 500 without a soap fault"),
            });
        }
        return Ok(outcome);
    }
    Err(AlgebraError::UnexpectedStatus {
        status,
        message: format!("{action} returned HTTP {status}"),
    })
}

/// `AVTransport` `GetTransportInfo` values.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TransportInfo {
    /// `CurrentTransportState`, for example `PLAYING`, `PAUSED_PLAYBACK`, `STOPPED`.
    pub state: String,
    /// `CurrentTransportStatus`, for example `OK`.
    pub status: String,
    /// `CurrentSpeed`, usually `1`.
    pub speed: String,
}

/// `AVTransport` `GetPositionInfo` values.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PositionInfo {
    /// `TrackURI`: what the speaker is playing, or an `x-rincon:` group pointer.
    pub track_uri: String,
    /// `TrackDuration` as `H:MM:SS`, or `NOT_IMPLEMENTED`.
    pub track_duration: String,
    /// `RelTime` as `H:MM:SS`.
    pub rel_time: String,
    /// `TrackMetaData`: DIDL-Lite XML, kept as text.
    pub track_meta_data: String,
    /// `AVTransportURIMetaData`, kept as text.
    pub uri_meta_data: String,
}

/// Reads `GetTransportInfo` values out of a reply.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for a fault, [`AlgebraError::Decode`] when
/// `CurrentTransportState` is missing.
pub fn transport_info(outcome: &SoapOutcome) -> Result<TransportInfo, AlgebraError> {
    let pairs = outcome.pairs()?;
    let state = value_of(pairs, "CurrentTransportState")
        .ok_or_else(|| decode("GetTransportInfo reply has no CurrentTransportState"))?;
    Ok(TransportInfo {
        state: bounded(state),
        status: bounded(value_of(pairs, "CurrentTransportStatus").unwrap_or_default()),
        speed: bounded(value_of(pairs, "CurrentSpeed").unwrap_or_default()),
    })
}

/// Reads `GetPositionInfo` values out of a reply.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for a fault.
pub fn position_info(outcome: &SoapOutcome) -> Result<PositionInfo, AlgebraError> {
    let pairs = outcome.pairs()?;
    Ok(PositionInfo {
        track_uri: bounded(value_of(pairs, "TrackURI").unwrap_or_default()),
        track_duration: bounded(value_of(pairs, "TrackDuration").unwrap_or_default()),
        rel_time: bounded(value_of(pairs, "RelTime").unwrap_or_default()),
        track_meta_data: bounded(value_of(pairs, "TrackMetaData").unwrap_or_default()),
        uri_meta_data: bounded(value_of(pairs, "AVTransportURIMetaData").unwrap_or_default()),
    })
}

/// Reads `GetVolume` out of a reply, as a percentage in `0..=100`.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for a fault, [`AlgebraError::Decode`] when
/// `CurrentVolume` is missing, is not a decimal number, or is above 100.
pub fn volume_percent(outcome: &SoapOutcome) -> Result<u8, AlgebraError> {
    let pairs = outcome.pairs()?;
    let raw = value_of(pairs, "CurrentVolume")
        .ok_or_else(|| decode("GetVolume reply has no CurrentVolume"))?;
    parse_volume_word(raw)
}

/// Parses a `0..=100` volume word.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the word is not a decimal number in `0..=100`.
pub fn parse_volume_word(raw: &str) -> Result<u8, AlgebraError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 3 || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(decode("volume is not a decimal number"));
    }
    let value: u16 = trimmed
        .parse()
        .map_err(|_| decode("volume is not a number"))?;
    if value > 100 {
        return Err(decode("volume is above 100"));
    }
    Ok(value as u8)
}

/// Reads `GetMute` out of a reply.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for a fault, [`AlgebraError::Decode`] when `CurrentMute`
/// is missing or is not a boolean word.
pub fn mute_flag(outcome: &SoapOutcome) -> Result<bool, AlgebraError> {
    let pairs = outcome.pairs()?;
    let raw =
        value_of(pairs, "CurrentMute").ok_or_else(|| decode("GetMute reply has no CurrentMute"))?;
    parse_bool_word(raw)
}

/// Parses a UPnP boolean word: `1`, `0`, `true`, `false`, `yes`, `no`.
///
/// # Errors
///
/// [`AlgebraError::Decode`] for any other word.
pub fn parse_bool_word(raw: &str) -> Result<bool, AlgebraError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "1" | "true" | "yes" => Ok(true),
        "0" | "false" | "no" => Ok(false),
        _ => Err(decode("value is not a upnp boolean word")),
    }
}

/// Reads `GetZoneGroupState` out of a reply, as the zone-group XML document.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] for a fault, [`AlgebraError::Decode`] when
/// `ZoneGroupState` is missing.
pub fn zone_group_state(outcome: &SoapOutcome) -> Result<String, AlgebraError> {
    let pairs = outcome.pairs()?;
    let raw = value_of(pairs, "ZoneGroupState")
        .ok_or_else(|| decode("GetZoneGroupState reply has no ZoneGroupState"))?;
    Ok(raw.to_owned())
}

/// The word a UPnP boolean argument is written as.
#[must_use]
pub fn bool_word(value: bool) -> &'static str {
    if value {
        "1"
    } else {
        "0"
    }
}

/// Looks one value up in a response pair list.
fn value_of<'a>(pairs: &'a [(String, String)], name: &str) -> Option<&'a str> {
    pairs
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

/// Copies device text into a bounded string.
fn bounded(raw: &str) -> String {
    raw.chars().take(MAX_FAULT_CHARS).collect()
}

/// Returns `true` for a plain ASCII identifier: a letter followed by letters, digits or `_`.
fn is_identifier(raw: &str) -> bool {
    let mut bytes = raw.bytes();
    match bytes.next() {
        Some(first) if first.is_ascii_alphabetic() => {}
        _ => return false,
    }
    bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

fn encode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Encode {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn envelope_of(call: &SoapCall) -> String {
        call.envelope()
    }

    #[test]
    fn every_action_builds_a_well_formed_envelope_with_the_right_service() {
        let calls = [
            (SoapCall::play(), SoapService::AvTransport, "Play"),
            (SoapCall::pause(), SoapService::AvTransport, "Pause"),
            (SoapCall::stop(), SoapService::AvTransport, "Stop"),
            (SoapCall::next(), SoapService::AvTransport, "Next"),
            (SoapCall::previous(), SoapService::AvTransport, "Previous"),
            (
                SoapCall::seek("REL_TIME", "0:00:30"),
                SoapService::AvTransport,
                "Seek",
            ),
            (
                SoapCall::set_av_transport_uri("x-rincon:RINCON_A", ""),
                SoapService::AvTransport,
                "SetAVTransportURI",
            ),
            (
                SoapCall::get_transport_info(),
                SoapService::AvTransport,
                "GetTransportInfo",
            ),
            (
                SoapCall::get_position_info(),
                SoapService::AvTransport,
                "GetPositionInfo",
            ),
            (
                SoapCall::become_coordinator_of_standalone_group(),
                SoapService::AvTransport,
                "BecomeCoordinatorOfStandaloneGroup",
            ),
            (
                SoapCall::get_volume(),
                SoapService::RenderingControl,
                "GetVolume",
            ),
            (
                SoapCall::set_volume(42),
                SoapService::RenderingControl,
                "SetVolume",
            ),
            (
                SoapCall::get_mute(),
                SoapService::RenderingControl,
                "GetMute",
            ),
            (
                SoapCall::set_mute(true),
                SoapService::RenderingControl,
                "SetMute",
            ),
            (
                SoapCall::get_zone_group_state(),
                SoapService::ZoneGroupTopology,
                "GetZoneGroupState",
            ),
        ];

        for (call, service, action) in calls {
            assert_eq!(call.service, service, "{action}");
            assert_eq!(call.action, action);
            let envelope = envelope_of(&call);
            assert!(envelope.contains(&format!("<u:{action} xmlns:u=\"{}\">", service.urn())));
            assert!(envelope.starts_with("<?xml version=\"1.0\" encoding=\"utf-8\"?>"));
            assert!(envelope.ends_with("</s:Body></s:Envelope>"));
            assert_eq!(
                call.headers()[0],
                (
                    "SOAPACTION".to_owned(),
                    format!("\"{}#{action}\"", service.urn())
                )
            );
            assert_eq!(call.path(), service.control_path());

            // Every envelope this crate builds must parse back through the bounded reader.
            let parsed = xml::parse(envelope.as_bytes()).expect("envelope parses");
            assert_eq!(parsed.local_name(), "Envelope");
        }
    }

    #[test]
    fn default_instance_and_channel_are_always_present() {
        let volume = SoapCall::set_volume(7);
        assert_eq!(
            volume.args,
            vec![
                ("InstanceID".to_owned(), "0".to_owned()),
                ("Channel".to_owned(), "Master".to_owned()),
                ("DesiredVolume".to_owned(), "7".to_owned()),
            ]
        );
        assert!(envelope_of(&volume).contains("<DesiredVolume>7</DesiredVolume>"));
        assert!(envelope_of(&SoapCall::set_mute(false)).contains("<DesiredMute>0</DesiredMute>"));
        assert!(envelope_of(&SoapCall::play()).contains("<InstanceID>0</InstanceID>"));
    }

    #[test]
    fn argument_values_are_escaped_and_cannot_become_markup() {
        let hostile = SoapCall::set_av_transport_uri(
            "http://192.168.1.10/a.wav\"><script>x</script>",
            "<DIDL-Lite>&</DIDL-Lite>",
        );
        let envelope = envelope_of(&hostile);
        assert!(!envelope.contains("<script>"), "{envelope}");
        assert!(envelope.contains("&lt;script&gt;"));
        assert!(envelope.contains("&amp;"));

        let parsed = xml::parse(envelope.as_bytes()).expect("escaped envelope parses");
        let body = parsed.descendant("Body").expect("body");
        let response = body.child("SetAVTransportURI").expect("action element");
        assert_eq!(
            response.child("CurrentURI").map(|e| e.text.as_str()),
            Some("http://192.168.1.10/a.wav\"><script>x</script>")
        );
    }

    #[test]
    fn hostile_action_and_argument_names_are_refused() {
        assert!(SoapCall::new(SoapService::AvTransport, "Play\"><x", Vec::new()).is_err());
        assert!(SoapCall::new(SoapService::AvTransport, "", Vec::new()).is_err());
        assert!(SoapCall::new(SoapService::AvTransport, "1Play", Vec::new()).is_err());
        assert!(SoapCall::new(
            SoapService::AvTransport,
            "Play",
            vec![("Bad Name", "x".to_owned())]
        )
        .is_err());
        assert!(SoapCall::new(
            SoapService::AvTransport,
            "Play",
            vec![("InstanceID", "x".repeat(MAX_ARG_VALUE_BYTES + 1))]
        )
        .is_err());
    }

    #[test]
    fn responses_are_read_by_local_name() {
        let body = br#"<?xml version="1.0"?>
            <s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/">
              <s:Body>
                <u:GetTransportInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1">
                  <CurrentTransportState>PLAYING</CurrentTransportState>
                  <CurrentTransportStatus>OK</CurrentTransportStatus>
                  <CurrentSpeed>1</CurrentSpeed>
                </u:GetTransportInfoResponse>
              </s:Body>
            </s:Envelope>"#;
        let outcome = parse_response("GetTransportInfo", body).expect("reply parses");
        assert!(!outcome.is_fault());
        let info = transport_info(&outcome).expect("transport info");
        assert_eq!(info.state, "PLAYING");
        assert_eq!(info.status, "OK");
        assert_eq!(info.speed, "1");
        assert_eq!(outcome.value("CurrentSpeed"), Some("1"));
        assert_eq!(outcome.value("missing"), None);
    }

    #[test]
    fn a_different_prefix_cannot_change_the_meaning() {
        let body = br#"<x:Envelope xmlns:x="http://schemas.xmlsoap.org/soap/envelope/">
            <x:Body><y:GetMuteResponse xmlns:y="urn:schemas-upnp-org:service:RenderingControl:1">
            <CurrentMute>1</CurrentMute></y:GetMuteResponse></x:Body></x:Envelope>"#;
        let outcome = parse_response("GetMute", body).expect("reply parses");
        assert!(mute_flag(&outcome).expect("mute"));
    }

    #[test]
    fn faults_are_values_not_transport_errors() {
        let body = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
            <s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>
            <detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0">
            <errorCode>701</errorCode></UPnPError></detail></s:Fault></s:Body></s:Envelope>"#;
        let outcome = parse_response_for_status("Play", 500, body).expect("fault parses");
        assert!(outcome.is_fault());
        match &outcome {
            SoapOutcome::Fault { code, string } => {
                assert_eq!(code, "s:Client");
                assert_eq!(string, "UPnPError");
            }
            other => panic!("expected a fault, got {other:?}"),
        }
        assert!(matches!(
            outcome.fault_error(),
            Some(AlgebraError::UnsupportedCommand { .. })
        ));
        assert!(transport_info(&outcome).is_err());
        assert!(outcome.pairs().is_err());
    }

    #[test]
    fn statuses_outside_the_contract_are_reported() {
        let ok = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
            <u:PlayResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1"/></s:Body></s:Envelope>"#;
        assert!(parse_response_for_status("Play", 200, ok).is_ok());
        assert!(matches!(
            parse_response_for_status("Play", 404, ok),
            Err(AlgebraError::UnexpectedStatus { status: 404, .. })
        ));
        assert!(matches!(
            parse_response_for_status("Play", 500, ok),
            Err(AlgebraError::UnexpectedStatus { status: 500, .. })
        ));
        assert!(parse_response_for_status("Play", 200, b"not xml").is_err());
        assert!(parse_response("Play", ok).is_ok());
        assert!(
            parse_response("Pause", ok).is_err(),
            "wrong response element"
        );
    }

    #[test]
    fn volume_mute_and_position_values_are_validated() {
        let volume = |raw: &str| {
            let body = format!(
                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
                 <u:GetVolumeResponse xmlns:u=\"urn:schemas-upnp-org:service:RenderingControl:1\">\
                 <CurrentVolume>{raw}</CurrentVolume></u:GetVolumeResponse></s:Body></s:Envelope>"
            );
            parse_response("GetVolume", body.as_bytes()).expect("reply parses")
        };
        assert_eq!(volume_percent(&volume("42")).expect("volume"), 42);
        assert_eq!(volume_percent(&volume(" 0 ")).expect("volume"), 0);
        assert_eq!(volume_percent(&volume("100")).expect("volume"), 100);
        for bad in ["101", "-1", "loud", "", "9999", "4 2"] {
            assert!(volume_percent(&volume(bad)).is_err(), "{bad:?}");
        }
        assert!(
            volume_percent(&volume("")).is_err(),
            "missing value is refused"
        );

        let mute = |raw: &str| {
            let body = format!(
                "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>\
                 <u:GetMuteResponse xmlns:u=\"urn:schemas-upnp-org:service:RenderingControl:1\">\
                 <CurrentMute>{raw}</CurrentMute></u:GetMuteResponse></s:Body></s:Envelope>"
            );
            parse_response("GetMute", body.as_bytes()).expect("reply parses")
        };
        assert!(mute_flag(&mute("1")).expect("mute"));
        assert!(!mute_flag(&mute("0")).expect("mute"));
        assert!(mute_flag(&mute("TRUE")).expect("mute"));
        assert!(mute_flag(&mute("maybe")).is_err());

        let position = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
            <u:GetPositionInfoResponse xmlns:u="urn:schemas-upnp-org:service:AVTransport:1">
            <Track>1</Track><TrackDuration>0:03:21</TrackDuration><RelTime>0:00:07</RelTime>
            <TrackURI>x-file-cifs://server/share/track.flac</TrackURI>
            <TrackMetaData>&lt;DIDL-Lite/&gt;</TrackMetaData>
            <AVTransportURIMetaData></AVTransportURIMetaData>
            </u:GetPositionInfoResponse></s:Body></s:Envelope>"#;
        let outcome = parse_response("GetPositionInfo", position).expect("reply parses");
        let info = position_info(&outcome).expect("position info");
        assert_eq!(info.track_uri, "x-file-cifs://server/share/track.flac");
        assert_eq!(info.rel_time, "0:00:07");
        assert_eq!(info.track_meta_data, "<DIDL-Lite/>");
    }

    #[test]
    fn zone_group_state_is_returned_as_escaped_text() {
        let body = br#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body>
            <u:GetZoneGroupStateResponse xmlns:u="urn:schemas-upnp-org:service:ZoneGroupTopology:1">
            <ZoneGroupState>&lt;ZoneGroupState&gt;&lt;ZoneGroups&gt;&lt;/ZoneGroups&gt;&lt;/ZoneGroupState&gt;</ZoneGroupState>
            </u:GetZoneGroupStateResponse></s:Body></s:Envelope>"#;
        let outcome = parse_response("GetZoneGroupState", body).expect("reply parses");
        assert_eq!(
            zone_group_state(&outcome).expect("state"),
            "<ZoneGroupState><ZoneGroups></ZoneGroups></ZoneGroupState>"
        );
    }

    #[test]
    fn service_lookup_round_trips() {
        for service in [
            SoapService::AvTransport,
            SoapService::RenderingControl,
            SoapService::ZoneGroupTopology,
        ] {
            assert_eq!(SoapService::from_urn(service.urn()), Some(service));
            assert_eq!(
                SoapService::from_event_path(service.event_path()),
                Some(service)
            );
            assert!(service.control_path().starts_with('/'));
            assert!(service.event_path().starts_with('/'));
        }
        assert_eq!(
            SoapService::from_urn("urn:schemas-upnp-org:service:Other:1"),
            None
        );
        assert_eq!(SoapService::from_event_path("/nope"), None);
    }

    #[test]
    fn device_text_in_a_fault_is_bounded() {
        let long = "x".repeat(MAX_FAULT_CHARS * 4);
        let body = format!(
            "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault>\
             <faultcode>s:Client</faultcode><faultstring>{long}</faultstring></s:Fault></s:Body></s:Envelope>"
        );
        let outcome = parse_response("Play", body.as_bytes()).expect("reply parses");
        match outcome {
            SoapOutcome::Fault { string, .. } => {
                assert_eq!(string.chars().count(), MAX_FAULT_CHARS)
            }
            other => panic!("expected a fault, got {other:?}"),
        }
    }

    #[test]
    fn envelopes_are_deterministic() {
        assert_eq!(SoapCall::play().envelope(), SoapCall::play().envelope());
        assert_eq!(SoapCall::set_volume(1), SoapCall::set_volume(1));
        assert_ne!(SoapCall::set_volume(1), SoapCall::set_volume(2));
    }
}

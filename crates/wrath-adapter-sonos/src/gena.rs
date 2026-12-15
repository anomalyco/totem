//! Pure GENA: the `NOTIFY` events a speaker pushes, and the `SUBSCRIBE` headers a host sends.
//!
//! A Sonos speaker does not have to be polled. It will push a `NOTIFY` to a callback URL for
//! every state change on `AVTransport`, `RenderingControl` and `ZoneGroupTopology`, and the body
//! of each notification is a property set whose `LastChange` element is itself escaped XML:
//!
//! ```text
//! <e:propertyset xmlns:e="urn:schemas-upnp-org:event-1-0">
//!   <e:property><LastChange>&lt;Event&gt;&lt;InstanceID val="0"&gt;
//!     &lt;TransportState val="PLAYING"/&gt;&lt;/InstanceID&gt;&lt;/Event&gt;</LastChange></e:property>
//! </e:propertyset>
//! ```
//!
//! This module turns those bytes into [`LastChange`] values and describes the subscription
//! requests as header values. It never opens the callback listener and never sends a
//! `SUBSCRIBE`: both are the shell's job.
//!
//! Device text is data. Variable names are matched against a fixed vocabulary by the codec; a
//! value is copied only after it has been through the bounded XML reader, and nothing in an event
//! is ever interpreted as an instruction.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_sonos::gena;
//!
//! let body = br#"<e:propertyset xmlns:e="urn:schemas-upnp-org:event-1-0"><e:property><LastChange>
//!   &lt;Event xmlns="urn:schemas-upnp-org:metadata-1-0/AVT/"&gt;&lt;InstanceID val="0"&gt;
//!   &lt;TransportState val="PLAYING"/&gt;&lt;/InstanceID&gt;&lt;/Event&gt;
//! </LastChange></e:property></e:propertyset>"#;
//!
//! let change = gena::decode_notify(body)?;
//! assert_eq!(change.variables.len(), 1);
//! assert_eq!(change.variables[0].name, "TransportState");
//! assert_eq!(change.variables[0].value, "PLAYING");
//! # Ok::<(), wrath_adapter_sdk::pure::AlgebraError>(())
//! ```

use wrath_adapter_sdk::pure::AlgebraError;

use super::endpoint;
use super::xml;

/// `NT` value of an event notification.
pub const NT_EVENT: &str = "upnp:event";
/// `NTS` value of a property-change notification.
pub const NTS_PROP_CHANGE: &str = "upnp:propchange";
/// Default subscription timeout requested from a speaker, in seconds.
pub const DEFAULT_SUBSCRIPTION_TIMEOUT_SECS: u64 = 1800;
/// Shortest subscription timeout this adapter will request, in seconds.
pub const MIN_SUBSCRIPTION_TIMEOUT_SECS: u64 = 60;
/// Longest subscription timeout this adapter will request, in seconds.
pub const MAX_SUBSCRIPTION_TIMEOUT_SECS: u64 = 86_400;
/// Longest subscription id accepted, in bytes.
pub const MAX_SID_BYTES: usize = 128;
/// Most changed variables read out of one notification.
pub const MAX_VARIABLES: usize = 256;
/// Longest variable name accepted, in bytes.
pub const MAX_VARIABLE_NAME_BYTES: usize = 64;
/// Longest variable value accepted, in bytes.
pub const MAX_VARIABLE_VALUE_BYTES: usize = 8192;

/// One changed variable out of a `LastChange` document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedVariable {
    /// `InstanceID` the variable belongs to; `0` for a single-zone speaker.
    pub instance_id: u32,
    /// The variable name, without namespace prefix (`TransportState`, `Volume`, `Mute`).
    pub name: String,
    /// The `channel` attribute, when the variable carries one (`Master`).
    pub channel: Option<String>,
    /// The `val` attribute, or the element's text when it has none.
    pub value: String,
}

/// Everything one notification said.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LastChange {
    /// Changed variables, in document order.
    pub variables: Vec<ChangedVariable>,
    /// The raw `ZoneGroupState` document, when the notification carried one.
    pub zone_group_state: Option<String>,
}

impl LastChange {
    /// Whether the notification said anything at all.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.variables.is_empty() && self.zone_group_state.is_none()
    }

    /// The value of the first variable with this name on the master channel (or no channel).
    #[must_use]
    pub fn value(&self, name: &str) -> Option<&str> {
        self.variables
            .iter()
            .find(|variable| {
                variable.name == name
                    && variable
                        .channel
                        .as_deref()
                        .is_none_or(|channel| channel.eq_ignore_ascii_case("Master"))
            })
            .map(|variable| variable.value.as_str())
    }

    /// Every variable with this name, in document order.
    pub fn values<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a ChangedVariable> {
        self.variables.iter().filter(move |v| v.name == name)
    }
}

/// The headers of one `NOTIFY` request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotifyHeaders {
    /// `SID`: the subscription the notification belongs to.
    pub sid: String,
    /// `SEQ`: the notification sequence number.
    pub seq: u32,
    /// `NT`, always [`NT_EVENT`].
    pub nt: String,
    /// `NTS`, when present; always [`NTS_PROP_CHANGE`].
    pub nts: Option<String>,
}

/// The headers of a successful `SUBSCRIBE` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Subscription {
    /// `SID` the speaker assigned.
    pub sid: String,
    /// `TIMEOUT` the speaker granted, in seconds, when it named one.
    pub timeout_secs: Option<u64>,
}

/// Decodes a `NOTIFY` body into a [`LastChange`].
///
/// Both shapes a speaker may send are accepted: the `propertyset` wrapper, and a bare `Event`
/// document (which is what a recorded fixture or a re-broadcast often looks like).
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the body is not XML, carries no `LastChange` and is not an
/// `Event` document itself, or exceeds [`MAX_VARIABLES`].
pub fn decode_notify(body: &[u8]) -> Result<LastChange, AlgebraError> {
    let document = xml::parse(body)?;

    let mut merged = LastChange::default();
    let mut saw_last_change = false;
    for property in document.descendants_named("property") {
        let Some(last_change) = property.child("LastChange") else {
            continue;
        };
        saw_last_change = true;
        merge(&mut merged, decode_last_change(last_change.text.as_str())?);
    }

    if !saw_last_change {
        if document.local_name() == "Event" || document.descendant("InstanceID").is_some() {
            merge(&mut merged, decode_event(&document)?);
        } else {
            return Err(decode("notification carries no LastChange property"));
        }
    }

    if merged.variables.len() > MAX_VARIABLES {
        return Err(decode("notification carries too many changed variables"));
    }
    Ok(merged)
}

/// Decodes an inner `LastChange` document (the escaped XML inside a property).
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the text is not XML, or exceeds [`MAX_VARIABLES`].
pub fn decode_last_change(raw: &str) -> Result<LastChange, AlgebraError> {
    if raw.trim().is_empty() {
        return Ok(LastChange::default());
    }
    let document = xml::parse(raw.as_bytes())?;
    decode_event(&document)
}

/// Reads one `Event` document.
fn decode_event(document: &xml::Element) -> Result<LastChange, AlgebraError> {
    let mut change = LastChange::default();

    for instance in document.descendants_named("InstanceID") {
        let instance_id = instance
            .attribute_local("val")
            .and_then(|raw| raw.trim().parse::<u32>().ok())
            .unwrap_or(0);

        for child in &instance.children {
            let name = child.local_name();
            if name.len() > MAX_VARIABLE_NAME_BYTES {
                return Err(decode("changed variable name is over the length cap"));
            }
            let value = child
                .attribute_local("val")
                .map(str::to_owned)
                .unwrap_or_else(|| child.text.trim().to_owned());
            if value.len() > MAX_VARIABLE_VALUE_BYTES {
                return Err(decode("changed variable value is over the length cap"));
            }
            if change.variables.len() >= MAX_VARIABLES {
                return Err(decode("notification carries too many changed variables"));
            }
            change.variables.push(ChangedVariable {
                instance_id,
                name: name.to_owned(),
                channel: child.attribute_local("channel").map(str::to_owned),
                value,
            });
        }
    }

    if let Some(state) = document.descendant("ZoneGroupState") {
        let text = state.text.trim();
        if !text.is_empty() {
            change.zone_group_state = Some(text.to_owned());
        }
    }

    Ok(change)
}

/// Merges `incoming` into `merged`, keeping document order and the variable cap.
fn merge(merged: &mut LastChange, incoming: LastChange) {
    for variable in incoming.variables {
        if merged.variables.len() >= MAX_VARIABLES {
            break;
        }
        merged.variables.push(variable);
    }
    if incoming.zone_group_state.is_some() {
        merged.zone_group_state = incoming.zone_group_state;
    }
}

/// Parses the headers of a `NOTIFY` request.
///
/// Header names are matched case-insensitively, as HTTP requires.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when `SID`, `SEQ` or `NT` is missing, when the subscription id is
/// not a `uuid:` value, when the sequence number is not a `u32`, or when `NT`/`NTS` is not the
/// value UPnP defines.
pub fn parse_notify_headers(headers: &[(String, String)]) -> Result<NotifyHeaders, AlgebraError> {
    let sid = header(headers, "SID").ok_or_else(|| decode("notify has no SID header"))?;
    validate_sid(&sid)?;
    let seq = header(headers, "SEQ").ok_or_else(|| decode("notify has no SEQ header"))?;
    let seq = seq
        .trim()
        .parse::<u32>()
        .map_err(|_| decode("notify SEQ is not a sequence number"))?;
    let nt = header(headers, "NT").ok_or_else(|| decode("notify has no NT header"))?;
    if !nt.trim().eq_ignore_ascii_case(NT_EVENT) {
        return Err(decode("notify NT is not upnp:event"));
    }
    let nts = header(headers, "NTS").map(|value| value.trim().to_owned());
    if let Some(nts) = nts.as_deref() {
        if !nts.eq_ignore_ascii_case(NTS_PROP_CHANGE) {
            return Err(decode("notify NTS is not upnp:propchange"));
        }
    }

    Ok(NotifyHeaders {
        sid,
        seq,
        nt: NT_EVENT.to_owned(),
        nts,
    })
}

/// Validates a subscription id: a `uuid:` value of bounded length and safe characters.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the id is not `uuid:`-prefixed, is over [`MAX_SID_BYTES`], or
/// carries a character that is not an ASCII alphanumeric, `-`, `_` or `:`.
pub fn validate_sid(sid: &str) -> Result<(), AlgebraError> {
    if sid.len() > MAX_SID_BYTES {
        return Err(decode("subscription id is over the length cap"));
    }
    if !sid.starts_with("uuid:") || sid.len() <= "uuid:".len() {
        return Err(decode("subscription id must be a uuid: value"));
    }
    if !sid
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b':'))
    {
        return Err(decode("subscription id carries a disallowed character"));
    }
    Ok(())
}

/// Builds the headers of a `SUBSCRIBE` request for one callback URL.
///
/// The callback URL is validated as a local `http://` location with a plain path, so a
/// configuration cannot point a speaker at a public host, and the value is wrapped in `<`/`>` as
/// UPnP requires.
///
/// # Errors
///
/// [`AlgebraError::UnsupportedCommand`] when the callback URL is not a local `http://` URL, or
/// [`AlgebraError::Decode`] when the timeout is outside
/// [`MIN_SUBSCRIPTION_TIMEOUT_SECS`]`..=`[`MAX_SUBSCRIPTION_TIMEOUT_SECS`].
pub fn subscribe_headers(
    callback_url: &str,
    timeout_secs: u64,
) -> Result<Vec<(String, String)>, AlgebraError> {
    if !(MIN_SUBSCRIPTION_TIMEOUT_SECS..=MAX_SUBSCRIPTION_TIMEOUT_SECS).contains(&timeout_secs) {
        return Err(decode("subscription timeout is outside the accepted range"));
    }
    // Refuses a non-local host, userinfo, a query and a fragment in one step.
    endpoint::parse_location(callback_url)?;

    Ok(vec![
        ("CALLBACK".to_owned(), format!("<{callback_url}>")),
        ("NT".to_owned(), NT_EVENT.to_owned()),
        ("TIMEOUT".to_owned(), format!("Second-{timeout_secs}")),
    ])
}

/// A renewal identifies the existing subscription instead of sending CALLBACK or NT.
#[cfg(feature = "host")]
pub(crate) fn renew_headers(sid: &str) -> Result<Vec<(String, String)>, AlgebraError> {
    let mut headers = unsubscribe_headers(sid)?;
    headers.push((
        "TIMEOUT".to_owned(),
        format!("Second-{DEFAULT_SUBSCRIPTION_TIMEOUT_SECS}"),
    ));
    Ok(headers)
}

/// Builds the headers of an `UNSUBSCRIBE` request.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the subscription id is not a `uuid:` value.
pub fn unsubscribe_headers(sid: &str) -> Result<Vec<(String, String)>, AlgebraError> {
    validate_sid(sid)?;
    Ok(vec![("SID".to_owned(), sid.to_owned())])
}

/// Parses the headers of a `SUBSCRIBE` response.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when `SID` is missing or malformed, or when `TIMEOUT` is present but
/// is not a `Second-<n>` value.
pub fn parse_subscribe_response(
    headers: &[(String, String)],
) -> Result<Subscription, AlgebraError> {
    let sid = header(headers, "SID").ok_or_else(|| decode("subscribe response has no SID"))?;
    validate_sid(&sid)?;

    let timeout_secs = match header(headers, "TIMEOUT") {
        None => None,
        Some(raw) => {
            let raw = raw.trim();
            if raw.eq_ignore_ascii_case("infinite") {
                None
            } else {
                let digits = raw
                    .strip_prefix("Second-")
                    .or_else(|| raw.strip_prefix("second-"))
                    .ok_or_else(|| decode("subscribe TIMEOUT is not a Second-<n> value"))?;
                Some(
                    digits
                        .parse::<u64>()
                        .map_err(|_| decode("subscribe TIMEOUT is not a number"))?,
                )
            }
        }
    };

    if timeout_secs == Some(0) {
        return Err(decode("subscribe TIMEOUT is zero"));
    }
    Ok(Subscription { sid, timeout_secs })
}

/// Case-insensitive header lookup.
fn header(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(key, _)| key.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.trim().to_owned())
}

fn decode(message: impl Into<String>) -> AlgebraError {
    AlgebraError::Decode {
        message: message.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AVT_NOTIFY: &[u8] = br#"<?xml version="1.0"?>
        <e:propertyset xmlns:e="urn:schemas-upnp-org:event-1-0">
          <e:property>
            <LastChange>&lt;Event xmlns="urn:schemas-upnp-org:metadata-1-0/AVT/"&gt;
              &lt;InstanceID val="0"&gt;
                &lt;TransportState val="PLAYING"/&gt;
                &lt;CurrentTrackURI val="x-file-cifs://server/share/track.flac"/&gt;
                &lt;CurrentPlayMode val="NORMAL"/&gt;
              &lt;/InstanceID&gt;
            &lt;/Event&gt;</LastChange>
          </e:property>
        </e:propertyset>"#;

    const RCS_NOTIFY: &[u8] = br#"<e:propertyset xmlns:e="urn:schemas-upnp-org:event-1-0">
          <e:property>
            <LastChange>&lt;Event xmlns="urn:schemas-upnp-org:metadata-1-0/RCS/"&gt;
              &lt;InstanceID val="0"&gt;
                &lt;Volume channel="Master" val="42"/&gt;
                &lt;Volume channel="LF" val="100"/&gt;
                &lt;Mute channel="Master" val="0"/&gt;
              &lt;/InstanceID&gt;
            &lt;/Event&gt;</LastChange>
          </e:property>
        </e:propertyset>"#;

    const ZGT_NOTIFY: &[u8] = br#"<e:propertyset xmlns:e="urn:schemas-upnp-org:event-1-0">
          <e:property>
            <LastChange>&lt;Event xmlns="urn:schemas-upnp-org:metadata-1-0/ZGT/"&gt;
              &lt;ZoneGroupState&gt;&amp;lt;ZoneGroupState&amp;gt;&amp;lt;ZoneGroups&amp;gt;
              &amp;lt;ZoneGroup Coordinator="RINCON_A" ID="RINCON_A:0"&amp;gt;
              &amp;lt;ZoneGroupMember UUID="RINCON_A" ZoneName="Kitchen"/&amp;gt;
              &amp;lt;/ZoneGroup&amp;gt;&amp;lt;/ZoneGroups&amp;gt;&amp;lt;/ZoneGroupState&amp;gt;
            &lt;/ZoneGroupState&gt;&lt;/Event&gt;</LastChange>
          </e:property>
        </e:propertyset>"#;

    #[test]
    fn an_avtransport_notification_becomes_variables() {
        let change = decode_notify(AVT_NOTIFY).expect("notification decodes");
        assert_eq!(change.variables.len(), 3);
        assert_eq!(change.value("TransportState"), Some("PLAYING"));
        assert_eq!(
            change.value("CurrentTrackURI"),
            Some("x-file-cifs://server/share/track.flac")
        );
        assert_eq!(change.variables[0].instance_id, 0);
        assert!(change.zone_group_state.is_none());
        assert!(!change.is_empty());
    }

    #[test]
    fn a_rendering_control_notification_keeps_the_master_channel() {
        let change = decode_notify(RCS_NOTIFY).expect("notification decodes");
        assert_eq!(change.value("Volume"), Some("42"));
        assert_eq!(change.value("Mute"), Some("0"));
        assert_eq!(change.values("Volume").count(), 2);
        let lf = change
            .values("Volume")
            .find(|variable| variable.channel.as_deref() == Some("LF"))
            .expect("LF channel");
        assert_eq!(lf.value, "100");
        assert!(change.value("Missing").is_none());
    }

    #[test]
    fn a_topology_notification_carries_the_zone_group_document() {
        let change = decode_notify(ZGT_NOTIFY).expect("notification decodes");
        let state = change.zone_group_state.as_deref().expect("state present");
        assert!(state.starts_with("<ZoneGroupState>"), "{state}");
        assert!(state.contains("Coordinator=\"RINCON_A\""));
        assert!(change.variables.is_empty());
    }

    #[test]
    fn a_bare_event_document_is_accepted() {
        let raw = r#"<Event xmlns="urn:schemas-upnp-org:metadata-1-0/AVT/">
            <InstanceID val="0"><TransportState val="PAUSED_PLAYBACK"/></InstanceID></Event>"#;
        let change = decode_notify(raw.as_bytes()).expect("bare event decodes");
        assert_eq!(change.value("TransportState"), Some("PAUSED_PLAYBACK"));

        let inner = decode_last_change(raw).expect("inner document decodes");
        assert_eq!(inner, change);
        assert!(decode_last_change("   ").expect("empty").is_empty());
    }

    #[test]
    fn several_properties_are_merged_in_document_order() {
        let body = br#"<e:propertyset xmlns:e="urn:schemas-upnp-org:event-1-0">
            <e:property><LastChange>&lt;Event&gt;&lt;InstanceID val="0"&gt;
              &lt;TransportState val="PLAYING"/&gt;&lt;/InstanceID&gt;&lt;/Event&gt;</LastChange></e:property>
            <e:property><LastChange>&lt;Event&gt;&lt;InstanceID val="0"&gt;
              &lt;Volume channel="Master" val="7"/&gt;&lt;/InstanceID&gt;&lt;/Event&gt;</LastChange></e:property>
          </e:propertyset>"#;
        let change = decode_notify(body).expect("notification decodes");
        assert_eq!(change.variables.len(), 2);
        assert_eq!(change.variables[0].name, "TransportState");
        assert_eq!(change.variables[1].name, "Volume");
    }

    #[test]
    fn malformed_and_oversized_notifications_are_refused() {
        assert!(decode_notify(b"not xml").is_err());
        assert!(decode_notify(b"<propertyset/>").is_err());
        assert!(
            decode_notify(br#"<Event><InstanceID val="x"><A val="1"/></InstanceID></Event>"#)
                .expect("a non-numeric instance id defaults to zero")
                .variables
                .iter()
                .all(|variable| variable.instance_id == 0)
        );

        let long = "x".repeat(MAX_VARIABLE_VALUE_BYTES + 1);
        let body =
            format!("<Event><InstanceID val=\"0\"><Big val=\"{long}\"/></InstanceID></Event>");
        assert!(decode_last_change(&body).is_err(), "value cap");

        let many = (0..MAX_VARIABLES + 1)
            .map(|index| format!("<V{index} val=\"1\"/>"))
            .collect::<String>();
        let body = format!("<Event><InstanceID val=\"0\">{many}</InstanceID></Event>");
        assert!(decode_last_change(&body).is_err(), "variable cap");

        let long_name = "n".repeat(MAX_VARIABLE_NAME_BYTES + 1);
        let body =
            format!("<Event><InstanceID val=\"0\"><{long_name} val=\"1\"/></InstanceID></Event>");
        assert!(decode_last_change(&body).is_err(), "name cap");
    }

    #[test]
    fn notify_headers_are_validated() {
        let headers = vec![
            ("NT".to_owned(), "upnp:event".to_owned()),
            ("NTS".to_owned(), "upnp:propchange".to_owned()),
            ("SID".to_owned(), "uuid:RINCON-1-2".to_owned()),
            ("SEQ".to_owned(), " 12 ".to_owned()),
        ];
        let parsed = parse_notify_headers(&headers).expect("headers parse");
        assert_eq!(parsed.sid, "uuid:RINCON-1-2");
        assert_eq!(parsed.seq, 12);
        assert_eq!(parsed.nt, NT_EVENT);
        assert_eq!(parsed.nts.as_deref(), Some(NTS_PROP_CHANGE));

        // Header names are case-insensitive.
        let lowered = vec![
            ("nt".to_owned(), "UPNP:EVENT".to_owned()),
            ("sid".to_owned(), "uuid:x".to_owned()),
            ("seq".to_owned(), "0".to_owned()),
        ];
        assert!(parse_notify_headers(&lowered).is_ok());

        for bad in [
            vec![("SID".to_owned(), "uuid:x".to_owned())],
            vec![("NT".to_owned(), "upnp:event".to_owned())],
            vec![
                ("NT".to_owned(), "upnp:event".to_owned()),
                ("SID".to_owned(), "uuid:x".to_owned()),
            ],
            vec![
                ("NT".to_owned(), "upnp:event".to_owned()),
                ("SID".to_owned(), "not-a-uuid".to_owned()),
                ("SEQ".to_owned(), "0".to_owned()),
            ],
            vec![
                ("NT".to_owned(), "upnp:event".to_owned()),
                ("SID".to_owned(), "uuid:".to_owned()),
                ("SEQ".to_owned(), "0".to_owned()),
            ],
            vec![
                ("NT".to_owned(), "upnp:event".to_owned()),
                ("SID".to_owned(), "uuid:x".to_owned()),
                ("SEQ".to_owned(), "-1".to_owned()),
            ],
            vec![
                ("NT".to_owned(), "upnp:other".to_owned()),
                ("SID".to_owned(), "uuid:x".to_owned()),
                ("SEQ".to_owned(), "0".to_owned()),
            ],
            vec![
                ("NT".to_owned(), "upnp:event".to_owned()),
                ("NTS".to_owned(), "upnp:other".to_owned()),
                ("SID".to_owned(), "uuid:x".to_owned()),
                ("SEQ".to_owned(), "0".to_owned()),
            ],
        ] {
            assert!(
                parse_notify_headers(&bad).is_err(),
                "{bad:?} must be refused"
            );
        }

        assert!(validate_sid(&format!("uuid:{}", "x".repeat(MAX_SID_BYTES))).is_err());
        assert!(validate_sid("uuid:a b").is_err());
        assert!(validate_sid("uuid:ok-_1").is_ok());
    }

    #[test]
    fn subscribe_headers_describe_a_local_callback() {
        let headers = subscribe_headers("http://192.168.1.20:1401/gena/avtransport", 1800)
            .expect("headers build");
        assert_eq!(
            headers,
            vec![
                (
                    "CALLBACK".to_owned(),
                    "<http://192.168.1.20:1401/gena/avtransport>".to_owned()
                ),
                ("NT".to_owned(), NT_EVENT.to_owned()),
                ("TIMEOUT".to_owned(), "Second-1800".to_owned()),
            ]
        );

        for bad in [
            "http://8.8.8.8:1401/gena",
            "https://192.168.1.20:1401/gena",
            "http://user@192.168.1.20:1401/gena",
            "http://192.168.1.20:1401/gena?x=1",
            "http://192.168.1.20:1401/gena\nHost: evil",
            "192.168.1.20:1401/gena",
        ] {
            assert!(
                subscribe_headers(bad, 1800).is_err(),
                "{bad:?} must be refused"
            );
        }
        assert!(subscribe_headers("http://192.168.1.20:1401/gena", 10).is_err());
        assert!(subscribe_headers("http://192.168.1.20:1401/gena", 100_000).is_err());
    }

    #[test]
    fn subscribe_responses_and_unsubscribe_headers_are_parsed() {
        let parsed = parse_subscribe_response(&[
            ("SID".to_owned(), "uuid:RINCON-1".to_owned()),
            ("TIMEOUT".to_owned(), "Second-1800".to_owned()),
        ])
        .expect("response parses");
        assert_eq!(parsed.sid, "uuid:RINCON-1");
        assert_eq!(parsed.timeout_secs, Some(1800));

        let infinite = parse_subscribe_response(&[
            ("sid".to_owned(), "uuid:RINCON-1".to_owned()),
            ("timeout".to_owned(), "Infinite".to_owned()),
        ])
        .expect("response parses");
        assert_eq!(infinite.timeout_secs, None);

        assert!(parse_subscribe_response(&[]).is_err());
        assert!(parse_subscribe_response(&[("SID".to_owned(), "nope".to_owned())]).is_err());
        assert!(parse_subscribe_response(&[
            ("SID".to_owned(), "uuid:x".to_owned()),
            ("TIMEOUT".to_owned(), "Minute-5".to_owned())
        ])
        .is_err());

        assert_eq!(
            unsubscribe_headers("uuid:x").expect("headers"),
            vec![("SID".to_owned(), "uuid:x".to_owned())]
        );
        assert!(unsubscribe_headers("x").is_err());
    }

    #[test]
    fn decoding_is_deterministic() {
        assert_eq!(
            decode_notify(AVT_NOTIFY).expect("decodes"),
            decode_notify(AVT_NOTIFY).expect("decodes")
        );
    }
}

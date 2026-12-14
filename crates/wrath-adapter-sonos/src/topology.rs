//! Pure zone-group topology: which speakers play together, and which one coordinates.
//!
//! A Sonos household groups speakers into *zone groups*. One member of each group is the
//! coordinator — the speaker that owns the transport and the queue — and the others follow it by
//! pointing their own `AVTransport` at an `x-rincon:` URI naming the coordinator. The whole
//! household's grouping arrives as one XML document, either in a `GetZoneGroupState` reply or in a
//! `ZoneGroupTopology` `NOTIFY`:
//!
//! ```text
//! <ZoneGroupState><ZoneGroups>
//!   <ZoneGroup Coordinator="RINCON_A" ID="RINCON_A:0">
//!     <ZoneGroupMember UUID="RINCON_A" ZoneName="Kitchen"/>
//!     <ZoneGroupMember UUID="RINCON_B" ZoneName="Study"/>
//!   </ZoneGroup>
//! </ZoneGroups></ZoneGroupState>
//! ```
//!
//! This module turns that document into values. Identifiers that are not one safe path segment
//! are dropped rather than trusted, and zone names are copied only after
//! [`sanitize_text`](wrath_adapter_media::schema::sanitize_text) has bounded them and stripped
//! control and bidirectional-override characters: a room name is written by whoever set the
//! speaker up, and it ends up in a Wrath payload.
//!
//! # Example
//!
//! ```
//! use wrath_adapter_sonos::topology;
//!
//! let groups = topology::parse_zone_group_state(
//!     r#"<ZoneGroupState><ZoneGroups>
//!          <ZoneGroup Coordinator="RINCON_A" ID="RINCON_A:0">
//!            <ZoneGroupMember UUID="RINCON_A" ZoneName="Kitchen"/>
//!            <ZoneGroupMember UUID="RINCON_B" ZoneName="Study"/>
//!          </ZoneGroup>
//!        </ZoneGroups></ZoneGroupState>"#,
//! )?;
//!
//! assert_eq!(groups.len(), 1);
//! assert_eq!(topology::coordinator_of(&groups, "RINCON_B"), Some("RINCON_A"));
//! assert!(topology::is_grouped(&groups, "RINCON_B"));
//! assert!(!topology::is_grouped(&groups, "RINCON_Z"));
//! # Ok::<(), wrath_adapter_sdk::pure::AlgebraError>(())
//! ```

use wrath_adapter_media::schema::sanitize_text;
use wrath_adapter_sdk::pure::AlgebraError;

use super::codec::validate_speaker_id;
use super::xml;

/// Most zone groups read out of one document.
pub const MAX_GROUPS: usize = 32;
/// Most members read out of one group.
pub const MAX_MEMBERS_PER_GROUP: usize = 32;
/// Longest zone-group identifier accepted, in bytes.
pub const MAX_GROUP_ID_BYTES: usize = 96;

/// One speaker inside a zone group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneMember {
    /// The speaker's identifier (`RINCON_…`).
    pub uuid: String,
    /// The room name the household gave the speaker, sanitized.
    pub zone_name: Option<String>,
    /// Whether this member coordinates the group.
    pub is_coordinator: bool,
}

/// One zone group: a coordinator and the members that follow it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneGroup {
    /// The group's identifier, as the speaker reported it.
    pub id: String,
    /// The coordinating speaker's identifier.
    pub coordinator: String,
    /// Members in document order; the coordinator is one of them.
    pub members: Vec<ZoneMember>,
}

impl ZoneGroup {
    /// Whether this group holds more than one speaker.
    #[must_use]
    pub fn is_multi_room(&self) -> bool {
        self.members.len() > 1
    }

    /// Whether `uuid` is a member of this group.
    #[must_use]
    pub fn contains(&self, uuid: &str) -> bool {
        self.members.iter().any(|member| member.uuid == uuid)
    }
}

/// Parses a `ZoneGroupState` document into zone groups.
///
/// A group whose coordinator or identifier is not one safe segment is dropped, as is a member
/// whose identifier is not one: an identifier this adapter cannot validate must never become a
/// thing key, a URL or a command target.
///
/// # Errors
///
/// [`AlgebraError::Decode`] when the text is not XML.
pub fn parse_zone_group_state(raw: &str) -> Result<Vec<ZoneGroup>, AlgebraError> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let document = xml::parse(raw.as_bytes())?;

    let mut groups: Vec<ZoneGroup> = Vec::new();
    for element in document.descendants_named("ZoneGroup") {
        if groups.len() >= MAX_GROUPS {
            break;
        }

        let Some(coordinator) = element.attribute_local("Coordinator") else {
            continue;
        };
        if validate_speaker_id(coordinator).is_err() {
            continue;
        }
        let id = element.attribute_local("ID").unwrap_or(coordinator);
        if id.is_empty() || id.len() > MAX_GROUP_ID_BYTES || id.chars().any(char::is_control) {
            continue;
        }

        let mut members: Vec<ZoneMember> = Vec::new();
        for member in element.children_named("ZoneGroupMember") {
            if members.len() >= MAX_MEMBERS_PER_GROUP {
                break;
            }
            let Some(uuid) = member.attribute_local("UUID") else {
                continue;
            };
            if validate_speaker_id(uuid).is_err() {
                continue;
            }
            members.push(ZoneMember {
                uuid: uuid.to_owned(),
                zone_name: sanitize_text(member.attribute_local("ZoneName")),
                is_coordinator: uuid == coordinator,
            });
        }
        if members.is_empty() {
            continue;
        }

        groups.push(ZoneGroup {
            id: id.to_owned(),
            coordinator: coordinator.to_owned(),
            members,
        });
    }

    Ok(groups)
}

/// The group `uuid` belongs to, if any.
#[must_use]
pub fn group_of<'a>(groups: &'a [ZoneGroup], uuid: &str) -> Option<&'a ZoneGroup> {
    groups.iter().find(|group| group.contains(uuid))
}

/// The coordinator of `uuid`'s group, if it is in one.
#[must_use]
pub fn coordinator_of<'a>(groups: &'a [ZoneGroup], uuid: &str) -> Option<&'a str> {
    group_of(groups, uuid).map(|group| group.coordinator.as_str())
}

/// Whether `uuid` currently plays in a group of more than one speaker.
#[must_use]
pub fn is_grouped(groups: &[ZoneGroup], uuid: &str) -> bool {
    group_of(groups, uuid).is_some_and(ZoneGroup::is_multi_room)
}

/// Every speaker identifier mentioned by any group, in document order, without duplicates.
#[must_use]
pub fn member_ids(groups: &[ZoneGroup]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for group in groups {
        for member in &group.members {
            if !out.contains(&member.uuid) {
                out.push(member.uuid.clone());
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const TWO_GROUPS: &str = r#"<ZoneGroupState><ZoneGroups>
        <ZoneGroup Coordinator="RINCON_A" ID="RINCON_A:0">
          <ZoneGroupMember UUID="RINCON_A" ZoneName="Kitchen"/>
          <ZoneGroupMember UUID="RINCON_B" ZoneName="Study"/>
        </ZoneGroup>
        <ZoneGroup Coordinator="RINCON_C" ID="RINCON_C:1">
          <ZoneGroupMember UUID="RINCON_C" ZoneName="Bedroom"/>
        </ZoneGroup>
      </ZoneGroups></ZoneGroupState>"#;

    #[test]
    fn groups_members_and_coordinators_are_read() {
        let groups = parse_zone_group_state(TWO_GROUPS).expect("state parses");
        assert_eq!(groups.len(), 2);

        let first = &groups[0];
        assert_eq!(first.id, "RINCON_A:0");
        assert_eq!(first.coordinator, "RINCON_A");
        assert_eq!(first.members.len(), 2);
        assert!(first.members[0].is_coordinator);
        assert!(!first.members[1].is_coordinator);
        assert_eq!(first.members[0].zone_name.as_deref(), Some("Kitchen"));
        assert!(first.is_multi_room());

        let second = &groups[1];
        assert_eq!(second.coordinator, "RINCON_C");
        assert!(!second.is_multi_room());
    }

    #[test]
    fn members_and_nested_satellites_can_each_report_32_attributes() {
        let extra: String = (0..30).map(|i| format!(" x{i}='v'")).collect();
        let raw = format!(
            "<ZoneGroups><ZoneGroup Coordinator='RINCON_A'>
               <ZoneGroupMember UUID='RINCON_A' ZoneName='Kitchen'{extra}>
                 <Satellite UUID='RINCON_B' ZoneName='Kitchen'{extra}/>
               </ZoneGroupMember>
             </ZoneGroup></ZoneGroups>"
        );
        let groups = parse_zone_group_state(&raw).expect("topology parses");
        assert_eq!(member_ids(&groups), ["RINCON_A"]);
        assert_eq!(groups[0].members[0].zone_name.as_deref(), Some("Kitchen"));
    }

    #[test]
    fn lookups_answer_the_grouping_questions() {
        let groups = parse_zone_group_state(TWO_GROUPS).expect("state parses");
        assert_eq!(coordinator_of(&groups, "RINCON_B"), Some("RINCON_A"));
        assert_eq!(coordinator_of(&groups, "RINCON_C"), Some("RINCON_C"));
        assert_eq!(coordinator_of(&groups, "RINCON_Z"), None);
        assert!(is_grouped(&groups, "RINCON_A"));
        assert!(is_grouped(&groups, "RINCON_B"));
        assert!(
            !is_grouped(&groups, "RINCON_C"),
            "a lone speaker is not grouped"
        );
        assert!(!is_grouped(&groups, "RINCON_Z"));
        assert_eq!(
            member_ids(&groups),
            vec![
                "RINCON_A".to_owned(),
                "RINCON_B".to_owned(),
                "RINCON_C".to_owned()
            ]
        );
        assert!(group_of(&groups, "RINCON_B")
            .expect("group")
            .contains("RINCON_A"));
    }

    #[test]
    fn hostile_identifiers_and_names_are_dropped_or_sanitized() {
        let raw = r#"<ZoneGroupState><ZoneGroups>
            <ZoneGroup Coordinator="../etc" ID="x">
              <ZoneGroupMember UUID="../etc" ZoneName="bad"/>
            </ZoneGroup>
            <ZoneGroup Coordinator="RINCON_OK" ID="RINCON_OK:0">
              <ZoneGroupMember UUID="RINCON_OK" ZoneName="Kit&#10;chen&#8238;"/>
              <ZoneGroupMember UUID="not/valid" ZoneName="bad"/>
              <ZoneGroupMember ZoneName="no uuid"/>
            </ZoneGroup>
          </ZoneGroups></ZoneGroupState>"#;
        let groups = parse_zone_group_state(raw).expect("state parses");
        assert_eq!(groups.len(), 1, "the traversal group is dropped whole");
        let group = &groups[0];
        assert_eq!(
            group.members.len(),
            1,
            "members with invalid ids are dropped"
        );
        assert_eq!(group.members[0].uuid, "RINCON_OK");
        let name = group.members[0].zone_name.as_deref().expect("name");
        assert!(!name.contains('\n'), "{name}");
        assert!(!name.contains('\u{202E}'), "{name}");
        assert_eq!(name, "Kitchen");
    }

    #[test]
    fn empty_and_malformed_documents_are_handled() {
        assert!(parse_zone_group_state("").expect("empty").is_empty());
        assert!(parse_zone_group_state("   ").expect("blank").is_empty());
        assert!(parse_zone_group_state("<ZoneGroupState/>")
            .expect("empty state")
            .is_empty());
        assert!(parse_zone_group_state("<ZoneGroups></ZoneGroups>")
            .expect("no groups")
            .is_empty());
        assert!(parse_zone_group_state("not xml").is_err());
    }

    #[test]
    fn a_group_without_members_is_dropped_and_caps_hold() {
        let raw = r#"<ZoneGroupState><ZoneGroups>
            <ZoneGroup Coordinator="RINCON_A" ID="RINCON_A:0"></ZoneGroup>
          </ZoneGroups></ZoneGroupState>"#;
        assert!(parse_zone_group_state(raw).expect("parses").is_empty());

        let many_members = (0..MAX_MEMBERS_PER_GROUP + 4)
            .map(|index| {
                format!("<ZoneGroupMember UUID=\"RINCON_{index}\" ZoneName=\"Room{index}\"/>")
            })
            .collect::<String>();
        let raw = format!(
            "<ZoneGroupState><ZoneGroups><ZoneGroup Coordinator=\"RINCON_0\" ID=\"g\">{many_members}</ZoneGroup></ZoneGroups></ZoneGroupState>"
        );
        let groups = parse_zone_group_state(&raw).expect("parses");
        assert_eq!(groups[0].members.len(), MAX_MEMBERS_PER_GROUP);

        let many_groups = (0..MAX_GROUPS + 4)
            .map(|index| {
                format!(
                    "<ZoneGroup Coordinator=\"RINCON_{index}\" ID=\"g{index}\"><ZoneGroupMember UUID=\"RINCON_{index}\"/></ZoneGroup>"
                )
            })
            .collect::<String>();
        let raw =
            format!("<ZoneGroupState><ZoneGroups>{many_groups}</ZoneGroups></ZoneGroupState>");
        let groups = parse_zone_group_state(&raw).expect("parses");
        assert_eq!(groups.len(), MAX_GROUPS);
    }

    #[test]
    fn a_group_id_falls_back_to_the_coordinator_and_stays_bounded() {
        let raw = r#"<ZoneGroupState><ZoneGroups>
            <ZoneGroup Coordinator="RINCON_A">
              <ZoneGroupMember UUID="RINCON_A"/>
            </ZoneGroup>
          </ZoneGroups></ZoneGroupState>"#;
        let groups = parse_zone_group_state(raw).expect("parses");
        assert_eq!(groups[0].id, "RINCON_A");

        let long_id = "x".repeat(MAX_GROUP_ID_BYTES + 1);
        let raw = format!(
            "<ZoneGroupState><ZoneGroups><ZoneGroup Coordinator=\"RINCON_A\" ID=\"{long_id}\"><ZoneGroupMember UUID=\"RINCON_A\"/></ZoneGroup></ZoneGroups></ZoneGroupState>"
        );
        assert!(parse_zone_group_state(&raw).expect("parses").is_empty());
    }

    #[test]
    fn parsing_is_deterministic() {
        assert_eq!(
            parse_zone_group_state(TWO_GROUPS).expect("parses"),
            parse_zone_group_state(TWO_GROUPS).expect("parses")
        );
    }
}

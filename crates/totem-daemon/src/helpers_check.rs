//! Checks on the hub's own helpers that look across helpers, run by `totemd check` and at
//! start alike: a group that contains itself (directly or through other groups), and a meter
//! pointed at another helper, which never reports the energy or power a meter adds up.
//!
//! Each problem names the helper by its place in the file and its name, says what is wrong in
//! plain words, and says what to change.

use std::collections::{BTreeMap, BTreeSet};

use crate::config::{ConfigError, HelpersSection};

/// Runs every cross-helper check on `section`.
pub(crate) fn check_helpers(section: &HelpersSection) -> Result<(), ConfigError> {
    check_group_cycles(section)?;
    check_meter_sources(section)
}

/// The kind of every helper in `section`, by path, in words.
fn helper_kinds(section: &HelpersSection) -> BTreeMap<&str, &'static str> {
    let lists: [(Vec<&str>, &'static str); 8] = [
        (section.input_booleans.iter().map(|h| h.path.trim()).collect(), "an on and off switch"),
        (section.input_numbers.iter().map(|h| h.path.trim()).collect(), "a number"),
        (section.input_selects.iter().map(|h| h.path.trim()).collect(), "a list of choices"),
        (section.counters.iter().map(|h| h.path.trim()).collect(), "a counter"),
        (section.timers.iter().map(|h| h.path.trim()).collect(), "a timer"),
        (section.groups.iter().map(|h| h.path.trim()).collect(), "a group"),
        (section.utility_meters.iter().map(|h| h.path.trim()).collect(), "a meter"),
        (section.aggregates.iter().map(|h| h.path.trim()).collect(), "a combined reading"),
    ];
    lists
        .into_iter()
        .flat_map(|(paths, kind)| paths.into_iter().map(move |path| (path, kind)))
        .collect()
}

/// A group that contains itself, directly or through other groups, would pass every change
/// around forever: refuse it before the hub starts, naming the group and the way back to it.
fn check_group_cycles(section: &HelpersSection) -> Result<(), ConfigError> {
    let groups: BTreeMap<&str, (usize, &str)> = section
        .groups
        .iter()
        .enumerate()
        .map(|(index, group)| (group.path.trim(), (index, group.name.trim())))
        .collect();
    let members = |path: &str| -> Vec<&str> {
        section
            .groups
            .iter()
            .find(|group| group.path.trim() == path)
            .map(|group| {
                group
                    .members
                    .iter()
                    .map(|member| member.path.trim())
                    .filter(|member| groups.contains_key(member))
                    .collect()
            })
            .unwrap_or_default()
    };
    let label = |path: &str| {
        groups
            .get(path)
            .map(|(_, name)| format!("\"{name}\""))
            .unwrap_or_else(|| path.to_owned())
    };
    for (start, (index, name)) in &groups {
        if let Some(way) = way_back(start, &members) {
            let through: Vec<String> = way.iter().map(|path| label(path)).collect();
            let how = if through.is_empty() {
                format!("Take {start} out of its members.")
            } else {
                format!(
                    "It contains itself through {}. A group can't contain itself, directly or \
                     through another group: take one of them out of the other's members.",
                    through.join(" and ")
                )
            };
            return Err(ConfigError::Validation(format!(
                "helpers.groups[{index}] \"{name}\" contains itself. {how}"
            )));
        }
    }
    Ok(())
}

/// The groups between `start` and itself when it reaches itself, else `None`. An empty list
/// means it lists itself.
fn way_back<'a>(start: &'a str, members: &impl Fn(&str) -> Vec<&'a str>) -> Option<Vec<&'a str>> {
    let mut stack: Vec<(&str, Vec<&str>)> = vec![(start, Vec::new())];
    let mut seen: BTreeSet<&str> = BTreeSet::new();
    while let Some((at, path)) = stack.pop() {
        for next in members(at) {
            if next == start {
                return Some(path.clone());
            }
            if seen.insert(next) {
                let mut longer = path.clone();
                longer.push(next);
                stack.push((next, longer));
            }
        }
    }
    None
}

/// A meter adds up energy or power a device reports; another helper reports neither, so a
/// meter pointed at one would stay at zero for ever.
fn check_meter_sources(section: &HelpersSection) -> Result<(), ConfigError> {
    let kinds = helper_kinds(section);
    for (index, meter) in section.utility_meters.iter().enumerate() {
        let source = meter.source_path.trim();
        if let Some(kind) = kinds.get(source) {
            return Err(ConfigError::Validation(format!(
                "helpers.utility_meters[{index}] \"{}\" reads {source}, which is {kind} that lives \
                 in the hub and never reports energy or power. A meter adds up the energy (kWh) or \
                 power (W) a device reports: set source_path to such a device.",
                meter.name.trim()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::config::DaemonConfig;

    const BASE: &str = "[daemon]\nbind_addr = \"127.0.0.1:8787\"\ndata_dir = \"/tmp/totem-unit\"\n\n\
        [helpers]\nenabled = true\nowned_prefix = \"/helpers\"\n\n\
        [[helpers.input_booleans]]\npath = \"/helpers/guest\"\nname = \"Guest\"\n\n";

    fn check(extra: &str) -> Result<(), String> {
        DaemonConfig::from_toml_str_with_env(&format!("{BASE}{extra}"), |_| None)
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    #[test]
    fn a_group_that_contains_itself_is_refused_and_named() {
        let own = check(
            "[[helpers.groups]]\npath = \"/helpers/self\"\nname = \"Loop\"\nkind = \"switch\"\n\
             members = [{ path = \"/helpers/self\", state_schema = \"switch@1\" }]\n",
        )
        .unwrap_err();
        assert!(own.contains("helpers.groups[0] \"Loop\" contains itself"), "{own}");
        assert!(own.contains("Take /helpers/self out of its members"), "{own}");

        let two = check(
            "[[helpers.groups]]\npath = \"/helpers/a\"\nname = \"Upstairs\"\nkind = \"switch\"\n\
             members = [{ path = \"/helpers/b\", state_schema = \"group.switch@1\" }]\n\n\
             [[helpers.groups]]\npath = \"/helpers/b\"\nname = \"Downstairs\"\nkind = \"switch\"\n\
             members = [{ path = \"/helpers/a\", state_schema = \"group.switch@1\" }]\n",
        )
        .unwrap_err();
        assert!(two.contains("\"Upstairs\" contains itself"), "{two}");
        assert!(two.contains("through \"Downstairs\""), "{two}");

        // Groups of groups that do not loop are fine.
        check(
            "[[helpers.groups]]\npath = \"/helpers/a\"\nname = \"All\"\nkind = \"switch\"\n\
             members = [{ path = \"/helpers/b\", state_schema = \"group.switch@1\" }]\n\n\
             [[helpers.groups]]\npath = \"/helpers/b\"\nname = \"Some\"\nkind = \"switch\"\n\
             members = [{ path = \"/helpers/guest\", state_schema = \"switch@1\" }]\n",
        )
        .expect("a chain of groups is fine");
    }

    #[test]
    fn a_meter_pointed_at_another_helper_is_refused() {
        let err = check(
            "[[helpers.input_numbers]]\npath = \"/helpers/volume\"\nname = \"Volume\"\nmin = 0.0\n\
             max = 100.0\nstep = 1.0\ninitial = 1.0\n\n\
             [[helpers.utility_meters]]\npath = \"/helpers/meter\"\nname = \"Volume meter\"\n\
             source_path = \"/helpers/volume\"\nsource = \"energy\"\ncycle = \"daily\"\n",
        )
        .unwrap_err();
        assert!(err.contains("helpers.utility_meters[0] \"Volume meter\" reads /helpers/volume, which is a number"), "{err}");
        check(
            "[[helpers.utility_meters]]\npath = \"/helpers/meter\"\nname = \"Kitchen\"\n\
             source_path = \"/shelly/kitchen\"\nsource = \"energy\"\ncycle = \"daily\"\n",
        )
        .expect("a meter on a device is fine");
    }
}

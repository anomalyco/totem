//! Stackable profiles: a profile names the traits one kind of Thing has, and from the names
//! alone, read against a catalog of trait specs, the hub knows what such a Thing publishes, what
//! it answers, and whether an answer moves something physical (decision 0015).
//!
//! Mechanism only. The catalog of standard traits is not the core's: the core names no kind of
//! Thing, so the catalog is handed in ([`TraitSpec`] lists), and the schema descriptors and every
//! safety class stay with the hub. A profile names traits, never a `SafetyClass`.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{CoreError, ManifestError};
use crate::schema::SchemaName;

/// The longest trait or profile name.
pub const MAX_TRAIT_NAME_LEN: usize = 48;

/// The most traits one profile may stack.
pub const MAX_PROFILE_TRAITS: usize = 32;

/// Facts the host publishes for every Thing it mounts from a profile; a profile may not
/// declare them.
pub const RUNTIME_TRAITS: &[&str] = &["availability", "name"];

/// One trait's name, whether it takes requests, and whether a request moves something physical
/// and takes time. Vocabulary only: the descriptor and the safety class are the hub's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TraitSpec {
    /// The trait's name; its schema is `<name>@1`.
    pub name: &'static str,
    /// Whether a Thing with this trait answers requests on it.
    pub accepts_requests: bool,
    /// Whether a request moves something physical and takes time: confirm cannot be off, and
    /// "moving toward the target" counts as done.
    pub actuates: bool,
}

impl TraitSpec {
    /// A spec.
    pub const fn new(name: &'static str, accepts_requests: bool, actuates: bool) -> Self {
        Self {
            name,
            accepts_requests,
            actuates,
        }
    }
}

/// The spec called `name` in `catalog`.
pub fn trait_spec<'a>(catalog: &'a [TraitSpec], name: &str) -> Option<&'a TraitSpec> {
    catalog.iter().find(|spec| spec.name == name)
}

/// The name in `catalog` that `name` was most likely meant to be: the closest by edit distance,
/// when it is close (two edits at most, one for names of four letters or fewer).
pub fn suggest_trait(catalog: &[TraitSpec], name: &str) -> Option<&'static str> {
    let limit = if name.chars().count() <= 4 { 1 } else { 2 };
    catalog
        .iter()
        .map(|spec| (edit_distance(name, spec.name), spec.name))
        .filter(|(distance, _)| *distance > 0 && *distance <= limit)
        .min_by_key(|(distance, _)| *distance)
        .map(|(_, name)| name)
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let substitution = previous[j] + usize::from(ca != cb);
            current[j + 1] = substitution.min(previous[j + 1] + 1).min(current[j] + 1);
        }
        std::mem::swap(&mut previous, &mut current);
    }
    previous[b.len()]
}

/// A profile refusal: one plain sentence.
fn profile_error(message: String) -> CoreError {
    CoreError::Manifest(ManifestError::InvalidDeviceProfile(message))
}

fn is_word(raw: &str) -> bool {
    !raw.is_empty()
        && raw.len() <= MAX_TRAIT_NAME_LEN
        && raw.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && raw
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// A trait's name: one lowercase word (`[a-z][a-z0-9_]*`), its schema `<name>@1`.
///
/// Open on purpose: any well-formed name parses, so the hub's own traits keep working, and
/// [`DeviceProfile::validate_against`] is where a profile is held to a catalog.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct StandardTrait(String);

impl StandardTrait {
    /// Parses a trait name.
    pub fn new(raw: impl AsRef<str>) -> Result<Self, CoreError> {
        let raw = raw.as_ref();
        if is_word(raw) {
            Ok(Self(raw.to_string()))
        } else {
            Err(profile_error(format!(
                "'{raw}' is not a trait name: use one lowercase word of letters, digits and underscores"
            )))
        }
    }

    /// The name.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Its spec in `catalog`, if there is one.
    pub fn spec_in<'a>(&self, catalog: &'a [TraitSpec]) -> Option<&'a TraitSpec> {
        trait_spec(catalog, &self.0)
    }

    /// The schema a Thing publishes for this trait: `<name>@1`.
    pub fn schema(&self) -> SchemaName {
        SchemaName::parse(format!("{}@1", self.0)).expect("a trait name is a valid schema family")
    }
}

impl TryFrom<String> for StandardTrait {
    type Error = CoreError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<StandardTrait> for String {
    fn from(value: StandardTrait) -> Self {
        value.0
    }
}

impl fmt::Display for StandardTrait {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// A named stack of traits one kind of Thing has (`dimmable = [power_state, level]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceProfile {
    /// The profile's name: one lowercase word.
    pub name: String,
    /// Its traits, in the order declared.
    pub traits: Vec<StandardTrait>,
}

impl DeviceProfile {
    /// A profile named `name` with `traits`, checked by [`DeviceProfile::validate`].
    pub fn new<I, S>(name: impl Into<String>, traits: I) -> Result<Self, CoreError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let traits = traits
            .into_iter()
            .map(StandardTrait::new)
            .collect::<Result<Vec<_>, _>>()?;
        let profile = Self {
            name: name.into(),
            traits,
        };
        profile.validate()?;
        Ok(profile)
    }

    /// The profile is well formed: a valid name, one to [`MAX_PROFILE_TRAITS`] traits, none twice.
    pub fn validate(&self) -> Result<(), CoreError> {
        if !is_word(&self.name) {
            return Err(profile_error(format!(
                "'{}' is not a profile name: use one lowercase word of letters, digits and underscores",
                self.name
            )));
        }
        if self.traits.is_empty() {
            return Err(profile_error(format!(
                "profile '{}' names no traits",
                self.name
            )));
        }
        if self.traits.len() > MAX_PROFILE_TRAITS {
            return Err(profile_error(format!(
                "profile '{}' names more than {MAX_PROFILE_TRAITS} traits",
                self.name
            )));
        }
        for (index, item) in self.traits.iter().enumerate() {
            if self.traits[..index].contains(item) {
                return Err(profile_error(format!(
                    "profile '{}' names '{item}' twice",
                    self.name
                )));
            }
        }
        Ok(())
    }

    /// [`DeviceProfile::validate`], then: every trait is in `catalog` (with a "did you mean"),
    /// and none is one the host publishes itself ([`RUNTIME_TRAITS`]).
    pub fn validate_against(&self, catalog: &[TraitSpec]) -> Result<(), CoreError> {
        self.validate()?;
        for item in &self.traits {
            let name = item.as_str();
            if RUNTIME_TRAITS.contains(&name) {
                return Err(profile_error(format!(
                    "'{name}' is published by the host for every Thing; remove it from profile '{}'",
                    self.name
                )));
            }
            if item.spec_in(catalog).is_some() {
                continue;
            }
            let message = match suggest_trait(catalog, name) {
                Some(suggestion) => {
                    format!("'{name}' is not a standard trait; did you mean '{suggestion}'?")
                }
                None => format!("'{name}' is not a standard trait"),
            };
            return Err(profile_error(message));
        }
        Ok(())
    }

    /// What a Thing with this profile publishes: every trait, then `availability@1` and
    /// `name@1`.
    pub fn emits(&self) -> Vec<SchemaName> {
        let mut out: Vec<SchemaName> = self.traits.iter().map(StandardTrait::schema).collect();
        for runtime in RUNTIME_TRAITS {
            out.push(SchemaName::parse(format!("{runtime}@1")).expect("static schema is valid"));
        }
        out
    }

    /// What it answers: the traits whose spec in `catalog` takes requests.
    pub fn accepts_in(&self, catalog: &[TraitSpec]) -> Vec<SchemaName> {
        self.traits
            .iter()
            .filter(|item| {
                item.spec_in(catalog)
                    .is_some_and(|spec| spec.accepts_requests)
            })
            .map(StandardTrait::schema)
            .collect()
    }

    /// The traits whose spec in `catalog` moves something physical.
    pub fn actuating_in<'a>(
        &'a self,
        catalog: &'a [TraitSpec],
    ) -> impl Iterator<Item = &'a StandardTrait> + 'a {
        self.traits
            .iter()
            .filter(move |item| item.spec_in(catalog).is_some_and(|spec| spec.actuates))
    }

    /// Whether any trait moves something physical: confirm cannot be off.
    pub fn actuates_in(&self, catalog: &[TraitSpec]) -> bool {
        self.actuating_in(catalog).next().is_some()
    }

    /// Whether the profile has the trait called `name`.
    pub fn has(&self, name: &str) -> bool {
        self.traits.iter().any(|item| item.as_str() == name)
    }
}

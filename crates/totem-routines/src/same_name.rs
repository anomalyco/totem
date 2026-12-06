//! When two names are the same name, wherever a name is looked up or must be unique.
//!
//! A name is stored exactly as the person typed it, but compared in one form: the same letters
//! in one Unicode form ("Café" typed with one accented letter or with an accent after the `e`),
//! whatever their case, with runs of spaces read as one. Two names that look the same are
//! therefore one name: rooms, the devices in one room, routines and scenes can't have two of
//! them.
//!
//! Looking a name up may also use a looser spelling, without accents ("Cafe" for "Café"), but
//! only while exactly one name matches it that way; otherwise every match is listed and none
//! is picked ([`find`]).

use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;
use unicode_segmentation::UnicodeSegmentation;

/// The form two names are compared in: one Unicode form, lower case, runs of white space as
/// one space, no space at either end.
pub fn key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for word in name.nfc().collect::<String>().split_whitespace() {
        if !out.is_empty() {
            out.push(' ');
        }
        out.extend(word.chars().flat_map(char::to_lowercase));
    }
    out
}

/// [`key`] without accents or other marks on letters: "café" and "cafe" have the same loose key.
pub fn loose_key(name: &str) -> String {
    key(name).nfd().filter(|c| !is_combining_mark(*c)).nfc().collect()
}

/// [`key`] with only its letters and digits (accents kept): "Porch light" and "porch-light"
/// have the same letters, "Café" and "Cafe" do not. Empty for a name with no letters.
pub fn letters_key(name: &str) -> String {
    key(name).chars().filter(|c| c.is_alphanumeric() || is_combining_mark(*c)).collect()
}

/// Whether `a` and `b` are the same name (see [`key`]).
pub fn same(a: &str, b: &str) -> bool {
    key(a) == key(b)
}

/// How many characters a person sees in `name`: an accented letter typed as a letter and an
/// accent is one, and so is an emoji made of several code points.
pub fn visible_len(name: &str) -> usize {
    name.graphemes(true).count()
}

/// What looking a name up found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Found {
    /// Exactly one name is meant: its position.
    One(usize),
    /// More than one name could be meant: their positions, in the order given.
    Many(Vec<usize>),
    /// Nothing is called that.
    None,
}

/// Finds `query` among `names`: the names that are the same name ([`key`]) first; when none
/// is, the ones with the same [`loose_key`]. One match is [`Found::One`]; two or more are
/// [`Found::Many`], never a guess.
pub fn find<'a>(query: &str, names: impl IntoIterator<Item = &'a str>) -> Found {
    let names: Vec<&str> = names.into_iter().collect();
    let wanted = key(query);
    if wanted.is_empty() {
        return Found::None;
    }
    let exact: Vec<usize> = (0..names.len()).filter(|i| key(names[*i]) == wanted).collect();
    if !exact.is_empty() {
        return found(exact);
    }
    let loose = loose_key(query);
    found((0..names.len()).filter(|i| loose_key(names[*i]) == loose).collect())
}

fn found(list: Vec<usize>) -> Found {
    match list.as_slice() {
        [] => Found::None,
        [one] => Found::One(*one),
        _ => Found::Many(list),
    }
}

/// The names in `names` closest to `query`, closest first, at most `max`: a few letters off,
/// for "did you mean" lists. Names a long way off are left out.
pub fn closest<'a>(query: &str, names: impl IntoIterator<Item = &'a str>, max: usize) -> Vec<&'a str> {
    let wanted: Vec<char> = loose_key(query).chars().collect();
    if wanted.is_empty() {
        return Vec::new();
    }
    let mut scored: Vec<(usize, &str)> = names
        .into_iter()
        .filter_map(|name| {
            let candidate: Vec<char> = loose_key(name).chars().collect();
            let distance = edit_distance(&wanted, &candidate);
            let allowed = (wanted.len().max(candidate.len()) / 3).max(2);
            (distance <= allowed).then_some((distance, name))
        })
        .collect();
    scored.sort_by_key(|(distance, _)| *distance);
    let mut out: Vec<&str> = Vec::new();
    for (_, name) in scored {
        if !out.iter().any(|kept| same(kept, name)) {
            out.push(name);
        }
        if out.len() == max {
            break;
        }
    }
    out
}

/// How many single-character changes turn `a` into `b`.
fn edit_distance(a: &[char], b: &[char]) -> usize {
    let mut row: Vec<usize> = (0..=b.len()).collect();
    for (i, ca) in a.iter().enumerate() {
        let mut diagonal = row[0];
        row[0] = i + 1;
        for (j, cb) in b.iter().enumerate() {
            let above = row[j + 1];
            row[j + 1] = if ca == cb { diagonal } else { 1 + diagonal.min(above).min(row[j]) };
            diagonal = above;
        }
    }
    row[b.len()]
}

#[cfg(test)]
mod tests {
    use super::*;

    const COMPOSED: &str = "Caf\u{e9}";
    const DECOMPOSED: &str = "Cafe\u{301}";

    #[test]
    fn a_name_typed_in_two_unicode_forms_or_cases_is_one_name() {
        assert!(same(COMPOSED, DECOMPOSED));
        assert!(same("CAF\u{c9}", DECOMPOSED));
        assert!(same("Double  space", "double space"));
        assert!(!same(COMPOSED, "Cafe"), "an accent makes another name");
        assert_eq!(key(DECOMPOSED), "caf\u{e9}");
        assert_eq!(letters_key("Porch-light!"), letters_key("porch light"));
        assert_ne!(letters_key(COMPOSED), letters_key("Cafe"));
        assert_eq!(letters_key("\u{1f525}"), "");
    }

    #[test]
    fn a_looser_spelling_finds_a_name_only_while_one_matches() {
        assert_eq!(find("cafe", [COMPOSED, "Lamp"]), Found::One(0));
        assert_eq!(find("Cafe", [COMPOSED, "Caf\u{e8}"]), Found::Many(vec![0, 1]));
        // The same name wins over a looser match.
        assert_eq!(find("Cafe", [COMPOSED, "Cafe"]), Found::One(1));
        assert_eq!(find(DECOMPOSED, [COMPOSED, "Cafe"]), Found::One(0));
        assert_eq!(find("Tea", [COMPOSED]), Found::None);
    }

    #[test]
    fn length_counts_what_a_person_sees() {
        assert_eq!(visible_len(DECOMPOSED), 4);
        assert_eq!(visible_len(&format!("e{}", "\u{301}".repeat(40))), 1);
        assert_eq!(visible_len("\u{1f468}\u{200d}\u{1f469}\u{200d}\u{1f467}"), 1);
    }

    #[test]
    fn the_closest_names_are_a_few_letters_off() {
        let names = ["Bed and Breakfast", "Porch light", "Lamp"];
        assert_eq!(closest("Bedd and Brekfast", names, 3), vec!["Bed and Breakfast"]);
        assert_eq!(closest("Lamb", names, 3), vec!["Lamp"]);
        assert!(closest("Garage", names, 3).is_empty());
    }
}

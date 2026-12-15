//! Every sentence a person tried on a real hub, and the negation of every condition the reader
//! supports: each is either read exactly as below or refused with exactly the sentence below.
//! A sentence is never read wrongly and saved.

use serde_json::json;
use wrath_cli::routines::read_sentence;
use wrath_routines::rooms::HomeLayout;
use wrath_routines::{HomeSnapshot, ThingRecord};

fn thing(path: &str, emitted: &[&str], accepted: &[&str]) -> ThingRecord {
    serde_json::from_value(json!({
        "thing_id": { "id": path, "generation": 1 },
        "primary_path": path,
        "schemas_emitted": emitted,
        "schemas_accepted": accepted,
    }))
    .expect("a thing")
}

/// The hub the sentences were tried on: four helper switches and Sunrise and sunset.
fn helpers_and_sun() -> HomeSnapshot {
    let switch = |path: &str| thing(path, &["helper.boolean@1", "switch@1"], &["helper.boolean@1", "switch@1"]);
    HomeSnapshot {
        layout: HomeLayout::default(),
        things: vec![
            thing("/astronomy/sun", &["sun@1", "sun.transition@1"], &[]),
            switch("/helpers/porch-light"),
            switch("/helpers/guest-mode"),
            switch("/helpers/desk-lamp"),
            switch("/helpers/fan"),
        ],
        scene_ids: Vec::new(),
    }
}

/// The same hub with a lock, a door sensor, a dimmable lamp, a thermometer and something that
/// follows who is home, so every kind of condition can be said.
fn every_condition() -> HomeSnapshot {
    let mut home = helpers_and_sun();
    home.things.extend([
        thing("/home/entry/front-lock", &["lock@1"], &["lock@1"]),
        thing("/home/entry/back-door", &["contact@1"], &[]),
        thing("/home/living/lamp", &["switch@1", "brightness@1"], &["switch@1", "brightness@1"]),
        thing("/home/living/thermometer", &["temperature@1"], &[]),
        thing("/home/house", &["presence.house@1"], &[]),
    ]);
    home
}

/// The hub without Sunrise and sunset.
fn no_sun() -> HomeSnapshot {
    let mut home = helpers_and_sun();
    home.things.retain(|thing| thing.primary_path != "/astronomy/sun");
    home
}

/// What `wrath routines add` would say: the reading on one line, or the refusal.
fn reading(home: &HomeSnapshot, sentence: &str) -> String {
    match read_sentence(sentence, home, &[], Default::default()) {
        Ok(reading) => {
            let mut parts = vec![format!("When {}", reading.when())];
            parts.extend(reading.only_if().into_iter().map(|c| format!("Only if {c}")));
            parts.extend(reading.then().into_iter().map(|a| format!("Then {a}")));
            parts.join(" | ")
        }
        Err(reason) => format!("Refused: {reason}"),
    }
}

fn check(home: &HomeSnapshot, table: &[(&str, &str)]) {
    let wrong: Vec<String> = table
        .iter()
        .filter_map(|(sentence, want)| {
            let got = reading(home, sentence);
            (got != *want).then(|| format!("{sentence}\n  want {want}\n  got  {got}"))
        })
        .collect();
    assert!(wrong.is_empty(), "{} sentences read differently:\n{}", wrong.len(), wrong.join("\n"));
}

const SAY_AGAIN: &str = " Say it another way and try again.";

#[test]
fn the_sentences_tried_on_a_real_hub_are_read_exactly_or_refused() {
    check(&helpers_and_sun(), HUNT);
}

#[test]
fn the_opposite_of_every_condition_is_read_exactly_or_refused() {
    check(&every_condition(), NEGATIONS);
}

#[test]
fn a_routine_needing_sunrise_and_sunset_is_refused_without_it() {
    check(&no_sun(), NO_SUN);
}

#[test]
fn every_refusal_is_one_sentence_ending_in_what_to_do() {
    for (home, table) in [(helpers_and_sun(), HUNT), (every_condition(), NEGATIONS), (no_sun(), NO_SUN)] {
        for (sentence, _) in table {
            if let Err(reason) = read_sentence(sentence, &home, &[], Default::default()) {
                assert!(!reason.contains('\n'), "{sentence}: {reason}");
                assert!(!reason.contains('\u{2026}'), "cut short: {sentence}: {reason}");
                assert!(
                    reason.ends_with(SAY_AGAIN.trim()) || reason.ends_with('.'),
                    "{sentence}: {reason}"
                );
            }
        }
    }
}

const HUNT: &[(&str, &str)] = &[
    (
        r#"At 7am, only if it is not dark, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it isn't dark, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it's not daytime, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is before 3am, turn on the fan"#,
        r#"Refused: I can't check "before 3am" on its own. Say a window, like "between 6 AM and 9 AM". Say it another way and try again."#,
    ),
    (
        r#"At 23:34, only if it is before 3am, turn on the desk lamp"#,
        r#"Refused: I can't check "before 3am" on its own. Say a window, like "between 6 AM and 9 AM". Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if it is after 6am, turn on the porch light"#,
        r#"Refused: I can't check "after 6am" on its own. Say a window, like "between 6 AM and 9 AM". Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if it is before 9am, turn on the porch light"#,
        r#"Refused: I can't check "before 9am" on its own. Say a window, like "between 6 AM and 9 AM". Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if it is after 11pm, turn on the porch light"#,
        r#"Refused: I can't check "after 11pm" on its own. Say a window, like "between 6 AM and 9 AM". Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if it is before sunrise, turn on the porch light"#,
        r#"Refused: I can't check "before sunrise" yet. Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if it is light, turn on the porch light"#,
        r#"Refused: I can't check "light" yet. Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if someone is home, turn on the porch light"#,
        r#"Refused: Nothing on your hub follows who is home, so I can't check that. Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if everyone is away, turn off the fan"#,
        r#"Refused: Nothing on your hub follows who is home, so I can't check that. Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if it is cold, turn on the fan"#,
        r#"Refused: I can't check "cold" yet. Say it another way and try again."#,
    ),
    (
        r#"Before sunset, turn on the porch light"#,
        r#"Refused: How long before sunset should it start? Say it like "30 minutes before sunset". Say it another way and try again."#,
    ),
    (
        r#"After sunset, turn on the porch light"#,
        r#"Refused: How long after sunset should it start? Say it like "30 minutes after sunset". Say it another way and try again."#,
    ),
    (
        r#"At 7am, turn on every light"#,
        r#"Refused: I can't act on "every light" yet. Name each device instead. Say it another way and try again."#,
    ),
    (
        r#"At 7am, turn on light"#,
        r#"Refused: Which light do you mean? Name it the way your hub lists it. Say it another way and try again."#,
    ),
    (
        r#"At 7am, turn on the light"#,
        r#"Refused: Which light do you mean? Name it the way your hub lists it. Say it another way and try again."#,
    ),
    (
        r#"At 7am, turn on the lights"#,
        r#"Refused: Which lights do you mean? Name it the way your hub lists it. Say it another way and try again."#,
    ),
    (
        r#"At sunset, turn on the porch light"#,
        r#"When At sunset | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is dark, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"When the porch light turns on, turn off the fan"#,
        r#"When Porch Light turns on | Then Turn off Fan"#,
    ),
    (
        r#"If the porch light turns on, turn off the fan"#,
        r#"When Porch Light turns on | Then Turn off Fan"#,
    ),
    (
        r#"When the porch light is on, turn off the fan"#,
        r#"Refused: To start it when Porch Light changes, say "when Porch Light turns on". Say it another way and try again."#,
    ),
    (
        r#"At 7:30am, turn on the porch light"#,
        r#"When Every day at 7:30 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7:30 am, turn on the porch light"#,
        r#"When Every day at 7:30 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 07:30am, turn on the porch light"#,
        r#"When Every day at 7:30 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 6:45am, turn on the porch light"#,
        r#"When Every day at 6:45 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 12:15am, turn on the porch light"#,
        r#"When Every day at 12:15 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7:30PM, turn on the porch light"#,
        r#"When Every day at 7:30 PM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7:00am and 8:00pm, turn on the porch light"#,
        r#"Refused: A routine can only have one trigger. Should I keep "Every day at 7:00 AM" or use "Every day at 8:00 PM"? Say it another way and try again."#,
    ),
    (
        r#"At 7am, only between 6:30am and 9:15am, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if The time is between 6:30 AM and 9:15 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, turn the fan off"#,
        r#"When Every day at 7:00 AM | Then Turn off Fan"#,
    ),
    (
        r#"At 7am, turn the fan on"#,
        r#"When Every day at 7:00 AM | Then Turn on Fan"#,
    ),
    (
        r#"At 7am, switch the porch light off"#,
        r#"When Every day at 7:00 AM | Then Turn off Porch Light"#,
    ),
    (
        r#"At 7am, turn on the fan for 10 minutes"#,
        r#"When Every day at 7:00 AM | Then Turn on Fan | Then Wait 10 min | Then Turn off Fan"#,
    ),
    (
        r#"At 7am, turn on the porch light then wait 5 minutes then turn it off"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light | Then Wait 5 min | Then Turn off Porch Light"#,
    ),
    (
        r#"At 7am, turn on the porch light, wait 5 minutes, turn it off"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light | Then Wait 5 min | Then Turn off Porch Light"#,
    ),
    (
        r#"At 7am, turn on all the lights"#,
        r#"Refused: I can't act on "all the lights" yet. Name each device instead. Say it another way and try again."#,
    ),
    (
        r#"At sunset on weekdays, turn on the porch lights"#,
        r#"When At sunset on weekdays | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only from 6am to 9am, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if The time is between 6:00 AM and 9:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, don't turn on the porch light"#,
        r#"Refused: I can't use "don't" in "don't turn on the porch light" yet. Say what should happen instead. Say it another way and try again."#,
    ),
    (
        r#"At 7am, do not turn on the porch light"#,
        r#"Refused: I can't use "not" in "do not turn on the porch light" yet. Say what should happen instead. Say it another way and try again."#,
    ),
    (
        r#"At 7am, turn on the fans"#,
        r#"When Every day at 7:00 AM | Then Turn on Fan"#,
    ),
    (
        r#"At 7am, turn on the porch light at 8am"#,
        r#"Refused: A routine can only have one trigger. Should I keep "Every day at 7:00 AM" or use "Every day at 8:00 AM"? Say it another way and try again."#,
    ),
    (
        r#"At 23:30, turn on the fan"#,
        r#"When Every day at 11:30 PM | Then Turn on Fan"#,
    ),
    (
        r#"At 7am, only if the guest mode is on, turn on the desk lamp"#,
        r#"When Every day at 7:00 AM | Only if Guest Mode is on | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am, turn on 'Porch Light'"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, turn on "Porch Light""#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At quarter past six, turn on the porch light"#,
        r#"Refused: Do you mean 6:15 AM or 6:15 PM? "At quarter past six" is ambiguous. Say it another way and try again."#,
    ),
    (
        r#"At half past six, turn on the porch light"#,
        r#"Refused: Do you mean 6:30 AM or 6:30 PM? "At half past six" is ambiguous. Say it another way and try again."#,
    ),
    (
        r#"At seven in the morning, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 6:30 in the evening, turn on the porch light"#,
        r#"When Every day at 6:30 PM | Then Turn on Porch Light"#,
    ),
    (
        r#"At sunset plus 30 minutes, turn on the porch light"#,
        r#"When 30 min after sunset | Then Turn on Porch Light"#,
    ),
    (
        r#"At sunrise minus 30 minutes, turn on the porch light"#,
        r#"When 30 min before sunrise | Then Turn on Porch Light"#,
    ),
    (
        r#"From Mon to Fri at 9am, turn on the desk lamp"#,
        r#"When Weekdays at 9:00 AM | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am tomorrow, turn on the porch light"#,
        r#"Refused: A routine runs every day or on the days you name, not just tomorrow. Say a time, like "At 7 AM". Say it another way and try again."#,
    ),
    (
        r#"In 10 minutes, turn on the porch light"#,
        r#"Refused: A routine can't start "In 10 minutes". Say a time, like "At 7 AM". Say it another way and try again."#,
    ),
    (
        r#"At 7am, only between 10pm and 6am, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if The time is between 10:00 PM and 6:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"On Mon at 9am, turn on the desk lamp"#,
        r#"When On Mon at 9:00 AM | Then Turn on Desk Lamp"#,
    ),
    (
        r#"Every Tuesday at 9am, turn on the desk lamp"#,
        r#"When On Tue at 9:00 AM | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At noon, turn on the fan"#,
        r#"When Every day at 12:00 PM | Then Turn on Fan"#,
    ),
    (
        r#"At midnight, turn on the fan"#,
        r#"When Every day at 12:00 AM | Then Turn on Fan"#,
    ),
    (
        r#"AT 7AM, TURN ON THE PORCH LIGHT"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, turn on the porch light."#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, turn on the porch light!"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"“At 7am, turn on the porch light”"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, turn on “Porch Light”"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, turn on the porch light unless it is dark"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, unless it is dark, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is daytime, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it's daylight, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the sun is up, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the sun is down, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is after sunset, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the guest mode is off, turn on the desk lamp"#,
        r#"When Every day at 7:00 AM | Only if Guest Mode is off | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am, only if the guest mode is not on, turn on the desk lamp"#,
        r#"When Every day at 7:00 AM | Only if Guest Mode is off | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am, only between 6am and 9am, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if The time is between 6:00 AM and 9:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is not between 6am and 9am, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if The time is between 9:00 AM and 6:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"30 minutes before sunset, turn on the porch light"#,
        r#"When 30 min before sunset | Then Turn on Porch Light"#,
    ),
    (
        r#"30 minutes after sunrise, turn on the porch light"#,
        r#"When 30 min after sunrise | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, turn on the porch light and the fan"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light | Then Turn on Fan"#,
    ),
    (
        r#"At 7am, turn on the porch light and turn off the fan"#,
        r#"When Every day at 7:00 AM | Then Turn on Porch Light | Then Turn off Fan"#,
    ),
    (
        r#"Whenever the porch light turns on, turn off the fan"#,
        r#"When Porch Light turns on | Then Turn off Fan"#,
    ),
    (
        r#"When the porch light comes on, turn off the fan"#,
        r#"When Porch Light turns on | Then Turn off Fan"#,
    ),
    (
        r#"When the porch light goes on, turn off the fan"#,
        r#"When Porch Light turns on | Then Turn off Fan"#,
    ),
    (
        r#"At sunrise on Mondays, turn on the porch light"#,
        r#"When At sunrise on Mon | Then Turn on Porch Light"#,
    ),
    (
        r#"On Mon, Wed and Fri at 9am, turn on the desk lamp"#,
        r#"When On Mon, Wed and Fri at 9:00 AM | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am on Sun, turn on the desk lamp"#,
        r#"When On Sun at 7:00 AM | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am, only if the sun is up, turn on the desk lamp"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am, lock the porch light"#,
        r#"Refused: Porch Light can't be locked. Say it another way and try again."#,
    ),
    (
        r#"At 7am, turn on the nonexistent lamp"#,
        r#"Refused: Which device is "nonexistent lamp"? I couldn't find it. Say it another way and try again."#,
    ),
    (
        r#"At 7am, turn on the porch light, wait 2 hours, turn it off"#,
        r#"Refused: Wrath can wait up to an hour at a time. How long should it wait? Say it another way and try again."#,
    ),
    (
        r#"3 hours before sunset, turn on the porch light"#,
        r#"Refused: Wrath can start up to two hours before sunset. How early should it start? Say it another way and try again."#,
    ),
    (
        r#"61 minutes after sunset, turn on the porch light"#,
        r#"Refused: Wrath can wait up to an hour after sunset. How long should it wait? Say it another way and try again."#,
    ),
    (
        r#"At 25:00, turn on the fan"#,
        r#"Refused: What time does "At 25:00" mean? I need a time like 7:30 PM or 19:30. Say it another way and try again."#,
    ),
    (
        r#"At 7, turn on the fan"#,
        r#"Refused: Do you mean 7:00 AM or 7:00 PM? "At 7" is ambiguous. Say it another way and try again."#,
    ),
    (
        r#"At quarter past six in the evening, turn on the porch light"#,
        r#"When Every day at 6:15 PM | Then Turn on Porch Light"#,
    ),
    (
        r#"At quarter to seven in the morning, turn on the porch light"#,
        r#"When Every day at 6:45 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At seven o'clock in the evening, turn on the porch light"#,
        r#"When Every day at 7:00 PM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7 o'clock, turn on the porch light"#,
        r#"Refused: Do you mean 7:00 AM or 7:00 PM? "At 7 o'clock" is ambiguous. Say it another way and try again."#,
    ),
    (
        r#"At 7am, turn it on"#,
        r#"Refused: Which device should I turn on? "it" doesn't name one. Say it another way and try again."#,
    ),
    (
        r#"At 7am, turn on the porch light for 2 hours"#,
        r#"Refused: Wrath can wait up to an hour at a time. How long should it stay that way? Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if it is not cold, turn on the fan"#,
        r#"Refused: I can't use "not" in "only if it is not cold" yet. Say what should happen instead. Say it another way and try again."#,
    ),
    (
        r#"At 7am, if the guest mode is on, turn on the desk lamp"#,
        r#"When Every day at 7:00 AM | Only if Guest Mode is on | Then Turn on Desk Lamp"#,
    ),
    (
        r#"Turn off the fan when the porch light is on"#,
        r#"Refused: To start it when Porch Light changes, say "when Porch Light turns on". Say it another way and try again."#,
    ),
    (
        r#"When the back door is open, turn on the porch light"#,
        r#"Refused: Which device is "back door"? I couldn't find it. Say it another way and try again."#,
    ),
];

const NEGATIONS: &[(&str, &str)] = &[
    (
        r#"At 7am, only if it is dark, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is not dark, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, unless it is dark, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is daytime, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is not daytime, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it isn't daylight, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the sun is up, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the sun is not up, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the sun isn't down, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is after sunset, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is not after sunset, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's daytime | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the guest mode is on, turn on the desk lamp"#,
        r#"When Every day at 7:00 AM | Only if Guest Mode is on | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am, only if the guest mode is not on, turn on the desk lamp"#,
        r#"When Every day at 7:00 AM | Only if Guest Mode is off | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am, only if the guest mode isn't off, turn on the desk lamp"#,
        r#"When Every day at 7:00 AM | Only if Guest Mode is on | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am, unless the guest mode is on, turn on the desk lamp"#,
        r#"When Every day at 7:00 AM | Only if Guest Mode is off | Then Turn on Desk Lamp"#,
    ),
    (
        r#"At 7am, only if the front lock is locked, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if Entry Front Lock is locked | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the front lock is not locked, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if Entry Front Lock is unlocked | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the front lock isn't unlocked, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if Entry Front Lock is locked | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the back door is open, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if Entry Back Door is open | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the back door is not open, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if Entry Back Door is closed | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the back door isn't closed, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if Entry Back Door is open | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only between 6am and 9am, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if The time is between 6:00 AM and 9:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if it is not between 6am and 9am, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if The time is between 9:00 AM and 6:00 AM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, unless it is between 10pm and 6am, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if The time is between 6:00 AM and 10:00 PM | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the living lamp is above 50%, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if Living Lamp is above 50% | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if the living lamp is not above 50%, turn on the porch light"#,
        r#"Refused: I can't check "living lamp is not above 50%" yet. Say what must be true instead. Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if the thermometer is above 20 degrees, turn on the fan"#,
        r#"When Every day at 7:00 AM | Only if Living Thermometer is above 68°F | Then Turn on Fan"#,
    ),
    (
        r#"At 7am, only if the thermometer is not above 20 degrees, turn on the fan"#,
        r#"Refused: I can't check "thermometer is not above 20 degrees" yet. Say what must be true instead. Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if someone is home, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if Someone is home | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if nobody is home, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if Nobody is home | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, only if everyone is away, turn off the fan"#,
        r#"When Every day at 7:00 AM | Only if Nobody is home | Then Turn off Fan"#,
    ),
    (
        r#"At 7am, only if someone is not home, turn on the porch light"#,
        r#"Refused: I can't use "not" in "only if someone is not home" yet. Say what should happen instead. Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if everyone is home, turn on the porch light"#,
        r#"Refused: I can't check "everyone is home" yet. Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if someone is away, turn on the porch light"#,
        r#"Refused: I can't check "someone is away" yet. Say it another way and try again."#,
    ),
    (
        r#"At 7am, unless it is dark and the guest mode is on, turn on the porch light"#,
        r#"Refused: I can't use "unless" with more than one condition yet. Say what must be true instead. Say it another way and try again."#,
    ),
    (
        r#"At 7am, only if it is not not dark, turn on the porch light"#,
        r#"When Every day at 7:00 AM | Only if It's dark | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, never turn on the porch light"#,
        r#"Refused: I can't use "never" in "never turn on the porch light" yet. Say what should happen instead. Say it another way and try again."#,
    ),
    (
        r#"When the porch light turns on, turn off the fan"#,
        r#"When Porch Light turns on | Then Turn off Fan"#,
    ),
    (
        r#"When the back door opens, turn on the porch light"#,
        r#"When Entry Back Door opens | Then Turn on Porch Light"#,
    ),
    (
        r#"When the front lock is unlocked, turn on the porch light"#,
        r#"When Entry Front Lock unlocks | Then Turn on Porch Light"#,
    ),
    (
        r#"When the back door turns on, turn on the porch light"#,
        r#"Refused: Entry Back Door can't tell the hub when it turns on. Say it another way and try again."#,
    ),
    (
        r#"On weekdays when the back door opens, turn on the porch light"#,
        r#"Refused: Days of the week only go with a time, sunrise or sunset, so I left them out. Say it another way and try again."#,
    ),
    (
        r#"At sunset, turn on the porch light"#,
        r#"When At sunset | Then Turn on Porch Light"#,
    ),
    (
        r#"At 7am, unless the thermometer is above 20 degrees, turn on the fan"#,
        r#"Refused: I can't check "unless thermometer is above 20 degrees" yet. Say what must be true instead. Say it another way and try again."#,
    ),
];

const NO_SUN: &[(&str, &str)] = &[
    (
        r#"At sunset, turn on the porch light"#,
        r#"Refused: Add the Sunrise and sunset integration first: without it the hub doesn't know when sunset is."#,
    ),
    (
        r#"At sunrise, turn on the porch light"#,
        r#"Refused: Add the Sunrise and sunset integration first: without it the hub doesn't know when sunrise is."#,
    ),
    (
        r#"30 minutes before sunset, turn on the porch light"#,
        r#"Refused: Add the Sunrise and sunset integration first: without it the hub doesn't know when sunset is."#,
    ),
    (
        r#"At 7am, only if it is dark, turn on the porch light"#,
        r#"Refused: Add the Sunrise and sunset integration first: without it the hub doesn't know when it's dark."#,
    ),
    (
        r#"At 7am, only if it is daytime, turn on the porch light"#,
        r#"Refused: Add the Sunrise and sunset integration first: without it the hub doesn't know when it's dark."#,
    ),
    (
        r#"At 7am, only if the guest mode is on, turn on the fan"#,
        r#"When Every day at 7:00 AM | Only if Guest Mode is on | Then Turn on Fan"#,
    ),
];

#[test]
#[ignore = "prints the readings of the sentences in $SENTENCES"]
fn print_readings() {
    let sentences = std::fs::read_to_string(std::env::var("SENTENCES").expect("SENTENCES")).expect("a file");
    let home = match std::env::var("HOME_KIND").as_deref() {
        Ok("every") => every_condition(),
        Ok("nosun") => no_sun(),
        _ => helpers_and_sun(),
    };
    for sentence in sentences.lines().filter(|line| !line.trim().is_empty()) {
        println!("ROW\t{sentence}\t{}", reading(&home, sentence));
    }
}

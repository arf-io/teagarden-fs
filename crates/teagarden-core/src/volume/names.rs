use rand::seq::SliceRandom;
use rand::Rng;

/// Word pools for the random three-word names (topic titles and default
/// volume display names).
const NOUNS: &[&str] = &[
    "falcon", "orchid", "beacon", "prism", "quartz", "cobalt", "ember", "glacier", "harbor",
    "summit", "cedar", "marble", "horizon", "lantern", "cascade", "anchor", "crystal", "meadow",
    "phantom", "zenith", "thunder", "silver", "coral", "shadow", "velvet", "aurora", "granite",
    "whisper", "nebula", "ivory",
];

const VERBS: &[&str] = &[
    "drifts", "gleams", "echoes", "soars", "melts", "sparks", "blooms", "ripples", "glides",
    "pulses", "swirls", "hums", "shimmers", "dances", "whispers", "crackles", "flows", "blazes",
    "lingers", "wanders", "spirals", "flickers", "surges", "fades", "dashes", "weaves", "floats",
    "chimes", "rushes", "trembles",
];

const ADJECTIVES: &[&str] = &[
    "quietly", "softly", "swiftly", "gently", "boldly", "brightly", "deeply", "calmly", "fiercely",
    "warmly", "slowly", "sharply", "lightly", "smoothly", "wildly", "darkly", "clearly", "freely",
    "purely", "vastly", "keenly", "thinly", "firmly", "loosely", "faintly", "richly", "coolly",
    "dryly", "thickly", "broadly",
];

/// Generate a random "noun verb adverb" three-word name.
///
/// Used for forum topic titles and default volume display names, where the
/// words only have to be meaningless. Example: "falcon drifts quietly". Group
/// titles use [`generate_group_name`] instead.
pub fn generate_three_word_name() -> String {
    let mut rng = rand::thread_rng();
    let noun = NOUNS.choose(&mut rng).unwrap();
    let verb = VERBS.choose(&mut rng).unwrap();
    let adverb = ADJECTIVES.choose(&mut rng).unwrap();
    format!("{noun} {verb} {adverb}")
}

/// Adjectives for pair and "The ..." titles.
const GROUP_ADJECTIVES: &[&str] = &[
    "Quiet", "Golden", "Little", "Old", "Blue", "Green", "Red", "Northern", "Lazy", "Happy",
    "Hidden", "Bright", "Friendly", "Midnight", "Sunday", "Weekend", "Early", "Late", "Lucky",
    "Rusty", "Wild", "Gentle", "Open", "Secret", "Good", "Fresh", "Cosy", "Daily", "Local",
    "Salty",
];

/// Everyday nouns for pair, "The ..." and possessive titles.
const GROUP_NOUNS: &[&str] = &[
    "Harbor",
    "Garden",
    "Kitchen",
    "Corner",
    "Table",
    "Porch",
    "Bridge",
    "Lantern",
    "Orchard",
    "Workshop",
    "Library",
    "Cabin",
    "Studio",
    "Market",
    "Station",
    "Cafe",
    "Lounge",
    "Club",
    "Crew",
    "Gang",
    "Team",
    "Circle",
    "Society",
    "Collective",
    "Roundtable",
    "Notes",
    "Plans",
    "Recipes",
    "Stories",
    "Photos",
    "Updates",
    "Pit Stop",
    "Hideout",
    "Clubhouse",
    "Meetup",
];

/// First names for possessive titles ("Maya's Kitchen").
const FIRST_NAMES: &[&str] = &[
    "Maya", "Sam", "Jo", "Alex", "Priya", "Tom", "Nina", "Leo", "Ana", "Ben", "Chloe", "Dan",
    "Elena", "Femi", "Gus", "Hana", "Ivan", "Jules", "Kai", "Lena", "Marta", "Noah", "Omar", "Pia",
    "Quinn", "Rosa", "Sven", "Tess", "Uma", "Vic",
];

/// Words that take a year ("Summer 2019").
const YEAR_WORDS: &[&str] = &[
    "Summer", "Winter", "Spring", "Autumn", "Trip", "Reunion", "Retreat", "Holiday", "Camp",
    "Season", "Roadtrip", "Wedding", "Class of", "Batch", "Cohort", "Festival", "Move",
];

/// Places for "place and activity" titles ("Riverside Runners").
const PLACES: &[&str] = &[
    "Riverside",
    "Lakeside",
    "Hilltop",
    "Harbor",
    "Downtown",
    "Maple Street",
    "Oak Lane",
    "Eastside",
    "Westend",
    "Parkview",
    "Bayview",
    "Seaside",
    "Northgate",
    "Old Town",
    "Mill Road",
    "Elm Court",
    "Greenfield",
    "Brookside",
    "Cedar Hill",
    "Sunset Ave",
];

/// Activities for "place and activity" titles.
const ACTIVITIES: &[&str] = &[
    "Runners",
    "Hikers",
    "Book Club",
    "Chess",
    "Cyclists",
    "Bakers",
    "Gardeners",
    "Climbers",
    "Swimmers",
    "Photo Walk",
    "Board Games",
    "Potluck",
    "Knitting",
    "Film Night",
    "Pickup",
    "Trivia",
    "Sketchers",
    "Birdwatchers",
    "Fixers",
    "Cooks",
];

/// Single words people use as group names.
const SINGLE_WORDS: &[&str] = &[
    "Roommates",
    "Weekend",
    "Basecamp",
    "Homebase",
    "Potluck",
    "Crew",
    "Neighbors",
    "Carpool",
    "Siblings",
    "Cousins",
    "Family",
    "Flatmates",
    "Housemates",
    "Gameday",
    "Brunch",
    "Lunch",
    "Planning",
    "Logistics",
    "Everyone",
    "Misc",
    "Random",
    "Lounge",
    "Hangout",
    "Friends",
    "Squad",
    "Besties",
    "Teamwork",
    "Trivia",
    "Offsite",
    "Standup",
];

/// How many title templates there are (see [`group_name_from_template`]).
pub const GROUP_NAME_TEMPLATES: usize = 9;

fn pick<'a>(rng: &mut impl Rng, list: &[&'a str]) -> &'a str {
    list.choose(rng).copied().unwrap()
}

fn title_case(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map(|c| c.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

/// The current calendar year, from the system clock (accurate to within a day
/// of the year boundary, which is all a title's year needs).
fn current_year() -> u64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    1970 + secs / 31_556_952
}

/// Build a group title from template `template` (taken modulo
/// [`GROUP_NAME_TEMPLATES`]) using `rng`. Split out so tests can reach every
/// template.
pub fn group_name_from_template(template: usize, rng: &mut impl Rng) -> String {
    match template % GROUP_NAME_TEMPLATES {
        // Word pair: "Quiet Harbor".
        0 => format!("{} {}", pick(rng, GROUP_ADJECTIVES), pick(rng, GROUP_NOUNS)),
        // Pair from the poetic pool: "Cobalt Summit".
        1 => format!(
            "{} {}",
            title_case(pick(rng, NOUNS)),
            title_case(pick(rng, NOUNS))
        ),
        // "The ...": "The Golden Table".
        2 => format!(
            "The {} {}",
            pick(rng, GROUP_ADJECTIVES),
            pick(rng, GROUP_NOUNS)
        ),
        // "The ..." with a plural single word: "The Neighbors".
        3 => format!("The {}", pick(rng, SINGLE_WORDS)),
        // Possessive: "Maya's Kitchen".
        4 => format!("{}'s {}", pick(rng, FIRST_NAMES), pick(rng, GROUP_NOUNS)),
        // A word and a year: "Summer 2019". Never a future year.
        5 => {
            let now = current_year();
            format!(
                "{} {}",
                pick(rng, YEAR_WORDS),
                rng.gen_range(2011..=now.max(2011))
            )
        }
        // A place and an activity: "Riverside Runners".
        6 => format!("{} {}", pick(rng, PLACES), pick(rng, ACTIVITIES)),
        // A single word: "Roommates".
        7 => pick(rng, SINGLE_WORDS).to_string(),
        // Two nouns: "Notes & Plans".
        _ => format!("{} & {}", pick(rng, GROUP_NOUNS), pick(rng, SINGLE_WORDS)),
    }
}

/// Generate a random storage-group title that reads like an ordinary Telegram
/// group name. Each call picks one of several templates (a word pair, "The
/// ...", a possessive, a word and a year, a place and an activity, a single
/// word, ...), so titles do not share one shape.
pub fn generate_group_name() -> String {
    let mut rng = rand::thread_rng();
    let template = rng.gen_range(0..GROUP_NAME_TEMPLATES);
    group_name_from_template(template, &mut rng)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// The shape of a title: each token reduced to a class, so "Maya's Kitchen"
    /// and "Sam's Table" share one shape and "Summer 2019" another.
    fn shape(name: &str) -> String {
        name.split_whitespace()
            .map(|t| {
                if t == "The" || t == "the" {
                    "the".to_string()
                } else if t == "&" {
                    "&".to_string()
                } else if t.chars().all(|c| c.is_ascii_digit()) {
                    "#".to_string()
                } else if t.ends_with("'s") {
                    "W's".to_string()
                } else {
                    "W".to_string()
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }

    fn has_hex_run(s: &str, n: usize) -> bool {
        let mut run = 0;
        for c in s.chars() {
            run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
            if run >= n {
                return true;
            }
        }
        false
    }

    #[test]
    fn three_word_name_has_three_words() {
        for _ in 0..50 {
            let name = generate_three_word_name();
            assert_eq!(name.split_whitespace().count(), 3, "{name}");
        }
    }

    #[test]
    fn three_word_names_vary() {
        let names: HashSet<String> = (0..50).map(|_| generate_three_word_name()).collect();
        assert!(names.len() > 5, "three-word names should vary");
    }

    #[test]
    fn group_names_come_in_many_shapes() {
        let shapes: HashSet<String> = (0..4000).map(|_| shape(&generate_group_name())).collect();
        assert!(
            shapes.len() >= 8,
            "expected at least 8 distinct shapes, got {}: {shapes:?}",
            shapes.len()
        );
        // And none of them is the old three-word pattern as the only shape.
        assert!(shapes.iter().any(|s| s != "W W W"), "{shapes:?}");
    }

    #[test]
    fn every_template_makes_a_plausible_title() {
        let mut rng = rand::thread_rng();
        for template in 0..GROUP_NAME_TEMPLATES {
            for _ in 0..200 {
                let name = group_name_from_template(template, &mut rng);
                assert!(!name.trim().is_empty(), "template {template}");
                assert_eq!(name, name.trim(), "template {template}: {name:?}");
                assert!(name.chars().count() >= 3, "template {template}: {name:?}");
                assert!(name.chars().count() <= 64, "template {template}: {name:?}");
                assert!(
                    name.chars().next().unwrap().is_uppercase(),
                    "template {template}: {name:?}"
                );
            }
        }
    }

    #[test]
    fn group_titles_carry_no_long_hex_run() {
        for _ in 0..4000 {
            let name = generate_group_name();
            assert!(!has_hex_run(&name, 32), "{name}");
        }
        assert!(has_hex_run(&"a".repeat(32), 32), "the check itself works");
        assert!(!has_hex_run(&"a".repeat(31), 32));
    }

    #[test]
    fn years_are_never_in_the_future() {
        let mut rng = rand::thread_rng();
        let now = current_year();
        // Bounded above too: an arithmetic slip in the formula gives years
        // in the tens of thousands, which the `now >= 2026` check alone passes.
        assert!((2026..2200).contains(&now), "clock year {now}");
        for _ in 0..500 {
            let name = group_name_from_template(5, &mut rng);
            let year: u64 = name.rsplit(' ').next().unwrap().parse().unwrap();
            assert!((2011..=now).contains(&year), "{name}");
        }
    }

    #[test]
    fn word_pools_non_empty() {
        for pool in [
            NOUNS,
            VERBS,
            ADJECTIVES,
            GROUP_ADJECTIVES,
            GROUP_NOUNS,
            FIRST_NAMES,
            YEAR_WORDS,
            PLACES,
            ACTIVITIES,
            SINGLE_WORDS,
        ] {
            assert!(!pool.is_empty());
        }
    }
}

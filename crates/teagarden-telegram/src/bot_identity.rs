//! What a storage bot looks like inside the storage group.
//!
//! Members of the group, and Telegram, see each bot's administrator title and
//! display name. TeaGarden gives every bot an ordinary title and a human-style
//! name drawn at random, instead of an empty title and whatever the user typed
//! in BotFather. The username is chosen in BotFather and cannot be changed
//! through the API, so [`crate::bot_identity::username_warning`] only tells the user when it gives
//! the purpose away.

use grammers_tl_types as tl;
use rand::seq::SliceRandom;
use rand::Rng;

/// Longest administrator title Telegram accepts.
pub const MAX_RANK_CHARS: usize = 16;

/// Longest bot display name Telegram accepts (`setMyName`).
pub const MAX_NAME_CHARS: usize = 64;

/// Words people use as administrator titles in ordinary groups. None says what
/// the bot is for.
const ADMIN_TITLES: &[&str] = &[
    "Helper",
    "Assistant",
    "Organizer",
    "Coordinator",
    "Moderator",
    "Editor",
    "Scribe",
    "Curator",
    "Host",
    "Greeter",
    "Planner",
    "Captain",
    "Treasurer",
    "Secretary",
    "Co-founder",
    "Designer",
    "Writer",
    "Reviewer",
    "Mentor",
    "Coach",
    "Guide",
    "Lead",
    "Admin",
    "Events",
    "Social",
    "Team lead",
    "Referee",
    "Navigator",
    "Quartermaster",
    "Wrangler",
    "Chaperone",
    "Ambassador",
    "Facilitator",
    "Producer",
    "Director",
    "Manager",
    "Steward",
    "Liaison",
    "Newsletter",
    "Photographer",
    "Organiser",
    "Founder",
    "Deputy",
    "Chief",
];

const FIRST_NAMES: &[&str] = &[
    "Maya", "Liam", "Nora", "Owen", "Iris", "Felix", "Hazel", "Jonas", "Clara", "Theo", "Elena",
    "Marcus", "Ivy", "Caleb", "Rosa", "Leo", "Anna", "Hugo", "Stella", "Ethan", "Lucia", "Noah",
    "Freya", "Oscar", "Ruth", "Julian", "Mina", "Declan", "Alma", "Sam", "Tessa", "Victor",
    "Priya", "Dylan", "Greta", "Arjun", "Lena", "Mateo", "Wren", "Isaac", "Sofia", "Kai", "Dana",
    "Rowan", "Paula", "Emil", "Nina", "Adrian", "June", "Tobias",
];

const LAST_NAMES: &[&str] = &[
    "Brooks",
    "Hartley",
    "Novak",
    "Ellis",
    "Fischer",
    "Moreno",
    "Whitaker",
    "Lindqvist",
    "Okafor",
    "Bennett",
    "Castillo",
    "Reyes",
    "Sullivan",
    "Kowalski",
    "Archer",
    "Delgado",
    "Fraser",
    "Gallagher",
    "Haines",
    "Iverson",
    "Jensen",
    "Keller",
    "Lawson",
    "Mercer",
    "Nakamura",
    "Ortega",
    "Pruitt",
    "Quinn",
    "Rossi",
    "Sandoval",
    "Tanaka",
    "Underwood",
    "Vargas",
    "Walsh",
    "Yilmaz",
    "Zimmer",
    "Alvarez",
    "Barlow",
    "Chandra",
    "Dunn",
    "Edwards",
    "Foster",
    "Grant",
    "Hughes",
    "Ingram",
    "Joyce",
    "Kerr",
    "Lowe",
    "Marsh",
    "Nolan",
];

/// Words that give a storage bot's purpose away. Checked in usernames, and kept
/// out of every title.
const GIVEAWAYS: &[&str] = &["teagarden", "storage", "relay", "vault", "sync"];

/// An administrator title for a bot, drawn at random from a varied list.
pub fn random_admin_title() -> String {
    random_admin_title_with(&mut rand::thread_rng())
}

/// As [`random_admin_title`], with the caller's generator.
pub fn random_admin_title_with<R: Rng + ?Sized>(rng: &mut R) -> String {
    ADMIN_TITLES
        .choose(rng)
        .expect("the title list is not empty")
        .to_string()
}

/// A human-style display name ("Maya Brooks") for a bot.
pub fn random_bot_name() -> String {
    random_bot_name_with(&mut rand::thread_rng())
}

/// As [`random_bot_name`], with the caller's generator.
pub fn random_bot_name_with<R: Rng + ?Sized>(rng: &mut R) -> String {
    format!(
        "{} {}",
        FIRST_NAMES.choose(rng).expect("the name list is not empty"),
        LAST_NAMES.choose(rng).expect("the name list is not empty"),
    )
}

/// Ordinary words a person might put in a handle.
const HANDLE_WORDS: &[&str] = &[
    "coffee", "maple", "harbor", "river", "pixel", "north", "cedar", "lunar", "amber", "plum",
    "trail", "sunny", "fable", "drift", "orbit", "quill", "ember", "linen", "meadow", "pebble",
    "violet", "copper", "willow", "falcon", "garnet", "otter", "juniper", "marble", "saffron",
    "tundra", "walnut", "zephyr",
];

/// The shortest and longest username BotFather accepts.
pub const USERNAME_LEN: std::ops::RangeInclusive<usize> = 5..=32;

/// A username for a new bot, for BotFather's `/newbot`.
///
/// BotFather requires 5 to 32 letters, digits and underscores, ending in "bot".
/// The base looks like a person's handle (a first name, a surname or initial, a
/// word, sometimes two digits), joined in one of several shapes and written in
/// lower case or CamelCase, so the names do not form a pattern. Nothing in it is
/// tied to the project, and none of it repeats the words of `display_name`.
pub fn random_bot_username(display_name: &str) -> String {
    random_bot_username_with(&mut rand::thread_rng(), display_name)
}

/// As [`random_bot_username`], with the caller's generator.
pub fn random_bot_username_with<R: Rng + ?Sized>(rng: &mut R, display_name: &str) -> String {
    let display: Vec<String> = display_name
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();
    loop {
        let candidate = username_candidate(rng);
        let flat = candidate.to_ascii_lowercase().replace('_', "");
        let repeats_display = display.len() > 1 && display.iter().all(|w| flat.contains(w));
        if !repeats_display
            && USERNAME_LEN.contains(&candidate.len())
            && username_warning(&candidate).is_none()
        {
            return candidate;
        }
    }
}

fn username_candidate<R: Rng + ?Sized>(rng: &mut R) -> String {
    let first = FIRST_NAMES.choose(rng).expect("the name list is not empty");
    let last = LAST_NAMES.choose(rng).expect("the name list is not empty");
    let word = HANDLE_WORDS
        .choose(rng)
        .expect("the word list is not empty");
    let initial_of = |s: &str| s.chars().next().unwrap_or('x').to_string();
    let two_digits = rng.gen_range(10..=99).to_string();
    let camel = rng.gen_bool(0.35);
    let parts: Vec<String> = match rng.gen_range(0..6) {
        0 => vec![first.to_string(), last.to_string()],
        1 => vec![first.to_string(), "_".into(), last.to_string()],
        2 => vec![first.to_string(), initial_of(last), two_digits],
        3 => vec![initial_of(first), last.to_string()],
        4 => vec![first.to_string(), "_".into(), word.to_string()],
        _ => vec![word.to_string(), first.to_string(), two_digits],
    };
    let mut name = String::new();
    for part in &parts {
        if camel && part != "_" {
            let mut chars = part.chars();
            if let Some(c) = chars.next() {
                name.extend(c.to_uppercase());
                name.push_str(&chars.as_str().to_ascii_lowercase());
            }
        } else {
            name.push_str(&part.to_ascii_lowercase());
        }
    }
    if camel {
        name.push_str("Bot");
    } else if rng.gen_bool(0.5) && !name.ends_with('_') {
        name.push_str("_bot");
    } else {
        name.push_str("bot");
    }
    name
}

/// The request that makes a bot an administrator with the least rights that
/// still count (`post_messages` and `other`, nothing else) and the given title.
///
/// Raw TL, because the grammers builder has no setter for `other`.
pub fn promote_bot_request(
    channel: tl::enums::InputChannel,
    bot: tl::enums::InputUser,
    rank: String,
) -> tl::functions::channels::EditAdmin {
    tl::functions::channels::EditAdmin {
        channel,
        user_id: bot,
        admin_rights: tl::enums::ChatAdminRights::Rights(tl::types::ChatAdminRights {
            change_info: false,
            post_messages: true,
            edit_messages: false,
            delete_messages: false,
            ban_users: false,
            invite_users: false,
            pin_messages: false,
            add_admins: false,
            anonymous: false,
            manage_call: false,
            other: true,
            manage_topics: false,
            post_stories: false,
            edit_stories: false,
            delete_stories: false,
            manage_direct_messages: false,
            manage_ranks: false,
        }),
        rank: Some(rank),
    }
}

/// Whether `username` gives the bot's purpose away: it contains a word from
/// the giveaway list, or has the shape of the generated names
/// `{adjective}_{noun}_{number}_bot` that earlier tools produced. Usernames are
/// case-insensitive. Returns the reason, for the user to read.
pub fn username_warning(username: &str) -> Option<String> {
    let name = username.trim_start_matches('@').to_ascii_lowercase();
    if let Some(word) = GIVEAWAYS.iter().find(|word| name.contains(**word)) {
        return Some(format!(
            "the username @{name} contains \"{word}\", which tells anyone who sees the bot what it is for"
        ));
    }
    if is_generated_shape(&name) {
        return Some(format!(
            "the username @{name} has the shape adjective_noun_number_bot, which is how generated storage bots are named"
        ));
    }
    None
}

/// `^[a-z]+_[a-z]+_[0-9]+_bot$`
fn is_generated_shape(name: &str) -> bool {
    let parts: Vec<&str> = name.split('_').collect();
    let [adjective, noun, number, bot] = parts[..] else {
        return false;
    };
    let letters = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_lowercase());
    letters(adjective)
        && letters(noun)
        && !number.is_empty()
        && number.bytes().all(|b| b.is_ascii_digit())
        && bot == "bot"
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    fn channel() -> tl::enums::InputChannel {
        tl::enums::InputChannel::Channel(tl::types::InputChannel {
            channel_id: 4320408240,
            access_hash: 7,
        })
    }

    #[test]
    fn every_title_is_short_plain_and_gives_nothing_away() {
        assert!(ADMIN_TITLES.len() >= 30, "the list must be varied");
        let mut seen = std::collections::HashSet::new();
        for title in ADMIN_TITLES {
            assert!(!title.is_empty());
            assert!(
                title.chars().count() <= MAX_RANK_CHARS,
                "{title:?} is longer than {MAX_RANK_CHARS}"
            );
            let lower = title.to_ascii_lowercase();
            for word in ["bot", "storage", "relay", "vault", "sync"] {
                assert!(!lower.contains(word), "{title:?} contains {word:?}");
            }
            assert!(seen.insert(lower), "{title:?} is listed twice");
        }
    }

    #[test]
    fn titles_vary_between_draws() {
        let mut rng = StdRng::seed_from_u64(7);
        let drawn: std::collections::HashSet<String> = (0..200)
            .map(|_| random_admin_title_with(&mut rng))
            .collect();
        assert!(drawn.len() >= 20, "only {} distinct titles", drawn.len());
        // The unseeded draw used in production also stays inside the list.
        let title = random_admin_title();
        assert!(ADMIN_TITLES.contains(&title.as_str()));
    }

    #[test]
    fn names_are_human_style_and_vary() {
        let mut rng = StdRng::seed_from_u64(11);
        let mut drawn = std::collections::HashSet::new();
        for _ in 0..300 {
            let name = random_bot_name_with(&mut rng);
            assert!(name.chars().count() <= MAX_NAME_CHARS, "{name}");
            let (first, last) = name.split_once(' ').expect("first and last name");
            assert!(
                FIRST_NAMES.contains(&first) && LAST_NAMES.contains(&last),
                "{name}"
            );
            let lower = name.to_ascii_lowercase();
            assert!(GIVEAWAYS.iter().all(|word| !lower.contains(word)), "{name}");
            assert!(!lower.contains("bot"), "{name}");
            drawn.insert(name);
        }
        assert!(
            drawn.len() >= 250,
            "only {} distinct names in 300",
            drawn.len()
        );
    }

    #[test]
    fn promotion_sends_a_non_empty_title_and_only_the_minimum_rights() {
        let request = promote_bot_request(
            channel(),
            tl::enums::InputUser::UserSelf,
            random_admin_title(),
        );
        let rank = request.rank.as_deref().expect("a rank is sent");
        assert!(!rank.is_empty(), "the rank must not be empty");
        assert!(rank.chars().count() <= MAX_RANK_CHARS, "{rank:?}");

        let tl::enums::ChatAdminRights::Rights(rights) = request.admin_rights;
        assert!(rights.post_messages && rights.other);
        let granted = [
            rights.change_info,
            rights.edit_messages,
            rights.delete_messages,
            rights.ban_users,
            rights.invite_users,
            rights.pin_messages,
            rights.add_admins,
            rights.anonymous,
            rights.manage_call,
            rights.manage_topics,
            rights.post_stories,
            rights.edit_stories,
            rights.delete_stories,
            rights.manage_direct_messages,
            rights.manage_ranks,
        ];
        assert!(
            granted.iter().all(|right| !right),
            "an extra right is granted"
        );
    }

    #[test]
    fn the_title_in_each_promotion_is_drawn_again() {
        let ranks: std::collections::HashSet<String> = (0..60)
            .map(|_| {
                promote_bot_request(
                    channel(),
                    tl::enums::InputUser::UserSelf,
                    random_admin_title(),
                )
                .rank
                .unwrap()
            })
            .collect();
        assert!(ranks.len() > 1, "every promotion used the same title");
    }

    #[test]
    fn usernames_that_give_the_purpose_away_are_flagged() {
        for username in [
            "teagarden_helper_bot",
            "MyStorageBot",
            "file_relay_bot",
            "VaultKeeper_bot",
            "photo_sync_bot",
            "@cloud_Sync_bot",
        ] {
            let warning = username_warning(username);
            assert!(warning.is_some(), "{username} should be flagged");
        }
        let warning = username_warning("Teagarden_One_bot").unwrap();
        assert!(warning.contains("teagarden"), "{warning}");
    }

    #[test]
    fn generated_username_shape_is_flagged() {
        for username in [
            "quiet_falcon_4821_bot",
            "Brave_Otter_7_bot",
            "@calm_river_12_bot",
        ] {
            let warning = username_warning(username).expect(username);
            assert!(warning.contains("adjective_noun_number_bot"), "{warning}");
        }
        // Near misses are fine.
        for username in [
            "maya_brooks_bot",
            "maya_brooks_1990",
            "quiet_falcon_bot",
            "quiet_falcon_x1_bot",
            "quiet_falcon_4821_bots",
            "quiet_falcon_4821_bot_",
            "a_b_c_1_bot",
            "_falcon_4821_bot",
            "quiet__4821_bot",
            "quiet_falcon__bot",
            "weekend_notes_bot",
            "mayabrooks",
        ] {
            assert_eq!(username_warning(username), None, "{username}");
        }
    }

    #[test]
    fn usernames_satisfy_botfather_and_give_nothing_away() {
        let mut rng = StdRng::seed_from_u64(0x00B0_7FA7);
        for _ in 0..5000 {
            let display = random_bot_name_with(&mut rng);
            let u = random_bot_username_with(&mut rng, &display);
            assert!(USERNAME_LEN.contains(&u.len()), "{u}");
            assert!(u.chars().next().unwrap().is_ascii_alphabetic(), "{u}");
            assert!(
                u.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_'),
                "{u}"
            );
            assert!(u.to_ascii_lowercase().ends_with("bot"), "{u}");
            assert!(!u.contains("__"), "{u}");
            assert_eq!(username_warning(&u), None, "{u}");
            let lower = u.to_ascii_lowercase();
            for word in [
                "teagarden",
                "tgcryptfs",
                "storage",
                "relay",
                "vault",
                "sync",
            ] {
                assert!(!lower.contains(word), "{u} contains {word}");
            }
            // Not the display name's two words.
            let flat = lower.replace('_', "");
            assert!(
                !display
                    .split_whitespace()
                    .all(|w| flat.contains(&w.to_ascii_lowercase())),
                "{u} repeats {display}"
            );
        }
    }

    #[test]
    fn usernames_do_not_follow_one_pattern() {
        let mut rng = StdRng::seed_from_u64(7);
        let names: Vec<String> = (0..2000)
            .map(|_| random_bot_username_with(&mut rng, "Maya Brooks"))
            .collect();
        let distinct: std::collections::HashSet<&String> = names.iter().collect();
        assert!(distinct.len() > 1500, "only {} distinct", distinct.len());
        let has = |f: fn(&str) -> bool| names.iter().filter(|n| f(n)).count();
        // Each of these features appears in a real share of the names.
        assert!(has(|n| n.contains('_')) > 300);
        assert!(has(|n| !n.contains('_')) > 300);
        assert!(has(|n| n.bytes().any(|b| b.is_ascii_digit())) > 300);
        assert!(has(|n| n.bytes().any(|b| b.is_ascii_uppercase())) > 300);
        assert!(has(|n| n.ends_with("_bot")) > 200);
        assert!(has(|n| n.ends_with("Bot")) > 200);
        assert!(has(|n| n.ends_with("bot") && !n.ends_with("_bot")) > 200);
    }
}

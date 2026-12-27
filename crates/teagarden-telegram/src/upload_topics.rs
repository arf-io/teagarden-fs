//! Which topic an upload goes to when a volume has several.
//!
//! Each transport holds an optional [`teagarden_core::topics::TopicSet`], installed by the CLI with
//! `BlockTransport::set_upload_topics`. Without one a transport uploads to its
//! one selected topic, as it always did. With one, [`crate::upload_topics::Placement::Spread`]
//! uploads pick a topic of the set uniformly at random for each document and
//! [`crate::upload_topics::Placement::Home`] uploads go to the set's home topic. See
//! `docs/design/TDD-traffic-shape.md`, "Several topics per volume".

use std::sync::RwLock;

use teagarden_core::topics::TopicSet;

/// Where a document goes within a volume's topics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Placement {
    /// Any topic of the set, chosen at random per document.
    Spread,
    /// The home topic: standalone headers, which discovery reads there.
    Home,
    /// Any topic of the set, chosen by the upload's publication id: the same
    /// id always chooses the same topic, so an upload resumed after a crash
    /// sends its `random_id` to the topic that may already hold it, and
    /// Telegram can drop the duplicate.
    Publication(i64),
}

impl Placement {
    /// A [`crate::upload_topics::Placement::Spread`] upload that carries a durable publication id is
    /// pinned to it; other placements are unchanged.
    pub fn pinned_to(self, publication: i64) -> Self {
        match self {
            Self::Spread => Self::Publication(publication),
            other => other,
        }
    }
}

/// A transport's installed topic set.
#[derive(Debug, Default)]
pub struct UploadTopics(RwLock<Option<TopicSet>>);

impl UploadTopics {
    /// No set installed.
    pub fn new() -> Self {
        Self::default()
    }

    /// Install the volume's set. A later call replaces it.
    pub fn install(&self, set: TopicSet) {
        *self.0.write().unwrap_or_else(|e| e.into_inner()) = Some(set);
    }

    /// The installed set, if any.
    pub fn installed(&self) -> Option<TopicSet> {
        self.0.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Take `topic` out of the live topics of the installed set, because
    /// Telegram says it no longer exists. Returns whether it was live, so the
    /// caller knows to choose again. The home topic is never retired here (the
    /// headers are in it), nor is a topic outside the set; both return false.
    pub fn retire(&self, topic: i64) -> bool {
        let mut guard = self.0.write().unwrap_or_else(|e| e.into_inner());
        let Some(set) = guard.as_ref() else {
            return false;
        };
        if topic == set.home() || !set.contains(topic) {
            return false;
        }
        match set.retiring(topic) {
            Ok(next) => {
                *guard = Some(next);
                true
            }
            Err(_) => false,
        }
    }

    /// The topic for one upload. `selected` is the transport's own selected
    /// topic, used when no set is installed.
    pub fn choose(&self, placement: Placement, selected: i64) -> i64 {
        match (
            &*self.0.read().unwrap_or_else(|e| e.into_inner()),
            placement,
        ) {
            (None, _) => selected,
            (Some(set), Placement::Home) => set.home(),
            (Some(set), Placement::Spread) => set.pick(),
            (Some(set), Placement::Publication(id)) => set.pinned(id),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_installed_set_is_what_was_installed() {
        let topics = UploadTopics::new();
        assert_eq!(topics.installed(), None);
        let set = TopicSet::new(10, &[11, 12]).unwrap();
        topics.install(set.clone());
        assert_eq!(topics.installed(), Some(set));
    }

    #[test]
    fn without_a_set_the_selected_topic_is_used() {
        let topics = UploadTopics::new();
        assert_eq!(topics.choose(Placement::Spread, 7), 7);
        assert_eq!(topics.choose(Placement::Home, 7), 7);
    }

    #[test]
    fn a_publication_id_always_chooses_the_same_topic() {
        let topics = UploadTopics::new();
        topics.install(TopicSet::new(10, &[11, 12]).unwrap());
        // Exactly the id's place in the set, negative ids included.
        for (id, topic) in [
            (0, 10),
            (1, 11),
            (2, 12),
            (3, 10),
            (-1, 12),
            (-2, 11),
            (-3, 10),
        ] {
            for _ in 0..20 {
                assert_eq!(topics.choose(Placement::Publication(id), 99), topic, "{id}");
            }
        }
        // Only a spread upload is pinned.
        assert_eq!(Placement::Spread.pinned_to(5), Placement::Publication(5));
        assert_eq!(Placement::Home.pinned_to(5), Placement::Home);
        assert_eq!(topics.choose(Placement::Home.pinned_to(5), 99), 10);
        // Without a set the selected topic is used, as before.
        assert_eq!(
            UploadTopics::new().choose(Placement::Publication(5), 99),
            99
        );
    }

    #[test]
    fn retiring_a_topic_stops_uploads_going_to_it() {
        let topics = UploadTopics::new();
        // Nothing installed: nothing to retire.
        assert!(!topics.retire(11));
        topics.install(TopicSet::new(10, &[11, 12]).unwrap());
        assert!(topics.retire(11));
        assert!(!topics.retire(11), "already retired");
        assert!(!topics.retire(10), "the home topic holds the headers");
        assert!(!topics.retire(99), "not a topic of the set");
        for _ in 0..200 {
            assert_ne!(topics.choose(Placement::Spread, 99), 11);
        }
        for id in -10..10 {
            assert_ne!(topics.choose(Placement::Publication(id), 99), 11);
        }
        assert_eq!(topics.installed().unwrap().retired(), &[11]);
        // Installing the volume's set again replaces the transport's own record.
        topics.install(TopicSet::new(10, &[11, 12]).unwrap());
        assert!(topics.installed().unwrap().contains(11));
    }

    #[test]
    fn a_set_spreads_but_home_stays_home() {
        let topics = UploadTopics::new();
        topics.install(TopicSet::new(10, &[11, 12]).unwrap());
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..300 {
            seen.insert(topics.choose(Placement::Spread, 99));
            assert_eq!(topics.choose(Placement::Home, 99), 10);
        }
        assert_eq!(seen, [10, 11, 12].into_iter().collect());
    }
}

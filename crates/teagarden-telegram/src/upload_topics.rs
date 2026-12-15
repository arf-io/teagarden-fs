//! Which topic an upload goes to when a volume has several.
//!
//! Each transport holds an optional [`TopicSet`], installed by the CLI with
//! `BlockTransport::set_upload_topics`. Without one a transport uploads to its
//! one selected topic, as it always did. With one, [`Placement::Spread`]
//! uploads pick a topic of the set uniformly at random for each document and
//! [`Placement::Home`] uploads go to the set's home topic. See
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
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn without_a_set_the_selected_topic_is_used() {
        let topics = UploadTopics::new();
        assert_eq!(topics.choose(Placement::Spread, 7), 7);
        assert_eq!(topics.choose(Placement::Home, 7), 7);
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

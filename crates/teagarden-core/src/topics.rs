//! A volume's forum topics: the home topic plus any extra topics.
//!
//! The home topic is `telegram_topic_id`. It is bound into the key hierarchy
//! and the wire seal's password salt, and it holds the volume's headers. Extra
//! topics only hold more documents. See `docs/design/TDD-traffic-shape.md`,
//! "Several topics per volume".

use crate::error::{CoreError, Result};

/// Most extra topics a volume may record.
pub const MAX_EXTRA_TOPICS: usize = 16;

/// Check the canonical form of a list of extra topics: each id above 1
/// (General is never a volume topic), none equal to `home`, strictly
/// ascending (so there is one encoding per set), and at most
/// [`MAX_EXTRA_TOPICS`].
pub fn validate_extra(home: i64, extra: &[i64]) -> Result<()> {
    if extra.len() > MAX_EXTRA_TOPICS {
        return Err(CoreError::Serialization(format!(
            "a volume may have at most {MAX_EXTRA_TOPICS} extra topics"
        )));
    }
    if extra.iter().any(|&id| id <= 1 || id == home) {
        return Err(CoreError::Serialization(
            "extra topics must be real topics other than the home topic".into(),
        ));
    }
    if extra.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(CoreError::Serialization(
            "extra topics must be strictly ascending".into(),
        ));
    }
    Ok(())
}

/// Check a list of retired topics against the extra topics it retires from:
/// strictly ascending (one encoding per set) and each one of `extra`. The home
/// topic is never retired, because it holds the headers and the key
/// derivations are bound to it.
pub fn validate_retired(extra: &[i64], retired: &[i64]) -> Result<()> {
    if retired.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err(CoreError::Serialization(
            "retired topics must be strictly ascending".into(),
        ));
    }
    if retired.iter().any(|topic| !extra.contains(topic)) {
        return Err(CoreError::Serialization(
            "a retired topic must be one of the volume's extra topics".into(),
        ));
    }
    Ok(())
}

/// The canonical list for `extra`: sorted, without duplicates and without `home`.
pub fn canonical_extra(home: i64, extra: impl IntoIterator<Item = i64>) -> Vec<i64> {
    let mut ids: Vec<i64> = extra.into_iter().filter(|&id| id != home).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// The home topic and the extra topics of one volume.
///
/// A topic can be *retired*: it was one of the volume's extra topics, and it is
/// gone from Telegram (a group administrator deleted it). A retired topic stays
/// in the set's declared extras, which a header records and never drops, but a
/// reader or an upload skips it: [`TopicSet::all`], [`TopicSet::extra`],
/// [`TopicSet::len`], [`TopicSet::contains`], [`TopicSet::pinned`] and
/// [`TopicSet::pick`] describe the live topics only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicSet {
    home: i64,
    extra: Vec<i64>,
    retired: Vec<i64>,
}

impl TopicSet {
    /// A set holding only the home topic.
    pub fn home_only(home: i64) -> Self {
        Self {
            home,
            extra: Vec::new(),
            retired: Vec::new(),
        }
    }

    /// A set with the given extra topics, which must be in canonical form.
    pub fn new(home: i64, extra: &[i64]) -> Result<Self> {
        validate_extra(home, extra)?;
        Ok(Self {
            home,
            extra: extra.to_vec(),
            retired: Vec::new(),
        })
    }

    /// A set with the given extra topics, `retired` of which are gone. Both
    /// lists must be in canonical form and `retired` a subset of `extra`.
    pub fn with_retired(home: i64, extra: &[i64], retired: &[i64]) -> Result<Self> {
        validate_extra(home, extra)?;
        validate_retired(extra, retired)?;
        Ok(Self {
            home,
            extra: extra.to_vec(),
            retired: retired.to_vec(),
        })
    }

    /// The same set with `topic` retired. `topic` must be a live extra topic.
    pub fn retiring(&self, topic: i64) -> Result<Self> {
        if !self.extra.contains(&topic) {
            return Err(CoreError::Serialization(format!(
                "topic {topic} is not an extra topic of this volume"
            )));
        }
        let mut retired = self.retired.clone();
        retired.push(topic);
        retired.sort_unstable();
        retired.dedup();
        Self::with_retired(self.home, &self.extra, &retired)
    }

    /// The home topic.
    pub fn home(&self) -> i64 {
        self.home
    }

    /// The live topics other than home, ascending.
    pub fn extra(&self) -> Vec<i64> {
        self.extra
            .iter()
            .copied()
            .filter(|topic| !self.retired.contains(topic))
            .collect()
    }

    /// Every extra topic the volume ever had, retired ones included: what a
    /// header records, and what `volume delete` asks Telegram to delete.
    pub fn declared_extra(&self) -> &[i64] {
        &self.extra
    }

    /// The retired topics, ascending.
    pub fn retired(&self) -> &[i64] {
        &self.retired
    }

    /// Every live topic: home first, then the live extras ascending.
    pub fn all(&self) -> Vec<i64> {
        std::iter::once(self.home).chain(self.extra()).collect()
    }

    /// Number of live topics, home included.
    pub fn len(&self) -> usize {
        1 + self.extra.len() - self.retired.len()
    }

    /// Always false: a set holds at least its home topic.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Whether `topic` is a live topic of the set.
    pub fn contains(&self, topic: i64) -> bool {
        topic == self.home || (self.extra.contains(&topic) && !self.retired.contains(&topic))
    }

    /// The topic a number selects: the `n.rem_euclid(len)`-th of [`Self::all`].
    /// The same number always gives the same topic, so an upload that is sent
    /// again under the same publication id goes to the same topic.
    pub fn pinned(&self, n: i64) -> i64 {
        let index = n.rem_euclid(self.len() as i64) as usize;
        self.all()[index]
    }

    /// One topic of the set, uniformly at random.
    pub fn pick(&self) -> i64 {
        use rand::Rng;
        let index = rand::thread_rng().gen_range(0..self.len());
        self.all()[index]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_form_is_enforced() {
        assert!(validate_extra(10, &[]).is_ok());
        assert!(validate_extra(10, &[11, 12]).is_ok());
        assert!(validate_extra(10, &[12, 11]).is_err(), "not ascending");
        assert!(validate_extra(10, &[11, 11]).is_err(), "duplicate");
        assert!(validate_extra(10, &[10]).is_err(), "home repeated");
        assert!(validate_extra(10, &[1]).is_err(), "General");
        assert!(validate_extra(10, &[0]).is_err());
        assert!(validate_extra(10, &[-5]).is_err());
        let many: Vec<i64> = (100..100 + MAX_EXTRA_TOPICS as i64 + 1).collect();
        assert!(validate_extra(10, &many).is_err(), "too many");
        assert!(validate_extra(10, &many[..MAX_EXTRA_TOPICS]).is_ok());
    }

    #[test]
    fn canonical_extra_sorts_dedupes_and_drops_home() {
        assert_eq!(canonical_extra(10, [14, 12, 10, 14, 11]), vec![11, 12, 14]);
    }

    #[test]
    fn a_number_selects_the_same_topic_every_time() {
        let set = TopicSet::new(10, &[11, 12, 14]).unwrap();
        let all = set.all();
        for n in [
            0i64,
            1,
            2,
            3,
            4,
            7,
            1000,
            i64::MAX,
            -1,
            -2,
            -4,
            -5,
            i64::MIN,
        ] {
            assert_eq!(set.pinned(n), all[n.rem_euclid(4) as usize], "{n}");
            assert_eq!(set.pinned(n), set.pinned(n));
        }
        assert_eq!(set.pinned(-1), 14, "a negative id counts back from the end");
        assert_eq!(TopicSet::home_only(10).pinned(-7), 10);
    }

    #[test]
    fn a_retired_topic_is_declared_but_not_live() {
        let set = TopicSet::with_retired(10, &[11, 12, 14], &[12]).unwrap();
        assert_eq!(set.all(), vec![10, 11, 14]);
        assert_eq!(set.extra(), vec![11, 14]);
        assert_eq!(set.declared_extra(), &[11, 12, 14]);
        assert_eq!(set.retired(), &[12]);
        assert_eq!(set.len(), 3);
        assert!(set.contains(11) && !set.contains(12));
        // Neither a draw nor a pinned number ever reaches the retired topic.
        for _ in 0..300 {
            assert_ne!(set.pick(), 12);
        }
        for n in -20..20 {
            assert_ne!(set.pinned(n), 12, "{n}");
            assert!(set.contains(set.pinned(n)));
        }
        assert_eq!(set.pinned(0), 10);
        assert_eq!(set.pinned(2), 14);
        // The home topic cannot be retired, nor a topic that was never extra.
        assert!(TopicSet::with_retired(10, &[11], &[10]).is_err());
        assert!(TopicSet::with_retired(10, &[11], &[13]).is_err());
        assert!(TopicSet::with_retired(10, &[11, 12], &[12, 11]).is_err());
        // `retiring` adds one, keeping the list canonical, and refuses others.
        let more = set.retiring(11).unwrap();
        assert_eq!(more.retired(), &[11, 12]);
        assert_eq!(more.all(), vec![10, 14]);
        assert_eq!(
            more.retiring(11).unwrap(),
            more,
            "retiring twice is the same"
        );
        assert!(set.retiring(10).is_err());
        assert!(set.retiring(99).is_err());
        // All extras retired leaves the home topic to pick.
        let alone = TopicSet::with_retired(10, &[11], &[11]).unwrap();
        assert_eq!(alone.all(), vec![10]);
        assert_eq!(alone.pick(), 10);
        assert_eq!(alone.pinned(-3), 10);
    }

    #[test]
    fn set_lists_home_first_and_picks_only_members() {
        let set = TopicSet::new(10, &[11, 12]).unwrap();
        assert_eq!(set.all(), vec![10, 11, 12]);
        assert!(set.contains(11) && !set.contains(13));
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..300 {
            let id = set.pick();
            assert!(set.contains(id));
            seen.insert(id);
        }
        assert_eq!(seen.len(), 3, "every topic is picked over many draws");
        assert_eq!(TopicSet::home_only(10).pick(), 10);
    }
}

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

/// The canonical list for `extra`: sorted, without duplicates and without `home`.
pub fn canonical_extra(home: i64, extra: impl IntoIterator<Item = i64>) -> Vec<i64> {
    let mut ids: Vec<i64> = extra.into_iter().filter(|&id| id != home).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// The home topic and the extra topics of one volume.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicSet {
    home: i64,
    extra: Vec<i64>,
}

impl TopicSet {
    /// A set holding only the home topic.
    pub fn home_only(home: i64) -> Self {
        Self {
            home,
            extra: Vec::new(),
        }
    }

    /// A set with the given extra topics, which must be in canonical form.
    pub fn new(home: i64, extra: &[i64]) -> Result<Self> {
        validate_extra(home, extra)?;
        Ok(Self {
            home,
            extra: extra.to_vec(),
        })
    }

    /// The home topic.
    pub fn home(&self) -> i64 {
        self.home
    }

    /// The topics other than home, ascending.
    pub fn extra(&self) -> &[i64] {
        &self.extra
    }

    /// Every topic: home first, then the extras ascending.
    pub fn all(&self) -> Vec<i64> {
        std::iter::once(self.home)
            .chain(self.extra.iter().copied())
            .collect()
    }

    /// Number of topics, home included.
    pub fn len(&self) -> usize {
        1 + self.extra.len()
    }

    /// Always false: a set holds at least its home topic.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// Whether `topic` is in the set.
    pub fn contains(&self, topic: i64) -> bool {
        topic == self.home || self.extra.contains(&topic)
    }

    /// One topic of the set, uniformly at random.
    pub fn pick(&self) -> i64 {
        use rand::Rng;
        let index = rand::thread_rng().gen_range(0..self.len());
        if index == 0 {
            self.home
        } else {
            self.extra[index - 1]
        }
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

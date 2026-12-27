use std::time::Duration;

use crate::{
    client::BlockTransport,
    error::{Result, TelegramError},
    types::{DocumentInfo, TopicDocumentPage},
};

/// One fully enumerated topic batch with a stable upper bound.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TopicPollBatch {
    /// Highest raw message ID observed when this batch began.
    pub high_water_id: i64,
    /// All raw IDs in the batch, ascending so callers can apply them in order.
    pub raw_message_ids: Vec<i64>,
    /// Documents in the batch, ascending by message ID.
    pub documents: Vec<DocumentInfo>,
}

/// Raw messages a pager asks one topic for in one request, the most Telegram
/// returns.
const FETCH: usize = 100;

/// One topic's share of a set read: what was fetched and not yet returned, and
/// where the next request for this topic starts.
struct Lane {
    topic: i64,
    /// Fetched raw ids not yet returned, newest first.
    buffer: std::collections::VecDeque<i64>,
    documents: std::collections::HashMap<i64, DocumentInfo>,
    /// Exclusive offset of this topic's next request: the oldest id it returned.
    offset: Option<i64>,
    /// The topic has no messages older than `offset` (it returned a short page).
    exhausted: bool,
}

/// Page the union of a volume's topics, newest first, with the semantics of
/// [`BlockTransport::list_topic_page`] (`min_message_id` and `max_message_id`
/// exclusive bounds, `offset_id` an exclusive descending cursor).
///
/// Message ids are channel-wide and increasing, so merging the topics by id
/// gives the union's true order, and the top `limit` of the union lie within
/// the top `limit` of each topic. With one topic this is that topic's pages.
///
/// A pager keeps, for each topic, the messages it fetched and has not yet
/// returned, and the offset of that topic's next request. A topic is asked
/// again only when its buffer does not reach down to the page's cutoff (the
/// `limit`-th newest id buffered) and it has more to give; the messages that
/// topic holds below its buffer are all older than its oldest buffered id, so
/// nothing at or above the cutoff can be missing. Without this each page asked
/// every topic for a full page and used about one topic's worth of it. See
/// `docs/design/TDD-traffic-shape.md`, "Several topics per volume".
///
/// The first page of a read (no `offset_id` and no `max_message_id`) of more
/// than one topic is taken in two passes, so that a message that lands in one
/// topic between the reads of two topics is not skipped by a cursor taken from
/// the other. Pass 1 asks every topic for its newest id; M is the largest.
/// Pass 2 reads every topic below the bound M + 1, which is sent as the offset
/// as well as `max_id`: Telegram slices a page by offset and limit first and
/// only then filters by `min_id`/`max_id`, so a bound that is not also the
/// offset would cut a page short when messages arrived in between. Everything
/// with id <= M was assigned before pass 2 began, so pass 2 sees it; whatever
/// is assigned later has id > M.
pub struct SetPager<'a> {
    transport: &'a dyn BlockTransport,
    group_id: i64,
    min_message_id: Option<i64>,
    max_message_id: Option<i64>,
    offset_id: Option<i64>,
    fetch: usize,
    lanes: Vec<Lane>,
    started: bool,
    /// The home topic when the pager tolerates a missing extra topic.
    tolerate_missing_except: Option<i64>,
    /// Topics Telegram said do not exist, which the pager then skipped.
    missing: Vec<i64>,
}

impl<'a> SetPager<'a> {
    /// A pager over `topics` (the home topic first, as [`TopicSet::all`] gives
    /// them). `offset_id` and `max_message_id` are exclusive upper bounds.
    ///
    /// [`TopicSet::all`]: teagarden_core::topics::TopicSet::all
    pub fn new(
        transport: &'a dyn BlockTransport,
        group_id: i64,
        topics: &[i64],
        min_message_id: Option<i64>,
        max_message_id: Option<i64>,
        offset_id: Option<i64>,
    ) -> Result<Self> {
        if topics.is_empty() {
            return Err(TelegramError::Api("a volume has no topics to read".into()));
        }
        Ok(Self {
            transport,
            group_id,
            min_message_id,
            max_message_id,
            offset_id,
            fetch: FETCH,
            lanes: topics
                .iter()
                .map(|&topic| Lane {
                    topic,
                    buffer: Default::default(),
                    documents: Default::default(),
                    offset: None,
                    exhausted: false,
                })
                .collect(),
            started: false,
            tolerate_missing_except: None,
            missing: Vec::new(),
        })
    }

    /// Skip a topic that Telegram says does not exist instead of failing the
    /// read, for every topic except `home`: a volume's extra topics hold only
    /// documents that a computer can lose, while the home topic holds the
    /// headers, and its loss is an error the caller must report. A skipped
    /// topic is listed by [`Self::missing_topics`] so the caller can retire it.
    pub fn tolerating_missing_extras(mut self, home: i64) -> Self {
        self.tolerate_missing_except = Some(home);
        self
    }

    /// The topics a read found missing and skipped (see
    /// [`Self::tolerating_missing_extras`]), in the order they were found.
    pub fn missing_topics(&self) -> &[i64] {
        &self.missing
    }

    /// Whether `error` on `topic` is a missing extra topic this pager skips.
    fn skips(&self, topic: i64, error: &TelegramError) -> bool {
        matches!(error, TelegramError::TopicNotFound(gone) if *gone == topic)
            && self
                .tolerate_missing_except
                .is_some_and(|home| home != topic)
    }

    /// Drop a lane whose topic is gone: nothing more to read from it.
    fn drop_lane(&mut self, index: usize) {
        let lane = &mut self.lanes[index];
        lane.exhausted = true;
        lane.buffer.clear();
        lane.documents.clear();
        let topic = lane.topic;
        if !self.missing.contains(&topic) {
            self.missing.push(topic);
        }
    }

    /// Ask each topic for `fetch` messages per request instead of a full
    /// page; for a read that takes one page only.
    fn fetching(mut self, fetch: usize) -> Self {
        self.fetch = fetch.clamp(1, FETCH);
        self
    }

    /// Fix the read's upper bound and each topic's first offset. For several
    /// topics without a bound this is pass 1.
    async fn start(&mut self) -> Result<()> {
        let mut bound = self.max_message_id;
        if self.offset_id.is_none() && self.max_message_id.is_none() && self.lanes.len() > 1 {
            let mut newest: Option<i64> = None;
            for index in 0..self.lanes.len() {
                let topic = self.lanes[index].topic;
                let page = match self
                    .transport
                    .list_topic_page(self.group_id, topic, self.min_message_id, None, None, 1)
                    .await
                {
                    Ok(page) => page,
                    Err(error) if self.skips(topic, &error) => {
                        self.drop_lane(index);
                        continue;
                    }
                    Err(error) => return Err(error),
                };
                if let Some(&id) = page.raw_message_ids.first() {
                    newest = newest.max(Some(id));
                }
            }
            let Some(newest) = newest else {
                for lane in &mut self.lanes {
                    lane.exhausted = true;
                }
                self.started = true;
                return Ok(());
            };
            bound = Some(
                newest
                    .checked_add(1)
                    .ok_or_else(|| TelegramError::Api("topic message ID overflow".into()))?,
            );
        }
        self.max_message_id = bound;
        // Both bounds are exclusive and descending, so the lower one is the offset.
        let offset = match (self.offset_id, bound) {
            (Some(offset), Some(bound)) => Some(offset.min(bound)),
            (offset, bound) => offset.or(bound),
        };
        for lane in &mut self.lanes {
            lane.offset = offset;
        }
        self.started = true;
        Ok(())
    }

    /// Ask topic `index` for its next `fetch` messages.
    async fn refill(&mut self, index: usize) -> Result<()> {
        let lane = &self.lanes[index];
        let topic = lane.topic;
        let page = match self
            .transport
            .list_topic_page(
                self.group_id,
                topic,
                self.min_message_id,
                self.max_message_id,
                lane.offset,
                self.fetch,
            )
            .await
        {
            Ok(page) => page,
            Err(error) if self.skips(topic, &error) => {
                self.drop_lane(index);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        if page.raw_message_ids.is_empty() && !page.exhausted {
            return Err(TelegramError::Api(
                "topic pagination returned an empty nonterminal page".into(),
            ));
        }
        let lane = &mut self.lanes[index];
        if let Some(&oldest) = page.raw_message_ids.last() {
            if lane.offset.is_some_and(|offset| oldest >= offset) {
                return Err(TelegramError::Api(
                    "topic pagination did not advance its raw-message cursor".into(),
                ));
            }
            lane.offset = Some(oldest);
        }
        lane.exhausted = page.exhausted;
        lane.buffer.extend(page.raw_message_ids);
        for document in page.documents {
            lane.documents.insert(document.message_id, document);
        }
        Ok(())
    }

    /// The `limit`-th newest id buffered across the topics, if that many are.
    fn cutoff(&self, limit: usize) -> Option<i64> {
        let mut buffered: Vec<i64> = self
            .lanes
            .iter()
            .flat_map(|lane| lane.buffer.iter().copied())
            .collect();
        if buffered.len() < limit {
            return None;
        }
        buffered.sort_unstable_by_key(|id| std::cmp::Reverse(*id));
        buffered.get(limit - 1).copied()
    }

    /// The next page of the union: up to `limit` raw ids newest first, the
    /// documents among them, and whether nothing older remains.
    pub async fn next_page(&mut self, limit: usize) -> Result<TopicDocumentPage> {
        let limit = limit.min(FETCH);
        if limit == 0 {
            return Ok(TopicDocumentPage {
                documents: Vec::new(),
                raw_message_ids: Vec::new(),
                exhausted: true,
            });
        }
        if !self.started {
            self.start().await?;
        }
        loop {
            let cutoff = self.cutoff(limit);
            let stale: Vec<usize> = self
                .lanes
                .iter()
                .enumerate()
                .filter(|(_, lane)| {
                    !lane.exhausted
                        && match (lane.buffer.back(), cutoff) {
                            (Some(&oldest), Some(cutoff)) => oldest > cutoff,
                            _ => true,
                        }
                })
                .map(|(index, _)| index)
                .collect();
            if stale.is_empty() {
                break;
            }
            for index in stale {
                self.refill(index).await?;
            }
        }
        let cutoff = self.cutoff(limit);
        let mut raw = Vec::new();
        let mut documents = Vec::new();
        for lane in &mut self.lanes {
            while lane
                .buffer
                .front()
                .is_some_and(|&id| cutoff.is_none_or(|cutoff| id >= cutoff))
            {
                let id = lane.buffer.pop_front().expect("front was just seen");
                raw.push(id);
                if let Some(document) = lane.documents.remove(&id) {
                    documents.push(document);
                }
            }
        }
        raw.sort_unstable_by_key(|id| std::cmp::Reverse(*id));
        documents.sort_unstable_by_key(|document| std::cmp::Reverse(document.message_id));
        let exhausted = self
            .lanes
            .iter()
            .all(|lane| lane.exhausted && lane.buffer.is_empty());
        Ok(TopicDocumentPage {
            documents,
            raw_message_ids: raw,
            exhausted,
        })
    }
}

/// One page of the union of `topics`: [`SetPager`] asked once, for a read
/// that continues from a cursor (`offset_id`) or takes a single page.
pub async fn list_set_page(
    transport: &dyn BlockTransport,
    group_id: i64,
    topics: &[i64],
    min_message_id: Option<i64>,
    max_message_id: Option<i64>,
    offset_id: Option<i64>,
    limit: usize,
) -> Result<TopicDocumentPage> {
    SetPager::new(
        transport,
        group_id,
        topics,
        min_message_id,
        max_message_id,
        offset_id,
    )?
    .fetching(limit)
    .next_page(limit)
    .await
}

/// [`collect_set_batch`] for a volume with one topic.
pub async fn collect_topic_batch(
    transport: &dyn BlockTransport,
    group_id: i64,
    topic_id: i64,
    after_message_id: i64,
    page_size: usize,
) -> Result<TopicPollBatch> {
    collect_set_batch(
        transport,
        group_id,
        &[topic_id],
        after_message_id,
        page_size,
    )
    .await
}

/// Enumerate all raw messages of the `topics` newer than `after_message_id`
/// through one fixed high-water mark. The API pages newest-first; this returns
/// oldest-first. With several topics the high-water mark is the newest id of
/// any of them, observed before any topic is read to it (see
/// [`list_set_page`]), so one cursor covers the whole set.
pub async fn collect_set_batch(
    transport: &dyn BlockTransport,
    group_id: i64,
    topics: &[i64],
    after_message_id: i64,
    page_size: usize,
) -> Result<TopicPollBatch> {
    let pager = SetPager::new(
        transport,
        group_id,
        topics,
        Some(after_message_id),
        None,
        None,
    )?;
    Ok(collect_with_pager(pager, after_message_id, page_size)
        .await?
        .0)
}

/// [`collect_set_batch`] that skips an extra topic Telegram says does not
/// exist (every topic but `home`; the home topic's loss is still an error) and
/// returns the topics it skipped, so the watcher can retire them and stop
/// asking.
pub async fn collect_set_batch_skipping_missing(
    transport: &dyn BlockTransport,
    group_id: i64,
    topics: &[i64],
    home: i64,
    after_message_id: i64,
    page_size: usize,
) -> Result<(TopicPollBatch, Vec<i64>)> {
    let pager = SetPager::new(
        transport,
        group_id,
        topics,
        Some(after_message_id),
        None,
        None,
    )?
    .tolerating_missing_extras(home);
    collect_with_pager(pager, after_message_id, page_size).await
}

async fn collect_with_pager(
    mut pager: SetPager<'_>,
    after_message_id: i64,
    page_size: usize,
) -> Result<(TopicPollBatch, Vec<i64>)> {
    let limit = page_size.clamp(1, 100);
    let mut page = pager.next_page(limit).await?;
    let Some(high_water_id) = page.raw_message_ids.first().copied() else {
        return Ok((
            TopicPollBatch {
                high_water_id: after_message_id,
                raw_message_ids: Vec::new(),
                documents: Vec::new(),
            },
            pager.missing_topics().to_vec(),
        ));
    };
    if high_water_id <= after_message_id {
        return Ok((
            TopicPollBatch {
                high_water_id: after_message_id,
                raw_message_ids: Vec::new(),
                documents: Vec::new(),
            },
            pager.missing_topics().to_vec(),
        ));
    }
    let mut raw_desc = Vec::new();
    let mut documents_desc = Vec::new();
    loop {
        raw_desc.extend(page.raw_message_ids);
        documents_desc.extend(page.documents);
        if page.exhausted {
            break;
        }
        page = pager.next_page(limit).await?;
        if page.raw_message_ids.is_empty() && !page.exhausted {
            return Err(TelegramError::Api(
                "topic pagination returned an empty nonterminal page".into(),
            ));
        }
    }
    raw_desc.sort_unstable();
    documents_desc.sort_by_key(|document| document.message_id);
    Ok((
        TopicPollBatch {
            high_water_id,
            raw_message_ids: raw_desc,
            documents: documents_desc,
        },
        pager.missing_topics().to_vec(),
    ))
}

/// Shortest wait before a watcher re-reads its topic with no push.
pub const RESYNC_MIN: Duration = Duration::from_secs(3 * 60);
/// Longest wait before a watcher re-reads its topic with no push.
pub const RESYNC_MAX: Duration = Duration::from_secs(9 * 60);
/// Shortest pause between a push and the read it causes.
pub const SETTLE_MIN: Duration = Duration::from_millis(500);
/// Longest pause between a push and the read it causes.
pub const SETTLE_MAX: Duration = Duration::from_millis(3000);

/// How long a watcher waits for a push before re-reading its topic anyway:
/// drawn afresh each time between [`RESYNC_MIN`] and [`RESYNC_MAX`]. The
/// re-read covers pushes a session missed; it is not the way changes arrive.
pub fn resync_delay() -> Duration {
    random_between(RESYNC_MIN, RESYNC_MAX)
}

/// Shortest wait before re-reading after a re-read found documents no push
/// announced.
pub const SHORT_RESYNC_MIN: Duration = Duration::from_secs(30);
/// Longest wait before re-reading after a re-read found documents no push
/// announced.
pub const SHORT_RESYNC_MAX: Duration = Duration::from_secs(90);

/// The wait after a re-read that found documents no push announced: pushes
/// may not be arriving, so re-read sooner until a re-read finds nothing new.
pub fn short_resync_delay() -> Duration {
    random_between(SHORT_RESYNC_MIN, SHORT_RESYNC_MAX)
}

/// The pause after a push before reading the topic, so the several documents
/// of one save are read together rather than one request per push.
pub fn settle_delay() -> Duration {
    random_between(SETTLE_MIN, SETTLE_MAX)
}

fn random_between(low: Duration, high: Duration) -> Duration {
    use rand::Rng;
    let span = high.saturating_sub(low).as_millis() as u64;
    low + Duration::from_millis(rand::thread_rng().gen_range(0..=span))
}

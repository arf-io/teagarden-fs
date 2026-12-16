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

/// Page the union of a volume's topics, newest first, with the semantics of
/// [`BlockTransport::list_topic_page`] (`min_message_id` and `max_message_id`
/// exclusive bounds, `offset_id` an exclusive descending cursor).
///
/// Message ids are channel-wide and increasing, so merging each topic's page by
/// id gives the union's true order, and the top `limit` of the union lie within
/// the top `limit` of each topic. With one topic this is the single call.
///
/// The first page of a read (no `offset_id` and no `max_message_id`) is taken in
/// two passes, so that a message that lands in one topic between the reads of
/// two topics is not skipped by a cursor taken from the other. Pass 1 asks every
/// topic for its newest id; M is the largest. Pass 2 reads every topic with
/// the exclusive bound M + 1. Everything with id <= M was assigned before pass 2
/// began, so pass 2 sees it; whatever is assigned later has id > M. Later pages
/// lie below an id already seen, so they need no second pass. See
/// `docs/design/TDD-traffic-shape.md`, "Several topics per volume".
pub async fn list_set_page(
    transport: &dyn BlockTransport,
    group_id: i64,
    topics: &[i64],
    min_message_id: Option<i64>,
    max_message_id: Option<i64>,
    offset_id: Option<i64>,
    limit: usize,
) -> Result<TopicDocumentPage> {
    let [first, rest @ ..] = topics else {
        return Err(TelegramError::Api("a volume has no topics to read".into()));
    };
    if rest.is_empty() {
        return transport
            .list_topic_page(
                group_id,
                *first,
                min_message_id,
                max_message_id,
                offset_id,
                limit,
            )
            .await;
    }
    let limit = limit.min(100);
    if limit == 0 {
        return Ok(TopicDocumentPage {
            documents: Vec::new(),
            raw_message_ids: Vec::new(),
            exhausted: true,
        });
    }
    let mut bound = max_message_id;
    // Telegram slices a page by offset_id and limit first; min_id and max_id
    // only filter that slice. Pass 2's bound is therefore also its offset.
    let mut offset_id = offset_id;
    if offset_id.is_none() && max_message_id.is_none() {
        let mut newest: Option<i64> = None;
        for &topic in topics {
            let page = transport
                .list_topic_page(group_id, topic, min_message_id, None, None, 1)
                .await?;
            if let Some(&id) = page.raw_message_ids.first() {
                newest = newest.max(Some(id));
            }
        }
        let Some(newest) = newest else {
            return Ok(TopicDocumentPage {
                documents: Vec::new(),
                raw_message_ids: Vec::new(),
                exhausted: true,
            });
        };
        bound = Some(
            newest
                .checked_add(1)
                .ok_or_else(|| TelegramError::Api("topic message ID overflow".into()))?,
        );
        offset_id = bound;
    }
    let mut raw = Vec::new();
    let mut documents = Vec::new();
    let mut every_topic_exhausted = true;
    for &topic in topics {
        let page = transport
            .list_topic_page(group_id, topic, min_message_id, bound, offset_id, limit)
            .await?;
        every_topic_exhausted &= page.exhausted;
        raw.extend(page.raw_message_ids);
        documents.extend(page.documents);
    }
    raw.sort_unstable_by_key(|id| std::cmp::Reverse(*id));
    raw.dedup();
    let overflow = raw.len() > limit;
    raw.truncate(limit);
    let cutoff = raw.last().copied();
    documents.sort_unstable_by_key(|document| std::cmp::Reverse(document.message_id));
    documents.dedup_by_key(|document| document.message_id);
    documents.retain(|document| cutoff.is_some_and(|cutoff| document.message_id >= cutoff));
    Ok(TopicDocumentPage {
        documents,
        raw_message_ids: raw,
        exhausted: every_topic_exhausted && !overflow,
    })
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
    let limit = page_size.clamp(1, 100);
    let first = list_set_page(
        transport,
        group_id,
        topics,
        Some(after_message_id),
        None,
        None,
        limit,
    )
    .await?;
    let Some(high_water_id) = first.raw_message_ids.first().copied() else {
        return Ok(TopicPollBatch {
            high_water_id: after_message_id,
            raw_message_ids: Vec::new(),
            documents: Vec::new(),
        });
    };
    if high_water_id <= after_message_id {
        return Ok(TopicPollBatch {
            high_water_id: after_message_id,
            raw_message_ids: Vec::new(),
            documents: Vec::new(),
        });
    }
    let exclusive_max = high_water_id
        .checked_add(1)
        .ok_or_else(|| TelegramError::Api("topic message ID overflow".into()))?;
    let mut offset = None;
    let mut raw_desc = Vec::new();
    let mut documents_desc = Vec::new();
    loop {
        let page = if offset.is_none() {
            first.clone()
        } else {
            list_set_page(
                transport,
                group_id,
                topics,
                Some(after_message_id),
                Some(exclusive_max),
                offset,
                limit,
            )
            .await?
        };
        if page.raw_message_ids.is_empty() && !page.exhausted {
            return Err(TelegramError::Api(
                "topic pagination returned an empty nonterminal page".into(),
            ));
        }
        offset = page.raw_message_ids.last().copied();
        raw_desc.extend(page.raw_message_ids);
        documents_desc.extend(page.documents);
        if page.exhausted {
            break;
        }
        if offset.is_none() {
            return Err(TelegramError::Api(
                "topic pagination did not advance its raw-message cursor".into(),
            ));
        }
    }
    raw_desc.sort_unstable();
    documents_desc.sort_by_key(|document| document.message_id);
    Ok(TopicPollBatch {
        high_water_id,
        raw_message_ids: raw_desc,
        documents: documents_desc,
    })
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

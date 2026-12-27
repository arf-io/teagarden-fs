//! A volume with several topics: where uploads go, and how reads of the union
//! behave. Everything runs against `MockTransport`; nothing here touches Telegram.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use teagarden_core::topics::TopicSet;
use teagarden_core::wire::WireKeys;
use teagarden_telegram::client::{BlockTransport, ForumAdmin};
use teagarden_telegram::mock::MockTransport;
use teagarden_telegram::topic_poller::{collect_set_batch, list_set_page, SetPager};
use teagarden_telegram::topic_watch::TopicWake;

const GROUP: i64 = -100;

fn sealed_mock() -> MockTransport {
    let mock = MockTransport::new();
    mock.install_wire_keys(WireKeys::new(
        Some([1; 32]),
        Some([2; 32]),
        None,
        Some([3; 32]),
    ))
    .unwrap();
    mock
}

fn topics_of(mock: &MockTransport, ids: &[i64]) -> BTreeMap<i64, usize> {
    let mut counts = BTreeMap::new();
    for id in ids {
        *counts
            .entry(mock.upload_topic_of(*id).expect("topic recorded"))
            .or_default() += 1;
    }
    counts
}

#[tokio::test]
async fn uploads_spread_over_every_topic_and_stay_inside_the_set() {
    let mock = sealed_mock();
    mock.select_topic(GROUP, 1, 10).unwrap();
    mock.set_upload_topics(TopicSet::new(10, &[11, 12, 13]).unwrap())
        .unwrap();
    let mut ids = Vec::new();
    for i in 0..120u32 {
        let id = match i % 3 {
            0 => {
                mock.upload_file_object(&[i as u8; 64], "x")
                    .await
                    .unwrap()
                    .message_id
            }
            1 => {
                mock.upload_block(&[i as u8; 64], "x")
                    .await
                    .unwrap()
                    .message_id
            }
            _ => mock.sync_metadata(&[i as u8; 64]).await.unwrap(),
        };
        ids.push(id);
    }
    let counts = topics_of(&mock, &ids);
    assert_eq!(
        counts.keys().copied().collect::<Vec<_>>(),
        vec![10, 11, 12, 13],
        "every topic receives uploads and none goes outside the set: {counts:?}"
    );
    // Uniform enough that no topic is starved: 120 draws over 4 topics.
    assert!(counts.values().all(|n| *n >= 10), "{counts:?}");
}

/// A streamed upload has a durable publication id, resent unchanged by an
/// upload resumed after a crash. Its topic is a function of that id, so the
/// resumed send meets the document Telegram may already hold.
#[tokio::test]
async fn a_streamed_upload_goes_to_the_topic_its_publication_id_selects() {
    use teagarden_telegram::transfer::SliceSource;
    let mock = sealed_mock();
    mock.select_topic(GROUP, 1, 10).unwrap();
    let set = TopicSet::new(10, &[11, 12, 13]).unwrap();
    mock.set_upload_topics(set.clone()).unwrap();
    let mut seen = BTreeSet::new();
    for publication in [
        -7i64,
        -4,
        -1,
        0,
        1,
        2,
        3,
        4,
        5,
        1_000_003,
        i64::MIN,
        i64::MAX,
    ] {
        let body = [publication as u8; 40];
        let mut source = SliceSource::with_ids(&body, 5_000 + publication % 100, publication);
        let result = mock
            .upload_file_source(&mut source, "x", Duration::from_secs(5))
            .await
            .unwrap();
        let topic = mock.upload_topic_of(result.message_id).unwrap();
        assert_eq!(
            topic,
            set.all()[publication.rem_euclid(4) as usize],
            "{publication}"
        );
        seen.insert(topic);
    }
    assert_eq!(seen.len(), 4, "different ids still reach every topic");
}

#[tokio::test]
async fn home_uploads_always_land_in_the_home_topic() {
    let mock = sealed_mock();
    mock.select_topic(GROUP, 1, 10).unwrap();
    mock.set_upload_topics(TopicSet::new(10, &[11, 12, 13]).unwrap())
        .unwrap();
    let mut ids = Vec::new();
    for _ in 0..60 {
        ids.push(mock.upload_home(b"header", "h").await.unwrap().message_id);
    }
    assert_eq!(topics_of(&mock, &ids), BTreeMap::from([(10, 60)]));
}

#[tokio::test]
async fn without_a_set_uploads_go_to_the_selected_topic_as_before() {
    let mock = sealed_mock();
    mock.select_topic(GROUP, 1, 77).unwrap();
    let mut ids = Vec::new();
    for _ in 0..20 {
        ids.push(
            mock.upload_file_object(b"file", "f")
                .await
                .unwrap()
                .message_id,
        );
        ids.push(mock.upload_home(b"head", "h").await.unwrap().message_id);
    }
    assert_eq!(topics_of(&mock, &ids), BTreeMap::from([(77, 40)]));
}

#[tokio::test]
async fn reading_topics_does_not_move_the_upload_topic() {
    let mock = MockTransport::new_unbound();
    // An unbound session is bound by its first read.
    mock.list_topic_page(GROUP, 10, None, None, None, 1)
        .await
        .unwrap();
    assert_eq!(mock.channel_ref().map(|(_, _, t)| t), Some(10));
    // Later reads of other topics of the group leave it alone.
    for topic in [11, 12, 13, 12] {
        mock.list_topic_page(GROUP, topic, None, None, None, 1)
            .await
            .unwrap();
    }
    assert_eq!(mock.channel_ref().map(|(_, _, t)| t), Some(10));
}

fn put(mock: &MockTransport, id: i64, topic: i64) {
    mock.put_document(id, GROUP, topic, "d", vec![id as u8]);
}

#[tokio::test]
async fn merged_pages_cover_the_union_once_in_descending_order() {
    let mock = MockTransport::new();
    let topics = [10, 11, 12];
    for id in 1..=97i64 {
        put(&mock, id, topics[(id as usize * 7 + id as usize / 3) % 3]);
    }
    for limit in [1usize, 5, 40, 100] {
        let mut seen = Vec::new();
        let mut cursor = None;
        loop {
            let page = list_set_page(&mock, GROUP, &topics, None, None, cursor, limit)
                .await
                .unwrap();
            assert!(page.raw_message_ids.len() <= limit);
            assert_eq!(
                page.documents
                    .iter()
                    .map(|d| d.message_id)
                    .collect::<Vec<_>>(),
                page.raw_message_ids,
                "every message here is a document"
            );
            for document in &page.documents {
                assert!(topics.contains(&document.topic_id));
            }
            cursor = page.raw_message_ids.last().copied();
            seen.extend(page.raw_message_ids);
            if page.exhausted {
                break;
            }
        }
        assert_eq!(seen, (1..=97).rev().collect::<Vec<_>>(), "limit {limit}");
    }
}

#[tokio::test]
async fn a_batch_reads_every_topic_ascending_through_one_high_water() {
    let mock = MockTransport::new();
    for id in 1..=300i64 {
        put(&mock, id, [10, 11, 12][(id % 3) as usize]);
    }
    let batch = collect_set_batch(&mock, GROUP, &[10, 11, 12], 100, 100)
        .await
        .unwrap();
    assert_eq!(batch.high_water_id, 300);
    assert_eq!(
        batch.raw_message_ids,
        (101..=300).collect::<Vec<_>>(),
        "exactly the new messages, ascending, with none repeated"
    );
    let again = collect_set_batch(&mock, GROUP, &[10, 11, 12], 300, 100)
        .await
        .unwrap();
    assert!(again.raw_message_ids.is_empty());
    assert_eq!(again.high_water_id, 300);
}

/// Topic B is read (newest 480), then topic A (newest 500), and message 490
/// lands in B in between. One cursor set to 500 would skip it for good.
#[tokio::test]
async fn a_message_landing_between_two_topic_reads_is_not_skipped() {
    let mock = Arc::new(MockTransport::new());
    put(&mock, 470, 11);
    put(&mock, 480, 11);
    put(&mock, 500, 10);
    // The batch's first request is B's newest-id probe; 490 lands right after it.
    let injected = mock.clone();
    mock.after_topic_page_request(1, move || put(&injected, 490, 11));
    let batch = collect_set_batch(mock.as_ref(), GROUP, &[11, 10], 400, 100)
        .await
        .unwrap();
    assert_eq!(batch.high_water_id, 500);
    assert_eq!(batch.raw_message_ids, vec![470, 480, 490, 500]);
    let cursor = batch.high_water_id;
    // Nothing is left behind the cursor: the next read finds only later messages.
    put(&mock, 510, 10);
    let next = collect_set_batch(mock.as_ref(), GROUP, &[11, 10], cursor, 100)
        .await
        .unwrap();
    assert_eq!(next.raw_message_ids, vec![510]);
}

/// The same race on the mount-time scan, which pages newest first and takes its
/// cursor from the first page.
#[tokio::test]
async fn the_newest_first_scan_does_not_skip_a_message_landing_during_its_first_page() {
    let mock = Arc::new(MockTransport::new());
    put(&mock, 480, 11);
    put(&mock, 500, 10);
    let injected = mock.clone();
    mock.after_topic_page_request(1, move || put(&injected, 490, 11));
    let page = list_set_page(&*mock, GROUP, &[11, 10], None, None, None, 100)
        .await
        .unwrap();
    assert_eq!(page.raw_message_ids, vec![500, 490, 480]);
    assert!(page.exhausted);
}

fn missing(read: &[i64], expected: std::ops::RangeInclusive<i64>) -> Vec<i64> {
    expected.filter(|id| !read.contains(id)).collect()
}

/// Telegram slices a page by `offset_id` and `limit` and only then applies
/// `min_id`/`max_id` (core.telegram.org/api/offsets, "Additional filtering";
/// the mock pages that way). 150 messages wait in the home topic and none in
/// the extra, and one more lands in home between pass 1 and pass 2. Pass 2's
/// bound alone would slice off the newest 100 of home, which is now 151..=52,
/// and then filter 151 away, leaving 99 and a topic marked exhausted. The
/// bound must also be the offset.
#[tokio::test]
async fn a_batch_with_a_backlog_and_one_arrival_between_the_passes_loses_nothing() {
    let mock = Arc::new(MockTransport::new());
    for id in 1..=150 {
        put(&mock, id, 10);
    }
    let injected = mock.clone();
    // Requests 1 and 2 are pass 1 (one probe per topic); 151 lands after them.
    mock.after_topic_page_request(2, move || put(&injected, 151, 10));
    let batch = collect_set_batch(mock.as_ref(), GROUP, &[10, 11], 0, 100)
        .await
        .unwrap();
    let next = collect_set_batch(mock.as_ref(), GROUP, &[10, 11], batch.high_water_id, 100)
        .await
        .unwrap();
    let mut read = batch.raw_message_ids.clone();
    read.extend(&next.raw_message_ids);
    assert_eq!(missing(&read, 1..=151), Vec::<i64>::new());
    assert_eq!(batch.raw_message_ids, (1..=150).collect::<Vec<_>>());
    assert_eq!(next.raw_message_ids, vec![151]);
}

/// A member without keys can post into the topic. A flood of their messages
/// must not hide a legitimate document that sits just below it, nor make the
/// cursor skip it.
#[tokio::test]
async fn a_flood_of_foreign_messages_does_not_hide_a_document_below_it() {
    let mock = Arc::new(MockTransport::new());
    put(&mock, 1001, 10); // legitimate, home
    put(&mock, 1002, 11); // legitimate, extra
    for id in 1003..=1102 {
        put(&mock, id, 10); // junk from a member
    }
    let injected = mock.clone();
    mock.after_topic_page_request(2, move || put(&injected, 1103, 10));
    let batch = collect_set_batch(mock.as_ref(), GROUP, &[10, 11], 1000, 100)
        .await
        .unwrap();
    let next = collect_set_batch(mock.as_ref(), GROUP, &[10, 11], batch.high_water_id, 100)
        .await
        .unwrap();
    let mut read = batch.raw_message_ids.clone();
    read.extend(&next.raw_message_ids);
    assert_eq!(missing(&read, 1001..=1103), Vec::<i64>::new());
}

/// The mount-time scan pages newest first with a cursor and takes its high
/// water from the first page. The same arrival must not make it skip history.
#[tokio::test]
async fn the_scan_of_a_deep_history_with_one_arrival_between_the_passes_skips_nothing() {
    let mock = Arc::new(MockTransport::new());
    for id in 1..=250 {
        put(&mock, id, 10);
    }
    let injected = mock.clone();
    // Three topics: requests 1 to 3 are pass 1.
    mock.after_topic_page_request(3, move || put(&injected, 251, 10));
    let mut cursor = None;
    let mut seen = Vec::new();
    loop {
        let page = list_set_page(&*mock, GROUP, &[10, 11, 12], None, None, cursor, 100)
            .await
            .unwrap();
        if page.raw_message_ids.is_empty() {
            break;
        }
        cursor = page.raw_message_ids.last().copied();
        seen.extend(page.raw_message_ids);
        if page.exhausted {
            break;
        }
    }
    assert_eq!(seen, (1..=250).rev().collect::<Vec<_>>());
}

/// The same arrival with one topic takes no second pass and loses nothing.
#[tokio::test]
async fn a_single_topic_batch_with_the_same_arrival_loses_nothing() {
    let mock = Arc::new(MockTransport::new());
    for id in 1..=150 {
        put(&mock, id, 10);
    }
    let injected = mock.clone();
    mock.after_topic_page_request(1, move || put(&injected, 151, 10));
    let batch = collect_set_batch(mock.as_ref(), GROUP, &[10], 0, 100)
        .await
        .unwrap();
    let next = collect_set_batch(mock.as_ref(), GROUP, &[10], batch.high_water_id, 100)
        .await
        .unwrap();
    let mut read = batch.raw_message_ids.clone();
    read.extend(&next.raw_message_ids);
    assert_eq!(missing(&read, 1..=151), Vec::<i64>::new());
}

/// Every message of `pager`, newest first, with the page sizes it was cut into.
async fn drain(pager: &mut SetPager<'_>, limit: usize) -> (Vec<i64>, Vec<usize>) {
    let mut seen = Vec::new();
    let mut sizes = Vec::new();
    loop {
        let page = pager.next_page(limit).await.unwrap();
        assert!(page.raw_message_ids.len() <= limit);
        assert!(
            !page.raw_message_ids.is_empty() || page.exhausted,
            "an empty page ends the read"
        );
        assert_eq!(
            page.documents
                .iter()
                .map(|document| document.message_id)
                .collect::<Vec<_>>(),
            page.raw_message_ids,
            "every message here is a document"
        );
        sizes.push(page.raw_message_ids.len());
        seen.extend(page.raw_message_ids);
        if page.exhausted {
            return (seen, sizes);
        }
    }
}

/// A scan of 3000 messages over four topics used to ask every topic for a full
/// page at every page and take a quarter of each: 124 requests. Each topic is
/// now asked again only when its buffer no longer reaches the page's cutoff, so
/// the cost is close to one request per hundred messages, plus the first
/// page's probe of each topic.
#[tokio::test]
async fn a_scan_of_four_topics_costs_about_a_request_per_hundred_messages() {
    let mock = MockTransport::new();
    let topics = [10i64, 11, 12, 13];
    for id in 1..=3000i64 {
        put(&mock, id, topics[(id as usize * 7919) % topics.len()]);
    }
    let before = mock.topic_page_requests();
    let mut pager = SetPager::new(&mock, GROUP, &topics, None, None, None).unwrap();
    let (seen, _) = drain(&mut pager, 100).await;
    let requests = mock.topic_page_requests() - before;
    eprintln!("3000 messages over 4 topics: {requests} getReplies requests");
    assert_eq!(seen, (1..=3000).rev().collect::<Vec<_>>());
    assert!(
        requests <= 40,
        "{requests} getReplies requests for 3000 messages"
    );
}

/// Messages spread unevenly: one topic holds most, one a few, one none. Every
/// page size reads the union once, in order, with each page full until the last.
#[tokio::test]
async fn a_pager_reads_skewed_topics_once_in_order_at_every_page_size() {
    let mock = MockTransport::new();
    let topics = [10i64, 11, 12, 13];
    let mut state = 12345u64;
    for id in 1..=517i64 {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        let topic = match (state >> 33) % 20 {
            0..=13 => topics[0],
            14..=17 => topics[1],
            _ => topics[2],
        };
        put(&mock, id, topic);
    }
    for limit in [1usize, 7, 40, 99, 100] {
        let mut pager = SetPager::new(&mock, GROUP, &topics, None, None, None).unwrap();
        let (seen, sizes) = drain(&mut pager, limit).await;
        assert_eq!(seen, (1..=517).rev().collect::<Vec<_>>(), "limit {limit}");
        let (last, full) = sizes.split_last().unwrap();
        assert!(
            full.iter().all(|size| *size == limit),
            "limit {limit}: {sizes:?}"
        );
        assert!(*last <= limit);
    }
}

/// The two-pass first page and the pager: a message lands between the passes
/// of a scan, and the pager's later pages (taken from buffers, not from a
/// cursor) still skip nothing.
#[tokio::test]
async fn a_pager_scan_with_an_arrival_between_the_passes_skips_nothing() {
    let mock = Arc::new(MockTransport::new());
    for id in 1..=250 {
        put(&mock, id, [10, 11, 12][id as usize % 3 / 2]);
    }
    let injected = mock.clone();
    mock.after_topic_page_request(3, move || put(&injected, 251, 10));
    let mut pager = SetPager::new(mock.as_ref(), GROUP, &[10, 11, 12], None, None, None).unwrap();
    let (seen, _) = drain(&mut pager, 100).await;
    assert_eq!(seen, (1..=250).rev().collect::<Vec<_>>());
}

/// The mock models what Telegram does with a deleted topic: its messages go,
/// reads of it fail, and deleting it again fails the same way.
#[tokio::test]
async fn a_deleted_topic_loses_its_messages_and_refuses_reads_and_a_second_deletion() {
    use teagarden_telegram::error::TelegramError;
    let mock = MockTransport::new();
    for id in 1..=20 {
        put(&mock, id, if id % 2 == 0 { 10 } else { 11 });
    }
    mock.delete_topic(GROUP, 0, 11).await.unwrap();
    assert!(mock.topic_deleted(11) && !mock.topic_deleted(10));
    assert!(matches!(
        mock.list_topic_page(GROUP, 11, None, None, None, 100).await,
        Err(TelegramError::TopicNotFound(11))
    ));
    assert!(matches!(
        mock.delete_topic(GROUP, 0, 11).await,
        Err(TelegramError::TopicNotFound(11))
    ));
    // The union read fails as a whole, and the other topic is untouched.
    assert!(matches!(
        list_set_page(&mock, GROUP, &[10, 11], None, None, None, 100).await,
        Err(TelegramError::TopicNotFound(11))
    ));
    let page = mock
        .list_topic_page(GROUP, 10, None, None, None, 100)
        .await
        .unwrap();
    assert_eq!(page.raw_message_ids.len(), 10);
}

#[tokio::test(start_paused = true)]
async fn a_push_in_any_topic_of_the_set_wakes_the_watcher() {
    let mock = MockTransport::new();
    let wake: TopicWake = mock.topic_wake().unwrap();
    let topics = [10, 11, 12];
    let watch = wake.watch_set(GROUP, &topics);
    // Nothing yet: the wait does not return.
    assert!(
        tokio::time::timeout(Duration::from_millis(50), watch.notified())
            .await
            .is_err()
    );
    for topic in topics {
        mock.push_topic_message(GROUP, topic);
        tokio::time::timeout(Duration::from_millis(50), watch.notified())
            .await
            .unwrap_or_else(|_| panic!("a push in topic {topic} did not wake the watcher"));
    }
    // A topic outside the set does not wake it, and a push that lands while
    // nobody waits is kept.
    mock.push_topic_message(GROUP, 99);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), watch.notified())
            .await
            .is_err()
    );
    mock.push_topic_message(GROUP, 12);
    tokio::time::timeout(Duration::from_millis(50), watch.notified())
        .await
        .expect("a push delivered before the wait is kept");
    // Two pushes in different topics are both kept.
    mock.push_topic_message(GROUP, 10);
    mock.push_topic_message(GROUP, 11);
    let mut woke = BTreeSet::new();
    for _ in 0..2 {
        tokio::time::timeout(Duration::from_millis(50), watch.notified())
            .await
            .expect("both pushes are kept");
        woke.insert(woke.len());
    }
    assert_eq!(woke.len(), 2);
}

/// A pager over a set with a topic an administrator deleted: it skips the
/// topic, reads the rest once in order, and reports which topic it skipped.
#[tokio::test]
async fn a_pager_skips_a_missing_extra_topic_and_reports_it() {
    let mock = MockTransport::new();
    for id in 1..=60 {
        put(&mock, id, [10, 11, 12][id as usize % 3]);
    }
    mock.delete_topic(GROUP, 0, 11).await.unwrap();
    let live: Vec<i64> = (1..=60).filter(|id| id % 3 != 1).rev().collect();
    for limit in [1usize, 7, 100] {
        let mut pager = SetPager::new(&mock, GROUP, &[10, 11, 12], None, None, None)
            .unwrap()
            .tolerating_missing_extras(10);
        let (seen, _) = drain(&mut pager, limit).await;
        assert_eq!(seen, live, "limit {limit}");
        assert_eq!(pager.missing_topics(), &[11], "limit {limit}");
    }
    // Without the opt-in the same read still fails, as before.
    let mut strict = SetPager::new(&mock, GROUP, &[10, 11, 12], None, None, None).unwrap();
    assert!(matches!(
        strict.next_page(100).await,
        Err(teagarden_telegram::error::TelegramError::TopicNotFound(11))
    ));
    // The tolerance is for extra topics. The home topic holds the headers: its
    // loss is an error whichever topic is asked first.
    mock.delete_topic(GROUP, 0, 10).await.unwrap();
    for order in [[10, 12], [12, 10]] {
        let mut pager = SetPager::new(&mock, GROUP, &order, None, None, None)
            .unwrap()
            .tolerating_missing_extras(10);
        assert!(
            matches!(
                pager.next_page(100).await,
                Err(teagarden_telegram::error::TelegramError::TopicNotFound(10))
            ),
            "{order:?}"
        );
    }
}

/// The watcher's batch skips a missing extra topic too, and says which.
#[tokio::test]
async fn a_batch_skips_a_missing_extra_topic_and_reports_it() {
    let mock = MockTransport::new();
    for id in 1..=30 {
        put(&mock, id, [10, 11][id as usize % 2]);
    }
    mock.delete_topic(GROUP, 0, 11).await.unwrap();
    let (batch, gone) = teagarden_telegram::topic_poller::collect_set_batch_skipping_missing(
        &mock,
        GROUP,
        &[10, 11],
        10,
        0,
        100,
    )
    .await
    .unwrap();
    assert_eq!(gone, vec![11]);
    assert_eq!(
        batch.raw_message_ids,
        (1..=30).filter(|id| id % 2 == 0).collect::<Vec<_>>()
    );
    assert!(collect_set_batch(&mock, GROUP, &[10, 11], 0, 100)
        .await
        .is_err());
}

/// A send into a deleted topic is refused by Telegram. A transport with the
/// volume's set drops the topic from it and sends elsewhere; a topic that is the
/// home topic, or a transport with no set, reports it.
#[tokio::test]
async fn an_upload_into_a_deleted_topic_is_refused_and_a_set_stops_choosing_it() {
    use teagarden_telegram::error::TelegramError;
    let mock = sealed_mock();
    mock.select_topic(GROUP, 1, 10).unwrap();
    mock.set_upload_topics(TopicSet::new(10, &[11, 12]).unwrap())
        .unwrap();
    mock.delete_topic(GROUP, 0, 11).await.unwrap();
    let mut ids = Vec::new();
    for i in 0..60u8 {
        ids.push(
            mock.upload_block(&[i; 64], "x")
                .await
                .expect("an upload still succeeds")
                .message_id,
        );
    }
    let counts = topics_of(&mock, &ids);
    assert_eq!(
        counts.keys().copied().collect::<Vec<_>>(),
        vec![10, 12],
        "nothing went to the deleted topic: {counts:?}"
    );
    // Headers go home and the home topic cannot be retired.
    mock.delete_topic(GROUP, 0, 10).await.unwrap();
    assert!(matches!(
        mock.upload_home(&[1; 64], "h").await,
        Err(TelegramError::TopicNotFound(10))
    ));
    // With no set installed the selected topic is the only choice.
    let plain = sealed_mock();
    plain.select_topic(GROUP, 1, 20).unwrap();
    plain.delete_topic(GROUP, 0, 20).await.unwrap();
    assert!(matches!(
        plain.upload_block(&[1; 64], "x").await,
        Err(TelegramError::TopicNotFound(20))
    ));
    assert!(
        plain.message_ids().is_empty(),
        "a refused send stores nothing"
    );
}

/// `set_group_hidden` makes the two requests, in order, with the values
/// Telegram's apps send, and unhiding undoes both.
#[tokio::test]
async fn hiding_the_group_archives_and_mutes_it_and_showing_undoes_both() {
    use teagarden_telegram::mock::ForumCall;
    let mock = MockTransport::new();
    mock.set_group_hidden(GROUP, 77, true).await.unwrap();
    assert_eq!(
        mock.forum_calls(),
        vec![
            ForumCall::EditPeerFolders {
                group_id: GROUP,
                access_hash: 77,
                folder_id: 1
            },
            ForumCall::UpdateNotifySettings {
                group_id: GROUP,
                access_hash: 77,
                mute_until: Some(i32::MAX)
            },
        ]
    );
    assert_eq!(
        (mock.group_folder(), mock.group_mute_until()),
        (1, i32::MAX)
    );
    mock.set_group_hidden(GROUP, 77, false).await.unwrap();
    assert_eq!((mock.group_folder(), mock.group_mute_until()), (0, 0));
    let calls = mock.forum_calls();
    assert_eq!(
        &calls[2..],
        &[
            ForumCall::EditPeerFolders {
                group_id: GROUP,
                access_hash: 77,
                folder_id: 0
            },
            ForumCall::UpdateNotifySettings {
                group_id: GROUP,
                access_hash: 77,
                mute_until: Some(0)
            },
        ]
    );
    // The second request failing leaves the first done and says so.
    let failing = MockTransport::new();
    failing.fail_hide_call(2);
    assert!(failing.set_group_hidden(GROUP, 77, true).await.is_err());
    assert_eq!((failing.group_folder(), failing.group_mute_until()), (1, 0));
}

//! A volume with several topics: where uploads go, and how reads of the union
//! behave. Everything runs against `MockTransport`; nothing here touches Telegram.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use teagarden_core::topics::TopicSet;
use teagarden_core::wire::WireKeys;
use teagarden_telegram::client::{BlockTransport, ForumAdmin};
use teagarden_telegram::mock::MockTransport;
use teagarden_telegram::topic_poller::{collect_set_batch, list_set_page};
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

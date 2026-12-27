//! The real `TelegramClient` against [`FakeTelegram`], a local server that
//! speaks MTProto: connecting, the storage group, uploads, ranged reads,
//! listings, retries and deletions, with no account and no network. This is a
//! fake server, not Telegram; see the module's documentation for what it does
//! not model.
#![cfg(feature = "test-util")]

use std::time::Duration;

use teagarden_telegram::client::{BlockTransport, ForumAdmin, TelegramClient};
use teagarden_telegram::error::TelegramError;
use teagarden_telegram::fake_telegram::{FakeTelegram, GROUP_ACCESS_HASH, GROUP_ID};
use teagarden_telegram::transfer::SliceSource;

struct World {
    server: FakeTelegram,
    client: TelegramClient,
    topic: i64,
    _dir: tempfile::TempDir,
}

/// A connected client with a group and one topic selected.
async fn world() -> World {
    let dir = tempfile::tempdir().unwrap();
    let server = FakeTelegram::start().await.unwrap();
    let client = server.client(&dir.path().join("session")).await.unwrap();
    let (group, hash) = client.create_forum_group("Title", "About").await.unwrap();
    assert_eq!((group, hash), (GROUP_ID, GROUP_ACCESS_HASH));
    let topic = client.create_topic(group, hash, "A topic").await.unwrap();
    client.select_topic(group, hash, topic).unwrap();
    // Most of these tests send bytes of no volume, so there are no seal keys.
    client.allow_unsealed_uploads().unwrap();
    World {
        server,
        client,
        topic,
        _dir: dir,
    }
}

fn bytes(length: usize) -> Vec<u8> {
    (0..length).map(|i| (i * 31 % 251) as u8).collect()
}

#[tokio::test]
async fn a_listed_document_is_read_without_asking_where_it_is() {
    let w = world().await;
    let content = bytes(5000);
    let sent = w.client.upload_block(&content, "label").await.unwrap();
    let id = sent.message_id;
    let read = || w.client.download_range(id, 100, 50);
    let asked = || w.server.count("channels.getMessages");
    w.server.forget_requests();

    // Not listed yet: the client has to ask.
    assert_eq!(read().await.unwrap(), content[100..150]);
    assert_eq!(asked(), 1);
    let list = || {
        w.client
            .list_topic_page(GROUP_ID, w.topic, None, None, None, 100)
    };
    assert_eq!(list().await.unwrap().documents.len(), 1);
    assert_eq!(read().await.unwrap(), content[100..150]);
    let tail = w.client.download_tail(id, 30).await.unwrap();
    assert_eq!(tail, content[4970..]);
    assert_eq!(asked(), 1);

    // An old reference costs one refusal and one question, not a failed read.
    w.server.expire_file_references();
    let reads = w.server.count("upload.getFile");
    assert_eq!(read().await.unwrap(), content[100..150]);
    assert_eq!(asked(), 2);
    assert_eq!(w.server.count("upload.getFile"), reads + 2);
    list().await.unwrap();
    w.server.expire_file_references();
    let tail = w.client.download_tail(id, 30).await.unwrap();
    assert_eq!(tail, content[4970..]);
    assert_eq!(asked(), 3);

    // What this client deleted is gone for it at once.
    list().await.unwrap();
    w.client.delete_message(id).await.unwrap();
    assert!(read().await.is_err());
}

#[tokio::test]
async fn the_group_its_topics_and_its_description_are_what_was_asked_for() {
    let w = world().await;
    assert_eq!(
        w.server.group(),
        Some(("Title".to_string(), "About".to_string()))
    );
    assert_eq!(w.server.topics()[&w.topic], "A topic");
    assert_eq!(
        ForumAdmin::group_about(&w.client, GROUP_ID, GROUP_ACCESS_HASH)
            .await
            .unwrap(),
        "About"
    );
    w.client
        .set_group_about(GROUP_ID, GROUP_ACCESS_HASH, "Other")
        .await
        .unwrap();
    // Telegram refuses a text the group already has; the client takes it as done.
    w.client
        .set_group_about(GROUP_ID, GROUP_ACCESS_HASH, "Other")
        .await
        .unwrap();
    assert_eq!(w.server.group().unwrap().1, "Other");
    w.client
        .set_group_hidden(GROUP_ID, GROUP_ACCESS_HASH, true)
        .await
        .unwrap();
    assert!(w.client.telegram_user_id().await.unwrap().is_some());
    assert!(!w.client.is_premium_user().await.unwrap());
    assert_eq!(w.server.unanswered(), Vec::<String>::new());
}

#[tokio::test]
async fn documents_of_one_and_of_many_parts_come_back_whole_and_in_ranges() {
    let w = world().await;
    // One part, several parts, and over 10 MiB, which Telegram calls a big file.
    for length in [700, 1_300_000, 11 * 1024 * 1024 + 5] {
        let sent = bytes(length);
        let id = w
            .client
            .upload_file_object(&sent, "a label")
            .await
            .unwrap()
            .message_id;
        let stored = w.server.documents().pop().unwrap();
        assert_eq!((stored.message_id, stored.topic_id), (id, w.topic));
        assert!(*stored.bytes == sent, "{length} bytes were stored changed");
        assert!(w.client.download_block(id).await.unwrap().data == sent);
        let offset = length / 2 - 100;
        let range = w
            .client
            .download_range(id, offset as u64, 300)
            .await
            .unwrap();
        assert_eq!(range, sent[offset..offset + 300]);
        let tail = w.client.download_tail(id, 50).await.unwrap();
        assert_eq!(tail, sent[length - 50..]);
    }
    assert_eq!(w.server.count("upload.saveFilePart"), 1 + 3);
    assert_eq!(w.server.count("upload.saveBigFilePart"), 23);
    assert_eq!(w.server.unanswered(), Vec::<String>::new());
}

#[tokio::test]
async fn a_topic_is_listed_newest_first_and_page_by_page() {
    let w = world().await;
    let mut ids = Vec::new();
    for i in 0..5 {
        let sent = w.client.upload_block(&bytes(100 + i), "x").await.unwrap();
        ids.insert(0, sent.message_id);
    }
    let page = |before| w.client.list_topic_documents(GROUP_ID, w.topic, before, 2);
    let first = page(None).await.unwrap();
    let second = page(Some(first[1].message_id)).await.unwrap();
    let third = page(Some(second[1].message_id)).await.unwrap();
    let listed: Vec<i64> = [first, second, third]
        .concat()
        .iter()
        .map(|d| d.message_id)
        .collect();
    assert_eq!(listed, ids);

    w.client.delete_messages(&ids[..2]).await.unwrap();
    assert_eq!(w.server.documents().len(), 3);
    assert!(matches!(
        w.client.download_block(ids[0]).await,
        Err(TelegramError::MessageNotFound(_))
    ));
}

/// A second computer knows the group's number and no access hash: it finds the
/// group among the account's chats and reads the topic.
#[tokio::test]
async fn another_login_finds_the_group_and_reads_the_topic() {
    let w = world().await;
    let sent = w.client.upload_block(b"from the first", "x").await.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let other = w.server.client(&dir.path().join("session")).await.unwrap();
    let listed = other.list_topic_documents(GROUP_ID, w.topic, None, 10);
    assert_eq!(listed.await.unwrap()[0].message_id, sent.message_id);
    let read = other.download_block(sent.message_id).await.unwrap();
    assert_eq!(read.data, b"from the first");
    assert_eq!(w.server.count("messages.getDialogs"), 1);
}

/// Without seal keys the client sends nothing, whole or streamed, until its
/// caller asks for it by name.
#[tokio::test]
async fn without_keys_nothing_is_sent_until_the_caller_asks() {
    let w = world().await;
    let dir = tempfile::tempdir().unwrap();
    let client = w.server.client(&dir.path().join("session")).await.unwrap();
    client
        .select_topic(GROUP_ID, GROUP_ACCESS_HASH, w.topic)
        .unwrap();
    let data = bytes(1_300_000);
    let timeout = Duration::from_secs(30);
    w.server.forget_requests();
    assert!(client.upload_block(&data, "x").await.is_err());
    assert!(client.upload_home(&data, "x").await.is_err());
    assert!(client.sync_metadata(&data).await.is_err());
    let mut source = SliceSource::new(&data);
    let streamed = client.upload_file_source(&mut source, "x", timeout).await;
    assert!(streamed.is_err());
    assert_eq!(w.server.count("upload.saveFilePart"), 0);
    assert_eq!(w.server.count("upload.saveBigFilePart"), 0);
    assert_eq!(w.server.documents().len(), 0);

    client.allow_unsealed_uploads().unwrap();
    client.upload_block(&data, "x").await.unwrap();
    assert_eq!(w.server.documents().len(), 1);
}

/// Told to wait, the client waits and sends the message again, and does not
/// upload the parts a second time.
#[tokio::test]
async fn a_flood_wait_repeats_the_message_and_not_the_parts() {
    let w = world().await;
    w.server
        .fail_next("messages.sendMedia", 420, "FLOOD_WAIT_1");
    let started = std::time::Instant::now();
    w.client.upload_block(&bytes(1_300_000), "x").await.unwrap();
    assert!(started.elapsed() >= Duration::from_secs(1));
    assert_eq!(w.server.count("messages.sendMedia"), 2);
    assert_eq!(w.server.count("upload.saveFilePart"), 3);
    assert_eq!(w.server.documents().len(), 1);
}

/// The document arrived, the answer did not. Sent again, Telegram says that it has it
/// already. That is no failure: the document is found where it lies.
#[tokio::test]
async fn a_document_whose_answer_was_lost_is_found_and_not_sent_twice() {
    let w = world().await;
    let content = bytes(3000);
    w.server.lose_answers("messages.sendMedia", 1);
    let mut source = SliceSource::with_ids(&content, 7, 8);
    let sent = w
        .client
        .upload_file_source(&mut source, "x", Duration::from_secs(2))
        .await
        .unwrap();
    assert_eq!(w.server.count("messages.sendMedia"), 2);
    let documents = w.server.documents();
    assert_eq!(documents.len(), 1);
    assert_eq!(sent.message_id, documents[0].message_id);
    assert_eq!(sent.size, documents[0].bytes.len());
    assert_eq!(w.server.unanswered(), Vec::<String>::new());
}

/// Telegram says that it has the document, but it is not in the topic, for example
/// because it was deleted. Then it is not reported as sent.
#[tokio::test]
async fn a_duplicate_that_is_not_in_the_topic_is_a_failure() {
    let w = world().await;
    let content = bytes(3000);
    for _ in 0..10 {
        w.server
            .fail_next("messages.sendMedia", 500, "RANDOM_ID_DUPLICATE");
    }
    let mut source = SliceSource::with_ids(&content, 7, 8);
    let sent = w
        .client
        .upload_file_source(&mut source, "x", Duration::from_secs(2))
        .await;
    assert!(sent.is_err(), "{sent:?}");
    assert_eq!(w.server.documents().len(), 0);
}

#[tokio::test]
async fn a_part_that_fails_once_is_sent_again() {
    let w = world().await;
    w.server
        .fail_next("upload.saveFilePart", 500, "WORKER_BUSY_TOO_LONG_RETRY");
    let sent = bytes(1_300_000);
    w.client.upload_block(&sent, "x").await.unwrap();
    assert_eq!(w.server.count("upload.saveFilePart"), 4);
    assert!(*w.server.documents()[0].bytes == sent);
}

#[tokio::test]
async fn a_deleted_topic_is_reported_as_gone() {
    let w = world().await;
    w.server.remove_topic(w.topic);
    assert!(matches!(
        w.client.upload_block(&bytes(10), "x").await,
        Err(TelegramError::TopicNotFound(id)) if id == w.topic
    ));
    assert!(matches!(
        w.client.list_topic_documents(GROUP_ID, w.topic, None, 10).await,
        Err(TelegramError::TopicNotFound(id)) if id == w.topic
    ));
}

/// The search the tests for readable data rest on finds a text in each form.
#[tokio::test]
async fn a_text_is_found_in_every_form_it_can_stand_in() {
    let w = world().await;
    let name = "Quarterly-Report-7731";
    let utf16: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let hex: String = name.bytes().map(|b| format!("{b:02X}")).collect();
    // `base64` of "..Quarterly-Report-7731", the text at an uneven offset.
    let base64 = "Li5RdWFydGVybHktUmVwb3J0LTc3MzE=";
    for (form, content) in [
        ("Text", name.to_uppercase().into_bytes()),
        ("Utf16", utf16),
        ("Hex", hex.into_bytes()),
        ("Base64", base64.as_bytes().to_vec()),
    ] {
        assert_eq!(w.server.requests_holding(name), Vec::<String>::new());
        let id = w.client.upload_block(&content, name).await.unwrap();
        assert_eq!(
            w.server.requests_holding(name),
            [format!("upload.saveFilePart ({form})")]
        );
        w.client.delete_message(id.message_id).await.unwrap();
        w.server.forget_requests();
    }
}

/// What a request holds is found in it although the client packed it on the
/// way, and a call the fake does not know is listed.
#[tokio::test]
async fn every_request_is_kept_unpacked_and_unknown_ones_are_listed() {
    let w = world().await;
    let marker = "repeated so that packing shortens it. ".repeat(40);
    w.client
        .set_group_about(GROUP_ID, GROUP_ACCESS_HASH, &marker)
        .await
        .unwrap();
    let request = w.server.requests().pop().unwrap();
    assert_eq!(request.method, "messages.editChatAbout");
    let found = request
        .body
        .windows(marker.len())
        .any(|part| part == marker.as_bytes());
    assert!(found, "the request was kept packed");

    assert!(w.client.reset_authorization(1).await.is_err());
    assert_eq!(w.server.unanswered().len(), 1);
}

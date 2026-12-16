//! Pushed updates as the wake signal for topic watchers.
//!
//! Telegram pushes new messages to a logged-in session. grammers turns the
//! pushes into an update stream and fills gaps itself with
//! `updates.getDifference` and `updates.getChannelDifference`, on the
//! deadlines Telegram documents, as Telegram's own apps do. A mounted volume's
//! topic watcher waits on these pushes instead of asking for the topic's
//! history on a timer.
//!
//! Updates are only a wake signal. The watcher still reads the topic with
//! [`crate::topic_poller::collect_topic_batch`], so its cursor, pagination and
//! checks are the same whether a push woke it or its slow resync did.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use grammers_client::client::UpdateStream;
use grammers_mtsender::InvocationError;
use grammers_tl_types as tl;
use tokio::sync::Notify;

/// Topic id of a forum's General topic, whose messages carry no topic header.
pub const GENERAL_TOPIC_ID: i64 = 1;

/// The bare channel id of `id`, which may be in the Bot API's `-100…` form.
/// Pushed updates carry the bare id.
pub fn bare_channel_id(id: i64) -> i64 {
    const BOT_API_OFFSET: i64 = 1_000_000_000_000;
    if id < -BOT_API_OFFSET {
        -id - BOT_API_OFFSET
    } else {
        id
    }
}

/// One wake per watched `(channel id, topic id)`.
type Watchers = HashMap<(i64, i64), Arc<Notify>>;

/// Wakes the watchers of forum topics when a session learns of a new message
/// in one. Clones share one set of watchers.
#[derive(Clone, Default)]
pub struct TopicWake {
    watchers: Arc<Mutex<Watchers>>,
}

impl TopicWake {
    /// An empty set of watchers.
    pub fn new() -> Self {
        Self::default()
    }

    /// The wake for topic `topic_id` of channel `channel_id` (the bare channel
    /// id, as volumes store it). A wake that arrives while nobody is waiting is
    /// kept, one at a time, for the next wait.
    pub fn watch(&self, channel_id: i64, topic_id: i64) -> Arc<Notify> {
        self.watchers
            .lock()
            .expect("topic watchers")
            .entry((bare_channel_id(channel_id), topic_id))
            .or_default()
            .clone()
    }

    /// One wait over every topic of a volume's set: [`SetWatch::notified`]
    /// returns when a push arrives in any of them. Take it before the first
    /// read so a push that lands during the read is kept.
    pub fn watch_set(&self, channel_id: i64, topics: &[i64]) -> SetWatch {
        SetWatch(
            topics
                .iter()
                .map(|&topic| self.watch(channel_id, topic))
                .collect(),
        )
    }

    /// Wake the watcher of `(channel_id, topic_id)`, if there is one.
    pub fn deliver(&self, channel_id: i64, topic_id: i64) {
        let watcher = self
            .watchers
            .lock()
            .expect("topic watchers")
            .get(&(bare_channel_id(channel_id), topic_id))
            .cloned();
        if let Some(watcher) = watcher {
            watcher.notify_one();
        }
    }

    /// Wake whoever watches the topic a pushed update adds a message to.
    pub fn deliver_update(&self, update: &tl::enums::Update) {
        if let Some((channel_id, topic_id)) = new_message_topic(update) {
            self.deliver(channel_id, topic_id);
        }
    }
}

/// The wakes of every topic of one volume. See [`TopicWake::watch_set`].
pub struct SetWatch(Vec<Arc<Notify>>);

impl SetWatch {
    /// Wait until a push arrives in any watched topic. A push delivered while
    /// nobody waits is kept, one per topic, for the next wait. Pending forever
    /// for an empty set.
    pub async fn notified(&self) {
        if self.0.is_empty() {
            return std::future::pending().await;
        }
        futures::future::select_all(self.0.iter().map(|wake| Box::pin(wake.notified()))).await;
    }
}

/// The channel and forum topic a pushed update adds a message to, if it adds
/// one to a channel.
pub fn new_message_topic(update: &tl::enums::Update) -> Option<(i64, i64)> {
    let tl::enums::Update::NewChannelMessage(new) = update else {
        return None;
    };
    let (peer, reply_to) = match &new.message {
        tl::enums::Message::Message(m) => (&m.peer_id, m.reply_to.as_ref()),
        tl::enums::Message::Service(m) => (&m.peer_id, m.reply_to.as_ref()),
        tl::enums::Message::Empty(_) => return None,
    };
    message_topic(peer, reply_to)
}

/// The channel and forum topic of a message with this peer and reply header.
/// A message posted to a topic replies to the topic's first message
/// (`reply_to_msg_id`), and a reply inside a topic names the topic in
/// `reply_to_top_id`. A message with no forum-topic header is in General.
pub fn message_topic(
    peer: &tl::enums::Peer,
    reply_to: Option<&tl::enums::MessageReplyHeader>,
) -> Option<(i64, i64)> {
    let tl::enums::Peer::Channel(channel) = peer else {
        return None;
    };
    let topic = match reply_to {
        Some(tl::enums::MessageReplyHeader::Header(header)) if header.forum_topic => header
            .reply_to_top_id
            .or(header.reply_to_msg_id)
            .map(i64::from)?,
        _ => GENERAL_TOPIC_ID,
    };
    Some((channel.channel_id, topic))
}

/// The task that reads a session's update stream for as long as the session
/// is in use. It stops when dropped.
pub(crate) struct UpdateDrain(tokio::task::AbortHandle);

impl Drop for UpdateDrain {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Read `stream` until its session ends, waking `wake`'s watchers on new
/// topic messages. Reading the stream is also what keeps the session's
/// unbounded update queue from growing for as long as it is connected.
pub(crate) fn spawn_drain(mut stream: UpdateStream, wake: TopicWake) -> UpdateDrain {
    let task = tokio::spawn(async move {
        let mut backoff = Duration::from_secs(1);
        loop {
            match stream.next_raw().await {
                Ok((update, _, _)) => {
                    backoff = Duration::from_secs(1);
                    wake.deliver_update(&update);
                }
                Err(InvocationError::Dropped) => return,
                Err(error) => {
                    tracing::debug!(%error, "update stream error; continuing");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(60));
                }
            }
        }
    });
    UpdateDrain(task.abort_handle())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(
        forum_topic: bool,
        msg: Option<i32>,
        top: Option<i32>,
    ) -> tl::enums::MessageReplyHeader {
        tl::enums::MessageReplyHeader::Header(tl::types::MessageReplyHeader {
            reply_to_scheduled: false,
            forum_topic,
            quote: false,
            reply_to_ephemeral: false,
            reply_to_msg_id: msg,
            reply_to_peer_id: None,
            reply_from: None,
            reply_media: None,
            reply_to_top_id: top,
            quote_text: None,
            quote_entities: None,
            quote_offset: None,
            todo_item_id: None,
            poll_option: None,
        })
    }

    fn channel(id: i64) -> tl::enums::Peer {
        tl::enums::Peer::Channel(tl::types::PeerChannel { channel_id: id })
    }

    #[test]
    fn topic_messages_name_their_channel_and_topic() {
        // Posted to topic 42: replies to its first message.
        assert_eq!(
            message_topic(&channel(7), Some(&header(true, Some(42), None))),
            Some((7, 42))
        );
        // A reply inside topic 42.
        assert_eq!(
            message_topic(&channel(7), Some(&header(true, Some(900), Some(42)))),
            Some((7, 42))
        );
        // General: no header, or a reply without the forum-topic flag.
        assert_eq!(
            message_topic(&channel(7), None),
            Some((7, GENERAL_TOPIC_ID))
        );
        assert_eq!(
            message_topic(&channel(7), Some(&header(false, Some(5), None))),
            Some((7, GENERAL_TOPIC_ID))
        );
        // Not a channel.
        assert_eq!(
            message_topic(
                &tl::enums::Peer::User(tl::types::PeerUser { user_id: 7 }),
                None
            ),
            None
        );
    }

    /// A volume stores the bare channel id, but a watch or delivery in the Bot
    /// API's `-100…` form names the same channel.
    #[test]
    fn bot_api_and_bare_channel_ids_name_one_channel() {
        assert_eq!(bare_channel_id(-1_002_345_678_901), 2_345_678_901);
        assert_eq!(bare_channel_id(2_345_678_901), 2_345_678_901);
        let wake = TopicWake::new();
        let watched = wake.watch(-1_002_345_678_901, 42);
        wake.deliver_update(&tl::enums::Update::NewChannelMessage(
            tl::types::UpdateNewChannelMessage {
                message: tl::enums::Message::Empty(tl::types::MessageEmpty {
                    id: 1,
                    peer_id: None,
                }),
                pts: 1,
                pts_count: 1,
            },
        ));
        wake.deliver(2_345_678_901, 42);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            tokio::time::timeout(Duration::from_millis(50), watched.notified())
                .await
                .expect("the bare id wakes a watch made with the Bot API id");
        });
    }

    #[test]
    fn only_the_watched_topic_wakes() {
        let wake = TopicWake::new();
        let watched = wake.watch(7, 42);
        wake.deliver(7, 43);
        wake.deliver(8, 42);
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), watched.notified())
                    .await
                    .is_err(),
                "another topic or channel woke the watcher"
            );
            // A wake delivered while nobody waits is kept for the next wait.
            wake.deliver(7, 42);
            tokio::time::timeout(Duration::from_millis(50), watched.notified())
                .await
                .expect("the watched topic wakes");
        });
    }

    #[test]
    fn deleted_and_private_updates_do_not_wake() {
        let wake = TopicWake::new();
        let watched = wake.watch(7, GENERAL_TOPIC_ID);
        wake.deliver_update(&tl::enums::Update::DeleteChannelMessages(
            tl::types::UpdateDeleteChannelMessages {
                channel_id: 7,
                messages: vec![1],
                pts: 1,
                pts_count: 1,
            },
        ));
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        runtime.block_on(async {
            assert!(
                tokio::time::timeout(Duration::from_millis(50), watched.notified())
                    .await
                    .is_err()
            );
        });
    }
}

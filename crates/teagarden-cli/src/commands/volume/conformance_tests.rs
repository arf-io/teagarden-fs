//! Traffic-shape conformance: what a volume puts on the wire, pinned end to end.
//!
//! Every property of the wire seal and the traffic shape (TDD-wire-seal and
//! TDD-traffic-shape) is asserted here on what reached a `MockTransport` after a
//! volume was created, written to, and attached from a second computer. A
//! change to any of these behaviours fails a test in this module.
//!
//! Where the property lives, and why the suite is in the CLI crate: `teagarden`
//! is a binary crate, so `create_command`, `attach_command`, the mount path and
//! the refusal guards are reachable only from inside it, the same way
//! `multi_topic_tests` and the wire-acceptance tests reach them. Properties of
//! the transport and the core are exercised through the same path (a real volume
//! on the mock), and the ones the mock cannot observe are checked at the
//! function that produces them; each such test says so.
//!
//! Unit tests that pin the same properties from below (named where they apply):
//! - seal, padding, length tag: `teagarden-core/src/wire.rs` tests;
//! - UUID names, sealed uploads: `teagarden-telegram/src/wire.rs` tests and
//!   `wire_acceptance::a_new_volume_sends_nothing_readable_and_attaches_with_each_credential`;
//! - MIME type on the Bot API: `bot_api::tests::documents_go_up_as_octet_stream_under_a_uuid_name`;
//! - device segments: `teagarden-dev` `sealed_segments_are_padded_and_still_read_ranged_and_recover`;
//! - client profile: `client_profile::tests::profile_fields_are_never_the_grammers_defaults`;
//! - group titles and notes: `names::tests::group_titles_carry_no_long_hex_run`,
//!   `description::tests`;
//! - bot titles and names: `bot_identity::tests`;
//! - watcher cadence: `sdo_enumeration::resync_and_settle_delays_are_random_within_their_bounds`,
//!   `an_idle_watcher_reads_its_topic_only_on_the_slow_resync`,
//!   `a_missed_push_shortens_the_next_resync`;
//! - topics: `multi_topic_tests` and `teagarden-telegram/tests/multi_topic.rs`.
//!
//! Refusals. Republish, revert, restore-version, device revocation and slot
//! change refuse on a volume with no wire-seal keys, before Telegram is
//! contacted, and change no local file. Their tests are
//! `wire_acceptance::{republish,revert,restore_version,device_revoke,slot_change}_refuses_without_keys_before_connecting`
//! and `a_volume_without_keys_refuses_to_mount_and_volume_seal_fixes_it`. They
//! are not repeated here; `a_transport_with_opening_keys_only_refuses_to_publish`
//! covers the one gap found, the transport guard under them.

use super::multi_topic_tests::{mount_builder, publish_file};
use super::*;
use crate::commands::group::{self, GroupOptions};
use teagarden_core::topics::TopicSet;
use teagarden_core::wire;
use teagarden_telegram::mock::{ForumCall, MockTransport};

const PASSWORD: &str = "original-password";
/// The user's name for the volume. It is local; it must never be sent.
const VOLUME_NAME: &str = "conformance-volume-name-4471";
/// Distinctive plaintext inside every crafted file.
const CONTENT_MARKER: &str = "CONFORMANCE-PAYLOAD-MARKER-93f1";
/// Backfilled files (made by the mount's own upload path): name, size.
const SIZES: [usize; 7] = [0, 1, 700, 5_000, 70_000, 300_000, 1_200_000];
const CRAFTED_FILES: usize = 64;

// ---------------------------------------------------------------------------
// A volume with real traffic
// ---------------------------------------------------------------------------

struct World {
    mock: Arc<MockTransport>,
    /// Held so the volume's directory outlives the test.
    _volumes: tempfile::TempDir,
    cfg: tempfile::TempDir,
    owner: manager::OpenVolumeResult,
    sentence: String,
    set: TopicSet,
    /// Every name a document must not carry in clear.
    names: Vec<String>,
    /// Message ids of the crafted file objects, with their paths.
    crafted: Vec<(i64, String)>,
    /// Backfilled files by name and size, in the root directory.
    backfilled: Vec<(String, usize)>,
}

/// Create a password and recovery-sentence volume, mount it, write a tree of
/// files of several sizes through the mount's own upload path, and have
/// "another computer" save more files.
async fn world() -> World {
    crate::commands::test_volume::cheap_hashes();
    let volumes = tempfile::tempdir().unwrap();
    let cfg = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTransport::new_unbound());
    let (id, _) = create_command(
        mock.as_ref(),
        &cfg.path().join("group.json"),
        volumes.path(),
        VOLUME_NAME,
        PASSWORD,
        None,
        true,
        GroupOptions::named(None),
    )
    .await
    .unwrap();
    let sentence = tests::CREATED_RECOVERY_SENTENCE
        .with(|slot| slot.borrow_mut().take())
        .expect("a protected create records its recovery sentence for tests");
    let mut owner = teagarden_mfa::unlock::open_volume(
        &id,
        &teagarden_mfa::unlock::UnlockInputs {
            password: Some(PASSWORD.as_bytes()),
            ..Default::default()
        },
        volumes.path(),
    )
    .unwrap();
    let set = owner.config.topic_set().unwrap();

    let conn = open_sdo_mount_db(&mut owner).unwrap();
    let fs = mount_builder(&owner, conn);
    let (fs, _) = prepare_sdo_mount(mock.clone(), &owner, fs, None)
        .await
        .unwrap();

    // A directory tree, and files of several sizes at its root and inside it.
    let mut names = vec![VOLUME_NAME.to_string(), CONTENT_MARKER.to_string()];
    let store = fs.store();
    let mut add = |parent: u64, name: &str, size: Option<usize>| -> u64 {
        let ino = store.next_ino().unwrap();
        let inode = match size {
            Some(size) => {
                let mut file = Inode::new_file(ino, parent, name.into(), 0o644, 1000, 1000);
                file.size = size as u64;
                file
            }
            None => Inode::new_dir(ino, parent, name.into(), 0o755, 1000, 1000),
        };
        store.insert(&inode).unwrap();
        let mut parent = store.get(parent).unwrap().unwrap();
        parent.children.push(ino);
        if size.is_none() {
            parent.nlink += 1;
        }
        store.update(&parent).unwrap();
        names.push(name.to_string());
        ino
    };
    let reports = add(1, "conformance-dir-quarterly-reports", None);
    let nested = add(reports, "conformance-dir-deeply-nested", None);
    let mut backfilled = Vec::new();
    for size in SIZES {
        let name = format!("conformance-file-size-{size:07}.dat");
        add(1, &name, Some(size));
        backfilled.push((name, size));
    }
    add(nested, "conformance-nested-file-9000.dat", Some(9_000));
    let published = tokio::task::spawn_blocking({
        let before = mock.message_ids();
        move || (fs.backfill_sdo_versions(), before, fs)
    })
    .await
    .unwrap();
    assert_eq!(published.0, Ok(SIZES.len() + 3), "dirs and files uploaded");
    drop(published.2);

    // Files another computer saved: real content, one size, many of them.
    let mut crafted = Vec::new();
    for i in 0..CRAFTED_FILES {
        let path = format!("conformance-crafted-{i:02}.txt");
        let content: Vec<u8> = format!("{CONTENT_MARKER} #{i} ")
            .into_bytes()
            .into_iter()
            .cycle()
            .take(900)
            .collect();
        let id = publish_file(&mock, &owner, &path, &content, 7_000 + i as u64).await;
        names.push(path.clone());
        crafted.push((id, path));
    }
    World {
        mock,
        _volumes: volumes,
        cfg,
        owner,
        sentence,
        set,
        names,
        crafted,
        backfilled,
    }
}

impl World {
    fn opener(&self) -> wire::WireKeys {
        super::super::wire_seal::root_opener(&self.owner.hierarchy)
    }

    /// Every stored document: id, the bytes Telegram holds, the bytes inside.
    fn documents(&self) -> Vec<(i64, Vec<u8>, Vec<u8>)> {
        let ids = self.mock.message_ids();
        assert!(ids.len() > 60, "only {} documents", ids.len());
        ids.into_iter()
            .map(|id| {
                (
                    id,
                    self.mock.get_raw(id).unwrap(),
                    self.mock.get_document(id).unwrap(),
                )
            })
            .collect()
    }

    fn group_title(&self) -> String {
        group::load_group_config_at(&self.cfg.path().join("group.json"))
            .unwrap()
            .unwrap()
            .title
    }
}

/// The size grid as the design states it, derived here and not through the
/// crate's `size_bucket`: edges start at 64 KiB and each is the previous plus
/// an eighth (rounded down); a document uses the first bucket whose lower edge
/// is at least the inner length plus the 128-byte prefix, the 16-byte length
/// field and 16 KiB.
fn grid_edge(index: usize) -> u64 {
    let mut edge = 64 * 1024u64;
    for _ in 0..index {
        edge += edge / 8;
    }
    edge
}

fn grid_bucket(inner_len: u64) -> (u64, u64) {
    let need = inner_len + 128 + 16 + 16 * 1024;
    let mut index = 0;
    while grid_edge(index) < need {
        index += 1;
    }
    (grid_edge(index), grid_edge(index + 1))
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

fn is_uuid_name(name: &str) -> bool {
    name.len() == 36
        && !name.contains('.')
        && name
            .bytes()
            .all(|b| b == b'-' || b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && uuid::Uuid::parse_str(name).is_ok()
}

/// Nothing readable in `documents` (id, stored bytes, opened bytes).
///
/// Strings of eight bytes or more must not occur anywhere: the chance of one in
/// random bytes is negligible. The four-byte format markers do occur by chance
/// in about one document in 65,000 per marker, so a hit is a leak only where
/// it cannot be chance: in the seal prefix, in the last 64 bytes (where an
/// unsealed trailer would be), or in more than one document. Every document
/// must also open as sealed, so none carries its format in clear.
fn assert_nothing_readable(
    documents: &[(i64, Vec<u8>, Vec<u8>)],
    opener: &wire::WireKeys,
    names: &[String],
) {
    let long: Vec<(String, Vec<u8>)> = names
        .iter()
        .map(|n| (format!("name {n}"), n.clone().into_bytes()))
        .chain(
            [
                "teagarden",
                "{\"volume_id\"",
                "{\"format\"",
                "{\"version\"",
                "{\"group_id\"",
                "\"topic_id\"",
                "\"path\":",
                "\"extra_topics\"",
                "\"owner_public_key\"",
            ]
            .map(|s| (format!("json/format text {s}"), s.as_bytes().to_vec())),
        )
        .collect();
    let mut marker_hits: std::collections::BTreeMap<&str, Vec<i64>> = Default::default();
    for (id, raw, _) in documents {
        assert!(
            wire::open(opener, raw).is_some(),
            "document {id} does not open as sealed: it is not sealed"
        );
        for (what, needle) in &long {
            assert!(!contains(raw, needle), "document {id} carries {what}");
        }
        for marker in ["TGHD", "TGFV", "TGKU", "TGFE"] {
            for (offset, window) in raw.windows(4).enumerate() {
                if window == marker.as_bytes() {
                    assert!(
                        offset >= 144 && offset + 64 < raw.len(),
                        "document {id} has {marker} at offset {offset} of {}",
                        raw.len()
                    );
                    marker_hits.entry(marker).or_default().push(*id);
                }
            }
        }
    }
    for (marker, ids) in marker_hits {
        let distinct: std::collections::BTreeSet<_> = ids.iter().collect();
        assert!(
            distinct.len() <= 1,
            "{marker} is in several documents: {ids:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// Names, contents, sizes, MIME type
// ---------------------------------------------------------------------------

/// Every document Telegram received is named by a random UUID, and the names
/// are all different.
#[tokio::test]
async fn every_document_is_named_by_a_random_uuid() {
    let world = world().await;
    let names = world.mock.uploaded_filenames();
    assert!(names.len() > 60, "{} uploads", names.len());
    for name in &names {
        assert!(is_uuid_name(name), "upload named {name:?}");
    }
    let distinct: std::collections::HashSet<_> = names.iter().collect();
    assert_eq!(distinct.len(), names.len(), "two uploads share a name");
    // The listing a reader gets names them the same way, in every topic.
    let listed = teagarden_telegram::topic_poller::list_set_page(
        world.mock.as_ref(),
        world.owner.config.telegram_group_id,
        &world.set.all(),
        None,
        None,
        None,
        500,
    )
    .await
    .unwrap()
    .documents;
    assert!(listed.len() > 60);
    for document in listed {
        assert!(is_uuid_name(&document.filename), "{:?}", document.filename);
    }
    // The caller's labels (".tgf" and the like) never reach the wire.
    for label in world.mock.uploaded_labels() {
        assert!(
            !names.iter().any(|n| n.contains(&label)),
            "label {label:?} was sent"
        );
    }
}

/// No document holds a format marker, JSON text, a file or directory name, the
/// volume's name, the group title or any file content, and every one opens as
/// sealed.
#[tokio::test]
async fn no_document_contains_anything_readable() {
    let world = world().await;
    let mut names = world.names.clone();
    names.push(world.group_title());
    assert_nothing_readable(&world.documents(), &world.opener(), &names);
}

/// Every document's size is in a bucket of the grid the design fixes (64 KiB,
/// then each edge plus an eighth), the bucket the document's inner length
/// selects, and padded by at least 16 KiB. Sizes vary, including for documents
/// of one inner size.
#[tokio::test]
async fn every_document_size_is_in_its_bucket_and_sizes_vary() {
    // The grid itself, as numbers, so a changed constant is caught here and
    // not only through the crate's own function.
    assert_eq!(wire::MIN_BUCKET, 65_536);
    assert_eq!(
        (0..6).map(grid_edge).collect::<Vec<_>>(),
        [65_536, 73_728, 82_944, 93_312, 104_976, 118_098]
    );
    for inner in [
        0u64, 1, 4_000, 48_000, 70_000, 300_000, 1_200_000, 5_000_000,
    ] {
        assert_eq!(
            wire::size_bucket(inner),
            grid_bucket(inner),
            "inner {inner}"
        );
    }
    // Each edge is the previous plus an eighth, all the way up.
    let mut edge = wire::size_bucket(0).0;
    for _ in 0..60 {
        let (low, high) = wire::size_bucket(edge);
        assert_eq!(high, low + low / 8, "bucket at {edge}");
        edge = high;
    }

    let world = world().await;
    let mut sizes = Vec::new();
    let mut crafted_sizes = Vec::new();
    for (id, raw, inner) in world.documents() {
        let (low, high) = grid_bucket(inner.len() as u64);
        let size = raw.len() as u64;
        assert!(
            (low..high).contains(&size),
            "document {id}: {size} bytes outside [{low}, {high}) for an inner {}",
            inner.len()
        );
        assert!(
            size >= inner.len() as u64 + 16 * 1024,
            "document {id} is padded by less than 16 KiB"
        );
        sizes.push(size);
        if world.crafted.iter().any(|(c, _)| *c == id) {
            crafted_sizes.push(size);
        }
    }
    let distinct: std::collections::BTreeSet<_> = sizes.iter().collect();
    assert!(
        distinct.len() >= 15,
        "sizes barely vary: {} distinct in {}",
        distinct.len(),
        sizes.len()
    );
    // Files of one inner size are not one sealed size: equal files are not
    // recognisable by size.
    let same: std::collections::BTreeSet<_> = crafted_sizes.iter().collect();
    assert!(crafted_sizes.len() >= 15, "{}", crafted_sizes.len());
    assert!(
        same.len() >= 3,
        "{} documents of one inner size have {} sealed sizes",
        crafted_sizes.len(),
        same.len()
    );
    // Not one fixed padding: the pad spans more than a bucket-width fraction.
    let pads: std::collections::BTreeSet<u64> = world
        .documents()
        .iter()
        .map(|(_, raw, inner)| raw.len() as u64 - inner.len() as u64)
        .collect();
    assert!(pads.len() >= 15, "{pads:?}");
}

/// The length field is authenticated: changing any byte of it makes the
/// document unreadable, however the stored bytes are read.
#[tokio::test]
async fn a_changed_length_byte_makes_the_document_unreadable() {
    let world = world().await;
    let opener = world.opener();
    let (id, path) = world.crafted[0].clone();
    let raw = world.mock.get_raw(id).unwrap();
    let inner = wire::open(&opener, &raw).expect("untouched document opens");
    let decode = |bytes: &[u8]| {
        teagarden_core::sdo::SdoFileObjectV3::decode(
            bytes,
            world.owner.config.volume_id,
            0,
            &world.owner.hierarchy.meta,
        )
    };
    let object = decode(&inner).expect("untouched document decodes");
    assert_eq!(object.metadata.path.as_deref(), Some(path.as_str()));

    // The field is the 16 bytes after the 128-byte prefix: length and tag.
    let field = wire::SEAL_PREFIX_LEN..wire::SEAL_PREFIX_LEN + wire::LENGTH_FIELD_LEN as usize;
    assert_eq!(field.len(), 16);
    for offset in field {
        let mut tampered = raw.clone();
        tampered[offset] ^= 0x01;
        assert!(
            wire::open(&opener, &tampered).is_none(),
            "flipping byte {offset} of the length field still opens the document"
        );
        // Through the transport: the stored document is read back as it is
        // (never as an inner document), and its own format rejects it.
        world.mock.put_raw(id, tampered.clone());
        let read = world.mock.get_document(id).unwrap();
        assert_eq!(read, tampered, "byte {offset}: opened a tampered document");
        assert!(decode(&read).is_err(), "byte {offset}: decoded");
    }
    world.mock.put_raw(id, raw);
    assert!(decode(&world.mock.get_document(id).unwrap()).is_ok());
}

/// The MIME type is application/octet-stream on every document.
///
/// The mock does not record a MIME type, and the MTProto call needs a live
/// session, so two things are pinned: the value, and that every place that
/// builds an uploaded document takes it from the one constant. The Bot API's
/// HTTP request is observed in
/// `bot_api::tests::documents_go_up_as_octet_stream_under_a_uuid_name`.
#[test]
fn documents_carry_the_octet_stream_mime_type() {
    assert_eq!(
        teagarden_telegram::wire::DOCUMENT_MIME_TYPE,
        "application/octet-stream"
    );
    let source = |name: &str| {
        std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../teagarden-telegram/src")
                .join(name),
        )
        .unwrap()
    };
    let client = source("client.rs");
    let bot = source("bot_api.rs");
    // MTProto: the one uploaded-document media sets the constant, and no
    // other MIME type is written anywhere in the transports.
    assert_eq!(
        client
            .matches("mime_type: crate::wire::DOCUMENT_MIME_TYPE.to_string()")
            .count(),
        1
    );
    assert_eq!(client.matches("mime_type:").count(), 1, "another mime_type");
    assert!(bot.contains(".mime_str(crate::wire::DOCUMENT_MIME_TYPE)"));
    for text in [&client, &bot] {
        let production = text.split("#[cfg(test)]").next().unwrap();
        assert!(!production.contains("mime_str(\""), "a literal MIME type");
    }
}

// ---------------------------------------------------------------------------
// A block device
// ---------------------------------------------------------------------------

/// A block device's segments, head and checkpoint go through the same seal:
/// UUID names, bucketed sizes that vary, nothing readable.
#[cfg(feature = "dev")]
#[tokio::test]
async fn block_device_documents_obey_the_same_seal() {
    use teagarden_core::crypto::keys::SymmetricKey;
    use teagarden_dev::device::{DeviceConfig, DeviceKeys};

    let root = [9u8; 32];
    let dir = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTransport::new());
    mock.install_wire_keys(wire::device_keys(&root)).unwrap();
    let keys = DeviceKeys {
        data_key: SymmetricKey::from_bytes([1u8; 32]),
        meta_key: SymmetricKey::from_bytes([2u8; 32]),
        integrity_key: SymmetricKey::from_bytes([3u8; 32]),
    };
    let config = DeviceConfig {
        segment_target: 256 * 1024,
        record_max: 8 * 1024,
        ..DeviceConfig::default()
    };
    let mut device = teagarden_dev::device::TeaGardenDevice::create(
        Arc::clone(&mock),
        keys,
        [7u8; 16],
        1024,
        dir.path(),
        config,
    )
    .unwrap();
    let block = teagarden_dev::LOGICAL_BLOCK_SIZE as usize;
    let data: Vec<u8> = (0..128 * block).map(|i| (i / 7) as u8).collect();
    device.write_at(0, &data).await.unwrap();
    device.close().await.unwrap();
    device.checkpoint().await.unwrap();
    drop(device);

    for name in mock.uploaded_filenames() {
        assert!(is_uuid_name(&name), "device upload named {name:?}");
    }
    let opener = wire::device_keys(&root);
    let documents: Vec<(i64, Vec<u8>, Vec<u8>)> = mock
        .message_ids()
        .into_iter()
        .map(|id| {
            (
                id,
                mock.get_raw(id).unwrap(),
                mock.get_document(id).unwrap(),
            )
        })
        .collect();
    assert!(documents.len() >= 3, "{} documents", documents.len());
    let mut sizes = std::collections::BTreeSet::new();
    for (id, raw, inner) in &documents {
        let (low, high) = grid_bucket(inner.len() as u64);
        assert!(
            (low..high).contains(&(raw.len() as u64)),
            "device document {id}: {} outside [{low}, {high})",
            raw.len()
        );
        sizes.insert(raw.len());
    }
    assert!(sizes.len() >= 2, "every device document has one size");
    assert_nothing_readable(&documents, &opener, &["TeaGarden".to_string()]);
}

// ---------------------------------------------------------------------------
// Attach, topics
// ---------------------------------------------------------------------------

/// A fresh computer attaches from nothing with the password, and separately
/// with the recovery sentence, and rebuilds every file the volume holds,
/// whichever topic its documents are in.
#[tokio::test]
async fn a_fresh_store_attaches_with_the_password_and_with_the_recovery_sentence() {
    let world = world().await;
    let group = world.owner.config.telegram_group_id;
    let home = world.set.home();
    let credentials = [
        ("password", PASSWORD.as_bytes().to_vec(), false),
        (
            "recovery sentence",
            world.sentence.clone().into_bytes(),
            true,
        ),
    ];
    for (what, credential, recovery) in credentials {
        let fresh = tempfile::tempdir().unwrap();
        let computer = Arc::new(world.mock.fork_session());
        let mut attached = attach_command(
            computer.as_ref(),
            group,
            home,
            &credential,
            recovery,
            fresh.path(),
            world.owner.config.sdo_owner_public_key.as_deref(),
        )
        .await
        .unwrap_or_else(|e| panic!("attach with the {what}: {e:#}"));
        assert_eq!(
            attached.config.topic_set().unwrap(),
            world.set,
            "{what}: topics come from the authenticated header"
        );
        let conn = open_sdo_mount_db(&mut attached).unwrap();
        let fs = mount_builder(&attached, conn);
        let (fs, _) = prepare_sdo_mount(computer.clone(), &attached, fs, None)
            .await
            .unwrap();
        // Files written through the mount's upload path, with their sizes.
        for (name, size) in &world.backfilled {
            let file = fs
                .store()
                .lookup(1, name)
                .unwrap()
                .unwrap_or_else(|| panic!("{what}: {name} was not rebuilt"));
            assert_eq!(file.size, *size as u64, "{what}: {name}");
        }
        let reports = fs
            .store()
            .lookup(1, "conformance-dir-quarterly-reports")
            .unwrap()
            .expect("directory rebuilt");
        let nested = fs
            .store()
            .lookup(reports.ino, "conformance-dir-deeply-nested")
            .unwrap()
            .expect("nested directory rebuilt");
        assert!(fs
            .store()
            .lookup(nested.ino, "conformance-nested-file-9000.dat")
            .unwrap()
            .is_some());
        // Files saved by another computer, read back from every topic.
        let mut read_from = std::collections::BTreeSet::new();
        for (id, path) in &world.crafted {
            assert!(
                fs.store().lookup(1, path).unwrap().is_some(),
                "{what}: {path} was not rebuilt"
            );
            let sealed = computer.download_block(*id).await.unwrap().data;
            let object = teagarden_core::sdo::SdoFileObjectV3::decode(
                &sealed,
                attached.config.volume_id,
                0,
                &attached.hierarchy.meta,
            )
            .unwrap();
            assert!(object.content.starts_with(CONTENT_MARKER.as_bytes()));
            read_from.insert(world.mock.upload_topic_of(*id).unwrap());
        }
        assert_eq!(
            read_from,
            world.set.all().into_iter().collect(),
            "{what}: documents were read from every topic of the volume"
        );
    }
}

/// Uploads spread over the home topic plus one to three extra topics; every
/// topic gets some; none gets a stranger; the headers are in the home topic.
#[tokio::test]
async fn uploads_spread_over_home_plus_one_to_three_topics_and_headers_go_home() {
    let world = world().await;
    let home = world.set.home();
    let extras = world.owner.config.extra_topic_ids.clone();
    assert!(
        (1..=3).contains(&extras.len()),
        "{} extra topics",
        extras.len()
    );
    assert_eq!(world.set.len(), 1 + extras.len());
    assert!(!extras.contains(&home));
    // One topic created for home and one for each extra.
    let created = world
        .mock
        .forum_calls()
        .into_iter()
        .filter(|call| matches!(call, ForumCall::CreateTopic { .. }))
        .count();
    assert_eq!(created, world.set.len());

    let mut counts = std::collections::BTreeMap::<i64, usize>::new();
    for id in world.mock.message_ids() {
        let topic = world.mock.upload_topic_of(id).expect("upload recorded");
        *counts.entry(topic).or_default() += 1;
    }
    let topics: std::collections::BTreeSet<i64> = world.set.all().into_iter().collect();
    assert_eq!(
        counts
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        topics,
        "every topic of the set holds documents, and no other topic does: {counts:?}"
    );
    // Spread, not a trickle: with 64+ files every topic holds a real share.
    let total: usize = counts.values().sum();
    for (topic, n) in &counts {
        assert!(*n * 20 >= total, "topic {topic} holds {n} of {total}");
    }
    // File objects are pinned to a topic by their publication id; in-memory
    // documents (blocks, metadata snapshots and journal deltas) are placed at
    // random. Both spread over the whole set.
    let mut random_counts = std::collections::BTreeMap::<i64, usize>::new();
    for i in 0..120u32 {
        let id = world
            .mock
            .upload_block(format!("in-memory document {i}").as_bytes(), "block")
            .await
            .unwrap()
            .message_id;
        let topic = world.mock.upload_topic_of(id).unwrap();
        *random_counts.entry(topic).or_default() += 1;
    }
    assert_eq!(
        random_counts
            .keys()
            .copied()
            .collect::<std::collections::BTreeSet<_>>(),
        topics,
        "in-memory documents did not reach every topic: {random_counts:?}"
    );
    for (topic, n) in &random_counts {
        assert!(*n >= 120 / 20, "topic {topic} got {n} of 120");
    }
    // The newest header, and the one the volume was created with, are home.
    let (document, _, _) = discover_latest_header(
        world.mock.as_ref(),
        world.owner.config.telegram_group_id,
        home,
        &world.owner.hierarchy.integrity,
        world.owner.config.sdo_owner_public_key.as_deref(),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(world.mock.upload_topic_of(document.message_id), Some(home));
    assert_eq!(
        world.mock.upload_topic_of(world.mock.message_ids()[0]),
        Some(home),
        "the first document, the first header, is in the home topic"
    );
    // Standalone headers published later also go home, every time.
    for _ in 0..24 {
        let id = world.mock.upload_home(b"a header", "header").await.unwrap();
        assert_eq!(world.mock.upload_topic_of(id.message_id), Some(home));
    }
}

// ---------------------------------------------------------------------------
// Group, topics' look, bots
// ---------------------------------------------------------------------------

/// A hex run of `n` or more characters.
fn has_hex_run(text: &str, n: usize) -> bool {
    let mut run = 0;
    for c in text.chars() {
        run = if c.is_ascii_hexdigit() { run + 1 } else { 0 };
        if run >= n {
            return true;
        }
    }
    false
}

/// Group titles come from the title templates (no hex suffix, no fixed shape),
/// and the group's description is a fixed-length encrypted note that decrypts.
#[tokio::test]
async fn group_titles_and_descriptions_conform() {
    assert_eq!(
        teagarden_core::volume::names::GROUP_NAME_TEMPLATES,
        9,
        "the number of title templates is part of the design"
    );
    let mut titles = std::collections::BTreeSet::new();
    let mut shapes = std::collections::BTreeSet::new();
    let mut abouts = std::collections::BTreeSet::new();
    let mut lengths = std::collections::BTreeSet::new();
    for i in 0..120 {
        let cfg = tempfile::tempdir().unwrap();
        let mock = MockTransport::new_unbound();
        let path = cfg.path().join("group.json");
        // Alternate between no note and a note of each length.
        let note = ["", "k", "meet at 7", "seventeen bytes!!"][i % 4];
        let options = GroupOptions {
            name: None,
            description: (!note.is_empty()).then_some(note),
        };
        group::allocate_topic(&mock, &path, options).await.unwrap();
        let (title, about) = mock
            .forum_calls()
            .into_iter()
            .find_map(|call| match call {
                ForumCall::CreateGroup { title, about } => Some((title, about)),
                _ => None,
            })
            .expect("the group was created");
        assert!(
            !title.trim().is_empty() && title.chars().count() <= 64,
            "{title:?}"
        );
        assert!(!has_hex_run(&title, 32), "hex suffix in {title:?}");
        assert!(title.chars().next().unwrap().is_uppercase(), "{title:?}");
        assert_eq!(
            teagarden_telegram::client::forum_group_title(&title),
            title,
            "a title is sent as given, never padded"
        );
        shapes.insert(
            title
                .split_whitespace()
                .map(|w| {
                    if w.chars().all(|c| c.is_ascii_digit()) {
                        "N"
                    } else if w == "The" || w == "&" || w.ends_with("'s") {
                        w
                    } else {
                        "W"
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
        );
        titles.insert(title);

        // The description: fixed-length payload, within Telegram's limit, and
        // the note comes back with the key saved in group.json.
        assert!(about.chars().count() <= teagarden_core::volume::description::ABOUT_LIMIT);
        let payload = teagarden_core::volume::description::decode_bytes(&about).unwrap();
        lengths.insert(payload.len());
        assert_eq!(
            payload.len(),
            teagarden_core::volume::description::codec_capacity(),
            "the description carries a fixed number of bytes whatever the note"
        );
        let read = group::description_command(&mock, &path, None)
            .await
            .unwrap();
        if note.is_empty() {
            assert!(read.starts_with("No description is set"), "{read}");
        } else {
            assert_eq!(read, note);
        }
        abouts.insert(about);
    }
    assert_eq!(lengths.len(), 1, "payload sizes: {lengths:?}");
    assert_eq!(lengths.into_iter().next(), Some(30));
    assert!(
        titles.len() >= 60,
        "{} distinct titles in 120",
        titles.len()
    );
    assert!(shapes.len() >= 5, "title shapes: {shapes:?}");
    assert_eq!(abouts.len(), 120, "two groups share a description");

    // The group the world's create made went through the same path.
    let world = world().await;
    let title = world.group_title();
    assert!(!has_hex_run(&title, 32), "{title}");
    let made = world
        .mock
        .forum_calls()
        .into_iter()
        .any(|call| matches!(call, ForumCall::CreateGroup { title: t, .. } if t == title));
    assert!(made, "the title sent is the title recorded");
}

/// The topic icon colour is one of Telegram's six, and varies across creates.
///
/// The mock's `create_topic` takes no colour, so this is observed at the
/// function the real client calls, and the call is pinned in the source.
#[test]
fn the_topic_icon_colour_varies() {
    let colours: std::collections::BTreeSet<i32> = (0..500)
        .map(|_| teagarden_telegram::client::random_topic_icon_color())
        .collect();
    assert_eq!(colours.len(), 6, "{colours:x?}");
    for colour in &colours {
        assert!(
            [0x6FB9F0, 0xFFD67E, 0xCB86DB, 0x8EEE98, 0xFF93B2, 0xFB6F5F].contains(colour),
            "{colour:x}"
        );
    }
    let client = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../teagarden-telegram/src/client.rs"),
    )
    .unwrap();
    let production = client.split("#[cfg(test)]").next().unwrap();
    assert!(
        production.contains("icon_color: Some(random_topic_icon_color())"),
        "create_topic no longer draws its colour at random"
    );
}

/// Bot administrator titles are non-empty and vary; display names vary.
///
/// `add_bot` needs a live session, so the generators are checked where it
/// draws from them, and the promotion request that carries the title.
#[test]
fn bot_titles_and_names_vary() {
    use teagarden_telegram::bot_identity::{
        random_admin_title, random_bot_name, MAX_NAME_CHARS, MAX_RANK_CHARS,
    };
    let titles: std::collections::BTreeSet<String> =
        (0..400).map(|_| random_admin_title()).collect();
    assert!(
        titles.len() >= 25,
        "{} distinct titles in 400",
        titles.len()
    );
    for title in &titles {
        assert!(!title.trim().is_empty());
        assert!(title.chars().count() <= MAX_RANK_CHARS, "{title:?}");
        let lower = title.to_lowercase();
        for giveaway in ["bot", "storage", "relay", "vault", "sync", "teagarden"] {
            assert!(!lower.contains(giveaway), "{title:?}");
        }
    }
    let names: std::collections::BTreeSet<String> = (0..400).map(|_| random_bot_name()).collect();
    assert!(names.len() >= 100, "{} distinct names in 400", names.len());
    for name in &names {
        assert!(!name.trim().is_empty() && name.chars().count() <= MAX_NAME_CHARS);
        assert!(name.split_whitespace().count() == 2, "{name:?}");
    }
    // A username that gives the bot away is warned about.
    for username in [
        "teagarden_bot",
        "my_storage_bot",
        "quick_fox_42_bot",
        "SyncHelper",
    ] {
        assert!(
            teagarden_telegram::bot_identity::username_warning(username).is_some(),
            "{username}"
        );
    }
    assert!(teagarden_telegram::bot_identity::username_warning("maya_brooks").is_none());
}

// ---------------------------------------------------------------------------
// Client profile
// ---------------------------------------------------------------------------

/// Different installations present different profiles, none is grammers'
/// default, and an installation keeps its profile.
///
/// A profile is built from the host's own facts (the design: stable per host,
/// so the account's session list does not show a new device at each login). Two
/// installations on different hosts differ; two on one host share a profile by
/// design. The test therefore compares different hosts.
#[test]
fn installations_have_distinct_profiles_that_are_not_grammers_defaults() {
    use teagarden_telegram::client_profile::{ClientProfile, ClientProfileOverrides, HostFacts};

    fn defaults_like<T: Default>(_: &T) -> T {
        T::default()
    }
    let hosts = [
        HostFacts {
            lang: Some("en_US.UTF-8".into()),
            mac_hw_model: Some("MacBookPro18,3".into()),
            mac_version: Some("15.2".into()),
            ..HostFacts::default()
        },
        HostFacts {
            lang: Some("de_DE.UTF-8".into()),
            mac_hw_model: Some("Macmini9,1".into()),
            mac_version: Some("14.5".into()),
            ..HostFacts::default()
        },
        HostFacts {
            lang: Some("fr_FR.UTF-8".into()),
            dmi_product_name: Some("ThinkPad X1 Carbon".into()),
            os_release: Some("NAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n".into()),
            kernel_release: Some("6.8.0-45-generic".into()),
            ..HostFacts::default()
        },
        HostFacts {
            lang: Some("en_GB.UTF-8".into()),
            dmi_product_name: Some("OptiPlex 7090".into()),
            os_release: Some("NAME=\"Debian GNU/Linux\"\nVERSION_ID=\"12\"\n".into()),
            kernel_release: Some("6.1.0-18-amd64".into()),
            ..HostFacts::default()
        },
        HostFacts::default(),
    ];
    let profiles: Vec<ClientProfile> = hosts.iter().map(ClientProfile::from_facts).collect();
    for (i, a) in profiles.iter().enumerate() {
        for b in &profiles[i + 1..] {
            assert_ne!(a, b, "two hosts present one profile: {a:?}");
        }
    }
    let params: Vec<_> = profiles.iter().map(|p| p.connection_params()).collect();
    for (profile, sent) in profiles.iter().zip(&params) {
        let defaults = defaults_like(sent);
        assert_ne!(sent.device_model, defaults.device_model, "{profile:?}");
        assert_ne!(sent.system_version, defaults.system_version, "{profile:?}");
        assert_ne!(sent.app_version, defaults.app_version, "{profile:?}");
        assert_ne!(sent.app_version, "0.10.0");
        assert_eq!(sent.device_model, profile.device_model, "carried unchanged");
        assert_eq!(sent.system_version, profile.system_version);
        assert_eq!(sent.app_version, profile.app_version);
        assert_eq!(sent.lang_code, profile.lang_code);
        assert_eq!(sent.system_lang_code, profile.system_lang_code);
        assert!(
            !sent.device_model.is_empty() && !sent.system_version.is_empty(),
            "{profile:?}"
        );
    }
    // The detected profile of this very machine is not the default either.
    let here = ClientProfile::detect().connection_params();
    let defaults = defaults_like(&here);
    assert_ne!(here.device_model, defaults.device_model);
    assert_ne!(here.system_version, defaults.system_version);

    // An installation keeps what it first chose: the stored profile is reused
    // at the next login, even if the host would now answer differently.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("client-profile.json");
    let none = ClientProfileOverrides::default();
    let first = ClientProfile::load_or_create_with(&path, &none, || profiles[0].clone()).unwrap();
    let second = ClientProfile::load_or_create_with(&path, &none, || profiles[2].clone()).unwrap();
    assert_eq!(first, profiles[0]);
    assert_eq!(second, first, "the profile changed between logins");
    // Each installation's session directory has its own file.
    let other = dir.path().join("other");
    std::fs::create_dir(&other).unwrap();
    let elsewhere =
        ClientProfile::load_or_create_with(&other.join("client-profile.json"), &none, || {
            profiles[3].clone()
        })
        .unwrap();
    assert_ne!(elsewhere, first);
}

// ---------------------------------------------------------------------------
// Watcher scheduling
// ---------------------------------------------------------------------------

/// There is no fixed poll. With no push the topic is re-read after a random
/// 3 to 9 minutes; after a re-read that found documents no push announced,
/// after a random 30 to 90 seconds. Pushes wake a watcher of either form of
/// the channel id.
///
/// The watcher's own use of these delays is covered end to end under paused
/// time by `an_idle_watcher_reads_its_topic_only_on_the_slow_resync` and
/// `a_missed_push_shortens_the_next_resync`; this checks the scheduler.
#[tokio::test]
async fn the_watcher_schedule_is_random_and_has_no_fixed_poll() {
    use std::time::Duration;
    use teagarden_telegram::topic_poller::{
        resync_delay, settle_delay, short_resync_delay, RESYNC_MAX, RESYNC_MIN, SETTLE_MAX,
        SETTLE_MIN, SHORT_RESYNC_MAX, SHORT_RESYNC_MIN,
    };
    // The bounds are the design's numbers.
    assert_eq!(RESYNC_MIN, Duration::from_secs(180));
    assert_eq!(RESYNC_MAX, Duration::from_secs(540));
    assert_eq!(SHORT_RESYNC_MIN, Duration::from_secs(30));
    assert_eq!(SHORT_RESYNC_MAX, Duration::from_secs(90));
    assert_eq!(SETTLE_MIN, Duration::from_millis(500));
    assert_eq!(SETTLE_MAX, Duration::from_millis(3000));

    let slow: Vec<Duration> = (0..2_000).map(|_| resync_delay()).collect();
    let short: Vec<Duration> = (0..2_000).map(|_| short_resync_delay()).collect();
    let settle: Vec<Duration> = (0..2_000).map(|_| settle_delay()).collect();
    for (name, draws, low, high) in [
        ("resync", &slow, 180u64, 540u64),
        ("short resync", &short, 30, 90),
    ] {
        let (min, max) = (draws.iter().min().unwrap(), draws.iter().max().unwrap());
        assert!(
            *min >= Duration::from_secs(low) && *max <= Duration::from_secs(high),
            "{name}: {min:?}..{max:?}"
        );
        // Spread over the whole range, not clustered at a point or an end.
        let span = high - low;
        assert!(min.as_secs() < low + span / 10, "{name} min {min:?}");
        assert!(max.as_secs() > high - span / 10, "{name} max {max:?}");
        let distinct: std::collections::BTreeSet<_> = draws.iter().collect();
        assert!(
            distinct.len() > 1_000,
            "{name}: {} distinct",
            distinct.len()
        );
        // The old fixed timers are not among the choices.
        for fixed in [4u64, 30] {
            let at = draws
                .iter()
                .filter(|d| **d == Duration::from_secs(fixed))
                .count();
            assert!(at < 20, "{name}: {at} draws of exactly {fixed} s");
        }
        let mean = draws.iter().map(Duration::as_secs_f64).sum::<f64>() / draws.len() as f64;
        let middle = (low + high) as f64 / 2.0;
        assert!(
            (mean - middle).abs() < span as f64 / 10.0,
            "{name} mean {mean}"
        );
    }
    assert!(slow.iter().all(|d| *d > Duration::from_secs(4 * 10)));
    assert!(*settle.iter().min().unwrap() >= SETTLE_MIN);
    assert!(*settle.iter().max().unwrap() <= SETTLE_MAX);

    // The Bot API's `-100…` channel id and the bare id name one channel.
    use teagarden_telegram::topic_watch::{bare_channel_id, TopicWake};
    assert_eq!(bare_channel_id(-1_001_234_567_890), 1_234_567_890);
    assert_eq!(bare_channel_id(1_234_567_890), 1_234_567_890);
    let wake = TopicWake::new();
    let watching = wake.watch(1_234_567_890, 5);
    wake.deliver(-1_001_234_567_890, 5);
    tokio::time::timeout(Duration::from_secs(5), watching.notified())
        .await
        .expect("a push naming the -100 form wakes the watcher of the bare id");
    // A push for another topic or channel does not.
    wake.deliver(-1_001_234_567_890, 6);
    wake.deliver(-1_009_999_999_999, 5);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), watching.notified())
            .await
            .is_err(),
        "a push for another topic or channel woke the watcher"
    );
}

// ---------------------------------------------------------------------------
// Refusals: the gaps
// ---------------------------------------------------------------------------

/// A file object another computer would save, built for `opened`.
fn file_object(opened: &manager::OpenVolumeResult, path: &str, clock: u64) -> Vec<u8> {
    let mut metadata =
        legacy_v2_logical_metadata(&teagarden_core::sdo::SdoObjectMetadata::test_fixture());
    metadata.path = Some(path.into());
    metadata.size = 10;
    metadata.version_id = uuid::Uuid::new_v4();
    metadata.file_id = uuid::Uuid::new_v4();
    metadata.clock_ms = clock;
    teagarden_core::sdo::SdoFileObjectV3::encode(
        opened.config.volume_id,
        0,
        &opened.hierarchy.meta,
        metadata,
        b"never sent",
    )
    .unwrap()
}

/// A transport that holds opening keys only (the volume's root opener, which
/// `wire_seal::install` falls back to on a computer with no local keys) reads
/// the volume but refuses every publish, in memory or streamed, before a byte
/// is sent, and says which command fixes it. The five command-level refusals
/// are listed in the module documentation; this is the transport guard under
/// them, which had no test.
#[tokio::test]
async fn a_transport_with_opening_keys_only_refuses_to_publish() {
    let world = world().await;
    let reader = world.mock.fork_session();
    reader
        .install_wire_keys(world.opener())
        .expect("opening keys install");
    // Reading works.
    let (id, path) = world.crafted[0].clone();
    let sealed = reader.download_block(id).await.unwrap().data;
    let object = teagarden_core::sdo::SdoFileObjectV3::decode(
        &sealed,
        world.owner.config.volume_id,
        0,
        &world.owner.hierarchy.meta,
    )
    .unwrap();
    assert_eq!(object.metadata.path.as_deref(), Some(path.as_str()));

    let before = (world.mock.message_ids(), world.mock.uploaded_filenames());
    let object = file_object(&world.owner, "must-not-be-sent.txt", 99_000);
    let refused = [
        (
            "in-memory file object",
            reader.upload_file_object(&object, "f.tgf").await,
        ),
        ("in-memory block", reader.upload_block(&object, "b").await),
        ("standalone header", reader.upload_home(&object, "h").await),
        (
            "streamed file",
            reader
                .upload_file_source(
                    &mut teagarden_telegram::transfer::SliceSource::with_ids(&object, 7, 9),
                    "f.tgf",
                    std::time::Duration::from_secs(30),
                )
                .await,
        ),
    ];
    for (what, result) in refused {
        let error = result.expect_err(what);
        assert!(
            format!("{error}").contains("teagarden volume seal"),
            "{what}: the refusal does not name the fix: {error}"
        );
    }
    assert_eq!(
        (world.mock.message_ids(), world.mock.uploaded_filenames()),
        before,
        "a refused upload reached the wire"
    );
}

/// A computer that attached with the recovery sentence, and one that attached
/// with the password, both publish sealed documents, and each document opens
/// with every credential of the volume: the password, the recovery sentence
/// and the exported root.
#[tokio::test]
async fn a_document_from_any_attached_computer_opens_with_every_credential() {
    let world = world().await;
    let group = world.owner.config.telegram_group_id;
    let home = world.set.home();
    let openers = [
        (
            "password",
            super::super::wire_seal::credential_openers(PASSWORD.as_bytes(), false, group, home)
                .unwrap(),
        ),
        (
            "recovery sentence",
            super::super::wire_seal::credential_openers(
                world.sentence.as_bytes(),
                true,
                group,
                home,
            )
            .unwrap(),
        ),
    ];
    for (via, credential, recovery) in [
        ("password", PASSWORD.as_bytes().to_vec(), false),
        (
            "recovery sentence",
            world.sentence.clone().into_bytes(),
            true,
        ),
    ] {
        let fresh = tempfile::tempdir().unwrap();
        let computer = world.mock.fork_session();
        let attached = attach_command(
            &computer,
            group,
            home,
            &credential,
            recovery,
            fresh.path(),
            world.owner.config.sdo_owner_public_key.as_deref(),
        )
        .await
        .unwrap();
        let object = file_object(&attached, &format!("from-{}.txt", via.len()), 98_000);
        let sent = computer
            .upload_file_object(&object, "teagarden-file-v3.tgf")
            .await
            .unwrap_or_else(|e| panic!("attached with the {via}: {e}"));
        let raw = world.mock.get_raw(sent.message_id).unwrap();
        let (low, high) = grid_bucket(object.len() as u64);
        assert!((low..high).contains(&(raw.len() as u64)), "{via}");
        for (name, opener) in &openers {
            assert_eq!(
                wire::open(opener, &raw).as_deref(),
                Some(object.as_slice()),
                "a document from a computer attached with the {via} does not open with the {name}"
            );
        }
        assert!(
            wire::open(&world.opener(), &raw).is_some(),
            "{via}: not with the exported root"
        );
    }
}

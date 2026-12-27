use super::{
    reduce_records, DeviceAnnouncement, DeviceRegistry, HybridLogicalClock, SdoFileObjectV3,
    SdoKind, SdoObjectMetadataV3, SdoRecord, SDO_SEGMENT_SIZE,
};
use crate::crypto::keys::SymmetricKey;
use uuid::Uuid;

fn record(
    path: &str,
    kind: SdoKind,
    clock_ms: u64,
    clock_counter: u64,
    author: u8,
    version: u8,
) -> SdoRecord {
    SdoRecord {
        path: path.into(),
        kind,
        clock_ms,
        clock_counter,
        author_device_id: Uuid::from_bytes([author; 16]),
        version_id: Uuid::from_bytes([version; 16]),
        deleted: false,
        legacy: false,
        implicit: false,
    }
}

#[test]
fn reducer_is_order_independent_and_keeps_every_version() {
    let records = vec![
        record("note", SdoKind::File, 12, 1, 2, 4),
        record("note", SdoKind::File, 12, 1, 1, 3),
        record("note", SdoKind::File, 12, 1, 2, 4),
    ];
    let forward = reduce_records(records.clone()).unwrap();
    let reverse = reduce_records(records.into_iter().rev()).unwrap();
    assert_eq!(forward, reverse);
    assert_eq!(forward.history("note").len(), 2);
    assert_eq!(
        forward.winner("note").unwrap().version_id,
        Uuid::from_bytes([4; 16])
    );
}

#[test]
fn tombstones_and_ancestor_types_control_the_visible_tree() {
    let mut gone = record("gone", SdoKind::File, 2, 0, 1, 4);
    gone.deleted = true;
    let view = reduce_records(vec![
        record("empty", SdoKind::Directory, 1, 0, 1, 1),
        record("empty/child", SdoKind::File, 2, 0, 1, 2),
        record("gone", SdoKind::File, 1, 0, 1, 3),
        gone,
        record("collision", SdoKind::File, 1, 0, 1, 5),
        record("collision/hidden", SdoKind::File, 2, 0, 1, 6),
    ])
    .unwrap();
    assert!(view.is_visible("empty"));
    assert!(view.is_visible("empty/child"));
    assert!(!view.is_visible("gone"));
    assert!(!view.is_visible("collision/hidden"));
    assert_eq!(view.history("gone").len(), 2);
}

/// Two computers can race: one removes or renames a directory while the other
/// writes inside it. The file's record then sits under a directory whose
/// winning record is a tombstone. Every reader must hide it the same way, and
/// the tombstoned directory must not stand in as a live ancestor.
#[test]
fn a_deleted_directory_hides_what_a_concurrent_writer_put_under_it() {
    let mut gone = record("project", SdoKind::Directory, 3, 0, 1, 3);
    gone.deleted = true;
    let view = reduce_records(vec![
        record("project", SdoKind::Directory, 1, 0, 1, 1),
        record("project/kept.txt", SdoKind::File, 2, 0, 1, 2),
        gone,
        // Written by a computer that had not seen the removal, with a later clock.
        record("project/late.txt", SdoKind::File, 9, 0, 2, 4),
        record("project/sub", SdoKind::Directory, 9, 1, 2, 5),
        record("project/sub/deeper.txt", SdoKind::File, 9, 2, 2, 6),
    ])
    .unwrap();
    assert!(!view.is_visible("project"));
    for hidden in [
        "project/kept.txt",
        "project/late.txt",
        "project/sub",
        "project/sub/deeper.txt",
    ] {
        assert!(!view.is_visible(hidden), "{hidden}");
        assert!(
            !view.history(hidden).is_empty(),
            "{hidden} stays in history"
        );
    }

    // The directory comes back (a later live record): what is under it shows.
    let view = reduce_records(vec![
        record("project", SdoKind::Directory, 1, 0, 1, 1),
        record("project/late.txt", SdoKind::File, 2, 0, 2, 4),
        {
            let mut gone = record("project", SdoKind::Directory, 3, 0, 1, 3);
            gone.deleted = true;
            gone
        },
        record("project", SdoKind::Directory, 4, 0, 1, 7),
    ])
    .unwrap();
    assert!(view.is_visible("project"));
    assert!(view.is_visible("project/late.txt"));
}

#[test]
fn local_hybrid_clock_handles_rollback_and_overflow() {
    let mut clock = HybridLogicalClock::new(100, 7);
    assert_eq!(clock.tick(90).unwrap(), (100, 8));
    assert_eq!(clock.tick(101).unwrap(), (101, 0));
    assert_eq!(clock.receive(99, 10, 101).unwrap(), (101, 1));
    assert!(HybridLogicalClock::new(u64::MAX, u64::MAX)
        .tick(u64::MAX)
        .is_err());
}

/// A record can carry any clock its writer likes. Whatever arrives, the next
/// saves of this computer must get a clock, each later than the one before.
#[test]
fn no_received_clock_stops_the_saves_that_follow() {
    const M: u64 = u64::MAX;
    for remote in [
        (M, M),
        (M, M - 1),
        (M, M - 3),
        (M - 1, M),
        (M, 0),
        (500, M),
        (500, 3),
    ] {
        let mut clock = HybridLogicalClock::new(400, 2);
        let mut before = clock.receive(remote.0, remote.1, 450).unwrap();
        assert!(before > (400, 2), "{remote:?}");
        for _ in 0..5 {
            let next = clock.tick(460).unwrap();
            assert!(next > before, "{remote:?}: {next:?} after {before:?}");
            before = next;
        }
        // An exhausted clock cannot be passed; every other one is.
        if HybridLogicalClock::can_be_passed(remote.0, remote.1) {
            assert!(before > remote, "{remote:?}");
        } else {
            assert!(before.0 < 1000, "{remote:?} was taken over");
        }
    }
}

#[test]
fn an_exhausted_clock_does_not_hide_the_highest_useful_one() {
    let end = (u64::MAX, u64::MAX);
    let found = [(500, 1), end, (900, 7), (300, 0)];
    let highest = found.into_iter().fold((0, 0), HybridLogicalClock::later);
    assert_eq!(highest, (900, 7));
}

/// Earlier builds stored what they received, so the state on disk may be at its end.
#[test]
fn a_clock_stored_at_its_end_recovers() {
    let mut clock = HybridLogicalClock::new(u64::MAX, u64::MAX);
    assert_eq!(clock.tick(100).unwrap(), (100, 0));
    assert_eq!(clock.tick(100).unwrap(), (100, 1));
    let mut clock = HybridLogicalClock::new(u64::MAX, u64::MAX);
    assert!(clock.receive(200, 5, 100).unwrap() > (200, 5));
}

#[test]
fn format_three_round_trips_clock_generation_and_content() {
    let key = SymmetricKey::from_bytes([0x71; 32]);
    let metadata = SdoObjectMetadataV3 {
        authority: None,
        migration_receipt: None,
        file_id: Uuid::from_bytes([6; 16]),
        origin_message_id: None,
        path: Some("dir/hello.txt".into()),
        size: 5,
        mtime_ns: 8,
        mode: 0o600,
        version_id: Uuid::from_bytes([4; 16]),
        author_device_id: Uuid::from_bytes([5; 16]),
        previous_version_id: None,
        kind: SdoKind::File,
        key_generation: 3,
        clock_ms: 100,
        clock_counter: 2,
        saved_at_ns: 100_000_000,
        local_version: 1,
        deleted: false,
        installation_id: None,
        label: None,
        telegram_user_id: None,
        authorization_session_hash: None,
        created_at_ms: None,
        device_public_key: None,
        device_key_update: None,
        segment_size: SDO_SEGMENT_SIZE,
        segment_count: 1,
        content_sha256: hex::encode(crate::block::srb2::sha256(b"hello")),
    };
    let volume = Uuid::from_bytes([9; 16]);
    let wire = SdoFileObjectV3::encode(volume, 3, &key, metadata, b"hello").unwrap();
    let decoded = SdoFileObjectV3::decode(&wire, volume, 3, &key).unwrap();
    assert_eq!(decoded.content, b"hello");
    assert_eq!(decoded.metadata.clock_ms, 100);
    assert_eq!(decoded.metadata.key_generation, 3);
}

#[test]
fn device_registry_keeps_latest_per_installation_and_allows_duplicate_labels() {
    let first = DeviceAnnouncement {
        installation_id: Uuid::from_bytes([1; 16]),
        label: "laptop".into(),
        telegram_user_id: 50,
        authorization_session_hash: None,
        public_key: None,
        key_update: None,
        created_at_ms: 1,
        clock_ms: 1,
        clock_counter: 0,
        author_device_id: Uuid::from_bytes([1; 16]),
        version_id: Uuid::from_bytes([2; 16]),
    };
    let mut updated = first.clone();
    updated.clock_counter = 1;
    updated.version_id = Uuid::from_bytes([3; 16]);
    let other = DeviceAnnouncement {
        installation_id: Uuid::from_bytes([4; 16]),
        label: "laptop".into(),
        telegram_user_id: 50,
        authorization_session_hash: Some("private-hash".into()),
        public_key: None,
        key_update: None,
        created_at_ms: 2,
        clock_ms: 2,
        clock_counter: 0,
        author_device_id: Uuid::from_bytes([4; 16]),
        version_id: Uuid::from_bytes([5; 16]),
    };
    let registry = DeviceRegistry::from_announcements([first, other, updated]).unwrap();
    assert_eq!(registry.len(), 2);
    assert_eq!(
        registry.get(&Uuid::from_bytes([1; 16])).unwrap().label,
        "laptop"
    );
    assert_eq!(
        registry.get(&Uuid::from_bytes([1; 16])).unwrap().version_id,
        Uuid::from_bytes([3; 16])
    );
    assert_eq!(registry.resolve_label("laptop"), Err("ambiguous label"));
}

#[test]
fn legacy_versions_synthesize_missing_parents_but_explicit_records_override() {
    let mut legacy = record("old/sub/file", SdoKind::File, 500, 0, 1, 2);
    legacy.legacy = true;
    let defaults = reduce_records([legacy.clone()]).unwrap();
    assert!(defaults.is_visible("old"));
    assert!(defaults.is_visible("old/sub"));
    assert!(defaults.is_visible("old/sub/file"));

    let explicit = record("old", SdoKind::File, 0, 0, 2, 3);
    let blocked = reduce_records([legacy, explicit]).unwrap();
    assert!(!blocked.is_visible("old/sub/file"));
}

#[test]
fn header_v2_verifies_detached_signature_after_mac() {
    use super::HeaderDocument;
    use ed25519_dalek::SigningKey;
    let key = SymmetricKey::from_bytes([0x31; 32]);
    let signer = SigningKey::from_bytes(&[0x42; 32]);
    let mut header = HeaderDocument::test_fixture();
    header.format = 2;
    header.owner_public_key = Some(hex::encode(signer.verifying_key().to_bytes()));
    header.key_generation = Some(7);
    let wire = header.encode_v2(&key, &signer).unwrap();
    assert_eq!(HeaderDocument::decode(&wire, &key).unwrap(), header);
    let mut corrupt_signature = wire.clone();
    let sig_at = corrupt_signature.len() - 32 - 64;
    corrupt_signature[sig_at] ^= 1;
    assert!(HeaderDocument::decode(&corrupt_signature, &key).is_err());
}

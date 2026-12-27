//! Two computers, one volume, no locks.
//!
//! Each device here is an independent `CryptFs`: its own SQLite store, its own
//! hybrid clock and its own installation id, over its own session of one
//! shared mock topic (`MockTransport::fork_session`). A device sees the other's
//! work only the way a mount does: its watcher reads the topic past a cursor,
//! fetches each TGFV header and hands the batch to `apply_remote_sdo_batch`.
//!
//! The race is real: both devices act before either applies a batch, so
//! neither clock has observed the other. See docs/design/TDD-multi-device.md,
//! "Concurrent writers".

use super::*;
use std::collections::{BTreeMap, BTreeSet};
use teagarden_store::migrations::initialize_database;
use teagarden_store::schema::logical_tables;
use teagarden_telegram::client::ForumAdmin as _;
use teagarden_telegram::mock::MockTransport;

const VOLUME: [u8; 16] = [0x61; 16];
const ROOT: u32 = 0;

/// What a user sees: every visible path, and the bytes of every file (`None`
/// for a directory).
type Tree = BTreeMap<String, Option<Vec<u8>>>;

struct Device {
    name: &'static str,
    fs: CryptFs,
    transport: Arc<MockTransport>,
    /// Newest topic message this device's watcher has applied.
    cursor: i64,
    /// The first sealed document of the volume.
    sealed_from: i64,
    runtime: Arc<tokio::runtime::Runtime>,
}

fn seal_keys(transport: &MockTransport) {
    use teagarden_telegram::client::BlockTransport as _;
    transport
        .install_wire_keys(teagarden_core::wire::WireKeys::new(
            Some([0x11; 32]),
            Some([0x22; 32]),
            None,
            Some([0x33; 32]),
        ))
        .expect("install test wire keys");
}

/// Two devices of one volume over one topic.
fn two_devices() -> (Device, Device) {
    let runtime = Arc::new(tokio::runtime::Runtime::new().unwrap());
    let first = Arc::new(MockTransport::new());
    seal_keys(&first);
    let second = Arc::new(first.fork_session());
    seal_keys(&second);
    let (group, access_hash, topic) = {
        use teagarden_telegram::client::BlockTransport as _;
        first.channel_ref().expect("the mock topic is selected")
    };
    second
        .select_topic(group, access_hash, topic)
        .expect("select the shared topic");
    (
        Device::new("A", first, 0x62, runtime.clone()),
        Device::new("B", second, 0x63, runtime),
    )
}

impl Device {
    fn new(
        name: &'static str,
        transport: Arc<MockTransport>,
        installation: u8,
        runtime: Arc<tokio::runtime::Runtime>,
    ) -> Self {
        // The same volume keys on every device; only the installation differs.
        let conn = Connection::open_in_memory().unwrap();
        let schema = OpaqueSchema::new(SymmetricKey::from_bytes([0x42; 32]), &logical_tables());
        initialize_database(&conn, &schema).unwrap();
        let fs = CryptFs::new(
            conn,
            schema,
            SymmetricKey::from_bytes([0x43; 32]),
            SymmetricKey::from_bytes([0x44; 32]),
            1000,
            1000,
        )
        .with_block_keys(
            SymmetricKey::from_bytes([0x45; 32]),
            SymmetricKey::from_bytes([0x46; 32]),
        )
        .with_manifest_key(SymmetricKey::from_bytes([0x47; 32]))
        .with_transport(transport.clone())
        .with_runtime(runtime.handle().clone())
        .with_sdo(
            uuid::Uuid::from_bytes(VOLUME),
            uuid::Uuid::from_bytes([installation; 16]),
        );
        fs.store().insert(&Inode::root()).unwrap();
        Self {
            name,
            fs,
            transport,
            cursor: 0,
            sealed_from: 0,
            runtime,
        }
    }

    // ---- what a user does -------------------------------------------------

    fn ino(&self, path: &str) -> u64 {
        let mut ino = 1;
        for part in path.split('/') {
            ino = self
                .fs
                .store()
                .lookup(ino, part)
                .unwrap()
                .unwrap_or_else(|| panic!("{}: no {path}", self.name))
                .ino;
        }
        ino
    }

    fn parent_and_name<'a>(&self, path: &'a str) -> (u64, &'a str) {
        match path.rsplit_once('/') {
            Some((parent, name)) => (self.ino(parent), name),
            None => (1, path),
        }
    }

    fn mkdir(&self, path: &str) {
        let (parent, name) = self.parent_and_name(path);
        self.fs
            .mkdir_impl(ROOT, ROOT, parent, OsStr::new(name), 0o755)
            .unwrap_or_else(|e| panic!("{}: mkdir {path}: errno {e}", self.name));
    }

    /// `echo data > path` for a new file: create, write, close.
    fn create(&self, path: &str, data: &[u8]) {
        let (ino, fh) = self.begin(path);
        self.fs.write_impl(ino, fh, ROOT, 0, data).unwrap();
        self.close(ino, fh);
    }

    /// Create a file and keep it open for writing.
    fn begin(&self, path: &str) -> (u64, u64) {
        let (parent, name) = self.parent_and_name(path);
        let (file, fh) = self
            .fs
            .create_impl(
                ROOT,
                ROOT,
                parent,
                OsStr::new(name),
                0o644,
                libc::O_WRONLY | libc::O_CREAT,
            )
            .unwrap_or_else(|e| panic!("{}: create {path}: errno {e}", self.name));
        (file.ino, fh)
    }

    /// What close(2) of the last descriptor leads to.
    fn close(&self, ino: u64, fh: u64) {
        self.fs.flush_impl(ino, fh).unwrap();
        self.fs.release_impl(ino, fh).unwrap();
        self.fs.handles.close(fh);
    }

    /// `echo data > path` for an existing file: open with O_TRUNC, write, close.
    fn overwrite(&self, path: &str, data: &[u8]) {
        let ino = self.ino(path);
        let fh = self
            .fs
            .open_impl(ino, libc::O_WRONLY | libc::O_TRUNC, ROOT)
            .unwrap_or_else(|e| panic!("{}: open {path}: errno {e}", self.name));
        self.fs.write_impl(ino, fh, ROOT, 0, data).unwrap();
        self.fs.flush_impl(ino, fh).unwrap();
        self.fs.release_impl(ino, fh).unwrap();
        self.fs.handles.close(fh);
    }

    fn rename(&self, from: &str, to: &str) {
        let (old_parent, old_name) = self.parent_and_name(from);
        let (new_parent, new_name) = self.parent_and_name(to);
        self.fs
            .rename_impl(
                ROOT,
                old_parent,
                OsStr::new(old_name),
                new_parent,
                OsStr::new(new_name),
                0,
            )
            .unwrap_or_else(|e| panic!("{}: rename {from} {to}: errno {e}", self.name));
    }

    fn unlink(&self, path: &str) {
        let (parent, name) = self.parent_and_name(path);
        self.fs
            .unlink_impl(ROOT, parent, OsStr::new(name))
            .unwrap_or_else(|e| panic!("{}: unlink {path}: errno {e}", self.name));
    }

    fn rmdir(&self, path: &str) {
        let (parent, name) = self.parent_and_name(path);
        self.fs
            .rmdir_impl(ROOT, parent, OsStr::new(name))
            .unwrap_or_else(|e| panic!("{}: rmdir {path}: errno {e}", self.name));
    }

    // ---- the watcher ------------------------------------------------------

    /// One watcher cycle, as `start_sdo_topic_poller` does it: read every topic
    /// message past the cursor, fetch the TGFV header range of each file
    /// object, hand the ascending batch to `apply_remote_sdo_batch`, then move
    /// the cursor. Returns the number of versions that were new to this device.
    fn watch(&mut self) -> usize {
        use teagarden_telegram::client::BlockTransport as _;
        let (high_water, objects) = self.read_topic();
        if high_water <= self.cursor {
            return 0;
        }
        let unsealed = objects
            .iter()
            .map(|(message, _)| *message)
            .filter(|message| {
                *message > self.sealed_from && self.transport.was_sealed(*message) == Some(false)
            })
            .collect();
        let inserted = self
            .fs
            .apply_remote_sdo_batch_holding_back(objects, &unsealed, high_water)
            .unwrap_or_else(|e| panic!("{}: apply_remote_sdo_batch: errno {e}", self.name));
        self.cursor = high_water;
        inserted
    }

    /// What is in the topic past the cursor: the last message, and the headers.
    fn read_topic(&self) -> (i64, Vec<(i64, Vec<u8>)>) {
        use teagarden_telegram::client::BlockTransport as _;
        let transport = self.transport.clone();
        let after = self.cursor;
        self.runtime.block_on(async move {
            let batch = teagarden_telegram::topic_poller::collect_topic_batch(
                transport.as_ref(),
                // The mock's channel and topic.
                transport.channel_ref().unwrap().0,
                transport.channel_ref().unwrap().2,
                after,
                100,
            )
            .await
            .expect("read the topic");
            let mut objects = Vec::new();
            for document in batch.documents {
                let prefix = transport
                    .download_range(document.message_id, 0, 34)
                    .await
                    .unwrap();
                if prefix.get(..4) != Some(b"TGFV") {
                    continue;
                }
                assert_eq!(&prefix[4..6], &[3, 0], "file objects are format 3");
                let header_len = u32::from_le_bytes(prefix[30..34].try_into().unwrap()) as usize;
                let wire = transport
                    .download_range(document.message_id, 0, (34 + header_len) as u32)
                    .await
                    .unwrap();
                objects.push((document.message_id, wire));
            }
            (batch.high_water_id, objects)
        })
    }

    // ---- what the user sees ----------------------------------------------

    fn tree(&self) -> Tree {
        fn walk(device: &Device, ino: u64, prefix: &str, tree: &mut Tree) {
            let dir = device.fs.store().get(ino).unwrap().unwrap();
            for child in dir.children {
                let inode = device.fs.store().get(child).unwrap().unwrap();
                let path = if prefix.is_empty() {
                    inode.name.clone()
                } else {
                    format!("{prefix}/{}", inode.name)
                };
                if inode.is_dir() {
                    tree.insert(path.clone(), None);
                    walk(device, child, &path, tree);
                } else {
                    let fh = device.fs.open_impl(child, libc::O_RDONLY, ROOT).unwrap();
                    let bytes = device
                        .fs
                        .read_impl(child, fh, ROOT, 0, inode.size.max(1) as u32)
                        .unwrap_or_else(|e| panic!("{}: read {path}: errno {e}", device.name));
                    device.fs.handles.close(fh);
                    assert_eq!(bytes.len() as u64, inode.size, "{}: {path}", device.name);
                    tree.insert(path, Some(bytes));
                }
            }
        }
        let mut tree = Tree::new();
        walk(self, 1, "", &mut tree);
        tree
    }

    /// Every version this device holds, visible or not.
    fn versions(&self) -> BTreeSet<uuid::Uuid> {
        let context = self.fs.sdo_context.unwrap();
        SdoVersionStore::new(&self.fs.conn, &self.fs.schema)
            .list_all()
            .unwrap()
            .into_iter()
            .map(|stored| {
                decode_stored_sdo_header(
                    &stored.wire,
                    context.volume_id,
                    &self.fs.meta_key,
                    &self.fs.sdo_generation_meta_keys,
                )
                .unwrap()
                .portable_record()
                .unwrap()
                .record
                .version_id
            })
            .collect()
    }

    /// The (path, version) pairs a directory-tree-independent reduction picks.
    fn winner_of(&self, path: &str) -> Option<uuid::Uuid> {
        let context = self.fs.sdo_context.unwrap();
        let records = SdoVersionStore::new(&self.fs.conn, &self.fs.schema)
            .list_all()
            .unwrap()
            .into_iter()
            .map(|stored| {
                decode_stored_sdo_header(
                    &stored.wire,
                    context.volume_id,
                    &self.fs.meta_key,
                    &self.fs.sdo_generation_meta_keys,
                )
                .unwrap()
                .portable_record()
                .unwrap()
                .record
            });
        teagarden_core::sdo::reduce_records(records)
            .unwrap()
            .winner(path)
            .map(|record| record.version_id)
    }
}

/// Run both watchers until neither finds anything new.
fn settle(a: &mut Device, b: &mut Device) {
    for _ in 0..8 {
        let moved = a.watch() + b.watch();
        if moved == 0 && a.cursor == b.cursor {
            return;
        }
    }
    panic!("the devices did not settle");
}

fn assert_converged(a: &Device, b: &Device) -> Tree {
    let (left, right) = (a.tree(), b.tree());
    assert_eq!(left, right, "the two devices show different trees");
    assert_eq!(
        a.versions(),
        b.versions(),
        "the two devices hold different histories"
    );
    left
}

/// Make the next local write get a later wall-clock time than anything so far.
fn later() {
    std::thread::sleep(Duration::from_millis(5));
}

fn text(tree: &Tree, path: &str) -> String {
    String::from_utf8(
        tree.get(path)
            .unwrap_or_else(|| panic!("{path} is not in {:?}", tree.keys()))
            .clone()
            .unwrap_or_else(|| panic!("{path} is a directory")),
    )
    .unwrap()
}

#[test]
fn a_new_file_reaches_the_other_device_and_its_own_echo_changes_nothing() {
    let (mut a, mut b) = two_devices();
    a.create("hello.txt", b"from A");
    assert_eq!(b.watch(), 1);
    assert_eq!(text(&b.tree(), "hello.txt"), "from A");
    // A's own upload comes back through its watcher: nothing is new.
    assert_eq!(a.watch(), 0);
    settle(&mut a, &mut b);
    assert_converged(&a, &b);
}

#[test]
fn two_devices_create_edit_rename_and_delete_at_once_and_converge() {
    let (mut a, mut b) = two_devices();
    // Shared starting point.
    a.mkdir("docs");
    a.create("docs/plan.txt", b"plan v1");
    a.create("docs/old.txt", b"old");
    a.create("top.txt", b"top");
    a.create("remove-me.txt", b"bye");
    settle(&mut a, &mut b);
    assert_converged(&a, &b);

    // Both act before either has seen the other.
    a.overwrite("docs/plan.txt", b"plan v2 by A");
    a.create("docs/from-a.txt", b"made on A");
    a.rename("top.txt", "renamed-on-a.txt");
    a.unlink("remove-me.txt");

    b.create("docs/from-b.txt", b"made on B");
    b.mkdir("b-folder");
    b.create("b-folder/inside.txt", b"inside");
    b.mkdir("b-empty");
    b.rename("docs/old.txt", "docs/older.txt");

    // Before the watchers run, the two trees really differ.
    assert_ne!(a.tree(), b.tree());

    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);

    assert_eq!(text(&tree, "docs/plan.txt"), "plan v2 by A");
    assert_eq!(text(&tree, "docs/from-a.txt"), "made on A");
    assert_eq!(text(&tree, "docs/from-b.txt"), "made on B");
    assert_eq!(text(&tree, "renamed-on-a.txt"), "top");
    assert_eq!(text(&tree, "docs/older.txt"), "old");
    assert_eq!(text(&tree, "b-folder/inside.txt"), "inside");
    assert!(tree.contains_key("b-empty") && tree["b-empty"].is_none());
    for gone in ["top.txt", "remove-me.txt", "docs/old.txt"] {
        assert!(!tree.contains_key(gone), "{gone} should be gone");
    }
}

#[test]
fn the_last_write_to_one_file_wins_and_both_versions_stay_in_history() {
    let (mut a, mut b) = two_devices();
    a.create("shared.txt", b"v0");
    settle(&mut a, &mut b);

    a.overwrite("shared.txt", b"A's edit");
    later();
    b.overwrite("shared.txt", b"B's edit");
    // Each sees only its own edit until the watchers run.
    assert_eq!(text(&a.tree(), "shared.txt"), "A's edit");
    assert_eq!(text(&b.tree(), "shared.txt"), "B's edit");

    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert_eq!(text(&tree, "shared.txt"), "B's edit", "B wrote last");
    assert_eq!(a.winner_of("shared.txt"), b.winner_of("shared.txt"));

    // v0, A's edit and B's edit are all kept, on both devices.
    let identity = |device: &Device| {
        SdoIdentityStore::new(&device.fs.conn, &device.fs.schema, &device.fs.meta_key)
            .get(device.ino("shared.txt"))
            .unwrap()
            .unwrap()
    };
    assert_eq!(identity(&a).latest_version_id, a.winner_of("shared.txt"));
    assert_eq!(identity(&b).latest_version_id, b.winner_of("shared.txt"));
    let history = |device: &Device| -> usize {
        let context = device.fs.sdo_context.unwrap();
        SdoVersionStore::new(&device.fs.conn, &device.fs.schema)
            .list_all()
            .unwrap()
            .into_iter()
            .filter(|stored| {
                decode_stored_sdo_header(
                    &stored.wire,
                    context.volume_id,
                    &device.fs.meta_key,
                    &device.fs.sdo_generation_meta_keys,
                )
                .unwrap()
                .portable_record()
                .unwrap()
                .record
                .path
                    == "shared.txt"
            })
            .count()
    };
    assert_eq!(history(&a), 3);
    assert_eq!(history(&b), 3);
}

#[test]
fn a_delete_racing_an_edit_leaves_the_same_file_state_on_both() {
    let (mut a, mut b) = two_devices();
    a.create("contested.txt", b"v0");
    settle(&mut a, &mut b);

    a.unlink("contested.txt");
    later();
    b.overwrite("contested.txt", b"edited while A deleted");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    // B's edit is the later write, so it beats A's tombstone: no data is lost
    // to a delete that had not seen the edit.
    assert_eq!(text(&tree, "contested.txt"), "edited while A deleted");

    // The other way round: the delete is the later write, and it wins.
    b.overwrite("contested.txt", b"v2");
    settle(&mut a, &mut b);
    later();
    b.unlink("contested.txt");
    later();
    a.overwrite(
        "contested.txt",
        b"A edits an already-deleted file's old copy",
    );
    later();
    a.unlink("contested.txt");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert!(!tree.contains_key("contested.txt"));
}

/// A directory rename publishes its descendants under the new name and
/// tombstones the old paths; a file another device created inside the old
/// directory meanwhile has a path under that tombstone.
#[test]
fn a_directory_rename_racing_a_file_create_inside_it_converges() {
    let (mut a, mut b) = two_devices();
    a.mkdir("project");
    a.create("project/main.txt", b"main");
    a.mkdir("project/sub");
    a.create("project/sub/leaf.txt", b"leaf");
    settle(&mut a, &mut b);

    a.rename("project", "project-2");
    b.create("project/late.txt", b"created while A renamed the folder");
    b.create("project/sub/late-leaf.txt", b"deeper");

    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);

    // The renamed tree is whole on both devices.
    assert_eq!(text(&tree, "project-2/main.txt"), "main");
    assert_eq!(text(&tree, "project-2/sub/leaf.txt"), "leaf");
    assert!(!tree.contains_key("project"));
    // The late files were written under a directory that no longer exists
    // (TDD-multi-device, "Directories"): they are not shown, on either device,
    // but both devices still hold their versions.
    assert!(!tree.contains_key("project/late.txt"));
    assert!(!tree.contains_key("project/sub/late-leaf.txt"));
    let late_a = a
        .winner_of("project/late.txt")
        .expect("A keeps the version");
    assert_eq!(Some(late_a), b.winner_of("project/late.txt"));
    assert!(a.winner_of("project/sub/late-leaf.txt").is_some());
    assert!(b.winner_of("project/sub/late-leaf.txt").is_some());
}

/// The more common form of the same race: an edit, not a create, under the
/// folder the other computer renames.
#[test]
fn an_edit_inside_a_folder_another_device_renames_converges() {
    let (mut a, mut b) = two_devices();
    a.mkdir("project");
    a.create("project/main.txt", b"main v1");
    settle(&mut a, &mut b);

    a.rename("project", "project-2");
    later();
    b.overwrite("project/main.txt", b"main v2 by B");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    // The rename moved the content A had seen. B's edit is under the old,
    // now-deleted folder: it is kept in history, not shown.
    assert_eq!(text(&tree, "project-2/main.txt"), "main v1");
    assert!(!tree.contains_key("project/main.txt"));
    assert!(b.winner_of("project/main.txt").is_some());
}

#[test]
fn a_file_and_a_folder_created_at_one_path_converge() {
    let (mut a, mut b) = two_devices();
    a.create("clash", b"a file");
    later();
    b.mkdir("clash");
    b.create("clash/inside.txt", b"inside the folder");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    // One record wins the path, the same on both. Whatever lost is hidden.
    assert!(tree.contains_key("clash"));
    assert_eq!(
        tree.contains_key("clash/inside.txt"),
        tree["clash"].is_none(),
        "children are shown exactly when the folder won the path"
    );
}

#[test]
fn both_devices_renaming_one_file_differently_keeps_both_names() {
    let (mut a, mut b) = two_devices();
    a.create("draft.txt", b"draft");
    settle(&mut a, &mut b);
    a.rename("draft.txt", "final-a.txt");
    b.rename("draft.txt", "final-b.txt");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert!(!tree.contains_key("draft.txt"));
    assert_eq!(text(&tree, "final-a.txt"), "draft");
    assert_eq!(text(&tree, "final-b.txt"), "draft");
}

#[test]
fn both_devices_creating_one_path_keeps_the_later_write_and_both_versions() {
    let (mut a, mut b) = two_devices();
    a.create("same.txt", b"A got here first");
    later();
    b.create("same.txt", b"B got here second");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert_eq!(text(&tree, "same.txt"), "B got here second");
    assert_eq!(a.versions().len(), 2);
}

#[test]
fn a_directory_removed_on_one_device_while_the_other_fills_it_converges() {
    let (mut a, mut b) = two_devices();
    a.mkdir("scratch");
    settle(&mut a, &mut b);

    a.rmdir("scratch");
    b.create("scratch/note.txt", b"written into a folder A removed");
    settle(&mut a, &mut b);
    assert_converged(&a, &b);
}

#[test]
fn a_device_that_was_away_catches_up_in_one_batch() {
    let (mut a, mut b) = two_devices();
    a.mkdir("d");
    for i in 0..5 {
        a.create(&format!("d/f{i}.txt"), format!("file {i}").as_bytes());
    }
    a.rename("d/f0.txt", "d/zero.txt");
    a.unlink("d/f1.txt");
    a.overwrite("d/f2.txt", b"two, edited");
    // B has not looked at the topic once.
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert_eq!(text(&tree, "d/zero.txt"), "file 0");
    assert_eq!(text(&tree, "d/f2.txt"), "two, edited");
    assert!(!tree.contains_key("d/f1.txt"));
}

/// One computer deletes and re-creates a name; the other reads the topic
/// between every step, so each step is its own batch.
#[test]
fn a_name_deleted_and_recreated_again_and_again_reaches_the_other_device() {
    let (mut a, mut b) = two_devices();
    for round in 0..3 {
        a.create("x.txt", format!("round {round}").as_bytes());
        settle(&mut a, &mut b);
        assert_eq!(text(&b.tree(), "x.txt"), format!("round {round}"));
        later();
        a.unlink("x.txt");
        settle(&mut a, &mut b);
        assert!(!b.tree().contains_key("x.txt"));
        later();
    }
    assert_converged(&a, &b);
}

/// A file becomes a folder of the same name, and back, one step per batch.
#[test]
fn a_file_replaced_by_a_folder_of_the_same_name_reaches_the_other_device() {
    let (mut a, mut b) = two_devices();
    a.create("thing", b"a file");
    settle(&mut a, &mut b);
    later();
    a.unlink("thing");
    a.mkdir("thing");
    a.create("thing/inside.txt", b"in the folder");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert!(tree["thing"].is_none());
    assert_eq!(text(&tree, "thing/inside.txt"), "in the folder");

    later();
    a.unlink("thing/inside.txt");
    a.rmdir("thing");
    a.create("thing", b"a file again");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert_eq!(text(&tree, "thing"), "a file again");
}

/// A file renamed on one device and edited on the other, the edit written
/// last: the rename moved what A had seen, the edit wins the old path.
#[test]
fn an_edit_racing_a_file_rename_leaves_both_the_moved_and_the_edited_file() {
    let (mut a, mut b) = two_devices();
    a.create("note.txt", b"v1");
    settle(&mut a, &mut b);
    a.rename("note.txt", "renamed.txt");
    later();
    b.overwrite("note.txt", b"v2 by B");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert_eq!(text(&tree, "renamed.txt"), "v1");
    assert_eq!(text(&tree, "note.txt"), "v2 by B");
}

/// How most editors save: write a temporary file, sync, close, rename it over the
/// old one. A new file has no version until it is saved, and a change that arrives
/// before that must not take it out of its folder. The device's own saves come
/// back the same way, so one computer is enough.
#[test]
fn a_file_saved_through_a_temporary_one_survives_changes_that_arrive_meanwhile() {
    type Change = fn(&Device);
    let changes: [(&str, Change); 5] = [
        ("a new file", |d| d.create("other.txt", b"other")),
        ("a new folder", |d| d.mkdir("new")),
        ("a renamed folder", |d| d.rename("elsewhere", "moved")),
        ("a deleted file", |d| d.unlink("elsewhere/old.txt")),
        ("an edit of the target", |d| {
            d.overwrite("folder/final.txt", b"theirs")
        }),
    ];
    for own_echo in [false, true] {
        for (what, change) in changes {
            for written_before in ["", "part one, "] {
                let case = format!("{what}, own echo: {own_echo}, before: {written_before:?}");
                let (mut a, mut b) = two_devices();
                a.mkdir("folder");
                a.create("folder/final.txt", b"old");
                a.mkdir("elsewhere");
                a.create("elsewhere/old.txt", b"old");
                settle(&mut a, &mut b);

                let (ino, fh) = a.begin("folder/draft.tmp");
                if !written_before.is_empty() {
                    let part = written_before.as_bytes();
                    a.fs.write_impl(ino, fh, ROOT, 0, part).unwrap();
                }
                change(if own_echo { &a } else { &b });
                a.watch();
                assert_eq!(a.ino("folder/draft.tmp"), ino, "{case}");

                let at = written_before.len() as i64;
                a.fs.write_impl(ino, fh, ROOT, at, b"the rest").unwrap();
                a.fs.fsync_impl(ino, fh).unwrap();
                a.close(ino, fh);
                let content = format!("{written_before}the rest");
                assert_eq!(text(&a.tree(), "folder/draft.tmp"), content, "{case}");

                a.rename("folder/draft.tmp", "folder/final.txt");
                settle(&mut a, &mut b);
                let tree = assert_converged(&a, &b);
                assert_eq!(text(&tree, "folder/final.txt"), content, "{case}");
                assert!(!tree.contains_key("folder/draft.tmp"), "{case}");
            }
        }
    }
}

/// The folder itself goes away on the other device while a new file is written in it.
/// The rule for folders holds: hidden, and kept. The program is told that its file is
/// not there.
#[test]
fn a_new_file_in_a_folder_that_was_renamed_meanwhile_is_hidden_and_kept() {
    let (mut a, mut b) = two_devices();
    a.mkdir("folder");
    settle(&mut a, &mut b);
    let (ino, fh) = a.begin("folder/draft.tmp");
    a.fs.write_impl(ino, fh, ROOT, 0, b"draft").unwrap();
    later();
    b.rename("folder", "moved");
    a.watch();
    assert_eq!(a.fs.fsync_impl(ino, fh), Err(libc::ENOENT));
    a.close(ino, fh);
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert_eq!(tree.keys().collect::<Vec<_>>(), ["moved"]);
    let kept = a.winner_of("folder/draft.tmp").expect("kept");
    assert!(b.versions().contains(&kept));
}

/// What a device was told of its hidden saves, one entry for each time.
fn hear_of_hidden_saves(device: &mut Device) -> std::sync::mpsc::Receiver<Vec<HiddenSave>> {
    let (tell, told) = std::sync::mpsc::channel();
    device.fs.on_hidden_saves = Some(Box::new(move |saves| tell.send(saves.to_vec()).unwrap()));
    told
}

/// A save that was reported as done and is then hidden with its folder is told to the
/// one who saved it, once, and only there. When the folder is there again, so is it.
#[test]
fn a_save_that_is_hidden_with_its_folder_is_told_where_it_was_saved() {
    for deleted in [true, false] {
        let (mut a, mut b) = two_devices();
        let (told_a, told_b) = (hear_of_hidden_saves(&mut a), hear_of_hidden_saves(&mut b));
        a.mkdir("folder");
        a.mkdir("folder/deep");
        settle(&mut a, &mut b);
        for told in [&told_a, &told_b] {
            assert_eq!(
                told.try_iter().collect::<Vec<_>>(),
                [vec![]],
                "none at first"
            );
        }
        a.create("folder/deep/new.txt", b"saved");
        a.create("folder/deep/empty.txt", b"");
        later();
        if deleted {
            b.rmdir("folder/deep");
            b.rmdir("folder");
        } else {
            b.rename("folder", "moved");
        }
        settle(&mut a, &mut b);
        assert!(!a.tree().contains_key("folder/deep/new.txt"));
        let told: Vec<_> = told_a.try_iter().collect();
        let [saves] = &told[..] else {
            panic!("told {} times: {told:?}", told.len());
        };
        let [save] = &saves[..] else {
            panic!("{saves:?}");
        };
        assert_eq!(Some(save.version_id), a.winner_of("folder/deep/new.txt"));
        assert_eq!((save.path.as_str(), save.size), ("folder/deep/new.txt", 5));
        assert_eq!(save.folder, "folder");
        assert_eq!(save.folder_gone_by.as_bytes(), &[0x63; 16]);
        assert!(save.folder_gone_at_ms > save.saved_at_ms);

        b.create("other.txt", b"something else");
        settle(&mut a, &mut b);
        assert_eq!(told_a.try_iter().count(), 0, "told again");
        b.mkdir("folder");
        b.mkdir("folder/deep");
        settle(&mut a, &mut b);
        assert_eq!(told_a.try_iter().last(), Some(vec![]));
        assert_eq!(
            text(&assert_converged(&a, &b), "folder/deep/new.txt"),
            "saved"
        );
        assert_eq!(told_b.try_iter().count(), 0, "told on the other device");
    }
}

/// Nothing is told of a folder that was deleted here, nor of content that is shown under
/// another name, nor of a file that somebody has deleted itself.
#[test]
fn what_is_not_missing_is_not_told_as_hidden() {
    let (mut a, mut b) = two_devices();
    let told = hear_of_hidden_saves(&mut a);
    a.mkdir("folder");
    a.create("folder/known.txt", b"known to both");
    settle(&mut a, &mut b);
    assert_eq!(told.try_iter().count(), 1, "none at first");
    // The same content once more, later than a rename that is not known here.
    b.rename("folder", "moved");
    later();
    a.overwrite("folder/known.txt", b"known to both");
    settle(&mut a, &mut b);
    assert_eq!(
        text(&assert_converged(&a, &b), "moved/known.txt"),
        "known to both"
    );
    assert_eq!(told.try_iter().count(), 0, "it is shown as moved/known.txt");
    b.unlink("moved/known.txt");
    b.rmdir("moved");
    a.mkdir("mine");
    settle(&mut a, &mut b);
    b.create("mine/theirs.txt", b"theirs");
    a.rmdir("mine");
    settle(&mut a, &mut b);
    // Only the save in the renamed folder, once nothing shows its content any more.
    let told: Vec<_> = told.try_iter().collect();
    let paths = |saves: &Vec<HiddenSave>| -> Vec<String> {
        saves.iter().map(|save| save.path.clone()).collect()
    };
    assert_eq!(
        told.iter().map(paths).collect::<Vec<_>>(),
        [["folder/known.txt"]]
    );
}

/// When a deletion on the other device is read here, seen from a save.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Read {
    WhileWriting,
    BeforeTheEnd,
    AfterTheSave,
}

/// The other device deletes a file that is being saved here. The save ends after the
/// deletion, so it is the later of the two, whenever its writing began. It is there as
/// soon as it is reported, and it stays, also if the deletion was not read before.
#[test]
fn a_save_that_ends_after_a_deletion_elsewhere_brings_the_file_back() {
    for deleted_before_the_writing in [true, false] {
        for read in [Read::WhileWriting, Read::BeforeTheEnd, Read::AfterTheSave] {
            let case = format!("deleted first: {deleted_before_the_writing}, read {read:?}");
            let (mut a, mut b) = two_devices();
            a.create("open.txt", b"old");
            settle(&mut a, &mut b);
            let ino = a.ino("open.txt");
            let fh = a.fs.open_impl(ino, libc::O_RDWR, ROOT).unwrap();
            if deleted_before_the_writing {
                b.unlink("open.txt");
                later();
            }
            a.fs.write_impl(ino, fh, ROOT, 0, b"new").unwrap();
            later();
            if !deleted_before_the_writing {
                b.unlink("open.txt");
                later();
            }
            if read == Read::WhileWriting {
                a.watch();
            }
            a.fs.write_impl(ino, fh, ROOT, 3, b" more").unwrap();
            if read == Read::BeforeTheEnd {
                a.watch();
            }
            a.fs.fsync_impl(ino, fh).unwrap();
            // At once, and not only when the save has come back from Telegram.
            assert_eq!(text(&a.tree(), "open.txt"), "new more", "{case}");
            // The file that is open is still the one under the name.
            a.fs.write_impl(ino, fh, ROOT, 8, b" and more").unwrap();
            a.close(ino, fh);
            assert_eq!(text(&a.tree(), "open.txt"), "new more and more", "{case}");
            settle(&mut a, &mut b);
            let tree = assert_converged(&a, &b);
            assert_eq!(text(&tree, "open.txt"), "new more and more", "{case}");
        }
    }
}

/// Holding a file open is no change, however long, and neither is closing it. What was
/// saved before the deletion is older than the deletion.
#[test]
fn a_file_that_is_only_held_open_does_not_come_back() {
    for saved_before in [false, true] {
        for read_before_the_close in [false, true] {
            let case = format!("saved: {saved_before}, read: {read_before_the_close}");
            let (mut a, mut b) = two_devices();
            a.create("open.txt", b"old");
            settle(&mut a, &mut b);
            let ino = a.ino("open.txt");
            let fh = a.fs.open_impl(ino, libc::O_RDWR, ROOT).unwrap();
            if saved_before {
                a.fs.write_impl(ino, fh, ROOT, 0, b"new").unwrap();
                a.fs.fsync_impl(ino, fh).unwrap();
            }
            later();
            b.unlink("open.txt");
            later();
            if read_before_the_close {
                a.watch();
            }
            a.close(ino, fh);
            settle(&mut a, &mut b);
            let tree = assert_converged(&a, &b);
            assert!(tree.is_empty(), "{case}: {:?}", tree.keys());
            let versions = if saved_before { 3 } else { 2 };
            assert_eq!(a.versions().len(), versions, "{case}");
        }
    }
}

/// The clock of the device that deletes is minutes ahead. What this device has read is
/// older than what it saves from then on, whatever the clocks say. What it has not read
/// is compared by the clocks alone, and the one that is ahead wins: a known limit.
#[test]
fn a_deletion_by_a_device_whose_clock_is_ahead_is_older_once_it_was_read() {
    const AHEAD: u64 = 5 * 60 * 1000;
    for read_before_the_end in [true, false] {
        let (mut a, mut b) = two_devices();
        a.create("open.txt", b"old");
        settle(&mut a, &mut b);
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
        let ahead = now.as_millis() as u64 + AHEAD;
        b.fs.observe_sdo_clock(ahead, 0).unwrap();
        let ino = a.ino("open.txt");
        let flags = libc::O_WRONLY | libc::O_TRUNC;
        let fh = a.fs.open_impl(ino, flags, ROOT).unwrap();
        b.unlink("open.txt");
        if read_before_the_end {
            a.watch();
        }
        later();
        a.fs.write_impl(ino, fh, ROOT, 0, b"new").unwrap();
        a.close(ino, fh);
        assert_eq!(text(&a.tree(), "open.txt"), "new");
        settle(&mut a, &mut b);
        let tree = assert_converged(&a, &b);
        assert_eq!(tree.contains_key("open.txt"), read_before_the_end);
        assert_eq!(a.versions().len(), 3, "the save is kept either way");
    }
}

/// A save that did not get through keeps its place when it is tried again: it may have
/// arrived all the same, and one version cannot have two times. If the file was deleted
/// in between, the second try does not report a file that is not there.
#[test]
fn a_save_tried_again_after_a_deletion_is_not_reported_as_there() {
    let (mut a, mut b) = two_devices();
    a.create("open.txt", b"old");
    settle(&mut a, &mut b);
    let ino = a.ino("open.txt");
    let fh = a.fs.open_impl(ino, libc::O_RDWR, ROOT).unwrap();
    a.fs.write_impl(ino, fh, ROOT, 0, b"new").unwrap();
    *a.transport.fail_uploads.lock().unwrap() = Some("offline".into());
    assert_eq!(a.fs.fsync_impl(ino, fh), Err(libc::EIO));
    *a.transport.fail_uploads.lock().unwrap() = None;
    later();
    b.unlink("open.txt");
    a.watch();
    assert_eq!(a.fs.fsync_impl(ino, fh), Err(libc::ENOENT));
    a.close(ino, fh);
    settle(&mut a, &mut b);
    assert!(assert_converged(&a, &b).is_empty());
    assert_eq!(a.versions().len(), 3, "the save is kept");
}

/// A crash right after a file was created leaves an empty file to be published by the
/// next mount. It is as old as its creation, and replaces nothing that came later.
#[test]
fn an_empty_file_left_by_a_crash_does_not_replace_a_later_one() {
    let (mut a, mut b) = two_devices();
    let (_, fh) = a.begin("new.txt");
    a.fs.handles.close(fh);
    later();
    b.create("new.txt", b"theirs");
    later();
    assert_eq!(a.fs.retry_pending_sdo_writes(), Ok(1));
    settle(&mut a, &mut b);
    assert_eq!(text(&assert_converged(&a, &b), "new.txt"), "theirs");
}

/// The same with a folder that takes the name of the file, and with a rename of the
/// file: a save that was begun later stands under its name as soon as it is done.
#[test]
fn a_file_replaced_or_renamed_elsewhere_while_it_is_written_here_is_there_at_once() {
    type Change = fn(&Device);
    let changes: [(&str, Change); 2] = [
        ("replaced by a folder", |b| {
            b.unlink("open.txt");
            b.mkdir("open.txt");
            b.create("open.txt/inside", b"inside");
        }),
        ("renamed", |b| b.rename("open.txt", "moved.txt")),
    ];
    for (what, change) in changes {
        let (mut a, mut b) = two_devices();
        a.create("open.txt", b"old");
        settle(&mut a, &mut b);
        change(&b);
        later();
        let ino = a.ino("open.txt");
        let flags = libc::O_WRONLY | libc::O_TRUNC;
        let fh = a.fs.open_impl(ino, flags, ROOT).unwrap();
        a.watch();
        a.fs.write_impl(ino, fh, ROOT, 0, b"new").unwrap();
        a.close(ino, fh);
        let at_once = a.tree();
        assert_eq!(text(&at_once, "open.txt"), "new", "{what}");
        settle(&mut a, &mut b);
        assert_eq!(assert_converged(&a, &b), at_once, "{what}");
    }
}

/// The save fails, and the program is told. A file that was deleted elsewhere does
/// not stay in the folder for a save that did not get through.
#[test]
fn a_file_deleted_elsewhere_whose_save_failed_leaves_with_the_next_change() {
    let (mut a, mut b) = two_devices();
    a.create("open.txt", b"old");
    settle(&mut a, &mut b);
    b.unlink("open.txt");
    later();
    let ino = a.ino("open.txt");
    let flags = libc::O_WRONLY | libc::O_TRUNC;
    let fh = a.fs.open_impl(ino, flags, ROOT).unwrap();
    a.watch();
    a.fs.write_impl(ino, fh, ROOT, 0, b"new").unwrap();
    *a.transport.fail_uploads.lock().unwrap() = Some("offline".into());
    assert_eq!(a.fs.flush_impl(ino, fh), Err(libc::EIO));
    let _ = a.fs.release_impl(ino, fh);
    a.fs.handles.close(fh);
    *a.transport.fail_uploads.lock().unwrap() = None;
    b.create("other.txt", b"other");
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert_eq!(tree.keys().collect::<Vec<_>>(), ["other.txt"]);

    // The program knows that the save failed: the next mount does not send it.
    assert_eq!(a.fs.retry_pending_sdo_writes(), Ok(0));
    settle(&mut a, &mut b);
    assert_eq!(assert_converged(&a, &b), tree);
}

/// Without a connection each change is refused, and the program is told so. When the
/// connection is back, and after another mount, none of them may appear as if it had
/// been accepted, and the saves that the other computer made meanwhile stand.
#[test]
fn a_change_that_was_refused_never_appears_later() {
    for other_saves in [false, true] {
        let (mut a, mut b) = two_devices();
        for name in ["saved.txt", "edited.txt", "renamed.txt", "deleted.txt"] {
            a.create(name, b"old");
        }
        settle(&mut a, &mut b);

        *a.transport.fail_uploads.lock().unwrap() = Some("offline".into());
        let refused = |ino: u64, fh: u64| {
            assert_eq!(a.fs.flush_impl(ino, fh), Err(libc::EIO));
            assert_eq!(a.fs.release_impl(ino, fh), Err(libc::EIO));
            a.fs.handles.close(fh);
        };
        let saved = a.ino("saved.txt");
        let truncate = libc::O_WRONLY | libc::O_TRUNC;
        let fh = a.fs.open_impl(saved, truncate, ROOT).unwrap();
        a.fs.write_impl(saved, fh, ROOT, 0, b"refused").unwrap();
        refused(saved, fh);
        let edited = a.ino("edited.txt");
        let fh = a.fs.open_impl(edited, libc::O_RDWR, ROOT).unwrap();
        a.fs.write_impl(edited, fh, ROOT, 3, b" and more").unwrap();
        refused(edited, fh);
        let (new, fh) = a.begin("new.txt");
        a.fs.write_impl(new, fh, ROOT, 0, b"refused").unwrap();
        refused(new, fh);
        let name = OsStr::new;
        let to = name("other.txt");
        let rename = a.fs.rename_impl(ROOT, 1, name("renamed.txt"), 1, to, 0);
        assert_eq!(rename, Err(libc::EIO));
        let unlink = a.fs.unlink_impl(ROOT, 1, name("deleted.txt"));
        assert_eq!(unlink, Err(libc::EIO));
        let mkdir = a.fs.mkdir_impl(ROOT, ROOT, 1, name("folder"), 0o755);
        assert_eq!(mkdir.map(|_| ()), Err(libc::EIO));

        // The computer whose changes were refused shows what is in the volume, also
        // while it has no connection.
        a.fs.apply_pending_sdo_poll().unwrap();
        let mut want: BTreeMap<&str, &str> = ["saved", "edited", "renamed", "deleted"]
            .into_iter()
            .zip(["old"; 4])
            .collect();
        let shown = |tree: &Tree| -> BTreeMap<String, String> {
            let names = tree.keys();
            names
                .map(|name| (name.replace(".txt", ""), text(tree, name)))
                .collect()
        };
        let as_wanted = |want: &BTreeMap<&str, &str>| -> BTreeMap<String, String> {
            want.iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect()
        };
        assert_eq!(shown(&a.tree()), as_wanted(&want));
        later();
        if other_saves {
            for name in ["saved", "edited", "renamed", "deleted"] {
                b.overwrite(&format!("{name}.txt"), b"theirs");
                want.insert(name, "theirs");
            }
        }
        *a.transport.fail_uploads.lock().unwrap() = None;
        settle(&mut a, &mut b);
        assert_eq!(shown(&assert_converged(&a, &b)), as_wanted(&want));

        let before = a.versions();
        assert_eq!(a.fs.retry_pending_sdo_writes(), Ok(0));
        settle(&mut a, &mut b);
        assert_eq!(shown(&assert_converged(&a, &b)), as_wanted(&want));
        assert_eq!(a.versions(), before, "nothing was sent");
        let set_aside = std::fs::read_dir(a.fs.spool_root().join("quarantine")).unwrap();
        assert_eq!(set_aside.count(), 3, "what was refused can still be had");
    }
}

/// The program that saved is told no and killed before it closes the file, and with it
/// the mount. The next mount knows of the no, and does not send the save.
#[test]
fn a_kill_after_the_refusal_does_not_send_the_save() {
    let (mut a, mut b) = two_devices();
    a.create("open.txt", b"old");
    settle(&mut a, &mut b);
    let ino = a.ino("open.txt");
    let truncate = libc::O_WRONLY | libc::O_TRUNC;
    let fh = a.fs.open_impl(ino, truncate, ROOT).unwrap();
    a.fs.write_impl(ino, fh, ROOT, 0, b"refused").unwrap();
    *a.transport.fail_uploads.lock().unwrap() = Some("offline".into());
    assert_eq!(a.fs.flush_impl(ino, fh), Err(libc::EIO));
    *a.transport.fail_uploads.lock().unwrap() = None;
    a.fs.handles.close(fh);
    assert_eq!(a.fs.retry_pending_sdo_writes(), Ok(0));
    a.fs.apply_pending_sdo_poll().unwrap();
    settle(&mut a, &mut b);
    assert_eq!(text(&assert_converged(&a, &b), "open.txt"), "old");
}

/// The program is told no, tries again while it has the file open, and is told yes.
/// Then the save counts, also after another mount.
#[test]
fn a_refused_save_that_is_tried_again_and_accepted_counts() {
    let (mut a, mut b) = two_devices();
    a.create("open.txt", b"old");
    settle(&mut a, &mut b);
    let ino = a.ino("open.txt");
    let fh = a.fs.open_impl(ino, libc::O_RDWR, ROOT).unwrap();
    a.fs.write_impl(ino, fh, ROOT, 0, b"new").unwrap();
    *a.transport.fail_uploads.lock().unwrap() = Some("offline".into());
    assert_eq!(a.fs.fsync_impl(ino, fh), Err(libc::EIO));
    *a.transport.fail_uploads.lock().unwrap() = None;
    assert_eq!(a.fs.fsync_impl(ino, fh), Ok(()));
    a.close(ino, fh);
    assert_eq!(a.fs.retry_pending_sdo_writes(), Ok(0));
    settle(&mut a, &mut b);
    assert_eq!(text(&assert_converged(&a, &b), "open.txt"), "new");
}

/// A save that Telegram took although no answer came back, up to the error.
fn save_without_an_answer(a: &Device, name: &str, data: &[u8]) -> (u64, u64) {
    let ino = a.ino(name);
    let truncate = libc::O_WRONLY | libc::O_TRUNC;
    let fh = a.fs.open_impl(ino, truncate, ROOT).unwrap();
    a.fs.write_impl(ino, fh, ROOT, 0, data).unwrap();
    let before = a.transport.message_count();
    a.transport.withhold_upload_acks(1);
    assert_eq!(a.fs.flush_impl(ino, fh), Err(libc::EIO));
    assert_eq!(a.transport.message_count(), before + 1, "it arrived");
    // Telegram does not remember for ever what it was sent.
    a.transport.forget_receipts();
    (ino, fh)
}

fn set_aside(a: &Device) -> usize {
    std::fs::read_dir(a.fs.spool_root().join("quarantine")).map_or(0, Iterator::count)
}

/// A save arrived, but no answer came. It is in the history and counts. It is not sent
/// a second time, not kept as a refused one, and it does not come back over what the
/// other computer saved after it, whenever the history tells of it.
#[test]
fn a_save_that_arrived_without_an_answer_is_neither_refused_nor_sent_again() {
    for other_saves in [false, true] {
        for closed_before_it_is_seen in [false, true] {
            for killed in [false, true] {
                let case = format!(
                    "other saves {other_saves}, closed first {closed_before_it_is_seen}, \
                     killed {killed}"
                );
                let (mut a, mut b) = two_devices();
                a.create("file.txt", b"old");
                settle(&mut a, &mut b);
                let (ino, fh) = save_without_an_answer(&a, "file.txt", b"arrived");
                let close = |a: &Device| {
                    if !killed {
                        let _ = a.fs.flush_impl(ino, fh);
                        let _ = a.fs.release_impl(ino, fh);
                    }
                    a.fs.handles.close(fh);
                };
                a.transport.set_connected(false);
                if closed_before_it_is_seen {
                    close(&a);
                }
                let mut want = "arrived";
                b.watch();
                later();
                if other_saves {
                    b.overwrite("file.txt", b"theirs");
                    want = "theirs";
                }
                a.transport.set_connected(true);
                let sent = a.transport.message_count();
                settle(&mut a, &mut b);
                if !closed_before_it_is_seen {
                    close(&a);
                }
                // The next mount reads the topic first, as here, then looks at the outbox.
                a.fs.retry_pending_sdo_writes().unwrap();
                a.fs.apply_pending_sdo_poll().unwrap();
                settle(&mut a, &mut b);
                assert_eq!(a.transport.message_count(), sent, "sent again: {case}");
                let tree = assert_converged(&a, &b);
                assert_eq!(text(&tree, "file.txt"), want, "{case}");
                assert_eq!(set_aside(&a), 0, "called refused: {case}");
                assert_eq!(a.fs.retry_pending_sdo_writes(), Ok(0), "left over: {case}");
            }
        }
    }
}

/// The program tries again while it has the file open, after the history has told that
/// the first try arrived. It is told yes, and nothing is sent.
#[test]
fn a_save_that_arrived_is_accepted_when_the_program_tries_again() {
    let (mut a, mut b) = two_devices();
    a.create("file.txt", b"old");
    settle(&mut a, &mut b);
    let (ino, fh) = save_without_an_answer(&a, "file.txt", b"arrived");
    settle(&mut a, &mut b);
    let sent = a.transport.message_count();
    assert_eq!(a.fs.fsync_impl(ino, fh), Ok(()));
    a.close(ino, fh);
    assert_eq!(a.transport.message_count(), sent, "it was sent again");
    a.fs.apply_pending_sdo_poll().unwrap();
    settle(&mut a, &mut b);
    assert_eq!(text(&assert_converged(&a, &b), "file.txt"), "arrived");
    assert_eq!(set_aside(&a), 0);
    // The file can be saved again.
    a.overwrite("file.txt", b"after");
    settle(&mut a, &mut b);
    assert_eq!(text(&assert_converged(&a, &b), "file.txt"), "after");
}

/// 1.0.0 wrote no mark when it refused a save, so what it left may be a refused one.
/// It is not sent. What it held can still be had.
#[test]
fn a_save_that_an_older_program_left_unsent_is_set_aside() {
    for other_saves in [false, true] {
        let (mut a, mut b) = two_devices();
        a.create("file.txt", b"old");
        settle(&mut a, &mut b);
        let ino = a.ino("file.txt");
        let truncate = libc::O_WRONLY | libc::O_TRUNC;
        let fh = a.fs.open_impl(ino, truncate, ROOT).unwrap();
        a.fs.write_impl(ino, fh, ROOT, 0, b"refused by 1.0.0")
            .unwrap();
        *a.transport.fail_uploads.lock().unwrap() = Some("offline".into());
        a.fs.killed_in_the_save(ino, fh);
        let spool = a.fs.handles.spool(true, fh).unwrap();
        spool.lock().unwrap().as_an_older_program_left_it().unwrap();
        *a.transport.fail_uploads.lock().unwrap() = None;
        a.fs.handles.close(fh);
        let mut want = "old";
        if other_saves {
            later();
            b.overwrite("file.txt", b"theirs");
            want = "theirs";
        }
        settle(&mut a, &mut b);
        let sent = a.transport.message_count();
        assert_eq!(a.fs.retry_pending_sdo_writes(), Ok(0));
        a.fs.apply_pending_sdo_poll().unwrap();
        settle(&mut a, &mut b);
        assert_eq!(a.transport.message_count(), sent, "it was sent");
        assert_eq!(text(&assert_converged(&a, &b), "file.txt"), want);
        assert_eq!(set_aside(&a), 1, "it can still be had");
    }
}

/// The other side: what nobody writes and no history holds, such as the rest of a
/// create that a crash cut off, still leaves the tree with the next change.
#[test]
fn a_file_without_a_version_that_nobody_writes_leaves_with_the_next_change() {
    let (mut a, mut b) = two_devices();
    let (_, fh) = a.begin("rest.tmp");
    a.fs.handles.close(fh);
    b.create("other.txt", b"other");
    a.watch();
    settle(&mut a, &mut b);
    let tree = assert_converged(&a, &b);
    assert_eq!(tree.keys().collect::<Vec<_>>(), ["other.txt"]);
}

/// The kernel trusts what it was told for a second. A change from another computer
/// is taken in when that second is over, and no answer given in between starts a
/// new one. This computer's own saves come back too; they wait for nothing and
/// cost the kernel none of its knowledge.
#[test]
fn a_change_is_taken_in_once_the_kernel_trusts_nothing_older() {
    let (mut a, b) = two_devices();
    let (inbox, receiver) = tokio::sync::mpsc::channel(1);
    a.fs = a.fs.with_sdo_poll_inbox(
        receiver,
        Arc::new(AtomicU64::new(0)),
        Arc::new(tokio::sync::Notify::new()),
    );
    let hand_over = |a: &mut Device| {
        let (high_water_id, objects) = a.read_topic();
        assert!(high_water_id > a.cursor && !objects.is_empty());
        a.cursor = high_water_id;
        let (ack, taken_in) = tokio::sync::oneshot::channel();
        let batch = SdoPollBatch {
            high_water_id,
            objects,
            unsealed: Default::default(),
            generation_update: None,
            ack,
        };
        inbox.try_send(batch).map_err(drop).expect("an empty inbox");
        taken_in
    };

    a.create("own.txt", b"own");
    assert_eq!(a.fs.trust(), TTL);
    let mut taken_in = hand_over(&mut a);
    a.fs.apply_pending_sdo_poll().unwrap();
    assert_eq!(taken_in.try_recv(), Ok(Ok(())), "an own save waited");
    assert_eq!(a.fs.trust(), TTL);
    let trusted_until = Instant::now() + TTL;

    b.create("other.txt", b"other");
    let mut taken_in = hand_over(&mut a);
    while taken_in.try_recv().is_err() {
        a.fs.apply_pending_sdo_poll().unwrap();
        let now = Instant::now();
        if now < trusted_until {
            assert!(!a.tree().contains_key("other.txt"), "taken in too early");
            assert!(now + a.fs.trust() <= trusted_until + TTL_MARGIN);
        }
        assert!(now < trusted_until + 5 * TTL, "never taken in");
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(text(&a.tree(), "other.txt"), "other");
    assert_eq!(a.fs.trust(), TTL);
}

/// Another computer saves ten times a second without end. Its saves are taken in
/// all the same, each after little more than a second, and the kernel may still
/// trust most of what it is told.
#[test]
fn steady_saves_elsewhere_neither_pile_up_nor_cost_the_kernel_its_memory() {
    let (mut a, b) = two_devices();
    let (inbox, receiver) = tokio::sync::mpsc::channel(1);
    a.fs = a.fs.with_sdo_poll_inbox(
        receiver,
        Arc::new(AtomicU64::new(0)),
        Arc::new(tokio::sync::Notify::new()),
    );
    let start = Instant::now();
    let mut saved = Vec::new();
    let mut waits = Vec::new();
    let mut answers = Vec::new();
    let mut taken_in: Option<tokio::sync::oneshot::Receiver<_>> = None;
    // On a slow disk the saves come one after another; the test goes on until there
    // are enough of them to pile up.
    while start.elapsed() < 6 * TTL || saved.len() < 60 {
        if start.elapsed() >= saved.len() as u32 * TTL / 10 {
            b.create(&format!("{}.txt", saved.len()), b"other");
            saved.push(Instant::now());
        }
        // As the poller: the next batch when the last one is taken in.
        if taken_in.as_mut().is_none_or(|done| done.try_recv().is_ok()) {
            // It answers only once: kept, it would look as if nothing were ever
            // taken in again when the topic holds nothing new at this moment.
            taken_in = None;
            let (high_water_id, objects) = a.read_topic();
            if high_water_id > a.cursor {
                a.cursor = high_water_id;
                let (ack, done) = tokio::sync::oneshot::channel();
                let batch = SdoPollBatch {
                    high_water_id,
                    objects,
                    unsealed: Default::default(),
                    generation_update: None,
                    ack,
                };
                inbox.try_send(batch).map_err(drop).unwrap();
                taken_in = Some(done);
            }
        }
        // A program that asks all the time.
        a.fs.apply_pending_sdo_poll().unwrap();
        answers.push(a.fs.trust());
        let seen = a.tree().len();
        waits.extend(saved[waits.len()..seen].iter().map(Instant::elapsed));
        std::thread::sleep(Duration::from_millis(2));
    }
    waits.sort();
    let trusted = answers.iter().filter(|trust| !trust.is_zero()).count();
    let share = trusted * 100 / answers.len();
    eprintln!(
        "{} saves, {} seen, after {:?} (middle) and {:?} (longest); {share} % of {} answers trusted",
        saved.len(),
        waits.len(),
        waits[waits.len() / 2],
        waits[waits.len() - 1],
        answers.len()
    );
    assert!(waits.len() + 30 > saved.len(), "changes pile up");
    assert!(waits[waits.len() - 1] < 4 * TTL, "a change waited too long");
    assert!(share > 50, "only {share} % of the answers may be trusted");
}

/// A program reads a file while another computer saves it, renames it or deletes
/// it. What it has open keeps its length and its content; whoever opens the file
/// afterwards gets the new one.
#[test]
fn a_file_being_read_keeps_its_length_and_content() {
    let (mut a, mut b) = two_devices();
    for name in ["saved", "renamed", "deleted"] {
        a.create(name, format!("{name}, long before").as_bytes());
    }
    settle(&mut a, &mut b);
    let open = |device: &Device, name: &str| {
        let ino = device.ino(name);
        (ino, device.fs.open_impl(ino, libc::O_RDONLY, ROOT).unwrap())
    };
    let old = ["saved", "renamed", "deleted"].map(|name| (name, open(&a, name)));
    later();
    b.overwrite("saved", b"new");
    b.rename("renamed", "moved");
    b.unlink("deleted");
    settle(&mut a, &mut b);
    for (name, (ino, fh)) in old {
        let content = format!("{name}, long before").into_bytes();
        let length = a.fs.store().get(ino).unwrap().unwrap().size;
        assert_eq!(length, content.len() as u64, "{name}");
        assert_eq!(a.fs.read_impl(ino, fh, ROOT, 0, 4096).unwrap(), content);
    }
    let (ino, fh) = open(&a, "saved");
    assert_eq!(a.fs.read_impl(ino, fh, ROOT, 0, 4096).unwrap(), b"new");
    assert_eq!(a.fs.store().get(ino).unwrap().unwrap().size, 3);
    assert_converged(&a, &b);
    a.overwrite("saved", b"by a");
    settle(&mut a, &mut b);
    assert_eq!(text(&assert_converged(&a, &b), "saved"), "by a");
}

// ---- a computer left on 1.0.0 --------------------------------------------------

/// Two computers of a sealed volume, and one that still runs 1.0.0: it seals
/// nothing, and it does not see what is sealed. All three know `old`, `both`
/// and `folder/inside` from before the seal.
fn two_devices_and_an_old_one() -> (Device, Device, Device) {
    use teagarden_telegram::client::BlockTransport as _;
    let runtime = Arc::new(tokio::runtime::Runtime::new().unwrap());
    let first = Arc::new(MockTransport::new());
    let (group, access_hash, topic) = first.channel_ref().expect("the mock topic is selected");
    let fork = || {
        let fork = Arc::new(first.fork_session());
        fork.select_topic(group, access_hash, topic)
            .expect("select the shared topic");
        fork
    };
    let (second, old) = (fork(), fork());
    for unsealed in [&first, &second, &old] {
        unsealed.allow_plaintext_uploads(true);
    }
    let mut a = Device::new("A", first.clone(), 0x62, runtime.clone());
    let mut b = Device::new("B", second.clone(), 0x63, runtime.clone());
    let mut old = Device::new("1.0.0", old, 0x64, runtime);
    a.create("old", b"old, before the seal");
    a.create("both", b"both, before the seal");
    a.mkdir("folder");
    a.create("folder/inside", b"inside, before the seal");
    old.watch();
    // From here on A and B seal. The first sealed document is the header.
    seal_keys(&first);
    seal_keys(&second);
    let header = a
        .runtime
        .block_on(first.upload_block(b"TGHD, sealed", "header"))
        .unwrap();
    for new in [&mut a, &mut b] {
        new.sealed_from = header.message_id;
        new.watch();
    }
    (a, b, old)
}

/// Every order in which a mounted computer can read a topic ends in the tree a
/// computer sees that reads all of it at once.
fn assert_all_agree(a: &mut Device, b: &mut Device) -> Tree {
    settle(a, b);
    let tree = assert_converged(a, b);
    let mut fresh = Device::new("fresh", a.transport.clone(), 0x65, a.runtime.clone());
    fresh.sealed_from = a.sealed_from;
    fresh.watch();
    assert_eq!(fresh.tree(), tree, "a computer that reads all at once");
    assert_eq!(fresh.fs.held_back, a.fs.held_back);
    assert_eq!(b.fs.held_back, a.fs.held_back);
    tree
}

#[test]
fn a_save_without_a_seal_does_not_replace_what_a_sealed_volume_holds() {
    let (mut a, mut b, old) = two_devices_and_an_old_one();
    a.overwrite("both", b"both, by A");
    later();
    old.overwrite("both", b"both, by 1.0.0");
    let tree = assert_all_agree(&mut a, &mut b);
    assert_eq!(text(&tree, "both"), "both, by A");
    // It is kept: both computers hold the version.
    assert_eq!(a.fs.held_back.len(), 1);
    let held = *a.fs.held_back.first().unwrap();
    assert!(a.versions().contains(&held) && b.versions().contains(&held));
    // Also when nobody else changed the file since the seal.
    later();
    old.overwrite("old", b"old, by 1.0.0");
    let tree = assert_all_agree(&mut a, &mut b);
    assert_eq!(text(&tree, "old"), "old, before the seal");
    assert_eq!(a.fs.held_back.len(), 2);
}

#[test]
fn the_order_in_which_both_are_read_makes_no_difference() {
    // The save without a seal comes first, and is read before the other.
    let (mut a, mut b, old) = two_devices_and_an_old_one();
    old.overwrite("both", b"both, by 1.0.0");
    b.watch();
    later();
    a.overwrite("both", b"both, by A");
    let tree = assert_all_agree(&mut a, &mut b);
    assert_eq!(text(&tree, "both"), "both, by A");
}

#[test]
fn what_an_old_computer_deletes_or_renames_stays_where_it_is() {
    let (mut a, mut b, mut old) = two_devices_and_an_old_one();
    // 1.0.0 does not see this file in the folder it removes.
    a.create("folder/new", b"new, by A");
    old.watch();
    later();
    old.unlink("folder/inside");
    old.rmdir("folder");
    old.unlink("old");
    old.rename("both", "renamed");
    let tree = assert_all_agree(&mut a, &mut b);
    assert_eq!(text(&tree, "folder/inside"), "inside, before the seal");
    assert_eq!(text(&tree, "folder/new"), "new, by A");
    assert_eq!(text(&tree, "old"), "old, before the seal");
    assert_eq!(text(&tree, "both"), "both, before the seal");
    assert!(!tree.contains_key("renamed"), "{:?}", tree.keys());
    // Three deletions, and the two halves of the rename.
    assert_eq!(a.fs.held_back.len(), 5);
}

#[test]
fn new_files_and_folders_of_an_old_computer_are_held_back_too() {
    let (mut a, mut b, old) = two_devices_and_an_old_one();
    old.mkdir("theirs");
    old.create("theirs/file", b"by 1.0.0");
    let tree = assert_all_agree(&mut a, &mut b);
    assert!(!tree.contains_key("theirs"), "{:?}", tree.keys());
    assert!(!a.fs.held_back.is_empty());
    // The name is free, and what is saved there now is seen everywhere.
    later();
    a.mkdir("theirs");
    a.create("theirs/file", b"by A");
    let tree = assert_all_agree(&mut a, &mut b);
    assert_eq!(text(&tree, "theirs/file"), "by A");
}

/// It does not matter when 1.0.0 deletes a file, before the writing here began, during
/// it or after the save.
#[test]
fn what_an_old_computer_deletes_during_a_save_stays_too() {
    for moment in 0..3 {
        let (mut a, mut b, old) = two_devices_and_an_old_one();
        let ino = a.ino("both");
        let delete = |now: i32| {
            if moment == now {
                old.unlink("both");
                later();
            }
        };
        delete(0);
        let flags = libc::O_WRONLY | libc::O_TRUNC;
        let fh = a.fs.open_impl(ino, flags, ROOT).unwrap();
        delete(1);
        a.watch();
        a.fs.write_impl(ino, fh, ROOT, 0, b"both, by A").unwrap();
        a.close(ino, fh);
        delete(2);
        assert_eq!(text(&a.tree(), "both"), "both, by A", "{moment}");
        let tree = assert_all_agree(&mut a, &mut b);
        assert_eq!(text(&tree, "both"), "both, by A", "{moment}");
        assert_eq!(a.fs.held_back.len(), 1, "{moment}");
    }
}

/// A save that has begun here is counted in when a change arrives. What came without
/// a seal stays out then as well.
#[test]
fn what_an_old_computer_saves_stays_out_while_a_file_is_being_saved() {
    let (mut a, mut b, old) = two_devices_and_an_old_one();
    b.unlink("both");
    later();
    let ino = a.ino("both");
    let flags = libc::O_WRONLY | libc::O_TRUNC;
    let fh = a.fs.open_impl(ino, flags, ROOT).unwrap();
    old.overwrite("old", b"old, by 1.0.0");
    a.watch();
    assert_eq!(a.fs.held_back.len(), 1);
    a.fs.write_impl(ino, fh, ROOT, 0, b"both, by A").unwrap();
    a.close(ino, fh);
    let at_once = a.tree();
    assert_eq!(text(&at_once, "both"), "both, by A");
    assert_eq!(text(&at_once, "old"), "old, before the seal");
    let tree = assert_all_agree(&mut a, &mut b);
    assert_eq!(text(&tree, "both"), "both, by A");
    assert_eq!(text(&tree, "old"), "old, before the seal");
}

#[test]
fn what_was_saved_before_the_seal_counts_as_before() {
    let (mut a, mut b, _old) = two_devices_and_an_old_one();
    let tree = assert_all_agree(&mut a, &mut b);
    assert_eq!(text(&tree, "old"), "old, before the seal");
    assert_eq!(text(&tree, "folder/inside"), "inside, before the seal");
    assert!(a.fs.held_back.is_empty());
}

/// An upload can be begun by the old program and finished by the new one: then
/// one version is there twice, and only one copy is sealed.
#[test]
fn a_version_that_also_came_sealed_is_not_held_back() {
    use teagarden_telegram::client::BlockTransport as _;
    for sealed_first in [false, true] {
        let (mut a, mut b, old) = two_devices_and_an_old_one();
        later();
        old.overwrite("both", b"both, sent twice");
        let first = *a.transport.message_ids().iter().max().unwrap();
        let unsealed = a.transport.get_raw(first).unwrap();
        if !sealed_first {
            b.watch();
            assert_eq!(b.fs.held_back.len(), 1);
        }
        let upload = a.transport.upload_block(&unsealed, "again");
        let second = a.runtime.block_on(upload).unwrap().message_id;
        if sealed_first {
            let (group, _, topic) = a.transport.channel_ref().unwrap();
            let sealed = a.transport.get_raw(second).unwrap();
            for transport in [&a.transport, &b.transport] {
                transport.put_document(first, group, topic, "again", sealed.clone());
                transport.put_document(second, group, topic, "again", unsealed.clone());
            }
            b.watch();
            // And without a seal once more, when B already knows the version.
            a.transport
                .put_document(second + 1, group, topic, "again", unsealed);
        }
        let tree = assert_all_agree(&mut a, &mut b);
        assert_eq!(text(&tree, "both"), "both, sent twice");
        assert!(a.fs.held_back.is_empty());
    }
}

/// The computer that ran 1.0.0 is updated: what it saved after the seal leaves
/// its tree as well, and it sees what the others did.
#[test]
fn the_old_computer_shows_the_same_once_it_is_updated() {
    let (mut a, mut b, mut old) = two_devices_and_an_old_one();
    a.overwrite("both", b"both, by A");
    later();
    old.overwrite("both", b"both, by 1.0.0");
    old.create("theirs", b"by 1.0.0");
    old.unlink("old");
    old.watch();
    assert_eq!(text(&old.tree(), "both"), "both, by 1.0.0");
    let tree = assert_all_agree(&mut a, &mut b);
    // A mount reads the whole topic again.
    seal_keys(&old.transport);
    old.sealed_from = a.sealed_from;
    old.cursor = 0;
    teagarden_store::sdo_cursor_store::SdoCursorStore::new(&old.fs.conn, &old.fs.schema)
        .set(0, 0)
        .unwrap();
    old.watch();
    assert_eq!(old.tree(), tree);
    assert_eq!(old.fs.held_back, a.fs.held_back);
    // Preparing the mount sends nothing of it again.
    let before = old.transport.message_ids().len();
    old.fs.backfill_sdo_versions().unwrap();
    assert_eq!(old.transport.message_ids().len(), before);
}

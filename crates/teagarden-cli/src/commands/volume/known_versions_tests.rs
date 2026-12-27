//! Merging the index copies of earlier mounts, on copies made here row by row.

use super::*;
use teagarden_core::crypto::keys::SymmetricKey;
use teagarden_store::sdo_version_store::StoredSdoVersion;

struct Computer {
    dir: tempfile::TempDir,
    schema: OpaqueSchema,
    copies: u64,
}

/// What an index knows: version, message, content of the row.
type Known = std::collections::BTreeMap<u8, (i64, Vec<u8>)>;

fn known(rows: &[(u8, i64, &str)]) -> Known {
    let row = |&(id, message, wire): &(u8, i64, &str)| (id, (message, wire.into()));
    rows.iter().map(row).collect()
}

impl Computer {
    fn new() -> Self {
        Self {
            dir: tempfile::tempdir().unwrap(),
            schema: OpaqueSchema::new(SymmetricKey::from_bytes([7; 32]), &logical_tables()),
            copies: 0,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    /// The copy that a mount left behind, a second newer than the one before it.
    fn mount(&mut self, rows: &[(u8, i64, &str)]) -> PathBuf {
        self.copies += 1;
        let folder = self.path(&format!("mount-instances/{:04}", self.copies));
        std::fs::create_dir_all(&folder).unwrap();
        let db = folder.join("metadata.db");
        {
            let conn = Connection::open(&db).unwrap();
            initialize_database(&conn, &self.schema).unwrap();
            let store = SdoVersionStore::new(&conn, &self.schema);
            for &(id, message_id, wire) in rows {
                let version = StoredSdoVersion {
                    path_id: [id; 32],
                    ino: self.copies,
                    message_id,
                    wire: wire.into(),
                };
                store.insert(&[id; 16], &version).unwrap();
            }
        }
        let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(self.copies);
        let file = std::fs::File::options().write(true).open(&db).unwrap();
        file.set_modified(time).unwrap();
        db
    }

    fn merge(&self) -> Result<usize> {
        self.merge_beside(Path::new(""))
    }

    fn merge_beside(&self, own: &Path) -> Result<usize> {
        merge_copies(self.dir.path(), &self.schema, own, &AtomicBool::new(false))
    }

    fn read(&self, name: &str) -> Known {
        let conn = local_db::open_read_only(&self.path(name)).unwrap();
        let rows = SdoVersionStore::new(&conn, &self.schema).list_all();
        let row = |v: StoredSdoVersion| (v.path_id[0], (v.message_id, v.wire));
        rows.unwrap().into_iter().map(row).collect()
    }

    fn files(&self, start: &str) -> Vec<String> {
        let paths = merged_index_paths(self.dir.path()).into_iter();
        let names = paths.map(|path| path.file_name().unwrap().to_string_lossy().into_owned());
        names.filter(|name| name.starts_with(start)).collect()
    }
}

#[test]
fn what_the_copies_know_goes_into_one_index_and_every_copy_stays() {
    let mut c = Computer::new();
    assert_eq!(c.merge().unwrap(), 0);
    assert!(c.files("").is_empty(), "nothing to merge makes no file");

    let first = c.mount(&[(1, 10, "one"), (2, 11, "two")]);
    // A rotation sent version 2 again.
    let second = c.mount(&[(2, 40, "two again"), (3, 12, "three")]);
    let own = c.mount(&[(9, 90, "this mount is running")]);
    assert_eq!(c.merge_beside(&own).unwrap(), 2);
    let merged = known(&[(1, 10, "one"), (2, 40, "two again"), (3, 12, "three")]);
    assert_eq!(c.read(MERGED), merged);
    assert!(first.exists() && second.exists() && own.exists());
    use std::os::unix::fs::MetadataExt as _;
    let mode = std::fs::metadata(c.path(MERGED)).unwrap().mode();
    assert_eq!(mode & 0o777, 0o600);

    // What is in it is not read again, and the version before stays beside it.
    assert_eq!(c.merge_beside(&own).unwrap(), 0);
    assert_eq!(c.files(""), [MERGED]);
    assert_eq!(c.merge().unwrap(), 1);
    assert_eq!(c.read(PREVIOUS), merged);
    assert_eq!(c.read(MERGED).len(), 4);
    assert_eq!(c.files(""), [MERGED, PREVIOUS]);
}

#[test]
fn a_copy_that_cannot_be_read_stays_and_the_others_are_merged() {
    let mut c = Computer::new();
    c.mount(&[(1, 10, "one")]);
    let damaged = c.mount(&[(2, 11, "two")]);
    std::fs::write(&damaged, vec![0xA5; 8192]).unwrap();
    c.mount(&[(3, 12, "three")]);
    assert_eq!(c.merge().unwrap(), 2);
    assert_eq!(c.read(MERGED), known(&[(1, 10, "one"), (3, 12, "three")]));
    assert_eq!(std::fs::read(&damaged).unwrap(), vec![0xA5; 8192]);
}

/// A damaged merged index costs the last merge and nothing else, also when the
/// copies that went into the version before it are gone.
#[test]
fn a_damaged_merged_index_is_put_aside_and_built_again() {
    let mut c = Computer::new();
    let gone = c.mount(&[(1, 10, "one")]);
    c.merge().unwrap();
    c.mount(&[(2, 11, "two")]);
    c.merge().unwrap();
    std::fs::remove_file(gone).unwrap();

    let damaged = vec![0x5A; 8192];
    std::fs::write(c.path(MERGED), &damaged).unwrap();
    assert_eq!(c.merge().unwrap(), 1);
    assert_eq!(c.read(MERGED), known(&[(1, 10, "one"), (2, 11, "two")]));
    let aside = c.files("known-versions.damaged-");
    assert_eq!(aside.len(), 1);
    assert_eq!(std::fs::read(c.path(&aside[0])).unwrap(), damaged);
}

/// The states a stop can leave: the next version half written, or whole and
/// without its name, before or after the last one has got its new name.
#[test]
fn a_stop_after_any_step_loses_nothing() {
    for state in ["half written", "not named", "last one renamed"] {
        let mut c = Computer::new();
        c.mount(&[(1, 10, "one")]);
        c.merge().unwrap();
        c.mount(&[(2, 11, "two")]);
        match state {
            "half written" => std::fs::write(c.path(NEXT), b"SQLite format 3").unwrap(),
            "not named" => {
                std::fs::copy(c.path(MERGED), c.path(NEXT)).unwrap();
            }
            _ => {
                std::fs::copy(c.path(MERGED), c.path(NEXT)).unwrap();
                std::fs::rename(c.path(MERGED), c.path(PREVIOUS)).unwrap();
            }
        }
        assert_eq!(c.merge().unwrap(), 1, "{state}");
        let all = known(&[(1, 10, "one"), (2, 11, "two")]);
        assert_eq!(c.read(MERGED), all, "{state}");
        assert_eq!(c.read(PREVIOUS), known(&[(1, 10, "one")]), "{state}");
        assert_eq!(c.files(""), [MERGED, PREVIOUS], "{state}");
    }
}

/// As with a full disk: the next version cannot be written.
#[test]
fn a_failure_leaves_the_merged_index_and_the_copies_as_they_are() {
    let mut c = Computer::new();
    c.mount(&[(1, 10, "one")]);
    c.merge().unwrap();
    let copy = c.mount(&[(2, 11, "two")]);
    std::fs::create_dir(c.path(NEXT)).unwrap();
    c.merge().unwrap_err();
    assert_eq!(c.read(MERGED), known(&[(1, 10, "one")]));
    assert!(copy.exists());
    std::fs::remove_dir(c.path(NEXT)).unwrap();
    assert_eq!(c.merge().unwrap(), 1);
}

#[test]
fn hundreds_of_copies_are_merged_in_parts_and_a_stop_is_obeyed() {
    let mut c = Computer::new();
    for id in 0..200 {
        c.mount(&[(id, i64::from(id) + 1, "a version"), (255, 1000, "in all")]);
    }
    let stopped = AtomicBool::new(true);
    let nothing = Path::new("");
    let count = merge_copies(c.dir.path(), &c.schema, nothing, &stopped).unwrap();
    assert_eq!((count, c.files("")), (0, Vec::new()));

    assert_eq!(c.merge().unwrap(), 200);
    assert_eq!(c.read(MERGED).len(), 201);
    // The version before it lacks the last part, the eight oldest.
    assert_eq!(c.read(PREVIOUS).len(), 201 - 200 % AT_ONCE);
}

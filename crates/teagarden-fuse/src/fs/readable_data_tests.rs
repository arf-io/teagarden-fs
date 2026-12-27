//! Does anything a user could read leave for Telegram while they work on a
//! mounted volume?
//!
//! The filesystem runs over the **real** Telegram client, which talks to a local
//! fake server (`teagarden_telegram::fake_telegram`; no account, no network).
//! What is searched is every request the client sent, decrypted and unpacked: the
//! bytes Telegram would have, whichever field they stand in. The volume's own
//! commands (create, topics, group title and description, headers) are searched
//! the same way in `teagarden-cli`, `volume::readable_data_tests`.

use super::*;
use teagarden_store::migrations::initialize_database;
use teagarden_store::schema::logical_tables;
use teagarden_telegram::client::{ForumAdmin as _, TelegramClient};
use teagarden_telegram::fake_telegram::FakeTelegram;

const ROOT: u32 = 0;
const FOLDER: &str = "Marked-Folder-Insolvency-8842";
const INNER: &str = "Marked-Inner-Folder-Creditors-5519";
const FIRST: &str = "Marked-File-Bank-Statement-3307.pdf";
const SECOND: &str = "Marked-Renamed-Statement-6621.pdf";
const CONTENT: &str = "MARKED CONTENT: the account number is 4471-9920. ";
const EDITED: &str = "MARKED EDIT: the second account is 5582-1031. ";

struct Volume {
    fs: CryptFs,
    server: FakeTelegram,
    client: Arc<TelegramClient>,
    // Last: the server and the filesystem use it until they are gone.
    runtime: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

/// A volume over the real client, sealed as every mount is unless `sealed` is
/// false.
fn volume(sealed: bool) -> Volume {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (server, client) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let client = server.client(&dir.path().join("session")).await.unwrap();
        let (group, hash) = client.create_forum_group("Title", "About").await.unwrap();
        let topic = client.create_topic(group, hash, "Topic").await.unwrap();
        client.select_topic(group, hash, topic).unwrap();
        (server, Arc::new(client))
    });
    if sealed {
        client
            .install_wire_keys(teagarden_core::wire::WireKeys::new(
                Some([0x11; 32]),
                Some([0x22; 32]),
                None,
                Some([0x33; 32]),
            ))
            .unwrap();
    }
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
    .with_transport(client.clone())
    .with_runtime(runtime.handle().clone())
    .with_sdo(
        uuid::Uuid::from_bytes([0x61; 16]),
        uuid::Uuid::from_bytes([0x62; 16]),
    );
    fs.store().insert(&Inode::root()).unwrap();
    Volume {
        fs,
        server,
        client,
        runtime,
        _dir: dir,
    }
}

impl Volume {
    fn mkdir(&self, parent: u64, name: &str) -> u64 {
        let made = self
            .fs
            .mkdir_impl(ROOT, ROOT, parent, OsStr::new(name), 0o755);
        made.unwrap().ino
    }

    /// Write a new file and close it; the error is what `close` reports.
    fn create(&self, parent: u64, name: &str, data: &[u8]) -> std::result::Result<u64, i32> {
        let flags = libc::O_WRONLY | libc::O_CREAT;
        let name = OsStr::new(name);
        let made = self.fs.create_impl(ROOT, ROOT, parent, name, 0o644, flags);
        let (inode, fh) = made.unwrap();
        self.write_and_close(inode.ino, fh, data)?;
        Ok(inode.ino)
    }

    /// Write an existing file from the start and close it.
    fn overwrite(&self, ino: u64, data: &[u8]) {
        let flags = libc::O_WRONLY | libc::O_TRUNC;
        let fh = self.fs.open_impl(ino, flags, ROOT).unwrap();
        self.write_and_close(ino, fh, data).unwrap();
    }

    fn write_and_close(&self, ino: u64, fh: u64, data: &[u8]) -> std::result::Result<(), i32> {
        self.fs.write_impl(ino, fh, ROOT, 0, data).unwrap();
        self.fs.flush_impl(ino, fh)?;
        self.fs.release_impl(ino, fh)?;
        self.fs.handles.close(fh);
        Ok(())
    }
}

/// Folders, a small and a large file, an edit, renames of a file and of a
/// folder, and deletions: none of the names, paths or contents is in any request,
/// each document has a random name, the generic type, no text, and a size that is
/// not the size of what it holds.
#[test]
fn nothing_readable_leaves_while_files_are_written_renamed_and_deleted() {
    let v = volume(true);
    let small = CONTENT.as_bytes().to_vec();
    let large = CONTENT.as_bytes().repeat(30_000);

    let folder = v.mkdir(1, FOLDER);
    let inner = v.mkdir(folder, INNER);
    let file = v.create(inner, FIRST, &small).unwrap();
    v.create(folder, "Marked-Large-File-1198.bin", &large)
        .unwrap();
    v.overwrite(file, EDITED.as_bytes());
    let rename = |from: (u64, &str), to: (u64, &str)| {
        let (from_name, to_name) = (OsStr::new(from.1), OsStr::new(to.1));
        v.fs.rename_impl(ROOT, from.0, from_name, to.0, to_name, 0)
            .unwrap();
    };
    rename((inner, FIRST), (folder, SECOND));
    rename((folder, INNER), (folder, "Marked-Moved-Folder-4415"));
    v.fs.unlink_impl(ROOT, folder, OsStr::new(SECOND)).unwrap();
    v.fs.rmdir_impl(ROOT, folder, OsStr::new("Marked-Moved-Folder-4415"))
        .unwrap();

    let documents = v.server.documents();
    // Two folders, two files, one edit, two renames, two deletions at least.
    assert!(documents.len() >= 9, "only {} documents", documents.len());
    assert_eq!(v.server.unanswered(), Vec::<String>::new());

    for text in [
        FOLDER,
        INNER,
        FIRST,
        SECOND,
        "Marked-Large-File-1198.bin",
        "Marked-Moved-Folder-4415",
        "Marked-",
        &format!("{FOLDER}/{INNER}"),
        CONTENT,
        "4471-9920",
        EDITED,
        "5582-1031",
        "teagarden",
        "\"path\"",
        "\"volume_id\"",
    ] {
        let holding = v.server.requests_holding(text);
        assert!(holding.is_empty(), "{text:?} left in {holding:?}");
    }

    let mut names = std::collections::HashSet::new();
    for document in &documents {
        let parsed = uuid::Uuid::parse_str(&document.file_name).expect("a UUID name");
        assert_eq!(parsed.get_version_num(), 4, "{}", document.file_name);
        assert!(names.insert(&document.file_name), "a name was used twice");
        assert_eq!(document.mime_type, "application/octet-stream");
        assert_eq!(document.caption, "");
        // The smallest bucket starts at 64 KiB, so 49 bytes look like any other.
        assert!(document.bytes.len() >= 64 * 1024);
        assert_ne!(document.bytes.len(), small.len());
        assert_ne!(document.bytes.len(), large.len());
        let id = document.message_id;
        let opened = v.runtime.block_on(v.client.download_block(id)).unwrap();
        // The document's own framing and padding hide the size inside.
        assert!(document.bytes.len() >= opened.data.len() + 16 * 1024);
        assert!(document.bytes[..4] != opened.data[..4]);
    }
}

/// The search above can fail. With the seal left out, the client refuses to send
/// anything and closing the file reports an error; plain bytes that a caller
/// asks to send all the same are found.
#[test]
fn without_the_seal_the_objects_are_refused_and_plain_bytes_are_found() {
    let v = volume(false);
    assert_eq!(v.create(1, FIRST, CONTENT.as_bytes()), Err(libc::EIO));
    assert_eq!(v.server.documents().len(), 0, "an unsealed object was sent");

    let refused = v
        .runtime
        .block_on(v.client.upload_block(CONTENT.as_bytes(), FIRST));
    assert!(refused.is_err(), "the client sent without keys and unasked");
    assert_eq!(v.server.requests_holding(CONTENT), Vec::<String>::new());

    v.client.allow_unsealed_uploads().unwrap();
    let sent = v
        .runtime
        .block_on(v.client.upload_block(CONTENT.as_bytes(), FIRST));
    sent.unwrap();
    assert_eq!(
        v.server.requests_holding(CONTENT),
        ["upload.saveFilePart (Text)"]
    );
    // The label a caller passes is never sent, sealed or not.
    assert_eq!(v.server.requests_holding(FIRST), Vec::<String>::new());
}

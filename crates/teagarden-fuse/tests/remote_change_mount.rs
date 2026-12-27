//! A change from another computer that arrives in the middle of a request, on a
//! real kernel mount.
//!
//! While the kernel waits for the answer to a create, a listing or a read, it
//! holds the lock of the folder or the page. Telling it "forget what you know
//! about this" needs the same lock, so that hangs the mount for good, and not even
//! SIGKILL ends it. The filesystem therefore tells the kernel nothing. It takes a
//! change in when all the kernel was told before has run out.
//!
//! The first cases hand the change over inside a request that holds the lock. A
//! hang shows as a failure and not as a stuck test: when time runs out, the test
//! answers the open request itself, and the kernel lets go. The others ask what a
//! program finds that opens, maps, writes or lists right after a change.
//!
//! Linux only: the locks are its kernel's. Without `/dev/fuse` the tests skip,
//! unless `TEAGARDEN_REQUIRE_FUSE` is set. The mount is a throwaway one over an
//! in-memory database and the mock transport.
#![cfg(target_os = "linux")]

use std::ffi::OsStr;
use std::fs::File;
use std::io::Write as _;
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering};
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use fuser::Request;
use rusqlite::Connection;
use teagarden_core::crypto::keys::SymmetricKey;
use teagarden_core::metadata::inode::Inode;
use teagarden_core::sdo::{SdoFileObjectV3, SdoKind, SdoObjectMetadataV3, SDO_SEGMENT_SIZE};
use teagarden_fuse::fs::{CryptFs, SdoPollBatch};
use teagarden_store::inode_store::InodeStore;
use teagarden_store::migrations::initialize_database;
use teagarden_store::opaque_schema::OpaqueSchema;
use teagarden_store::schema::logical_tables;
use teagarden_telegram::client::BlockTransport as _;
use teagarden_telegram::mock::MockTransport;
use uuid::Uuid;

const VOLUME: Uuid = Uuid::from_bytes([0x61; 16]);
const LIMIT: Duration = Duration::from_secs(20);

/// The filesystem as shipped, except that a batch is put into its inbox at the
/// start of one chosen request.
struct Interrupted {
    inner: CryptFs,
    inbox: tokio::sync::mpsc::Sender<SdoPollBatch>,
    /// Which request, by operation and name, and the batch for it.
    at: Arc<Mutex<Option<(&'static str, SdoPollBatch)>>>,
    /// The number of the request being answered.
    open: Arc<AtomicU64>,
}

impl Interrupted {
    fn begin(&self, request: &Request<'_>, operation: &str) {
        self.open.store(request.unique(), Ordering::SeqCst);
        let mut at = self.at.lock().unwrap();
        if at.as_ref().is_some_and(|(wanted, _)| *wanted == operation) {
            let (_, batch) = at.take().unwrap();
            self.inbox
                .try_send(batch)
                .map_err(drop)
                .expect("an empty inbox");
        }
    }
}

macro_rules! passed_on {
    ($($name:ident($($arg:ident: $type:ty),*);)*) => {$(
        fn $name(&mut self, request: &Request<'_>, $($arg: $type),*) {
            self.begin(request, stringify!($name));
            self.inner.$name(request, $($arg),*);
        }
    )*};
}

impl fuser::Filesystem for Interrupted {
    fn init(
        &mut self,
        request: &Request<'_>,
        config: &mut fuser::KernelConfig,
    ) -> Result<(), libc::c_int> {
        self.inner.init(request, config)
    }

    fn lookup(
        &mut self,
        request: &Request<'_>,
        parent: u64,
        name: &OsStr,
        reply: fuser::ReplyEntry,
    ) {
        // Two kinds: the kernel looks a name up before it creates it.
        let new = name.to_string_lossy().starts_with("new");
        self.begin(
            request,
            if new {
                "lookup before create"
            } else {
                "lookup"
            },
        );
        self.inner.lookup(request, parent, name, reply);
    }

    #[allow(clippy::too_many_arguments)]
    fn setattr(
        &mut self,
        request: &Request<'_>,
        ino: u64,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        atime: Option<fuser::TimeOrNow>,
        mtime: Option<fuser::TimeOrNow>,
        ctime: Option<std::time::SystemTime>,
        fh: Option<u64>,
        crtime: Option<std::time::SystemTime>,
        chgtime: Option<std::time::SystemTime>,
        bkuptime: Option<std::time::SystemTime>,
        flags: Option<u32>,
        reply: fuser::ReplyAttr,
    ) {
        self.begin(request, "setattr");
        self.inner.setattr(
            request, ino, mode, uid, gid, size, atime, mtime, ctime, fh, crtime, chgtime, bkuptime,
            flags, reply,
        );
    }

    passed_on! {
        getattr(ino: u64, fh: Option<u64>, reply: fuser::ReplyAttr);
        mkdir(parent: u64, name: &OsStr, mode: u32, umask: u32, reply: fuser::ReplyEntry);
        create(parent: u64, name: &OsStr, mode: u32, umask: u32, flags: i32, reply: fuser::ReplyCreate);
        open(ino: u64, flags: i32, reply: fuser::ReplyOpen);
        read(ino: u64, fh: u64, offset: i64, size: u32, flags: i32, lock: Option<u64>, reply: fuser::ReplyData);
        write(ino: u64, fh: u64, offset: i64, data: &[u8], write_flags: u32, flags: i32, lock: Option<u64>, reply: fuser::ReplyWrite);
        flush(ino: u64, fh: u64, lock: u64, reply: fuser::ReplyEmpty);
        fsync(ino: u64, fh: u64, datasync: bool, reply: fuser::ReplyEmpty);
        release(ino: u64, fh: u64, flags: i32, lock: Option<u64>, flush: bool, reply: fuser::ReplyEmpty);
        unlink(parent: u64, name: &OsStr, reply: fuser::ReplyEmpty);
        rmdir(parent: u64, name: &OsStr, reply: fuser::ReplyEmpty);
        rename(parent: u64, name: &OsStr, to: u64, new: &OsStr, flags: u32, reply: fuser::ReplyEmpty);
        readdir(ino: u64, fh: u64, offset: i64, reply: fuser::ReplyDirectory);
    }
}

/// `remote.txt` as another computer saved it for the `revision`th time.
fn a_remote_save(meta_key: &SymmetricKey, revision: u8, content: Option<&[u8]>) -> Vec<u8> {
    let deleted = content.is_none();
    let content = content.unwrap_or_default();
    let version = |revision: u8| Uuid::from_bytes([0x70 + revision; 16]);
    SdoFileObjectV3::encode(
        VOLUME,
        0,
        meta_key,
        SdoObjectMetadataV3 {
            authority: None,
            migration_receipt: None,
            file_id: Uuid::from_bytes([0x72; 16]),
            origin_message_id: None,
            path: Some("remote.txt".into()),
            size: content.len() as u64,
            mtime_ns: 10 + i64::from(revision),
            mode: 0o600,
            version_id: version(revision),
            author_device_id: Uuid::from_bytes([0x74; 16]),
            previous_version_id: (revision > 1).then(|| version(revision - 1)),
            kind: SdoKind::File,
            key_generation: 0,
            clock_ms: 500 + u64::from(revision),
            clock_counter: 1,
            saved_at_ns: 0,
            local_version: u64::from(revision),
            deleted,
            installation_id: None,
            label: None,
            telegram_user_id: None,
            authorization_session_hash: None,
            created_at_ms: None,
            device_public_key: None,
            device_key_update: None,
            segment_size: SDO_SEGMENT_SIZE,
            segment_count: u32::from(!content.is_empty()),
            content_sha256: hex::encode(teagarden_core::block::srb2::sha256(content)),
        },
        content,
    )
    .unwrap()
}

struct Mounted {
    session: Option<fuser::BackgroundSession>,
    inbox: tokio::sync::mpsc::Sender<SdoPollBatch>,
    at: Arc<Mutex<Option<(&'static str, SdoPollBatch)>>>,
    open: Arc<AtomicU64>,
    device: File,
    folder: PathBuf,
    meta_key: SymmetricKey,
    transport: Arc<MockTransport>,
    revision: AtomicU8,
    runtime: tokio::runtime::Runtime,
    _dir: tempfile::TempDir,
}

fn mount() -> Option<Mounted> {
    let required = std::env::var_os("TEAGARDEN_REQUIRE_FUSE").is_some();
    if !Path::new("/dev/fuse").exists() {
        assert!(
            !required,
            "TEAGARDEN_REQUIRE_FUSE set but there is no /dev/fuse"
        );
        eprintln!("SKIP: no /dev/fuse");
        return None;
    }
    let dir = tempfile::tempdir().unwrap();
    let conn = Connection::open_in_memory().unwrap();
    let schema = OpaqueSchema::new(SymmetricKey::from_bytes([0x42; 32]), &logical_tables());
    initialize_database(&conn, &schema).unwrap();
    let meta_key = SymmetricKey::from_bytes([0x43; 32]);
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let mut root = Inode::root();
    root.uid = uid;
    root.gid = gid;
    InodeStore::new(&conn, &schema, &meta_key)
        .insert(&root)
        .unwrap();
    let transport = Arc::new(MockTransport::new());
    transport
        .install_wire_keys(teagarden_core::wire::WireKeys::new(
            Some([0x11; 32]),
            Some([0x22; 32]),
            None,
            Some([0x33; 32]),
        ))
        .unwrap();
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (inbox, receiver) = tokio::sync::mpsc::channel(1);
    let inner = CryptFs::new(
        conn,
        schema,
        meta_key.clone(),
        SymmetricKey::from_bytes([0x44; 32]),
        uid,
        gid,
    )
    .with_block_keys(
        SymmetricKey::from_bytes([0x45; 32]),
        SymmetricKey::from_bytes([0x46; 32]),
    )
    .with_manifest_key(SymmetricKey::from_bytes([0x47; 32]))
    .with_transport(transport.clone())
    .with_runtime(runtime.handle().clone())
    .with_sdo(VOLUME, Uuid::from_bytes([0x62; 16]))
    .with_sdo_poll_inbox(
        receiver,
        Arc::new(AtomicU64::new(0)),
        Arc::new(tokio::sync::Notify::new()),
    );
    let at = Arc::default();
    let open = Arc::default();
    let folder = dir.path().join("mount");
    std::fs::create_dir(&folder).unwrap();
    let session = fuser::Session::new(
        Interrupted {
            inner,
            inbox: inbox.clone(),
            at: Arc::clone(&at),
            open: Arc::clone(&open),
        },
        &folder,
        &[fuser::MountOption::FSName("teagarden-test".into())],
    );
    let session = match session {
        Ok(session) => session,
        Err(error) => {
            assert!(
                !required,
                "TEAGARDEN_REQUIRE_FUSE set but mount failed: {error}"
            );
            eprintln!("SKIP: mount failed: {error}");
            return None;
        }
    };
    let device = File::from(session.as_fd().try_clone_to_owned().unwrap());
    let session = session.spawn().unwrap();
    Some(Mounted {
        session: Some(session),
        inbox,
        at,
        open,
        device,
        folder,
        meta_key,
        transport,
        revision: AtomicU8::new(0),
        runtime,
        _dir: dir,
    })
}

impl Mounted {
    /// The next revision of `remote.txt`, in Telegram and as the poller hands it
    /// over, with its content.
    fn next_remote_save(&self) -> (SdoPollBatch, Vec<u8>) {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        // Each longer than the last, and no beginning of another.
        let content = format!("remote {revision} ").repeat(revision.into());
        let content = content.into_bytes();
        (self.remote_change(revision, Some(&content)), content)
    }

    /// Another computer deleted `remote.txt`.
    fn a_remote_deletion(&self) -> SdoPollBatch {
        let revision = self.revision.fetch_add(1, Ordering::SeqCst) + 1;
        self.remote_change(revision, None)
    }

    fn remote_change(&self, revision: u8, content: Option<&[u8]>) -> SdoPollBatch {
        let wire = a_remote_save(&self.meta_key, revision, content);
        let id = self
            .runtime
            .block_on(self.transport.upload_file_object(&wire, "remote"))
            .unwrap()
            .message_id;
        let header = 34 + u32::from_le_bytes(wire[30..34].try_into().unwrap()) as usize;
        SdoPollBatch {
            high_water_id: id,
            objects: vec![(id, wire[..header].to_vec())],
            unsealed: Default::default(),
            generation_update: None,
            ack: tokio::sync::oneshot::channel().0,
        }
    }

    /// A change arrives while the kernel still trusts what it knows. Asking for a
    /// name that does not exist reaches the filesystem every time, and tells the
    /// kernel nothing about the others.
    fn hand_over(&self, batch: SdoPollBatch) {
        self.inbox
            .try_send(batch)
            .map_err(drop)
            .expect("an empty inbox");
        assert!(std::fs::metadata(self.folder.join("nobody")).is_err());
    }

    /// Run `act`, which leads to `request`, with a remote change arriving inside
    /// that request.
    fn interrupted(&self, request: &'static str, act: impl FnOnce(&Path) + Send + 'static) {
        let (batch, content) = self.next_remote_save();
        *self.at.lock().unwrap() = Some((request, batch));
        let (done, finished) = std::sync::mpsc::channel();
        let folder = self.folder.clone();
        let acting = std::thread::spawn(move || {
            act(&folder);
            let _ = done.send(());
        });
        let mut hung = false;
        let mut wait = LIMIT;
        while finished.recv_timeout(wait) == Err(RecvTimeoutError::Timeout) {
            hung = true;
            wait = Duration::from_millis(100);
            // `struct fuse_out_header`: length, no error, request number. A read
            // takes that for an empty file; for anything else it is too short,
            // which the kernel turns into an I/O error.
            let mut answer = [0; 16];
            answer[..4].copy_from_slice(&16_u32.to_ne_bytes());
            answer[8..].copy_from_slice(&self.open.load(Ordering::SeqCst).to_ne_bytes());
            // Refused if the filesystem has answered in the meantime.
            let _ = (&self.device).write_all(&answer);
        }
        let result = acting.join();
        assert!(
            !hung,
            "the mount hung: a remote change arrived during `{request}`"
        );
        result.unwrap();
        assert!(self.at.lock().unwrap().is_none(), "no `{request}` came");
        // The change itself shows, if not at once. The bound is generous for a
        // busy machine; the kernel may trust a cached answer for one second.
        let deadline = Instant::now() + LIMIT;
        while std::fs::read(self.folder.join("remote.txt")).ok().as_ref() != Some(&content) {
            assert!(Instant::now() < deadline, "the remote change never showed");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        self.session.take();
    }
}

/// The mount is killed while a program waits for the answer to a `mkdir` during
/// which a change arrived. Whoever told the kernel about the change now would wait
/// for the folder's lock, could not end, and would keep the device open; the program
/// that holds the lock would then wait for ever. So the mount runs in a process of
/// its own here, and the upload that `mkdir` needs never ends.
#[test]
fn a_kill_while_a_change_has_arrived_ends_everything() {
    use std::io::BufRead as _;
    use std::process::{Child, Command, Stdio};
    const NAME: &str = "a_kill_while_a_change_has_arrived_ends_everything";
    const TO_BE_KILLED: &str = "TEAGARDEN_TEST_TO_BE_KILLED";
    if std::env::var_os(TO_BE_KILLED).is_some() {
        let Some(mounted) = mount() else { return };
        let (batch, _) = mounted.next_remote_save();
        *mounted.at.lock().unwrap() = Some(("mkdir", batch));
        mounted.transport.set_hang_uploads(true);
        println!("\nmounted {}", mounted.folder.display());
        while mounted.at.lock().unwrap().is_some() {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(500));
        println!("\nheld");
        std::thread::sleep(3 * LIMIT);
        return;
    }
    let ends = |process: &mut Child| {
        let deadline = Instant::now() + LIMIT;
        while process.try_wait().unwrap().is_none() {
            if Instant::now() > deadline {
                return false;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        true
    };
    let mut mount = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", NAME, "--nocapture"])
        .env(TO_BE_KILLED, "1")
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let output = std::io::BufReader::new(mount.stdout.take().unwrap());
    let mut lines = output.lines().map(Result::unwrap);
    let Some(folder) = lines.find_map(|l| l.strip_prefix("mounted ").map(PathBuf::from)) else {
        // It skipped, or it failed.
        assert!(mount.wait().unwrap().success());
        return;
    };
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
    let ours = mounts
        .lines()
        .map(|line| line.split(' ').collect::<Vec<_>>())
        .find(|fields| Path::new(fields[4]) == folder)
        .expect("the mount is listed");
    let connection = ours[2].split(':').nth(1).unwrap();
    let abort = format!("/sys/fs/fuse/connections/{connection}/abort");
    let mut mkdir = Command::new("mkdir")
        .arg(folder.join("new"))
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    assert!(lines.any(|line| line == "held"), "no `mkdir` came");

    mount.kill().unwrap();
    let (mount_ended, mkdir_ended) = (ends(&mut mount), ends(&mut mkdir));
    // Without this both would stay stuck after a failure.
    let _ = std::fs::write(abort, "1");
    for bin in ["fusermount3", "fusermount"] {
        let _ = Command::new(bin).arg("-uz").arg(&folder).output();
    }
    let _ = std::fs::remove_dir_all(folder.parent().unwrap());
    assert!(mount_ended, "the killed mount does not end");
    assert!(mkdir_ended, "`mkdir` waits for a mount that is gone");
}

macro_rules! cases {
    ($($name:ident: $request:literal, $prepare:expr, $act:expr;)*) => {$(
        #[test]
        fn $name() {
            let Some(mounted) = mount() else { return };
            let prepare: fn(&Mounted) = $prepare;
            prepare(&mounted);
            let act: fn(&Path) = $act;
            mounted.interrupted($request, act);
        }
    )*};
}

fn a_local_file(mounted: &Mounted) {
    std::fs::write(mounted.folder.join("old.txt"), b"old").unwrap();
}

/// Another computer saved `remote.txt`, for the first time or again.
fn a_remote_file(mounted: &Mounted) {
    let (batch, content) = mounted.next_remote_save();
    mounted.hand_over(batch);
    let shown = || std::fs::metadata(mounted.folder.join("remote.txt")).map(|m| m.len());
    let deadline = Instant::now() + LIMIT;
    while shown().ok() != Some(content.len() as u64) {
        assert!(Instant::now() < deadline, "the change never showed");
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// The first byte of the file, read by mapping it, as the kernel does to start a
/// program: through its page cache, which a plain read of a volume bypasses.
fn first_mapped_byte(file: &Path) -> u8 {
    let file = File::open(file).unwrap();
    unsafe {
        let at = libc::mmap(
            std::ptr::null_mut(),
            1,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        );
        assert_ne!(at, libc::MAP_FAILED);
        let byte = at.cast::<u8>().read_volatile();
        libc::munmap(at, 1);
        byte
    }
}

/// An append goes to the end of the content the descriptor holds. The kernel
/// proposes an offset from the size it last heard of, which another computer's
/// save makes wrong.
#[test]
fn an_append_after_a_remote_change_lands_at_the_end() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut changes = vec![
        ("waiting during both", "remote 1 end"),
        ("shown between opening and writing", "remote 1 end"),
        ("shown before the opening", "remote 2 remote 2 end"),
    ];
    let mut too_slow = 0;
    while let Some((change, expected)) = changes.pop() {
        let Some(mounted) = mount() else { return };
        a_remote_file(&mounted);
        let path = mounted.folder.join("remote.txt");
        let append = || {
            std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(libc::O_APPEND)
                .open(&path)
                .unwrap()
        };
        let size = || std::fs::metadata(&path).unwrap().len();
        assert_eq!(size(), 9);
        let mut file = match change {
            "shown before the opening" => {
                a_remote_file(&mounted);
                append()
            }
            "shown between opening and writing" => {
                // The kernel now goes by 18 bytes, the descriptor holds 9.
                let file = append();
                a_remote_file(&mounted);
                assert_eq!(size(), 18);
                file
            }
            _ => {
                let (batch, _) = mounted.next_remote_save();
                mounted.hand_over(batch);
                let file = append();
                if size() != 9 {
                    // This machine took longer than the change waits.
                    too_slow += 1;
                    assert!(too_slow < 20, "the change never waits");
                    changes.push((change, expected));
                    continue;
                }
                file
            }
        };
        file.write_all(b"e").unwrap();
        file.write_all(b"nd").unwrap();
        drop(file);
        let found = std::fs::read(&path).unwrap();
        assert_eq!(String::from_utf8_lossy(&found), expected, "change {change}");
    }
}

cases! {
    a_remote_change_during_the_lookup_of_a_new_name: "lookup before create", |_| (),
        |f| drop(File::create(f.join("new.txt")).unwrap());
    a_remote_change_during_create: "create", |_| (),
        |f| drop(File::create(f.join("new.txt")).unwrap());
    a_remote_change_during_mkdir: "mkdir", |_| (),
        |f| std::fs::create_dir(f.join("new")).unwrap();
    a_remote_change_during_unlink: "unlink", a_local_file,
        |f| std::fs::remove_file(f.join("old.txt")).unwrap();
    a_remote_change_during_rename: "rename", a_local_file,
        |f| std::fs::rename(f.join("old.txt"), f.join("new.txt")).unwrap();
    a_remote_change_during_a_listing: "readdir", a_local_file,
        |f| assert!(std::fs::read_dir(f).unwrap().count() >= 1);
    a_remote_change_of_the_file_being_read: "read", a_remote_file,
        |f| assert!(std::fs::read(f.join("remote.txt")).unwrap().starts_with(b"remote "));
    a_remote_change_of_the_file_being_mapped: "read", a_remote_file,
        |f| assert_eq!(first_mapped_byte(&f.join("remote.txt")), b'r');
}

/// All of a file through a mapping as long as the file says it is, the way git and
/// program loaders read.
fn mapped(path: &Path) -> Vec<u8> {
    let file = File::open(path).unwrap();
    let length = file.metadata().unwrap().len() as usize;
    unsafe {
        let at = libc::mmap(
            std::ptr::null_mut(),
            length,
            libc::PROT_READ,
            libc::MAP_PRIVATE,
            file.as_raw_fd(),
            0,
        );
        assert_ne!(at, libc::MAP_FAILED);
        let content = std::slice::from_raw_parts(at.cast::<u8>(), length).to_vec();
        libc::munmap(at, length);
        content
    }
}

/// Whoever opens the file gets one version, whole and as long as it says: the old
/// one until the change is taken in, from then on the new one, and never the new
/// content cut to the old length. It takes little more than a second.
#[test]
fn a_changed_file_is_read_whole_at_the_next_opening() {
    let Some(mounted) = mount() else { return };
    a_remote_file(&mounted);
    let path = mounted.folder.join("remote.txt");
    let mut kept = File::open(&path).unwrap();
    for _ in 0..3 {
        // The kernel has pages of the content, and has just been told the size: it
        // asks again after every read, for the time of the last access.
        let old = mapped(&path);
        assert_eq!(std::fs::metadata(&path).unwrap().len(), old.len() as u64);
        let (batch, new) = mounted.next_remote_save();
        mounted.hand_over(batch);
        let handed_over = Instant::now();
        loop {
            let mapped = mapped(&path);
            let read = std::fs::read(&path).unwrap();
            for found in [&read, &mapped] {
                assert!(
                    *found == old || *found == new,
                    "{:?} is neither version",
                    String::from_utf8_lossy(found)
                );
            }
            if mapped == new {
                assert_eq!(std::fs::read(&path).unwrap(), new);
                break;
            }
            let waited = handed_over.elapsed();
            assert!(waited < LIMIT, "still old after {waited:?}");
        }
    }
    // A file that stayed open keeps the version it was opened at, and its length.
    assert_eq!(kept.metadata().unwrap().len(), 9);
    let mut first = Vec::new();
    std::io::Read::read_to_end(&mut kept, &mut first).unwrap();
    assert_eq!(first, b"remote 1 ");
}

/// Another computer deletes a file whose name the kernel has just been told. A
/// program that saves over it is not refused, at whatever moment it does so.
#[test]
fn a_file_deleted_elsewhere_can_be_saved_over_at_any_moment() {
    for wait in [0, 300, 900, 1000, 1050, 1100, 1150, 1300] {
        let Some(mounted) = mount() else { return };
        let path = mounted.folder.join("remote.txt");
        a_remote_file(&mounted);
        mounted.hand_over(mounted.a_remote_deletion());
        let end = Instant::now() + Duration::from_millis(wait);
        while Instant::now() < end {
            // Keeps the kernel's knowledge of the name as young as it can be.
            let _ = std::fs::metadata(&path);
        }
        let saved = std::fs::write(&path, b"local");
        assert!(saved.is_ok(), "{saved:?} after {wait} ms");
        assert_eq!(std::fs::read(&path).unwrap(), b"local");
    }
}

/// The deletion is taken in after the file was opened to be written and before the
/// writing is done. What was saved is there as soon as that is reported, and the
/// file that is still open goes on being the one under the name.
#[test]
fn a_file_deleted_elsewhere_between_opening_and_closing_is_there_after_the_save() {
    let Some(mounted) = mount() else { return };
    let path = mounted.folder.join("remote.txt");
    a_remote_file(&mounted);
    mounted.hand_over(mounted.a_remote_deletion());
    let mut file = File::create(&path).unwrap();
    // Longer than the change waits. The next request takes it in.
    std::thread::sleep(Duration::from_millis(1300));
    file.write_all(b"local").unwrap();
    // Says what `close` would, which dropping a file hides.
    file.sync_all().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), b"local");
    file.write_all(b" and more").unwrap();
    file.sync_all().unwrap();
    drop(file);
    assert_eq!(std::fs::read(&path).unwrap(), b"local and more");
}

/// Answers given while a change waits do not put it off any further, however many.
#[test]
fn a_remote_change_does_not_wait_for_ever_under_constant_use() {
    let Some(mounted) = mount() else { return };
    let path = mounted.folder.join("remote.txt");
    let (batch, _) = mounted.next_remote_save();
    mounted.hand_over(batch);
    let handed_over = Instant::now();
    while std::fs::metadata(&path).is_err() {
        let waited = handed_over.elapsed();
        assert!(waited < LIMIT, "not there after {waited:?}");
    }
}

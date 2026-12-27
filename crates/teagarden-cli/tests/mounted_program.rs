//! The program itself, on a real kernel mount.
//!
//! The `teagarden` binary creates a volume, mounts it, and ordinary system calls
//! work on it. Its Telegram client is the real one; the session file names the
//! local fake server (`teagarden_telegram::fake_telegram`), so nothing reaches
//! Telegram and no account is involved.
//!
//! - Does anything a user could read leave for Telegram? Every request the server
//!   received, decrypted and unpacked, is searched for what was typed and written.
//! - Do two computers that change one volume at the same time get along, without
//!   a hang and without losing a file?
//! - What is there after the program was killed, right after a save or during one?
//!
//! Needs an unprivileged FUSE mount and skips without one, unless
//! `TEAGARDEN_REQUIRE_FUSE` is set.
#![cfg(target_os = "linux")]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use teagarden_telegram::fake_telegram::FakeTelegram;

const VOLUME: &str = "Marked-Volume-Inheritance-7731";
const PASSWORD: &str = "marked-password-heron-4405";
const FOLDER: &str = "Marked-Folder-Lawsuit-2218";
const INNER: &str = "Marked-Inner-Witnesses-9034";
const FILE: &str = "Marked-Letter-To-Counsel-5147.txt";
const RENAMED: &str = "Marked-Final-Letter-6650.txt";
const LARGE: &str = "Marked-Recording-3382.bin";
const CONTENT: &str = "MARKED CONTENT: the witness lives at 14 Alder Row. ";
const EDITED: &str = "MARKED EDIT: the hearing moved to the 9th of March. ";

fn fuse_available() -> bool {
    let which = |bin: &str| {
        std::env::var_os("PATH")
            .is_some_and(|path| std::env::split_paths(&path).any(|dir| dir.join(bin).exists()))
    };
    Path::new("/dev/fuse").exists() && (which("fusermount3") || which("fusermount"))
}

/// Whether to go on. Without FUSE these tests skip, unless they must not.
fn can_mount() -> bool {
    let available = fuse_available();
    assert!(
        available || std::env::var_os("TEAGARDEN_REQUIRE_FUSE").is_none(),
        "TEAGARDEN_REQUIRE_FUSE set but /dev/fuse or fusermount is missing"
    );
    if !available {
        eprintln!("SKIP: /dev/fuse or fusermount not available");
    }
    available
}

/// A computer of its own as far as the program can tell: its own home, its own
/// login, its own configuration.
struct Computer {
    home: tempfile::TempDir,
    mountpoint: PathBuf,
    password: String,
    /// Name or id of its volume.
    volume: String,
    mounted: Option<Child>,
}

impl Computer {
    async fn new(server: &FakeTelegram) -> Self {
        let home = tempfile::tempdir().unwrap();
        let mountpoint = home.path().join("Marked-Mountpoint-Desk-8126");
        std::fs::create_dir(&mountpoint).unwrap();
        std::fs::create_dir(home.path().join("config")).unwrap();
        let password = home.path().join("password");
        std::fs::write(&password, PASSWORD).unwrap();
        let session = home.path().join("config/session");
        server.write_session(&session).await.unwrap();
        Self {
            home,
            mountpoint,
            password: password.to_str().unwrap().into(),
            volume: VOLUME.into(),
            mounted: None,
        }
    }

    fn create_volume(&self) {
        self.run(&[
            "volume",
            "create",
            "--name",
            VOLUME,
            "--password-file",
            &self.password,
        ]);
    }

    /// The folder of this computer's one volume.
    fn volume_folder(&self) -> PathBuf {
        let mut folders = vec![self.home.path().join(".local")];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let entry = entry.unwrap();
                if entry.file_type().unwrap().is_dir() {
                    folders.push(entry.path());
                } else if entry.file_name() == "volume.json" {
                    return entry.path().parent().unwrap().into();
                }
            }
        }
        panic!("no volume.json");
    }

    fn volume_config(&self) -> serde_json::Value {
        let config = std::fs::read(self.volume_folder().join("volume.json")).unwrap();
        serde_json::from_slice(&config).unwrap()
    }

    /// Attach the volume that `owner` created.
    fn attach(&mut self, owner: &Self) {
        let config = owner.volume_config();
        let topic = format!(
            "{}:{}",
            config["telegram_group_id"], config["telegram_topic_id"]
        );
        self.run(&[
            "volume",
            "attach",
            &topic,
            "--owner-public-key",
            config["sdo_owner_public_key"].as_str().unwrap(),
            "--password-file",
            &self.password,
        ]);
        self.volume = config["volume_id"].as_str().unwrap().into();
    }

    fn path(&self, name: &str) -> PathBuf {
        self.home.path().join(name)
    }

    fn mount_log(&self) -> String {
        std::fs::read_to_string(self.path("mount.log")).unwrap_or_default()
    }

    /// The program with nothing of this computer's own configuration.
    fn program(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_teagarden"));
        command
            .args(args)
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap_or_default())
            .env("HOME", self.home.path())
            .env("TEAGARDEN_CONFIG_DIR", self.path("config"))
            .env("TEAGARDEN_SESSION_PATH", self.path("config/session"))
            .env("TG_API_ID", "1")
            .env("TG_API_HASH", "0123456789abcdef0123456789abcdef")
            .envs(std::env::var_os("RUST_LOG").map(|level| ("RUST_LOG", level)))
            .stdin(Stdio::null());
        command
    }

    fn run(&self, args: &[&str]) {
        let output = self.program(args).output().unwrap();
        assert!(
            output.status.success(),
            "teagarden {args:?} failed\n{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn is_mounted(&self) -> bool {
        let mountpoint = format!(" {} ", self.mountpoint.display());
        std::fs::read_to_string("/proc/self/mounts")
            .unwrap()
            .contains(&mountpoint)
    }

    /// Start mounting, and do not wait for it.
    fn start(&self) -> Child {
        let log = std::fs::File::create(self.path("mount.log")).unwrap();
        let mountpoint = self.mountpoint.to_str().unwrap().to_string();
        let args = [
            "volume",
            "mount",
            &self.volume,
            &mountpoint,
            "--password-file",
            &self.password,
        ];
        self.program(&args)
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap()
    }

    fn mount(&mut self) {
        self.mounted = Some(self.start());
        let deadline = Instant::now() + Duration::from_secs(120);
        while !self.is_mounted() {
            let ended = self.mounted.as_mut().unwrap().try_wait().unwrap();
            assert!(
                ended.is_none() && Instant::now() < deadline,
                "the volume was not mounted ({ended:?})\n{}",
                self.mount_log()
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn unmount(&mut self) {
        self.run(&["volume", "unmount", self.mountpoint.to_str().unwrap()]);
        let status = self.mounted.take().unwrap().wait().unwrap();
        assert!(
            status.success(),
            "the mount ended with {status}\n{}",
            self.mount_log()
        );
        assert!(!self.is_mounted());
    }
}

impl Computer {
    /// The program ends without a chance to do anything, as in a power cut.
    fn kill(&mut self) {
        let connection = self.connection();
        let mut child = self.mounted.take().unwrap();
        child.kill().unwrap();
        self.assert_ends(&mut child, connection);
        self.detach();
    }

    /// The number the kernel gives to this mount, read without asking the mount.
    fn connection(&self) -> Option<String> {
        let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
        let mut mounts = mounts.lines().map(|line| line.split(' '));
        mounts.find_map(|mut fields| {
            let device = fields.nth(2)?;
            let mountpoint = fields.nth(1)?;
            let number = device.split(':').nth(1)?;
            (Path::new(mountpoint) == self.mountpoint).then(|| number.to_string())
        })
    }

    /// A killed program is gone at once, unless a thread of it waits in the kernel
    /// for something that only the program itself could have given.
    fn assert_ends(&self, child: &mut Child, connection: Option<String>) {
        if let Err(threads) = self.ends(child, connection) {
            panic!("the killed program does not end:\n{threads}");
        }
    }

    /// Or what its threads were doing. Then the mount is cut off, which ends it.
    fn ends(&self, child: &mut Child, connection: Option<String>) -> Result<(), String> {
        if ended_within(child, Duration::from_secs(20)).is_some() {
            return Ok(());
        }
        let mut threads = String::new();
        for thread in std::fs::read_dir(format!("/proc/{}/task", child.id())).unwrap() {
            let status = std::fs::read_to_string(thread.unwrap().path().join("status"));
            let status = status.unwrap_or_default();
            threads += &status.lines().take(3).collect::<Vec<_>>().join(", ");
            threads += "\n";
        }
        cut_off(connection);
        ended_within(child, Duration::from_secs(20)).expect("not even without its mount");
        Err(threads)
    }

    fn detach(&self) {
        for bin in ["fusermount3", "fusermount"] {
            let _ = Command::new(bin).arg("-uz").arg(&self.mountpoint).output();
        }
    }
}

impl Drop for Computer {
    fn drop(&mut self) {
        if let Some(mut child) = self.mounted.take() {
            self.detach();
            let _ = child.kill();
            // A program that hangs in the kernel does not end, not even now.
            let _ = ended_within(&mut child, Duration::from_secs(10));
        }
    }
}

/// Without this a mount that hangs, and all who use it, would stay stuck.
fn cut_off(connection: Option<String>) {
    if let Some(connection) = connection {
        let abort = format!("/sys/fs/fuse/connections/{connection}/abort");
        let _ = std::fs::write(abort, "1");
    }
}

fn ended_within(child: &mut Child, limit: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + limit;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() > deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn the_mounted_program_sends_nothing_readable() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    let large = CONTENT.as_bytes().repeat(30_000);
    let root = computer.mountpoint.clone();
    let folder = root.join(FOLDER);
    std::fs::create_dir(&folder).unwrap();
    std::fs::create_dir(folder.join(INNER)).unwrap();
    std::fs::write(folder.join(INNER).join(FILE), CONTENT).unwrap();
    std::fs::write(folder.join(LARGE), &large).unwrap();
    std::fs::write(folder.join(INNER).join(FILE), EDITED).unwrap();
    std::fs::rename(folder.join(INNER).join(FILE), folder.join(RENAMED)).unwrap();
    std::fs::remove_dir(folder.join(INNER)).unwrap();
    computer.unmount();

    // A second mount reads what the first one sent.
    computer.mount();
    assert_eq!(
        std::fs::read_to_string(folder.join(RENAMED)).unwrap(),
        EDITED
    );
    assert_eq!(std::fs::read(folder.join(LARGE)).unwrap(), large);
    std::fs::remove_file(folder.join(RENAMED)).unwrap();
    computer.unmount();

    assert_eq!(server.unanswered(), Vec::<String>::new());
    let documents = server.documents();
    // The header, two folders, two files, an edit, a rename and two deletions.
    assert!(documents.len() >= 9, "only {} documents", documents.len());
    let host = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
    let home = computer.home.path().to_str().unwrap();
    let mut searched = vec![
        VOLUME,
        PASSWORD,
        FOLDER,
        INNER,
        FILE,
        RENAMED,
        LARGE,
        "Marked-",
        CONTENT,
        "Alder Row",
        EDITED,
        "9th of March",
        home,
        "teagarden",
        "\"path\"",
        "\"volume_id\"",
    ];
    // A short host name stands in unrelated bytes by chance.
    if host.trim().len() >= 6 {
        searched.push(host.trim());
    }
    for text in searched {
        let holding = server.requests_holding(text);
        assert!(holding.is_empty(), "{text:?} left in {holding:?}");
    }
    for document in &documents {
        let name = uuid::Uuid::parse_str(&document.file_name).expect("a UUID name");
        assert_eq!(name.get_version_num(), 4, "{}", document.file_name);
        assert_eq!(document.mime_type, "application/octet-stream");
        assert_eq!(document.caption, "");
        assert!(document.bytes.len() >= 64 * 1024);
    }
}

/// What one computer does in the shared volume, through ordinary programs. Every
/// step on its own files must work; `set -e` ends the script at the first that
/// does not. The other computer's files come and go while it looks at them.
///
/// `both` is changed by both computers, in turn by writing it anew and through a
/// temporary file. Whoever reads it must find one whole version: 500 equal lines.
/// `log` belongs to one computer, `both.log` to both; no line may be damaged.
const WORK: &str = r#"
set -eu
cd "$1"; me=$2; rounds=$3; i=0
whole() {
  if cat "$1" > "$4/read" 2>/dev/null && [ -s "$4/read" ]; then
    lines=$(sort -u "$4/read" | wc -l); all=$(wc -l < "$4/read")
    [ "$lines" = 1 ] && [ "$all" = 500 ] || { echo "a mixture in $1:"; sort "$4/read" | uniq -c; exit 1; }
  fi
}
while [ $i -lt $rounds ]; do
  i=$((i + 1))
  echo "$me $i" > "$me-$i.new"
  mv "$me-$i.new" "$me-$i.txt"
  test "$(cat "$me-$i.txt")" = "$me $i"
  mkdir "$me-folder-$i"
  whole both - - "$4"
  yes "$me $i" | head -n 500 > "$4/source"
  if [ $((i % 2)) = 0 ]; then cp "$4/source" both; else cp "$4/source" "$me.new"; mv "$me.new" both; fi
  whole both - - "$4"
  echo "$me $i" >> "$me.log"
  echo "$me $i" >> both.log
  ls -l > /dev/null 2>&1 || true
  cat ./*.txt > /dev/null 2>&1 || true
  if [ $((i % 3)) = 0 ]; then rm "$me-$i.txt"; rmdir "$me-folder-$i"; fi
done
"#;

/// Both computers create, rename, list, read and delete in one folder at the same
/// time, and change one file both. Nobody may hang, no reader may find a mixture of
/// two versions, and at the end both hold the same: every file that was kept, with
/// its content, and none that was deleted.
///
/// The work is done by other processes, so that a hang fails the test and does
/// not hang it. `TEAGARDEN_TEST_ROUNDS` makes the run longer.
#[test]
fn two_computers_change_one_folder_at_the_same_time() {
    if !can_mount() {
        return;
    }
    let rounds: usize = std::env::var("TEAGARDEN_TEST_ROUNDS")
        .map_or(12, |rounds| rounds.parse().expect("a number of rounds"));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, mut first, mut second) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let first = Computer::new(&server).await;
        let second = Computer::new(&server).await;
        (server, first, second)
    });
    first.create_volume();
    second.attach(&first);
    first.mount();
    second.mount();

    let work = |computer: &Computer, me: &str| {
        let log = std::fs::File::create(computer.path("work.log")).unwrap();
        Command::new("sh")
            .args(["-c", WORK, "work"])
            .arg(&computer.mountpoint)
            .args([me, &rounds.to_string()])
            .arg(computer.home.path())
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap()
    };
    let mut workers = [work(&first, "a"), work(&second, "b")];
    let started = Instant::now();
    let limit = Duration::from_secs(60 + 20 * rounds as u64);
    for (worker, computer) in workers.iter_mut().zip([&first, &second]) {
        let ended = ended_within(worker, limit.saturating_sub(started.elapsed()));
        let log = std::fs::read_to_string(computer.path("work.log")).unwrap();
        let status = ended.unwrap_or_else(|| {
            panic!(
                "a computer hung after {limit:?}\n{log}\n{}",
                computer.mount_log()
            )
        });
        assert!(status.success(), "{log}\n{}", computer.mount_log());
    }

    let mut expected = std::collections::BTreeMap::new();
    for me in ["a", "b"] {
        let lines = (1..=rounds).map(|i| format!("{me} {i}\n")).collect();
        expected.insert(format!("{me}.log"), Some(lines));
        for i in (1..=rounds).filter(|i| i % 3 != 0) {
            expected.insert(format!("{me}-{i}.txt"), Some(format!("{me} {i}\n")));
            expected.insert(format!("{me}-folder-{i}"), None);
        }
    }
    // The fake server pushes nothing, so a mount reads the topic after a save of
    // its own. One more save each brings the last changes in.
    let deadline = Instant::now() + Duration::from_secs(120);
    let holds = |computer: &Computer| {
        let mut found = std::collections::BTreeMap::new();
        for entry in std::fs::read_dir(&computer.mountpoint).ok()? {
            let entry = entry.ok()?;
            let name = entry.file_name().into_string().unwrap();
            let content = match entry.file_type().ok()?.is_dir() {
                true => None,
                false => Some(std::fs::read_to_string(entry.path()).ok()?),
            };
            found.insert(name, content);
        }
        Some(found)
    };
    let mut shared = [None, None];
    loop {
        let mut found = [holds(&first), holds(&second)];
        for (found, shared) in found.iter_mut().zip(&mut shared) {
            let Some(found) = found else { continue };
            found.remove("nudge");
            *shared = Some([found.remove("both"), found.remove("both.log")]);
        }
        if shared[0] == shared[1] && found.iter().all(|f| f.as_ref() == Some(&expected)) {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "{found:#?}\n{shared:?}\nand not {expected:#?}\n{}\n{}",
            first.mount_log(),
            second.mount_log()
        );
        for computer in [&first, &second] {
            std::fs::write(computer.mountpoint.join("nudge"), b"").unwrap();
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    let [Some(Some(both)), Some(Some(log))] = shared[0].clone().unwrap() else {
        panic!("the shared files are gone: {shared:?}");
    };
    assert!(both.lines().all(|line| Some(line) == both.lines().next()));
    for line in log.lines() {
        let (me, i) = line.split_once(' ').expect(&log);
        assert!(["a", "b"].contains(&me), "{log}");
        assert!((1..=rounds).contains(&i.parse().unwrap()), "{log}");
    }
    first.unmount();
    second.unmount();
    assert_eq!(server.unanswered(), Vec::<String>::new());
    eprintln!(
        "{rounds} rounds each, {} documents, {:?}",
        server.documents().len(),
        started.elapsed()
    );
}

/// Two computers save one file without having seen each other's save. One version
/// stands, the same on both; the other is in the history and can be brought back.
#[test]
fn the_version_that_lost_can_be_restored() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_server, mut first, mut second) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let first = Computer::new(&server).await;
        let second = Computer::new(&server).await;
        (server, first, second)
    });
    first.create_volume();
    second.attach(&first);
    first.mount();
    second.mount();
    let save = |computer: &Computer, content: &str| {
        std::fs::write(computer.mountpoint.join("same"), content).unwrap();
    };
    let mut open = std::fs::File::create(first.mountpoint.join("same")).unwrap();
    std::io::Write::write_all(&mut open, b"began first").unwrap();
    std::thread::sleep(Duration::from_millis(20));
    save(&second, "began second");
    open.sync_all().unwrap();
    drop(open);

    let read = |computer: &Computer| {
        std::fs::write(computer.mountpoint.join("nudge"), b"").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        std::fs::read_to_string(computer.mountpoint.join("same")).unwrap()
    };
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut same_for = 0;
    let mut stands = String::new();
    while same_for < 5 {
        assert!(Instant::now() < deadline, "the computers do not agree");
        let (one, two) = (read(&first), read(&second));
        same_for = if one == two && one == stands {
            same_for + 1
        } else {
            0
        };
        stands = one;
    }
    first.unmount();
    second.unmount();
    let mut found = vec![stands.clone()];
    let history = first
        .program(&["volume", "history", VOLUME, "same", "--password-file"])
        .arg(&first.password)
        .output()
        .unwrap();
    let history = String::from_utf8(history.stdout).unwrap();
    eprintln!("{stands:?} stands\n{history}");
    // Columns: file id, version.
    let versions = history
        .lines()
        .filter_map(|line| uuid::Uuid::parse_str(line.split_whitespace().nth(1)?).ok());
    for version in versions.collect::<std::collections::BTreeSet<_>>() {
        let restore = ["volume", "restore-version", VOLUME, "same"];
        let password = ["--password-file", &first.password];
        first.run(&[&restore[..], &[&version.to_string()], &password].concat());
        first.mount();
        found.push(std::fs::read_to_string(first.mountpoint.join("same")).unwrap());
        first.unmount();
    }
    for content in ["began first", "began second"] {
        assert!(found[1..].contains(&content.to_string()), "{found:?}");
    }
}

/// Saves one file after another, straight, through a temporary file, or by
/// deleting it, and writes down what it is about to do and what was reported as
/// done. It ends at the first error.
const SAVES: &str = r#"
journal=$2; i=$3
cd "$1" || exit 1
echo > "$journal.inside"
while :; do
  i=$((i + 1)); name=f$((i % 4)); what=$((i % 5)); content=$i
  if [ $what = 0 ]; then content=-; fi
  yes "$i" | head -c $((i * 7919 % 300000)) > "$journal.source"
  echo "try $name $content" >> "$journal"
  case $what in
    0) rm -f $name || exit 0;;
    1|2) cp "$journal.source" $name || exit 0;;
    *) cp "$journal.source" temporary || exit 0; mv temporary $name || exit 0;;
  esac
  echo "ok $name $content" >> "$journal"
done
"#;

/// With `TEAGARDEN_TEST_KEEP` set to a folder, copy there what this computer and
/// the server hold, to look at a loss on a copy. The two last kills are kept.
fn keep_state(computer: &Computer, server: &FakeTelegram, kill: usize, when: &str, times: &str) {
    let Some(folder) = std::env::var_os("TEAGARDEN_TEST_KEEP").map(PathBuf::from) else {
        return;
    };
    let _ = std::fs::remove_dir_all(folder.join(format!("{:03}", kill.saturating_sub(2))));
    let folder = folder.join(format!("{kill:03}")).join(when);
    std::fs::create_dir_all(folder.join("server")).unwrap();
    let mut home = Command::new("cp");
    home.arg("-a").arg(computer.path(".local"));
    home.args([computer.path("config"), computer.path("journal")]);
    home.args([computer.path("mount.log"), computer.path("password")]);
    let copied = home.arg(&folder).output().unwrap();
    assert!(copied.status.success(), "{copied:?}");
    std::fs::write(folder.join("times"), times).unwrap();
    for document in server.documents() {
        let name = format!("server/{}", document.message_id);
        std::fs::write(folder.join(name), document.bytes.as_slice()).unwrap();
    }
    let requests = server.requests().into_iter().map(|r| r.method + "\n");
    std::fs::write(folder.join("requests"), requests.collect::<String>()).unwrap();
}

/// All that is in the volume, read as a user would.
fn all_files(computer: &Computer) -> Vec<(String, std::io::Result<Option<String>>)> {
    let mut names: Vec<_> = match std::fs::read_dir(&computer.mountpoint) {
        Ok(entries) => entries
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect(),
        Err(error) => return vec![("the folder".into(), Err(error))],
    };
    names.extend((0..4).map(|i| format!("f{i}")));
    names.sort();
    names.dedup();
    let read = |name: String| {
        let read = match std::fs::read_to_string(computer.mountpoint.join(&name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            read => read.map(Some),
        };
        (name, read)
    };
    names.into_iter().map(read).collect()
}

fn in_short(files: &[(String, std::io::Result<Option<String>>)]) -> String {
    let mut short = String::new();
    for (name, read) in files {
        let read = read.as_ref();
        let read = read.map(|t| t.as_ref().map(|t| (t.len(), &t[..t.len().min(12)])));
        short += &format!("  {name}: {read:?}\n");
    }
    short
}

/// Does what is missing come back: by itself, with the next change, or with
/// another mount? And what does the history say?
fn after_a_loss(computer: &mut Computer) -> String {
    let look = |computer: &Computer| in_short(&all_files(computer));
    std::thread::sleep(Duration::from_secs(5));
    let mut report = format!("after 5 s:\n{}", look(computer));
    std::fs::write(computer.mountpoint.join("nudge"), b"").unwrap();
    std::thread::sleep(Duration::from_secs(2));
    report += &format!("after another save:\n{}", look(computer));
    computer.unmount();
    let history = computer
        .program(&["volume", "history", VOLUME, "--password-file"])
        .arg(&computer.password)
        .output()
        .unwrap();
    report += &String::from_utf8(history.stdout).unwrap();
    computer.mount();
    report + &format!("after another mount:\n{}", look(computer))
}

/// A kill between the making of a file and the first write to it. The making was
/// reported as done, so the new file is there, and empty. A file that was there
/// before keeps what was in it.
#[test]
fn a_kill_before_the_first_write_empties_no_file_that_was_there() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    let (old, new) = (
        computer.mountpoint.join("old"),
        computer.mountpoint.join("new"),
    );
    std::fs::write(&old, "saved before").unwrap();
    let open = [&old, &new].map(|path| std::fs::File::create(path).unwrap());
    computer.kill();
    drop(open);
    computer.mount();
    assert_eq!(std::fs::read_to_string(&old).unwrap(), "saved before");
    assert_eq!(std::fs::read_to_string(&new).unwrap(), "");
    computer.unmount();
}

/// The program is killed at random moments, at work or while it starts. After
/// each kill every file must be as it was last reported saved, or as a later step
/// that was not reported wanted it. A new file that is written in place may also be
/// empty: the kill came after it was made and before anything was written to it. A
/// file that was there before may never become empty.
/// A file that can be read only a moment later
/// is counted apart from one that is lost. `TEAGARDEN_TEST_KILLS` sets how many.
#[test]
fn kills_at_random_moments_lose_nothing_that_was_reported_as_saved() {
    if !can_mount() {
        return;
    }
    let kills: usize = std::env::var("TEAGARDEN_TEST_KILLS")
        .map_or(4, |kills| kills.parse().expect("a number of kills"));
    let random = |below: u128| (uuid::Uuid::new_v4().as_u128() >> 64) % below;
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    let journal = computer.path("journal");
    let content = |id: &str| {
        let i: usize = id.parse().unwrap();
        let mut content = format!("{i}\n").repeat(300_000 / (id.len() + 1) + 1);
        content.truncate(i * 7919 % 300_000);
        content
    };
    let (mut last, mut reported, mut undecided, mut finished) = (0, 0, 0, 0);
    // Lines at the head of the journal that say what was found, not what was done.
    let mut found = 0;
    let mut times = String::new();
    let (mut lost, mut late) = (String::new(), String::new());
    for kill in 1..=kills {
        let inside = computer.path("journal.inside");
        let _ = std::fs::remove_file(&inside);
        let mut saves = Command::new("sh")
            .args(["-c", SAVES, "saves"])
            .args([&computer.mountpoint, &journal])
            .arg(last.to_string())
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        while !inside.exists() {
            assert!(Instant::now() < deadline, "the saving program never began");
            std::thread::sleep(Duration::from_millis(1));
        }
        let after = random(1500);
        std::thread::sleep(Duration::from_millis(after as u64));
        computer.kill();
        let ended = ended_within(&mut saves, Duration::from_secs(30));
        assert!(ended.is_some(), "the saving program hangs after the kill");
        times += &format!("{kill}: {after} ms\n");
        keep_state(&computer, &server, kill, "killed", &times);
        if kill % 5 == 0 {
            // Once more, while it starts and finishes what was cut off.
            let mut starting = computer.start();
            std::thread::sleep(Duration::from_millis(random(1000) as u64));
            let connection = computer.connection();
            starting.kill().unwrap();
            computer.assert_ends(&mut starting, connection);
            computer.detach();
        }
        computer.mount();

        let steps = std::fs::read_to_string(&journal).unwrap_or_default();
        let mut allowed = std::collections::BTreeMap::<&str, Vec<&str>>::new();
        for step in steps.lines() {
            let [done, name, id] = step.split(' ').collect::<Vec<_>>()[..] else {
                panic!("{step}");
            };
            let states = allowed.entry(name).or_insert_with(|| vec!["-"]);
            if done == "ok" {
                states.clear();
            }
            states.push(id);
            if let Ok(id) = id.parse::<usize>() {
                // What `SAVES` writes in place, without a temporary file.
                let in_place = matches!(id % 5, 1 | 2);
                if done == "try" && in_place && states.contains(&"-") {
                    states.push("empty");
                }
                last = last.max(id);
            }
        }
        last += 5;
        let judge = |files: &[(String, std::io::Result<Option<String>>)]| {
            let (mut seen, mut wrong) = (String::new(), String::new());
            for (name, there) in files {
                let id = match there {
                    Ok(None) => Some("-"),
                    Ok(Some(there)) if there.is_empty() => Some("empty"),
                    Ok(Some(there)) => there
                        .lines()
                        .next()
                        .filter(|id| id.parse::<usize>().is_ok() && *there == content(id)),
                    Err(_) => None,
                };
                // `temporary` is not a file anybody was promised, but what is in it
                // must be whole. Nothing else may have appeared.
                let right = match (allowed.get(name.as_str()), id) {
                    (Some(states), Some(id)) => states.contains(&id) || states.contains(&"?"),
                    (None, Some("empty")) => name == "temporary" || name == "nudge",
                    (None, Some(id)) => name == "temporary" || id == "-",
                    (_, None) => false,
                };
                if !right {
                    let states = allowed.get(name.as_str());
                    wrong += &format!("kill {kill}: {name} is wrong, allowed {states:?}\n");
                }
                if name.starts_with('f') {
                    seen += &format!("ok {name} {}\n", id.unwrap_or("?"));
                }
            }
            (seen, wrong)
        };
        let mut files = all_files(&computer);
        let (mut seen, mut wrong) = judge(&files);
        if !wrong.is_empty() {
            let at_once = in_short(&files);
            std::thread::sleep(Duration::from_millis(1500));
            files = all_files(&computer);
            let first = std::mem::take(&mut wrong);
            (seen, wrong) = judge(&files);
            if wrong.is_empty() {
                late += &format!("{first}{at_once}");
            }
        }
        if !wrong.is_empty() {
            keep_state(&computer, &server, kill, "mounted", &times);
            if let Some(folder) = std::env::var_os("TEAGARDEN_TEST_KEEP").map(PathBuf::from) {
                let kept = folder.join(format!("{kill:03}"));
                std::fs::rename(kept, folder.join(format!("lost-{kill:03}"))).unwrap();
            }
            lost += &format!(
                "{wrong}{}{steps}{}\n",
                in_short(&files),
                computer.mount_log()
            );
            lost += &after_a_loss(&mut computer);
        }
        for (name, states) in &allowed {
            if states.len() > 1 {
                undecided += 1;
                finished += usize::from(!seen.contains(&format!("ok {name} {}\n", states[0])));
            }
        }
        let done = steps.lines().skip(found);
        reported += done.filter(|step| step.starts_with("ok")).count();
        // From here on, what was found is what must stay.
        let seen_lines = seen.lines().count();
        std::fs::write(&journal, seen).unwrap();
        found = seen_lines;
    }
    computer.unmount();
    eprintln!(
        "{kills} kills: {reported} steps reported as done; {undecided} cut off, of which \
         {finished} were complete after the next mount; {} documents\n{} lost, {} late",
        server.documents().len(),
        lost.lines()
            .filter(|l| l.contains(" is wrong, allowed"))
            .count(),
        late.lines()
            .filter(|l| l.contains(" is wrong, allowed"))
            .count()
    );
    assert!(
        lost.is_empty() && late.is_empty(),
        "lost:\n{lost}\nlate:\n{late}"
    );
}

/// Reads the file `$1` without a pause from the first line on its stdin until it is
/// killed. It says what it read when that changes, and the shell says what failed.
///
/// Not read here: every program that a test beside this one starts gets a copy of what
/// this process has open for a moment, and with such a copy the mount is busy.
const READ_AGAIN_AND_AGAIN: &str = r#"
read -r go
last=
while :; do
    text=
    IFS= read -r text < "$1"
    [ "$text" = "$last" ] || printf '%s\n' "$text"
    last=$text
done
"#;

/// As soon as the volume is mounted, every file in it can be read. Whoever asks
/// first must not be refused.
#[test]
fn a_volume_can_be_read_as_soon_as_it_is_mounted() {
    if !can_mount() {
        return;
    }
    let mounts: usize = std::env::var("TEAGARDEN_TEST_MOUNTS")
        .map_or(5, |mounts| mounts.parse().expect("a number of mounts"));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    std::fs::write(computer.mountpoint.join("file"), "content").unwrap();
    computer.unmount();
    let mut refused = String::new();
    for mount in 1..=mounts {
        let mut reader = Command::new("sh")
            .args(["-c", READ_AGAIN_AND_AGAIN, "sh"])
            .arg(computer.mountpoint.join("file"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        computer.mounted = Some(computer.start());
        let deadline = Instant::now() + Duration::from_secs(120);
        while !computer.is_mounted() {
            assert!(Instant::now() < deadline, "{}", computer.mount_log());
            std::thread::sleep(Duration::from_micros(200));
        }
        std::io::Write::write_all(reader.stdin.as_mut().unwrap(), b"\n").unwrap();
        std::thread::sleep(Duration::from_millis(300));
        reader.kill().unwrap();
        let read = reader.wait_with_output().unwrap();
        if read.stdout != b"content\n" || !read.stderr.is_empty() {
            refused += &format!(
                "mount {mount}: {:?} {}\n",
                String::from_utf8_lossy(&read.stdout),
                String::from_utf8_lossy(&read.stderr)
            );
        }
        if !refused.is_empty() && std::env::var_os("RUST_LOG").is_some() {
            refused += &computer.mount_log();
            break;
        }
        computer.unmount();
    }
    assert!(refused.is_empty(), "{refused}");
}

/// Over a real connection each request costs a tenth of a second, one after another.
/// A mount asks once for the start of each document, and never where one is: the
/// list of the topic has said so. `TEAGARDEN_TEST_FILES` measures larger volumes.
#[test]
fn a_mount_asks_once_for_each_document() {
    if !can_mount() {
        return;
    }
    let files: usize = std::env::var("TEAGARDEN_TEST_FILES")
        .map_or(12, |files| files.parse().expect("a number of files"));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    for file in 0..files {
        // One login pauses before each upload after twenty in a minute.
        if file > 0 && file % 18 == 0 {
            computer.unmount();
            computer.mount();
        }
        let path = computer.mountpoint.join(format!("file-{file}"));
        std::fs::write(path, format!("content {file}")).unwrap();
    }
    computer.unmount();

    let documents = server.documents().len();
    server.forget_requests();
    let started = Instant::now();
    computer.mount();
    let took = started.elapsed();
    let mut methods = std::collections::BTreeMap::<String, usize>::new();
    for request in server.requests() {
        *methods.entry(request.method).or_default() += 1;
    }
    eprintln!("{files} files, {documents} documents, mounted in {took:?}: {methods:?}");
    let located = server.count("channels.getMessages");
    let read = server.count("upload.getFile");
    for file in 0..files {
        let path = computer.mountpoint.join(format!("file-{file}"));
        let content = std::fs::read_to_string(path).unwrap();
        assert_eq!(content, format!("content {file}"));
    }
    computer.unmount();
    // The mount may send a document of its own, and read it back.
    assert!(located <= 3, "{located} questions where a document is");
    assert!(
        read <= documents + 6,
        "{read} reads for {documents} documents"
    );
}

/// The program is killed, and the volume mounted again. What an ordinary program
/// was told is saved must be there; a save that was cut off leaves the old
/// content or the new, and never neither.
#[test]
fn a_kill_loses_nothing_that_was_reported_as_saved() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    let source = computer.path("source");
    // `cp` reports an error of close(), where a save is reported as done.
    let copy = |computer: &Computer, content: &str, name: &str| {
        std::fs::write(&source, content).unwrap();
        Command::new("cp")
            .arg(&source)
            .arg(computer.mountpoint.join(name))
            .stderr(Stdio::null())
            .spawn()
            .unwrap()
    };

    // Killed right after the save was reported.
    for content in ["first", "second"] {
        assert!(copy(&computer, content, "kept").wait().unwrap().success());
        computer.kill();
        computer.mount();
        let kept = std::fs::read_to_string(computer.mountpoint.join("kept")).unwrap();
        assert_eq!(kept, content);
    }

    // Killed during the save: the server takes the request and does not answer.
    for (round, method) in ["upload.saveFilePart", "messages.sendMedia"]
        .into_iter()
        .enumerate()
    {
        let new = format!("new-{round}");
        let old = std::fs::read_to_string(computer.mountpoint.join("kept")).unwrap();
        for (name, before) in [("kept", Some(old)), (new.as_str(), None)] {
            let content = format!("cut off in {method} of {name}");
            let seen = server.count(method);
            server.stop_answering(method);
            let mut save = copy(&computer, &content, name);
            let deadline = Instant::now() + Duration::from_secs(60);
            while server.count(method) == seen {
                assert!(Instant::now() < deadline, "no {method} came");
                std::thread::sleep(Duration::from_millis(20));
            }
            computer.kill();
            let reported = save.wait().unwrap().success();
            server.answer_again();
            computer.mount();
            let after = std::fs::read_to_string(computer.mountpoint.join(name)).ok();
            eprintln!("{method}, {name}: reported saved: {reported}; there now: {after:?}");
            assert!(
                after.as_ref() == Some(&content) || (!reported && after == before),
                "{method}, {name}: {after:?}, before {before:?}, reported saved: {reported}"
            );
        }
    }

    // Killed while a program still has the file open: it wrote, and neither closed
    // nor synced, so nothing was reported as saved.
    let old = std::fs::read_to_string(computer.mountpoint.join("kept")).unwrap();
    for (name, before) in [("kept", Some(old)), ("new-open", None)] {
        let mut open = std::fs::File::create(computer.mountpoint.join(name)).unwrap();
        std::io::Write::write_all(&mut open, b"written, not closed").unwrap();
        computer.kill();
        drop(open);
        computer.mount();
        let after = std::fs::read_to_string(computer.mountpoint.join(name)).ok();
        eprintln!("open, {name}: there now: {after:?}");
        assert!(
            after.as_deref() == Some("written, not closed") || after == before,
            "open, {name}: {after:?}, before {before:?}"
        );
    }
    computer.unmount();
}

impl Computer {
    /// Every file and folder of the volume. A file with its content.
    fn tree(&self) -> BTreeMap<String, String> {
        let mut tree = BTreeMap::new();
        let mut folders = vec![self.mountpoint.clone()];
        while let Some(folder) = folders.pop() {
            for entry in std::fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                let name = path.strip_prefix(&self.mountpoint).unwrap();
                let name = name.to_str().unwrap().to_string();
                if path.is_dir() {
                    tree.insert(name + "/", String::new());
                    folders.push(path);
                } else {
                    tree.insert(name, std::fs::read_to_string(&path).unwrap());
                }
            }
        }
        tree
    }
}

/// A computer attaches a volume that holds files and folders already. Then what
/// was there at the attach is deleted, renamed, made again and edited, and the
/// computer stops while a save still waits for Telegram. It mounts again, each
/// time, sends what waited, and both computers show the same.
#[test]
fn an_attached_computer_mounts_again_after_what_was_there_is_gone() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, mut first, mut second) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let first = Computer::new(&server).await;
        let second = Computer::new(&server).await;
        (server, first, second)
    });
    first.create_volume();
    first.mount();
    let write = |computer: &Computer, name: &str, content: &str| {
        std::fs::write(computer.mountpoint.join(name), content).unwrap();
    };
    std::fs::create_dir(first.mountpoint.join("folder")).unwrap();
    for name in ["folder/inner", "deleted", "again", "edited", "old", "stays"] {
        write(&first, name, "before");
    }
    first.unmount();
    second.attach(&first);
    second.mount();
    let at = |name: &str| second.mountpoint.join(name);
    std::fs::remove_file(at("deleted")).unwrap();
    std::fs::remove_dir_all(at("folder")).unwrap();
    std::fs::rename(at("old"), at("new")).unwrap();
    std::fs::remove_file(at("again")).unwrap();
    write(&second, "again", "made again");
    write(&second, ".edited.tmp", "edited");
    std::fs::rename(at(".edited.tmp"), at("edited")).unwrap();
    // The computer stops while the upload of one more save has begun.
    let begun = server.count("upload.saveFilePart");
    server.stop_answering("upload.saveFilePart");
    let waiting = at("waiting");
    let save = std::thread::spawn(move || std::fs::write(waiting, "waited"));
    let deadline = Instant::now() + Duration::from_secs(60);
    while server.count("upload.saveFilePart") == begun {
        assert!(Instant::now() < deadline, "the upload never began");
        std::thread::sleep(Duration::from_millis(20));
    }
    second.kill();
    let _ = save.join().unwrap();
    server.answer_again();

    let mut expected: BTreeMap<String, String> = [
        ("again", "made again"),
        ("edited", "edited"),
        ("new", "before"),
        ("stays", "before"),
        ("waiting", "waited"),
    ]
    .map(|(name, content)| (name.into(), content.into()))
    .into();
    for round in ["first", "second"] {
        for computer in [&mut second, &mut first] {
            computer.mount();
            assert_eq!(computer.tree(), expected);
            write(computer, round, "saved after mounting again");
            expected.insert(round.into(), "saved after mounting again".into());
            computer.unmount();
        }
    }
}

/// A file, and a folder with a file in it, are deleted on the other computer while
/// this one has the volume mounted. This one can mount the volume again.
#[test]
fn a_volume_mounts_again_after_a_deletion_elsewhere() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_server, mut first, mut second) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let first = Computer::new(&server).await;
        let second = Computer::new(&server).await;
        (server, first, second)
    });
    first.create_volume();
    second.attach(&first);
    first.mount();
    std::fs::write(first.mountpoint.join("file"), "file").unwrap();
    std::fs::create_dir(first.mountpoint.join("folder")).unwrap();
    std::fs::write(first.mountpoint.join("folder/inner"), "inner").unwrap();
    second.mount();
    std::fs::remove_file(second.mountpoint.join("file")).unwrap();
    std::fs::remove_dir_all(second.mountpoint.join("folder")).unwrap();
    let deadline = Instant::now() + Duration::from_secs(60);
    while first.mountpoint.join("file").exists() || first.mountpoint.join("folder").exists() {
        assert!(Instant::now() < deadline, "the deletions never arrived");
        std::fs::write(first.mountpoint.join("nudge"), "").unwrap();
        std::thread::sleep(Duration::from_millis(300));
    }
    first.unmount();
    first.mount();
    assert!(!first.mountpoint.join("file").exists());
    std::fs::write(first.mountpoint.join("file"), "again").unwrap();
    // Beside the mount, the index copy of the one before it is merged, and stays.
    let folder = first.volume_folder();
    let merged = folder.join("known-versions.db");
    while !merged.exists() {
        assert!(
            Instant::now() < deadline + Duration::from_secs(60),
            "nothing was merged"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
    let merged = rusqlite::Connection::open(merged).unwrap();
    let copies = merged.query_row("SELECT count(*) FROM merged_copies", [], |row| row.get(0));
    assert_eq!(copies, Ok(1));
    assert_eq!(
        std::fs::read_dir(folder.join("mount-instances"))
            .unwrap()
            .count(),
        2
    );
    first.unmount();
    second.unmount();
}

/// A volume from before 1.0.0 cannot be sealed, so it is not mounted. The program says
/// what to do instead of naming a command that refuses, and leaves the settings alone:
/// with an installation id in them, `volume revert` and `key rotate` would refuse a
/// block volume.
#[test]
fn a_refused_volume_from_before_1_0_0_is_left_as_it_was() {
    use teagarden_core::{sdo::HeaderDocument, volume::manager, wire};
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();

    // As it was: one unsigned header, no owner, no seal, no installation id.
    let folder = computer.volume_folder();
    let id = folder.file_name().unwrap().to_str().unwrap();
    let volumes = folder.parent().unwrap();
    let mut opened = manager::open_volume(id, PASSWORD.as_bytes(), volumes).unwrap();
    let root = wire::root_key(opened.hierarchy.root.as_bytes());
    let keys = wire::WireKeys::new(None, None, None, Some(root));
    let integrity = &opened.hierarchy.integrity;
    let headers: Vec<_> = server
        .documents()
        .into_iter()
        .filter_map(|document| {
            let bytes = wire::open(&keys, &document.bytes)?;
            let header = HeaderDocument::decode(&bytes, integrity).ok()?;
            Some((document.message_id, header))
        })
        .collect();
    let [(message_id, header)] = &headers[..] else {
        panic!("a new volume has one header, not {}", headers.len());
    };
    let mut header = header.clone();
    header.format = 1;
    header.wire = None;
    header.owner_public_key = None;
    header.key_generation = None;
    server.replace_document(*message_id, header.encode(integrity).unwrap());
    for made_later in ["owner-signing.key", "wire-seal.bin", "volume.json"] {
        std::fs::remove_file(folder.join(made_later)).unwrap();
    }
    assert!(!folder.join("observed-owner-policy").exists());
    opened.config.sdo_owner_public_key = None;
    opened.config.sdo_author_device_id = None;
    let settings = folder.join("volume.json");
    manager::save_config_resealed(&mut opened.config, &opened.hierarchy, &settings).unwrap();
    let before = std::fs::read(&settings).unwrap();
    let sent = server.documents().len();

    let refusal = || {
        let mut mount = computer.start();
        let status = ended_within(&mut mount, Duration::from_secs(60));
        let log = computer.mount_log();
        assert!(status.is_some_and(|status| !status.success()), "{log}");
        assert_eq!(std::fs::read(&settings).unwrap(), before, "{log}");
        log
    };
    let log = refusal();
    assert!(log.contains("a volume from before 1.0.0"), "{log}");
    assert!(log.contains("teagarden volume export-objects"), "{log}");
    server.replace_document(*message_id, b"no header".to_vec());
    let log = refusal();
    assert!(log.contains("a block volume from before 1.0.0"), "{log}");
    assert_eq!(server.documents().len(), sent);
}

/// The program is killed while a file is being written. The next mount cannot finish
/// that save, and `volume quarantine` brings back what had been written.
#[test]
fn an_interrupted_save_can_be_written_out() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    let written: Vec<u8> = (0..200_000u32).map(|n| (n / 3) as u8).collect();
    let file = begin(&computer.mountpoint.join("report"), &written);
    computer.kill();
    file.close();
    computer.mount();
    let log = computer.mount_log();
    let command = format!("`teagarden volume quarantine '{VOLUME}' --save-to FOLDER`");
    assert!(log.contains(&command), "{log}");
    assert_eq!(log.matches("  report, ").count(), 1, "{log}");

    // While it is mounted.
    let rescued = computer.path("rescued");
    let quarantine = |more: &[&str]| {
        let command = ["volume", "quarantine", VOLUME, "--password-file"];
        let args = [&command, &[computer.password.as_str()][..], more].concat();
        let output = computer.program(&args).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    let list = quarantine(&[]);
    assert!(list.contains("  report, "), "{list}");
    let output = quarantine(&["--save-to", rescued.to_str().unwrap()]);
    assert!(output.contains("200000 bytes"), "{output}");
    let folder = std::fs::read_dir(&rescued).unwrap().next().unwrap();
    let report = folder.unwrap().path().join("report");
    assert!(std::fs::read(report).unwrap() == written);
    computer.unmount();
}

/// The server refuses a save, and the program that saved is told so. The save is not
/// sent when the file is closed, nor by the next mount, and what the file held before is
/// there again. What was to be saved can be written out.
#[test]
fn a_save_that_was_refused_is_not_sent_later() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    let path = computer.mountpoint.join("report");
    std::fs::write(&path, "saved before").unwrap();

    let source = computer.path("source");
    std::fs::write(&source, "refused").unwrap();
    // The program tries more than once before it gives up.
    for _ in 0..100 {
        server.fail_next("messages.sendMedia", 400, "MEDIA_INVALID");
    }
    let copied = Command::new("cp").arg(&source).arg(&path).output().unwrap();
    server.stop_failing();
    assert!(!copied.status.success(), "the save was not refused");
    let shown_again = |when: &str| {
        let deadline = Instant::now() + Duration::from_secs(20);
        while std::fs::read_to_string(&path).unwrap() != "saved before" {
            assert!(
                Instant::now() < deadline,
                "{when}: {path:?} is not as before"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
    };
    // A mount sends documents of its own, so the history says what was sent.
    let history = |computer: &Computer| {
        let mut command = computer.program(&["volume", "history", VOLUME, "--password-file"]);
        let output = command.arg(&computer.password).output().unwrap();
        assert!(output.status.success(), "{output:?}");
        String::from_utf8(output.stdout).unwrap()
    };
    shown_again("after the refusal");
    computer.unmount();
    computer.mount();
    std::thread::sleep(Duration::from_secs(2));
    shown_again("after another mount");
    computer.unmount();
    let versions = history(&computer);
    eprintln!("{versions}");
    let of_report = versions.lines().filter(|line| line.ends_with("  report"));
    assert_eq!(of_report.count(), 1, "it was sent:\n{versions}");
    computer.mount();
    let rescued = computer.path("rescued");
    computer.run(&[
        "volume",
        "quarantine",
        VOLUME,
        "--password-file",
        &computer.password,
        "--save-to",
        rescued.to_str().unwrap(),
    ]);
    let folder = std::fs::read_dir(&rescued).unwrap().next().unwrap();
    let report = folder.unwrap().path().join("report");
    assert_eq!(std::fs::read_to_string(report).unwrap(), "refused");

    // The same file can be saved again.
    std::fs::write(&path, "saved after").unwrap();
    computer.unmount();
    computer.mount();
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "saved after");
    computer.unmount();
}

/// A file whose name is long enough to be searched for in what lies on disk.
const PLAN: &str = "Marked-Greenhouse-Plan-4471.txt";

/// What `teagarden status` says. It asks for no password.
fn status(computer: &Computer) -> String {
    let output = computer.program(&["status"]).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// The files below `folder` that hold `text` in clear, in their name or content.
fn holding(folder: &Path, text: &str) -> Vec<PathBuf> {
    let mut found = Vec::new();
    for entry in std::fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            found.extend(holding(&path, text));
        } else if path.to_string_lossy().contains(text)
            || std::fs::read(&path).is_ok_and(|bytes| {
                bytes
                    .windows(text.len())
                    .any(|part| part == text.as_bytes())
            })
        {
            found.push(path);
        }
    }
    found
}

/// A save that is set aside is told at once, with the file's name, and at every mount
/// until it is deleted. `status` counts it and names nothing.
#[test]
fn a_save_that_was_set_aside_is_told_until_it_is_deleted() {
    if !can_mount() {
        return;
    }
    let (_runtime, server, mut computer, _) = mounted_with_a_report();
    let path = computer.mountpoint.join(PLAN);
    std::fs::write(&path, "saved before").unwrap();
    let source = computer.path("source");
    std::fs::write(&source, "refused").unwrap();
    for _ in 0..100 {
        server.fail_next("messages.sendMedia", 400, "MEDIA_INVALID");
    }
    let copied = Command::new("cp").arg(&source).arg(&path).output().unwrap();
    server.stop_failing();
    assert!(!copied.status.success(), "the save was not refused");

    let save_to = format!("`teagarden volume quarantine '{VOLUME}' --save-to FOLDER`");
    let delete = format!("`teagarden volume quarantine '{VOLUME}' --delete ID`");
    let told = |log: &str| {
        assert_eq!(log.matches(PLAN).count(), 1, "{log}");
        assert!(log.contains("1 save is set aside"), "{log}");
        assert!(log.contains(&save_to) && log.contains(&delete), "{log}");
        let line = log.lines().find(|line| line.contains(PLAN)).unwrap();
        assert!(line.contains("was told that the save failed"), "{line}");
        line.split_whitespace().next().unwrap().to_string()
    };
    // While it is mounted.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !computer.mount_log().contains(PLAN) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(100));
    }
    let id = told(&computer.mount_log());

    let status_text = status(&computer);
    assert!(
        status_text.contains("1 refused or interrupted save in volume"),
        "{status_text}"
    );
    assert!(status_text.contains("shows their names"), "{status_text}");
    assert!(!status_text.contains(PLAN), "{status_text}");

    for _ in 0..2 {
        computer.unmount();
        computer.mount();
        assert_eq!(told(&computer.mount_log()), id);
    }
    let in_clear = holding(&computer.volume_folder(), PLAN);
    assert!(in_clear.is_empty(), "the name lies in clear: {in_clear:?}");

    computer.run(&[
        "volume",
        "quarantine",
        VOLUME,
        "--password-file",
        &computer.password,
        "--delete",
        &id,
        "--yes",
    ]);
    computer.unmount();
    computer.mount();
    let log = computer.mount_log();
    assert!(!log.contains(PLAN) && !log.contains("set aside"), "{log}");
    let status_text = status(&computer);
    assert!(!status_text.contains("Quarantine"), "{status_text}");
    computer.unmount();
}

/// The program is told that its save failed, and the mount is killed before the file
/// is closed. The next mount names the file.
#[test]
fn a_refused_save_is_told_by_the_mount_after_a_kill() {
    if !can_mount() {
        return;
    }
    let (_runtime, server, mut computer, _) = mounted_with_a_report();
    // Before the file is there: a test beside this one can cause a save at any moment.
    for _ in 0..100 {
        server.fail_next("messages.sendMedia", 400, "MEDIA_INVALID");
    }
    let file = std::fs::File::create(computer.mountpoint.join(PLAN)).unwrap();
    std::io::Write::write_all(&mut &file, b"refused").unwrap();
    assert!(file.sync_all().is_err(), "the save was not refused");
    computer.kill();
    drop(file);
    server.stop_failing();
    computer.mount();
    let log = computer.mount_log();
    assert_eq!(log.matches(PLAN).count(), 1, "{log}");
    assert!(log.contains("was told that the save failed"), "{log}");
    computer.unmount();
}

/// A save whose record is damaged cannot be named. It is told all the same.
#[test]
fn a_set_aside_save_with_a_damaged_record_is_told_by_its_id() {
    if !can_mount() {
        return;
    }
    let (_runtime, _server, mut computer, _) = mounted_with_a_report();
    let file = begin(&computer.mountpoint.join(PLAN), "being written");
    computer.kill();
    file.close();
    let outbox = computer.volume_folder().join("outbox");
    let in_folders = |folder: &Path| -> Vec<PathBuf> {
        let entries = std::fs::read_dir(folder).unwrap();
        entries.map(|entry| entry.unwrap().path()).collect()
    };
    let spools: Vec<PathBuf> = in_folders(&outbox)
        .iter()
        .map(|installation| installation.join("write-spools"))
        .filter(|spools| spools.is_dir())
        .collect();
    let records: Vec<PathBuf> = spools
        .iter()
        .flat_map(|spools| in_folders(spools))
        .filter(|path| path.extension().is_some_and(|e| e == "intent"))
        .collect();
    assert_eq!(records.len(), 1, "{records:?}");
    std::fs::write(&records[0], b"damaged").unwrap();

    computer.mount();
    let log = computer.mount_log();
    let kept = in_folders(&records[0].parent().unwrap().join("quarantine"));
    let id = kept[0].file_name().unwrap().to_str().unwrap()[..8].to_string();
    let line = log.lines().find(|line| line.contains("name unreadable"));
    assert!(line.is_some_and(|line| line.contains(&id)), "{log}");
    computer.unmount();
}

/// A file that another program has written and holds open.
///
/// Not held here: every program that a test beside this one starts gets a copy of what
/// this process has open for a moment, and closing the copy saves the file early.
struct Held {
    program: Child,
}

impl Held {
    fn close(mut self) {
        drop(self.program.stdin.take());
        self.program.wait().unwrap();
    }
}

/// `computer` is killed while the save of `file`, open below its mount, is being sent.
fn killed_while_saving(server: &FakeTelegram, computer: &mut Computer, file: Held) {
    let sends = server.count("messages.sendMedia");
    server.stop_answering("messages.sendMedia");
    let closing = std::thread::spawn(move || file.close());
    let deadline = Instant::now() + Duration::from_secs(30);
    while server.count("messages.sendMedia") == sends {
        assert!(Instant::now() < deadline, "SETUP: nothing is sent");
        std::thread::sleep(Duration::from_millis(5));
    }
    std::thread::sleep(Duration::from_millis(50));
    computer.kill();
    closing.join().unwrap();
    server.answer_again();
}

fn begin(path: &Path, content: impl AsRef<[u8]>) -> Held {
    let content = content.as_ref();
    // It writes to the file first and then to its stderr, which says that it has.
    let mut program = Command::new("tee")
        .args([path, Path::new("/dev/stderr")])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stdin = program.stdin.as_mut().unwrap();
    let stderr = program.stderr.as_mut().unwrap();
    let mut written = vec![0; content.len()];
    std::thread::scope(|both| {
        // A long content fills the pipes: it is read while it is written.
        both.spawn(|| std::io::Write::write_all(stdin, content).unwrap());
        std::io::Read::read_exact(stderr, &mut written).unwrap();
    });
    assert!(written == content, "not what was written");
    Held { program }
}

fn reads(path: &Path, content: &str) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while std::fs::read_to_string(path).ok().as_deref() != Some(content) {
        assert!(Instant::now() < deadline, "{path:?} is not {content:?}");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A mount that finishes a cut-off save, and with it replaces what another computer
/// saved meanwhile, names the file and the command that brings the other one back.
#[test]
fn a_finished_save_that_replaces_an_unseen_one_is_told() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, mut first, mut second) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let first = Computer::new(&server).await;
        let second = Computer::new(&server).await;
        (server, first, second)
    });
    first.create_volume();
    second.attach(&first);
    first.mount();
    // A name that a shell would take apart.
    let name = "the owner's report.txt";
    let (here, there) = (first.mountpoint.join(name), second.mountpoint.join(name));
    let told = "restore-version";

    std::fs::write(&here, "old").unwrap();
    // A mount reads the whole history, so what was saved before it has been seen.
    second.mount();
    reads(&there, "old");

    // Its own version is all that the save replaces.
    let file = begin(&there, "own, cut short");
    // Another program here saves meanwhile: a version the cut-off save does not know.
    std::fs::write(&there, "own, meanwhile").unwrap();
    killed_while_saving(&server, &mut second, file);
    second.mount();
    reads(&there, "own, cut short");
    assert!(!second.mount_log().contains(told), "{}", second.mount_log());

    // A version of the other computer that it had seen.
    std::fs::write(&here, "seen").unwrap();
    second.unmount();
    second.mount();
    reads(&there, "seen");
    let file = begin(&there, "after it was seen");
    killed_while_saving(&server, &mut second, file);
    second.mount();
    reads(&there, "after it was seen");
    assert!(!second.mount_log().contains(told), "{}", second.mount_log());

    // One that it had not seen when it began to save.
    let file = begin(&there, "cut short");
    std::fs::write(&here, "from the first").unwrap();
    killed_while_saving(&server, &mut second, file);
    second.mount();
    reads(&there, "cut short");
    let log = second.mount_log();
    let config = second.volume_config();
    let volume = config["display_name"].as_str().unwrap();
    let start = format!("teagarden volume restore-version '{volume}' ");
    let command = log
        .split('`')
        .find(|part| part.starts_with(&start))
        .unwrap_or_else(|| panic!("not told:\n{log}"));
    assert!(log.contains("replaced"), "{log}");

    // The very words that are printed, as a shell takes them.
    let words = Command::new("sh")
        .args(["-c", &format!("printf '%s\\0' {command}")])
        .output()
        .unwrap();
    let words = String::from_utf8(words.stdout).unwrap();
    let password = second.password.clone();
    let mut words: Vec<&str> = words.split_terminator('\0').skip(1).collect();
    words.extend(["--password-file", password.as_str()]);
    let mounted = second.program(&words).output().unwrap();
    assert!(
        !mounted.status.success(),
        "it works while mounted: {mounted:?}"
    );
    second.unmount();
    let restored = second.program(&words).output().unwrap();
    assert!(restored.status.success(), "{restored:?}");
    second.mount();
    reads(&there, "from the first");
    second.unmount();
    first.unmount();
}

/// A mount that was put in the background can lose its terminal. What it has to say
/// after a refused save is lost then, and nothing else: the mount stays.
#[test]
fn a_refused_save_leaves_a_mount_that_cannot_write_messages_alive() {
    if !can_mount() {
        return;
    }
    let mut failed = Vec::new();
    // Only the error output is full, or both outputs have nobody at the other end.
    for gone in [false, true] {
        let (_runtime, server, mut computer, report) = mounted_with_a_report();
        computer.unmount();
        let log = std::fs::File::create(computer.path("mount.log")).unwrap();
        let (stdout, stderr) = if gone {
            (Stdio::piped(), Stdio::piped())
        } else {
            let full = std::fs::File::options().write(true).open("/dev/full");
            (log.into(), full.unwrap().into())
        };
        let args = [
            "volume",
            "mount",
            VOLUME,
            computer.mountpoint.to_str().unwrap(),
            "--password-file",
            &computer.password,
        ];
        let mut command = computer.program(&args);
        let child = command.stdout(stdout).stderr(stderr).spawn().unwrap();
        computer.mounted = Some(child);
        reads(&report, "saved before");
        // What a mount says at its start has been said by now.
        std::thread::sleep(Duration::from_secs(2));
        let child = computer.mounted.as_mut().unwrap();
        drop((child.stdout.take(), child.stderr.take()));

        let source = computer.path("source");
        std::fs::write(&source, "refused").unwrap();
        for _ in 0..100 {
            server.fail_next("messages.sendMedia", 400, "MEDIA_INVALID");
        }
        let copied = Command::new("cp").arg(&source).arg(&report).output();
        server.stop_failing();
        assert!(
            !copied.unwrap().status.success(),
            "the save was not refused"
        );
        std::thread::sleep(Duration::from_secs(2));
        let status = computer.mounted.as_mut().unwrap().try_wait().unwrap();
        let read = std::fs::read_to_string(&report);
        let written = std::fs::write(&report, "saved after");
        if status.is_some() || read.is_err() || written.is_err() {
            failed.push(format!(
                "terminal gone: {gone}; ended {status:?}, read {read:?}, write {written:?}"
            ));
        }
        computer.kill();
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

/// Another computer deletes a folder that a file was just saved in here. The mount that
/// takes that in has something to say and nowhere to say it, and it stays.
#[test]
fn a_hidden_save_leaves_a_mount_that_cannot_write_messages_alive() {
    if !can_mount() {
        return;
    }
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_server, mut first, mut second) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let first = Computer::new(&server).await;
        let second = Computer::new(&server).await;
        (server, first, second)
    });
    first.create_volume();
    second.attach(&first);
    first.mount();
    std::fs::create_dir(first.mountpoint.join("work")).unwrap();

    let config = second.volume_config();
    let volume = config["volume_id"].as_str().unwrap();
    let args = [
        "volume",
        "mount",
        volume,
        second.mountpoint.to_str().unwrap(),
        "--password-file",
        &second.password,
    ];
    let mut command = second.program(&args);
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    second.mounted = Some(command.spawn().unwrap());
    let deadline = Instant::now() + Duration::from_secs(120);
    while !second.is_mounted() {
        assert!(Instant::now() < deadline, "the volume was not mounted");
        std::thread::sleep(Duration::from_millis(100));
    }
    std::thread::sleep(Duration::from_secs(2));
    let child = second.mounted.as_mut().unwrap();
    drop((child.stdout.take(), child.stderr.take()));

    let plan = second.mountpoint.join("work/plan");
    std::fs::write(&plan, "saved here").unwrap();
    std::fs::remove_dir(first.mountpoint.join("work")).expect("SETUP: the save was seen");

    // Nothing here touches the mount: what it takes in waits until the kernel is quiet.
    let deadline = Instant::now() + Duration::from_secs(120);
    let ended = loop {
        let ended = second.mounted.as_mut().unwrap().try_wait().unwrap();
        if ended.is_some() || status(&second).contains("Hidden:") {
            break ended;
        }
        assert!(Instant::now() < deadline, "SETUP: nothing was taken in");
        std::thread::sleep(Duration::from_millis(500));
    };
    std::thread::sleep(Duration::from_secs(2));
    let ended = ended.or(second.mounted.as_mut().unwrap().try_wait().unwrap());
    assert!(ended.is_none(), "the mount ended: {ended:?}");
    assert!(std::fs::read_dir(&second.mountpoint).is_ok());
    second.kill();
    first.unmount();
}

/// The server and a computer that has the volume mounted, with one file saved.
fn mounted_with_a_report() -> (tokio::runtime::Runtime, FakeTelegram, Computer, PathBuf) {
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    let report = computer.mountpoint.join("report");
    std::fs::write(&report, "saved before").unwrap();
    (runtime, server, computer, report)
}

fn versions_of_report(computer: &Computer) -> usize {
    let mut command = computer.program(&["volume", "history", VOLUME, "--password-file"]);
    let output = command.arg(&computer.password).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let versions = String::from_utf8(output.stdout).unwrap();
    let of_report = versions.lines().filter(|line| line.ends_with("  report"));
    of_report.count()
}

fn set_aside(computer: &Computer) -> String {
    let mut command = computer.program(&["volume", "quarantine", VOLUME, "--password-file"]);
    let output = command.arg(&computer.password).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

/// The connection breaks for a moment, just after a save arrived. The program that
/// saves waits longer and is told that the save is done, and it is there once.
#[test]
fn a_save_whose_answer_was_lost_succeeds() {
    if !can_mount() {
        return;
    }
    let (_runtime, server, mut computer, report) = mounted_with_a_report();
    server.lose_answers("messages.sendMedia", 1);
    std::fs::write(&report, "arrived").unwrap();
    let source = computer.path("source");
    std::fs::write(&source, "arrived too").unwrap();
    server.lose_answers("messages.sendMedia", 1);
    let copied = Command::new("cp").arg(&source).arg(&report).output();
    let copied = copied.unwrap();
    assert!(copied.status.success(), "{copied:?}");
    computer.unmount();
    computer.mount();
    assert_eq!(std::fs::read_to_string(&report).unwrap(), "arrived too");
    computer.unmount();
    assert_eq!(versions_of_report(&computer), 3);
}

/// The connection stays bad after a save arrived, so the program is told that it
/// failed. When the connection is back the save is shown, because it is in the volume.
/// It is not sent again and not listed among the saves that were set aside.
#[test]
fn a_save_that_arrived_but_was_reported_as_failed_is_not_called_refused() {
    if !can_mount() {
        return;
    }
    let (_runtime, server, mut computer, report) = mounted_with_a_report();
    let nothing_set_aside = set_aside(&computer);
    let source = computer.path("source");
    std::fs::write(&source, "arrived").unwrap();
    server.lose_answers("messages.sendMedia", 1);
    for _ in 0..10_000 {
        server.fail_next("messages.getReplies", 500, "TIMEOUT");
    }
    let copied = Command::new("cp").arg(&source).arg(&report).output();
    server.stop_failing();
    let copied = copied.unwrap();
    assert!(!copied.status.success(), "the program was told no error");
    let deadline = Instant::now() + Duration::from_secs(60);
    while std::fs::read_to_string(&report).unwrap() != "arrived" {
        assert!(Instant::now() < deadline, "what arrived is not shown");
        std::thread::sleep(Duration::from_millis(100));
    }
    assert_eq!(set_aside(&computer), nothing_set_aside);
    computer.unmount();
    computer.mount();
    assert_eq!(std::fs::read_to_string(&report).unwrap(), "arrived");
    computer.unmount();
    assert_eq!(set_aside(&computer), nothing_set_aside);
    assert_eq!(versions_of_report(&computer), 2, "it was sent again");
}

/// The content of each name, or none.
type State = BTreeMap<&'static str, Option<String>>;

/// Calls that change a file or send something.
const STEPS: &str = "write,writev,pwrite64,fsync,fdatasync,rename,renameat,renameat2,unlink,\
                     unlinkat,ftruncate,sendto,sendmsg";

impl Computer {
    /// Attach `strace` to the mounted program and all its threads. The program does
    /// not let itself be traced, except by root.
    fn trace(&self, arguments: &[&str]) -> Child {
        let program = self.mounted.as_ref().unwrap().id();
        let mut tracer = Command::new("sudo")
            .args(["-n", "strace", "-f", "-q", "-p", &program.to_string()])
            .args(arguments)
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let all_traced = || {
            let threads = std::fs::read_dir(format!("/proc/{program}/task")).unwrap();
            threads.flatten().all(|thread| {
                std::fs::read_to_string(thread.path().join("status"))
                    .is_ok_and(|status| !status.contains("TracerPid:\t0"))
            })
        };
        while !all_traced() {
            let ended = tracer.try_wait().unwrap();
            assert!(
                ended.is_none() && Instant::now() < deadline,
                "strace does not attach ({ended:?})"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        tracer
    }

    /// Do `work` with the mounted files; none if the mount hangs. Then it is cut
    /// off, so that `work` and everybody else who waits for it goes on.
    fn within_a_minute<T: Send>(&self, work: impl FnOnce() -> T + Send) -> Option<T> {
        let connection = self.connection();
        let (done, result) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || done.send(work()));
            let result = result.recv_timeout(Duration::from_secs(60)).ok();
            if result.is_none() {
                cut_off(connection);
            }
            result
        })
    }

    /// Bring `file` and `moved` into the state `before`, reported as saved.
    fn put(&self, before: &State) -> std::io::Result<()> {
        for (name, content) in before {
            let path = self.mountpoint.join(name);
            match content {
                Some(content) => std::fs::write(path, content)?,
                None if path.exists() => std::fs::remove_file(path)?,
                None => (),
            }
        }
        // The mount reads its own saves back; let that pass.
        std::thread::sleep(Duration::from_millis(300));
        Ok(())
    }

    fn found(&self) -> State {
        let read = |name| match std::fs::read_to_string(self.mountpoint.join(name)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            read => Some(read.unwrap_or_else(|error| format!("unreadable: {error}"))),
        };
        ["file", "moved", "bystander"]
            .map(|name| (name, read(name)))
            .into()
    }

    /// Do `operation` with an ordinary program. Whether it was reported as done.
    fn act(&self, operation: &str) -> bool {
        let file = self.mountpoint.join("file");
        let mut command = match operation {
            "new" | "replace" => Command::new("cp"),
            "rename over" => Command::new("mv"),
            _ => Command::new("rm"),
        };
        command.arg("-f");
        match operation {
            "new" | "replace" => drop(command.arg(self.path("source"))),
            "rename over" => drop(command.arg(self.mountpoint.join("moved"))),
            _ => (),
        }
        let done = command.arg(file).stderr(Stdio::null()).status();
        done.unwrap().success()
    }

    /// Which of the calls in [`STEPS`] `operation` takes, and how often the busiest
    /// thread makes each. None if the mount hangs or the files are not as wanted.
    fn calls(&mut self, operation: &str, wanted: &State) -> Option<BTreeMap<String, usize>> {
        let trace = self.path("trace");
        let filter = format!("trace={STEPS}");
        let mut tracer = self.trace(&["-o", trace.to_str().unwrap(), "-e", &filter]);
        let done = self.within_a_minute(|| self.act(operation)) == Some(true);
        std::thread::sleep(Duration::from_millis(700));
        let right = done && self.within_a_minute(|| self.found()).as_ref() == Some(wanted);
        // `strace` ends with the program it watches.
        self.kill_and_mount();
        tracer.wait().unwrap();
        let mut made = BTreeMap::<(String, String), usize>::new();
        for line in std::fs::read_to_string(&trace).unwrap().lines() {
            let mut words = line.split_whitespace();
            let (thread, call) = (words.next().unwrap(), words.next().unwrap());
            if let Some((call, _)) = call.split_once('(') {
                *made.entry((call.into(), thread.into())).or_default() += 1;
            }
        }
        let mut calls = BTreeMap::<String, usize>::new();
        for ((call, _), times) in made {
            let most = calls.entry(call).or_default();
            *most = times.max(*most);
        }
        right.then_some(calls)
    }

    fn kill_and_mount(&mut self) {
        let connection = self.connection();
        let mut program = self.mounted.take().unwrap();
        program.kill().unwrap();
        if let Err(threads) = self.ends(&mut program, connection) {
            eprintln!("the killed program did not end:\n{threads}");
        }
        self.detach();
        self.mount();
    }
}

/// Before and after `operation`, with a content of its own each time.
fn states(operation: &str, serial: usize) -> (State, State) {
    let old = Some(format!("old {serial}"));
    let content = Some(format!("{operation} {serial}\n").repeat(3000));
    let (file, moved, wanted) = match operation {
        "new" => (None, None, content),
        "replace" => (old, None, content),
        "rename over" => (old, content.clone(), content),
        _ => (old, None, None),
    };
    let bystander = Some("bystander".to_string());
    let before = [
        ("file", file),
        ("moved", moved),
        ("bystander", bystander.clone()),
    ];
    let wanted = [("file", wanted), ("moved", None), ("bystander", bystander)];
    (before.into(), wanted.into())
}

/// The program is killed at every single step of a save, a replacement, a rename
/// and a deletion: before the first `write` of any of its threads, before the
/// second, and so on, then the same for each other call that changes a file or
/// sends something. `strace` counts the calls and kills, so this is the program as
/// it is shipped. After each kill every file must be as before or as wanted, and as
/// wanted if the operation was reported as done. Only a new file may also be empty.
#[test]
#[ignore = "needs strace and sudo without a password, and up to an hour"]
fn a_kill_at_each_step_loses_nothing_that_was_reported_as_saved() {
    if !can_mount() {
        return;
    }
    // Or only every nth step, for a quick look.
    let stride = std::env::var("TEAGARDEN_TEST_STRIDE")
        .map_or(1, |stride| stride.parse().expect("a number of steps"));
    let runtime = tokio::runtime::Runtime::new().unwrap();
    let (_server, mut computer) = runtime.block_on(async {
        let server = FakeTelegram::start().await.unwrap();
        let computer = Computer::new(&server).await;
        (server, computer)
    });
    computer.create_volume();
    computer.mount();
    let (mut problems, mut hangs, mut serial) = (0, 0, 0);
    for operation in ["new", "replace", "rename over", "delete"] {
        // The files as they should be before the operation, and what is wanted.
        let mut prepare = |computer: &mut Computer, hangs: &mut usize| {
            for _ in 0..20 {
                serial += 1;
                let (before, wanted) = states(operation, serial);
                let content = wanted["file"].as_deref().unwrap_or_default();
                std::fs::write(computer.path("source"), content).unwrap();
                match computer.within_a_minute(|| computer.put(&before)) {
                    Some(Ok(())) => return (before, wanted),
                    Some(Err(error)) => eprintln!("PREPARING {operation}: {error}"),
                    None => {
                        eprintln!("HANG while preparing {operation}");
                        *hangs += 1;
                    }
                }
                computer.kill_and_mount();
            }
            panic!("{operation} cannot be prepared");
        };
        let calls = (0..20).find_map(|_| {
            let (_, wanted) = prepare(&mut computer, &mut hangs);
            computer.calls(operation, &wanted)
        });
        let calls = calls.expect("the operation works without a kill");
        let (mut kills, mut reported_then_killed) = (0, 0);
        let (mut finished, mut left_empty) = (0, 0);
        for (call, step) in calls
            .iter()
            .flat_map(|(call, times)| (1..=*times).step_by(stride).map(move |step| (call, step)))
        {
            let (before, wanted) = prepare(&mut computer, &mut hangs);
            let connection = computer.connection();
            let filter = format!("trace={call}");
            let inject = format!("inject={call}:signal=SIGKILL:when={step}");
            let mut tracer = computer.trace(&["-o", "/dev/null", "-e", &filter, "-e", &inject]);
            let done = computer.within_a_minute(|| computer.act(operation));
            let reported = done == Some(true);
            // Reading its own save back takes the program through more steps.
            let mut program = computer.mounted.take().unwrap();
            let killed =
                done.is_some() && ended_within(&mut program, Duration::from_millis(700)).is_some();
            if !killed {
                program.kill().unwrap();
            }
            let ends = computer.ends(&mut program, connection);
            tracer.wait().unwrap();
            computer.detach();
            computer.mount();
            if done.is_none() || ends.is_err() {
                eprintln!("HANG in {operation}, {call} {step}, {ends:?}");
                hangs += 1;
            }
            let found = computer
                .within_a_minute(|| computer.found())
                .unwrap_or_else(|| {
                    eprintln!("HANG while reading after {operation}, {call} {step}");
                    hangs += 1;
                    computer.kill_and_mount();
                    computer.found()
                });
            let as_in = |state: &State, names: &[&str]| names.iter().all(|n| found[n] == state[n]);
            // A rename sends two documents. Between them both names are there.
            let both = operation == "rename over"
                && as_in(&wanted, &["file", "bystander"])
                && as_in(&before, &["moved"]);
            // A new file is created before it is filled.
            let empty = operation == "new"
                && as_in(&wanted, &["moved", "bystander"])
                && found["file"].as_deref() == Some("");
            if !(found == wanted || (!reported && (found == before || both || empty))) {
                let short = |state: &State| {
                    let short = |content: &String| {
                        let start: String = content.chars().take(60).collect();
                        format!("{} bytes, {start:?}", content.len())
                    };
                    let short = state.iter().map(|(n, c)| (*n, c.as_ref().map(short)));
                    format!("{:?}", short.collect::<Vec<_>>())
                };
                // At once: a later step may keep the test from its end.
                eprintln!(
                    "PROBLEM {operation}, {call} {step}, reported {reported}, killed {killed}:\n  \
                     before {}\n  wanted {}\n  found {}",
                    short(&before),
                    short(&wanted),
                    short(&found)
                );
                problems += 1;
            }
            if empty {
                eprintln!("EMPTY after {call} {step}");
            }
            kills += usize::from(killed);
            reported_then_killed += usize::from(killed && reported);
            finished += usize::from(killed && !reported && found == wanted);
            left_empty += usize::from(empty);
        }
        eprintln!(
            "{operation}: {calls:?}; killed at {kills} of these, {reported_then_killed} after it \
             was reported as done; {finished} finished by the next mount, {left_empty} left empty; \
             so far {problems} problems, {hangs} hangs"
        );
    }
    computer.unmount();
    assert_eq!((problems, hangs), (0, 0), "problems and hangs");
}

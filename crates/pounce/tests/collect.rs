//! pounce run end to end against a synthetic Windows tree (--source <dir>)
//! and, when the dfVFS sample is present, an NTFS image. Live collection is
//! tested on GitHub's Windows runners (.github/workflows/collector.yml).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use forensicat_core::manifest::{FileStatus, Manifest, TargetStatus};
use forensicat_core::status::{State, Status};
use forensicat_core::targets;

const BIN: &str = env!("CARGO_BIN_EXE_pounce");

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pounce-test-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    fs::create_dir_all(&d).unwrap();
    d
}

fn put(root: &Path, rel: &str, data: &[u8]) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, data).unwrap();
}

/// A small Windows-shaped tree covering each target kind and the rules the
/// script followed (OneDrive folders, duplicate profile names, excludes,
/// sidecars, the Recycle Bin cap, sensitive targets).
fn windows_tree(root: &Path) {
    put(root, "Windows/System32/config/SYSTEM", b"regf system hive");
    put(root, "Windows/System32/config/SYSTEM.LOG1", b"log1");
    put(root, "Windows/System32/config/SYSTEM.LOG2", b"log2");
    put(root, "Windows/System32/config/SOFTWARE", b"regf software");
    put(root, "Windows/System32/config/SAM", b"regf sam");
    put(
        root,
        "Windows/System32/winevt/Logs/Security.evtx",
        b"ElfFile security",
    );
    put(
        root,
        "Windows/System32/winevt/Logs/System.evtx",
        b"ElfFile system",
    );
    put(
        root,
        "Windows/System32/winevt/Logs/notes.txt",
        b"not an event log",
    );
    put(
        root,
        "Windows/Prefetch/CMD.EXE-0BD30981.pf",
        b"MAM prefetch",
    );
    put(
        root,
        "Windows/System32/drivers/etc/hosts",
        b"127.0.0.1 localhost\n",
    );
    put(
        root,
        "Windows/System32/Tasks/Microsoft/Windows/Defrag/ScheduledDefrag",
        b"<Task/>",
    );
    put(root, "Windows/INF/setupapi.dev.log", b"setupapi");
    put(root, "Windows/System32/config/systemprofile/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt", b"whoami\n");
    put(root, "ProgramData/ssh/sshd_config", b"Port 22\n");
    put(
        root,
        "ProgramData/ssh/administrators_authorized_keys",
        b"ssh-ed25519 AAAA\n",
    );
    put(
        root,
        "ProgramData/ssh/ssh_host_ed25519_key",
        b"PRIVATE HOST KEY",
    );
    put(
        root,
        "ProgramData/ssh/ssh_host_ed25519_key.pub",
        b"public host key",
    );
    put(
        root,
        "ProgramData/Microsoft/Diagnosis/EventTranscript/EventTranscript.db",
        b"SQLite format 3\0",
    );
    put(
        root,
        "ProgramData/Microsoft/Diagnosis/EventTranscript/EventTranscript.db-wal",
        b"wal",
    );
    put(
        root,
        "$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABC123.txt",
        b"$I record",
    );
    put(
        root,
        "$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABC123.txt",
        b"deleted content",
    );
    // a profile with OneDrive Known Folder Move and a local Desktop too
    let bob = "Users/bob";
    put(root, &format!("{bob}/NTUSER.DAT"), b"regf bob");
    put(root, &format!("{bob}/ntuser.dat.LOG1"), b"bob log1");
    put(
        root,
        &format!("{bob}/AppData/Local/Microsoft/Windows/UsrClass.dat"),
        b"regf classes",
    );
    put(root, &format!("{bob}/Desktop/local.lnk"), b"L\0\0\0 local");
    put(
        root,
        &format!("{bob}/OneDrive - Contoso/Desktop/cloud.lnk"),
        b"L\0\0\0 cloud",
    );
    put(
        root,
        &format!("{bob}/OneDrive - Contoso/Desktop/readme.txt"),
        b"not a shortcut",
    );
    put(
        root,
        &format!("{bob}/AppData/Local/Google/Chrome/User Data/Default/History"),
        b"SQLite format 3\0chrome",
    );
    put(
        root,
        &format!("{bob}/AppData/Local/Google/Chrome/User Data/Default/History-journal"),
        b"journal",
    );
    put(
        root,
        &format!("{bob}/AppData/Local/Google/Chrome/User Data/Profile 2/Network/Cookies"),
        b"SQLite format 3\0cookies",
    );
    put(
        root,
        &format!("{bob}/AppData/Local/Google/Chrome/User Data/Other/History"),
        b"not a profile folder",
    );
    put(
        root,
        &format!("{bob}/AppData/Roaming/Opera Software/Opera Stable/History"),
        b"SQLite format 3\0opera",
    );
    put(
        root,
        &format!("{bob}/AppData/Roaming/Microsoft/Windows/Recent/report.docx.lnk"),
        b"L\0\0\0 recent",
    );
    put(root, &format!("{bob}/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms"), b"jump list");
    put(
        root,
        &format!("{bob}/AppData/Roaming/Microsoft/Credentials/ABCDEF"),
        b"credential blob",
    );
    put(root, &format!("{bob}/.ssh/id_ed25519"), b"PRIVATE USER KEY");
    put(root, &format!("{bob}/Downloads/tool.zip"), b"PK\x03\x04");
    put(root, &format!("{bob}/AppData/Roaming/Microsoft/Windows/PowerShell/PSReadLine/Visual Studio Code Host_history.txt"), b"ls\n");
    put(root, "Users/carol/NTUSER.DAT", b"regf carol");
    put(root, "Users/Public/NTUSER.DAT", b"never collected");
    put(
        root,
        "Windows.old/Windows/System32/config/SYSTEM",
        b"regf old system",
    );
    put(
        root,
        "Windows.old/Users/alice/NTUSER.DAT",
        b"regf old alice",
    );
}

fn manifest_of(out: &Path) -> (PathBuf, Manifest, Vec<u8>) {
    let m = fs::read_dir(out)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.to_string_lossy().ends_with(".manifest.json"))
        .expect("manifest beside the collection");
    let bytes = fs::read(&m).unwrap();
    (m, serde_json::from_slice(&bytes).unwrap(), bytes)
}

fn files_by_path(m: &Manifest) -> BTreeMap<String, &forensicat_core::manifest::FileRecord> {
    m.files.iter().map(|f| (f.path.clone(), f)).collect()
}

fn sha(b: &[u8]) -> String {
    forensicat_core::writer::sha256_bytes(b)
}

#[test]
fn builtin_list_parses_and_every_target_names_its_upstream() {
    let list =
        targets::parse(include_str!("../targets/windows.yaml")).expect("built-in list parses");
    assert!(list.len() >= 150, "{} targets", list.len());
    for t in &list {
        assert!(t.upstream.is_some(), "{} has no upstream", t.id);
        assert!(t.dest.split('/').all(|c| c != ".."), "{}", t.id);
    }
    let sensitive: Vec<_> = list
        .iter()
        .filter(|t| t.sensitive)
        .map(|t| t.id.as_str())
        .collect();
    assert_eq!(
        sensitive,
        [
            "userdata.credentials",
            "userdata.dpapi",
            "userdata.ssh",
            "userdata.cloud_cli_dirs",
            "userdata.credential_files"
        ]
    );
}

#[test]
fn sensitive_targets_need_an_explicit_choice() {
    let src = tmp("sens-src");
    windows_tree(&src);
    let out = tmp("sens-out");
    let r = Command::new(BIN)
        .args(["--source"])
        .arg(&src)
        .args(["--out"])
        .arg(&out)
        .args(["--foreground"])
        .output()
        .unwrap();
    assert_eq!(r.status.code(), Some(64));
    let err = String::from_utf8_lossy(&r.stderr);
    assert!(
        err.contains("--sensitive include or --sensitive exclude"),
        "{err}"
    );
    assert!(err.contains("userdata.ssh"), "{err}");
    assert_eq!(fs::read_dir(&out).unwrap().count(), 0, "nothing written");
    // the quick profile selects none of them, so it needs no choice
    let r = Command::new(BIN)
        .args(["--source"])
        .arg(&src)
        .args(["--out"])
        .arg(&out)
        .args(["--foreground", "--profile", "quick"])
        .output()
        .unwrap();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    fs::remove_dir_all(&src).unwrap();
    fs::remove_dir_all(&out).unwrap();
}

#[test]
fn directory_source_standard_profile() {
    let src = tmp("dir-src");
    windows_tree(&src);
    let out = tmp("dir-out");
    let r = Command::new(BIN)
        .args(["--source"])
        .arg(&src)
        .args(["--out"])
        .arg(&out)
        .args([
            "--foreground",
            "--sensitive",
            "exclude",
            "--segment-size",
            "200",
            "--case",
            "IR-1",
            "--operator",
            "tester",
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&r.stdout);
    assert_eq!(
        r.status.code(),
        Some(0),
        "{stdout}\n{}",
        String::from_utf8_lossy(&r.stderr)
    );
    let (mpath, m, mbytes) = manifest_of(&out);
    let f = files_by_path(&m);
    let has = |p: &str, data: &[u8]| {
        let r = f
            .get(p)
            .unwrap_or_else(|| panic!("{p} missing; have {:?}", f.keys().collect::<Vec<_>>()));
        assert_eq!(r.status, FileStatus::Complete, "{p}");
        assert_eq!(r.sha256.as_deref(), Some(sha(data).as_str()), "{p}");
    };
    has("02_Registry/SYSTEM", b"regf system hive");
    has("02_Registry/SYSTEM.LOG1", b"log1");
    has("02_Registry/SYSTEM.LOG2", b"log2");
    has("02_Registry/SAM", b"regf sam");
    has("02_Registry/Users/bob/NTUSER.DAT", b"regf bob");
    has("02_Registry/Users/bob/NTUSER.DAT.LOG1", b"bob log1");
    has("02_Registry/Users/carol/NTUSER.DAT", b"regf carol");
    has("03_EventLogs/Security.evtx", b"ElfFile security");
    has("03_EventLogs/System.evtx", b"ElfFile system");
    assert!(!f.contains_key("03_EventLogs/notes.txt"));
    has("04_Execution/Prefetch/CMD.EXE-0BD30981.pf", b"MAM prefetch");
    has("04_Execution/SetupAPI/setupapi.dev.log", b"setupapi");
    has("04_Execution/EventTranscript.db", b"SQLite format 3\0");
    has("04_Execution/EventTranscript.db-wal", b"wal");
    has("07_Persistence/hosts", b"127.0.0.1 localhost\n");
    has(
        "07_Persistence/ScheduledTasks/System32/Microsoft/Windows/Defrag/ScheduledDefrag",
        b"<Task/>",
    );
    has("07_Persistence/OpenSSH_Server/sshd_config", b"Port 22\n");
    has(
        "07_Persistence/OpenSSH_Server/ssh_host_ed25519_key.pub",
        b"public host key",
    );
    assert!(
        !f.contains_key("07_Persistence/OpenSSH_Server/ssh_host_ed25519_key"),
        "host private key excluded"
    );
    has(
        "05_UserData/systemprofile_System32/PSReadLine/ConsoleHost_history.txt",
        b"whoami\n",
    );
    has(
        "05_UserData/bob/PSReadLine/Visual Studio Code Host_history.txt",
        b"ls\n",
    );
    // two Desktop folders: each labelled
    has(
        "05_UserData/bob/Desktop_lnk/bob_Desktop/local.lnk",
        b"L\0\0\0 local",
    );
    has(
        "05_UserData/bob/Desktop_lnk/OneDrive - Contoso_Desktop/cloud.lnk",
        b"L\0\0\0 cloud",
    );
    assert!(!f.keys().any(|k| k.ends_with("readme.txt")));
    // Chromium profiles and their sidecars, not the "Other" folder
    has(
        "06_Browser/bob/Chrome/Default/History",
        b"SQLite format 3\0chrome",
    );
    has("06_Browser/bob/Chrome/Default/History-journal", b"journal");
    has(
        "06_Browser/bob/Chrome/Profile 2/Network/Cookies",
        b"SQLite format 3\0cookies",
    );
    assert!(!f.keys().any(|k| k.contains("/Other/")));
    has(
        "06_Browser/bob/Opera/Opera Stable/History",
        b"SQLite format 3\0opera",
    );
    has(
        "05_UserData/bob/RecentItems/report.docx.lnk",
        b"L\0\0\0 recent",
    );
    has(
        "05_UserData/bob/JumpLists/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms",
        b"jump list",
    );
    assert!(!f
        .keys()
        .any(|k| k.starts_with("05_UserData/bob/RecentItems/AutomaticDestinations")));
    // the Recycle Bin is under the cap: whole, with its listing
    has(
        "05_UserData/_RecycleBin/S-1-5-21-1-2-3-1001/$IABC123.txt",
        b"$I record",
    );
    has(
        "05_UserData/_RecycleBin/S-1-5-21-1-2-3-1001/$RABC123.txt",
        b"deleted content",
    );
    assert!(f.contains_key("05_UserData/_RecycleBin_listing.csv"));
    assert!(f.contains_key("05_UserData/bob/Downloads_listing.csv"));
    has("10_WindowsOld/Registry/SYSTEM", b"regf old system");
    has(
        "10_WindowsOld/Registry/Users/alice/NTUSER.DAT",
        b"regf old alice",
    );
    // sensitive: skipped, and nothing of theirs stored
    assert!(!f
        .keys()
        .any(|k| k.contains("Credentials") || k.contains(".ssh") || k.contains("DPAPI")));
    let t: BTreeMap<_, _> = m.targets.iter().map(|t| (t.id.as_str(), t)).collect();
    assert_eq!(t["userdata.ssh"].status, TargetStatus::Skipped);
    assert_eq!(t["network.ipconfig_all"].status, TargetStatus::Skipped);
    assert_eq!(t["filesystem.ntfs_metadata"].status, TargetStatus::Skipped);
    assert_eq!(
        t["execution.search_index_edb"].status,
        TargetStatus::Skipped
    );
    assert_eq!(t["registry.ntuser"].status, TargetStatus::Collected);
    assert_eq!(t["execution.ual"].status, TargetStatus::Absent);
    assert!(!f.keys().any(|k| k.contains("Public")));
    // manifest facts
    assert_eq!(m.case.as_deref(), Some("IR-1"));
    assert_eq!(m.operator.as_deref(), Some("tester"));
    assert_eq!(m.compression.method, "zstd");
    assert!(
        m.segments.len() > 5,
        "small segment target gives many segments"
    );
    assert_eq!(m.host.source, "directory");
    assert_eq!(m.settings["sensitive"].value, "exclude");
    // the status file says complete, with the manifest's hash
    let st_path = mpath
        .to_string_lossy()
        .replace(".manifest.json", ".status.json");
    let st = Status::read(Path::new(&st_path)).unwrap();
    assert_eq!(st.state, State::Complete);
    assert_eq!(st.manifest_sha256.as_deref(), Some(sha(&mbytes).as_str()));
    assert!(st.verify.as_deref().unwrap().starts_with("intact"));
    // pounce verify, and GNU tar reading the same file
    let coll = mpath
        .to_string_lossy()
        .replace(".manifest.json", ".tar.zst");
    let v = Command::new(BIN).args(["verify", &coll]).output().unwrap();
    assert_eq!(v.status.code(), Some(0));
    let listing = Command::new("sh")
        .arg("-c")
        .arg(format!("zstd -dc '{coll}' | tar -tf -"))
        .output()
        .unwrap();
    if listing.status.success() {
        let names = String::from_utf8_lossy(&listing.stdout);
        assert!(names.lines().any(|l| l == "02_Registry/SYSTEM"));
        assert_eq!(names.lines().last(), Some("manifest.json"));
    } else if std::env::var_os("FCAT_REQUIRE_CLI").is_some() {
        panic!(
            "zstd | tar failed: {}",
            String::from_utf8_lossy(&listing.stderr)
        );
    }
    // the work folder is gone
    assert!(!fs::read_dir(&out)
        .unwrap()
        .flatten()
        .any(|e| e.path().to_string_lossy().ends_with(".work")));
    fs::remove_dir_all(&src).unwrap();
    fs::remove_dir_all(&out).unwrap();
}

#[test]
fn detached_run_reports_through_its_status_file() {
    let src = tmp("det-src");
    windows_tree(&src);
    let out = tmp("det-out");
    let t0 = Instant::now();
    let r = Command::new(BIN)
        .args(["--source"])
        .arg(&src)
        .args(["--out"])
        .arg(&out)
        .args(["--profile", "quick", "--compression", "xz"])
        .output()
        .unwrap();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(t0.elapsed() < Duration::from_secs(10));
    let text = String::from_utf8_lossy(&r.stdout);
    let status_line = text
        .lines()
        .find(|l| l.starts_with("status"))
        .expect("status path printed");
    let status = PathBuf::from(status_line.trim_start_matches("status").trim());
    let deadline = Instant::now() + Duration::from_secs(60);
    let st = loop {
        let st = Status::read(&status).unwrap();
        if !matches!(st.state, State::Starting | State::Running) {
            break st;
        }
        assert!(Instant::now() < deadline, "still {:?}", st.state);
        std::thread::sleep(Duration::from_millis(200));
    };
    assert_eq!(st.state, State::Complete, "{st:?}");
    assert!(
        st.notes.iter().any(|n| n.starts_with("detached")),
        "{:?}",
        st.notes
    );
    let s = Command::new(BIN).arg("status").arg(&out).output().unwrap();
    assert_eq!(s.status.code(), Some(0));
    let (_, m, _) = manifest_of(&out);
    assert_eq!(m.compression.method, "xz");
    assert!(m.file_name.ends_with(".tar.xz"));
    fs::remove_dir_all(&src).unwrap();
    fs::remove_dir_all(&out).unwrap();
}

/// The dfVFS NTFS sample, when fetched (scripts/fetch-samples.sh with
/// tests/fixtures/image-samples.lock); `FCAT_NTFS_IMAGE` names it. The
/// metadata pounce stores must match The Sleuth Kit's `icat` byte for byte
/// (run in CI, where sleuthkit is installed).
#[test]
fn ntfs_image_metadata_matches_icat() {
    let Some(img) = std::env::var_os("FCAT_NTFS_IMAGE").map(PathBuf::from) else {
        eprintln!("FCAT_NTFS_IMAGE not set: skipped");
        return;
    };
    let out = tmp("img-out");
    let r = Command::new(BIN)
        .args(["--source"])
        .arg(&img)
        .args(["--out"])
        .arg(&out)
        .args(["--foreground", "--profile", "quick"])
        .output()
        .unwrap();
    assert_eq!(
        r.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&r.stdout)
    );
    let (_, m, _) = manifest_of(&out);
    let f = files_by_path(&m);
    for (name, inode) in [("$MFT", "0"), ("$LogFile", "2"), ("$Boot", "7")] {
        let rec = f[&format!("01_FileSystem/{name}")];
        assert_eq!(rec.method, "raw_ntfs");
        let icat = Command::new("icat")
            .arg(&img)
            .arg(inode)
            .output()
            .expect("icat (sleuthkit) installed");
        assert!(icat.status.success());
        assert_eq!(
            rec.sha256.as_deref(),
            Some(sha(&icat.stdout).as_str()),
            "{name}"
        );
    }
    fs::remove_dir_all(&out).unwrap();
}

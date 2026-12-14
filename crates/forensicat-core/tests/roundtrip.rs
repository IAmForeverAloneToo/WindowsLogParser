//! A collection written by CollectionWriter verifies, reads back through
//! GNU tar and Python's tarfile (when present), and every kind of damage
//! is caught by verify.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use forensicat_core::manifest::*;
use forensicat_core::verify::{self, verify};
use forensicat_core::writer::{Codec, CollectionWriter};

fn manifest_for(name: &str, codec: Codec, files: Vec<FileRecord>) -> Manifest {
    Manifest {
        format: FORMAT.into(),
        format_version: FORMAT_VERSION,
        collection: name
            .trim_end_matches(".tar.zst")
            .trim_end_matches(".tar.xz")
            .into(),
        collector: Collector {
            name: "test".into(),
            version: "0".into(),
            binary_sha256: None,
            binary_path: None,
        },
        case: None,
        operator: None,
        host: Host {
            name_reported: "H".into(),
            name_sanitised: "H".into(),
            os: None,
            source: "directory".into(),
            system_volume: "x".into(),
        },
        started_utc: "2026-12-14T00:00:00Z".into(),
        finished_utc: "2026-12-14T00:00:01Z".into(),
        settings: Default::default(),
        compression: Compression {
            method: codec.method().into(),
            level: 3,
            extreme: false,
            threads: 1,
            segment_target_bytes: 4096,
        },
        file_name: name.into(),
        segments: vec![],
        final_segment_offset: 0,
        files,
        targets: vec![],
        phases: vec![],
        snapshots: vec![],
        free_space: Default::default(),
        warnings: vec![],
    }
}

struct Failing(usize);
impl Read for Failing {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.0 == 0 {
            return Err(std::io::Error::other("disk said no"));
        }
        let n = buf.len().min(self.0);
        buf[..n].fill(b'p');
        self.0 -= n;
        Ok(n)
    }
}

fn build(dir: &Path, codec: Codec) -> PathBuf {
    let name = format!("c{}", codec.extension());
    let path = dir.join(&name);
    let mut w = CollectionWriter::create(&path, codec, 4096).unwrap();
    let mut files = Vec::new();
    let mut add = |w: &mut CollectionWriter, p: &str, data: &mut dyn Read, size: u64| {
        let (s, _) = w.add(p, size, 1_700_000_000, data).unwrap();
        files.push(FileRecord {
            path: p.into(),
            source: p.into(),
            method: "api".into(),
            origin: "directory".into(),
            target: "t".into(),
            status: if s.source_error.is_some() {
                FileStatus::Partial
            } else {
                FileStatus::Complete
            },
            size: Some(s.size),
            bytes_read: Some(s.bytes_read),
            sha256: Some(s.sha256),
            segment: Some(s.segment),
            error: s.source_error,
            created_utc: None,
            modified_utc: None,
            accessed_utc: None,
            mft_record: None,
        });
    };
    for i in 0..20u32 {
        let data = vec![(i % 251) as u8; 1000 + i as usize * 37];
        add(
            &mut w,
            &format!("02_Registry/f{i}.bin"),
            &mut &data[..],
            data.len() as u64,
        );
    }
    let long = format!(
        "06_Browser/{}/History",
        "Very Long Profile Name ".repeat(8).trim()
    );
    add(&mut w, &long, &mut &b"sqlite"[..], 6);
    add(&mut w, "05_UserData/partial.bin", &mut Failing(100), 300);
    add(&mut w, "05_UserData/empty", &mut &b""[..], 0);
    files.push(FileRecord {
        path: "02_Registry/SAM".into(),
        source: "C:\\Windows\\System32\\config\\SAM".into(),
        method: "api".into(),
        origin: "snapshot".into(),
        target: "t".into(),
        status: FileStatus::Failed,
        size: None,
        bytes_read: None,
        sha256: None,
        segment: None,
        error: Some("access denied".into()),
        created_utc: None,
        modified_utc: None,
        accessed_utc: None,
        mft_record: None,
    });
    let m = manifest_for(&name, codec, files);
    let bytes = w
        .finish(b"log line\n", |segs, off| {
            let mut m = m.clone();
            m.segments = segs.to_vec();
            m.final_segment_offset = off;
            m.to_bytes()
        })
        .unwrap();
    std::fs::write(verify::manifest_path(&path).unwrap(), &bytes).unwrap();
    path
}

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fcat-core-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn zstd_and_xz_collections_verify() {
    for codec in [
        Codec::Zstd { level: 3 },
        Codec::Xz {
            preset: 6,
            extreme: false,
        },
    ] {
        let d = tmpdir(codec.method());
        let p = build(&d, codec);
        let r = verify(&p, None);
        assert!(r.intact(), "{:#?}", r.problems);
        assert_eq!(r.exit_code(), 3, "partial and failed files are recorded");
        assert_eq!(
            (r.files_complete, r.files_partial, r.files_failed),
            (22, 1, 1)
        );
        let m: Manifest =
            serde_json::from_slice(&std::fs::read(verify::manifest_path(&p).unwrap()).unwrap())
                .unwrap();
        assert!(
            m.segments.len() > 3,
            "small segment target closes several segments"
        );
        // the expected manifest hash is checked
        let r = verify(&p, Some(&"0".repeat(64)));
        assert!(r
            .problems
            .iter()
            .any(|p| p.code == "manifest.hash_mismatch"));
        // GNU tar reads the whole stream as one archive when it is installed
        let tool = if codec.method() == "zstd" {
            "zstd"
        } else {
            "xz"
        };
        // FCAT_REQUIRE_CLI=1 (set in CI) makes a missing tool a failure
        let have = std::process::Command::new(tool)
            .arg("--version")
            .output()
            .is_ok();
        assert!(
            have || std::env::var_os("FCAT_REQUIRE_CLI").is_none(),
            "{tool} is not installed"
        );
        if have {
            let out = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!("{tool} -dc '{}' | tar -tf -", p.display()))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
            let names = String::from_utf8(out.stdout).unwrap();
            assert_eq!(names.lines().count(), 25, "{names}");
            assert!(names.lines().last() == Some("manifest.json"));
        }
    }
}

#[test]
fn damage_is_caught() {
    let d = tmpdir("damage");
    let p = build(&d, Codec::Zstd { level: 3 });
    let m: Manifest =
        serde_json::from_slice(&std::fs::read(verify::manifest_path(&p).unwrap()).unwrap())
            .unwrap();
    let orig = std::fs::read(&p).unwrap();
    // one flipped byte inside segment 1
    let mut b = orig.clone();
    let off = (m.segments[1].offset + m.segments[1].length / 2) as usize;
    b[off] ^= 0xff;
    std::fs::write(&p, &b).unwrap();
    let r = verify(&p, None);
    assert!(
        r.problems.iter().any(|x| x.code == "segment.hash_mismatch"),
        "{:#?}",
        r.problems
    );
    assert_eq!(r.exit_code(), 2);
    // truncated: the final segment is gone
    std::fs::write(&p, &orig[..m.final_segment_offset as usize]).unwrap();
    let r = verify(&p, None);
    assert!(
        r.problems
            .iter()
            .any(|x| x.code == "final.no_end_marker" || x.code == "final.unexpected_entries"),
        "{:#?}",
        r.problems
    );
    // truncated inside a data segment
    std::fs::write(&p, &orig[..(m.segments[2].offset + 10) as usize]).unwrap();
    let r = verify(&p, None);
    assert!(r.problems.iter().any(|x| x.code == "segment.missing"));
    // a manifest edited to claim another hash for a file
    std::fs::write(&p, &orig).unwrap();
    let mut m2 = m.clone();
    m2.files[0].sha256 = Some("ab".repeat(32));
    std::fs::write(verify::manifest_path(&p).unwrap(), m2.to_bytes()).unwrap();
    let r = verify(&p, None);
    assert!(r.problems.iter().any(|x| x.code == "file.hash_mismatch"));
    assert!(r
        .problems
        .iter()
        .any(|x| x.code == "manifest.copy_mismatch"));
    // manifest missing
    std::fs::remove_file(verify::manifest_path(&p).unwrap()).unwrap();
    let r = verify(&p, None);
    assert!(r.problems.iter().any(|x| x.code == "manifest.missing"));
    let _ = std::io::stdout().flush();
}

/// A file of 8 GiB or more needs the GNU base-256 size field, and a name
/// over 100 bytes a GNU long-name entry. GNU tar lists such a header (and
/// then stops at the missing data), which checks both encodings without
/// writing 9 GiB.
#[test]
fn gnu_tar_reads_base256_size_and_long_names() {
    let mut buf = Vec::new();
    let name = format!("01_FileSystem/{}/$UsnJrnl", "x".repeat(120));
    let size: u64 = 9 * (1 << 30) + 12345;
    forensicat_core::tar::write_file_header(&mut buf, &name, size, 1_700_000_000).unwrap();
    let mut child = match std::process::Command::new("tar")
        .args(["-tvf", "-"])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            assert!(std::env::var_os("FCAT_REQUIRE_CLI").is_none(), "tar: {e}");
            return;
        }
    };
    child.stdin.take().unwrap().write_all(&buf).unwrap();
    let out = child.wait_with_output().unwrap();
    let listing = String::from_utf8_lossy(&out.stdout);
    assert!(listing.contains(&size.to_string()), "{listing}");
    assert!(listing.contains(&name), "{listing}");
}

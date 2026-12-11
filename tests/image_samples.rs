//! Disk image tests on dfVFS's public test images (tests/fixtures/image-samples.lock).
//!
//! `#[ignore]`d so a plain `cargo test` reports them as ignored, never as
//! passed. CI fetches the samples and runs them with `--include-ignored`,
//! where a missing tree makes them fail. Every file against The Sleuth Kit,
//! libvshadow and Plaso's image_export is tools/disk-image (tsk_check.py,
//! image_export_check.py), run in .github/workflows/disk-image.yml.

mod common;
use common::*;
use serde_json::Value;
use std::path::{Path, PathBuf};

fn tree() -> PathBuf {
    let p = std::env::var_os("WLP_IMAGE_SAMPLES")
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(env!("CARGO_MANIFEST_DIR")).join(".samples-image"));
    assert!(
        p.join("dfvfs/vss.raw").is_file(),
        "image samples missing in {}: run scripts/fetch-samples.sh .samples-image tests/fixtures/image-samples.lock",
        p.display()
    );
    p.join("dfvfs")
}

fn file<'a>(m: &'a Value, rel: &str) -> Option<&'a Value> {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
}

/// SHA-256 of the bytes `echo <text> > x:\name` writes in cmd.exe: the text,
/// the space before ">", and CR LF.
fn echoed(text: &str) -> String {
    let p = std::env::temp_dir().join(format!("wlp-it-{}-echo-{text}", std::process::id()));
    std::fs::write(&p, format!("{text} \r\n")).unwrap();
    let h = wlp::discover::sha256_file(&p).unwrap();
    let _ = std::fs::remove_file(&p);
    h
}

/// dfVFS made vss.raw with diskpart, then twice: a shadow copy, and
/// `echo VSS<n> > x:\vss<n>`. So the first snapshot has neither file, the
/// second has vss1, and the live volume has both: what WLP reads from each
/// must say exactly that.
#[test]
#[ignore = "needs the pinned dfVFS images (scripts/fetch-samples.sh)"]
fn shadow_copies_are_separate_evidence_instances_matching_how_the_volume_was_made() {
    let root = tmp("image-vss");
    let out = root.join("out");
    let o = run(&tree().join("vss.raw"), &out, &["--image-files", "all"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    let v = &m["input"]["volumes"][0];
    assert_eq!(m["input"]["partition_scheme"], "none");
    assert_eq!(v["label"], "volume");
    assert_eq!(v["file_system"], "ntfs");
    // the values libvshadow (pyvshadow 20260714) gives for the two stores
    let s = v["snapshots"].as_array().unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(s[0]["label"], "volume-vss1");
    assert_eq!(s[0]["evidence_instance"], "vss@volume-vss1");
    assert_eq!(s[0]["store_id"], "de81cc22-aa8b-11eb-9339-8cdcd4557abc");
    assert_eq!(
        s[0]["shadow_copy_id"],
        "2c6c6cc8-2b97-41da-a030-4add838ae8f6"
    );
    assert_eq!(
        s[0]["shadow_copy_set_id"],
        "6c5c9cd2-ea46-4c70-a4a8-568fdabd27c1"
    );
    assert_eq!(s[0]["created_utc"], "2021-05-01T17:40:03.2230304Z");
    assert_eq!(s[1]["store_id"], "de81cc2b-aa8b-11eb-9339-8cdcd4557abc");
    assert_eq!(
        s[1]["shadow_copy_id"],
        "19e1881a-c184-4ec4-908e-766ba3373e8a"
    );
    assert_eq!(s[1]["created_utc"], "2021-05-01T17:41:28.2249863Z");
    for x in s {
        assert_eq!(x["volume_size"], 82_771_968);
        assert_eq!(x["operating_machine"], "eternal");
    }
    let (vss1, vss2) = (echoed("VSS1"), echoed("VSS2"));
    let sha = |rel: &str| file(&m, rel).map(|f| f["sha256"].as_str().unwrap().to_string());
    assert_eq!(sha("volume-vss1/vss1"), None);
    assert_eq!(sha("volume-vss1/vss2"), None);
    assert_eq!(sha("volume-vss2/vss1"), Some(vss1.clone()));
    assert_eq!(sha("volume-vss2/vss2"), None);
    assert_eq!(sha("volume/vss1"), Some(vss1));
    assert_eq!(sha("volume/vss2"), Some(vss2));
    // the files written before both snapshots are in all three, unchanged
    for p in ["a_directory/a_file", "passwords.txt"] {
        let live = sha(&format!("volume/{p}")).unwrap();
        assert_eq!(sha(&format!("volume-vss1/{p}")), Some(live.clone()));
        assert_eq!(sha(&format!("volume-vss2/{p}")), Some(live));
    }
    // each file is tagged with its own volume's evidence instance
    for f in m["files"].as_array().unwrap() {
        let rel = f["relative_path"].as_str().unwrap();
        let want = match rel.split('/').next().unwrap() {
            "volume" => "vss",
            "volume-vss1" => "vss@volume-vss1",
            "volume-vss2" => "vss@volume-vss2",
            other => panic!("unexpected volume {other}"),
        };
        assert_eq!(f["evidence_instance"], want, "{rel}");
    }
    // and so is every event: three $MFTs, three evidence instances
    let mut by_instance = std::collections::BTreeMap::<String, u64>::new();
    for e in lines(&out.join("timeline.jsonl")) {
        let ei = e["source"]["evidence_instance"]
            .as_str()
            .unwrap()
            .to_string();
        let rel = e["source"]["relative_path"].as_str().unwrap();
        assert!(rel.ends_with("/$MFT"), "{rel}");
        *by_instance.entry(ei).or_default() += 1;
    }
    assert_eq!(
        by_instance.keys().collect::<Vec<_>>(),
        ["vss", "vss@volume-vss1", "vss@volume-vss2"]
    );
    let report = std::fs::read_to_string(out.join("report.md")).unwrap();
    assert!(
        report.contains("| `volume-vss1` | 0 | 82771968 | ntfs (shadow copy 1) | `vss@volume-vss1` | 2021-05-01T17:40:03.2230304Z | 28 | 28 |"),
        "{report}"
    );

    // the default selection: the three $MFTs only
    let out = root.join("out-default");
    let o = run(&tree().join("vss.raw"), &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let rels: Vec<String> = manifest(&out)["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["relative_path"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        rels,
        ["volume-vss1/$MFT", "volume-vss2/$MFT", "volume/$MFT"]
    );

    // --no-vss: the live volume only
    let out = root.join("out-novss");
    let o = run(&tree().join("vss.raw"), &out, &["--no-vss"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(m["files"].as_array().unwrap().len(), 1);
    assert!(file(&m, "volume/$MFT").is_some());
    assert_eq!(
        m["input"]["volumes"][0]["shadow_copies"],
        "not read (--no-vss)"
    );
}

fn unreadable(img: &Path, root: &Path, want: &str) {
    let out = root.join(format!(
        "out-{}",
        img.file_name().unwrap().to_string_lossy()
    ));
    let o = run(img, &out, &[]);
    assert_eq!(code(&o), 3, "{}", String::from_utf8_lossy(&o.stderr));
    let e = lines(&out.join("errors.jsonl"));
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0]["code"], "image.unreadable");
    let msg = e[0]["message"].as_str().unwrap();
    assert!(msg.contains(want), "{}: {msg}", img.display());
}

#[test]
#[ignore = "needs the pinned dfVFS images (scripts/fetch-samples.sh)"]
fn container_formats_and_the_ones_wlp_does_not_read() {
    let root = tmp("image-dfvfs");
    let t = tree();
    // NTFS in fixed and dynamic VHD and VHDX: one volume, its $MFT read
    for (name, fmt) in [
        ("ntfs-fixed.vhd", "vhd"),
        ("ntfs-dynamic.vhd", "vhd"),
        ("ntfs-parent.vhd", "vhd"),
        ("ntfs-fixed.vhdx", "vhdx"),
        ("ntfs-dynamic.vhdx", "vhdx"),
        ("ntfs-parent.vhdx", "vhdx"),
        ("ntfs.raw", "raw"),
    ] {
        let out = root.join(format!("out-{name}"));
        let o = run(&t.join(name), &out, &[]);
        assert_eq!(
            code(&o),
            0,
            "{name}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let m = manifest(&out);
        assert_eq!(m["input"]["format"], fmt, "{name}");
        let mft: Vec<&Value> = m["files"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|f| f["relative_path"].as_str().unwrap().ends_with("/$MFT"))
            .collect();
        assert_eq!(mft.len(), 1, "{name}");
        assert_eq!(mft[0]["disposition"], "parsed_with_events", "{name}");
    }
    // differencing disks: refused, with the reason, rather than read without the parent
    unreadable(&t.join("ntfs-differential.vhd"), &root, "VHD");
    unreadable(&t.join("ntfs-differential.vhdx"), &root, "VHDX");
    // a footer whose checksum does not match is refused (libvhdi reads this file; qemu-img does not)
    unreadable(&t.join("image.vhd"), &root, "checksum");
    // ext2 in E01, split E01 and a VMDK delta on its parent: the containers
    // are read, the ext2 volume is listed and reported as not read
    for (name, files) in [
        ("ext2.E01", vec!["ext2.E01"]),
        ("ext2.split.E01", vec!["ext2.split.E01", "ext2.split.E02"]),
        (
            "ext2-differential.vmdk",
            vec!["ext2-differential.vmdk", "ext2.vmdk"],
        ),
    ] {
        let out = root.join(format!("out-{name}"));
        let o = run(&t.join(name), &out, &[]);
        assert_eq!(
            code(&o),
            0,
            "{name}: {}",
            String::from_utf8_lossy(&o.stderr)
        );
        let m = manifest(&out);
        let got: Vec<&str> = m["input"]["container_files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["name"].as_str().unwrap())
            .collect();
        assert_eq!(got, files, "{name}");
        assert!(m["files"].as_array().unwrap().is_empty(), "{name}");
        let fs: Vec<&str> = m["input"]["volumes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v["file_system"].as_str().unwrap())
            .collect();
        assert!(fs.iter().all(|f| *f == "unknown"), "{name}: {fs:?}");
        let e = lines(&out.join("errors.jsonl"));
        assert_eq!(e.len(), 1, "{name}: {e:?}");
        assert_eq!(e[0]["code"], "image.no_readable_volume");
        assert_eq!(e[0]["severity"], "warning");
    }
    let m = manifest(&root.join("out-ext2-differential.vmdk"));
    assert_eq!(
        m["input"]["container"]["chain"],
        serde_json::json!(["ext2-differential.vmdk", "ext2.vmdk"])
    );
}

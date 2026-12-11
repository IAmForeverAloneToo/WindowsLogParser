//! Disk images as input. Every image here is built by the test itself: a
//! FAT12 volume in an MBR partition, written byte by byte from Microsoft's
//! FAT specification, then wrapped as a raw image, a fixed VHD and a
//! monolithicFlat VMDK. The run on each must equal the run on the same files
//! as a folder (`p1/...`), and the images WLP must refuse are refused with
//! the reason. The NTFS, shadow copy, E01, VHDX and sparse VMDK cases need
//! images made by other tools; they are in .github/workflows/disk-image.yml
//! (tools/disk-image) and tests/image_samples.rs.

mod common;
use common::*;
use serde_json::Value;
use std::fs;
use std::path::Path;

const SECTOR: usize = 512;

/// A FAT12 volume of `sectors` sectors (one sector per cluster) holding the
/// given files; a path's directories are created as needed (one level).
fn fat12(sectors: usize, files: &[(&str, &[u8])]) -> Vec<u8> {
    let fat_sectors = 6;
    let data_start = 1 + 2 * fat_sectors + 1; // boot, 2 FATs, root (16 entries)
    let mut v = vec![0u8; sectors * SECTOR];
    // boot sector and BPB (offsets from "FAT: General Overview of On-Disk Format")
    v[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
    v[3..11].copy_from_slice(b"MSDOS5.0");
    v[11..13].copy_from_slice(&(SECTOR as u16).to_le_bytes());
    v[13] = 1; // sectors per cluster
    v[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved
    v[16] = 2; // FATs
    v[17..19].copy_from_slice(&16u16.to_le_bytes()); // root entries
    v[19..21].copy_from_slice(&(sectors as u16).to_le_bytes());
    v[21] = 0xF8;
    v[22..24].copy_from_slice(&(fat_sectors as u16).to_le_bytes());
    v[24..26].copy_from_slice(&32u16.to_le_bytes());
    v[26..28].copy_from_slice(&2u16.to_le_bytes());
    v[28..32].copy_from_slice(&2048u32.to_le_bytes()); // hidden sectors
    v[36] = 0x80;
    v[38] = 0x29;
    v[39..43].copy_from_slice(&0x1234_5678u32.to_le_bytes());
    v[43..54].copy_from_slice(b"WLPTEST    ");
    v[54..62].copy_from_slice(b"FAT12   ");
    v[510] = 0x55;
    v[511] = 0xAA;
    let mut fat = vec![0u8; fat_sectors * SECTOR];
    let set = |fat: &mut Vec<u8>, n: usize, val: u16| {
        let o = n + n / 2;
        if n.is_multiple_of(2) {
            fat[o] = val as u8;
            fat[o + 1] = (fat[o + 1] & 0xF0) | ((val >> 8) as u8 & 0x0F);
        } else {
            fat[o] = (fat[o] & 0x0F) | ((val as u8 & 0x0F) << 4);
            fat[o + 1] = (val >> 4) as u8;
        }
    };
    set(&mut fat, 0, 0xFF8);
    set(&mut fat, 1, 0xFFF);
    let mut next = 2usize;
    let write_chain = |v: &mut Vec<u8>, fat: &mut Vec<u8>, next: &mut usize, data: &[u8]| -> u16 {
        if data.is_empty() {
            return 0;
        }
        let n = data.len().div_ceil(SECTOR);
        let first = *next;
        for i in 0..n {
            let c = first + i;
            let at = (data_start + c - 2) * SECTOR;
            let chunk = &data[i * SECTOR..data.len().min((i + 1) * SECTOR)];
            v[at..at + chunk.len()].copy_from_slice(chunk);
            set(fat, c, if i + 1 == n { 0xFFF } else { (c + 1) as u16 });
        }
        *next += n;
        first as u16
    };
    let entry = |name: &str, attr: u8, cluster: u16, size: u32| -> [u8; 32] {
        let (base, ext) = name.split_once('.').unwrap_or((name, ""));
        let mut e = [0u8; 32];
        e[0..11].copy_from_slice(format!("{base:<8}{ext:<3}").as_bytes());
        e[11] = attr;
        // 2024-01-02 03:04:06 as FAT date and time
        let t: u16 = (3 << 11) | (4 << 5) | 3;
        let d: u16 = ((2024 - 1980) << 9) | (1 << 5) | 2;
        for o in [14, 22] {
            e[o..o + 2].copy_from_slice(&t.to_le_bytes());
            e[o + 2..o + 4].copy_from_slice(&d.to_le_bytes());
        }
        e[18..20].copy_from_slice(&d.to_le_bytes());
        e[26..28].copy_from_slice(&cluster.to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        e
    };
    let mut root: Vec<[u8; 32]> = Vec::new();
    let mut dirs: Vec<(String, Vec<[u8; 32]>)> = Vec::new();
    for (path, data) in files {
        let c = write_chain(&mut v, &mut fat, &mut next, data);
        let e = entry(path.rsplit('/').next().unwrap(), 0x20, c, data.len() as u32);
        match path.split_once('/') {
            None => root.push(e),
            Some((d, _)) => match dirs.iter_mut().find(|(n, _)| n == d) {
                Some((_, es)) => es.push(e),
                None => dirs.push((d.to_string(), vec![e])),
            },
        }
    }
    for (name, es) in &dirs {
        let me = next as u16;
        let mut block = Vec::new();
        block.extend_from_slice(&entry(".", 0x10, me, 0));
        block.extend_from_slice(&entry("..", 0x10, 0, 0));
        for e in es {
            block.extend_from_slice(e);
        }
        assert!(block.len() <= SECTOR);
        let c = write_chain(&mut v, &mut fat, &mut next, &block);
        assert_eq!(c, me);
        root.push(entry(name, 0x10, c, 0));
    }
    assert!(root.len() <= 16);
    for (i, e) in root.iter().enumerate() {
        let at = (1 + 2 * fat_sectors) * SECTOR + i * 32;
        v[at..at + 32].copy_from_slice(e);
    }
    for k in 0..2 {
        let at = (1 + k * fat_sectors) * SECTOR;
        v[at..at + fat.len()].copy_from_slice(&fat);
    }
    v
}

/// A disk with an MBR and the volume as partition 1 at sector 2048.
fn mbr_disk(volume: &[u8]) -> Vec<u8> {
    let start = 2048usize;
    let mut d = vec![0u8; start * SECTOR + volume.len()];
    let p = 446;
    d[p + 4] = 0x01; // FAT12
    d[p + 8..p + 12].copy_from_slice(&(start as u32).to_le_bytes());
    d[p + 12..p + 16].copy_from_slice(&((volume.len() / SECTOR) as u32).to_le_bytes());
    d[510] = 0x55;
    d[511] = 0xAA;
    d[start * SECTOR..].copy_from_slice(volume);
    d
}

/// A fixed VHD: the disk followed by its 512-byte footer ("Virtual Hard
/// Disk Image Format Specification", Microsoft, 2006, "Hard Disk Footer
/// Format"); `bad_checksum` flips the checksum.
fn fixed_vhd(disk: &[u8], bad_checksum: bool) -> Vec<u8> {
    let mut f = [0u8; 512];
    f[0..8].copy_from_slice(b"conectix");
    f[8..12].copy_from_slice(&2u32.to_be_bytes()); // features: reserved bit
    f[12..16].copy_from_slice(&0x0001_0000u32.to_be_bytes()); // version 1.0
    f[16..24].copy_from_slice(&u64::MAX.to_be_bytes()); // data offset: none (fixed)
    f[28..32].copy_from_slice(b"wlp ");
    f[32..36].copy_from_slice(&0x0001_0000u32.to_be_bytes());
    f[36..40].copy_from_slice(b"Wi2k");
    let size = disk.len() as u64;
    f[40..48].copy_from_slice(&size.to_be_bytes());
    f[48..56].copy_from_slice(&size.to_be_bytes());
    // geometry: any value whose product covers the disk is accepted by readers
    f[56..58].copy_from_slice(&((size / 512 / (16 * 63)) as u16 + 1).to_be_bytes());
    f[58] = 16;
    f[59] = 63;
    f[60..64].copy_from_slice(&2u32.to_be_bytes()); // fixed
    f[68..84].copy_from_slice(&[0x5a; 16]); // unique id
    let sum: u32 = f.iter().map(|&b| b as u32).sum();
    let mut checksum = !sum;
    if bad_checksum {
        checksum ^= 1;
    }
    f[64..68].copy_from_slice(&checksum.to_be_bytes());
    let mut v = disk.to_vec();
    v.extend_from_slice(&f);
    v
}

fn vmdk_descriptor(
    cid: &str,
    parent_cid: &str,
    hint: Option<&str>,
    sectors: usize,
    extent: &str,
) -> String {
    let hint = hint
        .map(|h| format!("parentFileNameHint=\"{h}\"\n"))
        .unwrap_or_default();
    format!(
        "# Disk DescriptorFile\nversion=1\nCID={cid}\nparentCID={parent_cid}\n{hint}createType=\"monolithicFlat\"\n\n# Extent description\nRW {sectors} FLAT \"{extent}\" 0\n\n# The Disk Data Base\n#DDB\n\nddb.virtualHWVersion = \"4\"\nddb.geometry.cylinders = \"4\"\nddb.geometry.heads = \"16\"\nddb.geometry.sectors = \"63\"\nddb.adapterType = \"ide\"\n"
    )
}

const FIREWALL: &str = "#Version: 1.5\r\n#Software: Microsoft Windows Firewall\r\n#Time Format: UTC\r\n#Fields: date time action\r\n2024-01-02 03:04:05 ALLOW\r\n2024-01-02 03:04:06 DROP\r\n";
const NOTES: &str = "not an artifact\r\n";

/// A firewall log of 1,500 records: about 40 clusters, so the cluster chain is followed.
fn old_log() -> Vec<u8> {
    let mut v = b"#Software: Microsoft Windows Firewall\r\n#Time Format: UTC\r\n#Fields: date time action\r\n".to_vec();
    for i in 0..1500 {
        v.extend_from_slice(
            format!("2024-01-02 03:{:02}:{:02} ALLOW\r\n", i / 60 % 60, i % 60).as_bytes(),
        );
    }
    v
}

fn disk() -> Vec<u8> {
    mbr_disk(&fat12(
        2048,
        &[
            ("NOTES.TXT", NOTES.as_bytes()),
            ("FIREWALL/PFW.LOG", FIREWALL.as_bytes()),
            ("FIREWALL/OLD.LOG", &old_log()),
        ],
    ))
}

fn file<'a>(m: &'a Value, rel: &str) -> &'a Value {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))
}

fn rels(m: &Value) -> Vec<String> {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["relative_path"].as_str().unwrap().to_string())
        .collect()
}

/// The run on an image equals the run on its files as a folder named like
/// the image's label, apart from the manifest's `input`, report.md's Disk
/// image section and the report's hash in `outputs`.
fn assert_same_as_folder(img_out: &Path, folder_out: &Path) {
    let a = comparable_outputs(img_out);
    let b = comparable_outputs(folder_out);
    assert_eq!(a.keys().collect::<Vec<_>>(), b.keys().collect::<Vec<_>>());
    for (k, va) in &a {
        let vb = &b[k];
        match k.as_str() {
            "manifest.json" => {
                let mut x: Value = serde_json::from_slice(va).unwrap();
                let mut y: Value = serde_json::from_slice(vb).unwrap();
                for m in [&mut x, &mut y] {
                    m.as_object_mut().unwrap().remove("input");
                    m["outputs"].as_object_mut().unwrap().remove("report.md");
                }
                assert_eq!(x, y, "manifest.json");
            }
            "report.md" => {
                let ra = String::from_utf8(va.clone()).unwrap();
                let rb = String::from_utf8(vb.clone()).unwrap();
                let start = ra.find("\n## Disk image\n").expect("Disk image section");
                let end = start + 1 + ra[start + 1..].find("\n## ").unwrap();
                assert!(!rb.contains("## Disk image"));
                assert_eq!(format!("{}{}", &ra[..start], &ra[end..]), rb, "report.md");
            }
            _ => assert!(va == vb, "{k} differs"),
        }
    }
}

#[test]
fn raw_vhd_and_vmdk_equal_the_folder_run() {
    let root = tmp("image-formats");
    let d = disk();
    // the same files as a folder: <label>/p1/...
    let folder = root.join("folder/disk");
    fs::create_dir_all(folder.join("p1/FIREWALL")).unwrap();
    fs::write(folder.join("p1/FIREWALL/PFW.LOG"), FIREWALL).unwrap();
    fs::write(folder.join("p1/FIREWALL/OLD.LOG"), old_log()).unwrap();
    let fo = root.join("out-folder");

    let raw = root.join("disk.img");
    fs::write(&raw, &d).unwrap();
    let ro = root.join("out-raw");
    let o = run(&raw, &ro, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&ro);
    assert_eq!(
        rels(&m),
        ["p1/FIREWALL/OLD.LOG", "p1/FIREWALL/PFW.LOG"],
        "the default selection takes the firewall logs only"
    );
    assert_eq!(file(&m, "p1/FIREWALL/PFW.LOG")["events"], 2);
    assert_eq!(file(&m, "p1/FIREWALL/OLD.LOG")["events"], 1500);
    assert_eq!(m["evidence_instance"], "disk");
    let input = &m["input"];
    assert_eq!(input["kind"], "disk_image");
    assert_eq!(input["format"], "raw");
    assert_eq!(input["partition_scheme"], "mbr");
    assert_eq!(input["volumes"][0]["label"], "p1");
    assert_eq!(input["volumes"][0]["file_system"], "fat");
    assert_eq!(input["volumes"][0]["offset"], 2048 * 512);
    assert_eq!(input["listing"][0]["files_listed"], 3);
    assert_eq!(input["listing"][0]["files_selected"], 2);
    assert!(m["verification"]["inputs_unchanged"].as_bool().unwrap());
    let report = fs::read_to_string(ro.join("report.md")).unwrap();
    assert!(report.contains("## Disk image"));
    assert!(
        report.contains("| `p1` | 1048576 | 1048576 | fat | `disk` | - | 3 | 2 |"),
        "{report}"
    );
    // nothing is left in the work directory
    assert!(!ro.join(".wlp-work").exists());

    assert_eq!(
        file(&m, "p1/FIREWALL/OLD.LOG")["sha256"],
        wlp::discover::sha256_file(&folder.join("p1/FIREWALL/OLD.LOG")).unwrap()
    );
    let o = run(&folder, &fo, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_same_as_folder(&ro, &fo);

    // fixed VHD
    let vhd = root.join("vhd/disk.vhd");
    fs::create_dir_all(vhd.parent().unwrap()).unwrap();
    fs::write(&vhd, fixed_vhd(&d, false)).unwrap();
    let vo = root.join("out-vhd");
    let o = run(&vhd, &vo, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(manifest(&vo)["input"]["format"], "vhd");
    assert_eq!(manifest(&vo)["input"]["container"]["disk_type"], "fixed");
    assert_same_as_folder(&vo, &fo);

    // monolithicFlat VMDK: a descriptor and its flat extent
    let vd = root.join("vmdk");
    fs::create_dir_all(&vd).unwrap();
    fs::write(vd.join("disk-flat.vmdk"), &d).unwrap();
    fs::write(
        vd.join("disk.vmdk"),
        vmdk_descriptor(
            "1234abcd",
            "ffffffff",
            None,
            d.len() / SECTOR,
            "disk-flat.vmdk",
        ),
    )
    .unwrap();
    let mo = root.join("out-vmdk");
    let o = run(&vd.join("disk.vmdk"), &mo, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let mm = manifest(&mo);
    assert_eq!(mm["input"]["format"], "vmdk");
    let names: Vec<&str> = mm["input"]["container_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["disk.vmdk", "disk-flat.vmdk"]);
    assert_same_as_folder(&mo, &fo);

    // --image-files all also takes the file no rule selects
    let ao = root.join("out-all");
    let o = run(&raw, &ao, &["--image-files", "all"]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let am = manifest(&ao);
    assert_eq!(
        rels(&am),
        ["p1/FIREWALL/OLD.LOG", "p1/FIREWALL/PFW.LOG", "p1/NOTES.TXT"]
    );
    assert_eq!(disposition_of(&am, "p1/NOTES.TXT"), "unsupported");
    assert_eq!(
        file(&am, "p1/NOTES.TXT")["sha256"],
        sha_hex(NOTES.as_bytes())
    );
    // the image itself is untouched
    assert_eq!(fs::read(&raw).unwrap(), d);
}

fn sha_hex(b: &[u8]) -> String {
    let p = std::env::temp_dir().join(format!("wlp-it-{}-sha", std::process::id()));
    fs::write(&p, b).unwrap();
    let h = wlp::discover::sha256_file(&p).unwrap();
    let _ = fs::remove_file(&p);
    h
}

fn refused(input: &Path, root: &Path, want: &str) {
    let out = root.join(format!(
        "out-{}",
        input.file_name().unwrap().to_string_lossy()
    ));
    let o = run(input, &out, &[]);
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    match code(&o) {
        // not an image WLP reads: a usage error, nothing written
        64 => {
            assert!(err.contains(want), "{}: {err}", input.display());
            assert!(!out.exists());
        }
        // an image WLP opened and cannot read: a complete run that says why
        3 => {
            let errs = lines(&out.join("errors.jsonl"));
            assert_eq!(errs.len(), 1, "{errs:?}");
            assert_eq!(errs[0]["code"], "image.unreadable");
            let msg = errs[0]["message"].as_str().unwrap();
            assert!(msg.contains(want), "{}: {msg}", input.display());
            assert!(manifest(&out)["files"].as_array().unwrap().is_empty());
            assert!(!out.join(".wlp-work").exists());
        }
        c => panic!("{}: exit status {c}: {err}", input.display()),
    }
}

#[test]
fn images_wlp_does_not_read_are_refused_with_the_reason() {
    let root = tmp("image-refused");
    let d = disk();
    // Ex01 (EWF2) and L01 (logical evidence)
    let mut ex01 = b"EVF2\r\n\x81\x00".to_vec();
    ex01.resize(4096, 0);
    fs::write(root.join("x.Ex01"), &ex01).unwrap();
    refused(&root.join("x.Ex01"), &root, "Ex01");
    let mut l01 = b"LVF\x09\x0d\x0a\xff\x00".to_vec();
    l01.resize(4096, 0);
    fs::write(root.join("x.L01"), &l01).unwrap();
    refused(&root.join("x.L01"), &root, "L01");
    // an image extension on something that is not one
    fs::write(root.join("notes.E01"), b"hello").unwrap();
    refused(&root.join("notes.E01"), &root, "E01");
    fs::write(root.join("zeros.raw"), vec![0u8; 8192]).unwrap();
    refused(&root.join("zeros.raw"), &root, "raw");
    // a VHD whose footer checksum is wrong
    fs::write(root.join("bad.vhd"), fixed_vhd(&d, true)).unwrap();
    refused(&root.join("bad.vhd"), &root, "checksum");
    // a VMDK descriptor naming an extent outside its own directory
    let vd = root.join("vmdk/inner");
    fs::create_dir_all(&vd).unwrap();
    fs::write(root.join("vmdk/escape-flat.vmdk"), &d).unwrap();
    fs::write(
        vd.join("escape.vmdk"),
        vmdk_descriptor(
            "1234abcd",
            "ffffffff",
            None,
            d.len() / SECTOR,
            "../escape-flat.vmdk",
        ),
    )
    .unwrap();
    // (vmdk-core refuses it itself, before WLP's own check of the same rule)
    refused(
        &vd.join("escape.vmdk"),
        &root,
        "escapes the image directory",
    );
    // a delta disk whose parent no longer has the content ID it expects
    fs::write(vd.join("base-flat.vmdk"), &d).unwrap();
    fs::write(
        vd.join("base.vmdk"),
        vmdk_descriptor(
            "aaaaaaaa",
            "ffffffff",
            None,
            d.len() / SECTOR,
            "base-flat.vmdk",
        ),
    )
    .unwrap();
    fs::write(vd.join("delta-flat.vmdk"), vec![0u8; d.len()]).unwrap();
    fs::write(
        vd.join("delta.vmdk"),
        vmdk_descriptor(
            "bbbbbbbb",
            "cccccccc",
            Some("base.vmdk"),
            d.len() / SECTOR,
            "delta-flat.vmdk",
        ),
    )
    .unwrap();
    refused(&vd.join("delta.vmdk"), &root, "content ID");
    // and the delta's parent named outside the directory
    fs::write(
        vd.join("delta2.vmdk"),
        vmdk_descriptor(
            "bbbbbbbb",
            "aaaaaaaa",
            Some("../../base.vmdk"),
            d.len() / SECTOR,
            "delta-flat.vmdk",
        ),
    )
    .unwrap();
    refused(&vd.join("delta2.vmdk"), &root, "not a file beside it");
}

/// Device and live shadow copy paths are refused by the path as given,
/// before WLP opens anything (it reads an image's header to detect it).
#[test]
fn device_and_shadow_copy_paths_are_refused_before_anything_is_opened() {
    let root = tmp("image-device");
    for p in [
        r"\\.\PhysicalDrive0",
        r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1",
        "//./PhysicalDrive0",
    ] {
        let out = root.join("out");
        let o = run(Path::new(p), &out, &[]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert_eq!(code(&o), 64, "{p}: {err}");
        assert!(
            err.contains("refusing input") && err.contains("shadow-copy or device paths"),
            "{p}: {err}"
        );
        assert!(!out.exists());
    }
}

#[test]
fn a_volume_without_a_file_system_wlp_reads_is_reported_and_the_rest_is_read() {
    let root = tmp("image-unknown-fs");
    // partition 1: the FAT volume; partition 2: 1 MiB of 0xEE (no file system)
    let fat = fat12(2048, &[("FIREWALL/PFW.LOG", FIREWALL.as_bytes())]);
    let mut d = mbr_disk(&fat);
    let p2 = d.len() / SECTOR;
    d.extend(std::iter::repeat_n(0xEEu8, 2048 * SECTOR));
    let e = 446 + 16;
    d[e + 4] = 0x07;
    d[e + 8..e + 12].copy_from_slice(&(p2 as u32).to_le_bytes());
    d[e + 12..e + 16].copy_from_slice(&2048u32.to_le_bytes());
    let img = root.join("two.dd");
    fs::write(&img, &d).unwrap();
    let out = root.join("out");
    let o = run(&img, &out, &[]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    let m = manifest(&out);
    assert_eq!(rels(&m), ["p1/FIREWALL/PFW.LOG"]);
    assert_eq!(m["input"]["volumes"][1]["label"], "p2");
    assert_eq!(m["input"]["volumes"][1]["file_system"], "unknown");
    let report = fs::read_to_string(out.join("report.md")).unwrap();
    assert!(report.contains("| `p2` |"), "{report}");
    assert!(
        report.contains("no NTFS, FAT or exFAT file system"),
        "{report}"
    );
}

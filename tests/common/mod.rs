#![allow(dead_code)]
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

pub fn wlp() -> Command {
    Command::new(env!("CARGO_BIN_EXE_wlp"))
}

pub fn tmp(name: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!("wlp-it-{}-{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    p
}

pub fn run(input: &Path, out: &Path, extra: &[&str]) -> Output {
    let mut c = wlp();
    c.arg("timeline")
        .arg(input)
        .arg("--out")
        .arg(out)
        .args(extra);
    c.output().unwrap()
}

pub fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

pub fn manifest(out: &Path) -> serde_json::Value {
    serde_json::from_slice(&fs::read(out.join("manifest.json")).unwrap()).unwrap()
}

pub fn lines(p: &Path) -> Vec<serde_json::Value> {
    fs::read_to_string(p)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

pub fn disposition_of(m: &serde_json::Value, rel: &str) -> String {
    m["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["relative_path"] == rel)
        .unwrap_or_else(|| panic!("{rel} not in manifest"))["disposition"]
        .as_str()
        .unwrap()
        .to_string()
}

/// SHA-256 and modification time of every file under `root`.
pub fn snapshot(root: &Path) -> BTreeMap<String, (String, std::time::SystemTime)> {
    let mut m = BTreeMap::new();
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let e = e.unwrap();
            let md = fs::symlink_metadata(e.path()).unwrap();
            if md.is_dir() {
                stack.push(e.path());
            } else if md.is_file() {
                let h = wlp::discover::sha256_file(&e.path()).unwrap();
                m.insert(
                    e.path()
                        .strip_prefix(root)
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    (h, md.modified().unwrap()),
                );
            }
        }
    }
    m
}

/// The output directory's files, with manifest.json's `run` (run metadata) removed.
pub fn comparable_outputs(out: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut m = BTreeMap::new();
    for e in fs::read_dir(out).unwrap() {
        let e = e.unwrap();
        let name = e.file_name().to_string_lossy().into_owned();
        if name == "pivots" {
            for p in fs::read_dir(e.path()).unwrap() {
                let p = p.unwrap();
                let n = format!("pivots/{}", p.file_name().to_string_lossy());
                m.insert(n, fs::read(p.path()).unwrap());
            }
            continue;
        }
        let mut b = fs::read(e.path()).unwrap();
        if name == "manifest.json" {
            let mut v: serde_json::Value = serde_json::from_slice(&b).unwrap();
            v.as_object_mut().unwrap().remove("run");
            b = serde_json::to_vec_pretty(&v).unwrap();
        }
        m.insert(name, b);
    }
    m
}
pub mod hive;
pub mod zipw;

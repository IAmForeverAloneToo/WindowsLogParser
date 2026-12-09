//! Throwaway evaluation harness: dump a hive via notatin (optionally applying
//! transaction logs) into the same canonical JSON lines as the Go/yarp dumpers.
use notatin::parser::ParserIterator;
use notatin::parser_builder::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::io::Write;

fn repr(b: &[u8]) -> String {
    if b.len() <= 64 { hex::encode(b) } else { format!("sha256:{}", hex::encode(Sha256::digest(b))) }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut meta = json!({"lib": "notatin"});
    let mut b = ParserBuilder::from_path(args[0].clone());
    b.recover_deleted(false);
    for l in &args[1..] { b.with_transaction_log(l.clone()); }
    let res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
        let parser = match b.build() {
            Ok(p) => p,
            Err(e) => return (json!({"fatal": e.to_string()}), vec![]),
        };
        let mut m = json!({});
        m["parse_logs"] = json!(format!("{:?}", parser.get_parse_logs()).chars().take(600).collect::<String>());
        let mut keys = vec![];
        let mut root_prefix: Option<String> = None;
        for key in ParserIterator::new(&parser).iter() {
            let full = key.path.clone();
            let rp = root_prefix.get_or_insert_with(|| full.clone()).clone();
            let path = full.strip_prefix(&rp).unwrap_or(&full).trim_start_matches('\\').to_string();
            let mut vals = vec![];
            for v in key.value_iter() {
                let bytes = v.detail.value_bytes().unwrap_or_default();
                vals.push(json!({"name": v.detail.value_name(), "type": v.detail.data_type_raw(),
                                 "size": bytes.len(), "data": repr(&bytes)}));
            }
            vals.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
            keys.push(json!({"path": path, "lw": key.detail.last_key_written_date_and_time(),
                             "lw_lib": key.last_key_written_date_and_time().to_rfc3339(),
                             "values": vals}));
        }
        m["root_name"] = json!(root_prefix);
        (m, keys)
    }));
    let (m, mut keys) = match res {
        Ok(x) => x,
        Err(p) => (json!({"panic": format!("{:?}", p.downcast_ref::<String>().cloned().or(p.downcast_ref::<&str>().map(|s| s.to_string())))}), vec![]),
    };
    if let Some(o) = m.as_object() { for (k, v) in o { meta[k] = v.clone(); } }
    keys.sort_by_key(|k| k["path"].as_str().unwrap_or("").to_lowercase());
    meta["keys"] = json!(keys.len());
    meta["values"] = json!(keys.iter().map(|k| k["values"].as_array().map_or(0, |a| a.len())).sum::<usize>());
    let out = std::io::stdout();
    let mut w = std::io::BufWriter::new(out.lock());
    writeln!(w, "{}", json!({"meta": meta})).unwrap();
    for k in keys { writeln!(w, "{k}").unwrap(); }
    w.flush().unwrap();
}

//! usn-decoder-eval <mft|sootmark> <$J>: one JSON line per record or problem,
//! in one schema for both candidates, so they can be compared with each other
//! and with the Python reference (tools/usn_reference.py).
use serde_json::json;
use std::io::BufReader;

const FT_UNIX: i128 = 116_444_736_000_000_000;

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let f = std::fs::File::open(&a[2]).expect("open");
    match a[1].as_str() {
        "mft" => {
            for r in mft::usn::UsnJournal::new(BufReader::new(f)) {
                match r {
                    Ok(r) => {
                        let (time, sid, attrs, name, extents) = match &r.details {
                            mft::usn::UsnRecordDetails::Change { timestamp, security_id, file_attributes, name } => {
                                let ns = timestamp.as_nanosecond();
                                let t = if ns % 100 == 0 { json!((ns / 100 + FT_UNIX) as i64) } else { json!("saturated") };
                                (t, json!(security_id), json!(file_attributes.bits()), json!(name), json!(null))
                            }
                            mft::usn::UsnRecordDetails::Range { extents, .. } => (json!(null), json!(null), json!(null), json!(null),
                                json!(extents.iter().map(|e| [e.offset, e.length]).collect::<Vec<_>>())),
                        };
                        let hi = r.file_id_high;
                        println!("{}", json!({"kind":"record","offset":r.offset,"version":format!("{}.{}",r.major_version,r.minor_version),
                            "usn":r.usn as u64,"filetime":time,
                            "file":[r.file_reference.entry,r.file_reference.sequence,hi.map(|h|h.file).unwrap_or(0)],
                            "parent":[r.parent_reference.entry,r.parent_reference.sequence,hi.map(|h|h.parent).unwrap_or(0)],
                            "reasons":r.reason.bits(),"source_info":r.source_info.bits(),"security_id":sid,"attributes":attrs,"name":name,"extents":extents}));
                    }
                    Err(e) => {
                        let off = match &e { mft::err::Error::InvalidUsnRecord { offset, .. } => json!(offset), _ => json!(null) };
                        println!("{}", json!({"kind":"problem","offset":off,"detail":e.to_string()}));
                    }
                }
            }
        }
        "sootmark" => {
            for r in usn::read(BufReader::new(f)) {
                match r {
                    Ok(usn::Entry::Record(r)) => {
                        let t = match r.time.ticks() { Some(t) => json!((t as i128 + FT_UNIX) as i64), None => json!(format!("{:?}", r.time.semantic())) };
                        let fh = (r.file.raw() >> 64) as u64; let ph = (r.parent.raw() >> 64) as u64;
                        println!("{}", json!({"kind":"record","offset":r.offset,"version":r.version.to_string(),"usn":r.usn,"filetime":t,
                            "file":[r.file.entry(),r.file.sequence(),fh],"parent":[r.parent.entry(),r.parent.sequence(),ph],
                            "reasons":r.reasons.bits(),"source_info":r.source_info.bits(),"security_id":r.security_id,"attributes":r.attributes.bits(),"name":r.name,"extents":null}));
                    }
                    Ok(usn::Entry::Ranges(r)) => {
                        let fh = (r.file.raw() >> 64) as u64; let ph = (r.parent.raw() >> 64) as u64;
                        println!("{}", json!({"kind":"record","offset":r.offset,"version":r.version.to_string(),"usn":r.usn,"filetime":null,
                            "file":[r.file.entry(),r.file.sequence(),fh],"parent":[r.parent.entry(),r.parent.sequence(),ph],
                            "reasons":r.reasons.bits(),"source_info":r.source_info.bits(),"security_id":null,"attributes":null,"name":null,
                            "extents":r.extents.iter().map(|e| [e.offset, e.length]).collect::<Vec<_>>()}));
                    }
                    Ok(usn::Entry::Problem(p)) => println!("{}", json!({"kind":"problem","offset":p.offset,"detail":p.to_string()})),
                    Err(e) => println!("{}", json!({"kind":"problem","offset":null,"detail":e.to_string()})),
                }
            }
        }
        "fuzz" => fuzz(&a[2], a[3].parse().unwrap()),
        _ => panic!("decoder?"),
    }
}

/// (offset, length, comparable fields) of each record a decoder yields from `data`.
type Rec = (u64, String);
fn run_mft(data: &[u8]) -> (Vec<Rec>, usize) {
    let mut recs = Vec::new();
    let mut probs = 0;
    for r in mft::usn::UsnJournal::new(std::io::Cursor::new(data)) {
        match r {
            Ok(r) => recs.push((r.offset, format!("{}|{}|{:?}|{:?}|{:?}|{}|{:?}", r.usn, r.file_reference.entry, r.parent_reference, r.reason, r.timestamp(), r.name().unwrap_or(""), r.major_version))),
            Err(_) => probs += 1,
        }
    }
    (recs, probs)
}
fn run_soot(data: &[u8]) -> (Vec<Rec>, usize) {
    let mut recs = Vec::new();
    let mut probs = 0;
    for r in usn::read(std::io::Cursor::new(data)) {
        match r {
            Ok(usn::Entry::Record(r)) => recs.push((r.offset, format!("{}|{}|{}|{}|{:?}|{}|{}", r.usn, r.file.entry(), r.parent, r.reasons.bits(), r.time.ticks(), r.name, r.version.major))),
            Ok(usn::Entry::Ranges(r)) => recs.push((r.offset, format!("{}", r.usn))),
            Ok(usn::Entry::Problem(_)) => probs += 1,
            Err(_) => probs += 1,
        }
    }
    (recs, probs)
}

/// Mutate random bytes of a healthy journal `iters` times. For each decoder:
/// no panic; every healthy record whose bytes were not touched must come back
/// identical ("kept"), else it is "lost"; records at offsets that were not
/// healthy records are "invented" (garbage read as a record).
fn fuzz(path: &str, iters: u64) {
    let orig = std::fs::read(path).unwrap();
    let mut seed: u64 = 0x9E3779B97F4A7C15;
    let mut rnd = move || { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; seed };
    let base_m = run_mft(&orig).0;
    let base_s = run_soot(&orig).0;
    assert_eq!(base_m.len(), base_s.len());
    let lens: Vec<(u64, u64)> = base_m.iter().map(|(o, _)| (*o, u32::from_le_bytes(orig[*o as usize..*o as usize + 4].try_into().unwrap()) as u64)).collect();
    let mut stats = [[0u64; 5]; 2]; // kept, lost, invented, problems, panics
    for _ in 0..iters {
        let mut d = orig.clone();
        let page = (rnd() % (d.len() as u64 / 4096).max(1)) as usize * 4096;
        let n = 1 + rnd() % 64;
        let mut touched = Vec::new();
        for _ in 0..n {
            let i = page + (rnd() % 4096) as usize;
            if i < d.len() { d[i] = rnd() as u8; touched.push(i as u64); }
        }
        if rnd() % 4 == 0 { let cut = page + (rnd() % 4096) as usize; d.truncate(cut.min(d.len())); }
        let len = d.len() as u64;
        for (k, (n, which)) in [("mft", run_mft as fn(&[u8]) -> (Vec<Rec>, usize), ), ("sootmark", run_soot)].iter().enumerate() {
            let base = if k == 0 { &base_m } else { &base_s };
            let r = std::panic::catch_unwind(|| which(&d));
            let Ok((recs, probs)) = r else { stats[k][4] += 1; continue };
            stats[k][3] += probs as u64;
            let got: std::collections::HashMap<u64, &String> = recs.iter().map(|(o, s)| (*o, s)).collect();
            let healthy: std::collections::HashSet<u64> = base.iter().map(|(o, _)| *o).collect();
            for ((o, s), (_, l)) in base.iter().zip(&lens) {
                let intact = o + l <= len && !touched.iter().any(|t| t >= o && *t < o + l);
                if !intact { continue; }
                if got.get(o) == Some(&s) { stats[k][0] += 1 } else { stats[k][1] += 1; if std::env::var("SHOW").is_ok() { let prev = recs.iter().filter(|(p, _)| p < o).last(); eprintln!("{n} lost {o} len {l}; prev yielded {:?}; touched {:?}", prev.map(|p| (p.0, &p.1)), touched.iter().filter(|t| **t + 4096 > *o && **t < o + 4096).collect::<Vec<_>>()); } }
            }
            stats[k][2] += recs.iter().filter(|(o, _)| !healthy.contains(o)).count() as u64;
        }
    }
    for (k, n) in ["mft", "sootmark"].iter().enumerate() {
        println!("{n}: intact records kept={} lost={} invented={} problems={} panics={}", stats[k][0], stats[k][1], stats[k][2], stats[k][3], stats[k][4]);
    }
}

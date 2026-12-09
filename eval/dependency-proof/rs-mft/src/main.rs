//! Throwaway evaluation harness: dump every record of a standalone $MFT via the
//! `mft` crate into the same canonical JSON lines as the Go harness.
use mft::attribute::header::ResidentialHeader;
use mft::attribute::MftAttributeContent;
use mft::MftParser;
use serde_json::{json, Value};
use std::io::{BufWriter, Write};

const EPOCH_DELTA: i128 = 116_444_736_000_000_000;

fn raw(t: &jiff::Timestamp) -> i64 {
    (t.as_nanosecond() / 100 + EPOCH_DELTA) as i64
}
fn iso(t: &jiff::Timestamp) -> String {
    let ns = t.as_nanosecond();
    let secs = ns.div_euclid(1_000_000_000);
    let frac = ns.rem_euclid(1_000_000_000) / 100;
    let s = jiff::Timestamp::from_second(secs as i64).unwrap();
    format!("{}.{:07}Z", s.strftime("%Y-%m-%dT%H:%M:%S"), frac)
}
fn ts(c: &jiff::Timestamp, m: &jiff::Timestamp, e: &jiff::Timestamp, a: &jiff::Timestamp) -> Value {
    json!({"C": raw(c), "M": raw(m), "E": raw(e), "A": raw(a),
           "CS": iso(c), "MS": iso(m), "ES": iso(e), "AS": iso(a)})
}

fn collect(entry: &mft::MftEntry, si: &mut Vec<Value>, flags: &mut Vec<Value>, fns: &mut Vec<Value>,
           data: &mut Vec<Value>, types: &mut Vec<u32>, errs: &mut Vec<String>) {
    for a in entry.iter_attributes() {
        let a = match a { Ok(a) => a, Err(e) => { errs.push(e.to_string()); continue; } };
        types.push(a.header.type_code.clone() as u32);
        match &a.data {
            MftAttributeContent::AttrX10(s) => {
                si.push(ts(&s.created, &s.modified, &s.mft_modified, &s.accessed));
                flags.push(json!(s.file_flags.bits()));
            }
            MftAttributeContent::AttrX30(f) => fns.push(json!({
                "name": f.name.to_string(), "ns": format!("{:?}", f.namespace),
                "parent": f.parent.entry, "parent_seq": f.parent.sequence,
                "times": ts(&f.created, &f.modified, &f.mft_modified, &f.accessed),
                "real_size": f.logical_size, "alloc_size": f.physical_size})),
            _ => {}
        }
        if a.header.type_code.clone() as u32 == 0x80 {
            let name = a.header.name.to_string();
            match &a.header.residential_header {
                ResidentialHeader::Resident(r) => data.push(json!({"name": name, "resident": true,
                    "size": r.data_size, "vcn_start": 0})),
                ResidentialHeader::NonResident(n) => data.push(json!({"name": name, "resident": false,
                    "size": n.file_size, "vcn_start": n.vnc_first})),
            }
        }
    }
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: rsmft <MFT>");
    let mut p = match MftParser::from_path(&path) {
        Ok(p) => p,
        Err(e) => { eprintln!("open: {e}"); std::process::exit(1) }
    };
    let n = p.get_entry_count();
    let out = std::io::stdout();
    let mut w = BufWriter::new(out.lock());
    for id in 0..n {
        let rec = match p.get_entry(id) {
            Err(e) => json!({"entry": id, "error": e.to_string()}),
            Ok(entry) if &entry.header.signature != b"FILE" =>
                json!({"entry": id, "error": format!("bad magic {:?}", entry.header.signature)}),
            Ok(entry) => {
                let (mut si, mut fl, mut fns, mut data, mut types, mut errs) =
                    (vec![], vec![], vec![], vec![], vec![], vec![]);
                collect(&entry, &mut si, &mut fl, &mut fns, &mut data, &mut types, &mut errs);
                // Resolve $ATTRIBUTE_LIST via the library's own extension lookup.
                if entry.header.base_reference.entry == 0 {
                    for ext in p.get_extension_entries(&entry) {
                        collect(&ext, &mut si, &mut fl, &mut fns, &mut data, &mut types, &mut errs);
                    }
                }
                types.sort();
                let mut v = json!({"entry": id, "seq": entry.header.sequence,
                    "in_use": entry.is_allocated(), "is_dir": entry.is_dir(),
                    "base_ref": entry.header.base_reference.entry, "base_seq": entry.header.base_reference.sequence,
                    "link_count": entry.header.hard_link_count, "lsn": entry.header.metadata_transaction_journal,
                    "si": si, "si_flags": fl, "fn": fns, "data": data, "attr_types": types,
                    "valid_fixup": entry.valid_fixup});
                if !errs.is_empty() { v["attr_errors"] = json!(errs); }
                v
            }
        };
        if let Err(e) = writeln!(w, "{rec}") { eprintln!("write: {e}"); std::process::exit(1) }
    }
    if let Err(e) = w.flush() { eprintln!("flush: {e}"); std::process::exit(1) }
}

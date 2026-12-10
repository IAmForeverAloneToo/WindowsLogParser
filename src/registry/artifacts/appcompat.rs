//! The Application Compatibility Cache ("ShimCache"): the `AppCompatCache`
//! value of `ControlSetNNN\Control\Session Manager\AppCompatCache` (Windows
//! 2003 and later) or `...\AppCompatibility` (Windows XP).
//!
//! Layouts from libyal winreg-kb, "Application compatibility cache"
//! (docs/sources/system-keys/Application-compatibility-cache.md), checked
//! against Plaso's `appcompatcache` plugin. One `appcompatcache_entry` event
//! per cache entry at the file's last modification time it records (and, on
//! Windows XP, at the entry's last update time).

use super::*;

pub const FIELD_MTIME: &str = "appcompatcache file modification time";
pub const FIELD_UPDATE: &str = "appcompatcache last update time";

const SIG_XP: u32 = 0xdead_beef;
const SIG_2003: u32 = 0xbadc_0ffe;
const SIG_7: u32 = 0xbadc_0fee;
const SIG_8: u32 = 0x0000_0080;
const SIG_10: u32 = 0x0000_0030;
const SIG_10_CREATORS: u32 = 0x0000_0034;

pub fn on_key(k: &KeyView, out: &mut Emitted) {
    let Some((cs, tail)) = control_set(k.lower) else {
        return;
    };
    if tail != "control\\session manager\\appcompatcache"
        && tail != "control\\session manager\\appcompatibility"
    {
        return;
    }
    let Some(v) = k.value("AppCompatCache") else {
        return;
    };
    parse(k, v, cs, out);
}

struct Entry {
    offset: usize,
    path: Option<String>,
    mtime: Option<u64>,
    update_time: Option<u64>,
    file_size: Option<u64>,
    insertion_flags: Option<u32>,
    shim_flags: Option<u32>,
    unknown_8: Option<[u8; 8]>,
    data: Option<(usize, usize)>,
    package: Option<String>,
    layout: Option<&'static str>,
}

impl Entry {
    fn new(offset: usize) -> Entry {
        Entry {
            offset,
            path: None,
            mtime: None,
            update_time: None,
            file_size: None,
            insertion_flags: None,
            shim_flags: None,
            unknown_8: None,
            data: None,
            package: None,
            layout: None,
        }
    }
}

fn utf16_exact(b: &[u8]) -> String {
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

/// Path stored by offset and size (2003, Vista, 7).
fn path_at(d: &[u8], off: u64, size: u16) -> Result<String, String> {
    let off = usize::try_from(off).map_err(|_| "path offset out of range".to_string())?;
    let end = off
        .checked_add(size as usize)
        .filter(|&e| e <= d.len())
        .ok_or_else(|| format!("path at {off} of {size} bytes runs past the value data"))?;
    Ok(utf16_exact(&d[off..end]))
}

struct Win8At {
    package: Option<(usize, usize)>,
    flags: usize,
    time: usize,
}

/// Where the fields after the path sit in a Windows 8.0 or 8.1 entry body.
/// Two published layouts disagree. Mandiant's ShimCacheParser (as shipped in
/// regipy) and Eric Zimmerman's AppCompatCacheParser read a 2 byte package
/// data size and the package data right after the path, then insertion
/// flags, shim flags, the FILETIME and the data size. winreg-kb and Plaso read
/// insertion flags and shim flags right after the path, then (8.1 only) 2
/// unknown bytes. The public Windows 8.1 sample has packaged-app entries with
/// an empty path and 196 bytes of package text, which only the first layout
/// reads, so it is tried first; each layout is taken only when the data size
/// it finds ends exactly at the end of the entry.
fn win8_layout(body: &[u8], q: usize, v81: bool) -> Option<(Win8At, &'static str)> {
    let ends_at = |time: usize| -> bool {
        u32_at(body, time + 8).is_some_and(|ds| time + 12 + ds as usize == body.len())
    };
    if let Some(n) = u16_at(body, q).map(|n| n as usize) {
        let flags = q + 2 + n;
        if flags <= body.len() && ends_at(flags + 8) {
            let package = (n > 0).then_some((q + 2, n));
            return Some((
                Win8At {
                    package,
                    flags,
                    time: flags + 8,
                },
                "package_size_after_path",
            ));
        }
    }
    let time = q + 8 + if v81 { 2 } else { 0 };
    if ends_at(time) {
        return Some((
            Win8At {
                package: None,
                flags: q,
                time,
            },
            "flags_after_path",
        ));
    }
    None
}

pub fn parse(k: &KeyView, v: &ValueView, cs: u32, out: &mut Emitted) {
    let d = v.data;
    let warn = |out: &mut Emitted, msg: String| {
        out.warn(
            "registry.artifact_unparsed",
            v.file_offset,
            format!("AppCompatCache value of key {:?}: {msg}", k.path),
        )
    };
    let Some(first) = u32_at(d, 0) else {
        warn(out, format!("{} byte(s), too short for a header", d.len()));
        return;
    };
    // Windows 8 and 8.1 put the first cache entry at 0x80, and the header's
    // first field normally says 0x80. One public sample (regipy's SYSTEM_2,
    // Windows 8.1 entries) has 0 there and the entry signature at 0x80.
    // regipy's ShimCacheParser detects the format by that signature and Plaso
    // by the first field; WLP takes the signature when the first field is not
    // a known value, and records the field it found.
    let known = matches!(
        first,
        SIG_XP | SIG_2003 | SIG_7 | SIG_8 | SIG_10 | SIG_10_CREATORS
    );
    let by_entry_sig = !known && matches!(d.get(0x80..0x84), Some(b"00ts") | Some(b"10ts"));
    let sig = if by_entry_sig { SIG_8 } else { first };
    let mut entries = Vec::new();
    let declared: Option<u32>;
    let mut stop: Option<String> = None;
    let format: String;
    match sig {
        SIG_XP => {
            format = "xp_32bit".into();
            declared = u32_at(d, 4);
            let mut o = 400usize;
            let n = declared.unwrap_or(0) as usize;
            for _ in 0..n {
                if o + 552 > d.len() {
                    stop = Some(format!("entry at {o} runs past the value data"));
                    break;
                }
                let mut e = Entry::new(o);
                e.path = Some(utf16z(&d[o..o + 528]).0);
                e.mtime = u64_at(d, o + 528);
                e.file_size = u64_at(d, o + 536);
                e.update_time = u64_at(d, o + 544);
                entries.push(e);
                o += 552;
            }
        }
        SIG_2003 | SIG_7 => {
            let header = if sig == SIG_2003 { 8 } else { 128 };
            declared = u32_at(d, 4);
            let n = declared.unwrap_or(0) as usize;
            // 64-bit when the 32-bit path offset is 0 and the 64-bit one is set (Plaso's rule)
            let b64 = n > 0
                && u32_at(d, header + 4) == Some(0)
                && u64_at(d, header + 8).is_some_and(|x| x != 0);
            let size = match (sig, b64) {
                (SIG_2003, false) => 24,
                (SIG_2003, true) => 32,
                (_, false) => 32,
                (_, true) => 48,
            };
            format = format!(
                "{}_{}bit",
                if sig == SIG_2003 {
                    "2003_or_vista"
                } else {
                    "7"
                },
                if b64 { 64 } else { 32 }
            );
            let mut o = header;
            for _ in 0..n {
                if o + size > d.len() {
                    stop = Some(format!("entry at {o} runs past the value data"));
                    break;
                }
                let mut e = Entry::new(o);
                let psize = u16_at(d, o).unwrap();
                let (poff, m) = if b64 {
                    (u64_at(d, o + 8).unwrap(), o + 16)
                } else {
                    (u32_at(d, o + 4).unwrap() as u64, o + 8)
                };
                e.mtime = u64_at(d, m);
                if psize > 0 {
                    match path_at(d, poff, psize) {
                        Ok(p) => e.path = Some(p),
                        Err(msg) => {
                            stop = Some(format!("entry at {o}: {msg}"));
                            break;
                        }
                    }
                }
                if sig == SIG_2003 {
                    // file size (2003) or insertion and shim flags (Vista and 2008): same
                    // signature and size, and nothing in the data says which
                    e.unknown_8 = d.get(m + 8..m + 16).and_then(|x| x.try_into().ok());
                } else {
                    e.insertion_flags = u32_at(d, m + 8);
                    e.shim_flags = u32_at(d, m + 12);
                    let (ds, doff) = if b64 {
                        (u64_at(d, o + 32).unwrap(), u64_at(d, o + 40).unwrap())
                    } else {
                        (
                            u32_at(d, o + 24).unwrap() as u64,
                            u32_at(d, o + 28).unwrap() as u64,
                        )
                    };
                    if ds > 0 {
                        match (usize::try_from(doff), usize::try_from(ds)) {
                            (Ok(a), Ok(n)) if a.checked_add(n).is_some_and(|x| x <= d.len()) => {
                                e.data = Some((a, n))
                            }
                            _ => {
                                stop = Some(format!(
                                    "entry at {o}: data at {doff} of {ds} bytes runs past the value data"
                                ));
                                break;
                            }
                        }
                    }
                }
                entries.push(e);
                o += size;
            }
        }
        SIG_8 | SIG_10 | SIG_10_CREATORS => {
            let header = sig as usize;
            let entry_sig = d.get(header..header + 4);
            let (fmt, cnt_at): (String, Option<usize>) = match (sig, entry_sig) {
                (SIG_8, Some(b"00ts")) => ("8.0".into(), None),
                (SIG_8, Some(b"10ts")) => ("8.1".into(), None),
                (SIG_10, Some(b"10ts")) => ("10".into(), Some(36)),
                (SIG_10_CREATORS, Some(b"10ts")) => ("10_creators_update".into(), Some(40)),
                (_, None) if d.len() == header => (
                    match sig {
                        SIG_8 => "8",
                        SIG_10 => "10",
                        _ => "10_creators_update",
                    }
                    .into(),
                    None,
                ),
                _ => {
                    warn(
                        out,
                        format!(
                            "header size {sig} but no cache entry signature (00ts/10ts) at offset {header}"
                        ),
                    );
                    return;
                }
            };
            format = fmt;
            declared = cnt_at.and_then(|c| u32_at(d, c));
            let mut o = header;
            while o < d.len() {
                let es = &d[o..d.len().min(o + 4)];
                if es != b"00ts" && es != b"10ts" {
                    stop = Some(format!("no cache entry signature at {o}"));
                    break;
                }
                let Some(size) = u32_at(d, o + 8).map(|x| x as usize) else {
                    stop = Some(format!("entry header at {o} runs past the value data"));
                    break;
                };
                let end = o + 12 + size;
                if end > d.len() {
                    stop = Some(format!(
                        "entry at {o} ({size} bytes) runs past the value data"
                    ));
                    break;
                }
                let body = &d[o + 12..end];
                let mut e = Entry::new(o);
                let r = (|| -> Option<()> {
                    let ps = u16_at(body, 0)? as usize;
                    let p = body.get(2..2 + ps)?;
                    e.path = Some(utf16_exact(p));
                    let mut q = 2 + ps;
                    if format.starts_with('8') {
                        let (at, layout) = win8_layout(body, q, es == b"10ts")?;
                        if let Some((pk, n)) = at.package {
                            e.package = Some(utf16_exact(&body[pk..pk + n]));
                        }
                        e.insertion_flags = u32_at(body, at.flags);
                        e.shim_flags = u32_at(body, at.flags + 4);
                        e.layout = Some(layout);
                        q = at.time;
                    }
                    e.mtime = Some(u64_at(body, q)?);
                    let ds = u32_at(body, q + 8)? as usize;
                    let da = q + 12;
                    if da + ds > body.len() {
                        return None;
                    }
                    if ds > 0 {
                        e.data = Some((o + 12 + da, ds));
                    }
                    Some(())
                })();
                if r.is_none() {
                    stop = Some(format!("cache entry at {o} is shorter than its fields"));
                    break;
                }
                entries.push(e);
                o = end;
            }
        }
        _ => {
            warn(out, format!("unknown signature or header size 0x{sig:08x}"));
            return;
        }
    }
    if let Some(msg) = stop {
        warn(
            out,
            format!("{msg}; {} entr(y/ies) read before it", entries.len()),
        );
    }
    // XP, 2003/Vista and 7 read exactly the declared number of entries. For
    // Windows 10 winreg-kb documents a "number of cached entries" at offset
    // 36 (0x30 header) or 40 (0x34 header); in the public sample hives the
    // field at 40 is smaller than the entries the value holds (338 against
    // 1024, for one), so it is kept as a number and not read as a count:
    // the entries are read to the end of the data. See docs/registry-artifacts.md.
    let header_field = match sig {
        SIG_10 | SIG_10_CREATORS => declared.map(|n| (if sig == SIG_10 { 36 } else { 40 }, n)),
        _ => None,
    };
    let total = entries.len();
    for (i, e) in entries.into_iter().enumerate() {
        let mut b = EntryBuilder::new("appcompatcache_entry", k, v.file_offset).value(v);
        b.base.data_offset = Some(e.offset as u64);
        b.base.entry_index = Some(i as u64 + 1);
        b.set("format", format.as_str());
        b.set("control_set", cs);
        b.set("entry_index", i + 1);
        b.set("entries_in_value", total);
        if by_entry_sig {
            b.set("header_first_field", format!("0x{first:08x}"));
            b.set("format_detected_by", "cache entry signature at offset 128");
        }
        if let Some((at, n)) = header_field {
            b.set("header_field_offset", at);
            b.set("header_field_value", n);
        }
        b.set_opt("path", e.path);
        b.set_opt("package", e.package);
        b.set_opt("entry_layout", e.layout);
        if let Some(m) = e.mtime {
            b.time("file_modification_time", filetime(m, FIELD_MTIME));
        }
        if let Some(u) = e.update_time {
            b.time("last_update_time", filetime(u, FIELD_UPDATE));
        }
        b.set_opt("file_size", e.file_size);
        b.set_opt(
            "insertion_flags",
            e.insertion_flags.map(|f| format!("0x{f:08x}")),
        );
        b.set_opt("shim_flags", e.shim_flags.map(|f| format!("0x{f:08x}")));
        if let Some(u) = e.unknown_8 {
            b.set("file_size_or_flags_hex", hex(&u));
        }
        if let Some((a, n)) = e.data {
            b.set("data", raw_json(&d[a..a + n]));
        }
        b.finish(
            out,
            FIELD_MTIME,
            "the cache entry has no file modification time",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key<'a>(path: &'a str, lower: &'a str, values: &'a [ValueView<'a>]) -> KeyView<'a> {
        KeyView {
            path,
            lower,
            name: "AppCompatCache",
            last_write: 1,
            file_offset: 4096,
            values,
            path_status: "valid",
        }
    }

    fn u16le(s: &str) -> Vec<u8> {
        s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
    }

    fn win10_entry(path: &str, mtime: u64, data: &[u8]) -> Vec<u8> {
        let p = u16le(path);
        let mut body = Vec::new();
        body.extend((p.len() as u16).to_le_bytes());
        body.extend(&p);
        body.extend(mtime.to_le_bytes());
        body.extend((data.len() as u32).to_le_bytes());
        body.extend(data);
        let mut e = b"10ts".to_vec();
        e.extend(0u32.to_le_bytes());
        e.extend((body.len() as u32).to_le_bytes());
        e.extend(body);
        e
    }

    #[test]
    fn windows_10_entries() {
        let mut d = vec![0u8; 0x34];
        d[0..4].copy_from_slice(&0x34u32.to_le_bytes());
        d[40..44].copy_from_slice(&2u32.to_le_bytes());
        d.extend(win10_entry("C:\\a.exe", 130_000_000_000_000_000, &[1, 2]));
        d.extend(win10_entry("C:\\b.exe", 0, &[]));
        let vals = [ValueView {
            name: "AppCompatCache",
            type_code: 3,
            data: &d,
            file_offset: 9000,
        }];
        let p = "ControlSet001\\Control\\Session Manager\\AppCompatCache";
        let lower = p.to_lowercase();
        let k = key(p, &lower, &vals);
        let mut out = Emitted::default();
        on_key(&k, &mut out);
        assert!(out.problems.is_empty(), "{:?}", out.problems);
        assert_eq!(out.events.len(), 2);
        let a = &out.events[0];
        assert_eq!(a.parsed["path"], "C:\\a.exe");
        assert_eq!(a.parsed["format"], "10_creators_update");
        assert_eq!(a.data_offset, Some(0x34));
        assert_eq!(a.time.field, FIELD_MTIME);
        assert_eq!(a.parsed["data"]["hex"], "0102");
        let b = &out.events[1];
        assert_eq!(b.parsed["path"], "C:\\b.exe");
        assert_eq!(b.entry_index, Some(2));
        assert_eq!(b.time.status, TimeStatus::Missing);
    }

    #[test]
    fn truncated_and_unknown_are_warnings() {
        let mut d = vec![0u8; 0x30];
        d[0..4].copy_from_slice(&0x30u32.to_le_bytes());
        let mut e = win10_entry("C:\\a.exe", 5, &[]);
        e.truncate(e.len() - 3);
        d.extend(e);
        let vals = [ValueView {
            name: "AppCompatCache",
            type_code: 3,
            data: &d,
            file_offset: 1,
        }];
        let p = "ControlSet002\\Control\\Session Manager\\AppCompatCache";
        let lower = p.to_lowercase();
        let k = key(p, &lower, &vals);
        let mut out = Emitted::default();
        on_key(&k, &mut out);
        assert!(out.events.is_empty());
        assert_eq!(out.problems[0].code, "registry.artifact_unparsed");
        let bad = [0x11u8, 0x22, 0x33, 0x44, 0, 0];
        let vals = [ValueView {
            name: "AppCompatCache",
            type_code: 3,
            data: &bad,
            file_offset: 1,
        }];
        let lower = p.to_lowercase();
        let k = key(p, &lower, &vals);
        let mut out = Emitted::default();
        on_key(&k, &mut out);
        assert!(out.problems[0].message.contains("0x44332211"));
    }

    #[test]
    fn windows_7_64bit() {
        let mut d = vec![0u8; 128];
        d[0..4].copy_from_slice(&SIG_7.to_le_bytes());
        d[4..8].copy_from_slice(&1u32.to_le_bytes());
        let p = u16le("\\??\\C:\\x.exe");
        let path_off = 128 + 48;
        let mut e = vec![0u8; 48];
        e[0..2].copy_from_slice(&(p.len() as u16).to_le_bytes());
        e[2..4].copy_from_slice(&(p.len() as u16 + 2).to_le_bytes());
        e[8..16].copy_from_slice(&(path_off as u64).to_le_bytes());
        e[16..24].copy_from_slice(&129_000_000_000_000_000u64.to_le_bytes());
        e[24..28].copy_from_slice(&2u32.to_le_bytes());
        d.extend(e);
        d.extend(&p);
        d.extend([0, 0]);
        let vals = [ValueView {
            name: "AppCompatCache",
            type_code: 3,
            data: &d,
            file_offset: 1,
        }];
        let kp = "ControlSet001\\Control\\Session Manager\\AppCompatCache";
        let lower = kp.to_lowercase();
        let k = key(kp, &lower, &vals);
        let mut out = Emitted::default();
        on_key(&k, &mut out);
        assert!(out.problems.is_empty(), "{:?}", out.problems);
        assert_eq!(out.events[0].parsed["format"], "7_64bit");
        assert_eq!(out.events[0].parsed["path"], "\\??\\C:\\x.exe");
        assert_eq!(out.events[0].parsed["insertion_flags"], "0x00000002");
    }
    #[test]
    fn windows_8_1_found_by_entry_signature() {
        let p = u16le("SYSVOL\\Windows\\x.exe");
        let mut body = Vec::new();
        body.extend((p.len() as u16).to_le_bytes());
        body.extend(&p);
        body.extend(0u32.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        body.extend([0u8, 0]);
        body.extend(130_000_000_000_000_000u64.to_le_bytes());
        body.extend(0u32.to_le_bytes());
        for first in [0x80u32, 0] {
            let mut d = vec![0u8; 0x80];
            d[0..4].copy_from_slice(&first.to_le_bytes());
            d.extend(b"10ts");
            d.extend(0u32.to_le_bytes());
            d.extend((body.len() as u32).to_le_bytes());
            d.extend(&body);
            let vals = [ValueView {
                name: "AppCompatCache",
                type_code: 3,
                data: &d,
                file_offset: 1,
            }];
            let kp = "ControlSet001\\Control\\Session Manager\\AppCompatCache";
            let lower = kp.to_lowercase();
            let k = key(kp, &lower, &vals);
            let mut out = Emitted::default();
            on_key(&k, &mut out);
            assert!(out.problems.is_empty(), "{:?}", out.problems);
            let e = &out.events[0];
            assert_eq!(e.parsed["format"], "8.1");
            assert_eq!(e.parsed["path"], "SYSVOL\\Windows\\x.exe");
            assert_eq!(e.time.filetime, Some(130_000_000_000_000_000));
            if first == 0 {
                assert_eq!(e.parsed["header_first_field"], "0x00000000");
            } else {
                assert!(e.parsed.get("header_first_field").is_none());
            }
        }
    }
    #[test]
    fn windows_8_layouts() {
        let body_of = |path: &str, mid: &[u8]| {
            let p = u16le(path);
            let mut b = Vec::new();
            b.extend((p.len() as u16).to_le_bytes());
            b.extend(&p);
            b.extend(mid);
            b.extend(131_000_000_000_000_000u64.to_le_bytes());
            b.extend(0u32.to_le_bytes());
            b
        };
        // packaged-app entry: empty path, package size and text, flags
        let pkg = u16le("a\tb");
        let mut mid = (pkg.len() as u16).to_le_bytes().to_vec();
        mid.extend(&pkg);
        mid.extend(0xf3u32.to_le_bytes());
        mid.extend(0u32.to_le_bytes());
        let packaged = body_of("", &mid);
        // Windows 8.0 entry in the winreg-kb layout: flags straight after the
        // path, and a first flags word whose low half is not a package size
        let mut mid = 0x0002_0010u32.to_le_bytes().to_vec();
        mid.extend(1u32.to_le_bytes());
        let kb = body_of("C:\\y.exe", &mid);
        for (sig, body, layout, path, package, flags) in [
            (
                b"10ts",
                &packaged,
                "package_size_after_path",
                "",
                Some("a\tb"),
                "0x000000f3",
            ),
            (
                b"00ts",
                &kb,
                "flags_after_path",
                "C:\\y.exe",
                None,
                "0x00020010",
            ),
        ] {
            let mut d = vec![0u8; 0x80];
            d[0..4].copy_from_slice(&0x80u32.to_le_bytes());
            d.extend(sig);
            d.extend(0u32.to_le_bytes());
            d.extend((body.len() as u32).to_le_bytes());
            d.extend(body.iter());
            let vals = [ValueView {
                name: "AppCompatCache",
                type_code: 3,
                data: &d,
                file_offset: 1,
            }];
            let kp = "ControlSet001\\Control\\Session Manager\\AppCompatCache";
            let lower = kp.to_lowercase();
            let k = key(kp, &lower, &vals);
            let mut out = Emitted::default();
            on_key(&k, &mut out);
            assert!(out.problems.is_empty(), "{:?}", out.problems);
            let e = &out.events[0];
            assert_eq!(e.parsed["entry_layout"], layout);
            assert_eq!(e.parsed["path"], path);
            assert_eq!(e.parsed.get("package").and_then(|x| x.as_str()), package);
            assert_eq!(e.parsed["insertion_flags"], flags);
            assert_eq!(e.time.filetime, Some(131_000_000_000_000_000));
        }
    }
}

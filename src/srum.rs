//! System Resource Usage Monitor (SRUM): `Windows\System32\sru\SRUDB.dat`,
//! an ESE ("JET Blue") database. See docs/srum.md for the tables, the times
//! WLP places on the timeline and how it was checked against Plaso,
//! dissect.esedb and SrumECmd.
//!
//! The database is read as collected with `sootmark-ese` (library `ese`,
//! docs/srum.md "Decoder"). ESE transaction logs are not replayed: a
//! database that was not shut down cleanly is reported (`srum.dirty_database`)
//! and the logs collected beside it are listed, each with its own manifest
//! entry.
//!
//! One event per row of each provider table (a table with `AutoIncId`,
//! `TimeStamp`, `AppId` and `UserId`) at its `TimeStamp`, an OLE Automation
//! date converted as .NET's `DateTime.FromOADate` does (rounded to the
//! millisecond); a row without one is kept, with a missing or invalid time.
//! Tables that also record FILETIMEs (`ConnectStartTime`, `EventTimestamp`,
//! `StartTime`, `EndTime`) get one more event per set value. `AppId` and
//! `UserId` are resolved through `SruDbIdMapTable`, and a user SID to a
//! profile path through the SOFTWARE hive's `ProfileList` when one is paired
//! (see [`choose_software`]).

use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::Path;
use std::sync::Arc;

use serde_json::{json, Map, Value};

use crate::artifacts::{Emitter, Stats};
use crate::discover::Discovered;
use crate::evtx_source::Sink;
use crate::model::{Severity, SourceRef};
use crate::timefmt::{TimeField, TimeStatus};

pub const ARTIFACT: &str = "srum";
pub const DECODER: &str = "sootmark-ese 0.1.1";
pub const DECODER_SOURCE: &str =
    "registry+https://github.com/rust-lang/crates.io-index#sootmark-ese@0.1.1";
/// The SRUM database's file name (compared ignoring case).
pub const DATABASE_NAME: &str = "srudb.dat";
pub const ID_MAP_TABLE: &str = "SruDbIdMapTable";
/// The whole database is read into memory (under the registry decoder's
/// shared memory budget); a larger file is not read.
pub const MAX_BYTES: u64 = 4 << 30;
/// Damage reports written per table; the rest are counted in one line.
const MAX_PROBLEMS_PER_TABLE: usize = 100;

const FIELD_TIMESTAMP: &str = "SRUM TimeStamp";

/// A provider table WLP knows by its GUID: the kind written in each event
/// body, the provider name recorded under `SRUM\Extensions` in the SOFTWARE
/// hives of the sample machines (docs/srum.md), and the columns that hold
/// FILETIMEs, each with the event kind and time field of its own event.
pub struct Provider {
    pub table: &'static str,
    pub kind: &'static str,
    pub name: &'static str,
    pub filetimes: &'static [(&'static str, &'static str, &'static str)],
}

pub const PROVIDERS: [Provider; 10] = [
    Provider {
        table: "{973F5D5C-1D90-4944-BE8E-24B94231A174}",
        kind: "network_usage",
        name: "Windows Network Data Usage Monitor",
        filetimes: &[],
    },
    Provider {
        table: "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA89}",
        kind: "app_resource_usage",
        name: "Application Resource Usage Provider",
        filetimes: &[],
    },
    Provider {
        table: "{DD6636C4-8929-4683-974E-22C046A43763}",
        kind: "network_connectivity",
        name: "Windows Network Connectivity Usage Monitor",
        filetimes: &[(
            "ConnectStartTime",
            "network_connectivity_start",
            "SRUM ConnectStartTime",
        )],
    },
    Provider {
        table: "{D10CA2FE-6FCF-4F6D-848E-B2E99266FA86}",
        kind: "push_notification",
        name: "WPN SRUM Provider",
        filetimes: &[],
    },
    Provider {
        table: "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}",
        kind: "energy_usage",
        name: "Energy Usage Provider",
        filetimes: &[(
            "EventTimestamp",
            "energy_usage_event",
            "SRUM EventTimestamp",
        )],
    },
    Provider {
        table: "{FEE4E14F-02A9-4550-B5CE-5FA2DA202E37}LT",
        kind: "energy_usage_long_term",
        name: "Energy Usage Provider (long term)",
        filetimes: &[(
            "EventTimestamp",
            "energy_usage_long_term_event",
            "SRUM EventTimestamp",
        )],
    },
    Provider {
        table: "{DA73FB89-2BEA-4DDC-86B8-6E048C6DA477}",
        kind: "energy_estimation",
        name: "Energy Estimation Provider",
        filetimes: &[],
    },
    Provider {
        table: "{5C8CF1C7-7257-4F13-B223-970EF5939312}",
        kind: "app_timeline",
        name: "App Timeline Provider",
        filetimes: &[("EndTime", "app_timeline_end", "SRUM EndTime")],
    },
    Provider {
        table: "{7ACBBAA3-D029-4BE4-9A7A-0885927F1D8F}",
        kind: "vfu",
        name: "vfuprov",
        filetimes: &[
            ("StartTime", "vfu_start", "SRUM StartTime"),
            ("EndTime", "vfu_end", "SRUM EndTime"),
        ],
    },
    Provider {
        table: "{B6D82AF1-F780-4E17-8077-6CB9AD8A6FC4}",
        kind: "tagged_energy",
        name: "Tagged Energy Provider",
        filetimes: &[],
    },
];

/// The event kind of a provider table WLP does not know by its GUID.
pub const OTHER_KIND: &str = "other_provider";

/// Every event kind this module writes.
pub fn event_kinds() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = PROVIDERS
        .iter()
        .flat_map(|p| std::iter::once(p.kind).chain(p.filetimes.iter().map(|f| f.1)))
        .collect();
    v.push(OTHER_KIND);
    v
}

fn provider(table: &str) -> Option<&'static Provider> {
    PROVIDERS
        .iter()
        .find(|p| p.table.eq_ignore_ascii_case(table))
}

// ---------------------------------------------------------------- names --

fn base_name(rel: &str) -> &str {
    rel.rsplit('/').next().unwrap_or(rel)
}

pub fn parent(rel: &str) -> &str {
    rel.rfind('/').map_or("", |i| &rel[..i])
}

/// Named like the SRUM database.
pub fn is_database_name(rel: &str) -> bool {
    base_name(rel).eq_ignore_ascii_case(DATABASE_NAME)
}

/// What an ESE file of the SRUM instance (base name `SRU`) is, from its
/// name, as Microsoft's "Extensible Storage Engine Files" page names them:
/// `SRU.log`/`SRUtmp.log` and `SRUXXXXX.log` (5 or 8 hex digits; `.jtx`
/// in the newer naming), `SRUresXXXXX.jrs`, `SRU.chk`/`.jcp`, and the
/// database's flush map `SRUDB.jfm`.
pub fn sidecar_kind(rel: &str) -> Option<&'static str> {
    let name = base_name(rel).to_ascii_lowercase();
    if name == "srudb.jfm" {
        return Some("ESE flush map");
    }
    let (stem, ext) = name.rsplit_once('.')?;
    let rest = stem.strip_prefix("sru")?;
    let hex = |s: &str| !s.is_empty() && s.bytes().all(|c| c.is_ascii_hexdigit());
    match ext {
        "chk" | "jcp" if rest.is_empty() => Some("ESE checkpoint file"),
        "log" | "jtx" if rest.is_empty() => Some("ESE transaction log"),
        "log" | "jtx" if rest == "tmp" => Some("ESE temporary transaction log"),
        "log" | "jtx" if (rest.len() == 5 || rest.len() == 8) && hex(rest) => {
            Some("ESE transaction log")
        }
        "jrs"
            if rest
                .strip_prefix("res")
                .is_some_and(|n| n.len() == 5 && hex(n)) =>
        {
            Some("ESE reserved transaction log")
        }
        _ => None,
    }
}

/// The SRUM databases of the input and the ESE files beside them, as one
/// group: the first database by path, then every other one and every
/// sidecar. One job reads them all, so a byte-identical copy (a collector
/// that keeps `SRUDB.dat` and the whole `sru` folder) is read once.
pub fn pair(found: &[Discovered]) -> BTreeMap<usize, Vec<usize>> {
    use crate::discover::Kind;
    let dbs: Vec<usize> = found
        .iter()
        .enumerate()
        .filter(|(_, d)| {
            d.kind == Kind::File
                && is_database_name(&d.rel)
                && !crate::discover::has_partial_copy_marker(&d.rel)
        })
        .map(|(i, _)| i)
        .collect();
    let Some(&main) = dbs
        .iter()
        .min_by(|&&a, &&b| found[a].rel.cmp(&found[b].rel))
    else {
        return BTreeMap::new();
    };
    let dirs: std::collections::BTreeSet<String> = dbs
        .iter()
        .map(|&i| parent(&found[i].rel).to_lowercase())
        .collect();
    let mut members: Vec<usize> = dbs.iter().copied().filter(|&i| i != main).collect();
    for (i, d) in found.iter().enumerate() {
        if d.kind == Kind::File
            && sidecar_kind(&d.rel).is_some()
            && dirs.contains(&parent(&d.rel).to_lowercase())
        {
            members.push(i);
        }
    }
    members.sort_by(|&a, &b| found[a].rel.cmp(&found[b].rel));
    if members.is_empty() {
        // a lone database is read like any other file
        return BTreeMap::new();
    }
    BTreeMap::from([(main, members)])
}

/// The ESE file header: the signature 0x89ABCDEF at offset 4 and file type
/// 0 (a database) at offset 12.
pub fn has_database_header(head: &[u8]) -> bool {
    head.get(4..8) == Some(&[0xef, 0xcd, 0xab, 0x89][..])
        && head.get(12..16) == Some(&[0, 0, 0, 0][..])
}

pub fn file_has_database_header(p: &Path) -> bool {
    crate::registry::format::read_head(p, 16).is_ok_and(|h| has_database_header(&h))
}

// ------------------------------------------------------------- SOFTWARE --

/// What WLP reads from a SOFTWARE hive for SRUM: `ProfileList` (SID to
/// profile path) and `SRUM\Extensions` (provider GUID to name).
#[derive(Debug, Clone, Default)]
pub struct Software {
    /// Upper-case SID: (ProfileImagePath, key file offset).
    pub profiles: BTreeMap<String, (String, u64)>,
    /// Upper-case `{GUID}`: (provider name, DllName, key file offset).
    pub extensions: BTreeMap<String, (Option<String>, Option<String>, u64)>,
}

impl Software {
    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty() && self.extensions.is_empty()
    }
}

const PROFILE_LIST: &str = "microsoft\\windows nt\\currentversion\\profilelist\\";
const SRUM_EXTENSIONS: &str = "microsoft\\windows nt\\currentversion\\srum\\extensions\\";

fn reg_text(values: &[(String, u32, u32, Vec<u8>, u64)], name: &str) -> Option<String> {
    values
        .iter()
        .find(|v| v.0.eq_ignore_ascii_case(name) && matches!(v.1, 1 | 2))
        .map(|v| crate::registry::timezone::utf16_string(&v.3).0)
}

/// Record a SOFTWARE key WLP reads for SRUM (`key_path` relative to the
/// hive's root, values as the registry walk read them).
pub fn capture_key(
    sw: &mut Software,
    key_path: &str,
    key_offset: u64,
    values: &[(String, u32, u32, Vec<u8>, u64)],
) {
    let lower = key_path.to_ascii_lowercase();
    let sub = |prefix: &str| {
        lower
            .strip_prefix(prefix)
            .filter(|r| !r.is_empty() && !r.contains('\\'))
            .map(|_| key_path[prefix.len()..].to_ascii_uppercase())
    };
    if let Some(sid) = sub(PROFILE_LIST) {
        if let Some(p) = reg_text(values, "ProfileImagePath") {
            sw.profiles.insert(sid, (p, key_offset));
        }
    } else if let Some(guid) = sub(SRUM_EXTENSIONS) {
        let name = reg_text(values, "").filter(|s| !s.is_empty());
        let dll = reg_text(values, "DllName").filter(|s| !s.is_empty());
        sw.extensions.insert(guid, (name, dll, key_offset));
    }
}

/// A decoded SOFTWARE hive with SRUM facts: (relative path, source id, facts).
pub type SoftwareHive = (String, String, Arc<Software>);

/// Which SOFTWARE hive goes with the database at `db_rel`, and why:
/// 1. the same Windows installation (`…/Windows/System32/sru/SRUDB.dat` and
///    `…/Windows/System32/config/SOFTWARE`);
/// 2. a DFIR collector's layout (`<c>/04_Execution[/SRU_Dir]/SRUDB.dat` and
///    `<c>/02_Registry/SOFTWARE`; `<c>/10_WindowsOld/SRUM/SRUDB.dat` and
///    `<c>/10_WindowsOld/Registry/SOFTWARE`);
/// 3. a SOFTWARE hive in the same directory;
/// 4. the only SOFTWARE hive in the input that has these keys.
///
/// Otherwise none, with the reason.
pub fn choose_software<'a>(
    db_rel: &str,
    hives: &'a [SoftwareHive],
) -> Result<(&'a SoftwareHive, &'static str), String> {
    let find = |want: &str| hives.iter().find(|h| h.0.eq_ignore_ascii_case(want));
    let lower = db_rel.to_ascii_lowercase();
    const SRU: &str = "windows/system32/sru/srudb.dat";
    if lower == SRU || lower.ends_with(&format!("/{SRU}")) {
        let prefix = &db_rel[..db_rel.len() - SRU.len()];
        if let Some(h) = find(&format!("{prefix}Windows/System32/config/SOFTWARE")) {
            return Ok((h, "the SOFTWARE hive of the same Windows installation"));
        }
    }
    let dir = parent(db_rel);
    let up = |p: &str| parent(p).to_string();
    let name = |p: &str| base_name(p).to_ascii_lowercase();
    let collector = match (name(dir).as_str(), name(&up(dir)).as_str()) {
        ("04_execution", _) => Some(format!("{}/02_Registry/SOFTWARE", up(dir))),
        ("sru_dir", "04_execution") => Some(format!("{}/02_Registry/SOFTWARE", up(&up(dir)))),
        ("srum", "10_windowsold") => Some(format!("{}/Registry/SOFTWARE", up(dir))),
        _ => None,
    };
    if let Some(want) = collector {
        let want = want.trim_start_matches('/');
        if let Some(h) = find(want) {
            return Ok((h, "the SOFTWARE hive of the same collection"));
        }
    }
    let same_dir = if dir.is_empty() {
        "SOFTWARE".to_string()
    } else {
        format!("{dir}/SOFTWARE")
    };
    if let Some(h) = find(&same_dir) {
        return Ok((h, "the SOFTWARE hive in the same directory"));
    }
    match hives {
        [] => Err(
            "no SOFTWARE hive with ProfileList or SRUM extension keys was decoded from the input"
                .into(),
        ),
        [only] => Ok((
            only,
            "the only SOFTWARE hive in the input with ProfileList or SRUM extension keys",
        )),
        many => {
            Err(format!(
            "{} SOFTWARE hives were decoded and none is tied to this database by its location: {}",
            many.len(),
            many.iter().map(|h| h.0.as_str()).collect::<Vec<_>>().join(", ")
        ))
        }
    }
}

// ---------------------------------------------------------------- times --

/// FILETIME ticks at 1899-12-30, the OLE Automation date epoch: 109,205 days
/// after 1601-01-01.
pub const OLE_EPOCH_FILETIME: i64 = 109_205 * 864_000_000_000;

/// An OLE Automation date (days since 1899-12-30, the fraction the time of
/// day) as FILETIME ticks, rounded to the millisecond as .NET's
/// `DateTime.DoubleDateToTicks` does (dotnet/runtime
/// src/libraries/System.Private.CoreLib/src/System/DateTime.cs): values
/// must lie strictly between -657435.0 and 2958466.0, and before the epoch
/// the fraction still counts forward from midnight.
pub fn ole_date_ticks(value: f64) -> Result<i64, &'static str> {
    if !value.is_finite() {
        return Err("not a number");
    }
    if value == 0.0 {
        return Err("OLE date is zero (unset)");
    }
    if value >= 2_958_466.0 || value <= -657_435.0 {
        return Err("outside the OLE Automation date range");
    }
    let mut millis = (value * 86_400_000.0 + if value >= 0.0 { 0.5 } else { -0.5 }) as i64;
    if millis < 0 {
        millis -= (millis % 86_400_000) * 2;
    }
    let ticks = millis * 10_000 + OLE_EPOCH_FILETIME;
    if ticks < 0 {
        return Err("before 1601-01-01");
    }
    Ok(ticks)
}

fn ole_text(v: f64) -> String {
    format!("{v:?}")
}

fn ole_field(value: f64, field: &'static str) -> TimeField {
    match ole_date_ticks(value) {
        Ok(t) => {
            let mut f = TimeField::from_ticks(t, field);
            if f.status == TimeStatus::Valid {
                f.raw = Some(ole_text(value));
            }
            f
        }
        Err(why) => TimeField {
            status: TimeStatus::Invalid,
            value: None,
            filetime: None,
            raw: Some(ole_text(value)),
            reason: Some(why.to_string()),
            field,
            local: None,
        },
    }
}

/// The row's `TimeStamp` as an event time and as written in the body.
fn timestamp(v: Option<&ese::Value>) -> (TimeField, Value) {
    let as_float = match v {
        None | Some(ese::Value::Null) => {
            return (
                TimeField::missing("the row has no TimeStamp", FIELD_TIMESTAMP),
                Value::Null,
            )
        }
        Some(ese::Value::DateTime(f) | ese::Value::F64(f)) => Ok(*f),
        // older databases store it as 8 bytes of binary (as Plaso reads it)
        Some(ese::Value::Binary(b)) if b.len() == 8 => {
            Ok(f64::from_le_bytes(b[..].try_into().unwrap()))
        }
        Some(other) => Err(json_value(other)),
    };
    match as_float {
        Ok(f) => {
            let t = ole_field(f, FIELD_TIMESTAMP);
            let body = json!({
                "utc": t.value,
                "ole_date": if f.is_finite() { json!(f) } else { json!(ole_text(f)) },
            });
            (t, body)
        }
        Err(raw) => (
            TimeField {
                status: TimeStatus::Invalid,
                value: None,
                filetime: None,
                raw: Some(raw.to_string()),
                reason: Some("TimeStamp is not a date, a double or 8 bytes".into()),
                field: FIELD_TIMESTAMP,
                local: None,
            },
            json!({"utc": null, "stored": raw}),
        ),
    }
}

// --------------------------------------------------------------- values --

fn hex(b: &[u8]) -> String {
    crate::discover::hex(b)
}

/// A GUID column's 16 bytes (Data1 to Data3 little-endian) as text.
pub fn guid_text(g: &[u8; 16]) -> String {
    format!(
        "{{{:08X}-{:04X}-{:04X}-{}-{}}}",
        u32::from_le_bytes(g[0..4].try_into().unwrap()),
        u16::from_le_bytes(g[4..6].try_into().unwrap()),
        u16::from_le_bytes(g[6..8].try_into().unwrap()),
        hex(&g[8..10]).to_uppercase(),
        hex(&g[10..16]).to_uppercase()
    )
}

/// A column value as written in an event body.
pub fn json_value(v: &ese::Value) -> Value {
    use ese::Value as V;
    match v {
        V::Null => Value::Null,
        V::Bool(b) => json!(b),
        V::U8(x) => json!(x),
        V::I16(x) => json!(x),
        V::U16(x) => json!(x),
        V::I32(x) => json!(x),
        V::U32(x) => json!(x),
        V::I64(x) | V::Currency(x) => json!(x),
        V::F32(x) if x.is_finite() => json!(f64::from(*x)),
        V::F64(x) if x.is_finite() => json!(x),
        V::F32(x) => json!(format!("{x:?}")),
        V::F64(x) => json!(format!("{x:?}")),
        V::DateTime(x) => {
            json!({"ole_date": if x.is_finite() { json!(x) } else { json!(ole_text(*x)) },
                   "utc": ole_date_ticks(*x).ok().and_then(crate::timefmt::format_ticks)})
        }
        V::Guid(g) => json!(guid_text(g)),
        V::Text(s) => json!(s),
        V::Binary(b) => json!(hex(b)),
        V::MultiValue(m) => Value::Array(m.iter().map(json_value).collect()),
    }
}

/// A binary SID (revision, sub-authority count, 48-bit big-endian
/// authority, little-endian 32-bit sub-authorities) as `S-1-...`; `None`
/// when the length does not match the count.
pub fn sid_text(b: &[u8]) -> Option<String> {
    let (&rev, rest) = b.split_first()?;
    let (&n, rest) = rest.split_first()?;
    if rest.len() != 6 + 4 * n as usize {
        return None;
    }
    let mut auth = [0u8; 8];
    auth[2..].copy_from_slice(&rest[..6]);
    let mut s = format!("S-{rev}-{}", u64::from_be_bytes(auth));
    for c in rest[6..].chunks_exact(4) {
        s.push_str(&format!("-{}", u32::from_le_bytes(c.try_into().unwrap())));
    }
    Some(s)
}

/// UTF-16LE text, trailing NULs removed; `None` for an odd length.
fn utf16_text(b: &[u8]) -> Option<String> {
    if !b.len().is_multiple_of(2) {
        return None;
    }
    let units: Vec<u16> = b
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let end = units.iter().rposition(|&u| u != 0).map_or(0, |p| p + 1);
    Some(String::from_utf16_lossy(&units[..end]))
}

/// One `SruDbIdMapTable` entry.
#[derive(Debug, Clone)]
struct IdEntry {
    id_type: Option<i64>,
    /// The SID (type 3) or the text; `None` when the blob is NULL.
    value: Option<String>,
    /// The blob in hex when it is not what its type says.
    undecoded: Option<String>,
}

// -------------------------------------------------------------- decoding --

/// What [`process`] found.
pub enum Outcome {
    /// Not an ESE database, or one that cannot be opened: the reason.
    NotEse(String),
    /// An ESE database without `SruDbIdMapTable`: its tables, and the
    /// problems the reader reported (a damaged catalog can hide the table).
    NotSrum(Vec<String>, Vec<String>),
    /// Too large to read.
    TooLarge(String),
    /// The file could not be read: the error.
    Unreadable(String),
    /// Read as SRUM (events and errors written).
    Srum,
    /// Read as WebCache (`crate::webcache`; events and errors written).
    WebCache,
}

/// The paired SOFTWARE hive, or why there is none.
pub type SoftwareChoice<'a> = Result<(&'a SoftwareHive, &'static str), String>;

/// Read one SRUM database. `sidecars` are the ESE files collected beside
/// it (relative paths). Writes nothing unless the outcome is
/// [`Outcome::Srum`].
pub fn process<S: Sink>(
    path: &Path,
    src: &SourceRef,
    sidecars: &[String],
    software: SoftwareChoice,
    sink: &mut S,
) -> io::Result<(Stats, Outcome)> {
    let size = match std::fs::metadata(path) {
        Ok(m) => m.len(),
        Err(e) => return Ok((Stats::default(), Outcome::Unreadable(e.to_string()))),
    };
    if size > MAX_BYTES {
        let why = format!(
            "{size} bytes: larger than the {MAX_BYTES}-byte limit for an ESE database; not read"
        );
        return Ok((Stats::default(), Outcome::TooLarge(why)));
    }
    let _permit = crate::registry::acquire_load(size);
    let mut data = Vec::with_capacity(size as usize);
    if let Err(e) =
        std::fs::File::open(path).and_then(|f| f.take(MAX_BYTES + 1).read_to_end(&mut data))
    {
        return Ok((Stats::default(), Outcome::Unreadable(e.to_string())));
    }
    let db = match ese::Database::open(&data) {
        Ok(db) => db,
        Err(e) => return Ok((Stats::default(), Outcome::NotEse(e.to_string()))),
    };
    if db.table(ID_MAP_TABLE).is_none() && crate::webcache::is_webcache(&db) {
        let mut wsrc = src.clone();
        wsrc.artifact = crate::webcache::ARTIFACT;
        let mut em = Emitter::new(&wsrc, sink);
        crate::webcache::decode(&db, sidecars, &mut em)?;
        return Ok((em.stats, Outcome::WebCache));
    }
    if db.table(ID_MAP_TABLE).is_none() {
        let names = db
            .tables
            .iter()
            .filter(|t| !t.name.starts_with("MSys"))
            .map(|t| t.name.clone())
            .collect();
        let problems = db
            .problems
            .iter()
            .filter(|p| !is_state_problem(p))
            .cloned()
            .collect();
        return Ok((Stats::default(), Outcome::NotSrum(names, problems)));
    }
    let mut em = Emitter::new(src, sink);
    decode(&db, sidecars, software, &mut em)?;
    Ok((em.stats, Outcome::Srum))
}

/// The problem `sootmark-ese` reports for a database that was not shut
/// down cleanly (header.rs `check`): reported once, as `srum.dirty_database`.
fn is_state_problem(p: &str) -> bool {
    p.starts_with("dirty shutdown: ") || p.starts_with("database state ")
}

fn damage<S: Sink>(em: &mut Emitter<'_, S>, what: &str, problems: &[String]) -> io::Result<u64> {
    for p in problems.iter().take(MAX_PROBLEMS_PER_TABLE) {
        em.error(
            Severity::Error,
            "decode",
            "srum.damaged",
            format!("{what}: {p}"),
            None,
        )?;
    }
    if problems.len() > MAX_PROBLEMS_PER_TABLE {
        em.error(
            Severity::Error,
            "decode",
            "srum.damaged",
            format!(
                "{what}: {} more problem(s) of the same kind not listed",
                problems.len() - MAX_PROBLEMS_PER_TABLE
            ),
            None,
        )?;
    }
    Ok(problems.len() as u64)
}

fn decode<S: Sink>(
    db: &ese::Database,
    sidecars: &[String],
    software: SoftwareChoice,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let h = &db.header;
    em.stats.format = format!(
        "ESE database, format 0x{:x} revision 0x{:x}, {} KiB pages",
        h.format_version,
        h.format_revision,
        h.page_size / 1024
    );
    // ---- the database as a whole ----
    let header_problems: Vec<String> = db
        .problems
        .iter()
        .filter(|p| !is_state_problem(p))
        .cloned()
        .collect();
    let clean = h.state == ese::DatabaseState::CleanShutdown;
    if !clean {
        let logs = if sidecars.is_empty() {
            "no ESE log file was collected beside it".to_string()
        } else {
            format!(
                "{} ESE file(s) collected beside it, not read: {}",
                sidecars.len(),
                sidecars.join(", ")
            )
        };
        em.error(
            Severity::Warning,
            "read",
            "srum.dirty_database",
            format!(
                "database state {:?}: changes still only in its transaction logs are missing, because WLP reads the database as collected and does not replay ESE logs; {logs}",
                h.state
            ),
            None,
        )?;
    }
    let mut damaged = damage(em, "database", &header_problems)?;

    // ---- the SOFTWARE hive ----
    let (sw, sw_detail): (Option<&Software>, Value) = match &software {
        Ok(((rel, sid, facts), basis)) => (
            Some(facts.as_ref()),
            json!({
                "relative_path": rel,
                "source_id": sid,
                "basis": basis,
                "profiles": facts.profiles.len(),
                "srum_extensions": facts.extensions.len(),
            }),
        ),
        Err(why) => (None, json!({"relative_path": null, "reason": why})),
    };

    // ---- the id map ----
    let mut ids: BTreeMap<i64, IdEntry> = BTreeMap::new();
    let mut id_rows = 0u64;
    let mut id_types: BTreeMap<String, u64> = BTreeMap::new();
    let mut duplicates: Vec<i64> = Vec::new();
    let mut undecoded = 0u64;
    {
        let t = db.table(ID_MAP_TABLE).expect("checked by the caller");
        let mut rows = db
            .rows(ID_MAP_TABLE)
            .map_err(|e| io::Error::other(e.to_string()))?;
        for row in &mut rows {
            id_rows += 1;
            let index = row.get(t, "IdIndex").and_then(ese::Value::as_i64);
            let id_type = row.get(t, "IdType").and_then(ese::Value::as_i64);
            *id_types
                .entry(id_type.map_or("null".into(), |x| x.to_string()))
                .or_default() += 1;
            let blob = row.get(t, "IdBlob").and_then(|v| match v {
                ese::Value::Binary(b) => Some(b.clone()),
                ese::Value::Text(s) => Some(
                    s.encode_utf16()
                        .flat_map(u16::to_le_bytes)
                        .collect::<Vec<u8>>(),
                ),
                _ => None,
            });
            let (value, bad) = match (&blob, id_type) {
                (None, _) => (None, None),
                (Some(b), Some(3)) => match sid_text(b) {
                    Some(s) => (Some(s), None),
                    None => (None, Some(hex(b))),
                },
                (Some(b), _) => match utf16_text(b) {
                    Some(s) => (Some(s), None),
                    None => (None, Some(hex(b))),
                },
            };
            if bad.is_some() {
                undecoded += 1;
            }
            let Some(index) = index else { continue };
            if ids.contains_key(&index) {
                duplicates.push(index);
                continue;
            }
            ids.insert(
                index,
                IdEntry {
                    id_type,
                    value,
                    undecoded: bad,
                },
            );
        }
        damaged += damage(em, ID_MAP_TABLE, rows.problems())?;
    }
    em.stats.records += id_rows;
    if !duplicates.is_empty() {
        em.error(
            Severity::Warning,
            "decode",
            "srum.duplicate_id",
            format!(
                "{} {ID_MAP_TABLE} row(s) repeat an IdIndex already mapped; the first is used, as Plaso does (IdIndex {})",
                duplicates.len(),
                sample(&duplicates)
            ),
            None,
        )?;
    }
    if undecoded > 0 {
        em.error(
            Severity::Warning,
            "decode",
            "srum.id_undecoded",
            format!("{undecoded} {ID_MAP_TABLE} value(s) are not what their IdType says (not a whole SID, or text of an odd length); kept in hex"),
            None,
        )?;
    }

    // ---- provider tables ----
    let mut tables = Vec::new();
    for t in &db.tables {
        if t.name.starts_with("MSys") || t.name.eq_ignore_ascii_case(ID_MAP_TABLE) {
            continue;
        }
        let has = |c: &str| t.column_index(c).is_some();
        let timelined = has("AutoIncId") && has("TimeStamp") && has("AppId") && has("UserId");
        let known = provider(&t.name);
        let ext = sw.and_then(|s| {
            let key = t.name.get(..38).unwrap_or(&t.name).to_ascii_uppercase();
            s.extensions.get(&key)
        });
        let (pname, psource) = match (ext.and_then(|e| e.0.clone()), known) {
            (Some(n), _) => (Some(n), "software_hive"),
            (None, Some(p)) => (Some(p.name.to_string()), "wlp_known_table"),
            (None, None) => (None, "unknown"),
        };
        let mut info = json!({
            "name": t.name,
            "provider": pname,
            "provider_name_source": psource,
            "provider_dll": ext.and_then(|e| e.1.clone()),
            "timelined": timelined,
        });
        let mut rows = db
            .rows(&t.name)
            .map_err(|e| io::Error::other(e.to_string()))?;
        if !timelined {
            let n = (&mut rows).count() as u64;
            info["kind"] = json!(null);
            info["rows"] = json!(n);
            info["reason"] =
                json!("not a provider table (no AutoIncId, TimeStamp, AppId and UserId columns)");
            damaged += damage(em, &format!("table {}", t.name), rows.problems())?;
            tables.push(info);
            continue;
        }
        let kind = known.map_or(OTHER_KIND, |p| p.kind);
        let filetimes: Vec<(usize, &'static str, &'static str, &'static str)> = known
            .map(|p| p.filetimes)
            .unwrap_or(&[])
            .iter()
            .filter_map(|&(col, ek, field)| {
                let i = t.column_index(col)?;
                (t.columns[i].column_type == ese::ColumnType::LongLong)
                    .then_some((i, col, ek, field))
            })
            .collect();
        let core = ["AutoIncId", "TimeStamp", "AppId", "UserId"];
        let (mut n_rows, mut n_events) = (0u64, 0u64);
        let (mut no_app, mut no_user): (Vec<i64>, Vec<i64>) = (Vec::new(), Vec::new());
        for row in &mut rows {
            let ordinal = n_rows;
            n_rows += 1;
            let get = |c: &str| row.get(t, c);
            let (time, recorded) = timestamp(get("TimeStamp"));
            let mut b = Map::new();
            b.insert("kind".into(), json!(kind));
            b.insert("event".into(), json!("recorded"));
            b.insert("table".into(), json!(t.name));
            b.insert("provider".into(), json!(pname));
            b.insert(
                "auto_inc_id".into(),
                get("AutoIncId").map_or(Value::Null, json_value),
            );
            b.insert("recorded".into(), recorded);
            let resolve = |col: &str, misses: &mut Vec<i64>| -> (Value, Option<&IdEntry>) {
                let v = get(col).map_or(Value::Null, json_value);
                let e = get(col).and_then(ese::Value::as_i64).and_then(|id| {
                    let e = ids.get(&id);
                    if e.is_none() {
                        misses.push(id);
                    }
                    e
                });
                (v, e)
            };
            let (app_id, app) = resolve("AppId", &mut no_app);
            b.insert("app_id".into(), app_id);
            b.insert("app".into(), json!(app.and_then(|e| e.value.clone())));
            b.insert("app_id_type".into(), json!(app.and_then(|e| e.id_type)));
            if let Some(x) = app.and_then(|e| e.undecoded.clone()) {
                b.insert("app_undecoded_hex".into(), json!(x));
            }
            let (user_id, user) = resolve("UserId", &mut no_user);
            let sid = user.and_then(|e| e.value.clone());
            b.insert("user_id".into(), user_id);
            b.insert("user_sid".into(), json!(sid));
            if let Some(x) = user.and_then(|e| e.undecoded.clone()) {
                b.insert("user_undecoded_hex".into(), json!(x));
            }
            let profile = sid
                .as_ref()
                .filter(|_| user.and_then(|e| e.id_type) == Some(3))
                .and_then(|s| sw?.profiles.get(&s.to_ascii_uppercase()));
            b.insert(
                "user_profile_path".into(),
                json!(profile.map(|p| p.0.clone())),
            );
            b.insert(
                "user_name".into(),
                json!(profile.and_then(|p| {
                    p.0.rsplit(['\\', '/'])
                        .next()
                        .filter(|n| !n.is_empty())
                        .map(str::to_string)
                })),
            );
            if let Some(luid) = get("InterfaceLuid").and_then(ese::Value::as_i64) {
                // NET_LUID (ifdef.h): IfType is bits 48 to 63
                b.insert("interface_type".into(), json!((luid as u64) >> 48));
            }
            let mut cols = Map::new();
            for (c, v) in t.columns.iter().zip(&row.values) {
                if !core.contains(&c.name.as_str()) {
                    cols.insert(c.name.clone(), json_value(v));
                }
            }
            for &(i, col, _, field) in &filetimes {
                if let Some(ese::Value::I64(n)) = row.values.get(i) {
                    if *n != 0 {
                        cols.insert(
                            format!("{col}_utc"),
                            match TimeField::from_filetime(*n as u64, field).value {
                                Some(v) => json!(v),
                                None => Value::Null,
                            },
                        );
                    }
                }
            }
            b.insert("columns".into(), Value::Object(cols));
            let mut loc = Map::new();
            loc.insert("table".into(), json!(t.name));
            loc.insert("row".into(), json!(ordinal));
            loc.insert("page".into(), json!(row.page));
            let body = Value::Object(b);
            for &(i, col, ek, field) in &filetimes {
                let Some(ese::Value::I64(n)) = row.values.get(i) else {
                    continue;
                };
                if *n == 0 {
                    continue;
                }
                let mut b2 = body.clone();
                b2["event"] = json!(col);
                em.event(
                    TimeField::from_filetime(*n as u64, field),
                    loc.clone(),
                    ek,
                    b2,
                    Vec::new(),
                )?;
                n_events += 1;
            }
            em.event(time, loc, kind, body, Vec::new())?;
            n_events += 1;
        }
        em.stats.records += n_rows;
        for (col, misses) in [("AppId", &no_app), ("UserId", &no_user)] {
            if !misses.is_empty() {
                em.error(
                    Severity::Warning,
                    "decode",
                    "srum.unresolved_id",
                    format!(
                        "table {}: {} row(s) have an {col} with no {ID_MAP_TABLE} entry, so it is left unresolved ({col} {})",
                        t.name,
                        misses.len(),
                        sample(misses)
                    ),
                    None,
                )?;
            }
        }
        let p = damage(em, &format!("table {}", t.name), rows.problems())?;
        damaged += p;
        info["kind"] = json!(kind);
        info["rows"] = json!(n_rows);
        info["events"] = json!(n_events);
        info["unresolved_app_ids"] = json!(no_app.len());
        info["unresolved_user_ids"] = json!(no_user.len());
        info["damage_reports"] = json!(p);
        tables.push(info);
    }
    em.stats.srum = Some(json!({
        "decoder": DECODER,
        "ese": {
            "format_version": format!("0x{:x}", h.format_version),
            "format_revision": format!("0x{:x}", h.format_revision),
            "page_size": h.page_size,
            "pages": db.page_count(),
            "state": format!("{:?}", h.state),
            "header_from_shadow_copy": h.from_shadow,
            "repair_count": h.repair_count,
            "windows_version": format!("{}.{}.{}", h.windows_version.0, h.windows_version.1, h.windows_version.2),
        },
        "ese_files_beside_it": sidecars,
        "log_replay": "not done: the database is read as collected",
        "software_hive": sw_detail,
        "id_map": {
            "rows": id_rows,
            "by_id_type": id_types,
            "duplicate_ids": duplicates.len(),
            "undecoded": undecoded,
        },
        "tables": tables,
        "damage_reports": damaged,
    }));
    Ok(())
}

/// The first few values of a list, for a message.
fn sample(v: &[i64]) -> String {
    let mut u: Vec<i64> = v.to_vec();
    u.sort_unstable();
    u.dedup();
    let more = u.len().saturating_sub(10);
    let s: Vec<String> = u.iter().take(10).map(i64::to_string).collect();
    if more > 0 {
        format!("{} and {more} more", s.join(", "))
    } else {
        s.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ole_dates_round_as_dotnet() {
        // 43044.56597222222 is 13:34:59.99999... exactly; .NET rounds it to
        // 2017-11-05T13:35:00.000 (Plaso's dfdatetime shows 13:34:59.999999).
        let t = ole_date_ticks(43044.56597222222).unwrap();
        assert_eq!(
            crate::timefmt::format_ticks(t).unwrap(),
            "2017-11-05T13:35:00.0000000Z"
        );
        // the epoch itself, 1.0 and 1.5 days
        assert_eq!(
            ole_date_ticks(1.0).unwrap(),
            OLE_EPOCH_FILETIME + 864_000_000_000
        );
        assert_eq!(
            crate::timefmt::format_ticks(ole_date_ticks(1.5).unwrap()).unwrap(),
            "1899-12-31T12:00:00.0000000Z"
        );
        // before the epoch the fraction counts forward: -1.25 is 1899-12-29 06:00
        assert_eq!(
            crate::timefmt::format_ticks(ole_date_ticks(-1.25).unwrap()).unwrap(),
            "1899-12-29T06:00:00.0000000Z"
        );
        assert!(ole_date_ticks(0.0).is_err());
        assert!(ole_date_ticks(f64::NAN).is_err());
        assert!(ole_date_ticks(2_958_466.0).is_err());
        assert!(ole_date_ticks(-657_435.0).is_err());
        // 9999-12-31 is the last day .NET accepts
        assert!(ole_date_ticks(2_958_465.99).is_ok());
        // 1601-01-01 is 109,205 days before the epoch
        assert_eq!(
            crate::timefmt::format_ticks(OLE_EPOCH_FILETIME).unwrap(),
            "1899-12-30T00:00:00.0000000Z"
        );
    }

    #[test]
    fn sids_and_text() {
        let mut b = vec![1u8, 2, 0, 0, 0, 0, 0, 5];
        b.extend_from_slice(&32u32.to_le_bytes());
        b.extend_from_slice(&544u32.to_le_bytes());
        assert_eq!(sid_text(&b).as_deref(), Some("S-1-5-32-544"));
        assert_eq!(sid_text(&b[..b.len() - 1]), None);
        assert_eq!(utf16_text(b"a\0b\0\0\0").as_deref(), Some("ab"));
        assert_eq!(utf16_text(b"a\0b"), None);
        let g = [
            0x5c, 0x5d, 0x3f, 0x97, 0x90, 0x1d, 0x44, 0x49, 0xbe, 0x8e, 0x24, 0xb9, 0x42, 0x31,
            0xa1, 0x74,
        ];
        assert_eq!(guid_text(&g), "{973F5D5C-1D90-4944-BE8E-24B94231A174}");
    }

    #[test]
    fn sidecar_names() {
        for (n, k) in [
            ("a/SRU.log", true),
            ("a/SRU00059.log", true),
            ("a/sru0000005A.log", true),
            ("a/SRUtmp.log", true),
            ("a/SRUres00001.jrs", true),
            ("a/SRU.chk", true),
            ("a/SRUDB.jfm", true),
            ("a/SRU0005.log", false),
            ("a/SRUDB.dat", false),
            ("a/SRUx.log", false),
            ("a/edb.log", false),
        ] {
            assert_eq!(sidecar_kind(n).is_some(), k, "{n}");
        }
    }

    #[test]
    fn software_pairing() {
        let h = |r: &str| {
            (
                r.to_string(),
                "id".to_string(),
                Arc::new(Software::default()),
            )
        };
        let hives = vec![
            h("img/Windows/System32/config/SOFTWARE"),
            h("C1/02_Registry/SOFTWARE"),
            h("C1/10_WindowsOld/Registry/SOFTWARE"),
            h("loose/software"),
        ];
        let pick = |db: &str| choose_software(db, &hives).map(|(x, _)| x.0.clone());
        assert_eq!(
            pick("img/Windows/System32/sru/SRUDB.dat").unwrap(),
            "img/Windows/System32/config/SOFTWARE"
        );
        assert_eq!(
            pick("C1/04_Execution/SRUDB.dat").unwrap(),
            "C1/02_Registry/SOFTWARE"
        );
        assert_eq!(
            pick("C1/04_Execution/SRU_Dir/SRUDB.dat").unwrap(),
            "C1/02_Registry/SOFTWARE"
        );
        assert_eq!(
            pick("C1/10_WindowsOld/SRUM/SRUDB.dat").unwrap(),
            "C1/10_WindowsOld/Registry/SOFTWARE"
        );
        assert_eq!(pick("loose/SRUDB.dat").unwrap(), "loose/software");
        assert!(pick("elsewhere/SRUDB.dat").is_err());
        assert_eq!(
            choose_software("x/SRUDB.dat", &hives[..1]).unwrap().0 .0,
            "img/Windows/System32/config/SOFTWARE"
        );
        assert!(choose_software("x/SRUDB.dat", &[]).is_err());
    }

    #[test]
    fn software_capture() {
        let mut sw = Software::default();
        let text = |s: &str| {
            s.encode_utf16()
                .flat_map(u16::to_le_bytes)
                .chain([0, 0])
                .collect::<Vec<u8>>()
        };
        capture_key(
            &mut sw,
            "Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001",
            4096,
            &[("ProfileImagePath".into(), 2, 0, text("C:\\Users\\alice"), 0)],
        );
        capture_key(
            &mut sw,
            "Microsoft\\Windows NT\\CurrentVersion\\SRUM\\Extensions\\{973f5d5c-1d90-4944-be8e-24b94231a174}",
            8192,
            &[
                ("".into(), 1, 0, text("Windows Network Data Usage Monitor"), 0),
                ("DllName".into(), 2, 0, text("%windir%\\System32\\nduprov.dll"), 0),
            ],
        );
        // a deeper key is not a profile
        capture_key(
            &mut sw,
            "Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-18\\x",
            1,
            &[("ProfileImagePath".into(), 2, 0, text("nope"), 0)],
        );
        assert_eq!(sw.profiles["S-1-5-21-1-2-3-1001"].0, "C:\\Users\\alice");
        assert_eq!(sw.profiles.len(), 1);
        let e = &sw.extensions["{973F5D5C-1D90-4944-BE8E-24B94231A174}"];
        assert_eq!(e.0.as_deref(), Some("Windows Network Data Usage Monitor"));
        assert_eq!(e.1.as_deref(), Some("%windir%\\System32\\nduprov.dll"));
    }

    #[test]
    fn header_detection() {
        let mut h = vec![0u8; 16];
        h[4..8].copy_from_slice(&[0xef, 0xcd, 0xab, 0x89]);
        assert!(has_database_header(&h));
        h[12] = 1;
        assert!(!has_database_header(&h));
    }
}

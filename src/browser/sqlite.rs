//! Reading one SQLite database the way the browser would see it, without
//! changing the input.
//!
//! The SQLite library itself does the reading (rusqlite with the bundled
//! amalgamation, see docs/browser.md). Two views of a database:
//!
//! - **file**: the database file alone, opened `immutable=1` read-only
//!   (<https://www.sqlite.org/uri.html>: "SQLite always opens immutable
//!   database files read-only and it skips all file locking and change
//!   detection"), so nothing is written beside it and a WAL or journal
//!   beside it is not read.
//! - **current**: a copy of the database with its write-ahead log (`-wal`) or
//!   rollback journal (`-journal`) beside it, made in WLP's own work
//!   directory and opened read-write there, so SQLite applies the WAL's
//!   committed transactions, or rolls back a hot journal, as the browser
//!   would on its next start. The `-shm` file is never copied: it is an
//!   index SQLite rebuilds from the WAL
//!   (<https://www.sqlite.org/walformat.html>, "the wal-index ... can be
//!   reconstructed from the WAL file").
//!
//! With a sidecar both views are read and compared row by row (by the
//! driving table's rowid), so a record that only the WAL holds, and one that
//! a committed WAL transaction deleted or changed but the file still holds,
//! both reach the timeline, marked with which view they come from.
//!
//! WAL and journal headers are also read here, from the bytes, per the
//! file format document (<https://www.sqlite.org/fileformat2.html>
//! sections 4 and 4.3), so the manifest says what each sidecar held.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OpenFlags};
use serde::Serialize;

/// The 16-byte header string of every SQLite 3 database
/// (fileformat2 section 1.3.1).
pub const HEADER: &[u8; 16] = b"SQLite format 3\0";

/// WAL header magic, little- and big-endian checksum variants
/// (fileformat2 section 4.1).
pub const WAL_MAGIC_LE: u32 = 0x377f_0682;
pub const WAL_MAGIC_BE: u32 = 0x377f_0683;
/// Rollback journal header magic (fileformat2 section 4.3).
pub const JOURNAL_MAGIC: [u8; 8] = [0xd9, 0xd5, 0x05, 0xf9, 0x20, 0xa1, 0x63, 0xd7];

/// What a `-wal` file holds, read from its bytes.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct WalInfo {
    pub size: u64,
    /// The 32-byte header is present, its magic and version are known and
    /// its checksum is right. SQLite ignores a WAL whose header fails.
    pub header_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub header_problem: Option<String>,
    pub page_size: u32,
    pub checkpoint_sequence: u32,
    /// Whole frames in the file (header + page), by size.
    pub frames: u64,
    /// Frames from the start whose salts and running checksum are valid.
    pub frames_valid: u64,
    /// Valid frames up to and including the last commit frame: what SQLite
    /// applies.
    pub frames_committed: u64,
    /// Commit frames among them (one per committed transaction).
    pub transactions_committed: u64,
    /// Valid frames after the last commit (a transaction that never
    /// committed); SQLite ignores them.
    pub frames_uncommitted: u64,
    /// Frames after the valid run (salts of an earlier WAL generation or a
    /// bad checksum); SQLite ignores them. Their pages may still hold older
    /// data, which WLP does not carve.
    pub frames_ignored: u64,
    /// The trailing bytes after the last whole frame.
    pub trailing_bytes: u64,
}

/// What a `-journal` file holds, read from its bytes.
#[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
pub struct JournalInfo {
    pub size: u64,
    /// The 8-byte magic is at the start. A journal that does not start with
    /// it (zeroed by `journal_mode=PERSIST`, or truncated to nothing) is not
    /// hot and SQLite does not roll it back.
    pub magic: bool,
    /// The page count field (-1 when the journal was not synced and the
    /// count follows from the size); null without the magic.
    pub page_count: Option<i64>,
    pub initial_database_pages: Option<u32>,
    pub sector_size: Option<u32>,
    pub page_size: Option<u32>,
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(at..at + 4)?.try_into().ok()?))
}

/// The WAL checksum of fileformat2 section 4.1: over 32-bit words taken in
/// pairs, in the byte order the magic names, starting from `s`.
fn wal_checksum(data: &[u8], big_endian: bool, mut s: (u32, u32)) -> (u32, u32) {
    let word = |c: &[u8]| -> u32 {
        let a = [c[0], c[1], c[2], c[3]];
        if big_endian {
            u32::from_be_bytes(a)
        } else {
            u32::from_le_bytes(a)
        }
    };
    for pair in data.chunks_exact(8) {
        s.0 = s.0.wrapping_add(word(&pair[..4])).wrapping_add(s.1);
        s.1 = s.1.wrapping_add(word(&pair[4..])).wrapping_add(s.0);
    }
    s
}

/// Read a `-wal` file's header and frames (streaming, one frame at a time).
pub fn inspect_wal(path: &Path) -> io::Result<WalInfo> {
    let mut f = fs::File::open(path)?;
    let size = f.metadata()?.len();
    let mut info = WalInfo {
        size,
        ..Default::default()
    };
    let mut hdr = [0u8; 32];
    let got = read_full(&mut f, &mut hdr)?;
    if got < 32 {
        info.header_problem = Some(format!("{size} bytes: shorter than the 32-byte WAL header"));
        return Ok(info);
    }
    let magic = be32(&hdr, 0).unwrap_or(0);
    let big = match magic {
        WAL_MAGIC_LE => false,
        WAL_MAGIC_BE => true,
        m => {
            info.header_problem = Some(format!("magic 0x{m:08x} is not a WAL magic"));
            return Ok(info);
        }
    };
    let version = be32(&hdr, 4).unwrap_or(0);
    info.page_size = be32(&hdr, 8).unwrap_or(0);
    info.checkpoint_sequence = be32(&hdr, 12).unwrap_or(0);
    let salts = (be32(&hdr, 16).unwrap_or(0), be32(&hdr, 20).unwrap_or(0));
    let stored = (be32(&hdr, 24).unwrap_or(0), be32(&hdr, 28).unwrap_or(0));
    let ps = info.page_size;
    let ps_ok = (512..=65536).contains(&ps) && ps.is_power_of_two();
    let frame_len = 24 + u64::from(ps);
    if ps_ok {
        info.frames = (size - 32) / frame_len;
        info.trailing_bytes = (size - 32) % frame_len;
    }
    let mut cks = wal_checksum(&hdr[..24], big, (0, 0));
    if version != 3_007_000 {
        info.header_problem = Some(format!("format version {version}, not 3007000"));
    } else if !ps_ok {
        info.header_problem = Some(format!(
            "page size {ps} is not a power of two from 512 to 65536"
        ));
    } else if cks != stored {
        info.header_problem = Some("header checksum does not match".into());
    } else {
        info.header_valid = true;
    }
    if !info.header_valid {
        info.frames_ignored = info.frames;
        return Ok(info);
    }
    let mut frame = vec![0u8; frame_len as usize];
    let mut last_commit = 0u64;
    let mut commits = 0u64;
    let mut valid = 0u64;
    for _ in 0..info.frames {
        if read_full(&mut f, &mut frame)? < frame.len() {
            break;
        }
        let fs1 = be32(&frame, 8).unwrap_or(0);
        let fs2 = be32(&frame, 12).unwrap_or(0);
        if (fs1, fs2) != salts {
            break;
        }
        let c = wal_checksum(&frame[..8], big, cks);
        let c = wal_checksum(&frame[24..], big, c);
        if c != (be32(&frame, 16).unwrap_or(0), be32(&frame, 20).unwrap_or(0)) {
            break;
        }
        cks = c;
        valid += 1;
        if be32(&frame, 4).unwrap_or(0) != 0 {
            last_commit = valid;
            commits += 1;
        }
    }
    info.frames_valid = valid;
    info.frames_committed = last_commit;
    info.transactions_committed = commits;
    info.frames_uncommitted = valid - last_commit;
    info.frames_ignored = info.frames - valid;
    Ok(info)
}

/// Read a `-journal` file's header.
pub fn inspect_journal(path: &Path) -> io::Result<JournalInfo> {
    let mut f = fs::File::open(path)?;
    let size = f.metadata()?.len();
    let mut hdr = [0u8; 28];
    let got = read_full(&mut f, &mut hdr)?;
    let mut info = JournalInfo {
        size,
        ..Default::default()
    };
    if got >= 8 && hdr[..8] == JOURNAL_MAGIC {
        info.magic = true;
        if got >= 28 {
            info.page_count = be32(&hdr, 8).map(|v| i64::from(v as i32));
            info.initial_database_pages = be32(&hdr, 16);
            info.sector_size = be32(&hdr, 20);
            info.page_size = be32(&hdr, 24);
        }
    }
    Ok(info)
}

fn read_full(f: &mut fs::File, buf: &mut [u8]) -> io::Result<usize> {
    use std::io::Read;
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..])? {
            0 => break,
            k => n += k,
        }
    }
    Ok(n)
}

/// A `file:` URI for `path` with `immutable=1` (every byte outside the URI
/// unreserved set percent-encoded; SQLite decodes `%HH`, uri.html 3.2).
pub fn immutable_uri(path: &Path) -> Result<String, String> {
    #[cfg(unix)]
    let bytes: Vec<u8> = {
        use std::os::unix::ffi::OsStrExt;
        path.as_os_str().as_bytes().to_vec()
    };
    #[cfg(not(unix))]
    let bytes: Vec<u8> = path
        .to_str()
        .ok_or_else(|| format!("path is not valid Unicode: {}", path.display()))?
        .replace('\\', "/")
        .into_bytes();
    let mut s = String::from("file://");
    if bytes.first() != Some(&b'/') {
        s.push('/');
    }
    for &b in &bytes {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~' | b'/' | b':') {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s.push_str("?immutable=1");
    Ok(s)
}

/// Settings applied to every connection: no schema-defined code is trusted
/// (`trusted_schema=OFF`, `SQLITE_DBCONFIG_DEFENSIVE`), nothing is written,
/// and temporary structures stay in memory (WLP's queries walk tables in
/// rowid order and look rows up by key, so they need none).
fn harden(c: &Connection, read_only: bool) -> rusqlite::Result<()> {
    use rusqlite::config::DbConfig;
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    c.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    c.pragma_update(None, "temp_store", "MEMORY")?;
    if read_only {
        c.pragma_update(None, "query_only", true)?;
    }
    Ok(())
}

/// Open the database file alone, read-only and immutable.
pub fn open_file_view(path: &Path) -> Result<Connection, String> {
    let uri = immutable_uri(path)?;
    let c = Connection::open_with_flags(
        &uri,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| e.to_string())?;
    harden(&c, true).map_err(|e| e.to_string())?;
    // force SQLite to read the header and schema now, so an unreadable file
    // is reported here rather than by the first query
    c.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))
        .map_err(|e| e.to_string())?;
    Ok(c)
}

/// A copy of a database and one sidecar in a directory of WLP's own.
pub struct WorkCopy {
    pub dir: PathBuf,
    pub db: PathBuf,
}

impl WorkCopy {
    /// Copy `db` (and each sidecar as `<copy>-wal` or `<copy>-journal`)
    /// into `dir`. Output-side failures (the work directory) are `Err`.
    pub fn make(dir: &Path, db: &Path, sidecars: &[(&Path, &str)]) -> io::Result<WorkCopy> {
        fs::create_dir_all(dir)?;
        let copy = dir.join("db");
        fs::copy(db, &copy)?;
        for (p, suffix) in sidecars {
            fs::copy(p, dir.join(format!("db{suffix}")))?;
        }
        Ok(WorkCopy {
            dir: dir.to_path_buf(),
            db: copy,
        })
    }

    /// Open the copy read-write so SQLite applies the WAL or rolls back the
    /// journal; afterwards no statement may write (`query_only`).
    pub fn open(&self) -> Result<Connection, String> {
        let c = Connection::open_with_flags(
            &self.db,
            OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| e.to_string())?;
        harden(&c, false).map_err(|e| e.to_string())?;
        // the first read runs WAL recovery or the hot-journal rollback
        c.query_row("SELECT count(*) FROM sqlite_schema", [], |_| Ok(()))
            .map_err(|e| e.to_string())?;
        c.pragma_update(None, "query_only", true)
            .map_err(|e| e.to_string())?;
        Ok(c)
    }

    pub fn remove(self) -> io::Result<()> {
        fs::remove_dir_all(&self.dir)
    }
}

/// The tables (not views) of a database and their columns.
pub fn schema(c: &Connection) -> rusqlite::Result<std::collections::BTreeMap<String, Vec<String>>> {
    let mut out = std::collections::BTreeMap::new();
    let names: Vec<String> = {
        let mut st =
            c.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' ORDER BY name")?;
        let r = st.query_map([], |r| r.get::<_, String>(0))?;
        r.collect::<rusqlite::Result<_>>()?
    };
    for n in names {
        let mut st = c.prepare("SELECT name FROM pragma_table_info(?1) ORDER BY cid")?;
        let cols: Vec<String> = st
            .query_map([&n], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<_>>()?;
        out.insert(n, cols);
    }
    Ok(out)
}

pub type Row = Vec<SqlValue>;

/// Read all rows of `sql` (whose first column is the driving rowid).
pub fn for_each_row(
    c: &Connection,
    sql: &str,
    f: &mut dyn FnMut(Row) -> io::Result<()>,
) -> Result<Result<(), String>, io::Error> {
    let mut st = match c.prepare(sql) {
        Ok(s) => s,
        Err(e) => return Ok(Err(e.to_string())),
    };
    let n = st.column_count();
    let mut rows = match st.query([]) {
        Ok(r) => r,
        Err(e) => return Ok(Err(e.to_string())),
    };
    loop {
        match rows.next() {
            Ok(Some(r)) => {
                let mut v = Vec::with_capacity(n);
                for i in 0..n {
                    match r.get::<_, SqlValue>(i) {
                        Ok(x) => v.push(x),
                        Err(e) => return Ok(Err(e.to_string())),
                    }
                }
                f(v)?;
            }
            Ok(None) => return Ok(Ok(())),
            Err(e) => return Ok(Err(e.to_string())),
        }
    }
}

/// One row by its driving rowid (the statement has `?1`).
pub fn one_row(st: &mut rusqlite::Statement<'_>, rowid: i64) -> Result<Option<Row>, String> {
    let n = st.column_count();
    let mut rows = st.query([rowid]).map_err(|e| e.to_string())?;
    match rows.next().map_err(|e| e.to_string())? {
        Some(r) => {
            let mut v = Vec::with_capacity(n);
            for i in 0..n {
                v.push(r.get::<_, SqlValue>(i).map_err(|e| e.to_string())?);
            }
            Ok(Some(v))
        }
        None => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uri_escapes() {
        let u = immutable_uri(Path::new("/a b/c?d#e%f/Ü")).unwrap();
        assert_eq!(u, "file:///a%20b/c%3Fd%23e%25f/%C3%9C?immutable=1");
    }

    #[test]
    fn checksum_known_vector() {
        // a WAL produced by SQLite itself: write one, then check its header
        let dir = std::env::temp_dir().join(format!("wlp-wal-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let db = dir.join("t.db");
        let c = Connection::open(&db).unwrap();
        c.pragma_update(None, "journal_mode", "WAL").unwrap();
        c.pragma_update(None, "wal_autocheckpoint", 0).unwrap();
        c.execute_batch("CREATE TABLE t(x); INSERT INTO t VALUES (1); INSERT INTO t VALUES (2);")
            .unwrap();
        let w = inspect_wal(&dir.join("t.db-wal")).unwrap();
        assert!(w.header_valid, "{w:?}");
        assert_eq!(w.transactions_committed, 3);
        assert_eq!(w.frames_committed, w.frames);
        assert_eq!(w.frames_ignored, 0);
        drop(c);
        let _ = fs::remove_dir_all(&dir);
    }
}

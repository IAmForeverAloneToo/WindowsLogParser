//! Browser databases: Chromium-family (Chrome, Edge, Brave, Vivaldi, Opera,
//! Chromium) `History`, `Cookies`, `Web Data` autofill and `Extension
//! Activity`, and Firefox `places.sqlite`, `cookies.sqlite` and the old
//! `downloads.sqlite`.
//!
//! A database is recognised by its tables and columns, not by its name (the
//! way Plaso's SQLite plugins choose), so a renamed or a Chromium-fork copy
//! is read too. Every table WLP queries must be a table, not a view, so no
//! SQL stored in the evidence runs. Times are converted from the encoding
//! each browser documents in its own source (docs/browser.md cites each):
//!
//! - Chromium `base::Time` columns (`sql::Statement::BindTime`):
//!   microseconds since 1601-01-01 UTC, 0 meaning unset;
//! - Chromium downloads before the version 27 schema and `autofill`'s
//!   dates: `time_t` seconds since 1970;
//! - Firefox `PRTime`: microseconds since 1970; cookie `expiry` seconds
//!   since 1970 up to cookies schema 15 and milliseconds from schema 16
//!   (`CookiePersistentStorage.cpp`, `UPDATE moz_cookies SET expiry =
//!   expiry * 1000`); download metadata `endTime` milliseconds.
//!
//! One event per set time of a record; a record with no set time gives one
//! event whose time is missing, so it is not lost.

pub mod sqlite;
pub mod windows;

use std::collections::BTreeMap;
use std::io;

use rusqlite::types::Value as SqlValue;
use rusqlite::Connection;
use serde::Serialize;
use serde_json::{json, Map, Value};

use crate::artifacts::Emitter;
use crate::evtx_source::Sink;
use crate::model::Severity;
use crate::timefmt::{TimeField, FILETIME_UNIX_DIFF_TICKS};

pub const CHROMIUM_HISTORY: &str = "chromium_history";
pub const CHROMIUM_COOKIES: &str = "chromium_cookies";
pub const CHROMIUM_AUTOFILL: &str = "chromium_autofill";
pub const CHROMIUM_EXTENSION_ACTIVITY: &str = "chromium_extension_activity";
pub const FIREFOX_PLACES: &str = "firefox_places";
pub const FIREFOX_COOKIES: &str = "firefox_cookies";
pub const FIREFOX_DOWNLOADS: &str = "firefox_downloads";
/// Windows Timeline (`ActivitiesCache.db`), see [`windows`].
pub const WINDOWS_TIMELINE: &str = windows::WINDOWS_TIMELINE;
/// Windows push notifications (`wpndatabase.db`), see [`windows`].
pub const PUSH_NOTIFICATIONS: &str = windows::PUSH_NOTIFICATIONS;
/// A `-wal` or `-journal` file read together with its database.
pub const SQLITE_SIDECAR: &str = "sqlite_sidecar";

/// Every artifact read through SQLite: the browser databases and the two
/// Windows databases (Timeline, push notifications) that use the same
/// reader, views and record locator.
pub const ARTIFACTS: [&str; 9] = [
    CHROMIUM_HISTORY,
    CHROMIUM_COOKIES,
    CHROMIUM_AUTOFILL,
    CHROMIUM_EXTENSION_ACTIVITY,
    FIREFOX_PLACES,
    FIREFOX_COOKIES,
    FIREFOX_DOWNLOADS,
    WINDOWS_TIMELINE,
    PUSH_NOTIFICATIONS,
];

/// The reader named in the report; `sqlite_version_is_the_one_named` checks
/// the SQLite version against the library actually linked.
pub const DECODER: &str =
    "WLP's queries (src/browser) on SQLite 3.54.1, bundled (rusqlite 0.43.0, libsqlite3-sys 0.40.0)";
pub const DECODER_SOURCE: &str =
    "registry+https://github.com/rust-lang/crates.io-index#rusqlite@0.43.0";

/// Sidecar suffixes paired with the database beside them, by name.
pub const SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-journal", "-shm"];

pub fn has_sqlite_header(head: &[u8]) -> bool {
    head.starts_with(sqlite::HEADER)
}

/// The sidecar suffix a name ends with (lower-case match).
pub fn sidecar_suffix(rel: &str) -> Option<&'static str> {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_lowercase();
    SIDECAR_SUFFIXES
        .into_iter()
        .find(|s| name.len() > s.len() && name.ends_with(s))
}

/// `-wal`, `-journal` and `-shm` files paired with the file of the same name
/// without the suffix, in the same directory (case-insensitive, the exact
/// case preferred). Keyed by the database's index.
pub fn pair_sidecars(found: &[crate::discover::Discovered]) -> BTreeMap<usize, Vec<usize>> {
    use crate::discover::Kind;
    let split = |rel: &str| -> (String, String) {
        match rel.rfind('/') {
            Some(i) => (rel[..i].to_string(), rel[i + 1..].to_string()),
            None => (String::new(), rel.to_string()),
        }
    };
    let mut by_name: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (i, d) in found.iter().enumerate() {
        if d.kind == Kind::File {
            let (dir, name) = split(&d.rel);
            by_name
                .entry((dir, name.to_lowercase()))
                .or_default()
                .push(i);
        }
    }
    let mut out: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (i, d) in found.iter().enumerate() {
        if d.kind != Kind::File {
            continue;
        }
        let Some(suf) = sidecar_suffix(&d.rel) else {
            continue;
        };
        let (dir, name) = split(&d.rel);
        let base_len = name.len() - suf.len();
        let base = name[..base_len].to_lowercase();
        if let Some(c) = by_name.get(&(dir, base)) {
            let exact = c
                .iter()
                .find(|&&k| split(&found[k].rel).1 == name[..base_len]);
            let h = *exact.unwrap_or(&c[0]);
            if h != i && sidecar_suffix(&found[h].rel).is_none() {
                out.entry(h).or_default().push(i);
            }
        }
    }
    for v in out.values_mut() {
        v.sort_by(|&a, &b| found[a].rel.cmp(&found[b].rel));
    }
    out
}

/// The database types WLP reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Db {
    ChromiumHistory,
    ChromiumCookies,
    ChromiumAutofill,
    ChromiumExtensionActivity,
    FirefoxPlaces,
    FirefoxCookies,
    FirefoxDownloads,
    WindowsTimeline,
    PushNotifications,
}

impl Db {
    pub fn artifact(self) -> &'static str {
        match self {
            Db::ChromiumHistory => CHROMIUM_HISTORY,
            Db::ChromiumCookies => CHROMIUM_COOKIES,
            Db::ChromiumAutofill => CHROMIUM_AUTOFILL,
            Db::ChromiumExtensionActivity => CHROMIUM_EXTENSION_ACTIVITY,
            Db::FirefoxPlaces => FIREFOX_PLACES,
            Db::FirefoxCookies => FIREFOX_COOKIES,
            Db::FirefoxDownloads => FIREFOX_DOWNLOADS,
            Db::WindowsTimeline => WINDOWS_TIMELINE,
            Db::PushNotifications => PUSH_NOTIFICATIONS,
        }
    }
}

pub type Schema = BTreeMap<String, Vec<String>>;

pub(crate) fn has(s: &Schema, table: &str, cols: &[&str]) -> bool {
    s.get(table)
        .is_some_and(|c| cols.iter().all(|x| c.iter().any(|y| y == x)))
}

pub(crate) fn col(s: &Schema, table: &str, c: &str) -> bool {
    has(s, table, &[c])
}

/// Which database a schema is, from its tables and columns (the columns
/// WLP's queries need; Plaso's plugins check the same way, by
/// `REQUIRED_STRUCTURE`).
pub fn identify(s: &Schema) -> Option<Db> {
    if has(
        s,
        "urls",
        &[
            "id",
            "url",
            "title",
            "visit_count",
            "typed_count",
            "last_visit_time",
            "hidden",
        ],
    ) && has(
        s,
        "visits",
        &["id", "url", "visit_time", "from_visit", "transition"],
    ) {
        return Some(Db::ChromiumHistory);
    }
    if has(
        s,
        "cookies",
        &[
            "creation_utc",
            "host_key",
            "name",
            "value",
            "path",
            "expires_utc",
            "last_access_utc",
        ],
    ) {
        return Some(Db::ChromiumCookies);
    }
    if has(
        s,
        "autofill",
        &["name", "value", "count", "date_created", "date_last_used"],
    ) {
        return Some(Db::ChromiumAutofill);
    }
    if has(
        s,
        "activitylog_compressed",
        &[
            "count",
            "extension_id_x",
            "time",
            "action_type",
            "api_name_x",
            "args_x",
            "page_url_x",
            "page_title_x",
            "arg_url_x",
            "other_x",
        ],
    ) && has(s, "string_ids", &["id", "value"])
        && has(s, "url_ids", &["id", "value"])
    {
        return Some(Db::ChromiumExtensionActivity);
    }
    if has(
        s,
        "moz_places",
        &[
            "id",
            "url",
            "title",
            "rev_host",
            "visit_count",
            "hidden",
            "typed",
        ],
    ) && has(
        s,
        "moz_historyvisits",
        &["id", "from_visit", "place_id", "visit_date", "visit_type"],
    ) {
        return Some(Db::FirefoxPlaces);
    }
    if has(
        s,
        "moz_cookies",
        &[
            "name",
            "value",
            "host",
            "path",
            "expiry",
            "lastAccessed",
            "creationTime",
        ],
    ) {
        return Some(Db::FirefoxCookies);
    }
    if has(
        s,
        "moz_downloads",
        &[
            "id",
            "name",
            "source",
            "target",
            "startTime",
            "endTime",
            "state",
        ],
    ) {
        return Some(Db::FirefoxDownloads);
    }
    windows::identify(s)
}

/// How a time column is encoded.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Enc {
    /// Microseconds since 1601-01-01 UTC (Chromium `base::Time`).
    WebKit,
    /// Microseconds since 1970-01-01 UTC (Firefox `PRTime`).
    UnixMicros,
    UnixMillis,
    UnixSeconds,
    /// A Windows FILETIME: 100-nanosecond intervals since 1601-01-01 UTC.
    Filetime,
    /// SQLite date and time text, `YYYY-MM-DD HH:MM:SS`, in UTC.
    SqliteUtcText,
}

impl Enc {
    fn name(self) -> &'static str {
        match self {
            Enc::WebKit => "microseconds since 1601-01-01 UTC",
            Enc::UnixMicros => "microseconds since 1970-01-01 UTC",
            Enc::UnixMillis => "milliseconds since 1970-01-01 UTC",
            Enc::UnixSeconds => "seconds since 1970-01-01 UTC",
            Enc::Filetime => "FILETIME, 100 ns since 1601-01-01 UTC",
            Enc::SqliteUtcText => "SQLite date and time text, UTC",
        }
    }

    pub fn ticks(self, v: i64) -> Option<i64> {
        match self {
            Enc::WebKit => v.checked_mul(10),
            Enc::UnixMicros => v.checked_mul(10)?.checked_add(FILETIME_UNIX_DIFF_TICKS),
            Enc::UnixMillis => v.checked_mul(10_000)?.checked_add(FILETIME_UNIX_DIFF_TICKS),
            Enc::UnixSeconds => v
                .checked_mul(10_000_000)?
                .checked_add(FILETIME_UNIX_DIFF_TICKS),
            Enc::Filetime => Some(v),
            // text, not an integer: see `time_of`
            Enc::SqliteUtcText => None,
        }
    }
}

/// A time column of a query and the event it gives.
#[derive(Debug, Clone)]
pub struct TimeCol {
    pub alias: &'static str,
    pub enc: Enc,
    /// The event's `kind`.
    pub kind: &'static str,
    /// The event time's `field`.
    pub field: &'static str,
}

/// One kind of record: the driving table, the columns selected (each an SQL
/// expression and the name it has in the event), and its times.
#[derive(Debug, Clone)]
pub struct Query {
    pub record: &'static str,
    pub table: &'static str,
    pub from: String,
    pub cols: Vec<(String, String)>,
    pub times: Vec<TimeCol>,
    /// Columns holding binary data shown as hex (others are shown as their
    /// length in bytes, under the same name with `_bytes`).
    pub hex: Vec<String>,
    /// Binary columns holding UTF-8 text (JSON, XML): shown as the text, or
    /// as hex with `<name>_not_utf8` set when the bytes are not UTF-8.
    pub utf8: Vec<String>,
}

impl Query {
    fn select(&self) -> String {
        let mut s = format!("SELECT {}.rowid", self.table);
        for (e, a) in &self.cols {
            s.push_str(&format!(", {e} AS \"{}\"", a.replace('"', "\"\"")));
        }
        s.push_str(&format!(" FROM {}", self.from));
        s
    }

    pub fn all_sql(&self) -> String {
        format!("{} ORDER BY {}.rowid", self.select(), self.table)
    }

    pub fn one_sql(&self) -> String {
        format!("{} WHERE {}.rowid = ?1", self.select(), self.table)
    }
}

pub(crate) struct Q {
    pub(crate) q: Query,
}

#[allow(dead_code)]
impl Q {
    pub(crate) fn new(record: &'static str, table: &'static str, from: &str) -> Q {
        Q {
            q: Query {
                record,
                table,
                from: from.to_string(),
                cols: Vec::new(),
                times: Vec::new(),
                hex: Vec::new(),
                utf8: Vec::new(),
            },
        }
    }
    pub(crate) fn c(mut self, expr: &str, alias: &str) -> Q {
        self.q.cols.push((expr.to_string(), alias.to_string()));
        self
    }
    /// A column of `table`, when the schema has it.
    pub(crate) fn opt(self, s: &Schema, table: &str, column: &str, alias: &str) -> Q {
        if col(s, table, column) {
            self.c(&format!("{table}.\"{column}\""), alias)
        } else {
            self
        }
    }
    pub(crate) fn t(
        mut self,
        alias: &'static str,
        enc: Enc,
        kind: &'static str,
        field: &'static str,
    ) -> Q {
        self.q.times.push(TimeCol {
            alias,
            enc,
            kind,
            field,
        });
        self
    }
    pub(crate) fn hex(mut self, alias: &str) -> Q {
        self.q.hex.push(alias.to_string());
        self
    }
    pub(crate) fn utf8(mut self, alias: &str) -> Q {
        self.q.utf8.push(alias.to_string());
        self
    }
}

/// The first of `names` that `table` has.
fn first<'a>(s: &Schema, table: &str, names: &[&'a str]) -> Option<&'a str> {
    names.iter().copied().find(|n| col(s, table, n))
}

/// The queries for a database, given its schema and `PRAGMA user_version`.
pub fn queries(db: Db, s: &Schema, user_version: i64) -> Vec<Query> {
    match db {
        Db::ChromiumHistory => chromium_history(s),
        Db::WindowsTimeline | Db::PushNotifications => windows::queries(db, s),
        Db::ChromiumCookies => {
            let mut q = Q::new("cookie", "cookies", "cookies")
                .c("cookies.creation_utc", "creation_utc")
                .c("cookies.host_key", "host_key")
                .opt(s, "cookies", "top_frame_site_key", "top_frame_site_key")
                .c("cookies.name", "name")
                .c("cookies.value", "value")
                .c("cookies.path", "path")
                .c("cookies.expires_utc", "expires_utc")
                .c("cookies.last_access_utc", "last_access_utc")
                .opt(s, "cookies", "last_update_utc", "last_update_utc");
            if col(s, "cookies", "encrypted_value") {
                q = q.c("length(cookies.encrypted_value)", "encrypted_value_bytes");
            }
            for (alts, alias) in [
                (&["is_secure", "secure"][..], "secure"),
                (&["is_httponly", "httponly"][..], "httponly"),
                (&["is_persistent", "persistent"][..], "persistent"),
                (&["has_expires"][..], "has_expires"),
                (&["priority"][..], "priority"),
                (&["samesite", "firstpartyonly"][..], "samesite"),
                (&["source_scheme"][..], "source_scheme"),
                (&["source_port"][..], "source_port"),
                (&["source_type"][..], "source_type"),
                (&["has_cross_site_ancestor"][..], "has_cross_site_ancestor"),
            ] {
                if let Some(c) = first(s, "cookies", alts) {
                    q = q.c(&format!("cookies.\"{c}\""), alias);
                }
            }
            let mut q = q
                .t(
                    "creation_utc",
                    Enc::WebKit,
                    "cookie_created",
                    "Chromium cookie creation_utc",
                )
                .t(
                    "last_access_utc",
                    Enc::WebKit,
                    "cookie_last_accessed",
                    "Chromium cookie last_access_utc",
                )
                .t(
                    "expires_utc",
                    Enc::WebKit,
                    "cookie_expires",
                    "Chromium cookie expires_utc",
                );
            if col(s, "cookies", "last_update_utc") {
                q = q.t(
                    "last_update_utc",
                    Enc::WebKit,
                    "cookie_last_updated",
                    "Chromium cookie last_update_utc",
                );
            }
            vec![q.q]
        }
        Db::ChromiumAutofill => vec![
            Q::new("autofill_entry", "autofill", "autofill")
                .c("autofill.name", "name")
                .c("autofill.value", "value")
                .c("autofill.count", "count")
                .c("autofill.date_created", "date_created")
                .c("autofill.date_last_used", "date_last_used")
                .t(
                    "date_created",
                    Enc::UnixSeconds,
                    "autofill_created",
                    "Chromium autofill date_created",
                )
                .t(
                    "date_last_used",
                    Enc::UnixSeconds,
                    "autofill_last_used",
                    "Chromium autofill date_last_used",
                )
                .q,
        ],
        Db::ChromiumExtensionActivity => {
            // the columns of Chromium's own activitylog_uncompressed view,
            // joined here from its base tables
            let from = "activitylog_compressed \
                LEFT JOIN string_ids AS x1 ON x1.id = activitylog_compressed.extension_id_x \
                LEFT JOIN string_ids AS x2 ON x2.id = activitylog_compressed.api_name_x \
                LEFT JOIN string_ids AS x3 ON x3.id = activitylog_compressed.args_x \
                LEFT JOIN url_ids AS x4 ON x4.id = activitylog_compressed.page_url_x \
                LEFT JOIN string_ids AS x5 ON x5.id = activitylog_compressed.page_title_x \
                LEFT JOIN url_ids AS x6 ON x6.id = activitylog_compressed.arg_url_x \
                LEFT JOIN string_ids AS x7 ON x7.id = activitylog_compressed.other_x";
            vec![
                Q::new("extension_activity", "activitylog_compressed", from)
                    .c("activitylog_compressed.count", "count")
                    .c("x1.value", "extension_id")
                    .c("activitylog_compressed.time", "time")
                    .c("activitylog_compressed.action_type", "action_type")
                    .c("x2.value", "api_name")
                    .c("x3.value", "args")
                    .c("x4.value", "page_url")
                    .c("x5.value", "page_title")
                    .c("x6.value", "arg_url")
                    .c("x7.value", "other")
                    .t(
                        "time",
                        Enc::WebKit,
                        "extension_activity",
                        "Chromium extension activity time",
                    )
                    .q,
            ]
        }
        Db::FirefoxPlaces => firefox_places(s),
        Db::FirefoxCookies => {
            let expiry = if user_version >= 16 {
                Enc::UnixMillis
            } else {
                Enc::UnixSeconds
            };
            let mut q = Q::new("cookie", "moz_cookies", "moz_cookies")
                .opt(s, "moz_cookies", "id", "id")
                .opt(s, "moz_cookies", "baseDomain", "baseDomain")
                .opt(s, "moz_cookies", "originAttributes", "originAttributes")
                .c("moz_cookies.name", "name")
                .c("moz_cookies.value", "value")
                .c("moz_cookies.host", "host")
                .c("moz_cookies.path", "path")
                .c("moz_cookies.expiry", "expiry")
                .c("moz_cookies.lastAccessed", "lastAccessed")
                .c("moz_cookies.creationTime", "creationTime")
                .opt(s, "moz_cookies", "updateTime", "updateTime")
                .opt(s, "moz_cookies", "isSecure", "isSecure")
                .opt(s, "moz_cookies", "isHttpOnly", "isHttpOnly")
                .opt(s, "moz_cookies", "inBrowserElement", "inBrowserElement")
                .opt(s, "moz_cookies", "sameSite", "sameSite")
                .opt(s, "moz_cookies", "rawSameSite", "rawSameSite")
                .opt(s, "moz_cookies", "schemeMap", "schemeMap")
                .opt(
                    s,
                    "moz_cookies",
                    "isPartitionedAttributeSet",
                    "isPartitionedAttributeSet",
                )
                .t(
                    "creationTime",
                    Enc::UnixMicros,
                    "cookie_created",
                    "Firefox cookie creationTime",
                )
                .t(
                    "lastAccessed",
                    Enc::UnixMicros,
                    "cookie_last_accessed",
                    "Firefox cookie lastAccessed",
                )
                .t(
                    "expiry",
                    expiry,
                    "cookie_expires",
                    if expiry == Enc::UnixMillis {
                        "Firefox cookie expiry (milliseconds, cookies schema 16 and later)"
                    } else {
                        "Firefox cookie expiry (seconds, cookies schema before 16)"
                    },
                );
            if col(s, "moz_cookies", "updateTime") {
                q = q.t(
                    "updateTime",
                    Enc::UnixMicros,
                    "cookie_last_updated",
                    "Firefox cookie updateTime",
                );
            }
            vec![q.q]
        }
        Db::FirefoxDownloads => {
            let mut q = Q::new("download", "moz_downloads", "moz_downloads");
            for c in [
                "id",
                "name",
                "source",
                "target",
                "tempPath",
                "startTime",
                "endTime",
                "state",
                "referrer",
                "entityID",
                "currBytes",
                "maxBytes",
                "mimeType",
                "preferredApplication",
                "preferredAction",
                "autoResume",
            ] {
                q = q.opt(s, "moz_downloads", c, leak(c));
            }
            vec![
                q.t(
                    "startTime",
                    Enc::UnixMicros,
                    "download_started",
                    "Firefox downloads.sqlite startTime",
                )
                .t(
                    "endTime",
                    Enc::UnixMicros,
                    "download_finished",
                    "Firefox downloads.sqlite endTime",
                )
                .q,
            ]
        }
    }
}

/// Column names of fixed lists, as `&'static str` (they are literals).
fn leak(s: &'static str) -> &'static str {
    s
}

fn chromium_history(s: &Schema) -> Vec<Query> {
    let mut out = Vec::new();
    let mut v = Q::new(
        "visit",
        "visits",
        "visits LEFT JOIN urls ON urls.id = visits.url",
    )
    .c("visits.id", "visit_id")
    .c("visits.url", "url_id")
    .c("urls.url", "url")
    .c("urls.title", "title")
    .c("visits.visit_time", "visit_time")
    .c("visits.from_visit", "from_visit")
    .c(
        "(SELECT u2.url FROM visits AS v2 JOIN urls AS u2 ON u2.id = v2.url WHERE v2.id = visits.from_visit)",
        "from_url",
    )
    .c(
        "(SELECT u2.title FROM visits AS v2 JOIN urls AS u2 ON u2.id = v2.url WHERE v2.id = visits.from_visit)",
        "from_title",
    )
    .c("visits.transition", "transition")
    .c("urls.visit_count", "visit_count")
    .c("urls.typed_count", "typed_count")
    .c("urls.hidden", "hidden")
    .c("urls.last_visit_time", "url_last_visit_time");
    for (c, a) in [
        ("visit_duration", "visit_duration"),
        ("opener_visit", "opener_visit"),
        (
            "incremented_omnibox_typed_score",
            "incremented_omnibox_typed_score",
        ),
        ("external_referrer_url", "external_referrer_url"),
        ("app_id", "app_id"),
        ("originator_cache_guid", "originator_cache_guid"),
        ("is_known_to_sync", "is_known_to_sync"),
    ] {
        v = v.opt(s, "visits", c, a);
    }
    if has(s, "visit_source", &["id", "source"]) {
        v = v.c(
            "(SELECT visit_source.source FROM visit_source WHERE visit_source.id = visits.id)",
            "visit_source",
        );
    }
    if has(s, "keyword_search_terms", &["url_id", "term"]) {
        v = v.c(
            "(SELECT json_group_array(k.term ORDER BY k.rowid) FROM keyword_search_terms AS k WHERE k.url_id = visits.url)",
            "search_terms",
        );
    }
    out.push(
        v.t(
            "visit_time",
            Enc::WebKit,
            "page_visited",
            "Chromium visits.visit_time",
        )
        .q,
    );
    if col(s, "downloads", "target_path") {
        let mut d = Q::new("download", "downloads", "downloads").c("downloads.id", "id");
        for c in [
            "guid",
            "current_path",
            "target_path",
            "start_time",
            "end_time",
            "last_access_time",
            "received_bytes",
            "total_bytes",
            "state",
            "danger_type",
            "interrupt_reason",
            "opened",
            "transient",
            "referrer",
            "site_url",
            "tab_url",
            "tab_referrer_url",
            "http_method",
            "by_ext_id",
            "by_ext_name",
            "by_web_app_id",
            "etag",
            "last_modified",
            "mime_type",
            "original_mime_type",
        ] {
            d = d.opt(s, "downloads", c, leak(c));
        }
        if col(s, "downloads", "hash") {
            d = d.c("downloads.hash", "hash").hex("hash");
        }
        if has(s, "downloads_url_chains", &["id", "chain_index", "url"]) {
            d = d.c(
                "(SELECT json_group_array(c.url ORDER BY c.chain_index) FROM downloads_url_chains AS c WHERE c.id = downloads.id)",
                "url_chain",
            );
        }
        d = d.t(
            "start_time",
            Enc::WebKit,
            "download_started",
            "Chromium downloads.start_time",
        );
        if col(s, "downloads", "end_time") {
            d = d.t(
                "end_time",
                Enc::WebKit,
                "download_finished",
                "Chromium downloads.end_time",
            );
        }
        if col(s, "downloads", "last_access_time") {
            d = d.t(
                "last_access_time",
                Enc::WebKit,
                "download_last_accessed",
                "Chromium downloads.last_access_time",
            );
        }
        out.push(d.q);
    } else if has(s, "downloads", &["id", "full_path", "url", "start_time"]) {
        // before the version 27 schema: time_t seconds (download_database.cc
        // MigrateDownloadsReasonPathsAndDangerType converts them)
        let mut d = Q::new("download", "downloads", "downloads").c("downloads.id", "id");
        for c in [
            "full_path",
            "url",
            "start_time",
            "end_time",
            "received_bytes",
            "total_bytes",
            "state",
            "opened",
        ] {
            d = d.opt(s, "downloads", c, leak(c));
        }
        d = d.t(
            "start_time",
            Enc::UnixSeconds,
            "download_started",
            "Chromium downloads.start_time (time_t, schema before 27)",
        );
        if col(s, "downloads", "end_time") {
            d = d.t(
                "end_time",
                Enc::UnixSeconds,
                "download_finished",
                "Chromium downloads.end_time (time_t, schema before 27)",
            );
        }
        out.push(d.q);
    }
    out
}

fn firefox_places(s: &Schema) -> Vec<Query> {
    let mut out = Vec::new();
    let mut v = Q::new(
        "visit",
        "moz_historyvisits",
        "moz_historyvisits LEFT JOIN moz_places ON moz_places.id = moz_historyvisits.place_id",
    )
    .c("moz_historyvisits.id", "visit_id")
    .c("moz_historyvisits.place_id", "place_id")
    .c("moz_places.url", "url")
    .c("moz_places.title", "title")
    .c("moz_places.rev_host", "rev_host")
    .c("moz_historyvisits.visit_date", "visit_date")
    .c("moz_historyvisits.visit_type", "visit_type")
    .c("moz_historyvisits.from_visit", "from_visit")
    .c(
        "(SELECT p2.url FROM moz_historyvisits AS h2 JOIN moz_places AS p2 ON p2.id = h2.place_id WHERE h2.id = moz_historyvisits.from_visit)",
        "from_url",
    )
    .c("moz_places.visit_count", "visit_count")
    .c("moz_places.typed", "typed")
    .c("moz_places.hidden", "hidden")
    .opt(s, "moz_places", "frecency", "frecency")
    .opt(s, "moz_places", "last_visit_date", "last_visit_date")
    .opt(s, "moz_places", "description", "description")
    .opt(s, "moz_historyvisits", "session", "session")
    .opt(s, "moz_historyvisits", "source", "source")
    .opt(s, "moz_historyvisits", "triggeringPlaceId", "triggeringPlaceId");
    v = v.t(
        "visit_date",
        Enc::UnixMicros,
        "page_visited",
        "Firefox moz_historyvisits.visit_date",
    );
    out.push(v.q);

    if has(
        s,
        "moz_bookmarks",
        &[
            "id",
            "type",
            "fk",
            "parent",
            "title",
            "dateAdded",
            "lastModified",
        ],
    ) {
        let b = Q::new(
            "bookmark",
            "moz_bookmarks",
            "moz_bookmarks LEFT JOIN moz_places ON moz_places.id = moz_bookmarks.fk",
        )
        .c("moz_bookmarks.id", "id")
        .c("moz_bookmarks.type", "type")
        .c("moz_bookmarks.fk", "fk")
        .c("moz_bookmarks.parent", "parent")
        .c(
            "(SELECT p.title FROM moz_bookmarks AS p WHERE p.id = moz_bookmarks.parent)",
            "parent_title",
        )
        .opt(s, "moz_bookmarks", "position", "position")
        .c("moz_bookmarks.title", "title")
        .c("moz_places.url", "url")
        .c("moz_places.title", "places_title")
        .c("moz_places.visit_count", "visit_count")
        .opt(s, "moz_bookmarks", "guid", "guid")
        .c("moz_bookmarks.dateAdded", "dateAdded")
        .c("moz_bookmarks.lastModified", "lastModified")
        .t(
            "dateAdded",
            Enc::UnixMicros,
            "bookmark_added",
            "Firefox moz_bookmarks.dateAdded",
        )
        .t(
            "lastModified",
            Enc::UnixMicros,
            "bookmark_modified",
            "Firefox moz_bookmarks.lastModified",
        );
        out.push(b.q);
    }
    if has(s, "moz_bookmarks_deleted", &["guid", "dateRemoved"]) {
        // A tombstone: Firefox writes one only for a bookmark Sync had
        // already uploaded, and deletes it once the removal is uploaded
        // (nsPlacesTables.h, comment on CREATE_MOZ_BOOKMARKS_DELETED). The
        // title and URL went with the moz_bookmarks row; the GUID is left.
        let d = Q::new(
            "bookmark_deleted",
            "moz_bookmarks_deleted",
            "moz_bookmarks_deleted",
        )
        .c("moz_bookmarks_deleted.guid", "guid")
        .c("moz_bookmarks_deleted.dateRemoved", "dateRemoved")
        .t(
            "dateRemoved",
            Enc::UnixMicros,
            "bookmark_removed",
            "Firefox moz_bookmarks_deleted.dateRemoved",
        );
        out.push(d.q);
    }
    if has(
        s,
        "moz_items_annos",
        &[
            "id",
            "item_id",
            "anno_attribute_id",
            "content",
            "dateAdded",
            "lastModified",
        ],
    ) && has(s, "moz_anno_attributes", &["id", "name"])
        && has(s, "moz_bookmarks", &["id", "fk", "title"])
    {
        let a = Q::new(
            "bookmark_annotation",
            "moz_items_annos",
            "moz_items_annos LEFT JOIN moz_anno_attributes ON moz_anno_attributes.id = moz_items_annos.anno_attribute_id",
        )
        .c("moz_items_annos.id", "id")
        .c("moz_items_annos.item_id", "item_id")
        .c("moz_anno_attributes.name", "name")
        .c("moz_items_annos.content", "content")
        .c(
            "(SELECT b.title FROM moz_bookmarks AS b WHERE b.id = moz_items_annos.item_id)",
            "bookmark_title",
        )
        .c(
            "(SELECT p.url FROM moz_bookmarks AS b JOIN moz_places AS p ON p.id = b.fk WHERE b.id = moz_items_annos.item_id)",
            "url",
        )
        .c("moz_items_annos.dateAdded", "dateAdded")
        .c("moz_items_annos.lastModified", "lastModified")
        .t("dateAdded", Enc::UnixMicros, "bookmark_annotation_added", "Firefox moz_items_annos.dateAdded")
        .t(
            "lastModified",
            Enc::UnixMicros,
            "bookmark_annotation_modified",
            "Firefox moz_items_annos.lastModified",
        );
        out.push(a.q);
    }
    if has(
        s,
        "moz_annos",
        &[
            "id",
            "place_id",
            "anno_attribute_id",
            "content",
            "dateAdded",
            "lastModified",
        ],
    ) && has(s, "moz_anno_attributes", &["id", "name"])
    {
        // Firefox 26 and later: a download is a page annotation
        // `downloads/destinationFileURI` (written when the download starts,
        // DownloadHistory.sys.mjs addDownload) and `downloads/metaData` (JSON
        // with state, endTime in milliseconds, fileSize; written when it stops)
        let meta = "(SELECT m.content FROM moz_annos AS m JOIN moz_anno_attributes AS ma ON ma.id = m.anno_attribute_id \
                    WHERE ma.name = 'downloads/metaData' AND m.place_id = moz_annos.place_id)";
        let d = Q::new(
            "download",
            "moz_annos",
            "moz_annos JOIN moz_anno_attributes ON moz_anno_attributes.id = moz_annos.anno_attribute_id \
             AND moz_anno_attributes.name = 'downloads/destinationFileURI' \
             LEFT JOIN moz_places ON moz_places.id = moz_annos.place_id",
        )
        .c("moz_annos.id", "id")
        .c("moz_annos.place_id", "place_id")
        .c("moz_places.url", "url")
        .c("moz_places.title", "title")
        .c("moz_annos.content", "destination_uri")
        .c("moz_annos.dateAdded", "dateAdded")
        .c("moz_annos.lastModified", "lastModified")
        .c(meta, "metadata")
        .c(
            &format!("CASE WHEN json_valid({meta}) THEN json_extract({meta}, '$.endTime') END"),
            "metadata_end_time",
        )
        .t("dateAdded", Enc::UnixMicros, "download_started", "Firefox downloads/destinationFileURI annotation dateAdded")
        .t(
            "metadata_end_time",
            Enc::UnixMillis,
            "download_finished",
            "Firefox downloads/metaData endTime",
        );
        out.push(d.q);
    }
    out
}

/// How a record was found, when a WAL or hot journal was beside the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum View {
    /// No sidecar was applied: the database file alone.
    File,
    /// Identical in the file alone and with the WAL applied.
    FileAndWal,
    /// Only with the WAL applied (added or changed by a committed WAL
    /// transaction).
    Wal,
    /// In the file alone, but deleted or changed by a committed WAL
    /// transaction.
    FileSupersededByWal,
    /// Identical in the file alone and after the hot journal is rolled back.
    FileAndJournal,
    /// Only after the hot journal is rolled back (the file alone holds an
    /// uncommitted change to it).
    JournalRollback,
    /// In the file alone, but written by a transaction that never committed
    /// (rolling back the hot journal removes or restores it).
    FileUncommitted,
}

impl View {
    pub fn name(self) -> &'static str {
        match self {
            View::File => "file",
            View::FileAndWal => "file_and_wal",
            View::Wal => "wal",
            View::FileSupersededByWal => "file_superseded_by_wal",
            View::FileAndJournal => "file_and_journal",
            View::JournalRollback => "journal_rollback",
            View::FileUncommitted => "file_uncommitted",
        }
    }
}

/// Per-file statistics for a browser database (manifest `details.sqlite`).
#[derive(Debug, Clone, Default, Serialize)]
pub struct DbStats {
    pub database: String,
    pub user_version: i64,
    pub page_size: i64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub chromium_meta_version: Option<String>,
    /// Records read per record type and view.
    pub records: BTreeMap<String, BTreeMap<&'static str, u64>>,
    /// The sidecar applied, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sidecar: Option<Value>,
    /// Browser, user and profile read from the file's path ([`path_hint`]);
    /// null when the path matches no known layout.
    pub profile: Value,
}

fn json_of(v: &SqlValue, hex: bool) -> Value {
    match v {
        SqlValue::Null => Value::Null,
        SqlValue::Integer(i) => json!(i),
        SqlValue::Real(f) => serde_json::Number::from_f64(*f).map_or(Value::Null, Value::Number),
        SqlValue::Text(t) => Value::String(t.clone()),
        SqlValue::Blob(b) => {
            if hex {
                Value::String(b.iter().map(|x| format!("{x:02x}")).collect())
            } else {
                json!({ "blob_bytes": b.len() })
            }
        }
    }
}

fn time_of(v: &SqlValue, enc: Enc, field: &'static str) -> TimeField {
    if enc == Enc::SqliteUtcText {
        return match v {
            SqlValue::Null => TimeField::missing("NULL", field),
            SqlValue::Text(t) if t.is_empty() => TimeField::missing("empty text: unset", field),
            SqlValue::Text(t) => match windows::sqlite_text_ticks(t) {
                Some(ticks) if ticks > 0 => {
                    let mut f = TimeField::from_ticks(ticks, field);
                    f.raw = Some(t.clone());
                    f
                }
                _ => {
                    let mut f = TimeField::from_ticks(0, field);
                    f.raw = Some(t.clone());
                    f.reason = Some(format!("not a date and time ({})", enc.name()));
                    f
                }
            },
            other => {
                let mut f = TimeField::from_ticks(0, field);
                f.raw = Some(match other {
                    SqlValue::Integer(i) => i.to_string(),
                    SqlValue::Real(x) => x.to_string(),
                    SqlValue::Blob(b) => format!("blob of {} bytes", b.len()),
                    _ => String::new(),
                });
                f.reason = Some(format!("not text ({})", enc.name()));
                f
            }
        };
    }
    match v {
        SqlValue::Null => TimeField::missing("NULL", field),
        SqlValue::Integer(0) => TimeField::missing(&format!("0 ({}): unset", enc.name()), field),
        SqlValue::Integer(i) => match enc.ticks(*i) {
            Some(t) if t > 0 => {
                let mut f = TimeField::from_ticks(t, field);
                if f.status == crate::timefmt::TimeStatus::Invalid {
                    f.raw = Some(i.to_string());
                    f.reason = Some(format!(
                        "{i} ({}) is out of the supported range",
                        enc.name()
                    ));
                }
                f
            }
            _ => {
                let mut f = TimeField::from_ticks(0, field);
                f.raw = Some(i.to_string());
                f.reason = Some(format!(
                    "{i} ({}) is before 1601 or out of range",
                    enc.name()
                ));
                f
            }
        },
        other => {
            let mut f = TimeField::from_ticks(0, field);
            f.raw = Some(match other {
                SqlValue::Real(x) => x.to_string(),
                SqlValue::Text(t) => t.clone(),
                SqlValue::Blob(b) => format!("blob of {} bytes", b.len()),
                _ => String::new(),
            });
            f.reason = Some(format!("not an integer ({})", enc.name()));
            f
        }
    }
}

/// Names for the enumerated values a record carries, from the browsers'
/// own sources (docs/browser.md).
fn enrich(db: Db, record: &str, body: &mut Map<String, Value>) {
    let int = |b: &Map<String, Value>, k: &str| b.get(k).and_then(Value::as_i64);
    match (db, record) {
        (Db::WindowsTimeline | Db::PushNotifications, _) => windows::enrich(db, record, body),
        (Db::ChromiumHistory, "visit") => {
            if let Some(t) = int(body, "transition") {
                let core = (t & 0xff) as u8;
                body.insert("transition_core".into(), json!(core));
                body.insert(
                    "transition_core_name".into(),
                    json!(CHROMIUM_TRANSITIONS.get(core as usize).copied()),
                );
                let q: Vec<&str> = CHROMIUM_QUALIFIERS
                    .iter()
                    .filter(|(bit, _)| (t as u32) & bit != 0)
                    .map(|(_, n)| *n)
                    .collect();
                body.insert("transition_qualifiers".into(), json!(q));
            }
            if let Some(v) = int(body, "visit_source") {
                body.insert(
                    "visit_source_name".into(),
                    json!(usize::try_from(v)
                        .ok()
                        .and_then(|i| CHROMIUM_VISIT_SOURCES.get(i).copied())),
                );
            }
            if let Some(Value::String(t)) = body.get("search_terms") {
                if let Ok(a) = serde_json::from_str::<Value>(t) {
                    body.insert("search_terms".into(), a);
                }
            }
        }
        (Db::ChromiumHistory, "download") => {
            if let Some(Value::String(t)) = body.get("url_chain") {
                if let Ok(a) = serde_json::from_str::<Value>(t) {
                    body.insert("url_chain".into(), a);
                }
            }
            if body.contains_key("target_path") {
                if let Some(v) = int(body, "state") {
                    body.insert(
                        "state_name".into(),
                        json!(usize::try_from(v)
                            .ok()
                            .and_then(|i| CHROMIUM_DOWNLOAD_STATES.get(i).copied())),
                    );
                }
                if let Some(v) = int(body, "danger_type") {
                    body.insert(
                        "danger_type_name".into(),
                        json!(usize::try_from(v)
                            .ok()
                            .and_then(|i| CHROMIUM_DANGER_TYPES.get(i).copied())),
                    );
                }
                if let Some(v) = int(body, "interrupt_reason") {
                    body.insert(
                        "interrupt_reason_name".into(),
                        json!(if v == 0 {
                            Some("NONE")
                        } else {
                            CHROMIUM_INTERRUPT_REASONS
                                .iter()
                                .find(|(n, _)| i64::from(*n) == v)
                                .map(|(_, s)| *s)
                        }),
                    );
                }
            }
        }
        (Db::FirefoxPlaces, "visit") => {
            if let Some(v) = int(body, "visit_type") {
                body.insert(
                    "visit_type_name".into(),
                    json!(usize::try_from(v)
                        .ok()
                        .and_then(|i| FIREFOX_TRANSITIONS.get(i).copied())
                        .filter(|s| !s.is_empty())),
                );
            }
            if let Some(Value::String(r)) = body.get("rev_host") {
                body.insert("host".into(), json!(reverse_host(r)));
            }
        }
        (Db::FirefoxPlaces, "bookmark") => {
            if let Some(v) = int(body, "type") {
                body.insert(
                    "type_name".into(),
                    json!(match v {
                        1 => Some("bookmark"),
                        2 => Some("folder"),
                        3 => Some("separator"),
                        _ => None,
                    }),
                );
            }
        }
        (Db::FirefoxPlaces, "download") => {
            if let Some(Value::String(m)) = body.get("metadata") {
                if let Ok(Value::Object(o)) = serde_json::from_str::<Value>(m) {
                    if let Some(st) = o.get("state").and_then(Value::as_i64) {
                        body.insert(
                            "metadata_state_name".into(),
                            json!(FIREFOX_DOWNLOAD_META_STATES
                                .iter()
                                .find(|(n, _)| *n == st)
                                .map(|(_, s)| *s)),
                        );
                    }
                    body.insert("metadata".into(), Value::Object(o));
                }
            }
        }
        _ => {}
    }
}

/// `moc.elgoog.www.` to `www.google.com` (Firefox stores the host reversed,
/// with a trailing dot).
pub fn reverse_host(r: &str) -> String {
    let s: String = r.chars().rev().collect();
    s.strip_prefix('.').map(str::to_string).unwrap_or(s)
}

/// `ui/base/page_transition_types.h`, PAGE_TRANSITION_LINK (0) to
/// PAGE_TRANSITION_KEYWORD_GENERATED (10).
pub const CHROMIUM_TRANSITIONS: [&str; 11] = [
    "LINK",
    "TYPED",
    "AUTO_BOOKMARK",
    "AUTO_SUBFRAME",
    "MANUAL_SUBFRAME",
    "GENERATED",
    "AUTO_TOPLEVEL",
    "FORM_SUBMIT",
    "RELOAD",
    "KEYWORD",
    "KEYWORD_GENERATED",
];
/// `ui/base/page_transition_types.h` qualifier bits.
pub const CHROMIUM_QUALIFIERS: [(u32, &str); 8] = [
    (0x0080_0000, "BLOCKED"),
    (0x0100_0000, "FORWARD_BACK"),
    (0x0200_0000, "FROM_ADDRESS_BAR"),
    (0x0400_0000, "HOME_PAGE"),
    (0x0800_0000, "FROM_API"),
    (0x1000_0000, "CHAIN_START"),
    (0x2000_0000, "CHAIN_END"),
    (0x4000_0000, "CLIENT_REDIRECT"),
];
/// `components/history/core/browser/history_types.h` VisitSource.
pub const CHROMIUM_VISIT_SOURCES: [&str; 8] = [
    "SYNCED",
    "BROWSED",
    "EXTENSION",
    "FIREFOX_IMPORTED",
    "IE_IMPORTED",
    "SAFARI_IMPORTED",
    "ACTOR",
    "OS_MIGRATION_IMPORTED",
];
/// `components/history/core/browser/download_constants.h` DownloadState.
pub const CHROMIUM_DOWNLOAD_STATES: [&str; 5] = [
    "IN_PROGRESS",
    "COMPLETE",
    "CANCELLED",
    "BUG_140687",
    "INTERRUPTED",
];
/// `components/history/core/browser/download_constants.h` DownloadDangerType.
pub const CHROMIUM_DANGER_TYPES: [&str; 26] = [
    "NOT_DANGEROUS",
    "DANGEROUS_FILE",
    "DANGEROUS_URL",
    "DANGEROUS_CONTENT",
    "MAYBE_DANGEROUS_CONTENT",
    "UNCOMMON_CONTENT",
    "USER_VALIDATED",
    "DANGEROUS_HOST",
    "POTENTIALLY_UNWANTED",
    "ALLOWLISTED_BY_POLICY",
    "ASYNC_SCANNING",
    "BLOCKED_PASSWORD_PROTECTED",
    "BLOCKED_TOO_LARGE",
    "SENSITIVE_CONTENT_WARNING",
    "SENSITIVE_CONTENT_BLOCK",
    "DEEP_SCANNED_SAFE",
    "DEEP_SCANNED_OPENED_DANGEROUS",
    "PROMPT_FOR_SCANNING",
    "BLOCKED_UNSUPPORTED_FILETYPE",
    "DANGEROUS_ACCOUNT_COMPROMISE",
    "DEEP_SCANNED_FAILED",
    "PROMPT_FOR_LOCAL_PASSWORD_SCANNING",
    "ASYNC_LOCAL_PASSWORD_SCANNING",
    "BLOCKED_SCAN_FAILED",
    "FORCED_SAVE_TO_GDRIVE",
    "FORCED_SAVE_TO_ONEDRIVE",
];
/// `components/download/public/common/download_interrupt_reason_values.h`.
pub const CHROMIUM_INTERRUPT_REASONS: [(u8, &str); 31] = [
    (1, "FILE_FAILED"),
    (2, "FILE_ACCESS_DENIED"),
    (3, "FILE_NO_SPACE"),
    (5, "FILE_NAME_TOO_LONG"),
    (6, "FILE_TOO_LARGE"),
    (7, "FILE_VIRUS_INFECTED"),
    (10, "FILE_TRANSIENT_ERROR"),
    (11, "FILE_BLOCKED"),
    (12, "FILE_SECURITY_CHECK_FAILED"),
    (13, "FILE_TOO_SHORT"),
    (14, "FILE_HASH_MISMATCH"),
    (15, "FILE_SAME_AS_SOURCE"),
    (20, "NETWORK_FAILED"),
    (21, "NETWORK_TIMEOUT"),
    (22, "NETWORK_DISCONNECTED"),
    (23, "NETWORK_SERVER_DOWN"),
    (24, "NETWORK_INVALID_REQUEST"),
    (30, "SERVER_FAILED"),
    (31, "SERVER_NO_RANGE"),
    (32, "SERVER_PRECONDITION (obsolete)"),
    (33, "SERVER_BAD_CONTENT"),
    (34, "SERVER_UNAUTHORIZED"),
    (35, "SERVER_CERT_PROBLEM"),
    (36, "SERVER_FORBIDDEN"),
    (37, "SERVER_UNREACHABLE"),
    (38, "SERVER_CONTENT_LENGTH_MISMATCH"),
    (39, "SERVER_CROSS_ORIGIN_REDIRECT"),
    (40, "USER_CANCELED"),
    (41, "USER_SHUTDOWN"),
    (50, "CRASH"),
    (51, "LOCAL_DOWNLOAD_BLOCKED"),
];
/// `toolkit/components/places/nsINavHistoryService.idl` TRANSITION_* (1 to 9).
pub const FIREFOX_TRANSITIONS: [&str; 10] = [
    "",
    "LINK",
    "TYPED",
    "BOOKMARK",
    "EMBED",
    "REDIRECT_PERMANENT",
    "REDIRECT_TEMPORARY",
    "DOWNLOAD",
    "FRAMED_LINK",
    "RELOAD",
];
/// `toolkit/components/downloads/DownloadHistory.sys.mjs` METADATA_STATE_*.
pub const FIREFOX_DOWNLOAD_META_STATES: [(i64, &str); 7] = [
    (1, "FINISHED"),
    (2, "FAILED"),
    (3, "CANCELED"),
    (4, "PAUSED"),
    (6, "BLOCKED_PARENTAL"),
    (8, "DIRTY"),
    (9, "BLOCKED_CONTENT_ANALYSIS"),
];

/// Read every query from one view (no sidecar), or from both views with
/// the rows compared, and write the events.
pub fn read_records<S: Sink>(
    db: Db,
    qs: &[Query],
    file: &Connection,
    current: Option<(&Connection, bool, bool)>,
    em: &mut Emitter<'_, S>,
    stats: &mut DbStats,
) -> io::Result<()> {
    for q in qs {
        let all = q.all_sql();
        let one = q.one_sql();
        match current {
            None => {
                let r = sqlite::for_each_row(file, &all, &mut |row| {
                    emit_row(db, q, &row, View::File, false, em, stats)
                })?;
                if let Err(e) = r {
                    query_error(em, q, "file", &e)?;
                }
            }
            Some((cur, is_wal, false)) => {
                // the file alone holds none of these tables (its whole
                // schema is in the WAL or journal): every row is the
                // current state's only
                let only = if is_wal {
                    View::Wal
                } else {
                    View::JournalRollback
                };
                let r = sqlite::for_each_row(cur, &all, &mut |row| {
                    emit_row(db, q, &row, only, false, em, stats)
                })?;
                if let Err(e) = r {
                    query_error(em, q, "current state", &e)?;
                }
            }
            Some((cur, is_wal, true)) => {
                let (same, only, gone) = if is_wal {
                    (View::FileAndWal, View::Wal, View::FileSupersededByWal)
                } else {
                    (
                        View::FileAndJournal,
                        View::JournalRollback,
                        View::FileUncommitted,
                    )
                };
                // what the browser would read now
                let mut lookup_err: Option<String> = None;
                let (mut in_file, mut in_cur) = match (file.prepare(&one), cur.prepare(&one)) {
                    (Ok(a), Ok(b)) => (a, b),
                    (Err(e), _) | (_, Err(e)) => {
                        query_error(em, q, "file", &e.to_string())?;
                        continue;
                    }
                };
                let r = sqlite::for_each_row(cur, &all, &mut |row| {
                    let rowid = match &row[0] {
                        SqlValue::Integer(i) => *i,
                        _ => 0,
                    };
                    match sqlite::one_row(&mut in_file, rowid) {
                        Ok(Some(old)) if old == row => {
                            emit_row(db, q, &row, same, false, em, stats)
                        }
                        Ok(Some(_)) => emit_row(db, q, &row, only, true, em, stats),
                        Ok(None) => emit_row(db, q, &row, only, false, em, stats),
                        Err(e) => {
                            lookup_err.get_or_insert(e);
                            emit_row(db, q, &row, only, false, em, stats)
                        }
                    }
                })?;
                if let Err(e) = r {
                    query_error(
                        em,
                        q,
                        if is_wal {
                            "file with the WAL applied"
                        } else {
                            "file with the journal rolled back"
                        },
                        &e,
                    )?;
                }
                // what the file alone holds that the browser no longer would
                let r = sqlite::for_each_row(file, &all, &mut |row| {
                    let rowid = match &row[0] {
                        SqlValue::Integer(i) => *i,
                        _ => 0,
                    };
                    match sqlite::one_row(&mut in_cur, rowid) {
                        Ok(Some(new)) if new == row => Ok(()),
                        Ok(Some(_)) => emit_row(db, q, &row, gone, true, em, stats),
                        Ok(None) => emit_row(db, q, &row, gone, false, em, stats),
                        Err(e) => {
                            lookup_err.get_or_insert(e);
                            Ok(())
                        }
                    }
                })?;
                if let Err(e) = r {
                    query_error(em, q, "file alone", &e)?;
                }
                if let Some(e) = lookup_err {
                    query_error(em, q, "row lookup between the two views", &e)?;
                }
            }
        }
    }
    Ok(())
}

fn query_error<S: Sink>(em: &mut Emitter<'_, S>, q: &Query, view: &str, e: &str) -> io::Result<()> {
    em.error(
        Severity::Error,
        "decode",
        "sqlite.query_failed",
        format!(
            "reading {} records ({}) from the {view} stopped: {e}; the records before the failure are on the timeline",
            q.record, q.table
        ),
        None,
    )
}

fn emit_row<S: Sink>(
    db: Db,
    q: &Query,
    row: &[SqlValue],
    view: View,
    changed: bool,
    em: &mut Emitter<'_, S>,
    stats: &mut DbStats,
) -> io::Result<()> {
    *stats
        .records
        .entry(q.record.to_string())
        .or_default()
        .entry(view.name())
        .or_default() += 1;
    em.stats.records += 1;
    let rowid = match &row[0] {
        SqlValue::Integer(i) => json!(i),
        other => json_of(other, false),
    };
    let mut body = Map::new();
    body.insert("record".into(), json!(q.record));
    let mut by_alias: BTreeMap<&str, &SqlValue> = BTreeMap::new();
    for ((_, alias), v) in q.cols.iter().zip(&row[1..]) {
        by_alias.insert(alias.as_str(), v);
        if q.utf8.contains(alias) {
            match v {
                SqlValue::Blob(b) => match std::str::from_utf8(b) {
                    Ok(t) => {
                        body.insert(alias.clone(), Value::String(t.to_string()));
                    }
                    Err(_) => {
                        body.insert(alias.clone(), json_of(v, true));
                        body.insert(format!("{alias}_not_utf8"), json!(true));
                    }
                },
                other => {
                    body.insert(alias.clone(), json_of(other, true));
                }
            }
            continue;
        }
        body.insert(alias.clone(), json_of(v, q.hex.contains(alias)));
    }
    enrich(db, q.record, &mut body);
    if !stats.profile.is_null() {
        body.insert("profile".into(), stats.profile.clone());
    }
    body.insert("sqlite_view".into(), json!(view.name()));
    if changed {
        body.insert("changed_between_views".into(), json!(true));
    }
    let mut loc = Map::new();
    loc.insert("table".into(), json!(q.table));
    loc.insert("rowid".into(), rowid);
    loc.insert("view".into(), json!(view.name()));
    let times: Vec<(TimeField, &'static str)> = q
        .times
        .iter()
        .map(|t| {
            let v = by_alias.get(t.alias).copied().unwrap_or(&SqlValue::Null);
            (time_of(v, t.enc, t.field), t.kind)
        })
        .collect();
    let any = times
        .iter()
        .any(|(t, _)| t.status != crate::timefmt::TimeStatus::Missing);
    let mut emitted = false;
    for (t, kind) in &times {
        if t.status == crate::timefmt::TimeStatus::Missing {
            continue;
        }
        let mut b = body.clone();
        b.insert("kind".into(), json!(kind));
        em.event(t.clone(), loc.clone(), kind, Value::Object(b), Vec::new())?;
        emitted = true;
    }
    if !any && !emitted {
        if let Some((t, kind)) = times.into_iter().next() {
            let mut b = body;
            b.insert("kind".into(), json!(kind));
            em.event(
                t,
                loc,
                kind,
                Value::Object(b),
                vec!["the record has no time set".into()],
            )?;
        }
    }
    Ok(())
}

/// Reads `PRAGMA user_version`, the page size and, for Chromium, the
/// `meta` table's `version`.
pub fn header_facts(c: &Connection, s: &Schema) -> (i64, i64, Option<String>) {
    let uv = c
        .query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0);
    let ps = c
        .query_row("PRAGMA page_size", [], |r| r.get::<_, i64>(0))
        .unwrap_or(0);
    let meta = if has(s, "meta", &["key", "value"]) {
        c.query_row("SELECT value FROM meta WHERE key = 'version'", [], |r| {
            r.get::<_, SqlValue>(0)
        })
        .ok()
        .map(|v| match v {
            SqlValue::Integer(i) => i.to_string(),
            SqlValue::Text(t) => t,
            other => format!("{other:?}"),
        })
    } else {
        None
    };
    (uv, ps, meta)
}

/// Browser, user and profile named by the path, when it follows the
/// collector's layout (`06_Browser/<user>/<browser>/<profile>/...`) or the
/// browsers' own (`.../Google/Chrome/User Data/<profile>/...`,
/// `.../Mozilla/Firefox/Profiles/<profile>/...`). Only a hint: the database
/// itself does not say which browser wrote it.
pub fn path_hint(rel: &str) -> Value {
    let parts: Vec<&str> = rel.split('/').collect();
    let lower: Vec<String> = parts.iter().map(|p| p.to_lowercase()).collect();
    const KNOWN: [&str; 8] = [
        "Chrome", "Edge", "Brave", "Vivaldi", "Chromium", "Opera", "OperaGX", "Firefox",
    ];
    if let Some(i) = lower.iter().position(|p| p == "06_browser") {
        if parts.len() > i + 4 {
            if let Some(b) = KNOWN.iter().find(|k| k.eq_ignore_ascii_case(parts[i + 2])) {
                return json!({"browser": b, "user": parts[i + 1], "profile": parts[i + 3], "from": "collector layout"});
            }
        }
    }
    let pairs: [(&[&str], &str); 7] = [
        (&["google", "chrome", "user data"], "Chrome"),
        (&["microsoft", "edge", "user data"], "Edge"),
        (&["bravesoftware", "brave-browser", "user data"], "Brave"),
        (&["vivaldi", "user data"], "Vivaldi"),
        (&["chromium", "user data"], "Chromium"),
        (&["mozilla", "firefox", "profiles"], "Firefox"),
        (&["opera software"], "Opera"),
    ];
    for (seq, b) in pairs {
        if let Some(i) = lower
            .windows(seq.len())
            .position(|w| w.iter().zip(seq).all(|(a, b)| a == b))
        {
            let p = i + seq.len();
            let profile = if b == "Opera" {
                parts.get(p).copied()
            } else {
                parts.get(p).copied().filter(|_| parts.len() > p + 1)
            };
            let user = lower
                .iter()
                .position(|x| x == "users")
                .and_then(|u| parts.get(u + 1).copied());
            return json!({"browser": b, "user": user, "profile": profile, "from": "browser's own layout"});
        }
    }
    Value::Null
}

/// The profile hint for a database of kind `db`: [`path_hint`] for the
/// browsers, [`windows::user_hint`] for the two Windows databases.
pub fn path_hint_for(db: Db, rel: &str) -> Value {
    match db {
        Db::WindowsTimeline | Db::PushNotifications => windows::user_hint(rel),
        _ => path_hint(rel),
    }
}

/// Whether `head` starts like a WAL or a hot rollback journal.
pub fn lone_sidecar_reason(rel: &str, head: &[u8]) -> Option<&'static str> {
    let suf = sidecar_suffix(rel)?;
    let wal = head.len() >= 4
        && matches!(
            u32::from_be_bytes([head[0], head[1], head[2], head[3]]),
            sqlite::WAL_MAGIC_LE | sqlite::WAL_MAGIC_BE
        );
    match suf {
        "-wal" if wal => Some("SQLite write-ahead log with no database of the same name beside it (or the database is not SQLite); a WAL holds pages, not records, so it is not read on its own"),
        "-journal" if head.starts_with(&sqlite::JOURNAL_MAGIC) => Some("SQLite rollback journal with no database of the same name beside it (or the database is not SQLite); not read on its own"),
        "-shm" => Some("SQLite shared-memory index (-shm); SQLite rebuilds it from the WAL, so it holds nothing to read"),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sqlite_version_is_the_one_named() {
        assert_eq!(rusqlite::version(), "3.54.1");
        assert!(DECODER.contains(&format!("SQLite {},", rusqlite::version())));
    }

    #[test]
    fn encodings() {
        // 2009-07-14T05:45:20Z as each encoding
        let unix = 1_247_550_320i64;
        let want = unix * 10_000_000 + FILETIME_UNIX_DIFF_TICKS;
        assert_eq!(Enc::UnixSeconds.ticks(unix), Some(want));
        assert_eq!(Enc::UnixMillis.ticks(unix * 1000), Some(want));
        assert_eq!(Enc::UnixMicros.ticks(unix * 1_000_000), Some(want));
        assert_eq!(
            Enc::WebKit.ticks((unix + 11_644_473_600) * 1_000_000),
            Some(want)
        );
        assert_eq!(Enc::WebKit.ticks(i64::MAX), None);
    }

    #[test]
    fn times() {
        let t = time_of(&SqlValue::Integer(0), Enc::WebKit, "f");
        assert_eq!(t.status, crate::timefmt::TimeStatus::Missing);
        // before 1970 is a time like any other; before 1601 is not
        let t = time_of(&SqlValue::Integer(-5), Enc::UnixMicros, "f");
        assert_eq!(t.value.as_deref(), Some("1969-12-31T23:59:59.9999950Z"));
        let t = time_of(
            &SqlValue::Integer(-12_000_000_000_000_000),
            Enc::UnixMicros,
            "f",
        );
        assert_eq!(t.status, crate::timefmt::TimeStatus::Invalid);
        assert_eq!(t.raw.as_deref(), Some("-12000000000000000"));
        let t = time_of(&SqlValue::Text("x".into()), Enc::UnixMicros, "f");
        assert_eq!(t.status, crate::timefmt::TimeStatus::Invalid);
        let t = time_of(&SqlValue::Integer(13_061_423_523_189_013), Enc::WebKit, "f");
        assert_eq!(t.value.as_deref(), Some("2014-11-25T21:12:03.1890130Z"));
    }

    #[test]
    fn hosts_and_hints() {
        assert_eq!(reverse_host("moc.elgoog.www."), "www.google.com");
        assert_eq!(reverse_host("."), "");
        let h = path_hint("DFIR_X/06_Browser/alice/Edge/Profile 1/History");
        assert_eq!(h["browser"], "Edge");
        assert_eq!(h["user"], "alice");
        assert_eq!(h["profile"], "Profile 1");
        let h = path_hint("C/Users/bob/AppData/Local/Google/Chrome/User Data/Default/History");
        assert_eq!(h["browser"], "Chrome");
        assert_eq!(h["user"], "bob");
        assert_eq!(h["profile"], "Default");
        assert!(path_hint("x/History").is_null());
    }

    #[test]
    fn suffixes() {
        assert_eq!(sidecar_suffix("a/History-wal"), Some("-wal"));
        assert_eq!(sidecar_suffix("a/places.sqlite-WAL"), Some("-wal"));
        assert_eq!(sidecar_suffix("a/-wal"), None);
        assert_eq!(sidecar_suffix("a/History-journal"), Some("-journal"));
        assert_eq!(sidecar_suffix("a/History"), None);
    }
}

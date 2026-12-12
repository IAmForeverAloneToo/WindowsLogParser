//! Two Windows databases kept in SQLite, read with the browser databases'
//! reader (the same file and write-ahead-log views, record locator and
//! time handling; docs/windows-sqlite.md):
//!
//! - the Windows Timeline, `ActivitiesCache.db` under
//!   `AppData\Local\ConnectedDevicesPlatform\<account>\`: the `Activity`
//!   table and the upload queue `ActivityOperation`, with the package names
//!   of `Activity_PackageId`. Times are seconds since 1970 (Plaso's
//!   `windows_timeline` plugin reads them as POSIX time, dissect's
//!   `activitiescache` plugin with `from_unix`, WxTCmd as Unix seconds);
//! - the push notification database, `wpndatabase.db` under
//!   `AppData\Local\Microsoft\Windows\Notifications\`: `Notification`
//!   (arrival and expiry, FILETIMEs) and `NotificationHandler` (created and
//!   modified, SQLite date and time text in UTC).
//!
//! Both are recognised by their tables and columns, as the browser
//! databases are, so a renamed copy is read too.

use serde_json::{json, Map, Value};

use super::{col, has, Db, Enc, Query, Schema, Q};

pub const WINDOWS_TIMELINE: &str = "windows_timeline";
pub const PUSH_NOTIFICATIONS: &str = "windows_push_notifications";

/// Which database a schema is, if it is one of the two.
pub fn identify(s: &Schema) -> Option<Db> {
    // the columns Plaso's windows_timeline plugin requires
    // (REQUIRED_STRUCTURE), and ActivityType, which every version has
    if has(
        s,
        "Activity",
        &["Id", "AppId", "ActivityType", "StartTime", "Payload"],
    ) && has(s, "Activity_PackageId", &["ActivityId", "PackageName"])
    {
        return Some(Db::WindowsTimeline);
    }
    if has(
        s,
        "Notification",
        &[
            "Id",
            "HandlerId",
            "Type",
            "Payload",
            "PayloadType",
            "ArrivalTime",
            "ExpiryTime",
        ],
    ) && has(
        s,
        "NotificationHandler",
        &["RecordId", "PrimaryId", "CreatedTime", "ModifiedTime"],
    ) {
        return Some(Db::PushNotifications);
    }
    None
}

/// The time columns of the Timeline's two tables: name, event kind.
const ACTIVITY_TIMES: [(&str, &str); 8] = [
    ("StartTime", "activity_started"),
    ("EndTime", "activity_ended"),
    ("LastModifiedTime", "activity_last_modified"),
    ("LastModifiedOnClient", "activity_last_modified_on_client"),
    (
        "OriginalLastModifiedOnClient",
        "activity_original_last_modified_on_client",
    ),
    ("CreatedInCloud", "activity_created_in_cloud"),
    ("ExpirationTime", "activity_expires"),
    ("LocalExpirationTime", "activity_local_expiration"),
];
const OPERATION_TIMES: [(&str, &str); 3] = [
    ("CreatedTime", "operation_created"),
    ("OperationExpirationTime", "operation_expires"),
    ("ThrottleReleaseTime", "operation_throttle_release"),
];

/// Columns holding UTF-8 text in a BLOB (JSON in the Timeline, XML in the
/// notification database).
const UTF8_COLUMNS: [&str; 4] = [
    "Payload",
    "ClipboardPayload",
    "OriginalPayload",
    "PatchFields",
];

fn field(prefix: &str, column: &str) -> &'static str {
    // the event time's `field`: a fixed set of names, so leaking is bounded
    let s = format!("{prefix} {column}");
    match FIELDS.iter().find(|f| **f == s) {
        Some(f) => f,
        None => "Windows database time",
    }
}

const FIELDS: [&str; 23] = [
    "Timeline Activity StartTime",
    "Timeline Activity EndTime",
    "Timeline Activity LastModifiedTime",
    "Timeline Activity LastModifiedOnClient",
    "Timeline Activity OriginalLastModifiedOnClient",
    "Timeline Activity CreatedInCloud",
    "Timeline Activity ExpirationTime",
    "Timeline Activity LocalExpirationTime",
    "Timeline ActivityOperation StartTime",
    "Timeline ActivityOperation EndTime",
    "Timeline ActivityOperation LastModifiedTime",
    "Timeline ActivityOperation LastModifiedOnClient",
    "Timeline ActivityOperation OriginalLastModifiedOnClient",
    "Timeline ActivityOperation CreatedInCloud",
    "Timeline ActivityOperation ExpirationTime",
    "Timeline ActivityOperation LocalExpirationTime",
    "Timeline ActivityOperation CreatedTime",
    "Timeline ActivityOperation OperationExpirationTime",
    "Timeline ActivityOperation ThrottleReleaseTime",
    "Notification ArrivalTime",
    "Notification ExpiryTime",
    "NotificationHandler CreatedTime",
    "NotificationHandler ModifiedTime",
];

/// Every column of `table` (as the schema lists them), selected under its
/// own name, with GUID columns in hex and text-in-BLOB columns as text.
fn all_columns(mut q: Q, s: &Schema, table: &str) -> Q {
    for c in s.get(table).map(Vec::as_slice).unwrap_or_default() {
        let e = format!("{table}.\"{}\"", c.replace('"', "\"\""));
        q = q.c(&e, c);
        // every BLOB is kept: UTF-8 text where the column holds text,
        // otherwise its bytes in hex (a GUID column such as Id included)
        if UTF8_COLUMNS.contains(&c.as_str()) {
            q = q.utf8(c);
        } else {
            q = q.hex(c);
        }
    }
    q
}

/// The package names of an activity (`Activity_PackageId`), as a JSON array
/// in table order.
fn package_ids(s: &Schema, table: &str) -> Option<String> {
    if !has(s, "Activity_PackageId", &["ActivityId", "PackageName"]) {
        return None;
    }
    let platform = if col(s, "Activity_PackageId", "Platform") {
        "p.Platform"
    } else {
        "NULL"
    };
    let expires = if col(s, "Activity_PackageId", "ExpirationTime") {
        "p.ExpirationTime"
    } else {
        "NULL"
    };
    Some(format!(
        "(SELECT json_group_array(json_object('Platform', {platform}, 'PackageName', p.PackageName, 'ExpirationTime', {expires}) ORDER BY p.rowid) FROM Activity_PackageId AS p WHERE p.ActivityId = {table}.Id)"
    ))
}

/// The queries for one of the two databases.
pub fn queries(db: Db, s: &Schema) -> Vec<Query> {
    let mut out = Vec::new();
    match db {
        Db::WindowsTimeline => {
            for (table, record, prefix) in [
                ("Activity", "activity", "Timeline Activity"),
                (
                    "ActivityOperation",
                    "activity_operation",
                    "Timeline ActivityOperation",
                ),
            ] {
                if !has(s, table, &["Id", "AppId"]) {
                    continue;
                }
                let mut q = all_columns(Q::new(record, table, table), s, table);
                if let Some(p) = package_ids(s, table) {
                    q = q.c(&p, "PackageIds");
                }
                let times = ACTIVITY_TIMES
                    .iter()
                    .chain(if table == "ActivityOperation" {
                        OPERATION_TIMES.iter()
                    } else {
                        [].iter()
                    });
                for (c, kind) in times {
                    if col(s, table, c) {
                        let kind: &'static str = if table == "ActivityOperation" {
                            operation_kind(kind)
                        } else {
                            kind
                        };
                        q = q.t(c, Enc::UnixSeconds, kind, field(prefix, c));
                    }
                }
                out.push(q.q);
            }
        }
        Db::PushNotifications => {
            let mut from = "Notification".to_string();
            let mut n = all_columns(
                Q::new("notification", "Notification", ""),
                s,
                "Notification",
            );
            if has(s, "NotificationHandler", &["RecordId", "PrimaryId"]) {
                from.push_str(
                    " LEFT JOIN NotificationHandler AS h ON h.RecordId = Notification.HandlerId",
                );
                n = n.c("h.PrimaryId", "HandlerPrimaryId");
                if col(s, "NotificationHandler", "HandlerType") {
                    n = n.c("h.HandlerType", "HandlerType");
                }
            }
            if has(s, "NotificationData", &["NotificationId", "Key", "Value"]) {
                n = n.c(
                    "(SELECT json_group_array(json_object('Key', d.Key, 'Value', d.Value) ORDER BY d.rowid) FROM NotificationData AS d WHERE d.NotificationId = Notification.Id)",
                    "NotificationData",
                );
            }
            n.q.from = from;
            n = n
                .t(
                    "ArrivalTime",
                    Enc::Filetime,
                    "notification_arrived",
                    field("Notification", "ArrivalTime"),
                )
                .t(
                    "ExpiryTime",
                    Enc::Filetime,
                    "notification_expires",
                    field("Notification", "ExpiryTime"),
                );
            out.push(n.q);
            let mut h = all_columns(
                Q::new(
                    "notification_handler",
                    "NotificationHandler",
                    "NotificationHandler",
                ),
                s,
                "NotificationHandler",
            );
            if col(s, "NotificationHandler", "SystemDataPropertySet") {
                h = h.hex("SystemDataPropertySet");
            }
            h = h
                .t(
                    "CreatedTime",
                    Enc::SqliteUtcText,
                    "handler_created",
                    field("NotificationHandler", "CreatedTime"),
                )
                .t(
                    "ModifiedTime",
                    Enc::SqliteUtcText,
                    "handler_modified",
                    field("NotificationHandler", "ModifiedTime"),
                );
            out.push(h.q);
        }
        _ => {}
    }
    out
}

fn operation_kind(activity_kind: &str) -> &'static str {
    match activity_kind {
        "activity_started" => "operation_activity_started",
        "activity_ended" => "operation_activity_ended",
        "activity_last_modified" => "operation_activity_last_modified",
        "activity_last_modified_on_client" => "operation_activity_last_modified_on_client",
        "activity_original_last_modified_on_client" => {
            "operation_activity_original_last_modified_on_client"
        }
        "activity_created_in_cloud" => "operation_activity_created_in_cloud",
        "activity_expires" => "operation_activity_expires",
        "activity_local_expiration" => "operation_activity_local_expiration",
        "operation_created" => "operation_created",
        "operation_expires" => "operation_expires",
        _ => "operation_throttle_release",
    }
}

/// Every event `kind` the two databases give (for the docs and checks).
pub fn event_kinds() -> Vec<&'static str> {
    let mut v: Vec<&'static str> = ACTIVITY_TIMES.iter().map(|(_, k)| *k).collect();
    v.extend(
        ACTIVITY_TIMES
            .iter()
            .chain(OPERATION_TIMES.iter())
            .map(|(_, k)| operation_kind(k)),
    );
    v.extend([
        "notification_arrived",
        "notification_expires",
        "handler_created",
        "handler_modified",
    ]);
    v
}

/// The activity types two public sources name the same way: WxTCmd's
/// `ActivityEntry.ActivityTypes` and kacos2000's WindowsTimeline README
/// ("ActivityTypes observed"). docs/windows-sqlite.md cites both.
pub const ACTIVITY_TYPES: [(i64, &str); 5] = [
    (2, "ToastNotification"),
    (5, "ExecuteOpen"),
    (6, "InFocus"),
    (10, "CloudClipboard"),
    (16, "CopyPaste"),
];

/// `YYYY-MM-DD HH:MM:SS` (optionally with a fraction of a second, or `T`
/// between date and time), read as UTC, in 100 ns ticks since 1601.
pub fn sqlite_text_ticks(t: &str) -> Option<i64> {
    let t = t.trim();
    let dt: jiff::civil::DateTime = t.replacen(' ', "T", 1).parse().ok()?;
    let ts = dt.to_zoned(jiff::tz::TimeZone::UTC).ok()?.timestamp();
    let ns = ts.as_nanosecond();
    i64::try_from(ns / 100)
        .ok()?
        .checked_add(crate::timefmt::FILETIME_UNIX_DIFF_TICKS)
}

/// The application of a Timeline `AppId` (a JSON array of
/// `{"application", "platform"}`), as WxTCmd chooses it
/// (`ActivitiesCache.Executable`): the `windows_win32` or `x_exe_path` entry,
/// else the `windows_universal` one, else the first.
pub fn application(entries: &[Value]) -> Option<String> {
    let app = |e: &Value| -> Option<(String, String)> {
        Some((
            e.get("platform")?.as_str().unwrap_or("").to_string(),
            e.get("application")?.as_str().unwrap_or("").to_string(),
        ))
    };
    let apps: Vec<(String, String)> = entries.iter().filter_map(app).collect();
    let find = |names: &[&str]| {
        apps.iter()
            .find(|(p, _)| names.iter().any(|n| p.eq_ignore_ascii_case(n)))
            .map(|(_, a)| a.clone())
    };
    find(&["windows_win32", "x_exe_path"])
        .or_else(|| find(&["windows_universal"]))
        .or_else(|| apps.first().map(|(_, a)| a.clone()))
}

/// Standard base64 (RFC 4648 section 4), padding optional; `None` when the
/// text is not base64.
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    let mut acc = 0u32;
    let mut bits = 0u32;
    let s = s.trim_end_matches('=');
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    if bits >= 6 {
        return None;
    }
    Some(out)
}

/// The text a clipboard payload carries: the `content` (base64) of each of
/// its entries whose `formatName` names text, decoded as UTF-8, as WxTCmd's
/// `ClipboardText` reads it.
fn clipboard_text(payload: &str) -> Option<Vec<String>> {
    let Ok(Value::Array(items)) = serde_json::from_str::<Value>(payload) else {
        return None;
    };
    let mut out = Vec::new();
    for it in &items {
        let fmt = it.get("formatName").and_then(Value::as_str);
        let Some(content) = it.get("content").and_then(Value::as_str) else {
            continue;
        };
        if content.is_empty() || fmt.is_some_and(|f| !f.to_lowercase().contains("text")) {
            continue;
        }
        if let Some(b) = base64_decode(content) {
            out.push(String::from_utf8_lossy(&b).into_owned());
        }
    }
    Some(out)
}

/// The text of a toast or tile payload's `<text>` elements, in order.
pub fn payload_texts(xml: &str) -> Option<Vec<String>> {
    use quick_xml::events::Event;
    let mut r = quick_xml::Reader::from_str(xml);
    let mut out = Vec::new();
    let mut depth_in_text = 0usize;
    // elements still open: XML that ends inside one is not a payload
    let mut open = 0usize;
    let mut cur = String::new();
    loop {
        match r.read_event() {
            Ok(Event::Start(e)) => {
                open += 1;
                if e.local_name().as_ref().eq_ignore_ascii_case(b"text") {
                    depth_in_text += 1;
                    if depth_in_text == 1 {
                        cur.clear();
                    }
                }
            }
            Ok(Event::Empty(e)) => {
                if e.local_name().as_ref().eq_ignore_ascii_case(b"text") && depth_in_text == 0 {
                    out.push(String::new());
                }
            }
            Ok(Event::End(e)) => {
                open = open.saturating_sub(1);
                if e.local_name().as_ref().eq_ignore_ascii_case(b"text") && depth_in_text > 0 {
                    depth_in_text -= 1;
                    if depth_in_text == 0 {
                        out.push(std::mem::take(&mut cur));
                    }
                }
            }
            Ok(Event::Text(t)) if depth_in_text > 0 => {
                cur.push_str(&t.decode().ok()?);
                // entity and character references are separate events
            }
            Ok(Event::GeneralRef(g)) if depth_in_text > 0 => {
                let name = g.decode().ok()?;
                let ch = match name.as_ref() {
                    "lt" => "<".to_string(),
                    "gt" => ">".to_string(),
                    "amp" => "&".to_string(),
                    "apos" => "'".to_string(),
                    "quot" => "\"".to_string(),
                    n if n.starts_with("#x") || n.starts_with("#X") => {
                        char::from_u32(u32::from_str_radix(&n[2..], 16).ok()?)?.to_string()
                    }
                    n if n.starts_with('#') => char::from_u32(n[1..].parse().ok()?)?.to_string(),
                    _ => return None,
                };
                cur.push_str(&ch);
            }
            Ok(Event::CData(c)) if depth_in_text > 0 => {
                cur.push_str(std::str::from_utf8(&c).ok()?);
            }
            Ok(Event::Eof) if open > 0 => return None,
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(_) => return None,
        }
    }
    Some(out)
}

fn utc_of_seconds(v: &Value) -> Value {
    match v.as_i64() {
        Some(0) | None => Value::Null,
        Some(sec) => Enc::UnixSeconds
            .ticks(sec)
            .filter(|t| *t > 0)
            .and_then(crate::timefmt::format_ticks)
            .map_or(Value::Null, Value::String),
    }
}

/// Parsed and named values a record carries (docs/windows-sqlite.md).
pub fn enrich(db: Db, record: &str, body: &mut Map<String, Value>) {
    match (db, record) {
        (Db::WindowsTimeline, _) => {
            if let Some(Value::String(a)) = body.get("AppId") {
                if let Ok(Value::Array(entries)) = serde_json::from_str::<Value>(a) {
                    body.insert("application".into(), json!(application(&entries)));
                    body.insert("app_id_entries".into(), Value::Array(entries));
                }
            }
            if let Some(t) = body.get("ActivityType").and_then(Value::as_i64) {
                body.insert(
                    "activity_type_name".into(),
                    json!(ACTIVITY_TYPES
                        .iter()
                        .find(|(n, _)| *n == t)
                        .map(|(_, s)| *s)),
                );
            }
            for (k, parsed) in [
                ("Payload", "payload_json"),
                ("OriginalPayload", "original_payload_json"),
            ] {
                if let Some(Value::String(p)) = body.get(k) {
                    match serde_json::from_str::<Value>(p) {
                        Ok(v @ Value::Object(_)) => {
                            body.insert(parsed.into(), v);
                        }
                        // kept as text; Plaso stops its whole query at
                        // such a row (docs/windows-sqlite.md)
                        _ if !p.is_empty() => {
                            body.insert(format!("{k}_not_json"), json!(true));
                        }
                        _ => {}
                    }
                }
            }
            if let Some(Value::String(c)) = body.get("ClipboardPayload") {
                if let Some(t) = clipboard_text(c) {
                    body.insert("clipboard_text".into(), json!(t));
                }
            }
            if let Some(Value::String(p)) = body.get("PackageIds") {
                if let Ok(Value::Array(mut a)) = serde_json::from_str::<Value>(p) {
                    for e in &mut a {
                        if let Value::Object(o) = e {
                            let u = utc_of_seconds(o.get("ExpirationTime").unwrap_or(&Value::Null));
                            o.insert("ExpirationTime_utc".into(), u);
                        }
                    }
                    body.insert("PackageIds".into(), Value::Array(a));
                }
            }
        }
        (Db::PushNotifications, "notification") => {
            if let Some(Value::String(p)) = body.get("Payload") {
                if body
                    .get("PayloadType")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.eq_ignore_ascii_case("xml"))
                {
                    if let Some(t) = payload_texts(p) {
                        body.insert("payload_texts".into(), json!(t));
                    }
                }
            }
            if let Some(Value::String(d)) = body.get("NotificationData") {
                if let Ok(a @ Value::Array(_)) = serde_json::from_str::<Value>(d) {
                    body.insert("NotificationData".into(), a);
                }
            }
        }
        _ => {}
    }
}

/// The account a Timeline or notification database belongs to, from its
/// path: the DFIR collector's `05_UserData/<user>/...`, or a profile's
/// `Users/<user>/AppData/...`. Only a hint, as for the browsers.
pub fn user_hint(rel: &str) -> Value {
    let parts: Vec<&str> = rel.split('/').collect();
    let lower: Vec<String> = parts.iter().map(|p| p.to_lowercase()).collect();
    if let Some(i) = lower.iter().position(|p| p == "05_userdata") {
        if parts.len() > i + 2 {
            return json!({"user": parts[i + 1], "from": "collector layout"});
        }
    }
    if let Some(i) = lower.iter().position(|p| p == "users") {
        if lower.get(i + 2).is_some_and(|p| p == "appdata") {
            return json!({"user": parts[i + 1], "from": "profile path"});
        }
    }
    Value::Null
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_time_column_has_a_field_name() {
        for (prefix, cols) in [
            ("Timeline Activity", ACTIVITY_TIMES.to_vec()),
            (
                "Timeline ActivityOperation",
                [ACTIVITY_TIMES.to_vec(), OPERATION_TIMES.to_vec()].concat(),
            ),
        ] {
            for (c, _) in cols {
                assert_ne!(field(prefix, c), "Windows database time", "{prefix} {c}");
            }
        }
    }

    #[test]
    fn sqlite_text() {
        // Plaso's test: the handler created "2020-12-11 19:09:13" is
        // 2020-12-11T19:09:13+00:00
        let t = sqlite_text_ticks("2020-12-11 19:09:13").unwrap();
        assert_eq!(
            crate::timefmt::format_ticks(t).as_deref(),
            Some("2020-12-11T19:09:13.0000000Z")
        );
        assert!(sqlite_text_ticks("2020-13-11 19:09:13").is_none());
        assert!(sqlite_text_ticks("x").is_none());
        assert_eq!(
            sqlite_text_ticks("2020-12-11T19:09:13.5"),
            Some(t + 5_000_000)
        );
    }

    #[test]
    fn applications() {
        let e: Vec<Value> = serde_json::from_str(
            r#"[{"application":"Microsoft.Windows.Explorer","platform":"packageId"},{"application":"C:\\x.exe","platform":"x_exe_path"},{"application":"","platform":"alternateId"}]"#,
        )
        .unwrap();
        assert_eq!(application(&e).as_deref(), Some("C:\\x.exe"));
        let e: Vec<Value> = serde_json::from_str(
            r#"[{"application":"A","platform":"packageId"},{"application":"B","platform":"windows_universal"}]"#,
        )
        .unwrap();
        assert_eq!(application(&e).as_deref(), Some("B"));
        let e: Vec<Value> =
            serde_json::from_str(r#"[{"application":"A","platform":"packageId"}]"#).unwrap();
        assert_eq!(application(&e).as_deref(), Some("A"));
        assert_eq!(application(&[]), None);
    }

    #[test]
    fn base64() {
        assert_eq!(base64_decode("aGVsbG8=").unwrap(), b"hello");
        assert_eq!(base64_decode("aGVsbG8").unwrap(), b"hello");
        assert_eq!(base64_decode("").unwrap(), b"");
        assert!(base64_decode("a").is_none());
        assert!(base64_decode("a$==").is_none());
        let t = clipboard_text(
            r#"[{"content":"aGk=","formatName":"Text"},{"content":"AAA=","formatName":"Bitmap"}]"#,
        )
        .unwrap();
        assert_eq!(t, vec!["hi".to_string()]);
    }

    #[test]
    fn toast_texts() {
        let x = "<toast activationType='protocol' launch='ms-settings:connecteddevices'><visual><binding template='ToastGeneric'><text id='1'>Setting up a device</text><text id='2'>We&apos;re setting up &#x27;PCI&#39; &amp; more</text><text/></binding></visual></toast>";
        assert_eq!(
            payload_texts(x).unwrap(),
            vec![
                "Setting up a device".to_string(),
                "We're setting up 'PCI' & more".to_string(),
                String::new()
            ]
        );
        assert!(payload_texts("<a><text>x</a>").is_none());
        assert!(payload_texts("<tile><text>unclosed").is_none());
    }

    #[test]
    fn users() {
        assert_eq!(
            user_hint("DFIR_X/05_UserData/alice/WindowsTimeline/L.alice/ActivitiesCache.db")
                ["user"],
            "alice"
        );
        assert_eq!(
            user_hint("C/Users/bob/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db")
                ["user"],
            "bob"
        );
        assert!(user_hint("x/wpndatabase.db").is_null());
    }
}

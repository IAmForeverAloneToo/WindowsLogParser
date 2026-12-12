//! Which files of a volume in a disk image WLP reads.
//!
//! A Windows system volume holds hundreds of thousands of files and WLP
//! decodes a few dozen kinds, so by default only the files those decoders
//! read are taken from an image, chosen by path and name the way a triage
//! collector chooses them (the same files the DFIR collector and KAPE's
//! public target lists copy). Each rule names the decoder it feeds. The
//! decoders still check every selected file's content, so a file selected
//! by name that is not what its name says is reported as unsupported, as in
//! a collected directory. `--image-files all` takes every allocated file
//! instead (see docs/disk-images.md).
//!
//! Matching ignores letter case, as Windows does. A new decoder that reads a
//! file kind from collections needs a rule here to read it from images too.

/// The rule that selects a file at `path` (components from the volume root)
/// and data stream `stream` (`None`: the file's content), or `None`.
pub fn select(path: &[String], stream: Option<&str>) -> Option<&'static str> {
    let lower: Vec<String> = path.iter().map(|c| c.to_lowercase()).collect();
    let l: Vec<&str> = lower.iter().map(String::as_str).collect();
    if let Some(s) = stream {
        // The USN change journal's records are the $J stream of
        // $Extend\$UsnJrnl; no other alternate data stream is decoded.
        return (l == ["$extend", "$usnjrnl"] && s.eq_ignore_ascii_case("$J"))
            .then_some("usn_journal");
    }
    let name = *l.last()?;
    let parent = if l.len() >= 2 { l[l.len() - 2] } else { "" };
    if l == ["$mft"] {
        return Some("mft");
    }
    if name.ends_with(".evtx") {
        return Some("event_log");
    }
    if is_hive_or_log(name, parent) {
        return Some("registry");
    }
    if name.ends_with(".pf") {
        return Some("prefetch");
    }
    if name.ends_with(".lnk") {
        return Some("lnk");
    }
    if name.ends_with(".automaticdestinations-ms") || name.ends_with(".customdestinations-ms") {
        return Some("jump_list");
    }
    // Explorer writes a custom jump list to a temporary file in the same
    // folder before renaming it; the decoder recognises one by content.
    if parent == "customdestinations" {
        return Some("jump_list");
    }
    if l.len() == 3 && l[0] == "$recycle.bin" && name.starts_with("$i") {
        return Some("recycle_bin");
    }
    if name == "info2" && l.iter().any(|c| *c == "recycler" || *c == "recycled") {
        return Some("recycle_bin");
    }
    if matches!(
        name,
        "pcaapplaunchdic.txt" | "pcageneraldb0.txt" | "pcageneraldb1.txt"
    ) {
        return Some("pca");
    }
    if name.starts_with("setupapi") && name.ends_with(".log") {
        return Some("setupapi");
    }
    if name.starts_with("pfirewall.log") || (parent == "firewall" && name.contains(".log")) {
        return Some("firewall_log");
    }
    if name.starts_with("powershell_transcript.") && name.ends_with(".txt") {
        return Some("powershell_transcript");
    }
    const DETECTION: [&str; 5] = [
        "windows defender",
        "scans",
        "history",
        "service",
        "detectionhistory",
    ];
    if l.windows(DETECTION.len()).any(|w| w == DETECTION) {
        return Some("defender_detection_history");
    }
    if is_browser_database(&l, name) {
        return Some("browser");
    }
    if parent == "sru" {
        return Some("srum");
    }
    // The Windows Timeline (ConnectedDevicesPlatform\<account>\ActivitiesCache.db)
    // and the push notification database (Windows\Notifications\wpndatabase.db),
    // with their -wal and -shm files
    let sqlite_base = ["-wal", "-shm", "-journal"]
        .iter()
        .find_map(|s| name.strip_suffix(s))
        .unwrap_or(name);
    if sqlite_base == "activitiescache.db" && l.contains(&"connecteddevicesplatform") {
        return Some("windows_timeline");
    }
    if sqlite_base == "wpndatabase.db" && parent == "notifications" {
        return Some("windows_push_notifications");
    }
    // WebCacheV01.dat and the ESE files beside it (V01*.log, V01.chk,
    // V01res*.jrs, WebCacheV01.jfm), which the decoder lists
    if parent == "webcache" && (name.starts_with("webcachev") || name.starts_with("v01")) {
        return Some("webcache");
    }
    // Outlook data files are usually under AppData\Local\Microsoft\Outlook
    // or Documents\Outlook Files, but a PST can be saved anywhere, so the
    // extension decides wherever the file is. In a
    // folder the decoder recognises a store by its !BDN header whatever its
    // name; from an image only these names are taken by default.
    if name.ends_with(".pst") || name.ends_with(".ost") {
        return Some("outlook_pst");
    }
    // Event trace logs sit in many folders (the WDI boot and shutdown
    // traces, ReadyBoot's beside Prefetch, Windows Error Reporting's, and
    // any an administrator or a tool recorded), so the extension decides
    // wherever the file is. The decoder still checks each one's content.
    if name.ends_with(".etl") {
        return Some("etl");
    }
    None
}

/// A hive Windows keeps (`config\SYSTEM` and its siblings, `NTUSER.DAT`,
/// `UsrClass.dat`, `Amcache.hve`), or one of its transaction logs
/// (`.LOG`, `.LOG1`, `.LOG2`) beside it.
fn is_hive_or_log(name: &str, parent: &str) -> bool {
    let base = ["", ".log", ".log1", ".log2"]
        .iter()
        .rev()
        .find_map(|suffix| {
            if suffix.is_empty() {
                Some(name)
            } else {
                name.strip_suffix(suffix)
            }
        })
        .unwrap_or(name);
    match base {
        "ntuser.dat" | "usrclass.dat" | "amcache.hve" => true,
        "system" | "software" | "sam" | "security" | "default" => {
            parent == "config" || parent == "regback"
        }
        _ => false,
    }
}

/// Chromium's History, Cookies, Web Data and Extension Activity under a
/// `User Data` folder (Cookies also under the profile's `Network`), Firefox's
/// places, cookies and downloads databases under `Profiles`, with their
/// `-wal`, `-journal` and `-shm` files.
fn is_browser_database(l: &[&str], name: &str) -> bool {
    let base = ["-wal", "-journal", "-shm"]
        .iter()
        .find_map(|s| name.strip_suffix(s))
        .unwrap_or(name);
    if matches!(
        base,
        "history" | "cookies" | "web data" | "extension activity"
    ) {
        return l.contains(&"user data") || l.contains(&"opera software");
    }
    if matches!(
        base,
        "places.sqlite" | "cookies.sqlite" | "downloads.sqlite"
    ) {
        return l.contains(&"profiles");
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(p: &str) -> Option<&'static str> {
        let (p, stream) = match p.split_once(':') {
            Some((a, b)) => (a, Some(b)),
            None => (p, None),
        };
        let v: Vec<String> = p.split('/').map(String::from).collect();
        select(&v, stream)
    }

    #[test]
    fn selects_the_decoded_artifacts() {
        assert_eq!(s("$MFT"), Some("mft"));
        assert_eq!(s("$Extend/$UsnJrnl:$J"), Some("usn_journal"));
        assert_eq!(s("$Extend/$UsnJrnl:$Max"), None);
        assert_eq!(
            s("Windows/System32/winevt/Logs/Security.evtx"),
            Some("event_log")
        );
        assert_eq!(s("Windows/System32/config/SYSTEM"), Some("registry"));
        assert_eq!(s("Windows/System32/config/SYSTEM.LOG1"), Some("registry"));
        assert_eq!(
            s("Windows/System32/config/RegBack/SOFTWARE"),
            Some("registry")
        );
        assert_eq!(s("Windows/System32/SYSTEM"), None);
        assert_eq!(s("Users/alice/NTUSER.DAT"), Some("registry"));
        assert_eq!(s("Users/alice/ntuser.dat.LOG2"), Some("registry"));
        assert_eq!(
            s("Users/alice/AppData/Local/Microsoft/Windows/UsrClass.dat"),
            Some("registry")
        );
        assert_eq!(
            s("Windows/AppCompat/Programs/Amcache.hve"),
            Some("registry")
        );
        assert_eq!(s("Windows/Prefetch/CMD.EXE-0BD30981.pf"), Some("prefetch"));
        assert_eq!(s("Users/a/Desktop/x.lnk"), Some("lnk"));
        assert_eq!(
            s("Users/a/AppData/Roaming/Microsoft/Windows/Recent/AutomaticDestinations/5f7b5f1e01b83767.automaticDestinations-ms"),
            Some("jump_list")
        );
        assert_eq!(
            s("Users/a/AppData/Roaming/Microsoft/Windows/Recent/CustomDestinations/ABCDEFGHIJ0123456789.temp"),
            Some("jump_list")
        );
        assert_eq!(
            s("$Recycle.Bin/S-1-5-21-1-2-3-1001/$IABC123.txt"),
            Some("recycle_bin")
        );
        assert_eq!(s("$Recycle.Bin/S-1-5-21-1-2-3-1001/$RABC123.txt"), None);
        assert_eq!(s("RECYCLER/S-1-5-21-1/INFO2"), Some("recycle_bin"));
        assert_eq!(s("Windows/appcompat/pca/PcaAppLaunchDic.txt"), Some("pca"));
        assert_eq!(s("Windows/INF/setupapi.dev.log"), Some("setupapi"));
        assert_eq!(
            s("Windows/System32/LogFiles/Firewall/pfirewall.log.old"),
            Some("firewall_log")
        );
        assert_eq!(
            s("Users/a/Documents/20260101/PowerShell_transcript.HOST.abc.20260101.txt"),
            Some("powershell_transcript")
        );
        assert_eq!(
            s("ProgramData/Microsoft/Windows Defender/Scans/History/Service/DetectionHistory/02/{GUID}"),
            Some("defender_detection_history")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Google/Chrome/User Data/Default/History"),
            Some("browser")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Edge/User Data/Default/Network/Cookies-journal"),
            Some("browser")
        );
        assert_eq!(
            s("Users/a/AppData/Roaming/Mozilla/Firefox/Profiles/x.default/places.sqlite-wal"),
            Some("browser")
        );
        assert_eq!(s("Users/a/Documents/History"), None);
        assert_eq!(s("Windows/System32/sru/SRUDB.dat"), Some("srum"));
        assert_eq!(s("Windows/System32/sru/SRU.log"), Some("srum"));
        assert_eq!(
            s("Users/a/AppData/Local/ConnectedDevicesPlatform/L.a/ActivitiesCache.db"),
            Some("windows_timeline")
        );
        assert_eq!(
            s("Users/a/AppData/Local/ConnectedDevicesPlatform/L.a/ActivitiesCache.db-wal"),
            Some("windows_timeline")
        );
        assert_eq!(s("Users/a/Desktop/ActivitiesCache.db"), None);
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/Notifications/wpndatabase.db-shm"),
            Some("windows_push_notifications")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/Notifications/wpnidm/x.png"),
            None
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/WebCache/WebCacheV01.dat"),
            Some("webcache")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/WebCache/V0100024.log"),
            Some("webcache")
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Windows/WebCache/other.dat"),
            None
        );
        assert_eq!(
            s("Users/a/AppData/Local/Microsoft/Outlook/a@example.com.ost"),
            Some("outlook_pst")
        );
        assert_eq!(
            s("Users/a/Documents/Outlook Files/Archive.PST"),
            Some("outlook_pst")
        );
        assert_eq!(s("Users/a/Documents/notes.post"), None);
        assert_eq!(
            s("Windows/System32/WDI/LogFiles/BootPerfDiagLogger.etl"),
            Some("etl")
        );
        assert_eq!(s("Windows/Prefetch/ReadyBoot/ReadyBoot.etl"), Some("etl"));
        assert_eq!(s("Windows/Panther/setup.etl"), Some("etl"));
        assert_eq!(
            s("Windows/System32/LogFiles/WMI/RtBackup/EtwRTEventLog-System.ETL"),
            Some("etl")
        );
        assert_eq!(s("Windows/Logs/CBS/CBS.log"), None);
        assert_eq!(s("Users/a/Documents/trace.etl.txt"), None);
        assert_eq!(s("Windows/System32/notepad.exe"), None);
    }
}

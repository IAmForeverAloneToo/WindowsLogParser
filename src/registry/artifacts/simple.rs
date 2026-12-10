//! Parsers whose entries are the values of one key: BAM/DAM, UserAssist and
//! autostart locations.

use std::collections::BTreeMap;

use super::*;

pub const FIELD_BAM: &str = "bam last execution time";
pub const FIELD_USERASSIST: &str = "userassist last execution time";

// ---------------------------------------------------------------- BAM / DAM

/// `ControlSetNNN\Services\bam\State\UserSettings\<SID>` (also without
/// `State`, and the same under `dam`): one value per executable whose data
/// starts with a FILETIME (libyal winreg-kb, "Background activity moderator").
pub fn bam(k: &KeyView, out: &mut Emitted) {
    let Some((cs, tail)) = control_set(k.lower) else {
        return;
    };
    let Some(rest) = tail.strip_prefix("services\\") else {
        return;
    };
    let (service, rest) = match rest.split_once('\\') {
        Some((s @ ("bam" | "dam"), r)) => (s, r),
        _ => return,
    };
    let sid = match rest
        .strip_prefix("state\\usersettings\\")
        .or_else(|| rest.strip_prefix("usersettings\\"))
    {
        Some(s) if !s.contains('\\') => s,
        _ => return,
    };
    let _ = sid;
    for v in k.values {
        if v.name == "SequenceNumber" || v.name == "Version" {
            continue;
        }
        let mut b = EntryBuilder::new("bam_entry", k, v.file_offset).value(v);
        b.set("service", service);
        b.set("control_set", cs);
        b.set("sid", k.name);
        b.set("path", v.name);
        match u64_at(v.data, 0) {
            Some(ft) if v.data.len() >= 8 => {
                b.time("last_execution_time", filetime(ft, FIELD_BAM));
                if v.data.len() > 8 {
                    b.set("data_after_time", raw_json(&v.data[8..]));
                }
            }
            _ => {
                out.warn(
                    "registry.artifact_unparsed",
                    v.file_offset,
                    format!(
                        "{service} value {:?} of key {:?}: {} byte(s), too short for a FILETIME",
                        v.name,
                        k.path,
                        v.data.len()
                    ),
                );
                b.set("data", raw_json(v.data));
            }
        }
        b.finish(out, FIELD_BAM, "the value holds no execution time");
    }
}

// ---------------------------------------------------------------- UserAssist

const USERASSIST: &str = "software\\microsoft\\windows\\currentversion\\explorer\\userassist\\";

/// ROT-13 of the ASCII letters only (libyal winreg-kb, "User Assist key").
pub fn rot13(s: &str) -> String {
    s.chars()
        .map(|c| match c {
            'a'..='z' => (((c as u8 - b'a') + 13) % 26 + b'a') as char,
            'A'..='Z' => (((c as u8 - b'A') + 13) % 26 + b'A') as char,
            _ => c,
        })
        .collect()
}

/// A leading `{known folder GUID}` replaced by its default path.
fn known_folder(name: &str) -> Option<(String, &'static str, &'static str)> {
    let rest = name.strip_prefix('{')?;
    let (g, tail) = rest.split_once('}')?;
    let g = g.to_ascii_lowercase();
    let i = folders::KNOWN_FOLDERS
        .binary_search_by(|e| e.0.cmp(g.as_str()))
        .ok()?;
    let (_, id, _, path) = folders::KNOWN_FOLDERS[i];
    Some((format!("{path}{tail}"), id, path))
}

pub fn userassist(k: &KeyView, versions: &mut BTreeMap<String, u32>, out: &mut Emitted) {
    let Some(rest) = k.lower.strip_prefix(USERASSIST) else {
        return;
    };
    match rest.split_once('\\') {
        None => {
            // the {GUID} key: remember its Version
            if let Some(v) = k.value("Version").and_then(value_u32) {
                versions.insert(k.lower.to_string(), v);
            }
        }
        Some((guid, "count")) => {
            let parent = &k.lower[..k.lower.len() - "\\count".len()];
            let version = versions.get(parent).copied();
            let guid_text = k.path.split('\\').rev().nth(1).unwrap_or(guid).to_string();
            for (i, v) in k.values.iter().enumerate() {
                let name = rot13(v.name);
                if name == "UEME_CTLSESSION" {
                    continue;
                }
                let mut b = EntryBuilder::new("userassist_entry", k, v.file_offset).value(v);
                b.base.entry_index = Some(i as u64 + 1);
                b.set("guid", guid_text.as_str());
                b.set("name", name.as_str());
                if let Some((p, id, _)) = known_folder(&name) {
                    b.set("known_folder", id);
                    b.set("name_with_known_folder_path", p);
                }
                b.set_opt("format_version", version);
                let layout = match (version, v.data.len()) {
                    (Some(3), 16) | (None, 16) => Some(3),
                    (Some(5), 72) | (None, 72) => Some(5),
                    _ => None,
                };
                match layout {
                    Some(3) => {
                        let raw = u32_at(v.data, 4).unwrap();
                        b.set("session_id", u32_at(v.data, 0).unwrap());
                        b.set("run_count_raw", raw);
                        // Windows XP starts the counter at 5 (Didier Stevens, UserAssist)
                        b.set("run_count", raw.saturating_sub(5));
                        b.time(
                            "last_execution_time",
                            filetime(u64_at(v.data, 8).unwrap(), FIELD_USERASSIST),
                        );
                    }
                    Some(_) => {
                        b.set("run_count", u32_at(v.data, 4).unwrap());
                        b.set("focus_count", u32_at(v.data, 8).unwrap());
                        b.set("focus_time_ms", u32_at(v.data, 12).unwrap());
                        b.time(
                            "last_execution_time",
                            filetime(u64_at(v.data, 60).unwrap(), FIELD_USERASSIST),
                        );
                    }
                    None => {
                        out.warn(
                            "registry.artifact_unparsed",
                            v.file_offset,
                            format!(
                                "UserAssist value {name:?} of key {:?}: {} byte(s) do not match format version {}",
                                k.path,
                                v.data.len(),
                                version.map_or("(no Version value)".to_string(), |x| x.to_string())
                            ),
                        );
                        b.set("data", raw_json(v.data));
                    }
                }
                b.finish(out, FIELD_USERASSIST, "the entry holds no execution time");
            }
        }
        _ => {}
    }
}

// ---------------------------------------------------------------- autostarts

#[derive(Clone, Copy)]
enum Pick {
    /// Every value of the key (the default value only when it has data).
    All,
    /// Only these values.
    Named(&'static [&'static str]),
    /// Every value of each direct subkey (`RunOnceEx\0001`, `Winlogon\Notify\x`).
    SubkeyAll,
    /// These values of each direct subkey (IFEO `Debugger`).
    SubkeyNamed(&'static [&'static str]),
}

/// (location, path after the hive's `Software\` and any `Wow6432Node\`, what to take)
const AUTOSTART: &[(&str, &str, Pick)] = &[
    ("run", "microsoft\\windows\\currentversion\\run", Pick::All),
    ("runonce", "microsoft\\windows\\currentversion\\runonce", Pick::All),
    ("runonce_setup", "microsoft\\windows\\currentversion\\runonce\\setup", Pick::All),
    ("runservices", "microsoft\\windows\\currentversion\\runservices", Pick::All),
    ("runservicesonce", "microsoft\\windows\\currentversion\\runservicesonce", Pick::All),
    ("policies_explorer_run", "microsoft\\windows\\currentversion\\policies\\explorer\\run", Pick::All),
    ("runonceex", "microsoft\\windows\\currentversion\\runonceex", Pick::SubkeyAll),
    ("windows_nt_run", "microsoft\\windows nt\\currentversion\\run", Pick::All),
    (
        "terminal_server_install_run",
        "microsoft\\windows nt\\currentversion\\terminal server\\install\\software\\microsoft\\windows\\currentversion\\run",
        Pick::All,
    ),
    (
        "terminal_server_install_runonce",
        "microsoft\\windows nt\\currentversion\\terminal server\\install\\software\\microsoft\\windows\\currentversion\\runonce",
        Pick::All,
    ),
    (
        "winlogon",
        "microsoft\\windows nt\\currentversion\\winlogon",
        Pick::Named(&["Shell", "Userinit", "Taskman", "AppSetup", "GinaDLL", "System", "VmApplet", "UIHost"]),
    ),
    ("winlogon_notify", "microsoft\\windows nt\\currentversion\\winlogon\\notify", Pick::SubkeyAll),
    ("appinit_dlls", "microsoft\\windows nt\\currentversion\\windows", Pick::Named(&["AppInit_DLLs"])),
    (
        "image_file_execution_options",
        "microsoft\\windows nt\\currentversion\\image file execution options",
        Pick::SubkeyNamed(&["Debugger"]),
    ),
    (
        "silent_process_exit",
        "microsoft\\windows nt\\currentversion\\silentprocessexit",
        Pick::SubkeyNamed(&["MonitorProcess"]),
    ),
];

fn strip_software(lower: &str) -> (&str, bool) {
    let p = lower.strip_prefix("software\\").unwrap_or(lower);
    match p.strip_prefix("wow6432node\\") {
        Some(r) => (r, true),
        None => (p, false),
    }
}

pub fn autostart(k: &KeyView, out: &mut Emitted) {
    // SYSTEM: Session Manager BootExecute
    if let Some((cs, tail)) = control_set(k.lower) {
        if tail == "control\\session manager" {
            if let Some(v) = k.value("BootExecute") {
                emit(k, v, "boot_execute", false, Some(cs), None, out);
            }
        }
        return;
    }
    let (p, wow) = strip_software(k.lower);
    for (loc, path, pick) in AUTOSTART {
        let (names, sub): (Option<&[&str]>, Option<&str>) = match pick {
            Pick::All if p == *path => (None, None),
            Pick::Named(n) if p == *path => (Some(n), None),
            Pick::SubkeyAll | Pick::SubkeyNamed(_) => {
                match p.strip_prefix(path).and_then(|r| r.strip_prefix('\\')) {
                    Some(s) if !s.is_empty() && !s.contains('\\') => (
                        match pick {
                            Pick::SubkeyNamed(n) => Some(*n),
                            _ => None,
                        },
                        Some(k.name),
                    ),
                    _ => continue,
                }
            }
            _ => continue,
        };
        for v in k.values {
            let take = match names {
                Some(n) => n.iter().any(|x| x.eq_ignore_ascii_case(v.name)),
                None => !(v.name.is_empty() && v.data.iter().all(|&b| b == 0)),
            };
            // an empty AppInit_DLLs names no DLL, and Windows ships it empty:
            // the key's own event already shows the value
            let empty = v.data.iter().all(|&b| b == 0);
            if take && !(*loc == "appinit_dlls" && empty) {
                emit(k, v, loc, wow, None, sub, out);
            }
        }
        return;
    }
}

fn emit(
    k: &KeyView,
    v: &ValueView,
    loc: &'static str,
    wow: bool,
    cs: Option<u32>,
    subkey: Option<&str>,
    out: &mut Emitted,
) {
    let mut b = EntryBuilder::new("autostart_entry", k, v.file_offset).value(v);
    b.set("location", loc);
    b.set("name", v.name);
    b.set("command", value_json(v));
    if wow {
        b.set("wow6432node", true);
    }
    b.set_opt("control_set", cs);
    b.set_opt("subkey", subkey);
    b.time("key_last_write", filetime(k.last_write, KEY_LW_FIELD));
    b.finish(out, KEY_LW_FIELD, "the key's last-write time is not valid");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sz(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(|u| u.to_le_bytes())
            .collect()
    }

    fn kv<'a>(path: &'a str, lower: &'a str, values: &'a [ValueView<'a>]) -> KeyView<'a> {
        KeyView {
            path,
            lower,
            name: path.rsplit('\\').next().unwrap(),
            last_write: 130_000_000_000_000_000,
            file_offset: 4096,
            values,
            path_status: "valid",
        }
    }

    #[test]
    fn rot13_letters_only() {
        assert_eq!(rot13("HRZR_EHACNGU:P:\\1.rkr"), "UEME_RUNPATH:C:\\1.exe");
    }

    #[test]
    fn userassist_v5_and_known_folder() {
        let mut ver = BTreeMap::new();
        let ver_data = 5u32.to_le_bytes();
        let gv = [ValueView {
            name: "Version",
            type_code: 4,
            data: &ver_data,
            file_offset: 1,
        }];
        let gp = "Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\UserAssist\\{CEBFF5CD-ACE2-4F4F-9178-9926F41749EA}";
        let gl = gp.to_lowercase();
        let mut out = Emitted::default();
        userassist(&kv(gp, &gl, &gv), &mut ver, &mut out);
        let mut d = vec![0u8; 72];
        d[4..8].copy_from_slice(&7u32.to_le_bytes());
        d[60..68].copy_from_slice(&130_000_000_000_000_000u64.to_le_bytes());
        let name = rot13("{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\cmd.exe");
        let cv = [ValueView {
            name: &name,
            type_code: 3,
            data: &d,
            file_offset: 2,
        }];
        let cp = format!("{gp}\\Count");
        let cl = cp.to_lowercase();
        userassist(&kv(&cp, &cl, &cv), &mut ver, &mut out);
        assert_eq!(out.events.len(), 1, "{:?}", out.problems);
        let e = &out.events[0];
        assert_eq!(e.parsed["run_count"], 7);
        assert_eq!(e.parsed["known_folder"], "FOLDERID_System");
        assert_eq!(
            e.parsed["name_with_known_folder_path"],
            "%windir%\\system32\\cmd.exe"
        );
        assert_eq!(e.time.field, FIELD_USERASSIST);
    }

    #[test]
    fn run_values_and_ifeo() {
        let cmd = sz("c:\\evil.exe");
        let vals = [
            ValueView {
                name: "Evil",
                type_code: 1,
                data: &cmd,
                file_offset: 7,
            },
            ValueView {
                name: "",
                type_code: 1,
                data: &[0, 0],
                file_offset: 8,
            },
        ];
        let p = "Software\\Wow6432Node\\Microsoft\\Windows\\CurrentVersion\\Run";
        let l = p.to_lowercase();
        let mut out = Emitted::default();
        autostart(&kv(p, &l, &vals), &mut out);
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].parsed["location"], "run");
        assert_eq!(out.events[0].parsed["wow6432node"], true);
        assert_eq!(out.events[0].file_offset, 7);
        let dbg = sz("c:\\x.exe");
        let vals = [
            ValueView {
                name: "Debugger",
                type_code: 1,
                data: &dbg,
                file_offset: 9,
            },
            ValueView {
                name: "GlobalFlag",
                type_code: 4,
                data: &[0, 2, 0, 0],
                file_offset: 10,
            },
        ];
        let p = "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\sethc.exe";
        let l = p.to_lowercase();
        let mut out = Emitted::default();
        autostart(&kv(p, &l, &vals), &mut out);
        assert_eq!(out.events.len(), 1);
        assert_eq!(out.events[0].parsed["subkey"], "sethc.exe");
    }

    #[test]
    fn bam_values() {
        let mut d = 130_000_000_000_000_000u64.to_le_bytes().to_vec();
        d.extend([0u8; 16]);
        let vals = [
            ValueView {
                name: "\\Device\\HarddiskVolume1\\x.exe",
                type_code: 3,
                data: &d,
                file_offset: 3,
            },
            ValueView {
                name: "Version",
                type_code: 4,
                data: &[1, 0, 0, 0],
                file_offset: 4,
            },
            ValueView {
                name: "short",
                type_code: 3,
                data: &[1, 2],
                file_offset: 5,
            },
        ];
        let p = "ControlSet001\\Services\\bam\\State\\UserSettings\\S-1-5-21-1";
        let l = p.to_lowercase();
        let mut out = Emitted::default();
        bam(&kv(p, &l, &vals), &mut out);
        assert_eq!(out.events.len(), 2);
        assert_eq!(out.events[0].parsed["sid"], "S-1-5-21-1");
        assert_eq!(out.events[1].time.status, TimeStatus::Missing);
        assert_eq!(out.problems.len(), 1);
    }
}

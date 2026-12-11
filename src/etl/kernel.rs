//! Events of the NT Kernel Logger and of the other kernel loggers (the WDI
//! boot and shutdown diagnostics among them), written with the compact
//! system and perfinfo headers. They carry a group and a type (opcode) in
//! place of a provider GUID.
//!
//! WLP names the group with the MOF class GUID Windows uses for it (the same
//! table in dissect.etl and Microsoft's MOF class documentation) and decodes
//! the payload of the two groups with the most forensic value, whose layouts
//! Microsoft documents as MOF classes and PerfView's TraceEvent reads at the
//! same offsets:
//!
//! - Process (Process_TypeGroup1): start, end, rundown and defunct events,
//!   with process and parent ids, session, exit status, the user SID, the
//!   image file name and the command line;
//! - Image (Image_Load): image loads, unloads and rundown, with the file name,
//!   base, size and process id.
//!
//! Every other kernel event keeps its header (time, group, type, process and
//! thread) and its payload as hex.

use super::format::{u32_at, u64_at, utf16z};
use super::tracelogging::{hex_bytes, sid_text, Field};

pub const GROUP_HEADER: u8 = 0x00;
pub const GROUP_PROCESS: u8 = 0x03;
pub const GROUP_IMAGE: u8 = 0x14;

/// (name, GUID) of a kernel group; group 3 type 10 (image load) is the
/// Image class, as in dissect.etl's `lookup_guid`.
pub fn group_provider(group: u8, opcode: u8) -> Option<(&'static str, &'static str)> {
    let g = if group == GROUP_PROCESS && opcode == 10 {
        GROUP_IMAGE
    } else {
        group
    };
    Some(match g {
        0x00 => ("EventTraceEvent", "{68FDD900-4A3E-11D1-84F4-0000F80464E3}"),
        0x01 => ("DiskIo", "{3D6FA8D4-FE05-11D0-9DDA-00C04FD7BA7C}"),
        0x02 => ("PageFault", "{3D6FA8D3-FE05-11D0-9DDA-00C04FD7BA7C}"),
        0x03 => ("Process", "{3D6FA8D0-FE05-11D0-9DDA-00C04FD7BA7C}"),
        0x04 => ("FileIo", "{90CBDC39-4A3E-11D1-84F4-0000F80464E3}"),
        0x05 => ("Thread", "{3D6FA8D1-FE05-11D0-9DDA-00C04FD7BA7C}"),
        0x06 => ("TcpIp", "{9A280AC0-C8E0-11D1-84E2-00C04FB998A2}"),
        0x07 => ("Job", "{3282FC76-FEED-498E-8AA7-E70F459D430E}"),
        0x08 => ("UdpIp", "{BF3A50C5-A9C9-4988-A005-2DF0B7C80F80}"),
        0x09 => ("Registry", "{AE53722E-C863-11D2-8659-00C04FA321A1}"),
        0x0A => ("DbgPrint", "{13976D09-A327-438C-950B-7F03192815C7}"),
        0x0B => ("EventTraceConfig", "{01853A65-418F-4F36-AEFC-DC0F1D2FD235}"),
        0x0C => ("Spare1", "{99134383-5248-43FC-834B-529454E75DF3}"),
        0x0D => ("Wnf", "{42695762-EA50-497A-9068-5CBBB35E0B95}"),
        0x0E => ("Pool", "{0268A8B6-74FD-4302-9DD0-6E8F1795C0CF}"),
        0x0F => ("PerfInfo", "{CE1DBFB4-137E-4DA6-87B0-3F59AA102CBC}"),
        0x10 => ("Heap", "{222962AB-6180-4B88-A825-346B75F2A24A}"),
        0x11 => ("Object", "{89497F50-EFFE-4440-8CF2-CE6B1CDCACA7}"),
        0x12 => ("Power", "{E43445E0-0903-48C3-B878-FF0FCCEBDD04}"),
        0x13 => ("ModBound", "{A9152F00-3F58-4BEE-92A1-70C7D079D5DD}"),
        0x14 => ("Image", "{2CB15D1D-5FC1-11D2-ABE1-00A0C911F518}"),
        0x15 => ("Dpc", "{B2D14872-7C5B-463D-8419-EE9BF7D23E04}"),
        0x16 => ("Cc", "{7687A439-F752-45B8-B741-321AEC0F8DF9}"),
        0x17 => ("CritSec", "{3AC66736-CC59-4CFF-8115-8DF50E39816B}"),
        0x18 => ("StackWalk", "{DEF2FE46-7BD6-4B80-BD94-F57FE20D0CE3}"),
        0x19 => ("UmsEvent", "{9AEC974B-5B8E-4118-9B92-3186D8002CE5}"),
        0x1A => ("ALPC", "{45D8CCCD-539F-4B72-A8B7-5C683142609A}"),
        0x1B => ("SplitIo", "{D837CA92-12B9-44A5-AD6A-3A65B3578AA8}"),
        0x1C => ("ThreadPool", "{C861D0E2-A2C1-4D36-9F9C-970BAB943A12}"),
        0x1D => ("HypervisorTrace", "{7F2A405C-69B5-4BF9-A1F5-30E8F1AFAB5E}"),
        0x1E => ("HypervisorXTrace", "{2CE9A149-EFFE-42F0-A635-A1D39E26C8F2}"),
        _ => return None,
    })
}

/// The kernel group whose MOF class GUID this is, for classic records that
/// carry the class GUID in place of a group (a relogged kernel trace).
pub fn class_group(guid: &str) -> Option<(u8, &'static str)> {
    (0u8..=0x1E).find_map(|g| match group_provider(g, 0) {
        Some((name, gg)) if gg.eq_ignore_ascii_case(guid) => Some((g, name)),
        _ => None,
    })
}

/// The versions of an event WLP decodes, as text for a reason.
pub fn known_versions(group: u8, opcode: u8) -> &'static str {
    match (group, opcode) {
        (GROUP_PROCESS, 1..=4 | 39) => "2 to 5",
        (GROUP_PROCESS, 10) | (GROUP_IMAGE, 2..=4 | 10) => "2 and 3",
        _ => "none",
    }
}

/// The event name WLP gives a decoded kernel event.
pub fn event_name(group: u8, opcode: u8) -> Option<&'static str> {
    Some(match (group, opcode) {
        (GROUP_HEADER, 0) => "Header",
        (GROUP_PROCESS, 1) => "Process/Start",
        (GROUP_PROCESS, 2) => "Process/End",
        (GROUP_PROCESS, 3) => "Process/DCStart",
        (GROUP_PROCESS, 4) => "Process/DCEnd",
        (GROUP_PROCESS, 39) => "Process/Defunct",
        (GROUP_PROCESS, 10) | (GROUP_IMAGE, 10) => "Image/Load",
        (GROUP_IMAGE, 2) => "Image/UnLoad",
        (GROUP_IMAGE, 3) => "Image/DCStart",
        (GROUP_IMAGE, 4) => "Image/DCEnd",
        _ => return None,
    })
}

fn f(name: &str, in_type: &'static str, value: String) -> Field {
    Field {
        name: name.to_string(),
        in_type,
        value,
    }
}

fn ptr(b: &[u8], at: usize, ps: usize) -> Option<u64> {
    if ps == 8 {
        u64_at(b, at)
    } else {
        u32_at(b, at).map(u64::from)
    }
}

/// Decode a kernel event payload this module knows; `Ok(None)` when the
/// group, type or version is not one of them.
pub fn decode(
    group: u8,
    opcode: u8,
    version: u16,
    pointer_size: u8,
    p: &[u8],
) -> Result<Option<(String, Vec<Field>)>, String> {
    let ps = pointer_size as usize;
    let host = |off32: usize, n: usize| off32 + (ps - 4) * n;
    let short = || format!("{} bytes is too short for this event", p.len());
    match (group, opcode) {
        (GROUP_PROCESS, 1..=4 | 39) if (2..=5).contains(&version) => {
            let mut out = vec![
                f(
                    "UniqueProcessKey",
                    "Pointer",
                    format!("0x{:X}", ptr(p, 0, ps).ok_or_else(short)?),
                ),
                f(
                    "ProcessId",
                    "UInt32",
                    u32_at(p, host(4, 1)).ok_or_else(short)?.to_string(),
                ),
                f(
                    "ParentId",
                    "UInt32",
                    u32_at(p, host(8, 1)).ok_or_else(short)?.to_string(),
                ),
                f(
                    "SessionId",
                    "UInt32",
                    u32_at(p, host(12, 1)).ok_or_else(short)?.to_string(),
                ),
                f(
                    "ExitStatus",
                    "Int32",
                    (u32_at(p, host(16, 1)).ok_or_else(short)? as i32).to_string(),
                ),
            ];
            let mut at = host(20, 1);
            if version >= 3 {
                out.push(f(
                    "DirectoryTableBase",
                    "Pointer",
                    format!("0x{:X}", ptr(p, at, ps).ok_or_else(short)?),
                ));
                at = host(24, 2);
            }
            if version >= 4 {
                out.push(f(
                    "Flags",
                    "UInt32",
                    format!("0x{:X}", u32_at(p, at).ok_or_else(short)?),
                ));
                at = host(28, 2);
            }
            // UserSID: a TOKEN_USER (two pointers) followed by the SID, or 4
            // zero bytes when there is none (TraceEvent's SkipSID).
            let first = u32_at(p, at).ok_or_else(short)?;
            if first == 0 {
                out.push(f("UserSID", "SID", String::new()));
                at += 4;
            } else {
                let (sid, n) = sid_text(p.get(at + 2 * ps..).ok_or_else(short)?)
                    .ok_or("the user SID runs past the payload")?;
                if at + 2 * ps + n > p.len() {
                    return Err("the user SID runs past the payload".into());
                }
                out.push(f("UserSID", "SID", sid));
                at += 2 * ps + n;
            }
            let rest = p.get(at..).ok_or_else(short)?;
            let n = rest
                .iter()
                .position(|c| *c == 0)
                .ok_or("ImageFileName is not NUL-terminated")?;
            out.push(f(
                "ImageFileName",
                "AnsiString",
                String::from_utf8_lossy(&rest[..n]).into_owned(),
            ));
            at += n + 1;
            let mut strings = vec!["CommandLine"];
            if version >= 4 {
                strings.extend(["PackageFullName", "ApplicationId"]);
            }
            for name in strings {
                let rest = p.get(at..).unwrap_or(&[]);
                let (s, n) = utf16z(rest);
                if n == rest.len() && !rest.ends_with(&[0, 0]) {
                    return Err(format!("{name} is not NUL-terminated"));
                }
                out.push(f(name, "UnicodeString", s));
                at += n;
            }
            // Version 5 adds 8 bytes after the strings (TraceEvent's length
            // check); etl-parser names them ExitTime, a FILETIME.
            if version >= 5 {
                if let Some(t) = u64_at(p, at) {
                    let tf = crate::timefmt::TimeField::from_filetime(t, "");
                    out.push(f(
                        "ExitTime",
                        "FILETIME",
                        tf.value.unwrap_or_else(|| format!("0x{t:016X}")),
                    ));
                    at += 8;
                }
            }
            if at < p.len() {
                out.push(f("(unparsed tail)", "Binary", hex_bytes(&p[at..])));
            }
            let name = event_name(group, opcode).unwrap_or("Process").to_string();
            Ok(Some((name, out)))
        }
        (GROUP_PROCESS, 10) | (GROUP_IMAGE, 2..=4 | 10) if (2..=3).contains(&version) => {
            let fname_at = host(44, 3);
            let rest = p.get(fname_at..).ok_or_else(short)?;
            let (name, n) = utf16z(rest);
            if n == rest.len() && !rest.ends_with(&[0, 0]) {
                return Err("FileName is not NUL-terminated".into());
            }
            let mut out = vec![
                f(
                    "ImageBase",
                    "Pointer",
                    format!("0x{:X}", ptr(p, 0, ps).ok_or_else(short)?),
                ),
                f(
                    "ImageSize",
                    "Pointer",
                    format!("0x{:X}", ptr(p, ps, ps).ok_or_else(short)?),
                ),
                f(
                    "ProcessId",
                    "UInt32",
                    u32_at(p, host(8, 2)).ok_or_else(short)?.to_string(),
                ),
                f(
                    "ImageChecksum",
                    "UInt32",
                    format!("0x{:X}", u32_at(p, host(12, 2)).ok_or_else(short)?),
                ),
                f(
                    "TimeDateStamp",
                    "UInt32",
                    format!("0x{:X}", u32_at(p, host(16, 2)).ok_or_else(short)?),
                ),
            ];
            // Microsoft's Image_Load page documents one uint32 Reserved0 here.
            // From version 3 the schema Windows itself installs (what tracerpt
            // renders through TDH) splits it into SignatureLevel (byte),
            // SignatureType (byte) and a 16-bit Reserved0, as etl-parser does.
            let r0 = host(20, 2);
            if version >= 3 {
                let b = p.get(r0..r0 + 4).ok_or_else(short)?;
                out.push(f("SignatureLevel", "UInt8", b[0].to_string()));
                out.push(f("SignatureType", "UInt8", b[1].to_string()));
                out.push(f(
                    "Reserved0",
                    "UInt16",
                    u16::from_le_bytes([b[2], b[3]]).to_string(),
                ));
            } else {
                out.push(f(
                    "Reserved0",
                    "UInt32",
                    u32_at(p, r0).ok_or_else(short)?.to_string(),
                ));
            }
            out.push(f(
                "DefaultBase",
                "Pointer",
                format!("0x{:X}", ptr(p, host(24, 2), ps).ok_or_else(short)?),
            ));
            for (i, off) in [28, 32, 36, 40].into_iter().enumerate() {
                out.push(f(
                    ["Reserved1", "Reserved2", "Reserved3", "Reserved4"][i],
                    "UInt32",
                    u32_at(p, host(off, 3)).ok_or_else(short)?.to_string(),
                ));
            }
            out.push(f("FileName", "UnicodeString", name));
            if fname_at + n < p.len() {
                out.push(f(
                    "(unparsed tail)",
                    "Binary",
                    hex_bytes(&p[fname_at + n..]),
                ));
            }
            let name = event_name(group, opcode).unwrap_or("Image").to_string();
            Ok(Some((name, out)))
        }
        _ => Ok(None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn process_v4_64bit() {
        let mut p = Vec::new();
        p.extend_from_slice(&0xFFFF_8000u64.to_le_bytes()); // key
        p.extend_from_slice(&1234u32.to_le_bytes());
        p.extend_from_slice(&4u32.to_le_bytes());
        p.extend_from_slice(&1u32.to_le_bytes());
        p.extend_from_slice(&259u32.to_le_bytes());
        p.extend_from_slice(&0x1AAu64.to_le_bytes()); // DTB
        p.extend_from_slice(&0u32.to_le_bytes()); // flags
        p.extend_from_slice(&[0xAA; 16]); // TOKEN_USER
        p.extend_from_slice(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]); // S-1-5-18
        p.extend_from_slice(b"cmd.exe\0");
        for s in ["cmd /c x", "", ""] {
            for u in s.encode_utf16() {
                p.extend_from_slice(&u.to_le_bytes());
            }
            p.extend_from_slice(&[0, 0]);
        }
        let (name, fields) = decode(3, 1, 4, 8, &p).unwrap().unwrap();
        assert_eq!(name, "Process/Start");
        let get = |n: &str| fields.iter().find(|f| f.name == n).unwrap().value.clone();
        assert_eq!(get("ProcessId"), "1234");
        assert_eq!(get("ParentId"), "4");
        assert_eq!(get("UserSID"), "S-1-5-18");
        assert_eq!(get("ImageFileName"), "cmd.exe");
        assert_eq!(get("CommandLine"), "cmd /c x");
        assert!(!fields.iter().any(|f| f.name == "(unparsed tail)"));
        assert!(decode(3, 1, 4, 8, &p[..30]).is_err());
        assert!(decode(3, 11, 4, 8, &p).unwrap().is_none());
    }
}

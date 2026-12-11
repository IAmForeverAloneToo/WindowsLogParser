//! Outlook personal folders files (`.pst`) and offline folders files
//! (`.ost`), the formats `[MS-PST]` describes. See docs/pst.md for the times
//! WLP places on the timeline, the samples and how it was checked against
//! libpff (pypff) and libpst (readpst).
//!
//! Read with `outlook-pst-ost` 1.3.0 (library `outlook_pst`): Microsoft's
//! `outlook-pst` 1.2.0 plus fixes for real-world files and the 4 KiB page
//! layout of Outlook 2013 and later OSTs, built from vendor/outlook-pst-ost
//! with the one change in vendor/outlook-pst-ost.patch (an attachment's data
//! is read only when asked for, so naming an attachment never loads it).
//!
//! The file is only ever opened read-only: WLP never calls the crate's
//! `open`, which also opens a write handle, only `read_from` with a handle
//! WLP opened for reading.
//!
//! Messages are found the way libpff and libpst find them, by walking the
//! node B-tree ([MS-PST] 2.2.2.7.7.4) and taking every normal message node
//! with its parent folder, not by reading each folder's contents table, so
//! memory does not grow with the size of a folder. Folder names come from
//! the folders' hierarchy tables. Each message is read for a fixed set of
//! properties only (never its body or attachment data), and the store is
//! reopened every [`MESSAGES_PER_OPEN`] messages so the crate's B-tree page
//! caches stay bounded.
//!
//! One event per time a message records: submitted (sent), delivered
//! (received), created and last modified, and for appointments their
//! scheduled start and end. A message with none of them gets one event with
//! a missing time, so every message is on the timeline.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

use serde_json::{json, Map, Value};

use crate::artifacts::{Emitter, Stats};
use crate::evtx_source::Sink;
use crate::model::{Severity, SourceRef};
use crate::timefmt::TimeField;

pub const ARTIFACT: &str = "outlook_pst";
pub const DECODER: &str = "outlook-pst-ost 1.3.0 with vendor/outlook-pst-ost.patch";
pub const DECODER_SOURCE: &str = "vendor/outlook-pst-ost (crates.io outlook-pst-ost 1.3.0, SHA-256 83722b792776c835b53bbdcc5bc781a0fc7c35e6e7266c593fa4af3dcb0475ab, plus vendor/outlook-pst-ost.patch)";

/// The store is reopened after this many messages, dropping the crate's
/// B-tree page caches (which otherwise keep every page they have read).
pub const MESSAGES_PER_OPEN: u64 = 512;
/// Recipients written per message; the rest are counted.
pub const MAX_RECIPIENTS: usize = 500;
/// Attachments written per message; the rest are counted.
pub const MAX_ATTACHMENTS: usize = 500;
/// Characters kept of one text property; a longer value is cut and the cut
/// is recorded in the event's `truncated` list.
pub const MAX_TEXT: usize = 32 * 1024;
/// Damage reports written per kind; the rest are counted in one line.
const MAX_PROBLEMS: usize = 100;
/// Node B-tree depth WLP follows; [MS-PST] B-trees are a few levels deep,
/// so a deeper one is damaged (or a loop).
const MAX_BTREE_DEPTH: usize = 16;

/// `[MS-PST]` 2.2.2.6 HEADER: `dwMagic`, "!BDN".
pub const MAGIC: [u8; 4] = *b"!BDN";

// [MS-OXPROPS] property IDs (tags without their type).
const PID_MESSAGE_CLASS: u16 = 0x001A;
const PID_SUBJECT: u16 = 0x0037;
const PID_CLIENT_SUBMIT_TIME: u16 = 0x0039;
const PID_SENT_REPRESENTING_NAME: u16 = 0x0042;
const PID_SENDER_NAME: u16 = 0x0C1A;
const PID_SENDER_EMAIL_ADDRESS: u16 = 0x0C1F;
const PID_DISPLAY_BCC: u16 = 0x0E02;
const PID_DISPLAY_CC: u16 = 0x0E03;
const PID_DISPLAY_TO: u16 = 0x0E04;
const PID_MESSAGE_DELIVERY_TIME: u16 = 0x0E06;
const PID_MESSAGE_FLAGS: u16 = 0x0E07;
const PID_MESSAGE_SIZE: u16 = 0x0E08;
const PID_HAS_ATTACHMENTS: u16 = 0x0E1B;
const PID_INTERNET_MESSAGE_ID: u16 = 0x1035;
const PID_DISPLAY_NAME: u16 = 0x3001;
const PID_EMAIL_ADDRESS: u16 = 0x3003;
const PID_CREATION_TIME: u16 = 0x3007;
const PID_LAST_MODIFICATION_TIME: u16 = 0x3008;
const PID_RECIPIENT_TYPE: u16 = 0x0C15;
const PID_SMTP_ADDRESS: u16 = 0x39FE;
const PID_ATTACH_SIZE: u16 = 0x0E20;
const PID_ATTACH_FILENAME: u16 = 0x3704;
const PID_ATTACH_METHOD: u16 = 0x3705;
const PID_ATTACH_LONG_FILENAME: u16 = 0x3707;
const PID_ATTACH_MIME_TAG: u16 = 0x370E;
const PID_PST_PASSWORD: u16 = 0x67FF;

/// `PSETID_Appointment` {00062002-0000-0000-C000-000000000046}
/// ([MS-OXPROPS] 1.3.2), in the byte order a PST stores a GUID.
const PSETID_APPOINTMENT: [u8; 16] = [
    0x02, 0x20, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46,
];
/// `PidLidAppointmentStartWhole` and `PidLidAppointmentEndWhole`
/// ([MS-OXPROPS] 2.29 and 2.14), `PidLidLocation` (2.159).
const LID_APPOINTMENT_START_WHOLE: u32 = 0x820D;
const LID_APPOINTMENT_END_WHOLE: u32 = 0x820E;
const LID_LOCATION: u32 = 0x8208;

const MESSAGE_PROPS: [u16; 18] = [
    PID_MESSAGE_CLASS,
    PID_SUBJECT,
    PID_CLIENT_SUBMIT_TIME,
    PID_SENT_REPRESENTING_NAME,
    PID_SENDER_NAME,
    PID_SENDER_EMAIL_ADDRESS,
    PID_DISPLAY_BCC,
    PID_DISPLAY_CC,
    PID_DISPLAY_TO,
    PID_MESSAGE_DELIVERY_TIME,
    PID_MESSAGE_FLAGS,
    PID_MESSAGE_SIZE,
    PID_HAS_ATTACHMENTS,
    PID_INTERNET_MESSAGE_ID,
    PID_CREATION_TIME,
    PID_LAST_MODIFICATION_TIME,
    PID_DISPLAY_NAME,
    PID_EMAIL_ADDRESS,
];
const ATTACHMENT_PROPS: [u16; 8] = [
    PID_ATTACH_SIZE,
    PID_ATTACH_FILENAME,
    PID_ATTACH_METHOD,
    PID_ATTACH_LONG_FILENAME,
    PID_ATTACH_MIME_TAG,
    PID_DISPLAY_NAME,
    PID_CREATION_TIME,
    PID_LAST_MODIFICATION_TIME,
];

/// The times WLP places on the timeline: (event kind, time field, property).
const MESSAGE_TIMES: [(&str, &str, u16); 4] = [
    (
        "submitted",
        "PidTagClientSubmitTime",
        PID_CLIENT_SUBMIT_TIME,
    ),
    (
        "delivered",
        "PidTagMessageDeliveryTime",
        PID_MESSAGE_DELIVERY_TIME,
    ),
    ("created", "PidTagCreationTime", PID_CREATION_TIME),
    (
        "modified",
        "PidTagLastModificationTime",
        PID_LAST_MODIFICATION_TIME,
    ),
];
const FIELD_START: &str = "PidLidAppointmentStartWhole";
const FIELD_END: &str = "PidLidAppointmentEndWhole";
const FIELD_NONE: &str = "none";

/// What a file turned out to be.
#[derive(Debug)]
pub enum Outcome {
    /// Read (perhaps with errors, reported in errors.jsonl).
    Read,
    /// The file could not be opened or read at all.
    Unreadable(String),
    /// Does not start with a PST header WLP can read; the reason.
    NotPst(String),
    /// A PST or OST whose blocks are encrypted (not just encoded); the reason.
    Encrypted(String),
    /// A valid header, but the store could not be opened; the reason.
    Damaged(String),
}

/// The facts of a `[MS-PST]` 2.2.2.6 HEADER that WLP reads itself, before
/// the decoder: enough to name the format and refuse what cannot be read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeaderInfo {
    /// `wMagicClient`: "SM" for a PST, "SO" for an OST, "AB" for a PAB.
    pub client: [u8; 2],
    /// `wVer`: 14 or 15 ANSI, 23 Unicode, 36 Unicode with 4 KiB pages.
    pub version: u16,
    /// `bCryptMethod`: 0 none, 1 permute, 2 cyclic, 0x10 Windows
    /// Information Protection.
    pub crypt_method: u8,
    /// `ROOT.ibFileEof` ([MS-PST] 2.2.2.5): the size the file should have.
    /// The ROOT sits at 0xA4 in the ANSI header and 0xB4 in the Unicode one,
    /// so the field is at 0xA8 (4 bytes) or 0xB8 (8 bytes); libpff's format
    /// notes call it the "Total file size" at offsets 168 and 184.
    pub file_eof: Option<u64>,
}

impl HeaderInfo {
    pub fn format(&self) -> String {
        let kind = match &self.client {
            b"SM" => "PST",
            b"SO" => "OST",
            b"AB" => "PAB",
            _ => "unknown client",
        };
        let layout = match self.version {
            14 | 15 => "ANSI",
            23 => "Unicode",
            36 => "Unicode with 4 KiB pages",
            37 => "Unicode, Windows Information Protection capable",
            _ => "unknown version",
        };
        format!("{kind} ({layout}, wVer {})", self.version)
    }

    pub fn crypt_name(&self) -> &'static str {
        match self.crypt_method {
            0x00 => "none",
            0x01 => "permute",
            0x02 => "cyclic",
            0x10 => "Windows Information Protection",
            _ => "unknown",
        }
    }
}

/// Reads the header fields WLP checks itself ([MS-PST] 2.2.2.6): `dwMagic`
/// at 0, `wMagicClient` at 8, `wVer` at 10, and `bCryptMethod` at 0x1CD in
/// the ANSI header (wVer 14, 15) or 0x201 in the Unicode one (wVer 23 or
/// more, the same place in the 4 KiB layout).
pub fn read_header(head: &[u8]) -> Result<HeaderInfo, String> {
    if head.len() < 12 || head[..4] != MAGIC {
        return Err("does not start with the PST header signature !BDN".into());
    }
    let client = [head[8], head[9]];
    let version = u16::from_le_bytes([head[10], head[11]]);
    let at = match version {
        14 | 15 => 0x1CD,
        v if v >= 23 => 0x201,
        v => {
            return Err(format!(
                "PST header version (wVer) {v} is not one [MS-PST] defines"
            ))
        }
    };
    let crypt_method = *head
        .get(at)
        .ok_or_else(|| format!("the file ends inside the PST header ({} bytes)", head.len()))?;
    let file_eof = if at == 0x1CD {
        head.get(0xA8..0xAC)
            .map(|b| u64::from(u32::from_le_bytes(b.try_into().unwrap())))
    } else {
        head.get(0xB8..0xC0)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()))
    };
    Ok(HeaderInfo {
        client,
        version,
        crypt_method,
        file_eof,
    })
}

/// Bytes of the file's start that [`read_header`] needs (the Unicode header
/// is 564 bytes).
pub const HEADER_BYTES: u64 = 564;

/// True when the file starts with the PST header signature.
pub fn has_signature(path: &Path) -> bool {
    let mut b = [0u8; 4];
    File::open(path)
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
        && b == MAGIC
}

/// True for a `.pst` or `.ost` file name (ignoring case).
pub fn is_store_name(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase();
    name.ends_with(".pst") || name.ends_with(".ost")
}

/// Windows-1252, the code page libpff uses for 8-bit strings by default
/// (`LIBPFF_CODEPAGE_WINDOWS_1252` in libpff_io_handle.c). The five bytes
/// the code page leaves undefined become U+FFFD.
pub fn decode_cp1252(b: &[u8]) -> String {
    const HIGH: [char; 32] = [
        '\u{20AC}', '\u{FFFD}', '\u{201A}', '\u{0192}', '\u{201E}', '\u{2026}', '\u{2020}',
        '\u{2021}', '\u{02C6}', '\u{2030}', '\u{0160}', '\u{2039}', '\u{0152}', '\u{FFFD}',
        '\u{017D}', '\u{FFFD}', '\u{FFFD}', '\u{2018}', '\u{2019}', '\u{201C}', '\u{201D}',
        '\u{2022}', '\u{2013}', '\u{2014}', '\u{02DC}', '\u{2122}', '\u{0161}', '\u{203A}',
        '\u{0153}', '\u{FFFD}', '\u{017E}', '\u{0178}',
    ];
    b.iter()
        .map(|&c| match c {
            0x80..=0x9F => HIGH[usize::from(c - 0x80)],
            c => char::from(c),
        })
        .collect()
}

/// A property value as WLP uses it.
#[derive(Debug, Clone, PartialEq)]
pub enum Val {
    Text(String),
    Time(i64),
    Int(i64),
    Bool(bool),
    Bytes(Vec<u8>),
    /// A variable-size property whose heap reference is 0: present, with no
    /// data. libpff reports the same entry with no value; for a string it is
    /// the empty string.
    Empty,
    /// A type WLP does not use; its name.
    Other(String),
}

impl Val {
    fn text(&self) -> Option<&str> {
        match self {
            Val::Text(s) => Some(s),
            Val::Empty => Some(""),
            _ => None,
        }
    }
    fn int(&self) -> Option<i64> {
        match self {
            Val::Int(i) => Some(*i),
            _ => None,
        }
    }
}

/// One node of the node B-tree.
#[derive(Debug, Clone, Copy)]
pub struct Node {
    pub nid: u32,
    pub parent: Option<u32>,
}

/// A damaged part of the file the walk could not read.
#[derive(Debug, Clone)]
pub struct Problem {
    pub code: &'static str,
    pub message: String,
    pub file_offset: Option<u64>,
}

/// A message as read.
#[derive(Debug, Default)]
pub struct MessageData {
    pub props: BTreeMap<u16, Val>,
    pub attachments: Vec<Result<BTreeMap<u16, Val>, String>>,
    pub attachment_rows: usize,
    pub recipients: Vec<BTreeMap<u16, Val>>,
    pub recipient_rows: usize,
    pub problems: Vec<String>,
}

/// One named property mapping: (property set GUID, numeric name, property ID).
pub type NamedProp = ([u8; 16], u32, u16);

/// What WLP needs from the decoder, the same for the ANSI and Unicode
/// layouts (two implementations generated by `flavor!`).
pub trait StoreReader {
    /// Walk the node B-tree from a fresh read-only handle, calling `visit`
    /// on every leaf entry; returns what could not be read.
    fn walk(&self, visit: &mut dyn FnMut(Node)) -> Vec<Problem>;
    /// Rows of a hierarchy table: (child folder node ID, display name).
    fn hierarchy(&self, nid: u32) -> io::Result<Vec<(u32, Option<String>)>>;
    /// The message store's properties.
    fn store_props(&self) -> BTreeMap<u16, Val>;
    /// The named property map's numeric entries.
    fn named(&self) -> io::Result<Vec<NamedProp>>;
    /// One message, for `props` only, with its recipients and attachments.
    fn message(&self, nid: u32, props: &[u16]) -> io::Result<MessageData>;
    /// Drop every cache by opening the store again.
    fn reopen(&mut self) -> io::Result<()>;
}

fn convert(v: &outlook_pst::ltp::prop_context::PropertyValue) -> Val {
    use outlook_pst::ltp::prop_context::PropertyValue as P;
    match v {
        P::Unicode(s) => Val::Text(String::from_utf16_lossy(s.buffer())),
        P::String8(s) => Val::Text(decode_cp1252(s.buffer())),
        P::Time(t) => Val::Time(*t),
        P::Integer16(i) => Val::Int(i64::from(*i)),
        P::Integer32(i) => Val::Int(i64::from(*i)),
        P::Integer64(i) => Val::Int(*i),
        P::Boolean(b) => Val::Bool(*b),
        P::Binary(b) => Val::Bytes(b.buffer().to_vec()),
        P::Null => Val::Empty,
        other => Val::Other(format!(
            "{:?}",
            outlook_pst::ltp::prop_type::PropertyType::from(other)
        )),
    }
}

use outlook_pst::ltp::table_context::TableRowColumnValue;

/// One table row: its row ID and the wanted columns it has.
type Row = (u32, BTreeMap<u16, Val>);

fn table_rows(
    tc: &dyn outlook_pst::ltp::table_context::TableContext,
    wanted: &[u16],
    limit: usize,
) -> io::Result<(Vec<Row>, usize)> {
    let ctx = tc.context();
    let mut out = Vec::new();
    let mut n = 0;
    for row in tc.rows_matrix() {
        n += 1;
        if out.len() >= limit {
            continue;
        }
        let mut m = BTreeMap::new();
        for (col, v) in ctx.columns().iter().zip(row.columns(ctx)?) {
            if !wanted.contains(&col.prop_id()) {
                continue;
            }
            match v {
                // A heap reference of 0 holds no data (the property context
                // reader treats it the same way); reading it would fail the
                // whole table.
                Some(TableRowColumnValue::Heap(h)) if u32::from(h) == 0 => {
                    m.insert(col.prop_id(), Val::Empty);
                }
                Some(v) => {
                    m.insert(
                        col.prop_id(),
                        convert(&tc.read_column(&v, col.prop_type())?),
                    );
                }
                None => {}
            }
        }
        out.push((u32::from(row.id()), m));
    }
    Ok((out, n))
}

macro_rules! flavor {
    ($m:ident, $Pst:ident, $Store:ident, $Msg:ident, $Att:ident, $Nbt:ident, $Tc:ident) => {
        pub mod $m {
            use super::*;
            use outlook_pst::ltp::table_context::$Tc;
            use outlook_pst::messaging::attachment::{$Att, Attachment};
            use outlook_pst::messaging::message::{$Msg, Message};
            use outlook_pst::messaging::named_prop::{NamedPropertyGuid, NamedPropertyId};
            use outlook_pst::messaging::store::{$Store, Store};
            use outlook_pst::ndb::block_ref::BlockRef;
            use outlook_pst::ndb::byte_index::ByteIndex;
            use outlook_pst::ndb::header::Header;
            use outlook_pst::ndb::node_id::NodeId;
            use outlook_pst::ndb::page::{
                BTreePage, BTreePageEntry, NodeBTreeEntry, RootBTreePage, $Nbt,
            };
            use outlook_pst::ndb::root::Root;
            use outlook_pst::{$Pst, PstFile};
            use std::rc::Rc;

            pub struct Reader {
                path: std::path::PathBuf,
                store: Rc<$Store>,
            }

            fn open_store(path: &Path) -> io::Result<Rc<$Store>> {
                let pst = $Pst::read_from(Box::new(File::open(path)?))?;
                $Store::read(Rc::new(pst))
            }

            pub fn open(path: &Path) -> io::Result<Reader> {
                Ok(Reader {
                    path: path.to_path_buf(),
                    store: open_store(path)?,
                })
            }

            /// The header parses as this layout (the crate's own checks,
            /// including both header CRCs).
            pub fn header_ok(path: &Path) -> io::Result<()> {
                $Pst::read_from(Box::new(File::open(path)?)).map(|_| ())
            }

            impl StoreReader for Reader {
                fn walk(&self, visit: &mut dyn FnMut(Node)) -> Vec<Problem> {
                    let mut problems = Vec::new();
                    let pst = match File::open(&self.path).and_then(|f| $Pst::read_from(Box::new(f))) {
                        Ok(p) => p,
                        Err(e) => {
                            problems.push(Problem {
                                code: "pst.node_btree",
                                message: format!("cannot open the file again to walk the node B-tree: {e}"),
                                file_offset: None,
                            });
                            return problems;
                        }
                    };
                    let root = *pst.header().root().node_btree();
                    let mut guard = match pst.reader().lock() {
                        Ok(g) => g,
                        Err(_) => return problems,
                    };
                    let f = &mut *guard;
                    let mut seen = HashSet::new();
                    // (page, depth, level the parent expects or None at the root)
                    let mut stack = vec![(root, 0usize, None::<u8>)];
                    while let Some((pref, depth, want_level)) = stack.pop() {
                        let offset: u64 = pref.index().index().into();
                        if !seen.insert(offset) {
                            problems.push(Problem {
                                code: "pst.node_btree",
                                message: format!("node B-tree page at offset {offset} is referenced twice (a loop or damage); read once"),
                                file_offset: Some(offset),
                            });
                            continue;
                        }
                        if depth > MAX_BTREE_DEPTH {
                            problems.push(Problem {
                                code: "pst.node_btree",
                                message: format!("node B-tree deeper than {MAX_BTREE_DEPTH} levels at offset {offset}; not followed"),
                                file_offset: Some(offset),
                            });
                            continue;
                        }
                        let page = match $Nbt::read(f, pref) {
                            Ok(p) => p,
                            Err(e) => {
                                problems.push(Problem {
                                    code: "pst.node_btree",
                                    message: format!("node B-tree page at offset {offset} cannot be read ({e}); the nodes under it are not read"),
                                    file_offset: Some(offset),
                                });
                                continue;
                            }
                        };
                        match page {
                            RootBTreePage::Intermediate(p, ..) => {
                                let level = p.level();
                                if want_level.is_some_and(|w| w != level) || level == 0 {
                                    problems.push(Problem {
                                        code: "pst.node_btree",
                                        message: format!("node B-tree page at offset {offset} has level {level}, not the {} its parent implies; the nodes under it are not read", want_level.map_or("non-zero level".to_string(), |w| w.to_string())),
                                        file_offset: Some(offset),
                                    });
                                    continue;
                                }
                                // pushed in reverse so the walk visits keys in order
                                for e in p.entries().iter().rev() {
                                    stack.push((e.block(), depth + 1, Some(level - 1)));
                                }
                            }
                            RootBTreePage::Leaf(p) => {
                                if want_level.is_some_and(|w| w != 0) {
                                    problems.push(Problem {
                                        code: "pst.node_btree",
                                        message: format!("node B-tree leaf page at offset {offset} where its parent implies level {}; read anyway", want_level.unwrap_or(0)),
                                        file_offset: Some(offset),
                                    });
                                }
                                for e in p.entries() {
                                    visit(Node {
                                        nid: u32::from(e.node()),
                                        parent: e.parent().map(u32::from),
                                    });
                                }
                            }
                        }
                    }
                    problems
                }

                fn hierarchy(&self, nid: u32) -> io::Result<Vec<(u32, Option<String>)>> {
                    let entry = self.store_pst_node(nid)?;
                    let tc = $Tc::read(self.store.clone(), entry)?;
                    let (rows, _) = table_rows(&*tc, &[PID_DISPLAY_NAME], usize::MAX)?;
                    Ok(rows
                        .into_iter()
                        .map(|(id, m)| (id, m.get(&PID_DISPLAY_NAME).and_then(|v| v.text().map(str::to_string))))
                        .collect())
                }

                fn store_props(&self) -> BTreeMap<u16, Val> {
                    self.store
                        .properties()
                        .iter()
                        .map(|(k, v)| (*k, convert(v)))
                        .collect()
                }

                fn named(&self) -> io::Result<Vec<NamedProp>> {
                    let map = self.store.named_property_map()?;
                    let p = map.properties();
                    let guids = p.stream_guid()?;
                    let mut out = Vec::new();
                    for e in p.stream_entry()? {
                        let NamedPropertyId::Number(lid) = e.id() else { continue };
                        let guid = match e.guid() {
                            NamedPropertyGuid::GuidIndex(i) => match guids.get(usize::from(i)) {
                                Some(g) => {
                                    let mut b = [0u8; 16];
                                    b[..4].copy_from_slice(&g.data1().to_le_bytes());
                                    b[4..6].copy_from_slice(&g.data2().to_le_bytes());
                                    b[6..8].copy_from_slice(&g.data3().to_le_bytes());
                                    b[8..].copy_from_slice(g.data4());
                                    b
                                }
                                None => continue,
                            },
                            _ => continue,
                        };
                        out.push((guid, lid, e.prop_id()));
                    }
                    Ok(out)
                }

                fn message(&self, nid: u32, props: &[u16]) -> io::Result<MessageData> {
                    let entry_id = self.store.properties().make_entry_id(NodeId::from(nid))?;
                    let msg = $Msg::read(self.store.clone(), &entry_id, Some(props))?;
                    let mut out = MessageData {
                        props: msg.properties().iter().map(|(k, v)| (*k, convert(v))).collect(),
                        ..Default::default()
                    };
                    if let Some(t) = msg.recipient_table() {
                        match table_rows(&**t, &[PID_RECIPIENT_TYPE, PID_DISPLAY_NAME, PID_EMAIL_ADDRESS, PID_SMTP_ADDRESS], MAX_RECIPIENTS) {
                            Ok((rows, n)) => {
                                out.recipients = rows.into_iter().map(|(_, m)| m).collect();
                                out.recipient_rows = n;
                            }
                            Err(e) => out.problems.push(format!("recipient table cannot be read: {e}")),
                        }
                    }
                    if let Some(t) = msg.attachment_table() {
                        match table_rows(&**t, &[], MAX_ATTACHMENTS) {
                            Ok((rows, n)) => {
                                out.attachment_rows = n;
                                for (id, _) in rows {
                                    let a = $Att::read(msg.clone(), NodeId::from(id), Some(&ATTACHMENT_PROPS))
                                        .map(|a| a.properties().iter().map(|(k, v)| (*k, convert(v))).collect())
                                        .map_err(|e| format!("attachment 0x{id:08X} cannot be read: {e}"));
                                    out.attachments.push(a);
                                }
                            }
                            Err(e) => out.problems.push(format!("attachment table cannot be read: {e}")),
                        }
                    }
                    Ok(out)
                }

                fn reopen(&mut self) -> io::Result<()> {
                    self.store = open_store(&self.path)?;
                    Ok(())
                }
            }

            impl Reader {
                fn store_pst_node(&self, nid: u32) -> io::Result<<$Pst as PstFile>::NodeBTreeEntry> {
                    // A fresh handle, so a lookup never shares the store's cache.
                    let pst = $Pst::read_from(Box::new(File::open(&self.path)?))?;
                    pst.read_node(NodeId::from(nid))
                }
            }
        }
    };
}

flavor!(
    unicode,
    UnicodePstFile,
    UnicodeStore,
    UnicodeMessage,
    UnicodeAttachment,
    UnicodeNodeBTree,
    UnicodeTableContext
);
flavor!(
    ansi,
    AnsiPstFile,
    AnsiStore,
    AnsiMessage,
    AnsiAttachment,
    AnsiNodeBTree,
    AnsiTableContext
);

fn nid_text(nid: u32) -> String {
    format!("0x{nid:08X}")
}

const NID_ROOT_FOLDER: u32 = 0x122;
const NID_TYPE_MASK: u32 = 0x1F;
const NID_TYPE_NORMAL_FOLDER: u32 = 0x02;
const NID_TYPE_SEARCH_FOLDER: u32 = 0x03;
const NID_TYPE_NORMAL_MESSAGE: u32 = 0x04;
const NID_TYPE_ASSOCIATED_MESSAGE: u32 = 0x08;
const NID_TYPE_HIERARCHY_TABLE: u32 = 0x0D;

/// Folder paths from the hierarchy tables: folder node ID -> (parent, name).
struct Folders {
    by_nid: HashMap<u32, (u32, Option<String>)>,
}

impl Folders {
    /// The path below the root folder, `/`-separated; a folder whose name
    /// is unknown is written as `(folder 0x...)`. None when the folder is
    /// in no hierarchy table WLP could read.
    fn path(&self, nid: u32) -> Option<String> {
        if nid == NID_ROOT_FOLDER {
            return Some(String::new());
        }
        let mut parts = Vec::new();
        let mut cur = nid;
        for _ in 0..64 {
            let (parent, name) = self.by_nid.get(&cur)?;
            parts.push(
                name.clone()
                    .unwrap_or_else(|| format!("(folder {})", nid_text(cur))),
            );
            if *parent == NID_ROOT_FOLDER || *parent == cur {
                parts.reverse();
                return Some(parts.join("/"));
            }
            cur = *parent;
        }
        None
    }
}

fn text_value(v: Option<&Val>, truncated: &mut Vec<&'static str>, name: &'static str) -> Value {
    match v {
        Some(Val::Text(s)) => {
            if s.chars().count() > MAX_TEXT {
                truncated.push(name);
                Value::String(s.chars().take(MAX_TEXT).collect())
            } else {
                Value::String(s.clone())
            }
        }
        Some(Val::Empty) => Value::String(String::new()),
        Some(other) => Value::String(format!("{other:?}")),
        None => Value::Null,
    }
}

/// PidTagSubject without its prefix marker. [MS-PST] 2.5.3.1.1.1: when the
/// first character is 1, the second gives the length of the subject prefix
/// and the text proper starts after those two characters (libpff and libpst
/// both drop them).
fn subject(v: Option<&Val>) -> Option<Val> {
    match v {
        Some(Val::Text(s)) if s.starts_with('\u{1}') => {
            Some(Val::Text(s.chars().skip(2).collect()))
        }
        other => other.cloned(),
    }
}

fn time_value(v: Option<&Val>) -> Value {
    match v {
        Some(Val::Time(t)) => {
            let f = TimeField::from_filetime(*t as u64, "");
            match f.value {
                Some(s) => Value::String(s),
                None => Value::String(format!("{} ({})", t, f.reason.unwrap_or_default())),
            }
        }
        Some(other) => Value::String(format!("{other:?}")),
        None => Value::Null,
    }
}

/// Read one PST or OST file and write its events.
pub fn process<S: Sink>(
    path: &Path,
    src: &SourceRef,
    sink: &mut S,
) -> io::Result<(Stats, Outcome)> {
    let mut head = Vec::with_capacity(HEADER_BYTES as usize);
    if let Err(e) = File::open(path).and_then(|f| f.take(HEADER_BYTES).read_to_end(&mut head)) {
        return Ok((Stats::default(), Outcome::Unreadable(e.to_string())));
    }
    let header = match read_header(&head) {
        Ok(h) => h,
        // With the signature it is a store that is damaged or of a layout
        // WLP does not know; without it, not a store.
        Err(why) if head.starts_with(&MAGIC) => {
            return Ok((Stats::default(), Outcome::Damaged(why)))
        }
        Err(why) => return Ok((Stats::default(), Outcome::NotPst(why))),
    };
    let stats = Stats {
        format: header.format(),
        ..Default::default()
    };
    if header.client == *b"AB" {
        return Ok((
            stats,
            Outcome::NotPst(
                "a Personal Address Book (wMagicClient \"AB\"), not a mail store; not decoded"
                    .into(),
            ),
        ));
    }
    if header.client != *b"SM" && header.client != *b"SO" {
        return Ok((
            stats,
            Outcome::NotPst(format!(
                "PST header with an unknown client signature (wMagicClient {:?}); not decoded",
                String::from_utf8_lossy(&header.client)
            )),
        ));
    }
    if header.crypt_method == 0x10 {
        return Ok((
            stats,
            Outcome::Encrypted("its blocks are encrypted with Windows Information Protection (bCryptMethod 0x10), which needs the key of the account and device that wrote it; not decoded".into()),
        ));
    }
    if header.crypt_method > 0x02 {
        return Ok((
            stats,
            Outcome::Damaged(format!(
                "unknown block encoding (bCryptMethod 0x{:02X})",
                header.crypt_method
            )),
        ));
    }
    if header.version == 37 {
        // [MS-PST] 2.2.2.6: wVer 37 marks a file written by an Outlook that
        // supports Windows Information Protection. The decoder reads wVer 14,
        // 15, 23 and 36 and refuses 37, and no public wVer 37 store exists to
        // test a reader against.
        return Ok((
            stats,
            Outcome::Damaged(format!(
                "{} is a layout the decoder does not read (it reads wVer 14, 15, 23 and 36); not decoded",
                header.format()
            )),
        ));
    }
    // A store cut short: the header records the size it should have.
    let size = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
    let truncated = header.file_eof.filter(|&eof| size < eof).map(|eof| {
        format!(
            "the file is {size} bytes but its header records {eof} (ROOT ibFileEof): it was cut short and everything past byte {size} is missing"
        )
    });
    let ansi = header.version < 23;
    let opened: io::Result<Box<dyn StoreReader>> = if ansi {
        ansi::header_ok(path)
            .and_then(|_| ansi::open(path).map(|r| Box::new(r) as Box<dyn StoreReader>))
    } else {
        unicode::header_ok(path)
            .and_then(|_| unicode::open(path).map(|r| Box::new(r) as Box<dyn StoreReader>))
    };
    let mut reader = match opened {
        Ok(r) => r,
        Err(e) => {
            let also = truncated.map(|t| format!("; {t}")).unwrap_or_default();
            return Ok((
                stats,
                Outcome::Damaged(format!(
                    "the {} cannot be opened: {e}{also}",
                    header.format()
                )),
            ));
        }
    };
    let mut em = Emitter::new(src, sink);
    em.stats = stats;
    if let Some(t) = truncated {
        em.error(Severity::Error, "decode", "pst.truncated", t, None)?;
    }
    read_store(&mut *reader, &header, &mut em)?;
    Ok((em.stats, Outcome::Read))
}

struct Counter {
    reported: BTreeMap<&'static str, usize>,
    suppressed: BTreeMap<&'static str, usize>,
}

impl Counter {
    fn report<S: Sink>(
        &mut self,
        em: &mut Emitter<'_, S>,
        severity: Severity,
        code: &'static str,
        message: String,
        file_offset: Option<u64>,
    ) -> io::Result<()> {
        let n = self.reported.entry(code).or_default();
        if *n >= MAX_PROBLEMS {
            *self.suppressed.entry(code).or_default() += 1;
            return Ok(());
        }
        *n += 1;
        em.error(severity, "decode", code, message, file_offset)
    }
}

fn read_store<S: Sink>(
    r: &mut dyn StoreReader,
    header: &HeaderInfo,
    em: &mut Emitter<'_, S>,
) -> io::Result<()> {
    let mut problems = Counter {
        reported: BTreeMap::new(),
        suppressed: BTreeMap::new(),
    };
    // Pass 1: every node, to find the folders and their hierarchy tables.
    let mut counts: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut hierarchy_tables = Vec::new();
    let mut parents: HashMap<u32, u32> = HashMap::new();
    // 12 bytes per message: the only part of the walk kept whole.
    let mut messages: Vec<Node> = Vec::new();
    let mut nodes = 0u64;
    let walk_problems = r.walk(&mut |n: Node| {
        nodes += 1;
        let kind = match n.nid & NID_TYPE_MASK {
            NID_TYPE_NORMAL_FOLDER => {
                if let Some(p) = n.parent {
                    parents.insert(n.nid, p);
                }
                "folders"
            }
            NID_TYPE_SEARCH_FOLDER => "search_folders",
            NID_TYPE_NORMAL_MESSAGE => {
                messages.push(n);
                "messages"
            }
            NID_TYPE_ASSOCIATED_MESSAGE => "associated_messages",
            NID_TYPE_HIERARCHY_TABLE => {
                hierarchy_tables.push(n.nid);
                "hierarchy_tables"
            }
            _ => return,
        };
        *counts.entry(kind).or_default() += 1;
    });
    for p in &walk_problems {
        problems.report(
            em,
            Severity::Error,
            p.code,
            p.message.clone(),
            p.file_offset,
        )?;
    }
    let mut folders = Folders {
        by_nid: HashMap::new(),
    };
    for ht in &hierarchy_tables {
        let parent = (ht & !NID_TYPE_MASK) | NID_TYPE_NORMAL_FOLDER;
        match r.hierarchy(*ht) {
            Ok(rows) => {
                for (child, name) in rows {
                    folders.by_nid.insert(child, (parent, name));
                }
            }
            Err(e) => problems.report(
                em,
                Severity::Warning,
                "pst.hierarchy_table",
                format!(
                    "hierarchy table {} of folder {} cannot be read ({e}); its subfolders are named by node ID",
                    nid_text(*ht),
                    nid_text(parent)
                ),
                None,
            )?,
        }
    }
    // A folder in no readable hierarchy table still has its NBT parent.
    for (nid, parent) in &parents {
        folders.by_nid.entry(*nid).or_insert((*parent, None));
    }
    let store = r.store_props();
    let display_name = store
        .get(&PID_DISPLAY_NAME)
        .and_then(Val::text)
        .map(str::to_string);
    // [MS-PST] 2.4.3.3 (PST Password Security): a nonzero PidTagPstPassword
    // is the CRC of a password Outlook asks for; it protects nothing on disk.
    // That page is about PST files. The OST samples carry 0xFFFFFFFF there and
    // open with no password, so for an OST the value is shown and not read as
    // a password.
    let password_value = store
        .get(&PID_PST_PASSWORD)
        .and_then(Val::int)
        .map(|p| p as u32);
    let password_protected = if &header.client == b"SM" {
        Value::from(password_value.is_some_and(|p| p != 0))
    } else {
        Value::Null
    };

    // Named properties of appointments.
    let mut props: Vec<u16> = MESSAGE_PROPS.to_vec();
    let (mut start_id, mut end_id, mut location_id) = (None, None, None);
    match r.named() {
        Ok(named) => {
            for (guid, lid, id) in named {
                if guid != PSETID_APPOINTMENT {
                    continue;
                }
                match lid {
                    LID_APPOINTMENT_START_WHOLE => start_id = Some(id),
                    LID_APPOINTMENT_END_WHOLE => end_id = Some(id),
                    LID_LOCATION => location_id = Some(id),
                    _ => {}
                }
            }
        }
        Err(e) => problems.report(
            em,
            Severity::Warning,
            "pst.named_properties",
            format!("the named property map cannot be read ({e}); appointment start and end times are not read"),
            None,
        )?,
    }
    props.extend([start_id, end_id, location_id].into_iter().flatten());

    // Pass 2: the messages, one at a time.
    let mut read = 0u64;
    let mut attachments = 0u64;
    let mut recipients = 0u64;
    let mut orphans = 0u64;
    let mut failed = 0u64;
    let mut reopen_failed = None;
    let mut batch_error: Option<io::Error> = None;
    for n in messages.iter() {
        if read > 0 && read.is_multiple_of(MESSAGES_PER_OPEN) {
            if let Err(e) = r.reopen() {
                reopen_failed = Some(e.to_string());
                break;
            }
        }
        read += 1;
        let folder_nid = n.parent;
        let folder = folder_nid.and_then(|f| folders.path(f));
        if folder.is_none() {
            orphans += 1;
        }
        let m = match r.message(n.nid, &props) {
            Ok(m) => m,
            Err(e) => {
                failed += 1;
                problems.report(
                    em,
                    Severity::Error,
                    "pst.message",
                    format!("message {} cannot be read: {e}", nid_text(n.nid)),
                    None,
                )?;
                continue;
            }
        };
        for p in &m.problems {
            problems.report(
                em,
                Severity::Warning,
                "pst.message_table",
                format!("message {}: {p}", nid_text(n.nid)),
                None,
            )?;
        }
        attachments += m.attachment_rows as u64;
        recipients += m.recipient_rows as u64;
        if let Err(e) = emit_message(
            em,
            &mut problems,
            n,
            folder,
            &m,
            start_id,
            end_id,
            location_id,
        ) {
            batch_error = Some(e);
            break;
        }
    }
    if let Some(e) = batch_error {
        return Err(e);
    }
    if let Some(e) = reopen_failed {
        problems.report(
            em,
            Severity::Error,
            "pst.reopen",
            format!(
                "the store could not be opened again after {read} messages ({e}); the remaining {} messages are not read",
                messages.len() as u64 - read
            ),
            None,
        )?;
    }
    for (code, n) in problems.suppressed.clone() {
        em.error(
            Severity::Warning,
            "decode",
            "pst.more_problems",
            format!("{n} more {code} problem(s) not written separately"),
            None,
        )?;
    }
    em.stats.records = read;
    em.stats.pst = Some(json!({
        "client": String::from_utf8_lossy(&header.client),
        "version": header.version,
        "encoding": header.crypt_name(),
        "display_name": display_name,
        "password_protected": password_protected,
        "password_property": password_value.map(|p| format!("0x{p:08X}")),
        "nodes": nodes,
        "node_counts": counts,
        "folders_named": folders.by_nid.len(),
        "messages_read": read - failed,
        "messages_failed": failed,
        "messages_without_folder": orphans,
        "attachments": attachments,
        "recipients": recipients,
        "store_opens": 1 + read.saturating_sub(1) / MESSAGES_PER_OPEN,
    }));
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn emit_message<S: Sink>(
    em: &mut Emitter<'_, S>,
    problems: &mut Counter,
    n: &Node,
    folder: Option<String>,
    m: &MessageData,
    start_id: Option<u16>,
    end_id: Option<u16>,
    location_id: Option<u16>,
) -> io::Result<()> {
    let p = &m.props;
    let mut truncated = Vec::new();
    let class = p.get(&PID_MESSAGE_CLASS).and_then(Val::text).unwrap_or("");
    let is_appointment = class.to_ascii_lowercase().starts_with("ipm.appointment");
    let mut times = Map::new();
    for (_, field, id) in MESSAGE_TIMES {
        times.insert(field.into(), time_value(p.get(&id)));
    }
    if is_appointment {
        times.insert(
            FIELD_START.into(),
            time_value(start_id.and_then(|i| p.get(&i))),
        );
        times.insert(FIELD_END.into(), time_value(end_id.and_then(|i| p.get(&i))));
    }
    let flags = p.get(&PID_MESSAGE_FLAGS).and_then(Val::int);
    let mut atts = Vec::new();
    for (i, a) in m.attachments.iter().enumerate() {
        match a {
            Ok(a) => atts.push(json!({
                "index": i,
                "long_filename": text_value(a.get(&PID_ATTACH_LONG_FILENAME), &mut truncated, "attachment long_filename"),
                "filename": text_value(a.get(&PID_ATTACH_FILENAME), &mut truncated, "attachment filename"),
                "display_name": text_value(a.get(&PID_DISPLAY_NAME), &mut truncated, "attachment display_name"),
                "size": a.get(&PID_ATTACH_SIZE).and_then(Val::int),
                "method": a.get(&PID_ATTACH_METHOD).and_then(Val::int),
                "mime_type": text_value(a.get(&PID_ATTACH_MIME_TAG), &mut truncated, "attachment mime_type"),
                "PidTagCreationTime": time_value(a.get(&PID_CREATION_TIME)),
                "PidTagLastModificationTime": time_value(a.get(&PID_LAST_MODIFICATION_TIME)),
            })),
            Err(e) => {
                atts.push(json!({"index": i, "error": e}));
                problems.report(
                    em,
                    Severity::Warning,
                    "pst.attachment",
                    format!("message {}: {e}", nid_text(n.nid)),
                    None,
                )?;
            }
        }
    }
    let recips: Vec<Value> = m
        .recipients
        .iter()
        .map(|r| {
            json!({
                "type": match r.get(&PID_RECIPIENT_TYPE).and_then(Val::int).map(|t| t & 0x0F) {
                    Some(1) => Value::from("to"),
                    Some(2) => Value::from("cc"),
                    Some(3) => Value::from("bcc"),
                    Some(t) => Value::from(t),
                    None => Value::Null,
                },
                "name": text_value(r.get(&PID_DISPLAY_NAME), &mut Vec::new(), ""),
                "email_address": text_value(r.get(&PID_EMAIL_ADDRESS), &mut Vec::new(), ""),
                "smtp_address": text_value(r.get(&PID_SMTP_ADDRESS), &mut Vec::new(), ""),
            })
        })
        .collect();
    let body = json!({
        "kind": Value::Null, // set per event below
        "node_id": nid_text(n.nid),
        "folder_node_id": n.parent.map(nid_text),
        "folder": folder,
        "message_class": text_value(p.get(&PID_MESSAGE_CLASS), &mut truncated, "message_class"),
        "subject": text_value(subject(p.get(&PID_SUBJECT)).as_ref(), &mut truncated, "subject"),
        "sender_name": text_value(p.get(&PID_SENDER_NAME), &mut truncated, "sender_name"),
        "sender_email_address": text_value(p.get(&PID_SENDER_EMAIL_ADDRESS), &mut truncated, "sender_email_address"),
        "sent_representing_name": text_value(p.get(&PID_SENT_REPRESENTING_NAME), &mut truncated, "sent_representing_name"),
        "display_to": text_value(p.get(&PID_DISPLAY_TO), &mut truncated, "display_to"),
        "display_cc": text_value(p.get(&PID_DISPLAY_CC), &mut truncated, "display_cc"),
        "display_bcc": text_value(p.get(&PID_DISPLAY_BCC), &mut truncated, "display_bcc"),
        "internet_message_id": text_value(p.get(&PID_INTERNET_MESSAGE_ID), &mut truncated, "internet_message_id"),
        "location": if is_appointment { text_value(location_id.and_then(|i| p.get(&i)), &mut truncated, "location") } else { Value::Null },
        "message_flags": flags,
        "read": flags.map(|f| f & 0x01 != 0),
        "unsent": flags.map(|f| f & 0x08 != 0),
        "message_size": p.get(&PID_MESSAGE_SIZE).and_then(Val::int),
        "has_attachments": match p.get(&PID_HAS_ATTACHMENTS) { Some(Val::Bool(b)) => Value::from(*b), _ => Value::Null },
        "times": times,
        "attachment_count": m.attachment_rows,
        "attachments": atts,
        "attachments_not_listed": m.attachment_rows.saturating_sub(m.attachments.len()),
        "recipient_count": m.recipient_rows,
        "recipients": recips,
        "recipients_not_listed": m.recipient_rows.saturating_sub(m.recipients.len()),
        "truncated": truncated,
    });
    let mut slots: Vec<(&'static str, &'static str, Option<&Val>)> = MESSAGE_TIMES
        .iter()
        .map(|(k, f, id)| (*k, *f, p.get(id)))
        .collect();
    if is_appointment {
        slots.push((
            "appointment_start",
            FIELD_START,
            start_id.and_then(|i| p.get(&i)),
        ));
        slots.push(("appointment_end", FIELD_END, end_id.and_then(|i| p.get(&i))));
    }
    let mut wrote = false;
    for (kind, field, v) in slots {
        let time = match v {
            Some(Val::Time(t)) => TimeField::from_filetime(*t as u64, field),
            Some(other) => {
                let mut t = TimeField::missing("the property is not a time (PtypTime)", field);
                t.status = crate::timefmt::TimeStatus::Invalid;
                t.raw = Some(format!("{other:?}"));
                t
            }
            None => continue,
        };
        emit_one(em, n, kind, time, &body)?;
        wrote = true;
    }
    if !wrote {
        let time = TimeField::missing(
            "the message records none of PidTagClientSubmitTime, PidTagMessageDeliveryTime, PidTagCreationTime and PidTagLastModificationTime",
            FIELD_NONE,
        );
        emit_one(em, n, "no_time", time, &body)?;
    }
    Ok(())
}

fn emit_one<S: Sink>(
    em: &mut Emitter<'_, S>,
    n: &Node,
    kind: &'static str,
    time: TimeField,
    body: &Value,
) -> io::Result<()> {
    let mut b = body.clone();
    b["kind"] = Value::from(kind);
    let mut loc = Map::new();
    loc.insert("node_id".into(), Value::from(nid_text(n.nid)));
    em.event(time, loc, kind, b, Vec::new())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_fields() {
        let mut h = vec![0u8; 564];
        h[..4].copy_from_slice(b"!BDN");
        h[8..10].copy_from_slice(b"SM");
        h[10..12].copy_from_slice(&23u16.to_le_bytes());
        h[0x201] = 1;
        h[0xB8..0xC0].copy_from_slice(&271_360u64.to_le_bytes());
        let i = read_header(&h).unwrap();
        assert_eq!(i.version, 23);
        assert_eq!(i.file_eof, Some(271_360));
        assert_eq!(i.crypt_name(), "permute");
        assert_eq!(i.format(), "PST (Unicode, wVer 23)");
        h[10..12].copy_from_slice(&14u16.to_le_bytes());
        h[0x1CD] = 2;
        h[0xA8..0xAC].copy_from_slice(&65_536u32.to_le_bytes());
        let i = read_header(&h).unwrap();
        assert_eq!(i.crypt_name(), "cyclic");
        assert_eq!(i.file_eof, Some(65_536));
        assert_eq!(i.format(), "PST (ANSI, wVer 14)");
        h[10..12].copy_from_slice(&36u16.to_le_bytes());
        h[8..10].copy_from_slice(b"SO");
        h[0x201] = 0x10;
        let i = read_header(&h).unwrap();
        assert_eq!(i.crypt_name(), "Windows Information Protection");
        assert_eq!(i.format(), "OST (Unicode with 4 KiB pages, wVer 36)");
        assert!(read_header(b"!BDN").is_err());
        assert!(read_header(&h[..300]).is_err());
        h[0] = b'?';
        assert!(read_header(&h).is_err());
    }

    #[test]
    fn subject_prefix_marker() {
        // [MS-PST] 2.5.3.1.1.1: 0x01, then the prefix length plus one, then the text
        let t = |s: &str| subject(Some(&Val::Text(s.into())));
        assert_eq!(t("\u{1}\u{5}RE: SUB"), Some(Val::Text("RE: SUB".into())));
        assert_eq!(t("\u{1}\u{1}Hello"), Some(Val::Text("Hello".into())));
        assert_eq!(t("Plain"), Some(Val::Text("Plain".into())));
        assert_eq!(subject(Some(&Val::Empty)), Some(Val::Empty));
        assert_eq!(subject(None), None);
    }

    #[test]
    fn cp1252() {
        assert_eq!(
            decode_cp1252(b"caf\xe9 \x80 \x93x\x94"),
            "café € \u{201C}x\u{201D}"
        );
        assert_eq!(decode_cp1252(&[0x81]), "\u{FFFD}");
    }

    #[test]
    fn store_names() {
        assert!(is_store_name("Users/a/Outlook/a@b.com.OST"));
        assert!(is_store_name("archive.pst"));
        assert!(!is_store_name("a.pst.txt"));
    }

    #[test]
    fn folder_paths() {
        let mut f = Folders {
            by_nid: HashMap::new(),
        };
        f.by_nid
            .insert(0x8022, (NID_ROOT_FOLDER, Some("Top".into())));
        f.by_nid.insert(0x8042, (0x8022, Some("Inbox".into())));
        f.by_nid.insert(0x8062, (0x8042, None));
        f.by_nid.insert(0x9002, (0x9002, Some("Loop".into())));
        assert_eq!(
            f.path(0x8062).as_deref(),
            Some("Top/Inbox/(folder 0x00008062)")
        );
        assert_eq!(f.path(NID_ROOT_FOLDER).as_deref(), Some(""));
        assert_eq!(f.path(0x9002).as_deref(), Some("Loop"));
        assert_eq!(f.path(0x1234), None);
    }
}

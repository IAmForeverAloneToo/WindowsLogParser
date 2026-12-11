//! The ETL container: buffers, the record headers inside them, the log file
//! header in the first record, and the conversion of record times to UTC.
//!
//! Layouts are taken from Microsoft's documentation of the structures that
//! have a public form (TRACE_LOGFILE_HEADER, EVENT_TRACE_HEADER, EVENT_HEADER,
//! EVENT_HEADER_EXTENDED_DATA_ITEM, EVENT_DESCRIPTOR) and, for the parts
//! Microsoft does not document (the buffer header and the kernel's compact
//! record headers), from two independent public readers, dissect.etl and
//! Airbus CERT's etl-parser, which agree on them. docs/etl.md lists every
//! source per field and what Windows' own reader (tracerpt) was used to
//! confirm in CI.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};

/// WMI_BUFFER_HEADER: every buffer starts with one.
pub const BUFFER_HEADER_LEN: usize = 0x48;
/// The largest buffer WLP reads. ETW buffers are a few KiB to a few MiB;
/// a larger declared size is damage or not an ETL file.
pub const MAX_BUFFER: u32 = 64 << 20;

pub const BUFFER_FLAG_FLUSH_MARKER: u16 = 0x0001;
pub const BUFFER_FLAG_EVENTS_LOST: u16 = 0x0002;
pub const BUFFER_FLAG_BUFFER_LOST: u16 = 0x0004;
pub const BUFFER_FLAG_PROC_INDEX: u16 = 0x0020;
pub const BUFFER_FLAG_COMPRESSED: u16 = 0x0040;

pub fn u16_at(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(at..at + 2)?.try_into().ok()?))
}
pub fn u32_at(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(at..at + 4)?.try_into().ok()?))
}
pub fn u64_at(b: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(at..at + 8)?.try_into().ok()?))
}

/// A GUID as stored by Windows (Data1..3 little-endian), shown as
/// `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` like EVTX's provider GUIDs.
pub fn guid_at(b: &[u8], at: usize) -> Option<String> {
    let g = b.get(at..at + 16)?;
    Some(format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        u32::from_le_bytes(g[0..4].try_into().ok()?),
        u16::from_le_bytes(g[4..6].try_into().ok()?),
        u16::from_le_bytes(g[6..8].try_into().ok()?),
        g[8],
        g[9],
        g[10],
        g[11],
        g[12],
        g[13],
        g[14],
        g[15]
    ))
}

pub const NULL_GUID: &str = "{00000000-0000-0000-0000-000000000000}";

/// One buffer as read from the file.
#[derive(Debug)]
pub struct Buffer {
    /// Counted from 0 in file order.
    pub index: u64,
    pub file_offset: u64,
    /// BufferSize: the buffer's size in the file (for a compressed buffer,
    /// its compressed size; the next buffer starts this many bytes on).
    pub size: u32,
    pub saved_offset: u32,
    /// Offset 0x30: how many bytes of the buffer (header included) hold
    /// records. For a compressed buffer, the size once decompressed.
    pub filled: u32,
    pub processor: u16,
    pub flags: u16,
    pub buffer_type: u16,
    /// The buffer's bytes from offset 0x48 to the end of its records,
    /// decompressed when the buffer was compressed.
    pub data: Vec<u8>,
}

impl Buffer {
    pub fn compressed(&self) -> bool {
        self.flags & BUFFER_FLAG_COMPRESSED != 0
    }
}

#[derive(Debug)]
pub enum BufferError {
    /// The rest of the file cannot be read as buffers (stops reading).
    Fatal { file_offset: u64, message: String },
    /// This buffer cannot be decoded; reading goes on with the next one.
    Skip { file_offset: u64, message: String },
}

pub struct BufferReader {
    file: File,
    pub len: u64,
    pub pos: u64,
    pub index: u64,
    /// Bytes at the end of the file after the last buffer: a zero-filled
    /// tail (a preallocated file) is counted here, not reported as damage.
    pub zero_tail: u64,
}

impl BufferReader {
    pub fn open(path: &std::path::Path) -> io::Result<BufferReader> {
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        Ok(BufferReader {
            file,
            len,
            pos: 0,
            index: 0,
            zero_tail: 0,
        })
    }

    fn rest_is_zero(&mut self) -> io::Result<bool> {
        self.file.seek(SeekFrom::Start(self.pos))?;
        let mut buf = vec![0u8; 1 << 16];
        let mut left = self.len - self.pos;
        while left > 0 {
            let n = buf.len().min(left as usize);
            self.file.read_exact(&mut buf[..n])?;
            if buf[..n].iter().any(|b| *b != 0) {
                return Ok(false);
            }
            left -= n as u64;
        }
        Ok(true)
    }

    /// The next buffer; `None` at the end of the file.
    pub fn next_buffer(&mut self) -> io::Result<Option<Result<Buffer, BufferError>>> {
        if self.pos >= self.len {
            return Ok(None);
        }
        let at = self.pos;
        let left = self.len - at;
        if left < BUFFER_HEADER_LEN as u64 {
            if self.rest_is_zero()? {
                self.zero_tail = left;
                self.pos = self.len;
                return Ok(None);
            }
            self.pos = self.len;
            return Ok(Some(Err(BufferError::Fatal {
                file_offset: at,
                message: format!(
                    "{left} bytes after the last buffer: too few for a buffer header ({BUFFER_HEADER_LEN} bytes)"
                ),
            })));
        }
        self.file.seek(SeekFrom::Start(at))?;
        let mut hdr = [0u8; BUFFER_HEADER_LEN];
        self.file.read_exact(&mut hdr)?;
        let size = u32_at(&hdr, 0).unwrap_or(0);
        if size == 0 && self.rest_is_zero()? {
            self.zero_tail = left;
            self.pos = self.len;
            return Ok(None);
        }
        if (size as usize) < BUFFER_HEADER_LEN || size > MAX_BUFFER || size as u64 > left {
            self.pos = self.len;
            return Ok(Some(Err(BufferError::Fatal {
                file_offset: at,
                message: format!(
                    "buffer {} declares {size} bytes (must be {BUFFER_HEADER_LEN} to {MAX_BUFFER} and fit the {left} bytes left in the file); the rest of the file is not read",
                    self.index
                ),
            })));
        }
        let index = self.index;
        self.index += 1;
        self.pos = at + size as u64;
        let filled = u32_at(&hdr, 0x30).unwrap_or(0);
        let flags = u16_at(&hdr, 0x34).unwrap_or(0);
        let mut raw = vec![0u8; size as usize - BUFFER_HEADER_LEN];
        self.file.read_exact(&mut raw)?;
        let mut b = Buffer {
            index,
            file_offset: at,
            size,
            saved_offset: u32_at(&hdr, 4).unwrap_or(0),
            filled,
            processor: u16_at(&hdr, 0x28).unwrap_or(0),
            flags,
            buffer_type: u16_at(&hdr, 0x36).unwrap_or(0),
            data: Vec::new(),
        };
        if b.compressed() {
            if (filled as usize) < BUFFER_HEADER_LEN || filled > MAX_BUFFER {
                return Ok(Some(Err(BufferError::Skip {
                    file_offset: at,
                    message: format!(
                        "compressed buffer {index} declares {filled} bytes once decompressed; not decoded"
                    ),
                })));
            }
            let limit = filled as usize - BUFFER_HEADER_LEN;
            match super::xpress::decompress(&raw, limit) {
                Ok(d) => b.data = d,
                Err(e) => {
                    return Ok(Some(Err(BufferError::Skip {
                        file_offset: at,
                        message: format!("compressed buffer {index} cannot be decompressed: {e}"),
                    })))
                }
            }
        } else {
            let end = (filled as usize).clamp(BUFFER_HEADER_LEN, size as usize);
            raw.truncate(end - BUFFER_HEADER_LEN);
            b.data = raw;
        }
        Ok(Some(Ok(b)))
    }
}

/// Header types: the third byte of a record's first 32 bits when its top
/// byte is 0xC0 (dissect.etl and etl-parser name the same values).
pub const HT_SYSTEM32: u8 = 0x01;
pub const HT_SYSTEM64: u8 = 0x02;
pub const HT_COMPACT32: u8 = 0x03;
pub const HT_COMPACT64: u8 = 0x04;
pub const HT_FULL_HEADER32: u8 = 0x0A;
pub const HT_INSTANCE32: u8 = 0x0B;
pub const HT_PERFINFO32: u8 = 0x10;
pub const HT_PERFINFO64: u8 = 0x11;
pub const HT_EVENT_HEADER32: u8 = 0x12;
pub const HT_EVENT_HEADER64: u8 = 0x13;
pub const HT_FULL_HEADER64: u8 = 0x14;
pub const HT_INSTANCE64: u8 = 0x15;

/// What kind of header a record has, as WLP reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordKind {
    /// SYSTEM_TRACE_HEADER: kernel event with thread, process and CPU times.
    System,
    /// The compact form of the system header (no CPU times).
    CompactSystem,
    /// PERFINFO_TRACE_HEADER: kernel event with a time only.
    PerfInfo,
    /// EVENT_HEADER: manifest-based or TraceLogging event (Windows Vista on).
    EventHeader,
    /// EVENT_TRACE_HEADER: classic (MOF) event from a user-mode provider.
    Classic,
    /// EVENT_INSTANCE_GUID_HEADER: classic event with instance identifiers.
    Instance,
    /// TraceMessage (WPP) record.
    Message,
}

impl RecordKind {
    pub fn as_str(self) -> &'static str {
        match self {
            RecordKind::System => "system",
            RecordKind::CompactSystem => "compact_system",
            RecordKind::PerfInfo => "perfinfo",
            RecordKind::EventHeader => "event_header",
            RecordKind::Classic => "classic",
            RecordKind::Instance => "instance",
            RecordKind::Message => "message",
        }
    }
}

/// One EVENT_HEADER_EXTENDED_DATA_ITEM as stored in the file: a u16 size of
/// the item (header included, a multiple of 8), the u16 type, a u16 whose bit
/// 0 says another item follows, and the u16 size of the data.
#[derive(Debug, Clone)]
pub struct ExtItem<'a> {
    pub ext_type: u16,
    pub data: &'a [u8],
}

#[derive(Debug, Clone)]
pub struct Record<'a> {
    /// Offset of the record from the start of its buffer.
    pub offset: usize,
    pub size: usize,
    pub kind: RecordKind,
    pub header_type: u8,
    pub pointer_size: u8,
    /// The record's clock value as written (converted with [`Clock`]).
    pub raw_time: Option<u64>,
    pub thread_id: Option<u32>,
    pub process_id: Option<u32>,
    /// Provider GUID written in the record (event, classic and instance
    /// headers, and messages that carry one).
    pub provider_guid: Option<String>,
    /// Kernel headers: the hook id's group and type (opcode).
    pub group: Option<u8>,
    pub opcode: Option<u8>,
    pub version: Option<u16>,
    pub event_id: Option<u16>,
    pub channel: Option<u8>,
    pub level: Option<u8>,
    pub task: Option<u16>,
    pub keywords: Option<u64>,
    pub activity_id: Option<String>,
    pub header_flags: Option<u16>,
    pub event_property: Option<u16>,
    pub kernel_time: Option<u32>,
    pub user_time: Option<u32>,
    pub message_sequence: Option<u32>,
    pub ext: Vec<ExtItem<'a>>,
    pub payload: &'a [u8],
}

impl<'a> Record<'a> {
    fn new(offset: usize, size: usize, kind: RecordKind, header_type: u8) -> Record<'a> {
        Record {
            offset,
            size,
            kind,
            header_type,
            pointer_size: if matches!(
                header_type,
                HT_SYSTEM64
                    | HT_COMPACT64
                    | HT_PERFINFO64
                    | HT_EVENT_HEADER64
                    | HT_FULL_HEADER64
                    | HT_INSTANCE64
            ) {
                8
            } else {
                4
            },
            raw_time: None,
            thread_id: None,
            process_id: None,
            provider_guid: None,
            group: None,
            opcode: None,
            version: None,
            event_id: None,
            channel: None,
            level: None,
            task: None,
            keywords: None,
            activity_id: None,
            header_flags: None,
            event_property: None,
            kernel_time: None,
            user_time: None,
            message_sequence: None,
            ext: Vec::new(),
            payload: &[],
        }
    }
}

/// Why a buffer's records stop before its end.
#[derive(Debug)]
pub struct RecordError {
    pub offset: usize,
    pub message: String,
}

pub const EVENT_HEADER_FLAG_EXTENDED_INFO: u16 = 0x0001;
pub const EVENT_HEADER_FLAG_STRING_ONLY: u16 = 0x0004;
pub const EVENT_HEADER_FLAG_TRACE_MESSAGE: u16 = 0x0008;
pub const EVENT_HEADER_FLAG_CLASSIC_HEADER: u16 = 0x0100;

/// TraceMessage flags (evntrace.h TRACE_MESSAGE_*), the second u16 of a
/// message record: which optional fields follow its 8-byte header, in this
/// order.
const MSG_SEQUENCE: u16 = 0x0001;
const MSG_GUID: u16 = 0x0002;
const MSG_COMPONENTID: u16 = 0x0004;
const MSG_TIMESTAMP: u16 = 0x0008;
const MSG_SYSTEMINFO: u16 = 0x0020;

fn align8(n: usize) -> usize {
    (n + 7) & !7
}

/// Parse one record at `off` in a buffer's data, where `data[0]` is the
/// buffer's byte 0x48. `Ok(None)` is the end of the records.
pub fn parse_record(data: &[u8], off: usize) -> Result<Option<Record<'_>>, RecordError> {
    let err = |m: String| RecordError {
        offset: off + BUFFER_HEADER_LEN,
        message: m,
    };
    if off + 4 > data.len() {
        return Ok(None);
    }
    let marker = u32_at(data, off).unwrap_or(0);
    if marker == 0xFFFF_FFFF {
        return Ok(None);
    }
    let flags = (marker >> 24) as u8;
    let buf_off = off + BUFFER_HEADER_LEN;
    let rest = &data[off..];
    let need = |n: usize, what: &str| -> Result<(), RecordError> {
        if rest.len() < n {
            Err(err(format!(
                "{what} record header needs {n} bytes, {} left in the buffer",
                rest.len()
            )))
        } else {
            Ok(())
        }
    };
    let (mut rec, min) = if flags == 0xC0 {
        let ht = (marker >> 16) as u8;
        match ht {
            HT_SYSTEM32 | HT_SYSTEM64 | HT_COMPACT32 | HT_COMPACT64 | HT_PERFINFO32
            | HT_PERFINFO64 => {
                need(8, "kernel")?;
                let size = u16_at(rest, 4).unwrap_or(0) as usize;
                let hook = u16_at(rest, 6).unwrap_or(0);
                let (kind, min) = match ht {
                    HT_SYSTEM32 | HT_SYSTEM64 => (RecordKind::System, 0x20),
                    HT_COMPACT32 | HT_COMPACT64 => (RecordKind::CompactSystem, 0x18),
                    _ => (RecordKind::PerfInfo, 0x10),
                };
                let mut r = Record::new(buf_off, size, kind, ht);
                r.version = Some(marker as u16);
                r.group = Some((hook >> 8) as u8);
                r.opcode = Some(hook as u8);
                if size >= min {
                    if kind == RecordKind::PerfInfo {
                        r.raw_time = u64_at(rest, 8);
                    } else {
                        r.thread_id = u32_at(rest, 8);
                        r.process_id = u32_at(rest, 12);
                        r.raw_time = u64_at(rest, 16);
                        if kind == RecordKind::System {
                            r.kernel_time = u32_at(rest, 24);
                            r.user_time = u32_at(rest, 28);
                        }
                    }
                }
                (r, min)
            }
            HT_EVENT_HEADER32 | HT_EVENT_HEADER64 => {
                let size = (marker & 0xFFFF) as usize;
                let mut r = Record::new(buf_off, size, RecordKind::EventHeader, ht);
                if size >= 0x50 && rest.len() >= 0x50 {
                    let hf = u16_at(rest, 4).unwrap_or(0);
                    r.header_flags = Some(hf);
                    r.event_property = u16_at(rest, 6);
                    r.thread_id = u32_at(rest, 8);
                    r.process_id = u32_at(rest, 12);
                    r.raw_time = u64_at(rest, 16);
                    r.provider_guid = guid_at(rest, 0x18);
                    r.event_id = u16_at(rest, 0x28);
                    r.version = rest.get(0x2A).map(|v| *v as u16);
                    r.channel = rest.get(0x2B).copied();
                    r.level = rest.get(0x2C).copied();
                    r.opcode = rest.get(0x2D).copied();
                    r.task = u16_at(rest, 0x2E);
                    r.keywords = u64_at(rest, 0x30);
                    r.kernel_time = u32_at(rest, 0x38);
                    r.user_time = u32_at(rest, 0x3C);
                    r.activity_id = guid_at(rest, 0x40);
                }
                (r, 0x50)
            }
            HT_FULL_HEADER32 | HT_FULL_HEADER64 => {
                let size = (marker & 0xFFFF) as usize;
                let mut r = Record::new(buf_off, size, RecordKind::Classic, ht);
                if size >= 0x30 && rest.len() >= 0x30 {
                    r.opcode = rest.get(4).copied();
                    r.level = rest.get(5).copied();
                    r.version = u16_at(rest, 6);
                    r.thread_id = u32_at(rest, 8);
                    r.process_id = u32_at(rest, 12);
                    r.raw_time = u64_at(rest, 16);
                    r.provider_guid = guid_at(rest, 0x18);
                    r.kernel_time = u32_at(rest, 0x28);
                    r.user_time = u32_at(rest, 0x2C);
                }
                (r, 0x30)
            }
            HT_INSTANCE32 | HT_INSTANCE64 => {
                let size = (marker & 0xFFFF) as usize;
                let mut r = Record::new(buf_off, size, RecordKind::Instance, ht);
                if size >= 0x48 && rest.len() >= 0x48 {
                    r.opcode = rest.get(4).copied();
                    r.level = rest.get(5).copied();
                    r.version = u16_at(rest, 6);
                    r.thread_id = u32_at(rest, 8);
                    r.process_id = u32_at(rest, 12);
                    r.raw_time = u64_at(rest, 16);
                    r.provider_guid = guid_at(rest, 0x18);
                }
                (r, 0x48)
            }
            other => {
                return Err(err(format!(
                    "record header type 0x{other:02X} (marker 0x{marker:08X}) is not one WLP reads; the rest of this buffer is not read"
                )))
            }
        }
    } else if flags & 0xF0 == 0x90 {
        // TraceMessage: u16 size, u16 marker (0x9000 | ...), u16 message
        // number, u16 flags, then the optional fields.
        need(8, "message")?;
        let size = u16_at(rest, 0).unwrap_or(0) as usize;
        let mut r = Record::new(buf_off, size, RecordKind::Message, 0x0F);
        r.event_id = u16_at(rest, 4);
        let props = u16_at(rest, 6).unwrap_or(0);
        r.header_flags = Some(props);
        let mut p = 8usize;
        let lim = size.min(rest.len());
        if props & MSG_SEQUENCE != 0 && p + 4 <= lim {
            r.message_sequence = u32_at(rest, p);
            p += 4;
        }
        if props & MSG_GUID != 0 && props & MSG_COMPONENTID == 0 && p + 16 <= lim {
            r.provider_guid = guid_at(rest, p);
            p += 16;
        } else if props & MSG_COMPONENTID != 0 && p + 4 <= lim {
            p += 4;
        }
        if props & MSG_TIMESTAMP != 0 && p + 8 <= lim {
            r.raw_time = u64_at(rest, p);
            p += 8;
        }
        if props & MSG_SYSTEMINFO != 0 && p + 8 <= lim {
            r.thread_id = u32_at(rest, p);
            r.process_id = u32_at(rest, p + 4);
            p += 8;
        }
        if size >= p {
            r.payload = &rest[p..lim];
        }
        (r, 8)
    } else {
        return Err(err(format!(
            "no record header at this offset (marker 0x{marker:08X}); the rest of this buffer is not read"
        )));
    };
    if rec.size < min {
        return Err(err(format!(
            "{} record declares {} bytes, less than its {min}-byte header; the rest of this buffer is not read",
            rec.kind.as_str(),
            rec.size
        )));
    }
    if rec.size > rest.len() {
        return Err(err(format!(
            "{} record declares {} bytes but the buffer has {} left; the rest of this buffer is not read",
            rec.kind.as_str(),
            rec.size,
            rest.len()
        )));
    }
    let body = &rest[..rec.size];
    match rec.kind {
        RecordKind::Message => {}
        RecordKind::EventHeader => {
            let mut p = 0x50;
            if rec.header_flags.unwrap_or(0) & EVENT_HEADER_FLAG_EXTENDED_INFO != 0 {
                loop {
                    let (Some(isz), Some(t), Some(link), Some(dsz)) = (
                        u16_at(body, p),
                        u16_at(body, p + 2),
                        u16_at(body, p + 4),
                        u16_at(body, p + 6),
                    ) else {
                        return Err(err("extended data item header runs past the record".into()));
                    };
                    let (isz, dsz) = (isz as usize, dsz as usize);
                    if isz < 8 || isz % 8 != 0 || dsz > isz - 8 || p + isz > body.len() {
                        return Err(err(format!(
                            "extended data item at record offset {p} declares {isz} bytes with {dsz} of data; the record is not read"
                        )));
                    }
                    rec.ext.push(ExtItem {
                        ext_type: t,
                        data: &body[p + 8..p + 8 + dsz],
                    });
                    p += isz;
                    if link & 1 == 0 {
                        break;
                    }
                }
            }
            rec.payload = &body[p..];
        }
        RecordKind::System | RecordKind::CompactSystem | RecordKind::PerfInfo => {
            rec.payload = &body[min..];
        }
        RecordKind::Classic | RecordKind::Instance => rec.payload = &body[min..],
    }
    Ok(Some(rec))
}

/// Offset of the record after one of `size` bytes at `off`.
pub fn next_offset(off: usize, size: usize) -> usize {
    off + align8(size)
}

/// TRACE_LOGFILE_HEADER, the payload of the first record of the first buffer
/// (a system record with hook id 0x0000).
#[derive(Debug, Clone, Default)]
pub struct LogfileHeader {
    pub buffer_size: u32,
    pub version: u32,
    pub provider_version: u32,
    pub processors: u32,
    pub end_time: u64,
    pub timer_resolution: u32,
    pub max_file_size: u32,
    pub log_file_mode: u32,
    pub buffers_written: u32,
    pub pointer_size: u32,
    pub events_lost: u32,
    pub cpu_mhz: u32,
    pub time_zone: TimeZone,
    pub boot_time: u64,
    pub perf_freq: u64,
    pub start_time: u64,
    pub clock_type: u32,
    pub buffers_lost: u32,
    pub logger_name: String,
    pub log_file_name: String,
}

/// TIME_ZONE_INFORMATION as recorded in the header.
#[derive(Debug, Clone, Default)]
pub struct TimeZone {
    pub bias: i32,
    pub standard_name: String,
    pub standard_bias: i32,
    pub daylight_name: String,
    pub daylight_bias: i32,
    /// SYSTEMTIME fields (year, month, day of week, day, hour, minute,
    /// second, milliseconds) of the transitions, as recorded.
    pub standard_date: [u16; 8],
    pub daylight_date: [u16; 8],
}

pub fn utf16z(b: &[u8]) -> (String, usize) {
    let mut units = Vec::new();
    let mut i = 0;
    while i + 1 < b.len() {
        let u = u16::from_le_bytes([b[i], b[i + 1]]);
        i += 2;
        if u == 0 {
            return (String::from_utf16_lossy(&units), i);
        }
        units.push(u);
    }
    (String::from_utf16_lossy(&units), b.len())
}

fn systemtime(b: &[u8], at: usize) -> [u16; 8] {
    let mut s = [0u16; 8];
    for (i, v) in s.iter_mut().enumerate() {
        *v = u16_at(b, at + 2 * i).unwrap_or(0);
    }
    s
}

impl LogfileHeader {
    /// From the header record's payload; `pointer_size` from its header type.
    pub fn parse(p: &[u8], pointer_size: u8) -> Result<LogfileHeader, String> {
        let ptr = pointer_size as usize;
        let tz = 0x38 + 2 * ptr;
        let after_tz = tz + 0xB0;
        let min = after_tz + 0x20;
        if p.len() < min {
            return Err(format!(
                "log file header needs {min} bytes, the record holds {}",
                p.len()
            ));
        }
        let name32 = |at: usize| {
            let units: Vec<u16> = (0..32)
                .map(|i| u16_at(p, at + 2 * i).unwrap_or(0))
                .take_while(|u| *u != 0)
                .collect();
            String::from_utf16_lossy(&units)
        };
        let (logger_name, n) = utf16z(&p[min..]);
        let (log_file_name, _) = utf16z(&p[min + n..]);
        Ok(LogfileHeader {
            buffer_size: u32_at(p, 0).unwrap_or(0),
            version: u32_at(p, 4).unwrap_or(0),
            provider_version: u32_at(p, 8).unwrap_or(0),
            processors: u32_at(p, 0x0C).unwrap_or(0),
            end_time: u64_at(p, 0x10).unwrap_or(0),
            timer_resolution: u32_at(p, 0x18).unwrap_or(0),
            max_file_size: u32_at(p, 0x1C).unwrap_or(0),
            log_file_mode: u32_at(p, 0x20).unwrap_or(0),
            buffers_written: u32_at(p, 0x24).unwrap_or(0),
            pointer_size: u32_at(p, 0x2C).unwrap_or(0),
            events_lost: u32_at(p, 0x30).unwrap_or(0),
            cpu_mhz: u32_at(p, 0x34).unwrap_or(0),
            time_zone: TimeZone {
                bias: u32_at(p, tz).unwrap_or(0) as i32,
                standard_name: name32(tz + 4),
                standard_date: systemtime(p, tz + 0x44),
                standard_bias: u32_at(p, tz + 0x54).unwrap_or(0) as i32,
                daylight_name: name32(tz + 0x58),
                daylight_date: systemtime(p, tz + 0x98),
                daylight_bias: u32_at(p, tz + 0xA8).unwrap_or(0) as i32,
            },
            boot_time: u64_at(p, after_tz).unwrap_or(0),
            perf_freq: u64_at(p, after_tz + 8).unwrap_or(0),
            start_time: u64_at(p, after_tz + 0x10).unwrap_or(0),
            clock_type: u32_at(p, after_tz + 0x18).unwrap_or(0),
            buffers_lost: u32_at(p, after_tz + 0x1C).unwrap_or(0),
            logger_name,
            log_file_name,
        })
    }

    /// `major.minor` of the Windows version that wrote the file (the low two
    /// bytes of Version).
    pub fn os_version(&self) -> String {
        format!("{}.{}", self.version & 0xFF, (self.version >> 8) & 0xFF)
    }

    pub fn clock_name(&self) -> &'static str {
        match self.clock_type {
            1 => "qpc",
            2 => "system_time",
            3 => "cpu_cycle_counter",
            _ => "unknown",
        }
    }
}

/// How record times become FILETIMEs: the header's StartTime is the time of
/// the header record's own clock value, and every other record is placed
/// relative to it with the clock's frequency (TRACE_LOGFILE_HEADER
/// ReservedFlags: 1 QueryPerformanceCounter at PerfFreq, 2 system time in
/// 100 ns units, 3 CPU cycle counter at CpuSpeedInMHz).
#[derive(Debug, Clone, Copy)]
pub struct Clock {
    pub start_time: u64,
    pub start_raw: u64,
    /// Ticks per second of the raw clock (10,000,000 for system time).
    pub freq: u64,
    /// The CPU-cycle clock's frequency is only known to the MHz.
    pub approximate: bool,
}

impl Clock {
    pub fn new(h: &LogfileHeader, header_raw: u64) -> Result<Clock, String> {
        let (freq, approximate) = match h.clock_type {
            1 if h.perf_freq > 0 => (h.perf_freq, false),
            1 => return Err("the clock is QueryPerformanceCounter but PerfFreq is zero".into()),
            2 => (10_000_000, false),
            3 if h.cpu_mhz > 0 => (u64::from(h.cpu_mhz) * 1_000_000, true),
            3 => return Err("the clock is the CPU cycle counter but CpuSpeedInMHz is zero".into()),
            other => {
                return Err(format!(
                    "unknown clock type {other} in the log file header (ReservedFlags)"
                ))
            }
        };
        if h.start_time == 0 {
            return Err("the log file header's StartTime is zero".into());
        }
        Ok(Clock {
            start_time: h.start_time,
            start_raw: header_raw,
            freq,
            approximate,
        })
    }

    /// FILETIME ticks of a raw clock value (rounded down), or `None` out of
    /// range.
    pub fn filetime(&self, raw: u64) -> Option<i64> {
        let delta = i128::from(raw) - i128::from(self.start_raw);
        let ticks = (delta * 10_000_000).div_euclid(i128::from(self.freq));
        let t = i128::from(self.start_time) + ticks;
        i64::try_from(t).ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guid_text_is_windows_byte_order() {
        // Microsoft-Windows-PowerShell, {A0C1853B-5C40-4B15-8766-3CF1C58F985A}.
        let b = [
            0x3b, 0x85, 0xc1, 0xa0, 0x40, 0x5c, 0x15, 0x4b, 0x87, 0x66, 0x3c, 0xf1, 0xc5, 0x8f,
            0x98, 0x5a,
        ];
        assert_eq!(
            guid_at(&b, 0).unwrap(),
            "{A0C1853B-5C40-4B15-8766-3CF1C58F985A}"
        );
    }

    #[test]
    fn clock_conversion() {
        let c = Clock {
            start_time: 1_000_000_000,
            start_raw: 500,
            freq: 3_000_000,
            approximate: false,
        };
        assert_eq!(c.filetime(500), Some(1_000_000_000));
        // 3 raw ticks at 3 MHz = 1 us = 10 ticks.
        assert_eq!(c.filetime(503), Some(1_000_000_010));
        // Before the header: rounds down.
        assert_eq!(c.filetime(499), Some(999_999_996));
    }

    #[test]
    fn records_and_their_errors() {
        // A perfinfo record (16-byte header + 8 bytes of payload), then padding.
        let mut d = vec![0u8; 0];
        d.extend_from_slice(&2u16.to_le_bytes());
        d.push(HT_PERFINFO64);
        d.push(0xC0);
        d.extend_from_slice(&24u16.to_le_bytes());
        d.extend_from_slice(&0x0314u16.to_le_bytes());
        d.extend_from_slice(&77u64.to_le_bytes());
        d.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        d.extend_from_slice(&[0xFF; 8]);
        let r = parse_record(&d, 0).unwrap().unwrap();
        assert_eq!(r.kind, RecordKind::PerfInfo);
        assert_eq!(
            (r.group, r.opcode, r.version),
            (Some(3), Some(0x14), Some(2))
        );
        assert_eq!(r.raw_time, Some(77));
        assert_eq!(r.payload, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(r.offset, BUFFER_HEADER_LEN);
        assert!(parse_record(&d, next_offset(0, r.size)).unwrap().is_none());
        // Declared size larger than the buffer.
        let mut bad = d.clone();
        bad[4] = 200;
        assert!(parse_record(&bad, 0)
            .unwrap_err()
            .message
            .contains("200 bytes"));
        // Garbage marker.
        assert!(parse_record(&[1, 2, 3, 4, 5, 6, 7, 8], 0).is_err());
    }
}

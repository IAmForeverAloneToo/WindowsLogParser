//! TraceLogging: self-describing events whose names, field names and types
//! travel with every event in two extended data items, so they decode with
//! no manifest.
//!
//! The encoding is the one Microsoft's own TraceLogging implementations
//! write (the `tracelogging` and `tracelogging_dynamic` crates, which document
//! each InType and OutType and build the metadata byte by byte; see
//! docs/etl.md):
//!
//! - provider traits (extended item 12): u16 size, the provider name
//!   (NUL-terminated UTF-8), then traits;
//! - event schema (extended item 11): u16 size, the event tag (1 to 4 bytes,
//!   bit 7 meaning another byte follows), the event name (NUL-terminated
//!   UTF-8), then per field: its name (NUL-terminated), the InType byte (bit 7:
//!   an OutType byte follows; bits 5 and 6: 0x20 constant-count array, 0x40
//!   variable-count array, 0x60 custom), the OutType byte (bit 7: a field tag
//!   follows, 1 to 4 bytes), a u16 count for a constant-count array, and for a
//!   custom field a u16 size and that many bytes of schema;
//! - data: fields in order; a variable-count array starts with a u16 count; a
//!   struct (InType 24) carries no data and its OutType is the number of the
//!   fields that follow which belong to it.

use super::format::{guid_at, u16_at, u32_at, u64_at, utf16z};

pub const EXT_EVENT_SCHEMA_TL: u16 = 11;
pub const EXT_PROV_TRAITS: u16 = 12;

/// The provider name in a provider-traits item.
pub fn provider_name(traits: &[u8]) -> Option<String> {
    let size = u16_at(traits, 0)? as usize;
    let end = size.min(traits.len());
    let name = traits.get(2..end)?;
    let n = name.iter().position(|b| *b == 0).unwrap_or(name.len());
    Some(String::from_utf8_lossy(&name[..n]).into_owned())
}

#[derive(Debug, Clone)]
struct FieldMeta {
    name: String,
    in_type: u8,
    out_type: u8,
    /// 0, 0x20 (constant count), 0x40 (variable count) or 0x60 (custom).
    array: u8,
    ccount: u16,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    /// Dotted path for struct members, `[n]` for array elements.
    pub name: String,
    pub in_type: &'static str,
    pub value: String,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Decoded {
    pub event_name: String,
    pub fields: Vec<Field>,
}

fn cstr(b: &[u8], p: &mut usize) -> Result<String, String> {
    let rest = b.get(*p..).ok_or("schema ends early")?;
    let n = rest
        .iter()
        .position(|c| *c == 0)
        .ok_or("schema name not NUL-terminated")?;
    let s = String::from_utf8_lossy(&rest[..n]).into_owned();
    *p += n + 1;
    Ok(s)
}

fn chained(b: &[u8], p: &mut usize, max: usize) -> Result<(), String> {
    for _ in 0..max {
        let v = *b.get(*p).ok_or("schema ends inside a tag")?;
        *p += 1;
        if v & 0x80 == 0 {
            return Ok(());
        }
    }
    Err("tag longer than 4 bytes".into())
}

fn parse_schema(s: &[u8]) -> Result<(String, Vec<FieldMeta>), String> {
    let size = u16_at(s, 0).ok_or("schema shorter than 2 bytes")? as usize;
    if size > s.len() || size < 4 {
        return Err(format!(
            "schema declares {size} bytes, the item holds {}",
            s.len()
        ));
    }
    let s = &s[..size];
    let mut p = 2;
    chained(s, &mut p, 4)?;
    let name = cstr(s, &mut p)?;
    let mut fields = Vec::new();
    while p < s.len() {
        let fname = cstr(s, &mut p)?;
        let it = *s.get(p).ok_or("schema ends before a field's type")?;
        p += 1;
        let mut out = 0u8;
        if it & 0x80 != 0 {
            let ot = *s.get(p).ok_or("schema ends before an OutType")?;
            p += 1;
            out = ot & 0x7F;
            if ot & 0x80 != 0 {
                chained(s, &mut p, 4)?;
            }
        }
        let array = it & 0x60;
        let mut ccount = 0;
        if array == 0x20 {
            ccount = u16_at(s, p).ok_or("schema ends inside an array count")?;
            p += 2;
        } else if array == 0x60 {
            let n = u16_at(s, p).ok_or("schema ends inside a custom schema size")? as usize;
            p += 2 + n;
        }
        fields.push(FieldMeta {
            name: fname,
            in_type: it & 0x1F,
            out_type: out,
            array,
            ccount,
        });
    }
    Ok((name, fields))
}

pub fn in_type_name(t: u8) -> &'static str {
    match t {
        1 => "UnicodeString",
        2 => "AnsiString",
        3 => "Int8",
        4 => "UInt8",
        5 => "Int16",
        6 => "UInt16",
        7 => "Int32",
        8 => "UInt32",
        9 => "Int64",
        10 => "UInt64",
        11 => "Float",
        12 => "Double",
        13 => "Boolean",
        14 => "Binary",
        15 => "GUID",
        17 => "FILETIME",
        18 => "SYSTEMTIME",
        19 => "SID",
        20 => "HexInt32",
        21 => "HexInt64",
        22 => "CountedString",
        23 => "CountedAnsiString",
        24 => "Struct",
        25 => "CountedBinary",
        _ => "Unknown",
    }
}

// OutTypes that change how a value is shown (tracelogging crate OutType).
const OUT_STRING: u8 = 2;
const OUT_BOOLEAN: u8 = 3;
const OUT_HEX: u8 = 4;
const OUT_PORT: u8 = 7;
const OUT_IPV4: u8 = 8;
const OUT_IPV6: u8 = 9;
const OUT_WIN32ERROR: u8 = 13;
const OUT_NTSTATUS: u8 = 14;
const OUT_HRESULT: u8 = 15;
const OUT_UTF8: u8 = 35;

pub fn hex_bytes(b: &[u8]) -> String {
    let mut s = String::with_capacity(b.len() * 2);
    for x in b {
        s.push_str(&format!("{x:02x}"));
    }
    s
}

pub fn sid_text(b: &[u8]) -> Option<(String, usize)> {
    let rev = *b.first()?;
    let n = *b.get(1)? as usize;
    let len = 8 + 4 * n;
    let auth = b.get(2..8)?;
    let mut a: u64 = 0;
    for x in auth {
        a = (a << 8) | u64::from(*x);
    }
    let mut s = format!("S-{rev}-{a}");
    for i in 0..n {
        s.push_str(&format!("-{}", u32_at(b, 8 + 4 * i)?));
    }
    Some((s, len))
}

pub fn systemtime_text(b: &[u8]) -> Option<String> {
    let v: Vec<u16> = (0..8).map(|i| u16_at(b, 2 * i)).collect::<Option<_>>()?;
    Some(format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}",
        v[0], v[1], v[3], v[4], v[5], v[6], v[7]
    ))
}

fn ipv6_text(b: &[u8]) -> String {
    let mut a = [0u8; 16];
    a.copy_from_slice(&b[..16]);
    std::net::Ipv6Addr::from(a).to_string()
}

struct Data<'a> {
    b: &'a [u8],
    p: usize,
}

impl<'a> Data<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], String> {
        let s = self
            .b
            .get(self.p..self.p + n)
            .ok_or_else(|| format!("payload ends at byte {} inside a field", self.b.len()))?;
        self.p += n;
        Ok(s)
    }
    fn u16(&mut self) -> Result<u16, String> {
        Ok(u16_at(self.take(2)?, 0).unwrap_or(0))
    }
}

/// One scalar value of `in_type` from the data.
fn value(d: &mut Data, in_type: u8, out: u8) -> Result<String, String> {
    let int_out = |v: u64, signed: Option<i64>| -> String {
        match out {
            OUT_HEX => format!("0x{v:X}"),
            OUT_WIN32ERROR | OUT_NTSTATUS | OUT_HRESULT => format!("0x{v:08X}"),
            OUT_BOOLEAN => (v != 0).to_string(),
            _ => signed.map(|s| s.to_string()).unwrap_or(v.to_string()),
        }
    };
    Ok(match in_type {
        1 => {
            let rest = &d.b[d.p.min(d.b.len())..];
            let (s, n) = utf16z(rest);
            if n > rest.len() || (n == rest.len() && !rest.ends_with(&[0, 0])) {
                return Err("UTF-16 string not NUL-terminated".into());
            }
            d.p += n;
            s
        }
        2 => {
            let rest = &d.b[d.p.min(d.b.len())..];
            let n = rest
                .iter()
                .position(|c| *c == 0)
                .ok_or("8-bit string not NUL-terminated")?;
            d.p += n + 1;
            String::from_utf8_lossy(&rest[..n]).into_owned()
        }
        3 => {
            let v = d.take(1)?[0] as i8;
            if out == OUT_STRING {
                (v as u8 as char).to_string()
            } else {
                int_out(v as u8 as u64, Some(v as i64))
            }
        }
        4 => {
            let v = d.take(1)?[0];
            if out == OUT_STRING {
                (v as char).to_string()
            } else {
                int_out(u64::from(v), None)
            }
        }
        5 => {
            let v = d.u16()? as i16;
            int_out(v as u16 as u64, Some(v as i64))
        }
        6 => {
            let v = d.u16()?;
            match out {
                OUT_STRING => char::from_u32(u32::from(v))
                    .unwrap_or('\u{FFFD}')
                    .to_string(),
                OUT_PORT => u16::from_be_bytes(v.to_le_bytes()).to_string(),
                _ => int_out(u64::from(v), None),
            }
        }
        7 => {
            let v = u32_at(d.take(4)?, 0).unwrap_or(0) as i32;
            int_out(v as u32 as u64, Some(v as i64))
        }
        8 | 20 | 13 => {
            let v = u32_at(d.take(4)?, 0).unwrap_or(0);
            match (in_type, out) {
                (_, OUT_IPV4) => std::net::Ipv4Addr::from(v.to_le_bytes()).to_string(),
                (13, _) => (v != 0).to_string(),
                (20, 0) => format!("0x{v:X}"),
                _ => int_out(u64::from(v), None),
            }
        }
        9 => {
            let v = u64_at(d.take(8)?, 0).unwrap_or(0) as i64;
            int_out(v as u64, Some(v))
        }
        10 | 21 => {
            let v = u64_at(d.take(8)?, 0).unwrap_or(0);
            if in_type == 21 && out == 0 {
                format!("0x{v:X}")
            } else {
                int_out(v, None)
            }
        }
        11 => f32::from_le_bytes(d.take(4)?.try_into().unwrap()).to_string(),
        12 => f64::from_le_bytes(d.take(8)?.try_into().unwrap()).to_string(),
        14 | 25 => {
            let n = d.u16()? as usize;
            let b = d.take(n)?;
            if out == OUT_IPV6 && n == 16 {
                ipv6_text(b)
            } else {
                hex_bytes(b)
            }
        }
        15 => guid_at(d.take(16)?, 0).unwrap_or_default(),
        17 => {
            let v = u64_at(d.take(8)?, 0).unwrap_or(0);
            crate::timefmt::TimeField::from_filetime(v, "")
                .value
                .unwrap_or_else(|| format!("{v} (not a valid FILETIME)"))
        }
        18 => systemtime_text(d.take(16)?).unwrap_or_default(),
        19 => {
            let rest = &d.b[d.p.min(d.b.len())..];
            let (s, n) = sid_text(rest).ok_or("SID runs past the payload")?;
            d.take(n)?;
            s
        }
        22 => {
            let n = d.u16()? as usize;
            let b = d.take(n)?;
            let units: Vec<u16> = b
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        23 => {
            let n = d.u16()? as usize;
            let b = d.take(n)?;
            if out == OUT_UTF8 || out == 0 || out == OUT_STRING {
                String::from_utf8_lossy(b).into_owned()
            } else {
                hex_bytes(b)
            }
        }
        other => return Err(format!("InType {other} is not one WLP decodes")),
    })
}

/// Decode `fields[i..]` (one field and, for a struct, its members) into
/// `out`; returns the index of the next field.
fn decode_field(
    metas: &[FieldMeta],
    i: usize,
    d: &mut Data,
    prefix: &str,
    out: &mut Vec<Field>,
    depth: usize,
) -> Result<usize, String> {
    if depth > 16 {
        return Err("structs nested more than 16 deep".into());
    }
    let m = metas
        .get(i)
        .ok_or("struct has fewer fields than it declares")?;
    let name = if prefix.is_empty() {
        m.name.clone()
    } else {
        format!("{prefix}.{}", m.name)
    };
    if m.array == 0x60 {
        return Err(format!(
            "field {name} uses a custom serializer; its bytes cannot be split"
        ));
    }
    let count = match m.array {
        0x20 => Some(m.ccount as usize),
        0x40 => Some(d.u16()? as usize),
        _ => None,
    };
    // A variable-count array of 16-bit or 8-bit characters shown as a string
    // is one string, as Windows shows it.
    if let (Some(n), 0x40, 6 | 4, OUT_STRING) = (count, m.array, m.in_type, m.out_type) {
        let s = if m.in_type == 6 {
            let b = d.take(2 * n)?;
            let units: Vec<u16> = b
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            String::from_utf8_lossy(d.take(n)?).into_owned()
        };
        out.push(Field {
            name,
            in_type: in_type_name(m.in_type),
            value: s,
        });
        return Ok(i + 1);
    }
    let reps = count.unwrap_or(1);
    if m.in_type == 24 {
        let members = m.out_type as usize;
        let mut next = i + 1;
        for r in 0..reps {
            let p = if count.is_some() {
                format!("{name}[{r}]")
            } else {
                name.clone()
            };
            next = i + 1;
            for _ in 0..members {
                next = decode_field(metas, next, d, &p, out, depth + 1)?;
            }
        }
        if reps == 0 {
            // Skip the member definitions without data.
            let mut skip = i + 1;
            for _ in 0..members {
                skip = skip_field(metas, skip, depth + 1)?;
            }
            next = skip;
        }
        return Ok(next);
    }
    for r in 0..reps {
        let v = value(d, m.in_type, m.out_type).map_err(|e| format!("field {name}: {e}"))?;
        out.push(Field {
            name: if count.is_some() {
                format!("{name}[{r}]")
            } else {
                name.clone()
            },
            in_type: in_type_name(m.in_type),
            value: v,
        });
    }
    Ok(i + 1)
}

fn skip_field(metas: &[FieldMeta], i: usize, depth: usize) -> Result<usize, String> {
    if depth > 16 {
        return Err("structs nested more than 16 deep".into());
    }
    let m = metas
        .get(i)
        .ok_or("struct has fewer fields than it declares")?;
    let mut next = i + 1;
    if m.in_type == 24 {
        for _ in 0..m.out_type {
            next = skip_field(metas, next, depth + 1)?;
        }
    }
    Ok(next)
}

/// Decode a TraceLogging event from its schema item and payload.
pub fn decode(schema: &[u8], payload: &[u8]) -> Result<Decoded, String> {
    let (event_name, metas) = parse_schema(schema)?;
    let mut d = Data { b: payload, p: 0 };
    let mut fields = Vec::new();
    let mut i = 0;
    while i < metas.len() {
        i = decode_field(&metas, i, &mut d, "", &mut fields, 0)?;
    }
    if d.p != payload.len() {
        return Err(format!(
            "the schema accounts for {} of the payload's {} bytes",
            d.p,
            payload.len()
        ));
    }
    Ok(Decoded { event_name, fields })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn schema(name: &str, fields: &[(&str, &[u8])]) -> Vec<u8> {
        let mut m = vec![0, 0, 0];
        m.extend_from_slice(name.as_bytes());
        m.push(0);
        for (n, t) in fields {
            m.extend_from_slice(n.as_bytes());
            m.push(0);
            m.extend_from_slice(t);
        }
        let len = m.len() as u16;
        m[..2].copy_from_slice(&len.to_le_bytes());
        m
    }

    #[test]
    fn scalars_strings_arrays_structs() {
        let s = schema(
            "Ev",
            &[
                ("a", &[8]),
                ("s", &[1]),
                ("h", &[0x80 | 8, OUT_HEX]),
                ("v", &[0x40 | 4]),
                ("st", &[0x80 | 24, 2]),
                ("x", &[3]),
                ("y", &[0x80 | 6, OUT_PORT]),
                ("txt", &[0x80 | 0x40 | 6, OUT_STRING]),
            ],
        );
        let mut p = 7u32.to_le_bytes().to_vec();
        p.extend_from_slice(&[b'h', 0, b'i', 0, 0, 0]);
        p.extend_from_slice(&255u32.to_le_bytes());
        p.extend_from_slice(&2u16.to_le_bytes());
        p.extend_from_slice(&[9, 10]);
        p.push(0xFF);
        p.extend_from_slice(&[0x01, 0xBB]);
        p.extend_from_slice(&2u16.to_le_bytes());
        p.extend_from_slice(&[b'o', 0, b'k', 0]);
        let d = decode(&s, &p).unwrap();
        assert_eq!(d.event_name, "Ev");
        let got: Vec<_> = d
            .fields
            .iter()
            .map(|f| (f.name.as_str(), f.value.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("a", "7"),
                ("s", "hi"),
                ("h", "0xFF"),
                ("v[0]", "9"),
                ("v[1]", "10"),
                ("st.x", "-1"),
                ("st.y", "443"),
                ("txt", "ok"),
            ]
        );
        // Truncated payload and trailing bytes are errors.
        assert!(decode(&s, &p[..p.len() - 1]).is_err());
        let mut long = p.clone();
        long.push(0);
        assert!(decode(&s, &long).unwrap_err().contains("accounts for"));
    }

    #[test]
    fn provider_traits_name() {
        let mut t = vec![0, 0];
        t.extend_from_slice(b"AmsiTrace\0");
        let n = t.len() as u16;
        t[..2].copy_from_slice(&n.to_le_bytes());
        assert_eq!(provider_name(&t).as_deref(), Some("AmsiTrace"));
    }

    #[test]
    fn sids() {
        let b = [1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 2, 0, 0];
        assert_eq!(sid_text(&b).unwrap(), ("S-1-5-32-544".to_string(), 16));
    }
}

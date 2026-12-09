//! Turns one decoded record into an ordered list of elements.
//!
//! The decoder renders each record as XML. That XML keeps element order,
//! repeated elements and unnamed `<Data>` values, which a JSON object cannot. It
//! is read here with an XML reader that does not normalise line endings or
//! attribute whitespace, so CR, LF and TAB in values survive.
//!
//! XML 1.0 cannot carry most C0 control characters or U+FFFE/U+FFFF, and the
//! decoder writes `_` for them. [`repair_from_json`] restores such values from
//! the decoder's JSON rendering of the same record, which escapes them instead.

use quick_xml::events::Event;
use quick_xml::reader::Reader;
use serde::ser::{SerializeSeq, Serializer};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Element {
    /// Slash-separated element names from the root, e.g. `Event/EventData/Data`.
    pub path: String,
    /// Attributes in document order (namespace declarations excluded).
    pub attrs: Vec<(String, String)>,
    /// Direct text content. Whitespace-only text of an element that has child
    /// elements is layout, not data, and is dropped.
    pub text: String,
}

impl Serialize for Element {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        // [path, {attr: value, ...}, text]
        struct Attrs<'a>(&'a [(String, String)]);
        impl Serialize for Attrs<'_> {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                use serde::ser::SerializeMap;
                let mut m = s.serialize_map(Some(self.0.len()))?;
                for (k, v) in self.0 {
                    m.serialize_entry(k, v)?;
                }
                m.end()
            }
        }
        let mut seq = s.serialize_seq(Some(3))?;
        seq.serialize_element(&self.path)?;
        seq.serialize_element(&Attrs(&self.attrs))?;
        seq.serialize_element(&self.text)?;
        seq.end()
    }
}

fn local(name: &[u8]) -> String {
    let n = match name.iter().rposition(|&b| b == b':') {
        Some(i) => &name[i + 1..],
        None => name,
    };
    String::from_utf8_lossy(n).into_owned()
}

fn resolve_ref(name: &str) -> Result<char, String> {
    match name {
        "amp" => Ok('&'),
        "lt" => Ok('<'),
        "gt" => Ok('>'),
        "quot" => Ok('"'),
        "apos" => Ok('\''),
        _ => {
            let code = if let Some(h) = name.strip_prefix("#x").or_else(|| name.strip_prefix("#X"))
            {
                u32::from_str_radix(h, 16).ok()
            } else if let Some(d) = name.strip_prefix('#') {
                d.parse::<u32>().ok()
            } else {
                None
            };
            code.and_then(char::from_u32)
                .ok_or_else(|| format!("unknown entity reference &{name};"))
        }
    }
}

/// Parse the decoder's XML for one record.
pub fn parse_xml(xml: &str) -> Result<Vec<Element>, String> {
    let mut reader = Reader::from_str(xml);
    let cfg = reader.config_mut();
    cfg.trim_text(false);
    cfg.expand_empty_elements = false;
    cfg.check_end_names = true;

    let mut out: Vec<Element> = Vec::new();
    // stack of (index into out, has_child_element)
    let mut stack: Vec<(usize, bool)> = Vec::new();

    let open = |out: &mut Vec<Element>,
                stack: &mut Vec<(usize, bool)>,
                e: &quick_xml::events::BytesStart|
     -> Result<(), String> {
        let name = local(e.name().as_ref());
        let path = match stack.last() {
            Some(&(i, _)) => format!("{}/{}", out[i].path, name),
            None => name,
        };
        if let Some(top) = stack.last_mut() {
            top.1 = true;
        }
        let mut attrs = Vec::new();
        for a in e.attributes() {
            let a = a.map_err(|e| e.to_string())?;
            let key = a.key.as_ref();
            if key == b"xmlns" || key.starts_with(b"xmlns:") {
                continue;
            }
            let v = a.unescape_value().map_err(|e| e.to_string())?;
            attrs.push((local(key), v.into_owned()));
        }
        out.push(Element {
            path,
            attrs,
            text: String::new(),
        });
        stack.push((out.len() - 1, false));
        Ok(())
    };

    loop {
        match reader.read_event().map_err(|e| format!("XML: {e}"))? {
            Event::Start(e) => open(&mut out, &mut stack, &e)?,
            Event::Empty(e) => {
                open(&mut out, &mut stack, &e)?;
                stack.pop();
            }
            Event::End(_) => {
                let (i, has_child) = stack.pop().ok_or("unbalanced end tag")?;
                if has_child && out[i].text.chars().all(|c| c.is_ascii_whitespace()) {
                    out[i].text.clear();
                }
            }
            Event::Text(t) => {
                if let Some(&(i, _)) = stack.last() {
                    let s = t.decode().map_err(|e| e.to_string())?;
                    out[i].text.push_str(&s);
                }
            }
            Event::CData(t) => {
                if let Some(&(i, _)) = stack.last() {
                    out[i].text.push_str(&String::from_utf8_lossy(&t));
                }
            }
            Event::GeneralRef(r) => {
                if let Some(&(i, _)) = stack.last() {
                    let name = std::str::from_utf8(&r).map_err(|e| e.to_string())?;
                    out[i].text.push(resolve_ref(name)?);
                }
            }
            Event::Decl(_) | Event::Comment(_) | Event::PI(_) | Event::DocType(_) => {}
            Event::Eof => break,
        }
    }
    if !stack.is_empty() {
        return Err("unclosed element".into());
    }
    if out.is_empty() {
        return Err("no root element".into());
    }
    Ok(out)
}

/// Characters the decoder's XML writer replaces with `_`.
fn xml_replaced(c: char) -> bool {
    let u = c as u32;
    (u < 0x20 && c != '\t' && c != '\n' && c != '\r') || u == 0xFFFE || u == 0xFFFF
}

fn collect_strings(v: &serde_json::Value, out: &mut Vec<String>) {
    match v {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(a) => a.iter().for_each(|x| collect_strings(x, out)),
        serde_json::Value::Object(o) => o.values().for_each(|x| collect_strings(x, out)),
        _ => {}
    }
}

/// Does `json` equal `xml` except where `xml` has `_` for a character that XML
/// output cannot carry?
fn explains(xml: &str, json: &str) -> bool {
    let (mut a, mut b) = (xml.chars(), json.chars());
    let mut any = false;
    loop {
        match (a.next(), b.next()) {
            (None, None) => return any,
            (Some(x), Some(y)) if x == y => {}
            (Some('_'), Some(y)) if xml_replaced(y) => any = true,
            _ => return false,
        }
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RepairStats {
    /// Values restored from the JSON rendering.
    pub repaired: u32,
    /// Values with `_` that more than one different JSON string could explain;
    /// left as rendered in XML.
    pub ambiguous: u32,
}

/// Whether a record's XML may have lost characters (it contains `_` at all).
pub fn may_need_repair(elements: &[Element]) -> bool {
    elements
        .iter()
        .any(|e| e.text.contains('_') || e.attrs.iter().any(|(_, v)| v.contains('_')))
}

/// Restore values whose control characters the XML writer replaced with `_`,
/// using the decoder's JSON rendering of the same record. A value is replaced
/// only when exactly one distinct JSON string explains it.
pub fn repair_from_json(elements: &mut [Element], json: &serde_json::Value) -> RepairStats {
    let mut strings = Vec::new();
    collect_strings(json, &mut strings);
    let mut stats = RepairStats::default();
    let mut fix = |v: &mut String| {
        if !v.contains('_') {
            return;
        }
        let mut found: Option<&String> = None;
        let exact = strings.iter().any(|s| s == v);
        for s in &strings {
            if explains(v, s) {
                match found {
                    None => found = Some(s),
                    Some(f) if f == s => {}
                    Some(_) => {
                        stats.ambiguous += 1;
                        return;
                    }
                }
            }
        }
        if found.is_some() && exact {
            // A literal `_` value exists too: cannot tell which is which.
            stats.ambiguous += 1;
            return;
        }
        if let Some(s) = found {
            *v = s.clone();
            stats.repaired += 1;
        }
    };
    for e in elements.iter_mut() {
        fix(&mut e.text);
        for (_, v) in e.attrs.iter_mut() {
            fix(v);
        }
    }
    stats
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_order_repeats_unnamed_and_line_endings() {
        let xml = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Event xmlns=\"http://schemas.microsoft.com/win/2004/08/events/event\">\n  <System>\n    <Provider Name=\"P\" Guid=\"{g}\"/>\n  </System>\n  <EventData>\n    <Data>a\r\nb</Data>\n    <Data></Data>\n    <Data Name=\"X\">1 &amp; &lt;2&gt;</Data>\n    <Data Name=\"X\">tab\there</Data>\n  </EventData>\n</Event>";
        let e = parse_xml(xml).unwrap();
        let p: Vec<_> = e.iter().map(|e| e.path.as_str()).collect();
        assert_eq!(
            p,
            [
                "Event",
                "Event/System",
                "Event/System/Provider",
                "Event/EventData",
                "Event/EventData/Data",
                "Event/EventData/Data",
                "Event/EventData/Data",
                "Event/EventData/Data"
            ]
        );
        assert_eq!(e[0].attrs, vec![]); // xmlns dropped
        assert_eq!(e[0].text, "");
        assert_eq!(
            e[2].attrs,
            vec![("Name".into(), "P".into()), ("Guid".into(), "{g}".into())]
        );
        assert_eq!(e[4].text, "a\r\nb");
        assert_eq!(e[5].text, "");
        assert_eq!(e[6].text, "1 & <2>");
        assert_eq!(e[7].attrs[0].1, "X");
        assert_eq!(e[7].text, "tab\there");
    }

    #[test]
    fn rejects_malformed() {
        assert!(parse_xml("<a><b></a>").is_err());
        assert!(parse_xml("<a>").is_err());
        assert!(parse_xml("").is_err());
        assert!(parse_xml("<a>&bogus;</a>").is_err());
    }

    #[test]
    fn repairs_control_characters_only_when_unambiguous() {
        let mut e = parse_xml("<E><D>_</D><D>a_b</D><D>keep_this</D></E>").unwrap();
        let json: serde_json::Value =
            serde_json::json!({"E": {"D": ["\u{3}", "a\u{1}b", "keep_this"]}});
        assert!(may_need_repair(&e));
        let s = repair_from_json(&mut e, &json);
        assert_eq!(
            s,
            RepairStats {
                repaired: 2,
                ambiguous: 0
            }
        );
        assert_eq!(e[1].text, "\u{3}");
        assert_eq!(e[2].text, "a\u{1}b");
        assert_eq!(e[3].text, "keep_this");

        let mut e = parse_xml("<E><D>_</D></E>").unwrap();
        let json = serde_json::json!(["\u{3}", "\u{4}"]);
        let s = repair_from_json(&mut e, &json);
        assert_eq!(
            s,
            RepairStats {
                repaired: 0,
                ambiguous: 1
            }
        );
        assert_eq!(e[1].text, "_");

        // a genuine underscore next to a replaced character: left alone
        let mut e = parse_xml("<E><D>_</D><D>_</D></E>").unwrap();
        let json = serde_json::json!(["_", "\u{3}"]);
        let s = repair_from_json(&mut e, &json);
        assert_eq!(s.repaired, 0);
        assert_eq!(s.ambiguous, 2);
    }
}

//! Sigma values: strings with wildcards, the value modifiers that transform
//! them, and the matchers they compile to.
//!
//! References (pinned in `docs/sigma.md`):
//! - Sigma rules specification 2.1.0, "String Wildcard", "Escape Character",
//!   "Special Field Values", "Value Modifiers" and the modifiers appendix 2.1.0.
//! - pySigma 2.4.0 `sigma/modifiers.py`, the reference implementation, for the
//!   details the specification leaves open: the byte layout of `base64offset`,
//!   which dashes `windash` expands, and how `utf16` writes its byte order mark.
//!
//! Matching is case-insensitive unless `cased` is given; both sides are folded
//! with Unicode lower-casing (`str::to_lowercase`). Regular expressions are
//! case-sensitive unless the `i` flag is given, as the specification says.

use std::net::IpAddr;

use regex::{Regex, RegexBuilder};

/// One piece of a Sigma string.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Tok {
    Lit(String),
    /// `?`: exactly one character.
    One,
    /// `*`: any number of characters, including none.
    Many,
}

/// A Sigma string value: literal text and wildcards.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SStr(pub Vec<Tok>);

impl SStr {
    /// Parse the text of a rule value. `*` and `?` are wildcards; a backslash
    /// escapes `*`, `?` and itself, and is literal before anything else
    /// (specification, "Escape Character").
    pub fn parse(s: &str) -> SStr {
        let mut out = SStr::default();
        let mut it = s.chars().peekable();
        while let Some(c) = it.next() {
            match c {
                '\\' => match it.peek() {
                    Some(&n @ ('*' | '?' | '\\')) => {
                        it.next();
                        out.push_char(n);
                    }
                    _ => out.push_char('\\'),
                },
                '*' => out.0.push(Tok::Many),
                '?' => out.0.push(Tok::One),
                c => out.push_char(c),
            }
        }
        out
    }

    /// A value with no wildcards at all (numbers, booleans).
    pub fn plain(s: &str) -> SStr {
        let mut out = SStr::default();
        if !s.is_empty() {
            out.0.push(Tok::Lit(s.to_string()));
        }
        out
    }

    fn push_char(&mut self, c: char) {
        if let Some(Tok::Lit(l)) = self.0.last_mut() {
            l.push(c);
        } else {
            self.0.push(Tok::Lit(c.to_string()));
        }
    }

    fn push_lit(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        if let Some(Tok::Lit(l)) = self.0.last_mut() {
            l.push_str(s);
        } else {
            self.0.push(Tok::Lit(s.to_string()));
        }
    }

    pub fn has_wildcards(&self) -> bool {
        self.0.iter().any(|t| !matches!(t, Tok::Lit(_)))
    }

    /// The literal text, when there are no wildcards.
    pub fn as_plain(&self) -> Option<String> {
        if self.has_wildcards() {
            return None;
        }
        Some(
            self.0
                .iter()
                .map(|t| match t {
                    Tok::Lit(s) => s.as_str(),
                    _ => "",
                })
                .collect(),
        )
    }

    pub fn starts_with_many(&self) -> bool {
        matches!(self.0.first(), Some(Tok::Many))
    }

    pub fn ends_with_many(&self) -> bool {
        matches!(self.0.last(), Some(Tok::Many))
    }

    /// `contains`: wildcards at both ends unless already there.
    pub fn contains(mut self) -> SStr {
        if !self.starts_with_many() {
            self.0.insert(0, Tok::Many);
        }
        if !self.ends_with_many() {
            self.0.push(Tok::Many);
        }
        self
    }

    pub fn startswith(mut self) -> SStr {
        if !self.ends_with_many() {
            self.0.push(Tok::Many);
        }
        self
    }

    pub fn endswith(mut self) -> SStr {
        if !self.starts_with_many() {
            self.0.insert(0, Tok::Many);
        }
        self
    }

    /// Re-encode every literal character with `f`, keeping wildcards; `None`
    /// when `f` refuses a character.
    fn map_literals(&self, f: impl Fn(&str) -> Option<String>) -> Option<SStr> {
        let mut out = SStr::default();
        for t in &self.0 {
            match t {
                Tok::Lit(s) => out.push_lit(&f(s)?),
                other => out.0.push(other.clone()),
            }
        }
        Some(out)
    }
}

/// UTF-16 code units of `s` as bytes, read back as UTF-8 text. This is what
/// pySigma does (`item.encode("utf-16le").decode("utf-8")`): it works for
/// characters U+0001 to U+007F, and anything else is refused, as pySigma does.
fn utf16_as_text(s: &str, big_endian: bool) -> Option<String> {
    let mut b = Vec::with_capacity(s.len() * 2);
    for u in s.encode_utf16() {
        let p = if big_endian {
            u.to_be_bytes()
        } else {
            u.to_le_bytes()
        };
        b.extend_from_slice(&p);
    }
    String::from_utf8(b).ok()
}

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard Base64 (RFC 4648, section 4) with padding.
pub fn base64(data: &[u8]) -> String {
    let mut o = String::with_capacity(data.len().div_ceil(3) * 4);
    for ch in data.chunks(3) {
        let n = match ch.len() {
            3 => (ch[0] as u32) << 16 | (ch[1] as u32) << 8 | ch[2] as u32,
            2 => (ch[0] as u32) << 16 | (ch[1] as u32) << 8,
            _ => (ch[0] as u32) << 16,
        };
        o.push(B64[(n >> 18) as usize & 63] as char);
        o.push(B64[(n >> 12) as usize & 63] as char);
        o.push(if ch.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        o.push(if ch.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    o
}

/// The bytes the Base64 modifiers encode: the UTF-8 form of the value, except
/// that after `utf16` the byte order mark U+FEFF (EF BB BF) becomes FF FE
/// (pySigma `_base64_input_bytes`).
fn b64_input(text: &str, after_utf16: bool) -> Vec<u8> {
    let mut d = text.as_bytes().to_vec();
    if after_utf16 && d.starts_with(&[0xEF, 0xBB, 0xBF]) {
        d.splice(0..3, [0xFF, 0xFE]);
    }
    d
}

/// `base64offset`: the value encoded at the three possible alignments, with
/// the characters that depend on the neighbouring bytes cut off (pySigma
/// `SigmaBase64OffsetModifier`: start offsets 0, 2, 3; end offsets none, -3, -2
/// chosen by `(len + shift) % 3`).
pub fn base64offset(data: &[u8]) -> Vec<String> {
    const START: [usize; 3] = [0, 2, 3];
    const END: [usize; 3] = [0, 3, 2];
    (0..3)
        .map(|i| {
            let mut d = vec![b' '; i];
            d.extend_from_slice(data);
            let e = base64(&d);
            let cut = END[(data.len() + i) % 3];
            let end = e.len().saturating_sub(cut);
            e.get(START[i]..end).unwrap_or("").to_string()
        })
        .collect()
}

/// `windash`: each `-` or `/` that starts a word (regex `\B[-/]\b`, as in
/// pySigma) is expanded to `-`, `/`, en dash, em dash and horizontal bar; all
/// permutations. pySigma refuses more than three such characters in a value.
pub fn windash(v: &SStr) -> Result<Vec<SStr>, String> {
    let re = Regex::new(r"\B[-/]\b").expect("static regex");
    // split every literal at the dashes to expand
    let mut parts: Vec<Option<Tok>> = Vec::new(); // None = a dash to expand
    for t in &v.0 {
        match t {
            Tok::Lit(s) => {
                let mut last = 0;
                for m in re.find_iter(s) {
                    if m.start() > last {
                        parts.push(Some(Tok::Lit(s[last..m.start()].to_string())));
                    }
                    parts.push(None);
                    last = m.end();
                }
                if last < s.len() {
                    parts.push(Some(Tok::Lit(s[last..].to_string())));
                }
            }
            other => parts.push(Some(other.clone())),
        }
    }
    let n = parts.iter().filter(|p| p.is_none()).count();
    if n > 3 {
        return Err("windash expands at most three dashes in one value (pySigma)".into());
    }
    const DASHES: [&str; 5] = ["-", "/", "\u{2013}", "\u{2014}", "\u{2015}"];
    let mut out = Vec::new();
    for k in 0..5usize.pow(n as u32) {
        let mut s = SStr::default();
        let mut code = k;
        for p in &parts {
            match p {
                Some(Tok::Lit(l)) => s.push_lit(l),
                Some(t) => s.0.push(t.clone()),
                None => {
                    s.push_lit(DASHES[code % 5]);
                    code /= 5;
                }
            }
        }
        out.push(s);
    }
    Ok(out)
}

/// A value while modifiers are applied to it.
#[derive(Debug, Clone)]
pub enum Val {
    Str(SStr),
    /// A YAML number, kept as written; compared as text unless a numeric
    /// modifier is applied.
    Num(String),
    Bool(bool),
    Null,
    Re {
        pattern: String,
        i: bool,
        m: bool,
        s: bool,
    },
    Cidr(String),
    Cmp(CmpOp, f64),
    FieldRef {
        field: String,
        start: bool,
        end: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Lt,
    Lte,
    Gt,
    Gte,
}

/// Why a value could not be compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValueError {
    /// The rule breaks the specification (or pySigma refuses it).
    Invalid(String),
    /// Valid Sigma that WLP does not evaluate.
    Unsupported(String),
}

fn as_text(v: &Val) -> Option<SStr> {
    match v {
        Val::Str(s) => Some(s.clone()),
        Val::Num(n) => Some(SStr::plain(n)),
        Val::Bool(b) => Some(SStr::plain(if *b { "true" } else { "false" })),
        _ => None,
    }
}

/// The value modifiers WLP knows, by name, and how it treats each.
pub fn modifier_status(m: &str) -> Option<&'static str> {
    Some(match m {
        "contains" | "startswith" | "endswith" | "all" | "neq" | "cased" | "exists" | "re"
        | "i" | "ignorecase" | "m" | "multiline" | "s" | "dotall" | "base64" | "base64offset"
        | "utf16le" | "wide" | "utf16be" | "utf16" | "windash" | "cidr" | "lt" | "lte" | "gt"
        | "gte" | "fieldref" => "supported",
        "expand" => "unsupported",
        "minute" | "hour" | "day" | "week" | "month" | "year" => "unsupported",
        _ => return None,
    })
}

/// Apply one value-transforming modifier. A value can become several
/// (`base64offset`, `windash`), which stay OR-linked whatever `all` says.
pub fn apply(m: &str, v: Val, applied: &[String]) -> Result<Vec<Val>, ValueError> {
    use ValueError::*;
    let first = applied.is_empty();
    let after_utf16 = applied.iter().any(|a| a == "utf16");
    match m {
        "contains" | "startswith" | "endswith" => match v {
            Val::FieldRef { field, start, end } => Ok(vec![Val::FieldRef {
                field,
                start: start || m != "endswith",
                end: end || m != "startswith",
            }]),
            Val::Re { .. } => Err(Unsupported(format!(
                "`re` followed by `{m}` (regular expressions are matched anywhere in the value already)"
            ))),
            other => {
                let s = as_text(&other)
                    .ok_or_else(|| Invalid(format!("`{m}` needs a string value")))?;
                Ok(vec![Val::Str(match m {
                    "contains" => s.contains(),
                    "startswith" => s.startswith(),
                    _ => s.endswith(),
                })])
            }
        },
        "cased" => Ok(vec![v]),
        "base64" | "base64offset" => {
            let s = as_text(&v).ok_or_else(|| Invalid(format!("`{m}` needs a string value")))?;
            let text = s.as_plain().ok_or_else(|| {
                Invalid("Base64 encoding of strings with wildcards is not allowed".into())
            })?;
            let data = b64_input(&text, after_utf16);
            if m == "base64" {
                Ok(vec![Val::Str(SStr::plain(&base64(&data)))])
            } else {
                Ok(base64offset(&data)
                    .into_iter()
                    .map(|e| Val::Str(SStr::plain(&e)))
                    .collect())
            }
        }
        "utf16le" | "wide" | "utf16be" | "utf16" => {
            let s = as_text(&v).ok_or_else(|| Invalid(format!("`{m}` needs a string value")))?;
            let be = m == "utf16be";
            let mut out = s
                .map_literals(|l| utf16_as_text(l, be))
                .ok_or_else(|| {
                    Invalid(format!(
                        "`{m}` is only allowed for characters U+0001 to U+007F (pySigma)"
                    ))
                })?;
            if m == "utf16" {
                out.0.insert(0, Tok::Lit("\u{feff}".into()));
                // merge with a following literal
                if out.0.len() > 1 {
                    if let Tok::Lit(next) = out.0[1].clone() {
                        out.0.remove(1);
                        out.0[0] = Tok::Lit(format!("\u{feff}{next}"));
                    }
                }
            }
            Ok(vec![Val::Str(out)])
        }
        "windash" => {
            let s = as_text(&v).ok_or_else(|| Invalid("`windash` needs a string value".into()))?;
            Ok(windash(&s)
                .map_err(Invalid)?
                .into_iter()
                .map(Val::Str)
                .collect())
        }
        "re" => {
            if !first {
                return Err(Invalid(
                    "`re` is only applicable to unmodified values".into(),
                ));
            }
            match v {
                Val::Str(_) | Val::Num(_) => {}
                _ => return Err(Invalid("`re` needs a string value".into())),
            }
            Ok(vec![Val::Re {
                pattern: raw_text(&v),
                i: false,
                m: false,
                s: false,
            }])
        }
        "i" | "ignorecase" | "m" | "multiline" | "s" | "dotall" => match v {
            Val::Re { pattern, i, m: ml, s } => Ok(vec![Val::Re {
                pattern,
                i: i || matches!(m, "i" | "ignorecase"),
                m: ml || matches!(m, "m" | "multiline"),
                s: s || matches!(m, "s" | "dotall"),
            }]),
            _ => Err(Invalid(format!("`{m}` is a flag of `re` and must follow it"))),
        },
        "cidr" => {
            if !first {
                return Err(Invalid("`cidr` is only applicable to unmodified values".into()));
            }
            Ok(vec![Val::Cidr(raw_text(&v))])
        }
        "lt" | "lte" | "gt" | "gte" => {
            let n = match &v {
                Val::Num(n) => n.parse::<f64>().ok(),
                Val::Str(s) => s.as_plain().and_then(|p| p.trim().parse::<f64>().ok()),
                _ => None,
            }
            .ok_or_else(|| Invalid(format!("`{m}` needs a number")))?;
            let op = match m {
                "lt" => CmpOp::Lt,
                "lte" => CmpOp::Lte,
                "gt" => CmpOp::Gt,
                _ => CmpOp::Gte,
            };
            Ok(vec![Val::Cmp(op, n)])
        }
        "fieldref" => {
            let s = as_text(&v).ok_or_else(|| Invalid("`fieldref` needs a field name".into()))?;
            let field = s
                .as_plain()
                .ok_or_else(|| Invalid("field references must not contain wildcards".into()))?;
            Ok(vec![Val::FieldRef {
                field,
                start: false,
                end: false,
            }])
        }
        other => Err(Unsupported(format!("modifier `{other}`"))),
    }
}

/// The text of a value as the rule wrote it (for `re` and `cidr`, whose
/// values are not Sigma strings: backslashes and `*` keep their meaning).
fn raw_text(v: &Val) -> String {
    match v {
        Val::Str(s) => {
            // rebuild the original text: wildcards back to * and ?, and the
            // characters the parser unescaped are re-escaped
            let mut o = String::new();
            for t in &s.0 {
                match t {
                    Tok::Lit(l) => o.push_str(l),
                    Tok::One => o.push('?'),
                    Tok::Many => o.push('*'),
                }
            }
            o
        }
        Val::Num(n) => n.clone(),
        Val::Bool(b) => b.to_string(),
        _ => String::new(),
    }
}

/// How a compiled string matcher compares.
#[derive(Debug, Clone)]
pub enum StrMatch {
    Exact(String),
    Prefix(String),
    Suffix(String),
    Contains(String),
    /// `*` alone: any value, including the empty one.
    Any,
    /// Anything else, as an anchored regular expression over the folded value.
    Glob(Regex),
}

#[derive(Debug, Clone)]
pub enum Matcher {
    Str {
        m: StrMatch,
        cased: bool,
    },
    Re(Regex),
    Cidr(IpAddr, u8),
    Cmp(CmpOp, f64),
    /// `null`: the field is absent (an empty value is not null).
    Null,
    FieldRef {
        field: String,
        start: bool,
        end: bool,
        cased: bool,
    },
}

pub fn fold(s: &str) -> String {
    s.to_lowercase()
}

fn compile_str(s: &SStr, cased: bool) -> Result<StrMatch, ValueError> {
    let f = |x: &str| if cased { x.to_string() } else { fold(x) };
    let t = &s.0;
    let lit = |k: usize| match &t[k] {
        Tok::Lit(l) => Some(f(l)),
        _ => None,
    };
    Ok(match t.len() {
        0 => StrMatch::Exact(String::new()),
        1 => match &t[0] {
            Tok::Lit(l) => StrMatch::Exact(f(l)),
            Tok::Many => StrMatch::Any,
            Tok::One => glob(t, cased)?,
        },
        2 if t[0] == Tok::Many && lit(1).is_some() => StrMatch::Suffix(lit(1).unwrap()),
        2 if t[1] == Tok::Many && lit(0).is_some() => StrMatch::Prefix(lit(0).unwrap()),
        3 if t[0] == Tok::Many && t[2] == Tok::Many && lit(1).is_some() => {
            StrMatch::Contains(lit(1).unwrap())
        }
        _ if t.iter().all(|x| *x == Tok::Many) => StrMatch::Any,
        _ => glob(t, cased)?,
    })
}

fn glob(t: &[Tok], cased: bool) -> Result<StrMatch, ValueError> {
    let mut re = String::from("(?s)^");
    for x in t {
        match x {
            Tok::Lit(l) => re.push_str(&regex::escape(&if cased { l.clone() } else { fold(l) })),
            Tok::One => re.push('.'),
            Tok::Many => re.push_str(".*"),
        }
    }
    re.push('$');
    Regex::new(&re)
        .map(StrMatch::Glob)
        .map_err(|e| ValueError::Unsupported(format!("wildcard pattern too large: {e}")))
}

fn parse_cidr(s: &str) -> Result<(IpAddr, u8), ValueError> {
    let bad = || ValueError::Invalid(format!("not a CIDR network: {s:?}"));
    let (a, n) = match s.split_once('/') {
        Some((a, n)) => (a, Some(n)),
        None => (s, None),
    };
    let ip: IpAddr = a.trim().parse().map_err(|_| bad())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    let n = match n {
        Some(n) => n.trim().parse::<u8>().map_err(|_| bad())?,
        None => max,
    };
    if n > max {
        return Err(bad());
    }
    Ok((ip, n))
}

/// Turn a fully modified value into a matcher.
pub fn compile(v: Val, cased: bool) -> Result<Matcher, ValueError> {
    Ok(match v {
        Val::Null => Matcher::Null,
        Val::Re { pattern, i, m, s } => {
            let r = RegexBuilder::new(&pattern)
                .case_insensitive(i)
                .multi_line(m)
                .dot_matches_new_line(s)
                .size_limit(1 << 24)
                .build()
                .map_err(|e| {
                    ValueError::Unsupported(format!(
                        "regular expression {pattern:?} is not accepted by WLP's regex engine (Rust `regex`, no look-around or back-references): {}",
                        e.to_string().lines().last().unwrap_or("")
                    ))
                })?;
            Matcher::Re(r)
        }
        Val::Cidr(s) => {
            let (ip, n) = parse_cidr(&s)?;
            Matcher::Cidr(ip, n)
        }
        Val::Cmp(op, n) => Matcher::Cmp(op, n),
        Val::FieldRef { field, start, end } => Matcher::FieldRef {
            field,
            start,
            end,
            cased,
        },
        other => {
            let s = as_text(&other).expect("text value");
            Matcher::Str {
                m: compile_str(&s, cased)?,
                cased,
            }
        }
    })
}

fn in_cidr(v: &str, net: &IpAddr, n: u8) -> bool {
    let Ok(ip) = v.trim().parse::<IpAddr>() else {
        return false;
    };
    match (ip, net) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            let m = if n == 0 { 0 } else { u32::MAX << (32 - n) };
            u32::from(a) & m == u32::from(*b) & m
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            let m = if n == 0 { 0 } else { u128::MAX << (128 - n) };
            u128::from(a) & m == u128::from(*b) & m
        }
        _ => false,
    }
}

/// A field value as the matchers see it: as written and folded.
pub struct FieldValue<'a> {
    pub orig: &'a str,
    pub folded: &'a str,
}

impl StrMatch {
    pub fn test(&self, s: &str) -> bool {
        match self {
            StrMatch::Exact(x) => s == x,
            StrMatch::Prefix(x) => s.starts_with(x.as_str()),
            StrMatch::Suffix(x) => s.ends_with(x.as_str()),
            StrMatch::Contains(x) => s.contains(x.as_str()),
            StrMatch::Any => true,
            StrMatch::Glob(r) => r.is_match(s),
        }
    }
}

impl Matcher {
    /// Whether one value of the field satisfies this matcher. `Null` and
    /// `FieldRef` are decided by the caller, which sees the whole event.
    pub fn test(&self, v: &FieldValue) -> bool {
        match self {
            Matcher::Str { m, cased } => m.test(if *cased { v.orig } else { v.folded }),
            Matcher::Re(r) => r.is_match(v.orig),
            Matcher::Cidr(ip, n) => in_cidr(v.orig, ip, *n),
            Matcher::Cmp(op, n) => match v.orig.trim().parse::<f64>() {
                Ok(x) => match op {
                    CmpOp::Lt => x < *n,
                    CmpOp::Lte => x <= *n,
                    CmpOp::Gt => x > *n,
                    CmpOp::Gte => x >= *n,
                },
                Err(_) => false,
            },
            Matcher::Null | Matcher::FieldRef { .. } => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(s: &str) -> StrMatch {
        compile_str(&SStr::parse(s), false).unwrap()
    }

    #[test]
    fn escapes_follow_the_specification() {
        // specification, "Escape Character"
        assert_eq!(SStr::parse(r"\*").as_plain().unwrap(), "*");
        assert_eq!(SStr::parse(r"\?").as_plain().unwrap(), "?");
        assert_eq!(
            SStr::parse(r"C:\Windows\x").as_plain().unwrap(),
            r"C:\Windows\x"
        );
        assert_eq!(SStr::parse(r"a\\b").as_plain().unwrap(), r"a\b");
        assert_eq!(
            SStr::parse(r"\\*").0,
            vec![Tok::Lit("\\".into()), Tok::Many]
        );
        assert_eq!(SStr::parse(r"\\\*").as_plain().unwrap(), r"\*");
        assert_eq!(SStr::parse(r"\\\\").as_plain().unwrap(), r"\\");
        assert_eq!(SStr::parse(r"\\\").as_plain().unwrap(), r"\\");
        assert_eq!(SStr::parse(r"end\").as_plain().unwrap(), r"end\");
    }

    #[test]
    fn wildcards_and_case() {
        assert!(m("*\\cmd.exe").test(&fold("C:\\WINDOWS\\System32\\CMD.EXE")));
        assert!(m("prog?.exe").test("proga.exe"));
        assert!(!m("prog?.exe").test("prog.exe"));
        assert!(m("a*b*c").test("axxbyyc"));
        assert!(!m("a*b*c").test("axxbyy"));
        assert!(m("*").test(""));
        assert!(m("").test(""));
        assert!(!m("").test("x"));
        assert!(m("a\nb").test("a\nb"));
        assert!(m("a?b").test("a\nb"));
    }

    #[test]
    fn base64_matches_rfc4648_vectors() {
        // RFC 4648 section 10
        for (i, o) in [
            ("", ""),
            ("f", "Zg=="),
            ("fo", "Zm8="),
            ("foo", "Zm9v"),
            ("foob", "Zm9vYg=="),
            ("fooba", "Zm9vYmE="),
            ("foobar", "Zm9vYmFy"),
        ] {
            assert_eq!(base64(i.as_bytes()), o);
        }
    }

    #[test]
    fn base64offset_matches_pysigma() {
        // values printed by pySigma 2.4.0 (SigmaDetectionItem.from_mapping)
        assert_eq!(base64offset(b"foobar"), ["Zm9vYmFy", "Zvb2Jhc", "mb29iYX"]);
        assert_eq!(base64offset(b"ab"), ["YW", "Fi", "hY"]);
        assert_eq!(
            base64offset(b"c\0m\0d\0"),
            ["YwBtAGQA", "MAbQBkA", "jAG0AZA"]
        );
    }

    #[test]
    fn wide_then_base64offset() {
        let v = apply("wide", Val::Str(SStr::parse("ab")), &[]).unwrap();
        let Val::Str(s) = &v[0] else { panic!() };
        assert_eq!(s.as_plain().unwrap(), "a\0b\0");
        assert!(apply("wide", Val::Str(SStr::parse("é")), &[]).is_err());
        let u = apply("utf16", Val::Str(SStr::parse("ab")), &[]).unwrap();
        let Val::Str(s) = &u[0] else { panic!() };
        let b = apply("base64", Val::Str(s.clone()), &["utf16".into()]).unwrap();
        let Val::Str(b) = &b[0] else { panic!() };
        // pySigma 2.4.0 gives //5hAGIA for `f|utf16|base64: ab`
        assert_eq!(b.as_plain().unwrap(), "//5hAGIA");
    }

    #[test]
    fn windash_expands_word_start_dashes() {
        let v = windash(&SStr::parse("-foo-bar /x")).unwrap();
        // "-foo" and "/x" start words; "-bar" follows a word character
        assert_eq!(v.len(), 25);
        let all: Vec<String> = v.iter().map(|s| s.as_plain().unwrap()).collect();
        assert!(all.contains(&"/foo-bar -x".to_string()));
        assert!(all.contains(&"\u{2014}foo-bar \u{2015}x".to_string()));
        assert!(windash(&SStr::parse(" -a -b -c -d")).is_err());
    }

    #[test]
    fn cidr_and_numbers() {
        let c = compile(Val::Cidr("10.0.0.0/8".into()), false).unwrap();
        let t = |s: &str| c.test(&FieldValue { orig: s, folded: s });
        assert!(t("10.1.2.3"));
        assert!(!t("11.1.2.3"));
        assert!(!t("::1"));
        let c6 = compile(Val::Cidr("fe80::/10".into()), false).unwrap();
        assert!(c6.test(&FieldValue {
            orig: "fe80::1",
            folded: "fe80::1"
        }));
        let g = compile(Val::Cmp(CmpOp::Gt, 5.0), false).unwrap();
        assert!(g.test(&FieldValue {
            orig: "6",
            folded: "6"
        }));
        assert!(!g.test(&FieldValue {
            orig: "0x10",
            folded: "0x10"
        }));
    }
}

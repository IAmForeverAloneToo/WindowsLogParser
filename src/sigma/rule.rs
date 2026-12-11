//! Sigma rule documents: reading them from YAML, compiling their detection
//! for each log source branch, and matching one event.

use std::collections::BTreeSet;

use yaml_rust2::Yaml;

use super::cond::{self, Cond, CondError};
use super::event::Event;
use super::logsource::{self, Branch, FieldMap, Mapping};
use super::value::{self, fold, FieldValue, Matcher, SStr, Tok, Val, ValueError};

/// One detection item: a field (or a keyword search) and its values.
#[derive(Debug)]
pub struct Item {
    /// Folded event field names read for this item (any of them); `None` for
    /// a keyword search over every value of the event.
    fields: Option<Vec<String>>,
    /// Outer list: the rule's values, OR-linked (AND with `all`). Inner list:
    /// what one value expanded to (`base64offset`, `windash`), OR-linked.
    values: Vec<Vec<Matcher>>,
    all: bool,
    /// `neq`: the item is negated (pySigma `SigmaNegateModifier`).
    negate: bool,
    exists: Option<bool>,
}

#[derive(Debug)]
pub enum Search {
    All(Vec<Item>),
    Any(Vec<Search>),
}

#[derive(Debug)]
pub struct CompiledBranch {
    pub branch: Branch,
    searches: Vec<Search>,
    conds: Vec<Cond>,
    /// The branch's own conditions (`EventType` for Sysmon registry events).
    extra: Vec<Item>,
}

/// A detection rule, compiled for each branch it applies to.
#[derive(Debug)]
pub struct Rule {
    pub branches: Vec<CompiledBranch>,
}

/// What became of one rule document.
#[derive(Debug)]
pub enum Outcome {
    Rule(Rule),
    Unsupported(Vec<String>),
    Invalid(String),
    NotApplicable(String),
}

/// The metadata WLP reports for a rule document.
#[derive(Debug, Clone, Default, serde::Serialize)]
pub struct Meta {
    pub id: Option<String>,
    pub title: Option<String>,
    pub level: Option<String>,
    pub status: Option<String>,
    pub kind: &'static str,
    pub product: Option<String>,
    pub category: Option<String>,
    pub service: Option<String>,
    pub tags: Vec<String>,
}

fn s(y: &Yaml) -> Option<String> {
    match y {
        Yaml::String(s) => Some(s.clone()),
        Yaml::Integer(i) => Some(i.to_string()),
        Yaml::Real(r) => Some(r.clone()),
        Yaml::Boolean(b) => Some(b.to_string()),
        _ => None,
    }
}

fn key<'a>(h: &'a Yaml, k: &str) -> &'a Yaml {
    &h[k]
}

pub fn meta(doc: &Yaml) -> Meta {
    let ls = key(doc, "logsource");
    Meta {
        id: s(key(doc, "id")),
        title: s(key(doc, "title")),
        level: s(key(doc, "level")),
        status: s(key(doc, "status")),
        kind: if !key(doc, "correlation").is_badvalue() {
            "correlation"
        } else if !key(doc, "filter").is_badvalue() {
            "filter"
        } else {
            "rule"
        },
        product: s(key(ls, "product")),
        category: s(key(ls, "category")),
        service: s(key(ls, "service")),
        tags: key(doc, "tags")
            .as_vec()
            .map(|v| v.iter().filter_map(s).collect())
            .unwrap_or_default(),
    }
}

/// A rule value as read from YAML.
fn yaml_val(y: &Yaml) -> Result<Val, String> {
    Ok(match y {
        Yaml::String(t) => Val::Str(SStr::parse(t)),
        Yaml::Integer(i) => Val::Num(i.to_string()),
        Yaml::Real(r) => Val::Num(r.clone()),
        Yaml::Boolean(b) => Val::Bool(*b),
        Yaml::Null => Val::Null,
        Yaml::Array(_) | Yaml::Hash(_) => return Err("a value cannot be a list or map here".into()),
        Yaml::Alias(_) => return Err("YAML aliases are not supported".into()),
        Yaml::BadValue => return Err("unreadable value".into()),
    })
}

/// The text of a value for `re` and `cidr`, which take it as written.
fn yaml_raw(y: &Yaml) -> Option<String> {
    s(y)
}

/// Errors while compiling: the rule is invalid, or valid but unsupported.
enum E {
    Invalid(String),
    Unsupported(String),
}

impl From<ValueError> for E {
    fn from(v: ValueError) -> E {
        match v {
            ValueError::Invalid(m) => E::Invalid(m),
            ValueError::Unsupported(m) => E::Unsupported(m),
        }
    }
}

/// Rewrite a 4688 `User` value as the windows-audit pipeline does: `*\name`
/// becomes `name` and `domain\*` becomes `domain` (pySigma
/// `ReplaceStringTransformation` with `^\*\\([^\\]+)$` and `^([^\\]+)\\\*$`);
/// any other value containing a backslash is refused.
fn user_4688(v: Val) -> Result<Val, E> {
    let refuse = || {
        E::Unsupported("windows-audit: User values with domain and user name can't be matched in Windows Security event 4688, which contains them in separate fields".into())
    };
    match v {
        Val::Str(st) => {
            let t = &st.0;
            if t.len() == 2 {
                if let (Tok::Many, Tok::Lit(l)) = (&t[0], &t[1]) {
                    if let Some(name) = l.strip_prefix('\\') {
                        if !name.is_empty() && !name.contains('\\') {
                            return Ok(Val::Str(SStr::plain(name)));
                        }
                    }
                }
                if let (Tok::Lit(l), Tok::Many) = (&t[0], &t[1]) {
                    if let Some(dom) = l.strip_suffix('\\') {
                        if !dom.is_empty() && !dom.contains('\\') {
                            return Ok(Val::Str(SStr::plain(dom)));
                        }
                    }
                }
            }
            if t.iter()
                .any(|x| matches!(x, Tok::Lit(l) if l.contains('\\')))
            {
                return Err(refuse());
            }
            Ok(Val::Str(st))
        }
        Val::Re { pattern, .. } if pattern.contains('\\') => Err(refuse()),
        other => Ok(other),
    }
}

/// 4688 `IntegrityLevel`: pySigma maps each level name (as written, lower
/// case or upper case) to its mandatory label SID.
fn integrity_4688(v: Val) -> Val {
    if let Val::Str(st) = &v {
        if let Some(p) = st.as_plain() {
            for (name, sid) in logsource::INTEGRITY_LEVELS {
                if p == *name || p == name.to_lowercase() || p == name.to_uppercase() {
                    return Val::Str(SStr::plain(sid));
                }
            }
        }
    }
    v
}

fn item(key: Option<&str>, val: &Yaml, branch: &Branch) -> Result<Item, E> {
    let (field, mods): (Option<&str>, Vec<&str>) = match key {
        None => (None, vec![]),
        Some(k) => {
            let mut it = k.split('|');
            let f = it.next().unwrap_or("");
            (if f.is_empty() { None } else { Some(f) }, it.collect())
        }
    };
    for m in &mods {
        match value::modifier_status(m) {
            None => return Err(E::Invalid(format!("unknown modifier {m:?}"))),
            Some("unsupported") => {
                return Err(E::Unsupported(format!(
                    "modifier `{m}`{}",
                    if *m == "expand" {
                        " (placeholders need values WLP is not given)"
                    } else {
                        " (time-part modifiers are not evaluated)"
                    }
                )))
            }
            _ => {}
        }
    }
    let all = mods.contains(&"all");
    let negate = mods.contains(&"neq");
    let cased = mods.contains(&"cased");
    let mut fmap = None;
    let fields = match field {
        None => None,
        Some(f) => {
            let m = logsource::field(branch, f);
            let keys = match &m {
                FieldMap::Fields(v) => v.iter().map(|x| fold(x)).collect(),
                FieldMap::User => vec!["targetusername".into(), "targetdomainname".into()],
                FieldMap::IntegrityLevel => vec!["mandatorylabel".into()],
                FieldMap::Refused(why) => return Err(E::Unsupported(why.clone())),
            };
            fmap = Some(m);
            Some(keys)
        }
    };
    let raw: Vec<&Yaml> = match val {
        Yaml::Array(v) => v.iter().collect(),
        other => vec![other],
    };
    if raw.is_empty() {
        return Err(E::Invalid("empty value list".into()));
    }
    if all && raw.len() < 2 {
        // specification: single item values are not allowed to have `all`;
        // pySigma accepts it, so WLP reads it as a plain value
    }
    if mods.contains(&"exists") {
        if field.is_none() {
            return Err(E::Invalid("`exists` must be applied to a field".into()));
        }
        let b = match raw.as_slice() {
            [Yaml::Boolean(b)] => *b,
            _ => return Err(E::Invalid("`exists` needs true or false".into())),
        };
        return Ok(Item {
            fields,
            values: vec![],
            all: false,
            negate,
            exists: Some(b),
        });
    }
    let vmods: Vec<&str> = mods
        .iter()
        .copied()
        .filter(|m| !matches!(*m, "all" | "neq" | "cased"))
        .collect();
    let mut values = Vec::new();
    for y in raw {
        // `re` and `cidr` take the value as written (no wildcard parsing)
        let start = match vmods.first() {
            Some(&"re") => Val::Re {
                pattern: yaml_raw(y).ok_or_else(|| E::Invalid("`re` needs a string".into()))?,
                i: false,
                m: false,
                s: false,
            },
            Some(&"cidr") => {
                Val::Cidr(yaml_raw(y).ok_or_else(|| E::Invalid("`cidr` needs a string".into()))?)
            }
            _ => yaml_val(y).map_err(E::Invalid)?,
        };
        let skip = usize::from(matches!(vmods.first(), Some(&"re") | Some(&"cidr")));
        let mut cur = vec![start];
        let mut applied: Vec<String> = vmods[..skip].iter().map(|m| m.to_string()).collect();
        for m in &vmods[skip..] {
            let mut next = Vec::new();
            for v in cur {
                next.extend(value::apply(m, v, &applied)?);
            }
            cur = next;
            applied.push(m.to_string());
        }
        // keyword searches match anywhere in a value (full-text search)
        if field.is_none() {
            cur = cur
                .into_iter()
                .map(|v| match v {
                    Val::Str(st) => Val::Str(st.contains()),
                    Val::Num(n) => Val::Str(SStr::plain(&n).contains()),
                    other => other,
                })
                .collect();
        }
        // a field reference names a field too, so the branch's field mapping
        // applies to it as well (pySigma's field name mapping does the same)
        let mut mapped = Vec::new();
        for v in cur {
            match v {
                Val::FieldRef {
                    field: rf,
                    start,
                    end,
                } => match logsource::field(branch, &rf) {
                    FieldMap::Fields(v) => mapped.extend(v.into_iter().map(|f| Val::FieldRef {
                        field: f,
                        start,
                        end,
                    })),
                    FieldMap::Refused(why) => return Err(E::Unsupported(why)),
                    FieldMap::User | FieldMap::IntegrityLevel => {
                        return Err(E::Unsupported(format!(
                            "branch {}: `fieldref` to {rf}, which this log records in another form",
                            branch.name
                        )))
                    }
                },
                other => mapped.push(other),
            }
        }
        let mut group = Vec::new();
        for v in mapped {
            let v = match fmap {
                Some(FieldMap::User) => user_4688(v)?,
                Some(FieldMap::IntegrityLevel) => integrity_4688(v),
                _ => v,
            };
            if matches!(v, Val::Null) && field.is_none() {
                return Err(E::Invalid("a keyword cannot be null".into()));
            }
            group.push(value::compile(v, cased)?);
        }
        values.push(group);
    }
    Ok(Item {
        fields,
        values,
        all,
        negate,
        exists: None,
    })
}

fn search(def: &Yaml, branch: &Branch) -> Result<Search, E> {
    match def {
        Yaml::Hash(h) => {
            if h.is_empty() {
                return Err(E::Invalid("empty search identifier".into()));
            }
            let mut items = Vec::new();
            for (k, v) in h {
                let k = s(k).ok_or_else(|| E::Invalid("field names must be strings".into()))?;
                items.push(item(Some(&k), v, branch)?);
            }
            Ok(Search::All(items))
        }
        Yaml::Array(v) => {
            if v.is_empty() {
                return Err(E::Invalid("empty search identifier".into()));
            }
            let mut alts = Vec::new();
            let mut kws = Vec::new();
            for x in v {
                match x {
                    Yaml::Hash(_) => alts.push(search(x, branch)?),
                    Yaml::Array(_) => return Err(E::Invalid("a list inside a search list".into())),
                    other => kws.push(other.clone()),
                }
            }
            if !kws.is_empty() {
                alts.push(Search::All(vec![item(None, &Yaml::Array(kws), branch)?]));
            }
            Ok(if alts.len() == 1 {
                alts.pop().unwrap()
            } else {
                Search::Any(alts)
            })
        }
        Yaml::Null | Yaml::BadValue => Err(E::Invalid("empty search identifier".into())),
        other => Ok(Search::All(vec![item(None, other, branch)?])),
    }
}

/// Compile one rule document.
pub fn compile(doc: &Yaml) -> (Meta, Outcome, Vec<String>) {
    let m = meta(doc);
    let mut notes = Vec::new();
    if doc.as_hash().is_none() {
        return (
            m,
            Outcome::Invalid("the document is not a YAML mapping".into()),
            notes,
        );
    }
    match m.kind {
        "correlation" => {
            return (
                m,
                Outcome::Unsupported(vec![
                    "Sigma correlation rules are not evaluated by WLP".into()
                ]),
                notes,
            )
        }
        "filter" => {
            return (
                m,
                Outcome::Unsupported(vec![
                    "Sigma filters (meta rules that change other rules) are not applied by WLP"
                        .into(),
                ]),
                notes,
            )
        }
        _ => {}
    }
    if s(key(doc, "action")).as_deref() == Some("global") {
        return (
            m,
            Outcome::Unsupported(vec![
                "Sigma 1 rule collections (`action: global`) are not supported".into(),
            ]),
            notes,
        );
    }
    if m.title.is_none() {
        return (m, Outcome::Invalid("no title".into()), notes);
    }
    let ls = key(doc, "logsource");
    if ls.as_hash().is_none() {
        return (m, Outcome::Invalid("no logsource".into()), notes);
    }
    let det = key(doc, "detection");
    let Some(dh) = det.as_hash() else {
        return (m, Outcome::Invalid("no detection".into()), notes);
    };
    let mut ids = Vec::new();
    let mut defs = Vec::new();
    let mut conds_raw = Vec::new();
    for (k, v) in dh {
        let Some(k) = s(k) else {
            return (
                m,
                Outcome::Invalid("a search identifier is not a string".into()),
                notes,
            );
        };
        match k.as_str() {
            "condition" => match v {
                Yaml::Array(a) => {
                    for c in a {
                        match s(c) {
                            Some(c) => conds_raw.push(c),
                            None => {
                                return (
                                    m,
                                    Outcome::Invalid("condition is not a string".into()),
                                    notes,
                                )
                            }
                        }
                    }
                }
                other => match s(other) {
                    Some(c) => conds_raw.push(c),
                    None => {
                        return (
                            m,
                            Outcome::Invalid("condition is not a string".into()),
                            notes,
                        )
                    }
                },
            },
            "timeframe" => {
                notes.push("`timeframe` in detection is Sigma 1 aggregation syntax; ignored".into())
            }
            _ => {
                ids.push(k);
                defs.push(v);
            }
        }
    }
    if conds_raw.is_empty() {
        return (m, Outcome::Invalid("no condition".into()), notes);
    }
    let mut conds = Vec::new();
    for c in &conds_raw {
        match cond::parse(c, &ids) {
            Ok(c) => conds.push(c),
            Err(CondError::Invalid(e)) => {
                return (m, Outcome::Invalid(format!("condition {c:?}: {e}")), notes)
            }
            Err(CondError::Unsupported(e)) => {
                return (
                    m,
                    Outcome::Unsupported(vec![format!("condition {c:?}: {e}")]),
                    notes,
                )
            }
        }
    }
    let branches = match logsource::map(
        m.product.as_deref(),
        m.category.as_deref(),
        m.service.as_deref(),
        &mut notes,
    ) {
        Mapping::Branches(b) => b,
        Mapping::NotApplicable(why) => return (m, Outcome::NotApplicable(why), notes),
        Mapping::Unsupported(why) => return (m, Outcome::Unsupported(vec![why]), notes),
    };
    let mut compiled = Vec::new();
    let mut refused = Vec::new();
    for b in branches {
        let mut searches = Vec::new();
        let mut err = None;
        for d in &defs {
            match search(d, &b) {
                Ok(x) => searches.push(x),
                Err(e) => {
                    err = Some(e);
                    break;
                }
            }
        }
        match err {
            Some(E::Invalid(e)) => return (m, Outcome::Invalid(e), notes),
            Some(E::Unsupported(e)) => {
                refused.push(format!("branch {}: {e}", b.name));
                continue;
            }
            None => {}
        }
        let mut extra = Vec::new();
        for (f, vals) in &b.extra {
            let y = Yaml::Array(vals.iter().map(|v| Yaml::String(v.to_string())).collect());
            match item(Some(f), &y, &b) {
                Ok(i) => extra.push(i),
                Err(_) => unreachable!("static branch condition"),
            }
        }
        compiled.push(CompiledBranch {
            branch: b,
            searches,
            conds: conds.clone(),
            extra,
        });
    }
    if compiled.is_empty() {
        return (m, Outcome::Unsupported(refused), notes);
    }
    notes.extend(
        refused
            .into_iter()
            .map(|r| format!("{r} (other branches evaluated)")),
    );
    (m, Outcome::Rule(Rule { branches: compiled }), notes)
}

fn str_eq(a: &str, b: &str, cased: bool) -> bool {
    if cased {
        a == b
    } else {
        fold(a) == fold(b)
    }
}

impl Item {
    fn test(&self, ev: &Event) -> bool {
        let r = self.test_raw(ev);
        r != self.negate
    }

    fn present(&self, ev: &Event) -> bool {
        match &self.fields {
            Some(f) => f.iter().any(|k| ev.has(k)),
            None => true,
        }
    }

    fn test_raw(&self, ev: &Event) -> bool {
        if let Some(b) = self.exists {
            return self.present(ev) == b;
        }
        let group = |g: &Vec<Matcher>| g.iter().any(|m| self.one(m, ev));
        if self.all {
            self.values.iter().all(group)
        } else {
            self.values.iter().any(group)
        }
    }

    fn one(&self, m: &Matcher, ev: &Event) -> bool {
        let Some(fields) = &self.fields else {
            return ev
                .all_values()
                .any(|(o, f)| m.test(&FieldValue { orig: o, folded: f }));
        };
        match m {
            // absent, as pySigma's SQLite backend (`IS NULL`) and Chainsaw read it;
            // an empty value is matched by '' instead
            Matcher::Null => fields.iter().all(|k| !ev.has(k)),
            Matcher::FieldRef {
                field,
                start,
                end,
                cased,
            } => {
                let rk = fold(field);
                fields.iter().any(|k| {
                    ev.values(k).any(|(v, _)| {
                        ev.values(&rk).any(|(r, _)| {
                            let (v, r) = if *cased {
                                (v.to_string(), r.to_string())
                            } else {
                                (fold(v), fold(r))
                            };
                            match (start, end) {
                                (false, false) => str_eq(&v, &r, true),
                                (true, false) => v.starts_with(&r),
                                (false, true) => v.ends_with(&r),
                                (true, true) => v.contains(&r),
                            }
                        })
                    })
                })
            }
            _ => fields.iter().any(|k| {
                ev.values(k)
                    .any(|(o, f)| m.test(&FieldValue { orig: o, folded: f }))
            }),
        }
    }
}

impl Search {
    fn test(&self, ev: &Event) -> bool {
        match self {
            Search::All(items) => items.iter().all(|i| i.test(ev)),
            Search::Any(v) => v.iter().any(|s| s.test(ev)),
        }
    }
}

impl CompiledBranch {
    /// Whether the event comes from this branch's log (channel, event ID).
    pub fn selects(&self, ev: &Event) -> bool {
        let b = &self.branch;
        (b.channels.is_empty()
            || b.channels
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&ev.channel)))
            && (b.event_ids.is_empty() || b.event_ids.iter().any(|i| *i == ev.event_id))
    }

    /// Whether the rule matches an event this branch selects.
    pub fn matches(&self, ev: &Event) -> bool {
        if !self.extra.iter().all(|i| i.test(ev)) {
            return false;
        }
        let mut memo: Vec<Option<bool>> = vec![None; self.searches.len()];
        let mut f = |k: usize| *memo[k].get_or_insert_with(|| self.searches[k].test(ev));
        self.conds.iter().any(|c| cond::evaluate(c, &mut f))
    }
}

/// The folded channel names a rule's branches read (empty set: any channel).
pub fn channels(r: &Rule) -> BTreeSet<String> {
    r.branches
        .iter()
        .flat_map(|b| b.branch.channels.iter().map(|c| c.to_ascii_lowercase()))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(y: &str) -> (Meta, Outcome, Vec<String>) {
        let docs = yaml_rust2::YamlLoader::load_from_str(y).unwrap();
        compile(&docs[0])
    }

    fn matches(y: &str, pairs: &[(&str, &str)]) -> bool {
        let (_, o, _) = rule(y);
        let Outcome::Rule(r) = o else { panic!("{o:?}") };
        let ev = Event::from_pairs(pairs);
        r.branches.iter().any(|b| b.selects(&ev) && b.matches(&ev))
    }

    const PC: &str =
        "title: t\nlogsource:\n  product: windows\n  category: process_creation\ndetection:\n";

    #[test]
    fn process_creation_on_sysmon_and_4688() {
        let y = format!(
            "{PC}  sel:\n    Image|endswith: '\\whoami.exe'\n    User|endswith: '\\SYSTEM'\n  condition: sel\n"
        );
        let sysmon = [
            ("Channel", "Microsoft-Windows-Sysmon/Operational"),
            ("EventID", "1"),
            ("Image", "C:\\Windows\\System32\\WHOAMI.EXE"),
            ("User", "NT AUTHORITY\\SYSTEM"),
        ];
        assert!(matches(&y, &sysmon));
        let sec = [
            ("Channel", "Security"),
            ("EventID", "4688"),
            ("NewProcessName", "C:\\Windows\\System32\\whoami.exe"),
            ("TargetUserName", "SYSTEM"),
            ("TargetDomainName", "NT AUTHORITY"),
        ];
        assert!(matches(&y, &sec));
        // wrong event ID: not selected
        let mut other = sec;
        other[1] = ("EventID", "4689");
        assert!(!matches(&y, &other));
    }

    #[test]
    fn field_reference_is_mapped_per_branch() {
        let y = format!("{PC}  sel:\n    Image|fieldref: ParentImage\n  condition: sel\n");
        let sec = [
            ("Channel", "Security"),
            ("EventID", "4688"),
            ("NewProcessName", "C:\\Windows\\System32\\lsass.exe"),
            ("ParentProcessName", "C:\\WINDOWS\\System32\\lsass.exe"),
        ];
        assert!(matches(&y, &sec));
        let mut other = sec;
        other[3] = ("ParentProcessName", "C:\\Windows\\System32\\wininit.exe");
        assert!(!matches(&y, &other));
        let sysmon = [
            ("Channel", "Microsoft-Windows-Sysmon/Operational"),
            ("EventID", "1"),
            ("Image", "C:\\x.exe"),
            ("ParentImage", "c:\\X.EXE"),
        ];
        assert!(matches(&y, &sysmon));
    }

    #[test]
    fn user_with_domain_refuses_only_the_4688_branch() {
        let y = format!("{PC}  sel:\n    User: 'NT AUTHORITY\\SYSTEM'\n  condition: sel\n");
        let (_, o, notes) = rule(&y);
        let Outcome::Rule(r) = o else { panic!() };
        assert_eq!(r.branches.len(), 1);
        assert_eq!(r.branches[0].branch.name, "sysmon");
        assert!(notes[0].contains("security_4688"), "{notes:?}");
    }

    #[test]
    fn not_on_a_missing_field_holds() {
        let y = format!(
            "{PC}  sel:\n    CommandLine|contains: 'x'\n  filter:\n    OriginalFileName: 'a.exe'\n  condition: sel and not filter\n"
        );
        assert!(matches(
            &y,
            &[
                ("Channel", "Security"),
                ("EventID", "4688"),
                ("CommandLine", "axb")
            ]
        ));
    }

    #[test]
    fn keywords_null_exists_all_neq() {
        let base = "title: t\nlogsource:\n  product: windows\n  service: security\ndetection:\n";
        let ev = [
            ("Channel", "Security"),
            ("EventID", "4738"),
            ("PasswordLastSet", ""),
            ("CommandLine", "foo -ExternalUrl bar OabVirtualDirectory"),
        ];
        let y = format!("{base}  k:\n    '|all':\n      - 'OabVirtualDirectory'\n      - ' -ExternalUrl '\n  condition: k\n");
        assert!(matches(&y, &ev));
        let y = format!("{base}  k:\n    - 'nothing'\n    - 'EXTERNALURL'\n  condition: k\n");
        assert!(matches(&y, &ev));
        let y = format!("{base}  s:\n    PasswordLastSet: null\n  condition: s\n");
        assert!(!matches(&y, &ev));
        let y = format!("{base}  s:\n    PasswordLastSet: ''\n  condition: s\n");
        assert!(matches(&y, &ev));
        let y = format!("{base}  s:\n    Missing: null\n  condition: s\n");
        assert!(matches(&y, &ev));
        let y = format!("{base}  s:\n    PasswordLastSet|exists: true\n  condition: s\n");
        assert!(matches(&y, &ev));
        let y = format!("{base}  s:\n    Missing|exists: false\n  condition: s\n");
        assert!(matches(&y, &ev));
        let y = format!("{base}  s:\n    CommandLine|contains|all:\n      - foo\n      - nope\n  condition: s\n");
        assert!(!matches(&y, &ev));
        let y =
            format!("{base}  s:\n    EventID|neq:\n      - 4624\n      - 4625\n  condition: s\n");
        assert!(matches(&y, &ev));
        let y = format!("{base}  s:\n    EventID: 4738\n    CommandLine|cased|contains: 'externalurl'\n  condition: s\n");
        assert!(!matches(&y, &ev));
        let y =
            format!("{base}  s:\n    EventID|gte: 4700\n    EventID|lt: 4739\n  condition: s\n");
        assert!(matches(&y, &ev));
    }

    #[test]
    fn outcomes() {
        let (_, o, _) =
            rule("title: t\nlogsource:\n  product: linux\ndetection:\n  s: x\n  condition: s\n");
        assert!(matches!(o, Outcome::NotApplicable(_)));
        let (_, o, _) = rule("title: t\nlogsource:\n  product: windows\n  category: file_access\ndetection:\n  s: x\n  condition: s\n");
        assert!(matches!(o, Outcome::Unsupported(_)));
        let (_, o, _) = rule("title: t\nlogsource:\n  product: windows\ndetection:\n  s:\n    F|nosuch: x\n  condition: s\n");
        assert!(matches!(o, Outcome::Invalid(_)));
        let (_, o, _) = rule("title: t\nlogsource:\n  product: windows\ndetection:\n  s:\n    F|expand: '%x%'\n  condition: s\n");
        assert!(matches!(o, Outcome::Unsupported(_)));
        let (_, o, _) = rule("title: t\nlogsource:\n  product: windows\ndetection:\n  s:\n    F|re: '(?<=a)b'\n  condition: s\n");
        assert!(matches!(o, Outcome::Unsupported(_)), "{o:?}");
        let (_, o, _) = rule("title: t\ncorrelation:\n  type: event_count\n");
        assert!(matches!(o, Outcome::Unsupported(_)));
    }

    #[test]
    fn regex_takes_the_value_as_written() {
        let y = "title: t\nlogsource:\n  product: windows\ndetection:\n  s:\n    F|re: '^C:\\\\Win.*\\.exe$'\n  condition: s\n";
        assert!(matches(y, &[("F", "C:\\Windows\\x.exe")]));
        assert!(!matches(y, &[("F", "c:\\windows\\x.exe")]));
        let yi = "title: t\nlogsource:\n  product: windows\ndetection:\n  s:\n    F|re|i: '^C:\\\\Win.*\\.exe$'\n  condition: s\n";
        assert!(matches(yi, &[("F", "c:\\windows\\x.exe")]));
    }
}

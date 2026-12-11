//! Sigma `condition` expressions (specification, "Condition"): `and`, `or`,
//! `not`, brackets, `1 of <pattern>`, `all of <pattern>` and `them`.
//! Precedence, least to most binding: or, and, not, `x of`, brackets.
//! As in pySigma 2.4.0 (`sigma/conditions.py`), the operators are lower-case
//! keywords, the quantifiers are `1`, `any` and `all`, and a pattern that does
//! not itself start with `_` never selects an identifier starting with `_`
//! (the specification states that rule for `them`). Aggregations
//! (`| count() ...`) and `near` are Sigma 1 constructs that the current
//! specification replaced with correlation rules; they are reported as
//! unsupported.

#[derive(Debug, Clone, PartialEq)]
pub enum Cond {
    /// Index into the rule's search identifiers.
    Id(usize),
    Not(Box<Cond>),
    And(Vec<Cond>),
    Or(Vec<Cond>),
    /// At least `n` of the identifiers (`n == 0` means all of them).
    Of(usize, Vec<usize>),
}

#[derive(Debug, Clone, PartialEq)]
enum T {
    LP,
    RP,
    Word(String),
}

fn lex(s: &str) -> Result<Vec<T>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let flush = |cur: &mut String, out: &mut Vec<T>| {
        if !cur.is_empty() {
            out.push(T::Word(std::mem::take(cur)));
        }
    };
    for c in s.chars() {
        match c {
            '(' => {
                flush(&mut cur, &mut out);
                out.push(T::LP)
            }
            ')' => {
                flush(&mut cur, &mut out);
                out.push(T::RP)
            }
            '|' => return Err("aggregation (`| count() ...`) is Sigma 1 syntax".into()),
            c if c.is_whitespace() => flush(&mut cur, &mut out),
            c => cur.push(c),
        }
    }
    flush(&mut cur, &mut out);
    Ok(out)
}

/// Why a condition cannot be used.
#[derive(Debug, Clone, PartialEq)]
pub enum CondError {
    Invalid(String),
    Unsupported(String),
}

struct P<'a> {
    t: Vec<T>,
    i: usize,
    ids: &'a [String],
}

fn kw(t: Option<&T>, k: &str) -> bool {
    matches!(t, Some(T::Word(w)) if w == k)
}

/// `*` matches any run of characters (specification: "Matching is done with *
/// wildcards (any number of characters) at arbitrary positions").
fn pattern_match(pat: &str, s: &str) -> bool {
    let parts: Vec<&str> = pat.split('*').collect();
    if parts.len() == 1 {
        return pat == s;
    }
    let mut rest = s;
    if !rest.starts_with(parts[0]) {
        return false;
    }
    rest = &rest[parts[0].len()..];
    let last = parts[parts.len() - 1];
    for p in &parts[1..parts.len() - 1] {
        match rest.find(p) {
            Some(k) => rest = &rest[k + p.len()..],
            None => return false,
        }
    }
    rest.len() >= last.len() && rest.ends_with(last)
}

impl P<'_> {
    fn peek(&self) -> Option<&T> {
        self.t.get(self.i)
    }
    fn or(&mut self) -> Result<Cond, CondError> {
        let mut v = vec![self.and()?];
        while kw(self.peek(), "or") {
            self.i += 1;
            v.push(self.and()?);
        }
        Ok(if v.len() == 1 {
            v.pop().unwrap()
        } else {
            Cond::Or(v)
        })
    }
    fn and(&mut self) -> Result<Cond, CondError> {
        let mut v = vec![self.not()?];
        while kw(self.peek(), "and") {
            self.i += 1;
            v.push(self.not()?);
        }
        Ok(if v.len() == 1 {
            v.pop().unwrap()
        } else {
            Cond::And(v)
        })
    }
    fn not(&mut self) -> Result<Cond, CondError> {
        if kw(self.peek(), "not") {
            self.i += 1;
            return Ok(Cond::Not(Box::new(self.not()?)));
        }
        self.primary()
    }
    fn primary(&mut self) -> Result<Cond, CondError> {
        let inv = |m: String| CondError::Invalid(m);
        match self.peek().cloned() {
            Some(T::LP) => {
                self.i += 1;
                let c = self.or()?;
                if self.peek() != Some(&T::RP) {
                    return Err(inv("missing `)`".into()));
                }
                self.i += 1;
                Ok(c)
            }
            Some(T::Word(w)) => {
                let lw = w.as_str();
                if lw == "near" {
                    return Err(CondError::Unsupported("`near` is Sigma 1 syntax".into()));
                }
                if lw == "and" || lw == "or" || lw == "of" || lw == "them" {
                    return Err(inv(format!("unexpected `{w}`")));
                }
                if kw(self.t.get(self.i + 1), "of") {
                    let n = match lw {
                        "all" => 0,
                        "any" | "1" => 1,
                        _ => {
                            return Err(inv(format!(
                                "`{w} of`: the quantifier must be 1, any or all"
                            )))
                        }
                    };
                    self.i += 2;
                    let Some(T::Word(target)) = self.peek().cloned() else {
                        return Err(inv("`of` needs `them` or an identifier pattern".into()));
                    };
                    self.i += 1;
                    let own = target.starts_with('_');
                    let sel: Vec<usize> = (0..self.ids.len())
                        .filter(|&k| {
                            (target == "them" || pattern_match(&target, &self.ids[k]))
                                && (own || !self.ids[k].starts_with('_'))
                        })
                        .collect();
                    if sel.is_empty() {
                        return Err(inv(format!(
                            "`{w} of {target}` matches no search identifier"
                        )));
                    }
                    return Ok(Cond::Of(n, sel));
                }
                if w.contains('*') {
                    return Err(inv(format!(
                        "identifier pattern {w:?} without `1 of` or `all of`"
                    )));
                }
                self.i += 1;
                match self.ids.iter().position(|x| *x == w) {
                    Some(k) => Ok(Cond::Id(k)),
                    None => Err(inv(format!("undefined search identifier {w:?}"))),
                }
            }
            Some(T::RP) => Err(inv("unexpected `)`".into())),
            None => Err(inv("condition ends early".into())),
        }
    }
}

/// Parse one condition string against the rule's search identifiers.
pub fn parse(s: &str, ids: &[String]) -> Result<Cond, CondError> {
    let t = lex(s).map_err(CondError::Unsupported)?;
    if t.is_empty() {
        return Err(CondError::Invalid("empty condition".into()));
    }
    let mut p = P { t, i: 0, ids };
    let c = p.or()?;
    if p.i != p.t.len() {
        return Err(CondError::Invalid(format!(
            "unexpected text after the condition: {:?}",
            p.t[p.i..]
                .iter()
                .map(|t| match t {
                    T::LP => "(".to_string(),
                    T::RP => ")".to_string(),
                    T::Word(w) => w.clone(),
                })
                .collect::<Vec<_>>()
                .join(" ")
        )));
    }
    Ok(c)
}

/// Evaluate with a callback deciding each search identifier.
pub fn evaluate(c: &Cond, f: &mut dyn FnMut(usize) -> bool) -> bool {
    match c {
        Cond::Id(k) => f(*k),
        Cond::Not(x) => !evaluate(x, f),
        Cond::And(v) => v.iter().all(|x| evaluate(x, f)),
        Cond::Or(v) => v.iter().any(|x| evaluate(x, f)),
        Cond::Of(0, v) => v.iter().all(|&k| f(k)),
        Cond::Of(n, v) => v.iter().filter(|&&k| f(k)).take(*n).count() >= *n,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ids() -> Vec<String> {
        [
            "selection",
            "selection_b",
            "filter_1",
            "filter_2",
            "_private",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    }

    #[test]
    fn precedence_not_and_or() {
        // a or b and not c  ==  a or (b and (not c))
        let c = parse("selection or selection_b and not filter_1", &ids()).unwrap();
        assert_eq!(
            c,
            Cond::Or(vec![
                Cond::Id(0),
                Cond::And(vec![Cond::Id(1), Cond::Not(Box::new(Cond::Id(2)))])
            ])
        );
        let c = parse("(selection or selection_b) and not 1 of filter_*", &ids()).unwrap();
        assert_eq!(
            c,
            Cond::And(vec![
                Cond::Or(vec![Cond::Id(0), Cond::Id(1)]),
                Cond::Not(Box::new(Cond::Of(1, vec![2, 3])))
            ])
        );
    }

    #[test]
    fn them_skips_underscore_identifiers() {
        assert_eq!(
            parse("all of them", &ids()).unwrap(),
            Cond::Of(0, vec![0, 1, 2, 3])
        );
        assert_eq!(
            parse("any of sel*", &ids()).unwrap(),
            Cond::Of(1, vec![0, 1])
        );
        assert_eq!(parse("1 of _p*", &ids()).unwrap(), Cond::Of(1, vec![4]));
        assert_eq!(parse("1 of *_b", &ids()).unwrap(), Cond::Of(1, vec![1]));
        assert_eq!(
            parse("all of *", &ids()).unwrap(),
            Cond::Of(0, vec![0, 1, 2, 3])
        );
    }

    #[test]
    fn errors() {
        assert!(matches!(
            parse("selection and", &ids()),
            Err(CondError::Invalid(_))
        ));
        assert!(matches!(
            parse("nosuch", &ids()),
            Err(CondError::Invalid(_))
        ));
        assert!(matches!(
            parse("1 of x*", &ids()),
            Err(CondError::Invalid(_))
        ));
        assert!(matches!(
            parse("2 of filter_*", &ids()),
            Err(CondError::Invalid(_))
        ));
        // pySigma's operators are lower-case keywords
        assert!(matches!(
            parse("selection AND filter_1", &ids()),
            Err(CondError::Invalid(_))
        ));
        assert!(matches!(
            parse("(selection", &ids()),
            Err(CondError::Invalid(_))
        ));
        assert!(matches!(
            parse("selection | count() > 5", &ids()),
            Err(CondError::Unsupported(_))
        ));
    }

    #[test]
    fn evaluation() {
        let c = parse("all of filter_* or not selection", &ids()).unwrap();
        assert!(evaluate(&c, &mut |k| k == 2 || k == 3 || k == 0));
        assert!(!evaluate(&c, &mut |k| k == 2 || k == 0));
        assert!(evaluate(&c, &mut |_| false));
    }
}

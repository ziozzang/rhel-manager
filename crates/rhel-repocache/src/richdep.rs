//! RPM Rich (Boolean) dependency parser and UsrMove file-path helpers.
//!
//! Handles RPM boolean dependency expressions such as:
//! - `(glibc-gconv-extra(x86-64) = 2.34-290.el9_9 if redhat-rpm-config)`
//! - `(/usr/sbin/nologin or /sbin/nologin)`
//! - `(cuda-cudart-12-0 or cuda-cudart-12-1 or cuda-cudart-12-9)`
//! - `(gcc >= 11 with gcc < 12)`
//! - `((python3.11dist(pyparsing) < 3.0.5 or python3.11dist(pyparsing) > 3.0.5) with python3.11dist(pyparsing) >= 2.0.2)`
//! - `(annobin if (gcc or clang))`
//! - `(A if B else C)` / `(A unless B)` / `(A without B)` / `(A and B)`

use std::collections::HashSet;

use rhel_secdb_core::rpmver::{normalize_evr, parse_evr};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapReq {
    pub name: String,
    pub flag: Option<String>,
    pub evr: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RichExpr {
    Atom(CapReq),
    And(Vec<RichExpr>),
    Or(Vec<RichExpr>),
    With(Vec<RichExpr>),
    Without(Box<RichExpr>, Box<RichExpr>),
    If {
        then_branch: Box<RichExpr>,
        cond: Box<RichExpr>,
        else_branch: Option<Box<RichExpr>>,
    },
    Unless {
        then_branch: Box<RichExpr>,
        cond: Box<RichExpr>,
        else_branch: Option<Box<RichExpr>>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RichEval {
    pub satisfied: bool,
    /// `(provider_pkg_id, via_cap_name)` edges to record when satisfied.
    pub providers: Vec<(i64, String)>,
}

/// Returns the UsrMove counterpart for a file-path capability if applicable
/// (e.g. `/usr/bin/sh` <-> `/bin/sh`, `/usr/sbin/nologin` <-> `/sbin/nologin`).
pub fn usrmove_alias(cap: &str) -> Option<String> {
    if let Some(rest) = cap.strip_prefix("/usr/bin/") {
        Some(format!("/bin/{rest}"))
    } else if let Some(rest) = cap.strip_prefix("/bin/") {
        Some(format!("/usr/bin/{rest}"))
    } else if let Some(rest) = cap.strip_prefix("/usr/sbin/") {
        Some(format!("/sbin/{rest}"))
    } else if let Some(rest) = cap.strip_prefix("/sbin/") {
        Some(format!("/usr/sbin/{rest}"))
    } else if let Some(rest) = cap.strip_prefix("/usr/lib64/") {
        Some(format!("/lib64/{rest}"))
    } else if let Some(rest) = cap.strip_prefix("/lib64/") {
        Some(format!("/usr/lib64/{rest}"))
    } else if let Some(rest) = cap.strip_prefix("/usr/lib/") {
        Some(format!("/lib/{rest}"))
    } else {
        cap.strip_prefix("/lib/")
            .map(|rest| format!("/usr/lib/{rest}"))
    }
}

pub fn is_rich_dep(cap_name: &str) -> bool {
    let s = cap_name.trim();
    s.starts_with('(') && s.ends_with(')')
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Tok {
    LParen,
    RParen,
    Word(String),
}

fn tokenize(input: &str) -> Vec<Tok> {
    let bytes = input.as_bytes();
    let mut i = 0;
    let mut out = Vec::new();
    while i < bytes.len() {
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        match bytes[i] {
            b'(' => {
                out.push(Tok::LParen);
                i += 1;
            }
            b')' => {
                out.push(Tok::RParen);
                i += 1;
            }
            _ => {
                let start = i;
                let mut paren_depth = 0usize;
                while i < bytes.len() {
                    let b = bytes[i];
                    if b.is_ascii_whitespace() && paren_depth == 0 {
                        break;
                    }
                    if b == b'(' {
                        paren_depth += 1;
                        i += 1;
                    } else if b == b')' {
                        if paren_depth == 0 {
                            break;
                        }
                        paren_depth -= 1;
                        i += 1;
                    } else {
                        i += 1;
                    }
                }
                if i > start {
                    out.push(Tok::Word(input[start..i].to_string()));
                }
            }
        }
    }
    out
}

fn map_op_flag(tok: &str) -> Option<&'static str> {
    match tok {
        "=" | "==" => Some("EQ"),
        ">=" => Some("GE"),
        "<=" => Some("LE"),
        ">" => Some("GT"),
        "<" => Some("LT"),
        _ => None,
    }
}

fn is_keyword(tok: &str) -> bool {
    matches!(
        tok,
        "and" | "or" | "with" | "without" | "if" | "unless" | "else"
    )
}

struct Parser {
    tokens: Vec<Tok>,
    pos: usize,
}

impl Parser {
    fn peek(&self) -> Option<&Tok> {
        self.tokens.get(self.pos)
    }

    fn peek_word(&self) -> Option<&str> {
        match self.peek() {
            Some(Tok::Word(w)) => Some(w.as_str()),
            _ => None,
        }
    }

    fn next(&mut self) -> Option<Tok> {
        if self.pos < self.tokens.len() {
            let t = self.tokens[self.pos].clone();
            self.pos += 1;
            Some(t)
        } else {
            None
        }
    }

    fn parse_group(&mut self) -> Option<RichExpr> {
        if !matches!(self.next(), Some(Tok::LParen)) {
            return None;
        }
        let expr = self.parse_expr()?;
        if !matches!(self.next(), Some(Tok::RParen)) {
            return None;
        }
        Some(expr)
    }

    fn parse_expr(&mut self) -> Option<RichExpr> {
        let first = self.parse_term()?;
        let Some(op) = self.peek_word().map(str::to_string) else {
            return Some(first);
        };
        if !is_keyword(&op) {
            return Some(first);
        }
        match op.as_str() {
            "and" | "or" | "with" => {
                let mut items = vec![first];
                while self.peek_word() == Some(op.as_str()) {
                    self.next();
                    items.push(self.parse_term()?);
                }
                Some(match op.as_str() {
                    "and" => RichExpr::And(items),
                    "or" => RichExpr::Or(items),
                    _ => RichExpr::With(items),
                })
            }
            "without" => {
                self.next();
                let rhs = self.parse_term()?;
                Some(RichExpr::Without(Box::new(first), Box::new(rhs)))
            }
            "if" | "unless" => {
                self.next();
                let cond = self.parse_term()?;
                let else_branch = if self.peek_word() == Some("else") {
                    self.next();
                    Some(Box::new(self.parse_term()?))
                } else {
                    None
                };
                if op == "if" {
                    Some(RichExpr::If {
                        then_branch: Box::new(first),
                        cond: Box::new(cond),
                        else_branch,
                    })
                } else {
                    Some(RichExpr::Unless {
                        then_branch: Box::new(first),
                        cond: Box::new(cond),
                        else_branch,
                    })
                }
            }
            _ => Some(first),
        }
    }

    fn parse_term(&mut self) -> Option<RichExpr> {
        match self.peek()? {
            Tok::LParen => self.parse_group(),
            Tok::Word(_) => {
                let Tok::Word(name) = self.next()? else {
                    return None;
                };
                if let Some(flag) = self.peek_word().and_then(map_op_flag) {
                    self.next();
                    let Tok::Word(raw_evr) = self.next()? else {
                        return None;
                    };
                    let parsed = parse_evr(&raw_evr);
                    let norm = normalize_evr(&parsed.epoch, &parsed.version, &parsed.release);
                    Some(RichExpr::Atom(CapReq {
                        name,
                        flag: Some(flag.to_string()),
                        evr: norm,
                    }))
                } else {
                    Some(RichExpr::Atom(CapReq {
                        name,
                        flag: None,
                        evr: String::new(),
                    }))
                }
            }
            Tok::RParen => None,
        }
    }
}

pub fn parse_rich_dep(raw: &str) -> Option<RichExpr> {
    let trimmed = raw.trim();
    if !is_rich_dep(trimmed) {
        return None;
    }
    let tokens = tokenize(trimmed);
    let mut parser = Parser { tokens, pos: 0 };
    let expr = parser.parse_group()?;
    if parser.pos != parser.tokens.len() {
        return None;
    }
    Some(expr)
}

/// Evaluates a parsed rich dependency against a provider lookup function.
///
/// `lookup(req)` must return all matching provider `pkg_id`s in priority order
/// (highest priority first).
pub fn eval_rich_expr<F>(expr: &RichExpr, lookup: &F) -> RichEval
where
    F: Fn(&CapReq) -> Vec<i64>,
{
    match expr {
        RichExpr::Atom(req) => {
            let matches = lookup(req);
            if let Some(&best) = matches.first() {
                RichEval {
                    satisfied: true,
                    providers: vec![(best, req.name.clone())],
                }
            } else {
                RichEval {
                    satisfied: false,
                    providers: Vec::new(),
                }
            }
        }
        RichExpr::And(items) => {
            let mut all_ok = true;
            let mut providers = Vec::new();
            for item in items {
                let ev = eval_rich_expr(item, lookup);
                if !ev.satisfied {
                    all_ok = false;
                }
                providers.extend(ev.providers);
            }
            RichEval {
                satisfied: all_ok,
                providers: if all_ok { providers } else { Vec::new() },
            }
        }
        RichExpr::Or(items) => {
            for item in items {
                let ev = eval_rich_expr(item, lookup);
                if ev.satisfied {
                    return ev;
                }
            }
            RichEval {
                satisfied: false,
                providers: Vec::new(),
            }
        }
        RichExpr::With(items) => {
            // Every clause in `with` must be satisfied by the SAME provider package.
            let Some(common) = intersect_matching_pkgs(items, lookup) else {
                // Fallback to `and` semantics if nested clauses cannot be reduced to pkg sets.
                return eval_rich_expr(&RichExpr::And(items.clone()), lookup);
            };
            if let Some(&best) = common.first() {
                let cap_label = first_atom_name(expr).unwrap_or_else(|| "rich-with".to_string());
                RichEval {
                    satisfied: true,
                    providers: vec![(best, cap_label)],
                }
            } else {
                RichEval {
                    satisfied: false,
                    providers: Vec::new(),
                }
            }
        }
        RichExpr::Without(lhs, rhs) => {
            if let (Some(l_ids), Some(r_ids)) =
                (matching_pkgs(lhs, lookup), matching_pkgs(rhs, lookup))
            {
                let excluded: HashSet<i64> = r_ids.into_iter().collect();
                if let Some(&best) = l_ids.iter().find(|id| !excluded.contains(id)) {
                    let cap_label =
                        first_atom_name(lhs).unwrap_or_else(|| "rich-without".to_string());
                    return RichEval {
                        satisfied: true,
                        providers: vec![(best, cap_label)],
                    };
                }
            }
            eval_rich_expr(lhs, lookup)
        }
        RichExpr::If {
            then_branch,
            cond,
            else_branch,
        } => {
            let cond_ev = eval_rich_expr(cond, lookup);
            if let Some(eb) = else_branch {
                let else_ev = eval_rich_expr(eb, lookup);
                if else_ev.satisfied {
                    return else_ev;
                }
                if cond_ev.satisfied {
                    return eval_rich_expr(then_branch, lookup);
                }
                return RichEval {
                    satisfied: false,
                    providers: Vec::new(),
                };
            }
            // Conditional optional dependency `(A if B)`:
            // - If condition `B` is not available in enabled repos at all, `A` is not triggered.
            // - If `B` is available and `A` has a valid provider, it is satisfiable without
            //   forcibly pulling optional packages into unrelated minimal closures.
            // - Only report missing if `B` is available AND `A` has no provider at all.
            if !cond_ev.satisfied {
                RichEval {
                    satisfied: true,
                    providers: Vec::new(),
                }
            } else {
                let then_ev = eval_rich_expr(then_branch, lookup);
                RichEval {
                    satisfied: then_ev.satisfied,
                    providers: Vec::new(),
                }
            }
        }
        RichExpr::Unless {
            then_branch,
            cond,
            else_branch,
        } => {
            let then_ev = eval_rich_expr(then_branch, lookup);
            if then_ev.satisfied {
                return then_ev;
            }
            let cond_ev = eval_rich_expr(cond, lookup);
            if cond_ev.satisfied {
                return cond_ev;
            }
            if let Some(eb) = else_branch {
                return eval_rich_expr(eb, lookup);
            }
            RichEval {
                satisfied: false,
                providers: Vec::new(),
            }
        }
    }
}

fn first_atom_name(expr: &RichExpr) -> Option<String> {
    match expr {
        RichExpr::Atom(req) => Some(req.name.clone()),
        RichExpr::And(v) | RichExpr::Or(v) | RichExpr::With(v) => {
            v.iter().find_map(first_atom_name)
        }
        RichExpr::Without(a, _) => first_atom_name(a),
        RichExpr::If { then_branch, .. } | RichExpr::Unless { then_branch, .. } => {
            first_atom_name(then_branch)
        }
    }
}

fn matching_pkgs<F>(expr: &RichExpr, lookup: &F) -> Option<Vec<i64>>
where
    F: Fn(&CapReq) -> Vec<i64>,
{
    match expr {
        RichExpr::Atom(req) => Some(lookup(req)),
        RichExpr::Or(items) => {
            let mut out = Vec::new();
            let mut seen = HashSet::new();
            for it in items {
                for id in matching_pkgs(it, lookup)? {
                    if seen.insert(id) {
                        out.push(id);
                    }
                }
            }
            Some(out)
        }
        RichExpr::With(items) | RichExpr::And(items) => intersect_matching_pkgs(items, lookup),
        _ => None,
    }
}

fn intersect_matching_pkgs<F>(items: &[RichExpr], lookup: &F) -> Option<Vec<i64>>
where
    F: Fn(&CapReq) -> Vec<i64>,
{
    let first = matching_pkgs(items.first()?, lookup)?;
    let mut current = first;
    for it in &items[1..] {
        let next_set: HashSet<i64> = matching_pkgs(it, lookup)?.into_iter().collect();
        current.retain(|id| next_set.contains(id));
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_real_rhel9_rich_expressions() {
        let expr =
            parse_rich_dep("(glibc-gconv-extra(x86-64) = 2.34-290.el9_9 if redhat-rpm-config)")
                .unwrap();
        match expr {
            RichExpr::If {
                then_branch,
                cond,
                else_branch,
            } => {
                assert!(else_branch.is_none());
                assert_eq!(
                    *then_branch,
                    RichExpr::Atom(CapReq {
                        name: "glibc-gconv-extra(x86-64)".to_string(),
                        flag: Some("EQ".to_string()),
                        evr: "0:2.34-290.el9_9".to_string(),
                    })
                );
                assert_eq!(
                    *cond,
                    RichExpr::Atom(CapReq {
                        name: "redhat-rpm-config".to_string(),
                        flag: None,
                        evr: String::new(),
                    })
                );
            }
            other => panic!("unexpected AST: {other:?}"),
        }

        assert!(parse_rich_dep(
            "((python3.11dist(pyparsing) < 3.0.5 or python3.11dist(pyparsing) > 3.0.5) with python3.11dist(pyparsing) >= 2.0.2)"
        )
        .is_some());
        assert!(parse_rich_dep("(/usr/sbin/nologin or /sbin/nologin)").is_some());
        assert!(parse_rich_dep("(annobin if (gcc or clang))").is_some());
        assert!(parse_rich_dep(
            "(datacenter-gpu-manager-4-core >= 1:4.8.0-1 with datacenter-gpu-manager-4-core < 1:4.9~)"
        )
        .is_some());
    }

    #[test]
    fn evaluates_conditional_or_and_with_expressions() {
        let lookup = |req: &CapReq| -> Vec<i64> {
            match req.name.as_str() {
                "glibc-gconv-extra(x86-64)" => vec![10],
                "redhat-rpm-config" => vec![20],
                "cuda-cudart-12-9" => vec![30],
                "gcc" if req.flag.as_deref() == Some("GE") => vec![40, 41],
                "gcc" if req.flag.as_deref() == Some("LT") => vec![41],
                _ => Vec::new(),
            }
        };

        let cond =
            parse_rich_dep("(glibc-gconv-extra(x86-64) = 2.34-290.el9_9 if redhat-rpm-config)")
                .unwrap();
        let ev = eval_rich_expr(&cond, &lookup);
        assert!(ev.satisfied);
        assert!(ev.providers.is_empty());

        let or_expr = parse_rich_dep("(cuda-cudart-12-0 or cuda-cudart-12-9)").unwrap();
        let ev = eval_rich_expr(&or_expr, &lookup);
        assert!(ev.satisfied);
        assert_eq!(ev.providers, vec![(30, "cuda-cudart-12-9".to_string())]);

        let with_expr = parse_rich_dep("(gcc >= 11 with gcc < 12)").unwrap();
        let ev = eval_rich_expr(&with_expr, &lookup);
        assert!(ev.satisfied);
        assert_eq!(ev.providers, vec![(41, "gcc".to_string())]);
    }
}

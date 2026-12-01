//! RPM version comparison (`rpmvercmp`) and NEVRA/EVR parsing utilities.
//!
//! Faithfully implements the upstream RPM `rpmvercmp` specification:
//! - Epoch precedence (missing/empty epoch == "0")
//! - Tilde (`~`) pre-release operator (sorts before everything, including end-of-string)
//! - Caret (`^`) post-release operator (sorts after end-of-string, before all other chars)
//! - Non-alphanumeric separator skipping
//! - Numeric segments always sort newer than alphabetic segments
//! - Leading zeros stripped for numeric segment comparisons

use std::cmp::Ordering;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evr {
    pub epoch: String,
    pub version: String,
    pub release: String,
}

impl Evr {
    pub fn normalize_str(&self) -> String {
        let e = epoch_or_zero(&self.epoch);
        if self.release.is_empty() {
            format!("{e}:{}", self.version)
        } else {
            format!("{e}:{}-{}", self.version, self.release)
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Nevra {
    pub name: String,
    pub epoch: String,
    pub version: String,
    pub release: String,
    pub arch: String,
}

impl Nevra {
    pub fn evr(&self) -> Evr {
        Evr {
            epoch: self.epoch.clone(),
            version: self.version.clone(),
            release: self.release.clone(),
        }
    }

    pub fn canonical(&self) -> String {
        let e = epoch_or_zero(&self.epoch);
        if self.arch.is_empty() {
            format!("{}-{}:{}-{}", self.name, e, self.version, self.release)
        } else {
            format!(
                "{}-{}:{}-{}.{}",
                self.name, e, self.version, self.release, self.arch
            )
        }
    }
}

// VER-01, VER-03. The declaration order is the precedence of segment kinds.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Segment<'a> {
    Tilde,
    End,
    Caret,
    Alpha(&'a [u8]),
    Numeric(usize, &'a [u8]),
}

#[inline(always)]
fn next_segment<'a>(input: &mut &'a [u8]) -> Segment<'a> {
    while let Some((&first, rest)) = input.split_first() {
        if first == b'~' || first == b'^' {
            *input = rest;
            return if first == b'~' {
                Segment::Tilde
            } else {
                Segment::Caret
            };
        }
        if first.is_ascii_alphanumeric() {
            let numeric = first.is_ascii_digit();
            let length = input
                .iter()
                .take_while(|b| {
                    if numeric {
                        b.is_ascii_digit()
                    } else {
                        b.is_ascii_alphabetic()
                    }
                })
                .count();
            let (word, remaining) = input.split_at(length);
            *input = remaining;
            if numeric {
                let zeros = word.iter().take_while(|&&b| b == b'0').count();
                let digits = word.split_at(zeros).1;
                return Segment::Numeric(digits.len(), digits);
            }
            return Segment::Alpha(word);
        }
        *input = rest;
    }
    Segment::End
}

/// Compare two version or release segments without allocating.
pub fn rpmvercmp(a: &str, b: &str) -> Ordering {
    let (mut left, mut right) = (a.as_bytes(), b.as_bytes());
    if left.len().min(right.len()) >= 64 {
        // Matching complete tokens cannot affect the ordering. Keep the last shared
        // token in case the differing byte extends it (numeric length precedes value).
        let shared = left
            .iter()
            .zip(right)
            .position(|(l, r)| l != r)
            .unwrap_or(left.len().min(right.len()));
        if shared == left.len() && shared == right.len() {
            return Ordering::Equal;
        }
        let prefix = left.split_at(shared).0;
        let tail = match prefix.last() {
            Some(b) if b.is_ascii_digit() => prefix
                .iter()
                .rev()
                .take_while(|b| b.is_ascii_digit())
                .count(),
            Some(b) if b.is_ascii_alphabetic() => prefix
                .iter()
                .rev()
                .take_while(|b| b.is_ascii_alphabetic())
                .count(),
            _ => 0,
        };
        let skip = shared - tail;
        left = left.split_at(skip).1;
        right = right.split_at(skip).1;
    }
    loop {
        let a = next_segment(&mut left);
        let b = next_segment(&mut right);
        let order = a.cmp(&b);
        if order != Ordering::Equal || a == Segment::End {
            return order;
        }
    }
}

pub use rpmvercmp as compare_segments;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EpochError {
    Invalid,
    Overflow,
}

impl std::fmt::Display for EpochError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "RPM epoch must contain decimal digits",
            Self::Overflow => "RPM epoch exceeds u32::MAX",
        })
    }
}
impl std::error::Error for EpochError {}

// VER-07
pub fn parse_epoch(raw: Option<&str>) -> Result<u32, EpochError> {
    match raw {
        None | Some("" | "(none)") => Ok(0),
        Some(s) if s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse().map_err(|_| EpochError::Overflow)
        }
        _ => Err(EpochError::Invalid),
    }
}

fn epoch_or_zero(epoch: &str) -> &str {
    if matches!(epoch, "" | "(none)") {
        "0"
    } else {
        epoch
    }
}

// rpmverCmp compares a present (even empty) value after a NULL field.
fn release_order(a: Option<&str>, b: Option<&str>) -> Ordering {
    match (a, b) {
        (Some(a), Some(b)) => rpmvercmp(a, b),
        _ => a.is_some().cmp(&b.is_some()),
    }
}

fn present(field: &str) -> Option<&str> {
    (!field.is_empty()).then_some(field)
}

type Label<'a> = (&'a str, &'a str, Option<&'a str>);

fn checked_order(a: Label<'_>, b: Label<'_>) -> Result<Ordering, EpochError> {
    Ok(parse_epoch(Some(a.0))?
        .cmp(&parse_epoch(Some(b.0))?)
        .then_with(|| rpmvercmp(a.1, b.1))
        .then_with(|| release_order(a.2, b.2)))
}

// Existing sort callbacks must return an Ordering. For unvalidated legacy
// labels retain their original byte-segment epoch ordering.
fn sort_order(a: Label<'_>, b: Label<'_>) -> Ordering {
    checked_order(a, b).unwrap_or_else(|_| {
        rpmvercmp(epoch_or_zero(a.0), epoch_or_zero(b.0))
            .then_with(|| rpmvercmp(a.1, b.1))
            .then_with(|| release_order(a.2, b.2))
    })
}

/// Compare inventory labels. Their empty release represents an absent RPM tag.
pub fn label_compare(a: (&str, &str, &str), b: (&str, &str, &str)) -> Ordering {
    sort_order((a.0, a.1, present(a.2)), (b.0, b.1, present(b.2)))
}

pub fn compare_evr(ea: &str, va: &str, ra: &str, eb: &str, vb: &str, rb: &str) -> Ordering {
    label_compare((ea, va, ra), (eb, vb, rb))
}

fn split_evr(raw: &str) -> (&str, &str, Option<&str>) {
    let raw = raw.trim();
    let (epoch, vr) = raw
        .split_once(':')
        .filter(|(prefix, _)| !prefix.trim_start_matches('-').contains('-'))
        .unwrap_or(("", raw));
    match vr.rsplit_once('-') {
        Some((version, release)) => (epoch, version, Some(release)),
        None => (epoch, vr, None),
    }
}

/// Parse an external EVR, rejecting invalid or overflowing epochs.
pub fn parse_evr(raw: &str) -> Result<Evr, EpochError> {
    let (epoch, version, release) = split_evr(raw);
    Ok(Evr {
        epoch: parse_epoch(Some(epoch))?.to_string(),
        version: version.into(),
        release: release.unwrap_or_default().into(),
    })
}

/// Sort externally supplied EVRs, rejecting malformed or overflowing epochs.
pub fn try_evr_compare(a: &str, b: &str) -> Result<Ordering, EpochError> {
    checked_order(split_evr(a), split_evr(b))
}

pub fn evr_compare(a: &str, b: &str) -> Ordering {
    sort_order(split_evr(a), split_evr(b))
}

#[derive(Clone, Copy)]
pub enum Sense {
    Less,
    LessEqual,
    Equal,
    GreaterEqual,
    Greater,
}

impl Sense {
    fn equal(self) -> bool {
        matches!(self, Self::LessEqual | Self::Equal | Self::GreaterEqual)
    }
    fn less(self) -> bool {
        matches!(self, Self::LessEqual | Self::Less)
    }
    fn greater(self) -> bool {
        matches!(self, Self::GreaterEqual | Self::Greater)
    }
}

/// Dependency ranges follow rpmverOverlap, including release-less equality.
pub fn ranges_overlap(left: &str, lf: Sense, right: &str, rf: Sense) -> Result<bool, EpochError> {
    let (le, lv, lr) = split_evr(left);
    let (re, rv, rr) = split_evr(right);
    let (lr, rr) = (lr.unwrap_or_default(), rr.unwrap_or_default());
    let order = parse_epoch(Some(le))?
        .cmp(&parse_epoch(Some(re))?)
        .then_with(|| rpmvercmp(lv, rv));
    let order = if order != Ordering::Equal {
        order
    } else if !lr.is_empty() && !rr.is_empty() {
        rpmvercmp(lr, rr)
    } else if (!lr.is_empty() && rf.equal()) || (!rr.is_empty() && lf.equal()) {
        return Ok(true);
    } else {
        Ordering::Equal
    };
    Ok(match order {
        Ordering::Less => lf.greater() || rf.less(),
        Ordering::Greater => lf.less() || rf.greater(),
        Ordering::Equal => {
            (lf.equal() && rf.equal()) || (lf.less() && rf.less()) || (lf.greater() && rf.greater())
        }
    })
}

pub fn check_evr_match(provided: &str, flag: Option<&str>, required: &str) -> bool {
    let Some(flag) = flag.filter(|f| !f.is_empty()) else {
        return true;
    };
    if required.is_empty() {
        return true;
    }
    if provided.is_empty() {
        return false;
    }
    let sense = match flag.to_ascii_uppercase().as_str() {
        "EQ" | "=" => Sense::Equal,
        "GE" | ">=" => Sense::GreaterEqual,
        "GT" | ">" => Sense::Greater,
        "LE" | "<=" => Sense::LessEqual,
        "LT" | "<" => Sense::Less,
        _ => return false,
    };
    ranges_overlap(provided, Sense::Equal, required, sense).unwrap_or(false)
}
const KNOWN_ARCHES: &[&str] = &[
    "x86_64", "aarch64", "ppc64le", "s390x", "noarch", "i686", "i386", "src", "nosrc",
];

/// Parse an RPM NEVRA (or NEVR) string into structured fields.
/// Handles:
/// - `openssl-1:3.0.7-27.el9_4.x86_64`
/// - `openssl-3.0.7-27.el9_4.x86_64`
/// - `openssl-1:3.0.7-27.el9_4.x86_64.rpm`
/// - `openssl-1:3.0.7-27.el9_4`
pub fn parse_nevra(raw: &str) -> Option<Nevra> {
    let mut s = raw.trim();
    if let Some(stripped) = s.strip_suffix(".rpm") {
        s = stripped;
    }
    if s.is_empty() {
        return None;
    }

    // Split off arch if last dot-token is a known arch
    let (without_arch, arch) = match s.rsplit_once('.') {
        Some((head, tail)) if KNOWN_ARCHES.contains(&tail) => (head, tail.to_string()),
        _ => (s, String::new()),
    };

    // Split release from the right
    let (name_ev, release) = without_arch.rsplit_once('-')?;
    if release.is_empty() {
        return None;
    }

    // Split name and epoch:version from the right
    let (name, ev) = name_ev.rsplit_once('-')?;
    if name.is_empty() || ev.is_empty() {
        return None;
    }

    let (epoch, version) = match ev.split_once(':') {
        Some((e, v)) if !v.is_empty() => (parse_epoch(Some(e)).ok()?.to_string(), v),
        None => ("0".to_owned(), ev),
        _ => return None,
    };

    Some(Nevra {
        name: name.to_string(),
        epoch,
        version: version.to_string(),
        release: release.to_string(),
        arch,
    })
}

/// Normalize `(epoch, version, release)` into canonical EVR string.
pub fn normalize_evr(epoch: &str, version: &str, release: &str) -> String {
    let e = epoch_or_zero(epoch);
    if release.is_empty() {
        if version.is_empty() {
            String::new()
        } else {
            format!("{e}:{version}")
        }
    } else {
        format!("{e}:{version}-{release}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_labels_and_absent_fields() -> Result<(), EpochError> {
        let Some(mut n) = parse_nevra("pkg-00:1-1.x86_64") else {
            return Err(EpochError::Invalid);
        };
        assert_eq!(n.epoch, "0");
        for missing in ["", "(none)"] {
            n.epoch = missing.to_owned();
            assert_eq!(n.canonical(), "pkg-0:1-1.x86_64");
            assert_eq!(n.evr().normalize_str(), "0:1-1");
            assert_eq!(normalize_evr(missing, "1", "1"), "0:1-1");
        }
        assert_eq!(
            label_compare(("", "", ""), ("", "~", "")),
            Ordering::Greater
        );
        assert_eq!(parse_evr("1.0-1:2")?.release, "1:2");
        assert_eq!(parse_evr("bad:1"), Err(EpochError::Invalid));
        Ok(())
    }

    #[test]
    fn test_evr_compare() {
        assert_eq!(
            compare_evr("1", "3.0.7", "17.el9_2", "1", "3.0.7", "27.el9_4"),
            Ordering::Less
        );
        assert_eq!(
            compare_evr("0", "8.7p1", "34.el9", "0", "8.7p1", "38.el9_4.1"),
            Ordering::Less
        );
        assert_eq!(
            compare_evr("1", "1.22.1", "5.el9_4", "1", "1.22.1", "5.el9_4"),
            Ordering::Equal
        );
    }
}

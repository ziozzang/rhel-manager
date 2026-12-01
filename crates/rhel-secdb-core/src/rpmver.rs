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
        let e = if self.epoch.is_empty() {
            "0"
        } else {
            &self.epoch
        };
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
        let e = if self.epoch.is_empty() {
            "0"
        } else {
            &self.epoch
        };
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

/// Compare two RPM version or release strings according to `rpmvercmp`.
pub fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }

    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let la = ab.len();
    let lb = bb.len();
    let mut ia = 0usize;
    let mut ib = 0usize;

    while ia < la || ib < lb {
        // 1. Skip non-alphanumeric separators except '~' and '^'
        while ia < la && !ab[ia].is_ascii_alphanumeric() && ab[ia] != b'~' && ab[ia] != b'^' {
            ia += 1;
        }
        while ib < lb && !bb[ib].is_ascii_alphanumeric() && bb[ib] != b'~' && bb[ib] != b'^' {
            ib += 1;
        }

        // 2. Tilde (~): sorts earlier than anything, even end-of-string
        let a_tilde = ia < la && ab[ia] == b'~';
        let b_tilde = ib < lb && bb[ib] == b'~';
        if a_tilde || b_tilde {
            if !a_tilde {
                return Ordering::Greater;
            }
            if !b_tilde {
                return Ordering::Less;
            }
            ia += 1;
            ib += 1;
            continue;
        }

        // 3. Caret (^): sorts after end-of-string, but earlier than any other char
        let a_caret = ia < la && ab[ia] == b'^';
        let b_caret = ib < lb && bb[ib] == b'^';
        if a_caret || b_caret {
            if ia >= la {
                return Ordering::Less;
            }
            if ib >= lb {
                return Ordering::Greater;
            }
            if !a_caret {
                return Ordering::Greater;
            }
            if !b_caret {
                return Ordering::Less;
            }
            ia += 1;
            ib += 1;
            continue;
        }

        // 4. End-of-string check
        if ia >= la || ib >= lb {
            break;
        }

        // 5. Extract contiguous numeric or alphabetic segment
        let is_num = ab[ia].is_ascii_digit();
        let start_a = ia;
        let start_b = ib;
        if is_num {
            while ia < la && ab[ia].is_ascii_digit() {
                ia += 1;
            }
            while ib < lb && bb[ib].is_ascii_digit() {
                ib += 1;
            }
        } else {
            while ia < la && ab[ia].is_ascii_alphabetic() {
                ia += 1;
            }
            while ib < lb && bb[ib].is_ascii_alphabetic() {
                ib += 1;
            }
        }

        let seg_a = &ab[start_a..ia];
        let seg_b = &bb[start_b..ib];

        // 6. Numeric segments always beat alphabetic segments
        if seg_b.is_empty() {
            return if is_num {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }

        if is_num {
            let trimmed_a = strip_leading_zeros(seg_a);
            let trimmed_b = strip_leading_zeros(seg_b);
            if trimmed_a.len() != trimmed_b.len() {
                return trimmed_a.len().cmp(&trimmed_b.len());
            }
            let ord = trimmed_a.cmp(trimmed_b);
            if ord != Ordering::Equal {
                return ord;
            }
        } else {
            let ord = seg_a.cmp(seg_b);
            if ord != Ordering::Equal {
                return ord;
            }
        }
    }

    if ia >= la && ib >= lb {
        Ordering::Equal
    } else if ia >= la {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

fn strip_leading_zeros(bytes: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < bytes.len() && bytes[i] == b'0' {
        i += 1;
    }
    &bytes[i..]
}

/// Compare two `(epoch, version, release)` tuples matching `rpm.labelCompare`.
pub fn label_compare(evr1: (&str, &str, &str), evr2: (&str, &str, &str)) -> Ordering {
    let e1 = if evr1.0.is_empty() { "0" } else { evr1.0 };
    let e2 = if evr2.0.is_empty() { "0" } else { evr2.0 };

    if e1 != e2 {
        let ord = rpmvercmp(e1, e2);
        if ord != Ordering::Equal {
            return ord;
        }
    }

    let ord = rpmvercmp(evr1.1, evr2.1);
    if ord != Ordering::Equal {
        return ord;
    }

    if !evr1.2.is_empty() || !evr2.2.is_empty() {
        return rpmvercmp(evr1.2, evr2.2);
    }

    Ordering::Equal
}

/// Parse an EVR string such as `1:3.0.7-27.el9_4`, `3.0.7-27.el9_4`, or `3.0.7`.
pub fn parse_evr(raw: &str) -> Evr {
    let s = raw.trim();
    if s.is_empty() {
        return Evr {
            epoch: "0".to_string(),
            version: String::new(),
            release: String::new(),
        };
    }

    let (epoch, rest) = match s.split_once(':') {
        Some((e, r)) => {
            let e = e.trim();
            (if e.is_empty() { "0" } else { e }, r)
        }
        None => ("0", s),
    };

    let (version, release) = match rest.rsplit_once('-') {
        Some((v, rel)) => (v, rel),
        None => (rest, ""),
    };

    Evr {
        epoch: epoch.to_string(),
        version: version.to_string(),
        release: release.to_string(),
    }
}

/// Compare two EVR strings.
pub fn evr_compare(evr_a: &str, evr_b: &str) -> Ordering {
    let a = parse_evr(evr_a);
    let b = parse_evr(evr_b);
    label_compare(
        (&a.epoch, &a.version, &a.release),
        (&b.epoch, &b.version, &b.release),
    )
}

/// Check if a provided EVR satisfies a required `(flag, evr)` constraint.
pub fn check_evr_match(prov_evr: &str, req_flag: Option<&str>, req_evr: &str) -> bool {
    let flag = match req_flag {
        Some(f) if !f.is_empty() => f,
        _ => return true,
    };
    if req_evr.is_empty() {
        return true;
    }
    if prov_evr.is_empty() {
        return false;
    }

    let p = parse_evr(prov_evr);
    let r = parse_evr(req_evr);

    let ord = if r.release.is_empty() {
        label_compare((&p.epoch, &p.version, ""), (&r.epoch, &r.version, ""))
    } else {
        label_compare(
            (&p.epoch, &p.version, &p.release),
            (&r.epoch, &r.version, &r.release),
        )
    };

    match flag.to_ascii_uppercase().as_str() {
        "EQ" => ord == Ordering::Equal,
        "GE" => ord != Ordering::Less,
        "LE" => ord != Ordering::Greater,
        "GT" => ord == Ordering::Greater,
        "LT" => ord == Ordering::Less,
        _ => false,
    }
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
        Some((e, v)) if !v.is_empty() && e.chars().all(|c| c.is_ascii_digit()) => {
            (if e.is_empty() { "0" } else { e }, v)
        }
        None => ("0", ev),
        _ => return None,
    };

    Some(Nevra {
        name: name.to_string(),
        epoch: epoch.to_string(),
        version: version.to_string(),
        release: release.to_string(),
        arch,
    })
}

/// Normalize `(epoch, version, release)` into canonical EVR string.
pub fn normalize_evr(epoch: &str, version: &str, release: &str) -> String {
    let e = if epoch.is_empty() { "0" } else { epoch };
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

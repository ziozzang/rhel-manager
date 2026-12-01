//! RPM identity parsing and compatibility adapters for the shared EVR comparator.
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

pub use rhel_core::rpmver::{compare_segments as rpmvercmp, parse_epoch};

/// Compare two (epoch, version, release) triples with the workspace comparator.
pub fn label_compare(a: (&str, &str, &str), b: (&str, &str, &str)) -> Ordering {
    rhel_core::rpmver::compare_evr(a.0, a.1, a.2, b.0, b.1, b.2)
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
    "x86_64", "aarch64", "ppc64le", "s390x", "noarch", "i686", "i386", "i486", "i586", "ppc",
    "ppc64", "s390", "armv7hl", "ia64", "src", "nosrc",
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
        Some((e, v))
            if !v.is_empty()
                && e.bytes().all(|c| c.is_ascii_digit())
                && e.parse::<u32>().is_ok() =>
        {
            (e, v)
        }
        None => ("0", ev),
        _ => return None,
    };

    let valid_segment = |value: &str| {
        value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".+_~^%".contains(&c))
    };
    if !valid_segment(version)
        || !valid_segment(release)
        || !name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".+_-".contains(&c))
    {
        return None;
    }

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

/// An installed binary RPM must have a recognized architecture and a complete EVR.
pub(crate) fn binary_rpm(raw: &str) -> Option<Nevra> {
    parse_nevra(raw).filter(|n| !matches!(n.arch.as_str(), "" | "src" | "nosrc"))
}

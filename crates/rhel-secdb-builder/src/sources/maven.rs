//! ComparableVersion's common numeric releases, named qualifiers and numeric builds.
//! Unsupported vendor syntax stays in the raw record. All comparisons (including
//! equality) use the same lexicographic key, without fixed-width integer parsing.
use anyhow::{ensure, Context, Result};

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
struct Number(usize, String);

impl Number {
    fn parse(raw: &str) -> Result<Self> {
        ensure!(
            !raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()),
            "invalid Maven number"
        );
        let digits = raw.trim_start_matches('0');
        Ok(Self(digits.len(), digits.to_owned()))
    }
}

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
enum Qualifier {
    Alpha,
    Beta,
    Milestone,
    Rc,
    Snapshot,
    Release,
    ServicePack,
    Vendor(String),
    Build,
}

#[derive(Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct Version {
    release: Vec<Number>,
    qualifier: Qualifier,
    sequence: Option<Number>,
}

impl Version {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.to_ascii_lowercase();
        let end = s
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(s.len());
        let (prefix, suffix) = s.split_at(end);
        // Maven nests a hyphen after a dotted text token differently from
        // a hyphen after a numeric release. Do not flatten that nested form.
        ensure!(
            !(prefix.ends_with('.') && suffix.contains('-')),
            "unsupported nested Maven qualifier"
        );
        let prefix = if suffix.starts_with(|c: char| c.is_ascii_alphabetic()) {
            prefix.strip_suffix('.').unwrap_or(prefix)
        } else {
            prefix
        };
        let mut release = prefix
            .split('.')
            .map(Number::parse)
            .collect::<Result<Vec<_>>>()?;
        while release.last().is_some_and(|n| n.0 == 0) {
            release.pop();
        }
        let suffix = if let Some(tail) = suffix.strip_prefix('-') {
            ensure!(!tail.is_empty(), "empty Maven qualifier");
            tail
        } else {
            suffix
        };
        let end = suffix
            .find(|c: char| !c.is_ascii_alphabetic())
            .unwrap_or(suffix.len());
        let (name, serial) = suffix.split_at(end);
        let numbered = serial.starts_with(|c: char| c.is_ascii_digit());
        let qualifier = match name {
            "alpha" => Qualifier::Alpha,
            "a" if numbered => Qualifier::Alpha,
            "beta" => Qualifier::Beta,
            "b" if numbered => Qualifier::Beta,
            "milestone" => Qualifier::Milestone,
            "m" if numbered => Qualifier::Milestone,
            "rc" | "cr" => Qualifier::Rc,
            "snapshot" => Qualifier::Snapshot,
            "" if !serial.is_empty() => Qualifier::Build,
            "" | "ga" | "final" | "release" => Qualifier::Release,
            "sp" => Qualifier::ServicePack,
            other => Qualifier::Vendor(other.to_owned()),
        };
        let sequence = if serial.is_empty() {
            None
        } else {
            let digits = if name.is_empty() {
                serial
            } else {
                serial.strip_prefix('-').unwrap_or(serial)
            };
            let n = Number::parse(digits).context("unsupported Maven suffix")?;
            (n.0 != 0).then_some(n)
        };
        ensure!(
            qualifier != Qualifier::Release || serial.is_empty(),
            "unsupported release alias suffix"
        );
        let qualifier = if qualifier == Qualifier::Build && sequence.is_none() {
            Qualifier::Release
        } else {
            qualifier
        };
        Ok(Self {
            release,
            qualifier,
            sequence,
        })
    }
}

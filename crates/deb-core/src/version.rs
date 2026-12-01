//! Debian Policy §5.6.12. Preserve the spelling separately from its ordering.
use std::{cmp::Ordering, error::Error, fmt};

#[derive(Debug, PartialEq, Eq)]
pub struct InvalidVersion;

impl fmt::Display for InvalidVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid Debian version")
    }
}
impl Error for InvalidVersion {}

#[derive(Debug, Clone, Copy)]
pub struct Version<'a> {
    raw: &'a str,
    epoch: u32,
    upstream: &'a str,
    revision: &'a str,
}

impl<'a> Version<'a> {
    pub fn parse(raw: &'a str) -> Result<Self, InvalidVersion> {
        let (epoch, rest) = raw.split_once(':').unwrap_or(("0", raw));
        let (upstream, revision) = rest.rsplit_once('-').unwrap_or((rest, "0"));
        let valid_char = |c: u8| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'+' | b'~');
        if epoch.is_empty()
            || !epoch.bytes().all(|c| c.is_ascii_digit())
            || !upstream.as_bytes().first().is_some_and(u8::is_ascii_digit)
            // dpkg also accepts a historical colon inside upstream after an explicit epoch.
            || !upstream.bytes().all(|c| valid_char(c) || matches!(c, b'-' | b':'))
            || revision.is_empty()
            || !revision.bytes().all(valid_char)
        {
            return Err(InvalidVersion);
        }
        // Both target dpkg implementations reject epochs beyond a signed 32-bit maximum.
        let epoch = epoch.parse::<u32>().map_err(|_| InvalidVersion)?;
        if epoch > i32::MAX as u32 {
            return Err(InvalidVersion);
        }
        Ok(Self {
            raw,
            epoch,
            upstream,
            revision,
        })
    }
    pub fn as_str(self) -> &'a str {
        self.raw
    }
}

fn numeric(a: &[u8], b: &[u8]) -> Ordering {
    let significant = |s: &[u8]| s.iter().position(|&c| c != b'0').unwrap_or(s.len());
    let a = &a[significant(a)..];
    let b = &b[significant(b)..];
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}

fn rank(c: Option<&u8>) -> i16 {
    match c.copied() {
        Some(b'~') => -1,
        None | Some(b'0'..=b'9') => 0,
        Some(c) if c.is_ascii_alphabetic() => i16::from(c),
        Some(c) => 256 + i16::from(c),
    }
}

fn part(mut a: &[u8], mut b: &[u8]) -> Ordering {
    while !a.is_empty() || !b.is_empty() {
        while a.first().is_some_and(|c| !c.is_ascii_digit())
            || b.first().is_some_and(|c| !c.is_ascii_digit())
        {
            let order = rank(a.first()).cmp(&rank(b.first()));
            if order != Ordering::Equal {
                return order;
            }
            // Equal non-digit ranks imply a character on both sides.
            a = &a[1..];
            b = &b[1..];
        }
        let digits = |s: &[u8]| {
            s.iter()
                .position(|c| !c.is_ascii_digit())
                .unwrap_or(s.len())
        };
        let (an, ar) = a.split_at(digits(a));
        let (bn, br) = b.split_at(digits(b));
        let order = numeric(an, bn);
        if order != Ordering::Equal {
            return order;
        }
        a = ar;
        b = br;
    }
    Ordering::Equal
}

impl Ord for Version<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| part(self.upstream.as_bytes(), other.upstream.as_bytes()))
            .then_with(|| part(self.revision.as_bytes(), other.revision.as_bytes()))
    }
}
impl PartialOrd for Version<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl PartialEq for Version<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for Version<'_> {}

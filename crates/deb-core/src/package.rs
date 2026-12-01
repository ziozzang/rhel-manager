//! Installed-package identities and dpkg database states.
use crate::{
    control::{required, stanzas},
    version::Version,
    Error, Fields,
};
use std::collections::BTreeSet;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Package {
    pub name: String,
    pub architecture: String,
    pub version: String,
    pub source_name: String,
    pub source_version: String,
}

fn package_name(s: &str) -> bool {
    s.len() >= 2
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'+' | b'.')
        })
}

impl Package {
    pub(crate) fn from_fields(fields: &Fields) -> Result<Self, &'static str> {
        let name = required(fields, "package")?;
        let architecture = required(fields, "architecture")?;
        if !package_name(name) {
            return Err("invalid package name");
        }
        if !architecture
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("invalid architecture");
        }
        let version = required(fields, "version")?;
        Version::parse(version).map_err(|_| "invalid package version")?;
        let source = fields.get("source").map(String::as_str).unwrap_or(name);
        let (source_name, source_version) = match source.split_once('(') {
            None => (source, version),
            Some((name, tail)) => (
                name.trim_end_matches([' ', '\t']),
                tail.strip_suffix(')').ok_or("invalid Source")?,
            ),
        };
        if !package_name(source_name) {
            return Err("invalid source name");
        }
        Version::parse(source_version).map_err(|_| "invalid source version")?;
        Ok(Self {
            name: name.into(),
            architecture: architecture.into(),
            version: version.into(),
            source_name: source_name.into(),
            source_version: source_version.into(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Status {
    pub want: String,
    pub error_flag: String,
    pub state: String,
}

impl Status {
    fn parse(value: &str) -> Result<Self, &'static str> {
        let mut words = value.split_ascii_whitespace();
        let (Some(want), Some(error_flag), Some(state), None) =
            (words.next(), words.next(), words.next(), words.next())
        else {
            return Err("invalid Status");
        };
        if !matches!(want, "unknown" | "install" | "hold" | "deinstall" | "purge")
            || !matches!(error_flag, "ok" | "reinstreq")
            || !matches!(
                state,
                "not-installed"
                    | "config-files"
                    | "half-installed"
                    | "unpacked"
                    | "half-configured"
                    | "triggers-awaited"
                    | "triggers-pending"
                    | "installed"
            )
            || value.contains('\n')
        {
            return Err("unknown Status");
        }
        Ok(Self {
            want: want.into(),
            error_flag: error_flag.into(),
            state: state.into(),
        })
    }

    pub fn is_installed(&self) -> bool {
        self.state == "installed"
    }
}

#[derive(Debug)]
pub struct StatusRecord {
    /// Selection-only records can omit a binary version and architecture.
    pub package: Option<Package>,
    pub status: Status,
    pub fields: Fields,
}

impl StatusRecord {
    /// dpkg-query reports the default "no" when the database omits Multi-Arch.
    pub fn multi_arch(&self) -> &str {
        self.fields
            .get("multi-arch")
            .map(String::as_str)
            .unwrap_or("no")
    }
}

pub fn parse_status(input: &[u8]) -> impl Iterator<Item = Result<StatusRecord, Error>> + '_ {
    let mut seen = BTreeSet::new();
    stanzas(input).map(move |stanza| {
        let (offset, fields) = stanza?;
        let error = |reason| Error { offset, reason };
        let status = Status::parse(required(&fields, "status").map_err(error)?).map_err(error)?;
        let name = required(&fields, "package").map_err(error)?;
        if !package_name(name) {
            return Err(error("invalid package name"));
        }
        let package = if status.state == "not-installed" && !fields.contains_key("version") {
            None
        } else {
            Some(Package::from_fields(&fields).map_err(error)?)
        };
        let identity = (name.to_owned(), fields.get("architecture").cloned());
        if !seen.insert(identity) {
            return Err(error("duplicate package and architecture"));
        }
        Ok(StatusRecord {
            package,
            status,
            fields,
        })
    })
}

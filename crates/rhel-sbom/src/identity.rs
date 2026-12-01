use crate::{Error, Inventory, PurlStyle, Rpm};
use packageurl::PackageUrl;
use rhel_core::sha256::sha256_hex;

/// The readable prefix may collide (e.g. "c++" and "c__"). Hash the original
/// canonical identity, independent of purl display style and input order.
pub(crate) fn identifier(kind: &str, name: &str, identity: &str) -> String {
    let slug: String = name
        .chars()
        .take(80)
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    format!("SPDXRef-{kind}-{slug}-{}", sha256_hex(identity.as_bytes()))
}

pub(crate) struct Coordinates {
    pub version: String,
    pub syft: String,
    pub refs: Vec<String>,
}

pub(crate) fn coordinates(
    inv: &Inventory,
    rpm: &Rpm,
    style: PurlStyle,
) -> Result<Coordinates, Error> {
    let p = &rpm.package;
    let invalid = |field, reason| Error::Invalid {
        field,
        item: p.name.clone(),
        reason,
    };
    if p.version.is_empty() || p.release.is_empty() {
        return Err(invalid("version-release", "both RPM tags must be present"));
    }
    let epoch = if rpm.has_explicit_epoch {
        Some(
            p.epoch
                .parse::<u32>()
                .map_err(|_| invalid("epoch", "expected an unsigned integer"))?
                .to_string(),
        )
    } else {
        if !matches!(p.epoch.as_str(), "" | "(none)" | "0") {
            return Err(invalid("epoch", "nonzero value with absent tag"));
        }
        None
    };
    let vr = format!("{}-{}", p.version, p.release);
    let version = epoch
        .as_ref()
        .map_or_else(|| vr.clone(), |e| format!("{e}:{vr}"));
    let build = |redhat: Option<&str>| -> Result<String, packageurl::Error> {
        let mut url = PackageUrl::new("rpm", p.name.as_str())?;
        let ns = if redhat.is_some() || inv.distro == "rhel" {
            "redhat"
        } else {
            &inv.distro
        };
        if !ns.is_empty() {
            url.with_namespace(ns)?;
        }
        url.with_version(vr.as_str())?;
        if !matches!(p.arch.as_str(), "" | "(none)") {
            url.add_qualifier("arch", p.arch.as_str())?;
        }
        if let Some(value) = epoch.as_deref() {
            url.add_qualifier("epoch", value)?;
        }
        if let Some(repo) = redhat {
            url.add_qualifier("repository_id", repo)?;
            if let Some(distro) = rpm.repo_distro.as_deref().filter(|s| !s.is_empty()) {
                url.add_qualifier("distro", distro)?;
            }
        } else {
            if !inv.distro.is_empty() && !inv.distro_version.is_empty() {
                url.add_qualifier("distro", format!("{}-{}", inv.distro, inv.distro_version))?;
            }
            if let Some(value) = rpm
                .source_rpm
                .as_deref()
                .or(p.source_rpm.as_deref())
                .filter(|s| !matches!(*s, "" | "(none)"))
            {
                url.add_qualifier("upstream", value)?;
            }
        }
        url.validate()?;
        Ok(url.to_string())
    };
    let error = |source| Error::Purl {
        item: p.name.clone(),
        source,
    };
    let syft = build(None).map_err(error)?;
    let refs = match (style, rpm.repo_id.as_deref().filter(|v| !v.is_empty())) {
        (PurlStyle::Redhat, Some(repo)) => vec![build(Some(repo)).map_err(error)?],
        (PurlStyle::Both, Some(repo)) => vec![syft.clone(), build(Some(repo)).map_err(error)?],
        _ => vec![syft.clone()],
    };
    Ok(Coordinates {
        version,
        syft,
        refs,
    })
}

pub(crate) fn license(raw: &str) -> Option<String> {
    // SPDX's lax parser guesses versions for ambiguous labels such as "BSD".
    // Translate only explicit RPM spellings, then use the strict grammar.
    if raw.contains("LicenseRef-") || raw.contains("AdditionRef-") {
        return None; // No extracted licensing text was supplied.
    }
    let separated = raw
        .replace("ASL 2.0", "Apache-2.0")
        .replace('(', " ( ")
        .replace(')', " ) ");
    let tokens: Vec<_> = separated
        .split_ascii_whitespace()
        .map(|token| match token {
            "and" => "AND",
            "or" => "OR",
            "with" => "WITH",
            "GPLv2" | "GPL-2.0" => "GPL-2.0-only",
            "GPLv2+" | "GPL-2.0+" => "GPL-2.0-or-later",
            "GPLv3" | "GPL-3.0" => "GPL-3.0-only",
            "GPLv3+" | "GPL-3.0+" => "GPL-3.0-or-later",
            "LGPLv2" | "LGPL-2.0" => "LGPL-2.0-only",
            "LGPLv2+" | "LGPL-2.0+" => "LGPL-2.0-or-later",
            "LGPLv2.1" | "LGPL-2.1" => "LGPL-2.1-only",
            "LGPLv2.1+" | "LGPL-2.1+" => "LGPL-2.1-or-later",
            "LGPLv3" | "LGPL-3.0" => "LGPL-3.0-only",
            "LGPLv3+" | "LGPL-3.0+" => "LGPL-3.0-or-later",
            _ => token,
        })
        .collect();
    let expression = tokens.join(" ").replace("( ", "(").replace(" )", ")");
    spdx::Expression::parse(&expression).ok()?;
    Some(expression)
}

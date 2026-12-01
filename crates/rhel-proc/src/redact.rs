//! Redact before constructing any stored process record (PROC-12).
use std::io;

pub(crate) const MAX_CMDLINE: u64 = 256 * 1024;

#[derive(Default, Debug)]
pub struct Redactor {
    extra_keys: Vec<String>,
}

impl Redactor {
    /// Extra case-insensitive option or assignment names, e.g. "api-key".
    pub fn with_keys(keys: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        Self {
            extra_keys: keys
                .into_iter()
                .map(|k| {
                    k.as_ref()
                        .trim_start_matches('-')
                        .to_ascii_lowercase()
                        .replace('_', "-")
                })
                .filter(|k| !k.is_empty())
                .collect(),
        }
    }

    fn sensitive_key(&self, key: &str) -> bool {
        let key = key
            .trim_start_matches('-')
            .to_ascii_lowercase()
            .replace('_', "-");
        [
            "password",
            "passwd",
            "passphrase",
            "api-key",
            "authorization",
            "token",
            "secret",
        ]
        .iter()
        .any(|word| key.contains(word))
            || matches!(key.as_str(), "pass" | "user")
            || self.extra_keys.iter().any(|extra| key.contains(extra))
    }

    pub fn argv(&self, cmdline: &[u8]) -> io::Result<Vec<String>> {
        if cmdline.len() as u64 > MAX_CMDLINE {
            return Err(crate::invalid("oversized command line"));
        }
        let mut hide_next = false;
        let mut result = Vec::new();
        let Some(bytes) = cmdline
            .strip_suffix(b"\0")
            .or_else(|| (!cmdline.is_empty()).then_some(cmdline))
        else {
            return Ok(result);
        };
        for bytes in bytes.split(|&b| b == 0) {
            if result.len() >= 8192 {
                return Err(crate::invalid("too many command line arguments"));
            }
            let arg = String::from_utf8_lossy(bytes);
            if arg.starts_with("-p") || arg.starts_with("-u") {
                hide_next = arg == "-p" || arg == "-u";
                result.push(
                    if arg.starts_with("-p") {
                        "-p[REDACTED]"
                    } else {
                        "-u[REDACTED]"
                    }
                    .to_owned(),
                );
                continue;
            }
            let (key, assigned) = arg
                .split_once(['=', ':'])
                .map_or((arg.as_ref(), false), |(k, _)| (k, true));
            let sensitive = self.sensitive_key(key);
            // A shell command or query may carry several options within one
            // argument. Suppress that argument as a whole, preserving boundaries.
            let nested = arg
                .split(|c: char| c.is_ascii_whitespace() || "&;|?'\"".contains(c))
                .any(|part| {
                    let name = part.split_once(['=', ':']).map_or(part, |(key, _)| key);
                    part.starts_with("-p") || part.starts_with("-u") || self.sensitive_key(name)
                });
            if sensitive || nested {
                hide_next = sensitive && (!assigned || arg.ends_with(':'));
                // Keys may themselves contain credentials (e.g. a URL).
                result.push("[REDACTED]".to_owned());
            } else if hide_next {
                result.push("[REDACTED]".to_owned());
                hide_next = false;
            } else {
                result.push(mask_url(&arg));
            }
        }
        Ok(result)
    }
}
fn mask_url(arg: &str) -> String {
    let mut out = String::new();
    let mut rest = arg;
    while let Some((prefix, after)) = rest.split_once("://") {
        out.push_str(prefix);
        out.push_str("://");
        let end = after.find(char::is_whitespace).unwrap_or(after.len());
        let (authority, tail) = after.split_at(end);
        if let Some((_, host)) = authority.rsplit_once('@') {
            out.push_str("[REDACTED]@");
            out.push_str(host);
        } else {
            out.push_str(authority)
        }
        rest = tail;
    }
    out.push_str(rest);
    out
}

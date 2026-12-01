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

    /// Command lines, including argv[0], are controlled by the process. Only
    /// report fixed, value-free flags. Executable identity comes from procfs.
    pub fn argv(&self, cmdline: &[u8]) -> io::Result<Vec<String>> {
        if cmdline.len() as u64 > MAX_CMDLINE {
            return Err(crate::invalid("oversized command line"));
        }
        if cmdline.is_empty() {
            return Ok(Vec::new());
        }
        let mut result = Vec::new();
        let args = cmdline.strip_suffix(b"\0").unwrap_or(cmdline);
        for (index, bytes) in args.split(|&b| b == 0).enumerate() {
            if index >= 8192 {
                return Err(crate::invalid("too many command line arguments"));
            }
            let flag = match bytes {
                b"--debug" => "--debug",
                b"--verbose" => "--verbose",
                b"--quiet" => "--quiet",
                _ => continue,
            };
            if index != 0 && !self.extra_keys.iter().any(|key| flag.contains(key)) {
                result.push(flag.to_owned());
            }
        }
        Ok(result)
    }
}

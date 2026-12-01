use std::{collections::BTreeMap, fmt};

/// Lowercase field names and values. Continuation lines retain their indentation.
pub type Fields = BTreeMap<String, String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Error {
    /// Zero-based byte offset (start of stanza for semantic errors).
    pub offset: usize,
    pub reason: &'static str,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "byte {}: {}", self.offset, self.reason)
    }
}
impl std::error::Error for Error {}

// Per-record allocation limit for this prototype. Input slices remain caller-owned.
const MAX_STANZA: usize = 8 * 1024 * 1024;
const MAX_FIELDS: usize = 4096;

/// Consume one paragraph at a time and resume on the next after a bad record.
pub(crate) fn stanzas(input: &[u8]) -> impl Iterator<Item = Result<(usize, Fields), Error>> + '_ {
    let mut lines = input.split_inclusive(|&b| b == b'\n');
    let mut offset = 0;
    std::iter::from_fn(move || {
        let mut start = None;
        let mut end = offset;
        for line in lines.by_ref() {
            let pos = offset;
            offset += line.len();
            let content = line.strip_suffix(b"\n").unwrap_or(line);
            let content = content.strip_suffix(b"\r").unwrap_or(content);
            if content.iter().all(|c| matches!(c, b' ' | b'\t')) {
                if start.is_some() {
                    break;
                }
            } else {
                start.get_or_insert(pos);
                end = offset;
            }
        }
        start.map(|pos| parse_fields(&input[pos..end], pos).map(|fields| (pos, fields)))
    })
}

fn parse_fields(bytes: &[u8], start: usize) -> Result<Fields, Error> {
    if bytes.len() > MAX_STANZA {
        return Err(Error {
            offset: start,
            reason: "stanza too large",
        });
    }
    let mut fields = Fields::new();
    let mut current: Option<&mut String> = None;
    let mut offset = start;
    for raw in bytes.split_inclusive(|&b| b == b'\n') {
        let error = |reason| Error { offset, reason };
        let line = std::str::from_utf8(raw).map_err(|_| error("invalid UTF-8"))?;
        let line = line.strip_suffix('\n').unwrap_or(line);
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.bytes().any(|c| (c < 32 && c != b'\t') || c == 127) {
            return Err(error("unexpected control character"));
        }
        if line.starts_with([' ', '\t']) {
            let value = current
                .as_deref_mut()
                .ok_or_else(|| error("orphan continuation"))?;
            value.push('\n');
            value.push_str(line);
        } else {
            let (name, value) = line
                .split_once(':')
                .ok_or_else(|| error("missing field colon"))?;
            if name.is_empty()
                || name.starts_with(['-', '#'])
                || !name.bytes().all(|c| c.is_ascii_graphic())
            {
                return Err(error("invalid field name"));
            }
            if fields.len() >= MAX_FIELDS {
                return Err(error("too many fields"));
            }
            use std::collections::btree_map::Entry;
            current = match fields.entry(name.to_ascii_lowercase()) {
                Entry::Vacant(e) => Some(e.insert(value.trim_matches([' ', '\t']).to_owned())),
                Entry::Occupied(_) => return Err(error("duplicate field")),
            };
        }
        offset += raw.len();
    }
    Ok(fields)
}

pub(crate) fn required<'a>(fields: &'a Fields, key: &str) -> Result<&'a str, &'static str> {
    fields
        .get(key)
        .map(String::as_str)
        .filter(|v| !v.is_empty())
        .ok_or("missing required field")
}

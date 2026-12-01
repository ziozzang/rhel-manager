//! libsolv accepts several XML dialects and can silently skip unknown roots.
//! Check that the pinned buffer has the declared RPM-MD role before loading it.
use crate::Error;
use quick_xml::{events::Event, Reader};

pub(crate) fn check_root(bytes: &[u8], filelists: bool) -> Result<(), Error> {
    let (root, ns) = if filelists {
        ("filelists", "http://linux.duke.edu/metadata/filelists")
    } else {
        ("metadata", "http://linux.duke.edu/metadata/common")
    };
    let invalid = || Error::Input(format!("expected RPM-MD {root} document"));
    let mut reader = Reader::from_reader(bytes);
    loop {
        match reader.read_event().map_err(|_| invalid())? {
            Event::Decl(_) | Event::Comment(_) => (),
            Event::Text(t) if t.iter().all(u8::is_ascii_whitespace) => (),
            Event::Start(e) | Event::Empty(e) => {
                if e.name().as_ref() != root.as_bytes() {
                    return Err(invalid());
                }
                for attribute in e.attributes() {
                    let attribute = attribute.map_err(|_| invalid())?;
                    if attribute.key.as_ref() == b"xmlns"
                        && attribute.value.as_ref() == ns.as_bytes()
                    {
                        return Ok(());
                    }
                }
                return Err(invalid());
            }
            _ => return Err(invalid()),
        }
    }
}

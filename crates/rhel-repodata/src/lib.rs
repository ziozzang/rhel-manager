//! Text-only fields in repository metadata can include predefined XML entities.
use quick_xml::{name::QName, Reader};
use std::io::BufRead;

pub fn element<R: BufRead>(reader: &mut Reader<R>, end: QName<'_>) -> quick_xml::Result<String> {
    let mut buf = Vec::new();
    let raw = reader.read_text_into(end, &mut buf)?;
    let decoded = raw.decode()?;
    Ok(quick_xml::escape::unescape(decoded.trim())?.into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use quick_xml::events::Event;

    #[test]
    fn retains_spaces_and_resolves_text_entities() -> quick_xml::Result<()> {
        let mut reader = Reader::from_str("<summary> A &amp; B&#33; </summary>");
        let event = reader.read_event()?;
        assert!(matches!(event, Event::Start(_)));
        if let Event::Start(e) = event {
            assert_eq!(element(&mut reader, e.name())?, "A & B!");
        }
        Ok(())
    }
}

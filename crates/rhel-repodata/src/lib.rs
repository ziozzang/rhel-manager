//! Bound individual XML events before the parser allocates their content.
use quick_xml::{events::Event, name::QName};
use std::io::{self, BufRead, Take};

const FIELD_LIMIT: u64 = 1024 * 1024;

pub struct Reader<R>(quick_xml::Reader<Take<R>>);

impl<R: BufRead> Reader<R> {
    pub fn from_reader(input: R) -> Self {
        Self(quick_xml::Reader::from_reader(input.take(FIELD_LIMIT + 1)))
    }
    pub fn config_mut(&mut self) -> &mut quick_xml::reader::Config {
        self.0.config_mut()
    }
    pub fn read_event_into<'b>(&mut self, buf: &'b mut Vec<u8>) -> quick_xml::Result<Event<'b>> {
        self.0.get_mut().set_limit(FIELD_LIMIT + 1);
        let event = self.0.read_event_into(buf)?;
        if self.0.get_ref().limit() == 0 {
            return Err(invalid("oversized RPM-MD XML event"));
        }
        Ok(event)
    }
}
fn invalid(reason: &'static str) -> quick_xml::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason).into()
}

pub fn element<R: BufRead>(reader: &mut Reader<R>, end: QName<'_>) -> quick_xml::Result<String> {
    let config = reader.0.config().clone();
    reader.config_mut().trim_text(false);
    let result = (|| {
        let mut buf = Vec::new();
        let mut value = String::new();
        let start = reader.0.buffer_position();
        loop {
            buf.clear();
            let event = reader.read_event_into(&mut buf)?;
            if reader.0.buffer_position() - start > FIELD_LIMIT {
                return Err(invalid("oversized RPM-MD XML field"));
            }
            match event {
                Event::Text(t) => value.push_str(&t.decode()?),
                Event::CData(t) => value.push_str(&t.decode()?),
                Event::GeneralRef(r) => {
                    if let Some(c) = r.resolve_char_ref()? {
                        value.push(c);
                    } else {
                        let name = r.decode()?;
                        value.push_str(
                            quick_xml::escape::resolve_xml_entity(&name)
                                .ok_or_else(|| invalid("unknown XML entity"))?,
                        );
                    }
                }
                Event::End(e) if e.name() == end => return Ok(value.trim().to_owned()),
                Event::Comment(_) | Event::PI(_) => (),
                _ => return Err(invalid("expected a text-only RPM-MD field")),
            }
        }
    })();
    *reader.config_mut() = config;
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    fn summary(xml: &str) -> quick_xml::Result<String> {
        let mut reader = Reader::from_reader(xml.as_bytes());
        reader.config_mut().trim_text(true);
        let mut buf = Vec::new();
        let Event::Start(e) = reader.read_event_into(&mut buf)? else {
            return Err(invalid("missing summary"));
        };
        element(&mut reader, e.name())
    }
    #[test]
    fn decodes_text_without_unescaping_cdata() {
        assert_eq!(
            summary("<s> A &amp; B&#33; <![CDATA[a & b]]> </s>").unwrap(),
            "A & B! a & b"
        );
    }
    #[test]
    fn limits_single_events_and_split_fields() {
        for body in [
            "x".repeat(FIELD_LIMIT as usize + 1),
            "<![CDATA[1234567890]]>".repeat(50000),
        ] {
            assert!(summary(&format!("<s>{body}</s>")).is_err());
        }
    }
}

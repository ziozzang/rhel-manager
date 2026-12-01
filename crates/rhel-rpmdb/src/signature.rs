//! Issuer of an RPM OpenPGP signature packet (RFC 4880 sections 4.2 and 5.2).
use crate::error::{bytes, invalid, word, Error};

fn length(data: &[u8], subpacket: bool) -> Result<(usize, usize), Error> {
    let [b] = word(data, 0, "OpenPGP length")?;
    match b {
        0..=191 => Ok((usize::from(b), 1)),
        192..=254 if b < 224 || subpacket => Ok((
            (usize::from(b) - 192) * 256
                + usize::from(word::<1>(data, 1, "OpenPGP length")?[0])
                + 192,
            2,
        )),
        255 => Ok((
            u32::from_be_bytes(word(data, 1, "OpenPGP length")?) as usize,
            5,
        )),
        _ => Err(invalid("partial signature length")),
    }
}

pub(crate) fn issuer(packet: &[u8]) -> Result<Option<u64>, Error> {
    let [tag] = word(packet, 0, "signature packet")?;
    let (at, len) = match tag {
        0xc2 => {
            let (n, h) = length(packet.get(1..).unwrap_or_default(), false)?;
            (1 + h, n)
        }
        0x88 => (2, usize::from(word::<1>(packet, 1, "signature length")?[0])),
        0x89 => (
            3,
            u16::from_be_bytes(word(packet, 1, "signature length")?) as usize,
        ),
        0x8a => (
            5,
            u32::from_be_bytes(word(packet, 1, "signature length")?) as usize,
        ),
        _ => return Err(invalid("OpenPGP signature packet tag")),
    };
    let body = bytes(packet, at, len, "signature packet body")?;
    match body.first() {
        Some(3) => Ok(Some(u64::from_be_bytes(word(body, 7, "v3 issuer")?))),
        Some(4) => {
            let mut offset = 4;
            let mut key = None;
            for _ in 0..2 {
                let size =
                    u16::from_be_bytes(word(body, offset, "signature subpacket area")?) as usize;
                let mut area = bytes(body, offset + 2, size, "signature subpackets")?;
                offset += 2 + size;
                while !area.is_empty() {
                    let (len, h) = length(area, true)?;
                    let sub = bytes(area, h, len, "signature subpacket")?;
                    let (&kind, value) = sub
                        .split_first()
                        .ok_or_else(|| invalid("empty signature subpacket"))?;
                    match (kind & 127, value) {
                        (16, id) if id.len() == 8 && key.is_none() => {
                            key = Some(u64::from_be_bytes(word(id, 0, "issuer")?))
                        }
                        (33, [4, fp @ ..]) if fp.len() == 20 && key.is_none() => {
                            key = Some(u64::from_be_bytes(word(fp, 12, "issuer fingerprint")?))
                        }
                        _ => {}
                    }
                    area = area
                        .get(h + len..)
                        .ok_or_else(|| invalid("signature subpacket end"))?;
                }
            }
            Ok(key)
        }
        Some(_) => Ok(None),
        None => Err(invalid("empty signature")),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn fingerprint_precedes_unhashed_key_id() {
        let mut packet = vec![0xc2, 40, 4, 0, 1, 8, 0, 23, 22, 33, 4];
        packet.extend([1; 20]);
        packet.extend([0, 10, 9, 16]);
        packet.extend([2; 8]);
        packet[1] = (packet.len() - 2) as u8;
        assert_eq!(
            super::issuer(&packet).unwrap(),
            Some(u64::from_be_bytes([1; 8]))
        );
    }
}

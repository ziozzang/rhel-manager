use crate::{invalid, lines};
use std::{
    ffi::OsStr,
    io::{self, BufRead},
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Protocol {
    Tcp,
    Tcp6,
    Udp,
    Udp6,
    Unix,
    Raw,
    Raw6,
}
impl Protocol {
    pub(crate) const ALL: [Self; 7] = [
        Self::Tcp,
        Self::Tcp6,
        Self::Udp,
        Self::Udp6,
        Self::Unix,
        Self::Raw,
        Self::Raw6,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Tcp6 => "tcp6",
            Self::Udp => "udp",
            Self::Udp6 => "udp6",
            Self::Unix => "unix",
            Self::Raw => "raw",
            Self::Raw6 => "raw6",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Endpoint {
    Inet(SocketAddr),
    Unix(Option<PathBuf>),
    Raw { local: IpAddr, ip_protocol: u16 },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Exposure {
    Wildcard,
    Loopback,
    Specific,
}
impl Endpoint {
    pub fn exposure(&self) -> Option<Exposure> {
        let Self::Inet(addr) = self else { return None };
        let ip = match addr.ip() {
            IpAddr::V6(v) => v.to_ipv4_mapped().map_or(IpAddr::V6(v), IpAddr::V4),
            v => v,
        };
        Some(if ip.is_unspecified() {
            Exposure::Wildcard
        } else if ip.is_loopback() {
            Exposure::Loopback
        } else {
            Exposure::Specific
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Socket {
    pub protocol: Protocol,
    pub inode: u64,
    pub uid: Option<u32>,
    pub endpoint: Endpoint,
}

fn address(raw: &str, v6: bool) -> io::Result<SocketAddr> {
    let (addr, port) = raw
        .split_once(':')
        .ok_or_else(|| invalid("missing socket port"))?;
    let port = u16::from_str_radix(port, 16).map_err(|_| invalid("invalid socket port"))?;
    if addr.len() != if v6 { 32 } else { 8 } {
        return Err(invalid("invalid address length"));
    }
    let mut octets = [0u8; 16];
    for (src, dst) in addr
        .as_bytes()
        .as_chunks::<8>()
        .0
        .iter()
        .zip(octets.as_chunks_mut::<4>().0.iter_mut())
    {
        let word = std::str::from_utf8(src)
            .ok()
            .and_then(|s| u32::from_str_radix(s, 16).ok())
            .ok_or_else(|| invalid("invalid address word"))?;
        dst.copy_from_slice(&word.to_ne_bytes());
    }
    let ip = if v6 {
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        let first: [u8; 4] = octets
            .get(..4)
            .and_then(|b| b.try_into().ok())
            .ok_or_else(|| invalid("invalid IPv4 address"))?;
        IpAddr::V4(Ipv4Addr::from(first))
    };
    Ok(SocketAddr::new(ip, port))
}

// PROC-08, PROC-10, PROC-11. Linux prints each address word in native order.
pub fn read_sockets(reader: impl BufRead, protocol: Protocol) -> io::Result<Vec<Socket>> {
    let mut sockets = Vec::new();
    lines(reader, |line| {
        let line = line.trim_ascii_start();
        if line.starts_with(b"sl ") || line.starts_with(b"Num ") || line.is_empty() {
            return Ok(());
        }
        if protocol == Protocol::Unix {
            let mut rest = line;
            let mut fields = Vec::with_capacity(7);
            for _ in 0..7 {
                let end = rest
                    .iter()
                    .position(u8::is_ascii_whitespace)
                    .unwrap_or(rest.len());
                let (val, tail) = rest.split_at(end);
                fields.push(val);
                rest = tail.trim_ascii_start();
            }
            // SO_ACCEPTCON marks listening stream/seqpacket sockets.
            let flags = fields
                .get(3)
                .and_then(|f| std::str::from_utf8(f).ok())
                .and_then(|s| u32::from_str_radix(s, 16).ok())
                .ok_or_else(|| invalid("invalid Unix flags"))?;
            let bound_datagram = fields.get(4) == Some(&b"0002".as_slice())
                && fields.get(5) == Some(&b"01".as_slice())
                && !rest.is_empty();
            if flags & 0x10000 == 0 && !bound_datagram {
                return Ok(());
            }
            let inode = fields
                .get(6)
                .and_then(|v| std::str::from_utf8(v).ok())
                .and_then(|s| s.parse().ok())
                .ok_or_else(|| invalid("invalid Unix inode"))?;
            let path = (!rest.is_empty()).then(|| PathBuf::from(OsStr::from_bytes(rest)));
            sockets.push(Socket {
                protocol,
                inode,
                uid: None,
                endpoint: Endpoint::Unix(path),
            });
            return Ok(());
        }
        let text = std::str::from_utf8(line).map_err(|_| invalid("invalid inet table text"))?;
        let mut cols = text.split_ascii_whitespace().skip(1);
        let local = cols
            .next()
            .ok_or_else(|| invalid("missing local endpoint"))?;
        let remote = cols
            .next()
            .ok_or_else(|| invalid("missing remote endpoint"))?;
        let state = cols.next().ok_or_else(|| invalid("missing socket state"))?;
        let v6 = matches!(protocol, Protocol::Tcp6 | Protocol::Udp6 | Protocol::Raw6);
        let local = address(local, v6)?;
        let endpoint = match protocol {
            Protocol::Tcp | Protocol::Tcp6 if state != "0A" => return Ok(()),
            Protocol::Udp | Protocol::Udp6 => {
                let peer = address(remote, v6)?;
                if local.port() == 0 || !peer.ip().is_unspecified() || peer.port() != 0 {
                    return Ok(());
                }
                Endpoint::Inet(local)
            }
            Protocol::Raw | Protocol::Raw6 => Endpoint::Raw {
                local: local.ip(),
                ip_protocol: local.port(),
            },
            _ => Endpoint::Inet(local),
        };
        let uid = cols
            .nth(3)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| invalid("invalid socket uid"))?;
        let inode = cols
            .nth(1)
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| invalid("invalid socket inode"))?;
        sockets.push(Socket {
            protocol,
            inode,
            uid: Some(uid),
            endpoint,
        });
        Ok(())
    })?;
    Ok(sockets)
}

use crate::{
    source::{invalid, names, rows, scalar, text},
    Inventory, Section,
};
use netlink_packet_core::{
    NetlinkHeader, NetlinkMessage, NetlinkPayload, NLM_F_DUMP, NLM_F_DUMP_INTR, NLM_F_REQUEST,
};
use netlink_packet_route::{
    route::{RouteAddress, RouteAttribute as A, RouteMessage},
    AddressFamily, RouteNetlinkMessage,
};
use nix::{
    ifaddrs::getifaddrs,
    sys::{
        socket::{self as sock, NetlinkAddr, SockaddrStorage},
        time::TimeVal,
    },
};
use serde_json::{json, Value};
use std::{io, net::IpAddr, os::fd::AsRawFd};

pub(crate) fn collect(r: &mut Inventory) {
    let s = r.section("interfaces");
    for name in names(s, "/sys/class/net") {
        for attr in ["address", "ifindex", "operstate", "mtu"] {
            let p = format!("/sys/class/net/{name}/{attr}");
            if attr == "address" {
                if let Some(value) = s.get(&p, text(&p)) {
                    let mac = value.trim();
                    s.record(
                        &p,
                        json!({"interface": name, "address": (!mac.is_empty()).then_some(mac)}),
                    );
                }
            } else if let Some(v) = scalar(s, &p) {
                s.record(&p, json!({"interface":name,attr:v}));
            }
        }
    }
    let s = r.section("addresses");
    let api = "getifaddrs(AF_NETLINK/NETLINK_ROUTE)";
    if let Some(iter) = s.get(api, getifaddrs().map_err(Into::into)) {
        s.success();
        for item in iter {
            if let Some(addr) = item.address.as_ref().and_then(ip) {
                let prefix = item.netmask.as_ref().and_then(ip).map(|m| match m {
                    IpAddr::V4(v) => u32::from(v).count_ones(),
                    IpAddr::V6(v) => u128::from(v).count_ones(),
                });
                s.record(
                    api,
                    json!({"interface":item.interface_name,"address":addr,"prefix_len":prefix}),
                );
            }
        }
    }
    let s = r.section("routes");
    for family in [AddressFamily::Inet, AddressFamily::Inet6] {
        let src = format!("NETLINK_ROUTE/RTM_GETROUTE/{family:?}");
        match routes(s, &src, family) {
            Ok(()) => s.success(),
            Err(e) => s.gap(&src, e),
        }
    }
    rows(r.section("dns"), "/etc/resolv.conf", |l| {
        let mut f = l.split(['#', ';']).next().unwrap_or("").split_whitespace();
        match f.next() {
            Some("nameserver") => {
                let server = f.next().ok_or_else(|| invalid("missing DNS server"))?;
                let addr = server.split('%').next().unwrap_or("");
                addr.parse::<IpAddr>()
                    .map_err(|_| invalid("invalid nameserver"))?;
                Ok(Some(json!({"server":server})))
            }
            Some("domain" | "search") => Ok(Some(json!({"search":f.collect::<Vec<_>>()}))),
            _ => Ok(None),
        }
    });
}
fn ip(addr: &SockaddrStorage) -> Option<IpAddr> {
    addr.as_sockaddr_in()
        .map(|v| IpAddr::V4(v.ip()))
        .or_else(|| addr.as_sockaddr_in6().map(|v| IpAddr::V6(v.ip())))
}
fn routes(s: &mut Section, src: &str, family: AddressFamily) -> io::Result<()> {
    let fd = sock::socket(
        sock::AddressFamily::Netlink,
        sock::SockType::Raw,
        sock::SockFlag::SOCK_CLOEXEC,
        sock::SockProtocol::NetlinkRoute,
    )?;
    sock::setsockopt(&fd, sock::sockopt::ReceiveTimeout, &TimeVal::new(2, 0))?;
    let mut header = NetlinkHeader::default();
    header.flags = NLM_F_REQUEST | NLM_F_DUMP;
    header.sequence_number = 1;
    let mut query = RouteMessage::default();
    query.header.address_family = family;
    let mut msg = NetlinkMessage::new(
        header,
        NetlinkPayload::InnerMessage(RouteNetlinkMessage::GetRoute(query)),
    );
    msg.finalize();
    let mut buf = vec![0; msg.buffer_len()];
    msg.serialize(&mut buf);
    sock::sendto(
        fd.as_raw_fd(),
        &buf,
        &NetlinkAddr::new(0, 0),
        sock::MsgFlags::empty(),
    )?;
    buf.resize(128 * 1024, 0);
    for _ in 0..4096 {
        let (size, from) = sock::recvfrom::<NetlinkAddr>(fd.as_raw_fd(), &mut buf)?;
        if from.is_none_or(|a| a.pid() != 0) || size == 0 || size == buf.len() {
            return Err(invalid("unexpected or truncated netlink datagram"));
        }
        let mut bytes = buf
            .get(..size)
            .ok_or_else(|| invalid("invalid datagram size"))?;
        while !bytes.is_empty() {
            let packet = NetlinkMessage::<RouteNetlinkMessage>::deserialize(bytes)
                .map_err(|_| invalid("invalid route message"))?;
            if packet.header.sequence_number != 1 || packet.header.flags & NLM_F_DUMP_INTR != 0 {
                return Err(invalid("route dump interrupted"));
            }
            let len = packet.header.length as usize;
            if len < 16 {
                return Err(invalid("short netlink header"));
            }
            bytes = bytes
                .get(len.next_multiple_of(4)..)
                .ok_or_else(|| invalid("short route message"))?;
            match packet.payload {
                NetlinkPayload::Done(d) if d.code == 0 => return Ok(()),
                NetlinkPayload::InnerMessage(RouteNetlinkMessage::NewRoute(m)) => {
                    s.record(src, route(m))
                }
                NetlinkPayload::Error(e) => return Err(e.to_io()),
                _ => return Err(invalid("incomplete netlink dump")),
            }
        }
    }
    Err(invalid("route dump exceeds datagram limit"))
}
fn addr(a: &RouteAddress) -> Option<IpAddr> {
    match a {
        RouteAddress::Inet(v) => Some((*v).into()),
        RouteAddress::Inet6(v) => Some((*v).into()),
        _ => None,
    }
}
fn route(m: RouteMessage) -> Value {
    let mut fields = std::collections::BTreeMap::from([
        ("family", json!(u8::from(m.header.address_family))),
        ("prefix_len", json!(m.header.destination_prefix_length)),
        ("table", json!(m.header.table)),
        ("kind", json!(u8::from(m.header.kind))),
        ("protocol", json!(u8::from(m.header.protocol))),
        ("destination", json!("default")),
    ]);
    for attribute in m.attributes {
        let (key, value) = match attribute {
            A::Destination(d) => ("destination", json!(addr(&d))),
            A::Gateway(g) => ("gateway", json!(addr(&g))),
            A::Source(d) => {
                fields.insert("source_prefix_len", json!(m.header.source_prefix_length));
                ("source", json!(addr(&d)))
            }
            A::Oif(id) => ("ifindex", json!(id)),
            A::Priority(n) => ("metric", json!(n)),
            A::Table(n) => ("table", json!(n)),
            A::MultiPath(hops) => {
                let paths: Vec<_> = hops.iter().map(|h| {
                    let gateway = h.attributes.iter().find_map(|a| match a {
                        A::Gateway(g) => addr(g), _ => None,
                    });
                    json!({"ifindex": h.interface_index, "weight": u16::from(h.hops)+1, "gateway": gateway})
                }).collect();
                ("next_hops", json!(paths))
            }
            _ => continue,
        };
        fields.insert(key, value);
    }
    json!(fields)
}

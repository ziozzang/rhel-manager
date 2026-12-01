//! Join external package catalogs and runtime port bindings to a completed
//! snapshot. This module does not open runtime sockets or container roots.
use crate::{Endpoint, Process, Protocol, Snapshot};
use std::{
    collections::BTreeSet,
    net::{IpAddr, SocketAddr},
    path::Path,
};

/// PROC-10. The runtime adapter resolves a binding's target network namespace.
/// A missing destination address means the runtime supplied only a port.
#[derive(Debug)]
pub struct PortBinding {
    pub netns_inode: u64,
    pub protocol: Protocol,
    pub destination_ip: Option<IpAddr>,
    pub destination_port: u16,
    pub published: SocketAddr,
}

impl Snapshot {
    /// PROC-05. Select the package database by process context, including
    /// container ID and mount namespace. A missing catalog returns None.
    pub fn attribute_packages<'a>(
        &mut self,
        mut lookup: impl FnMut(&Process, &Path) -> Option<&'a str>,
    ) {
        for p in &mut self.processes {
            let owners = p.package_owners(|path| lookup(p, path));
            p.owner_pkg = p
                .exe
                .as_ref()
                .and_then(|e| owners.get(&e.path))
                .map(|s| s.to_string());
            p.library_owners = owners
                .into_iter()
                .filter(|(path, _)| p.mappings.libraries.contains(path))
                .map(|(path, owner)| (path, owner.to_owned()))
                .collect();
        }
    }

    /// Missing runtime metadata stays unknown. A verified empty binding set
    /// for a namespace produces a known empty set on its listeners.
    pub fn apply_port_bindings(&mut self, netns: u64, bindings: &[PortBinding]) {
        self.apply_port_bindings_with_v6only(netns, bindings, |_| None);
    }

    /// Supply IPV6_V6ONLY by socket inode when the runtime observed the
    /// socket option. Without that evidence a cross-family match is unknown.
    pub fn apply_port_bindings_with_v6only(
        &mut self,
        netns: u64,
        bindings: &[PortBinding],
        mut v6only: impl FnMut(u64) -> Option<bool>,
    ) {
        for listener in self.listeners.iter_mut().filter(|s| s.netns_inode == netns) {
            let Endpoint::Inet(addr) = listener.socket.endpoint else {
                continue;
            };
            let mut published = BTreeSet::new();
            let mut known = true;
            let ipv6_only = if addr.is_ipv6() && addr.ip().is_unspecified() {
                v6only(listener.socket.inode)
            } else {
                None
            };
            for b in bindings
                .iter()
                .filter(|b| b.netns_inode == netns && b.destination_port == addr.port())
            {
                if b.protocol == listener.socket.protocol
                    && b.destination_ip.map_or(!addr.ip().is_loopback(), |ip| {
                        ip == addr.ip()
                            || (addr.ip().is_unspecified() && addr.is_ipv4() == ip.is_ipv4())
                    })
                {
                    published.insert(b.published);
                } else if addr.is_ipv6()
                    && addr.ip().is_unspecified()
                    && b.destination_ip.is_none_or(|ip| ip.is_ipv4())
                    && matches!(
                        (listener.socket.protocol, b.protocol),
                        (Protocol::Tcp6, Protocol::Tcp) | (Protocol::Udp6, Protocol::Udp)
                    )
                {
                    match ipv6_only {
                        Some(false) => {
                            published.insert(b.published);
                        }
                        Some(true) => (),
                        None => known = false,
                    }
                }
            }
            listener.host_published = known.then_some(published);
        }
    }
}

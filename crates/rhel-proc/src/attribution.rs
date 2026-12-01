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
        for listener in self.listeners.iter_mut().filter(|s| s.netns_inode == netns) {
            let Endpoint::Inet(addr) = listener.socket.endpoint else {
                continue;
            };
            let published: BTreeSet<_> = bindings
                .iter()
                .filter(|b| {
                    b.netns_inode == netns
                        && b.protocol == listener.socket.protocol
                        && b.destination_port == addr.port()
                        && b.destination_ip.is_none_or(|ip| {
                            ip == addr.ip()
                                || (addr.ip().is_unspecified() && addr.is_ipv4() == ip.is_ipv4())
                        })
                })
                .map(|b| b.published)
                .collect();
            listener.host_published = Some(published);
        }
    }
}

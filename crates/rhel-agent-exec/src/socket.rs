//! One connected Unix stream per systemd Accept=yes service instance.
use crate::{Delivery, DesiredPlan, Executor, NodeReconciler, PlanVerifier, MAX_FRAME};
use std::{
    io::{self, Read, Write},
    os::{fd::AsFd, unix::net::UnixStream},
    time::Duration,
};

/// Entry point of the root service once provisioned with its production verifier.
/// systemd passes the accepted socket as stdin (StandardInput=socket).
pub fn serve_activated<V: PlanVerifier>(executor: &Executor<V>) -> io::Result<()> {
    let fd = io::stdin().as_fd().try_clone_to_owned()?;
    serve_connection(executor, &UnixStream::from(fd))
}

/// Process one frame. Peer identity grants access to the socket, not to a
/// transaction. The plan must pass the same checks as every other delivery.
pub fn serve_connection<V: PlanVerifier>(
    executor: &Executor<V>,
    mut stream: &UnixStream,
) -> io::Result<()> {
    stream.peer_addr()?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut length = [0; 4];
    stream.read_exact(&mut length)?;
    let size = u32::from_be_bytes(length) as usize;
    if size > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "oversized envelope",
        ));
    }
    let mut bytes = vec![0; size];
    stream.read_exact(&mut bytes)?;
    let result = executor
        .reconcile(DesiredPlan {
            resource_version: "",
            delivery: Delivery::LocalSocket,
            envelope: &bytes,
        })
        .execution;
    let response = serde_json::to_vec(&result)?;
    let len = u32::try_from(response.len()).map_err(io::Error::other)?;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(&response)?;
    stream.flush()
}

//! One request/response per TLS connection. A digest identifies the exact signed envelope.
use crate::{digest, Error, HostId, NodeState, Request, Response, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::io::{Read, Write};

pub const MAX_TRANSFER: usize = 4 << 20;
pub fn read_frame<T: DeserializeOwned>(reader: &mut impl Read) -> std::io::Result<T> {
    let mut header = [0; 4];
    reader.read_exact(&mut header)?;
    let n = u32::from_be_bytes(header) as usize;
    if n > MAX_TRANSFER {
        return Err(std::io::Error::other("oversized transfer"));
    }
    let mut bytes = vec![0; n];
    reader.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}
pub fn write_frame(value: &impl Serialize, writer: &mut impl Write) -> std::io::Result<()> {
    let bytes = serde_json::to_vec(value)?;
    if bytes.len() > MAX_TRANSFER {
        return Err(std::io::Error::other("oversized transfer"));
    }
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum NodeCall {
    Protocol(Request),
    Activate {
        token: String,
    },
    Inventory {
        credential: String,
        inventory: String,
    },
    Poll {
        credential: String,
    },
    Receipt {
        credential: String,
        assignment: Receipt,
    },
    Result {
        credential: String,
        assignment: Receipt,
        outcome: NodeOutcome,
    },
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Receipt {
    pub generation: u64,
    pub plan_id: String,
    pub undo: bool,
    pub digest: [u8; 32],
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeOutcome {
    pub verified: bool,
    pub units_healthy: bool,
    pub transaction_id: Option<u64>,
    pub exit_code: i32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "snake_case")]
pub enum NodeReply {
    Protocol(Response),
    Credential(String),
    InventoryDigest(String),
    Idle,
    Assignment {
        state: NodeState,
        receipt: Receipt,
        envelope: String,
    },
    Accepted,
    Denied,
}
impl Receipt {
    /// The executor independently validates publisher, host, snapshot, validity and preflight.
    pub fn check(&self, host: &HostId, state: &NodeState, bytes: &[u8]) -> Result<()> {
        if &state.host != host
            || state.generation != self.generation
            || state.desired.plan_sha256 != Some(self.digest)
            || self.digest != digest(bytes)
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}

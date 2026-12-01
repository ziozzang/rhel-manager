use crate::{Error, Result};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::time::Duration;

pub const MAX_MESSAGE: usize = 64 * 1024;
pub const MAX_DER: usize = 8192;
pub const WATCH_SECONDS: u64 = 30;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<T> {
    schema_version: u16,
    payload: T,
}
pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(&Envelope {
        schema_version: 1,
        payload: value,
    })?;
    if bytes.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    Ok(bytes)
}
pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T> {
    if bytes.len() > MAX_MESSAGE {
        return Err(Error::TooLarge);
    }
    let envelope: Envelope<T> = serde_json::from_slice(bytes)?;
    if envelope.schema_version != 1 {
        return Err(Error::Invalid("schema_version"));
    }
    Ok(envelope.payload)
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String")]
pub struct HostId(String);

impl TryFrom<String> for HostId {
    type Error = Error;
    fn try_from(value: String) -> Result<Self> {
        if value.is_empty()
            || value.len() > 63
            || value.starts_with('-')
            || value.ends_with('-')
            || !value
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
        {
            return Err(Error::Invalid("host ID (DNS label)"));
        }
        Ok(Self(value))
    }
}
impl HostId {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Hash of the signed plan envelope. No executable content on the watch channel.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Desired {
    pub plan_sha256: Option<[u8; 32]>,
}
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Phase {
    #[default]
    Unknown,
    Received,
    Verified,
    Rejected,
    Applied,
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Status {
    pub observed_generation: u64,
    pub phase: Phase,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NodeState {
    pub host: HostId,
    pub resource_version: u64,
    pub generation: u64,
    pub desired: Desired,
    pub status: Status,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    pub host: HostId,
    pub token: String,
    pub csr: Vec<u8>,
}
#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Request {
    List,
    Watch {
        #[serde(rename = "resourceVersion")]
        resource_version: u64,
    },
    Status(Status),
    Lease,
    Renew {
        csr: Vec<u8>,
    },
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Response {
    State(NodeState),
    Timeout,
    Gone,
    Accepted,
    Certificate(Vec<u8>),
}

#[derive(Debug, Clone, Copy)]
pub struct LeasePolicy {
    interval: Duration,
    grace: Duration,
}
impl LeasePolicy {
    pub fn new(interval_seconds: u32, grace_seconds: u32) -> Result<Self> {
        if interval_seconds == 0 {
            return Err(Error::Invalid("lease interval"));
        }
        Ok(Self {
            interval: Duration::from_secs(interval_seconds.into()),
            grace: Duration::from_secs(grace_seconds.into()),
        })
    }
    pub fn interval(self) -> Duration {
        self.interval
    }
    /// Spread simultaneous starts over one minute. A stable host-specific offset
    /// lets an agent restart without synchronizing with its peers.
    pub fn initial_delay(self, host: &HostId) -> Duration {
        Duration::from_millis(lease_offset(host, 0) % 60_000)
    }
    /// Renew between 90% and 100% of the nominal interval; grace stays available
    /// for missed renewals. The sequence distinguishes successive heartbeats.
    pub fn next_delay(self, host: &HostId, sequence: u64) -> Duration {
        let millis = self.interval.as_secs() * 1000;
        Duration::from_millis(millis - lease_offset(host, sequence) % (millis / 10 + 1))
    }
    /// After one expected interval and its grace, transition at the deadline.
    pub fn ready(self, last_received: Option<i64>, now: i64) -> bool {
        last_received.is_some_and(|last| {
            now >= last && u128::from(now.abs_diff(last)) < (self.interval + self.grace).as_millis()
        })
    }
}

fn lease_offset(host: &HostId, sequence: u64) -> u64 {
    use std::hash::{Hash, Hasher};
    // Scheduling only; this hash never participates in authentication.
    let mut hash = std::collections::hash_map::DefaultHasher::new();
    host.hash(&mut hash);
    sequence.hash(&mut hash);
    hash.finish()
}

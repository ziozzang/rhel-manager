//! An outer document for transport between environments. The original bytes
//! (including any inner signed manifest) are passed unchanged to their importer.
use crate::{Error, SchemaV1, Sha256Digest, Signed, Validity};
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExchangePurpose {
    SourceRevisions,
    SecurityDatabase,
    AssessmentResult,
    PatchRepository,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exchange {
    pub exchange_id: String,
    pub issuer: String,
    pub recipient: String,
    pub purpose: ExchangePurpose,
    pub artifact_format: SchemaV1,
    pub sequence: u64,
    pub length: u64,
    pub digest: Sha256Digest,
}

impl Exchange {
    pub fn validate(&self) -> Result<(), Error> {
        if ![&self.exchange_id, &self.issuer, &self.recipient]
            .iter()
            .all(|s| crate::model::id(s))
            || self.issuer == self.recipient
            || self.sequence == 0
        {
            return Err(Error::Field("exchange identity"));
        }
        if self.length > crate::MAX_BUNDLE_BYTES {
            return Err(Error::BlobSize);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExchangeCover {
    pub exchange: Exchange,
    pub validity: Validity,
}

pub fn decode_exchange(bytes: &[u8]) -> Result<Signed<ExchangeCover>, Error> {
    crate::wire::decode(bytes)
}

use crate::*;
use rcgen::{CertificateParams, DnType, KeyPair, PublicKeyData};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    ClientConfig, RootCertStore,
};
use std::{sync::Arc, time::Duration};
use x509_parser::{certificate::X509Certificate, extensions::GeneralName, parse_x509_certificate};

pub(crate) fn x509(bytes: &[u8]) -> Result<X509Certificate<'_>> {
    if bytes.len() > MAX_DER {
        return Err(Error::TooLarge);
    }
    let (rest, cert) =
        parse_x509_certificate(bytes).map_err(|_| Error::Invalid("certificate DER"))?;
    if !rest.is_empty() {
        return Err(Error::Invalid("trailing certificate data"));
    }
    Ok(cert)
}

/// kubeadm-compatible SHA-256 of the DER SubjectPublicKeyInfo, including its algorithm.
pub fn ca_pin(bytes: &[u8]) -> Result<String> {
    let cert = x509(bytes)?;
    if !cert.is_ca() {
        return Err(Error::Invalid("CA basic constraints"));
    }
    Ok(format!(
        "sha256:{}",
        hex::encode(digest(cert.public_key().raw))
    ))
}

/// Only pins provisioned via an authenticated channel belong here. During CA
/// rotation, add the new pair before switching the server and removing the old.
#[derive(Clone)]
pub struct PinnedRoots(RootCertStore);

impl PinnedRoots {
    pub fn new() -> Self {
        Self(RootCertStore::empty())
    }
    pub fn add(&mut self, expected: &str, discovered_der: &[u8]) -> Result<()> {
        if ca_pin(discovered_der)? != expected {
            return Err(Error::Pin);
        }
        self.0.add(CertificateDer::from(discovered_der.to_vec()))?;
        Ok(())
    }
    fn builder(
        &self,
    ) -> Result<rustls::ConfigBuilder<ClientConfig, rustls::client::WantsClientCert>> {
        if self.0.is_empty() {
            return Err(Error::Pin);
        }
        Ok(
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])?
                .with_root_certificates(self.0.clone()),
        )
    }
    /// Use only for the registration route. rustls still verifies the endpoint hostname.
    pub fn bootstrap(&self) -> Result<ClientConfig> {
        Ok(self.builder()?.with_no_client_auth())
    }
    pub fn mutual(&self, identity: &Identity) -> Result<ClientConfig> {
        Ok(self
            .builder()?
            .with_client_auth_cert(vec![identity.cert.clone()], identity.private_key())?)
    }
}

pub struct PendingKey {
    host: HostId,
    key: KeyPair,
}
impl PendingKey {
    pub fn generate(host: HostId) -> Result<Self> {
        Ok(Self {
            host,
            key: KeyPair::generate()?,
        })
    }
    pub fn csr(&self) -> Result<Vec<u8>> {
        let mut p = CertificateParams::new(vec![self.host.as_str().into()])?;
        p.distinguished_name
            .push(DnType::CommonName, self.host.as_str());
        Ok(p.serialize_request(&self.key)?.der().to_vec())
    }
    pub fn finish(self, cert: Vec<u8>, now: i64, roots: &PinnedRoots) -> Result<Identity> {
        Identity::from_parts(self.host, self.key, cert, now, roots)
    }
}

pub struct Identity {
    host: HostId,
    key: KeyPair,
    cert: CertificateDer<'static>,
    renew_at: i64,
    expires: i64,
}
impl Identity {
    fn from_parts(
        host: HostId,
        key: KeyPair,
        cert: Vec<u8>,
        now: i64,
        roots: &PinnedRoots,
    ) -> Result<Self> {
        let parsed = x509(&cert)?;
        let valid = parsed.validity();
        let start = valid
            .not_before
            .timestamp()
            .checked_mul(1000)
            .ok_or(Error::Invalid("certificate start"))?;
        let end = valid
            .not_after
            .timestamp()
            .checked_mul(1000)
            .ok_or(Error::Invalid("certificate expiry"))?;
        let san = parsed
            .subject_alternative_name()
            .map_err(|_| Error::Invalid("node SAN"))?;
        let host_matches = san.is_some_and(|s| {
            matches!(s.value.general_names.as_slice(), [GeneralName::DNSName(name)] if *name == host.as_str())
        });
        if now < start
            || now >= end
            || !host_matches
            || key.subject_public_key_info() != parsed.public_key().raw
        {
            return Err(Error::Invalid("issued node identity or validity"));
        }
        // A faulty or stale enrollment response must not replace a working credential.
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots.0.clone()),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| Error::Pin)?;
        let seconds =
            u64::try_from(now.div_euclid(1000)).map_err(|_| Error::Invalid("certificate time"))?;
        verifier.verify_client_cert(
            &CertificateDer::from(cert.as_slice()),
            &[],
            rustls::pki_types::UnixTime::since_unix_epoch(Duration::from_secs(seconds)),
        )?;
        Ok(Self {
            host,
            key,
            cert: cert.into(),
            expires: end,
            renew_at: end - (end - start) / 3,
        })
    }
    pub fn restore(
        host: HostId,
        key: &[u8],
        cert: Vec<u8>,
        now: i64,
        roots: &PinnedRoots,
    ) -> Result<Self> {
        Self::from_parts(host, KeyPair::try_from(key)?, cert, now, roots)
    }
    pub fn cert_der(&self) -> &[u8] {
        &self.cert
    }
    /// Secret PKCS#8 for atomic storage alongside cert_der, with mode 0600.
    pub fn key_der(&self) -> &[u8] {
        self.key.serialized_der()
    }
    fn private_key(&self) -> PrivateKeyDer<'static> {
        PrivatePkcs8KeyDer::from(self.key.serialize_der()).into()
    }
    pub fn renew_at(&self) -> i64 {
        self.renew_at
    }
    pub fn expires_at(&self) -> i64 {
        self.expires
    }
    /// Call on each lease tick. The transport uses the current mTLS connection.
    /// Persist the replacement before returning success; failed delivery or storage
    /// leaves the current identity available for retry until expiry.
    pub fn maintain(
        &mut self,
        now: i64,
        roots: &PinnedRoots,
        send: impl FnOnce(Request) -> Result<Response>,
        persist: impl FnOnce(&Identity) -> Result<()>,
    ) -> Result<bool> {
        if now >= self.expires {
            return Err(Error::Unauthorized);
        }
        if now < self.renew_at {
            return Ok(false);
        }
        let pending = PendingKey::generate(self.host.clone())?;
        let Response::Certificate(cert) = send(Request::Renew {
            csr: pending.csr()?,
        })?
        else {
            return Err(Error::Invalid("renewal response"));
        };
        let renewed = pending.finish(cert, now, roots)?;
        persist(&renewed)?;
        *self = renewed;
        Ok(true)
    }
}

/// Restore only a checkpoint committed together with the corresponding local state.
#[derive(Clone, Debug, Default)]
pub struct WatchCursor {
    version: Option<u64>,
    failures: u32,
}
impl WatchCursor {
    pub fn resume(version: u64) -> Self {
        Self {
            version: Some(version),
            failures: 0,
        }
    }
    pub fn version(&self) -> Option<u64> {
        self.version
    }
    pub fn next_request(&self) -> Request {
        match self.version {
            Some(resource_version) => Request::Watch { resource_version },
            None => Request::List,
        }
    }
    /// 'Gone' discards the cursor and causes a list on the next outbound request.
    pub fn receive(
        &mut self,
        host: &HostId,
        response: Response,
        apply: impl FnOnce(&NodeState) -> Result<()>,
    ) -> Result<()> {
        match response {
            Response::Gone => self.version = None,
            Response::Timeout if self.version.is_some() => (),
            Response::State(s)
                if &s.host == host
                    && s.resource_version > 0
                    && self
                        .version
                        .is_none_or(|v| v.checked_add(1) == Some(s.resource_version)) =>
            {
                apply(&s)?;
                self.version = Some(s.resource_version);
            }
            _ => return Err(Error::Invalid("watch response, host or resourceVersion")),
        }
        self.failures = 0;
        Ok(())
    }
    /// Exponential retry from 125–250 ms, capped at 7.5–15 minutes with jitter.
    pub fn retry_delay(&mut self) -> Result<Duration> {
        let ceiling = (250_u64 << self.failures.min(12)).min(900_000);
        self.failures = self.failures.saturating_add(1);
        Ok(Duration::from_millis(
            ceiling / 2 + u64::from_ne_bytes(random()?) % (ceiling / 2 + 1),
        ))
    }
}
impl Default for PinnedRoots {
    fn default() -> Self {
        Self::new()
    }
}

/// Provision this secret over an authenticated channel. DER discovery can be public.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invitation {
    pub host: HostId,
    pub token: String,
    pub ca_pin: String,
    pub expires: i64,
}

impl Invitation {
    /// Validate discovery before passing the one-time token to the outbound TLS transport.
    pub fn register(
        &self,
        discovered_ca: &[u8],
        clock: impl Fn() -> i64,
        send: impl FnOnce(ClientConfig, Enrollment) -> Result<Vec<u8>>,
    ) -> Result<Identity> {
        let mut roots = PinnedRoots::new();
        roots.add(&self.ca_pin, discovered_ca)?;
        if clock() >= self.expires {
            return Err(Error::Enrollment);
        }
        let pending = PendingKey::generate(self.host.clone())?;
        let request = Enrollment {
            host: self.host.clone(),
            token: self.token.clone(),
            csr: pending.csr()?,
        };
        let cert = send(roots.bootstrap()?, request)?;
        pending.finish(cert, clock(), &roots)
    }
}

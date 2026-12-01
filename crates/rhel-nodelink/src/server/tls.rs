use super::*;
use rustls::{
    client::danger::HandshakeSignatureValid,
    pki_types::{CertificateDer, UnixTime},
    server::{
        danger::{ClientCertVerified, ClientCertVerifier},
        WebPkiClientVerifier,
    },
    DigitallySignedStruct, DistinguishedName, RootCertStore, ServerConfig, SignatureScheme,
};
use std::fmt;

struct LiveVerifier {
    chain: Arc<dyn ClientCertVerifier>,
    registry: Arc<Registry>,
}
impl fmt::Debug for LiveVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NodeClientVerifier")
    }
}
impl ClientCertVerifier for LiveVerifier {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.chain.root_hint_subjects()
    }
    fn verify_client_cert(
        &self,
        cert: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let verified = self.chain.verify_client_cert(cert, intermediates, now)?;
        let denied = || {
            rustls::Error::InvalidCertificate(
                rustls::CertificateError::ApplicationVerificationFailure,
            )
        };
        let at = i64::try_from(now.as_secs())
            .ok()
            .and_then(|secs| secs.checked_mul(1000))
            .ok_or_else(denied)?;
        let db = self.registry.lock().map_err(|_| denied())?;
        authenticate(&db, &digest(cert), at).map_err(|_| denied())?;
        Ok(verified)
    }
    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls12_signature(msg, cert, dss)
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        self.chain.verify_tls13_signature(msg, cert, dss)
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.chain.supported_verify_schemes()
    }
}

impl Server {
    pub fn bootstrap_listener(&self, id: &ServerIdentity) -> Result<ServerConfig> {
        self.listener(id, None)
    }
    /// Refresh the config when roots are added. Removals, certificate revocation,
    /// and expiry take effect via the registry even on existing connections.
    pub fn node_listener(&self, id: &ServerIdentity) -> Result<ServerConfig> {
        let db = self.registry.lock()?;
        let mut roots = RootCertStore::empty();
        let mut stmt = db.prepare("SELECT der FROM node_ca")?;
        for der in stmt.query_map([], |r| r.get::<_, Vec<u8>>(0))? {
            roots.add(CertificateDer::from(der?))?;
        }
        let chain = WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::ring::default_provider()),
        )
        .build()
        .map_err(|_| Error::Invalid("node TLS trust anchors"))?;
        self.listener(
            id,
            Some(Arc::new(LiveVerifier {
                chain,
                registry: self.registry.clone(),
            })),
        )
    }
    fn listener(
        &self,
        id: &ServerIdentity,
        verifier: Option<Arc<dyn ClientCertVerifier>>,
    ) -> Result<ServerConfig> {
        let builder =
            ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])?;
        let builder = match verifier {
            Some(v) => builder.with_client_cert_verifier(v),
            None => builder.with_no_client_auth(),
        };
        let mut cfg = builder.with_single_cert(vec![id.cert.clone()], id.key.clone_key())?;
        cfg.send_tls13_tickets = 0;
        cfg.max_early_data_size = 0;
        Ok(cfg)
    }
}

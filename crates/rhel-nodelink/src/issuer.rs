use crate::*;
use rcgen::{
    BasicConstraints, CertificateParams, CertificateSigningRequestParams, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, PublicKeyData, SerialNumber,
};
use rustls::pki_types::{
    CertificateDer, CertificateSigningRequestDer, PrivateKeyDer, PrivatePkcs8KeyDer,
};
use time::OffsetDateTime;

/// The control-plane CA key is separate from the offline PatchPlan signing hierarchy.
pub struct Authority {
    der: CertificateDer<'static>,
    issuer: Issuer<'static, KeyPair>,
    pub(crate) pin: String,
}
pub struct ServerIdentity {
    pub(crate) cert: CertificateDer<'static>,
    pub(crate) key: PrivateKeyDer<'static>,
}
impl Authority {
    /// Provision once. Protect and persist the returned CA PKCS#8 before serving.
    pub fn generate(name: &str, now: i64, lifetime: u32) -> Result<(Self, Vec<u8>)> {
        let key = KeyPair::generate()?;
        let mut p = CertificateParams::new(Vec::new())?;
        let (start, end) = validity(now, lifetime)?;
        p.not_before = start;
        p.not_after = end;
        p.distinguished_name.push(DnType::CommonName, name);
        p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        let cert = p.self_signed(&key)?;
        let secret = key.serialize_der();
        Ok((Self::restore(cert.der().to_vec(), &secret)?, secret))
    }
    pub fn restore(der: Vec<u8>, pkcs8: &[u8]) -> Result<Self> {
        let key = KeyPair::try_from(pkcs8)?;
        let pin = ca_pin(&der)?;
        if key.subject_public_key_info() != x509(&der)?.public_key().raw {
            return Err(Error::Invalid("CA key mismatch"));
        }
        let der = CertificateDer::from(der);
        let issuer = Issuer::from_ca_cert_der(&der, key)?;
        Ok(Self { der, issuer, pin })
    }
    pub fn der(&self) -> &[u8] {
        &self.der
    }
    pub fn pin(&self) -> &str {
        &self.pin
    }
    pub fn server_identity(&self, dns: &str, now: i64, lifetime: u32) -> Result<ServerIdentity> {
        let mut p = self.leaf(dns, ExtendedKeyUsagePurpose::ServerAuth, now, lifetime)?;
        let issuer_start = x509(&self.der)?.validity().not_before.to_datetime();
        p.not_before = (p.not_before - time::Duration::seconds(60)).max(issuer_start);
        let key = KeyPair::generate()?;
        Ok(ServerIdentity {
            cert: p.signed_by(&key, &self.issuer)?.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        })
    }
    fn leaf(
        &self,
        name: &str,
        purpose: ExtendedKeyUsagePurpose,
        now: i64,
        lifetime: u32,
    ) -> Result<CertificateParams> {
        let (start, end) = validity(now, lifetime)?;
        let ca = x509(&self.der)?;
        if start.unix_timestamp() < ca.validity().not_before.timestamp()
            || end.unix_timestamp() > ca.validity().not_after.timestamp()
        {
            return Err(Error::Invalid("leaf exceeds issuer validity"));
        }
        let mut p = CertificateParams::new(vec![name.into()])?;
        p.distinguished_name.push(DnType::CommonName, name);
        p.not_before = start;
        p.not_after = end;
        p.serial_number = Some(SerialNumber::from_slice(&random::<19>()?));
        p.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        p.extended_key_usages = vec![purpose];
        Ok(p)
    }
    pub(crate) fn issue(
        &self,
        host: &HostId,
        key: &rcgen::PublicKey,
        now: i64,
        lifetime: u32,
    ) -> Result<Vec<u8>> {
        // Only the verified key crosses this boundary. The invitation or mTLS
        // identity determines the subject, and the CA selects all extensions.
        let params = self.leaf(
            host.as_str(),
            ExtendedKeyUsagePurpose::ClientAuth,
            now,
            lifetime,
        )?;
        Ok(params.signed_by(key, &self.issuer)?.der().to_vec())
    }
}

/// Verify PKCS#10 proof of possession. Discard all requested identity and privileges.
pub fn verify_csr(csr: &[u8]) -> Result<rcgen::PublicKey> {
    use x509_parser::asn1_rs::{Any, FromDer};
    if csr.len() > MAX_DER {
        return Err(Error::TooLarge);
    }
    let (rest, _) = Any::from_der(csr).map_err(|_| Error::Invalid("CSR envelope"))?;
    if !rest.is_empty() {
        return Err(Error::Invalid("trailing CSR data"));
    }
    Ok(
        CertificateSigningRequestParams::from_der(&CertificateSigningRequestDer::from(csr))?
            .public_key,
    )
}

fn validity(now: i64, lifetime: u32) -> Result<(OffsetDateTime, OffsetDateTime)> {
    if lifetime < 3 {
        return Err(Error::Invalid("certificate lifetime"));
    }
    let seconds = now.div_euclid(1000);
    let end = seconds
        .checked_add(i64::from(lifetime))
        .ok_or(Error::Invalid("certificate expiry"))?;
    Ok((
        OffsetDateTime::from_unix_timestamp(seconds)
            .map_err(|_| Error::Invalid("certificate start"))?,
        OffsetDateTime::from_unix_timestamp(end)
            .map_err(|_| Error::Invalid("certificate expiry"))?,
    ))
}

//! In-memory issuance of a self-signed certificate and a matching PKCS#10 request.
//! Only the certificate carries validity dates. Issuance does not install trust.

use der::{
    asn1::{AnyRef, BitStringRef, GeneralizedTime, ObjectIdentifier, UtcTime},
    DateTime, Document, Encode, SecretDocument, Tag, TagNumber,
};
use p256::{
    ecdsa::signature::{Keypair, Signer},
    elliptic_curve::{zeroize::Zeroizing, Generate},
    pkcs8::{EncodePrivateKey, EncodePublicKey, LineEnding},
};
use sha2::{Digest, Sha256};
use std::{fmt, net::IpAddr, time::Duration};

const MAX_VALIDITY: i64 = 3650 * 86_400;
const MAX_SANS: usize = 256;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Curve {
    #[default]
    P256,
    P384,
}

/// Both endpoints are required Unix seconds. Provide a common name or at least one SAN.
#[derive(Clone, Debug)]
pub struct CertificateParams<'a> {
    pub not_before: i64,
    pub not_after: i64,
    pub curve: Curve,
    pub common_name: Option<&'a str>,
    pub dns_names: &'a [&'a str],
    pub ip_addresses: &'a [&'a str],
    pub is_ca: bool,
    /// Big endian. The high bit is cleared before checking for zero.
    /// Leave unset for a fresh random serial.
    pub serial: Option<[u8; 16]>,
}

impl CertificateParams<'_> {
    pub fn new(not_before: i64, not_after: i64) -> Self {
        Self {
            not_before,
            not_after,
            curve: Curve::default(),
            common_name: None,
            dns_names: &[],
            ip_addresses: &[],
            is_ca: false,
            serial: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum GenerationError {
    InvalidValidity,
    MissingIdentity,
    InvalidCommonName,
    TooManyNames,
    InvalidDnsName,
    InvalidIpAddress,
    InvalidSerial,
    Randomness,
    Encoding,
    Signing,
}

impl fmt::Display for GenerationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "certificate generation failed ({self:?})")
    }
}

impl std::error::Error for GenerationError {}

impl From<der::Error> for GenerationError {
    fn from(_: der::Error) -> Self {
        Self::Encoding
    }
}

type Result<T> = std::result::Result<T, GenerationError>;

/// The unencrypted PKCS#8 buffers are zeroized on drop. Protect any exported copies.
pub struct GeneratedCertificate {
    pub certificate_der: Vec<u8>,
    pub certificate_pem: String,
    pub csr_der: Vec<u8>,
    pub csr_pem: String,
    private_der: SecretDocument,
    private_pem: Zeroizing<String>,
}

impl GeneratedCertificate {
    pub fn private_key_der(&self) -> &[u8] {
        self.private_der.as_bytes()
    }

    pub fn private_key_pem(&self) -> &str {
        &self.private_pem
    }
}

impl fmt::Debug for GeneratedCertificate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedCertificate")
            .field("private_key", &"[REDACTED]")
            .finish_non_exhaustive()
    }
}

fn tagged(tag: Tag, value: &[u8]) -> Result<Vec<u8>> {
    Ok(AnyRef::new(tag, value)?.to_der()?)
}

fn sequence(fields: &[&[u8]]) -> Result<Vec<u8>> {
    tagged(Tag::Sequence, &fields.concat())
}

fn context(number: u32, constructed: bool, value: &[u8]) -> Result<Vec<u8>> {
    tagged(
        Tag::ContextSpecific {
            constructed,
            number: TagNumber(number),
        },
        value,
    )
}

fn oid(value: &str) -> Result<Vec<u8>> {
    let id = ObjectIdentifier::new(value).map_err(|_| GenerationError::Encoding)?;
    Ok(id.to_der()?)
}

fn time(seconds: i64) -> Result<Vec<u8>> {
    let date = DateTime::from_unix_duration(Duration::from_secs(seconds as u64))
        .map_err(|_| GenerationError::InvalidValidity)?;
    if date.year() <= UtcTime::MAX_YEAR {
        Ok(UtcTime::from_date_time(date)?.to_der()?)
    } else {
        Ok(GeneralizedTime::from(date).to_der()?)
    }
}

fn subject(common_name: Option<&str>, serial: u128) -> Result<Vec<u8>> {
    // RFC 5280 requires a nonempty issuer. For SAN-only identities use the
    // X.520 serialNumber attribute so issuer and subject match without a CN.
    let attribute = match common_name {
        Some(cn) => sequence(&[&oid("2.5.4.3")?, &tagged(Tag::Utf8String, cn.as_bytes())?])?,
        None => sequence(&[
            &oid("2.5.4.5")?,
            &tagged(Tag::PrintableString, serial.to_string().as_bytes())?,
        ])?,
    };
    sequence(&[&tagged(Tag::Set, &attribute)?])
}

fn valid_dns(name: &str) -> bool {
    if name.len() > 253 {
        return false;
    }
    let host = match name.strip_prefix("*.") {
        Some(host) if !host.contains('.') => return false,
        Some(host) => host,
        None => name,
    };
    let numeric = |label: &str| {
        label.bytes().all(|b| b.is_ascii_digit())
            || label
                .strip_prefix("0x")
                .or_else(|| label.strip_prefix("0X"))
                .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    };
    host.bytes().any(|b| b.is_ascii_alphabetic())
        && !host.split('.').all(numeric)
        && host.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn names(params: &CertificateParams<'_>) -> Result<Vec<u8>> {
    if params
        .dns_names
        .len()
        .saturating_add(params.ip_addresses.len())
        > MAX_SANS
    {
        return Err(GenerationError::TooManyNames);
    }
    if let Some(cn) = params.common_name {
        if cn.is_empty()
            || cn.trim() != cn
            || cn.chars().count() > 64
            || cn.chars().any(char::is_control)
        {
            return Err(GenerationError::InvalidCommonName);
        }
    } else if params.dns_names.is_empty() && params.ip_addresses.is_empty() {
        return Err(GenerationError::MissingIdentity);
    }

    let mut names = Vec::new();
    for name in params.dns_names {
        if !valid_dns(name) {
            return Err(GenerationError::InvalidDnsName);
        }
        names.extend(context(2, false, name.as_bytes())?);
    }
    for ip in params.ip_addresses {
        let ip = ip
            .parse::<IpAddr>()
            .map_err(|_| GenerationError::InvalidIpAddress)?;
        names.extend(match ip {
            IpAddr::V4(addr) => context(7, false, &addr.octets())?,
            IpAddr::V6(addr) => context(7, false, &addr.octets())?,
        });
    }
    Ok(names)
}

fn extension(id: &str, critical: bool, value: &[u8]) -> Result<Vec<u8>> {
    let critical = if critical { true.to_der()? } else { Vec::new() };
    sequence(&[&oid(id)?, &critical, &tagged(Tag::OctetString, value)?])
}

fn extensions(params: &CertificateParams<'_>, names: &[u8], spki: &[u8]) -> Result<Vec<u8>> {
    // DER omits the DEFAULT FALSE boolean in BasicConstraints.
    let ca = if params.is_ca {
        true.to_der()?
    } else {
        Vec::new()
    };
    let mut exts = extension("2.5.29.19", true, &sequence(&[&ca])?)?;
    // RFC 5480 section 3 excludes keyEncipherment for id-ecPublicKey.
    let usage = if params.is_ca {
        BitStringRef::new(2, &[0x04])? // keyCertSign
    } else {
        BitStringRef::new(7, &[0x80])? // digitalSignature
    };
    exts.extend(extension("2.5.29.15", true, &usage.to_der()?)?);
    if params.is_ca {
        // RFC 7093 method 4: hash the DER SubjectPublicKeyInfo.
        let ski = tagged(Tag::OctetString, &Sha256::digest(spki))?;
        exts.extend(extension("2.5.29.14", false, &ski)?);
    } else {
        let eku = sequence(&[&oid("1.3.6.1.5.5.7.3.1")?, &oid("1.3.6.1.5.5.7.3.2")?])?;
        exts.extend(extension("2.5.29.37", false, &eku)?);
    }
    if !names.is_empty() {
        exts.extend(extension(
            "2.5.29.17",
            params.common_name.is_none(),
            &sequence(&[names])?,
        )?);
    }
    sequence(&[&exts])
}

/// Generate a fresh ECDSA key, a self-signed X.509v3 certificate and a signed CSR.
/// The window must be positive, strictly increasing and at most 3,650 days.
pub fn generate(params: &CertificateParams<'_>) -> Result<GeneratedCertificate> {
    if params.not_before <= 0
        || params.not_after <= params.not_before
        || params.not_after - params.not_before > MAX_VALIDITY
    {
        return Err(GenerationError::InvalidValidity);
    }
    let validity = sequence(&[&time(params.not_before)?, &time(params.not_after)?])?;
    let names = names(params)?;
    let mut serial = match params.serial {
        Some(value) => value,
        None => <[u8; 16]>::try_generate().map_err(|_| GenerationError::Randomness)?,
    };
    serial[0] &= 0x7f;
    let serial = u128::from_be_bytes(serial);
    if serial == 0 {
        return Err(GenerationError::InvalidSerial);
    }
    match params.curve {
        Curve::P256 => issue::<p256::ecdsa::SigningKey, p256::ecdsa::DerSignature>(
            params,
            serial,
            &validity,
            &names,
            "1.2.840.10045.4.3.2",
        ),
        Curve::P384 => issue::<p384::ecdsa::SigningKey, p384::ecdsa::DerSignature>(
            params,
            serial,
            &validity,
            &names,
            "1.2.840.10045.4.3.3",
        ),
    }
}

fn issue<K, S>(
    params: &CertificateParams<'_>,
    serial: u128,
    validity: &[u8],
    names: &[u8],
    algorithm: &str,
) -> Result<GeneratedCertificate>
where
    K: Generate + Keypair + EncodePrivateKey + Signer<S>,
    K::VerifyingKey: EncodePublicKey,
    S: AsRef<[u8]>,
{
    let key = K::try_generate().map_err(|_| GenerationError::Randomness)?;
    let public_key = key
        .verifying_key()
        .to_public_key_der()
        .map_err(|_| GenerationError::Encoding)?;
    let spki = public_key.as_bytes();
    let subject = subject(params.common_name, serial)?;
    let algorithm = sequence(&[&oid(algorithm)?])?;
    let extensions = extensions(params, names, spki)?;
    let tbs = sequence(&[
        &context(0, true, &2u8.to_der()?)?,
        &serial.to_der()?,
        &algorithm,
        &subject,
        validity,
        &subject,
        spki,
        &context(3, true, &extensions)?,
    ])?;
    // PKCS#9 extensionRequest in the IMPLICIT [0] SET OF Attribute.
    let request = sequence(&[
        &oid("1.2.840.113549.1.9.14")?,
        &tagged(Tag::Set, &extensions)?,
    ])?;
    let info = sequence(&[&0u8.to_der()?, &subject, spki, &context(0, true, &request)?])?;
    let signed = |body: &[u8]| -> Result<Document> {
        let signature = key.try_sign(body).map_err(|_| GenerationError::Signing)?;
        let bits = BitStringRef::from_bytes(signature.as_ref())?.to_der()?;
        Ok(Document::try_from(sequence(&[body, &algorithm, &bits])?)?)
    };
    let cert = signed(&tbs)?;
    let csr = signed(&info)?;
    let private_der = key.to_pkcs8_der().map_err(|_| GenerationError::Encoding)?;
    Ok(GeneratedCertificate {
        certificate_pem: cert.to_pem("CERTIFICATE", LineEnding::LF)?,
        certificate_der: cert.into_vec(),
        csr_pem: csr.to_pem("CERTIFICATE REQUEST", LineEnding::LF)?,
        csr_der: csr.into_vec(),
        private_pem: private_der.to_pem("PRIVATE KEY", LineEnding::LF)?,
        private_der,
    })
}

#[cfg(test)]
mod tests;

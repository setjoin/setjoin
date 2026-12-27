//! Tenant-scoped custody of a dedicated PdfSet KEK. The key manager owns
//! the handle and serializes revocation with use. Never derive a key from
//! a session credential or select one from an unauthenticated frame header.
#![forbid(unsafe_code)]

use setjoin_config_secret::pdf_envelope::{open_pdf_envelope, seal_pdf_envelope, EnvelopeBinding};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// No cloning or debug output of key material or plaintext.
pub struct PdfEnvelopeKey {
    tenant_id: i64,
    key_id: String,
    kek: Option<Zeroizing<[u8; 32]>>,
}

pub struct SignedPdf(Zeroizing<Vec<u8>>);

impl AsRef<[u8]> for SignedPdf {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

impl PdfEnvelopeKey {
    /// Supply an active key and its independently provisioned SHA-256 pin.
    /// Checking the pin also detects wrong material before the first seal.
    pub fn load(
        tenant_id: i64,
        key_id: &str,
        material: &[u8; 32],
        expected_sha256: [u8; 32],
    ) -> Result<Self, Denied> {
        let fingerprint: [u8; 32] = Sha256::digest(material).into();
        if tenant_id <= 0
            || key_id.trim().is_empty()
            || key_id.len() > u8::MAX as usize
            || fingerprint != expected_sha256
        {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            key_id: key_id.to_owned(),
            kek: Some(Zeroizing::new(*material)),
        })
    }

    pub fn revoke(&mut self) {
        self.kek = None;
    }

    fn resolve(
        &self,
        tenant_id: i64,
        key_id: &str,
        document_id: String,
    ) -> Result<(&[u8; 32], EnvelopeBinding), Denied> {
        if self.tenant_id != tenant_id || self.key_id != key_id {
            return Err(Denied);
        }
        let binding = EnvelopeBinding {
            tenant_id: tenant_id.to_string(),
            document_id,
        };
        Ok((self.kek.as_deref().ok_or(Denied)?, binding))
    }

    pub fn seal(
        &self,
        tenant_id: i64,
        key_id: &str,
        document_id: String,
        signed_pdf: &[u8],
    ) -> Result<Vec<u8>, Denied> {
        let (kek, binding) = self.resolve(tenant_id, key_id, document_id)?;
        seal_pdf_envelope(signed_pdf, kek, key_id, &binding).map_err(|_| Denied)
    }

    pub fn open(
        &self,
        tenant_id: i64,
        key_id: &str,
        document_id: String,
        envelope: &[u8],
    ) -> Result<SignedPdf, Denied> {
        let (kek, binding) = self.resolve(tenant_id, key_id, document_id)?;
        open_pdf_envelope(envelope, kek, key_id, &binding)
            .map(SignedPdf)
            .map_err(|_| Denied)
    }
}

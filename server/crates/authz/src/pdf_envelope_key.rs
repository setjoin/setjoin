//! Tenant-scoped custody of a dedicated PdfSet KEK. The key manager owns
//! the handle and serializes revocation with use. Never derive a key from
//! a session credential or select one from an unauthenticated frame header.
#![forbid(unsafe_code)]

pub use setjoin_config_secret::pdf_envelope::MAX_ENVELOPE_PAYLOAD_BYTES;
use setjoin_config_secret::pdf_envelope::{open_pdf_envelope, seal_pdf_envelope, EnvelopeBinding};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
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
    /// Stage A uses the raw KEK unchanged. The key manager must separate keys
    /// by tenant and purpose before loading them. If deriving from a master,
    /// use HKDF with tenant and PdfSet-specific context upstream and pin the
    /// resulting KEK. Neither the pin nor the envelope AAD derives a key.
    pub fn load(
        tenant_id: i64,
        key_id: &str,
        material: &[u8; 32],
        expected_sha256: [u8; 32],
    ) -> Result<Self, Denied> {
        let fingerprint = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(material)));
        let valid = fingerprint.ct_eq(&expected_sha256) & !material.ct_eq(&[0u8; 32]);
        if tenant_id <= 0
            || key_id.trim().is_empty()
            || key_id.len() > u8::MAX as usize
            || !bool::from(valid)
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
        // Dropping the Zeroizing buffer wipes the owned key immediately.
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

#[cfg(test)]
mod tests {
    use super::*;

    const KEK: [u8; 32] = [0x37; 32];
    const PDF: &[u8] = b"%PDF-signed";

    fn pin(material: &[u8; 32]) -> [u8; 32] {
        Sha256::digest(material).into()
    }

    #[test]
    fn round_trip_uses_the_pinned_stage_a_key_verbatim() {
        let id = "k".repeat(255);
        let key = PdfEnvelopeKey::load(1, &id, &KEK, pin(&KEK)).unwrap();
        let frame = key.seal(1, &id, "doc".into(), PDF).unwrap();
        let binding = EnvelopeBinding {
            tenant_id: "1".into(),
            document_id: "doc".into(),
        };
        let raw = open_pdf_envelope(&frame, &KEK, &id, &binding).unwrap();
        assert_eq!(raw.as_slice(), PDF);
        let opened = key.open(1, &id, "doc".into(), &frame).unwrap();
        assert_eq!(opened.as_ref(), PDF);
    }

    #[test]
    fn rejects_wrong_pin_and_even_a_correctly_pinned_zero_key() {
        let zero = [0; 32];
        assert!(PdfEnvelopeKey::load(1, "k", &KEK, pin(&zero)).is_err());
        assert!(PdfEnvelopeKey::load(1, "k", &zero, pin(&zero)).is_err());
    }

    #[test]
    fn rejects_invalid_tenants_and_key_ids_by_byte_length() {
        for tenant in [-1, 0] {
            assert!(PdfEnvelopeKey::load(tenant, "k", &KEK, pin(&KEK)).is_err());
        }
        for id in ["", " \t\n", &"é".repeat(128)] {
            assert!(PdfEnvelopeKey::load(1, id, &KEK, pin(&KEK)).is_err());
        }
    }

    #[test]
    fn revocation_drops_the_zeroizing_buffer_and_denies_both_operations() {
        let mut key = PdfEnvelopeKey::load(1, "k", &KEK, pin(&KEK)).unwrap();
        let frame = key.seal(1, "k", "doc".into(), PDF).unwrap();
        assert!(key.kek.is_some());
        key.revoke();
        assert!(key.kek.is_none());
        assert_eq!(key.seal(1, "k", "doc".into(), PDF), Err(Denied));
        assert_eq!(key.open(1, "k", "doc".into(), &frame).err(), Some(Denied));
    }
}

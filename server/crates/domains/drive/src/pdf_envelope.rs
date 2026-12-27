//! PdfSet outer encryption for an already signed Drive version (#1532).
//! Keep one slot per immutable version. Serialize changes with the current
//! V023 protection decision. No PDF parser, sidecar or Drive write runs here.
#![forbid(unsafe_code)]

use crate::part_b;
use serde_json::Value;
use setjoin_authz::{
    pdf_envelope_key::{PdfEnvelopeKey, SignedPdf},
    principals::{TxFactory, UserPrincipal},
};
use setjoin_contracts::ids::{Digest, NodeId, SpaceId, VersionId};
use sha2::{Digest as _, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionScope {
    pub tenant_id: i64,
    pub space_id: SpaceId,
    pub file_id: NodeId,
    pub version_id: VersionId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protection {
    pub delete_protected: bool,
    pub legal_hold: bool,
    pub worm: bool,
}

impl Protection {
    pub fn effective(self) -> bool {
        self.delete_protected || self.legal_hold || self.worm
    }
}

#[derive(Debug, PartialEq, Eq)]
pub struct EnvelopeMetadata {
    pub scope: VersionScope,
    pub envelope_sha256: Digest,
    pub payload_sha256: Digest,
    pub key_id: String,
    pub protection_at_wrap: Protection,
}

impl VersionScope {
    fn require_tenant(self, tenant: Option<i64>) -> Result<(), EnvelopeError> {
        if self.tenant_id <= 0 || tenant != Some(self.tenant_id) {
            return Err(AccessDenied);
        }
        Ok(())
    }

    // Stage A binds tenant, key ID, payload digest and size separately.
    // Canonical positive decimal IDs and fixed-width flags fit its 255-byte ID.
    fn document_id(self, p: Protection) -> String {
        format!(
            "drive/pdf/v1/{}/{}/{}/{}{}{}",
            self.space_id.get(),
            self.file_id.get(),
            self.version_id.get(),
            u8::from(p.delete_protected),
            u8::from(p.legal_hold),
            u8::from(p.worm),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvelopeError {
    AccessDenied,
    InvalidVersion,
    PayloadMismatch,
    InvalidEnvelope,
    KeyUnavailable,
    Protected,
}

use EnvelopeError::*;

fn sha256(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

/// A single-use projection. Load immediately before each operation. This
/// proves internal content access, never permission to export an original,
/// mutate a Drive file or change a tag.
pub struct AuthorizedVersion {
    scope: VersionScope,
    payload_sha256: Digest,
    size: u64,
    protection: Protection,
}

impl AuthorizedVersion {
    /// Resolve the tenant from the sealed principal and require both download
    /// admission for the version and its presence in this file's V023 list.
    pub async fn load(
        factory: &TxFactory,
        user: &UserPrincipal,
        scope: VersionScope,
    ) -> Result<Self, EnvelopeError> {
        scope.require_tenant(user.domain_id())?;
        let content = part_b::content(factory, user, scope.version_id.get())
            .await
            .map_err(|_| AccessDenied)?
            .ok_or(AccessDenied)?;
        let versions = part_b::simple_read(
            factory,
            user,
            "list_versions",
            scope.file_id.get(),
            &Value::Null,
        )
        .await
        .map_err(|_| AccessDenied)?;
        Self::from_drive(scope, &content, &versions)
    }

    fn from_drive(
        scope: VersionScope,
        content: &Value,
        versions: &Value,
    ) -> Result<Self, EnvelopeError> {
        if content["spaceId"].as_i64() != Some(scope.space_id.get()) {
            return Err(AccessDenied);
        }
        let mut matches = versions
            .as_array()
            .ok_or(InvalidVersion)?
            .iter()
            .filter(|row| row["id"].as_i64() == Some(scope.version_id.get()));
        let row = matches.next().ok_or(AccessDenied)?;
        let size = row["size"].as_u64().ok_or(InvalidVersion)?;
        // The second snapshot in rust_drive_content_meta can lose manifest
        // visibility after admission. Never use cached bytes in that case.
        let manifest_size = content["manifest"]
            .as_array()
            .ok_or(AccessDenied)?
            .iter()
            .try_fold(0u64, |total, chunk| {
                total.checked_add(chunk["size"].as_u64()?)
            });
        if manifest_size != Some(size) {
            return Err(AccessDenied);
        }
        if matches.next().is_some()
            || size == 0
            || content["size"].as_u64() != Some(size)
            || row["contentType"].as_str() != Some("application/pdf")
            || content["contentType"] != row["contentType"]
        {
            return Err(InvalidVersion);
        }
        let payload_sha256 = Digest::from_hex(row["sha256"].as_str().ok_or(InvalidVersion)?)
            .map_err(|_| InvalidVersion)?;
        let protection = Protection {
            delete_protected: row["deleteProtected"].as_bool().ok_or(InvalidVersion)?,
            legal_hold: row["legalHoldActive"].as_bool().ok_or(InvalidVersion)?,
            worm: row["wormActive"].as_bool().ok_or(InvalidVersion)?,
        };
        if row["effectiveDeleteProtected"].as_bool() != Some(protection.effective()) {
            return Err(InvalidVersion);
        }
        Ok(Self {
            scope,
            payload_sha256,
            size,
            protection,
        })
    }

    fn verify_payload(&self, payload: &[u8]) -> Result<(), EnvelopeError> {
        if payload.len() as u64 != self.size || sha256(payload) != self.payload_sha256 {
            return Err(PayloadMismatch);
        }
        Ok(())
    }
}

struct WrappedPdf {
    metadata: EnvelopeMetadata,
    bytes: Vec<u8>,
}

impl WrappedPdf {
    fn check_version(&self, version: &AuthorizedVersion) -> Result<(), EnvelopeError> {
        if self.metadata.scope != version.scope {
            return Err(AccessDenied);
        }
        if self.metadata.payload_sha256 != version.payload_sha256 {
            return Err(PayloadMismatch);
        }
        if self.metadata.envelope_sha256 != sha256(&self.bytes) {
            return Err(InvalidEnvelope);
        }
        Ok(())
    }

    fn open(
        &self,
        version: &AuthorizedVersion,
        key: Option<&PdfEnvelopeKey>,
    ) -> Result<SignedPdf, EnvelopeError> {
        self.check_version(version)?;
        let pdf = key
            .ok_or(KeyUnavailable)?
            .open(
                version.scope.tenant_id,
                &self.metadata.key_id,
                version.scope.document_id(self.metadata.protection_at_wrap),
                &self.bytes,
            )
            .map_err(|_| InvalidEnvelope)?;
        version.verify_payload(pdf.as_ref())?;
        Ok(pdf)
    }

    fn require_destructible(
        &self,
        version: &AuthorizedVersion,
        key: Option<&PdfEnvelopeKey>,
    ) -> Result<(), EnvelopeError> {
        // The snapshot is lineage only. Holds can start or end after sealing.
        if version.protection.effective() {
            return Err(Protected);
        }
        // A stored digest alone cannot authenticate a replacement target.
        // Discard the zeroizing buffer before sealing a new copy.
        self.open(version, key).map(drop)
    }
}

/// In-memory storage boundary for one version. Only publish a replacement
/// after every check and the complete seal succeed.
#[derive(Default)]
pub struct EnvelopeSlot(Option<WrappedPdf>);

impl EnvelopeSlot {
    pub fn stored(
        &self,
        version: &AuthorizedVersion,
    ) -> Result<(&EnvelopeMetadata, &[u8]), EnvelopeError> {
        let wrapped = self.0.as_ref().ok_or(InvalidEnvelope)?;
        wrapped.check_version(version)?;
        Ok((&wrapped.metadata, &wrapped.bytes))
    }

    /// The expected public key ID comes from tenant policy. The caller has
    /// already admitted the signed PDF. Treat the payload as opaque.
    pub fn wrap_signed_pdf(
        &mut self,
        version: AuthorizedVersion,
        signed_pdf: &[u8],
        key_id: &str,
        key: Option<&PdfEnvelopeKey>,
    ) -> Result<(), EnvelopeError> {
        if let Some(existing) = &self.0 {
            existing.require_destructible(&version, key)?;
        }
        version.verify_payload(signed_pdf)?;
        let bytes = key
            .ok_or(KeyUnavailable)?
            .seal(
                version.scope.tenant_id,
                key_id,
                version.scope.document_id(version.protection),
                signed_pdf,
            )
            .map_err(|_| KeyUnavailable)?;
        let metadata = EnvelopeMetadata {
            scope: version.scope,
            envelope_sha256: sha256(&bytes),
            payload_sha256: version.payload_sha256,
            key_id: key_id.to_owned(),
            protection_at_wrap: version.protection,
        };
        self.0 = Some(WrappedPdf { metadata, bytes });
        Ok(())
    }

    pub fn unwrap_signed_pdf(
        &self,
        version: AuthorizedVersion,
        key: Option<&PdfEnvelopeKey>,
    ) -> Result<SignedPdf, EnvelopeError> {
        self.0.as_ref().ok_or(InvalidEnvelope)?.open(&version, key)
    }

    pub fn delete(
        &mut self,
        version: AuthorizedVersion,
        key: Option<&PdfEnvelopeKey>,
    ) -> Result<(), EnvelopeError> {
        self.0
            .as_ref()
            .ok_or(InvalidEnvelope)?
            .require_destructible(&version, key)?;
        self.0 = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const PDF: &[u8] = b"%PDF-1.7\r\n%\xff\x00\x81\n1 0 obj\n\
        << /Type /Sig /ByteRange [0 72 90 20] /Contents <308200fe00000000> >>\n\
        endobj\r\n%%EOF\r\n";
    const KEY_ID: &str = "pdf-7";
    const MATERIAL: [u8; 32] = [0x27; 32];

    fn scope() -> VersionScope {
        VersionScope {
            tenant_id: 11,
            space_id: SpaceId::new(22).unwrap(),
            file_id: NodeId::new(33).unwrap(),
            version_id: VersionId::new(44).unwrap(),
        }
    }

    fn key() -> PdfEnvelopeKey {
        PdfEnvelopeKey::load(11, KEY_ID, &MATERIAL, sha256(&MATERIAL).0).unwrap()
    }

    fn projection(bits: u8) -> (Value, Value) {
        let content = json!({
            "spaceId": 22, "contentType": "application/pdf", "size": PDF.len(),
            "manifest": [{"key": "chunk", "size": PDF.len()}]
        });
        let versions = json!([{
            "id": 44, "sha256": format!("{:x}", Sha256::digest(PDF)),
            "size": PDF.len(), "contentType": "application/pdf",
            "deleteProtected": bits & 1 != 0,
            "legalHoldActive": bits & 2 != 0,
            "wormActive": bits & 4 != 0,
            "effectiveDeleteProtected": bits != 0
        }]);
        (content, versions)
    }

    fn version(bits: u8) -> AuthorizedVersion {
        let (content, versions) = projection(bits);
        AuthorizedVersion::from_drive(scope(), &content, &versions).unwrap()
    }

    fn sealed(bits: u8) -> EnvelopeSlot {
        let mut slot = EnvelopeSlot::default();
        slot.wrap_signed_pdf(version(bits), PDF, KEY_ID, Some(&key()))
            .unwrap();
        slot
    }

    #[test]
    fn round_trip_preserves_signed_bytes_and_binds_both_digests() {
        let slot = sealed(7);
        let (metadata, bytes) = slot.stored(&version(7)).unwrap();
        assert_eq!(metadata.scope, scope());
        assert_eq!(metadata.key_id, KEY_ID);
        assert_eq!(metadata.payload_sha256, sha256(PDF));
        assert_eq!(metadata.envelope_sha256, sha256(bytes));
        assert!(bytes.starts_with(b"SJPDFENV"));
        assert!(!bytes.windows(PDF.len()).any(|w| w == PDF));
        let opened = slot.unwrap_signed_pdf(version(7), Some(&key())).unwrap();
        assert_eq!(opened.as_ref(), PDF);
        assert_eq!(sha256(opened.as_ref()), metadata.payload_sha256);
    }

    #[test]
    fn incomplete_or_inconsistent_drive_evidence_denies_access() {
        assert_eq!(scope().require_tenant(Some(11)), Ok(()));
        for tenant in [None, Some(12)] {
            assert_eq!(scope().require_tenant(tenant), Err(AccessDenied));
        }
        let (content, versions) = projection(1);
        for field in [
            "deleteProtected",
            "legalHoldActive",
            "wormActive",
            "effectiveDeleteProtected",
            "id",
            "sha256",
            "size",
            "contentType",
        ] {
            let mut bad = versions.clone();
            bad[0][field] = Value::Null;
            assert!(AuthorizedVersion::from_drive(scope(), &content, &bad).is_err());
        }
        let mut bad = versions.clone();
        bad[0]["effectiveDeleteProtected"] = json!(false);
        assert!(AuthorizedVersion::from_drive(scope(), &content, &bad).is_err());
        let duplicate = json!([versions[0], versions[0]]);
        assert!(AuthorizedVersion::from_drive(scope(), &content, &duplicate).is_err());
        for manifest in [
            json!([]),
            json!([{"size": 1}]),
            json!([{"size": u64::MAX}, {"size": 1}]),
        ] {
            let mut bad = content.clone();
            bad["manifest"] = manifest;
            assert!(AuthorizedVersion::from_drive(scope(), &bad, &versions).is_err());
        }
        let mut bad = content.clone();
        bad["spaceId"] = json!(23);
        assert!(AuthorizedVersion::from_drive(scope(), &bad, &versions).is_err());
    }

    #[test]
    fn wrong_tenant_space_file_or_version_cannot_read_replace_or_delete() {
        for other in [
            VersionScope {
                tenant_id: 12,
                ..scope()
            },
            VersionScope {
                space_id: SpaceId::new(23).unwrap(),
                ..scope()
            },
            VersionScope {
                file_id: NodeId::new(34).unwrap(),
                ..scope()
            },
            VersionScope {
                version_id: VersionId::new(45).unwrap(),
                ..scope()
            },
        ] {
            let foreign = || AuthorizedVersion {
                scope: other,
                ..version(0)
            };
            let mut slot = sealed(0);
            assert_eq!(slot.stored(&foreign()).err(), Some(AccessDenied));
            assert_eq!(
                slot.unwrap_signed_pdf(foreign(), Some(&key())).err(),
                Some(AccessDenied)
            );
            assert_eq!(
                slot.wrap_signed_pdf(foreign(), PDF, KEY_ID, Some(&key())),
                Err(AccessDenied)
            );
            assert_eq!(slot.delete(foreign(), Some(&key())), Err(AccessDenied));

            // Relabeling both the record and the key cannot change the AAD.
            slot.0.as_mut().unwrap().metadata.scope = other;
            let relabeled =
                PdfEnvelopeKey::load(other.tenant_id, KEY_ID, &MATERIAL, sha256(&MATERIAL).0)
                    .unwrap();
            assert_eq!(
                slot.unwrap_signed_pdf(foreign(), Some(&relabeled)).err(),
                Some(InvalidEnvelope)
            );
        }
    }

    #[test]
    fn missing_revoked_and_wrong_keys_fail_without_replacing_the_original() {
        let mut slot = sealed(0);
        let original = slot.stored(&version(0)).unwrap().1.to_vec();
        let load =
            |tenant, id| PdfEnvelopeKey::load(tenant, id, &MATERIAL, sha256(&MATERIAL).0).unwrap();
        let mut revoked = key();
        revoked.revoke();
        let wrong_id = load(11, "other");
        let wrong_tenant = load(12, KEY_ID);
        for handle in [None, Some(&revoked), Some(&wrong_id), Some(&wrong_tenant)] {
            assert_eq!(
                EnvelopeSlot::default().wrap_signed_pdf(version(0), PDF, KEY_ID, handle),
                Err(KeyUnavailable)
            );
            assert!(slot
                .wrap_signed_pdf(version(0), PDF, KEY_ID, handle)
                .is_err());
            assert!(slot.delete(version(0), handle).is_err());
            assert!(slot.unwrap_signed_pdf(version(0), handle).is_err());
        }
        let wrong = [0x55; 32];
        assert!(PdfEnvelopeKey::load(11, KEY_ID, &wrong, sha256(&MATERIAL).0).is_err());
        let wrong = PdfEnvelopeKey::load(11, KEY_ID, &wrong, sha256(&wrong).0).unwrap();
        assert!(slot.unwrap_signed_pdf(version(0), Some(&wrong)).is_err());
        assert!(slot
            .wrap_signed_pdf(version(0), PDF, KEY_ID, Some(&wrong))
            .is_err());
        assert!(slot.delete(version(0), Some(&wrong)).is_err());
        assert_eq!(slot.stored(&version(0)).unwrap().1, original.as_slice());
    }

    #[test]
    fn rejects_truncated_or_altered_payload_before_and_after_sealing() {
        let mut slot = sealed(0);
        let mut altered = PDF.to_vec();
        altered[8] ^= 1;
        for bytes in [&PDF[..PDF.len() - 1], altered.as_slice()] {
            assert_eq!(
                slot.wrap_signed_pdf(version(0), bytes, KEY_ID, Some(&key())),
                Err(PayloadMismatch)
            );
        }
        let mut changed = version(0);
        changed.payload_sha256 = sha256(&altered);
        assert_eq!(
            slot.unwrap_signed_pdf(changed, Some(&key())).err(),
            Some(PayloadMismatch)
        );
        // Even a valid Stage A frame must match Drive after decryption.
        let w = slot.0.as_mut().unwrap();
        w.bytes = key()
            .seal(
                11,
                KEY_ID,
                scope().document_id(w.metadata.protection_at_wrap),
                &altered,
            )
            .unwrap();
        w.metadata.envelope_sha256 = sha256(&w.bytes);
        assert_eq!(
            slot.unwrap_signed_pdf(version(0), Some(&key())).err(),
            Some(PayloadMismatch)
        );
    }

    #[test]
    fn recomputing_outer_digest_does_not_authorize_corrupt_or_truncated_frames() {
        for truncate in [false, true] {
            let mut slot = sealed(0);
            let w = slot.0.as_mut().unwrap();
            if truncate {
                w.bytes.pop();
            } else {
                *w.bytes.last_mut().unwrap() ^= 1;
            }
            assert_eq!(slot.stored(&version(0)).err(), Some(InvalidEnvelope));
            let w = slot.0.as_mut().unwrap();
            w.metadata.envelope_sha256 = sha256(&w.bytes);
            assert_eq!(
                slot.unwrap_signed_pdf(version(0), Some(&key())).err(),
                Some(InvalidEnvelope)
            );
            assert_eq!(
                slot.wrap_signed_pdf(version(0), PDF, KEY_ID, Some(&key())),
                Err(InvalidEnvelope)
            );
            assert_eq!(slot.delete(version(0), Some(&key())), Err(InvalidEnvelope));
        }
    }

    #[test]
    fn stored_digests_and_key_id_cannot_be_substituted() {
        let mut slot = sealed(0);
        slot.0.as_mut().unwrap().metadata.envelope_sha256 = sha256(PDF);
        assert_eq!(
            slot.unwrap_signed_pdf(version(0), Some(&key())).err(),
            Some(InvalidEnvelope)
        );

        let mut slot = sealed(0);
        slot.0.as_mut().unwrap().metadata.payload_sha256 = sha256(b"other");
        assert_eq!(
            slot.unwrap_signed_pdf(version(0), Some(&key())).err(),
            Some(PayloadMismatch)
        );

        let mut slot = sealed(0);
        slot.0.as_mut().unwrap().metadata.key_id = "other".into();
        let renamed = PdfEnvelopeKey::load(11, "other", &MATERIAL, sha256(&MATERIAL).0).unwrap();
        assert_eq!(
            slot.unwrap_signed_pdf(version(0), Some(&renamed)).err(),
            Some(InvalidEnvelope)
        );
    }

    #[test]
    fn protection_lineage_is_authenticated_independently_of_current_state() {
        for bit in [1, 2, 4] {
            let mut slot = sealed(bit);
            let w = slot.0.as_mut().unwrap();
            assert_eq!(w.metadata.protection_at_wrap, version(bit).protection);
            w.metadata.protection_at_wrap = version(0).protection;
            assert_eq!(
                slot.unwrap_signed_pdf(version(0), Some(&key())).err(),
                Some(InvalidEnvelope)
            );
        }
    }

    #[test]
    fn every_v023_protection_combination_blocks_delete_and_replacement() {
        for initial in [0, 7] {
            let mut slot = sealed(initial);
            let original = slot.stored(&version(initial)).unwrap().1.to_vec();
            for live in 1..=7 {
                assert_eq!(slot.delete(version(live), Some(&key())), Err(Protected));
                assert_eq!(
                    slot.wrap_signed_pdf(version(live), PDF, KEY_ID, Some(&key())),
                    Err(Protected)
                );
                let (meta, bytes) = slot.stored(&version(live)).unwrap();
                assert_eq!(bytes, original.as_slice());
                assert_eq!(meta.protection_at_wrap, version(initial).protection);
                assert_eq!(
                    slot.unwrap_signed_pdf(version(live), Some(&key()))
                        .unwrap()
                        .as_ref(),
                    PDF
                );
            }
            // Only a fresh all-clear allows replacement and removal.
            slot.wrap_signed_pdf(version(0), PDF, KEY_ID, Some(&key()))
                .unwrap();
            assert_ne!(slot.stored(&version(0)).unwrap().1, original.as_slice());
            slot.delete(version(0), Some(&key())).unwrap();
            assert!(slot.stored(&version(0)).is_err());
        }
    }
}

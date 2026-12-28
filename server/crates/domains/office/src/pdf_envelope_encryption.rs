//! Outer encryption of an already signed PDF (#1532). The host verifies the
//! signature upstream and supplies fresh, scoped Drive evidence for each call.
//! No PDF rewriting, export approval, database access or durable mutation.
#![forbid(unsafe_code)]

use setjoin_authz::{
    pdf_envelope_key::{PdfEnvelopeKey, SignedPdf, MAX_ENVELOPE_PAYLOAD_BYTES},
    principals::UserPrincipal,
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, NodeId, SpaceId, VersionId};
use setjoin_mime::pdf::{inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome};
use sha2::{Digest as _, Sha256};

const MAGIC_VERSION: &[u8; 8] = b"SJOFPDF\x01";
const PREFIX_LEN: usize = MAGIC_VERSION.len() + 4 * 8 + 1;
const READ_ONLY_ADMISSION: u8 = 1;
const SIGNATURE_PRESERVED: u8 = 2;
const DELETE_PROTECTED_VERSION: u8 = 4;
const LEGAL_HOLD: u8 = 8;
const WORM: u8 = 16;

/// All failures, including failed authentication, withhold the complete result.
#[derive(Debug, PartialEq, Eq)]
pub struct Denied;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub space_id: SpaceId,
    pub object_id: NodeId,
    pub version_id: VersionId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Protection {
    pub delete_protected_version: bool,
    pub legal_hold: bool,
    pub worm: bool,
}

impl Protection {
    fn effective(self) -> bool {
        self.delete_protected_version || self.legal_hold || self.worm
    }

    fn flags(self) -> u8 {
        READ_ONLY_ADMISSION
            | SIGNATURE_PRESERVED
            | (u8::from(self.delete_protected_version) * DELETE_PROTECTED_VERSION)
            | (u8::from(self.legal_hold) * LEGAL_HOLD)
            | (u8::from(self.worm) * WORM)
    }

    fn from_flags(flags: u8) -> Result<Self, Denied> {
        let protection = Self {
            delete_protected_version: flags & DELETE_PROTECTED_VERSION != 0,
            legal_hold: flags & LEGAL_HOLD != 0,
            worm: flags & WORM != 0,
        };
        // Reject missing mandatory bits and unknown extensions even with valid tags.
        if protection.flags() != flags {
            return Err(Denied);
        }
        Ok(protection)
    }
}

/// A trusted, live metadata and download grant for one signed version. The host
/// verifies the owner tenant, manifest, V023 history and strong references.
/// Supply None for unknown protection, pending WORM evidence or missing grants.
/// Never populate these fields from request parameters or envelope metadata.
#[derive(Clone, Copy)]
pub struct Grant {
    pub actor: ActorId,
    pub generation: Generation,
    pub expires_at_secs: u64,
    pub scope: Scope,
    pub signed_payload_sha256: Digest,
    pub payload_len: u64,
    pub protection: Option<Protection>,
    pub modify_content: bool,
    pub delete: bool,
}

#[derive(Clone, Copy)]
struct Caller {
    actor: ActorId,
    generation: Generation,
    tenant_id: Option<i64>,
    guest: bool,
}

/// Consumed by one operation. Only a sealed principal can bind a live grant.
pub struct AuthorizedVersion {
    scope: Scope,
    signed_payload_sha256: Digest,
    payload_len: u64,
    protection: Protection,
    can_wrap: bool,
    can_delete: bool,
}

impl AuthorizedVersion {
    pub fn authorize(
        user: &UserPrincipal,
        requested: Scope,
        grant: Option<Grant>,
        now_secs: u64,
    ) -> Result<Self, Denied> {
        Self::bind(
            Caller {
                actor: user.user(),
                generation: user.generation(),
                tenant_id: user.domain_id(),
                guest: user.is_guest(),
            },
            requested,
            grant,
            now_secs,
        )
    }

    fn bind(
        caller: Caller,
        requested: Scope,
        grant: Option<Grant>,
        now_secs: u64,
    ) -> Result<Self, Denied> {
        let grant = grant.ok_or(Denied)?;
        if requested.tenant_id <= 0
            || caller.tenant_id != Some(requested.tenant_id)
            || requested != grant.scope
            || caller.actor != grant.actor
            || caller.generation.0 == 0
            || caller.generation != grant.generation
            || now_secs >= grant.expires_at_secs
            || !(1..=MAX_ENVELOPE_PAYLOAD_BYTES as u64).contains(&grant.payload_len)
        {
            return Err(Denied);
        }
        Ok(Self {
            scope: requested,
            signed_payload_sha256: grant.signed_payload_sha256,
            payload_len: grant.payload_len,
            protection: grant.protection.ok_or(Denied)?,
            can_wrap: !caller.guest && grant.modify_content,
            can_delete: !caller.guest && grant.delete,
        })
    }

    fn check_payload(&self, bytes: &[u8]) -> Result<(), Denied> {
        if bytes.len() as u64 != self.payload_len
            || Digest(Sha256::digest(bytes).into()) != self.signed_payload_sha256
        {
            return Err(Denied);
        }
        // ARCH-048 downgrades even SafeEditable to ReadOnly for signed PDFs.
        match inspect_pdf_package(bytes, PdfAdmissionLimits::default()).outcome {
            PdfAdmissionOutcome::Rejected(_) => Err(Denied),
            PdfAdmissionOutcome::ReadOnly(_) | PdfAdmissionOutcome::SafeEditable => Ok(()),
        }
    }
}

impl Scope {
    // V1 prefix: magic/version, four big-endian i64 IDs and one flags byte.
    // SJPDFENV immediately follows with digest, length, both nonces, wrapped
    // DEK and key ID. Leave that entire frame to the shared AES-256-GCM codec.
    fn prefix(self, protection: Protection) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(PREFIX_LEN);
        bytes.extend_from_slice(MAGIC_VERSION);
        bytes.extend_from_slice(&self.tenant_id.to_be_bytes());
        bytes.extend_from_slice(&self.space_id.get().to_be_bytes());
        bytes.extend_from_slice(&self.object_id.get().to_be_bytes());
        bytes.extend_from_slice(&self.version_id.get().to_be_bytes());
        bytes.push(protection.flags());
        bytes
    }
}

// Both GCM layers bind this domain-separated document ID as associated data.
fn document_id(prefix: &[u8]) -> String {
    format!("office/pdf/v1/{:x}", Sha256::digest(prefix))
}

pub struct OpenedPdf {
    /// Zeroized on drop. Only the exact, authenticated original is exposed.
    pub pdf: SignedPdf,
    /// Historical evidence only. Recheck live protections for disposal.
    pub protection_at_wrap: Protection,
}

/// One create-only in-memory slot per signed version. Serialize access with
/// retention changes. Drive remains responsible for atomic durable enforcement.
#[derive(Default)]
pub struct EnvelopeSlot(Option<Vec<u8>>);

impl EnvelopeSlot {
    /// Stored bytes are untrusted until opened with an independent grant and key.
    pub fn from_storage(bytes: Vec<u8>) -> Self {
        Self(Some(bytes))
    }

    /// Only create a separate envelope. Never edit or re-encrypt an occupied slot.
    /// Choose the key and expected ID from tenant policy before reading the frame.
    pub fn wrap_signed_pdf(
        &mut self,
        version: AuthorizedVersion,
        key: &PdfEnvelopeKey,
        key_id: &str,
        signed_pdf: &[u8],
    ) -> Result<&[u8], Denied> {
        if self.0.is_some() || !version.can_wrap {
            return Err(Denied);
        }
        version.check_payload(signed_pdf)?;
        let mut prefix = version.scope.prefix(version.protection);
        let frame = key
            .seal(
                version.scope.tenant_id,
                key_id,
                document_id(&prefix),
                signed_pdf,
            )
            .map_err(|_| Denied)?;
        prefix.extend_from_slice(&frame);
        Ok(self.0.insert(prefix).as_slice())
    }

    pub fn unwrap_signed_pdf(
        &self,
        version: AuthorizedVersion,
        key: &PdfEnvelopeKey,
        key_id: &str,
    ) -> Result<OpenedPdf, Denied> {
        let bytes = self.0.as_deref().ok_or(Denied)?;
        let (prefix, frame) = bytes.split_at_checked(PREFIX_LEN).ok_or(Denied)?;
        let protection_at_wrap = Protection::from_flags(*prefix.last().ok_or(Denied)?)?;
        if prefix != version.scope.prefix(protection_at_wrap).as_slice() {
            return Err(Denied);
        }
        let pdf = key
            .open(version.scope.tenant_id, key_id, document_id(prefix), frame)
            .map_err(|_| Denied)?;
        // Check the original Drive evidence independently of the codec's
        // authenticated length and hash. All failures drop the zeroizing PDF.
        version.check_payload(pdf.as_ref())?;
        Ok(OpenedPdf {
            pdf,
            protection_at_wrap,
        })
    }

    /// Release only an authenticated envelope with a current clear V023 decision.
    pub fn delete(
        &mut self,
        version: AuthorizedVersion,
        key: &PdfEnvelopeKey,
        key_id: &str,
    ) -> Result<(), Denied> {
        if !version.can_delete || version.protection.effective() {
            return Err(Denied);
        }
        drop(self.unwrap_signed_pdf(version, key, key_id)?);
        self.0 = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PDF: &[u8] = b"%PDF-1.7\r\n%\xe2\xe3\xcf\xd3\r\n\
        1 0 obj\n<< /Type /Sig /ByteRange [0 70 82 19] /Contents <00fFAAbb> >>\n\
        endobj\r\n%%EOF\r\n\x00";
    const READ_ONLY: &[u8] = b"%PDF-2.0\n/Obj#53tm /Sig /Contents <0123>\n%%EOF\n";
    const KEY_ID: &str = "pdf-1";
    const CLEAR: Protection = Protection {
        delete_protected_version: false,
        legal_hold: false,
        worm: false,
    };

    fn digest(bytes: &[u8]) -> Digest {
        Digest(Sha256::digest(bytes).into())
    }

    fn key_for(tenant: i64, id: &str, fixture: &[u8]) -> PdfEnvelopeKey {
        let material = digest(fixture).0;
        PdfEnvelopeKey::load(tenant, id, &material, digest(&material).0).unwrap()
    }

    fn key() -> PdfEnvelopeKey {
        key_for(7, KEY_ID, PDF)
    }

    fn grant(pdf: &[u8]) -> Grant {
        Grant {
            actor: ActorId::new(3).unwrap(),
            generation: Generation(5),
            expires_at_secs: 101,
            scope: Scope {
                tenant_id: 7,
                space_id: SpaceId::new(11).unwrap(),
                object_id: NodeId::new(13).unwrap(),
                version_id: VersionId::new(17).unwrap(),
            },
            signed_payload_sha256: digest(pdf),
            payload_len: pdf.len() as u64,
            protection: Some(CLEAR),
            modify_content: true,
            delete: true,
        }
    }

    fn caller(g: Grant) -> Caller {
        Caller {
            actor: g.actor,
            generation: g.generation,
            tenant_id: Some(g.scope.tenant_id),
            guest: false,
        }
    }

    fn access(g: Grant) -> AuthorizedVersion {
        AuthorizedVersion::bind(caller(g), g.scope, Some(g), 100).unwrap()
    }

    fn sealed(g: Grant, pdf: &[u8]) -> EnvelopeSlot {
        let mut slot = EnvelopeSlot::default();
        slot.wrap_signed_pdf(access(g), &key(), KEY_ID, pdf)
            .unwrap();
        slot
    }

    fn deny_open(slot: &EnvelopeSlot, g: Grant, key: &PdfEnvelopeKey, id: &str) {
        assert_eq!(
            slot.unwrap_signed_pdf(access(g), key, id).err(),
            Some(Denied)
        );
    }

    #[test]
    fn exact_signed_bytes_digest_and_authenticated_header_survive_storage() {
        for pdf in [PDF, READ_ONLY] {
            let g = grant(pdf);
            let mut slot = EnvelopeSlot::default();
            let key = key();
            let bytes = slot.wrap_signed_pdf(access(g), &key, KEY_ID, pdf).unwrap();
            assert_eq!(&bytes[..8], b"SJOFPDF\x01");
            assert_eq!(&bytes[8..16], &7i64.to_be_bytes());
            assert_eq!(&bytes[16..24], &11i64.to_be_bytes());
            assert_eq!(&bytes[24..32], &13i64.to_be_bytes());
            assert_eq!(&bytes[32..40], &17i64.to_be_bytes());
            assert_eq!(bytes[40], READ_ONLY_ADMISSION | SIGNATURE_PRESERVED);
            let frame = &bytes[PREFIX_LEN..];
            assert_eq!(&frame[..9], b"SJPDFENV\x01");
            assert_eq!(&frame[11..43], &digest(pdf).0);
            assert_eq!(&frame[43..51], &(pdf.len() as u64).to_be_bytes());
            // Two 12-byte nonces and the 48-byte wrapped DEK precede the key ID.
            let body = 51 + 12 + 12 + 48 + KEY_ID.len();
            assert_eq!(&frame[123..body], KEY_ID.as_bytes());
            assert_eq!(frame.len(), body + pdf.len() + 16);
            assert!(!bytes.windows(pdf.len()).any(|part| part == pdf));

            let stored = EnvelopeSlot::from_storage(bytes.to_vec());
            let opened = stored.unwrap_signed_pdf(access(g), &key, KEY_ID).unwrap();
            assert_eq!(opened.pdf.as_ref(), pdf);
            assert_eq!(digest(opened.pdf.as_ref()), g.signed_payload_sha256);
            assert_eq!(opened.protection_at_wrap, CLEAR);
        }
    }

    #[test]
    fn every_byte_change_every_truncation_and_trailing_data_are_denied() {
        let g = grant(PDF);
        let key = key();
        let mut bytes = sealed(g, PDF).0.unwrap();
        for index in 0..bytes.len() {
            bytes[index] ^= 1;
            deny_open(&EnvelopeSlot::from_storage(bytes.clone()), g, &key, KEY_ID);
            bytes[index] ^= 1;
            let truncated = EnvelopeSlot::from_storage(bytes[..index].to_vec());
            deny_open(&truncated, g, &key, KEY_ID);
        }
        let mut extended = bytes.clone();
        extended.push(0);
        deny_open(&EnvelopeSlot::from_storage(extended), g, &key, KEY_ID);
        bytes.extend_from_within(..);
        deny_open(&EnvelopeSlot::from_storage(bytes), g, &key, KEY_ID);
    }

    #[test]
    fn valid_frame_with_wrong_aad_or_changed_policy_is_denied() {
        let g = grant(PDF);
        let key = key();
        let mut bytes = g.scope.prefix(CLEAR);
        let frame = key.seal(7, KEY_ID, "other-document".into(), PDF).unwrap();
        bytes.extend_from_slice(&frame);
        deny_open(&EnvelopeSlot::from_storage(bytes), g, &key, KEY_ID);

        // A different but well-formed retention snapshot must fail authentication.
        let stored = sealed(g, PDF).0.unwrap();
        for bit in [DELETE_PROTECTED_VERSION, LEGAL_HOLD, WORM] {
            let mut bytes = stored.clone();
            bytes[PREFIX_LEN - 1] ^= bit;
            deny_open(&EnvelopeSlot::from_storage(bytes), g, &key, KEY_ID);
        }

        // Even a writer with the right key cannot opt out of signed admission.
        for bit in [READ_ONLY_ADMISSION, SIGNATURE_PRESERVED, 128] {
            let mut bytes = g.scope.prefix(CLEAR);
            bytes[PREFIX_LEN - 1] ^= bit;
            let frame = key.seal(7, KEY_ID, document_id(&bytes), PDF).unwrap();
            bytes.extend_from_slice(&frame);
            deny_open(&EnvelopeSlot::from_storage(bytes), g, &key, KEY_ID);
        }
    }

    #[test]
    fn keys_must_match_material_tenant_id_and_active_policy() {
        let g = grant(PDF);
        let slot = sealed(g, PDF);
        let mut active = key();
        deny_open(&slot, g, &key_for(7, KEY_ID, READ_ONLY), KEY_ID);
        deny_open(&slot, g, &key_for(8, KEY_ID, PDF), KEY_ID);
        deny_open(&slot, g, &active, "pdf-2");
        deny_open(&slot, g, &key_for(7, "pdf-2", PDF), "pdf-2");
        active.revoke();
        deny_open(&slot, g, &active, KEY_ID);
        let mut empty = EnvelopeSlot::default();
        assert_eq!(
            empty.wrap_signed_pdf(access(g), &active, KEY_ID, PDF),
            Err(Denied)
        );
        assert!(empty.0.is_none());
    }

    #[test]
    fn deny_stale_or_unrelated_authority_and_unknown_retention() {
        let g = grant(PDF);
        let bind = |grant, now| AuthorizedVersion::bind(caller(g), g.scope, grant, now);
        assert_eq!(bind(None, 100).err(), Some(Denied));
        for invalid in [
            Grant {
                actor: ActorId::new(4).unwrap(),
                ..g
            },
            Grant {
                generation: Generation(6),
                ..g
            },
            Grant {
                scope: Scope {
                    object_id: NodeId::new(14).unwrap(),
                    ..g.scope
                },
                ..g
            },
            Grant {
                protection: None,
                ..g
            },
        ] {
            assert_eq!(bind(Some(invalid), 100).err(), Some(Denied));
        }
        for tenant_id in [None, Some(-1), Some(0), Some(8)] {
            let user = Caller {
                tenant_id,
                ..caller(g)
            };
            let result = AuthorizedVersion::bind(user, g.scope, Some(g), 100);
            assert_eq!(result.err(), Some(Denied));
        }
        assert_eq!(bind(Some(g), 101).err(), Some(Denied));
        for payload_len in [0, MAX_ENVELOPE_PAYLOAD_BYTES as u64 + 1, u64::MAX] {
            let result = bind(Some(Grant { payload_len, ..g }), 100);
            assert_eq!(result.err(), Some(Denied));
        }
        for payload_len in [1, MAX_ENVELOPE_PAYLOAD_BYTES as u64] {
            assert!(bind(Some(Grant { payload_len, ..g }), 100).is_ok());
        }
    }

    #[test]
    fn a_valid_grant_for_another_target_cannot_open_or_transplant_the_frame() {
        let g = grant(PDF);
        let slot = sealed(g, PDF);
        for scope in [
            Scope {
                tenant_id: 8,
                ..g.scope
            },
            Scope {
                space_id: SpaceId::new(12).unwrap(),
                ..g.scope
            },
            Scope {
                object_id: NodeId::new(14).unwrap(),
                ..g.scope
            },
            Scope {
                version_id: VersionId::new(18).unwrap(),
                ..g.scope
            },
        ] {
            let other = Grant { scope, ..g };
            let key = key_for(scope.tenant_id, KEY_ID, PDF);
            deny_open(&slot, other, &key, KEY_ID);
            let mut bytes = slot.0.clone().unwrap();
            bytes[..PREFIX_LEN].copy_from_slice(&scope.prefix(CLEAR));
            deny_open(&EnvelopeSlot::from_storage(bytes), other, &key, KEY_ID);
        }
    }

    #[test]
    fn require_independent_signed_digest_and_length_even_with_valid_tags() {
        let g = grant(PDF);
        let key = key();
        let mut slot = sealed(g, PDF);
        for wrong in [
            Grant {
                signed_payload_sha256: digest(READ_ONLY),
                ..g
            },
            Grant {
                payload_len: g.payload_len + 1,
                ..g
            },
        ] {
            deny_open(&slot, wrong, &key, KEY_ID);
            assert_eq!(slot.delete(access(wrong), &key, KEY_ID), Err(Denied));
            let mut empty = EnvelopeSlot::default();
            assert_eq!(
                empty.wrap_signed_pdf(access(wrong), &key, KEY_ID, PDF),
                Err(Denied)
            );
            assert!(empty.0.is_none());
        }
    }

    #[test]
    fn p01_rejection_blocks_wrap_and_authenticated_open() {
        let key = key();
        for invalid in [
            b"not a pdf".as_slice(),
            b"%PDF-1.7\n/Sig",
            b"%PDF-1.8\n%%EOF",
        ] {
            let g = grant(invalid);
            let mut slot = EnvelopeSlot::default();
            assert_eq!(
                slot.wrap_signed_pdf(access(g), &key, KEY_ID, invalid),
                Err(Denied)
            );
            let mut bytes = g.scope.prefix(CLEAR);
            let frame = key.seal(7, KEY_ID, document_id(&bytes), invalid).unwrap();
            bytes.extend_from_slice(&frame);
            deny_open(&EnvelopeSlot::from_storage(bytes), g, &key, KEY_ID);
        }
    }

    #[test]
    fn read_grants_and_guests_cannot_wrap_or_delete() {
        let key = key();
        let g = grant(PDF);
        let mut slot = sealed(g, PDF);
        for guest in [false, true] {
            let read = Grant {
                modify_content: guest,
                delete: guest,
                ..g
            };
            let user = Caller { guest, ..caller(g) };
            let reader = || AuthorizedVersion::bind(user, g.scope, Some(read), 100).unwrap();
            let mut empty = EnvelopeSlot::default();
            assert_eq!(
                empty.wrap_signed_pdf(reader(), &key, KEY_ID, PDF),
                Err(Denied)
            );
            assert_eq!(slot.delete(reader(), &key, KEY_ID), Err(Denied));
            let opened = slot.unwrap_signed_pdf(reader(), &key, KEY_ID).unwrap();
            assert_eq!(opened.pdf.as_ref(), PDF);
        }
    }

    #[test]
    fn signed_slots_are_create_only_and_every_live_protection_blocks_deletion() {
        let key = key();
        let g = grant(READ_ONLY);
        for flags in 0..8 {
            let protection = Protection {
                delete_protected_version: flags & 1 != 0,
                legal_hold: flags & 2 != 0,
                worm: flags & 4 != 0,
            };
            let live = Grant {
                protection: Some(protection),
                ..g
            };
            let mut slot = sealed(live, READ_ONLY);
            let original = slot.0.clone();
            assert_eq!(
                slot.wrap_signed_pdf(access(live), &key, KEY_ID, READ_ONLY),
                Err(Denied)
            );
            assert_eq!(
                slot.wrap_signed_pdf(access(grant(PDF)), &key, KEY_ID, PDF),
                Err(Denied)
            );
            if flags != 0 {
                assert_eq!(slot.delete(access(live), &key, KEY_ID), Err(Denied));
                let mut newly_held = sealed(g, READ_ONLY);
                assert_eq!(newly_held.delete(access(live), &key, KEY_ID), Err(Denied));
            }
            assert_eq!(slot.0, original);
            let opened = slot.unwrap_signed_pdf(access(g), &key, KEY_ID).unwrap();
            assert_eq!(opened.protection_at_wrap, protection);
            assert_eq!(opened.pdf.as_ref(), READ_ONLY);
            // A confirmed release changes live policy only, never stored evidence.
            slot.delete(access(g), &key, KEY_ID).unwrap();
            deny_open(&slot, g, &key, KEY_ID);
        }
    }

    #[test]
    fn deletion_authenticates_the_existing_copy_before_release() {
        let g = grant(PDF);
        let mut bytes = sealed(g, PDF).0.unwrap();
        *bytes.last_mut().unwrap() ^= 1;
        let mut slot = EnvelopeSlot::from_storage(bytes.clone());
        assert_eq!(slot.delete(access(g), &key(), KEY_ID), Err(Denied));
        assert_eq!(slot.0, Some(bytes));
    }
}

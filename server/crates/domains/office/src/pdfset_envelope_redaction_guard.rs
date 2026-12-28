//! In-memory PdfSet checks for an immutable signed version or a separate burned copy.
//! The host verifies signatures and supplies fresh grants and complete server audit
//! evidence. Neither path authorizes overwriting the original or committing a save.

use crate::pdf_envelope_encryption::Scope as DriveScope;
use crate::pdf_wasm_viewport::CopyAudit;
use setjoin_authz::{
    pdf_envelope_key::{PdfEnvelopeKey, SignedPdf},
    principals::{MailboxPrincipal, UserPrincipal},
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use setjoin_mime::pdf::{inspect_pdf_package, PdfAdmissionLimits, PdfAdmissionOutcome};
use sha2::{Digest as _, Sha256};

const MAX_TARGETS: usize = 4096;
const MAX_PROBE_BYTES: usize = 4096;
const ENDSTREAM: &[u8] = b"endstream";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    InvalidEnvelope,
    UnverifiedCopy,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub drive: DriveScope,
    pub mailbox_id: MailboxId,
    pub company_id: i64,
}

impl Scope {
    // The tenant is authenticated separately by the shared AES-GCM codec.
    // Bind stable ownership, never the current reader or a transient grant.
    fn document_id(self) -> String {
        format!(
            "pdfset/scoped/v1/{}/{}/{}/{}/{}",
            self.mailbox_id.get(),
            self.company_id,
            self.drive.space_id.get(),
            self.drive.object_id.get(),
            self.drive.version_id.get(),
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub scope: Scope,
    pub actor: ActorId,
    pub user_generation: Generation,
    pub mailbox_generation: Generation,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Signature {
    VerifiedSigned,
    Unsigned,
}

/// Trusted live PDF download grant, including company membership and the signature
/// decision for this exact digest. Supply None for unknown, revoked or incomplete grants.
#[derive(Clone, Copy)]
pub struct Grant {
    pub binding: Binding,
    pub expires_at_secs: u64,
    pub source_sha256: Digest,
    pub signature: Signature,
    pub can_wrap: bool,
    pub can_create_copy: bool,
}

/// Consume immediately for one operation. Serialize grant and key revocation with use.
pub struct Access(Grant);

impl Access {
    pub fn authorize(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        requested: Scope,
        live: Option<Grant>,
        now_secs: u64,
    ) -> Result<Self, Error> {
        if user.is_guest()
            || user.domain_id() != Some(requested.drive.tenant_id)
            || user.user() != mailbox.actor()
            || requested.mailbox_id != mailbox.mailbox()
        {
            return Err(Error::Denied);
        }
        let caller = Binding {
            scope: requested,
            actor: user.user(),
            user_generation: user.generation(),
            mailbox_generation: mailbox.generation(),
        };
        Self::bind(caller, live, now_secs)
    }

    fn bind(caller: Binding, live: Option<Grant>, now_secs: u64) -> Result<Self, Error> {
        let grant = live.ok_or(Error::Denied)?;
        if caller != grant.binding
            || caller.scope.drive.tenant_id <= 0
            || caller.scope.company_id <= 0
            || caller.user_generation.0 == 0
            || caller.mailbox_generation.0 == 0
            || now_secs >= grant.expires_at_secs
        {
            return Err(Error::Denied);
        }
        Ok(Self(grant))
    }

    fn check_signed(&self, pdf: &[u8]) -> Result<(), Error> {
        if matches!(admit(pdf), PdfAdmissionOutcome::Rejected(_))
            || sha256(pdf) != self.0.source_sha256
        {
            return Err(Error::InvalidEnvelope);
        }
        Ok(())
    }

    /// Pass every byte, including any incremental signatures and trailing bytes,
    /// unchanged to the tenant key. The codec generates fresh keys and nonces.
    pub fn wrap_signed_pdf(
        self,
        key: &PdfEnvelopeKey,
        key_id: &str,
        pdf: &[u8],
    ) -> Result<Vec<u8>, Error> {
        if !self.0.can_wrap || self.0.signature != Signature::VerifiedSigned {
            return Err(Error::Denied);
        }
        self.check_signed(pdf)?;
        let scope = self.0.binding.scope;
        key.seal(scope.drive.tenant_id, key_id, scope.document_id(), pdf)
            .map_err(|_| Error::InvalidEnvelope)
    }

    /// Select the key and expected ID from live policy independently of the frame.
    pub fn open_signed_pdf(
        self,
        key: &PdfEnvelopeKey,
        key_id: &str,
        frame: &[u8],
    ) -> Result<SignedPdf, Error> {
        if self.0.signature != Signature::VerifiedSigned {
            return Err(Error::Denied);
        }
        let scope = self.0.binding.scope;
        let pdf = key
            .open(scope.drive.tenant_id, key_id, scope.document_id(), frame)
            .map_err(|_| Error::InvalidEnvelope)?;
        self.check_signed(pdf.as_ref())?;
        Ok(pdf)
    }

    /// Only return the exact immutable bytes checked here. Supply None for a failed,
    /// missing or inconclusive audit, including incomplete object or text extraction.
    pub fn verify_redacted_copy<'a>(
        self,
        source: &[u8],
        targets: &[Target<'_>],
        copy: &'a [u8],
        audit: Option<&StructuralAudit<'_>>,
    ) -> Result<&'a [u8], Error> {
        if !self.0.can_create_copy || self.0.signature != Signature::Unsigned {
            return Err(Error::Denied);
        }
        let audit = audit.ok_or(Error::UnverifiedCopy)?;
        if audit.binding != self.0.binding || audit.source_sha256 != self.0.source_sha256 {
            return Err(Error::Denied);
        }
        let report = &audit.report;
        if !report.true_burn
            || report.audit.faux_redaction_count != 0
            || report.recoverable_text_count != 0
            || audit.revision_count != 1
            || report.copy_sha256 == audit.source_sha256
            || !editable(source)
            || !editable(copy)
            || copy.starts_with(source)
            || sha256(source) != audit.source_sha256
            || sha256(copy) != report.copy_sha256
        {
            return Err(Error::UnverifiedCopy);
        }
        audit.check_removal(targets, copy)?;
        Ok(copy)
    }
}

/// The trusted planner supplies 1–4096 targets in strictly increasing order of
/// source object number. Each content probe must contain 1–4096 bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Target<'a> {
    pub object: u32,
    pub probe: &'a [u8],
}

/// Complete server observations of the reopened, unsigned output. Decoded objects
/// include unreachable objects, annotations, metadata and decompressed streams.
/// Empty extraction results are explicit. A count-only audit cannot supply this.
pub struct StructuralAudit<'a> {
    pub binding: Binding,
    pub source_sha256: Digest,
    pub report: CopyAudit,
    pub revision_count: u32,
    pub burned: &'a [Target<'a>],
    pub extracted_text: &'a str,
    pub decoded_objects: &'a [u8],
}

impl StructuralAudit<'_> {
    fn check_removal(&self, targets: &[Target<'_>], copy: &[u8]) -> Result<(), Error> {
        if !(1..=MAX_TARGETS).contains(&targets.len()) || targets.len() != self.burned.len() {
            return Err(Error::UnverifiedCopy);
        }
        // Bound total scan and comparison work even for repetitive binary streams.
        let mut budget = 4 * PdfAdmissionLimits::default().max_bytes;
        let channels = [copy, self.extracted_text.as_bytes(), self.decoded_objects];
        let mut previous = 0;
        for (target, observed) in targets.iter().zip(self.burned) {
            if target.object <= previous
                || !(1..=MAX_PROBE_BYTES).contains(&target.probe.len())
                || target != observed
            {
                return Err(Error::UnverifiedCopy);
            }
            previous = target.object;
            for bytes in channels {
                budget = budget
                    .checked_sub(bytes.len())
                    .ok_or(Error::UnverifiedCopy)?;
                for part in bytes.windows(target.probe.len()) {
                    if part.first() != target.probe.first() {
                        continue;
                    }
                    budget = budget
                        .checked_sub(part.len())
                        .ok_or(Error::UnverifiedCopy)?;
                    if part == target.probe {
                        return Err(Error::UnverifiedCopy);
                    }
                }
            }
        }
        Ok(())
    }
}

fn sha256(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn admit(bytes: &[u8]) -> PdfAdmissionOutcome {
    inspect_pdf_package(bytes, PdfAdmissionLimits::default()).outcome
}

fn editable(bytes: &[u8]) -> bool {
    matches!(admit(bytes), PdfAdmissionOutcome::SafeEditable) && check_names(bytes).is_some()
}

fn check_names(bytes: &[u8]) -> Option<()> {
    // P01 allows a prefix. Its bytes cannot open a string in the document.
    let header = bytes.windows(5).position(|part| part == b"%PDF-")?;
    let (prefix, mut bytes) = bytes.split_at(header);
    check_opaque_names(prefix)?;
    while !bytes.is_empty() {
        let rest = scan_token(bytes)?;
        let token = &bytes[..bytes.len() - rest.len()];
        bytes = match token {
            b"stream" => scan_stream(rest)?,
            ENDSTREAM => return None,
            _ => rest,
        };
    }
    Some(())
}

fn check_opaque_names(bytes: &[u8]) -> Option<()> {
    (!bytes.split(|&b| b == b'/').skip(1).any(protected_name)).then_some(())
}

fn find_endstream(bytes: &[u8]) -> Option<usize> {
    bytes
        .windows(ENDSTREAM.len())
        .position(|part| part == ENDSTREAM)
}

// Isolate stream data so its parentheses cannot hide names in the trailer.
fn scan_stream(bytes: &[u8]) -> Option<&[u8]> {
    let data = bytes
        .strip_prefix(b"\r\n")
        .or_else(|| bytes.strip_prefix(b"\n"))?;
    let end = find_endstream(data)?;
    let mut payload = &data[..end];
    let rest = &data[end + ENDSTREAM.len()..];
    if rest.first().is_some_and(|&b| !delimiter(b)) {
        return None;
    }
    if payload.iter().any(|&b| !b.is_ascii() || b == 0) {
        check_opaque_names(payload)?;
    } else {
        while !payload.is_empty() {
            let next = scan_token(payload)?;
            // Splitting at the first marker must not hide it inside a comment.
            if next.is_empty() && payload.starts_with(b"%") {
                return None;
            }
            payload = next;
        }
    }
    Some(rest)
}

fn delimiter(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == 0 || b"()<>[]{}/%".contains(&byte)
}

// Return the remainder only when the token is unambiguous and unprotected.
fn scan_token(bytes: &[u8]) -> Option<&[u8]> {
    let (&byte, rest) = bytes.split_first()?;
    match byte {
        b'%' => {
            let end = rest.iter().position(|&b| matches!(b, b'\r' | b'\n'));
            let (comment, tail) = rest.split_at(end.unwrap_or(rest.len()));
            find_endstream(comment).is_none().then_some(tail)
        }
        b'(' => scan_literal(rest),
        b')' => None,
        b'<' if rest.starts_with(b"<") => Some(&rest[1..]),
        b'<' => {
            let end = rest.iter().position(|&b| b == b'>')?;
            rest[..end]
                .iter()
                .all(|&b| b.is_ascii_hexdigit() || b.is_ascii_whitespace() || b == 0)
                .then_some(&rest[end + 1..])
        }
        b'>' => rest.strip_prefix(b">"),
        b'/' if protected_name(rest) => None,
        _ if byte == b'/' || !delimiter(byte) => {
            let end = rest
                .iter()
                .position(|&b| delimiter(b))
                .unwrap_or(rest.len());
            Some(&rest[end..])
        }
        _ => Some(rest),
    }
}

fn scan_literal(bytes: &[u8]) -> Option<&[u8]> {
    let mut depth = 1usize;
    let mut escaped = false;
    for (index, &byte) in bytes.iter().enumerate() {
        match byte {
            // A possible stream boundary is ambiguous even after an escape.
            b'e' if bytes[index..].starts_with(ENDSTREAM) => return None,
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'(' => depth += 1,
            b')' if depth == 1 => return Some(&bytes[index + 1..]),
            b')' => depth -= 1,
            _ => {}
        }
    }
    None
}

// P01 does not classify signatures. Also refuse incremental references even
// when a purported full rewrite reports just one revision. Decode PDF #xx names.
fn protected_name(tail: &[u8]) -> bool {
    let mut raw = tail.iter().copied();
    let mut name = [0; 12];
    let mut len = 0;
    while let Some(byte) = raw.next() {
        if delimiter(byte) {
            break;
        }
        let decoded = if byte == b'#' {
            let mut digit = || char::from(raw.next()?).to_digit(16);
            let (Some(hi), Some(lo)) = (digit(), digit()) else {
                return true;
            };
            (hi * 16 + lo) as u8
        } else {
            byte
        };
        if decoded == 0 {
            return true;
        }
        if let Some(slot) = name.get_mut(len) {
            *slot = decoded;
        }
        len += 1;
    }
    len <= name.len()
        && matches!(
            &name[..len],
            b"Sig" | b"ByteRange" | b"DocTimeStamp" | b"DocMDP" | b"Prev"
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pdf_sidecar::PdfAuditResponse;
    use setjoin_contracts::ids::{NodeId, SpaceId, VersionId};

    const SIGNED: &[u8] = b"%PDF-1.7\r\n%\xe2\xe3\xcf\xd3\r\n\
        /Type /Sig /ByteRange [0 40 50 12] /Contents <00aB>\n%%EOF\r\n\
        /Prev 42 /Type /Sig /Contents <FF02>\n%%EOF\r\n\0";
    const SOURCE: &[u8] = b"%PDF-1.7\n1 0 obj (alpha) endobj\n3 0 obj (beta) endobj\n%%EOF";
    const COPY: &[u8] = b"%PDF-1.7\n2 0 obj (public) endobj\n%%EOF";
    const TARGETS: &[Target<'static>] = &[
        Target {
            object: 1,
            probe: b"alpha",
        },
        Target {
            object: 3,
            probe: b"beta",
        },
    ];
    const KEY_ID: &str = "unit";

    fn binding() -> Binding {
        Binding {
            scope: Scope {
                drive: DriveScope {
                    tenant_id: 1,
                    space_id: SpaceId::new(2).unwrap(),
                    object_id: NodeId::new(3).unwrap(),
                    version_id: VersionId::new(4).unwrap(),
                },
                mailbox_id: MailboxId::new(5).unwrap(),
                company_id: 6,
            },
            actor: ActorId::new(7).unwrap(),
            user_generation: Generation(8),
            mailbox_generation: Generation(9),
        }
    }

    fn grant() -> Grant {
        Grant {
            binding: binding(),
            expires_at_secs: 101,
            source_sha256: sha256(SOURCE),
            signature: Signature::Unsigned,
            can_wrap: false,
            can_create_copy: true,
        }
    }

    fn signed() -> Grant {
        Grant {
            source_sha256: sha256(SIGNED),
            signature: Signature::VerifiedSigned,
            can_wrap: true,
            ..grant()
        }
    }

    fn access(g: Grant) -> Access {
        Access::bind(g.binding, Some(g), 100).unwrap()
    }

    fn key() -> PdfEnvelopeKey {
        let fixture = sha256(SIGNED).0;
        PdfEnvelopeKey::load(1, KEY_ID, &fixture, sha256(&fixture).0).unwrap()
    }

    fn audit<'a>() -> StructuralAudit<'a> {
        StructuralAudit {
            binding: binding(),
            source_sha256: sha256(SOURCE),
            report: CopyAudit {
                copy_sha256: sha256(COPY),
                true_burn: true,
                audit: PdfAuditResponse {
                    faux_redaction_count: 0,
                },
                recoverable_text_count: 0,
            },
            revision_count: 1,
            burned: TARGETS,
            extracted_text: "public",
            decoded_objects: b"2 0 obj (public) endobj",
        }
    }

    fn verify(a: &StructuralAudit<'_>) -> Result<&'static [u8], Error> {
        access(grant()).verify_redacted_copy(SOURCE, TARGETS, COPY, Some(a))
    }

    const FOREIGN_SCOPE: [fn(&mut Binding); 6] = [
        |b| b.scope.drive.tenant_id += 1,
        |b| b.scope.drive.space_id = SpaceId::new(20).unwrap(),
        |b| b.scope.drive.object_id = NodeId::new(30).unwrap(),
        |b| b.scope.drive.version_id = VersionId::new(40).unwrap(),
        |b| b.scope.mailbox_id = MailboxId::new(50).unwrap(),
        |b| b.scope.company_id += 1,
    ];

    #[test]
    fn foreign_and_stale_evidence_gives_the_same_opaque_denial() {
        let stale: [fn(&mut Binding); 3] = [
            |b| b.actor = ActorId::new(70).unwrap(),
            |b| b.user_generation.0 += 1,
            |b| b.mailbox_generation.0 += 1,
        ];
        for change in FOREIGN_SCOPE.into_iter().chain(stale) {
            let mut g = grant();
            change(&mut g.binding);
            assert_eq!(
                Access::bind(binding(), Some(g), 100).err(),
                Some(Error::Denied)
            );
            let mut a = audit();
            change(&mut a.binding);
            assert_eq!(verify(&a), Err(Error::Denied));
        }
    }

    #[test]
    fn revocation_expiry_and_invalid_matching_authorities_fail_closed() {
        assert_eq!(
            Access::bind(binding(), None, 100).err(),
            Some(Error::Denied)
        );
        for now in [101, u64::MAX] {
            assert_eq!(
                Access::bind(binding(), Some(grant()), now).err(),
                Some(Error::Denied)
            );
        }
        let invalid: [fn(&mut Binding); 4] = [
            |b| b.scope.drive.tenant_id = 0,
            |b| b.scope.company_id = -1,
            |b| b.user_generation = Generation(0),
            |b| b.mailbox_generation = Generation(0),
        ];
        for change in invalid {
            let mut g = grant();
            change(&mut g.binding);
            assert_eq!(
                Access::bind(g.binding, Some(g), 100).err(),
                Some(Error::Denied)
            );
        }
    }

    #[test]
    fn exact_signed_payload_survives_outer_encryption_and_read_only_access() {
        let key = key();
        for pdf in [SIGNED, b"%PDF-2.0\n/Obj#53tm /Sig\n%%EOF"] {
            let mut g = signed();
            g.source_sha256 = sha256(pdf);
            let frame = access(g).wrap_signed_pdf(&key, KEY_ID, pdf).unwrap();
            assert!(!frame.windows(pdf.len()).any(|part| part == pdf));
            g.can_wrap = false;
            assert_eq!(
                access(g).wrap_signed_pdf(&key, KEY_ID, pdf),
                Err(Error::Denied)
            );
            let opened = access(g).open_signed_pdf(&key, KEY_ID, &frame).unwrap();
            assert_eq!(opened.as_ref(), pdf);
        }
    }

    #[test]
    fn authentic_frame_cannot_move_even_between_independently_authorized_scopes() {
        let key = key();
        let frame = access(signed())
            .wrap_signed_pdf(&key, KEY_ID, SIGNED)
            .unwrap();
        for change in FOREIGN_SCOPE {
            let mut g = signed();
            change(&mut g.binding);
            assert_eq!(
                access(g).open_signed_pdf(&key, KEY_ID, &frame).err(),
                Some(Error::InvalidEnvelope)
            );
        }
    }

    #[test]
    fn tampered_frames_revoked_keys_and_wrong_pins_release_nothing() {
        let mut key = key();
        let frame = access(signed())
            .wrap_signed_pdf(&key, KEY_ID, SIGNED)
            .unwrap();
        let mut changed = frame.clone();
        *changed.last_mut().unwrap() ^= 1;
        let mut extended = frame.clone();
        extended.push(0);
        for bad in [&changed[..], &extended, &frame[..frame.len() - 1], &[]] {
            assert_eq!(
                access(signed()).open_signed_pdf(&key, KEY_ID, bad).err(),
                Some(Error::InvalidEnvelope)
            );
        }
        let mut wrong = signed();
        wrong.source_sha256 = sha256(SOURCE);
        assert_eq!(
            access(wrong).open_signed_pdf(&key, KEY_ID, &frame).err(),
            Some(Error::InvalidEnvelope)
        );
        assert_eq!(
            access(signed())
                .open_signed_pdf(&key, "other", &frame)
                .err(),
            Some(Error::InvalidEnvelope)
        );
        key.revoke();
        assert_eq!(
            access(signed()).open_signed_pdf(&key, KEY_ID, &frame).err(),
            Some(Error::InvalidEnvelope)
        );
        assert_eq!(
            access(signed()).wrap_signed_pdf(&key, KEY_ID, SIGNED),
            Err(Error::InvalidEnvelope)
        );
    }

    #[test]
    fn wrapping_requires_verified_signature_exact_digest_and_admission() {
        let key = key();
        let mut g = signed();
        g.signature = Signature::Unsigned;
        assert_eq!(
            access(g).wrap_signed_pdf(&key, KEY_ID, SIGNED),
            Err(Error::Denied)
        );
        assert_eq!(
            access(g).open_signed_pdf(&key, KEY_ID, &[]).err(),
            Some(Error::Denied)
        );
        assert_eq!(
            access(signed()).wrap_signed_pdf(&key, KEY_ID, &SIGNED[..SIGNED.len() - 1]),
            Err(Error::InvalidEnvelope)
        );
        g = signed();
        g.source_sha256 = sha256(b"%PDF-1.7");
        assert_eq!(
            access(g).wrap_signed_pdf(&key, KEY_ID, b"%PDF-1.7"),
            Err(Error::InvalidEnvelope)
        );
    }

    #[test]
    fn only_the_exact_burned_copy_passes() {
        assert_eq!(verify(&audit()), Ok(COPY));
        let invalid = Err(Error::UnverifiedCopy);
        assert_eq!(
            access(grant()).verify_redacted_copy(SOURCE, TARGETS, COPY, None),
            invalid
        );
        let a = audit();
        assert_eq!(
            access(grant()).verify_redacted_copy(COPY, TARGETS, COPY, Some(&a)),
            invalid
        );
        let changed = b"%PDF-1.7\nanother\n%%EOF";
        assert_eq!(
            access(grant()).verify_redacted_copy(SOURCE, TARGETS, changed, Some(&a)),
            invalid
        );
        let mut a = audit();
        a.source_sha256 = sha256(changed);
        assert_eq!(verify(&a), Err(Error::Denied));
    }

    #[test]
    fn no_edit_permission_or_signed_source_denies_copy() {
        let mut g = grant();
        g.can_create_copy = false;
        for denied in [g, signed()] {
            assert_eq!(
                access(denied).verify_redacted_copy(SOURCE, TARGETS, COPY, Some(&audit())),
                Err(Error::Denied)
            );
        }
    }

    #[test]
    fn audited_rewrite_preserves_url_fragments_in_literal_strings() {
        let source = b"%PDF-1.7\n1 0 obj (alpha) endobj\n3 0 obj (beta) endobj\n\
            4 0 obj <</URI(https://example.org/#section)>> endobj\n%%EOF";
        let copy = b"%PDF-1.7\n4 0 obj <</URI(https://example.org/#section)>> endobj\n%%EOF";
        let mut g = grant();
        g.source_sha256 = sha256(source);
        let mut a = audit();
        a.source_sha256 = g.source_sha256;
        a.report.copy_sha256 = sha256(copy);
        a.extracted_text = "https://example.org/#section";
        a.decoded_objects = b"4 0 obj <</URI(https://example.org/#section)>> endobj";
        assert_eq!(
            access(g).verify_redacted_copy(source, TARGETS, copy, Some(&a)),
            Ok(copy.as_slice())
        );
    }

    #[test]
    fn literal_delimiters_respect_nesting_escapes_and_comments() {
        assert!(editable(
            b"%PDF-1.7\n% (\r<</Title(a (b) \\) /Sig \\( /#zz \\\\)/Other<ab12>>>\n%%EOF"
        ));
        assert!(editable(
            b"%PDF-1.7\nstream\nBT (https://example.org/#section) Tj ET\nendstream\n%%EOF"
        ));
        assert!(editable(b"%PDF-1.7\nstream\n\xff(\nendstream\n%%EOF"));
        assert!(editable(b"%PDF-1.7\nstream\n% comment\nendstream\n%%EOF"));
    }

    #[test]
    fn rejected_read_only_signed_and_incremental_bytes_block_both_sides() {
        let cases: &[&[u8]] = &[
            b"",
            b"%PDF-1.7\nmissing trailer",
            b"%PDF-1.7\n/Encrypt\n%%EOF",
            b"%PDF-1.7\n/Obj#53tm\n%%EOF",
            b"%PDF-1.7\n/Byte#52ange[0 1]\n%%EOF",
            b"%PDF-1.7\n/Type/S#69g\n%%EOF",
            b"%PDF-1.7\n/Pr#65v 42\n%%EOF",
            b"(%PDF-1.7\n/Type/Sig\n% )\n%%EOF",
            b"%PDF-1.7\n<</Title(ok)/Type/S#69g>>\n%%EOF",
            b"%PDF-1.7\n% (\r\n/DocMDP (text)\n%%EOF",
            b"%PDF-1.7\n(escaped \\\\)/DocTimeStamp\n%%EOF",
            b"%PDF-1.7\nstream\n\xff(\nendstream\n/Prev 42\n%%EOF",
            b"%PDF-1.7\nstream\n\xff/Sig\nendstream\n%%EOF",
            b"%PDF-1.7\nstream\n(unclosed\nendstream\n%%EOF",
            b"%PDF-1.7\nstream\n\xff\nendstream\n(\nendstream\n/Prev 42\n)\n%%EOF",
            b"%PDF-1.7\nstream\n\xff\nendstream\n% data endstream /Sig\n%%EOF",
            b"%PDF-1.7\nstream\n\xff\nendstream\n(data endstream /Prev 42)\n%%EOF",
            b"%PDF-1.7\nstream\n% data endstream\n%%EOF",
            b"%PDF-1.7\n<</Key/#section>>\n%%EOF",
            b"%PDF-1.7\n/LongerThanTwelve#zz\n%%EOF",
            b"%PDF-1.7\n/Name#00\n%%EOF",
            b"%PDF-1.7\n(unclosed \\)\n%%EOF",
            b"%PDF-1.7\n(extra))\n%%EOF",
            b"%PDF-1.7\n<(/Sig)>\n%%EOF",
        ];
        for &bytes in cases {
            let mut a = audit();
            a.report.copy_sha256 = sha256(bytes);
            assert_eq!(
                access(grant()).verify_redacted_copy(SOURCE, TARGETS, bytes, Some(&a)),
                Err(Error::UnverifiedCopy)
            );
            let mut g = grant();
            g.source_sha256 = sha256(bytes);
            let mut a = audit();
            a.source_sha256 = g.source_sha256;
            assert_eq!(
                access(g).verify_redacted_copy(bytes, TARGETS, COPY, Some(&a)),
                Err(Error::UnverifiedCopy)
            );
        }
    }

    #[test]
    fn overlay_nonzero_findings_or_old_revisions_override_a_matching_hash() {
        let changes: [fn(&mut StructuralAudit<'_>); 5] = [
            |a| a.report.true_burn = false,
            |a| a.report.audit.faux_redaction_count = 1,
            |a| a.report.recoverable_text_count = u64::MAX,
            |a| a.revision_count = 0,
            |a| a.revision_count = 2,
        ];
        for change in changes {
            let mut a = audit();
            change(&mut a);
            assert_eq!(verify(&a), Err(Error::UnverifiedCopy));
        }
    }

    #[test]
    fn zero_counts_cannot_hide_recoverable_content_in_any_channel() {
        let mut a = audit();
        a.extracted_text = "public beta";
        assert_eq!(verify(&a), Err(Error::UnverifiedCopy));
        let mut a = audit();
        a.decoded_objects = b"\xff\0alpha\0";
        assert_eq!(verify(&a), Err(Error::UnverifiedCopy));
        for copy in [SOURCE, b"%PDF-1.7\n(covered beta) Tj 0 0 12 12 re f\n%%EOF"] {
            let mut a = audit();
            a.report.copy_sha256 = sha256(copy);
            assert_eq!(
                access(grant()).verify_redacted_copy(SOURCE, TARGETS, copy, Some(&a)),
                Err(Error::UnverifiedCopy)
            );
        }
    }

    #[test]
    fn every_requested_object_requires_one_matching_burn_and_nonempty_probe() {
        let mut a = audit();
        a.burned = &TARGETS[..1];
        assert_eq!(verify(&a), Err(Error::UnverifiedCopy));
        let mut other = [TARGETS[0], TARGETS[1]];
        other[0].probe = b"other";
        a.burned = &other;
        assert_eq!(verify(&a), Err(Error::UnverifiedCopy));
        let duplicate = [TARGETS[0], TARGETS[0]];
        let empty = [Target {
            object: 1,
            probe: b"",
        }];
        let oversized = [Target {
            object: 1,
            probe: &[0; MAX_PROBE_BYTES + 1],
        }];
        for targets in [&duplicate[..], &empty, &oversized, &[]] {
            let a = StructuralAudit {
                burned: targets,
                ..audit()
            };
            assert_eq!(
                access(grant()).verify_redacted_copy(SOURCE, targets, COPY, Some(&a)),
                Err(Error::UnverifiedCopy)
            );
        }
    }
}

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
use std::cell::OnceCell;
use std::collections::BTreeMap;

const MAX_TARGETS: usize = 4096;
const MAX_PROBE_BYTES: usize = 4096;
const MAX_LENGTHS: usize = 65_536;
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
    let (prefix, bytes) = bytes.split_at(header);
    for tail in prefix.split(|&b| b == b'/').skip(1) {
        if checked_name(tail)? == b"/Prev" {
            return None;
        }
    }

    let lengths = scan_objects(bytes, None)?;
    if !lengths.is_empty() {
        // Revisit only documents with indirect lengths. This catches conflicting
        // definitions before the first reference without indexing every object.
        scan_objects(bytes, Some(&lengths))?;
    }
    Some(())
}

fn scan_objects(
    mut bytes: &[u8],
    confirmed: Option<&BTreeMap<ObjectId, usize>>,
) -> Option<BTreeMap<ObjectId, usize>> {
    // Only standalone integers seen by this structural pass can confirm
    // lengths. A forward lookup supplies a tentative extent, never proof.
    let mut integers = BTreeMap::new();
    let forward = OnceCell::new();
    let mut pending = Vec::new();
    let mut length = Length::Missing;
    loop {
        let token = next_token(&mut bytes)?;
        match token {
            b"" => break,
            b"trailer" => {
                if next_token(&mut bytes)? != b"<<" {
                    return None;
                }
                scan_dictionary(&mut bytes, true, 0)?;
            }
            b"<<" => {
                length = scan_dictionary(&mut bytes, false, 0)?;
                continue;
            }
            b"stream" => {
                let size = match (length, confirmed) {
                    (Length::Direct(size), _) => size,
                    (Length::Indirect(id), Some(lengths)) => *lengths.get(&id)?,
                    (Length::Indirect(id), None) if pending.len() < MAX_LENGTHS => {
                        let size = *integers.get(&id).or_else(|| {
                            forward
                                .get_or_init(|| length_candidates(bytes))
                                .as_ref()?
                                .get(&id)
                        })?;
                        pending.push((id, size));
                        size
                    }
                    _ => return None,
                };
                scan_stream(&mut bytes, size)?;
            }
            b"[" => scan_value(&mut bytes, token, 0)?,
            // A stray /Prev has no dictionary context to establish its meaning.
            b"/Prev" | b"]" | b">>" | ENDSTREAM => return None,
            _ => {
                if let Some((id, size)) = object_definition(token, bytes) {
                    if let Some(lengths) = confirmed {
                        if lengths.get(&id).is_some_and(|&n| size != Some(n)) {
                            return None;
                        }
                    } else if let Some(size) = size {
                        if integers.len() >= MAX_LENGTHS || integers.insert(id, size).is_some() {
                            return None;
                        }
                    }
                }
            }
        }
        length = Length::Missing;
    }
    for (id, size) in &pending {
        if integers.get(id) != Some(size) {
            return None;
        }
    }
    Some(pending.into_iter().collect())
}

type ObjectId = (usize, usize);

enum Length {
    Missing,
    Direct(usize),
    Indirect(ObjectId),
}

fn integer(token: &[u8]) -> Option<usize> {
    std::str::from_utf8(token).ok()?.parse().ok()
}

fn object_definition(first: &[u8], mut rest: &[u8]) -> Option<(ObjectId, Option<usize>)> {
    let id = (integer(first)?, integer(next_token(&mut rest)?)?);
    if next_token(&mut rest)? != b"obj" {
        return None;
    }
    let size = match integer(next_token(&mut rest)?) {
        Some(n) if next_token(&mut rest)? == b"endobj" => Some(n),
        _ => None,
    };
    Some((id, size))
}

// Scan the remaining bytes at most once, even if thousands of streams share
// a forward reference. This deliberately does not interpret binary payloads
// as PDF syntax. A candidate in a string or stream cannot confirm itself.
fn length_candidates(bytes: &[u8]) -> Option<BTreeMap<ObjectId, usize>> {
    let mut candidates = BTreeMap::new();
    let mut words = [b"".as_slice(); 5];
    for line in bytes.split(|&b| matches!(b, b'\r' | b'\n')) {
        let content = line.split(|&b| b == b'%').next()?;
        for word in content.split(|&b| delimiter(b)).filter(|w| !w.is_empty()) {
            words.rotate_left(1);
            words[4] = word;
            let [object, generation, b"obj", size, b"endobj"] = words else {
                continue;
            };
            let (Some(object), Some(generation), Some(size)) =
                (integer(object), integer(generation), integer(size))
            else {
                continue;
            };
            if candidates.len() >= MAX_LENGTHS {
                return None;
            }
            candidates.insert((object, generation), size);
        }
    }
    Some(candidates)
}

// In a dictionary a second integer can only start the rest of an indirect
// reference. Leave the next key or closing delimiter for the caller.
fn dictionary_integer(bytes: &mut &[u8], number: usize) -> Option<Length> {
    let mut rest = *bytes;
    let Some(generation) = integer(next_token(&mut rest)?) else {
        return Some(Length::Direct(number));
    };
    if number == 0 || next_token(&mut rest)? != b"R" {
        return None;
    }
    *bytes = rest;
    Some(Length::Indirect((number, generation)))
}

// Keep keys local to their dictionary. /Prev is a revision offset only in a
// trailer or /Type /XRef dictionary, regardless of the order of those keys.
fn scan_dictionary(bytes: &mut &[u8], trailer: bool, depth: usize) -> Option<Length> {
    let mut length = Length::Missing;
    let mut xref = false;
    let mut prev = false;
    loop {
        let key = next_token(bytes)?;
        if key == b">>" {
            return (!(prev && (trailer || xref))).then_some(length);
        }
        if !key.starts_with(b"/") {
            return None;
        }
        let value = next_token(bytes)?;
        let number = if let Some(number) = integer(value) {
            dictionary_integer(bytes, number)?
        } else {
            scan_value(bytes, value, depth + 1)?;
            Length::Missing
        };
        match key {
            b"/Type" => xref |= value == b"/XRef",
            b"/Prev" => prev = true,
            b"/Length" => {
                if !matches!(length, Length::Missing) || matches!(number, Length::Missing) {
                    return None;
                }
                length = number;
            }
            _ => {}
        }
    }
}

fn scan_value(bytes: &mut &[u8], token: &[u8], depth: usize) -> Option<()> {
    if depth > 64 {
        return None;
    }
    match token {
        b"<<" => {
            scan_dictionary(bytes, false, depth)?;
        }
        b"[" => loop {
            let item = next_token(bytes)?;
            if item == b"]" {
                break;
            }
            scan_value(bytes, item, depth + 1)?;
        },
        b"" | b"]" | b">>" | b"trailer" | b"stream" | ENDSTREAM | b"obj" | b"endobj" => {
            return None;
        }
        _ => {}
    }
    Some(())
}

// Payloads (including XMP and compressed bytes) are opaque to the name
// scanner. Both raw and decoded bytes remain subject to the removal audit.
fn scan_stream(bytes: &mut &[u8], size: usize) -> Option<()> {
    let start = *bytes;
    let data = start
        .strip_prefix(b"\r\n")
        .or_else(|| start.strip_prefix(b"\n"))?;
    let (payload, tail) = data.split_at_checked(size)?;
    // The separator may already be included in /Length.
    let rest = tail
        .strip_prefix(b"\r\n")
        .or_else(|| tail.strip_prefix(b"\r"))
        .or_else(|| tail.strip_prefix(b"\n"))
        .unwrap_or(tail)
        .strip_prefix(ENDSTREAM)?;
    if rest.first().is_some_and(|&b| !delimiter(b)) {
        return None;
    }
    // Check a possible earlier closing line only after the declared extent
    // is valid. A multiline text literal can contain the entire line.
    if payload.split(|&b| matches!(b, b'\r' | b'\n')).any(|line| {
        let Some(start) = line.iter().position(|&b| !whitespace(b)) else {
            return false;
        };
        line[start..]
            .strip_prefix(ENDSTREAM)
            .is_some_and(|suffix| suffix.first().is_none_or(|&b| delimiter(b)))
    }) {
        let mut content = payload;
        while !content.is_empty() {
            let next = scan_token(content)?;
            if &content[..content.len() - next.len()] == ENDSTREAM {
                return None;
            }
            content = next;
        }
    }
    *bytes = rest;
    Some(())
}

fn whitespace(byte: u8) -> bool {
    byte.is_ascii_whitespace() || byte == 0
}

fn delimiter(byte: u8) -> bool {
    whitespace(byte) || b"()<>[]{}/%".contains(&byte)
}

// An empty token denotes EOF. Keep the bytes after "stream" intact.
fn next_token<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    while let Some(&byte) = bytes.first() {
        let start = *bytes;
        *bytes = scan_token(start)?;
        let token = &start[..start.len() - bytes.len()];
        // Outside a checked stream, never let a comment or string swallow
        // a possible second boundary, even after a literal escape.
        if matches!(byte, b'%' | b'(')
            && token.windows(ENDSTREAM.len()).any(|part| part == ENDSTREAM)
        {
            return None;
        }
        if byte == b'%' || whitespace(byte) {
            continue;
        }
        return match token.strip_prefix(b"/") {
            Some(name) => checked_name(name),
            None => Some(token),
        };
    }
    Some(b"")
}

fn scan_token(bytes: &[u8]) -> Option<&[u8]> {
    let (&byte, rest) = bytes.split_first()?;
    match byte {
        b'%' => {
            let end = rest.iter().position(|&b| matches!(b, b'\r' | b'\n'));
            Some(&rest[end.unwrap_or(rest.len())..])
        }
        b'(' => scan_literal(rest),
        b')' => None,
        b'<' if rest.starts_with(b"<") => Some(&rest[1..]),
        b'<' => {
            let end = rest.iter().position(|&b| b == b'>')?;
            rest[..end]
                .iter()
                .all(|&b| b.is_ascii_hexdigit() || whitespace(b))
                .then_some(&rest[end + 1..])
        }
        b'>' => rest.strip_prefix(b">"),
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

// P01 does not classify signatures. Reject those names everywhere in PDF
// syntax and normalize escaped dictionary names needed for structural checks.
fn checked_name(tail: &[u8]) -> Option<&'static [u8]> {
    let mut raw = tail.iter().copied();
    let mut name = [0; 12];
    let mut len = 0;
    while let Some(byte) = raw.next() {
        if delimiter(byte) {
            break;
        }
        let decoded = if byte == b'#' {
            let mut digit = || char::from(raw.next()?).to_digit(16);
            (digit()? * 16 + digit()?) as u8
        } else {
            byte
        };
        if decoded == 0 {
            return None;
        }
        if let Some(slot) = name.get_mut(len) {
            *slot = decoded;
        }
        len += 1;
    }
    match name.get(..len) {
        Some(b"Sig" | b"ByteRange" | b"DocTimeStamp" | b"DocMDP") => None,
        Some(b"Prev") => Some(b"/Prev"),
        Some(b"Type") => Some(b"/Type"),
        Some(b"XRef") => Some(b"/XRef"),
        Some(b"Length") => Some(b"/Length"),
        _ => Some(b"/"),
    }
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
    fn office_exports_with_xmp_and_outline_siblings_are_editable() {
        assert!(editable(include_bytes!(
            "../../../../../docs/verification/meet-m0-corpus/m0corpus-pdf-lo-docx12.pdf"
        )));
        assert!(editable(include_bytes!(
            "../../../../../docs/verification/meet-m0-corpus/m0corpus-pdf-lo-xlsx3.pdf"
        )));
    }

    #[test]
    fn endstream_text_is_payload_at_direct_and_indirect_byte_extents() {
        let text = "BT (endstream) Tj (the word\nendstream\nappears twice) Tj ET";
        let size = text.len();
        for (before, length, after) in [
            (String::new(), size.to_string(), String::new()),
            (
                format!("7 2 obj {size} endobj\n"),
                "7 2 R".into(),
                String::new(),
            ),
            (
                String::new(),
                "7 2 R".into(),
                format!("7 2 obj % bytes\n{size} endobj\n"),
            ),
        ] {
            let copy = format!(
                "%PDF-1.7\n{before}4 0 obj <</L#65ngth {length}>>\nstream\r\n\
                 {text}\r\nendstream\nendobj\n{after}%%EOF"
            );
            let copy = copy.as_bytes();
            let mut a = audit();
            a.report.copy_sha256 = sha256(copy);
            a.extracted_text = "endstream the word endstream appears twice";
            a.decoded_objects = text.as_bytes();
            assert_eq!(
                access(grant()).verify_redacted_copy(SOURCE, TARGETS, copy, Some(&a)),
                Ok(copy)
            );
        }

        // A real leak after the embedded word must still block approval.
        let payload = b"\xff\0(endstream) alpha";
        let mut copy = format!("%PDF-1.7\n<</Length {}>>\nstream\n", payload.len()).into_bytes();
        copy.extend_from_slice(payload);
        copy.extend_from_slice(b"\nendstream\n%%EOF");
        assert!(editable(&copy));
        let mut a = audit();
        a.report.copy_sha256 = sha256(&copy);
        assert_eq!(
            access(grant()).verify_redacted_copy(SOURCE, TARGETS, &copy, Some(&a)),
            Err(Error::UnverifiedCopy)
        );
    }

    #[test]
    fn nul_indented_stream_boundary_is_ambiguous_only_outside_a_literal() {
        for (payload, accepted) in [
            ("x\n \0\tendstream\n/Sig", false),
            ("BT (x\n \0\tendstream\ntext) Tj ET", true),
        ] {
            let copy = format!(
                "%PDF-1.7\n<</Length {}>>\nstream\n{payload}\nendstream\n%%EOF",
                payload.len()
            );
            assert_eq!(check_names(copy.as_bytes()).is_some(), accepted);
        }
    }

    #[test]
    fn stream_extent_requires_an_exact_terminator_and_a_real_length_object() {
        let data = "BT (endstream) Tj ET";
        let size = data.len();
        for declared in [0, size - 1, size + 2, usize::MAX] {
            let copy =
                format!("%PDF-1.7\n<</Length {declared}>>\nstream\n{data}\nendstream\n%%EOF");
            assert!(!editable(copy.as_bytes()));
        }
        for close in ["", "endstrea", "endstreamX", "\nendstream", " endstream"] {
            let copy = format!("%PDF-1.7\n<</Length {size}>>\nstream\n{data}\n{close}\n%%EOF");
            assert!(!editable(copy.as_bytes()));
        }
        for object in [
            String::new(),
            format!("7 1 obj {size} endobj"),
            format!("7 0 obj {size} endobj\n7 0 obj {size} endobj"),
            format!("(7 0 obj {size} endobj)"),
            format!("% 7 0 obj {size} endobj"),
            format!("7 0 obj {} endobj", size - 1),
        ] {
            let copy =
                format!("%PDF-1.7\n<</Length 7 0 R>>\nstream\n{data}\nendstream\n{object}\n%%EOF");
            assert!(!editable(copy.as_bytes()));
        }
        let fake = format!("7 0 obj {size} endobj");
        let copy = format!(
            "%PDF-1.7\n<</Length 7 0 R>>\nstream\n{data}\nendstream\n\
             <</Length {}>>\nstream\n{fake}\nendstream\n%%EOF",
            fake.len()
        );
        assert!(!editable(copy.as_bytes()));
    }

    #[test]
    fn indirect_length_cannot_share_an_object_id_with_a_noninteger() {
        let stream = "4 0 obj <</Length 7 2 R>>\nstream\nx\nendstream\nendobj";
        let length = "7 2 obj 1 endobj";
        for (other, accepted) in [
            ("7 2 obj (one) endobj", false),
            ("7 2 obj <</Value 1>> endobj", false),
            ("7 1 obj (one) endobj", true),
            ("8 2 obj (7 2 obj null endobj) endobj", true),
        ] {
            for body in [
                format!("{other}\n{length}\n{stream}"),
                format!("{stream}\n{length}\n{other}"),
            ] {
                let pdf = format!("%PDF-1.7\n{body}\n%%EOF");
                assert_eq!(check_names(pdf.as_bytes()).is_some(), accepted, "{body}");
            }
        }
    }

    #[test]
    fn repeated_forward_lengths_have_a_fixed_reference_budget() {
        let stream = "<</Length 7 0 R>>\nstream\nx\nendstream\n";
        for (count, accepted) in [(MAX_LENGTHS, true), (MAX_LENGTHS + 1, false)] {
            let copy = format!("%PDF-1.7\n{}7 0 obj 1 endobj\n%%EOF", stream.repeat(count));
            assert_eq!(editable(copy.as_bytes()), accepted);
        }
    }

    #[test]
    fn audited_streams_keep_raw_and_decoded_probe_checks() {
        let copy = b"%PDF-1.7\n4 0 obj <</Type/Metadata/Subtype/XML/Length 69>>\nstream\n\
            \xef\xbb\xbf<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"/>\n\
            endstream\nendobj\n5 0 obj <</L#65ngth 6 0 R>>\nstream\r\n\
            \xff/#zz(\0\r\nendstream\nendobj\n6 0 obj 7 endobj\n%%EOF";
        let mut a = audit();
        a.report.copy_sha256 = sha256(copy);
        a.decoded_objects = copy;
        assert_eq!(
            access(grant()).verify_redacted_copy(SOURCE, TARGETS, copy, Some(&a)),
            Ok(copy.as_slice())
        );
        a.decoded_objects = b"metadata\0alpha";
        assert_eq!(
            access(grant()).verify_redacted_copy(SOURCE, TARGETS, copy, Some(&a)),
            Err(Error::UnverifiedCopy)
        );
        let leaked = b"%PDF-1.7\n4 0 obj <</Length 6>>\nstream\n\xffalpha\n\
            endstream\nendobj\n%%EOF";
        assert!(editable(leaked));
        a.report.copy_sha256 = sha256(leaked);
        a.decoded_objects = b"public";
        assert_eq!(
            access(grant()).verify_redacted_copy(SOURCE, TARGETS, leaked, Some(&a)),
            Err(Error::UnverifiedCopy)
        );
    }

    #[test]
    fn outline_prev_is_local_to_its_dictionary() {
        assert!(editable(
            b"%PDF-1.7\n7 0 obj 1 endobj\n8 0 obj <</Type/XRef/Length 7 0 R>>\n\
                stream\nx\nendstream\nendobj\n%%EOF"
        ));
        let copy = b"%PDF-1.7\n387 0 obj <</Count 0/Title(Second)/Dest[127 0 R/XYZ 0 792 0]\
            /Parent 385 0 R/Pr#65v 386 0 R/Next 388 0 R>> endobj\n\
            trailer <</Root 1 0 R/Info <</Title(Child)/Prev 2 0 R>>>>\n%%EOF";
        let mut a = audit();
        a.report.copy_sha256 = sha256(copy);
        a.decoded_objects = copy;
        assert_eq!(
            access(grant()).verify_redacted_copy(SOURCE, TARGETS, copy, Some(&a)),
            Ok(copy.as_slice())
        );
    }

    #[test]
    fn literal_delimiters_respect_nesting_escapes_and_comments() {
        assert!(editable(
            b"%PDF-1.7\n% (\r<</Title(a (b) \\) /Sig \\( /#zz \\\\)/Other<ab12>>>\n%%EOF"
        ));
        assert!(editable(
            b"%PDF-1.7\n<</Length 39>>\nstream\nBT (https://example.org/#section) Tj ET\n\
                endstream\n%%EOF"
        ));
        assert!(editable(
            b"%PDF-1.7\n<</Length 2>>\nstream\n\xff(\nendstream\n%%EOF"
        ));
        assert!(editable(
            b"%PDF-1.7\n<</Length 9>>\nstream\n% comment\nendstream\n%%EOF"
        ));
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
            b"%PDF-1.7\ntrailer % comment\n<</Info <<>>/Pr#65v 42>>\n%%EOF",
            b"%PDF-1.7\n<</Type/XRef/Prev 42/Length 1>>\nstream\nx\nendstream\n%%EOF",
            b"%PDF-1.7\n<</Prev 42/T#79pe/X#52ef/Length 1>>\nstream\nx\nendstream\n%%EOF",
            b"%PDF-1.7\n<<>>\nstream\nx\nendstream\n%%EOF",
            b"%PDF-1.7\n<</Length 0>>\nstream\nx\nendstream\n%%EOF",
            b"%PDF-1.7\n<</Length 3>>\nstream\nx\nendstream\n%%EOF",
            b"%PDF-1.7\n<</Length 1/L#65ngth 1>>\nstream\nx\nendstream\n%%EOF",
            b"%PDF-1.7\n<</Length 7 0 R>>\nstream\nx\nendstream\n(7 0 obj 1 endobj)\n%%EOF",
            b"%PDF-1.7\n<</Length 7 0 R>>\nstream\nx\nendstream\n7 0 obj 9 endobj\n%%EOF",
            b"%PDF-1.7\n7 0 obj null endobj\n<</Length 7 0 R>>\nstream\nx\nendstream\n\
                7 0 obj 1 endobj\n%%EOF",
            b"%PDF-1.7\n<</Length 16>>\nstream\nx\nendstream\n/Sig\nendstream\n%%EOF",
            b"%PDF-1.7\n<</Length 17>>\nstream\nx\n\0endstream\n/Sig\nendstream\n%%EOF",
            b"%PDF-1.7\n<</Length 1>>\nstream\nx\nendstreamX\n%%EOF",
            b"%PDF-1.7\n<</Length 1>>\nstream\nx\nendstream\n/Type/S#69g\n%%EOF",
            b"%PDF-1.7\n<</Length 1>>\nstream\n\xff\nendstream\ntrailer <</Prev 42>>\n%%EOF",
            b"(%PDF-1.7\n/Type/Sig\n% )\n%%EOF",
            b"%PDF-1.7\n<</Title(ok)/Type/S#69g>>\n%%EOF",
            b"%PDF-1.7\n% (\r\n/DocMDP (text)\n%%EOF",
            b"%PDF-1.7\n(escaped \\\\)/DocTimeStamp\n%%EOF",
            b"%PDF-1.7\nstream\n\xff(\nendstream\n/Prev 42\n%%EOF",
            b"%PDF-1.7\nstream\n\xff/Sig\nendstream\n%%EOF",
            b"%PDF-1.7\nstream\n(unclosed\nendstream\n%%EOF",
            b"%PDF-1.7\n<</Length 1>>\nstream\n\xff\nendstream\n(\nendstream\n/Prev 42\n)\n%%EOF",
            b"%PDF-1.7\n<</Length 1>>\nstream\n\xff\nendstream\n% data endstream /Sig\n%%EOF",
            b"%PDF-1.7\n<</Length 1>>\nstream\n\xff\nendstream\n(data endstream /Prev 42)\n%%EOF",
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

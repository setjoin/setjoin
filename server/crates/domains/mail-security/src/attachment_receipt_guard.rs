//! A16 Stage A (#982). Offline review of one immutable message for one recipient.
//! Supply the complete trusted manifest and fresh authorization and scan results
//! on every review. Only a successful plan permits a body preview for this snapshot.
//! No body, attachment bytes, delivery commands or reusable grants leave this gate.
#![forbid(unsafe_code)]

use setjoin_mime::{
    attachment_filename_guard::validate_attachment_filename, inline_cid_ref_cap_guard as cid,
    inline_image_svg_guard as image,
};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

// Count inline and forwarded parts against the same budgets as ordinary files.
pub const MAX_PARTS: usize = 100;
pub const MAX_PART_BYTES: usize = 100 << 20;
pub const MAX_TOTAL_BYTES: usize = 150 << 20;
/// Cold blob reads stream from this size onwards.
pub const LARGE_BYTES: usize = 10 << 20;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub actor_id: i64,
    pub mailbox_id: i64,
    pub message_id: i64,
    pub generation: u64,
    pub recipient_id: i64,
}

/// Current authorization and inspection of the exact message or decoded part.
/// Only a live read grant AND a completed clean scan qualify as Clean.
#[derive(Clone, Copy)]
pub enum Clearance {
    Clean,
    Revoked,
    Blocked,
    Unknown,
}

impl Clearance {
    fn require_clean(self) -> Result<(), Denial> {
        match self {
            Self::Clean => Ok(()),
            Self::Revoked => Err(Denial::Forbidden),
            Self::Blocked => Err(Denial::Blocked),
            Self::Unknown => Err(Denial::Unverified),
        }
    }
}

/// SMTP verifier result for the outer message. Never inherit a forwarded signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Signature {
    Unsigned,
    Valid,
    Untrusted,
    Invalid,
    Unverified,
}

#[derive(Clone, Copy)]
pub enum SignaturePolicy {
    /// Preserve the verdict for display, including any warning.
    ShowStatus,
    RequireValid,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    Unknown,
    Delayed,
    Delivered,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Displayed,
    Declined,
}

/// Authenticated MDN, correlated to the original message and recipient by the host.
#[derive(Clone, Copy)]
pub struct Mdn {
    pub scope: Scope,
    pub disposition: Disposition,
}

#[derive(Clone, Copy)]
pub enum ReceiptPolicy {
    Ask,
    Always,
    Never,
}

#[derive(Clone, Copy)]
pub enum Viewer {
    Sender,
    Recipient(ReceiptPolicy),
}

#[derive(Clone, Copy)]
pub enum Consent {
    Undecided,
    Granted,
    Refused,
}

#[derive(Clone, Copy)]
pub enum ReadRequest {
    Absent,
    AwaitingDisplay,
    Displayed(Consent),
}

/// Trusted outer-message evidence. A local refusal is private to the recipient.
/// Only a received MDN may populate the sender's disposition.
#[derive(Clone, Copy)]
pub enum Receipts {
    Sender {
        delivery: Delivery,
        requested: bool,
        mdn: Option<Mdn>,
    },
    Recipient(ReadRequest),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadStatus {
    NotRequested,
    Requested,
    Reported(Disposition),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReceiptPlan {
    Sender {
        delivery: Delivery,
        read: ReadStatus,
    },
    NoRequest,
    AwaitDisplay,
    Ask,
    Declined,
    Suppressed,
    /// Still subject to the send_read_receipt reducer's policy and deduplication.
    Eligible,
}

impl Receipts {
    fn plan(self, review: &Review<'_>) -> Result<ReceiptPlan, Denial> {
        match (self, review.viewer) {
            (
                Self::Sender {
                    delivery,
                    requested,
                    mdn,
                },
                Viewer::Sender,
            ) => {
                let read = match mdn {
                    Some(report) if report.scope != review.scope => return Err(Denial::Forbidden),
                    Some(_) if !requested || delivery == Delivery::Failed => {
                        return Err(Denial::ConflictingReceipt);
                    }
                    Some(report) => ReadStatus::Reported(report.disposition),
                    None if requested => ReadStatus::Requested,
                    None => ReadStatus::NotRequested,
                };
                Ok(ReceiptPlan::Sender { delivery, read })
            }
            (Self::Recipient(request), Viewer::Recipient(policy)) => Ok(match (request, policy) {
                (ReadRequest::Absent, _) => ReceiptPlan::NoRequest,
                (ReadRequest::Displayed(Consent::Refused), _) => ReceiptPlan::Declined,
                (_, ReceiptPolicy::Never) => ReceiptPlan::Suppressed,
                (ReadRequest::AwaitingDisplay, _) => ReceiptPlan::AwaitDisplay,
                (ReadRequest::Displayed(Consent::Undecided), ReceiptPolicy::Ask) => {
                    ReceiptPlan::Ask
                }
                (
                    ReadRequest::Displayed(Consent::Granted),
                    ReceiptPolicy::Ask | ReceiptPolicy::Always,
                )
                | (ReadRequest::Displayed(Consent::Undecided), ReceiptPolicy::Always) => {
                    ReceiptPlan::Eligible
                }
            }),
            _ => Err(Denial::Forbidden),
        }
    }
}

#[derive(Clone, Copy)]
pub enum Kind<'a> {
    File {
        filename: &'a str,
    },
    /// Unique unfolded fields from this part. No filename fallback for CID references.
    InlineImage {
        content_id: &'a [u8],
        content_type: &'a [u8],
    },
}

/// Trusted fingerprint of the original attachment when verifying a forwarded copy.
#[derive(Clone, Copy)]
pub struct ForwardSource {
    pub tenant_id: i64,
    pub message_id: i64,
    pub sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Part<'a> {
    pub id: u32,
    pub kind: Kind<'a>,
    pub size: usize,
    pub sha256: [u8; 32],
    pub forwarded_from: Option<ForwardSource>,
}

pub struct Message<'a> {
    pub scope: Scope,
    pub signature: Signature,
    pub receipts: Receipts,
    pub parts: &'a [Part<'a>],
    /// Every original inline image URL before URI decoding.
    pub references: &'a [&'a str],
}

/// One fresh observation per manifest part, in manifest order.
#[derive(Clone, Copy)]
pub struct Read<'a> {
    pub scope: Scope,
    pub part_id: u32,
    pub clearance: Clearance,
    pub decoded: &'a [u8],
}

pub struct Review<'a> {
    /// Independently resolved authenticated target and current policy.
    pub scope: Scope,
    pub viewer: Viewer,
    pub clearance: Clearance,
    pub signature_policy: SignaturePolicy,
    pub reads: &'a [Read<'a>],
}

pub struct VerifiedPart<'a> {
    pub id: u32,
    pub kind: Kind<'a>,
    pub size: usize,
    pub sha256: [u8; 32],
    pub forwarded: bool,
}

impl VerifiedPart<'_> {
    pub fn is_large(&self) -> bool {
        self.size >= LARGE_BYTES
    }
}

#[must_use]
pub struct Plan<'a> {
    pub signature: Signature,
    pub receipts: ReceiptPlan,
    pub parts: Vec<VerifiedPart<'a>>,
}

/// Closed diagnostics only, even when the last part fails.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Blocked,
    Unverified,
    Limit,
    InvalidManifest,
    InvalidInline,
    Damaged,
    SignatureRequired(Signature),
    ConflictingReceipt,
}

pub fn plan<'a>(message: &Message<'a>, review: &Review<'_>) -> Result<Plan<'a>, Denial> {
    let scope = review.scope;
    if scope != message.scope
        || scope.tenant_id <= 0
        || scope.actor_id <= 0
        || scope.mailbox_id <= 0
        || scope.message_id <= 0
        || scope.generation == 0
        || scope.recipient_id <= 0
    {
        return Err(Denial::Forbidden);
    }
    review.clearance.require_clean()?;
    if message.parts.len() > MAX_PARTS || review.reads.len() > MAX_PARTS {
        return Err(Denial::Limit);
    }
    if message.parts.len() != review.reads.len() {
        return Err(Denial::InvalidManifest);
    }

    check_manifest(message, review)?;
    if matches!(review.signature_policy, SignaturePolicy::RequireValid)
        && message.signature != Signature::Valid
    {
        return Err(Denial::SignatureRequired(message.signature));
    }
    let receipts = message.receipts.plan(review)?;
    let mut parts = Vec::with_capacity(message.parts.len());
    for (part, read) in message.parts.iter().zip(review.reads) {
        parts.push(verify_part(part, read.decoded)?);
    }
    Ok(Plan {
        signature: message.signature,
        receipts,
        parts,
    })
}

// Check every grant and the aggregate budget before processing any payload.
fn check_manifest(message: &Message<'_>, review: &Review<'_>) -> Result<(), Denial> {
    let scope = review.scope;
    let mut remaining = MAX_TOTAL_BYTES;
    let mut ids = BTreeSet::new();
    let mut entries = Vec::new();
    for (part, read) in message.parts.iter().zip(review.reads) {
        if read.scope != scope || read.part_id != part.id {
            return Err(Denial::Forbidden);
        }
        read.clearance.require_clean()?;
        if part.id == 0 || !ids.insert(part.id) {
            return Err(Denial::InvalidManifest);
        }
        if part.size > MAX_PART_BYTES || read.decoded.len() > MAX_PART_BYTES {
            return Err(Denial::Limit);
        }
        remaining = remaining.checked_sub(part.size).ok_or(Denial::Limit)?;
        if part.size != read.decoded.len() {
            return Err(Denial::Damaged);
        }
        if let Some(source) = part.forwarded_from {
            if source.tenant_id != scope.tenant_id
                || source.message_id <= 0
                || source.message_id == scope.message_id
            {
                return Err(Denial::Forbidden);
            }
            if source.sha256 != part.sha256 {
                return Err(Denial::Damaged);
            }
        }
        match part.kind {
            Kind::File { filename } => {
                validate_attachment_filename(filename).map_err(|_| Denial::InvalidManifest)?;
            }
            Kind::InlineImage {
                content_id,
                content_type,
            } => {
                entries.push(cid::Entry {
                    content_id,
                    content_type,
                });
            }
        }
    }
    cid::inspect(&entries, message.references, cid::Policy::default())
        .map_err(|_| Denial::InvalidInline)?;
    Ok(())
}

fn verify_part<'a>(part: &Part<'a>, decoded: &[u8]) -> Result<VerifiedPart<'a>, Denial> {
    let sha256: [u8; 32] = Sha256::digest(decoded).into();
    if sha256 != part.sha256 {
        return Err(Denial::Damaged);
    }
    if let Kind::InlineImage {
        content_id,
        content_type,
    } = part.kind
    {
        image::inspect(content_id, content_type, decoded, image::Policy::default())
            .map_err(|_| Denial::InvalidInline)?;
    }
    Ok(VerifiedPart {
        id: part.id,
        kind: part.kind,
        size: part.size,
        sha256,
        forwarded: part.forwarded_from.is_some(),
    })
}

#[cfg(test)]
mod tests;

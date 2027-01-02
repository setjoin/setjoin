//! U14 / A16 Stage B (#1022, #982). Verify one protected read before showing any content.
//! The trusted adapter supplies live policy, the immutable manifest, and independent
//! authenticated provider results. Never infer success from headers or a forwarded part.
//! On any warning keep the ciphertext opaque and withhold all receipt claims.
//! No CMS operations, I/O, receipt dispatch or reusable release grants.
#![forbid(unsafe_code)]

use crate::{
    attachment_receipt_guard as mail,
    exchange_smime_facade::Encryption,
    protected_mail_guard as protected,
    smime_algo_downgrade_guard::{Cipher, Digest as Hash},
    smime_cert_chain_guard as chain,
};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{Digest, MessageId};
use x509_parser::oid_registry as ids;

/// Independently resolved canonical mailbox and current trusted DER leaf pin.
#[derive(Clone, Copy)]
pub struct Identity<'a> {
    pub address: &'a str,
    pub leaf_sha256: Digest,
}

pub struct Policy<'a> {
    pub message_id: MessageId,
    pub input_sha256: Digest,
    pub view: protected::View,
    pub method: Encryption,
    /// Required only for S/MIME decryption. OME uses the live rights grant.
    pub recipient: Option<Identity<'a>>,
    /// A pinned sender always requires a valid signature, even under ShowStatus.
    pub signer: Option<Identity<'a>>,
}

pub struct Read<'a> {
    pub policy: Policy<'a>,
    pub message: mail::Message<'a>,
    pub review: mail::Review<'a>,
    /// Independently computed over the bytes about to be released.
    pub candidate_sha256: Digest,
}

/// Provider-authenticated output. The binding includes the owner's authorization
/// generation and credential revision. The manifest scope has its own message
/// generation and recipient, independent of either authorization counter.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Snapshot {
    pub binding: protected::Binding,
    pub scope: mail::Scope,
    pub output_sha256: Digest,
}

/// Complete path from the tenant's verifier for this exact CMS operation.
/// Sensitive input types deliberately omit Debug and serialization.
#[derive(Clone, Copy)]
pub struct Certificate<'a> {
    pub snapshot: &'a Snapshot,
    pub chain: &'a [&'a [u8]],
    pub verified_path: &'a [chain::VerifiedCertificate],
}

/// Only a successful authenticated decrypt with matching OAEP and MGF1 SHA-256
/// parameters qualifies as RsaOaepSha256. Other transports fail closed.
#[derive(Clone, Copy)]
pub enum Transport {
    RsaOaepSha256,
    Unsupported,
}

#[derive(Clone, Copy)]
pub struct Decryption<'a> {
    pub certificate: Certificate<'a>,
    pub transport: Transport,
    pub cipher: Cipher,
}

#[derive(Clone, Copy)]
pub enum Algorithm {
    RsaPss,
    Ecdsa,
    Unsupported,
}

/// Supply only for a verified outer signature covering the exact output.
/// The CMS verifier must check all parameters, including PSS salt and MGF1.
#[derive(Clone, Copy)]
pub struct Signature<'a> {
    pub certificate: Certificate<'a>,
    pub algorithm: Algorithm,
    pub digest: Hash,
}

/// Independent authenticated correlation of the actual DSN and/or MDN to the
/// original message and recipient. A request or local consent supplies no proof.
#[derive(Clone, Copy)]
pub struct VerifiedReport<'a> {
    pub snapshot: &'a Snapshot,
    pub delivery: mail::Delivery,
    pub disposition: Option<mail::Disposition>,
}

pub struct Evidence<'a> {
    pub grant: Option<&'a protected::Grant>,
    pub output: Option<&'a Snapshot>,
    pub decryption: Option<Decryption<'a>>,
    pub signature: Option<Signature<'a>>,
    pub report: Option<VerifiedReport<'a>>,
}

/// Closed, blocking diagnostics. No exception here permits plaintext fallback.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Warning {
    Unauthorized,
    Protection(protected::Denial),
    CertificateMismatch,
    Certificate(chain::Denial),
    WeakOrUnsupportedAlgorithm,
    SignatureRequired,
    InvalidSignature,
    UnverifiedReceipt,
    Manifest(mail::Denial),
}

/// Only the requested view is eligible. Parts still require separate view grants.
/// Receipt eligibility remains subject to the live policy and deduplication reducer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Status {
    pub signature: mail::Signature,
    pub receipts: mail::ReceiptPlan,
}

/// Re-evaluate immediately before release with a trusted clock in Unix seconds.
pub fn verify(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    read: &Read<'_>,
    evidence: &Evidence<'_>,
    now: i64,
) -> Result<Status, Warning> {
    mailbox.require_owner().map_err(|_| Warning::Unauthorized)?;
    let policy = &read.policy;
    let intent = protected::Intent::Read {
        detected: Some(policy.method),
        view: policy.view,
    };
    let request = protected::Request::new(
        user,
        mailbox,
        policy.message_id,
        policy.input_sha256,
        intent,
    )
    .map_err(Warning::Protection)?;
    check_read(&request, read, evidence, now)
}

fn check_read(
    request: &protected::Request<'_>,
    read: &Read<'_>,
    evidence: &Evidence<'_>,
    now: i64,
) -> Result<Status, Warning> {
    let snapshot = evidence
        .output
        .ok_or(Warning::Protection(protected::Denial::UnverifiedOutput))?;
    let proof = protected::VerifiedOutput {
        binding: snapshot.binding,
        output_sha256: snapshot.output_sha256,
    };
    request
        .verify(evidence.grant, now, Some(&proof), read.candidate_sha256)
        .map_err(Warning::Protection)?;

    let Read {
        policy,
        message,
        review,
        ..
    } = read;
    let scope = snapshot.scope;
    let owner = snapshot.binding.scope;
    if scope != review.scope
        || scope != message.scope
        || scope.tenant_id != owner.tenant_id
        || scope.actor_id != owner.actor.get()
        || scope.mailbox_id != owner.mailbox.get()
        || scope.message_id != owner.message.get()
        || scope.generation == 0
        || scope.recipient_id <= 0
    {
        return Err(Warning::Unauthorized);
    }

    match (policy.method, policy.recipient, evidence.decryption) {
        (Encryption::Smime, Some(identity), Some(decryption)) => {
            if !matches!(decryption.transport, Transport::RsaOaepSha256)
                || !matches!(decryption.cipher, Cipher::Aes128Gcm | Cipher::Aes256Gcm)
            {
                return Err(Warning::WeakOrUnsupportedAlgorithm);
            }
            decryption
                .certificate
                .check(snapshot, identity, chain::Purpose::Encrypt, now)?;
        }
        (Encryption::Ome(_), None, None) => {}
        _ => return Err(Warning::CertificateMismatch),
    }

    match (message.signature, policy.signer, evidence.signature) {
        (mail::Signature::Unsigned, None, None) => {
            if matches!(review.signature_policy, mail::SignaturePolicy::RequireValid) {
                return Err(Warning::SignatureRequired);
            }
        }
        (mail::Signature::Valid, Some(identity), Some(signature)) => {
            signature.check(snapshot, identity, now)?;
        }
        _ => return Err(Warning::InvalidSignature),
    }
    check_report(snapshot, message.receipts, evidence.report)?;
    let plan = mail::plan(message, review).map_err(Warning::Manifest)?;
    if let protected::View::Attachment(id) = policy.view {
        if !plan
            .parts
            .iter()
            .any(|part| part.id == id.get() && part.sha256 == read.candidate_sha256.0)
        {
            return Err(Warning::Protection(protected::Denial::UnverifiedOutput));
        }
    }
    Ok(Status {
        signature: plan.signature,
        receipts: plan.receipts,
    })
}

impl<'a> Certificate<'a> {
    fn check(
        self,
        snapshot: &Snapshot,
        identity: Identity<'_>,
        purpose: chain::Purpose,
        now: i64,
    ) -> Result<&'a [u8], Warning> {
        if self.snapshot != snapshot
            || identity.leaf_sha256 == Digest([0; 32])
            || self.verified_path.first().map(|leaf| leaf.der_sha256)
                != Some(identity.leaf_sha256.0)
        {
            return Err(Warning::CertificateMismatch);
        }
        chain::evaluate(
            self.chain,
            self.verified_path,
            identity.address,
            purpose,
            chain::OcspPolicy::HardFail,
            now,
        )
        .map_err(Warning::Certificate)?;
        self.chain
            .first()
            .copied()
            .ok_or(Warning::CertificateMismatch)
    }
}

impl Signature<'_> {
    fn check(self, snapshot: &Snapshot, identity: Identity<'_>, now: i64) -> Result<(), Warning> {
        if !matches!(self.digest, Hash::Sha256 | Hash::Sha384 | Hash::Sha512) {
            return Err(Warning::WeakOrUnsupportedAlgorithm);
        }
        let der = self
            .certificate
            .check(snapshot, identity, chain::Purpose::Sign, now)?;
        let leaf = crate::certificate::parse(der).map_err(|_| Warning::CertificateMismatch)?;
        let key = &leaf.public_key().algorithm.algorithm;
        match self.algorithm {
            Algorithm::RsaPss if *key == ids::OID_PKCS1_RSAENCRYPTION => Ok(()),
            Algorithm::Ecdsa if *key == ids::OID_KEY_TYPE_EC_PUBLIC_KEY => Ok(()),
            _ => Err(Warning::WeakOrUnsupportedAlgorithm),
        }
    }
}

fn check_report(
    snapshot: &Snapshot,
    receipts: mail::Receipts,
    proof: Option<VerifiedReport<'_>>,
) -> Result<(), Warning> {
    let (delivery, mdn) = match receipts {
        mail::Receipts::Sender { delivery, mdn, .. } => (delivery, mdn),
        mail::Receipts::Recipient(_) => (mail::Delivery::Unknown, None),
    };
    match proof {
        None if delivery == mail::Delivery::Unknown && mdn.is_none() => Ok(()),
        Some(report)
            if report.snapshot == snapshot
                && report.delivery == delivery
                && report.disposition == mdn.map(|m| m.disposition)
                && (delivery != mail::Delivery::Unknown || mdn.is_some()) =>
        {
            Ok(())
        }
        _ => Err(Warning::UnverifiedReceipt),
    }
}

#[cfg(test)]
mod tests;

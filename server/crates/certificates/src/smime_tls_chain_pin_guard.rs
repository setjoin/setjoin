//! Stage B (#1022/#982). Check one independently provisioned S/MIME or TLS
//! issuance at use time. The caller supplies a trusted verifier, a live owner
//! lookup and the operation from authenticated context. No network or storage.
//! Serialize checks per issuance and restore revocation and rollback fences
//! before reuse. Rotate generation on any ownership, pin or purpose change.
#![forbid(unsafe_code)]

use crate::{
    ca_chain_depth_guard as path, crl_issuer_pin_guard as crl,
    x509_eku_chain_intersect_guard as eku, x509_eku_purpose_pin_guard as leaf,
    x509_key_len_rsa_floor_guard as key,
};
use setjoin_authz::principals::UserPrincipal;
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt;
use x509_parser::certificate::X509Certificate;

pub use crate::crl_issuer_pin_guard::{Generation, Status};

const MAX_UNIX_SECS: i64 = 253_402_300_799;
type Pin = CtOutput<Sha256>;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Forbidden,
    Unknown,
    Revoked,
    Compromised,
    InvalidClock,
    InvalidChain,
    Certificate(path::Denial),
    PurposeMismatch,
    PinMismatch,
    UnverifiedPath,
    UnverifiedCrl,
    InvalidCrl,
    CrlRollback,
    Crl(crl::Denial),
    Capacity,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Purpose {
    SmimeSigning,
    SmimeEncryption,
    TlsServer,
    TlsClient,
}

impl Purpose {
    fn profiles(self) -> (leaf::Purpose, eku::Purpose) {
        match self {
            Self::SmimeSigning => (leaf::Purpose::SmimeSigning, eku::Purpose::EmailProtection),
            Self::SmimeEncryption => (
                leaf::Purpose::SmimeEncryption,
                eku::Purpose::EmailProtection,
            ),
            Self::TlsServer => (leaf::Purpose::ServerAuth, eku::Purpose::ServerAuth),
            Self::TlsClient => (leaf::Purpose::ClientAuth, eku::Purpose::ClientAuth),
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub cert_id: i64,
    pub generation: Generation,
    pub purpose: Purpose,
}

/// Current ownership and trust status from an authoritative leaf DER fingerprint
/// lookup. The user's session generation is independent of certificate issuance.
#[derive(Clone, Copy)]
pub struct Registration {
    pub scope: Scope,
    pub leaf_sha256: [u8; 32],
    pub session_generation: u64,
    pub status: Status,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub scope: Scope,
    /// Leaf first, ending in the actual authorized trust anchor.
    pub chain: &'a [&'a [u8]],
    /// One complete direct DER CertificateList per non-anchor, in path order.
    pub crls: &'a [&'a [u8]],
}

/// Trusted PKIX adapter. Never use a peer-supplied verdict or substitute a
/// rebuilt path. Any unavailable, partial or inconclusive result must fail.
pub trait Verifier {
    /// Authenticate this exact path, all signatures, anchor trust, critical
    /// extensions and the expected mailbox or TLS identity for this operation.
    fn verify_path(&self, scope: Scope, chain: &[&[u8]], now: i64) -> bool;

    /// Verify the strong signature and complete direct distribution coverage
    /// for this certificate. Return SHA-256 of the actual signer's DER SPKI.
    fn crl_signer(
        &self,
        scope: Scope,
        certificate: &[u8],
        issuer: &[u8],
        crl: &[u8],
    ) -> Option<[u8; 32]>;
}

struct Owner {
    tenant: Option<i64>,
    id: i64,
    generation: u64,
    direct: bool,
}

struct Revision {
    number: [u8; 20],
    issued: i64,
    digest: Pin,
}

struct Issuer {
    spki: Pin,
    latest: Option<Revision>,
}

pub struct SmimeTlsChainPinGuard {
    scope: Scope,
    leaf: Pin,
    anchor: Pin,
    issuers: Vec<Issuer>,
    terminal: Option<Denial>,
    last_now: i64,
}

macro_rules! redacted {
    ($name:ident $(<$lifetime:lifetime>)?) => {
        impl fmt::Debug for $name $(<$lifetime>)? {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    };
}
redacted!(Scope);
redacted!(Registration);
redacted!(Request<'_>);
redacted!(SmimeTlsChainPinGuard);

fn pin(bytes: [u8; 32]) -> Pin {
    Pin::new(bytes.into())
}

fn digest(der: &[u8]) -> Pin {
    Pin::new(Sha256::digest(der))
}

impl SmimeTlsChainPinGuard {
    /// Provision exact leaf and anchor DER fingerprints and every issuer's
    /// SPKI fingerprint, starting with the leaf's issuer and ending at the anchor.
    pub fn new(
        scope: Scope,
        leaf_sha256: [u8; 32],
        anchor_sha256: [u8; 32],
        issuer_spki_sha256: &[[u8; 32]],
    ) -> Result<Self, Denial> {
        let leaf = pin(leaf_sha256);
        let anchor = pin(anchor_sha256);
        let zero = pin([0; 32]);
        if scope.tenant_id <= 0
            || scope.owner_id <= 0
            || scope.cert_id <= 0
            || scope.generation == Generation(0)
            || leaf == zero
            || anchor == zero
            || leaf == anchor
            || !(1..path::MAX_CHAIN_LEN).contains(&issuer_spki_sha256.len())
        {
            return Err(Denial::InvalidBinding);
        }
        let mut issuers = Vec::new();
        issuers
            .try_reserve_exact(issuer_spki_sha256.len())
            .map_err(|_| Denial::Capacity)?;
        for &bytes in issuer_spki_sha256 {
            let spki = pin(bytes);
            if spki == zero || issuers.iter().any(|prior: &Issuer| prior.spki == spki) {
                return Err(Denial::InvalidBinding);
            }
            issuers.push(Issuer { spki, latest: None });
        }
        Ok(Self {
            scope,
            leaf,
            anchor,
            issuers,
            terminal: None,
            last_now: 0,
        })
    }

    /// Apply an authenticated registration event even without a request or
    /// usable clock. Only a new issuance can clear a terminal observation.
    pub fn observe(&mut self, live: Registration) -> Result<(), Denial> {
        if live.scope != self.scope || pin(live.leaf_sha256) != self.leaf {
            return Err(Denial::Forbidden);
        }
        match live.status {
            Status::Compromised => self.terminal = Some(Denial::Compromised),
            Status::Revoked => {
                self.terminal.get_or_insert(Denial::Revoked);
            }
            Status::Unknown => return Err(self.terminal.unwrap_or(Denial::Unknown)),
            Status::Good => {}
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Supply the complete set of current registrations for the fingerprint,
    /// including conflicting ownership. Never select a matching row from a set.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        registrations: &[Registration],
        request: Request<'_>,
        now: i64,
        verifier: &impl Verifier,
    ) -> Result<(), Denial> {
        let owner = Owner {
            tenant: user.domain_id(),
            id: user.user().get(),
            generation: user.generation().0,
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        };
        self.evaluate(owner, registrations, request, now, verifier)
    }

    fn evaluate(
        &mut self,
        owner: Owner,
        registrations: &[Registration],
        request: Request<'_>,
        now: i64,
        verifier: &impl Verifier,
    ) -> Result<(), Denial> {
        let [live] = registrations else {
            return Err(Denial::Forbidden);
        };
        if !owner.direct
            || owner.tenant != Some(self.scope.tenant_id)
            || owner.id != self.scope.owner_id
            || owner.generation == 0
            || owner.generation != live.session_generation
            || request.scope != self.scope
        {
            return Err(Denial::Forbidden);
        }
        self.observe(*live)?;
        if !(self.last_now..=MAX_UNIX_SECS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        self.last_now = now;
        if request.crls.len() != self.issuers.len()
            || request
                .crls
                .iter()
                .any(|list| list.is_empty() || list.len() as u64 > crl::MAX_WIRE_BYTES)
        {
            return Err(Denial::InvalidCrl);
        }
        let certs = self.check_chain(request.chain, now)?;
        if !verifier.verify_path(self.scope, request.chain, now) {
            return Err(Denial::UnverifiedPath);
        }
        for ((pair, issuer), &der) in certs.windows(2).zip(&mut self.issuers).zip(request.crls) {
            let [child, ca] = pair else {
                return Err(Denial::InvalidChain);
            };
            let signer = verifier
                .crl_signer(self.scope, child.as_raw(), ca.as_raw(), der)
                .ok_or(Denial::UnverifiedCrl)?;
            if pin(signer) != issuer.spki {
                return Err(Denial::PinMismatch);
            }
            let (number, issued) =
                match crl::check_complete(der, ca.subject().as_raw(), child.raw_serial(), now) {
                    Err(crl::Denial::Revoked) => {
                        self.terminal = Some(Denial::Revoked);
                        return Err(Denial::Revoked);
                    }
                    result => result.map_err(Denial::Crl)?,
                };
            // Reuse of the identical fresh list is allowed. Each authenticated
            // issuer advances independently even if a later link fails.
            let digest = digest(der);
            if issuer.latest.as_ref().is_some_and(|old| {
                number < old.number
                    || issued < old.issued
                    || (number == old.number && digest != old.digest)
            }) {
                return Err(Denial::CrlRollback);
            }
            issuer.latest = Some(Revision {
                number,
                issued,
                digest,
            });
        }
        Ok(())
    }

    fn check_chain<'a>(
        &self,
        chain: &[&'a [u8]],
        now: i64,
    ) -> Result<Vec<X509Certificate<'a>>, Denial> {
        let [first, .., last] = chain else {
            return Err(Denial::InvalidChain);
        };
        if chain.len() != self.issuers.len() + 1
            || chain
                .iter()
                .any(|der| !(1..=path::MAX_CERT_DER_BYTES).contains(&der.len()))
        {
            return Err(Denial::InvalidChain);
        }
        if digest(first) != self.leaf || digest(last) != self.anchor {
            return Err(Denial::PinMismatch);
        }
        let (operation, purpose) = self.scope.purpose.profiles();
        let mut certs = Vec::new();
        certs
            .try_reserve_exact(chain.len())
            .map_err(|_| Denial::Capacity)?;
        let mut parent_name = None;
        for (index, &der) in chain.iter().enumerate() {
            let cert = crate::certificate::parse(der).map_err(|_| Denial::InvalidChain)?;
            path::check_profile(&cert, now).map_err(Denial::Certificate)?;
            path::check_constraints(&cert, index.checked_sub(1)).map_err(Denial::Certificate)?;
            let dates = cert.validity();
            if dates.not_after.timestamp() > MAX_UNIX_SECS
                || dates.not_before.to_datetime().nanosecond() != 0
                || dates.not_after.to_datetime().nanosecond() != 0
                || !(1..=20).contains(&cert.raw_serial().len())
                || cert.raw_serial() == [0]
                || parent_name.is_some_and(|name| name != cert.subject().as_raw())
            {
                return Err(Denial::InvalidChain);
            }
            if now >= dates.not_after.timestamp() {
                return Err(Denial::Certificate(path::Denial::Expired));
            }
            key::check_spki(cert.public_key().raw, key::Policy::STRICT)
                .map_err(|_| Denial::Certificate(path::Denial::WeakOrUnsupportedKey))?;
            let spki = digest(cert.public_key().raw);
            if index == 0 {
                if self.issuers.iter().any(|issuer| issuer.spki == spki) {
                    return Err(Denial::InvalidChain);
                }
                leaf::check_extensions(&cert, operation, leaf::Policy { max_ekus: 1 })
                    .map_err(|_| Denial::PurposeMismatch)?;
            } else {
                if self.issuers[index - 1].spki != spki {
                    return Err(Denial::PinMismatch);
                }
                if !cert
                    .key_usage()
                    .map_err(|_| Denial::InvalidChain)?
                    .is_some_and(|u| u.value.crl_sign())
                {
                    return Err(Denial::InvalidChain);
                }
                let allowed = eku::purposes(&cert, false, eku::Policy::STRICT)
                    .map_err(|_| Denial::PurposeMismatch)?;
                if allowed & purpose as u8 == 0 {
                    return Err(Denial::PurposeMismatch);
                }
            }
            let issuer = cert.tbs_certificate.issuer.as_raw();
            if index < self.issuers.len() && issuer == cert.subject().as_raw() {
                return Err(Denial::InvalidChain);
            }
            parent_name = Some(issuer);
            certs.push(cert);
        }
        Ok(certs)
    }
}

#[cfg(test)]
mod tests;

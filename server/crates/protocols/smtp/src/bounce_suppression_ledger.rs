//! In-memory outbound hard bounces. Keep one ledger across sends and returns.
//! Tenant IDs come from trusted routing, and times are server Unix seconds.
//! Restart discards both suppressions and the keys that authenticate returns.
//!
//! Issue one VERP local part per outbound RCPT. On the dedicated return domain,
//! pass the actual envelope local part and one parsed RFC 3464 recipient block.
//! A token proves access to that return path, not the truth of diagnostic text.
//! Never log tokens or treat an ENVID, ORCPT or null sender alone as evidence.
//! Defer on lookup errors. Only Ok(None) permits an unsuppressed delivery.
#![forbid(unsafe_code)]

use crate::{dsn_delivery_status::Action, inbound::loop_breaker::LoopBreaker};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
};
use setjoin_authz::principals::AdminPrincipal;
use setjoin_contracts::ids::ActorId;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PER_TENANT: usize = 4096;
pub const MAX_ENTRIES: usize = 65_536;
pub const EVIDENCE_TTL_SECS: i64 = 7 * 86_400;
pub const SUPPRESSION_TTL_SECS: i64 = 30 * 86_400;

type Digest = [u8; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    KeyUnavailable,
    InvalidTenant,
    InvalidMailbox,
    InvalidTime,
    InvalidEvidence,
    NotHardBounce,
    Suppressed,
    Capacity,
    Forbidden,
    AuditUnavailable,
}

/// The report and envelope are untrusted. Only Final-Recipient is eligible.
#[derive(Clone, Copy)]
pub struct Bounce<'a> {
    pub mail_from: &'a str,
    pub verp_local: &'a str,
    pub final_recipient: &'a str,
    pub action: Action,
    pub status: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClearAudit {
    pub tenant: i64,
    pub actor: ActorId,
    pub recipient_digest: [u8; 32],
    pub now_unix: i64,
    /// None for an authorized no-op.
    pub previous_expiry: Option<i64>,
}

#[derive(Clone, Copy)]
struct Entry {
    until: i64,
    // A cleared entry only rejects pre-clear tokens. Keep it at most one
    // evidence lifetime, charged against the same caps as a suppression.
    cleared: Option<Clear>,
}

#[derive(Clone, Copy)]
struct Clear {
    at: i64,
    // Distinguish tokens issued on either side of a clear in the same second.
    nonce: [u8; 8],
}

fn random_nonce() -> Result<[u8; 8], Error> {
    let mut bytes = [0; 8];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| Error::KeyUnavailable)?;
    Ok(bytes)
}

impl Entry {
    fn suppression_expiry(self) -> Option<i64> {
        self.cleared.is_none().then_some(self.until)
    }
}

pub struct BounceSuppressionLedger {
    recipient_key: hmac::Key,
    verp_key: hmac::Key,
    last_time: i64,
    tenants: BTreeMap<i64, BTreeMap<Digest, Entry>>,
    // Exactly one deadline per entry, including clear records.
    deadlines: BTreeSet<(i64, i64, Digest)>,
}

impl BounceSuppressionLedger {
    pub fn new() -> Result<Self, Error> {
        let rng = SystemRandom::new();
        let key =
            || hmac::Key::generate(hmac::HMAC_SHA256, &rng).map_err(|_| Error::KeyUnavailable);
        Ok(Self {
            recipient_key: key()?,
            verp_key: key()?,
            last_time: 0,
            tenants: BTreeMap::new(),
            deadlines: BTreeSet::new(),
        })
    }

    fn digest(&self, tenant: i64, recipient: &str) -> Result<Digest, Error> {
        if tenant <= 0 {
            return Err(Error::InvalidTenant);
        }
        if recipient.len() > 254
            || recipient.starts_with('<')
            || recipient.trim_ascii() != recipient
            || LoopBreaker::default().check(&[], recipient).is_err()
        {
            return Err(Error::InvalidMailbox);
        }
        // RFC 5321 local parts are case sensitive. Never fold tags or dots.
        let (local, domain) = recipient.split_once('@').ok_or(Error::InvalidMailbox)?;
        let mut mac = hmac::Context::with_key(&self.recipient_key);
        mac.update(&tenant.to_be_bytes());
        mac.update(local.as_bytes());
        mac.update(b"@");
        mac.update(domain.to_ascii_lowercase().as_bytes());
        mac.sign()
            .as_ref()
            .try_into()
            .map_err(|_| Error::KeyUnavailable)
    }

    fn advance(&mut self, now: i64) -> Result<(), Error> {
        if now < self.last_time || now.checked_add(SUPPRESSION_TTL_SECS).is_none() {
            return Err(Error::InvalidTime);
        }
        self.last_time = now;
        while let Some(&(until, tenant, digest)) = self.deadlines.first() {
            if until > now {
                break;
            }
            self.deadlines.pop_first();
            if let Some(entries) = self.tenants.get_mut(&tenant) {
                entries.remove(&digest);
                if entries.is_empty() {
                    self.tenants.remove(&tenant);
                }
            }
        }
        Ok(())
    }

    fn entry(&self, tenant: i64, digest: Digest) -> Option<Entry> {
        self.tenants.get(&tenant)?.get(&digest).copied()
    }

    fn replace(&mut self, tenant: i64, digest: Digest, entry: Entry) {
        let entries = self.tenants.entry(tenant).or_default();
        if let Some(old) = entries.insert(digest, entry) {
            self.deadlines.remove(&(old.until, tenant, digest));
        }
        self.deadlines.insert((entry.until, tenant, digest));
    }

    /// Exclusive suppression deadline, or None if the recipient is eligible.
    pub fn suppressed_until(
        &mut self,
        tenant: i64,
        recipient: &str,
        now: i64,
    ) -> Result<Option<i64>, Error> {
        let digest = self.digest(tenant, recipient)?;
        self.advance(now)?;
        Ok(self
            .entry(tenant, digest)
            .and_then(Entry::suppression_expiry))
    }

    /// Use only on the trusted outbound path. A 16-byte timestamp/nonce
    /// prefix and full SHA-256 MAC fit the 64-octet SMTP local-part limit.
    /// Issuing a token needs no per-message storage.
    pub fn issue_verp(&mut self, tenant: i64, recipient: &str, now: i64) -> Result<String, Error> {
        let digest = self.digest(tenant, recipient)?;
        self.advance(now)?;
        let nonce = match self.entry(tenant, digest) {
            Some(Entry { cleared: None, .. }) => return Err(Error::Suppressed),
            Some(Entry {
                cleared: Some(clear),
                ..
            }) if clear.at == now => clear.nonce,
            _ => random_nonce()?,
        };
        let mut token = Vec::with_capacity(48);
        token.extend_from_slice(&now.to_be_bytes());
        token.extend_from_slice(&nonce);
        let tag = hmac::sign(&self.verp_key, &[token.as_slice(), &digest].concat());
        token.extend_from_slice(tag.as_ref());
        Ok(URL_SAFE_NO_PAD.encode(token))
    }

    fn verify(&self, local: &str, digest: Digest, now: i64) -> Result<(i64, [u8; 8]), Error> {
        if local.len() != 64 {
            return Err(Error::InvalidEvidence);
        }
        let mut token = [0u8; 48];
        URL_SAFE_NO_PAD
            .decode_slice(local, &mut token)
            .map_err(|_| Error::InvalidEvidence)?;
        let (prefix, tag) = token.split_at_checked(16).ok_or(Error::InvalidEvidence)?;
        hmac::verify(&self.verp_key, &[prefix, &digest].concat(), tag)
            .map_err(|_| Error::InvalidEvidence)?;
        let (timestamp, nonce) = prefix.split_at_checked(8).ok_or(Error::InvalidEvidence)?;
        let issued_at =
            i64::from_be_bytes(timestamp.try_into().map_err(|_| Error::InvalidEvidence)?);
        let age = now.checked_sub(issued_at).ok_or(Error::InvalidEvidence)?;
        if !(0..EVIDENCE_TTL_SECS).contains(&age) {
            return Err(Error::InvalidEvidence);
        }
        Ok((
            issued_at,
            nonce.try_into().map_err(|_| Error::InvalidEvidence)?,
        ))
    }

    /// Only recipient-specific permanent failures count. A failed 4.x.x may
    /// just mean retries expired. Policy, content and routing failures say
    /// nothing about mailbox existence. Replays never extend the deadline.
    pub fn record(&mut self, tenant: i64, bounce: Bounce<'_>, now: i64) -> Result<i64, Error> {
        if !matches!(bounce.mail_from, "" | "<>") {
            return Err(Error::InvalidEvidence);
        }
        if bounce.action != Action::Failed || !matches!(bounce.status, "5.1.1" | "5.1.6" | "5.2.1")
        {
            return Err(Error::NotHardBounce);
        }
        let digest = self.digest(tenant, bounce.final_recipient)?;
        let (issued_at, nonce) = self.verify(bounce.verp_local, digest, now)?;
        let until = now
            .checked_add(SUPPRESSION_TTL_SECS)
            .ok_or(Error::InvalidTime)?;
        self.advance(now)?;
        match self.entry(tenant, digest) {
            Some(Entry {
                until,
                cleared: None,
            }) => return Ok(until),
            Some(Entry {
                cleared: Some(clear),
                ..
            }) if issued_at < clear.at || (issued_at == clear.at && nonce != clear.nonce) => {
                return Err(Error::InvalidEvidence);
            }
            None if self.deadlines.len() >= MAX_ENTRIES
                || self
                    .tenants
                    .get(&tenant)
                    .is_some_and(|rows| rows.len() >= MAX_PER_TENANT) =>
            {
                return Err(Error::Capacity);
            }
            _ => {}
        }
        self.replace(
            tenant,
            digest,
            Entry {
                until,
                cleared: None,
            },
        );
        Ok(until)
    }

    /// Require a freshly minted unrestricted queue administrator. The host
    /// must acknowledge durable audit before the clear, including no-ops.
    /// Returns true only when a live suppression was cleared.
    pub fn admin_clear(
        &mut self,
        admin: &AdminPrincipal,
        tenant: i64,
        recipient: &str,
        now: i64,
        audit: impl FnOnce(ClearAudit) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        let proof = admin
            .require_global_permission(&["queue.write"])
            .map_err(|_| Error::Forbidden)?;
        self.clear(proof.actor(), tenant, recipient, now, audit)
    }

    fn clear(
        &mut self,
        actor: ActorId,
        tenant: i64,
        recipient: &str,
        now: i64,
        audit: impl FnOnce(ClearAudit) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        let digest = self.digest(tenant, recipient)?;
        self.advance(now)?;
        let previous_expiry = self
            .entry(tenant, digest)
            .and_then(Entry::suppression_expiry);
        let until = now
            .checked_add(EVIDENCE_TTL_SECS)
            .ok_or(Error::InvalidTime)?;
        let nonce = previous_expiry.map(|_| random_nonce()).transpose()?;
        audit(ClearAudit {
            tenant,
            actor,
            recipient_digest: digest,
            now_unix: now,
            previous_expiry,
        })
        .map_err(|_| Error::AuditUnavailable)?;
        if let Some(nonce) = nonce {
            self.replace(
                tenant,
                digest,
                Entry {
                    until,
                    cleared: Some(Clear { at: now, nonce }),
                },
            );
        }
        Ok(previous_expiry.is_some())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RCPT: &str = "A.b+tag@example.test";
    const OTHER: &str = "other@example.test";
    const NOW: i64 = 1_800_000_000;

    fn failed(token: &str) -> Bounce<'_> {
        Bounce {
            mail_from: "",
            verp_local: token,
            final_recipient: RCPT,
            action: Action::Failed,
            status: "5.1.1",
        }
    }

    #[test]
    fn forged_returns_do_not_allocate_or_advance_the_clock() {
        let mut ledger = BounceSuppressionLedger::new().unwrap();
        let token = ledger.issue_verp(1, RCPT, NOW).unwrap();
        assert_eq!(token.len(), 64);
        let mut tampered = URL_SAFE_NO_PAD.decode(&token).unwrap();
        for index in [0, 15, 16, 47] {
            tampered[index] ^= 1;
            let forged = URL_SAFE_NO_PAD.encode(&tampered);
            assert_eq!(
                ledger.record(1, failed(&forged), NOW + 1),
                Err(Error::InvalidEvidence)
            );
            tampered[index] ^= 1;
        }
        for forged in [
            "",
            "envid",
            &"A".repeat(64),
            &"=".repeat(64),
            &"x".repeat(4096),
        ] {
            assert_eq!(
                ledger.record(1, failed(forged), NOW + 1),
                Err(Error::InvalidEvidence)
            );
        }
        let valid = failed(&token);
        for (tenant, bounce) in [
            (2, valid),
            (
                1,
                Bounce {
                    final_recipient: OTHER,
                    ..valid
                },
            ),
            (
                1,
                Bounce {
                    mail_from: OTHER,
                    ..valid
                },
            ),
        ] {
            assert_eq!(
                ledger.record(tenant, bounce, NOW + 1),
                Err(Error::InvalidEvidence)
            );
        }
        let mut different_ledger = BounceSuppressionLedger::new().unwrap();
        assert_eq!(
            different_ledger.record(1, valid, NOW),
            Err(Error::InvalidEvidence)
        );
        assert!(ledger.tenants.is_empty() && ledger.deadlines.is_empty());
        assert!(ledger.record(1, valid, NOW).is_ok());
    }

    #[test]
    fn only_permanent_recipient_failures_qualify() {
        let mut ledger = BounceSuppressionLedger::new().unwrap();
        let token = ledger.issue_verp(1, RCPT, NOW).unwrap();
        let report = failed(&token);
        for action in [
            Action::Delayed,
            Action::Delivered,
            Action::Expanded,
            Action::Relayed,
        ] {
            assert_eq!(
                ledger.record(1, Bounce { action, ..report }, NOW),
                Err(Error::NotHardBounce)
            );
        }
        for status in [
            "2.0.0",
            "4.4.7",
            "5.0.0",
            "5.2.2",
            "5.7.1",
            "5.01.1",
            "5.1.1\r\n",
            &"5".repeat(4096),
        ] {
            assert_eq!(
                ledger.record(1, Bounce { status, ..report }, NOW),
                Err(Error::NotHardBounce)
            );
        }
        assert_eq!(ledger.suppressed_until(1, RCPT, NOW), Ok(None));
        for status in ["5.1.1", "5.1.6", "5.2.1"] {
            assert!(ledger
                .record(
                    1,
                    Bounce {
                        mail_from: "<>",
                        status,
                        ..report
                    },
                    NOW
                )
                .is_ok());
        }
    }

    #[test]
    fn exact_recipient_tenant_and_deadline_are_preserved() {
        let mut ledger = BounceSuppressionLedger::new().unwrap();
        let token = ledger.issue_verp(1, RCPT, NOW).unwrap();
        let until = NOW + SUPPRESSION_TTL_SECS;
        assert_eq!(ledger.record(1, failed(&token), NOW), Ok(until));
        assert_eq!(ledger.record(1, failed(&token), NOW + 1), Ok(until));
        assert_eq!(ledger.issue_verp(1, RCPT, NOW + 1), Err(Error::Suppressed));
        assert_eq!(ledger.suppressed_until(2, RCPT, NOW + 1), Ok(None));
        assert_ne!(
            ledger.digest(1, RCPT).unwrap(),
            ledger.digest(2, RCPT).unwrap()
        );
        for other in [
            "a.b+tag@example.test",
            "A.b@example.test",
            "Ab+tag@example.test",
        ] {
            assert_eq!(ledger.suppressed_until(1, other, NOW + 1), Ok(None));
        }
        assert_eq!(
            ledger.suppressed_until(1, "A.b+tag@EXAMPLE.test", until - 1),
            Ok(Some(until))
        );
        assert_eq!(ledger.suppressed_until(1, RCPT, until), Ok(None));
        assert!(ledger.tenants.is_empty() && ledger.deadlines.is_empty());
        assert_eq!(
            ledger.record(1, failed(&token), until),
            Err(Error::InvalidEvidence)
        );
        assert_eq!(
            ledger.suppressed_until(1, RCPT, NOW),
            Err(Error::InvalidTime)
        );
    }

    #[test]
    fn evidence_window_is_half_open_and_arithmetic_fails_closed() {
        let mut ledger = BounceSuppressionLedger::new().unwrap();
        let token = ledger.issue_verp(1, RCPT, NOW).unwrap();
        for now in [i64::MIN, NOW - 1, NOW + EVIDENCE_TTL_SECS, i64::MAX] {
            assert_eq!(
                ledger.record(1, failed(&token), now),
                Err(Error::InvalidEvidence)
            );
        }
        assert_eq!(
            ledger.issue_verp(1, RCPT, i64::MAX),
            Err(Error::InvalidTime)
        );
        assert!(ledger
            .record(1, failed(&token), NOW + EVIDENCE_TTL_SECS - 1)
            .is_ok());
    }

    #[test]
    fn invalid_targets_never_become_keys_or_lookup_misses() {
        let mut ledger = BounceSuppressionLedger::new().unwrap();
        for tenant in [-1, 0] {
            assert_eq!(
                ledger.issue_verp(tenant, RCPT, NOW),
                Err(Error::InvalidTenant)
            );
            assert_eq!(
                ledger.suppressed_until(tenant, RCPT, NOW),
                Err(Error::InvalidTenant)
            );
        }
        for address in [
            "",
            "<>",
            "<a@b>",
            " a@b",
            "a@b ",
            "x..x@y",
            "a@b@c",
            "x@y\r\n",
            "a@\u{202e}b",
            &"x".repeat(4096),
        ] {
            assert_eq!(
                ledger.issue_verp(1, address, NOW),
                Err(Error::InvalidMailbox)
            );
            assert_eq!(
                ledger.suppressed_until(1, address, NOW),
                Err(Error::InvalidMailbox)
            );
        }
        assert!(ledger.tenants.is_empty());
    }

    #[test]
    fn audit_is_required_and_clear_revokes_all_prior_tokens_for_only_one_key() {
        let mut ledger = BounceSuppressionLedger::new().unwrap();
        let actor = ActorId::new(42).unwrap();
        let before = ledger.issue_verp(1, RCPT, NOW).unwrap();
        let pending = ledger.issue_verp(1, RCPT, NOW).unwrap();
        let other = ledger.issue_verp(2, RCPT, NOW).unwrap();
        let until = ledger.record(1, failed(&before), NOW).unwrap();
        ledger.record(2, failed(&other), NOW).unwrap();
        assert_eq!(
            ledger.clear(actor, 1, RCPT, NOW, |_| Err(Error::AuditUnavailable)),
            Err(Error::AuditUnavailable)
        );
        assert_eq!(ledger.suppressed_until(1, RCPT, NOW), Ok(Some(until)));
        let digest = ledger.digest(1, RCPT).unwrap();
        let mut events = Vec::new();
        for expected in [true, false] {
            assert_eq!(
                ledger.clear(actor, 1, RCPT, NOW, |event| {
                    events.push(event);
                    Ok(())
                }),
                Ok(expected)
            );
        }
        assert_eq!(events.len(), 2);
        assert_eq!(
            events[0],
            ClearAudit {
                tenant: 1,
                actor,
                recipient_digest: digest,
                now_unix: NOW,
                previous_expiry: Some(until),
            }
        );
        assert_eq!(events[1].previous_expiry, None);
        assert!(!format!("{events:?}").contains(RCPT));
        for old in [&before, &pending] {
            assert_eq!(
                ledger.record(1, failed(old), NOW),
                Err(Error::InvalidEvidence)
            );
        }
        assert_eq!(ledger.suppressed_until(1, RCPT, NOW), Ok(None));
        assert_eq!(ledger.suppressed_until(2, RCPT, NOW), Ok(Some(until)));
        let fresh = ledger.issue_verp(1, RCPT, NOW).unwrap();
        assert_eq!(ledger.record(1, failed(&fresh), NOW), Ok(until));
        assert_eq!(ledger.deadlines.len(), 2);
        assert_eq!(
            ledger.suppressed_until(1, RCPT, NOW + EVIDENCE_TTL_SECS),
            Ok(Some(until))
        );
    }

    #[test]
    fn clear_record_expires_without_reviving_older_evidence() {
        let mut ledger = BounceSuppressionLedger::new().unwrap();
        let actor = ActorId::new(42).unwrap();
        let old = ledger.issue_verp(1, RCPT, NOW).unwrap();
        ledger.record(1, failed(&old), NOW).unwrap();
        let cleared = NOW + 1;
        assert_eq!(ledger.clear(actor, 1, RCPT, cleared, |_| Ok(())), Ok(true));
        assert_eq!(
            ledger.record(1, failed(&old), cleared),
            Err(Error::InvalidEvidence)
        );
        let fresh = ledger.issue_verp(1, RCPT, cleared + 1).unwrap();
        let expiry = cleared + EVIDENCE_TTL_SECS;
        assert_eq!(ledger.suppressed_until(1, RCPT, expiry), Ok(None));
        assert!(ledger.tenants.is_empty() && ledger.deadlines.is_empty());
        assert_eq!(
            ledger.record(1, failed(&old), expiry),
            Err(Error::InvalidEvidence)
        );
        assert!(ledger.record(1, failed(&fresh), expiry).is_ok());
    }

    #[test]
    fn limits_do_not_evict_live_entries_or_leave_empty_tenants() {
        let mut ledger = BounceSuppressionLedger::new().unwrap();
        let token = ledger.issue_verp(1, RCPT, NOW).unwrap();
        let until = NOW + SUPPRESSION_TTL_SECS;
        // Populate both real indexes directly to avoid signing 65k fixtures.
        for index in 0..MAX_ENTRIES {
            let tenant = i64::try_from(index / MAX_PER_TENANT).unwrap() + 1;
            let digest = ledger
                .digest(tenant, &format!("user{index}@example.test"))
                .unwrap();
            ledger.replace(
                tenant,
                digest,
                Entry {
                    until,
                    cleared: None,
                },
            );
            if index + 1 == MAX_PER_TENANT {
                assert_eq!(ledger.record(1, failed(&token), NOW), Err(Error::Capacity));
                assert_eq!(ledger.suppressed_until(2, RCPT, NOW), Ok(None));
            }
        }
        let next = ledger.issue_verp(100, RCPT, NOW).unwrap();
        assert_eq!(ledger.record(100, failed(&next), NOW), Err(Error::Capacity));
        assert!(!ledger.tenants.contains_key(&100));
        assert_eq!(
            ledger.suppressed_until(1, "user0@example.test", NOW),
            Ok(Some(until))
        );
        let next = ledger.issue_verp(100, RCPT, until).unwrap();
        assert!(ledger.tenants.is_empty() && ledger.deadlines.is_empty());
        assert!(ledger.record(100, failed(&next), until).is_ok());
    }
}

//! A17 Stage A. Review one mailbox using independent administrative evidence.
//! All times are UTC Unix seconds. Never infer destruction from client absence.
//! Failures, including uncertain integrity, preserve the originals. This module
//! performs no writes, releases no content and grants no deletion authority.
#![forbid(unsafe_code)]

use crate::archive_stub_resolver::Mailbox;
use crate::custodian_bundle::ItemDigest;
use crate::ediscovery_export_manifest::{MAX_EXPORT_BYTES, MAX_ITEMS, MAX_ITEM_BYTES};
use crate::retention_label_cascade::{
    resolve_tracks, Holds, PolicyTags, RetentionPolicyTag, RetentionTracks,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use std::collections::HashSet;

const MAX_TIME: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Record {
    pub mailbox: Mailbox,
    pub item_id: i64,
    /// Changes on deletion, recovery or replacement, even for identical bytes.
    pub version: Generation,
}

/// Server observations only. Use None for an empty client listing.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Visible,
    Archived,
    DeletedItems,
    Recoverable {
        deleted_at: i64,
        /// Effective V007 setting. Zero disables the scheduled sweep.
        sweep_days: Option<i32>,
    },
    Restored,
}

/// Complete, already scoped item, folder, default and archive policies.
/// A missing tag inherits. Missing coverage is a missing snapshot.
#[derive(Clone, Copy)]
pub struct Retention {
    pub record: Record,
    pub start: i64,
    pub tags: PolicyTags,
    pub archive: Option<RetentionPolicyTag>,
    /// Includes applicable mailbox, item and search holds. None if partial.
    pub holds: Option<Holds>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OrdinaryDeletion {
    NoRecoveryClock,
    SweepDisabled,
    WithinWindow,
    WindowElapsed,
}

impl State {
    fn deletion(self, now: i64) -> Result<OrdinaryDeletion, Error> {
        let Self::Recoverable {
            deleted_at,
            sweep_days,
        } = self
        else {
            return Ok(OrdinaryDeletion::NoRecoveryClock);
        };
        if !(0..=now).contains(&deleted_at) {
            return Err(Error::InvalidTime);
        }
        let days = sweep_days.ok_or(Error::UncertainState)?;
        if days == 0 {
            return Ok(OrdinaryDeletion::SweepDisabled);
        }
        // Compare elapsed seconds so even the largest V007 interval is valid.
        let window = i64::from(days)
            .checked_mul(86_400)
            .filter(|seconds| *seconds > 0)
            .ok_or(Error::InvalidPolicy)?;
        let age = now.checked_sub(deleted_at).ok_or(Error::InvalidTime)?;
        Ok(if age < window {
            OrdinaryDeletion::WithinWindow
        } else {
            OrdinaryDeletion::WindowElapsed
        })
    }
}

/// The recovery clock is independent of policy expiry and hold protection.
/// Even two elapsed windows cannot prove removal.
#[must_use]
pub struct Review {
    pub record: Record,
    pub state: State,
    pub deletion: OrdinaryDeletion,
    pub tracks: RetentionTracks,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub mailbox: Mailbox,
    pub actor: ActorId,
    pub session: Generation,
    pub case_id: i64,
    pub search_id: i64,
    pub export_id: i64,
}

/// Live server decision for this exact record, independent of the audit.
#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    pub record: Record,
    pub case_active: bool,
    pub completed_search_match: bool,
    pub may_export: bool,
    pub expires_at: i64,
}

#[derive(Clone, Copy)]
pub struct ExportItem<'a> {
    pub record: Record,
    pub grant: Option<Grant>,
    pub delivered: Option<&'a [u8]>,
}

#[derive(Clone, Copy)]
pub struct Pin {
    pub version: Generation,
    pub content: ItemDigest,
}

/// Authenticated, committed audit and complete original inventory in selection
/// order. Never populate this from the delivery or a client-supplied manifest.
pub struct AuditReceipt<'a> {
    pub scope: Scope,
    pub audit_id: i64,
    pub originals: &'a [Pin],
}

/// Retain with the controlled case. Only the aggregate summary and errors
/// implement Debug for diagnostics.
#[must_use]
pub struct VerifiedReceipt<'a> {
    audit: &'a AuditReceipt<'a>,
    summary: Summary,
}

impl<'a> VerifiedReceipt<'a> {
    pub fn audit(&self) -> &'a AuditReceipt<'a> {
        self.audit
    }

    pub fn summary(&self) -> Summary {
        self.summary
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Summary {
    pub item_count: usize,
    pub total_bytes: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidRecord,
    InvalidTime,
    InvalidPolicy,
    InvalidSelection,
    SizeLimit,
    AllocationFailed,
    UncertainState,
    UncertainProtection,
    UncertainAudit,
    UncertainIntegrity,
}

/// One operation on the same authenticated request and trusted snapshot.
pub struct Guard {
    mailbox: Mailbox,
    actor: ActorId,
    session: Generation,
    now: i64,
    can_review: bool,
    can_export: bool,
}

impl Guard {
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        mailbox: Mailbox,
        now: i64,
    ) -> Result<Self, Error> {
        Self::admit(
            mailbox,
            now,
            user.domain_id(),
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            !user.is_guest() && user.impersonator().is_none() && user.agent_grant_id().is_none(),
            |required| admin.require_global_permission(required).is_ok(),
        )
    }

    fn admit(
        mailbox: Mailbox,
        now: i64,
        tenant: Option<i64>,
        user: (ActorId, Generation),
        admin: (ActorId, Generation),
        direct: bool,
        global: impl Fn(&[&str]) -> bool,
    ) -> Result<Self, Error> {
        if !direct
            || user != admin
            || user.1 == Generation(0)
            || mailbox.tenant_id <= 0
            || mailbox.mailbox_id <= 0
            || tenant != Some(mailbox.tenant_id)
        {
            return Err(Error::Forbidden);
        }
        // As in the adapters, a retention read and a content export are
        // separate permissions. Neither implies the other.
        let can_review = global(&crate::MAIL_CONSOLE);
        let can_export = global(&["mail.export"]);
        if !can_review && !can_export {
            return Err(Error::Forbidden);
        }
        if !(0..=MAX_TIME).contains(&now) {
            return Err(Error::InvalidTime);
        }
        Ok(Self {
            mailbox,
            actor: user.0,
            session: user.1,
            now,
            can_review,
            can_export,
        })
    }

    fn check_record(&self, record: Record) -> Result<(), Error> {
        if record.mailbox != self.mailbox {
            return Err(Error::Forbidden);
        }
        if record.item_id <= 0 || record.version == Generation(0) {
            return Err(Error::InvalidRecord);
        }
        Ok(())
    }

    pub fn review(
        self,
        record: Record,
        state: Option<State>,
        retention: Option<Retention>,
    ) -> Result<Review, Error> {
        if !self.can_review {
            return Err(Error::Forbidden);
        }
        self.check_record(record)?;
        let policy = retention.ok_or(Error::UncertainProtection)?;
        if policy.record != record {
            return Err(Error::Forbidden);
        }
        if !(0..=self.now).contains(&policy.start) {
            return Err(Error::InvalidTime);
        }
        let tracks = resolve_tracks(
            policy.tags,
            policy.archive,
            policy.holds.ok_or(Error::UncertainProtection)?,
            policy.start,
            self.now,
        )
        .map_err(|_| Error::InvalidPolicy)?;
        let state = state.ok_or(Error::UncertainState)?;
        Ok(Review {
            record,
            state,
            deletion: state.deletion(self.now)?,
            tracks,
        })
    }

    /// Check every grant and the complete byte budget before hashing any
    /// content. No prefix receipt on missing, changed or unauthorized items.
    pub fn verify_export<'a>(
        self,
        scope: Scope,
        items: &[ExportItem<'_>],
        audit: Option<&'a AuditReceipt<'a>>,
    ) -> Result<VerifiedReceipt<'a>, Error> {
        if !self.can_export
            || scope.mailbox != self.mailbox
            || scope.actor != self.actor
            || scope.session != self.session
            || scope.case_id <= 0
            || scope.search_id <= 0
            || scope.export_id <= 0
        {
            return Err(Error::Forbidden);
        }
        if !(1..=MAX_ITEMS).contains(&items.len()) {
            return Err(Error::InvalidSelection);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(items.len())
            .map_err(|_| Error::AllocationFailed)?;
        for item in items {
            self.check_record(item.record)?;
            let grant = item.grant.ok_or(Error::Forbidden)?;
            if grant.scope != scope
                || grant.record != item.record
                || !grant.case_active
                || !grant.completed_search_match
                || !grant.may_export
                || grant.expires_at <= self.now
                || grant.expires_at > MAX_TIME
            {
                return Err(Error::Forbidden);
            }
            if !seen.insert(item.record.item_id) {
                return Err(Error::InvalidSelection);
            }
        }

        let audit = audit.ok_or(Error::UncertainAudit)?;
        if audit.scope != scope || audit.audit_id <= 0 {
            return Err(Error::UncertainAudit);
        }
        if audit.originals.len() != items.len() {
            return Err(Error::UncertainIntegrity);
        }
        let mut total_bytes = 0_u64;
        for (item, pin) in items.iter().zip(audit.originals) {
            let content = pin.content;
            let bytes = item.delivered.ok_or(Error::UncertainIntegrity)?;
            if content.item_id != item.record.item_id
                || pin.version != item.record.version
                || content.sha256 == Digest([0; 32])
                || u64::try_from(bytes.len()) != Ok(content.byte_count)
            {
                return Err(Error::UncertainIntegrity);
            }
            total_bytes = add_bytes(total_bytes, content.byte_count)?;
        }
        for (item, pin) in items.iter().zip(audit.originals) {
            let bytes = item.delivered.ok_or(Error::UncertainIntegrity)?;
            if ItemDigest::from_bytes(item.record.item_id, bytes) != pin.content {
                return Err(Error::UncertainIntegrity);
            }
        }
        Ok(VerifiedReceipt {
            audit,
            summary: Summary {
                item_count: items.len(),
                total_bytes,
            },
        })
    }
}

fn add_bytes(total: u64, size: u64) -> Result<u64, Error> {
    total
        .checked_add(size)
        .filter(|sum| (1..=MAX_ITEM_BYTES).contains(&size) && *sum <= MAX_EXPORT_BYTES)
        .ok_or(Error::SizeLimit)
}

#[cfg(test)]
mod tests;

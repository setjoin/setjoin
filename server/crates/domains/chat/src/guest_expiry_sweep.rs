//! Process-local expiry fence for one bounded set of external Chat grants.
//! Supply verified membership rows and server UTC Unix seconds. Serialize
//! dispatch with policy changes, sweep on changes and at the next deadline,
//! and check each dispatch even if a timer is late. Drop the old fence before
//! replacing a snapshot. A new grant or renewal needs a fresh membership ID.
//!
//! The reducer must recheck tenant, grant and current policy under lock and
//! commit revocation and audit together. A plan never proves a write succeeded.
#![forbid(unsafe_code)]

use std::convert::Infallible;
use std::sync::mpsc;

pub const MAX_MEMBERSHIPS: usize = 4_096;
pub const BATCH_SIZE: usize = 128;
// 9999-12-31T23:59:59Z
const MAX_UTC_SECS: i64 = 253_402_300_799;

/// A server-issued opaque ID for one grant in one channel. Never reuse it
/// across grants or substitute a user ID, address or invitation token.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct MembershipKey {
    pub tenant_id: i64,
    pub membership_id: i64,
}

#[derive(Clone, Copy)]
pub struct GuestMembership {
    pub key: MembershipKey,
    pub joined_at_secs: i64,
    /// Earliest applicable account, invitation grant or membership deadline.
    pub expires_at_secs: i64,
}

/// Current server decisions for this grant. Supply None if either decision
/// is unavailable, the grant has disappeared or the scope cannot be proven.
#[derive(Clone, Copy)]
pub struct GuestStatus {
    /// Use the key from the policy snapshot, independently of the lookup key.
    pub key: MembershipKey,
    pub suspended: bool,
    pub domain_blocked: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevocationReason {
    Expired,
    Suspended,
    DomainBlocked,
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SweepError {
    InvalidTenant,
    InvalidTime,
    InvalidMembership,
    DuplicateMembership,
    TooManyMemberships,
    AllocationFailed,
    AlreadyWatching,
    Revoked(RevocationReason),
}

/// Replays target the same grant. Deduplicate by key in the applying transaction.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Revocation {
    pub key: MembershipKey,
    pub reason: RevocationReason,
}

/// The only loggable projection. Each grant contributes to exactly one bucket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditReceipt {
    pub scanned_at_secs: i64,
    pub scanned: usize,
    pub retained: usize,
    pub expired: usize,
    pub suspended: usize,
    pub domain_blocked: usize,
    pub unavailable: usize,
}

#[must_use]
pub struct SweepPlan {
    pub audit: AuditReceipt,
    pub next_expiry_secs: Option<i64>,
    revocations: Vec<Revocation>,
}

impl SweepPlan {
    /// All evictions have already fired, including those in later batches.
    pub fn batches(&self) -> impl ExactSizeIterator<Item = &[Revocation]> {
        self.revocations.chunks(BATCH_SIZE)
    }
}

/// One dispatcher per grant. Close all its live transports on disconnection.
pub type Eviction = mpsc::Receiver<Infallible>;

struct Grant {
    membership: GuestMembership,
    revoked: Option<RevocationReason>,
    liveness: Option<mpsc::SyncSender<Infallible>>,
}

impl Grant {
    // Record the first reason permanently. Expiry wins simultaneous denials.
    fn evaluate(
        &mut self,
        now_secs: i64,
        status: impl FnOnce(MembershipKey) -> Option<GuestStatus>,
    ) -> Option<RevocationReason> {
        if self.revoked.is_none() {
            self.revoked = if now_secs >= self.membership.expires_at_secs {
                Some(RevocationReason::Expired)
            } else {
                let key = self.membership.key;
                match status(key).filter(|s| s.key == key) {
                    None => Some(RevocationReason::Unavailable),
                    Some(s) if s.suspended => Some(RevocationReason::Suspended),
                    Some(s) if s.domain_blocked => Some(RevocationReason::DomainBlocked),
                    Some(_) => None,
                }
            };
            if self.revoked.is_some() {
                self.liveness = None;
            }
        }
        self.revoked
    }
}

pub struct GuestExpirySweep {
    tenant_id: i64,
    last_secs: i64,
    grants: Vec<Grant>,
}

impl GuestExpirySweep {
    /// Bind the authenticated tenant independently of the supplied rows.
    pub fn new(
        tenant_id: i64,
        now_secs: i64,
        memberships: &[GuestMembership],
    ) -> Result<Self, SweepError> {
        if tenant_id <= 0 {
            return Err(SweepError::InvalidTenant);
        }
        if !(0..=MAX_UTC_SECS).contains(&now_secs) {
            return Err(SweepError::InvalidTime);
        }
        if memberships.len() > MAX_MEMBERSHIPS {
            return Err(SweepError::TooManyMemberships);
        }
        let mut grants = Vec::new();
        grants
            .try_reserve_exact(memberships.len())
            .map_err(|_| SweepError::AllocationFailed)?;
        for &membership in memberships {
            if membership.key.tenant_id != tenant_id {
                return Err(SweepError::InvalidTenant);
            }
            if membership.key.membership_id <= 0 {
                return Err(SweepError::InvalidMembership);
            }
            if !(0..=now_secs).contains(&membership.joined_at_secs)
                || membership.expires_at_secs <= membership.joined_at_secs
                || membership.expires_at_secs > MAX_UTC_SECS
            {
                return Err(SweepError::InvalidTime);
            }
            grants.push(Grant {
                membership,
                revoked: None,
                liveness: None,
            });
        }
        grants.sort_unstable_by_key(|g| g.membership.key.membership_id);
        if grants
            .chunk_by(|a, b| a.membership.key == b.membership.key)
            .any(|group| group.len() > 1)
        {
            return Err(SweepError::DuplicateMembership);
        }
        Ok(Self {
            tenant_id,
            last_secs: now_secs,
            grants,
        })
    }

    fn advance(&mut self, now_secs: i64) -> Result<(), SweepError> {
        if !(self.last_secs..=MAX_UTC_SECS).contains(&now_secs) {
            // A bad clock cannot establish liveness, even for idle dispatchers.
            for grant in &mut self.grants {
                grant.liveness = None;
            }
            return Err(SweepError::InvalidTime);
        }
        self.last_secs = now_secs;
        Ok(())
    }

    fn live_grant(
        &mut self,
        key: MembershipKey,
        now_secs: i64,
        status: Option<GuestStatus>,
    ) -> Result<&mut Grant, SweepError> {
        if key.tenant_id != self.tenant_id {
            return Err(SweepError::InvalidTenant);
        }
        let index = self
            .grants
            .binary_search_by_key(&key.membership_id, |g| g.membership.key.membership_id)
            .map_err(|_| SweepError::InvalidMembership)?;
        self.advance(now_secs)?;
        let grant = self
            .grants
            .get_mut(index)
            .ok_or(SweepError::InvalidMembership)?;
        if let Some(reason) = grant.evaluate(now_secs, |_| status) {
            return Err(SweepError::Revoked(reason));
        }
        Ok(grant)
    }

    pub fn watch(
        &mut self,
        key: MembershipKey,
        now_secs: i64,
        status: Option<GuestStatus>,
    ) -> Result<Eviction, SweepError> {
        let grant = self.live_grant(key, now_secs, status)?;
        if grant.liveness.is_some() {
            return Err(SweepError::AlreadyWatching);
        }
        let (sender, receiver) = mpsc::sync_channel(0);
        grant.liveness = Some(sender);
        Ok(receiver)
    }

    /// Check immediately before dispatch, alongside normal Chat authorization.
    pub fn check(
        &mut self,
        key: MembershipKey,
        now_secs: i64,
        status: Option<GuestStatus>,
    ) -> Result<(), SweepError> {
        self.live_grant(key, now_secs, status).map(|_| ())
    }

    /// Resolve current policy from one consistent server snapshot. Include
    /// earlier denials on retries until a committed replacement snapshot arrives.
    pub fn sweep(
        &mut self,
        now_secs: i64,
        mut status: impl FnMut(MembershipKey) -> Option<GuestStatus>,
    ) -> Result<SweepPlan, SweepError> {
        self.advance(now_secs)?;
        let mut next_expiry_secs: Option<i64> = None;
        for grant in &mut self.grants {
            if grant.evaluate(now_secs, &mut status).is_none() {
                let expiry = grant.membership.expires_at_secs;
                next_expiry_secs = Some(next_expiry_secs.map_or(expiry, |at| at.min(expiry)));
            }
        }
        // Disconnect before any fallible receipt allocation. Retrying is safe.
        let revoked = self.grants.iter().filter_map(|grant| {
            grant.revoked.map(|reason| Revocation {
                key: grant.membership.key,
                reason,
            })
        });
        let mut revocations = Vec::new();
        revocations
            .try_reserve_exact(revoked.clone().count())
            .map_err(|_| SweepError::AllocationFailed)?;
        revocations.extend(revoked);
        let count = |reason| revocations.iter().filter(|r| r.reason == reason).count();
        let audit = AuditReceipt {
            scanned_at_secs: now_secs,
            scanned: self.grants.len(),
            retained: self.grants.iter().filter(|g| g.revoked.is_none()).count(),
            expired: count(RevocationReason::Expired),
            suspended: count(RevocationReason::Suspended),
            domain_blocked: count(RevocationReason::DomainBlocked),
            unavailable: count(RevocationReason::Unavailable),
        };
        Ok(SweepPlan {
            audit,
            next_expiry_secs,
            revocations,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mpsc::TryRecvError::{Disconnected, Empty};
    use RevocationReason::{DomainBlocked, Expired, Suspended, Unavailable};

    const ACTIVE: GuestStatus = GuestStatus {
        key: MembershipKey {
            tenant_id: 7,
            membership_id: 1,
        },
        suspended: false,
        domain_blocked: false,
    };
    const BLOCKED: GuestStatus = GuestStatus {
        domain_blocked: true,
        ..ACTIVE
    };
    const SUSPENDED: GuestStatus = GuestStatus {
        suspended: true,
        ..ACTIVE
    };

    fn row(id: i64, expires_at_secs: i64) -> GuestMembership {
        GuestMembership {
            key: MembershipKey {
                tenant_id: 7,
                membership_id: id,
            },
            joined_at_secs: 0,
            expires_at_secs,
        }
    }

    fn active(key: MembershipKey) -> Option<GuestStatus> {
        Some(GuestStatus { key, ..ACTIVE })
    }

    #[test]
    fn dispatch_evicts_at_the_deadline_without_waiting_for_a_sweep() -> Result<(), SweepError> {
        let guest = row(1, 10);
        let mut fence = GuestExpirySweep::new(7, 0, &[guest])?;
        let signal = fence.watch(guest.key, 0, Some(ACTIVE))?;
        fence.check(guest.key, 9, Some(ACTIVE))?;
        assert_eq!(signal.try_recv(), Err(Empty));
        assert_eq!(
            fence.check(guest.key, 10, Some(ACTIVE)),
            Err(SweepError::Revoked(Expired))
        );
        assert_eq!(signal.try_recv(), Err(Disconnected));
        assert_eq!(
            fence.check(guest.key, 9, Some(ACTIVE)),
            Err(SweepError::InvalidTime)
        );
        assert_eq!(
            fence.watch(guest.key, 11, Some(ACTIVE)).err(),
            Some(SweepError::Revoked(Expired))
        );
        let plan = fence.sweep(11, active)?;
        assert_eq!(plan.audit.expired, 1);
        assert_eq!(plan.next_expiry_secs, None);
        Ok(())
    }

    #[test]
    fn every_denial_disconnects_immediately_and_cannot_be_reversed() -> Result<(), SweepError> {
        let guest = row(1, 50);
        for (status, reason) in [
            (Some(SUSPENDED), Suspended),
            (Some(BLOCKED), DomainBlocked),
            (None, Unavailable),
        ] {
            let mut fence = GuestExpirySweep::new(7, 1, &[guest])?;
            let signal = fence.watch(guest.key, 1, Some(ACTIVE))?;
            for current in [status, Some(ACTIVE)] {
                assert_eq!(
                    fence.check(guest.key, 1, current),
                    Err(SweepError::Revoked(reason))
                );
                assert_eq!(signal.try_recv(), Err(Disconnected));
            }
            let plan = fence.sweep(50, active)?;
            assert!(
                plan.revocations
                    == [Revocation {
                        key: guest.key,
                        reason
                    }]
            );
        }
        Ok(())
    }

    #[test]
    fn mixed_snapshot_evicts_idle_guests_and_projects_only_counts() -> Result<(), SweepError> {
        let rows = [
            row(6, 50),
            row(3, 30),
            row(5, 40),
            row(4, 20),
            row(2, 20),
            row(1, 10),
        ];
        let mut fence = GuestExpirySweep::new(7, 0, &rows)?;
        let mut signals = Vec::new();
        for guest in rows {
            signals.push((guest.key, fence.watch(guest.key, 0, active(guest.key))?));
        }
        let mut lookups = Vec::new();
        let plan = fence.sweep(10, |key| {
            lookups.push(key.membership_id);
            match key.membership_id {
                2 => Some(GuestStatus {
                    key,
                    suspended: true,
                    ..BLOCKED
                }),
                3 => Some(GuestStatus { key, ..BLOCKED }),
                4 => None,
                _ => active(key),
            }
        })?;
        assert_eq!(lookups, [2, 3, 4, 5, 6]);
        assert_eq!(plan.next_expiry_secs, Some(40));
        assert_eq!(
            plan.audit,
            AuditReceipt {
                scanned_at_secs: 10,
                scanned: 6,
                retained: 2,
                expired: 1,
                suspended: 1,
                domain_blocked: 1,
                unavailable: 1,
            }
        );
        let actions: Vec<_> = plan
            .batches()
            .flatten()
            .map(|r| (r.key.tenant_id, r.key.membership_id, r.reason))
            .collect();
        assert_eq!(
            actions,
            [
                (7, 1, Expired),
                (7, 2, Suspended),
                (7, 3, DomainBlocked),
                (7, 4, Unavailable)
            ]
        );
        for (key, signal) in &signals {
            let expected = if key.membership_id <= 4 {
                Disconnected
            } else {
                Empty
            };
            assert_eq!(signal.try_recv(), Err(expected));
        }
        let replay = fence.sweep(10, active)?;
        assert_eq!(replay.audit, plan.audit);
        assert!(replay.revocations == plan.revocations);
        drop(fence);
        for (_, signal) in signals {
            assert_eq!(signal.try_recv(), Err(Disconnected));
        }
        Ok(())
    }

    #[test]
    fn scope_and_duplicate_checks_cover_the_whole_snapshot() -> Result<(), SweepError> {
        let guest = row(1, 10);
        let mut foreign = guest;
        foreign.key.tenant_id = 8;
        assert_eq!(
            GuestExpirySweep::new(0, 1, &[]).err(),
            Some(SweepError::InvalidTenant)
        );
        for (bad, error) in [
            (foreign, SweepError::InvalidTenant),
            (row(0, 10), SweepError::InvalidMembership),
            (row(-1, 10), SweepError::InvalidMembership),
            (row(1, 11), SweepError::DuplicateMembership),
        ] {
            let mut rows: Vec<_> = (1..=200).map(|id| row(id, 1)).collect();
            rows.push(bad);
            assert_eq!(GuestExpirySweep::new(7, 2, &rows).err(), Some(error));
        }
        let mut fence = GuestExpirySweep::new(7, 0, &[guest])?;
        let signal = fence.watch(guest.key, 0, Some(ACTIVE))?;
        assert_eq!(
            fence.watch(guest.key, 0, Some(ACTIVE)).err(),
            Some(SweepError::AlreadyWatching)
        );
        assert_eq!(
            fence.check(foreign.key, 10, Some(BLOCKED)),
            Err(SweepError::InvalidTenant)
        );
        assert_eq!(
            fence.check(row(2, 10).key, 10, None),
            Err(SweepError::InvalidMembership)
        );
        fence.check(guest.key, 1, Some(ACTIVE))?;
        assert_eq!(signal.try_recv(), Err(Empty));
        Ok(())
    }

    #[test]
    fn a_clear_decision_for_another_tenant_or_grant_cannot_keep_access() -> Result<(), SweepError> {
        let guest = row(1, 10);
        let foreign = MembershipKey {
            tenant_id: 8,
            ..guest.key
        };
        for wrong_key in [foreign, row(2, 10).key] {
            let mut fence = GuestExpirySweep::new(7, 0, &[guest])?;
            let signal = fence.watch(guest.key, 0, Some(ACTIVE))?;
            let plan = fence.sweep(1, |_| active(wrong_key))?;
            assert_eq!(signal.try_recv(), Err(Disconnected));
            assert_eq!(plan.audit.unavailable, 1);
            assert_eq!(plan.audit.retained, 0);
            assert!(plan.revocations.iter().all(|r| r.key == guest.key));
        }
        Ok(())
    }

    #[test]
    fn invalid_or_regressing_clocks_close_idle_dispatchers() -> Result<(), SweepError> {
        let guest = row(1, MAX_UTC_SECS);
        for now in [i64::MIN, -1, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(
                GuestExpirySweep::new(7, now, &[]).err(),
                Some(SweepError::InvalidTime)
            );
        }
        for now in [0, -1, MAX_UTC_SECS + 1, i64::MAX] {
            let mut fence = GuestExpirySweep::new(7, 1, &[guest])?;
            let signal = fence.watch(guest.key, 1, Some(ACTIVE))?;
            assert_eq!(
                fence.sweep(now, active).err(),
                Some(SweepError::InvalidTime)
            );
            assert_eq!(signal.try_recv(), Err(Disconnected));
        }
        let mut fence = GuestExpirySweep::new(7, MAX_UTC_SECS, &[guest])?;
        assert_eq!(fence.sweep(MAX_UTC_SECS, |_| None)?.audit.expired, 1);
        Ok(())
    }

    #[test]
    fn reject_invalid_utc_membership_intervals() {
        for (joined_at_secs, expires_at_secs) in [
            (-1, 5),
            (3, 5),
            (2, 2),
            (2, 1),
            (0, 0),
            (0, MAX_UTC_SECS + 1),
            (0, i64::MAX),
        ] {
            let guest = GuestMembership {
                joined_at_secs,
                ..row(1, expires_at_secs)
            };
            assert_eq!(
                GuestExpirySweep::new(7, 2, &[guest]).err(),
                Some(SweepError::InvalidTime)
            );
        }
    }

    #[test]
    fn later_batches_never_delay_disconnect_or_drop_a_target() -> Result<(), SweepError> {
        let mut rows: Vec<_> = (1..=MAX_MEMBERSHIPS)
            .rev()
            .map(|id| row(i64::try_from(id).unwrap(), 2))
            .collect();
        let mut fence = GuestExpirySweep::new(7, 0, &rows)?;
        let last_key = rows.first().unwrap().key;
        let last = fence.watch(last_key, 1, active(last_key))?;
        let plan = fence.sweep(2, active)?;
        assert_eq!(last.try_recv(), Err(Disconnected));
        assert_eq!(plan.audit.expired, MAX_MEMBERSHIPS);
        assert_eq!(plan.batches().len(), MAX_MEMBERSHIPS.div_ceil(BATCH_SIZE));
        assert!(plan.batches().all(|batch| batch.len() <= BATCH_SIZE));
        assert!(plan
            .batches()
            .flatten()
            .map(|r| r.key)
            .eq(rows.iter().rev().map(|r| r.key)));
        rows.push(row(i64::MAX, 2));
        assert_eq!(
            GuestExpirySweep::new(7, 0, &rows).err(),
            Some(SweepError::TooManyMemberships)
        );
        let empty = GuestExpirySweep::new(7, 0, &[])?.sweep(0, |_| None)?;
        assert_eq!(empty.audit.scanned, 0);
        assert_eq!(empty.batches().len(), 0);
        assert_eq!(empty.next_expiry_secs, None);
        Ok(())
    }
}

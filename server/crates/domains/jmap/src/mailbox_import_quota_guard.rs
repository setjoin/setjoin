//! In-memory reservations for strictly decoded Email/import calls. Share one
//! guard across a tenant's physical mailboxes. Seed from a complete snapshot,
//! including outstanding reservations. Only account, blob and folder selectors
//! come from the request. Resolve all other facts from current server state.
//!
//! Success spends both budgets for this guard's lifetime, even on an unknown
//! commit outcome. Reconcile only from authoritative state. The writer must
//! recheck ownership, ACLs, fences and quota under lock with the durable import.
#![forbid(unsafe_code)]

use crate::email_set_batch_cap_guard::{MAX_MIME_BYTES, MAX_OBJECTS};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use sha2::{digest::CtOutput, Sha256};
use std::collections::{HashMap, HashSet};

pub const MAX_MAILBOXES_PER_TENANT: usize = 1_024;
pub const MAX_BATCH_BYTES: u64 = 2 * 1024 * 1024 * 1024;
/// Total JMAP mailbox references across the entire call.
pub const MAX_FOLDER_REFS: usize = 4_096;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub owner: ActorId,
    pub generation: Generation,
}

struct Access {
    binding: Binding,
    guest: bool,
    impersonated: bool,
    agent: bool,
    owner: bool,
}

impl Access {
    fn require_direct_user(&self, tenant_id: i64, account_id: MailboxId) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || !self.owner
            || self.binding.tenant_id != tenant_id
            || self.binding.account_id != account_id
            || self.binding.generation == Generation(0)
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fence {
    QuotaBlocked,
    Held,
    Revoked,
}

/// Fixed categories only. Never include request text, identifiers, positions
/// or partial usage in diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Fenced(Fence),
    InvalidTime,
    InvalidPolicy,
    InvalidBatch,
    BlobTooLarge,
    BatchTooLarge,
    MailboxQuota,
    TenantQuota,
    Overflow,
    Capacity,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub bytes: u64,
    pub blobs: u64,
}

impl Usage {
    fn add(self, other: Self) -> Result<Self, Denial> {
        // Both the in-memory addition and the eventual bigint must fit.
        let sum = |a: u64, b: u64| {
            a.checked_add(b)
                .filter(|&n| i64::try_from(n).is_ok())
                .ok_or(Denial::Overflow)
        };
        Ok(Self {
            bytes: sum(self.bytes, other.bytes)?,
            blobs: sum(self.blobs, other.blobs)?,
        })
    }
}

#[derive(Clone, Copy)]
pub struct Quota {
    pub used: Usage,
    pub reserved: Usage,
    pub limit: Usage,
}

impl Quota {
    fn validate(self) -> Result<(), Denial> {
        // Zero is never an unlimited quota.
        if !(1..=i64::MAX as u64).contains(&self.limit.bytes)
            || !(1..=i64::MAX as u64).contains(&self.limit.blobs)
        {
            return Err(Denial::InvalidPolicy);
        }
        self.used.add(self.reserved)?;
        Ok(())
    }

    fn project(self, charge: Usage, exceeded: Denial) -> Result<Usage, Denial> {
        let reserved = self.reserved.add(charge)?;
        let total = self.used.add(reserved)?;
        if total.bytes > self.limit.bytes || total.blobs > self.limit.blobs {
            return Err(exceeded);
        }
        Ok(reserved)
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_blobs: usize,
    pub max_blob_bytes: u64,
    pub max_batch_bytes: u64,
}

impl Limits {
    fn validate(self) -> Result<(), Denial> {
        if !(1..=MAX_OBJECTS).contains(&self.max_blobs)
            || !(1..=MAX_MIME_BYTES).contains(&self.max_blob_bytes)
            || !(self.max_blob_bytes..=MAX_BATCH_BYTES).contains(&self.max_batch_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Account {
    pub binding: Binding,
    pub quota: Quota,
    pub fence: Option<Fence>,
}

/// Current authority. Supply a fence for an explicit terminal observation,
/// even when other evidence is unavailable. Only confirmed clear and writable
/// accounts may import. The deadline is exclusive, in Unix seconds.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub fence: Option<Fence>,
    pub writable: bool,
    pub valid_until: i64,
    pub limits: Limits,
}

/// Evidence for an owned, readable blob, including its measured stored size.
#[derive(Clone, Copy)]
pub struct Blob {
    pub binding: Binding,
    pub sha256: [u8; 32],
    pub bytes: u64,
}

#[derive(Clone, Copy)]
pub struct FolderGrant {
    pub binding: Binding,
    pub folder_id: i64,
    /// Effective mayAddItems after inherited and explicit denies.
    pub may_add_items: bool,
}

#[derive(Clone, Copy)]
pub struct Target {
    pub folder_id: i64,
    pub grant: Option<FolderGrant>,
}

#[derive(Clone, Copy)]
pub struct Import<'a> {
    pub blob_id: [u8; 32],
    pub verified: Option<Blob>,
    pub targets: &'a [Target],
}

fn measure(binding: Binding, limits: Limits, batch: &[Import<'_>]) -> Result<Usage, Denial> {
    limits.validate()?;
    if batch.is_empty() || batch.len() > limits.max_blobs {
        return Err(Denial::InvalidBatch);
    }

    let mut remaining = MAX_FOLDER_REFS;
    let mut folders = HashSet::new();
    for item in batch {
        remaining = remaining
            .checked_sub(item.targets.len())
            .ok_or(Denial::InvalidBatch)?;
        if item.targets.is_empty() {
            return Err(Denial::InvalidBatch);
        }
        folders.clear();
        folders
            .try_reserve(item.targets.len())
            .map_err(|_| Denial::Capacity)?;
        for target in item.targets {
            let grant = target.grant.ok_or(Denial::Forbidden)?;
            if grant.binding != binding
                || target.folder_id <= 0
                || target.folder_id != grant.folder_id
                || !grant.may_add_items
                || !folders.insert(target.folder_id)
            {
                return Err(Denial::Forbidden);
            }
        }
        let blob = item.verified.ok_or(Denial::Forbidden)?;
        let id = CtOutput::<Sha256>::new(item.blob_id.into());
        if blob.binding != binding
            || id == CtOutput::new([0; 32].into())
            || id != CtOutput::new(blob.sha256.into())
        {
            return Err(Denial::Forbidden);
        }
    }

    // Withhold size diagnostics until every grant has passed. Repeated blob
    // references consume separate messages, regardless of storage deduplication.
    let mut charge = Usage::default();
    for item in batch {
        let bytes = item.verified.ok_or(Denial::Forbidden)?.bytes;
        if bytes == 0 {
            return Err(Denial::InvalidBatch);
        }
        if bytes > limits.max_blob_bytes {
            return Err(Denial::BlobTooLarge);
        }
        charge = charge.add(Usage { bytes, blobs: 1 })?;
    }
    if charge.bytes > limits.max_batch_bytes {
        return Err(Denial::BatchTooLarge);
    }
    Ok(charge)
}

pub struct MailboxImportQuotaGuard {
    tenant_id: i64,
    tenant: Quota,
    accounts: HashMap<MailboxId, Account>,
}

impl MailboxImportQuotaGuard {
    /// A fixed roster keeps a slot for every latch. Requests cannot create,
    /// evict or replace mailbox state. Tenant usage includes all mailboxes.
    pub fn new(tenant_id: i64, tenant: Quota, roster: &[Account]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::Forbidden);
        }
        if roster.len() > MAX_MAILBOXES_PER_TENANT {
            return Err(Denial::Capacity);
        }
        tenant.validate()?;
        let mut used = Usage::default();
        let mut reserved = Usage::default();
        let mut accounts = HashMap::new();
        accounts
            .try_reserve(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for account in roster {
            let binding = account.binding;
            if binding.tenant_id != tenant_id || binding.generation == Generation(0) {
                return Err(Denial::Forbidden);
            }
            account.quota.validate()?;
            used = used.add(account.quota.used)?;
            reserved = reserved.add(account.quota.reserved)?;
            if accounts.insert(binding.account_id, *account).is_some() {
                return Err(Denial::Forbidden);
            }
        }
        if used.bytes > tenant.used.bytes
            || used.blobs > tenant.used.blobs
            || reserved.bytes > tenant.reserved.bytes
            || reserved.blobs > tenant.reserved.blobs
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            tenant,
            accounts,
        })
    }

    /// Only matching evidence can set a fence. The first terminal state wins.
    pub fn observe_fence(&mut self, binding: Binding, fence: Fence) -> Result<(), Denial> {
        self.bound_account(binding)?.fence.get_or_insert(fence);
        Ok(())
    }

    fn bound_account(&mut self, binding: Binding) -> Result<&mut Account, Denial> {
        if binding.tenant_id != self.tenant_id || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        self.accounts
            .get_mut(&binding.account_id)
            .filter(|account| account.binding == binding)
            .ok_or(Denial::Forbidden)
    }

    /// Reserve the entire call against both quotas, or neither. Both sealed
    /// principals must come from the same current direct owner session.
    pub fn reserve(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        account_id: MailboxId,
        live: Live,
        batch: &[Import<'_>],
        now: i64,
    ) -> Result<Usage, Denial> {
        let access = Access {
            binding: Binding {
                tenant_id: user.domain_id().ok_or(Denial::Forbidden)?,
                account_id: mailbox.mailbox(),
                owner: user.user(),
                generation: user.generation(),
            },
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some() || mailbox.impersonator().is_some(),
            agent: user.agent_grant_id().is_some() || mailbox.agent_grant_id().is_some(),
            owner: mailbox.actor() == user.user()
                && mailbox.generation() == user.generation()
                && mailbox.authority().is_owner(),
        };
        self.reserve_for(access, account_id, live, batch, now)
    }

    fn reserve_for(
        &mut self,
        access: Access,
        account_id: MailboxId,
        live: Live,
        batch: &[Import<'_>],
        now: i64,
    ) -> Result<Usage, Denial> {
        access.require_direct_user(self.tenant_id, account_id)?;
        if access.binding != live.binding {
            return Err(Denial::Forbidden);
        }

        // Only the bound latch is consulted before clock validation. Neither
        // an expired snapshot nor malformed limits can suppress a terminal fact.
        let tenant = self.tenant;
        let account = self.bound_account(live.binding)?;
        if let Some(fence) = account.fence {
            return Err(Denial::Fenced(fence));
        }
        if let Some(fence) = live.fence {
            account.fence = Some(fence);
            return Err(Denial::Fenced(fence));
        }
        if now < 0 || now >= live.valid_until {
            return Err(Denial::InvalidTime);
        }
        if !live.writable {
            return Err(Denial::Forbidden);
        }

        let charge = measure(live.binding, live.limits, batch)?;
        let mailbox_reserved = account.quota.project(charge, Denial::MailboxQuota)?;
        let tenant_reserved = tenant.project(charge, Denial::TenantQuota)?;
        account.quota.reserved = mailbox_reserved;
        self.tenant.reserved = tenant_reserved;
        Ok(charge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_blobs: 2,
        max_blob_bytes: 5,
        max_batch_bytes: 8,
    };
    const ZERO: Usage = Usage { bytes: 0, blobs: 0 };
    const ONE: Usage = Usage { bytes: 4, blobs: 1 };
    const TWO: Usage = Usage { bytes: 8, blobs: 2 };
    const QUOTA: Quota = Quota {
        used: ZERO,
        reserved: ZERO,
        limit: TWO,
    };

    fn binding(id: i64) -> Binding {
        Binding {
            tenant_id: 1,
            account_id: MailboxId::new(id).unwrap(),
            owner: ActorId::new(42).unwrap(),
            generation: Generation(3),
        }
    }

    fn access(binding: Binding) -> Access {
        Access {
            binding,
            guest: false,
            impersonated: false,
            agent: false,
            owner: true,
        }
    }

    fn account(binding: Binding) -> Account {
        Account {
            binding,
            quota: QUOTA,
            fence: None,
        }
    }

    fn live(binding: Binding) -> Live {
        Live {
            binding,
            fence: None,
            writable: true,
            valid_until: 50,
            limits: LIMITS,
        }
    }

    fn guard() -> MailboxImportQuotaGuard {
        MailboxImportQuotaGuard::new(1, QUOTA, &[account(binding(7)), account(binding(8))]).unwrap()
    }

    fn folder(binding: Binding, folder_id: i64) -> Target {
        Target {
            folder_id,
            grant: Some(FolderGrant {
                binding,
                folder_id,
                may_add_items: true,
            }),
        }
    }

    fn item(binding: Binding, targets: &[Target]) -> Import<'_> {
        Import {
            blob_id: [7; 32],
            verified: Some(Blob {
                binding,
                sha256: [7; 32],
                bytes: 4,
            }),
            targets,
        }
    }

    fn reserve(
        guard: &mut MailboxImportQuotaGuard,
        state: Live,
        batch: &[Import<'_>],
    ) -> Result<Usage, Denial> {
        guard.reserve_for(
            access(state.binding),
            state.binding.account_id,
            state,
            batch,
            0,
        )
    }

    #[test]
    fn direct_owner_and_exact_binding_required_before_latching_or_diagnostics() {
        let mut guard = guard();
        let b = binding(7);
        let blocked = Live {
            fence: Some(Fence::Held),
            ..live(b)
        };
        for actor in [
            Access {
                guest: true,
                ..access(b)
            },
            Access {
                impersonated: true,
                ..access(b)
            },
            Access {
                agent: true,
                ..access(b)
            },
            Access {
                owner: false,
                ..access(b)
            },
            access(binding(8)),
        ] {
            assert_eq!(
                guard.reserve_for(actor, b.account_id, blocked, &[], -1),
                Err(Denial::Forbidden)
            );
        }
        for other in [
            Binding { tenant_id: 2, ..b },
            Binding {
                owner: ActorId::new(43).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
            binding(9),
        ] {
            let foreign = Live {
                binding: other,
                ..blocked
            };
            assert_eq!(reserve(&mut guard, foreign, &[]), Err(Denial::Forbidden));
            assert_eq!(
                guard.observe_fence(other, Fence::Held),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                guard.reserve_for(access(b), b.account_id, foreign, &[], 0),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(guard.accounts[&b.account_id].fence, None);
        assert_eq!(guard.tenant.reserved, ZERO);
    }

    #[test]
    fn terminal_evidence_survives_bad_clocks_expiry_policy_and_later_clearance() {
        let b = binding(7);
        for fence in [Fence::QuotaBlocked, Fence::Held, Fence::Revoked] {
            for now in [-1, 50, i64::MAX] {
                let mut guard = guard();
                let invalid = Live {
                    writable: false,
                    limits: Limits {
                        max_blobs: 0,
                        ..LIMITS
                    },
                    fence: Some(fence),
                    ..live(b)
                };
                let denied = Err(Denial::Fenced(fence));
                assert_eq!(
                    guard.reserve_for(access(b), b.account_id, invalid, &[], now),
                    denied
                );
                guard.observe_fence(b, Fence::Revoked).unwrap();
                let stale = Live {
                    fence: None,
                    ..invalid
                };
                assert_eq!(
                    guard.reserve_for(access(b), b.account_id, stale, &[], -1),
                    denied
                );
                assert_eq!(
                    reserve(&mut guard, live(b), &[item(b, &[folder(b, 1)])]),
                    denied
                );
                assert_eq!(guard.tenant.reserved, ZERO);
                let other = binding(8);
                assert_eq!(
                    reserve(&mut guard, live(other), &[item(other, &[folder(other, 1)])]),
                    Ok(ONE)
                );
            }
        }
    }

    #[test]
    fn time_and_writability_precede_batch_inspection() {
        let mut guard = guard();
        let b = binding(7);
        for now in [-1, 50] {
            assert_eq!(
                guard.reserve_for(access(b), b.account_id, live(b), &[], now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(
            reserve(
                &mut guard,
                Live {
                    writable: false,
                    ..live(b)
                },
                &[]
            ),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.tenant.reserved, ZERO);
    }

    #[test]
    fn every_folder_and_blob_must_match_before_any_size_diagnostic() {
        let mut guard = guard();
        let b = binding(7);
        let targets = [folder(b, 1), folder(b, 2)];
        let good = item(b, &targets);
        let blob = good.verified.unwrap();
        let oversized = Import {
            verified: Some(Blob { bytes: 6, ..blob }),
            ..good
        };
        let denied = Err(Denial::Forbidden);
        for bad in [
            Target {
                grant: None,
                ..folder(b, 2)
            },
            folder(binding(8), 2),
            folder(b, 0),
            folder(b, 1),
            Target {
                folder_id: 3,
                ..folder(b, 2)
            },
            Target {
                folder_id: 2,
                grant: Some(FolderGrant {
                    binding: b,
                    folder_id: 2,
                    may_add_items: false,
                }),
            },
        ] {
            assert_eq!(
                reserve(
                    &mut guard,
                    live(b),
                    &[oversized, item(b, &[folder(b, 1), bad])]
                ),
                denied
            );
        }
        for bad in [
            Import {
                verified: None,
                ..good
            },
            Import {
                verified: Some(Blob {
                    binding: binding(8),
                    ..blob
                }),
                ..good
            },
            Import {
                blob_id: [8; 32],
                ..good
            },
            Import {
                blob_id: [0; 32],
                verified: Some(Blob {
                    sha256: [0; 32],
                    ..blob
                }),
                ..good
            },
        ] {
            let result = reserve(&mut guard, live(b), &[oversized, bad]);
            assert_eq!(result, denied);
            assert_eq!(format!("{result:?}"), "Err(Forbidden)");
        }
        assert_eq!(guard.tenant.reserved, ZERO);
        assert_eq!(guard.accounts[&b.account_id].quota.reserved, ZERO);
    }

    #[test]
    fn request_bounds_and_repeated_references() {
        let mut guard = guard();
        let b = binding(7);
        let targets = [folder(b, 1), folder(b, 2)];
        let good = item(b, &targets);
        let sized = |bytes| Import {
            verified: Some(Blob {
                bytes,
                ..good.verified.unwrap()
            }),
            ..good
        };
        let invalid = Err(Denial::InvalidBatch);
        assert_eq!(reserve(&mut guard, live(b), &[]), invalid);
        assert_eq!(reserve(&mut guard, live(b), &[item(b, &[])]), invalid);
        assert_eq!(reserve(&mut guard, live(b), &[good; 3]), invalid);
        assert_eq!(reserve(&mut guard, live(b), &[sized(0)]), invalid);
        assert_eq!(
            reserve(&mut guard, live(b), &[sized(6)]),
            Err(Denial::BlobTooLarge)
        );
        assert_eq!(
            reserve(&mut guard, live(b), &[sized(5), good]),
            Err(Denial::BatchTooLarge)
        );
        let many: Vec<_> = (1..=MAX_FOLDER_REFS as i64)
            .map(|id| folder(b, id))
            .collect();
        assert_eq!(
            reserve(&mut guard, live(b), &[item(b, &many), good]),
            invalid
        );
        assert_eq!(reserve(&mut guard, live(b), &[good, good]), Ok(TWO));
        assert_eq!(guard.tenant.reserved, TWO);
        assert_eq!(guard.accounts[&b.account_id].quota.reserved, TWO);
    }

    #[test]
    fn both_dimensions_include_used_and_pending_with_no_partial_charges() {
        let a = binding(7);
        let b = binding(8);
        for limit in [
            Usage {
                bytes: 11,
                blobs: 4,
            },
            Usage {
                bytes: 16,
                blobs: 2,
            },
        ] {
            let tight = Quota {
                used: ONE,
                reserved: ONE,
                limit,
            };
            let roomy = Quota {
                limit: Usage {
                    bytes: 16,
                    blobs: 4,
                },
                ..tight
            };
            for (mailbox, tenant, denial) in [
                (tight, roomy, Denial::MailboxQuota),
                (roomy, tight, Denial::TenantQuota),
            ] {
                let roster = [
                    Account {
                        quota: mailbox,
                        ..account(a)
                    },
                    account(b),
                ];
                let mut guard = MailboxImportQuotaGuard::new(1, tenant, &roster).unwrap();
                assert_eq!(
                    reserve(&mut guard, live(a), &[item(a, &[folder(a, 1)])]),
                    Err(denial)
                );
                assert_eq!(guard.tenant.reserved, ONE);
                assert_eq!(guard.accounts[&a.account_id].quota.reserved, ONE);
                assert_eq!(guard.accounts[&a.account_id].fence, None);
            }
        }
    }

    #[test]
    fn tenant_budget_spans_mailboxes_and_cannot_be_spent_twice() {
        let mut guard = guard();
        let a = binding(7);
        let b = binding(8);
        let targets = [folder(b, 1)];
        let batch = item(b, &targets);
        assert_eq!(
            reserve(&mut guard, live(a), &[item(a, &[folder(a, 1)])]),
            Ok(ONE)
        );
        assert_eq!(
            reserve(&mut guard, live(b), &[batch, batch]),
            Err(Denial::TenantQuota)
        );
        assert_eq!(guard.accounts[&b.account_id].quota.reserved, ZERO);
        assert_eq!(reserve(&mut guard, live(b), &[batch]), Ok(ONE));
        assert_eq!(
            reserve(&mut guard, live(b), &[batch]),
            Err(Denial::TenantQuota)
        );
        assert_eq!(guard.tenant.reserved, TWO);
        assert_eq!(guard.accounts[&b.account_id].quota.reserved, ONE);
    }

    #[test]
    fn invalid_limits_and_overflow_are_never_clamped() {
        let b = binding(7);
        let mut guard = guard();
        for limits in [
            Limits {
                max_blobs: 0,
                ..LIMITS
            },
            Limits {
                max_blobs: MAX_OBJECTS + 1,
                ..LIMITS
            },
            Limits {
                max_blob_bytes: 0,
                ..LIMITS
            },
            Limits {
                max_blob_bytes: MAX_MIME_BYTES + 1,
                max_batch_bytes: MAX_BATCH_BYTES,
                ..LIMITS
            },
            Limits {
                max_batch_bytes: 4,
                ..LIMITS
            },
            Limits {
                max_batch_bytes: MAX_BATCH_BYTES + 1,
                ..LIMITS
            },
        ] {
            let state = Live { limits, ..live(b) };
            assert_eq!(reserve(&mut guard, state, &[]), Err(Denial::InvalidPolicy));
        }
        for used in [
            Usage {
                bytes: i64::MAX as u64,
                blobs: 0,
            },
            Usage {
                bytes: 0,
                blobs: i64::MAX as u64,
            },
        ] {
            let quota = Quota { used, ..QUOTA };
            let mut guard = MailboxImportQuotaGuard::new(1, quota, &[account(b)]).unwrap();
            assert_eq!(
                reserve(&mut guard, live(b), &[item(b, &[folder(b, 1)])]),
                Err(Denial::Overflow)
            );
            assert_eq!(guard.accounts[&b.account_id].quota.reserved, ZERO);
            assert_eq!(guard.tenant.reserved, ZERO);
            let bad = Quota {
                reserved: ONE,
                ..quota
            };
            assert_eq!(
                MailboxImportQuotaGuard::new(1, bad, &[account(b)]).err(),
                Some(Denial::Overflow)
            );
        }
        for total in [
            Usage {
                bytes: u64::MAX,
                ..ZERO
            },
            Usage {
                blobs: u64::MAX,
                ..ZERO
            },
        ] {
            assert_eq!(total.add(ONE), Err(Denial::Overflow));
            assert_eq!(
                Quota {
                    used: total,
                    ..QUOTA
                }
                .validate(),
                Err(Denial::Overflow)
            );
        }
    }

    #[test]
    fn bounded_roster_and_consistent_snapshot_required() {
        let a = account(binding(7));
        let new =
            |tenant, roster: &[Account]| MailboxImportQuotaGuard::new(1, tenant, roster).err();
        assert_eq!(new(QUOTA, &[]), Some(Denial::Forbidden));
        assert_eq!(new(QUOTA, &[a, a]), Some(Denial::Forbidden));
        for binding in [
            Binding {
                tenant_id: 2,
                ..a.binding
            },
            Binding {
                generation: Generation(0),
                ..a.binding
            },
        ] {
            assert_eq!(new(QUOTA, &[account(binding)]), Some(Denial::Forbidden));
        }
        assert_eq!(
            new(QUOTA, &vec![a; MAX_MAILBOXES_PER_TENANT + 1]),
            Some(Denial::Capacity)
        );
        for quota in [
            Quota { used: ONE, ..QUOTA },
            Quota {
                reserved: ONE,
                ..QUOTA
            },
            Quota {
                limit: ZERO,
                ..QUOTA
            },
            Quota {
                limit: Usage {
                    bytes: u64::MAX,
                    blobs: 1,
                },
                ..QUOTA
            },
        ] {
            assert_eq!(
                new(QUOTA, &[Account { quota, ..a }]),
                Some(Denial::InvalidPolicy)
            );
        }
    }
}

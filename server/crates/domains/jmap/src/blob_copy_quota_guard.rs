//! All-or-nothing preflight for a decoded JMAP Blob/copy. Keep one guard per
//! source binding across destinations and retries. Restore terminal evidence
//! before reuse. Share the destination quota across all sources and actors.
//! Serialize the live checks and reservation with the authoritative writer,
//! which owns durable accounting, settlement and any storage effects.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest as _, Sha256};

/// The Blob/copy handler's raw ID ceiling and the blob upload ceiling.
pub const MAX_BLOBS: usize = 256;
pub const MAX_BLOB_BYTES: u64 = 100 << 20;
pub const MAX_BATCH_BYTES: u64 = MAX_BLOB_BYTES * MAX_BLOBS as u64;

/// Never include selectors, lookup results, positions or partial totals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    SourceClosed,
    InvalidClock,
    InvalidPolicy,
    InvalidBatch,
    TooLarge,
    OverQuota,
    Overflow,
    AllocationFailed,
}

/// Server-resolved mailbox tenant and the actor whose source ACL was checked.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct SourceBinding {
    pub tenant_id: i64,
    pub account: MailboxId,
    pub actor: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum SourceState {
    Readable,
    Revoked,
    Held,
    Unavailable,
}

/// Trusted source evidence, independent of request selectors. Only report
/// Readable for an enabled, explicitly authorized and unprotected source.
#[derive(Clone, Copy)]
pub struct LiveSource {
    pub binding: SourceBinding,
    pub state: SourceState,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub from_account_id: MailboxId,
    pub to_account_id: MailboxId,
    /// Original order, before deduplication. Each ID is lowercase SHA-256 hex.
    pub ids: &'a [&'a str],
}

/// Positive per-blob read and copy authorization from the selected source.
/// Return None on missing, protected, ambiguous or inaccessible attachments.
/// Report source revocations and holds separately through `LiveSource`.
#[derive(Clone, Copy)]
pub struct Blob {
    pub binding: SourceBinding,
    pub sha256: Digest,
    pub stored_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Limits {
    pub max_blobs: usize,
    pub max_blob_bytes: u64,
    pub max_batch_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Totals {
    pub blobs: u64,
    pub bytes: u64,
}

impl Totals {
    fn add(self, other: Self) -> Result<Self, Denial> {
        Ok(Self {
            blobs: self
                .blobs
                .checked_add(other.blobs)
                .ok_or(Denial::Overflow)?,
            bytes: self
                .bytes
                .checked_add(other.bytes)
                .ok_or(Denial::Overflow)?,
        })
    }
}

/// Trusted quota record for the enabled destination mailbox. Include all
/// outstanding reservations, even those made by other actors.
pub struct DestinationQuota {
    pub tenant_id: i64,
    pub account: MailboxId,
    pub limit: Totals,
    pub used: Totals,
    pub reserved: Totals,
}

impl DestinationQuota {
    fn check(&self, charge: Totals) -> Result<(), Denial> {
        let total = self.used.add(self.reserved)?.add(charge)?;
        if total.blobs > self.limit.blobs || total.bytes > self.limit.bytes {
            return Err(Denial::OverQuota);
        }
        Ok(())
    }
}

// Only project these facts from sealed principals for this request.
#[derive(Clone, Copy)]
struct Grant<'a> {
    actor: ActorId,
    generation: Generation,
    account: MailboxId,
    authority: &'a MailboxAuthority,
}

impl<'a> Grant<'a> {
    fn direct(mailbox: &'a MailboxPrincipal) -> Option<Self> {
        if mailbox.impersonator().is_some() || mailbox.agent_grant_id().is_some() {
            return None;
        }
        Some(Self {
            actor: mailbox.actor(),
            generation: mailbox.generation(),
            account: mailbox.mailbox(),
            authority: mailbox.authority(),
        })
    }

    fn matches(self, binding: SourceBinding, account: MailboxId) -> bool {
        self.actor == binding.actor
            && self.generation == binding.generation
            && self.account == account
    }
}

/// One attempt, including negative evidence when a principal cannot be minted.
/// The private fields prevent callers from substituting request identity data.
pub struct Access<'a> {
    live: LiveSource,
    domain_id: Option<i64>,
    actor: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
    source: Option<Grant<'a>>,
    destination: Option<Grant<'a>>,
}

impl<'a> Access<'a> {
    pub fn new(
        user: &'a UserPrincipal,
        live: LiveSource,
        source: Option<&'a MailboxPrincipal>,
        destination: Option<&'a MailboxPrincipal>,
    ) -> Self {
        Self {
            live,
            domain_id: user.domain_id(),
            actor: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            source: source.and_then(Grant::direct),
            destination: destination.and_then(Grant::direct),
        }
    }

    fn require_direct_user(&self, binding: SourceBinding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.actor != binding.actor
            || self.generation != binding.generation
            || self.generation == Generation(0)
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(&self, request: Request<'_>, quota: &DestinationQuota) -> Result<(), Denial> {
        let binding = self.live.binding;
        self.require_direct_user(binding)?;
        if binding.tenant_id != quota.tenant_id
            || binding.account != request.from_account_id
            || quota.account != request.to_account_id
            || !self
                .source
                .is_some_and(|g| g.matches(binding, binding.account) && g.authority.can_read())
            || !self
                .destination
                .is_some_and(|g| g.matches(binding, quota.account) && g.authority.can_mutate())
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

fn ct(id: Digest) -> CtOutput<Sha256> {
    CtOutput::new(id.0.into())
}

pub struct BlobCopyQuotaGuard {
    binding: SourceBinding,
    closed: bool,
}

impl BlobCopyQuotaGuard {
    pub fn new(binding: SourceBinding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            closed: false,
        })
    }

    /// A matching terminal observation survives failed calls, missing grants,
    /// invalid clocks and later stale Readable observations. No lookup here.
    pub fn observe(&mut self, live: LiveSource) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if self.closed || matches!(live.state, SourceState::Revoked | SourceState::Held) {
            self.closed = true;
            return Err(Denial::SourceClosed);
        }
        if live.state != SourceState::Readable {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Resolve each ID under the exact source ACL. Only a complete success
    /// changes reserved totals. The returned delta conveys no read authority.
    pub fn reserve(
        &mut self,
        access: Access<'_>,
        request: Request<'_>,
        quota: &mut DestinationQuota,
        limits: Limits,
        now: i64,
        mut resolve: impl FnMut(SourceBinding, Digest) -> Option<Blob>,
    ) -> Result<Totals, Denial> {
        self.observe(access.live)?;
        access.authorize(request, quota)?;
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        let valid_limit = 1..=i64::MAX as u64;
        if !(1..=MAX_BLOBS).contains(&limits.max_blobs)
            || !(1..=MAX_BATCH_BYTES).contains(&limits.max_batch_bytes)
            || !(1..=MAX_BLOB_BYTES).contains(&limits.max_blob_bytes)
            || limits.max_blob_bytes > limits.max_batch_bytes
            || !valid_limit.contains(&quota.limit.blobs)
            || !valid_limit.contains(&quota.limit.bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        if request.ids.is_empty() || request.ids.len() > limits.max_blobs {
            return Err(Denial::InvalidBatch);
        }
        let mut charge = Totals {
            blobs: u64::try_from(request.ids.len()).map_err(|_| Denial::Overflow)?,
            bytes: 0,
        };
        quota.check(charge)?;

        // Validate the whole bounded list before the first storage lookup.
        let mut ids = Vec::new();
        ids.try_reserve(request.ids.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for raw in request.ids {
            let id = Digest::from_hex(raw).map_err(|_| Denial::InvalidBatch)?;
            if ct(id) == ct(Digest([0; 32])) {
                return Err(Denial::InvalidBatch);
            }
            ids.push(id);
        }
        let empty = CtOutput::<Sha256>::new(Sha256::digest([]));
        for id in ids {
            let blob = resolve(self.binding, id).ok_or(Denial::Forbidden)?;
            if blob.binding != self.binding
                || ct(blob.sha256) != ct(id)
                || (blob.stored_bytes == 0) != (ct(id) == empty)
            {
                return Err(Denial::Forbidden);
            }
            if blob.stored_bytes > limits.max_blob_bytes {
                return Err(Denial::TooLarge);
            }
            charge.bytes = charge
                .bytes
                .checked_add(blob.stored_bytes)
                .ok_or(Denial::Overflow)?;
        }
        if charge.bytes > limits.max_batch_bytes {
            return Err(Denial::TooLarge);
        }
        quota.check(charge)?;
        quota.reserved = quota.reserved.add(charge)?;
        Ok(charge)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_authz::principals::DelegatePermission;

    const ID: &str = "abababababababababababababababababababababababababababababababab";
    const LIMITS: Limits = Limits {
        max_blobs: 2,
        max_blob_bytes: 6,
        max_batch_bytes: 10,
    };
    const PRIOR: Totals = Totals { blobs: 1, bytes: 3 };

    fn binding() -> SourceBinding {
        SourceBinding {
            tenant_id: 7,
            account: MailboxId::new(11).unwrap(),
            actor: ActorId::new(19).unwrap(),
            generation: Generation(2),
        }
    }

    fn guard() -> BlobCopyQuotaGuard {
        BlobCopyQuotaGuard::new(binding()).unwrap()
    }

    fn quota() -> DestinationQuota {
        DestinationQuota {
            tenant_id: 7,
            account: MailboxId::new(23).unwrap(),
            limit: Totals {
                blobs: 4,
                bytes: 20,
            },
            used: Totals { blobs: 1, bytes: 7 },
            reserved: PRIOR,
        }
    }

    fn request() -> Request<'static> {
        Request {
            from_account_id: binding().account,
            to_account_id: quota().account,
            ids: &[ID, ID],
        }
    }

    fn access<'a>() -> Access<'a> {
        let binding = binding();
        let source = Grant {
            actor: binding.actor,
            generation: binding.generation,
            account: binding.account,
            authority: &MailboxAuthority::Owner,
        };
        Access {
            live: LiveSource {
                binding,
                state: SourceState::Readable,
            },
            actor: binding.actor,
            domain_id: Some(binding.tenant_id),
            generation: binding.generation,
            guest: false,
            impersonated: false,
            agent: false,
            source: Some(source),
            destination: Some(Grant {
                account: quota().account,
                ..source
            }),
        }
    }

    fn no_lookup(_: SourceBinding, _: Digest) -> Option<Blob> {
        panic!("unexpected blob lookup")
    }

    fn found(source: SourceBinding, sha256: Digest) -> Option<Blob> {
        assert!(source == binding());
        assert!(sha256.0 == [0xab; 32]);
        Some(Blob {
            binding: source,
            sha256,
            stored_bytes: 5,
        })
    }

    #[test]
    fn only_a_direct_user_in_the_sealed_domain_and_generation_may_copy() {
        for invalid in [
            SourceBinding {
                tenant_id: 0,
                ..binding()
            },
            SourceBinding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            assert!(matches!(
                BlobCopyQuotaGuard::new(invalid),
                Err(Denial::Forbidden)
            ));
        }
        let mut q = quota();
        for denied in [
            Access {
                domain_id: None,
                ..access()
            },
            Access {
                domain_id: Some(8),
                ..access()
            },
            Access {
                actor: ActorId::new(20).unwrap(),
                ..access()
            },
            Access {
                generation: Generation(0),
                ..access()
            },
            Access {
                generation: Generation(3),
                ..access()
            },
            Access {
                guest: true,
                ..access()
            },
            Access {
                impersonated: true,
                ..access()
            },
            Access {
                agent: true,
                ..access()
            },
        ] {
            assert_eq!(
                guard().reserve(denied, request(), &mut q, LIMITS, -1, no_lookup),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(q.reserved, PRIOR);
    }

    #[test]
    fn both_mailbox_grants_and_selectors_are_bound_before_lookup() {
        let mut q = quota();
        let read = MailboxAuthority::Delegated([DelegatePermission::Read].into());
        let calendar = MailboxAuthority::Delegated([DelegatePermission::ManageCalendar].into());
        let src = access().source.unwrap();
        let dst = access().destination.unwrap();
        for denied in [
            Access {
                source: None,
                ..access()
            },
            Access {
                destination: None,
                ..access()
            },
            Access {
                source: Some(dst),
                ..access()
            },
            Access {
                destination: Some(src),
                ..access()
            },
            Access {
                source: Some(Grant {
                    authority: &calendar,
                    ..src
                }),
                ..access()
            },
            Access {
                source: Some(Grant {
                    actor: ActorId::new(3).unwrap(),
                    ..src
                }),
                ..access()
            },
            Access {
                destination: Some(Grant {
                    generation: Generation(1),
                    ..dst
                }),
                ..access()
            },
            Access {
                destination: Some(Grant {
                    authority: &read,
                    ..dst
                }),
                ..access()
            },
        ] {
            assert_eq!(
                guard().reserve(denied, request(), &mut q, LIMITS, 0, no_lookup),
                Err(Denial::Forbidden)
            );
        }
        for req in [
            Request {
                from_account_id: dst.account,
                ..request()
            },
            Request {
                to_account_id: src.account,
                ..request()
            },
        ] {
            assert_eq!(
                guard().reserve(access(), req, &mut q, LIMITS, 0, no_lookup),
                Err(Denial::Forbidden)
            );
        }
        q.tenant_id = 8;
        assert_eq!(
            guard().reserve(access(), request(), &mut q, LIMITS, 0, no_lookup),
            Err(Denial::Forbidden)
        );
        assert_eq!(q.reserved, PRIOR);
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_and_missing_grants_forever() {
        let mut q = quota();
        for state in [SourceState::Revoked, SourceState::Held] {
            let mut guard = guard();
            let mut terminal = access();
            terminal.source = None;
            terminal.live.state = state;
            let invalid = Limits {
                max_blobs: 0,
                ..LIMITS
            };
            assert_eq!(
                guard.reserve(terminal, request(), &mut q, invalid, -1, no_lookup),
                Err(Denial::SourceClosed)
            );
            let mut unknown = access();
            unknown.live.state = SourceState::Unavailable;
            assert_eq!(
                guard.reserve(unknown, request(), &mut q, invalid, -1, no_lookup),
                Err(Denial::SourceClosed)
            );
            assert_eq!(
                guard.reserve(access(), request(), &mut q, LIMITS, 5, no_lookup),
                Err(Denial::SourceClosed)
            );
        }
        assert_eq!(q.reserved, PRIOR);
    }

    #[test]
    fn foreign_evidence_and_transient_failures_do_not_close_the_source() {
        let mut guard = guard();
        for foreign in [
            SourceBinding {
                tenant_id: 8,
                ..binding()
            },
            SourceBinding {
                account: quota().account,
                ..binding()
            },
            SourceBinding {
                actor: ActorId::new(20).unwrap(),
                ..binding()
            },
            SourceBinding {
                generation: Generation(3),
                ..binding()
            },
        ] {
            assert_eq!(
                guard.observe(LiveSource {
                    binding: foreign,
                    state: SourceState::Held
                }),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            guard.observe(LiveSource {
                binding: binding(),
                state: SourceState::Unavailable
            }),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.observe(access().live), Ok(()));
    }

    #[test]
    fn malformed_or_oversized_batches_never_start_lookup() {
        let mut q = quota();
        let zero = "0".repeat(64);
        let upper = ID.to_ascii_uppercase();
        for ids in [
            &[][..],
            &[ID, ID, ID],
            &[ID, &zero],
            &[ID, &upper],
            &[ID, "abc"],
        ] {
            let req = Request { ids, ..request() };
            assert_eq!(
                guard().reserve(access(), req, &mut q, LIMITS, 0, no_lookup),
                Err(Denial::InvalidBatch)
            );
        }
        assert_eq!(
            guard().reserve(access(), request(), &mut q, LIMITS, -1, no_lookup),
            Err(Denial::InvalidClock)
        );
        for limits in [
            Limits {
                max_blobs: 0,
                ..LIMITS
            },
            Limits {
                max_blobs: MAX_BLOBS + 1,
                ..LIMITS
            },
            Limits {
                max_blob_bytes: 0,
                ..LIMITS
            },
            Limits {
                max_blob_bytes: 11,
                ..LIMITS
            },
            Limits {
                max_blob_bytes: MAX_BLOB_BYTES + 1,
                max_batch_bytes: MAX_BATCH_BYTES,
                ..LIMITS
            },
            Limits {
                max_batch_bytes: MAX_BATCH_BYTES + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(
                guard().reserve(access(), request(), &mut q, limits, 0, no_lookup),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(q.reserved, PRIOR);
    }

    #[test]
    fn hard_limits_are_inclusive_and_never_truncate() {
        let limits = Limits {
            max_blobs: MAX_BLOBS,
            max_blob_bytes: MAX_BLOB_BYTES,
            max_batch_bytes: MAX_BATCH_BYTES,
        };
        let full = Totals {
            blobs: MAX_BLOBS as u64,
            bytes: MAX_BATCH_BYTES,
        };
        let mut q = DestinationQuota {
            limit: full,
            used: Totals::default(),
            reserved: Totals::default(),
            ..quota()
        };
        let oversized = Request {
            ids: &[ID; MAX_BLOBS + 1],
            ..request()
        };
        assert_eq!(
            guard().reserve(access(), oversized, &mut q, limits, 0, no_lookup),
            Err(Denial::InvalidBatch)
        );
        let exact = Request {
            ids: &[ID; MAX_BLOBS],
            ..request()
        };
        assert_eq!(
            guard().reserve(access(), exact, &mut q, limits, 0, |binding, sha256| {
                Some(Blob {
                    binding,
                    sha256,
                    stored_bytes: MAX_BLOB_BYTES,
                })
            }),
            Ok(full)
        );
        assert_eq!(q.reserved, full);
    }

    #[test]
    fn only_the_empty_content_digest_can_be_charged_zero_bytes() {
        let mut q = quota();
        let zero = |binding, sha256| {
            Some(Blob {
                binding,
                sha256,
                stored_bytes: 0,
            })
        };
        assert_eq!(
            guard().reserve(access(), request(), &mut q, LIMITS, 0, zero),
            Err(Denial::Forbidden)
        );
        assert_eq!(q.reserved, PRIOR);
        let empty = format!("{:x}", Sha256::digest([]));
        let req = Request {
            ids: &[&empty],
            ..request()
        };
        assert_eq!(
            guard().reserve(access(), req, &mut q, LIMITS, 0, zero),
            Ok(Totals { blobs: 1, bytes: 0 })
        );
    }

    #[test]
    fn a_late_missing_or_substituted_blob_is_opaque_and_atomic() {
        let mut q = quota();
        let blob = found(binding(), Digest([0xab; 32])).unwrap();
        for bad in [
            None,
            Some(Blob {
                sha256: Digest([0; 32]),
                ..blob
            }),
            Some(Blob {
                sha256: Digest([1; 32]),
                ..blob
            }),
            Some(Blob {
                binding: SourceBinding {
                    account: q.account,
                    ..binding()
                },
                ..blob
            }),
            Some(Blob {
                binding: SourceBinding {
                    tenant_id: 8,
                    ..binding()
                },
                ..blob
            }),
            Some(Blob {
                binding: SourceBinding {
                    actor: ActorId::new(20).unwrap(),
                    ..binding()
                },
                ..blob
            }),
            Some(Blob {
                binding: SourceBinding {
                    generation: Generation(1),
                    ..binding()
                },
                ..blob
            }),
        ] {
            let mut rows = [Some(blob), bad].into_iter();
            let result = guard().reserve(access(), request(), &mut q, LIMITS, 0, |_, _| {
                rows.next().flatten()
            });
            assert_eq!(result, Err(Denial::Forbidden));
            assert_eq!(format!("{result:?}"), "Err(Forbidden)");
            assert_eq!(q.reserved, PRIOR);
        }
    }

    #[test]
    fn delegated_read_and_owner_write_charge_every_occurrence_at_exact_limits() {
        let read = MailboxAuthority::Delegated([DelegatePermission::Read].into());
        let mut a = access();
        a.source.as_mut().unwrap().authority = &read;
        let mut q = quota();
        assert_eq!(
            guard().reserve(a, request(), &mut q, LIMITS, 0, found),
            Ok(Totals {
                blobs: 2,
                bytes: 10
            })
        );
        assert_eq!(
            q.reserved,
            Totals {
                blobs: 3,
                bytes: 13
            }
        );
        assert_eq!(
            guard().reserve(access(), request(), &mut q, LIMITS, 0, no_lookup),
            Err(Denial::OverQuota)
        );
        assert_eq!(
            q.reserved,
            Totals {
                blobs: 3,
                bytes: 13
            }
        );
    }

    #[test]
    fn stored_sizes_batch_and_outstanding_charges_cannot_bypass_quota() {
        let mut q = quota();
        for limits in [
            Limits {
                max_blob_bytes: 4,
                ..LIMITS
            },
            Limits {
                max_batch_bytes: 9,
                ..LIMITS
            },
        ] {
            assert_eq!(
                guard().reserve(access(), request(), &mut q, limits, 0, found),
                Err(Denial::TooLarge)
            );
        }
        q.limit.bytes = 19;
        assert_eq!(
            guard().reserve(access(), request(), &mut q, LIMITS, 0, found),
            Err(Denial::OverQuota)
        );
        q.limit.bytes = u64::MAX;
        assert_eq!(
            guard().reserve(access(), request(), &mut q, LIMITS, 0, no_lookup),
            Err(Denial::InvalidPolicy)
        );
        q.limit = quota().limit;
        for used in [
            Totals {
                blobs: u64::MAX,
                bytes: 0,
            },
            Totals {
                blobs: 0,
                bytes: u64::MAX,
            },
        ] {
            q.used = used;
            assert_eq!(
                guard().reserve(access(), request(), &mut q, LIMITS, 0, no_lookup),
                Err(Denial::Overflow)
            );
        }
        assert_eq!(q.reserved, PRIOR);
    }
}

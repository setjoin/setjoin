//! Admission for delivery of one approved, watermarked PST or EML bundle.
//! Keep one guard per immutable job under the job lock. Persist terminal
//! transitions even on denial. Recheck live grants, case/search coverage and
//! the committed export audit before delivery. This guard performs no I/O.
//! Only aggregate receipts and fieldless denials are suitable for logging.
#![forbid(unsafe_code)]

use crate::ediscovery_bundle_verify::{
    BundleScope, BundleSummary, Format, MAX_CHUNKS, MAX_CHUNK_BYTES,
};
use crate::ediscovery_export_manifest::MAX_ITEM_BYTES;
pub use crate::ediscovery_export_manifest::{MAX_EXPORT_BYTES, MAX_ITEMS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation};
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

pub const MAX_TTL_SECONDS: i64 = 24 * 60 * 60;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_items: usize,
    pub max_bytes: u64,
    pub max_ttl_seconds: i64,
}

impl Policy {
    fn check_limits(self, ttl: i64) -> Result<(), Error> {
        if !(1..=MAX_ITEMS).contains(&self.max_items)
            || !(1..=MAX_EXPORT_BYTES).contains(&self.max_bytes)
            || !(1..=MAX_TTL_SECONDS).contains(&self.max_ttl_seconds)
        {
            return Err(Error::InvalidPolicy);
        }
        if ttl > self.max_ttl_seconds {
            return Err(Error::InvalidTtl);
        }
        Ok(())
    }

    fn check_summary(self, format: Format, summary: BundleSummary) -> Result<(), Error> {
        // Charge every source, including duplicates, and independently bound
        // the actual delivery so container overhead cannot escape the limit.
        let inventory = summary.inventory;
        if !(1..=self.max_items).contains(&inventory.item_count) {
            return Err(Error::ItemLimit);
        }
        if !(1..=self.max_bytes).contains(&inventory.logical_bytes)
            || !(1..=self.max_bytes).contains(&summary.bundle_bytes)
            || !(1..=inventory.logical_bytes).contains(&inventory.exported_bytes)
        {
            return Err(Error::ByteLimit);
        }
        if inventory.primary_count == 0
            || inventory
                .primary_count
                .checked_add(inventory.duplicate_count)
                != Some(inventory.item_count)
            || !(1..=inventory.item_count).contains(&inventory.custodian_count)
            || summary.redaction_count > inventory.item_count
            || !(1..=MAX_CHUNKS).contains(&summary.chunk_count)
            || (format == Format::Eml && summary.bundle_bytes != inventory.exported_bytes)
        {
            return Err(Error::InvalidBundle);
        }
        // Counts are bounded above. Each duplicate repeats one primary, and
        // every delivered chunk must contain at least one byte.
        let chunks = summary.chunk_count as u64;
        let primaries = inventory.primary_count as u64;
        let duplicates = inventory.duplicate_count as u64;
        let exported = inventory.exported_bytes;
        // Distinct primaries include at most one empty and 256 one-byte objects.
        let minimum_bytes = |count: u64| count.saturating_sub(1) + count.saturating_sub(257);
        if !(minimum_bytes(primaries)..=primaries * MAX_ITEM_BYTES).contains(&exported)
            || !(chunks..=chunks * MAX_CHUNK_BYTES).contains(&summary.bundle_bytes)
        {
            return Err(Error::InvalidBundle);
        }
        // Bound a repeated primary by the bytes the other primaries can occupy.
        let smallest = exported.saturating_sub((primaries - 1) * MAX_ITEM_BYTES);
        let mut largest = MAX_ITEM_BYTES.min(exported - minimum_bytes(primaries - 1));
        let duplicate_bytes = inventory.logical_bytes - exported;
        let unequal_copies = duplicates > 1 && !duplicate_bytes.is_multiple_of(duplicates);
        if format == Format::Eml {
            // Each other nonempty primary needs at least one whole chunk.
            if primaries > chunks + 1 {
                return Err(Error::InvalidBundle);
            }
            // Each repeated chunk and each duplicate can omit at most the
            // bundle's unused capacity. More chunks only add to the byte floor.
            let capacity = MAX_CHUNK_BYTES.min(exported);
            let unused = chunks * capacity - exported;
            let min_chunks = duplicate_bytes.div_ceil(capacity);
            let required = min_chunks * capacity - duplicate_bytes;
            // Unequal copies cannot all repeat the same primary's unused capacity.
            let max_repeats = duplicates - u64::from(unequal_copies);
            if required > max_repeats.min(min_chunks) * unused {
                return Err(Error::InvalidBundle);
            }
            let other_nonempty = primaries.saturating_sub(2);
            largest = largest.min((chunks - other_nonempty) * MAX_CHUNK_BYTES);
        }
        if !(duplicates * smallest..=duplicates * largest).contains(&duplicate_bytes) {
            return Err(Error::InvalidBundle);
        }
        if primaries == 2 && duplicates > 1 {
            // Pair copies of opposite primaries. Each pair costs exactly the
            // exported total, and every unpaired copy has the same size.
            let possible = (0..=duplicates / 2).any(|pairs| {
                let Some(rest) = duplicate_bytes.checked_sub(pairs * exported) else {
                    return false;
                };
                let copies = duplicates - 2 * pairs;
                if copies == 0 {
                    return rest == 0;
                }
                let size = rest / copies;
                size * copies == rest
                    && (smallest..=largest).contains(&size)
                    && (format != Format::Eml
                        || size.div_ceil(MAX_CHUNK_BYTES)
                            + (exported - size).div_ceil(MAX_CHUNK_BYTES)
                            <= chunks)
            });
            if !possible {
                return Err(Error::InvalidBundle);
            }
        } else if primaries > 2 && unequal_copies {
            // Unequal copy sizes require two distinct primaries. Their combined
            // size must leave room for every other primary in the inventory.
            let pair_min = exported.saturating_sub((primaries - 2) * MAX_ITEM_BYTES);
            let pair_max = exported - minimum_bytes(primaries - 2);
            let rest = duplicates - 2;
            let possible = pair_min + rest * smallest..=pair_max + rest * largest;
            if !possible.contains(&duplicate_bytes) {
                return Err(Error::InvalidBundle);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub scope: BundleScope,
    /// Server-issued, never reused within the tenant.
    pub export_id: i64,
}

/// The independently authenticated approval record covers the entire request.
/// Use a fresh opaque watermark per export. No case text or user data belongs
/// in the mark. Keep both pins separate from the delivered archive.
#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    pub requester: ActorId,
    pub created_at_unix_seconds: i64,
    pub ttl_seconds: i64,
    pub bundle_digest: Digest,
    pub watermark_digest: Digest,
}

pub struct Approval<'a> {
    pub user: &'a UserPrincipal,
    pub admin: &'a AdminPrincipal,
    pub approved: Request,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Terminal {
    Cancelled,
    Revoked,
    Expired,
}

pub enum State {
    Pending,
    Terminal(Terminal),
    /// From BundleManifest::verify and independent verification of the
    /// applied watermark on that exact bundle. Missing evidence fails closed.
    Ready {
        summary: BundleSummary,
        bundle_digest: Digest,
        watermark_digest: Option<Digest>,
    },
}

pub struct Job {
    pub binding: Binding,
    pub state: State,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    pub items: usize,
    pub logical_bytes: u64,
    pub bundle_bytes: u64,
    pub expires_at_unix_seconds: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidApproval,
    Terminal(Terminal),
    InvalidPolicy,
    InvalidTime,
    InvalidTtl,
    NotReady,
    InvalidBundle,
    InvalidWatermark,
    ItemLimit,
    ByteLimit,
}

#[derive(Clone, Copy)]
struct Signer {
    actor: ActorId,
    tenant_id: i64,
}

#[derive(Clone, Copy)]
enum Role {
    Requester,
    Approver,
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if user != admin
        || user.1 == Generation(0)
        || guest
        || impersonator.is_some()
        || agent_grant_id.is_some()
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

impl Role {
    fn signer(self, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<Signer, Error> {
        require_direct_user(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
        )?;
        self.authorize(
            user.user(),
            user.domain_id(),
            |required| admin.require_global_permission(required).is_ok(),
            admin.sod_enforced().then(|| admin.active_sod_classes()),
        )
    }

    fn authorize(
        self,
        actor: ActorId,
        tenant: Option<i64>,
        has_global: impl FnOnce(&[&str]) -> bool,
        sod_classes: Option<&BTreeSet<String>>,
    ) -> Result<Signer, Error> {
        let tenant_id = tenant.filter(|id| *id > 0).ok_or(Error::Forbidden)?;
        let (permission, required_class) = match self {
            Self::Requester => ("audit.export", "audit"),
            Self::Approver => ("compliance.write", "security"),
        };
        if sod_classes
            .is_some_and(|classes| classes.len() != 1 || !classes.contains(required_class))
            || !has_global(&[permission])
        {
            return Err(Error::Forbidden);
        }
        Ok(Signer { actor, tenant_id })
    }
}

fn pin(digest: Digest) -> CtOutput<Sha256> {
    CtOutput::new(digest.0.into())
}

impl Request {
    fn check_approval(self, first: Signer, second: Signer, approved: Self) -> Result<(), Error> {
        if first.actor == second.actor
            || first.tenant_id != second.tenant_id
            || self.requester != first.actor
            || self.binding.scope.tenant_id != first.tenant_id
            || approved.binding != self.binding
            || approved.requester != self.requester
            || approved.created_at_unix_seconds != self.created_at_unix_seconds
            || approved.ttl_seconds != self.ttl_seconds
            || pin(approved.bundle_digest) != pin(self.bundle_digest)
            || pin(approved.watermark_digest) != pin(self.watermark_digest)
        {
            return Err(Error::InvalidApproval);
        }
        Ok(())
    }

    fn deadline(self) -> Result<i64, Error> {
        if !(1..=MAX_TTL_SECONDS).contains(&self.ttl_seconds) {
            return Err(Error::InvalidTtl);
        }
        self.created_at_unix_seconds
            .checked_add(self.ttl_seconds)
            .filter(|end| *end <= MAX_UNIX_SECONDS)
            .ok_or(Error::InvalidTime)
    }
}

/// A single job needs constant space and has no cloneable admission state.
pub struct ExportGuard {
    request: Request,
    terminal: Option<Terminal>,
    last_admitted: Option<i64>,
}

impl ExportGuard {
    /// Restore any durable terminal outcome. Construction grants no access.
    pub fn new(request: Request, terminal: Option<Terminal>) -> Self {
        Self {
            request,
            terminal,
            last_admitted: None,
        }
    }

    pub fn terminal(&self) -> Option<Terminal> {
        self.terminal
    }

    /// Use fresh principal pairs from each signer's own authenticated session.
    /// Never infer the second vote from the presence of a second session.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        approval: Option<Approval<'_>>,
        job: Job,
        policy: Policy,
        now_unix_seconds: i64,
    ) -> Result<Admission, Error> {
        let first = Role::Requester.signer(user, admin)?;
        let vote = match approval {
            Some(a) => Some((Role::Approver.signer(a.user, a.admin)?, a.approved)),
            None => None,
        };
        self.admit_for(first, vote, job, policy, now_unix_seconds)
    }

    fn admit_for(
        &mut self,
        first: Signer,
        vote: Option<(Signer, Request)>,
        job: Job,
        policy: Policy,
        now: i64,
    ) -> Result<Admission, Error> {
        let request = self.request;
        let (second, approved) = vote.ok_or(Error::InvalidApproval)?;
        request.check_approval(first, second, approved)?;
        if request.binding.export_id <= 0
            || request.binding.scope.case_id <= 0
            || job.binding != request.binding
        {
            return Err(Error::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(Error::Terminal(reason));
        }
        // A matching cancellation or revocation wins even with a bad clock,
        // missing bundle evidence or an unusable policy.
        if let State::Terminal(reason) = job.state {
            return Err(self.latch(reason));
        }
        if policy.tenant_id != first.tenant_id {
            return Err(Error::Forbidden);
        }
        if !(0..=MAX_UNIX_SECONDS).contains(&now)
            || !(0..=now).contains(&request.created_at_unix_seconds)
            || self.last_admitted.is_some_and(|last| now < last)
        {
            return Err(Error::InvalidTime);
        }
        let expires = request.deadline()?;
        if now >= expires {
            return Err(self.latch(Terminal::Expired));
        }
        policy.check_limits(request.ttl_seconds)?;

        let State::Ready {
            summary,
            bundle_digest,
            watermark_digest,
        } = job.state
        else {
            return Err(Error::NotReady);
        };
        let zero = pin(Digest([0; 32]));
        if pin(request.bundle_digest) == zero || pin(bundle_digest) != pin(request.bundle_digest) {
            return Err(Error::InvalidBundle);
        }
        if pin(request.watermark_digest) == zero
            || watermark_digest.map(pin) != Some(pin(request.watermark_digest))
        {
            return Err(Error::InvalidWatermark);
        }
        policy.check_summary(job.binding.scope.format, summary)?;
        let inventory = summary.inventory;

        self.last_admitted = Some(now);
        Ok(Admission {
            items: inventory.item_count,
            logical_bytes: inventory.logical_bytes,
            bundle_bytes: summary.bundle_bytes,
            expires_at_unix_seconds: expires,
        })
    }

    fn latch(&mut self, reason: Terminal) -> Error {
        Error::Terminal(*self.terminal.get_or_insert(reason))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ediscovery_export_manifest::VerificationSummary;

    const BINDING: Binding = Binding {
        scope: BundleScope {
            tenant_id: 7,
            case_id: 9_007_199_254_740_993,
            format: Format::Pst,
        },
        export_id: 987654321,
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_items: MAX_ITEMS,
        max_bytes: MAX_EXPORT_BYTES,
        max_ttl_seconds: MAX_TTL_SECONDS,
    };
    const SUMMARY: BundleSummary = BundleSummary {
        inventory: VerificationSummary {
            custodian_count: 1,
            item_count: MAX_ITEMS,
            primary_count: MAX_ITEMS,
            duplicate_count: 0,
            logical_bytes: MAX_EXPORT_BYTES,
            exported_bytes: MAX_EXPORT_BYTES,
        },
        redaction_count: 0,
        chunk_count: MAX_ITEMS,
        bundle_bytes: MAX_EXPORT_BYTES,
    };

    fn signer(id: i64) -> Signer {
        Signer {
            actor: ActorId::new(id).unwrap(),
            tenant_id: 7,
        }
    }

    fn request() -> Request {
        Request {
            binding: BINDING,
            requester: signer(1).actor,
            created_at_unix_seconds: 0,
            ttl_seconds: MAX_TTL_SECONDS,
            bundle_digest: Digest([23; 32]),
            watermark_digest: Digest([42; 32]),
        }
    }

    fn ready() -> Job {
        Job {
            binding: BINDING,
            state: State::Ready {
                summary: SUMMARY,
                bundle_digest: request().bundle_digest,
                watermark_digest: Some(request().watermark_digest),
            },
        }
    }

    fn attempt(
        guard: &mut ExportGuard,
        job: Job,
        policy: Policy,
        now: i64,
    ) -> Result<Admission, Error> {
        guard.admit_for(
            signer(1),
            Some((signer(2), guard.request)),
            job,
            policy,
            now,
        )
    }

    fn check(job: Job, policy: Policy) -> Result<Admission, Error> {
        attempt(&mut ExportGuard::new(request(), None), job, policy, 0)
    }

    #[test]
    fn direct_sessions_require_matching_nonzero_generations() {
        let user = (signer(1).actor, Generation(1));
        let zero = (user.0, Generation(0));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for (session, admin, guest, impersonator, grant) in [
            (zero, zero, false, None, None),
            (user, (user.0, Generation(2)), false, None, None),
            (user, (signer(2).actor, user.1), false, None, None),
            (user, user, true, None, None),
            (user, user, false, Some(signer(2).actor), None),
            (user, user, false, None, Some("")),
            (user, user, false, None, Some("delegate")),
        ] {
            assert_eq!(
                require_direct_user(session, admin, guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn roles_require_their_exact_global_permission_and_security_class() {
        for (role, required, expected_class, wrong_class) in [
            (Role::Requester, "audit.export", "audit", "security"),
            (Role::Approver, "compliance.write", "security", "audit"),
        ] {
            let actor = signer(1).actor;
            let global = |wanted: &[&str]| wanted == [required];
            for tenant in [None, Some(0), Some(-1)] {
                assert_eq!(
                    role.authorize(actor, tenant, global, None).err(),
                    Some(Error::Forbidden)
                );
            }
            for grant in [
                "audit.read",
                "mail.export",
                "audit.export",
                "compliance.write",
                "",
            ] {
                let result = role.authorize(actor, Some(7), |wanted| wanted.contains(&grant), None);
                assert_eq!(result.is_ok(), grant == required);
            }
            for classes in [
                BTreeSet::new(),
                BTreeSet::from(["Security".into()]),
                BTreeSet::from([wrong_class.into()]),
                BTreeSet::from([expected_class.into(), "operations".into()]),
            ] {
                assert_eq!(
                    role.authorize(actor, Some(7), global, Some(&classes)).err(),
                    Some(Error::Forbidden)
                );
            }
            let allowed = BTreeSet::from([expected_class.into()]);
            assert!(role
                .authorize(actor, Some(7), global, Some(&allowed))
                .is_ok());
        }
    }

    #[test]
    fn dual_approval_precedes_even_terminal_evidence_and_bad_inputs() {
        let foreign = Signer {
            tenant_id: 8,
            ..signer(2)
        };
        let mut guard = ExportGuard::new(request(), None);
        let mut changed = request();
        changed.binding.scope.format = Format::Eml;
        for (first, vote) in [
            (signer(1), None),
            (signer(1), Some((signer(1), request()))),
            (signer(1), Some((foreign, request()))),
            (signer(3), Some((signer(2), request()))),
            (signer(1), Some((signer(2), changed))),
            (
                signer(1),
                Some((
                    signer(2),
                    Request {
                        ttl_seconds: 1,
                        ..request()
                    },
                )),
            ),
            (
                signer(1),
                Some((
                    signer(2),
                    Request {
                        bundle_digest: Digest([1; 32]),
                        ..request()
                    },
                )),
            ),
            (
                signer(1),
                Some((
                    signer(2),
                    Request {
                        watermark_digest: Digest([2; 32]),
                        ..request()
                    },
                )),
            ),
        ] {
            let job = Job {
                binding: BINDING,
                state: State::Terminal(Terminal::Revoked),
            };
            let policy = Policy {
                max_bytes: 0,
                ..POLICY
            };
            assert_eq!(
                guard.admit_for(first, vote, job, policy, -1),
                Err(Error::InvalidApproval)
            );
            assert_eq!(guard.terminal(), None);
        }
    }

    #[test]
    fn both_formats_admit_inclusive_limits_and_return_only_aggregates() {
        for format in [Format::Pst, Format::Eml] {
            let mut req = request();
            req.binding.scope.format = format;
            let mut job = ready();
            job.binding = req.binding;
            let mut guard = ExportGuard::new(req, None);
            let receipt = attempt(&mut guard, job, POLICY, 0).unwrap();
            assert_eq!(
                receipt,
                Admission {
                    items: MAX_ITEMS,
                    logical_bytes: MAX_EXPORT_BYTES,
                    bundle_bytes: MAX_EXPORT_BYTES,
                    expires_at_unix_seconds: MAX_TTL_SECONDS,
                }
            );
            let debug = format!("{receipt:?}");
            assert!(!debug.contains(&BINDING.scope.case_id.to_string()));
            assert!(!debug.contains(&BINDING.export_id.to_string()));
            assert!(!debug.contains("Digest"));
            assert_eq!(format!("{:?}", Error::InvalidWatermark), "InvalidWatermark");
        }
    }

    #[test]
    fn foreign_jobs_cannot_set_a_fence() {
        let mut guard = ExportGuard::new(request(), None);
        for field in 0..4 {
            let mut binding = BINDING;
            match field {
                0 => binding.scope.tenant_id = 8,
                1 => binding.scope.case_id = 1,
                2 => binding.scope.format = Format::Eml,
                _ => binding.export_id = 1,
            }
            let job = Job {
                binding,
                state: State::Terminal(Terminal::Cancelled),
            };
            assert_eq!(attempt(&mut guard, job, POLICY, 0), Err(Error::Forbidden));
            assert_eq!(guard.terminal(), None);
        }
        assert_eq!(
            check(
                ready(),
                Policy {
                    tenant_id: 8,
                    ..POLICY
                }
            ),
            Err(Error::Forbidden)
        );
        assert!(attempt(&mut guard, ready(), POLICY, 0).is_ok());
    }

    #[test]
    fn matching_terminal_evidence_wins_at_any_time_and_first_reason_survives() {
        for reason in [Terminal::Cancelled, Terminal::Revoked, Terminal::Expired] {
            for now in [-1, 0, MAX_TTL_SECONDS, i64::MAX] {
                let mut guard = ExportGuard::new(request(), None);
                let policy = Policy {
                    max_ttl_seconds: 0,
                    ..POLICY
                };
                let job = Job {
                    binding: BINDING,
                    state: State::Terminal(reason),
                };
                let denied = Err(Error::Terminal(reason));
                assert_eq!(attempt(&mut guard, job, policy, now), denied);
                assert_eq!(guard.terminal(), Some(reason));
                for state in [
                    State::Pending,
                    State::Terminal(Terminal::Revoked),
                    State::Terminal(Terminal::Expired),
                ] {
                    let job = Job {
                        binding: BINDING,
                        state,
                    };
                    assert_eq!(attempt(&mut guard, job, POLICY, -1), denied);
                }
                assert_eq!(attempt(&mut guard, ready(), POLICY, 0), denied);
                let mut restored = ExportGuard::new(request(), guard.terminal());
                assert_eq!(attempt(&mut restored, ready(), POLICY, 0), denied);
            }
        }
    }

    #[test]
    fn invalid_policies_are_never_clamped() {
        for policy in [
            Policy {
                max_items: 0,
                ..POLICY
            },
            Policy {
                max_items: MAX_ITEMS + 1,
                ..POLICY
            },
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_bytes: MAX_EXPORT_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: -1,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: 0,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: MAX_TTL_SECONDS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(check(ready(), policy), Err(Error::InvalidPolicy));
        }
        assert_eq!(
            check(
                ready(),
                Policy {
                    max_items: MAX_ITEMS - 1,
                    ..POLICY
                }
            ),
            Err(Error::ItemLimit)
        );
        assert_eq!(
            check(
                ready(),
                Policy {
                    max_bytes: MAX_EXPORT_BYTES - 1,
                    ..POLICY
                }
            ),
            Err(Error::ByteLimit)
        );
        assert_eq!(
            check(
                ready(),
                Policy {
                    max_ttl_seconds: MAX_TTL_SECONDS - 1,
                    ..POLICY
                }
            ),
            Err(Error::InvalidTtl)
        );
    }

    #[test]
    fn counts_all_sources_and_bounds_logical_and_delivered_bytes_separately() {
        let validate = |items, logical, delivered| {
            let mut summary = SUMMARY;
            summary.inventory.item_count = items;
            summary.inventory.primary_count = items;
            summary.chunk_count = 1;
            summary.inventory.logical_bytes = logical;
            summary.inventory.exported_bytes = 1;
            summary.bundle_bytes = delivered;
            let job = Job {
                binding: BINDING,
                state: State::Ready {
                    summary,
                    bundle_digest: request().bundle_digest,
                    watermark_digest: Some(request().watermark_digest),
                },
            };
            check(job, POLICY)
        };
        for items in [0, MAX_ITEMS + 1, usize::MAX] {
            assert_eq!(validate(items, 1, 1), Err(Error::ItemLimit));
        }
        for bytes in [0, MAX_EXPORT_BYTES + 1, u64::MAX] {
            assert_eq!(validate(1, bytes, 1), Err(Error::ByteLimit));
            assert_eq!(validate(1, 1, bytes), Err(Error::ByteLimit));
        }
        assert!(validate(1, 1, 1).is_ok());
    }

    #[test]
    fn contradictory_or_overflowing_inventory_cannot_hide_sources() {
        let mut summary = SUMMARY;
        summary.inventory.primary_count = MAX_ITEMS - 1;
        let invalid = Err(Error::InvalidBundle);
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.inventory.duplicate_count = usize::MAX;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.inventory.duplicate_count = 1;
        summary.inventory.exported_bytes -= 1;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));
        assert_eq!(POLICY.check_summary(Format::Eml, summary), invalid);
        summary.bundle_bytes = summary.inventory.exported_bytes;
        assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
    }

    #[test]
    fn summary_bytes_must_fit_the_reported_chunks_and_sources() {
        let invalid = Err(Error::InvalidBundle);
        let mut summary = SUMMARY;
        summary.chunk_count = 1;
        summary.bundle_bytes = MAX_CHUNK_BYTES + 1;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.bundle_bytes = MAX_CHUNK_BYTES;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));
        summary.chunk_count = 2;
        summary.bundle_bytes = 1;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);

        summary.chunk_count = 1;
        summary.inventory.exported_bytes -= 1;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.inventory.item_count = 2;
        summary.inventory.primary_count = 1;
        summary.inventory.duplicate_count = 1;
        summary.inventory.exported_bytes = MAX_ITEM_BYTES + 1;
        summary.inventory.logical_bytes = 2 * summary.inventory.exported_bytes;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.inventory.exported_bytes = 1;
        summary.inventory.logical_bytes = 3;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.inventory.logical_bytes = 1;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.inventory.logical_bytes = 2;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));
    }

    #[test]
    fn primary_and_duplicate_bytes_must_fit_distinct_objects() {
        let mut summary = SUMMARY;
        summary.chunk_count = 1;
        summary.bundle_bytes = 1;
        summary.inventory.item_count = 3;
        summary.inventory.primary_count = 3;
        summary.inventory.logical_bytes = 1;
        summary.inventory.exported_bytes = 1;
        let invalid = Err(Error::InvalidBundle);
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.inventory.logical_bytes = 2;
        summary.inventory.exported_bytes = 2;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));

        summary.inventory.item_count = 4;
        summary.inventory.duplicate_count = 1;
        summary.inventory.logical_bytes = 4;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.inventory.logical_bytes = 3;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));

        summary.inventory.exported_bytes = 2 * MAX_ITEM_BYTES + 1;
        summary.inventory.logical_bytes = summary.inventory.exported_bytes;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), invalid);
        summary.inventory.logical_bytes += 1;
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));
    }

    #[test]
    fn two_primaries_require_whole_duplicate_copies() {
        let mut summary = SUMMARY;
        summary.inventory.primary_count = 2;
        summary.inventory.exported_bytes = 5;
        summary.bundle_bytes = 5;
        summary.chunk_count = 2;
        for (copies, logical, expected) in [
            (2, 8, Err(Error::InvalidBundle)),
            (2, 9, Ok(())),
            (2, 10, Ok(())),
            (3, 9, Err(Error::InvalidBundle)),
            (3, 12, Ok(())),
        ] {
            summary.inventory.item_count = 2 + copies;
            summary.inventory.duplicate_count = copies;
            summary.inventory.logical_bytes = logical;
            for format in [Format::Pst, Format::Eml] {
                assert_eq!(POLICY.check_summary(format, summary), expected);
            }
        }
    }

    #[test]
    fn unequal_duplicate_sizes_must_fit_two_distinct_primaries() {
        let mut summary = SUMMARY;
        summary.inventory.primary_count = 3;
        let invalid = Err(Error::InvalidBundle);
        for (exported, chunks, copies, repeated, expected) in [
            // Two copies can repeat 2 + 4 or 4 + 4, but not seven bytes.
            (6, 2, 2, 6, Ok(())),
            (6, 2, 2, 7, invalid),
            (6, 2, 2, 8, Ok(())),
            // A third copy can add at most five bytes to the distinct pair.
            (6, 2, 3, 11, Ok(())),
            (6, 2, 3, 13, invalid),
            // Even a maximum-size third primary leaves five bytes for the pair.
            (MAX_ITEM_BYTES + 5, 10, 2, 3, invalid),
            (MAX_ITEM_BYTES + 5, 10, 2, 5, Ok(())),
        ] {
            summary.inventory.item_count = 3 + copies;
            summary.inventory.duplicate_count = copies;
            summary.inventory.exported_bytes = exported;
            summary.inventory.logical_bytes = exported + repeated;
            summary.bundle_bytes = exported;
            summary.chunk_count = chunks;
            for format in [Format::Pst, Format::Eml] {
                assert_eq!(POLICY.check_summary(format, summary), expected);
            }
        }
    }

    #[test]
    fn eml_repeated_primary_and_its_complement_need_separate_chunks() {
        let mut summary = SUMMARY;
        summary.inventory.item_count = 4;
        summary.inventory.primary_count = 2;
        summary.inventory.duplicate_count = 2;
        summary.inventory.exported_bytes = 2 * MAX_CHUNK_BYTES;
        summary.inventory.logical_bytes = 3 * MAX_CHUNK_BYTES;
        summary.bundle_bytes = summary.inventory.exported_bytes;
        // Both copies must repeat a half-chunk file. The other file needs two chunks.
        summary.chunk_count = 2;
        assert_eq!(
            POLICY.check_summary(Format::Eml, summary),
            Err(Error::InvalidBundle)
        );
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));
        summary.chunk_count = 3;
        assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
    }

    #[test]
    fn distinct_primaries_exhaust_one_byte_values() {
        let mut summary = SUMMARY;
        summary.inventory.item_count = 258;
        summary.inventory.primary_count = 258;
        summary.chunk_count = 257;
        for (bytes, expected) in [(257, Err(Error::InvalidBundle)), (258, Ok(()))] {
            summary.inventory.logical_bytes = bytes;
            summary.inventory.exported_bytes = bytes;
            summary.bundle_bytes = bytes;
            for format in [Format::Pst, Format::Eml] {
                assert_eq!(POLICY.check_summary(format, summary), expected);
            }
        }

        summary.inventory.item_count = 260;
        summary.inventory.primary_count = 259;
        summary.inventory.duplicate_count = 1;
        summary.inventory.exported_bytes = 260;
        summary.bundle_bytes = 260;
        summary.chunk_count = 258;
        for (logical, expected) in [(262, Ok(())), (263, Err(Error::InvalidBundle))] {
            summary.inventory.logical_bytes = logical;
            assert_eq!(POLICY.check_summary(Format::Eml, summary), expected);
        }
    }

    #[test]
    fn eml_duplicates_must_fit_whole_chunks() {
        let mut summary = SUMMARY;
        summary.inventory.item_count = 3;
        summary.inventory.primary_count = 2;
        summary.inventory.duplicate_count = 1;
        let max = MAX_CHUNK_BYTES;
        for (chunks, exported, repeated) in [(1, 3, 3), (2, 2 * max - 1, max - 1)] {
            summary.inventory.exported_bytes = exported;
            summary.bundle_bytes = exported;
            summary.chunk_count = chunks;
            summary.inventory.logical_bytes = exported;
            assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
            summary.inventory.logical_bytes += repeated;
            assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));

            summary.inventory.logical_bytes -= 1;
            assert_eq!(
                POLICY.check_summary(Format::Eml, summary),
                Err(Error::InvalidBundle)
            );
            assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));
            summary.chunk_count += 1;
            assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
        }
    }

    #[test]
    fn unequal_eml_copies_cannot_reuse_the_same_chunk_slack() {
        let mut summary = SUMMARY;
        summary.inventory.item_count = 5;
        summary.inventory.primary_count = 3;
        summary.inventory.duplicate_count = 2;
        summary.chunk_count = 2;
        summary.bundle_bytes = 2 * MAX_CHUNK_BYTES - 2;
        summary.inventory.exported_bytes = summary.bundle_bytes;
        // One primary is empty. Two different nonempty copies must fill both files.
        summary.inventory.logical_bytes = 2 * summary.bundle_bytes - 2;
        assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
        summary.inventory.logical_bytes += 1;
        assert_eq!(
            POLICY.check_summary(Format::Eml, summary),
            Err(Error::InvalidBundle)
        );
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));
        summary.chunk_count = 3;
        assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
    }

    #[test]
    fn empty_duplicates_cannot_lower_the_minimum_nonempty_eml_chunk() {
        let mut summary = SUMMARY;
        summary.inventory.item_count = 5;
        summary.inventory.primary_count = 3;
        summary.inventory.duplicate_count = 2;
        summary.chunk_count = 2;
        summary.bundle_bytes = 2 * MAX_CHUNK_BYTES - 2;
        summary.inventory.exported_bytes = summary.bundle_bytes;
        // Repeat the empty primary and the smaller of the two nonempty files.
        summary.inventory.logical_bytes = summary.bundle_bytes + MAX_CHUNK_BYTES - 2;
        assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
        summary.inventory.logical_bytes -= 1;
        assert_eq!(
            POLICY.check_summary(Format::Eml, summary),
            Err(Error::InvalidBundle)
        );
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));
    }

    #[test]
    fn eml_duplicate_must_fit_the_chunks_left_for_its_primary() {
        let mut summary = SUMMARY;
        summary.inventory.item_count = 4;
        summary.inventory.primary_count = 3;
        summary.inventory.duplicate_count = 1;
        summary.inventory.exported_bytes = MAX_CHUNK_BYTES + 2;
        summary.bundle_bytes = summary.inventory.exported_bytes;
        summary.chunk_count = 2;
        summary.inventory.logical_bytes = summary.bundle_bytes + MAX_CHUNK_BYTES;
        assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
        summary.inventory.logical_bytes += 1;
        assert_eq!(
            POLICY.check_summary(Format::Eml, summary),
            Err(Error::InvalidBundle)
        );
        assert_eq!(POLICY.check_summary(Format::Pst, summary), Ok(()));
        summary.chunk_count = 3;
        assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
    }

    #[test]
    fn eml_requires_a_separate_chunk_for_each_nonempty_primary() {
        let mut summary = SUMMARY;
        summary.inventory.item_count = 3;
        summary.inventory.primary_count = 3;
        summary.inventory.logical_bytes = 2;
        summary.inventory.exported_bytes = 2;
        summary.bundle_bytes = 2;
        summary.chunk_count = 1;
        assert_eq!(
            POLICY.check_summary(Format::Eml, summary),
            Err(Error::InvalidBundle)
        );
        summary.chunk_count = 2;
        assert_eq!(POLICY.check_summary(Format::Eml, summary), Ok(()));
    }

    #[test]
    fn ttl_is_fixed_at_creation_and_expiry_cannot_be_rolled_back() {
        let mut req = request();
        req.created_at_unix_seconds = 5;
        req.ttl_seconds = 2;
        let mut guard = ExportGuard::new(req, None);
        for now in [i64::MIN, -1, 4, i64::MAX] {
            assert_eq!(
                attempt(&mut guard, ready(), POLICY, now),
                Err(Error::InvalidTime)
            );
            assert_eq!(guard.terminal(), None);
        }
        for now in [5, 6] {
            assert_eq!(
                attempt(&mut guard, ready(), POLICY, now)
                    .unwrap()
                    .expires_at_unix_seconds,
                7
            );
        }
        assert_eq!(
            attempt(&mut guard, ready(), POLICY, 5),
            Err(Error::InvalidTime)
        );
        let pending = Job {
            binding: BINDING,
            state: State::Pending,
        };
        let expired = Err(Error::Terminal(Terminal::Expired));
        assert_eq!(attempt(&mut guard, pending, POLICY, 7), expired);
        assert_eq!(attempt(&mut guard, ready(), POLICY, 6), expired);
        let revoked = Job {
            binding: BINDING,
            state: State::Terminal(Terminal::Revoked),
        };
        assert_eq!(attempt(&mut guard, revoked, POLICY, -1), expired);
    }

    #[test]
    fn ttl_and_timestamp_overflow_fail_closed() {
        for ttl_seconds in [i64::MIN, 0, MAX_TTL_SECONDS + 1, i64::MAX] {
            let mut guard = ExportGuard::new(
                Request {
                    ttl_seconds,
                    ..request()
                },
                None,
            );
            assert_eq!(
                attempt(&mut guard, ready(), POLICY, 0),
                Err(Error::InvalidTtl)
            );
        }
        for created_at_unix_seconds in [MAX_UNIX_SECONDS, i64::MAX] {
            let req = Request {
                created_at_unix_seconds,
                ..request()
            };
            assert_eq!(req.deadline(), Err(Error::InvalidTime));
        }
    }

    #[test]
    fn requires_verified_bundle_and_exact_nonzero_watermark() {
        let pending = Job {
            binding: BINDING,
            state: State::Pending,
        };
        assert_eq!(check(pending, POLICY), Err(Error::NotReady));
        let zero = Digest([0; 32]);
        let other = Digest([19; 32]);
        for (bundle_digest, watermark_digest, error) in [
            (
                other,
                Some(request().watermark_digest),
                Error::InvalidBundle,
            ),
            (request().bundle_digest, None, Error::InvalidWatermark),
            (
                request().bundle_digest,
                Some(other),
                Error::InvalidWatermark,
            ),
            (request().bundle_digest, Some(zero), Error::InvalidWatermark),
        ] {
            let job = Job {
                binding: BINDING,
                state: State::Ready {
                    summary: SUMMARY,
                    bundle_digest,
                    watermark_digest,
                },
            };
            assert_eq!(check(job, POLICY), Err(error));
        }
        for (req, error) in [
            (
                Request {
                    bundle_digest: zero,
                    ..request()
                },
                Error::InvalidBundle,
            ),
            (
                Request {
                    watermark_digest: zero,
                    ..request()
                },
                Error::InvalidWatermark,
            ),
        ] {
            let job = Job {
                binding: BINDING,
                state: State::Ready {
                    summary: SUMMARY,
                    bundle_digest: req.bundle_digest,
                    watermark_digest: Some(req.watermark_digest),
                },
            };
            assert_eq!(
                attempt(&mut ExportGuard::new(req, None), job, POLICY, 0),
                Err(error)
            );
        }
    }
}

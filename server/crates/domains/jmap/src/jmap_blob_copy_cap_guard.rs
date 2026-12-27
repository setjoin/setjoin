//! Cross-account RFC 8620 §6.3 Blob/copy admission for decoded requests.
//! Keep one guard per binding and restore terminal evidence before reuse.
//! Prepare against scoped metadata, then recheck the measured batch under
//! the writer's lock before publication. The writer owns quota and storage.
#![forbid(unsafe_code)]

pub use crate::blob_copy_quota_guard::{
    MAX_BATCH_BYTES as MAX_TOTAL_BYTES, MAX_BLOBS as MAX_BLOB_IDS,
};
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Digest, Generation, MailboxId};
use sha2::{digest::CtOutput, Digest as _, Sha256};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub from_account_id: MailboxId,
    pub to_account_id: MailboxId,
    pub user_id: ActorId,
    pub generation: Generation,
}

/// Resolve the mailbox and its tenant together on the server. The sealed
/// mailbox principal carries the grant but does not carry the mailbox tenant.
pub struct Account<'a> {
    pub tenant_id: i64,
    pub account_id: MailboxId,
    pub principal: &'a MailboxPrincipal,
}

#[derive(Clone, Copy)]
struct Grant<'a> {
    tenant_id: i64,
    account_id: MailboxId,
    actor: ActorId,
    generation: Generation,
    authority: &'a MailboxAuthority,
}

impl<'a> Grant<'a> {
    fn direct(account: Account<'a>) -> Option<Self> {
        let mailbox = account.principal;
        if mailbox.mailbox() != account.account_id
            || mailbox.impersonator().is_some()
            || mailbox.agent_grant_id().is_some()
        {
            return None;
        }
        Some(Self {
            tenant_id: account.tenant_id,
            account_id: mailbox.mailbox(),
            actor: mailbox.actor(),
            generation: mailbox.generation(),
            authority: mailbox.authority(),
        })
    }

    fn matches(self, binding: Binding, account: MailboxId) -> bool {
        self.tenant_id == binding.tenant_id
            && self.account_id == account
            && self.actor == binding.user_id
            && self.generation == binding.generation
    }
}

/// Project fresh principals from the same admission for each decision.
pub struct Proof<'a> {
    domain_id: Option<i64>,
    user_id: ActorId,
    generation: Generation,
    guest: bool,
    impersonated: bool,
    agent: bool,
    source: Option<Grant<'a>>,
    destination: Option<Grant<'a>>,
}

impl<'a> Proof<'a> {
    pub fn new(
        user: &UserPrincipal,
        source: Option<Account<'a>>,
        destination: Option<Account<'a>>,
    ) -> Self {
        Self {
            domain_id: user.domain_id(),
            user_id: user.user(),
            generation: user.generation(),
            guest: user.is_guest(),
            impersonated: user.impersonator().is_some(),
            agent: user.agent_grant_id().is_some(),
            source: source.and_then(Grant::direct),
            destination: destination.and_then(Grant::direct),
        }
    }

    fn require_direct_user(&self, binding: Binding) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || self.guest
            || self.impersonated
            || self.agent
        {
            return Err(Denial::Forbidden);
        }
        let source = self.source.ok_or(Denial::Forbidden)?;
        let destination = self.destination.ok_or(Denial::Forbidden)?;
        if !source.matches(binding, binding.from_account_id)
            || !destination.matches(binding, binding.to_account_id)
            || !source.authority.can_read()
            || !destination.authority.can_mutate()
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_blob_ids: usize,
    pub max_total_bytes: u64,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unavailable,
    Quarantined,
    Revoked,
    Suspended,
}

/// Trusted evidence for the whole transfer. Report a terminal state on
/// either side even when grants or effective policy are unavailable.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Option<Policy>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub from_account_id: MailboxId,
    pub to_account_id: MailboxId,
    /// Original blobIds in order, before any deduplication.
    pub blob_ids: &'a [&'a str],
}

/// Scoped server evidence. Sizes and digests must come from storage.
#[derive(Clone, Copy)]
pub struct Blob {
    pub binding: Binding,
    pub sha256: Digest,
    pub bytes: u64,
}

/// Internal categories only. Never include identities, IDs or partial totals.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    Revoked,
    Suspended,
    InvalidTime,
    InvalidPolicy,
    InvalidBlobIds,
    TooManyBytes,
    Overflow,
    Capacity,
}

fn pin(id: Digest) -> CtOutput<Sha256> {
    CtOutput::new(id.0.into())
}

struct PinnedBlob {
    digest: CtOutput<Sha256>,
    bytes: u64,
}

/// Single-use batch. Bound each read by its pinned size in request order.
#[must_use]
pub struct Prepared {
    binding: Binding,
    blobs: Vec<PinnedBlob>,
    total_bytes: u64,
}

impl Prepared {
    pub fn blob_sizes(&self) -> impl Iterator<Item = u64> + '_ {
        self.blobs.iter().map(|blob| blob.bytes)
    }
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || binding.from_account_id == binding.to_account_id
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
        })
    }

    /// Clockless delivery of terminal evidence. Success grants no authority.
    pub fn observe(&mut self, live: Live) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.state {
            State::Revoked => Denial::Revoked,
            State::Suspended => Denial::Suspended,
            State::Active | State::Unavailable | State::Quarantined => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn authorize(&mut self, proof: &Proof<'_>, live: Live, now: i64) -> Result<Policy, Denial> {
        self.observe(live)?;
        proof.require_direct_user(self.binding)?;
        if !matches!(live.state, State::Active) {
            return Err(Denial::Forbidden);
        }
        if now < 0 || now < self.last_now || now == i64::MAX {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        if policy.tenant_id != self.binding.tenant_id
            || !(1..=MAX_BLOB_IDS).contains(&policy.max_blob_ids)
            || !(1..=MAX_TOTAL_BYTES).contains(&policy.max_total_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(policy)
    }

    /// Resolve only authorized source metadata. Return None for missing,
    /// inaccessible, protected or ambiguous blobs. No writes during lookup.
    pub fn prepare(
        &mut self,
        proof: &Proof<'_>,
        live: Live,
        request: Request<'_>,
        now: i64,
        mut resolve: impl FnMut(Binding, Digest) -> Option<Blob>,
    ) -> Result<Prepared, Denial> {
        let policy = self.authorize(proof, live, now)?;
        if request.from_account_id != self.binding.from_account_id
            || request.to_account_id != self.binding.to_account_id
        {
            return Err(Denial::Forbidden);
        }
        if !(1..=policy.max_blob_ids).contains(&request.blob_ids.len()) {
            return Err(Denial::InvalidBlobIds);
        }

        // The hard count limit bounds the pairwise constant-time comparisons.
        // Validate even the last ID before starting the first lookup.
        let mut blobs: Vec<PinnedBlob> = Vec::new();
        blobs
            .try_reserve(request.blob_ids.len())
            .map_err(|_| Denial::Capacity)?;
        for raw in request.blob_ids {
            let digest = pin(Digest::from_hex(raw).map_err(|_| Denial::InvalidBlobIds)?);
            if digest == pin(Digest([0; 32])) || blobs.iter().any(|b| b.digest == digest) {
                return Err(Denial::InvalidBlobIds);
            }
            blobs.push(PinnedBlob { digest, bytes: 0 });
        }

        let empty = CtOutput::<Sha256>::new(Sha256::digest([]));
        let mut total_bytes = 0_u64;
        for item in &mut blobs {
            let id = Digest(item.digest.clone().into_bytes().into());
            let blob = resolve(self.binding, id).ok_or(Denial::Forbidden)?;
            if blob.binding != self.binding
                || pin(blob.sha256) != item.digest
                || (blob.bytes == 0) != (item.digest == empty)
            {
                return Err(Denial::Forbidden);
            }
            total_bytes = total_bytes
                .checked_add(blob.bytes)
                .ok_or(Denial::Overflow)?;
            if total_bytes > policy.max_total_bytes {
                return Err(Denial::TooManyBytes);
            }
            item.bytes = blob.bytes;
        }
        self.last_now = now;
        Ok(Prepared {
            binding: self.binding,
            blobs,
            total_bytes,
        })
    }

    /// Recheck live authority, limits and ordered content measurements
    /// immediately before publishing any part of the copy.
    pub fn accept(
        &mut self,
        proof: &Proof<'_>,
        live: Live,
        batch: Prepared,
        measured: &[Blob],
        now: i64,
    ) -> Result<(), Denial> {
        let policy = self.authorize(proof, live, now)?;
        if batch.binding != self.binding
            || batch.blobs.len() > policy.max_blob_ids
            || batch.total_bytes > policy.max_total_bytes
            || measured.len() != batch.blobs.len()
        {
            return Err(Denial::Forbidden);
        }
        for (blob, expected) in measured.iter().zip(&batch.blobs) {
            if blob.binding != self.binding
                || pin(blob.sha256) != expected.digest
                || blob.bytes != expected.bytes
            {
                return Err(Denial::Forbidden);
            }
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_authz::principals::DelegatePermission;

    const FIRST: &str = "abababababababababababababababababababababababababababababababab";
    const SECOND: &str = "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd";
    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_blob_ids: 2,
        max_total_bytes: 10,
    };

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            from_account_id: MailboxId::new(11).unwrap(),
            to_account_id: MailboxId::new(13).unwrap(),
            user_id: ActorId::new(17).unwrap(),
            generation: Generation(3),
        }
    }

    fn foreign_bindings() -> [Binding; 5] {
        let b = binding();
        let other = MailboxId::new(19).unwrap();
        [
            Binding { tenant_id: 8, ..b },
            Binding {
                from_account_id: other,
                ..b
            },
            Binding {
                to_account_id: other,
                ..b
            },
            Binding {
                user_id: ActorId::new(19).unwrap(),
                ..b
            },
            Binding {
                generation: Generation(4),
                ..b
            },
        ]
    }

    fn proof() -> Proof<'static> {
        let b = binding();
        let grant = |account_id| {
            Some(Grant {
                tenant_id: b.tenant_id,
                account_id,
                actor: b.user_id,
                generation: b.generation,
                authority: &MailboxAuthority::Owner,
            })
        };
        Proof {
            domain_id: Some(b.tenant_id),
            user_id: b.user_id,
            generation: b.generation,
            guest: false,
            impersonated: false,
            agent: false,
            source: grant(b.from_account_id),
            destination: grant(b.to_account_id),
        }
    }

    fn live() -> Live {
        Live {
            binding: binding(),
            state: State::Active,
            policy: Some(POLICY),
        }
    }

    fn request() -> Request<'static> {
        Request {
            from_account_id: binding().from_account_id,
            to_account_id: binding().to_account_id,
            blob_ids: &[FIRST, SECOND],
        }
    }

    fn guard() -> Guard {
        Guard::new(binding()).unwrap()
    }

    fn no_lookup(_: Binding, _: Digest) -> Option<Blob> {
        panic!("unexpected metadata lookup")
    }

    fn measured() -> [Blob; 2] {
        [FIRST, SECOND].map(|raw| Blob {
            binding: binding(),
            sha256: Digest::from_hex(raw).unwrap(),
            bytes: 5,
        })
    }

    fn prepare(g: &mut Guard, now: i64) -> Prepared {
        g.prepare(&proof(), live(), request(), now, |binding, sha256| {
            Some(Blob {
                binding,
                sha256,
                bytes: 5,
            })
        })
        .unwrap()
    }

    #[test]
    fn only_distinct_accounts_and_a_direct_user_in_the_sealed_tenant() {
        let b = binding();
        for invalid in [
            Binding { tenant_id: 0, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
            Binding {
                to_account_id: b.from_account_id,
                ..b
            },
        ] {
            assert_eq!(Guard::new(invalid).err(), Some(Denial::Forbidden));
        }
        for denied in [
            Proof {
                domain_id: None,
                ..proof()
            },
            Proof {
                domain_id: Some(8),
                ..proof()
            },
            Proof {
                user_id: ActorId::new(20).unwrap(),
                ..proof()
            },
            Proof {
                generation: Generation(0),
                ..proof()
            },
            Proof {
                generation: Generation(4),
                ..proof()
            },
            Proof {
                guest: true,
                ..proof()
            },
            Proof {
                impersonated: true,
                ..proof()
            },
            Proof {
                agent: true,
                ..proof()
            },
            Proof {
                source: None,
                ..proof()
            },
            Proof {
                destination: None,
                ..proof()
            },
        ] {
            assert_eq!(
                guard()
                    .prepare(&denied, live(), request(), -1, no_lookup)
                    .err(),
                Some(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn both_grants_and_both_selectors_must_match_before_lookup() {
        let calendar = MailboxAuthority::Delegated([DelegatePermission::ManageCalendar].into());
        let read = MailboxAuthority::Delegated([DelegatePermission::Read].into());
        for source in [true, false] {
            let (granted, other, insufficient) = if source {
                (proof().source, proof().destination, &calendar)
            } else {
                (proof().destination, proof().source, &read)
            };
            let grant = granted.unwrap();
            for bad in [
                other.unwrap(),
                Grant {
                    tenant_id: 8,
                    ..grant
                },
                Grant {
                    actor: ActorId::new(20).unwrap(),
                    ..grant
                },
                Grant {
                    generation: Generation(4),
                    ..grant
                },
                Grant {
                    authority: insufficient,
                    ..grant
                },
            ] {
                let mut p = proof();
                if source {
                    p.source = Some(bad);
                } else {
                    p.destination = Some(bad);
                }
                assert_eq!(
                    guard().prepare(&p, live(), request(), 0, no_lookup).err(),
                    Some(Denial::Forbidden)
                );
            }
        }
        let r = request();
        for bad in [
            Request {
                from_account_id: r.to_account_id,
                ..r
            },
            Request {
                to_account_id: r.from_account_id,
                ..r
            },
        ] {
            assert_eq!(
                guard().prepare(&proof(), live(), bad, 0, no_lookup).err(),
                Some(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn delegated_read_and_full_access_allow_exact_limits() {
        let read = MailboxAuthority::Delegated([DelegatePermission::Read].into());
        let full = MailboxAuthority::Delegated([DelegatePermission::FullAccess].into());
        let mut p = proof();
        p.source.as_mut().unwrap().authority = &read;
        p.destination.as_mut().unwrap().authority = &full;
        let mut g = guard();
        let mut rows = measured().into_iter();
        let batch = g
            .prepare(&p, live(), request(), 0, |scope, digest| {
                let row = rows.next()?;
                assert!(scope == row.binding && digest == row.sha256);
                Some(row)
            })
            .unwrap();
        assert!(batch.blob_sizes().eq([5, 5]));
        assert_eq!(g.accept(&p, live(), batch, &measured(), 1), Ok(()));
        assert_eq!(g.last_now, 1);
    }

    #[test]
    fn only_matching_terminal_evidence_latches_even_without_grants_time_or_policy() {
        for (state, reason) in [
            (State::Revoked, Denial::Revoked),
            (State::Suspended, Denial::Suspended),
        ] {
            let mut g = guard();
            let closed = Live {
                state,
                policy: None,
                ..live()
            };
            for binding in foreign_bindings() {
                assert_eq!(
                    g.observe(Live { binding, ..closed }),
                    Err(Denial::Forbidden)
                );
            }
            let batch = prepare(&mut g, 2);
            let denied = Proof {
                source: None,
                ..proof()
            };
            assert_eq!(
                g.prepare(&denied, closed, request(), -1, no_lookup).err(),
                Some(reason)
            );
            for binding in foreign_bindings() {
                assert_eq!(
                    g.observe(Live { binding, ..closed }),
                    Err(Denial::Forbidden)
                );
            }
            assert_eq!(
                g.observe(Live {
                    state: State::Unavailable,
                    ..live()
                }),
                Err(reason)
            );
            assert_eq!(
                g.accept(&proof(), live(), batch, &measured(), 3),
                Err(reason)
            );
            assert_eq!(g.last_now, 2);

            let mut independent = guard();
            let batch = prepare(&mut independent, 0);
            assert_eq!(
                independent.accept(&denied, closed, batch, &[], i64::MAX),
                Err(reason)
            );
            assert_eq!(independent.observe(live()), Err(reason));
        }
    }

    #[test]
    fn transient_denials_and_invalid_time_or_policy_do_not_advance_clock() {
        let mut g = guard();
        let batch = prepare(&mut g, 2);
        for state in [State::Unavailable, State::Quarantined] {
            assert_eq!(
                g.prepare(&proof(), Live { state, ..live() }, request(), 9, no_lookup)
                    .err(),
                Some(Denial::Forbidden)
            );
        }
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                g.prepare(&proof(), live(), request(), now, no_lookup).err(),
                Some(Denial::InvalidTime)
            );
            let pending = prepare(&mut g, 2);
            assert_eq!(
                g.accept(&proof(), live(), pending, &measured(), now),
                Err(Denial::InvalidTime)
            );
        }
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            Some(Policy {
                max_blob_ids: 0,
                ..POLICY
            }),
            Some(Policy {
                max_blob_ids: MAX_BLOB_IDS + 1,
                ..POLICY
            }),
            Some(Policy {
                max_total_bytes: 0,
                ..POLICY
            }),
            Some(Policy {
                max_total_bytes: MAX_TOTAL_BYTES + 1,
                ..POLICY
            }),
        ] {
            let invalid = Live { policy, ..live() };
            assert_eq!(
                g.prepare(&proof(), invalid, request(), 9, no_lookup).err(),
                Some(Denial::InvalidPolicy)
            );
            let pending = prepare(&mut g, 2);
            assert_eq!(
                g.accept(&proof(), invalid, pending, &measured(), 9),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(g.last_now, 2);
        assert_eq!(g.accept(&proof(), live(), batch, &measured(), 2), Ok(()));
    }

    #[test]
    fn rejects_entire_invalid_or_duplicate_id_list_before_lookup() {
        let zero = "0".repeat(64);
        let upper = SECOND.to_ascii_uppercase();
        let live = Live {
            policy: Some(Policy {
                max_blob_ids: 3,
                ..POLICY
            }),
            ..live()
        };
        for blob_ids in [
            &[][..],
            &[FIRST, SECOND, FIRST],
            &[FIRST, FIRST],
            &[FIRST, &zero],
            &[FIRST, &upper],
            &[FIRST, "abc"],
        ] {
            let req = Request {
                blob_ids,
                ..request()
            };
            assert_eq!(
                guard().prepare(&proof(), live, req, 0, no_lookup).err(),
                Some(Denial::InvalidBlobIds)
            );
        }
    }

    #[test]
    fn hard_limits_are_inclusive_and_never_truncate() {
        let policy = Policy {
            max_blob_ids: MAX_BLOB_IDS,
            max_total_bytes: MAX_TOTAL_BYTES,
            ..POLICY
        };
        let live = Live {
            policy: Some(policy),
            ..live()
        };
        let ids: Vec<_> = (1..=MAX_BLOB_IDS + 1)
            .map(|i| format!("{i:064x}"))
            .collect();
        let mut refs: Vec<_> = ids.iter().map(String::as_str).collect();
        let mut g = guard();
        let oversized = Request {
            blob_ids: &refs,
            ..request()
        };
        assert_eq!(
            g.prepare(&proof(), live, oversized, 0, no_lookup).err(),
            Some(Denial::InvalidBlobIds)
        );
        refs.pop();
        let exact = Request {
            blob_ids: &refs,
            ..request()
        };
        let batch = g
            .prepare(&proof(), live, exact, 0, |binding, sha256| {
                Some(Blob {
                    binding,
                    sha256,
                    bytes: crate::blob_copy_quota_guard::MAX_BLOB_BYTES,
                })
            })
            .unwrap();
        assert_eq!(batch.total_bytes, MAX_TOTAL_BYTES);
        assert_eq!(batch.blobs.len(), MAX_BLOB_IDS);
    }

    #[test]
    fn missing_foreign_or_substituted_metadata_is_opaque_and_atomic() {
        let [first, second] = measured();
        let foreign = foreign_bindings().map(|binding| Some(Blob { binding, ..second }));
        for bad in foreign.into_iter().chain([
            None,
            Some(first),
            Some(Blob {
                sha256: Digest([0; 32]),
                ..second
            }),
            Some(Blob { bytes: 0, ..second }),
        ]) {
            let mut g = guard();
            let mut rows = [Some(first), bad].into_iter();
            let result = g.prepare(&proof(), live(), request(), 9, |_, _| rows.next().flatten());
            assert_eq!(format!("{:?}", result.err()), "Some(Forbidden)");
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn only_empty_content_may_have_zero_length() {
        let empty = format!("{:x}", Sha256::digest([]));
        let req = Request {
            blob_ids: &[&empty],
            ..request()
        };
        for bytes in [0, 1] {
            let result = guard().prepare(&proof(), live(), req, 0, |binding, sha256| {
                Some(Blob {
                    binding,
                    sha256,
                    bytes,
                })
            });
            assert_eq!(result.is_ok(), bytes == 0);
        }
    }

    #[test]
    fn checked_sum_rejects_excess_and_overflow_without_advancing_clock() {
        for (sizes, reason) in [
            (&[11][..], Denial::TooManyBytes),
            (&[5, 6], Denial::TooManyBytes),
            (&[5, u64::MAX], Denial::Overflow),
        ] {
            let mut g = guard();
            let mut sizes = sizes.iter().copied();
            let result = g.prepare(&proof(), live(), request(), 9, |binding, sha256| {
                Some(Blob {
                    binding,
                    sha256,
                    bytes: sizes.next()?,
                })
            });
            assert_eq!(result.err(), Some(reason));
            assert_eq!(g.last_now, 0);
        }
    }

    #[test]
    fn publication_requires_complete_ordered_measurements_and_current_authority() {
        let [a, b] = measured();
        let mut g = guard();
        for rows in [
            &[a][..],
            &[a, b, b],
            &[b, a],
            &[a, a],
            &[a, Blob { bytes: 4, ..b }],
            &[
                a,
                Blob {
                    binding: foreign_bindings()[0],
                    ..b
                },
            ],
        ] {
            let batch = prepare(&mut g, 1);
            assert_eq!(
                g.accept(&proof(), live(), batch, rows, 9),
                Err(Denial::Forbidden)
            );
        }
        for policy in [
            Policy {
                max_blob_ids: 1,
                ..POLICY
            },
            Policy {
                max_total_bytes: 9,
                ..POLICY
            },
        ] {
            let batch = prepare(&mut g, 1);
            let tighter = Live {
                policy: Some(policy),
                ..live()
            };
            assert_eq!(
                g.accept(&proof(), tighter, batch, &measured(), 9),
                Err(Denial::Forbidden)
            );
        }
        let batch = prepare(&mut g, 1);
        let denied = Proof {
            destination: None,
            ..proof()
        };
        assert_eq!(
            g.accept(&denied, live(), batch, &measured(), 9),
            Err(Denial::Forbidden)
        );
        assert_eq!(g.last_now, 1);
    }
}

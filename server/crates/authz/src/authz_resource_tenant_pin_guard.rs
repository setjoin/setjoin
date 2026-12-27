//! Pin direct-user resource access to a server-issued binding. This profile
//! requires an independent tenant ID equal to the sealed domain. Domain
//! membership alone grants no access.
//!
//! Serialize checks and events per binding. The host bounds bindings per
//! tenant and preserves terminal and clock state across restarts or requires
//! a new generation. Never create a guard from URL parameters.
#![forbid(unsafe_code)]

use crate::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use std::collections::HashSet;

pub const MAX_BATCH_IDS: usize = 256;

/// Internal reasons only. Return a uniform forbidden response on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    Revoked,
    Compromised,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub user_id: i64,
    pub generation: Generation,
}

impl Binding {
    fn require_direct_user(self, user: &UserPrincipal) -> Result<(), Denial> {
        if user.domain_id() != Some(self.tenant_id)
            || user.user().get() != self.user_id
            || user.generation() == Generation(0)
            || user.generation() != self.generation
            || user.is_guest()
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_batch_ids: usize,
}

impl Policy {
    fn validate(self, ceiling: usize) -> Result<(), Denial> {
        if !(1..=ceiling).contains(&self.max_batch_ids) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Preserve both terminal flags even when eligibility cannot be established.
#[derive(Clone, Copy, Default)]
pub struct Status {
    pub eligible: bool,
    pub revoked: bool,
    pub compromised: bool,
}

/// Trusted evidence independent of the request.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy,
}

/// Untrusted route selectors. Reject malformed or ambiguous parameters at
/// decoding time. Only an absent parameter may be represented by `None`.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub url_tenant_id: Option<i64>,
    pub url_owner_id: Option<i64>,
    pub resource_ids: &'a [i64],
}

/// One authoritative ownership row, never projected from the request.
#[derive(Clone, Copy)]
pub struct Resource {
    pub resource_id: i64,
    pub tenant_id: i64,
    pub owner_id: i64,
}

pub struct AuthzResourceTenantPinGuard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Denial>,
    last_now: i64,
}

impl AuthzResourceTenantPinGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.user_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::Forbidden);
        }
        ceiling.validate(MAX_BATCH_IDS)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Apply authority events without a clock, policy or principal.
    /// Compromise upgrades revocation. Ineligibility is transient.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::Forbidden);
        }
        if status.compromised {
            self.terminal = Some(Denial::Compromised);
        } else if status.revoked && self.terminal.is_none() {
            self.terminal = Some(Denial::Revoked);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if !status.eligible {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    /// Check the complete batch at trusted Unix time `now`. Scope the single
    /// lookup by the sealed user's domain and ID. Return one row per ID in any
    /// order, or `None` on any read error. Bound the read by the requested count
    /// and reject overflow. Repeat ownership predicates in the operation itself.
    pub fn check<Rows: AsRef<[Resource]>>(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        request: &Request<'_>,
        now: i64,
        lookup: impl FnOnce(&UserPrincipal, &[i64]) -> Option<Rows>,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.status)?;
        self.binding.require_direct_user(user)?;
        live.policy.validate(self.ceiling.max_batch_ids)?;
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Denial::InvalidTime);
        }
        let ids = request.resource_ids;
        if request
            .url_tenant_id
            .is_some_and(|id| id != self.binding.tenant_id)
            || request
                .url_owner_id
                .is_some_and(|id| id != self.binding.user_id)
            || !(1..=live.policy.max_batch_ids).contains(&ids.len())
        {
            return Err(Denial::Forbidden);
        }

        let mut pending = HashSet::new();
        pending
            .try_reserve(ids.len())
            .map_err(|_| Denial::Forbidden)?;
        for &id in ids {
            if id <= 0 || !pending.insert(id) {
                return Err(Denial::Forbidden);
            }
        }

        let rows = lookup(user, ids).ok_or(Denial::Forbidden)?;
        let rows = rows.as_ref();
        if rows.len() != ids.len() {
            return Err(Denial::Forbidden);
        }
        // Equal cardinality plus one successful removal per row proves exact
        // coverage. Check the entire batch without revealing a failing index.
        let mut valid = true;
        for row in rows {
            valid &= pending.remove(&row.resource_id);
            valid &= row.tenant_id == self.binding.tenant_id;
            valid &= row.owner_id == self.binding.user_id;
        }
        if !valid {
            return Err(Denial::Forbidden);
        }
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::principals::AuditMeta;
    use setjoin_contracts::ids::ActorId;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        user_id: 23,
        generation: Generation(4),
    };
    const ACTIVE: Status = Status {
        eligible: true,
        revoked: false,
        compromised: false,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        status: ACTIVE,
        policy: Policy { max_batch_ids: 2 },
    };
    const REQUEST: Request<'static> = Request {
        url_tenant_id: Some(7),
        url_owner_id: Some(23),
        resource_ids: &[11, 12],
    };
    const FIRST: Resource = Resource {
        tenant_id: 7,
        owner_id: 23,
        resource_id: 11,
    };
    const SECOND: Resource = Resource {
        resource_id: 12,
        ..FIRST
    };

    fn guard() -> AuthzResourceTenantPinGuard {
        AuthzResourceTenantPinGuard::new(BINDING, LIVE.policy).unwrap()
    }

    fn principal(
        id: i64,
        domain: Option<i64>,
        generation: u64,
        guest: bool,
        act: bool,
    ) -> UserPrincipal {
        UserPrincipal::new(
            ActorId::new(id).unwrap(),
            guest,
            domain,
            Default::default(),
            Default::default(),
            Generation(generation),
            act.then(|| ActorId::new(42).unwrap()),
            AuditMeta::new("", ""),
        )
    }

    fn owner() -> UserPrincipal {
        principal(23, Some(7), 4, false, false)
    }

    fn unexpected_lookup(_: &UserPrincipal, _: &[i64]) -> Option<[Resource; 2]> {
        panic!("lookup before admission")
    }

    fn check_owned(g: &mut AuthzResourceTenantPinGuard, now: i64) -> Result<(), Denial> {
        let user = owner();
        g.check(LIVE, &user, &REQUEST, now, |sealed, ids| {
            assert!(std::ptr::eq(sealed, &user));
            assert_eq!(ids, &[11, 12]);
            Some([SECOND, FIRST])
        })
    }

    #[test]
    fn exact_batch_in_any_order_and_single_id_without_url_assertions() {
        let mut g = guard();
        assert_eq!(check_owned(&mut g, 0), Ok(()));
        let request = Request {
            url_tenant_id: None,
            url_owner_id: None,
            resource_ids: &[11],
        };
        let live = Live {
            policy: Policy { max_batch_ids: 1 },
            ..LIVE
        };
        assert_eq!(
            g.check(live, &owner(), &request, 0, |_, _| Some([FIRST])),
            Ok(())
        );
        assert_eq!(
            g.check(live, &owner(), &REQUEST, 1, unexpected_lookup),
            Err(Forbidden)
        );
        assert_eq!(check_owned(&mut g, 0), Ok(()));
    }

    #[test]
    fn hard_batch_limit_is_inclusive_and_checked_before_lookup() {
        let policy = Policy {
            max_batch_ids: MAX_BATCH_IDS,
        };
        let live = Live { policy, ..LIVE };
        let mut g = AuthzResourceTenantPinGuard::new(BINDING, policy).unwrap();
        let mut ids: Vec<_> = (1..=i64::try_from(MAX_BATCH_IDS).unwrap()).collect();
        let request = Request {
            resource_ids: &ids,
            ..REQUEST
        };
        assert_eq!(
            g.check(live, &owner(), &request, 0, |_, ids| {
                Some(
                    ids.iter()
                        .map(|&resource_id| Resource {
                            resource_id,
                            ..FIRST
                        })
                        .collect::<Vec<_>>(),
                )
            }),
            Ok(())
        );
        ids.push(i64::MAX);
        let oversized = Request {
            resource_ids: &ids,
            ..REQUEST
        };
        assert_eq!(
            g.check(live, &owner(), &oversized, 1, unexpected_lookup),
            Err(Forbidden)
        );
    }

    #[test]
    fn binding_must_be_positive_and_match_the_sealed_direct_user() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                user_id: 0,
                ..BINDING
            },
            Binding {
                user_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                AuthzResourceTenantPinGuard::new(binding, LIVE.policy),
                Err(Forbidden)
            ));
        }
        let mut g = guard();
        for user in [
            principal(24, Some(7), 4, false, false),
            principal(23, None, 4, false, false),
            principal(23, Some(8), 4, false, false),
            principal(23, Some(7), 0, false, false),
            principal(23, Some(7), 5, false, false),
            principal(23, Some(7), 4, true, false),
            principal(23, Some(7), 4, false, true),
            owner().with_agent_grant_id(Some("test".into())),
        ] {
            assert_eq!(
                g.check(LIVE, &user, &REQUEST, 10, unexpected_lookup),
                Err(Forbidden)
            );
        }
        assert_eq!(check_owned(&mut g, 0), Ok(()));
    }

    #[test]
    fn url_spoofing_and_invalid_batches_never_reach_lookup() {
        let mut g = guard();
        for id in [-1, 0, 8, 24] {
            for request in [
                Request {
                    url_tenant_id: Some(id),
                    ..REQUEST
                },
                Request {
                    url_owner_id: Some(id),
                    ..REQUEST
                },
            ] {
                assert_eq!(
                    g.check(LIVE, &owner(), &request, 10, unexpected_lookup),
                    Err(Forbidden)
                );
            }
        }
        for resource_ids in [&[][..], &[11, 0], &[11, -1], &[11, 11], &[11, 12, 13]] {
            let request = Request {
                resource_ids,
                ..REQUEST
            };
            assert_eq!(
                g.check(LIVE, &owner(), &request, 10, unexpected_lookup),
                Err(Forbidden)
            );
        }
        assert_eq!(check_owned(&mut g, 0), Ok(()));
    }

    #[test]
    fn all_ownership_and_lookup_failures_have_the_same_denial_and_no_clock_effect() {
        let mut g = guard();
        for second in [
            Resource {
                tenant_id: 8,
                ..SECOND
            },
            Resource {
                tenant_id: 0,
                ..SECOND
            },
            Resource {
                tenant_id: -1,
                ..SECOND
            },
            Resource {
                owner_id: 24,
                ..SECOND
            },
            Resource {
                owner_id: 0,
                ..SECOND
            },
            Resource {
                owner_id: -1,
                ..SECOND
            },
            Resource {
                resource_id: 0,
                ..SECOND
            },
            Resource {
                resource_id: 13,
                ..SECOND
            },
            FIRST,
        ] {
            assert_eq!(
                g.check(LIVE, &owner(), &REQUEST, 20, |_, _| Some([FIRST, second])),
                Err(Forbidden)
            );
        }
        for rows in [
            None,
            Some(&[][..]),
            Some(&[FIRST]),
            Some(&[FIRST, SECOND, FIRST]),
        ] {
            assert_eq!(
                g.check(LIVE, &owner(), &REQUEST, i64::MAX - 1, |_, _| rows),
                Err(Forbidden)
            );
        }
        assert_eq!(check_owned(&mut g, 0), Ok(()));
    }

    #[test]
    fn policy_is_never_clamped_and_invalid_observations_cannot_advance_time() {
        for max_batch_ids in [0, MAX_BATCH_IDS + 1, usize::MAX] {
            assert!(matches!(
                AuthzResourceTenantPinGuard::new(BINDING, Policy { max_batch_ids }),
                Err(InvalidPolicy)
            ));
        }
        let mut g = guard();
        assert_eq!(check_owned(&mut g, 5), Ok(()));
        for max_batch_ids in [0, 3, usize::MAX] {
            let live = Live {
                policy: Policy { max_batch_ids },
                ..LIVE
            };
            assert_eq!(
                g.check(live, &owner(), &REQUEST, i64::MAX - 1, unexpected_lookup),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, 4, i64::MAX] {
            assert_eq!(
                g.check(LIVE, &owner(), &REQUEST, now, unexpected_lookup),
                Err(InvalidTime)
            );
        }
        assert_eq!(check_owned(&mut g, 5), Ok(()));
        assert_eq!(check_owned(&mut g, i64::MAX - 1), Ok(()));
    }

    #[test]
    fn foreign_evidence_cannot_set_upgrade_or_read_a_latch() {
        let compromised = Status {
            compromised: true,
            ..ACTIVE
        };
        let revoked = Status {
            revoked: true,
            ..ACTIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                user_id: 24,
                ..BINDING
            },
            Binding {
                generation: Generation(5),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let mut g = guard();
            let live = Live {
                binding,
                status: compromised,
                ..LIVE
            };
            assert_eq!(
                g.check(live, &owner(), &REQUEST, -1, unexpected_lookup),
                Err(Forbidden)
            );
            assert_eq!(check_owned(&mut g, 0), Ok(()));
            assert_eq!(g.observe(BINDING, revoked), Err(Revoked));
            assert_eq!(g.observe(binding, compromised), Err(Forbidden));
            assert_eq!(g.observe(BINDING, ACTIVE), Err(Revoked));
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_every_check_and_compromise_dominates() {
        let revoked = Status {
            revoked: true,
            ..Status::default()
        };
        let compromised = Status {
            compromised: true,
            ..Status::default()
        };
        let both = Status {
            revoked: true,
            ..compromised
        };
        let guest = principal(23, None, 0, true, false);
        for (status, reason) in [
            (revoked, Revoked),
            (compromised, Compromised),
            (both, Compromised),
        ] {
            let mut g = guard();
            assert_eq!(g.observe(BINDING, Status::default()), Err(Forbidden));
            assert_eq!(check_owned(&mut g, 1), Ok(()));
            let live = Live {
                status,
                policy: Policy { max_batch_ids: 0 },
                ..LIVE
            };
            assert_eq!(
                g.check(live, &guest, &REQUEST, -1, unexpected_lookup),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, Status::default()), Err(reason));
            assert_eq!(
                g.check(LIVE, &owner(), &REQUEST, i64::MAX, unexpected_lookup),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, compromised), Err(Compromised));
            assert_eq!(g.observe(BINDING, revoked), Err(Compromised));
            assert_eq!(
                g.check(LIVE, &owner(), &REQUEST, 2, unexpected_lookup),
                Err(Compromised)
            );
        }
    }
}

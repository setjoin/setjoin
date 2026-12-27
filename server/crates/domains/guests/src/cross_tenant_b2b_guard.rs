//! Process-local preflight for one B2B operation. Serialize observations and
//! admission through one guard per local tenant. Restore durable blocks and
//! revocations before serving after restart. Reducers retain write authority.
//! Only supply server-resolved bindings, verified claims and fresh policies.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap};

pub const MAX_PARTNERS_PER_TENANT: usize = 4_096;
pub const MAX_RULES_PER_LIST: usize = 256;
const MAX_UTC_SECS: i64 = 253_402_300_799;
const PERMISSIONS: [&str; 2] = ["security.write", "sharing.manage"];

/// Uniform refusal, including unknown and blocked partners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Stable directory IDs. Never reassign a partner ID on a domain change.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub partner_tenant_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Direction {
    Inbound,
    Outbound,
}

/// Resolve the target and direction independently of the claims.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request {
    pub target: Binding,
    pub direction: Direction,
}

/// Origin of a verified positive claim for this exact subject and session.
#[derive(Clone, Copy)]
pub enum Proof {
    Missing,
    Local,
    Partner,
}

impl Proof {
    fn satisfies(self, trust_partner: bool) -> bool {
        match self {
            Self::Missing => false,
            Self::Local => true,
            Self::Partner => trust_partner,
        }
    }
}

/// Verified issuer, audience, subject and direction for the live binding.
/// Use the intersection of the proofs' validity windows in UTC Unix seconds.
#[derive(Clone, Copy)]
pub struct Claims<'a> {
    /// Independently verified scope of these proofs.
    pub scope: Request,
    pub partner_domain: &'a str,
    pub issued_at: i64,
    pub expires_at: i64,
    pub mfa: Proof,
    pub compliant_device: Proof,
}

/// Committed evidence independent of policy or caller eligibility. A local
/// tenant block covers every partner. A revocation covers both directions of
/// this partnership, including any future domain aliases.
#[derive(Clone, Copy)]
pub struct LiveTrust<'a> {
    pub binding: Binding,
    pub tenant_blocked: bool,
    pub revoked: bool,
    pub active: bool,
    pub claims: Option<Claims<'a>>,
}

#[derive(Clone, Copy)]
pub struct Partner<'a> {
    pub tenant_id: i64,
    pub domain: &'a str,
}

/// Allow only exact ID and DNS name pairs. Block by ID or by DNS name
/// including subdomains. Empty allowlists deny access.
#[derive(Clone, Copy)]
pub struct Rules<'a> {
    pub allow: &'a [Partner<'a>],
    pub blocked_tenants: &'a [i64],
    pub blocked_domains: &'a [&'a str],
    pub require_mfa: bool,
    pub trust_partner_mfa: bool,
    pub require_compliant_device: bool,
    pub trust_partner_device: bool,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub inbound: Rules<'a>,
    pub outbound: Rules<'a>,
}

// Reject escapes, non-ASCII mappings, empty labels and literals before
// matching. Internationalized names must already be valid DNS A-labels.
fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host.eq_ignore_ascii_case(name))
}

impl Rules<'_> {
    fn valid(&self, tenant: i64) -> bool {
        let external = |id: i64| id > 0 && id != tenant;
        self.allow.len() <= MAX_RULES_PER_LIST
            && self.blocked_tenants.len() <= MAX_RULES_PER_LIST
            && self.blocked_domains.len() <= MAX_RULES_PER_LIST
            && self
                .allow
                .iter()
                .all(|p| external(p.tenant_id) && valid_domain(p.domain))
            && self.blocked_tenants.iter().all(|&id| external(id))
            && self.blocked_domains.iter().all(|name| valid_domain(name))
    }

    fn permits(&self, partner: i64, claims: Claims<'_>) -> bool {
        if self.blocked_tenants.contains(&partner) {
            return false;
        }
        let mut suffix = claims.partner_domain;
        loop {
            if self
                .blocked_domains
                .iter()
                .any(|d| d.eq_ignore_ascii_case(suffix))
            {
                return false;
            }
            let Some((_, parent)) = suffix.split_once('.') else {
                break;
            };
            suffix = parent;
        }
        self.allow
            .iter()
            .any(|p| p.tenant_id == partner && p.domain.eq_ignore_ascii_case(claims.partner_domain))
            && (!self.require_mfa || claims.mfa.satisfies(self.trust_partner_mfa))
            && (!self.require_compliant_device
                || claims.compliant_device.satisfies(self.trust_partner_device))
    }
}

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    home: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        permitted: impl Fn(&str) -> bool,
        global_any: impl Fn(&[&str]) -> bool,
    ) -> Result<(), Denied> {
        let (_, generation) = self.user;
        if self.user != self.admin
            || generation == Generation(0)
            || i64::try_from(generation.0).is_err()
            || self.home != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self
                .sod
                .is_some_and(|c| c.len() != 1 || !c.contains("security"))
        {
            return Err(Denied);
        }
        // A second role's unconfined reach cannot widen an OU/set grant.
        let single_domain_role = self.roles == 1 && self.admin_scope == Some(tenant);
        PERMISSIONS
            .iter()
            .any(|&key| permitted(key) && (single_domain_role || global_any(&[key])))
            .then_some(())
            .ok_or(Denied)
    }
}

enum PartnerState {
    Active { last_now: i64 },
    Revoked,
}

pub struct CrossTenantB2bGuard {
    tenant_id: i64,
    blocked: bool,
    reject_untracked: bool,
    partners: HashMap<i64, PartnerState>,
}

impl CrossTenantB2bGuard {
    pub fn new(tenant_id: i64) -> Result<Self, Denied> {
        if tenant_id <= 0 {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            blocked: false,
            reject_untracked: false,
            partners: HashMap::new(),
        })
    }

    fn reserve_partner(&mut self) -> Result<(), Denied> {
        if self.partners.len() >= MAX_PARTNERS_PER_TENANT {
            return Err(Denied);
        }
        self.partners.try_reserve(1).map_err(|_| Denied)
    }

    /// Also call on lifecycle notifications without a request. A matching
    /// terminal event returns a refusal even when recorded successfully.
    /// A successful observation alone grants no access.
    pub fn observe(&mut self, target: Binding, live: LiveTrust<'_>) -> Result<(), Denied> {
        let partner = target.partner_tenant_id;
        if live.binding != target
            || target.tenant_id != self.tenant_id
            || partner <= 0
            || partner == self.tenant_id
        {
            return Err(Denied);
        }
        if live.tenant_blocked {
            self.blocked = true;
        }
        match self.partners.get_mut(&partner) {
            Some(PartnerState::Revoked) => return Err(Denied),
            Some(state) if live.revoked => *state = PartnerState::Revoked,
            None if live.revoked => {
                if self.reserve_partner().is_ok() {
                    self.partners.insert(partner, PartnerState::Revoked);
                } else {
                    // Never lose an early tombstone or evict another partner,
                    // without bricking already-active tracked partnerships.
                    self.reject_untracked = true;
                }
            }
            None if self.reject_untracked => return Err(Denied),
            _ => {}
        }
        if self.blocked || live.revoked {
            return Err(Denied);
        }
        Ok(())
    }

    /// Require a fresh direct local admin holding security.write or
    /// sharing.manage. Resolve a complete tenant snapshot or return None.
    pub fn authorize<'a>(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request,
        live: LiveTrust<'_>,
        now: i64,
        lookup: impl FnOnce(i64) -> Option<Policy<'a>>,
    ) -> Result<(), Denied> {
        self.check(
            request,
            live,
            now,
            |tenant| {
                Access {
                    user: (user.user(), user.generation()),
                    admin: (admin.actor(), admin.generation()),
                    home: user.domain_id(),
                    guest: user.is_guest(),
                    impersonated: user.impersonator().is_some(),
                    agent: user.agent_grant_id().is_some(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined(),
                    sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
                }
                .require_direct_user(
                    tenant,
                    |key| admin.require_permission(key).is_ok(),
                    |keys| admin.global_any(keys),
                )
            },
            lookup,
        )
    }

    fn check<'a>(
        &mut self,
        request: Request,
        live: LiveTrust<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denied>,
        lookup: impl FnOnce(i64) -> Option<Policy<'a>>,
    ) -> Result<(), Denied> {
        let Request { target, direction } = request;
        self.observe(target, live)?;
        if !(0..=MAX_UTC_SECS).contains(&now) || !live.active {
            return Err(Denied);
        }
        authorize(self.tenant_id)?;
        let claims = live.claims.ok_or(Denied)?;
        if claims.scope != request
            || claims.issued_at < 0
            || claims.expires_at > MAX_UTC_SECS
            || !(claims.issued_at..claims.expires_at).contains(&now)
            || !valid_domain(claims.partner_domain)
        {
            return Err(Denied);
        }
        let partner = target.partner_tenant_id;
        let new_partner = match self.partners.get(&partner) {
            Some(PartnerState::Active { last_now }) if now >= *last_now => false,
            None if !self.reject_untracked && self.partners.len() < MAX_PARTNERS_PER_TENANT => true,
            _ => return Err(Denied),
        };
        let policy = lookup(self.tenant_id).ok_or(Denied)?;
        if policy.tenant_id != self.tenant_id
            || !policy.inbound.valid(self.tenant_id)
            || !policy.outbound.valid(self.tenant_id)
        {
            return Err(Denied);
        }
        let rules = match direction {
            Direction::Inbound => policy.inbound,
            Direction::Outbound => policy.outbound,
        };
        if !rules.permits(partner, claims) {
            return Err(Denied);
        }
        if new_partner {
            self.reserve_partner()?;
        }
        self.partners
            .insert(partner, PartnerState::Active { last_now: now });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Direction::{Inbound, Outbound};
    use Proof::{Local, Missing, Partner as Remote};

    const PAIR: Binding = Binding {
        tenant_id: 7,
        partner_tenant_id: 9,
    };
    const REQUEST: Request = Request {
        target: PAIR,
        direction: Inbound,
    };
    const CLAIMS: Claims<'static> = Claims {
        scope: REQUEST,
        partner_domain: "Guest.Partner.example",
        issued_at: 10,
        expires_at: 30,
        mfa: Remote,
        compliant_device: Local,
    };
    const LIVE: LiveTrust<'static> = LiveTrust {
        binding: PAIR,
        tenant_blocked: false,
        revoked: false,
        active: true,
        claims: Some(CLAIMS),
    };
    const PARTNER: Partner<'static> = Partner {
        tenant_id: 9,
        domain: "guest.partner.example",
    };
    const RULES: Rules<'static> = Rules {
        allow: &[PARTNER],
        blocked_tenants: &[],
        blocked_domains: &[],
        require_mfa: true,
        trust_partner_mfa: true,
        require_compliant_device: true,
        trust_partner_device: false,
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        inbound: RULES,
        outbound: Rules {
            allow: &[],
            ..RULES
        },
    };

    fn guard() -> CrossTenantB2bGuard {
        CrossTenantB2bGuard::new(7).unwrap()
    }

    fn access() -> Access<'static> {
        let actor = (ActorId::new(42).unwrap(), Generation(5));
        Access {
            user: actor,
            admin: actor,
            home: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            sod: None,
        }
    }

    fn admin(tenant: i64) -> Result<(), Denied> {
        access().require_direct_user(tenant, |p| p == "security.write", |_| false)
    }

    fn no_admin(_: i64) -> Result<(), Denied> {
        panic!("terminal or foreign evidence must precede authorization")
    }

    fn no_lookup(_: i64) -> Option<Policy<'static>> {
        panic!("must not resolve policy")
    }

    fn load(tenant: i64) -> Option<Policy<'static>> {
        assert_eq!(tenant, 7);
        Some(POLICY)
    }

    #[test]
    fn identity_generation_and_scope_precede_permission_and_policy_lookups() {
        let (id, generation) = access().user;
        let mut g = guard();
        let mut reject = |a: Access<'_>| {
            let check = |tenant| {
                a.require_direct_user(
                    tenant,
                    |_| panic!("ineligible actor"),
                    |_| panic!("ineligible scope"),
                )
            };
            assert_eq!(g.check(REQUEST, LIVE, 10, check, no_lookup), Err(Denied));
        };
        for bad in [
            Access {
                home: None,
                ..access()
            },
            Access {
                home: Some(8),
                ..access()
            },
            Access {
                admin_scope: Some(8),
                ..access()
            },
            Access {
                guest: true,
                ..access()
            },
            Access {
                agent: true,
                ..access()
            },
            Access {
                impersonated: true,
                ..access()
            },
            Access {
                unconfined: false,
                ..access()
            },
            Access {
                roles: 0,
                ..access()
            },
            Access {
                admin: (ActorId::new(43).unwrap(), generation),
                ..access()
            },
            Access {
                admin: (id, Generation(6)),
                ..access()
            },
        ] {
            reject(bad);
        }
        for bad in [Generation(0), Generation(u64::MAX)] {
            reject(Access {
                user: (id, bad),
                admin: (id, bad),
                ..access()
            });
        }
        assert!(g.partners.is_empty());
    }

    #[test]
    fn exact_security_class_and_same_permission_must_supply_unconfined_reach() {
        for key in ["security.write", "sharing.manage"] {
            for classes in [
                vec![],
                vec!["system"],
                vec!["audit"],
                vec!["security "],
                vec!["security", "system"],
                vec!["security"],
            ] {
                let sod = classes.iter().copied().map(String::from).collect();
                let a = Access {
                    sod: Some(&sod),
                    ..access()
                };
                assert_eq!(
                    a.require_direct_user(7, |p| p == key, |_| false).is_ok(),
                    classes == ["security"]
                );
            }
            for a in [
                Access {
                    roles: 2,
                    ..access()
                },
                Access {
                    admin_scope: None,
                    ..access()
                },
                Access {
                    roles: 2,
                    admin_scope: None,
                    ..access()
                },
            ] {
                assert_eq!(
                    a.require_direct_user(7, |p| p == key, |keys| !keys.contains(&key)),
                    Err(Denied)
                );
                assert_eq!(
                    a.require_direct_user(7, |p| p == key, |keys| keys == [key]),
                    Ok(())
                );
            }
        }
        for key in [
            "security.read",
            "security.*",
            "sharing.manage.extra",
            "guests.manage",
        ] {
            assert_eq!(
                access().require_direct_user(7, |p| p == key, |_| true),
                Err(Denied)
            );
        }
    }

    #[test]
    fn both_directions_require_exact_pairs_and_blocks_always_win() {
        let mut g = guard();
        for direction in [Inbound, Outbound] {
            let req = Request {
                direction,
                ..REQUEST
            };
            let live = LiveTrust {
                claims: Some(Claims {
                    scope: req,
                    ..CLAIMS
                }),
                ..LIVE
            };
            let mut run = |rules: Rules<'_>| {
                let policy = match direction {
                    Inbound => Policy {
                        inbound: rules,
                        outbound: RULES,
                        ..POLICY
                    },
                    Outbound => Policy {
                        outbound: rules,
                        ..POLICY
                    },
                };
                g.check(req, live, 10, admin, |_| Some(policy))
            };
            assert_eq!(run(RULES), Ok(()));
            for rejected in [
                Rules {
                    allow: &[],
                    ..RULES
                },
                Rules {
                    allow: &[Partner {
                        tenant_id: 8,
                        ..PARTNER
                    }],
                    ..RULES
                },
                Rules {
                    allow: &[Partner {
                        domain: "partner.example",
                        ..PARTNER
                    }],
                    ..RULES
                },
                Rules {
                    blocked_tenants: &[8, 9],
                    ..RULES
                },
                Rules {
                    blocked_domains: &["guest.partner.example"],
                    ..RULES
                },
                Rules {
                    blocked_domains: &["PARTNER.EXAMPLE"],
                    ..RULES
                },
            ] {
                assert_eq!(run(rejected), Err(Denied));
            }
            assert_eq!(
                run(Rules {
                    blocked_domains: &["artner.example"],
                    ..RULES
                }),
                Ok(())
            );
        }
        let out = Request {
            direction: Outbound,
            ..REQUEST
        };
        assert_eq!(g.check(out, LIVE, 10, admin, no_lookup), Err(Denied));
        let live = LiveTrust {
            claims: Some(Claims {
                scope: out,
                ..CLAIMS
            }),
            ..LIVE
        };
        assert_eq!(g.check(out, live, 10, admin, load), Err(Denied));
    }

    #[test]
    fn mfa_and_device_floors_have_independent_issuer_trust() {
        let run = |mfa, compliant_device, rules| {
            let claims = Claims {
                mfa,
                compliant_device,
                ..CLAIMS
            };
            guard().check(
                REQUEST,
                LiveTrust {
                    claims: Some(claims),
                    ..LIVE
                },
                10,
                admin,
                |_| {
                    Some(Policy {
                        inbound: rules,
                        ..POLICY
                    })
                },
            )
        };
        let device_only = Rules {
            trust_partner_mfa: false,
            trust_partner_device: true,
            ..RULES
        };
        for rules in [RULES, device_only] {
            assert_eq!(run(Missing, Local, rules), Err(Denied));
            assert_eq!(run(Local, Missing, rules), Err(Denied));
            assert_eq!(run(Remote, Remote, rules), Err(Denied));
            assert_eq!(run(Local, Local, rules), Ok(()));
        }
        assert_eq!(run(Remote, Local, RULES), Ok(()));
        assert_eq!(run(Remote, Local, device_only), Err(Denied));
        assert_eq!(run(Local, Remote, RULES), Err(Denied));
        assert_eq!(run(Local, Remote, device_only), Ok(()));
        assert_eq!(
            run(
                Missing,
                Local,
                Rules {
                    require_mfa: false,
                    ..RULES
                }
            ),
            Ok(())
        );
        assert_eq!(
            run(
                Local,
                Missing,
                Rules {
                    require_compliant_device: false,
                    ..RULES
                }
            ),
            Ok(())
        );
    }

    #[test]
    fn foreign_or_invalid_bindings_cannot_burn_a_partner_or_tenant() {
        let mut g = guard();
        let kill = LiveTrust {
            tenant_blocked: true,
            revoked: true,
            ..LIVE
        };
        for id in [0, -1] {
            assert!(CrossTenantB2bGuard::new(id).is_err());
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..PAIR
            },
            Binding {
                partner_tenant_id: 0,
                ..PAIR
            },
            Binding {
                partner_tenant_id: -1,
                ..PAIR
            },
            Binding {
                partner_tenant_id: 7,
                ..PAIR
            },
        ] {
            assert_eq!(
                g.observe(binding, LiveTrust { binding, ..kill }),
                Err(Denied)
            );
        }
        let wrong = Binding {
            partner_tenant_id: 8,
            ..PAIR
        };
        for binding in [
            wrong,
            Binding {
                tenant_id: 8,
                ..PAIR
            },
        ] {
            let live = LiveTrust { binding, ..kill };
            assert_eq!(g.check(REQUEST, live, -1, no_admin, no_lookup), Err(Denied));
            let scope = Request {
                target: binding,
                ..REQUEST
            };
            let claims = Claims { scope, ..CLAIMS };
            let swapped = LiveTrust {
                claims: Some(claims),
                ..LIVE
            };
            assert_eq!(g.check(REQUEST, swapped, 10, admin, no_lookup), Err(Denied));
        }
        assert!(g.partners.is_empty());
        assert_eq!(g.check(REQUEST, LIVE, 10, admin, load), Ok(()));
    }

    #[test]
    fn terminal_evidence_precedes_authority_time_and_nonterminal_checks() {
        for now in [-1, 15, i64::MAX] {
            for existing in [false, true] {
                for (tenant_blocked, revoked) in [(true, false), (false, true), (true, true)] {
                    let mut g = guard();
                    if existing {
                        assert_eq!(g.check(REQUEST, LIVE, 10, admin, load), Ok(()));
                    }
                    let kill = LiveTrust {
                        tenant_blocked,
                        revoked,
                        active: false,
                        claims: None,
                        ..LIVE
                    };
                    assert_eq!(
                        g.check(REQUEST, kill, now, no_admin, no_lookup),
                        Err(Denied)
                    );
                    assert_eq!(g.blocked, tenant_blocked);
                    assert_eq!(
                        matches!(g.partners.get(&9), Some(PartnerState::Revoked)),
                        revoked
                    );
                    for retry in [-1, 20] {
                        assert_eq!(
                            g.check(REQUEST, LIVE, retry, no_admin, no_lookup),
                            Err(Denied)
                        );
                    }
                    let other = Binding {
                        partner_tenant_id: 11,
                        ..PAIR
                    };
                    assert_eq!(
                        g.observe(
                            other,
                            LiveTrust {
                                binding: other,
                                ..LIVE
                            }
                        )
                        .is_err(),
                        tenant_blocked
                    );
                }
            }
        }
    }

    #[test]
    fn notification_survives_domain_and_direction_changes_and_cannot_mask_shutdown() {
        let mut g = guard();
        assert_eq!(
            g.observe(
                PAIR,
                LiveTrust {
                    revoked: true,
                    ..LIVE
                }
            ),
            Err(Denied)
        );
        let request = Request {
            direction: Outbound,
            ..REQUEST
        };
        let claims = Claims {
            scope: request,
            partner_domain: "other.example",
            ..CLAIMS
        };
        let replay = LiveTrust {
            claims: Some(claims),
            ..LIVE
        };
        assert_eq!(
            g.check(request, replay, 20, no_admin, no_lookup),
            Err(Denied)
        );
        assert_eq!(
            g.observe(
                PAIR,
                LiveTrust {
                    tenant_blocked: true,
                    ..LIVE
                }
            ),
            Err(Denied)
        );
        let other = Binding {
            partner_tenant_id: 11,
            ..PAIR
        };
        assert_eq!(
            g.observe(
                other,
                LiveTrust {
                    binding: other,
                    ..LIVE
                }
            ),
            Err(Denied)
        );
    }

    #[test]
    fn missing_stale_or_malformed_claims_do_not_probe_policy_or_advance_time() {
        let mut g = guard();
        for now in [i64::MIN, -1, 9, 30, i64::MAX] {
            assert_eq!(g.check(REQUEST, LIVE, now, admin, no_lookup), Err(Denied));
        }
        for live in [
            LiveTrust {
                active: false,
                ..LIVE
            },
            LiveTrust {
                claims: None,
                ..LIVE
            },
            LiveTrust {
                claims: Some(Claims {
                    issued_at: -1,
                    ..CLAIMS
                }),
                ..LIVE
            },
            LiveTrust {
                claims: Some(Claims {
                    expires_at: i64::MAX,
                    ..CLAIMS
                }),
                ..LIVE
            },
        ] {
            assert_eq!(g.check(REQUEST, live, 20, admin, no_lookup), Err(Denied));
        }
        assert!(g.partners.is_empty());
        assert_eq!(g.check(REQUEST, LIVE, 10, admin, load), Ok(()));
        assert_eq!(g.check(REQUEST, LIVE, 29, admin, load), Ok(()));
        assert_eq!(g.check(REQUEST, LIVE, 28, admin, no_lookup), Err(Denied));
    }

    #[test]
    fn complete_policy_is_bounded_and_invalid_snapshots_cannot_poison_time() {
        let mut g = guard();
        assert_eq!(g.check(REQUEST, LIVE, 10, admin, load), Ok(()));
        for snapshot in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
        ] {
            assert_eq!(g.check(REQUEST, LIVE, 25, admin, |_| snapshot), Err(Denied));
        }
        for invalid in [
            Rules {
                allow: &[PARTNER; MAX_RULES_PER_LIST + 1],
                ..RULES
            },
            Rules {
                blocked_tenants: &[8; MAX_RULES_PER_LIST + 1],
                ..RULES
            },
            Rules {
                blocked_domains: &["other.example"; MAX_RULES_PER_LIST + 1],
                ..RULES
            },
            Rules {
                allow: &[
                    PARTNER,
                    Partner {
                        tenant_id: 7,
                        ..PARTNER
                    },
                ],
                ..RULES
            },
            Rules {
                blocked_tenants: &[0],
                ..RULES
            },
            Rules {
                blocked_domains: &["*.example"],
                ..RULES
            },
        ] {
            for policy in [
                Policy {
                    inbound: invalid,
                    ..POLICY
                },
                Policy {
                    outbound: invalid,
                    ..POLICY
                },
            ] {
                assert_eq!(
                    g.check(REQUEST, LIVE, 25, admin, |_| Some(policy)),
                    Err(Denied)
                );
            }
        }
        assert_eq!(g.check(REQUEST, LIVE, 11, admin, load), Ok(()));
    }

    #[test]
    fn strict_dns_inputs_and_opaque_outcomes() {
        let mut g = guard();
        let mut reject = |domain: &str| {
            let claims = Claims {
                partner_domain: domain,
                ..CLAIMS
            };
            let live = LiveTrust {
                claims: Some(claims),
                ..LIVE
            };
            assert_eq!(g.check(REQUEST, live, 20, admin, no_lookup), Err(Denied));
            let entries = [PARTNER, Partner { domain, ..PARTNER }];
            assert!(!Rules {
                allow: &entries,
                ..RULES
            }
            .valid(7));
            assert!(!Rules {
                blocked_domains: &[domain],
                ..RULES
            }
            .valid(7));
        };
        for name in [
            "",
            "a",
            "a..example",
            ".a.example",
            "a.example.",
            "a-.example",
            "127.1",
            "[::1]",
            "a%2eexample",
            "a@b.example",
            "https://a.example",
            "*.example",
            &format!("{}.example", "x".repeat(64)),
            &"a.".repeat(128),
        ] {
            reject(name);
        }
        for c in [
            '\0',
            '\r',
            '\n',
            '\t',
            '\u{85}',
            '\u{202e}',
            '\u{200b}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            reject(&format!("a{c}b.example"));
        }
        assert_eq!(
            format!("{:?}", g.check(REQUEST, LIVE, 10, admin, load)),
            "Ok(())"
        );
        assert_eq!(
            format!("{:?}", g.check(REQUEST, LIVE, 10, admin, |_| None)),
            "Err(Denied)"
        );
    }

    #[test]
    fn full_map_preserves_existing_fences_and_fails_closed_on_new_tombstones() {
        let mut g = guard();
        assert_eq!(g.check(REQUEST, LIVE, 10, admin, load), Ok(()));
        for i in 1..MAX_PARTNERS_PER_TENANT {
            let binding = Binding {
                partner_tenant_id: 100 + i as i64,
                ..PAIR
            };
            assert_eq!(
                g.observe(
                    binding,
                    LiveTrust {
                        binding,
                        revoked: true,
                        ..LIVE
                    }
                ),
                Err(Denied)
            );
        }
        assert_eq!(g.partners.len(), MAX_PARTNERS_PER_TENANT);
        let binding = Binding {
            partner_tenant_id: 8,
            ..PAIR
        };
        let request = Request {
            target: binding,
            ..REQUEST
        };
        let claims = Claims {
            scope: request,
            ..CLAIMS
        };
        let live = LiveTrust {
            binding,
            claims: Some(claims),
            ..LIVE
        };
        let rules = Rules {
            allow: &[Partner {
                tenant_id: 8,
                ..PARTNER
            }],
            ..RULES
        };
        let policy = Policy {
            inbound: rules,
            ..POLICY
        };
        assert_eq!(g.check(request, live, 20, admin, no_lookup), Err(Denied));
        assert_eq!(g.check(REQUEST, LIVE, 20, admin, load), Ok(()));
        assert_eq!(
            g.observe(
                PAIR,
                LiveTrust {
                    revoked: true,
                    ..LIVE
                }
            ),
            Err(Denied)
        );
        assert!(!g.blocked);
        assert_eq!(
            g.observe(
                binding,
                LiveTrust {
                    revoked: true,
                    ..live
                }
            ),
            Err(Denied)
        );
        assert_eq!(g.observe(binding, live), Err(Denied));
        assert_eq!(g.partners.len(), MAX_PARTNERS_PER_TENANT);
        assert_eq!(
            guard().check(request, live, 20, admin, |_| Some(policy)),
            Ok(())
        );
    }
}

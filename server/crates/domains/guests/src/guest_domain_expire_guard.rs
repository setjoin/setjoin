//! Serialize domain reviews and guest access through one guard per host tenant.
//! Supply committed partner and guest facts independently of request fields.
//! Reducers own durable attestation, lifecycle checks and audit. Restore all
//! fences before serving traffic after state loss. Times are UTC Unix seconds.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::collections::{BTreeSet, HashMap};

pub use super::guest_reverify_cadence_guard::{
    MAX_GRACE_SECS, MAX_REVIEW_INTERVAL_SECS as MAX_TTL_SECS,
};
pub const MAX_PARTNERS_PER_TENANT: usize = 4_096;
const MAX_TIME: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub partner_tenant_id: i64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub ttl_secs: i64,
    pub grace_secs: i64,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Expired,
    LegalHold,
    Immutable,
    Locked,
}

/// The binding alone identifies a tombstone, even on partial reads. Supply
/// None for unknown policy. Only Active with complete evidence can admit.
#[derive(Clone, Copy)]
pub struct LivePartner<'a> {
    pub binding: Binding,
    pub domain: &'a str,
    pub state: State,
    /// Includes permanent withdrawal, wipe, clone or replay evidence.
    pub revoked: bool,
    pub policy: Option<Policy>,
}

/// Current directory association for the authenticated guest. Use the
/// verified external domain, never a request address or the host login name.
#[derive(Clone, Copy)]
pub struct Guest<'a> {
    pub binding: Binding,
    pub guest_id: ActorId,
    pub generation: Generation,
    pub domain: &'a str,
}

/// Both deadlines are exclusive. Grace permits only administrative renewal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Window {
    pub expires_at_secs: i64,
    pub grace_until_secs: i64,
}

/// Internal reasons only. Return a uniform refusal at the public boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Denied,
    InvalidPolicy,
    InvalidTime,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    ReviewRequired,
    Expired,
}

use Denial::Denied;

impl Policy {
    fn validate(self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_TTL_SECS).contains(&self.ttl_secs)
            || !(0..=MAX_GRACE_SECS).contains(&self.grace_secs)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn window(self, start: i64) -> Result<Window, Denial> {
        let expires_at_secs = start
            .checked_add(self.ttl_secs)
            .ok_or(Denial::InvalidTime)?;
        let grace_until_secs = expires_at_secs
            .checked_add(self.grace_secs)
            .filter(|end| *end <= MAX_TIME)
            .ok_or(Denial::InvalidTime)?;
        Ok(Window {
            expires_at_secs,
            grace_until_secs,
        })
    }
}

type Domain = CtOutput<Sha256>;

fn domain_key(raw: &str) -> Result<Domain, Denial> {
    // Check the original bytes before IDNA can map whitespace or invisibles.
    if raw.len() > 253
        || !raw.contains('.')
        || raw.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || (label.get(2..4) == Some("--")
                    && !label
                        .get(..4)
                        .is_some_and(|p| p.eq_ignore_ascii_case("xn--")))
        })
    {
        return Err(Denied);
    }
    // The URL host parser also recognizes legacy octal, hex and short IPv4.
    let Ok(url::Host::Domain(host)) = url::Host::parse(raw) else {
        return Err(Denied);
    };
    if !host.eq_ignore_ascii_case(raw) {
        return Err(Denied);
    }
    let key = Domain::new(Sha256::digest(host.as_bytes()));
    if key == Domain::new(Default::default()) {
        return Err(Denied);
    }
    Ok(key)
}

#[derive(Clone, Copy)]
struct Session {
    actor: ActorId,
    generation: Generation,
    domain: Option<i64>,
    guest: bool,
    delegated: bool,
}

impl From<&UserPrincipal> for Session {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            actor: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            guest: user.is_guest(),
            delegated: user.impersonator().is_some() || user.agent_grant_id().is_some(),
        }
    }
}

impl Session {
    fn require_direct_user(
        self,
        tenant_id: i64,
        actor: ActorId,
        generation: Generation,
        guest: bool,
    ) -> Result<(), Denial> {
        if self.domain != Some(tenant_id)
            || self.actor != actor
            || self.generation != generation
            || generation == Generation(0)
            || i64::try_from(generation.0).is_err()
            || self.guest != guest
            || self.delegated
        {
            return Err(Denied);
        }
        Ok(())
    }
}

impl Guest<'_> {
    fn authorize(self, session: Session, partner_domain: &str) -> Result<(), Denial> {
        session.require_direct_user(
            self.binding.tenant_id,
            self.guest_id,
            self.generation,
            true,
        )?;
        // Exact equality inherits the strict DNS checks on the partner domain.
        if !self.domain.eq_ignore_ascii_case(partner_domain) {
            return Err(Denied);
        }
        Ok(())
    }
}

fn require_admin(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    enforced_classes: Option<&BTreeSet<String>>,
    permitted: impl FnOnce(&str, bool) -> bool,
) -> Result<(), Denial> {
    // PERM_CLASSES assigns domains.write solely to system. A second role
    // may supply unconfined reach unrelated to the domain write permission.
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || !enforced_classes.is_some_and(|c| c.len() == 1 && c.contains("system"))
        || !permitted("domains.write", roles > 1 || admin_scope.is_none())
    {
        return Err(Denied);
    }
    Ok(())
}

struct Attestation {
    domain: Domain,
    attested_at: i64,
    last_now: i64,
    policy: Policy,
}

enum Record {
    Active(Attestation),
    Terminal(Denial),
}

#[derive(Clone, Copy)]
enum Action {
    Access,
    Attest,
}

pub struct GuestDomainExpireGuard {
    tenant_id: i64,
    capacity: usize,
    partners: HashMap<i64, Record>,
    reject_untracked: bool,
}

impl GuestDomainExpireGuard {
    pub fn new(tenant_id: i64, capacity: usize) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_PARTNERS_PER_TENANT).contains(&capacity) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            capacity,
            partners: HashMap::new(),
            reject_untracked: false,
        })
    }

    /// Apply authoritative lifecycle evidence without a clock or principal.
    /// The expected pair must come from the server's routing context.
    pub fn observe(&mut self, binding: Binding, live: LivePartner<'_>) -> Result<(), Denial> {
        self.observe_terminal(binding, live)?;
        if matches!(live.state, State::Quarantined) {
            return Err(Denied);
        }
        Ok(())
    }

    fn observe_terminal(&mut self, binding: Binding, live: LivePartner<'_>) -> Result<(), Denial> {
        let partner = binding.partner_tenant_id;
        if binding != live.binding
            || binding.tenant_id != self.tenant_id
            || partner <= 0
            || partner == self.tenant_id
        {
            return Err(Denied);
        }
        let rank = |d: Denial| -> u8 {
            match d {
                Denial::LegalHold => 5,
                Denial::Immutable => 4,
                Denial::Locked => 3,
                Denial::Revoked => 2,
                Denial::Expired => 1,
                _ => 0,
            }
        };
        let incoming = match live.state {
            State::LegalHold => Some(Denial::LegalHold),
            State::Immutable => Some(Denial::Immutable),
            State::Locked => Some(Denial::Locked),
            _ if live.revoked => Some(Denial::Revoked),
            State::Expired => Some(Denial::Expired),
            State::Quarantined => None,
            State::Active => None,
        };
        match self.partners.get_mut(&partner) {
            Some(Record::Terminal(current)) => {
                if let Some(next) = incoming {
                    if rank(next) > rank(*current) {
                        *current = next;
                    }
                }
                return Err(*current);
            }
            None if self.reject_untracked => return Err(Denied),
            Some(record) => {
                if let Some(reason) = incoming {
                    *record = Record::Terminal(reason);
                    return Err(reason);
                }
                Ok(())
            }
            None => {
                if let Some(reason) = incoming {
                    self.insert_new(partner, Record::Terminal(reason))?;
                    return Err(reason);
                }
                Ok(())
            }
        }
    }

    // Never evict a tombstone. If a new fence cannot be represented, deny
    // every unknown partner thereafter while preserving tracked partners.
    fn insert_new(&mut self, partner: i64, record: Record) -> Result<(), Denial> {
        if self.partners.len() >= self.capacity || self.partners.try_reserve(1).is_err() {
            if matches!(record, Record::Terminal(_)) {
                self.reject_untracked = true;
            }
            return Err(Denied);
        }
        self.partners.insert(partner, record);
        self.reject_untracked |= self.partners.len() == self.capacity;
        Ok(())
    }

    /// First approval or fresh re-attestation by a direct domain administrator.
    /// Neither operation can replace the domain of an existing partner.
    pub fn attest(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        binding: Binding,
        live: LivePartner<'_>,
        now: i64,
    ) -> Result<Window, Denial> {
        self.evaluate(binding, live, now, Action::Attest, || {
            let tenant = binding.tenant_id;
            Session::from(user).require_direct_user(
                tenant,
                admin.actor(),
                admin.generation(),
                false,
            )?;
            require_admin(
                tenant,
                admin.enforced_domain_scope(),
                admin.role_group_ids().len(),
                admin.is_unconfined(),
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                |key, global| admin.has_permission(key) && (!global || admin.global_any(&[key])),
            )
        })
    }

    /// Check the domain fence only. The caller still checks guest lifecycle
    /// and application entitlements on every use.
    pub fn check_access(
        &mut self,
        user: &UserPrincipal,
        guest: Guest<'_>,
        live: LivePartner<'_>,
        now: i64,
    ) -> Result<Window, Denial> {
        self.evaluate(guest.binding, live, now, Action::Access, || {
            guest.authorize(Session::from(user), live.domain)
        })
    }

    fn evaluate(
        &mut self,
        binding: Binding,
        live: LivePartner<'_>,
        now: i64,
        action: Action,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Window, Denial> {
        self.observe_terminal(binding, live)?;
        let quarantined = matches!(live.state, State::Quarantined);
        // Quarantine permits tightening an existing window, never renewal or access.
        let action = if quarantined { Action::Access } else { action };
        let result = self.check_window(live, now, action, authorize);
        if quarantined {
            return Err(Denied);
        }
        result
    }

    fn check_window(
        &mut self,
        live: LivePartner<'_>,
        now: i64,
        action: Action,
        authorize: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<Window, Denial> {
        if !(0..=MAX_TIME).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.tenant_id)?;
        let next = match action {
            Action::Access => None,
            Action::Attest => Some(policy.window(now)?),
        };
        let domain = domain_key(live.domain)?;
        authorize()?;

        let partner = live.binding.partner_tenant_id;
        let mut existing = self.partners.get_mut(&partner);
        if let Some(record) = existing.as_deref_mut() {
            let Record::Active(current) = record else {
                return Err(Denied);
            };
            if current.domain != domain {
                return Err(Denied);
            }
            if now < current.last_now {
                return Err(Denial::InvalidTime);
            }
            // Only an explicit review may relax either running limit.
            let effective = Policy {
                tenant_id: self.tenant_id,
                ttl_secs: current.policy.ttl_secs.min(policy.ttl_secs),
                grace_secs: current.policy.grace_secs.min(policy.grace_secs),
            };
            let window = effective.window(current.attested_at)?;
            if now >= window.grace_until_secs {
                *record = Record::Terminal(Denial::Expired);
                return Err(Denial::Expired);
            }
            if next.is_none() {
                current.policy = effective;
                current.last_now = now;
                if now >= window.expires_at_secs {
                    return Err(Denial::ReviewRequired);
                }
                return Ok(window);
            }
        }

        let window = next.ok_or(Denied)?;
        let renewed = Record::Active(Attestation {
            domain,
            attested_at: now,
            last_now: now,
            policy,
        });
        if let Some(record) = existing {
            *record = renewed;
        } else {
            self.insert_new(partner, renewed)?;
        }
        Ok(window)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::{Access, Attest};
    use Denial::*;

    const PAIR: Binding = Binding {
        tenant_id: 7,
        partner_tenant_id: 8,
    };
    const POLICY: Policy = Policy {
        tenant_id: 7,
        ttl_secs: 60,
        grace_secs: 10,
    };
    const LIVE: LivePartner<'static> = LivePartner {
        binding: PAIR,
        domain: "partner.example",
        state: State::Active,
        revoked: false,
        policy: Some(POLICY),
    };
    const FIRST: Window = Window {
        expires_at_secs: 70,
        grace_until_secs: 80,
    };

    fn evaluate(
        guard: &mut GuestDomainExpireGuard,
        live: LivePartner<'_>,
        now: i64,
        action: Action,
    ) -> Result<Window, Denial> {
        guard.evaluate(live.binding, live, now, action, || Ok(()))
    }

    fn guard() -> GuestDomainExpireGuard {
        let mut g = GuestDomainExpireGuard::new(7, 2).unwrap();
        assert_eq!(evaluate(&mut g, LIVE, 10, Access), Err(Denied));
        assert_eq!(evaluate(&mut g, LIVE, 10, Attest), Ok(FIRST));
        g
    }

    #[test]
    fn exact_domain_and_exclusive_access_and_renewal_deadlines() {
        let mut g = guard();
        for action in [Access, Attest] {
            for domain in [
                "other.example",
                "sub.partner.example",
                "partner.example.evil",
            ] {
                assert_eq!(
                    evaluate(&mut g, LivePartner { domain, ..LIVE }, 75, action),
                    Err(Denied)
                );
            }
        }
        let upper = LivePartner {
            domain: "PARTNER.Example",
            ..LIVE
        };
        assert_eq!(evaluate(&mut g, upper, 69, Access), Ok(FIRST));
        assert_eq!(evaluate(&mut g, LIVE, 70, Access), Err(ReviewRequired));
        assert_eq!(evaluate(&mut g, LIVE, 69, Attest), Err(InvalidTime));
        let second = Window {
            expires_at_secs: 139,
            grace_until_secs: 149,
        };
        assert_eq!(evaluate(&mut g, LIVE, 79, Attest), Ok(second));
        assert_eq!(evaluate(&mut g, LIVE, 138, Access), Ok(second));
        assert_eq!(evaluate(&mut g, LIVE, 149, Attest), Err(Expired));
        assert_eq!(evaluate(&mut g, LIVE, -1, Access), Err(Expired));
    }

    #[test]
    fn shorter_limits_stick_independently_until_review() {
        let mut g = guard();
        let short = LivePartner {
            policy: Some(Policy {
                ttl_secs: 30,
                ..POLICY
            }),
            ..LIVE
        };
        let no_grace = LivePartner {
            policy: Some(Policy {
                grace_secs: 0,
                ..POLICY
            }),
            ..LIVE
        };
        assert_eq!(
            evaluate(&mut g, short, 20, Access),
            Ok(Window {
                expires_at_secs: 40,
                grace_until_secs: 50
            })
        );
        assert_eq!(
            evaluate(&mut g, no_grace, 30, Access),
            Ok(Window {
                expires_at_secs: 40,
                grace_until_secs: 40
            })
        );
        assert_eq!(evaluate(&mut g, LIVE, 40, Access), Err(Expired));
        assert_eq!(evaluate(&mut g, LIVE, 31, Attest), Err(Expired));
    }

    #[test]
    fn quarantine_preserves_shorter_limits_without_renewing_the_domain() {
        let quarantined = LivePartner {
            state: State::Quarantined,
            policy: Some(Policy {
                ttl_secs: 30,
                grace_secs: 0,
                ..POLICY
            }),
            ..LIVE
        };
        for action in [Access, Attest] {
            let mut g = guard();
            assert_eq!(evaluate(&mut g, quarantined, 20, action), Err(Denied));
            assert_eq!(
                evaluate(&mut g, LIVE, 39, Access),
                Ok(Window {
                    expires_at_secs: 40,
                    grace_until_secs: 40,
                })
            );
            assert_eq!(evaluate(&mut g, LIVE, 40, Access), Err(Expired));

            let mut g = guard();
            assert_eq!(evaluate(&mut g, quarantined, 40, action), Err(Denied));
            assert_eq!(evaluate(&mut g, LIVE, 39, Attest), Err(Expired));
        }
    }

    #[test]
    fn invalid_policy_time_and_failed_authority_never_move_floors() {
        let mut g = guard();
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            Some(Policy {
                ttl_secs: 0,
                ..POLICY
            }),
            Some(Policy {
                ttl_secs: -1,
                ..POLICY
            }),
            Some(Policy {
                ttl_secs: MAX_TTL_SECS + 1,
                grace_secs: 0,
                ..POLICY
            }),
            Some(Policy {
                grace_secs: -1,
                ..POLICY
            }),
            Some(Policy {
                grace_secs: MAX_GRACE_SECS + 1,
                ttl_secs: 1,
                ..POLICY
            }),
        ] {
            assert_eq!(
                g.evaluate(
                    PAIR,
                    LivePartner { policy, ..LIVE },
                    100,
                    Access,
                    || panic!("invalid policy reached authorization")
                ),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, MAX_TIME - 69, MAX_TIME - 59, MAX_TIME + 1, i64::MAX] {
            assert_eq!(
                g.evaluate(PAIR, LIVE, now, Attest, || panic!(
                    "invalid time reached authorization"
                )),
                Err(InvalidTime)
            );
        }
        assert_eq!(
            g.evaluate(PAIR, LIVE, 100, Attest, || Err(Denied)),
            Err(Denied)
        );
        assert_eq!(evaluate(&mut g, LIVE, 9, Access), Err(InvalidTime));
        assert_eq!(evaluate(&mut g, LIVE, 10, Access), Ok(FIRST));
        let mut near_end = GuestDomainExpireGuard::new(7, 1).unwrap();
        let final_window = Window {
            expires_at_secs: MAX_TIME - 10,
            grace_until_secs: MAX_TIME,
        };
        assert_eq!(
            evaluate(&mut near_end, LIVE, MAX_TIME - 70, Attest),
            Ok(final_window)
        );
    }

    #[test]
    fn binding_precedes_latches_and_foreign_evidence_is_inert() {
        for tenant in [0, -1] {
            assert!(GuestDomainExpireGuard::new(tenant, 1).is_err());
        }
        for capacity in [0, MAX_PARTNERS_PER_TENANT + 1, usize::MAX] {
            assert!(GuestDomainExpireGuard::new(7, capacity).is_err());
        }
        let mut g = guard();
        let revoked = LivePartner {
            revoked: true,
            ..LIVE
        };
        for (tenant_id, partner_tenant_id) in [(0, 8), (6, 8), (7, -1), (7, 0), (7, 7)] {
            let binding = Binding {
                tenant_id,
                partner_tenant_id,
            };
            assert_eq!(
                g.observe(binding, LivePartner { binding, ..revoked }),
                Err(Denied)
            );
        }
        let other = Binding {
            partner_tenant_id: 9,
            ..PAIR
        };
        assert_eq!(g.observe(other, revoked), Err(Denied));
        assert_eq!(
            g.observe(
                PAIR,
                LivePartner {
                    binding: other,
                    ..revoked
                }
            ),
            Err(Denied)
        );
        assert_eq!(evaluate(&mut g, LIVE, 11, Access), Ok(FIRST));
        assert_eq!(g.observe(PAIR, revoked), Err(Revoked));
        assert_eq!(g.observe(other, LIVE), Err(Denied));
        assert_eq!(
            g.observe(
                PAIR,
                LivePartner {
                    binding: other,
                    ..LIVE
                }
            ),
            Err(Denied)
        );
        assert_eq!(g.partners.len(), 1);
    }

    #[test]
    fn terminal_evidence_precedes_bad_input_clock_authority_and_quarantine() {
        for (state, revoked, reason) in [
            (State::LegalHold, true, LegalHold),
            (State::Immutable, true, Immutable),
            (State::Locked, true, Locked),
            (State::Quarantined, true, Revoked),
            (State::Expired, false, Expired),
        ] {
            let mut g = guard();
            let quarantined = LivePartner {
                state: State::Quarantined,
                ..LIVE
            };
            assert_eq!(g.observe(PAIR, quarantined), Err(Denied));
            assert_eq!(evaluate(&mut g, LIVE, 10, Access), Ok(FIRST));
            let terminal = LivePartner {
                state,
                revoked,
                policy: None,
                domain: "",
                ..LIVE
            };
            assert_eq!(
                g.evaluate(PAIR, terminal, -1, Attest, || panic!(
                    "terminal partner reached authorization"
                )),
                Err(reason)
            );
            assert_eq!(evaluate(&mut g, quarantined, -1, Access), Err(reason));
            assert_eq!(evaluate(&mut g, LIVE, 11, Attest), Err(reason));
        }
    }

    #[test]
    fn early_tombstone_and_full_map_never_disable_a_tracked_partner() {
        let mut g = guard();
        let second = Binding {
            partner_tenant_id: 9,
            ..PAIR
        };
        let third = Binding {
            partner_tenant_id: 10,
            ..PAIR
        };
        let revoked = LivePartner {
            binding: second,
            revoked: true,
            ..LIVE
        };
        assert_eq!(g.observe(second, revoked), Err(Revoked));
        assert_eq!(
            evaluate(
                &mut g,
                LivePartner {
                    binding: second,
                    ..LIVE
                },
                10,
                Attest
            ),
            Err(Revoked)
        );
        assert_eq!(
            g.observe(
                third,
                LivePartner {
                    binding: third,
                    ..revoked
                }
            ),
            Err(Denied)
        );
        assert!(g.reject_untracked);
        let unknown = LivePartner {
            binding: third,
            ..LIVE
        };
        assert_eq!(g.observe(third, unknown), Err(Denied));
        assert_eq!(evaluate(&mut g, unknown, 10, Attest), Err(Denied));
        assert_eq!(evaluate(&mut g, LIVE, 20, Access), Ok(FIRST));
        assert!(evaluate(&mut g, LIVE, 75, Attest).is_ok());
        assert_eq!(
            g.observe(
                PAIR,
                LivePartner {
                    revoked: true,
                    ..LIVE
                }
            ),
            Err(Revoked)
        );
        assert_eq!(g.partners.len(), 2);
    }

    #[test]
    fn active_partners_have_independent_clocks_and_revocations_at_capacity() {
        let mut g = guard();
        let other = LivePartner {
            binding: Binding {
                partner_tenant_id: 9,
                ..PAIR
            },
            domain: "other.example",
            ..LIVE
        };
        let second = Window {
            expires_at_secs: 160,
            grace_until_secs: 170,
        };
        assert_eq!(evaluate(&mut g, other, 100, Attest), Ok(second));
        assert_eq!(evaluate(&mut g, LIVE, 20, Access), Ok(FIRST));
        assert_eq!(evaluate(&mut g, other, 99, Access), Err(InvalidTime));
        assert_eq!(
            g.observe(
                other.binding,
                LivePartner {
                    revoked: true,
                    ..other
                }
            ),
            Err(Revoked)
        );
        assert_eq!(evaluate(&mut g, other, 101, Access), Err(Revoked));
        assert_eq!(evaluate(&mut g, LIVE, 21, Access), Ok(FIRST));
    }

    #[test]
    fn strict_dns_before_host_parsing() {
        assert!(domain_key("XN--BCHER-KVA.example").is_ok());
        let max = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert!(domain_key(&max).is_ok());
        assert!(domain_key(&format!("{max}x")).is_err());
        assert!(domain_key(&format!("{}.example", "a".repeat(64))).is_err());
        for raw in [
            "",
            "localhost",
            ".example",
            "a..example",
            "a.example.",
            "-a.example",
            "a-.example",
            "a_.example",
            "ab--cd.example",
            "xn--.example",
            "xn--a.example",
            "a.example:80",
            "a.example/",
            "a@example.org",
            "a%2eexample.org",
            "*.example",
            "bücher.example",
            "a example.org",
            "a。example.org",
            "[::1]",
            "127.0.0.1",
            "127.1",
            "0x7f.1",
            "0177.0.0.1",
            "127.000.0.1",
            "2130706433",
            "1.2.3.256",
        ] {
            assert!(domain_key(raw).is_err());
        }
        for ch in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(domain_key(&format!("a{ch}b.example")).is_err());
        }
    }

    #[test]
    fn direct_user_requires_matching_host_actor_kind_and_generation() {
        let actor = ActorId::new(42).unwrap();
        let direct = Session {
            actor,
            generation: Generation(3),
            domain: Some(7),
            guest: true,
            delegated: false,
        };
        let guest = Guest {
            binding: PAIR,
            guest_id: actor,
            generation: Generation(3),
            domain: "PARTNER.example",
        };
        let check = |session: Session| guest.authorize(session, LIVE.domain);
        assert_eq!(check(direct), Ok(()));
        for domain in ["other.example", "sub.partner.example", "a@partner.example"] {
            assert_eq!(
                Guest { domain, ..guest }.authorize(direct, LIVE.domain),
                Err(Denied)
            );
        }
        for session in [
            Session {
                domain: None,
                ..direct
            },
            Session {
                domain: Some(8),
                ..direct
            },
            Session {
                actor: ActorId::new(43).unwrap(),
                ..direct
            },
            Session {
                generation: Generation(2),
                ..direct
            },
            Session {
                guest: false,
                ..direct
            },
            Session {
                delegated: true,
                ..direct
            },
        ] {
            assert_eq!(check(session), Err(Denied));
        }
        for generation in [Generation(0), Generation(u64::MAX)] {
            let invalid = Session {
                generation,
                ..direct
            };
            assert_eq!(
                invalid.require_direct_user(7, actor, generation, true),
                Err(Denied)
            );
        }
    }

    #[test]
    fn exact_system_permission_requires_enforced_sod_and_same_assignment_reach() {
        let system = BTreeSet::from(["system".to_owned()]);
        let security = BTreeSet::from(["security".to_owned()]);
        let mixed = BTreeSet::from(["system".to_owned(), "audit".to_owned()]);
        let local = |key: &str, global: bool| key == "domains.write" && !global;
        let global = |key: &str, _: bool| key == "domains.write";
        assert_eq!(
            require_admin(7, Some(7), 1, true, Some(&system), local),
            Ok(())
        );
        assert_eq!(
            require_admin(7, Some(7), 2, true, Some(&system), global),
            Ok(())
        );
        assert_eq!(
            require_admin(7, None, 1, true, Some(&system), global),
            Ok(())
        );
        for (scope, roles, unconfined, classes) in [
            (Some(8), 1, true, Some(&system)),
            (Some(7), 0, true, Some(&system)),
            (Some(7), 1, false, Some(&system)),
            (Some(7), 1, true, None),
            (Some(7), 1, true, Some(&mixed)),
            (Some(7), 1, true, Some(&security)),
            (Some(7), 2, true, Some(&system)),
            (None, 1, true, Some(&system)),
        ] {
            assert_eq!(
                require_admin(7, scope, roles, unconfined, classes, local),
                Err(Denied)
            );
        }
        for permission in [
            "users.impersonate",
            "domains.write.extra",
            "domains.read",
            "guests.manage",
        ] {
            assert_eq!(
                require_admin(7, Some(7), 1, true, Some(&system), |key, _| key
                    == permission),
                Err(Denied)
            );
        }
    }
}

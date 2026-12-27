//! Process-local B2B invitation preflight. Serialize all inviters through one
//! guard per host tenant, using fresh server principals, lifecycle evidence,
//! policy and Unix seconds under the same lock. Count each admission even if
//! delivery fails. The writer still owns live reach, durable quotas and audit.
//! After state loss, fail closed until outstanding usage and fences are known.
#![forbid(unsafe_code)]

use crate::guest_invite_expiry_guard::{MAX_DOMAINS_PER_LIST, MAX_PENDING_PER_TENANT};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, VecDeque};

const MANAGE: &str = "guests.manage";
pub const MAX_WINDOW_SECS: i64 = 86_400;
pub const MAX_INVITES_PER_TENANT: usize = MAX_PENDING_PER_TENANT;

/// Do not disclose which principal, recipient, rule or budget failed.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

/// Independently authenticated tenant evidence, never request fields.
#[derive(Clone, Copy)]
pub struct LiveTenant {
    pub tenant_id: i64,
    pub paused: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub struct TenantPolicy<'a> {
    pub tenant_id: i64,
    /// Both limits apply to the same rolling interval, up to one day.
    pub window_secs: i64,
    /// Positive and no greater than the tenant limit.
    pub per_inviter: usize,
    /// Positive and at most MAX_INVITES_PER_TENANT.
    pub per_tenant: usize,
    /// Exact ASCII DNS names. Empty denies all.
    pub allowed_domains: &'a [&'a str],
    /// Blocks apply to the name and all descendants, even if explicitly allowed.
    pub blocked_domains: &'a [&'a str],
}

fn require_direct_user(
    tenant: i64,
    domain: Option<i64>,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
) -> Result<ActorId, Denied> {
    let (actor, generation) = user;
    if domain != Some(tenant)
        || user != admin
        || generation == Generation(0)
        || i64::try_from(generation.0).is_err()
        || guest
        || impersonator.is_some()
        || agent_grant.is_some()
    {
        return Err(Denied);
    }
    Ok(actor)
}

fn require_manage(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    enforced_classes: Option<&BTreeSet<String>>,
    permitted: impl FnOnce(&str, bool) -> bool,
) -> Result<(), Denied> {
    // A second assignment can provide unrestricted reach for an unrelated
    // permission. In that case insist on global reach for guests.manage itself.
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || enforced_classes
            .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        || !permitted(MANAGE, roles > 1 || admin_scope.is_none())
    {
        return Err(Denied);
    }
    Ok(())
}

fn valid_domain(name: &str) -> bool {
    // Restrict the raw spelling before Host can decode escapes, map Unicode
    // or interpret abbreviated, octal or hexadecimal IPv4 addresses.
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

impl TenantPolicy<'_> {
    fn validate(&self, tenant: i64, now: i64) -> Result<(), Denied> {
        if self.tenant_id != tenant
            || !(1..=MAX_WINDOW_SECS).contains(&self.window_secs)
            || now.checked_add(self.window_secs).is_none()
            || !(1..=MAX_INVITES_PER_TENANT).contains(&self.per_tenant)
            || !(1..=self.per_tenant).contains(&self.per_inviter)
            || !(1..=MAX_DOMAINS_PER_LIST).contains(&self.allowed_domains.len())
            || self.blocked_domains.len() > MAX_DOMAINS_PER_LIST
        {
            return Err(Denied);
        }
        Ok(())
    }

    fn check_recipient(&self, email: &str) -> Result<(), Denied> {
        if email.len() > 254 {
            return Err(Denied);
        }
        let (local, domain) = email.split_once('@').ok_or(Denied)?;
        // Fold ASCII while validating dot-atoms. No mailbox needs to be kept.
        if local.len() > 64
            || local.split('.').any(|atom| {
                atom.is_empty()
                    || !atom.bytes().map(|b| b.to_ascii_lowercase()).all(|b| {
                        b.is_ascii_lowercase()
                            || b.is_ascii_digit()
                            || b"!#$%&'*+-/=?^_\x60{|}~".contains(&b)
                    })
            })
            || !valid_domain(domain)
            || !self
                .allowed_domains
                .iter()
                .chain(self.blocked_domains)
                .all(|d| valid_domain(d))
        {
            return Err(Denied);
        }
        let mut suffix = domain;
        loop {
            if self
                .blocked_domains
                .iter()
                .any(|d| suffix.eq_ignore_ascii_case(d))
            {
                return Err(Denied);
            }
            let Some((_, parent)) = suffix.split_once('.') else {
                break;
            };
            suffix = parent;
        }
        self.allowed_domains
            .iter()
            .any(|d| domain.eq_ignore_ascii_case(d))
            .then_some(())
            .ok_or(Denied)
    }
}

struct Charge {
    inviter: ActorId,
    at: i64,
}

pub struct GuestInviteRateCapGuard {
    tenant_id: i64,
    terminal: bool,
    last_now: i64,
    charges: VecDeque<Charge>,
}

impl GuestInviteRateCapGuard {
    /// Start with a verified empty history for this tenant.
    pub fn new(tenant_id: i64) -> Result<Self, Denied> {
        if tenant_id <= 0 {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            terminal: false,
            last_now: 0,
            charges: VecDeque::new(),
        })
    }

    /// Revocation permanently closes this guard and clears history, including
    /// when observed without an invitation, usable policy, clock or principal.
    /// A pause denies transiently without destroying quota history or latching.
    pub fn observe(&mut self, live: LiveTenant) -> Result<(), Denied> {
        if live.tenant_id != self.tenant_id {
            return Err(Denied);
        }
        if self.terminal {
            return Err(Denied);
        }
        if live.revoked {
            self.terminal = true;
            self.charges.clear();
            return Err(Denied);
        }
        if live.paused {
            return Err(Denied);
        }
        Ok(())
    }

    /// Charge the direct admin and tenant together for one invitation.
    /// A valid attempt at capacity advances the clock but spends no quota.
    pub fn admit(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: LiveTenant,
        policy: &TenantPolicy<'_>,
        email: &str,
        now: i64,
    ) -> Result<(), Denied> {
        self.check(live, policy, email, now, |tenant| {
            let inviter = require_direct_user(
                tenant,
                user.domain_id(),
                (user.user(), user.generation()),
                (admin.actor(), admin.generation()),
                user.is_guest(),
                user.impersonator(),
                user.agent_grant_id(),
            )?;
            require_manage(
                tenant,
                admin.enforced_domain_scope(),
                admin.role_group_ids().len(),
                admin.is_unconfined(),
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                |permission, global| {
                    admin.has_permission(permission) && (!global || admin.global_any(&[permission]))
                },
            )?;
            Ok(inviter)
        })
    }

    fn check(
        &mut self,
        live: LiveTenant,
        policy: &TenantPolicy<'_>,
        email: &str,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<ActorId, Denied>,
    ) -> Result<(), Denied> {
        self.observe(live)?;
        if now < 0 || now < self.last_now {
            return Err(Denied);
        }
        policy.validate(self.tenant_id, now)?;
        let cutoff = now.checked_sub(policy.window_secs).ok_or(Denied)?;
        let oldest = now.checked_sub(MAX_WINDOW_SECS).ok_or(Denied)?;
        let inviter = authorize(self.tenant_id)?;
        policy.check_recipient(email)?;

        // The window is (now - window_secs, now]. Actor identity survives
        // login and generation changes. A single entry debits both budgets.
        self.last_now = now;
        let active = self.charges.iter().rev().take_while(|c| c.at > cutoff);
        if active.clone().count() >= policy.per_tenant
            || active.filter(|c| c.inviter == inviter).count() >= policy.per_inviter
        {
            return Err(Denied);
        }

        // Keep history across changes to the window. Any future window
        // containing a discarded charge also contains all the newer charges,
        // enough to fill even the largest permitted tenant budget.
        while self.charges.front().is_some_and(|c| c.at <= oldest) {
            self.charges.pop_front();
        }
        if self.charges.len() == MAX_INVITES_PER_TENANT {
            self.charges.pop_front();
        }
        self.charges.try_reserve(1).map_err(|_| Denied)?;
        self.charges.push_back(Charge { inviter, at: now });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: LiveTenant = LiveTenant {
        tenant_id: 7,
        paused: false,
        revoked: false,
    };
    const POLICY: TenantPolicy<'static> = TenantPolicy {
        tenant_id: 7,
        window_secs: 10,
        per_inviter: 2,
        per_tenant: 3,
        allowed_domains: &["partner.example", "xn--bcher-kva.example"],
        blocked_domains: &[],
    };
    const EMAIL: &str = "Alice.Smith+Guest@PARTNER.Example";

    fn guard() -> GuestInviteRateCapGuard {
        GuestInviteRateCapGuard::new(LIVE.tenant_id).unwrap()
    }

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn invite(guard: &mut GuestInviteRateCapGuard, id: i64, now: i64) -> Result<(), Denied> {
        guard.check(LIVE, &POLICY, EMAIL, now, |_| Ok(actor(id)))
    }

    #[test]
    fn sealed_tenant_and_direct_matching_principals_are_required() {
        let member = (actor(1), Generation(1));
        let zero = (actor(1), Generation(0));
        let overflow = (actor(1), Generation(u64::MAX));
        assert_eq!(
            require_direct_user(7, Some(7), member, member, false, None, None),
            Ok(actor(1))
        );
        for (user, admin, domain, guest, impersonator, grant) in [
            (zero, zero, Some(7), false, None, None),
            (overflow, overflow, Some(7), false, None, None),
            (
                member,
                (actor(2), Generation(1)),
                Some(7),
                false,
                None,
                None,
            ),
            (
                member,
                (actor(1), Generation(2)),
                Some(7),
                false,
                None,
                None,
            ),
            (member, member, None, false, None, None),
            (member, member, Some(8), false, None, None),
            (member, member, Some(7), true, None, None),
            (member, member, Some(7), false, Some(actor(2)), None),
            (member, member, Some(7), false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(7, domain, user, admin, guest, impersonator, grant),
                Err(Denied)
            );
        }
    }

    #[test]
    fn security_must_be_enforced_and_manage_must_have_unconfined_reach() {
        let security = BTreeSet::from(["security".to_owned()]);
        let scoped = |p: &str, global: bool| p == "guests.manage" && !global;
        let global = |p: &str, _: bool| p == "guests.manage";
        let classes = Some(&security);
        assert!(require_manage(7, Some(7), 1, true, classes, scoped).is_ok());
        assert!(require_manage(7, Some(7), 2, true, classes, scoped).is_err());
        assert!(require_manage(7, Some(7), 2, true, classes, global).is_ok());
        assert!(require_manage(7, None, 1, true, classes, scoped).is_err());
        assert!(require_manage(7, None, 1, true, classes, global).is_ok());
        assert!(require_manage(7, Some(8), 2, true, classes, global).is_err());
        assert!(require_manage(7, Some(7), 1, false, classes, global).is_err());
        assert!(require_manage(7, None, 0, true, classes, global).is_err());
        assert!(require_manage(7, None, 1, true, classes, |p, _| p == "guests.view").is_err());
        // When SoD mode is disabled (`None`), admins holding `guests.manage` pass.
        assert!(require_manage(7, None, 1, true, None, global).is_ok());
        for wrong in [
            BTreeSet::new(),
            BTreeSet::from(["Security".into()]),
            BTreeSet::from(["system".into()]),
            BTreeSet::from(["security".into(), "audit".into()]),
        ] {
            assert!(require_manage(7, None, 1, true, Some(&wrong), global).is_err());
        }
    }

    #[test]
    fn pause_denies_transiently_and_revocation_latches_before_request_checks() {
        // Temporary pause denies without latching or destroying rolling-window charges.
        let paused = LiveTenant {
            paused: true,
            ..LIVE
        };
        let mut p = guard();
        assert_eq!(invite(&mut p, 1, 10), Ok(()));
        assert_eq!(p.observe(paused), Err(Denied));
        assert!(!p.terminal);
        assert_eq!(p.charges.len(), 1);
        assert_eq!(p.observe(LIVE), Ok(()));
        assert_eq!(invite(&mut p, 2, 11), Ok(()));

        // Revocation latches permanently before every fallible request check.
        for (paused, revoked) in [(false, true), (true, true)] {
            let terminal = LiveTenant {
                paused,
                revoked,
                ..LIVE
            };
            let mut g = guard();
            assert_eq!(
                g.observe(LiveTenant {
                    tenant_id: 8,
                    ..terminal
                }),
                Err(Denied)
            );
            assert_eq!(invite(&mut g, 1, 10), Ok(()));
            let invalid = TenantPolicy {
                tenant_id: 8,
                per_tenant: 0,
                ..POLICY
            };
            assert_eq!(
                g.check(terminal, &invalid, "", -1, |_| unreachable!()),
                Err(Denied)
            );
            assert_eq!(g.observe(LIVE), Err(Denied));
            assert_eq!(
                g.check(LIVE, &POLICY, EMAIL, 11, |_| unreachable!()),
                Err(Denied)
            );
            assert_eq!(invite(&mut g, 2, 100), Err(Denied));

            let mut independent = guard();
            assert_eq!(independent.observe(terminal), Err(Denied));
            assert_eq!(invite(&mut independent, 1, 0), Err(Denied));
        }
    }

    #[test]
    fn sliding_bursts_charge_both_scopes_or_neither() {
        let mut g = guard();
        assert_eq!(invite(&mut g, 1, 9), Ok(()));
        assert_eq!(invite(&mut g, 1, 10), Ok(()));
        assert_eq!(
            g.check(LIVE, &POLICY, "other@partner.example", 18, |_| Ok(actor(1))),
            Err(Denied)
        );
        assert_eq!(invite(&mut g, 2, 17), Err(Denied));
        assert_eq!(invite(&mut g, 2, 18), Ok(()));
        assert_eq!(invite(&mut g, 3, 18), Err(Denied));
        assert_eq!(invite(&mut g, 1, 19), Ok(()));
        assert_eq!(invite(&mut g, 3, 19), Err(Denied));
        assert_eq!(invite(&mut g, 3, 20), Ok(()));
        assert_eq!(invite(&mut g, 3, 28), Ok(()));
        assert_eq!(invite(&mut g, 3, 28), Err(Denied));
    }

    #[test]
    fn a_shorter_window_cannot_discard_usage_for_a_later_wider_policy() {
        let mut g = guard();
        let short = TenantPolicy {
            window_secs: 1,
            ..POLICY
        };
        assert_eq!(invite(&mut g, 1, 0), Ok(()));
        assert_eq!(invite(&mut g, 1, 0), Ok(()));
        assert_eq!(g.check(LIVE, &short, EMAIL, 1, |_| Ok(actor(2))), Ok(()));
        assert_eq!(invite(&mut g, 3, 2), Err(Denied));
        assert_eq!(invite(&mut g, 1, 10), Ok(()));
        assert_eq!(invite(&mut g, 1, 10), Ok(()));
        assert_eq!(invite(&mut g, 1, 11), Err(Denied));
    }

    #[test]
    fn hard_history_bound_recycles_only_when_admission_is_safe() {
        let mut g = guard();
        let full = TenantPolicy {
            per_tenant: MAX_INVITES_PER_TENANT,
            per_inviter: MAX_INVITES_PER_TENANT,
            window_secs: MAX_WINDOW_SECS,
            ..POLICY
        };
        for id in 1..=i64::try_from(MAX_INVITES_PER_TENANT).unwrap() {
            assert_eq!(g.check(LIVE, &full, EMAIL, 0, |_| Ok(actor(id))), Ok(()));
        }
        assert_eq!(
            g.check(LIVE, &full, EMAIL, 9, |_| Ok(actor(1))),
            Err(Denied)
        );
        assert_eq!(invite(&mut g, 1, 10), Ok(()));
        assert_eq!(g.charges.len(), MAX_INVITES_PER_TENANT);
        assert_eq!(
            g.check(LIVE, &full, EMAIL, 11, |_| Ok(actor(1))),
            Err(Denied)
        );
        assert_eq!(invite(&mut g, 1, MAX_WINDOW_SECS), Ok(()));
        assert_eq!(g.charges.len(), 2);
    }

    #[test]
    fn invalid_policy_clock_and_actor_never_advance_or_spend() {
        assert!(GuestInviteRateCapGuard::new(0).is_err());
        assert!(GuestInviteRateCapGuard::new(-1).is_err());
        let mut g = guard();
        assert_eq!(invite(&mut g, 1, 5), Ok(()));
        let excess = ["partner.example"; MAX_DOMAINS_PER_LIST + 1];
        for invalid in [
            TenantPolicy {
                tenant_id: 8,
                ..POLICY
            },
            TenantPolicy {
                window_secs: 0,
                ..POLICY
            },
            TenantPolicy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..POLICY
            },
            TenantPolicy {
                per_inviter: 0,
                ..POLICY
            },
            TenantPolicy {
                per_inviter: 4,
                ..POLICY
            },
            TenantPolicy {
                per_tenant: 0,
                ..POLICY
            },
            TenantPolicy {
                per_tenant: MAX_INVITES_PER_TENANT + 1,
                ..POLICY
            },
            TenantPolicy {
                allowed_domains: &[],
                ..POLICY
            },
            TenantPolicy {
                allowed_domains: &excess,
                ..POLICY
            },
            TenantPolicy {
                blocked_domains: &excess,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.check(LIVE, &invalid, EMAIL, 100, |_| unreachable!()),
                Err(Denied)
            );
        }
        for now in [-1, 4, i64::MAX] {
            assert_eq!(
                g.check(LIVE, &POLICY, EMAIL, now, |_| unreachable!()),
                Err(Denied)
            );
        }
        assert_eq!(
            g.check(LIVE, &POLICY, EMAIL, 100, |_| Err(Denied)),
            Err(Denied)
        );
        assert_eq!(invite(&mut g, 1, 5), Ok(()));
        assert_eq!(invite(&mut g, 1, 6), Err(Denied));
    }

    #[test]
    fn blocked_exact_or_ancestor_wins_without_revealing_or_charging() {
        let mut g = guard();
        let policy = TenantPolicy {
            allowed_domains: &[
                "partner.example",
                "a.b.partner.example",
                "notpartner.example",
            ],
            blocked_domains: &["PaRtNeR.Example"],
            ..POLICY
        };
        for email in [EMAIL, "user@a.b.PARTNER.example", "user@unknown.example"] {
            let result = g.check(LIVE, &policy, email, 100, |_| Ok(actor(12345)));
            assert_eq!(format!("{result:?}"), "Err(Denied)");
        }
        assert_eq!(
            g.check(LIVE, &policy, "user@notpartner.example", 0, |_| Ok(actor(
                1
            ))),
            Ok(())
        );
        assert_eq!(
            g.check(LIVE, &POLICY, "A@xn--bcher-kva.example", 0, |_| Ok(actor(
                1
            ))),
            Ok(())
        );
    }

    #[test]
    fn invalid_domains_anywhere_in_either_list_fail_closed() {
        for name in [
            "example",
            "a..example",
            "a.example.",
            "-a.example",
            "a-.example",
            "a%2eexample",
            "bücher.example",
            "xn--.example",
            "127.0.0.1",
            "127.1",
            "0177.0.0.1",
            "0x7f.1",
            "[::1]",
            &format!("{}.example", "a".repeat(64)),
        ] {
            assert!(!valid_domain(name));
            let allowed = ["partner.example", name];
            let denied = [name];
            for policy in [
                TenantPolicy {
                    allowed_domains: &allowed,
                    ..POLICY
                },
                TenantPolicy {
                    blocked_domains: &denied,
                    ..POLICY
                },
            ] {
                assert_eq!(
                    guard().check(LIVE, &policy, EMAIL, 1, |_| Ok(actor(1))),
                    Err(Denied)
                );
            }
        }
    }

    #[test]
    fn mailbox_is_one_bounded_ascii_dot_atom_at_a_dns_name() {
        for email in [
            "@partner.example",
            "x@@partner.example",
            ".x@partner.example",
            "x.@partner.example",
            "a..x@partner.example",
            "a b@partner.example",
            "a@partner.example\n",
            &format!("{}@partner.example", "x".repeat(65)),
            &"x".repeat(255),
        ] {
            assert_eq!(POLICY.check_recipient(email), Err(Denied));
        }
        for c in [
            '\0',
            '\t',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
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
            '\u{e0fff}',
        ] {
            assert_eq!(
                POLICY.check_recipient(&format!("a{c}@partner.example")),
                Err(Denied)
            );
            assert!(!valid_domain(&format!("part{c}ner.example")));
        }
    }
}

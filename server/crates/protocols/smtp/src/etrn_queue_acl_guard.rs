//! Process-local RFC 1985 admission. Provision one guard per configured tenant
//! and share it across all users, domains and connections of that tenant.
//! Never create guards from client input. Restart loses the rolling history.
//!
//! A kick requests one normal outbound queue run for the returned scope.
//! Never reverse the SMTP connection, bypass delivery policy, or disclose
//! whether any mail was queued. This module does no lookup or dispatch.
#![forbid(unsafe_code)]

use std::collections::VecDeque;

pub const MAX_KICKS: usize = 1024;
pub const MAX_WINDOW_SECS: i64 = 86_400;
const MAX_DOMAIN_BYTES: usize = 253;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    pub cooldown_secs: i64,
    pub window_secs: i64,
    /// Successful kicks across the entire tenant in (now - window_secs, now].
    pub max_kicks: usize,
}

/// Current, eligible SMTP AUTH identity on a protected session. Supply None
/// after reset of authentication, failed reauthentication or revocation.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct AuthenticatedUser {
    pub tenant_id: i64,
    pub user_id: i64,
}

/// Current server-side permission to kick this exact tenant-owned domain.
/// Resolve from trusted configuration independently of the command. Neither
/// mailbox ownership nor a peer's EHLO name grants queue access.
#[derive(Clone, Copy)]
pub struct QueueGrant<'a> {
    pub grantee: AuthenticatedUser,
    pub domain: &'a str,
}

/// Internal diagnostics only. All ACL misses share one refusal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidLimits,
    InvalidTime,
    Denied,
    InvalidCommand,
    Cooldown,
    TenantLimit,
    Capacity,
}

/// Use both fields together for dispatch. Keep the domain out of diagnostics.
pub struct QueueKick {
    pub tenant_id: i64,
    pub domain: String,
}

pub struct EtrnQueueAclGuard {
    tenant_id: i64,
    limits: Limits,
    next_allowed: i64,
    expirations: VecDeque<i64>,
}

impl EtrnQueueAclGuard {
    pub fn new(tenant_id: i64, limits: Limits) -> Result<Self, Rejection> {
        if tenant_id <= 0 {
            return Err(Rejection::Denied);
        }
        if !(1..=MAX_WINDOW_SECS).contains(&limits.window_secs)
            || !(1..=limits.window_secs).contains(&limits.cooldown_secs)
            || !(1..=MAX_KICKS).contains(&limits.max_kicks)
        {
            return Err(Rejection::InvalidLimits);
        }
        let mut expirations = VecDeque::new();
        expirations
            .try_reserve_exact(limits.max_kicks)
            .map_err(|_| Rejection::Capacity)?;
        Ok(Self {
            tenant_id,
            limits,
            next_allowed: 0,
            expirations,
        })
    }

    /// Pass the complete command from the line reader, without CRLF or any
    /// trimming. Sample monotonic seconds under the tenant lock. Only a
    /// successful admission charges the budget, even if dispatch later fails.
    pub fn admit(
        &mut self,
        user: Option<AuthenticatedUser>,
        grant: Option<QueueGrant<'_>>,
        line: &str,
        now: i64,
    ) -> Result<QueueKick, Rejection> {
        if now < 0 {
            return Err(Rejection::InvalidTime);
        }
        let expires = now
            .checked_add(self.limits.window_secs)
            .ok_or(Rejection::InvalidTime)?;
        let next_allowed = now
            .checked_add(self.limits.cooldown_secs)
            .ok_or(Rejection::InvalidTime)?;
        let user = user.ok_or(Rejection::Denied)?;
        if user.tenant_id != self.tenant_id || user.user_id <= 0 {
            return Err(Rejection::Denied);
        }
        let grant = grant.ok_or(Rejection::Denied)?;
        if grant.grantee != user || grant.domain.len() > MAX_DOMAIN_BYTES {
            return Err(Rejection::Denied);
        }
        let domain = requested_domain(line).ok_or(Rejection::InvalidCommand)?;
        if !domain.eq_ignore_ascii_case(grant.domain) {
            return Err(Rejection::Denied);
        }

        // The window is constant, so comparing deadlines also detects a
        // clock rollback. Do not expose any timing state before authorization.
        if self.expirations.back().is_some_and(|&last| expires < last) {
            return Err(Rejection::InvalidTime);
        }
        if now < self.next_allowed {
            return Err(Rejection::Cooldown);
        }
        if self.expirations.len() == self.limits.max_kicks
            && self.expirations.front().is_some_and(|&first| first > now)
        {
            return Err(Rejection::TenantLimit);
        }

        // No fallible work remains. At least one slot is free after expiry.
        while self.expirations.front().is_some_and(|&first| first <= now) {
            self.expirations.pop_front();
        }
        self.expirations.push_back(expires);
        self.next_allowed = next_allowed;
        Ok(QueueKick {
            tenant_id: self.tenant_id,
            domain,
        })
    }
}

fn requested_domain(line: &str) -> Option<String> {
    // Check the original line. smtp-proto's Etrn name can lose quotes and
    // trailing arguments. Never admit TURN, @suffix or #queue selectors.
    if line.len() > "ETRN ".len() + MAX_DOMAIN_BYTES {
        return None;
    }
    let (verb, node) = line.split_once(' ')?;
    if !verb.eq_ignore_ascii_case("ETRN")
        || !node.contains('.')
        || !node.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    // reqwest re-exports url::Url. HTTPS uses the same special-host parser
    // as url::Host::parse. Require a DNS domain and allow only case folding.
    let url = reqwest::Url::parse(&format!("https://{node}")).ok()?;
    let domain = url.domain()?;
    domain.eq_ignore_ascii_case(node).then(|| domain.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{prelude::*, test_runner::RngSeed};
    use Rejection::*;

    const LIMITS: Limits = Limits {
        cooldown_secs: 5,
        window_secs: 60,
        max_kicks: 2,
    };
    const USER: AuthenticatedUser = AuthenticatedUser {
        tenant_id: 1,
        user_id: 7,
    };
    const GRANT: QueueGrant<'static> = QueueGrant {
        grantee: USER,
        domain: "Example.TEST",
    };
    const LINE: &str = "eTrN eXaMpLe.test";

    fn kick(guard: &mut EtrnQueueAclGuard, now: i64) -> Result<(), Rejection> {
        guard.admit(Some(USER), Some(GRANT), LINE, now).map(drop)
    }

    #[test]
    fn only_live_exact_grants_can_reach_the_budget() -> Result<(), Rejection> {
        let mut guard = EtrnQueueAclGuard::new(1, LIMITS)?;
        let other = AuthenticatedUser {
            tenant_id: 2,
            ..USER
        };
        let foreign = QueueGrant {
            grantee: other,
            ..GRANT
        };
        let invalid = AuthenticatedUser { user_id: 0, ..USER };
        let admitted = guard.admit(Some(USER), Some(GRANT), LINE, 10)?;
        assert_eq!(admitted.tenant_id, 1);
        assert_eq!(admitted.domain, "example.test");
        for (user, grant, line) in [
            (None, Some(GRANT), LINE),
            (Some(USER), None, LINE),
            (Some(USER), Some(foreign), LINE),
            (Some(other), Some(foreign), LINE),
            (
                Some(invalid),
                Some(QueueGrant {
                    grantee: invalid,
                    ..GRANT
                }),
                LINE,
            ),
            (
                Some(AuthenticatedUser { user_id: 8, ..USER }),
                Some(GRANT),
                LINE,
            ),
            (Some(USER), Some(GRANT), "ETRN sub.example.test"),
            (Some(USER), Some(GRANT), "ETRN example.test.evil"),
            (Some(USER), Some(GRANT), "ETRN other.test"),
        ] {
            // Neither a prior charge nor a future request leaks or ages state.
            for now in [0, 10, 100] {
                assert_eq!(guard.admit(user, grant, line, now).err(), Some(Denied));
            }
        }
        assert_eq!(kick(&mut guard, 14), Err(Cooldown));
        kick(&mut guard, 15)
    }

    #[test]
    fn refuses_turn_enumeration_and_ambiguous_commands() -> Result<(), Rejection> {
        let mut guard = EtrnQueueAclGuard::new(1, LIMITS)?;
        for line in [
            "TURN",
            "tUrN example.test",
            "ATRN example.test",
            "ETRN",
            "ETRN ",
            "ETRN @example.test",
            "ETRN #example.test",
            "ETRN *.example.test",
            "ETRN user@example.test",
            "ETRN example.test,other.test",
            "ETRN example.test other.test",
            "ETRN \"example.test\"",
            "ETRN\texample.test",
            "ETRN  example.test",
            "ETRN example.test ",
            "ETRN example.test\r\nTURN",
            "ETRN example.test\0",
            "ETRN example\u{200b}.test",
            "ETRN example%2etest",
            "ETRN example.test:25",
            "ETRN example.test/path",
        ] {
            let err = guard.admit(Some(USER), Some(GRANT), line, 100).err();
            assert_eq!(err, Some(InvalidCommand));
        }
        kick(&mut guard, 0)
    }

    #[test]
    fn even_matching_configuration_must_be_a_dns_domain() -> Result<(), Rejection> {
        let mut guard = EtrnQueueAclGuard::new(1, LIMITS)?;
        for domain in [
            "local",
            ".example.test",
            "example.test.",
            "a..test",
            "-a.test",
            "a-.test",
            "a_b.test",
            "[::1]",
            "127.0.0.1",
            "127.1",
            "0177.0.0.1",
            "0x7f.0x1",
            "xn--a.test",
            "bücher.test",
            &format!("{}.test", "a".repeat(64)),
        ] {
            let grant = QueueGrant { domain, ..GRANT };
            let line = format!("ETRN {domain}");
            assert_eq!(
                guard.admit(Some(USER), Some(grant), &line, 0).err(),
                Some(InvalidCommand)
            );
        }
        let grant = QueueGrant {
            domain: "xn--bcher-kva.test",
            ..GRANT
        };
        let kick = guard.admit(Some(USER), Some(grant), "ETRN XN--BCHER-KVA.TEST", 0)?;
        assert_eq!(kick.domain, grant.domain);
        let label = "x".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "x".repeat(61));
        assert_eq!(
            requested_domain(&format!("ETRN {max}")).as_ref(),
            Some(&max)
        );
        assert_eq!(requested_domain(&format!("ETRN {max}x")), None);
        Ok(())
    }

    #[test]
    fn cooldown_and_rolling_cap_span_users_and_domains_only_within_tenant() -> Result<(), Rejection>
    {
        let mut guard = EtrnQueueAclGuard::new(1, LIMITS)?;
        let user = AuthenticatedUser { user_id: 8, ..USER };
        let grant = QueueGrant {
            grantee: user,
            domain: "other.test",
        };
        let second = |guard: &mut EtrnQueueAclGuard, now| {
            guard
                .admit(Some(user), Some(grant), "ETRN other.test", now)
                .map(drop)
        };
        kick(&mut guard, 0)?;
        assert_eq!(second(&mut guard, 4), Err(Cooldown));
        second(&mut guard, 5)?;
        assert_eq!(kick(&mut guard, 59), Err(TenantLimit));
        let mut independent = EtrnQueueAclGuard::new(2, LIMITS)?;
        let tenant = AuthenticatedUser {
            tenant_id: 2,
            ..USER
        };
        independent.admit(
            Some(tenant),
            Some(QueueGrant {
                grantee: tenant,
                ..GRANT
            }),
            LINE,
            0,
        )?;
        kick(&mut guard, 60)?;
        assert_eq!(second(&mut guard, 64), Err(Cooldown));
        second(&mut guard, 65)?;
        assert_eq!(kick(&mut guard, 70), Err(TenantLimit));
        kick(&mut guard, 125)
    }

    #[test]
    fn invalid_time_cannot_expire_or_extend_a_charge() -> Result<(), Rejection> {
        let mut guard = EtrnQueueAclGuard::new(1, LIMITS)?;
        kick(&mut guard, 10)?;
        for now in [-1, i64::MIN, 9, i64::MAX, i64::MAX - 59] {
            assert_eq!(kick(&mut guard, now), Err(InvalidTime));
        }
        assert_eq!(kick(&mut guard, 14), Err(Cooldown));
        kick(&mut guard, 15)?;
        assert_eq!(kick(&mut guard, 20), Err(TenantLimit));
        kick(&mut guard, i64::MAX - 60)
    }

    #[test]
    fn rejects_invalid_scope_and_policy_without_clamping() {
        assert!(matches!(EtrnQueueAclGuard::new(0, LIMITS), Err(Denied)));
        for limits in [
            Limits {
                cooldown_secs: 0,
                ..LIMITS
            },
            Limits {
                cooldown_secs: 61,
                ..LIMITS
            },
            Limits {
                window_secs: -1,
                ..LIMITS
            },
            Limits {
                window_secs: MAX_WINDOW_SECS + 1,
                ..LIMITS
            },
            Limits {
                max_kicks: 0,
                ..LIMITS
            },
            Limits {
                max_kicks: MAX_KICKS + 1,
                ..LIMITS
            },
        ] {
            assert!(matches!(
                EtrnQueueAclGuard::new(1, limits),
                Err(InvalidLimits)
            ));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x1985_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn no_extra_character_can_expand_a_grant(extra in any::<char>(), at in 0..=LINE.len()) {
            let mut line = LINE.to_owned();
            line.insert(at, extra);
            let mut guard = EtrnQueueAclGuard::new(1, LIMITS).unwrap();
            prop_assert!(guard.admit(Some(USER), Some(GRANT), &line, 100).is_err());
            prop_assert_eq!(kick(&mut guard, 0), Ok(()));
        }
    }
}

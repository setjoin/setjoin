//! RFC 1985 admission only. Keep one guard for the connection generation
//! across RSET and reauthentication, and share one process-local TenantBudget
//! across all connections to that tenant. Restart loses rate history.
//!
//! Only success permits scheduling one normal outbound run for the exact
//! trusted grant. Never reverse the connection, inspect the queue to decide
//! the reply, or advertise queue contents. Keep normal command rate limits.
#![forbid(unsafe_code)]

pub use crate::auth_plain_tls_gate_guard::{Binding, Transport};
pub use crate::etrn_queue_acl_guard::{QueueGrant, MAX_KICKS, MAX_WINDOW_SECS};
pub use crate::rcpt_domain_relay_guard::{AcceptedDomain, MAX_DOMAINS};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;
use std::collections::VecDeque;

const MAX_DOMAIN_BYTES: usize = 253;
const TLS12: u16 = 0x0303;
const TLS13: u16 = 0x0304;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Revoked,
    Aborted,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub cooldown_secs: i64,
    pub window_secs: i64,
    /// Successful requests per domain in (now - window_secs, now].
    pub max_kicks: usize,
}

/// Project the live SMTP AUTH principal and its verified directory domain.
/// Never use the login string, EHLO, envelope or ETRN argument as evidence.
#[derive(Clone, Copy)]
pub struct Authenticated<'a> {
    conn_id: u64,
    domain: &'a str,
    tenant_id: Option<i64>,
    generation: Generation,
    user_id: i64,
    direct: bool,
}

impl<'a> Authenticated<'a> {
    /// Capture the socket ID on which AUTH succeeded, independently of
    /// the connection presenting the next command.
    pub fn from_user(conn_id: u64, user: &'a UserPrincipal, domain: &'a str) -> Self {
        Self {
            conn_id,
            domain,
            tenant_id: user.domain_id(),
            generation: user.generation(),
            user_id: user.user().get(),
            direct: !user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }

    fn require_direct_user(self, binding: Binding, grant: QueueGrant<'_>) -> Result<(), Rejection> {
        if !self.direct
            || self.conn_id != binding.conn_id
            || self.tenant_id != Some(binding.tenant_id)
            || self.generation != binding.generation
            || self.user_id <= 0
            || grant.grantee.tenant_id != binding.tenant_id
            || grant.grantee.user_id != self.user_id
        {
            return Err(Rejection::Denied);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub transport: Transport,
    pub policy: Policy,
    /// None on authentication loss, ineligibility or failed reauthentication.
    pub authenticated: Option<Authenticated<'a>>,
    /// Current explicit ETRN grant, resolved independently of the command.
    pub grant: Option<QueueGrant<'a>>,
}

/// Internal only. Do not distinguish syntax, identity or ACL misses.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidBinding,
    Revoked,
    Aborted,
    InvalidPolicy,
    InvalidTime,
    ClockRegression,
    Denied,
    Cooldown,
    DomainLimit,
    Capacity,
}

pub fn smtp_reply(decision: Result<(), Rejection>) -> &'static str {
    match decision {
        Ok(()) => "250 2.0.0 Request accepted\r\n",
        Err(_) => "458 Unable to queue messages\r\n",
    }
}

struct Bucket<'a> {
    domain: &'a str,
    kicks: VecDeque<i64>,
}

impl Bucket<'_> {
    fn charge(&mut self, policy: Policy, now: i64) -> Result<(), Rejection> {
        // Retain enough history for a later increase in either window or
        // threshold. No valid policy can need more than MAX_KICKS timestamps.
        let cutoff = now
            .checked_sub(policy.window_secs)
            .ok_or(Rejection::InvalidTime)?;
        let oldest = now
            .checked_sub(MAX_WINDOW_SECS)
            .ok_or(Rejection::InvalidTime)?;
        if let Some(last) = self.kicks.back() {
            if now.checked_sub(*last).ok_or(Rejection::InvalidTime)? < policy.cooldown_secs {
                return Err(Rejection::Cooldown);
            }
        }
        if self
            .kicks
            .len()
            .checked_sub(policy.max_kicks)
            .and_then(|index| self.kicks.get(index))
            .is_some_and(|&at| at > cutoff)
        {
            return Err(Rejection::DomainLimit);
        }
        if self.kicks.len() < MAX_KICKS {
            self.kicks.try_reserve(1).map_err(|_| Rejection::Capacity)?;
        }
        while self.kicks.front().is_some_and(|&at| at <= oldest) {
            self.kicks.pop_front();
        }
        if self.kicks.len() == MAX_KICKS {
            self.kicks.pop_front();
        }
        self.kicks.push_back(now);
        Ok(())
    }
}

/// Only provisioned, verified ETRN destinations have slots. No command,
/// principal or connection can create a bucket or evict another domain.
pub struct TenantBudget<'a> {
    tenant_id: i64,
    buckets: Vec<Bucket<'a>>,
    last_now: i64,
}

impl<'a> TenantBudget<'a> {
    pub fn new(tenant_id: i64, allowlist: &[AcceptedDomain<'a>]) -> Result<Self, Rejection> {
        if tenant_id <= 0 {
            return Err(Rejection::InvalidBinding);
        }
        if !(1..=MAX_DOMAINS).contains(&allowlist.len()) {
            return Err(Rejection::InvalidPolicy);
        }
        let mut buckets: Vec<Bucket<'a>> = Vec::new();
        buckets
            .try_reserve_exact(allowlist.len())
            .map_err(|_| Rejection::Capacity)?;
        for entry in allowlist {
            if entry.tenant_id != tenant_id || !entry.verified {
                return Err(Rejection::InvalidPolicy);
            }
            validate_domain(entry.name)?;
            if buckets
                .iter()
                .any(|b| b.domain.eq_ignore_ascii_case(entry.name))
            {
                return Err(Rejection::InvalidPolicy);
            }
            buckets.push(Bucket {
                domain: entry.name,
                kicks: VecDeque::new(),
            });
        }
        Ok(Self {
            tenant_id,
            buckets,
            last_now: 0,
        })
    }
}

fn validate_domain(name: &str) -> Result<(), Rejection> {
    if name.len() > MAX_DOMAIN_BYTES
        || !name.contains('.')
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(Rejection::InvalidPolicy);
    }
    // reqwest re-exports url::Url. HTTPS uses url::Host::parse semantics
    // after the label check excludes URL syntax. Reject every IP spelling
    // and any IDNA rewrite other than ASCII case folding.
    const PREFIX: &str = "https://";
    let mut input = String::new();
    input
        .try_reserve(PREFIX.len() + MAX_DOMAIN_BYTES)
        .map_err(|_| Rejection::Capacity)?;
    input.push_str(PREFIX);
    input.push_str(name);
    let url = reqwest::Url::parse(&input).map_err(|_| Rejection::InvalidPolicy)?;
    match url.domain() {
        Some(host) if host.eq_ignore_ascii_case(name) => Ok(()),
        _ => Err(Rejection::InvalidPolicy),
    }
}

pub struct EtrnDomainAuthGuard {
    binding: Binding,
    terminal: Option<Rejection>,
}

impl EtrnDomainAuthGuard {
    pub fn new(binding: Binding) -> Result<Self, Rejection> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == Generation(0) {
            return Err(Rejection::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
        })
    }

    /// Feed terminal evidence even between commands or without a clock.
    /// Only the first matching terminal reason survives.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Rejection> {
        if binding != self.binding {
            return Err(Rejection::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Revoked => Rejection::Revoked,
            State::Aborted => Rejection::Aborted,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply the original command line without CRLF or trimming. Sample
    /// monotonic seconds under the tenant lock. Only successful admissions
    /// consume quota, including when downstream dispatch subsequently fails.
    pub fn admit(
        &mut self,
        tenant: &mut TenantBudget<'_>,
        live: Live<'_>,
        line: &str,
        now: i64,
    ) -> Result<(), Rejection> {
        self.observe(live.binding, live.state)?;
        if tenant.tenant_id != self.binding.tenant_id {
            return Err(Rejection::InvalidBinding);
        }
        let policy = live.policy;
        if !(1..=MAX_WINDOW_SECS).contains(&policy.window_secs)
            || !(1..=policy.window_secs).contains(&policy.cooldown_secs)
            || !(1..=MAX_KICKS).contains(&policy.max_kicks)
        {
            return Err(Rejection::InvalidPolicy);
        }
        if now < 0 || now.checked_add(policy.window_secs).is_none() {
            return Err(Rejection::InvalidTime);
        }
        if !matches!(live.transport, Transport::Verified(TLS12 | TLS13)) {
            return Err(Rejection::Denied);
        }
        let user = live.authenticated.ok_or(Rejection::Denied)?;
        let grant = live.grant.ok_or(Rejection::Denied)?;
        user.require_direct_user(self.binding, grant)?;

        // Exact equality to a prevalidated DNS name excludes controls,
        // invisibles, @suffix, #queue, extra arguments and IP literals on
        // all three inputs. Never use smtp-proto's normalized ETRN argument.
        if line.len() > "ETRN ".len() + MAX_DOMAIN_BYTES {
            return Err(Rejection::Denied);
        }
        let (verb, node) = line.split_once(' ').ok_or(Rejection::Denied)?;
        if !verb.eq_ignore_ascii_case("ETRN")
            || !node.eq_ignore_ascii_case(user.domain)
            || !node.eq_ignore_ascii_case(grant.domain)
        {
            return Err(Rejection::Denied);
        }
        let bucket = tenant
            .buckets
            .iter_mut()
            .find(|b| b.domain.eq_ignore_ascii_case(node))
            .ok_or(Rejection::Denied)?;
        if now < tenant.last_now {
            return Err(Rejection::ClockRegression);
        }
        let decision = bucket.charge(policy, now);
        if matches!(
            decision,
            Ok(()) | Err(Rejection::Cooldown | Rejection::DomainLimit)
        ) {
            tenant.last_now = now;
        }
        decision
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::etrn_queue_acl_guard::AuthenticatedUser;
    use proptest::{prelude::*, test_runner::RngSeed};
    use Rejection::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        conn_id: 1,
        generation: Generation(3),
    };
    const DOMAIN: AcceptedDomain<'static> = AcceptedDomain {
        tenant_id: 7,
        name: "Example.TEST",
        verified: true,
    };
    const OTHER: AcceptedDomain<'static> = AcceptedDomain {
        name: "other.test",
        ..DOMAIN
    };
    const POLICY: Policy = Policy {
        cooldown_secs: 5,
        window_secs: 60,
        max_kicks: 2,
    };
    // Private projection only. Production callers must supply a sealed principal.
    const USER: Authenticated<'static> = Authenticated {
        conn_id: BINDING.conn_id,
        domain: "example.test",
        tenant_id: Some(7),
        generation: Generation(3),
        user_id: 9,
        direct: true,
    };
    const GRANT: QueueGrant<'static> = QueueGrant {
        grantee: AuthenticatedUser {
            tenant_id: 7,
            user_id: 9,
        },
        domain: "EXAMPLE.test",
    };
    const LIVE: Live<'static> = Live {
        binding: BINDING,
        state: State::Active,
        transport: Transport::Verified(TLS12),
        policy: POLICY,
        authenticated: Some(USER),
        grant: Some(GRANT),
    };
    const LINE: &str = "eTrN eXample.test";

    fn setup() -> Result<(EtrnDomainAuthGuard, TenantBudget<'static>), Rejection> {
        Ok((
            EtrnDomainAuthGuard::new(BINDING)?,
            TenantBudget::new(7, &[DOMAIN, OTHER])?,
        ))
    }

    #[test]
    fn foreign_bindings_cannot_latch_or_read_terminal_state() -> Result<(), Rejection> {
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
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                EtrnDomainAuthGuard::new(binding),
                Err(InvalidBinding)
            ));
        }
        let (mut guard, mut budget) = setup()?;
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                conn_id: 2,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ];
        for binding in foreign {
            assert_eq!(guard.observe(binding, State::Revoked), Err(InvalidBinding));
        }
        guard.admit(&mut budget, LIVE, LINE, 0)?;
        assert_eq!(guard.observe(BINDING, State::Aborted), Err(Aborted));
        for binding in foreign {
            assert_eq!(guard.observe(binding, State::Active), Err(InvalidBinding));
        }
        assert_eq!(guard.observe(BINDING, State::Revoked), Err(Aborted));
        Ok(())
    }

    #[test]
    fn terminal_events_survive_missing_auth_bad_policy_and_bad_time() -> Result<(), Rejection> {
        for (state, reason) in [(State::Revoked, Revoked), (State::Aborted, Aborted)] {
            let (mut guard, mut budget) = setup()?;
            let bad = Live {
                state,
                authenticated: None,
                grant: None,
                policy: Policy {
                    max_kicks: 0,
                    ..POLICY
                },
                transport: Transport::Cleartext,
                ..LIVE
            };
            assert_eq!(guard.admit(&mut budget, bad, "", -1), Err(reason));
            assert_eq!(guard.admit(&mut budget, LIVE, LINE, i64::MAX), Err(reason));
            assert_eq!(guard.admit(&mut budget, LIVE, LINE, 0), Err(reason));
            let binding = Binding {
                conn_id: 2,
                ..BINDING
            };
            let mut fresh = EtrnDomainAuthGuard::new(binding)?;
            let replay = Live { binding, ..LIVE };
            assert_eq!(fresh.admit(&mut budget, replay, LINE, 0), Err(Denied));
            let authenticated = Some(Authenticated {
                conn_id: binding.conn_id,
                ..USER
            });
            fresh.admit(
                &mut budget,
                Live {
                    authenticated,
                    ..replay
                },
                LINE,
                0,
            )?;
        }
        Ok(())
    }

    #[test]
    fn only_verified_tls_and_direct_matching_grants_can_probe_a_budget() -> Result<(), Rejection> {
        let (mut guard, mut budget) = setup()?;
        guard.admit(&mut budget, LIVE, LINE, 10)?;
        let mut deny = |live| {
            for now in [0, 10, 500] {
                assert_eq!(guard.admit(&mut budget, live, LINE, now), Err(Denied));
            }
        };
        for transport in [
            Transport::Cleartext,
            Transport::Unverified,
            Transport::Verified(0x0302),
            Transport::Verified(0xffff),
        ] {
            deny(Live { transport, ..LIVE });
        }
        deny(Live {
            authenticated: None,
            ..LIVE
        });
        deny(Live {
            grant: None,
            ..LIVE
        });
        for user in [
            Authenticated {
                tenant_id: None,
                ..USER
            },
            Authenticated {
                tenant_id: Some(8),
                ..USER
            },
            Authenticated {
                generation: Generation(0),
                ..USER
            },
            Authenticated {
                generation: Generation(4),
                ..USER
            },
            Authenticated { user_id: 0, ..USER },
            Authenticated {
                user_id: 10,
                ..USER
            },
            Authenticated {
                direct: false,
                ..USER
            },
            Authenticated {
                domain: OTHER.name,
                ..USER
            },
        ] {
            deny(Live {
                authenticated: Some(user),
                ..LIVE
            });
        }
        for grant in [
            QueueGrant {
                domain: OTHER.name,
                ..GRANT
            },
            QueueGrant {
                grantee: AuthenticatedUser {
                    tenant_id: 8,
                    ..GRANT.grantee
                },
                ..GRANT
            },
        ] {
            deny(Live {
                grant: Some(grant),
                ..LIVE
            });
        }
        assert_eq!(guard.admit(&mut budget, LIVE, LINE, 14), Err(Cooldown));
        guard.admit(
            &mut budget,
            Live {
                transport: Transport::Verified(TLS13),
                ..LIVE
            },
            LINE,
            15,
        )
    }

    #[test]
    fn only_original_exact_command_is_admitted() -> Result<(), Rejection> {
        let (mut guard, mut budget) = setup()?;
        for line in [
            "TURN",
            "ATRN example.test",
            "ETRN",
            "ETRN ",
            "ETRN @example.test",
            "ETRN #example.test",
            "ETRN *.example.test",
            "ETRN sub.example.test",
            "ETRN example.test.evil",
            "ETRN other.test",
            "ETRN  example.test",
            "ETRN\texample.test",
            "ETRN example.test ",
            "ETRN example.test other.test",
            "ETRN \"example.test\"",
            "ETRN example.test\r\nTURN",
            "ETRN example%2etest",
        ] {
            assert_eq!(guard.admit(&mut budget, LIVE, line, 100), Err(Denied));
        }
        for domain in [
            "absent.test",
            "@example.test",
            "127.1",
            "example\u{3164}.test",
        ] {
            let live = Live {
                authenticated: Some(Authenticated { domain, ..USER }),
                grant: Some(QueueGrant { domain, ..GRANT }),
                ..LIVE
            };
            assert_eq!(
                guard.admit(&mut budget, live, &format!("ETRN {domain}"), 100),
                Err(Denied)
            );
        }
        guard.admit(&mut budget, LIVE, LINE, 0)
    }

    #[test]
    fn tenant_allowlist_rejects_ambiguous_or_unverified_names() {
        let invalid = |entries: &[AcceptedDomain<'_>]| {
            assert!(matches!(TenantBudget::new(7, entries), Err(InvalidPolicy)));
        };
        invalid(&[]);
        invalid(&[DOMAIN; MAX_DOMAINS + 1]);
        invalid(&[
            DOMAIN,
            AcceptedDomain {
                name: USER.domain,
                ..DOMAIN
            },
        ]);
        invalid(&[AcceptedDomain {
            verified: false,
            ..DOMAIN
        }]);
        invalid(&[AcceptedDomain {
            tenant_id: 8,
            ..DOMAIN
        }]);
        for name in [
            "local",
            "example.test.",
            ".test",
            "a..test",
            "-a.test",
            "a-.test",
            "x_y.test",
            "@example.test",
            "#example.test",
            "*.test",
            "[::1]",
            "[127.0.0.1]",
            "127.0.0.1",
            "127.1",
            "0177.0.0.1",
            "0x7f.0x1",
            "2130706433",
            "xn--a.test",
            "bücher.test",
            "x%2ey.test",
            &format!("{}.test", "x".repeat(64)),
        ] {
            invalid(&[AcceptedDomain { name, ..DOMAIN }]);
        }
        for hidden in [
            '\0',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            invalid(&[AcceptedDomain {
                name: &format!("x{hidden}.test"),
                ..DOMAIN
            }]);
        }
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(validate_domain(&max), Ok(()));
        assert_eq!(validate_domain(&format!("{max}x")), Err(InvalidPolicy));
        assert_eq!(validate_domain("xn--bcher-kva.test"), Ok(()));
    }

    #[test]
    fn rolling_budget_is_shared_only_within_each_tenant_domain() -> Result<(), Rejection> {
        let (mut guard, mut budget) = setup()?;
        guard.admit(&mut budget, LIVE, LINE, 0)?;
        let second = Live {
            binding: Binding {
                conn_id: 2,
                ..BINDING
            },
            authenticated: Some(Authenticated {
                conn_id: 2,
                user_id: 10,
                ..USER
            }),
            grant: Some(QueueGrant {
                grantee: AuthenticatedUser {
                    user_id: 10,
                    ..GRANT.grantee
                },
                domain: USER.domain,
            }),
            ..LIVE
        };
        let mut reconnect = EtrnDomainAuthGuard::new(second.binding)?;
        assert_eq!(reconnect.admit(&mut budget, second, LINE, 4), Err(Cooldown));
        let other = Live {
            authenticated: Some(Authenticated {
                conn_id: 2,
                domain: OTHER.name,
                ..USER
            }),
            grant: Some(QueueGrant {
                domain: OTHER.name,
                ..GRANT
            }),
            ..second
        };
        reconnect.admit(&mut budget, other, "ETRN OTHER.TEST", 4)?;
        reconnect.admit(&mut budget, second, "ETRN EXAMPLE.TEST", 5)?;
        assert_eq!(guard.admit(&mut budget, LIVE, LINE, 59), Err(DomainLimit));
        assert_eq!(
            guard.admit(&mut budget, LIVE, LINE, 58),
            Err(ClockRegression)
        );
        guard.admit(&mut budget, LIVE, LINE, 60)?;
        assert_eq!(
            reconnect.admit(&mut budget, second, LINE, 64),
            Err(Cooldown)
        );
        reconnect.admit(&mut budget, second, LINE, 65)?;

        let mut foreign = TenantBudget::new(
            8,
            &[AcceptedDomain {
                tenant_id: 8,
                ..DOMAIN
            }],
        )?;
        assert_eq!(
            guard.admit(&mut foreign, LIVE, LINE, 100),
            Err(InvalidBinding)
        );
        let live = Live {
            binding: Binding {
                tenant_id: 8,
                ..BINDING
            },
            authenticated: Some(Authenticated {
                tenant_id: Some(8),
                ..USER
            }),
            grant: Some(QueueGrant {
                grantee: AuthenticatedUser {
                    tenant_id: 8,
                    ..GRANT.grantee
                },
                ..GRANT
            }),
            ..LIVE
        };
        EtrnDomainAuthGuard::new(live.binding)?.admit(&mut foreign, live, LINE, 0)
    }

    #[test]
    fn policy_and_clock_failures_never_advance_or_clear_history() -> Result<(), Rejection> {
        let (mut guard, mut budget) = setup()?;
        guard.admit(&mut budget, LIVE, LINE, 10)?;
        for policy in [
            Policy {
                window_secs: 0,
                ..POLICY
            },
            Policy {
                window_secs: MAX_WINDOW_SECS + 1,
                ..POLICY
            },
            Policy {
                cooldown_secs: -1,
                ..POLICY
            },
            Policy {
                cooldown_secs: 0,
                ..POLICY
            },
            Policy {
                cooldown_secs: 61,
                ..POLICY
            },
            Policy {
                max_kicks: 0,
                ..POLICY
            },
            Policy {
                max_kicks: MAX_KICKS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(&mut budget, Live { policy, ..LIVE }, LINE, 500),
                Err(InvalidPolicy)
            );
        }
        for now in [i64::MIN, -1, i64::MAX - 59, i64::MAX] {
            assert_eq!(guard.admit(&mut budget, LIVE, LINE, now), Err(InvalidTime));
        }
        assert_eq!(budget.last_now, 10);
        assert_eq!(
            guard.admit(&mut budget, LIVE, LINE, 9),
            Err(ClockRegression)
        );
        assert_eq!(guard.admit(&mut budget, LIVE, LINE, 14), Err(Cooldown));
        guard.admit(&mut budget, LIVE, LINE, 15)?;
        assert_eq!(guard.admit(&mut budget, LIVE, LINE, 20), Err(DomainLimit));
        guard.admit(&mut budget, LIVE, LINE, i64::MAX - 60)
    }

    #[test]
    fn live_window_growth_counts_earlier_charges_with_bounded_history() -> Result<(), Rejection> {
        let (mut guard, mut budget) = setup()?;
        let short = Live {
            policy: Policy {
                window_secs: 1,
                cooldown_secs: 1,
                max_kicks: 1,
            },
            ..LIVE
        };
        for now in 0..=MAX_KICKS {
            guard.admit(&mut budget, short, LINE, now as i64)?;
        }
        let long = Live {
            policy: Policy {
                window_secs: MAX_WINDOW_SECS,
                cooldown_secs: 1,
                max_kicks: MAX_KICKS,
            },
            ..LIVE
        };
        assert_eq!(
            guard.admit(&mut budget, long, LINE, MAX_WINDOW_SECS),
            Err(DomainLimit)
        );
        guard.admit(&mut budget, long, LINE, MAX_WINDOW_SECS + 1)?;
        assert_eq!(
            budget.buckets.first().map(|b| b.kicks.len()),
            Some(MAX_KICKS)
        );
        guard.admit(&mut budget, long, LINE, 2 * MAX_WINDOW_SECS + 1)?;
        assert_eq!(budget.buckets.first().map(|b| b.kicks.len()), Some(1));
        Ok(())
    }

    #[test]
    fn replies_never_distinguish_queue_or_refusal_details() {
        assert_eq!(smtp_reply(Ok(())), "250 2.0.0 Request accepted\r\n");
        for reason in [
            InvalidBinding,
            Aborted,
            Revoked,
            InvalidPolicy,
            InvalidTime,
            ClockRegression,
            Denied,
            Cooldown,
            DomainLimit,
            Capacity,
        ] {
            assert_eq!(smtp_reply(Err(reason)), "458 Unable to queue messages\r\n");
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x1985_0002),
            ..ProptestConfig::default()
        })]

        #[test]
        fn inserted_characters_cannot_expand_the_grant(extra in any::<char>(), at in 0..=LINE.len()) {
            let mut line = LINE.to_owned();
            line.insert(at, extra);
            let (mut guard, mut budget) = setup().unwrap();
            prop_assert_eq!(guard.admit(&mut budget, LIVE, &line, 500), Err(Denied));
            prop_assert_eq!(guard.admit(&mut budget, LIVE, LINE, 0), Ok(()));
        }
    }
}

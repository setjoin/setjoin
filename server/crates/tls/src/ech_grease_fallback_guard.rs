//! Opt-in ECH policy for one logical connection, including its retries.
//! Resolve the tenant, destination and configuration independently of the peer.
//! The TLS stack authenticates ECH acceptance, the public server on rejection,
//! and the retry list. Supply only verified facts from the same attempt.
//!
//! Serialize observations and checks through one guard. Check clear-SNI modes
//! before exposing a name, and ECH outcomes before retrying or admitting I/O.
//! Abort on error. Never continue a rejected handshake or reset the budget by
//! creating another guard for a retry. Keep keys and parser errors in the stack.
#![forbid(unsafe_code)]

use std::fmt;

pub const TLS13: u16 = 0x0304;
/// Local resource ceilings. A deployment can impose smaller limits.
pub const MAX_RETRY_ATTEMPTS: usize = 3;
pub const MAX_CONFIG_BYTES: usize = 16 * 1024;
pub const MAX_PUBLIC_NAMES: usize = 128;

/// Internal diagnostics only. Return a uniform refusal to peers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    BindingMismatch,
    InvalidPolicy,
    InvalidClock,
    DowngradeDetected,
    Revoked,
    VersionRejected,
    NameMismatch,
    InvalidConfigSize,
    RetryLimit,
    AlreadyComplete,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    conn_id: u64,
    config_id: u64,
    generation: Generation,
}

impl Binding {
    /// Use a local configuration handle stable across the retry sequence.
    /// The peer's one-byte ECH selector cannot identify a configuration uniquely.
    pub fn new(
        tenant_id: i64,
        conn_id: u64,
        config_id: u64,
        generation: Generation,
    ) -> Result<Self, Error> {
        if tenant_id <= 0 || conn_id == 0 || config_id == 0 || generation == Generation(0) {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            conn_id,
            config_id,
            generation,
        })
    }
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Even when false, only an explicitly public target can use clear SNI,
    /// and only before the first real ECH attempt.
    pub require_ech: bool,
    /// Positive count of additional attempts, excluding the initial handshake.
    pub max_retry_attempts: usize,
    /// Positive byte limit applied separately to the config and full retry list.
    pub max_config_bytes: usize,
}

#[derive(Clone, Copy)]
pub enum Status {
    Current,
    DowngradeDetected,
    Revoked,
}

/// Borrow the complete encoded public ECHConfig and, on authenticated
/// rejection, the entire retry payload. Neither is retained by the guard.
#[derive(Clone, Copy)]
pub enum Mode<'a> {
    Accepted {
        inner_sni: &'a str,
        config: &'a [u8],
    },
    Retry {
        inner_sni: &'a str,
        config: &'a [u8],
        retry_configs: &'a [u8],
    },
    /// GREASE has no protected inner name.
    Grease,
    /// TLS with a clear SNI, never a cleartext transport.
    Plaintext,
}

#[derive(Clone, Copy)]
pub struct Hello<'a> {
    /// Effective TLS version, never ClientHello.legacy_version.
    pub version: u16,
    pub outer_sni: &'a str,
    pub mode: Mode<'a>,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    EchAccepted,
    /// Authorizes only another ECH attempt. No application data.
    Retry,
    ClearSni,
}

/// Use the host's URL parser, as the transport has no direct URL dependency.
#[macro_export]
macro_rules! ech_grease_fallback_guard {
    ($binding:expr, $public:expr, $target:expr, $allowlist:expr $(,)?) => {{
        $crate::ech_grease_fallback_guard::Guard::new(
            $binding,
            $public,
            $target,
            $allowlist,
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(domain))
                    if domain.eq_ignore_ascii_case(name))
            },
        )
    }};
}

fn valid_dns(name: &str, exact_domain: &impl Fn(&str) -> bool) -> bool {
    if name.len() > 253
        || !name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return false;
    }
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    // Reject numeric endings before parsing, including shortened, octal and
    // hexadecimal IPv4 forms. Never allow URL normalization to change a name.
    !last.bytes().all(|b| b.is_ascii_digit())
        && !last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|digits| digits.bytes().all(|b| b.is_ascii_hexdigit()))
        && exact_domain(name)
}

pub struct Guard<'a> {
    binding: Binding,
    public_name: &'a str,
    target: &'a str,
    target_is_public: bool,
    terminal: Option<Error>,
    last_now: i64,
    retries: usize,
    ceiling: Policy,
    last_decision: Option<Decision>,
}

impl<'a> Guard<'a> {
    /// Construct via `setjoin_tls::ech_grease_fallback_guard!` with the
    /// configured public name, intended inner name and tenant public allowlist.
    /// The parser must accept only exact URL domains modulo ASCII case.
    pub fn new(
        binding: Binding,
        public_name: &'a str,
        target: &'a str,
        allowlist: &[&str],
        exact_domain: impl Fn(&str) -> bool,
    ) -> Result<Self, Error> {
        if !(1..=MAX_PUBLIC_NAMES).contains(&allowlist.len())
            || !valid_dns(public_name, &exact_domain)
            || !valid_dns(target, &exact_domain)
        {
            return Err(Error::InvalidPolicy);
        }
        let mut allowed = false;
        let mut target_is_public = false;
        for name in allowlist {
            if !valid_dns(name, &exact_domain) {
                return Err(Error::InvalidPolicy);
            }
            allowed |= name.eq_ignore_ascii_case(public_name);
            target_is_public |= name.eq_ignore_ascii_case(target);
        }
        if !allowed {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            binding,
            public_name,
            target,
            target_is_public,
            terminal: None,
            last_now: 0,
            retries: 0,
            ceiling: Policy {
                require_ech: false,
                max_retry_attempts: MAX_RETRY_ATTEMPTS,
                max_config_bytes: MAX_CONFIG_BYTES,
            },
            last_decision: None,
        })
    }

    /// Deliver trusted terminal evidence even without a usable clock, policy
    /// or handshake. The first matching reason persists for this binding.
    pub fn observe(&mut self, binding: Binding, status: Status) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match status {
            Status::Current => return Ok(()),
            Status::DowngradeDetected => Error::DowngradeDetected,
            Status::Revoked => Error::Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply authoritative policy and nondecreasing Unix seconds. Limits
    /// may tighten across retries. Only a successful check advances the clock.
    pub fn check(
        &mut self,
        binding: Binding,
        status: Status,
        policy: Policy,
        hello: Hello<'_>,
        now: i64,
    ) -> Result<Decision, Error> {
        self.observe(binding, status)?;
        let clear = matches!(hello.mode, Mode::Grease | Mode::Plaintext);
        let ech_started = matches!(
            self.last_decision,
            Some(Decision::Retry | Decision::EchAccepted)
        );
        if hello.version < TLS13
            || (clear && (policy.require_ech || ech_started || !self.target_is_public))
        {
            self.terminal = Some(Error::DowngradeDetected);
            return Err(Error::DowngradeDetected);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        if !(1..=self.ceiling.max_retry_attempts).contains(&policy.max_retry_attempts)
            || !(1..=self.ceiling.max_config_bytes).contains(&policy.max_config_bytes)
            || (self.ceiling.require_ech && !policy.require_ech)
        {
            return Err(Error::InvalidPolicy);
        }
        if matches!(
            self.last_decision,
            Some(Decision::ClearSni | Decision::EchAccepted)
        ) {
            return Err(Error::AlreadyComplete);
        }
        if hello.version != TLS13 {
            return Err(Error::VersionRejected);
        }
        let decision = self.evaluate(hello, policy.max_config_bytes)?;
        let attempts = self
            .retries
            .checked_add(usize::from(decision == Decision::Retry))
            .ok_or(Error::RetryLimit)?;
        if attempts > policy.max_retry_attempts {
            return Err(Error::RetryLimit);
        }
        self.retries = attempts;
        self.ceiling = policy;
        self.last_decision = Some(decision);
        self.last_now = now;
        Ok(decision)
    }

    fn evaluate(&self, hello: Hello<'_>, max_bytes: usize) -> Result<Decision, Error> {
        // Exact equality to a validated, bounded name also validates the input.
        match hello.mode {
            Mode::Grease | Mode::Plaintext => {
                if !self.target.eq_ignore_ascii_case(hello.outer_sni) {
                    return Err(Error::NameMismatch);
                }
                Ok(Decision::ClearSni)
            }
            Mode::Accepted { inner_sni, config }
            | Mode::Retry {
                inner_sni, config, ..
            } => {
                if !self.public_name.eq_ignore_ascii_case(hello.outer_sni)
                    || !self.target.eq_ignore_ascii_case(inner_sni)
                    || inner_sni.eq_ignore_ascii_case(hello.outer_sni)
                {
                    return Err(Error::NameMismatch);
                }
                let sizes = 1..=max_bytes;
                if !sizes.contains(&config.len()) {
                    return Err(Error::InvalidConfigSize);
                }
                if let Mode::Retry { retry_configs, .. } = hello.mode {
                    if !sizes.contains(&retry_configs.len()) {
                        return Err(Error::InvalidConfigSize);
                    }
                    Ok(Decision::Retry)
                } else {
                    Ok(Decision::EchAccepted)
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PUBLIC: &str = "cover.example.test";
    const TARGET: &str = "mail.example.test";
    const POLICY: Policy = Policy {
        require_ech: true,
        max_retry_attempts: 2,
        max_config_bytes: 8,
    };
    const OPTIONAL: Policy = Policy {
        require_ech: false,
        ..POLICY
    };
    const INVALID: Policy = Policy {
        max_config_bytes: usize::MAX,
        ..POLICY
    };
    const ACCEPT: Hello<'_> = Hello {
        version: TLS13,
        outer_sni: "COVER.example.test",
        mode: Mode::Accepted {
            inner_sni: "Mail.Example.Test",
            config: &[1; 8],
        },
    };

    fn retry(payload: &[u8]) -> Hello<'_> {
        Hello {
            mode: Mode::Retry {
                inner_sni: TARGET,
                config: &[1; 8],
                retry_configs: payload,
            },
            ..ACCEPT
        }
    }

    fn binding() -> Binding {
        Binding::new(7, 42, 9, Generation(2)).unwrap()
    }

    fn guard(allowed: &[&str]) -> Guard<'static> {
        Guard::new(binding(), PUBLIC, TARGET, allowed, |_| true).unwrap()
    }

    fn check(
        guard: &mut Guard<'_>,
        policy: Policy,
        hello: Hello<'_>,
        now: i64,
    ) -> Result<Decision, Error> {
        guard.check(binding(), Status::Current, policy, hello, now)
    }

    #[test]
    fn invalid_handles_are_refused_and_diagnostics_are_fixed() {
        for (tenant, conn, config, generation) in [
            (-1, 42, 9, 2),
            (0, 42, 9, 2),
            (7, 0, 9, 2),
            (7, 42, 0, 2),
            (7, 42, 9, 0),
        ] {
            assert_eq!(
                Binding::new(tenant, conn, config, Generation(generation)),
                Err(Error::InvalidBinding)
            );
        }
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        assert_eq!(format!("{:?}", Error::NameMismatch), "NameMismatch");
        assert_eq!(
            format!("{:?}", Error::InvalidConfigSize),
            "InvalidConfigSize"
        );
    }

    #[test]
    fn all_four_binding_fields_precede_setting_and_reading_latches() {
        let mut g = guard(&[PUBLIC]);
        let others = [
            Binding::new(8, 42, 9, Generation(2)).unwrap(),
            Binding::new(7, 43, 9, Generation(2)).unwrap(),
            Binding::new(7, 42, 10, Generation(2)).unwrap(),
            Binding::new(7, 42, 9, Generation(3)).unwrap(),
        ];
        for other in others {
            assert_eq!(
                g.check(other, Status::DowngradeDetected, INVALID, ACCEPT, -1),
                Err(Error::BindingMismatch)
            );
        }
        assert_eq!(g.observe(binding(), Status::Current), Ok(()));
        assert_eq!(g.observe(binding(), Status::Revoked), Err(Error::Revoked));
        for other in others {
            assert_eq!(
                g.observe(other, Status::Revoked),
                Err(Error::BindingMismatch)
            );
        }
        assert_eq!(check(&mut g, POLICY, ACCEPT, 1), Err(Error::Revoked));
    }

    #[test]
    fn terminal_evidence_survives_bad_policy_clock_and_completion() {
        for (status, reason) in [
            (Status::DowngradeDetected, Error::DowngradeDetected),
            (Status::Revoked, Error::Revoked),
        ] {
            let mut g = guard(&[PUBLIC]);
            assert_eq!(g.observe(binding(), status), Err(reason));
            assert_eq!(check(&mut g, INVALID, ACCEPT, -1), Err(reason));
            let mut g = guard(&[PUBLIC]);
            assert_eq!(check(&mut g, POLICY, ACCEPT, 1), Ok(Decision::EchAccepted));
            assert_eq!(
                g.check(binding(), status, INVALID, ACCEPT, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.observe(binding(), Status::Current), Err(reason));
            assert_eq!(check(&mut g, POLICY, ACCEPT, 2), Err(reason));
        }
    }

    #[test]
    fn tls_floor_and_strict_fallback_are_terminal_even_before_clock_checks() {
        for hello in [
            Hello {
                version: 0x0303,
                ..ACCEPT
            },
            Hello {
                mode: Mode::Grease,
                outer_sni: TARGET,
                ..ACCEPT
            },
            Hello {
                mode: Mode::Plaintext,
                outer_sni: TARGET,
                ..ACCEPT
            },
        ] {
            let mut g = guard(&[PUBLIC, TARGET]);
            assert_eq!(
                check(&mut g, INVALID, hello, -1),
                Err(Error::DowngradeDetected)
            );
            assert_eq!(
                check(&mut g, OPTIONAL, ACCEPT, 1),
                Err(Error::DowngradeDetected)
            );
        }
        let mut g = guard(&[PUBLIC]);
        let unknown = Hello {
            version: u16::MAX,
            ..ACCEPT
        };
        assert_eq!(
            check(&mut g, POLICY, unknown, 0),
            Err(Error::VersionRejected)
        );
    }

    #[test]
    fn clear_sni_requires_an_explicitly_public_target_and_no_real_ech_attempt() {
        for mode in [Mode::Grease, Mode::Plaintext] {
            let clear = Hello {
                mode,
                outer_sni: TARGET,
                ..ACCEPT
            };
            let mut g = guard(&[PUBLIC, TARGET]);
            assert_eq!(check(&mut g, OPTIONAL, clear, 0), Ok(Decision::ClearSni));
            let wrong = Hello {
                outer_sni: PUBLIC,
                ..clear
            };
            let mut g = guard(&[PUBLIC, TARGET]);
            assert_eq!(check(&mut g, OPTIONAL, wrong, 0), Err(Error::NameMismatch));
            let mut g = guard(&[PUBLIC]);
            assert_eq!(
                check(&mut g, OPTIONAL, clear, 0),
                Err(Error::DowngradeDetected)
            );
            for first in [retry(&[1]), ACCEPT] {
                let mut g = guard(&[PUBLIC, TARGET]);
                assert!(check(&mut g, OPTIONAL, first, 1).is_ok());
                assert_eq!(
                    check(&mut g, OPTIONAL, clear, 2),
                    Err(Error::DowngradeDetected)
                );
                assert_eq!(
                    check(&mut g, OPTIONAL, ACCEPT, 3),
                    Err(Error::DowngradeDetected)
                );
            }
        }
    }

    #[test]
    fn public_and_inner_names_are_independently_pinned_even_on_retry() {
        let mut g = guard(&["Cover.Example.Test", "other.test", TARGET]);
        for name in [
            "",
            "other.test",
            "bad.test.",
            "evilcover.example.test",
            TARGET,
        ] {
            let hello = Hello {
                outer_sni: name,
                ..ACCEPT
            };
            assert_eq!(check(&mut g, POLICY, hello, 1), Err(Error::NameMismatch));
        }
        for name in ["", "other.test", PUBLIC, "mail.example.test.evil"] {
            let hello = Hello {
                mode: Mode::Retry {
                    inner_sni: name,
                    config: &[1],
                    retry_configs: &[2],
                },
                ..ACCEPT
            };
            assert_eq!(check(&mut g, POLICY, hello, 1), Err(Error::NameMismatch));
        }
        assert_eq!(check(&mut g, POLICY, ACCEPT, 0), Ok(Decision::EchAccepted));
        assert_eq!(
            check(&mut g, POLICY, retry(&[2]), 0),
            Err(Error::AlreadyComplete)
        );
        let mut same = Guard::new(binding(), PUBLIC, PUBLIC, &[PUBLIC], |_| true).unwrap();
        let exposed = Hello {
            mode: Mode::Accepted {
                inner_sni: PUBLIC,
                config: &[1],
            },
            ..ACCEPT
        };
        assert_eq!(
            check(&mut same, POLICY, exposed, 0),
            Err(Error::NameMismatch)
        );
    }

    #[test]
    fn dns_and_allowlist_are_bounded_and_checked_in_full_before_use() {
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        let names = [max.as_str(); MAX_PUBLIC_NAMES];
        assert!(Guard::new(binding(), &max, TARGET, &names, |_| true).is_ok());
        for bad in [
            "",
            "single",
            ".test",
            "a..test",
            "a.test.",
            "-a.test",
            "a-.test",
            "a_b.test",
            "*.test",
            "a.test:443",
            "a%2etest",
            "a b.test",
            "a\0.test",
            "a\t.test",
            "a\r\n.test",
            "a\u{c}.test",
            "a\u{7f}.test",
            "a\u{85}.test",
            "a\u{a0}.test",
            "a\u{200b}.test",
            "a\u{202e}.test",
            "a\u{2066}.test",
            "a\u{115f}.test",
            "a\u{1160}.test",
            "a\u{3164}.test",
            "a\u{ffa0}.test",
            "a\u{fe00}.test",
            "a\u{fe0f}.test",
            "a\u{e0100}.test",
            "a\u{e01ef}.test",
            "192.0.2.1",
            "192.1",
            "0300.0.2.1",
            "3221225985",
            "0xc0000201",
            "0xc0.0.2.0X1",
            "a.0x",
            "a.123",
            "[2001:db8::1]",
            "2001:db8::1",
            &format!("{label}a.test"),
            &format!("{max}a"),
        ] {
            assert!(!valid_dns(bad, &|_| panic!(
                "invalid syntax reached URL parser"
            )));
            assert_eq!(
                Guard::new(binding(), PUBLIC, TARGET, &[PUBLIC, bad], |_| true).err(),
                Some(Error::InvalidPolicy)
            );
        }
        for list in [&[][..], &[TARGET], &[PUBLIC; MAX_PUBLIC_NAMES + 1]] {
            assert_eq!(
                Guard::new(binding(), PUBLIC, TARGET, list, |_| true).err(),
                Some(Error::InvalidPolicy)
            );
        }
        for rejected in [PUBLIC, TARGET, "xn--a.test"] {
            let parser = |name: &str| name != rejected;
            let result = Guard::new(binding(), PUBLIC, TARGET, &[PUBLIC, "xn--a.test"], parser);
            assert_eq!(result.err(), Some(Error::InvalidPolicy));
        }
    }

    #[test]
    fn bad_clocks_and_invalid_policy_never_move_watermark_or_spend_budget() {
        let mut g = guard(&[PUBLIC]);
        let attempt = retry(&[1]);
        assert_eq!(check(&mut g, POLICY, attempt, 2), Ok(Decision::Retry));
        for now in [-1, 1, i64::MAX] {
            assert_eq!(
                check(&mut g, POLICY, attempt, now),
                Err(Error::InvalidClock)
            );
        }
        for policy in [
            Policy {
                max_retry_attempts: 0,
                ..POLICY
            },
            Policy {
                max_retry_attempts: MAX_RETRY_ATTEMPTS + 1,
                ..POLICY
            },
            Policy {
                max_retry_attempts: MAX_RETRY_ATTEMPTS,
                ..POLICY
            },
            Policy {
                max_config_bytes: 0,
                ..POLICY
            },
            Policy {
                max_config_bytes: MAX_CONFIG_BYTES + 1,
                ..POLICY
            },
            Policy {
                max_config_bytes: 9,
                ..POLICY
            },
            OPTIONAL,
            INVALID,
        ] {
            assert_eq!(
                check(&mut g, policy, attempt, i64::MAX - 1),
                Err(Error::InvalidPolicy)
            );
        }
        assert_eq!(check(&mut g, POLICY, attempt, 2), Ok(Decision::Retry));
        assert_eq!(check(&mut g, POLICY, ACCEPT, 3), Ok(Decision::EchAccepted));
    }

    #[test]
    fn tightened_retry_limit_also_bounds_the_final_handshake() {
        let one = Policy {
            max_retry_attempts: 1,
            ..POLICY
        };
        let mut g = guard(&[PUBLIC]);
        assert_eq!(check(&mut g, POLICY, retry(&[1]), 0), Ok(Decision::Retry));
        assert_eq!(check(&mut g, one, ACCEPT, 1), Ok(Decision::EchAccepted));

        let mut g = guard(&[PUBLIC]);
        for _ in 0..2 {
            assert_eq!(check(&mut g, POLICY, retry(&[1]), 0), Ok(Decision::Retry));
        }
        assert_eq!(check(&mut g, one, ACCEPT, 1), Err(Error::RetryLimit));
    }

    #[test]
    fn complete_payloads_and_retry_count_have_inclusive_caps() {
        let mut g = guard(&[PUBLIC]);
        for bytes in [&[][..], &[1; 9]] {
            let bad_config = Hello {
                mode: Mode::Accepted {
                    inner_sni: TARGET,
                    config: bytes,
                },
                ..ACCEPT
            };
            for hello in [bad_config, retry(bytes)] {
                assert_eq!(
                    check(&mut g, POLICY, hello, 0),
                    Err(Error::InvalidConfigSize)
                );
            }
        }
        let ceiling = Policy {
            max_retry_attempts: MAX_RETRY_ATTEMPTS,
            max_config_bytes: MAX_CONFIG_BYTES,
            ..POLICY
        };
        for policy in [POLICY, ceiling] {
            let mut g = guard(&[PUBLIC]);
            let payload = vec![1; policy.max_config_bytes];
            let hello = retry(&payload);
            for _ in 0..policy.max_retry_attempts {
                assert_eq!(check(&mut g, policy, hello, 0), Ok(Decision::Retry));
            }
            assert_eq!(check(&mut g, policy, hello, 0), Err(Error::RetryLimit));
            assert_eq!(check(&mut g, policy, hello, 1), Err(Error::RetryLimit));
        }
    }
}

//! Pin the original TLS SNI to one independently resolved connection generation.
//! Keep one guard from handshake to close, including across policy reloads.
//! Serialize observations and admission with dispatch on every stream. Close on
//! refusal or state loss. Never recreate the guard for a live connection.
//!
//! The listener supplies trusted transport events and a complete tenant policy.
//! Certificate verification, TLS version enforcement and port routing remain
//! the listener's responsibility. Return only a generic refusal to the peer.
#![forbid(unsafe_code)]

use std::fmt;

const MAX_NAME_BYTES: usize = 253;
pub const MAX_ALLOWLIST: usize = 128;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub allowlist: &'a [&'a str],
}

/// Supply a single, unambiguous target authority. Report conflicting fields
/// as a fronting violation. Never use forwarded headers or a client EHLO name.
#[derive(Clone, Copy)]
pub enum Observation<'a> {
    /// HTTP Host or :authority, optionally including a decimal port.
    HttpHost(&'a str),
    /// The SMTP target server name, without a port.
    SmtpHost(&'a str),
    Terminated,
    FrontingViolation,
    /// Includes loss of TLS or fallback below the negotiated security floor.
    Downgrade,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    BindingMismatch,
    InvalidClock,
    InvalidPolicy,
    InvalidSni,
    NotAllowed,
    Capacity,
    Terminated,
    FrontingViolation,
    Downgrade,
}

/// Construct the guard in a listener with the URL dependency. Require an
/// exact domain round trip, including IDNA validation of ASCII A-labels.
#[macro_export]
macro_rules! sni_host_allow_pin {
    ($binding:expr, $sni:expr, $policy:expr, $now:expr $(,)?) => {
        $crate::sni_host_allow_pin_guard::Guard::new($binding, $sni, $policy, $now, |name| {
            matches!(::url::Host::parse(name), Ok(::url::Host::Domain(domain))
                if domain.eq_ignore_ascii_case(name))
        })
    };
}

fn valid_dns(name: &str) -> bool {
    if name.len() > MAX_NAME_BYTES {
        return false;
    }
    let Some((_, last)) = name.rsplit_once('.') else {
        return false;
    };
    // Reject WHATWG numeric endings even before calling the host parser.
    // Includes short, octal, overflowing and hexadecimal IPv4 forms.
    if last.bytes().all(|b| b.is_ascii_digit())
        || last
            .strip_prefix("0x")
            .or_else(|| last.strip_prefix("0X"))
            .is_some_and(|hex| hex.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return false;
    }
    name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn http_name(authority: &str) -> Option<&str> {
    // Bound the scan before splitting. A port has at most five digits.
    if authority.len() > MAX_NAME_BYTES + 6 {
        return None;
    }
    let Some((name, port)) = authority.split_once(':') else {
        return Some(authority);
    };
    if port.len() > 5 || port.starts_with('0') || !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    port.parse::<u16>().ok()?;
    Some(name)
}

pub struct Guard {
    binding: Binding,
    sni: String,
    exact_domain: fn(&str) -> bool,
    terminal: Option<Denial>,
    last_now: i64,
}

impl fmt::Debug for Guard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Guard([redacted])")
    }
}

impl Guard {
    /// Use `setjoin_tls::sni_host_allow_pin!` to supply the trusted URL check.
    /// Pass the original ClientHello name without trimming or decoding it.
    /// Times are nonnegative, nondecreasing Unix seconds. The allowlist
    /// contains exact multi-label DNS names, with duplicates counting toward
    /// the limit. Never use a default route when SNI is absent.
    pub fn new(
        binding: Binding,
        sni: Option<&str>,
        policy: Policy<'_>,
        now: i64,
        exact_domain: fn(&str) -> bool,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        if now < 0 {
            return Err(Denial::InvalidClock);
        }
        let name = sni
            .filter(|name| valid_dns(name))
            .ok_or(Denial::InvalidSni)?;
        policy.authorize(binding, name, exact_domain)?;
        let mut canonical = String::new();
        canonical
            .try_reserve_exact(name.len())
            .map_err(|_| Denial::Capacity)?;
        canonical.push_str(name);
        canonical.make_ascii_lowercase();
        Ok(Self {
            binding,
            sni: canonical,
            exact_domain,
            terminal: None,
            last_now: now,
        })
    }

    /// Apply evidence even when the clock or policy is unavailable. Success
    /// here only means no terminal evidence. Dispatch requires `check`.
    pub fn observe(&mut self, binding: Binding, event: Observation<'_>) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        // Exact equality with the validated pin also enforces its DNS syntax
        // and size. Even another authorized name is fronting on this connection.
        let reason = match event {
            Observation::Terminated => Denial::Terminated,
            Observation::Downgrade => Denial::Downgrade,
            Observation::HttpHost(host) if http_name(host).is_some_and(|h| self.matches(h)) => {
                return Ok(())
            }
            Observation::SmtpHost(host) if self.matches(host) => return Ok(()),
            Observation::FrontingViolation
            | Observation::HttpHost(_)
            | Observation::SmtpHost(_) => Denial::FrontingViolation,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    fn matches(&self, host: &str) -> bool {
        host.len() == self.sni.len() && host.eq_ignore_ascii_case(&self.sni)
    }

    /// Recheck the current tenant allowlist before each application use.
    pub fn check(
        &mut self,
        binding: Binding,
        event: Observation<'_>,
        policy: Policy<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.observe(binding, event)?;
        if now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        policy.authorize(binding, &self.sni, self.exact_domain)?;
        self.last_now = now;
        Ok(())
    }
}

impl Policy<'_> {
    fn authorize(
        self,
        binding: Binding,
        sni: &str,
        exact_domain: fn(&str) -> bool,
    ) -> Result<(), Denial> {
        if self.tenant_id != binding.tenant_id
            || !(1..=MAX_ALLOWLIST).contains(&self.allowlist.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        // Validate the entire inventory. The exact match proves that the SNI
        // itself round-trips through the same domain parser modulo ASCII case.
        let mut found = false;
        for name in self.allowlist {
            if !valid_dns(name) || !exact_domain(name) {
                return Err(Denial::InvalidPolicy);
            }
            found |= name.eq_ignore_ascii_case(sni);
        }
        found.then_some(()).ok_or(Denial::NotAllowed)
    }
}

#[cfg(test)]
mod tests {
    use super::{Observation::*, *};

    const KEY: Binding = Binding {
        tenant_id: 7,
        conn_id: 23,
        generation: Generation(3),
    };
    const HOST: &str = "mail.example.test";
    const OTHER: &str = "other.example.test";
    const POLICY: Policy<'static> = Policy {
        tenant_id: KEY.tenant_id,
        allowlist: &["Mail.EXAMPLE.test", OTHER],
    };
    const EMPTY: Policy<'static> = Policy {
        allowlist: &[],
        ..POLICY
    };

    fn guard() -> Guard {
        Guard::new(KEY, Some("MAIL.example.TEST"), POLICY, 10, |_| true).unwrap()
    }

    #[test]
    fn binds_one_canonical_name_even_when_multiple_routes_are_allowed() {
        let mut pin = guard();
        assert_eq!(pin.sni, HOST);
        for event in [
            HttpHost(HOST),
            HttpHost("MAIL.example.test:443"),
            HttpHost("mail.example.test:65535"),
            SmtpHost("MAIL.EXAMPLE.TEST"),
        ] {
            assert_eq!(pin.check(KEY, event, POLICY, 10), Ok(()));
        }
        for name in [
            "example.test",
            "sub.mail.example.test",
            "mail.example.test.evil",
        ] {
            assert_eq!(
                Guard::new(KEY, Some(name), POLICY, 10, |_| true).unwrap_err(),
                Denial::NotAllowed
            );
        }
        for event in [HttpHost(OTHER), SmtpHost(OTHER)] {
            let mut pin = guard();
            assert_eq!(
                pin.check(KEY, event, POLICY, 11),
                Err(Denial::FrontingViolation)
            );
            assert_eq!(
                pin.check(KEY, HttpHost(HOST), POLICY, 12),
                Err(Denial::FrontingViolation)
            );
        }
    }

    #[test]
    fn invalid_binding_and_clock_precede_policy_lookup() {
        for key in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                tenant_id: -1,
                ..KEY
            },
            Binding { conn_id: 0, ..KEY },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert_eq!(
                Guard::new(key, Some(HOST), POLICY, -1, |_| unreachable!()).unwrap_err(),
                Denial::InvalidBinding
            );
        }
        assert_eq!(
            Guard::new(KEY, Some(HOST), POLICY, -1, |_| unreachable!()).unwrap_err(),
            Denial::InvalidClock
        );
        assert_eq!(
            Guard::new(KEY, None, POLICY, 0, |_| unreachable!()).unwrap_err(),
            Denial::InvalidSni
        );
    }

    #[test]
    fn foreign_events_cannot_set_or_read_a_fence() {
        for foreign in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding { conn_id: 24, ..KEY },
            Binding {
                generation: Generation(0),
                ..KEY
            },
            Binding {
                generation: Generation(4),
                ..KEY
            },
        ] {
            let mut pin = guard();
            assert_eq!(
                pin.check(foreign, HttpHost(OTHER), EMPTY, -1),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                pin.observe(foreign, Downgrade),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(pin.check(KEY, HttpHost(HOST), POLICY, 10), Ok(()));
            assert_eq!(pin.observe(KEY, Terminated), Err(Denial::Terminated));
            assert_eq!(
                pin.observe(foreign, Terminated),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(
                pin.check(foreign, HttpHost(HOST), POLICY, 11),
                Err(Denial::BindingMismatch)
            );
        }
    }

    #[test]
    fn first_terminal_evidence_survives_invalid_clock_and_policy() {
        for (event, reason) in [
            (Terminated, Denial::Terminated),
            (FrontingViolation, Denial::FrontingViolation),
            (Downgrade, Denial::Downgrade),
            (HttpHost(OTHER), Denial::FrontingViolation),
            (SmtpHost(OTHER), Denial::FrontingViolation),
        ] {
            for now in [-1, 9, 11] {
                let mut pin = guard();
                assert_eq!(pin.check(KEY, event, EMPTY, now), Err(reason));
                assert_eq!(pin.observe(KEY, Terminated), Err(reason));
                assert_eq!(pin.check(KEY, Downgrade, EMPTY, -1), Err(reason));
                assert_eq!(pin.check(KEY, HttpHost(HOST), POLICY, 12), Err(reason));
            }
            let mut pin = guard();
            assert_eq!(pin.observe(KEY, event), Err(reason));
            assert_eq!(pin.check(KEY, SmtpHost(HOST), POLICY, 10), Err(reason));
        }
    }

    #[test]
    fn only_valid_admissions_move_the_clock() {
        let mut pin = guard();
        let event = HttpHost(HOST);
        for policy in [
            EMPTY,
            Policy {
                tenant_id: 8,
                ..POLICY
            },
            Policy {
                allowlist: &[HOST, "*.test"],
                ..POLICY
            },
            Policy {
                allowlist: &[HOST; MAX_ALLOWLIST + 1],
                ..POLICY
            },
        ] {
            assert_eq!(
                pin.check(KEY, event, policy, i64::MAX),
                Err(Denial::InvalidPolicy)
            );
        }
        let removed = Policy {
            allowlist: &[OTHER],
            ..POLICY
        };
        assert_eq!(
            pin.check(KEY, event, removed, i64::MAX),
            Err(Denial::NotAllowed)
        );
        let full = Policy {
            allowlist: &[HOST; MAX_ALLOWLIST],
            ..POLICY
        };
        assert_eq!(pin.check(KEY, event, full, 11), Ok(()));
        for now in [-1, 0, 10] {
            assert_eq!(
                pin.check(KEY, event, POLICY, now),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(pin.check(KEY, event, POLICY, 11), Ok(()));
    }

    fn reject_name(name: &str) {
        // Even a permissive host adapter cannot admit these inputs.
        assert_eq!(
            Guard::new(KEY, Some(name), POLICY, 0, |_| true).unwrap_err(),
            Denial::InvalidSni
        );
        let policy = Policy {
            allowlist: &[HOST, name],
            ..POLICY
        };
        assert_eq!(
            Guard::new(KEY, Some(HOST), policy, 0, |_| true).unwrap_err(),
            Denial::InvalidPolicy
        );
        for event in [HttpHost(name), SmtpHost(name)] {
            assert_eq!(guard().observe(KEY, event), Err(Denial::FrontingViolation));
        }
    }

    #[test]
    fn rejects_ip_literals_and_numeric_url_hosts_without_external_parsing() {
        for name in [
            "192.0.2.1",
            "192.1",
            "192.0.513",
            "0300.0.02.01",
            "3221225985",
            "0xC0000201",
            "0xc0.0.2.0X1",
            "192.0.2.0x",
            "a.0xFFFFFFFFF",
            "999.999.999.999",
            "example.123",
            "::1",
            "[2001:db8::1]",
            "2001:db8::1",
            "[::ffff:192.0.2.1]:443",
        ] {
            reject_name(name);
        }
    }

    #[test]
    fn strict_dns_on_sni_allowlist_and_both_authorities() {
        for name in [
            "",
            ".",
            "localhost",
            ".test",
            "a..test",
            "mail.example.test.",
            "-a.test",
            "a-.test",
            "a.-test",
            "a.test-",
            "a_b.test",
            "*.test",
            "a.*.test",
            "a@test",
            "a.test:443",
            "a.test/extra",
            "a%2etest",
            " a.test",
            "a.test ",
            "a\u{3002}test",
            "máil.test",
        ] {
            reject_name(name);
        }
        for ch in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            reject_name(&format!("mail{ch}.example.test"));
        }
    }

    #[test]
    fn dns_limits_are_inclusive_and_parser_veto_is_final() {
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert_eq!(max.len(), MAX_NAME_BYTES);
        let policy = Policy {
            allowlist: &[&max],
            ..POLICY
        };
        let mut pin = Guard::new(KEY, Some(&max), policy, 0, |_| true).unwrap();
        assert_eq!(
            pin.check(KEY, HttpHost(&format!("{max}:65535")), policy, 0),
            Ok(())
        );
        reject_name(&format!("{label}a.test"));
        reject_name(&format!("{max}b"));
        let invalid = Policy {
            allowlist: &[HOST, "xn--a.test"],
            ..POLICY
        };
        let mut pin =
            Guard::new(KEY, Some(HOST), POLICY, 0, |name| !name.starts_with("xn--")).unwrap();
        assert_eq!(
            pin.check(KEY, HttpHost(HOST), invalid, 0),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            Guard::new(KEY, Some(HOST), POLICY, 0, |_| false).unwrap_err(),
            Denial::InvalidPolicy
        );
    }

    #[test]
    fn port_separation_is_strict_and_http_only() {
        for port in [
            "",
            "0",
            "0443",
            "+443",
            " 443",
            "443 ",
            "65536",
            "443:80",
            "443@other.test",
            "443/",
        ] {
            let authority = format!("{HOST}:{port}");
            assert_eq!(
                guard().observe(KEY, HttpHost(&authority)),
                Err(Denial::FrontingViolation)
            );
        }
        assert_eq!(
            guard().observe(KEY, SmtpHost("mail.example.test:25")),
            Err(Denial::FrontingViolation)
        );
    }

    #[test]
    fn diagnostics_are_fixed() {
        let mut pin = guard();
        assert_eq!(format!("{pin:?}"), "Guard([redacted])");
        let denied = pin.check(KEY, HttpHost("192.0.2.1"), POLICY, 10);
        assert_eq!(format!("{denied:?}"), "Err(FrontingViolation)");
        assert_eq!(format!("{pin:#?}"), "Guard([redacted])");
    }
}

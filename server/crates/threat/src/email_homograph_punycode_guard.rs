//! Offline mail-security preflight for one immutable message generation.
//! Serialize checks and trusted lifecycle observations, restoring durable stops
//! before reuse. Only Ok(()) passes. This neither authenticates a sender nor
//! releases a quarantine. No header or protected name survives inspection.
//!
//! Supply complete unfolded fields with duplicates intact. Accept one From
//! and at most one mailbox per other sender field. Lists, comments, encoded
//! display words and other ambiguous syntax require separate handling.
//! The shared lookalike guard checks canonical IDNA, per-label scripts and
//! whole-domain skeletons, including its conservative one-edit veto.
#![forbid(unsafe_code)]

use crate::phish_lookalike_domain_guard as lookalike;
pub use crate::phish_lookalike_domain_guard::{MAX_DOMAIN_BYTES, MAX_PROTECTED_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use std::collections::BTreeSet;

pub const MAX_HEADERS: usize = 128;
pub const MAX_HEADER_BYTES: usize = 64 * 1024;
const MAX_LINE_BYTES: usize = 998;
const MAX_LABEL_BYTES: usize = 63;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub message_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Blocked,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Inclusive limit across all fields, including unrelated headers.
    pub max_headers: usize,
    /// Complete, nonempty tenant inventory of bare DNS names.
    pub protected_domains: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    /// Report known stops even when policy lookup fails.
    pub policy: Option<Policy<'a>>,
}

#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub binding: Binding,
    pub headers: &'a [(&'a str, &'a str)],
}

/// Internal codes only. Never propagate parser diagnostics to the sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Blocked,
    Revoked,
    Quarantined,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    HeaderLimit,
    InvalidHeaders,
    InvalidAddress,
    InvalidDomain,
    MixedScript,
    Confusable,
    Lookalike,
    BudgetExceeded,
    Capacity,
}

pub struct EmailHomographPunycodeGuard {
    binding: Binding,
    ceiling: usize,
    held_floor: usize,
    last_now: Option<i64>,
    terminal: Option<Denial>,
}

impl EmailHomographPunycodeGuard {
    pub fn new(binding: Binding, max_headers: usize) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.message_id <= 0 || binding.generation == Generation(0)
        {
            return Err(Denial::InvalidBinding);
        }
        if !(1..=MAX_HEADERS).contains(&max_headers) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            binding,
            ceiling: max_headers,
            held_floor: max_headers,
            last_now: None,
            terminal: None,
        })
    }

    /// Clockless server evidence. The first permanent stop wins. A fresh
    /// active snapshot can clear quarantine alone.
    pub fn observe(&mut self, live: &Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match live.state {
            State::Active => return Ok(()),
            State::Quarantined => return Err(Denial::Quarantined),
            State::Blocked => Denial::Blocked,
            State::Revoked => Denial::Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply fresh principals from the same admission and trusted UTC seconds.
    pub fn inspect(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Live<'_>,
        message: Message<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, message, now, |tenant| {
            require_direct_user(tenant, user, admin)
        })
    }

    fn check(
        &mut self,
        live: &Live<'_>,
        message: Message<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A misrouted message cannot hide matching evidence or learn a stop.
        let observation = self.observe(live);
        if message.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        observation?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        let tenant = self.binding.tenant_id;
        authorize(tenant)?;
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        let scanner = policy.scanner(tenant, self.ceiling)?;

        // Hold the strictest validated limit across retries, even on a veto.
        self.held_floor = self.held_floor.min(policy.max_headers);
        self.last_now = Some(now);
        if message.headers.len() > self.held_floor {
            return Err(Denial::HeaderLimit);
        }
        for (_, domain) in sender_domains(message.headers)? {
            scanner
                .check(tenant, domain)
                .map_err(|reason| match reason {
                    lookalike::Denial::InvalidScope => Denial::InvalidBinding,
                    lookalike::Denial::InvalidPolicy => Denial::InvalidPolicy,
                    lookalike::Denial::InvalidDomain => Denial::InvalidDomain,
                    lookalike::Denial::MixedScript => Denial::MixedScript,
                    lookalike::Denial::Confusable => Denial::Confusable,
                    lookalike::Denial::Lookalike => Denial::Lookalike,
                    lookalike::Denial::BudgetExceeded => Denial::BudgetExceeded,
                    lookalike::Denial::Capacity => Denial::Capacity,
                })?;
        }
        Ok(())
    }
}

impl Policy<'_> {
    fn scanner(
        self,
        tenant: i64,
        ceiling: usize,
    ) -> Result<lookalike::PhishLookalikeDomainGuard, Denial> {
        if self.tenant_id != tenant
            || !(1..=ceiling).contains(&self.max_headers)
            || !(1..=MAX_PROTECTED_DOMAINS).contains(&self.protected_domains.len())
            || self.protected_domains.iter().any(|s| !bounded_domain(s))
        {
            return Err(Denial::InvalidPolicy);
        }
        lookalike::PhishLookalikeDomainGuard::new(
            tenant,
            lookalike::TenantPolicy {
                tenant_id: tenant,
                protected_domains: self.protected_domains,
                max_edit_distance: 1,
                max_comparison_cells: lookalike::MAX_COMPARISON_CELLS,
            },
        )
        .map_err(|reason| match reason {
            lookalike::Denial::Capacity => Denial::Capacity,
            _ => Denial::InvalidPolicy,
        })
    }
}

// Apply byte limits to the original spelling too. The shared guard repeats
// them on the ASCII wire form and uses the url::Host::parse special-host
// parser via reqwest::Url, rejecting legacy numeric hosts as well as IPs.
fn bounded_domain(domain: &str) -> bool {
    domain.len() <= MAX_DOMAIN_BYTES
        && !domain.chars().any(forbidden)
        && domain.split('.').all(|label| {
            // The shared decoder checks positions three and four in Unicode
            // scalars for IDNs. Only ASCII labels can use byte offsets here.
            (1..=MAX_LABEL_BYTES).contains(&label.len())
                && (!label.is_ascii()
                    || label.get(2..4) != Some("--")
                    || label
                        .get(..4)
                        .is_some_and(|s| s.eq_ignore_ascii_case("xn--")))
        })
}

const SENDER_FIELDS: &[&str] = &[
    "From",
    "Sender",
    "Reply-To",
    "Return-Path",
    "Resent-From",
    "Resent-Sender",
    "Resent-Reply-To",
];

fn sender_domains<'a>(headers: &[(&'a str, &'a str)]) -> Result<Vec<(&'a str, &'a str)>, Denial> {
    let mut senders = Vec::new();
    senders
        .try_reserve(SENDER_FIELDS.len())
        .map_err(|_| Denial::Capacity)?;
    let mut remaining = MAX_HEADER_BYTES;
    let mut from = false;
    for &(name, value) in headers {
        // Charge ": " and the framing CRLF even for unrelated fields.
        let line = name
            .len()
            .checked_add(2)
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_LINE_BYTES)
            .ok_or(Denial::HeaderLimit)?;
        remaining = remaining
            .checked_sub(line)
            .and_then(|n| n.checked_sub(2))
            .ok_or(Denial::HeaderLimit)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || value.chars().any(forbidden)
        {
            return Err(Denial::InvalidHeaders);
        }
        if !SENDER_FIELDS
            .iter()
            .any(|field| name.eq_ignore_ascii_case(field))
        {
            continue;
        }
        if senders
            .iter()
            .any(|&(prior, _)| name.eq_ignore_ascii_case(prior))
        {
            return Err(Denial::InvalidHeaders);
        }
        from |= name.eq_ignore_ascii_case("From");
        let value = value.trim_matches([' ', '\t']);
        let address = if name.eq_ignore_ascii_case("Return-Path") {
            value
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .ok_or(Denial::InvalidAddress)?
        } else {
            mailbox(value)?
        };
        senders.push((name, domain_part(address)?));
    }
    if !from {
        return Err(Denial::InvalidHeaders);
    }
    Ok(senders)
}

fn mailbox(value: &str) -> Result<&str, Denial> {
    let Some((display, tail)) = value.split_once('<') else {
        return Ok(value);
    };
    let display = display.trim_matches([' ', '\t']);
    let phrase = display.strip_prefix('"').and_then(|s| s.strip_suffix('"'));
    if display.contains("=?")
        || phrase.unwrap_or(display).contains(['@', '>', '\\', '"'])
        || (phrase.is_none() && display.contains([',', ':', ';', '(', ')', '[', ']']))
    {
        return Err(Denial::InvalidAddress);
    }
    tail.strip_suffix('>').ok_or(Denial::InvalidAddress)
}

fn domain_part(address: &str) -> Result<&str, Denial> {
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom.bytes().all(|b| {
                    matches!(b.to_ascii_lowercase(), b'a'..=b'z' | b'0'..=b'9')
                        || b"!#$%&'*+-/=?^_\x60{|}~".contains(&b)
                })
        })
    {
        return Err(Denial::InvalidAddress);
    }
    if !bounded_domain(domain) {
        return Err(Denial::InvalidDomain);
    }
    Ok(domain)
}

fn forbidden(c: char) -> bool {
    (c.is_control() && c != '\t')
        || (c.is_whitespace() && !matches!(c, ' ' | '\t'))
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}'
            | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

// Security column of admin-identity's private PERM_CLASSES. The parity test
// checks the entire projection, including permissions shared across classes.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

fn require_direct_user(
    tenant: i64,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
) -> Result<(), Denial> {
    if user.domain_id() != Some(tenant)
        || user.user() != admin.actor()
        || user.generation() == Generation(0)
        || user.generation() != admin.generation()
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
    {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        |wanted| admin.global_any(wanted),
    )
}

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Denial> {
    let expected = "security";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        || ((roles > 1 || admin_scope.is_none()) && !global_any(&["mail.security"]))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        message_id: 8,
        generation: Generation(1),
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_headers: 4,
        protected_domains: &["apple.test", "office.test", "bücher.example"],
    };
    const LIVE: Live<'static> = Live {
        binding: KEY,
        state: State::Active,
        policy: Some(POLICY),
    };
    const FROM: (&str, &str) = ("From", "A.B+TAG@apple.test");
    const MESSAGE: Message<'static> = Message {
        binding: KEY,
        headers: &[FROM],
    };

    fn guard() -> EmailHomographPunycodeGuard {
        EmailHomographPunycodeGuard::new(KEY, POLICY.max_headers).unwrap()
    }

    fn scan(headers: &[(&str, &str)]) -> Result<(), Denial> {
        guard().check(&LIVE, Message { headers, ..MESSAGE }, 0, |_| Ok(()))
    }

    fn check_domain(domain: &str) -> Result<(), Denial> {
        scan(&[("From", &format!("Author <A@{domain}>"))])
    }

    #[test]
    fn canonical_idns_and_single_script_labels_pass() {
        for name in [
            "APPLE.TEST",
            "BÜCHER.example",
            "XN--BCHER-KVA.example",
            "é--x.example",
            "例子.test",
            "xn--fsqu00a.test",
            "пример.test",
            "παράδειγμα.test",
        ] {
            assert_eq!(check_domain(name), Ok(()));
        }
        assert_eq!(
            scan(&[
                ("fRoM", "\t\"Name, A\"\t<A.B+TAG@apple.test> "),
                ("Sender", "a@other.example"),
                ("Reply-To", "b@other.example"),
                ("Subject", "one\ttwo"),
            ]),
            Ok(())
        );
    }

    #[test]
    fn unicode_and_punycode_cannot_bypass_script_or_skeleton_checks() {
        for name in [
            "аpple.test",
            "xn--pple-43d.test",
            "mail.XN--PPLE-43D.test",
            "pαypal.test",
            "ρа.test",
            "shop.exαmple",
        ] {
            assert_eq!(check_domain(name), Err(Denial::MixedScript));
        }
        for name in [
            "аррӏе.test",
            "xn--80ak6aa92e.test",
            "0ff1ce.test",
            "àpplé.test",
        ] {
            assert_eq!(check_domain(name), Err(Denial::Confusable));
        }
        assert_eq!(check_domain("aple.test"), Err(Denial::Lookalike));
        for field in SENDER_FIELDS {
            let bad = (*field, "<a@xn--pple-43d.test>");
            let mut headers = vec![bad];
            if *field != "From" {
                headers.insert(0, FROM);
            }
            assert_eq!(scan(&headers), Err(Denial::MixedScript));
        }
    }

    #[test]
    fn invalid_alabels_addresses_and_numeric_hosts_fail_closed() {
        for name in [
            "",
            "localhost",
            ".test",
            "mail..test",
            "mail.test.",
            "mail-.test",
            "ab--cd.test",
            "xn--.test",
            "xn--a.test",
            "XN--abc-.test",
            "xn---abc.test",
            "xn--999999999999999999.test",
            "xn--bücher.test",
            "ａｐｐｌｅ.test",
            "mail%2etest.example",
            "mail.test:443",
            "mail.test/path",
            "[::1]",
            "::1",
            "192.0.2.1",
            "192.1",
            "0300.0.2.1",
            "0xc0.0x02.1",
            "3221225985",
            "0xc0000201",
            "999.999.999.999",
        ] {
            assert_eq!(check_domain(name), Err(Denial::InvalidDomain));
        }
        for value in [
            "",
            "@apple.test",
            ".a@apple.test",
            "a..b@apple.test",
            "a@",
            "a@b@c.test",
            "a@apple.test, b@other.test",
            "a@apple.test <b@other.test>",
            "<a@apple.test> tail",
            "=?utf-8?Q?A?= <a@apple.test>",
            "a\tb@apple.test",
            "a@a\tb.test",
        ] {
            assert!(scan(&[("From", value)]).is_err());
        }
        assert_eq!(scan(&[]), Err(Denial::InvalidHeaders));
        assert_eq!(scan(&[("Sender", FROM.1)]), Err(Denial::InvalidHeaders));
        assert_eq!(scan(&[FROM, ("FROM", FROM.1)]), Err(Denial::InvalidHeaders));
        assert_eq!(
            scan(&[FROM, ("Sender ", FROM.1)]),
            Err(Denial::InvalidHeaders)
        );
    }

    #[test]
    fn byte_bounds_hold_before_and_after_idna() {
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
        assert_eq!(check_domain(&longest), Ok(()));
        for name in [
            format!("{longest}a"),
            format!("{label}a.test"),
            format!("{}.test", "ü".repeat(32)),
            format!("{}ü.test", "a".repeat(60)),
            format!("{label}.{label}.{label}.{}test", "ü.".repeat(12)),
        ] {
            assert_eq!(check_domain(&name), Err(Denial::InvalidDomain));
        }
        let long = "a".repeat(995);
        assert_eq!(scan(&[FROM, ("X", &long)]), Ok(()));
        assert_eq!(
            scan(&[FROM, ("X", &format!("{long}a"))]),
            Err(Denial::HeaderLimit)
        );
        let mut headers = vec![("X", long.as_str()); 66];
        headers.push(FROM);
        assert_eq!(scan_at_ceiling(&headers), Err(Denial::HeaderLimit));
    }

    fn scan_at_ceiling(headers: &[(&str, &str)]) -> Result<(), Denial> {
        let live = Live {
            policy: Some(Policy {
                max_headers: MAX_HEADERS,
                ..POLICY
            }),
            ..LIVE
        };
        let mut guard = EmailHomographPunycodeGuard::new(KEY, MAX_HEADERS).unwrap();
        guard.check(&live, Message { headers, ..MESSAGE }, 1, |_| Ok(()))
    }

    #[test]
    fn count_every_field_and_never_scan_a_truncated_prefix() {
        let mut headers = vec![("X", "ok"); MAX_HEADERS - 1];
        headers.push(FROM);
        assert_eq!(scan_at_ceiling(&headers), Ok(()));
        headers.push(("Sender", "a@аpple.test"));
        assert_eq!(scan_at_ceiling(&headers), Err(Denial::HeaderLimit));
        headers.remove(0);
        assert_eq!(scan_at_ceiling(&headers), Err(Denial::MixedScript));
    }

    #[test]
    fn invisible_input_is_rejected_before_mapping_or_trimming() {
        for c in [
            '\0',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("ap{c}ple.test");
            assert_eq!(check_domain(&name), Err(Denial::InvalidHeaders));
            assert_eq!(
                scan(&[FROM, ("Subject", &name)]),
                Err(Denial::InvalidHeaders)
            );
            let policy = Policy {
                protected_domains: &[&name],
                ..POLICY
            };
            assert_eq!(policy.scanner(7, 4).err(), Some(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn binding_hides_stops_and_quarantine_is_reversible() {
        let mut guard = guard();
        let blocked = Live {
            state: State::Blocked,
            policy: None,
            ..LIVE
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                message_id: 9,
                ..KEY
            },
            Binding {
                generation: Generation(2),
                ..KEY
            },
        ] {
            assert_eq!(
                guard.observe(&Live { binding, ..blocked }),
                Err(Denial::InvalidBinding)
            );
        }
        let quarantine = Live {
            state: State::Quarantined,
            policy: None,
            ..LIVE
        };
        assert_eq!(guard.observe(&quarantine), Err(Denial::Quarantined));
        assert_eq!(
            guard.check(&quarantine, MESSAGE, -1, |_| unreachable!()),
            Err(Denial::Quarantined)
        );
        assert_eq!(guard.check(&LIVE, MESSAGE, 0, |_| Ok(())), Ok(()));
        let other = Binding {
            tenant_id: 8,
            ..KEY
        };
        let wrong = Message {
            binding: other,
            ..MESSAGE
        };
        assert_eq!(
            guard.check(&blocked, wrong, -1, |_| unreachable!()),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.observe(&Live {
                binding: other,
                ..LIVE
            }),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(guard.observe(&quarantine), Err(Denial::Blocked));
        assert_eq!(
            guard.check(&LIVE, MESSAGE, 0, |_| unreachable!()),
            Err(Denial::Blocked)
        );
    }

    #[test]
    fn matching_terminal_evidence_precedes_clock_grants_and_policy() {
        for (state, reason) in [
            (State::Blocked, Denial::Blocked),
            (State::Revoked, Denial::Revoked),
        ] {
            let live = Live {
                state,
                policy: None,
                ..LIVE
            };
            let mut guard = guard();
            assert_eq!(
                guard.check(&live, MESSAGE, i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.observe(&LIVE), Err(reason));
            assert_eq!(
                guard.check(&LIVE, MESSAGE, -1, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(guard.last_now, None);
        }
    }

    #[test]
    fn invalid_inputs_never_poison_the_clock_or_limit() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                message_id: -1,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert_eq!(
                EmailHomographPunycodeGuard::new(binding, 1).err(),
                Some(Denial::InvalidBinding)
            );
        }
        for limit in [0, MAX_HEADERS + 1, usize::MAX] {
            assert_eq!(
                EmailHomographPunycodeGuard::new(KEY, limit).err(),
                Some(Denial::InvalidPolicy)
            );
        }
        let mut guard = guard();
        assert_eq!(guard.check(&LIVE, MESSAGE, 1, |_| Ok(())), Ok(()));
        let tight = Policy {
            max_headers: 1,
            ..POLICY
        };
        let live = Live {
            policy: Some(tight),
            ..LIVE
        };
        for now in [-1, 0, i64::MAX] {
            assert_eq!(
                guard.check(&live, MESSAGE, now, |_| unreachable!()),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.check(&live, MESSAGE, 50, |_| Err(Denial::Forbidden)),
            Err(Denial::Forbidden)
        );
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..tight
            }),
            Some(Policy {
                max_headers: 0,
                ..tight
            }),
            Some(Policy {
                max_headers: 5,
                ..tight
            }),
            Some(Policy {
                max_headers: usize::MAX,
                ..tight
            }),
            Some(Policy {
                protected_domains: &[],
                ..tight
            }),
            Some(Policy {
                protected_domains: &["a.test"; MAX_PROTECTED_DOMAINS + 1],
                ..tight
            }),
            Some(Policy {
                protected_domains: &["apple.test", "xn--a.test"],
                ..tight
            }),
        ] {
            assert_eq!(
                guard.check(&Live { policy, ..LIVE }, MESSAGE, 50, |_| Ok(())),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, Some(1));
        assert_eq!(guard.held_floor, 4);
        let message = Message {
            headers: &[FROM, ("Subject", "ok")],
            ..MESSAGE
        };
        assert_eq!(guard.check(&LIVE, message, 2, |_| Ok(())), Ok(()));
        assert_eq!(
            guard.check(&live, message, 3, |_| Ok(())),
            Err(Denial::HeaderLimit)
        );
        assert_eq!(
            guard.check(&LIVE, message, 3, |_| Ok(())),
            Err(Denial::HeaderLimit)
        );
    }

    #[test]
    fn exact_security_class_matches_the_canonical_catalog() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let security: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(security, SECURITY_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn require_enforced_sod_and_unconfined_grant() {
        let classes = BTreeSet::from(["security".to_owned()]);
        let permissions = BTreeSet::from(["mail.security".to_owned(), "users.read".to_owned()]);
        let check = |scope,
                     roles,
                     unconfined,
                     classes: Option<&BTreeSet<String>>,
                     perms: &BTreeSet<String>,
                     global| {
            require_security(7, scope, roles, unconfined, classes, perms, |wanted| {
                assert_eq!(wanted, ["mail.security"]);
                global
            })
        };
        assert_eq!(
            check(Some(7), 1, true, Some(&classes), &permissions, false),
            Ok(())
        );
        assert_eq!(
            check(None, 2, true, Some(&classes), &permissions, true),
            Ok(())
        );
        for (scope, roles, unconfined) in [
            (Some(8), 1, true),
            (Some(7), 0, true),
            (Some(7), 1, false),
            (None, 1, true),
            (Some(7), 2, true),
        ] {
            assert_eq!(
                check(
                    scope,
                    roles,
                    unconfined,
                    Some(&classes),
                    &permissions,
                    false
                ),
                Err(Denial::Forbidden)
            );
        }
        for invalid in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["system".to_owned()])),
            Some(BTreeSet::from(["security".to_owned(), "audit".to_owned()])),
        ] {
            assert_eq!(
                check(Some(7), 1, true, invalid.as_ref(), &permissions, true),
                Err(Denial::Forbidden)
            );
        }
        for extra in ["users.impersonate", "mail.security.extra", "system.config"] {
            let perms = BTreeSet::from(["mail.security".to_owned(), extra.to_owned()]);
            assert_eq!(
                check(Some(7), 1, true, Some(&classes), &perms, true),
                Err(Denial::Forbidden)
            );
        }
    }

    #[test]
    fn refusals_disclose_no_sender_or_domain() {
        let result = scan(&[("From", "Private <secret@xn--pple-43d.test>")]);
        assert_eq!(format!("{result:?}"), "Err(MixedScript)");
    }
}

//! Serialize access and lifecycle notifications through one guard per guest
//! generation. Fan out committed domain blocks to every affected generation
//! immediately, even without a request. Restore fences before serving after
//! state loss. Reducers own durable revocation and resource authorization.
#![forbid(unsafe_code)]

use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_DOMAIN_RULES: usize = super::guest_invite_expiry_guard::MAX_DOMAINS_PER_LIST;
const MAX_UTC_SECS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub guest_id: ActorId,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    DomainBlocked,
    LegalHold,
    Immutable,
    Locked,
}

/// Fresh directory facts independent of request fields. A lifecycle event
/// needs only the binding, state and revocation flag.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    /// Includes disablement, wipe, clone and replay evidence.
    pub revoked: bool,
    /// Verified external address, never the host login name.
    pub guest_email: &'a str,
    /// Supply None for missing, stale or incomplete policy.
    pub policy: Option<&'a Policy>,
}

/// Internal reasons only. Expose a uniform refusal at the public boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    DomainBlocked,
    Revoked,
    LegalHold,
    Immutable,
    Locked,
}

use Denial::{Forbidden, InvalidPolicy};
type Pin = CtOutput<Sha256>;

fn nonzero(value: Pin) -> Result<Pin, Denial> {
    if value == Pin::new(Default::default()) {
        return Err(Forbidden);
    }
    Ok(value)
}

fn domain_pin(host: &str) -> Result<Pin, Denial> {
    nonzero(Pin::new(Sha256::digest(host.as_bytes())))
}

fn domain(raw: &str) -> Option<String> {
    // Check original ASCII labels before IDNA or percent decoding. Reserved
    // hyphens in positions 3 and 4 include every spelling of the xn-- prefix.
    if raw.len() > 253
        || !raw.contains('.')
        || raw.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || label.get(2..4) == Some("--")
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return None;
    }
    match url::Host::parse(raw).ok()? {
        url::Host::Domain(host) if host.eq_ignore_ascii_case(raw) => Some(host),
        _ => None,
    }
}

fn mailbox(email: &str) -> Result<(Pin, String), Denial> {
    if email.len() > 254 {
        return Err(Forbidden);
    }
    let (local, host) = email.split_once('@').ok_or(Forbidden)?;
    if local.len() > 64
        || local.split('.').any(|atom| {
            atom.is_empty()
                || !atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
    {
        return Err(Forbidden);
    }
    let host = domain(host).ok_or(Forbidden)?;
    let mut hash = Sha256::new();
    for byte in local.bytes() {
        hash.update([byte.to_ascii_lowercase()]);
    }
    hash.update(b"@");
    hash.update(host.as_bytes());
    Ok((nonzero(Pin::new(hash.finalize()))?, host))
}

/// Immutable tenant snapshot. Allow entries are exact and an empty list grants
/// nothing. Blocks include all descendants. Neither list accepts wildcards.
pub struct Policy {
    tenant_id: i64,
    allowed: Vec<Pin>,
    blocked: Vec<Pin>,
}

impl Policy {
    /// Count both lists, including duplicates, before allocating or parsing.
    pub fn new(
        tenant_id: i64,
        max_rules: usize,
        allowed_domains: &[&str],
        blocked_domains: &[&str],
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_DOMAIN_RULES).contains(&max_rules)
            || allowed_domains
                .len()
                .checked_add(blocked_domains.len())
                .ok_or(InvalidPolicy)?
                > max_rules
        {
            return Err(InvalidPolicy);
        }
        let compile = |entries: &[&str]| -> Result<Vec<Pin>, Denial> {
            let mut rules = Vec::new();
            rules
                .try_reserve(entries.len())
                .map_err(|_| InvalidPolicy)?;
            for entry in entries {
                let host = domain(entry).ok_or(InvalidPolicy)?;
                rules.push(domain_pin(&host).map_err(|_| InvalidPolicy)?);
            }
            Ok(rules)
        };
        Ok(Self {
            tenant_id,
            allowed: compile(allowed_domains)?,
            blocked: compile(blocked_domains)?,
        })
    }

    fn check(&self, host: &str) -> Result<(), Denial> {
        let exact = domain_pin(host)?;
        if self.blocked.contains(&exact) {
            return Err(Denial::DomainBlocked);
        }
        let mut suffix = host;
        while let Some((_, parent)) = suffix.split_once('.') {
            if self.blocked.contains(&domain_pin(parent)?) {
                return Err(Denial::DomainBlocked);
            }
            suffix = parent;
        }
        self.allowed.contains(&exact).then_some(()).ok_or(Forbidden)
    }
}

#[derive(Clone, Copy)]
struct Actor {
    id: ActorId,
    generation: Generation,
    domain: Option<i64>,
    direct_guest: bool,
}

impl From<&UserPrincipal> for Actor {
    fn from(user: &UserPrincipal) -> Self {
        Self {
            id: user.user(),
            generation: user.generation(),
            domain: user.domain_id(),
            direct_guest: user.is_guest()
                && user.impersonator().is_none()
                && user.agent_grant_id().is_none(),
        }
    }
}

impl Actor {
    fn require_direct_user(self, binding: Binding) -> Result<(), Denial> {
        if !self.direct_guest
            || self.domain != Some(binding.tenant_id)
            || self.id != binding.guest_id
            || self.generation != binding.generation
        {
            return Err(Forbidden);
        }
        Ok(())
    }
}

pub struct GuestDomainBlockFenceGuard {
    binding: Binding,
    mailbox: Pin,
    terminal: Option<Denial>,
    last_now: i64,
}

impl GuestDomainBlockFenceGuard {
    /// Pin the verified external address at issuance. A change of address
    /// requires a new generation.
    pub fn new(binding: Binding, guest_email: &str) -> Result<Self, Denial> {
        if binding.tenant_id <= 0
            || binding.generation == Generation(0)
            || i64::try_from(binding.generation.0).is_err()
        {
            return Err(Forbidden);
        }
        Ok(Self {
            binding,
            mailbox: mailbox(guest_email)?.0,
            terminal: None,
            last_now: 0,
        })
    }

    /// Apply committed lifecycle evidence without a principal, policy or
    /// clock. Recording a terminal event returns its denial.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Forbidden);
        }
        let incoming = match live.state {
            State::LegalHold => Some(Denial::LegalHold),
            State::Immutable => Some(Denial::Immutable),
            State::Locked => Some(Denial::Locked),
            State::DomainBlocked => Some(Denial::DomainBlocked),
            _ if live.revoked => Some(Denial::Revoked),
            State::Active | State::Quarantined => None,
        };
        if incoming.is_some() && matches!(self.terminal, None | Some(Denial::Revoked)) {
            self.terminal = incoming;
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if matches!(live.state, State::Quarantined) {
            return Err(Forbidden);
        }
        Ok(())
    }

    /// Check one use with trusted UTC Unix seconds and fresh server evidence.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.evaluate(live, now, || user.into())
    }

    fn evaluate(
        &mut self,
        live: Live<'_>,
        now: i64,
        actor: impl FnOnce() -> Actor,
    ) -> Result<(), Denial> {
        self.observe(live)?;
        if !(self.last_now..=MAX_UTC_SECS).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        actor().require_direct_user(self.binding)?;
        let policy = live
            .policy
            .filter(|p| p.tenant_id == self.binding.tenant_id)
            .ok_or(InvalidPolicy)?;
        let (address, host) = mailbox(live.guest_email)?;
        if address != self.mailbox {
            return Err(Forbidden);
        }
        let result = policy.check(&host);
        if result == Err(Denial::DomainBlocked) {
            self.terminal = Some(Denial::DomainBlocked);
        }
        result?;
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::{DomainBlocked, InvalidTime, Revoked};
    use GuestDomainBlockFenceGuard as Guard;

    const EMAIL: &str = "Guest.Tag+1@evil.example.com";

    fn binding() -> Binding {
        Binding {
            tenant_id: 7,
            guest_id: ActorId::new(11).unwrap(),
            generation: Generation(2),
        }
    }

    fn actor() -> Actor {
        Actor {
            id: binding().guest_id,
            generation: binding().generation,
            domain: Some(7),
            direct_guest: true,
        }
    }

    fn guard() -> Guard {
        Guard::new(binding(), EMAIL).unwrap()
    }

    fn allow() -> Policy {
        Policy::new(7, 1, &["EVIL.example.com"], &[]).unwrap()
    }

    fn live(policy: &Policy) -> Live<'_> {
        Live {
            binding: binding(),
            guest_email: EMAIL,
            state: State::Active,
            revoked: false,
            policy: Some(policy),
        }
    }

    fn event(state: State) -> Live<'static> {
        Live {
            binding: binding(),
            guest_email: "",
            state,
            revoked: true,
            policy: None,
        }
    }

    #[test]
    fn blocks_win_at_any_depth_but_only_across_a_label_boundary() {
        for (host, expected) in [
            ("example.com", Err(DomainBlocked)),
            ("evil.example.com", Err(DomainBlocked)),
            ("a.b.EVIL.example.com", Err(DomainBlocked)),
            ("myexample.com", Ok(())),
            ("not-example.com", Ok(())),
            ("example.com.other", Ok(())),
        ] {
            let email = format!("guest@{host}");
            let policy = Policy::new(7, 2, &[host], &["EXAMPLE.Com"]).unwrap();
            let current = Live {
                guest_email: &email,
                ..live(&policy)
            };
            let mut fence = Guard::new(binding(), &email).unwrap();
            assert_eq!(fence.evaluate(current, 0, actor), expected);
        }
    }

    #[test]
    fn allow_is_exact_and_removing_a_block_cannot_reopen_a_generation() {
        let mut fence = guard();
        let allowed = allow();
        for entries in [&[][..], &["example.com"][..]] {
            let policy = Policy::new(7, 1, entries, &[]).unwrap();
            assert_eq!(fence.evaluate(live(&policy), 1, actor), Err(Forbidden));
        }
        assert_eq!(fence.evaluate(live(&allowed), 2, actor), Ok(()));
        let blocked = Policy::new(7, 1, &[], &["example.com"]).unwrap();
        assert_eq!(fence.evaluate(live(&blocked), 3, actor), Err(DomainBlocked));
        assert_eq!(fence.evaluate(live(&allowed), 4, actor), Err(DomainBlocked));
    }

    #[test]
    fn terminal_evidence_precedes_clock_actor_address_and_policy() {
        for (state, reason) in [
            (State::Active, Revoked),
            (State::Quarantined, Revoked),
            (State::DomainBlocked, DomainBlocked),
            (State::LegalHold, Denial::LegalHold),
            (State::Immutable, Denial::Immutable),
            (State::Locked, Denial::Locked),
        ] {
            let mut fence = guard();
            assert_eq!(
                fence.evaluate(event(state), -1, || unreachable!()),
                Err(reason)
            );
            assert_eq!(fence.evaluate(live(&allow()), 1, actor), Err(reason));
            let quarantine = Live {
                revoked: false,
                ..event(State::Quarantined)
            };
            assert_eq!(fence.observe(quarantine), Err(reason));
            assert_eq!(fence.last_now, 0);
        }
    }

    #[test]
    fn foreign_events_cannot_read_or_set_fences_and_block_upgrades_revoke() {
        for foreign in [
            Binding {
                tenant_id: 8,
                ..binding()
            },
            Binding {
                guest_id: ActorId::new(12).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(3),
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
        ] {
            let mut fence = guard();
            let wrong = Live {
                binding: foreign,
                ..event(State::DomainBlocked)
            };
            assert_eq!(fence.observe(wrong), Err(Forbidden));
            assert_eq!(fence.evaluate(live(&allow()), 1, actor), Ok(()));
            assert_eq!(fence.observe(event(State::Active)), Err(Revoked));
            assert_eq!(fence.observe(wrong), Err(Forbidden));
            assert_eq!(fence.observe(live(&allow())), Err(Revoked));
            let block = Live {
                revoked: false,
                ..event(State::DomainBlocked)
            };
            assert_eq!(fence.observe(block), Err(DomainBlocked));
            assert_eq!(fence.observe(event(State::Active)), Err(DomainBlocked));
        }
    }

    #[test]
    fn invalid_binding_and_indirect_or_foreign_guests_fail_closed() {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..binding()
            },
            Binding {
                tenant_id: -1,
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                generation: Generation(u64::MAX),
                ..binding()
            },
        ] {
            assert!(matches!(Guard::new(invalid, EMAIL), Err(Forbidden)));
        }
        let mut fence = guard();
        let blocked = Policy::new(7, 1, &[], &["example.com"]).unwrap();
        for wrong in [
            Actor {
                id: ActorId::new(12).unwrap(),
                ..actor()
            },
            Actor {
                domain: None,
                ..actor()
            },
            Actor {
                domain: Some(8),
                ..actor()
            },
            Actor {
                direct_guest: false,
                ..actor()
            },
            Actor {
                generation: Generation(0),
                ..actor()
            },
            Actor {
                generation: Generation(3),
                ..actor()
            },
        ] {
            assert_eq!(fence.evaluate(live(&blocked), 10, || wrong), Err(Forbidden));
        }
        assert_eq!(fence.evaluate(live(&allow()), 0, actor), Ok(()));
    }

    #[test]
    fn only_the_canonical_verified_mailbox_can_use_the_generation() {
        assert!(matches!(
            nonzero(Pin::new(Default::default())),
            Err(Forbidden)
        ));
        let policy = Policy::new(7, 2, &["evil.example.com", "other.example"], &[]).unwrap();
        let mut fence = guard();
        for guest_email in ["other@evil.example.com", "Guest.Tag+1@other.example"] {
            let changed = Live {
                guest_email,
                ..live(&policy)
            };
            assert_eq!(fence.evaluate(changed, 9, actor), Err(Forbidden));
        }
        let same = Live {
            guest_email: "guest.tag+1@Evil.Example.COM",
            ..live(&policy)
        };
        assert_eq!(fence.evaluate(same, 1, actor), Ok(()));
    }

    #[test]
    fn checks_dns_and_mailbox_byte_limits_independently() {
        let label = "a".repeat(63);
        let host = format!("{label}.{label}.{label}.{}", "b".repeat(60));
        let email = format!("a@{host}");
        assert_eq!(email.len(), 254);
        assert!(Guard::new(binding(), &email).is_ok());
        assert!(Guard::new(binding(), &format!("b{email}")).is_err());
        let longest = format!("{host}c");
        assert!(Policy::new(7, 1, &[&longest], &[]).is_ok());
        assert!(matches!(
            Policy::new(7, 1, &[&format!("{longest}d")], &[]),
            Err(InvalidPolicy)
        ));
    }

    #[test]
    fn quarantine_invalid_policy_and_invalid_time_do_not_poison_the_clock() {
        let mut fence = guard();
        let policy = allow();
        let current = live(&policy);
        assert_eq!(fence.evaluate(current, 10, actor), Ok(()));
        for bad in [-1, 9, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(
                fence.evaluate(current, bad, || unreachable!()),
                Err(InvalidTime)
            );
        }
        let quarantine = Live {
            state: State::Quarantined,
            ..current
        };
        assert_eq!(fence.evaluate(quarantine, 100, actor), Err(Forbidden));
        let foreign = Policy::new(8, 1, &[], &["example.com"]).unwrap();
        for policy in [None, Some(&foreign)] {
            assert_eq!(
                fence.evaluate(Live { policy, ..current }, 100, actor),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(fence.last_now, 10);
        assert_eq!(fence.evaluate(current, 10, actor), Ok(()));
        assert_eq!(fence.evaluate(current, MAX_UTC_SECS, actor), Ok(()));
    }

    #[test]
    fn policy_counts_every_rule_and_rejects_invalid_limits() {
        for limit in [0, MAX_DOMAIN_RULES + 1, usize::MAX] {
            assert!(matches!(
                Policy::new(7, limit, &[], &[]),
                Err(InvalidPolicy)
            ));
        }
        assert!(matches!(Policy::new(0, 1, &[], &[]), Err(InvalidPolicy)));
        let entries = ["example.com"; MAX_DOMAIN_RULES];
        assert!(Policy::new(7, MAX_DOMAIN_RULES, &entries, &[]).is_ok());
        assert!(matches!(
            Policy::new(7, MAX_DOMAIN_RULES, &entries, &["example.com"]),
            Err(InvalidPolicy)
        ));
        assert!(matches!(
            Policy::new(7, 1, &[], &["a.test", "a.test"]),
            Err(InvalidPolicy)
        ));
    }

    fn reject_host(host: &str) {
        assert!(matches!(
            Guard::new(binding(), &format!("a@{host}")),
            Err(Forbidden)
        ));
        assert!(matches!(
            Policy::new(7, 2, &["evil.example.com", host], &[]),
            Err(InvalidPolicy)
        ));
        assert!(matches!(
            Policy::new(7, 2, &["evil.example.com"], &[host]),
            Err(InvalidPolicy)
        ));
    }

    #[test]
    fn rejects_wildcards_idna_escapes_addresses_and_non_dns_input() {
        for host in [
            "",
            "com",
            "*",
            "*.example.com",
            "a*.example.com",
            ".example.com",
            "example.com.",
            "bad..example",
            "-a.test",
            "a-.test",
            "_a.test",
            "xN--bcher-kva.example",
            "a.XN--pple-43d.test",
            "bücher.example",
            "a%2etest.example",
            "a.example:443",
            "a.example/path",
            "192.0.2.1",
            "192.1",
            "0300.0.2.1",
            "0xc0.0.2.1",
            "[::1]",
        ] {
            reject_host(host);
        }
        reject_host(&format!("{}.test", "a".repeat(64)));
        let label = "a".repeat(63);
        reject_host(&[label.as_str(); 4].join("."));
        for email in [
            "a",
            "@a.test",
            "a@@a.test",
            ".a@a.test",
            "a.@a.test",
            "a..b@a.test",
            "a b@a.test",
        ] {
            assert!(matches!(Guard::new(binding(), email), Err(Forbidden)));
        }
        assert!(Guard::new(binding(), &format!("{}@a.test", "x".repeat(65))).is_err());
    }

    #[test]
    fn rejects_controls_and_invisibles_before_normalization() {
        for ch in [
            '\0',
            '\t',
            '\n',
            '\u{c}',
            '\r',
            '\u{7f}',
            '\u{85}',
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
        ] {
            reject_host(&format!("a{ch}b.test"));
            assert!(Guard::new(binding(), &format!("a{ch}b@a.test")).is_err());
        }
    }
}

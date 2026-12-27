//! Offline preflight for one transport rule generation. Serialize checks and
//! restore authoritative lifecycle evidence before reuse. A denial stops
//! ordinary delivery. Success leaves all other authentication checks in force.
//!
//! Supply one resolved author, its decoded display name and the actual SMTP
//! reverse path. Reject ambiguous headers upstream. Never derive the envelope,
//! DMARC verdict or live policy from sender-controlled fields.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy};
use crate::sender_spoof_guard::{self as spoof, Finding, Receipt, MAX_DISPLAY_BYTES};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashSet};

pub const MAX_PROTECTED_DOMAINS: usize = spoof::MAX_INTERNAL_DOMAINS;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

// System column of admin-identity's private roles::PERM_CLASSES, including
// shared reads. The catalog parity test below checks this projection.
const SYSTEM_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.create",
    "users.delete",
    "domains.read",
    "domains.write",
    "queue.read",
    "queue.write",
    "backup.read",
    "backup.write",
    "system.config",
    "system.upgrade",
    "mail.pipeline",
    "mail.offline_policy",
    "reports.read",
    "exchange.assessment.read",
    "exchange.assessment.run",
    "exchange.assessment.delete",
];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub rule_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    /// Complete nonempty inventory of exact DNS names. Use A-labels for IDNs.
    pub protected_domains: &'a [&'a str],
    pub max_protected_domains: usize,
    /// Also block failed, unaligned senders outside the protected inventory.
    pub strict_dmarc_fail: bool,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub disabled: bool,
    pub revoked: bool,
    /// Report terminal evidence even when the policy is unavailable.
    pub policy: Option<Policy<'a>>,
}

/// Trusted result for this delivery. A pass must identify the verified author
/// domain, which can be authenticated by DKIM even with a different envelope.
#[derive(Clone, Copy)]
pub enum Dmarc<'a> {
    Pass { from_domain: &'a str },
    Fail,
    Unknown,
}

#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub binding: Binding,
    /// Bare ASCII dot-atom mailboxes. A null reverse path needs separate handling.
    pub from: &'a str,
    pub mail_from: &'a str,
    /// Decoded single-line text, without syntactic quotes or folding whitespace.
    pub display_name: Option<&'a str>,
    pub dmarc: Dmarc<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Disabled,
    Revoked,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    InvalidAddress,
    DisplayNameSpoof,
    LookalikeDomain,
    MixedScript,
    InvalidAuthentication,
    DmarcFail,
    Capacity,
}

// Only the two sealed principals from the same live admission supply this view.
#[derive(Clone, Copy)]
struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    direct: bool,
    admin_scope: Option<i64>,
    unconfined: bool,
    roles: usize,
    classes: Option<&'a BTreeSet<String>>,
    permissions: &'a BTreeSet<String>,
}

impl Access<'_> {
    fn require_direct_user(
        self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        let expected = "system";
        let [permission] = PIPELINE;
        if self.user.1 == Generation(0)
            || self.user != self.admin
            || self.domain != Some(tenant)
            || !self.direct
            || self.admin_scope.is_some_and(|id| id != tenant)
            || !self.unconfined
            || self.roles == 0
            || self.classes.is_none()
            || self.classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
            || self.permissions.len() > SYSTEM_PERMISSIONS.len()
            || !self.permissions.contains(permission)
            || self.permissions.iter().any(|p| !SYSTEM_PERMISSIONS.contains(&p.as_str()))
            // An unrelated unrestricted assignment cannot widen an OU-only grant.
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Retain only rule identity, terminal evidence, strictness and clock.
pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    strict_dmarc_fail: bool,
    last_now: Option<i64>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.rule_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            strict_dmarc_fail: false,
            last_now: None,
        })
    }

    /// Clockless trusted feed. Only a new generation can clear a stop.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if live.revoked {
            self.terminal = Some(Denial::Revoked);
        } else if live.disabled && self.terminal.is_none() {
            self.terminal = Some(Denial::Disabled);
        }
        self.terminal.map_or(Ok(()), Err)
    }

    /// Use fresh principals and trusted Unix seconds on every attempt.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        message: Message<'_>,
        live: &Snapshot<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.preflight(message, live, now, |tenant| {
            Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                direct: !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none(),
                admin_scope: admin.enforced_domain_scope(),
                unconfined: admin.is_unconfined(),
                roles: admin.role_group_ids().len(),
                classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                permissions: admin.permissions(),
            }
            .require_direct_user(tenant, |wanted| admin.global_any(wanted))
        })
    }

    fn preflight(
        &mut self,
        message: Message<'_>,
        live: &Snapshot<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // A misrouted message cannot discover or suppress matching live evidence.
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
        let protected = policy.validate(tenant)?;
        // The scanner also validates decoded policy A-labels. Only advance
        // after a complete scan, including on an ensuing DMARC denial.
        let sender = message.inspect(policy, &protected)?;
        self.strict_dmarc_fail |= policy.strict_dmarc_fail;
        self.last_now = Some(now);
        // Matching two attacker-supplied domains cannot authenticate an internal sender.
        if sender.failed && (sender.internal || (self.strict_dmarc_fail && !sender.aligned)) {
            return Err(Denial::DmarcFail);
        }
        Ok(())
    }
}

impl Policy<'_> {
    fn validate(self, tenant: i64) -> Result<HashSet<String>, Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_PROTECTED_DOMAINS).contains(&self.max_protected_domains)
            || !(1..=self.max_protected_domains).contains(&self.protected_domains.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut protected = HashSet::new();
        protected
            .try_reserve(self.protected_domains.len())
            .map_err(|_| Denial::Capacity)?;
        for &domain in self.protected_domains {
            if !valid_domain(tenant, domain) || !protected.insert(lowercase(domain)?) {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(protected)
    }
}

// Shared rules validator excludes numeric hosts (including shortened, octal
// and hex IPv4) before authz runs the special-host parser used by url::Host::parse.
fn valid_domain(tenant: i64, domain: &str) -> bool {
    DomainPolicy::new(tenant, &[DomainRule::Exact(domain)], &[], &[]).is_ok()
}

fn lowercase(value: &str) -> Result<String, Denial> {
    let mut key = String::new();
    key.try_reserve(value.len()).map_err(|_| Denial::Capacity)?;
    key.push_str(value);
    key.make_ascii_lowercase();
    Ok(key)
}

fn mailbox(tenant: i64, address: &str) -> Result<String, Denial> {
    if address.len() > 254 {
        return Err(Denial::InvalidAddress);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
        || !valid_domain(tenant, domain)
    {
        return Err(Denial::InvalidAddress);
    }
    lowercase(address)
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
            | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
            | '\u{115f}'..='\u{1160}' | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

// Give the existing scanner exactly one unambiguous mailbox. Its RFC 3492
// decoder compares collision keys even for single-script A-labels. A key
// match can only veto a sender, never establish alignment or trust.
fn scan(address: String, display: Option<&str>, domains: &[&str]) -> Result<(), Denial> {
    let value = if let Some(name) = display {
        let mut value = String::new();
        let size = name
            .len()
            .checked_add(address.len())
            .and_then(|n| n.checked_add(5))
            .ok_or(Denial::Capacity)?;
        value.try_reserve(size).map_err(|_| Denial::Capacity)?;
        value.push('"');
        value.push_str(name);
        value.push_str("\" <");
        value.push_str(&address);
        value.push('>');
        value
    } else {
        address
    };
    match spoof::evaluate(&[("From".into(), value)], &[], domains) {
        Receipt::Refused(spoof::Error::InvalidPolicy) => Err(Denial::InvalidPolicy),
        Receipt::Refused(_) => Err(Denial::InvalidAddress),
        Receipt::Complete(hits) if hits.contains(&Finding::LookalikeDomain) => {
            Err(Denial::LookalikeDomain)
        }
        Receipt::Complete(hits) if hits.contains(&Finding::MixedScript) => Err(Denial::MixedScript),
        // An unrelated, valid A-label can pass. Refuse every other signal.
        Receipt::Complete(hits) if hits.iter().all(|hit| *hit == Finding::Punycode) => Ok(()),
        Receipt::Complete(_) => Err(Denial::InvalidAddress),
    }
}

// Fold width and spacing only for detecting misleading claims. Never use
// this lossy representation for domain membership or DMARC alignment.
fn check_display(name: &str, domain: &str, protected: &HashSet<String>) -> Result<(), Denial> {
    if name.len() > MAX_DISPLAY_BYTES || name.chars().any(forbidden) {
        return Err(Denial::DisplayNameSpoof);
    }
    let mut text = String::new();
    text.try_reserve(name.len()).map_err(|_| Denial::Capacity)?;
    for c in name.chars() {
        let folded = match c {
            ' ' => continue,
            '\u{ff01}'..='\u{ff5e}' => u32::from(c)
                .checked_sub(0xfee0)
                .and_then(char::from_u32)
                .ok_or(Denial::DisplayNameSpoof)?,
            '\u{3002}' | '\u{ff61}' | '\u{2024}' => '.',
            '\u{fe6b}' => '@',
            _ => c,
        };
        text.push(folded.to_ascii_lowercase());
    }
    if text.is_empty()
        || text.contains(['"', '@', '<', '>', '\\'])
        || text.contains("=?")
        || text.contains("xn--")
        || protected.iter().any(|d| d != domain && text.contains(d))
    {
        return Err(Denial::DisplayNameSpoof);
    }
    Ok(())
}

struct Sender {
    internal: bool,
    aligned: bool,
    failed: bool,
}

impl Message<'_> {
    fn inspect(self, policy: Policy<'_>, protected: &HashSet<String>) -> Result<Sender, Denial> {
        let from = mailbox(policy.tenant_id, self.from)?;
        let envelope = mailbox(policy.tenant_id, self.mail_from)?;
        let (_, domain) = from.split_once('@').ok_or(Denial::InvalidAddress)?;
        let (_, reverse) = envelope.split_once('@').ok_or(Denial::InvalidAddress)?;
        let aligned = domain == reverse;
        let internal = protected.contains(domain);

        if let Some(name) = self.display_name {
            check_display(name, domain, protected)?;
        }
        let failed = match self.dmarc {
            Dmarc::Pass { from_domain } if domain.eq_ignore_ascii_case(from_domain) => false,
            Dmarc::Fail => true,
            Dmarc::Pass { .. } | Dmarc::Unknown => return Err(Denial::InvalidAuthentication),
        };
        scan(from, self.display_name, policy.protected_domains)?;
        if !aligned {
            scan(envelope, None, policy.protected_domains)?;
        }
        Ok(Sender {
            internal,
            aligned,
            failed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        rule_id: 4,
        generation: Generation(3),
    };
    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        protected_domains: &["Apple.Test", "office.test"],
        max_protected_domains: 2,
        strict_dmarc_fail: true,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        disabled: false,
        revoked: false,
        policy: Some(POLICY),
    };
    const MESSAGE: Message<'static> = Message {
        binding: BINDING,
        from: "First.Last+Tag@APPLE.test",
        mail_from: "Bounce@apple.TEST",
        display_name: Some("李明"),
        dmarc: Dmarc::Pass {
            from_domain: "Apple.Test",
        },
    };

    fn check(message: Message<'_>) -> Result<(), Denial> {
        Guard::new(BINDING)?.preflight(message, &LIVE, 0, |_| Ok(()))
    }

    #[test]
    fn only_the_exact_live_binding_can_install_or_reveal_a_stop() -> Result<(), Denial> {
        for invalid in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                rule_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(Guard::new(invalid).err(), Some(InvalidBinding));
        }
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                rule_id: 5,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let mut guard = Guard::new(BINDING)?;
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            guard.observe(&LIVE)?;
            let disabled = Snapshot {
                disabled: true,
                ..LIVE
            };
            assert_eq!(guard.observe(&disabled), Err(Disabled));
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            assert_eq!(guard.observe(&LIVE), Err(Disabled));
            let wrong = Message { binding, ..MESSAGE };
            let revoked = Snapshot {
                revoked: true,
                ..LIVE
            };
            assert_eq!(
                guard.preflight(wrong, &revoked, -1, |_| Err(Forbidden)),
                Err(InvalidBinding)
            );
            assert_eq!(guard.observe(&disabled), Err(Revoked));
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_precedes_clock_policy_and_authorization() -> Result<(), Denial> {
        for (disabled, revoked, reason) in [
            (true, false, Disabled),
            (false, true, Revoked),
            (true, true, Revoked),
        ] {
            let mut guard = Guard::new(BINDING)?;
            let stop = Snapshot {
                disabled,
                revoked,
                policy: None,
                ..LIVE
            };
            let mut called = false;
            assert_eq!(
                guard.preflight(MESSAGE, &stop, -1, |_| {
                    called = true;
                    Err(Forbidden)
                }),
                Err(reason)
            );
            assert!(!called);
            assert_eq!(
                guard.preflight(MESSAGE, &LIVE, i64::MAX, |_| Ok(())),
                Err(reason)
            );
            assert_eq!(guard.observe(&LIVE), Err(reason));
            assert_eq!(guard.last_now, None);
        }
        Ok(())
    }

    #[test]
    fn invalid_snapshots_cannot_advance_time_or_install_strict_policy() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING)?;
        for now in [-1, i64::MAX, MAX_UNIX_SECONDS + 1] {
            assert_eq!(
                guard.preflight(MESSAGE, &LIVE, now, |_| Err(Forbidden)),
                Err(InvalidClock)
            );
        }
        assert_eq!(
            guard.preflight(MESSAGE, &LIVE, 50, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            Some(Policy {
                max_protected_domains: 0,
                ..POLICY
            }),
            Some(Policy {
                max_protected_domains: 1,
                ..POLICY
            }),
            Some(Policy {
                max_protected_domains: MAX_PROTECTED_DOMAINS + 1,
                ..POLICY
            }),
            Some(Policy {
                max_protected_domains: usize::MAX,
                ..POLICY
            }),
            Some(Policy {
                protected_domains: &[],
                ..POLICY
            }),
            Some(Policy {
                protected_domains: &["apple.test", "APPLE.TEST"],
                ..POLICY
            }),
            Some(Policy {
                protected_domains: &["apple.test", "wrong..test"],
                ..POLICY
            }),
            Some(Policy {
                protected_domains: &["apple.test", "xn--a.test"],
                ..POLICY
            }),
        ] {
            let bad = Snapshot { policy, ..LIVE };
            assert_eq!(
                guard.preflight(MESSAGE, &bad, 60, |_| Ok(())),
                Err(InvalidPolicy)
            );
            assert_eq!(guard.last_now, None);
            assert!(!guard.strict_dmarc_fail);
        }
        guard.preflight(MESSAGE, &LIVE, 0, |_| Ok(()))?;
        guard.preflight(MESSAGE, &LIVE, 2, |_| Ok(()))?;
        assert_eq!(
            guard.preflight(MESSAGE, &LIVE, 1, |_| Ok(())),
            Err(InvalidClock)
        );
        guard.preflight(MESSAGE, &LIVE, 2, |_| Ok(()))
    }

    #[test]
    fn protected_inventory_has_an_inclusive_hard_ceiling() -> Result<(), Denial> {
        let names: Vec<_> = (0..MAX_PROTECTED_DOMAINS)
            .map(|i| format!("d{i}.test"))
            .collect();
        let mut domains: Vec<_> = names.iter().map(String::as_str).collect();
        let full = Policy {
            max_protected_domains: MAX_PROTECTED_DOMAINS,
            protected_domains: &domains,
            ..POLICY
        };
        assert_eq!(full.validate(7)?.len(), MAX_PROTECTED_DOMAINS);
        domains.push("extra.test");
        let over = Policy {
            max_protected_domains: MAX_PROTECTED_DOMAINS,
            protected_domains: &domains,
            ..POLICY
        };
        assert_eq!(over.validate(7).err(), Some(InvalidPolicy));
        Ok(())
    }

    #[test]
    fn authentication_and_exact_domain_alignment_are_independent() -> Result<(), Denial> {
        check(MESSAGE)?;
        assert!(mailbox(7, MESSAGE.from)? == "first.last+tag@apple.test");
        check(Message {
            mail_from: "bounce@relay.test",
            ..MESSAGE
        })?;
        for dmarc in [
            Dmarc::Unknown,
            Dmarc::Pass {
                from_domain: "sub.apple.test",
            },
        ] {
            assert_eq!(
                check(Message { dmarc, ..MESSAGE }),
                Err(InvalidAuthentication)
            );
        }
        assert_eq!(
            check(Message {
                dmarc: Dmarc::Fail,
                ..MESSAGE
            }),
            Err(DmarcFail)
        );
        let aligned = Message {
            from: "A@outside.test",
            mail_from: "B@OUTSIDE.TEST",
            dmarc: Dmarc::Fail,
            ..MESSAGE
        };
        check(aligned)?;
        let different = Message {
            mail_from: "B@sub.outside.test",
            ..aligned
        };
        let relaxed = Snapshot {
            policy: Some(Policy {
                strict_dmarc_fail: false,
                ..POLICY
            }),
            ..LIVE
        };
        let mut guard = Guard::new(BINDING)?;
        guard.preflight(different, &relaxed, 0, |_| Ok(()))?;
        assert_eq!(
            guard.preflight(different, &LIVE, 1, |_| Ok(())),
            Err(DmarcFail)
        );
        assert_eq!(
            guard.preflight(different, &relaxed, 2, |_| Ok(())),
            Err(DmarcFail)
        );
        Ok(())
    }

    #[test]
    fn decoded_collisions_and_mixed_labels_veto_even_an_authenticated_sender() -> Result<(), Denial>
    {
        for (domain, reason) in [
            ("XN--PPLE-43D.test", LookalikeDomain),
            ("xn--80ak6aa92e.test", LookalikeDomain),
            ("0ffice.test", LookalikeDomain),
            ("mail.XN--PPLE-43D.test", MixedScript),
            ("аpple.test", InvalidAddress),
        ] {
            let address = format!("user@{domain}");
            let sender = Message {
                from: &address,
                dmarc: Dmarc::Pass {
                    from_domain: domain,
                },
                ..MESSAGE
            };
            assert_eq!(check(sender), Err(reason));
            assert_eq!(
                check(Message {
                    mail_from: &address,
                    ..MESSAGE
                }),
                Err(reason)
            );
        }
        check(Message {
            from: "user@xn--bcher-kva.test",
            dmarc: Dmarc::Pass {
                from_domain: "XN--BCHER-KVA.TEST",
            },
            ..MESSAGE
        })
    }

    #[test]
    fn decoded_names_cannot_claim_another_identity() -> Result<(), Denial> {
        check(Message {
            display_name: None,
            ..MESSAGE
        })?;
        check(Message {
            display_name: Some("Last, First"),
            ..MESSAGE
        })?;
        for name in [
            "Office.TEST billing",
            "Ｏｆｆｉｃｅ．ｔｅｓｔ",
            "Office 。 Test accounts",
            "O f f i c e . t e s t",
            "   ",
            "private@apple.test",
            "name＠apple.test",
            "XN--PPLE-43D.test",
            "=?utf-8?Q?Name?=",
            "a\" <b@apple.test>",
        ] {
            assert_eq!(
                check(Message {
                    display_name: Some(name),
                    ..MESSAGE
                }),
                Err(DisplayNameSpoof)
            );
        }
        assert_eq!(
            check(Message {
                display_name: Some("Аlice"),
                ..MESSAGE
            }),
            Err(MixedScript)
        );
        Ok(())
    }

    #[test]
    fn single_line_controls_fillers_and_selectors_fail_in_every_field() {
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{000c}',
            '\u{7f}',
            '\u{85}',
            '\u{009f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0061}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let name = format!("A{c}B");
            assert_eq!(
                check(Message {
                    display_name: Some(&name),
                    ..MESSAGE
                }),
                Err(DisplayNameSpoof)
            );
            for address in [format!("a{c}b@apple.test"), format!("a@a{c}pple.test")] {
                assert_eq!(
                    check(Message {
                        from: &address,
                        ..MESSAGE
                    }),
                    Err(InvalidAddress)
                );
                assert_eq!(
                    check(Message {
                        mail_from: &address,
                        ..MESSAGE
                    }),
                    Err(InvalidAddress)
                );
            }
        }
    }

    #[test]
    fn bounds_and_bare_mailbox_grammar_apply_before_normalization() -> Result<(), Denial> {
        let name = "é".repeat(MAX_DISPLAY_BYTES / 2);
        check(Message {
            display_name: Some(&name),
            ..MESSAGE
        })?;
        let long = format!("{name}a");
        assert_eq!(
            check(Message {
                display_name: Some(&long),
                ..MESSAGE
            }),
            Err(DisplayNameSpoof)
        );
        for bad in [
            "",
            "<>",
            "a@b",
            "@a.test",
            "a..b@c.test",
            "a@b@c.test",
            " a@b.test",
            "<a@b.test>",
            "a@b.test,c@d.test",
            "a@b.test.",
            "a@b%2etest",
            "a@xn--a.test",
            "a@8.8.8.8",
            "a@8.1",
            "a@010.010.010.010",
            "a@0x08.0x8",
            &format!("{}@apple.test", "x".repeat(65)),
            &format!("x@{}.test", "x".repeat(64)),
            &"x".repeat(255),
        ] {
            assert_eq!(
                check(Message {
                    from: bad,
                    ..MESSAGE
                }),
                Err(InvalidAddress)
            );
            assert_eq!(
                check(Message {
                    mail_from: bad,
                    ..MESSAGE
                }),
                Err(InvalidAddress)
            );
        }
        Ok(())
    }

    #[test]
    fn system_permissions_match_canonical_perm_classes() {
        let (_, source) = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let system: BTreeSet<_> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"system\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap())
            .collect();
        assert_eq!(system, SYSTEM_PERMISSIONS.iter().copied().collect());
    }

    #[test]
    fn direct_session_requires_the_exact_unconfined_pipeline_grant() -> Result<(), Denial> {
        let user = (ActorId::new(1).unwrap(), Generation(1));
        let classes = BTreeSet::from(["system".to_owned()]);
        let permissions = BTreeSet::from(["mail.pipeline".to_owned(), "users.read".to_owned()]);
        let access = Access {
            user,
            admin: user,
            domain: Some(7),
            direct: true,
            admin_scope: Some(7),
            unconfined: true,
            roles: 1,
            classes: Some(&classes),
            permissions: &permissions,
        };
        access.require_direct_user(7, |_| false)?;
        for limited in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(limited.require_direct_user(7, |_| false), Err(Forbidden));
            limited.require_direct_user(7, |wanted| wanted == ["mail.pipeline"])?;
        }
        let zero = (user.0, Generation(0));
        let mixed = BTreeSet::from(["system".to_owned(), "security".to_owned()]);
        let wrong = BTreeSet::from(["security".to_owned()]);
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (ActorId::new(2).unwrap(), user.1),
                ..access
            },
            Access {
                admin: (user.0, Generation(2)),
                ..access
            },
            Access {
                domain: None,
                ..access
            },
            Access {
                domain: Some(8),
                ..access
            },
            Access {
                direct: false,
                ..access
            },
            Access {
                admin_scope: Some(8),
                ..access
            },
            Access {
                unconfined: false,
                ..access
            },
            Access { roles: 0, ..access },
            Access {
                classes: None,
                ..access
            },
            Access {
                classes: Some(&mixed),
                ..access
            },
            Access {
                classes: Some(&wrong),
                ..access
            },
            Access {
                permissions: &wrong,
                ..access
            },
        ] {
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for invalid in [
            "users.impersonate",
            "mail.pipeline.extra",
            "*",
            "mail.security",
        ] {
            let grants = BTreeSet::from(["mail.pipeline".to_owned(), invalid.to_owned()]);
            let bad = Access {
                permissions: &grants,
                ..access
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        Ok(())
    }

    #[test]
    fn results_do_not_include_message_or_directory_data() {
        let denial = check(Message {
            from: "private@other.test",
            display_name: Some("Private Person Apple.Test"),
            ..MESSAGE
        });
        assert_eq!(format!("{denial:?}"), "Err(DisplayNameSpoof)");
        assert_eq!(format!("{:?}", check(MESSAGE)), "Ok(())");
    }
}

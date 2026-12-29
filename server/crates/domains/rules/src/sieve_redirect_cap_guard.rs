//! Administrative preflight for one complete, expanded Sieve action list.
//! Keep one guard per server-resolved script generation across attempts. Restore
//! durable fences before use. Supply trusted directory and envelope evidence,
//! never script-supplied policy, message headers or unresolved address aliases.
//!
//! Reject unsupported commands at translation. Do not split a script into
//! batches or execute a prefix. The caller still owns script parsing, mailbox
//! and folder authorization, vacation suppression, and atomic publication.
//! No script text, addresses or header values are retained in the guard.
#![forbid(unsafe_code)]

use crate::authority::PIPELINE;
use crate::header_mod_allowlist::{self as headers, HeaderModification};
pub use crate::rule_action_throttle::{MAX_ACTIONS, MAX_HOPS};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::{BTreeSet, HashSet};

const MAX_FOLDER_BYTES: usize = 255;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: MailboxId,
    pub script_id: i64,
    /// Script revision, independent of the administrator's session generation.
    pub generation: Generation,
}

/// Zero disables an individual action. The overall limit is 1..=MAX_ACTIONS.
/// Vacation is restricted to at most one response per evaluation.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub tenant_id: i64,
    pub max_actions: usize,
    pub max_redirects: usize,
    pub max_fileinto: usize,
    pub max_addheader: usize,
    pub max_vacation: usize,
    /// Exact DNS names only. An empty external list blocks all external mail.
    pub internal_domains: &'a [&'a str],
    pub allowed_external_domains: &'a [&'a str],
    /// Unreserved X- namespaces under the transport header policy.
    pub header_prefixes: &'a [&'a str],
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub revoked: bool,
    pub quarantined: bool,
    /// None for unavailable, incomplete or stale policy.
    pub policy: Option<Policy<'a>>,
}

/// Complete delivery path before this script. Append the current primary
/// recipient to the trace on every outgoing redirect branch.
#[derive(Clone, Copy)]
pub struct Envelope<'a> {
    pub recipient: &'a str,
    pub hop_count: usize,
    /// One resolved primary address per hop. Only an original has Some(&[]).
    pub prior_forwarders: Option<&'a [&'a str]>,
}

/// One entry per action, including repetitions and :copy variants. Supply
/// one redirect per expanded target and already unfolded header values.
#[derive(Clone, Copy)]
pub enum Action<'a> {
    Redirect(&'a str),
    FileInto(&'a str),
    AddHeader { name: &'a str, value: &'a str },
    Vacation,
    Keep,
    Discard,
}

#[must_use]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub actions: usize,
    pub redirects: usize,
    pub fileinto: usize,
    pub addheader: usize,
    pub vacation: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Quarantined,
    InvalidClock,
    Forbidden,
    InvalidPolicy,
    ActionLimit,
    RedirectLimit,
    FileIntoLimit,
    AddHeaderLimit,
    VacationLimit,
    InvalidFolder,
    InvalidHeader,
    InvalidAddress,
    ExternalDenied,
    InvalidTrace,
    HopLimit,
    RedirectLoop,
    Capacity,
}

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    domain: Option<i64>,
    guest: bool,
    impersonated: bool,
    agent: bool,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    permissions: &'a BTreeSet<String>,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        global_any: impl FnOnce(&[&str]) -> bool,
    ) -> Result<(), Denial> {
        // PERM_CLASSES maps the exact mail.pipeline grant to system.
        let expected = "system";
        if tenant <= 0
            || self.domain != Some(tenant)
            || self.guest
            || self.impersonated
            || self.agent
            || self.user.1 == Generation(0)
            || self.user != self.admin
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self.sod.is_none()
            || self
                .sod
                .is_some_and(|c| c.len() != 1 || !c.contains(expected))
        {
            return Err(Denial::Forbidden);
        }
        // An unrelated unrestricted role cannot widen an OU-only grant.
        let [permission] = PIPELINE;
        if !self.permissions.contains(permission)
            || self.permissions.contains("users.impersonate")
            || ((self.roles > 1 || self.admin_scope.is_none()) && !global_any(&PIPELINE))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    last_now: Option<i64>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.script_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: None,
        })
    }

    /// Feed matching durable evidence even without a principal, clock or
    /// policy. Later evidence can strengthen a fence but never clear it.
    pub fn observe(&mut self, live: &Snapshot<'_>) -> Result<(), Denial> {
        use Denial::*;
        if live.binding != self.binding {
            return Err(InvalidBinding);
        }
        self.terminal = if live.legal_hold || self.terminal == Some(LegalHold) {
            Some(LegalHold)
        } else if live.immutable || self.terminal == Some(Immutable) {
            Some(Immutable)
        } else if live.locked || self.terminal == Some(Locked) {
            Some(Locked)
        } else if live.revoked {
            Some(Revoked)
        } else {
            self.terminal
        };
        self.terminal.map_or(Ok(()), Err)
    }

    /// Use fresh, sealed principals from the same admission and Unix seconds.
    /// A successful count applies only to the exact list and snapshot checked.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: &Snapshot<'_>,
        envelope: Envelope<'_>,
        actions: &[Action<'_>],
        now: i64,
    ) -> Result<Counts, Denial> {
        self.evaluate(live, envelope, actions, now, |tenant| {
            let access = Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                domain: user.domain_id(),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                permissions: admin.permissions(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
            };
            access.require_direct_user(tenant, |required| admin.global_any(required))
        })
    }

    fn evaluate(
        &mut self,
        live: &Snapshot<'_>,
        envelope: Envelope<'_>,
        actions: &[Action<'_>],
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Counts, Denial> {
        self.observe(live)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || self.last_now.is_some_and(|last| now < last) {
            return Err(Denial::InvalidClock);
        }
        authorize(self.binding.tenant_id)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        let policy = live.policy.ok_or(Denial::InvalidPolicy)?;
        policy.validate(self.binding.tenant_id)?;
        let counts = policy.check_actions(envelope, actions)?;
        self.last_now = Some(now);
        Ok(counts)
    }
}

impl Policy<'_> {
    fn validate(&self, tenant: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant
            || !(1..=MAX_ACTIONS).contains(&self.max_actions)
            || self.max_redirects > self.max_actions
            || self.max_fileinto > self.max_actions
            || self.max_addheader > self.max_actions
            || self.max_vacation > 1
            || !(1..=MAX_DOMAINS).contains(&self.internal_domains.len())
            || self.allowed_external_domains.len() > MAX_DOMAINS
        {
            return Err(Denial::InvalidPolicy);
        }
        headers::validate(&[], self.header_prefixes).map_err(|_| Denial::InvalidPolicy)?;
        for names in [self.internal_domains, self.allowed_external_domains] {
            for (i, &name) in names.iter().enumerate() {
                if !valid_domain(tenant, name)
                    || names
                        .iter()
                        .take(i)
                        .any(|prior| prior.eq_ignore_ascii_case(name))
                {
                    return Err(Denial::InvalidPolicy);
                }
            }
        }
        if self
            .allowed_external_domains
            .iter()
            .any(|name| listed(self.internal_domains, name))
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn check_actions(
        &self,
        envelope: Envelope<'_>,
        actions: &[Action<'_>],
    ) -> Result<Counts, Denial> {
        use Denial::*;
        if actions.is_empty() || actions.len() > self.max_actions {
            return Err(ActionLimit);
        }
        let prior = envelope
            .prior_forwarders
            .filter(|path| path.len() == envelope.hop_count && path.len() <= MAX_HOPS)
            .ok_or(InvalidTrace)?;
        let capacity = prior
            .len()
            .checked_add(1)
            .and_then(|n| n.checked_add(actions.len()))
            .ok_or(Capacity)?;
        let mut seen = HashSet::new();
        seen.try_reserve(capacity).map_err(|_| Capacity)?;
        for &address in prior {
            visit(&mut seen, self.tenant_id, address)?;
        }
        let source = visit(&mut seen, self.tenant_id, envelope.recipient)?;
        if !listed(self.internal_domains, source) {
            return Err(InvalidTrace);
        }

        let mut counts = Counts {
            actions: actions.len(),
            ..Counts::default()
        };
        for &action in actions {
            match action {
                Action::Redirect(address) => {
                    charge(&mut counts.redirects, self.max_redirects, RedirectLimit)?;
                    if envelope.hop_count >= MAX_HOPS {
                        return Err(HopLimit);
                    }
                    let domain = visit(&mut seen, self.tenant_id, address)?;
                    if !listed(self.internal_domains, domain)
                        && !listed(self.allowed_external_domains, domain)
                    {
                        return Err(ExternalDenied);
                    }
                }
                Action::FileInto(folder) => {
                    charge(&mut counts.fileinto, self.max_fileinto, FileIntoLimit)?;
                    if folder.len() > MAX_FOLDER_BYTES || !single_line(folder, false) {
                        return Err(InvalidFolder);
                    }
                }
                Action::AddHeader { name, value } => {
                    charge(&mut counts.addheader, self.max_addheader, AddHeaderLimit)?;
                    check_header(self.header_prefixes, name, value)?;
                }
                Action::Vacation => charge(&mut counts.vacation, self.max_vacation, VacationLimit)?,
                Action::Keep | Action::Discard => {}
            }
        }
        Ok(counts)
    }
}

fn charge(count: &mut usize, limit: usize, denial: Denial) -> Result<(), Denial> {
    *count = count.checked_add(1).filter(|&n| n <= limit).ok_or(denial)?;
    Ok(())
}

fn listed(names: &[&str], domain: &str) -> bool {
    names.iter().any(|name| name.eq_ignore_ascii_case(domain))
}

fn valid_domain(tenant: i64, domain: &str) -> bool {
    // Shared DNS grammar rejects numeric hosts, including short, hex and
    // octal IPv4, before authz runs the url::Host::parse special-host parser.
    DomainPolicy::new(tenant, &[DomainRule::Exact(domain)], &[], &[]).is_ok()
}

/// One set covers the prior path, self, and duplicates across this script.
/// The caller reserves enough slots for all three before the first insertion.
fn visit<'a>(seen: &mut HashSet<String>, tenant: i64, address: &'a str) -> Result<&'a str, Denial> {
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
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Denial::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    if !seen.insert(key) {
        return Err(Denial::RedirectLoop);
    }
    Ok(domain)
}

fn check_header(prefixes: &[&str], name: &str, value: &str) -> Result<(), Denial> {
    if name.len() > headers::MAX_NAME_BYTES
        || value.len() > headers::MAX_LINE_BYTES
        || !single_line(value, true)
    {
        return Err(Denial::InvalidHeader);
    }
    // The shared allowlist rejects all controls. Validate HTAB as an
    // equal-width space, preserving the caller's exact unfolded field.
    let mut normalized = String::new();
    let value = if value.contains('\t') {
        normalized
            .try_reserve_exact(value.len())
            .map_err(|_| Denial::Capacity)?;
        for ch in value.chars() {
            normalized.push(if ch == '\t' { ' ' } else { ch });
        }
        normalized.as_str()
    } else {
        value
    };
    headers::validate(&[HeaderModification::Append { name, value }], prefixes)
        .map_err(|_| Denial::InvalidHeader)
}

fn single_line(text: &str, header: bool) -> bool {
    !text.trim().is_empty() && !text.chars().any(|c| {
        (c.is_control() && !(header && c == '\t'))
            || (!c.is_ascii() && c.is_whitespace())
            || matches!(c,
                '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
                | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    use Denial::*;

    const POLICY: Policy<'static> = Policy {
        tenant_id: 7,
        max_actions: 6,
        max_redirects: 2,
        max_fileinto: 1,
        max_addheader: 1,
        max_vacation: 1,
        internal_domains: &["HOME.test"],
        allowed_external_domains: &[],
        header_prefixes: &["X-Team-"],
    };
    const ORIGINAL: Envelope<'static> = Envelope {
        recipient: "Owner@home.test",
        hop_count: 0,
        prior_forwarders: Some(&[]),
    };
    const LOCAL: Action<'static> = Redirect("List+News@Home.test");
    const HEADER: Action<'static> = AddHeader {
        name: "x-team-flag",
        value: "requires\treview",
    };

    fn live() -> Snapshot<'static> {
        Snapshot {
            binding: Binding {
                tenant_id: 7,
                mailbox_id: MailboxId::new(3).unwrap(),
                script_id: 5,
                generation: Generation(9),
            },
            legal_hold: false,
            immutable: false,
            locked: false,
            revoked: false,
            quarantined: false,
            policy: Some(POLICY),
        }
    }

    fn check(policy: Policy<'_>, actions: &[Action<'_>]) -> Result<Counts, Denial> {
        let snapshot = Snapshot {
            policy: Some(policy),
            ..live()
        };
        Guard::new(snapshot.binding)?.evaluate(&snapshot, ORIGINAL, actions, 0, |_| Ok(()))
    }

    #[test]
    fn requires_direct_same_tenant_pipeline_admin_with_enforced_system_class() {
        let principal = (ActorId::new(2).unwrap(), Generation(4));
        let permissions = BTreeSet::from(["mail.pipeline".to_owned()]);
        let classes = BTreeSet::from(["system".to_owned()]);
        let access = Access {
            user: principal,
            admin: principal,
            domain: Some(7),
            guest: false,
            impersonated: false,
            agent: false,
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            permissions: &permissions,
            sod: Some(&classes),
        };
        assert_eq!(access.require_direct_user(7, |_| false), Ok(()));
        for restricted in [
            Access { roles: 2, ..access },
            Access {
                admin_scope: None,
                ..access
            },
        ] {
            assert_eq!(restricted.require_direct_user(7, |_| false), Err(Forbidden));
            assert_eq!(
                restricted.require_direct_user(7, |p| p == ["mail.pipeline"]),
                Ok(())
            );
        }
        let zero = (principal.0, Generation(0));
        for bad in [
            Access {
                user: zero,
                admin: zero,
                ..access
            },
            Access {
                admin: (principal.0, Generation(5)),
                ..access
            },
            Access {
                admin: (ActorId::new(3).unwrap(), principal.1),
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
                guest: true,
                ..access
            },
            Access {
                agent: true,
                ..access
            },
            Access {
                impersonated: true,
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
                sod: None,
                ..access
            },
        ] {
            assert_eq!(
                bad.require_direct_user(7, |_| unreachable!()),
                Err(Forbidden)
            );
        }
        for classes in [
            BTreeSet::new(),
            BTreeSet::from(["security".to_owned()]),
            BTreeSet::from(["system".to_owned(), "audit".to_owned()]),
        ] {
            let bad = Access {
                sod: Some(&classes),
                ..access
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
        for permissions in [
            BTreeSet::from(["mail.pipeline.read".to_owned()]),
            BTreeSet::from(["*".to_owned()]),
            BTreeSet::from(["mail.pipeline".to_owned(), "users.impersonate".to_owned()]),
        ] {
            let bad = Access {
                permissions: &permissions,
                ..access
            };
            assert_eq!(bad.require_direct_user(7, |_| true), Err(Forbidden));
        }
    }

    #[test]
    fn binding_checked_before_reading_or_changing_terminal_state() -> Result<(), Denial> {
        let s = live();
        let b = s.binding;
        for binding in [
            Binding { tenant_id: 0, ..b },
            Binding { script_id: -1, ..b },
            Binding {
                generation: Generation(0),
                ..b
            },
        ] {
            assert_eq!(Guard::new(binding).err(), Some(InvalidBinding));
        }
        for binding in [
            Binding { tenant_id: 8, ..b },
            Binding {
                mailbox_id: MailboxId::new(4).unwrap(),
                ..b
            },
            Binding { script_id: 6, ..b },
            Binding {
                generation: Generation(10),
                ..b
            },
        ] {
            let mut guard = Guard::new(b)?;
            let foreign = Snapshot {
                binding,
                legal_hold: true,
                ..s
            };
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            assert_eq!(guard.observe(&s), Ok(()));
            assert_eq!(
                guard.observe(&Snapshot { revoked: true, ..s }),
                Err(Revoked)
            );
            assert_eq!(guard.observe(&foreign), Err(InvalidBinding));
            assert_eq!(guard.observe(&s), Err(Revoked));
        }
        Ok(())
    }

    #[test]
    fn matching_fences_precede_auth_clock_quarantine_and_policy() -> Result<(), Denial> {
        let s = live();
        let revoked = Snapshot {
            revoked: true,
            quarantined: true,
            policy: None,
            ..s
        };
        let locked = Snapshot {
            locked: true,
            ..revoked
        };
        let immutable = Snapshot {
            immutable: true,
            ..locked
        };
        let held = Snapshot {
            legal_hold: true,
            ..immutable
        };
        for (snapshot, denial) in [
            (revoked, Revoked),
            (locked, Locked),
            (immutable, Immutable),
            (held, LegalHold),
        ] {
            let mut guard = Guard::new(s.binding)?;
            assert_eq!(
                guard.evaluate(&snapshot, ORIGINAL, &[], -1, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(
                guard.evaluate(&revoked, ORIGINAL, &[Keep], i64::MAX, |_| unreachable!()),
                Err(denial)
            );
            assert_eq!(
                guard.evaluate(&s, ORIGINAL, &[Keep], 0, |_| Ok(())),
                Err(denial)
            );
            assert_eq!(guard.last_now, None);
        }
        let mut guard = Guard::new(s.binding)?;
        assert_eq!(guard.observe(&revoked), Err(Revoked));
        assert_eq!(guard.observe(&locked), Err(Locked));
        assert_eq!(guard.observe(&held), Err(LegalHold));
        assert_eq!(guard.observe(&s), Err(LegalHold));
        Ok(())
    }

    #[test]
    fn only_complete_success_advances_time_and_quarantine_is_transient() -> Result<(), Denial> {
        let s = live();
        let mut guard = Guard::new(s.binding)?;
        assert_eq!(
            guard
                .evaluate(&s, ORIGINAL, &[Keep], 2, |_| Ok(()))?
                .actions,
            1
        );
        for now in [-1, 1, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                guard.evaluate(&s, ORIGINAL, &[Keep], now, |_| unreachable!()),
                Err(InvalidClock)
            );
        }
        let paused = Snapshot {
            quarantined: true,
            ..s
        };
        assert_eq!(
            guard.evaluate(&paused, ORIGINAL, &[Keep], 50, |_| Ok(())),
            Err(Quarantined)
        );
        assert_eq!(
            guard.evaluate(&s, ORIGINAL, &[Keep], 50, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        assert_eq!(
            guard.evaluate(&s, ORIGINAL, &[LOCAL, Redirect("bad")], 50, |_| Ok(())),
            Err(InvalidAddress)
        );
        for policy in [
            None,
            Some(Policy {
                tenant_id: 8,
                ..POLICY
            }),
            Some(Policy {
                max_actions: 0,
                ..POLICY
            }),
            Some(Policy {
                max_actions: MAX_ACTIONS + 1,
                ..POLICY
            }),
            Some(Policy {
                max_redirects: usize::MAX,
                ..POLICY
            }),
            Some(Policy {
                max_fileinto: usize::MAX,
                ..POLICY
            }),
            Some(Policy {
                max_addheader: usize::MAX,
                ..POLICY
            }),
            Some(Policy {
                max_vacation: 2,
                ..POLICY
            }),
            Some(Policy {
                internal_domains: &[],
                ..POLICY
            }),
            Some(Policy {
                allowed_external_domains: &["home.test"],
                ..POLICY
            }),
            Some(Policy {
                allowed_external_domains: &["one.test", "ONE.TEST"],
                ..POLICY
            }),
            Some(Policy {
                allowed_external_domains: &["*.test"],
                ..POLICY
            }),
            Some(Policy {
                header_prefixes: &["X-Loop-"],
                ..POLICY
            }),
        ] {
            let bad = Snapshot { policy, ..s };
            assert_eq!(
                guard.evaluate(&bad, ORIGINAL, &[Keep], MAX_UNIX_SECONDS, |_| Ok(())),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.last_now, Some(2));
        assert_eq!(
            guard
                .evaluate(&s, ORIGINAL, &[Keep], 2, |_| Ok(()))?
                .actions,
            1
        );
        Ok(())
    }

    #[test]
    fn inclusive_limits_charge_every_action_and_zero_disables_a_kind() {
        let file = FileInto("Projects");
        let batch = [
            LOCAL,
            Redirect("other@home.test"),
            HEADER,
            Vacation,
            file,
            Keep,
        ];
        assert_eq!(
            check(POLICY, &batch),
            Ok(Counts {
                actions: 6,
                redirects: 2,
                fileinto: 1,
                addheader: 1,
                vacation: 1,
            })
        );
        assert_eq!(check(POLICY, &[]), Err(ActionLimit));
        assert_eq!(check(POLICY, &[Discard; 7]), Err(ActionLimit));
        assert_eq!(check(POLICY, &[file; 2]), Err(FileIntoLimit));
        assert_eq!(check(POLICY, &[HEADER; 2]), Err(AddHeaderLimit));
        assert_eq!(check(POLICY, &[Vacation; 2]), Err(VacationLimit));
        assert_eq!(
            check(
                POLICY,
                &[LOCAL, Redirect("a@home.test"), Redirect("b@home.test")]
            ),
            Err(RedirectLimit)
        );
        let disabled = Policy {
            max_redirects: 0,
            max_fileinto: 0,
            max_addheader: 0,
            max_vacation: 0,
            ..POLICY
        };
        for (action, denial) in [
            (LOCAL, RedirectLimit),
            (file, FileIntoLimit),
            (HEADER, AddHeaderLimit),
            (Vacation, VacationLimit),
        ] {
            assert_eq!(check(disabled, &[action]), Err(denial));
        }
        let maximum = Policy {
            max_actions: MAX_ACTIONS,
            ..POLICY
        };
        assert_eq!(
            check(maximum, &[Keep; MAX_ACTIONS]).unwrap().actions,
            MAX_ACTIONS
        );
        assert_eq!(check(maximum, &[Keep; MAX_ACTIONS + 1]), Err(ActionLimit));
    }

    #[test]
    fn vacation_and_redirects_are_checked_as_one_batch() -> Result<(), Denial> {
        let s = live();
        let mut guard = Guard::new(s.binding)?;
        let envelope = Envelope {
            hop_count: 1,
            prior_forwarders: Some(&["prior@home.test"]),
            ..ORIGINAL
        };
        for (last, denial) in [
            (Redirect("PRIOR@Home.test"), RedirectLoop),
            (Vacation, VacationLimit),
        ] {
            let actions = [Vacation, LOCAL, last];
            assert_eq!(
                guard.evaluate(&s, envelope, &actions, 20, |_| Ok(())),
                Err(denial)
            );
        }
        // Neither rejected suffix may advance the script's clock.
        assert_eq!(
            guard.evaluate(&s, envelope, &[Vacation, LOCAL], 10, |_| Ok(()))?,
            Counts {
                actions: 2,
                redirects: 1,
                vacation: 1,
                ..Counts::default()
            }
        );
        Ok(())
    }

    #[test]
    fn only_exact_external_grants_and_valid_dns_mailboxes() {
        let external = Redirect("other@PARTNER.test");
        assert_eq!(check(POLICY, &[LOCAL, external]), Err(ExternalDenied));
        let open = Policy {
            allowed_external_domains: &["Partner.test"],
            ..POLICY
        };
        assert_eq!(check(open, &[LOCAL, external]).unwrap().redirects, 2);
        for address in [
            "x@sub.home.test",
            "x@sub.partner.test",
            "x@partner.test.evil",
            "x@notpartner.test",
        ] {
            assert_eq!(check(open, &[Redirect(address)]), Err(ExternalDenied));
        }
        for address in [
            "x..y@home.test",
            "a@@home.test",
            "x@home.test ",
            "a@home.test,b@home.test",
            "X <x@home.test>",
            "a@home.test.",
            "x@xn--a.test",
            "x@127.1",
            "a@0x7f.1",
            "x@0177.0.0.1",
            "x@8.8.8.8",
            "a@[::1]",
            "a@x.0XFF",
            "a@home%2etest",
        ] {
            assert_eq!(check(open, &[Redirect(address)]), Err(InvalidAddress));
        }
    }

    #[test]
    fn trace_must_be_complete_bounded_and_acyclic() {
        let run = |path: Option<&[&str]>, hop_count, action| {
            let env = Envelope {
                prior_forwarders: path,
                hop_count,
                ..ORIGINAL
            };
            POLICY.check_actions(env, &[action])
        };
        assert_eq!(run(None, 0, LOCAL), Err(InvalidTrace));
        assert_eq!(run(Some(&[]), usize::MAX, LOCAL), Err(InvalidTrace));
        assert_eq!(run(Some(&["OWNER@HOME.test"]), 1, LOCAL), Err(RedirectLoop));
        assert_eq!(
            run(Some(&["a@home.test", "A@home.test"]), 2, LOCAL),
            Err(RedirectLoop)
        );
        assert_eq!(
            run(Some(&["list+news@HOME.test"]), 1, LOCAL),
            Err(RedirectLoop)
        );
        assert_eq!(
            check(POLICY, &[Redirect("OWNER@HOME.TEST")]),
            Err(RedirectLoop)
        );
        assert_eq!(
            check(POLICY, &[LOCAL, Redirect("list+news@home.TEST")]),
            Err(RedirectLoop)
        );
        let addresses: Vec<_> = (0..MAX_HOPS).map(|n| format!("box{n}@home.test")).collect();
        let mut trace: Vec<_> = addresses.iter().map(String::as_str).collect();
        assert_eq!(run(Some(&trace), trace.len(), LOCAL), Err(HopLimit));
        trace.pop();
        assert_eq!(run(Some(&trace), trace.len(), LOCAL).unwrap().redirects, 1);
    }

    #[test]
    fn controls_fillers_and_invisible_text_are_never_stripped() {
        for ch in [
            '\0',
            '\r',
            '\n',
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
            '\u{200b}',
            '\u{200d}',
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
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("a{ch}b");
            assert_eq!(check(POLICY, &[FileInto(&text)]), Err(InvalidFolder));
            assert_eq!(
                check(
                    POLICY,
                    &[AddHeader {
                        name: "X-Team-Flag",
                        value: &text
                    }]
                ),
                Err(InvalidHeader)
            );
            let address = format!("{text}@home.test");
            assert_eq!(check(POLICY, &[Redirect(&address)]), Err(InvalidAddress));
        }
        for folder in [" ", "a\tb", &"a".repeat(MAX_FOLDER_BYTES + 1)] {
            assert_eq!(check(POLICY, &[FileInto(folder)]), Err(InvalidFolder));
        }
        for (name, value) in [
            ("X-Team-Flag", " \t"),
            ("X-Team-Flag", &"x".repeat(headers::MAX_LINE_BYTES)),
            ("X-Team-\tFlag", "ok"),
            ("X-Loop", "ok"),
            ("From", "ok"),
        ] {
            assert_eq!(
                check(POLICY, &[AddHeader { name, value }]),
                Err(InvalidHeader)
            );
        }
        assert_eq!(
            check(POLICY, &[HEADER, FileInto("研究 Projects")])
                .unwrap()
                .actions,
            2
        );
    }

    #[test]
    fn diagnostics_contain_only_counts_or_fixed_reasons() {
        let batch = [Redirect("secret@home.test"), FileInto("sensitive")];
        assert_eq!(
            format!("{:?}", check(POLICY, &batch)),
            "Ok(Counts { actions: 2, redirects: 1, fileinto: 1, addheader: 0, vacation: 0 })"
        );
        assert_eq!(
            format!("{:?}", check(POLICY, &[Redirect("private@outside.test")])),
            "Err(ExternalDenied)"
        );
    }
}

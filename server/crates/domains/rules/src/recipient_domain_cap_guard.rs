//! Preflight one transport rule's complete expanded envelope before signing.
//! Share one guard across branches and retries for the same message and rule.
//! Resolve aliases and groups first, including all blind copies. The caller
//! owns rule authorization, forwarding policy, durable replay protection and
//! enqueue. A denial aborts the whole batch.
#![forbid(unsafe_code)]

use crate::auto_reply_suppression_guard::manual_submission;
use crate::header_stamp_guard::{MAX_HEADERS, MAX_HEADER_BYTES, MAX_LINE_BYTES};
pub use crate::recipient_expand_cap::MAX_ROOTS as MAX_RAW_RECIPIENTS;
pub use crate::rule_action_throttle::{Trigger, MAX_DELIVERIES_PER_TRIGGER as MAX_EXTERNAL};
use crate::sender_domain_guard::{DomainRule, Policy as DomainPolicy, MAX_DOMAINS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeSet, HashMap, HashSet};

const WRITE: &[&str] = &["security.write", "compliance.write"];

/// Trusted ingress identity, independent of message headers.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub trigger: Trigger,
    pub message_id: [u8; 16],
}

/// Live server policy for this rule. Use exact verified tenant domains.
/// Validity starts at a nonnegative Unix second and excludes the end.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub trigger: Trigger,
    pub internal_domains: &'a [&'a str],
    /// Distinct external mailboxes across the entire rule, 1..=MAX_EXTERNAL.
    pub max_external: usize,
    /// Distinct external mailboxes at any one exact domain, 1..=max_external.
    pub max_per_domain: usize,
    pub valid_from: i64,
    pub valid_for_secs: u32,
}

/// Terminal restrictions on this delivery and its originating authority.
/// Supply verified evidence only. Incomplete evidence must stop delivery.
#[derive(Clone, Copy)]
pub struct Fences {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub revoked: bool,
    pub suspended: bool,
    pub wiped: bool,
    pub cloned: bool,
    pub replay: bool,
}

/// Preserve duplicate unfolded headers until evaluation. Never infer
/// envelope targets or authority from them.
pub struct Batch<'a> {
    pub binding: Binding,
    pub fences: Fences,
    pub recipients: &'a [&'a str],
    pub headers: &'a mut Vec<(String, String)>,
}

/// Deliver only these first occurrences from the unchanged envelope, using
/// the sanitized header block. No message content is retained.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Plan {
    pub recipient_indices: Vec<usize>,
    pub external_recipients: usize,
    pub external_domains: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    LegalHold,
    Immutable,
    Locked,
    Revoked,
    Suspended,
    Wiped,
    Cloned,
    Replay,
    LoopHeader,
    InvalidTime,
    InvalidPolicy,
    InvalidHeaders,
    InvalidEnvelope,
    InvalidRecipient,
    ExternalLimit,
    DomainLimit,
    Capacity,
}

struct Access<'a> {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonated: bool,
    agent: bool,
    user_domain: Option<i64>,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    sod: Option<&'a BTreeSet<String>>,
}

impl Access<'_> {
    fn require_direct_user(
        &self,
        tenant: i64,
        has_write: impl FnOnce(&[&str], bool) -> bool,
    ) -> Result<(), Denial> {
        if self.guest
            || self.impersonated
            || self.agent
            || self.user.1 == Generation(0)
            || self.admin != self.user
            || tenant <= 0
            || self.user_domain != Some(tenant)
            || self.admin_scope.is_some_and(|id| id != tenant)
            || self.roles == 0
            || !self.unconfined
            || self
                .sod
                .is_some_and(|classes| classes.len() != 1 || !classes.contains("security"))
        {
            return Err(Denial::Forbidden);
        }
        // An unrelated unrestricted assignment cannot widen an OU-only grant.
        if !has_write(WRITE, self.roles > 1 || self.admin_scope.is_none()) {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

pub struct Guard {
    binding: Binding,
    stopped: Option<Denial>,
}

impl Guard {
    pub fn new(binding: Binding) -> Result<Self, Denial> {
        if binding.trigger.tenant_id <= 0
            || binding.trigger.rule_id <= 0
            || binding.message_id == [0; 16]
        {
            return Err(Denial::InvalidScope);
        }
        Ok(Self {
            binding,
            stopped: None,
        })
    }

    /// Record terminal evidence even when authorization or policy is unavailable.
    /// A different delivery can neither inspect nor change this guard's state.
    pub fn observe(&mut self, batch: &Batch<'_>) -> Result<(), Denial> {
        if batch.binding != self.binding {
            return Err(Denial::InvalidScope);
        }
        if let Some(reason) = self.stopped {
            return Err(reason);
        }
        let fences = batch.fences;
        let reason = if fences.legal_hold {
            Denial::LegalHold
        } else if fences.immutable {
            Denial::Immutable
        } else if fences.locked {
            Denial::Locked
        } else if fences.revoked {
            Denial::Revoked
        } else if fences.suspended {
            Denial::Suspended
        } else if fences.wiped {
            Denial::Wiped
        } else if fences.cloned {
            Denial::Cloned
        } else if fences.replay {
            Denial::Replay
        } else if batch.headers.len() > MAX_HEADERS {
            return Err(Denial::InvalidHeaders);
        } else if loop_headers(batch.headers) {
            Denial::LoopHeader
        } else {
            return Ok(());
        };
        self.stopped = Some(reason);
        Err(reason)
    }

    /// Use both sealed principals from the same live admission. Pass None on
    /// incomplete policy evidence. Success consumes this rule invocation and
    /// removes every Bcc and Resent-Bcc field, including on internal copies.
    pub fn evaluate(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        batch: Batch<'_>,
        live: Option<&Policy<'_>>,
        now: i64,
    ) -> Result<Plan, Denial> {
        self.admit(batch, live, now, |tenant| {
            let access = Access {
                user: (user.user(), user.generation()),
                admin: (admin.actor(), admin.generation()),
                guest: user.is_guest(),
                impersonated: user.impersonator().is_some(),
                agent: user.agent_grant_id().is_some(),
                user_domain: user.domain_id(),
                admin_scope: admin.enforced_domain_scope(),
                roles: admin.role_group_ids().len(),
                unconfined: admin.is_unconfined(),
                sod: admin.sod_enforced().then(|| admin.active_sod_classes()),
            };
            access.require_direct_user(tenant, |required, global| {
                admin.require_any_permission(required).is_ok()
                    && (!global || admin.global_any(required))
            })
        })
    }

    fn admit(
        &mut self,
        batch: Batch<'_>,
        live: Option<&Policy<'_>>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Plan, Denial> {
        self.observe(&batch)?;
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        let policy = live.ok_or(Denial::InvalidPolicy)?;
        if policy.trigger != self.binding.trigger {
            return Err(Denial::InvalidScope);
        }
        policy.check_limits(now)?;
        if !(1..=MAX_RAW_RECIPIENTS).contains(&batch.recipients.len()) {
            return Err(Denial::InvalidEnvelope);
        }
        authorize(self.binding.trigger.tenant_id)?;
        check_headers(batch.headers)?;
        let plan = policy.plan(batch.recipients)?;
        // Nothing fallible after this point. A rule cannot opt out of stripping.
        batch.headers.retain(|(name, _)| {
            !name.eq_ignore_ascii_case("Bcc") && !name.eq_ignore_ascii_case("Resent-Bcc")
        });
        self.stopped = Some(Denial::Replay);
        Ok(plan)
    }
}

impl Policy<'_> {
    fn check_limits(&self, now: i64) -> Result<(), Denial> {
        if !(1..=MAX_EXTERNAL).contains(&self.max_external)
            || !(1..=self.max_external).contains(&self.max_per_domain)
            || !(1..=MAX_DOMAINS).contains(&self.internal_domains.len())
            || self.valid_from < 0
            || self.valid_for_secs == 0
        {
            return Err(Denial::InvalidPolicy);
        }
        let end = self
            .valid_from
            .checked_add(i64::from(self.valid_for_secs))
            .ok_or(Denial::InvalidPolicy)?;
        if !(self.valid_from..end).contains(&now) {
            return Err(Denial::InvalidTime);
        }
        Ok(())
    }

    fn plan(&self, recipients: &[&str]) -> Result<Plan, Denial> {
        use Denial::*;
        let tenant = self.trigger.tenant_id;
        for domain in self.internal_domains {
            validate_domain(tenant, domain).map_err(|_| InvalidPolicy)?;
        }
        let mut seen = HashSet::new();
        let mut recipient_indices = Vec::new();
        seen.try_reserve(recipients.len()).map_err(|_| Capacity)?;
        recipient_indices
            .try_reserve_exact(recipients.len())
            .map_err(|_| Capacity)?;
        for (index, &address) in recipients.iter().enumerate() {
            if seen.insert(mailbox(tenant, address)?) {
                recipient_indices.push(index);
            }
        }

        // Borrow canonical domain keys from the bounded set of unique mailboxes.
        let mut counts = HashMap::<&str, usize>::new();
        counts
            .try_reserve(seen.len().min(self.max_external))
            .map_err(|_| Capacity)?;
        let mut external_recipients = 0usize;
        for address in &seen {
            let (_, domain) = address.split_once('@').ok_or(InvalidRecipient)?;
            if self
                .internal_domains
                .iter()
                .any(|name| name.eq_ignore_ascii_case(domain))
            {
                continue;
            }
            external_recipients = external_recipients
                .checked_add(1)
                .filter(|&n| n <= self.max_external)
                .ok_or(ExternalLimit)?;
            let count = counts.entry(domain).or_default();
            *count = count.checked_add(1).ok_or(Capacity)?;
        }
        if counts.values().any(|&n| n > self.max_per_domain) {
            return Err(DomainLimit);
        }
        Ok(Plan {
            recipient_indices,
            external_recipients,
            external_domains: counts.len(),
        })
    }
}

fn validate_domain(tenant: i64, domain: &str) -> Result<(), Denial> {
    // The shared ASCII DNS grammar excludes escapes and numeric hosts. Authz
    // applies the same special-host parser as url::Host::parse for A-labels.
    DomainPolicy::new(tenant, &[DomainRule::Exact(domain)], &[], &[])
        .map(|_| ())
        .map_err(|_| Denial::InvalidRecipient)
}

fn mailbox(tenant: i64, address: &str) -> Result<String, Denial> {
    if address.len() > 254 {
        return Err(Denial::InvalidRecipient);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidRecipient)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_~".contains(&b))
        })
    {
        return Err(Denial::InvalidRecipient);
    }
    validate_domain(tenant, domain)?;
    let mut key = String::new();
    key.try_reserve_exact(address.len())
        .map_err(|_| Denial::Capacity)?;
    key.push_str(address);
    key.make_ascii_lowercase();
    Ok(key)
}

// As in mailflow_loop_depth_guard, original headers can veto a pass but
// cannot prove a trusted hop. This batch has no authorized prior hops.
fn loop_headers(headers: &[(String, String)]) -> bool {
    const MARKERS: &[&str] = &[
        "X-Loop",
        crate::transport_redirect_loop_hdr_guard::HEADER,
        "X-Setjoin-Loop",
        "X-Setjoin-Rule-Loop",
        "X-Setjoin-Mailflow-Loop",
        "X-Setjoin-Transport-Loop",
        "X-Setjoin-Transport-Rule-Loop",
        "X-Setjoin-Transport-Rule-Hop",
        "X-MS-Exchange-Transport-EndToEndLatency",
        "X-MS-Exchange-Transport-Rules-Loop",
        "X-MS-Exchange-Inbox-Rules-Loop",
        "X-MS-Exchange-ForwardingLoop",
    ];
    let mut seen_auto = false;
    for (name, value) in headers {
        if MARKERS.iter().any(|key| name.eq_ignore_ascii_case(key)) {
            return true;
        }
        if name.eq_ignore_ascii_case("Auto-Submitted") {
            if seen_auto || value.len() > MAX_LINE_BYTES || !manual_submission(value) {
                return true;
            }
            seen_auto = true;
        }
        if name.eq_ignore_ascii_case("Return-Path")
            && value.len() <= MAX_LINE_BYTES
            && value
                .trim_matches([' ', '\t'])
                .strip_prefix('<')
                .and_then(|path| path.strip_suffix('>'))
                .is_some_and(|path| path.trim_matches([' ', '\t']).is_empty())
        {
            return true;
        }
    }
    false
}

fn forbidden(c: char) -> bool {
    (c.is_control() && c != '\t')
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}')
}

fn check_headers(headers: &[(String, String)]) -> Result<(), Denial> {
    let mut remaining = MAX_HEADER_BYTES;
    for (name, value) in headers {
        // Account for ": " in the line and CRLF in the block.
        let line = name
            .len()
            .checked_add(2)
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_LINE_BYTES)
            .ok_or(Denial::InvalidHeaders)?;
        remaining = remaining
            .checked_sub(line)
            .and_then(|n| n.checked_sub(2))
            .ok_or(Denial::InvalidHeaders)?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
            || value.chars().any(forbidden)
        {
            return Err(Denial::InvalidHeaders);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Denial::*;
    use super::*;

    const BINDING: Binding = Binding {
        trigger: Trigger {
            tenant_id: 7,
            rule_id: 4,
        },
        message_id: [1; 16],
    };
    const POLICY: Policy<'static> = Policy {
        trigger: BINDING.trigger,
        internal_domains: &["Office.test"],
        max_external: 3,
        max_per_domain: 2,
        valid_from: 0,
        valid_for_secs: 60,
    };

    fn batch<'a>(headers: &'a mut Vec<(String, String)>, recipients: &'a [&'a str]) -> Batch<'a> {
        Batch {
            binding: BINDING,
            fences: Fences {
                legal_hold: false,
                immutable: false,
                locked: false,
                revoked: false,
                suspended: false,
                wiped: false,
                cloned: false,
                replay: false,
            },
            recipients,
            headers,
        }
    }

    fn check(policy: &Policy<'_>, recipients: &[&str]) -> Result<Plan, Denial> {
        Guard::new(BINDING)?.admit(batch(&mut vec![], recipients), Some(policy), 0, |_| Ok(()))
    }

    fn access() -> Result<Access<'static>, Denial> {
        let identity = (ActorId::new(3).map_err(|_| Forbidden)?, Generation(1));
        Ok(Access {
            user: identity,
            admin: identity,
            guest: false,
            impersonated: false,
            agent: false,
            user_domain: Some(7),
            admin_scope: Some(7),
            roles: 1,
            unconfined: true,
            sod: None,
        })
    }

    #[test]
    fn direct_identity_and_tenant_precede_grants() -> Result<(), Denial> {
        let a = access()?;
        let zero = (a.user.0, Generation(0));
        let mut called = false;
        for invalid in [
            Access { guest: true, ..a },
            Access {
                impersonated: true,
                ..a
            },
            Access { agent: true, ..a },
            Access {
                user: zero,
                admin: zero,
                ..a
            },
            Access {
                admin: (a.user.0, Generation(2)),
                ..a
            },
            Access {
                admin: (ActorId::new(4).map_err(|_| Forbidden)?, a.user.1),
                ..a
            },
            Access {
                user_domain: None,
                admin_scope: None,
                ..a
            },
            Access {
                user_domain: Some(8),
                admin_scope: None,
                ..a
            },
            Access {
                admin_scope: Some(8),
                ..a
            },
            Access { roles: 0, ..a },
            Access {
                unconfined: false,
                ..a
            },
        ] {
            assert_eq!(
                invalid.require_direct_user(7, |_, _| {
                    called = true;
                    true
                }),
                Err(Forbidden)
            );
        }
        assert!(!called);
        Ok(())
    }

    #[test]
    fn exact_security_class_and_unconfined_write_required() -> Result<(), Denial> {
        let security = BTreeSet::from(["security".to_owned()]);
        let a = Access {
            sod: Some(&security),
            ..access()?
        };
        for wrong in [
            vec![],
            vec!["Security"],
            vec!["audit"],
            vec!["system"],
            vec!["security", "audit"],
        ] {
            let classes = wrong.into_iter().map(String::from).collect();
            let denied = Access {
                sod: Some(&classes),
                ..a
            };
            assert_eq!(denied.require_direct_user(7, |_, _| true), Err(Forbidden));
        }
        for permission in [
            "security.write",
            "compliance.write",
            "mail.pipeline",
            "*",
            "security.read",
        ] {
            assert_eq!(
                a.require_direct_user(7, |required, global| !global
                    && required.contains(&permission))
                    .is_ok(),
                matches!(permission, "security.write" | "compliance.write")
            );
        }
        for admin_scope in [None, Some(7)] {
            let multi = Access {
                roles: 2,
                admin_scope,
                ..a
            };
            assert_eq!(
                multi.require_direct_user(7, |_, global| !global),
                Err(Forbidden)
            );
            multi.require_direct_user(7, |required, global| {
                global && required == ["security.write", "compliance.write"]
            })?;
        }
        Ok(())
    }

    #[test]
    fn terminal_evidence_only_latches_for_its_binding() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING)?;
        let mut headers = vec![];
        let mut evidence = batch(&mut headers, &[]);
        evidence.fences.legal_hold = true;
        evidence.fences.revoked = true;
        for foreign in [
            Binding {
                message_id: [2; 16],
                ..BINDING
            },
            Binding {
                trigger: Trigger {
                    rule_id: 5,
                    ..BINDING.trigger
                },
                ..BINDING
            },
            Binding {
                trigger: Trigger {
                    tenant_id: 8,
                    ..BINDING.trigger
                },
                ..BINDING
            },
        ] {
            evidence.binding = foreign;
            assert_eq!(guard.observe(&evidence), Err(InvalidScope));
        }
        evidence.binding = BINDING;
        let mut called = false;
        assert_eq!(
            guard.admit(evidence, None, -1, |_| {
                called = true;
                Err(Forbidden)
            }),
            Err(LegalHold)
        );
        assert!(!called);
        let mut clean = batch(&mut headers, &["a@office.test"]);
        clean.binding.message_id = [2; 16];
        assert_eq!(guard.observe(&clean), Err(InvalidScope));
        clean.binding = BINDING;
        assert_eq!(
            guard.admit(clean, Some(&POLICY), 0, |_| Ok(())),
            Err(LegalHold)
        );

        for reason in [Immutable, Locked, Revoked, Suspended, Wiped, Cloned, Replay] {
            let mut guard = Guard::new(BINDING)?;
            let mut evidence = batch(&mut headers, &[]);
            evidence.fences.immutable = reason == Immutable;
            evidence.fences.locked = reason == Locked;
            evidence.fences.revoked = matches!(reason, Revoked | Immutable | Locked);
            evidence.fences.suspended = reason == Suspended;
            evidence.fences.wiped = reason == Wiped;
            evidence.fences.cloned = reason == Cloned;
            evidence.fences.replay = reason == Replay;
            assert_eq!(guard.observe(&evidence), Err(reason));
            assert_eq!(
                guard.admit(batch(&mut headers, &[]), None, -1, |_| Err(Forbidden)),
                Err(reason)
            );
        }
        Ok(())
    }

    #[test]
    fn invalid_binding_time_and_limits_do_not_consume_the_invocation() -> Result<(), Denial> {
        for invalid in [
            Binding {
                message_id: [0; 16],
                ..BINDING
            },
            Binding {
                trigger: Trigger {
                    rule_id: 0,
                    ..BINDING.trigger
                },
                ..BINDING
            },
            Binding {
                trigger: Trigger {
                    tenant_id: -1,
                    ..BINDING.trigger
                },
                ..BINDING
            },
        ] {
            assert!(matches!(Guard::new(invalid), Err(InvalidScope)));
        }
        let mut guard = Guard::new(BINDING)?;
        let mut called = false;
        let mut run = |live: Option<&Policy<'_>>, now| {
            guard.admit(
                batch(&mut vec![], &["a@office.test"]),
                live,
                now,
                |tenant| {
                    called = true;
                    assert_eq!(tenant, 7);
                    Ok(())
                },
            )
        };
        assert_eq!(run(None, 0), Err(InvalidPolicy));
        for trigger in [
            Trigger {
                tenant_id: 8,
                ..POLICY.trigger
            },
            Trigger {
                rule_id: 8,
                ..POLICY.trigger
            },
        ] {
            assert_eq!(
                run(Some(&Policy { trigger, ..POLICY }), 0),
                Err(InvalidScope)
            );
        }
        for now in [-1, 60, i64::MAX] {
            assert_eq!(run(Some(&POLICY), now), Err(InvalidTime));
        }
        assert_eq!(
            run(
                Some(&Policy {
                    valid_from: 1,
                    ..POLICY
                }),
                0
            ),
            Err(InvalidTime)
        );
        for policy in [
            Policy {
                valid_from: -1,
                ..POLICY
            },
            Policy {
                valid_from: i64::MAX,
                ..POLICY
            },
            Policy {
                valid_for_secs: 0,
                ..POLICY
            },
            Policy {
                max_external: 0,
                ..POLICY
            },
            Policy {
                max_external: MAX_EXTERNAL + 1,
                ..POLICY
            },
            Policy {
                max_per_domain: 0,
                ..POLICY
            },
            Policy {
                max_per_domain: 4,
                ..POLICY
            },
            Policy {
                internal_domains: &[],
                ..POLICY
            },
            Policy {
                internal_domains: &["local.test"; MAX_DOMAINS + 1],
                ..POLICY
            },
        ] {
            assert_eq!(run(Some(&policy), 0), Err(InvalidPolicy));
        }
        assert!(!called);
        let _plan = guard.admit(
            batch(&mut vec![], &["a@office.test"]),
            Some(&POLICY),
            59,
            |_| Ok(()),
        )?;
        assert_eq!(
            guard.admit(batch(&mut vec![], &[]), None, -1, |_| Ok(())),
            Err(Replay)
        );
        Ok(())
    }

    #[test]
    fn exact_internal_names_and_case_folded_mailboxes_share_one_rule_budget() {
        let recipients = [
            "First@Office.TEST",
            "first@OFFICE.test",
            "One+tag@Partner.test",
            "one+TAG@PARTNER.TEST",
            "one@partner.TEST",
            "a@sub.office.test",
        ];
        assert_eq!(
            check(&POLICY, &recipients),
            Ok(Plan {
                recipient_indices: vec![0, 2, 4, 5],
                external_recipients: 3,
                external_domains: 2,
            })
        );
        assert_eq!(
            check(&POLICY, &["a@x.test", "b@X.TEST", "c@X.test"]),
            Err(DomainLimit)
        );
        assert_eq!(
            check(&POLICY, &["a@a.test", "b@b.test", "c@c.test", "d@d.test"]),
            Err(ExternalLimit)
        );
        assert_eq!(
            check(
                &POLICY,
                &[
                    "a@office.test",
                    "b@OFFICE.test",
                    "c@office.test",
                    "d@office.test"
                ]
            )
            .map(|p| p.external_recipients),
            Ok(0)
        );
        assert_eq!(
            check(&POLICY, &["a@xn--bcher-kva.test", "A@XN--BCHER-KVA.TEST"])
                .map(|p| p.external_recipients),
            Ok(1)
        );
    }

    #[test]
    fn raw_and_distinct_bounds_are_inclusive_and_never_truncate() {
        assert_eq!(check(&POLICY, &[]), Err(InvalidEnvelope));
        assert_eq!(
            check(&POLICY, &["a@x.test"; MAX_RAW_RECIPIENTS + 1]),
            Err(InvalidEnvelope)
        );
        assert_eq!(
            check(&POLICY, &["a@x.test"; MAX_RAW_RECIPIENTS]).map(|p| p.external_recipients),
            Ok(1)
        );
        let policy = Policy {
            max_external: MAX_EXTERNAL,
            max_per_domain: MAX_EXTERNAL,
            ..POLICY
        };
        let names: Vec<_> = (0..MAX_EXTERNAL)
            .map(|n| format!("box{n}@remote.test"))
            .collect();
        let mut addresses: Vec<_> = names.iter().map(String::as_str).collect();
        addresses.push("BOX0@REMOTE.TEST");
        assert_eq!(
            check(&policy, &addresses).map(|p| p.external_recipients),
            Ok(MAX_EXTERNAL)
        );
        addresses.push("more@remote.test");
        assert_eq!(check(&policy, &addresses), Err(ExternalLimit));
        addresses.push("bad");
        assert_eq!(check(&policy, &addresses), Err(InvalidRecipient));
    }

    #[test]
    fn strip_all_blind_fields_only_after_complete_success() -> Result<(), Denial> {
        let mut headers = vec![
            ("Bcc".into(), "blind@remote.test".into()),
            ("Subject".into(), "private\ttext".into()),
            ("rEsEnt-BcC".into(), "other@remote.test".into()),
            ("bCC".into(), String::new()),
            ("X-Bcc-Info".into(), "kept".into()),
        ];
        let original = headers.clone();
        let targets = ["a@remote.test", "blind@remote.test", "other@REMOTE.TEST"];
        let mut guard = Guard::new(BINDING)?;
        assert_eq!(
            guard.admit(batch(&mut headers, &targets), Some(&POLICY), 0, |_| Err(
                Forbidden
            )),
            Err(Forbidden)
        );
        assert_eq!(
            guard.admit(batch(&mut headers, &targets), Some(&POLICY), 0, |_| Ok(())),
            Err(DomainLimit)
        );
        assert_eq!(headers, original);
        let policy = Policy {
            max_per_domain: 3,
            ..POLICY
        };
        let plan = guard.admit(batch(&mut headers, &targets), Some(&policy), 0, |_| Ok(()))?;
        assert_eq!(
            format!("{plan:?}"),
            "Plan { recipient_indices: [0, 1, 2], external_recipients: 3, external_domains: 1 }"
        );
        assert_eq!(
            headers,
            [
                ("Subject".into(), "private\ttext".into()),
                ("X-Bcc-Info".into(), "kept".into())
            ]
        );
        assert_eq!(
            format!("{:?}", check(&POLICY, &targets)),
            "Err(DomainLimit)"
        );
        Ok(())
    }

    #[test]
    fn loop_fields_veto_even_empty_values_and_cannot_be_removed_on_retry() -> Result<(), Denial> {
        for name in [
            "x-LoOp",
            "x-Setjoin-Loop-Hop",
            "X-Setjoin-RULE-Loop",
            "X-Setjoin-Transport-Rule-Hop",
            "x-setjoin-transport-rule-loop",
            "X-MS-Exchange-ForwardingLoop",
            "X-MS-Exchange-Inbox-Rules-Loop",
        ] {
            let mut headers = vec![("Bcc".into(), String::new()), (name.into(), String::new())];
            let mut guard = Guard::new(BINDING)?;
            assert_eq!(
                guard.admit(batch(&mut headers, &[]), None, -1, |_| Err(Forbidden)),
                Err(LoopHeader)
            );
            assert_eq!(headers.len(), 2);
            headers.pop();
            assert_eq!(
                guard.admit(
                    batch(&mut headers, &["a@office.test"]),
                    Some(&POLICY),
                    0,
                    |_| Ok(())
                ),
                Err(LoopHeader)
            );
        }
        Ok(())
    }

    #[test]
    fn ambiguous_submission_blocks_fanout_before_header_edits() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING)?;
        let mut headers = vec![
            ("Bcc".into(), "a@office.test".into()),
            ("Auto-Submitted".into(), "no; auto-replied".into()),
        ];
        let targets = ["a@office.test"];
        let original = headers.clone();
        assert_eq!(
            guard.admit(batch(&mut headers, &targets), Some(&POLICY), 0, |_| Ok(())),
            Err(LoopHeader)
        );
        assert_eq!(headers, original);
        headers.pop();
        assert_eq!(
            guard.observe(&batch(&mut headers, &targets)),
            Err(LoopHeader)
        );
        Ok(())
    }

    #[test]
    fn auto_responses_and_null_paths_suppress_fanout() {
        let manual = (
            "Auto-Submitted".to_owned(),
            "\tNO ; reason=manual".to_owned(),
        );
        assert!(!loop_headers(std::slice::from_ref(&manual)));
        assert!(loop_headers(&[manual.clone(), manual]));
        for (name, value) in [
            ("Auto-Submitted", "auto-generated"),
            ("aUto-SUbmitted", "auto-replied; reason=away"),
            ("Return-Path", " \t< >"),
        ] {
            assert!(loop_headers(&[(name.into(), value.into())]));
        }
    }

    #[test]
    fn reject_ambiguous_mailboxes_hosts_and_invisible_text() {
        for address in [
            "",
            "@x.test",
            "a..b@x.test",
            "a@@x.test",
            "a@localhost",
            "a@x.test.",
            "a@x%2etest",
            "a@-bad.test",
            "a@xn--a.test",
            "a@127.1",
            "a@0x8.0x8",
            "a@[::1]",
            "a@x.test:25",
            "a@x.test/",
            "a@x.test,b@y.test",
            "a\t@x.test",
            "Name <a@x.test>",
        ] {
            assert_eq!(
                check(&POLICY, &["valid@office.test", address]),
                Err(InvalidRecipient)
            );
        }
        for c in [
            '\0',
            '\r',
            '\n',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0100}',
            '\u{e0fff}',
        ] {
            assert_eq!(
                check_headers(&[("Subject".into(), format!("a{c}b"))]),
                Err(InvalidHeaders)
            );
            let domain = format!("office{c}.test");
            let policy = Policy {
                internal_domains: &["office.test", &domain],
                ..POLICY
            };
            assert_eq!(check(&policy, &["a@office.test"]), Err(InvalidPolicy));
            for address in [format!("a{c}@x.test"), format!("a@{domain}")] {
                assert_eq!(check(&POLICY, &[&address]), Err(InvalidRecipient));
            }
        }
    }

    #[test]
    fn header_budgets_include_stripped_fields() -> Result<(), Denial> {
        let line = ("Bcc".to_owned(), "x".repeat(MAX_LINE_BYTES - 5));
        check_headers(std::slice::from_ref(&line))?;
        for mut headers in [
            vec![("Bcc ".into(), String::new())],
            vec![("Bad:Name".into(), String::new())],
            vec![("Bcc".into(), "x".repeat(MAX_LINE_BYTES - 4))],
            vec![("Bcc".into(), String::new()); MAX_HEADERS + 1],
            vec![line; MAX_HEADERS],
        ] {
            assert_eq!(
                Guard::new(BINDING)?.admit(
                    batch(&mut headers, &["a@office.test"]),
                    Some(&POLICY),
                    0,
                    |_| Ok(())
                ),
                Err(InvalidHeaders)
            );
            assert!(!headers.is_empty());
        }
        Ok(())
    }
}

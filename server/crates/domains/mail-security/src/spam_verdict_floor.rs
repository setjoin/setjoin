//! Stateless preflight for one resolved delivery. Use the live recipient policy,
//! stored mailbox preferences and trusted scanner results, never inbound SCL
//! headers or request-supplied identities. An error must stop delivery.
//! The committing reducer must recheck authorization and the audit binding.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPermissionProof, AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, MessageId, OperationId};

pub const MAX_SAFE_SENDERS: usize = 1024;
const BYPASS: i64 = -1;
const MAX_SCL: i64 = 9;

/// The tenant is the verified user's domain ID. Match the hosted recipient
/// domain separately, including when multiple names resolve to one tenant.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub domain: &'a str,
}

impl Scope<'_> {
    fn covers(self, other: Scope<'_>) -> bool {
        self.tenant_id > 0
            && self.tenant_id == other.tenant_id
            && valid_domain(self.domain)
            && self.domain.eq_ignore_ascii_case(other.domain)
    }
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub scope: Scope<'a>,
    pub allow_user_safe_senders: bool,
    pub allow_admin_override: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    Clear,
    Detected,
    Unknown,
}

/// All three results are independent. DMARC reject means an evaluated
/// rejection of this message, not merely a published p=reject policy.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Verdict {
    pub scl: i64,
    pub malware: Finding,
    pub high_confidence_phish: Finding,
    pub dmarc_reject: Finding,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Message<'a> {
    pub scope: Scope<'a>,
    pub mailbox_id: MailboxId,
    pub message_id: MessageId,
    /// Verified sender for safe-list matching. None cannot match any entry.
    pub sender: Option<&'a str>,
    pub verdict: Verdict,
}

#[derive(Clone, Copy)]
pub enum SafeSender<'a> {
    Mailbox(&'a str),
    Domain(&'a str),
}

pub struct SafeSenders<'a> {
    pub scope: Scope<'a>,
    pub mailbox_id: MailboxId,
    pub entries: &'a [SafeSender<'a>],
}

/// A verified approval specifically for bypassing this message's verdict.
/// Bind the original score and every finding, even when the resulting SCL
/// would be identical. Preserve the exact stored message snapshot.
#[derive(Clone, Copy)]
pub struct OverrideAudit<'a> {
    pub audit_id: i64,
    pub actor: ActorId,
    pub generation: Generation,
    pub operation: OperationId,
    pub message: Message<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    OutsideScope,
    InvalidSender,
    InvalidSafeList,
    UnknownVerdict,
    OverrideForbidden,
    InvalidAudit,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Continue ordinary spam processing with the clamped score.
    Scored,
    SafeSender,
    Quarantine,
    Reject,
    AdminOverride,
}

#[must_use = "enforce the action even when ordinary spam filtering is disabled"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub scl: i64,
    pub action: Action,
}

fn valid_domain(value: &str) -> bool {
    value.len() <= 253
        && value.contains('.')
        && value.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && matches!(url::Host::parse(value), Ok(url::Host::Domain(_)))
}

// Accept only bare ASCII dot-atoms and DNS names. No display names, quoted
// strings, address literals, wildcard expansion or implicit subdomains.
fn mailbox_domain(address: &str) -> Option<&str> {
    if address.len() > 254 {
        return None;
    }
    let (local, domain) = address.split_once('@')?;
    (local.len() <= 64
        && local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        && valid_domain(domain))
    .then_some(domain)
}

fn validate<'a>(policy: Policy<'_>, message: Message<'a>) -> Result<Option<&'a str>, Denial> {
    if !policy.scope.covers(message.scope) {
        return Err(Denial::OutsideScope);
    }
    let verdict = message.verdict;
    if [
        verdict.malware,
        verdict.high_confidence_phish,
        verdict.dmarc_reject,
    ]
    .contains(&Finding::Unknown)
    {
        return Err(Denial::UnknownVerdict);
    }
    message
        .sender
        .map(|s| mailbox_domain(s).ok_or(Denial::InvalidSender))
        .transpose()
}

impl SafeSenders<'_> {
    fn matches(&self, message: Message<'_>, sender_domain: Option<&str>) -> Result<bool, Denial> {
        if !message.scope.covers(self.scope) || self.mailbox_id != message.mailbox_id {
            return Err(Denial::OutsideScope);
        }
        if self.entries.len() > MAX_SAFE_SENDERS {
            return Err(Denial::InvalidSafeList);
        }
        // Keep validating after a hit. A malformed tail invalidates the list.
        let mut matched = false;
        for &entry in self.entries {
            matched |= match entry {
                SafeSender::Mailbox(address) if mailbox_domain(address).is_some() => message
                    .sender
                    .is_some_and(|s| s.eq_ignore_ascii_case(address)),
                SafeSender::Domain(domain) if valid_domain(domain) => {
                    sender_domain.is_some_and(|s| s.eq_ignore_ascii_case(domain))
                }
                _ => return Err(Denial::InvalidSafeList),
            };
        }
        Ok(matched)
    }
}

/// DMARC rejection takes precedence over quarantine. Both impose SCL 9
/// regardless of the input score, user policy or any safe-sender match.
pub fn combine(
    policy: Policy<'_>,
    message: Message<'_>,
    safe_senders: Option<&SafeSenders<'_>>,
) -> Result<Decision, Denial> {
    let sender_domain = validate(policy, message)?;
    let matched = match safe_senders {
        Some(list) => list.matches(message, sender_domain)?,
        None => false,
    };
    let verdict = message.verdict;
    let (action, scl) = if verdict.dmarc_reject == Finding::Detected {
        (Action::Reject, MAX_SCL)
    } else if verdict.malware == Finding::Detected
        || verdict.high_confidence_phish == Finding::Detected
    {
        (Action::Quarantine, MAX_SCL)
    } else if policy.allow_user_safe_senders && matched {
        (Action::SafeSender, BYPASS)
    } else {
        (Action::Scored, verdict.scl.clamp(BYPASS, MAX_SCL))
    };
    Ok(Decision { scl, action })
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Denial> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Denial::OverrideForbidden);
    }
    Ok(())
}

/// Separate from user preferences. Supply principals from the same request.
/// The trusted lookup must verify live security.write reach to this mailbox
/// owner (including OU restrictions) and read the committed override approval
/// for this operation. Return None for missing, revoked or ambiguous evidence.
pub fn admin_override<'a>(
    policy: Policy<'_>,
    message: Message<'_>,
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    operation: OperationId,
    lookup: impl FnOnce(&AdminPermissionProof, MailboxId, OperationId) -> Option<OverrideAudit<'a>>,
) -> Result<Decision, Denial> {
    require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
    let proof = admin
        .require_any_permission(&crate::SECURITY_WRITE)
        .map_err(|_| Denial::OverrideForbidden)?;
    if proof.sod_enforced() && !admin.active_sod_classes().contains("security") {
        return Err(Denial::OverrideForbidden);
    }
    check_override(
        policy,
        message,
        (user.user(), user.generation(), user.domain_id()),
        (
            proof.actor(),
            proof.generation(),
            proof.enforced_domain_scope(),
        ),
        operation,
        || lookup(&proof, message.mailbox_id, operation),
    )
}

fn check_override<'a>(
    policy: Policy<'_>,
    message: Message<'_>,
    user: (ActorId, Generation, Option<i64>),
    admin: (ActorId, Generation, Option<i64>),
    operation: OperationId,
    lookup: impl FnOnce() -> Option<OverrideAudit<'a>>,
) -> Result<Decision, Denial> {
    let (actor, generation, tenant) = user;
    let (admin_actor, admin_generation, restriction) = admin;
    if !policy.allow_admin_override
        || actor != admin_actor
        || generation.0 == 0
        || generation != admin_generation
        || tenant != Some(policy.scope.tenant_id)
        || restriction.is_some_and(|id| Some(id) != tenant)
    {
        return Err(Denial::OverrideForbidden);
    }
    validate(policy, message)?;
    if operation.0 == [0; 16] {
        return Err(Denial::InvalidAudit);
    }
    let audit = lookup().ok_or(Denial::InvalidAudit)?;
    if audit.audit_id <= 0
        || audit.actor != actor
        || audit.generation != generation
        || audit.operation != operation
        || audit.message != message
    {
        return Err(Denial::InvalidAudit);
    }
    Ok(Decision {
        action: Action::AdminOverride,
        scl: BYPASS,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Finding::{Clear, Detected, Unknown};

    const SCOPE: Scope<'static> = Scope {
        tenant_id: 1,
        domain: "example.test",
    };
    const POLICY: Policy<'static> = Policy {
        scope: SCOPE,
        allow_user_safe_senders: true,
        allow_admin_override: true,
    };
    const OP: OperationId = OperationId([7; 16]);
    const GENERATION: Generation = Generation(2);

    fn message() -> Message<'static> {
        Message {
            scope: SCOPE,
            mailbox_id: MailboxId::new(2).unwrap(),
            message_id: MessageId::new(3).unwrap(),
            sender: Some("Alice+Work@Mail.example.test"),
            verdict: Verdict {
                scl: 6,
                malware: Clear,
                high_confidence_phish: Clear,
                dmarc_reject: Clear,
            },
        }
    }

    fn list<'a>(entries: &'a [SafeSender<'a>]) -> SafeSenders<'a> {
        SafeSenders {
            scope: Scope {
                domain: "EXAMPLE.test",
                ..SCOPE
            },
            mailbox_id: message().mailbox_id,
            entries,
        }
    }

    #[test]
    fn clamps_without_wrapping_and_preserves_in_range_scores() {
        for (raw, scl) in [
            (i64::MIN, -1),
            (-2, -1),
            (-1, -1),
            (0, 0),
            (6, 6),
            (9, 9),
            (10, 9),
            (i64::MAX, 9),
        ] {
            let mut msg = message();
            msg.verdict.scl = raw;
            assert_eq!(
                combine(POLICY, msg, None),
                Ok(Decision {
                    action: Action::Scored,
                    scl
                })
            );
        }
    }

    #[test]
    fn every_protected_combination_beats_both_kinds_of_safe_sender_and_bypass_scl() {
        let mailbox = list(&[SafeSender::Mailbox("alice+work@mail.example.test")]);
        let domain = list(&[SafeSender::Domain("MAIL.example.test")]);
        for (malware, high_confidence_phish, dmarc_reject, action) in [
            (Detected, Clear, Clear, Action::Quarantine),
            (Clear, Detected, Clear, Action::Quarantine),
            (Detected, Detected, Clear, Action::Quarantine),
            (Clear, Clear, Detected, Action::Reject),
            (Detected, Clear, Detected, Action::Reject),
            (Clear, Detected, Detected, Action::Reject),
            (Detected, Detected, Detected, Action::Reject),
        ] {
            for scl in [i64::MIN, -1, 0, 6, 9, i64::MAX] {
                let verdict = Verdict {
                    scl,
                    malware,
                    high_confidence_phish,
                    dmarc_reject,
                };
                let msg = Message {
                    verdict,
                    ..message()
                };
                for safe in [None, Some(&mailbox), Some(&domain)] {
                    assert_eq!(combine(POLICY, msg, safe), Ok(Decision { action, scl: 9 }));
                }
            }
        }
    }

    #[test]
    fn safe_list_matching_is_exact_and_requires_live_policy() {
        let msg = message();
        let disabled = Policy {
            allow_user_safe_senders: false,
            ..POLICY
        };
        let scored = Ok(Decision {
            action: Action::Scored,
            scl: 6,
        });
        for entry in [
            SafeSender::Mailbox("aLICE+work@mail.example.test"),
            SafeSender::Domain("MAIL.EXAMPLE.test"),
        ] {
            let entries = [entry];
            let safe = list(&entries);
            assert_eq!(
                combine(POLICY, msg, Some(&safe)),
                Ok(Decision {
                    action: Action::SafeSender,
                    scl: -1
                })
            );
            assert_eq!(combine(disabled, msg, Some(&safe)), scored);
            assert_eq!(
                combine(
                    POLICY,
                    Message {
                        sender: None,
                        ..msg
                    },
                    Some(&safe)
                ),
                scored
            );
        }
        let misses = list(&[
            SafeSender::Mailbox("alice@mail.example.test"),
            SafeSender::Domain("example.test"),
            SafeSender::Domain("mail.example.test.other"),
        ]);
        assert_eq!(combine(POLICY, msg, Some(&misses)), scored);
    }

    #[test]
    fn validates_limit_and_entire_list_even_after_a_match() {
        let hit = SafeSender::Domain("mail.example.test");
        let entries = [hit; MAX_SAFE_SENDERS + 1];
        let (_, at_limit) = entries.split_first().unwrap();
        assert_eq!(
            combine(POLICY, message(), Some(&list(at_limit))),
            Ok(Decision {
                action: Action::SafeSender,
                scl: -1
            })
        );
        assert_eq!(
            combine(POLICY, message(), Some(&list(&entries))),
            Err(Denial::InvalidSafeList)
        );
        for bad in [
            SafeSender::Domain("*.example.test"),
            SafeSender::Domain("0x7f.0x1"),
            SafeSender::Domain("xn--a.example"),
            SafeSender::Mailbox("a..b@example.test"),
            SafeSender::Mailbox("a@\texample.test"),
            SafeSender::Mailbox("a@host.test\r\n"),
            SafeSender::Mailbox("a\u{200b}@host.test"),
        ] {
            assert_eq!(
                combine(POLICY, message(), Some(&list(&[hit, bad]))),
                Err(Denial::InvalidSafeList)
            );
        }
    }

    #[test]
    fn scope_is_required_even_without_a_list_or_for_a_protected_verdict() {
        let mut msg = message();
        msg.verdict.malware = Detected;
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                domain: "child.example.test",
                ..SCOPE
            },
            Scope {
                domain: "example.test\u{202e}",
                ..SCOPE
            },
        ] {
            assert_eq!(
                combine(Policy { scope, ..POLICY }, msg, None),
                Err(Denial::OutsideScope)
            );
            assert_eq!(
                combine(POLICY, Message { scope, ..msg }, None),
                Err(Denial::OutsideScope)
            );
            let safe = SafeSenders { scope, ..list(&[]) };
            assert_eq!(combine(POLICY, msg, Some(&safe)), Err(Denial::OutsideScope));
        }
        let foreign = SafeSenders {
            mailbox_id: MailboxId::new(9).unwrap(),
            ..list(&[])
        };
        assert_eq!(
            combine(POLICY, msg, Some(&foreign)),
            Err(Denial::OutsideScope)
        );
    }

    #[test]
    fn identical_invalid_scopes_cannot_authorize_delivery_or_override() {
        let record = audit();
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                domain: "0x7f.0x1",
                ..SCOPE
            },
            Scope {
                domain: "xn--a.test",
                ..SCOPE
            },
            Scope {
                domain: "one..test",
                ..SCOPE
            },
        ] {
            let policy = Policy { scope, ..POLICY };
            let msg = Message {
                scope,
                ..record.message
            };
            let user = (record.actor, GENERATION, Some(scope.tenant_id));
            assert_eq!(combine(policy, msg, None), Err(Denial::OutsideScope));
            assert_eq!(
                check_override(policy, msg, user, user, OP, || panic!("invalid scope")),
                Err(Denial::OutsideScope)
            );
        }
    }

    #[test]
    fn denial_diagnostics_never_include_sender_or_invalid_input() {
        for sender in [
            "private@example.test\n",
            "private\u{00ad}@example.test",
            "private@0x7f000001",
            "private@xn--a.example",
        ] {
            let msg = Message {
                sender: Some(sender),
                ..message()
            };
            let denial = combine(POLICY, msg, None).unwrap_err();
            assert_eq!(format!("{denial:?}"), "InvalidSender");
        }
    }

    fn audit() -> OverrideAudit<'static> {
        let mut msg = message();
        msg.verdict.high_confidence_phish = Detected;
        msg.verdict.malware = Detected;
        OverrideAudit {
            audit_id: 8,
            actor: ActorId::new(4).unwrap(),
            generation: GENERATION,
            operation: OP,
            message: msg,
        }
    }

    #[test]
    fn guest_impersonation_and_agent_sessions_cannot_override() {
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, agent) in [
            (true, None, None),
            (false, Some(audit().actor), None),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, agent),
                Err(Denial::OverrideForbidden)
            );
        }
    }

    #[test]
    fn checks_session_scope_and_policy_before_lookup() {
        let record = audit();
        let user = (record.actor, GENERATION, Some(1));
        let global = (record.actor, GENERATION, None);
        for admin in [global, user] {
            assert_eq!(
                check_override(POLICY, record.message, user, admin, OP, || Some(record)),
                Ok(Decision {
                    action: Action::AdminOverride,
                    scl: -1
                })
            );
        }
        let disabled = Policy {
            allow_admin_override: false,
            ..POLICY
        };
        for (policy, session, admin) in [
            (disabled, user, global),
            (POLICY, user, (record.actor, GENERATION, Some(2))),
            (POLICY, user, (ActorId::new(9).unwrap(), GENERATION, None)),
            (POLICY, user, (record.actor, Generation(3), None)),
            (POLICY, global, global),
            (POLICY, (record.actor, GENERATION, Some(2)), global),
        ] {
            assert_eq!(
                check_override(policy, record.message, session, admin, OP, || panic!(
                    "unauthorized lookup"
                )),
                Err(Denial::OverrideForbidden)
            );
        }
    }

    #[test]
    fn missing_or_retargeted_approval_cannot_lower_the_floor() {
        let record = audit();
        let msg = record.message;
        let user = (record.actor, GENERATION, Some(1));
        let attempt =
            |operation, evidence| check_override(POLICY, msg, user, user, operation, || evidence);
        assert_eq!(attempt(OP, None), Err(Denial::InvalidAudit));
        assert_eq!(
            attempt(OperationId([0; 16]), Some(record)),
            Err(Denial::InvalidAudit)
        );
        let mut different_findings = msg;
        different_findings.verdict.malware = Clear;
        let mut changed_score = msg;
        changed_score.verdict.scl = 7;
        for evidence in [
            OverrideAudit {
                audit_id: 0,
                ..record
            },
            OverrideAudit {
                actor: ActorId::new(5).unwrap(),
                ..record
            },
            OverrideAudit {
                generation: Generation(3),
                ..record
            },
            OverrideAudit {
                operation: OperationId([8; 16]),
                ..record
            },
            OverrideAudit {
                message: different_findings,
                ..record
            },
            OverrideAudit {
                message: changed_score,
                ..record
            },
            OverrideAudit {
                message: Message {
                    message_id: MessageId::new(9).unwrap(),
                    ..msg
                },
                ..record
            },
            OverrideAudit {
                message: Message {
                    mailbox_id: MailboxId::new(9).unwrap(),
                    ..msg
                },
                ..record
            },
            OverrideAudit {
                message: Message {
                    scope: Scope {
                        tenant_id: 2,
                        ..SCOPE
                    },
                    ..msg
                },
                ..record
            },
        ] {
            assert_eq!(attempt(OP, Some(evidence)), Err(Denial::InvalidAudit));
        }
    }

    #[test]
    fn incomplete_evidence_blocks_user_and_admin_bypass() {
        let safe = list(&[SafeSender::Domain("mail.example.test")]);
        let record = audit();
        let user = (record.actor, GENERATION, Some(1));
        for (malware, high_confidence_phish, dmarc_reject) in [
            (Unknown, Clear, Clear),
            (Clear, Unknown, Clear),
            (Clear, Clear, Unknown),
        ] {
            let verdict = Verdict {
                scl: -1,
                malware,
                high_confidence_phish,
                dmarc_reject,
            };
            let msg = Message {
                verdict,
                ..message()
            };
            assert_eq!(
                combine(POLICY, msg, Some(&safe)),
                Err(Denial::UnknownVerdict)
            );
            assert_eq!(
                check_override(POLICY, msg, user, user, OP, || Some(OverrideAudit {
                    message: msg,
                    ..record
                })),
                Err(Denial::UnknownVerdict)
            );
        }
    }
}

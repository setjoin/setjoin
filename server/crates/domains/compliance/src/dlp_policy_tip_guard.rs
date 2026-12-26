//! Sender-facing DLP decisions for one classified message. Supply the complete
//! server-side rule snapshot and the incident from dlp_exchange_policy::evaluate
//! without an override. Only the override request may come from the sender.
//! Classifier text, patterns, account numbers and rule names stay upstream.
//!
//! Recheck the live snapshot at send time and commit the audit with the send.
//! Errors deny the operation and are themselves safe denial codes for audit.
#![forbid(unsafe_code)]

use crate::dlp_exchange_policy::{
    validate_override, Action, IncidentReport, OverrideError, OverrideStatus, PolicyTipOverride,
};
use crate::dlp_rule_priority_guard::MAX_ACTIVE_RULES;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::ActorId;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Protection {
    Standard,
    MandatoryCompliance,
    LegalHold,
}

/// Metadata in the same order as the rules supplied to the classifier.
#[derive(Clone, Copy)]
pub struct Rule {
    pub tenant_id: i64,
    pub action: Action,
    pub protection: Protection,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub tenant_id: i64,
    pub sender: ActorId,
    pub rules: &'a [Rule],
    pub incident: &'a IncidentReport,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidIncident,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyTip {
    pub message: &'static str,
    pub can_override: bool,
}

/// Only fixed policy codes and the feedback flag leave the guard. No IDs,
/// counts, confidence scores, match details or justification text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AuditRecord {
    pub action: Action,
    pub protection: Protection,
    pub override_status: OverrideStatus,
}

/// Only the guard constructs a decision. Expose separate user and audit views.
#[must_use]
#[derive(Debug, Eq, PartialEq)]
pub struct Decision {
    audit: AuditRecord,
}

impl Decision {
    pub fn audit(&self) -> AuditRecord {
        self.audit
    }

    /// The DLP decision alone confers no mailbox or transport permissions.
    pub fn allows_send(&self) -> bool {
        match self.audit.action {
            Action::Audit | Action::Notify => true,
            Action::Block => false,
            Action::OverrideWithJustification => {
                matches!(self.audit.override_status, OverrideStatus::Accepted { .. })
            }
        }
    }

    pub fn tip(&self) -> Option<PolicyTip> {
        let (message, can_override) = match self.audit.action {
            Action::Audit => return None,
            Action::Notify => (
                "This message may contain sensitive information. Review it before sending.",
                false,
            ),
            Action::Block => (
                "Your organization's policy blocks this message. Contact your administrator for help.",
                false,
            ),
            Action::OverrideWithJustification => match self.audit.override_status {
                OverrideStatus::NotRequested => (
                    "Remove the sensitive information or provide a single-line business justification.",
                    true,
                ),
                OverrideStatus::Rejected(OverrideError::TooShort) => (
                    "Provide a business justification with at least 10 non-space characters.",
                    true,
                ),
                OverrideStatus::Rejected(OverrideError::TooLong) => (
                    "Shorten your business justification to 500 characters or fewer.",
                    true,
                ),
                OverrideStatus::Rejected(OverrideError::ControlCharacter) => (
                    "Use a single line of text without control or invisible characters.",
                    true,
                ),
                OverrideStatus::Rejected(OverrideError::NotAllowed) => (
                    "Your organization's policy does not allow an override.",
                    false,
                ),
                OverrideStatus::Accepted { .. } => ("Your policy override was accepted.", false),
            },
        };
        Some(PolicyTip {
            message,
            can_override,
        })
    }
}

/// Evaluate both initial rendering and subsequent override attempts. A rejected
/// attempt retains the original restriction and produces an audit record.
pub fn evaluate(
    user: &UserPrincipal,
    snapshot: Snapshot<'_>,
    request: Option<PolicyTipOverride<'_>>,
) -> Result<Decision, Error> {
    require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
    evaluate_for(user.domain_id(), user.user(), snapshot, request)
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(())
}

fn evaluate_for(
    tenant: Option<i64>,
    actor: ActorId,
    snapshot: Snapshot<'_>,
    request: Option<PolicyTipOverride<'_>>,
) -> Result<Decision, Error> {
    let tenant_id = tenant.filter(|id| *id > 0).ok_or(Error::Forbidden)?;
    if snapshot.tenant_id != tenant_id || snapshot.sender != actor {
        return Err(Error::Forbidden);
    }
    if snapshot.rules.len() > MAX_ACTIVE_RULES {
        return Err(Error::InvalidIncident);
    }
    if snapshot
        .rules
        .iter()
        .any(|rule| rule.tenant_id != tenant_id)
    {
        return Err(Error::Forbidden);
    }
    let protection = validate_incident(snapshot)?;
    let action = match protection {
        Protection::Standard => snapshot.incident.action,
        Protection::MandatoryCompliance | Protection::LegalHold => Action::Block,
    };
    let override_status = match request {
        None => OverrideStatus::NotRequested,
        Some(request) => match validate_justification(action, request.justification) {
            Ok(()) => OverrideStatus::Accepted {
                false_positive: request.false_positive,
            },
            Err(error) => OverrideStatus::Rejected(error),
        },
    };
    Ok(Decision {
        audit: AuditRecord {
            action,
            protection,
            override_status,
        },
    })
}

fn validate_incident(snapshot: Snapshot<'_>) -> Result<Protection, Error> {
    let incident = snapshot.incident;
    if incident.override_status != OverrideStatus::NotRequested
        || incident.matched_rules.is_empty()
        || incident.matched_rules.len() > snapshot.rules.len()
    {
        return Err(Error::InvalidIncident);
    }
    // The evaluator emits one hit per matching rule, in snapshot order.
    // Check every hit, including lower-priority protections and late blocks.
    let mut previous = None;
    let mut strongest = Action::Audit;
    let mut protection = Protection::Standard;
    for hit in &incident.matched_rules {
        let rule = snapshot
            .rules
            .get(hit.rule_index)
            .ok_or(Error::InvalidIncident)?;
        if previous.is_some_and(|index| index >= hit.rule_index)
            || hit.action != rule.action
            || hit.count == 0
            || hit.peak_confidence > 100
        {
            return Err(Error::InvalidIncident);
        }
        previous = Some(hit.rule_index);
        strongest = strongest.max(rule.action);
        protection = protection.max(rule.protection);
    }
    if strongest != incident.action {
        return Err(Error::InvalidIncident);
    }
    Ok(protection)
}

fn validate_justification(action: Action, text: &str) -> Result<(), OverrideError> {
    // The shared validator bounds the scan, rejects Cc/Cf and checks the
    // non-whitespace minimum. Also reject separators, fillers and remaining
    // default-ignorable characters, even at either end of the original text.
    validate_override(action, text)?;
    if text.chars().any(|ch| {
        matches!(
            ch,
            '\u{034f}'
                | '\u{115f}'..='\u{1160}'
                | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}'
                | '\u{2028}'..='\u{2029}'
                | '\u{2065}'
                | '\u{2800}'
                | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}'
                | '\u{ffa0}'
                | '\u{fff0}'..='\u{fff8}'
                | '\u{e0000}'..='\u{e0fff}'
        )
    }) {
        return Err(OverrideError::ControlCharacter);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dlp_exchange_policy::{self as dlp, DlpRule, RuleMatch, SitMatch};

    const RULE: Rule = Rule {
        tenant_id: 7,
        action: Action::OverrideWithJustification,
        protection: Protection::Standard,
    };
    const REQUEST: PolicyTipOverride<'static> = PolicyTipOverride {
        justification: "Approved transfer",
        false_positive: true,
    };

    fn sender() -> ActorId {
        ActorId::new(42).unwrap()
    }

    fn classify(rules: &[Rule], label: &str) -> IncidentReport {
        let policy: Vec<_> = rules
            .iter()
            .map(|rule| DlpRule {
                sit_id: label,
                min_confidence: 80,
                min_count: 1,
                action: rule.action,
            })
            .collect();
        let finding = SitMatch {
            sit_id: label,
            confidence: 100,
            count: 37,
        };
        dlp::evaluate(&policy, &[finding], None).unwrap().unwrap()
    }

    fn snapshot<'a>(rules: &'a [Rule], incident: &'a IncidentReport) -> Snapshot<'a> {
        Snapshot {
            tenant_id: 7,
            sender: sender(),
            rules,
            incident,
        }
    }

    fn check(rules: &[Rule], request: Option<PolicyTipOverride<'_>>) -> Decision {
        let incident = classify(rules, "payment-card");
        evaluate_for(Some(7), sender(), snapshot(rules, &incident), request).unwrap()
    }

    #[test]
    fn requires_a_direct_user_and_checks_scope_before_incident_details() {
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(sender()), None),
            (false, None, Some("")),
            (false, None, Some("agent")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }

        let mut incident = classify(&[RULE], "test");
        incident.matched_rules.clear();
        let input = snapshot(&[RULE], &incident);
        for tenant in [None, Some(-1), Some(0), Some(8)] {
            assert_eq!(
                evaluate_for(tenant, sender(), input, None),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            evaluate_for(Some(7), ActorId::new(43).unwrap(), input, Some(REQUEST)),
            Err(Error::Forbidden)
        );
        for tenant_id in [-1, 0, 8] {
            let rules = [RULE, Rule { tenant_id, ..RULE }];
            assert_eq!(
                evaluate_for(Some(7), sender(), snapshot(&rules, &incident), None),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            evaluate_for(Some(7), sender(), input, None),
            Err(Error::InvalidIncident)
        );
    }

    #[test]
    fn only_an_explicit_override_action_offers_a_choice() {
        for action in [Action::Audit, Action::Notify, Action::Block] {
            let rules = [Rule { action, ..RULE }];
            let initial = check(&rules, None);
            let attempted = check(&rules, Some(REQUEST));
            assert_eq!(
                initial.audit().override_status,
                OverrideStatus::NotRequested
            );
            assert_eq!(initial.tip().is_none(), action == Action::Audit);
            assert_eq!(initial.tip(), attempted.tip());
            assert!(!attempted.tip().is_some_and(|tip| tip.can_override));
            assert_eq!(attempted.allows_send(), action != Action::Block);
            assert_eq!(
                attempted.audit().override_status,
                OverrideStatus::Rejected(OverrideError::NotAllowed)
            );
        }
        let initial = check(&[RULE], None);
        assert!(!initial.allows_send());
        assert!(initial.tip().unwrap().can_override);
        for false_positive in [false, true] {
            let request = PolicyTipOverride {
                false_positive,
                ..REQUEST
            };
            let accepted = check(&[RULE], Some(request));
            assert!(accepted.allows_send());
            assert!(!accepted.tip().unwrap().can_override);
            assert_eq!(
                accepted.audit().override_status,
                OverrideStatus::Accepted { false_positive }
            );
        }
    }

    #[test]
    fn any_matched_protection_or_block_vetoes_the_override_in_either_order() {
        for restriction in [
            Rule {
                action: Action::Block,
                ..RULE
            },
            Rule {
                protection: Protection::MandatoryCompliance,
                ..RULE
            },
            Rule {
                protection: Protection::LegalHold,
                ..RULE
            },
            Rule {
                action: Action::Notify,
                protection: Protection::LegalHold,
                ..RULE
            },
        ] {
            for rules in [[RULE, restriction], [restriction, RULE]] {
                let result = check(&rules, Some(REQUEST));
                assert_eq!(result.audit().action, Action::Block);
                assert_eq!(result.audit().protection, restriction.protection);
                assert_eq!(
                    result.audit().override_status,
                    OverrideStatus::Rejected(OverrideError::NotAllowed)
                );
                assert!(!result.allows_send());
                assert!(!result.tip().unwrap().can_override);
                assert_eq!(result.tip(), check(&rules, None).tip());
            }
        }
        let rules = [
            RULE,
            Rule {
                protection: Protection::LegalHold,
                ..RULE
            },
        ];
        let incident = classify(&[RULE], "test");
        let input = snapshot(&rules, &incident);
        assert!(evaluate_for(Some(7), sender(), input, Some(REQUEST))
            .unwrap()
            .allows_send());
    }

    #[test]
    fn justification_is_bounded_and_feedback_cannot_replace_it() {
        for reason in [
            "",
            "    \u{2003}",
            "12345 6789",
            &"文".repeat(dlp::MAX_JUSTIFICATION_CHARS + 1),
        ] {
            let request = PolicyTipOverride {
                justification: reason,
                ..REQUEST
            };
            let result = check(&[RULE], Some(request));
            assert!(!result.allows_send());
            let (error, limit) = if reason.chars().count() > dlp::MAX_JUSTIFICATION_CHARS {
                (OverrideError::TooLong, dlp::MAX_JUSTIFICATION_CHARS)
            } else {
                (OverrideError::TooShort, dlp::MIN_JUSTIFICATION_CHARS)
            };
            assert_eq!(
                result.audit().override_status,
                OverrideStatus::Rejected(error)
            );
            let tip = result.tip().unwrap();
            assert!(tip.can_override);
            assert!(tip.message.contains(&limit.to_string()));
        }
        for n in [dlp::MIN_JUSTIFICATION_CHARS, dlp::MAX_JUSTIFICATION_CHARS] {
            let reason = "文".repeat(n);
            let request = PolicyTipOverride {
                justification: &reason,
                ..REQUEST
            };
            assert!(check(&[RULE], Some(request)).allows_send());
        }
    }

    #[test]
    fn rejects_controls_bidi_and_invisible_characters_before_trimming() {
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{85}',
            '\u{ad}',
            '\u{034f}',
            '\u{061c}',
            '\u{115f}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2800}',
            '\u{3164}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e0061}',
            '\u{e007f}',
            '\u{e0100}',
        ] {
            for text in [
                format!("{ch}valid reason"),
                format!("valid{ch}reason"),
                format!("valid reason{ch}"),
            ] {
                let request = PolicyTipOverride {
                    justification: &text,
                    ..REQUEST
                };
                let result = check(&[RULE], Some(request));
                assert_eq!(
                    result.audit().override_status,
                    OverrideStatus::Rejected(OverrideError::ControlCharacter)
                );
                assert!(!result.allows_send());
            }
        }
    }

    #[test]
    fn malformed_or_previously_overridden_incidents_never_authorize() {
        let rules = [RULE, RULE];
        let valid = classify(&rules, "test");
        let reject = |report: &IncidentReport| {
            assert_eq!(
                evaluate_for(Some(7), sender(), snapshot(&rules, report), Some(REQUEST)),
                Err(Error::InvalidIncident)
            );
        };
        let second = valid.matched_rules[1];
        for hit in [
            RuleMatch {
                rule_index: usize::MAX,
                ..second
            },
            RuleMatch {
                rule_index: 0,
                ..second
            },
            RuleMatch {
                action: Action::Audit,
                ..second
            },
            RuleMatch { count: 0, ..second },
            RuleMatch {
                peak_confidence: 101,
                ..second
            },
        ] {
            let mut report = valid.clone();
            report.matched_rules[1] = hit;
            reject(&report);
        }
        let mut report = valid.clone();
        report.action = Action::Notify;
        reject(&report);
        let mut report = valid.clone();
        report.override_status = OverrideStatus::Accepted {
            false_positive: false,
        };
        reject(&report);
        let mut report = valid;
        report.matched_rules.push(second);
        reject(&report);
    }

    #[test]
    fn rejects_oversized_snapshots_instead_of_truncating() {
        let rules = [RULE; MAX_ACTIVE_RULES];
        assert!(check(&rules, Some(REQUEST)).allows_send());
        let incident = classify(&rules, "test");
        let oversized = [RULE; MAX_ACTIVE_RULES + 1];
        assert_eq!(
            evaluate_for(
                Some(7),
                sender(),
                snapshot(&oversized, &incident),
                Some(REQUEST)
            ),
            Err(Error::InvalidIncident)
        );
    }

    #[test]
    fn classifier_and_justification_text_cannot_change_tip_or_audit_content() {
        let secret = r"private@example.invalid 1234567890123456 \d{16}";
        let incident = classify(&[RULE], secret);
        for suffix in ["", "\n"] {
            let text = format!("{secret}{suffix}");
            let request = PolicyTipOverride {
                justification: &text,
                ..REQUEST
            };
            let result = evaluate_for(
                Some(7),
                sender(),
                snapshot(&[RULE], &incident),
                Some(request),
            )
            .unwrap();
            let safe = format!("Approved transfer{suffix}");
            let baseline = check(
                &[RULE],
                Some(PolicyTipOverride {
                    justification: &safe,
                    ..REQUEST
                }),
            );
            assert_eq!(result.audit(), baseline.audit());
            assert_eq!(result.tip(), baseline.tip());
            let output = format!("{result:?} {:?}", result.tip());
            for sensitive in [
                "private",
                "example.invalid",
                "1234567890123456",
                r"\d{16}",
                "37",
                "100",
            ] {
                assert!(!output.contains(sensitive));
            }
        }
    }
}

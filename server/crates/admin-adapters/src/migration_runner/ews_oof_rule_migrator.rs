//! Offline translation of one mailbox's decoded GetUserOofSettings and
//! GetInboxRules responses. Supply every active clause, including on disabled
//! rules. Represent unknown or unresolvable clauses as Unsupported. Resolve
//! addresses and destination folders before translation. Retain the original
//! snapshot for review by source index. Only the report is safe to log.
//!
//! No writes or sends. Drafts require a complete review before application.
#![forbid(unsafe_code)]

use serde_json::Value;
use setjoin_edge_contract::generated::RuleInput;
use setjoin_mailboxes::oof_engine::{ExternalAudience, OofSettings, OofState};
use setjoin_rules::exchange_rule_migrator::{
    translate_rules, Clause, ExchangeRule, RuleKind, TranslatedRule,
};

const MAX_RULES: usize = 100;
const MAX_ENTRIES: usize = 20;
const MAX_PROGRAM_BYTES: usize = 16 * 1024;
const MAX_REPLY_BYTES: usize = 64 * 1024;

/// EWS state and audience tokens are case sensitive. Bodies are decoded plain
/// text. Duration is a half-open interval of UTC Unix seconds, used only by
/// Scheduled. Never round a partial day to an inclusive date range.
#[derive(Clone, Copy)]
pub struct EwsOofSettings<'a> {
    pub state: &'a str,
    pub external_audience: &'a str,
    pub duration: Option<(i64, i64)>,
    pub internal_reply: &'a str,
    pub external_reply: &'a str,
}

/// Each list contains alternatives within one EWS predicate.
#[derive(Clone, Copy)]
pub enum Predicate<'a> {
    FromAddresses(&'a [&'a str]),
    ContainsSenderStrings(&'a [&'a str]),
    ContainsSubjectStrings(&'a [&'a str]),
    ContainsBodyStrings(&'a [&'a str]),
    ContainsSubjectOrBodyStrings(&'a [&'a str]),
    HasAttachments,
    Unsupported,
}

/// Forwarding destinations are unnecessary for a deny decision. Never
/// reinterpret a redirect or an attachment forward as a local action.
#[derive(Clone, Copy)]
pub enum Action<'a> {
    MoveToFolder(&'a str),
    AssignCategories(&'a [&'a str]),
    MarkAsRead,
    Delete,
    ForwardToRecipients,
    ForwardAsAttachmentToRecipients,
    RedirectToRecipients,
    Unsupported,
}

#[derive(Clone, Copy)]
pub struct EwsInboxRule<'a> {
    pub name: &'a str,
    pub priority: i32,
    pub enabled: bool,
    /// From the paired Outlook inventory. EWS IsNotSupported alone is ambiguous.
    pub client_only: bool,
    /// EWS can omit clauses on a rule it cannot fully represent.
    pub is_not_supported: bool,
    pub is_in_error: bool,
    pub stop_processing: bool,
    pub conditions: &'a [Predicate<'a>],
    pub exceptions: &'a [Predicate<'a>],
    pub actions: &'a [Action<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReviewReason {
    UnsupportedOofState,
    UnsupportedAudience,
    InvalidSchedule,
    InvalidReply,
    UnsupportedRule,
    ClientOnly,
    UnsupportedCondition,
    UnsupportedException,
    UnsupportedAction,
    ForwardingBlocked,
    InvalidRule,
    LimitExceeded,
    EarlierStop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Translated,
    ManualReview(ReviewReason),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuleReport {
    /// Zero-based position in the original response, independent of priority.
    pub source_index: usize,
    /// Records the first refusal. Always review the complete source rule.
    pub disposition: Disposition,
}

#[derive(Debug, Eq, PartialEq)]
pub struct MigrationReport {
    pub oof: Disposition,
    pub rules: Vec<RuleReport>,
}

impl MigrationReport {
    pub fn requires_review(&self) -> bool {
        self.oof != Disposition::Translated
            || self
                .rules
                .iter()
                .any(|r| r.disposition != Disposition::Translated)
    }

    /// Count whole rules. One source rule can contain several unsafe clauses.
    pub fn sign_off_summary(&self) -> String {
        let translated = self
            .rules
            .iter()
            .filter(|r| r.disposition == Disposition::Translated)
            .count();
        let review = self
            .rules
            .iter()
            .filter(|r| r.disposition != Disposition::Translated)
            .count();
        format!(
            "oof={:?} rules={} Translated={translated} ManualReview={review} requires_review={}",
            self.oof,
            self.rules.len(),
            self.requires_review()
        )
    }
}

pub struct RulePolicy {
    pub source_index: usize,
    pub policy: RuleInput,
}

/// Private policy content is deliberately excluded from Debug and the report.
pub struct MigrationPlan<'a> {
    pub oof: Option<OofSettings<'a>>,
    pub rules: Vec<RulePolicy>,
    pub report: MigrationReport,
}

fn translate_oof(source: EwsOofSettings<'_>) -> Result<OofSettings<'_>, ReviewReason> {
    let state = match source.state {
        "Disabled" => OofState::Disabled,
        "Enabled" => OofState::Enabled,
        "Scheduled" => {
            let (start, end) = source.duration.ok_or(ReviewReason::InvalidSchedule)?;
            if start >= end {
                return Err(ReviewReason::InvalidSchedule);
            }
            OofState::Scheduled { start, end }
        }
        _ => return Err(ReviewReason::UnsupportedOofState),
    };
    let external_audience = match source.external_audience {
        "None" => ExternalAudience::None,
        "Known" => ExternalAudience::Known,
        "All" => ExternalAudience::All,
        _ => return Err(ReviewReason::UnsupportedAudience),
    };
    for body in [source.internal_reply, source.external_reply] {
        if body.len() > MAX_REPLY_BYTES {
            return Err(ReviewReason::LimitExceeded);
        }
        if body.contains('\0') {
            return Err(ReviewReason::InvalidReply);
        }
    }
    // Do not allow an absent external reply to expose the internal one.
    if state != OofState::Disabled
        && (source.internal_reply.trim().is_empty()
            || (external_audience != ExternalAudience::None
                && source.external_reply.trim().is_empty()))
    {
        return Err(ReviewReason::InvalidReply);
    }
    Ok(OofSettings {
        state,
        external_audience,
        internal_body: source.internal_reply,
        external_body: source.external_reply,
    })
}

// Bound allocation before copying any operands. The domain translator also
// validates expanded node counts and sizes after escaping and JSON encoding.
fn text(value: &str, remaining: &mut usize) -> Result<Value, ReviewReason> {
    *remaining = remaining
        .checked_sub(value.len())
        .ok_or(ReviewReason::LimitExceeded)?;
    if value.trim().is_empty() || value.contains('\0') {
        return Err(ReviewReason::InvalidRule);
    }
    Ok(Value::String(value.to_owned()))
}

fn alternatives(values: &[&str], remaining: &mut usize) -> Result<Value, ReviewReason> {
    if values.len() > MAX_ENTRIES {
        return Err(ReviewReason::LimitExceeded);
    }
    if values.is_empty() {
        return Err(ReviewReason::InvalidRule);
    }
    values
        .iter()
        .map(|s| text(s, remaining))
        .collect::<Result<_, _>>()
        .map(Value::Array)
}

fn predicate(
    p: Predicate<'_>,
    exception: bool,
    remaining: &mut usize,
) -> Result<Clause, ReviewReason> {
    let (name, values) = match p {
        Predicate::FromAddresses(v) => ("From", Some(v)),
        Predicate::ContainsSenderStrings(v) => ("FromAddressContainsWords", Some(v)),
        Predicate::ContainsSubjectStrings(v) => ("SubjectContainsWords", Some(v)),
        Predicate::ContainsBodyStrings(v) => ("BodyContainsWords", Some(v)),
        Predicate::ContainsSubjectOrBodyStrings(v) => ("SubjectOrBodyContainsWords", Some(v)),
        Predicate::HasAttachments => ("HasAttachment", None),
        Predicate::Unsupported if exception => return Err(ReviewReason::UnsupportedException),
        Predicate::Unsupported => return Err(ReviewReason::UnsupportedCondition),
    };
    Ok(Clause {
        name: if exception {
            format!("ExceptIf{name}")
        } else {
            name.into()
        },
        value: match values {
            Some(v) => alternatives(v, remaining)?,
            None => Value::Bool(true),
        },
    })
}

fn action(a: Action<'_>, remaining: &mut usize) -> Result<Clause, ReviewReason> {
    let (name, value) = match a {
        Action::MoveToFolder(folder) => ("MoveToFolder", text(folder, remaining)?),
        Action::AssignCategories(v) => ("ApplyCategory", alternatives(v, remaining)?),
        Action::MarkAsRead => ("MarkAsRead", Value::Bool(true)),
        Action::Delete => ("DeleteMessage", Value::Bool(true)),
        // Personal rules cannot send. This covers external targets, self,
        // aliases and indirect loops without trusting a domain suffix.
        Action::ForwardToRecipients
        | Action::ForwardAsAttachmentToRecipients
        | Action::RedirectToRecipients => return Err(ReviewReason::ForwardingBlocked),
        Action::Unsupported => return Err(ReviewReason::UnsupportedAction),
    };
    Ok(Clause {
        name: name.into(),
        value,
    })
}

fn translate_rule(rule: &EwsInboxRule<'_>) -> Result<RuleInput, ReviewReason> {
    if rule.client_only {
        return Err(ReviewReason::ClientOnly);
    }
    if rule.is_not_supported {
        return Err(ReviewReason::UnsupportedRule);
    }
    if rule.is_in_error {
        return Err(ReviewReason::InvalidRule);
    }
    if rule.name.len() > 200
        || rule.actions.len() > MAX_ENTRIES
        || rule
            .conditions
            .len()
            .checked_add(rule.exceptions.len())
            .is_none_or(|n| n > MAX_ENTRIES)
    {
        return Err(ReviewReason::LimitExceeded);
    }
    let mut remaining = MAX_PROGRAM_BYTES;
    let mut predicates = Vec::new();
    for (clauses, exception) in [(rule.conditions, false), (rule.exceptions, true)] {
        for &p in clauses {
            predicates.push(predicate(p, exception, &mut remaining)?);
        }
    }
    let mut remaining = MAX_PROGRAM_BYTES;
    let actions = rule
        .actions
        .iter()
        .map(|&a| action(a, &mut remaining))
        .collect::<Result<_, _>>()?;
    let normalized = ExchangeRule {
        kind: RuleKind::InboxRule,
        name: rule.name.into(),
        priority: rule.priority,
        enabled: rule.enabled,
        client_only: Some(rule.client_only),
        mode: None,
        stop_processing_rules: rule.stop_processing,
        predicates,
        actions,
    };
    // Only a complete personal draft may cross this boundary. Domain
    // remediation contains source names and must never enter our report.
    let result = translate_rules(&[normalized])
        .pop()
        .ok_or(ReviewReason::InvalidRule)?;
    match result.translated {
        Some(TranslatedRule::Personal(policy)) if result.remediation.is_empty() => Ok(policy),
        _ => Err(ReviewReason::InvalidRule),
    }
}

/// Preserve ascending priority and input order for ties, including disabled
/// rules. Reject an oversized mailbox atomically instead of truncating it.
pub fn translate<'a>(
    settings: EwsOofSettings<'a>,
    rules: &[EwsInboxRule<'_>],
) -> Result<MigrationPlan<'a>, ReviewReason> {
    if rules.len() > MAX_RULES {
        return Err(ReviewReason::LimitExceeded);
    }
    let (oof, disposition) = match translate_oof(settings) {
        Ok(policy) => (Some(policy), Disposition::Translated),
        Err(reason) => (None, Disposition::ManualReview(reason)),
    };
    let mut report = MigrationReport {
        oof: disposition,
        rules: Vec::with_capacity(rules.len()),
    };
    let mut policies = Vec::new();
    let mut ordered: Vec<_> = rules.iter().enumerate().collect();
    ordered.sort_by_key(|(_, r)| r.priority);
    // A stop can fail before reaching the domain translator. Skipping it
    // could expose messages to a later action that would never have run.
    let mut blocked_stop = false;
    for (source_index, rule) in ordered {
        let disposition = match translate_rule(rule) {
            Err(reason) => {
                blocked_stop |= rule.stop_processing;
                Disposition::ManualReview(reason)
            }
            Ok(_) if blocked_stop => Disposition::ManualReview(ReviewReason::EarlierStop),
            Ok(policy) => {
                policies.push(RulePolicy {
                    source_index,
                    policy,
                });
                Disposition::Translated
            }
        };
        report.rules.push(RuleReport {
            source_index,
            disposition,
        });
    }
    Ok(MigrationPlan {
        oof,
        rules: policies,
        report,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use Disposition::{ManualReview, Translated};

    const OOF: EwsOofSettings<'static> = EwsOofSettings {
        state: "Scheduled",
        external_audience: "Known",
        duration: Some((12345, 12399)),
        internal_reply: "private colleague",
        external_reply: "private away",
    };

    const RULE: EwsInboxRule<'static> = EwsInboxRule {
        name: "private rule",
        priority: 2,
        enabled: true,
        client_only: false,
        is_not_supported: false,
        is_in_error: false,
        stop_processing: false,
        conditions: &[],
        exceptions: &[],
        actions: &[Action::MarkAsRead],
    };

    #[test]
    fn oof_preserves_windows_distinct_bodies_and_audiences() -> Result<(), ReviewReason> {
        let plan = translate(OOF, &[])?;
        assert!(!plan.report.requires_review());
        let settings = plan.oof.unwrap();
        assert!(!settings.state.is_active(12344));
        assert!(settings.state.is_active(12345));
        assert!(!settings.state.is_active(12399));
        assert_eq!(settings.external_audience, ExternalAudience::Known);
        assert_eq!(settings.internal_body, OOF.internal_reply);
        assert_eq!(settings.external_body, OOF.external_reply);

        let enabled = translate_oof(EwsOofSettings {
            state: "Enabled",
            external_audience: "None",
            external_reply: "",
            ..OOF
        })?;
        assert_eq!(enabled.state, OofState::Enabled);
        assert_eq!(enabled.external_audience, ExternalAudience::None);
        let disabled = translate_oof(EwsOofSettings {
            state: "Disabled",
            external_audience: "All",
            internal_reply: "",
            external_reply: "",
            ..OOF
        })?;
        assert_eq!(disabled.state, OofState::Disabled);
        assert_eq!(disabled.external_audience, ExternalAudience::All);
        Ok(())
    }

    #[test]
    fn invalid_oof_never_becomes_an_always_on_or_broader_reply() -> Result<(), ReviewReason> {
        for duration in [None, Some((5, 5)), Some((6, 5))] {
            let plan = translate(EwsOofSettings { duration, ..OOF }, &[RULE])?;
            assert!(plan.oof.is_none());
            assert_eq!(plan.report.oof, ManualReview(ReviewReason::InvalidSchedule));
            assert!(plan.report.requires_review());
            assert_eq!(plan.rules.len(), 1);
        }
        for settings in [
            EwsOofSettings {
                state: "unknown",
                ..OOF
            },
            EwsOofSettings {
                external_audience: "unknown",
                ..OOF
            },
            EwsOofSettings {
                external_reply: " ",
                ..OOF
            },
            EwsOofSettings {
                internal_reply: "bad\0reply",
                ..OOF
            },
        ] {
            assert!(translate_oof(settings).is_err());
        }
        Ok(())
    }

    #[test]
    fn translates_alternatives_and_exceptions_without_broadening() -> Result<(), ReviewReason> {
        let rule = EwsInboxRule {
            enabled: false,
            stop_processing: true,
            conditions: &[
                Predicate::FromAddresses(&["a@example.test", "b@example.test"]),
                Predicate::ContainsSenderStrings(&["example"]),
            ],
            exceptions: &[
                Predicate::ContainsSubjectStrings(&["50%_off", "other"]),
                Predicate::HasAttachments,
            ],
            actions: &[
                Action::MoveToFolder("Plans"),
                Action::AssignCategories(&["Blue", "Green"]),
                Action::MarkAsRead,
            ],
            ..RULE
        };
        let plan = translate(OOF, &[rule])?;
        assert!(!plan.report.requires_review());
        assert_eq!(plan.rules.len(), 1);
        assert_eq!(
            serde_json::to_value(&plan.rules[0].policy).unwrap(),
            json!({
                "name": RULE.name, "priority": 2, "enabled": false, "runOn": "server",
                "stopProcessing": true,
                "conditions": [
                    {"operator":"OR","conditions":[
                        {"field":"from_addr","op":"equals","value":"a@example.test"},
                        {"field":"from_addr","op":"equals","value":"b@example.test"}
                    ]},
                    {"field":"from_addr","op":"contains","value":"example"},
                    {"operator":"NOT","conditions":[
                        {"field":"subject","op":"contains","value":"50\\%\\_off"},
                        {"field":"subject","op":"contains","value":"other"}
                    ]},
                    {"operator":"NOT","conditions":[{"field":"has_attachments","op":"is_true"}]}
                ],
                "actions": [
                    {"type":"move_to","params":{"folder":"Plans"}},
                    {"type":"categorize","params":{"category":"Blue"}},
                    {"type":"categorize","params":{"category":"Green"}},
                    {"type":"mark_read"}
                ]
            })
        );
        Ok(())
    }

    #[test]
    fn quarantines_the_entire_rule_even_when_disabled() -> Result<(), ReviewReason> {
        let cases = [
            (
                EwsInboxRule {
                    client_only: true,
                    is_not_supported: true,
                    ..RULE
                },
                ReviewReason::ClientOnly,
            ),
            (
                EwsInboxRule {
                    conditions: &[Predicate::HasAttachments, Predicate::Unsupported],
                    ..RULE
                },
                ReviewReason::UnsupportedCondition,
            ),
            (
                EwsInboxRule {
                    exceptions: &[Predicate::HasAttachments, Predicate::Unsupported],
                    ..RULE
                },
                ReviewReason::UnsupportedException,
            ),
            (
                EwsInboxRule {
                    actions: &[Action::Delete, Action::Unsupported],
                    ..RULE
                },
                ReviewReason::UnsupportedAction,
            ),
            (
                EwsInboxRule {
                    is_not_supported: true,
                    ..RULE
                },
                ReviewReason::UnsupportedRule,
            ),
            (
                EwsInboxRule {
                    is_in_error: true,
                    ..RULE
                },
                ReviewReason::InvalidRule,
            ),
            (
                EwsInboxRule {
                    exceptions: &[Predicate::FromAddresses(&["invalid"])],
                    ..RULE
                },
                ReviewReason::InvalidRule,
            ),
            (
                EwsInboxRule {
                    conditions: &[Predicate::ContainsBodyStrings(&[])],
                    ..RULE
                },
                ReviewReason::InvalidRule,
            ),
            (
                EwsInboxRule {
                    actions: &[],
                    ..RULE
                },
                ReviewReason::InvalidRule,
            ),
        ];
        for (rule, reason) in cases {
            for enabled in [true, false] {
                let plan = translate(OOF, &[EwsInboxRule { enabled, ..rule }, RULE])?;
                assert!(plan.report.requires_review());
                assert_eq!(plan.report.rules[0].disposition, ManualReview(reason));
                assert_eq!(plan.rules.len(), 1);
                assert_eq!(plan.rules[0].source_index, 1);
            }
        }
        Ok(())
    }

    #[test]
    fn no_forwarding_variant_can_leave_a_partial_local_action() -> Result<(), ReviewReason> {
        for forward in [
            Action::ForwardToRecipients,
            Action::ForwardAsAttachmentToRecipients,
            Action::RedirectToRecipients,
        ] {
            let plan = translate(
                OOF,
                &[EwsInboxRule {
                    actions: &[Action::Delete, forward],
                    ..RULE
                }],
            )?;
            assert!(plan.rules.is_empty());
            assert_eq!(
                plan.report.rules[0].disposition,
                ManualReview(ReviewReason::ForwardingBlocked)
            );
        }
        Ok(())
    }

    #[test]
    fn blocked_stop_fences_later_rules_in_stable_priority_order() -> Result<(), ReviewReason> {
        let rules = [
            EwsInboxRule {
                priority: 3,
                ..RULE
            },
            RULE,
            EwsInboxRule {
                stop_processing: true,
                exceptions: &[Predicate::Unsupported],
                ..RULE
            },
            RULE,
            EwsInboxRule {
                priority: 1,
                actions: &[],
                stop_processing: true,
                ..RULE
            },
        ];
        let plan = translate(OOF, &rules)?;
        let replay = translate(OOF, &rules)?;
        assert_eq!(plan.report, replay.report);
        let order = plan
            .report
            .rules
            .iter()
            .map(|r| (r.source_index, r.disposition))
            .collect::<Vec<_>>();
        assert_eq!(
            order,
            [
                (4, Translated),
                (1, Translated),
                (2, ManualReview(ReviewReason::UnsupportedException)),
                (3, ManualReview(ReviewReason::EarlierStop)),
                (0, ManualReview(ReviewReason::EarlierStop))
            ]
        );
        assert_eq!(plan.rules.len(), 2);
        assert_eq!(plan.rules[0].source_index, 4);
        assert_eq!(plan.rules[1].source_index, 1);
        assert_eq!(plan.rules[1].policy, replay.rules[1].policy);
        Ok(())
    }

    #[test]
    fn bounds_before_copy_and_after_program_expansion() -> Result<(), ReviewReason> {
        assert_eq!(translate(OOF, &[RULE; MAX_RULES])?.rules.len(), MAX_RULES);
        assert_eq!(
            translate(OOF, &[RULE; MAX_RULES + 1]).err(),
            Some(ReviewReason::LimitExceeded)
        );
        let large = "x".repeat(MAX_REPLY_BYTES + 1);
        assert_eq!(
            translate_oof(EwsOofSettings {
                internal_reply: &large,
                ..OOF
            })
            .err(),
            Some(ReviewReason::LimitExceeded)
        );
        let rules = [
            EwsInboxRule {
                conditions: &[Predicate::HasAttachments; MAX_ENTRIES],
                exceptions: &[Predicate::Unsupported],
                ..RULE
            },
            EwsInboxRule {
                actions: &[Action::MarkAsRead; MAX_ENTRIES + 1],
                ..RULE
            },
            EwsInboxRule {
                actions: &[Action::MoveToFolder(&large)],
                ..RULE
            },
            EwsInboxRule {
                conditions: &[Predicate::ContainsSubjectOrBodyStrings(
                    &["word"; MAX_ENTRIES],
                )],
                ..RULE
            },
        ];
        let plan = translate(OOF, &rules)?;
        assert!(plan.rules.is_empty());
        assert_eq!(plan.report.rules.len(), rules.len());
        assert_eq!(
            plan.report.rules[3].disposition,
            ManualReview(ReviewReason::InvalidRule)
        );
        Ok(())
    }

    #[test]
    fn reports_expose_only_indices_fixed_codes_and_counts() -> Result<(), ReviewReason> {
        let rules = [
            EwsInboxRule {
                conditions: &[Predicate::FromAddresses(&["private@example.test"])],
                exceptions: &[Predicate::ContainsSubjectStrings(&["private subject"])],
                actions: &[Action::MoveToFolder("private folder")],
                ..RULE
            },
            EwsInboxRule {
                name: "private\nname",
                actions: &[Action::RedirectToRecipients],
                ..RULE
            },
            EwsInboxRule {
                actions: &[Action::MoveToFolder("private/path")],
                ..RULE
            },
            EwsInboxRule {
                exceptions: &[Predicate::Unsupported],
                actions: &[Action::ForwardToRecipients],
                ..RULE
            },
        ];
        let report = translate(OOF, &rules)?.report;
        assert_eq!(
            report.rules[3].disposition,
            ManualReview(ReviewReason::UnsupportedException)
        );
        assert_eq!(
            report.sign_off_summary(),
            "oof=Translated rules=4 Translated=1 ManualReview=3 requires_review=true"
        );
        let debug = format!("{report:?}");
        for secret in ["private", "example.test", "12345", "12399"] {
            assert!(!debug.contains(secret));
        }
        Ok(())
    }
}

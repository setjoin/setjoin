//! Exchange DLP evaluation over classifier metadata for one message.
//! Keep matched values and message content at the classifier boundary. Reports
//! refer to the supplied rule snapshot by index and contain no free text.
#![forbid(unsafe_code)]

pub const MIN_JUSTIFICATION_CHARS: usize = 10;
pub const MAX_JUSTIFICATION_CHARS: usize = 500;

/// Declaration order is increasing enforcement precedence.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Action {
    Audit,
    Notify,
    OverrideWithJustification,
    Block,
}

/// One threshold for a canonical Sensitive Information Type (SIT) identifier.
#[derive(Clone, Copy)]
pub struct DlpRule<'a> {
    pub sit_id: &'a str,
    pub min_confidence: u8,
    pub min_count: u32,
    pub action: Action,
}

/// A disjoint group of occurrences with the same confidence percentage.
#[derive(Clone, Copy)]
pub struct SitMatch<'a> {
    pub sit_id: &'a str,
    pub confidence: u8,
    pub count: u32,
}

/// False-positive feedback never substitutes for a justification.
#[derive(Clone, Copy)]
pub struct PolicyTipOverride<'a> {
    pub justification: &'a str,
    pub false_positive: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvaluationError {
    InvalidRule,
    InvalidMatch,
    CountOverflow,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OverrideError {
    NotAllowed,
    ControlCharacter,
    TooShort,
    TooLong,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OverrideStatus {
    NotRequested,
    Rejected(OverrideError),
    Accepted { false_positive: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RuleMatch {
    /// Zero-based position in the evaluated rule snapshot.
    pub rule_index: usize,
    pub action: Action,
    pub count: u64,
    pub peak_confidence: u8,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IncidentReport {
    /// The strongest matching action, preserved even after an override.
    pub action: Action,
    pub matched_rules: Vec<RuleMatch>,
    pub override_status: OverrideStatus,
}

impl IncidentReport {
    #[must_use]
    pub fn allows_send(&self) -> bool {
        match self.action {
            Action::Audit | Action::Notify => true,
            Action::OverrideWithJustification => {
                matches!(self.override_status, OverrideStatus::Accepted { .. })
            }
            Action::Block => false,
        }
    }
}

// Unicode General_Category=Cf (Format). char::is_control covers only Cc.
fn is_format_control(ch: char) -> bool {
    matches!(
        ch,
        '\u{00ad}'
            | '\u{0600}'..='\u{0605}'
            | '\u{061c}'
            | '\u{06dd}'
            | '\u{070f}'
            | '\u{0890}'..='\u{0891}'
            | '\u{08e2}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}'
            | '\u{fff9}'..='\u{fffb}'
            | '\u{110bd}'
            | '\u{110cd}'
            | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}'
            | '\u{e0001}'
            | '\u{e0020}'..='\u{e007f}'
    )
}

fn valid_sit_id(id: &str) -> bool {
    !id.is_empty() && id.trim() == id && !id.chars().any(char::is_control)
}

/// Count Unicode scalar values. Whitespace anywhere in the justification
/// counts toward the maximum only.
pub fn validate_override(action: Action, justification: &str) -> Result<(), OverrideError> {
    if action != Action::OverrideWithJustification {
        return Err(OverrideError::NotAllowed);
    }
    let mut required = MIN_JUSTIFICATION_CHARS;
    for (index, ch) in justification.chars().enumerate() {
        if index >= MAX_JUSTIFICATION_CHARS {
            return Err(OverrideError::TooLong);
        }
        if ch.is_control() || is_format_control(ch) {
            return Err(OverrideError::ControlCharacter);
        }
        if !ch.is_whitespace() {
            required = required.saturating_sub(1);
        }
    }
    if required > 0 {
        return Err(OverrideError::TooShort);
    }
    Ok(())
}

/// Apply inclusive thresholds independently to each rule. Only occurrences
/// meeting that rule's confidence floor contribute to its count.
///
/// No matching rules yield `Ok(None)`. Invalid inputs fail evaluation and must
/// never be treated as a clean message. Rejected attempts retain the incident.
pub fn evaluate(
    rules: &[DlpRule<'_>],
    matches: &[SitMatch<'_>],
    request: Option<PolicyTipOverride<'_>>,
) -> Result<Option<IncidentReport>, EvaluationError> {
    if matches
        .iter()
        .any(|m| !valid_sit_id(m.sit_id) || m.confidence > 100)
    {
        return Err(EvaluationError::InvalidMatch);
    }

    let mut matched_rules = Vec::new();
    for (rule_index, rule) in rules.iter().enumerate() {
        if !valid_sit_id(rule.sit_id) || rule.min_confidence > 100 || rule.min_count == 0 {
            return Err(EvaluationError::InvalidRule);
        }
        let mut count = 0_u64;
        let mut peak_confidence = 0;
        for finding in matches {
            if finding.sit_id == rule.sit_id
                && finding.confidence >= rule.min_confidence
                && finding.count > 0
            {
                count = count
                    .checked_add(u64::from(finding.count))
                    .ok_or(EvaluationError::CountOverflow)?;
                peak_confidence = peak_confidence.max(finding.confidence);
            }
        }
        if count >= u64::from(rule.min_count) {
            matched_rules.push(RuleMatch {
                rule_index,
                action: rule.action,
                count,
                peak_confidence,
            });
        }
    }

    let Some(action) = matched_rules.iter().map(|hit| hit.action).max() else {
        return Ok(None);
    };
    let override_status = match request {
        None => OverrideStatus::NotRequested,
        Some(request) => match validate_override(action, request.justification) {
            Ok(()) => OverrideStatus::Accepted {
                false_positive: request.false_positive,
            },
            Err(error) => OverrideStatus::Rejected(error),
        },
    };
    Ok(Some(IncidentReport {
        action,
        matched_rules,
        override_status,
    }))
}

#[cfg(test)]
mod tests {
    use super::Action::*;
    use super::*;

    const RULE: DlpRule<'static> = DlpRule {
        sit_id: "payment-card",
        min_confidence: 80,
        min_count: 2,
        action: OverrideWithJustification,
    };
    const HIT: SitMatch<'static> = SitMatch {
        sit_id: RULE.sit_id,
        confidence: 80,
        count: 2,
    };
    const REQUEST: PolicyTipOverride<'static> = PolicyTipOverride {
        justification: "Approved test fixture",
        false_positive: true,
    };

    #[test]
    fn counts_only_qualifying_occurrences_of_the_same_type() {
        let findings = [
            SitMatch { count: 1, ..HIT },
            SitMatch {
                confidence: 79,
                ..HIT
            },
            SitMatch {
                sit_id: "passport",
                ..HIT
            },
            SitMatch {
                confidence: 100,
                count: 0,
                ..HIT
            },
            SitMatch {
                confidence: 90,
                count: 1,
                ..HIT
            },
        ];
        assert_eq!(evaluate(&[], &findings, None), Ok(None));
        assert_eq!(evaluate(&[RULE], &[], None), Ok(None));
        assert_eq!(evaluate(&[RULE], &findings[..4], None), Ok(None));
        let stricter = DlpRule {
            min_confidence: 81,
            action: Block,
            ..RULE
        };
        let report = evaluate(&[stricter, RULE], &findings, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            report.matched_rules,
            [RuleMatch {
                rule_index: 1,
                action: OverrideWithJustification,
                count: 2,
                peak_confidence: 90,
            }]
        );
        assert_eq!(report.override_status, OverrideStatus::NotRequested);
        assert!(!report.allows_send());
    }

    #[test]
    fn counts_above_u32_do_not_wrap() {
        let large = SitMatch {
            count: u32::MAX,
            ..HIT
        };
        let report = evaluate(&[RULE], &[large, HIT], None).unwrap().unwrap();
        assert_eq!(report.matched_rules[0].count, u64::from(u32::MAX) + 2);
    }

    #[test]
    fn precedence_is_independent_of_rule_order() {
        let mut rules = Vec::new();
        for action in [Audit, Notify, OverrideWithJustification, Block] {
            rules.push(DlpRule { action, ..RULE });
            let mut reversed = rules.clone();
            reversed.reverse();
            for order in [&rules, &reversed] {
                let report = evaluate(order, &[HIT], None).unwrap().unwrap();
                assert_eq!(report.action, action);
                assert_eq!(report.matched_rules.len(), order.len());
                assert_eq!(report.allows_send(), matches!(action, Audit | Notify));
            }
        }
    }

    #[test]
    fn only_the_effective_action_can_grant_an_override() {
        for action in [Audit, Notify, Block] {
            let rule = DlpRule { action, ..RULE };
            let report = evaluate(&[rule], &[HIT], Some(REQUEST)).unwrap().unwrap();
            assert_eq!(
                report.override_status,
                OverrideStatus::Rejected(OverrideError::NotAllowed)
            );
            assert_eq!(report.allows_send(), action != Block);
        }
        let block = DlpRule {
            action: Block,
            ..RULE
        };
        let report = evaluate(&[RULE, block], &[HIT], Some(REQUEST))
            .unwrap()
            .unwrap();
        assert_eq!(report.action, Block);
        assert_eq!(
            report.override_status,
            OverrideStatus::Rejected(OverrideError::NotAllowed)
        );
        assert!(!report.allows_send());
    }

    #[test]
    fn feedback_requires_a_valid_override_and_preserves_the_policy_action() {
        for false_positive in [true, false] {
            let request = PolicyTipOverride {
                false_positive,
                ..REQUEST
            };
            let report = evaluate(&[RULE], &[HIT], Some(request)).unwrap().unwrap();
            assert_eq!(report.action, OverrideWithJustification);
            assert_eq!(
                report.override_status,
                OverrideStatus::Accepted { false_positive }
            );
            assert!(report.allows_send());
        }
        let empty = PolicyTipOverride {
            justification: "",
            ..REQUEST
        };
        let report = evaluate(&[RULE], &[HIT], Some(empty)).unwrap().unwrap();
        assert_eq!(
            report.override_status,
            OverrideStatus::Rejected(OverrideError::TooShort)
        );
        assert!(!report.allows_send());
    }

    #[test]
    fn bounds_count_unicode_scalars_and_reject_padding() {
        let validate = |text: &str| validate_override(OverrideWithJustification, text);
        assert_eq!(validate("            "), Err(OverrideError::TooShort));
        assert_eq!(validate(" 123456789 "), Err(OverrideError::TooShort));
        assert_eq!(validate("1        2"), Err(OverrideError::TooShort));
        assert_eq!(validate("12345\u{2003}6789"), Err(OverrideError::TooShort));
        assert_eq!(validate("12345 67890"), Ok(()));
        assert_eq!(validate(&"文".repeat(10)), Ok(()));
        let max = "文".repeat(500);
        assert_eq!(validate(&max), Ok(()));
        assert_eq!(validate(&format!("{max} ")), Err(OverrideError::TooLong));
    }

    #[test]
    fn rejects_controls_even_at_trimmed_edges() {
        for control in [
            '\0',
            '\n',
            '\r',
            '\t',
            '\u{7f}',
            '\u{85}',
            '\u{ad}',
            '\u{61c}',
            '\u{200b}',
            '\u{200d}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e007f}',
        ] {
            for text in [
                format!("{control}valid reason"),
                format!("valid{control}reason"),
                format!("valid reason{control}"),
            ] {
                assert_eq!(
                    validate_override(OverrideWithJustification, &text),
                    Err(OverrideError::ControlCharacter)
                );
            }
        }
    }

    #[test]
    fn rejects_padded_or_control_bearing_sit_ids_on_both_inputs() {
        for sit_id in [
            " payment-card",
            "payment-card\u{a0}",
            "pay\0ment",
            "pay\u{85}ment",
        ] {
            assert_eq!(
                evaluate(&[DlpRule { sit_id, ..RULE }], &[HIT], None),
                Err(EvaluationError::InvalidRule)
            );
            assert_eq!(
                evaluate(&[RULE], &[SitMatch { sit_id, ..HIT }], None),
                Err(EvaluationError::InvalidMatch)
            );
        }
    }

    #[test]
    fn malformed_inputs_are_errors_even_alongside_valid_hits() {
        for rule in [
            DlpRule {
                min_confidence: 101,
                ..RULE
            },
            DlpRule {
                min_count: 0,
                ..RULE
            },
            DlpRule {
                sit_id: " ",
                ..RULE
            },
        ] {
            assert_eq!(
                evaluate(&[RULE, rule], &[HIT], None),
                Err(EvaluationError::InvalidRule)
            );
        }
        for finding in [
            SitMatch {
                confidence: 101,
                ..HIT
            },
            SitMatch { sit_id: "", ..HIT },
        ] {
            assert_eq!(
                evaluate(&[RULE], &[HIT, finding], None),
                Err(EvaluationError::InvalidMatch)
            );
        }
    }

    #[test]
    fn reports_and_errors_cannot_echo_classifier_or_user_text() {
        let sit_id = "private-label@example.invalid";
        let rule = DlpRule { sit_id, ..RULE };
        let finding = SitMatch { sit_id, ..HIT };
        for suffix in ["", "\n"] {
            let text = format!("private justification{suffix}");
            let request = PolicyTipOverride {
                justification: &text,
                ..REQUEST
            };
            let report = evaluate(&[rule], &[finding], Some(request))
                .unwrap()
                .unwrap();
            let rendered = format!("{report:?}");
            assert!(!rendered.contains("private"));
            assert!(!rendered.contains("example.invalid"));
            assert_eq!(report.allows_send(), suffix.is_empty());
        }
    }
}

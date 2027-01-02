//! Evaluate one recipient's complete set of local spam signals. The caller
//! supplies authoritative security decisions and the recipient's allowlist
//! match. Never derive those inputs or numeric weights from message headers.
//! A denial must stop delivery. Never retry with a partial or empty score.
#![forbid(unsafe_code)]

/// Hard per-verdict budget, including zero-weight signals.
pub const MAX_SIGNALS: usize = 64;
/// Matches the upper bound of SMTP's sender-mismatch detector.
pub const MAX_RULE_WEIGHT: f64 = 15.0;

#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub max_signals: usize,
    pub max_rule_weight: f64,
    pub junk_threshold: f64,
    pub quarantine_threshold: f64,
}

/// Each weight is assigned locally. Header rules take just the parsed RFC
/// 5322 field name, never a field value or a sender-supplied score.
#[derive(Clone, Copy)]
pub enum Signal<'a> {
    Detector(f64),
    HeaderRule { field_name: &'a str, weight: f64 },
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Floor {
    Clear,
    Quarantine,
    Reject,
}

/// Enforced policy outcomes, distinct from raw authentication test results.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SecurityFloors {
    pub dmarc: Floor,
    pub dkim: Floor,
    pub malware: Floor,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Deliver,
    Junk,
    Quarantine,
    Reject,
}

#[must_use = "a valid score can still require quarantine or rejection"]
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Verdict {
    /// Unadjusted evidence. Only the disposition authorizes delivery.
    pub score: f64,
    pub disposition: Disposition,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    TooManySignals,
    InvalidHeaderName,
    UntrustedSpamHeader,
    InvalidWeight,
    InvalidScore,
}

pub struct HeaderScoreCapGuard {
    policy: Policy,
}

impl HeaderScoreCapGuard {
    /// Both thresholds are inclusive and must be reachable within the budget.
    pub fn new(policy: Policy) -> Result<Self, Denial> {
        if !(1..=MAX_SIGNALS).contains(&policy.max_signals)
            || !policy.max_rule_weight.is_finite()
            || policy.max_rule_weight <= 0.0
            || policy.max_rule_weight > MAX_RULE_WEIGHT
            || !policy.junk_threshold.is_finite()
            || policy.junk_threshold <= 0.0
            || !policy.quarantine_threshold.is_finite()
            || policy.quarantine_threshold <= policy.junk_threshold
            || policy.quarantine_threshold > policy.max_signals as f64 * policy.max_rule_weight
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self { policy })
    }

    /// An allowlist match can bypass Junk only. Reject a budget overrun
    /// outright so padding cannot push a later signal out of the verdict.
    pub fn evaluate(
        &self,
        signals: &[Signal<'_>],
        floors: SecurityFloors,
        user_allowlisted: bool,
    ) -> Result<Verdict, Denial> {
        if signals.len() > self.policy.max_signals {
            return Err(Denial::TooManySignals);
        }

        let mut score = 0.0;
        let mut correction = 0.0;
        for &signal in signals {
            let weight = match signal {
                Signal::Detector(weight) => weight,
                Signal::HeaderRule { field_name, weight } => {
                    check_header_name(field_name)?;
                    weight
                }
            };
            if !weight.is_finite() || !(0.0..=self.policy.max_rule_weight).contains(&weight) {
                return Err(Denial::InvalidWeight);
            }
            // Neumaier summation recovers the low bits even when the new
            // weight is larger than the running score.
            let next = score + weight;
            correction += if score >= weight {
                (score - next) + weight
            } else {
                (weight - next) + score
            };
            score = next;
        }
        score += correction;
        if !score.is_finite() {
            return Err(Denial::InvalidScore);
        }

        let disposition = match floors.dmarc.max(floors.dkim).max(floors.malware) {
            Floor::Reject => Disposition::Reject,
            Floor::Quarantine => Disposition::Quarantine,
            Floor::Clear if score >= self.policy.quarantine_threshold => Disposition::Quarantine,
            Floor::Clear if score >= self.policy.junk_threshold && !user_allowlisted => {
                Disposition::Junk
            }
            Floor::Clear => Disposition::Deliver,
        };
        Ok(Verdict { score, disposition })
    }
}

fn check_header_name(name: &str) -> Result<(), Denial> {
    // RFC 5322 ftext and the 998-octet physical line limit including ':'.
    if !(1..=997).contains(&name.len()) || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
    {
        return Err(Denial::InvalidHeaderName);
    }
    const PREFIX: &str = "X-Spam-";
    if name
        .get(..PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
    {
        return Err(Denial::UntrustedSpamHeader);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_signals: MAX_SIGNALS,
        max_rule_weight: MAX_RULE_WEIGHT,
        junk_threshold: 5.0,
        quarantine_threshold: 10.0,
    };
    const CLEAR: SecurityFloors = SecurityFloors {
        dmarc: Floor::Clear,
        dkim: Floor::Clear,
        malware: Floor::Clear,
    };

    #[test]
    fn policy_cannot_disable_limits_or_make_quarantine_unreachable() {
        for max_signals in [0, MAX_SIGNALS + 1, usize::MAX] {
            assert!(matches!(
                HeaderScoreCapGuard::new(Policy {
                    max_signals,
                    ..POLICY
                }),
                Err(Denial::InvalidPolicy)
            ));
        }
        for value in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -1.0,
            0.0,
            f64::MAX,
        ] {
            for policy in [
                Policy {
                    max_rule_weight: value,
                    ..POLICY
                },
                Policy {
                    junk_threshold: value,
                    ..POLICY
                },
                Policy {
                    quarantine_threshold: value,
                    ..POLICY
                },
            ] {
                assert!(matches!(
                    HeaderScoreCapGuard::new(policy),
                    Err(Denial::InvalidPolicy)
                ));
            }
        }
        for policy in [
            Policy {
                max_rule_weight: MAX_RULE_WEIGHT.next_up(),
                ..POLICY
            },
            Policy {
                junk_threshold: POLICY.quarantine_threshold,
                ..POLICY
            },
            Policy {
                quarantine_threshold: 4.0,
                ..POLICY
            },
            Policy {
                max_signals: 1,
                max_rule_weight: 9.0,
                ..POLICY
            },
        ] {
            assert!(matches!(
                HeaderScoreCapGuard::new(policy),
                Err(Denial::InvalidPolicy)
            ));
        }
    }

    #[test]
    fn invalid_tail_is_never_hidden_by_allowlist_or_high_score() -> Result<(), Denial> {
        let guard = HeaderScoreCapGuard::new(Policy {
            max_rule_weight: 10.0,
            ..POLICY
        })?;
        for weight in [
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            -0.1,
            10.0_f64.next_up(),
            f64::MAX,
        ] {
            for signal in [
                Signal::Detector(weight),
                Signal::HeaderRule {
                    field_name: "Subject",
                    weight,
                },
            ] {
                assert_eq!(
                    guard.evaluate(&[Signal::Detector(10.0), signal], CLEAR, true),
                    Err(Denial::InvalidWeight)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn signal_budget_is_inclusive_and_never_truncates() -> Result<(), Denial> {
        let guard = HeaderScoreCapGuard::new(POLICY)?;
        let full = [Signal::Detector(MAX_RULE_WEIGHT); MAX_SIGNALS];
        assert_eq!(
            guard.evaluate(&full, CLEAR, true)?,
            Verdict {
                score: MAX_RULE_WEIGHT * MAX_SIGNALS as f64,
                disposition: Disposition::Quarantine,
            }
        );
        assert_eq!(
            guard.evaluate(&[Signal::Detector(0.0); MAX_SIGNALS + 1], CLEAR, true),
            Err(Denial::TooManySignals)
        );
        let strict = HeaderScoreCapGuard::new(Policy {
            max_signals: 1,
            ..POLICY
        })?;
        assert_eq!(
            strict.evaluate(
                &[Signal::Detector(0.0), Signal::Detector(10.0)],
                CLEAR,
                true
            ),
            Err(Denial::TooManySignals)
        );
        Ok(())
    }

    #[test]
    fn reserved_header_rules_cannot_smuggle_scores_or_leak_names() -> Result<(), Denial> {
        let guard = HeaderScoreCapGuard::new(POLICY)?;
        for field_name in ["x-SpAM-Score", "X-SPAM-", "x-spam-private@example.invalid"] {
            for weight in [-10.0, 0.0, 1.0] {
                let signal = Signal::HeaderRule { field_name, weight };
                let result = guard.evaluate(&[Signal::Detector(10.0), signal], CLEAR, true);
                assert_eq!(result, Err(Denial::UntrustedSpamHeader));
                assert_eq!(format!("{result:?}"), "Err(UntrustedSpamHeader)");
            }
        }
        for field_name in [
            "",
            " X-Spam-Score",
            "X-Spam-Score:",
            "X-\tSpam",
            "Subject\r\nX-Spam-Score",
            "X-\u{200b}Spam",
            "X-\u{202e}Spam",
            &"a".repeat(998),
        ] {
            let signal = Signal::HeaderRule {
                field_name,
                weight: 1.0,
            };
            assert_eq!(
                guard.evaluate(&[signal], CLEAR, false),
                Err(Denial::InvalidHeaderName)
            );
        }
        Ok(())
    }

    #[test]
    fn mixed_weights_reach_the_exact_quarantine_threshold_in_either_order() -> Result<(), Denial> {
        let threshold = 10.0_f64.next_up();
        let half_step = (threshold - 10.0) / 2.0;
        let guard = HeaderScoreCapGuard::new(Policy {
            quarantine_threshold: threshold,
            ..POLICY
        })?;
        for (a, b) in [(1.0 + half_step, 9.0), (9.0, 1.0 + half_step)] {
            let signals = [a, b, half_step].map(Signal::Detector);
            assert_eq!(
                guard.evaluate(&signals, CLEAR, true)?,
                Verdict {
                    score: threshold,
                    disposition: Disposition::Quarantine,
                }
            );
        }
        assert_eq!(
            guard.evaluate(&[Signal::Detector(10.0)], CLEAR, true)?,
            Verdict {
                score: 10.0,
                disposition: Disposition::Deliver,
            }
        );
        Ok(())
    }

    #[test]
    fn only_junk_can_be_overridden_and_raw_score_is_preserved() -> Result<(), Denial> {
        let guard = HeaderScoreCapGuard::new(POLICY)?;
        let header = Signal::HeaderRule {
            field_name: "Subject",
            weight: 1.5,
        };
        let junk = [header, Signal::Detector(3.5)];
        assert_eq!(
            guard.evaluate(&[], CLEAR, false)?.disposition,
            Disposition::Deliver
        );
        assert_eq!(
            guard.evaluate(&junk, CLEAR, false)?.disposition,
            Disposition::Junk
        );
        assert_eq!(
            guard.evaluate(&junk, CLEAR, true)?,
            Verdict {
                score: 5.0,
                disposition: Disposition::Deliver
            }
        );
        let fractional = [Signal::Detector(0.1); 50];
        assert_eq!(
            guard.evaluate(&fractional, CLEAR, false)?.disposition,
            Disposition::Junk
        );
        let quarantine = [header, Signal::Detector(8.5)];
        assert_eq!(
            guard.evaluate(&quarantine, CLEAR, true)?.disposition,
            Disposition::Quarantine
        );
        Ok(())
    }

    #[test]
    fn strongest_security_floor_wins_even_with_no_signals() -> Result<(), Denial> {
        let guard = HeaderScoreCapGuard::new(POLICY)?;
        for (floor, expected) in [
            (Floor::Quarantine, Disposition::Quarantine),
            (Floor::Reject, Disposition::Reject),
        ] {
            for floors in [
                SecurityFloors {
                    dmarc: floor,
                    ..CLEAR
                },
                SecurityFloors {
                    dkim: floor,
                    ..CLEAR
                },
                SecurityFloors {
                    malware: floor,
                    ..CLEAR
                },
            ] {
                for listed in [false, true] {
                    assert_eq!(guard.evaluate(&[], floors, listed)?.disposition, expected);
                }
            }
        }
        let mixed = SecurityFloors {
            dmarc: Floor::Quarantine,
            dkim: Floor::Reject,
            malware: Floor::Quarantine,
        };
        assert_eq!(
            guard
                .evaluate(&[Signal::Detector(15.0)], mixed, true)?
                .disposition,
            Disposition::Reject
        );
        Ok(())
    }
}

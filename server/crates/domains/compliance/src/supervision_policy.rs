//! In-memory Exchange supervision for one tenant and one message. The caller
//! supplies trusted transport IDs, canonical user IDs (including expanded aliases
//! and blind recipients), and an authorized reviewer roster in priority order.
//! A decision grants no access to the message.
#![forbid(unsafe_code)]

use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub const MAX_TERMS: usize = 64;
pub const MAX_TERM_BYTES: usize = 128;
pub const MAX_TEXT_BYTES: usize = 262_144;

/// Both modes compare Unicode lowercase text without pattern expansion.
#[derive(Clone, Copy)]
pub enum Term<'a> {
    /// A substring, including spaces and punctuation.
    Literal(&'a str),
    /// A complete token of alphanumeric characters and underscores.
    Keyword(&'a str),
}

#[derive(Clone, Copy)]
pub struct SupervisionPolicy<'a> {
    pub policy_id: i64,
    pub sample_percent: u8,
    pub lexicon: &'a [Term<'a>],
}

#[derive(Clone, Copy)]
pub struct Message<'a> {
    /// Stable across retries and independent of sender-supplied headers.
    pub message_id: i64,
    pub sender_user_id: i64,
    pub recipient_user_ids: &'a [i64],
    pub subject: &'a str,
    pub body: &'a str,
}

#[derive(Clone, Copy)]
pub struct Reviewer {
    pub user_id: i64,
    pub active: bool,
    /// Additional conflicts resolved for this message by the caller.
    pub conflict_of_interest: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EvaluationError {
    InvalidSamplePercent,
    InvalidIdentity,
    MissingRecipients,
    DuplicateReviewer,
    TooManyTerms,
    InvalidTerm,
    TextTooLarge,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Assignment {
    NotSelected,
    /// Review is still required. Escalate without relaxing exclusions.
    NoEligibleReviewer,
    /// Zero-based position in the exact roster supplied to this evaluation.
    Assigned {
        reviewer_index: usize,
    },
}

/// Keep message content, lexicon entries, hashes and identities out of receipts.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DecisionReceipt {
    pub sampled: bool,
    pub lexicon_hit: bool,
    pub assignment: Assignment,
}

// Fixed-width big-endian IDs keep the sample stable across platforms. Neither
// the rate nor the roster enters the hash, so increasing the rate retains hits.
fn sample_bucket(policy_id: i64, message_id: i64) -> u64 {
    let digest: [u8; 32] = Sha256::new()
        .chain_update(b"setjoin/supervision/v1")
        .chain_update(policy_id.to_be_bytes())
        .chain_update(message_id.to_be_bytes())
        .finalize()
        .into();
    let [a, b, c, d, e, f, g, h, ..] = digest;
    u64::from_be_bytes([a, b, c, d, e, f, g, h]) % 100
}

fn token_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_'
}

fn lexicon_hit(terms: &[Term<'_>], message: &Message<'_>) -> Result<bool, EvaluationError> {
    if terms.is_empty() {
        return Ok(false);
    }
    if terms.len() > MAX_TERMS {
        return Err(EvaluationError::TooManyTerms);
    }
    if message
        .subject
        .len()
        .checked_add(message.body.len())
        .is_none_or(|n| n > MAX_TEXT_BYTES)
    {
        return Err(EvaluationError::TextTooLarge);
    }
    // Validate the entire lexicon even if the first entry would match.
    let mut literals = Vec::new();
    let mut keywords = BTreeSet::new();
    for &term in terms {
        let (Term::Literal(text) | Term::Keyword(text)) = term;
        if text.len() > MAX_TERM_BYTES
            || text.trim().is_empty()
            || text.chars().any(char::is_control)
            || (matches!(term, Term::Keyword(_)) && !text.chars().all(token_char))
        {
            return Err(EvaluationError::InvalidTerm);
        }
        match term {
            Term::Literal(text) => literals.push(text.to_lowercase()),
            Term::Keyword(text) => {
                keywords.insert(text.to_lowercase());
            }
        }
    }

    let matches = |field: &str| {
        if !literals.is_empty() {
            let lower = field.to_lowercase();
            if literals.iter().any(|needle| lower.contains(needle)) {
                return true;
            }
        }
        // Split before lowercasing. For example, İ expands to i and a combining dot.
        !keywords.is_empty()
            && field
                .split(|ch| !token_char(ch))
                .any(|word| !word.is_empty() && keywords.contains(&word.to_lowercase()))
    };
    Ok(matches(message.subject) || matches(message.body))
}

/// Either trigger requires review. Refuse malformed snapshots and oversized
/// scans explicitly so callers cannot mistake a partial scan for a clean result.
pub fn evaluate(
    policy: &SupervisionPolicy<'_>,
    message: &Message<'_>,
    reviewers: &[Reviewer],
) -> Result<DecisionReceipt, EvaluationError> {
    if policy.sample_percent > 100 {
        return Err(EvaluationError::InvalidSamplePercent);
    }
    if message.recipient_user_ids.is_empty() {
        return Err(EvaluationError::MissingRecipients);
    }
    if policy.policy_id <= 0
        || message.message_id <= 0
        || message.sender_user_id <= 0
        || message.recipient_user_ids.iter().any(|&id| id <= 0)
    {
        return Err(EvaluationError::InvalidIdentity);
    }
    let mut candidates = BTreeSet::new();
    for reviewer in reviewers {
        if reviewer.user_id <= 0 {
            return Err(EvaluationError::InvalidIdentity);
        }
        if !candidates.insert(reviewer.user_id) {
            return Err(EvaluationError::DuplicateReviewer);
        }
    }

    let sampled =
        sample_bucket(policy.policy_id, message.message_id) < u64::from(policy.sample_percent);
    let lexicon_hit = lexicon_hit(policy.lexicon, message)?;
    let assignment = if sampled || lexicon_hit {
        candidates.remove(&message.sender_user_id);
        for recipient in message.recipient_user_ids {
            candidates.remove(recipient);
        }
        let eligible = reviewers.iter().position(|reviewer| {
            reviewer.active
                && !reviewer.conflict_of_interest
                && candidates.contains(&reviewer.user_id)
        });
        match eligible {
            Some(reviewer_index) => Assignment::Assigned { reviewer_index },
            None => Assignment::NoEligibleReviewer,
        }
    } else {
        Assignment::NotSelected
    };
    Ok(DecisionReceipt {
        sampled,
        lexicon_hit,
        assignment,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: SupervisionPolicy<'static> = SupervisionPolicy {
        policy_id: 7,
        sample_percent: 0,
        lexicon: &[],
    };
    const MESSAGE: Message<'static> = Message {
        message_id: 42,
        sender_user_id: 101,
        recipient_user_ids: &[102, 103],
        subject: "Confidential offer",
        body: "Discuss RISK, privately.",
    };

    fn reviewer(user_id: i64) -> Reviewer {
        Reviewer {
            user_id,
            active: true,
            conflict_of_interest: false,
        }
    }

    #[test]
    fn stable_sha256_buckets_and_exclusive_cutoff() {
        // Independently computed SHA-256 prefix for (7, 42) is 5919a09f6414f5d9.
        assert_eq!(sample_bucket(7, 42), 85);
        assert_eq!(sample_bucket(8, 42), 7);
        assert_eq!(sample_bucket(7, 43), 78);
        for sample_percent in 0..=100 {
            let policy = SupervisionPolicy {
                sample_percent,
                ..POLICY
            };
            let receipt = evaluate(&policy, &MESSAGE, &[]).unwrap();
            assert_eq!(receipt.sampled, sample_percent > 85);
            assert_eq!(evaluate(&policy, &MESSAGE, &[]), Ok(receipt));
        }
        let invalid = SupervisionPolicy {
            sample_percent: 101,
            ..POLICY
        };
        assert_eq!(
            evaluate(&invalid, &MESSAGE, &[]),
            Err(EvaluationError::InvalidSamplePercent)
        );
    }

    #[test]
    fn either_trigger_selects_and_both_reasons_survive() {
        for (sample_percent, term, sampled, lexicon_hit) in [
            (0, Term::Keyword("offerings"), false, false),
            (0, Term::Keyword("risk"), false, true),
            (100, Term::Literal("absent"), true, false),
            (100, Term::Literal("DENTIAL off"), true, true),
        ] {
            let policy = SupervisionPolicy {
                sample_percent,
                lexicon: &[term],
                ..POLICY
            };
            let assignment = if sampled || lexicon_hit {
                Assignment::Assigned { reviewer_index: 0 }
            } else {
                Assignment::NotSelected
            };
            // The complete receipt has only trigger flags and a roster disposition.
            assert_eq!(
                evaluate(&policy, &MESSAGE, &[reviewer(501)]),
                Ok(DecisionReceipt {
                    sampled,
                    lexicon_hit,
                    assignment
                })
            );
        }
    }

    #[test]
    fn literal_metacharacters_and_keyword_boundaries() {
        let terms = [
            Term::Literal("(a+)+$"),
            Term::Keyword("risk"),
            Term::Keyword("café"),
            Term::Keyword("İzin"),
        ];
        let policy = SupervisionPolicy {
            lexicon: &terms,
            ..POLICY
        };
        for (body, hit) in [
            ("aaaaaa", false),
            ("literal (a+)+$ here", true),
            ("brisk risk2 risk_id érisk", false),
            ("(CAFÉ)", true),
            ("İZin", true),
            ("İrisk", false),
            ("high-risk", true),
        ] {
            let message = Message { body, ..MESSAGE };
            assert_eq!(evaluate(&policy, &message, &[]).unwrap().lexicon_hit, hit);
        }
    }

    #[test]
    fn rejects_invalid_terms_even_after_a_hit_and_never_truncates_input() {
        let long = "x".repeat(MAX_TERM_BYTES + 1);
        for invalid in [
            Term::Literal(" "),
            Term::Keyword(""),
            Term::Keyword("two words"),
            Term::Literal("a\0b"),
            Term::Literal(&long),
        ] {
            let policy = SupervisionPolicy {
                lexicon: &[Term::Keyword("risk"), invalid],
                ..POLICY
            };
            assert_eq!(
                evaluate(&policy, &MESSAGE, &[]),
                Err(EvaluationError::InvalidTerm)
            );
        }
        let too_many = SupervisionPolicy {
            lexicon: &[Term::Keyword("risk"); MAX_TERMS + 1],
            ..POLICY
        };
        assert_eq!(
            evaluate(&too_many, &MESSAGE, &[]),
            Err(EvaluationError::TooManyTerms)
        );

        let term = "x".repeat(MAX_TERM_BYTES);
        let policy = SupervisionPolicy {
            lexicon: &[Term::Literal(&term); MAX_TERMS],
            ..POLICY
        };
        let body = "x".repeat(MAX_TEXT_BYTES);
        let at_limit = Message {
            subject: "",
            body: &body,
            ..MESSAGE
        };
        assert!(evaluate(&policy, &at_limit, &[]).unwrap().lexicon_hit);
        let over = Message {
            subject: "!",
            ..at_limit
        };
        assert_eq!(
            evaluate(&policy, &over, &[]),
            Err(EvaluationError::TextTooLarge)
        );
    }

    #[test]
    fn excludes_sender_all_recipients_inactive_and_conflicted_before_assignment() {
        let policy = SupervisionPolicy {
            sample_percent: 100,
            ..POLICY
        };
        let inactive = Reviewer {
            active: false,
            ..reviewer(104)
        };
        let conflicted = Reviewer {
            conflict_of_interest: true,
            ..reviewer(105)
        };
        let excluded = [
            reviewer(101),
            reviewer(102),
            reviewer(103),
            inactive,
            conflicted,
        ];
        for roster in [excluded.as_slice(), &[]] {
            assert_eq!(
                evaluate(&policy, &MESSAGE, roster).unwrap().assignment,
                Assignment::NoEligibleReviewer
            );
        }
        let mut roster = excluded.to_vec();
        roster.extend([reviewer(501), reviewer(201)]);
        assert_eq!(
            evaluate(&policy, &MESSAGE, &roster).unwrap().assignment,
            Assignment::Assigned { reviewer_index: 5 }
        );
    }

    #[test]
    fn rejects_incomplete_envelopes_and_ambiguous_reviewers() {
        let missing = Message {
            recipient_user_ids: &[],
            ..MESSAGE
        };
        assert_eq!(
            evaluate(&POLICY, &missing, &[]),
            Err(EvaluationError::MissingRecipients)
        );
        let invalid = Message {
            recipient_user_ids: &[102, 0],
            ..MESSAGE
        };
        assert_eq!(
            evaluate(&POLICY, &invalid, &[]),
            Err(EvaluationError::InvalidIdentity)
        );
        let policy = SupervisionPolicy {
            lexicon: &[Term::Keyword("risk")],
            ..POLICY
        };
        let conflicted = Reviewer {
            conflict_of_interest: true,
            ..reviewer(501)
        };
        assert_eq!(
            evaluate(&policy, &MESSAGE, &[reviewer(501), conflicted]),
            Err(EvaluationError::DuplicateReviewer)
        );
    }
}

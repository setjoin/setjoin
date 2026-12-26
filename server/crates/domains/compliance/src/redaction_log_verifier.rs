//! Evidence for one changed eDiscovery item. Offsets address the delivered
//! document in bytes. An unchanged item has no log or bundle stamp.
//!
//! Supply the authorized scope, case policy and approved stamp independently
//! of the log being checked. Only fieldless errors implement Debug. Verification
//! checks the record and delivered bytes, without inspecting the original text
//! or determining whether the redactions were legally sufficient.
#![forbid(unsafe_code)]

use crate::ediscovery_bundle_verify::{BundleScope, Format, RedactionStamp};
use crate::ediscovery_export_manifest::{ItemKey, MAX_ITEM_BYTES};
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};
use std::collections::BTreeSet;

pub const MAX_SPANS: usize = 4096;
pub const MAX_RULES: usize = 256;
pub const MAX_CODE_BYTES: usize = 64;

/// Policy admits exact pairs. A reason known under another rule is insufficient.
/// Each code is 1–64 ASCII letters, digits, dots, underscores or hyphens.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct RedactionRule<'a> {
    pub rule_id: &'a str,
    pub reason_code: &'a str,
}

/// A nonempty half-open range [start, end). Adjacent spans are valid.
#[derive(Clone, Copy)]
pub struct RedactionSpan<'a> {
    pub start: u64,
    pub end: u64,
    pub rule: RedactionRule<'a>,
}

#[derive(Clone, Copy)]
pub struct RedactionLog<'a> {
    pub scope: BundleScope,
    pub key: ItemKey,
    pub original_sha256: Digest,
    pub document_len: u64,
    pub post_redaction_sha256: Digest,
    pub spans: &'a [RedactionSpan<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RedactionError {
    InvalidScope,
    InvalidItem,
    InvalidLength,
    InvalidSpanCount,
    InvalidSpan,
    UnorderedOrOverlapping,
    InvalidAllowlist,
    RuleNotAllowed,
    DigestMismatch,
    StampMismatch,
}

fn valid_code(code: &str) -> bool {
    (1..=MAX_CODE_BYTES).contains(&code.len())
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

impl RedactionLog<'_> {
    /// Require a stamp from the authorized case or an independently verified
    /// bundle. Recomputing the expected stamp from the received log defeats
    /// detection of edits to otherwise valid spans.
    pub fn verify(
        &self,
        expected_scope: BundleScope,
        expected_stamp: RedactionStamp,
        allowed_rules: &[RedactionRule<'_>],
        document: &[u8],
    ) -> Result<(), RedactionError> {
        if self.scope != expected_scope {
            return Err(RedactionError::InvalidScope);
        }
        if self.key != expected_stamp.key
            || self.original_sha256 != expected_stamp.original_sha256
            || expected_stamp.decision_sha256 == Digest([0; 32])
        {
            return Err(RedactionError::StampMismatch);
        }
        if self.stamp(allowed_rules, document)? != expected_stamp {
            return Err(RedactionError::StampMismatch);
        }
        Ok(())
    }

    /// At approval time, validate the decision and bind it to the exact
    /// post-redaction bytes. Retain the returned stamp with the case.
    pub fn stamp(
        &self,
        allowed_rules: &[RedactionRule<'_>],
        document: &[u8],
    ) -> Result<RedactionStamp, RedactionError> {
        if self.scope.tenant_id <= 0 || self.scope.case_id <= 0 {
            return Err(RedactionError::InvalidScope);
        }
        if self.key.custodian_id <= 0 || self.key.mailbox_id <= 0 || self.key.item_id <= 0 {
            return Err(RedactionError::InvalidItem);
        }
        if !(1..=MAX_ITEM_BYTES).contains(&self.document_len)
            || u64::try_from(document.len()) != Ok(self.document_len)
        {
            return Err(RedactionError::InvalidLength);
        }
        let decision_sha256 = self.decision_digest(allowed_rules)?;
        if self.original_sha256 == Digest([0; 32])
            || self.original_sha256 == self.post_redaction_sha256
            || self.post_redaction_sha256 == Digest([0; 32])
            || Digest(Sha256::digest(document).into()) != self.post_redaction_sha256
        {
            return Err(RedactionError::DigestMismatch);
        }
        Ok(RedactionStamp {
            key: self.key,
            original_sha256: self.original_sha256,
            decision_sha256,
        })
    }

    fn decision_digest(
        &self,
        allowed_rules: &[RedactionRule<'_>],
    ) -> Result<Digest, RedactionError> {
        if !(1..=MAX_SPANS).contains(&self.spans.len()) {
            return Err(RedactionError::InvalidSpanCount);
        }
        if !(1..=MAX_RULES).contains(&allowed_rules.len()) {
            return Err(RedactionError::InvalidAllowlist);
        }
        let mut rules = BTreeSet::new();
        for &rule in allowed_rules {
            if !valid_code(rule.rule_id) || !valid_code(rule.reason_code) || !rules.insert(rule) {
                return Err(RedactionError::InvalidAllowlist);
            }
        }

        // V1 uses the bundle format byte, big-endian 64-bit integers, raw
        // SHA-256 digests and NUL-terminated ASCII identifiers in log order.
        let format = match self.scope.format {
            Format::Pst => 1,
            Format::Eml => 2,
        };
        let count =
            u64::try_from(self.spans.len()).map_err(|_| RedactionError::InvalidSpanCount)?;
        let mut hash = Sha256::new()
            .chain_update(b"setjoin/ediscovery-redaction-log/v1\0")
            .chain_update(self.scope.tenant_id.to_be_bytes())
            .chain_update(self.scope.case_id.to_be_bytes())
            .chain_update([format])
            .chain_update(self.key.custodian_id.to_be_bytes())
            .chain_update(self.key.mailbox_id.to_be_bytes())
            .chain_update(self.key.item_id.to_be_bytes())
            .chain_update(self.original_sha256.0)
            .chain_update(self.document_len.to_be_bytes())
            .chain_update(self.post_redaction_sha256.0)
            .chain_update(count.to_be_bytes());
        let mut previous_end = 0;
        for span in self.spans {
            if span.start >= span.end || span.end > self.document_len {
                return Err(RedactionError::InvalidSpan);
            }
            if span.start < previous_end {
                return Err(RedactionError::UnorderedOrOverlapping);
            }
            if span.rule.rule_id.len() > MAX_CODE_BYTES
                || span.rule.reason_code.len() > MAX_CODE_BYTES
                || !rules.contains(&span.rule)
            {
                return Err(RedactionError::RuleNotAllowed);
            }
            previous_end = span.end;
            hash.update(span.start.to_be_bytes());
            hash.update(span.end.to_be_bytes());
            hash.update(span.rule.rule_id.as_bytes());
            hash.update([0]);
            hash.update(span.rule.reason_code.as_bytes());
            hash.update([0]);
        }
        Ok(Digest(hash.finalize().into()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RedactionError::*;

    const FIRST: RedactionRule<'_> = RedactionRule {
        rule_id: "r-1",
        reason_code: "privacy",
    };
    const SECOND: RedactionRule<'_> = RedactionRule {
        rule_id: "r-2",
        reason_code: "privilege",
    };
    const RULES: &[RedactionRule<'_>] = &[FIRST, SECOND];
    const SCOPE: BundleScope = BundleScope {
        tenant_id: 7,
        case_id: 11,
        format: Format::Eml,
    };
    const KEY: ItemKey = ItemKey {
        custodian_id: 21,
        mailbox_id: 22,
        item_id: 23,
    };
    const fn span(start: u64, end: u64, rule: RedactionRule<'_>) -> RedactionSpan<'_> {
        RedactionSpan { start, end, rule }
    }
    const LOG: RedactionLog<'_> = RedactionLog {
        scope: SCOPE,
        key: KEY,
        original_sha256: Digest([4; 32]),
        document_len: 3,
        post_redaction_sha256: Digest([
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ]),
        spans: &[span(0, 1, FIRST), span(1, 3, SECOND)],
    };
    // Independent V1 test vector for the adjacent spans over b"abc".
    const PIN: RedactionStamp = RedactionStamp {
        key: KEY,
        original_sha256: LOG.original_sha256,
        decision_sha256: Digest([
            0x53, 0x0c, 0xc6, 0x17, 0x32, 0xb4, 0x2b, 0x69, 0xd2, 0x78, 0x01, 0xce, 0x0b, 0xfe,
            0x4a, 0xd3, 0x37, 0xa0, 0x13, 0x9b, 0xc7, 0xd2, 0xa7, 0xe3, 0x52, 0x53, 0xf3, 0x3b,
            0xe0, 0xc6, 0xac, 0x3c,
        ]),
    };

    #[test]
    fn adjacent_ranges_cover_both_boundaries_and_match_the_case_pin() {
        assert_eq!(LOG.verify(SCOPE, PIN, &[SECOND, FIRST], b"abc"), Ok(()));
    }

    #[test]
    fn accepts_gaps_and_binary_offsets_without_decoding_text() {
        let bytes = b"\xff\0\x80\n";
        let log = RedactionLog {
            document_len: 4,
            post_redaction_sha256: Digest(Sha256::digest(bytes).into()),
            spans: &[span(0, 1, FIRST), span(3, 4, FIRST)],
            ..LOG
        };
        assert!(log.stamp(RULES, bytes).is_ok());
    }

    #[test]
    fn rejects_empty_reversed_or_out_of_bounds_ranges() {
        for (start, end) in [(0, 0), (2, 1), (3, 4), (0, 4), (1, u64::MAX)] {
            let log = RedactionLog {
                spans: &[span(start, end, FIRST)],
                ..LOG
            };
            assert_eq!(log.verify(SCOPE, PIN, RULES, b"abc"), Err(InvalidSpan));
        }
    }

    #[test]
    fn never_sorts_merges_or_deduplicates_received_spans() {
        for spans in [
            [span(1, 3, FIRST), span(0, 1, SECOND)],
            [span(0, 2, FIRST), span(1, 3, SECOND)],
            [span(0, 3, FIRST), span(1, 2, FIRST)],
            [span(0, 1, FIRST), span(0, 1, FIRST)],
        ] {
            let log = RedactionLog {
                spans: &spans,
                ..LOG
            };
            assert_eq!(
                log.verify(SCOPE, PIN, RULES, b"abc"),
                Err(UnorderedOrOverlapping)
            );
        }
    }

    #[test]
    fn rejects_unknown_and_cross_paired_codes_without_echoing_input() {
        for rule in [
            RedactionRule {
                rule_id: "private-value",
                ..FIRST
            },
            RedactionRule {
                reason_code: "private-value",
                ..FIRST
            },
            RedactionRule {
                reason_code: SECOND.reason_code,
                ..FIRST
            },
            RedactionRule {
                rule_id: "R-1",
                ..FIRST
            },
        ] {
            let log = RedactionLog {
                spans: &[span(0, 1, rule)],
                ..LOG
            };
            let result = log.verify(SCOPE, PIN, RULES, b"abc");
            assert_eq!(result, Err(RuleNotAllowed));
            assert_eq!(format!("{result:?}"), "Err(RuleNotAllowed)");
        }
        let result = LOG.verify(SCOPE, PIN, RULES, b"xyz");
        assert_eq!(format!("{result:?}"), "Err(DigestMismatch)");
    }

    #[test]
    fn malformed_policy_fails_even_when_the_bad_pair_is_unused() {
        let oversized = "a".repeat(MAX_CODE_BYTES + 1);
        for code in ["", " privacy", "r\0x", "a\u{202e}b", &oversized] {
            for bad in [
                RedactionRule {
                    rule_id: code,
                    ..FIRST
                },
                RedactionRule {
                    reason_code: code,
                    ..FIRST
                },
            ] {
                let rules = [FIRST, SECOND, bad];
                assert_eq!(
                    LOG.verify(SCOPE, PIN, &rules, b"abc"),
                    Err(InvalidAllowlist)
                );
            }
        }
        for rules in [&[][..], &[FIRST, SECOND, FIRST], &[FIRST; MAX_RULES + 1]] {
            assert_eq!(LOG.verify(SCOPE, PIN, rules, b"abc"), Err(InvalidAllowlist));
        }
    }

    #[test]
    fn bounds_counts_and_checks_the_actual_document_length() {
        let too_many = vec![span(0, 1, FIRST); MAX_SPANS + 1];
        for spans in [&[][..], &too_many] {
            let log = RedactionLog { spans, ..LOG };
            assert_eq!(log.verify(SCOPE, PIN, RULES, b"abc"), Err(InvalidSpanCount));
        }
        for document_len in [0, 2, 4, MAX_ITEM_BYTES + 1, u64::MAX] {
            let log = RedactionLog {
                document_len,
                ..LOG
            };
            assert_eq!(log.verify(SCOPE, PIN, RULES, b"abc"), Err(InvalidLength));
        }
    }

    #[test]
    fn requires_positive_authorized_scope_and_source_identity() {
        for scope in [
            BundleScope {
                tenant_id: 0,
                ..SCOPE
            },
            BundleScope {
                case_id: -1,
                ..SCOPE
            },
        ] {
            let log = RedactionLog { scope, ..LOG };
            assert_eq!(log.verify(scope, PIN, RULES, b"abc"), Err(InvalidScope));
        }
        for scope in [
            BundleScope {
                tenant_id: 8,
                ..SCOPE
            },
            BundleScope {
                case_id: 12,
                ..SCOPE
            },
            BundleScope {
                format: Format::Pst,
                ..SCOPE
            },
        ] {
            assert_eq!(LOG.verify(scope, PIN, RULES, b"abc"), Err(InvalidScope));
            let log = RedactionLog { scope, ..LOG };
            assert_eq!(log.verify(scope, PIN, RULES, b"abc"), Err(StampMismatch));
        }
        for key in [
            ItemKey {
                custodian_id: 0,
                ..KEY
            },
            ItemKey {
                mailbox_id: -1,
                ..KEY
            },
            ItemKey { item_id: 0, ..KEY },
        ] {
            let log = RedactionLog { key, ..LOG };
            assert_eq!(log.stamp(RULES, b"abc").err(), Some(InvalidItem));
        }
    }

    #[test]
    fn rejects_missing_or_unchanged_digests_and_rewritten_output() {
        for original_sha256 in [Digest([0; 32]), LOG.post_redaction_sha256] {
            let log = RedactionLog {
                original_sha256,
                ..LOG
            };
            assert_eq!(log.stamp(RULES, b"abc").err(), Some(DigestMismatch));
        }
        for post_redaction_sha256 in [Digest([0; 32]), Digest([1; 32])] {
            let log = RedactionLog {
                post_redaction_sha256,
                ..LOG
            };
            assert_eq!(log.verify(SCOPE, PIN, RULES, b"abc"), Err(DigestMismatch));
        }
        let rewritten = RedactionLog {
            post_redaction_sha256: Digest(Sha256::digest(b"xyz").into()),
            ..LOG
        };
        assert_eq!(
            rewritten.verify(SCOPE, PIN, RULES, b"xyz"),
            Err(StampMismatch)
        );
    }

    #[test]
    fn case_pin_detects_valid_but_unapproved_changes_and_omissions() {
        for spans in [
            &[span(0, 1, FIRST)][..],
            &[span(0, 1, FIRST), span(2, 3, SECOND)],
            &[span(0, 1, SECOND), span(1, 3, SECOND)],
        ] {
            let log = RedactionLog { spans, ..LOG };
            assert_eq!(log.verify(SCOPE, PIN, RULES, b"abc"), Err(StampMismatch));
        }
        for pin in [
            RedactionStamp {
                key: ItemKey { item_id: 24, ..KEY },
                ..PIN
            },
            RedactionStamp {
                original_sha256: Digest([5; 32]),
                ..PIN
            },
            RedactionStamp {
                decision_sha256: Digest([0; 32]),
                ..PIN
            },
        ] {
            assert_eq!(LOG.verify(SCOPE, pin, RULES, b"abc"), Err(StampMismatch));
        }
    }
}

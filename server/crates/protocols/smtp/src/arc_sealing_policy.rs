//! Outbound ARC sealing decisions (RFC 8617 sections 5.1 and 5.2).
//! The caller owns verification, key selection and signing. Never infer a
//! verifier verdict or the origin of Authentication-Results from message text.
//!
//! Sealing deliberately requires UTF-8 headers, CRLF framing and nonblank
//! continuations. Reject an ambiguous wire image before relaxing whitespace.
//! A broken ARC set is a structural refusal. Only a well-formed chain with
//! a conclusive verification failure can receive a new cv=fail marker.
#![forbid(unsafe_code)]

use crate::outbound::arc_chain_validator::parse_arc_chain;
pub use crate::outbound::arc_chain_validator::{ArcCv, ArcError};
use std::fmt;

pub const MAX_INSTANCE: u8 = 50;
// Same incoming wire budgets as received_header_privacy, before unfolding.
pub const MAX_HEADER_BYTES: usize = 256 * 1024;
pub const MAX_FIELDS: usize = 256;
pub const MAX_FIELD_BYTES: usize = 16 * 1024;
const MAX_LINE_BYTES: usize = 998;

/// Trusted observations bound to this message. Neither field may come from
/// a sender, including a sender claiming the configured authserv-id.
#[derive(Clone, Copy, Debug, Default)]
pub struct Evidence {
    /// Zero-based index among ALL logical fields of the locally generated
    /// or verified Authentication-Results. The caller verifies its payload.
    pub verified_results_index: Option<usize>,
    /// Incoming mail-auth verdict. Some(ArcCv::None) confirms absence.
    /// Use Some(ArcCv::Fail) only for a conclusive validation failure.
    /// Missing verification and transient errors must use None.
    pub chain: Option<ArcCv>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SkipReason {
    NoVerifiedResults,
    AlreadyFailed,
    ChainFull,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    HeaderLimit,
    InvalidHeader,
    InvalidAuthservId,
    InvalidResults,
    AmbiguousResults,
    InvalidChain(ArcError),
    InconsistentVerification,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub enum Decision {
    Seal(Seal),
    Skip(SkipReason),
    Refuse(Refusal),
}

#[derive(PartialEq, Eq)]
pub struct Seal {
    pub instance: u8,
    pub cv: ArcCv,
    prefix: String,
}

impl Seal {
    /// Relaxed prior ARC fields in signature order, including their CRLFs.
    /// Append the new set separately. A fresh chain and a new failure marker
    /// both cover only the new set (section 5.1.2). Keep these bytes private.
    pub fn canonical_prefix(&self) -> &[u8] {
        self.prefix.as_bytes()
    }
}

impl fmt::Debug for Seal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Seal")
            .field("instance", &self.instance)
            .field("cv", &self.cv)
            .finish_non_exhaustive()
    }
}

/// Evaluate a complete CRLF-framed message after all local header changes.
/// Only the bounded header block is inspected. Supply the expected authserv-id
/// from local configuration as an ASCII host name. Every Authentication-Results
/// must use a bare host name with an optional version 1. Neither Skip nor
/// Refuse permits adding a set.
pub fn evaluate(raw: &[u8], authserv_id: &str, evidence: Evidence) -> Decision {
    plan(raw, authserv_id, evidence).unwrap_or_else(Decision::Refuse)
}

fn plan(raw: &[u8], authserv_id: &str, evidence: Evidence) -> Result<Decision, Refusal> {
    if !valid_authserv_id(authserv_id) {
        return Err(Refusal::InvalidAuthservId);
    }
    let headers = parse_headers(raw)?;
    let fields: Vec<_> = headers.iter().map(|(k, v)| (*k, v.as_str())).collect();
    let chain = parse_arc_chain(&fields).map_err(Refusal::InvalidChain)?;
    let results = local_results(&fields, authserv_id)?;
    if evidence.verified_results_index.is_none() {
        return Ok(Decision::Skip(SkipReason::NoVerifiedResults));
    }
    if results != evidence.verified_results_index {
        return Err(Refusal::InvalidResults);
    }

    // A previous failure cannot be repaired by a later claim of success.
    if chain.iter().any(|set| set.cv == ArcCv::Fail) {
        return Ok(Decision::Skip(SkipReason::AlreadyFailed));
    }
    let last = chain.last().map_or(0, |set| set.instance);
    if last >= MAX_INSTANCE {
        return Ok(Decision::Skip(SkipReason::ChainFull));
    }
    let instance = last
        .checked_add(1)
        .ok_or(Refusal::InconsistentVerification)?;
    let cv = evidence.chain.ok_or(Refusal::InconsistentVerification)?;
    if chain.is_empty() != (cv == ArcCv::None) {
        return Err(Refusal::InconsistentVerification);
    }
    let prefix = if cv == ArcCv::Pass {
        canonical_prefix(&fields)?
    } else {
        String::new()
    };
    Ok(Decision::Seal(Seal {
        instance,
        cv,
        prefix,
    }))
}

// Accept a bare ASCII host name, including the single-label local service
// used by mail_auth. No suffix matching, wildcards, comments or quoted IDs.
fn valid_authserv_id(id: &str) -> bool {
    (1..=253).contains(&id.len())
        && id.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && id
            .rsplit('.')
            .next()
            .is_some_and(|last| last.bytes().any(|b| b.is_ascii_alphabetic()))
}

fn local_results(fields: &[(&str, &str)], expected: &str) -> Result<Option<usize>, Refusal> {
    // Apply the same restricted service syntax even to foreign results.
    // Skipping a quoted or commented ID could hide a second local claim.
    let mut found = None;
    for (index, &(name, value)) in fields.iter().enumerate() {
        if !name.eq_ignore_ascii_case("Authentication-Results") {
            continue;
        }
        let (service, payload) = value.split_once(';').ok_or(Refusal::InvalidResults)?;
        let service = service.trim_end_matches(' ');
        let id = service.strip_suffix(" 1").unwrap_or(service);
        if !valid_authserv_id(id) || payload.trim_matches(' ').is_empty() {
            return Err(Refusal::InvalidResults);
        }
        if id.eq_ignore_ascii_case(expected) && found.replace(index).is_some() {
            return Err(Refusal::AmbiguousResults);
        }
    }
    Ok(found)
}

fn parse_headers(raw: &[u8]) -> Result<Vec<(&str, String)>, Refusal> {
    // Bound even a delimiter-free input. The blank separator is outside the
    // field budget. Stop before decoding any octets of a BINARYMIME body.
    let window = raw.get(..MAX_HEADER_BYTES + 2).unwrap_or(raw);
    let mut fields: Vec<(&str, String)> = Vec::new();
    let mut remaining = MAX_HEADER_BYTES;
    let mut field_remaining = 0usize;
    for line in window.split_inclusive(|&b| b == b'\n') {
        if line == b"\r\n" {
            return Ok(fields);
        }
        if line.len() > MAX_LINE_BYTES + 2 {
            return Err(Refusal::HeaderLimit);
        }
        remaining = remaining
            .checked_sub(line.len())
            .ok_or(Refusal::HeaderLimit)?;
        let content = line.strip_suffix(b"\r\n").ok_or(Refusal::InvalidHeader)?;
        let text = std::str::from_utf8(content).map_err(|_| Refusal::InvalidHeader)?;
        if text
            .chars()
            .any(|c| (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}'))
        {
            return Err(Refusal::InvalidHeader);
        }
        let part = if text.starts_with([' ', '\t']) {
            if fields.is_empty() || text.trim_ascii().is_empty() {
                return Err(Refusal::InvalidHeader);
            }
            text
        } else {
            if fields.len() >= MAX_FIELDS {
                return Err(Refusal::HeaderLimit);
            }
            let (name, value) = text.split_once(':').ok_or(Refusal::InvalidHeader)?;
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic()) {
                return Err(Refusal::InvalidHeader);
            }
            fields.push((name, String::new()));
            field_remaining = MAX_FIELD_BYTES;
            value
        };
        field_remaining = field_remaining
            .checked_sub(line.len())
            .ok_or(Refusal::HeaderLimit)?;

        // RFC 6376 relaxed whitespace. A fold always starts with WSP.
        // Preserve value case and non-ASCII whitespace, including in tags.
        let (_, value) = fields.last_mut().ok_or(Refusal::InvalidHeader)?;
        for word in part.split([' ', '\t']).filter(|w| !w.is_empty()) {
            if !value.is_empty() {
                value.push(' ');
            }
            value.push_str(word);
        }
    }
    Err(Refusal::InvalidHeader)
}

// Only called after the shared validator accepted every instance and set.
// Preserve the original tag spelling and spacing around '=' and ';', which
// cannot be reconstructed from parsed tag values.
fn canonical_prefix(fields: &[(&str, &str)]) -> Result<String, Refusal> {
    const ORDER: [&str; 3] = [
        "arc-authentication-results",
        "arc-message-signature",
        "arc-seal",
    ];
    let mut ordered = Vec::new();
    for &(name, value) in fields {
        let Some((rank, canonical)) = ORDER
            .iter()
            .enumerate()
            .find(|(_, n)| n.eq_ignore_ascii_case(name))
        else {
            continue;
        };
        let instance = value
            .split_once(';')
            .and_then(|(tag, _)| tag.split_once('='))
            .and_then(|(_, n)| n.trim_matches(' ').parse::<u8>().ok())
            .ok_or(Refusal::InvalidChain(ArcError::InvalidInstance))?;
        ordered.push((instance, rank, canonical, value));
    }
    ordered.sort_unstable_by_key(|&(instance, rank, _, _)| (instance, rank));
    // Output is bounded by the original header bytes. Relaxation never grows a field.
    let mut prefix = String::new();
    for (_, _, name, value) in ordered {
        prefix.push_str(name);
        prefix.push(':');
        prefix.push_str(value);
        prefix.push_str("\r\n");
    }
    Ok(prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "mx.example.org";
    const LOCAL: &str = "Authentication-Results: mx.example.org; spf=pass\r\n";
    const ABSENT: Evidence = Evidence {
        verified_results_index: Some(0),
        chain: Some(ArcCv::None),
    };

    fn set(i: u8, cv: &str) -> String {
        format!(
            "ARC-Seal: i={i}; cv={cv}; d=relay.test; a=rsa-sha256; s=k; b=YQ==\r\n\
             ARC-Message-Signature: i={i}; a=rsa-sha256; d=relay.test; s=k; h=From; bh=Yg==; b=YQ==\r\n\
             ARC-Authentication-Results: i={i}; relay.test; dkim=pass\r\n"
        )
    }

    fn assess(extra: &str, chain: Option<ArcCv>) -> Decision {
        let raw = format!("{LOCAL}{extra}\r\n");
        evaluate(raw.as_bytes(), ID, Evidence { chain, ..ABSENT })
    }

    fn seal(decision: Decision) -> Seal {
        match decision {
            Decision::Seal(seal) => seal,
            other => panic!("expected a seal, got {other:?}"),
        }
    }

    #[test]
    fn first_set_ignores_body_and_unverified_claims() {
        let raw = b"Authentication-Results: mx.example.org; arc=pass\r\n\
                    Subject: ARC-Seal: i=50;\r\n\r\nARC-Seal: i=1;\r\n\xff\0";
        let first = seal(evaluate(raw, ID, ABSENT));
        assert_eq!((first.instance, first.cv), (1, ArcCv::None));
        assert!(first.canonical_prefix().is_empty());
        let unverified = Evidence {
            verified_results_index: None,
            ..ABSENT
        };
        assert_eq!(
            evaluate(raw, ID, unverified),
            Decision::Skip(SkipReason::NoVerifiedResults)
        );
        assert_eq!(
            evaluate(b"From: a@example.org\r\n\r\n", ID, ABSENT),
            Decision::Refuse(Refusal::InvalidResults)
        );
    }

    #[test]
    fn verified_field_must_be_unique_and_at_the_attested_index() {
        let raw = b"Authentication-Results: other.test; spf=pass\r\n\
                    aUtHENTICATION-Results:\r\n\tMX.Example.ORG\t1 ;\r\n spf=fail\r\n\r\n";
        for index in [0, 2, usize::MAX] {
            let evidence = Evidence {
                verified_results_index: Some(index),
                ..ABSENT
            };
            assert_eq!(
                evaluate(raw, ID, evidence),
                Decision::Refuse(Refusal::InvalidResults)
            );
        }
        let evidence = Evidence {
            verified_results_index: Some(1),
            ..ABSENT
        };
        assert_eq!(seal(evaluate(raw, ID, evidence)).instance, 1);
        assert_eq!(
            assess(
                "AUTHENTICATION-results: MX.EXAMPLE.ORG; none\r\n",
                ABSENT.chain
            ),
            Decision::Refuse(Refusal::AmbiguousResults)
        );
        let local = b"Authentication-Results: mailserver; none\r\n\r\n";
        assert_eq!(seal(evaluate(local, "mailserver", ABSENT)).instance, 1);
    }

    #[test]
    fn authserv_id_is_an_exact_local_identity() {
        for value in [
            "notmx.example.org; spf=pass",
            "mx.example.org.evil; spf=pass",
            "sub.mx.example.org; spf=pass",
            "mx.example.org 2; spf=pass",
            "foreign.test; dkim=pass header.d=mx.example.org",
            "mx.example.org (foreign.test); none",
            "mx.example.org",
            "mx.example.org; \t",
            "; spf=pass",
        ] {
            let raw = format!("Authentication-Results: {value}\r\n\r\n");
            assert_eq!(
                evaluate(raw.as_bytes(), ID, ABSENT),
                Decision::Refuse(Refusal::InvalidResults),
                "{value}"
            );
        }
        for id in [
            "",
            "mx..test",
            "-mx.test",
            "mx.test.",
            "mx.test\r\n",
            "mü.test",
            "*.test",
            &"a".repeat(64),
        ] {
            assert_eq!(
                evaluate(b"", id, ABSENT),
                Decision::Refuse(Refusal::InvalidAuthservId)
            );
        }
    }

    #[test]
    fn passing_chain_uses_relaxed_headers_in_numeric_set_order() {
        let first = "Arc-Seal:\t i = 1; cv=none;  d=Relay.test;\r\n\
                     \t a=rsa-sha256; s=K; b=YQ== \t\r\n\
                     ARC-AUTHENTICATION-RESULTS: i=1;\t relay.test; dkim=pass\r\n\
                     ARC-Message-Signature: i=1; a=rsa-sha256; d=relay.test; s=k;\r\n\
                     \th=From; bh=Yg==; b=YQ==\r\n";
        let raw = format!("{}Subject: not signed here\r\n{first}", set(2, "pass"));
        let plan = seal(assess(&raw, Some(ArcCv::Pass)));
        assert_eq!((plan.instance, plan.cv), (3, ArcCv::Pass));
        assert_eq!(
            plan.canonical_prefix(),
            b"arc-authentication-results:i=1; relay.test; dkim=pass\r\n\
              arc-message-signature:i=1; a=rsa-sha256; d=relay.test; s=k; h=From; bh=Yg==; b=YQ==\r\n\
              arc-seal:i = 1; cv=none; d=Relay.test; a=rsa-sha256; s=K; b=YQ==\r\n\
              arc-authentication-results:i=2; relay.test; dkim=pass\r\n\
              arc-message-signature:i=2; a=rsa-sha256; d=relay.test; s=k; h=From; bh=Yg==; b=YQ==\r\n\
              arc-seal:i=2; cv=pass; d=relay.test; a=rsa-sha256; s=k; b=YQ==\r\n"
        );
        assert!(!format!("{plan:?}").contains("relay.test"));
    }

    #[test]
    fn missing_or_contradictory_verdict_cannot_authorize_sealing() {
        let refused = Decision::Refuse(Refusal::InconsistentVerification);
        for verdict in [None, Some(ArcCv::Pass), Some(ArcCv::Fail)] {
            assert_eq!(assess("", verdict), refused);
        }
        for verdict in [None, Some(ArcCv::None)] {
            assert_eq!(assess(&set(1, "none"), verdict), refused);
        }
    }

    #[test]
    fn newly_failed_validation_marks_only_the_new_set_and_failure_is_terminal() {
        let first = set(1, "none");
        let marker = seal(assess(&first, Some(ArcCv::Fail)));
        assert_eq!((marker.instance, marker.cv), (2, ArcCv::Fail));
        assert!(marker.canonical_prefix().is_empty());
        let failed = first + &set(2, "fail");
        for verdict in [ArcCv::Fail, ArcCv::Pass] {
            assert_eq!(
                assess(&failed, Some(verdict)),
                Decision::Skip(SkipReason::AlreadyFailed)
            );
            assert_eq!(
                assess(&format!("{failed}{}", set(3, "pass")), Some(verdict)),
                Decision::Skip(SkipReason::AlreadyFailed)
            );
        }
    }

    #[test]
    fn malformed_chains_never_start_over_or_receive_a_failure_marker() {
        let first = set(1, "none");
        for bad in [
            "ARC-Seal: i=1; cv=none; d=relay.test; a=rsa-sha256; s=k; b=YQ==\r\n".to_owned(),
            set(1, "pass"),
            set(1, "fail"),
            set(2, "pass"),
            first.repeat(2),
            first.replacen("i=1", "i=01", 1),
            first.replacen("cv=none", "cv=none; cv=pass", 1),
            first.replacen("cv=none", "i=1; cv=none", 1),
            format!("{first}{}", set(2, "none")),
            format!("{first}{}", set(3, "pass")),
            format!("{first}{}", set(51, "pass")),
        ] {
            for verdict in [ArcCv::None, ArcCv::Fail, ArcCv::Pass] {
                assert!(matches!(
                    assess(&bad, Some(verdict)),
                    Decision::Refuse(Refusal::InvalidChain(_))
                ));
            }
        }
    }

    #[test]
    fn forty_nine_can_be_extended_once() {
        let mut chain = set(1, "none");
        for i in 2..50 {
            chain.push_str(&set(i, "pass"));
        }
        let plan = seal(assess(&chain, Some(ArcCv::Pass)));
        assert_eq!((plan.instance, plan.cv), (50, ArcCv::Pass));
        let mut seals = plan
            .prefix
            .lines()
            .filter(|line| line.starts_with("arc-seal:"));
        for i in 1..=49 {
            assert!(seals
                .next()
                .is_some_and(|line| line.starts_with(&format!("arc-seal:i={i};"))));
        }
        assert_eq!(seals.next(), None);
        chain.push_str(&set(50, "pass"));
        assert_eq!(
            assess(&chain, Some(ArcCv::Pass)),
            Decision::Skip(SkipReason::ChainFull)
        );
    }

    #[test]
    fn malformed_wire_is_rejected_before_normalization() {
        for raw in [
            " orphan\r\n",
            "ARC-Seal : i=1\r\n",
            "Bad Name: x\r\n",
            "X: 1\r\n\t \r\n",
            "X: \0\r\n",
            "X: \rhidden\r\n",
            "X: 1\nARC-Seal: i=1\r\n",
            "X: \u{85}\r\n",
            "X: \u{2028}\r\n",
            "X: 1\r\n \x0c\r\n",
            "no colon\r\n",
        ] {
            let message = format!("{raw}{LOCAL}\r\n");
            assert_eq!(
                evaluate(message.as_bytes(), ID, ABSENT),
                Decision::Refuse(Refusal::InvalidHeader)
            );
        }
        for raw in [
            LOCAL.as_bytes(),
            b"X: \xff\r\n\r\n",
            b"X: missing terminator",
        ] {
            assert_eq!(
                evaluate(raw, ID, ABSENT),
                Decision::Refuse(Refusal::InvalidHeader)
            );
        }
    }

    #[test]
    fn field_count_and_line_boundaries_are_inclusive() {
        let full = "X:\r\n".repeat(MAX_FIELDS - 1);
        assert_eq!(seal(assess(&full, ABSENT.chain)).instance, 1);
        assert_eq!(
            assess(&(full + "X:\r\n"), ABSENT.chain),
            Decision::Refuse(Refusal::HeaderLimit)
        );
        let value = "a".repeat(MAX_LINE_BYTES - 2);
        assert_eq!(
            seal(assess(&format!("X:{value}\r\n"), ABSENT.chain)).instance,
            1
        );
        assert_eq!(
            assess(&format!("X:{value}a\r\n"), ABSENT.chain),
            Decision::Refuse(Refusal::HeaderLimit)
        );
    }

    // Each full physical line occupies 1000 bytes, mostly discarded WSP.
    fn padded_field(size: usize) -> String {
        let mut field = format!("X:{}\r\n", " ".repeat(996));
        let fold = format!(" {}x\r\n", " ".repeat(996));
        while size - field.len() >= 1000 {
            field.push_str(&fold);
        }
        field.push_str(&format!(" {}x\r\n", " ".repeat(size - field.len() - 4)));
        assert_eq!(field.len(), size);
        field
    }

    #[test]
    fn wire_limits_include_folding_before_relaxation() {
        let field = padded_field(MAX_FIELD_BYTES);
        assert_eq!(seal(assess(&field, ABSENT.chain)).instance, 1);
        assert_eq!(
            assess(&padded_field(MAX_FIELD_BYTES + 1), ABSENT.chain),
            Decision::Refuse(Refusal::HeaderLimit)
        );
        let fields = field.repeat(15);
        let rest = MAX_HEADER_BYTES - LOCAL.len() - fields.len();
        let exact = format!("{fields}{}", padded_field(rest));
        assert_eq!(seal(assess(&exact, ABSENT.chain)).instance, 1);
        assert_eq!(
            assess(&format!("{fields}{}", padded_field(rest + 1)), ABSENT.chain),
            Decision::Refuse(Refusal::HeaderLimit)
        );
    }
}

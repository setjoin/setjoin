//! Offline classification of one RFC 3464 recipient block. The VERP profile is
//! `bounce+local=recipient-domain@bounce-domain` with a bare ASCII dot-atom
//! local part. Reserve '=' for the separator. No quoting or escape decoding.
//! These addresses are predictable. Only independent delivery evidence can
//! authorize a suppression recommendation.
#![forbid(unsafe_code)]

use crate::dsn_delivery_status::{Action, RecipientStatus};
use std::fmt;

const MAX_LOCAL: usize = 64;
const MAX_ADDRESS: usize = 254;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NonNullSender,
    TooLong,
    InvalidDomain,
    WrongDomain,
    InvalidVerp,
    InvalidStatus,
    Unverified,
    RecipientMismatch,
}

/// Untrusted recipient decoded from RCPT TO. Preserve local-part case.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerpRecipient<'a> {
    pub local: &'a str,
    pub domain: &'a str,
}

impl fmt::Debug for VerpRecipient<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerpRecipient").finish_non_exhaustive()
    }
}

impl VerpRecipient<'_> {
    fn matches(self, mailbox: &str) -> bool {
        mailbox.len() <= MAX_ADDRESS
            && mailbox.split_once('@').is_some_and(|(local, domain)| {
                self.local == local && self.domain.eq_ignore_ascii_case(domain)
            })
    }
}

fn valid_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Use the actual SMTP envelope. Both the listener's empty reverse path and
/// the wire null path are accepted. The configured domain must match in full.
pub fn parse_verp<'a>(
    mail_from: &str,
    rcpt_to: &'a str,
    bounce_domain: &str,
) -> Result<VerpRecipient<'a>, Error> {
    if !matches!(mail_from, "" | "<>") {
        return Err(Error::NonNullSender);
    }
    if !valid_domain(bounce_domain) {
        return Err(Error::InvalidDomain);
    }
    if rcpt_to.len() > MAX_ADDRESS {
        return Err(Error::TooLong);
    }
    let (path, domain) = rcpt_to.split_once('@').ok_or(Error::InvalidVerp)?;
    if path.len() > MAX_LOCAL {
        return Err(Error::TooLong);
    }
    if !domain.eq_ignore_ascii_case(bounce_domain) {
        return Err(Error::WrongDomain);
    }
    // The decoded mailbox fits inside the already bounded local part.
    let (local, domain) = path
        .strip_prefix("bounce+")
        .and_then(|payload| payload.split_once('='))
        .ok_or(Error::InvalidVerp)?;
    if !valid_domain(domain)
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/?^_`{|}~".contains(&b))
        })
    {
        return Err(Error::InvalidVerp);
    }
    Ok(VerpRecipient { local, domain })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BounceClass {
    Success,
    Transient,
    MailboxFull,
    /// Permanent failure of this delivery. The recipient may still be valid.
    Hard,
}

fn valid_number(value: &str) -> bool {
    (1..=3).contains(&value.len())
        && (value.len() == 1 || !value.starts_with('0'))
        && value.bytes().all(|b| b.is_ascii_digit())
}

/// Classify only the enhanced Status field, never diagnostic text. A failed
/// delivery can retain its transient code after the retry window expires.
pub fn classify_status(action: Action, status: &str) -> Result<BounceClass, Error> {
    if status.len() > 9 {
        return Err(Error::InvalidStatus);
    }
    let mut parts = status.split('.');
    let class = parts.next();
    if !parts.next().is_some_and(valid_number)
        || !parts.next().is_some_and(valid_number)
        || parts.next().is_some()
    {
        return Err(Error::InvalidStatus);
    }
    let outcome = match (action, class) {
        (Action::Delivered | Action::Relayed | Action::Expanded, Some("2")) => BounceClass::Success,
        (Action::Failed | Action::Delayed, Some("4")) => BounceClass::Transient,
        (Action::Failed, Some("5")) => BounceClass::Hard,
        _ => return Err(Error::InvalidStatus),
    };
    Ok(match status {
        "4.2.2" | "5.2.2" => BounceClass::MailboxFull,
        _ => outcome,
    })
}

/// Host evidence for this exact report and outbound delivery. Default to
/// unverified on missing, expired, ambiguous or replayed evidence.
#[derive(Clone, Copy, Default)]
pub enum Evidence<'a> {
    #[default]
    Unverified,
    /// Supply the original RCPT from trusted send state after authenticating
    /// the report and correlating it to that send in the current tenant.
    /// A VERP match, null sender, ORCPT or domain-level pass alone cannot do so.
    Authenticated { original_recipient: &'a str },
}

#[derive(PartialEq, Eq)]
pub struct Decision<'a> {
    pub class: BounceClass,
    /// Only the locally recorded address can be recommended for suppression.
    pub suppress: Option<&'a str>,
}

impl fmt::Debug for Decision<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Decision")
            .field("class", &self.class)
            .field("suppress", &self.suppress.is_some())
            .finish()
    }
}

/// Evaluate one unambiguous recipient block. Reject mismatches even on
/// authenticated reports. The host owns replay protection and persistence.
pub fn classify_bounce<'a>(
    mail_from: &str,
    rcpt_to: &str,
    bounce_domain: &str,
    report: &RecipientStatus<'_>,
    evidence: Evidence<'a>,
) -> Result<Decision<'a>, Error> {
    let recipient = parse_verp(mail_from, rcpt_to, bounce_domain)?;
    let Evidence::Authenticated { original_recipient } = evidence else {
        return Err(Error::Unverified);
    };
    if !recipient.matches(original_recipient) || !recipient.matches(report.final_recipient) {
        return Err(Error::RecipientMismatch);
    }
    let status = report.update.status;
    let class = classify_status(report.update.action, status)?;
    // Only a bad destination mailbox, bad destination syntax or a moved
    // mailbox without forwarding justifies suppressing future attempts.
    let suppress = matches!(status, "5.1.1" | "5.1.3" | "5.1.6").then_some(original_recipient);
    Ok(Decision { class, suppress })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dsn_delivery_status::Update;
    use proptest::{prelude::*, test_runner::RngSeed};

    const DOMAIN: &str = "bounces.example";
    const RCPT: &str = "bounce+Ab.c+tag=Example.test@BOUNCES.example";
    const ORIGINAL: &str = "Ab.c+tag@example.test";
    const VERIFIED: Evidence<'_> = Evidence::Authenticated {
        original_recipient: ORIGINAL,
    };

    fn report(action: Action, status: &str) -> RecipientStatus<'_> {
        RecipientStatus {
            final_recipient: "Ab.c+tag@EXAMPLE.TEST",
            orcpt: Some("rfc822;unrelated@example.test"),
            update: Update {
                index: 0,
                action,
                status,
            },
        }
    }

    #[test]
    fn null_sender_and_exact_configured_domain_only() {
        for sender in ["", "<>"] {
            assert_eq!(
                parse_verp(sender, RCPT, DOMAIN),
                Ok(VerpRecipient {
                    local: "Ab.c+tag",
                    domain: "Example.test",
                })
            );
        }
        for sender in ["< >", " <>", "<>\r\n", "postmaster@example.test"] {
            assert_eq!(parse_verp(sender, RCPT, DOMAIN), Err(Error::NonNullSender));
        }
        for domain in [
            "example",
            "sub.bounces.example",
            "xbounces.example",
            "bounces.example.test",
        ] {
            assert_eq!(parse_verp("", RCPT, domain), Err(Error::WrongDomain));
        }
        for domain in [
            "",
            ".",
            ".test",
            "x.",
            "x..y",
            "x-y.-z",
            "x-.y",
            "x_y",
            "é.test",
            "[::1]",
            &"d".repeat(64),
        ] {
            let address = format!("bounce+a=b@{domain}");
            assert_eq!(parse_verp("", &address, domain), Err(Error::InvalidDomain));
        }
    }

    #[test]
    fn debug_omits_both_decoded_and_recorded_addresses() {
        let recipient = parse_verp("", RCPT, DOMAIN).unwrap();
        let block = report(Action::Failed, "5.1.1");
        let decision = classify_bounce("", RCPT, DOMAIN, &block, VERIFIED).unwrap();
        assert_eq!(decision.suppress, Some(ORIGINAL));
        for output in [format!("{recipient:?}"), format!("{decision:#?}")] {
            assert!(!output.contains(recipient.local));
            assert!(!output.to_ascii_lowercase().contains("example.test"));
        }
    }

    #[test]
    fn invalid_configuration_precedes_recipient_errors() {
        for address in ["no-domain", &"x".repeat(MAX_ADDRESS + 1)] {
            assert_eq!(
                parse_verp("", address, "bad..domain"),
                Err(Error::InvalidDomain)
            );
        }
    }

    #[test]
    fn rejects_ambiguous_and_injected_paths() {
        for address in [
            "",
            "<>",
            "bounce+a=b",
            "<bounce+a=b@bounces.example>",
            "bounce+a=b@@bounces.example",
            "bounce+a=b@bounces.example ",
            "bounce+a=b@bounces.example\r\nRCPT TO:<x@y>",
            "other+a=b@bounces.example",
            "Bounce+a=b@bounces.example",
            "bounce+a@bounces.example",
            "bounce+=b@bounces.example",
            "bounce+a=@bounces.example",
            "bounce+a=b=c@bounces.example",
            "bounce+a..z=b@bounces.example",
            "bounce+a=-b@bounces.example",
            "bounce+a=b..c@bounces.example",
            "bounce+\"a\"=b@bounces.example",
            "bounce+é=b@bounces.example",
            "bounce+a b=c@bounces.example",
            "bounce+a\0=b@bounces.example",
        ] {
            assert!(parse_verp("", address, DOMAIN).is_err(), "{address:?}");
        }
    }

    #[test]
    fn bounds_include_prefix_separator_and_entire_path() {
        let local = format!("bounce+{}=x", "a".repeat(55));
        let domain = format!("{}.{}.{}", "b".repeat(63), "c".repeat(63), "d".repeat(61));
        let path = format!("{local}@{domain}");
        assert_eq!(local.len(), 64);
        assert_eq!(path.len(), 254);
        assert!(parse_verp("", &path, &domain).is_ok());
        assert_eq!(
            parse_verp("", &format!("{local}x@a"), "a"),
            Err(Error::TooLong)
        );
        assert_eq!(
            parse_verp("", &format!("{path}x"), &format!("{domain}x")),
            Err(Error::TooLong)
        );
    }

    #[test]
    fn only_canonical_action_status_pairs_are_accepted() {
        for status in [
            "",
            "550",
            "550 5.1.1",
            "5",
            "5.1",
            "5..1",
            "5.1.",
            "5.1.1.",
            "5.1.1.1",
            "3.1.1",
            "05.1.1",
            "5.01.1",
            "5.1.00",
            "5.1000.1",
            "5.1.1000",
            "5.1.+1",
            "5.1.１",
            "5.1.1 ",
            "5.1.1\r\n",
            "5.1.1\0",
            "5.1.1 bad",
        ] {
            assert_eq!(
                classify_status(Action::Failed, status),
                Err(Error::InvalidStatus),
                "{status:?}"
            );
        }
        for action in [Action::Delivered, Action::Relayed, Action::Expanded] {
            assert_eq!(classify_status(action, "2.0.0"), Ok(BounceClass::Success));
            assert_eq!(classify_status(action, "5.1.1"), Err(Error::InvalidStatus));
        }
        for (action, status) in [
            (Action::Failed, "2.0.0"),
            (Action::Delayed, "5.1.1"),
            (Action::Delayed, "5.2.2"),
            (Action::Delivered, "4.2.2"),
        ] {
            assert_eq!(classify_status(action, status), Err(Error::InvalidStatus));
        }
    }

    #[test]
    fn suppression_requires_independent_evidence_and_matching_recipients() {
        let mut block = report(Action::Failed, "5.1.1");
        assert_eq!(
            classify_bounce("", RCPT, DOMAIN, &block, Evidence::default()),
            Err(Error::Unverified)
        );
        for other in [
            "ab.c+tag@example.test",
            "Ab.c+tag@example.test.evil",
            "unrelated@example.test",
            &"x".repeat(255),
        ] {
            let evidence = Evidence::Authenticated {
                original_recipient: other,
            };
            assert_eq!(
                classify_bounce("", RCPT, DOMAIN, &block, evidence),
                Err(Error::RecipientMismatch)
            );
            block.final_recipient = other;
            assert_eq!(
                classify_bounce("", RCPT, DOMAIN, &block, VERIFIED),
                Err(Error::RecipientMismatch)
            );
            assert_eq!(
                classify_bounce("", RCPT, DOMAIN, &block, evidence),
                Err(Error::RecipientMismatch)
            );
            block.final_recipient = ORIGINAL;
        }
    }

    #[test]
    fn only_permanent_destination_failures_recommend_the_recorded_recipient() {
        use BounceClass::*;
        for status in ["5.1.1", "5.1.3", "5.1.6"] {
            let block = report(Action::Failed, status);
            assert_eq!(
                classify_bounce("<>", RCPT, DOMAIN, &block, VERIFIED),
                Ok(Decision {
                    class: Hard,
                    suppress: Some(ORIGINAL)
                })
            );
        }
        for (action, status, class) in [
            (Action::Delivered, "2.0.0", Success),
            (Action::Failed, "4.4.7", Transient),
            (Action::Delayed, "4.1.1", Transient),
            (Action::Delayed, "4.2.2", MailboxFull),
            (Action::Failed, "4.2.2", MailboxFull),
            (Action::Failed, "5.2.2", MailboxFull),
            (Action::Failed, "5.2.20", Hard),
            (Action::Failed, "5.7.1", Hard),
            (Action::Failed, "5.1.10", Hard),
            (Action::Failed, "5.999.999", Hard),
        ] {
            let block = report(action, status);
            assert_eq!(
                classify_bounce("", RCPT, DOMAIN, &block, VERIFIED),
                Ok(Decision {
                    class,
                    suppress: None
                })
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x3464_3463),
            ..ProptestConfig::default()
        })]

        #[test]
        fn parsed_paths_round_trip_without_authorizing_suppression(
            local in "[a-zA-Z0-9.+_-]{0,80}|.{0,64}",
            domain in "[a-zA-Z0-9.-]{0,40}",
        ) {
            let address = format!("bounce+{local}={domain}@{DOMAIN}");
            if let Ok(parsed) = parse_verp("", &address, DOMAIN) {
                prop_assert!(address.is_ascii() && address.len() <= MAX_ADDRESS);
                let path = format!("bounce+{}={}", parsed.local, parsed.domain);
                prop_assert!(path.len() <= MAX_LOCAL);
                prop_assert_eq!(parsed.local, local);
                prop_assert_eq!(parsed.domain, domain);
                let mailbox = format!("{}@{}", parsed.local, parsed.domain);
                let mut block = report(Action::Failed, "5.1.1");
                block.final_recipient = &mailbox;
                prop_assert_eq!(classify_bounce("", &address, DOMAIN, &block, Evidence::Unverified),
                    Err(Error::Unverified));
            }
        }
    }
}

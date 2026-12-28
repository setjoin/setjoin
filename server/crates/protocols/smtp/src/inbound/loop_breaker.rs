//! Inbound loop checks for one envelope recipient. Supply unfolded, single-line
//! header fields in order, including duplicates, before adding the local hop.
//! The caller still owns null reverse-path and SMTP DSN notification rules.
#![forbid(unsafe_code)]

pub const DEFAULT_MAX_HOPS: usize = 30;

#[derive(Clone, Copy, Debug)]
pub struct LoopBreaker {
    /// Inclusive limit on incoming Received fields. Zero allows no prior hops.
    pub max_hops: usize,
}

impl Default for LoopBreaker {
    fn default() -> Self {
        Self {
            max_hops: DEFAULT_MAX_HOPS,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rejection {
    InvalidRecipient,
    InvalidHeader,
    TooManyHops,
    DeliveredToCycle,
    XLoopCycle,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Assessment {
    pub hop_count: usize,
    pub suppress: Suppression,
}

/// Suppression requests accumulate across fields. Exchange distinguishes
/// positive (DR) and negative (NDR) delivery status notifications.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Suppression {
    pub auto_reply: bool,
    pub oof: bool,
    pub delivery_report: bool,
    pub non_delivery_report: bool,
}

impl LoopBreaker {
    /// Stop at the first rejection. Only an entire ASCII mailbox can prove a
    /// cycle. X-Loop may also contain unrelated, non-address identifiers.
    pub fn check(
        &self,
        headers: &[(&str, &str)],
        recipient: &str,
    ) -> Result<Assessment, Rejection> {
        if recipient.contains('\t') {
            return Err(Rejection::InvalidRecipient);
        }
        let recipient = mailbox(recipient).ok_or(Rejection::InvalidRecipient)?;
        let matches_recipient = |value: &str| {
            mailbox(value).is_some_and(|address| address.eq_ignore_ascii_case(recipient))
        };
        let mut result = Assessment::default();
        for &(name, value) in headers {
            if name.is_empty()
                || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':')
                || value
                    .chars()
                    .any(|c| (c.is_control() && c != '\t') || matches!(c, '\u{2028}' | '\u{2029}'))
            {
                return Err(Rejection::InvalidHeader);
            }
            if name.eq_ignore_ascii_case("Received") {
                result.hop_count = result
                    .hop_count
                    .checked_add(1)
                    .filter(|&count| count <= self.max_hops)
                    .ok_or(Rejection::TooManyHops)?;
            } else if name.eq_ignore_ascii_case("Delivered-To") && matches_recipient(value) {
                return Err(Rejection::DeliveredToCycle);
            } else if name.eq_ignore_ascii_case("X-Loop") && matches_recipient(value) {
                return Err(Rejection::XLoopCycle);
            } else {
                result.suppress.observe(name, value);
            }
        }
        Ok(result)
    }
}

// Strip outer horizontal whitespace and one balanced path wrapper.
// Preserve plus tags and every dot in the local part.
fn mailbox(value: &str) -> Option<&str> {
    let value = value.trim_matches([' ', '\t']);
    let address = match value.strip_prefix('<') {
        Some(inner) => inner.strip_suffix('>')?,
        None => value,
    };
    let (local, domain) = address.split_once('@')?;
    let valid_atom = |atom: &str| {
        !atom.is_empty()
            && atom
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
    };
    let valid_label = |label: &str| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    };
    (address.len() <= 254
        && local.len() <= 64
        && local.split('.').all(valid_atom)
        && domain.split('.').all(valid_label))
    .then_some(address)
}

impl Suppression {
    const ALL: Self = Self {
        auto_reply: true,
        oof: true,
        delivery_report: true,
        non_delivery_report: true,
    };

    pub(crate) fn observe(&mut self, name: &str, value: &str) {
        if name.eq_ignore_ascii_case("Auto-Submitted") {
            // RFC 3834 permits parameters after the keyword. Only "no"
            // explicitly identifies a manually submitted message.
            let keyword = value.split_once(';').map_or(value, |(word, _)| word);
            if !keyword.trim_matches([' ', '\t']).eq_ignore_ascii_case("no") {
                *self = Self::ALL;
            }
        } else if name.eq_ignore_ascii_case("Precedence") {
            let value = value.trim_matches([' ', '\t']);
            if ["bulk", "list", "junk", "auto_reply"]
                .iter()
                .any(|token| value.eq_ignore_ascii_case(token))
            {
                *self = Self::ALL;
            }
        } else if name.eq_ignore_ascii_case("X-Auto-Response-Suppress") {
            for token in value.split(',').map(|part| part.trim_matches([' ', '\t'])) {
                if token.eq_ignore_ascii_case("All") {
                    *self = Self::ALL;
                    break;
                }
                let dsn = token.eq_ignore_ascii_case("DSN");
                self.delivery_report |= dsn || token.eq_ignore_ascii_case("DR");
                self.non_delivery_report |= dsn || token.eq_ignore_ascii_case("NDR");
                self.auto_reply |= token.eq_ignore_ascii_case("AutoReply");
                self.oof |= token.eq_ignore_ascii_case("OOF");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RCPT: &str = "a.b+tag@example.org";
    const HOP: (&str, &str) = ("rEcEiVeD", "from example.org");
    const SUPPRESS: &str = "X-Auto-Response-Suppress";

    fn check(headers: &[(&str, &str)]) -> Result<Assessment, Rejection> {
        LoopBreaker::default().check(headers, RCPT)
    }

    #[test]
    fn inclusive_hop_limit_counts_only_received_fields() {
        assert_eq!(check(&[]), Ok(Assessment::default()));
        let mut fields = vec![HOP; 30];
        fields.extend([("Received-SPF", "pass"), ("Subject", "Received: from here")]);
        assert_eq!(check(&fields).unwrap().hop_count, 30);
        fields.extend([HOP, ("Invalid:", "later")]);
        assert_eq!(check(&fields), Err(Rejection::TooManyHops));

        let zero = LoopBreaker { max_hops: 0 };
        assert!(zero.check(&[], RCPT).is_ok());
        assert_eq!(zero.check(&[HOP], RCPT), Err(Rejection::TooManyHops));
        let unlimited = LoopBreaker {
            max_hops: usize::MAX,
        };
        assert_eq!(unlimited.check(&[HOP], RCPT).unwrap().hop_count, 1);
    }

    #[test]
    fn checks_every_cycle_marker_against_the_envelope_recipient() {
        for (name, error) in [
            ("delivered-TO", Rejection::DeliveredToCycle),
            ("x-LOOP", Rejection::XLoopCycle),
        ] {
            let headers = [
                (name, "other@example.org"),
                (name, " <A.B+tAG@Example.ORG> "),
            ];
            assert_eq!(check(&headers), Err(error));
            assert_eq!(
                LoopBreaker::default().check(&[(name, RCPT)], " <a.B+tag@example.org> "),
                Err(error)
            );
            for other in [
                "a.b@example.org",
                "ab+tag@example.org",
                "xa.b+tag@example.org",
                "a.b+tag@example.org.test",
                "a.b+tag@example.org, other@example.org",
                "Name <a.b+tag@example.org>",
                "<<a.b+tag@example.org>>",
                "a.b+tag@exämple.org",
                "list-id",
            ] {
                assert_eq!(
                    check(&[(name, other), ("To", RCPT)]),
                    Ok(Assessment::default()),
                    "{other}"
                );
            }
        }
    }

    #[test]
    fn unfolded_tabs_preserve_hops_cycles_and_suppression_tokens() {
        let fields = [
            ("Received", "from example.org\tby mx.example.org"),
            ("Auto-Submitted", "\tno\t; x=y"),
            (SUPPRESS, "None,\tOOF\t"),
        ];
        assert_eq!(
            check(&fields),
            Ok(Assessment {
                hop_count: 1,
                suppress: Suppression {
                    oof: true,
                    ..Default::default()
                },
            })
        );
        assert_eq!(
            check(&[("Delivered-To", "\t<a.b+tag@example.org>\t")]),
            Err(Rejection::DeliveredToCycle)
        );
        assert_eq!(
            check(&[("Precedence", "\tbulk\t")]).unwrap().suppress,
            Suppression::ALL
        );
    }

    #[test]
    fn invalid_inputs_cannot_be_trimmed_into_a_match() {
        for recipient in [
            "",
            "<>",
            "@example.org",
            "a@@example.org",
            "ü@example.org",
            "a..b@example.org",
            "\ta.b+tag@example.org",
            "a.b+tag@example.org\t",
        ] {
            assert_eq!(
                LoopBreaker::default().check(&[], recipient),
                Err(Rejection::InvalidRecipient)
            );
        }
        for control in [
            "\r",
            "\n",
            "\r\nX-Loop: ",
            "\0",
            "\x7f",
            "\u{0085}",
            "\u{2028}",
            "\u{2029}",
        ] {
            let value = format!("{RCPT}{control}");
            assert_eq!(
                LoopBreaker::default().check(&[], &value),
                Err(Rejection::InvalidRecipient)
            );
            for field in [
                "Delivered-To",
                "X-Loop",
                "Received",
                SUPPRESS,
                "Auto-Submitted",
                "Precedence",
            ] {
                assert_eq!(check(&[(field, &value)]), Err(Rejection::InvalidHeader));
            }
        }
        assert_eq!(
            check(&[("Received\r\nX-Loop", RCPT)]),
            Err(Rejection::InvalidHeader)
        );
    }

    #[test]
    fn automated_and_bulk_messages_suppress_all_responses_without_rejecting_delivery() {
        for value in ["auto-generated", "Auto-Replied; x=y", "extension", ""] {
            let headers = [
                ("Auto-Submitted", "no"),
                ("AUTO-submitted", value),
                ("Auto-Submitted", "no"),
            ];
            assert_eq!(check(&headers).unwrap().suppress, Suppression::ALL);
        }
        for value in [" bulk ", "LiSt", "JUNK", "auto_reply"] {
            assert_eq!(
                check(&[("preCeDence", value)]).unwrap().suppress,
                Suppression::ALL
            );
        }
        let benign = [
            ("Auto-Submitted", " No ; x=auto-replied"),
            ("Precedence", "listings"),
            (SUPPRESS, "None, RN, NRN, Alligator, NoOOF, AutoReplyLater"),
        ];
        assert_eq!(check(&benign), Ok(Assessment::default()));
    }

    #[test]
    fn exchange_tokens_are_independent_and_accumulate_across_fields() {
        for (token, expected) in [
            ("All", Suppression::ALL),
            (
                "AutoReply",
                Suppression {
                    auto_reply: true,
                    ..Default::default()
                },
            ),
            (
                "OOF",
                Suppression {
                    oof: true,
                    ..Default::default()
                },
            ),
            (
                "DR",
                Suppression {
                    delivery_report: true,
                    ..Default::default()
                },
            ),
            (
                "NDR",
                Suppression {
                    non_delivery_report: true,
                    ..Default::default()
                },
            ),
            (
                "DSN",
                Suppression {
                    delivery_report: true,
                    non_delivery_report: true,
                    ..Default::default()
                },
            ),
        ] {
            assert_eq!(
                check(&[(SUPPRESS, token)]).unwrap().suppress,
                expected,
                "{token}"
            );
        }
        let fields = [
            ("x-auto-response-suppress", " DR, oOf, NRN "),
            (SUPPRESS, "autoREPLY, ndr"),
            (SUPPRESS, "None"),
        ];
        assert_eq!(check(&fields).unwrap().suppress, Suppression::ALL);
        assert_eq!(
            check(&[(SUPPRESS, "All"), ("X-Loop", RCPT)]),
            Err(Rejection::XLoopCycle)
        );
    }
}

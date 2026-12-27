//! Plan Exchange journal copies for one organization's envelope snapshot.
//! The caller resolves directory membership and supplies trusted transport
//! metadata, including all envelope recipients (even blind copies).
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    /// Both endpoints belong to the organization.
    Internal,
    /// The sender or the recipient is outside the organization.
    External,
    Global,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct JournalRule {
    pub enabled: bool,
    pub scope: Scope,
    /// Match mail sent to or from a member. None covers all participants.
    pub recipient_group_id: Option<i64>,
    pub journal_mailbox_id: i64,
}

#[derive(Clone, Copy)]
pub struct Participant<'a> {
    pub internal: bool,
    /// Effective distribution group memberships after directory expansion.
    pub group_ids: &'a [i64],
}

#[derive(Clone, Copy)]
pub struct Message<'a> {
    /// Stable transport identity shared only by deliveries of the same message.
    pub message_id: &'a str,
    pub sender: Participant<'a>,
    pub recipients: &'a [Participant<'a>],
    /// Set by transport for journal reports. Never trust a sender-supplied header.
    pub already_journaled: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct JournalCopy<'a> {
    pub message_id: &'a str,
    pub journal_mailbox_id: i64,
}

impl JournalRule {
    fn matches(&self, message: &Message<'_>) -> bool {
        // A mixed envelope can qualify for both scopes. The group and scope
        // must apply to the same delivery.
        message.recipients.iter().any(|recipient| {
            let internal = message.sender.internal && recipient.internal;
            let in_scope = match self.scope {
                Scope::Internal => internal,
                Scope::External => !internal,
                Scope::Global => true,
            };
            in_scope
                && self.recipient_group_id.is_none_or(|group| {
                    message.sender.group_ids.contains(&group)
                        || recipient.group_ids.contains(&group)
                })
        })
    }
}

/// Return one copy per exact message ID and destination across the entire batch.
/// Skip messages with empty IDs and rules with non-positive destination IDs.
/// Callers must enforce uniqueness of this key across retries when queuing copies.
#[must_use]
pub fn evaluate<'a>(rules: &[JournalRule], messages: &[Message<'a>]) -> BTreeSet<JournalCopy<'a>> {
    let mut copies = BTreeSet::new();
    for message in messages {
        if message.already_journaled || message.message_id.is_empty() {
            continue;
        }
        for rule in rules {
            if rule.enabled && rule.journal_mailbox_id > 0 && rule.matches(message) {
                copies.insert(JournalCopy {
                    message_id: message.message_id,
                    journal_mailbox_id: rule.journal_mailbox_id,
                });
            }
        }
    }
    copies
}

#[cfg(test)]
mod tests {
    use super::Scope::*;
    use super::*;

    const MEMBER: Participant<'static> = Participant {
        internal: true,
        group_ids: &[4, 7],
    };
    const STAFF: Participant<'static> = Participant {
        internal: true,
        group_ids: &[],
    };
    const OUTSIDE: Participant<'static> = Participant {
        internal: false,
        group_ids: &[],
    };
    const MESSAGE: Message<'static> = Message {
        message_id: "m1",
        sender: STAFF,
        recipients: &[MEMBER],
        already_journaled: false,
    };

    fn rule(scope: Scope, mailbox: i64, group: Option<i64>) -> JournalRule {
        JournalRule {
            enabled: true,
            scope,
            recipient_group_id: group,
            journal_mailbox_id: mailbox,
        }
    }

    fn copy(message_id: &str, journal_mailbox_id: i64) -> JournalCopy<'_> {
        JournalCopy {
            message_id,
            journal_mailbox_id,
        }
    }

    #[test]
    fn scopes_cover_internal_inbound_and_outbound_deliveries() {
        let rules = [
            rule(Internal, 1, None),
            rule(External, 2, None),
            rule(Global, 3, None),
        ];
        let inbound = Message {
            message_id: "in",
            sender: OUTSIDE,
            ..MESSAGE
        };
        let outbound = Message {
            message_id: "out",
            recipients: &[OUTSIDE],
            ..MESSAGE
        };
        assert_eq!(
            evaluate(&rules, &[MESSAGE, inbound, outbound]),
            BTreeSet::from([
                copy("m1", 1),
                copy("m1", 3),
                copy("in", 2),
                copy("in", 3),
                copy("out", 2),
                copy("out", 3),
            ])
        );
    }

    #[test]
    fn mixed_envelope_does_not_transfer_membership_between_recipients() {
        let mixed = Message {
            recipients: &[OUTSIDE, STAFF, MEMBER],
            ..MESSAGE
        };
        let rules = [
            rule(Internal, 1, Some(7)),
            rule(External, 2, Some(7)),
            rule(External, 3, None),
            rule(Global, 4, Some(8)),
        ];
        assert_eq!(
            evaluate(&rules, &[mixed]),
            BTreeSet::from([copy("m1", 1), copy("m1", 3)])
        );
    }

    #[test]
    fn group_target_also_covers_mail_from_a_member() {
        let outbound = Message {
            sender: MEMBER,
            recipients: &[OUTSIDE],
            ..MESSAGE
        };
        assert_eq!(
            evaluate(&[rule(External, 1, Some(4))], &[outbound]),
            BTreeSet::from([copy("m1", 1)])
        );
    }

    #[test]
    fn overlapping_rules_recipients_and_repeated_envelopes_share_one_copy_per_key() {
        let rules = [
            rule(Global, 1, None),
            rule(Internal, 1, Some(4)),
            rule(External, 1, None),
            rule(Global, 2, Some(7)),
        ];
        let mixed = Message {
            recipients: &[MEMBER, MEMBER, OUTSIDE],
            ..MESSAGE
        };
        let other = Message {
            message_id: "m2",
            ..MESSAGE
        };
        assert_eq!(
            evaluate(&rules, &[mixed, MESSAGE, other]),
            BTreeSet::from([copy("m1", 1), copy("m1", 2), copy("m2", 1), copy("m2", 2)])
        );
    }

    #[test]
    fn journal_reports_are_suppressed_for_every_destination_and_scope() {
        let report = Message {
            already_journaled: true,
            recipients: &[MEMBER, OUTSIDE],
            ..MESSAGE
        };
        let rules = [
            rule(Internal, 1, Some(4)),
            rule(External, 2, None),
            rule(Global, 3, None),
        ];
        assert!(evaluate(&rules, &[report]).is_empty());
        assert_eq!(
            evaluate(&rules, &[report, MESSAGE]),
            evaluate(&rules, &[MESSAGE])
        );
    }

    #[test]
    fn invalid_copy_keys_do_not_suppress_valid_copies_in_the_same_batch() {
        let unidentified = Message {
            message_id: "",
            ..MESSAGE
        };
        let rules = [
            rule(Global, -1, None),
            rule(Global, 0, None),
            rule(Global, 1, None),
        ];
        assert_eq!(
            evaluate(&rules, &[unidentified, MESSAGE]),
            BTreeSet::from([copy("m1", 1)])
        );
    }

    #[test]
    fn disabled_rules_and_empty_envelopes_produce_no_copies() {
        let global = rule(Global, 1, None);
        let disabled = JournalRule {
            enabled: false,
            ..global
        };
        let empty = Message {
            recipients: &[],
            ..MESSAGE
        };
        assert!(evaluate(&[disabled], &[MESSAGE]).is_empty());
        assert!(evaluate(&[global], &[empty]).is_empty());
    }
}

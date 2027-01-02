//! Delegated Sent placement (ARCH-044). The caller resolves live authority and
//! the content digest. The submission reducer still owns holds, quota and writes.
#![forbid(unsafe_code)]

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SendMode {
    SendAs,
    SendOnBehalf,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SentCopyLocation {
    BothCopies,
    #[default]
    SenderOnly,
    SharedMailboxOnly,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SentCopyPolicy {
    pub send_as: SentCopyLocation,
    pub send_on_behalf: SentCopyLocation,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DelegatedSend {
    pub sender_mailbox_id: i64,
    pub shared_mailbox_id: i64,
    pub mode: SendMode,
    /// Live grant check for this actor, shared mailbox and requested mode.
    pub grant_active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SentCopyError {
    InactiveGrant,
    InvalidSenderMailboxId,
    InvalidSharedMailboxId,
}

/// Each destination gets a Sent row referencing the same content-addressed MIME.
#[derive(Debug, PartialEq, Eq)]
pub struct SentCopyPlan<'a> {
    pub mailbox_ids: Vec<i64>,
    pub content_sha256: &'a [u8; 32],
}

impl SentCopyPolicy {
    /// Import `MessageCopyForSentAsEnabled` and `MessageCopyForSendOnBehalfEnabled`
    /// independently. A true flag adds the shared copy for that mode only.
    ///
    /// #1548 US5 Q2 requires a forward migration for shared provisioning.
    /// Keep V035's false/false column defaults for personal creation. Only the
    /// authorized fresh shared INSERT should explicitly set both flags true
    /// with `delegated_sent_policy = 'both'`. An unbound row can also back a
    /// distribution group. Never backfill existing rows or reset either flag
    /// on conflict, rebind or delegate grant.
    pub fn from_exchange_flags(copy_for_sent_as: bool, copy_for_send_on_behalf: bool) -> Self {
        fn location(enabled: bool) -> SentCopyLocation {
            if enabled {
                SentCopyLocation::BothCopies
            } else {
                SentCopyLocation::SenderOnly
            }
        }

        Self {
            send_as: location(copy_for_sent_as),
            send_on_behalf: location(copy_for_send_on_behalf),
        }
    }

    pub fn evaluate(
        self,
        send: DelegatedSend,
        content_sha256: &[u8; 32],
    ) -> Result<SentCopyPlan<'_>, SentCopyError> {
        if !send.grant_active {
            return Err(SentCopyError::InactiveGrant);
        }
        let sender = send.sender_mailbox_id;
        let shared = send.shared_mailbox_id;
        if sender <= 0 {
            return Err(SentCopyError::InvalidSenderMailboxId);
        }
        if shared <= 0 {
            return Err(SentCopyError::InvalidSharedMailboxId);
        }

        let location = match send.mode {
            SendMode::SendAs => self.send_as,
            SendMode::SendOnBehalf => self.send_on_behalf,
        };
        let mailbox_ids = match location {
            SentCopyLocation::BothCopies if sender != shared => vec![sender, shared],
            SentCopyLocation::BothCopies | SentCopyLocation::SenderOnly => vec![sender],
            SentCopyLocation::SharedMailboxOnly => vec![shared],
        };
        Ok(SentCopyPlan {
            mailbox_ids,
            content_sha256,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::SendMode::{SendAs, SendOnBehalf};
    use super::SentCopyLocation::{BothCopies, SenderOnly, SharedMailboxOnly};
    use super::*;

    const SEND: DelegatedSend = DelegatedSend {
        sender_mailbox_id: 11,
        shared_mailbox_id: 22,
        mode: SendAs,
        grant_active: true,
    };
    const SHA256: [u8; 32] = [42; 32];
    const V035: &str = include_str!(
        "../../../../../sql/dbschema/V035__longtail_r1_consolidation_and_smtp_fence.sql"
    );

    fn normalized_sql(source: &str) -> String {
        source
            .lines()
            .filter(|line| !line.trim_start().starts_with("--"))
            .flat_map(str::split_whitespace)
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn personal_create_inherits_v035_defaults_and_admin_edits_preserve_policy() {
        use crate::sql::{MAILBOX_CREATE, MAILBOX_UPDATE};

        let create = normalized_sql(MAILBOX_CREATE.sql);
        assert!(create.starts_with("INSERT INTO mailboxes (user_id, domain_id,"));
        assert!(create.contains("SELECT u.id, u.domain_id, $2, $3, 'personal', FALSE,"));
        assert!(create.contains("WHERE u.id = $1 AND ($5::bigint = 0 OR u.domain_id = $5)"));
        for contract in [MAILBOX_CREATE, MAILBOX_UPDATE] {
            let sql = contract.sql.to_ascii_lowercase();
            assert!(!sql.contains("message_copy_for_"), "{}", contract.id);
            assert!(!sql.contains("delegated_sent_policy"), "{}", contract.id);
        }

        assert!(normalized_sql(V035).contains(concat!(
            "ALTER TABLE public.mailboxes ",
            "ALTER COLUMN message_copy_for_sent_as_enabled SET DEFAULT false, ",
            "ALTER COLUMN message_copy_for_send_on_behalf_enabled SET DEFAULT false;"
        )));
    }

    #[test]
    fn personal_defaults_keep_both_modes_private() -> Result<(), SentCopyError> {
        let digest = SHA256;
        let policy = SentCopyPolicy::default();
        assert_eq!(policy, SentCopyPolicy::from_exchange_flags(false, false));
        for mode in [SendAs, SendOnBehalf] {
            let send = DelegatedSend { mode, ..SEND };
            let plan = policy.evaluate(send, &digest)?;
            assert_eq!(plan.mailbox_ids, [11]);
            assert!(std::ptr::eq(plan.content_sha256, &digest));
        }
        Ok(())
    }

    #[test]
    fn shared_creation_requires_explicit_dual_copy_flags() -> Result<(), SentCopyError> {
        // V035 permits an explicit true/true pair. Omission still gives false/false.
        let guard = include_str!("../../../../../sql/reducers/mail_policy_write_guard.sql");
        for source in [V035, guard] {
            assert!(normalized_sql(source).contains(concat!(
                "IF TG_OP = 'INSERT' THEN IF NEW.delegated_sent_policy = 'both' AND ",
                "NEW.message_copy_for_sent_as_enabled = NEW.message_copy_for_send_on_behalf_enabled ",
                "THEN RETURN NEW; END IF; RAISE EXCEPTION ",
                "'mailboxes must be created with the default Sent policy' USING ERRCODE = '42501';"
            )));
        }

        let digest = SHA256;
        let policy = SentCopyPolicy::from_exchange_flags(true, true);
        for mode in [SendAs, SendOnBehalf] {
            let plan = policy.evaluate(DelegatedSend { mode, ..SEND }, &digest)?;
            assert_eq!(plan.mailbox_ids, [11, 22]);
            assert!(std::ptr::eq(plan.content_sha256, &digest));
        }
        Ok(())
    }

    #[test]
    fn modes_select_destinations_independently() -> Result<(), SentCopyError> {
        let cases: &[_] = &[
            (BothCopies, &[11, 22][..]),
            (SenderOnly, &[11][..]),
            (SharedMailboxOnly, &[22][..]),
        ];
        for &(send_as, as_ids) in cases {
            for &(send_on_behalf, behalf_ids) in cases {
                let policy = SentCopyPolicy {
                    send_as,
                    send_on_behalf,
                };
                for (mode, expected) in [(SendAs, as_ids), (SendOnBehalf, behalf_ids)] {
                    let plan = policy.evaluate(DelegatedSend { mode, ..SEND }, &SHA256)?;
                    assert_eq!(plan.mailbox_ids, expected);
                }
            }
        }
        Ok(())
    }

    #[test]
    fn exchange_flags_only_toggle_the_shared_copy() {
        for (as_flag, behalf_flag, send_as, send_on_behalf) in [
            (false, false, SenderOnly, SenderOnly),
            (false, true, SenderOnly, BothCopies),
            (true, false, BothCopies, SenderOnly),
            (true, true, BothCopies, BothCopies),
        ] {
            assert_eq!(
                SentCopyPolicy::from_exchange_flags(as_flag, behalf_flag),
                SentCopyPolicy {
                    send_as,
                    send_on_behalf,
                }
            );
        }
    }

    #[test]
    fn every_location_requires_a_live_grant_and_two_positive_ids() {
        for location in [BothCopies, SenderOnly, SharedMailboxOnly] {
            let policy = SentCopyPolicy {
                send_as: location,
                send_on_behalf: location,
            };
            for mode in [SendAs, SendOnBehalf] {
                let send = DelegatedSend { mode, ..SEND };
                let revoked = DelegatedSend {
                    grant_active: false,
                    ..send
                };
                assert_eq!(
                    policy.evaluate(revoked, &SHA256),
                    Err(SentCopyError::InactiveGrant)
                );
                for invalid in [0, -1] {
                    let bad_sender = DelegatedSend {
                        sender_mailbox_id: invalid,
                        ..send
                    };
                    let bad_shared = DelegatedSend {
                        shared_mailbox_id: invalid,
                        ..send
                    };
                    assert_eq!(
                        policy.evaluate(bad_sender, &SHA256),
                        Err(SentCopyError::InvalidSenderMailboxId)
                    );
                    assert_eq!(
                        policy.evaluate(bad_shared, &SHA256),
                        Err(SentCopyError::InvalidSharedMailboxId)
                    );
                }
            }
        }
    }

    #[test]
    fn coincident_destinations_produce_one_row() -> Result<(), SentCopyError> {
        let send = DelegatedSend {
            shared_mailbox_id: SEND.sender_mailbox_id,
            ..SEND
        };
        let plan = SentCopyPolicy::from_exchange_flags(true, true).evaluate(send, &SHA256)?;
        assert_eq!(plan.mailbox_ids, [11]);
        Ok(())
    }
}

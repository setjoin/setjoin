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
    #[default]
    BothCopies,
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
    /// Exchange's MessageCopyForSentAsEnabled and MessageCopyForSendOnBehalfEnabled
    /// toggle the additional shared copy. SharedMailboxOnly is a Setjoin option.
    pub fn from_exchange_flags(
        message_copy_for_sent_as_enabled: bool,
        message_copy_for_send_on_behalf_enabled: bool,
    ) -> Self {
        fn location(enabled: bool) -> SentCopyLocation {
            if enabled {
                SentCopyLocation::BothCopies
            } else {
                SentCopyLocation::SenderOnly
            }
        }

        Self {
            send_as: location(message_copy_for_sent_as_enabled),
            send_on_behalf: location(message_copy_for_send_on_behalf_enabled),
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

    #[test]
    fn defaults_to_both_with_one_borrowed_digest() -> Result<(), SentCopyError> {
        let digest = SHA256;
        for mode in [SendAs, SendOnBehalf] {
            let plan =
                SentCopyPolicy::default().evaluate(DelegatedSend { mode, ..SEND }, &digest)?;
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
        let plan = SentCopyPolicy::default().evaluate(send, &SHA256)?;
        assert_eq!(plan.mailbox_ids, [11]);
        Ok(())
    }
}

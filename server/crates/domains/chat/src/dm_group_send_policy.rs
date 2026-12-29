//! Internal DM and group send preflight. Supply current server authority and
//! the immutable conversation kind and peer, never grants from the request.
//! Fold account-wide sending bans into `Access::can_send`. Serialize retries
//! with membership and block changes. The writer must recheck
//! authority and enforce durable uniqueness in the sending transaction.
#![forbid(unsafe_code)]

use crate::direct_msg_block_guard::{DirectMsgBlockGuard, Intent};
pub use crate::{
    channel_federation_policy::MAX_ATTACHMENTS,
    direct_msg_block_guard::{Access, User},
    message_rate_guard::{MAX_BODY_BYTES, MAX_MENTIONS},
    offline_sync::ClientId,
};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Thread {
    pub tenant_id: i64,
    pub thread_id: i64,
}

/// A live, directional grant for this pair, in addition to both tenants' policy.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct FederationGrant {
    pub sender: User,
    pub recipient: User,
}

#[derive(Clone, Copy)]
pub struct Direct<'a> {
    pub peer: User,
    pub recipient: Access,
    pub sender_blocks: &'a DirectMsgBlockGuard,
    pub recipient_blocks: &'a DirectMsgBlockGuard,
    pub federation: Option<FederationGrant>,
}

impl Direct<'_> {
    /// Check initiation before creating a DM. A grant never bypasses a block.
    pub fn authorize(&self, sender: Access) -> Result<(), Denial> {
        let pair = FederationGrant {
            sender: User {
                tenant_id: sender.actor.tenant_id,
                user_id: sender.actor.user_id,
            },
            recipient: self.peer,
        };
        if sender.actor.tenant_id != self.peer.tenant_id && self.federation != Some(pair) {
            return Err(Denial::Forbidden);
        }
        self.sender_blocks
            .admit(sender, Intent::Direct(self.peer), |_| {
                Some((self.recipient_blocks, self.recipient))
            })
            .map(|_| ())
            .map_err(|_| Denial::Forbidden)
    }
}

#[derive(Clone, Copy)]
pub enum Conversation<'a> {
    Direct(Direct<'a>),
    Group,
}

/// Current sender row for the resolved thread. Project removed members as
/// inactive and thread-specific posting bans as blocked.
#[derive(Clone, Copy)]
pub struct Membership<'a> {
    pub thread: Thread,
    pub user_id: i64,
    pub active: bool,
    pub blocked: bool,
    pub conversation: Conversation<'a>,
}

#[derive(Clone, Copy)]
pub struct Message<'a> {
    pub thread: Thread,
    pub client_message_id: ClientId,
    pub body: &'a str,
    /// All decoded mention IDs before deduplication.
    pub mentions: &'a [i64],
    /// Ordered content addresses of the resolved attachments.
    pub attachments: &'a [[u8; 32]],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidClientId,
    InvalidBody,
    TooManyMentions,
    InvalidMention,
    TooManyAttachments,
    InvalidAttachment,
    ClientIdConflict,
    AtCapacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use = "only Send permits a new write"]
pub enum Decision {
    Send,
    Duplicate,
}

impl Message<'_> {
    fn fingerprint(&self) -> Result<[u8; 32], Denial> {
        if self.client_message_id == [0; 16] {
            return Err(Denial::InvalidClientId);
        }
        if self.body.len() > MAX_BODY_BYTES {
            return Err(Denial::InvalidBody);
        }
        if self.mentions.len() > MAX_MENTIONS {
            return Err(Denial::TooManyMentions);
        }
        if self.attachments.len() > MAX_ATTACHMENTS {
            return Err(Denial::TooManyAttachments);
        }
        if self.body.contains('\0') || (self.body.trim().is_empty() && self.attachments.is_empty())
        {
            return Err(Denial::InvalidBody);
        }
        // Length-prefix the variable fields so no two field splits alias.
        let mut digest = Sha256::new();
        digest.update(self.body.len().to_be_bytes());
        digest.update(self.body.as_bytes());
        digest.update(self.mentions.len().to_be_bytes());
        for id in self.mentions {
            if *id <= 0 {
                return Err(Denial::InvalidMention);
            }
            digest.update(id.to_be_bytes());
        }
        for attachment in self.attachments {
            // A missing digest cannot identify a resolved attachment for retries.
            if *attachment == [0; 32] {
                return Err(Denial::InvalidAttachment);
            }
            digest.update(attachment);
        }
        Ok(digest.finalize().into())
    }
}

/// Use one instance per sender across sessions for a bounded retry window.
/// Keep accepted IDs until the window is retired, even at capacity.
/// A duplicate indicates prior admission only. Confirm delivery separately.
#[derive(Default)]
pub struct SendPolicy {
    accepted: HashMap<(Thread, i64, ClientId), [u8; 32]>,
}

pub const MAX_TRACKED_SENDS: usize = 4_096;

impl SendPolicy {
    pub fn admit(
        &mut self,
        sender: Access,
        membership: Option<Membership<'_>>,
        message: Message<'_>,
    ) -> Result<Decision, Denial> {
        let member = membership.ok_or(Denial::Forbidden)?;
        let actor = sender.actor;
        if actor.tenant_id <= 0
            || actor.user_id <= 0
            || actor.guest
            || !sender.active
            || !sender.chat_entitled
            || !sender.can_send
            || actor.tenant_id != message.thread.tenant_id
            || message.thread.thread_id <= 0
            || member.thread != message.thread
            || member.user_id != actor.user_id
            || !member.active
            || member.blocked
        {
            return Err(Denial::Forbidden);
        }
        if let Conversation::Direct(dm) = member.conversation {
            dm.authorize(sender)?;
        }

        let fingerprint = message.fingerprint()?;
        let key = (message.thread, actor.user_id, message.client_message_id);
        if let Some(previous) = self.accepted.get(&key) {
            return if *previous == fingerprint {
                Ok(Decision::Duplicate)
            } else {
                Err(Denial::ClientIdConflict)
            };
        }
        if self.accepted.len() >= MAX_TRACKED_SENDS {
            return Err(Denial::AtCapacity);
        }
        self.accepted
            .try_reserve(1)
            .map_err(|_| Denial::AtCapacity)?;
        self.accepted.insert(key, fingerprint);
        Ok(Decision::Send)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::direct_msg_block_guard::{self as blocks, Actor, Change, List};

    const ALICE: User = User {
        tenant_id: 1,
        user_id: 10,
    };
    const BOB: User = User {
        user_id: 20,
        ..ALICE
    };
    const THREAD: Thread = Thread {
        tenant_id: 1,
        thread_id: 7,
    };
    const MEMBER: Membership<'static> = Membership {
        thread: THREAD,
        user_id: ALICE.user_id,
        active: true,
        blocked: false,
        conversation: Conversation::Group,
    };
    const MESSAGE: Message<'static> = Message {
        thread: THREAD,
        client_message_id: [1; 16],
        body: "hello",
        mentions: &[],
        attachments: &[],
    };

    fn access(user: User) -> Access {
        Access {
            actor: Actor {
                tenant_id: user.tenant_id,
                user_id: user.user_id,
                guest: false,
            },
            active: true,
            chat_entitled: true,
            can_send: true,
            tenant_allows_external_dms: true,
        }
    }

    fn guard(user: User) -> Result<DirectMsgBlockGuard, blocks::Denial> {
        const EMPTY: List<'static> = List {
            peers: &[],
            total: 0,
        };
        DirectMsgBlockGuard::from_snapshot(user, EMPTY, EMPTY)
    }

    #[test]
    fn requires_active_unblocked_membership_for_this_actor_tenant_and_thread() {
        let mut policy = SendPolicy::default();
        let sender = access(ALICE);
        for row in [
            None,
            Some(Membership {
                active: false,
                ..MEMBER
            }),
            Some(Membership {
                blocked: true,
                ..MEMBER
            }),
            Some(Membership {
                user_id: BOB.user_id,
                ..MEMBER
            }),
            Some(Membership {
                thread: Thread {
                    thread_id: 8,
                    ..THREAD
                },
                ..MEMBER
            }),
            Some(Membership {
                thread: Thread {
                    tenant_id: 2,
                    ..THREAD
                },
                ..MEMBER
            }),
        ] {
            assert_eq!(policy.admit(sender, row, MESSAGE), Err(Denial::Forbidden));
        }
        assert_eq!(
            policy.admit(sender, Some(MEMBER), MESSAGE),
            Ok(Decision::Send)
        );
    }

    #[test]
    fn disabled_or_revoked_senders_cannot_replay() {
        let mut policy = SendPolicy::default();
        let sender = access(ALICE);
        assert_eq!(
            policy.admit(sender, Some(MEMBER), MESSAGE),
            Ok(Decision::Send)
        );
        for denied in [
            Access {
                active: false,
                ..sender
            },
            Access {
                can_send: false,
                ..sender
            },
            Access {
                chat_entitled: false,
                ..sender
            },
            access(User {
                tenant_id: 2,
                ..ALICE
            }),
        ] {
            assert_eq!(
                policy.admit(denied, Some(MEMBER), MESSAGE),
                Err(Denial::Forbidden)
            );
        }
        let removed = Membership {
            active: false,
            ..MEMBER
        };
        assert_eq!(
            policy.admit(sender, Some(removed), MESSAGE),
            Err(Denial::Forbidden)
        );
    }

    #[test]
    fn removal_hides_retry_outcomes_and_preserves_the_original_send() {
        let mut policy = SendPolicy::default();
        let mut send = |member, message| policy.admit(access(ALICE), member, message);
        let original = Message {
            mentions: &[BOB.user_id; MAX_MENTIONS],
            attachments: &[[1; 32], [2; 32]],
            ..MESSAGE
        };
        let reordered = Message {
            attachments: &[[2; 32], [1; 32]],
            ..original
        };
        let fresh = Message {
            client_message_id: [2; 16],
            ..original
        };
        assert_eq!(send(Some(MEMBER), original), Ok(Decision::Send));
        for message in [original, reordered, fresh] {
            assert_eq!(send(None, message), Err(Denial::Forbidden));
        }
        assert_eq!(send(Some(MEMBER), reordered), Err(Denial::ClientIdConflict));
        assert_eq!(send(Some(MEMBER), original), Ok(Decision::Duplicate));
        assert_eq!(send(Some(MEMBER), fresh), Ok(Decision::Send));
    }

    #[test]
    fn caps_utf8_bytes_and_counts_repeated_ids_before_deduplication() {
        let mut policy = SendPolicy::default();
        let mut send = |message| policy.admit(access(ALICE), Some(MEMBER), message);
        let body = "é".repeat(MAX_BODY_BYTES / 2);
        let over = format!("{body}x");
        assert_eq!(
            send(Message {
                body: &over,
                ..MESSAGE
            }),
            Err(Denial::InvalidBody)
        );
        assert_eq!(
            send(Message {
                mentions: &[20; MAX_MENTIONS + 1],
                ..MESSAGE
            }),
            Err(Denial::TooManyMentions)
        );
        assert_eq!(
            send(Message {
                attachments: &[[3; 32]; MAX_ATTACHMENTS + 1],
                ..MESSAGE
            }),
            Err(Denial::TooManyAttachments)
        );
        assert_eq!(
            send(Message {
                body: &body,
                mentions: &[20; MAX_MENTIONS],
                attachments: &[[3; 32]; MAX_ATTACHMENTS],
                ..MESSAGE
            }),
            Ok(Decision::Send)
        );
    }

    #[test]
    fn invalid_payloads_leave_the_id_available_for_correction() {
        let mut policy = SendPolicy::default();
        let mut send = |message| policy.admit(access(ALICE), Some(MEMBER), message);
        let missing = Message {
            client_message_id: [0; 16],
            ..MESSAGE
        };
        let blank = Message {
            body: " ",
            ..MESSAGE
        };
        let invalid = Message {
            mentions: &[0],
            ..MESSAGE
        };
        assert_eq!(send(missing), Err(Denial::InvalidClientId));
        assert_eq!(send(blank), Err(Denial::InvalidBody));
        assert_eq!(send(invalid), Err(Denial::InvalidMention));
        assert_eq!(send(MESSAGE), Ok(Decision::Send));
    }

    #[test]
    fn full_window_preserves_existing_retries() {
        let mut policy = SendPolicy::default();
        let mut send = |id: u128| {
            let message = Message {
                client_message_id: id.to_be_bytes(),
                ..MESSAGE
            };
            policy.admit(access(ALICE), Some(MEMBER), message)
        };
        for id in 1..=MAX_TRACKED_SENDS as u128 {
            assert_eq!(send(id), Ok(Decision::Send));
        }
        assert_eq!(send(u128::MAX), Err(Denial::AtCapacity));
        assert_eq!(send(1), Ok(Decision::Duplicate));
    }

    #[test]
    fn identical_retry_is_a_no_op_and_changed_content_cannot_replace_it() {
        let mut policy = SendPolicy::default();
        let mut send = |message| policy.admit(access(ALICE), Some(MEMBER), message);
        assert_eq!(send(MESSAGE), Ok(Decision::Send));
        for changed in [
            Message {
                body: "changed",
                ..MESSAGE
            },
            Message {
                mentions: &[20],
                ..MESSAGE
            },
            Message {
                attachments: &[[3; 32]],
                ..MESSAGE
            },
        ] {
            assert_eq!(send(changed), Err(Denial::ClientIdConflict));
        }
        assert_eq!(send(MESSAGE), Ok(Decision::Duplicate));
        assert_eq!(policy.accepted.len(), 1);
    }

    #[test]
    fn client_ids_are_independent_across_senders_threads_and_tenants() {
        let mut policy = SendPolicy::default();
        for (user, thread) in [
            (ALICE, THREAD),
            (BOB, THREAD),
            (
                ALICE,
                Thread {
                    thread_id: 8,
                    ..THREAD
                },
            ),
            (
                User {
                    tenant_id: 2,
                    ..ALICE
                },
                Thread {
                    tenant_id: 2,
                    ..THREAD
                },
            ),
        ] {
            let member = Membership {
                thread,
                user_id: user.user_id,
                ..MEMBER
            };
            let message = Message { thread, ..MESSAGE };
            assert_eq!(
                policy.admit(access(user), Some(member), message),
                Ok(Decision::Send)
            );
        }
    }

    #[test]
    fn direct_send_rechecks_disabled_peer_and_blocks_before_dedup() -> Result<(), blocks::Denial> {
        let mut policy = SendPolicy::default();
        let sender_blocks = guard(ALICE)?;
        let mut recipient_blocks = guard(BOB)?;
        let mut send = |recipient, recipient_blocks: &DirectMsgBlockGuard| {
            let dm = Direct {
                peer: BOB,
                recipient,
                sender_blocks: &sender_blocks,
                recipient_blocks,
                federation: None,
            };
            let member = Membership {
                conversation: Conversation::Direct(dm),
                ..MEMBER
            };
            policy.admit(access(ALICE), Some(member), MESSAGE)
        };
        assert_eq!(send(access(BOB), &recipient_blocks), Ok(Decision::Send));
        let disabled = Access {
            active: false,
            ..access(BOB)
        };
        assert_eq!(send(disabled, &recipient_blocks), Err(Denial::Forbidden));
        recipient_blocks.change(access(BOB), ALICE, Change::Block)?;
        assert_eq!(send(access(BOB), &recipient_blocks), Err(Denial::Forbidden));
        Ok(())
    }

    #[test]
    fn cross_tenant_dm_needs_an_explicit_directional_grant() -> Result<(), blocks::Denial> {
        let remote = User {
            tenant_id: 2,
            ..BOB
        };
        let sender_blocks = guard(ALICE)?;
        let recipient_blocks = guard(remote)?;
        let mut dm = Direct {
            peer: remote,
            recipient: access(remote),
            sender_blocks: &sender_blocks,
            recipient_blocks: &recipient_blocks,
            federation: None,
        };
        assert_eq!(dm.authorize(access(ALICE)), Err(Denial::Forbidden));
        dm.federation = Some(FederationGrant {
            sender: remote,
            recipient: ALICE,
        });
        assert_eq!(dm.authorize(access(ALICE)), Err(Denial::Forbidden));
        dm.federation = Some(FederationGrant {
            sender: ALICE,
            recipient: remote,
        });
        assert_eq!(dm.authorize(access(ALICE)), Ok(()));
        dm.recipient.tenant_allows_external_dms = false;
        assert_eq!(dm.authorize(access(ALICE)), Err(Denial::Forbidden));
        Ok(())
    }
}

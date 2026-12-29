//! G07 (#1167) checks send admission and retries before any durable write.

use setjoin_chat::{
    direct_msg_block_guard::{Actor, Change, Decision as Preference, DirectMsgBlockGuard, List},
    dm_group_send_policy::{
        Access, Conversation, Decision, Denial, Direct, FederationGrant, Membership, Message,
        SendPolicy, Thread, User, MAX_ATTACHMENTS, MAX_BODY_BYTES, MAX_MENTIONS, MAX_TRACKED_SENDS,
    },
};

const ALICE: User = User {
    tenant_id: 7,
    user_id: 11,
};
const BOB: User = User {
    user_id: 12,
    ..ALICE
};
const GROUP: Membership<'static> = Membership {
    thread: Thread {
        tenant_id: ALICE.tenant_id,
        thread_id: 41,
    },
    user_id: ALICE.user_id,
    active: true,
    blocked: false,
    conversation: Conversation::Group,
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
        tenant_allows_external_dms: false,
    }
}

fn preferences(owner: User) -> DirectMsgBlockGuard {
    const EMPTY: List<'static> = List {
        peers: &[],
        total: 0,
    };
    DirectMsgBlockGuard::from_snapshot(owner, EMPTY, EMPTY).unwrap()
}

fn direct(dm: Direct<'_>) -> Membership<'_> {
    Membership {
        thread: Thread {
            thread_id: 42,
            ..GROUP.thread
        },
        conversation: Conversation::Direct(dm),
        ..GROUP
    }
}

fn internal_dm<'a>(
    sender_blocks: &'a DirectMsgBlockGuard,
    recipient_blocks: &'a DirectMsgBlockGuard,
) -> Membership<'a> {
    direct(Direct {
        peer: BOB,
        recipient: access(BOB),
        sender_blocks,
        recipient_blocks,
        federation: None,
    })
}

fn message(thread: Thread) -> Message<'static> {
    Message {
        thread,
        client_message_id: [1; 16],
        body: "Ready for review",
        mentions: &[],
        attachments: &[],
    }
}

#[test]
fn internal_dm_rechecks_both_block_lists_before_revealing_a_retry() {
    let mut outgoing = preferences(ALICE);
    let mut incoming = preferences(BOB);
    let mut policy = SendPolicy::default();
    let mut send = |sender_blocks: &DirectMsgBlockGuard, recipient_blocks: &DirectMsgBlockGuard| {
        let member = internal_dm(sender_blocks, recipient_blocks);
        policy.admit(access(ALICE), Some(member), message(member.thread))
    };

    assert_eq!(
        incoming.change(access(BOB), ALICE, Change::Mute),
        Ok(Preference::Changed)
    );
    assert_eq!(send(&outgoing, &incoming), Ok(Decision::Send));
    assert_eq!(
        incoming.change(access(BOB), ALICE, Change::Block),
        Ok(Preference::Changed)
    );
    assert_eq!(send(&outgoing, &incoming), Err(Denial::Forbidden));
    assert_eq!(
        incoming.change(access(BOB), ALICE, Change::Unblock),
        Ok(Preference::Changed)
    );
    assert_eq!(send(&outgoing, &incoming), Ok(Decision::Duplicate));
    assert_eq!(
        outgoing.change(access(ALICE), BOB, Change::Block),
        Ok(Preference::Changed)
    );
    assert_eq!(send(&outgoing, &incoming), Err(Denial::Forbidden));
}

#[test]
fn external_dm_requires_the_ordered_pair_and_both_tenant_permissions_on_retry() {
    let remote = User {
        tenant_id: 8,
        ..BOB
    };
    let sender = Access {
        tenant_allows_external_dms: true,
        ..access(ALICE)
    };
    let mut dm = Direct {
        peer: remote,
        recipient: Access {
            tenant_allows_external_dms: true,
            ..access(remote)
        },
        sender_blocks: &preferences(ALICE),
        recipient_blocks: &preferences(remote),
        federation: None,
    };
    let mut policy = SendPolicy::default();
    let mut send = |sender, dm| {
        let member = direct(dm);
        policy.admit(sender, Some(member), message(member.thread))
    };
    assert_eq!(dm.authorize(sender), Err(Denial::Forbidden));
    dm.federation = Some(FederationGrant {
        sender: ALICE,
        recipient: remote,
    });
    assert_eq!(dm.authorize(sender), Ok(()));
    assert_eq!(send(sender, dm), Ok(Decision::Send));
    assert_eq!(send(access(ALICE), dm), Err(Denial::Forbidden));
    dm.recipient.chat_entitled = false;
    assert_eq!(send(sender, dm), Err(Denial::Forbidden));
    dm.recipient.chat_entitled = true;
    dm.recipient.tenant_allows_external_dms = false;
    assert_eq!(send(sender, dm), Err(Denial::Forbidden));
    dm.recipient.tenant_allows_external_dms = true;
    for stale in [
        None,
        Some(FederationGrant {
            sender: remote,
            recipient: ALICE,
        }),
        Some(FederationGrant {
            sender: ALICE,
            recipient: BOB,
        }),
    ] {
        let retry = Direct {
            federation: stale,
            ..dm
        };
        assert_eq!(send(sender, retry), Err(Denial::Forbidden));
    }
    assert_eq!(send(sender, dm), Ok(Decision::Duplicate));
}

#[test]
fn group_retry_checks_current_authority_before_disclosing_content_conflicts() {
    let mut policy = SendPolicy::default();
    let sender = access(ALICE);
    let original = message(GROUP.thread);
    let changed = Message {
        body: "Revised",
        ..original
    };
    assert_eq!(
        policy.admit(sender, Some(GROUP), original),
        Ok(Decision::Send)
    );

    let forbidden = Err(Denial::Forbidden);
    for member in [
        None,
        Some(Membership {
            active: false,
            ..GROUP
        }),
        Some(Membership {
            blocked: true,
            ..GROUP
        }),
        Some(Membership {
            user_id: BOB.user_id,
            ..GROUP
        }),
        Some(Membership {
            thread: Thread {
                thread_id: 42,
                ..GROUP.thread
            },
            ..GROUP
        }),
        Some(Membership {
            thread: Thread {
                tenant_id: 8,
                ..GROUP.thread
            },
            ..GROUP
        }),
    ] {
        assert_eq!(policy.admit(sender, member, original), forbidden);
        assert_eq!(policy.admit(sender, member, changed), forbidden);
    }
    for revoked in [
        Access {
            active: false,
            ..sender
        },
        Access {
            chat_entitled: false,
            ..sender
        },
        Access {
            can_send: false,
            ..sender
        },
        Access {
            actor: Actor {
                guest: true,
                ..sender.actor
            },
            ..sender
        },
        access(User {
            tenant_id: 8,
            ..ALICE
        }),
    ] {
        assert_eq!(policy.admit(revoked, Some(GROUP), changed), forbidden);
    }
    assert_eq!(
        policy.admit(sender, Some(GROUP), changed),
        Err(Denial::ClientIdConflict)
    );
    assert_eq!(
        policy.admit(sender, Some(GROUP), original),
        Ok(Decision::Duplicate)
    );
}

#[test]
fn dm_and_group_enforce_inclusive_payload_limits_before_reserving_the_id() {
    let outgoing = preferences(ALICE);
    let incoming = preferences(BOB);
    let dm = internal_dm(&outgoing, &incoming);
    let mut policy = SendPolicy::default();
    let body = "é".repeat(32_768);
    assert_eq!(body.len(), MAX_BODY_BYTES);
    let over = format!("{body}x");
    let mentions = [BOB.user_id; 33];
    let attachments = [[5; 32]; 9];
    assert_eq!(mentions.len(), MAX_MENTIONS + 1);
    assert_eq!(attachments.len(), MAX_ATTACHMENTS + 1);

    // Reuse the same client ID in both threads within one sender's window.
    for member in [dm, GROUP] {
        let mut send = |msg: Message<'_>| policy.admit(access(ALICE), Some(member), msg);
        let valid = Message {
            body: &body,
            mentions: &mentions[..MAX_MENTIONS],
            attachments: &attachments[..MAX_ATTACHMENTS],
            ..message(member.thread)
        };
        assert_eq!(
            send(Message {
                body: &over,
                ..valid
            }),
            Err(Denial::InvalidBody)
        );
        assert_eq!(
            send(Message {
                mentions: &mentions,
                ..valid
            }),
            Err(Denial::TooManyMentions)
        );
        assert_eq!(
            send(Message {
                attachments: &attachments,
                ..valid
            }),
            Err(Denial::TooManyAttachments)
        );
        assert_eq!(send(valid), Ok(Decision::Send));
        assert_eq!(send(valid), Ok(Decision::Duplicate));
    }
}

#[test]
fn missing_attachment_digest_never_reserves_a_dm_or_group_retry_id() {
    let outgoing = preferences(ALICE);
    let incoming = preferences(BOB);
    let mut policy = SendPolicy::default();
    for member in [internal_dm(&outgoing, &incoming), GROUP] {
        let mut send = |msg: Message<'_>| policy.admit(access(ALICE), Some(member), msg);
        let valid = Message {
            body: "",
            attachments: &[[1; 32]],
            ..message(member.thread)
        };
        let missing = Message {
            attachments: &[[0; 32]],
            ..valid
        };
        let mixed = Message {
            attachments: &[[1; 32], [0; 32]],
            ..message(member.thread)
        };
        assert_eq!(send(missing), Err(Denial::InvalidAttachment));
        assert_eq!(send(mixed), Err(Denial::InvalidAttachment));
        assert_eq!(send(valid), Ok(Decision::Send));
        assert_eq!(send(missing), Err(Denial::InvalidAttachment));
        assert_eq!(send(valid), Ok(Decision::Duplicate));
    }
}

#[test]
fn attachment_only_send_preserves_order_and_multiplicity_on_replay() {
    let mut policy = SendPolicy::default();
    let mut send = |msg: Message<'_>| policy.admit(access(ALICE), Some(GROUP), msg);
    let blank = Message {
        body: " \t",
        ..message(GROUP.thread)
    };
    let valid = Message {
        body: "",
        attachments: &[[1; 32], [2; 32]],
        mentions: &[12, 13, 12],
        ..blank
    };
    assert_eq!(send(blank), Err(Denial::InvalidBody));
    assert_eq!(
        send(Message {
            body: "a\0b",
            ..valid
        }),
        Err(Denial::InvalidBody)
    );
    assert_eq!(
        send(Message {
            client_message_id: [0; 16],
            ..valid
        }),
        Err(Denial::InvalidClientId)
    );
    for invalid in [0, -1] {
        assert_eq!(
            send(Message {
                mentions: &[12, invalid],
                ..valid
            }),
            Err(Denial::InvalidMention)
        );
    }
    assert_eq!(send(valid), Ok(Decision::Send));
    for changed in [
        Message {
            mentions: &[12, 12, 13],
            ..valid
        },
        Message {
            mentions: &[12, 13],
            ..valid
        },
        Message {
            attachments: &[[2; 32], [1; 32]],
            ..valid
        },
    ] {
        assert_eq!(send(changed), Err(Denial::ClientIdConflict));
    }
    assert_eq!(send(valid), Ok(Decision::Duplicate));
}

#[test]
fn dm_and_group_share_one_bounded_window_without_evicting_old_retries() {
    let outgoing = preferences(ALICE);
    let incoming = preferences(BOB);
    let dm = internal_dm(&outgoing, &incoming);
    let mut policy = SendPolicy::default();
    let mut send = |member: Membership<'_>, id: u128, body: &str| {
        let msg = Message {
            client_message_id: id.to_be_bytes(),
            body,
            ..message(member.thread)
        };
        policy.admit(access(ALICE), Some(member), msg)
    };
    let last = MAX_TRACKED_SENDS as u128;
    assert_eq!(last, 4_096);
    assert_eq!(send(dm, 1, "update"), Ok(Decision::Send));
    for id in 2..=last {
        assert_eq!(send(GROUP, id, "update"), Ok(Decision::Send));
    }
    for (member, id) in [(dm, 1), (GROUP, last)] {
        assert_eq!(send(member, last + 1, "update"), Err(Denial::AtCapacity));
        assert_eq!(send(member, id, "changed"), Err(Denial::ClientIdConflict));
        assert_eq!(send(member, id, "update"), Ok(Decision::Duplicate));
    }
}

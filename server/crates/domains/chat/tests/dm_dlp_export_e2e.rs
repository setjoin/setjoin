//! In-memory DM retention and federation. The suite_chat DM export test
//! checks evidence and DLP with database-backed authorization.

use setjoin_chat::{
    channel_federation_policy::{
        Action, Attachment, Denial, DlpVerdict, FederationPolicy, GuestAccess, ShareScope,
    },
    chat_lifecycle_facade::ChatLifecycleFacade,
    message_edit_ledger::{HoldSnapshot, MessageKey},
    retention_purge_plan::{
        self, Conversation, ConversationKind, Holds, RetentionPolicy, Tombstone,
    },
};

const TARGET: MessageKey = MessageKey {
    channel_id: 31,
    message_id: 41,
};
const CLEAR: Holds = Holds {
    legal: false,
    litigation: false,
};
const FREE: HoldSnapshot = HoldSnapshot {
    conversation: CLEAR,
    message: CLEAR,
};

#[test]
fn holds_veto_dm_expiry_until_release() {
    let lifecycle = ChatLifecycleFacade::new(TARGET.channel_id).unwrap();
    let policy = RetentionPolicy {
        dm_days: Some(1),
        channel_days: Some(30),
        ..RetentionPolicy::default()
    };
    let preview = |holds: HoldSnapshot| {
        let dm = Conversation {
            id: TARGET.channel_id,
            kind: ConversationKind::DirectMessage,
            override_days: None,
            holds: holds.conversation,
            is_gxp: false,
            change_seq: 8,
            last_purged_seq: 5,
        };
        let row = retention_purge_plan::Message {
            conversation_id: dm.id,
            id: TARGET.message_id,
            seq: 8,
            created_at_secs: 100,
            pinned: false,
            tombstoned: false,
            holds: holds.message,
        };
        lifecycle
            .plan_purge(Some(dm), policy, row.created_at_secs + 86_400, &[row])
            .unwrap()
    };
    for hold in [
        Holds {
            legal: true,
            ..CLEAR
        },
        Holds {
            litigation: true,
            ..CLEAR
        },
    ] {
        for snapshot in [
            HoldSnapshot {
                conversation: hold,
                ..FREE
            },
            HoldSnapshot {
                message: hold,
                ..FREE
            },
        ] {
            let veto = preview(snapshot);
            assert!(veto.tombstones.is_empty());
            assert_eq!(veto.last_purged_seq, 5);
        }
    }
    let released = preview(FREE);
    assert_eq!(
        released.tombstones,
        [Tombstone {
            id: TARGET.message_id,
            seq: 8
        }]
    );
    assert_eq!(released.last_purged_seq, 8);
}

#[test]
fn federated_dm_posts_require_clean_attachments_and_grant_no_compliance_access() {
    let mut federation = FederationPolicy::new("home.test", &["peer.test"], &[], 84).unwrap();
    federation.enable();
    let (peer, _eviction) = federation
        .admit(
            [1; 16],
            TARGET.channel_id,
            "peer.test",
            GuestAccess::ReadAndPost,
        )
        .unwrap();
    assert_eq!(
        federation.authorize(&peer, TARGET.channel_id, Action::ReadMessages),
        Ok(())
    );
    for action in [Action::Compliance, Action::Retention] {
        assert_eq!(
            federation.authorize(&peer, TARGET.channel_id, action),
            Err(Denial::Forbidden)
        );
    }

    let file = Attachment {
        scope: ShareScope {
            local_domain: "home.test",
            peer_domain: "peer.test",
            channel_id: TARGET.channel_id,
        },
        mime: "text/plain",
        bytes: 42,
        sha256: [3; 32],
        dlp: DlpVerdict::Clean { sha256: [3; 32] },
    };
    let post = |dlp| {
        federation.authorize(
            &peer,
            TARGET.channel_id,
            Action::PostMessage {
                attachments: &[file, Attachment { dlp, ..file }],
            },
        )
    };
    assert_eq!(post(file.dlp), Ok(()));
    for verdict in [
        DlpVerdict::Blocked,
        DlpVerdict::Pending,
        DlpVerdict::Unavailable,
        DlpVerdict::Clean { sha256: [4; 32] },
    ] {
        assert_eq!(post(verdict), Err(Denial::DlpDenied));
    }
}

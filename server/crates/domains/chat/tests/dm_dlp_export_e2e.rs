//! In-memory DM evidence, release decisions and retention previews.

// Authz mints sealed principals against live grants. Compile the production
// ledger and planner together with only their principal inputs supplied here.
extern crate self as setjoin_authz;
#[path = "../src/channel_export_plan.rs"]
mod channel_export_plan;
#[path = "../src/message_edit_ledger.rs"]
mod message_edit_ledger;

use channel_export_plan::{
    plan_channel_export, Attachment, ExportError, ExportGrant, ExportMode, ExportRow, Message,
};
use message_edit_ledger::{
    Access, Action, Change, HoldSnapshot, MemberAccess, MemberView, MessageEditLedger, MessageKey,
};
use principals::{AdminPrincipal, UserPrincipal};
use setjoin_chat::{
    channel_federation_policy::{
        self, Action as PeerAction, Denial, DlpVerdict, FederationPolicy, GuestAccess,
    },
    chat_lifecycle_facade::ChatLifecycleFacade,
    reaction_pin_policy::{self, Channel},
    retention_purge_plan::{
        self, Conversation, ConversationKind, Holds, RetentionPolicy, Tombstone,
    },
    MANAGE, VIEW,
};
use setjoin_contracts::ids::{ActorId, Generation};

mod principals {
    use setjoin_contracts::ids::{ActorId, Generation};

    pub struct UserPrincipal {
        pub id: ActorId,
        pub tenant: i64,
    }

    impl UserPrincipal {
        pub fn user(&self) -> ActorId {
            self.id
        }
        pub fn domain_id(&self) -> Option<i64> {
            Some(self.tenant)
        }
        pub fn generation(&self) -> Generation {
            Generation(2)
        }
        pub fn is_guest(&self) -> bool {
            false
        }
        pub fn impersonator(&self) -> Option<ActorId> {
            None
        }
        pub fn agent_grant_id(&self) -> Option<&str> {
            None
        }
    }

    pub struct AdminPrincipal {
        pub id: ActorId,
        pub generation: Generation,
        pub permission: &'static str,
    }

    impl AdminPrincipal {
        pub fn actor(&self) -> ActorId {
            self.id
        }
        pub fn generation(&self) -> Generation {
            self.generation
        }
        pub fn require_global_permission(&self, required: &[&str]) -> Result<(), ()> {
            required.contains(&self.permission).then_some(()).ok_or(())
        }
    }
}

const DM: Channel = Channel {
    tenant_id: 7,
    channel_id: 31,
};
const TARGET: MessageKey = MessageKey {
    channel_id: DM.channel_id,
    message_id: 41,
};
const CASE: ExportGrant = ExportGrant {
    channel: DM,
    actor_id: 12,
    mode: ExportMode::EDiscovery { case_id: 51 },
    dlp_allowed: true,
};
const CLEAR: Holds = Holds {
    legal: false,
    litigation: false,
};
const FREE: HoldSnapshot = HoldSnapshot {
    conversation: CLEAR,
    message: CLEAR,
};
const FILE: Attachment = Attachment {
    tenant_id: DM.tenant_id,
    target: TARGET,
    sha256: [3; 32],
    bytes: 42,
    dlp: DlpVerdict::Clean { sha256: [3; 32] },
};

fn user(id: i64) -> UserPrincipal {
    UserPrincipal {
        id: ActorId::new(id).unwrap(),
        tenant: DM.tenant_id,
    }
}

fn reviewer() -> (UserPrincipal, AdminPrincipal) {
    let operator = user(CASE.actor_id);
    let admin = AdminPrincipal {
        id: operator.user(),
        generation: operator.generation(),
        permission: "chat.ediscovery",
    };
    (operator, admin)
}

fn message<'a>(ledger: &'a MessageEditLedger, attachments: &'a [Attachment]) -> Message<'a> {
    Message {
        tenant_id: DM.tenant_id,
        target: TARGET,
        ledger,
        attachments,
    }
}

#[test]
fn deleted_dm_exports_all_revisions_only_to_the_current_case_reviewer() {
    let author = user(11);
    let member = MemberAccess::for_user(&author, TARGET, Access::Member);
    let mut ledger = MessageEditLedger::new(TARGET, 11, 100, "draft", 60, FREE).unwrap();
    let held = HoldSnapshot {
        message: Holds {
            litigation: true,
            ..CLEAR
        },
        ..FREE
    };
    assert_eq!(
        ledger.apply(member, 1, 101, held, Change::Edit(" final ")),
        Ok(2)
    );
    assert_eq!(ledger.apply(member, 2, 102, held, Change::Delete), Ok(3));
    let rows = [message(&ledger, &[FILE])];
    let personal = ExportGrant {
        actor_id: author.user().get(),
        mode: ExportMode::Member(Access::Member),
        ..CASE
    };
    let visible = plan_channel_export(&author, None, personal, &rows).unwrap();
    assert!(matches!(
        visible.rows.as_slice(),
        [ExportRow::Member {
            target: TARGET,
            view: MemberView::Tombstone { revision: 3 }
        }]
    ));
    assert!(visible.manifest.is_empty());

    let (operator, admin) = reviewer();
    let console = AdminPrincipal {
        permission: MANAGE,
        ..admin
    };
    assert_eq!(ledger.admin_history(&console).unwrap().count(), 3);
    let stale = AdminPrincipal {
        generation: Generation(1),
        ..admin
    };
    for proof in [None, Some(&console), Some(&stale)] {
        assert_eq!(
            plan_channel_export(&operator, proof, CASE, &rows).err(),
            Some(ExportError::AccessDenied)
        );
    }
    let missing_case = ExportGrant {
        mode: ExportMode::EDiscovery { case_id: 0 },
        ..CASE
    };
    assert_eq!(
        plan_channel_export(&operator, Some(&admin), missing_case, &rows).err(),
        Some(ExportError::AccessDenied)
    );
    let plan = plan_channel_export(&operator, Some(&admin), CASE, &rows).unwrap();
    assert_eq!(plan.channel, DM);
    assert_eq!(plan.mode, CASE.mode);
    let history: Vec<_> = plan
        .rows
        .iter()
        .map(|row| {
            let ExportRow::Evidence(item) = row else {
                panic!("case export omitted revision evidence");
            };
            let r = item.revision;
            assert_eq!((r.target, r.actor_id), (TARGET, author.user().get()));
            (r.number, r.action, r.holds, item.body)
        })
        .collect();
    assert_eq!(
        history,
        [
            (1, Action::Created, FREE, "draft"),
            (2, Action::Edited, held, " final "),
            (3, Action::Deleted, held, " final "),
        ]
    );
    assert!(matches!(plan.manifest.as_slice(), [link]
        if link.target == TARGET && link.sha256 == FILE.sha256 && link.bytes == FILE.bytes));
}

#[test]
fn text_or_attachment_dlp_failure_rejects_the_whole_dm_export() {
    let (operator, admin) = reviewer();
    let first = MessageKey {
        message_id: 40,
        ..TARGET
    };
    let prompt = MessageEditLedger::new(first, 10, 90, "review", 60, FREE).unwrap();
    let reply = MessageEditLedger::new(TARGET, 11, 100, "attached", 60, FREE).unwrap();
    let export = |grant, file| {
        let files = [file];
        let rows = [
            Message {
                target: first,
                ..message(&prompt, &[])
            },
            message(&reply, &files),
        ];
        plan_channel_export(&operator, Some(&admin), grant, &rows)
            .map(|plan| (plan.rows.len(), plan.manifest.len()))
    };
    assert_eq!(export(CASE, FILE), Ok((2, 1)));
    let blocked = ExportGrant {
        dlp_allowed: false,
        ..CASE
    };
    assert_eq!(export(blocked, FILE), Err(ExportError::DlpDenied));
    for dlp in [
        DlpVerdict::Blocked,
        DlpVerdict::Pending,
        DlpVerdict::Unavailable,
        DlpVerdict::Clean { sha256: [4; 32] },
    ] {
        assert_eq!(
            export(CASE, Attachment { dlp, ..FILE }),
            Err(ExportError::DlpDenied)
        );
    }
}

#[test]
fn holds_veto_dm_expiry_without_preventing_case_preservation() {
    let (operator, admin) = reviewer();
    let lifecycle = ChatLifecycleFacade::new(DM.channel_id).unwrap();
    let policy = RetentionPolicy {
        dm_days: Some(1),
        channel_days: Some(30),
        ..RetentionPolicy::default()
    };
    let preview = |holds: HoldSnapshot| {
        let dm = Conversation {
            id: DM.channel_id,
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
            let ledger =
                MessageEditLedger::new(TARGET, 11, 100, "preserved", 60, snapshot).unwrap();
            let rows = [message(&ledger, &[])];
            let plan = plan_channel_export(&operator, Some(&admin), CASE, &rows).unwrap();
            assert!(matches!(plan.rows.as_slice(), [ExportRow::Evidence(item)]
                if item.revision.holds == snapshot && item.body == "preserved"));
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
fn cross_org_access_cannot_transfer_compliance_authority_or_evidence() {
    let mut federation = FederationPolicy::new("home.test", &["peer.test"], &[], 0).unwrap();
    federation.enable();
    let (peer, _eviction) = federation
        .admit(
            [1; 16],
            DM.channel_id,
            "peer.test",
            GuestAccess::ReadAndPost,
        )
        .unwrap();
    assert_eq!(
        federation.authorize(&peer, DM.channel_id, PeerAction::ReadMessages),
        Ok(())
    );
    for action in [PeerAction::Compliance, PeerAction::Retention] {
        assert_eq!(
            federation.authorize(&peer, DM.channel_id, action),
            Err(Denial::Forbidden)
        );
    }

    // Keep actor, case, channel, message and digest identical across domains.
    let (operator, admin) = reviewer();
    let foreign = UserPrincipal {
        tenant: 9,
        ..operator
    };
    let ledger = MessageEditLedger::new(TARGET, 11, 100, "local", 60, FREE).unwrap();
    let local = [message(&ledger, &[FILE])];
    let files = [Attachment {
        tenant_id: foreign.tenant,
        ..FILE
    }];
    let other = [Message {
        tenant_id: foreign.tenant,
        ..message(&ledger, &files)
    }];
    let mixed = [message(&ledger, &files)];
    for (actor, rows) in [(&foreign, &local), (&operator, &other), (&operator, &mixed)] {
        assert_eq!(
            plan_channel_export(actor, Some(&admin), CASE, rows).err(),
            Some(ExportError::AccessDenied)
        );
    }
    let plan = plan_channel_export(&operator, Some(&admin), CASE, &local).unwrap();
    assert_eq!((plan.rows.len(), plan.manifest.len()), (1, 1));
}

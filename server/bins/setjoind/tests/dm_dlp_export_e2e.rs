//! DM exports use live grants and the same sealed principals as the host.
use crate::{
    chat_contract::{principal_pair, remove_principal, SERIAL},
    common::{self, BoxError},
};
use futures_util::FutureExt;
use serde_json::json;
use setjoin_authz::{
    principals::{AdminPrincipal, TxFactory, UserPrincipal},
    session_step_up_guard::{Denial, SessionBinding, SessionStatus, SessionStepUpGuard},
};
use setjoin_chat::{
    channel_export_plan::{
        plan_channel_export, Attachment, ExportError, ExportGrant, ExportMode, ExportRow, Message,
    },
    channel_federation_policy::DlpVerdict,
    message_edit_ledger::{
        Access, Action, Change, HoldSnapshot, MemberAccess, MemberView, MessageEditLedger,
        MessageKey,
    },
    reaction_pin_policy::Channel,
    retention_purge_plan::Holds,
    MANAGE,
};
use setjoin_conformance::harness::Db;
use std::panic::AssertUnwindSafe;

const DISCOVERY: &str = "chat.ediscovery";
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

async fn admit(
    pool: &setjoin_pg::AppPool,
    user: i64,
) -> Result<setjoin_authz::Authorized, BoxError> {
    let token = common::recovery_token_with(
        user,
        json!({"admin": true, "jti": format!("dm-export-{user}")}),
    );
    let mut headers = hyper::HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse()?);
    setjoin_authz::admit(
        pool,
        &common::recovery_keys(),
        "mailserver",
        &headers,
        "GET",
        "/admin/chat-channels",
        setjoin_authz::Scope::Member,
    )
    .await
    .map_err(|err| format!("Chat admission failed: {err:?}").into())
}

#[tokio::test]
async fn dm_dlp_export_requires_global_case_authority() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("dm-dlp-export").ok_or("missing Chat test DB")?;
    let owner = db.connect().await?;
    let pool = common::patient_exec(db.app_dsn(), 4)?;
    let tx = TxFactory::without_listener(pool.clone(), None);
    let (account, foreign) = principal_pair(&owner, "dm-export", "dm-foreign").await?;
    let name = format!("dm-export-{}", account.user);
    let mut created_role = None;
    let result = AssertUnwindSafe(async {
        let role: i64 = owner
            .query_one(
                "INSERT INTO admin_role_groups(name, permissions)
                 VALUES ($1, ARRAY[$2::text]) RETURNING id",
                &[&name, &MANAGE],
            )
            .await?
            .get(0);
        created_role = Some(role);
        owner
            .execute(
                "INSERT INTO admin_role_assignments(user_id, role_group_id)
                 VALUES ($1, $3), ($2, $3)",
                &[&account.user, &foreign.user, &role],
            )
            .await?;

        let auth = admit(&pool, account.user).await?;
        let user = tx.mint_user_from_authorized(&auth, "").await?;
        let console = tx.mint_admin_from_authorized(&auth, "").await?;
        let tenant_id = user.domain_id().ok_or("missing reviewer domain")?;
        let case = ExportGrant {
            channel: Channel {
                tenant_id,
                channel_id: TARGET.channel_id,
            },
            actor_id: user.user().get(),
            mode: ExportMode::EDiscovery { case_id: 51 },
            dlp_allowed: true,
        };
        console.require_global_permission(&[MANAGE])?;
        assert!(console.require_global_permission(&[DISCOVERY]).is_err());

        owner
            .execute(
                "UPDATE admin_role_groups SET permissions = ARRAY[$3::text], domain_scope = $4
                 WHERE id = $1 AND name = $2",
                &[&role, &name, &DISCOVERY, &tenant_id],
            )
            .await?;
        let scoped = tx.mint_admin_from_authorized(&auth, "").await?;
        assert!(scoped.has_permission(DISCOVERY));
        assert!(scoped.require_global_permission(&[DISCOVERY]).is_err());

        owner
            .execute(
                "UPDATE admin_role_groups SET domain_scope = NULL WHERE id = $1 AND name = $2",
                &[&role, &name],
            )
            .await?;
        let admin = tx.mint_admin_from_authorized(&auth, "").await?;
        admin.require_global_permission(&[DISCOVERY])?;
        let other = admit(&pool, foreign.user).await?;
        let other_admin = tx.mint_admin_from_authorized(&other, "").await?;
        other_admin.require_global_permission(&[DISCOVERY])?;
        let other_user = tx.mint_user_from_authorized(&other, "").await?;
        let other_domain = other_user.domain_id().ok_or("missing foreign domain")?;
        assert_ne!(tenant_id, other_domain);
        let file = Attachment {
            tenant_id,
            target: TARGET,
            sha256: [3; 32],
            bytes: 42,
            dlp: DlpVerdict::Clean { sha256: [3; 32] },
        };
        deleted_dm_exports_all_revisions(
            &user,
            &admin,
            auth.token_id(),
            [&console, &scoped, &other_admin],
            case,
            file,
        );
        text_or_attachment_dlp_failure_rejects_the_whole_dm_export(&user, &admin, case, file);
        holds_preserve_evidence(&user, &admin, case);
        cross_org_access_cannot_transfer_evidence(&user, &admin, case, file, other_domain);
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;

    if let Some(role) = created_role {
        owner
            .execute(
                "DELETE FROM admin_role_groups WHERE id = $1 AND name = $2",
                &[&role, &name],
            )
            .await?;
    }
    remove_principal(&owner, &foreign).await?;
    remove_principal(&owner, &account).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn message<'a>(
    case: ExportGrant,
    ledger: &'a MessageEditLedger,
    attachments: &'a [Attachment],
) -> Message<'a> {
    Message {
        tenant_id: case.channel.tenant_id,
        target: TARGET,
        ledger,
        attachments,
    }
}

fn deleted_dm_exports_all_revisions(
    author: &UserPrincipal,
    admin: &AdminPrincipal,
    token_id: &str,
    denied: [&AdminPrincipal; 3],
    case: ExportGrant,
    file: Attachment,
) {
    let member = MemberAccess::for_user(author, TARGET, Access::Member);
    let mut ledger =
        MessageEditLedger::new(TARGET, author.user().get(), 100, "draft", 60, FREE).unwrap();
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
    let files = [file];
    let rows = [message(case, &ledger, &files)];
    let personal = ExportGrant {
        mode: ExportMode::Member(Access::Member),
        ..case
    };
    let visible = plan_channel_export(author, None, personal, &rows).unwrap();
    assert!(matches!(
        visible.rows.as_slice(),
        [ExportRow::Member {
            target: TARGET,
            view: MemberView::Tombstone { revision: 3 }
        }]
    ));
    assert!(visible.manifest.is_empty());

    let [console, scoped, other_admin] = denied;
    assert_eq!(ledger.admin_history(console).unwrap().count(), 3);
    assert!(ledger.ediscovery(console).is_err());
    for proof in [None, Some(console), Some(scoped), Some(other_admin)] {
        assert_eq!(
            plan_channel_export(author, proof, case, &rows).err(),
            Some(ExportError::AccessDenied)
        );
    }
    let missing_case = ExportGrant {
        mode: ExportMode::EDiscovery { case_id: 0 },
        ..case
    };
    assert_eq!(
        plan_channel_export(author, Some(admin), missing_case, &rows).err(),
        Some(ExportError::AccessDenied)
    );

    // Both public principal mints use generation 1. Keep the global proof
    // fixed and advance only the live generation at the session guard.
    let proof = admin.require_global_permission(&[DISCOVERY]).unwrap();
    assert_eq!(proof.actor(), author.user());
    let binding = |actor, generation| {
        SessionBinding::new(case.channel.tenant_id, actor, token_id, generation).unwrap()
    };
    let mut session = SessionStepUpGuard::new(binding(proof.actor().get(), proof.generation().0));
    let mut export = |generation| {
        let live = binding(author.user().get(), generation);
        let status = session.observe(&live, SessionStatus::ActiveDirectUser);
        let plan = plan_channel_export(author, status.ok().map(|()| admin), case, &rows);
        (status, plan)
    };
    let (current, plan) = export(author.generation().0);
    assert_eq!(current, Ok(()));
    let plan = plan.unwrap();
    let (stale, denied) = export(author.generation().0 + 1);
    assert_eq!(stale, Err(Denial::WrongBinding));
    assert_eq!(denied.err(), Some(ExportError::AccessDenied));

    assert_eq!(plan.channel, case.channel);
    assert_eq!(plan.mode, case.mode);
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
        if link.target == TARGET && link.sha256 == file.sha256 && link.bytes == file.bytes));
}

fn text_or_attachment_dlp_failure_rejects_the_whole_dm_export(
    operator: &UserPrincipal,
    admin: &AdminPrincipal,
    case: ExportGrant,
    file: Attachment,
) {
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
                ..message(case, &prompt, &[])
            },
            message(case, &reply, &files),
        ];
        plan_channel_export(operator, Some(admin), grant, &rows)
            .map(|plan| (plan.rows.len(), plan.manifest.len()))
    };
    assert_eq!(export(case, file), Ok((2, 1)));
    let blocked = ExportGrant {
        dlp_allowed: false,
        ..case
    };
    assert_eq!(export(blocked, file), Err(ExportError::DlpDenied));
    for dlp in [
        DlpVerdict::Blocked,
        DlpVerdict::Pending,
        DlpVerdict::Unavailable,
        DlpVerdict::Clean { sha256: [4; 32] },
    ] {
        assert_eq!(
            export(case, Attachment { dlp, ..file }),
            Err(ExportError::DlpDenied)
        );
    }
}

fn holds_preserve_evidence(operator: &UserPrincipal, admin: &AdminPrincipal, case: ExportGrant) {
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
            let rows = [message(case, &ledger, &[])];
            let plan = plan_channel_export(operator, Some(admin), case, &rows).unwrap();
            assert!(matches!(plan.rows.as_slice(), [ExportRow::Evidence(item)]
                if item.revision.holds == snapshot && item.body == "preserved"));
        }
    }
}

fn cross_org_access_cannot_transfer_evidence(
    operator: &UserPrincipal,
    admin: &AdminPrincipal,
    case: ExportGrant,
    file: Attachment,
    other_domain: i64,
) {
    // Keep the actor, channel, case, message and digest fixed across domains.
    let foreign = Channel {
        tenant_id: other_domain,
        ..case.channel
    };
    let ledger = MessageEditLedger::new(TARGET, 11, 100, "local", 60, FREE).unwrap();
    let local_files = [file];
    let local = [message(case, &ledger, &local_files)];
    let files = [Attachment {
        tenant_id: foreign.tenant_id,
        ..file
    }];
    let other_case = ExportGrant {
        channel: foreign,
        ..case
    };
    let other = [message(other_case, &ledger, &files)];
    let mixed = [message(case, &ledger, &files)];
    for (grant, rows) in [(other_case, &other), (case, &other), (case, &mixed)] {
        assert_eq!(
            plan_channel_export(operator, Some(admin), grant, rows).err(),
            Some(ExportError::AccessDenied)
        );
    }
    let plan = plan_channel_export(operator, Some(admin), case, &local).unwrap();
    assert_eq!((plan.rows.len(), plan.manifest.len()), (1, 1));
}

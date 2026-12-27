#![forbid(unsafe_code)]

use setjoin_compliance::{
    auto_expand_archive::{Access, ArchivePlanner, ArchivePolicy, ShardQuota},
    ediscovery_hold::{HoldBinding, HoldError, HoldManager, HoldScope, ReleaseApproval},
    exchange_governance_engine::{Decision, Error, GovernanceEngine, Plan, Protection, Request},
    mailbox_audit_log::{Action, AuditPolicy, BypassList, MailboxAccess},
    mrm_retention_tags::{
        Decision as Retention, Holds, PolicyTags, RetentionAction::PermanentlyDelete,
        RetentionPolicyTag,
    },
};

const START: i64 = 1_700_000_000;
const EXPIRY: i64 = START + 30 * 86_400;
const EXPIRY_US: i64 = EXPIRY * 1_000_000;
const ACCESS: MailboxAccess = MailboxAccess {
    tenant_id: 11,
    mailbox_id: 23,
    owner_user_id: 37,
    actor_user_id: 37,
    admin_access: false,
    action: Action::HardDelete,
    message_id: Some(41),
    occurred_at_us: EXPIRY_US,
};
const CLEAR: Protection<'static> = Protection {
    holds: Holds {
        litigation: false,
        in_place: false,
        retention_lock: false,
    },
    matched_search_ids: Some(&[]),
};
const PURGE: RetentionPolicyTag = RetentionPolicyTag {
    id: 51,
    action: PermanentlyDelete,
    retention_days: Some(30),
};

fn retention(
    protection: Protection<'static>,
    personal: Option<RetentionPolicyTag>,
) -> Request<'static> {
    Request::Retention {
        protection,
        tags: PolicyTags {
            personal,
            folder: None,
            default: Some(PURGE),
        },
        start_unix_seconds: START,
    }
}

fn evaluate(
    tenant_id: i64,
    holds: &HoldManager,
    access: MailboxAccess,
    request: Request<'static>,
) -> Result<Plan<'static>, Error> {
    let quota = ShardQuota {
        warning_bytes: 80,
        auto_expand_bytes: 90,
        prohibit_bytes: 100,
    };
    let policy = ArchivePolicy {
        primary: quota,
        auxiliary: quota,
        max_shards: 2,
        max_tenant_bytes: 200,
    };
    GovernanceEngine {
        tenant_id,
        holds,
        audit_policy: &AuditPolicy::default(),
        bypass: &BypassList::default(),
        dlp_rules: &[],
        journal_rules: &[],
        archive: &ArchivePlanner::new(tenant_id, policy, Access::Active).map_err(Error::Archive)?,
    }
    .evaluate(access, request)
}

fn held_mailbox() -> HoldManager {
    let mut holds = HoldManager::default();
    holds
        .place(HoldBinding {
            hold_id: 61,
            scope: HoldScope {
                case_id: 71,
                custodian_id: ACCESS.owner_user_id,
                mailbox_id: ACCESS.mailbox_id,
                search_id: None,
            },
            placed_at_unix_seconds: START,
        })
        .expect("place mailbox hold");
    holds
}

#[test]
fn expired_purge_and_direct_delete_require_a_valid_hold_release() -> Result<(), Error> {
    let mut holds = held_mailbox();
    let approval = ReleaseApproval {
        hold_id: 61,
        request_id: 81,
        approver_id: 91,
        approved_at_unix_seconds: EXPIRY - 1,
    };
    assert_eq!(
        holds.release(61, &[approval, approval], EXPIRY),
        Err(HoldError::InvalidApprovals)
    );
    for request in [Request::Delete(CLEAR), retention(CLEAR, None)] {
        let plan = evaluate(ACCESS.tenant_id, &holds, ACCESS, request)?;
        assert_eq!(plan.audit.decision, Decision::RetainUnderHold);
        assert!(!plan.allows_action());
    }

    let second = ReleaseApproval {
        approver_id: 92,
        approved_at_unix_seconds: EXPIRY + 1,
        ..approval
    };
    assert_eq!(holds.release(61, &[approval, second], EXPIRY + 2), Ok(()));
    let after_release = MailboxAccess {
        occurred_at_us: (EXPIRY + 3) * 1_000_000,
        ..ACCESS
    };
    let plan = evaluate(
        ACCESS.tenant_id,
        &holds,
        after_release,
        retention(CLEAR, None),
    )?;
    assert_eq!(
        plan.audit.decision,
        Decision::Retention(Retention::Apply(PermanentlyDelete))
    );
    assert!(plan.allows_action());

    // Releasing the mailbox hold cannot clear a separate item-level litigation hold.
    let mut protected = CLEAR;
    protected.holds.litigation = true;
    let plan = evaluate(
        ACCESS.tenant_id,
        &holds,
        after_release,
        retention(protected, None),
    )?;
    assert_eq!(plan.audit.decision, Decision::RetainUnderHold);
    assert!(!plan.allows_action());
    Ok(())
}

#[test]
fn purge_requires_full_retention_period_and_respects_personal_opt_out() -> Result<(), Error> {
    let holds = HoldManager::default();
    let before = MailboxAccess {
        occurred_at_us: EXPIRY_US - 1,
        ..ACCESS
    };
    let early = evaluate(ACCESS.tenant_id, &holds, before, retention(CLEAR, None))?;
    assert_eq!(early.audit.decision, Decision::Retention(Retention::NotDue));
    assert!(!early.allows_action());

    let due = evaluate(ACCESS.tenant_id, &holds, ACCESS, retention(CLEAR, None))?;
    assert_eq!(
        due.audit.decision,
        Decision::Retention(Retention::Apply(PermanentlyDelete))
    );
    assert!(due.allows_action());

    let opt_out = RetentionPolicyTag {
        id: 52,
        retention_days: None,
        ..PURGE
    };
    let exempt = evaluate(
        ACCESS.tenant_id,
        &holds,
        ACCESS,
        retention(CLEAR, Some(opt_out)),
    )?;
    assert_eq!(
        exempt.audit.decision,
        Decision::Retention(Retention::ItemOptOut)
    );
    assert!(!exempt.allows_action());
    Ok(())
}

#[test]
fn matching_mailbox_and_message_ids_do_not_cross_tenant_boundaries() -> Result<(), Error> {
    let other = MailboxAccess {
        tenant_id: 12,
        ..ACCESS
    };
    let held = held_mailbox();
    let clear = HoldManager::default();
    for (tenant, holds, foreign) in [
        (ACCESS.tenant_id, &held, other),
        (other.tenant_id, &clear, ACCESS),
    ] {
        for request in [Request::Delete(CLEAR), retention(CLEAR, None)] {
            assert!(matches!(
                evaluate(tenant, holds, foreign, request),
                Err(Error::TenantMismatch)
            ));
        }
    }

    let local = evaluate(other.tenant_id, &clear, other, retention(CLEAR, None))?;
    assert!(local.allows_action());
    let protected = evaluate(ACCESS.tenant_id, &held, ACCESS, retention(CLEAR, None))?;
    assert_eq!(protected.audit.decision, Decision::RetainUnderHold);
    assert!(!protected.allows_action());
    Ok(())
}

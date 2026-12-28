//! J04 (#1013) reports expose receipt locators. Opening a receipt requires a
//! separate live decision, even for the admin who reviewed the workflow.

use futures_util::FutureExt;
use setjoin_approvals::governance;
use setjoin_authz::{
    authorize_basic_member,
    principals::{AdminPrincipal, TxFactory, UserPrincipal},
};
use setjoin_compliance::interop_evidence_guard as access;
use setjoin_conditional_access::{
    admin_applicability::{
        report, Conclusion, Error, Evidence, Expectation, Observation, PendingReason, ReportGrant,
        Scope, Snapshot, Source,
    },
    collab_evidence_ledger::{Decision, Review},
};
use setjoin_conformance::{
    fixture,
    harness::{BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Digest, Generation, ReferenceId};
use setjoin_pg::AppPool;
use std::panic::AssertUnwindSafe;

#[tokio::test]
async fn j04_cross_app_report_and_receipt_access_recheck_expiry() -> Result<(), BoxError> {
    let db = Db::for_case("comp-j04-evidence-expiry").ok_or("J04 requires a test database")?;
    let owner = db.connect().await?;
    let pool = AppPool::from_dsn(db.app_dsn(), 2)?;
    let account = fixture::account(&owner, "j04-reviewer").await?;
    let result = AssertUnwindSafe(async {
        let auth = authorize_basic_member(&pool, account.user, String::new())
            .await
            .map_err(|err| format!("J04 reviewer admission failed {err:?}"))?;
        let factory = TxFactory::without_listener(pool, None);
        let user = factory.mint_user_from_authorized(&auth, "").await?;
        assert_eq!(user.domain_id(), Some(account.domain));

        // The assignment cascades on removal of this disposable user.
        let assignment: i64 = owner
            .query_one(
                "INSERT INTO admin_role_assignments (user_id, role_group_id)
                 SELECT $1, id FROM admin_role_groups WHERE is_builtin AND name = 'Global Reader'
                 RETURNING id",
                &[&user.user().get()],
            )
            .await?
            .try_get(0)?;
        let admin = factory.mint_admin_from_authorized(&auth, "").await?;
        let grant = ReportGrant {
            actor: user.user(),
            generation: user.generation(),
            tenant_id: account.domain,
        };
        check_report(&admin, &user, grant);

        owner
            .execute(
                "UPDATE admin_role_assignments SET domain_override = $3
                 WHERE id = $1 AND user_id = $2",
                &[&assignment, &user.user().get(), &account.domain],
            )
            .await?;
        let confined = factory.mint_admin_from_authorized(&auth, "").await?;
        assert_eq!(confined.enforced_domain_scope(), Some(account.domain));
        let snapshot = Snapshot {
            scope: word_scope(account.domain),
            evidence: &[],
        };
        assert_eq!(
            report(&confined, Some(grant), &[snapshot], 99),
            Err(Error::Denied)
        );
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    fixture::remove(&owner, &account).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn word_scope(tenant_id: i64) -> Scope<'static> {
    Scope {
        tenant_id,
        app: "WordSet",
        platform: "windows",
        version: "2.1",
        workflow: "review",
    }
}

fn check_report(admin: &AdminPrincipal, user: &UserPrincipal, grant: ReportGrant) {
    let word = Evidence {
        scope: word_scope(grant.tenant_id),
        expected: Expectation::BusinessOutcomeAchieved,
        receipt: ReferenceId::new(41).unwrap(),
        source: Source::WorkflowRun(Observation::Met),
        submitter: ActorId::new(user.user().get() + 1).unwrap(),
        observed_at: 10,
        expires_at: 100,
        withdrawn: false,
        review: Some(Review {
            reviewer: user.user(),
            decision: Decision::Approve,
            reviewed_at: 20,
        }),
        exception_until: None,
    };
    let grid = Evidence {
        scope: Scope {
            app: "GridSet",
            ..word.scope
        },
        receipt: ReferenceId::new(42).unwrap(),
        expires_at: 150,
        ..word
    };
    let exception = Evidence {
        expected: Expectation::PermissionsPreserved,
        receipt: ReferenceId::new(43).unwrap(),
        exception_until: Some(100),
        ..grid
    };
    let snapshots = [
        Snapshot {
            scope: word.scope,
            evidence: &[word],
        },
        Snapshot {
            scope: grid.scope,
            evidence: &[exception, grid],
        },
    ];
    assert_eq!(report(admin, None, &snapshots, 99), Err(Error::Denied));
    let stale = ReportGrant {
        generation: Generation(grant.generation.0 + 1),
        ..grant
    };
    assert_eq!(
        report(admin, Some(stale), &snapshots, 99),
        Err(Error::Denied)
    );
    let wrong_app = Snapshot {
        scope: grid.scope,
        evidence: &[Evidence {
            receipt: ReferenceId::new(44).unwrap(),
            ..word
        }],
    };
    assert_eq!(
        report(admin, Some(grant), &[snapshots[0], wrong_app], 99),
        Err(Error::InvalidScope)
    );

    let before = report(admin, Some(grant), &snapshots, 99).unwrap();
    let after = report(admin, Some(grant), &snapshots, 100).unwrap();
    for rows in [&before, &after] {
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].scope, rows[1].scope), (word.scope, grid.scope));
        assert_eq!(rows[0].columns[0].basis.unwrap().receipt, word.receipt);
        let [business, file, legacy, permissions, history] = rows[1].columns;
        assert_eq!(business.conclusion, Conclusion::Available);
        assert_eq!(business.basis.unwrap().receipt, grid.receipt);
        assert_eq!(permissions.expected, Expectation::PermissionsPreserved);
        assert_eq!(permissions.basis.unwrap().receipt, exception.receipt);
        for missing in [file, legacy, history, rows[0].columns[3]] {
            assert_eq!(missing.basis, None);
            assert_eq!(
                missing.conclusion,
                Conclusion::Pending(PendingReason::MissingEvidence)
            );
        }
    }
    assert_eq!(before[0].columns[0].conclusion, Conclusion::Available);
    assert_eq!(
        after[0].columns[0].conclusion,
        Conclusion::Pending(PendingReason::Expired)
    );
    assert_eq!(
        before[1].columns[3].conclusion,
        Conclusion::RestrictedByException
    );
    assert_eq!(
        after[1].columns[3].conclusion,
        Conclusion::Pending(PendingReason::ExceptionExpired)
    );
    let locator = after[0].columns[0].basis.unwrap().receipt;
    let other = after[1].columns[0].basis.unwrap().receipt;
    check_receipt_access(user, word, locator, other);
}

fn check_receipt_access(
    user: &UserPrincipal,
    word: Evidence<'_>,
    locator: ReferenceId,
    other: ReferenceId,
) {
    let evidence = access::Evidence {
        scope: access::Scope {
            tenant_id: word.scope.tenant_id,
            owner_id: word.submitter,
            object_id: word.receipt.get(),
            generation: Generation(3),
        },
        context_digest: Digest([7; 32]),
        validity: access::Validity {
            valid_from: word.observed_at,
            expires_at: word.expires_at,
        },
    };
    let policy = access::EvidencePolicy {
        evidence,
        withdrawn: false,
        approval_id: 51,
        approver_id: ActorId::new(user.user().get() + 2).unwrap(),
    };
    let approval = access::Approval {
        id: policy.approval_id,
        approver_id: policy.approver_id,
        actor_id: user.user(),
        actor_generation: user.generation(),
        evidence,
        action: access::EvidenceAction::Review,
        validity: access::Validity {
            valid_from: 20,
            expires_at: 120,
        },
        state: access::ApprovalState::Approved,
    };
    let open = |receipt: ReferenceId, approval, now| {
        let mut target = evidence;
        target.scope.object_id = receipt.get();
        access::check_evidence_access(
            user,
            target,
            access::EvidenceAction::Review,
            Some(&policy),
            approval,
            now,
        )
    };
    use access::EvidenceDenial::{Forbidden, NotApproved, NotCurrent};
    assert_eq!(open(locator, None, 99), Err(NotApproved));
    assert_eq!(open(other, Some(&approval), 99), Err(Forbidden));
    assert_eq!(open(locator, Some(&approval), 99), Ok(()));
    assert_eq!(open(locator, Some(&approval), 100), Err(NotCurrent));

    let mut shorter = approval;
    shorter.validity.expires_at = 80;
    assert_eq!(open(locator, Some(&shorter), 79), Ok(()));
    assert_eq!(open(locator, Some(&shorter), 80), Err(NotCurrent));
}

#[test]
fn j04_renewing_one_app_requires_review_of_the_cross_app_set() {
    use governance::{check_evidence, Column, Denial, Evidence, Scope, Validity};

    let scope = Scope {
        tenant_id: 7,
        owner: ActorId::new(11).unwrap(),
        generation: Generation(3),
    };
    let word = Evidence {
        scope,
        app: "WordSet",
        platform: "windows",
        version: "2.1",
        workflow: "review",
        column: Column::BusinessOutcome,
        receipt: ReferenceId::new(41).unwrap(),
        digest: Digest([7; 32]),
        validity: Validity {
            valid_from: 10,
            expires_at: 100,
            revoked: false,
        },
    };
    let mut grid = Evidence {
        app: "GridSet",
        receipt: ReferenceId::new(42).unwrap(),
        digest: Digest([8; 32]),
        ..word
    };
    grid.validity.expires_at = 150;
    let reviewed = [word, grid];
    let live = [grid, word];
    assert_eq!(check_evidence(scope, &reviewed, &live, 99), Ok(()));
    assert_eq!(
        check_evidence(scope, &reviewed, &live, 100),
        Err(Denial::Expired)
    );
    assert_eq!(check_evidence(scope, &[grid], &[grid], 100), Ok(()));

    let mut renewed = word;
    renewed.validity.expires_at = 200;
    assert_eq!(
        check_evidence(scope, &reviewed, &[grid, renewed], 99),
        Err(Denial::EvidenceMismatch)
    );
    assert_eq!(
        check_evidence(scope, &[renewed, grid], &[grid, renewed], 100),
        Ok(())
    );
}

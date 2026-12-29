#![forbid(unsafe_code)]
//! Cross-crate tests in crates/pg/tests/db_lifecycle_safety_e2e.rs. From server/:
//! ```sh
//! cargo test --locked -p setjoin-pg --test db_lifecycle_safety_e2e
//! ```

use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::{CommandEnvelope, CommitObservation},
    error::ContractError,
    ids::{ActorId, Digest, Generation, MailboxId, OperationId},
};
use setjoin_db::lifecycle::{
    accepted_contract, ConnectionDisposition, LifecycleError, Phase, RollbackObservation,
    TransactionLifecycle,
};
use setjoin_pg::{
    commit_failure_observation, pg_version_allows_prepared_rls,
    rls_preflight::{redact_dsn, DsnRoleSummary},
    workers::DirectListener,
    AppPool, PgBouncerAttestation, WorkerPool,
};
use std::io::Write;
use std::time::{Duration, Instant};

const APP: &str = "postgresql://setjoin_app@db.example.org/mail";
const WORKER: &str = "host=db.example.org user=setjoin_worker dbname=mail";
const OWNER: &str = "postgres://db.example.org/mail?user=setjoin_owner";

#[tokio::test]
async fn rollback_releases_a_failed_transaction_for_the_next_checkout() {
    let Some(dsn) = std::env::var("TEST_DB_DSN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        if matches!(std::env::var("REQUIRE_DB").as_deref(), Ok("1" | "true")) {
            panic!("REQUIRE_DB requires TEST_DB_DSN");
        }
        writeln!(
            std::io::stderr(),
            "CONFORMANCE-SKIP (reason=no-db case=db_lifecycle_safety_e2e)"
        )
        .expect("write DB skip marker");
        return;
    };
    let pool = WorkerPool::from_dsn(&dsn, 1).unwrap_or_else(|_| panic!("invalid TEST_DB_DSN"));
    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .unwrap_or_else(|_| panic!("first checkout failed"));
    let failure = tx.query("SELECT 1 / 0", &[]).await.err();
    assert!(tx.rollback().await.is_ok(), "failed transaction rollback");
    assert_eq!(failure.and_then(|e| e.sqlstate).as_deref(), Some("22012"));

    let mut tx = pool
        .begin_repeatable_read_only()
        .await
        .unwrap_or_else(|_| panic!("second checkout failed"));
    let rows = tx.query("SELECT 1", &[]).await;
    assert!(tx.rollback().await.is_ok(), "second rollback failed");
    assert!(matches!(rows, Ok(rows) if rows.len() == 1 && rows[0].get::<_, i32>(0) == 1));
}

#[test]
fn dsn_parsing_uses_decoded_identity_without_connecting() {
    for dsn in [APP, WORKER, OWNER] {
        DirectListener::validate_dsn(dsn).unwrap();
    }
    assert!(AppPool::from_dsn(APP, 2).is_ok());
    let roles = DsnRoleSummary::from_dsns(Some(APP), Some(WORKER), Some(OWNER));
    assert_eq!(roles.app_role.as_deref(), Some("setjoin_app"));
    assert_eq!(roles.worker_role.as_deref(), Some("setjoin_worker"));
    assert_eq!(roles.owner_role.as_deref(), Some("setjoin_owner"));
    assert!(roles.distinct_roles);

    let alias = "postgres://setjoin%5Fapp@other.example.org/jobs";
    for (worker, owner) in [(alias, OWNER), (WORKER, alias), (WORKER, WORKER)] {
        let roles = DsnRoleSummary::from_dsns(Some(APP), Some(worker), Some(owner));
        assert!(!roles.distinct_roles);
    }
}

#[test]
fn ambient_role_does_not_prove_separation() {
    let roles = DsnRoleSummary::from_dsns(Some(APP), Some("host=db.example.org"), Some("  "));
    assert!(roles.worker_dsn_configured);
    assert!(!roles.owner_dsn_configured);
    assert_eq!(roles.worker_role, None);
    assert!(!roles.distinct_roles);
}

#[test]
fn invalid_port_is_rejected_without_disclosing_userinfo() {
    let marker = "REDACTION%40CANARY";
    let raw = format!("postgresql://setjoin_app:{marker}@db.example.org:invalid/mail");
    let listener_error = DirectListener::validate_dsn(&raw).unwrap_err();
    let Err(pool_error) = AppPool::from_dsn(&raw, 2) else {
        panic!("pool accepted a nonnumeric port");
    };
    let roles = DsnRoleSummary::from_dsns(Some(&raw), Some(WORKER), None);
    for diagnostic in [
        format!("{listener_error} {listener_error:?}"),
        format!("{pool_error} {pool_error:?}"),
        format!("{roles:?}"),
    ] {
        assert!(!diagnostic.contains("CANARY"));
    }
    assert_eq!(
        redact_dsn(&format!("failed ({raw})")),
        "failed (postgresql://setjoin_app:***@db.example.org:invalid/mail)"
    );
}

#[test]
fn prepared_statements_require_safe_proxy_and_patched_server() {
    assert!(PgBouncerAttestation::new(199, false, 1).is_err());
    assert!(PgBouncerAttestation::new(200, true, 1).is_err());
    assert!(PgBouncerAttestation::new(200, false, 0).is_err());
    let attestation = PgBouncerAttestation::new(200, false, usize::MAX).unwrap();
    assert_eq!(attestation.effective_cap(), 184);

    for (vulnerable, patched) in [(170010, 170011), (180005, 180006)] {
        assert!(!pg_version_allows_prepared_rls(vulnerable));
        assert!(pg_version_allows_prepared_rls(patched));
    }
}

#[test]
fn runtime_preflight_promotes_warnings_and_flags_implicit_role_reuse() {
    use setjoin_pg::rls_preflight::{
        BootPosture, CurrentRolePosture, EnforcementMode::*, PostureContext, RlsPreflightReport,
    };

    // Both DSNs omit a user, so both fall back to the runtime role.
    let report = RlsPreflightReport {
        context: PostureContext::RuntimeApp,
        server_version_num: 170011,
        server_version: "17.11".into(),
        pg_version_ok: true,
        current_role: CurrentRolePosture {
            name: "setjoin_app".into(),
            rolsuper: false,
            rolbypassrls: false,
            rolcreaterole: false,
        },
        roles: vec![],
        owner_has_worker_membership: false,
        owns_forced_rls_tables: vec![],
        app_owns_forced_rls_tables: vec![],
        policy_tables_rls_disabled: vec![],
        scope_helpers_drifted: vec![],
        other_secdef_drifted: vec![],
        dsn_roles: Some(DsnRoleSummary::from_dsns(
            Some("postgres://db.example.org/mail"),
            Some("host=worker.example.org dbname=mail"),
            None,
        )),
        hard_errors: vec![],
        warnings: vec!["runtime role shared with worker".into()],
    };
    assert_eq!(report.exit_code(WarnReleaseN), 2);
    assert_eq!(report.exit_code(FailClosedReleaseNPlus1), 1);
    assert_eq!(report.fail_closed_errors(), report.warnings);
    let posture = BootPosture::from_report(report, FailClosedReleaseNPlus1);
    assert!(posture.admin_checks().iter().any(|check| {
        check.status == "error"
            && check
                .details
                .contains("DB_DSN and DB_WORKER_DSN share a role")
    }));
}

fn request() -> CommandEnvelope<()> {
    CommandEnvelope {
        operation: OperationId([1; 16]),
        authority: AuthorityKey {
            actor: ActorId::new(7).unwrap(),
            scope: ResourceScope::Mailbox(MailboxId::new(11).unwrap()),
            generation: Generation(3),
        },
        binding: accepted_contract(),
        payload_digest: Digest([8; 32]),
        command: (),
    }
}

#[test]
fn commit_rechecks_authority_and_deadline_before_releasing_the_lease() {
    let request = request();
    let now = Instant::now();
    let deadline = now + Duration::from_secs(1);
    let mut changed = request.authority;
    changed.generation = Generation(4);
    for (key, at, error) in [
        (
            changed,
            now,
            LifecycleError::Contract(ContractError::StaleAuthority),
        ),
        (request.authority, deadline, LifecycleError::DeadlineElapsed),
    ] {
        let mut tx = TransactionLifecycle::new(&request, deadline).unwrap();
        tx.check_current_key(request.authority, now).unwrap();
        assert_eq!(tx.request_commit(key, at), Err(error));
        assert_eq!(tx.phase(), Phase::RollbackPending);
        assert_eq!(
            tx.request_commit(request.authority, at),
            Err(LifecycleError::InvalidTransition)
        );
        assert_eq!(tx.connection_disposition(), ConnectionDisposition::Retain);
        tx.observe_rollback(RollbackObservation::Acknowledged)
            .unwrap();
        assert_eq!(tx.phase(), Phase::Terminal(CommitObservation::RolledBack));
        assert_eq!(
            tx.connection_disposition(),
            ConnectionDisposition::VerifyDriverReset
        );
    }
}

#[test]
fn commit_failure_only_allows_reset_after_definite_abort() {
    use CommitObservation::{RolledBack, Unknown};
    use ConnectionDisposition::{Quarantine, VerifyDriverReset};
    let request = request();
    let now = Instant::now();
    for (state, outcome, disposition) in [
        (Some("40001"), RolledBack, VerifyDriverReset),
        (Some("40003"), Unknown, Quarantine),
        (Some("40!01"), Unknown, Quarantine),
        (Some("23505"), RolledBack, VerifyDriverReset),
        (Some("40"), Unknown, Quarantine),
        (Some("08006"), Unknown, Quarantine),
        (Some("57014"), Unknown, Quarantine),
        (None, Unknown, Quarantine),
    ] {
        let mut tx = TransactionLifecycle::new(&request, now + Duration::from_secs(1)).unwrap();
        tx.request_commit(request.authority, now).unwrap();
        assert_eq!(tx.connection_disposition(), ConnectionDisposition::Retain);
        tx.observe_commit(commit_failure_observation(state))
            .unwrap();
        assert_eq!(tx.phase(), Phase::Terminal(outcome), "{state:?}");
        assert_eq!(tx.connection_disposition(), disposition, "{state:?}");
        tx.connection_lost();
        assert_eq!(tx.phase(), Phase::Terminal(outcome));
        assert_eq!(tx.connection_disposition(), Quarantine);
    }
}

#[tokio::test]
async fn worker_rejects_actor_substitution_before_sql_admission() {
    use setjoin_pg::{CommandOutcome, Rejection};

    let pool = WorkerPool::from_dsn(WORKER, 1).unwrap();
    let request = request();
    let result = pool
        .run_enveloped_write(
            &request,
            request.authority,
            ActorId::new(8).unwrap(),
            Instant::now() + Duration::from_secs(1),
            "",
            &[],
            |_| Ok(()),
        )
        .await;
    assert!(matches!(
        result,
        CommandOutcome::RolledBack(Rejection::Authority(LifecycleError::Contract(
            ContractError::StaleAuthority
        )))
    ));
}

#[test]
fn cancellation_after_commit_intent_cannot_be_reversed_by_late_success() {
    let request = request();
    let now = Instant::now();
    let mut tx = TransactionLifecycle::new(&request, now + Duration::from_secs(1)).unwrap();
    tx.request_commit(request.authority, now).unwrap();
    assert_eq!(tx.phase(), Phase::CommitPending);
    tx.cancel().unwrap();
    assert_eq!(
        tx.observe_commit(CommitObservation::Committed),
        Err(LifecycleError::InvalidTransition)
    );
    assert_eq!(
        tx.request_rollback(),
        Err(LifecycleError::InvalidTransition)
    );
    assert_eq!(tx.phase(), Phase::Terminal(CommitObservation::Unknown));
    assert_eq!(
        tx.connection_disposition(),
        ConnectionDisposition::Quarantine
    );
}

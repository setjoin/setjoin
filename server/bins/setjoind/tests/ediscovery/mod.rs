//! Local, organization-wide eDiscovery HTTP requests, audit and durable state.
use crate::{
    chat_contract::{self, Expected, Reply, Window, SERIAL},
    common::{self, BoxError},
};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::{
    compliance::{ComplianceRoute, SearchJobs, WormConfig},
    TrustedProxies,
};
use setjoind::{Config, Gateway, RouteTable};
use std::{net::SocketAddr, sync::Arc};
use tokio_postgres::Client;

mod cases;
mod export;
mod request;
pub(super) use request::ROUTES;
mod results;
mod start;
use setjoin_worker_adapters::blob_store::S3Store;

const REQUEST_ID: &str = "discovery";
fn token(user: i64) -> String {
    common::recovery_token_with(
        user,
        json!({"admin":true,"email":"discovery@test","perms":["fixture.permission"]}),
    )
}

crate::chat_contract::cases! {
    search_get_rejects_incomplete_result_rows => ("search", "null-subject"),
    search_start_exact_mailbox_above_float_precision => ("start", "precise-mailbox"),
    search_start_kql_control => ("start", "kql-control"),
    search_start_kql_unicode => ("start", "kql-unicode"),
    search_start_kql_missing_field_value => ("start", "kql-field"),
    search_get_mixed_mailboxes => ("search", "mixed-mailboxes"),
    search_get_huge_mailbox => ("search", "huge-mailbox"),
    search_get_precise_mailboxes => ("search", "precise-ids"),
    search_get_out_of_range_mailbox => ("search", "out-of-range"),
    search_get_nonintegral_mailbox => ("search", "nonintegral"),
    search_get_invalid_mailbox_list => ("search", "invalid-list"),
    search_get_missing_key => ("search", "missing-key"),
    search_start_invalid => ("start", "invalid"),
    search_start_oversize => ("start", "oversize"),
    case_create_rejects_ambiguous_name => ("create", "alias-create"),
    case_create_rejects_identity => ("create", "identity"),
    case_create_rejects_duplicate_key => ("create", "duplicate-key"),
    case_create_rejects_unpaired_escape => ("create", "unpaired"),
    case_update_rejects_ambiguous_name => ("update", "alias-patch"),
    case_associate_rejects_extra => ("associate", "extra-associate"),
    case_close_rejects_ambiguous_reason => ("close", "alias-close"),
    hold_rejects_extra => ("hold", "extra-hold"),
    hold_null_entry => ("hold", "null-entry"),
    search_start_rejects_ambiguous_keywords => ("start", "alias-search"),
    search_start_mailboxes_null_entry => ("start", "mailboxes-null-entry"),
    cases_list_success => ("list", "success"),
    case_get_success => ("get", "success"),
    cases_list_foreign => ("list", "foreign"),
    cases_list_invalid => ("list", "invalid"),
    cases_list_denied => ("list", "denied"),
    cases_list_null_description => ("list", "null-description"),
    case_get_foreign => ("get", "foreign"),
    case_get_invalid => ("get", "invalid"),
    case_get_missing => ("get", "missing"),
    case_get_null_description => ("get", "null-description"),
    case_create_success => ("create", "success"),
    case_update_success => ("update", "success"),
    case_create_foreign => ("create", "foreign"),
    case_create_invalid => ("create", "invalid"),
    case_create_bad_json => ("create", "bad-json"),
    case_create_typed => ("create", "typed"),
    case_create_null => ("create", "null"),
    case_create_folded => ("create", "folded"),
    case_create_repeat => ("create", "repeat"),
    case_delete_success => ("delete", "success"),
    case_update_foreign => ("update", "foreign"),
    case_update_invalid => ("update", "invalid"),
    case_update_repeat => ("update", "repeat"),
    case_update_missing => ("update", "missing"),
    case_update_empty => ("update", "empty"),
    case_update_typed => ("update", "typed"),
    case_update_bad_json => ("update", "bad-json"),
    case_update_null => ("update", "null"),
    case_update_folded => ("update", "folded"),
    case_update_empty_name => ("update", "empty-name"),
    case_update_clear => ("update", "clear"),
    case_update_closed => ("update", "closed"),
    case_associate_success => ("associate", "success"),
    case_delete_foreign => ("delete", "foreign"),
    case_delete_invalid => ("delete", "invalid"),
    case_delete_repeat => ("delete", "repeat"),
    case_delete_missing => ("delete", "missing"),
    case_delete_associated => ("delete", "associated"),
    case_get_with_search => ("get", "with-search"),
    case_close_success => ("close", "success"),
    case_associate_foreign => ("associate", "foreign"),
    case_associate_invalid => ("associate", "invalid"),
    case_associate_bad_json => ("associate", "bad-json"),
    case_associate_typed => ("associate", "typed"),
    case_associate_missing_search => ("associate", "missing-search"),
    case_associate_missing_case => ("associate", "missing-case"),
    case_associate_repeat => ("associate", "repeat"),
    case_associate_closed => ("associate", "closed"),
    case_associate_folded => ("associate", "folded"),
    case_close_foreign => ("close", "foreign"),
    case_close_invalid => ("close", "invalid"),
    case_close_repeat => ("close", "repeat"),
    case_close_missing => ("close", "missing"),
    case_close_closed => ("close", "closed"),
    case_close_bad_json => ("close", "bad-json"),
    case_close_typed => ("close", "typed"),
    case_close_empty => ("close", "empty"),
    case_close_null => ("close", "null"),
    case_close_folded => ("close", "folded"),
    hold_success => ("hold", "success"),
    release_success => ("release", "success"),
    hold_foreign => ("hold", "foreign"),
    hold_invalid => ("hold", "invalid"),
    hold_repeat => ("hold", "repeat"),
    hold_empty => ("hold", "empty"),
    hold_null => ("hold", "null"),
    hold_null_body => ("hold", "null-body"),
    hold_empty_list => ("hold", "empty-list"),
    hold_duplicates => ("hold", "duplicates"),
    hold_mixed => ("hold", "mixed"),
    hold_negative => ("hold", "negative"),
    hold_folded => ("hold", "folded"),
    hold_huge => ("hold", "huge"),
    release_foreign => ("release", "foreign"),
    release_invalid => ("release", "invalid"),
    release_repeat => ("release", "repeat"),
    release_empty => ("release", "empty"),
    release_null => ("release", "null"),
    release_null_body => ("release", "null-body"),
    release_empty_list => ("release", "empty-list"),
    release_duplicates => ("release", "duplicates"),
    release_mixed => ("release", "mixed"),
    release_null_entry => ("release", "null-entry"),
    release_negative => ("release", "negative"),
    release_folded => ("release", "folded"),
    release_huge => ("release", "huge"),
    search_get_success => ("search", "success"),
    search_get_foreign => ("search", "foreign"),
    search_get_invalid => ("search", "invalid"),
    search_get_missing => ("search", "missing"),
    search_get_pending => ("search", "pending"),
    search_get_unbound => ("search", "unbound"),
    search_get_zero => ("search", "zero"),
    search_get_no_count => ("search", "no-count"),
    search_get_empty_binding => ("search", "empty-binding"),
    search_get_fields => ("search", "fields"),
    search_get_bad_kql => ("search", "bad-kql"),
    cases_list_large_json => ("list", "large-json"),
    commit_create_before => ("create", "commit-before"),
    commit_create_after => ("create", "commit-after"),
    commit_close_before => ("close", "commit-before"),
    commit_close_after => ("close", "commit-after"),
    commit_hold_before => ("hold", "commit-before"),
    commit_hold_after => ("hold", "commit-after"),
    fault_hold_audit => ("hold", "audit-failure"),
    fault_release_audit => ("release", "audit-failure"),
    fault_close_audit => ("close", "audit-failure"),
    fault_hold_query => ("hold", "query-failure"),
    fault_release_query => ("release", "query-failure"),
    head_list_head => ("list", "head"),
    head_list_large_head => ("list", "large-head"),
    head_get_head => ("get", "head"),
    head_search_head => ("search", "head"),
    search_start_success => ("start", "success"),
    search_start_from_filter => ("start", "from-filter"),
    search_start_date_from => ("start", "date-from"),
    search_start_date_to => ("start", "date-to"),
    search_start_mailboxes => ("start", "mailboxes"),
    search_start_kql => ("start", "kql"),
    search_start_foreign => ("start", "foreign"),
    search_start_repeat => ("start", "repeat"),
    search_start_bad_json => ("start", "bad-json"),
    search_start_typed => ("start", "typed"),
    search_start_null => ("start", "null"),
    search_start_folded => ("start", "folded"),
    search_start_no_case => ("start", "no-case"),
    search_start_missing_case => ("start", "missing-case"),
    search_start_case_zero => ("start", "case-zero"),
    search_start_from_only => ("start", "from-only"),
    search_start_date_invalid => ("start", "date-invalid"),
    search_start_mailboxes_empty => ("start", "mailboxes-empty"),
    search_start_kql_mailbox => ("start", "kql-mailbox"),
    search_start_kql_negated_subject => ("start", "kql-negated-subject"),
    search_start_kql_negated_body => ("start", "kql-negated-body"),
    search_start_kql_mixed => ("start", "kql-mixed"),
    search_start_kql_empty => ("start", "kql-empty"),
    search_start_kql_depth => ("start", "kql-depth"),
    search_start_kql_terms => ("start", "kql-terms"),
    search_start_kql_length => ("start", "kql-length"),
    search_start_kql_quote => ("start", "kql-quote"),
    search_start_kql_date_empty => ("start", "kql-date-empty"),
    search_start_kql_trailing_operator => ("start", "kql-trailing-operator"),
    search_start_kql_unclosed_quote => ("start", "kql-unclosed-quote"),
    search_start_kql_ignores_filters => ("start", "kql-ignores-filters"),
    export_success => ("export", "success"),
    export_foreign => ("export", "foreign"),
    export_denied => ("export", "denied"),
    export_invalid => ("export", "invalid"),
    export_missing_ids => ("export", "missing-ids"),
    export_missing_case_id => ("export", "missing-case-id"),
    export_missing_case => ("export", "missing-case"),
    export_closed => ("export", "closed"),
    export_no_completed => ("export", "no-completed"),
    export_empty_binding => ("export", "empty-binding"),
    export_id_outside_results => ("export", "unbound-id"),
    export_unbound => ("export", "unbound"),
    export_too_many => ("export", "too-many"),
    export_duplicates => ("export", "duplicates"),
    export_empty_numeric => ("export", "empty-numeric"),
    export_mixed => ("export", "mixed"),
    export_pst => ("export", "pst"),
    export_repeat => ("export", "repeat"),
    export_raw => ("export", "raw"),
    export_large => ("export", "large"),
    export_binary => ("export", "binary"),
    export_late_blob_failure_aborts_body => ("export", "late-blob"),
    export_missing_blob => ("export", "missing-blob"),
    export_audit_error => ("export", "audit-error"),
    commit_export_before => ("export", "commit-before"),
    commit_export_after => ("export", "commit-after"),
    head_export_head => ("export", "head"),
    head_export_large_head => ("export", "large-head"),
    head_export_huge => ("export", "huge-head"),
    query_export_bytes => ("export", "byte-ids"),
    query_export_semicolon => ("export", "semicolon"),
    query_export_escape => ("export", "bad-escape"),
}

async fn seed(
    owner: &Client,
    a: &fixture::Account,
    action: &str,
    label: &str,
) -> Result<(), BoxError> {
    if label == "precise-mailbox" {
        start::precise_mailbox(owner, a).await?;
    }
    if action == "release" {
        owner
            .execute(
                "UPDATE messages SET held=true WHERE mailbox_id=$1",
                &[&a.mailbox],
            )
            .await?;
    }
    owner
        .execute(
            "INSERT INTO ediscovery_cases(id,name,description,created_by)
             OVERRIDING SYSTEM VALUE
             VALUES (970001,'Investigation','Scope <42>', $1)",
            &[&a.user],
        )
        .await?;
    owner
        .execute(
            "INSERT INTO ediscovery_cases(id,name,description,status,created_by,closed_by,
             closed_at,created_at)
             OVERRIDING SYSTEM VALUE
             VALUES (970002,'Closed investigation','','closed',$1,$1,now(),'2026-01-01')",
            &[&a.user],
        )
        .await?;
    if matches!(label, "large-json" | "large-head") {
        owner
            .execute(
                "UPDATE ediscovery_cases
                 SET description=repeat('L',5000)
                 WHERE id=970001 AND created_by=$1",
                &[&a.user],
            )
            .await?;
    }
    if label == "null-description" {
        owner
            .execute(
                "INSERT INTO ediscovery_cases(id,name,created_by,created_at)
                 OVERRIDING SYSTEM VALUE
                 VALUES (970003,'Null description',$1,'2025-01-01')",
                &[&a.user],
            )
            .await?;
    }
    if action == "associate" {
        owner
            .execute(
                "INSERT INTO ediscovery_searches(id,name,created_by,query,status)
                 OVERRIDING SYSTEM VALUE
                 VALUES (980001,'Existing search',$1,'{}','pending')",
                &[&a.user],
            )
            .await?;
    }
    if (action == "delete" && label == "associated") || (action == "get" && label == "with-search")
    {
        owner
            .execute(
                "INSERT INTO ediscovery_searches(id,name,created_by,query,status,result_count,
                 case_id) OVERRIDING SYSTEM VALUE
                 VALUES (980001,'Case search',$1,'{}','complete',5,970001)",
                &[&a.user],
            )
            .await?;
    }
    if matches!(action, "search" | "export") {
        let mut query = json!({"keywords":"oracle","kql":"","fromAddr":"","dateFrom":"","dateTo":"","mailboxIds":[a.mailbox]});
        match label {
            "missing-key" => query = json!({}),
            "bad-kql" => query["kql"] = json!("("),
            "fields" => {
                query["fromAddr"] = json!("sender@example.test");
                query["dateFrom"] = json!("2026-01-01");
                query["dateTo"] = json!("2100-01-01");
            }
            "mixed-mailboxes" => query["mailboxIds"] = json!([a.mailbox, "bad", null, 1.5]),
            "out-of-range" => query["mailboxIds"] = json!([9223372036854775808_u64]),
            "nonintegral" => query["mailboxIds"] = json!([1.5]),
            "invalid-list" => query["mailboxIds"] = json!(a.mailbox),
            "precise-ids" => {
                query["mailboxIds"] = json!([9_007_199_254_740_993_i64, a.mailbox, i64::MAX])
            }
            "huge-mailbox" => query["mailboxIds"] = json!([9223372036854775807_i64]),
            _ => {}
        }
        let query = query.to_string();
        owner
            .execute(
                "INSERT INTO ediscovery_searches(id,name,created_by,query,status,result_count,
                 case_id) OVERRIDING SYSTEM VALUE
                 VALUES (980001,'Result search',$1,$2::text::jsonb,'complete',2,970001)",
                &[&a.user, &query],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO ediscovery_search_results(search_id,message_id)
                 VALUES (980001,$1),(980001,$2)",
                &[&a.two_labels, &a.inbox_only],
            )
            .await?;
        match label {
            "pending" => {
                owner.execute("UPDATE ediscovery_searches SET status='pending' WHERE id=980001 AND created_by=$1",&[&a.user]).await?;
            }
            "unbound" => {
                owner.execute("UPDATE ediscovery_searches SET case_id=NULL WHERE id=980001 AND created_by=$1",&[&a.user]).await?;
            }
            "zero" => {
                owner.execute("UPDATE ediscovery_searches SET result_count=0 WHERE id=980001 AND created_by=$1",&[&a.user]).await?;
            }
            "no-count" => {
                owner
                    .execute(
                        "UPDATE ediscovery_searches
                         SET result_count=NULL
                         WHERE id=980001 AND created_by=$1",
                        &[&a.user],
                    )
                    .await?;
            }
            "empty-binding" => {
                owner
                    .execute(
                        "DELETE FROM ediscovery_search_results
                         WHERE search_id=980001
                         AND search_id IN(SELECT id
                         FROM ediscovery_searches
                         WHERE created_by=$1)",
                        &[&a.user],
                    )
                    .await?;
            }
            _ => {}
        }
    }
    if action == "search" && label == "null-subject" {
        owner
            .execute(
                "UPDATE messages SET subject=NULL WHERE mailbox_id=$1 AND id=$2",
                &[&a.mailbox, &a.two_labels],
            )
            .await?;
    }
    if action == "export" {
        owner.execute("UPDATE messages SET raw_ref=CASE WHEN id=$2 THEN 'compl1/export-a' ELSE 'compl1/export-b'
                END,from_addr='sender@example.test',subject=CASE WHEN id=$2 THEN 'Exported A'
                ELSE 'Exported B' END
                WHERE mailbox_id=$1",&[&a.mailbox,&a.two_labels]).await?;
    }
    if action == "export" && label == "no-completed" {
        owner
            .execute(
                "UPDATE ediscovery_searches SET status='pending' WHERE id=980001 AND created_by=$1",
                &[&a.user],
            )
            .await?;
    }
    if action == "export" && label == "audit-error" {
        owner
            .batch_execute(
                "CREATE OR REPLACE FUNCTION discovery_test_audit_fault() RETURNS trigger
                 LANGUAGE plpgsql AS $$BEGIN IF NEW.action='ediscovery_export' THEN RAISE EXCEPTION
                 'compl1 audit failure';
                 END IF;
                 RETURN NEW;
                 END;
                 $$;
                 CREATE TRIGGER discovery_test_audit_fault BEFORE INSERT ON admin_audit_log
                 FOR EACH ROW EXECUTE FUNCTION discovery_test_audit_fault();",
            )
            .await?;
    }
    if label == "audit-failure" {
        owner
            .batch_execute(
                "CREATE FUNCTION discovery_test_fault() RETURNS trigger
                 LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'compl1 mandatory audit fault';
                 END;
                 $$;
                 CREATE TRIGGER discovery_test_fault BEFORE INSERT ON admin_audit_log
                 FOR EACH ROW EXECUTE FUNCTION discovery_test_fault();",
            )
            .await?;
    }
    if label == "query-failure" {
        owner
            .batch_execute(
                "CREATE FUNCTION discovery_test_fault() RETURNS trigger
                 LANGUAGE plpgsql AS $$BEGIN RAISE EXCEPTION 'compl1 message update fault';
                 END;
                 $$;
                 CREATE TRIGGER discovery_test_fault BEFORE UPDATE ON messages
                 FOR EACH ROW EXECUTE FUNCTION discovery_test_fault();",
            )
            .await?;
    }

    Ok(())
}

async fn snapshot(owner: &Client, a: &fixture::Account) -> Result<Value, BoxError> {
    use chat_contract::rows;
    Ok(json!({
        "cases":rows(owner,"SELECT to_jsonb(c)::text FROM ediscovery_cases c WHERE created_by=$1 ORDER BY id",&[&a.user]).await?,
        "searches":rows(owner,"SELECT to_jsonb(s)::text
             FROM ediscovery_searches s
             WHERE created_by=$1
             ORDER BY id",&[&a.user]).await?,
        "results":rows(owner,"SELECT to_jsonb(r)::text
             FROM ediscovery_search_results r
             WHERE search_id IN(SELECT id
             FROM ediscovery_searches
             WHERE created_by=$1)
             ORDER BY search_id,message_id",&[&a.user]).await?,
        "messages":rows(owner,"SELECT to_jsonb(m)::text
             FROM messages m WHERE mailbox_id IN (SELECT id
             FROM mailboxes WHERE user_id=$1)
             ORDER BY id",&[&a.user]).await?,
        "mailbox":rows(owner,"SELECT to_jsonb(m)::text FROM mailboxes m WHERE user_id=$1 ORDER BY id",&[&a.user]).await?,
    }))
}

fn host(request: &str, worker: &str, jobs: &str, store: SocketAddr) -> Result<Gateway, BoxError> {
    let store = S3Store::new(
        &format!("http://{store}"),
        "mailblobs",
        "test-access",
        "test-secret",
    )?;
    gateway(
        request,
        worker,
        jobs,
        Some(Arc::new(store)),
        Some(WormConfig {
            mode_enabled: false,
            legal_hold_enabled: false,
        }),
    )
}

fn gateway(
    request: &str,
    worker: &str,
    jobs: &str,
    store: Option<Arc<S3Store>>,
    worm: Option<WormConfig>,
) -> Result<Gateway, BoxError> {
    let exec = common::patient_exec(request, 1)?.with_audit_keys("22".repeat(32), String::new());
    let worker = common::patient_worker(worker, 1)?.with_audit_keys("22".repeat(32), String::new());
    let adapter = ComplianceRoute {
        tx_factory: common::tx_factory_with(&exec, &worker),
        store,
        worm,
        exec,
        worker,
        jobs: SearchJobs::new(common::patient_worker(jobs, 4)?, 2),
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
    };
    common::assert_admin_routes(4, &["/admin/ediscovery"], 12);
    Ok(Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("")?,
            upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
            edge_limit: None,
        },
        RouteTable::default().with(adapter),
    )?)
}

async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("discovery").ok_or("database required")?;
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "compl1-admin").await?;
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope)
             VALUES ('discovery-fixture',$1,$2)
             RETURNING id",
            &[
                &if label == "denied" {
                    vec!["users.read"]
                } else {
                    vec!["domains.read", "compliance.write", "mail.export"]
                },
                &if label == "foreign" {
                    Some(a.domain)
                } else {
                    None
                },
            ],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(role_group_id,user_id) VALUES ($1,$2)",
            &[&role, &a.user],
        )
        .await?;

    // Release the owned test data even if a transport assertion panics.
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        seed(&owner, &a, action, label).await?;
        let flushed = Arc::new(tokio::sync::Notify::new());
        let (store, calls) = export::store(label, flushed.clone()).await;
        let wire =
            chat_contract::Writer::open(&db, label, matches!(action, "hold" | "export")).await;
        let gateway = host(&wire.app, &wire.worker, db.worker_dsn(), store)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let input = request::request(&a, action, label)?;
        let mut server = tokio::task::JoinSet::new();
        server.spawn(gateway.serve(listener));
        let fixture = Fixture {
            address,
            db: &db,
            owner: &owner,
            account: &a,
            action,
            input,
            calls,
            flushed,
        };
        let outcome = fixture.exercise(label).await;
        let metrics = chat_contract::metrics(address).await;
        server.shutdown().await;
        wire.confirm().await?;
        outcome?;
        metrics?;
        if label.starts_with("commit-") {
            let normal = host(db.app_dsn(), db.worker_dsn(), db.worker_dsn(), store)?;
            chat_contract::on_host(normal, |address| async move {
                let read = Fixture {
                    address,
                    action: "list",
                    input: request::request(fixture.account, "list", "success")?,
                    ..fixture
                };
                read.call("readback", None).await?;
                let next = Fixture {
                    action: "update",
                    input: request::request(fixture.account, "update", "success")?,
                    ..read
                };
                next.call("success", None).await?;
                Ok(())
            })
            .await?;
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    if matches!(label, "audit-failure" | "query-failure") {
        owner
            .batch_execute(
                "DROP TRIGGER IF EXISTS discovery_test_fault ON admin_audit_log;
                 DROP TRIGGER IF EXISTS discovery_test_fault ON messages;
                 DROP FUNCTION IF EXISTS discovery_test_fault();",
            )
            .await?;
    }
    if action == "export" && label == "audit-error" {
        owner
            .batch_execute(
                "DROP TRIGGER IF EXISTS discovery_test_audit_fault ON admin_audit_log;
                 DROP FUNCTION IF EXISTS discovery_test_audit_fault();",
            )
            .await?;
    }
    owner
        .execute(
            "DELETE FROM ediscovery_searches WHERE created_by=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM ediscovery_cases WHERE created_by=$1",
            &[&a.user],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    owner
        .batch_execute(&format!(
            "BEGIN;
             SET LOCAL session_replication_role=replica;
             DELETE FROM admin_audit_log
             WHERE user_id={} OR (user_id IS NULL
             AND before_state->>'actor'='discovery@test');
             COMMIT;",
            a.user
        ))
        .await?;
    owner
        .execute(
            "UPDATE messages SET held=false WHERE mailbox_id=$1",
            &[&a.mailbox],
        )
        .await?;
    if label == "precise-mailbox" {
        start::drop_precise_mailbox(&owner, &a).await?;
    }
    fixture::remove(&owner, &a).await?;
    match result {
        Ok(outcome) => outcome,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

struct Fixture<'a> {
    address: SocketAddr,
    db: &'a Db,
    owner: &'a Client,
    account: &'a fixture::Account,
    action: &'a str,
    input: request::Input,
    calls: export::Calls,
    flushed: Arc<tokio::sync::Notify>,
}

struct Call<'a> {
    fixture: &'a Fixture<'a>,
    label: &'a str,
    window: &'a Window,
    before: &'a mut Value,
    after: &'a Value,
}

impl Fixture<'_> {
    async fn exercise(&self, label: &str) -> Result<(), BoxError> {
        if label == "repeat" {
            self.call("success", None).await?;
        }
        if label.ends_with("head") {
            let get = self.call(label, None).await?;
            self.call(label, Some(get)).await?;
        } else {
            self.call(label, None).await?;
        }
        Ok(())
    }

    async fn call(&self, label: &str, head: Option<usize>) -> Result<usize, BoxError> {
        let input = &self.input;
        let request = Request::builder()
            .method(if head.is_some() { "HEAD" } else { input.method })
            .uri(format!("/api{}", input.path))
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("x-request-id", REQUEST_ID)
            .header(
                "authorization",
                format!("Bearer {}", token(self.account.user)),
            )
            .body(common::full(input.body.clone()))?;
        let mut before = snapshot(self.owner, self.account).await?;
        let channels = [
            "admin:alert".into(),
            format!("tag:{}", self.account.mailbox),
            "sync".into(),
            "work".into(),
        ];
        let window = Window::open(self.db, self.owner, &channels).await?;
        let response = common::send(self.address, request).await;
        let reply = if label == "late-blob" {
            Reply::interrupted(response, &self.flushed).await?
        } else {
            Reply::receive(response).await
        };
        if self.action == "start" && reply.status == 202 {
            start::settled(self.owner, self.account.user, &reply).await?;
        }
        let after = snapshot(self.owner, self.account).await?;
        let mut call = Call {
            fixture: self,
            label: if label == "commit-after" {
                "success"
            } else {
                label
            },
            window: &window,
            before: &mut before,
            after: &after,
        };
        let expected = match label {
            "kql-date-empty" if self.action == "start" => {
                Expected::error(400, "invalid KQL query: expected value for date")
            }
            "commit-before" => Expected::error(503, "operation outcome unknown"),
            "commit-after" => call.expected()?.unknown(),
            _ => call.expected()?,
        };
        if self.action == "export" && expected.status == 200 {
            call.mbox(&reply, head)?;
        } else {
            expected.check(REQUEST_ID, &reply, head, &[])?;
        }
        export::objects(&self.calls, self.action, label, expected.status, head)?;
        check::same(label, &before, &after)?;
        window.audit(self.owner, &expected.audits).await?;
        window.quiet(self.owner).await?;
        Ok(reply.bytes.len())
    }
}

// Only the native WORM fixture finishes with a held attachment. Keep its owner
// cleanup separate from the request and worker connections under test.
#[path = "."]
mod worm_fixture {
    use super::*;
    use std::ops::Deref;
    use tokio_postgres::types::ToSql;

    mod worm;

    struct WormFixture<T>(T);
    type Db = WormFixture<super::Db>;

    impl<T> Deref for WormFixture<T> {
        type Target = T;

        fn deref(&self) -> &T {
            &self.0
        }
    }

    impl WormFixture<super::Db> {
        fn for_case(case: &str) -> Option<Self> {
            super::Db::for_case(case).map(Self)
        }

        async fn connect(&self) -> Result<WormFixture<Client>, BoxError> {
            Ok(WormFixture(self.0.connect().await?))
        }
    }

    impl WormFixture<Client> {
        async fn execute(
            &self,
            sql: &str,
            params: &[&(dyn ToSql + Sync)],
        ) -> Result<u64, BoxError> {
            // Release before the attachment DELETE, including on assertion failure.
            // Otherwise V029 must preserve the preimage and its system audit forever.
            let remove_attachment = sql.starts_with("DELETE FROM message_attachments ");
            if remove_attachment {
                self.0
                    .query_one(
                        "UPDATE messages m SET held=false
                         FROM message_attachments ma
                         WHERE ma.id=$1 AND ma.message_id=$2 AND ma.blob_sha256=$3
                           AND m.mailbox_id=$4 AND m.id=ma.message_id
                           AND m.received_at=ma.received_at
                         RETURNING m.id",
                        params,
                    )
                    .await?;
            }
            let affected = self.0.execute(sql, params).await?;
            if remove_attachment && affected != 1 {
                return Err("expected to remove one WORM fixture attachment".into());
            }
            Ok(affected)
        }
    }

    pub(super) async fn verify() -> Result<(), BoxError> {
        worm::verify().await
    }
}

#[tokio::test]
async fn nul_kql_is_refused_and_worm_legal_hold_runs_natively() -> Result<(), BoxError> {
    worm_fixture::verify().await
}

#[tokio::test]
async fn all_twelve_routes_stay_local_with_remote_auth() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("discovery-routes").ok_or("database required")?;
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "discovery-routes").await?;
    let outcome = async {
        let before = snapshot(&owner, &a).await?;
        let window = Window::open(
            &db,
            &owner,
            &[
                "admin:alert".into(),
                format!("tag:{}", a.mailbox),
                "sync".into(),
                "work".into(),
            ],
        )
        .await?;
        let routes = common::admin_routes(4, &["/admin/ediscovery"])
            .into_iter()
            .map(|r| (r.method.to_owned(), r.path.replace("{id}", "970001")))
            .collect::<Vec<_>>();
        assert_eq!(routes.len(), 12);
        let build = || gateway(db.app_dsn(), db.worker_dsn(), db.worker_dsn(), None, None);
        chat_contract::local_routes(build, &routes).await?;
        check::same(
            "unauthenticated discovery",
            &before,
            &snapshot(&owner, &a).await?,
        )?;
        window.audit(&owner, &[]).await?;
        window.quiet(&owner).await?;
        Ok::<_, BoxError>(())
    }
    .await;
    fixture::remove(&owner, &a).await?;
    outcome
}

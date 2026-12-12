//! Public F04 chat retention, case oversight and streamed evidence exports.
use crate::{
    chat_contract::{self, Expected, Receipts, Reply, Window, Writer, SERIAL},
    common::{self, BoxError},
};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::{chat_compliance::ChatComplianceRoute, TrustedProxies};
use setjoin_worker_adapters::recovery_worker::S3Store;
use setjoind::{Config, Gateway, RouteTable};
use std::{
    net::SocketAddr,
    sync::{Arc, Mutex},
};
use tokio_postgres::Client;

mod archive;
mod evidence;
mod export_fixture;
mod faults;
mod oversight;
mod policies;
mod request;
pub(super) use request::ROUTES;
mod routes;
mod state;
mod views;
mod zip;

const REQUEST_ID: &str = "chat-compliance";
const PREFIXES: &[&str] = &[
    "/admin/chat-compliance",
    "/admin/chat-ediscovery",
    "/admin/chat-purge",
    "/admin/chat-retention-policies",
];

crate::chat_contract::cases! {
    create_rejects_null_name => ("create", "null-name"),
    update_rejects_null_enabled => ("update", "null-enabled"),
    hold_rejects_null_case => ("hold", "null-case"),
    release_rejects_null_reason => ("release", "null-reason"),
    search_rejects_null_terms => ("search", "null-terms"),
    create_rejects_identity => ("create", "identity"),
    update_rejects_mixed_case => ("update", "alias"),
    hold_rejects_identity => ("hold", "identity"),
    hold_rejects_duplicate => ("hold", "duplicate"),
    release_rejects_identity => ("release", "identity"),
    release_rejects_unpaired_surrogate => ("release", "surrogate"),
    release_rejects_oversize => ("release", "body-cap"),
    search_rejects_identity => ("search", "identity"),
    search_rejects_date_comma => ("search", "date-comma"),
    search_rejects_excess_precision => ("search", "date-precision"),
    search_date_offset24 => ("search", "date-offset24"),
    search_folded => ("search", "folded"),
    search_null_channel_entry => ("search", "null-channel-entry"),
    hold_folded => ("hold", "folded"),
    release_null => ("release", "null"),
    export_scheduled_bad => ("export", "scheduled-bad"),
    export_bad_coverage => ("export", "bad-coverage"),
    export_rejects_noncanonical_offset => ("export", "coverage-offset24"),
    export_case_name_failure => ("export", "case-name-failure"),
    export_attachments_no_modified => ("export", "attachments-no-modified"),
    export_attachments_missing => ("export", "attachments-missing"),
    export_attachments_corrupt => ("export", "attachments-corrupt"),
    export_attachments_late_failure_aborts_body => ("export", "attachments-late-corrupt"),
    export_bad_channel => ("export", "bad-channel"),
    export_channel_overflow => ("export", "channel-overflow"),
    export_channel_control => ("export", "channel-control"),
    export_channel_unicode => ("export", "channel-unicode"),
    export_channel_syntax_after_signed_overflow => ("export", "channel-syntax-after-signed-overflow"),
    export_channel_bytes => ("export", "channel-bytes"),
    holds_list_survives_optional_audit_failure => ("holds", "audit-failure"),
    policies_success => ("policies", "success"),
    policies_foreign => ("policies", "foreign"),
    policies_invalid => ("policies", "invalid"),
    cases_success => ("cases", "success"),
    cases_foreign => ("cases", "foreign"),
    cases_invalid => ("cases", "invalid"),
    holds_success => ("holds", "success"),
    holds_foreign => ("holds", "foreign"),
    holds_invalid => ("holds", "invalid"),
    preview_success => ("preview", "success"),
    preview_foreign => ("preview", "foreign"),
    preview_invalid => ("preview", "invalid"),
    overview_success => ("overview", "success"),
    overview_foreign => ("overview", "foreign"),
    overview_invalid => ("overview", "invalid"),
    overview_last_run => ("overview", "last-run"),
    policies_disabled => ("policies", "disabled"),
    policies_locale_disabled => ("policies", "locale-disabled"),
    policies_locale_foreign => ("policies", "locale-foreign"),
    holds_repeat => ("holds", "repeat"),
    policies_head => ("policies", "head"),
    cases_head => ("cases", "head"),
    holds_head => ("holds", "head"),
    preview_head => ("preview", "head"),
    overview_head => ("overview", "head"),
    policies_query_failure => ("policies", "query-failure"),
    cases_query_failure => ("cases", "query-failure"),
    holds_query_failure => ("holds", "query-failure"),
    preview_query_failure => ("preview", "query-failure"),
    overview_query_failure => ("overview", "query-failure"),
    overview_last_null => ("overview", "last-null"),
    overview_last_invalid => ("overview", "last-invalid"),
    update_survives_optional_audit_failure => ("update", "audit-failure"),
    create_success => ("create", "success"),
    create_foreign => ("create", "foreign"),
    create_invalid => ("create", "invalid"),
    create_repeat => ("create", "repeat"),
    create_audit_failure => ("create", "audit-failure"),
    update_success => ("update", "success"),
    update_foreign => ("update", "foreign"),
    update_invalid => ("update", "invalid"),
    update_repeat => ("update", "repeat"),
    update_grace_shorten => ("update", "grace-shorten"),
    update_grace_lengthen => ("update", "grace-lengthen"),
    update_grace_disable_shield => ("update", "grace-disable-shield"),
    update_grace_repeat => ("update", "grace-repeat"),
    delete_success => ("delete", "success"),
    delete_foreign => ("delete", "foreign"),
    delete_invalid => ("delete", "invalid"),
    delete_repeat => ("delete", "repeat"),
    delete_exposure => ("delete", "exposure"),
    delete_confirm => ("delete", "confirm"),
    delete_wrong_confirm => ("delete", "wrong-confirm"),
    delete_audit_failure => ("delete", "audit-failure"),
    create_write_failure => ("create", "write-failure"),
    update_write_failure => ("update", "write-failure"),
    delete_write_failure => ("delete", "write-failure"),
    commit_create_before => ("create", "commit-before"),
    commit_create_after => ("create", "commit-after"),
    commit_update_before => ("update", "commit-before"),
    commit_update_after => ("update", "commit-after"),
    commit_delete_before => ("delete", "commit-before"),
    commit_delete_after => ("delete", "commit-after"),
    create_bad_json => ("create", "bad-json"),
    create_zero_days => ("create", "zero-days"),
    create_empty_name => ("create", "empty-name"),
    update_bad_json => ("update", "bad-json"),
    update_invalid_kind => ("update", "invalid-kind"),
    update_zero_days => ("update", "zero-days"),
    update_missing => ("update", "missing"),
    hold_success => ("hold", "success"),
    hold_foreign => ("hold", "foreign"),
    hold_invalid => ("hold", "invalid"),
    hold_repeat => ("hold", "repeat"),
    hold_closed => ("hold", "closed"),
    hold_missing_channel => ("hold", "missing-channel"),
    hold_empty_reason => ("hold", "empty-reason"),
    hold_bad_json => ("hold", "bad-json"),
    hold_trailing => ("hold", "trailing"),
    hold_custodian => ("hold", "custodian"),
    hold_unreachable_custodian => ("hold", "unreachable-custodian"),
    hold_audit_failure => ("hold", "audit-failure"),
    hold_chain_failure => ("hold", "chain-failure"),
    release_success => ("release", "success"),
    release_foreign => ("release", "foreign"),
    release_invalid => ("release", "invalid"),
    release_repeat => ("release", "repeat"),
    release_missing => ("release", "missing"),
    release_empty_reason => ("release", "empty-reason"),
    release_bad_json => ("release", "bad-json"),
    release_closed => ("release", "closed"),
    release_other_hold => ("release", "other-hold"),
    release_audit_failure => ("release", "audit-failure"),
    release_chain_failure => ("release", "chain-failure"),
    commit_hold_before => ("hold", "commit-before"),
    commit_hold_after => ("hold", "commit-after"),
    commit_release_before => ("release", "commit-before"),
    commit_release_after => ("release", "commit-after"),
    search_accepts_exact_offset => ("search", "date-offset"),
    search_revisions => ("search", "revision"),
    read_revisions => ("read", "revisions"),
    search_success => ("search", "success"),
    search_foreign => ("search", "foreign"),
    search_invalid => ("search", "invalid"),
    search_repeat => ("search", "repeat"),
    search_manage_only => ("search", "manage-only"),
    search_nonmember => ("search", "nonmember"),
    search_closed => ("search", "closed"),
    search_missing_case => ("search", "missing-case"),
    search_han => ("search", "han"),
    search_han_mark => ("search", "han-mark"),
    search_invalid_date => ("search", "invalid-date"),
    search_date_from => ("search", "date-from"),
    search_date_to => ("search", "date-to"),
    search_bad_json => ("search", "bad-json"),
    search_null_channels => ("search", "null-channels"),
    search_limit_overflow => ("search", "limit-overflow"),
    search_audit_failure => ("search", "audit-failure"),
    search_chain_failure => ("search", "chain-failure"),
    read_success => ("read", "success"),
    read_foreign => ("read", "foreign"),
    read_invalid => ("read", "invalid"),
    read_repeat => ("read", "repeat"),
    read_manage_only => ("read", "manage-only"),
    read_nonmember => ("read", "nonmember"),
    read_closed => ("read", "closed"),
    read_missing_case => ("read", "missing-case"),
    read_missing_channel => ("read", "missing-channel"),
    read_bad_case => ("read", "bad-case"),
    read_bad_before => ("read", "bad-before"),
    read_bad_limit => ("read", "bad-limit"),
    read_zero_limit => ("read", "zero-limit"),
    read_before => ("read", "before"),
    read_encoded_id => ("read", "encoded-id"),
    read_encoded_mount => ("read", "encoded-mount"),
    read_audit_failure => ("read", "audit-failure"),
    read_chain_failure => ("read", "chain-failure"),
    read_huge_json => ("read", "huge-json"),
    search_locale => ("search", "locale"),
    search_locale_reducer => ("search", "locale-reducer"),
    search_locale_invalid => ("search", "locale-invalid"),
    read_head => ("read", "head"),
    commit_search_before => ("search", "commit-before"),
    commit_search_after => ("search", "commit-after"),
    commit_read_before => ("read", "commit-before"),
    commit_read_after => ("read", "commit-after"),
    export_empty_coverage_intervals => ("export", "coverage-empty"),
    export_rejects_null_coverage_list => ("export", "coverage-null"),
    export_rejects_null_coverage_record => ("export", "coverage-null-entry"),
    export_rejects_missing_coverage_start => ("export", "coverage-no-start"),
    export_rejects_missing_coverage_reason => ("export", "coverage-no-reason"),
    export_rejects_invalid_coverage_reason => ("export", "coverage-bad-reason"),
    export_canonical_offset => ("export", "coverage-offset"),
    export_head_reports_failed_row => ("export", "head-scheduled-bad"),
    export_reports_second_scheduled_row_failure => ("export", "scheduled-second-bad"),
    export_success => ("export", "success"),
    export_scheduled => ("export", "scheduled"),
    export_federated_hub => ("export", "federated-hub"),
    export_attachments => ("export", "attachments"),
    export_foreign => ("export", "foreign"),
    export_invalid => ("export", "invalid"),
    export_repeat => ("export", "repeat"),
    export_manage_only => ("export", "manage-only"),
    export_disabled => ("export", "disabled"),
    export_nonmember => ("export", "nonmember"),
    export_closed => ("export", "closed"),
    export_missing_case => ("export", "missing-case"),
    export_missing_channel => ("export", "missing-channel"),
    export_mixed_missing => ("export", "mixed-missing"),
    export_empty_channels => ("export", "empty-channels"),
    export_duplicate_channels => ("export", "duplicate-channels"),
    export_audit_failure => ("export", "audit-failure"),
    export_chain_failure => ("export", "chain-failure"),
    export_huge_json => ("export", "huge-json"),
    export_revisions => ("export", "revisions"),
    export_federated_spoke => ("export", "federated-spoke"),
    export_federated_dm => ("export", "federated-dm"),
    export_federated_empty => ("export", "federated-empty"),
    export_attachments_false => ("export", "attachments-false"),
    export_locale => ("export", "locale"),
    export_head => ("export", "head"),
    export_large => ("export", "large"),
    export_head_large => ("export", "head-large"),
    commit_export_before => ("export", "commit-before"),
    commit_export_after => ("export", "commit-after"),
}

#[tokio::test]
async fn native_auth_rejection() -> Result<(), BoxError> {
    run("routes", "challenge").await
}

fn token(user: i64) -> String {
    common::recovery_token_with(
        user,
        json!({"admin":true,"email":"compl3@test","perms":[
            "chat.compliance_manage","chat.compliance_view","chat.ediscovery","fixture.permission"
        ]}),
    )
}

fn gateway(db: &Db, wire: &Writer, s3: SocketAddr) -> Result<Gateway, BoxError> {
    let exec = common::patient_exec(&wire.app, 1)?;
    let worker = common::patient_worker(&wire.worker, 1)?;
    common::assert_admin_routes(4, PREFIXES, 13);
    let adapter = ChatComplianceRoute {
        tx_factory: common::tx_factory_with(&exec, &worker),
        store: Some(Arc::new(S3Store::new(
            &format!("http://{s3}"),
            "mailblobs",
            "test-access",
            "test-secret",
        )?)),
        database: common::patient_worker(db.worker_dsn(), 4)?,
        exec,
        worker,
        keys: Arc::new(common::recovery_keys()),
        issuer: "mailserver".into(),
    };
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
    let db = Db::for_case("chat-compliance").ok_or("database required")?;
    let owner = db.connect().await?;
    let saved = state::Saved::open(&owner).await?;
    let receipts = Receipts::open(&owner, "F04").await?;
    let a = fixture::account(&owner, "compl3-admin").await?;
    let other = fixture::account(&owner, "compl3-other").await?;
    let permissions = match label {
        "manage-only" => vec!["chat.compliance_manage"],
        "foreign" | "locale-foreign" => vec!["users.read"],
        _ => vec![
            "chat.compliance_manage",
            "chat.compliance_view",
            "chat.ediscovery",
        ],
    };
    let role:i64=owner.query_one(
        "INSERT INTO admin_role_groups(name,permissions) VALUES ('compliance-fixture',$1) RETURNING id",
        &[&permissions]
    ).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(role_group_id,user_id) VALUES ($1,$2)",
            &[&role, &a.user],
        )
        .await?;
    let f = Fixture {
        db: &db,
        owner: &owner,
        a: &a,
        other: &other,
        calls: Arc::default(),
        flushed: Arc::default(),
    };
    // Release the owned test data even if a transport assertion panics.
    use futures_util::FutureExt;
    let result = std::panic::AssertUnwindSafe(async {
        f.seed(action, label).await?;
        if action == "routes" {
            f.routes().await
        } else {
            f.exercise(action, label).await
        }
    })
    .catch_unwind()
    .await;
    saved.restore(&owner, &a, action, label).await?;
    receipts.cleanup(&owner).await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    fixture::remove(&owner, &a).await?;
    fixture::remove(&owner, &other).await?;
    match result {
        Ok(outcome) => outcome,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

struct Fixture<'a> {
    db: &'a Db,
    owner: &'a Client,
    a: &'a fixture::Account,
    other: &'a fixture::Account,
    calls: Arc<Mutex<Vec<Value>>>,
    flushed: Arc<tokio::sync::Notify>,
}

impl Fixture<'_> {
    fn channels(&self) -> [String; 7] {
        [
            "admin:alert".into(),
            "config_changed".into(),
            format!("chat:{}", self.a.user),
            format!("chat:{}", self.other.user),
            format!("tag:{}", self.a.mailbox),
            format!("tag:{}", self.other.mailbox),
            "sync".into(),
        ]
    }
    async fn exercise(&self, action: &str, label: &str) -> Result<(), BoxError> {
        let store = export_fixture::store(label, self.calls.clone(), self.flushed.clone()).await;
        let worker = matches!(action, "hold" | "release" | "search" | "read" | "export");
        let wire = Writer::open(self.db, label, worker).await;
        let host = gateway(self.db, &wire, store)?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let mut server = tokio::task::JoinSet::new();
        server.spawn(host.serve(listener));
        let outcome = async {
            let length = self.call(address, action, label, 0, None).await?;
            if matches!(label, "repeat" | "grace-repeat") {
                self.call(address, action, label, 1, None).await?;
            } else if label.starts_with("head") {
                self.call(address, action, label, 1, Some(length)).await?;
            }
            chat_contract::metrics(address).await
        }
        .await;
        server.shutdown().await;
        wire.confirm().await?;
        outcome?;
        if label.starts_with("commit-") {
            let normal = Writer::open(self.db, "fresh", false).await;
            chat_contract::on_host(gateway(self.db, &normal, store)?, |address| async move {
                self.call(address, "holds", "fresh", 0, None).await?;
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    async fn call(
        &self,
        address: SocketAddr,
        action: &str,
        label: &str,
        index: usize,
        head: Option<usize>,
    ) -> Result<usize, BoxError> {
        let uri = request::uri(action, label);
        let method = if head.is_some() {
            "HEAD"
        } else {
            request::route(action).0
        };
        let accept = match label {
            "locale-invalid" => "../../badtag;q=1",
            s if s.starts_with("locale") => "zh-Hant-TW, en;q=0.5",
            _ => "en",
        };
        let req = Request::builder()
            .method(method)
            .uri(&uri)
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("x-request-id", REQUEST_ID)
            .header("accept-language", accept)
            .header("authorization", format!("Bearer {}", token(self.a.user)))
            .body(common::full(request::body(action, label, self.a)))?;
        let c = self.owner;
        let receipts = Receipts::open(c, "F04").await?;
        let mut before = self.state().await?;
        let window = Window::open(self.db, c, &self.channels()).await?;
        if label == "query-failure" {
            faults::rename(c, action).await?;
        }
        let response = common::send(address, req).await;
        let reply = if label == "attachments-late-corrupt" {
            Reply::interrupted(response, &self.flushed).await?
        } else {
            Reply::receive(response).await
        };
        faults::restore(c, action, label).await?;
        let after = self.state().await?;
        let path = uri
            .split('?')
            .next()
            .and_then(|p| p.strip_prefix("/api"))
            .unwrap_or_default();
        let mut call = Call {
            action,
            label,
            index,
            path,
            f: self,
            before: &mut before,
            after: &after,
            window: &window,
        };
        let expected = match label {
            "commit-before" => Expected::error(503, "operation outcome unknown"),
            "commit-after" => call.expected()?.unknown(),
            _ => call.expected()?,
        };
        let operation = if matches!(label, "commit-before" | "commit-after") {
            Some(reply.operation()?)
        } else {
            None
        };
        let mut extra = Vec::new();
        if let Some(op) = operation {
            extra.push(("x-operation-id", op));
            let command = if matches!(action, "create" | "update" | "delete") {
                "chat.policy"
            } else {
                "chat.oversight"
            };
            receipts
                .resolve(
                    self.db,
                    token(self.a.user),
                    command,
                    op,
                    label == "commit-after",
                )
                .await?;
        }
        if expected.body["instance"]
            .as_str()
            .is_some_and(|p| !p.is_empty())
        {
            let language = if label.starts_with("locale") && label != "locale-invalid" {
                "zh-Hant-TW"
            } else {
                "en"
            };
            extra.push(("content-language", language));
        }
        if action == "export" && expected.status == 200 {
            call.archive(&reply, head).await?;
        } else if action == "read" && label == "huge-json" {
            evidence::huge_message(&reply, &expected.body)?;
        } else if label == "encoded-mount" {
            reply.api(REQUEST_ID, 404, Some("text/plain; charset=utf-8"), &[])?;
            if reply.bytes != b"404 page not found\n" {
                return Err("encoded mount body".into());
            }
        } else if expected.body["code"] == "exposure" {
            // Admin's typed re-confirmation response carries the exposed channel count.
            reply.api(REQUEST_ID, 409, Some("application/json"), &extra)?;
            check::same("exposure", &expected.body, &reply.body()?)?;
        } else {
            expected.check(REQUEST_ID, &reply, head, &extra)?;
        }
        check::same("chat compliance rows", &before, &after)?;
        window.audit(c, &expected.audits).await?;
        receipts
            .check(c, &window, &expected.commands, operation)
            .await?;
        window.quiet(c).await?;
        self.objects(label)?;
        Ok(reply.bytes.len())
    }
}

struct Call<'a> {
    action: &'a str,
    label: &'a str,
    index: usize,
    path: &'a str,
    f: &'a Fixture<'a>,
    before: &'a mut Value,
    after: &'a Value,
    window: &'a Window,
}
impl Call<'_> {
    fn core(&self, action: &str, kind: &str, target: i64) -> Value {
        let mut audit = chat_contract::audit(Some(self.f.a.user), action, kind, Some(target));
        audit["ip"] = json!("127.0.0.1");
        audit["notes"] = json!("");
        audit
    }
    fn error(&self, status: u16, detail: &str) -> Expected {
        Expected::json(status, check::problem(status, self.path, detail))
    }

    fn expected(&mut self) -> Result<Expected, BoxError> {
        let expected = match (self.action, self.label) {
            (
                _,
                "bad-json" | "alias" | "identity" | "folded" | "duplicate" | "surrogate"
                | "body-cap" | "null" | "null-channel-entry" | "trailing",
            ) => self.error(400, "invalid JSON"),
            (_, "null-name" | "null-enabled" | "null-case" | "null-reason" | "null-terms") => {
                self.error(400, "invalid JSON")
            }
            ("search", "invalid-date" | "date-offset24") => {
                self.error(400, "invalid dateFrom (want RFC3339 or YYYY-MM-DD)")
            }
            ("search", "date-comma" | "date-precision") => {
                self.error(400, "invalid dateTo (want RFC3339 or YYYY-MM-DD)")
            }
            ("export", "channel-bytes") => Expected::error(400, "invalid URL encoding"),
            (
                "export",
                "bad-channel"
                | "channel-control"
                | "channel-unicode"
                | "channel-overflow"
                | "channel-syntax-after-signed-overflow",
            ) => self.error(400, "invalid channel id"),
            (_, "foreign" | "locale-foreign" | "manage-only") => self.denied(),
            (_, "disabled" | "locale-disabled") => Expected::error(404, "not found"),
            ("policies" | "cases" | "holds" | "overview" | "preview", _) => self.view()?,
            ("create" | "update" | "delete", _) => self.policy()?,
            (_, "chain-failure") => self.error(500, "database error"),
            ("hold" | "release", _) => self.holds()?,
            ("read" | "search", _) => self.evidence()?,
            ("export", _) => self.export()?,
            _ => return Err("unknown chat compliance case".into()),
        };
        Ok(expected)
    }
}

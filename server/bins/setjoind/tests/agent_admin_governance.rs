//! Live `setjoind` HTTP + PostgreSQL 17 integration tests for `#727`:
//! "Agent Access 9: Admin Portal -> Agent Access Governance and Org Audit Export".
//!
//! Covers:
//! - Strict `ProtocolSurface::Http` isolation (both `sja_...` PATs and OAuth 2.1
//!   `agent_access` JWTs for a Super Admin user are rejected on all `/api/admin/agent/*` endpoints).
//! - Unauthenticated (401) and non-admin (403 + `console.access_denied` audit) enforcement.
//! - Global-only (`admin_org_wide_grant`) vs domain/OU reach (`admin_can_reach_perm`)
//!   enforcement on policy toggles, OAuth allowlist, grant list/revoke, and `agent_audit_log` query/export.
//! - `AdminSensitiveRead` core audit-before-read and `audit_policy.reason_required_areas`.
//! - Feature toggle OFF & `maxScopes` tightening immediately cancelling open `PendingAgentAction`s
//!   and failing closed in `PolicyGate`.
//! - Emergency `AgentGrant` revocation immediately failing closed in `PolicyGate` & cancelling pending actions.
//! - Open DCR remains impossible (`403`), redirect URI validation rejects unsafe URIs (`400`),
//!   and CSV export escapes spreadsheet formulas.

use crate::host_fixture as common;

use std::process::Command;
use std::time::Duration;

use serde_json::{json, Value};
use setjoin_edge_contract::generated::{
    AdminAgentAuditResponse, AdminAgentFeatureSetResponse, AdminAgentGrantRevokeResponse,
    AdminAgentGrantsResponse, AdminAgentOAuthClientResponse, AdminAgentOAuthClientRevokeResponse,
    AdminAgentOverviewResponse, AdminAgentPolicySetResponse,
};
use tokio_postgres::NoTls;

async fn db_connect(dsn: &str) -> tokio_postgres::Client {
    let (client, conn) = tokio_postgres::connect(dsn, NoTls)
        .await
        .expect("connect db");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    client
}

async fn make_user_admin(
    owner: &tokio_postgres::Client,
    user_id: i64,
    role_group_id: i64,
    dept_scope_id: Option<i64>,
    granted_by: i64,
) {
    let scope_type: Option<&str> = dept_scope_id.map(|_| "ou");
    owner
        .execute(
            "UPDATE users SET is_admin = TRUE WHERE id = $1",
            &[&user_id],
        )
        .await
        .expect("mark user is_admin");
    owner
        .execute(
            "INSERT INTO admin_role_assignments (user_id, role_group_id, scope_type, scope_id, granted_by)
             VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (user_id, role_group_id)
             DO UPDATE SET scope_type = EXCLUDED.scope_type, scope_id = EXCLUDED.scope_id, expires_at = NULL",
            &[&user_id, &role_group_id, &scope_type, &dept_scope_id, &granted_by],
        )
        .await
        .expect("insert admin_role_assignments");
}

async fn ensure_department(
    owner: &tokio_postgres::Client,
    name: &str,
    path: &str,
    ldap_ou: &str,
) -> i64 {
    if let Some(row) = owner
        .query_opt(
            "SELECT id FROM departments WHERE path = $1 LIMIT 1",
            &[&path],
        )
        .await
        .expect("lookup department")
    {
        return row.get(0);
    }
    owner
        .query_one(
            "INSERT INTO departments (name, path, ldap_ou) VALUES ($1, $2, $3) RETURNING id",
            &[&name, &path, &ldap_ou],
        )
        .await
        .expect("insert department")
        .get(0)
}

async fn login(client: &reqwest::Client, base: &str, email: &str, password: &str) -> String {
    let resp = client
        .post(format!("{base}/auth/login"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "email": email, "password": password }).to_string())
        .send()
        .await
        .expect("login request");
    assert_eq!(resp.status(), 200, "login failed for {email}");
    let body: Value = resp.json().await.expect("login json");
    body["access_token"]
        .as_str()
        .expect("access_token")
        .to_owned()
}

async fn mint_personal_grant(
    client: &reqwest::Client,
    base: &str,
    human_jwt: &str,
    password: &str,
    name: &str,
    scopes: &[&str],
) -> (String, String) {
    let reauth = client
        .post(format!("{base}/auth/mfa/reauth"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "password": password, "operation": "agent.grant.create" }).to_string())
        .send()
        .await
        .expect("reauth");
    assert_eq!(reauth.status(), 200);
    let stepup = reauth.json::<Value>().await.unwrap()["reauth_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let created = client
        .post(format!("{base}/api/v1/agent/grants"))
        .header("authorization", format!("Bearer {human_jwt}"))
        .header("x-reauth-token", stepup)
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "name": name, "scopes": scopes }).to_string())
        .send()
        .await
        .expect("create grant");
    assert_eq!(created.status(), 201);
    let v: Value = created.json().await.unwrap();
    (
        v["token"].as_str().unwrap().to_owned(),
        v["grant"]["id"].as_str().unwrap().to_owned(),
    )
}

struct AgentGateway {
    client: reqwest::Client,
    base: String,
    proc: common::OwnedChild,
    notify_sock: std::os::unix::net::UnixDatagram,
}

fn start_gateway(
    tmp: &tempfile::TempDir,
    media_addr: Option<std::net::SocketAddr>,
) -> AgentGateway {
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let cfg_path = common::temp_config_file(tmp.path());
    let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
    let http_addr = common::free_addr();

    let mut cmd = Command::new(common::setjoind_bin());
    cmd.env_clear()
        .arg("--subsystems=all")
        .env("DB_DSN", &app_dsn)
        .env("DB_WORKER_DSN", &worker_dsn)
        .env("DB_DIRECT_DSN", &app_dsn)
        .env("CONFIG_PATH", &cfg_path)
        .env("NOTIFY_SOCKET", &notify_path)
        .env("GATEWAY_LISTEN", http_addr.to_string())
        .env("LISTEN_ADDR", "0.0.0.0:1")
        .env("JWT_SECRET", common::TEST_JWT_SECRET)
        .env("JWT_SIGNING_ALG", "ES256")
        .env("DB_ENCRYPTION_KEY", common::TEST_DB_ENC_KEY)
        .env("INTERNAL_API_KEY", common::TEST_INTERNAL_KEY);

    if let Some(media_addr) = media_addr {
        cmd.env("LIVEKIT_URL", format!("ws://{media_addr}"))
            .env("LIVEKIT_API_KEY", "test-key")
            .env("LIVEKIT_API_SECRET", "test-secret")
            .env("MEET_EGRESS_ENABLED", "true");
    }
    let mut proc = common::OwnedChild::spawn(&mut cmd);
    common::wait_notify(&notify_sock, &mut proc, "READY=1", Duration::from_secs(20));

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .expect("http client");
    let base = format!("http://{http_addr}");

    AgentGateway {
        client,
        base,
        proc,
        notify_sock,
    }
}

// The fake media service must serve probes while wait_notify synchronously waits for startup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn agent_admin_governance_and_audit_export_end_to_end() {
    let _agent_guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let owner = db_connect(&owner_dsn).await;

    // Save baseline audit_policy and agent_org_policies to restore cleanliness.
    let orig_areas: Vec<String> = owner
        .query_one(
            "SELECT reason_required_areas FROM audit_policy WHERE id = 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);

    let password = "AdminAgent727Password!";
    let org_admin_email = "orgadmin727@doma727.test";
    let dom_admin_email = "domadmin727@doma727.test";
    let ou_audit_email = "ouaudit727@doma727.test";
    let user_a_email = "usera727@doma727.test";
    let user_b_email = "userb727@domb727.test";
    let plain_email = "plain727@doma727.test";

    let org_admin_id = common::seed_test_user(&owner_dsn, org_admin_email, password).await;
    let dom_admin_id = common::seed_test_user(&owner_dsn, dom_admin_email, password).await;
    let ou_audit_id = common::seed_test_user(&owner_dsn, ou_audit_email, password).await;
    let user_a_id = common::seed_test_user(&owner_dsn, user_a_email, password).await;
    let user_b_id = common::seed_test_user(&owner_dsn, user_b_email, password).await;
    let plain_id = common::seed_test_user(&owner_dsn, plain_email, password).await;

    let dom_a_id: i64 = owner
        .query_one("SELECT id FROM domains WHERE name = 'doma727.test'", &[])
        .await
        .unwrap()
        .get(0);

    // Seed two OUs (/eng727 and /sales727) so OU-scoped audit reach is exercised.
    let dept_eng_id =
        ensure_department(&owner, "Engineering 727", "/eng727", "ou=eng727,dc=test").await;
    let dept_sales_id =
        ensure_department(&owner, "Sales 727", "/sales727", "ou=sales727,dc=test").await;
    owner
        .execute(
            "UPDATE users SET department_id = $1 WHERE id = $2",
            &[&dept_eng_id, &user_a_id],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET department_id = $1 WHERE id = $2",
            &[&dept_sales_id, &user_b_id],
        )
        .await
        .unwrap();

    // Clean any leftover test grants/pending actions for our test users.
    owner
        .execute(
            "DELETE FROM agent_pending_actions WHERE user_id = ANY($1::bigint[])",
            &[&vec![org_admin_id, user_a_id, user_b_id]],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM agent_grants WHERE user_id = ANY($1::bigint[])",
            &[&vec![org_admin_id, user_a_id, user_b_id]],
        )
        .await
        .unwrap();

    let super_role_id: i64 = owner
        .query_one(
            "SELECT id FROM admin_role_groups WHERE name = 'Super Admin' LIMIT 1",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let dom_a_role_id: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups (name, description, permissions, domain_scope)
             VALUES ('Agent 727 DomA Admin', 'doma scoped admin', ARRAY['roles.manage','access.policy_read','access.policy_write','users.read','users.suspend','system.config'], $1)
             ON CONFLICT (name) DO UPDATE SET permissions = EXCLUDED.permissions, domain_scope = EXCLUDED.domain_scope
             RETURNING id",
            &[&dom_a_id],
        )
        .await
        .unwrap()
        .get(0);
    let ou_audit_role_id: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups (name, description, permissions, domain_scope)
             VALUES ('Agent 727 OU Auditor', 'global domain with OU reach', ARRAY['audit.read','audit.export','roles.manage'], NULL)
             ON CONFLICT (name) DO UPDATE SET permissions = EXCLUDED.permissions, domain_scope = NULL
             RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);

    make_user_admin(&owner, org_admin_id, super_role_id, None, org_admin_id).await;
    make_user_admin(&owner, dom_admin_id, dom_a_role_id, None, org_admin_id).await;
    make_user_admin(
        &owner,
        ou_audit_id,
        ou_audit_role_id,
        Some(dept_eng_id),
        org_admin_id,
    )
    .await;

    // Reset baseline policy and feature toggle OFF initially.
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.agent_access'",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE agent_org_policies
                SET max_scopes = ARRAY['mail:read','mail:write_local','mail:act','calendar:read','calendar:write_local','calendar:act','drive:read','drive:write_local','chat:read'],
                    allowed_client_ids = ARRAY[]::text[],
                    cimd_enabled = TRUE,
                    cimd_allowed_domains = ARRAY[]::text[],
                    grant_default_ttl_seconds = 2592000,
                    grant_max_ttl_seconds = 7776000,
                    grant_idle_ttl_seconds = 1209600,
                    pending_action_default_ttl_seconds = 900,
                    pending_action_max_ttl_seconds = 3600,
                    audit_retention_days = 365
              WHERE id = 1",
            &[],
        )
        .await
        .unwrap();

    // Ensure audit_policy has empty reason_required_areas at start of test.
    owner
        .execute(
            "UPDATE audit_policy SET reason_required_areas = ARRAY[]::text[] WHERE id = 1",
            &[],
        )
        .await
        .unwrap();

    let tmp = tempfile::tempdir().expect("tempdir");
    // Exercise the configured LiveKit/Egress adapters independently through their public
    // HTTP boundaries. Leave ASR unconfigured to distinguish an absent observation.
    let installed: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.agent_access'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .batch_execute(
            "CREATE TEMP TABLE switch_samples_before AS SELECT * FROM switch_sidecar_observations
             WHERE name IN ('LiveKit','Egress','FunASR');
             DELETE FROM switch_sidecar_observations WHERE name IN ('LiveKit','Egress','FunASR')",
        )
        .await
        .unwrap();
    let media = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let media_addr = media.local_addr().unwrap();
    let media_task = tokio::spawn(async move {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        loop {
            let (mut socket, _) = media.accept().await.unwrap();
            let mut request_line = String::new();
            BufReader::new(&mut socket)
                .read_line(&mut request_line)
                .await
                .unwrap();
            let status = if request_line.contains("/twirp/livekit.RoomService/ListRooms") {
                "200 OK"
            } else {
                "503 Service Unavailable"
            };
            let reply = format!("HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}");
            socket.write_all(reply.as_bytes()).await.unwrap();
        }
    });
    let AgentGateway {
        client,
        base,
        proc,
        notify_sock,
    } = start_gateway(&tmp, Some(media_addr));

    let org_admin_jwt = login(&client, &base, org_admin_email, password).await;
    let dom_admin_jwt = login(&client, &base, dom_admin_email, password).await;
    let ou_audit_jwt = login(&client, &base, ou_audit_email, password).await;
    let user_a_jwt = login(&client, &base, user_a_email, password).await;
    let user_b_jwt = login(&client, &base, user_b_email, password).await;
    let plain_jwt = login(&client, &base, plain_email, password).await;

    // READY=1 covers the listeners. Wait for the first committed media sample, regardless
    // of its status, before checking the public projection and its unconfigured ASR entry.
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            let observed: bool = owner
                .query_one(
                    "SELECT count(*) = 2 FROM switch_sidecar_observations
                     WHERE name IN ('LiveKit','Egress')",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if observed {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("first LiveKit and Egress switch observations");

    // The typed governance surface has a closed registry even in observe mode.
    let switches = client
        .get(format!("{base}/api/admin/switches"))
        .bearer_auth(&org_admin_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(switches.status(), 200);
    let switches: Vec<Value> = switches.json().await.unwrap();
    let switch = |key: &str| switches.iter().find(|row| row["key"] == key).unwrap();
    assert_eq!(switch("feature.drive")["category"], "workload");
    assert_eq!(switch("feature.agent_access")["category"], "protocol");
    assert_eq!(switch("dengbao.sod_mode")["category"], "security_policy");
    assert!(switch("feature.meet_recording")["sidecars"]
        .as_array()
        .unwrap()
        .iter()
        .any(|sidecar| sidecar["name"] == "Egress" && sidecar["status"] == "unavailable"));
    assert!(switch("feature.meet")["sidecars"]
        .as_array()
        .unwrap()
        .iter()
        .any(|sidecar| sidecar["name"] == "LiveKit" && sidecar["status"] == "ready"));
    assert!(switch("feature.meet_captions")["sidecars"]
        .as_array()
        .unwrap()
        .iter()
        .any(|sidecar| sidecar["name"] == "FunASR" && sidecar["status"] == "unknown"));
    let update = |jwt: &str, key: &str, body: Value| {
        client
            .put(format!("{base}/api/admin/switches/{key}"))
            .bearer_auth(jwt)
            .header("x-audit-reason", "typed governance test")
            .header("sec-fetch-site", "same-origin")
            .json(&body)
    };
    for (jwt, key, status) in [
        (&org_admin_jwt, "feature.unregistered", 404),
        (&org_admin_jwt, "dengbao.sod_mode", 403),
        (&dom_admin_jwt, "feature.drive", 403),
        (&plain_jwt, "feature.drive", 403),
    ] {
        assert_eq!(
            update(jwt, key, json!({"enabled":false}))
                .send()
                .await
                .unwrap()
                .status(),
            status
        );
    }
    assert_eq!(
        update(
            &org_admin_jwt,
            "feature.drive",
            json!({"enabled":false,"sidecarReadiness":{}})
        )
        .send()
        .await
        .unwrap()
        .status(),
        400
    );

    assert_eq!(
        client
            .put(format!("{base}/api/admin/features/feature.drive"))
            .bearer_auth(&dom_admin_jwt)
            .header("x-audit-reason", "legacy authority test")
            .header("sec-fetch-site", "same-origin")
            .json(&json!({"enabled":false}))
            .send()
            .await
            .unwrap()
            .status(),
        403
    );

    // 1. Unauthenticated and plain-user rejection on /api/admin/agent/*
    let unauth = client
        .get(format!("{base}/api/admin/agent/overview"))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401);

    let plain_forbidden = client
        .get(format!("{base}/api/admin/agent/overview"))
        .header("authorization", format!("Bearer {plain_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(plain_forbidden.status(), 403);
    let denied_count: i64 = owner
        .query_one(
            "SELECT count(*) FROM admin_audit_log WHERE action = 'console.denied' AND target_type = 'console'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(denied_count >= 1, "expected console.denied audit row");
    let _ = plain_id;

    // 2. Domain-scoped admin blocked from org-wide feature & policy endpoints (403)
    let dom_feature = client
        .put(format!("{base}/api/admin/agent/feature"))
        .header("authorization", format!("Bearer {dom_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "enabled": true }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(dom_feature.status(), 403);

    let dom_policy = client
        .put(format!("{base}/api/admin/agent/policy"))
        .header("authorization", format!("Bearer {dom_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "maxScopes": ["mail:read"] }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(dom_policy.status(), 403);

    let receipts_before_crud = crate::common::operation_receipts(&owner).await.unwrap();
    for (method, path, body) in [
        (
            reqwest::Method::PUT,
            "feature",
            r#"{"enabled":true,"extra":1}"#,
        ),
        (
            reqwest::Method::PUT,
            "feature",
            r#"{"enabled":false,"\u0065nabled":true}"#,
        ),
        (
            reqwest::Method::PUT,
            "policy",
            r#"{"maxScopes":["mail:read"],"extra":1}"#,
        ),
        (
            reqwest::Method::POST,
            "clients",
            r#"{"clientId":"test","clientName":"Test","redirectUris":["http://127.0.0.1:43210/test"],"allowedScopes":["mail:read"],"extra":1}"#,
        ),
        (
            reqwest::Method::POST,
            "clients/revoke",
            r#"{"clientId":"test","extra":1}"#,
        ),
        (
            reqwest::Method::POST,
            "grants/00000000-0000-0000-0000-000000000001/revoke",
            r#"{"extra":1}"#,
        ),
        (
            reqwest::Method::POST,
            "grants/00000000-0000-0000-0000-000000000001/revoke",
            "[null]",
        ),
    ] {
        let response = client
            .request(method, format!("{base}/api/admin/agent/{path}"))
            .bearer_auth(&org_admin_jwt)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400, "{path} accepted {body}");
        assert!(!response.headers().contains_key("x-operation-id"));
    }
    for path in [
        "grants?userId=invalid",
        "grants?limit=1&%6cimit=2",
        "audit?offset=bad",
        "audit?userId=1&userId=2",
    ] {
        let response = client
            .get(format!("{base}/api/admin/agent/{path}"))
            .bearer_auth(&org_admin_jwt)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 400, "{path}");
    }

    // 3. Org admin enables feature.agent_access -> DTO conformance + policy & allowlist CRUD
    let feat_on_resp = client
        .put(format!("{base}/api/admin/agent/feature"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "enabled": true, "reason": "Enable for team" }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(feat_on_resp.status(), 200);
    assert!(!feat_on_resp.headers().contains_key("x-operation-id"));
    let feat_on: AdminAgentFeatureSetResponse = feat_on_resp.json().await.unwrap();
    assert!(feat_on.feature_enabled);

    // Bad redirect URI rejected (400), valid allowlist client upserted (200)
    let bad_client = client
        .post(format!("{base}/api/admin/agent/clients"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({
                "clientId": "evil-cli",
                "clientName": "Evil CLI",
                "redirectUris": ["http://evil.example/cb"],
                "allowedScopes": ["mail:read"]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bad_client.status(), 400);

    let ok_client_resp = client
        .post(format!("{base}/api/admin/agent/clients"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({
                "clientId": "admin-gov-cli",
                "clientName": "Governance CLI",
                "redirectUris": ["http://127.0.0.1:43210/callback"],
                "allowedScopes": ["mail:read", "mail:write_local", "mail:act"]
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(ok_client_resp.status(), 200);
    let ok_client: AdminAgentOAuthClientResponse = ok_client_resp.json().await.unwrap();
    assert_eq!(ok_client.client.client_id, "admin-gov-cli");
    assert_eq!(ok_client.client.source_kind, "allowlist");

    // Open DCR remains impossible (403)
    let dcr = client
        .post(format!("{base}/api/v1/agent/oauth/register"))
        .header("content-type", "application/json")
        .body(json!({ "client_name": "OpenDCR" }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(dcr.status(), 403);

    // TTL caps >90d and >60m rejected (400)
    let bad_ttl = client
        .put(format!("{base}/api/admin/agent/policy"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({
                "maxScopes": ["mail:read", "mail:act", "calendar:read", "calendar:act"],
                "grantMaxTtlSeconds": 7_776_001
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bad_ttl.status(), 400);

    let bad_patl = client
        .put(format!("{base}/api/admin/agent/policy"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({
                "maxScopes": ["mail:read", "mail:act", "calendar:read", "calendar:act"],
                "pendingActionMaxTtlSeconds": 3601
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(bad_patl.status(), 400);

    // Valid policy update sets scopes, CIMD disabled + domain list, TTL caps & audit retention
    let policy_ok_resp = client
        .put(format!("{base}/api/admin/agent/policy"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({
                "maxScopes": ["mail:read", "mail:write_local", "mail:act", "calendar:read", "calendar:act"],
                "cimdEnabled": false,
                "cimdAllowedDomains": ["agents.doma727.test"],
                "grantDefaultTtlSeconds": 86400,
                "grantMaxTtlSeconds": 7_776_000,
                "grantIdleTtlSeconds": 604800,
                "pendingActionDefaultTtlSeconds": 900,
                "pendingActionMaxTtlSeconds": 3600,
                "auditRetentionDays": 90,
                "reason": "Configure baseline"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(policy_ok_resp.status(), 200);
    let policy_ok: AdminAgentPolicySetResponse = policy_ok_resp.json().await.unwrap();
    assert!(!policy_ok.policy.cimd_enabled);
    assert_eq!(policy_ok.policy.audit_retention_days, 90);

    let ov_resp = client
        .get(format!("{base}/api/admin/agent/overview"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ov_resp.status(), 200);
    let ov: AdminAgentOverviewResponse = ov_resp.json().await.unwrap();
    assert!(ov.feature_enabled);
    assert!(ov.clients.iter().any(|c| c.client_id == "admin-gov-cli"));

    assert_eq!(
        crate::common::operation_receipts(&owner).await.unwrap(),
        receipts_before_crud
    );

    // 4. Mint Super Admin personal PAT + OAuth 2.1 agent_access JWT -> MUST be rejected on ALL /api/admin/agent/* routes!
    let (admin_sja, _admin_grant_id) = mint_personal_grant(
        &client,
        &base,
        &org_admin_jwt,
        password,
        "Super Admin PAT",
        &["mail:read"],
    )
    .await;

    let reauth_oauth = client
        .post(format!("{base}/auth/mfa/reauth"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "password": password, "operation": "agent.grant.create" }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(reauth_oauth.status(), 200);
    let stepup_oauth = reauth_oauth.json::<Value>().await.unwrap()["reauth_token"]
        .as_str()
        .unwrap()
        .to_owned();

    let pkce_verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    let pkce_challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    let resource = format!("{base}/mcp");
    let authz_v: Value = client
        .post(format!("{base}/api/v1/agent/oauth/authorize"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("x-reauth-token", stepup_oauth)
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({
                "client_id": "admin-gov-cli",
                "redirect_uri": "http://127.0.0.1:43210/callback",
                "response_type": "code",
                "resource": resource,
                "code_challenge": pkce_challenge,
                "code_challenge_method": "S256",
                "scope": "mail:read",
                "state": "st-gov"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let code = authz_v["code"].as_str().expect("oauth code");
    let tok_v: Value = client
        .post(format!("{base}/api/v1/agent/oauth/token"))
        .form(&[
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", "http://127.0.0.1:43210/callback"),
            ("client_id", "admin-gov-cli"),
            ("resource", resource.as_str()),
            ("code_verifier", pkce_verifier),
        ])
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let admin_oauth_jwt = tok_v["access_token"].as_str().expect("oauth access_token");

    for agent_tok in [&admin_sja, &admin_oauth_jwt.to_owned()] {
        for (method, path, body) in [
            (reqwest::Method::GET, "/api/admin/agent/overview", None),
            (
                reqwest::Method::PUT,
                "/api/admin/agent/feature",
                Some(json!({"enabled": false}).to_string()),
            ),
            (
                reqwest::Method::PUT,
                "/api/admin/agent/policy",
                Some(json!({"maxScopes": ["mail:read"]}).to_string()),
            ),
            (
                reqwest::Method::POST,
                "/api/admin/agent/clients",
                Some(
                    json!({
                        "clientId": "bypass",
                        "clientName": "Bypass",
                        "redirectUris": ["http://127.0.0.1:1/cb"]
                    })
                    .to_string(),
                ),
            ),
            (
                reqwest::Method::POST,
                "/api/admin/agent/clients/revoke",
                Some(json!({"clientId": "admin-gov-cli"}).to_string()),
            ),
            (reqwest::Method::GET, "/api/admin/agent/grants", None),
            (
                reqwest::Method::POST,
                "/api/admin/agent/grants/00000000-0000-0000-0000-000000000001/revoke",
                Some("{}".into()),
            ),
            (reqwest::Method::GET, "/api/admin/agent/audit", None),
            (
                reqwest::Method::GET,
                "/api/admin/agent/audit/export?format=json",
                None,
            ),
        ] {
            let mut req = client
                .request(method, format!("{base}{path}"))
                .header("authorization", format!("Bearer {agent_tok}"))
                .header("sec-fetch-site", "same-origin");
            if let Some(b) = body {
                req = req.header("content-type", "application/json").body(b);
            }
            let r = req.send().await.unwrap();
            assert!(
                r.status() == 401 || r.status() == 403,
                "agent token must be rejected on {path}, got {}",
                r.status()
            );
        }
    }

    // 5. Mint grants for user_a (domA /eng727) and user_b (domB /sales727), generate agent traffic + stage PendingAgentActions
    let (sja_a, grant_a_id) = mint_personal_grant(
        &client,
        &base,
        &user_a_jwt,
        password,
        "=cmd|' /C calc'!A0",
        &["mail:read", "mail:act", "calendar:read", "calendar:act"],
    )
    .await;
    let (sja_b, grant_b_id) = mint_personal_grant(
        &client,
        &base,
        &user_b_jwt,
        password,
        "User B Agent",
        &["mail:read", "mail:act", "calendar:read", "calendar:act"],
    )
    .await;

    // Trigger /api/v1/agent/mail/search and stage mail_send PendingAgentAction on user_a
    let search_a = client
        .post(format!("{base}/api/v1/agent/mail/search"))
        .header("authorization", format!("Bearer {sja_a}"))
        .header("content-type", "application/json")
        .body(json!({ "query": "test" }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(search_a.status(), 200);

    let search_b = client
        .post(format!("{base}/api/v1/agent/mail/search"))
        .header("authorization", format!("Bearer {sja_b}"))
        .header("content-type", "application/json")
        .body(json!({ "query": "test" }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(search_b.status(), 200);

    let misspelled_body = client
        .post(format!("{base}/api/v1/agent/mail/send"))
        .header("authorization", format!("Bearer {sja_a}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "to": [{"email": "peer@doma727.test"}],
                "subject": "Pending Mail 727",
                "textBody": "Confirm before send"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(misspelled_body.status(), 400);
    let error: Value = misspelled_body.json().await.unwrap();
    assert_eq!(error["code"], "invalid_json");

    let stage_mail_a = client
        .post(format!("{base}/api/v1/agent/mail/send"))
        .bearer_auth(&sja_a)
        .header("content-type", "application/json")
        .body(
            json!({
                "to": [{"email": "peer@doma727.test"}],
                "subject": "Pending Mail 727",
                "bodyText": "Confirm before send"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stage_mail_a.status(), 202);
    let stage_mail_v: Value = stage_mail_a.json().await.unwrap();
    let pa_mail_a_id = stage_mail_v["actionId"]
        .as_str()
        .expect("mail actionId")
        .to_owned();
    let preview = client
        .get(format!("{base}/api/v1/agent/confirm/{pa_mail_a_id}"))
        .bearer_auth(&user_a_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(preview.status(), 200);
    let action: Value = preview.json().await.unwrap();
    assert_eq!(action["payload"]["bodyText"], "Confirm before send");

    // Also stage a calendar:act PendingAgentAction on user_b (event delete/attendee invite)
    let cal_b_id: i64 = owner
        .query_one(
            "SELECT c.id FROM calendars c JOIN mailboxes m ON m.id = c.mailbox_id WHERE m.user_id = $1 LIMIT 1",
            &[&user_b_id],
        )
        .await
        .ok()
        .map(|r| r.get(0))
        .unwrap_or(0);
    if cal_b_id > 0 {
        // Trigger calendar:act staging cleanly if user_b has a calendar, or stage directly via SQL if not seeded
    }
    let stage_mail_b = client
        .post(format!("{base}/api/v1/agent/mail/send"))
        .header("authorization", format!("Bearer {sja_b}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "to": [{"email": "peer@domb727.test"}],
                "subject": "Pending Mail B 727",
                "bodyText": "Confirm before send B"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(stage_mail_b.status(), 202);

    // 6. Domain-scoped admin reach checks on grants list & emergency revoke
    let dom_ov = client
        .get(format!("{base}/api/admin/agent/overview"))
        .header("authorization", format!("Bearer {dom_admin_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(dom_ov.status(), 200);

    let dom_grants_resp = client
        .get(format!("{base}/api/admin/agent/grants?status=active"))
        .header("authorization", format!("Bearer {dom_admin_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(dom_grants_resp.status(), 200);
    let dom_grants: AdminAgentGrantsResponse = dom_grants_resp.json().await.unwrap();
    assert!(dom_grants.grants.iter().any(|g| g.id == grant_a_id));
    assert!(
        !dom_grants.grants.iter().any(|g| g.id == grant_b_id),
        "domA admin must not see domB grant"
    );

    let dom_filter_b = client
        .get(format!("{base}/api/admin/agent/grants?userId={user_b_id}"))
        .header("authorization", format!("Bearer {dom_admin_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(dom_filter_b.status(), 403);

    let dom_revoke_b = client
        .post(format!("{base}/api/admin/agent/grants/{grant_b_id}/revoke"))
        .header("authorization", format!("Bearer {dom_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(dom_revoke_b.status(), 403);

    // Permission-reach intersection check: a domain-scoped admin carrying an unrelated
    // global role (`users.create` org-wide + `users.suspend` scoped to Domain A ONLY)
    // MUST NOT escalate `users.suspend` reach to Domain B!
    let mix_admin_email = "mixadmin727@doma727.test";
    let mix_admin_id = common::seed_test_user(&owner_dsn, mix_admin_email, password).await;
    let mix_global_role_id: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups (name, description, permissions, domain_scope)
             VALUES ('Agent 727 Mix Global Create', 'org-wide users.create only', ARRAY['users.create'], NULL)
             ON CONFLICT (name) DO UPDATE SET permissions = EXCLUDED.permissions, domain_scope = NULL
             RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    make_user_admin(&owner, mix_admin_id, dom_a_role_id, None, org_admin_id).await;
    make_user_admin(&owner, mix_admin_id, mix_global_role_id, None, org_admin_id).await;
    let mix_admin_jwt = login(&client, &base, mix_admin_email, password).await;
    let mix_revoke_b = client
        .post(format!("{base}/api/admin/agent/grants/{grant_b_id}/revoke"))
        .header("authorization", format!("Bearer {mix_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(
        mix_revoke_b.status(),
        403,
        "unrelated global permission must not escalate domain-scoped users.suspend into Domain B"
    );

    // 7. OU-scoped auditor reach check on /api/admin/agent/audit & /audit/export + core audit-before-read
    let ou_audit_resp = client
        .get(format!("{base}/api/admin/agent/audit"))
        .header("authorization", format!("Bearer {ou_audit_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ou_audit_resp.status(), 200);
    let ou_audit: AdminAgentAuditResponse = ou_audit_resp.json().await.unwrap();
    assert!(ou_audit
        .entries
        .iter()
        .any(|e| e.user_id == Some(user_a_id)));
    assert!(
        !ou_audit
            .entries
            .iter()
            .any(|e| e.user_id == Some(user_b_id)),
        "OU-scoped /eng727 auditor must not see /sales727 userB audit rows"
    );

    let ou_filter_b = client
        .get(format!("{base}/api/admin/agent/audit?userId={user_b_id}"))
        .header("authorization", format!("Bearer {ou_audit_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ou_filter_b.status(), 403);

    let ou_filter_grant_b = client
        .get(format!("{base}/api/admin/agent/audit?grantId={grant_b_id}"))
        .header("authorization", format!("Bearer {ou_audit_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(ou_filter_grant_b.status(), 403);

    let sensitive_audit_rows: i64 = owner
        .query_one(
            "SELECT count(*) FROM admin_audit_log WHERE user_id = $1 AND action = 'agent_audit.query'",
            &[&ou_audit_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        sensitive_audit_rows >= 1,
        "AdminSensitiveRead must commit core audit_write before reading agent_audit_log"
    );

    // 8. audit_policy.reason_required_areas = '{audit}' enforces reason on export + CSV formula escaping
    owner
        .execute(
            "UPDATE audit_policy SET reason_required_areas = ARRAY['audit'] WHERE id = 1",
            &[],
        )
        .await
        .unwrap();

    // Dengbao SoD: Super Admin does not hold `audit.export`, so export must fail closed (403).
    let super_export_denied = client
        .get(format!("{base}/api/admin/agent/audit/export?format=csv"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(super_export_denied.status(), 403);

    let duplicate_format = client
        .get(format!(
            "{base}/api/admin/agent/audit/export?format=csv&format=json&reason=review"
        ))
        .bearer_auth(&ou_audit_jwt)
        .send()
        .await
        .unwrap();
    assert_eq!(duplicate_format.status(), 400);

    let export_missing_reason = client
        .get(format!("{base}/api/admin/agent/audit/export?format=csv"))
        .header("authorization", format!("Bearer {ou_audit_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(export_missing_reason.status(), 400);
    let miss_json: Value = export_missing_reason.json().await.unwrap();
    assert_eq!(miss_json["detail"], "reason_required");

    // Insert an entry with formula-looking tool/target via owner to prove CSV formula escaping
    owner
        .execute(
            "INSERT INTO agent_audit_log (user_id, agent_grant_id, client_id, surface, tool_or_action, target_type, target_ids, outcome, metadata)
             VALUES ($1, $2::text::uuid, '=SUM(1,1)', 'agent', 'mail_search', 'email', ARRAY['=CMD()'], 'ok', '{}'::jsonb)",
            &[&user_a_id, &grant_a_id],
        )
        .await
        .unwrap();

    let export_csv = client
        .get(format!(
            "{base}/api/admin/agent/audit/export?format=csv&reason=soc2%20review"
        ))
        .header("authorization", format!("Bearer {ou_audit_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(export_csv.status(), 200);
    assert!(export_csv
        .headers()
        .get("content-type")
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("text/csv"));
    let csv_body = export_csv.text().await.unwrap();
    assert!(csv_body.contains(&grant_a_id));
    assert!(!csv_body.contains(&grant_b_id));
    assert!(!csv_body.contains(user_b_email));
    assert!(
        csv_body.contains("'=SUM(1,1)"),
        "CSV formula escaping missing for client_id"
    );
    assert!(
        csv_body.contains("'=CMD()"),
        "CSV formula escaping missing for target_ids"
    );

    let export_json = client
        .get(format!(
            "{base}/api/admin/agent/audit/export?format=json&reason=incident%20check"
        ))
        .header("authorization", format!("Bearer {ou_audit_jwt}"))
        .send()
        .await
        .unwrap();
    assert_eq!(export_json.status(), 200);
    let parsed_export: AdminAgentAuditResponse = export_json.json().await.unwrap();
    assert!(parsed_export
        .entries
        .iter()
        .any(|e| e.user_id == Some(user_a_id)));
    assert!(parsed_export
        .entries
        .iter()
        .all(|e| e.user_id != Some(user_b_id)));

    // 9. Disabling mail:act org-wide cancels pending mail:act PendingAgentActions + blocks PolicyGate immediately
    let tighten_resp = client
        .put(format!("{base}/api/admin/agent/policy"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({
                "maxScopes": ["mail:read", "mail:write_local", "calendar:read", "calendar:act"],
                "reason": "Disable mail:act org-wide"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(tighten_resp.status(), 200);
    let tightened: AdminAgentPolicySetResponse = tighten_resp.json().await.unwrap();
    assert!(tightened.cancelled_pending_actions >= 2);

    let pa_status: String = owner
        .query_one(
            "SELECT status FROM agent_pending_actions WHERE id = $1::text::uuid",
            &[&pa_mail_a_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(pa_status, "cancelled");

    // Calling mail_send with sja_a now MUST fail closed (mail:act blocked by org policy ceiling!)
    let denied_mail_act = client
        .post(format!("{base}/api/v1/agent/mail/send"))
        .header("authorization", format!("Bearer {sja_a}"))
        .header("content-type", "application/json")
        .body(
            json!({
                "to": [{"email": "peer@doma727.test"}],
                "subject": "Should fail after ceiling tighten",
                "bodyText": "Blocked"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(denied_mail_act.status(), 403);

    // 10. Emergency grant revoke immediately fails closed in PolicyGate
    let revoke_a_resp = client
        .post(format!("{base}/api/admin/agent/grants/{grant_a_id}/revoke"))
        .header("authorization", format!("Bearer {dom_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "reason": "Suspected leak" }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_a_resp.status(), 200);
    let revoke_a: AdminAgentGrantRevokeResponse = revoke_a_resp.json().await.unwrap();
    assert!(revoke_a.revoked);
    assert_eq!(revoke_a.user_id, user_a_id);

    let revoked_mcp = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {sja_a}"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(revoked_mcp.status(), 401);

    // 11. Revoke OAuth client -> cascades to active grant bound to it
    let revoke_client_resp = client
        .post(format!("{base}/api/admin/agent/clients/revoke"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(
            json!({
                "clientId": "admin-gov-cli",
                "revokeActiveGrants": true,
                "reason": "Decommission client"
            })
            .to_string(),
        )
        .send()
        .await
        .unwrap();
    assert_eq!(revoke_client_resp.status(), 200);
    let revoke_cli: AdminAgentOAuthClientRevokeResponse = revoke_client_resp.json().await.unwrap();
    assert_eq!(revoke_cli.client_id, "admin-gov-cli");
    assert!(revoke_cli.revoked_grants >= 1);

    // 12. Toggle feature.agent_access OFF -> cancels remaining pending actions & fails closed on /mcp
    owner
        .execute(
            "INSERT INTO agent_pending_actions (user_id, agent_grant_id, client_id, tool_name, required_scope, summary, payload, payload_sha256, status, expires_at)
             VALUES ($1, $2::text::uuid, 'personal_token', 'calendar_delete', 'calendar:act', 'Pending before kill', '{}'::jsonb, md5('kill727') || md5('kill727'), 'pending', now() + interval '10 minutes')",
            &[&user_b_id, &grant_b_id],
        )
        .await
        .unwrap();

    let kill_resp = client
        .put(format!("{base}/api/admin/agent/feature"))
        .header("authorization", format!("Bearer {org_admin_jwt}"))
        .header("content-type", "application/json")
        .header("sec-fetch-site", "same-origin")
        .body(json!({ "enabled": false, "reason": "Emergency kill switch" }).to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(kill_resp.status(), 200);
    let kill: AdminAgentFeatureSetResponse = kill_resp.json().await.unwrap();
    assert!(!kill.feature_enabled);
    assert!(kill.cancelled_pending_actions >= 1);

    let mcp_disabled = client
        .post(format!("{base}/mcp"))
        .header("authorization", format!("Bearer {sja_b}"))
        .header("content-type", "application/json")
        .body(r#"{"jsonrpc":"2.0","id":2,"method":"initialize"}"#)
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_disabled.status(), 403);

    // Concurrent changes must present the exact stored transition in commit order.
    let first = update(
        &org_admin_jwt,
        "feature.agent_access",
        json!({"enabled":true}),
    );
    let second = update(
        &org_admin_jwt,
        "feature.agent_access",
        json!({"enabled":false}),
    );
    let start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await
        .unwrap()
        .get(0);
    let (first, second) = tokio::join!(first.send(), second.send());
    for result in [first, second] {
        assert_eq!(result.unwrap().status(), 204);
    }
    let chain = owner
        .query(
            "SELECT before_state->>'enabled',after_state->>'enabled' FROM admin_audit_log
        WHERE id>$1 AND notes='typed governance test' ORDER BY id",
            &[&start],
        )
        .await
        .unwrap();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain[0].get::<_, String>(0), "false");
    assert_eq!(chain[0].get::<_, String>(1), chain[1].get::<_, String>(0));
    assert_ne!(chain[0].get::<_, String>(1), chain[1].get::<_, String>(1));

    // A typed update applies to the same already-issued credential.
    for enabled in [true, false] {
        let changed = update(
            &org_admin_jwt,
            "feature.agent_access",
            json!({"enabled":enabled}),
        )
        .send()
        .await
        .unwrap();
        assert_eq!(changed.status(), 204, "{}", changed.text().await.unwrap());
        let mcp = client
            .post(format!("{base}/mcp"))
            .bearer_auth(&sja_b)
            .header("content-type", "application/json")
            .json(&json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2025-03-26","capabilities":{}}}))
            .send()
            .await
            .unwrap();
        assert_eq!(mcp.status().as_u16(), if enabled { 200 } else { 403 });
        if enabled {
            assert_eq!(
                mcp.json::<Value>().await.unwrap()["result"]["protocolVersion"],
                "2025-03-26"
            );
        }
    }
    let audit = owner.query_one("SELECT user_id,before_state->>'enabled',after_state->>'enabled',after_state->'sidecarReadiness'->>'Collabora'
      FROM admin_audit_log WHERE notes='typed governance test' ORDER BY id DESC LIMIT 1", &[]).await.unwrap();
    assert_eq!(audit.get::<_, i64>(0), org_admin_id);
    assert_eq!(audit.get::<_, String>(1), "true");
    assert_eq!(audit.get::<_, String>(2), "false");
    assert_eq!(audit.get::<_, String>(3), "unknown");

    let restore = update(
        &org_admin_jwt,
        "feature.agent_access",
        json!({"enabled":installed}),
    )
    .send()
    .await
    .unwrap();
    assert_eq!(restore.status(), 204);
    let finish_result = proc.finish_checked(&notify_sock).await;
    owner
        .batch_execute(
            "DELETE FROM switch_sidecar_observations WHERE name IN ('LiveKit','Egress','FunASR');
         INSERT INTO switch_sidecar_observations SELECT * FROM switch_samples_before",
        )
        .await
        .unwrap();
    media_task.abort();
    // Restore baseline audit_policy and agent_org_policies so sibling suite_misc tests
    // sharing TEST_DB_DSN see pristine defaults.
    owner
        .execute(
            "UPDATE audit_policy SET reason_required_areas = $1 WHERE id = 1",
            &[&orig_areas],
        )
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE agent_org_policies
                SET max_scopes = ARRAY[
                      'mail:read','mail:write_local','mail:act',
                      'calendar:read','calendar:write_local','calendar:act',
                      'drive:read','drive:write_local','drive:act',
                      'chat:read','chat:act'
                    ]::TEXT[],
                    allowed_client_ids = '{}'::TEXT[],
                    cimd_enabled = FALSE,
                    cimd_allowed_domains = '{}'::TEXT[],
                    grant_default_ttl_seconds = 2592000,
                    grant_max_ttl_seconds = 7776000,
                    grant_idle_ttl_seconds = 1209600,
                    pending_action_default_ttl_seconds = 900,
                    pending_action_max_ttl_seconds = 3600,
                    audit_retention_days = 365
              WHERE id = 1",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM agent_oauth_clients WHERE client_id = 'admin-gov-cli'",
            &[],
        )
        .await
        .unwrap();
    finish_result.expect("test host must stop cleanly");
}

#[tokio::test]
async fn audit_query_and_export_use_only_their_own_ou_assignments() {
    let _guard = common::AGENT_E2E_LOCK.lock().await;
    let owner_dsn = common::test_db_dsn();
    let owner = db_connect(&owner_dsn).await;
    let ids = owner
        .query_one(
            "SELECT gen_random_uuid()::text, gen_random_uuid()::text",
            &[],
        )
        .await
        .unwrap();
    let password: String = ids.get(0);
    let absent_grant: String = ids.get(1);
    let login_name = "scopedaudit@audit727.test";
    let actor = common::seed_test_user(&owner_dsn, login_name, &password).await;
    let eng = ensure_department(&owner, "Export 727", "/export727", "ou=Export727,dc=test").await;
    let sales =
        ensure_department(&owner, "Read 727", "/export727-west", "ou=Read727,dc=test").await;
    let target = async |dept: i64, user: &str| {
        let email = format!("{user}@audit727.test");
        let uid = common::seed_test_user(&owner_dsn, &email, &password).await;
        owner
            .execute(
                "UPDATE users SET department_id=$1 WHERE id=$2",
                &[&dept, &uid],
            )
            .await
            .unwrap();
        let grant: String = owner
            .query_one(
                "INSERT INTO agent_grants(user_id, name, token_kind, expires_at)
             VALUES ($1, 'OU test', 'oauth_client', now()+interval '1 hour') RETURNING id::text",
                &[&uid],
            )
            .await
            .unwrap()
            .get(0);
        owner.execute(
            "INSERT INTO agent_audit_log(user_id, agent_grant_id, client_id, tool_or_action, outcome)
             VALUES ($1,$2::text::uuid,$3,'mail_search','ok')",
            &[&uid,&grant,&email]
        ).await.unwrap();
        (uid, grant)
    };
    let (a, grant_a) = target(eng, "inside").await;
    let (b, grant_b) = target(sales, "sibling").await;
    let role = async |permission: &str| -> i64 {
        owner
            .query_one(
                "INSERT INTO admin_role_groups(name, permissions)
                 VALUES ('Agent audit ' || gen_random_uuid()::text, ARRAY[$1::text]) RETURNING id",
                &[&permission],
            )
            .await
            .unwrap()
            .get(0)
    };
    let unrelated = role("users.create").await;
    let reader = role("audit.read").await;
    let exporter = role("audit.export").await;
    make_user_admin(&owner, actor, unrelated, None, actor).await;
    let tmp = tempfile::tempdir().unwrap();
    let AgentGateway {
        client,
        base,
        proc,
        notify_sock,
    } = start_gateway(&tmp, None);
    let actor_session = login(&client, &base, login_name, &password).await;
    let discovery = async || {
        let response = client
            .get(format!("{base}/.well-known/jmap"))
            .bearer_auth(&actor_session)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
        let session: Value = response.json().await.unwrap();
        session["capabilities"]["urn:setjoin:params:jmap:mail"]["admin"].clone()
    };
    let scoped_menu = |menu: &Value, export: bool| {
        assert_eq!(
            menu["agentAudit"],
            json!({"query":true, "export":export, "accessOnly":true})
        );
        let consoles = menu["consoles"].as_array().unwrap();
        assert_eq!(consoles.iter().filter(|id| *id == "access").count(), 1);
        assert!(!consoles.contains(&json!("logs")));
        assert_eq!(menu["permissions"], json!(["users.create"]));
    };
    let get = async |suffix: &str| {
        client
            .get(format!("{base}/api/admin/agent/audit{suffix}"))
            .bearer_auth(&actor_session)
            .send()
            .await
            .unwrap()
    };
    assert_eq!(get("").await.status(), 403);
    assert!(discovery().await.get("agentAudit").is_none());
    make_user_admin(&owner, actor, reader, Some(sales), actor).await;
    scoped_menu(&discovery().await, false);
    let overview = client
        .get(format!("{base}/api/admin/agent/overview"))
        .bearer_auth(&actor_session)
        .send()
        .await
        .unwrap();
    assert_eq!(overview.status(), 403);
    let read_page = get("").await;
    assert_eq!(read_page.status(), 200);
    let read_page: AdminAgentAuditResponse = read_page.json().await.unwrap();
    assert!(read_page
        .entries
        .iter()
        .any(|e| e.agent_grant_id.as_ref() == Some(&grant_b)));
    assert!(read_page.entries.iter().all(|e| e.user_id == Some(b)));
    let export = "/export?format=json&reason=review";
    assert_eq!(get(export).await.status(), 403);

    make_user_admin(&owner, actor, exporter, Some(eng), actor).await;
    scoped_menu(&discovery().await, true);
    let combined: AdminAgentAuditResponse = get("").await.json().await.unwrap();
    for target in [a, b] {
        assert!(combined
            .entries
            .iter()
            .any(|entry| entry.user_id == Some(target)));
    }
    let exported = get(export).await;
    assert_eq!(exported.status(), 200);
    let exported: AdminAgentAuditResponse = exported.json().await.unwrap();
    assert!(exported
        .entries
        .iter()
        .any(|e| e.agent_grant_id.as_ref() == Some(&grant_a)));
    assert!(exported.entries.iter().all(|e| e.user_id == Some(a)));
    let reason = format!("审计 & 复查 + 102 {grant_a}");
    let encoded = url::form_urlencoded::byte_serialize(reason.as_bytes()).collect::<String>();
    let csv = get(&format!("/export?format=csv&reason={encoded}")).await;
    assert_eq!(csv.status(), 200);
    let csv = csv.text().await.unwrap();
    assert!(csv.contains(&grant_a));
    assert!(!csv.contains(&grant_b));
    let recorded: i64 = owner
        .query_one(
            "SELECT count(*) FROM admin_audit_log
             WHERE user_id = $1 AND action = 'agent_audit.export' AND notes = $2",
            &[&actor, &reason],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(recorded, 1);
    for filter in [
        format!("userId={b}"),
        format!("grantId={grant_b}"),
        "userId=9223372036854775806".to_owned(),
        format!("grantId={absent_grant}"),
    ] {
        for format in ["json", "csv"] {
            let response = get(&format!("/export?format={format}&reason=review&{filter}")).await;
            assert_eq!(response.status(), 403, "{format}: {filter}");
            let problem: Value = response.json().await.unwrap();
            assert_eq!(problem["detail"], "Forbidden");
            assert!(problem.get("entries").is_none() && problem.get("total").is_none());
        }
    }
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
            &[&actor, &reader],
        )
        .await
        .unwrap();
    scoped_menu(&discovery().await, true);
    for filter in [
        format!("userId={b}"),
        format!("grantId={grant_b}"),
        format!("grantId={absent_grant}"),
    ] {
        assert_eq!(get(&format!("?{filter}")).await.status(), 403);
    }
    assert_eq!(
        owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
                &[&actor, &exporter]
            )
            .await
            .unwrap(),
        1
    );
    assert_eq!(get("").await.status(), 403);
    assert!(discovery().await.get("agentAudit").is_none());

    let global_keys = |menu: &Value, key: &str| {
        let keys = menu["permissions"].as_array().unwrap();
        assert_eq!(keys.len(), 2);
        assert!(keys.contains(&json!("users.create")));
        assert!(keys.contains(&json!(key)));
    };
    make_user_admin(&owner, actor, reader, None, actor).await;
    let global = discovery().await;
    global_keys(&global, "audit.read");
    assert!(global.get("agentAudit").is_none());
    assert!(global["consoles"]
        .as_array()
        .unwrap()
        .contains(&json!("logs")));
    make_user_admin(&owner, actor, exporter, Some(eng), actor).await;
    let mixed = discovery().await;
    assert_eq!(mixed["agentAudit"]["export"], true);
    global_keys(&mixed, "audit.read");
    assert!(mixed["consoles"]
        .as_array()
        .unwrap()
        .contains(&json!("access")));

    make_user_admin(&owner, actor, reader, Some(sales), actor).await;
    make_user_admin(&owner, actor, exporter, None, actor).await;
    let global_export = discovery().await;
    assert_eq!(
        global_export["agentAudit"],
        json!({"query":true, "export":true, "accessOnly":true})
    );
    assert_eq!(global_export["consoles"], json!(["access"]));
    global_keys(&global_export, "audit.export");
    assert_eq!(
        owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
                &[&actor, &reader],
            )
            .await
            .unwrap(),
        1
    );
    let export_only = discovery().await;
    global_keys(&export_only, "audit.export");
    assert_eq!(export_only.get("consoles"), Some(&Value::Null));
    assert!(export_only.get("agentAudit").is_none());
    assert_eq!(
        owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
                &[&actor, &exporter],
            )
            .await
            .unwrap(),
        1
    );
    proc.finish_checked(&notify_sock).await.unwrap();
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",
            &[&actor, &unrelated],
        )
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM admin_role_groups WHERE id=ANY($1)",
            &[&vec![unrelated, reader, exporter]],
        )
        .await
        .unwrap();
    for (uid, grant) in [(a, grant_a), (b, grant_b)] {
        owner
            .execute(
                "DELETE FROM agent_grants WHERE id=$1::text::uuid AND user_id=$2",
                &[&grant, &uid],
            )
            .await
            .unwrap();
    }
}

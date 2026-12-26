//! Exact scoped bearer download, observed through the real front door.
use crate::{
    common,
    f16_download::{self, Fault, Read, ReadWindow, Representation, Source, ID, SAMPLE},
    f16_http::Server,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::attachment::{AttachmentCommands, AttachmentRoute};
use setjoind::RouteTable;
use sha2::{Digest, Sha256};
use std::sync::Arc;

#[tokio::test]
async fn scoped_attachment_download_rechecks_live_binding() -> Result<(), common::BoxError> {
    run_case("success").await
}

async fn run_case(case: &str) -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("attachment-transfer") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "blobs1-attachment").await?;
    let hash = format!("{:x}", Sha256::digest(SAMPLE));
    let foreign = fixture::account(&owner, "blobs1-attachment-foreign").await?;
    let caller = if matches!(case, "foreign" | "condition-foreign") || case.starts_with("delegate-")
    {
        &foreign
    } else {
        &account
    };
    let gated = case.starts_with("gate-");
    let gate_config = owner
        .query(
            "SELECT key,value::text FROM system_config WHERE key=ANY($1)",
            &[&vec!["ca_break_glass_user_ids", "ca_fail_mode"]],
        )
        .await?;
    let flags = owner
        .query(
            "SELECT key,enabled FROM feature_toggles WHERE key=ANY($1)",
            &[&vec![
                "feature.conditional_access",
                "feature.device_trust_enforcement",
                "feature.device_lockdown",
                "feature.token_binding",
            ]],
        )
        .await?;
    let result = async {
        let _policy: i64 = owner
            .query_one(
                "INSERT INTO offline_policies(name,scope_type,scope_id,enabled,\
                 require_approval,automatic_network_max,attachment_prefetch_max) \
                 VALUES('attachment fixture','user',$1,true,false,'unmetered','unmetered') \
                 RETURNING id",
                &[&caller.user],
            )
            .await?
            .get(0);
        let device: i64 = owner
            .query_one(
                "INSERT INTO user_devices(user_id,device_name,platform,fingerprint_hash,\
                 offline_opt_in,offline_approval,attachment_prefetch_pref) VALUES($1,\
                 'blobs1-device','desktop',sha256('blobs1-fingerprint'::bytea),true,\
                 'approved','unmetered') RETURNING id",
                &[&caller.user],
            )
            .await?
            .get(0);
        f16_download::attach(&owner, &account, &hash, SAMPLE.len(), "x.txt").await?;
        if gated {
            let enabled = match case {
                "gate-revoked-device" | "gate-allow-previous" => {
                    vec!["feature.device_trust_enforcement"]
                }
                "gate-lockdown" => vec!["feature.conditional_access", "feature.device_lockdown"],
                "gate-ca-block" | "gate-revoked-session" | "gate-revoked-family" => {
                    vec!["feature.conditional_access"]
                }
                _ => unreachable!(),
            };
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=(key=ANY($1)) WHERE key IN \
                 ('feature.conditional_access','feature.device_trust_enforcement',\
                 'feature.device_lockdown','feature.token_binding')",
                    &[&enabled],
                )
                .await?;
            if case == "gate-revoked-device" {
                owner
                    .execute(
                        "INSERT INTO user_devices(user_id,device_name,platform,fingerprint_hash,\
                 offline_approval) VALUES($1,'Revoked sibling','desktop',\
                 sha256('blobs1-fingerprint'::bytea),'revoked')",
                        &[&foreign.user],
                    )
                    .await?;
            }
            owner
                .execute(
                    "INSERT INTO system_config(key,value) VALUES('ca_break_glass_user_ids',\
                 $1::text::jsonb),('ca_fail_mode','\"closed\"'::jsonb) ON CONFLICT(key) DO \
                 UPDATE SET value=EXCLUDED.value",
                    &[&json!([foreign.user]).to_string()],
                )
                .await?;
            if case == "gate-ca-block" {
                owner
                    .execute(
                        "INSERT INTO conditional_access_policies(name,priority,enabled,state,\
                 scope_type,scope_target,conditions,actions) \
                 VALUES('authzgates-attachment-block',1,true,'on','user',$1,'{}',\
                 '{\"grants\":[{\"type\":\"block\"}],\"reason\":\"attachment blocked\"}')",
                        &[&caller.user.to_string()],
                    )
                    .await?;
            }
            if matches!(case, "gate-revoked-session" | "gate-revoked-family") {
                owner
                    .execute(
                        "INSERT INTO session_revocations(user_id,scope,jti,family_id,reason,\
                 expires_at) VALUES($1,$2,'blobs1-derived','blobs1-family','authzgates-test',\
                 now()+interval '1 hour')",
                        &[
                            &caller.user,
                            &if case == "gate-revoked-family" {
                                "family"
                            } else {
                                "jti"
                            },
                        ],
                    )
                    .await?;
            }
        }
        let policy_json: String = owner
            .query_one(
                "SELECT offline_effective_policy_snapshot($1,$2)::text",
                &[&caller.mailbox, &device],
            )
            .await?
            .get(0);
        // The policy generation binds the exact PostgreSQL JSONB text, including whitespace.
        let generation = format!("{:x}", Sha256::digest(policy_json.as_bytes()));
        let now = jiff::Timestamp::now().as_second();
        let target = if case == "owner-other-account" {
            foreign.mailbox
        } else if case.starts_with("delegate-") && case != "delegate-wrong-account" {
            account.mailbox
        } else {
            caller.mailbox
        };
        let claims = json!({
            "uid": caller.user,
            "email": "x@test",
            "typ": "access",
            "scp": "mail-attachment",
            "jti": "blobs1-derived",
            "fam": "blobs1-family",
            "iss": "mailserver",
            "aud": ["mailserver-gateway"],
            "iat": now-10,
            "exp": now+300,
            "device": {
                "id": "blobs1-fingerprint",
                "platform": "desktop",
                "trust_tier": "trusted",
                "compliance_status": "ok",
                "wipe_requested": false
            },
            "attachment": {
                "sha256": hash,
                "account_id": target,
                "mailbox_id": caller.mailbox,
                "device_id": device,
                "device_fingerprint": "blobs1-fingerprint",
                "policy_generation": generation,
                "origin_jti": "blobs1-origin",
                "origin_iat": now-30
            }
        });
        let token = sign(&claims);
        if case.starts_with("delegate-") && case != "delegate-none" {
            let permission = match case {
                "delegate-send-as" => "send_as",
                "delegate-send-on-behalf" => "send_on_behalf",
                "delegate-full" => "full_access",
                "delegate-calendar" => "manage_calendar",
                _ => "read",
            };
            let grantee = if case == "delegate-other-owner" {
                account.user
            } else {
                foreign.user
            };
            owner
                .execute(
                    "INSERT INTO mailbox_delegates(mailbox_id,user_id,permission,granted_by) \
                 VALUES($1,$2,$3,$4)",
                    &[&account.mailbox, &grantee, &permission, &account.user],
                )
                .await?;
        }

        let fault = match case {
            "storage-missing" => Fault::Missing,
            "storage-size" => Fault::WrongSize,
            _ => Fault::None,
        };
        let source = Source::new(&hash, SAMPLE, fault).await?;
        let shared_store = source.store.clone();
        let route = AttachmentRoute(Arc::new(AttachmentCommands {
            exec: setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).map_err(|e| e.0)?,
            worker_exec: setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).map_err(|e| e.0)?,
            issuer: "mailserver".into(),
            secret: if case == "gate-allow-previous" {
                b"rotated-attachment-secret-for-recording".to_vec()
            } else {
                b"blobs1-test-jwt-secret-for-recording".to_vec()
            },
            previous_secret: (case == "gate-allow-previous")
                .then(|| b"blobs1-test-jwt-secret-for-recording".to_vec()),
            store: shared_store.clone(),
        }));
        crate::common::assert_native_route(16, "GET", "/mail-attachment/{sha256}");
        let secret = b"blobs1-test-jwt-secret-for-recording".to_vec();
        let rotated = case == "gate-allow-previous";
        let current = if rotated {
            b"rotated-attachment-secret-for-recording".to_vec()
        } else {
            secret.clone()
        };
        let policy_config = setjoin_authz::policy_runtime::PolicyRuntimeConfig::new(
            db.app_dsn(),
            db.worker_dsn(),
            "mailserver",
        )
        .with_pool_sizes(4, 4)
        .with_attachment_secrets(current, rotated.then(|| secret.clone()))
        .with_device_secret(secret, setjoin_config_secret::CryptoProfile::Standard)
        .with_guest_allowlist(Arc::new(
            setjoin_http_adapters::http_gate::GatewayGuestAllowlist,
        ));
        let (stop, shutdown) = tokio::sync::watch::channel(false);
        let runtime = setjoin_authz::policy_runtime::PolicyRuntime::build(
            policy_config,
            Arc::new(common::recovery_keys()),
            None,
            shutdown,
        )
        .await?;
        let rt_adapter =
            setjoin_http_adapters::http_gate::PolicyGateHttpAdapter::from_runtime(runtime, stop);

        let table = RouteTable::default()
            .with(route)
            .with_policy_gate(rt_adapter)
            .with(f16_download::route(&db, shared_store, db.worker_dsn())?);
        let server = Server::routes(table).await?;
        let address = server.address;
        let accounts = [&account, &foreign];
        if case == "warm-then-attachment" {
            let window = ReadWindow::open(&db, &owner, &accounts, &hash).await?;
            let warm = common::send(
                address,
                Request::get(format!("/api/blobs/{hash}"))
                    .header("host", "mail.test")
                    .header("x-request-id", ID)
                    .header(
                        "authorization",
                        format!("Bearer {}", common::recovery_token(account.user)),
                    )
                    .body(common::full(""))?,
            )
            .await;
            Representation::Full
                .check(warm, SAMPLE, None, false)
                .await?;
            source.check(&[Read::Head, Read::Full])?;
            window.check().await?;
        }
        if case == "delegate-revoked" {
            // Identical personal bytes must not authorize the revoked account.
            let inserted = owner
                .execute(
                    "INSERT INTO message_attachments(message_id,received_at,blob_sha256,filename,content_type,size_bytes) \
                     SELECT id,received_at,$1,'personal.txt','text/plain',$2 FROM messages WHERE mailbox_id=$3 AND id=$4",
                    &[
                        &hash,
                        &(SAMPLE.len() as i64),
                        &caller.mailbox,
                        &caller.two_labels,
                    ],
                )
                .await?;
            assert_eq!(inserted, 1);
            let window = ReadWindow::open(&db, &owner, &accounts, &hash).await?;
            let first = common::send(
                address,
                Request::get(format!("/mail-attachment/{hash}"))
                    .header("host", "mail.test")
                    .header("x-request-id", ID)
                    .header("authorization", format!("Bearer {token}"))
                    .body(common::full(""))?,
            )
            .await;
            Representation::Full
                .check_attachment(first, SAMPLE, Some(&hash), false, true)
                .await?;
            source.check(&[Read::Head, Read::Full])?;
            window.check().await?;
            let removed = owner
                .execute(
                    "DELETE FROM mailbox_delegates WHERE mailbox_id=$1 AND user_id=$2",
                    &[&account.mailbox, &foreign.user],
                )
                .await?;
            if removed != 1 {
                return Err("missing delegate to revoke".into());
            }
        }
        let window = ReadWindow::open(&db, &owner, &accounts, &hash).await?;
        let mut request = Request::builder();
        for (name, value) in read_headers(case, &hash) {
            request = request.header(name, value);
        }
        let head = matches!(
            case,
            "gate-allow-previous" | "range-head" | "condition-head"
        );
        let path = if case == "invalid" { "invalid" } else { &hash };
        let response = common::send(
            address,
            request
                .method(if head { "HEAD" } else { "GET" })
                .uri(format!("/mail-attachment/{path}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", ID)
                .header(
                    if rotated { "cookie" } else { "authorization" },
                    if rotated {
                        format!("access_token={token}")
                    } else {
                        format!("Bearer {token}")
                    },
                )
                .body(common::full(""))?,
        )
        .await;
        check_transfer(case, &hash, head, response, &source).await?;
        window.check().await?;
        f16_download::metrics(address).await
    }
    .await;
    owner
        .execute(
            "DELETE FROM offline_policies WHERE scope_type='user' AND scope_id=ANY($1)",
            &[&vec![account.user, foreign.user]],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM conditional_access_policies WHERE \
             name='authzgates-attachment-block' AND scope_target=$1",
            &[&caller.user.to_string()],
        )
        .await?;
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute(
            "DELETE FROM session_revocations \
         WHERE user_id=ANY($1) AND reason='authzgates-test'",
            &[&vec![account.user, foreign.user]],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    common::remove_blob_account(&owner, &account).await?;
    common::remove_blob_account(&owner, &foreign).await?;
    owner
        .execute("DELETE FROM blobs WHERE sha256=$1", &[&hash])
        .await?;
    for key in [
        "feature.conditional_access",
        "feature.device_trust_enforcement",
        "feature.device_lockdown",
        "feature.token_binding",
    ] {
        if let Some(row) = flags.iter().find(|r| r.get::<_, String>(0) == key) {
            owner
                .execute(
                    "UPDATE feature_toggles SET enabled=$2 WHERE key=$1",
                    &[&key, &row.get::<_, bool>(1)],
                )
                .await?;
        } else {
            owner
                .execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                .await?;
        }
    }
    if gated {
        for key in ["ca_break_glass_user_ids", "ca_fail_mode"] {
            if let Some(row) = gate_config.iter().find(|r| r.get::<_, String>(0) == key) {
                owner
                    .execute(
                        "INSERT INTO system_config(key,value) VALUES($1,$2::text::jsonb) ON \
             CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",
                        &[&key, &row.get::<_, String>(1)],
                    )
                    .await?;
            } else {
                owner
                    .execute("DELETE FROM system_config WHERE key=$1", &[&key])
                    .await?;
            }
        }
    }
    result
}
fn sign(claims: &Value) -> String {
    let header = URL_SAFE_NO_PAD
        .encode(r#"{"alg":"HS256","kid":"mailserver-mail-attachment-1","typ":"JWT"}"#);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let prk = ring::hkdf::Salt::new(
        ring::hkdf::HKDF_SHA256,
        b"mailserver-mail-attachment-token-v1",
    )
    .extract(b"blobs1-test-jwt-secret-for-recording");
    let mut key = [0u8; 32];
    prk.expand(&[], ring::hkdf::HKDF_SHA256)
        .unwrap()
        .fill(&mut key)
        .unwrap();
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key);
    let signature = ring::hmac::sign(&key, format!("{header}.{payload}").as_bytes());
    format!(
        "{header}.{payload}.{}",
        URL_SAFE_NO_PAD.encode(signature.as_ref())
    )
}

#[tokio::test]
async fn scoped_token_cannot_read_a_foreign_mailbox_attachment() -> Result<(), common::BoxError> {
    run_case("foreign").await
}

#[tokio::test]
async fn scoped_token_rejects_a_different_path_hash() -> Result<(), common::BoxError> {
    run_case("invalid").await
}

#[tokio::test]
async fn attachment_runtime_refuses_revoked_device() -> Result<(), common::BoxError> {
    run_case("gate-revoked-device").await
}

#[tokio::test]
async fn attachment_runtime_refuses_revoked_session() -> Result<(), common::BoxError> {
    run_case("gate-revoked-session").await
}

#[tokio::test]
async fn attachment_runtime_refuses_revoked_family() -> Result<(), common::BoxError> {
    run_case("gate-revoked-family").await
}

#[tokio::test]
async fn attachment_runtime_enforces_lockdown() -> Result<(), common::BoxError> {
    run_case("gate-lockdown").await
}

#[tokio::test]
async fn attachment_runtime_enforces_ca_block() -> Result<(), common::BoxError> {
    run_case("gate-ca-block").await
}

#[tokio::test]
async fn attachment_runtime_allows_retiring_secret_cookie_head() -> Result<(), common::BoxError> {
    run_case("gate-allow-previous").await
}

#[tokio::test]
async fn attachment_etag_match_returns_not_modified() -> Result<(), common::BoxError> {
    run_case("conditional-match").await
}

fn read_headers(case: &str, hash: &str) -> Vec<(&'static str, String)> {
    match case {
        "delegate-range" => vec![("range", "bytes=2-5".into())],
        "delegate-conditional" | "delegate-none" => vec![("if-none-match", "*".into())],
        "conditional-match" => vec![("if-none-match", format!("\"{hash}\""))],
        "condition-weak-list" => vec![("if-none-match", format!("\"other\", W/\"{hash}\""))],
        "condition-head" => vec![("if-none-match", "*".into())],
        "condition-no-match" => vec![("if-none-match", "\"other\"".into())],
        "condition-if-match" => vec![("if-match", format!("\"{hash}\""))],
        "condition-if-match-weak" => vec![("if-match", format!("W/\"{hash}\""))],
        "condition-if-match-wildcard" => vec![("if-match", "*".into())],
        "condition-precedence" => vec![
            ("if-match", "\"other\"".into()),
            ("if-none-match", format!("\"{hash}\"")),
        ],
        "condition-if-range-match" => vec![
            ("range", "bytes=2-5".into()),
            ("if-range", format!("\"{hash}\"")),
        ],
        "condition-if-range-miss" => vec![
            ("range", "bytes=2-5".into()),
            ("if-range", "\"other\"".into()),
        ],
        "condition-if-range-weak" => vec![
            ("range", "bytes=2-5".into()),
            ("if-range", format!("W/\"{hash}\"")),
        ],
        "condition-if-range-date" => vec![
            ("range", "bytes=2-5".into()),
            ("if-range", "Sat, 31 Oct 2026 00:00:00 GMT".into()),
        ],
        "condition-modified" => vec![("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT".into())],
        "condition-unmodified" => vec![(
            "if-unmodified-since",
            "Mon, 01 Jan 1900 00:00:00 GMT".into(),
        )],
        "condition-not-modified-range" => vec![
            ("range", "invalid".into()),
            ("if-none-match", format!("\"{hash}\"")),
        ],
        "condition-foreign" => vec![("if-none-match", "*".into())],
        "range-single" | "range-head" => vec![("range", "bytes=2-5".into())],
        "range-suffix" => vec![("range", "bytes=-5".into())],
        "range-open" => vec![("range", "bytes=12-".into())],
        "range-invalid" => vec![("range", "bytes=wrong".into())],
        "range-unsatisfiable" => vec![("range", "bytes=99-".into())],
        "range-multipart" => vec![("range", "bytes=0-1,14-16".into())],
        _ => vec![],
    }
}

#[tokio::test]
async fn attachment_head_range_has_no_body() -> Result<(), common::BoxError> {
    run_case("range-head").await
}

#[tokio::test]
async fn attachment_head_etag_returns_not_modified() -> Result<(), common::BoxError> {
    run_case("condition-head").await
}

macro_rules! attachment_read_case {
    ($name:ident,$case:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            run_case($case).await
        }
    };
}
attachment_read_case!(attachment_range_single, "range-single");
attachment_read_case!(attachment_range_suffix, "range-suffix");
attachment_read_case!(attachment_range_open, "range-open");
attachment_read_case!(attachment_range_invalid, "range-invalid");
attachment_read_case!(attachment_range_unsatisfiable, "range-unsatisfiable");
attachment_read_case!(attachment_range_multipart, "range-multipart");
attachment_read_case!(attachment_condition_weak_list, "condition-weak-list");
attachment_read_case!(attachment_condition_no_match, "condition-no-match");
attachment_read_case!(attachment_condition_if_match, "condition-if-match");
attachment_read_case!(
    attachment_condition_if_match_weak,
    "condition-if-match-weak"
);
attachment_read_case!(
    attachment_condition_if_match_wildcard,
    "condition-if-match-wildcard"
);
attachment_read_case!(attachment_condition_precedence, "condition-precedence");
attachment_read_case!(
    attachment_condition_if_range_match,
    "condition-if-range-match"
);
attachment_read_case!(
    attachment_condition_if_range_miss,
    "condition-if-range-miss"
);
attachment_read_case!(
    attachment_condition_if_range_weak,
    "condition-if-range-weak"
);
attachment_read_case!(
    attachment_condition_if_range_date,
    "condition-if-range-date"
);
attachment_read_case!(attachment_condition_modified, "condition-modified");
attachment_read_case!(attachment_condition_unmodified, "condition-unmodified");
attachment_read_case!(
    attachment_condition_not_modified_range,
    "condition-not-modified-range"
);
attachment_read_case!(attachment_condition_foreign, "condition-foreign");

attachment_read_case!(
    attachment_rechecks_storage_after_blob_cache_warm,
    "warm-then-attachment"
);
attachment_read_case!(
    attachment_missing_storage_uses_plain_not_found,
    "storage-missing"
);
attachment_read_case!(
    attachment_wrong_storage_size_uses_plain_not_found,
    "storage-size"
);
attachment_read_case!(attachment_delegate_read, "delegate-read");
attachment_read_case!(attachment_delegate_send_as, "delegate-send-as");
attachment_read_case!(
    attachment_delegate_send_on_behalf,
    "delegate-send-on-behalf"
);
attachment_read_case!(attachment_delegate_full, "delegate-full");
attachment_read_case!(attachment_delegate_calendar, "delegate-calendar");
attachment_read_case!(attachment_delegate_none, "delegate-none");
attachment_read_case!(attachment_delegate_other_owner, "delegate-other-owner");
attachment_read_case!(attachment_delegate_wrong_account, "delegate-wrong-account");
attachment_read_case!(attachment_delegate_revoked, "delegate-revoked");
attachment_read_case!(attachment_delegate_range, "delegate-range");
attachment_read_case!(attachment_delegate_conditional, "delegate-conditional");
attachment_read_case!(attachment_owner_other_account, "owner-other-account");

async fn check_transfer(
    case: &str,
    hash: &str,
    head: bool,
    response: Response<hyper::body::Incoming>,
    source: &Source,
) -> Result<(), common::BoxError> {
    let denial = match case {
        "invalid" => Some((
            401,
            check::problem(401, "", "invalid attachment transfer token"),
        )),
        "foreign"
        | "condition-foreign"
        | "delegate-calendar"
        | "delegate-none"
        | "delegate-other-owner"
        | "delegate-wrong-account"
        | "owner-other-account"
        | "delegate-revoked" => Some((404, check::problem(404, "", "Not Found"))),
        "gate-revoked-session" | "gate-revoked-family" => {
            let mut value = check::problem(401, "", "Session has been revoked. Sign in again.");
            value["title"] = json!("session_revoked");
            Some((401, value))
        }
        "gate-revoked-device" => Some((
            403,
            check::problem(
                403,
                "",
                "This device's access has been revoked. Contact your administrator.",
            ),
        )),
        "gate-lockdown" => {
            let mut value = check::problem(
                403,
                "",
                "device not enrolled \u{2014} contact your administrator",
            );
            value["code"] = json!("BZ095");
            Some((403, value))
        }
        "gate-ca-block" => {
            let mut value = check::problem(403, "", "attachment blocked");
            value["title"] = json!("access_blocked");
            value["remediation"] = json!("");
            Some((403, value))
        }
        _ => None,
    };
    if let Some((status, expected)) = denial {
        f16_download::problem(response, status, expected).await?;
        return source.check(&[]);
    }
    if matches!(case, "storage-missing" | "storage-size") {
        f16_download::plain(response, 404, b"404 page not found\n").await?;
        return source.check(&[Read::Head]);
    }
    let (expected, reads): (_, &[Read]) = match case {
        "success"
        | "delegate-read"
        | "delegate-send-as"
        | "delegate-send-on-behalf"
        | "delegate-full"
        | "condition-no-match"
        | "condition-if-match"
        | "condition-if-match-wildcard"
        | "condition-modified"
        | "condition-unmodified"
        | "condition-if-range-date"
        | "condition-if-range-weak"
        | "condition-if-range-miss"
        | "warm-then-attachment" => (Representation::Full, &[Read::Head, Read::Full]),
        "gate-allow-previous" => (Representation::Full, &[Read::Head]),
        "conditional-match"
        | "condition-weak-list"
        | "condition-head"
        | "condition-not-modified-range"
        | "delegate-conditional" => (Representation::Unmodified, &[Read::Head]),
        "condition-if-match-weak" | "condition-precedence" => {
            (Representation::PreconditionFailed, &[Read::Head])
        }
        "range-single" | "condition-if-range-match" | "delegate-range" => (
            Representation::Partial(2, 6),
            &[Read::Head, Read::Part(2, 5)],
        ),
        "range-head" => (Representation::Partial(2, 6), &[Read::Head]),
        "range-open" | "range-suffix" => (
            Representation::Partial(12, 17),
            &[Read::Head, Read::Part(12, 16)],
        ),
        "range-multipart" => (
            Representation::Multipart,
            &[Read::Head, Read::Part(0, 1), Read::Part(14, 16)],
        ),
        "range-invalid" => (Representation::InvalidRange, &[Read::Head]),
        "range-unsatisfiable" => (Representation::Disjoint, &[Read::Head]),
        _ => return Err("missing attachment expectation".into()),
    };
    expected
        .check_attachment(
            response,
            SAMPLE,
            Some(hash),
            head,
            case.starts_with("delegate-"),
        )
        .await?;
    source.check(reads)
}

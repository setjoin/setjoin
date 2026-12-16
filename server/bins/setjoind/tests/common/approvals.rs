//! Decisions and email actions with committed audit and notification checks.
use super::{admin_cases as admin, full, send, BoxError};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture, harness::Db};

fn refusal(path: &str, kind: &str, cancel: bool, again: bool) -> Option<Value> {
    let bad = |detail| check::problem(400, path, detail);
    let error = |status, code, detail| admin::reducer(status, path, code, detail);
    Some(match kind {
        "invalid" => bad("invalid id"),
        "foreign" if cancel => error(404, "BZ125", "notFound"),
        "repeat" if again && cancel => error(404, "BZ125", "notFound"),
        "repeat" if again => error(409, "BZ108", "approval request not found or not pending"),
        "foreign" => check::problem(404, path, "approval request not found"),
        "bad-decision" => bad("decision must be \"approve\" or \"deny\""),
        "body" => bad("unexpected body"),
        "null-comment" | "escaped-alias" | "foreign-field" | "null-body" | "duplicates"
        | "unknown-field" | "trailing-json" | "unicode-fold" | "folded-fields" => {
            bad("invalid JSON")
        }
        "requester-sod" => error(409, "BZ106", "requester cannot decide their own request"),
        "visible-non-approver" => error(
            403,
            "BZ107",
            "actor is not authorized to decide this request",
        ),
        "drive-access-invalid"
        | "drive-access-invalid-epoch"
        | "drive-access-invalid-timestamp"
        | "drive-access-invalid-number" => {
            check::problem(422, path, "invalid Drive access decision payload")
        }
        "drive-access-deny-missing" => check::problem(500, path, "database error"),
        "consumer-group-missing" => {
            error(409, "BZ108", "approval request not found or not pending")
        }
        "consumer-rbac-revoked" => error(409, "BZ110", "assignment no longer eligible at apply"),
        "project-BZ001" => error(507, "BZ001", "over quota"),
        "project-BZ002" => error(403, "BZ002", "access denied"),
        "project-BZ004" => error(507, "BZ004", "sending quota exceeded"),
        "project-BZ008" => {
            let mut v = check::problem(500, path, "request failed");
            v["remediation"] =
                json!("Retry after the service dependency or configuration has recovered.");
            v["retryable"] = json!(true);
            v
        }
        "project-BZ141" => error(422, "BZ141", "unprocessable"),
        "project-BZ252" => error(400, "BZ252", "invalidArguments"),
        "project-BZ253" => error(403, "BZ253", "forbidden"),
        "project-BZ254" => error(409, "BZ254", "conflict"),
        "project-BZ256" => error(409, "BZ256", "conflict"),
        _ => return None,
    })
}

fn email_page(
    reply: &admin::Reply,
    path: &str,
    get: bool,
    kind: &str,
    again: bool,
) -> Result<bool, BoxError> {
    let invalid = matches!(kind, "invalid" | "signature-crlf" | "signature-pad-bits")
        || (get && kind == "foreign");
    let inactive = again || kind == "foreign";
    check::reply(
        reply.status,
        &reply.headers,
        &reply.bytes,
        if invalid { 400 } else { 200 },
        Some("text/html; charset=utf-8"),
    )?;
    check::api_headers(&reply.headers, admin::REQUEST, &[])?;
    let html = std::str::from_utf8(&reply.bytes)?;
    let required = if invalid {
        [
            "Invalid or expired link",
            "This approval link is invalid or has expired.",
        ]
    } else if get {
        ["Approval Request", "Message &lt;one&gt;"]
    } else if inactive {
        [
            "This approval is no longer active",
            "This request has already been decided or has expired.",
        ]
    } else {
        [
            "Decision recorded",
            "You have <strong>denied</strong> this request.",
        ]
    };
    if !html.starts_with("<!DOCTYPE html>")
        || !html.trim_end().ends_with("</html>")
        || !required.iter().all(|s| html.contains(s))
    {
        return Err("incorrect approval decision page".into());
    }
    if get && !invalid {
        if html.matches("<form ").count() != 1
            || !html.contains(&format!("<form method=\"POST\" action=\"{path}\">"))
            || !html.contains("Deny")
            || html.contains("Message <one>")
        {
            return Err("approval confirmation form".into());
        }
    } else if html.contains("<form ") {
        return Err("unexpected approval form".into());
    }
    Ok(!get && !invalid && !inactive)
}
pub async fn cancel() -> Result<(), BoxError> {
    cancel_case("success").await
}

pub async fn cancel_case(kind: &str) -> Result<(), BoxError> {
    request_case("cancel", kind).await
}

pub async fn request_case(action: &str, kind: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("approval-cancel") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "appr1-requester").await?;
    let b = fixture::account(&owner, "appr1-approver").await?;
    let request:i64=owner.query_one("INSERT INTO approval_requests(consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,created_at,expires_at,domain_id) VALUES('mail.external_send',$1,'Message <one>','{\"reason\":\"trip\"}','user',$2,'2026-10-01T12:00:00Z','2099-11-01T12:00:00Z',$3) RETURNING id",&[&a.user,&b.user,&a.domain]).await?.get(0);
    if kind.starts_with("drive-access-") {
        owner
            .execute(
                "UPDATE approval_requests SET consumer_type='drive.access' WHERE id=$1",
                &[&request],
            )
            .await?;
    }
    let jit = action == "decide" && matches!(kind, "success" | "repeat" | "requester-sod");
    let activation = if jit {
        let role:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions) VALUES($1,ARRAY['approvals.view']) RETURNING id",&[&format!("approval-jit-{}",a.user)]).await?.get(0);
        owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by,eligible) VALUES($1,$2,$3,true)",&[&a.user,&role,&b.user]).await?;
        Some(role)
    } else {
        None
    };
    let consumer = match kind {
        _ if jit => Some("rbac.jit_activation"),
        "consumer-rbac-deny" => Some("rbac.jit_activation"),
        "consumer-rbac-revoked" => Some("rbac.jit_activation"),
        "consumer-mail-deny" => Some("mail.external_send"),
        "consumer-group-missing" => Some("mail.group_moderation"),
        "consumer-drive-export" => Some("drive.export"),
        "consumer-drive-share" => Some("drive.share"),
        _ => None,
    };
    let space = if matches!(consumer, Some("drive.export" | "drive.share")) {
        Some(owner.query_one("INSERT INTO drive_spaces(name,owner_user_id) VALUES('appr1 approval space',$1) RETURNING id",&[&a.user]).await?.get::<_,i64>(0))
    } else {
        None
    };
    if let Some(consumer) = consumer {
        let payload = if let Some(role) = activation {
            json!({"role_group_id":role,"duration_minutes":20}).to_string()
        } else if let Some(space) = space {
            json!({"space_id":space,"version_id":123,"grantee":b.user}).to_string()
        } else {
            "{}".into()
        };
        owner
            .execute(
                "UPDATE approval_requests SET consumer_type=$2,payload=$3::text::jsonb WHERE id=$1",
                &[&request, &consumer, &payload],
            )
            .await?;
    }
    let receipts_before = super::approval_admin::receipt_ids(&owner).await?;
    let foreign = if (action == "decide" || action.starts_with("email-"))
        && matches!(kind, "foreign" | "visible-non-approver")
    {
        Some(fixture::account(&owner, "appr1-stranger").await?)
    } else {
        None
    };
    let role = if kind == "visible-non-approver" {
        let c = foreign.as_ref().expect("stranger");
        let id:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions) VALUES($1,ARRAY['approvals.view']) RETURNING id",&[&format!("appr1-viewer-{}",c.user)]).await?.get(0);
        owner.execute("INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$3)",&[&c.user,&id,&a.user]).await?;
        Some(id)
    } else {
        None
    };
    let caller = if kind == "requester-sod" {
        &a
    } else if let Some(c) = foreign.as_ref() {
        c
    } else if action == "decide" || action.starts_with("email-") || kind == "foreign" {
        &b
    } else {
        &a
    };
    let mut mailboxes = vec![a.mailbox, b.mailbox];
    if let Some(c) = foreign.as_ref() {
        mailboxes.push(c.mailbox);
    }
    let mut email_token = sign_email(
        request,
        foreign.as_ref().map(|a| a.user).unwrap_or(b.user),
        "deny",
        4097217600,
        1,
    );
    if let Some(consumer @ ("drive.export" | "drive.share")) = consumer {
        let uid = b.user;
        let claims = format!(
            r#"{{"v":1,"p":"approval-email","r":{request},"a":{uid},"d":"deny","e":4097217600,"consumer":"{consumer}","revision":2}}"#
        );
        email_token = sign_claims(&claims, "active");
    }
    if kind == "signature-crlf" {
        email_token.push_str("\r\n");
    }
    if kind == "signature-pad-bits" {
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
        let mut bytes = email_token.into_bytes();
        let index = bytes.len() - 2;
        let value = alphabet
            .iter()
            .position(|b| *b == bytes[index])
            .ok_or("signature alphabet")?;
        if value % 4 != 0 {
            return Err("canonical signature has nonzero pad bits".into());
        }
        bytes[index] = alphabet[value + 1];
        email_token = String::from_utf8(bytes)?;
    }
    let method = if action == "email-get" { "GET" } else { "POST" };
    let request_body = if action.starts_with("email-") {
        ""
    } else if matches!(
        kind,
        "consumer-rbac-deny"
            | "consumer-mail-deny"
            | "consumer-drive-export"
            | "consumer-drive-share"
    ) {
        r#"{"decision":"deny","comment":"<trip>"}"#
    } else if kind == "drive-access-deny-missing" {
        r#"{"decision":"deny"}"#
    } else if kind == "body" {
        r#"{"user_id":0}"#
    } else if kind == "null-comment" {
        r#"{"decision":"deny","comment":null}"#
    } else if kind == "escaped-alias" {
        r#"{"decision":"approve","\u0064ecision":"deny"}"#
    } else if kind == "foreign-field" {
        r#"{"decision":"deny","expectedEpoch":"0"}"#
    } else if kind == "drive-access-invalid-epoch" {
        r#"{"decision":"approve","expectedEpoch":"+01"}"#
    } else if kind == "drive-access-invalid-timestamp" {
        r#"{"decision":"approve","expectedEpoch":"1","expiresAt":"2099-01-01T00:00:00Z[UTC]"}"#
    } else if kind == "drive-access-invalid-number" {
        r#"{"decision":"approve","expectedEpoch":"1","maxUses":2147483648}"#
    } else if kind == "null-body" {
        "null"
    } else if kind == "duplicates" {
        r#"{"decision":"deny","decision":"approve","decision":null,"comment":"<trip>"}"#
    } else if kind == "unknown-field" {
        r#"{"decision":"approve","unexpected":1}"#
    } else if kind == "trailing-json" {
        r#"{"decision":"approve"} {}"#
    } else if kind == "unicode-fold" {
        r#"{"deciſion":"approve","comment":"<trip>"}"#
    } else if kind == "folded-fields" {
        r#"{"DECISION":"approve","cOmMeNt":"<trip>"}"#
    } else if kind == "bad-decision" {
        r#"{"decision":"maybe"}"#
    } else if action == "decide" {
        r#"{"decision":"approve","comment":"<trip>"}"#
    } else {
        ""
    };
    let projection_code = kind.strip_prefix("project-").filter(|s| {
        matches!(
            *s,
            "BZ001" | "BZ008" | "BZ002" | "BZ004" | "BZ141" | "BZ252" | "BZ253" | "BZ254" | "BZ256"
        )
    });
    let projection_schema = if let Some(code) = projection_code {
        let schema = format!("fixture_appr1_projection_{request}");
        let hint = if code == "BZ001" {
            r#"{"type":"over_quota"}"#
        } else {
            "{}"
        };
        owner.batch_execute(&format!("CREATE SCHEMA {schema}; CREATE FUNCTION {schema}.fail_update() RETURNS trigger LANGUAGE plpgsql AS $fault$ BEGIN IF NEW.id=TG_ARGV[0]::bigint THEN RAISE EXCEPTION 'private diagnostic must not reach client' USING ERRCODE=TG_ARGV[1],HINT=TG_ARGV[2]; END IF; RETURN NEW; END; $fault$; CREATE TRIGGER {schema} BEFORE UPDATE ON approval_requests FOR EACH ROW EXECUTE FUNCTION {schema}.fail_update('{request}','{code}','{hint}');")).await?;
        Some(schema)
    } else {
        None
    };
    let mut audit_ids: Vec<i64> = vec![];
    let result = async {
        let (addr, server) = super::approval_admin::serve(&db).await?;
        let path = if action.starts_with("email-") {
            format!(
                "/approvals/email/{}",
                if kind == "invalid" {
                    "bad".into()
                } else {
                    email_token.replace('\r', "%0D").replace('\n', "%0A")
                }
            )
        } else if kind == "invalid" {
            format!("/api/me/approvals/not-id/{action}")
        } else {
            format!("/api/me/approvals/{request}/{action}")
        };

        let local = path.strip_prefix("/api").unwrap_or(&path);
        for attempt in 0..=usize::from(kind == "repeat") {
            let mut expected = rows(&owner, request, &mailboxes).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let mut notifications = db.listen("approval_decided").await?;
            let response = send(
                addr,
                hyper::Request::builder()
                    .method(method)
                    .uri(&path)
                    .header("host", "mail.test")
                    .header("origin", "http://mail.test")
                    .header("x-request-id", admin::REQUEST)
                    .header(
                        "authorization",
                        format!("Bearer {}", super::recovery_token(caller.user)),
                    )
                    .body(full(request_body))?,
            )
            .await;

            let reply = admin::Reply::read(response).await?;
            let window = window.collect().await?;
            let after = rows(&owner, request, &mailboxes).await?;
            assert!(!reply.headers.contains_key("x-operation-id"));
            assert_eq!(
                super::approval_admin::receipt_ids(&owner).await?,
                receipts_before,
                "non-delivery decision wrote a receipt"
            );
            let mut events = vec![];
            for payload in notifications.drain(&owner).await? {
                events.push(serde_json::from_str::<Value>(&payload)?);
            }
            let mut audits = vec![];
            let mut notices = vec![];
            let cancel = action == "cancel";
            let email = action.starts_with("email-");
            let applied = if email {
                email_page(&reply, &path, method == "GET", kind, attempt > 0)?
            } else if let Some(error) = refusal(local, kind, cancel, attempt > 0) {
                reply.problem(&error)?;
                false
            } else {
                true
            };
            if applied {
                let approve = matches!(kind, "success" | "repeat") && !email && !cancel;
                let state = if cancel {
                    "cancelled"
                } else if approve {
                    "applied"
                } else {
                    "denied"
                };
                if !email {
                    reply.expect(200, &json!({"status":state}))?;
                }
                let row = &mut expected["approval_requests"];
                row["status"] = json!(state);
                row["revision"] =
                    json!(row["revision"].as_i64().ok_or("missing prior revision")? + 1);
                row["decided_by_user_id"] = json!(caller.user);
                row["decided_at"] = window
                    .timestamp(&after["approval_requests"]["decided_at"])
                    .await?;
                let result = if approve { "approved" } else { state };
                let record = |verb: &str| {
                    admin::audit(
                        caller.user,
                        &format!("approval_{verb}"),
                        "approval_request",
                        request,
                    )
                };
                let mut entry = record(result);
                if !cancel && !email {
                    row["decision_comment"] = json!("<trip>");
                    entry["notes"] = json!("<trip>");
                }
                audits.push(entry);
                if approve {
                    let mut entry = record("applied");
                    entry["notes"] = json!("<trip>");
                    let activation = activation.ok_or("missing JIT role")?;
                    entry["after_state"] =
                        json!({"role_group_id":activation.to_string(),"requester":a.user});
                    let live:bool=owner.query_one("SELECT activated_until BETWEEN clock_timestamp()+interval '19 minutes' AND clock_timestamp()+interval '20 minutes' FROM admin_role_assignments WHERE user_id=$1 AND role_group_id=$2",&[&a.user,&activation]).await?.get(0);
                    assert!(live);
                    audits.push(entry);
                }
                notices.push(json!({"request_id":request,"status":result}));
            }
            check::same("decision state", &expected, &after)?;
            check::same("decision events", &json!(notices), &json!(events))?;
            window.verify(&audits, &[])?;
            if let Some(space) = space {
                let row = owner
                    .query_one(
                        "SELECT to_jsonb(a)::text FROM drive_audit_log a WHERE space_id=$1",
                        &[&space],
                    )
                    .await?;
                let line: Value = serde_json::from_str(&row.get::<_, String>(0))?;
                let export = kind == "consumer-drive-export";
                let at = window.timestamp(&line["occurred_at"]).await?;
                let checksum = &line["after_state"]["_checksum"];
                if checksum.as_str().is_none_or(str::is_empty)
                    || line["id"].as_i64().is_none_or(|v| v <= 0)
                {
                    return Err("missing Drive audit integrity fields".into());
                }
                let expected = json!({"action":if export{"export.deny"}else{"share.denied"},"after_state":{"_checksum":checksum,"request_id":request},
                   "before_state":null,"id":line["id"],"ip":null,"notes":if email{Value::Null}else{json!("<trip>")},"occurred_at":at,"space_id":space,
                   "target_id":if export{123}else{b.user},"target_type":if export{"version"}else{"user"},"user_id":b.user});
                check::same("Drive decision audit", &expected, &line)?;
            }
        }
        server.abort();
        Ok::<_, BoxError>(())
    }.await;
    if let Some(schema) = projection_schema {
        owner
            .batch_execute(&format!(
                "DROP TRIGGER {schema} ON approval_requests; DROP SCHEMA {schema} CASCADE"
            ))
            .await?;
    }
    owner
        .execute("DELETE FROM approval_requests WHERE id=$1", &[&request])
        .await?;
    for row in owner
        .query(
            "SELECT id FROM admin_audit_log WHERE target_type='approval_request' AND target_id=$1",
            &[&request],
        )
        .await?
    {
        audit_ids.push(row.get(0));
    }
    audit_ids.sort();
    audit_ids.dedup();
    if !audit_ids.is_empty() {
        owner
            .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
            .await?;
        owner
            .execute(
                "DELETE FROM admin_audit_log WHERE id=ANY($1)",
                &[&audit_ids],
            )
            .await?;
        owner.batch_execute("COMMIT").await?;
    }
    if let Some(space) = space {
        owner
            .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
            .await?;
        owner
            .execute("DELETE FROM drive_audit_log WHERE space_id=$1", &[&space])
            .await?;
        owner.batch_execute("COMMIT").await?;
        owner
            .execute(
                "DELETE FROM drive_spaces WHERE id=$1 AND owner_user_id=$2",
                &[&space, &a.user],
            )
            .await?;
    }
    if let Some(role) = role.or(activation) {
        owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 second' WHERE role_group_id=$1",&[&role]).await?;
        owner
            .execute(
                "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
                &[&role],
            )
            .await?;
        owner
            .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
            .await?;
    }
    super::remove_blob_account(&owner, &a).await?;
    super::remove_blob_account(&owner, &b).await?;
    if let Some(c) = foreign.as_ref() {
        super::remove_blob_account(&owner, c).await?;
    }
    result
}
async fn rows(c: &tokio_postgres::Client, id: i64, mailboxes: &[i64]) -> Result<Value, BoxError> {
    let request: Value = serde_json::from_str(
        &c.query_one(
            "SELECT to_jsonb(r)::text FROM approval_requests r WHERE id=$1",
            &[&id],
        )
        .await?
        .get::<_, String>(0),
    )?;
    let mut boxes = vec![];
    for row in c
        .query(
            "SELECT to_jsonb(m)::text FROM mailboxes m WHERE id=ANY($1) ORDER BY id",
            &[&mailboxes],
        )
        .await?
    {
        boxes.push(serde_json::from_str::<Value>(&row.get::<_, String>(0))?);
    }
    Ok(json!({"approval_requests":request,"mailboxes":boxes}))
}
/// Independent RFC 5869 extract/expand vector for the synthetic [0x42;32] root.
/// This fixture never calls the production signer or reads deployment inputs.
pub fn sign_email(request: i64, user: i64, decision: &str, expiry: i64, revision: i64) -> String {
    let claims = format!(
        r#"{{"v":1,"p":"approval-email","r":{request},"a":{user},"d":"{decision}","e":{expiry},"consumer":"mail.external_send","revision":{revision}}}"#
    );
    sign_claims(&claims, "active")
}
pub fn sign_claims(claims: &str, mode: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE, Engine};
    use hmac::{Hmac, Mac};
    use sha2::Sha256;
    let authenticate = |key: &[u8], msg: &[u8]| {
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(msg);
        mac.finalize().into_bytes()
    };
    let root = if mode == "rotated" {
        [0x26; 32]
    } else {
        [0x42; 32]
    };
    let extracted = authenticate(b"setjoin/approval-email/v1", &root);
    let derived = authenticate(
        &extracted,
        if mode == "context" {
            b"setjoin/other-context\x01"
        } else {
            b"setjoin/approval-email/signing/hmac-sha256\x01"
        },
    );
    let key: &[u8] = match mode {
        "raw" => &root,
        "jwt" => b"test-only-jwt-signing-material-01",
        "empty" => b"",
        _ => &derived,
    };
    let payload = URL_SAFE.encode(claims);
    format!(
        "{payload}.{}",
        URL_SAFE.encode(authenticate(key, payload.as_bytes()))
    )
}

/// ARCH-042 §4. Authenticate the whole document and bind the consent to the
/// same pending item. Rejections must never echo the bearer path or vote.
pub async fn link_constraints() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("approval-link-constraints") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let requester = fixture::account(&owner, "approval-link-sender").await?;
    let approver = fixture::account(&owner, "approval-link-decider").await?;
    let uid = approver.user;
    let request:i64=owner.query_one("INSERT INTO approval_requests(consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,expires_at,domain_id) VALUES('mail.external_send',$1,'Bound subject','{}','user',$2,to_timestamp(4097217600),$3) RETURNING id",&[&requester.user,&uid,&requester.domain]).await?.get(0);
    let (addr, server) = super::approval_admin::serve(&db).await?;
    let result = async {
        let claims = format!(
            r#"{{"v":1,"p":"approval-email","r":{request},"a":{uid},"d":"deny","e":4097217600,"consumer":"mail.external_send","revision":1}}"#
        );
        let request_link =
            async |method: &str, token: &str, body: &str| -> Result<admin::Reply, BoxError> {
                admin::Reply::read(
                    send(
                        addr,
                        hyper::Request::builder()
                            .method(method)
                            .uri(format!("/approvals/email/{token}"))
                            .header("host", "mail.test")
                            .header("origin", "http://mail.test")
                            .header("x-request-id", admin::REQUEST)
                            .body(full(body.to_owned()))?,
                    )
                    .await,
                )
                .await
            };
        let before = rows(&owner, request, &[requester.mailbox, approver.mailbox]).await?;
        let window = admin::Window::open(&db, &owner).await?;
        let valid = sign_claims(&claims, "active");
        let head = request_link("HEAD", &valid, "").await?;
        assert_eq!(head.status, 200);
        assert!(head.bytes.is_empty());
        let get = request_link("GET", &valid, "").await?;
        assert_eq!(get.status, 200);
        assert!(std::str::from_utf8(&get.bytes)?.contains("Bound subject"));
        let invalid = async |token: String, body: &str| -> Result<(), BoxError> {
            let reply = request_link("POST", &token, body).await?;
            assert_eq!(reply.status, 400);
            let page = std::str::from_utf8(&reply.bytes)?;
            assert!(page.contains("Invalid or expired link") && !page.contains(&token));
            Ok(())
        };
        for mode in ["raw", "jwt", "empty", "rotated", "context"] {
            invalid(sign_claims(&claims, mode), "").await?;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs();
        for invalid_claims in [
            claims.replace("\"v\":1", "\"v\":2"),
            claims.replace("approval-email", "other"),
            claims.replace("deny", "cancel"),
            claims.replace("4097217600", &now.to_string()),
            claims.replace("4097217600", "1"),
            claims.replace("mail.external_send", "rbac.jit_activation"),
            claims.replace("mail.external_send", "guest.invite"),
            claims.replace("mail.external_send", "drive.access"),
            claims.replace("mail.external_send", "mailbox.purge"),
            claims.replace("mail.external_send", "identity.transition"),
            claims.replace("mail.external_send", "system_upgrade"),
            claims.replace(&format!("\"a\":{uid}"), "\"a\":0"),
            claims.replace(&format!("\"r\":{request}"), "\"r\":-1"),
            claims.replace("\"revision\":1", "\"revision\":0"),
            claims.replace("\"revision\":1", "\"revision\":1,\"extra\":1"),
            claims.replace("\"v\":1", r#""v":1,"\u0076":1"#),
            claims.replace("\"revision\":1", "\"revision\":1,\"revision\":1"),
            claims.replace(",\"revision\":1", ""),
            format!("{claims} {{}}"),
        ] {
            invalid(sign_claims(&invalid_claims, "active"), "").await?;
        }
        invalid(valid.clone(), "decision=approve").await?;
        invalid(format!("{valid}?decision=approve"), "").await?;
        for mismatched in [
            claims.replace("4097217600", "4097217601"),
            claims.replace("mail.external_send", "drive.export"),
            claims.replace("\"revision\":1", "\"revision\":2"),
        ] {
            let token = sign_claims(&mismatched, "active");
            let reply = request_link("POST", &token, "").await?;
            assert_eq!(reply.status, 200);
            assert!(std::str::from_utf8(&reply.bytes)?.contains("no longer active"));
        }
        check::same(
            "unmodified request and mailboxes",
            &before,
            &rows(&owner, request, &[requester.mailbox, approver.mailbox]).await?,
        )?;
        owner
            .execute("UPDATE users SET enabled=false WHERE id=$1", &[&uid])
            .await?;
        let reply = request_link("POST", &valid, "").await?;
        assert_eq!(reply.status, 200);
        assert!(std::str::from_utf8(&reply.bytes)?.contains("no longer active"));
        owner
            .execute("UPDATE users SET enabled=true WHERE id=$1", &[&uid])
            .await?;
        owner
            .execute(
                "UPDATE approval_requests SET subject='Revised subject' WHERE id=$1",
                &[&request],
            )
            .await?;
        let reply = request_link("POST", &valid, "").await?;
        assert_eq!(reply.status, 200);
        assert!(std::str::from_utf8(&reply.bytes)?.contains("no longer active"));
        let row = owner
            .query_one(
                "SELECT status,revision FROM approval_requests WHERE id=$1",
                &[&request],
            )
            .await?;
        assert_eq!(row.get::<_, String>(0), "pending");
        assert_eq!(row.get::<_, i64>(1), 2);
        window.collect().await?.verify(&[], &[])?;
        Ok::<_, BoxError>(())
    }.await;
    server.abort();
    owner
        .execute("DELETE FROM approval_requests WHERE id=$1", &[&request])
        .await?;
    super::remove_blob_account(&owner, &requester).await?;
    super::remove_blob_account(&owner, &approver).await?;
    result
}

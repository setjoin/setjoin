//! Guest lifecycle, ownership, approval, and invitation effects.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::{Request, Response};
use serde_json::{json, Value};
use setjoin_admin_adapters::guests::GuestsRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::{collections::BTreeMap, sync::Arc};
const TABLES: &[(&str, &str)] = &[
    ("guest_accounts", "user_id"),
    ("users", "id"),
    ("guest_invites", "guest_user_id"),
    ("user_app_entitlements", "user_id"),
    ("identity_auth_link_elevations", "user_id"),
    ("oauth_tokens", "user_id"),
    ("oidc_tokens", "user_id"),
    ("ws_subscriptions", "user_id"),
    ("sessions", "user_id"),
    ("mfa_reauth_step_ups", "user_id"),
    ("webauthn_ceremonies", "user_id"),
    ("session_revocations", "user_id"),
    ("guest_live_eviction_intents", "guest_user_id"),
    ("chat_channel_members", "user_id"),
    ("meeting_participants", "user_id"),
    ("meeting_join_requests", "user_id"),
];
pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let colliding_ids = kind.ends_with("-colliding-ids");
    let kind = kind.strip_suffix("-colliding-ids").unwrap_or(kind);
    let kind = kind.strip_suffix("-qualified").unwrap_or(kind);
    let kind = kind.strip_suffix("-inventory").unwrap_or(kind);
    let Some(mut db) = Db::for_case("guests-mutation") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    if kind == "profile-dst" {
        for dsn in std::iter::once(&mut db.dsn)
            .chain(db.app.iter_mut())
            .chain(db.worker.iter_mut())
        {
            dsn.push_str(if dsn.contains('?') {
                "&options=-cTimeZone%3DAmerica%2FNew_York"
            } else {
                "?options=-cTimeZone%3DAmerica%2FNew_York"
            });
        }
    }
    let a = fixture::account(&owner, "guests1-admin").await?;
    let b = fixture::account(&owner, "guests1-other").await?;
    let (guest, email) = super::seed_guest_state(
        &owner,
        &a,
        if action == "enable" {
            "disabled"
        } else {
            "active"
        },
    )
    .await?;
    let invitation = matches!(action, "invite" | "reinvite" | "approval");

    let seed = json!(snapshot(&owner, guest).await?)["users"][0].clone();
    if matches!(action, "invite" | "approval") {
        owner
            .execute("DELETE FROM users WHERE id=$1", &[&guest])
            .await?;
    }
    let approval = if action == "approval" {
        // Independent tables may issue the same numeric ID. Reserve one invite
        // sequence value so the next command's invite equals this approval ID.
        let id = if colliding_ids {
            Some(
                owner
                    .query_one(
                        "SELECT nextval(pg_get_serial_sequence('guest_invites','id')) + 1",
                        &[],
                    )
                    .await?
                    .get::<_, i64>(0),
            )
        } else {
            None
        };
        owner.query_one("INSERT INTO approval_requests(id,consumer_type,requester_user_id,subject,payload,approver_kind,approver_ref,created_at,expires_at,domain_id) VALUES(COALESCE($5::bigint,nextval(pg_get_serial_sequence('approval_requests','id'))),'guest.invite',$1,'Invite guest',jsonb_build_object('invited_email',$2::text),'user',$3,'2026-10-01T12:00:00Z','2099-11-01T12:00:00Z',$4) RETURNING id",&[&a.user,&email,&b.user,&a.domain,&id]).await?.get::<_,i64>(0)
    } else {
        0
    };
    let invite = if action == "revoke" {
        owner
            .execute(
                "UPDATE guest_accounts SET status='invited' WHERE user_id=$1",
                &[&guest],
            )
            .await?;
        owner
            .execute("UPDATE users SET enabled=false WHERE id=$1", &[&guest])
            .await?;
        owner.query_one("SELECT guest_invite_create($1,$2,repeat('a',64),$3,(SELECT email FROM users WHERE id=$1),'2099-11-01T12:00:00Z')",&[&a.user,&guest,&a.domain]).await?.get::<_,i64>(0)
    } else {
        0
    };
    let profile:i64=owner.query_one("INSERT INTO guest_profiles(host_domain_id,name,apps,created_at,updated_at) VALUES($1,'Assigned <profile>',ARRAY['chat'],'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z') RETURNING id",&[&a.domain]).await?.get(0);
    let role:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,ARRAY['guests.view','guests.manage'],$2) RETURNING id",&[&format!("guests1-{}",a.user),&a.domain]).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    if kind == "foreign" {
        owner
            .execute(
                "UPDATE admin_role_groups SET domain_scope=$2 WHERE id=$1",
                &[&role, &b.domain],
            )
            .await?;
    }
    if action == "transfer" {
        owner.batch_execute(&format!("BEGIN; UPDATE users SET domain_id={},email='guests1-sponsor@'||(SELECT name FROM domains WHERE id={}) WHERE id={}; UPDATE mailboxes SET domain_id={},email='guests1-sponsor@'||(SELECT name FROM domains WHERE id={}) WHERE id={}; COMMIT;",a.domain,a.domain,b.user,a.domain,a.domain,b.mailbox)).await?;
    }
    let enabled: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.guest_accounts'",
            &[],
        )
        .await?;
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family IN('F10','F11')",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    let prior_config = owner
        .query(
            "SELECT key,value::text FROM system_config WHERE key=ANY($1)",
            &[&vec![
                "authserver.public_url",
                "mail.default_sender",
                "guest.invite_ttl_days",
            ]],
        )
        .await?;
    if invitation {
        owner.batch_execute("INSERT INTO system_config(key,value) VALUES('authserver.public_url','\"https://auth.host.test\"'),('mail.default_sender','\"invite@host.test\"') ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value").await?;
    }
    if invitation {
        if matches!(kind, "bad-public-url" | "profile-bad-url") {
            owner.batch_execute("UPDATE system_config SET value='\"not-a-url\"' WHERE key='authserver.public_url'").await?;
        }
        if matches!(kind, "bad-ttl" | "overflow-ttl") {
            let value = serde_json::to_string(if kind == "bad-ttl" {
                "invalid"
            } else {
                "2147483648"
            })?;
            owner.execute("INSERT INTO system_config(key,value) VALUES('guest.invite_ttl_days',$1::text::jsonb) ON CONFLICT(key) DO UPDATE SET value=EXCLUDED.value",&[&value]).await?;
        }
        if kind.starts_with("profile") {
            let days = if kind == "profile-overflow" {
                i32::MAX
            } else if kind == "profile-dst" {
                2
            } else {
                10
            };
            owner
                .execute(
                    "UPDATE guest_profiles SET default_expiry_days=$2 WHERE id=$1",
                    &[&profile, &days],
                )
                .await?;
        }
        if kind == "allowlist" {
            owner.execute("INSERT INTO guest_invite_domains(domain,host_domain_id,added_by,added_by_email) VALUES($1,$2,$3,(SELECT email FROM users WHERE id=$3))",&[&format!("guests1-policy-{}.test",a.user),&a.domain,&a.user]).await?;
        }
    }

    let domain = owner
        .query_one("SELECT name FROM domains WHERE id=$1", &[&a.domain])
        .await?
        .get::<_, String>(0);
    let admin_email = super::contact(&owner, a.user).await?.0;

    let result = async {
        let (s3, captures) = super::mail::endpoint(kind == "delivery-fails").await;
        let _mail_env = if action == "approval" {
            Some(super::mail::Environment::new(s3))
        } else {
            None
        };
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let approvals = {
            let __tx_app = exec.clone();
            let __tx_worker = worker.clone();
            setjoin_admin_adapters::approvals::ApprovalsRoute {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                exec: __tx_app,
                worker_exec: __tx_worker,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
                link_key: None,
            }
        };
        let adapter = GuestsRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &worker),
            exec,
            worker,
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            lifecycle: None,
            delivery: Some(Arc::new(
                setjoin_worker_adapters::recovery_worker::S3Store::new(
                    &format!("http://{s3}"),
                    "mailblobs",
                    "test-access",
                    "test-secret",
                )?,
            )),
        };

        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(approvals).with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let method = if action == "revoke" {
            "DELETE"
        } else if action == "assign" {
            "PUT"
        } else {
            "POST"
        };
        let pattern = if action == "approval" {
            "/me/approvals/{id}/decide".into()
        } else if action == "revoke" {
            "/admin/guests/{userId}/invite".into()
        } else if action == "invite" {
            "/admin/guests".into()
        } else {
            format!(
                "/admin/guests/{{id}}/{}",
                if action == "revoke" {
                    "invite"
                } else if action == "assign" {
                    "profile"
                } else {
                    action
                }
            )
        };
        let path = pattern
            .replace(
                "{id}",
                &if kind == "invalid" {
                    "bad".into()
                } else if action == "approval" {
                    approval.to_string()
                } else {
                    guest.to_string()
                },
            )
            .replace(
                "{userId}",
                &if kind == "invalid" {
                    "bad".into()
                } else {
                    guest.to_string()
                },
            );
        let path = match kind {
            "encoded-id" => path.replace(
                &format!("/{guest}/"),
                &format!(
                    "/{}/",
                    guest
                        .to_string()
                        .bytes()
                        .map(|b| format!("%{b:02X}"))
                        .collect::<String>()
                ),
            ),
            "encoded-prefix" => path.replacen("/admin/", "/%61dmin/", 1),
            "encoded-slash" => path.replace(&format!("/{guest}/"), &format!("/{guest}%2Fextra/")),
            "encoded-mount" => format!("/%61pi{path}"),
            _ => path,
        };
        let body = if action == "approval" {
            json!({"decision":if kind=="deny"{"deny"}else{"approve"},"comment":"reviewed"}).to_string()
        } else if action == "invite" {
            if kind == "invalid" {
                json!({"email":"bad"}).to_string()
            } else {
                if kind.starts_with("profile") {
                    json!({"email":email,"displayName":"Invited <Guest>","profileId":profile})
                        .to_string()
                } else {
                    json!({"email":if kind=="foreign"{owner.query_one("SELECT email FROM users WHERE id=$1",&[&b.user]).await?.get::<_,String>(0)}else{email.clone()},"displayName":"Invited <Guest>"}).to_string()
                }
            }
        } else if action == "reinvite" {
            if kind == "null-expiry" {
                r#"{"expiresAt":"2100-11-01T12:00:00Z","expiresAt":null}"#.into()
            } else {
                "{}".into()
            }
        } else if action == "revoke" {
            json!({"expectedInviteId":if kind=="stale"{(invite+1).to_string()}else{invite.to_string()}})
                .to_string()
        } else if action == "transfer" {
            json!({"sponsorUserId":b.user}).to_string()
        } else if action == "assign" {
            json!({"profileId":profile}).to_string()
        } else if action == "extend" {
            if kind == "invalid" {
                "{}".into()
            } else {
                json!({"expiresAt":match kind{"time-hour"=>"2100-11-01T1:00:00Z","time-comma"=>"2100-11-01T12:00:00,123456789Z","time-zone-hour"=>"2100-11-01T12:00:00+24:00","time-zone-minute"=>"2100-11-01T12:00:00+00:60","time-leap"=>"2100-11-01T12:00:60Z","time-lower-z"=>"2100-11-01T12:00:00z","fractional"=>"2100-11-01T12:00:00.123456789+08:00","submicro-zero"=>"0001-01-01T00:00:00.000000001Z",_=>"2100-11-01T12:00:00Z"}}).to_string()
            }
        } else {
            String::new()
        };
        let body = match kind {
            "bad-json" => "{".into(),
            "bad-profile" => json!({"email":email,"profileId":0}).to_string(),
            "bad-expiry" => json!({"email":email,"expiresAt":"bad"}).to_string(),
            "missing-expiry" | "missing-expected" | "missing-profile" => "{}".into(),
            "null-profile" => json!({"profileId":null}).to_string(),
            "bad-expected" => json!({"expectedInviteId":"01"}).to_string(),
            _ => body,
        };

        let current = async || -> Result<i64, BoxError> {
            if !matches!(action, "invite" | "approval") {
                return Ok(guest);
            }
            Ok(owner
                .query_opt("SELECT id FROM users WHERE email=$1", &[&email])
                .await?
                .map(|r| r.get::<_, i64>(0))
                .unwrap_or(guest))
        };
        let mut previous = None;
        for step in 0..if kind == "repeat" { 2 } else { 1 } {
            let kind = if kind == "repeat" && step == 0 {
                "success"
            } else {
                kind
            };
            let prior = current().await?;
            let mut expected = account_state(&owner, prior, approval).await?;
            let receipts=crate::common::approval_admin::receipt_ids(&owner).await?;
            let peer = json!(snapshot(&owner, b.user).await?);
            let state = states(&owner, &[a.mailbox, b.mailbox]).await?;
            let queue = super::mail::queue(&owner, &email).await?;
            let mut revoked = db.listen("session_revoke").await?;
            let mut decided = db.listen("approval_decided").await?;
            let window = admin::Window::open(&db, &owner).await?;
            let actor = if action == "approval" { b.user } else { a.user };
            let reply =
                admin::Reply::read(request(address, method, &path, &body, actor).await?).await?;
            let window = window.collect().await?;
            if action=="approval"{
                assert_eq!(crate::common::approval_admin::receipt_ids(&owner).await?,receipts);
                assert!(!reply.headers.contains_key("x-operation-id"));
            }
            let id = current().await?;
            let after = account_state(&owner, id, approval).await?;
            let instance = if kind == "encoded-slash" {
                format!("/admin/guests/{guest}/extra/disable")
            } else {
                path.clone()
            };
            let refused = refusal(action, kind, &instance);
            let sent = invitation && refused.is_none() && kind != "deny";
            let delivery = super::mail::Delivery {
                domain: &domain,
                email: &email,
                captured: &captures,
                failed: kind == "delivery-fails",
                sent,
            };
            let hash = delivery.verify(&window, queue).await?;
            let mut audit = vec![];
            let mut sessions = vec![];
            let mut decisions = vec![];
            if let Some(problem) = refused {
                reply.problem(&problem)?;
            } else if kind == "encoded-mount" {
                check::reply(
                    reply.status,
                    &reply.headers,
                    &reply.bytes,
                    404,
                    Some("text/plain; charset=utf-8"),
                )?;
                check::api_headers(&reply.headers, admin::REQUEST, &[])?;
                if reply.bytes != b"404 page not found\n" {
                    return Err("unexpected unknown mount response".into());
                }
            } else {
                let mut changes = Change {
                    id,
                    actor: a.user,
                    domain: a.domain,
                    profile,
                    admin_email: &admin_email,
                    email: &email,
                    kind,
                    action,
                    window: &window,
                    expected: &mut expected,
                    after: &after,
                    audit: &mut audit,
                };
                match action {
                    "disable" | "enable" | "extend" | "reinvite" => {
                        changes.status(&mut sessions).await?;
                        if action != "reinvite" {
                            reply.empty(204)?;
                        }
                    }
                    "assign" => {
                        reply.empty(204)?;
                        changes.assign().await?;
                    }
                    "transfer" => {
                        reply.expect(200,&json!({"guestUserId":id,"sponsorUserId":b.user,"driveSpacesTransferred":0,"channelOwnersTransferred":0}))?;
                        let mut event = admin::audit(a.user, "guest.transfer", "user", id);
                        event["before_state"] = json!({"sponsorUserId":a.user});
                        event["after_state"] = json!({"channelOwnersTransferred":0,"driveSpacesTransferred":0,"sponsorUserId":b.user});
                        changes.audit.push(event);
                        changes.expected["guest_accounts"][0]["sponsor_user_id"] = json!(b.user);
                        changes.touch().await?;
                    }
                    "revoke" => {
                        reply.empty(200)?;
                        let mut event =
                            admin::audit(a.user, "guest.invite_revoke", "guest_invite", invite);
                        event["after_state"] =
                            json!({"guestUserId":id.to_string(),"terminalReason":"revoked"});
                        event["notes"] = json!("pending guest invite revoked by admin");
                        changes.audit.push(event);
                        let row = &mut changes.expected["guest_invites"][0];
                        row["terminal_reason"] = json!("revoked");
                        row["used_at"] = window
                            .timestamp(&after["guest_invites"][0]["used_at"])
                            .await?;
                    }
                    "approval" => {
                        changes
                            .decision(&reply, &mut decisions, approval, b.user)
                            .await?;
                        if sent {
                            changes.provision(&seed).await?;
                        }
                    }
                    "invite" => {
                        if step > 0 && id != prior {
                            return Err("guest changed on repeated invitation".into());
                        }
                        changes.provision(&seed).await?;
                        if kind.starts_with("profile") {
                            changes.assign().await?;
                        }
                    }
                    _ => return Err("unknown guest operation".into()),
                }
                if let Some(digest) = hash {
                    let issued = changes.issue(&reply, &digest, previous).await?;
                    if colliding_ids && issued != approval {
                        return Err("invite and approval IDs should collide".into());
                    }
                    previous = Some(issued);
                }
            }
            for (messages, wanted) in [
                (revoked.drain(&owner).await?, sessions),
                (decided.drain(&owner).await?, decisions),
            ] {
                let values = messages
                    .iter()
                    .map(|s| serde_json::from_str::<Value>(s))
                    .collect::<Result<Vec<_>, _>>()?;
                check::same("invitation notices", &json!(wanted), &json!(values))?;
            }
            check::same("guest rows", &expected, &after)?;
            check::same("other user", &peer, &json!(snapshot(&owner, b.user).await?))?;
            check::same(
                "mailbox state",
                &json!(state),
                &json!(states(&owner, &[a.mailbox, b.mailbox]).await?),
            )?;
            window.verify(&audit, &[])?;
        }

        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        if !setjoin_conformance::active_metrics(&String::from_utf8(
            common::body_bytes(metrics).await.to_vec(),
        )?) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }.await;
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica")
        .await?;
    owner
        .execute(
            "DELETE FROM admin_audit_log WHERE id>$1 AND user_id=ANY($2)",
            &[&audit_start, &vec![a.user, b.user]],
        )
        .await?;
    owner.batch_execute("COMMIT").await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family IN('F10','F11') AND operation_id::text<>ALL($1)",&[&receipts]).await?;
    if kind == "allowlist" {
        owner
            .execute(
                "DELETE FROM guest_invite_domains WHERE domain=$1",
                &[&format!("guests1-policy-{}.test", a.user)],
            )
            .await?;
    }
    if action == "approval" {
        owner
            .execute("DELETE FROM approval_requests WHERE id=$1", &[&approval])
            .await?;
    }
    owner
        .execute(
            "DELETE FROM outbound_queue WHERE $1=ANY(rcpt_addrs)",
            &[&email],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM users WHERE id=$1 OR email=$2",
            &[&guest, &email],
        )
        .await?;
    owner
        .execute("DELETE FROM guest_profiles WHERE id=$1", &[&profile])
        .await?;
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1",&[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
            &[&enabled],
        )
        .await?;
    if invitation {
        owner
            .execute(
                "DELETE FROM system_config WHERE key=ANY($1)",
                &[&vec![
                    "authserver.public_url",
                    "mail.default_sender",
                    "guest.invite_ttl_days",
                ]],
            )
            .await?;
        for row in prior_config {
            owner
                .execute(
                    "INSERT INTO system_config(key,value) VALUES($1,$2::text::jsonb)",
                    &[&row.get::<_, String>(0), &row.get::<_, String>(1)],
                )
                .await?;
        }
    }
    common::remove_blob_account(&owner, &b).await?;
    common::remove_blob_account(&owner, &a).await?;
    result
}
pub(super) async fn snapshot(
    c: &tokio_postgres::Client,
    guest: i64,
) -> Result<BTreeMap<String, Vec<Value>>, BoxError> {
    let mut result = BTreeMap::new();
    for (table, column) in TABLES {
        let rows=c.query(&format!("SELECT to_jsonb(t)::text FROM {table} t WHERE {column}=$1 ORDER BY to_jsonb(t)::text"),&[&guest]).await?.iter().map(|r|serde_json::from_str(&r.get::<_,String>(0))).collect::<Result<Vec<Value>,_>>()?;
        result.insert((*table).into(), rows);
    }
    Ok(result)
}
async fn states(c: &tokio_postgres::Client, ids: &[i64]) -> Result<Vec<Value>, BoxError> {
    c.query("SELECT jsonb_build_object('mailbox',id,'email',jmap_email_state,'tags',jmap_mailbox_state)::text FROM mailboxes WHERE id=ANY($1) ORDER BY id",&[&ids]).await?.iter().map(|r|serde_json::from_str(&r.get::<_,String>(0)).map_err(Into::into)).collect()
}
async fn request(
    address: std::net::SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    user: i64,
) -> Result<Response<hyper::body::Incoming>, BoxError> {
    Ok(common::send(
        address,
        Request::builder()
            .method(method)
            .uri(if path.starts_with("/%61pi") {
                path.to_owned()
            } else {
                format!("/api{path}")
            })
            .header("host", "mail.test")
            .header("origin", "http://mail.test")
            .header("content-type", "application/json")
            .header("x-request-id", admin::REQUEST)
            .header(
                "authorization",
                format!("Bearer {}", super::admin_token(user)),
            )
            .body(common::full(body.to_owned()))?,
    )
    .await)
}

async fn account_state(
    db: &tokio_postgres::Client,
    user: i64,
    approval: i64,
) -> Result<Value, BoxError> {
    let mut state = json!(snapshot(db, user).await?);
    if approval > 0 {
        let request = db
            .query_one(
                "SELECT to_jsonb(t)::text FROM approval_requests t WHERE id=$1",
                &[&approval],
            )
            .await?;
        state["approval"] = serde_json::from_str(request.get(0))?;
    }
    Ok(state)
}
fn refusal(action: &str, kind: &str, path: &str) -> Option<Value> {
    let (status, reason) = match (action, kind) {
        ("invite", "invalid") => (400, "invalid email format"),
        ("invite", "foreign") => return Some(admin::reducer(409, path, "BZ221", "conflict")),
        ("invite", "allowlist") => {
            let mut denied = check::problem(
                403,
                path,
                "invited domain is not in the guest invite allowlist",
            );
            denied["type"] = json!("BZ218");
            return Some(denied);
        }
        ("invite", "bad-profile") => (400, "invalid profileId"),
        ("reinvite", "null-expiry") => (400, "invalid JSON body"),
        ("revoke", "foreign") => (403, "forbidden"),
        ("revoke", "invalid") => (400, "invalid userId"),
        ("revoke", "repeat") => (404, "no pending invite for this guest"),
        ("revoke", "stale") => (409, "invitation changed; refresh before revoking"),
        ("revoke", "missing-expected") => (400, "expectedInviteId is required"),
        ("revoke", "bad-expected") => (400, "invalid expectedInviteId"),
        ("assign" | "transfer" | "reinvite", "foreign") => {
            return Some(admin::reducer(404, path, "BZ170", "notFound"))
        }
        ("transfer", "bad-json") => (400, "positive sponsorUserId is required"),
        ("enable" | "transfer", "repeat") | ("extend", "submicro-zero") => {
            return Some(admin::reducer(422, path, "BZ162", "unprocessable"))
        }
        ("assign", "missing-profile") => (400, "profileId is required"),
        (
            "extend",
            "invalid" | "missing-expiry" | "time-hour" | "time-comma" | "time-zone-hour"
            | "time-zone-minute" | "time-leap" | "time-lower-z",
        ) => (400, "expiresAt is required"),
        (
            _,
            "bad-public-url" | "profile-bad-url" | "bad-ttl" | "overflow-ttl" | "profile-overflow",
        ) => (500, "database error"),
        (_, "bad-json" | "bad-expiry") => (400, "invalid JSON body"),
        (_, "invalid" | "encoded-slash") => (400, "invalid id"),
        (_, "foreign") => (404, "guest not found"),
        _ => return None,
    };
    Some(check::problem(status, path, reason))
}

struct Change<'a, 'db> {
    id: i64,
    actor: i64,
    domain: i64,
    profile: i64,
    admin_email: &'a str,
    email: &'a str,
    kind: &'a str,
    action: &'a str,
    window: &'a admin::Window<'db>,
    expected: &'a mut Value,
    after: &'a Value,
    audit: &'a mut Vec<Value>,
}
impl Change<'_, '_> {
    async fn touch(&mut self) -> Result<Value, BoxError> {
        let at = self
            .window
            .timestamp(&self.after["guest_accounts"][0]["updated_at"])
            .await?;
        self.expected["guest_accounts"][0]["updated_at"] = at.clone();
        Ok(at)
    }
    async fn status(&mut self, sessions: &mut Vec<Value>) -> Result<(), BoxError> {
        let reason = format!("guest.{}", self.action);
        let status = match self.action {
            "disable" => "disabled",
            "enable" | "extend" => "active",
            "reinvite" => "invited",
            _ => return Err("guest transition".into()),
        };
        let mut event = admin::audit(self.actor, &reason, "user", self.id);
        let mut revoked = Value::Null;
        if matches!(self.action, "disable" | "reinvite") {
            let (entry, log, payload) =
                super::revocation(self.window, self.after, self.id, Some(self.actor), &reason)
                    .await?;
            revoked = entry["id"].clone();
            if self.expected["session_revocations"][0]["id"] == revoked {
                return Err("reused revocation".into());
            }
            self.expected["session_revocations"] = json!([entry]);
            sessions.push(payload);
            self.audit.push(log);
        }
        let at = self.touch().await?;
        self.expected["users"][0]["updated_at"] = at;
        self.expected["users"][0]["enabled"] = json!(status == "active");
        let g = &mut self.expected["guest_accounts"][0];
        event["before_state"] = json!({"status":g["status"],"expiresAt":g["expires_at"]});
        g["status"] = json!(status);
        if self.action == "extend" {
            g["expires_at"] = json!(if self.kind == "fractional" {
                "2100-11-01T04:00:00.123456+00:00"
            } else {
                "2100-11-01T12:00:00+00:00"
            });
        }
        event["after_state"] = json!({"status":status,"expiresAt":g["expires_at"],"sessionRevocationId":revoked,"liveEvictionTargets":0,"system":false});
        self.audit.push(event);
        Ok(())
    }
    async fn assign(&mut self) -> Result<(), BoxError> {
        let at = self.touch().await?;
        let assigned = self.kind != "null-profile";
        let target = if assigned {
            json!(self.profile)
        } else {
            Value::Null
        };
        self.expected["guest_accounts"][0]["profile_id"] = target.clone();
        self.expected["user_app_entitlements"]=Value::Array(["calendar","chat","contacts","drive","mail","meet","tasks"].iter().map(|&app|json!({"app":app,"enabled":assigned && app=="chat","user_id":self.id,"updated_by":self.actor,"updated_at":at})).collect());
        if !assigned || self.kind == "repeat" {
            return Ok(());
        }
        let mut event = admin::audit(self.actor, "guest.profile_set", "user", self.id);
        event["before_state"] = json!({"profileId":null});
        event["after_state"] = json!({"profileId":self.profile});
        self.audit.push(event);
        Ok(())
    }
    async fn decision(
        &mut self,
        reply: &admin::Reply,
        notices: &mut Vec<Value>,
        id: i64,
        approver: i64,
    ) -> Result<(), BoxError> {
        let deny = self.kind == "deny";
        let decision = if deny { "denied" } else { "approved" };
        let status = if deny { "denied" } else { "applied" };
        reply.expect(200, &json!({"status":status}))?;
        let row = &mut self.expected["approval"];
        row["status"] = json!(status);
        row["revision"] = json!(2);
        row["decided_by_user_id"] = json!(approver);
        row["decision_comment"] = json!("reviewed");
        row["decided_at"] = self
            .window
            .timestamp(&self.after["approval"]["decided_at"])
            .await?;
        let mut event = admin::audit(
            approver,
            &format!("approval_{decision}"),
            "approval_request",
            id,
        );
        event["notes"] = json!("reviewed");
        self.audit.push(event.clone());
        if !deny {
            event["action"] = json!("approval_applied");
            event["after_state"] = json!({"consumer_type":"guest.invite","guest_user_id":self.id,"invited_email":self.email,"requester":self.actor});
            self.audit.push(event);
        }
        notices.push(json!({"request_id":id,"status":decision}));
        Ok(())
    }
    async fn lifetime(&self, at: &Value, days: i32) -> Result<Value, BoxError> {
        let expires = at.as_str().ok_or("missing expiry")?;
        let valid:bool=self.window.db.query_one("SELECT $1::text::timestamptz-$2::integer*interval '24 hours' BETWEEN $3::text::timestamptz AND clock_timestamp()",&[&expires,&days,&self.window.started]).await?.get(0);
        if !valid {
            return Err("unexpected invitation lifetime".into());
        }
        Ok(at.clone())
    }
    async fn provision(&mut self, seed: &Value) -> Result<(), BoxError> {
        let at = self
            .window
            .timestamp(&self.after["users"][0]["updated_at"])
            .await?;
        if self.kind == "repeat" {
            self.expected["users"][0]["updated_at"] = at.clone();
            self.expected["guest_accounts"][0]["updated_at"] = at;
            return Ok(());
        }
        if self.id <= 0 || seed["id"] == self.id {
            return Err("guest ID not allocated".into());
        }
        // Reuse the seed's database defaults, including all nullable identity columns.
        let mut user = seed.clone();
        user["id"] = json!(self.id);
        user["display_name"] = json!(if self.action == "approval" {
            self.email
        } else {
            "Invited <Guest>"
        });
        user["enabled"] = json!(false);
        user["created_at"] = at.clone();
        user["updated_at"] = at.clone();
        self.expected["users"] = json!([user]);
        let expires = if self.kind.starts_with("profile") {
            self.lifetime(
                &self.after["guest_accounts"][0]["expires_at"],
                if self.kind == "profile-dst" { 2 } else { 10 },
            )
            .await?
        } else {
            Value::Null
        };
        self.expected["guest_accounts"] = json!([{"created_at":at,"expires_at":expires,"host_domain_id":self.domain,"invited_by":self.actor,"invited_by_email":self.admin_email,"invited_email":self.email,"profile_id":null,"sponsor_user_id":self.actor,"status":"invited","updated_at":at,"user_id":self.id}]);
        Ok(())
    }
    async fn issue(
        &mut self,
        reply: &admin::Reply,
        digest: &str,
        previous: Option<i64>,
    ) -> Result<i64, BoxError> {
        let current = self.after["guest_invites"]
            .as_array()
            .and_then(|rows| rows.iter().max_by_key(|r| r["id"].as_i64()))
            .ok_or("new invitation absent")?;
        let id = current["id"]
            .as_i64()
            .filter(|&id| id > previous.unwrap_or(0))
            .ok_or("invalid invite sequence")?;
        let at = self.window.timestamp(&current["created_at"]).await?;
        let expires = if self.kind == "profile-dst" {
            self.expected["guest_accounts"][0]["expires_at"].clone()
        } else {
            self.lifetime(&current["expires_at"], 7).await?
        };
        if let Some(old) = previous {
            let original = check::row_mut(&mut self.expected["guest_invites"], "id", &json!(old))?;
            let prior = self.after["guest_invites"]
                .as_array()
                .and_then(|rows| rows.iter().find(|r| r["id"] == old))
                .ok_or("prior invitation")?;
            if original["token_hash"] == digest {
                return Err("reused invite digest".into());
            }
            original["used_at"] = self.window.timestamp(&prior["used_at"]).await?;
            original["terminal_reason"] = json!("superseded");
            let mut event = admin::audit(self.actor, "guest.invite_supersede", "guest_invite", old);
            event["after_state"] = json!({"guestUserId":self.id.to_string(),"replacementInviteId":id.to_string(),"terminalReason":"superseded"});
            event["notes"] = json!("guest invite superseded by replacement");
            self.audit.push(event);
        }
        let invites = self.expected["guest_invites"]
            .as_array_mut()
            .ok_or("invitation collection")?;
        invites.push(json!({"created_at":at,"created_by":self.actor,"created_by_email":self.admin_email,"disclosure_accepted_at":null,"disclosure_version":null,"expires_at":expires,"guest_user_id":self.id,"host_domain_id":self.domain,"id":id,"terminal_reason":null,"token_hash":digest,"used_at":null}));
        let mut event = admin::audit(self.actor, "guest.invite_create", "guest_invite", id);
        let recorded_expiry = if self.kind == "profile-dst" {
            let actual =
                &self.window.audits.last().ok_or("guest invite audit")?["after_state"]["expiresAt"];
            let timestamp = |v: &Value| {
                v.as_str()
                    .ok_or("missing expiry")?
                    .parse::<jiff::Timestamp>()
                    .map_err(|_| "invalid expiry")
            };
            if timestamp(actual)? != timestamp(&expires)? {
                return Err("audit expiry differs across time zones".into());
            }
            actual.clone()
        } else {
            expires.clone()
        };
        event["after_state"] = json!({"expiresAt":recorded_expiry,"guestUserId":self.id.to_string(),"state":"pending"});
        event["notes"] = json!("guest invite created");
        self.audit.push(event);
        if self.action != "approval" {
            if self.kind == "delivery-fails" {
                check::reply(
                    reply.status,
                    &reply.headers,
                    &reply.bytes,
                    503,
                    Some("application/json"),
                )?;
                check::api_headers(&reply.headers, admin::REQUEST, &[])?;
                check::same(
                    "delivery outcome",
                    &json!({"code":"invite_delivery_unconfirmed","error":"invitation created; email delivery could not be confirmed","guestUserId":self.id,"inviteId":id.to_string(),"retryable":true}),
                    &reply.json()?,
                )?;
            } else {
                let wire = expires
                    .as_str()
                    .ok_or("expiry")?
                    .parse::<jiff::Timestamp>()?
                    .to_string();
                let mut body =
                    json!({"guestUserId":self.id,"inviteId":id.to_string(),"expiresAt":wire});
                if self.action == "invite" {
                    body["invitedEmail"] = json!(self.email);
                }
                reply.expect(202, &body)?;
            }
        }
        Ok(id)
    }
}

//! Guest account reads and shared fixtures.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::guests::GuestsRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

const FIXED: &str = "2026-10-01T12:00:00+00:00";
fn settings(domain: i64, edited: bool) -> Value {
    let name = if edited {
        "Created <one>"
    } else {
        "Profile <one>"
    };
    let apps = if edited {
        vec!["chat", "meet"]
    } else {
        vec!["chat"]
    };
    json!({"hostDomainId":domain,"name":name,"apps":apps,"canPost":!edited,"allowDownload":false,"allowMeetCreate":false,"allowMeetHost":false,"allowNativeShell":true,"canInitiateDm":false,"defaultExpiryDays":null,"historyFromJoin":true})
}

fn profile_body(domain: i64, edited: bool, id: i64, created: &Value, updated: &Value) -> Value {
    let mut body = settings(domain, edited);
    body["id"] = json!(id);
    body["createdAt"] = created.clone();
    body["updatedAt"] = updated.clone();
    body["assignedCount"] = json!(0);
    body
}

async fn contact(owner: &tokio_postgres::Client, user: i64) -> Result<(String, String), BoxError> {
    let row = owner
        .query_one("SELECT email,display_name FROM users WHERE id=$1", &[&user])
        .await?;
    Ok((row.get(0), row.get(1)))
}
pub async fn run(action: &str, kind: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("guests-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "guests1-admin").await?;
    let b = fixture::account(&owner, "guests1-other").await?;
    let (guest, guest_email) = seed_guest(&owner, &a).await?;
    let role:i64=owner.query_one("INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,ARRAY['guests.view','guests.manage'],$2) RETURNING id",&[&format!("guests1-{}",a.user),&a.domain]).await?.get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    let domain_name: String = owner
        .query_one("SELECT name FROM domains WHERE id=$1", &[&a.domain])
        .await?
        .get(0);
    let other_domain_name: String = owner
        .query_one("SELECT name FROM domains WHERE id=$1", &[&b.domain])
        .await?
        .get(0);
    let profile:i64=owner.query_one("INSERT INTO guest_profiles(host_domain_id,name,apps,created_at,updated_at) VALUES($1,'Profile <one>',ARRAY['chat'],'2026-10-01T12:00:00Z','2026-10-01T12:00:00Z') RETURNING id",&[&a.domain]).await?.get(0);
    if kind == "foreign" {
        owner
            .execute(
                "UPDATE admin_role_groups SET domain_scope=$2 WHERE id=$1",
                &[&role, &b.domain],
            )
            .await?;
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

    let result = async {
        let adapter = {
            let __tx_app = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).map_err(|e| e.0)?;
            let __tx_worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4).map_err(|e| e.0)?;
            GuestsRoute {
                tx_factory: crate::common::tx_factory_with(&__tx_app, &__tx_worker),
                exec: __tx_app,
                worker: __tx_worker,
                keys: Arc::new(common::recovery_keys()),
                issuer: "mailserver".into(),
                lifecycle: None,
                delivery: None,
            }
        };

        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(adapter),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let path = if action == "sponsors" {
            "/admin/guests/{id}/sponsor-options"
        } else if action == "guest-get" {
            "/admin/guests/{id}"
        } else if action == "guests-list" {
            "/admin/guests"
        } else if action == "profile-domains" {
            "/admin/guest-profile-domains"
        } else if action == "profile-get" {
            "/admin/guest-profiles/{id}"
        } else {
            "/admin/guest-profiles"
        };
        let external_path = path.replace(
            "{id}",
            &if kind == "invalid" {
                "bad".into()
            } else if matches!(action, "guest-get" | "sponsors") {
                guest.to_string()
            } else {
                profile.to_string()
            },
        );
        let uri = format!(
            "/api{external_path}{}",
            if kind == "invalid"
                && matches!(action, "profiles-list" | "profile-domains" | "guests-list")
            {
                "?ignored=bad"
            } else {
                ""
            }
        );
        let uri = if kind.starts_with("long-query") {
            format!("{uri}?q={}", "x".repeat(201))
        } else {
            uri
        };

        let (email, display) = contact(&owner, a.user).await?;
        let window = admin::Window::open(&db, &owner).await?;
        let response = common::send(
            address,
            Request::get(uri)
                .header("host", "mail.test")
                .header("x-request-id", admin::REQUEST)
                .header("authorization", format!("Bearer {}", admin_token(a.user)))
                .body(common::full(""))?,
        )
        .await;

        let reply = admin::Reply::read(response).await?;
        let window = window.collect().await?;
        let profile_value = profile_body(a.domain, false, profile, &json!(FIXED), &json!(FIXED));
        let mut guest_value = json!({"id":guest,"status":"active","createdAt":FIXED,"expiresAt":"2099-11-01T12:00:00+00:00","profileId":null,"updatedAt":FIXED,"displayName":"Guest <one>","profileName":null,"invitedEmail":guest_email,"pendingInvite":false,"sponsorUserId":a.user,"effectiveStatus":"active","channelGrantCount":0,"sponsorDisplayName":display,"sponsorNeedsReview":false});
        match (action, kind) {
            ("profile-get" | "guest-get" | "sponsors", "invalid") => {
                reply.problem(&check::problem(400, &external_path, "invalid id"))?
            }
            ("sponsors", key) if key.starts_with("long-query") => {
                reply.problem(&check::problem(400, &external_path, "q is too long"))?
            }
            ("profile-get", "foreign") => {
                reply.problem(&admin::reducer(404, &external_path, "BZ170", "notFound"))?
            }
            ("guest-get", "foreign") => {
                reply.problem(&check::problem(404, &external_path, "guest not found"))?
            }
            ("profiles-list" | "guests-list" | "sponsors", "foreign") => {
                reply.expect(200, &json!([]))?
            }
            ("profile-domains", "foreign") => {
                reply.expect(200, &json!([{"id":b.domain,"name":other_domain_name}]))?
            }
            ("profile-domains", _) => {
                reply.expect(200, &json!([{"id":a.domain,"name":domain_name}]))?
            }
            ("profile-get", _) => reply.expect(200, &profile_value)?,
            ("profiles-list", _) => reply.expect(200, &json!([profile_value]))?,
            ("guests-list", _) => reply.expect(200, &json!([guest_value]))?,
            ("sponsors", _) => reply.expect(
                200,
                &json!([{"id":a.user,"displayName":display,"email":email}]),
            )?,
            ("guest-get", _) => {
                guest_value["invitedBy"] = json!(a.user);
                guest_value["invitedByEmail"] = json!(email);
                guest_value["inviteHistory"] = json!([]);
                guest_value["inviteHistoryHasMore"] = json!(false);
                guest_value["pendingInvite"] = Value::Null;
                guest_value["channelGrants"] = json!([]);
                guest_value["appEntitlements"] = json!({"calendar":false,"chat":false,"contacts":false,"drive":false,"mail":false,"meet":false,"tasks":false});
                reply.expect(200, &guest_value)?;
            }
            _ => return Err("unknown guest operation".into()),
        }
        window.verify(&[], &[])?;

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
        .execute("DELETE FROM guest_profiles WHERE id=$1", &[&profile])
        .await?;
    owner
        .execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.guest_accounts'",
            &[&enabled],
        )
        .await?;
    owner
        .execute("DELETE FROM users WHERE id=$1", &[&guest])
        .await?;
    common::remove_blob_account(&owner, &a).await?;
    common::remove_blob_account(&owner, &b).await?;
    result
}
fn admin_token(user: i64) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use p256::ecdsa::{signature::Signer, SigningKey};
    let source = common::recovery_token(user);
    let fields = source.split('.').collect::<Vec<_>>();
    let mut claims: Value =
        serde_json::from_slice(&URL_SAFE_NO_PAD.decode(fields[1]).unwrap()).unwrap();
    claims["admin"] = json!(true);
    claims["perms"] = json!(["forged.permission"]);
    let payload = URL_SAFE_NO_PAD.encode(claims.to_string());
    let key = SigningKey::from_slice(&[0x11; 32]).unwrap();
    let signature: p256::ecdsa::Signature = key.sign(format!("{}.{payload}", fields[0]).as_bytes());
    format!(
        "{}.{payload}.{}",
        fields[0],
        URL_SAFE_NO_PAD.encode(signature.to_bytes())
    )
}
pub mod writes;

pub async fn seed_guest(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
) -> Result<(i64, String), BoxError> {
    seed_guest_state(c, a, "active").await
}
pub async fn seed_guest_state(
    c: &tokio_postgres::Client,
    a: &fixture::Account,
    state: &str,
) -> Result<(i64, String), BoxError> {
    let email: String = c
        .query_one(
            "SELECT 'guests1-'||gen_random_uuid()::text||'@outside.test'",
            &[],
        )
        .await?
        .get(0);
    let id:i64=c.query_one("WITH u AS(INSERT INTO users(username,email,domain_id,display_name,enabled) SELECT $1,$1,id,'Guest <one>',($4='active') FROM domains WHERE name='guest.invalid' RETURNING id), g AS(INSERT INTO guest_accounts(user_id,invited_email,invited_by,invited_by_email,sponsor_user_id,host_domain_id,status,expires_at,created_at,updated_at) SELECT u.id,$1,$2,(SELECT email FROM users WHERE id=$2),$2,$3,$4,'2099-11-01T12:00:00Z','2026-10-01T12:00:00Z','2026-10-01T12:00:00Z' FROM u RETURNING user_id) SELECT user_id FROM g",&[&email,&a.user,&a.domain,&state]).await?.get(0);
    Ok((id, email))
}
pub mod domains;
pub mod mail;
pub mod mutations;
pub mod submit;

pub mod worker;
/// Match the full revocation, its durable audit entry and its channel payload.
async fn revocation(
    window: &admin::Window<'_>,
    after: &Value,
    guest: i64,
    actor: Option<i64>,
    reason: &str,
) -> Result<(Value, Value, Value), BoxError> {
    let data = after["session_revocations"]
        .as_array()
        .and_then(|rows| rows.iter().max_by_key(|r| r["id"].as_i64()))
        .ok_or("revocation missing")?;
    let id = data["id"]
        .as_i64()
        .filter(|&n| n > 0)
        .ok_or("session revocation id")?;
    let at = window.timestamp(&data["not_before"]).await?;
    let until = data["expires_at"].as_str().ok_or("session expiry")?;
    if !window.db.query_one("SELECT $1::text::timestamptz - interval '31 days' BETWEEN $2::text::timestamptz AND clock_timestamp()",&[&until,&window.started]).await?.get::<_,bool>(0){
        return Err("incorrect revocation lifetime".into());
    }
    let mut entry = json!({"scope":"all","family_id":null,"jti":null,"user_id":guest,"not_before":at,"expires_at":until});
    let payload = entry.clone();
    let mut audit = admin::audit(
        actor.unwrap_or_default(),
        "revoke_user_sessions",
        "user",
        guest,
    );
    audit["user_id"] = json!(actor);
    audit["after_state"] = payload.clone();
    entry["created_at"] = at;
    entry["created_by"] = json!(actor);
    entry["reason"] = json!(reason);
    entry["id"] = json!(id);
    Ok((entry, audit, payload))
}

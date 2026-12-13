//! Directory policy and conflict checks over HTTP and committed database state.
use crate::admin_cases as admin;
use crate::common::{self, BoxError};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_admin_adapters::directory_sync::DirectorySyncRoute;
use setjoin_conformance::{check, fixture, harness::Db};
use setjoin_http_adapters::TrustedProxies;
use setjoind::{Config, Gateway, RouteTable};
use std::sync::Arc;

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

fn route(action: &str) -> (&'static str, &'static str) {
    match action {
        "config" => ("GET", "/admin/ad/config"),
        "sync-log" => ("GET", "/admin/ad/sync-log"),
        "ldap-config" => ("GET", "/admin/ldap/config"),
        "ldap-sync-log" => ("GET", "/admin/ldap/sync-log"),
        "conflicts" => ("GET", "/admin/ad/conflicts"),
        "resolve" => ("POST", "/admin/ad/conflicts/{id}/resolve"),
        "resolve-all" => ("POST", "/admin/ad/conflicts/resolve-all"),
        "policy-get" => ("GET", "/admin/ad/field-policy"),
        "policy-set" => ("PUT", "/admin/ad/field-policy"),
        "principal" => ("POST", "/admin/ad/principal"),
        _ => panic!("unknown F02 action {action}"),
    }
}

async fn rows(c: &tokio_postgres::Client, sql: &str, ids: &[i64]) -> Result<Vec<Value>, BoxError> {
    c.query(sql, &[&ids])
        .await?
        .iter()
        .map(|r| serde_json::from_str(&r.get::<_, String>(0)).map_err(Into::into))
        .collect()
}
async fn snapshot(
    c: &tokio_postgres::Client,
    users: &[i64],
    mailboxes: &[i64],
) -> Result<Value, BoxError> {
    Ok(json!({
        "conflicts": rows(c, "SELECT to_jsonb(s)::text FROM sync_conflicts s WHERE user_id=ANY($1) ORDER BY id", users).await?,
        "policy": rows(c, "SELECT to_jsonb(p)::text FROM field_policy p WHERE user_id=ANY($1) ORDER BY user_id,field", users).await?,
        "principal": rows(c, "SELECT jsonb_build_object('id',id,'krb5',krb5_principal)::text FROM users WHERE id=ANY($1) ORDER BY id", users).await?,
        "state": rows(c, "SELECT jsonb_build_object('mailbox',id,'email',jmap_email_state,'tags',jmap_mailbox_state)::text FROM mailboxes WHERE id=ANY($1) ORDER BY id", mailboxes).await?,
    }))
}

/// Cases share fixed fixture keys and global windows (audit id, receipts), so they run one at a time.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn run(action: &str, label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    run_inner(action, label).await
}

async fn run_inner(action: &str, label: &str) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("dirsync-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "dirsync1-admin").await?;
    let b = fixture::account(&owner, "dirsync1-other").await?;
    let unique: String = owner
        .query_one("SELECT replace(gen_random_uuid()::text,'-','')", &[])
        .await?
        .get(0);
    let target_email = format!(
        "dirsync1-target-{unique}@{}",
        fixture_domain(&owner, a.domain).await?
    );
    let target: i64 = owner
        .query_one(
            "INSERT INTO users(username,email,domain_id,display_name,password_hash) VALUES($1,$1,$2,'Target <one>','x') RETURNING id",
            &[&target_email, &a.domain],
        )
        .await?
        .get(0);
    // Grant shapes: global admin, scoped to the other domain, or revoked.
    let (permissions, scope): (Vec<&str>, Option<i64>) = match (action, label) {
        ("config" | "ldap-config" | "policy-get", "foreign") => (vec![], None),
        (_, "foreign" | "scoped-foreign") => (vec!["users.read", "identity.write"], Some(b.domain)),
        _ => (vec!["users.read", "identity.write"], None),
    };
    let role: i64 = owner
        .query_one(
            "INSERT INTO admin_role_groups(name,permissions,domain_scope) VALUES($1,$2,$3) RETURNING id",
            &[&format!("dirsync1-{}", a.user), &permissions, &scope],
        )
        .await?
        .get(0);
    owner
        .execute(
            "INSERT INTO admin_role_assignments(user_id,role_group_id,granted_by) VALUES($1,$2,$1)",
            &[&a.user, &role],
        )
        .await?;
    // Deterministic rows, removed with the fixture.
    let conflict = |user: i64,
                    source: &'static str,
                    resolved: bool,
                    field: &'static str,
                    detected: &'static str| {
        let query = "INSERT INTO sync_conflicts(user_id,field,local_value,remote_value,source,detected_at,resolved_at,resolution) VALUES($1,$2,'local <v>','remote & v',$3,$5::text::timestamptz,CASE WHEN $4 THEN '2026-10-01T12:30:00Z'::timestamptz END,CASE WHEN $4 THEN 'kept_local' END) RETURNING id";
        let owner = &owner;
        async move {
            Ok::<i64, BoxError>(
                owner
                    .query_one(query, &[&user, &field, &source, &resolved, &detected])
                    .await?
                    .get(0),
            )
        }
    };
    let c1 = conflict(
        target,
        "ad",
        false,
        "displayName",
        "2026-10-01T12:00:01.25Z",
    )
    .await?;
    let c2 = conflict(b.user, "ad", false, "title", "2026-10-01T12:00:02.5Z").await?;
    let _c3 = conflict(target, "ad", true, "phone", "2026-10-01T12:00:03Z").await?;
    let _c4 = conflict(target, "ldap", false, "mail", "2026-10-01T12:00:04Z").await?;
    owner.execute("INSERT INTO field_policy(user_id,field,policy,set_at) VALUES($1,'title','local_only','2026-10-01T12:00:00Z'),($1,'phone','local_only','2026-10-01T12:00:00Z')", &[&target]).await?;
    owner
        .execute(
            "UPDATE users SET krb5_principal='old@CORP.EXAMPLE' WHERE id=$1",
            &[&target],
        )
        .await?;
    let ledger_swap = action == "ldap-sync-log";
    let logs: Vec<i64> = if action == "sync-log" || ledger_swap {
        let mut out = vec![];
        for (source, checked, error, details, at) in [
            (
                "ad",
                3,
                None,
                r#"{"zeta": "<a&b>", "alpha": [1, 2.50, true], "nested": {"k": null}}"#,
                "2026-10-01T12:00:00.5Z",
            ),
            (
                "ad",
                7,
                Some("boom"),
                r#"{"error": "x"}"#,
                "2026-10-01T11:00:00Z",
            ),
            ("ldap", 9, None, r#"{}"#, "2026-10-01T13:00:00Z"),
        ] {
            // The LDAP ledger case seeds the mirror image: its rows are the LDAP ones.
            let source = if ledger_swap {
                if source == "ad" {
                    "ldap"
                } else {
                    "ad"
                }
            } else {
                source
            };
            out.push(owner.query_one("INSERT INTO identity_sync_log(sync_at,source,users_checked,users_created,users_updated,users_disabled,fields_skipped,duration_ms,error,details) VALUES($4::text::timestamptz,$1,$2,1,2,3,4,2500,$3,$5::text::jsonb) RETURNING id", &[&source, &checked, &error, &at, &details]).await?.get(0));
        }
        out
    } else {
        vec![]
    };
    let ldap = action == "ldap-config";
    let scope_sql = if ldap {
        "key LIKE 'ldap_sync_%'"
    } else {
        "key LIKE 'ad_sync_%' OR key LIKE 'enable_%_reset'"
    };
    let saved_config = owner
        .query(
            &format!(
                "SELECT key,value::text,encrypted,description FROM system_config WHERE {scope_sql}"
            ),
            &[],
        )
        .await?;
    let config_keys: &[&str] = if ldap {
        &[
            "ldap_sync_host",
            "ldap_sync_password_enc",
            "ldap_sync_port",
            "ldap_sync_null",
            "ldap_sync_number",
            "ldap_sync_tls",
        ]
    } else {
        &[
            "ad_sync_domain",
            "ad_sync_password_enc",
            "ad_sync_interval_min",
            "ad_sync_null",
            "ad_sync_number",
            "enable_dirsync1_reset",
        ]
    };
    if action == "config" || ldap {
        owner
            .execute(&format!("DELETE FROM system_config WHERE {scope_sql}"), &[])
            .await?;
        let seed: [(&str, &str, bool); 6] = if ldap {
            [
                ("ldap_sync_host", r#""ldap.<example>""#, false),
                ("ldap_sync_password_enc", r#""v1.ciphertext""#, true),
                ("ldap_sync_port", r#""636""#, false),
                ("ldap_sync_null", "null", false),
                ("ldap_sync_number", "5", false),
                ("ldap_sync_tls", r#""true""#, false),
            ]
        } else {
            [
                ("ad_sync_domain", r#""corp.<example>""#, false),
                ("ad_sync_password_enc", r#""v1.ciphertext""#, true),
                ("ad_sync_interval_min", r#""30""#, false),
                ("ad_sync_null", "null", false),
                ("ad_sync_number", "5", false),
                ("enable_dirsync1_reset", r#""true""#, false),
            ]
        };
        for (key, value, encrypted) in seed {
            owner
                .execute(
                    "INSERT INTO system_config(key,value,encrypted) VALUES($1,$2::text::jsonb,$3)",
                    &[&key, &value, &encrypted],
                )
                .await?;
        }
    }
    let audit_start: i64 = owner
        .query_one("SELECT COALESCE(max(id),0) FROM admin_audit_log", &[])
        .await?
        .get(0);
    let receipts = owner
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F02'",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();

    let result = async {
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let worker_exec = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 4)
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let adapter = DirectorySyncRoute {
            tx_factory: crate::common::tx_factory_with(&exec, &Some(&worker_exec)),
            exec,
            worker: Some(worker_exec),
            keys: Arc::new(common::recovery_keys()),
            issuer: "mailserver".into(),
            ldap: None,
            ad: None,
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
        let (method, pattern) = route(action);
        // Request shape per case; mutators repeat the committed request once first.
        let mut path = pattern.replace(
            "{id}",
            &if label == "invalid" {
                "bad".into()
            } else {
                c1.to_string()
            },
        );
        let mut query = String::new();
        let mut body = String::new();
        match action {
            "resolve" | "resolve-all" => {
                body = if label == "invalid" && action == "resolve-all" {
                    r#"{"resolution":"nope"}"#.into()
                } else if label == "bad-resolution" {
                    r#"{"resolution":"merge"}"#.into()
                } else if label == "accept" {
                    r#"{"resolution":"accept_remote"}"#.into()
                } else {
                    r#"{"resolution":"keep_local"}"#.into()
                }
            }
            "policy-set" => {
                body = match label {
                    "invalid" => "{\"userId\":".into(),
                    "managed" => {
                        json!({"userId":target,"field":"title","policy":"ad_managed"}).to_string()
                    }
                    "krb5-managed" => {
                        json!({"userId":target,"field":"krb5_principal","policy":"ad_managed"})
                            .to_string()
                    }
                    "bad-policy" => {
                        json!({"userId":target,"field":"title","policy":"nope"}).to_string()
                    }
                    "folded" => {
                        json!({"USERID":target,"FIELD":"displayName","Policy":"local_only"}).to_string()
                            + " trailing"
                    }
                    _ => {
                        json!({"userId":target,"field":"displayName","policy":"local_only"}).to_string()
                    }
                }
            }
            "principal" => {
                body = match label {
                    "invalid" => json!({"userId":0,"krb5Principal":"x@CORP"}).to_string(),
                    "blank" => json!({"userId":target,"krb5Principal":" \t "}).to_string(),
                    "missing-user" => json!({"userId":99_999_999,"krb5Principal":"x@CORP"}).to_string(),
                    _ => json!({"userId":target,"krb5Principal":" alice@CORP.EXAMPLE "}).to_string(),
                }
            }
            "policy-get" => {
                query = if label == "invalid" {
                    String::new()
                } else {
                    format!("user_id={target}")
                }
            }
            "sync-log" | "ldap-sync-log" => {
                query = match label {
                    "invalid" => "limit=abc".into(),
                    "limit" => "limit=1".into(),
                    _ => String::new(),
                }
            }
            "conflicts" | "config" | "ldap-config" => {
                query = if label == "invalid" {
                    "x=%zz&limit=abc;1".into()
                } else {
                    String::new()
                }
            }
            _ => {}
        }
        if action == "policy-get" && label == "success" {
            query = format!("user_id={target}");
        }
        if !query.is_empty() {
            path = format!("{path}?{query}");
        }
        let send = |body: String| {
            let uri = format!("/api{}", path.replace("{id}", "x"));
            let token = admin_token(a.user);
            async move {
                Ok::<_, BoxError>(
                    common::send(
                        address,
                        Request::builder()
                            .method(method)
                            .uri(uri)
                            .header("host", "mail.test")
                            .header("origin", "http://mail.test")
                            .header("content-type", "application/json")
                            .header("x-request-id", admin::REQUEST)
                            .header("authorization", format!("Bearer {token}"))
                            .body(common::full(body))?,
                    )
                    .await,
                )
            }
        };
        let users = [target, a.user, b.user];
        let mailboxes = [a.mailbox, b.mailbox];

        let other_email: String = owner
            .query_one("SELECT email FROM users WHERE id=$1", &[&b.user])
            .await?
            .get(0);
        let count = if label == "repeat" { 2 } else { 1 };
        for step in 0..count {
            let label = if label == "repeat" && step == 0 {
                "success"
            } else {
                label
            };
            let mut expected = snapshot(&owner, &users, &mailboxes).await?;
            let window = admin::Window::open(&db, &owner).await?;
            let reply = admin::Reply::read(send(body.clone()).await?).await?;
            let window = window.collect().await?;
            let mut after = snapshot(&owner, &users, &mailboxes).await?;
            let mut audit = vec![];
            let mut notices = vec![];

            let denied = matches!(
                (action, label),
                ("config" | "ldap-config" | "policy-get", "foreign")
            );
            let failure=match (action,label){
      _ if denied=>{
       audit.push(admin::denied(pattern,"users.read|identity.write|access.policy_read|access.policy_write"));
       Some((403,"Forbidden"))
      }
      ("config"|"ldap-config"|"conflicts","invalid")=>Some((400,"invalid URL encoding")),
      ("sync-log"|"ldap-sync-log","invalid")=>Some((400,"invalid limit")),
      ("policy-get","invalid")=>Some((400,"user_id required")),
      ("policy-get","scoped-foreign")|("policy-set"|"principal","foreign")=>Some((403,"target user not within your administrative scope")),
      ("resolve","invalid")=>Some((400,"invalid conflict id")),
      ("resolve","repeat"|"foreign")=>Some((404,"conflict not found")),
      ("resolve","bad-resolution")|("resolve-all","invalid")=>Some((400,"resolution must be keep_local or accept_remote")),
      ("policy-set","invalid"|"folded")=>Some((400,"invalid JSON")),
      ("policy-set","bad-policy")=>Some((400,"policy must be local_only or ad_managed")),
      ("policy-set","krb5-managed")=>Some((400,"krb5_principal is the SSO identity and is always local-only; directory sync can never manage it")),
      ("principal","invalid")=>Some((400,"userId required")),
      ("principal","blank")=>Some((400,"krb5Principal required")),
      ("principal","missing-user")=>Some((404,"user not found")),
      _=>None,
     };
            if let Some((status, detail)) = failure {
                reply.problem(&check::problem(status, "", detail))?;
            } else {
                match action{
       "config"=>reply.expect(200,&json!({"ad_sync_domain":"corp.<example>","ad_sync_interval_min":"30","ad_sync_null":"","ad_sync_number":"5","ad_sync_password_enc":"[ENCRYPTED]"}))?,
       "ldap-config"=>reply.expect(200,&json!({"ldap_sync_host":"ldap.<example>","ldap_sync_null":"","ldap_sync_number":"5","ldap_sync_password_enc":"[ENCRYPTED]","ldap_sync_port":"636","ldap_sync_tls":"true"}))?,
       "sync-log"|"ldap-sync-log"=>{
        let source=if ledger_swap{"ldap"}else{"ad"};
        let entry=|checked:i32,errors:i32,at:&str,details:Value|json!({"source":source,"checked":checked,"created":1,"updated":2,"disabled":3,"skipped":4,"errors":errors,"durationSeconds":2,"syncedAt":at,"details":details});
        let mut entries=vec![entry(3,0,"2026-10-01T12:00:00.5Z",json!({"zeta":"<a&b>","alpha":[1,2.5,true],"nested":{"k":null}}))];
        if label!="limit"{entries.push(entry(7,1,"2026-10-01T11:00:00Z",json!({"error":"x"})));}
        if label=="foreign"{entries.clear();}
        reply.expect(200,&json!(entries))?;
       }
       "conflicts"=>{
        let item=|id:i64,user:i64,email:&str,field:&str,detected:&str|json!({"detectedAt":detected,"email":email,"field":field,"id":id,"localValue":"local <v>","remoteValue":"remote & v","userId":user});
        let mut conflicts=vec![item(c2,b.user,&other_email,"title","2026-10-01T12:00:02.5Z")];
        if label!="foreign"{conflicts.push(item(c1,target,&target_email,"displayName","2026-10-01T12:00:01.25Z"));}
        reply.expect(200,&json!(conflicts))?;
       }
       "policy-get"=>reply.expect(200,&json!({"phone":"local_only","title":"local_only"}))?,
       "resolve"|"resolve-all"=>{
        reply.empty(204)?;
        let bulk=action=="resolve-all";
        let ids=match (bulk,label){
         (_, "repeat")=>vec![],
         (true,"foreign")=>vec![c2],
         (true,_)=>vec![c1,c2],
         _=>vec![c1],
        };
        let resolution=if label=="accept"{"accepted_remote"}else{"kept_local"};
        for id in &ids{
         let value=json!(id);
         let row=check::row_mut(&mut expected["conflicts"],"id",&value)?;
         row["resolution"]=json!(resolution);
         row["resolved_by"]=json!(a.user);
         let got=check::row_mut(&mut after["conflicts"],"id",&value)?;
         row["resolved_at"]=window.timestamp(&got["resolved_at"]).await?;
        }
        if bulk && !ids.is_empty(){
         let mut event=admin::audit(a.user,"ad_conflict_resolve_all","sync_conflict",c1);
         event["target_id"]=Value::Null;
         event["after_state"]=json!({"count":ids.len(),"resolution":resolution});
         audit.push(event);
        }else if !bulk{
         let mut event=admin::audit(a.user,"ad_conflict_resolve","sync_conflict",c1);
         event["after_state"]=json!({"user_id":target,"field":"displayName","resolution":resolution});
         audit.push(event);
        }
       }
       "policy-set"=>{
        reply.empty(204)?;
        if label=="managed"{
         let mut event=admin::audit(a.user,"ad_field_policy_clear","user",target);
         event["before_state"]=json!({"field":"title","policy":"local_only"});
         event["after_state"]=json!({"field":"title","policy":"ad_managed"});
         audit.push(event);
         expected["policy"].as_array_mut().ok_or("policy rows")?.retain(|r|r["field"]!="title");
        }else{
         let field="displayName";
         let got=check::row_mut(&mut after["policy"],"field",&json!(field))?;
         let at=window.timestamp(&got["set_at"]).await?;
         let row=json!({"user_id":target,"field":field,"policy":"local_only","set_at":at,"set_by":a.user});
         if step==0{expected["policy"].as_array_mut().ok_or("policies")?.insert(0,row);}
         else{*check::row_mut(&mut expected["policy"],"field",&json!(field))?=row;}
         let mut event=admin::audit(a.user,"ad_field_policy_set","user",target);
         event["after_state"]=json!({"field":field,"policy":"local_only"});
         audit.push(event);
        }
       }
       "principal"=>{
        reply.empty(204)?;
        let new="alice@CORP.EXAMPLE";
        let row=check::row_mut(&mut expected["principal"],"id",&json!(target))?;
        let old=row["krb5"].take();
        row["krb5"]=json!(new);
        let mut event=admin::audit(a.user,"ad_krb5_principal_change","user",target);
        event["before_state"]=json!({"krb5_principal":old});
        event["after_state"]=json!({"krb5_principal":new});
        event["ip"]=json!("127.0.0.1");
        audit.push(event);
        let at=window.timestamp(&window.alerts.first().ok_or("principal event")?["at"]).await?;
        notices.push(json!({"actor_id":a.user,"at":at,"kind":"ad_krb5_principal_change","new_principal":new,"old_principal":old,"user_id":target}));
       }
       _=>return Err("unexpected directory action".into())
      }
            }
            check::same("directory state", &expected, &after)?;
            window.verify(&audit, &notices)?;
        }

        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let text = String::from_utf8(common::body_bytes(metrics).await.to_vec())?;
        if !setjoin_conformance::active_metrics(&text) {
            return Err("invalid host metrics".into());
        }
        server.abort();
        Ok::<_, BoxError>(())
    }
    .await;
    // Cleanup runs on every path and touches only this case's rows.
    owner.batch_execute(&format!("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM admin_audit_log WHERE id>{audit_start}; COMMIT;")).await?;
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F02' AND operation_id::text<>ALL($1)", &[&receipts]).await?;
    if action == "config" || ldap {
        owner
            .execute(
                "DELETE FROM system_config WHERE key=ANY($1)",
                &[&config_keys
                    .iter()
                    .map(|k| k.to_string())
                    .collect::<Vec<_>>()],
            )
            .await?;
        for row in &saved_config {
            owner.execute("INSERT INTO system_config(key,value,encrypted,description) VALUES($1,$2::text::jsonb,$3,$4) ON CONFLICT (key) DO NOTHING", &[&row.get::<_, String>(0), &row.get::<_, String>(1), &row.get::<_, bool>(2), &row.get::<_, Option<String>>(3)]).await?;
        }
    }
    owner
        .execute("DELETE FROM identity_sync_log WHERE id=ANY($1)", &[&logs])
        .await?;
    owner
        .execute("DELETE FROM users WHERE id=$1", &[&target])
        .await?;
    owner.execute("UPDATE admin_role_assignments SET expires_at=now()-interval '1 hour' WHERE role_group_id=$1", &[&role]).await?;
    owner
        .execute(
            "DELETE FROM admin_role_assignments WHERE role_group_id=$1",
            &[&role],
        )
        .await?;
    owner
        .execute("DELETE FROM admin_role_groups WHERE id=$1", &[&role])
        .await?;
    common::remove_blob_account(&owner, &a).await?;
    common::remove_blob_account(&owner, &b).await?;
    result
}

async fn fixture_domain(c: &tokio_postgres::Client, id: i64) -> Result<String, BoxError> {
    Ok(c.query_one("SELECT name FROM domains WHERE id=$1", &[&id])
        .await?
        .get(0))
}

//! Browser login reaches the decoder after connection and forwarded-header CSRF derivation.
use http_body_util::BodyExt;
use hyper::Request;
use setjoin_auth::{body, AuthServer, ConnectionMeta};

#[tokio::test]
async fn browser_login_uses_direct_tls_and_sanitizes_forwarded_host() {
    let db =
        setjoin_conformance::harness::Db::for_case("IDLOGIN2-csrf").expect("TEST_DB_DSN required");
    let c=db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    let flags: String = c.query_one("SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]')::text FROM feature_toggles t WHERE key=ANY($1::text[])", &[&vec!["feature.rate_limit","feature.conditional_access","feature.device_trust_enforcement"]]).await.unwrap().get(0);
    c.batch_execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false),('feature.conditional_access',false),('feature.device_trust_enforcement',false) ON CONFLICT(key) DO UPDATE SET enabled=false").await.unwrap();
    let server = AuthServer::new_with_worker(
        setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).unwrap(),
        setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2).unwrap(),
    )
    .with_threat_gate(db.worker_dsn())
    .await
    .unwrap();
    // Each accepted origin proceeds to the deliberately malformed JSON.
    // Include equivalent bracketed IPv6 origins with and without default port.
    for (tls,proto,host,request_host,origin,allowed) in [
        (true,"","","mail.test","https://mail.test",true),
        (true,"garbage","","mail.test","https://mail.test",true),
        (true," httpS ","","mail.test","https://mail.test",true),
        (false,"https","bad.example,mail.test","mail.test","https://mail.test",true),
        (false,"https","bad host","mail.test","https://mail.test",true),
        (false,"https","mail.test/evil","mail.test","https://mail.test",true),
        (false,"https","mail.test","mail.test","https://mail.test",true),
        (false,"https","","[::1]","https://[::1]:443",true),
        (false,"https","","[::1]:443","https://[::1]",true),
        (false,"https","","[::1]:443","https://[::1]:443",true),
        (false,"https","","[::1]:8443","https://[::1]",false),
        (false,"http","","mail.test","https://mail.test",false),
        (true,"","foreign.test","mail.test","https://mail.test",false),
    ] {
        let mut req=Request::post("/auth/login")
            .header("host",request_host)
            .header("origin",origin)
            .header("x-forwarded-proto", proto)
            .header("x-forwarded-host", host)
            .body(body("{"))
            .unwrap();
        req.extensions_mut().insert(ConnectionMeta {
            peer: "127.0.0.1:12345".parse().unwrap(),
            tls,
        });
        let resp = server.handle(req).await;
        let expected=if allowed{400}else{403};
        assert_eq!(resp.status(),expected);
        use setjoin_conformance::check;
        check::header(resp.headers(),"content-type",Some("application/problem+json")).unwrap();
        check::header(resp.headers(),"cache-control",allowed.then_some("no-store")).unwrap();
        check::header(resp.headers(),"set-cookie",None).unwrap();
        let body=resp.into_body().collect().await.unwrap().to_bytes();
        let wanted=if allowed{check::problem(400,"/auth/login","invalid JSON")}else{
            crate::common::http::csrf(false).1
        };
        check::same("login origin",&wanted,&serde_json::from_slice(&body).unwrap()).unwrap();
    }
    c.batch_execute("DELETE FROM feature_toggles WHERE key IN ('feature.rate_limit','feature.conditional_access','feature.device_trust_enforcement')").await.unwrap();
    c.execute("INSERT INTO feature_toggles SELECT * FROM jsonb_populate_recordset(NULL::feature_toggles,$1::text::jsonb)",&[&flags]).await.unwrap();
}

#[tokio::test]
async fn browser_login_credentials_over_direct_tls_and_malformed_forwarded_host() {
    use serde_json::{json, Value};
    use setjoin_conformance::{check,fixture, harness::Db};
    let db = Db::for_case("IDLOGIN2-csrf-success").unwrap();
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    crate::common::signing_key(&c).await;
    let a = fixture::account(&c, "idlogin2-csrf").await.unwrap();
    let email: String = c
        .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
        .await
        .unwrap()
        .get(0);
    c.execute(
        "UPDATE users SET password_hash=$1,mfa_exempt=true WHERE id=$2",
        &[&bcrypt::hash("Password1!", 4).unwrap(), &a.user],
    )
    .await
    .unwrap();
    let flags:String=c.query_one("SELECT coalesce(jsonb_agg(to_jsonb(t)),'[]')::text FROM feature_toggles t WHERE key='feature.rate_limit'",&[]).await.unwrap().get(0);
    c.batch_execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false").await.unwrap();
    let receipts: Vec<String> = c
        .query(
            "SELECT operation_id::text FROM rust_operation_receipts WHERE family='F21'",
            &[],
        )
        .await
        .unwrap()
        .iter()
        .map(|r| r.get(0))
        .collect();
    let server = AuthServer::load(
        setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap(),
        setjoin_auth::Config::for_secret(f["secret"].as_str().unwrap().into()),
    )
    .await
    .unwrap()
    .with_threat_gate(db.worker_dsn())
    .await
    .unwrap();
    let keys = crate::common::fixture_keyset();
    let mut families=std::collections::HashSet::new();
    for (tls, proto, forwarded_host) in [
        (true, "", ""),
        (false, "https", "bad.example,mail.test"),
        (false, "https", "bad host"),
    ] {
        let input = json!({"email":email,"password":"Password1!"}).to_string();
            let mut req = Request::post("/auth/login")
                .header("host", "mail.test")
                .header("origin", "https://mail.test")
                .header("x-forwarded-proto", proto)
                .header("x-forwarded-host", forwarded_host)
                .body(body(input))
                .unwrap();
            req.extensions_mut().insert(ConnectionMeta {
                peer: "127.0.0.1:12345".parse().unwrap(),
                tls,
            });
            let resp = server.handle(req).await;
        assert_eq!(resp.status(),200);
        check::header(resp.headers(),"content-type",Some("application/json")).unwrap();
        let (parts,body)=resp.into_parts();
        let value:Value=serde_json::from_slice(&body.collect().await.unwrap().to_bytes()).unwrap();
        let token=value["access_token"].as_str().unwrap();
        check::header(&parts.headers,"set-cookie",Some(&format!("access_token={token}; Path=/; Max-Age=3600; HttpOnly; Secure; SameSite=Strict"))).unwrap();
        check::same("login",&json!({"access_token":token,"refresh_token":value["refresh_token"],"expires_in":3600}),&value).unwrap();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs_f64();
        let access = keys
            .validate(value["access_token"].as_str().unwrap(), "mailserver", now)
            .expect("verified access");
        let refresh = keys
            .validate(value["refresh_token"].as_str().unwrap(), "mailserver", now)
            .expect("verified refresh");
        assert_eq!(access["uid"], a.user);
        assert_eq!(refresh["uid"], a.user);
        assert_eq!(access["fam"], refresh["fam"]);
        assert_eq!(access["typ"],"access");
        assert_eq!(refresh["typ"],"refresh");
        assert_eq!(access["email"],email);
        assert_eq!(refresh["email"],email);
        assert!(families.insert(access["fam"].as_str().unwrap().to_owned()));
        let stored:bool=c.query_one("SELECT EXISTS(SELECT 1 FROM oauth_tokens WHERE user_id=$1 AND family_id::text=$2 AND token_hash=sha256(convert_to($3,'UTF8')) AND token_type='refresh')",
            &[&a.user,&refresh["fam"].as_str().unwrap(),&value["refresh_token"].as_str().unwrap()]).await.unwrap().get(0);
        assert!(stored);
    }
    drop(server);
    c.execute("DELETE FROM rust_operation_receipts WHERE family='F21' AND operation_id::text<>ALL($1::text[])",&[&receipts]).await.unwrap();
    c.execute("DELETE FROM auth_event_log WHERE user_id=$1", &[&a.user])
        .await
        .unwrap();
    c.execute("DELETE FROM login_events WHERE user_id=$1", &[&a.user])
        .await
        .unwrap();
    fixture::remove(&c, &a).await.unwrap();
    c.batch_execute("DELETE FROM feature_toggles WHERE key='feature.rate_limit'")
        .await
        .unwrap();
    c.execute("INSERT INTO feature_toggles SELECT * FROM jsonb_populate_recordset(NULL::feature_toggles,$1::text::jsonb)",&[&flags]).await.unwrap();
}

//! Browser credential lifecycle and sign-in against the mounted auth service.
#[path = "webauthn_oracle/outcome.rs"]
mod outcome;
use crate::common;
use crate::revoke;
use common::{
    factors,
    listener::{auth_server, gateway},
};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_auth::{body, AuthServer, Config};
use setjoin_conformance::{check, fixture, harness::Db};
use std::sync::Arc;
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
type Err = Box<dyn std::error::Error + Send + Sync>;
async fn request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    payload: String,
    headers: &[(&str, &str)],
) -> Result<(u16, Value, String), Err> {
    let client: hyper_util::client::legacy::Client<_, setjoin_auth::Body> =
        hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
            .build_http();
    let mut req = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"))
        .header("host", "auth.idmfa2.test")
        .header("user-agent", "IDMFA2 oracle");
    if !headers
        .iter()
        .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
    {
        req = req.header("content-type", "application/json");
    }
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = client.request(req.body(body(payload))?).await?;
    common::http::receive(resp, method).await
}

// Call under the catalog advisory lock, before creating either account. The
// signed vectors and outcome checks require fixed IDs. A previous assertion
// can unwind before fixture::remove cascades to these globally keyed rows.
async fn prepare_fixture(c: &tokio_postgres::Client) -> Result<(), Err> {
    c.batch_execute(
        "WITH stale AS (
             SELECT u.id FROM users u JOIN domains d ON d.id=u.domain_id
             WHERE u.display_name IN ('idmfa2-actor','idmfa2-foreign','idmfa2-dpop-actor')
               AND d.name ~ '^oracle-[0-9a-f]{32}[.]test$'
               AND u.username=u.email AND u.email=u.display_name || '@' || d.name
         ), grants AS (
             DELETE FROM mfa_reauth_step_ups WHERE user_id IN (SELECT id FROM stale)
         ), ceremonies AS (
             DELETE FROM webauthn_ceremonies WHERE user_id IN (SELECT id FROM stale)
         )
         DELETE FROM passkey_credentials WHERE user_id IN (SELECT id FROM stale);
         DELETE FROM auth_lockouts WHERE lockout_key='ip:127.0.0.1';",
    )
    .await?;
    Ok(())
}

async fn lock_fixture(db: &Db) -> Result<tokio_postgres::Client, Err> {
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    prepare_fixture(&c).await?;
    Ok(c)
}

#[tokio::test]
async fn stale_dpop_credential_cleanup_preserves_unrelated_owner() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDMFA2-cleanup").expect("assigned DB required");
    let c = lock_fixture(&db).await?;
    let stale = fixture::account(&c, "idmfa2-dpop-actor").await?;
    let other = fixture::account(&c, "idmfa2-unrelated").await?;
    let result = async {
        let actor = b"actor-credential".as_slice();
        let retained = uuid::Uuid::new_v4().into_bytes();
        let insert = "INSERT INTO passkey_credentials(id,user_id,public_key) VALUES($1,$2,$1)";
        c.execute(insert, &[&actor, &stale.user]).await?;
        c.execute(insert, &[&retained.as_slice(), &other.user])
            .await?;
        prepare_fixture(&c).await?;
        c.execute(insert, &[&actor, &stale.user]).await?;
        c.query_one(
            "SELECT id FROM passkey_credentials WHERE user_id=$1 AND id=$2",
            &[&other.user, &retained.as_slice()],
        )
        .await?;
        Ok::<(), Err>(())
    }
    .await;
    fixture::remove(&c, &stale).await?;
    fixture::remove(&c, &other).await?;
    result
}

async fn run(route: &str, kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDMFA2").expect("assigned DB required");
    let c = lock_fixture(&db).await?;
    common::signing_key(&c).await;
    let saved_rate = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await?
        .map(|r| r.get::<_, bool>(0));
    c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false) ON CONFLICT(key) DO UPDATE SET enabled=false",&[]).await?;
    let receipts = common::receipt_ids(&c).await;
    let null_floor: i64 = c
        .query_one("SELECT COALESCE(max(id),0) FROM auth_event_log", &[])
        .await?
        .get(0);
    let a = fixture::account(&c, "idmfa2-actor").await?;
    let b = fixture::account(&c, "idmfa2-foreign").await?;
    for (uid, id, name, uv) in [
        (a.user, b"actor-credential".as_slice(), "My key", true),
        (b.user, b"foreign-credential".as_slice(), "Foreign", false),
    ] {
        c.execute("INSERT INTO passkey_credentials(id,user_id,public_key,attestation_type,sign_count,device_name,created_at,uv_capable) VALUES($1,$2,'\\xa0','none',7,$3,'2026-10-01T02:03:04Z',$4)",&[&id,&uid,&name,&uv]).await?;
    }
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))?;
    if matches!(route, "register-begin" | "register-finish" | "revoke") {
        use sha2::{Digest, Sha256};
        let hash = format!("{:x}", Sha256::digest(b"idmfa2-proof"));
        c.execute("INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,proving_factor_id,bound_factor_generation,token_scope,expires_at) VALUES($1,$2,'idmfa2-actor','webauthn.register','webauthn_uv',$3,0,'session',now()+interval '5 minutes')",&[&hash,&a.user,&b"actor-credential".as_slice()]).await?;
    }
    if route == "revoke" {
        c.execute("UPDATE mfa_reauth_step_ups SET operation='webauthn.revoke',target_ref='YWN0b3ItY3JlZGVudGlhbA' WHERE user_id=$1",&[&a.user]).await?;
        match kind {
            "generation" => {
                c.execute(
                    "UPDATE mfa_reauth_step_ups SET bound_factor_generation=1 WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            "wrong-target" => {
                c.execute("UPDATE mfa_reauth_step_ups SET target_ref='Zm9yZWlnbi1jcmVkZW50aWFs' WHERE user_id=$1",&[&a.user]).await?;
            }
            "missing-target" => {
                c.execute(
                    "UPDATE mfa_reauth_step_ups SET target_ref='bWlzc2luZw' WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            "proving-revoked" => {
                c.execute(
                    "UPDATE passkey_credentials SET revoked_at=now() WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            "cleanup" => {
                c.execute("INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,proving_factor_id,bound_factor_generation,token_scope,expires_at) SELECT 'other-proof',user_id,'other-session','webauthn.register','webauthn_uv',proving_factor_id,0,'session',now()+interval '5 minutes' FROM mfa_reauth_step_ups WHERE user_id=$1",&[&a.user]).await?;
            }
            _ => {}
        }
    }
    if route == "register-begin" {
        if kind == "generation" {
            c.execute(
                "UPDATE mfa_reauth_step_ups SET bound_factor_generation=1 WHERE user_id=$1",
                &[&a.user],
            )
            .await?;
        }
        if kind == "bound-dead" {
            c.execute(
                "UPDATE mfa_reauth_step_ups SET target_ref='dead-ceremony' WHERE user_id=$1",
                &[&a.user],
            )
            .await?;
        }
    }
    let mut cfg = Config::for_secret(keys["secret"].as_str().unwrap().into());
    if route == "login-finish" {
        cfg.signing_alg = "ES256".into();
        if kind.starts_with("pending-push") {
            cfg.vapid_private_key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into();
        }
    }
    let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).map_err(|e| e.0)?;
    let auth = auth_server(Arc::new(
        AuthServer::load(exec, cfg)
            .await?
            .with_threat_gate(db.worker_dsn())
            .await?,
    ))
    .await;
    let gw = gateway(auth.addr, route == "subtree").await;
    let fault = if kind.starts_with("fault-") {
        Some(match kind {
            "fault-audit" => (
                "admin_audit_log",
                "INSERT",
                format!("NEW.user_id={}", a.user),
            ),
            "fault-generation" => (
                "users",
                "UPDATE",
                format!(
                    "NEW.id={} AND NEW.factor_generation<>OLD.factor_generation",
                    a.user
                ),
            ),
            "fault-credential" => (
                "passkey_credentials",
                "INSERT",
                format!("NEW.user_id={}", a.user),
            ),
            "fault-grant" => (
                "mfa_reauth_step_ups",
                "DELETE",
                format!("OLD.user_id={}", a.user),
            ),
            "fault-handle" => (
                "users",
                "UPDATE",
                format!("NEW.id={} AND OLD.webauthn_user_handle IS NULL AND NEW.webauthn_user_handle IS NOT NULL",a.user),
            ),
            "fault-bind" => (
                "mfa_reauth_step_ups",
                "UPDATE",
                format!("NEW.user_id={}", a.user),
            ),
            "fault-write" => (
                "passkey_credentials",
                "UPDATE",
                format!("NEW.user_id={}", a.user),
            ),
            _ => unreachable!(),
        })
    } else {
        None
    };
    let result=async {
        use base64::Engine;
        let vectors:Value=serde_json::from_str(if kind.starts_with("packed-"){include_str!("../../../tests/conformance/identity-webauthn/packed-vectors.json")}else if kind=="safetynet"{include_str!("../../../tests/conformance/identity-webauthn/safetynet-vectors.json")}else if kind=="backup-eligible"{include_str!("../../../tests/conformance/identity-webauthn/backup-vectors.json")}else{include_str!("../../../tests/conformance/identity-webauthn/vectors.json")})?;
        let index=match kind.strip_prefix("packed-").unwrap_or(kind){"es384"=>1,"es512"=>2,"rs256"=>3,"eddsa"=>4,"ps256"=>5,"ps384"=>6,"ps512"=>7,_=>0};
        let vector=&vectors["cases"][index];
        let vector_handle = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(vector["handle"].as_str().unwrap())?;
        let mut seeded_handles: Vec<(i64, &[u8])> = Vec::new();
        if matches!(route, "register-finish" | "login-finish") {
            let actor_handle = if kind == "decimal-handle" { &[] } else { vector_handle.as_slice() };
            seeded_handles.push((a.user, actor_handle));
        }
        if route == "login-finish" && kind != "success" {
            seeded_handles.push((b.user, &[3; 32]));
        }
        for &(user, handle) in &seeded_handles {
            c.execute("UPDATE users SET webauthn_user_handle=$2 WHERE id=$1", &[&user, &handle])
                .await?;
        }
        if route=="login-finish" {
            if kind.starts_with("pending-push") {
                c.execute("UPDATE users SET push_mfa_enabled=true,totp_enabled=$2 WHERE id=$1",&[&a.user,&(!kind.contains("only"))]).await?;
                if kind.ends_with("limit") {for n in 0u8..3 {c.execute("INSERT INTO push_mfa_challenges(user_id,nonce,challenge_code,session_id,expires_at) VALUES($1,$2,'42','preseed',now()+interval '2 minutes')",&[&a.user,&vec![n;32]]).await?;}}
            }
            if kind=="pending-totp"{c.execute("UPDATE users SET totp_enabled=true WHERE id=$1",&[&a.user]).await?;}
            let id=base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(vector["id"].as_str().unwrap())?;
            c.execute("DELETE FROM passkey_credentials WHERE user_id=$1",&[&a.user]).await?;
            c.execute("INSERT INTO passkey_credentials(id,user_id,public_key,attestation_type,sign_count,device_name,created_at,uv_capable) VALUES($1,$2,$3,'none',7,'My key','2026-10-01T02:03:04Z',true)",&[&id,&a.user,&unhex(vector["key"].as_str().unwrap())]).await?;
        }
        let mode=match kind{"counter-regression"=>"regression","zero-count"=>"zero",_=>"success"};
        let mut assertion=vector["assertions"][mode]["request"].clone();
        if kind=="decimal-handle"{assertion["response"]["userHandle"]=json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(a.user.to_string()));}
        if matches!(kind,"wrong-challenge"|"wrong-origin"){
            let bytes=base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(assertion["response"]["clientDataJSON"].as_str().unwrap())?;
            let mut data:Value=serde_json::from_slice(&bytes)?;data[if kind=="wrong-origin"{"origin"}else{"challenge"}]=json!("wrong");
            assertion["response"]["clientDataJSON"]=json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(data.to_string()));
        }
        let assertion=assertion.to_string();
        let mut registration=vector["registration"].clone();
        if kind=="body-proof"{registration["reauth_token"]=json!("idmfa2-proof");}
        if kind=="no-uv"{
            use serde_cbor_2::Value as C;
            let bytes=base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(registration["response"]["attestationObject"].as_str().unwrap())?;
            let mut att:C=serde_cbor_2::from_slice(&bytes)?;
            if let C::Map(m)=&mut att{if let Some(C::Bytes(b))=m.get_mut(&C::Text("authData".into())){b[32]&=!4;}}
            registration["response"]["attestationObject"]=json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_cbor_2::to_vec(&att)?));
        }
        if matches!(kind,"malformed-key"|"extensions"|"compound"){
            use serde_cbor_2::Value as C;
            let bytes=base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(registration["response"]["attestationObject"].as_str().unwrap())?;
            let mut att:C=serde_cbor_2::from_slice(&bytes)?;
            if let C::Map(m)=&mut att{
                if kind=="compound"{
                    m.insert(C::Text("fmt".into()),C::Text("compound".into()));
                    let empty=C::Map(Default::default());
                    let sub=C::Map([(C::Text("fmt".into()),C::Text("packed".into())),(C::Text("attStmt".into()),empty)].into_iter().collect());
                    m.insert(C::Text("attStmt".into()),C::Map([(C::Text("attStmt".into()),C::Array(vec![sub.clone(),sub]))].into_iter().collect()));
                }else if let Some(C::Bytes(b))=m.get_mut(&C::Text("authData".into())){
                    if kind=="extensions"{b[32]|=0x80;b.extend_from_slice(&[0xa1,0x61,b'x',0xf5]);}
                    else{let n=u16::from_be_bytes(b[53..55].try_into().unwrap())as usize;b.truncate(55+n);let key=C::Map([(C::Integer(1),C::Integer(2)),(C::Integer(3),C::Integer(-7)),(C::Integer(-1),C::Integer(1)),(C::Integer(-2),C::Bytes(Vec::new())),(C::Integer(-3),C::Bytes(Vec::new()))].into_iter().collect());b.extend_from_slice(&serde_cbor_2::to_vec(&key)?);}
                }
            }
            registration["response"]["attestationObject"]=json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(serde_cbor_2::to_vec(&att)?));
        }
        if kind.starts_with("cbor-"){
            use serde_cbor_2::Value as C;
            let mut bytes=base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(registration["response"]["attestationObject"].as_str().unwrap())?;
            match kind {
                "cbor-duplicate"=>{assert_eq!(bytes[0],0xa3);bytes[0]=0xa4;bytes.extend_from_slice(&serde_cbor_2::to_vec(&C::Text("fmt".into()))?);bytes.extend_from_slice(&serde_cbor_2::to_vec(&C::Text("none".into()))?);},
                "cbor-indefinite"=>{bytes[0]=0xbf;bytes.push(0xff);},
                "cbor-tag"=>{bytes.insert(0,0xc0);},
                "cbor-indefinite-bytes"=>{
                    let C::Map(m)=serde_cbor_2::from_slice::<C>(&bytes)? else{unreachable!()};
                    bytes=vec![0xa3];
                    for (key,value)in m{let indefinite=key==C::Text("authData".into());bytes.extend_from_slice(&serde_cbor_2::to_vec(&key)?);if indefinite{bytes.push(0x5f);}bytes.extend_from_slice(&serde_cbor_2::to_vec(&value)?);if indefinite{bytes.push(0xff);}}
                },
                "cbor-duplicate-key"=>{
                    let mut m: C=serde_cbor_2::from_slice(&bytes)?;
                    if let C::Map(m)=&mut m{if let Some(C::Bytes(auth))=m.get_mut(&C::Text("authData".into())){let n=55+u16::from_be_bytes(auth[53..55].try_into().unwrap())as usize;assert_eq!(auth[n],0xa5);auth[n]=0xa6;auth.extend_from_slice(&[3,0x26]);}}
                    bytes=serde_cbor_2::to_vec(&m)?;
                },_=>unreachable!()
            }
            registration["response"]["attestationObject"]=json!(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes));
        }
        let registration=registration.to_string();
        if route=="register-finish"{
            use sha2::{Digest,Sha256};
            c.execute("UPDATE passkey_credentials SET public_key=$2 WHERE user_id=$1",&[&a.user,&unhex(vector["key"].as_str().unwrap())]).await?;
            let hash=format!("{:x}",Sha256::digest(vector["challenge"].as_str().unwrap().as_bytes()));
            c.execute("UPDATE mfa_reauth_step_ups SET target_ref=$2 WHERE user_id=$1",&[&a.user,&hash]).await?;
            c.execute("INSERT INTO webauthn_ceremonies(challenge_hash,user_id,kind,operation,target_ref,session_jti,token_scope,expires_at) VALUES($1,$2,'registration','webauthn.register',$1,'idmfa2-actor','session',now()+interval '5 minutes')",&[&hash,&a.user]).await?;
            match kind {
                "generation"=>{c.execute("UPDATE mfa_reauth_step_ups SET bound_factor_generation=1 WHERE user_id=$1",&[&a.user]).await?;},
                "proving-revoked"=>{c.execute("UPDATE passkey_credentials SET revoked_at=now() WHERE user_id=$1",&[&a.user]).await?;},
                "expired-ceremony"=>{c.execute("UPDATE webauthn_ceremonies SET expires_at=now()-interval '1 second' WHERE user_id=$1",&[&a.user]).await?;},
                "collision"|"replace"=>{
                    let owner=if kind=="collision"{b.user}else{a.user};
                    let id=base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(vector["id"].as_str().unwrap())?;
                    c.execute("INSERT INTO passkey_credentials(id,user_id,public_key,attestation_type,sign_count,device_name,created_at,uv_capable) VALUES($1,$2,'\\xa0','legacy-type',3,'Existing','2026-10-01T02:03:04Z',false)",&[&id,&owner]).await?;
                },_=>{}
            }
        }
        let cookie_codec=setjoin_identity::webauthn::CookieCipher::new(keys["secret"].as_str().unwrap().as_bytes());
        let mut session=json!({"challenge":vector["challenge"],"rpId":"localhost","user_id":base64::engine::general_purpose::STANDARD.encode(&vector_handle),"allowed_credentials":[base64::engine::general_purpose::STANDARD.encode(base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(vector["id"].as_str().unwrap())?)],"expires":"2099-01-01T00:00:00Z"});
        if kind=="decimal-handle"{session["user_id"]=json!(base64::engine::general_purpose::STANDARD.encode(a.user.to_string()));}
        let mut cookies=format!("wa_login_sess={}; wa_login_uid={}",cookie_codec.seal(session.to_string().as_bytes())?,cookie_codec.seal((if kind=="cross-tenant"{b.user}else{a.user}).to_string().as_bytes())?);
        if route=="register-finish"{
            session.as_object_mut().unwrap().remove("allowed_credentials");
            session["credParams"]=json!([-7,-35,-36,-257,-258,-259,-37,-38,-39,-8].iter().map(|alg|json!({"type":"public-key","alg":alg})).collect::<Vec<_>>());
            cookies=format!("wa_reg_sess={}",cookie_codec.seal(session.to_string().as_bytes())?);
        }
        if kind=="quoted-cookie"{cookies=cookies.split("; ").map(|c|{let(n,v)=c.split_once('=').unwrap();format!("{n}=\"{v}\"")}).collect::<Vec<_>>().join("; ");}
        let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_secs();
        let uid=if kind=="cross-tenant" {b.user}else{a.user};
        let claims=json!({"uid":uid,"email":"actor@idmfa2.test","typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now,"exp":now+3600,"jti":"idmfa2-actor"});
        let token=common::sign_es256_fixture(&claims.to_string());
        let authorization=format!("Bearer {token}");
        let authorization=if matches!(kind,"unauthenticated"|"oversized-unauthenticated") || kind=="invalid-input" && route=="list" {"Bearer malformed"}else{&authorization};
        let actor_email:String=c.query_one("SELECT email FROM users WHERE id=$1",&[&a.user]).await?.get(0);
        let begin_path=if kind=="invalid-input"{String::from("/auth/webauthn/login/begin?email=missing%40idmfa2.test")}else{format!("/auth/webauthn/login/begin?email={actor_email}")};
        let encoded_id=match kind{"noncanonical-id"=>"YWN0b3ItY3JlZGVudGlhbB","escaped-id"=>"%59WN0b3ItY3JlZGVudGlhbA","invalid-input" if route=="revoke"=>"!","missing-target"=>"bWlzc2luZw",_=>"YWN0b3ItY3JlZGVudGlhbA"};
        let credential_path=format!("/auth/webauthn/credential/{encoded_id}{}",if route=="name"{"/name"}else{""});
        let (method,path,mut payload)=match route {
            "subtree"=>(if kind=="invalid-input"{"DELETE"}else if kind=="head"{"HEAD"}else{"GET"},if kind=="invalid-input"{"/auth/webauthn/login/finish"}else{"/auth/webauthn/unknown"},""),
            "list"=>("GET","/auth/webauthn/credentials",""),
            "login-begin"=>("GET",begin_path.as_str(),""),
            "login-finish"=>("POST","/auth/webauthn/login/finish",assertion.as_str()),
            "register-begin"=>("GET","/auth/webauthn/register/begin",if kind=="body-proof"{r#"{"reauth_token":"idmfa2-proof"}"#}else{""}),
            "register-finish"=>("POST","/auth/webauthn/register/finish",registration.as_str()),
            "revoke"=>("DELETE",credential_path.as_str(),if kind=="body-proof"{r#"{"reauth_token":"idmfa2-proof"}"#}else{""}),
            "name"=>("PUT",credential_path.as_str(),r#"{"device_name":"Renamed <key>"}"#),
            _=>unreachable!()
        };
        if matches!(route,"name"|"login-finish"|"register-finish")&&kind=="invalid-input"{payload="{";}
        let padded;
        if route == "name" && kind == "over-limit" {
            padded = payload.to_owned() + &" ".repeat((1 << 20) + 1 - payload.len());
            payload = &padded;
        }
        let oversized="x".repeat((64<<10)+1);
        if kind.starts_with("oversized"){payload=&oversized;}
        let reauth=if route=="register-begin"&&kind=="invalid-input"||matches!(kind,"body-proof"|"missing-proof"){""}else{"idmfa2-proof"};
        let mut notifications=db.listen("session_revoke").await?;
        let mut actor_notifications=db.listen(&format!("tag:{}",a.mailbox)).await?;
        let mut foreign_notifications=db.listen(&format!("tag:{}",b.mailbox)).await?;
        if let Some((table,event,predicate))=&fault{c.batch_execute(&format!("CREATE FUNCTION gofree_idmfa2_fault() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF {predicate} THEN RAISE EXCEPTION 'gofree-idmfa2 injected statement failure'; END IF; IF TG_OP='DELETE' THEN RETURN OLD; ELSE RETURN NEW; END IF; END$$;CREATE TRIGGER gofree_idmfa2_fault BEFORE {event} ON {table} FOR EACH ROW EXECUTE FUNCTION gofree_idmfa2_fault()")).await?;}
        for &(user,expected) in &seeded_handles {
    assert_seeded_handle(&c,user,expected).await?;
}
let since:String=c.query_one("SELECT clock_timestamp()::text",&[]).await?.get(0);
let mut previous=None;
for step in 0..=usize::from(kind=="repeat"){
    let before=factors::snapshot(&c,&a,&b,&since).await?;
    let started=jiff::Timestamp::now().as_second();
    let reply=request(gw.addr,method,path,payload.into(),
        &[("authorization",authorization),("cookie",cookies.as_str()),("x-mfa-reauth",reauth)]).await?;
    let after=factors::snapshot(&c,&a,&b,&since).await?;
    let ceremony=outcome::Ceremony{route,kind,path,step,owner:uid,c:&c,codec:&cookie_codec,vector,
        sign_in:factors::SignIn{user:a.user,email:&actor_email,agent:"IDMFA2 oracle",started}};
    ceremony.expect(before,&after,reply,&mut previous).await.map_err(|e|format!("{route}/{kind} step {step}: {e}"))?;
    for notices in [&mut notifications,&mut actor_notifications,&mut foreign_notifications]{
        if !notices.drain(&c).await?.is_empty(){return Err("unexpected session or mailbox notification".into())}
    }
}
for &(user,expected) in &seeded_handles {
    assert_seeded_handle(&c,user,expected).await?;
}
let (_,_,metrics)=request(gw.addr,"GET","/_gateway/metrics",String::new(),&[]).await?;
assert!(setjoin_conformance::active_metrics(&metrics));
Ok::<(),Err>(())
}.await;
    if let Some((table, _, _)) = &fault {
        c.batch_execute(&format!("DROP TRIGGER IF EXISTS gofree_idmfa2_fault ON {table};DROP FUNCTION IF EXISTS gofree_idmfa2_fault()")).await?;
    }
    gw.close().await;
    auth.close().await;
    c.execute(
        "DELETE FROM push_mfa_challenges WHERE user_id=ANY($1::bigint[])",
        &[&vec![a.user, b.user]],
    )
    .await?;
    common::assert_receipts_unchanged(&c, &receipts).await;
    if let Some(value) = saved_rate {
        c.execute(
            "UPDATE feature_toggles SET enabled=$1 WHERE key='feature.rate_limit'",
            &[&value],
        )
        .await?;
    } else {
        c.execute(
            "DELETE FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await?;
    }
    c.execute("DELETE FROM auth_event_log WHERE user_id=ANY($1::bigint[]) OR (id>$2 AND user_id IS NULL AND event='login_failed' AND provider='webauthn')",&[&vec![a.user,b.user],&null_floor]).await?;
    fixture::remove(&c, &a).await?;
    fixture::remove(&c, &b).await?;
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    result
}
#[tokio::test]
async fn list_success() {
    run("list", "success").await.unwrap();
}

#[tokio::test]
async fn list_cross_tenant() {
    run("list", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn list_invalid_input() {
    run("list", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn name_success() {
    run("name", "success").await.unwrap();
}

#[tokio::test]
async fn name_cross_tenant() {
    run("name", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn name_invalid_input() {
    run("name", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn name_over_limit_preserves_credential() -> Result<(), Err> {
    run("name", "over-limit").await
}
#[tokio::test]
async fn name_repeat() {
    run("name", "repeat").await.unwrap();
}
async fn assert_seeded_handle(
    c: &tokio_postgres::Client,
    user: i64,
    expected: &[u8],
) -> Result<(), Err> {
    let actual: Option<Vec<u8>> = c
        .query_one(
            "SELECT webauthn_user_handle FROM users WHERE id=$1",
            &[&user],
        )
        .await?
        .get(0);
    if actual.as_deref() != Some(expected) {
        return Err(
            format!("user {user}: expected WebAuthn handle {expected:?}, got {actual:?}").into(),
        );
    }
    Ok(())
}

#[tokio::test]
async fn login_begin_success() {
    run("login-begin", "success").await.unwrap();
}
#[tokio::test]
async fn login_begin_cross_tenant() {
    run("login-begin", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn login_begin_invalid_input() {
    run("login-begin", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn login_begin_repeat() {
    run("login-begin", "repeat").await.unwrap();
}

#[tokio::test]
async fn login_finish_success() {
    run("login-finish", "success").await.unwrap();
}
fn unhex(raw: &str) -> Vec<u8> {
    (0..raw.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&raw[i..i + 2], 16).unwrap())
        .collect()
}

macro_rules! finish_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            run("login-finish", $kind).await.unwrap();
        }
    };
}
finish_case!(login_finish_cross_tenant, "cross-tenant");
finish_case!(login_finish_invalid_input, "invalid-input");
finish_case!(login_finish_repeat, "repeat");
finish_case!(edge_login_finish_counter_regression, "counter-regression");
finish_case!(edge_login_finish_zero_count, "zero-count");
finish_case!(edge_login_finish_wrong_challenge, "wrong-challenge");
finish_case!(edge_login_finish_wrong_origin, "wrong-origin");
finish_case!(edge_login_finish_decimal_handle, "decimal-handle");
finish_case!(edge_login_finish_es384, "es384");
finish_case!(edge_login_finish_es512, "es512");
finish_case!(edge_login_finish_rs256, "rs256");
finish_case!(edge_login_finish_eddsa, "eddsa");
finish_case!(edge_login_finish_ps256, "ps256");
finish_case!(edge_login_finish_ps384, "ps384");
finish_case!(edge_login_finish_ps512, "ps512");

#[tokio::test]
async fn register_begin_success() {
    run("register-begin", "success").await.unwrap();
}
macro_rules! register_begin_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            run("register-begin", $kind).await.unwrap();
        }
    };
}
register_begin_case!(register_begin_cross_tenant, "cross-tenant");
register_begin_case!(register_begin_invalid_input, "invalid-input");
register_begin_case!(register_begin_repeat, "repeat");
register_begin_case!(edge_register_begin_generation, "generation");
register_begin_case!(edge_register_begin_bound_dead, "bound-dead");
register_begin_case!(edge_register_begin_unauthenticated, "unauthenticated");

#[tokio::test]
async fn register_finish_success() {
    run("register-finish", "success").await.unwrap();
}

macro_rules! register_finish_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            run("register-finish", $kind).await.unwrap();
        }
    };
}
register_finish_case!(register_finish_cross_tenant, "cross-tenant");
register_finish_case!(register_finish_invalid_input, "invalid-input");
register_finish_case!(register_finish_repeat, "repeat");
register_finish_case!(edge_register_finish_generation, "generation");
register_finish_case!(edge_register_finish_proving_revoked, "proving-revoked");
register_finish_case!(edge_register_finish_expired_ceremony, "expired-ceremony");
register_finish_case!(edge_register_finish_collision, "collision");
register_finish_case!(edge_register_finish_replace, "replace");
register_finish_case!(edge_register_finish_no_uv, "no-uv");
register_finish_case!(edge_register_finish_body_proof, "body-proof");
register_finish_case!(edge_register_finish_missing_proof, "missing-proof");
register_finish_case!(edge_register_finish_es384, "es384");
register_finish_case!(edge_register_finish_es512, "es512");
register_finish_case!(edge_register_finish_rs256, "rs256");
register_finish_case!(edge_register_finish_eddsa, "eddsa");
register_finish_case!(edge_register_finish_ps256, "ps256");
register_finish_case!(edge_register_finish_ps384, "ps384");
register_finish_case!(edge_register_finish_ps512, "ps512");

#[tokio::test]
async fn revoke_success() {
    run("revoke", "success").await.unwrap();
}

macro_rules! revoke_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            run("revoke", $kind).await.unwrap();
        }
    };
}
revoke_case!(revoke_cross_tenant, "cross-tenant");
revoke_case!(revoke_invalid_input, "invalid-input");
revoke_case!(revoke_repeat, "repeat");
revoke_case!(edge_revoke_generation, "generation");
revoke_case!(edge_revoke_wrong_target, "wrong-target");
revoke_case!(edge_revoke_missing_target, "missing-target");
revoke_case!(edge_revoke_proving_revoked, "proving-revoked");
revoke_case!(edge_revoke_cleanup, "cleanup");
revoke_case!(edge_revoke_body_proof, "body-proof");

register_finish_case!(edge_register_finish_oversized, "oversized");
register_finish_case!(
    edge_register_finish_oversized_unauthenticated,
    "oversized-unauthenticated"
);
register_begin_case!(edge_register_begin_body_proof, "body-proof");

macro_rules! subtree_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            run("subtree", $kind).await.unwrap();
        }
    };
}
subtree_case!(subtree_success, "success");
subtree_case!(subtree_cross_tenant, "cross-tenant");
subtree_case!(subtree_invalid_input, "invalid-input");
subtree_case!(edge_subtree_head, "head");

register_finish_case!(edge_register_finish_packed_es256, "packed-es256");
register_finish_case!(edge_register_finish_packed_es384, "packed-es384");
register_finish_case!(edge_register_finish_packed_es512, "packed-es512");
register_finish_case!(edge_register_finish_packed_rs256, "packed-rs256");
register_finish_case!(edge_register_finish_packed_eddsa, "packed-eddsa");
register_finish_case!(edge_register_finish_packed_ps256, "packed-ps256");
register_finish_case!(edge_register_finish_packed_ps384, "packed-ps384");
register_finish_case!(edge_register_finish_packed_ps512, "packed-ps512");

register_finish_case!(edge_register_finish_safetynet, "safetynet");
register_finish_case!(edge_register_finish_malformed_key, "malformed-key");
register_finish_case!(edge_register_finish_extensions, "extensions");
register_finish_case!(edge_register_finish_compound, "compound");

finish_case!(edge_login_finish_backup_eligible, "backup-eligible");
register_finish_case!(edge_register_finish_backup_eligible, "backup-eligible");

register_finish_case!(edge_register_finish_fault_audit, "fault-audit");
register_finish_case!(edge_register_finish_fault_generation, "fault-generation");
register_finish_case!(edge_register_finish_fault_credential, "fault-credential");
register_finish_case!(edge_register_finish_fault_grant, "fault-grant");
register_begin_case!(edge_register_begin_fault_handle, "fault-handle");
register_begin_case!(edge_register_begin_fault_bind, "fault-bind");
revoke_case!(edge_revoke_fault_audit, "fault-audit");
revoke_case!(edge_revoke_fault_generation, "fault-generation");
revoke_case!(edge_revoke_fault_grant, "fault-grant");
finish_case!(edge_login_finish_fault_write, "fault-write");
#[tokio::test]
async fn edge_name_fault_write() {
    run("name", "fault-write").await.unwrap();
}

#[tokio::test]
async fn edge_name_noncanonical_id() {
    run("name", "noncanonical-id").await.unwrap();
}
#[tokio::test]
async fn edge_name_escaped_id() {
    run("name", "escaped-id").await.unwrap();
}
revoke_case!(edge_revoke_noncanonical_id, "noncanonical-id");
revoke_case!(edge_revoke_escaped_id, "escaped-id");
revoke_case!(edge_revoke_fault_write, "fault-write");

finish_case!(edge_login_finish_pending_totp, "pending-totp");
finish_case!(edge_login_finish_quoted_cookie, "quoted-cookie");
register_finish_case!(edge_register_finish_quoted_cookie, "quoted-cookie");

register_finish_case!(edge_register_finish_cbor_duplicate, "cbor-duplicate");
register_finish_case!(edge_register_finish_cbor_indefinite, "cbor-indefinite");
register_finish_case!(edge_register_finish_cbor_tag, "cbor-tag");
register_finish_case!(
    edge_register_finish_cbor_indefinite_bytes,
    "cbor-indefinite-bytes"
);
register_finish_case!(
    edge_register_finish_cbor_duplicate_key,
    "cbor-duplicate-key"
);

finish_case!(login_finish_pending_push, "pending-push");
finish_case!(login_finish_pending_push_only, "pending-push-only");
finish_case!(login_finish_pending_push_limit, "pending-push-limit");
finish_case!(
    login_finish_pending_push_only_limit,
    "pending-push-only-limit"
);

#[tokio::test]
async fn dpop_webauthn_bound_management_and_login_finish_issuance() {
    use base64::Engine as _;
    use sha2::{Digest, Sha256};
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDMFA2-dpop").expect("assigned DB required");
    let c = lock_fixture(&db).await.unwrap();
    common::signing_key(&c).await;
    let receipts = common::receipt_ids(&c).await;
    let saved_rate = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.rate_limit'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    let saved_tb = c
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.token_binding'",
            &[],
        )
        .await
        .unwrap()
        .map(|r| r.get::<_, bool>(0));
    c.execute(
        "INSERT INTO feature_toggles(key,enabled) VALUES('feature.rate_limit',false),('feature.token_binding',false) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
        &[],
    )
    .await
    .unwrap();
    let null_floor: i64 = c
        .query_one("SELECT COALESCE(max(id),0) FROM auth_event_log", &[])
        .await
        .unwrap()
        .get(0);
    let a = fixture::account(&c, "idmfa2-dpop-actor").await.unwrap();
    let keys: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let secret = keys["secret"].as_str().unwrap();

    let result: Result<(), Err> = async {
        let vectors: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-webauthn/vectors.json"
        ))?;
        let vector = &vectors["cases"][0];
        let cred_id =
            base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(vector["id"].as_str().unwrap())?;
        let handle = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(vector["handle"].as_str().unwrap())?;

        c.execute(
            "UPDATE users SET webauthn_user_handle=$2 WHERE id=$1",
            &[&a.user, &handle],
        )
        .await?;
        c.execute(
            "INSERT INTO passkey_credentials(id,user_id,public_key,attestation_type,sign_count,device_name,created_at,uv_capable) VALUES($1,$2,'\\xa0','none',7,'Initial Key','2026-10-01T02:03:04Z',true)",
            &[&b"actor-credential".as_slice(), &a.user],
        )
        .await?;

        let mut cfg = Config::for_secret(secret.into());
        cfg.signing_alg = "ES256".into();
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4)
            .map_err(|e| e.0)?;
        let srv = auth_server(
            Arc::new(
                AuthServer::load(exec.clone(), cfg)
                    .await?
                    .with_threat_gate(db.worker_dsn())
                    .await?,
            ),
        )
        .await;

        let dkey = common::dpop::key(51);
        let (jwk, jkt) = common::dpop::jwk_and_jkt(&dkey);
        let email: String = c
            .query_one("SELECT email FROM users WHERE id=$1", &[&a.user])
            .await?
            .get(0);
        let tok = common::dpop::bound_access_jwt(secret, a.user, &email, "idmfa2-dpop-actor", &jkt);
        let auth = format!("Bearer {tok}");

        // 1. Bound management routes: list, name (escaped path), register/begin, register/finish, revoke.
        let (st, hs, raw) = request(
            srv.addr,
            "GET",
            "/auth/webauthn/credentials",
            String::new(),
            &[("authorization", &auth)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "GET",
            "http://auth.idmfa2.test/auth/webauthn/credentials",
            Some(&tok),
            "j-wa-list",
        );
        let (st, _, raw) = request(
            srv.addr,
            "GET",
            "/auth/webauthn/credentials",
            String::new(),
            &[("authorization", &auth), ("dpop", &p)],
        )
        .await?;
        assert_eq!(st, 200, "webauthn/credentials with DPoP: {raw}");

        // Escaped path %59WN0b3ItY3JlZGVudGlhbA must preserve percent-encoding in htu!
        let escaped_path = "/auth/webauthn/credential/%59WN0b3ItY3JlZGVudGlhbA/name";
        let name_body = r#"{"device_name":"DPoP Renamed"}"#.to_string();
        let (unescaped_p, _) = common::dpop::proof(
            &dkey,
            "PUT",
            "http://auth.idmfa2.test/auth/webauthn/credential/YWN0b3ItY3JlZGVudGlhbA/name",
            Some(&tok),
            "j-wa-name-bad-htu",
        );
        let (st, hs, raw) = request(
            srv.addr,
            "PUT",
            escaped_path,
            name_body.clone(),
            &[("authorization", &auth), ("dpop", &unescaped_p)],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (escaped_p, _) = common::dpop::proof(
            &dkey,
            "PUT",
            &format!("http://auth.idmfa2.test{escaped_path}"),
            Some(&tok),
            "j-wa-name-ok",
        );
        let (st, _, raw) = request(
            srv.addr,
            "PUT",
            escaped_path,
            name_body,
            &[("authorization", &auth), ("dpop", &escaped_p)],
        )
        .await?;
        assert_eq!(st, 200, "webauthn credential rename with escaped htu: {raw}");

        let reauth_hash = format!("{:x}", Sha256::digest(b"idmfa2-dpop-proof"));
        c.execute(
            "INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,proving_factor_id,bound_factor_generation,token_scope,expires_at) VALUES($1,$2,'idmfa2-dpop-actor','webauthn.register','webauthn_uv',$3,0,'session',now()+interval '5 minutes')",
            &[&reauth_hash, &a.user, &b"actor-credential".as_slice()],
        )
        .await?;

        let (st, hs, raw) = request(
            srv.addr,
            "GET",
            "/auth/webauthn/register/begin",
            String::new(),
            &[("authorization", &auth), ("x-mfa-reauth", "idmfa2-dpop-proof")],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "GET",
            "http://auth.idmfa2.test/auth/webauthn/register/begin",
            Some(&tok),
            "j-wa-reg-begin",
        );
        let (st, _, raw) = request(
            srv.addr,
            "GET",
            "/auth/webauthn/register/begin",
            String::new(),
            &[
                ("authorization", &auth),
                ("x-mfa-reauth", "idmfa2-dpop-proof"),
                ("dpop", &p),
            ],
        )
        .await?;
        assert_eq!(st, 200, "webauthn register/begin with DPoP: {raw}");

        // Register finish using vector registration.
        c.execute("DELETE FROM webauthn_ceremonies WHERE user_id=$1", &[&a.user])
            .await?;
        let reg_hash = format!(
            "{:x}",
            Sha256::digest(vector["challenge"].as_str().unwrap().as_bytes())
        );
        c.execute(
            "UPDATE mfa_reauth_step_ups SET target_ref=$2 WHERE user_id=$1",
            &[&a.user, &reg_hash],
        )
        .await?;
        c.execute(
            "INSERT INTO webauthn_ceremonies(challenge_hash,user_id,kind,operation,target_ref,session_jti,token_scope,expires_at) VALUES($1,$2,'registration','webauthn.register',$1,'idmfa2-dpop-actor','session',now()+interval '5 minutes')",
            &[&reg_hash, &a.user],
        )
        .await?;
        let cookie_codec = setjoin_identity::webauthn::CookieCipher::new(secret.as_bytes());
        let cred_params: Vec<Value> = [-7, -35, -36, -257, -258, -259, -37, -38, -39, -8]
            .iter()
            .map(|alg| json!({"type": "public-key", "alg": alg}))
            .collect();
        let reg_sess = json!({
            "challenge": vector["challenge"],
            "rpId": "localhost",
            "user_id": base64::engine::general_purpose::STANDARD.encode(&handle),
            "credParams": cred_params,
            "expires": "2099-01-01T00:00:00Z"
        });
        let reg_cookie = format!("wa_reg_sess={}", cookie_codec.seal(reg_sess.to_string().as_bytes())?);
        let reg_body = vector["registration"].to_string();

        let (st, hs, raw) = request(
            srv.addr,
            "POST",
            "/auth/webauthn/register/finish",
            reg_body.clone(),
            &[
                ("authorization", &auth),
                ("cookie", &reg_cookie),
                ("x-mfa-reauth", "idmfa2-dpop-proof"),
            ],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "POST",
            "http://auth.idmfa2.test/auth/webauthn/register/finish",
            Some(&tok),
            "j-wa-reg-finish",
        );
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/webauthn/register/finish",
            reg_body,
            &[
                ("authorization", &auth),
                ("cookie", &reg_cookie),
                ("x-mfa-reauth", "idmfa2-dpop-proof"),
                ("dpop", &p),
            ],
        )
        .await?;
        assert!(matches!(st, 200 | 201), "webauthn register/finish with DPoP: {st} {raw}");

        // Revoke credential.
        c.execute("DELETE FROM mfa_reauth_step_ups WHERE user_id=$1", &[&a.user])
            .await?;
        c.execute(
            "INSERT INTO mfa_reauth_step_ups(token_hash,user_id,session_jti,operation,proof_method,proving_factor_id,bound_factor_generation,token_scope,target_ref,expires_at) VALUES($1,$2,'idmfa2-dpop-actor','webauthn.revoke','webauthn_uv',$3,1,'session','YWN0b3ItY3JlZGVudGlhbA',now()+interval '5 minutes')",
            &[&reauth_hash, &a.user, &cred_id],
        )
        .await?;
        let revoke_path = "/auth/webauthn/credential/YWN0b3ItY3JlZGVudGlhbA";
        let (st, hs, raw) = request(
            srv.addr,
            "DELETE",
            revoke_path,
            String::new(),
            &[("authorization", &auth), ("x-mfa-reauth", "idmfa2-dpop-proof")],
        )
        .await?;
        common::dpop::assert_dpop_401(st, hs["www-authenticate"].as_str(), &raw);

        let (p, _) = common::dpop::proof(
            &dkey,
            "DELETE",
            &format!("http://auth.idmfa2.test{revoke_path}"),
            Some(&tok),
            "j-wa-revoke",
        );
        let (st, _, raw) = request(
            srv.addr,
            "DELETE",
            revoke_path,
            String::new(),
            &[
                ("authorization", &auth),
                ("x-mfa-reauth", "idmfa2-dpop-proof"),
                ("dpop", &p),
            ],
        )
        .await?;
        assert_eq!(st, 204, "webauthn revoke with DPoP: {raw}");

        // 2. POST /auth/webauthn/login/finish token binding: OFF / ON / duplicate-map / malformed / DB fault.
        let login_sess = json!({
            "challenge": vector["challenge"],
            "rpId": "localhost",
            "user_id": base64::engine::general_purpose::STANDARD.encode(&handle),
            "allowed_credentials": [base64::engine::general_purpose::STANDARD.encode(&cred_id)],
            "expires": "2099-01-01T00:00:00Z"
        });
        let login_cookies = format!(
            "wa_login_sess={}; wa_login_uid={}",
            cookie_codec.seal(login_sess.to_string().as_bytes())?,
            cookie_codec.seal(a.user.to_string().as_bytes())?,
        );
        let assertion_base = vector["assertions"]["success"]["request"].clone();
        let reseed_cred = || async {
            c.execute("DELETE FROM webauthn_login_replays WHERE user_id=$1", &[&a.user])
                .await?;
            c.execute("DELETE FROM passkey_credentials WHERE user_id=$1", &[&a.user])
                .await?;
            c.execute(
                "INSERT INTO passkey_credentials(id,user_id,public_key,attestation_type,sign_count,device_name,created_at,uv_capable) VALUES($1,$2,$3,'none',7,'Login Key','2026-10-01T02:03:04Z',true)",
                &[&cred_id, &a.user, &unhex(vector["key"].as_str().unwrap())],
            )
            .await?;
            Ok::<_, Err>(())
        };

        let mut with_jwk = assertion_base.clone();
        with_jwk["dpop_jwk"] = jwk.clone();

        // Toggle OFF -> unbound.
        reseed_cred().await?;
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/webauthn/login/finish",
            with_jwk.to_string(),
            &[("cookie", &login_cookies)],
        )
        .await?;
        assert_eq!(st, 200, "webauthn/login/finish toggle OFF: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        // Toggle ON -> bound access + refresh.
        c.execute(
            "UPDATE feature_toggles SET enabled=true WHERE key='feature.token_binding'",
            &[],
        )
        .await?;
        reseed_cred().await?;
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/webauthn/login/finish",
            with_jwk.to_string(),
            &[("cookie", &login_cookies)],
        )
        .await?;
        assert_eq!(st, 200, "webauthn/login/finish toggle ON: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(
            common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );
        assert_eq!(
            common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()).as_deref(),
            Some(jkt.as_str())
        );

        // Duplicate object keys fail before proof verification or a session write.
        reseed_cred().await?;
        let dup_raw = assertion_base.to_string();
        let dup_body = format!(
            "{},\"dpop_jwk\":{},\"dpop_jwk\":{{}}}}",
            dup_raw.strip_suffix('}').unwrap(),
            jwk
        );
        let since:String=c.query_one("SELECT clock_timestamp()::text",&[]).await?.get(0);
        let before=factors::snapshot(&c,&a,&a,&since).await?;
        let path="/auth/webauthn/login/finish";
        let reply=request(srv.addr,"POST",path,dup_body,&[("cookie",&login_cookies)]).await?;
        factors::verify(path,reply,factors::problem(400,path,"invalid JSON"))?;
        check::same("duplicate binding field has no effect",&before,&factors::snapshot(&c,&a,&a,&since).await?)?;

        // Toggle ON + malformed dpop_jwk -> unbound.
        reseed_cred().await?;
        let mut bad_req = assertion_base.clone();
        bad_req["dpop_jwk"] = json!({"kty": "RSA"});
        let (st, _, raw) = request(
            srv.addr,
            "POST",
            "/auth/webauthn/login/finish",
            bad_req.to_string(),
            &[("cookie", &login_cookies)],
        )
        .await?;
        assert_eq!(st, 200, "webauthn/login/finish malformed dpop_jwk: {raw}");
        let v: Value = serde_json::from_str(&raw)?;
        assert_eq!(common::dpop::cnf_jkt(v["access_token"].as_str().unwrap()), None);
        assert_eq!(common::dpop::cnf_jkt(v["refresh_token"].as_str().unwrap()), None);

        // DB fault reading feature.token_binding returns 500 BEFORE rp.finish_login counter bump.
        if db.app.is_some() {
            reseed_cred().await?;
            let guard = revoke::table(&db.dsn, &c, &exec, "feature_toggles").await?;
            let call = request(
                srv.addr,
                "POST",
                "/auth/webauthn/login/finish",
                with_jwk.to_string(),
                &[("cookie", &login_cookies)],
            )
            .await;
            guard.restore(&c).await?;
            let (st, _, raw) = call?;
            assert_eq!(st, 500, "webauthn/login/finish token_binding DB fault: {raw}");
            let cnt: i32 = c
                .query_one(
                    "SELECT sign_count FROM passkey_credentials WHERE user_id=$1",
                    &[&a.user],
                )
                .await?
                .get(0);
            assert_eq!(cnt, 7, "DB fault must abort before WebAuthn sign_count bump");
        }

        srv.close().await;
        assert_seeded_handle(&c, a.user, &handle).await?;
        Ok(())
    }
    .await;

    for tbl in [
        "webauthn_login_replays",
        "webauthn_ceremonies",
        "mfa_reauth_step_ups",
        "passkey_credentials",
        "session_revocations",
        "login_events",
        "sessions",
        "oauth_tokens",
    ] {
        let _ = c
            .execute(&format!("DELETE FROM {tbl} WHERE user_id=$1"), &[&a.user])
            .await;
    }
    let _ = c
        .execute(
            "DELETE FROM auth_event_log WHERE user_id=$1 OR (id>$2 AND user_id IS NULL AND event='login_failed' AND provider='webauthn')",
            &[&a.user, &null_floor],
        )
        .await;
    common::assert_receipts_unchanged(&c, &receipts).await;
    let _ = fixture::remove(&c, &a).await;
    for (key, saved) in [
        ("feature.rate_limit", saved_rate),
        ("feature.token_binding", saved_tb),
    ] {
        if let Some(prev) = saved {
            let _ = c
                .execute(
                    "INSERT INTO feature_toggles(key,enabled) VALUES($1,$2) ON CONFLICT(key) DO UPDATE SET enabled=EXCLUDED.enabled",
                    &[&key, &prev],
                )
                .await;
        } else {
            let _ = c
                .execute("DELETE FROM feature_toggles WHERE key=$1", &[&key])
                .await;
        }
    }
    c.query_one(
        "SELECT pg_advisory_unlock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    result.unwrap();
}

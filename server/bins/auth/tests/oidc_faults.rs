//! OIDC publication under PostgreSQL COMMIT wire loss and refusal on unreadable rows.
use crate::webauthn_commit as wire;
use crate::{
    common,
    common::listener::auth_server,
    provider::{gateway, grants, request, tokens, Err, SERIAL},
};
use serde_json::Value;
use setjoin_auth::{AuthServer, Config};
use setjoin_conformance::harness::Db;
use std::sync::Arc;
struct Proxy(tokio::task::JoinHandle<std::io::Result<wire::CommitCut>>);
impl Drop for Proxy {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn lost(kind: &str, cut: wire::CommitCut) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let env = grants::Env::start(false).await?;
    let result=async{
  let session=grants::session(&env,false).await?;
  let mut headers=vec![("content-type","application/x-www-form-urlencoded")];let mut method="POST";let mut path="/oauth/token".to_owned();let payload;
  let marker;
  match kind{
   "authorize"=>{method="GET";path=format!("/authorize?client_id={}&redirect_uri=https%3A%2F%2Frp.idfed1.test%2Fcallback&response_type=code&scope=openid",grants::CLIENT);payload=String::new();marker="INSERT INTO oidc_auth_requests(";},
   "complete"|"code"=>{
    let id=grants::pending(&env).await?;method="GET";
    if kind=="complete"{let page=request(env.gw.addr,"GET",&format!("/auth/oidc/op/complete?id={id}"),String::new(),&[("authorization",&session)]).await?;let csrf=grants::csrf_of(&page.2).ok_or("completion page")?;path="/auth/oidc/op/complete".to_owned();method="POST";payload=format!("id={id}&csrf={csrf}");headers.push(("authorization",session.as_str()));marker="UPDATE oidc_auth_requests SET user_id=";}
    else{payload=String::new();let r=grants::complete_flow(&env,&id,&session).await?;if r.0!=302{return Err("callback fault setup".into());}path=format!("/authorize/callback?id={id}");headers.push(("authorization",session.as_str()));marker="UPDATE oidc_auth_requests SET code_hash=";}
   },
   "consume"|"access"|"attach"=>{
    let(_,code)=tokens::code(&env).await?;payload=format!("grant_type=authorization_code&client_id={}&code={code}&redirect_uri=https%3A%2F%2Frp.idfed1.test%2Fcallback&code_verifier=dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",grants::CLIENT);
    marker=match kind{"consume"=>"rust_identity_oidc_consume(","access"=>"INSERT INTO oidc_tokens(",_=>"UPDATE oidc_tokens SET refresh_token_hash="};
   },
   _=>{let fresh=tokens::fresh(&env).await?;
    match kind{
     "rotate"=>{payload=format!("grant_type=refresh_token&client_id={}&refresh_token={}",grants::CLIENT,fresh.refresh);marker="rust_identity_oidc_rotate(";},
     "revoke"=>{path="/revoke".into();payload=format!("client_id={}&token={}",grants::CLIENT,fresh.access);marker="UPDATE oidc_tokens SET revoked_at=now() WHERE (refresh_token_hash=";},
     _=>{path="/end_session".into();payload=format!("client_id={}&id_token_hint={}",grants::CLIENT,fresh.id);marker="UPDATE oidc_tokens SET revoked_at=now() WHERE user_id=";},
    }
   }
  }
  let db=Db::for_case("IDFED1-commit").unwrap();
  let work=matches!(kind,"authorize"|"complete");
  let worker_base=db.worker_dsn().to_owned();
  let app_base=db.app_dsn();
  let (dsn,task)=wire::multiplex_commit_cut_proxy(if work{&worker_base}else{app_base},cut,marker).await;let mut proxy=Proxy(task);
  let fixture:Value=serde_json::from_str(include_str!("../../../tests/conformance/identity-login/keys.json"))?;
  let mut cfg=Config::for_secret(fixture["secret"].as_str().unwrap().into());cfg.dsn=app_base.to_owned();cfg.worker_dsn=Some(if work{dsn.clone()}else{worker_base});cfg.oidc_enabled=true;cfg.oidc_hostname="auth.idfed1.test".into();
  let _op_dir = common::oidc::configure(&mut cfg);
  let duration=std::time::Duration::from_secs(3);let exec=setjoin_pg::AppPool::from_dsn_with(if work{app_base}else{&dsn},4,setjoin_pg::Timeouts{pool_wait:duration,create:duration,statement:duration}).map_err(|e|e.0)?;
  let auth=auth_server(Arc::new(AuthServer::load(exec,cfg).await?.with_threat_gate(db.worker_dsn()).await?)).await;let gw=gateway(auth.addr,false).await;
  let response=request(gw.addr,method,&path,payload,&headers).await;
  gw.close().await;auth.close().await;let response=response?;
  let observed=tokio::time::timeout(std::time::Duration::from_secs(10),&mut proxy.0).await???;if observed!=cut{return Err("wrong COMMIT cut".into());}
  if response.2.contains("access_token")||response.2.contains("refresh_token")||response.1["location"].as_str().is_some_and(|s|s.contains("code=")){return Err("OIDC credential escaped an unknown COMMIT".into());}
  let status=match kind{"code"=>302,"complete"|"consume"=>400,_=>500};
  if response.0!=status || response.1.get("set-cookie").is_some() || response.2.contains("id_token") {
    return Err(format!("{kind} lost commit returned status {} or published a credential", response.0).into());
  }
  if kind=="code" {
    let redirect=response.1["location"].as_str().ok_or("expected callback error redirect")?;
    if !redirect.starts_with(grants::REDIRECT) || !redirect.contains("error=server_error"){
        return Err("authorization callback reported an uncertain code as successful".into());
    }
  }else if response.1.get("location").is_some(){
    return Err("unexpected redirect on lost commit".into());
  }
  let c=db.connect().await?;
  let clean_app=setjoin_pg::AppPool::from_dsn(db.app_dsn(),2).map_err(|e|e.0)?;
  let clean_worker=setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(),2).map_err(|e|e.0)?;
  let clean=setjoin_pg::AuthDb::from_pools(clean_app.clone(),clean_worker);
  let committed=cut==wire::CommitCut::AfterCommit;
  let owner=common::active_session(&clean_app,session.strip_prefix("Bearer ").ok_or("missing bearer")?,env.a.user).await;
  let foreign=grants::session(&env,true).await?;
  let foreign=common::active_session(&clean_app,foreign.strip_prefix("Bearer ").ok_or("missing foreign bearer")?,env.b.user).await;
  let requests=c.query("SELECT client_id,user_id,done,code_hash IS NOT NULL FROM oidc_auth_requests WHERE client_id IN ($1,$2)", &[&grants::CLIENT,&grants::OTHER]).await?;
  let pending=match kind{"authorize"=>committed,"complete"|"code"=>true,"consume"=>!committed,_=>false};
  if requests.len()!=usize::from(pending){return Err("authorization count disagrees with COMMIT".into());}
  for row in requests {
    let done=kind=="code" || kind=="consume" || (kind=="complete"&&committed);
    let has_code=kind=="consume" || (kind=="code"&&committed);
    if row.get::<_,String>(0)!=grants::CLIENT || row.get::<_,Option<i64>>(1)!=done.then_some(owner.user_id()) || row.get::<_,bool>(2)!=done || row.get::<_,bool>(3)!=has_code {
        return Err("authorization client, owner, completion or code binding disagrees with COMMIT".into());
    }
  }
  let tokens=c.query_one("SELECT count(*),count(*) FILTER (WHERE client_id=$1 AND user_id=$3),count(revoked_at),count(refresh_token_hash),count(*) FILTER (WHERE user_id=$4) FROM oidc_tokens WHERE client_id IN ($1,$2)",&[&grants::CLIENT,&grants::OTHER,&owner.user_id(),&foreign.user_id()]).await?;
  let n:i64=tokens.get(0);
  let expected=match kind{"authorize"|"complete"|"code"|"consume"=>0,"access"=>i64::from(committed),"rotate"=>1+i64::from(committed),_=>1};
  if n!=expected || tokens.get::<_,i64>(1)!=expected || tokens.get::<_,i64>(4)!=0{return Err(format!("{kind} leaked/lost token anchors: {n}, expected {expected}").into());}
  if tokens.get::<_,i64>(2)!=i64::from(committed&&matches!(kind,"rotate"|"revoke"|"end")){return Err("revocation escaped the publishing transaction".into());}
  let refresh=match kind{"rotate"|"revoke"|"end"=>expected,"attach"=>i64::from(committed),_=>0};
  if tokens.get::<_,i64>(3)!=refresh{return Err("refresh binding disagrees with COMMIT".into());}
  common::assert_disabled(&c,&clean_app,&owner).await;
  if kind=="authorize" {
    if setjoin_identity::oidc::client(&clean,grants::CLIENT).await?.id!=grants::CLIENT {return Err("unexpected authorization client".into());}
    env.c.execute("UPDATE oidc_clients SET enabled=false WHERE id=$1",&[&grants::CLIENT]).await?;
    if setjoin_identity::oidc::client(&clean,grants::CLIENT).await.is_ok(){return Err("disabled client could still authorize".into());}
  }
  if common::receipt_ids(&c).await!=env.receipts {return Err("OIDC wrote a CRUD receipt".into());}
  Ok::<(),Err>(())
 }.await;
    env.close().await?;
    result
}
macro_rules! cut {
    ($name:ident,$kind:literal,$cut:ident) => {
        #[tokio::test]
        async fn $name() {
            lost($kind, wire::CommitCut::$cut).await.unwrap();
        }
    };
}
cut!(authorize_before_commit, "authorize", BeforeCommit);
cut!(authorize_after_commit, "authorize", AfterCommit);
cut!(complete_before_commit, "complete", BeforeCommit);
cut!(complete_after_commit, "complete", AfterCommit);
cut!(code_before_commit, "code", BeforeCommit);
cut!(code_after_commit, "code", AfterCommit);
cut!(consume_before_commit, "consume", BeforeCommit);
cut!(consume_after_commit, "consume", AfterCommit);
cut!(access_before_commit, "access", BeforeCommit);
cut!(access_after_commit, "access", AfterCommit);
cut!(attach_before_commit, "attach", BeforeCommit);
cut!(attach_after_commit, "attach", AfterCommit);
cut!(rotate_before_commit, "rotate", BeforeCommit);
cut!(rotate_after_commit, "rotate", AfterCommit);
cut!(revoke_before_commit, "revoke", BeforeCommit);
cut!(revoke_after_commit, "revoke", AfterCommit);
cut!(end_before_commit, "end", BeforeCommit);
cut!(end_after_commit, "end", AfterCommit);

async fn decode_db() -> Result<(tokio_postgres::Client, setjoin_pg::AuthDb), Err> {
    let db = Db::for_case("IDFED1-row-decode").ok_or("assigned DB required")?;
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    let app = setjoin_pg::AppPool::from_dsn(db.app.as_deref().ok_or("DB_APP_DSN required")?, 2)
        .map_err(|e| e.0)?;
    let worker = setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2).map_err(|e| e.0)?;
    Ok((c, setjoin_pg::AuthDb::from_pools(app, worker)))
}

#[tokio::test]
async fn client_rejects_arrays_with_null_elements() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let (c, app) = decode_db().await?;
    let id = format!("oidc-decode-{}", uuid::Uuid::new_v4());
    c.execute(
        "INSERT INTO oidc_clients(id,name,secret,redirect_uris) VALUES($1,$1,'',ARRAY[$2])",
        &[&id, &grants::REDIRECT],
    )
    .await?;
    let result: Result<(), Err> = async {
        for column in ["redirect_uris", "grant_types", "scopes"] {
            c.execute(
                &format!(
                    "UPDATE oidc_clients SET {column}=array_append({column}, NULL) WHERE id=$1"
                ),
                &[&id],
            )
            .await?;
            // A decode panic fails this case after teardown.
            let (app, lookup_id) = (app.clone(), id.clone());
            let error = tokio::spawn(async move {
                setjoin_identity::oidc::client(&app, &lookup_id).await.err()
            })
            .await?;
            if error.as_deref() != Some("invalid client row") {
                return Err(format!("{column} decode returned {error:?}").into());
            }
            c.execute(
                &format!(
                    "UPDATE oidc_clients SET {column}=array_remove({column}, NULL) WHERE id=$1"
                ),
                &[&id],
            )
            .await?;
        }
        Ok(())
    }
    .await;
    c.execute("DELETE FROM oidc_clients WHERE id=$1", &[&id])
        .await?;
    result
}

#[tokio::test]
async fn unreadable_token_scopes_refuse_userinfo_and_introspection() -> Result<(), Err> {
    use setjoin_conformance::fixture;
    use setjoin_identity::oidc;

    let _serial = SERIAL.lock().await;
    let (c, app) = decode_db().await?;
    let key = crate::common::oidc::signing_key()?;
    let cipher = oidc::CodeCipher::new(b"OIDC scope decode fixture")?;
    let client = format!("oidc-decode-{}", uuid::Uuid::new_v4());
    let token = uuid::Uuid::new_v4().to_string();
    let a = fixture::account(&c, "oidc-scope-decode").await?;
    let result: Result<(), Err> = async {
        let subject = a.user.to_string();
        let encoded = cipher.encrypt(&format!("{token}:{subject}"))?;
        let access = oidc::access(&key, &cipher, "", &encoded).ok_or("fixture access token invalid")?;
        c.execute(
            "INSERT INTO oidc_clients(id,name,secret,redirect_uris) VALUES($1,$1,'',ARRAY[$2])",
            &[&client, &grants::REDIRECT],
        )
        .await?;
        c.execute(
            "INSERT INTO oidc_tokens(id,client_id,user_id,subject,scopes,expires_at) VALUES($1,$2,$3,$4,ARRAY['openid'],now()+interval '5 minutes')",
            &[&token, &client, &a.user, &subject],
        )
        .await?;
        if oidc::userinfo(&app, &access).await.is_none()
            || !oidc::introspect(&app, Some(&access), &client).await.contains("\"active\":true")
        {
            return Err("valid control token was refused".into());
        }
        c.execute(
            "UPDATE oidc_tokens SET scopes=ARRAY['openid',NULL] WHERE id=$1 AND user_id=$2",
            &[&token, &a.user],
        )
        .await?;
        let client = client.clone();
        let (info, introspection) = tokio::spawn(async move {
            (
                oidc::userinfo(&app, &access).await,
                oidc::introspect(&app, Some(&access), &client).await,
            )
        })
        .await?;
        if info.is_some() || introspection != "{\"active\":false}\n" {
            return Err("unreadable scopes did not refuse the token".into());
        }
        Ok(())
    }
    .await;
    let removed_token = c
        .execute(
            "DELETE FROM oidc_tokens WHERE id=$1 AND user_id=$2",
            &[&token, &a.user],
        )
        .await;
    let removed_client = c
        .execute("DELETE FROM oidc_clients WHERE id=$1", &[&client])
        .await;
    let removed_account = fixture::remove(&c, &a).await;
    removed_token?;
    removed_client?;
    removed_account?;
    result
}

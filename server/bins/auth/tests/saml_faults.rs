//! Real PostgreSQL cuts before/after COMMIT, through the public auth/front door.
use crate::saml::*;
use crate::webauthn_commit as wire;
struct Proxy(tokio::task::JoinHandle<std::io::Result<wire::CommitCut>>);
impl Drop for Proxy {
    fn drop(&mut self) {
        self.0.abort();
    }
}
async fn proof(
    exec: &setjoin_pg::AppPool,
    raw: &str,
) -> Result<setjoin_identity::session::Session, Err> {
    let secret = flows::fixture()["secret"].as_str().unwrap().to_owned();
    let keys = setjoin_authz::signing_keys::KeySet::load(
        &exec,
        secret.as_bytes(),
        setjoin_config_secret::CryptoProfile::Standard,
    )
    .await?;
    setjoin_identity::session::Session::verify(raw, Some(&keys), None, "mailserver")
        .ok_or("fresh signature verification failed".into())
}
async fn lost(unlink: bool, cut: wire::CommitCut) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let env = links::Env::start(false).await?;
    let result=async{
        let db=Db::for_case("IDFED3-commit").unwrap();let marker=if unlink{"rust_identity_unlink("}else{"rust_identity_saml_link_begin("};
        let mut listener=db.listen("identity_link").await?;
        let target=if unlink{db.app_dsn()}else{db.worker_dsn()};
        let (dsn,task)=wire::multiplex_commit_cut_proxy(target,cut,marker).await;let mut proxy=Proxy(task);
        let mut cfg=flows::config()?;cfg.worker_dsn=Some(if unlink{db.worker_dsn().to_owned()}else{dsn.clone()});
        let exec=setjoin_pg::AppPool::from_dsn(if unlink{&dsn}else{db.app_dsn()},4).map_err(|e|e.0)?;
        let auth=auth_server(Arc::new(AuthServer::load(exec,cfg).await?)).await;let gw=gateway(auth.addr,false).await;
        let path=if unlink{format!("/auth/identity-links/{}",env.link)}else{"/auth/saml/idfed3/link".into()};
        let response=request(gw.addr,if unlink{"DELETE"}else{"POST"},&path,if unlink{"{\"reason\":\"IDFED3 commit\"}".into()}else{String::new()},&[("cookie",&format!("access_token={}",env.token))]).await;
        gw.close().await;auth.close().await;let response=response?;
        if tokio::time::timeout(std::time::Duration::from_secs(10),&mut proxy.0).await???!=cut{return Err("wrong COMMIT cut".into());}
        if response.0!=503||response.1.get("location").is_some()||response.1.get("set-cookie").is_some()||response.2.contains("unlinked\": true"){return Err("UNKNOWN published success or cookies".into());}
        let c = db.connect().await?;
        let clean=setjoin_pg::AppPool::from_dsn(db.app_dsn(),4).map_err(|e|e.0)?;
        let clean_worker=setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(),4).map_err(|e|e.0)?;
        let clean_db=setjoin_pg::AuthDb::from_pools(clean.clone(),clean_worker);
        let committed=cut==wire::CommitCut::AfterCommit;
        let old=setjoin_authz::push::authenticate_detailed(&clean,&crate::common::fixture_keyset(),"mailserver",&env.token).await.map_err(|_|"original signature rejected")?;
        if old.user_id()!=env.a.user || setjoin_authz::push::revocation(&clean,&old).await.map_err(|_|"revocation lookup failed")? != (unlink&&committed){return Err("original session revocation disagrees with unlink commit".into());}
        let raw=if unlink&&committed{
            tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
            let raw=flows::access_age(&env.base.c,env.a.user,"aal2","gofree-idfed3-fresh",0).await?;
            use sha2::{Digest,Sha256};env.base.c.execute("INSERT INTO sessions(id,user_id,token_hash,expires_at,auth_method) VALUES('gofree-idfed3-fresh',$1,$2,now()+interval '1 hour','totp')",&[&env.a.user,&Sha256::digest(raw.as_bytes()).to_vec()]).await?;raw
        }else{env.token.clone()};
        let owner=crate::common::active_session(&clean,&raw,env.a.user).await;
        let other=crate::common::active_session(&clean,&env.other,env.b.user).await;
        let owner_state=if unlink&&committed{"detached"}else{"active"};
        for (token,user,id,state) in [(&raw,owner.user_id(),env.link,owner_state),(&env.other,other.user_id(),env.foreign_link,"active")] {
            let auth = proof(&clean,token).await?;
            let links = setjoin_identity::identity_links::list(&clean_db,&auth).await.map_err(|e|e.message)?;
            let items=links["items"].as_array().ok_or("link list missing")?;
            let expected_id = id.to_string();
            let link_matches = items.first().is_some_and(|item| item["id"].as_str() == Some(expected_id.as_str()));
            let state_matches = items.first().is_some_and(|item| item["state"] == state);
            if auth.user() != user || items.len() != 1 || !link_matches || !state_matches {
                return Err(format!("link scope mismatch: owner={} user_matches={} count={} link_matches={link_matches} state_matches={state_matches}",
                    user==env.a.user,auth.user()==user,items.len()).into());
            }
        }
        let row=c.query_one("SELECT
            (SELECT state FROM user_identity_links WHERE user_id=$1 AND id=$2),
            (SELECT count(*) FROM session_revocations WHERE user_id=$1),
            (SELECT count(*) FROM identity_auth_link_elevations WHERE user_id=$1)",&[&env.a.user,&env.link]).await?;
        let state:&str=row.get(0);
        let revocations:i64=row.get(1);
        let elevations:i64=row.get(2);
        if state!=if unlink&&committed{"detached"}else{"active"} ||
           revocations!=i64::from(unlink&&committed) || elevations!=i64::from(!unlink&&committed){
            return Err("SAML effects split from COMMIT".into())
        }
        if listener.drain(&env.base.c).await?.len()!=usize::from(unlink&&committed){return Err("NOTIFY escaped COMMIT".into());}
        crate::common::assert_disabled(&c,&clean,&owner).await;
        println!("SAML-COMMIT: {marker} {cut:?}: withheld publication; live owner-only lookup and atomic effects verified");Ok::<(),Err>(())
    }.await;
    env.close().await?;
    result
}
#[tokio::test]
async fn link_before_commit() {
    lost(false, wire::CommitCut::BeforeCommit).await.unwrap();
}
#[tokio::test]
async fn link_after_commit() {
    lost(false, wire::CommitCut::AfterCommit).await.unwrap();
}
#[tokio::test]
async fn unlink_before_commit() {
    lost(true, wire::CommitCut::BeforeCommit).await.unwrap();
}
#[tokio::test]
async fn unlink_after_commit() {
    lost(true, wire::CommitCut::AfterCommit).await.unwrap();
}

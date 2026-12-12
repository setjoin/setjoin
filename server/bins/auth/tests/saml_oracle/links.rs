//! Established-session HTTP seam and committed owned identity effects.
use super::*;
use setjoin_conformance::fixture;
use sha2::{Digest, Sha256};
pub struct Env {
    pub base: flows::Env,
    pub a: fixture::Account,
    pub b: fixture::Account,
    pub token: String,
    pub other: String,
    pub link: i64,
    pub foreign_link: i64,
    receipts: Vec<String>,
}
impl Env {
    pub async fn start(outer:bool)->Result<Self,Err>{
        let base=flows::Env::start(outer).await?;
        let a = fixture::account(&base.c, "idfed3-actor").await?;
        let b = fixture::account(&base.c, "idfed3-foreign").await?;
        let token = flows::access(&base.c, a.user, "aal2", "gofree-idfed3-session-a").await?;
        let other = flows::access(&base.c, b.user, "aal2", "gofree-idfed3-session-b").await?;
        for (user, jti, token) in [
            (a.user, "gofree-idfed3-session-a", &token),
            (b.user, "gofree-idfed3-session-b", &other),
        ] {
            base.c.execute("INSERT INTO sessions(id,user_id,token_hash,expires_at,auth_method) VALUES($1,$2,$3,now()+interval '1 hour','totp')",&[&jti,&user,&Sha256::digest(token.as_bytes()).to_vec()]).await?;
        }
        base.c.execute("INSERT INTO feature_toggles(key,enabled) VALUES('feature.identity_model_v2',true) ON CONFLICT(key) DO UPDATE SET enabled=true",&[]).await?;
        let mut ids = Vec::new();
        for (user, subject) in [
            (a.user, "idfed3-actor-subject"),
            (b.user, "idfed3-foreign-subject"),
        ] {
            let row=base.c.query_one("SELECT identity_auth_link($1,$1,'saml','idfed3',$2,'saml:34101','IDFED3 fixture')->>'linkId'",&[&user,&subject]).await?;
            ids.push(row.get::<_, String>(0).parse()?);
        }
        base.c.execute("UPDATE user_identity_links SET first_seen_at='2026-10-30T00:00:00.123456Z',last_seen_at='2026-10-30T00:00:00.123456Z' WHERE user_id IN ($1,$2)",&[&a.user,&b.user]).await?;
        let receipts = common::receipt_ids(&base.c).await;
        Ok(Self {
            base,
            a,
            b,
            token,
            other,
            link: ids[0],
            foreign_link: ids[1],
            receipts,
        })
    }
    pub async fn close(self) -> Result<(), Err> {
        for user in [self.a.user, self.b.user] {
            self.base
                .c
                .execute("DELETE FROM sessions WHERE user_id=$1", &[&user])
                .await?;
            self.base
                .c
                .execute(
                    "DELETE FROM identity_auth_link_elevations WHERE user_id=$1",
                    &[&user],
                )
                .await?;
            self.base
                .c
                .execute(
                    "DELETE FROM identity_session_eviction_intents WHERE user_id=$1",
                    &[&user],
                )
                .await?;
            self.base
                .c
                .execute(
                    "DELETE FROM oauth_tokens WHERE user_id=$1 OR revoked_by=$1",
                    &[&user],
                )
                .await?;
            self.base.c.execute("DELETE FROM ws_subscriptions WHERE user_id=$1",&[&user]).await?;
            self.base.c.execute("DELETE FROM identity_media_admissions WHERE user_id=$1",&[&user]).await?;
            cleanup_identity(&self.base.c, user).await?;
        }
        common::restore_receipts(&self.base.c, &self.receipts).await;
        fixture::remove(&self.base.c, &self.a).await?;
        fixture::remove(&self.base.c, &self.b).await?;
        self.base.close().await
    }
    pub async fn watch(&self)->Result<observation::Watch,Err>{
        observation::Watch::start(&self.base,&[&self.a,&self.b]).await
    }
}
pub async fn cleanup_identity(c: &tokio_postgres::Client, user: i64) -> Result<(), Err> {
    c.batch_execute(
        "BEGIN;ALTER TABLE identity_link_events DISABLE TRIGGER identity_link_events_append_only",
    )
    .await?;
    for sql in [
        "DELETE FROM identity_auth_shadow_link_evidence WHERE user_id=$1",
        "DELETE FROM identity_shadow_divergences WHERE user_id=$1",
        "DELETE FROM identity_read_cohort WHERE user_id=$1",
        "DELETE FROM identity_entitlement_grants WHERE user_id=$1",
        "DELETE FROM identity_attribute_authority WHERE user_id=$1",
        "DELETE FROM user_lifecycle_authorities WHERE user_id=$1",
        "DELETE FROM identity_link_events WHERE user_id=$1",
        "DELETE FROM user_identity_links WHERE user_id=$1",
    ] {
        c.execute(sql, &[&user]).await?;
    }
    c.batch_execute(
        "ALTER TABLE identity_link_events ENABLE TRIGGER identity_link_events_append_only;COMMIT",
    )
    .await?;
    Ok(())
}

pub async fn list(kind:&str)->Result<(),Err>{
    let _serial=SERIAL.lock().await;
    for outer in [false,true]{
        let env=Env::start(outer).await?;
        let result=async {
            let path=if kind=="cross-tenant"{format!("/auth/identity-links?user_id={}",env.b.user)}else{"/auth/identity-links".into()};
            if kind=="infinity" {
                env.base.c.execute("UPDATE user_identity_links SET last_seen_at='infinity' WHERE id=$1 AND user_id=$2",&[&env.link,&env.a.user]).await?;
            }
            let cookie=format!("access_token={}",if kind=="invalid-input"{"invalid-token"}else{&env.token});
            let watch=env.watch().await?;
            let reply=request(env.base.gw.addr,"GET",&path,String::new(),&[("cookie",&cookie)]).await?;
            let expected=match kind{
                "invalid-input"=>common::factors::unauthorized(),
                "infinity"=>problem(503,"","identity links unavailable"),
                "success"|"cross-tenant"=>{
                    let name=format!("SAML authentication {}",&common::http::digest(flows::ENTITY)[..12]);
                    (200,json!({"content-type":"application/json","cache-control":"no-store"}),
                        json!({"items":[{"id":env.link.to_string(),"kind":"saml","state":"active","displayName":name,
                                    "lastSeenAt":"2026-10-30T00:00:00.123456Z"}]}))
                }
                _=>return Err("unknown link list case".into())
            };
            verify(&path,reply,expected)?;
            watch.unchanged(&env.base).await
        }.await;
        env.close().await?;
        result?;
    }
    Ok(())
}

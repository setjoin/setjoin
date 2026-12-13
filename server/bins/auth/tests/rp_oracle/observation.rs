//! Scope observations to the fixture principals, the registered provider and
//! newly created identities. Listen before each request, even for refusals.
use super::*;
use setjoin_conformance::{fixture::Account,harness::Listener};

pub(super) struct Watch{
    principals:Vec<i64>,
    since:String,
    before:Value,
    listeners:Vec<Listener>,
    started:i64,
}

pub(super) struct Observed{
    pub wanted:Value,
    pub after:Value,
    pub started:i64,
    calls:Vec<Value>,
    notifications:Vec<Value>,
}

async fn stores(c:&tokio_postgres::Client,principals:&[i64],since:&str)->Result<Value,Err>{
    let row=c.query_one("WITH owned AS (
            SELECT id FROM users WHERE id=ANY($1) OR oidc_issuer=$2 OR email='actor@idfed2.test'
        ) SELECT array(SELECT id FROM owned ORDER BY id),
            array(SELECT id FROM mailboxes WHERE user_id IN (SELECT id FROM owned) ORDER BY id)",
            &[&principals,&idp::ISSUER]).await?;
    let users:Vec<i64>=row.get(0);
    let mailboxes:Vec<i64>=row.get(1);
    let mut state=common::factors::scoped_snapshot(c,&users,&mailboxes,since).await?;
    let raw:String=c.query_one("SELECT jsonb_build_object(
        'links',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM user_identity_links t WHERE user_id=ANY($1)),
        'events',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM identity_link_events t WHERE user_id=ANY($1)),
        'entitlements',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM identity_entitlement_grants t WHERE user_id=ANY($1)),
        'elevations',(SELECT coalesce(jsonb_agg(t ORDER BY created_at,flow_id),'[]') FROM identity_auth_link_elevations t WHERE user_id=ANY($1)),
        'held',(SELECT coalesce(jsonb_agg(t ORDER BY flow_id),'[]') FROM oidc_link_completions t WHERE provider_key='oidc:idfed2'),
        'members',(SELECT coalesce(jsonb_agg(t ORDER BY group_id,mailbox_id),'[]') FROM distribution_group_members t WHERE mailbox_id=ANY($2)),
        'group_sources',(SELECT coalesce(jsonb_agg(t ORDER BY group_id,mailbox_id,provider_key),'[]') FROM sso_distribution_group_provenance t WHERE mailbox_id=ANY($2)),
        'roles',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM admin_role_assignments t WHERE user_id=ANY($1)),
        'role_sources',(SELECT coalesce(jsonb_agg(t ORDER BY assignment_id,provider_key),'[]') FROM sso_admin_role_provenance t WHERE assignment_id IN
            (SELECT id FROM admin_role_assignments WHERE user_id=ANY($1))),
        'audit_since',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM admin_audit_log t WHERE occurred_at >= $3::text::timestamptz)
        )::text",&[&users,&mailboxes,&since]).await?.get(0);
    state.as_object_mut().unwrap().extend(serde_json::from_str::<serde_json::Map<String,Value>>(&raw)?);
    Ok(state)
}

impl Watch{
    pub async fn public(env:&flows::Env)->Result<Self,Err>{ Self::start(env,&[]).await }
    pub async fn start(env:&flows::Env,owners:&[&Account])->Result<Self,Err>{
        let principals=owners.iter().map(|a|a.user).collect::<Vec<_>>();
        let db=Db::for_case("IDFED2-observe").ok_or("assigned DB required")?;
        let mut listeners=vec![db.listen("identity_link").await?,db.listen("session_revoke").await?];
        for owner in owners{listeners.push(db.listen(&format!("tag:{}",owner.mailbox)).await?);}
        let since:String=env.c.query_one("SELECT clock_timestamp()::text",&[]).await?.get(0);
        let before=stores(&env.c,&principals,&since).await?;
        env.idp.state.calls.lock().unwrap().clear();
        Ok(Self{principals,since,before,listeners,started:jiff::Timestamp::now().as_second()})
    }

    pub async fn finish(self,env:&flows::Env)->Result<Observed,Err>{
        let calls=std::mem::take(&mut *env.idp.state.calls.lock().unwrap());
        let after=stores(&env.c,&self.principals,&self.since).await?;
        let mut notifications=vec![];
        for (n,mut listener) in self.listeners.into_iter().enumerate(){
            for raw in listener.drain(&env.c).await?{
                if n!=0{return Err("unexpected RP session or mailbox notification".into())}
                notifications.push(serde_json::from_str(&raw)?);
            }
        }
        Ok(Observed{wanted:self.before,after,started:self.started,calls,notifications})
    }

    pub async fn unchanged(self,env:&flows::Env)->Result<(),Err>{
        let result=self.finish(env).await?;
        result.no_calls()?;
        result.verify(&[])
    }
}

impl Observed{
    pub fn no_calls(&self)->Result<(),Err>{
        if !self.calls.is_empty(){return Err("unexpected HTTPS provider request".into())}
        Ok(())
    }

    /// Check ordered requests including the actual single-use code, PKCE
    /// verifier, registered callback URI, client auth and key-fetch decision.
    pub fn calls(&self,code:&str,verifier:&str,kind:&str)->Result<(),Err>{
        use base64::{engine::general_purpose::STANDARD,Engine};
        let password=if kind=="client-secret"{"rp secret+&/340"}else{""};
        let password=form_urlencoded::byte_serialize(password.as_bytes()).collect::<String>();
        let basic=format!("Basic {}",STANDARD.encode(format!("{}:{password}",idp::CLIENT)));
        let form=form_urlencoded::Serializer::new(String::new()).extend_pairs([
            ("grant_type","authorization_code"),("code",code),("code_verifier",verifier),("redirect_uri",idp::REDIRECT)
        ]).finish();
        let mut expected=vec![json!({"method":"POST","path":"/token","authorization":basic,"form":form})];
        if kind=="pkce-mismatch"{
            expected.push(json!({"method":"POST","path":"/token","authorization":"",
                "form":format!("{form}&client_id={}",idp::CLIENT)}));
        }else if !matches!(kind,"bad-issuer"|"bad-audience"|"multi-audience-no-azp"|"bad-azp"|"repeat"|"replay"){
            expected.push(json!({"method":"GET","path":"/keys","authorization":"","form":""}));
        }
        check::same("ordered provider calls",&json!(expected),&json!(self.calls))?;
        Ok(())
    }

    pub fn verify(self,links:&[Value])->Result<(),Err>{
        check::same("identity notifications",&json!(links),&json!(self.notifications))?;
        check::same("RP stores",&self.wanted,&self.after)?;
        Ok(())
    }
}

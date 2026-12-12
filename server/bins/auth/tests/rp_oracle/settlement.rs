//! End-to-end callback settlement including both owners, memberships and the
//! independent first-party credential issued to the resolved local account.
use super::*;
use super::observation::{Observed,Watch};
use setjoin_conformance::fixture::{self,Account};
use common::{factors::{self,receipt,verify,problem},http::{digest,timestamp,fresh_id}};

pub(crate) async fn run(kind:&str)->Result<(),Err>{
    let extra = if kind.starts_with("jit") {
        json!({"jit_enabled":true})
    } else {
        json!({})
    };
    flows::both(kind,extra,settle).await
}

async fn settle(env:&flows::Env,kind:&str)->Result<(),Err>{
    cleanup_leftovers(&env.c).await?;
    let a = fixture::account(&env.c, "idfed2-actor").await?;
    let b = fixture::account(&env.c, "idfed2-foreign").await?;
    let mut created = None;
    let mut group = None;
    let mut department = None;
    let old_mode = env
        .c
        .query_opt(
            "SELECT read_mode FROM identity_sources WHERE provider_key='oidc:idfed2'",
            &[],
        )
        .await?
        .map(|r| r.get::<_, String>(0));
    let receipts = common::receipt_ids(&env.c).await;
    let result=async{
        let mut email:String=env.c.query_one("SELECT email FROM users WHERE id=$1",&[&a.user]).await?.get(0);
        env.c.execute("UPDATE users SET oidc_subject='actor-subject',oidc_issuer=$2 WHERE id=$1",&[&a.user,&idp::ISSUER]).await?;
        if kind=="jit-create"{env.c.execute("UPDATE users SET oidc_subject=NULL,oidc_issuer=NULL WHERE id=$1",&[&a.user]).await?;}
        if kind=="address-collision"{env.c.execute("UPDATE users SET oidc_subject=NULL,oidc_issuer=NULL WHERE id=$1",&[&a.user]).await?;}
        if !matches!(kind, "jit-create" | "address-collision") {
            env.c.query_one("SELECT identity_auth_link($1,$1,'oidc',$2,'actor-subject','oidc:idfed2','IDFED2 fixture')",&[&a.user,&idp::ISSUER]).await?;
        }
        if kind=="disabled"{env.c.execute("UPDATE users SET enabled=false WHERE id=$1",&[&a.user]).await?;}
        if kind.starts_with("jit"){
            let domain=env.c.query_one("SELECT name FROM domains WHERE id=$1",&[&a.domain]).await?.get::<_,String>(0);
            email=format!("provisioned@{domain}");
        }
        if kind.starts_with("groups-"){
            let g:i64=env.c.query_one("INSERT INTO distribution_groups(mailbox_id) VALUES($1) RETURNING id",&[&b.mailbox]).await?.get(0);group=Some(g);
            let d:i64=env.c.query_one("INSERT INTO departments(name,path,ldap_ou) VALUES('IDFED2','idfed2/','OU=idfed2') RETURNING id",&[]).await?.get(0);department=Some(d);
            if matches!(kind,"groups-remove"|"groups-absent"){
                env.c.execute("INSERT INTO distribution_group_members(group_id,mailbox_id,source) VALUES($1,$2,'sso')",&[&g,&a.mailbox]).await?;
                env.c.execute("INSERT INTO sso_distribution_group_provenance(provider_key,group_id,mailbox_id) VALUES('oidc:idfed2',$1,$2)",&[&g,&a.mailbox]).await?;
            }
            env.configure(json!({"group_claim":if kind=="groups-absent"{"absent"}else{"groups"},"group_mappings":[{"idp_group":"engineering","distribution_group_id":g,"admin_role":"auditor","department_id":if kind=="groups-failure"{-1}else{d}}]})).await?;
        }
        if kind.starts_with("normalized"){
            env.c.execute("UPDATE identity_sources SET read_mode='normalized' WHERE provider_key='oidc:idfed2'",&[]).await?;
            if kind=="normalized-stale"{
                env.c.batch_execute(&format!("CREATE FUNCTION idfed2_fence_change() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN UPDATE user_identity_links SET generation=generation+1 WHERE user_id=NEW.id;RETURN NEW;END;$$; CREATE TRIGGER idfed2_fence_change AFTER UPDATE OF email ON users FOR EACH ROW WHEN(NEW.id={}) EXECUTE FUNCTION idfed2_fence_change();",a.user)).await?;
            }
        }
        let flow=flows::login_flow(env).await?;
        let cookie=flow.iter().map(|(k,v)|format!("{k}={v}")).collect::<Vec<_>>().join("; ");
        let mut extra=json!({"email":email,"email_verified":true});
        if kind=="normalized-stale"{extra["email"]=json!(format!("renamed@{}",email.split_once('@').unwrap().1));}
        if kind=="groups-remove"{extra["groups"]=json!([]);}
        if kind=="groups-failure"{extra["email"]=json!(format!("updated@{}",email.split_once('@').unwrap().1));}
        if kind=="profile-invalid"{extra["email"]=json!("not-an-address");}
        if kind=="profile-conflict"{extra["email"]=json!(env.c.query_one("SELECT email FROM users WHERE id=$1",&[&b.user]).await?.get::<_,String>(0));}

        let code=env.idp.state.code(&flow["oidc_verifier"],&flow["oidc_nonce"],extra);
        let path=flows::callback_path(&flow["oidc_state"],&code);
        let foreign=b.user.to_string();
        let mut request_headers=vec![("cookie",cookie.as_str())];
        if kind=="cross-tenant"{request_headers.push(("x-user-id",&foreign));request_headers.push(("authorization","Bearer foreign"));}
        let scenario=Callback{env,a:&a,b:&b,group,department,code:&code,flow:&flow};
        if kind=="repeat"{
            scenario.send("success",&path,&request_headers,&mut created).await?;
        }
        scenario.send(kind,&path,&request_headers,&mut created).await
    }.await;
    env.c.batch_execute("DROP TRIGGER IF EXISTS idfed2_fence_change ON users;DROP FUNCTION IF EXISTS idfed2_fence_change()").await?;
    if kind.starts_with("normalized") {
        if let Some(mode) = &old_mode {
            env.c
                .execute(
                    "UPDATE identity_sources SET read_mode=$1 WHERE provider_key='oidc:idfed2'",
                    &[&mode],
                )
                .await?;
        }
    }
    common::restore_receipts(&env.c, &receipts).await;
    if let Some(g) = group {
        env.c
            .execute("DELETE FROM distribution_groups WHERE id=$1", &[&g])
            .await?;
    }
    if let Some(row) = created {
        cleanup_identity(&env.c, row.user).await?;
        fixture::remove(&env.c, &row).await?;
    }
    cleanup_identity(&env.c, a.user).await?;
    fixture::remove(&env.c, &a).await?;
    fixture::remove(&env.c, &b).await?;
    if let Some(d) = department {
        env.c
            .execute("DELETE FROM departments WHERE id=$1", &[&d])
            .await?;
    }
    // Any settled OIDC login creates the source, not only the normalized variants: remove it
    // (once unlinked) so no later suite sees a leftover identity source.
    env.c
        .execute(
            "WITH s AS (SELECT x.id FROM identity_sources x WHERE x.provider_key IN ('oidc:idfed2') AND NOT EXISTS (SELECT 1 FROM user_identity_links l WHERE l.source_id=x.id)), a AS (DELETE FROM identity_auth_shadow_hours WHERE source_id IN (SELECT id FROM s)), b AS (DELETE FROM identity_auth_shadow_link_evidence WHERE source_id IN (SELECT id FROM s)), c AS (DELETE FROM identity_shadow_divergences WHERE source_id IN (SELECT id FROM s)) DELETE FROM identity_sources WHERE id IN (SELECT id FROM s)",
            &[],
        )
        .await?;
    result
}

struct Callback<'a>{
    env:&'a flows::Env,
    a:&'a Account,
    b:&'a Account,
    group:Option<i64>,
    department:Option<i64>,
    code:&'a str,
    flow:&'a flows::Flow,
}
impl Callback<'_>{
    async fn send(&self,kind:&str,path:&str,headers:&[(&str,&str)],created:&mut Option<Account>)->Result<(),Err>{
        let watch=Watch::start(self.env,&[self.a,self.b]).await?;
        let response=request(self.env.gw.addr,"GET",path,String::new(),headers).await?;
        let mut x=watch.finish(self.env).await?;
        x.calls(self.code,&self.flow["oidc_verifier"],kind)?;
        let expected=match kind{
            "address-collision"=>problem(409,flows::CALLBACK,"explicit account linking is required"),
            "profile-invalid"=>problem(409,flows::CALLBACK,"SSO profile reconciliation failed"),
            "groups-failure"=>{
                receipt(&mut x.wanted,"rp-settle");
                problem(409,flows::CALLBACK,"SSO entitlement reconciliation failed")
            }
            "disabled"=>problem(401,flows::CALLBACK,"user not found"),
            "repeat"=>problem(401,flows::CALLBACK,"token exchange failed"),
            "success"|"profile"|"cross-tenant"|"jit"|"jit-create"|"profile-conflict"|"normalized"|"normalized-stale"|
            "groups-first"|"groups-remove"|"groups-absent"=>{
                let actor=if kind=="jit-create"{
                    *created=Some(self.jit(&mut x).await?);
                    created.as_ref().unwrap()
                }else{self.a};
                let link=x.wanted["links"].as_array().unwrap().iter().find(|r|r["user_id"]==actor.user).ok_or("missing identity")?.clone();
                self.mappings(kind,&mut x,&link).await?;
                reconciled(&mut x,actor.user,&link)?;
                receipt(&mut x.wanted,"rp-settle");
                let access=flows::cookies(&response.1).remove("access_token").ok_or("no first-party login cookie")?;
                sign_in(&self.env.c,&mut x,actor.user,&access,kind=="groups-first").await?;
                (303,json!({"location":"/apps","cache-control":"no-store",
                    "set-cookie":[format!("access_token={access}; Path=/; Max-Age=3600; HttpOnly; SameSite=Strict")]}),json!(""))
            }
            _=>return Err("unknown settlement outcome".into())
        };
        let login=flows::cookies(&response.1);
        verify(flows::CALLBACK,response,flows::cleared(expected,kind!="repeat"))?;
        x.verify(&[])?;
        if kind=="profile"{
            let watch=Watch::start(self.env,&[self.a,self.b]).await?;
            let email:String=self.env.c.query_one("SELECT email FROM users WHERE id=$1",&[&self.a.user]).await?.get(0);
            let reply=request(self.env.gw.addr,"GET","/auth/me",String::new(),
                &[("authorization",&format!("Bearer {}",login["access_token"]))]).await?;
            verify("/auth/me",reply,(200,json!({"content-type":"application/json"}),
                json!({"user_id":self.a.user,"display_name":"idfed2-actor","email":email,"is_admin":false,
                    "has_mailbox":true,"totp_enabled":false,"totp_enabled_at":null,"delegates":[],"aliases":[],"account_type":"member"})))?;
            watch.unchanged(self.env).await?;
        }
        Ok(())
    }

    async fn jit(&self,x:&mut Observed)->Result<Account,Err>{
        let domain=self.a.domain;
        let name:String=self.env.c.query_one("SELECT name FROM domains WHERE id=$1",&[&domain]).await?.get(0);
        let email=format!("provisioned@{name}");
        let owner=self.env.c.query_one("SELECT u.id,m.id FROM users u JOIN mailboxes m ON m.user_id=u.id AND m.is_primary
            WHERE u.email=$1 AND u.domain_id=$2 AND u.oidc_issuer=$3 AND u.oidc_subject='actor-subject'",
            &[&email,&domain,&idp::ISSUER]).await?;
        let user:i64=owner.get(0);
        let mailbox:i64=owner.get(1);
        if user==self.a.user||user==self.b.user{return Err("JIT did not create a distinct owner".into())}
        let actor=Account{user,mailbox,domain:0,inbox:0,label:0,two_labels:0,inbox_only:0};
        let mut person=check::row_mut(&mut x.wanted["users"],"id",&json!(self.a.user))?.clone();
        let actual=check::row_mut(&mut x.after["users"],"id",&json!(user))?;
        timestamp(&actual["created_at"],x.started)?;
        person["id"]=json!(user);
        person["email"]=json!(email);
        person["username"]=json!("provisioned");
        person["display_name"]=json!("provisioned");
        person["sync_source"]=json!("sso");
        person["password_hash"]=Value::Null;
        person["oidc_subject"]=json!("actor-subject");
        person["oidc_issuer"]=json!(idp::ISSUER);
        person["created_at"]=actual["created_at"].clone();
        person["updated_at"]=actual["created_at"].clone();
        x.wanted["users"].as_array_mut().unwrap().push(person);
        let mut primary=check::row_mut(&mut x.wanted["mailboxes"],"id",&json!(self.a.mailbox))?.clone();
        primary["id"]=json!(mailbox);
        primary["user_id"]=json!(user);
        primary["email"]=json!(email);
        primary["display_name"]=json!("provisioned");
        primary["created_at"]=actual["created_at"].clone();
        primary["updated_at"]=actual["created_at"].clone();
        x.wanted["mailboxes"].as_array_mut().unwrap().push(primary);
        let source:i64=self.env.c.query_one("SELECT id FROM identity_sources WHERE provider_key='oidc:idfed2'",&[]).await?.get(0);
        let link=add_link(x,user,source,"actor-subject","jit",json!({"providerDigest":digest(idp::ISSUER)}))?;
        let mut event=event(x,user,&link,"auth_jit_created","federated JIT created a new local-lifecycle person",json!({"kind":"oidc"}))?;
        event["after_digest"]=json!(format!("\\x{}",digest(&format!("{user}:{}",link["id"]))));
        x.wanted["events"].as_array_mut().unwrap().push(event);
        Ok(actor)
    }

    async fn mappings(&self,kind:&str,x:&mut Observed,link:&Value)->Result<(),Err>{
        let Some(group)=self.group else{return Ok(())};
        let mailbox=self.a.mailbox;
        if kind=="groups-remove"{
            for field in ["members","group_sources"]{
                x.wanted[field].as_array_mut().unwrap().retain(|r|r["group_id"]!=group||r["mailbox_id"]!=mailbox);
            }
            return Ok(())
        }
        let generation:i64=self.env.c.query_one("SELECT generation FROM identity_sources WHERE provider_key='oidc:idfed2'",&[]).await?.get(0);
        if kind=="groups-first"{
            let when=&x.after["members"][0]["added_at"];
            timestamp(when,x.started)?;
            x.wanted["members"]=json!([{"group_id":group,"mailbox_id":mailbox,"added_at":when,"source":"sso"}]);
            x.wanted["group_sources"]=json!([{"provider_key":"oidc:idfed2","group_id":group,"mailbox_id":mailbox,"created_at":when}]);
            let id=fresh_id(&x.after["roles"][0],None)?;
            x.wanted["roles"]=json!([{"id":id,"user_id":self.a.user,"role_group_id":4,"domain_override":null,"granted_by":null,
                "granted_at":when,"expires_at":null,"scope_type":null,"scope_id":null,"eligible":false,"activated_until":null}]);
            x.wanted["role_sources"]=json!([{"provider_key":"oidc:idfed2","assignment_id":id,"created_at":when}]);
            check::row_mut(&mut x.wanted["users"],"id",&json!(self.a.user))?["department_id"]=json!(self.department);
        }
        let grants=x.wanted["entitlements"].as_array_mut().unwrap();
        let subjects=[("mailbox",mailbox,"distribution_group",group),("person",self.a.user,"admin_role_group",4)];
        for &(target_kind,target_id,kind,id) in &subjects[..if kind=="groups-first"{2}else{1}]{
            let row=&x.after["entitlements"][grants.len()];
            let grant=fresh_id(row,grants.last())?;
            let when=&row["created_at"];
            timestamp(when,x.started)?;
            grants.push(json!({"id":grant,"user_id":self.a.user,"target_kind":target_kind,"target_id":target_id,
                "entitlement_kind":kind,"entitlement_id":id,"provenance_kind":"source",
                "source_id":link["source_id"],"link_id":link["id"],"source_object":format!("oidc:idfed2:{kind}:{id}"),
                "generation":generation,"granted_by":null,"valid_from":when,"valid_until":null,"revoked_at":null,
                "created_at":when,"updated_at":when}));
        }
        Ok(())
    }
}

pub(super) fn add_link(x:&mut Observed,user:i64,source:i64,subject:&str,method:&str,evidence:Value)->Result<Value,Err>{
    let links=x.wanted["links"].as_array_mut().unwrap();
    let added=&x.after["links"][links.len()];
    let id=fresh_id(added,links.last())?;
    let created=&added["created_at"];
    timestamp(created,x.started)?;
    let link=json!({"id":id,"user_id":user,"source_id":source,"external_subject":subject,
        "purposes":["authenticate"],"state":"active","generation":1,"link_method":method,"evidence":evidence,
        "first_seen_at":created,"last_seen_at":created,"detached_by":null,"detached_at":null,"detached_reason":null,
        "created_at":created,"updated_at":created});
    links.push(link.clone());
    Ok(link)
}
pub(super) fn event(x:&Observed,user:i64,link:&Value,action:&str,reason:&str,metadata:Value)->Result<Value,Err>{
    let events=x.wanted["events"].as_array().unwrap();
    let actual=&x.after["events"][events.len()];
    let id=fresh_id(actual,events.last())?;
    uuid::Uuid::parse_str(actual["correlation_id"].as_str().ok_or("missing event correlation")?)?;
    timestamp(&actual["occurred_at"],x.started)?;
    Ok(json!({"id":id,"occurred_at":actual["occurred_at"],"actor_user_id":null,"user_id":user,
        "source_id":link["source_id"],"link_id":link["id"],"transition_id":null,"action":action,"reason":reason,
        "correlation_id":actual["correlation_id"],"before_digest":null,"after_digest":null,"metadata":metadata}))
}

pub(super) fn reconciled(x:&mut Observed,user:i64,link:&Value)->Result<(),Err>{
    let event=event(x,user,link,"entitlements_reconciled","source-scoped SSO entitlement reconciliation",json!({"providerKey":"oidc:idfed2"}))?;
    x.wanted["events"].as_array_mut().unwrap().push(event);
    Ok(())
}

async fn sign_in(c:&tokio_postgres::Client,x:&mut Observed,user:i64,access:&str,admin:bool)->Result<(),Err>{
    let owner=check::row_mut(&mut x.wanted["users"],"id",&json!(user))?;
    let email=owner["email"].as_str().ok_or("owner email")?.to_owned();
    let agent="IDFED2 oracle";
    let sign=factors::SignIn{user,email:&email,agent,started:x.started};
    let (claims,mut expected)=sign.claims(access,"access",3600)?;
    let family=uuid::Uuid::parse_str(claims["fam"].as_str().ok_or("no minted family")?)?;
    if family.get_version_num()!=4{return Err("invalid RP family".into())}
    let family=family.to_string();
    expected["fam"]=json!(family);
    expected["acr"]=json!("aal1");
    expected["amr"]=json!(["pwd"]);
    if admin{expected["admin"]=json!(true);}
    check::same("RP access claims",&expected,&claims)?;
    let rows=x.wanted["oauth"].as_array_mut().unwrap();
    let row=&x.after["oauth"][rows.len()];
    let id=fresh_id(row,rows.last())?;
    factors::lifetime(row,"issued_at",2_592_000,x.started)?;
    let hash=row["token_hash"].as_str().and_then(|v|v.strip_prefix("\\x")).filter(|s|s.len()==64&&s.bytes().all(|b|b.is_ascii_hexdigit())).ok_or("opaque refresh anchor")?;
    if hash==digest(access)||rows.iter().any(|r|r["family_id"]==family||r["token_hash"]==row["token_hash"]){return Err("reused family or token hash".into())}
    rows.push(json!({"id":id,"user_id":user,"client_id":null,"token_hash":row["token_hash"],"token_type":"refresh","scope":[],
        "issued_at":row["issued_at"],"expires_at":row["expires_at"],"revoked_at":null,"revoked_by":null,"previous_token_hash":null,
        "last_used_at":null,"last_used_protocol":null,"rotated_at":null,"family_id":family}));
    let persisted=check::row_mut(&mut x.after["sessions"],"id",&claims["jti"])?;
    factors::lifetime(persisted,"created_at",3600,x.started)?;
    x.wanted["sessions"].as_array_mut().unwrap().push(json!({"id":claims["jti"],"user_id":user,"token_hash":format!("\\x{}",digest(access)),
        "ip":"127.0.0.1","user_agent":agent,"auth_method":"password","ad_grace_until":null,
        "expires_at":persisted["expires_at"],"created_at":persisted["created_at"],"last_seen_at":persisted["created_at"]}));
    factors::sign_in(&mut x.wanted,&x.after,x.started,true,Some(user),&email)?;
    receipt(&mut x.wanted,"rp-mint");
    receipt(&mut x.wanted,"rp-mint");
    factors::receipt_pair(c,user,&json!(family),"rp-mint","rp-mint").await?;
    Ok(())
}
pub(crate) async fn session_token(user: i64, email: &str, acr: &str) -> Result<String, Err> {
    let exec = setjoin_pg::AppPool::from_dsn(&std::env::var("DB_APP_DSN")?, 4).unwrap();
    let keys = setjoin_authz::signing_keys::KeySet::load(
        &exec,
        fixture()["secret"].as_str().unwrap().as_bytes(),
        setjoin_config_secret::CryptoProfile::Standard,
    )
    .await?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    keys.sign(&json!({"uid":user,"email":email,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],"iat":now-60,"nbf":now-60,"exp":now+3600,"jti":"idfed2-session","fam":"idfed2-family","acr":acr,"amr":["pwd","otp"]}).to_string()).map_err(Into::into)
}
pub(crate) async fn identity_effects(c: &tokio_postgres::Client, user: i64) -> Result<Value, Err> {
    let row=c.query_one("SELECT jsonb_build_object('links',(SELECT coalesce(jsonb_agg(jsonb_build_object('state',state,'generation',generation,'subject',external_subject) ORDER BY id),'[]') FROM user_identity_links WHERE user_id=$1),'events',(SELECT coalesce(jsonb_agg(action ORDER BY id),'[]') FROM identity_link_events WHERE user_id=$1),'grants',(SELECT count(*) FROM identity_entitlement_grants WHERE user_id=$1 AND revoked_at IS NULL))::text",&[&user]).await?;
    Ok(serde_json::from_str(&row.get::<_, String>(0))?)
}

pub(crate) async fn cleanup_identity(c: &tokio_postgres::Client, user: i64) -> Result<(), Err> {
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
pub(crate) async fn cleanup_leftovers(c: &tokio_postgres::Client) -> Result<(), Err> {
    let rows=c.query("SELECT u.id,u.domain_id,m.id FROM users u JOIN mailboxes m ON m.user_id=u.id AND m.is_primary WHERE u.username LIKE 'idfed2-actor@oracle-%' OR u.username LIKE 'idfed2-foreign@oracle-%'",&[]).await?;
    for r in rows {
        let user = r.get(0);
        cleanup_identity(c, user).await?;
        let a = fixture::Account {
            user,
            domain: r.get(1),
            mailbox: r.get(2),
            inbox: 0,
            label: 0,
            two_labels: 0,
            inbox_only: 0,
        };
        fixture::remove(c, &a).await?;
    }
    Ok(())
}

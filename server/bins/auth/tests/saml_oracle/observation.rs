//! Read the committed state independently of the SAML handlers. Use a
//! PostgreSQL listener barrier even when an operation should leave no trace.
use super::*;
use setjoin_conformance::{fixture::Account,harness::Listener};

pub(crate) struct Watch{
    users:Vec<i64>,
    before:Value,
    since:String,
    listeners:Vec<(String,Listener)>,
    pub started:i64,
}

pub(crate) struct Observed{
    pub wanted:Value,
    pub after:Value,
    pub started:i64,
    notices:Vec<Value>,
}

async fn stores(c:&tokio_postgres::Client,principals:&[i64],since:&str)->Result<Value,Err>{
    let row=c.query_one("WITH owned AS (
        SELECT id FROM users WHERE id=ANY($1)
            OR saml_idp_entity_id IN ('idfed3','https://idp.idfed3.test/path','idfed3-sentinel')
            OR email='actor@idfed3.test')
        SELECT array(SELECT id FROM owned ORDER BY id),
               array(SELECT id FROM mailboxes WHERE user_id IN (SELECT id FROM owned) ORDER BY id)",&[&principals]).await?;
    let users:Vec<i64>=row.get(0);
    let mailboxes:Vec<i64>=row.get(1);
    let mut state=common::factors::scoped_snapshot(c,&users,&mailboxes,since).await?;
    let raw:String=c.query_one("SELECT jsonb_build_object(
        'links',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM user_identity_links t WHERE user_id=ANY($1)),
        'events',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM identity_link_events t WHERE user_id=ANY($1)),
        'entitlements',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM identity_entitlement_grants t WHERE user_id=ANY($1)),
        'elevations',(SELECT coalesce(jsonb_agg(t ORDER BY created_at,flow_id),'[]') FROM identity_auth_link_elevations t WHERE user_id=ANY($1)),
        'held',(SELECT coalesce(jsonb_agg(t ORDER BY flow_id),'[]') FROM saml_link_completions t WHERE registration_id IN (34101,34102)),
        'consumed',(SELECT coalesce(jsonb_agg(t ORDER BY assertion_id),'[]') FROM used_saml_assertions t WHERE assertion_id LIKE 'idfed3-%'),
        'admissions',(SELECT coalesce(jsonb_agg(t ORDER BY user_id,room_name,identity),'[]') FROM identity_media_admissions t WHERE user_id=ANY($1)),
        'evictions',(SELECT coalesce(jsonb_agg(t ORDER BY event_id,room_name,identity),'[]') FROM identity_session_eviction_intents t WHERE user_id=ANY($1)),
        'ws',(SELECT coalesce(jsonb_agg(t ORDER BY user_id),'[]') FROM ws_subscriptions t WHERE user_id=ANY($1)),
        'audit_since',(SELECT coalesce(jsonb_agg(to_jsonb(t)-'checksum' ORDER BY id),'[]') FROM admin_audit_log t WHERE occurred_at >= $2::text::timestamptz)
        )::text",&[&users,&since]).await?.get(0);
    state.as_object_mut().unwrap().extend(serde_json::from_str::<serde_json::Map<String,Value>>(&raw)?);
    Ok(state)
}

impl Watch{
    pub async fn start(env:&flows::Env,owners:&[&Account])->Result<Self,Err>{
        let users=owners.iter().map(|a|a.user).collect::<Vec<_>>();
        let db=Db::for_case("IDFED3-observe").ok_or("assigned DB required")?;
        let mut channels=vec!["session_revoke".into(),"identity_link".into()];
        for owner in owners{
            channels.push(format!("token_revoked:{}",owner.user));
            channels.push(format!("tag:{}",owner.mailbox));
        }
        let mut listeners=vec![];
        for channel in channels{
            let listener=db.listen(&channel).await?;
            listeners.push((channel,listener));
        }
        let since:String=env.c.query_one("SELECT clock_timestamp()::text",&[]).await?.get(0);
        let before=stores(&env.c,&users,&since).await?;
        Ok(Self{users,before,since,listeners,started:jiff::Timestamp::now().as_second()})
    }

    pub async fn finish(self,env:&flows::Env)->Result<Observed,Err>{
        let after=stores(&env.c,&self.users,&self.since).await?;
        let mut notices=vec![];
        for (channel,mut listener) in self.listeners{
            for text in listener.drain(&env.c).await?{
                notices.push(json!([channel,serde_json::from_str::<Value>(&text)?]));
            }
        }
        Ok(Observed{wanted:self.before,after,started:self.started,notices})
    }

    pub async fn unchanged(self,env:&flows::Env)->Result<(),Err>{
        self.finish(env).await?.verify(&[])
    }
}

impl Observed{
    pub async fn audit(&mut self,env:&flows::Env,entry:Value)->Result<(),Err>{
        let row=&self.after["audit_since"][0];
        let id=common::http::fresh_id(row,None)?;
        common::http::timestamp(&row["occurred_at"],self.started)?;
        let valid:bool=env.c.query_one("SELECT valid FROM verify_audit_chain($1,$1)",&[&id]).await?.get(0);
        if !valid{return Err("invalid audit chain".into())}
        self.wanted["audit_since"]=json!([{"id":id,"occurred_at":row["occurred_at"],"user_id":entry["actor"],"action":entry["action"],
            "target_id":entry["target"],"target_type":entry["type"],"before_state":entry["before"],"after_state":entry["after"],
            "notes":entry["notes"],"ip":entry["ip"]}]);
        if !entry["actor"].is_null(){
            self.wanted["audit"].as_array_mut().unwrap().push(entry);
        }
        Ok(())
    }

    pub fn verify(self,notices:&[Value])->Result<(),Err>{
        check::same("SAML stores",&self.wanted,&self.after)?;
        check::same("SAML notifications",&json!(notices),&json!(self.notices))?;
        Ok(())
    }
}

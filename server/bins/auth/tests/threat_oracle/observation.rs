//! Observe the account, policy records and committed notifications issued
//! during a single request. The input rows remain in the comparison.
use super::*;
use common::http::{fresh_id, timestamp};
use setjoin_conformance::harness::Listener;

pub(super) struct Watch {
    before: Value,
    since: String,
    listeners: Vec<(String, Listener)>,
    started: i64,
}
pub(super) struct Observed {
    pub wanted: Value,
    pub after: Value,
    pub started: i64,
    notices: Vec<Value>,
    expected: Vec<Value>,
}

async fn stores(n: &Native, ips: &[String], since: &str) -> Result<Value, Err> {
    let principal = &n.fx.a;
    let mut state =
        common::factors::scoped_snapshot(&n.c, &[principal.user], &[principal.mailbox], since)
            .await?;
    let mut addresses = ips.to_vec();
    addresses.push(Ipv4Addr::LOCALHOST.to_string());
    let mut keys = keys_for(
        &addresses,
        &[
            n.fx.email.clone(),
            NOBODY.to_owned(),
            DECOY.to_owned(),
            OTHER_ACCOUNT.to_owned(),
        ],
    );
    keys.push(format!("recovery_user:{}", principal.user));
    let rates = addresses
        .iter()
        .map(|ip| format!("auth:http:{ip}"))
        .collect::<Vec<_>>();
    let raw:String=n.c.query_one("SELECT jsonb_build_object(
        'attempts',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM auth_attempts t WHERE source_ip=ANY($1::text[]::inet[])),
        'lockouts',(SELECT coalesce(jsonb_object_agg(lockout_key,t),'{}') FROM auth_lockouts t WHERE lockout_key=ANY($2)),
        'rate',(SELECT coalesce(jsonb_object_agg(key,t),'{}') FROM rate_limit_counters t WHERE key=ANY($3)),
        'registry',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM device_registry t WHERE user_id=$4),
        'events',(SELECT coalesce(jsonb_agg(t ORDER BY id),'[]') FROM audit_log t
            WHERE occurred_at >= $5::text::timestamptz AND (user_id=$4 OR source_ip=ANY($1::text[]::inet[])))
        )::text",&[&addresses,&keys,&rates,&principal.user,&since]).await?.get(0);
    state
        .as_object_mut()
        .unwrap()
        .extend(serde_json::from_str::<serde_json::Map<String, Value>>(
            &raw,
        )?);
    Ok(state)
}

impl Watch {
    pub async fn start(n: &Native, ips: &[String]) -> Result<Self, Err> {
        let mut listeners = vec![];
        for channel in [
            format!("audit:{}", n.fx.a.user),
            "audit:anon".into(),
            "alert:spray".into(),
            "session_revoke".into(),
            format!("token_revoked:{}", n.fx.a.user),
        ] {
            let listener = n.db.listen(&channel).await?;
            listeners.push((channel, listener));
        }
        let since: String =
            n.c.query_one("SELECT clock_timestamp()::text", &[])
                .await?
                .get(0);
        let before = stores(n, ips, &since).await?;
        Ok(Self {
            before,
            since,
            listeners,
            started: unix_now(),
        })
    }
    pub async fn finish(self, n: &Native, ips: &[String]) -> Result<Observed, Err> {
        let after = stores(n, ips, &self.since).await?;
        let mut notices = vec![];
        for (channel, mut listener) in self.listeners {
            for raw in listener.drain(&n.c).await? {
                let payload: Value = if channel == "alert:spray" {
                    json!(raw)
                } else {
                    serde_json::from_str(&raw)?
                };
                notices.push(json!([channel, payload]));
            }
        }
        Ok(Observed {
            wanted: self.before,
            started: self.started,
            after,
            notices,
            expected: vec![],
        })
    }
}

impl Observed {
    pub fn verify(self) -> Result<(), Err> {
        check::same("admission records", &self.wanted, &self.after)?;
        check::same(
            "admission notifications",
            &json!(self.expected),
            &json!(self.notices),
        )?;
        Ok(())
    }

    pub fn attempt(
        &mut self,
        source: &str,
        username: &str,
        outcome: &str,
        country: &str,
        fingerprint: &str,
    ) -> Result<(), Err> {
        let rows = self.wanted["attempts"].as_array_mut().unwrap();
        let row = &self.after["attempts"][rows.len()];
        let id = fresh_id(row, rows.last())?;
        timestamp(&row["occurred_at"], self.started)?;
        rows.push(json!({"id":id,"source_ip":source,"target_username":username,"protocol":"http","outcome":outcome,
            "failure_reason":null,"geo_country":country,"device_fingerprint":fingerprint,"occurred_at":row["occurred_at"]}));
        Ok(())
    }

    pub fn count(&mut self, source: &str) -> Result<(), Err> {
        let key = format!("auth:http:{source}");
        let original = &self.wanted["rate"][&key];
        let count = original["count"].as_i64().unwrap_or(0) + 1;
        let window = if original.is_null() {
            let value = &self.after["rate"][&key]["window_start"];
            timestamp(value, self.started)?;
            value
        } else {
            &original["window_start"]
        };
        self.wanted["rate"][&key] =
            json!({"key":key,"count":count,"window_start":window,"blocked_until":null});
        Ok(())
    }

    pub fn lock(&mut self, key: &str, armed: bool) -> Result<(), Err> {
        if !self.wanted["lockouts"][key].is_null() {
            return Err("expected a new lockout counter".into());
        }
        let row = &self.after["lockouts"][key];
        let created = timestamp(&row["created_at"], self.started)?;
        let expiry = row["locked_until"]
            .as_str()
            .ok_or("missing lockout expiry")?
            .parse::<jiff::Timestamp>()?;
        if expiry
            != created.checked_add(jiff::SignedDuration::from_secs(if armed { 300 } else { 0 }))?
        {
            return Err("invalid lockout deadline".into());
        }
        self.wanted["lockouts"][key] = json!({"lockout_key":key,"failed_count":1,"escalation_level":i32::from(armed),
            "created_at":row["created_at"],"updated_at":row["created_at"],"locked_until":row["locked_until"]});
        Ok(())
    }

    pub fn device(
        &mut self,
        source: &str,
        user: i64,
        hash: &str,
        prefix: &str,
        country: &str,
    ) -> Result<(), Err> {
        let devices = self.wanted["registry"].as_array_mut().unwrap();
        let row = &self.after["registry"][devices.len()];
        let id = fresh_id(row, devices.last())?;
        timestamp(&row["first_seen"], self.started)?;
        devices.push(json!({"id":id,"user_id":user,"device_hash":hash,"user_agent":AGENT,"ip_prefix":prefix,"country":country,
            "first_seen":row["first_seen"],"last_seen":row["first_seen"],"auth_count":1,"flagged":false,"trust_tier":"unknown",
            "device_fingerprint":null,"device_secret":null,"device_secret_enc":null,"device_secret_key_id":null}));
        self.event(
            source,
            Some(user),
            "device_new",
            json!({"device_hash":hash}),
        )
    }

    pub fn alert(&mut self, source: &str) -> Result<(), Err> {
        self.lock(&format!("ip:{source}"), true)?;
        self.event(
            source,
            None,
            "spray_detected",
            json!({"unique_usernames":3,"window":300}),
        )?;
        self.expected.push(json!(["alert:spray", source]));
        Ok(())
    }

    fn event(
        &mut self,
        source: &str,
        user: Option<i64>,
        kind: &str,
        metadata: Value,
    ) -> Result<(), Err> {
        let rows = self.wanted["events"].as_array_mut().unwrap();
        let row = &self.after["events"][rows.len()];
        let id = fresh_id(row, rows.last())?;
        timestamp(&row["occurred_at"], self.started)?;
        rows.push(json!({"id":id,"occurred_at":row["occurred_at"],"source_ip":source,"user_id":user,"geo_country":null,
            "protocol":null,"event_type":kind,"device_id":null,"session_id":null,"metadata":metadata}));
        let channel = user.map_or_else(|| "audit:anon".to_owned(), |id| format!("audit:{id}"));
        self.expected.push(json!([channel,{"event_type":kind,"source_ip":source,"occurred_at":row["occurred_at"],"metadata":metadata}]));
        Ok(())
    }
}

//! F05 worker adapters. Reducers own all database transitions.
use crate::webhook::{CloudEvent, Dispatcher};
use serde::Deserialize;
use setjoin_pg::{Param, Row, Type, WorkerPool};
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Purge {
    purge_request_id: String,
    actor_user_id: String,
    operation_id: String,
    request_digest: String,
    attempt: i32,
    blocked: bool,
}
#[derive(Deserialize)]
struct Claim {
    id: i64,
    attempts: i32,
    consumer_kind: String,
    event_id: Option<String>,
    payload: Option<serde_json::Map<String, serde_json::Value>>,
}
pub struct MailWork {
    pub pool: WorkerPool,
    webhooks: Option<Dispatcher>,
}

pub struct MailboxLifecycle {
    pub pool: WorkerPool,
    id: String,
    media: Option<(String, String, String)>,
    webhooks: Option<Dispatcher>,
}

fn format_pg_error(err: setjoin_pg::StatementFailure) -> String {
    match err.sqlstate.as_deref() {
        Some(code) if !code.is_empty() => format!("ERROR: {} (SQLSTATE {code})", err.message),
        _ => err.message,
    }
}

async fn query_rw(pool: &WorkerPool, sql: &str, params: &[Param<'_>]) -> Result<Vec<Row>, String> {
    let mut tx = pool.begin_read_write().await.map_err(format_pg_error)?;
    let rows = match tx.query(sql, params).await {
        Ok(rows) => rows,
        Err(e) => {
            let _ = tx.rollback().await;
            return Err(format_pg_error(e));
        }
    };
    tx.commit().await.map_err(format_pg_error)?;
    Ok(rows)
}
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Effect {
    effect_id: String,
    operation_id: String,
    kind: String,
    attempt: i32,
    targets: Vec<serde_json::Value>,
    event: Option<LifecycleEvent>,
}
/// Keep the reducer's exact JSONB payload and key order through durable enqueue.
#[derive(Deserialize)]
struct LifecycleEvent {
    #[serde(default)]
    id: String,
    #[serde(default, rename = "type")]
    kind: String,
    time: Option<String>,
    data: Option<Box<serde_json::value::RawValue>>,
}
impl LifecycleEvent {
    /// UTC with up to nanosecond precision. Missing timestamps use the existing year-one sentinel.
    fn rfc3339_nano(&self) -> Option<String> {
        let Some(text) = &self.time else {
            return Some("0001-01-01T00:00:00Z".into());
        };
        let utc = text
            .parse::<jiff::Timestamp>()
            .ok()?
            .to_zoned(jiff::tz::TimeZone::UTC);
        let mut out = utc.strftime("%Y-%m-%dT%H:%M:%S").to_string();
        let nanos = format!("{:09}", utc.subsec_nanosecond());
        let nanos = nanos.trim_end_matches('0');
        if !nanos.is_empty() {
            out.push('.');
            out.push_str(nanos);
        }
        out.push('Z');
        Some(out)
    }
}
fn eviction_target(
    target: &serde_json::Value,
) -> Result<(&str, &str, Option<jiff::Timestamp>), String> {
    let text = |field: &str| {
        target[field]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| format!("invalid media eviction {field}"))
    };
    let until = match &target["evictUntil"] {
        serde_json::Value::Null => None,
        _ => Some(
            text("evictUntil")?
                .parse::<jiff::Timestamp>()
                .map_err(|_| "invalid media eviction deadline".to_owned())?,
        ),
    };
    Ok((text("room")?, text("identity")?, until))
}

impl MailboxLifecycle {
    pub async fn run_until(self, stop: impl std::future::Future<Output = ()>) {
        poll_until(stop, || self.tick()).await;
    }
    /// Lifecycle webhooks require a dispatcher for durable enqueue.
    pub fn with_dispatcher(mut self, dispatcher: Dispatcher) -> Self {
        self.webhooks = Some(dispatcher);
        self
    }
    pub fn with_media(mut self, url: &str, key: &str, secret: &str) -> Self {
        if !url.is_empty() && !key.is_empty() && !secret.is_empty() {
            self.media = Some((url.into(), key.into(), secret.into()));
        }
        self
    }
    pub fn new(pool: WorkerPool) -> Self {
        Self {
            pool,
            id: format!("mailbox-lifecycle-{}", crate::admin_job_workers::new_uuid()),
            media: None,
            webhooks: None,
        }
    }
    pub async fn tick(&self) {
        self.effects().await;
        self.purges().await;
    }
    async fn purges(&self) {
        for _ in 0..100 {
            let Ok(rows) = query_rw(
                &self.pool,
                "SELECT mailbox_purge_claim($1,600)::text",
                &[(&self.id, Type::TEXT)],
            )
            .await
            else {
                return;
            };
            let Some(raw) = rows[0].get::<_, Option<String>>(0) else {
                return;
            };
            let Ok(p) = serde_json::from_str::<Purge>(&raw) else {
                return;
            };
            // Claim envelopes originate in the reducer; validate before executing,
            // including the independent blocked claim (which carries no actor).
            if !uuid(&p.purge_request_id) {
                return;
            }
            if p.blocked {
                continue;
            }
            let Ok(actor) = p.actor_user_id.parse::<i64>() else {
                return;
            };
            if actor <= 0
                || !(1..=20).contains(&p.attempt)
                || p.request_digest.len() != 64
                || !uuid(&p.operation_id)
            {
                return;
            }
            if let Err(error) = query_rw(
                &self.pool,
                "SELECT mailbox_purge_execute($1,$2::uuid,$3::uuid,$4)",
                &[
                    (&actor, Type::INT8),
                    (&p.purge_request_id, Type::TEXT),
                    (&p.operation_id, Type::TEXT),
                    (&p.request_digest, Type::TEXT),
                ],
            )
            .await
            {
                let _ = query_rw(
                    &self.pool,
                    "SELECT mailbox_purge_fail($1,$2::uuid,$3)",
                    &[
                        (&self.id, Type::TEXT),
                        (&p.purge_request_id, Type::TEXT),
                        (&error, Type::TEXT),
                    ],
                )
                .await;
            }
        }
    }
    async fn effects(&self) {
        for _ in 0..100 {
            let Ok(rows) = query_rw(
                &self.pool,
                "SELECT mailbox_lifecycle_effect_claim($1,600)::text",
                &[(&self.id, Type::TEXT)],
            )
            .await
            else {
                return;
            };
            let Some(raw) = rows[0].get::<_, Option<String>>(0) else {
                return;
            };
            let Ok(effect) = serde_json::from_str::<Effect>(&raw) else {
                return;
            };
            let Ok(id) = effect.effect_id.parse::<i64>() else {
                return;
            };
            // An unparseable event timestamp fails the whole claim.
            if effect
                .event
                .as_ref()
                .is_some_and(|e| e.rfc3339_nano().is_none())
            {
                return;
            }
            if id <= 0
                || effect.operation_id.is_empty()
                || effect.kind.is_empty()
                || !(1..=20).contains(&effect.attempt)
            {
                return;
            }
            let result = match effect.kind.as_str() {
                "revoke_sessions" | "revoke_delegates" | "notify_clients" => query_rw(
                    &self.pool,
                    "SELECT mailbox_lifecycle_effect_apply($1,$2)",
                    &[(&self.id, Type::TEXT), (&id, Type::INT8)],
                )
                .await
                .map(|_| ()),
                "evict_media" if effect.targets.is_empty() => Ok(()),
                "evict_media" => self.evict(id, &effect.targets).await,
                "lifecycle_webhook" => match effect.event.as_ref() {
                    Some(event) if !event.id.is_empty() && !event.kind.is_empty() => {
                        match &self.webhooks {
                            None => Err("webhook dispatcher is not configured".into()),
                            Some(dispatcher) => {
                                let time = event.rfc3339_nano().unwrap_or_default();
                                let raw = event.data.as_ref().map(|d| d.get());
                                dispatcher
                                    .enqueue_durable(&CloudEvent::with_raw_data(
                                        &event.id,
                                        "mailserver/lifecycle",
                                        &event.kind,
                                        &time,
                                        raw,
                                    ))
                                    .await
                            }
                        }
                    }
                    _ => Err("mailbox lifecycle webhook payload is missing".into()),
                },
                _ => Err(format!(
                    "unknown mailbox lifecycle effect kind {:?}",
                    effect.kind
                )),
            };
            if let Err(error) = result {
                let _ = query_rw(
                    &self.pool,
                    "SELECT mailbox_lifecycle_effect_fail($1,$2,$3)",
                    &[
                        (&self.id, Type::TEXT),
                        (&id, Type::INT8),
                        (&error, Type::TEXT),
                    ],
                )
                .await;
            } else if matches!(effect.kind.as_str(), "evict_media" | "lifecycle_webhook") {
                // A lost/failed acknowledgement is not a processing failure.
                // Leave the lease available for recovery after a completion failure.
                if let Err(error) = query_rw(
                    &self.pool,
                    "SELECT mailbox_lifecycle_effect_complete($1,$2)",
                    &[(&self.id, Type::TEXT), (&id, Type::INT8)],
                )
                .await
                {
                    eprintln!("mailbox lifecycle completion failed: {error}");
                }
            }
        }
    }
    async fn evict(&self, id: i64, targets: &[serde_json::Value]) -> Result<(), String> {
        let Some((url, key, secret)) = &self.media else {
            return Err("LiveKit is not configured".into());
        };
        for t in targets {
            let (room, identity, until) = eviction_target(t)?;
            // Continue through the committed horizon even after NotFound.
            // Nil/past horizons perform exactly one attempt.
            loop {
                crate::guest_worker::remove_participant(url, key, secret, room, identity).await?;
                let Some(remaining) = until.and_then(|end| {
                    std::time::Duration::try_from(end.duration_since(jiff::Timestamp::now())).ok()
                }) else {
                    break;
                };
                if remaining.is_zero() {
                    break;
                }
                tokio::time::sleep(remaining.min(std::time::Duration::from_secs(5))).await;
            }
            query_rw(
                &self.pool,
                "SELECT mailbox_lifecycle_effect_target_complete($1,$2,$3,$4)",
                &[
                    (&self.id, Type::TEXT),
                    (&id, Type::INT8),
                    (&room, Type::TEXT),
                    (&identity, Type::TEXT),
                ],
            )
            .await?;
        }
        Ok(())
    }
}
fn uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(i, b)| {
            if [8, 13, 18, 23].contains(&i) {
                b == b'-'
            } else {
                b.is_ascii_hexdigit()
            }
        })
}
impl MailWork {
    /// Durably enqueue only the five approved fields with the original outbox
    /// event ID. Preserve exact integer generation and mailbox identifiers.
    async fn webhook(&self, item: &Claim) -> Result<String, String> {
        let Some(dispatcher) = &self.webhooks else {
            return Err("mail-work webhook dispatcher unavailable".into());
        };
        let event = Self::webhook_event(item)?;
        dispatcher.enqueue_durable(&event).await?;
        Ok(event.id)
    }

    fn webhook_event(item: &Claim) -> Result<CloudEvent, String> {
        let payload = item.payload.as_ref();
        let get = |key: &str| {
            payload
                .and_then(|p| p.get(key))
                .cloned()
                .unwrap_or(serde_json::Value::Null)
        };
        let event_type = payload
            .and_then(|p| p.get("eventType"))
            .and_then(serde_json::Value::as_str)
            .unwrap_or_default();
        let mapped = match event_type {
            "claimed" => "mailwork.claimed",
            "assigned" | "reassigned" => "mailwork.assigned",
            "handed_off" => "mailwork.handed_off",
            "completed" => "mailwork.completed",
            "sla_breached" => "mailwork.sla_breached",
            _ => return Err("mail-work webhook event is not approved".into()),
        };
        let event_id = item
            .event_id
            .as_deref()
            .filter(|id| !id.trim().is_empty())
            .ok_or_else(|| "mail-work webhook event ID is missing".to_owned())?;
        let mut event = CloudEvent::new(
            "urn:setjoin:mailwork",
            mapped,
            serde_json::json!({
                "mailboxId": get("mailboxId"), "threadId": get("threadId"),
                "eventId": event_id, "eventType": event_type, "generation": get("generation"),
            }),
        );
        event.id = event_id.to_owned();
        Ok(event)
    }
    pub async fn run_until(self, stop: impl std::future::Future<Output = ()>) {
        poll_until(stop, || self.tick()).await;
    }
    /// Configure durable enqueue of mail-work events.
    pub fn with_dispatcher(mut self, dispatcher: Dispatcher) -> Self {
        self.webhooks = Some(dispatcher);
        self
    }
    pub fn new(pool: WorkerPool) -> Self {
        Self {
            pool,
            webhooks: None,
        }
    }
    pub async fn tick(&self) {
        // A maintenance failure must not prevent claiming queued work.
        for sql in [
            "SELECT mail_work_sla_scan(100)",
            "SELECT mail_work_digest_dispatch(100)",
        ] {
            if let Err(error) = query_rw(&self.pool, sql, &[]).await {
                eprintln!("mail-work: {error}");
            }
        }
        let kinds = vec![
            "push", "digest", "metric", "webhook", "task", "chat", "drive",
        ];
        let Ok(rows) = query_rw(
            &self.pool,
            "SELECT mail_work_outbox_claim($1,100)::text",
            &[(&kinds, Type::TEXT_ARRAY)],
        )
        .await
        else {
            return;
        };
        let Ok(claims) = serde_json::from_str::<Vec<Claim>>(&rows[0].get::<_, String>(0)) else {
            return;
        };
        for item in claims {
            if item.id <= 0 || !(1..=100).contains(&item.attempts) {
                continue;
            }
            if item.consumer_kind == "webhook" {
                let result = self.webhook(&item).await;
                match result {
                    Ok(event_id) => {
                        let receipt = serde_json::json!({"outboxId":item.id,"eventId":event_id,"outcome":"enqueued"}).to_string();
                        let _ = query_rw(
                            &self.pool,
                            "SELECT mail_work_outbox_finish($1,true,$2::jsonb,NULL)",
                            &[(&item.id, Type::INT8), (&receipt, Type::TEXT)],
                        )
                        .await;
                    }
                    Err(error) => {
                        let _ = query_rw(
                            &self.pool,
                            "SELECT mail_work_outbox_finish($1,false,NULL,$2)",
                            &[(&item.id, Type::INT8), (&error, Type::TEXT)],
                        )
                        .await;
                    }
                }
                continue;
            }
            let sql = if matches!(item.consumer_kind.as_str(), "task" | "chat" | "drive") {
                "SELECT mail_work_outbox_dispatch_internal($1)::text"
            } else {
                "SELECT mail_work_outbox_dispatch_local($1)::text"
            };
            let result = query_rw(&self.pool, sql, &[(&item.id, Type::INT8)]).await;
            match result {
                Ok(rows) => {
                    let receipt: String = rows[0].get(0);
                    let _ = query_rw(
                        &self.pool,
                        "SELECT mail_work_outbox_finish($1,true,$2::jsonb,NULL)",
                        &[(&item.id, Type::INT8), (&receipt, Type::TEXT)],
                    )
                    .await;
                }
                Err(error) => {
                    let _ = query_rw(
                        &self.pool,
                        "SELECT mail_work_outbox_finish($1,false,NULL,$2)",
                        &[(&item.id, Type::INT8), (&error, Type::TEXT)],
                    )
                    .await;
                }
            }
        }
    }
}

// Both workers drain immediately, then create a five-second ticker. A
// shutdown cancels in-flight DB/peripheral work, including horizon sleeps.
async fn poll_until<F, Fut>(stop: impl std::future::Future<Output = ()>, mut tick: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    tokio::pin!(stop);
    tokio::select! {biased; _=&mut stop=>return,_=tick()=>{}}
    let interval = std::time::Duration::from_secs(5);
    let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + interval, interval);
    ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {biased; _=&mut stop=>return,_=ticks.tick()=>{}}
        tokio::select! {biased; _=&mut stop=>return,_=tick()=>{}}
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mail_work_webhook_requires_the_original_event_id() {
        let mut claim: Claim = serde_json::from_value(serde_json::json!({
            "id": 7, "attempts": 1, "consumer_kind": "webhook",
            "payload": {"eventType": "assigned"}
        }))
        .unwrap();
        for id in [None, Some(""), Some("  ")] {
            claim.event_id = id.map(str::to_owned);
            assert!(MailWork::webhook_event(&claim).is_err());
        }
        claim.event_id = Some("event-7".into());
        let event = MailWork::webhook_event(&claim).unwrap();
        assert_eq!(event.id, "event-7");
        let body: serde_json::Value = serde_json::from_str(&event.marshal()).unwrap();
        assert_eq!(body["data"]["eventId"], "event-7");
    }

    #[test]
    fn malformed_eviction_targets_cannot_fall_back_to_a_single_attempt() {
        use serde_json::json;

        let mut target = json!({"room": "room", "identity": "member"});
        assert_eq!(eviction_target(&target).unwrap(), ("room", "member", None));
        target["evictUntil"] = json!(null);
        assert_eq!(eviction_target(&target).unwrap().2, None);
        target["evictUntil"] = json!("1970-01-01T01:00:01+01:00");
        assert_eq!(eviction_target(&target).unwrap().2.unwrap().as_second(), 1);
        for invalid in [json!(0), json!(""), json!("not-a-time")] {
            target["evictUntil"] = invalid;
            assert!(eviction_target(&target).is_err());
        }
        assert!(eviction_target(&json!({"identity": "member"})).is_err());
        assert!(eviction_target(&json!({"room": "room", "identity": ""})).is_err());
    }

    #[test]
    fn lifecycle_webhook_preserves_fraction_across_unix_epoch() {
        for (time, expected) in [
            (
                "1970-01-01T00:59:59.125000+01:00",
                "1969-12-31T23:59:59.125Z",
            ),
            (
                "1969-12-31T23:59:59.999999999Z",
                "1969-12-31T23:59:59.999999999Z",
            ),
            ("1970-01-01T00:00:00.000Z", "1970-01-01T00:00:00Z"),
        ] {
            let event = LifecycleEvent {
                id: String::new(),
                kind: String::new(),
                time: Some(time.into()),
                data: None,
            };
            assert_eq!(event.rfc3339_nano().as_deref(), Some(expected));
        }
    }
}

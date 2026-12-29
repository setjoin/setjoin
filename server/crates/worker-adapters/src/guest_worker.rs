//! Guest lifecycle reconciliation, independent of admission toggles.
use setjoin_pg::{Type, WorkerPool, WorkerTx};

async fn settle_eviction(
    tx: &mut WorkerTx,
    id: i64,
    guest: i64,
    attempts: i32,
    delay: Option<i32>,
    error: Option<&str>,
) -> Result<(), String> {
    let completed = delay.is_none() && error.is_none();
    let changed = tx
        .execute(
            "UPDATE guest_live_eviction_intents
             SET completed_at = CASE WHEN $4 THEN now() END,
                 next_attempt_at = CASE WHEN $4 THEN now()
                     WHEN $5::integer IS NULL THEN 'infinity'::timestamptz
                     ELSE now() + make_interval(secs => $5::integer) END,
                 last_error = $6
             WHERE id = $1 AND guest_user_id = $2 AND attempt_count = $3
               AND completed_at IS NULL",
            &[
                (&id, Type::INT8),
                (&guest, Type::INT8),
                (&attempts, Type::INT4),
                (&completed, Type::BOOL),
                (&delay, Type::INT4),
                (&error, Type::TEXT),
            ],
        )
        .await
        .map_err(|e| e.message)?;
    if changed != 1 {
        return Err("guest lifecycle: eviction claim lost".into());
    }
    Ok(())
}

pub struct GuestLifecycle {
    pub pool: WorkerPool,
    pub endpoint: Option<String>,
    pub key: String,
    pub secret: String,
}
impl GuestLifecycle {
    pub async fn expire(&self) -> Result<(), String> {
        let mut tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
        if let Err(err) = tx.execute("SELECT guest_expire_due(500)", &[]).await {
            let _ = tx.rollback().await;
            return Err(err.message);
        }
        tx.commit().await.map_err(|e| e.message)
    }
    pub async fn drain(&self, user: Option<i64>) -> Result<(), String> {
        let Some(endpoint) = self.endpoint.as_deref() else {
            return Err("guest lifecycle: LiveKit is not configured".into());
        };
        if user.is_some_and(|n| n <= 0) {
            return Err("guest lifecycle: positive user id required".into());
        }
        for _ in 0..100 {
            let mut tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
            let rows = match tx.query("UPDATE guest_live_eviction_intents SET attempt_count=attempt_count+1,last_attempt_at=now(),next_attempt_at=now()+interval '30 seconds' WHERE id=(SELECT id FROM guest_live_eviction_intents WHERE completed_at IS NULL AND next_attempt_at<=now() AND ($1::bigint IS NULL OR guest_user_id=$1) ORDER BY next_attempt_at,id FOR UPDATE SKIP LOCKED LIMIT 1) RETURNING id,room_name::text,identity,(extract(epoch FROM transition_at)*1000000)::bigint,(extract(epoch FROM retry_until)*1000000)::bigint,attempt_count,guest_user_id", &[(&user, Type::INT8)]).await {
                Ok(rows) => rows,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err.message);
                }
            };
            tx.commit().await.map_err(|e| e.message)?;
            let Some(row) = rows.first() else {
                return Ok(());
            };
            let id: i64 = row.get(0);
            let room: String = row.get(1);
            let identity: String = row.get(2);
            let transition: i64 = row.get(3);
            let horizon: i64 = row.get(4);
            let attempts: i32 = row.get(5);
            let guest: i64 = row.try_get(6).map_err(|e| e.to_string())?;
            let outcome = self.remove(endpoint, &room, &identity).await;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|e| e.to_string())?
                .as_micros() as i128;
            let error = outcome.err();
            let delay = match &error {
                Some(_) if attempts >= 60 => None,
                Some(_) => Some((1i32 << ((attempts - 1).clamp(0, 9) as u32)).min(300)),
                None if now >= i128::from(horizon) => None,
                None if now - i128::from(transition) < 300_000_000 => Some(10),
                None => Some(60),
            };
            let mut tx = self.pool.begin_read_write().await.map_err(|e| e.message)?;
            if let Err(err) =
                settle_eviction(&mut tx, id, guest, attempts, delay, error.as_deref()).await
            {
                let _ = tx.rollback().await;
                return Err(err);
            }
            tx.commit().await.map_err(|e| e.message)?;
        }
        Ok(())
    }
    async fn remove(&self, endpoint: &str, room: &str, identity: &str) -> Result<(), String> {
        remove_participant(endpoint, &self.key, &self.secret, room, identity).await
    }

    async fn tick(&self, expire: bool) {
        if expire && self.expire().await.is_err() {
            eprintln!("guest worker: expiry failed");
        }
        if self.endpoint.is_some() && self.drain(None).await.is_err() {
            eprintln!("guest worker: eviction drain failed");
        }
    }

    pub async fn run_until(
        self: std::sync::Arc<Self>,
        stop: impl std::future::Future<Output = ()>,
    ) {
        tokio::pin!(stop);
        tokio::select! { biased; _ = &mut stop => return, _ = self.tick(true) => {} }
        let mut expiry = tokio::time::interval(std::time::Duration::from_secs(3600));
        let mut drain = tokio::time::interval(std::time::Duration::from_secs(5));
        expiry.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        drain.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        expiry.tick().await;
        drain.tick().await;
        loop {
            let expire = tokio::select! {
                biased;
                _ = &mut stop => return,
                _ = expiry.tick() => true,
                _ = drain.tick() => false,
            };
            tokio::select! { biased; _ = &mut stop => return, _ = self.tick(expire) => {} }
        }
    }
}

/// Go's `lkRooms.RemoveParticipant` over the LiveKit Twirp API: a not-found
/// answer is success; any other failure is `twirp error <code>: <msg>`.
pub async fn remove_participant(
    endpoint: &str,
    key: &str,
    secret: &str,
    room: &str,
    identity: &str,
) -> Result<(), String> {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let now = jiff::Timestamp::now().as_second();
    let header = URL_SAFE_NO_PAD.encode(r#"{"alg":"HS256","typ":"JWT"}"#);
    let claims = serde_json::json!({"iss":key,"iat":now,"nbf":now,"exp":now+21600,"video":{"roomAdmin":true,"room":room}});
    let input = format!("{header}.{}", URL_SAFE_NO_PAD.encode(claims.to_string()));
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret.as_bytes());
    let signature = ring::hmac::sign(&key, input.as_bytes());
    let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature.as_ref()));
    fn varint(mut n: usize, out: &mut Vec<u8>) {
        while n > 127 {
            out.push((n as u8) | 128);
            n >>= 7;
        }
        out.push(n as u8);
    }
    let mut bytes = vec![10];
    varint(room.len(), &mut bytes);
    bytes.extend_from_slice(room.as_bytes());
    bytes.push(18);
    varint(identity.len(), &mut bytes);
    bytes.extend_from_slice(identity.as_bytes());
    let url = endpoint
        .replacen("wss://", "https://", 1)
        .replacen("ws://", "http://", 1);
    let request_url = format!(
        "{}/twirp/livekit.RoomService/RemoveParticipant",
        url.trim_end_matches('/')
    );
    setjoin_tls::install_default_provider();
    let response = reqwest::Client::new()
        .post(&request_url)
        .header("content-type", "application/protobuf")
        .bearer_auth(token)
        .body(bytes)
        .send()
        .await
        .map_err(|error| removal_transport_error(&request_url, &error))?;
    let succeeded = response.status().is_success();
    let bytes = response
        .bytes()
        .await
        .map_err(|_| "twirp error internal: invalid response".to_owned())?;
    if succeeded {
        // RemoveParticipantResponse has no fields, but Go still unmarshals it.
        // Validate unknown fields and malformed wire data with the protobuf codec.
        // The recorded Go protobuf diagnostic uses NBSP after "proto:".
        use prost::Message;
        RemovalResponse::decode(bytes.as_ref()).map_err(|_|"twirp error internal: failed to unmarshal proto response: proto:\u{a0}cannot parse invalid wire-format data".to_owned())?;
        return Ok(());
    }
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| "twirp error internal: invalid response".to_owned())?;
    let code = value["code"].as_str().unwrap_or("internal");
    let msg = value["msg"].as_str().unwrap_or("invalid response");
    if code == "not_found" {
        Ok(())
    } else {
        Err(format!("twirp error {code}: {msg}"))
    }
}

#[derive(Clone, PartialEq, prost::Message)]
struct RemovalResponse {}

fn removal_transport_error(request: &str, error: &reqwest::Error) -> String {
    let mut cause: &(dyn std::error::Error + 'static) = error;
    loop {
        if cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused)
        {
            if let Ok(mut parsed) = url::Url::parse(request) {
                let ip = match parsed.host() {
                    Some(url::Host::Ipv4(ip)) => Some(std::net::IpAddr::V4(ip)),
                    Some(url::Host::Ipv6(ip)) => Some(std::net::IpAddr::V6(ip)),
                    _ => None,
                };
                if let (Some(ip), Some(port)) = (ip, parsed.port_or_known_default()) {
                    // net/url.URL.Redacted, as used by Go's url.Error.
                    if parsed.password().is_some() {
                        let _ = parsed.set_password(Some("xxxxx"));
                    }
                    return format!("twirp error internal: failed to do request: Post {:?}: dial tcp {}: connect: connection refused",parsed.as_str(),std::net::SocketAddr::new(ip,port));
                }
            }
        }
        let Some(next) = cause.source() else { break };
        cause = next;
    }
    "twirp error unavailable: transport failure".into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn eviction_settlement_requires_current_attempt_and_guest() {
        let Some(dsn) = std::env::var("DB_WORKER_DSN")
            .ok()
            .filter(|s| !s.trim().is_empty())
        else {
            assert!(
                std::env::var("REQUIRE_DB").as_deref() != Ok("1"),
                "eviction settlement test requires DB_WORKER_DSN"
            );
            eprintln!("SETJOIN-PG-DB-SKIP (reason=no-dsn) test=eviction_settlement");
            return;
        };
        let pool = WorkerPool::from_dsn(&dsn, 1).unwrap();
        let mut tx = pool.begin_read_write().await.unwrap();
        tx.execute("SET LOCAL search_path = pg_temp", &[])
            .await
            .unwrap();
        tx.execute(
            "CREATE TEMP TABLE guest_live_eviction_intents ON COMMIT DROP AS
             SELECT id::bigint, 17::bigint AS guest_user_id, attempt_count,
                    NULL::timestamptz AS completed_at, now() AS next_attempt_at,
                    NULL::text AS last_error FROM (VALUES (1,60), (2,3), (3,4)) v(id,attempt_count)",
            &[],
        )
        .await
        .unwrap();
        settle_eviction(&mut tx, 1, 17, 60, None, Some("failed"))
            .await
            .unwrap();
        for (guest, attempt, delay, error) in [
            (17, 59, None, None),
            (17, 59, Some(10), None),
            (17, 59, None, Some("stale")),
            (18, 60, None, None),
        ] {
            assert_eq!(
                settle_eviction(&mut tx, 1, guest, attempt, delay, error).await,
                Err("guest lifecycle: eviction claim lost".into())
            );
        }
        settle_eviction(&mut tx, 2, 17, 3, None, None)
            .await
            .unwrap();
        assert!(settle_eviction(&mut tx, 2, 17, 3, Some(10), None)
            .await
            .is_err());
        settle_eviction(&mut tx, 3, 17, 4, Some(8), Some("retry"))
            .await
            .unwrap();
        let rows = tx
            .query(
                "SELECT id FROM guest_live_eviction_intents WHERE
                 (id=1 AND completed_at IS NULL AND next_attempt_at='infinity' AND last_error='failed')
                 OR (id=2 AND completed_at=now() AND next_attempt_at=now() AND last_error IS NULL)
                 OR (id=3 AND completed_at IS NULL AND next_attempt_at=now()+interval '8 seconds'
                     AND last_error='retry')",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(rows.len(), 3);
        tx.rollback().await.unwrap();
    }

    #[tokio::test]
    async fn guest_lifecycle_fails_closed_on_unreachable_pool() {
        let pool =
            WorkerPool::from_dsn("postgres://u:p@127.0.0.1:1/db?connect_timeout=1", 1).unwrap();
        let worker = GuestLifecycle {
            pool,
            endpoint: Some("http://127.0.0.1:1".into()),
            key: "k".into(),
            secret: "s".into(),
        };
        assert!(worker.expire().await.is_err());
        assert!(worker.drain(Some(0)).await.is_err());
        assert!(worker.drain(Some(1)).await.is_err());
    }
}

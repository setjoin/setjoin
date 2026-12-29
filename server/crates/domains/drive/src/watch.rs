//! drive-watch system worker: fans each committed `drive` NOTIFY out to the
//! watchers' own `drive-watch:<uid>` channels. Only the explicit worker DSN
//! resolves ancestors across tenants. Delivery deduplication is process-local.
use crate::sql;
use serde_json::Value;
use std::{
    collections::HashMap,
    future::Future,
    sync::Mutex,
    time::{Duration, Instant},
};
use tokio_postgres::{types::Type, NoTls};
type Error = Box<dyn std::error::Error + Send + Sync>;

/// Deduplicate each (user, node, operation) within this window.
const WINDOW: Duration = Duration::from_secs(60);

pub struct DriveWatch {
    dsn: String,
    recent: Mutex<Recent>,
}

struct Recent {
    entries: HashMap<(i64, i64, String), Instant>,
    last_sweep: Instant,
}

impl Recent {
    fn reserve(&mut self, key: (i64, i64, String), now: Instant) -> bool {
        if now.duration_since(self.last_sweep) >= WINDOW {
            self.entries.retain(|_, t| now.duration_since(*t) < WINDOW);
            self.last_sweep = now;
        }
        if self
            .entries
            .get(&key)
            .is_some_and(|t| now.duration_since(*t) < WINDOW)
        {
            return false;
        }
        self.entries.insert(key, now);
        true
    }
}

enum Event {
    Change(i64),
    Lock(i64),
}

/// Only drive_notify_change and drive_file_lock/unlock publish here.
/// Drop ambiguous notifications before doing any database work.
fn event(payload: &str) -> Option<(i64, Event)> {
    let value = setjoin_contracts::json::parse_json::<Value>(payload.as_bytes()).ok()?;
    let fields = value.as_object()?;
    let positive = |key: &str| fields.get(key)?.as_i64().filter(|id| *id > 0);
    let space = positive("spaceId")?;
    let event = match fields.len() {
        2 => Event::Change(positive("seq")?),
        3 if fields.get("kind")?.as_str()? == "lock" => Event::Lock(positive("nodeId")?),
        _ => return None,
    };
    Some((space, event))
}

impl DriveWatch {
    pub fn new(worker_dsn: String) -> Self {
        Self {
            dsn: worker_dsn,
            recent: Mutex::new(Recent {
                entries: HashMap::new(),
                last_sweep: Instant::now(),
            }),
        }
    }

    async fn notify_once(
        &self,
        user: i64,
        node: i64,
        op: &str,
        send: impl Future<Output = Result<bool, Error>>,
    ) -> Result<(), Error> {
        let cache = || self.recent.lock().map_err(|_| "drive watch cache poisoned");
        let reserved_at = {
            let mut recent = cache()?;
            let now = Instant::now();
            if !recent.reserve((user, node, op.to_owned()), now) {
                return Ok(());
            }
            now
        };
        let delivery = send.await;
        if !matches!(delivery, Ok(true)) {
            // A later window may already have replaced this reservation.
            let mut recent = cache()?;
            let key = (user, node, op.to_owned());
            if recent.entries.get(&key) == Some(&reserved_at) {
                recent.entries.remove(&key);
            }
        }
        delivery.map(drop)
    }

    /// Ignore unrecognized events and deliver recognized events to current watchers.
    pub async fn tick(&self, payload: &str) -> Result<(), Error> {
        let Some((space, event)) = event(payload) else {
            return Ok(());
        };
        let (client, connection) = tokio_postgres::connect(&self.dsn, NoTls).await?;
        let driver = tokio::spawn(connection);
        let result = async {
            let (node, op) = match event {
                Event::Change(seq) => {
                    let rows = client
                        .query_typed(
                            sql::WATCH_CHANGE_LOOKUP.sql,
                            &[(&space, Type::INT8), (&seq, Type::INT8)],
                        )
                        .await?;
                    let Some(row) = rows.first() else {
                        return Ok::<_, Error>(());
                    };
                    (row.get::<_, i64>(0), row.get::<_, String>(1))
                }
                Event::Lock(node) => (node, "lock".to_owned()),
            };
            let users = client
                .query_typed(
                    sql::WATCH_MATCHING_USERS.sql,
                    &[(&node, Type::INT8), (&op, Type::TEXT), (&space, Type::INT8)],
                )
                .await?;
            let out = format!(
                "{{\"nodeId\":{node},\"op\":{},\"spaceId\":{space}}}",
                serde_json::to_string(&op)?
            );
            let mut result = Ok(());
            for row in users {
                let user: i64 = row.get(0);
                let send = async {
                    let sent = client
                        .query_typed(
                            sql::WATCH_PG_NOTIFY.sql,
                            &[
                                (&user, Type::INT8),
                                (&out, Type::TEXT),
                                (&node, Type::INT8),
                                (&space, Type::INT8),
                                (&op, Type::TEXT),
                            ],
                        )
                        .await?;
                    Ok(!sent.is_empty())
                };
                if let Err(error) = self.notify_once(user, node, &op, send).await {
                    result = Err(error);
                }
            }
            result
        }
        .await;
        drop(client);
        let _ = driver.await;
        result
    }

    /// Direct LISTEN on `drive`; cancellation closes the owned connection.
    pub async fn run_until(self, direct: String, stop: impl Future<Output = ()>) {
        tokio::pin!(stop);
        loop {
            let listener = tokio::select! {_=&mut stop=>return,result=setjoin_pg::workers::DirectListener::connect(&direct,"drive")=>result};
            match listener {
                Ok(mut listener) => loop {
                    let event = tokio::select! {_=&mut stop=>{let _=listener.close().await;return},event=listener.recv()=>event};
                    let Some(event) = event else {
                        let _ = listener.close().await;
                        break;
                    };
                    tokio::select! {_=&mut stop=>{let _=listener.close().await;return},result=self.tick(event.payload())=>{if result.is_err(){eprintln!("drive watch: event failed");}}}
                },
                Err(_) => eprintln!("drive watch: listener disconnected"),
            }
            tokio::select! {_=&mut stop=>return,_=tokio::time::sleep(Duration::from_secs(1))=>{}}
        }
    }

    /// Multiplex `drive` onto a shared [`setjoin_pg::ListenHub`] (#543).
    pub async fn run_with_hub(self, hub: setjoin_pg::ListenHub, stop: impl Future<Output = ()>) {
        tokio::pin!(stop);
        let Ok(mut sub) = hub.subscribe("drive").await else {
            stop.await;
            return;
        };
        loop {
            let event = tokio::select! {
                _ = &mut stop => return,
                event = sub.recv() => event,
            };
            let Some(event) = event else {
                return;
            };
            if let setjoin_pg::ListenEvent::Notification(notification) = event {
                tokio::select! {
                    _ = &mut stop => return,
                    result = self.tick(&notification.payload) => {
                        if result.is_err() {
                            eprintln!("drive watch: event failed");
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn watch_events_require_positive_ids_and_sequences_before_lookup() {
        for invalid in [0, -1, i64::MIN] {
            for payload in [
                serde_json::json!({"spaceId": invalid, "seq": 1}),
                serde_json::json!({"spaceId": 1, "seq": invalid}),
                serde_json::json!({"spaceId": invalid, "kind": "lock", "nodeId": 1}),
                serde_json::json!({"spaceId": 1, "kind": "lock", "nodeId": invalid}),
            ] {
                assert!(event(&payload.to_string()).is_none());
            }
        }
        assert!(matches!(
            event(r#"{"spaceId":1,"seq":1}"#),
            Some((1, Event::Change(1)))
        ));
        assert!(matches!(
            event(r#"{"spaceId":1,"kind":"lock","nodeId":1}"#),
            Some((1, Event::Lock(1)))
        ));
    }

    #[test]
    fn watch_sweep_drops_idle_keys_and_preserves_live_reservations() {
        let start = Instant::now();
        let mut recent = Recent {
            entries: HashMap::new(),
            last_sweep: start,
        };
        let idle = (1, 2, "lock".to_owned());
        let live = (1, 3, "lock".to_owned());
        let later = start + Duration::from_secs(1);
        assert!(recent.reserve(idle.clone(), start));
        assert!(recent.reserve(live.clone(), later));
        assert!(!recent.reserve(live.clone(), start + WINDOW));
        assert!(!recent.entries.contains_key(&idle));
        assert!(recent.reserve(live, later + WINDOW));
    }

    #[tokio::test]
    async fn failed_lock_notification_does_not_suppress_the_next_event() -> Result<(), Error> {
        let watch = DriveWatch::new(String::new());
        let failed = async { Err("delivery failed".into()) };
        assert!(watch.notify_once(1, 2, "lock", failed).await.is_err());
        watch.notify_once(1, 2, "lock", async { Ok(false) }).await?;

        let mut delivered = 0;
        for _ in 0..2 {
            watch
                .notify_once(1, 2, "lock", async {
                    delivered += 1;
                    Ok(true)
                })
                .await?;
        }
        assert_eq!(delivered, 1);
        Ok(())
    }
}

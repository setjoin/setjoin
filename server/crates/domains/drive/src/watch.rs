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
    recent: Mutex<HashMap<(i64, i64, String), Instant>>,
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
    let space = fields.get("spaceId")?.as_i64()?;
    let event = match fields.len() {
        2 => Event::Change(fields.get("seq")?.as_i64()?),
        3 if fields.get("kind")?.as_str()? == "lock" => {
            Event::Lock(fields.get("nodeId")?.as_i64()?)
        }
        _ => return None,
    };
    Some((space, event))
}

impl DriveWatch {
    pub fn new(worker_dsn: String) -> Self {
        Self {
            dsn: worker_dsn,
            recent: Mutex::new(HashMap::new()),
        }
    }

    fn should_send(&self, user: i64, node: i64, op: &str) -> bool {
        let now = Instant::now();
        let mut recent = self.recent.lock().unwrap();
        let key = (user, node, op.to_owned());
        if recent
            .get(&key)
            .is_some_and(|t| now.duration_since(*t) < WINDOW)
        {
            return false;
        }
        recent.insert(key, now);
        true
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
                    &[(&node, Type::INT8), (&op, Type::TEXT)],
                )
                .await?;
            let out = format!(
                "{{\"nodeId\":{node},\"op\":{},\"spaceId\":{space}}}",
                serde_json::to_string(&op)?
            );
            for row in users {
                let user: i64 = row.get(0);
                if !self.should_send(user, node, &op) {
                    continue;
                }
                let channel = format!("drive-watch:{user}");
                let _ = client
                    .query_typed(
                        sql::WATCH_PG_NOTIFY.sql,
                        &[(&channel, Type::TEXT), (&out, Type::TEXT)],
                    )
                    .await;
            }
            Ok(())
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

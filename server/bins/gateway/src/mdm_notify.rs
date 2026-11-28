//! MDM/MAM `device_policy` NOTIFY observer (#222 / #312).
//!
//! Subscribes to PostgreSQL `LISTEN device_policy` via the shared [`ListenHub`]
//! (or a dedicated `ListenHub` when `DB_DIRECT_DSN` is configured standalone)
//! and consumes committed `device_policy` notifications cleanly until shutdown.
use setjoin_pg::{ListenEvent, ListenHub};
use tokio_util::sync::CancellationToken;

/// Run the `device_policy` listener until `stop` resolves.
///
/// Uses `hub` when provided, otherwise spawns a local [`ListenHub`] from
/// `direct_dsn` if non-empty. Without any direct DB connection, stays idle
/// until shutdown.
pub async fn run_until(
    hub: Option<ListenHub>,
    direct_dsn: Option<String>,
    stop: impl std::future::Future<Output = ()> + Send,
) {
    tokio::pin!(stop);

    let (active_hub, owned_hub) = match hub {
        Some(h) => (Some(h), None),
        None => match direct_dsn.filter(|s| !s.is_empty()) {
            Some(dsn) => {
                let token = CancellationToken::new();
                match ListenHub::spawn(dsn, token) {
                    Ok(h) => (Some(h.clone()), Some(h)),
                    Err(err) => {
                        eprintln!(
                            "{}",
                            serde_json::json!({
                                "level": "WARN",
                                "msg": "mam: failed to subscribe to device_policy channel",
                                "error": err.to_string(),
                            })
                        );
                        stop.await;
                        return;
                    }
                }
            }
            None => (None, None),
        },
    };

    let Some(hub) = active_hub else {
        eprintln!(
            "{}",
            serde_json::json!({
                "level": "INFO",
                "msg": "mam: device_policy notification observer inactive (no DB_DIRECT_DSN configured)",
            })
        );
        stop.await;
        return;
    };

    let mut sub = match hub.subscribe("device_policy").await {
        Ok(sub) => sub,
        Err(err) => {
            eprintln!(
                "{}",
                serde_json::json!({
                    "level": "WARN",
                    "msg": "mam: failed to subscribe to device_policy channel",
                    "error": err.to_string(),
                })
            );
            stop.await;
            if let Some(owned) = owned_hub {
                owned.shutdown().await;
            }
            return;
        }
    };

    if owned_hub.is_some() {
        tokio::select! {
            _ = &mut stop => {
                drop(sub);
                if let Some(owned) = owned_hub {
                    owned.shutdown().await;
                }
                return;
            }
            _ = hub.wait_connected() => {}
        }
    }

    eprintln!(
        "{}",
        serde_json::json!({
            "level": "INFO",
            "msg": "mam: device_policy notification subscription active (logged, not WS-pushed)",
        })
    );

    loop {
        tokio::select! {
            _ = &mut stop => break,
            event = sub.recv() => match event {
                Some(ListenEvent::Notification(note)) => {
                    if note.payload.trim().is_empty() {
                        continue;
                    }
                    match serde_json::from_str::<serde_json::Value>(&note.payload) {
                        Ok(val) if val.is_object() => {
                            eprintln!(
                                "{}",
                                serde_json::json!({
                                    "level": "INFO",
                                    "msg": "mam: device_policy change (no WS push wired; clients refresh on next check-in)",
                                    "device_id": val.get("device_id").cloned().unwrap_or(serde_json::Value::Null),
                                    "version": val.get("version").cloned().unwrap_or(serde_json::Value::Null),
                                    "action": val.get("action").cloned().unwrap_or(serde_json::Value::Null),
                                })
                            );
                        }
                        Ok(_) => {
                            eprintln!(
                                "{}",
                                serde_json::json!({
                                    "level": "WARN",
                                    "msg": "mam: malformed device_policy notification",
                                    "error": "payload must be a JSON object",
                                })
                            );
                        }
                        Err(err) => {
                            eprintln!(
                                "{}",
                                serde_json::json!({
                                    "level": "WARN",
                                    "msg": "mam: malformed device_policy notification",
                                    "error": err.to_string(),
                                })
                            );
                        }
                    }
                }
                Some(ListenEvent::ResyncRequired { epoch }) => {
                    eprintln!(
                        "{}",
                        serde_json::json!({
                            "level": "INFO",
                            "msg": "mam: device_policy listener resynced",
                            "epoch": epoch,
                        })
                    );
                }
                None => break,
            },
        }
    }

    drop(sub);
    if let Some(owned) = owned_hub {
        owned.shutdown().await;
    }
}

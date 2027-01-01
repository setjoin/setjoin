//! One background sample per minute for configured collaboration services. Reads and writes
//! of switch policy only consult the durable sample, including when a sidecar is down.
use crate::meet_livekit::LiveKit;
use crate::supervisor::TaskCtx;
use setjoin_pg::{Type, WorkerPool};
use std::{future::Future, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub struct Observer {
    media: LiveKit,
    valkey_password: Option<String>,
}

impl Observer {
    pub fn from_env() -> Option<Self> {
        let media = LiveKit::from_env();
        let valkey_password = std::env::var("VALKEY_PASSWORD")
            .ok()
            .filter(|s| !s.is_empty());
        (media.configured() || media.captions_configured() || valkey_password.is_some()).then_some(
            Self {
                media,
                valkey_password,
            },
        )
    }

    pub async fn run(self, ctx: TaskCtx) -> Result<(), String> {
        let mut ticks = tokio::time::interval(Duration::from_secs(60));
        ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! { biased; _ = ctx.cancel.cancelled() => return Ok(()), _ = ticks.tick() => {} }
            tokio::select! {
                biased; _ = ctx.cancel.cancelled() => return Ok(()),
                result = self.sample(&ctx.pool) => if let Err(error) = result {
                    eprintln!("setjoin-gateway: could not record switch readiness: {error}");
                }
            }
        }
    }

    async fn egress_status(&self) -> Option<&'static str> {
        let control = observe(self.media.egress(), async {
            self.media.list_egress().await.map(|_| ())
        })
        .await?;
        if control != "ready" {
            return Some(control);
        }
        // ListEgress checks the SFU and its bus. It can return an empty job list
        // after the recording worker has exited, so also inspect the installed unit.
        let state = tokio::time::timeout(
            Duration::from_secs(2),
            tokio::process::Command::new("systemctl")
                .args([
                    "show",
                    "--property=LoadState,ActiveState,SubState",
                    "setjoin-egress.service",
                ])
                .kill_on_drop(true)
                .output(),
        )
        .await;
        let Ok(Ok(output)) = state else {
            return Some("unknown");
        };
        Some(classify_egress_unit(
            output.status.success(),
            &output.stdout,
        ))
    }

    async fn sample(&self, pool: &WorkerPool) -> Result<(), String> {
        let (livekit, egress, asr, valkey) = tokio::join!(
            observe(self.media.configured(), async {
                self.media.list_rooms().await.map(|_| ())
            }),
            self.egress_status(),
            observe(
                self.media.captions_configured(),
                self.media.captions_ready()
            ),
            observe(self.valkey_password.is_some(), async {
                let password = self.valkey_password.as_deref().ok_or(())?;
                let mut socket = TcpStream::connect("127.0.0.1:6390").await.map_err(|_| ())?;
                let request = format!(
                    "*2\r\n$4\r\nAUTH\r\n${}\r\n{}\r\n*1\r\n$4\r\nPING\r\n",
                    password.len(),
                    password
                );
                socket.write_all(request.as_bytes()).await.map_err(|_| ())?;
                let mut reply = [0; 12];
                socket.read_exact(&mut reply).await.map_err(|_| ())?;
                (reply == *b"+OK\r\n+PONG\r\n").then_some(()).ok_or(())
            }),
        );
        let mut names = Vec::new();
        let mut statuses = Vec::new();
        for (name, status) in [
            ("LiveKit", livekit),
            ("Egress", egress),
            ("FunASR", asr),
            ("Valkey", valkey),
        ] {
            if let Some(status) = status {
                names.push(name);
                statuses.push(status);
            }
        }
        let mut tx = pool
            .begin_read_write()
            .await
            .map_err(|e| format!("begin: {e:?}"))?;
        tx.execute(
            "INSERT INTO switch_sidecar_observations(name,status,observed_at) \
             SELECT name,status,statement_timestamp() FROM unnest($1::text[],$2::text[]) AS sample(name,status) \
             ON CONFLICT(name) DO UPDATE SET status=excluded.status,observed_at=excluded.observed_at \
             WHERE switch_sidecar_observations.observed_at <= excluded.observed_at",
            &[(&names,Type::TEXT_ARRAY),(&statuses,Type::TEXT_ARRAY)]
        ).await.map_err(|e|format!("record: {e:?}"))?;
        tx.commit().await.map_err(|e| format!("commit: {e:?}"))
    }
}

async fn observe<E>(
    configured: bool,
    probe: impl Future<Output = Result<(), E>>,
) -> Option<&'static str> {
    if !configured {
        return None;
    }
    Some(
        if matches!(
            tokio::time::timeout(Duration::from_secs(2), probe).await,
            Ok(Ok(()))
        ) {
            "ready"
        } else {
            "unavailable"
        },
    )
}

fn classify_egress_unit(success: bool, stdout: &[u8]) -> &'static str {
    let props = String::from_utf8_lossy(stdout);
    if !success || !props.lines().any(|s| s == "LoadState=loaded") {
        return "unknown";
    }
    if props.lines().any(|s| s == "ActiveState=active")
        && props.lines().any(|s| s == "SubState=running")
    {
        "ready"
    } else {
        "unavailable"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn observe_and_egress_status_cover_sidecar_branches() {
        assert_eq!(observe(false, async { Ok::<(), ()>(()) }).await, None);
        assert_eq!(
            observe(true, async { Ok::<(), ()>(()) }).await,
            Some("ready")
        );
        assert_eq!(observe(true, async { Err(()) }).await, Some("unavailable"));

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            for (status, body) in [("500 Internal Server Error", "{}"), ("200 OK", "{}")] {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let _ = sock.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        let media = LiveKit::new("devkey", "secret", &format!("http://{addr}"), true, false);
        let obs = Observer {
            media,
            valkey_password: None,
        };
        assert_eq!(obs.egress_status().await, Some("unavailable"));
        // 200 ListEgress proceeds into systemctl show inspection (host-dependent outcome).
        assert!(matches!(
            obs.egress_status().await,
            Some("ready" | "unavailable" | "unknown")
        ));
        let _ = srv.await;

        for (success, stdout, expected) in [
            (
                false,
                b"LoadState=loaded\nActiveState=active\nSubState=running\n".as_slice(),
                "unknown",
            ),
            (
                true,
                b"LoadState=not-found\nActiveState=inactive\nSubState=dead\n".as_slice(),
                "unknown",
            ),
            (
                true,
                b"LoadState=loaded\nActiveState=active\nSubState=running\n".as_slice(),
                "ready",
            ),
            (
                true,
                b"LoadState=loaded\nActiveState=inactive\nSubState=dead\n".as_slice(),
                "unavailable",
            ),
            (
                true,
                b"LoadState=loaded\nActiveState=active\nSubState=exited\n".as_slice(),
                "unavailable",
            ),
        ] {
            assert_eq!(classify_egress_unit(success, stdout), expected);
        }
    }
}

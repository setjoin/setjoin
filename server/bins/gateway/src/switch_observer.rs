//! One background sample per minute for configured collaboration services. Reads and writes
//! of switch policy only consult the durable sample, including when a sidecar is down.
use crate::meet_livekit::LiveKit;
use crate::supervisor::TaskCtx;
use setjoin_pg::{Type, WorkerPool};
use std::{future::Future, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

pub(crate) struct Observer {
    media: LiveKit,
    valkey_password: Option<String>,
}

impl Observer {
    pub(crate) fn from_env() -> Option<Self> {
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

    pub(crate) async fn run(self, ctx: TaskCtx) -> Result<(), String> {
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
        let props = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() || !props.lines().any(|s| s == "LoadState=loaded") {
            return Some("unknown");
        }
        Some(
            if props.lines().any(|s| s == "ActiveState=active")
                && props.lines().any(|s| s == "SubState=running")
            {
                "ready"
            } else {
                "unavailable"
            },
        )
    }

    async fn sample(&self, pool: &WorkerPool) -> Result<(), String> {
        let (livekit, egress, asr, valkey) = tokio::join!(
            observe(self.media.configured(), async {
                self.media.list_rooms().await.map(|_| ())
            }),
            self.egress_status(),
            observe(self.media.captions_configured(), async {
                self.media.captions_status().await?;
                // The installer publishes the FunASR WebSocket runtime here. A healthy
                // room-bot alone cannot recognize speech if that runtime has stopped.
                let socket = TcpStream::connect("127.0.0.1:10096")
                    .await
                    .map_err(|_| ())?;
                tokio_tungstenite::client_async("ws://127.0.0.1:10096", socket)
                    .await
                    .map(|_| ())
                    .map_err(|_| ())
            }),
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

async fn observe(
    configured: bool,
    probe: impl Future<Output = Result<(), ()>>,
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

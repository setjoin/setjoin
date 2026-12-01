//! Thin gateway adapter for F08 recovery administration (`WorkerPool` + `FeatureCache`).
use setjoin_pg::{CommandOutcome, Param, StatementFailure, Type, WorkerPool};
pub use setjoin_platform::http::recovery_admin::{OpenIncidentParams, RecoveryAdminStore};
use setjoin_platform::http::BoxFuture;

fn recovery_invalid() -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid recovery reducer row".into(),
    }
}

fn recovery_text(rows: &[setjoin_pg::Row]) -> Result<Option<String>, StatementFailure> {
    match rows {
        [row] => row
            .try_get::<_, Option<String>>(0)
            .map_err(|_| recovery_invalid()),
        _ => Err(recovery_invalid()),
    }
}

async fn recovery_read(
    worker: &WorkerPool,
    sql: &'static str,
    params: &[Param<'_>],
) -> Result<Option<String>, StatementFailure> {
    recovery_text(
        &worker
            .run_read_only_pipelined(None, None, sql, params)
            .await?,
    )
}

async fn recovery_write(
    worker: &WorkerPool,
    actor: &setjoin_authz::AuthContext,
    name: &'static str,
    sql: &'static str,
    params: &[Param<'_>],
    operation: [u8; 16],
) -> CommandOutcome<Option<String>, StatementFailure> {
    use sha2::{Digest, Sha256};
    let auth = actor.database_scope();
    let envelope = setjoin_contracts::command::CommandEnvelope {
        operation: setjoin_contracts::ids::OperationId(operation),
        authority: auth.authority(),
        binding: setjoin_db::lifecycle::accepted_contract(),
        payload_digest: setjoin_contracts::ids::Digest(Sha256::digest(name.as_bytes()).into()),
        command: (),
    };
    worker
        .run_receipted_write(
            &envelope,
            auth.authority(),
            setjoin_pg::ReceiptCommand {
                family: "F08",
                command: name,
            },
            auth.actor(),
            std::time::Instant::now() + std::time::Duration::from_secs(30),
            sql,
            params,
            recovery_text,
        )
        .await
}

#[derive(Clone)]
pub(crate) struct RecoveryAdmin {
    pub worker: WorkerPool,
    pub ready: bool,
    feature: FeatureCache,
}

impl RecoveryAdminStore for RecoveryAdmin {
    fn is_enabled(&self) -> bool {
        self.ready
            && self
                .feature
                .enabled
                .load(std::sync::atomic::Ordering::Acquire)
    }

    fn read_artifacts<'a>(
        &'a self,
        user: i64,
        incident: &'a str,
        limit: i32,
    ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>> {
        Box::pin(async move {
            recovery_read(
                &self.worker,
                "SELECT mail_recovery_artifact_list($1,$2::text::uuid,$3)::text",
                &[
                    (&user, Type::INT8),
                    (&incident, Type::TEXT),
                    (&limit, Type::INT4),
                ],
            )
            .await
        })
    }

    fn read_signals(
        &self,
        user: i64,
        limit: i32,
    ) -> BoxFuture<'_, Result<Option<String>, StatementFailure>> {
        Box::pin(async move {
            recovery_read(
                &self.worker,
                "SELECT continuity_admin_status($1,$2)::text",
                &[(&user, Type::INT8), (&limit, Type::INT4)],
            )
            .await
        })
    }

    fn read_list<'a>(
        &'a self,
        user: i64,
        limit: i32,
        before: Option<&'a str>,
        status: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Option<String>, StatementFailure>> {
        Box::pin(async move {
            recovery_read(
                &self.worker,
                "SELECT mail_recovery_incident_list($1,$2,$3::text::timestamptz,$4::text)::text",
                &[
                    (&user, Type::INT8),
                    (&limit, Type::INT4),
                    (&before, Type::TEXT),
                    (&status, Type::TEXT),
                ],
            )
            .await
        })
    }

    fn approve_or_close<'a>(
        &'a self,
        actor: &'a setjoin_authz::AuthContext,
        approve: bool,
        incident: &'a str,
        reason: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Option<String>, StatementFailure>> {
        Box::pin(async move {
            let user = actor.user_id();
            let (command, sql) = if approve {
                (
                    "mail_recovery_incident_approve",
                    "SELECT mail_recovery_incident_approve($1::bigint,$2::text::uuid,$3::text)::text",
                )
            } else {
                (
                    "mail_recovery_incident_close",
                    "SELECT mail_recovery_incident_close($1::bigint,$2::text::uuid,$3::text)::text",
                )
            };
            recovery_write(
                &self.worker,
                actor,
                command,
                sql,
                &[
                    (&user, Type::INT8),
                    (&incident, Type::TEXT),
                    (&reason, Type::TEXT),
                ],
                operation,
            )
            .await
        })
    }

    fn open<'a>(
        &'a self,
        actor: &'a setjoin_authz::AuthContext,
        p: OpenIncidentParams<'a>,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Option<String>, StatementFailure>> {
        Box::pin(async move {
            let mailboxes = p.mailboxes.to_vec();
            recovery_write(
                &self.worker,
                actor,
                "mail_recovery_incident_open",
                "SELECT mail_recovery_incident_open($1::bigint,$2::text::uuid,$3::bigint[],$4::text::jsonb,$5::bigint,$6::bigint,'epoch'::timestamptz+$7::bigint*interval '1 microsecond',$8::text,$9::boolean,$10::bytea,$11::text::uuid)::text",
                &[
                    (&p.user, Type::INT8),
                    (&p.incident, Type::TEXT),
                    (&mailboxes, Type::INT8_ARRAY),
                    (&p.evidence_json, Type::TEXT),
                    (&p.minimum, Type::INT8),
                    (&p.maximum, Type::INT8),
                    (&p.expires_micros, Type::INT8),
                    (&p.reason, Type::TEXT),
                    (&p.approval, Type::BOOL),
                    (&p.binding, Type::BYTEA),
                    (&p.key, Type::TEXT),
                ],
                operation,
            )
            .await
        })
    }

    fn accept<'a>(
        &'a self,
        actor: &'a setjoin_authz::AuthContext,
        artifact: &'a str,
        resolution: &'a str,
        reason: &'a str,
        operation: [u8; 16],
    ) -> BoxFuture<'a, CommandOutcome<Option<String>, StatementFailure>> {
        Box::pin(async move {
            let user = actor.user_id();
            recovery_write(
                &self.worker,
                actor,
                "mail_recovery_artifact_ingest",
                "SELECT mail_recovery_artifact_ingest($1::bigint,$2::text::uuid,$3::text,$4::text)::text",
                &[
                    (&user, Type::INT8),
                    (&artifact, Type::TEXT),
                    (&resolution, Type::TEXT),
                    (&reason, Type::TEXT),
                ],
                operation,
            )
            .await
        })
    }
}

struct CacheStop(std::sync::Mutex<Option<tokio::sync::oneshot::Sender<()>>>);
impl CacheStop {
    fn stop(&self) {
        if let Some(stop) = self.0.lock().expect("recovery cache stop").take() {
            let _ = stop.send(());
        }
    }
}
impl Drop for CacheStop {
    fn drop(&mut self) {
        self.stop();
    }
}

#[derive(Clone)]
struct FeatureCache {
    enabled: std::sync::Arc<std::sync::atomic::AtomicBool>,
    stop: std::sync::Arc<CacheStop>,
}

impl FeatureCache {
    async fn reload(value: &std::sync::Arc<std::sync::atomic::AtomicBool>, worker: &WorkerPool) {
        let on = recovery_read(
            worker,
            "SELECT enabled FROM feature_flags WHERE feature_key = 'client_recovery'",
            &[],
        )
        .await;
        if let Ok(Some(_)) = on {
            // Query uses boolean column below; keep exact bool read.
        }
        let enabled = match worker
            .run_read_only_pipelined(
                None,
                None,
                "SELECT enabled FROM feature_flags WHERE feature_key = 'client_recovery'",
                &[],
            )
            .await
        {
            Ok(rows) => rows
                .first()
                .and_then(|r| r.try_get::<_, bool>(0).ok())
                .unwrap_or(false),
            Err(_) => false,
        };
        value.store(enabled, std::sync::atomic::Ordering::Release);
    }

    async fn new(worker: WorkerPool, direct: Option<String>) -> Self {
        use setjoin_pg::workers::DirectListener;
        let value = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (send, mut stop) = tokio::sync::oneshot::channel();
        let guard = std::sync::Arc::new(CacheStop(std::sync::Mutex::new(Some(send))));
        let mut listener = match direct.as_deref() {
            Some(dsn) => tokio::time::timeout(
                std::time::Duration::from_secs(5),
                DirectListener::connect(dsn, "config_changed"),
            )
            .await
            .ok()
            .and_then(Result::ok),
            None => None,
        };
        Self::reload(&value, &worker).await;
        if let Some(direct) = direct {
            let value = value.clone();
            tokio::spawn(async move {
                loop {
                    if listener.is_none() {
                        tokio::select! { _ = &mut stop => return, _ = tokio::time::sleep(std::time::Duration::from_secs(1)) => {} }
                        listener = tokio::select! { _ = &mut stop => return, r = tokio::time::timeout(std::time::Duration::from_secs(5), DirectListener::connect(&direct, "config_changed")) => r.ok().and_then(Result::ok) };
                        if listener.is_some() {
                            Self::reload(&value, &worker).await;
                        }
                    }
                    let Some(active) = listener.as_mut() else {
                        continue;
                    };
                    let message =
                        tokio::select! { _ = &mut stop => return, r = active.recv() => r };
                    if message.is_none() {
                        listener = None;
                        continue;
                    }
                    tokio::select! { _ = &mut stop => return, _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {} }
                    Self::reload(&value, &worker).await;
                }
            });
        }
        Self {
            enabled: value,
            stop: guard,
        }
    }

    async fn new_with_hub(worker: WorkerPool, hub: setjoin_pg::ListenHub) -> Self {
        let value = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (send, mut stop) = tokio::sync::oneshot::channel();
        let guard = std::sync::Arc::new(CacheStop(std::sync::Mutex::new(Some(send))));
        let sub = hub.subscribe("config_changed").await.ok();
        Self::reload(&value, &worker).await;
        if let Some(mut sub) = sub {
            let value = value.clone();
            tokio::spawn(async move {
                loop {
                    let event = tokio::select! {
                        _ = &mut stop => return,
                        ev = sub.recv() => ev,
                    };
                    if event.is_none() {
                        return;
                    }
                    tokio::select! {
                        _ = &mut stop => return,
                        _ = tokio::time::sleep(std::time::Duration::from_millis(50)) => {}
                    }
                    Self::reload(&value, &worker).await;
                }
            });
        }
        Self {
            enabled: value,
            stop: guard,
        }
    }
}

impl RecoveryAdmin {
    pub(crate) async fn new(worker: WorkerPool, ready: bool, direct: Option<String>) -> Self {
        let feature = FeatureCache::new(worker.clone(), direct).await;
        Self {
            worker,
            ready,
            feature,
        }
    }
    pub(crate) async fn new_with_hub(
        worker: WorkerPool,
        ready: bool,
        hub: setjoin_pg::ListenHub,
    ) -> Self {
        let feature = FeatureCache::new_with_hub(worker.clone(), hub).await;
        Self {
            worker,
            ready,
            feature,
        }
    }
    pub(crate) fn shutdown(&self) {
        self.feature.stop.stop();
    }
}

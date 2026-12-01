//! Thin gateway adapter for F06 Mail Security HTTP routes (#684); domain logic
//! and routing live in `setjoin_mail_security::http`.

use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Request, Response};
use setjoin_authz::token::KeySource;
use setjoin_config_secret::ConfigSecretCodec;
use setjoin_mail_security::http::{
    action, handle, BoxFuture as DomainFuture, MailSecurityWorkerPort, RequestContext as DomainCtx,
    SqlContract,
};
pub(crate) use setjoin_mail_security::http::{segment, segment_path};
use setjoin_mail_security::sql as mailsec_sql;
use setjoin_mail_security::threat as threat_db;
use setjoin_pg::{AppPool, CommandOutcome, StatementFailure, WorkerPool};
use std::sync::Arc;

pub struct MailSecurityRoute<K: KeySource + 'static> {
    pub exec: AppPool,
    pub worker: WorkerPool,
    pub keys: Arc<K>,
    pub issuer: String,
    pub import_dir: Option<String>,
    pub secrets: crate::admin_identity_v2::SourceSecrets,
    pub trace: crate::mail_security_trace::TraceConfig,
    tx_factory: setjoin_authz::principals::TxFactory,
}

impl<K: KeySource + 'static> MailSecurityRoute<K> {
    pub fn new(exec: AppPool, worker: WorkerPool, keys: Arc<K>, issuer: String) -> Self {
        let groups = Arc::new(setjoin_authz::groups::GroupResolver::new(exec.clone()));
        let tx_factory = setjoin_authz::principals::TxFactory::with_admin_pool(
            exec.clone(),
            worker.admin_pool(),
            groups,
        );
        Self {
            exec,
            worker,
            keys,
            issuer,
            import_dir: crate::mail_security_tls::import_dir_from_env(),
            secrets: crate::admin_identity_v2::SourceSecrets::from_process_env(),
            trace: crate::mail_security_trace::TraceConfig::from_env(),
            tx_factory,
        }
    }
    pub fn with_tx_factory(mut self, tx_factory: setjoin_authz::principals::TxFactory) -> Self {
        self.tx_factory = tx_factory;
        self
    }
    pub fn with_trace(mut self, trace: crate::mail_security_trace::TraceConfig) -> Self {
        self.trace = trace;
        self
    }
    pub fn with_import_dir(mut self, import_dir: Option<String>) -> Self {
        self.import_dir = import_dir;
        self
    }
    pub fn with_secrets(mut self, secrets: crate::admin_identity_v2::SourceSecrets) -> Self {
        self.secrets = secrets;
        self
    }
}

struct GatewayMailSecurityWorkerPort<'a> {
    worker: &'a WorkerPool,
    secrets: &'a crate::admin_identity_v2::SourceSecrets,
}

impl MailSecurityWorkerPort for GatewayMailSecurityWorkerPort<'_> {
    fn worker_bool_command<'a>(
        &'a self,
        contract: &'static SqlContract,
        args: &'a [i64],
        cmd: &'static str,
        operation: [u8; 16],
    ) -> DomainFuture<'a, CommandOutcome<bool, StatementFailure>> {
        Box::pin(async move {
            let op = setjoin_contracts::ids::OperationId(operation);
            let mut tx = match self.worker.begin_read_write().await {
                Ok(tx) => tx,
                Err(e) => return CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e)),
            };
            let op_hex = setjoin_pg::operation_hex(op);
            let body: Result<bool, StatementFailure> = async {
                let rows = match args {
                    [a] => tx.query_contract(contract, &[a]).await?,
                    [a, b] => tx.query_contract(contract, &[a, b]).await?,
                    _ => {
                        return Err(StatementFailure {
                            sqlstate: None,
                            hint: None,
                            message: "unexpected worker_bool_command arity".into(),
                        });
                    }
                };
                let ok: bool = rows
                    .first()
                    .and_then(|r| r.try_get(0).ok())
                    .ok_or_else(|| StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "invalid mail security result".into(),
                    })?;
                tx.execute(
                    "INSERT INTO public.rust_operation_receipts(operation_id, family, command) \
                     VALUES ($1::text::uuid, $2, $3)",
                    &[
                        (&op_hex, setjoin_pg::Type::TEXT),
                        (&setjoin_mail_security::FAMILY, setjoin_pg::Type::TEXT),
                        (&cmd, setjoin_pg::Type::TEXT),
                    ],
                )
                .await?;
                Ok(ok)
            }
            .await;
            match body {
                Ok(ok) => match tx.commit().await {
                    Ok(()) => CommandOutcome::Committed(ok),
                    Err(e) => {
                        if let Some(code) = e.sqlstate.as_deref() {
                            if setjoin_pg::commit_failure_observation(Some(code))
                                == setjoin_contracts::command::CommitObservation::RolledBack
                            {
                                return CommandOutcome::RolledBack(
                                    setjoin_pg::Rejection::CommitRefused(e.message),
                                );
                            }
                        }
                        CommandOutcome::Unknown { operation: op }
                    }
                },
                Err(e) => {
                    let _ = tx.rollback().await;
                    CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e))
                }
            }
        })
    }

    fn antiphish_put<'a>(
        &'a self,
        keys: &'a [String],
        values: &'a [String],
        operation: [u8; 16],
    ) -> DomainFuture<'a, CommandOutcome<(), StatementFailure>> {
        Box::pin(async move {
            let op = setjoin_contracts::ids::OperationId(operation);
            let mut tx = match self.worker.begin_read_write().await {
                Ok(tx) => tx,
                Err(e) => return CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e)),
            };
            let body: Result<(), StatementFailure> = async {
                let rows = tx
                    .query_contract(&mailsec_sql::ANTIPHISH_PUT, &[&keys, &values])
                    .await?;
                let unexpected = || StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "unexpected antiphish upsert count".into(),
                };
                let count: i32 = rows
                    .first()
                    .and_then(|r| r.try_get(0).ok())
                    .ok_or_else(unexpected)?;
                if count != 6 {
                    return Err(unexpected());
                }
                tx.record_receipt(
                    op,
                    setjoin_pg::ReceiptCommand {
                        family: setjoin_mail_security::FAMILY,
                        command: "antiphish.put",
                    },
                )
                .await?;
                Ok(())
            }
            .await;
            match body {
                Ok(()) => match tx.commit().await {
                    Ok(()) => CommandOutcome::Committed(()),
                    Err(e) => {
                        if let Some(code) = e.sqlstate.as_deref() {
                            if setjoin_pg::commit_failure_observation(Some(code))
                                == setjoin_contracts::command::CommitObservation::RolledBack
                            {
                                return CommandOutcome::RolledBack(
                                    setjoin_pg::Rejection::CommitRefused(e.message),
                                );
                            }
                        }
                        CommandOutcome::Unknown { operation: op }
                    }
                },
                Err(e) => {
                    let _ = tx.rollback().await;
                    CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e))
                }
            }
        })
    }

    fn lockouts<'a>(
        &'a self,
        query: &'a threat_db::Query<'a>,
    ) -> DomainFuture<'a, Result<(Vec<threat_db::Item>, i64), StatementFailure>> {
        Box::pin(async move {
            let bad = || StatementFailure {
                sqlstate: None,
                hint: None,
                message: "invalid lockout result".into(),
            };
            let limit = i32::try_from(query.limit).map_err(|_| bad())?;
            let offset = i32::try_from(query.offset).map_err(|_| bad())?;
            let (column, dir) = threat_db::lockout_sort(query);
            let mut tx = self.worker.begin_repeatable_read_only().await?;
            let total = tx
                .query_contract(&mailsec_sql::THREAT_LOCKOUT_COUNT, &[&query.q])
                .await?
                .first()
                .and_then(|r| r.try_get::<_, i64>(0).ok())
                .ok_or_else(bad)?;
            let rows = tx
                .query_contract(
                    &mailsec_sql::THREAT_LOCKOUT_LIST,
                    &[&query.q, &limit, &offset, &column, &dir],
                )
                .await?;
            tx.commit().await?;
            Ok((
                rows.iter()
                    .filter_map(|r| threat_db::lockout_item(r).ok())
                    .collect(),
                total,
            ))
        })
    }

    fn secret_codec(&self) -> DomainFuture<'_, Option<Arc<ConfigSecretCodec>>> {
        Box::pin(async move { self.secrets.codec(self.worker).await })
    }
}

impl<K: KeySource + 'static> Intercept for MailSecurityRoute<K> {
    fn requires_session(&self, _req: &Request<Body>) -> bool {
        true
    }
    fn matches(&self, r: &Request<Body>) -> bool {
        action(r.method(), r.uri().path()).is_some()
    }
    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (exec, worker, keys, issuer) = (
            self.exec.clone(),
            self.worker.clone(),
            self.keys.clone(),
            self.issuer.clone(),
        );
        let import_dir = self.import_dir.clone();
        let secrets = self.secrets.clone();
        let trace = self.trace.clone();
        let factory = self.tx_factory.clone();
        Box::pin(async move {
            let verdict =
                crate::deny::admit(&exec, &keys, &issuer, &r, crate::deny::Scope::Member).await;
            let auth = match verdict {
                Ok(auth) => auth,
                Err(refusal) => return crate::deny::answer(refusal, r, &c).await,
            };
            let port = GatewayMailSecurityWorkerPort {
                worker: &worker,
                secrets: &secrets,
            };
            let ctx = DomainCtx {
                scheme: c.identity.proto,
                client_ip: c.identity.client_ip,
            };
            handle(
                r,
                ctx,
                &auth,
                &factory,
                &port,
                import_dir.as_deref(),
                &trace,
            )
            .await
        })
    }
}

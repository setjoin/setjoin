//! Contract-gated database handle for the `setjoin-identity` auth authority.
//!
//! Splits post-authentication user-scoped operations (`AppPool` / `setjoin_app`,
//! `NOBYPASSRLS` with `SET LOCAL app.current_user_id`) from pre-authentication
//! credential proofs and cross-tenant identity transitions (`AdminWorkerPool` /
//! `setjoin_worker`, `BYPASSRLS`) strictly by [`SqlContract::scope`].
//!
//! Construction is gated behind `mint | worker-pool` Cargo features so domain
//! crates (`crates/domains/*`) can hold `&AuthDb` without being able to mint or
//! substitute raw pools or `ScopedExecutor`s.
#![forbid(unsafe_code)]

#[cfg(any(feature = "mint", feature = "worker-pool"))]
use crate::AdminWorkerPool;
use crate::{
    capability::{run_pool_read_iterated, run_pool_user_command_inner, WorkerAuthInner},
    pipeline::{execute_read_pipeline, Preamble},
    AppPool, CommandOutcome, Param, ProvenStatement, ReceiptCommand, Rejection, Row,
    ScopedExecutor, SqlContract, SqlScope, StatementFailure, ToSql, Type,
};
use setjoin_contracts::ids::{ActorId, OperationId};
use std::future::Future;

/// Typed follow-up statement produced inside a locked proof transaction.
///
/// Mirrors [`ProvenStatement`] but accepts only a statically cataloged
/// [`SqlContract`], ensuring zero uncataloged inline SQL in `crates/domains/*`.
pub struct ProvenContract {
    contract: &'static SqlContract,
    params: Vec<(Box<dyn ToSql + Sync + Send>, Type)>,
}

impl ProvenContract {
    /// Start binding parameters to a statically cataloged [`SqlContract`].
    pub fn new(contract: &'static SqlContract) -> Self {
        Self {
            contract,
            params: Vec::with_capacity(contract.params.len()),
        }
    }

    /// Bind the next positional parameter with its declared PostgreSQL [`Type`].
    pub fn bind<T: ToSql + Sync + Send + 'static>(mut self, value: T, ty: Type) -> Self {
        self.params.push((Box::new(value), ty));
        self
    }

    #[cfg(any(feature = "mint", feature = "worker-pool"))]
    pub(crate) fn contract(&self) -> &'static SqlContract {
        self.contract
    }

    pub(crate) fn into_statement(
        self,
        parent_scope: SqlScope,
    ) -> Result<ProvenStatement, StatementFailure> {
        let allowed = match parent_scope {
            SqlScope::UserScoped => self.contract.scope == SqlScope::UserScoped,
            SqlScope::WorkerBypass => {
                matches!(
                    self.contract.scope,
                    SqlScope::WorkerBypass | SqlScope::UserScoped
                )
            }
            _ => false,
        };
        if !allowed {
            return Err(StatementFailure::refused_owned(format!(
                "proven contract '{}' scope {} incompatible with parent scope {}",
                self.contract.id,
                self.contract.scope.as_str(),
                parent_scope.as_str(),
            )));
        }
        if self.params.len() != self.contract.params.len() {
            return Err(StatementFailure::refused_owned(format!(
                "proven contract '{}' expects {} params, got {}",
                self.contract.id,
                self.contract.params.len(),
                self.params.len(),
            )));
        }
        for (idx, ((_, got), expected)) in self
            .params
            .iter()
            .zip(self.contract.params.iter())
            .enumerate()
        {
            if got != expected {
                return Err(StatementFailure::refused_owned(format!(
                    "proven contract '{}' param ${} expects {}, got {}",
                    self.contract.id,
                    idx + 1,
                    expected,
                    got,
                )));
            }
        }
        let mut stmt = ProvenStatement::new(self.contract.sql);
        for (val, ty) in self.params {
            stmt = stmt.bind_boxed(val, ty);
        }
        Ok(stmt)
    }
}

fn validate_params(
    contract: &'static SqlContract,
    params: &[Param<'_>],
) -> Result<(), StatementFailure> {
    if params.len() != contract.params.len() {
        return Err(StatementFailure::refused_owned(format!(
            "contract '{}' expects {} params, got {}",
            contract.id,
            contract.params.len(),
            params.len(),
        )));
    }
    for (idx, ((_, got), expected)) in params.iter().zip(contract.params.iter()).enumerate() {
        if got != expected {
            return Err(StatementFailure::refused_owned(format!(
                "contract '{}' param ${} expects {}, got {}",
                contract.id,
                idx + 1,
                expected,
                got,
            )));
        }
    }
    Ok(())
}

#[derive(Clone)]
#[cfg_attr(not(any(feature = "mint", feature = "worker-pool")), allow(dead_code))]
enum AuthDbBackend {
    Executors {
        app: ScopedExecutor,
        worker: ScopedExecutor,
    },
    Pools {
        app: AppPool,
        worker: WorkerAuthInner,
        user_receipt: Option<ReceiptCommand>,
    },
}

/// Dual-pool contract-gated database authority for `setjoin-identity`.
///
/// - [`SqlScope::UserScoped`] runs exclusively on the `setjoin_app` pool
///   (`NOBYPASSRLS`) with `SET LOCAL app.current_user_id`.
/// - [`SqlScope::AuthPreScope`] and [`SqlScope::WorkerBypass`] run exclusively
///   on the private `setjoin_worker` pool (`BYPASSRLS`).
#[derive(Clone)]
pub struct AuthDb {
    backend: AuthDbBackend,
}

impl AuthDb {
    /// Construct an [`AuthDb`] from explicit request (`setjoin_app`) and
    /// private pre-auth/worker (`setjoin_worker`) capability pools.
    #[cfg(any(feature = "mint", feature = "worker-pool"))]
    pub fn from_pools(app: AppPool, worker: AdminWorkerPool) -> Self {
        Self {
            backend: AuthDbBackend::Pools {
                app,
                worker: worker.into_inner(),
                user_receipt: None,
            },
        }
    }

    /// Construct an [`AuthDb`] from explicit request (`setjoin_app`) and
    /// private pre-auth/worker (`setjoin_worker`) executors.
    #[cfg(any(feature = "mint", feature = "worker-pool"))]
    pub fn from_executors(app: ScopedExecutor, worker: ScopedExecutor) -> Self {
        Self {
            backend: AuthDbBackend::Executors { app, worker },
        }
    }

    /// Attach trusted deployment encryption/audit GUC keys to both pools.
    #[cfg(any(feature = "mint", feature = "worker-pool"))]
    pub fn with_audit_keys(self, encryption_key: String, audit_hmac_key: String) -> Self {
        match self.backend {
            AuthDbBackend::Executors { app, worker } => Self {
                backend: AuthDbBackend::Executors {
                    app: app.with_audit_keys(encryption_key.clone(), audit_hmac_key.clone()),
                    worker: worker.with_audit_keys(encryption_key, audit_hmac_key),
                },
            },
            AuthDbBackend::Pools {
                app,
                worker,
                user_receipt,
            } => Self {
                backend: AuthDbBackend::Pools {
                    app: app.with_audit_keys(encryption_key.clone(), audit_hmac_key.clone()),
                    worker: worker.with_audit_keys(encryption_key, audit_hmac_key),
                    user_receipt,
                },
            },
        }
    }

    /// Attach code-owned commit receipt metadata to subsequent user commands.
    pub fn with_user_receipt(&self, command: ReceiptCommand) -> Self {
        match &self.backend {
            AuthDbBackend::Executors { app, worker } => Self {
                backend: AuthDbBackend::Executors {
                    app: app.clone().with_user_receipt(command),
                    worker: worker.clone().with_user_receipt(command),
                },
            },
            AuthDbBackend::Pools { app, worker, .. } => Self {
                backend: AuthDbBackend::Pools {
                    app: app.clone(),
                    worker: worker.clone(),
                    user_receipt: Some(command),
                },
            },
        }
    }

    fn select_user_executor<'a>(
        app: &'a ScopedExecutor,
        worker: &'a ScopedExecutor,
        contract: &'static SqlContract,
    ) -> Result<&'a ScopedExecutor, StatementFailure> {
        match contract.scope {
            SqlScope::UserScoped => Ok(app),
            SqlScope::WorkerBypass => Ok(worker),
            other => Err(StatementFailure::refused_owned(format!(
                "contract '{}' scope {} is not allowed for user commands",
                contract.id,
                other.as_str(),
            ))),
        }
    }

    fn check_pre_auth_scope(contract: &'static SqlContract) -> Result<(), StatementFailure> {
        match contract.scope {
            SqlScope::AuthPreScope | SqlScope::WorkerBypass => Ok(()),
            other => Err(StatementFailure::refused_owned(format!(
                "contract '{}' scope {} is not allowed for pre-auth reads",
                contract.id,
                other.as_str(),
            ))),
        }
    }

    fn check_user_scope(contract: &'static SqlContract) -> Result<(), StatementFailure> {
        match contract.scope {
            SqlScope::UserScoped | SqlScope::WorkerBypass => Ok(()),
            other => Err(StatementFailure::refused_owned(format!(
                "contract '{}' scope {} is not allowed for user commands",
                contract.id,
                other.as_str(),
            ))),
        }
    }

    /// Run a pre-auth or worker `BEGIN READ ONLY` `SELECT` [`SqlContract`] on
    /// the private worker credential (`setjoin_worker`).
    pub async fn read_contract(
        &self,
        contract: &'static SqlContract,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        validate_params(contract, params)?;
        Self::check_pre_auth_scope(contract)?;
        match &self.backend {
            AuthDbBackend::Executors { worker, .. } => {
                worker.read_tx_read_only(contract.sql, params).await
            }
            AuthDbBackend::Pools { worker, .. } => match contract.scope {
                SqlScope::AuthPreScope => {
                    worker
                        .run_pre_auth_read_pipelined(contract.sql, params)
                        .await
                }
                SqlScope::WorkerBypass => {
                    worker.run_worker_read_pipelined(contract.sql, params).await
                }
                _ => unreachable!("checked by check_pre_auth_scope"),
            },
        }
    }

    /// Run a pre-auth or worker `BEGIN READ ONLY` `SELECT` [`SqlContract`] with
    /// Go-compatible deferred-iteration semantics on the private worker credential.
    pub async fn read_iterated_contract(
        &self,
        contract: &'static SqlContract,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        validate_params(contract, params)?;
        Self::check_pre_auth_scope(contract)?;
        match &self.backend {
            AuthDbBackend::Executors { worker, .. } => {
                worker
                    .read_tx_read_only_iterated(contract.sql, params)
                    .await
            }
            AuthDbBackend::Pools { worker, .. } => {
                worker
                    .run_pre_auth_read_iterated(contract.sql, params)
                    .await
            }
        }
    }

    /// Run an actor-scoped read-only `SELECT` [`SqlContract`] with
    /// `SET LOCAL app.current_user_id = actor` on `setjoin_app` (for
    /// `UserScoped`) or `setjoin_worker` (for `WorkerBypass`).
    pub async fn read_user_scoped_contract(
        &self,
        actor: ActorId,
        contract: &'static SqlContract,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        validate_params(contract, params)?;
        Self::check_user_scope(contract)?;
        match &self.backend {
            AuthDbBackend::Executors { app, worker } => {
                let pool = Self::select_user_executor(app, worker, contract)?;
                pool.read_user_scoped(actor, contract.sql, params).await
            }
            AuthDbBackend::Pools { app, worker, .. } => match contract.scope {
                SqlScope::UserScoped => {
                    let preamble = Preamble {
                        mailbox: String::new(),
                        actor: actor.decimal(),
                        operation_id: None,
                        audit_keys: app.audit_keys_arc().clone(),
                        lock_key: None,
                    };
                    execute_read_pipeline(app.setjoin_pool(), &preamble, contract.sql, params, None)
                        .await
                }
                SqlScope::WorkerBypass => {
                    worker
                        .run_worker_user_scoped_read_pipelined(actor, contract.sql, params)
                        .await
                }
                _ => unreachable!("checked by check_user_scope"),
            },
        }
    }

    /// Run an actor-scoped `SELECT` [`SqlContract`] with Go-compatible
    /// deferred-iteration semantics and `SET LOCAL app.current_user_id = actor`.
    pub async fn read_user_scoped_iterated_contract(
        &self,
        actor: ActorId,
        contract: &'static SqlContract,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        validate_params(contract, params)?;
        Self::check_user_scope(contract)?;
        match &self.backend {
            AuthDbBackend::Executors { app, worker } => {
                let pool = Self::select_user_executor(app, worker, contract)?;
                pool.read_user_scoped_iterated(actor, contract.sql, params)
                    .await
            }
            AuthDbBackend::Pools { app, worker, .. } => match contract.scope {
                SqlScope::UserScoped => {
                    let preamble = Preamble {
                        mailbox: String::new(),
                        actor: actor.decimal(),
                        operation_id: None,
                        audit_keys: app.audit_keys_arc().clone(),
                        lock_key: None,
                    };
                    run_pool_read_iterated(app.setjoin_pool(), &preamble, contract.sql, params)
                        .await
                }
                SqlScope::WorkerBypass => {
                    worker
                        .run_worker_user_scoped_read_iterated(actor, contract.sql, params)
                        .await
                }
                _ => unreachable!("checked by check_user_scope"),
            },
        }
    }

    /// Run an autocommit worker/pre-auth [`SqlContract`] returning rows.
    pub async fn protocol_query_contract(
        &self,
        contract: &'static SqlContract,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        validate_params(contract, params)?;
        if contract.scope != SqlScope::WorkerBypass {
            return Err(StatementFailure::refused_owned(format!(
                "contract '{}' scope {} requires WorkerBypass for protocol_query",
                contract.id,
                contract.scope.as_str(),
            )));
        }
        match &self.backend {
            AuthDbBackend::Executors { worker, .. } => {
                worker.protocol_query(contract.sql, params).await
            }
            AuthDbBackend::Pools { worker, .. } => {
                worker.protocol_query(contract.sql, params).await
            }
        }
    }

    /// Run an autocommit worker/pre-auth [`SqlContract`] discarding rows.
    pub async fn protocol_statement_contract(
        &self,
        contract: &'static SqlContract,
        params: &[Param<'_>],
    ) -> Result<(), StatementFailure> {
        validate_params(contract, params)?;
        if contract.scope != SqlScope::WorkerBypass {
            return Err(StatementFailure::refused_owned(format!(
                "contract '{}' scope {} requires WorkerBypass for protocol_statement",
                contract.id,
                contract.scope.as_str(),
            )));
        }
        match &self.backend {
            AuthDbBackend::Executors { worker, .. } => {
                worker.protocol_statement(contract.sql, params).await
            }
            AuthDbBackend::Pools { worker, .. } => worker
                .protocol_query(contract.sql, params)
                .await
                .map(|_| ()),
        }
    }

    /// Run a scoped user command [`SqlContract`] (`UserScoped` -> `setjoin_app`;
    /// `WorkerBypass` -> `setjoin_worker`).
    pub async fn run_user_command_contract<T, D>(
        &self,
        user: ActorId,
        operation: OperationId,
        contract: &'static SqlContract,
        params: &[Param<'_>],
        decode: D,
    ) -> CommandOutcome<T, StatementFailure>
    where
        D: FnOnce(&[Row]) -> Result<T, StatementFailure>,
    {
        self.run_user_command_contract_with_tail(user, operation, contract, params, decode, |_| {
            std::future::ready(())
        })
        .await
    }

    /// Run a scoped user command [`SqlContract`] with a pre-COMMIT tail hook.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_user_command_contract_with_tail<T, D, F, Fut>(
        &self,
        user: ActorId,
        operation: OperationId,
        contract: &'static SqlContract,
        params: &[Param<'_>],
        decode: D,
        tail: F,
    ) -> CommandOutcome<T, StatementFailure>
    where
        D: FnOnce(&[Row]) -> Result<T, StatementFailure>,
        F: FnOnce(&T) -> Fut,
        Fut: Future<Output = ()>,
    {
        if let Err(e) = validate_params(contract, params) {
            return CommandOutcome::RolledBack(Rejection::Statement(e));
        }
        if let Err(e) = Self::check_user_scope(contract) {
            return CommandOutcome::RolledBack(Rejection::Statement(e));
        }
        match &self.backend {
            AuthDbBackend::Executors { app, worker } => {
                let pool = match Self::select_user_executor(app, worker, contract) {
                    Ok(p) => p,
                    Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
                };
                pool.run_user_command_with_tail(user, operation, contract.sql, params, decode, tail)
                    .await
            }
            AuthDbBackend::Pools {
                app,
                worker,
                user_receipt,
            } => {
                let (pool, keys) = match contract.scope {
                    SqlScope::UserScoped => (app.setjoin_pool(), app.audit_keys_arc()),
                    SqlScope::WorkerBypass => (&worker.pool, &worker.audit_keys),
                    _ => unreachable!("checked by check_user_scope"),
                };
                run_pool_user_command_inner(
                    pool,
                    keys,
                    *user_receipt,
                    user,
                    operation,
                    contract.sql,
                    params,
                    |_| std::future::ready(Ok(None)),
                    decode,
                    tail,
                    None,
                )
                .await
            }
        }
    }

    /// Run a locked read-then-prove-then-write command using cataloged
    /// [`SqlContract`]s for both the lock read and the proven follow-up write.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_user_proof_command_contract<T, P, D>(
        &self,
        user: ActorId,
        operation: OperationId,
        proof_contract: &'static SqlContract,
        params: &[Param<'_>],
        prove: P,
        decode: D,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(&[Row]) -> Result<ProvenContract, StatementFailure>,
        D: FnOnce(&[Row]) -> Result<T, StatementFailure>,
    {
        if let Err(e) = validate_params(proof_contract, params) {
            return CommandOutcome::RolledBack(Rejection::Statement(e));
        }
        if let Err(e) = Self::check_user_scope(proof_contract) {
            return CommandOutcome::RolledBack(Rejection::Statement(e));
        }
        let parent_scope = proof_contract.scope;
        match &self.backend {
            AuthDbBackend::Executors { app, worker } => {
                let pool = match Self::select_user_executor(app, worker, proof_contract) {
                    Ok(p) => p,
                    Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
                };
                pool.run_user_proof_command(
                    user,
                    operation,
                    proof_contract.sql,
                    params,
                    |rows| prove(rows)?.into_statement(parent_scope),
                    decode,
                )
                .await
            }
            AuthDbBackend::Pools {
                app,
                worker,
                user_receipt,
            } => {
                let (pool, keys) = match parent_scope {
                    SqlScope::UserScoped => (app.setjoin_pool(), app.audit_keys_arc()),
                    SqlScope::WorkerBypass => (&worker.pool, &worker.audit_keys),
                    _ => unreachable!("checked by check_user_scope"),
                };
                run_pool_user_command_inner(
                    pool,
                    keys,
                    *user_receipt,
                    user,
                    operation,
                    proof_contract.sql,
                    params,
                    |rows| {
                        std::future::ready(
                            prove(rows).and_then(|p| p.into_statement(parent_scope).map(Some)),
                        )
                    },
                    decode,
                    |_| std::future::ready(()),
                    None,
                )
                .await
            }
        }
    }

    /// Run a locked async proof command with a pre-COMMIT tail hook using
    /// cataloged [`SqlContract`]s.
    #[allow(clippy::too_many_arguments)]
    pub async fn run_user_async_proof_command_contract_with_tail<T, P, PF, D, F, Fut>(
        &self,
        user: ActorId,
        operation: OperationId,
        proof_contract: &'static SqlContract,
        params: &[Param<'_>],
        prove: P,
        decode: D,
        tail: F,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(&[Row]) -> PF,
        PF: Future<Output = Result<ProvenContract, StatementFailure>>,
        D: FnOnce(&[Row]) -> Result<T, StatementFailure>,
        F: FnOnce(&T) -> Fut,
        Fut: Future<Output = ()>,
    {
        if let Err(e) = validate_params(proof_contract, params) {
            return CommandOutcome::RolledBack(Rejection::Statement(e));
        }
        if let Err(e) = Self::check_user_scope(proof_contract) {
            return CommandOutcome::RolledBack(Rejection::Statement(e));
        }
        let parent_scope = proof_contract.scope;
        match &self.backend {
            AuthDbBackend::Executors { app, worker } => {
                let pool = match Self::select_user_executor(app, worker, proof_contract) {
                    Ok(p) => p,
                    Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
                };
                pool.run_user_async_proof_command_with_tail(
                    user,
                    operation,
                    proof_contract.sql,
                    params,
                    |rows| {
                        let fut = prove(rows);
                        async move { fut.await?.into_statement(parent_scope) }
                    },
                    decode,
                    tail,
                )
                .await
            }
            AuthDbBackend::Pools {
                app,
                worker,
                user_receipt,
            } => {
                let (pool, keys) = match parent_scope {
                    SqlScope::UserScoped => (app.setjoin_pool(), app.audit_keys_arc()),
                    SqlScope::WorkerBypass => (&worker.pool, &worker.audit_keys),
                    _ => unreachable!("checked by check_user_scope"),
                };
                run_pool_user_command_inner(
                    pool,
                    keys,
                    *user_receipt,
                    user,
                    operation,
                    proof_contract.sql,
                    params,
                    |rows| {
                        let fut = prove(rows);
                        async move { fut.await?.into_statement(parent_scope).map(Some) }
                    },
                    decode,
                    tail,
                    None,
                )
                .await
            }
        }
    }

    /// Like [`Self::run_user_async_proof_command_contract_with_tail`], with a
    /// dedicated bound for the CPU-heavy `prove` callback while SQL statements
    /// remain under `Timeouts::statement` (#383).
    #[allow(clippy::too_many_arguments)]
    pub async fn run_user_async_proof_command_contract_with_proof_timeout_and_tail<
        T,
        P,
        PF,
        D,
        F,
        Fut,
    >(
        &self,
        user: ActorId,
        operation: OperationId,
        proof_contract: &'static SqlContract,
        params: &[Param<'_>],
        proof_timeout: std::time::Duration,
        prove: P,
        decode: D,
        tail: F,
    ) -> CommandOutcome<T, StatementFailure>
    where
        P: FnOnce(&[Row]) -> PF,
        PF: Future<Output = Result<ProvenContract, StatementFailure>>,
        D: FnOnce(&[Row]) -> Result<T, StatementFailure>,
        F: FnOnce(&T) -> Fut,
        Fut: Future<Output = ()>,
    {
        if let Err(e) = validate_params(proof_contract, params) {
            return CommandOutcome::RolledBack(Rejection::Statement(e));
        }
        if let Err(e) = Self::check_user_scope(proof_contract) {
            return CommandOutcome::RolledBack(Rejection::Statement(e));
        }
        let parent_scope = proof_contract.scope;
        match &self.backend {
            AuthDbBackend::Executors { app, worker } => {
                let pool = match Self::select_user_executor(app, worker, proof_contract) {
                    Ok(p) => p,
                    Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
                };
                pool.run_user_async_proof_command_with_proof_timeout_and_tail(
                    user,
                    operation,
                    proof_contract.sql,
                    params,
                    proof_timeout,
                    |rows| {
                        let fut = prove(rows);
                        async move { fut.await?.into_statement(parent_scope) }
                    },
                    decode,
                    tail,
                )
                .await
            }
            AuthDbBackend::Pools {
                app,
                worker,
                user_receipt,
            } => {
                let (pool, keys) = match parent_scope {
                    SqlScope::UserScoped => (app.setjoin_pool(), app.audit_keys_arc()),
                    SqlScope::WorkerBypass => (&worker.pool, &worker.audit_keys),
                    _ => unreachable!("checked by check_user_scope"),
                };
                run_pool_user_command_inner(
                    pool,
                    keys,
                    *user_receipt,
                    user,
                    operation,
                    proof_contract.sql,
                    params,
                    |rows| {
                        let fut = prove(rows);
                        async move { fut.await?.into_statement(parent_scope).map(Some) }
                    },
                    decode,
                    tail,
                    Some(proof_timeout),
                )
                .await
            }
        }
    }

    /// Run an acknowledged anonymous protocol command (`WorkerBypass`).
    pub async fn run_protocol_command_contract<T, D>(
        &self,
        scope: &str,
        operation: OperationId,
        command: ReceiptCommand,
        contract: &'static SqlContract,
        params: &[Param<'_>],
        decode: D,
    ) -> CommandOutcome<T, StatementFailure>
    where
        D: FnOnce(&[Row]) -> Result<T, StatementFailure>,
    {
        if let Err(e) = validate_params(contract, params) {
            return CommandOutcome::RolledBack(Rejection::Statement(e));
        }
        if contract.scope != SqlScope::WorkerBypass {
            return CommandOutcome::RolledBack(Rejection::Statement(
                StatementFailure::refused_owned(format!(
                    "contract '{}' scope {} requires WorkerBypass for protocol commands",
                    contract.id,
                    contract.scope.as_str(),
                )),
            ));
        }
        match &self.backend {
            AuthDbBackend::Executors { worker, .. } => {
                worker
                    .run_protocol_command(scope, operation, command, contract.sql, params, decode)
                    .await
            }
            AuthDbBackend::Pools { worker, .. } => {
                worker
                    .run_protocol_command(scope, operation, command, contract.sql, params, decode)
                    .await
            }
        }
    }

    /// Run an acknowledged receipt-free anonymous protocol transaction (`WorkerBypass`, #473).
    pub async fn run_protocol_tx_contract<T, D>(
        &self,
        contract: &'static SqlContract,
        params: &[Param<'_>],
        decode: D,
    ) -> Result<T, StatementFailure>
    where
        D: FnOnce(&[Row]) -> Result<T, StatementFailure>,
    {
        validate_params(contract, params)?;
        if contract.scope != SqlScope::WorkerBypass {
            return Err(StatementFailure::refused_owned(format!(
                "contract '{}' scope {} requires WorkerBypass for protocol transactions",
                contract.id,
                contract.scope.as_str(),
            )));
        }
        match &self.backend {
            AuthDbBackend::Executors { worker, .. } => {
                worker.run_protocol_tx(contract.sql, params, decode).await
            }
            AuthDbBackend::Pools { worker, .. } => {
                worker.run_protocol_tx(contract.sql, params, decode).await
            }
        }
    }

    /// Run a locked `BEGIN READ WRITE` read-then-prove-then-write protocol
    /// transaction (`SqlScope::WorkerBypass`) on the worker pool (#675).
    pub async fn run_protocol_proof_tx_contract<T, P, D>(
        &self,
        initial_contract: &'static SqlContract,
        initial_params: &[Param<'_>],
        prove: P,
        decode: D,
    ) -> Result<T, StatementFailure>
    where
        P: FnOnce(&[Row]) -> Result<ProvenContract, StatementFailure>,
        D: FnOnce(&[Row]) -> Result<T, StatementFailure>,
    {
        validate_params(initial_contract, initial_params)?;
        if initial_contract.scope != SqlScope::WorkerBypass {
            return Err(StatementFailure::refused_owned(format!(
                "contract '{}' scope {} requires WorkerBypass for protocol transactions",
                initial_contract.id,
                initial_contract.scope.as_str(),
            )));
        }
        match &self.backend {
            AuthDbBackend::Executors { .. } => Err(StatementFailure::refused(
                "run_protocol_proof_tx_contract requires AuthDb::from_pools",
            )),
            AuthDbBackend::Pools { worker, .. } => {
                worker
                    .run_protocol_proof_tx(
                        initial_contract.sql,
                        initial_params,
                        |rows| prove(rows)?.into_statement(SqlScope::WorkerBypass),
                        decode,
                    )
                    .await
            }
        }
    }

    /// Look up an anonymous protocol operation receipt on the worker pool.
    pub async fn lookup_protocol_operation(
        &self,
        scope: &str,
        operation: OperationId,
        command: ReceiptCommand,
    ) -> Result<bool, StatementFailure> {
        match &self.backend {
            AuthDbBackend::Executors { worker, .. } => {
                worker
                    .lookup_protocol_operation(scope, operation, command)
                    .await
            }
            AuthDbBackend::Pools { worker, .. } => {
                worker
                    .lookup_protocol_operation(scope, operation, command)
                    .await
            }
        }
    }
}

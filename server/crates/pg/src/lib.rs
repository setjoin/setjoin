//! Scoped PostgreSQL executor (RP07, ticket #213; Wave 1.2, ticket #540):
//! compile-time typed capability handles, `RecyclingMethod::Fast` (0-RTT
//! checkout), 1-RTT `tokio::join!(biased; ...)` pipelining, PgBouncer-safe
//! `CancelRequest` drop, and opt-in CVE-2026-14666-guarded prepared LRU.
//!
//! # PgBouncer transaction pool (`DB_DSN`)
//!
//! By default (`PreparedStatementMode::Unnamed`), no named prepared statement
//! is ever created:
//! - command statements use `tokio_postgres::Client::query_typed` /
//!   `query_typed_raw`: Parse/Bind/Describe/Execute/Sync on the *unnamed*
//!   statement with explicitly typed parameters, nothing left on the server
//!   connection afterwards;
//! - `BEGIN`, `COMMIT` and `ROLLBACK` use the simple-query protocol
//!   (`batch_execute`);
//! - deadpool's unbounded statement cache (`prepare_cached`) is never used.
//!
//! Keep result columns to built-in types (cast custom enums/domains to
//! `text`): the driver resolves an unknown result type OID with its own named
//! type-info statement (`TYPEINFO_QUERY` `s0`).
//!
//! # Capability Handles & Type-State
//!
//! New code uses [`AppPool`] and typed capability handles:
//! - [`MailboxTx<ReadOnly>`] / [`MailboxTx<ReadWrite>`]
//! - [`UserTx<ReadOnly>`] / [`UserTx<ReadWrite>`]
//! - [`AdminReadTx<Standard>`]
//! - [`AdminSensitiveRead`] (audit-before-read single-call API: Tx 1 commits
//!   `audit_write(..., 'core')`, Tx 2 runs under real `BEGIN READ ONLY`)
//! - [`AdminWriteTx<Unaudited>`] → [`AdminWriteTx<Audited>`] (and 1-RTT
//!   [`AppPool::run_admin_write_pipelined`])
//! - `WorkerTx` (constructible only from feature-gated `WorkerPool`)
//!
//! Principal minting (`mint`) and `WorkerPool` (`worker-pool`) are Cargo
//! feature-gated and statically isolated from `crates/domains/*` by
//! `scripts/guards/check-rust-family-isolation.py`.
//!
//! # Outcomes
//!
//! [`CommandOutcome`] is the lifecycle's terminal observation: `Committed`,
//! `RolledBack` (known not committed) or `Unknown { operation }`, which is
//! never success and maps to `recover(Unknown) = LookupUnderCurrentAuthority`.
//! A connection whose outcome is unknown is quarantined with a PgBouncer-safe
//! bounded `CancelRequest`, never pooled again.
#![forbid(unsafe_code)]

pub mod auth;
pub mod auth_db;
pub mod boot;
mod capability;
pub mod cert_monitor;
pub mod command;
pub mod listen_hub;
#[cfg(feature = "operator")]
pub mod operator;
pub mod outcome;
pub mod pipeline;
pub mod pool;
pub mod rls_preflight;
pub mod statement;
pub mod workers;

pub use auth::MailboxAuthContext;
pub use auth_db::{AuthDb, ProvenContract};
#[cfg(feature = "mint")]
pub use capability::mint;
pub use capability::{
    AdminReadTx, AdminReducerOutcome, AdminRollbackOnlyTx, AdminSensitiveRead, AdminWriteTx,
    AppPool, AuditEvent, AuditEventError, Audited, MailboxTx, ReadOnly, ReadWrite, Standard,
    Unaudited, UserTx, VerifiedAdmin, VerifiedMailbox, VerifiedUser, DEFAULT_EFFECT_CONCURRENCY,
    EFFECT_BODY_TIMEOUT, EFFECT_IDLE_IN_TX_TIMEOUT_MS,
};
#[cfg(any(feature = "mint", feature = "worker-pool"))]
pub use capability::{AdminWorkerPool, PreAuthReadTx};
#[cfg(feature = "worker-pool")]
pub use capability::{WorkerPool, WorkerRowStream, WorkerSessionLock, WorkerSkipGuc, WorkerTx};
#[cfg(feature = "worker-pool")]
pub use command::MailEffect;
pub use command::{operation_hex, OperationLookup, WEBHOOK_DISPATCH};
pub use listen_hub::{
    ListenEvent, ListenHub, ListenHubError, ListenNotification, ListenSubscription,
    DEFAULT_SUBSCRIBER_CAPACITY,
};
pub use outcome::{
    commit_failure_observation, CommandOutcome, FailureCode, Rejection, StatementFailure,
};
pub use pool::{
    pg_version_allows_prepared_rls, ConfigError, PgBouncerAttestation, PlanCacheHint,
    PreparedStatementMode, Timeouts, CANCEL_SEMAPHORE_PERMITS, DEADLINE_ENV,
    DEFAULT_PREPARED_CACHE_CAP, MIN_PGBOUNCER_MAX_PREPARED, PGBOUNCER_PREPARED_HEADROOM,
};
pub use setjoin_db::lifecycle::accepted_contract;
pub use setjoin_sql_catalog::{ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope};
pub use statement::{Param, ProvenStatement};
pub use tokio_postgres::{
    types::{ToSql, Type},
    Row,
};

pub mod erp_v030_company_tx;
pub mod erp_v031_accounting;
pub mod erp_v032_trade;
pub mod erp_v033_ops_cn;
pub mod erp_v034_phase2;

#[cfg(test)]
mod tests;

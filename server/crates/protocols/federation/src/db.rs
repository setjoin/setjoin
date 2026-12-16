//! The database seam. Federation tables are FORCE-RLS deny-all to the request
//! role. Use only the worker credential (`DB_WORKER_DSN`). Statements are the
//! reducers' own, bound over the unnamed protocol.

use bytes::BytesMut;
use setjoin_contracts::command::CommitObservation;
use setjoin_pg::{commit_failure_observation, Param, Row, StatementFailure, WorkerTx};
use std::{future::Future, pin::Pin};
use tokio_postgres::types::{to_sql_checked, FromSql, IsNull, ToSql, Type};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

// Lock the sent row before calling the reducer. Rechecking the operation
// after a concurrent update prevents a reused sequence settling new bytes.
const ACK: &str = "WITH sent AS MATERIALIZED (
    SELECT 1 FROM public.federation_outbox o
     WHERE peer_domain=$1 AND peer_seq=$2 AND public.federation_outbox_operation(o)=$3::text::uuid
     FOR UPDATE
) SELECT public.federation_ack($1,$2) FROM sent";

/// Query access for the protocol components; tests may substitute stubs.
pub trait FedDb: Send + Sync {
    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [Param<'a>],
    ) -> BoxFut<'a, Result<Vec<Row>, String>>;

    /// A higher ACK advances the send window, but only an individual ACK
    /// settles a frame. Use the pinned identity even after redaction. Older
    /// frames sent before V335 have only the retained row as evidence.
    fn unsettled_operation<'a>(
        &'a self,
        peer: &'a str,
        seq: i64,
    ) -> BoxFut<'a, Result<Option<String>, String>> {
        Box::pin(async move {
            let rows = self
                .query(
                    "SELECT COALESCE(o.sent_operation, public.federation_outbox_operation(o))::text
                   FROM public.federation_outbox o
                  WHERE peer_domain=$1 AND peer_seq=$2 AND acked_at IS NULL",
                    &[(&peer, Type::TEXT), (&seq, Type::INT8)],
                )
                .await?;
            match rows.as_slice() {
                [] => Ok(None),
                [row] => row.try_get(0).map(Some).map_err(|e| e.to_string()),
                _ => Err("federation: ambiguous outbox frame".into()),
            }
        })
    }

    /// Only a worker adapter can settle an authenticated peer's sent frame.
    fn acknowledge<'a>(
        &'a self,
        _peer: &'a str,
        _seq: i64,
        _operation: &'a str,
    ) -> BoxFut<'a, Result<(), String>> {
        Box::pin(async { Err("federation: outbox acknowledgement unavailable".into()) })
    }
}

fn format_pg_error(err: StatementFailure) -> String {
    match err.sqlstate.as_deref() {
        Some(code) => format!("ERROR: {} (SQLSTATE {code})", err.message),
        None => err.message,
    }
}

/// Pooled worker-credential database seam backed by [`setjoin_pg::WorkerPool`].
pub struct WorkerPool {
    pool: setjoin_pg::WorkerPool,
}

impl WorkerPool {
    pub fn new(pool: setjoin_pg::WorkerPool) -> Self {
        Self { pool }
    }
}

async fn acknowledge_sent(tx: &mut WorkerTx, params: &[Param<'_>]) -> Result<(), String> {
    let rows = tx.query(ACK, params).await.map_err(format_pg_error)?;
    if rows.len() != 1 {
        return Err("federation: missing or changed outbox frame".into());
    }
    Ok(())
}

/// Wait for the previous transaction before reading its marker in a new
/// statement. A peer already acknowledged this frame. Only local persistence
/// can repeat, and only when the exact frame is still unacknowledged.
async fn resolve_ack(tx: &mut WorkerTx, params: &[Param<'_>]) -> Result<(), String> {
    let locked = tx
        .query(
            "SELECT acked_at IS NOT NULL FROM public.federation_outbox o
          WHERE peer_domain=$1 AND peer_seq=$2
            AND public.federation_outbox_operation(o)=$3::text::uuid FOR UPDATE",
            params,
        )
        .await
        .map_err(format_pg_error)?;
    let [frame] = locked.as_slice() else {
        return Err("federation: missing or changed outbox frame".into());
    };
    let acked: bool = frame.try_get(0).map_err(|e| e.to_string())?;
    let rows = tx.query(
        "SELECT last_acked_seq >= $2,
                EXISTS (SELECT 1 FROM public.rust_operation_receipts
                         WHERE operation_id=$3::text::uuid AND family='federation' AND command='outbox')
           FROM public.federation_peers WHERE peer_domain=$1",
        params,
    ).await.map_err(format_pg_error)?;
    let [evidence] = rows.as_slice() else {
        return Err("federation: missing peer after acknowledgement".into());
    };
    let advanced: bool = evidence.try_get(0).map_err(|e| e.to_string())?;
    let receipt: bool = evidence.try_get(1).map_err(|e| e.to_string())?;
    match (acked, receipt, advanced) {
        (true, true, true) => Ok(()),
        (false, false, _) => acknowledge_sent(tx, params).await,
        _ => Err("federation: inconclusive acknowledgement".into()),
    }
}

impl FedDb for WorkerPool {
    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [Param<'a>],
    ) -> BoxFut<'a, Result<Vec<Row>, String>> {
        Box::pin(async move {
            let mut tx = self
                .pool
                .begin_read_write_bounded(std::time::Duration::from_secs(30))
                .await
                .map_err(format_pg_error)?;
            let rows = match tx.query(sql, params).await {
                Ok(rows) => rows,
                Err(e) => {
                    let _ = tx.rollback().await;
                    return Err(format_pg_error(e));
                }
            };
            tx.commit().await.map_err(format_pg_error)?;
            Ok(rows)
        })
    }

    fn acknowledge<'a>(
        &'a self,
        peer: &'a str,
        seq: i64,
        operation: &'a str,
    ) -> BoxFut<'a, Result<(), String>> {
        Box::pin(async move {
            let params: [Param<'_>; 3] = [
                (&peer, Type::TEXT),
                (&seq, Type::INT8),
                (&operation, Type::TEXT),
            ];
            let mut tx = self
                .pool
                .begin_read_write_bounded(std::time::Duration::from_secs(30))
                .await
                .map_err(format_pg_error)?;
            if let Err(error) = acknowledge_sent(&mut tx, &params).await {
                let _ = tx.rollback().await;
                return Err(error);
            }
            match tx.commit().await {
                Ok(()) => return Ok(()),
                Err(e)
                    if commit_failure_observation(e.sqlstate.as_deref())
                        == CommitObservation::RolledBack =>
                {
                    return Err(format_pg_error(e))
                }
                Err(_) => {}
            }

            let mut fresh = self
                .pool
                .begin_read_committed_write_bounded(std::time::Duration::from_secs(5))
                .await
                .map_err(format_pg_error)?;
            if let Err(error) = resolve_ack(&mut fresh, &params).await {
                let _ = fresh.rollback().await;
                return Err(error);
            }
            fresh.commit().await.map_err(format_pg_error)
        })
    }
}

/// The SQLSTATE the shared error formatter appends: `... (SQLSTATE BZ202)`.
pub fn sqlstate(err: &str) -> Option<&str> {
    let i = err.rfind("(SQLSTATE ")?;
    let rest = &err[i + 10..];
    rest.strip_suffix(')')
}

/// Check the complete reducer SQLSTATE.
pub fn is_code(err: &str, code: &str) -> bool {
    sqlstate(err) == Some(code)
}

/// A `jsonb` parameter carrying the caller's bytes verbatim (jsonb binary
/// format, version byte then the text).
#[derive(Debug)]
pub struct RawJsonb<'a>(pub &'a [u8]);

impl ToSql for RawJsonb<'_> {
    fn to_sql(
        &self,
        _ty: &Type,
        out: &mut BytesMut,
    ) -> Result<IsNull, Box<dyn std::error::Error + Sync + Send>> {
        out.extend_from_slice(&[1]);
        out.extend_from_slice(self.0);
        Ok(IsNull::No)
    }
    fn accepts(ty: &Type) -> bool {
        *ty == Type::JSONB
    }
    to_sql_checked!();
}

/// A `jsonb` result column as its stored text bytes.
pub struct JsonbText(pub Vec<u8>);

impl<'a> FromSql<'a> for JsonbText {
    fn from_sql(
        _ty: &Type,
        raw: &'a [u8],
    ) -> Result<Self, Box<dyn std::error::Error + Sync + Send>> {
        match raw.split_first() {
            Some((1, rest)) => Ok(JsonbText(rest.to_vec())),
            _ => Err("unsupported jsonb version".into()),
        }
    }
    fn accepts(ty: &Type) -> bool {
        *ty == Type::JSONB
    }
}

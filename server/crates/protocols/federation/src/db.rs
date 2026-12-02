//! The database seam. Federation tables are FORCE-RLS deny-all to the request
//! role, so every call here runs on the worker credential (`DB_WORKER_DSN`,
//! falling back to `DB_DSN` like Go's `workerPool`). Statements are the
//! reducers' own, bound over the unnamed protocol.

use bytes::BytesMut;
use setjoin_pg::{Param, Row, StatementFailure};
use std::{future::Future, pin::Pin};
use tokio_postgres::types::{to_sql_checked, FromSql, IsNull, ToSql, Type};

pub type BoxFut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Query access for the protocol components; tests may substitute stubs.
pub trait FedDb: Send + Sync {
    fn query<'a>(
        &'a self,
        sql: &'a str,
        params: &'a [Param<'a>],
    ) -> BoxFut<'a, Result<Vec<Row>, String>>;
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
}

/// The SQLSTATE the shared error formatter appends: `... (SQLSTATE BZ202)`.
pub fn sqlstate(err: &str) -> Option<&str> {
    let i = err.rfind("(SQLSTATE ")?;
    let rest = &err[i + 10..];
    rest.strip_suffix(')')
}

/// Go's `reducererr.IsCode`.
pub fn is_code(err: &str, code: &str) -> bool {
    sqlstate(err) == Some(code)
}

/// A `jsonb` parameter carrying the caller's bytes verbatim (jsonb binary
/// format: version byte then the text), exactly what pgx sends for a
/// `[]byte` argument.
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

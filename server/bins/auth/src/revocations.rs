//! A snapshot can deny immediately. Admission also requires a fresh scoped read.
use serde_json::{Map, Value};
use setjoin_contracts::ids::ActorId;
use setjoin_pg::{
    AuthDb, ColumnSpec, RlsCheck, SqlAuditPosture, SqlContract, SqlScope, Type, WorkerPool,
};
use setjoin_threat::AuthDenylist;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

// Keep the inclusive account cutoff and nonempty identifiers in sync with PolicyGate.
const REVOKED: SqlContract = SqlContract {
    id: "auth.session_revoked",
    domain: "auth",
    sql: "SELECT EXISTS(SELECT 1 FROM session_revocations \
          WHERE user_id = $1 AND expires_at > now() \
            AND ((scope = 'all' AND not_before >= to_timestamp($2::float8)) \
              OR (scope = 'jti' AND $3 <> '' AND jti = $3) \
              OR (scope = 'family' AND $4 <> '' AND family_id = $4)))",
    params: &[Type::INT8, Type::FLOAT8, Type::TEXT, Type::TEXT],
    columns: &[ColumnSpec::unnamed(Type::BOOL)],
    scope: SqlScope::UserScoped,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

#[derive(Default)]
pub struct Revocations {
    rows: Arc<AuthDenylist>,
    /// Set by the first successful list load. Until then every token is treated
    /// as revoked (owner-approved security fix 2026-11-05, #491): an empty,
    /// never-loaded list must not admit revoked access tokens.
    loaded: Arc<AtomicBool>,
    task: Option<tokio::task::JoinHandle<()>>,
}
impl Revocations {
    pub async fn load(worker_dsn: Option<&str>) -> Self {
        let Ok(pool) = WorkerPool::from_dsn(worker_dsn.unwrap_or_default(), 2) else {
            return Self::default();
        };
        let rows = Arc::new(AuthDenylist::default());
        let loaded = Arc::new(AtomicBool::new(rows.refresh(&pool).await.is_ok()));
        let state = rows.clone();
        let ready = loaded.clone();
        let task = tokio::spawn(async move {
            let period = std::time::Duration::from_secs(30);
            let mut ticks = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                ticks.tick().await;
                match state.refresh(&pool).await {
                    Ok(()) => ready.store(true, Ordering::Release),
                    Err(error) => {
                        eprintln!("auth denylist: refresh failed; prior snapshot retained: {error}")
                    }
                }
            }
        });
        Self {
            rows,
            loaded,
            task: Some(task),
        }
    }
    pub async fn allows(&self, db: &AuthDb, claims: &Map<String, Value>) -> bool {
        if !self.loaded.load(Ordering::Acquire) {
            return false;
        }
        let Some(uid) = claims.get("uid").and_then(Value::as_i64) else {
            return false;
        };
        let Ok(actor) = ActorId::new(uid) else {
            return false;
        };
        let text = |key: &str| claims.get(key).and_then(Value::as_str).unwrap_or("");
        let jti = text("jti");
        let family = text("fam");
        let Some(issued_at) = claims.get("iat").and_then(Value::as_i64) else {
            return false;
        };
        if self
            .rows
            .contains(uid, i128::from(issued_at) * 1_000_000_000, jti, family)
        {
            return false;
        }
        let iat = issued_at as f64;
        durable_allows(setjoin_authz::precheck_timeout(), async {
            let rows = db
                .read_user_scoped_contract(
                    actor,
                    &REVOKED,
                    &[
                        (&uid, Type::INT8),
                        (&iat, Type::FLOAT8),
                        (&jti, Type::TEXT),
                        (&family, Type::TEXT),
                    ],
                )
                .await
                .ok()?;
            let [row] = rows.as_slice() else {
                return None;
            };
            row.try_get::<_, bool>(0).ok()
        })
        .await
    }
}

async fn durable_allows(
    bound: std::time::Duration,
    lookup: impl std::future::Future<Output = Option<bool>>,
) -> bool {
    matches!(tokio::time::timeout(bound, lookup).await, Ok(Some(false)))
}

impl Drop for Revocations {
    fn drop(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::{pending, ready};
    use std::time::Duration;

    #[tokio::test]
    async fn stale_snapshot_and_unavailable_store_deny_access() -> Result<(), crate::Error> {
        use crate::unit_tests::{sample_claims, test_keys, test_server};
        use hyper::Method;

        // The test server has a lazy pool with no database listener.
        let mut config = crate::Config::for_secret(String::new());
        config.oidc_enabled = true;
        let mut server = test_server(config);
        server.keys = Some(Arc::new(test_keys(server.config.secret.as_bytes())));
        server.revocations.loaded.store(true, Ordering::Release);
        let token = server.sign(&sample_claims())?;
        assert!(setjoin_identity::session::Session::verify(
            &token,
            server.keys.as_deref(),
            None,
            &server.config.issuer,
        )
        .is_some());
        for (method, path) in [
            (Method::GET, "/auth/session/token"),
            (Method::GET, "/auth/me"),
            (Method::PUT, "/auth/password"),
            (Method::POST, "/terms/accept"),
            (Method::POST, "/auth/admin/users/8/impersonate"),
            (Method::POST, "/auth/oidc/op/complete"),
            (Method::POST, "/device/register"),
        ] {
            let req = hyper::Request::builder()
                .method(method)
                .uri(path)
                .header("authorization", format!("Bearer {token}"))
                .body(crate::body(""))?;
            assert_eq!(server.handle(req).await.status(), 401, "{path}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn snapshot_miss_requires_an_explicit_durable_negative() {
        let bound = Duration::from_secs(1);
        assert!(durable_allows(bound, ready(Some(false))).await);
        assert!(!durable_allows(bound, ready(Some(true))).await);
        assert!(!durable_allows(bound, ready(None)).await);
        assert!(!durable_allows(Duration::ZERO, pending()).await);
    }
}

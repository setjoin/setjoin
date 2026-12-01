//! Go's `parseAccountID` (handler.go:618) and the dispatch app gate (handler.go:1540).
use super::{Cx, Scope};
use crate::http::family::MethodError;

/// Resolve `accountId` exactly like Go: the caller's primary mailbox, or a
/// mailbox the caller holds a delegate grant on that this method's gate
/// admits, then the lifecycle gate. Every other case is `accountNotFound`
/// without an existence oracle.
pub async fn resolve(cx: &Cx<'_>, raw: &str) -> Result<Scope, MethodError> {
    let tx_factory = cx.tx_factory().map_err(|_| MethodError::server_fail())?;
    let resolved = crate::http::account::resolve_account(tx_factory, cx.user, raw, cx.method.gate)
        .await
        .map_err(|e| MethodError::new(e.kind, e.detail))?;
    Ok(Scope {
        mailbox: resolved.mailbox,
        scope: resolved.scope,
        delegated: resolved.delegated,
        principal: Some(resolved.principal),
    })
}

/// Go `PoolEntitlementChecker.Allowed`: fail closed; a denial writes Go's
/// best-effort `app_blocked` audit (no IP).
pub(super) async fn app_allowed(cx: &Cx<'_>) -> bool {
    let Ok(tx_factory) = cx.tx_factory() else {
        return false;
    };
    let app = cx.method.app;
    let allowed = tx_factory
        .run_public_read_contract(&crate::sql::SEAM_APP_ENTITLED, &[&cx.user, &app])
        .await
        .ok()
        .and_then(|rows| rows.first().and_then(|row| row.try_get::<_, bool>(0).ok()))
        == Some(true);
    if !allowed {
        if let Ok(user_principal) = tx_factory.mint_capability_user(cx.actor_id, "", "").await {
            if let Err(error) = tx_factory
                .audit_app_blocked_without_ip(&user_principal, app)
                .await
            {
                eprintln!(
                    "setjoin-jmap: jmap app_blocked audit failed: sqlstate={}",
                    error.sqlstate.as_deref().unwrap_or("none")
                );
            }
        }
    }
    allowed
}

#[cfg(test)]
mod offline {
    use setjoin_contracts::ids::ActorId;

    use super::*;
    use crate::http::family::{always, Gate, Method, Reply};

    fn run_none<'a>(_: &'a Cx<'a>) -> Reply<'a> {
        Box::pin(async { Err(MethodError::server_fail()) })
    }

    static READ: Method = Method {
        name: "Gate/read",
        capability: "urn:test",
        app: "",
        gate: Gate::Read,
        account: true,
        mutator: false,
        state: false,
        ready: always,
        run: run_none,
    };

    #[tokio::test]
    async fn missing_tx_factory_fails_closed() {
        let cx = Cx::new(
            None,
            None,
            ActorId::new(1).expect("actor"),
            1,
            2,
            &READ,
            "{}",
        );
        assert_eq!(
            resolve(&cx, "2").await.err(),
            Some(MethodError::server_fail())
        );
        assert!(!app_allowed(&cx).await);
    }
}

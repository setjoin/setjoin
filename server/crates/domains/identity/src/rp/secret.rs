//! Startup secret migration: hold Go's row locks through audited crypto and one
//! reducer apply; no request can choose its database, master or active profile.
use super::*;
use serde_json::{json, Value};
use setjoin_config_secret::CryptoProfile;
use setjoin_pg::{
    operator::OperatorConnection, AuthDb, ProvenContract, Row, StatementFailure, Type,
};

fn build_reseal_payload(
    rows: &[Row],
    master: &[u8],
    profile: CryptoProfile,
) -> Result<String, String> {
    let mut candidates = Vec::new();
    // Validate every existing envelope/type before sealing/writing any row.
    for row in rows {
        let raw: String = row
            .try_get(1)
            .map_err(|_| "invalid OIDC configuration row".to_owned())?;
        let value: Value =
            serde_json::from_str(&raw).map_err(|_| "invalid OIDC configuration JSON".to_owned())?;
        if !value.is_object() && !value.is_null() {
            return Err("OIDC configuration is not an object".to_owned());
        }
        let secret = match value.get("client_secret") {
            None | Some(Value::Null) => "",
            Some(Value::String(s)) => s,
            _ => return Err("OIDC client_secret is not a string".to_owned()),
        };
        if secret.is_empty() {
            continue;
        }
        if decode_secret(secret).is_some_and(|b| b.starts_with(b"EK01")) {
            open_secret(secret, master)?;
        } else {
            candidates.push((
                row.try_get::<_, String>(0)
                    .map_err(|_| "invalid OIDC configuration row".to_owned())?,
                value.clone(),
                row.try_get::<_, bool>(2)
                    .map_err(|_| "invalid OIDC configuration row".to_owned())?,
                secret.to_owned(),
            ));
        }
    }
    let mut changes = Vec::new();
    for (key, before, encrypted, plain) in candidates {
        let sealed = setjoin_config_secret::seal_column(plain.as_bytes(), master, profile)
            .map_err(|_| "OIDC secret sealing failed".to_owned())?;
        changes.push(json!({
            "key": key,
            "before": before,
            "encrypted": encrypted,
            "sealed": URL_SAFE_NO_PAD.encode(sealed)
        }));
    }
    Ok(json!(changes).to_string())
}

/// Startup runtime OIDC client-secret reseal executed through [`AuthDb`]
/// (`WorkerBypass` pool, no raw DSN / `OperatorConnection`).
pub async fn reseal_with_auth_db(
    db: &AuthDb,
    master: &[u8],
    profile: CryptoProfile,
) -> Result<i32, String> {
    if master.is_empty() {
        return Err("OIDC client secret reseal requires the deployment master".into());
    }
    tokio::time::timeout(
        Duration::from_secs(30),
        db.run_protocol_proof_tx_contract(
            &crate::sql::RP_SECRET_L15,
            &[],
            |rows| {
                let payload = build_reseal_payload(rows, master, profile).map_err(|message| {
                    StatementFailure {
                        sqlstate: None,
                        message,
                        hint: None,
                    }
                })?;
                Ok(ProvenContract::new(&crate::sql::RP_SECRET_L36).bind(payload, Type::TEXT))
            },
            |rows| {
                rows.first()
                    .and_then(|r| r.try_get::<_, i32>(0).ok())
                    .ok_or_else(|| StatementFailure {
                        sqlstate: None,
                        message: "OIDC reseal result".to_owned(),
                        hint: None,
                    })
            },
        ),
    )
    .await
    .map_err(|_| "OIDC startup reseal timed out".to_owned())?
    .map_err(|e| e.message)
}

/// CLI/test helper for sealing startup OIDC secrets directly against a DSN.
pub async fn reseal(dsn: &str, master: &[u8], profile: CryptoProfile) -> Result<i32, String> {
    if master.is_empty() {
        return Err("OIDC client secret reseal requires the deployment master".into());
    }
    tokio::time::timeout(Duration::from_secs(30), async {
        let connection = OperatorConnection::connect(dsn).await?;
        connection.batch("BEGIN").await?;
        let result = async {
            let rows = connection.query(crate::sql::RP_SECRET_L15.sql, &[]).await?;
            let payload = build_reseal_payload(&rows, master, profile)?;
            let rows = connection
                .query(crate::sql::RP_SECRET_L36.sql, &[(&payload, Type::TEXT)])
                .await?;
            rows.first()
                .and_then(|r| r.try_get::<_, i32>(0).ok())
                .ok_or_else(|| "OIDC reseal result".to_owned())
        }
        .await;
        match result {
            Ok(count) => {
                connection.batch("COMMIT").await?;
                Ok(count)
            }
            Err(error) => {
                let _ = connection.batch("ROLLBACK").await;
                Err(error)
            }
        }
    })
    .await
    .map_err(|_| "OIDC startup reseal timed out".to_owned())?
}

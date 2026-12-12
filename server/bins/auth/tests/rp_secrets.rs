use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
type Err = Box<dyn std::error::Error + Send + Sync>;
const KEYS: [&str; 3] = [
    "oidc_provider_idfed2_secret_a_config",
    "oidc_provider_idfed2_secret_b_config",
    "oidc_provider_idfed2_secret_c_config",
];
#[tokio::test]
async fn unsealed_plaintext_rp_secret_fails_closed_without_db_reseal() {
    let db = Db::for_case("IDFED2-secrets").expect("assigned DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let master = fixture["secret"].as_str().unwrap().as_bytes();
    let result = async {
        cleanup(&c).await?;
        seed(
            &c,
            KEYS[0],
            json!({
                "id": "idfed2-secret",
                "name": "idfed2-secret",
                "enabled": true,
                "client_id": "cid",
                "client_secret": "synthetic-rp-secret",
                "issuer": "https://idp.invalid",
                "redirect_uri": "https://mail.test/callback"
            }),
            false,
        )
        .await?;
        let (_, exact_before) = snapshot(&c, master).await?;
        let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2)?;
        let registry = setjoin_identity::rp::Registry::load(
            setjoin_pg::AuthDb::from_pools(
                exec,
                setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2)?,
            ),
            master,
            std::sync::Arc::new(setjoin_identity::rp::SafeHttp::new()?),
        )
        .await;
        assert!(
            registry.provider("idfed2-secret").is_none(),
            "plaintext unsealed client_secret must fail closed"
        );
        let (_, exact_after) = snapshot(&c, master).await?;
        assert_eq!(exact_before, exact_after, "no lazy DB reseal allowed");
        Ok::<(), Err>(())
    }
    .await;
    cleanup(&c).await.unwrap();
    result.unwrap();
}
async fn cleanup(c: &tokio_postgres::Client) -> Result<(), Err> {
    c.execute(
        "DELETE FROM system_config WHERE key=ANY($1::text[])",
        &[&KEYS.to_vec()],
    )
    .await?;
    Ok(())
}
async fn seed(
    c: &tokio_postgres::Client,
    key: &str,
    value: Value,
    encrypted: bool,
) -> Result<(), Err> {
    c.execute("INSERT INTO system_config(key,value,encrypted) VALUES($1,$2::text::jsonb,$3) ON CONFLICT(key) DO UPDATE SET value=excluded.value,encrypted=excluded.encrypted",&[&key,&value.to_string(),&encrypted]).await?;
    Ok(())
}
async fn snapshot(
    c: &tokio_postgres::Client,
    master: &[u8],
) -> Result<(Vec<Value>, Vec<(String, String, bool)>), Err> {
    let rows=c.query("SELECT key,value::text,encrypted FROM system_config WHERE key=ANY($1::text[]) ORDER BY key",&[&KEYS.to_vec()]).await?;
    let mut out = Vec::new();
    let mut exact = Vec::new();
    for r in rows {
        let key: String = r.get(0);
        let raw: String = r.get(1);
        let encrypted: bool = r.get(2);
        let mut value: Value = serde_json::from_str(&raw)?;
        exact.push((key.clone(), raw, encrypted));
        if let Some(raw) = value["client_secret"].as_str() {
            if let Ok(bytes) = URL_SAFE_NO_PAD
                .decode(raw)
                .or_else(|_| STANDARD.decode(raw))
            {
                if bytes.starts_with(b"EK01") {
                    let plain = setjoin_config_secret::open_column(&bytes, master)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok());
                    value["client_secret"] =
                        json!({"envelope":true,"opened":plain,"algorithm":bytes.get(4)});
                }
            }
        }
        out.push(json!({"key":key,"value":value,"encrypted":encrypted}));
    }
    Ok((out, exact))
}

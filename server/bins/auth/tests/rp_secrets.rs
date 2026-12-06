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
            setjoin_pg::AuthDb::from_pools(exec, setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2)?),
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

struct Process(Option<std::process::Child>);
impl Drop for Process {
    fn drop(&mut self) {
        if let Some(child) = &mut self.0 {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}
#[tokio::test]
async fn disabled_rp_warns_about_bad_secret_and_keeps_serving() {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let db = Db::for_case("IDFED2-secret-startup").expect("assigned DB required");
    let c = db.connect().await.unwrap();
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await
    .unwrap();
    cleanup(&c).await.unwrap();
    seed(
        &c,
        KEYS[1],
        json!({"client_secret":42,"enabled":false}),
        false,
    )
    .await
    .unwrap();
    let fixture: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let addr = setjoin_conformance::ports::address();
    let mut child = Process(Some(
        std::process::Command::new(env!("CARGO_BIN_EXE_setjoin-auth"))
            .arg0("gofree-idfed2-disabled-rp-startup")
            .env_remove("SETJOIN_CONFIG")
            .env_remove("RUST_WORKERS_ON")
            .env_remove("GO_WORKERS_OFF")
            .env_remove("DB_ENCRYPTION_KEY")
            .env_remove("AUDIT_HMAC_KEY")
            .env("DB_DSN", db.app_dsn())
            .env("DB_DIRECT_DSN", db.app_dsn())
            .env("DB_WORKER_DSN", db.worker_dsn())
            .env("JWT_SECRET", fixture["secret"].as_str().unwrap())
            .env("OIDC_ENABLED", "false")
            .env("OIDC_PROVIDER_ENABLED", "false")
            .env("CRYPTO_ALGORITHM_PROFILE", "standard")
            .env("LISTEN_ADDR", addr.to_string())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap(),
    ));
    let result = async {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            if child.0.as_mut().unwrap().try_wait()?.is_some() {
                return Err("auth stopped instead of retaining the healthy provider subset".into());
            }
            if let Ok(mut stream) = tokio::net::TcpStream::connect(addr).await {
                stream
                    .write_all(
                        b"GET /health HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
                    )
                    .await?;
                let mut reply = String::new();
                tokio::time::timeout(
                    std::time::Duration::from_secs(3),
                    stream.read_to_string(&mut reply),
                )
                .await??;
                if reply.starts_with("HTTP/1.1 200") {
                    return Ok::<(), Err>(());
                }
                return Err(format!("health unavailable after reseal warning: {reply}").into());
            }
            if tokio::time::Instant::now() > deadline {
                return Err("auth did not listen after reseal warning".into());
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    .await;
    let _ = child.0.as_mut().unwrap().kill();
    let output = child.0.take().unwrap().wait_with_output().unwrap();
    cleanup(&c).await.unwrap();
    assert!(
        result.is_ok(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

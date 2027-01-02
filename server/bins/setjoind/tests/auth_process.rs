//! ARCH-037 standalone identity listener and fail-closed process contracts.
#[path = "common/host_fixture.rs"]
mod host_fixture;
#[path = "auth_process/reload_process.rs"]
mod reload_process;

use futures_util::FutureExt;
use host_fixture::{drain_notify, wait_notify, OwnedChild, TEST_DB_ENC_KEY};
use serde_json::Value;
use setjoin_conformance::{harness::Db, identity};
use std::net::SocketAddr;
use std::os::unix::net::UnixDatagram;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

struct AuthFixture {
    owner: tokio_postgres::Client,
    db: Db,
    keys: Value,
    addr: SocketAddr,
    dir: tempfile::TempDir,
    config: PathBuf,
    notify: PathBuf,
    messages: UnixDatagram,
    client: reqwest::Client,
}

impl AuthFixture {
    fn command(&self) -> Command {
        let mut cmd = Command::new(host_fixture::setjoind_bin());
        cmd.env_clear()
            .arg("--subsystems=auth")
            .env("CONFIG_PATH", &self.config)
            .env("NETWORK_MODE", "airgap")
            .env("DB_DSN", self.db.app_dsn())
            .env("DB_DIRECT_DSN", self.db.app_dsn())
            .env("DB_WORKER_DSN", self.db.worker_dsn())
            .env("JWT_SECRET", self.keys["secret"].as_str().unwrap())
            .env("JWT_SIGNING_ALG", "ES256")
            .env("DB_ENCRYPTION_KEY", TEST_DB_ENC_KEY)
            .env("CRYPTO_ALGORITHM_PROFILE", "standard")
            .env("NOTIFY_SOCKET", &self.notify)
            .env("LISTEN_ADDR", self.addr.to_string());
        cmd
    }

    fn refused(&self, command: &mut Command, diagnostic: &str) {
        let mut child = OwnedChild::spawn(command);
        let status = child
            .wait_exit(Duration::from_secs(10))
            .expect("startup refusal deadline");
        let stderr = child.read_stderr();
        assert_eq!(status.code(), Some(1), "{stderr}");
        assert!(
            stderr.contains(diagnostic),
            "missing {diagnostic}: {stderr}"
        );
        assert!(
            drain_notify(&self.messages).is_empty(),
            "unexpected readiness"
        );
        assert!(std::net::TcpStream::connect(self.addr).is_err());
    }

    async fn refuses_missing_seed(&self, remove: &str, restore: &str, diagnostic: &str) {
        let old: String = self.owner.query_one(remove, &[]).await.unwrap().get(0);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.refused(&mut self.command(), diagnostic);
        }));
        self.owner.execute(restore, &[&old]).await.unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }

    fn start(&self, command: &mut Command) -> OwnedChild {
        let mut child = OwnedChild::spawn(command);
        wait_notify(
            &self.messages,
            &mut child,
            "READY=1",
            Duration::from_secs(15),
        );
        child
    }

    fn stop(&self, child: &mut OwnedChild) {
        child.send_sigterm();
        wait_notify(&self.messages, child, "STOPPING=1", Duration::from_secs(5));
        let status = child.wait_exit(Duration::from_secs(35)).expect("shutdown");
        assert!(status.success(), "{}", child.read_stderr());
    }

    async fn get(&self, path: &str) -> reqwest::Response {
        self.client
            .get(format!("http://{}{path}", self.addr))
            .send()
            .await
            .unwrap()
    }

    async fn health(&self) {
        let res = self.get("/health").await;
        assert_eq!(res.status(), 200);
        assert_eq!(res.text().await.unwrap(), r#"{"status":"ok"}"#);
    }
}

/// The auth corpus and combined host use different synthetic signing envelopes.
/// Hold the identity lock and restore the entire prior signing set even on failure.
async fn run_case(label: &str, test: impl AsyncFnOnce(&AuthFixture)) {
    let db = Db::for_case(label).expect("assigned DB required");
    let owner = db.connect().await.unwrap();
    owner
        .query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await
        .unwrap();
    let old: String = owner
        .query_one(
            "SELECT coalesce(jsonb_agg(to_jsonb(k)), '[]')::text FROM signing_keys k",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let dir = tempfile::tempdir().unwrap();
    let (notify, messages) = host_fixture::bind_notify_socket(dir.path());
    let config = host_fixture::temp_config_file(dir.path());
    let fx = AuthFixture {
        owner,
        db,
        dir,
        notify,
        messages,
        config,
        keys: serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-login/keys.json"
        ))
        .unwrap(),
        addr: setjoin_conformance::ports::address(),
        client: reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(4))
            .build()
            .unwrap(),
    };
    let result = std::panic::AssertUnwindSafe(async {
        identity::signing_key(&fx.owner).await;
        test(&fx).await;
    })
    .catch_unwind()
    .await;
    fx.owner
        .batch_execute("BEGIN; DELETE FROM signing_keys")
        .await
        .unwrap();
    fx.owner.execute("INSERT INTO signing_keys SELECT * FROM jsonb_populate_recordset(NULL::signing_keys,$1::text::jsonb)", &[&old]).await.unwrap();
    fx.owner.batch_execute("COMMIT").await.unwrap();
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test]
async fn auth_binary_serves_health_and_readiness_on_its_own_listener() {
    run_case("IDLOGIN1-startup", async |fx| {
        fx.refused(
            fx.command().env("DB_DSN", &fx.db.dsn),
            "native-RLS boot check FAILED — refusing to start",
        );
        fx.refused(
            fx.command()
                .env("DB_DSN", fx.db.worker_dsn())
                .env("DB_WORKER_DSN", &fx.db.dsn),
            "BYPASSRLS",
        );
        fx.refused(
            fx.command().env_remove("DB_WORKER_DSN"),
            "DB_DSN and DB_WORKER_DSN share role",
        );
        fx.refused(
            fx.command().env("DB_WORKER_DSN", " \t "),
            "DB_WORKER_DSN is required and must not be blank",
        );
        let mut child = fx.start(fx.command().env(
            "SM2_PRIVATE_KEY_FILE",
            fx.dir.path().join("missing-standard-key"),
        ));
        fx.health().await;
        assert_eq!(fx.get("/ready").await.status(), 200);
        let jwks: Value = fx.get("/.well-known/jwks.json").await.json().await.unwrap();
        assert_eq!(jwks["keys"][0]["kid"], fx.keys["kid"]);
        fx.stop(&mut child);
    })
    .await;
}

#[tokio::test]
async fn invalid_crypto_profile_is_rejected_before_serving() {
    run_case("IDLOGIN1-profile", async |fx| {
        fx.refused(
            fx.command().env("CRYPTO_ALGORITHM_PROFILE", "typo"),
            "CRYPTO_ALGORITHM_PROFILE",
        );
    })
    .await;
}

#[tokio::test]
async fn weak_database_encryption_key_is_rejected_before_listening() {
    run_case("IDLOGIN1-db-key", async |fx| {
        fx.refused(
            fx.command().env("DB_ENCRYPTION_KEY", "weak"),
            "DB_ENCRYPTION_KEY must be at least 32 characters or empty",
        );
    })
    .await;
}

#[tokio::test]
async fn startup_refuses_explicit_hs256_signing_alg() {
    run_case("IDFED-hs256-refusal", async |fx| {
        fx.refused(fx.command().env("JWT_SIGNING_ALG", "HS256"), "HS256");
    })
    .await;
}

#[tokio::test]
async fn auth_runtime_shared_tasks_start_on_the_auth_listener() {
    run_case("AUTHRT-startup", async |fx| {
        let mut child = fx.start(fx.command().env("RUST_WORKERS_ON", "auth-runtime"));
        fx.health().await;
        fx.stop(&mut child);
        assert!(child.read_stderr().contains("auth-runtime armed"));
    })
    .await;
}

#[tokio::test]
async fn auth_runtime_refuses_a_missing_seeded_security_control() {
    run_case("AUTHRT-seed-tripwire", async |fx| {
        fx.refuses_missing_seed(
            "DELETE FROM feature_toggles t WHERE key='feature.smime_verify' RETURNING to_jsonb(t)::text",
            "INSERT INTO feature_toggles SELECT * FROM jsonb_populate_record(NULL::feature_toggles,$1::text::jsonb)",
            "feature.smime_verify",
        ).await;
    }).await;
}

#[tokio::test]
async fn auth_runtime_refuses_missing_toggle_registry_state() {
    run_case("AUTHRT-registry-tripwire", async |fx| {
        fx.refuses_missing_seed(
            "DELETE FROM feature_toggle_registry_state t WHERE singleton RETURNING to_jsonb(t)::text",
            "INSERT INTO feature_toggle_registry_state SELECT * FROM jsonb_populate_record(NULL::feature_toggle_registry_state,$1::text::jsonb)",
            "registry state",
        ).await;
    }).await;
}

#[tokio::test]
async fn disabled_rp_warns_about_bad_secret_and_keeps_serving() {
    run_case("IDFED2-secret-startup", async |fx| {
        let key = "oidc_provider_idfed2_secret_b_config";
        fx.owner.execute("INSERT INTO system_config(key,value,encrypted) VALUES($1,'{\"client_secret\":42,\"enabled\":false}',false)", &[&key]).await.unwrap();
        let result = std::panic::AssertUnwindSafe(async {
            let mut child = fx.start(fx.command()
                .env("OIDC_ENABLED", "false")
                .env("OIDC_PROVIDER_ENABLED", "false"));
            fx.health().await;
            fx.stop(&mut child);
        }).catch_unwind().await;
        fx.owner.execute("DELETE FROM system_config WHERE key=$1", &[&key]).await.unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    }).await;
}

#[tokio::test]
async fn saml_login_refuses_a_deleted_idp_with_workers_off() {
    run_case("IDFED3-saml", async |fx| {
        let prior: String = fx.owner.query_one(
            "SELECT coalesce(jsonb_agg(to_jsonb(s)), '[]')::text FROM saml_sp_registrations s WHERE id IN (34101,34102)",
            &[],
        ).await.unwrap().get(0);
        let result = std::panic::AssertUnwindSafe(check_saml_deletion(fx))
            .catch_unwind()
            .await;
        fx.owner.batch_execute("BEGIN; DELETE FROM saml_sp_registrations WHERE id IN (34101,34102)").await.unwrap();
        fx.owner.execute(
            "INSERT INTO saml_sp_registrations SELECT * FROM jsonb_populate_recordset(NULL::saml_sp_registrations,$1::text::jsonb)",
            &[&prior],
        ).await.unwrap();
        fx.owner.batch_execute("COMMIT").await.unwrap();
        if let Err(panic) = result {
            std::panic::resume_unwind(panic);
        }
    })
    .await;
}

async fn check_saml_deletion(fx: &AuthFixture) {
    let corpus =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/conformance/identity-saml");
    identity::seed_idp(&fx.owner, "idfed3", "Redirect", TEST_DB_ENC_KEY)
        .await
        .unwrap();
    let mut child = fx.start(
        fx.command()
            .env("RUST_WORKERS_ON", "")
            .env("OIDC_ENABLED", "false")
            .env("OIDC_PROVIDER_ENABLED", "false")
            .env("SAML_ENABLED", "true")
            .env("SAML_CERT_FILE", corpus.join("sp-cert.pem"))
            .env("SAML_KEY_FILE", corpus.join("sp-key.pem")),
    );
    let path = "/auth/saml/idfed3/login";
    let response = fx.get(path).await;
    assert_eq!(response.status(), 302);
    assert!(response.headers().contains_key("location"));
    assert_eq!(
        fx.owner
            .execute("DELETE FROM saml_sp_registrations WHERE id=34101", &[])
            .await
            .unwrap(),
        1
    );
    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let refused = fx.get(path).await;
            if refused.status() == 404 {
                assert!(!refused.headers().contains_key("location"));
                return;
            }
            assert_eq!(refused.status(), 302);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("auth did not reload SAML after deletion");
    fx.stop(&mut child);
}

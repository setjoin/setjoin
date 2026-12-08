//! In-process `setjoind::run_subsystems` boot & graceful shutdown coverage.
use std::sync::Arc;
use std::time::Duration;

use setjoin_boot::Subsystems;
use setjoin_conformance::harness::Db;
use setjoin_gateway::activation::{capture_from_env, SdNotify};
use setjoin_gateway::configuration::{Runtime as ConfigRuntime, Settings};
use tokio::net::UnixDatagram;
use tokio_util::sync::CancellationToken;

async fn cancel_on_sd_ready(sock: UnixDatagram, stop: CancellationToken, label: &str) {
    let mut buf = [0u8; 1024];
    let ready = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let n = sock.recv(&mut buf).await.expect("recv sd_notify");
            let msg = String::from_utf8_lossy(&buf[..n]);
            if msg.split('\n').any(|line| line == "READY=1") {
                // Allow concurrently spawned tasks (e.g. session-worker) to finish hub.subscribe().
                tokio::time::sleep(Duration::from_millis(500)).await;
                return;
            }
        }
    })
    .await;
    stop.cancel();
    ready.unwrap_or_else(|_| panic!("{label}: timed out waiting for SdNotify READY=1"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn setjoind_run_subsystems_boots_and_shuts_down_in_process() {
    if std::env::var_os("SETJOIN_IN_PROCESS_BOOT_CHILD").is_none() {
        let db = Db::for_case("setjoind_in_process_boot")
            .expect("database fixture required (set TEST_DB_DSN or DB_DSN)");
        let tmp = tempfile::tempdir().expect("tempdir");
        let cfg_path = crate::common::temp_config_file(tmp.path());
        let exe = std::env::current_exe().expect("current_exe");
        let app_dsn = db.app_dsn().to_owned();
        let worker_dsn = db.worker_dsn().to_owned();
        let direct_dsn = db.direct.clone();
        let owner_dsn = db.dsn.clone();

        let output = tokio::task::spawn_blocking(move || {
            let _keep_tmp = &tmp;
            std::process::Command::new(exe)
                .args([
                    "--exact",
                    "in_process_boot::setjoind_run_subsystems_boots_and_shuts_down_in_process",
                    "--nocapture",
                    "--test-threads=1",
                ])
                .env("SETJOIN_IN_PROCESS_BOOT_CHILD", "1")
                .env("DB_DSN", app_dsn)
                .env("DB_WORKER_DSN", worker_dsn)
                .env("DB_DIRECT_DSN", direct_dsn)
                .env("DB_OWNER_DSN", owner_dsn)
                .env_remove("SETJOIN_CONFIG")
                .env("CONFIG_PATH", &cfg_path)
                .env("LISTEN_ADDR", "127.0.0.1:0")
                .env("GATEWAY_LISTEN", "127.0.0.1:0")
                .env("JWT_SECRET", crate::common::TEST_JWT_SECRET)
                .env("JWT_SIGNING_ALG", "ES256")
                .env("CRYPTO_ALGORITHM_PROFILE", "standard")
                .env("DB_ENCRYPTION_KEY", crate::common::TEST_DB_ENC_KEY)
                .env("AUDIT_HMAC_KEY", "setjoind-inproc-hmac-key-32-bytes!!")
                .env("INTERNAL_API_KEY", crate::common::TEST_INTERNAL_KEY)
                .env("RUST_WORKERS_ON", "")
                .env("GO_WORKERS_OFF", "")
                .env_remove("NOTIFY_SOCKET")
                .output()
                .expect("spawn in_process_boot child")
        })
        .await
        .expect("spawn_blocking join");

        assert!(
            output.status.success(),
            "in_process_boot child failed (status={:?}):\nstdout:\n{}\nstderr:\n{}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let sock_dir = tempfile::tempdir().expect("notify tempdir");

    // Child branch: environment variables were set cleanly before process start.
    // 1. Unified auth + http in-process boot & graceful shutdown (cancel only after READY=1)
    let sub_both = Subsystems {
        http: true,
        auth: true,
        protocols: false,
        workers: false,
    };
    let env_vec: Vec<(String, String)> = std::env::vars().collect();
    let settings = Settings::load_ordered(&env_vec).expect("Settings::load_ordered");
    settings.install_startup_environment();
    let cfg = Arc::new(ConfigRuntime::new_ordered(env_vec, settings).expect("ConfigRuntime"));
    let captured = capture_from_env().expect("capture_from_env");
    let activated = captured.into_activated().expect("into_activated");
    let posture = Arc::new(
        setjoin_boot::run_for_subsystems(sub_both, true)
            .await
            .expect("boot posture"),
    );
    let sock_path1 = sock_dir.path().join("notify1.sock");
    let sock1 = UnixDatagram::bind(&sock_path1).expect("bind notify1.sock");
    let notify1 = SdNotify::from_socket(Some(sock_path1.to_string_lossy().into_owned()));
    let stop1 = CancellationToken::new();
    let ready1_task = tokio::spawn(cancel_on_sd_ready(sock1, stop1.clone(), "auth+http"));
    let res1 = setjoind::run_subsystems(
        sub_both,
        cfg,
        activated,
        notify1,
        stop1,
        posture.clone(),
    )
    .await;
    ready1_task.await.expect("ready1 watcher");
    assert!(res1.is_ok(), "run_subsystems(auth+http) failed: {res1:?}");

    // 2. Auth-only in-process boot & graceful shutdown (cancel only after READY=1)
    let sub_auth = Subsystems {
        http: false,
        auth: true,
        protocols: false,
        workers: false,
    };
    let env_vec2: Vec<(String, String)> = std::env::vars().collect();
    let settings2 = Settings::load_ordered(&env_vec2).expect("Settings::load_ordered 2");
    let cfg2 = Arc::new(ConfigRuntime::new_ordered(env_vec2, settings2).expect("ConfigRuntime 2"));
    let activated2 = capture_from_env().unwrap().into_activated().unwrap();
    let sock_path2 = sock_dir.path().join("notify2.sock");
    let sock2 = UnixDatagram::bind(&sock_path2).expect("bind notify2.sock");
    let notify2 = SdNotify::from_socket(Some(sock_path2.to_string_lossy().into_owned()));
    let stop2 = CancellationToken::new();
    let ready2_task = tokio::spawn(cancel_on_sd_ready(sock2, stop2.clone(), "auth-only"));
    let res2 = setjoind::run_subsystems(
        sub_auth,
        cfg2,
        activated2,
        notify2,
        stop2,
        posture,
    )
    .await;
    ready2_task.await.expect("ready2 watcher");
    assert!(res2.is_ok(), "run_subsystems(auth-only) failed: {res2:?}");
}

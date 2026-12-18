//! Suite 4: Strict pre-bind schema-version mismatch refusal (`actual < expected`
//! and `actual > expected`) BEFORE binding any listener or sending `READY=1` (#543).

use crate::host_fixture as common;

use std::net::TcpStream;
use std::process::Command;
use std::time::Duration;

use tokio_postgres::NoTls;

fn database_dsn(base_dsn: &str, database: &str) -> String {
    let mut url = url::Url::parse(base_dsn).expect("fixture database URL");
    url.set_path(database);
    url.to_string()
}

#[tokio::test]
async fn invalid_schema_refuses_before_bind() {
    use futures_util::FutureExt;
    let owner_dsn = common::test_db_dsn();
    let app_dsn = common::app_db_dsn();
    let worker_dsn = common::worker_db_dsn();
    let (admin, conn) = tokio_postgres::connect(&owner_dsn, NoTls)
        .await
        .expect("connect test DB");
    tokio::spawn(async move {
        let _ = conn.await;
    });
    let database = format!("setjoin_schema_refusal_{}", std::process::id());
    admin
        .batch_execute(&format!("CREATE DATABASE {database} TEMPLATE template0"))
        .await
        .expect("isolated refusal fixture");

    let result = std::panic::AssertUnwindSafe(async {
        let (client, conn) = tokio_postgres::connect(&database_dsn(&owner_dsn, &database), NoTls)
            .await
            .expect("connect refusal fixture");
        tokio::spawn(async move {
            let _ = conn.await;
        });
        client
            .batch_execute(
                "CREATE TABLE public.schema_migrations (version INT);
                 GRANT SELECT ON public.schema_migrations TO setjoin_app",
            )
            .await
            .unwrap();

        let catalog: Vec<_> = setjoin_schema::MIGRATIONS.iter().map(|m| m.0).collect();
        let head = *catalog.last().unwrap();
        let mut duplicate = catalog.clone();
        duplicate.insert(0, 1);
        let mut cases = vec![
            ("empty", vec![], true, "database has no schema"),
            ("ahead", vec![1, head + 1], true, "ahead"),
            (
                "historical V001",
                catalog.clone(),
                false,
                "unsupported database schema generation",
            ),
            (
                "duplicate",
                duplicate,
                true,
                "incomplete or invalid schema ledger",
            ),
        ];
        if catalog.len() > 1 {
            cases.push((
                "behind",
                catalog[..catalog.len() - 1].to_vec(),
                true,
                "behind",
            ));
        }
        if catalog.len() > 2 {
            let mut damaged = catalog.clone();
            damaged.remove(1);
            cases.push(("gap", damaged, true, "incomplete or invalid schema ledger"));
        }
        for (label, versions, current_generation, expected_needle) in cases {
            client
                .batch_execute("TRUNCATE public.schema_migrations")
                .await
                .unwrap();
            let comment = if current_generation {
                format!("'{}'", setjoin_schema::SCHEMA_GENERATION)
            } else {
                "NULL".into()
            };
            client
                .batch_execute(&format!(
                    "COMMENT ON TABLE public.schema_migrations IS {comment}"
                ))
                .await
                .unwrap();
            client
                .execute(
                    "INSERT INTO public.schema_migrations SELECT unnest($1::int[])",
                    &[&versions],
                )
                .await
                .unwrap();
            let tmp = tempfile::tempdir().expect("tempdir");
            let cfg_path = common::temp_config_file(tmp.path());
            let (notify_path, notify_sock) = common::bind_notify_socket(tmp.path());
            let http_addr = common::free_addr();
            let scoped_app_dsn = database_dsn(&app_dsn, &database);
            let scoped_worker_dsn = database_dsn(&worker_dsn, &database);

            let mut cmd = Command::new(common::setjoind_bin());
            cmd.env_clear()
                .arg("--subsystems=all")
                .env("DB_DSN", &scoped_app_dsn)
                .env("DB_WORKER_DSN", &scoped_worker_dsn)
                .env("DB_DIRECT_DSN", &scoped_app_dsn)
                .env("CONFIG_PATH", &cfg_path)
                .env("NOTIFY_SOCKET", &notify_path)
                .env("GATEWAY_LISTEN", http_addr.to_string())
                .env(
                    "JWT_SECRET",
                    "setjoind-schema-refusal-jwt-secret-32-bytes!!",
                );

            let mut proc = common::OwnedChild::spawn(&mut cmd);
            let status = proc
                .wait_exit(Duration::from_secs(10))
                .unwrap_or_else(|| panic!("{label}: setjoind did not refuse before bind"));
            assert!(
                !status.success(),
                "{label}: expected non-zero exit on schema mismatch"
            );
            let stderr = proc.read_stderr();
            assert!(
                stderr.contains(expected_needle),
                "{label}: stderr missing {expected_needle:?}: {stderr}"
            );
            let events = common::drain_notify(&notify_sock);
            assert!(
                !events.iter().any(|e| e == "READY=1"),
                "{label}: READY=1 must never be sent on schema mismatch: {events:?}"
            );
            assert!(
                TcpStream::connect_timeout(&http_addr, Duration::from_millis(200)).is_err(),
                "{label}: listener must never bind on schema mismatch"
            );
        }
    })
    .catch_unwind()
    .await;

    admin
        .batch_execute(&format!("DROP DATABASE {database} WITH (FORCE)"))
        .await
        .expect("drop owned refusal fixture");

    if let Err(payload) = result {
        std::panic::resume_unwind(payload);
    }
}

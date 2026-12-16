use crate::common;

#[tokio::test]
async fn auth_server_load_shared_wires_policy_runtime_and_gate() {
    let db = setjoin_conformance::harness::Db::for_case("t679-auth-policy-runtime").unwrap();
    let owner = db.connect().await.unwrap();
    let prev_signing_keys: Vec<(String, String, String, Vec<u8>, String)> = owner
        .query(
            "SELECT kid, alg, public_jwk::text, private_key_enc, status FROM signing_keys",
            &[],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
        .collect();
    common::signing_key(&owner).await;
    let user = setjoin_conformance::fixture::account(&owner, "t679-auth-rt")
        .await
        .unwrap();

    let app_pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let admin_pool = setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2).unwrap();
    let mut cfg =
        setjoin_auth::Config::for_secret("idlogin1-fixture-secret-at-least-32-bytes".into());
    cfg.dsn = db.app_dsn().to_owned();
    cfg.worker_dsn = Some(db.worker_dsn().to_owned());

    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let hub = setjoin_pg::ListenHub::spawn_with_watch(&db.direct, stop_rx).expect("ListenHub");
    let server = setjoin_auth::AuthServer::load_shared_with_hub(
        app_pool,
        Some(admin_pool.clone()),
        cfg,
        false,
        Some(hub.clone()),
    )
    .await
    .expect("load auth with shared ListenHub");
    let runtime = server.policy_runtime().expect("policy runtime wired");
    runtime
        .listen_hub()
        .expect("shared hub")
        .wait_connected()
        .await
        .expect("connected");
    let gate = server.policy_gate().expect("PolicyGate wired");

    let rows = setjoin_authz::policy_runtime::pre_auth_read(
        Some(&admin_pool),
        "SELECT id FROM users WHERE id = $1",
        &[(&user.user, setjoin_pg::Type::INT8)],
    )
    .await
    .expect("shared PolicyRuntime pre_auth_read");
    assert_eq!(rows[0].get::<_, i64>(0), user.user);

    let denied = gate
        .admit(&setjoin_authz::policy_gate::GateRequest {
            surface: setjoin_authz::policy_gate::ProtocolSurface::Http,
            credential: setjoin_authz::policy_gate::GateCredential::Jwt {
                token: "invalid.jwt.token",
                from_cookie: false,
            },
            client_ip: std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            user_agent: "t679",
            method: "GET",
            path: "/auth/me",
            scheme: "https",
            allowed_origin_host: "",
            production: false,
            headers: None,
            body: Some(&[]),
            tls_active: true,
            require_tls: false,
            drive_path: false,
            required_app: None,
            now_secs: None,
        })
        .await
        .unwrap_err();
    assert_eq!(
        denied,
        setjoin_authz::policy_gate::GateDenial::InvalidCredential
    );

    let _ = stop_tx.send(true);
    drop(server);
    hub.shutdown().await;
    owner
        .execute("DELETE FROM signing_keys", &[])
        .await
        .unwrap();
    for (kid, alg, jwk, enc, status) in prev_signing_keys {
        owner
            .execute(
                "INSERT INTO signing_keys(kid, alg, public_jwk, private_key_enc, status) \
                 VALUES($1, $2, $3::text::jsonb, $4, $5)",
                &[&kid, &alg, &jwk, &enc, &status],
            )
            .await
            .unwrap();
    }
    setjoin_conformance::fixture::remove(&owner, &user)
        .await
        .unwrap();
}

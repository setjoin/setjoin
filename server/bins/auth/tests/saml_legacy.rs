//! Existing SP signing keys remain usable without regeneration.
use crate::saml::*;

#[tokio::test]
async fn existing_legacy_rsa_key_keeps_working() {
    let _serial = SERIAL.lock().await;
    let env = flows::Env::start(false).await.unwrap();
    let mut cfg = flows::config().unwrap();
    cfg.saml_cert_file = service::corpus()
        .join("legacy-sp-cert.pem")
        .display()
        .to_string();
    cfg.saml_key_file = service::corpus()
        .join("legacy-sp-key.pem")
        .display()
        .to_string();
    let db = Db::for_case("IDFED3-legacy").expect("assigned DB required");
    let exec = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
    let native = AuthServer::load(exec, cfg)
        .await
        .unwrap()
        .with_threat_gate_dsns(db.app_dsn(), db.worker_dsn())
        .await
        .unwrap();
    let auth = auth_server(Arc::new(native)).await;
    let gw = gateway(auth.addr, false).await;
    let result = async {
        let watch = observation::Watch::start(&env, &[]).await?;
        let reply = request(gw.addr, "GET", flows::LOGIN, String::new(), &[]).await?;
        tracking::login(
            reply,
            watch.started,
            flows::ENTITY,
            flows::LOGIN,
            false,
            true,
        )?;
        watch.unchanged(&env).await?;
        let watch = observation::Watch::start(&env, &[]).await?;
        let cookie = format!(
            "token={}",
            include_str!("../../../tests/conformance/identity-saml/legacy-session.jwt").trim()
        );
        let reply = request(
            gw.addr,
            "GET",
            flows::LOGIN,
            String::new(),
            &[("cookie", &cookie)],
        )
        .await?;
        verify(flows::LOGIN, reply, tracking::session("GET", None))?;
        watch.unchanged(&env).await?;
        let metrics = request(gw.addr, "GET", "/_gateway/metrics", String::new(), &[]).await?;
        if !setjoin_conformance::active_metrics(&metrics.2) {
            return Err("invalid gateway metrics".into());
        }
        Ok::<(), Err>(())
    }
    .await;
    gw.close().await;
    auth.close().await;
    env.close().await.unwrap();
    result.unwrap();
}

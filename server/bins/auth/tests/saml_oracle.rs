//! SAML SP login, assertion handling and active-session link management.
use crate::saml::*;
#[path = "saml_oracle/link_begin.rs"]
mod link_begin;
#[path = "saml_oracle/public.rs"]
mod public;
#[path = "saml_oracle/unlink.rs"]
mod unlink;

// Both gateway mounts use the same loopback peer. Reset only the disposable
// catalog's HTTP counters while holding the identity fixture lock. Keep the
// gate active, including between repeated requests on the same mount.
async fn reset_acs_peer(c: &tokio_postgres::Client) -> Result<(), Err> {
    c.batch_execute(
        "DELETE FROM auth_lockouts WHERE lockout_key='ip:127.0.0.1';
         DELETE FROM rate_limit_counters WHERE key='auth:http:127.0.0.1';
         DELETE FROM auth_attempts
         WHERE source_ip='127.0.0.1'::inet AND protocol='http'
           AND outcome IN ('failure','captcha_needed')
           AND device_fingerprint IN (
             'DEVICE341 oracle|127.0.0.0', 'GUESTACCEPT oracle|127.0.0.0',
             'IDFED1 oracle|127.0.0.0', 'IDFED3 oracle|127.0.0.0',
             'IDLOGIN1 oracle|127.0.0.0', 'IDMFA1 oracle|127.0.0.0',
             'IDMFA2 oracle|127.0.0.0', 'IDMFA3 oracle|127.0.0.0'
           )",
    )
    .await?;
    Ok(())
}

#[tokio::test]
async fn disabled_saml_routes_are_native_not_found() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("IDFED3-saml").expect("assigned disposable DB required");
    let c = db.connect().await?;
    c.query_one(
        "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
        &[],
    )
    .await?;
    reset_acs_peer(&c).await?;
    let native = AuthServer::new_with_worker(
        setjoin_pg::AppPool::from_dsn(db.app_dsn(), 2).unwrap(),
        setjoin_pg::AdminWorkerPool::from_dsn(db.worker_dsn(), 2).unwrap(),
    )
    .with_threat_gate_dsns(db.app_dsn(), db.worker_dsn())
    .await?;
    let auth = auth_server(Arc::new(native)).await;
    for (method, path) in [
        ("GET", "/auth/saml/missing/login"),
        ("GET", "/auth/saml/missing/metadata"),
        ("POST", "/auth/saml/missing/acs"),
    ] {
        let response = request(auth.addr, method, path, String::new(), &[]).await?;
        verify(path, response, not_found())?;
    }
    auth.close().await;
    Ok(())
}

#[tokio::test]
async fn login_redirect_success() {
    public::login("success").await.unwrap();
}

#[tokio::test]
async fn login_post_success() {
    public::login("post").await.unwrap();
}

#[tokio::test]
async fn handoff_direct_get() -> Result<(), Err> {
    public::handoff(flows::LoginRoute::Direct, "GET").await
}

#[tokio::test]
async fn handoff_direct_head() -> Result<(), Err> {
    public::handoff(flows::LoginRoute::Direct, "HEAD").await
}

#[tokio::test]
async fn handoff_direct_link() -> Result<(), Err> {
    link_begin::post_handoff(flows::LoginRoute::Direct).await
}

#[tokio::test]
async fn handoff_combined_get() -> Result<(), Err> {
    public::handoff(flows::LoginRoute::CoLocated, "GET").await
}

#[tokio::test]
async fn handoff_combined_head() -> Result<(), Err> {
    public::handoff(flows::LoginRoute::CoLocated, "HEAD").await
}

#[tokio::test]
async fn handoff_combined_link() -> Result<(), Err> {
    link_begin::post_handoff(flows::LoginRoute::CoLocated).await
}

#[tokio::test]
async fn handoff_remote_get() -> Result<(), Err> {
    public::handoff(flows::LoginRoute::Remote, "GET").await
}

#[tokio::test]
async fn handoff_remote_head() -> Result<(), Err> {
    public::handoff(flows::LoginRoute::Remote, "HEAD").await
}

#[tokio::test]
async fn handoff_remote_link() -> Result<(), Err> {
    link_begin::post_handoff(flows::LoginRoute::Remote).await
}

#[tokio::test]
async fn login_encoded_idp() {
    public::login("encoded").await.unwrap();
}

#[tokio::test]
async fn login_existing_sp_session() {
    public::login("session").await.unwrap();
}

// Each mount needs a fresh failure window. In particular, the fourth anonymous
// POST in the repeat case would otherwise require a CAPTCHA before ACS runs.
async fn acs(kind: &str) -> Result<(), Err> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use setjoin_conformance::fixture;

    let _serial = SERIAL.lock().await;
    let path = if kind == "invalid-input" {
        "/auth/saml/missing/acs"
    } else {
        "/auth/saml/idfed3/acs"
    };
    let xml = if kind == "wrapping" {
        concat!(
            r#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol">"#,
            r#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="idfed3-repeated"/>"#,
            r#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="idfed3-repeated"/>"#,
            "</Response>",
        )
    } else {
        concat!(
            r#"<Response xmlns="urn:oasis:names:tc:SAML:2.0:protocol" ID="idfed3-response">"#,
            r#"<Assertion xmlns="urn:oasis:names:tc:SAML:2.0:assertion" ID="idfed3-repeated">"#,
            "<Issuer>https://idp.idfed3.test</Issuer><Subject><NameID>actor@idfed3.test</NameID>",
            "</Subject></Assertion></Response>",
        )
    };
    let encoded = STANDARD.encode(xml);
    let payload = format!(
        "SAMLResponse={}",
        percent_encoding::utf8_percent_encode(&encoded, percent_encoding::NON_ALPHANUMERIC)
    );
    let attempts = if kind == "repeat" { 2 } else { 1 };
    for outer in [false, true] {
        let env = flows::Env::start(outer).await?;
        let mut foreign = None;
        let result = async {
            reset_acs_peer(&env.c).await?;
            let mut headers = vec![("content-type", "application/x-www-form-urlencoded")];
            let cookie;
            if kind == "cross-tenant" {
                let owner = fixture::account(&env.c, "idfed3-foreign-public").await?;
                let user = owner.user;
                foreign = Some(owner);
                let token = flows::access(&env.c, user, "aal2", "idfed3-public").await?;
                cookie = format!("access_token={token}");
                headers.push(("cookie", cookie.as_str()));
            }
            let owners = foreign.iter().collect::<Vec<_>>();
            for _ in 0..attempts {
                let watch = observation::Watch::start(&env, &owners).await?;
                let reply = request(env.gw.addr, "POST", path, payload.clone(), &headers).await?;
                let mut observed = watch.finish(&env).await?;
                if kind == "invalid-input" {
                    verify(path, reply, not_found())?;
                } else {
                    verify(
                        path,
                        reply,
                        problem(401, path, "SAML authentication failed"),
                    )?;
                    let entry = json!({
                        "actor":null,"type":"saml_registration","target":34101,
                        "action":"saml.acs.idp_initiated_refused","ip":"127.0.0.1",
                        "before":null,"after":null,"notes":"IdP-initiated SSO is not enabled"
                    });
                    observed.audit(&env, entry).await?;
                }
                observed.verify(&[])?;
            }
            Ok::<(), Err>(())
        }
        .await;
        if let Some(owner) = foreign {
            fixture::remove(&env.c, &owner).await?;
        }
        env.close().await?;
        result?;
    }
    Ok(())
}

#[tokio::test]
async fn acs_success() -> Result<(), Err> {
    acs("success").await
}

#[tokio::test]
async fn mux_success() {
    public::route("mux", "success").await.unwrap();
}

macro_rules! floor_public {
    ($name:ident,"acs",$kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), Err> {
            acs($kind).await
        }
    };
    ($name:ident,$group:literal,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            public::route($group, $kind).await.unwrap();
        }
    };
}
macro_rules! floor_login {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            public::login($kind).await.unwrap();
        }
    };
}
floor_login!(floor_login_cross_tenant, "cross-tenant");
floor_login!(floor_login_invalid_input, "invalid-input");
floor_login!(floor_login_invalid_session, "invalid-session");
floor_login!(floor_login_foreign_session, "foreign-session");
floor_public!(floor_metadata_success, "metadata", "success");
floor_public!(floor_metadata_cross_tenant, "metadata", "cross-tenant");
floor_public!(floor_metadata_invalid_input, "metadata", "invalid-input");
floor_public!(floor_acs_cross_tenant, "acs", "cross-tenant");
floor_public!(floor_acs_invalid_input, "acs", "invalid-input");
floor_public!(floor_acs_repeat, "acs", "repeat");
floor_public!(floor_acs_wrapping, "acs", "wrapping");
floor_public!(floor_alias_success, "alias", "success");
floor_public!(floor_alias_cross_tenant, "alias", "cross-tenant");
floor_public!(floor_alias_invalid_input, "alias", "invalid-input");
floor_public!(floor_mux_cross_tenant, "mux", "cross-tenant");
floor_public!(floor_mux_invalid_input, "mux", "invalid-input");

#[tokio::test]
async fn list_success() {
    links::list("success").await.unwrap();
}

#[tokio::test]
async fn list_infinite_timestamp_fails_closed() {
    links::list("infinity").await.unwrap();
}
#[tokio::test]
async fn list_floor_cross_tenant() {
    links::list("cross-tenant").await.unwrap();
}
#[tokio::test]
async fn list_floor_invalid_input() {
    links::list("invalid-input").await.unwrap();
}

#[tokio::test]
async fn link_success() {
    link_begin::run("success").await.unwrap();
}

macro_rules! link_floor {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            link_begin::run($kind).await.unwrap();
        }
    };
}
link_floor!(link_floor_cross_tenant, "cross-tenant");
link_floor!(link_floor_invalid_input, "invalid-input");
link_floor!(link_floor_repeat, "repeat");
link_floor!(link_floor_no_session, "no-session");
link_floor!(link_floor_aal1, "aal1");
link_floor!(link_floor_stale, "stale");
link_floor!(link_floor_bearer_only, "bearer-only");
link_floor!(link_floor_inactive_session, "inactive-session");
link_floor!(link_floor_cross_session, "cross-session");
link_floor!(link_floor_csrf, "csrf");
link_floor!(link_floor_sp_session, "sp-session");

#[tokio::test]
async fn unlink_success() {
    unlink::run("success").await.unwrap();
}

macro_rules! unlink_floor {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            unlink::run($kind).await.unwrap();
        }
    };
}
unlink_floor!(unlink_floor_cross_tenant, "cross-tenant");
unlink_floor!(unlink_floor_invalid_input, "invalid-input");
unlink_floor!(unlink_floor_repeat, "repeat");
unlink_floor!(unlink_floor_no_session, "no-session");
unlink_floor!(unlink_floor_aal1, "aal1");
unlink_floor!(unlink_floor_csrf, "csrf");
unlink_floor!(unlink_floor_malformed, "malformed");
unlink_floor!(unlink_floor_empty_reason, "empty-reason");
unlink_floor!(unlink_floor_oversized, "oversized");
unlink_floor!(unlink_floor_trailing_large, "trailing-large");
unlink_floor!(unlink_rejects_unknown_fields, "extra-field");
unlink_floor!(unlink_rejects_duplicate_reason, "duplicate-reason");
unlink_floor!(unlink_rejects_trailing_document, "trailing-value");
unlink_floor!(unlink_accepts_exactly_16_kib, "at-limit");
unlink_floor!(unlink_rejects_valid_prefix_past_16_kib, "past-limit");

#[path = "saml_oracle/ssrf.rs"]
mod ssrf;
#[tokio::test]
async fn metadata_ssrf_private_literal_and_dns() {
    ssrf::run().await;
}

#[tokio::test]
async fn reload_withdraws_only_the_idp_with_an_unusable_sso_endpoint() -> Result<(), Err> {
    use flows::{wait, ENTITY};
    use setjoin_conformance::identity::metadata;

    let _serial = SERIAL.lock().await;
    let env = flows::Env::start(false).await?;
    let result = async {
        wait(&env, ENTITY, true).await?;
        env.c.execute(
            "INSERT INTO saml_sp_registrations(id,idp_entity_id,idp_metadata_url,idp_sso_url,idp_cert_enc,sp_entity_id,sp_acs_url,group_mappings)
             SELECT 34102,'idfed3-sentinel',idp_metadata_url,idp_sso_url,idp_cert_enc,sp_entity_id,sp_acs_url,group_mappings
             FROM saml_sp_registrations WHERE id=34101",
            &[],
        ).await?;
        wait(&env, "idfed3-sentinel", true).await?;

        let destination = "https://idp.idfed3.test/sso";
        let no_service = r#"<EntityDescriptor xmlns="urn:oasis:names:tc:SAML:2.0:metadata"><IDPSSODescriptor/></EntityDescriptor>"#;
        for (xml, stored) in [
            (no_service.to_owned(), ""),
            (metadata("Artifact"), destination),
            (metadata("Redirect"), "/invalid-override"),
        ] {
            reset_acs_peer(&env.c).await?;
            env.c.execute(
                "UPDATE saml_sp_registrations SET idp_metadata_url=$1,idp_sso_url=$2 WHERE id=34101",
                &[&xml, &stored],
            ).await?;
            wait(&env, ENTITY, false).await?;
            let watch = observation::Watch::start(&env, &[]).await?;
            for (method, path) in [
                ("GET", "/auth/saml/idfed3/metadata"),
                ("POST", "/auth/saml/idfed3/acs"),
            ] {
                let reply = request(env.gw.addr, method, path, String::new(), &[]).await?;
                verify(path, reply, not_found())?;
            }
            let path = "/auth/saml/idfed3-sentinel/login";
            let reply = request(env.gw.addr, "GET", path, String::new(), &[]).await?;
            tracking::login(reply, watch.started, "idfed3-sentinel", path, false, false)?;
            watch.unchanged(&env).await?;

            // A stored URL repairs the location while retaining the declared binding.
            env.c.execute(
                "UPDATE saml_sp_registrations SET idp_metadata_url=$1,idp_sso_url=$2 WHERE id=34101",
                &[&metadata("Redirect").replace(destination, ""), &destination],
            ).await?;
            wait(&env, ENTITY, true).await?;
        }
        Ok(())
    }
    .await;
    env.close().await?;
    result
}

unlink_floor!(unlink_floor_invalid_owner, "invalid-owner");

unlink_floor!(unlink_releases_owned_realtime_connections, "realtime");

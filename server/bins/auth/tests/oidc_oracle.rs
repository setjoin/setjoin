//! Live provider discovery, browser consent and token lifecycle contracts.
#[path = "oidc_oracle/harness.rs"]
mod provider;
use provider::*;
use serde_json::{json, Value};
#[path = "oidc_oracle/documents.rs"]
mod documents;
use documents::public;

#[tokio::test]
async fn discovery_success() {
    public("discovery", "success").await.unwrap();
}
#[tokio::test]
async fn discovery_cross_tenant() {
    public("discovery", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn discovery_invalid_input() {
    public("discovery", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn keys_success() {
    public("keys", "success").await.unwrap();
}
#[tokio::test]
async fn keys_cross_tenant() {
    public("keys", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn keys_invalid_input() {
    public("keys", "invalid-input").await.unwrap();
}

#[tokio::test]
async fn metadata_success() {
    public("metadata", "success").await.unwrap();
}
#[tokio::test]
async fn metadata_cross_tenant() {
    public("metadata", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn metadata_invalid_input() {
    public("metadata", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn discovery_head() {
    public("discovery", "head").await.unwrap();
}
#[tokio::test]
async fn discovery_post() {
    public("discovery", "post").await.unwrap();
}

#[tokio::test]
async fn keys_cors() {
    public("keys", "cors").await.unwrap();
}
#[tokio::test]
async fn keys_cors_denied() {
    public("keys", "cors-denied").await.unwrap();
}
#[tokio::test]
async fn keys_preflight() {
    public("keys", "preflight").await.unwrap();
}

macro_rules! authorize_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            grants::authorize($kind).await.unwrap();
        }
    };
}
authorize_case!(authorize_success, "success");
authorize_case!(authorize_cross_tenant, "cross-tenant");
authorize_case!(authorize_invalid_input, "invalid-input");
authorize_case!(authorize_bad_response_type, "bad-response-type");
authorize_case!(authorize_absent_scope, "absent-scope");
authorize_case!(authorize_empty_scope, "missing-scope");
authorize_case!(authorize_unknown_scope, "unknown-scope");

#[tokio::test]
async fn complete_success() {
    grants::complete("success").await.unwrap();
}

macro_rules! complete_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            grants::complete($kind).await.unwrap();
        }
    };
}
complete_case!(complete_cross_tenant, "cross-tenant");
complete_case!(complete_invalid_input, "invalid-input");
complete_case!(complete_repeat, "repeat");
complete_case!(complete_anonymous, "anonymous");
complete_case!(complete_head, "head");
#[tokio::test]
async fn callback_success() {
    grants::callback("success").await.unwrap();
}

macro_rules! callback_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            grants::callback($kind).await.unwrap();
        }
    };
}
callback_case!(callback_cross_tenant, "cross-tenant");
callback_case!(callback_invalid_input, "invalid-input");
callback_case!(callback_repeat, "repeat");

#[tokio::test]
async fn token_success() {
    tokens::exchange("success").await.unwrap();
}

macro_rules! token_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            tokens::exchange($kind).await.unwrap();
        }
    };
}
token_case!(token_cross_tenant, "cross-tenant");
token_case!(token_invalid_input, "invalid-input");
token_case!(token_repeat, "repeat");
token_case!(token_and_refresh_without_openid, "oauth-only");
token_case!(token_empty_scope_has_no_id_token, "empty-scope");
token_case!(token_openid_only_has_subject_without_profile, "openid-only");
token_case!(token_pkce_wrong, "pkce-wrong");
token_case!(token_pkce_missing, "pkce-missing");
token_case!(token_redirect_mismatch, "redirect-mismatch");
token_case!(token_confidential, "confidential");
token_case!(token_wrong_secret, "wrong-secret");

#[tokio::test]
async fn refresh_success() {
    tokens::refresh("success").await.unwrap();
}

macro_rules! refresh_case {
    ($name:ident,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            tokens::refresh($kind).await.unwrap();
        }
    };
}
refresh_case!(refresh_cross_tenant, "cross-tenant");
refresh_case!(refresh_invalid_input, "invalid-input");
refresh_case!(refresh_repeat, "repeat");
refresh_case!(refresh_scope_widen, "scope-widen");
refresh_case!(refresh_scope_narrow, "scope-narrow");
refresh_case!(
    refresh_dropping_openid_still_rotates_and_detects_reuse,
    "drop-openid"
);
macro_rules! consumer_case {
    ($name:ident,$route:literal,$kind:literal) => {
        #[tokio::test]
        async fn $name() {
            tokens::consumer($route, $kind).await.unwrap();
        }
    };
}
consumer_case!(userinfo_success, "userinfo", "success");
consumer_case!(userinfo_cross_tenant, "userinfo", "cross-tenant");
consumer_case!(userinfo_invalid_input, "userinfo", "invalid-input");
consumer_case!(introspect_success, "introspect", "success");
consumer_case!(introspect_cross_tenant, "introspect", "cross-tenant");
consumer_case!(introspect_invalid_input, "introspect", "invalid-input");
consumer_case!(revoke_success, "revoke", "success");
consumer_case!(revoke_cross_tenant, "revoke", "cross-tenant");
consumer_case!(revoke_invalid_input, "revoke", "invalid-input");
consumer_case!(end_session_success, "end_session", "success");
consumer_case!(end_session_cross_tenant, "end_session", "cross-tenant");
consumer_case!(end_session_invalid_input, "end_session", "invalid-input");

authorize_case!(authorize_repeat, "repeat");
consumer_case!(revoke_repeat, "revoke", "repeat");
consumer_case!(end_session_repeat, "end_session", "repeat");
#[path = "oidc_oracle/mux.rs"]
mod mux;
#[tokio::test]
async fn well_known_mux_success() {
    mux::run("well_known_mux", "success").await.unwrap();
}
#[tokio::test]
async fn well_known_mux_cross_tenant() {
    mux::run("well_known_mux", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn well_known_mux_invalid_input() {
    mux::run("well_known_mux", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn authorize_mux_success() {
    mux::run("authorize_mux", "success").await.unwrap();
}
#[tokio::test]
async fn authorize_mux_cross_tenant() {
    mux::run("authorize_mux", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn authorize_mux_invalid_input() {
    mux::run("authorize_mux", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn oauth_mux_success() {
    mux::run("oauth_mux", "success").await.unwrap();
}
#[tokio::test]
async fn oauth_mux_cross_tenant() {
    mux::run("oauth_mux", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn oauth_mux_invalid_input() {
    mux::run("oauth_mux", "invalid-input").await.unwrap();
}
#[tokio::test]
async fn oauth_namespace_success() {
    mux::run("oauth_namespace", "success").await.unwrap();
}
#[tokio::test]
async fn oauth_namespace_cross_tenant() {
    mux::run("oauth_namespace", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn oauth_namespace_invalid_input() {
    mux::run("oauth_namespace", "invalid-input").await.unwrap();
}
authorize_case!(authorize_duplicate_client, "duplicate-client");
authorize_case!(authorize_prompt_mixed, "prompt-mixed");
authorize_case!(authorize_prompt_none, "prompt-none");
authorize_case!(authorize_max_age_invalid, "max-age-invalid");
authorize_case!(authorize_invalid_hint, "invalid-hint");
authorize_case!(authorize_request_object, "request-object");
authorize_case!(authorize_request_uri, "request-uri");
authorize_case!(authorize_loopback, "loopback");

consumer_case!(userinfo_legacy, "userinfo", "legacy");
consumer_case!(introspect_legacy, "introspect", "legacy");
consumer_case!(revoke_legacy, "revoke", "legacy");
token_case!(token_pkce_plain, "pkce-plain");
token_case!(token_pkce_absent, "pkce-absent");
token_case!(token_confidential_basic, "confidential-basic");
token_case!(token_mixed_auth, "mixed-auth");

#[tokio::test]
async fn keys_head() {
    public("keys", "head").await.unwrap();
}
#[tokio::test]
async fn metadata_head() {
    public("metadata", "head").await.unwrap();
}
#[tokio::test]
async fn gateway_oauth_mux_success() {
    mux::run("gateway_oauth_mux", "success").await.unwrap();
}
#[tokio::test]
async fn gateway_oauth_mux_cross_tenant() {
    mux::run("gateway_oauth_mux", "cross-tenant").await.unwrap();
}
#[tokio::test]
async fn gateway_oauth_mux_invalid_input() {
    mux::run("gateway_oauth_mux", "invalid-input")
        .await
        .unwrap();
}

token_case!(token_access_statement, "access-statement");
token_case!(token_attach_statement, "attach-statement");
refresh_case!(refresh_attach_statement, "attach-statement");
consumer_case!(revoke_statement_failure, "revoke", "statement-failure");
consumer_case!(revoke_invalid_statement, "revoke", "invalid-statement");
consumer_case!(
    end_session_statement_failure,
    "end_session",
    "statement-failure"
);

authorize_case!(authorize_public_remote_http, "public-remote-http");
authorize_case!(authorize_confidential_custom, "confidential-custom");

consumer_case!(introspect_post_secret, "introspect", "post-secret");

authorize_case!(authorize_malformed_form, "malformed-form");
token_case!(token_malformed_form, "malformed-form");
token_case!(token_invalid_basic, "invalid-basic");

#[test]
fn signed_vectors_verify_with_the_unchanged_op_key() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    use sha2::{Digest, Sha256};
    let fixture: Value =
        serde_json::from_slice(&std::fs::read(corpus().join("interop-go-tokens.json")).unwrap())
            .unwrap();
    let key = crate::common::oidc::signing_key().unwrap();
    let access = fixture["access"].as_str().unwrap();
    let id = fixture["id"].as_str().unwrap();
    let ac = key.verify(access).unwrap();
    let ic = key.verify(id).unwrap();
    for c in [&ac, &ic] {
        assert_eq!(c["iss"], fixture["issuer"]);
        assert_eq!(c["aud"], json!([grants::CLIENT]));
        assert!(c["sub"].as_str().unwrap().parse::<i64>().unwrap() > 0);
        assert!((299..=301).contains(&(c["exp"].as_i64().unwrap() - c["iat"].as_i64().unwrap())));
    }
    assert_eq!(ic["sub"], ac["sub"]);
    assert_eq!(
        ic["at_hash"],
        B64.encode(&Sha256::digest(access.as_bytes())[..16])
    );
    let keys = crate::common::fixture_keyset();
    assert!(
        setjoin_identity::session::Session::verify(access, Some(&keys), None, "mailserver")
            .is_none()
    );
    assert!(
        setjoin_identity::session::Session::verify(id, Some(&keys), None, "mailserver").is_none()
    );
}

#[tokio::test]
async fn bundled_inventory_serves_the_provider_lifecycle() {
    let _serial = SERIAL.lock().await;
    let mut env = grants::Env::start(true).await.unwrap();
    let result = async {
        let issued = tokens::fresh(&env).await?;
        for route in ["discovery", "metadata", "keys"] {
            documents::check(&env, route, "success").await?;
        }
        tokens::profile(&env, &issued, true).await?;
        for route in ["oauth_namespace", "gateway_oauth_mux", "authorize_mux"] {
            mux::check(&env, route, "success").await?;
        }
        tokens::revoke(&env, &issued).await?;
        tokens::profile(&env, &issued, false).await?;
        env.restart().await?;
        tokens::profile(&env, &issued, false).await?;
        Ok::<(), Err>(())
    }
    .await;
    env.close().await.unwrap();
    result.unwrap();
}

#[tokio::test]
async fn userinfo_rejects_multiple_bearer_token_methods() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let env = grants::Env::start(false).await?;
    let result = async {
        let issued = tokens::fresh(&env).await?;
        let bearer = format!("Bearer {}", issued.access);
        let headers = [
            ("authorization", bearer.as_str()),
            ("content-type", "application/x-www-form-urlencoded"),
        ];
        for (method, path, payload) in [
            ("GET", "/userinfo?access%5Ftoken=other", ""),
            ("POST", "/userinfo", "access_token=other"),
        ] {
            let mut expected = grants::plain(400, "multiple access token methods");
            expected.1["www-authenticate"] =
                json!(r#"Bearer realm="authserver", error="invalid_request""#);
            env.send(method, path, payload.into(), &headers)
                .await?
                .verify(expected)?;
        }
        tokens::profile(&env, &issued, true).await
    }
    .await;
    env.close().await?;
    result
}

#[tokio::test]
async fn provider_rejects_query_tokens_before_rotation_or_revocation() -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let env = grants::Env::start(false).await?;
    let result = async {
        let issued = tokens::fresh(&env).await?;
        let form = ("content-type", "application/x-www-form-urlencoded");
        let client = format!("client_id={}", grants::CLIENT);
        env.send(
            "POST",
            &format!("/oauth/token?refresh%5Ftoken={}", issued.refresh),
            format!("grant_type=refresh_token&{client}"),
            &[form],
        )
        .await?
        .verify(tokens::oauth_error(
            true,
            "invalid_request",
            "error parsing form",
        ))?;
        env.send(
            "POST",
            &format!("/oauth/introspect?token={}", issued.access),
            String::new(),
            &[form],
        )
        .await?
        .verify(tokens::challenge(
            "Basic",
            "ErrorType=invalid_request Description=cannot parse form Parent=invalid request body",
        ))?;
        env.send(
            "POST",
            &format!("/revoke?token={}", issued.access),
            client,
            &[form],
        )
        .await?
        .verify(tokens::oauth_error(
            false,
            "invalid_request",
            "unable to parse request",
        ))?;
        tokens::profile(&env, &issued, true).await?;
        tokens::revoke(&env, &issued).await
    }
    .await;
    env.close().await?;
    result
}

#[tokio::test]
async fn malformed_provider_requests_preserve_grants_and_tokens() -> Result<(), Err> {
    use crate::common::factors;
    use grants::plain;
    use tokens::challenge;

    let _serial = SERIAL.lock().await;
    let env = grants::Env::start(false).await?;
    let result = async {
        let session = grants::session(&env,false).await?;
        let form = ("content-type","application/x-www-form-urlencoded");
        for path in ["/oauth/token", "/oauth/introspect", "/revoke"] {
            for method in ["GET", "HEAD", "PUT", "PATCH"] {
                let target = format!("{path}?field=%GG");
                let reply = request(env.auth.addr, method, &target, String::new(), &[form]).await?;
                let mut expected = plain(405, "Method Not Allowed");
                expected.1["allow"] = json!("POST");
                if path == "/oauth/token" {
                    expected.1["cache-control"] = json!("no-store");
                    expected.1["pragma"] = json!("no-cache");
                }
                if method == "HEAD" {
                    expected.1["content-length"] = json!("19");
                    expected.2 = json!("");
                }
                factors::verify(path, reply, expected)?;
            }
        }
        for (path, expected) in [
            ("/userinfo", challenge("Bearer","access token missing")),
            ("/oauth/introspect", challenge("Basic","ErrorType=invalid_request Description=cannot parse form Parent=invalid request body")),
            ("/end_session", plain(500,"ErrorType=invalid_request Description=error parsing form Parent=invalid request body")),
            ("/revoke", tokens::oauth_error(false,"invalid_request","unable to parse request")),
            ("/oauth/token", tokens::oauth_error(true,"invalid_request","error parsing form")),
        ] {
            env.send("POST",path,"field=%GG".into(),&[form]).await?.verify(expected)?;
        }
        env.send("POST","/oauth/introspect?token=query","token=form".into(),&[form]).await?
            .verify(challenge("Basic","ErrorType=invalid_request Description=cannot parse form Parent=duplicate parameter"))?;
        // The HTTP admission limit runs before the form decoder and attempt recorder.
        let large = env.send("POST","/oauth/introspect","x".repeat((1<<20)+1),&[form]).await?;
        factors::verify("/oauth/introspect",large.reply,factors::oversized())?;
        setjoin_conformance::check::same("oversized form stores",&large.wanted,&large.after)?;
        for value in ["Bearer", "Bearer session"] {
            env.send("POST","/oauth/introspect","token=fixture".into(),&[form,("authorization",value)]).await?
                .verify(challenge("Basic","ErrorType=invalid_client Parent=no client credentials provided"))?;
        }
        for (path, expected) in [
            ("/oauth/token", tokens::oauth_error(true, "invalid_client", "invalid basic auth header")),
            ("/revoke", tokens::oauth_error(false, "invalid_client", "invalid basic auth header")),
            ("/oauth/introspect", challenge("Basic", "ErrorType=invalid_client Parent=invalid basic auth header")),
        ] {
            env.send("POST", path, "grant_type=refresh_token".into(), &[form, ("authorization", "Basic !")])
                .await?
                .verify(expected)?;
        }
        let auth=("authorization",session.as_str());
        for (query,reason) in [("id=%GG","invalid authorization callback"),("id=absent","auth request not found")] {
            env.send("GET",&format!("/authorize/callback?{query}"),String::new(),&[auth]).await?
                .verify(plain(400,reason))?;
        }
        for (method,path,payload) in [
            ("GET","/auth/oidc/op/complete?id=%GG",""),
            ("POST","/auth/oidc/op/complete","id=%GG"),
            ("POST","/auth/oidc/op/complete?id=query","id=form"),
        ] {
            env.send(method,path,payload.into(),&[form,auth]).await?
                .verify(factors::problem(400,"","Invalid authorization request"))?;
        }
        Ok::<(),Err>(())
    }.await;
    env.close().await?;
    result
}

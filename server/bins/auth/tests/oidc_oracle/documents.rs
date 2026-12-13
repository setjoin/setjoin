//! Independent OIDC discovery and OAuth metadata documents.
use super::*;

pub(super) async fn public(route: &str, kind: &str) -> Result<(), Err> {
    let _serial = SERIAL.lock().await;
    let mounts: &[bool] = if matches!(kind, "post" | "preflight") {
        &[false]
    } else {
        &[false, true]
    };
    for &mount in mounts {
        let env = grants::Env::start(mount).await?;
        let result = check(&env, route, kind).await;
        env.close().await?;
        result?;
    }
    Ok(())
}

fn document(route: &str) -> Result<String, Err> {
    let endpoint = |path: &str| format!("{ISSUER}/{path}");
    let grants = json!(["authorization_code", "refresh_token"]);
    let clients = json!(["none", "client_secret_basic", "client_secret_post"]);
    let mut doc = json!({
        "issuer":ISSUER,"authorization_endpoint":endpoint("authorize"),"token_endpoint":endpoint("oauth/token"),
        "introspection_endpoint":endpoint("oauth/introspect"),"revocation_endpoint":endpoint("revoke"),
        "jwks_uri":endpoint("keys"),"userinfo_endpoint":endpoint("userinfo"),
        "response_types_supported":["code"],"grant_types_supported":grants,
        "acr_values_supported":["aal1","aal2"],"code_challenge_methods_supported":["S256"],
        "introspection_endpoint_auth_methods_supported":["client_secret_basic"]
    });
    match route {
        "metadata" => {
            doc["token_endpoint_auth_methods_supported"] =
                json!(["client_secret_basic", "client_secret_post", "none"]);
            doc["revocation_endpoint_auth_methods_supported"] =
                json!(["client_secret_basic", "client_secret_post"]);
            doc["scopes_supported"] = json!(["openid", "profile", "email", "offline_access"]);
            doc["claims_supported"] = json!([
                "sub",
                "email",
                "email_verified",
                "name",
                "acr",
                "amr",
                "iss",
                "aud",
                "exp",
                "iat"
            ]);
            let order = [
                "issuer",
                "authorization_endpoint",
                "token_endpoint",
                "introspection_endpoint",
                "revocation_endpoint",
                "jwks_uri",
                "userinfo_endpoint",
                "scopes_supported",
                "response_types_supported",
                "grant_types_supported",
                "token_endpoint_auth_methods_supported",
                "introspection_endpoint_auth_methods_supported",
                "revocation_endpoint_auth_methods_supported",
                "code_challenge_methods_supported",
                "acr_values_supported",
                "claims_supported",
            ];
            let fields = order
                .iter()
                .map(|name| format!(r#""{name}":{}"#, doc[*name]))
                .collect::<Vec<_>>();
            Ok(format!("{{{}}}\n", fields.join(",")))
        }
        "discovery" => {
            doc["end_session_endpoint"] = json!(endpoint("end_session"));
            doc["token_endpoint_auth_methods_supported"] = clients.clone();
            doc["revocation_endpoint_auth_methods_supported"] = clients;
            doc["subject_types_supported"] = json!(["public"]);
            doc["request_uri_parameter_supported"] = json!(false);
            for key in [
                "id_token_signing_alg_values_supported",
                "introspection_endpoint_auth_signing_alg_values_supported",
                "revocation_endpoint_auth_signing_alg_values_supported",
            ] {
                doc[key] = json!(["RS256"]);
            }
            doc["scopes_supported"] = json!([
                "openid",
                "profile",
                "email",
                "phone",
                "address",
                "offline_access"
            ]);
            doc["claims_supported"] = json!([
                "sub",
                "aud",
                "exp",
                "iat",
                "iss",
                "auth_time",
                "nonce",
                "acr",
                "amr",
                "c_hash",
                "at_hash",
                "act",
                "scopes",
                "client_id",
                "azp",
                "preferred_username",
                "name",
                "family_name",
                "given_name",
                "locale",
                "email",
                "email_verified",
                "phone_number",
                "phone_number_verified"
            ]);
            Ok(doc.to_string())
        }
        "keys" => {
            let key = public_key()?;
            let fields = ["use", "kty", "kid", "alg", "n", "e"]
                .map(|name| format!(r#""{name}":{}"#, key[name]));
            Ok(format!("{{\"keys\":[{{{}}}]}}\n", fields.join(",")))
        }
        _ => Err("unknown public route".into()),
    }
}

pub(super) async fn check(env: &grants::Env, route: &str, kind: &str) -> Result<(), Err> {
    let path = match route {
        "discovery" => "/.well-known/openid-configuration",
        "metadata" => "/.well-known/oauth-authorization-server",
        "keys" => "/keys",
        _ => return Err("unknown document".into()),
    };
    let method = if kind == "preflight" {
        "OPTIONS"
    } else if kind == "post" {
        "POST"
    } else if kind == "head" {
        "HEAD"
    } else {
        "GET"
    };
    let hs = if kind == "cors" {
        vec![("origin", "https://auth.idfed1.test")]
    } else if kind == "cors-denied" {
        vec![("origin", "https://foreign.invalid")]
    } else if kind == "preflight" {
        vec![
            ("origin", "https://auth.idfed1.test"),
            ("access-control-request-method", "POST"),
            (
                "access-control-request-headers",
                "authorization,content-type",
            ),
        ]
    } else if kind == "cross-tenant" {
        vec![("authorization", "Bearer foreign"), ("x-user-id", "9999")]
    } else if kind == "invalid-input" {
        vec![("authorization", "Bearer broken")]
    } else {
        vec![]
    };
    let body = if kind == "invalid-input" { "{" } else { "" };
    let exchange = env.send(method, path, body.to_owned(), &hs).await?;
    if kind == "preflight" {
        return exchange.verify((
            204,
            json!({"vary":"Origin, Access-Control-Request-Method, Access-Control-Request-Headers",
            "access-control-allow-origin":ISSUER,"access-control-allow-methods":"POST",
            "access-control-allow-headers":"authorization,content-type"}),
            json!(""),
        ));
    }
    let mut headers = json!({"content-type":"application/json"});
    if route == "metadata" {
        headers["cache-control"] = json!("no-store")
    } else {
        headers["vary"] = json!("Origin")
    }
    let mut doc = document(route)?;
    match kind {
        "head" => {
            headers["content-length"] = json!(doc.len().to_string());
            doc.clear();
        }
        "cors" => {
            headers["access-control-allow-origin"] = json!(ISSUER);
            headers["access-control-expose-headers"] = json!("Location, Content-Length");
        }
        "success" | "invalid-input" | "cross-tenant" | "post" | "cors-denied" => {}
        _ => return Err("unknown document scenario".into()),
    }
    exchange.verify((200, headers, json!(doc)))
}

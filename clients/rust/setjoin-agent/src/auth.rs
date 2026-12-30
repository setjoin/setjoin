use crate::config::{
    normalize_server_url, now_epoch_secs, oauth_url, save_session, AuthKind, SessionConfig,
};
use crate::error::CliError;
use crate::http::{HttpClient, HttpResponse};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use rand::Rng;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::HashMap;
use std::io::Write;
use std::path::Path;
use std::time::Duration;
use tiny_http::{Header, Response, Server, StatusCode};

const DEFAULT_OAUTH_CLIENT_ID: &str = "setjoin-agent-cli";

#[derive(Deserialize)]
struct ProtectedResourceMeta {
    resource: String,
    authorization_servers: Vec<String>,
}

#[derive(Deserialize)]
struct AuthServerMeta {
    issuer: String,
    authorization_endpoint: String,
    token_endpoint: String,
}

impl AuthServerMeta {
    fn endpoints(
        &self,
        issuer: &str,
        require_https: bool,
    ) -> Result<(url::Url, url::Url), CliError> {
        if self.issuer != issuer {
            return Err(CliError::Auth("OAuth issuer mismatch".into()));
        }
        Ok((
            oauth_url(&self.authorization_endpoint, require_https)?,
            oauth_url(&self.token_endpoint, require_https)?,
        ))
    }
}

#[derive(Deserialize)]
struct OAuthTokenResp {
    access_token: String,
    token_type: Option<String>,
    expires_in: Option<u64>,
    refresh_token: Option<String>,
    scope: Option<String>,
}

impl OAuthTokenResp {
    fn parse(body: &[u8]) -> Result<Self, CliError> {
        let token: Self = serde_json::from_slice(body)?;
        if token.access_token.trim().is_empty()
            || token
                .refresh_token
                .as_ref()
                .is_some_and(|s| s.trim().is_empty())
            || token
                .token_type
                .as_ref()
                .is_some_and(|s| !s.eq_ignore_ascii_case("Bearer"))
        {
            return Err(CliError::Auth("invalid OAuth token response".into()));
        }
        Ok(token)
    }
}

pub fn pkce_verifier() -> String {
    let mut bytes = [0u8; 48];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn pkce_challenge_s256(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub fn random_state() -> String {
    let mut bytes = [0u8; 24];
    rand::rng().fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn login_with_token(
    http: &HttpClient,
    cfg_path: Option<&Path>,
    server: &str,
    token: &str,
) -> Result<Value, CliError> {
    let base = normalize_server_url(server)?;
    let trimmed_tok = token.trim();
    if !trimmed_tok.starts_with("sja_") || trimmed_tok.len() < 8 {
        return Err(CliError::Auth(
            "personal token must be a valid sja_... secret".into(),
        ));
    }

    let me_url = format!("{base}/api/v1/agent/me");
    let bearer = format!("Bearer {trimmed_tok}");
    let resp = http.request("GET", &me_url, &[("Authorization", &bearer)], None)?;
    if resp.status != 200 {
        return Err(CliError::Api {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }

    let me: Value = serde_json::from_slice(&resp.body)?;
    if !me.is_object() {
        return Err(CliError::Auth("invalid identity response".into()));
    }
    let scopes = extract_scopes(&me);
    let session = SessionConfig {
        server_url: base.clone(),
        auth_kind: AuthKind::Token,
        access_token: trimmed_tok.to_owned(),
        refresh_token: None,
        client_id: me
            .get("clientId")
            .and_then(Value::as_str)
            .map(str::to_owned),
        resource: Some(format!("{base}/mcp")),
        token_endpoint: None,
        expires_at_epoch_secs: None,
        scopes: scopes.clone(),
    };

    if let Some(p) = cfg_path {
        save_session(p, &session)?;
    }

    Ok(json!({
        "status": "authenticated",
        "auth_kind": "token",
        "server_url": base,
        "grant_id": me.get("grantId").cloned().unwrap_or(Value::Null),
        "client_id": me.get("clientId").cloned().unwrap_or(Value::Null),
        "scopes": scopes,
        "config_path": cfg_path.map(|p| p.display().to_string()),
    }))
}

pub struct OAuthLoginParams<'a> {
    pub server: &'a str,
    pub client_id: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub no_browser: bool,
    pub redirect_port: u16,
}

pub fn login_with_oauth(
    http: &HttpClient,
    cfg_path: Option<&Path>,
    params: OAuthLoginParams<'_>,
) -> Result<Value, CliError> {
    let base = normalize_server_url(params.server)?;
    let client_id = params
        .client_id
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OAUTH_CLIENT_ID);

    let (resource, mut auth_url, token_endpoint) = discover_oauth(http, &base)?;

    let listener = Server::http(("127.0.0.1", params.redirect_port)).map_err(|e| {
        CliError::Auth(format!(
            "failed to bind loopback OAuth callback listener: {e}"
        ))
    })?;
    let bound_port = listener
        .server_addr()
        .to_ip()
        .ok_or_else(|| CliError::Auth("loopback listener missing IP address".into()))?
        .port();
    let redirect_uri = format!("http://127.0.0.1:{bound_port}/callback");

    let verifier = pkce_verifier();
    let challenge = pkce_challenge_s256(&verifier);
    let state = random_state();

    {
        let mut qp = auth_url.query_pairs_mut();
        qp.append_pair("response_type", "code")
            .append_pair("client_id", client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("resource", &resource)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state);
        if let Some(sc) = params.scope.map(str::trim).filter(|s| !s.is_empty()) {
            qp.append_pair("scope", sc);
        }
    }

    let auth_url_str = auth_url.to_string();
    {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "AUTHORIZE_URL={auth_url_str}");
        let _ = stderr.flush();
    }
    if !params.no_browser {
        let _ = open_browser(&auth_url_str);
    }

    let code = wait_for_oauth_callback(&listener, &state)?;

    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", &code)
        .append_pair("redirect_uri", &redirect_uri)
        .append_pair("client_id", client_id)
        .append_pair("resource", &resource)
        .append_pair("code_verifier", &verifier)
        .finish();

    let tok_resp = http.request(
        "POST",
        token_endpoint.as_str(),
        &[("Accept", "application/json")],
        Some(("application/x-www-form-urlencoded", form.as_bytes())),
    )?;
    if tok_resp.status != 200 {
        return Err(CliError::Api {
            status: tok_resp.status,
            body: String::from_utf8_lossy(&tok_resp.body).into_owned(),
        });
    }

    let tok = OAuthTokenResp::parse(&tok_resp.body)?;
    let scopes: Vec<String> = tok
        .scope
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let expires_at = tok
        .expires_in
        .map(|secs| now_epoch_secs().saturating_add(secs));

    let session = SessionConfig {
        server_url: base.clone(),
        auth_kind: AuthKind::Oauth,
        access_token: tok.access_token,
        refresh_token: tok.refresh_token,
        client_id: Some(client_id.to_owned()),
        resource: Some(resource.clone()),
        token_endpoint: Some(token_endpoint.into()),
        expires_at_epoch_secs: expires_at,
        scopes: scopes.clone(),
    };

    if let Some(p) = cfg_path {
        save_session(p, &session)?;
    }

    Ok(json!({
        "status": "authenticated",
        "auth_kind": "oauth",
        "server_url": base,
        "client_id": client_id,
        "resource": resource,
        "scopes": scopes,
        "expires_at_epoch_secs": expires_at,
        "config_path": cfg_path.map(|p| p.display().to_string()),
    }))
}

pub fn refresh_session(
    http: &HttpClient,
    cfg_path: Option<&Path>,
    session: &mut SessionConfig,
) -> Result<(), CliError> {
    if session.auth_kind != AuthKind::Oauth {
        return Err(CliError::Auth(
            "cannot refresh a personal sja_... token; run `setjoin-agent login`".into(),
        ));
    }
    let refresh_tok = session
        .refresh_token
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CliError::Auth("session has no refresh_token".into()))?;
    let client_id = session
        .client_id
        .as_deref()
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_OAUTH_CLIENT_ID);
    let base = normalize_server_url(&session.server_url)?;
    let resource = session
        .resource
        .clone()
        .unwrap_or_else(|| format!("{base}/mcp"));
    let token_endpoint = session
        .token_endpoint
        .clone()
        .unwrap_or_else(|| format!("{base}/api/v1/agent/oauth/token"));
    let token_endpoint = oauth_url(&token_endpoint, base.starts_with("https://"))?;

    let form = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("grant_type", "refresh_token")
        .append_pair("refresh_token", refresh_tok)
        .append_pair("client_id", client_id)
        .append_pair("resource", &resource)
        .finish();

    let resp = http.request(
        "POST",
        token_endpoint.as_str(),
        &[("Accept", "application/json")],
        Some(("application/x-www-form-urlencoded", form.as_bytes())),
    )?;
    if resp.status != 200 {
        return Err(CliError::Api {
            status: resp.status,
            body: String::from_utf8_lossy(&resp.body).into_owned(),
        });
    }

    let tok = OAuthTokenResp::parse(&resp.body)?;
    let mut next = session.clone();
    next.access_token = tok.access_token;
    if let Some(rt) = tok.refresh_token {
        next.refresh_token = Some(rt);
    }
    next.expires_at_epoch_secs = tok
        .expires_in
        .map(|secs| now_epoch_secs().saturating_add(secs));
    if let Some(sc) = tok.scope {
        next.scopes = sc.split_whitespace().map(str::to_owned).collect();
    }

    if let Some(p) = cfg_path {
        save_session(p, &next)?;
    }
    *session = next;
    Ok(())
}

pub struct AuthedClient {
    pub http: HttpClient,
    pub session: SessionConfig,
    pub cfg_path: Option<std::path::PathBuf>,
}

impl AuthedClient {
    pub fn request(
        &mut self,
        method: &str,
        path_and_query: &str,
        extra_headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
    ) -> Result<HttpResponse, CliError> {
        if self.session.auth_kind == AuthKind::Oauth {
            if let Some(exp) = self.session.expires_at_epoch_secs {
                if now_epoch_secs().saturating_add(30) >= exp
                    && self.session.refresh_token.is_some()
                {
                    refresh_session(&self.http, self.cfg_path.as_deref(), &mut self.session)?;
                }
            }
        }

        let url = format!("{}{}", self.session.server_url, path_and_query);
        let resp = self.send_once(method, &url, extra_headers, body)?;
        if resp.status == 401
            && self.session.auth_kind == AuthKind::Oauth
            && self.session.refresh_token.is_some()
        {
            refresh_session(&self.http, self.cfg_path.as_deref(), &mut self.session)?;
            return self.send_once(method, &url, extra_headers, body);
        }
        Ok(resp)
    }

    fn send_once(
        &self,
        method: &str,
        url: &str,
        extra_headers: &[(&str, &str)],
        body: Option<(&str, &[u8])>,
    ) -> Result<HttpResponse, CliError> {
        let bearer = format!("Bearer {}", self.session.access_token);
        let mut headers: Vec<(&str, &str)> = Vec::with_capacity(extra_headers.len() + 1);
        headers.push(("Authorization", &bearer));
        headers.extend_from_slice(extra_headers);
        self.http.request(method, url, &headers, body)
    }
}

fn discover_oauth(
    http: &HttpClient,
    base: &str,
) -> Result<(String, url::Url, url::Url), CliError> {
    let prm_urls = [
        format!("{base}/.well-known/oauth-protected-resource/mcp"),
        format!("{base}/.well-known/oauth-protected-resource"),
    ];
    let mut prm: Option<ProtectedResourceMeta> = None;
    for url in prm_urls {
        let resp = http.request("GET", &url, &[("Accept", "application/json")], None)?;
        if resp.status == 200 {
            prm = Some(serde_json::from_slice(&resp.body)?);
            break;
        }
        if resp.status == 403 {
            return Err(CliError::Api {
                status: resp.status,
                body: String::from_utf8_lossy(&resp.body).into_owned(),
            });
        }
    }
    let prm = prm.ok_or_else(|| {
        CliError::Auth("server did not return RFC 9728 protected-resource metadata".into())
    })?;
    if prm.resource != format!("{base}/mcp") {
        return Err(CliError::Auth("OAuth resource mismatch".into()));
    }
    let auth_server = prm.authorization_servers.first().ok_or_else(|| {
        CliError::Auth("protected-resource metadata missing authorization_servers".into())
    })?;

    let require_https = base.starts_with("https://");
    let parsed_as = oauth_url(auth_server, require_https)?;
    if parsed_as.query().is_some() {
        return Err(CliError::Auth("invalid OAuth issuer URL".into()));
    }
    let as_origin = parsed_as.origin().ascii_serialization();
    let as_path = parsed_as.path().trim_end_matches('/');
    let mut candidates = Vec::new();
    if as_path.is_empty() || as_path == "/" {
        candidates.push(format!(
            "{as_origin}/.well-known/oauth-authorization-server"
        ));
    } else {
        candidates.push(format!(
            "{as_origin}/.well-known/oauth-authorization-server{as_path}"
        ));
        candidates.push(format!(
            "{as_origin}{as_path}/.well-known/oauth-authorization-server"
        ));
    }

    for url in candidates {
        let resp = http.request("GET", &url, &[("Accept", "application/json")], None)?;
        if resp.status == 200 {
            let meta: AuthServerMeta = serde_json::from_slice(&resp.body)?;
            let (authorization, token) = meta.endpoints(auth_server, require_https)?;
            return Ok((prm.resource, authorization, token));
        }
    }

    Err(CliError::Auth(
        "failed to fetch RFC 8414 OAuth authorization server metadata".into(),
    ))
}

fn wait_for_oauth_callback(server: &Server, expected_state: &str) -> Result<String, CliError> {
    let deadline = std::time::Instant::now() + Duration::from_secs(300);
    while std::time::Instant::now() < deadline {
        match server.recv_timeout(Duration::from_millis(200)) {
            Ok(Some(req)) => {
                let raw_url = req.url();
                let parsed = url::Url::parse(&format!("http://127.0.0.1{raw_url}"))
                    .map_err(|e| CliError::Auth(format!("malformed callback URL: {e}")))?;
                if parsed.path() != "/callback" {
                    let _ = req.respond(Response::from_string("Not found").with_status_code(404));
                    continue;
                }
                let qp: HashMap<String, String> = parsed
                    .query_pairs()
                    .map(|(k, v)| (k.into_owned(), v.into_owned()))
                    .collect();
                if let Some(err) = qp.get("error") {
                    let desc = qp.get("error_description").cloned().unwrap_or_default();
                    let _ = req.respond(
                        Response::from_string("Authorization denied. You may close this tab.")
                            .with_status_code(400),
                    );
                    return Err(CliError::Auth(format!("OAuth error {err}: {desc}")));
                }
                let got_state = qp.get("state").map(String::as_str).unwrap_or("");
                if got_state != expected_state {
                    let _ =
                        req.respond(Response::from_string("State mismatch.").with_status_code(400));
                    return Err(CliError::Auth(
                        "OAuth state mismatch on loopback callback".into(),
                    ));
                }
                let Some(code) = qp.get("code").filter(|s| !s.is_empty()).cloned() else {
                    let _ = req.respond(
                        Response::from_string("Missing authorization code.").with_status_code(400),
                    );
                    return Err(CliError::Auth(
                        "missing authorization code in loopback callback".into(),
                    ));
                };
                let mut resp = Response::from_string(
                    r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Setjoin authorization complete</title>
<style>
body { margin: 0; font: 1rem/1.5 system-ui, sans-serif; color: #20212a; background: #fff; }
main { max-width: 32rem; margin: 8vh auto; padding: 0 20px; overflow-wrap: anywhere; }
h1 { font-size: 1.5rem; line-height: 1.25; margin: 0 0 16px; }
</style>
</head>
<body>
<main>
<h1>Setjoin authorization complete</h1>
<p>You may close this tab.</p>
</main>
</body>
</html>"#,
                )
                .with_status_code(StatusCode(200));
                if let Ok(hdr) = Header::from_bytes(b"Content-Type", b"text/html; charset=utf-8") {
                    resp.add_header(hdr);
                }
                let _ = req.respond(resp);
                return Ok(code);
            }
            Ok(None) => {}
            Err(e) => return Err(CliError::Io(e)),
        }
    }
    Err(CliError::Auth(
        "timed out waiting for OAuth browser callback".into(),
    ))
}

fn validate_browser_url(raw: &str) -> Result<String, CliError> {
    Ok(oauth_url(raw, false)?.into())
}

fn open_browser(url: &str) -> Result<(), CliError> {
    let validated = validate_browser_url(url)?;
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(&validated).spawn()?;
    }
    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(&validated)
            .spawn()?;
    }
    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("rundll32.exe")
            .args(["url.dll,FileProtocolHandler", &validated])
            .spawn()?;
    }
    Ok(())
}

fn extract_scopes(me: &Value) -> Vec<String> {
    me.get("scopes")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::{validate_browser_url, AuthServerMeta};

    #[test]
    fn oauth_metadata_checks_both_endpoints_before_browser_login() {
        let issuer = "https://id.example";
        let valid = "https://id.example/endpoint";
        for bad in [
            "http://localhost/token",
            "http://id.example/token",
            "https:///token",
            "https://user@id.example/token",
        ] {
            for (authorization, token) in [(bad, valid), (valid, bad)] {
                let meta = AuthServerMeta {
                    issuer: issuer.into(),
                    authorization_endpoint: authorization.into(),
                    token_endpoint: token.into(),
                };
                assert!(meta.endpoints(issuer, true).is_err());
            }
        }
    }

    #[test]
    fn validate_browser_url_preserves_oauth_query_ampersands_and_blocks_unsafe_schemes() {
        let ok_url = "https://mail.example/agent/oauth/authorize?client_id=cli&redirect_uri=http%3A%2F%2F127.0.0.1%3A4100%2Fcallback&state=abc&code_challenge=xyz";
        let validated = validate_browser_url(ok_url).expect("valid https url");
        assert!(validated.contains("&redirect_uri="));
        assert!(validated.contains("&state=abc"));

        assert!(validate_browser_url("file:///C:/Windows/System32/calc.exe").is_err());
        assert!(validate_browser_url("javascript:alert(1)").is_err());
        assert!(validate_browser_url("ms-msdt:/id").is_err());
        assert!(validate_browser_url("https://mail.example/a\r\n&calc").is_err());
    }
}

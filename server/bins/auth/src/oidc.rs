//! Thin OP HTTP adapter. The profile/store live in the Identity domain.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use setjoin_http_wire::html_escape;
use setjoin_identity::issuance::form;
use setjoin_identity::oidc;
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

fn unix_seconds(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn reauth_reason(
    auth_time: i64,
    prompt: &str,
    max_age: Option<i64>,
    created_at: Option<i64>,
    now: i64,
) -> Option<&'static str> {
    // max_age=0 is equivalent to prompt=login. Both consent steps check the
    // same request creation second. A silent request has no fresh login yet.
    if (max_age == Some(0) || prompt.split(' ').any(|p| p == "login"))
        && created_at.is_none_or(|created| created <= 0 || auth_time < created)
    {
        return Some("fresh authentication required");
    }
    let limit = max_age.filter(|&age| age != 0)?;
    if limit < 0 || auth_time <= 0 || now <= 0 || now.saturating_sub(auth_time) > limit {
        return Some("authentication age exceeds max_age");
    }
    None
}

// Pending requests have no response mode field. Only admit code flows that
// can be completed in query mode, including any deferred callback errors.
fn code_response_mode_error(mode: &str, redirect: &str, state: &str) -> Option<String> {
    if matches!(mode, "" | "query") {
        return None;
    }
    Some(oidc::query_response(
        redirect,
        &[
            ("error", "invalid_request"),
            ("error_description", "unsupported response_mode"),
            ("state", state),
        ],
        mode == "fragment",
    ))
}

async fn request_form(req: &mut Request<Body>) -> Result<BTreeMap<String, String>, &'static str> {
    let mut fields = form(req.uri().query().unwrap_or("").as_bytes())?;
    // RFC 6749 §§2.3.1, 4.1.3, 6, RFC 7662 §2.1 and RFC 7009 §2.1
    // require these parameters in the form body. Check decoded names before merging.
    let body_only: &[&str] = match req.uri().path() {
        "/oauth/token" => &[
            "grant_type",
            "client_id",
            "client_secret",
            "client_assertion",
            "client_assertion_type",
            "code",
            "code_verifier",
            "redirect_uri",
            "refresh_token",
            "scope",
        ],
        "/oauth/introspect" | "/revoke" => super::issuance::TOKEN_FORM_FIELDS,
        _ => &[],
    };
    let misplaced = body_only.iter().any(|name| fields.contains_key(*name));
    if matches!(*req.method(), Method::POST | Method::PUT | Method::PATCH)
        && req
            .headers()
            .get("content-type")
            .and_then(|s| s.to_str().ok())
            .is_some_and(|s| {
                s.split(';')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .eq_ignore_ascii_case("application/x-www-form-urlencoded")
            })
    {
        let raw = setjoin_http_wire::input::read_body(req, 1 << 20)
            .await
            .map_err(|_| "invalid request body")?;
        for (key, value) in form(&raw)? {
            if fields.insert(key, value).is_some() {
                return Err("duplicate parameter");
            }
        }
    }
    if misplaced {
        return Err("invalid request body");
    }
    Ok(fields)
}

fn basic(req: &Request<Body>) -> Result<Option<(String, String)>, ()> {
    let Some(header) = req.headers().get("authorization") else {
        return Ok(None);
    };
    let Some((scheme, value)) = header.to_str().map_err(|_| ())?.split_once(' ') else {
        return Ok(None);
    };
    if !scheme.eq_ignore_ascii_case("Basic") {
        return Ok(None);
    }
    let raw = STANDARD.decode(value).map_err(|_| ())?;
    let text = std::str::from_utf8(&raw).map_err(|_| ())?;
    let (id, secret) = text.split_once(':').ok_or(())?;
    let decode = setjoin_http_wire::query::decode_query_component_strict;
    Ok(Some((decode(id)?, decode(secret)?)))
}

impl AuthServer {
    pub(super) fn oidc_bare_oauth(&self, req: &Request<Body>) -> Response<Body> {
        let location = format!(
            "/oauth/{}",
            req.uri()
                .query()
                .map(|s| format!("?{s}"))
                .unwrap_or_default()
        );
        let mut r = Response::builder()
            .status(307)
            .header("location", &location);
        let text = if matches!(req.method(), &Method::GET | &Method::HEAD) {
            r = r.header("content-type", "text/html; charset=utf-8");
            format!(
                "<a href=\"{}\">Temporary Redirect</a>.\n\n",
                location.replace('&', "&amp;").replace('"', "&#34;")
            )
        } else {
            String::new()
        };
        finish_response(
            r,
            body(if req.method() == Method::HEAD {
                String::new()
            } else {
                text
            }),
        )
    }
    fn oidc_finish(&self, req: &Request<Body>, mut reply: Response<Body>) -> Response<Body> {
        // RFC 9110 §15.5.2 and RFC 6749 §5.2 require a challenge on 401.
        if reply.status() == 401 {
            let challenge = match req.uri().path() {
                "/userinfo" => Some("Bearer realm=\"authserver\""),
                "/oauth/token" | "/oauth/introspect" | "/revoke" => {
                    Some("Basic realm=\"authserver\"")
                }
                _ => None,
            };
            if let Some(value) = challenge {
                reply.headers_mut().insert(
                    "www-authenticate",
                    hyper::header::HeaderValue::from_static(value),
                );
            }
        }
        self.oidc_cors(req, reply)
    }
    fn oidc_error(error: oidc::OAuthError) -> Response<Body> {
        let reply = Response::builder()
            .status(error.status())
            .header("content-type", "application/json");
        finish_response(reply, body(error.wire()))
    }
    /// RFC 6749 §5.1 (owner-approved security fix 2026-11-05, #523): token
    /// responses, errors included, must never be cached.
    pub(super) async fn oidc_oauth(&self, req: Request<Body>) -> Response<Body> {
        if !self.config.oidc_enabled {
            return Self::not_found();
        }
        if req.method() == Method::OPTIONS
            && req.headers().contains_key("access-control-request-method")
        {
            return self.oidc_cors(&req, Response::new(body("")));
        }
        let token_endpoint = req.uri().path() == "/oauth/token";
        let mut reply = self.oidc_oauth_with_admission(req).await;
        if token_endpoint {
            reply.headers_mut().insert(
                "cache-control",
                hyper::header::HeaderValue::from_static("no-store"),
            );
            reply.headers_mut().insert(
                "pragma",
                hyper::header::HeaderValue::from_static("no-cache"),
            );
        }
        reply
    }
    async fn oidc_oauth_with_admission(&self, req: Request<Body>) -> Response<Body> {
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return *reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return *reply,
        };
        let reply = boxed(|| self.oidc_oauth_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn oidc_oauth_admitted(&self, mut req: Request<Body>) -> Response<Body> {
        let method = req.method().clone();
        // RFC 6749 §3.2, RFC 7662 §2.1 and RFC 7009 §2.1 require POST.
        if method != Method::POST
            && matches!(
                req.uri().path(),
                "/oauth/token" | "/oauth/introspect" | "/revoke"
            )
        {
            return self.oidc_finish(&req, Self::mux_reply(&req, Some("POST")));
        }
        let mut fields = match request_form(&mut req).await {
            Ok(fields) => fields,
            Err(error) => {
                let reply = match req.uri().path() {
                    "/userinfo" => Self::oidc_plain(401, "access token missing"),
                    "/oauth/introspect" => Self::oidc_plain(
                        401,
                        &format!(
                        "ErrorType=invalid_request Description=cannot parse form Parent={error}"
                    ),
                    ),
                    "/end_session" => Self::oidc_plain(
                        500,
                        &format!(
                        "ErrorType=invalid_request Description=error parsing form Parent={error}"
                    ),
                    ),
                    "/revoke" => Self::oidc_error(oidc::OAuthError::new(
                        "invalid_request",
                        "unable to parse request",
                    )),
                    _ => Self::oidc_error(oidc::OAuthError::new(
                        "invalid_request",
                        "error parsing form",
                    )),
                };
                return self.oidc_finish(&req, reply);
            }
        };
        let dispatch_grant = fields.get("grant_type").cloned();
        let credentials = match if req.uri().path() == "/revoke"
            || req.uri().path() == "/oauth/introspect"
            || (req.uri().path() == "/oauth/token"
                && dispatch_grant
                    .as_deref()
                    .is_some_and(|g| matches!(g, "authorization_code" | "refresh_token")))
        {
            basic(&req)
        } else {
            Ok(None)
        } {
            Ok(c) => c,
            Err(()) => {
                let reply = if req.uri().path() == "/oauth/introspect" {
                    Self::oidc_plain(
                        401,
                        "ErrorType=invalid_client Parent=invalid basic auth header",
                    )
                } else {
                    Self::oidc_error(oidc::OAuthError::new(
                        "invalid_client",
                        "invalid basic auth header",
                    ))
                };
                return self.oidc_finish(&req, reply);
            }
        };
        let (Some(cipher), Some(key)) = (self.oidc_cipher.as_ref(), self.oidc_key.as_ref()) else {
            return self.oidc_cors(
                &req,
                Self::oidc_error(oidc::OAuthError::new(
                    "server_error",
                    "OIDC signing configuration unavailable",
                )),
            );
        };
        let issuer = format!("https://{}", self.config.oidc_hostname);
        let reply = if req.uri().path() == "/oauth/introspect" {
            if let Some((id, password)) = credentials.as_ref() {
                if oidc::authenticate(&self.app_db, id, password).await {
                    let access = oidc::access(
                        key,
                        cipher,
                        &issuer,
                        fields.get("token").map(String::as_str).unwrap_or(""),
                    );
                    finish_response(
                        Response::builder().header("content-type", "application/json"),
                        body(oidc::introspect(&self.app_db, access.as_ref(), id).await),
                    )
                } else {
                    Self::oidc_plain(
                        401,
                        "ErrorType=unauthorized_client Parent=invalid client_id / client_secret",
                    )
                }
            } else {
                Self::oidc_plain(
                    401,
                    "ErrorType=invalid_client Parent=no client credentials provided",
                )
            }
        } else if req.uri().path() == "/userinfo" {
            let token = req
                .headers()
                .get("authorization")
                .and_then(|v| v.to_str().ok())
                .filter(|v| {
                    v.get(..7)
                        .is_some_and(|s| s.eq_ignore_ascii_case("Bearer "))
                })
                .map(|v| &v[7..]);
            // RFC 6750 §§2, 3.1: a request must use only one bearer token transport.
            if token.is_some() && fields.contains_key("access_token") {
                let mut reply = Self::oidc_plain(400, "multiple access token methods");
                reply.headers_mut().insert(
                    "www-authenticate",
                    hyper::header::HeaderValue::from_static(
                        r#"Bearer realm="authserver", error="invalid_request""#,
                    ),
                );
                return self.oidc_finish(&req, reply);
            }
            let token = token
                .unwrap_or_else(|| fields.get("access_token").map(String::as_str).unwrap_or(""));
            match oidc::access(key, cipher, &issuer, token) {
                None => Self::oidc_plain(401, "access token invalid"),
                Some(access) => match oidc::userinfo(&self.app_db, &access).await {
                    Some(info) => finish_response(
                        Response::builder().header("content-type", "application/json"),
                        body(info),
                    ),
                    None => finish_response(
                        Response::builder()
                            .status(403)
                            .header("content-type", "application/json"),
                        body("{}\n"),
                    ),
                },
            }
        } else if req.uri().path() == "/revoke" {
            match oidc::revoke(
                &self.app_db,
                key,
                cipher,
                &issuer,
                &fields,
                credentials.as_ref().map(|(a, b)| (a.as_str(), b.as_str())),
            )
            .await
            {
                Ok(()) => finish_response(
                    Response::builder().header("content-type", "application/json"),
                    body(""),
                ),
                Err(e) => Self::oidc_error(e),
            }
        } else if req.uri().path() == "/end_session" {
            match oidc::end_session(&self.app_db, key, &issuer, &fields).await {
                Ok(location) => Self::oidc_redirect(&method, &location),
                Err(e) => Self::oidc_error(e),
            }
        } else if req.uri().path() != "/oauth/token" {
            Self::not_found()
        } else {
            let assertion = fields
                .get("client_assertion")
                .is_some_and(|s| !s.is_empty())
                && fields
                    .get("client_assertion_type")
                    .is_some_and(|s| !s.is_empty());
            let form_secret = fields.get("client_id").is_some_and(|s| !s.is_empty())
                && fields.get("client_secret").is_some_and(|s| !s.is_empty());
            if (assertion && form_secret) || (credentials.is_some() && (assertion || form_secret)) {
                let reply = Self::oidc_error(oidc::OAuthError::new(
                    "invalid_request",
                    "client authentication must not use more than one method",
                ));
                return self.oidc_finish(&req, reply);
            }
            if let Some((id, password)) = credentials.as_ref() {
                fields.insert("client_id".into(), id.clone());
                fields.insert("client_secret".into(), password.clone());
            }
            let grant = dispatch_grant.as_deref().unwrap_or("");
            if grant == "authorization_code" {
                let Some(key) = self.oidc_key.as_ref() else {
                    return self.oidc_cors(
                        &req,
                        Self::oidc_error(oidc::OAuthError::new(
                            "server_error",
                            "OIDC signing configuration unavailable",
                        )),
                    );
                };
                match oidc::code_exchange(
                    &self.auth_db,
                    key,
                    &format!("https://{}", self.config.oidc_hostname),
                    &fields,
                )
                .await
                {
                    Ok(tokens) => finish_response(
                        Response::builder().header("content-type", "application/json"),
                        body(tokens.wire()),
                    ),
                    Err(error) => Self::oidc_error(error),
                }
            } else if grant == "refresh_token" {
                let Some(key) = self.oidc_key.as_ref() else {
                    return self.oidc_cors(
                        &req,
                        Self::oidc_error(oidc::OAuthError::new(
                            "server_error",
                            "OIDC signing configuration unavailable",
                        )),
                    );
                };
                match oidc::refresh_exchange(
                    &self.app_db,
                    key,
                    &format!("https://{}", self.config.oidc_hostname),
                    &fields,
                )
                .await
                {
                    Ok(tokens) => finish_response(
                        Response::builder().header("content-type", "application/json"),
                        body(tokens.wire()),
                    ),
                    Err(error) => Self::oidc_error(error),
                }
            } else {
                Self::oidc_error(oidc::OAuthError::new(
                    if grant.is_empty() {
                        "invalid_request"
                    } else {
                        "unsupported_grant_type"
                    },
                    if grant.is_empty() {
                        "grant_type missing".into()
                    } else {
                        format!("{grant} not supported")
                    },
                ))
            }
        };
        self.oidc_finish(&req, reply)
    }
    fn oidc_consent_request<E>(
        lookup: Result<Option<oidc::Authorization>, E>,
    ) -> AuthResult<oidc::Authorization> {
        match lookup {
            Ok(Some(r)) if r.user().is_none() && !r.done() => Ok(r),
            Ok(_) => Err(Box::new(Self::failure(
                400,
                "Invalid authorization request",
                "",
            ))),
            Err(_) => Err(Box::new(Self::failure(
                503,
                "unable to verify authorization request",
                "",
            ))),
        }
    }
    fn oidc_callback_request<E>(
        lookup: Result<Option<oidc::Authorization>, E>,
    ) -> AuthResult<oidc::Authorization> {
        match lookup {
            Ok(Some(r)) => Ok(r),
            Ok(None) => Err(Box::new(Self::oidc_plain(400, "auth request not found"))),
            Err(_) => Err(Box::new(Self::oidc_plain(
                503,
                "unable to verify authorization request",
            ))),
        }
    }
    fn oidc_callback_error(
        method: &Method,
        request: &oidc::Authorization,
        kind: &str,
        description: &str,
    ) -> Response<Body> {
        Self::oidc_redirect(
            method,
            &oidc::query_response(
                request.redirect(),
                &[
                    ("error", kind),
                    ("error_description", description),
                    ("state", request.state()),
                ],
                false,
            ),
        )
    }
    pub(super) async fn oidc_callback(&self, req: Request<Body>) -> Response<Body> {
        if !self.config.oidc_enabled {
            return Self::not_found();
        }
        if req.method() == Method::OPTIONS
            && req.headers().contains_key("access-control-request-method")
        {
            return self.oidc_cors(&req, Response::new(body("")));
        }
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return *reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return *reply,
        };
        let reply = boxed(|| self.oidc_callback_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn oidc_callback_admitted(&self, req: Request<Body>) -> Response<Body> {
        // Owner-approved security fix 2026-11-05 (#523): the callback mints the
        // code for the browser session that completed the request, never for an
        // anonymous or foreign caller holding only the request id.
        // Only a real CORS preflight (answered above) is sessionless; any other
        // method, OPTIONS included, must present the bound user's session.
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return *r,
        };
        let Ok(fields) = form(req.uri().query().unwrap_or("").as_bytes()) else {
            return self.oidc_cors(
                &req,
                Self::oidc_plain(400, "invalid authorization callback"),
            );
        };
        let id = fields.get("id").map(String::as_str).unwrap_or("");
        let reply=async {
            if id.is_empty(){return Self::oidc_plain(400,"auth request callback is missing id");}
            let lookup = oidc::request(&self.auth_db, id).await;
            let request = match Self::oidc_callback_request(lookup) {
                Ok(r) => r,
                Err(reply) => return *reply,
            };
            if request.user()!=Some(session.user()){return Self::oidc_plain(400,"auth request not found");}
            if !request.done(){return Self::oidc_callback_error(req.method(),&request,"interaction_required","Unfortunately, the user may be not logged in and/or additional interaction is required.");}
            if let Err(error)=oidc::client(&self.auth_db,request.client()).await{return Self::oidc_callback_error(req.method(),&request,"server_error",&error);}
            let Some(cipher) = self.oidc_cipher.as_ref() else {
                return Self::oidc_callback_error(
                    req.method(),
                    &request,
                    "server_error",
                    "OIDC code cipher unavailable",
                );
            };
            let code = match cipher.encrypt(request.id()) {
                Ok(code) => code,
                Err(error) => {
                    return Self::oidc_callback_error(
                        req.method(),
                        &request,
                        "server_error",
                        &error,
                    )
                }
            };
            let operation=setjoin_contracts::ids::OperationId(*uuid::Uuid::new_v4().as_bytes());
            match oidc::bind_code(&self.auth_db,&request,&code,operation).await {
                setjoin_pg::CommandOutcome::Committed(true)=>Self::oidc_redirect(req.method(),&oidc::query_response(request.redirect(),&[("code",&code),("state",request.state())],false)),
                setjoin_pg::CommandOutcome::Unknown{..}=>Self::oidc_callback_error(req.method(),&request,"server_error","authorization code binding outcome unknown"),
                _=>Self::oidc_callback_error(req.method(),&request,"server_error","authorization request is missing, expired, incomplete, or already has a code"),
            }
        }.await;
        self.oidc_cors(&req, reply)
    }
    /// Owner-approved security fix 2026-11-05 (#523): binding an authorization
    /// request to a session is a state change, so a bare GET (a link, an image, a
    /// redirect an attacker can lure the victim into) only renders a consent page;
    /// the bind itself is a same-origin POST carrying an HMAC synchroniser token.
    pub(super) async fn oidc_complete(&self, req: Request<Body>) -> Response<Body> {
        if !self.config.oidc_enabled {
            return Self::not_found();
        }
        let method = req.method().clone();
        if !matches!(method, Method::GET | Method::HEAD | Method::POST) {
            let mut r = Self::oidc_plain(405, "Method Not Allowed");
            r.headers_mut().insert(
                "allow",
                hyper::header::HeaderValue::from_static("GET, HEAD, POST"),
            );
            return r;
        }
        let browse = matches!(method, Method::GET | Method::HEAD);
        let login = || {
            Self::oidc_redirect(
                &method,
                &oidc::query_response(
                    "/",
                    &[(
                        "continue",
                        req.uri().path_and_query().map_or("/", |v| v.as_str()),
                    )],
                    false,
                ),
            )
        };
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) if r.status() == 401 && browse => return login(),
            Err(r) => return *r,
        };
        // Go decodes these into typed Claims before middleware accepts them.
        if session
            .claims()
            .get("acr")
            .is_some_and(|v| !v.is_null() && !v.is_string())
            || session.claims().get("amr").is_some_and(|v| {
                !v.is_null() && !v.as_array().is_some_and(|a| a.iter().all(Value::is_string))
            })
            || session
                .claims()
                .get("auth_time")
                .is_some_and(|v| !v.is_null() && v.as_i64().is_none())
        {
            return if browse {
                login()
            } else {
                Self::failure(401, "Unauthorized", "")
            };
        }
        if session.user() <= 0 {
            return Self::failure(401, "Unauthorized", "");
        }
        let Some(cipher) = self.oidc_cipher.as_ref() else {
            return Self::failure(500, "OIDC cipher unavailable", "");
        };
        // The session family (stable across refreshes) or, failing that, the jti.
        let binding = |id: &str| {
            let anchor = if session.text("fam").is_empty() {
                session.text("jti")
            } else {
                session.text("fam")
            };
            format!("op-complete|{}|{anchor}|{id}", session.user())
        };
        let invalid = || Self::failure(400, "Invalid authorization request", "");
        let Ok(query) = form(req.uri().query().unwrap_or("").as_bytes()) else {
            return invalid();
        };
        if browse {
            let id = query.get("id").map(String::as_str).unwrap_or("");
            if id.is_empty() || id.len() > 256 {
                return invalid();
            }

            let lookup = oidc::request(&self.auth_db, id).await;
            let pending = match Self::oidc_consent_request(lookup) {
                Ok(r) => r,
                Err(reply) => return *reply,
            };
            if Self::oidc_reauth_required(&session, &pending).is_some() {
                return login();
            }
            let page = format!(
                r#"<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Authorize sign-in</title>
<style>
body {{ margin: 0; font: 1rem/1.5 system-ui, sans-serif; color: #20212a; background: #fff; }}
main {{ max-width: 32rem; margin: 8vh auto; padding: 0 20px; overflow-wrap: anywhere; }}
h1 {{ font-size: 1.5rem; line-height: 1.25; margin: 0 0 16px; }}
p {{ margin: 0 0 24px; }}
button {{
    background: #4f46e5;
    color: #fff;
    font: inherit;
    font-weight: 600;
    border: 2px solid #4f46e5;
    border-radius: 8px;
    padding: 10px 24px;
    cursor: pointer;
}}
button:hover {{ background: #4338ca; }}
button:active {{ background: #3730a3; }}
button:focus-visible {{ outline: 3px solid #4338ca; outline-offset: 4px; }}
@media (forced-colors: active) {{
    button {{ border-color: ButtonText; }}
    button:focus-visible {{ outline-color: Highlight; }}
}}
</style>
</head>
<body>
<main>
<h1>Authorize sign-in</h1>
<form method="post" action="/auth/oidc/op/complete">
<p>Allow <b dir="auto">{}</b> to sign you in as <bdi>{}</bdi>?</p>
<input type="hidden" name="id" value="{}">
<input type="hidden" name="csrf" value="{}">
<button type="submit">Continue</button>
</form>
</main>
</body>
</html>
"#,
                html_escape(pending.client()),
                html_escape(session.text("email")),
                html_escape(id),
                cipher.csrf_token(&binding(id)),
            );
            return finish_response(
                Response::builder()
                    .status(200)
                    .header("content-type", "text/html; charset=utf-8")
                    .header("cache-control", "no-store")
                    .header("x-frame-options", "DENY")
                    .header(
                        "content-security-policy",
                        "frame-ancestors 'none'; form-action 'self'",
                    )
                    .header("x-content-type-options", "nosniff"),
                body(if method == Method::HEAD {
                    String::new()
                } else {
                    page
                }),
            );
        }

        let (headers, scheme) = Self::csrf_context(&req);
        if !setjoin_authz::csrf::allows(&headers, scheme) {
            return finish_response(
                Response::builder()
                    .status(403)
                    .header("content-type", "application/problem+json"),
                body(problem::middleware(
                    403,
                    "csrf_failed",
                    "CSRF validation failed",
                )),
            );
        }
        let raw = match http_body_util::Limited::new(req.into_body(), 8192)
            .collect()
            .await
        {
            Ok(b) => b.to_bytes(),
            Err(_) => return invalid(),
        };
        let Ok(form) = form(&raw) else {
            return invalid();
        };
        if form.keys().any(|name| query.contains_key(name)) {
            return invalid();
        }
        let id = form.get("id").map(String::as_str).unwrap_or("");
        if id.is_empty() || id.len() > 256 {
            return invalid();
        }
        let token = form.get("csrf").map(String::as_str).unwrap_or("");
        if !cipher.csrf_valid(&binding(id), token) {
            return finish_response(
                Response::builder()
                    .status(403)
                    .header("content-type", "application/problem+json"),
                body(problem::middleware(
                    403,
                    "csrf_failed",
                    "CSRF validation failed",
                )),
            );
        }
        let lookup = oidc::request(&self.auth_db, id).await;
        let pending = match Self::oidc_consent_request(lookup) {
            Ok(r) => r,
            Err(reply) => return *reply,
        };
        if let Some(detail) = Self::oidc_reauth_required(&session, &pending) {
            return Self::failure(401, detail, "");
        }
        self.oidc_bind(&method, &session, id).await
    }
    fn oidc_session_auth_time(session: &setjoin_identity::session::Session) -> i64 {
        session
            .claims()
            .get("auth_time")
            .and_then(Value::as_i64)
            .filter(|&t| t > 0)
            .or_else(|| session.claims().get("iat").and_then(Value::as_i64))
            .unwrap_or(0)
    }
    fn oidc_reauth_required(
        session: &setjoin_identity::session::Session,
        pending: &oidc::Authorization,
    ) -> Option<&'static str> {
        reauth_reason(
            Self::oidc_session_auth_time(session),
            pending.prompt(),
            pending.max_age(),
            Some(unix_seconds(pending.created_at())),
            unix_seconds(SystemTime::now()),
        )
    }
    async fn oidc_bind(
        &self,
        method: &Method,
        session: &setjoin_identity::session::Session,
        id: &str,
    ) -> Response<Body> {
        let operation = setjoin_contracts::ids::OperationId(*uuid::Uuid::new_v4().as_bytes());
        match oidc::complete_request(&self.auth_db, session, id, operation).await {
            setjoin_pg::CommandOutcome::Committed(true) => Self::oidc_redirect(
                method,
                &oidc::query_response("/authorize/callback", &[("id", id)], false),
            ),
            _ => Self::failure(400, "Invalid authorization request", ""),
        }
    }
    fn oidc_plain(status: u16, text: &str) -> Response<Body> {
        finish_response(
            Response::builder()
                .status(status)
                .header("content-type", "text/plain; charset=utf-8")
                .header("x-content-type-options", "nosniff"),
            body(format!("{text}\n")),
        )
    }
    fn oidc_redirect(method: &Method, location: &str) -> Response<Body> {
        let mut reply = Response::builder().status(302).header("location", location);
        let text = if matches!(method, &Method::GET | &Method::HEAD) {
            reply = reply.header("content-type", "text/html; charset=utf-8");
            let escaped = setjoin_http_wire::html_escape(location);
            format!("<a href=\"{escaped}\">Found</a>.\n\n")
        } else {
            String::new()
        };
        finish_response(
            reply,
            body(if method == Method::HEAD {
                String::new()
            } else {
                text
            }),
        )
    }
    pub(super) async fn oidc_authorize(&self, req: Request<Body>) -> Response<Body> {
        if !self.config.oidc_enabled {
            return Self::not_found();
        }
        if req.method() == Method::OPTIONS
            && req.headers().contains_key("access-control-request-method")
        {
            return self.oidc_cors(&req, Response::new(body("")));
        }
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return *reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return *reply,
        };
        let reply = boxed(|| self.oidc_authorize_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn oidc_authorize_admitted(&self, mut req: Request<Body>) -> Response<Body> {
        let method = req.method().clone();
        let fields = match request_form(&mut req).await {
            Ok(fields) => fields,
            Err(error) => {
                return self.oidc_cors(
                    &req,
                    Self::oidc_plain(
                        400,
                        &format!(
                        "ErrorType=invalid_request Description=cannot parse form Parent={error}"
                    ),
                    ),
                )
            }
        };
        let get = |k: &str| fields.get(k).map(String::as_str).unwrap_or("");
        let reply=async {
            let max_age=match fields.get("max_age"){
                None=>None,
                Some(v)=>match v.parse::<u64>().ok().and_then(|n|i64::try_from(n).ok()){
                    Some(n)=>Some(n),
                    None=>return Self::oidc_plain(400,"ErrorType=invalid_request Description=cannot parse auth request Parent=schema: error converting value for \"max_age\""),
                },
            };
            if get("client_id").is_empty(){return Self::oidc_plain(400,"auth request is missing client_id");}
            if get("redirect_uri").is_empty(){return Self::oidc_plain(400,"auth request is missing redirect_uri");}
            let client=match oidc::client(&self.auth_db,get("client_id")).await{Ok(c)=>c,Err(_)=>return Self::oidc_plain(400,"unable to retrieve client by id")};
            if let Some(error)=oidc::redirect_error(&client,get("redirect_uri"),get("response_type")){return Self::oidc_plain(400,error);}
            let fail=|kind:&str,description:&str|Self::oidc_redirect(&method,&oidc::query_response(get("redirect_uri"),&[("error",kind),("error_description",description),("state",get("state"))],get("response_mode")=="fragment"));
            if get("prompt").split(' ').any(|p|p=="none")&&get("prompt").split(' ').count()>1{return fail("invalid_request","The prompt parameter `none` must only be used as a single value");}
            if !fields.contains_key("scope") {
                return Self::oidc_redirect(&method,&oidc::query_response(get("redirect_uri"),&[("error","invalid_request"),("error_description","The scope of your request is missing. Please ensure some scopes are requested. If you have any questions, you may contact the administrator of the application."),("state",get("state"))],get("response_mode")=="fragment" || (get("response_mode").is_empty() && matches!(get("response_type"),"id_token"|"id_token token"))));
            }
            let scopes:Vec<String>=get("scope").split(' ').filter(|s|matches!(*s,"openid"|"profile"|"email"|"phone"|"address"|"offline_access") || client.scopes.iter().any(|a|a==s)).map(str::to_owned).collect();
            if get("response_type")!="code" {
                let (kind,description)=if get("response_type").is_empty(){("invalid_request","The response type is missing in your request. If you have any questions, you may contact the administrator of the application.")}else{("unauthorized_client","The requested response type is missing in the client configuration. If you have any questions, you may contact the administrator of the application.")};
                return Self::oidc_redirect(&method,&oidc::query_response(get("redirect_uri"),&[("error",kind),("error_description",description),("state",get("state"))],get("response_mode")=="fragment" || (get("response_mode").is_empty() && matches!(get("response_type"),"id_token"|"id_token token"))));
            }
            if let Some(location) = code_response_mode_error(
                get("response_mode"),
                get("redirect_uri"),
                get("state"),
            ) {
                return Self::oidc_redirect(&method, &location);
            }
            // OAuth 2.1 (#523): a confidential client without a PKCE challenge would only get an unredeemable code.
            if !client.public&&get("code_challenge").is_empty(){return fail("invalid_request","code_challenge is required: PKCE must be used by every client");}
            if !get("id_token_hint").is_empty()&&!self.oidc_key.as_ref().and_then(|k|k.verify(get("id_token_hint"))).is_some_and(|c|c["iss"]==format!("https://{}",self.config.oidc_hostname)){return fail("login_required","The id_token_hint is invalid. If you have any questions, you may contact the administrator of the application.");}
            if !get("request").is_empty(){return fail("request_not_supported","");}
            if !get("request_uri").is_empty() {
                return fail("request_uri_not_supported", "");
            }
            // #306: prompt=none must never redirect to an interactive login/consent handoff.
            if get("prompt").split(' ').any(|p|p=="none") {
                let session=match self.totp_session(&req){
                    Ok(s) if s.user()>0=>s,
                    _=>return fail("login_required","user is not authenticated"),
                };
                if let Some(reason) = reauth_reason(
                    Self::oidc_session_auth_time(&session),
                    get("prompt"),
                    max_age,
                    None,
                    unix_seconds(SystemTime::now()),
                ) {
                    return fail("login_required", reason);
                }
                return fail("consent_required","user consent is required");
            }
            match oidc::create_request(&self.auth_db,&client,get("redirect_uri"),get("state"),get("nonce"),get("code_challenge"),get("code_challenge_method"),&scopes,get("prompt"),max_age,setjoin_contracts::ids::OperationId(*uuid::Uuid::new_v4().as_bytes())).await {
                setjoin_pg::CommandOutcome::Committed(id)=>Self::oidc_redirect(&method,&format!("/auth/oidc/op/complete?id={id}")),
                _=>Self::oidc_plain(500,"unable to save auth request"),
            }
        }.await;
        self.oidc_cors(&req, reply)
    }
}

#[cfg(test)]
mod authorization_tests {
    use super::{code_response_mode_error, reauth_reason, AuthServer};
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn lookup_failure_is_distinct_from_a_missing_request() -> Result<(), crate::Error> {
        let fault = || Err("store diagnostic");
        for (result, content_type) in [
            (
                AuthServer::oidc_consent_request(fault()),
                "application/problem+json",
            ),
            (
                AuthServer::oidc_callback_request(fault()),
                "text/plain; charset=utf-8",
            ),
        ] {
            let reply = result.err().ok_or("accepted a failed lookup")?;
            assert_eq!(reply.status(), 503);
            assert_eq!(reply.headers()["content-type"], content_type);
            assert!(!reply.headers().contains_key("location"));
            assert!(!reply.headers().contains_key("set-cookie"));
            let raw = reply.into_body().collect().await?.to_bytes();
            let text = std::str::from_utf8(&raw)?;
            assert!(text.contains("unable to verify authorization request"));
            assert!(!text.contains("store diagnostic"));
        }
        for result in [
            AuthServer::oidc_consent_request(Ok::<_, ()>(None)),
            AuthServer::oidc_callback_request(Ok::<_, ()>(None)),
        ] {
            let reply = result.err().ok_or("accepted a missing request")?;
            assert_eq!(reply.status(), 400);
        }
        Ok(())
    }

    #[test]
    fn zero_max_age_keeps_fresh_login_valid_through_consent() {
        let check = |auth_time, now| reauth_reason(auth_time, "", Some(0), Some(100), now);
        assert_eq!(check(101, 101), None);
        assert_eq!(check(101, 145), None);
        assert_eq!(check(100, 145), None);
        assert!(check(99, 145).is_some());
        assert!(check(0, 145).is_some());
        assert!(reauth_reason(101, "none", Some(0), None, 101).is_some());
    }

    #[test]
    fn positive_max_age_still_expires_during_consent_and_respects_prompt_login() {
        assert_eq!(reauth_reason(101, "login", Some(60), Some(100), 161), None);
        assert!(reauth_reason(101, "login", Some(60), Some(100), 162).is_some());
        assert!(reauth_reason(99, "consent login", Some(60), Some(100), 101).is_some());
        assert_eq!(reauth_reason(99, "", Some(60), Some(100), 101), None);
    }

    #[test]
    fn code_flow_rejects_fragment_in_the_requested_component_with_state() {
        let redirect = "https://rp.example/cb?app=mail";
        let error = code_response_mode_error("fragment", redirect, "a+b&c");
        assert_eq!(
            error.as_deref(),
            Some(concat!(
                "https://rp.example/cb?app=mail#error=invalid_request",
                "&error_description=unsupported+response_mode&state=a%2Bb%26c"
            ))
        );
        assert!(code_response_mode_error("form_post", redirect, "").is_some());
        assert!(code_response_mode_error("query", redirect, "").is_none());
        assert!(code_response_mode_error("", redirect, "").is_none());
    }
}

#[cfg(test)]
mod form_tests {
    use super::{body, form, request_form, Body, Method, Request};

    const FORM: &str = " Application/X-WWW-Form-Urlencoded \t; charset=UTF-8";

    fn request(method: Method, media_type: &str, payload: &str) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri("/authorize?%73tate=from+query")
            .header("content-type", media_type)
            .body(body(payload.to_owned()))
            .unwrap()
    }

    #[tokio::test]
    async fn request_form_accepts_case_and_whitespace_around_the_media_type() {
        for method in [Method::POST, Method::PUT, Method::PATCH] {
            let mut req = request(method, FORM, "scope=openid+email&hint=%E9%9B%AA");
            let fields = request_form(&mut req).await.unwrap();
            assert_eq!(fields["state"], "from query");
            assert_eq!(fields["scope"], "openid email");
            assert_eq!(fields["hint"], "雪");
        }
    }

    #[tokio::test]
    async fn request_form_ignores_non_form_bodies_and_get_bodies() {
        for (method, media_type) in [
            (Method::GET, FORM),
            (Method::POST, "application/x-www-form-urlencoded-extra"),
            (
                Method::POST,
                "text/plain; type=application/x-www-form-urlencoded",
            ),
            (Method::POST, "application/json"),
            (Method::POST, ""),
        ] {
            let mut req = request(method, media_type, "state=from+body");
            let fields = request_form(&mut req).await.unwrap();
            assert_eq!(fields.len(), 1);
            assert_eq!(fields["state"], "from query");
        }
    }

    #[tokio::test]
    async fn request_form_rejects_duplicate_decoded_names_and_malformed_fields() {
        for payload in ["st%61te=from+body", "scope=a&%73cope=b"] {
            let mut req = request(Method::POST, FORM, payload);
            assert_eq!(request_form(&mut req).await, Err("duplicate parameter"));
        }
        for payload in ["scope=openid&other=%2", "%ff=bad"] {
            let mut req = request(Method::POST, FORM, payload);
            assert_eq!(request_form(&mut req).await, Err("invalid request body"));
        }
    }

    #[tokio::test]
    async fn request_form_limits_the_encoded_body_to_one_mebibyte() {
        let len = (1 << 20) - "hint=".len();
        let mut payload = format!("hint={}", "x".repeat(len));
        let mut req = request(Method::POST, FORM, &payload);
        assert_eq!(request_form(&mut req).await.unwrap()["hint"].len(), len);
        payload.push('x');
        let mut req = request(Method::POST, FORM, &payload);
        assert_eq!(request_form(&mut req).await, Err("invalid request body"));
    }

    #[test]
    fn oidc_rejects_invalid_encoded_utf8_and_duplicate_parameters() {
        for raw in [
            "id=%ff",
            "c%F0%9F%92=1",
            "state=ok&%73tate=different",
            "id=%2",
        ] {
            assert!(form(raw.as_bytes()).is_err(), "{raw}");
        }
        assert!(form(b"id=\xf0\x9f\x92").is_err());
        let fields = form(b"id=%E9%9B%AA&state=x+y").unwrap();
        assert_eq!(fields["id"], "雪");
        assert_eq!(fields["state"], "x y");
    }
}

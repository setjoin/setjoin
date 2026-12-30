//! OIDC RP HTTP adapter. Provider/session authority stays in the domain.
use super::*;
#[derive(Clone)]
struct ReplaceFlowHeaders;
impl AuthServer {
    pub(super) fn rp_providers(&self, req: Request<Body>) -> Response<Body> {
        let names = self
            .rp
            .as_ref()
            .map(|r| r.provider_names())
            .unwrap_or_default();
        let providers: Vec<_> = names
            .into_iter()
            .map(|name| json!({ "name": name }))
            .collect();
        let text = json!({ "providers": providers }).to_string() + "\n";
        let mut reply = Response::builder()
            .status(200)
            .header("content-type", "application/json")
            .header("cache-control", "no-store");
        if req.method() == Method::HEAD {
            reply = reply.header("content-length", text.len());
        }
        finish_response(
            reply,
            body(if req.method() == Method::HEAD {
                String::new()
            } else {
                text
            }),
        )
    }
    pub(super) fn rp_login(&self, req: Request<Body>) -> Response<Body> {
        // Lax (#548): the IdP's redirect to the callback is a cross-site top-level GET, which a
        // browser does not send SameSite=Strict cookies on. State, nonce and PKCE bind the callback.
        let Some(registry) = &self.rp else {
            return Self::not_found();
        };
        let Some(query) = ingress::federation_query(req.uri()) else {
            return Self::failure(400, "invalid OIDC query", req.uri().path());
        };
        let requested = query.get("provider").map_or("", String::as_str);
        // #331: when only one OIDC provider is configured, omit ?provider= defaults to it.
        let provider = if requested.is_empty() {
            registry.single_provider()
        } else {
            registry.provider(requested)
        };
        let Some(provider) = provider else {
            return Self::failure(400, "unknown OIDC provider", req.uri().path());
        };
        self.rp_login_site(req, "Lax", &provider, &query)
    }

    /// `site` is the flow cookies' SameSite. An explicit link uses `Lax` (#547): the IdP's
    /// redirect back to the callback is a cross-site navigation that must carry them.
    fn rp_login_site(
        &self,
        req: Request<Body>,
        site: &str,
        provider: &setjoin_identity::rp::Provider,
        query: &std::collections::BTreeMap<String, String>,
    ) -> Response<Body> {
        let flow = match provider.authorization() {
            Ok(flow) => flow,
            Err(_) => return Self::failure(500, "internal error", req.uri().path()),
        };
        let text = format!(
            "<a href=\"{}\">Found</a>.\n\n",
            setjoin_http_wire::html_escape(&flow.url)
        );
        let mut reply = Response::builder()
            .status(302)
            .header("location", &flow.url);
        if matches!(req.method(), &Method::GET | &Method::HEAD) {
            reply = reply.header("content-type", "text/html; charset=utf-8");
        }
        let secure = if self.totp_secure(&req) {
            "; Secure"
        } else {
            ""
        };
        for (name, value) in [
            ("oidc_state", flow.state),
            ("oidc_nonce", flow.nonce),
            ("oidc_provider", flow.provider),
            ("oidc_verifier", flow.verifier),
        ] {
            let value = format!("{name}={value}; Max-Age=600; HttpOnly{secure}; SameSite={site}");
            reply = reply.header("set-cookie", value);
        }
        if let Some(target) = query
            .get("return_to")
            .or_else(|| query.get("continue"))
            .and_then(|raw| setjoin_identity::rp::safe_return_to(raw))
        {
            let encoded =
                percent_encoding::utf8_percent_encode(&target, percent_encoding::NON_ALPHANUMERIC)
                    .to_string();
            reply = reply.header(
                "set-cookie",
                format!("oidc_return_to={encoded}; Max-Age=600; HttpOnly{secure}; SameSite={site}"),
            );
        } else if cookie_value(req.headers(), "oidc_return_to").is_some() {
            reply = reply.header(
                "set-cookie",
                format!("oidc_return_to=; Max-Age=0; HttpOnly{secure}; SameSite={site}"),
            );
        }
        finish_response(
            reply,
            body(if req.method() != Method::GET {
                String::new()
            } else {
                text
            }),
        )
    }
}

pub(super) fn cookie_value(headers: &hyper::HeaderMap, name: &str) -> Option<String> {
    for line in headers.get_all("cookie") {
        let text = std::str::from_utf8(line.as_bytes()).ok()?;
        for part in text.split(';') {
            let part = part.trim();
            let (key, raw) = part.split_once('=').unwrap_or((part, ""));
            if key.trim() != name {
                continue;
            }
            let value = if raw.len() > 1 && raw.starts_with('"') && raw.ends_with('"') {
                &raw[1..raw.len() - 1]
            } else {
                raw
            };
            if value
                .bytes()
                .all(|b| (0x20..0x7f).contains(&b) && !matches!(b, b'"' | b';' | b'\\'))
            {
                return Some(value.to_owned());
            }
        }
    }
    None
}
impl AuthServer {
    pub(super) async fn rp_callback(&self, req: Request<Body>) -> Response<Body> {
        if self.rp.is_none() {
            return Self::not_found();
        }
        let Some(query) = ingress::federation_query(req.uri()) else {
            return Self::failure(400, "invalid OIDC query", req.uri().path());
        };
        // #351/#454: login-time CA & device-trust flags decide natively before token
        // exchange or any identity/profile write.
        let (ca_enabled, dt_enabled) = match self.ca_flags().await {
            Ok(v) => v,
            Err(()) => return Self::failure(500, "internal error", req.uri().path()),
        };
        if cookie_value(req.headers(), "oidc_state").as_deref()
            != Some(query.get("state").map_or("", String::as_str))
        {
            return Self::failure(400, "invalid state", req.uri().path());
        }
        let verifier = cookie_value(req.headers(), "oidc_verifier").unwrap_or_default();
        if verifier.is_empty() {
            return Self::failure(400, "missing code verifier", req.uri().path());
        }
        if !setjoin_identity::rp::valid_verifier(&verifier) {
            return Self::failure(400, "invalid code verifier", req.uri().path());
        }
        let Some(name) = cookie_value(req.headers(), "oidc_provider") else {
            return Self::failure(400, "missing provider", req.uri().path());
        };
        let Some(provider) = self.rp.as_ref().and_then(|r| r.provider(&name)) else {
            return Self::failure(400, "unknown OIDC provider", req.uri().path());
        };
        if query
            .get("redirect_uri")
            .is_some_and(|u| !u.is_empty() && u != provider.redirect_uri())
        {
            return Self::failure(400, "redirect_uri mismatch", req.uri().path());
        }
        let (parts, incoming) = req.into_parts();
        let raw_body = Limited::new(incoming, 1 << 20)
            .collect()
            .await
            .ok()
            .map(|b| b.to_bytes());
        let req = Request::from_parts(parts, body(raw_body.clone().unwrap_or_default()));
        let code = query.get("code").map_or("", String::as_str);
        let claims = match provider.exchange(code, &verifier).await {
            Ok(claims) => claims,
            Err(_) => {
                return self.rp_clear(
                    Self::failure(401, "token exchange failed", req.uri().path()),
                    &req,
                    false,
                )
            }
        };
        if !claims.nonce_matches(cookie_value(req.headers(), "oidc_nonce").as_deref()) {
            return self.rp_clear(
                Self::failure(400, "invalid nonce", req.uri().path()),
                &req,
                false,
            );
        }
        if !claims.email_verified() {
            return self.rp_clear(
                Self::failure(403, "email not verified by provider", req.uri().path()),
                &req,
                true,
            );
        }
        let assertion = match claims.assertion(
            cookie_value(req.headers(), "oidc_nonce").as_deref(),
            &provider,
        ) {
            Ok(a) => a,
            Err(detail) => {
                return self.rp_clear(
                    Self::failure(
                        if detail == "invalid OIDC group assertion" {
                            401
                        } else {
                            400
                        },
                        detail,
                        req.uri().path(),
                    ),
                    &req,
                    true,
                )
            }
        };
        if let Some(flow) = cookie_value(req.headers(), "identity_link_flow") {
            // The IdP's redirect is cross-site, so the SameSite=Strict session cookie is not
            // sent: hold the verified assertion for the same-site completion request (#547).
            // A request that does carry the session (same-site IdP) completes directly.
            let strict_session =
                cookie_value(req.headers(), "access_token").is_some_and(|s| !s.is_empty());
            if !strict_session {
                let reply =
                    boxed(|| self.rp_link_hold(&req, &assertion, &provider, &name, &flow)).await;
                return self.rp_clear(reply, &req, true);
            }
            let mut reply =
                boxed(|| self.rp_link_callback(&req, &assertion, &provider, &flow)).await;
            append_header(
                reply.headers_mut(),
                "set-cookie",
                &format!(
                    "identity_link_flow=; Path=/; Max-Age=0; HttpOnly{}; SameSite=Strict",
                    if self.totp_secure(&req) {
                        "; Secure"
                    } else {
                        ""
                    }
                ),
            );
            return self.rp_clear(reply, &req, true);
        }
        let worker = self.recovery_worker.as_ref().unwrap_or(&self.auth_db);
        let response = match assertion.resolve(&self.auth_db, worker).await {
            Ok(setjoin_identity::rp::Lookup::Missing(miss)) => {
                if provider.jit() || self.config.jit_enabled {
                    match miss.create(&self.auth_db, worker).await {
                        Ok(resolution) => {
                            boxed(|| {
                                self.rp_complete(
                                    &req,
                                    raw_body.as_deref(),
                                    &assertion,
                                    &*provider,
                                    &resolution,
                                    worker,
                                    ca_enabled,
                                    dt_enabled,
                                    "oidc",
                                )
                            })
                            .await
                        }
                        // identity_auth_jit's soft address collision is a conflict, not a fault (#547).
                        Err(error) if error.message == "explicit account linking is required" => {
                            Self::failure(409, &error.message, req.uri().path())
                        }
                        Err(_) => Self::failure(500, "user creation failed", req.uri().path()),
                    }
                } else {
                    Self::failure(401, "user not found", req.uri().path())
                }
            }
            Err(error) => Self::failure(
                match error.message.as_str() {
                    "explicit account linking is required" => 409,
                    "sso: identity resolves to a guest account" => 401,
                    "account type resolution failed" => 500,
                    _ => 503,
                },
                &error.message,
                req.uri().path(),
            ),
            Ok(setjoin_identity::rp::Lookup::Existing(resolution)) => {
                boxed(|| {
                    self.rp_complete(
                        &req,
                        raw_body.as_deref(),
                        &assertion,
                        &*provider,
                        &resolution,
                        worker,
                        ca_enabled,
                        dt_enabled,
                        "oidc",
                    )
                })
                .await
            }
        };
        let response = if response.status() == 200 {
            // #331: redirect browser callbacks to an allowlisted same-origin path
            // (default /apps) with the HttpOnly session cookie set and no raw tokens in body.
            let target = cookie_value(req.headers(), "oidc_return_to")
                .and_then(|raw| {
                    percent_encoding::percent_decode_str(&raw)
                        .decode_utf8()
                        .ok()
                        .map(|s| s.into_owned())
                })
                .and_then(|decoded| setjoin_identity::rp::safe_return_to(&decoded))
                .unwrap_or_else(|| "/apps".to_owned());
            let mut redirect = finish_response(
                Response::builder()
                    .status(303)
                    .header("location", target)
                    .header("cache-control", "no-store"),
                body(""),
            );
            for value in response.headers().get_all("set-cookie") {
                redirect.headers_mut().append("set-cookie", value.clone());
            }
            if response.extensions().get::<ReplaceFlowHeaders>().is_some() {
                redirect.extensions_mut().insert(ReplaceFlowHeaders);
            }
            redirect
        } else {
            response
        };
        self.rp_clear(response, &req, true)
    }
}

impl AuthServer {
    fn rp_clear(
        &self,
        mut reply: Response<Body>,
        req: &Request<Body>,
        nonce: bool,
    ) -> Response<Body> {
        if reply.extensions().get::<ReplaceFlowHeaders>().is_some() {
            return reply;
        }
        let names = if nonce {
            &["oidc_state", "oidc_verifier", "oidc_nonce", "oidc_provider"][..]
        } else {
            &["oidc_state", "oidc_verifier"][..]
        };
        let existing = reply
            .headers()
            .get_all("set-cookie")
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        reply.headers_mut().remove("set-cookie");
        // Clear with the same SameSite attribute the flow cookies were set with (Lax, #548).
        // Browsers do store cookies of any SameSite value on a top-level navigation response,
        // so this is consistency, not a requirement.
        let site = "Lax";
        let secure = if self.totp_secure(req) {
            "; Secure"
        } else {
            ""
        };
        for name in names {
            append_header(
                reply.headers_mut(),
                "set-cookie",
                &format!("{name}=; Max-Age=0; HttpOnly{secure}; SameSite={site}"),
            );
        }
        if cookie_value(req.headers(), "oidc_return_to").is_some() {
            append_header(
                reply.headers_mut(),
                "set-cookie",
                &format!("oidc_return_to=; Max-Age=0; HttpOnly{secure}; SameSite={site}"),
            );
        }
        for value in existing {
            reply.headers_mut().append("set-cookie", value);
        }
        reply
    }
}

// After settlement the verified actor is known. Run the definer fence on the
// same user-scoped transaction as the invoker-rights refresh insert.
const RP_USER_MINT_FENCE: setjoin_pg::SqlContract = setjoin_pg::SqlContract {
    id: "auth.rp_user_mint_fence",
    domain: "auth",
    scope: setjoin_pg::SqlScope::UserScoped,
    ..setjoin_identity::sql::RP_ACCOUNT_L568
};

fn rp_mint_result(rows: &[setjoin_pg::Row]) -> Result<Value, setjoin_pg::StatementFailure> {
    let invalid = || setjoin_pg::StatementFailure {
        sqlstate: None,
        hint: None,
        message: "invalid SSO mint result".into(),
    };
    let [row] = rows else {
        return Err(invalid());
    };
    let raw: &str = row.try_get(0).map_err(|_| invalid())?;
    serde_json::from_str(raw).map_err(|_| invalid())
}

impl AuthServer {
    pub(super) async fn rp_complete(
        &self,
        req: &Request<Body>,
        raw_body: Option<&[u8]>,
        assertion: &setjoin_identity::rp::Assertion,
        provider: &dyn setjoin_identity::rp::Federated,
        resolution: &setjoin_identity::rp::Resolution,
        worker: &setjoin_pg::AuthDb,
        ca_enabled: bool,
        dt_enabled: bool,
        auth_method: &str,
    ) -> Response<Body> {
        let path = req.uri().path();
        let user = match assertion
            .settle(
                &self.auth_db,
                worker,
                provider,
                resolution,
                self.config.sso_allow_super_admin_mapping,
            )
            .await
        {
            Ok(user) => user,
            Err(error) => {
                return Self::failure(
                    if error.message.ends_with("reconciliation failed") {
                        409
                    } else {
                        503
                    },
                    &error.message,
                    path,
                );
            }
        };
        // #454: the verified user is known only after settlement; read the risk once here,
        // before any token is signed or stored, and pass it into both mint paths.
        let risk = match user.risk(&self.auth_db).await {
            Ok(risk) => risk,
            Err(_) => return Self::failure(500, "token issue failed", path),
        };
        let is_guest = match resolution.guest_scope(&self.auth_db).await {
            Ok(g) => g,
            Err(_) => return Self::failure(503, "conditional access context unavailable", path),
        };
        let ip = self.client_ip(req).to_string();
        let agent = req
            .headers()
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let device_binding = if let Some(raw) = raw_body {
            let uri = req.uri().path_and_query().map_or("/", |p| p.as_str());
            self.resolve_device(user.user(), req.method().as_str(), uri, req.headers(), raw)
                .await
        } else {
            Default::default()
        };
        if ca_enabled {
            // Freshly settled SSO role/group mappings must be visible to CA policies.
            self.policy_engine()
                .invalidate_user_scope(user.user())
                .await;
        }
        let pending_mint = super::ca::PendingMint {
            user_id: user.user(),
            email: user.email(),
            amr: &["pwd"],
            credential_fence: None,
            identity_fence: resolution.fence(),
        };
        let ca_policy_id = match boxed(|| {
            self.evaluate_ca(
                ca_enabled,
                self.ca_context(
                    user.user(),
                    is_guest,
                    &ip,
                    agent,
                    &device_binding,
                    auth_method,
                ),
                false,
                Some(&pending_mint),
                path,
            )
        })
        .await
        {
            Ok(id) => id,
            Err(reply) => return reply,
        };
        let prepared = std::sync::Mutex::new(None::<super::totp::MfaTokens>);
        let refusal = std::sync::Mutex::new(None::<Response<Body>>);
        // Frozen Go's evaluateSSOConditionalAccess discards the matched policy ID and
        // passes Session: nil, preserving the legacy SSO sif=None and full-TTL cookie
        // shape while still enforcing CA gates and attaching DeviceClaim.
        let _ = ca_policy_id;
        let outcome = if let Some(fence) = resolution.fence() {
            use setjoin_contracts::ids::{ActorId, OperationId};
            use setjoin_identity::sql::{ECHO_TEXT, RP_ACCOUNT_L449};
            use setjoin_pg::{ProvenContract, Type};
            use sha2::{Digest, Sha256};

            let user_id = user.user();
            let Ok(actor) = ActorId::new(user_id) else {
                return Self::failure(500, "internal error", path);
            };
            let fields = [
                "source_id",
                "source_generation",
                "link_id",
                "link_generation",
            ];
            let [Some(source), Some(source_gen), Some(link), Some(link_gen)] =
                fields.map(|key| fence[key].as_i64().filter(|v| *v > 0))
            else {
                return Self::failure(500, "internal error", path);
            };
            let params: [setjoin_pg::Param<'_>; 5] = [
                (&user_id, Type::INT8),
                (&source, Type::INT8),
                (&source_gen, Type::INT8),
                (&link, Type::INT8),
                (&link_gen, Type::INT8),
            ];
            let family = uuid::Uuid::new_v4();
            boxed(|| {
                self.app_db.run_user_async_proof_command_contract_with_tail(
                    actor,
                    OperationId(*family.as_bytes()),
                    &RP_USER_MINT_FENCE,
                    &params,
                    |_| async {
                        match boxed(|| {
                            self.completion_tokens(
                                &user,
                                path,
                                Some(family.to_string()),
                                vec!["pwd".into()],
                                super::totp::GuestMint::Refuse,
                                risk.clone(),
                                None,
                                0,
                                dt_enabled,
                                &ip,
                                agent,
                            )
                        })
                        .await
                        {
                            Ok(tokens) => {
                                let hash = Sha256::digest(tokens.refresh.as_bytes()).to_vec();
                                let result = ProvenContract::new(&RP_ACCOUNT_L449)
                                    .bind(user_id, Type::INT8)
                                    .bind(fence.to_string(), Type::TEXT)
                                    .bind(hash, Type::BYTEA)
                                    .bind(self.config.refresh_seconds, Type::INT8)
                                    .bind(family.to_string(), Type::TEXT);
                                *prepared
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(tokens);
                                Ok(result)
                            }
                            Err(reply) => {
                                *refusal
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(reply);
                                let status = json!({"status":"prepare_failed"}).to_string();
                                Ok(ProvenContract::new(&ECHO_TEXT).bind(status, Type::TEXT))
                            }
                        }
                    },
                    rp_mint_result,
                    |value| {
                        let tokens = if value["status"] == "minted" {
                            prepared
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .clone()
                        } else {
                            None
                        };
                        let user = &user;
                        let ip = &ip;
                        async move {
                            if let Some(tokens) = tokens {
                                user.record(
                                    &self.auth_db,
                                    &tokens.access,
                                    &tokens.jti,
                                    self.config.access_seconds,
                                    ip,
                                    agent,
                                    &tokens.factors,
                                )
                                .await;
                            }
                        }
                    },
                )
            })
            .await
        } else {
            let tokens = match boxed(|| {
                self.completion_tokens(
                    &user,
                    path,
                    None,
                    vec!["pwd".into()],
                    super::totp::GuestMint::Refuse,
                    risk.clone(),
                    None,
                    0,
                    dt_enabled,
                    &ip,
                    agent,
                )
            })
            .await
            {
                Ok(t) => t,
                Err(r) => return r,
            };
            let result = resolution
                .mint(
                    &self.auth_db,
                    &tokens.refresh,
                    self.config.refresh_seconds,
                    &tokens.family,
                )
                .await;
            *prepared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(tokens);
            result
        };
        if let Some(reply) = refusal
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            return reply;
        }
        match outcome {
            setjoin_pg::CommandOutcome::Committed(v) if v["status"] == "minted" => {}
            setjoin_pg::CommandOutcome::Committed(v) if v["sqlstate"] == "BZ235" => {
                return Self::totp_identity_changed(
                    &v,
                    path,
                    "federated identity changed before SSO settlement",
                )
            }
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(error))
                if error.sqlstate.as_deref() == Some("BZ235") =>
            {
                return Self::totp_identity_changed(
                    &json!({"sqlstate":error.sqlstate,"hint":error.hint}),
                    path,
                    "federated identity changed before SSO settlement",
                )
            }
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                return Self::failure(503, "identity token commit failed", path)
            }
            _ => return Self::failure(500, "An internal error occurred. Please try again.", path),
        }
        let Some(tokens) = prepared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        else {
            return Self::failure(500, "An internal error occurred. Please try again.", path);
        };
        if !resolution.normalized() {
            user.record(
                &self.auth_db,
                &tokens.access,
                &tokens.jti,
                self.config.access_seconds,
                &ip,
                agent,
                &tokens.factors,
            )
            .await;
        }
        self.mfa_response(tokens, self.totp_secure(req))
    }
}

impl AuthServer {
    /// Start cache invalidation for the native routes when their registry is loaded.
    pub async fn start_rp_listener(&self) -> Option<setjoin_identity::rp::Listener> {
        match &self.rp {
            Some(registry) => Some(registry.listen(&self.config.direct_dsn).await),
            None => None,
        }
    }

    /// Start OIDC RP cache invalidation multiplexed onto a shared [`setjoin_pg::ListenHub`] (#543).
    pub async fn start_rp_listener_with_hub(
        &self,
        hub: &setjoin_pg::ListenHub,
    ) -> Option<setjoin_identity::rp::Listener> {
        match &self.rp {
            Some(registry) => Some(registry.listen_with_hub(hub).await),
            None => None,
        }
    }
}

impl AuthServer {
    pub(super) async fn rp_link(&self, req: Request<Body>) -> Response<Body> {
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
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
        let Some(query) = ingress::federation_query(req.uri()) else {
            return Self::failure(400, "invalid OIDC query", req.uri().path());
        };
        let Some(provider) = self
            .rp
            .as_ref()
            .and_then(|r| r.provider(query.get("provider").map_or("", String::as_str)))
        else {
            return Self::failure(400, "unknown OIDC provider", "");
        };
        let raw = cookie_value(req.headers(), "access_token").unwrap_or_default();
        let Some(flow) = setjoin_identity::rp::LinkFlow::begin(&session, &raw, &provider) else {
            return Self::failure(403, "fresh AAL2 step-up is required before linking", "");
        };
        let worker = self.recovery_worker.as_ref().unwrap_or(&self.auth_db);
        match flow.persist(worker).await {
            setjoin_pg::CommandOutcome::Committed(_) => {}
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                return Self::failure(503, "identity link authorization could not start", "")
            }
            _ => return Self::failure(503, "identity link authorization could not start", ""),
        }
        let sealed = match flow.seal(self.config.secret.as_bytes()) {
            Ok(s) => s,
            Err(_) => return Self::failure(500, "identity link flow could not start", ""),
        };
        let site = "Lax";
        let value = format!(
            "identity_link_flow={sealed}; Path=/; Max-Age=600; HttpOnly{}; SameSite={site}",
            if self.totp_secure(&req) {
                "; Secure"
            } else {
                ""
            }
        );
        let mut reply = self.rp_login_site(req, site, &provider, &query);
        let rest = reply
            .headers()
            .get_all("set-cookie")
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        reply.headers_mut().remove("set-cookie");
        append_header(reply.headers_mut(), "set-cookie", &(value));
        for value in rest {
            reply.headers_mut().append("set-cookie", value);
        }
        reply
    }
    pub(super) fn rp_namespace(req: Request<Body>) -> Response<Body> {
        let allow = match req.uri().path() {
            "/auth/oidc/login" | "/auth/oidc/callback" | "/auth/oidc/providers" => {
                Some("GET, HEAD")
            }
            "/auth/oidc/link" => Some("POST"),
            // GET only: a HEAD must not spend the one-use held assertion (#547).
            "/auth/oidc/link/complete" => Some("GET"),
            _ => None,
        };
        let text = if allow.is_some() {
            "Method Not Allowed\n"
        } else {
            "404 page not found\n"
        };
        let mut reply = Response::builder()
            .status(if allow.is_some() { 405 } else { 404 })
            .header("content-type", "text/plain; charset=utf-8")
            .header("x-content-type-options", "nosniff");
        if let Some(allow) = allow {
            reply = reply.header("allow", allow);
        }
        if req.method() == Method::HEAD {
            reply = reply.header("content-length", text.len());
        }
        finish_response(
            reply,
            body(if req.method() == Method::HEAD {
                ""
            } else {
                text
            }),
        )
    }
}

impl AuthServer {
    async fn rp_link_callback(
        &self,
        req: &Request<Body>,
        assertion: &setjoin_identity::rp::Assertion,
        provider: &setjoin_identity::rp::Provider,
        raw_flow: &str,
    ) -> Response<Body> {
        let Some(flow) =
            setjoin_identity::rp::LinkFlow::open(raw_flow, self.config.secret.as_bytes(), provider)
        else {
            return Self::failure(400, "invalid identity link flow", "");
        };
        let Some(raw) = cookie_value(req.headers(), "access_token").filter(|s| !s.is_empty())
        else {
            return Self::failure(401, "linking session expired", "");
        };
        let Some(session) = setjoin_identity::session::Session::verify(
            &raw,
            self.keys.as_deref(),
            self.legacy.as_ref(),
            &self.config.issuer,
        ) else {
            return Self::failure(403, "linking session changed", "");
        };
        let flow = match flow.authorize(&session, &raw, &self.auth_db).await {
            Ok(f) => f,
            Err(detail) => {
                return Self::failure(
                    if detail == "linking session changed" {
                        403
                    } else {
                        401
                    },
                    detail,
                    "",
                )
            }
        };
        self.rp_link_outcome(
            req,
            flow.finish(
                self.recovery_worker.as_ref().unwrap_or(&self.auth_db),
                assertion,
                provider,
                self.config.sso_allow_super_admin_mapping,
            )
            .await,
        )
    }
    fn rp_link_outcome(
        &self,
        req: &Request<Body>,
        outcome: setjoin_pg::CommandOutcome<Value, setjoin_pg::StatementFailure>,
    ) -> Response<Body> {
        match outcome {
            setjoin_pg::CommandOutcome::Committed(value) => match value["status"].as_str() {
                Some("linked") => finish_response(
                    Response::builder()
                        .status(303)
                        .header("location", "/settings?identity=linked")
                        .header("content-type", "text/html; charset=utf-8"),
                    body("<a href=\"/settings?identity=linked\">See Other</a>.\n\n"),
                ),
                Some("mapping_failed") => {
                    Self::failure(409, "identity link entitlement reconciliation failed", "")
                }
                Some("normalized_failed") => {
                    Self::failure(409, "identity link entitlement reconciliation failed", "")
                }
                _ => Self::rp_classified_link_failure(&value, req.uri().path()),
            },
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                Self::failure(503, "identity link commit failed", "")
            }
            _ => Self::failure(503, "identity link transaction unavailable", ""),
        }
    }
}

impl AuthServer {
    pub(super) fn rp_classified_link_failure(value: &Value, path: &str) -> Response<Body> {
        let code = value["sqlstate"].as_str().unwrap_or("");
        let (status, detail, default) = match code {
            "BZ228" | "BZ241" => (
                400,
                "invalidArguments",
                "Correct the request fields and retry.",
            ),
            "BZ236" | "BZ239" => (
                403,
                "forbidden",
                "Complete the required authorization, approval, or recovery step before retrying.",
            ),
            "BZ229" | "BZ230" | "BZ232" | "BZ233" | "BZ234" | "BZ235" | "BZ237" | "BZ238"
            | "BZ240" => (
                409,
                "conflict",
                "Refresh current state, resolve the conflict, and retry.",
            ),
            "BZ231" => (
                422,
                "unprocessable",
                "Correct the requested operation using the documented runbook and retry.",
            ),
            _ => return Self::failure(409, "identity link failed", path),
        };
        let hint: Value = value["hint"]
            .as_str()
            .and_then(|s| serde_json::from_str(s).ok())
            .unwrap_or(Value::Null);
        let remediation = hint["remediation"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or(default);
        let kind = format!(
            "https://setjoin.com/problems/reducer/{}",
            code.to_ascii_lowercase()
        );
        finish_response(
            Response::builder()
                .status(status)
                .header("content-type", "application/problem+json")
                .header("cache-control", "no-store"),
            body(
                problem::Problem::new(status, detail)
                    .kind(&kind)
                    .instance(path)
                    .remediation(remediation)
                    .code(code)
                    .retryable(false)
                    .body(),
            ),
        )
    }
}

impl AuthServer {
    /// A link-purpose callback that could not carry the session: nothing is linked or minted.
    /// The page sends the browser (same-site, so with its Strict cookies) to the completion route.
    async fn rp_link_hold(
        &self,
        req: &Request<Body>,
        assertion: &setjoin_identity::rp::Assertion,
        provider: &setjoin_identity::rp::Provider,
        name: &str,
        raw_flow: &str,
    ) -> Response<Body> {
        let Some(flow) =
            setjoin_identity::rp::LinkFlow::open(raw_flow, self.config.secret.as_bytes(), provider)
        else {
            return Self::failure(400, "invalid identity link flow", "");
        };
        let worker = self.recovery_worker.as_ref().unwrap_or(&self.auth_db);
        let Some(token) = flow.hold(worker, assertion).await else {
            return Self::failure(
                503,
                "identity link completion could not be held",
                req.uri().path(),
            );
        };
        let next = format!(
            "/auth/oidc/link/complete?provider={}&token={token}",
            percent_encoding::utf8_percent_encode(name, percent_encoding::NON_ALPHANUMERIC)
        );
        let page = format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="refresh" content="0;url={next}">
<title>Continue linking your account</title>
</head>
<body>
<main>
<h1>Continue linking your account</h1>
<p>If this page does not continue automatically, use the link below.</p>
<svg width="9em" height="4em">
<a href="{next}" aria-label="Continue">
<rect x=".5em" y=".5em" width="8em" height="3em" rx=".375em" fill="Canvas" stroke="LinkText" stroke-width="2"/>
<text x="50%" y="50%" dy=".35em" text-anchor="middle" fill="LinkText">Continue</text>
</a>
</svg>
</main>
</body>
</html>"#
        );
        finish_response(
            Response::builder()
                .status(200)
                .header("content-type", "text/html; charset=utf-8")
                .header("cache-control", "no-store")
                .header("referrer-policy", "no-referrer")
                .header("content-security-policy", "default-src 'none'"),
            body(page),
        )
    }

    /// `GET /auth/oidc/link/complete?provider=..&token=..`: the same-site request that carries the
    /// sealed flow, the exact live session and (through the flow) the one-use elevation. The held
    /// assertion is released once, for that provider and flow only.
    pub(super) async fn rp_link_complete(&self, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path().to_owned();
        if self.rp.is_none() {
            return Self::not_found();
        }
        let Some(query) = ingress::federation_query(req.uri()) else {
            return Self::failure(400, "invalid OIDC query", req.uri().path());
        };
        let token = query.get("token").cloned().unwrap_or_default();
        let Some(provider) = self
            .rp
            .as_ref()
            .and_then(|r| r.provider(query.get("provider").map_or("", String::as_str)))
        else {
            return Self::failure(400, "unknown OIDC provider", &path);
        };
        let Some(raw_flow) = cookie_value(req.headers(), "identity_link_flow") else {
            return Self::failure(401, "linking session expired", &path);
        };
        if token.is_empty() {
            return Self::failure(400, "invalid identity link flow", &path);
        }
        let mut reply =
            boxed(|| self.rp_link_finish_held(&req, &provider, &raw_flow, &token)).await;
        append_header(
            reply.headers_mut(),
            "set-cookie",
            &format!(
                "identity_link_flow=; Path=/; Max-Age=0; HttpOnly{}; SameSite=Strict",
                if self.totp_secure(&req) {
                    "; Secure"
                } else {
                    ""
                }
            ),
        );
        reply.headers_mut().insert(
            "cache-control",
            hyper::header::HeaderValue::from_static("no-store"),
        );
        reply
    }

    async fn rp_link_finish_held(
        &self,
        req: &Request<Body>,
        provider: &setjoin_identity::rp::Provider,
        raw_flow: &str,
        token: &str,
    ) -> Response<Body> {
        let Some(flow) =
            setjoin_identity::rp::LinkFlow::open(raw_flow, self.config.secret.as_bytes(), provider)
        else {
            return Self::failure(400, "invalid identity link flow", "");
        };
        let Some(raw) = cookie_value(req.headers(), "access_token").filter(|s| !s.is_empty())
        else {
            return Self::failure(401, "linking session expired", "");
        };
        let Some(session) = setjoin_identity::session::Session::verify(
            &raw,
            self.keys.as_deref(),
            self.legacy.as_ref(),
            &self.config.issuer,
        ) else {
            return Self::failure(403, "linking session changed", "");
        };
        let flow = match flow.authorize(&session, &raw, &self.auth_db).await {
            Ok(f) => f,
            Err(detail) => {
                return Self::failure(
                    if detail == "linking session changed" {
                        403
                    } else {
                        401
                    },
                    detail,
                    "",
                )
            }
        };
        let worker = self.recovery_worker.as_ref().unwrap_or(&self.auth_db);
        let Some(assertion) = flow.take_held(worker, token).await else {
            return Self::failure(401, "link completion expired or already used", "");
        };
        self.rp_link_outcome(
            req,
            flow.finish(
                worker,
                &assertion,
                provider,
                self.config.sso_allow_super_admin_mapping,
            )
            .await,
        )
    }
}

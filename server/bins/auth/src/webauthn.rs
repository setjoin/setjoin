//! WebAuthn HTTP adapter; the verified session supplies every credential owner.
use super::*;
use setjoin_identity::webauthn;
impl AuthServer {
    pub(super) async fn webauthn_list(&self, req: Request<Body>) -> Response<Body> {
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let mut response = match webauthn::list(&self.auth_db, &session).await {
            Ok(raw) => finish_response(
                Response::builder()
                    .status(200)
                    .header("content-type", "application/json"),
                body(
                    raw.replace('&', "\\u0026")
                        .replace('<', "\\u003c")
                        .replace('>', "\\u003e")
                        .replace('\u{2028}', "\\u2028")
                        .replace('\u{2029}', "\\u2029"),
                ),
            ),
            Err(_) => Self::failure(500, "database error", req.uri().path()),
        };
        if req.method() == Method::HEAD {
            if let Some(n) = response.body().size_hint().exact() {
                set_header(response.headers_mut(), "content-length", &(n.to_string()));
            }
            *response.body_mut() = body("");
        }
        response
    }
}
impl AuthServer {
    pub(super) async fn webauthn_name(&self, req: Request<Body>, id: String) -> Response<Body> {
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let path = req.uri().path().to_owned();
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
        let Some(fields) = req
            .into_body()
            .collect()
            .await
            .ok()
            .and_then(|b| ingress::fields(&b.to_bytes(), &["device_name"]).ok())
        else {
            return Self::failure(400, "invalid JSON", &path);
        };
        let name = fields.get("device_name").map_or("", String::as_str);
        if name.is_empty() {
            return Self::failure(400, "device_name required", &path);
        }
        let id = percent_encoding::percent_decode_str(&id)
            .decode_utf8()
            .ok()
            .and_then(|id| webauthn::decode_credential_id(&id));
        let Some(id) = id else {
            return Self::failure(400, "invalid credential id", &path);
        };
        if id.is_empty() {
            return Self::failure(400, "invalid credential id", &path);
        }
        match webauthn::name(&self.auth_db, &session, &id, name).await {
            setjoin_pg::CommandOutcome::Committed(()) => {
                finish_response(Response::builder().status(200), body(""))
            }
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                let mut r = Self::failure(
                    503,
                    "Credential naming outcome unavailable. Inspect the operation before retrying.",
                    &path,
                );
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                r
            }
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(failure)) => {
                Self::failure(
                    400,
                    &format!("failed: {}", webauthn::statement_error(&failure)),
                    &path,
                )
            }
            _ => Self::failure(400, "failed: database error", &path),
        }
    }
}
impl AuthServer {
    pub(super) async fn webauthn_login_begin(&self, req: Request<Body>) -> Response<Body> {
        let Some(rp) = &self.webauthn else {
            return Self::not_found();
        };
        let email = form_urlencoded_query(req.uri().query().unwrap_or(""), "email");
        let Ok(begin) = rp.begin_login(&self.auth_db, &email).await else {
            return Self::failure(500, "internal error", req.uri().path());
        };
        let (Ok(session), Ok(uid)) = (
            rp.cookies.seal(&begin.session),
            rp.cookies.seal(begin.user.to_string().as_bytes()),
        ) else {
            return Self::failure(500, "internal error", req.uri().path());
        };
        let mut response = finish_response(
            Response::builder()
                .status(200)
                .header("content-type", "application/json"),
            body(begin.options),
        );
        for (name, value) in [("wa_login_sess", session), ("wa_login_uid", uid)] {
            append_header(
                response.headers_mut(),
                "set-cookie",
                &format!(
                    "{name}={value}; Max-Age=300; HttpOnly;{} SameSite=Strict",
                    if self.totp_secure(&req) {
                        " Secure;"
                    } else {
                        ""
                    }
                ),
            );
        }
        if req.method() == Method::HEAD {
            if let Some(n) = response.body().size_hint().exact() {
                set_header(response.headers_mut(), "content-length", &(n.to_string()));
            }
            *response.body_mut() = body("");
        }
        response
    }
}
fn form_urlencoded_query(query: &str, key: &str) -> String {
    // The domain already uses the maintained form parser; keep URL decoding there.
    setjoin_identity::webauthn::query_value(query, key)
}
impl AuthServer {
    pub(super) async fn webauthn_login_finish(&self, req: Request<Body>) -> Response<Body> {
        let Some(rp) = &self.webauthn else {
            return Self::not_found();
        };
        let (ca_enabled, dt_enabled) = match self.ca_flags().await {
            Ok(v) => v,
            Err(()) => return Self::failure(500, "internal error", req.uri().path()),
        };
        let path = req.uri().path().to_owned();
        let Some(session_cookie) = cookie_value(req.headers(), "wa_login_sess") else {
            return Self::failure(400, "missing session cookie", &path);
        };
        let Some(uid_cookie) = cookie_value(req.headers(), "wa_login_uid") else {
            return Self::failure(400, "missing uid cookie", &path);
        };
        let transport = match rp.login_transport(&uid_cookie, &session_cookie) {
            Ok(t) => t,
            Err(detail) => return Self::failure(400, detail, &path),
        };
        let ip = self.client_ip(&req).to_string();
        let secure = self.totp_secure(&req);
        let agent = req
            .headers()
            .get("user-agent")
            .and_then(|h| h.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let (parts, incoming) = req.into_parts();
        let raw = match Limited::new(incoming, 1 << 20).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return Self::failure(400, "invalid request body", &path),
        };
        let dpop_jwk = ingress::typed_fields(&raw, &[("dpop_jwk", ingress::Field::Object)])
            .ok()
            .and_then(|mut m| m.remove("dpop_jwk"))
            .filter(Value::is_object);
        let dpop_jkt = match self.resolve_dpop_cnf(dpop_jwk.as_ref(), &path).await {
            Ok(jkt) => jkt,
            Err(reply) => return reply,
        };
        let proof = match rp.finish_login(&self.auth_db, &transport, &raw).await {
            Ok(p) => p,
            Err(webauthn::LoginFailure::Refused(detail)) => {
                let _ = self
                    .app_pool
                    .record_auth_event(
                        None,
                        "login_failed",
                        "webauthn",
                        None,
                        (!ip.is_empty()).then_some(ip.as_str()),
                        None,
                    )
                    .await;
                return Self::failure(401, &format!("login failed: {detail}"), &path);
            }
            Err(webauthn::LoginFailure::Unknown(operation)) => {
                return Self::webauthn_unknown(operation, "Passkey assertion", &path)
            }
        };
        let user = match proof.completion(&self.auth_db).await {
            Ok(Some(u)) => u,
            Ok(None) => return Self::failure(401, "user not found", &path),
            Err(_) => return Self::failure(500, "internal error", &path),
        };
        let (totp, push) = match proof.factors(&self.auth_db).await {
            Ok(factors) => factors,
            Err(_) => return Self::failure(500, "internal error", &path),
        };
        // Go webauthn.go:446 (MFA branch) and issueTokensWithFactors (direct):
        // guest scope after the assertion and credential snapshot, before any CA/token.
        let is_guest = match self.completion_guest_scope(user.user(), &path).await {
            Ok(g) => g,
            Err(reply) => return reply,
        };
        let uri = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        let device_binding = self
            .resolve_device(
                user.user(),
                parts.method.as_str(),
                uri,
                &parts.headers,
                &raw,
            )
            .await;
        // Fresh passwordless WebAuthn enforces CA before EITHER a second-factor
        // challenge or final session issuance.
        let pending_mint = super::ca::PendingMint {
            user_id: user.user(),
            email: user.email(),
            amr: &["hwk"],
            credential_fence: None,
            identity_fence: None,
        };
        let ca_policy_id = match boxed(|| {
            self.evaluate_ca(
                ca_enabled,
                self.ca_context(
                    user.user(),
                    is_guest,
                    &ip,
                    &agent,
                    &device_binding,
                    "webauthn",
                ),
                false,
                Some(&pending_mint),
                &path,
            )
        })
        .await
        {
            Ok(id) => id,
            Err(reply) => return reply,
        };
        if totp || push {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let mut claims = user.claims(
                "mfa_pending",
                &match login::random_jti() {
                    Ok(j) => j,
                    Err(_) => return Self::failure(500, "internal error", &path),
                },
                "",
                &self.config.issuer,
                now,
                300,
                None,
                &[],
            );
            if let Some(obj) = claims.as_object_mut() {
                obj.remove("fam");
            }
            claims["amr"] = json!(["hwk"]);
            let token = match self.sign(&claims) {
                Ok(t) => t,
                Err(_) => return Self::failure(500, "internal error", &path),
            };
            if push && !self.config.vapid_private_key.is_empty() {
                match proof.push_challenge(&self.auth_db, &token).await {
                    setjoin_pg::CommandOutcome::Committed(
                        setjoin_identity::push::Generated::Created(challenge),
                    ) => {
                        let nonce = challenge.nonce().to_owned();
                        self.native_push.enqueue(self.auth_db.clone(), challenge);
                        return Self::json(
                            200,
                            json!({"mfa_required":true,"mfa_method":"push","mfa_token":token,"nonce":nonce,"ttl_seconds":120,"fallback":["totp","backup_codes"]}),
                        );
                    }
                    setjoin_pg::CommandOutcome::Unknown { operation } => {
                        return Self::webauthn_unknown(operation, "Push challenge", &path)
                    }
                    _ => {}
                }
            }
            if !totp {
                return Self::failure(500, "MFA required but no method available", &path);
            }
            return Self::json(
                200,
                json!({"mfa_required":true,"mfa_method":"totp","mfa_token":token,"fallback":["backup_codes"]}),
            );
        }
        let scope = match user.scope(&self.auth_db).await {
            Ok(s) => s,
            Err(_) => return Self::failure(500, "authorization scope resolution failed", &path),
        };
        let guest = match user.admission(&self.auth_db).await {
            Ok((true, guest)) => guest,
            Ok((false, _)) => return finish_response(Response::builder().status(409).header("content-type","application/problem+json").header("cache-control","no-store"), body(problem::Problem::new(409,"Sign-in is temporarily fenced while identity transition security effects converge.").kind("https://setjoin.com/errors/conflict").instance(&path).body())),
            Err(login::AdmissionFailure::AccountType(_)) => {
                return Self::failure(500, "account type resolution failed", &path)
            }
            Err(_) => {
                return Self::failure(500, "identity transition admission resolution failed", &path)
            }
        };
        let family = uuid::Uuid::new_v4().to_string();
        let (Ok(jti), Ok(refresh_jti)) = (login::random_jti(), login::random_jti()) else {
            return Self::failure(500, "token issue failed", &path);
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let factors = vec!["hwk".to_owned()];
        let mut claims = user.claims(
            "access",
            &jti,
            &family,
            &self.config.issuer,
            now,
            self.config.access_seconds,
            scope,
            &factors,
        );
        match user.risk(&self.auth_db).await {
            Ok(Some(risk)) => claims["risk"] = risk,
            Ok(None) => {}
            Err(_) => return Self::failure(500, "token issue failed", &path),
        }
        if guest {
            claims["acct"] = Value::from("guest");
        }
        let mut refresh_claims = user.claims(
            "refresh",
            &refresh_jti,
            &family,
            &self.config.issuer,
            now,
            self.config.refresh_seconds,
            None,
            &[],
        );
        if let Some(jkt) = &dpop_jkt {
            claims["cnf"] = json!({"jkt": jkt});
            refresh_claims["cnf"] = json!({"jkt": jkt});
        }
        let device_claim = self
            .resolve_device_claim(user.user(), &agent, &ip, dt_enabled)
            .await;
        // Frozen Go inherits `sif` from the matched CA policy on WebAuthn completions
        // while keeping full-TTL cookie persistence ("always").
        let (sif, _) = self.session_controls(ca_policy_id).await;
        Self::apply_session_claims(
            &mut claims,
            &mut refresh_claims,
            now,
            device_claim.as_ref(),
            sif,
        );
        let (Ok(access), Ok(refresh)) = (self.sign(&claims), self.sign(&refresh_claims)) else {
            return Self::failure(500, "token issue failed", &path);
        };
        match proof
            .mint(
                &self.auth_db,
                &refresh,
                self.config.refresh_seconds,
                &family,
            )
            .await
        {
            setjoin_pg::CommandOutcome::Committed(v) if v["status"] == "minted" => {}
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                return Self::webauthn_unknown(operation, "Token issuance", &path)
            }
            _ => return Self::failure(500, "An internal error occurred. Please try again.", &path),
        }
        user.record(
            &self.auth_db,
            &access,
            &jti,
            self.config.access_seconds,
            &ip,
            &agent,
            &factors,
        )
        .await;
        let mut response = Self::json(
            200,
            json!({"access_token":access,"refresh_token":refresh,"expires_in":self.config.access_seconds}),
        );
        if let Ok(cookie) = self.access_cookie_header(&access, secure, "always", false) {
            response.headers_mut().insert("set-cookie", cookie);
        }
        response
    }
    fn webauthn_unknown(
        operation: setjoin_contracts::ids::OperationId,
        action: &str,
        path: &str,
    ) -> Response<Body> {
        let mut r = Self::failure(
            503,
            &format!("{action} outcome unavailable. Inspect the operation before retrying."),
            path,
        );
        set_header(
            r.headers_mut(),
            "x-operation-id",
            &(uuid::Uuid::from_bytes(operation.0).to_string()),
        );
        r
    }
}
fn cookie_value(headers: &hyper::HeaderMap, name: &str) -> Option<String> {
    for line in headers
        .get_all("cookie")
        .iter()
        .filter_map(|h| h.to_str().ok())
    {
        for part in line.split(';') {
            if let Ok(cookie) = cookie::Cookie::parse(part.trim()) {
                if cookie.name() == name {
                    return Some(cookie.value_trimmed().to_owned());
                }
            }
        }
    }
    None
}
impl AuthServer {
    pub(super) async fn webauthn_register_begin(&self, req: Request<Body>) -> Response<Body> {
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.webauthn_register_begin_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn webauthn_register_begin_admitted(&self, req: Request<Body>) -> Response<Body> {
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let Some(rp) = &self.webauthn else {
            return Self::not_found();
        };
        let path = req.uri().path().to_owned();
        if session.claims().get("act").is_some_and(|v| !v.is_null()) {
            return self.webauthn_impersonated(&path);
        }
        let mut token = req
            .headers()
            .get("x-mfa-reauth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let ip = self.client_ip(&req).to_string();
        let secure = self.totp_secure(&req);
        let head = req.method() == Method::HEAD;
        if token.is_empty() {
            if let Ok(raw) = Limited::new(req.into_body(), body_cap()).collect().await {
                if let Ok(fields) = ingress::fields(&raw.to_bytes(), &["reauth_token"]) {
                    token = fields.get("reauth_token").cloned().unwrap_or_default();
                }
            }
        }
        let mut response = match rp.begin_registration(&self.auth_db, &session, &token).await {
            setjoin_pg::CommandOutcome::Committed(v) => match v.outcome["status"].as_str() {
                Some("created") => {
                    let enc = match rp.cookies.seal(v.session.as_deref().unwrap_or_default()) {
                        Ok(s) => s,
                        Err(_) => return Self::failure(500, "internal error", &path),
                    };
                    finish_response(
                        Response::builder()
                            .status(200)
                            .header("content-type", "application/json")
                            .header(
                                "set-cookie",
                                format!(
                                    "wa_reg_sess={enc}; Max-Age=300; HttpOnly;{} SameSite=Strict",
                                    if secure { " Secure;" } else { "" }
                                ),
                            ),
                        body(
                            v.options
                                .unwrap_or_default()
                                .replace('&', "\\u0026")
                                .replace('<', "\\u003c")
                                .replace('>', "\\u003e"),
                        ),
                    )
                }
                Some("bound") => Self::json(200, json!({"status":"bound"})),
                Some("bound_dead") => Self::webauthn_problem(
                    409,
                    "this proof already authorized a different ceremony; present a fresh proof",
                    Some("proof_already_bound"),
                    &path,
                ),
                Some("reauth") => {
                    setjoin_identity::totp::audit(
                        &self.auth_db,
                        &session,
                        &ip,
                        "mfa_reauth_refused",
                        "webauthn register begin without a valid possession proof",
                    )
                    .await;
                    Self::totp_reauth(&path)
                }
                Some("revoked") => Self::totp_reauth(&path),
                Some("webauthn_error") => Self::failure(
                    500,
                    &format!(
                        "webauthn error: {}",
                        v.outcome["detail"].as_str().unwrap_or("internal error")
                    ),
                    &path,
                ),
                _ => Self::failure(500, "internal error", &path),
            },
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                return Self::webauthn_unknown(operation, "Registration begin", &path)
            }
            _ => Self::failure(500, "internal error", &path),
        };
        if head {
            if let Some(n) = response.body().size_hint().exact() {
                set_header(response.headers_mut(), "content-length", &(n.to_string()));
            }
            *response.body_mut() = body("");
        }
        response
    }
    fn webauthn_problem(
        status: u16,
        detail: &str,
        code: Option<&str>,
        path: &str,
    ) -> Response<Body> {
        let mut p = problem::Problem::new(status, detail).instance(path);
        if let Some(code) = code {
            p = p.code(code);
        }
        finish_response(
            Response::builder()
                .status(status)
                .header("content-type", "application/problem+json")
                .header("cache-control", "no-store"),
            body(p.body()),
        )
    }
    fn webauthn_impersonated(&self, path: &str) -> Response<Body> {
        Self::webauthn_problem(
            403,
            "impersonated sessions may not manage authentication factors",
            Some("impersonation_forbidden"),
            path,
        )
    }
}
impl AuthServer {
    pub(super) async fn webauthn_register_finish(&self, req: Request<Body>) -> Response<Body> {
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.webauthn_register_finish_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn webauthn_register_finish_admitted(&self, req: Request<Body>) -> Response<Body> {
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let Some(rp) = &self.webauthn else {
            return Self::not_found();
        };
        let path = req.uri().path().to_owned();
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
        if session.claims().get("act").is_some_and(|v| !v.is_null()) {
            return self.webauthn_impersonated(&path);
        }
        let Some(cookie) = cookie_value(req.headers(), "wa_reg_sess") else {
            return Self::failure(400, "missing session cookie", &path);
        };
        if rp.cookies.open(&cookie).is_none() {
            return Self::failure(400, "invalid session cookie", &path);
        }
        let header = req
            .headers()
            .get("x-mfa-reauth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let ip = self.client_ip(&req).to_string();
        let raw = match Limited::new(req.into_body(), 64 << 10).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return Self::failure(400, "invalid request body", &path),
        };
        let token = if !header.is_empty() {
            header
        } else {
            ingress::fields(&raw, &["reauth_token"])
                .ok()
                .and_then(|v| v.get("reauth_token").cloned())
                .unwrap_or_default()
        };
        match rp
            .finish_registration(&self.auth_db, &session, &cookie, &raw, &token, &ip)
            .await
        {
            setjoin_pg::CommandOutcome::Committed(v) => match v["status"].as_str() {
                Some("registered") => finish_response(Response::builder().status(201), body("")),
                Some("invalid_cookie") => Self::failure(400, "invalid session cookie", &path),
                Some("revoked" | "reauth_ceremony") => Self::totp_reauth(&path),
                Some("reauth_gate" | "proving_factor") => {
                    let detail = if v["status"] == "proving_factor" {
                        "possession proof refused: proving factor no longer live"
                    } else {
                        "webauthn register finish without a valid possession proof"
                    };
                    setjoin_identity::totp::audit(
                        &self.auth_db,
                        &session,
                        &ip,
                        "mfa_reauth_refused",
                        detail,
                    )
                    .await;
                    Self::totp_reauth(&path)
                }
                Some("load_error") => Self::failure(
                    400,
                    &format!(
                        "registration failed: {}",
                        v["detail"].as_str().unwrap_or("no rows in result set")
                    ),
                    &path,
                ),
                _ => Self::failure(500, "internal error", &path),
            },
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                Self::webauthn_unknown(operation, "Registration", &path)
            }
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(failure))
                if failure.hint.as_deref() == Some("webauthn-verification") =>
            {
                Self::failure(
                    400,
                    &format!("registration failed: {}", failure.message),
                    &path,
                )
            }
            _ => Self::failure(500, "internal error", &path),
        }
    }
}

impl AuthServer {
    pub(super) async fn webauthn_revoke(&self, req: Request<Body>, id: String) -> Response<Body> {
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        if self.webauthn.is_none() {
            return Self::not_found();
        }
        let path = req.uri().path().to_owned();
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
        if session.claims().get("act").is_some_and(|v| !v.is_null()) {
            return self.webauthn_impersonated(&path);
        }
        let id = percent_encoding::percent_decode_str(&id)
            .decode_utf8()
            .ok()
            .and_then(|id| webauthn::decode_credential_id(&id));
        let Some(id) = id else {
            return Self::failure(400, "invalid credential id", &path);
        };
        if id.is_empty() {
            return Self::failure(400, "invalid credential id", &path);
        }
        let header = req
            .headers()
            .get("x-mfa-reauth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let ip = self.client_ip(&req).to_string();
        let token = if header.is_empty() {
            Limited::new(req.into_body(), body_cap())
                .collect()
                .await
                .ok()
                .and_then(|b| ingress::fields(&b.to_bytes(), &["reauth_token"]).ok())
                .and_then(|v| v.get("reauth_token").cloned())
                .unwrap_or_default()
        } else {
            header
        };
        match webauthn::revoke(&self.auth_db, &session, &id, &token, &ip).await {
            setjoin_pg::CommandOutcome::Committed(v) => match v["status"].as_str() {
                Some("revoked_credential") => {
                    finish_response(Response::builder().status(204), body(""))
                }
                Some("missing") => {
                    Self::failure(400, "credential not found or already revoked", &path)
                }
                Some("update_error") => Self::failure(
                    500,
                    &format!(
                        "failed: {}",
                        v["detail"].as_str().unwrap_or("database error")
                    ),
                    &path,
                ),
                Some("revoked") => Self::totp_reauth(&path),
                Some("reauth_gate" | "proving_factor") => {
                    let detail = if v["status"] == "proving_factor" {
                        "possession proof refused: proving factor no longer live"
                    } else {
                        "webauthn revoke without a valid possession proof"
                    };
                    setjoin_identity::totp::audit(
                        &self.auth_db,
                        &session,
                        &ip,
                        "mfa_reauth_refused",
                        detail,
                    )
                    .await;
                    Self::totp_reauth(&path)
                }
                _ => Self::failure(500, "internal error", &path),
            },
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                Self::webauthn_unknown(operation, "Credential revocation", &path)
            }
            _ => Self::failure(500, "internal error", &path),
        }
    }
}

impl AuthServer {
    pub(super) async fn webauthn_ingress(
        &self,
        req: Request<Body>,
    ) -> Result<Request<Body>, Response<Body>> {
        let (parts, input) = req.into_parts();
        match Limited::new(input, 64 << 10).collect().await {
            Ok(bytes) => Ok(Request::from_parts(parts, body(bytes.to_bytes()))),
            Err(error) => {
                let (status, text) = if error.is::<http_body_util::LengthLimitError>() {
                    (413, "request body too large\n")
                } else {
                    (400, "invalid request body\n")
                };
                Err(finish_response(
                    Response::builder()
                        .status(status)
                        .header("content-type", "text/plain; charset=utf-8")
                        .header("x-content-type-options", "nosniff"),
                    body(text),
                ))
            }
        }
    }
    pub(super) fn webauthn_mux(req: Request<Body>) -> Response<Body> {
        let path = req.uri().path();
        let allow = match path {
            "/auth/webauthn/credentials"
            | "/auth/webauthn/register/begin"
            | "/auth/webauthn/login/begin" => Some("GET, HEAD"),
            "/auth/webauthn/register/finish" | "/auth/webauthn/login/finish" => Some("POST"),
            _ if path
                .strip_prefix("/auth/webauthn/credential/")
                .and_then(|s| s.strip_suffix("/name"))
                .is_some_and(|s| !s.is_empty() && !s.contains('/')) =>
            {
                Some("PUT")
            }
            _ if path
                .strip_prefix("/auth/webauthn/credential/")
                .is_some_and(|s| !s.is_empty() && !s.contains('/')) =>
            {
                Some("DELETE")
            }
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

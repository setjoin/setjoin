//! #334 TOTP HTTP adapter. The verified token alone selects the owner.
use super::*;
use setjoin_identity::{session::Session, totp};
impl AuthServer {
    pub(super) fn totp_session(&self, req: &Request<Body>) -> Result<Session, Response<Body>> {
        let deny = |status, detail| {
            let mut r = Self::failure(status, detail, "");
            if status == 401 {
                set_header(
                    r.headers_mut(),
                    "www-authenticate",
                    &("Bearer realm=\"authserver\""),
                );
            }
            r
        };
        let token =
            Self::presented_access_token(req.headers()).ok_or_else(|| deny(401, "Unauthorized"))?;
        self.verify_presented_access(req, &token, true)
            .map_err(|e| match e {
                dpop::AccessError::Unauthorized => deny(401, "Unauthorized"),
                dpop::AccessError::WrongType => deny(403, "Invalid token type"),
                dpop::AccessError::TokenBinding => Self::dpop_admission_denied(req.uri().path()),
            })
    }
    pub(super) async fn totp_remove(&self, req: Request<Body>) -> Response<Body> {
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
        if session.claims().get("act").is_some_and(|v| !v.is_null()) {
            return Self::totp_problem(
                403,
                "impersonated sessions may not manage authentication factors",
                Some("impersonation_forbidden"),
                &path,
            );
        }
        let ip = self.client_ip(&req).to_string();
        let raw = Limited::new(req.into_body(), body_cap()).collect().await;
        let fields = raw
            .ok()
            .and_then(|b| ingress::fields(&b.to_bytes(), &["step_up_token", "confirm"]).ok());
        let Some(fields) = fields else {
            totp::audit(
                &self.auth_db,
                &session,
                &ip,
                "totp_removal_refused",
                "malformed body",
            )
            .await;
            return Self::failure(400, "invalid JSON", &path);
        };
        if fields.get("confirm").map(String::as_str) != Some("REMOVE") {
            totp::audit(
                &self.auth_db,
                &session,
                &ip,
                "totp_removal_refused",
                "confirmation mismatch",
            )
            .await;
            return Self::failure(400, "type REMOVE to confirm authenticator removal", &path);
        }
        let token = fields.get("step_up_token").map_or("", String::as_str);
        let result = if token.is_empty() {
            setjoin_pg::CommandOutcome::Committed("invalid".to_owned())
        } else {
            totp::remove(&self.auth_db, &session, token, &ip).await
        };
        match result {
            setjoin_pg::CommandOutcome::Committed(s) if s == "removed" => {
                finish_response(Response::builder().status(204), body(""))
            }
            setjoin_pg::CommandOutcome::Committed(s) => {
                let (status, detail, notes) = if s == "not_enabled" {
                    (409, "TOTP is not enabled", "totp not enabled")
                } else {
                    (
                        403,
                        "step-up token invalid or expired",
                        "step-up token invalid, expired, or replayed",
                    )
                };
                totp::audit(&self.auth_db, &session, &ip, "totp_removal_refused", notes).await;
                Self::failure(status, detail, &path)
            }
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                let mut r = Self::failure(
                    503,
                    "TOTP removal outcome unavailable. Inspect the operation before retrying.",
                    &path,
                );
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                r
            }
            _ => Self::failure(500, "totp removal failed", &path),
        }
    }
    fn totp_problem(status: u16, detail: &str, code: Option<&str>, path: &str) -> Response<Body> {
        let mut p = problem::Problem::new(status, detail).instance(path);
        if let Some(c) = code {
            p = p.code(c);
        }
        finish_response(
            Response::builder()
                .status(status)
                .header("content-type", "application/problem+json")
                .header("cache-control", "no-store"),
            body(p.body()),
        )
    }
}

impl AuthServer {
    pub(super) async fn totp_begin(&self, req: Request<Body>) -> Response<Body> {
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let path = req.uri().path().to_owned();
        let ip = self.client_ip(&req).to_string();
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
            return Self::totp_problem(
                403,
                "impersonated sessions may not manage authentication factors",
                Some("impersonation_forbidden"),
                &path,
            );
        }
        let raw = Limited::new(req.into_body(), body_cap()).collect().await;
        let fields = raw
            .ok()
            .and_then(|b| ingress::fields(&b.to_bytes(), &["password", "code"]).ok());
        let Some(fields) = fields else {
            totp::audit(
                &self.auth_db,
                &session,
                &ip,
                "totp_removal_step_up_refused",
                "malformed body",
            )
            .await;
            return Self::failure(400, "invalid JSON", &path);
        };
        let password = fields.get("password").map_or("", String::as_str);
        let code = fields.get("code").map_or("", String::as_str);
        if password.is_empty() || code.is_empty() {
            totp::audit(
                &self.auth_db,
                &session,
                &ip,
                "totp_removal_step_up_refused",
                "missing password or code",
            )
            .await;
            return Self::failure(400, "password and code are required", &path);
        }
        match totp::begin(&self.auth_db, &session, password, code).await {
            Ok(token) => {
                totp::audit(
                    &self.auth_db,
                    &session,
                    &ip,
                    "totp_removal_step_up_authorized",
                    "",
                )
                .await;
                Self::json(200, json!({"expires_in":300,"step_up_token":token}))
            }
            Err(totp::Failure::Reply(status, detail, notes)) => {
                if let Some(notes) = notes {
                    totp::audit(
                        &self.auth_db,
                        &session,
                        &ip,
                        "totp_removal_step_up_refused",
                        notes,
                    )
                    .await;
                }
                Self::failure(status, detail, &path)
            }
            Err(totp::Failure::Unknown(operation)) => {
                let mut r = Self::failure(
                    503,
                    "TOTP step-up outcome unavailable. Inspect the operation before retrying.",
                    &path,
                );
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                r
            }
        }
    }
}

impl AuthServer {
    pub(super) fn totp_reauth(path: &str) -> Response<Body> {
        finish_response(Response::builder().status(403).header("content-type","application/problem+json").header("cache-control","no-store"), body(problem::Problem::new(403,"prove possession at /auth/mfa/reauth (or the possession endpoints for C1 accounts) and retry with the issued reauth_token")
                .kind("https://setjoin.com/errors/reauth-required").title("Re-authentication required").instance(path).remediation("reauth").code("reauth_required").body()))
    }
    pub(super) async fn totp_setup(&self, req: Request<Body>) -> Response<Body> {
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.totp_setup_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn totp_setup_admitted(&self, req: Request<Body>) -> Response<Body> {
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let path = req.uri().path().to_owned();
        let ip = self.client_ip(&req).to_string();
        let head = req.method() == Method::HEAD;
        if session.claims().get("act").is_some_and(|v| !v.is_null()) {
            return Self::totp_problem(
                403,
                "impersonated sessions may not manage authentication factors",
                Some("impersonation_forbidden"),
                &path,
            );
        }
        let mut token = req
            .headers()
            .get("x-mfa-reauth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        if token.is_empty() {
            if let Ok(raw) = Limited::new(req.into_body(), body_cap()).collect().await {
                if let Ok(v) = ingress::fields(&raw.to_bytes(), &["reauth_token"]) {
                    token = v.get("reauth_token").cloned().unwrap_or_default();
                }
            }
        }
        let result = totp::setup(&self.auth_db, &session, &token).await;
        let mut response = match result {
            setjoin_pg::CommandOutcome::Committed(v) => match v["status"].as_str() {
                Some("created" | "resume") => {
                    if v["status"] == "created" {
                        totp::audit(&self.auth_db, &session, &ip, "totp_setup_initiated", "").await;
                    }
                    Self::json(
                        200,
                        json!({"enrollment_id":v["enrollment_id"],"provisioning_uri":totp::provisioning_uri(v["secret"].as_str().unwrap_or(""),session.text("email"),&self.config.issuer)}),
                    )
                }
                Some("reauth") => {
                    totp::audit(
                        &self.auth_db,
                        &session,
                        &ip,
                        "mfa_reauth_refused",
                        "totp setup without a valid possession proof",
                    )
                    .await;
                    Self::totp_reauth(&path)
                }
                Some("revoked") => Self::totp_reauth(&path),
                Some("bound") => Self::totp_problem(
                    409,
                    "this proof already authorized a different enrollment; present a fresh proof",
                    Some("proof_already_bound"),
                    &path,
                ),
                Some("internal") => Self::failure(500, "internal error", &path),
                _ => Self::failure(500, "totp setup failed", &path),
            },
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                let mut r = Self::failure(
                    503,
                    "TOTP setup outcome unavailable. Inspect the operation before retrying.",
                    &path,
                );
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                r
            }
            _ => Self::failure(500, "totp setup failed", &path),
        };
        if head {
            if let Some(n) = response.body().size_hint().exact().filter(|n| *n > 0) {
                set_header(response.headers_mut(), "content-length", &(n.to_string()));
            }
            *response.body_mut() = body("");
        }
        response
    }
}

impl AuthServer {
    pub(super) async fn totp_confirm(&self, req: Request<Body>) -> Response<Body> {
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.totp_confirm_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn totp_confirm_admitted(&self, req: Request<Body>) -> Response<Body> {
        let session = match self.totp_session(&req) {
            Ok(s) => s,
            Err(r) => return r,
        };
        let path = req.uri().path().to_owned();
        let ip = self.client_ip(&req).to_string();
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
            return Self::totp_problem(
                403,
                "impersonated sessions may not manage authentication factors",
                Some("impersonation_forbidden"),
                &path,
            );
        }
        let header = req
            .headers()
            .get("x-mfa-reauth")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let fields = match Limited::new(req.into_body(), body_cap())
            .collect()
            .await
            .ok()
            .and_then(|b| {
                ingress::fields(&b.to_bytes(), &["code", "enrollment_id", "reauth_token"]).ok()
            }) {
            Some(v) => v,
            None => return Self::failure(400, "invalid JSON", &path),
        };
        let code = fields.get("code").map_or("", String::as_str);
        let id = fields.get("enrollment_id").map_or("", String::as_str);
        if code.is_empty() || id.is_empty() {
            return Self::failure(400, "code and enrollment_id are required", &path);
        }
        let token = if header.is_empty() {
            fields.get("reauth_token").map_or("", String::as_str)
        } else {
            &header
        };
        match totp::confirm(&self.auth_db, &session, token, id, code, &ip).await {
            setjoin_pg::CommandOutcome::Committed(v) => match v["status"].as_str() {
                Some("confirmed") => finish_response(Response::builder().status(204), body("")),
                Some("invalid_code") => Self::failure(401, "invalid code", &path),
                Some("reauth_gate") => {
                    totp::audit(
                        &self.auth_db,
                        &session,
                        &ip,
                        "mfa_reauth_refused",
                        "totp confirm binding without a valid possession proof",
                    )
                    .await;
                    Self::totp_reauth(&path)
                }
                Some("reauth_binding" | "revoked") => Self::totp_reauth(&path),
                Some("proving_factor") => {
                    totp::audit(
                        &self.auth_db,
                        &session,
                        &ip,
                        "mfa_reauth_refused",
                        "possession proof refused: proving factor no longer live",
                    )
                    .await;
                    Self::totp_reauth(&path)
                }
                Some("state_changed") => {
                    Self::failure(409, "totp state changed; present a fresh proof", &path)
                }
                Some("internal") => Self::failure(500, "internal error", &path),
                _ => Self::failure(500, "totp confirmation failed", &path),
            },
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                let mut r = Self::failure(
                    503,
                    "TOTP confirmation outcome unavailable. Inspect the operation before retrying.",
                    &path,
                );
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                r
            }
            _ => Self::failure(500, "totp confirmation failed", &path),
        }
    }
}

impl AuthServer {
    pub(super) fn totp_pending(&self, token: &str) -> Option<Session> {
        let s = Session::verify(
            token,
            self.keys.as_deref(),
            self.legacy.as_ref()?,
            &self.config.issuer,
        )?;
        if s.text("typ") != "mfa_pending" {
            return None;
        }
        let c = s.claims();
        if c.get("credential_fence")
            .is_some_and(|v| !v.is_null() && !v.is_string())
        {
            return None;
        }
        if c.get("amr").is_some_and(|v| {
            !v.is_null() && !v.as_array().is_some_and(|a| a.iter().all(Value::is_string))
        }) {
            return None;
        }
        if let Some(f) = c.get("identity_fence").filter(|v| !v.is_null()) {
            if !f.is_object() {
                return None;
            }
            for key in [
                "source_id",
                "source_generation",
                "link_id",
                "link_generation",
            ] {
                if f.get(key)
                    .is_some_and(|v| !v.is_null() && v.as_i64().is_none())
                {
                    return None;
                }
            }
        }
        Some(s)
    }
    pub(super) fn totp_identity_changed(v: &Value, path: &str, detail: &str) -> Response<Body> {
        if v["sqlstate"] == "BZ235" {
            let hint: Value = v["hint"]
                .as_str()
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or(Value::Null);
            let remediation = hint["remediation"]
                .as_str()
                .filter(|s| !s.is_empty())
                .unwrap_or("Refresh current state, resolve the conflict, and retry.");
            finish_response(
                Response::builder()
                    .status(409)
                    .header("content-type", "application/problem+json")
                    .header("cache-control", "no-store"),
                body(
                    problem::Problem::new(409, "conflict")
                        .kind("https://setjoin.com/problems/reducer/bz235")
                        .instance(path)
                        .remediation(remediation)
                        .code("BZ235")
                        .retryable(false)
                        .body(),
                ),
            )
        } else {
            Self::failure(409, detail, path)
        }
    }
    pub(super) async fn totp_bootstrap_setup(&self, req: Request<Body>) -> Response<Body> {
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.totp_bootstrap_setup_admitted(req)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn totp_bootstrap_setup_admitted(&self, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let ip = self.client_ip(&req).to_string();
        let fields = match Limited::new(req.into_body(), body_cap())
            .collect()
            .await
            .ok()
            .and_then(|b| ingress::fields(&b.to_bytes(), &["mfa_token"]).ok())
        {
            Some(v) => v,
            None => return Self::failure(400, "invalid JSON", &path),
        };
        let token = fields.get("mfa_token").map_or("", String::as_str);
        let Some(session) = self.totp_pending(token) else {
            return Self::failure(401, "invalid MFA token", &path);
        };
        if session.claims().get("act").is_some_and(|v| !v.is_null()) {
            return Self::totp_problem(
                403,
                "impersonated sessions may not manage authentication factors",
                Some("impersonation_forbidden"),
                &path,
            );
        }
        match totp::bootstrap_setup(&self.auth_db,&session,token).await {
            setjoin_pg::CommandOutcome::Committed(v)=>match v["status"].as_str(){
                Some("created"|"resume")=>Self::json(200,json!({"enrollment_id":v["enrollment_id"],"provisioning_uri":totp::provisioning_uri(v["secret"].as_str().unwrap_or(""),session.text("email"),&self.config.issuer)})),
                Some("reauth")=>{totp::audit(&self.auth_db,&session,&ip,"mfa_reauth_refused","bootstrap enrollment setup without a valid possession proof").await;Self::totp_reauth(&path)},
                Some("revoked")=>Self::totp_reauth(&path),
                Some("identity_changed")=>Self::totp_identity_changed(&v,&path,"authentication identity changed before MFA enrollment"),
                Some("credential_changed")=>Self::failure(401,"Credentials changed during sign-in. Please authenticate again.",&path),
                Some("internal")=>Self::failure(500,"internal error",&path),
                Some("state_changed")=>Self::failure(409,"MFA enrollment state changed; sign in again",&path),
                Some("bound")=>Self::totp_problem(409,"this proof already authorized a different enrollment; sign in again for a fresh proof",Some("proof_already_bound"),&path),
                _=>Self::failure(500,"totp setup failed",&path)
            },
            setjoin_pg::CommandOutcome::Unknown{operation}=>{let mut r=Self::failure(503,"TOTP setup outcome unavailable. Inspect the operation before retrying.",&path);set_header(r.headers_mut(), "x-operation-id", &(uuid::Uuid::from_bytes(operation.0).to_string()));r},
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable)=>Self::failure(503,"identity mint fence unavailable",&path),
            _=>Self::failure(500,"totp setup failed",&path)
        }
    }
}

#[derive(Clone)]
pub(super) struct MfaTokens {
    pub(super) access: String,
    pub(super) refresh: String,
    pub(super) family: String,
    pub(super) jti: String,
    pub(super) factors: Vec<String>,
    pub(super) persist: String,
}
/// Whether a completion mint may proceed for a guest principal. MFA completions
/// mint `acct: guest` (Go issueTokensWithFactors). SSO refuses at mint time: this is an
/// intentional Rust divergence from Go (which issues the token), recorded in
/// server-rust/tests/conformance/identity-rp/divergences.json, and is the mint-time belt
/// behind identity/src/rp/account.rs:215-244.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum GuestMint {
    Allow,
    Refuse,
}
impl AuthServer {
    /// Go evaluateCompletionConditionalAccess → populateGuestCAScope (auth.go:2603,
    /// 2499-2517): every factor completion resolves guest scope before domain
    /// scope. An error, no row or a NULL is Go's 503 (a Scan failure).
    pub(super) async fn completion_guest_scope(
        &self,
        user: i64,
        path: &str,
    ) -> Result<bool, Response<Body>> {
        let rows = self
            .auth_db
            .protocol_query_contract(
                &setjoin_identity::sql::IS_GUEST_ACCOUNT,
                &[(&user, setjoin_pg::Type::INT8)],
            )
            .await;
        match rows {
            Ok(rows) => match rows.first().and_then(|r| r.try_get::<_, bool>(0).ok()) {
                Some(guest) => Ok(guest),
                None => Err(Self::failure(
                    503,
                    "conditional access context unavailable",
                    path,
                )),
            },
            _ => Err(Self::failure(
                503,
                "conditional access context unavailable",
                path,
            )),
        }
    }
    pub(super) fn totp_secure(&self, req: &Request<Body>) -> bool {
        if let Some(auth_meta) = req
            .extensions()
            .get::<setjoin_authz::auth_authority::AuthRequestMeta>()
        {
            return self.config.cookie_secure || auth_meta.tls || auth_meta.proto == "https";
        }
        let (_, scheme) = Self::csrf_context(req);
        let meta = req.extensions().get::<ConnectionMeta>();
        let trusted = meta.is_some_and(|m| {
            m.peer.ip().is_loopback()
                || self
                    .config
                    .trusted_proxies
                    .iter()
                    .any(|n| n.contains(&m.peer.ip()))
        });
        self.config.cookie_secure
            || meta.is_some_and(|m| m.tls)
            || ((self.config.trust_proxy || trusted) && scheme == "https")
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn mfa_tokens(
        &self,
        user: &totp::CompletionUser,
        pending: &Session,
        path: &str,
        family: Option<String>,
        factors: Option<Vec<String>>,
        risk: Option<Value>,
        dpop_jkt: Option<String>,
        device: setjoin_authz::device::DeviceRequest<'_>,
        ip: &str,
        agent: &str,
        ca_enabled: bool,
        dt_enabled: bool,
    ) -> Result<MfaTokens, Response<Body>> {
        let is_guest = self.completion_guest_scope(user.user(), path).await?;
        let device_binding = self
            .resolve_device(
                user.user(),
                device.method,
                device.uri,
                device.headers,
                device.body,
            )
            .await;
        let factors = factors.unwrap_or_else(|| totp::factors(pending));
        let auth_method = Self::auth_method_from_completed_factors(&factors);
        let ca_policy_id = boxed(|| {
            self.evaluate_ca(
                ca_enabled,
                self.ca_context(
                    user.user(),
                    is_guest,
                    ip,
                    agent,
                    &device_binding,
                    auth_method,
                ),
                true,
                None,
                path,
            )
        })
        .await?;
        boxed(|| {
            self.completion_tokens(
                user,
                path,
                family,
                factors,
                GuestMint::Allow,
                risk,
                dpop_jkt,
                ca_policy_id,
                dt_enabled,
                ip,
                agent,
            )
        })
        .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn completion_tokens(
        &self,
        user: &totp::CompletionUser,
        path: &str,
        family: Option<String>,
        factors: Vec<String>,
        guest_mint: GuestMint,
        risk: Option<Value>,
        dpop_jkt: Option<String>,
        ca_policy_id: i64,
        dt_enabled: bool,
        ip: &str,
        agent: &str,
    ) -> Result<MfaTokens, Response<Body>> {
        let scope = user
            .scope(&self.auth_db)
            .await
            .map_err(|_| Self::failure(500, "authorization scope resolution failed", path))?;
        let guest = match user.admission(&self.auth_db).await {
            Ok((true, false)) => false,
            Ok((true, true)) if guest_mint == GuestMint::Allow => true,
            // Intentional Rust divergence from Go (Go's P17, auth.go:1576-1589,
            // refuses guests only at resolution; its later mint lookup can still
            // derive acct: guest): Rust also refuses at mint time, belt behind
            // identity/src/rp/account.rs:215-244. Recorded in
            // server-rust/tests/conformance/identity-rp/divergences.json.
            Ok((true, true)) => {
                return Err(Self::failure(503, "conditional access context unavailable", path))
            }
            Ok((false, _)) => return Err(finish_response(Response::builder().status(409).header("content-type","application/problem+json").header("cache-control","no-store"), body(problem::Problem::new(409,"Sign-in is temporarily fenced while identity transition security effects converge.").kind("https://setjoin.com/errors/conflict").instance(path).body()))),
            Err(login::AdmissionFailure::AccountType(_)) => {
                return Err(Self::failure(500, "account type resolution failed", path))
            }
            Err(_) => {
                return Err(Self::failure(
                    500,
                    "identity transition admission resolution failed",
                    path,
                ))
            }
        };
        let family = family.unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
        let jti =
            login::random_jti().map_err(|_| Self::failure(500, "token issue failed", path))?;
        let refresh_jti =
            login::random_jti().map_err(|_| Self::failure(500, "token issue failed", path))?;
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let mut access = user.claims(
            "access",
            &jti,
            &family,
            &self.config.issuer,
            now,
            self.config.access_seconds,
            scope,
            &factors,
        );
        // #454: the caller read the risk before any factor or assertion was spent.
        if let Some(risk) = risk {
            access["risk"] = risk;
        }
        if guest {
            access["acct"] = Value::from("guest");
        }
        let mut refresh = user.claims(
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
            access["cnf"] = json!({"jkt": jkt});
            refresh["cnf"] = json!({"jkt": jkt});
        }
        let device_claim = self
            .resolve_device_claim(user.user(), agent, ip, dt_enabled)
            .await;
        // Frozen Go inherits `sif` from the matched CA policy on MFA completions while
        // preserving full-TTL cookie persistence ("always") unless set by password login.
        let (sif, _) = self.session_controls(ca_policy_id).await;
        Self::apply_session_claims(&mut access, &mut refresh, now, device_claim.as_ref(), sif);
        Ok(MfaTokens {
            access: self
                .sign(&access)
                .map_err(|_| Self::failure(500, "token issue failed", path))?,
            refresh: self
                .sign(&refresh)
                .map_err(|_| Self::failure(500, "token issue failed", path))?,
            family,
            jti,
            factors,
            persist: "always".to_owned(),
        })
    }
    async fn mfa_publish(
        &self,
        user: &totp::CompletionUser,
        tokens: MfaTokens,
        ip: &str,
        agent: &str,
        secure: bool,
    ) -> Response<Body> {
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
        self.mfa_response(tokens, secure)
    }
    pub(super) fn mfa_response(&self, tokens: MfaTokens, secure: bool) -> Response<Body> {
        let mut r = Self::json(
            200,
            json!({"access_token":tokens.access,"refresh_token":tokens.refresh,"expires_in":self.config.access_seconds}),
        );
        if let Ok(cookie) =
            self.access_cookie_header(&tokens.access, secure, &tokens.persist, false)
        {
            r.headers_mut().insert("set-cookie", cookie);
        }
        r
    }
    pub(super) async fn totp_verify(&self, req: Request<Body>) -> Response<Body> {
        let (ca_enabled, dt_enabled) = match self.ca_flags().await {
            Ok(v) => v,
            Err(()) => return Self::failure(500, "internal error", req.uri().path()),
        };
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.totp_verify_admitted(req, ca_enabled, dt_enabled)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn totp_verify_admitted(
        &self,
        req: Request<Body>,
        ca_enabled: bool,
        dt_enabled: bool,
    ) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let ip = self.client_ip(&req).to_string();
        let secure = self.totp_secure(&req);
        let agent = req
            .headers()
            .get("user-agent")
            .and_then(|s| s.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let (parts, incoming) = req.into_parts();
        let raw = match Limited::new(incoming, 1 << 20).collect().await {
            Ok(v) => v.to_bytes(),
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let input = match ingress::typed_fields(
            &raw,
            &[
                ("mfa_token", ingress::Field::Text),
                ("code", ingress::Field::Text),
                ("dpop_jwk", ingress::Field::Object),
            ],
        ) {
            Ok(v) => v,
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let token = input.get("mfa_token").and_then(Value::as_str).unwrap_or("");
        let Some(pending) = self.totp_pending(token) else {
            return Self::failure(401, "invalid MFA token", &path);
        };
        let dpop_jkt = match self.resolve_dpop_cnf(input.get("dpop_jwk"), &path).await {
            Ok(jkt) => jkt,
            Err(reply) => return reply,
        };
        let code = input.get("code").and_then(Value::as_str).unwrap_or("");
        // #454 (Q4): read the risk claim before the factor is consumed; a failed read refuses
        // here, so no factor is spent and no token is signed or stored.
        let risk = match pending.risk(&self.auth_db).await {
            Ok(risk) => risk,
            Err(_) => return Self::failure(500, "token issue failed", &path),
        };
        match totp::cycle(&self.auth_db, &pending, code).await {
            setjoin_pg::CommandOutcome::Committed(s) => match s.as_str() {
                "accepted" => {}
                "locked" => {
                    return Self::failure(
                        429,
                        "account locked due to too many TOTP failures",
                        &path,
                    )
                }
                "invalid" => return Self::failure(401, "invalid TOTP code", &path),
                _ => return Self::failure(500, "internal error", &path),
            },
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                let mut r = Self::failure(
                    503,
                    "TOTP verification outcome unavailable. Inspect the operation before retrying.",
                    &path,
                );
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                return r;
            }
            _ => return Self::failure(500, "internal error", &path),
        }
        let user = match totp::CompletionUser::load(&self.auth_db, &pending).await {
            Ok(Some(u)) => u,
            Ok(None) => return Self::failure(401, "user not found", &path),
            Err(_) => return Self::failure(500, "internal error", &path),
        };
        let uri = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        let tokens = match boxed(|| {
            self.mfa_tokens(
                &user,
                &pending,
                &path,
                None,
                None,
                risk,
                dpop_jkt,
                setjoin_authz::device::DeviceRequest {
                    headers: &parts.headers,
                    method: parts.method.as_str(),
                    uri,
                    body: &raw,
                },
                &ip,
                &agent,
                ca_enabled,
                dt_enabled,
            )
        })
        .await
        {
            Ok(t) => t,
            Err(r) => return r,
        };
        match totp::mint(
            &self.auth_db,
            &pending,
            &tokens.refresh,
            self.config.refresh_seconds,
            &tokens.family,
        )
        .await
        {
            setjoin_pg::CommandOutcome::Committed(v) => match v["status"].as_str() {
                Some("minted") => {}
                Some("revoked") => return Self::failure(401, "invalid MFA token", &path),
                Some("credential_changed") => {
                    return Self::failure(
                        401,
                        "Credentials changed during sign-in. Please authenticate again.",
                        &path,
                    )
                }
                Some("identity_changed") => {
                    return if v["sqlstate"] == "BZ235" {
                        Self::totp_identity_changed(&v, &path, "")
                    } else {
                        Self::failure(
                            500,
                            "identity transition admission resolution failed",
                            &path,
                        )
                    }
                }
                _ => {
                    return Self::failure(
                        500,
                        "An internal error occurred. Please try again.",
                        &path,
                    )
                }
            },
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                let mut r = Self::failure(
                    503,
                    "Token issuance outcome unavailable. Look up the operation before retrying.",
                    &path,
                );
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                return r;
            }
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable) => {
                return Self::failure(503, "identity mint fence unavailable", &path)
            }
            _ => return Self::failure(500, "An internal error occurred. Please try again.", &path),
        }
        Self::threat_user(
            self.mfa_publish(&user, tokens, &ip, &agent, secure).await,
            user.user(),
        )
    }
}

impl AuthServer {
    pub(super) async fn totp_bootstrap_confirm(&self, req: Request<Body>) -> Response<Body> {
        let (ca_enabled, dt_enabled) = match self.ca_flags().await {
            Ok(v) => v,
            Err(()) => return Self::failure(500, "internal error", req.uri().path()),
        };
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply =
            boxed(|| self.totp_bootstrap_confirm_admitted(req, ca_enabled, dt_enabled)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn totp_bootstrap_confirm_admitted(
        &self,
        req: Request<Body>,
        ca_enabled: bool,
        dt_enabled: bool,
    ) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let ip = self.client_ip(&req).to_string();
        let secure = self.totp_secure(&req);
        let agent = req
            .headers()
            .get("user-agent")
            .and_then(|s| s.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let (parts, incoming) = req.into_parts();
        let raw = match Limited::new(incoming, 1 << 20).collect().await {
            Ok(v) => v.to_bytes(),
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let input = match ingress::typed_fields(
            &raw,
            &[
                ("mfa_token", ingress::Field::Text),
                ("code", ingress::Field::Text),
                ("enrollment_id", ingress::Field::Text),
                ("dpop_jwk", ingress::Field::Object),
            ],
        ) {
            Ok(v) => v,
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let token = input.get("mfa_token").and_then(Value::as_str).unwrap_or("");
        let Some(pending) = self.totp_pending(token) else {
            return Self::failure(401, "invalid MFA token", &path);
        };
        if pending.claims().get("act").is_some_and(|v| !v.is_null()) {
            return Self::totp_problem(
                403,
                "impersonated sessions may not manage authentication factors",
                Some("impersonation_forbidden"),
                &path,
            );
        }
        let code = input.get("code").and_then(Value::as_str).unwrap_or("");
        let id = input
            .get("enrollment_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        if code.is_empty() || id.is_empty() {
            return Self::failure(400, "code and enrollment_id are required", &path);
        }
        let dpop_jkt = match self.resolve_dpop_cnf(input.get("dpop_jwk"), &path).await {
            Ok(jkt) => jkt,
            Err(reply) => return reply,
        };
        let signed = !pending.text("credential_fence").is_empty()
            || pending
                .claims()
                .get("identity_fence")
                .is_some_and(|v| !v.is_null());
        let early = if signed {
            match totp::CompletionUser::load(&self.auth_db, &pending).await {
                Ok(Some(u)) => Some(u),
                Ok(None) => return Self::failure(401, "user not found", &path),
                Err(_) => return Self::failure(500, "internal error", &path),
            }
        } else {
            None
        };
        // #454 (Q4): read the risk claim before the factor is consumed; a failed read refuses
        // here, so no factor is spent and no token is signed or stored.
        let risk = match pending.risk(&self.auth_db).await {
            Ok(risk) => risk,
            Err(_) => return Self::failure(500, "token issue failed", &path),
        };
        let prepared = std::sync::Mutex::<Option<(totp::CompletionUser, MfaTokens)>>::new(None);
        let failed = std::sync::Mutex::<Option<Response<Body>>>::new(None);
        let output = &prepared;
        let failure = &failed;
        let pending_ref = &pending;
        let path_ref = &path;
        let risk_ref = &risk;
        let dpop_jkt_ref = &dpop_jkt;
        let uri_ref = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        let headers_ref = &parts.headers;
        let method_ref = parts.method.as_str();
        let raw_ref = &raw;
        let ip_ref = ip.as_str();
        let agent_ref = agent.as_str();
        let result = boxed(|| {
            totp::bootstrap_confirm(
                &self.auth_db,
                &pending,
                token,
                id,
                code,
                &ip,
                |family| async move {
                    let user = match early {
                        Some(u) => u,
                        None => {
                            match totp::CompletionUser::load(&self.auth_db, pending_ref).await {
                                Ok(Some(u)) => u,
                                Err(_) => {
                                    *failure
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                        Some(Self::failure(500, "internal error", path_ref));
                                    return Err(json!({"status":"completion_reply"}));
                                }
                                _ => {
                                    *failure
                                        .lock()
                                        .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                        Some(Self::failure(401, "user not found", path_ref));
                                    return Err(json!({"status":"completion_reply"}));
                                }
                            }
                        }
                    };
                    let tokens = match boxed(|| {
                        self.mfa_tokens(
                            &user,
                            pending_ref,
                            path_ref,
                            Some(family),
                            None,
                            risk_ref.clone(),
                            dpop_jkt_ref.clone(),
                            setjoin_authz::device::DeviceRequest {
                                headers: headers_ref,
                                method: method_ref,
                                uri: uri_ref,
                                body: raw_ref,
                            },
                            ip_ref,
                            agent_ref,
                            ca_enabled,
                            dt_enabled,
                        )
                    })
                    .await
                    {
                        Ok(t) => t,
                        Err(r) => {
                            *failure
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(r);
                            return Err(json!({"status":"completion_reply"}));
                        }
                    };
                    let anchor = totp::MfaAnchor {
                        refresh: tokens.refresh.clone(),
                        lifetime: self.config.refresh_seconds,
                    };
                    *output
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((user, tokens));
                    Ok(anchor)
                },
                |result| {
                    let minted = result["status"] == "minted";
                    let prepared = if minted {
                        prepared
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .clone()
                    } else {
                        None
                    };
                    let ip = &ip;
                    let agent = &agent;
                    async move {
                        if let Some((user, tokens)) = prepared {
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
        .await;
        match result {
            setjoin_pg::CommandOutcome::Committed(v) => match v["status"].as_str() {
                Some("minted") => {
                    let Some((user, tokens)) = prepared
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    else {
                        return Self::failure(500, "internal error", &path);
                    };
                    Self::threat_user(self.mfa_response(tokens, secure), user.user())
                }
                Some("completion_reply") => {
                    let Some(reply) = failed
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .take()
                    else {
                        return Self::failure(500, "internal error", &path);
                    };
                    reply
                }
                Some("identity_changed") => Self::totp_identity_changed(
                    &v,
                    &path,
                    "authentication identity changed before MFA enrollment",
                ),
                Some("credential_changed") => Self::failure(
                    401,
                    "Credentials changed during sign-in. Please authenticate again.",
                    &path,
                ),
                Some("state_changed") => {
                    Self::failure(409, "MFA enrollment state changed; sign in again", &path)
                }
                Some("revoked" | "reauth_binding") => Self::totp_reauth(&path),
                Some("locked") => {
                    Self::failure(429, "account locked due to too many TOTP failures", &path)
                }
                Some("invalid_code") => Self::failure(401, "invalid TOTP code", &path),
                Some("store_failed") => {
                    Self::failure(500, "An internal error occurred. Please try again.", &path)
                }
                _ => Self::failure(500, "totp confirmation failed", &path),
            },
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                let mut r = Self::failure(
                    503,
                    "TOTP enrollment outcome unavailable. Inspect the operation before retrying.",
                    &path,
                );
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                r
            }
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable) => {
                Self::failure(503, "identity mint fence unavailable", &path)
            }
            _ => Self::failure(500, "totp confirmation failed", &path),
        }
    }
}

impl AuthServer {
    pub(super) async fn totp_login_challenge(
        &self,
        proof: &login::PasswordProof,
        policy: Option<&Value>,
        path: &str,
    ) -> Response<Body> {
        let (token, jti) = match self.password_pending(proof) {
            Ok(value) => value,
            Err(()) => return Self::failure(500, "token issue failed", path),
        };
        if let Some(policy) = policy {
            match login::bootstrap_mfa_grant(&self.auth_db, proof, &token, &jti).await {
                setjoin_pg::CommandOutcome::Committed(true) => {}
                setjoin_pg::CommandOutcome::Unknown { operation } => {
                    let mut r = Self::failure(
                        503,
                        "MFA challenge outcome unavailable. Inspect the operation before retrying.",
                        path,
                    );
                    set_header(
                        r.headers_mut(),
                        "x-operation-id",
                        &(uuid::Uuid::from_bytes(operation.0).to_string()),
                    );
                    return r;
                }
                _ => return Self::failure(500, "token issue failed", path),
            }
            let mut out = json!({"status":"mfa_enrollment_required","mfa_required":true,"mfa_token":token,"reason":"enrollment_required"});
            if let Some(message) = policy
                .get("message")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                out["message"] = json!(message);
            }
            return Self::json(403, out);
        }
        Self::json(
            202,
            json!({"status":"mfa_required","mfa_required":true,"mfa_method":"totp","mfa_token":token,"fallback":["backup_codes"]}),
        )
    }
}

impl AuthServer {
    pub(super) async fn backup_verify(&self, req: Request<Body>) -> Response<Body> {
        let (ca_enabled, dt_enabled) = match self.ca_flags().await {
            Ok(v) => v,
            Err(()) => return Self::failure(500, "internal error", req.uri().path()),
        };
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.backup_verify_admitted(req, ca_enabled, dt_enabled)).await;
        self.threat_tail(admitted, reply).await
    }
    async fn backup_verify_admitted(
        &self,
        req: Request<Body>,
        ca_enabled: bool,
        dt_enabled: bool,
    ) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let ip = self.client_ip(&req).to_string();
        let secure = self.totp_secure(&req);
        let agent = req
            .headers()
            .get("user-agent")
            .and_then(|s| s.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let (parts, incoming) = req.into_parts();
        let raw = match Limited::new(incoming, 1 << 20).collect().await {
            Ok(v) => v.to_bytes(),
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let input = match ingress::typed_fields(
            &raw,
            &[
                ("mfa_token", ingress::Field::Text),
                ("code", ingress::Field::Text),
                ("dpop_jwk", ingress::Field::Object),
            ],
        ) {
            Ok(v) => v,
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let token = input.get("mfa_token").and_then(Value::as_str).unwrap_or("");
        if token.is_empty() {
            return Self::failure(400, "mfa_token is required", &path);
        }
        let code = input.get("code").and_then(Value::as_str).unwrap_or("");
        if code.is_empty() {
            return Self::failure(400, "code is required", &path);
        }
        let Some(pending) = self.totp_pending(token) else {
            return Self::failure(401, "invalid MFA token", &path);
        };
        let dpop_jkt = match self.resolve_dpop_cnf(input.get("dpop_jwk"), &path).await {
            Ok(jkt) => jkt,
            Err(reply) => return reply,
        };
        // #454 (Q4): read the risk claim before the factor is consumed; a failed read refuses
        // here, so no factor is spent and no token is signed or stored.
        let risk = match pending.risk(&self.auth_db).await {
            Ok(risk) => risk,
            Err(_) => return Self::failure(500, "token issue failed", &path),
        };
        match setjoin_identity::push::consume_backup(&self.auth_db, &pending, code).await {
            setjoin_pg::CommandOutcome::Committed(true) => {}
            setjoin_pg::CommandOutcome::Committed(false) => {
                return Self::failure(401, "invalid or used backup code", &path)
            }
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                let mut r=Self::failure(503,"Backup-code verification outcome unavailable. Inspect the operation before retrying.",&path);
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                return r;
            }
            _ => return Self::failure(500, "verification failed", &path),
        }
        let uri = parts.uri.path_and_query().map_or("/", |p| p.as_str());
        boxed(|| {
            self.mfa_finish(
                pending,
                path,
                ip,
                agent,
                secure,
                None,
                (401, "user not found"),
                dpop_jkt,
                setjoin_authz::device::DeviceRequest {
                    headers: &parts.headers,
                    method: parts.method.as_str(),
                    uri,
                    body: &raw,
                },
                risk,
                ca_enabled,
                dt_enabled,
                true,
            )
        })
        .await
    }
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn mfa_finish(
        &self,
        pending: Session,
        path: String,
        ip: String,
        agent: String,
        secure: bool,
        factors: Option<Vec<String>>,
        missing: (u16, &str),
        dpop_jkt: Option<String>,
        device: setjoin_authz::device::DeviceRequest<'_>,
        risk: Option<Value>,
        ca_enabled: bool,
        dt_enabled: bool,
        stamp_user: bool,
    ) -> Response<Body> {
        let user = match totp::CompletionUser::load(&self.auth_db, &pending).await {
            Ok(Some(u)) => u,
            Err(_) => return Self::failure(500, "internal error", &path),
            _ => return Self::failure(missing.0, missing.1, &path),
        };
        let tokens = match boxed(|| {
            self.mfa_tokens(
                &user, &pending, &path, None, factors, risk, dpop_jkt, device, &ip, &agent,
                ca_enabled, dt_enabled,
            )
        })
        .await
        {
            Ok(t) => t,
            Err(r) => return r,
        };
        match totp::mint(
            &self.auth_db,
            &pending,
            &tokens.refresh,
            self.config.refresh_seconds,
            &tokens.family,
        )
        .await
        {
            setjoin_pg::CommandOutcome::Committed(v) => match v["status"].as_str() {
                Some("minted") => {}
                Some("revoked") => return Self::failure(401, "invalid MFA token", &path),
                Some("credential_changed") => {
                    return Self::failure(
                        401,
                        "Credentials changed during sign-in. Please authenticate again.",
                        &path,
                    )
                }
                Some("identity_changed") => {
                    return if v["sqlstate"] == "BZ235" {
                        Self::totp_identity_changed(&v, &path, "")
                    } else {
                        Self::failure(
                            500,
                            "identity transition admission resolution failed",
                            &path,
                        )
                    }
                }
                _ => {
                    return Self::failure(
                        500,
                        "An internal error occurred. Please try again.",
                        &path,
                    )
                }
            },
            setjoin_pg::CommandOutcome::Unknown { operation } => {
                let mut r = Self::failure(
                    503,
                    "Token issuance outcome unavailable. Look up the operation before retrying.",
                    &path,
                );
                set_header(
                    r.headers_mut(),
                    "x-operation-id",
                    &(uuid::Uuid::from_bytes(operation.0).to_string()),
                );
                return r;
            }
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable) => {
                return Self::failure(503, "identity mint fence unavailable", &path)
            }
            _ => return Self::failure(500, "An internal error occurred. Please try again.", &path),
        }
        let reply = self.mfa_publish(&user, tokens, &ip, &agent, secure).await;
        if stamp_user {
            Self::threat_user(reply, user.user())
        } else {
            reply
        }
    }
}

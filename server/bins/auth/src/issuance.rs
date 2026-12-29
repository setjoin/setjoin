//! #333 HTTP transport. Authority and store projections live in identity.
use super::*;
use base64::Engine;
use setjoin_identity::issuance::{self, ClientProof};

pub(super) const TOKEN_FORM_FIELDS: &[&str] =
    &["token", "token_type_hint", "client_id", "client_secret"];

impl AuthServer {
    async fn token_request(
        &self,
        req: Request<Body>,
        allow_json: bool,
    ) -> Result<(ClientProof, String), Response<Body>> {
        let path = req.uri().path().to_owned();
        let media_type = req
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.split(';').next())
            .unwrap_or("")
            .trim();
        let json = allow_json && media_type.eq_ignore_ascii_case("application/json");
        let form = media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded");
        let header = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let key = self
            .internal_key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let internal = ClientProof::internal(&header, &key);
        if json && internal.is_none() {
            return Err(Self::failure(401, "unauthorized", &path));
        }
        let query = req.uri().query().unwrap_or("").to_owned();
        let raw = if json {
            Limited::new(req.into_body(), 10 << 20)
                .collect()
                .await
                .map(|b| b.to_bytes())
                .map_err(|error| {
                    if error.is::<http_body_util::LengthLimitError>() {
                        Self::failure(413, "request body too large", &path)
                    } else {
                        Self::failure(400, "token is required", &path)
                    }
                })?
        } else {
            Limited::new(req.into_body(), 10 << 20)
                .collect()
                .await
                .map(|b| b.to_bytes())
                .map_err(|_| Self::failure(400, "invalid request body", &path))?
        };
        if json {
            let Some(internal) = internal else {
                return Err(Self::failure(401, "unauthorized", &path));
            };
            let fields = ingress::typed_fields(&raw, &[("token", ingress::Field::Text)])
                .map_err(|_| Self::failure(400, "token is required", &path))?;
            let token = fields.get("token").and_then(Value::as_str).unwrap_or("");
            if token.is_empty() {
                return Err(Self::failure(400, "token is required", &path));
            }
            return Ok((internal, token.into()));
        }
        let query = issuance::form(query.as_bytes())
            .map_err(|_| Self::failure(400, "invalid request body", &path))?;
        let fields = if form {
            if TOKEN_FORM_FIELDS.iter().any(|key| query.contains_key(*key)) {
                return Err(Self::failure(400, "invalid request body", &path));
            }
            issuance::form(&raw).map_err(|_| Self::failure(400, "invalid request body", &path))?
        } else {
            Default::default()
        };
        let get = |key| fields.get(key).map(String::as_str).unwrap_or("");
        let caller = if let Some(internal) = internal {
            internal
        } else {
            let basic = header
                .get(..6)
                .filter(|p| p.eq_ignore_ascii_case("Basic "))
                .and_then(|_| {
                    base64::engine::general_purpose::STANDARD
                        .decode(&header[6..])
                        .ok()
                })
                .and_then(|raw| String::from_utf8(raw).ok())
                .and_then(|s| s.split_once(':').map(|(a, b)| (a.to_owned(), b.to_owned())));
            let (id, secret) = basic
                .unwrap_or_else(|| (get("client_id").to_owned(), get("client_secret").to_owned()));
            ClientProof::authenticate(&self.auth_db, &id, &secret)
                .await
                .ok_or_else(|| Self::failure(401, "unauthorized", &path))?
        };
        if get("token").is_empty() {
            return Err(Self::failure(400, "token is required", &path));
        }
        Ok((caller, get("token").into()))
    }
    pub(super) async fn introspect(&self, req: Request<Body>) -> Response<Body> {
        let (caller, token) = match self.token_request(req, true).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        Self::wire_json(
            200,
            issuance::introspect(&self.auth_db, &caller, &token, &self.config.issuer).await,
        )
    }
    pub(super) async fn revoke(&self, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let (caller, token) = match self.token_request(req, false).await {
            Ok(v) => v,
            Err(r) => return r,
        };
        match issuance::revoke(&self.auth_db, &caller, &token).await {
            setjoin_pg::CommandOutcome::Committed(()) => Response::new(body("")),
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                Self::failure(503, "Revocation outcome unavailable.", &path)
            }
            _ => Self::failure(500, "revocation failed", &path),
        }
    }
}

struct VerifyKeys<'a> {
    keys: &'a setjoin_authz::signing_keys::KeySet,
    profile: Option<&'a setjoin_authz::profile_jwt::ProfileKeys>,
}
impl setjoin_authz::token::KeySource for VerifyKeys<'_> {
    async fn key(&self, kid: &str) -> Option<setjoin_authz::es256::VerifyingKey> {
        setjoin_authz::token::KeySource::key(self.keys, kid).await
    }
    fn profile_keys(&self) -> Option<&setjoin_authz::profile_jwt::ProfileKeys> {
        self.profile
    }
}
impl AuthServer {
    async fn session(&self, req: &Request<Body>) -> Result<issuance::SessionProof, Response<Body>> {
        let deny = |status, detail| {
            let mut r = Self::failure(status, detail, "");
            if status == 401 {
                r.headers_mut().insert(
                    "www-authenticate",
                    hyper::header::HeaderValue::from_static("Bearer realm=\"authserver\""),
                );
            }
            r
        };
        let Some(token) = Self::presented_access_token(req.headers()) else {
            return Err(deny(401, "Unauthorized"));
        };
        let session = self
            .verify_presented_access(req, &token, true)
            .map_err(|e| match e {
                dpop::AccessError::Unauthorized => deny(401, "Unauthorized"),
                dpop::AccessError::WrongType => deny(403, "Invalid token type"),
                dpop::AccessError::TokenBinding => Self::dpop_admission_denied(req.uri().path()),
            })?;
        issuance::SessionProof::from_session(&session).map_err(|e| match e {
            issuance::SessionError::WrongType => deny(403, "Invalid token type"),
            issuance::SessionError::Invalid => deny(401, "Unauthorized"),
        })
    }
    pub(super) async fn pending(&self, req: Request<Body>) -> Response<Body> {
        let proof = match self.session(&req).await {
            Ok(p) => p,
            Err(r) => return r,
        };
        match proof.pending(&self.auth_db).await {
            Ok(raw) => {
                let len = raw.len();
                let mut r = finish_response(
                    Response::builder().header("content-type", "application/json"),
                    body(raw),
                );
                if req.method() == Method::HEAD {
                    set_header(r.headers_mut(), "content-length", &(len.to_string()));
                    *r.body_mut() = body("");
                }
                r
            }
            Err(_) => Self::failure(500, "pending terms read failed", req.uri().path()),
        }
    }
}
impl AuthServer {
    fn csrf_failure(req: &Request<Body>) -> Option<Response<Body>> {
        if let Some(meta) = req
            .extensions()
            .get::<setjoin_authz::auth_authority::AuthRequestMeta>()
        {
            if meta.csrf_verified {
                return None;
            }
            return (!setjoin_authz::csrf::allows(req.headers(), meta.proto))
                .then(crate::csrf_forbidden);
        }
        let mut headers = req.headers().clone();
        if let Some(host) = req.headers().get("x-forwarded-host") {
            headers.insert("host", host.clone());
        }
        let scheme = req
            .headers()
            .get("x-forwarded-proto")
            .and_then(|v| v.to_str().ok())
            .filter(|v| v.eq_ignore_ascii_case("https"))
            .map_or("http", |_| "https");
        (!setjoin_authz::csrf::allows(&headers, scheme)).then(crate::csrf_forbidden)
    }
    pub(super) async fn accept(&self, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let proof = match self.session(&req).await {
            Ok(p) => p,
            Err(r) => return r,
        };
        if let Some(r) = Self::csrf_failure(&req) {
            return r;
        }
        let ip = self.client_ip(&req).to_string();
        let raw = match Limited::new(req.into_body(), body_cap()).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return Self::failure(400, "tou_id and version required", &path),
        };
        let fields = match ingress::typed_fields(
            &raw,
            &[
                ("tou_id", ingress::Field::Integer),
                ("version", ingress::Field::Integer),
            ],
        ) {
            Ok(v) => v,
            Err(_) => return Self::failure(400, "tou_id and version required", &path),
        };
        let tou = fields.get("tou_id").and_then(Value::as_i64).unwrap_or(0);
        let version = fields.get("version").and_then(Value::as_i64).unwrap_or(0);
        if tou <= 0 || version <= 0 {
            return Self::failure(400, "tou_id and version required", &path);
        }
        match proof.accept(&self.auth_db, tou, version, &ip).await {
            setjoin_pg::CommandOutcome::Committed(()) => {
                finish_response(Response::builder().status(204), body(""))
            }
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                Self::failure(503, "Acceptance outcome unavailable.", &path)
            }
            setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Statement(e))
                if e.sqlstate.as_deref() == Some("BZ102") =>
            {
                Self::failure(409, e.hint.as_deref().unwrap_or("acceptance failed"), &path)
            }
            _ => Self::failure(500, "acceptance failed", &path),
        }
    }
}
impl AuthServer {
    fn internal(&self, headers: &hyper::HeaderMap) -> Result<ClientProof, Response<Body>> {
        let key = self
            .internal_key
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if key.is_empty() {
            return Err(Self::failure(500, "internal API key not configured", ""));
        }
        let header = headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        ClientProof::internal(header, &key).ok_or_else(|| Self::failure(401, "unauthorized", ""))
    }
    pub(super) async fn scim_disable(&self, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let caller = match self.internal(req.headers()) {
            Ok(p) => p,
            Err(r) => return r,
        };
        let raw = match Limited::new(req.into_body(), body_cap()).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return Self::failure(400, "user_id or external_id is required", &path),
        };
        let fields = match ingress::typed_fields(
            &raw,
            &[
                ("user_id", ingress::Field::Integer),
                ("external_id", ingress::Field::Text),
            ],
        ) {
            Ok(v) => v,
            Err(_) => return Self::failure(400, "user_id or external_id is required", &path),
        };
        let user = fields.get("user_id").and_then(Value::as_i64).unwrap_or(0);
        let external = fields
            .get("external_id")
            .and_then(Value::as_str)
            .unwrap_or("");
        if user == 0 && external.is_empty() {
            return Self::failure(400, "user_id or external_id is required", &path);
        }
        match issuance::disable(&self.auth_db, &caller, user, external).await {
            setjoin_pg::CommandOutcome::Committed(true) => {
                Self::wire_json(200, "{\"revoked\":true}\n".into())
            }
            setjoin_pg::CommandOutcome::Committed(false) => Self::wire_json(
                200,
                "{\"reason\":\"user not found\",\"revoked\":false}\n".into(),
            ),
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                Self::failure(503, "Session revocation outcome unavailable.", &path)
            }
            _ => Self::failure(500, "session revocation failed", &path),
        }
    }

    pub(super) async fn agent_token_mint(&self, req: Request<Body>) -> Response<Body> {
        use setjoin_http_wire::input::{parse_json, Object};

        #[derive(Default, serde::Deserialize)]
        #[serde(default)]
        struct Mint {
            user_id: Option<i64>,
            email: String,
            grant_id: String,
            client_id: String,
            resource: String,
            scopes: Vec<String>,
            jti: String,
        }

        let path = req.uri().path().to_owned();
        if let Err(r) = self.internal(req.headers()) {
            return r;
        }
        let raw = match Limited::new(req.into_body(), body_cap()).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return Self::failure(400, "invalid agent token mint body", &path),
        };
        let Ok(Object(input)) = parse_json::<Object<Mint>>(&raw) else {
            return Self::failure(400, "invalid json body", &path);
        };
        let Some(user_id) = input.user_id else {
            return Self::failure(400, "user_id is required", &path);
        };
        let mint_req = setjoin_authz::auth_authority::AgentTokenMintRequest {
            user_id,
            email: input.email,
            grant_id: input.grant_id,
            client_id: input.client_id,
            resource: input.resource,
            scopes: input.scopes,
            jti: input.jti,
        };
        match self.mint_agent_access_token(&mint_req) {
            Ok(resp) => Self::wire_json(
                200,
                serde_json::json!({
                    "access_token": resp.access_token,
                    "expires_in": resp.expires_in,
                })
                .to_string(),
            ),
            Err(setjoin_authz::auth_authority::AuthAuthorityError::Unauthorized(msg)) => {
                Self::failure(400, &msg, &path)
            }
            Err(setjoin_authz::auth_authority::AuthAuthorityError::Unavailable(msg)) => {
                Self::failure(503, &msg, &path)
            }
            Err(err) => Self::failure(500, &err.to_string(), &path),
        }
    }
}
impl AuthServer {
    /// One live internal-key generation is shared by every gate. Signing keys,
    /// pools, threat settings and SSO options remain boot-bound, exactly as Go.
    pub fn reload(&self) -> Result<(), String> {
        let next = Config::from_env_for(self.unified)?;
        *self
            .internal_key
            .write()
            .map_err(|_| "config publication unavailable")? = next.internal_api_key;
        Ok(())
    }
    pub(super) async fn reload_http(&self, req: Request<Body>) -> Response<Body> {
        if let Err(r) = self.internal(req.headers()) {
            return r;
        }
        let (status,raw)=match self.reload(){
            Ok(())=>(200,"{\"rearmed\":[\"internal_api_key\"],\"restart_required\":[\"threat_settings\",\"jwt_secret_derived_material\",\"sso_and_authn_boot_options\"]}".into()),
            Err(error)=>(500,format!("{{\"error\":\"config reload failed: {error}\"}}")),
        };
        finish_response(
            Response::builder()
                .status(status)
                .header("content-type", "application/json"),
            body(raw),
        )
    }
}

impl AuthServer {
    pub(super) async fn impersonate(&self, req: Request<Body>, target: String) -> Response<Body> {
        let proof = match self.session(&req).await {
            Ok(p) => p,
            Err(r) => return r,
        };
        if let Some(r) = Self::csrf_failure(&req) {
            return r;
        }
        let ip = self.client_ip(&req).to_string();
        let target =
            match setjoin_identity::impersonation::authorize(&self.auth_db, &proof, &target, &ip)
                .await
            {
                Ok(t) => t,
                Err(e) => {
                    return Self::failure(
                        e.status,
                        e.detail,
                        if e.instance { req.uri().path() } else { "" },
                    )
                }
            };
        let jti = match setjoin_identity::login::random_jti() {
            Ok(s) => s,
            Err(_) => return Self::failure(500, "token issue failed", req.uri().path()),
        };
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        let token = match self.sign(&target.claims(&proof, &self.config.issuer, now, &jti)) {
            Ok(t) => t,
            Err(_) => return Self::failure(500, "token issue failed", req.uri().path()),
        };
        setjoin_identity::impersonation::record(&self.auth_db, &proof, &target, &ip).await;
        let meta = req.extensions().get::<ConnectionMeta>();
        let trusted = meta.is_some_and(|m| {
            self.config
                .trusted_proxies
                .iter()
                .any(|n| n.contains(&m.peer.ip()))
        });
        let secure = if let Some(auth_meta) =
            req.extensions()
                .get::<setjoin_authz::auth_authority::AuthRequestMeta>()
        {
            self.config.cookie_secure || auth_meta.tls || auth_meta.proto == "https"
        } else {
            self.config.cookie_secure
                || meta.is_some_and(|m| m.tls)
                || ((self.config.trust_proxy || trusted)
                    && req
                        .headers()
                        .get("x-forwarded-proto")
                        .is_some_and(|v| v == "https"))
        };
        let mut response = finish_response(
            Response::builder().header("content-type", "application/json"),
            body(format!(
                "{}\n",
                issuance::object(&[
                    ("expires_in", json!(900)),
                    ("impersonating", json!(true)),
                    ("target_email", json!(target.email()))
                ])
            )),
        );
        set_header(
            response.headers_mut(),
            "set-cookie",
            &format!(
                "access_token={token}; Path=/; Max-Age=900; HttpOnly;{} SameSite=Strict",
                if secure { " Secure;" } else { "" }
            ),
        );
        response
    }
}

impl AuthServer {
    fn unauthorized_bearer() -> Response<Body> {
        let mut r = Self::failure(401, "Unauthorized", "");
        set_header(
            r.headers_mut(),
            "www-authenticate",
            &("Bearer realm=\"authserver\""),
        );
        r
    }
    pub(super) async fn bootstrap(&self, req: Request<Body>) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let token = req
            .headers()
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "));
        let Some(token) = token else {
            let mut r = Self::failure(401, "Unauthorized", "");
            set_header(
                r.headers_mut(),
                "www-authenticate",
                &("Bearer realm=\"authserver\""),
            );
            return r;
        };
        let Some(keys) = &self.keys else {
            return Self::failure(401, "Unauthorized", "");
        };
        let proof = match setjoin_identity::bootstrap::Proof::authenticate(
            &VerifyKeys {
                keys,
                profile: self.legacy.as_ref(),
            },
            token,
            &self.config.issuer,
        )
        .await
        {
            Ok(p) => p,
            Err(setjoin_identity::bootstrap::Invalid::Token) => {
                return Self::failure(401, "Unauthorized", "")
            }
            Err(setjoin_identity::bootstrap::Invalid::Type) => {
                return Self::failure(403, "Invalid token type", "")
            }
        };
        // Owner-approved security fix 2026-11-05 (#495): a revoked token gets no
        // device secret, and a sender-constrained (cnf-bound) token needs a valid
        // DPoP proof bound to this exact token, method and URL.
        if self.revocations.contains_claims(proof.claims()) {
            return Self::unauthorized_bearer();
        }
        if let Some(jkt) = proof.bound_jkt() {
            {
                let uri = Self::dpop_client_facing_uri(&req);
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0.0, |d| d.as_secs_f64());
                let Some(presented) = dpop::single_header(&req, "dpop") else {
                    return Self::unauthorized_bearer();
                };
                if !setjoin_authz::dpop::verify(
                    presented,
                    req.method().as_str(),
                    &uri,
                    jkt,
                    now,
                    &self.dpop_replay,
                    token,
                ) {
                    return Self::unauthorized_bearer();
                }
            }
        }
        if let Some(r) = Self::csrf_failure(&req) {
            return r;
        }
        let raw = match Limited::new(req.into_body(), body_cap()).collect().await {
            Ok(b) => b.to_bytes(),
            Err(_) => return Self::failure(400, "Invalid request body", &path),
        };
        if !ingress::exact(&raw) {
            return Self::failure(400, "Invalid request body", &path);
        }
        let fields = match ingress::typed_fields(
            &raw,
            &[
                ("fingerprint", ingress::Field::Text),
                ("platform", ingress::Field::Text),
                ("os_version", ingress::Field::Text),
                ("app_version", ingress::Field::Text),
                ("device_name", ingress::Field::Text),
            ],
        ) {
            Ok(v) => v,
            Err(_) => return Self::failure(400, "Invalid request body", &path),
        };
        let get = |k| fields.get(k).and_then(Value::as_str).unwrap_or("");
        if get("fingerprint").is_empty() || get("platform").is_empty() {
            return Self::failure(400, "fingerprint and platform are required", &path);
        }
        if !(32..=512).contains(&get("fingerprint").len()) {
            return Self::failure(500, "Device registration failed", &path);
        }
        let secret = match (
            setjoin_identity::login::random_jti(),
            setjoin_identity::login::random_jti(),
        ) {
            (Ok(a), Ok(b)) => a + &b,
            _ => return Self::failure(500, "Device registration failed", &path),
        };
        let enc = match setjoin_config_secret::seal_column(
            secret.as_bytes(),
            self.config.secret.as_bytes(),
            self.config.profile,
        ) {
            Ok(e) => e,
            Err(_) => return Self::failure(500, "Device registration failed", &path),
        };
        match proof
            .register(
                &self.auth_db,
                get("device_name"),
                get("platform"),
                get("os_version"),
                get("app_version"),
                get("fingerprint"),
                &enc,
            )
            .await
        {
            setjoin_pg::CommandOutcome::Committed((id, created)) => {
                let timestamp = setjoin_identity::issuance::now_rfc3339();
                finish_response(
                    Response::builder()
                        .status(201)
                        .header("cache-control", "no-store")
                        .header("content-type", "application/json"),
                    body(format!(
                        "{}\n",
                        issuance::object(&[
                            ("device_id", json!(id)),
                            (
                                "hmac_secret",
                                json!(if created { secret.as_str() } else { "" })
                            ),
                            ("registered_at", json!(timestamp))
                        ])
                    )),
                )
            }
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                Self::failure(503, "Device registration outcome unavailable.", &path)
            }
            _ => Self::failure(500, "Device registration failed", &path),
        }
    }
}

impl AuthServer {
    pub(super) async fn webpush(&self, req: Request<Body>) -> Response<Body> {
        let (parts, body) = req.into_parts();
        let raw = match Limited::new(body, 64 << 10).collect().await {
            Ok(b) => b.to_bytes(),
            Err(error) => {
                let (status, detail) = if error.is::<http_body_util::LengthLimitError>() {
                    (413, "request body too large\n")
                } else {
                    (400, "invalid request body\n")
                };
                return finish_response(
                    Response::builder()
                        .status(status)
                        .header("content-type", "text/plain; charset=utf-8")
                        .header("x-content-type-options", "nosniff"),
                    super::body(detail),
                );
            }
        };
        let req = Request::from_parts(parts, super::body(raw.clone()));
        let staged = match self.threat_stage(req, http_threat::Route::Anonymous).await {
            Ok(staged) => staged,
            Err(reply) => return reply,
        };
        // #352/#458: webpush is governed by session admission + DPoP proof, never login CA/device-trust.
        let (req, admitted) = match self.threat_admit(staged).await {
            Ok(v) => v,
            Err(reply) => return reply,
        };
        let reply = boxed(|| self.webpush_admitted(req, &raw)).await;
        self.threat_tail(admitted, reply).await
    }

    async fn webpush_admitted(&self, req: Request<Body>, raw: &[u8]) -> Response<Body> {
        let path = req.uri().path().to_owned();
        let proof = match self.session(&req).await {
            Ok(p) => p,
            Err(r) => return r,
        };
        if let Some(r) = Self::csrf_failure(&req) {
            return r;
        }
        let fields = match ingress::typed_fields(
            raw,
            &[
                ("provider", ingress::Field::Text),
                ("push_token", ingress::Field::Text),
                ("device_public_key", ingress::Field::Text),
                ("device_name", ingress::Field::Text),
                ("reauth_token", ingress::Field::Text),
            ],
        ) {
            Ok(v) => v,
            Err(_) => return Self::failure(400, "invalid JSON", &path),
        };
        let get = |k| fields.get(k).and_then(Value::as_str).unwrap_or("");
        if get("provider").is_empty() || get("push_token").is_empty() {
            return Self::failure(400, "provider and push_token are required", &path);
        }
        match get("provider") {
            "apns" | "fcm" | "hms" => {
                return self.native_push_register(&proof, &req, &fields).await
            }
            "webpush" => {}
            _ => return Self::failure(400, "provider must be webpush, apns, fcm or hms", &path),
        }
        let subscription = get("push_token");
        let invalid = if subscription.len() > 8 << 10 {
            Some("push_token exceeds the subscription size bound")
        } else {
            match ingress::typed_fields(
                subscription.as_bytes(),
                &[("endpoint", ingress::Field::Text)],
            ) {
                Err(_) => Some("push_token is not a valid PushSubscription JSON"),
                Ok(sub) if !ingress::exact(subscription.as_bytes()) => {
                    let _ = sub;
                    Some("push_token is not a valid PushSubscription JSON")
                }
                Ok(sub) => {
                    let endpoint = sub.get("endpoint").and_then(Value::as_str).unwrap_or("");
                    if endpoint.is_empty() {
                        Some("push_token is missing the push service endpoint")
                    } else if !endpoint
                        .get(..8)
                        .is_some_and(|s| s.eq_ignore_ascii_case("https://"))
                        || !setjoin_authz::ssrf::valid_public_http(endpoint)
                        || setjoin_authz::go_url::parse_url_host(endpoint)
                            .is_ok_and(|h| h == "localhost" || h.ends_with(".localhost"))
                    {
                        Some("push service endpoint is not a valid public HTTPS URL")
                    } else {
                        None
                    }
                }
            }
        };
        if let Some(detail) = invalid {
            return Self::failure(400, detail, &path);
        }
        if self.config.db_encryption_key.is_empty() {
            return Self::failure(500, "internal error", &path);
        }
        match proof
            .register_webpush(&self.auth_db, subscription, get("device_name"))
            .await
        {
            setjoin_pg::CommandOutcome::Committed(()) => {
                finish_response(Response::builder().status(204), super::body(""))
            }
            setjoin_pg::CommandOutcome::Unknown { .. } => {
                Self::failure(503, "Device registration outcome unavailable.", &path)
            }
            _ => Self::failure(500, "internal error", &path),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server_with_internal_key(key: &str) -> AuthServer {
        let pool = setjoin_pg::AppPool::from_dsn("postgres://nobody@127.0.0.1:1/none", 1)
            .expect("lazy pool");
        let server = AuthServer::new(pool);
        *server.internal_key.write().unwrap() = key.to_owned();
        server
    }

    #[tokio::test]
    async fn token_forms_reject_body_parameters_in_the_query() {
        let key = uuid::Uuid::new_v4().to_string();
        let server = server_with_internal_key(&key);
        for (path, allow_json) in [("/auth/introspect", true), ("/auth/revoke", false)] {
            let request = |query: &str| {
                Request::post(format!("{path}?{query}"))
                    .header("content-type", "application/x-www-form-urlencoded")
                    .header("authorization", format!("Bearer {key}"))
                    .body(body("token=sample"))
                    .unwrap()
            };
            for name in ["%74oken", "token_type_hint", "client_id", "client%5Fsecret"] {
                let error = server
                    .token_request(request(&format!("{name}=other")), allow_json)
                    .await
                    .err()
                    .expect("query parameter must invalidate the form");
                assert_eq!(error.status(), 400, "{path} {name}");
            }
            let (_, token) = server
                .token_request(request("trace=other"), allow_json)
                .await
                .unwrap();
            assert_eq!(token, "sample");
        }
    }

    #[tokio::test]
    async fn introspection_matches_the_complete_json_media_type() {
        let key = uuid::Uuid::new_v4().to_string();
        let server = server_with_internal_key(&key);
        let request = |media_type: &str| {
            Request::post("/auth/introspect")
                .header("content-type", media_type)
                .header("authorization", format!("Bearer {key}"))
                .body(body(r#"{"token":"sample"}"#))
                .unwrap()
        };
        let (_, token) = server
            .token_request(request("Application/JSON \t; charset=utf-8"), true)
            .await
            .unwrap();
        assert_eq!(token, "sample");
        for media_type in ["application/jsonp", "application/json-patch+json"] {
            let error = server
                .token_request(request(media_type), true)
                .await
                .err()
                .expect("different media type must not select JSON decoding");
            assert_eq!(error.status(), 400);
        }
    }

    #[tokio::test]
    async fn internal_key_json_token_request_caps_body_at_10_mib() {
        let server = server_with_internal_key("test-internal-key-273");

        // Valid JSON body succeeds.
        let ok_req = Request::post("/auth/introspect")
            .header("content-type", "application/json")
            .header("authorization", "Bearer test-internal-key-273")
            .body(super::body(r#"{"token":"sample-token-1"}"#))
            .unwrap();
        let (_, token) = server
            .token_request(ok_req, true)
            .await
            .expect("valid JSON body accepted");
        assert_eq!(token, "sample-token-1");

        // Oversized (> 10 MiB) internal-key JSON body is rejected with 413.
        let oversized = format!(r#"{{"token":"{}"}}"#, "x".repeat((10 << 20) + 1));
        let big_req = Request::post("/auth/introspect")
            .header("content-type", "application/json")
            .header("authorization", "Bearer test-internal-key-273")
            .body(super::body(oversized))
            .unwrap();
        let err = server
            .token_request(big_req, true)
            .await
            .err()
            .expect("oversized JSON body must be rejected");
        assert_eq!(err.status().as_u16(), 413);
        let err_body =
            String::from_utf8(err.into_body().collect().await.unwrap().to_bytes().to_vec())
                .unwrap();
        assert!(err_body.contains("request body too large"), "{err_body}");

        // Unauthorized caller is still rejected with 401 before body read.
        let unauth_req = Request::post("/auth/introspect")
            .header("content-type", "application/json")
            .header("authorization", "Bearer wrong-key")
            .body(super::body(r#"{"token":"sample-token-1"}"#))
            .unwrap();
        let err = server
            .token_request(unauth_req, true)
            .await
            .err()
            .expect("wrong internal key rejected");
        assert_eq!(err.status().as_u16(), 401);
    }
}

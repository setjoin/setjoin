use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Expected {
    Login,
    Refresh,
    Force,
    BadPassword,
    InvalidJson,
    Unavailable(u16, &'static str),
    Csrf,
    Conflict,
    Fence,
    StaleProof,
    Me,
    Session,
    Unauthorized,
    Logout,
    BadRefresh,
    Changed,
    BadCurrent,
    Reset,
    ResetRefused,
    ResetPolicy,
    InvalidReset,
    Retired,
    Policy,
    PolicyHead,
    Jwks,
    Health,
    Ready,
}
use Expected::*;

pub(super) fn expected(id: &str, index: usize) -> Expected {
    match id {
        "login-lockout-disabled" if index < 10 => BadPassword,
        "login-success"
        | "login-guest-success"
        | "login-guest-repeat"
        | "login-guest-expired"
        | "login-lockout-disabled"
        | "login-repeat"
        | "login-hybrid"
        | "login-secure-cookie" => Login,
        "login-unknown-user" | "login-disabled" | "login-wrong-password" => BadPassword,
        "login-cross-tenant"
        | "login-invalid-json"
        | "login-invalid-type"
        | "login-null"
        | "login-unicode-replacement"
        | "login-case-fold"
        | "login-unicode-fold"
        | "login-ignored-large-number"
        | "login-trailing-value"
        | "password-invalid-input"
        | "password-connector-invalid-input"
        | "refresh-invalid-input" => InvalidJson,
        "login-force-change" => Force,
        "login-csrf-origin" | "login-csrf-fetch" => Csrf,
        "login-admission-fenced" => Conflict,
        "login-mint-fenced" => Fence,
        "login-credential-changed" => StaleProof,
        "login-mfa-unavailable" => Unavailable(
            503,
            "MFA policy verification unavailable. Please try again.",
        ),
        "login-account-type-unavailable" => {
            Unavailable(503, "conditional access context unavailable")
        }
        "login-account-type-mint-unavailable" => Unavailable(500, "account type resolution failed"),
        "login-scope-unavailable" => Unavailable(500, "authorization scope resolution failed"),
        "login-admission-unavailable" => {
            Unavailable(500, "identity transition admission resolution failed")
        }
        "login-store-fault" | "policy-bad-config" => {
            Unavailable(500, "An internal error occurred. Please try again.")
        }
        "me-success" | "me-cross-tenant" => Me,
        "session-token-success"
        | "session-token-cross-tenant"
        | "session-token-cookie"
        | "session-token-space-before-equals" => Session,
        "me-invalid-input"
        | "logout-invalid-input"
        | "session-token-empty-cookie"
        | "session-token-invalid-quote"
        | "session-token-bearer-precedence"
        | "session-token-invalid-input" => Unauthorized,
        "logout-repeat" | "password-repeat" | "password-connector-repeat" if index == 1 => {
            Unauthorized
        }
        "logout-success" | "logout-repeat" | "logout-cross-tenant" => Logout,
        "refresh-repeat" | "refresh-success" => Refresh,
        "refresh-cross-tenant"
        | "refresh-revoked-grace"
        | "refresh-late-reuse"
        | "refresh-expired-grace" => BadRefresh,
        "change-password-success"
        | "change-password-invalid-input"
        | "change-password-cross-tenant"
        | "change-password-repeat" => Retired,
        "password-success"
        | "password-repeat"
        | "password-connector-success"
        | "password-connector-repeat"
        | "password-legacy-email" => Changed,
        "password-cross-tenant" | "password-connector-cross-tenant" => BadCurrent,
        "reset-repeat" | "reset-policy-consumes-token" if index == 1 => ResetRefused,
        "reset-success" | "reset-repeat" | "reset-unicode-email" => Reset,
        "reset-policy-consumes-token" => ResetPolicy,
        "reset-cross-tenant" | "reset-expired" | "reset-wrong-type" => ResetRefused,
        "reset-invalid-input" => InvalidReset,
        "policy-success" | "policy-cross-tenant" | "policy-invalid-input" => Policy,
        "policy-head" => PolicyHead,
        "jwks-success" | "jwks-cross-tenant" | "jwks-invalid-input" | "jwks-head" => Jwks,
        "ready-success" | "ready-cross-tenant" | "ready-invalid-input" | "ready-head" => Ready,
        "health-success" | "health-cross-tenant" | "health-invalid-input" | "health-head" => Health,
        _ => panic!("unknown auth scenario {id}"),
    }
}

fn problem(path: &str, status: u16, detail: &str) -> (u16, Value, Value) {
    (
        status,
        json!({"content-type":"application/problem+json","cache-control":"no-store"}),
        check::problem(status, path, detail),
    )
}

impl Scenario<'_> {
    pub(super) fn verify(
        &self,
        method: &str,
        uri: &str,
        (status, headers, raw): (u16, Value, String),
        expected: Expected,
        started: i64,
    ) -> Result<Value, Err> {
        let json_headers = json!({"content-type":"application/json"});
        let no_store = json!({"content-type":"application/json","cache-control":"no-store"});
        let (want, mut fields, body) = match expected {
            Login | Refresh => {
                let doc: Value = serde_json::from_str(&raw)?;
                let access = self.claims(&doc["access_token"], expected, "access", started)?;
                let refresh = self.claims(&doc["refresh_token"], expected, "refresh", started)?;
                use sha2::{Digest, Sha256};
                let hash = Sha256::digest(doc["refresh_token"].as_str().ok_or("missing refresh")?);
                let expected_jti = format!("{:x}", Sha256::digest(hash));
                if access["fam"] != refresh["fam"]
                    || access["iat"] != refresh["iat"]
                    || access["jti"] == refresh["jti"]
                    || access["jti"] != &expected_jti[..32]
                {
                    return Err("inconsistent token pair".into());
                }
                let mut fields = json_headers;
                if expected == Login {
                    let token = doc["access_token"].as_str().ok_or("no access token")?;
                    fields["set-cookie"] = json!([format!(
                        "access_token={token}; Path=/; Max-Age=3600; HttpOnly; SameSite=Strict"
                    )]);
                }
                (
                    200,
                    fields,
                    json!({"access_token":doc["access_token"],"refresh_token":doc["refresh_token"],"expires_in":3600}),
                )
            }
            Force => {
                let doc: Value = serde_json::from_str(&raw)?;
                self.claims(&doc["force_token"], expected, "force_pw_change", started)?;
                (
                    403,
                    json_headers,
                    json!({"force_token":doc["force_token"],"force_password_change":true,
                    "status":"force_password_change","reason":"Administrator requires a password change before access is granted."}),
                )
            }
            Me => (
                200,
                json_headers,
                json!({"user_id":self.s.a.user,"display_name":"idlogin1-actor","email":self.s.email,
                  "is_admin":false,"has_mailbox":true,"totp_enabled":false,"totp_enabled_at":null,"delegates":[],"aliases":[],"account_type":"member"}),
            ),
            Session => (
                200,
                json_headers,
                json!({"access_token":self.presented.as_deref().ok_or("missing presented token")?}),
            ),
            BadPassword => problem(uri, 401, "invalid credentials"),
            InvalidJson => problem(uri, 400, "invalid JSON"),
            StaleProof => problem(
                uri,
                401,
                "Credentials changed during sign-in. Please authenticate again.",
            ),
            Unavailable(code, detail) => problem(uri, code, detail),
            Csrf => {
                let (headers, body) = common::http::csrf(self.public);
                (403, headers, body)
            }
            Conflict => {
                let (status,headers,mut body)=problem(uri,409,"Sign-in is temporarily fenced while identity transition security effects converge.");
                body["type"] = json!("https://setjoin.com/errors/conflict");
                (status, headers, body)
            }
            Fence => {
                let (status, headers, mut body) = problem(uri, 409, "conflict");
                body["type"] = json!("https://setjoin.com/problems/reducer/bz235");
                body["code"] = json!("BZ235");
                body["remediation"] = json!(
                    "wait for mandatory authentication and media revocation effects to converge"
                );
                body["retryable"] = json!(false);
                (status, headers, body)
            }
            Unauthorized => {
                let (code, mut fields, body) = problem("", 401, "Unauthorized");
                if uri != "/auth/session/token" {
                    fields["www-authenticate"] = json!("Bearer realm=\"authserver\"")
                }
                (code, fields, body)
            }
            BadRefresh => problem(uri, 401, "invalid or revoked refresh token"),
            BadCurrent => problem(uri, 403, "invalid current password"),
            Logout | Changed => (204, json!({}), Value::Null),
            Reset => (
                200,
                no_store,
                json!({"message":"Password has been reset. You may now sign in with your new password."}),
            ),
            ResetRefused => (
                401,
                no_store,
                json!({"error":"invalid or expired reset token"}),
            ),
            ResetPolicy => (
                400,
                no_store,
                json!({"error":"Password must be at least 8 characters"}),
            ),
            InvalidReset => (400, no_store, json!({"error":"invalid JSON"})),
            Retired => (
                404,
                json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"}),
                Value::Null,
            ),
            Policy => (
                200,
                no_store,
                json!({"maxBytes":72,"minLength":8,"requireDigit":true,"requireLowercase":true,"requireSpecial":true,"requireUppercase":true}),
            ),
            PolicyHead => {
                let mut reply = problem(uri, 405, "Method not allowed");
                reply.1["allow"] = json!("GET");
                reply
            }
            Jwks => (
                200,
                json!({"content-type":"application/json","cache-control":"public, max-age=300"}),
                self.keys["jwks"].clone(),
            ),
            Health => (200, json_headers, json!({"status":"ok"})),
            Ready => (200, json!({}), Value::Null),
        };
        if status != want {
            return Err(format!("{expected:?} expected HTTP {want}, got {status}").into());
        }
        if method == "HEAD" {
            if !raw.is_empty() {
                return Err("HEAD included a body".into());
            }
            if expected != Ready {
                let len = body.to_string().len() + usize::from(expected == PolicyHead);
                fields["content-length"] = json!(len.to_string());
            }
        } else if body.is_null() {
            let text = if expected == Retired {
                "404 page not found\n"
            } else {
                ""
            };
            if raw != text {
                return Err("wrong text response".into());
            }
        } else {
            check::same("auth body", &body, &serde_json::from_str(&raw)?)?;
        }
        check::same("auth headers", &fields, &headers)?;
        Ok(body)
    }

    pub(super) fn claims(
        &self,
        token: &Value,
        expected: Expected,
        kind: &str,
        started: i64,
    ) -> Result<Value, Err> {
        let raw = token.as_str().ok_or("credential missing")?;
        let now = jiff::Timestamp::now().as_second();
        let header: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD.decode(raw.split('.').next().ok_or("JWT header")?)?,
        )?;
        let claims = if self.id == "login-hybrid" {
            check::same(
                "SM2 header",
                &json!({"alg":"SM2","kid":"authserver-sm2-1","typ":"JWT"}),
                &header,
            )?;
            setjoin_authz::profile_jwt::ProfileKeys::from_pem(
                Some(self.keys["sm2_pem"].as_str().ok_or("SM2 fixture")?),
                None,
            )?
            .validate(raw, "mailserver", "mailserver-gateway", now as f64, false)
        } else {
            check::same(
                "ES256 header",
                &json!({"alg":"ES256","kid":self.keys["kid"],"typ":"JWT"}),
                &header,
            )?;
            common::fixture_keyset().validate(raw, "mailserver", now as f64)
        }
        .ok_or("invalidly signed credential")?;
        let claims = Value::Object(claims);
        let iat = claims["iat"]
            .as_i64()
            .filter(|t| (started..=now).contains(t))
            .ok_or("invalid issue time")?;
        let lifetime = match kind {
            "access" => 3600,
            "refresh" => 2_592_000,
            "force_pw_change" => 300,
            _ => return Err("unknown credential type".into()),
        };
        let mut wanted = json!({"typ":kind,"iss":"mailserver","sub":self.s.a.user.to_string(),"uid":self.s.a.user,
            "aud":["mailserver-gateway"],"email":self.s.email,"iat":iat,"nbf":iat,"exp":iat+lifetime});
        if expected != Force {
            let family = uuid::Uuid::parse_str(claims["fam"].as_str().ok_or("no token family")?)?;
            if family.get_version_num() != 4 {
                return Err("expected a fresh refresh family".into());
            }
            let jti = claims["jti"]
                .as_str()
                .filter(|jti| jti.len() == 32 && jti.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or("invalid JTI")?;
            wanted["fam"] = json!(family.to_string());
            wanted["jti"] = json!(jti);
        }
        if expected == Refresh {
            let login = self
                .presented
                .as_deref()
                .ok_or("missing initial access token")?;
            let original = common::fixture_keyset()
                .validate(login, "mailserver", now as f64)
                .ok_or("invalid initial access token")?;
            wanted["auth_time"] = original["iat"].clone();
        }
        if kind == "access" && expected == Login {
            wanted["acr"] = json!("aal1");
            wanted["amr"] = json!(["pwd"]);
            if self.id.starts_with("login-guest") {
                wanted["acct"] = json!("guest");
            }
        }
        check::same("signed claims", &wanted, &claims)?;
        Ok(claims)
    }
}

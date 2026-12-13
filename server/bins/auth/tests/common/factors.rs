//! Shared sign-in contracts for multi-factor ceremonies. These comparisons
//! use the two fixture accounts, verified credentials and rows in PostgreSQL.
use super::{
    fixture_keyset,
    http::{digest, fresh_id, timestamp},
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::{json, Value};
use setjoin_conformance::{check, fixture::Account};
use sha2::{Digest, Sha256};
use tokio_postgres::Client;

type Error = Box<dyn std::error::Error + Send + Sync>;

pub async fn snapshot(c: &Client, a: &Account, b: &Account, since: &str) -> Result<Value, Error> {
    scoped_snapshot(c, &[a.user, b.user], &[a.mailbox, b.mailbox], since).await
}

pub async fn scoped_snapshot(
    c: &Client,
    users: &[i64],
    mailboxes: &[i64],
    since: &str,
) -> Result<Value, Error> {
    let raw:String=c.query_one("SELECT jsonb_build_object(
        'users',(SELECT jsonb_agg(u ORDER BY u.id) FROM users u WHERE u.id=ANY($1)),
        'mailboxes',(SELECT jsonb_agg(m ORDER BY m.id) FROM mailboxes m WHERE m.id=ANY($2)),
        'sessions',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM sessions r WHERE r.user_id=ANY($1)),
        'oauth',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM oauth_tokens r WHERE r.user_id=ANY($1)),
        'signins',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM login_events r WHERE r.user_id=ANY($1) OR (r.user_id IS NULL AND occurred_at >= $3::text::timestamptz)),
        'auth',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM auth_event_log r WHERE r.user_id=ANY($1) OR (r.user_id IS NULL AND occurred_at >= $3::text::timestamptz)),
        'revocations',(SELECT coalesce(jsonb_agg(r ORDER BY r.id),'[]') FROM session_revocations r WHERE r.user_id=ANY($1)),
        'audit',(SELECT coalesce(jsonb_agg(jsonb_build_object('action',action,'actor',user_id,'target',target_id,'type',target_type,'after',after_state,'before',before_state,'notes',notes,'ip',ip) ORDER BY id),'[]') FROM admin_audit_log WHERE user_id=ANY($1) OR target_type='user' AND target_id=ANY($1)),
        'receipts',(SELECT coalesce(jsonb_agg(command ORDER BY committed_at),'[]') FROM rust_operation_receipts WHERE family='F21' AND committed_at >= $3::text::timestamptz),
        'grants',(SELECT coalesce(jsonb_agg(g ORDER BY g.user_id,g.token_hash),'[]') FROM mfa_reauth_step_ups g WHERE g.user_id=ANY($1)),
        'pending',(SELECT coalesce(jsonb_agg(t ORDER BY t.user_id),'[]') FROM totp_pending_enrollments t WHERE t.user_id=ANY($1)),
        'removal',(SELECT coalesce(jsonb_agg(t ORDER BY t.user_id,t.token_hash),'[]') FROM totp_removal_step_ups t WHERE t.user_id=ANY($1)),
        'passkeys',(SELECT coalesce(jsonb_agg(p ORDER BY p.user_id,p.id),'[]') FROM passkey_credentials p WHERE p.user_id=ANY($1)),
        'ceremonies',(SELECT coalesce(jsonb_agg(p ORDER BY p.user_id,p.challenge_hash),'[]') FROM webauthn_ceremonies p WHERE p.user_id=ANY($1)),
        'assertions',(SELECT coalesce(jsonb_agg(p ORDER BY p.user_id,p.challenge_hash),'[]') FROM webauthn_login_replays p WHERE p.user_id=ANY($1)),
        'devices',(SELECT coalesce(jsonb_agg(p ORDER BY p.id),'[]') FROM push_devices p WHERE p.user_id=ANY($1)),
        'push',(SELECT coalesce(jsonb_agg(p ORDER BY p.id),'[]') FROM push_mfa_challenges p WHERE p.user_id=ANY($1)),
        'counters',(SELECT coalesce(jsonb_agg(t ORDER BY t.user_id),'[]') FROM totp_counter_claims t WHERE t.user_id=ANY($1))
        )::text",&[&users,&mailboxes,&since]).await?.get(0);
    Ok(serde_json::from_str(&raw)?)
}

pub fn audit(wanted: &mut Value, actor: i64, action: &str, notes: Option<&str>) {
    wanted["audit"]
        .as_array_mut()
        .unwrap()
        .push(json!({"actor":actor,"target":actor,"type":"user",
        "action":action,"notes":notes,"ip":"127.0.0.1","before":null,"after":null}));
}

pub fn lifetime(row: &Value, field: &str, seconds: i64, start: i64) -> Result<(), Error> {
    let issued = timestamp(&row[field], start)?;
    let expires = row["expires_at"]
        .as_str()
        .ok_or("no expiry")?
        .parse::<jiff::Timestamp>()?;
    if expires != issued.checked_add(jiff::SignedDuration::from_secs(seconds))? {
        return Err(format!("invalid lifetime relative to {field}").into());
    }
    Ok(())
}

pub fn oversized() -> (u16, Value, Value) {
    (
        413,
        json!({"content-type":"application/json","x-threat-reason":"body_too_large"}),
        json!({"error":"body_too_large","captcha_prompt":"request body exceeds the security limit"}),
    )
}

/// Both rows must be discoverable through the same operation. The second
/// receipt is keyed by the account-scoped operation ID.
pub async fn receipt_pair(
    c: &Client,
    user: i64,
    family: &Value,
    command: &str,
    scoped: &str,
) -> Result<(), Error> {
    let id = uuid::Uuid::parse_str(family.as_str().ok_or("missing operation")?)?;
    let hash = digest(&format!("{}:{user}", id.simple()));
    let scoped_id = uuid::Uuid::parse_str(&hash[..32])?;
    for (key, name) in [(id, command), (scoped_id, scoped)] {
        c.query_one("SELECT 1 FROM rust_operation_receipts WHERE family='F21' AND command=$1 AND operation_id=$2::text::uuid",
            &[&name,&key.to_string()]).await?;
    }
    Ok(())
}

pub fn problem(status: u16, path: &str, detail: &str) -> (u16, Value, Value) {
    (
        status,
        json!({"content-type":"application/problem+json","cache-control":"no-store"}),
        check::problem(status, path, detail),
    )
}

pub fn reauth(path: &str) -> (u16, Value, Value) {
    let (status,headers,mut body)=problem(403,path,"prove possession at /auth/mfa/reauth (or the possession endpoints for C1 accounts) and retry with the issued reauth_token");
    body["type"] = json!("https://setjoin.com/errors/reauth-required");
    body["title"] = json!("Re-authentication required");
    body["remediation"] = json!("reauth");
    body["code"] = json!("reauth_required");
    (status, headers, body)
}

pub fn impersonated(path: &str) -> (u16, Value, Value) {
    let (status, headers, mut body) = problem(
        403,
        path,
        "impersonated sessions may not manage authentication factors",
    );
    body["code"] = json!("impersonation_forbidden");
    (status, headers, body)
}

pub fn unauthorized() -> (u16, Value, Value) {
    let (status, mut headers, body) = problem(401, "", "Unauthorized");
    headers["www-authenticate"] = json!("Bearer realm=\"authserver\"");
    (status, headers, body)
}

pub fn verify(
    path: &str,
    (status, headers, raw): (u16, Value, String),
    (expected, wanted, body): (u16, Value, Value),
) -> Result<(), Error> {
    if status != expected {
        return Err(format!("{path} status {status}, expected {expected}").into());
    }
    check::same("response headers", &wanted, &headers)?;
    if let Some(text) = body.as_str() {
        if raw != text {
            return Err(format!("{path} unexpected response text").into());
        }
    } else {
        let actual: Value = serde_json::from_str(&raw)?;
        check::same("response body", &body, &actual)?;
    }
    Ok(())
}

pub fn sign_in(
    wanted: &mut Value,
    after: &Value,
    started: i64,
    success: bool,
    user: Option<i64>,
    email: &str,
) -> Result<(), Error> {
    let rows = wanted["signins"].as_array_mut().ok_or("sign-ins")?;
    let event = &after["signins"][rows.len()];
    let id = fresh_id(event, rows.last())?;
    timestamp(&event["occurred_at"], started)?;
    rows.push(json!({"id":id,"user_id":user,"device_fingerprint":null,"device_name":null,"platform":null,"location":null,
        "source_ip":"127.0.0.1","success":success,"fail_reason":(!success).then_some("invalid_credentials"),"client":"web",
        "protocol":"http","auth_method":"password","session_id":null,"correlation_id":null,"occurred_at":event["occurred_at"]}));
    let rows = wanted["auth"].as_array_mut().ok_or("authentication log")?;
    let audit = &after["auth"][rows.len()];
    let id = fresh_id(audit, rows.last())?;
    timestamp(&audit["occurred_at"], started)?;
    // Failed password proofs carry no actor, even when the email is known.
    rows.push(json!({"id":id,"user_id":if success{user}else{None},"email":email,"ip_address":"127.0.0.1",
        "event":if success{"login"}else{"login_failed"},"provider":if success{"jwt"}else{"bcrypt"},
        "details":user.is_none().then_some(json!({"reason":"user_not_found"})),"occurred_at":audit["occurred_at"]}));
    Ok(())
}

/// A valid password can require one of three challenges. None starts a session.
pub enum Pending {
    Totp,
    Push,
    Enrollment,
}

pub struct SignIn<'a> {
    pub user: i64,
    pub email: &'a str,
    pub agent: &'a str,
    pub started: i64,
}

impl SignIn<'_> {
    pub fn claims(&self, raw: &str, typ: &str, lifetime: i64) -> Result<(Value, Value), Error> {
        let now = jiff::Timestamp::now().as_second();
        let claims = Value::Object(
            fixture_keyset()
                .validate(raw, "mailserver", now as f64)
                .ok_or("invalid credential")?,
        );
        let header: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD.decode(raw.split('.').next().ok_or("no header")?)?,
        )?;
        let keys: Value = serde_json::from_str(include_str!(
            "../../../../tests/conformance/identity-login/keys.json"
        ))?;
        check::same(
            "signature header",
            &json!({"alg":"ES256","typ":"JWT","kid":keys["kid"]}),
            &header,
        )?;
        let iat = claims["iat"]
            .as_i64()
            .filter(|t| (self.started..=now).contains(t))
            .ok_or("invalid credential time")?;
        let mut expected = json!({"typ":typ,"iss":"mailserver","aud":["mailserver-gateway"],
            "sub":self.user.to_string(),"uid":self.user,"email":self.email,"iat":iat,"nbf":iat,"exp":iat+lifetime});
        if typ != "force_pw_change" {
            let jti_len = if typ == "password_reset" { 64 } else { 32 };
            let jti = claims["jti"]
                .as_str()
                .filter(|s| s.len() == jti_len && s.bytes().all(|c| c.is_ascii_hexdigit()))
                .ok_or("invalid JTI")?;
            expected["jti"] = json!(jti);
        }
        Ok((claims, expected))
    }

    pub fn passkey_challenge(&self, token: &str) -> Result<(), Error> {
        let (claims, mut expected) = self.claims(token, "mfa_pending", 300)?;
        expected["amr"] = json!(["hwk"]);
        check::same("passkey challenge claims", &expected, &claims)?;
        Ok(())
    }

    pub fn challenge(&self, token: &str, hash: &str) -> Result<Value, Error> {
        let (claims, mut expected) = self.claims(token, "mfa_pending", 300)?;
        expected["amr"] = json!(["pwd"]);
        expected["credential_fence"] =
            json!(URL_SAFE_NO_PAD.encode(Sha256::digest(hash.as_bytes())));
        check::same("challenge claims", &expected, &claims)?;
        Ok(claims)
    }

    pub fn pending(
        &self,
        method: Pending,
        wanted: &mut Value,
        after: &Value,
        raw: &str,
    ) -> Result<(u16, Value, Value), Error> {
        let body: Value = serde_json::from_str(raw)?;
        let token = body["mfa_token"].as_str().ok_or("missing challenge")?;
        let user = check::row_mut(&mut wanted["users"], "id", &json!(self.user))?;
        let hash = user["password_hash"].as_str().ok_or("password proof")?;
        let claims = self.challenge(token, hash)?;
        let fields = json!({"content-type":"application/json"});
        match method {
            Pending::Totp => Ok((
                202,
                fields,
                json!({"status":"mfa_required","mfa_required":true,"mfa_token":token,
                "mfa_method":"totp","fallback":["backup_codes"]}),
            )),
            Pending::Push => {
                let nonce = body["nonce"].as_str().ok_or("missing challenge nonce")?;
                receipt(wanted, "mfa-push-send");
                push_challenge(wanted, after, self.user, token, nonce, self.started)?;
                Ok((
                    202,
                    fields,
                    json!({"status":"mfa_required","mfa_required":true,"mfa_method":"push","mfa_token":token,
                    "nonce":nonce,"ttl_seconds":120,"fallback":["totp","backup_codes"]}),
                ))
            }
            Pending::Enrollment => {
                let row = &after["grants"][0];
                lifetime(row, "created_at", 300, self.started)?;
                wanted["grants"] = json!([{"user_id":self.user,"token_hash":digest(token),"session_jti":claims["jti"],
                    "token_scope":"mfa_pending","operation":"bootstrap.totp.enroll","proof_method":"password",
                    "proving_factor_id":null,"bound_factor_generation":2,"target_ref":null,"refresh_family_id":null,
                    "created_at":row["created_at"],"expires_at":row["expires_at"]}]);
                receipt(wanted, "mfa-bootstrap-grant");
                receipt(wanted, "mfa-bootstrap-grant");
                Ok((
                    403,
                    fields,
                    json!({"status":"mfa_enrollment_required","mfa_required":true,"mfa_token":token,
                    "reason":"enrollment_required","message":"Multi-factor authentication is required. Please set up MFA in Settings."}),
                ))
            }
        }
    }

    /// Bind each returned credential to a single durable row in the same family.
    pub fn issue(
        &self,
        wanted: &mut Value,
        after: &Value,
        raw: &str,
        amr: &[&str],
        method: &str,
        guest: bool,
    ) -> Result<(u16, Value, Value), Error> {
        let body: Value = serde_json::from_str(raw)?;
        let access = body["access_token"].as_str().ok_or("no access token")?;
        let refresh = body["refresh_token"].as_str().ok_or("no refresh token")?;
        let (a, mut expected) = self.claims(access, "access", 3600)?;
        let family = uuid::Uuid::parse_str(a["fam"].as_str().ok_or("no family")?)?;
        if family.get_version_num() != 4 {
            return Err("unexpected family format".into());
        }
        let family = family.to_string();
        expected["fam"] = json!(family);
        expected["acr"] = json!(if amr.contains(&"mfa") { "aal2" } else { "aal1" });
        expected["amr"] = json!(amr);
        if guest {
            expected["acct"] = json!("guest");
        }
        check::same("access claims", &expected, &a)?;
        let (r, mut expected) = self.claims(refresh, "refresh", 2_592_000)?;
        expected["fam"] = json!(family);
        check::same("refresh claims", &expected, &r)?;
        if a["iat"] != r["iat"] || a["jti"] == r["jti"] {
            return Err("inconsistent token pair".into());
        }

        let rows = wanted["oauth"].as_array_mut().ok_or("refresh rows")?;
        if rows.iter().any(|v| v["family_id"] == family) {
            return Err("reused family".into());
        }
        let row = &after["oauth"][rows.len()];
        let id = fresh_id(row, rows.last())?;
        lifetime(row, "issued_at", 2_592_000, self.started)?;
        rows.push(json!({"id":id,"user_id":self.user,"client_id":null,"token_hash":format!("\\x{}",digest(refresh)),
            "token_type":"refresh","scope":[],"issued_at":row["issued_at"],"expires_at":row["expires_at"],
            "revoked_at":null,"revoked_by":null,"previous_token_hash":null,"last_used_at":null,"last_used_protocol":null,
            "rotated_at":null,"family_id":family}));
        let mut sessions = after["sessions"].clone();
        let row = check::row_mut(&mut sessions, "id", &a["jti"])?;
        lifetime(row, "created_at", 3600, self.started)?;
        let rows = wanted["sessions"].as_array_mut().ok_or("sessions")?;
        rows.push(json!({"id":a["jti"],"user_id":self.user,"token_hash":format!("\\x{}",digest(access)),
            "ip":"127.0.0.1","user_agent":self.agent,"auth_method":method,"ad_grace_until":null,
            "expires_at":row["expires_at"],"created_at":row["created_at"],"last_seen_at":row["created_at"]}));
        rows.sort_by(|x, y| x["id"].as_str().cmp(&y["id"].as_str()));

        sign_in(
            wanted,
            after,
            self.started,
            true,
            Some(self.user),
            self.email,
        )?;
        let rows = wanted["signins"].as_array_mut().unwrap();
        rows.last_mut().unwrap()["auth_method"] = json!(method);
        Ok((
            200,
            json!({"content-type":"application/json","set-cookie":[format!("access_token={access}; Path=/; Max-Age=3600; HttpOnly; SameSite=Strict")]}),
            json!({"access_token":access,"refresh_token":refresh,"expires_in":3600}),
        ))
    }
}

pub fn push_challenge(
    wanted: &mut Value,
    after: &Value,
    user: i64,
    session: &str,
    nonce: &str,
    start: i64,
) -> Result<(), Error> {
    if nonce.len() != 64
        || !nonce.bytes().all(|b| b.is_ascii_hexdigit())
        || nonce != nonce.to_ascii_lowercase()
    {
        return Err("expected a 32-byte lowercase nonce".into());
    }
    let rows = wanted["push"].as_array_mut().ok_or("push challenge rows")?;
    let row = &after["push"][rows.len()];
    let id = fresh_id(row, rows.last())?;
    timestamp(&row["created_at"], start)?;
    let expiry = row["expires_at"]
        .as_str()
        .ok_or("no push expiry")?
        .parse::<jiff::Timestamp>()?;
    if !(start..=jiff::Timestamp::now().as_second()).contains(&(expiry.as_second() - 120)) {
        return Err("invalid push expiry".into());
    }
    let code = row["challenge_code"]
        .as_str()
        .filter(|s| s.len() == 2 && s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or("invalid push code")?;
    rows.push(
        json!({"id":id,"user_id":user,"session_id":session,"nonce":format!("\\x{nonce}"),
        "challenge_code":code,"verified_at":null,"approved_at":null,"failed_attempts":0,
        "expires_at":row["expires_at"],"created_at":row["created_at"]}),
    );
    Ok(())
}

pub fn receipt(wanted: &mut Value, command: &str) {
    wanted["receipts"]
        .as_array_mut()
        .unwrap()
        .push(json!(command));
}

/// One signed-in browser starts a link flow. Verify the same UUID, live
/// session and deadline in its sealed cookie and durable elevation.
pub struct Elevation<'a> {
    pub user: i64,
    pub access: &'a str,
    pub jti: &'a str,
    pub kind: &'a str,
    pub provider: &'a str,
    pub command: &'a str,
}
impl Elevation<'_> {
    pub fn verify(
        &self,
        sealed: &str,
        secret: &[u8],
        started: i64,
        wanted: &mut Value,
        after: &Value,
    ) -> Result<Value, Error> {
        let plain = setjoin_identity::webauthn::CookieCipher::new(secret)
            .open(sealed)
            .ok_or("link cookie cannot open")?;
        let v: Value = serde_json::from_slice(&plain)?;
        let hash = digest(self.access);
        let id = uuid::Uuid::parse_str(v["flowId"].as_str().ok_or("missing flow ID")?)?;
        if id.get_version_num() != 4 {
            return Err("unexpected link identifier".into());
        }
        let expiry = v["expiresAt"]
            .as_i64()
            .filter(|t| (started..=jiff::Timestamp::now().as_second()).contains(&(t - 600)))
            .ok_or("invalid link deadline")?;
        check::same(
            "link cookie",
            &json!({"userId":self.user,"kind":self.kind,"providerKey":self.provider,"flowId":id.to_string(),
            "sessionJti":self.jti,"sessionHash":hash,"expiresAt":expiry}),
            &v,
        )?;
        let rows = wanted["elevations"].as_array_mut().unwrap();
        let row = &after["elevations"][rows.len()];
        timestamp(&row["created_at"], started)?;
        if row["expires_at"]
            .as_str()
            .ok_or("missing link deadline")?
            .parse::<jiff::Timestamp>()?
            != jiff::Timestamp::from_second(expiry)?
        {
            return Err("durable link deadline not bound to the cookie".into());
        }
        rows.push(json!({"flow_id":id.to_string(),"user_id":self.user,"session_jti":self.jti,"session_hash":format!("\\x{hash}"),
            "kind":self.kind,"provider_key":self.provider,"expires_at":row["expires_at"],"created_at":row["created_at"],"consumed_at":null}));
        receipt(wanted, self.command);
        receipt(wanted, self.command);
        Ok(v)
    }
}

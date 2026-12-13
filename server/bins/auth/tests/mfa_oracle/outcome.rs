//! Expected effects are applied to the pre-call rows. A successful code
//! consumes a counter even when a subsequent sign-in fence refuses issuance.
use super::*;
use common::{
    factors::{audit, lifetime, problem, reauth},
    http::{digest, timestamp},
};

pub(super) struct Ceremony<'a> {
    pub route: &'a str,
    pub kind: &'a str,
    pub path: &'a str,
    pub step: usize,
    pub owner: i64,
    pub code_time: i64,
    pub c: &'a tokio_postgres::Client,
    pub sign_in: factors::SignIn<'a>,
}

type Expected = (u16, Value, Value);

const LOCKED: &str = "account locked due to too many TOTP failures";
const STALE: &str = "Credentials changed during sign-in. Please authenticate again.";
const CHANGED: &str = "MFA enrollment state changed; sign in again";
const INTERNAL: &str = "An internal error occurred. Please try again.";

fn stale_identity(path: &str, disabled: bool) -> Expected {
    let (status, headers, mut body) = problem(409, path, "conflict");
    body["type"] = json!("https://setjoin.com/problems/reducer/bz235");
    body["code"] = json!("BZ235");
    body["remediation"] = json!(if disabled {
        "Refresh current state, resolve the conflict, and retry."
    } else {
        "restart sign-in against the current source generation"
    });
    body["retryable"] = json!(false);
    (status, headers, body)
}

impl Ceremony<'_> {
    pub async fn expect(
        &self,
        mut wanted: Value,
        after: &Value,
        reply: (u16, Value, String),
    ) -> Result<(), Err> {
        let path = self.path;
        let kind = self.kind;
        let raw = reply.2.as_str();
        let expected = match (self.route, kind) {
            ("subtree", "invalid-input") => (
                405,
                json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff","allow":"POST"}),
                json!("Method Not Allowed\n"),
            ),
            ("subtree", "cross-tenant" | "success") => (
                404,
                json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"}),
                json!("404 page not found\n"),
            ),
            (_, "oversized") => factors::oversized(),
            (_, "unknown-owner" | "json-type" | "malformed" | "trailing") => {
                problem(400, path, "invalid JSON")
            }
            ("verify", "folded") => problem(401, path, "invalid MFA token"),
            (_, "unauthenticated") => factors::unauthorized(),
            (_, "impersonated") => factors::impersonated(path),
            (_, "wrong-type" | "expired-token" | "malformed-fence" | "malformed-amr") => {
                problem(401, path, "invalid MFA token")
            }
            ("login-totp", "success" | "guest") => {
                self.sign_in
                    .pending(factors::Pending::Totp, &mut wanted, after, raw)?
            }
            ("login-bootstrap", "success" | "guest") => {
                self.sign_in
                    .pending(factors::Pending::Enrollment, &mut wanted, after, raw)?
            }
            ("begin", _) => self.begin(&mut wanted, after, raw)?,
            ("remove", _) => self.remove(&mut wanted)?,
            ("setup" | "bootstrap-setup", _) => self.setup(&mut wanted, after, true).await?,
            ("confirm" | "bootstrap-confirm", _) => self.confirm(&mut wanted, after, raw).await?,
            ("verify", _) => self.verify(&mut wanted, after, raw)?,
            _ => return Err("unknown TOTP contract".into()),
        };
        // The complete before/after projection includes the identity receipt
        // inventory. Only business rows may change, including on refusals.
        factors::verify(path, reply, expected)?;
        check::same("factor, mailbox, audit and session rows", &wanted, after)?;
        Ok(())
    }

    fn refuse(&self, wanted: &mut Value, after: &Value) -> Result<(), Err> {
        let mut users = after["users"].clone();
        let actual = check::row_mut(&mut users, "id", &json!(self.owner))?;
        let expected = check::row_mut(&mut wanted["users"], "id", &json!(self.owner))?;
        let failed = expected["totp_failed_attempts"]
            .as_i64()
            .ok_or("failure counter")?
            + 1;
        expected["totp_failed_attempts"] = json!(failed);
        if failed == 5 {
            let lock = actual["totp_locked_until"]
                .as_str()
                .ok_or("no lockout")?
                .parse::<jiff::Timestamp>()?;
            let start = lock.as_second() - 900;
            if !(self.sign_in.started..=jiff::Timestamp::now().as_second()).contains(&start) {
                return Err("incorrect lock duration".into());
            }
            expected["totp_locked_until"] = actual["totp_locked_until"].clone();
        }
        Ok(())
    }

    fn accepted(&self, wanted: &mut Value, after: &Value, enrollment: bool) -> Result<(), Err> {
        let mut users = after["users"].clone();
        let actual = check::row_mut(&mut users, "id", &json!(self.owner))?;
        let expected = check::row_mut(&mut wanted["users"], "id", &json!(self.owner))?;
        timestamp(&actual["last_totp_used_at"], self.sign_in.started)?;
        expected["last_totp_used_at"] = actual["last_totp_used_at"].clone();
        expected["totp_failed_attempts"] = json!(0);
        expected["totp_locked_until"] = Value::Null;
        if enrollment {
            timestamp(&actual["totp_enabled_at"], self.sign_in.started)?;
            expected["totp_enabled_at"] = actual["totp_enabled_at"].clone();
            expected["totp_enabled"] = json!(true);
            expected["factor_generation"] = json!(3);
            if actual["totp_secret_enc"] == expected["totp_secret_enc"] {
                return Err("factor was not replaced".into());
            }
            expected["totp_secret_enc"] = actual["totp_secret_enc"].clone();
        }
        // RFC 6238 test key and the decoded enrollment fixture. The row
        // must bind the verified time step to the specific factor used.
        use sha2::{Digest, Sha256};
        let key: &[u8] = if enrollment {
            b"Hello!\xde\xad\xbe\xef"
        } else {
            b"12345678901234567890"
        };
        let hash = format!("\\x{:x}", Sha256::digest(key));
        wanted["counters"] =
            json!([{"user_id":self.owner,"secret_hash":hash,"last_counter":self.code_time/30}]);
        Ok(())
    }

    fn begin(&self, wanted: &mut Value, after: &Value, raw: &str) -> Result<Expected, Err> {
        let path = self.path;
        let (status, detail, notes) = match (self.kind, self.step) {
            ("invalid-input", 0) => (
                400,
                "password and code are required",
                "missing password or code",
            ),
            ("cross-tenant", 0) => (403, "invalid password", "invalid password"),
            ("repeat", 1) => {
                self.refuse(wanted, after)?;
                (401, "invalid code", "invalid code")
            }
            ("success" | "repeat", 0) => {
                let body: Value = serde_json::from_str(raw)?;
                let token = body["step_up_token"]
                    .as_str()
                    .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                    .ok_or("bad step-up token")?;
                self.accepted(wanted, after, false)?;
                let row = &after["removal"][0];
                lifetime(row, "created_at", 300, self.sign_in.started)?;
                wanted["removal"] = json!([{"user_id":self.owner,"token_hash":digest(token),"session_jti":"idmfa1-actor",
                    "created_at":row["created_at"],"expires_at":row["expires_at"]}]);
                audit(wanted, self.owner, "totp_removal_step_up_authorized", None);
                return Ok((
                    200,
                    json!({"content-type":"application/json"}),
                    json!({"expires_in":300,"step_up_token":token}),
                ));
            }
            _ => return Err("unknown begin case".into()),
        };
        audit(
            wanted,
            self.owner,
            "totp_removal_step_up_refused",
            Some(notes),
        );
        Ok(problem(status, path, detail))
    }

    fn remove(&self, wanted: &mut Value) -> Result<Expected, Err> {
        let (code, detail, notes) = match (self.kind, self.step) {
            ("invalid-input", 0) => (
                400,
                "type REMOVE to confirm authenticator removal",
                "confirmation mismatch",
            ),
            ("cross-tenant", 0) | ("repeat", 1) => (
                403,
                "step-up token invalid or expired",
                "step-up token invalid, expired, or replayed",
            ),
            ("repeat" | "success", 0) => {
                let user = check::row_mut(&mut wanted["users"], "id", &json!(self.owner))?;
                user["totp_enabled"] = json!(false);
                user["factor_generation"] = json!(3);
                for name in [
                    "totp_secret_enc",
                    "totp_enabled_at",
                    "totp_backup_codes_enc",
                ] {
                    user[name] = Value::Null;
                }
                wanted["removal"] = json!([]);
                audit(wanted, self.owner, "totp_removed", None);
                return Ok((204, json!({}), json!("")));
            }
            _ => return Err("unknown removal case".into()),
        };
        audit(wanted, self.owner, "totp_removal_refused", Some(notes));
        Ok(problem(code, self.path, detail))
    }

    fn need_grant(&self, wanted: &mut Value, note: &str) -> Expected {
        if matches!(
            self.kind,
            "proof-generation"
                | "proof-operation"
                | "proof-family"
                | "pending-missing"
                | "pending-expired"
                | "pending-session"
        ) {
            wanted["grants"] = json!([]);
        }
        audit(wanted, self.owner, "mfa_reauth_refused", Some(note));
        reauth(self.path)
    }

    async fn setup(
        &self,
        wanted: &mut Value,
        after: &Value,
        acknowledged: bool,
    ) -> Result<Expected, Err> {
        let bootstrap = self.route == "bootstrap-setup";
        let path = self.path;
        let expected = match self.kind {
            "invalid-input" if bootstrap => problem(401, path, "invalid MFA token"),
            "invalid-input" | "no-grant" | "proof-session" | "proof-expired"
            | "proof-generation" | "proof-operation" | "proof-family" | "cross-tenant" => self
                .need_grant(
                    wanted,
                    if bootstrap {
                        "bootstrap enrollment setup without a valid possession proof"
                    } else {
                        "totp setup without a valid possession proof"
                    },
                ),
            "bound-dead" => {
                let detail = if bootstrap {
                    "this proof already authorized a different enrollment; sign in again for a fresh proof"
                } else {
                    "this proof already authorized a different enrollment; present a fresh proof"
                };
                let (status, headers, mut body) = problem(409, path, detail);
                body["code"] = json!("proof_already_bound");
                (status, headers, body)
            }
            "revoked-challenge" => reauth(path),
            "optional-policy" => problem(409, path, CHANGED),
            "identity-stale" | "disabled" => stale_identity(path, self.kind == "disabled"),
            "stale-credential" => problem(401, path, STALE),
            "fault-staging" => problem(500, path, "totp setup failed"),
            "fault-binding" => problem(500, path, "internal error"),
            "success" | "repeat" | "oversized" | "fault-audit" => {
                let row = &after["pending"][0];
                let id = uuid::Uuid::parse_str(row["id"].as_str().ok_or("enrollment missing")?)?;
                if id.get_version_num() != 4 {
                    return Err("non-random enrollment id".into());
                }
                let id = id.to_string();
                let secret: String = self
                    .c
                    .query_one(
                        "SELECT pgp_sym_decrypt(secret_enc::bytea,$2) FROM totp_pending_enrollments
                    WHERE user_id=$1 AND id=$3::text::uuid",
                        &[&self.owner, &ENC, &id],
                    )
                    .await?
                    .get(0);
                if secret.len() != 52
                    || !secret
                        .bytes()
                        .all(|b| b.is_ascii_uppercase() || matches!(b, b'2'..=b'7'))
                {
                    return Err("invalid provisioning key".into());
                }
                if self.step == 0 {
                    lifetime(row, "created_at", 900, self.sign_in.started)?;
                    wanted["pending"] = json!([{"user_id":self.owner,"id":id,"secret_enc":row["secret_enc"],"staged_by_jti":"idmfa1-actor",
                        "staged_via":if bootstrap{"enroll_setup"}else{"totp_setup"},"created_at":row["created_at"],"expires_at":row["expires_at"]}]);
                    wanted["grants"][0]["target_ref"] = json!(id);
                    if acknowledged && !bootstrap && self.kind != "fault-audit" {
                        audit(wanted, self.owner, "totp_setup_initiated", None);
                    }
                }
                let uri=format!("otpauth://totp/mailserver:actor@idmfa1.test?secret={secret}&issuer=mailserver&algorithm=SHA1&digits=6&period=30");
                (
                    200,
                    json!({"content-type":"application/json"}),
                    json!({"enrollment_id":id,"provisioning_uri":uri}),
                )
            }
            _ => return Err("unknown TOTP setup case".into()),
        };
        Ok(expected)
    }

    async fn confirm(&self, wanted: &mut Value, after: &Value, raw: &str) -> Result<Expected, Err> {
        let bootstrap = self.route == "bootstrap-confirm";
        let path = self.path;
        let expected = match (self.kind, self.step) {
            ("invalid-input", 0) if bootstrap => problem(401, path, "invalid MFA token"),
            ("invalid-input", 0) => problem(400, path, "code and enrollment_id are required"),
            ("bad-code" | "near-lock", 0) if bootstrap => {
                self.refuse(wanted, after)?;
                if self.kind == "near-lock" {
                    problem(429, path, LOCKED)
                } else {
                    problem(401, path, "invalid TOTP code")
                }
            }
            ("bad-code", 0) => problem(401, path, "invalid code"),
            ("locked", 0) => problem(429, path, LOCKED),
            ("repeat", 1) if bootstrap => problem(409, path, CHANGED),
            ("repeat", 1)
            | (
                "cross-tenant" | "no-grant" | "proof-session" | "proof-expired"
                | "proof-generation" | "proof-operation" | "proof-family",
                0,
            ) => self.need_grant(
                wanted,
                if bootstrap {
                    "bootstrap enrollment grant mismatch"
                } else {
                    "totp confirm binding without a valid possession proof"
                },
            ),
            ("pending-expired" | "pending-session" | "pending-missing", 0) => self.need_grant(
                wanted,
                if bootstrap {
                    "bootstrap enrollment binding mismatch"
                } else {
                    "totp confirm binding mismatch"
                },
            ),
            ("revoked-challenge", 0) => reauth(path),
            ("optional-policy", 0) => problem(409, path, CHANGED),
            ("identity-stale", 0) => stale_identity(path, false),
            ("disabled", 0) => problem(409, path, CHANGED),
            ("stale-credential", 0) => problem(401, path, STALE),
            ("fault-audit" | "pending-corrupt", 0) => {
                problem(500, path, "totp confirmation failed")
            }
            ("fault-anchor", 0) => problem(500, path, INTERNAL),
            ("success" | "guest" | "repeat", 0) => {
                self.accepted(wanted, after, true)?;
                let stored: String = self
                    .c
                    .query_one(
                        "SELECT pgp_sym_decrypt(totp_secret_enc::bytea,$2)
                    FROM users WHERE id=$1",
                        &[&self.owner, &ENC],
                    )
                    .await?
                    .get(0);
                if stored != STAGED {
                    return Err("wrong enrollment activated".into());
                }
                wanted["pending"] = json!([]);
                wanted["grants"] = json!([]);
                audit(wanted, self.owner, "totp_confirmed", None);
                if bootstrap {
                    self.issue(wanted, after, raw)?
                } else {
                    (204, json!({}), json!(""))
                }
            }
            _ => return Err("unknown TOTP confirmation case".into()),
        };
        Ok(expected)
    }

    fn issue(&self, wanted: &mut Value, after: &Value, raw: &str) -> Result<Expected, Err> {
        self.sign_in.issue(
            wanted,
            after,
            raw,
            &["mfa", "otp", "pwd"],
            if self.kind == "legacy-amr" {
                "totp"
            } else {
                "password"
            },
            self.kind == "guest",
        )
    }

    fn verify(&self, wanted: &mut Value, after: &Value, raw: &str) -> Result<Expected, Err> {
        let path = self.path;
        let expected = match (self.kind, self.step) {
            ("invalid-input", 0) => problem(401, path, "invalid MFA token"),
            ("locked", 0) => problem(429, path, LOCKED),
            ("fault-counter" | "fault-reset" | "corrupt-secret" | "not-enabled", 0) => {
                problem(500, path, "internal error")
            }
            ("bad-code" | "near-lock" | "replayed" | "rolling-replay" | "cross-tenant", 0)
            | (
                "repeat"
                | "elapsed-code-replay"
                | "guest-scope-unavailable"
                | "guest-account-type-unavailable",
                1,
            ) => {
                self.refuse(wanted, after)?;
                problem(401, path, "invalid TOTP code")
            }
            (
                "success"
                | "repeat"
                | "elapsed-code-replay"
                | "secret-whitespace"
                | "legacy-amr"
                | "guest",
                0,
            ) => {
                self.accepted(wanted, after, false)?;
                self.issue(wanted, after, raw)?
            }
            (kind, 0) => {
                let rejected = match kind {
                    "disabled" => problem(401, path, "user not found"),
                    "revoked-challenge" => problem(401, path, "invalid MFA token"),
                    "stale-credential" => problem(401, path, STALE),
                    "identity-stale" => stale_identity(path, false),
                    "guest-scope-unavailable" => {
                        problem(503, path, "conditional access context unavailable")
                    }
                    "guest-account-type-unavailable" => {
                        problem(500, path, "account type resolution failed")
                    }
                    "fault-anchor" => problem(500, path, INTERNAL),
                    _ => return Err("unknown TOTP verification case".into()),
                };
                self.accepted(wanted, after, false)?;
                rejected
            }
            _ => return Err("unexpected TOTP verification step".into()),
        };
        Ok(expected)
    }
}

impl Ceremony<'_> {
    /// Compare the full two-account snapshot after losing the reply. Neither
    /// outcome may expose the challenge, provisioning key, session or token.
    pub async fn expect_lost(
        &self,
        action: &str,
        committed: bool,
        mint: bool,
        mut wanted: Value,
        after: &Value,
        reply: (u16, Value, String),
    ) -> Result<(), Err> {
        let expected = problem(503, self.path, &format!("{action} outcome unavailable."));
        match self.route {
            "begin" | "verify" => {
                // A later mint failure cannot undo the earlier counter claim.
                if mint || committed {
                    self.accepted(&mut wanted, after, false)?;
                }
                if mint && committed {
                    let row = &after["oauth"][0];
                    let id = common::http::fresh_id(row, None)?;
                    let family =
                        uuid::Uuid::parse_str(row["family_id"].as_str().ok_or("missing family")?)?;
                    let hash = row["token_hash"]
                        .as_str()
                        .and_then(|s| s.strip_prefix("\\x"))
                        .ok_or("missing refresh hash")?;
                    if family.get_version_num() != 4
                        || hash.len() != 64
                        || !hash.bytes().all(|b| b.is_ascii_hexdigit())
                    {
                        return Err("invalid refresh anchor".into());
                    }
                    lifetime(row, "issued_at", 2_592_000, self.sign_in.started)?;
                    wanted["oauth"] = json!([{"id":id,"user_id":self.owner,"client_id":null,"token_hash":row["token_hash"],
                        "token_type":"refresh","scope":[],"issued_at":row["issued_at"],"expires_at":row["expires_at"],
                        "revoked_at":null,"revoked_by":null,"previous_token_hash":null,"last_used_at":null,"last_used_protocol":null,
                        "rotated_at":null,"family_id":family.to_string()}]);
                }
            }
            "setup" | "bootstrap-setup" if committed => {
                // An acknowledged setup starts a separate best-effort audit.
                self.setup(&mut wanted, after, false).await?;
            }
            "confirm" if committed => {
                self.confirm(&mut wanted, after, &reply.2).await?;
            }
            "login-bootstrap" if committed => {
                let row = &after["grants"][0];
                for (name, length) in [("token_hash", 64), ("session_jti", 32)] {
                    let value = row[name].as_str().ok_or("missing password-bound grant")?;
                    if value.len() != length || !value.bytes().all(|b| b.is_ascii_hexdigit()) {
                        return Err("invalid bootstrap grant evidence".into());
                    }
                }
                lifetime(row, "created_at", 300, self.sign_in.started)?;
                wanted["grants"] = json!([{"user_id":self.owner,"token_hash":row["token_hash"],"session_jti":row["session_jti"],
                    "token_scope":"mfa_pending","operation":"bootstrap.totp.enroll","proof_method":"password",
                    "proving_factor_id":null,"bound_factor_generation":2,"target_ref":null,"refresh_family_id":null,
                    "created_at":row["created_at"],"expires_at":row["expires_at"]}]);
            }
            "setup" | "bootstrap-setup" | "confirm" | "login-bootstrap" => {}
            _ => return Err("unknown interrupted ceremony".into()),
        }
        factors::verify(self.path, reply, expected)?;
        check::same(
            "factor, mailbox, audit and session rows after commit loss",
            &wanted,
            after,
        )?;
        Ok(())
    }
}

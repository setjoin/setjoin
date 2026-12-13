//! Authentication factors, code replacement and native approval.
use super::*;

fn valid_hex(value: &Value, n: usize) -> Result<&str, Err> {
    value
        .as_str()
        .filter(|s| {
            s.len() == n
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
        .ok_or_else(|| "invalid token format".into())
}

pub(super) fn fifteen_minutes(value: &Value, start: i64) -> Result<(), Err> {
    let expiry = value
        .as_str()
        .ok_or("missing horizon")?
        .parse::<jiff::Timestamp>()?;
    if !(start..=jiff::Timestamp::now().as_second()).contains(&(expiry.as_second() - 900)) {
        return Err("expected fixed 15-minute window".into());
    }
    Ok(())
}

pub(super) fn json_reply(status: u16, value: Value) -> Expected {
    (status, json!({"content-type":"application/json"}), value)
}

fn empty() -> Expected {
    (204, json!({}), json!(""))
}

impl Trial<'_> {
    pub(super) async fn prepare_action(&mut self) -> Result<(), Err> {
        let (kind, now, c, a, b) = (self.kind, self.now, self.c, self.a, self.b);
        let mut claims = json!({"uid":self.user,"typ":"access","iss":"mailserver","aud":["mailserver-gateway"],
            "iat":now,"exp":now+3600,"jti":"idmfa3-actor"});
        if matches!(self.action, Backup | Verify | Status | SendPush) {
            claims["typ"] = json!("mfa_pending");
            if kind != "legacy" {
                claims["amr"] = json!(["pwd"]);
            }
        }
        self.token = common::sign_es256_fixture(&claims.to_string());
        if matches!(self.action, Password | Totp | Generate | Register) {
            self.headers
                .push(("authorization", format!("Bearer {}", self.token)));
        }
        if matches!(self.action, Verify | Status) {
            let actor_token = if self.user == a.user {
                self.token.clone()
            } else {
                claims["uid"] = json!(a.user);
                common::sign_es256_fixture(&claims.to_string())
            };
            if self.action == Status {
                c.execute("INSERT INTO push_mfa_challenges(user_id,challenge_code,nonce,session_id,expires_at,verified_at,approved_at) VALUES($1,'42',decode($2,'hex'),$3,now()+interval '120 seconds',now(),now())",&[&a.user,&"11".repeat(32),&actor_token]).await?;
                match kind {
                    "expired" => {
                        c.execute("UPDATE push_mfa_challenges SET expires_at=now()-interval '1 second' WHERE user_id=$1",&[&a.user]).await?;
                    }
                    "foreign-session" => {
                        c.execute("UPDATE push_mfa_challenges SET session_id='another-signed-pending-session' WHERE user_id=$1",&[&a.user]).await?;
                    }
                    "unapproved" => {
                        c.execute("UPDATE push_mfa_challenges SET approved_at=NULL,failed_attempts=3 WHERE user_id=$1",&[&a.user]).await?;
                    }
                    _ => {}
                }
            } else {
                c.execute("INSERT INTO push_mfa_challenges(user_id,challenge_code,nonce,session_id,expires_at) VALUES($1,'42',decode($2,'hex'),$3,now()+interval '120 seconds')",&[&a.user,&"11".repeat(32),&actor_token]).await?;
            }
        }
        if matches!(
            kind,
            "fallback-user-limit" | "push-only-user-limit" | "user-limit"
        ) {
            for i in 1i64..=3 {
                c.execute("INSERT INTO push_mfa_challenges(user_id,challenge_code,nonce,session_id,expires_at) VALUES($1,'42',decode(lpad(to_hex($2::bigint),64,'0'),'hex'),'prior',now()+interval '120 seconds')",&[&a.user,&i]).await?;
            }
        }
        let input = match self.action {
            Password => json!({"password":"Password1!","operation":"totp.enroll","user_id":b.user}),
            Totp => {
                let stamp = now;
                let actor_secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
                let mut foreign_secret = "JBSWY3DPEHPK3PXP".to_owned();
                while [-30, 0, 30].iter().any(|offset| {
                    setjoin_identity::totp::validate(
                        &setjoin_identity::totp::code(actor_secret, stamp + offset).unwrap(),
                        &foreign_secret,
                        stamp,
                    )
                }) {
                    foreign_secret.push_str("ABCD2345");
                }
                for (uid, secret) in [(a.user, actor_secret), (b.user, foreign_secret.as_str())] {
                    c.execute(
            "UPDATE users SET totp_enabled=true,totp_secret_enc=pgp_sym_encrypt($2,$3) WHERE id=$1",
            &[&uid, &secret, &"2".repeat(64)],
        )
        .await?;
                }

                let code = if kind == "lockout" {
                    c.execute(
                        "UPDATE users SET totp_failed_attempts=4 WHERE id=$1",
                        &[&a.user],
                    )
                    .await?;
                    "invalid".to_owned()
                } else {
                    setjoin_identity::totp::code(actor_secret, now).unwrap()
                };
                json!({"code":code,"operation":"recovery.regenerate","user_id":b.user})
            }
            Generate => json!({"reauth_token":"idmfa3-backup-proof","user_id":b.user}),
            Backup => json!({"mfa_token":self.token,"code":"fixture-backup","user_id":b.user}),
            Register => {
                json!({"provider":"fcm","push_token":"idmfa3-device-token","device_public_key":device_key_hex(),
                "device_name":"IDMFA3 device","reauth_token":"idmfa3-backup-proof","user_id":b.user})
            }
            Verify => {
                json!({"mfa_token":self.token,"nonce":"11".repeat(32),"answer":"42","user_id":b.user})
            }
            Status => json!({"mfa_token":self.token,"nonce":"11".repeat(32),"user_id":b.user}),
            Approve => {
                let rng = ring::rand::SystemRandom::new();
                let private = ring::signature::EcdsaKeyPair::generate_pkcs8(
                    &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    &rng,
                )
                .unwrap();
                let signing = ring::signature::EcdsaKeyPair::from_pkcs8(
                    &ring::signature::ECDSA_P256_SHA256_FIXED_SIGNING,
                    private.as_ref(),
                    &rng,
                )
                .unwrap();
                use ring::signature::KeyPair;
                let public = signing.public_key().as_ref().to_vec();
                let device:i64=c.query_one("INSERT INTO push_devices(user_id,push_provider,push_token_enc,device_public_key) VALUES($1,'fcm',pgp_sym_encrypt('fixture-native',$2),$3) RETURNING id",&[&a.user,&"2".repeat(64),&public]).await?.get(0);
                let foreign_device:i64=c.query_one("INSERT INTO push_devices(user_id,push_provider,push_token_enc,device_public_key) VALUES($1,'fcm',pgp_sym_encrypt('foreign-native',$2),$3) RETURNING id",&[&b.user,&"2".repeat(64),&public]).await?.get(0);
                let nonce = "11".repeat(32);
                let session = "native-pending-session";
                let code = if matches!(kind, "wrong-code" | "lockout") {
                    "99"
                } else {
                    "42"
                };
                let device = if kind == "cross-tenant" {
                    foreign_device
                } else {
                    device
                };
                let issued_at = if kind == "stale" { now - 240 } else { now };
                let expires_at = now + 60;
                let canonical=json!({"code":code,"decision":"approve","device_id":device,"expires_at":expires_at,"issued_at":issued_at,"nonce":nonce,"protocol":"setjoin.push-approval.v1","session_id":session,"user_id":a.user}).to_string();
                use base64::Engine;
                let signature = signing.sign(&rng, canonical.as_bytes()).unwrap();
                let mut signature = signature.as_ref().to_vec();
                if kind == "bad-signature" {
                    signature[0] ^= 1;
                }
                let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature);
                let mut fields = json!({"nonce":nonce,"code":code,"device_id":device,"decision":"approve","issued_at":issued_at,"expires_at":expires_at,"signature":signature});
                if kind == "unknown-field" {
                    fields["user_id"] = json!("caller-cannot-supply-identity");
                }
                c.execute("INSERT INTO push_mfa_challenges(user_id,challenge_code,nonce,session_id,expires_at,failed_attempts) VALUES($1,'42',decode($2,'hex'),$3,now()+interval '120 seconds',$4)",&[&a.user,&nonce,&session,&if kind=="lockout"{2i32}else{0i32}]).await?;

                fields
            }
            SendPush => {
                json!({"mfa_token":self.token,"user_id":if kind=="cross-tenant"{a.user}else{b.user}})
            }
            Login => {
                let mut value = json!({"email":if kind=="cross-tenant"{self.foreign_email}else{self.actor_email},"password":"Password1!"});
                if kind == "unknown-owner" {
                    value["user_id"] = json!(b.user);
                }
                value
            }
            _ => unreachable!(),
        };
        self.payload = if kind == "invalid-input" {
            "{}".to_owned()
        } else {
            input.to_string()
        };
        Ok(())
    }

    pub(super) fn indeterminate(&self) -> Expected {
        let (_, _, action) = self.command();
        problem(
            503,
            self.action.path(),
            &format!("{action} outcome unavailable. Inspect the operation before retrying."),
        )
    }

    pub(super) fn accept_totp(
        &self,
        wanted: &mut Value,
        after: &Value,
        secret: &[u8],
    ) -> Result<(), Err> {
        use sha2::{Digest, Sha256};
        let mut users = after["users"].clone();
        let user = self.a.user;
        let actual = check::row_mut(&mut users, "id", &json!(user))?;
        timestamp(&actual["last_totp_used_at"], self.now)?;
        let owner = check::row_mut(&mut wanted["users"], "id", &json!(user))?;
        owner["last_totp_used_at"] = actual["last_totp_used_at"].clone();
        let hash = format!("\\x{:x}", Sha256::digest(secret));
        wanted["counters"] =
            json!([{"user_id":user,"secret_hash":hash,"last_counter":self.now/30}]);
        Ok(())
    }

    pub(super) fn reject_totp(&self, wanted: &mut Value, after: &Value) -> Result<(), Err> {
        let user = check::row_mut(&mut wanted["users"], "id", &json!(self.user))?;
        let failed = user["totp_failed_attempts"]
            .as_i64()
            .ok_or("missing failure count")?
            + 1;
        user["totp_failed_attempts"] = json!(failed);
        if failed == 5 {
            let mut rows = after["users"].clone();
            let row = check::row_mut(&mut rows, "id", &json!(self.user))?;
            fifteen_minutes(&row["totp_locked_until"], self.now)?;
            user["totp_locked_until"] = row["totp_locked_until"].clone();
        }
        Ok(())
    }

    /// A session grant replaces the actor's previous grant. The pending-token
    /// flow instead binds the existing credential without returning a new one.
    pub(super) fn grant(
        &self,
        wanted: &mut Value,
        after: &Value,
        raw: &str,
        factor: Option<&str>,
    ) -> Result<Expected, Err> {
        let actor = self.a.user;
        let mut grants = after["grants"].clone();
        let row = check::row_mut(&mut grants, "user_id", &json!(actor))?;
        factors::lifetime(row, "created_at", 300, self.now)?;
        let previous = check::row_mut(&mut wanted["grants"], "user_id", &json!(actor))?;
        let pending = self.kind == "pending";
        let (method, operation) = match self.action {
            Password => ("password", "totp.enroll"),
            Totp => ("totp", "recovery.regenerate"),
            ManagementFinish => (
                "webauthn_uv",
                if pending {
                    "bootstrap.totp.enroll"
                } else {
                    "recovery.regenerate"
                },
            ),
            _ => unreachable!(),
        };
        let (hash, expected) = if self.committed_only() {
            (
                valid_hex(&row["token_hash"], 64)?.to_owned(),
                self.indeterminate(),
            )
        } else if pending {
            (
                digest(&self.token),
                json_reply(200, json!({"granted":true})),
            )
        } else {
            let body: Value = serde_json::from_str(raw)?;
            let token = valid_hex(&body["reauth_token"], 64)?;
            (
                digest(token),
                json_reply(200, json!({"expires_in":300,"reauth_token":token})),
            )
        };
        if previous["token_hash"] == hash {
            return Err("grant was not replaced".into());
        }
        *previous = json!({"token_hash":hash,"user_id":actor,"session_jti":"idmfa3-actor","operation":operation,
            "target_ref":null,"proof_method":method,"proving_factor_id":factor,"bound_factor_generation":2,
            "token_scope":if pending{"mfa_pending"}else{"session"},"refresh_family_id":null,
            "created_at":row["created_at"],"expires_at":row["expires_at"]});
        Ok(expected)
    }

    fn regenerate(&self, wanted: &mut Value, after: &Value, raw: &str) -> Result<Expected, Err> {
        use std::collections::BTreeSet;
        let mut users = after["users"].clone();
        let actor = self.a.user;
        let row = check::row_mut(&mut users, "id", &json!(actor))?;
        let hashes = &row["totp_backup_codes_enc"];
        let array = hashes
            .as_array()
            .filter(|a| a.len() == 10)
            .ok_or("missing backup hashes")?;
        let mut seen = BTreeSet::new();
        for hash in array {
            let hash = hash
                .as_str()
                .filter(|s| s.starts_with("$2a$10$") && s.len() == 60)
                .ok_or("invalid backup hash")?;
            if !seen.insert(hash) {
                return Err("duplicate backup hash".into());
            }
        }
        let user = check::row_mut(&mut wanted["users"], "id", &json!(actor))?;
        user["totp_backup_codes_enc"] = hashes.clone();
        user["factor_generation"] = json!(3);
        audit(wanted, actor, "backup_codes_regenerated", None);
        if self.committed_only() {
            return Ok(self.indeterminate());
        }
        let body: Value = serde_json::from_str(raw)?;
        let codes = body["backup_codes"]
            .as_array()
            .filter(|a| a.len() == 10)
            .ok_or("expected ten backup codes")?;
        let mut unique = BTreeSet::new();
        for (code, hash) in codes.iter().zip(array) {
            let code = valid_hex(code, 8)?;
            if !unique.insert(code) || !bcrypt::verify(code, hash.as_str().unwrap())? {
                return Err("backup code and stored verifier disagree".into());
            }
        }
        Ok(json_reply(200, json!({"backup_codes":codes})))
    }

    async fn register(&self, wanted: &mut Value, after: &Value) -> Result<Expected, Err> {
        let actor = self.a.user;
        let user = check::row_mut(&mut wanted["users"], "id", &json!(actor))?;
        user["factor_generation"] = json!(3);
        audit(wanted, actor, "device_registered", None);
        let row = &after["devices"][0];
        let id = fresh_id(row, None)?;
        timestamp(&row["created_at"], self.now)?;
        self.c.query_one("SELECT 1 FROM push_devices WHERE id=$1 AND user_id=$2 AND pgp_sym_decrypt(push_token_enc,$3)='idmfa3-device-token'",
            &[&id,&actor,&"2".repeat(64)]).await?;
        wanted["devices"] = json!([{"id":id,"user_id":actor,"device_name":"IDMFA3 device","push_provider":"fcm",
            "push_token_enc":row["push_token_enc"],"device_public_key":format!("\\x{}",device_key_hex()),
            "created_at":row["created_at"],"revoked_at":null,"last_used_at":null}]);
        Ok(if self.committed_only() {
            self.indeterminate()
        } else {
            empty()
        })
    }

    async fn issue(&self, wanted: &mut Value, after: &Value, raw: &str) -> Result<Expected, Err> {
        if self.committed_only() {
            return Ok(self.indeterminate());
        }
        let methods: &[&str] = if self.action == Backup {
            &["mfa", "otp", "pwd"]
        } else {
            &["mfa", "pwd", "swk", "user"]
        };
        let method = if self.kind == "legacy" {
            "push"
        } else {
            "password"
        };
        receipt(wanted, "mfa-mint");
        receipt(wanted, "mfa-mint");
        let expected = self
            .account()
            .issue(wanted, after, raw, methods, method, false)?;
        factors::receipt_pair(
            self.c,
            self.a.user,
            &wanted["oauth"][0]["family_id"],
            "mfa-mint",
            "mfa-mint",
        )
        .await?;
        Ok(expected)
    }

    fn login(&self, wanted: &mut Value, after: &Value, raw: &str) -> Result<Expected, Err> {
        let path = self.action.path();
        match self.kind {
            "invalid-input" | "unknown-owner" => return Ok(problem(400, path, "invalid JSON")),
            "cross-tenant" => {
                factors::sign_in(
                    wanted,
                    after,
                    self.now,
                    false,
                    Some(self.b.user),
                    self.foreign_email,
                )?;
                return Ok(problem(401, path, "invalid credentials"));
            }
            "push-only-user-limit" => {
                return Ok(problem(500, path, "MFA required but no method available"))
            }
            _ => {}
        }
        let method = if self.kind == "fallback-user-limit" {
            factors::Pending::Totp
        } else {
            factors::Pending::Push
        };
        self.account().pending(method, wanted, after, raw)
    }

    fn approve(&self, step: usize, wanted: &mut Value, after: &Value) -> Result<Expected, Err> {
        let path = self.action.path();
        let refused = problem(400, path, "invalid or expired challenge");
        match self.kind {
            "unknown-field" => return Ok(problem(400, path, "invalid JSON")),
            "invalid-input" => return Ok(problem(400, path, "invalid approval assertion")),
            "cross-tenant" => return Ok(refused),
            _ if step > 0 => return Ok(refused),
            _ => {}
        }
        receipt(wanted, "mfa-push-approve");
        let challenge = &mut wanted["push"][0];
        let verified = &after["push"][0]["verified_at"];
        match self.kind {
            "bad-signature" | "stale" => Ok(refused),
            "wrong-code" | "lockout" => {
                challenge["failed_attempts"] = json!(if self.kind == "lockout" { 3 } else { 1 });
                if self.kind == "lockout" {
                    timestamp(verified, self.now)?;
                    challenge["verified_at"] = verified.clone();
                }
                Ok(refused)
            }
            _ => {
                timestamp(verified, self.now)?;
                challenge["verified_at"] = verified.clone();
                challenge["approved_at"] = verified.clone();
                Ok(if self.committed_only() {
                    self.indeterminate()
                } else {
                    empty()
                })
            }
        }
    }

    fn send(
        &self,
        step: usize,
        wanted: &mut Value,
        after: &Value,
        raw: &str,
    ) -> Result<Expected, Err> {
        let path = self.action.path();
        if self.kind == "invalid-input" {
            return Ok(problem(400, path, "mfa_token is required"));
        }
        if step == 10 {
            return Ok(problem(
                429,
                path,
                "too many push challenges from this client, wait before retrying",
            ));
        }
        if step >= 3 || self.kind == "user-limit" {
            return Ok(problem(
                429,
                path,
                "too many push challenges, wait before retrying",
            ));
        }
        receipt(wanted, "mfa-push-send");
        let nonce = if self.committed_only() {
            after["push"][0]["nonce"]
                .as_str()
                .and_then(|s| s.strip_prefix("\\x"))
                .ok_or("committed push challenge missing")?
                .to_owned()
        } else {
            let body: Value = serde_json::from_str(raw)?;
            valid_hex(&body["nonce"], 64)?.to_owned()
        };
        if wanted["push"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["nonce"] == format!("\\x{nonce}"))
        {
            return Err("a push challenge nonce was reused".into());
        }
        factors::push_challenge(wanted, after, self.user, &self.token, &nonce, self.now)?;
        if self.committed_only() {
            return Ok(self.indeterminate());
        }
        Ok(wire(
            200,
            json!({"challenge_id":self.user.to_string(),"mfa_method":"push","nonce":nonce,"ttl_seconds":120,"timeout":120}),
        ))
    }

    pub(super) async fn outcome(
        &self,
        step: usize,
        raw: &str,
        wanted: &mut Value,
        after: &Value,
    ) -> Result<Expected, Err> {
        let path = self.action.path();
        let (actor, user) = (self.a.user, self.user);
        let invalid = self.kind == "invalid-input";
        let refused = self.kind == "cross-tenant" || step > 0;
        match self.action {
            Password => {
                if invalid {
                    audit(wanted, user, "mfa_reauth_refused", Some("missing password"));
                    return Ok(problem(400, path, "password is required"));
                }
                receipt(wanted, "mfa-password-grant");
                if self.kind == "cross-tenant" {
                    let u = check::row_mut(&mut wanted["users"], "id", &json!(user))?;
                    u["possession_password_failed_attempts"] = json!(1);
                    audit(wanted, user, "mfa_reauth_refused", Some("invalid password"));
                    return Ok(problem(403, path, "invalid password"));
                }
                if !self.committed_only() {
                    audit(wanted, actor, "mfa_reauth_authorized", None);
                }
                self.grant(wanted, after, raw, None)
            }
            Totp => {
                if invalid {
                    let mut err = problem(400, path, "unknown operation");
                    err.2["code"] = json!("invalid_operation");
                    return Ok(err);
                }
                receipt(wanted, "mfa-totp-grant");
                if self.kind == "lockout" && step == 1 {
                    return Ok(problem(
                        429,
                        path,
                        "account locked due to too many TOTP failures",
                    ));
                }
                if refused || self.kind == "lockout" {
                    self.reject_totp(wanted, after)?;
                    return Ok(problem(403, path, "invalid TOTP code"));
                }
                self.accept_totp(wanted, after, b"12345678901234567890")?;
                self.grant(wanted, after, raw, None)
            }
            Generate | Register => {
                if self.action == Register && invalid {
                    return Ok(problem(400, path, "provider and push_token are required"));
                }
                receipt(wanted, self.command().1);
                if refused || invalid {
                    let note = if self.action == Register {
                        "native device register without a valid possession proof"
                    } else if invalid {
                        "factor mutation without a fresh possession proof"
                    } else {
                        "possession proof missing"
                    };
                    audit(wanted, user, "mfa_reauth_refused", Some(note));
                    return Ok(factors::reauth(path));
                }
                wanted["grants"]
                    .as_array_mut()
                    .unwrap()
                    .retain(|v| v["user_id"] != actor);
                if self.action == Generate {
                    self.regenerate(wanted, after, raw)
                } else {
                    self.register(wanted, after).await
                }
            }
            Backup => {
                if invalid {
                    return Ok(problem(400, path, "mfa_token is required"));
                }
                if refused {
                    return Ok(problem(401, path, "invalid or used backup code"));
                }
                receipt(wanted, "mfa-backup-consume");
                let u = check::row_mut(&mut wanted["users"], "id", &json!(actor))?;
                u["totp_backup_codes_enc"] = json!([]);
                self.issue(wanted, after, raw).await
            }
            Verify => {
                if invalid {
                    let mut err = problem(401, path, "invalid MFA token");
                    err.2["type"] = json!("https://setjoin.com/errors/unauthorized");
                    Ok(err)
                } else {
                    Ok(problem(410,path,"in-band push answer is not accepted; approve the sign-in on your enrolled device"))
                }
            }
            Status => {
                if invalid {
                    return Ok(problem(400, path, "nonce is required"));
                }
                if !matches!(self.kind, "unapproved" | "cross-tenant") {
                    receipt(wanted, "mfa-push-harvest");
                }
                if refused || matches!(self.kind, "unapproved" | "expired" | "foreign-session") {
                    return Ok(wire(200, json!({"approved":false})));
                }
                wanted["push"][0]["session_id"] = Value::Null;
                self.issue(wanted, after, raw).await
            }
            Approve => self.approve(step, wanted, after),
            SendPush => self.send(step, wanted, after, raw),
            Login => self.login(wanted, after, raw),
            _ => unreachable!(),
        }
    }
}

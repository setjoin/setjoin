//! User-verifying management ceremonies and the grants that replace them.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};

fn vector() -> Result<Value, Err> {
    let input: Value = serde_json::from_str(include_str!(
        "../../../../tests/conformance/identity-webauthn/vectors.json"
    ))?;
    Ok(input["cases"][0].clone())
}

pub(super) fn valid_assertion() -> Result<String, Err> {
    let mut body = vector()?["assertions"]["success"]["request"].clone();
    body["operation"] = json!("recovery.regenerate");
    Ok(body.to_string())
}

pub(super) fn fault_table(kind: &str) -> Option<&'static str> {
    match kind {
        "fault-grant" => Some("mfa_reauth_step_ups"),
        "fault-ceremony" => Some("webauthn_ceremonies"),
        _ => None,
    }
}

fn coded(path: &str, detail: &str, code: &str) -> Expected {
    let mut expected = problem(400, path, detail);
    expected.2["code"] = json!(code);
    expected
}

impl Trial<'_> {
    pub(super) async fn prepare_management(&mut self) -> Result<(), Err> {
        let (c, a, b, kind, now) = (self.c, self.a, self.b, self.kind, self.now);
        let finish = self.action == ManagementFinish;
        let vector = vector()?;
        let id = URL_SAFE_NO_PAD.decode(vector["id"].as_str().unwrap())?;
        let handle = URL_SAFE_NO_PAD.decode(vector["handle"].as_str().unwrap())?;
        let hex = vector["key"].as_str().unwrap();
        let key: Vec<u8> = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
            .collect();
        c.execute(
            "UPDATE users SET webauthn_user_handle=$2 WHERE id=$1",
            &[&a.user, &handle],
        )
        .await?;
        for (uid, id) in [(a.user, id.clone()), (b.user, b"foreign-uv-key".to_vec())] {
            c.execute("INSERT INTO passkey_credentials(id,user_id,public_key,attestation_type,sign_count,uv_capable) VALUES($1,$2,$3,'none',7,true)",&[&id,&uid,&key]).await?;
        }
        if finish {
            use sha2::{Digest, Sha256};
            let hash = format!(
                "{:x}",
                Sha256::digest(vector["challenge"].as_str().unwrap().as_bytes())
            );
            c.execute("INSERT INTO webauthn_ceremonies(challenge_hash,user_id,kind,operation,session_jti,token_scope,expires_at) VALUES($1,$2,'management_assertion','recovery.regenerate','idmfa3-actor','session',now()+interval '5 minutes')",&[&hash,&a.user]).await?;
        }
        if kind == "pending" {
            c.execute("UPDATE webauthn_ceremonies SET operation='bootstrap.totp.enroll',token_scope='mfa_pending' WHERE user_id=$1",&[&a.user]).await?;
        }
        match kind {
            "locked" => {
                c.execute("UPDATE users SET possession_webauthn_failed_attempts=5,possession_webauthn_locked_until=now()+interval '15 minutes' WHERE id=$1",&[&a.user]).await?;
            }
            "near-lock" => {
                c.execute(
                    "UPDATE users SET possession_webauthn_failed_attempts=4 WHERE id=$1",
                    &[&a.user],
                )
                .await?;
            }
            "non-uv" => {
                c.execute(
                    "UPDATE passkey_credentials SET uv_capable=false WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            "expired-ceremony" => {
                c.execute("UPDATE webauthn_ceremonies SET expires_at=now()-interval '1 second' WHERE user_id=$1",&[&a.user]).await?;
            }
            "wrong-jti" => {
                c.execute(
                    "UPDATE webauthn_ceremonies SET session_jti='another-session' WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            "wrong-scope" => {
                c.execute(
                    "UPDATE webauthn_ceremonies SET token_scope='mfa_pending' WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            "target-revoked" => {
                c.execute("UPDATE webauthn_ceremonies SET operation='webauthn.revoke',target_ref=$2 WHERE user_id=$1",&[&a.user,&vector["id"].as_str().unwrap()]).await?;
                c.execute(
                    "UPDATE passkey_credentials SET revoked_at=now() WHERE user_id=$1",
                    &[&a.user],
                )
                .await?;
            }
            _ => {}
        }
        if let Some(table) = fault_table(kind) {
            c.batch_execute(&format!("CREATE FUNCTION idmfa3_possession_fault() RETURNS trigger LANGUAGE plpgsql AS $$BEGIN IF NEW.user_id={} THEN RAISE EXCEPTION 'idmfa3 possession fault';END IF;RETURN NEW;END$$;CREATE TRIGGER idmfa3_possession_fault BEFORE INSERT ON {table} FOR EACH ROW EXECUTE FUNCTION idmfa3_possession_fault()",a.user)).await?;
        }
        let mut claims = json!({"uid":if kind=="cross-tenant"{b.user}else{a.user},"typ":if kind=="pending"{"mfa_pending"}else{"access"},"jti":"idmfa3-actor","iss":"mailserver","aud":["mailserver-gateway"],"iat":now,"exp":now+3600});
        let sign = |v: &Value| crate::common::sign_es256_fixture(&v.to_string());
        let token = sign(&claims);
        let bearer = format!("Bearer {token}");
        claims["typ"] = json!("mfa_pending");
        claims["uid"] = json!(b.user);
        let pending_token = if kind == "access-wins" {
            sign(&claims)
        } else {
            token.clone()
        };

        let mut value = if finish {
            vector["assertions"]["success"]["request"].clone()
        } else {
            json!({})
        };
        value["operation"] = json!("recovery.regenerate");
        value["user_id"] = json!(if kind == "cross-tenant" {
            a.user
        } else {
            b.user
        });
        if !finish && kind == "cross-tenant" {
            value["operation"] = json!("webauthn.revoke");
            value["target_ref"] = vector["id"].clone();
        }
        if matches!(kind, "pending" | "access-wins") {
            value["mfa_token"] = json!(pending_token);
        }
        if kind == "pending" {
            value["operation"] = json!("bootstrap.totp.enroll");
        }
        if kind == "operation" {
            value["operation"] = json!("totp.enroll");
        }
        if kind == "target-revoked" {
            value["operation"] = json!("webauthn.revoke");
            value["target_ref"] = vector["id"].clone();
        }
        if finish && matches!(kind, "wrong-origin" | "near-lock") {
            let mut client: Value = serde_json::from_slice(
                &URL_SAFE_NO_PAD.decode(value["response"]["clientDataJSON"].as_str().unwrap())?,
            )?;
            client["origin"] = json!("https://foreign.invalid");
            value["response"]["clientDataJSON"] = json!(URL_SAFE_NO_PAD.encode(client.to_string()));
        }
        if kind == "malformed-assertion" {
            value["response"]["authenticatorData"] = json!("!");
        }

        self.payload = if kind == "invalid-input" {
            if finish { "{" } else { "{}" }.to_owned()
        } else {
            value.to_string()
        };
        let cookie = if matches!(kind, "cookie" | "csrf") {
            format!("access_token={token}")
        } else {
            String::new()
        };
        let authorization = if kind == "pending" || kind == "csrf" {
            ""
        } else if kind == "cookie" {
            "Bearer invalid"
        } else {
            &bearer
        };
        let request_headers = [
            ("authorization", authorization),
            ("cookie", cookie.as_str()),
            (
                "origin",
                if kind == "csrf" {
                    "https://foreign.invalid"
                } else {
                    ""
                },
            ),
            (
                "content-type",
                if kind == "media" {
                    "text/plain"
                } else {
                    "application/json"
                },
            ),
        ];

        self.headers = request_headers
            .iter()
            .map(|(k, v)| (*k, v.to_string()))
            .collect();
        if kind == "csrf" {
            self.headers
                .push(("x-request-id", "auth-contract".to_owned()));
        }
        self.token = token;
        Ok(())
    }

    fn begin_management(
        &self,
        wanted: &mut Value,
        after: &Value,
        raw: &str,
    ) -> Result<Expected, Err> {
        let row = &after["ceremonies"][0];
        factors::lifetime(row, "created_at", 300, self.now)?;
        let (hash, expected) = if self.committed_only() {
            let hash = row["challenge_hash"]
                .as_str()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or("missing management challenge hash")?;
            (hash.to_owned(), self.indeterminate())
        } else {
            let body: Value = serde_json::from_str(raw)?;
            let challenge = body["publicKey"]["challenge"]
                .as_str()
                .ok_or("missing management challenge")?;
            if URL_SAFE_NO_PAD.decode(challenge)?.len() != 32 {
                return Err("wrong challenge length".into());
            }
            let options = json!({"challenge":challenge,"userVerification":"required","timeout":300000,"rpId":"localhost",
                "allowCredentials":[{"type":"public-key","id":vector()?["id"]}]});
            (
                digest(challenge),
                action::json_reply(200, json!({"publicKey":options})),
            )
        };
        if wanted["ceremonies"][0]["challenge_hash"] == hash {
            return Err("management challenge was reused".into());
        }
        let pending = self.kind == "pending";
        wanted["ceremonies"] = json!([{"user_id":self.a.user,"challenge_hash":hash,"kind":"management_assertion",
            "operation":if pending{"bootstrap.totp.enroll"}else{"recovery.regenerate"},"session_jti":"idmfa3-actor",
            "token_scope":if pending{"mfa_pending"}else{"session"},"refresh_family_id":null,"target_ref":null,
            "created_at":row["created_at"],"expires_at":row["expires_at"]}]);
        Ok(expected)
    }

    pub(super) fn management(
        &self,
        step: usize,
        raw: &str,
        wanted: &mut Value,
        after: &Value,
    ) -> Result<Expected, Err> {
        let (kind, path) = (self.kind, self.action.path());
        let begin = self.action == ManagementBegin;
        match kind {
            "csrf" => {
                let (headers, body) = common::http::csrf(step == 1);
                return Ok((403, headers, body));
            }
            "media" => {
                let mut err = problem(
                    415,
                    path,
                    "this endpoint requires Content-Type: application/json",
                );
                err.2["type"] = json!("https://setjoin.com/errors/unsupported-media-type");
                err.2["title"] = json!("Unsupported media type");
                err.2["code"] = json!("unsupported_media_type");
                return Ok(err);
            }
            "invalid-input" if begin => {
                return Ok(coded(path, "unknown operation", "invalid_operation"))
            }
            "invalid-input" => return Ok(problem(400, path, "invalid JSON")),
            "operation" => {
                return Ok(coded(
                    path,
                    "operation does not match the ceremony",
                    "operation_mismatch",
                ))
            }
            "cross-tenant" | "expired-ceremony" | "wrong-scope" | "wrong-jti" | "repeat"
                if !begin && (kind != "repeat" || step == 1) =>
            {
                let mut err = factors::reauth(path);
                err.2["detail"]=json!("no live management-assertion ceremony for this session — begin one at POST /auth/mfa/possession/webauthn/begin");
                return Ok(err);
            }
            "fault-ceremony" => return Ok(problem(500, path, "internal error")),
            _ => {}
        }
        receipt(wanted, self.command().1);
        match kind {
            "locked" | "near-lock" if kind == "locked" || step == 1 => Ok(problem(
                429,
                path,
                "account locked due to too many failed proof attempts",
            )),
            "target-revoked" | "cross-tenant" => {
                Ok(coded(path, "invalid target_ref", "invalid_target"))
            }
            "fault-grant" => Ok(problem(500, path, "internal error")),
            "malformed-assertion" => Ok(coded(path, "malformed assertion body", "invalid_request")),
            "near-lock" | "non-uv" => {
                let user = check::row_mut(&mut wanted["users"], "id", &json!(self.a.user))?;
                user["possession_webauthn_failed_attempts"] =
                    json!(if kind == "near-lock" { 5 } else { 1 });
                if kind == "near-lock" {
                    let mut users = after["users"].clone();
                    let row = check::row_mut(&mut users, "id", &json!(self.a.user))?;
                    let until = &row["possession_webauthn_locked_until"];
                    action::fifteen_minutes(until, self.now)?;
                    user["possession_webauthn_locked_until"] = until.clone();
                }
                Ok(problem(403, path, "assertion verification failed"))
            }
            _ if begin => self.begin_management(wanted, after, raw),
            _ => {
                let id = URL_SAFE_NO_PAD.decode(vector()?["id"].as_str().unwrap())?;
                let proving_id = format!(
                    "\\x{}",
                    id.iter().map(|b| format!("{b:02x}")).collect::<String>()
                );
                wanted["ceremonies"] = json!([]);
                self.grant(wanted, after, raw, Some(&proving_id))
            }
        }
    }
}

//! Expected browser behavior and persisted state. The attestation input,
//! challenge and signed cookies identify the rows that may change.
use super::*;
use base64::{
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
    Engine,
};
use common::factors::{audit, lifetime, problem, reauth, receipt};
use common::http::{digest, fresh_id, timestamp};
use setjoin_identity::webauthn::CookieCipher;

pub(super) struct Ceremony<'a> {
    pub route: &'a str,
    pub kind: &'a str,
    pub path: &'a str,
    pub step: usize,
    pub owner: i64,
    pub c: &'a tokio_postgres::Client,
    pub sign_in: factors::SignIn<'a>,
    pub codec: &'a CookieCipher,
    pub vector: &'a Value,
}

type Expected = (u16, Value, Value);
const PROOF_DEAD: &str = "possession proof refused: proving factor no longer live";

fn bytes(raw: &[u8]) -> String {
    use std::fmt::Write;
    let mut text = String::from("\\x");
    for b in raw {
        write!(text, "{b:02x}").unwrap();
    }
    text
}
fn plain(status: u16, body: &str) -> Expected {
    (
        status,
        json!({"content-type":"text/plain; charset=utf-8","x-content-type-options":"nosniff"}),
        json!(body),
    )
}
fn json_reply(body: Value) -> Expected {
    (200, json!({"content-type":"application/json"}), body)
}

impl Ceremony<'_> {
    pub async fn expect(
        &self,
        mut wanted: Value,
        after: &Value,
        reply: (u16, Value, String),
        previous: &mut Option<String>,
    ) -> Result<(), Err> {
        let expected = match (self.route, self.kind) {
            ("subtree", "invalid-input") => {
                let (status, mut headers, text) = plain(405, "Method Not Allowed\n");
                headers["allow"] = json!("POST");
                (status, headers, text)
            }
            ("subtree", "head") => {
                let (status, mut headers, text) = plain(404, "");
                headers["content-length"] = json!("404 page not found\n".len().to_string());
                (status, headers, text)
            }
            ("subtree", "success" | "cross-tenant") => plain(404, "404 page not found\n"),
            ("list", "invalid-input") | ("register-begin", "unauthenticated") => {
                factors::unauthorized()
            }
            ("list", "success" | "cross-tenant") => {
                let foreign = self.kind == "cross-tenant";
                let (id, name) = if foreign {
                    ("foreign-credential", "Foreign")
                } else {
                    ("actor-credential", "My key")
                };
                json_reply(
                    json!({"credentials":[{"id":URL_SAFE_NO_PAD.encode(id),"device_name":name,
                    "created_at":"2026-10-01T02:03:04Z","uv_capable":!foreign}]}),
                )
            }
            ("name", "invalid-input") => problem(400, self.path, "invalid JSON"),
            ("name", "fault-write") => problem(400, self.path, "failed: database error"),
            ("name", "cross-tenant" | "success" | "repeat" | "escaped-id" | "noncanonical-id") => {
                receipt(&mut wanted, "webauthn-name");
                if self.kind != "cross-tenant" {
                    let row = check::row_mut(
                        &mut wanted["passkeys"],
                        "id",
                        &json!(bytes(b"actor-credential")),
                    )?;
                    row["device_name"] = json!("Renamed <key>");
                }
                (200, json!({}), json!(""))
            }
            ("revoke", _) => self.revoke(&mut wanted, after)?,
            ("login-begin", "success" | "repeat" | "cross-tenant" | "invalid-input") => {
                self.options(&mut wanted, after, &reply, previous, false)?
            }
            ("register-begin", _) => self.register_begin(&mut wanted, after, &reply, previous)?,
            ("register-finish", "oversized" | "oversized-unauthenticated") => {
                plain(413, "request body too large\n")
            }
            ("register-finish", _) => self.registration(&mut wanted, after)?,
            ("login-finish", _) => self.login(&mut wanted, after, &reply.2).await?,
            _ => return Err("unknown WebAuthn contract".into()),
        };
        factors::verify(self.path, reply, expected)?;
        check::same(
            "credential, account, mailbox and audit rows",
            &wanted,
            after,
        )?;
        if after["audit"] != json!([]) {
            let invalid: bool = self
                .c
                .query_one(
                    "SELECT EXISTS(SELECT 1 FROM verify_audit_chain(NULL,NULL) WHERE NOT valid)",
                    &[],
                )
                .await?
                .get(0);
            if invalid {
                return Err("audit chain failed verification".into());
            }
        }
        Ok(())
    }

    fn refuse(&self, wanted: &mut Value, notes: &str) -> Expected {
        audit(wanted, self.owner, "mfa_reauth_refused", Some(notes));
        reauth(self.path)
    }

    fn revoke(&self, wanted: &mut Value, after: &Value) -> Result<Expected, Err> {
        if self.kind == "invalid-input" {
            return Ok(problem(400, self.path, "invalid credential id"));
        }
        receipt(wanted, "webauthn-revoke");
        Ok(match (self.kind, self.step) {
            ("cross-tenant" | "wrong-target" | "generation", 0) | ("repeat", 1) => {
                if matches!(self.kind, "generation" | "wrong-target") {
                    wanted["grants"] = json!([]);
                }
                self.refuse(wanted, "webauthn revoke without a valid possession proof")
            }
            ("proving-revoked", 0) => self.refuse(wanted, PROOF_DEAD),
            ("missing-target", 0) => {
                problem(400, self.path, "credential not found or already revoked")
            }
            ("fault-grant" | "fault-generation" | "fault-audit", 0) => {
                problem(500, self.path, "internal error")
            }
            ("fault-write", 0) => problem(500, self.path, "database error"),
            (
                "success" | "repeat" | "cleanup" | "body-proof" | "noncanonical-id" | "escaped-id",
                0,
            ) => {
                let id = json!(bytes(b"actor-credential"));
                let mut keys = after["passkeys"].clone();
                let revoked = &check::row_mut(&mut keys, "id", &id)?["revoked_at"];
                timestamp(revoked, self.sign_in.started)?;
                check::row_mut(&mut wanted["passkeys"], "id", &id)?["revoked_at"] = revoked.clone();
                check::row_mut(&mut wanted["users"], "id", &json!(self.owner))?
                    ["factor_generation"] = json!(1);
                wanted["grants"] = json!([]);
                audit(wanted, self.owner, "passkey_revoked", None);
                (204, json!({}), json!(""))
            }
            _ => return Err("unhandled revocation outcome".into()),
        })
    }

    fn register_begin(
        &self,
        wanted: &mut Value,
        after: &Value,
        reply: &(u16, Value, String),
        previous: &mut Option<String>,
    ) -> Result<Expected, Err> {
        receipt(wanted, "webauthn-register-begin");
        Ok(match (self.kind, self.step) {
            ("invalid-input" | "generation" | "cross-tenant", 0) => {
                if self.kind == "generation" {
                    wanted["grants"] = json!([]);
                }
                self.refuse(
                    wanted,
                    "webauthn register begin without a valid possession proof",
                )
            }
            ("fault-bind", 0) => problem(500, self.path, "internal error"),
            ("fault-handle", 0) => problem(500, self.path, "database error"),
            ("bound-dead", 0) => {
                let (status, headers, mut body) = problem(
                    409,
                    self.path,
                    "this proof already authorized a different ceremony; present a fresh proof",
                );
                body["code"] = json!("proof_already_bound");
                (status, headers, body)
            }
            ("repeat", 1) => json_reply(json!({"status":"bound"})),
            ("success" | "repeat" | "body-proof", 0) => {
                self.options(wanted, after, reply, previous, true)?
            }
            _ => return Err("unhandled registration begin".into()),
        })
    }

    fn cookie(&self, headers: &Value, index: usize, name: &str) -> Result<(String, Vec<u8>), Err> {
        let raw = headers["set-cookie"][index]
            .as_str()
            .ok_or("cookie missing")?;
        let token = raw
            .strip_prefix(&format!("{name}="))
            .and_then(|s| s.strip_suffix("; Max-Age=300; HttpOnly; SameSite=Strict"))
            .ok_or("invalid WebAuthn cookie attributes or order")?;
        let clear = self.codec.open(token).ok_or("invalid cookie signature")?;
        Ok((raw.to_owned(), clear))
    }

    fn options(
        &self,
        wanted: &mut Value,
        after: &Value,
        reply: &(u16, Value, String),
        previous: &mut Option<String>,
        register: bool,
    ) -> Result<Expected, Err> {
        let (cookie, raw) = self.cookie(
            &reply.1,
            0,
            if register {
                "wa_reg_sess"
            } else {
                "wa_login_sess"
            },
        )?;
        let session: Value = serde_json::from_slice(&raw)?;
        let challenge = session["challenge"].as_str().ok_or("no challenge")?;
        if URL_SAFE_NO_PAD.decode(challenge)?.len() != 32 || previous.as_deref() == Some(challenge)
        {
            return Err("invalid or reused challenge".into());
        }
        *previous = Some(challenge.to_owned());
        let expiry = session["expires"]
            .as_str()
            .ok_or("missing ceremony expiry")?
            .parse::<jiff::Timestamp>()?;
        if !(self.sign_in.started..=jiff::Timestamp::now().as_second())
            .contains(&(expiry.as_second() - 300))
        {
            return Err("incorrect challenge lifetime".into());
        }
        let handle = STANDARD.decode(session["user_id"].as_str().ok_or("missing user handle")?)?;
        if handle.len() != 32 {
            return Err("invalid WebAuthn handle".into());
        }
        let decoy = self.kind == "invalid-input";
        let uid = self.sign_in.user;
        if !decoy {
            let user = check::row_mut(&mut wanted["users"], "id", &json!(uid))?;
            if user["webauthn_user_handle"].is_null() {
                user["webauthn_user_handle"] = json!(bytes(&handle));
            } else if user["webauthn_user_handle"] != bytes(&handle) {
                return Err("changed existing user handle".into());
            }
        }
        let mut fields = json!({"content-type":"application/json","set-cookie":[cookie]});
        let mut signed = json!({"rpId":"localhost","user_id":STANDARD.encode(&handle),"challenge":challenge,"expires":session["expires"]});
        let options = if register {
            let params: Vec<Value> = [-7, -35, -36, -257, -258, -259, -37, -38, -39, -8]
                .into_iter()
                .map(|alg| json!({"type":"public-key","alg":alg}))
                .collect();
            signed["credParams"] = json!(params);
            let hash = digest(challenge);
            let row = &after["ceremonies"][0];
            lifetime(row, "created_at", 300, self.sign_in.started)?;
            wanted["grants"][0]["target_ref"] = json!(hash);
            wanted["ceremonies"] = json!([{"user_id":uid,"kind":"registration","operation":"webauthn.register",
                "session_jti":"idmfa2-actor","challenge_hash":hash,"target_ref":hash,"token_scope":"session",
                "refresh_family_id":null,"expires_at":row["expires_at"],"created_at":row["created_at"]}]);
            json!({"challenge":challenge,"rp":{"id":"localhost","name":"SetJoin"},
                "user":{"id":URL_SAFE_NO_PAD.encode(&handle),"name":self.sign_in.email,"displayName":"idmfa2-actor"},
                "timeout":300000,"authenticatorSelection":{},"pubKeyCredParams":params})
        } else {
            let (cookie, plain) = self.cookie(&reply.1, 1, "wa_login_uid")?;
            if std::str::from_utf8(&plain)?.parse::<i64>()? != if decoy { 0 } else { uid } {
                return Err("wrong login UID in cookie".into());
            }
            fields["set-cookie"]
                .as_array_mut()
                .unwrap()
                .push(json!(cookie));
            let id = if decoy {
                let id = STANDARD.decode(
                    session["allowed_credentials"][0]
                        .as_str()
                        .ok_or("missing decoy id")?,
                )?;
                if id.len() != 32 || id == handle {
                    return Err("invalid decoy credential".into());
                }
                id
            } else {
                b"actor-credential".to_vec()
            };
            signed["allowed_credentials"] = json!([STANDARD.encode(&id)]);
            json!({"rpId":"localhost","challenge":challenge,"timeout":300000,
                "allowCredentials":[{"id":URL_SAFE_NO_PAD.encode(id),"type":"public-key"}]})
        };
        check::same("signed browser session", &signed, &session)?;
        Ok((200, fields, json!({"publicKey":options})))
    }

    fn credential(&self) -> Result<Value, Err> {
        let id =
            URL_SAFE_NO_PAD.decode(self.vector["id"].as_str().ok_or("vector credential id")?)?;
        Ok(json!(bytes(&id)))
    }

    fn registration(&self, wanted: &mut Value, after: &Value) -> Result<Expected, Err> {
        let invalid = match self.kind {
            "cross-tenant" => Some("ID mismatch for User and Session"),
            "invalid-input" => Some("Parse error for Registration"),
            "safetynet" | "compound" => Some("Invalid attestation format"),
            "malformed-key" => Some("Invalid attestation data"),
            "cbor-duplicate"
            | "cbor-tag"
            | "cbor-indefinite"
            | "cbor-indefinite-bytes"
            | "cbor-duplicate-key" => Some("Error parsing attestation response"),
            _ => None,
        };
        if let Some(detail) = invalid {
            return Ok(problem(
                400,
                self.path,
                &format!("registration failed: {detail}"),
            ));
        }
        receipt(wanted, "webauthn-register-finish");
        let reply = match (self.kind, self.step) {
            ("expired-ceremony", 0) | ("repeat", 1) => reauth(self.path),
            ("missing-proof" | "generation", 0) => {
                wanted["ceremonies"] = json!([]);
                if self.kind == "generation" {
                    wanted["grants"] = json!([]);
                }
                self.refuse(
                    wanted,
                    "webauthn register finish without a valid possession proof",
                )
            }
            ("proving-revoked", 0) => self.refuse(wanted, PROOF_DEAD),
            (
                "collision" | "fault-audit" | "fault-generation" | "fault-credential"
                | "fault-grant",
                0,
            ) => problem(500, self.path, "internal error"),
            (
                "success" | "replace" | "repeat" | "no-uv" | "body-proof" | "quoted-cookie"
                | "extensions" | "backup-eligible" | "es384" | "es512" | "rs256" | "eddsa"
                | "ps256" | "ps384" | "ps512" | "packed-es256" | "packed-es384" | "packed-es512"
                | "packed-rs256" | "packed-eddsa" | "packed-ps256" | "packed-ps384"
                | "packed-ps512",
                0,
            ) => {
                let id = self.credential()?;
                let key = format!("\\x{}", self.vector["key"].as_str().ok_or("vector key")?);
                let mut rows = after["passkeys"].clone();
                let row = check::row_mut(&mut rows, "id", &id)?;
                let uv = self.kind != "no-uv";
                let backup = self.kind == "backup-eligible";
                let attestation = if self.kind.starts_with("packed-") {
                    "basic_surrogate"
                } else {
                    "none"
                };
                // Derive the initial counter from the authenticator data in
                // the independent registration input, before any HTTP call.
                use serde_cbor_2::Value as Cbor;
                let registration = &self.vector["registration"]["response"];
                let bytes = URL_SAFE_NO_PAD.decode(
                    registration["attestationObject"]
                        .as_str()
                        .ok_or("attestation vector")?,
                )?;
                let Cbor::Map(map) = serde_cbor_2::from_slice(&bytes)? else {
                    return Err("expected CBOR map".into());
                };
                let Cbor::Bytes(data) = &map[&Cbor::Text("authData".into())] else {
                    return Err("no auth data".into());
                };
                let count = u32::from_be_bytes(data[33..37].try_into()?);
                if self.kind == "replace" {
                    timestamp(&row["last_used_at"], self.sign_in.started)?;
                    let old = check::row_mut(&mut wanted["passkeys"], "id", &id)?;
                    old["public_key"] = json!(key);
                    old["last_used_at"] = row["last_used_at"].clone();
                    old["sign_count"] = json!(count);
                    old["uv_capable"] = json!(uv);
                    old["backup_eligible"] = json!(backup);
                } else {
                    timestamp(&row["created_at"], self.sign_in.started)?;
                    let rows = wanted["passkeys"].as_array_mut().unwrap();
                    rows.push(json!({"id":id,"user_id":self.owner,"public_key":key,"attestation_type":attestation,"sign_count":count,
                        "device_name":"","created_at":row["created_at"],"last_used_at":null,"revoked_at":null,
                        "uv_capable":uv,"backup_eligible":backup}));
                    rows.sort_by(|a, b| {
                        a["user_id"]
                            .as_i64()
                            .cmp(&b["user_id"].as_i64())
                            .then(a["id"].as_str().cmp(&b["id"].as_str()))
                    });
                }
                wanted["grants"] = json!([]);
                wanted["ceremonies"] = json!([]);
                check::row_mut(&mut wanted["users"], "id", &json!(self.owner))?
                    ["factor_generation"] = json!(1);
                audit(
                    wanted,
                    self.owner,
                    "passkey_registered",
                    Some(if uv {
                        "uv_capable=true"
                    } else {
                        "uv_capable=false"
                    }),
                );
                (201, json!({}), json!(""))
            }
            _ => return Err("unhandled WebAuthn registration".into()),
        };
        Ok(reply)
    }

    fn failed_login(
        &self,
        wanted: &mut Value,
        after: &Value,
        detail: &str,
    ) -> Result<Expected, Err> {
        let rows = wanted["auth"].as_array_mut().unwrap();
        let row = &after["auth"][rows.len()];
        let id = fresh_id(row, rows.last())?;
        timestamp(&row["occurred_at"], self.sign_in.started)?;
        rows.push(
            json!({"id":id,"user_id":null,"provider":"webauthn","event":"login_failed",
            "email":null,"details":null,"ip_address":"127.0.0.1","occurred_at":row["occurred_at"]}),
        );
        Ok(problem(401, self.path, &format!("login failed: {detail}")))
    }

    async fn login(&self, wanted: &mut Value, after: &Value, raw: &str) -> Result<Expected, Err> {
        let detail = match self.kind {
            "wrong-challenge" => Some("Error validating challenge"),
            "wrong-origin" => Some("Error validating origin"),
            "cross-tenant" => Some("ID mismatch for User and Session"),
            "invalid-input" => return Ok(problem(400, self.path, "invalid JSON")),
            "fault-write" => Some("database error"),
            _ => None,
        };
        if let Some(detail) = detail {
            return self.failed_login(wanted, after, detail);
        }
        receipt(wanted, "webauthn-counter");
        if matches!(self.kind, "counter-regression" | "zero-count") {
            return self.failed_login(wanted, after, "invalid credential counter");
        }
        if self.step == 1 {
            return self.failed_login(wanted, after, "challenge already used");
        }
        let id = self.credential()?;
        let mut passkeys = after["passkeys"].clone();
        let row = check::row_mut(&mut passkeys, "id", &id)?;
        timestamp(&row["last_used_at"], self.sign_in.started)?;
        let expected = check::row_mut(&mut wanted["passkeys"], "id", &id)?;
        expected["last_used_at"] = row["last_used_at"].clone();
        expected["sign_count"] = json!(8);
        let challenge = self.vector["challenge"]
            .as_str()
            .ok_or("no fixture challenge")?;
        let created = &after["assertions"][0]["created_at"];
        timestamp(created, self.sign_in.started)?;
        wanted["assertions"] = json!([{"user_id":self.owner,"challenge_hash":format!("\\x{}",digest(challenge)),"created_at":created}]);

        match self.kind {
            "pending-push-only-limit" => Ok(problem(
                500,
                self.path,
                "MFA required but no method available",
            )),
            "pending-push" | "pending-push-only" | "pending-totp" | "pending-push-limit" => {
                let doc: Value = serde_json::from_str(raw)?;
                let token = doc["mfa_token"].as_str().ok_or("no pending challenge")?;
                self.sign_in.passkey_challenge(token)?;
                if matches!(self.kind, "pending-push" | "pending-push-only") {
                    let nonce = doc["nonce"].as_str().ok_or("missing nonce")?;
                    factors::push_challenge(
                        wanted,
                        after,
                        self.owner,
                        token,
                        nonce,
                        self.sign_in.started,
                    )?;
                    receipt(wanted, "mfa-push-send");
                    Ok(json_reply(
                        json!({"mfa_required":true,"mfa_method":"push","mfa_token":token,
                        "nonce":nonce,"ttl_seconds":120,"fallback":["totp","backup_codes"]}),
                    ))
                } else {
                    Ok(json_reply(
                        json!({"mfa_required":true,"mfa_method":"totp","mfa_token":token,"fallback":["backup_codes"]}),
                    ))
                }
            }
            "success" | "repeat" | "decimal-handle" | "quoted-cookie" | "backup-eligible"
            | "es384" | "es512" | "rs256" | "eddsa" | "ps256" | "ps384" | "ps512" => {
                receipt(wanted, "mfa-mint");
                receipt(wanted, "webauthn-mint");
                let issued = self
                    .sign_in
                    .issue(wanted, after, raw, &["hwk"], "webauthn", false)?;
                factors::receipt_pair(
                    self.c,
                    self.owner,
                    &wanted["oauth"][0]["family_id"],
                    "mfa-mint",
                    "webauthn-mint",
                )
                .await?;
                Ok(issued)
            }
            _ => Err("unhandled WebAuthn login outcome".into()),
        }
    }
}

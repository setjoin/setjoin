//! Code grants and token publication. Only a consumed credential supplies a user.
use super::*;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use serde_json::json;
use setjoin_contracts::ids::{ActorId, OperationId};
use setjoin_pg::{CommandOutcome, Param, StatementFailure};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

pub struct OAuthError {
    pub kind: &'static str,
    pub description: String,
    pub operation: Option<OperationId>,
}
impl OAuthError {
    pub fn new(kind: &'static str, description: impl Into<String>) -> Self {
        Self {
            kind,
            description: description.into(),
            operation: None,
        }
    }
    pub fn status(&self) -> u16 {
        match self.kind {
            "invalid_client" => 401,
            "server_error" => 500,
            _ => 400,
        }
    }
    pub fn wire(&self) -> String {
        let mut fields = vec![("error", json!(self.kind))];
        if !self.description.is_empty() {
            fields.push(("error_description", json!(self.description)));
        }
        crate::issuance::object(&fields) + "\n"
    }
}
/// Hard absolute lifetime of a refresh-token family (#523): rotation may slide
/// each token's 30-day window but never past this cap from the original grant.
const REFRESH_FAMILY_SECS: u64 = 90 * 24 * 3600;
fn invalid_code() -> OAuthError {
    OAuthError::new("invalid_grant", "invalid code")
}
pub(super) async fn write<T, D>(
    exec: &AuthDb,
    user: i64,
    sql: &'static setjoin_pg::SqlContract,
    params: &[Param<'_>],
    decode: D,
    prefix: &str,
) -> Result<T, OAuthError>
where
    D: FnOnce(&[setjoin_pg::Row]) -> Result<T, StatementFailure>,
{
    let actor =
        ActorId::new(user).map_err(|_| OAuthError::new("server_error", "invalid OIDC subject"))?;
    let operation = OperationId(*uuid::Uuid::new_v4().as_bytes());
    match exec
        .run_user_command_contract(actor, operation, sql, params, decode)
        .await
    {
        CommandOutcome::Committed(v) => Ok(v),
        CommandOutcome::Unknown { operation } => Err(OAuthError {
            kind: "server_error",
            description: format!("{prefix}: outcome unknown"),
            operation: Some(operation),
        }),
        _ => Err(OAuthError::new(
            "server_error",
            format!("{prefix}: database unavailable"),
        )),
    }
}
pub(super) fn random_hex(n: usize) -> Result<String, OAuthError> {
    use ring::rand::SecureRandom;
    let mut bytes = vec![0; n];
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| OAuthError::new("server_error", "random identifier failed"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}
fn unix(time: SystemTime) -> i64 {
    time.duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}
pub struct TokenReply {
    pub access: String,
    pub id: String,
    pub refresh: String,
    pub validity: u64,
    pub scopes: Vec<String>,
}
impl TokenReply {
    fn id_token_claims(
        &self,
        issuer: &str,
        client_id: &str,
        actor: ActorId,
        key: &SigningKey,
        code: &str,
    ) -> Option<serde_json::Value> {
        // Both code exchange and refresh use the effective grant, including any narrowing.
        if !self.scopes.iter().any(|scope| scope == "openid") {
            return None;
        }
        let now = unix(SystemTime::now());
        let mut claims = json!({
            "iss": issuer, "sub": actor.decimal(), "aud": [client_id],
            "exp": now + 300, "iat": now, "azp": client_id, "client_id": client_id,
            "at_hash": key.token_hash(&self.access),
        });
        if !code.is_empty() {
            claims["c_hash"] = json!(key.token_hash(code));
        }
        Some(claims)
    }

    pub fn wire(&self) -> String {
        let mut f = vec![
            ("access_token", json!(self.access)),
            ("token_type", json!("Bearer")),
        ];
        if !self.refresh.is_empty() {
            f.push(("refresh_token", json!(self.refresh)));
        }
        if self.validity > 0 {
            f.push(("expires_in", json!(self.validity)));
        }
        if !self.id.is_empty() {
            f.push(("id_token", json!(self.id)));
        }
        if !self.scopes.is_empty() {
            f.push(("scope", json!(self.scopes.join(" "))));
        }
        crate::issuance::object(&f) + "\n"
    }
}
async fn consume(exec: &AuthDb, code: &str, client_id: &str) -> Result<Authorization, OAuthError> {
    let hash = Sha256::digest(code.as_bytes()).to_vec();
    // Credential lookup, like password/address lookup: no request-owned uid.
    let rows = exec
        .read_contract(&crate::sql::OIDC_GRANTS_L145, &[(&hash, Type::BYTEA)])
        .await
        .map_err(|_| invalid_code())?;
    let user = rows
        .first()
        .and_then(|r| r.try_get::<_, Option<i64>>(0).ok().flatten())
        .filter(|u| *u > 0)
        .ok_or_else(invalid_code)?;
    // The reducer consumes only a code issued to the presenting client, so
    // client A can never burn client B's code (#523).
    let _: String = rows
        .first()
        .and_then(|r| r.try_get(1).ok())
        .ok_or_else(invalid_code)?;
    write(
        exec,
        user,
        &crate::sql::OIDC_GRANTS_L159,
        &[
            (&user, Type::INT8),
            (&hash, Type::BYTEA),
            (&client_id, Type::TEXT),
        ],
        |rows| {
            rows.first().map(Authorization::decode).unwrap_or_else(|| {
                Err(StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "auth request not found".into(),
                })
            })
        },
        "auth request consumption",
    )
    .await
    .map_err(|error| OAuthError {
        operation: error.operation,
        ..invalid_code()
    })
}
pub(super) async fn secret(exec: &AuthDb, id: &str, presented: &str) -> bool {
    let Ok(rows) = exec
        .read_contract(&crate::sql::ISSUANCE_L147, &[(&id, Type::TEXT)])
        .await
    else {
        return false;
    };
    let Some(hash) = rows.first().and_then(|r| r.try_get::<_, String>(0).ok()) else {
        return false;
    };
    let presented = presented.to_owned();
    tokio::task::spawn_blocking(move || bcrypt::verify(presented, &hash).unwrap_or(false))
        .await
        .unwrap_or(false)
}
fn matches_s256(verifier: &str, challenge: &str) -> bool {
    use subtle::ConstantTimeEq;
    // RFC 7636 section 4.1 applies even when the supplied digest matches.
    if !crate::rp::valid_verifier(verifier) {
        return false;
    }
    let expected = B64.encode(Sha256::digest(verifier.as_bytes()));
    bool::from(expected.as_bytes().ct_eq(challenge.as_bytes()))
}

fn check_token_client_assertion_type(assertion_type: &str) -> Result<(), OAuthError> {
    if assertion_type == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
        return Err(OAuthError::new(
            "invalid_client",
            "auth_method private_key_jwt not supported",
        ));
    }
    Ok(())
}

pub async fn code_exchange(
    exec: &AuthDb,
    key: &SigningKey,
    issuer: &str,
    fields: &BTreeMap<String, String>,
) -> Result<TokenReply, OAuthError> {
    let get = |k: &str| fields.get(k).map(String::as_str).unwrap_or("");
    if get("code").is_empty() {
        return Err(OAuthError::new("invalid_request", "code missing"));
    }
    check_token_client_assertion_type(get("client_assertion_type"))?;
    // Owner-approved security fix 2026-11-05 (#523): authenticate the client
    // BEFORE the single-use code is consumed, so a code holder who cannot
    // authenticate cannot burn it (frozen Go consumes first).

    let client = lookup_client(exec, get("client_id"))
        .await
        .map_err(ClientLookupError::token_error)?;
    if !client.public && !secret(exec, &client.id, get("client_secret")).await {
        return Err(OAuthError::new(
            "invalid_client",
            "invalid client_id / client_secret",
        ));
    }
    if !client.grants.iter().any(|s| s == "authorization_code") {
        return Err(OAuthError::new(
            "unauthorized_client",
            "client missing grant type authorization_code",
        ));
    }
    let request = consume(exec, get("code"), &client.id).await?;
    if request.challenge.is_empty() {
        if !get("code_verifier").is_empty() {
            return Err(OAuthError::new(
                "invalid_request",
                "code_verifier unexpectedly provided",
            ));
        }
    } else {
        if get("code_verifier").is_empty() {
            return Err(OAuthError::new("invalid_request", "code_verifier required"));
        }
        if request.challenge_method != "S256" {
            return Err(OAuthError::new(
                "invalid_grant",
                "unsupported code_challenge_method",
            ));
        }
        if !matches_s256(get("code_verifier"), &request.challenge) {
            return Err(OAuthError::new("invalid_grant", "invalid code_verifier"));
        }
    }
    // OAuth 2.1: PKCE for every client, confidential ones included (#523).
    if request.challenge.is_empty() {
        return Err(OAuthError::new("invalid_request", "PKCE required"));
    }

    if client.id != request.client {
        return Err(OAuthError::new("invalid_grant", ""));
    }
    if get("redirect_uri") != request.redirect {
        return Err(OAuthError::new(
            "invalid_grant",
            "redirect_uri does not correspond",
        ));
    }
    mint_fresh(exec, key, issuer, &request, &client, get("code")).await
}
async fn mint_fresh(
    exec: &AuthDb,
    key: &SigningKey,
    issuer: &str,
    request: &Authorization,
    client: &Client,
    code: &str,
) -> Result<TokenReply, OAuthError> {
    let user = request
        .user
        .filter(|u| *u > 0)
        .ok_or_else(|| OAuthError::new("server_error", "invalid OIDC subject"))?;
    let subject = user.to_string();
    let id = random_hex(16)?;
    let expiry = SystemTime::now() + Duration::from_secs(300);
    let auth_time = (unix(request.auth_time) > 0).then_some(request.auth_time);
    let acr = (!request.acr.is_empty()).then_some(request.acr.as_str());
    write(
        exec,
        user,
        &crate::sql::OIDC_GRANTS_L301,
        &[
            (&id, Type::TEXT),
            (&request.client, Type::TEXT),
            (&user, Type::INT8),
            (&subject, Type::TEXT),
            (&request.scopes, Type::TEXT_ARRAY),
            (&expiry, Type::TIMESTAMPTZ),
            (&auth_time, Type::TIMESTAMPTZ),
            (&acr, Type::TEXT),
            (&request.amr, Type::TEXT_ARRAY),
        ],
        |_| Ok(()),
        "create access token",
    )
    .await?;
    let mut refresh = String::new();
    if request.scopes.iter().any(|s| s == "offline_access")
        && client.grants.iter().any(|g| g == "refresh_token")
    {
        refresh = random_hex(32)?;
        let hash = format!("{:x}", Sha256::digest(refresh.as_bytes()));
        let expires = SystemTime::now() + Duration::from_secs(2592000);
        let family_expires = SystemTime::now() + Duration::from_secs(REFRESH_FAMILY_SECS);
        // Independent autocommit in frozen Go. A failed attachment leaves the
        // access row committed; do not combine these fresh-grant statements.
        // The grant's first row names the refresh family and its hard lifetime (#523).
        write(
            exec,
            user,
            &crate::sql::OIDC_GRANTS_L314,
            &[
                (&id, Type::TEXT),
                (&user, Type::INT8),
                (&hash, Type::TEXT),
                (&expires, Type::TIMESTAMPTZ),
                (&family_expires, Type::TIMESTAMPTZ),
            ],
            |_| Ok(()),
            "set refresh hash",
        )
        .await?;
    }
    let validity = expiry
        .duration_since(SystemTime::now())
        .unwrap_or_default()
        .as_secs();
    finish(
        exec, key, issuer, request, client, code, &id, expiry, refresh, validity,
    )
    .await
}
#[allow(clippy::too_many_arguments)]
async fn finish(
    exec: &AuthDb,
    key: &SigningKey,
    issuer: &str,
    request: &Authorization,
    client: &Client,
    code: &str,
    id: &str,
    expiry: SystemTime,
    refresh: String,
    validity: u64,
) -> Result<TokenReply, OAuthError> {
    let actor = request
        .user
        .and_then(|user| ActorId::new(user).ok())
        .ok_or_else(|| OAuthError::new("server_error", "invalid OIDC subject"))?;
    let now = unix(SystemTime::now());
    let access = key
        .sign(&json!({
            "iss": issuer, "sub": actor.decimal(), "aud": [client.id], "exp": unix(expiry),
            "iat": now, "nbf": now, "client_id": client.id, "jti": id,
        }))
        .map_err(|e| OAuthError::new("server_error", e))?;
    let mut reply = TokenReply {
        access,
        id: String::new(),
        refresh,
        validity,
        scopes: request.scopes.clone(),
    };
    let Some(mut claims) = reply.id_token_claims(issuer, &client.id, actor, key, code) else {
        return Ok(reply);
    };
    claims["acr"] = if request.acr.is_empty() {
        json!("aal1")
    } else {
        json!(request.acr)
    };
    claims["amr"] = if request.amr.is_empty() {
        json!(["pwd"])
    } else {
        json!(request.amr)
    };
    if !request.nonce.is_empty() {
        claims["nonce"] = json!(request.nonce);
    }
    let auth = unix(request.auth_time);
    if auth != 0 {
        claims["auth_time"] = json!(auth);
    }
    let email = request.scopes.iter().any(|s| s == "email");
    let profile = request.scopes.iter().any(|s| s == "profile");
    if email || profile {
        let user = actor.get();
        let rows = exec
            .read_user_scoped_contract(
                actor,
                &crate::sql::OIDC_CONSUMERS_L96,
                &[(&user, Type::INT8)],
            )
            .await
            .map_err(|_| OAuthError::new("server_error", "subject claims unavailable"))?;
        let row = rows
            .first()
            .ok_or_else(|| OAuthError::new("server_error", "subject claims unavailable"))?;
        if email {
            claims["email"] = json!(row
                .try_get::<_, String>(0)
                .map_err(|_| OAuthError::new("server_error", "subject claims unavailable"))?);
            claims["email_verified"] = json!(true);
        }
        if profile {
            claims["name"] = json!(row
                .try_get::<_, String>(1)
                .map_err(|_| OAuthError::new("server_error", "subject claims unavailable"))?);
        }
    }
    reply.id = key
        .sign(&claims)
        .map_err(|e| OAuthError::new("server_error", e))?;
    Ok(reply)
}

pub async fn refresh_exchange(
    exec: &AuthDb,
    key: &SigningKey,
    issuer: &str,
    fields: &BTreeMap<String, String>,
) -> Result<TokenReply, OAuthError> {
    let get = |k: &str| fields.get(k).map(String::as_str).unwrap_or("");
    if get("refresh_token").is_empty() {
        return Err(OAuthError::new("invalid_request", "refresh_token missing"));
    }
    check_token_client_assertion_type(get("client_assertion_type"))?;
    let client = lookup_client(exec, get("client_id"))
        .await
        .map_err(ClientLookupError::token_error)?;
    if !client.grants.iter().any(|s| s == "refresh_token") {
        return Err(OAuthError::new("unauthorized_client", ""));
    }
    if !client.public && !secret(exec, &client.id, get("client_secret")).await {
        return Err(OAuthError::new(
            "invalid_client",
            "invalid client_id / client_secret",
        ));
    }
    let old_hash = format!("{:x}", Sha256::digest(get("refresh_token").as_bytes()));
    // #525: the credential-keyed read goes through the worker-owned reducer that
    // derives the user from the hash (oidc_tokens is FORCE-RLS on the user GUC).
    let anchor_sql = &crate::sql::OIDC_GRANTS_L432;
    let rows = exec
        .read_contract(anchor_sql, &[(&old_hash, Type::TEXT)])
        .await
        .map_err(|_| OAuthError::new("invalid_grant", ""))?;
    let r = rows
        .first()
        .ok_or_else(|| OAuthError::new("invalid_grant", ""))?;
    let bad = || OAuthError::new("invalid_grant", "");
    let id: String = r.try_get(0).map_err(|_| bad())?;
    let owner_client: String = r.try_get(1).map_err(|_| bad())?;
    let user: i64 = r.try_get(2).map_err(|_| bad())?;
    let mut scopes: Vec<String> = r.try_get(3).map_err(|_| bad())?;
    let (spent, live): (bool, bool) = (
        r.try_get(4).map_err(|_| bad())?,
        r.try_get(5).map_err(|_| bad())?,
    );
    let auth_time: Option<SystemTime> = r.try_get(6).map_err(|_| bad())?;
    let acr: String = r.try_get(7).map_err(|_| bad())?;
    let amr: Vec<String> = r.try_get(8).map_err(|_| bad())?;
    if owner_client != client.id {
        return Err(OAuthError::new("invalid_grant", ""));
    }
    if spent {
        // A rotated (or revoked) refresh token presented again means it leaked:
        // revoke the whole family (owner-approved security fix 2026-11-05, #523).
        {
            write(
                exec,
                user,
                &crate::sql::OIDC_GRANTS_L458,
                &[
                    (&user, Type::INT8),
                    (&client.id, Type::TEXT),
                    (&old_hash, Type::TEXT),
                ],
                |_| Ok(()),
                "refresh reuse revocation",
            )
            .await?;
        }
        return Err(OAuthError::new("invalid_grant", ""));
    }
    if !live {
        return Err(OAuthError::new("invalid_grant", ""));
    }
    if fields.contains_key("scope") {
        let requested: Vec<String> = get("scope").split(' ').map(str::to_owned).collect();
        if requested.iter().any(|s| !scopes.contains(s)) {
            return Err(OAuthError::new("invalid_scope", ""));
        }
        scopes = requested;
    }
    // Preserve the original authentication context (auth_time, acr, amr) across refresh (#306).
    let request = Authorization {
        id,
        client: owner_client,
        redirect: String::new(),
        state: String::new(),
        nonce: String::new(),
        challenge: String::new(),
        challenge_method: String::new(),
        scopes,
        user: Some(user),
        done: false,
        auth_time: auth_time.unwrap_or(UNIX_EPOCH),
        acr,
        amr,
        prompt: String::new(),
        max_age: None,
        created_at: UNIX_EPOCH,
    };
    // #523: every refresh redemption spends the presented token, narrowed scope
    // included; its access row joins the family. (Go minted without rotating.)

    let id = random_hex(16)?;
    let refresh = random_hex(32)?;
    let hash = format!("{:x}", Sha256::digest(refresh.as_bytes()));
    let expiry = write(
        exec,
        user,
        &crate::sql::OIDC_GRANTS_L505,
        &[
            (&user, Type::INT8),
            (&client.id, Type::TEXT),
            (&old_hash, Type::TEXT),
            (&id, Type::TEXT),
            (&request.scopes, Type::TEXT_ARRAY),
            (&hash, Type::TEXT),
        ],
        |rows| {
            rows.first()
                .and_then(|r| r.try_get::<_, SystemTime>(0).ok())
                .ok_or_else(|| StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "refresh token no longer active: invalid_refresh_token".into(),
                })
        },
        "refresh rotation",
    )
    .await?;
    let validity = expiry
        .duration_since(SystemTime::now())
        .unwrap_or_default()
        .as_secs();
    finish(
        exec, key, issuer, &request, &client, "", &id, expiry, refresh, validity,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_jwt_client_auth_is_a_client_error_for_token_grants() {
        assert!(check_token_client_assertion_type("").is_ok());
        let error = check_token_client_assertion_type(
            "urn:ietf:params:oauth:client-assertion-type:jwt-bearer",
        )
        .unwrap_err();
        assert_eq!(error.status(), 401);
        assert_eq!(error.kind, "invalid_client");
    }

    #[test]
    fn s256_requires_both_verifier_grammar_and_a_matching_challenge() {
        for (verifier, valid) in [
            ("a".repeat(42), false),
            ("a".repeat(43), true),
            ("-._~".repeat(32), true),
            ("a".repeat(129), false),
            (format!("{}=", "a".repeat(42)), false),
            (format!("{}é", "a".repeat(42)), false),
        ] {
            let challenge = B64.encode(Sha256::digest(verifier.as_bytes()));
            assert_eq!(matches_s256(&verifier, &challenge), valid);
            assert!(!matches_s256(&verifier, &"x".repeat(43)));
        }
    }

    #[test]
    fn only_openid_grants_have_id_claims_and_always_include_the_subject() {
        let actor = ActorId::new(42).unwrap();
        let mut reply = TokenReply {
            access: "access".into(),
            id: String::new(),
            refresh: "refresh".into(),
            validity: 300,
            scopes: vec!["email".into(), "openid".into()],
        };
        let key = signing_tests::es384_signer();
        let claims = reply
            .id_token_claims("issuer", "client", actor, &key, "code")
            .unwrap();
        assert_eq!(claims["sub"], "42");
        assert_eq!(claims["aud"], json!(["client"]));

        for scopes in [vec!["email".into()], vec!["OpenID".into()], vec![]] {
            reply.scopes = scopes;
            assert!(reply
                .id_token_claims("issuer", "client", actor, &key, "code")
                .is_none());
            let wire: serde_json::Value = serde_json::from_str(&reply.wire()).unwrap();
            assert!(wire.get("id_token").is_none());
            assert_eq!(wire["access_token"], "access");
            assert_eq!(wire["refresh_token"], "refresh");
        }
    }
}

#[cfg(test)]
#[path = "signing_tests.rs"]
mod signing_tests;

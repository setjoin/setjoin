//! OP token consumers. Cryptographic credentials establish the subject before
//! user-scoped reads/writes; client authentication never grants user authority.
use super::grants::{secret, write};
use super::*;
use setjoin_contracts::ids::ActorId;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub struct Access {
    id: String,
    subject: String,
}
pub fn access(key: &SigningKey, cipher: &CodeCipher, issuer: &str, token: &str) -> Option<Access> {
    if let Some(plain) = cipher.decrypt(token) {
        let mut parts = plain.split(':');
        let (id, subject) = (parts.next()?, parts.next()?);
        if parts.next().is_some() {
            return None;
        }
        return Some(Access {
            id: id.into(),
            subject: subject.into(),
        });
    }
    let claims = key.verify(token)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    access_claims(&claims, issuer, now)
}

fn access_claims(claims: &serde_json::Value, issuer: &str, now: i64) -> Option<Access> {
    if claims["iss"] != issuer || claims["exp"].as_i64()? <= now {
        return None;
    }
    if let Some(nbf) = claims.get("nbf") {
        if now < nbf.as_i64()? {
            return None;
        }
    }
    Some(Access {
        id: claims["jti"].as_str().filter(|id| !id.is_empty())?.into(),
        subject: claims["sub"].as_str().filter(|s| !s.is_empty())?.into(),
    })
}
struct Live {
    scopes: Vec<String>,
    client: String,
}
/// The stored row is the authority (owner-approved security fix 2026-11-05,
/// #523): the credential's subject must be the row's user, and the row must be
/// unrevoked and unexpired, whatever the token's own claims say.
async fn live(exec: &AuthDb, access: &Access) -> Option<Live> {
    // #525: the owner comes from the worker-owned credential reducer (RLS).
    let owner_sql = &crate::sql::OIDC_CONSUMERS_L51;
    let found = exec
        .read_contract(owner_sql, &[(&access.id, Type::TEXT)])
        .await
        .ok()?;
    let user = found.first()?.try_get::<_, i64>(0).ok()?;

    if access.subject != user.to_string() {
        return None;
    }
    let actor = ActorId::new(user).ok()?;
    let sql = &crate::sql::OIDC_CONSUMERS_L64;
    let rows = exec
        .read_user_scoped_contract(actor, sql, &[(&access.id, Type::TEXT), (&user, Type::INT8)])
        .await
        .ok()?;
    let row = rows.first()?;
    Some(Live {
        scopes: row.try_get(0).ok()?,
        client: row.try_get(1).ok()?,
    })
}
async fn scopes(exec: &AuthDb, access: &Access) -> Option<Vec<String>> {
    live(exec, access).await.map(|l| l.scopes)
}
pub async fn userinfo(exec: &AuthDb, access: &Access) -> Option<String> {
    let scopes = scopes(exec, access).await?;
    let mut f = vec![("sub", json!(access.subject))];
    let email = scopes.iter().any(|s| s == "email");
    let profile = scopes.iter().any(|s| s == "profile");
    if email || profile {
        let user = access.subject.parse::<i64>().ok().filter(|u| *u > 0)?;
        let actor = ActorId::new(user).ok()?;
        let rows = exec
            .read_user_scoped_contract(
                actor,
                &crate::sql::OIDC_CONSUMERS_L96,
                &[(&user, Type::INT8)],
            )
            .await
            .ok()?;
        let row = rows.first()?;
        if profile {
            f.push(("name", json!(row.try_get::<_, String>(1).ok()?)));
        }
        if email {
            f.push(("email", json!(row.try_get::<_, String>(0).ok()?)));
            f.push(("email_verified", json!(true)));
        }
    }
    Some(crate::issuance::object(&f) + "\n")
}
pub async fn introspect(exec: &AuthDb, access: Option<&Access>, caller: &str) -> String {
    let Some(a) = access else {
        return "{\"active\":false}\n".into();
    };
    let Some(live) = live(exec, a).await else {
        return "{\"active\":false}\n".into();
    };
    // RFC 7662 §2.2: only the client the token was issued to may learn about it
    // (owner-approved security fix 2026-11-05, #523); report the token's own client.
    if live.client != caller {
        return "{\"active\":false}\n".into();
    }
    crate::issuance::object(&[
        ("active", json!(true)),
        ("scope", json!(live.scopes.join(" "))),
        ("client_id", json!(live.client.as_str())),
        ("sub", json!(a.subject)),
    ]) + "\n"
}
pub async fn authenticate(exec: &AuthDb, id: &str, password: &str) -> bool {
    secret(exec, id, password).await
}
pub async fn revoke(
    exec: &AuthDb,
    key: &SigningKey,
    cipher: &CodeCipher,
    issuer: &str,
    fields: &BTreeMap<String, String>,
    basic: Option<(&str, &str)>,
) -> Result<(), OAuthError> {
    let get = |k: &str| fields.get(k).map(String::as_str).unwrap_or("");
    if get("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" {
        return Err(OAuthError::new(
            "invalid_client",
            "auth_method private_key_jwt not supported",
        ));
    }
    let id = basic.map_or(get("client_id"), |b| b.0);
    let password = basic.map_or(get("client_secret"), |b| b.1);
    if id.is_empty() {
        return Err(OAuthError::new("invalid_client", "invalid authorization"));
    }
    let client = client(exec, id)
        .await
        .map_err(|_| OAuthError::new("invalid_client", ""))?;
    if basic.is_some() || !password.is_empty() {
        if !secret(exec, id, password).await {
            return Err(OAuthError::new(
                "invalid_client",
                "invalid client_id / client_secret",
            ));
        }
    } else if !client.public {
        return Err(OAuthError::new("invalid_client", "invalid authorization"));
    }
    let token = get("token");
    // #525: the frozen pre-lookup of an active refresh token by hash only resolved the same
    // anchor row the revoke statement below matches by that hash again, so it is gone
    // (credential-keyed reads now go through rust_identity_oidc_revoke_target alone).
    let token_id = access(key, cipher, issuer, token)
        .map(|a| a.id)
        .unwrap_or_else(|| token.to_owned());
    let hash = format!("{:x}", Sha256::digest(token_id.as_bytes()));
    let target_sql = &crate::sql::OIDC_CONSUMERS_L179;
    let rows = exec
        .read_contract(
            target_sql,
            &[
                (&hash, Type::TEXT),
                (&token_id, Type::TEXT),
                (&id, Type::TEXT),
            ],
        )
        .await
        .map_err(|_| OAuthError::new("server_error", "token revocation failed"))?;
    let result = if let Some(row) = rows.first() {
        let user: i64 = row
            .try_get(0)
            .map_err(|_| OAuthError::new("server_error", "token revocation failed"))?;
        write(
            exec,
            user,
            &crate::sql::OIDC_CONSUMERS_L186,
            &[
                (&hash, Type::TEXT),
                (&token_id, Type::TEXT),
                (&id, Type::TEXT),
                (&user, Type::INT8),
            ],
            |_| Ok(()),
            "token revocation failed",
        )
        .await
    } else {
        let operation = setjoin_contracts::ids::OperationId(*uuid::Uuid::new_v4().as_bytes());
        match exec
            .run_protocol_command_contract(
                &format!("oidc-client:{id}"),
                operation,
                &crate::sql::OIDC_CONSUMERS_L197,
                &[],
                |_| Ok(()),
            )
            .await
        {
            setjoin_pg::CommandOutcome::Committed(()) => Ok(()),
            setjoin_pg::CommandOutcome::Unknown { operation } => Err(OAuthError {
                kind: "server_error",
                description: String::new(),
                operation: Some(operation),
            }),
            _ => Err(OAuthError::new("server_error", "")),
        }
    };
    result.map_err(|e| OAuthError {
        description: "token revocation failed".into(),
        ..e
    })
}
// The OP signs access and ID tokens with the same key. Only an ID token
// names the authorized party. An expired ID token remains a valid logout hint.
fn logout_client(claims: &serde_json::Value) -> Option<&str> {
    let azp = claims["azp"].as_str().filter(|id| !id.is_empty())?;
    match &claims["aud"] {
        serde_json::Value::String(aud) if aud == azp => Some(azp),
        serde_json::Value::Array(aud) => (aud.iter().all(serde_json::Value::is_string)
            && aud.iter().any(|v| v.as_str() == Some(azp)))
        .then_some(azp),
        _ => None,
    }
}

pub async fn end_session(
    exec: &AuthDb,
    key: &SigningKey,
    issuer: &str,
    fields: &BTreeMap<String, String>,
) -> Result<String, OAuthError> {
    let get = |k: &str| fields.get(k).map(String::as_str).unwrap_or("");
    let mut user = None;
    let mut id = get("client_id").to_owned();
    if !get("id_token_hint").is_empty() {
        let claims = key
            .verify(get("id_token_hint"))
            .filter(|c| c["iss"] == issuer)
            .ok_or_else(|| OAuthError::new("invalid_request", "id_token_hint invalid"))?;
        let azp = logout_client(&claims)
            .ok_or_else(|| OAuthError::new("invalid_request", "id_token_hint invalid"))?;
        if !id.is_empty() && id != azp {
            return Err(OAuthError::new(
                "invalid_request",
                "client_id does not match azp of id_token_hint",
            ));
        }
        id = azp.into();
        user = claims["sub"]
            .as_str()
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|u| *u > 0);
    }
    if !id.is_empty() {
        client(exec, &id)
            .await
            .map_err(|e| OAuthError::new("server_error", e))?;
        if !get("post_logout_redirect_uri").is_empty() {
            return Err(OAuthError::new(
                "invalid_request",
                "post_logout_redirect_uri invalid",
            ));
        }
    }
    let Some(user) = user else {
        return Err(OAuthError::new("server_error", "error terminating session"));
    };
    write(
        exec,
        user,
        &crate::sql::OIDC_CONSUMERS_L258,
        &[(&user, Type::INT8), (&id, Type::TEXT)],
        |_| Ok(()),
        "error terminating session",
    )
    .await
    .map_err(|e| OAuthError {
        description: "error terminating session".into(),
        ..e
    })?;
    Ok(if get("state").is_empty() {
        "/".into()
    } else {
        query_response("/", &[("state", get("state"))], false)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn access_claims_enforce_the_not_before_and_expiry_boundaries() {
        let mut claims = json!({
            "iss": "issuer", "sub": "7", "jti": "token", "nbf": 100, "exp": 110
        });
        assert!(access_claims(&claims, "issuer", 99).is_none());
        assert!(access_claims(&claims, "issuer", 100).is_some());
        assert!(access_claims(&claims, "issuer", 109).is_some());
        assert!(access_claims(&claims, "issuer", 110).is_none());
        for invalid in [json!(null), json!("100"), json!(false)] {
            claims["nbf"] = invalid;
            assert!(access_claims(&claims, "issuer", 100).is_none());
        }
    }

    #[test]
    fn access_tokens_and_logout_hints_require_distinct_claims() {
        let mut claims = json!({
            "iss": "issuer", "sub": "7", "aud": ["client"], "client_id": "client",
            "exp": 110, "iat": 100, "nbf": 100, "jti": "token"
        });
        assert!(access_claims(&claims, "issuer", 100).is_some());
        assert_eq!(logout_client(&claims), None);
        claims["jti"] = json!("");
        assert!(access_claims(&claims, "issuer", 100).is_none());
        claims.as_object_mut().unwrap().remove("jti");
        claims["azp"] = json!("client");
        assert!(access_claims(&claims, "issuer", 100).is_none());
        assert_eq!(logout_client(&claims), Some("client"));
        claims["exp"] = json!(1);
        claims["aud"] = json!("client");
        assert_eq!(logout_client(&claims), Some("client"));
        claims["aud"] = json!(["other"]);
        assert_eq!(logout_client(&claims), None);
        claims["aud"] = json!(["client", null]);
        assert_eq!(logout_client(&claims), None);
    }
}

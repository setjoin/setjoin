//! #333 first-party token and discovery authority; HTTP framing stays in auth.
use serde_json::{json, Value};
use setjoin_pg::{AuthDb, StatementFailure, Type};
use std::collections::BTreeMap;

fn invalid_row(message: &str) -> StatementFailure {
    StatementFailure {
        sqlstate: None,
        hint: None,
        message: message.into(),
    }
}

/// encoding/json struct declaration order, unlike its sorted map encoding.
pub fn object(fields: &[(&str, Value)]) -> String {
    let raw = fields
        .iter()
        .map(|(key, value)| format!("{}:{}", json!(key), value))
        .collect::<Vec<_>>()
        .join(",");
    format!("{{{raw}}}")
}
/// Query lookups preserve the first value for each exact name.
pub fn query(raw: &str) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (key, value) in setjoin_http_wire::query::parse_query(Some(raw)).0 {
        out.entry(key).or_insert(value);
    }
    out
}
fn semver(raw: &str) -> [i64; 3] {
    let mut out = [0; 3];
    for (i, p) in raw.splitn(3, '.').enumerate() {
        out[i] = p.parse().unwrap_or(0);
    }
    out
}
fn update_type(client: &str, latest: &str) -> &'static str {
    let c = semver(client);
    let l = semver(latest);
    if c >= l {
        "up_to_date"
    } else if c[0] < l[0] {
        "blocked"
    } else if l[1].abs_diff(c[1]) >= 2 {
        "update_required"
    } else {
        "update_available"
    }
}
pub async fn version(exec: &AuthDb, raw: &str, host: &str) -> Result<String, StatementFailure> {
    let query = query(raw);
    let get = |k| query.get(k).map(String::as_str).unwrap_or("");
    let (client, platform, app) = (get("client"), get("platform"), get("app"));
    let default = "{\"server_version\":\"2.5.0\",\"update_type\":\"up_to_date\"}\n";
    if client.is_empty() || platform.is_empty() || app.is_empty() {
        return Ok(default.into());
    }
    let rows = exec
        .read_contract(
            &crate::sql::ISSUANCE_CLIENT_VERSION_LATEST,
            &[(&platform, Type::TEXT), (&app, Type::TEXT)],
        )
        .await?;
    let Some(r) = rows.first() else {
        return Ok(default.into());
    };
    let (Ok(latest), Ok(hash), Ok(notes), Ok(file), Ok(date)) = (
        r.try_get::<_, String>(0),
        r.try_get::<_, String>(1),
        r.try_get::<_, String>(2),
        r.try_get::<_, String>(3),
        r.try_get::<_, std::time::SystemTime>(4),
    ) else {
        return Err(invalid_row("invalid client version row"));
    };
    let date = jiff::Timestamp::try_from(date).map_err(|_| invalid_row("invalid release date"))?;
    let kind = update_type(client, &latest);
    let mut fields = vec![("server_version", json!("2.5.0"))];
    if !latest.is_empty() {
        fields.push(("latest_version", json!(latest)));
    }
    fields.push(("update_type", json!(kind)));
    if kind != "up_to_date" && !file.is_empty() {
        fields.push((
            "update_url",
            json!(format!("https://{host}/clients/{platform}/{latest}/{file}")),
        ));
        if !hash.is_empty() {
            fields.push(("sha256", json!(hash)));
        }
    }
    if !notes.is_empty() {
        fields.push(("release_notes", json!(notes)));
    }
    fields.push((
        "release_date",
        json!(date
            .to_zoned(jiff::tz::TimeZone::UTC)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
            .to_string()),
    ));
    Ok(object(&fields) + "\n")
}

/// Sealed service/client authority. The caller cannot supply an owning user.
pub struct ClientProof {
    client: Option<String>,
}
impl ClientProof {
    /// Sealed in-process internal-service proof for co-located `setjoin-auth` /
    /// `setjoind` authorities. Gated behind the `in-process-authority` Cargo
    /// feature, which CI restricts to `setjoin-auth` and `setjoind`.
    #[cfg(feature = "in-process-authority")]
    pub fn in_process() -> Self {
        Self { client: None }
    }
    pub fn internal(header: &str, key: &str) -> Option<Self> {
        use subtle::ConstantTimeEq;
        let presented = header.strip_prefix("Bearer ")?;
        (!key.is_empty() && bool::from(presented.as_bytes().ct_eq(key.as_bytes())))
            .then_some(Self { client: None })
    }
    pub async fn authenticate(exec: &AuthDb, client: &str, secret: &str) -> Option<Self> {
        if client.is_empty() {
            return None;
        }
        let rows = exec
            .read_contract(&crate::sql::ISSUANCE_L147, &[(&client, Type::TEXT)])
            .await;
        let hash = rows
            .ok()
            .and_then(|rows| rows.first()?.try_get::<_, String>(0).ok());
        let exists = hash.is_some();
        let hash = hash.unwrap_or_else(|| {
            "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy".into()
        });
        let secret = secret.to_owned();
        let valid =
            tokio::task::spawn_blocking(move || bcrypt::verify(secret, &hash).unwrap_or(false))
                .await
                .unwrap_or(false);
        (exists && valid).then(|| Self {
            client: Some(client.to_owned()),
        })
    }
}
/// Authenticated service/client + presented token hash grants this read in Go.
/// Introspection is deliberately not restricted to the caller's client_id.
pub async fn introspect(exec: &AuthDb, _caller: &ClientProof, token: &str, issuer: &str) -> String {
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    let rows = exec
        .read_contract(&crate::sql::ISSUANCE_L178, &[(&hash, Type::BYTEA)])
        .await;
    let inactive = "{\"active\":false}\n";
    let Some(r) = rows.as_ref().ok().and_then(|rows| rows.first()) else {
        return inactive.into();
    };
    let (Ok(user), Ok(email), Ok(client), Ok(scope), Ok(issued), Ok(expiry)) = (
        r.try_get::<_, i64>(0),
        r.try_get::<_, String>(1),
        r.try_get::<_, Option<String>>(2),
        r.try_get::<_, Vec<String>>(3),
        r.try_get::<_, Option<i64>>(4),
        r.try_get::<_, Option<i64>>(5),
    ) else {
        return inactive.into();
    };
    let mut fields = vec![("active", json!(true))];
    let scope = scope.join(" ");
    if !scope.is_empty() {
        fields.push(("scope", json!(scope)));
    }
    if let Some(c) = client.filter(|s| !s.is_empty()) {
        fields.push(("client_id", json!(c)));
    }
    if !email.is_empty() {
        fields.push(("username", json!(email)));
    }
    fields.push(("token_type", json!("Bearer")));
    if let Some(exp) = expiry.filter(|v| *v != 0) {
        fields.push(("exp", json!(exp)));
    }
    if let Some(iat) = issued.filter(|v| *v != 0) {
        fields.push(("iat", json!(iat)));
        fields.push(("nbf", json!(iat)));
    }
    fields.extend([
        ("sub", json!(user.to_string())),
        ("aud", json!("mailserver-gateway")),
        ("iss", json!(issuer)),
    ]);
    if !email.is_empty() {
        fields.push(("email", json!(email)));
    }
    object(&fields) + "\n"
}

/// Accept only an unambiguous UTF-8 form, including percent-decoded names.
pub fn form(raw: &[u8]) -> Result<BTreeMap<String, String>, &'static str> {
    let text = std::str::from_utf8(raw).map_err(|_| "invalid request body")?;
    let (pairs, malformed) = setjoin_http_wire::query::parse_query(Some(text));
    if malformed {
        return Err("invalid request body");
    }
    let mut fields = BTreeMap::new();
    for (key, value) in pairs {
        if fields.insert(key, value).is_some() {
            return Err("duplicate parameter");
        }
    }
    Ok(fields)
}

/// Go's single-statement RFC7009 transaction. Hash possession plus verified
/// client authority selects the target; the UPDATE repeats both predicates.
pub async fn revoke(
    exec: &AuthDb,
    caller: &ClientProof,
    token: &str,
) -> setjoin_pg::CommandOutcome<(), setjoin_pg::StatementFailure> {
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{CommandOutcome, Rejection};
    use sha2::{Digest, Sha256};
    let hash = Sha256::digest(token.as_bytes()).to_vec();
    let rows = match exec
        .read_contract(
            &crate::sql::ISSUANCE_L243,
            &[(&hash, Type::BYTEA), (&caller.client, Type::TEXT)],
        )
        .await
    {
        Ok(r) => r,
        Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
    };
    let Some(row) = rows.first() else {
        return CommandOutcome::Committed(());
    };
    let Ok(user) = row.try_get::<_, i64>(0) else {
        return CommandOutcome::RolledBack(Rejection::Statement(invalid_row(
            "invalid revocation row",
        )));
    };
    let Ok(actor) = ActorId::new(user) else {
        return CommandOutcome::RolledBack(Rejection::Unavailable);
    };
    let operation = OperationId(*uuid::Uuid::new_v4().as_bytes());
    exec.run_user_command_contract(
        actor,
        operation,
        &crate::sql::ISSUANCE_L258,
        &[
            (&user, Type::INT8),
            (&hash, Type::BYTEA),
            (&caller.client, Type::TEXT),
        ],
        |_| Ok(()),
    )
    .await
}

/// Sealed authserver identity, without inventing a primary-mailbox requirement.
pub struct SessionProof {
    claims: serde_json::Map<String, Value>,
}
pub enum SessionError {
    Invalid,
    WrongType,
}
impl SessionProof {
    pub fn user(&self) -> i64 {
        self.claims["uid"].as_i64().expect("verified user")
    }
    pub fn claims(&self) -> &serde_json::Map<String, Value> {
        &self.claims
    }
    /// The transport applies its shared process-local revocation snapshot and
    /// DPoP proof-of-possession check to this sealed, signature-verified
    /// session before constructing route proof.
    pub fn from_session(session: &super::session::Session) -> Result<Self, SessionError> {
        if session.text("typ") != "access" {
            return Err(SessionError::WrongType);
        }
        if session.user() <= 0 {
            return Err(SessionError::Invalid);
        }
        Ok(Self {
            claims: session.claims().clone(),
        })
    }
    pub async fn pending(&self, exec: &AuthDb) -> Result<String, setjoin_pg::StatementFailure> {
        let user = self.user();
        let actor = setjoin_contracts::ids::ActorId::new(user).expect("verified user");
        let rows = exec
            .read_user_scoped_contract(actor, &crate::sql::ISSUANCE_L296, &[(&user, Type::INT8)])
            .await?;
        let docs = rows
            .iter()
            .map(|r| {
                let invalid = |_| invalid_row("invalid pending terms row");
                Ok(object(&[
                    ("id", json!(r.try_get::<_, i64>(0).map_err(invalid)?)),
                    ("name", json!(r.try_get::<_, String>(1).map_err(invalid)?)),
                    ("version", json!(r.try_get::<_, i32>(2).map_err(invalid)?)),
                    (
                        "body_md",
                        json!(r.try_get::<_, String>(3).map_err(invalid)?),
                    ),
                    (
                        "require_scroll",
                        json!(r.try_get::<_, bool>(4).map_err(invalid)?),
                    ),
                ]))
            })
            .collect::<Result<Vec<_>, StatementFailure>>()?
            .join(",");
        Ok(format!("[{docs}]\n"))
    }
}
impl SessionProof {
    pub async fn accept(
        &self,
        exec: &AuthDb,
        tou: i64,
        version: i64,
        ip: &str,
    ) -> setjoin_pg::CommandOutcome<(), setjoin_pg::StatementFailure> {
        use setjoin_contracts::ids::{ActorId, OperationId};
        let user = self.user();
        exec.run_user_command_contract(
            ActorId::new(user).expect("verified user"),
            OperationId(*uuid::Uuid::new_v4().as_bytes()),
            &crate::sql::ISSUANCE_L333,
            &[
                (&user, Type::INT8),
                (&tou, Type::INT8),
                (&version, Type::INT8),
                (&ip, Type::TEXT),
            ],
            |_| Ok(()),
        )
        .await
    }
}

/// SCIM's target is selected only after an internal-service proof. It is not
/// an end-user owned identity field: this capability deprovisions org users.
pub async fn disable(
    exec: &AuthDb,
    caller: &ClientProof,
    requested_user: i64,
    external: &str,
) -> setjoin_pg::CommandOutcome<bool, setjoin_pg::StatementFailure> {
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{CommandOutcome, Rejection};
    if caller.client.is_some() {
        return CommandOutcome::RolledBack(Rejection::Unavailable);
    }
    let user = if requested_user != 0 {
        requested_user
    } else {
        let rows = match exec
            .read_contract(&crate::sql::ISSUANCE_L364, &[(&external, Type::TEXT)])
            .await
        {
            Ok(rows) => rows,
            Err(err) => return CommandOutcome::RolledBack(Rejection::Statement(err)),
        };
        let Some(row) = rows.first() else {
            return CommandOutcome::Committed(false);
        };
        let Ok(user) = row.try_get::<_, i64>(0) else {
            return CommandOutcome::RolledBack(Rejection::Statement(invalid_row(
                "invalid SCIM user row",
            )));
        };
        user
    };
    let Ok(actor) = ActorId::new(user) else {
        return CommandOutcome::RolledBack(Rejection::Unavailable);
    };
    exec.run_user_command_contract(
        actor,
        OperationId(*uuid::Uuid::new_v4().as_bytes()),
        &crate::sql::ISSUANCE_L388,
        &[(&user, Type::INT8)],
        |_| Ok(true),
    )
    .await
}

/// Go time.Now().UTC() JSON timestamp; use the same clock only for display.
pub fn now_rfc3339() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .expect("system time");
    let ts =
        jiff::Timestamp::new(now.as_secs() as i64, now.subsec_nanos() as i32).expect("timestamp");
    ts.to_string()
}

impl SessionProof {
    /// WebPush is a delivery subscription, not a native MFA approval device.
    pub async fn register_webpush(
        &self,
        exec: &AuthDb,
        subscription: &str,
        name: &str,
    ) -> setjoin_pg::CommandOutcome<(), setjoin_pg::StatementFailure> {
        exec.run_user_command_contract(
            setjoin_contracts::ids::ActorId::new(self.user()).expect("verified user"),
            setjoin_contracts::ids::OperationId(*uuid::Uuid::new_v4().as_bytes()),
            &crate::sql::ISSUANCE_L414,
            &[
                (&self.user(), Type::INT8),
                (&subscription, Type::TEXT),
                (&name, Type::TEXT),
            ],
            |_| Ok(()),
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::update_type;

    #[test]
    fn introspection_requires_live_access_or_refresh_token() {
        let sql = crate::sql::ISSUANCE_L178.sql;
        assert!(sql.contains("AND o.token_type IN ('access', 'refresh')"));
        assert!(sql.contains("AND o.revoked_at IS NULL AND o.rotated_at IS NULL"));
        assert!(sql.contains("AND (o.expires_at IS NULL OR o.expires_at>now())"));
    }

    #[test]
    fn introspection_excludes_live_revocations_for_the_token_owner() {
        let sql = crate::sql::ISSUANCE_L178
            .sql
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        assert!(sql.contains(
            "AND NOT EXISTS ( SELECT 1 FROM session_revocations r \
             WHERE r.user_id = o.user_id AND r.expires_at > now() \
             AND ((r.scope = 'all' AND r.not_before >= o.issued_at) \
             OR (r.scope = 'family' AND r.family_id = o.family_id::text) \
             OR (r.scope = 'jti' AND r.jti = left(encode(sha256(o.token_hash), 'hex'), 32))))"
        ));
    }

    #[test]
    fn minor_version_gap_cannot_overflow() {
        let oldest = format!("2.{}.0", i64::MIN);
        assert_eq!(update_type(&oldest, "2.5.0"), "update_required");
        assert_eq!(update_type("2.3.0", "2.5.0"), "update_required");
        assert_eq!(update_type("2.4.0", "2.5.0"), "update_available");
        assert_eq!(update_type("2.8.0", "2.5.0"), "up_to_date");
        assert_eq!(update_type("1.5.0", "2.5.0"), "blocked");
    }
}

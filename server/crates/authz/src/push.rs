//! Go's cookie/out-of-band push-token acceptance seam. Unlike HTTP command
//! admission it does not impose CSRF, a feature toggle or mailbox lifecycle.
use crate::token::{self, KeySource};
use serde_json::{Map, Value};
use setjoin_pg::{AppPool, Type};

#[derive(Clone)]
pub struct PushIdentity {
    claims: Map<String, Value>,
    guest: bool,
    agent: bool,
}

impl PushIdentity {
    /// Synthetic member identity from HTTP Basic verification (#355a), with no
    /// `exp`, `jti`, `fam`, `device`, `act`, or `acct`.
    pub fn from_basic(user_id: i64, email: impl Into<String>) -> Self {
        let mut claims = Map::new();
        claims.insert("uid".into(), Value::from(user_id));
        claims.insert("email".into(), Value::from(email.into()));
        Self {
            claims,
            guest: false,
            agent: false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn from_gate(
        user_id: i64,
        email: &str,
        is_guest: bool,
        issued_at: i64,
        expires_at: Option<i64>,
        jti: &str,
        family: &str,
        impersonator: Option<i64>,
        agent: bool,
    ) -> Self {
        let mut claims = Map::new();
        claims.insert("uid".into(), Value::from(user_id));
        claims.insert("email".into(), Value::from(email));
        if is_guest {
            claims.insert("acct".into(), Value::from("guest"));
        }
        if issued_at != crate::policy_gate::SENTINEL_NON_JWT_IAT {
            claims.insert("iat".into(), Value::from(issued_at));
        }
        if let Some(exp) = expires_at {
            claims.insert("exp".into(), Value::from(exp));
        }
        if !jti.is_empty() {
            claims.insert("jti".into(), Value::from(jti));
        }
        if !family.is_empty() {
            claims.insert("fam".into(), Value::from(family));
        }
        if let Some(act) = impersonator.filter(|&id| id > 0) {
            claims.insert("act".into(), Value::from(act));
        }
        Self {
            claims,
            guest: is_guest,
            agent,
        }
    }
    /// Signed metadata retained by the narrow Drive mirror issuer (#333).
    pub fn email(&self) -> &str {
        self.text("email")
    }
    pub fn has_device_binding(&self) -> bool {
        self.claims.get("device").is_some_and(|v| !v.is_null())
    }
    /// Signed impersonation provenance (the acting admin's uid), if any.
    pub fn act(&self) -> Option<i64> {
        self.claims.get("act").and_then(Value::as_i64)
    }
    /// Whether the token carries a non-null `act` of any type (Go: present and non-null).
    pub fn has_act(&self) -> bool {
        self.claims.get("act").is_some_and(|v| !v.is_null())
    }
    /// Whether the signed token carries `iat` (drive-scoped push admission does not require it).
    pub fn has_issued_at(&self) -> bool {
        self.claims.get("iat").is_some_and(|v| v.as_i64().is_some())
    }
    pub fn account_type(&self) -> &str {
        if self.guest {
            "guest"
        } else {
            self.text("acct")
        }
    }
    pub fn user_id(&self) -> i64 {
        self.claims.get("uid").and_then(Value::as_i64).unwrap_or(0)
    }
    pub fn issued_at(&self) -> i64 {
        self.claims.get("iat").and_then(Value::as_i64).unwrap_or(0)
    }
    pub fn expires_at(&self) -> Option<i64> {
        self.claims.get("exp").and_then(Value::as_i64)
    }
    pub fn token_id(&self) -> &str {
        self.text("jti")
    }
    pub fn token_family(&self) -> &str {
        self.text("fam")
    }
    pub fn is_guest(&self) -> bool {
        self.guest
    }
    pub fn device_id(&self) -> &str {
        self.claims
            .get("device")
            .and_then(|v| v.get("id"))
            .and_then(Value::as_str)
            .unwrap_or("")
    }
    fn text(&self, name: &str) -> &str {
        self.claims.get(name).and_then(Value::as_str).unwrap_or("")
    }
}

async fn verified_claims(
    keys: &impl KeySource,
    issuer: &str,
    token: &str,
    drive_scope: bool,
) -> Option<Map<String, Value>> {
    // Signature + Go jwt/v5 NumericDate decoding (fractional, string numbers,
    // case-folded keys, and amd64 wrap semantics, #354).
    let claims = token::decoded_claims(token, keys, drive_scope).await?;
    token::claims_shape_ok(&claims)?;
    let text = |key: &str| claims.get(key).and_then(Value::as_str).unwrap_or("");
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs_f64();
    if issuer.is_empty()
        || text("iss") != issuer
        || text("typ") != "access"
        || claims
            .get("uid")
            .and_then(Value::as_i64)
            .is_none_or(|id| id <= 0)
        || token::actor_id_from(&claims).is_err()
        || (!text("scp").is_empty() && !(drive_scope && text("scp") == "drive"))
        || (!drive_scope && claims.get("iat").and_then(Value::as_i64).is_none())
        || claims
            .get("exp")
            .and_then(Value::as_i64)
            .is_none_or(|exp| crate::numeric_date::expired(now, exp))
        || claims.get("nbf").filter(|v| !v.is_null()).is_some_and(|v| {
            v.as_i64()
                .is_none_or(|n| crate::numeric_date::not_yet_valid(now, n))
        })
    {
        return None;
    }
    let audience = claims.get("aud")?;
    if audience.as_str() != Some(token::AUDIENCE)
        && !audience
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(token::AUDIENCE)))
    {
        return None;
    }
    Some(claims)
}

#[derive(Clone, Copy, Debug)]
pub enum PushAuthError {
    Invalid,
    GuestInactive,
    GuestUnavailable,
}

/// The guest-status half of `authenticate_for_scope` over claims `admit` already
/// accepted with Go's rules (#354: scoped path, exact NumericDate).
pub(crate) async fn identity_from_accepted(
    pool: &AppPool,
    claims: Map<String, Value>,
) -> Result<PushIdentity, PushAuthError> {
    let user = claims.get("uid").and_then(Value::as_i64).unwrap_or(0);
    let claimed_guest = claims.get("acct").and_then(Value::as_str) == Some("guest");
    let rows = pool
        .run_public_read_pipelined(
            "SELECT status, expires_at IS NOT NULL AND expires_at < now() FROM guest_account_status($1)",
            &[(&user, Type::INT8)],
        )
        .await
        .map_err(|_| PushAuthError::GuestUnavailable)?;
    let guest = match rows.first() {
        Some(row) if row.get::<_, String>(0) != "active" || row.get::<_, bool>(1) => {
            return Err(PushAuthError::GuestInactive)
        }
        Some(_) => true,
        None if claimed_guest => return Err(PushAuthError::GuestInactive),
        None => false,
    };
    Ok(PushIdentity {
        claims,
        guest,
        agent: false,
    })
}

pub async fn authenticate(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    token: &str,
) -> Option<PushIdentity> {
    authenticate_detailed(pool, keys, issuer, token).await.ok()
}

pub async fn authenticate_detailed(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    token: &str,
) -> Result<PushIdentity, PushAuthError> {
    authenticate_for_scope(pool, keys, issuer, token, false).await
}
/// Gateway Drive issuer admission: empty or drive scope; no mailbox is invented.
pub async fn authenticate_drive(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    token: &str,
) -> Result<PushIdentity, PushAuthError> {
    authenticate_for_scope(pool, keys, issuer, token, true).await
}
async fn authenticate_for_scope(
    pool: &AppPool,
    keys: &impl KeySource,
    issuer: &str,
    token: &str,
    drive_scope: bool,
) -> Result<PushIdentity, PushAuthError> {
    let claims = verified_claims(keys, issuer, token, drive_scope)
        .await
        .ok_or(PushAuthError::Invalid)?;
    identity_from_accepted(pool, claims).await
}

/// HTTP security shapes still owned by the shared interceptor (#420).
pub async fn http_admission_allowed(pool: &AppPool) -> bool {
    crate::gates::admission_allowed(pool, None).await
}

/// Durable twin of Go's process-local denylist; read failure kept distinct (#354).
pub async fn revocation(
    pool: &AppPool,
    identity: &PushIdentity,
) -> Result<bool, setjoin_pg::StatementFailure> {
    let (user, iat, jti, family) = (
        identity.user_id(),
        identity.issued_at() as f64,
        identity.token_id(),
        identity.token_family(),
    );
    let Ok(actor) = setjoin_contracts::ids::ActorId::new(user) else {
        return Ok(false);
    };
    let verified = setjoin_pg::mint::user(
        setjoin_pg_mint::AUTHORITY,
        actor,
        setjoin_contracts::ids::Generation(1),
    );
    let rows = pool
        .run_user_read_pipelined(
            &verified,
            "SELECT EXISTS(SELECT 1 FROM session_revocations WHERE user_id=$1 AND expires_at>now() AND ((scope='all' AND not_before>=to_timestamp($2::float8)) OR (scope='jti' AND $3<>'' AND jti=$3) OR (scope='family' AND $4<>'' AND family_id=$4)))",
            &[
                (&user, Type::INT8),
                (&iat, Type::FLOAT8),
                (&jti, Type::TEXT),
                (&family, Type::TEXT),
            ],
        )
        .await?;
    Ok(rows
        .first()
        .and_then(|r| r.try_get::<_, bool>(0).ok())
        .unwrap_or(true))
}
/// Durable twin of Go's process-local denylist; also closes the subscribe race.
pub async fn revoked(pool: &AppPool, identity: &PushIdentity) -> bool {
    revocation(pool, identity).await.unwrap_or(true)
}

impl PushIdentity {
    /// The push batch's own primary mailbox and pre-dispatch state. No client
    /// account ID or HTTP-only admission gate enters this authorization.
    pub async fn command_authorization(&self, pool: &AppPool) -> Option<crate::Authorized> {
        if self.agent {
            return None;
        }
        let user = self.user_id();
        let actor = setjoin_contracts::ids::ActorId::new(user).ok()?;
        let verified_user = setjoin_pg::mint::user(
            setjoin_pg_mint::AUTHORITY,
            actor,
            setjoin_contracts::ids::Generation(1),
        );
        let rows = pool
            .run_user_read_pipelined(
                &verified_user,
                "SELECT m.id,m.jmap_email_state::int8,m.jmap_mailbox_state::int8,\
                 m.jmap_thread_state::int8,m.jmap_tag_state::int8,\
                 floor(extract(epoch FROM u.updated_at))::int8,\
                 mailbox_lifecycle_access_allowed(m.id) \
                 FROM mailboxes m JOIN users u ON u.id=m.user_id \
                 WHERE m.user_id=$1 AND m.is_primary",
                &[(&user, Type::INT8)],
            )
            .await
            .ok()?;
        let row = rows.first()?;
        let mailbox: i64 = row.get(0);
        let mailbox_blocked = row.try_get::<_, Option<bool>>(6).ok().flatten() != Some(true);
        // Wave A FORCE RLS (#546b): calendars and addressbooks require app.current_mailbox_id.
        let mb_id = setjoin_contracts::ids::MailboxId::new(mailbox).ok()?;
        let verified_mb = setjoin_pg::mint::mailbox(
            setjoin_pg_mint::AUTHORITY,
            actor,
            mb_id,
            setjoin_contracts::ids::Generation(1),
        );
        let state_rows = pool
            .run_mailbox_read_pipelined(
                &verified_mb,
                "SELECT coalesce((SELECT max(jmap_state) FROM calendars WHERE mailbox_id=$1),0)::int8,\
                 coalesce((SELECT max(jmap_state) FROM addressbooks WHERE mailbox_id=$1),0)::int8,\
                 coalesce((SELECT max(jmap_state) FROM tasks WHERE mailbox_id=$1),0)::int8",
                &[(&mailbox, Type::INT8)],
            )
            .await
            .ok()?;
        let st = state_rows.first()?;
        let admin = self
            .claims
            .get("admin")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let roles = if admin {
            crate::gates::roles(pool, user).await?
        } else {
            Vec::new()
        };
        let strings = |key: &str| {
            self.claims
                .get(key)
                .and_then(Value::as_array)
                .map(|v| {
                    v.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(crate::Authorized {
            context: crate::AuthContext {
                guest: self.guest,
                user_id: user,
                email: self.text("email").into(),
                mailbox_id: mailbox,
                domain_scope: self.claims.get("domain").and_then(Value::as_i64),
                admin,
                permissions: strings("perms"),
                roles,
                auth_time: self.claims.get("auth_time").and_then(Value::as_i64),
                actor_id: self.act().filter(|&id| id > 0),
                mailbox_blocked,
            },
            state: crate::gates::SessionState {
                email: row.get(1),
                mailbox: row.get(2),
                thread: row.get(3),
                tag: row.get(4),
                calendar: st.get(0),
                contact: st.get(1),
                task: st.get(2),
                identity: row.get(5),
            },
            issued_at: self.issued_at(),
            token_id: self.token_id().into(),
            token_family: self.token_family().into(),
            acr: self.text("acr").into(),
            amr: strings("amr"),
            device_id: self.device_id().into(),
        })
    }
}

impl PushIdentity {
    /// Sealed user-only HTTP authority. Zero denotes an absent mailbox and is
    /// never converted into a MailboxId or used for mailstore operations.
    pub(crate) fn user_authorization(&self) -> Option<crate::Authorized> {
        if !self.guest || self.user_id() <= 0 {
            return None;
        }
        let strings = |key: &str| {
            self.claims
                .get(key)
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_owned)
                        .collect()
                })
                .unwrap_or_default()
        };
        Some(crate::Authorized {
            context: crate::AuthContext {
                guest: true,
                user_id: self.user_id(),
                email: self.text("email").into(),
                mailbox_id: 0,
                domain_scope: self.claims.get("domain").and_then(Value::as_i64),
                admin: self
                    .claims
                    .get("admin")
                    .and_then(Value::as_bool)
                    .unwrap_or(false),
                permissions: strings("perms"),
                roles: Vec::new(),
                auth_time: self.claims.get("auth_time").and_then(Value::as_i64),
                actor_id: self.act().filter(|&id| id > 0),
                mailbox_blocked: false,
            },
            state: crate::gates::SessionState {
                email: 0,
                mailbox: 0,
                thread: 0,
                tag: 0,
                calendar: 0,
                contact: 0,
                task: 0,
                identity: 0,
            },
            issued_at: self.issued_at(),
            token_id: self.token_id().into(),
            token_family: self.token_family().into(),
            acr: self.text("acr").into(),
            amr: strings("amr"),
            device_id: self.device_id().into(),
        })
    }
}

#[cfg(test)]
mod accessor_tests {
    use super::*;
    use serde_json::json;

    fn identity(claims: Value) -> PushIdentity {
        PushIdentity {
            claims: claims.as_object().cloned().unwrap_or_default(),
            guest: true,
            agent: false,
        }
    }

    #[test]
    fn has_act_is_true_for_any_non_null_type() {
        for act in [
            json!(1),
            json!("admin"),
            json!(1.5),
            json!({}),
            json!([]),
            json!(true),
        ] {
            assert!(identity(json!({"act": act.clone()})).has_act(), "act {act}");
        }
        assert!(!identity(json!({"act": null})).has_act());
        assert!(!identity(json!({})).has_act());
    }

    #[test]
    fn has_issued_at_requires_an_integer() {
        assert!(identity(json!({"iat": 12345})).has_issued_at());
        for iat in [json!("12345"), json!(1.5), json!(null), json!({})] {
            assert!(
                !identity(json!({"iat": iat.clone()})).has_issued_at(),
                "iat {iat}"
            );
        }
        assert!(!identity(json!({})).has_issued_at());
    }

    #[test]
    fn from_basic_has_no_expiry_and_no_guest_or_device() {
        let id = PushIdentity::from_basic(42, "alice@example.test");
        assert_eq!(id.user_id(), 42);
        assert_eq!(id.email(), "alice@example.test");
        assert_eq!(id.expires_at(), None);
        assert!(!id.is_guest());
        assert!(!id.has_device_binding());
        assert_eq!(id.act(), None);
        assert_eq!(id.token_id(), "");
        assert_eq!(id.token_family(), "");
        assert_eq!(id.account_type(), "");
        assert_eq!(
            identity(json!({"exp": 1_700_000_000})).expires_at(),
            Some(1_700_000_000)
        );
    }
}

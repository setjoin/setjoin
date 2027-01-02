//! Signed approval-email capability. Identity is sealed after HMAC verification.
use base64::{engine::general_purpose::URL_SAFE, Engine};
use ring::{hkdf, hmac};
use setjoin_authz::principals::{TxFactory, UserPrincipal};
use setjoin_contracts::ids::ActorId;
use setjoin_pg::{CommandOutcome, StatementFailure};
/// Only this derived key can issue or validate approval email capabilities.
#[derive(Clone)]
pub struct LinkKey(hmac::Key);

impl LinkKey {
    pub fn derive(root: &[u8; 32]) -> Result<Self, &'static str> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"setjoin/approval-email/v1").extract(root);
        let info = [b"setjoin/approval-email/signing/hmac-sha256".as_slice()];
        let key = prk
            .expand(&info, hmac::HMAC_SHA256)
            .map_err(|_| "could not derive approval link key")?;
        Ok(Self(key.into()))
    }
}

const VERSION: u8 = 1;
const PURPOSE: &str = "approval-email";

pub(crate) fn supports(consumer: &str) -> bool {
    matches!(
        consumer,
        "mail.external_send" | "mail.group_moderation" | "drive.export" | "drive.share"
    )
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Claims {
    v: u8,
    p: String,
    r: i64,
    a: i64,
    d: String,
    e: i64,
    consumer: String,
    revision: i64,
}

impl Claims {
    fn valid(&self) -> bool {
        self.v == VERSION
            && self.p == PURPOSE
            && self.r > 0
            && self.a > 0
            && self.revision > 0
            && self.e > 0
            && matches!(self.d.as_str(), "approve" | "deny")
            && supports(&self.consumer)
    }
}

pub struct Capability {
    claims: Claims,
}

impl Capability {
    pub fn verify(token: &str, key: &LinkKey, now: i64) -> Option<Self> {
        if token.len() > 1024 {
            return None;
        }
        let (payload, sig) = token.split_once('.')?;
        let sig = URL_SAFE.decode(sig).ok()?;
        hmac::verify(&key.0, payload.as_bytes(), &sig).ok()?;
        let payload = URL_SAFE.decode(payload).ok()?;
        let setjoin_contracts::json::Object(claims) = setjoin_contracts::json::parse_json::<
            setjoin_contracts::json::Object<Claims>,
        >(&payload)
        .ok()?;
        if now >= claims.e || !claims.valid() {
            return None;
        }
        Some(Self { claims })
    }

    pub fn request_id(&self) -> i64 {
        self.claims.r
    }

    pub fn decision(&self) -> &str {
        &self.claims.d
    }

    pub fn consumer(&self) -> &str {
        &self.claims.consumer
    }

    pub fn actor_user_id(&self) -> Option<ActorId> {
        ActorId::new(self.claims.a).ok()
    }

    pub fn bindings(&self) -> [&(dyn tokio_postgres::types::ToSql + Sync); 5] {
        let c = &self.claims;
        [&c.r, &c.a, &c.revision, &c.consumer, &c.e]
    }

    pub fn decision_bindings(&self) -> [&(dyn tokio_postgres::types::ToSql + Sync); 4] {
        let c = &self.claims;
        [&c.r, &c.a, &c.d, &c.e]
    }

    pub async fn decide(
        &self,
        tx_factory: &TxFactory,
        user: &UserPrincipal,
        operation: [u8; 16],
    ) -> CommandOutcome<String, StatementFailure> {
        let contract = match self.consumer() {
            "drive.export" => &crate::sql::EMAIL_DECIDE_DRIVE_EXPORT,
            "drive.share" => &crate::sql::EMAIL_DECIDE_DRIVE_SHARE,
            _ => return CommandOutcome::RolledBack(setjoin_pg::Rejection::Body(crate::invalid())),
        };
        let c = &self.claims;
        let digest = format!("{}:{}:{}:{}", c.r, c.d, c.consumer, c.revision);
        let env = crate::envelope(user, operation, digest.as_bytes());
        tx_factory
            .run_user_write(user, &env, crate::deadline(), async |tx| {
                if user.user().get() != c.a {
                    return Err(crate::invalid());
                }
                for statement in [&crate::sql::EMAIL_LOCK, &crate::sql::EMAIL_REQUEST] {
                    let rows = tx.query_contract(statement, &self.bindings()).await?;
                    require_active(&rows)?;
                }
                let rows = tx
                    .query_contract(contract, &self.decision_bindings())
                    .await?;
                crate::validated_status(crate::result_text(&rows)?, self.decision())
            })
            .await
    }

    pub async fn request(
        &self,
        tx_factory: &TxFactory,
        user: &UserPrincipal,
    ) -> Result<Option<String>, StatementFailure> {
        if user.user().get() != self.claims.a {
            return Err(crate::invalid());
        }
        let rows = tx_factory
            .run_user_read_contract(user, &crate::sql::EMAIL_REQUEST, &self.bindings())
            .await?;
        if rows.is_empty() {
            return Ok(None);
        }
        crate::result_text(&rows).map(Some)
    }
}

pub fn require_active(rows: &[setjoin_pg::Row]) -> Result<(), StatementFailure> {
    if rows.is_empty() {
        return Err(StatementFailure {
            sqlstate: Some("BZ108".into()),
            hint: None,
            message: "inactive approval".into(),
        });
    }
    crate::result_text(rows).map(|_| ())
}

/// Only the notifier issues capabilities from a live database projection.
pub(crate) fn sign(
    request: i64,
    user: i64,
    decision: &str,
    expiry: i64,
    consumer: &str,
    revision: i64,
    key: &LinkKey,
) -> Option<String> {
    let claims = Claims {
        v: VERSION,
        p: PURPOSE.into(),
        r: request,
        a: user,
        d: decision.into(),
        e: expiry,
        consumer: consumer.into(),
        revision,
    };
    if !claims.valid() {
        return None;
    }
    let payload = URL_SAFE.encode(serde_json::to_vec(&claims).ok()?);
    let signature = hmac::sign(&key.0, payload.as_bytes());
    Some(format!("{payload}.{}", URL_SAFE.encode(signature.as_ref())))
}

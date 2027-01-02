//! Push MFA formats. Cryptographic operations stay in audited crates.
use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use p256::elliptic_curve::sec1::ToSec1Point;

/// Frozen authserver derives the browser's public VAPID key at startup.
pub fn vapid_public_key(private: &str) -> Option<String> {
    let bytes = URL_SAFE
        .decode(private.replace(['\r', '\n'], ""))
        .or_else(|_| URL_SAFE_NO_PAD.decode(private.replace(['\r', '\n'], "")))
        .ok()?;
    let secret = p256::SecretKey::from_slice(&bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(secret.public_key().to_sec1_point(false).as_bytes()))
}

/// Reducer JSON is the first row's text column. A missing row, NULL, wrong type or bad JSON
/// rejects the statement instead of panicking.
fn reducer_json(
    rows: &[setjoin_pg::Row],
) -> Result<serde_json::Value, setjoin_pg::StatementFailure> {
    rows.first()
        .and_then(|r| r.try_get::<_, String>(0).ok())
        .and_then(|raw| serde_json::from_str(&raw).ok())
        .ok_or_else(|| setjoin_pg::StatementFailure {
            sqlstate: None,
            hint: None,
            message: "reducer JSON row".into(),
        })
}

/// Password proof and the grant write share one retained transaction and user fence.
pub async fn password_grant(
    exec: &setjoin_pg::AuthDb,
    session: &crate::session::Session,
    password: &str,
    operation: &str,
    target: Option<String>,
) -> setjoin_pg::CommandOutcome<serde_json::Value, setjoin_pg::StatementFailure> {
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{ProvenContract, Type};
    use sha2::{Digest, Sha256};
    let Ok(actor) = ActorId::new(session.user()) else {
        return setjoin_pg::CommandOutcome::Committed(serde_json::json!({"status":"internal"}));
    };
    // Go uses 32 random bytes represented as 64 lower-case hexadecimal digits.
    let (Ok(first), Ok(second)) = (crate::login::random_jti(), crate::login::random_jti()) else {
        return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable);
    };
    let token = format!("{first}{second}");
    let hash = format!("{:x}", Sha256::digest(token.as_bytes()));
    let claims = serde_json::Value::Object(session.claims().clone()).to_string();
    let user = session.user();
    exec.run_user_proof_command_contract(
        actor,
        OperationId(*uuid::Uuid::new_v4().as_bytes()),
        &crate::sql::PUSH_L60,
        &[(&user, Type::INT8), (&claims, Type::TEXT)],
        |rows| {
            let value: serde_json::Value = reducer_json(rows)?;
            if value["status"] != "ready" {
                return Ok(
                    ProvenContract::new(&crate::sql::ECHO_TEXT).bind(value.to_string(), Type::TEXT)
                );
            }
            let valid =
                setjoin_authz::password::verify(value["hash"].as_str().unwrap_or(""), password);
            Ok(ProvenContract::new(&crate::sql::PUSH_L73)
                .bind(user, Type::INT8)
                .bind(claims.clone(), Type::TEXT)
                .bind(operation.to_owned(), Type::TEXT)
                .bind(target, Type::TEXT)
                .bind(hash, Type::TEXT)
                .bind(valid, Type::BOOL))
        },
        |rows| {
            let mut value: serde_json::Value = reducer_json(rows)?;
            if value["status"] == "issued" {
                value["token"] = serde_json::json!(token);
            }
            Ok(value)
        },
    )
    .await
}

/// TOTP proof and the grant write share one retained transaction and user fence.
pub async fn totp_grant(
    exec: &setjoin_pg::AuthDb,
    session: &crate::session::Session,
    code: &str,
    operation: &str,
    target: Option<String>,
) -> setjoin_pg::CommandOutcome<serde_json::Value, setjoin_pg::StatementFailure> {
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{ProvenContract, Type};
    use sha2::{Digest, Sha256};
    let Ok(actor) = ActorId::new(session.user()) else {
        return setjoin_pg::CommandOutcome::Committed(serde_json::json!({"status":"internal"}));
    };
    // Go uses 32 random bytes represented as 64 lower-case hexadecimal digits.
    let (Ok(first), Ok(second)) = (crate::login::random_jti(), crate::login::random_jti()) else {
        return setjoin_pg::CommandOutcome::RolledBack(setjoin_pg::Rejection::Unavailable);
    };
    let token = format!("{first}{second}");
    let hash = format!("{:x}", Sha256::digest(token.as_bytes()));
    let claims = serde_json::Value::Object(session.claims().clone()).to_string();
    let user = session.user();
    exec.run_user_proof_command_contract(
        actor,
        OperationId(*uuid::Uuid::new_v4().as_bytes()),
        &crate::sql::PUSH_L123,
        &[(&user, Type::INT8), (&claims, Type::TEXT)],
        |rows| {
            let value: serde_json::Value = reducer_json(rows)?;
            if value["status"] != "ready" {
                return Ok(
                    ProvenContract::new(&crate::sql::ECHO_TEXT).bind(value.to_string(), Type::TEXT)
                );
            }
            let now = crate::totp::unix_seconds(std::time::SystemTime::now())?;
            let proof = crate::totp::counter_proof(code, crate::totp::ready_secret(&value)?, now);
            let counter = proof.as_ref().map(|p| p.0);
            let factor = proof.map(|p| p.1);
            let valid = counter.is_some();
            Ok(ProvenContract::new(&crate::sql::PUSH_L140)
                .bind(user, Type::INT8)
                .bind(claims.clone(), Type::TEXT)
                .bind(operation.to_owned(), Type::TEXT)
                .bind(target, Type::TEXT)
                .bind(hash, Type::TEXT)
                .bind(valid, Type::BOOL)
                .bind(counter, Type::INT8)
                .bind(factor, Type::BYTEA))
        },
        |rows| {
            let mut value: serde_json::Value = reducer_json(rows)?;
            if value["status"] == "issued" {
                value["token"] = serde_json::json!(token);
            }
            Ok(value)
        },
    )
    .await
}

/// Recovery code generation consumes the proved tuple before hashing, in one transaction.
pub async fn generate_backups(
    exec: &setjoin_pg::AuthDb,
    session: &crate::session::Session,
    proof: &str,
    ip: &str,
) -> setjoin_pg::CommandOutcome<serde_json::Value, setjoin_pg::StatementFailure> {
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{CommandOutcome, ProvenContract, Rejection, StatementFailure, Type};
    use sha2::{Digest, Sha256};
    let failure = || StatementFailure {
        sqlstate: None,
        hint: Some("backup_generation_failed".into()),
        message: "backup code generation failed".into(),
    };
    let Ok(actor) = ActorId::new(session.user()) else {
        return CommandOutcome::Committed(serde_json::json!({"status":"internal"}));
    };
    let user = session.user();
    let claims = serde_json::Value::Object(session.claims().clone()).to_string();
    let hash = (!proof.is_empty()).then(|| format!("{:x}", Sha256::digest(proof.as_bytes())));
    let generated = std::sync::Mutex::new(Vec::<String>::new());
    let slot = &generated;
    let ready = std::sync::atomic::AtomicBool::new(false);
    let stage = &ready;
    let outcome = exec
        .run_user_async_proof_command_contract_with_tail(
            actor,
            OperationId(*uuid::Uuid::new_v4().as_bytes()),
            &crate::sql::PUSH_L191,
            &[
                (&user, Type::INT8),
                (&claims, Type::TEXT),
                (&hash, Type::TEXT),
            ],
            |rows| {
                let parsed = reducer_json(rows);
                async move {
                    let value: serde_json::Value = parsed?;
                    if value["status"] != "ready" {
                        return Ok(ProvenContract::new(&crate::sql::ECHO_TEXT)
                            .bind(value.to_string(), Type::TEXT));
                    }
                    stage.store(true, std::sync::atomic::Ordering::Relaxed);
                    let (codes, hashes) = tokio::task::spawn_blocking(|| -> Result<_, ()> {
                        use ring::rand::SecureRandom;
                        let mut codes = Vec::with_capacity(10);
                        let mut hashes = Vec::with_capacity(10);
                        for _ in 0..10 {
                            let mut bytes = [0; 4];
                            ring::rand::SystemRandom::new()
                                .fill(&mut bytes)
                                .map_err(|_| ())?;
                            let code = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
                            let hash = bcrypt::hash_with_result(&code, 10)
                                .map_err(|_| ())?
                                .format_for_version(bcrypt::Version::TwoA);
                            codes.push(code);
                            hashes.push(hash);
                        }
                        Ok((codes, hashes))
                    })
                    .await
                    .map_err(|_| failure())?
                    .map_err(|_| failure())?;
                    *slot.lock().unwrap() = codes;
                    Ok(ProvenContract::new(&crate::sql::PUSH_L204)
                        .bind(user, Type::INT8)
                        .bind(hashes, Type::TEXT_ARRAY)
                        .bind(ip.to_owned(), Type::TEXT))
                }
            },
            |rows| {
                let mut value: serde_json::Value = reducer_json(rows)?;
                if value["status"] == "generated" {
                    value["codes"] = serde_json::json!(*generated.lock().unwrap());
                }
                Ok(value)
            },
            |_| async {},
        )
        .await;
    match outcome {
        CommandOutcome::RolledBack(_) if ready.load(std::sync::atomic::Ordering::Relaxed) => {
            CommandOutcome::RolledBack(Rejection::Statement(failure()))
        }
        other => other,
    }
}

/// Frozen backup-code CAS: read/verify independently, then atomically claim the owned hash.
pub async fn consume_backup(
    exec: &setjoin_pg::AuthDb,
    pending: &crate::session::Session,
    code: &str,
) -> setjoin_pg::CommandOutcome<bool, setjoin_pg::StatementFailure> {
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{CommandOutcome, Rejection, StatementFailure, Type};
    let Ok(actor) = ActorId::new(pending.user()) else {
        return CommandOutcome::RolledBack(Rejection::Unavailable);
    };
    let rows = match exec
        .read_user_scoped_contract(
            actor,
            &crate::sql::PUSH_L231,
            &[(&pending.user(), Type::INT8)],
        )
        .await
    {
        Ok(rows) => rows,
        Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
    };
    let Some(row) = rows.first() else {
        return CommandOutcome::RolledBack(Rejection::Unavailable);
    };
    let hashes: Option<Vec<String>> = match row.try_get(0) {
        Ok(hashes) => hashes,
        Err(_) => {
            return CommandOutcome::RolledBack(Rejection::Statement(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "backup codes row".into(),
            }))
        }
    };
    let code = code.to_owned();
    let matched = tokio::task::spawn_blocking(move || {
        hashes
            .unwrap_or_default()
            .into_iter()
            .find(|hash| bcrypt::verify(&code, hash).unwrap_or(false))
    })
    .await;
    let hash = match matched {
        Ok(Some(hash)) => hash,
        Ok(None) => return CommandOutcome::Committed(false),
        Err(_) => {
            return CommandOutcome::RolledBack(Rejection::Statement(StatementFailure {
                sqlstate: None,
                hint: None,
                message: "backup verification unavailable".into(),
            }))
        }
    };
    exec.run_user_command_contract(
        actor,
        OperationId(*uuid::Uuid::new_v4().as_bytes()),
        &crate::sql::PUSH_L276,
        &[(&pending.user(), Type::INT8), (&hash, Type::TEXT)],
        |rows| Ok(!rows.is_empty()),
    )
    .await
}

/// Frozen native device key admission: hex, then uncompressed on-curve P-256.
pub fn native_key(text: &str) -> Result<Vec<u8>, &'static str> {
    if text.is_empty() {
        return Err("device_public_key is required for native providers");
    }
    let bytes = data_encoding::HEXLOWER_PERMISSIVE
        .decode(text.as_bytes())
        .map_err(|_| "device_public_key must be hex-encoded")?;
    if bytes.len() != 65 || bytes[0] != 4 || p256::PublicKey::from_sec1_bytes(&bytes).is_err() {
        return Err("device_public_key must be an uncompressed P-256 public key");
    }
    Ok(bytes)
}
/// The sealed access proof alone supplies the native approval-device owner.
#[allow(clippy::too_many_arguments)]
pub async fn register_native(
    exec: &setjoin_pg::AuthDb,
    proof: &crate::issuance::SessionProof,
    token: &str,
    provider: &str,
    delivery_token: &str,
    key: Vec<u8>,
    name: &str,
    ip: &str,
) -> setjoin_pg::CommandOutcome<serde_json::Value, setjoin_pg::StatementFailure> {
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{CommandOutcome, Type};
    use sha2::{Digest, Sha256};
    let user = proof.user();
    let actor = ActorId::new(user).expect("sealed session");
    let claims = serde_json::Value::Object(proof.claims().clone()).to_string();
    let hash = format!("{:x}", Sha256::digest(token.as_bytes()));
    let outcome = exec
        .run_user_command_contract(
            actor,
            OperationId(*uuid::Uuid::new_v4().as_bytes()),
            &crate::sql::PUSH_L320,
            &[
                (&user, Type::INT8),
                (&claims, Type::TEXT),
                (&hash, Type::TEXT),
                (&provider, Type::TEXT),
                (&delivery_token, Type::TEXT),
                (&key, Type::BYTEA),
                (&name, Type::TEXT),
                (&ip, Type::TEXT),
            ],
            reducer_json,
        )
        .await;
    if let CommandOutcome::Committed(value) = &outcome {
        if value["status"] == "reauth" {
            let notes =
                if value["notes"] == "possession proof refused: proving factor no longer live" {
                    "possession proof refused: proving factor no longer live"
                } else {
                    "native device register without a valid possession proof"
                };
            let action = "mfa_reauth_refused";
            let _ = exec
                .run_user_command_contract(
                    actor,
                    OperationId(*uuid::Uuid::new_v4().as_bytes()),
                    &crate::sql::ADMIN_AUDIT_WRITE_USER,
                    &[
                        (&user, Type::INT8),
                        (&ip, Type::TEXT),
                        (&action, Type::TEXT),
                        (&notes, Type::TEXT),
                    ],
                    |_| Ok(()),
                )
                .await;
        }
    }
    outcome
}

/// An approved nonce can be harvested only by its exact initiating signed token.
/// The claim commits independently before session issuance, as frozen Go does.
pub async fn harvest(
    exec: &setjoin_pg::AuthDb,
    pending: &crate::session::Session,
    nonce: &str,
    token: &str,
) -> setjoin_pg::CommandOutcome<bool, setjoin_pg::StatementFailure> {
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{CommandOutcome, Rejection, StatementFailure, Type};
    let user = pending.user();
    let approved = exec
        .read_contract(
            &crate::sql::PUSH_L365,
            &[(&nonce, Type::TEXT), (&user, Type::INT8)],
        )
        .await;
    // A query error or no row is not approved; an unreadable flag is a statement failure.
    let approved = match approved {
        Ok(rows) => match rows.first().map(|r| r.try_get::<_, bool>(0)) {
            Some(Ok(flag)) => flag,
            Some(Err(_)) => {
                return CommandOutcome::RolledBack(Rejection::Statement(StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "push approval row".into(),
                }))
            }
            None => false,
        },
        Err(_) => false,
    };
    if !approved {
        return CommandOutcome::Committed(false);
    }
    exec.run_user_command_contract(
        ActorId::new(user).expect("signed pending principal"),
        OperationId(*uuid::Uuid::new_v4().as_bytes()),
        &crate::sql::PUSH_L389,
        &[
            (&nonce, Type::TEXT),
            (&user, Type::INT8),
            (&token, Type::TEXT),
        ],
        |rows| Ok(!rows.is_empty()),
    )
    .await
}

/// Go preserves the pending AMR, appends the completed factors, then legacy pwd.
pub fn approval_factors(pending: &crate::session::Session) -> Vec<String> {
    let mut factors = pending
        .claims()
        .get("amr")
        .and_then(serde_json::Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(serde_json::Value::as_str)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let legacy = factors.is_empty();
    factors.extend(["swk".into(), "user".into()]);
    if legacy {
        factors.push("pwd".into());
    }
    factors
}

pub struct Approval {
    pub nonce: String,
    pub code: String,
    pub device: i64,
    pub decision: String,
    pub issued: i64,
    pub expires: i64,
    pub signature: String,
}
impl Approval {
    pub fn nonce_bytes(&self) -> Option<Vec<u8>> {
        data_encoding::HEXLOWER_PERMISSIVE
            .decode(self.nonce.as_bytes())
            .ok()
            .filter(|b| b.len() == 32)
    }
    pub fn canonical(&self, user: i64, session: &str) -> Vec<u8> {
        serde_json::json!({"code":self.code,"decision":self.decision,"device_id":self.device,"expires_at":self.expires,"issued_at":self.issued,"nonce":self.nonce,"protocol":"setjoin.push-approval.v1","session_id":session,"user_id":user}).to_string().replace('&',"\\u0026").replace('<',"\\u003c").replace('>',"\\u003e").replace('\u{2028}',"\\u2028").replace('\u{2029}',"\\u2029").into_bytes()
    }
}
pub fn verify_approval(key: &[u8], canonical: &[u8], signature: &str) -> bool {
    use base64::{
        alphabet,
        engine::{general_purpose::GeneralPurpose, DecodePaddingMode, GeneralPurposeConfig},
    };
    if key.len() != 65 || key[0] != 4 {
        return false;
    }
    let codec = GeneralPurpose::new(
        &alphabet::URL_SAFE,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::RequireNone)
            .with_decode_allow_trailing_bits(true),
    );
    let Ok(raw) = codec.decode(signature.replace(['\r', '\n'], "")) else {
        return false;
    };
    raw.len() == 64
        && ring::signature::UnparsedPublicKey::new(&ring::signature::ECDSA_P256_SHA256_FIXED, key)
            .verify(canonical, &raw)
            .is_ok()
}
/// Go's MFAApprove decision (device.go:307-345) over the locked reducer row. A missing or
/// mistyped `failures`, `expires`, `code`, `session` or hex `key` is Go's failed Scan: a uniform
/// "invalid" with no burn, failure count or approval, never zero failures (#455).
fn approval_result(
    value: &serde_json::Value,
    assertion: &Approval,
    user: i64,
    now: i64,
) -> &'static str {
    use subtle::ConstantTimeEq;
    let (Some(failures), Some(expires), Some(code), Some(session), Some(key)) = (
        value["failures"].as_i64(),
        value["expires"].as_i64(),
        value["code"].as_str(),
        value["session"].as_str(),
        value["key"]
            .as_str()
            .and_then(|k| data_encoding::HEXLOWER_PERMISSIVE.decode(k.as_bytes()).ok()),
    ) else {
        return "invalid";
    };
    // A negative count would grant extra guesses before the burn: uniform invalid, unevaluated.
    if failures < 0 {
        return "invalid";
    }
    if failures >= 3 {
        "burn"
    } else if assertion.decision != "approve"
        || code.len() != 2
        || !code.bytes().all(|b| b.is_ascii_digit())
        || assertion.issued < now.saturating_sub(120)
        || assertion.issued > now.saturating_add(30)
        || assertion.expires <= now
        || assertion.expires > expires
        || assertion
            .expires
            .checked_sub(assertion.issued)
            .is_none_or(|d| !(1..=120).contains(&d))
        || !verify_approval(
            &key,
            &assertion.canonical(user, session),
            &assertion.signature,
        )
    {
        "invalid"
    } else if !bool::from(code.as_bytes().ct_eq(assertion.code.as_bytes())) {
        "wrong"
    } else {
        "accepted"
    }
}

/// Preauth capability lookup resolves a possible owner only; the locked callback
/// authenticates the device signature before the reducer can approve any row.
pub async fn approve(
    exec: &setjoin_pg::AuthDb,
    assertion: &Approval,
) -> setjoin_pg::CommandOutcome<String, setjoin_pg::StatementFailure> {
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{CommandOutcome, ProvenContract, Type};
    let invalid = || CommandOutcome::Committed("invalid".to_owned());
    let Some(nonce) = assertion.nonce_bytes() else {
        return invalid();
    };
    let rows = exec
        .read_contract(
            &crate::sql::PUSH_L508,
            &[(&nonce, Type::BYTEA), (&assertion.device, Type::INT8)],
        )
        .await;
    let Some(user) = rows
        .ok()
        .and_then(|r| r.first().and_then(|r| r.try_get::<_, i64>(0).ok()))
    else {
        return invalid();
    };
    let Ok(actor) = ActorId::new(user) else {
        return invalid();
    };
    exec.run_user_proof_command_contract(
        actor,
        OperationId(*uuid::Uuid::new_v4().as_bytes()),
        &crate::sql::PUSH_L525,
        &[
            (&user, Type::INT8),
            (&nonce, Type::BYTEA),
            (&assertion.device, Type::INT8),
        ],
        |rows| {
            let value: serde_json::Value = reducer_json(rows)?;
            if value["status"] != "ready" {
                return Ok(ProvenContract::new(&crate::sql::ECHO_TEXT)
                    .bind("invalid".to_owned(), Type::TEXT));
            }
            let id = value["id"]
                .as_i64()
                .ok_or_else(|| setjoin_pg::StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "reducer challenge id".into(),
                })?;
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as i64;
            let result = approval_result(&value, assertion, user, now);
            Ok(ProvenContract::new(&crate::sql::PUSH_L544)
                .bind(user, Type::INT8)
                .bind(id, Type::INT8)
                .bind(result.to_owned(), Type::TEXT))
        },
        |rows| {
            rows.first()
                .and_then(|r| r.try_get::<_, String>(0).ok())
                .ok_or_else(|| setjoin_pg::StatementFailure {
                    sqlstate: None,
                    hint: None,
                    message: "push approval finish row".into(),
                })
        },
    )
    .await
}

/// Go's process-local fixed-window ten-events/five-minutes budget.
#[derive(Default)]
pub struct IpBudget(std::sync::Mutex<std::collections::HashMap<String, (std::time::Instant, u32)>>);
impl IpBudget {
    pub fn allow(&self, ip: &str) -> bool {
        if ip.is_empty() {
            return true;
        }
        let now = std::time::Instant::now();
        let window = std::time::Duration::from_secs(300);
        let mut hits = self.0.lock().expect("IP budget lock");
        if let Some((start, count)) = hits.get_mut(ip) {
            if now.duration_since(*start) < window {
                if *count >= 10 {
                    return false;
                }
                *count += 1;
                return true;
            }
        }
        hits.retain(|_, (start, _)| now.duration_since(*start) < window);
        hits.insert(ip.to_owned(), (now, 1));
        true
    }
}
pub struct Challenge {
    pub(super) user: i64,
    pub(super) code: String,
    pub(super) nonce: String,
    pub(super) session: String,
    pub(super) expires: i64,
}
impl Challenge {
    pub fn nonce(&self) -> &str {
        &self.nonce
    }
}
pub enum Generated {
    Limited,
    Created(Challenge),
}
/// Only a signed pending principal or a proved password can mint a login challenge.
pub async fn generate_pending(
    exec: &setjoin_pg::AuthDb,
    pending: &crate::session::Session,
    token: &str,
) -> setjoin_pg::CommandOutcome<Generated, setjoin_pg::StatementFailure> {
    generate_for(exec, pending.user(), token).await
}
pub async fn generate_login(
    exec: &setjoin_pg::AuthDb,
    proof: &crate::login::PasswordProof,
    token: &str,
) -> setjoin_pg::CommandOutcome<Generated, setjoin_pg::StatementFailure> {
    generate_for(exec, proof.user(), token).await
}
pub(super) async fn generate_for(
    exec: &setjoin_pg::AuthDb,
    user: i64,
    session: &str,
) -> setjoin_pg::CommandOutcome<Generated, setjoin_pg::StatementFailure> {
    use rand::{Rng, RngExt, SeedableRng};
    use setjoin_contracts::ids::{ActorId, OperationId};
    use setjoin_pg::{CommandOutcome, Rejection, Type};
    // These are separate transactions in frozen Go; do not invent serialization.
    let count = exec
        .read_contract(&crate::sql::PUSH_L628, &[(&user, Type::INT8)])
        .await;
    let count = match count {
        Ok(rows) => match rows.first().and_then(|r| r.try_get::<_, i64>(0).ok()) {
            Some(count) => count,
            None => {
                return CommandOutcome::RolledBack(Rejection::Statement(
                    setjoin_pg::StatementFailure {
                        sqlstate: None,
                        hint: None,
                        message: "push challenge count row".into(),
                    },
                ))
            }
        },
        Err(e) => return CommandOutcome::RolledBack(Rejection::Statement(e)),
    };
    if count >= 3 {
        return CommandOutcome::Committed(Generated::Limited);
    }
    let Ok(mut rng) = rand::rngs::StdRng::try_from_rng(&mut rand::rngs::SysRng) else {
        return CommandOutcome::RolledBack(Rejection::Unavailable);
    };
    let code = format!("{:02}", rng.random_range(0u32..100));
    let mut nonce = [0u8; 32];
    rng.fill_bytes(&mut nonce);
    let hex = data_encoding::HEXLOWER.encode(&nonce);
    let deadline = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
        + 120.;
    let Ok(actor) = ActorId::new(user) else {
        return CommandOutcome::RolledBack(Rejection::Unavailable);
    };
    let result = exec
        .run_user_command_contract(
            actor,
            OperationId(*uuid::Uuid::new_v4().as_bytes()),
            &crate::sql::PUSH_L666,
            &[
                (&user, Type::INT8),
                (&code, Type::TEXT),
                (&nonce.as_slice(), Type::BYTEA),
                (&session, Type::TEXT),
                (&deadline, Type::FLOAT8),
            ],
            |_| Ok(()),
        )
        .await;
    match result {
        CommandOutcome::Committed(()) => CommandOutcome::Committed(Generated::Created(Challenge {
            user,
            code,
            nonce: hex,
            session: session.to_owned(),
            expires: deadline as i64,
        })),
        CommandOutcome::Unknown { operation } => CommandOutcome::Unknown { operation },
        CommandOutcome::RolledBack(e) => CommandOutcome::RolledBack(e),
    }
}

#[cfg(test)]
mod fail_closed_455 {
    //! #455: an unreadable failure count, key, code, session or expiry is Go's failed Scan
    //! ("invalid"), never zero failures; the three-strike burn holds at the boundary.
    use super::{approval_result, Approval};
    use base64::Engine;
    use ring::signature::{EcdsaKeyPair, KeyPair, ECDSA_P256_SHA256_FIXED_SIGNING};
    use serde_json::{json, Value};
    const NOW: i64 = 1_800_000_000;
    const USER: i64 = 7;

    fn signed() -> (Approval, String) {
        signed_window(NOW, NOW + 60)
    }
    fn signed_window(issued: i64, expires: i64) -> (Approval, String) {
        signed_assertion(issued, expires, "approve", "42")
    }
    fn signed_assertion(
        issued: i64,
        expires: i64,
        decision: &str,
        code: &str,
    ) -> (Approval, String) {
        let rng = ring::rand::SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        let mut a = Approval {
            nonce: "11".repeat(32),
            code: code.into(),
            device: 9,
            decision: decision.into(),
            issued,
            expires,
            signature: String::new(),
        };
        let signature = pair.sign(&rng, &a.canonical(USER, "session")).unwrap();
        a.signature = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(signature.as_ref());
        (
            a,
            data_encoding::HEXLOWER.encode(pair.public_key().as_ref()),
        )
    }
    fn row(key: &str) -> Value {
        json!({"status":"ready","id":1,"user":USER,"code":"42","session":"session","expires":NOW+120,"failures":0,"key":key})
    }

    #[test]
    fn signed_approval_requires_explicit_consent_and_a_two_digit_challenge() {
        for (decision, code, expected) in [
            ("approve", "07", "accepted"),
            ("deny", "07", "invalid"),
            ("", "07", "invalid"),
            ("approve", "", "invalid"),
            ("approve", "7", "invalid"),
            ("approve", "ab", "invalid"),
        ] {
            let (a, key) = signed_assertion(NOW, NOW + 60, decision, code);
            let mut challenge = row(&key);
            challenge["code"] = json!(code);
            assert_eq!(approval_result(&challenge, &a, USER, NOW), expected);
        }
    }

    #[test]
    fn approval_skew_never_admits_an_empty_or_reversed_lifetime() {
        for (issued, expires, expected) in [
            (NOW + 30, NOW + 30, "invalid"),
            (NOW + 30, NOW + 29, "invalid"),
            (NOW + 30, NOW + 31, "accepted"),
            (NOW + 31, NOW + 32, "invalid"),
            (NOW, NOW + 120, "accepted"),
            (NOW - 1, NOW + 120, "invalid"),
        ] {
            let (a, key) = signed_window(issued, expires);
            assert_eq!(approval_result(&row(&key), &a, USER, NOW), expected);
        }
    }

    #[test]
    fn three_strike_boundary() {
        let (a, key) = signed();
        let mut r = row(&key);
        assert_eq!(approval_result(&r, &a, USER, NOW), "accepted");
        r["failures"] = json!(2);
        assert_eq!(
            approval_result(&r, &a, USER, NOW),
            "accepted",
            "two strikes still allow the right code"
        );
        r["code"] = json!("43");
        assert_eq!(
            approval_result(&r, &a, USER, NOW),
            "wrong",
            "the third wrong answer is counted (the reducer burns at 3)"
        );
        r["code"] = json!("42");
        r["failures"] = json!(3);
        assert_eq!(
            approval_result(&r, &a, USER, NOW),
            "burn",
            "three strikes burn even the right code"
        );
        r["failures"] = json!(-1);
        assert_eq!(
            approval_result(&r, &a, USER, NOW),
            "invalid",
            "a negative count is never a fresh challenge"
        );
    }

    #[test]
    fn unreadable_values_are_invalid_never_zero_failures() {
        let (a, key) = signed();
        for (field, bad) in [
            ("failures", Value::Null),
            ("failures", json!("0")),
            ("failures", json!(0.5)),
            ("expires", Value::Null),
            ("code", Value::Null),
            ("session", Value::Null),
            ("key", Value::Null),
            ("key", json!("zz")),
            ("key", json!(7)),
        ] {
            let mut r = row(&key);
            r[field] = bad.clone();
            assert_eq!(
                approval_result(&r, &a, USER, NOW),
                "invalid",
                "{field}={bad}"
            );
            r.as_object_mut().unwrap().remove(field);
            assert_eq!(
                approval_result(&r, &a, USER, NOW),
                "invalid",
                "{field} missing"
            );
        }
        let mut r = row("");
        assert_eq!(
            approval_result(&r, &a, USER, NOW),
            "invalid",
            "an empty key verifies nothing"
        );
        r["failures"] = json!(3);
        assert_eq!(
            approval_result(&r, &a, USER, NOW),
            "burn",
            "Go order: the burn precedes the signature check"
        );
    }
}

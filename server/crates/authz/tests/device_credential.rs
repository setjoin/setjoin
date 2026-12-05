use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use hmac::{Hmac, Mac};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use serde_json::json;
use setjoin_authz::{
    device::{DeviceRequest, DeviceResolver},
    es256::VerifyingKey,
    runtime::Proof,
    token::KeySource,
};
use setjoin_config_secret::{seal_column, CryptoProfile};
use setjoin_conformance::{
    fixture,
    harness::{BoxError, Db},
};
use setjoin_pg::ScopedExecutor;
use sha2::{Digest, Sha256};

const MASTER_SECRET: &[u8] = b"authzgates-test-master-secret-32";

struct TestKeys(VerifyingKey);
impl KeySource for TestKeys {
    async fn key(&self, kid: &str) -> Option<VerifyingKey> {
        (kid == "es256-device-test").then_some(self.0)
    }
}

fn es256_keys_and_token(uid: i64) -> (TestKeys, String) {
    let sk = SigningKey::from_slice(&[9u8; 32]).unwrap();
    let vk = VerifyingKey::from_sec1(sk.verifying_key().to_sec1_point(false).as_bytes()).unwrap();
    let h = URL_SAFE_NO_PAD.encode(r#"{"alg":"ES256","kid":"es256-device-test","typ":"JWT"}"#);
    let p = URL_SAFE_NO_PAD.encode(
        json!({"uid":uid,"typ":"access","iat":1700000000,"exp":4102444800i64,"iss":"mailserver","aud":["mailserver-gateway"]}).to_string(),
    );
    let sig: Signature = sk.sign(format!("{h}.{p}").as_bytes());
    (TestKeys(vk), format!("{h}.{p}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes())))
}

#[tokio::test]
async fn device_proof_binds_the_body_and_consumes_nonce_once() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("authzgates-device-proof") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "authzgates-proof").await?;
    let enc = seal_column(b"fixture-device-secret", MASTER_SECRET, CryptoProfile::Standard)?;
    let device: i64 = owner
        .query_one(
            "INSERT INTO devices(user_id,fingerprint,hmac_secret_enc,hmac_secret_key_id,enroll_state) VALUES($1,'authzgates-proof',$2,'v1','approved') RETURNING id",
            &[&a.user, &enc],
        )
        .await?
        .get(0);
    let (keys, token) = es256_keys_and_token(a.user);
    let proof = Proof::verify(&token, "mailserver", 1_800_000_000.0, &keys, false)
        .await
        .unwrap();
    let exec =
        ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2).map_err(|e| e.0)?;
    let resolver = DeviceResolver::new(
        exec,
        b"authzgates-test-master-secret-32".to_vec(),
        CryptoProfile::Standard,
    );
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .to_string();
    let hash = format!("{:x}", Sha256::digest(b"payload"));
    let challenge = format!("{device}:{timestamp}:POST:/x?query=1:{hash}:fixture-nonce");
    let mut mac = Hmac::<Sha256>::new_from_slice(b"fixture-device-secret").unwrap();
    mac.update(challenge.as_bytes());
    let signature = format!("{:x}", mac.finalize().into_bytes());
    let mut headers = hyper::HeaderMap::new();
    for (k, v) in [
        ("x-device-id", device.to_string()),
        ("x-device-timestamp", timestamp),
        ("x-device-body-sha256", hash),
        ("x-device-nonce", "fixture-nonce".into()),
        ("x-device-hmac", signature),
    ] {
        headers.insert(
            hyper::header::HeaderName::from_bytes(k.as_bytes())?,
            v.parse()?,
        );
    }
    let result = async {
        let bad = resolver
            .resolve(
                &proof,
                DeviceRequest {
                    headers: &headers,
                    method: "POST",
                    uri: "/x?query=1",
                    body: b"substituted",
                },
            )
            .await;
        if bad.bound {
            return Err("substituted request body authenticated".into());
        }
        let first = resolver
            .resolve(
                &proof,
                DeviceRequest {
                    headers: &headers,
                    method: "POST",
                    uri: "/x?query=1",
                    body: b"payload",
                },
            )
            .await;
        if !first.bound || first.enroll_state != "approved" {
            return Err(format!("valid device rejected: {first:?}").into());
        }
        let replay = resolver
            .resolve(
                &proof,
                DeviceRequest {
                    headers: &headers,
                    method: "POST",
                    uri: "/x?query=1",
                    body: b"payload",
                },
            )
            .await;
        if replay.bound {
            return Err("single-use proof replay authenticated".into());
        }
        Ok::<_, BoxError>(())
    }
    .await;
    owner
        .execute(
            "DELETE FROM devices WHERE id=$1 AND user_id=$2",
            &[&device, &a.user],
        )
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

/// Owner-approved security fix 2026-11-05 (#499): a foreign caller's request for
/// someone else's device is refused BEFORE the single-use nonce is consumed.
#[tokio::test]
async fn foreign_device_request_does_not_burn_the_owners_nonce() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("secfix3-device-nonce") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "secfix3-nonce-a").await?;
    let b = fixture::account(&owner, "secfix3-nonce-b").await?;
    let enc = seal_column(b"fixture-device-secret", MASTER_SECRET, CryptoProfile::Standard)?;
    let device: i64 = owner
        .query_one(
            "INSERT INTO devices(user_id,fingerprint,hmac_secret_enc,hmac_secret_key_id,enroll_state) VALUES($1,'secfix3-nonce',$2,'v1','approved') RETURNING id",
            &[&a.user, &enc],
        )
        .await?
        .get(0);
    let proof_for = |uid: i64| {
        let (keys, token) = es256_keys_and_token(uid);
        async move {
            Proof::verify(&token, "mailserver", 1_800_000_000.0, &keys, false)
                .await
                .unwrap()
        }
    };
    let (pa, pb) = (proof_for(a.user).await, proof_for(b.user).await);
    let exec =
        ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2).map_err(|e| e.0)?;
    let worker_dsn = std::env::var("DB_WORKER_DSN")
        .ok()
        .filter(|v| !v.is_empty())
        .unwrap_or_else(|| db.dsn.clone());
    let worker = ScopedExecutor::from_dsn(&worker_dsn, 2).map_err(|e| e.0)?;
    let resolver = DeviceResolver::new(
        exec,
        b"authzgates-test-master-secret-32".to_vec(),
        CryptoProfile::Standard,
    )
    .with_worker(worker);
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .to_string();
    let hash = format!("{:x}", Sha256::digest(b"payload"));
    let challenge = format!("{device}:{timestamp}:POST:/x:{hash}:secfix3-nonce");
    let mut mac = Hmac::<Sha256>::new_from_slice(b"fixture-device-secret").unwrap();
    mac.update(challenge.as_bytes());
    let signature = format!("{:x}", mac.finalize().into_bytes());
    let mut headers = hyper::HeaderMap::new();
    for (k, v) in [
        ("x-device-id", device.to_string()),
        ("x-device-timestamp", timestamp),
        ("x-device-body-sha256", hash),
        ("x-device-nonce", "secfix3-nonce".into()),
        ("x-device-hmac", signature),
    ] {
        headers.insert(
            hyper::header::HeaderName::from_bytes(k.as_bytes())?,
            v.parse()?,
        );
    }
    let request = || DeviceRequest {
        headers: &headers,
        method: "POST",
        uri: "/x",
        body: b"payload",
    };
    let foreign = resolver.resolve(&pb, request()).await;
    let owned = resolver.resolve(&pa, request()).await;
    owner
        .execute(
            "DELETE FROM device_auth_nonces WHERE device_id=$1",
            &[&device],
        )
        .await
        .ok();
    owner
        .execute("DELETE FROM devices WHERE id=$1", &[&device])
        .await?;
    fixture::remove(&owner, &a).await?;
    fixture::remove(&owner, &b).await?;
    assert!(
        !foreign.bound,
        "foreign caller must not be bound to the device"
    );
    assert!(
        owned.bound,
        "the owner's nonce was burned by the foreign request: {owned:?}"
    );
    Ok(())
}

/// #758: unsealed device rows (plaintext `hmac_secret` only, `hmac_secret_enc IS NULL`)
/// MUST fail closed with zero DB writes (no lazy re-seal).
#[tokio::test]
async fn unsealed_plaintext_device_secret_fails_closed_without_db_writes() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("zero-legacy-device-unsealed") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "zero-legacy-dev").await?;
    let device: i64 = owner
        .query_one(
            "INSERT INTO devices(user_id,fingerprint,hmac_secret,enroll_state) VALUES($1,'zero-legacy-dev','fixture-device-secret','approved') RETURNING id",
            &[&a.user],
        )
        .await?
        .get(0);
    let (keys, token) = es256_keys_and_token(a.user);
    let proof = Proof::verify(&token, "mailserver", 1_800_000_000.0, &keys, false)
        .await
        .unwrap();
    let app = db
        .app
        .as_deref()
        .ok_or("DB_APP_DSN is required for the app-RLS case")?;
    let exec = ScopedExecutor::from_dsn(app, 2).map_err(|e| e.0)?;
    let resolver = DeviceResolver::new(
        exec,
        MASTER_SECRET.to_vec(),
        CryptoProfile::Standard,
    );
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .to_string();
    let hash = format!("{:x}", Sha256::digest(b"payload"));
    let challenge = format!("{device}:{timestamp}:POST:/x?query=1:{hash}:unsealed-nonce");
    let mut mac = Hmac::<Sha256>::new_from_slice(b"fixture-device-secret").unwrap();
    mac.update(challenge.as_bytes());
    let signature = format!("{:x}", mac.finalize().into_bytes());
    let mut headers = hyper::HeaderMap::new();
    for (k, v) in [
        ("x-device-id", device.to_string()),
        ("x-device-timestamp", timestamp),
        ("x-device-body-sha256", hash),
        ("x-device-nonce", "unsealed-nonce".into()),
        ("x-device-hmac", signature),
    ] {
        headers.insert(
            hyper::header::HeaderName::from_bytes(k.as_bytes())?,
            v.parse()?,
        );
    }
    let result = async {
        let first = resolver
            .resolve(&proof, DeviceRequest { headers: &headers, method: "POST", uri: "/x?query=1", body: b"payload" })
            .await;
        if first.bound {
            return Err("unsealed plaintext device secret was admitted".into());
        }
        let row = owner
            .query_one(
                "SELECT hmac_secret IS NOT NULL, hmac_secret_enc IS NOT NULL, hmac_secret_key_id FROM devices WHERE id=$1",
                &[&device],
            )
            .await?;
        let (plain, sealed, key): (bool, bool, Option<String>) =
            (row.get(0), row.get(1), row.get(2));
        if !plain || sealed || key.is_some() {
            return Err("unsealed device row was mutated during read-only failure".into());
        }
        Ok::<_, BoxError>(())
    }
    .await;
    owner
        .execute(
            "DELETE FROM device_auth_nonces WHERE device_id=$1",
            &[&device],
        )
        .await?;
    owner
        .execute(
            "DELETE FROM devices WHERE id=$1 AND user_id=$2",
            &[&device, &a.user],
        )
        .await?;
    fixture::remove(&owner, &a).await?;
    result
}

#[tokio::test]
async fn resolve_for_user_binds_owned_device_and_rejects_foreign_invalid_and_missing_headers(
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case("auth-device-resolve-for-user") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "resolve-user-a").await?;
    let b = fixture::account(&owner, "resolve-user-b").await?;
    let enc = seal_column(b"fixture-device-secret", MASTER_SECRET, CryptoProfile::Standard)?;
    let device: i64 = owner
        .query_one(
            "INSERT INTO devices(user_id,fingerprint,hmac_secret_enc,hmac_secret_key_id,enroll_state) VALUES($1,'resolve-user-fp',$2,'v1','approved') RETURNING id",
            &[&a.user, &enc],
        )
        .await?
        .get(0);
    let exec =
        ScopedExecutor::from_dsn(db.app.as_deref().unwrap_or(&db.dsn), 2).map_err(|e| e.0)?;
    let resolver = DeviceResolver::new(
        exec,
        b"authzgates-test-master-secret-32".to_vec(),
        CryptoProfile::Standard,
    );
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs()
        .to_string();
    let hash = format!("{:x}", Sha256::digest(b"login-body"));
    let challenge = format!("{device}:{timestamp}:POST:/auth/login:{hash}:resolve-user-nonce");
    let mut mac = Hmac::<Sha256>::new_from_slice(b"fixture-device-secret").unwrap();
    mac.update(challenge.as_bytes());
    let signature = format!("{:x}", mac.finalize().into_bytes());
    let mut headers = hyper::HeaderMap::new();
    for (k, v) in [
        ("x-device-id", device.to_string()),
        ("x-device-timestamp", timestamp),
        ("x-device-body-sha256", hash),
        ("x-device-nonce", "resolve-user-nonce".into()),
        ("x-device-hmac", signature),
    ] {
        headers.insert(
            hyper::header::HeaderName::from_bytes(k.as_bytes())?,
            v.parse()?,
        );
    }

    let result = async {
        let missing = resolver
            .resolve_for_user(
                a.user,
                DeviceRequest {
                    headers: &hyper::HeaderMap::new(),
                    method: "POST",
                    uri: "/auth/login",
                    body: b"login-body",
                },
            )
            .await;
        if missing.bound {
            return Err("missing headers must not bind".into());
        }

        let mut bad_sig_headers = headers.clone();
        bad_sig_headers.insert("x-device-hmac", "0".repeat(64).parse()?);
        let bad_sig = resolver
            .resolve_for_user(
                a.user,
                DeviceRequest {
                    headers: &bad_sig_headers,
                    method: "POST",
                    uri: "/auth/login",
                    body: b"login-body",
                },
            )
            .await;
        if bad_sig.bound {
            return Err("invalid hmac must not bind".into());
        }

        let foreign = resolver
            .resolve_for_user(
                b.user,
                DeviceRequest {
                    headers: &headers,
                    method: "POST",
                    uri: "/auth/login",
                    body: b"login-body",
                },
            )
            .await;
        if foreign.bound {
            return Err("foreign user must not bind".into());
        }

        let owned = resolver
            .resolve_for_user(
                a.user,
                DeviceRequest {
                    headers: &headers,
                    method: "POST",
                    uri: "/auth/login",
                    body: b"login-body",
                },
            )
            .await;
        if !owned.bound || owned.device_id != device || owned.enroll_state != "approved" {
            return Err(
                format!("expected bound device after foreign attempt, got {owned:?}").into(),
            );
        }

        let replay = resolver
            .resolve_for_user(
                a.user,
                DeviceRequest {
                    headers: &headers,
                    method: "POST",
                    uri: "/auth/login",
                    body: b"login-body",
                },
            )
            .await;
        if replay.bound {
            return Err("replayed nonce must not bind".into());
        }

        // Empty plaintext inside a valid v1 envelope must still fail closed (#758).
        let empty_enc = seal_column(b"", MASTER_SECRET, CryptoProfile::Standard)?;
        let empty_dev: i64 = owner
            .query_one(
                "INSERT INTO devices(user_id,fingerprint,hmac_secret_enc,hmac_secret_key_id,enroll_state) VALUES($1,'resolve-empty-secret',$2,'v1','approved') RETURNING id",
                &[&a.user, &empty_enc],
            )
            .await?
            .get(0);
        let mut empty_headers = hyper::HeaderMap::new();
        let empty_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_secs()
            .to_string();
        let empty_hash = format!("{:x}", Sha256::digest(b"login-body"));
        let empty_challenge = format!("{empty_dev}:{empty_ts}:POST:/auth/login:{empty_hash}:empty-nonce");
        let mut empty_mac = Hmac::<Sha256>::new_from_slice(b"").unwrap();
        empty_mac.update(empty_challenge.as_bytes());
        let empty_sig = format!("{:x}", empty_mac.finalize().into_bytes());
        for (k, v) in [
            ("x-device-id", empty_dev.to_string()),
            ("x-device-timestamp", empty_ts),
            ("x-device-body-sha256", empty_hash),
            ("x-device-nonce", "empty-nonce".into()),
            ("x-device-hmac", empty_sig),
        ] {
            empty_headers.insert(k.parse::<hyper::header::HeaderName>()?, v.parse()?);
        }
        let empty_resolved = resolver
            .resolve_for_user(
                a.user,
                DeviceRequest {
                    headers: &empty_headers,
                    method: "POST",
                    uri: "/auth/login",
                    body: b"login-body",
                },
            )
            .await;
        owner
            .execute("DELETE FROM devices WHERE id=$1", &[&empty_dev])
            .await?;
        if empty_resolved.bound {
            return Err("empty sealed device secret must not bind".into());
        }
        Ok::<_, BoxError>(())
    }
    .await;

    owner
        .execute(
            "DELETE FROM device_auth_nonces WHERE device_id=$1",
            &[&device],
        )
        .await
        .ok();
    owner
        .execute("DELETE FROM devices WHERE id=$1", &[&device])
        .await?;
    fixture::remove(&owner, &a).await?;
    fixture::remove(&owner, &b).await?;
    result
}

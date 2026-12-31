use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use serde_json::Value;
use setjoin_authz::signing_keys::KeySet;
use setjoin_authz::{
    es256::EcAlgorithm::{Es256, Es384},
    jwks::Jwks,
    token::verify,
};
use setjoin_config_secret::CryptoProfile::{Hybrid, Smx, Standard};
use setjoin_pg::AppPool;
fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

#[tokio::test]
async fn postgres_go_key_custody_and_tokens_survive_swap() {
    let dsn = std::env::var("TEST_DB_DSN").expect("TEST_DB_DSN required");
    let db = setjoin_conformance::harness::Db::for_case("IDLOGIN1-signing-keys").unwrap();
    let fixture_lock = db.connect().await.unwrap();
    fixture_lock
        .query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await
        .unwrap();
    let f: Value = serde_json::from_str(
        &std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/conformance/identity-login/keys.json"
        ))
        .unwrap(),
    )
    .unwrap();
    let pool = AppPool::from_dsn(&dsn, 2).unwrap();
    // Install only this private DB's recorded key. This fixture is disposable.
    let kid = f["kid"].as_str().unwrap();
    let envelope = hex(f["envelope"].as_str().unwrap());
    pool.run_autocommit_statement("DELETE FROM signing_keys", &[])
        .await
        .unwrap();
    pool.run_autocommit_statement("INSERT INTO signing_keys(kid,alg,public_jwk,private_key_enc,status) VALUES($1,'ES256',$2::text::jsonb,$3,'active')",&[(&kid,setjoin_pg::Type::TEXT),(&f["jwks"]["keys"][0].to_string(),setjoin_pg::Type::TEXT),(&envelope,setjoin_pg::Type::BYTEA)]).await.unwrap();
    let keys = KeySet::load(
        &pool,
        f["secret"].as_str().unwrap().as_bytes(),
        setjoin_config_secret::CryptoProfile::Standard,
    )
    .await
    .unwrap();
    assert_eq!(keys.jwks(), f["jwks"]);
    let tok = f["tokens"]["ES256"].as_str().unwrap();
    assert!(keys
        .validate(tok, "mailserver", f["clock"].as_f64().unwrap())
        .is_some());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = format!(
        r#"{{"uid":42,"email":"fixture@example.test","typ":"access","iat":{now},"exp":{},"iss":"mailserver","aud":["mailserver-gateway"]}}"#,
        now + 3600
    );
    let signed = keys.sign(&claims).unwrap();
    assert!(keys.validate(&signed, "mailserver", now as f64).is_some());
    if let Ok(path) = std::env::var("GOFREE_RUST_TOKENS") {
        std::fs::write(path, serde_json::json!({"ES256": signed}).to_string()).unwrap();
    }
    assert!(KeySet::load(
        &pool,
        b"wrong-secret",
        setjoin_config_secret::CryptoProfile::Standard
    )
    .await
    .is_err());
}

#[tokio::test]
async fn concurrent_startup_keeps_retiring_go_keys_and_retired_keys_drop_out() {
    let dsn = std::env::var("TEST_DB_DSN").expect("TEST_DB_DSN required");
    let db = setjoin_conformance::harness::Db::for_case("IDLOGIN1-signing-keys").unwrap();
    let fixture_lock = db.connect().await.unwrap();
    fixture_lock
        .query_one(
            "SELECT pg_advisory_lock(hashtextextended('gofree-idlogin1-oracle',0))",
            &[],
        )
        .await
        .unwrap();
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let pool = AppPool::from_dsn(&dsn, 4).unwrap();
    let secret = f["secret"].as_str().unwrap().as_bytes();
    let old = f["kid"].as_str().unwrap();
    let envelope = hex(f["envelope"].as_str().unwrap());
    pool.run_autocommit_statement("DELETE FROM signing_keys", &[])
        .await
        .unwrap();
    pool.run_autocommit_statement("INSERT INTO signing_keys(kid,alg,public_jwk,private_key_enc,status) VALUES($1,'ES256',$2::text::jsonb,$3,'active')",&[(&old,setjoin_pg::Type::TEXT),(&f["jwks"]["keys"][0].to_string(),setjoin_pg::Type::TEXT),(&envelope,setjoin_pg::Type::BYTEA)]).await.unwrap();

    pool.run_autocommit_statement(
        "UPDATE signing_keys SET status='retiring' WHERE kid=$1",
        &[(&old, setjoin_pg::Type::TEXT)],
    )
    .await
    .unwrap();
    let (a, b) = tokio::join!(
        KeySet::load(
            &pool,
            secret,
            setjoin_config_secret::CryptoProfile::Standard
        ),
        KeySet::load(
            &pool,
            secret,
            setjoin_config_secret::CryptoProfile::Standard
        )
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(a.active_kid(), b.active_kid());
    assert_ne!(a.active_kid(), old);
    assert!(a
        .validate(
            f["tokens"]["ES256"].as_str().unwrap(),
            "mailserver",
            f["clock"].as_f64().unwrap()
        )
        .is_some());
    pool.run_autocommit_statement(
        "UPDATE signing_keys SET status='retired' WHERE kid=$1",
        &[(&old, setjoin_pg::Type::TEXT)],
    )
    .await
    .unwrap();
    let retired = KeySet::load(
        &pool,
        secret,
        setjoin_config_secret::CryptoProfile::Standard,
    )
    .await
    .unwrap();
    assert!(retired
        .validate(
            f["tokens"]["ES256"].as_str().unwrap(),
            "mailserver",
            f["clock"].as_f64().unwrap()
        )
        .is_none());
    assert!(!retired.jwks()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .any(|k| k["kid"] == old));
    let generated = a.active_kid().to_owned();
    pool.run_autocommit_statement(
        "DELETE FROM signing_keys WHERE kid=$1",
        &[(&generated, setjoin_pg::Type::TEXT)],
    )
    .await
    .unwrap();
    pool.run_autocommit_statement(
        "UPDATE signing_keys SET status='active' WHERE kid=$1",
        &[(&old, setjoin_pg::Type::TEXT)],
    )
    .await
    .unwrap();
}

const CLAIMS: &str = r#"{"uid":7,"email":"user@example.test","typ":"access","iat":100,"exp":200,"iss":"mailserver","aud":["mailserver-gateway"]}"#;

#[test]
fn es384_jws_interoperates_and_requires_matching_headers() {
    // RFC 7518 §3.4. RustCrypto verifies ring's 48-byte r || 48-byte s
    // and signs negative cases with valid signatures over the *wrong* header.
    use p384::{
        ecdsa::{
            signature::{Signer, Verifier},
            Signature, SigningKey,
        },
        pkcs8::EncodePrivateKey,
    };
    let signer = SigningKey::from_slice(&[19; 48]).unwrap();
    let secret = b"disposable signing fixture secret";
    let der = signer.to_pkcs8_der().unwrap();
    let enc = setjoin_config_secret::seal_column(der.as_bytes(), secret, Standard).unwrap();
    assert!(KeySet::from_sealed("key", &enc, secret).is_err());
    assert!(KeySet::from_sealed_for(Es384, "", &enc, secret).is_err());
    let keys = KeySet::from_sealed_for(Es384, "key", &enc, secret).unwrap();
    let signed = keys.sign(CLAIMS).unwrap();
    let (input, sig) = signed.rsplit_once('.').unwrap();
    let sig = URL_SAFE_NO_PAD.decode(sig).unwrap();
    assert_eq!(sig.len(), 96);
    signer
        .verifying_key()
        .verify(input.as_bytes(), &Signature::from_slice(&sig).unwrap())
        .unwrap();
    assert_eq!(
        URL_SAFE_NO_PAD
            .decode(input.split_once('.').unwrap().0)
            .unwrap(),
        br#"{"alg":"ES384","kid":"key","typ":"JWT"}"#
    );
    for (header, accepted) in [
        (r#"{"alg":"ES384","kid":"key"}"#, true),
        (r#"{"alg":"ES256","kid":"key"}"#, false),
        (r#"{"alg":"ES384","kid":"wrong"}"#, false),
        (r#"{"alg":"ES256","alg":"ES384","kid":"key"}"#, false),
        (r#"{"alg":"ES384","kid":"wrong","kid":"key"}"#, false),
    ] {
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header),
            URL_SAFE_NO_PAD.encode(CLAIMS)
        );
        let sig: Signature = signer.sign(input.as_bytes());
        let token = format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));
        assert_eq!(
            keys.validate(&token, "mailserver", 100.0).is_some(),
            accepted
        );
        assert!(keys.validate(&token, "other", 100.0).is_none());
        assert!(keys.validate(&token, "mailserver", 200.0).is_none());
    }
}

async fn check_cutover(before: &KeySet, first: &KeySet, second: &KeySet) -> String {
    let old = before.sign(CLAIMS).unwrap();
    let new = first.sign(CLAIMS).unwrap();
    assert_ne!(before.active_kid(), first.active_kid());
    assert_eq!(first.active_kid(), second.active_kid());
    assert_eq!(first.jwks(), second.jwks());
    let header: Value = serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(new.split_once('.').unwrap().0)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(header["kid"], first.active_kid());
    assert_eq!(header["alg"], first.active_algorithm().as_str());

    // A pre-cutover gateway may miss the new kid during its refresh cooldown.
    // A freshly started gateway and both issuers must verify both generations.
    let document = std::sync::Arc::new(std::sync::Mutex::new(before.jwks_json()));
    let gateway = || {
        let document = document.clone();
        Jwks::with_fetch(Box::new(move || {
            let bytes = document.lock().unwrap().as_bytes().to_vec();
            Box::pin(async move { Ok(bytes) })
        }))
    };
    let cached = gateway();
    assert!(verify(&old, "mailserver", 100.0, &cached).await.is_some());
    *document.lock().unwrap() = first.jwks_json();
    assert!(verify(&new, "mailserver", 100.0, &cached).await.is_none());
    let fresh = gateway();
    for token in [&old, &new, &second.sign(CLAIMS).unwrap()] {
        for issuer in [first, second] {
            assert!(issuer.validate(token, "mailserver", 100.0).is_some());
            assert!(verify(token, "mailserver", 100.0, issuer).await.is_some());
        }
        assert!(verify(token, "mailserver", 100.0, &fresh).await.is_some());
    }
    new
}

#[tokio::test]
async fn postgres_ec_rotation_is_atomic_and_survives_concurrent_startup() {
    use futures_util::FutureExt;
    use std::time::Duration;

    let db = setjoin_conformance::harness::Db::for_case("ec-signing-rotation").unwrap();
    let owner = db.connect().await.unwrap();
    let pid: i32 = owner
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let schema = format!("ec_signing_{pid}");
    // Clone V001's unique indexes, especially signing_keys_one_active_idx.
    // Use a private sequence and search path so this test cannot rotate shared keys.
    owner
        .batch_execute(&format!(
            "BEGIN;
         CREATE SCHEMA {schema};
         SET search_path TO {schema}, pg_catalog;
         CREATE TABLE signing_keys (LIKE public.signing_keys INCLUDING ALL);
         ALTER TABLE signing_keys ALTER COLUMN id DROP DEFAULT;
         ALTER TABLE signing_keys ALTER COLUMN id ADD GENERATED BY DEFAULT AS IDENTITY;
         GRANT USAGE ON SCHEMA {schema} TO setjoin_app;
         GRANT SELECT,INSERT,UPDATE ON signing_keys TO setjoin_app;
         GRANT USAGE ON ALL SEQUENCES IN SCHEMA {schema} TO setjoin_app;
         COMMIT"
        ))
        .await
        .unwrap();

    let result = std::panic::AssertUnwindSafe(async {
        let base = db.app_dsn();
        let dsn = if base.contains("://") {
            let sep = if base.contains('?') { '&' } else { '?' };
            format!("{base}{sep}options=-csearch_path%3D{schema}%2Cpg_catalog")
        } else {
            format!("{base} options='-csearch_path={schema},pg_catalog'")
        };
        let pool = AppPool::from_dsn(&dsn, 4).unwrap();
        let f: Value = serde_json::from_str(include_str!(
            "../../../tests/conformance/identity-login/keys.json"
        ))
        .unwrap();
        let secret = f["secret"].as_str().unwrap().as_bytes();
        let old = f["kid"].as_str().unwrap();
        let envelope = hex(f["envelope"].as_str().unwrap());
        owner
            .execute(
                "INSERT INTO signing_keys(kid,alg,public_jwk,private_key_enc,status)
             VALUES ($1,'ES256',$2::text::jsonb,$3,'active')",
                &[&old, &f["jwks"]["keys"][0].to_string(), &envelope],
            )
            .await
            .unwrap();
        let snapshot = || async {
            owner
                .query_one(
                    "SELECT jsonb_agg(to_jsonb(k) ORDER BY id)::text FROM signing_keys k",
                    &[],
                )
                .await
                .unwrap()
                .get::<_, String>(0)
        };
        let wait_for_writers = |count: i64| {
            let owner = &owner;
            async move {
                tokio::time::timeout(Duration::from_secs(10), async {
                    loop {
                        let blocked: i64 = owner.query_one(
                            "SELECT count(*) FROM pg_locks WHERE relation='signing_keys'::regclass
                              AND mode='RowExclusiveLock' AND NOT granted", &[]
                        ).await.unwrap().get(0);
                        if blocked == count {
                            break;
                        }
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                })
                .await
                .expect("startup did not reach the signing_keys write");
            }
        };

        let initial = KeySet::load(&pool, secret, Standard).await.unwrap();
        assert_eq!(initial.active_kid(), old);
        assert_eq!(initial.active_algorithm(), Es256);
        let original = snapshot().await;
        let rotate = || KeySet::load_with_algorithm(&pool, secret, Hybrid, Some(Es384));
        assert!(KeySet::load_with_algorithm(&pool, secret, Smx, Some(Es384))
            .await
            .is_err());
        assert!(
            KeySet::load_with_algorithm(&pool, b"wrong-secret", Standard, Some(Es384))
                .await
                .is_err()
        );
        assert!(snapshot().await == original);

        // An INSERT collision after the UPDATE must roll back the retirement.
        owner
            .batch_execute("CREATE UNIQUE INDEX force_collision ON signing_keys ((true))")
            .await
            .unwrap();
        assert!(rotate().await.is_err());
        assert!(snapshot().await == original);
        owner
            .batch_execute("DROP INDEX force_collision")
            .await
            .unwrap();

        // The row read by the issuer changes while its write is waiting.
        // Do not retire the replacement, or return the wrong algorithm.
        owner
            .batch_execute("BEGIN; LOCK TABLE signing_keys IN SHARE MODE")
            .await
            .unwrap();
        let (stale, ()) = tokio::join!(rotate(), async {
            wait_for_writers(1).await;
            owner
                .batch_execute("UPDATE signing_keys SET alg=alg; COMMIT")
                .await
                .unwrap();
        });
        assert!(stale.is_err());
        assert!(snapshot().await == original);
        for mutation in [
            "UPDATE signing_keys SET alg='unknown'",
            "UPDATE signing_keys SET alg='ES384'",
            "UPDATE signing_keys SET public_jwk=public_jwk || '{\"crv\":\"P-384\"}'::jsonb",
            "UPDATE signing_keys SET public_jwk=public_jwk || '{\"kid\":\"other\"}'::jsonb",
            "UPDATE signing_keys SET public_jwk=public_jwk || '{\"d\":null}'::jsonb",
        ] {
            owner.batch_execute(mutation).await.unwrap();
            let invalid = snapshot().await;
            assert!(rotate().await.is_err());
            assert!(snapshot().await == invalid);
            owner
                .execute(
                    "UPDATE signing_keys SET alg='ES256',public_jwk=$1::text::jsonb",
                    &[&f["jwks"]["keys"][0].to_string()],
                )
                .await
                .unwrap();
        }

        // Both issuers must have read the old committed signer before either writes.
        owner
            .batch_execute("BEGIN; LOCK TABLE signing_keys IN SHARE MODE")
            .await
            .unwrap();
        let (a, b, ()) = tokio::join!(rotate(), rotate(), async {
            wait_for_writers(2).await;
            owner.batch_execute("COMMIT").await.unwrap();
        });
        let (a, b) = (a.unwrap(), b.unwrap());
        assert_eq!(a.active_algorithm(), Es384);
        let token384 = check_cutover(&initial, &a, &b).await;
        let rows: Value = serde_json::from_str(&snapshot().await).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 2);
        assert_eq!(rows[0]["kid"], old);
        assert_eq!(rows[0]["status"], "retiring");
        assert!(rows[0]["rotated_at"].is_string());
        assert_eq!(rows[1]["status"], "active");
        assert_eq!(rows[1]["alg"], "ES384");
        assert_eq!(rows[1]["kid"], a.active_kid());
        assert_eq!(rows[1]["public_jwk"]["crv"], "P-384");
        assert!(rows[1]["rotated_at"].is_null());
        assert!(a.jwks()["keys"]
            .as_array()
            .unwrap()
            .contains(&rows[1]["public_jwk"]));
        assert!(b
            .validate(
                f["tokens"]["ES256"].as_str().unwrap(),
                "mailserver",
                f["clock"].as_f64().unwrap()
            )
            .is_some());
        assert!(KeySet::load(&pool, secret, Smx).await.is_err());
        let restart = KeySet::load(&pool, secret, Standard).await.unwrap();
        assert_eq!(restart.active_kid(), a.active_kid());
        assert_eq!(rotate().await.unwrap().active_kid(), a.active_kid());
        assert_eq!(
            serde_json::from_str::<Value>(&snapshot().await).unwrap(),
            rows
        );

        let reverse = KeySet::load_with_algorithm(&pool, secret, Standard, Some(Es256))
            .await
            .unwrap();
        assert_eq!(reverse.active_algorithm(), Es256);
        assert_ne!(reverse.active_kid(), old);
        let reopened = KeySet::load(&pool, secret, Smx).await.unwrap();
        let token256 = check_cutover(&restart, &reverse, &reopened).await;
        let rows: Value = serde_json::from_str(&snapshot().await).unwrap();
        assert_eq!(rows.as_array().unwrap().len(), 3);
        assert_eq!(rows[0]["status"], "retiring");
        assert_eq!(rows[1]["status"], "retiring");
        assert_eq!(rows[2]["status"], "active");
        assert_eq!(rows[2]["kid"], reverse.active_kid());
        assert!(reverse.validate(&token384, "mailserver", 100.0).is_some());
        owner
            .execute(
                "UPDATE signing_keys SET status='retired' WHERE status='retiring'",
                &[],
            )
            .await
            .unwrap();
        let retired = KeySet::load(&pool, secret, Standard).await.unwrap();
        assert!(retired.validate(&token384, "mailserver", 100.0).is_none());
        assert!(retired.validate(&token256, "mailserver", 100.0).is_some());
        assert_eq!(retired.jwks()["keys"].as_array().unwrap().len(), 1);

        // Conflicting selections at first startup cannot both report success.
        owner
            .batch_execute("UPDATE signing_keys SET status='retired' WHERE status='active'")
            .await
            .unwrap();
        owner
            .batch_execute("BEGIN; LOCK TABLE signing_keys IN SHARE MODE")
            .await
            .unwrap();
        let (p256, p384, ()) = tokio::join!(
            KeySet::load_with_algorithm(&pool, secret, Standard, Some(Es256)),
            rotate(),
            async {
                wait_for_writers(2).await;
                owner.batch_execute("COMMIT").await.unwrap();
            }
        );
        let winner = match (p256, p384) {
            (Ok(keys), Err(_)) => {
                assert_eq!(keys.active_algorithm(), Es256);
                keys
            }
            (Err(_), Ok(keys)) => {
                assert_eq!(keys.active_algorithm(), Es384);
                keys
            }
            _ => panic!("expected exactly one matching startup"),
        };
        let committed = KeySet::load(&pool, secret, Standard).await.unwrap();
        assert_eq!(committed.active_kid(), winner.active_kid());
        assert_eq!(committed.jwks()["keys"].as_array().unwrap().len(), 1);
    })
    .catch_unwind()
    .await;

    owner
        .batch_execute(&format!("ROLLBACK; DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    if let Err(err) = result {
        std::panic::resume_unwind(err);
    }
}

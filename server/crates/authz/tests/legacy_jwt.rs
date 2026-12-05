//! The frozen shared/jwtutil recordings are the oracle, including SM2's raw
//! SM3 prehash (NOT the usual SM2 ZA-prefixed message signature), plus #758
//! enforcement: user-session HS256 (`authserver-hmac-1`) is retired while SM2
//! and Drive-native (`mailserver-drive-native-1` with `scp: "drive"`) stay intact.
use serde_json::Value;
use setjoin_authz::profile_jwt::ProfileKeys;

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn sign_hmac_with_kid(secret: &[u8], kid: &str, claims_json: &str) -> String {
    hmac_with(
        secret,
        &format!(r#"{{"alg":"HS256","kid":"{kid}","typ":"JWT"}}"#),
        claims_json,
    )
}

#[test]
fn frozen_go_sm2_vectors_verify_and_hs256_user_vectors_are_rejected() {
    let doc: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/shared-vectors/goldens/jwtutil.json"
    ))
    .unwrap();
    for case in doc["cases"].as_array().unwrap() {
        let input = &case["input"];
        let token = input["token"].as_str().unwrap();
        let header: Value = {
            use base64::Engine;
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .decode(token.split('.').next().unwrap())
                .ok()
                .and_then(|b| serde_json::from_slice(&b).ok())
                .unwrap_or(Value::Null)
        };
        if header["alg"] == "ES256" {
            continue;
        }
        let mut point = vec![4];
        point.extend(hex(input["sm2_public_x"].as_str().unwrap()));
        point.extend(hex(input["sm2_public_y"].as_str().unwrap()));
        let keys = ProfileKeys::from_sm2_point(
            Some(&point),
            Some(input["secret"].as_str().unwrap().as_bytes()),
        )
        .unwrap();
        let valid = keys
            .validate(
                token,
                input["issuer"].as_str().unwrap(),
                input["audience"].as_str().unwrap(),
                1_800_000_000.0,
                true,
            )
            .is_some();
        if header["alg"] == "HS256" {
            assert!(
                !valid,
                "HS256 user vector {} must be rejected in #758",
                case["name"]
            );
        } else {
            assert_eq!(
                valid,
                case["output"]["valid"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
}

#[tokio::test]
async fn shared_access_admission_verifies_sm2_and_scoped_drive_native_while_rejecting_hs256() {
    let f = fixture_keys();
    let secret = f["secret"].as_str().unwrap().as_bytes();
    let pem = f["sm2_pem"].as_str().unwrap();
    let keys = setjoin_authz::jwks::Jwks::with_fetch(Box::new(|| {
        Box::pin(async { panic!("SM2/Drive-native must not fetch a JWKS") })
    }))
    .with_profile_keys(ProfileKeys::from_pem(Some(pem), Some(secret)).unwrap());

    // User-session HS256 (authserver-hmac-1) MUST be rejected both off-Drive and on-Drive.
    let hs256_user = sign_hmac_with_kid(secret, "authserver-hmac-1", PUSH_CLAIMS);
    assert!(
        setjoin_authz::token::verify(&hs256_user, "mailserver", 1_800_000_000.0, &keys)
            .await
            .is_none()
    );
    assert!(
        setjoin_authz::token::verify_drive(&hs256_user, "mailserver", 1_800_000_000.0, &keys)
            .await
            .is_none()
    );

    // SM2 user JWT verifies without JWKS I/O.
    let sm2_tok = setjoin_authz::profile_jwt::sign_sm2(pem, PUSH_CLAIMS).unwrap();
    assert!(
        setjoin_authz::token::verify(&sm2_tok, "mailserver", 1_800_000_000.0, &keys)
            .await
            .is_some()
    );

    // Drive-native with scp: "drive" succeeds on verify_drive, fails off-Drive.
    let drive_scoped = sign_hmac_with_kid(secret, "mailserver-drive-native-1", DRIVE_CLAIMS);
    assert!(setjoin_authz::token::verify_drive(
        &drive_scoped,
        "mailserver",
        1_800_000_000.0,
        &keys
    )
    .await
    .is_some());
    assert!(
        setjoin_authz::token::verify(&drive_scoped, "mailserver", 1_800_000_000.0, &keys)
            .await
            .is_none()
    );

    // Drive-native without exact scp: "drive" fails even on verify_drive.
    let drive_unscoped = sign_hmac_with_kid(secret, "mailserver-drive-native-1", PUSH_CLAIMS);
    assert!(setjoin_authz::token::verify_drive(
        &drive_unscoped,
        "mailserver",
        1_800_000_000.0,
        &keys
    )
    .await
    .is_none());
    for bad_claims in [DRIVE_MULTI_SCOPE_CLAIMS, DRIVE_ARRAY_SCOPE_CLAIMS] {
        let bad_tok = sign_hmac_with_kid(secret, "mailserver-drive-native-1", bad_claims);
        assert!(
            setjoin_authz::token::verify_drive(&bad_tok, "mailserver", 1_800_000_000.0, &keys)
                .await
                .is_none()
        );
    }
}

#[test]
fn postgres_key_recording_sm2_pem_and_rust_issuance() {
    let f: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap();
    let keys = ProfileKeys::from_pem(Some(f["sm2_pem"].as_str().unwrap()), None).unwrap();
    assert!(keys
        .validate(
            f["tokens"]["SM2"].as_str().unwrap(),
            "mailserver",
            "mailserver-gateway",
            f["clock"].as_f64().unwrap(),
            false,
        )
        .is_some());
    let signed = setjoin_authz::profile_jwt::sign_sm2(
        f["sm2_pem"].as_str().unwrap(),
        r#"{"uid":42,"email":"fixture@example.test","typ":"access","exp":4102444800,"iss":"mailserver","aud":["mailserver-gateway"]}"#,
    )
    .unwrap();
    assert!(keys
        .validate(
            &signed,
            "mailserver",
            "mailserver-gateway",
            1_800_000_000.0,
            false
        )
        .is_some());
    if let Ok(path) = std::env::var("GOFREE_RUST_SM2_TOKEN") {
        std::fs::write(path, signed).unwrap();
    }
}

const PUSH_CLAIMS: &str = r#"{"uid":42,"typ":"access","iat":1700000000,"exp":4102444800,"iss":"mailserver","aud":["mailserver-gateway"]}"#;
const DRIVE_CLAIMS: &str = r#"{"uid":42,"typ":"access","scp":"drive","iat":1700000000,"exp":4102444800,"iss":"mailserver","aud":["mailserver-gateway"]}"#;
const DRIVE_MULTI_SCOPE_CLAIMS: &str = r#"{"uid":42,"typ":"access","scp":"drive admin","iat":1700000000,"exp":4102444800,"iss":"mailserver","aud":["mailserver-gateway"]}"#;
const DRIVE_ARRAY_SCOPE_CLAIMS: &str = r#"{"uid":42,"typ":"access","scp":["drive"],"iat":1700000000,"exp":4102444800,"iss":"mailserver","aud":["mailserver-gateway"]}"#;

fn fixture_keys() -> Value {
    serde_json::from_str(include_str!(
        "../../../tests/conformance/identity-login/keys.json"
    ))
    .unwrap()
}

fn hmac_with(key: &[u8], header: &str, claims: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(claims)
    );
    let tag = ring::hmac::sign(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key),
        signed.as_bytes(),
    );
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
}

fn sm2_with_header(pem: &str, header: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use sm2::dsa::signature::hazmat::PrehashSigner;
    use sm2::pkcs8::DecodePrivateKey;
    use sm3::Digest;
    let key = if pem.contains("BEGIN EC PRIVATE KEY") {
        sm2::SecretKey::from_sec1_pem(pem).unwrap()
    } else {
        sm2::SecretKey::from_pkcs8_pem(pem).unwrap()
    };
    let signer = sm2::dsa::SigningKey::new("1234567812345678", &key).unwrap();
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(PUSH_CLAIMS)
    );
    let sig: sm2::dsa::Signature = signer
        .sign_prehash(&sm3::Sm3::digest(signed.as_bytes()))
        .unwrap();
    format!(
        "{signed}.{}",
        URL_SAFE_NO_PAD.encode(sig.to_der().as_bytes())
    )
}

/// SEC1 private key d = 1 (public point = the SM2 generator G, the key the
/// frozen jwtutil vectors use): a valid SM2 key that is not the fixture's.
fn foreign_sm2_pem() -> String {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let mut der = vec![0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20];
    der.extend_from_slice(&[0u8; 31]);
    der.push(1);
    format!(
        "-----BEGIN EC PRIVATE KEY-----\n{}\n-----END EC PRIVATE KEY-----\n",
        STANDARD.encode(der)
    )
}

/// #356a F2/F4 + #758: profile signature verification fails closed on
/// confusion, retired HS256 kids, unscoped Drive-native tokens, and empty keys.
#[test]
fn profile_signature_layer_fails_closed_on_confusion_and_empty_keys() {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    let f = fixture_keys();
    let secret = f["secret"].as_str().unwrap().as_bytes();
    let pem = f["sm2_pem"].as_str().unwrap();
    let keys = ProfileKeys::from_pem(Some(pem), Some(secret)).unwrap();

    // Positive controls: Drive-native with scp=drive (only when allow_drive_native=true) and SM2.
    let drive_tok = hmac_with(
        secret,
        r#"{"alg":"HS256","kid":"mailserver-drive-native-1"}"#,
        DRIVE_CLAIMS,
    );
    assert!(keys.verify_signature(&drive_tok, true).is_some());
    assert!(keys.verify_signature(&drive_tok, false).is_none());

    // Drive-native without exact scp="drive" MUST fail even when allow_drive_native=true.
    let drive_unscoped = hmac_with(
        secret,
        r#"{"alg":"HS256","kid":"mailserver-drive-native-1"}"#,
        PUSH_CLAIMS,
    );
    assert!(keys.verify_signature(&drive_unscoped, true).is_none());
    for bad_claims in [DRIVE_MULTI_SCOPE_CLAIMS, DRIVE_ARRAY_SCOPE_CLAIMS] {
        let bad_drive = hmac_with(
            secret,
            r#"{"alg":"HS256","kid":"mailserver-drive-native-1"}"#,
            bad_claims,
        );
        assert!(keys.verify_signature(&bad_drive, true).is_none());
    }

    let sm2 = setjoin_authz::profile_jwt::sign_sm2(pem, PUSH_CLAIMS).unwrap();
    assert!(keys.verify_signature(&sm2, false).is_some());
    assert!(keys.verify_signature(&sm2, true).is_some());

    // Retired/other kids including authserver-hmac-1 are rejected even with allow_drive_native=true.
    for kid in [
        "authserver-hmac-1",
        "mailserver-hmac-1",
        "mailserver-mail-attachment-1",
        "authserver-sm2-1",
        "test-es256-1",
        "",
    ] {
        let token = hmac_with(
            secret,
            &format!(r#"{{"alg":"HS256","kid":"{kid}"}}"#),
            DRIVE_CLAIMS,
        );
        assert!(keys.verify_signature(&token, true).is_none(), "kid {kid:?}");
    }

    // Missing, non-string, lowercase and none algorithms; missing kid.
    for header in [
        r#"{"kid":"mailserver-drive-native-1"}"#,
        r#"{"alg":5,"kid":"mailserver-drive-native-1"}"#,
        r#"{"alg":"hs256","kid":"mailserver-drive-native-1"}"#,
        r#"{"alg":"HS256"}"#,
    ] {
        assert!(
            keys.verify_signature(&hmac_with(secret, header, DRIVE_CLAIMS), true)
                .is_none(),
            "{header}"
        );
    }
    let none = format!(
        "{}.{}.",
        URL_SAFE_NO_PAD.encode(r#"{"alg":"none","kid":"mailserver-drive-native-1"}"#),
        URL_SAFE_NO_PAD.encode(DRIVE_CLAIMS)
    );
    assert!(keys.verify_signature(&none, true).is_none());

    // Duplicated alg member: last member wins, as Go's encoding/json does.
    assert!(keys
        .verify_signature(
            &hmac_with(
                secret,
                r#"{"alg":"ES256","alg":"HS256","kid":"mailserver-drive-native-1"}"#,
                DRIVE_CLAIMS
            ),
            true
        )
        .is_some());
    assert!(keys
        .verify_signature(
            &hmac_with(
                secret,
                r#"{"alg":"HS256","alg":"SM2","kid":"mailserver-drive-native-1"}"#,
                DRIVE_CLAIMS
            ),
            true
        )
        .is_none());

    // An HMAC tag presented as SM2; an SM2 signature under an HMAC kid.
    assert!(keys
        .verify_signature(
            &hmac_with(
                secret,
                r#"{"alg":"SM2","kid":"authserver-sm2-1"}"#,
                PUSH_CLAIMS
            ),
            true
        )
        .is_none());
    assert!(keys
        .verify_signature(
            &sm2_with_header(pem, r#"{"alg":"SM2","kid":"mailserver-drive-native-1"}"#),
            true
        )
        .is_none());
    assert!(keys
        .verify_signature(
            &sm2_with_header(pem, r#"{"alg":"HS256","kid":"mailserver-drive-native-1"}"#),
            true
        )
        .is_none());

    // HMAC keyed with public key material is never accepted.
    let sm2_point: Vec<u8> = {
        let s = f["sm2_point"].as_str().unwrap();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let jwks: Value = serde_json::from_str(include_str!(
        "../../../tests/conformance/jmap/test-jwks.json"
    ))
    .unwrap();
    let mut es256_point = vec![4u8];
    for c in ["x", "y"] {
        es256_point.extend(
            URL_SAFE_NO_PAD
                .decode(jwks["keys"][0][c].as_str().unwrap())
                .unwrap(),
        );
    }
    for key in [&sm2_point, &es256_point] {
        for kid in [
            "authserver-hmac-1",
            "mailserver-drive-native-1",
            "authserver-sm2-1",
            "test-es256-1",
        ] {
            let token = hmac_with(
                key,
                &format!(r#"{{"alg":"HS256","kid":"{kid}"}}"#),
                DRIVE_CLAIMS,
            );
            assert!(keys.verify_signature(&token, true).is_none(), "{kid}");
        }
    }

    // An SM2 token from a different SM2 key is refused; the same token verifies
    // under that key's own material (proves the foreign key is well formed).
    let foreign = foreign_sm2_pem();
    let foreign_token = setjoin_authz::profile_jwt::sign_sm2(&foreign, PUSH_CLAIMS).unwrap();
    assert!(keys.verify_signature(&foreign_token, false).is_none());
    let foreign_keys = ProfileKeys::from_pem(Some(&foreign), None).unwrap();
    assert!(foreign_keys
        .verify_signature(&foreign_token, false)
        .is_some());

    // Wrong secret and an extra segment.
    assert!(keys
        .verify_signature(
            &sign_hmac_with_kid(
                b"another-secret-of-at-least-32-bytes!",
                "mailserver-drive-native-1",
                DRIVE_CLAIMS
            ),
            true
        )
        .is_none());
    assert!(keys
        .verify_signature(&format!("{drive_tok}.x"), true)
        .is_none());

    // SM2 without configured SM2 material (standard profile).
    let standard = ProfileKeys::drive_native(secret);
    assert!(standard.verify_signature(&sm2, false).is_none());

    // An empty HMAC key never verifies, even a token signed with that empty key.
    let empty = ProfileKeys::drive_native(b"");
    assert!(empty
        .verify_signature(
            &sign_hmac_with_kid(b"", "mailserver-drive-native-1", DRIVE_CLAIMS),
            true
        )
        .is_none());
}

/// #356a F4: an ES256 header resolves only through the JWKS kid.
#[tokio::test]
async fn es256_header_never_falls_back_to_the_hmac_secret() {
    let secret = b"idlogin1-fixture-secret-at-least-32-bytes";
    let keys = setjoin_authz::jwks::Jwks::with_fetch(Box::new(|| {
        Box::pin(async { Ok(br#"{"keys":[]}"#.to_vec()) })
    }))
    .with_profile_keys(ProfileKeys::drive_native(secret));
    let token = hmac_with(
        secret,
        r#"{"alg":"ES256","kid":"mailserver-drive-native-1"}"#,
        DRIVE_CLAIMS,
    );
    assert!(
        setjoin_authz::token::verify_drive(&token, "mailserver", 1_800_000_000.0, &keys)
            .await
            .is_none()
    );
}

#[test]
fn public_only_sm2_verifies_without_private_key_or_hmac_secret() {
    use sm2::pkcs8::{DecodePrivateKey, EncodePublicKey, LineEnding};
    let f = fixture_keys();
    let private_pem = f["sm2_pem"].as_str().unwrap();
    let secret_key = if private_pem.contains("BEGIN EC PRIVATE KEY") {
        sm2::SecretKey::from_sec1_pem(private_pem).unwrap()
    } else {
        sm2::SecretKey::from_pkcs8_pem(private_pem).unwrap()
    };
    let public_pem = secret_key
        .public_key()
        .to_public_key_pem(LineEnding::LF)
        .unwrap();

    // Reject private key PEM passed to from_sm2_public_pem.
    assert!(ProfileKeys::from_sm2_public_pem(Some(private_pem), None).is_err());

    // Public-only SM2 without any HMAC secret: SM2 verifies; HS256 is refused.
    let pub_only = ProfileKeys::from_sm2_public_pem(Some(&public_pem), None).unwrap();
    let sm2_tok = setjoin_authz::profile_jwt::sign_sm2(private_pem, PUSH_CLAIMS).unwrap();
    assert!(pub_only.verify_signature(&sm2_tok, false).is_some());
    assert!(pub_only
        .validate(
            &sm2_tok,
            "mailserver",
            "mailserver-gateway",
            1_800_000_000.0,
            false
        )
        .is_some());

    let empty_hs256 = sign_hmac_with_kid(b"", "mailserver-drive-native-1", DRIVE_CLAIMS);
    assert!(pub_only.verify_signature(&empty_hs256, true).is_none());
    let non_empty_hs256 = sign_hmac_with_kid(
        f["secret"].as_str().unwrap().as_bytes(),
        "authserver-hmac-1",
        PUSH_CLAIMS,
    );
    assert!(pub_only.verify_signature(&non_empty_hs256, true).is_none());
}

#[test]
fn drive_native_secret_isolation_and_empty_rejection() {
    let jwt_secret = b"co-located-jwt-secret-32-bytes-minimum!!";
    let drive_secret = b"distinct-drive-native-secret-32-bytes!!!";

    let keys = ProfileKeys::drive_native(drive_secret);

    let auth_tok = sign_hmac_with_kid(jwt_secret, "authserver-hmac-1", PUSH_CLAIMS);
    let drive_tok = sign_hmac_with_kid(drive_secret, "mailserver-drive-native-1", DRIVE_CLAIMS);
    assert!(keys.verify_signature(&auth_tok, true).is_none());
    assert!(keys.verify_signature(&drive_tok, true).is_some());
    assert!(keys.verify_signature(&drive_tok, false).is_none());

    // Cross-secret verification MUST fail.
    let wrong_auth = sign_hmac_with_kid(drive_secret, "authserver-hmac-1", DRIVE_CLAIMS);
    let wrong_drive = sign_hmac_with_kid(jwt_secret, "mailserver-drive-native-1", DRIVE_CLAIMS);
    assert!(keys.verify_signature(&wrong_auth, true).is_none());
    assert!(keys.verify_signature(&wrong_drive, true).is_none());

    // Empty override is ignored and never allows verifying with empty secret.
    let keys_after_empty = keys.with_drive_native(b"");
    let empty_drive = sign_hmac_with_kid(b"", "mailserver-drive-native-1", DRIVE_CLAIMS);
    assert!(keys_after_empty
        .verify_signature(&empty_drive, true)
        .is_none());
    assert!(keys_after_empty
        .verify_signature(&drive_tok, true)
        .is_some());

    // Non-object JSON payload fails closed even with valid signature.
    let non_object = sign_hmac_with_kid(drive_secret, "mailserver-drive-native-1", "[1,2,3]");
    assert!(keys_after_empty.verify_signature(&non_object, true).is_none());
}

#[tokio::test]
async fn authority_and_key_source_profile_verifier_adapters_work() {
    use setjoin_authz::auth_authority::{
        AgentTokenMintRequest, AgentTokenMintResponse, AuthAuthority, AuthAuthorityError,
        AuthBody, AuthFuture, AuthKeySource, AuthRequestMeta, DisableOutcome, DisableTarget,
        DriveTokenRequest, DriveTokenResponse, RemoteAuthAuthority,
    };
    use setjoin_authz::es256::VerifyingKey;
    use setjoin_authz::token::KeySource;
    use std::sync::Arc;

    struct BareKeySource;
    impl KeySource for BareKeySource {
        async fn key(&self, _kid: &str) -> Option<VerifyingKey> {
            None
        }
    }

    struct MinimalAuthority;
    impl AuthAuthority for MinimalAuthority {
        fn handle_http<'a>(
            &'a self,
            _req: hyper::Request<AuthBody>,
            _meta: AuthRequestMeta,
        ) -> AuthFuture<'a, Result<hyper::Response<AuthBody>, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unavailable("stub".into())) })
        }
        fn verifying_key<'a>(&'a self, _kid: &'a str) -> AuthFuture<'a, Option<VerifyingKey>> {
            Box::pin(async { None })
        }
        fn jwks_json<'a>(&'a self) -> AuthFuture<'a, Result<String, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unavailable("stub".into())) })
        }
        fn disable_user_sessions<'a>(
            &'a self,
            _target: DisableTarget,
        ) -> AuthFuture<'a, Result<DisableOutcome, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unavailable("stub".into())) })
        }
        fn introspect_token<'a>(
            &'a self,
            _token: &'a str,
        ) -> AuthFuture<'a, Result<Value, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unavailable("stub".into())) })
        }
        fn revoke_token<'a>(
            &'a self,
            _token: &'a str,
        ) -> AuthFuture<'a, Result<(), AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unavailable("stub".into())) })
        }
        fn mint_drive_token<'a>(
            &'a self,
            _req: DriveTokenRequest,
        ) -> AuthFuture<'a, Result<DriveTokenResponse, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unavailable("stub".into())) })
        }
        fn mint_agent_token<'a>(
            &'a self,
            _req: AgentTokenMintRequest,
        ) -> AuthFuture<'a, Result<AgentTokenMintResponse, AuthAuthorityError>> {
            Box::pin(async { Err(AuthAuthorityError::Unavailable("stub".into())) })
        }
        fn reload<'a>(&'a self) -> AuthFuture<'a, Result<(), AuthAuthorityError>> {
            Box::pin(async { Ok(()) })
        }
        fn is_in_process(&self) -> bool {
            true
        }
    }

    let bare = BareKeySource;
    assert!(bare.profile_keys().is_none());
    let f = fixture_keys();
    let sm2_tok =
        setjoin_authz::profile_jwt::sign_sm2(f["sm2_pem"].as_str().unwrap(), PUSH_CLAIMS).unwrap();
    assert!(
        setjoin_authz::token::verify(&sm2_tok, "mailserver", 1_800_000_000.0, &bare)
            .await
            .is_none()
    );

    let minimal = Arc::new(MinimalAuthority);
    assert!(minimal.profile_verifier().is_none());
    let minimal_ks = AuthKeySource::new(minimal);
    assert!(minimal_ks.profile_keys().is_none());

    let profile = ProfileKeys::drive_native(b"remote-authority-drive-secret-32!");
    let remote = Arc::new(
        RemoteAuthAuthority::new(
            "https://auth.example.test",
            None,
            "internal-api-key",
            Some(profile),
        )
        .unwrap(),
    );
    assert!(remote.profile_verifier().is_some());
    let remote_ks = AuthKeySource::new(remote);
    assert!(remote_ks.profile_keys().is_some());
}

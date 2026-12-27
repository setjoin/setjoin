//! Offline Exchange shadow-to-cutover signoff. Each owner independently signs
//! [`signing_bytes`] with Ed25519. [`generate_bundle`] checks both detached
//! signatures, so the two private keys never need to share a process.
//!
//! V1 uses compact UTF-8 JSON in struct declaration order, decimal integers,
//! lowercase hex SHA-256 and unpadded base64url keys and signatures. Both
//! signatures cover the exact same claims object, including version, algorithm,
//! roles and public keys. No trailing newline.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{de::IgnoredAny, Deserialize, Serialize, Serializer};
use setjoin_contracts::{ids::Digest, json::parse_json};
use sha2::{Digest as _, Sha256};

pub const SCHEMA_VERSION: &str = "setjoin.exchange.cutover-bundle/v1";
const MAX_BUNDLE_BYTES: usize = 16 * 1024;

/// One authority transfer per run and epoch, even if the evidence is re-signed.
#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CutoverScope {
    pub installation_id: String,
    pub tenant_id: i64,
    pub project_id: i64,
    pub run_id: i64,
    pub authority_epoch: u64,
}

/// Digests must come from the caller's independently checked evidence.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Evidence {
    /// Binds the registry, catalog, collector, support cell and artifact list.
    pub manifest_sha256: String,
    /// Binds both checkpoints, identity map, cursor and journal bounds.
    pub checkpoint_sha256: String,
    pub reconciliation_sha256: String,
    pub write_fence_sha256: String,
}

#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Approver {
    pub actor_id: i64,
    #[serde(serialize_with = "encode_key")]
    pub public_key: [u8; 32],
}

fn encode_key<S: Serializer>(key: &[u8; 32], serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&URL_SAFE_NO_PAD.encode(key))
}

/// Trusted input for signing and verification. Times are UTC Unix seconds.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Cutover {
    pub scope: CutoverScope,
    /// Opaque, non-secret reference to the final source-authoritative cursor.
    pub shadow_watermark: String,
    pub unexplained_loss: u64,
    pub cutover_at: i64,
    pub rollback_until: i64,
    pub evidence: Evidence,
    pub customer_acceptance: Approver,
    pub product_release: Approver,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidWatermark,
    UnexplainedLoss,
    InvalidWindow,
    InvalidEvidence,
    InvalidApprovers,
    InvalidSignature,
    InvalidBundle,
    OutsideWindow,
    Replay,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Claims<'a> {
    schema_version: &'static str,
    algorithm: &'static str,
    cutover: &'a Cutover,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Bundle<C> {
    claims: C,
    customer_acceptance_signature: String,
    product_release_signature: String,
}

fn claims(cutover: &Cutover) -> Result<Claims<'_>, Error> {
    let scope = &cutover.scope;
    if !(1..=128).contains(&scope.installation_id.len())
        || !scope
            .installation_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b':'))
        || scope.tenant_id <= 0
        || scope.project_id <= 0
        || scope.run_id <= 0
        || scope.authority_epoch == 0
    {
        return Err(Error::InvalidScope);
    }
    if !(1..=1024).contains(&cutover.shadow_watermark.len())
        || !cutover
            .shadow_watermark
            .bytes()
            .all(|b| b.is_ascii_graphic())
    {
        return Err(Error::InvalidWatermark);
    }
    if cutover.unexplained_loss != 0 {
        return Err(Error::UnexplainedLoss);
    }
    if cutover.cutover_at <= 0 || cutover.rollback_until <= cutover.cutover_at {
        return Err(Error::InvalidWindow);
    }
    let evidence = &cutover.evidence;
    for hex in [
        &evidence.manifest_sha256,
        &evidence.checkpoint_sha256,
        &evidence.reconciliation_sha256,
        &evidence.write_fence_sha256,
    ] {
        if Digest::from_hex(hex).map_err(|_| Error::InvalidEvidence)?.0 == [0; 32] {
            return Err(Error::InvalidEvidence);
        }
    }
    let customer = &cutover.customer_acceptance;
    let release = &cutover.product_release;
    if customer.actor_id <= 0
        || release.actor_id <= 0
        || customer.actor_id == release.actor_id
        || customer.public_key == [0; 32]
        || release.public_key == [0; 32]
        || customer.public_key == release.public_key
    {
        return Err(Error::InvalidApprovers);
    }
    Ok(Claims {
        schema_version: SCHEMA_VERSION,
        algorithm: "ed25519",
        cutover,
    })
}

fn canonical(value: &impl Serialize) -> Result<Vec<u8>, Error> {
    serde_json::to_vec(value).map_err(|_| Error::InvalidBundle)
}

/// Exact bytes for each approver to review and sign.
pub fn signing_bytes(cutover: &Cutover) -> Result<Vec<u8>, Error> {
    canonical(&claims(cutover)?)
}

/// Assemble a canonical bundle from the two raw Ed25519 signatures.
pub fn generate_bundle(
    cutover: &Cutover,
    customer_acceptance_signature: &[u8],
    product_release_signature: &[u8],
) -> Result<Vec<u8>, Error> {
    let claims = claims(cutover)?;
    let message = canonical(&claims)?;
    if customer_acceptance_signature == product_release_signature {
        return Err(Error::InvalidSignature);
    }
    for (owner, signature) in [
        (&cutover.customer_acceptance, customer_acceptance_signature),
        (&cutover.product_release, product_release_signature),
    ] {
        UnparsedPublicKey::new(&ED25519, owner.public_key)
            .verify(&message, signature)
            .map_err(|_| Error::InvalidSignature)?;
    }
    canonical(&Bundle {
        claims,
        customer_acceptance_signature: URL_SAFE_NO_PAD.encode(customer_acceptance_signature),
        product_release_signature: URL_SAFE_NO_PAD.encode(product_release_signature),
    })
}

/// Verify against independently supplied scope, watermark, evidence and trusted
/// role assignments. Return the SHA-256 of the accepted bundle for audit.
///
/// `consume` must atomically claim the current epoch once, returning false on
/// reuse or failure. Persist that claim with the authority transfer. It runs
/// only after all checks pass inside `[cutover_at, rollback_until)`. Eligibility
/// for rollback still requires live journal and write-fence checks.
pub fn verify_bundle(
    bytes: &[u8],
    expected: &Cutover,
    now: i64,
    consume: impl FnOnce(&CutoverScope) -> bool,
) -> Result<[u8; 32], Error> {
    if bytes.len() > MAX_BUNDLE_BYTES {
        return Err(Error::InvalidBundle);
    }
    // Only signatures come from the wire. Rebuilding the complete document
    // rejects alternate encodings and any divergence from trusted claims.
    let bundle: Bundle<IgnoredAny> = parse_json(bytes).map_err(|_| Error::InvalidBundle)?;
    let customer = URL_SAFE_NO_PAD
        .decode(bundle.customer_acceptance_signature)
        .map_err(|_| Error::InvalidSignature)?;
    let release = URL_SAFE_NO_PAD
        .decode(bundle.product_release_signature)
        .map_err(|_| Error::InvalidSignature)?;
    if generate_bundle(expected, &customer, &release)? != bytes {
        return Err(Error::InvalidBundle);
    }
    if !(expected.cutover_at..expected.rollback_until).contains(&now) {
        return Err(Error::OutsideWindow);
    }
    if !consume(&expected.scope) {
        return Err(Error::Replay);
    }
    Ok(Sha256::digest(bytes).into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::collections::HashSet;

    fn key(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn approver(actor_id: i64, seed: u8) -> Approver {
        Approver {
            actor_id,
            public_key: key(seed).public_key().as_ref().try_into().unwrap(),
        }
    }

    fn fixture() -> Cutover {
        Cutover {
            scope: CutoverScope {
                installation_id: "site-1".into(),
                tenant_id: 2,
                project_id: 3,
                run_id: 4,
                authority_epoch: 5,
            },
            shadow_watermark: "cursor:42".into(),
            unexplained_loss: 0,
            cutover_at: 100,
            rollback_until: 200,
            evidence: Evidence {
                manifest_sha256: "a".repeat(64),
                checkpoint_sha256: "b".repeat(64),
                reconciliation_sha256: "c".repeat(64),
                write_fence_sha256: "d".repeat(64),
            },
            customer_acceptance: approver(6, 1),
            product_release: approver(7, 2),
        }
    }

    fn signed(input: &Cutover) -> Vec<u8> {
        let bytes = signing_bytes(input).unwrap();
        generate_bundle(
            input,
            key(1).sign(&bytes).as_ref(),
            key(2).sign(&bytes).as_ref(),
        )
        .unwrap()
    }

    #[test]
    fn canonical_v1_matches_independent_ed25519_vector() {
        let input = fixture();
        let bundle = signed(&input);
        assert_eq!(bundle, signed(&input));
        // Independently encoded with JSON.stringify and Node crypto.sign.
        assert_eq!(
            format!("{:x}", Sha256::digest(signing_bytes(&input).unwrap())),
            "98794e1b3722581995fb9bd4b36f66bc819c432379b36aa158fd6f1bdf69d8ba"
        );
        let digest = verify_bundle(&bundle, &input, 100, |_| true).unwrap();
        assert_eq!(
            Digest(digest),
            Digest::from_hex("879460f6f30fda400368baf02ced779f98022a74857335bad695c57f195d0e56")
                .unwrap()
        );
    }

    #[test]
    fn invalid_inputs_never_reach_signing() {
        type InvalidCase = (fn(&mut Cutover), Error);
        let cases: &[InvalidCase] = &[
            (|c| c.scope.installation_id.clear(), Error::InvalidScope),
            (|c| c.scope.tenant_id = -1, Error::InvalidScope),
            (|c| c.scope.project_id = 0, Error::InvalidScope),
            (|c| c.scope.run_id = 0, Error::InvalidScope),
            (|c| c.scope.authority_epoch = 0, Error::InvalidScope),
            (|c| c.shadow_watermark.clear(), Error::InvalidWatermark),
            (|c| c.shadow_watermark = " ".into(), Error::InvalidWatermark),
            (|c| c.unexplained_loss = 1, Error::UnexplainedLoss),
            (|c| c.cutover_at = 0, Error::InvalidWindow),
            (|c| c.rollback_until = 100, Error::InvalidWindow),
            (|c| c.rollback_until = 99, Error::InvalidWindow),
            (|c| c.product_release.actor_id = 6, Error::InvalidApprovers),
            (
                |c| c.product_release = approver(7, 1),
                Error::InvalidApprovers,
            ),
            (
                |c| c.customer_acceptance.public_key = [0; 32],
                Error::InvalidApprovers,
            ),
        ];
        for (change, error) in cases {
            let mut input = fixture();
            change(&mut input);
            assert_eq!(signing_bytes(&input), Err(*error));
        }
    }

    #[test]
    fn each_evidence_digest_must_be_nonzero_canonical_sha256() {
        let fields: &[fn(&mut Evidence) -> &mut String] = &[
            |e| &mut e.manifest_sha256,
            |e| &mut e.checkpoint_sha256,
            |e| &mut e.reconciliation_sha256,
            |e| &mut e.write_fence_sha256,
        ];
        for bad in [
            "0".repeat(64),
            "A".repeat(64),
            "g".repeat(64),
            "1".repeat(63),
        ] {
            for field in fields {
                let mut input = fixture();
                *field(&mut input.evidence) = bad.clone();
                assert_eq!(signing_bytes(&input), Err(Error::InvalidEvidence));
            }
        }
    }

    #[test]
    fn both_signatures_must_match_their_assigned_owner_and_exact_claims() {
        let mut input = fixture();
        let message = signing_bytes(&input).unwrap();
        let customer = key(1).sign(&message);
        let release = key(2).sign(&message);
        let other = key(3).sign(&message);
        for (first, second) in [
            (release.as_ref(), customer.as_ref()),
            (customer.as_ref(), customer.as_ref()),
            (customer.as_ref(), other.as_ref()),
            (other.as_ref(), release.as_ref()),
            (customer.as_ref(), &[]),
        ] {
            assert_eq!(
                generate_bundle(&input, first, second),
                Err(Error::InvalidSignature)
            );
        }
        input.shadow_watermark.push('1');
        assert_eq!(
            generate_bundle(&input, customer.as_ref(), release.as_ref()),
            Err(Error::InvalidSignature)
        );
    }

    #[test]
    fn reject_a_changed_signature_in_either_slot_before_consumption() {
        let input = fixture();
        let text = String::from_utf8(signed(&input)).unwrap();
        let message = signing_bytes(&input).unwrap();
        for owner in [key(1), key(2)] {
            let signature = owner.sign(&message);
            let mut changed = signature.as_ref().to_vec();
            changed[0] ^= 1;
            let bad = text.replace(
                &URL_SAFE_NO_PAD.encode(signature.as_ref()),
                &URL_SAFE_NO_PAD.encode(changed),
            );
            assert_eq!(
                verify_bundle(bad.as_bytes(), &input, 100, |_| panic!(
                    "consumed bad signature"
                )),
                Err(Error::InvalidSignature)
            );
        }
    }

    #[test]
    fn reject_tampering_and_alternate_encodings_before_consumption() {
        let input = fixture();
        let text = String::from_utf8(signed(&input)).unwrap();
        for bad in [
            text.replace("/v1", "/v2"),
            text.replace("ed25519", "Ed25519"),
            text.replace("cursor:42", "cursor:43"),
            text.replace("cursor:42", r"cursor\u003a42"),
            text.replace(r#""unexplainedLoss":0"#, r#""unexplainedLoss":1"#),
            text.replace(r#""cutoverAt":100"#, r#""cutoverAt":100,"cutoverAt":100"#),
            text.replace(r#""cutoverAt":100"#, r#""extra":0,"cutoverAt":100"#),
            text.replace(r#""rollbackUntil":200"#, r#""rollbackUntil":201"#),
            text.replace(&"b".repeat(64), &"0".repeat(64)),
            text.replace(r#"Signature":""#, r#"Signature":"!"#),
            format!("{text}\n"),
            format!("{text}{{}}"),
            " ".repeat(MAX_BUNDLE_BYTES + 1),
        ] {
            assert_ne!(bad, text);
            assert!(verify_bundle(bad.as_bytes(), &input, 100, |_| panic!(
                "consumed invalid bundle"
            ))
            .is_err());
        }
    }

    #[test]
    fn valid_bundle_cannot_be_reused_against_different_trusted_inputs() {
        let bundle = signed(&fixture());
        let changes: &[fn(&mut Cutover)] = &[
            |c| c.scope.installation_id.push('2'),
            |c| c.scope.tenant_id += 1,
            |c| c.scope.project_id += 1,
            |c| c.scope.run_id += 1,
            |c| c.scope.authority_epoch += 1,
            |c| c.shadow_watermark.push('3'),
            |c| c.evidence.reconciliation_sha256 = "f".repeat(64),
            |c| c.rollback_until += 1,
            |c| c.product_release.actor_id += 1,
            |c| c.customer_acceptance = approver(6, 3),
        ];
        for change in changes {
            let mut expected = fixture();
            change(&mut expected);
            assert_eq!(
                verify_bundle(&bundle, &expected, 100, |_| panic!("consumed wrong scope")),
                Err(Error::InvalidSignature)
            );
        }
    }

    #[test]
    fn half_open_window_and_one_consumption_per_epoch() {
        let mut input = fixture();
        let bundle = signed(&input);
        let mut used = HashSet::new();
        let mut consume = |scope: &CutoverScope| used.insert(scope.clone());
        for now in [99, 200, 201] {
            assert_eq!(
                verify_bundle(&bundle, &input, now, &mut consume),
                Err(Error::OutsideWindow)
            );
        }
        assert!(verify_bundle(&bundle, &input, 100, &mut consume).is_ok());
        assert_eq!(
            verify_bundle(&bundle, &input, 199, &mut consume),
            Err(Error::Replay)
        );
        input.shadow_watermark.push('1');
        assert_eq!(
            verify_bundle(&signed(&input), &input, 199, &mut consume),
            Err(Error::Replay)
        );
        input.scope.authority_epoch += 1;
        assert!(verify_bundle(&signed(&input), &input, 199, &mut consume).is_ok());
    }
}

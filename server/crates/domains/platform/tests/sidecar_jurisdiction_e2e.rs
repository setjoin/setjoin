//! Offline publication, first installation and upgrade through the public manifest API.

use std::cell::RefCell;
use std::cmp::Ordering;

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use setjoin_config_secret::artifact_signing::{PublicKey, SigningAlgorithm, SigningKey};
use setjoin_platform::jurisdiction_pack_manifest::{
    compare_semver, Jurisdiction, JurisdictionPack, Policy, Provenance, Rejection, Verifier,
};
use sha2::{Digest, Sha256};

const BUNDLE: &[u8] = b"EN-16931\ninvoice.xml\0tax-rules.csv\n";
const PACK: JurisdictionPack<'static> = JurisdictionPack {
    signing_algorithm: None,
    jurisdiction: Jurisdiction::EU,
    version: "2.10.0-rc.9+invoice",
    bundle_sha256: "dfe91e49bea0ec6881062827b6cd69f57d4585bc61bdaf5b970aad3fa2d0cf76",
    provenance: Provenance {
        clean_room: true,
        license: "Apache-2.0",
        reference: "EN-16931",
    },
    valid_from_utc: 1_800_000_000,
    expires_at_utc: 1_800_086_400,
};
const INSTALL: Policy<'static> = Policy {
    jurisdiction: Jurisdiction::EU,
    installed_version: None,
    now_utc: PACK.valid_from_utc,
};

fn publisher() -> Ed25519KeyPair {
    let document = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generate test key");
    Ed25519KeyPair::from_pkcs8(document.as_ref()).expect("load generated test key")
}

// The host selects one tenant's trust store before calling validate.
struct TenantTrust {
    authorized: Option<(Jurisdiction, PublicKey)>,
    hash_available: bool,
    calls: RefCell<Vec<&'static str>>,
}

impl TenantTrust {
    fn new(publisher: &Ed25519KeyPair) -> Self {
        let key =
            PublicKey::new(SigningAlgorithm::Ed25519, publisher.public_key().as_ref()).unwrap();
        Self::pin(key)
    }

    fn pin(key: PublicKey) -> Self {
        Self {
            authorized: Some((Jurisdiction::EU, key)),
            hash_available: true,
            calls: RefCell::default(),
        }
    }
}

impl Verifier for TenantTrust {
    fn trusted_key(&self, jurisdiction: Jurisdiction) -> Option<PublicKey> {
        self.calls.borrow_mut().push("verify");
        let (scope, key) = self.authorized.as_ref()?;
        (*scope == jurisdiction).then(|| key.clone())
    }

    fn sha256(&self, bundle: &[u8]) -> Option<[u8; 32]> {
        self.calls.borrow_mut().push("hash");
        self.hash_available.then(|| Sha256::digest(bundle).into())
    }
}

#[test]
fn tagged_pack_binds_the_algorithm_and_requires_the_tenants_pinned_key() -> Result<(), Rejection> {
    use aws_lc_rs::signature::{self as aws, KeyPair as _};
    use setjoin_contracts::json::{parse_json, Object};
    let pair = aws::PqdsaKeyPair::from_seed(&aws::ML_DSA_65_SIGNING, &[17; 32]).unwrap();
    let key = SigningKey::from_pkcs8(
        SigningAlgorithm::MlDsa65,
        pair.to_pkcs8v1().unwrap().as_ref(),
    )
    .unwrap();
    let pack = JurisdictionPack {
        signing_algorithm: Some(SigningAlgorithm::MlDsa65),
        ..PACK
    };
    let expected =
        b"setjoin.jurisdiction-pack.v2\nsigning_algorithm=ml-dsa-65\nEU\n2.10.0-rc.9+invoice\n\
        dfe91e49bea0ec6881062827b6cd69f57d4585bc61bdaf5b970aad3fa2d0cf76\n\
        true\nApache-2.0\nEN-16931\n1800000000\n1800086400\n";
    let signature = pack.sign(&key)?;
    assert_eq!(signature.len(), 3309);
    aws::UnparsedPublicKey::new(&aws::ML_DSA_65, pair.public_key().as_ref())
        .verify(expected, &signature)
        .unwrap();
    let raw = serde_json::to_string(&pack).unwrap();
    assert!(raw.contains(r#""signing_algorithm":"ml-dsa-65""#));
    let Object(reloaded): Object<JurisdictionPack<'_>> = parse_json(raw.as_bytes()).unwrap();
    let trust = TenantTrust::pin(key.public_key());
    reloaded.validate(INSTALL, BUNDLE, &signature, &trust)?;
    assert_eq!(trust.calls.take(), ["verify", "hash"]);
    for bad in [
        raw.replace(r#""ml-dsa-65""#, "null"),
        raw.replace("ml-dsa-65", "ml-dsa-87"),
        raw.replace(
            r#""ml-dsa-65""#,
            r#""ml-dsa-65","signing_algorithm":"ed25519""#,
        ),
    ] {
        assert!(parse_json::<Object<JurisdictionPack<'_>>>(bad.as_bytes()).is_err());
    }

    let ed = SigningKey::from_ed25519_seed(&[17; 32]).unwrap();
    let other = aws::PqdsaKeyPair::from_seed(&aws::ML_DSA_65_SIGNING, &[18; 32]).unwrap();
    let wrong = PublicKey::new(SigningAlgorithm::MlDsa65, other.public_key().as_ref()).unwrap();
    for pin in [wrong, ed.public_key()] {
        let denied = TenantTrust::pin(pin);
        assert_eq!(
            pack.validate(INSTALL, BUNDLE, &signature, &denied),
            Err(Rejection::Signature)
        );
        assert_eq!(denied.calls.take(), ["verify"]);
    }
    assert_eq!(pack.sign(&ed), Err(Rejection::Signature));
    assert_eq!(PACK.sign(&key), Err(Rejection::Signature));
    let mut changed = signature.clone();
    changed[3308] ^= 1;
    for bad in [&changed[..], &signature[..3308], &[0; 3309]] {
        assert_eq!(
            pack.validate(INSTALL, BUNDLE, bad, &trust),
            Err(Rejection::Signature)
        );
    }
    let tagged_ed = JurisdictionPack {
        signing_algorithm: Some(SigningAlgorithm::Ed25519),
        ..PACK
    };
    for altered in [
        PACK,
        tagged_ed,
        JurisdictionPack {
            version: "2.10.0",
            ..pack
        },
    ] {
        assert_eq!(
            altered.validate(INSTALL, BUNDLE, &signature, &trust),
            Err(Rejection::Signature)
        );
    }
    assert_eq!(
        pack.validate(INSTALL, b"changed", &signature, &trust),
        Err(Rejection::DigestMismatch)
    );
    let ed_trust = TenantTrust::pin(ed.public_key());
    let tagged_signature = tagged_ed.sign(&ed)?;
    tagged_ed.validate(INSTALL, BUNDLE, &tagged_signature, &ed_trust)?;
    assert_eq!(
        PACK.validate(INSTALL, BUNDLE, &tagged_signature, &ed_trust),
        Err(Rejection::Signature)
    );
    assert_eq!(
        tagged_ed.validate(INSTALL, BUNDLE, &PACK.sign(&ed)?, &ed_trust),
        Err(Rejection::Signature)
    );
    Ok(())
}

#[test]
fn publish_install_upgrade_and_reject_replays() -> Result<(), Rejection> {
    let publisher = publisher();
    let trust = TenantTrust::new(&publisher);
    let canonical: &[u8] = b"setjoin.jurisdiction-pack.v1\nEU\n2.10.0-rc.9+invoice\n\
        dfe91e49bea0ec6881062827b6cd69f57d4585bc61bdaf5b970aad3fa2d0cf76\n\
        true\nApache-2.0\nEN-16931\n1800000000\n1800086400\n";
    assert_eq!(PACK.signing_bytes()?, canonical);
    let mut policy = INSTALL;
    for version in [PACK.version, "2.10.0-rc.10", "2.10.0", "2.11.0+invoice"] {
        let candidate = JurisdictionPack { version, ..PACK };
        let message = candidate.signing_bytes()?;
        let signature = publisher.sign(&message);
        assert_eq!(candidate.signing_bytes()?, message);
        if let Some(installed) = policy.installed_version {
            assert_eq!(compare_semver(version, installed)?, Ordering::Greater);
        }
        candidate.validate(policy, BUNDLE, signature.as_ref(), &trust)?;
        assert_eq!(trust.calls.take(), ["verify", "hash"]);
        policy.installed_version = Some(version);
        assert_eq!(
            candidate.validate(policy, BUNDLE, signature.as_ref(), &trust),
            Err(Rejection::NotNewer)
        );
        assert!(trust.calls.take().is_empty());
    }
    let original = publisher.sign(canonical);
    assert_eq!(
        PACK.validate(policy, BUNDLE, original.as_ref(), &trust),
        Err(Rejection::NotNewer)
    );
    Ok(())
}

#[test]
fn tenant_keys_and_jurisdiction_scopes_are_independent() -> Result<(), Rejection> {
    let first = publisher();
    let second = publisher();
    let tenant_a = TenantTrust::new(&first);
    let tenant_b = TenantTrust::new(&second);
    let bytes = PACK.signing_bytes()?;
    let signature = first.sign(&bytes);
    PACK.validate(INSTALL, BUNDLE, signature.as_ref(), &tenant_a)?;
    assert_eq!(tenant_a.calls.take(), ["verify", "hash"]);
    assert_eq!(
        PACK.validate(INSTALL, BUNDLE, signature.as_ref(), &tenant_b),
        Err(Rejection::Signature)
    );
    assert_eq!(tenant_b.calls.take(), ["verify"]);
    PACK.validate(INSTALL, BUNDLE, second.sign(&bytes).as_ref(), &tenant_b)?;

    for (code, reference) in [("US", "IRS-1099"), ("CN", "CAS")] {
        let jurisdiction = code.parse::<Jurisdiction>()?;
        assert_eq!(jurisdiction.code(), code);
        let policy = Policy {
            jurisdiction,
            ..INSTALL
        };
        assert_eq!(
            PACK.validate(policy, BUNDLE, signature.as_ref(), &tenant_a),
            Err(Rejection::Jurisdiction)
        );
        assert!(tenant_a.calls.take().is_empty());
        let mut local = JurisdictionPack {
            jurisdiction,
            ..PACK
        };
        assert_eq!(local.signing_bytes(), Err(Rejection::Provenance));
        local.provenance.reference = reference;
        let signed = first.sign(&local.signing_bytes()?);
        assert_eq!(
            local.validate(policy, BUNDLE, signed.as_ref(), &tenant_a),
            Err(Rejection::Signature)
        );
        assert_eq!(tenant_a.calls.take(), ["verify"]);
    }
    Ok(())
}

#[test]
fn corrected_provenance_requires_republication() -> Result<(), Rejection> {
    let publisher = publisher();
    let trust = TenantTrust::new(&publisher);
    let original = publisher.sign(&PACK.signing_bytes()?);
    for provenance in [
        Provenance {
            clean_room: false,
            ..PACK.provenance
        },
        Provenance {
            license: concat!("L", "GPL-3.0-only"),
            ..PACK.provenance
        },
        Provenance {
            reference: "EN-16931\0extra",
            ..PACK.provenance
        },
    ] {
        let invalid = JurisdictionPack { provenance, ..PACK };
        assert_eq!(invalid.signing_bytes(), Err(Rejection::Provenance));
        assert_eq!(
            invalid.validate(INSTALL, BUNDLE, original.as_ref(), &trust),
            Err(Rejection::Provenance)
        );
    }
    assert!(trust.calls.take().is_empty());
    let mut corrected = PACK;
    corrected.provenance.reference = "2006/112/EC";
    assert_eq!(
        corrected.validate(INSTALL, BUNDLE, original.as_ref(), &trust),
        Err(Rejection::Signature)
    );
    let replacement = publisher.sign(&corrected.signing_bytes()?);
    corrected.validate(INSTALL, BUNDLE, replacement.as_ref(), &trust)
}

#[test]
fn expiry_precedes_revocation_and_revocation_precedes_hashing() -> Result<(), Rejection> {
    let publisher = publisher();
    let mut trust = TenantTrust::new(&publisher);
    let signed = publisher.sign(&PACK.signing_bytes()?);
    let signature = signed.as_ref();
    let mut policy = Policy {
        now_utc: PACK.expires_at_utc - 1,
        ..INSTALL
    };
    PACK.validate(policy, BUNDLE, signature, &trust)?;
    assert_eq!(trust.calls.take(), ["verify", "hash"]);

    trust.authorized = None;
    for bundle in [BUNDLE, b"changed"] {
        assert_eq!(
            PACK.validate(policy, bundle, signature, &trust),
            Err(Rejection::Signature)
        );
        assert_eq!(trust.calls.take(), ["verify"]);
    }
    policy.now_utc = PACK.expires_at_utc;
    policy.installed_version = Some(PACK.version);
    assert_eq!(
        PACK.validate(policy, BUNDLE, signature, &trust),
        Err(Rejection::Validity)
    );
    policy.jurisdiction = Jurisdiction::US;
    assert_eq!(
        PACK.validate(policy, BUNDLE, signature, &trust),
        Err(Rejection::Jurisdiction)
    );
    assert!(trust.calls.take().is_empty());
    Ok(())
}

#[test]
fn exact_version_limit_binds_even_the_last_build_byte() -> Result<(), Rejection> {
    let publisher = publisher();
    let trust = TenantTrust::new(&publisher);
    let prefix = "2.10.0+";
    let shared = format!("{prefix}{}", "x".repeat(255 - prefix.len()));
    let version = format!("{shared}a");
    let other = format!("{shared}b");
    let pack = JurisdictionPack {
        version: &version,
        ..PACK
    };
    let rebuilt = JurisdictionPack {
        version: &other,
        ..PACK
    };
    let signature = publisher.sign(&pack.signing_bytes()?);
    pack.validate(INSTALL, BUNDLE, signature.as_ref(), &trust)?;
    assert_eq!(compare_semver(&version, &other)?, Ordering::Equal);
    assert_eq!(
        rebuilt.validate(INSTALL, BUNDLE, signature.as_ref(), &trust),
        Err(Rejection::Signature)
    );
    let installed = Policy {
        installed_version: Some(&version),
        ..INSTALL
    };
    let signed = publisher.sign(&rebuilt.signing_bytes()?);
    assert_eq!(
        rebuilt.validate(installed, BUNDLE, signed.as_ref(), &trust),
        Err(Rejection::NotNewer)
    );
    assert_eq!(trust.calls.take(), ["verify", "hash", "verify"]);

    let oversized = format!("{version}x");
    let overflow = u128::from(u64::MAX) + 1;
    for invalid in [
        oversized,
        format!("{overflow}.0.0"),
        format!("2.10.0-rc.{overflow}"),
    ] {
        let bad = JurisdictionPack {
            version: &invalid,
            ..pack
        };
        assert_eq!(bad.signing_bytes(), Err(Rejection::Version));
        assert_eq!(
            bad.validate(INSTALL, BUNDLE, signature.as_ref(), &trust),
            Err(Rejection::Version)
        );
        let stale = Policy {
            installed_version: Some(&invalid),
            ..INSTALL
        };
        assert_eq!(
            pack.validate(stale, BUNDLE, signature.as_ref(), &trust),
            Err(Rejection::Version)
        );
    }
    assert!(trust.calls.take().is_empty());
    Ok(())
}

#[test]
fn maximum_numeric_identifiers_and_utc_bounds_are_exact() -> Result<(), Rejection> {
    let publisher = publisher();
    let trust = TenantTrust::new(&publisher);
    let max = u64::MAX;
    let version = format!("{max}.0.0-rc.{max}");
    let previous = format!("{max}.0.0-rc.{}", max - 1);
    let mut pack = JurisdictionPack {
        version: &version,
        valid_from_utc: 0,
        expires_at_utc: 253_402_300_799,
        ..PACK
    };
    let signature = publisher.sign(&pack.signing_bytes()?);
    let end = pack.expires_at_utc;
    for (now_utc, expected) in [
        (i64::MIN, Err(Rejection::Validity)),
        (-1, Err(Rejection::Validity)),
        (0, Ok(())),
        (end - 1, Ok(())),
        (end, Err(Rejection::Validity)),
        (i64::MAX, Err(Rejection::Validity)),
    ] {
        let policy = Policy {
            now_utc,
            installed_version: Some(&previous),
            ..INSTALL
        };
        assert_eq!(
            pack.validate(policy, BUNDLE, signature.as_ref(), &trust),
            expected
        );
    }
    pack.expires_at_utc += 1;
    assert_eq!(pack.signing_bytes(), Err(Rejection::Validity));
    assert_eq!(
        pack.validate(INSTALL, BUNDLE, signature.as_ref(), &trust),
        Err(Rejection::Validity)
    );
    Ok(())
}

#[test]
fn admission_requires_exact_envelope_and_entire_binary_bundle() -> Result<(), Rejection> {
    let publisher = publisher();
    let mut trust = TenantTrust::new(&publisher);
    let signed = publisher.sign(&PACK.signing_bytes()?);
    let signature = signed.as_ref();
    let extended = [signature, &[0]].concat();
    for invalid in [&signature[..63], extended.as_slice(), &[0; 64]] {
        assert_eq!(
            PACK.validate(INSTALL, BUNDLE, invalid, &trust),
            Err(Rejection::Signature)
        );
    }
    let digest = format!("{}0", PACK.bundle_sha256);
    let invalid = JurisdictionPack {
        bundle_sha256: &digest,
        ..PACK
    };
    assert_eq!(invalid.signing_bytes(), Err(Rejection::Digest));
    assert_eq!(
        invalid.validate(INSTALL, BUNDLE, signature, &trust),
        Err(Rejection::Digest)
    );
    assert_eq!(
        PACK.validate(INSTALL, b"", signature, &trust),
        Err(Rejection::EmptyBundle)
    );
    assert!(trust.calls.take().is_empty());

    let appended = [BUNDLE, b"\0extra"].concat();
    for altered in [&BUNDLE[..BUNDLE.len() - 1], appended.as_slice()] {
        assert_eq!(
            PACK.validate(INSTALL, altered, signature, &trust),
            Err(Rejection::DigestMismatch)
        );
        assert_eq!(trust.calls.take(), ["verify", "hash"]);
    }
    trust.hash_available = false;
    assert_eq!(
        PACK.validate(INSTALL, BUNDLE, signature, &trust),
        Err(Rejection::DigestMismatch)
    );
    trust.hash_available = true;
    PACK.validate(INSTALL, BUNDLE, signature, &trust)
}

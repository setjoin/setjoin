//! Offline pack publication and the boundary with sidecar admission.

use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair, UnparsedPublicKey, ED25519};
use setjoin_platform::jurisdiction_pack_manifest::{
    Jurisdiction, JurisdictionPack, Policy, Provenance, Rejection, Verifier,
};
use setjoin_platform::sidecar_license_admission_gate::{AdmissionGate, Tier, CATALOG};
use setjoin_platform::workload_switches::{Denial, WorkloadKey};
use sha2::{Digest, Sha256};

// Use identical bundle bytes across regions to isolate the signed metadata.
const BUNDLE: &[u8] = b"ledger.csv\0debit,credit\n";
const DIGEST: &str = "d41cc34f873b972a7e24713c2a026c8fa5b8a14d3abbfab6cda8288d4438e80a";
const REGIONS: [(Jurisdiction, &str, [&str; 2]); 3] = [
    (Jurisdiction::CN, "CN", ["CAS", "PRC-VAT-Law"]),
    (Jurisdiction::US, "US", ["IRS-1099", "Wayfair-2018"]),
    (Jurisdiction::EU, "EU", ["EN-16931", "2006/112/EC"]),
];

fn pack(jurisdiction: Jurisdiction, reference: &str) -> JurisdictionPack<'_> {
    JurisdictionPack {
        jurisdiction,
        version: "1.0.0",
        bundle_sha256: DIGEST,
        provenance: Provenance {
            clean_room: true,
            license: "MIT",
            reference,
        },
        valid_from_utc: 100,
        expires_at_utc: 200,
    }
}

fn install(jurisdiction: Jurisdiction) -> Policy<'static> {
    Policy {
        jurisdiction,
        installed_version: None,
        now_utc: 100,
    }
}

fn publisher() -> Ed25519KeyPair {
    let key = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("generate test key");
    Ed25519KeyPair::from_pkcs8(key.as_ref()).expect("load test key")
}

struct Trust<'a>(Jurisdiction, &'a [u8]);

impl Verifier for Trust<'_> {
    fn verify_ed25519(
        &self,
        jurisdiction: Jurisdiction,
        message: &[u8],
        signature: &[u8; 64],
    ) -> bool {
        jurisdiction == self.0
            && UnparsedPublicKey::new(&ED25519, self.1)
                .verify(message, signature)
                .is_ok()
    }

    fn sha256(&self, bundle: &[u8]) -> Option<[u8; 32]> {
        Some(Sha256::digest(bundle).into())
    }
}

#[test]
fn each_public_reference_is_bound_to_exactly_one_jurisdiction() -> Result<(), Rejection> {
    let publisher = publisher();
    for (region, code, references) in REGIONS {
        assert_eq!(code.parse::<Jurisdiction>(), Ok(region));
        assert_eq!(region.code(), code);
        for reference in references {
            let original = pack(region, reference);
            let wire = format!(
                "setjoin.jurisdiction-pack.v1\n{code}\n1.0.0\n{DIGEST}\ntrue\nMIT\n{reference}\n100\n200\n"
            );
            assert_eq!(original.signing_bytes()?, wire.as_bytes());
            let signed = publisher.sign(wire.as_bytes());
            let signature = signed.as_ref();
            for (target, _, local) in REGIONS {
                let trust = Trust(target, publisher.public_key().as_ref());
                let policy = install(target);
                if target == region {
                    original.validate(policy, BUNDLE, signature, &trust)?;
                    continue;
                }
                assert_eq!(
                    original.validate(policy, BUNDLE, signature, &trust),
                    Err(Rejection::Jurisdiction)
                );
                let relabeled = pack(target, reference);
                assert_eq!(relabeled.signing_bytes(), Err(Rejection::Provenance));
                assert_eq!(
                    relabeled.validate(policy, BUNDLE, signature, &trust),
                    Err(Rejection::Provenance)
                );
                // Even a publisher trusted in both regions must sign the local declaration.
                assert_eq!(
                    pack(target, local[0]).validate(policy, BUNDLE, signature, &trust),
                    Err(Rejection::Signature)
                );
            }
        }
    }
    for code in ["", "cn", "US ", " EU", "CN/US", "EU\0", "GB", "USA"] {
        assert_eq!(code.parse::<Jurisdiction>(), Err(Rejection::Jurisdiction));
    }
    Ok(())
}

#[test]
fn regional_upgrades_check_time_version_and_complete_bundle() -> Result<(), Rejection> {
    let publisher = publisher();
    for (region, _, [reference, _]) in REGIONS {
        let trust = Trust(region, publisher.public_key().as_ref());
        let manifest = pack(region, reference);
        let signed = publisher.sign(&manifest.signing_bytes()?);
        let signature = signed.as_ref();
        let mut policy = install(region);
        policy.installed_version = Some("1.0.0-rc.1");
        for (now, expected) in [
            (99, Err(Rejection::Validity)),
            (100, Ok(())),
            (199, Ok(())),
            (200, Err(Rejection::Validity)),
        ] {
            policy.now_utc = now;
            assert_eq!(
                manifest.validate(policy, BUNDLE, signature, &trust),
                expected,
                "{region:?} at {now}"
            );
        }
        policy.now_utc = 150;
        assert_eq!(
            manifest.validate(policy, BUNDLE, &signature[..63], &trust),
            Err(Rejection::Signature)
        );
        assert_eq!(
            manifest.validate(policy, &BUNDLE[..BUNDLE.len() - 1], signature, &trust),
            Err(Rejection::DigestMismatch)
        );
        for installed in ["1.0.0+rebuilt", "1.0.1"] {
            policy.installed_version = Some(installed);
            assert_eq!(
                manifest.validate(policy, BUNDLE, signature, &trust),
                Err(Rejection::NotNewer)
            );
        }
    }
    Ok(())
}

#[test]
fn addons_and_sidecar_metadata_are_not_pack_evidence() -> Result<(), Rejection> {
    let publisher = publisher();
    for (region, _, [reference, _]) in REGIONS {
        let trust = Trust(region, publisher.public_key().as_ref());
        let manifest = pack(region, reference);
        let signed = publisher.sign(&manifest.signing_bytes()?);
        let check = |candidate: JurisdictionPack<'_>, reason| {
            assert_eq!(candidate.signing_bytes(), Err(reason), "{candidate:?}");
            assert_eq!(
                candidate.validate(install(region), BUNDLE, signed.as_ref(), &trust),
                Err(reason),
                "{candidate:?}"
            );
        };
        let mut unverified = manifest;
        unverified.provenance.clean_room = false;
        check(unverified, Rejection::Provenance);
        for license in [concat!("LG", "PL-3.0-only"), "MIT OR Apache-2.0"] {
            let mut other = manifest;
            other.provenance.license = license;
            check(other, Rejection::Provenance);
        }
        for name in [
            concat!("Od", "oo"),
            concat!("l10n", "_cn"),
            concat!("l10n", "_us"),
            concat!("l10n", "_eu"),
        ] {
            check(pack(region, name), Rejection::Provenance);
        }
        for (app, _) in CATALOG {
            check(pack(region, app), Rejection::Provenance);
            let repo = format!("storytold/{app}");
            check(pack(region, &repo), Rejection::Provenance);
        }
        let image_digest = format!("sha256:{DIGEST}");
        let image = JurisdictionPack {
            bundle_sha256: &image_digest,
            ..manifest
        };
        check(image, Rejection::Digest);
        manifest.validate(install(region), BUNDLE, signed.as_ref(), &trust)?;
    }
    Ok(())
}

#[test]
fn sidecar_catalog_is_separate_from_pack_codes_and_workload_switches() {
    assert_eq!(AdmissionGate::default(), AdmissionGate::Off);
    assert!(WorkloadKey::try_from("feature.office_editing").is_ok());
    let mut counts = [0; 3];
    for (app, tier) in CATALOG {
        assert_eq!(app.parse::<Jurisdiction>(), Err(Rejection::Jurisdiction));
        let key = format!("feature.{app}");
        assert_eq!(
            WorkloadKey::try_from(key.as_str()),
            Err(Denial::UnknownWorkload),
            "{app}"
        );
        match tier {
            Tier::CoreOfficeEngine => counts[0] += 1,
            Tier::ThirdPartySidecar => counts[1] += 1,
            Tier::OperatorDesktopOnly => {
                assert_eq!(app, "boxcraft");
                counts[2] += 1;
            }
        }
    }
    assert_eq!(counts, [4, 15, 1]);
}

#[test]
fn published_manifests_and_catalog_ids_are_free_of_forbidden_names() -> Result<(), Rejection> {
    let check = |text: &str| {
        let normalized = text.to_ascii_lowercase();
        for marker in [
            concat!("calendar", "set"),
            concat!("chat", "set"),
            concat!("lg", "pl"),
            concat!("od", "oo"),
            concat!("l10n", "_"),
        ] {
            assert!(
                !normalized.contains(marker),
                "unexpected {marker} in {text:?}"
            );
        }
    };
    for (region, _, references) in REGIONS {
        for reference in references {
            let mut manifest = pack(region, reference);
            for license in ["MIT", "Apache-2.0", "PolyForm-Noncommercial-1.0.0"] {
                manifest.provenance.license = license;
                let bytes = manifest.signing_bytes()?;
                check(std::str::from_utf8(&bytes).expect("canonical ASCII manifest"));
            }
        }
    }
    for (app, _) in CATALOG {
        check(app);
    }
    Ok(())
}

use super::*;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde_json::{json, Value};

const TARGET: &str = "2027.10.10";
const PUBLISHED: &str = "2027-10-01T00:00:00Z";
const EXPIRES: &str = "2028-01-01T00:00:00Z";

fn scope() -> Scope {
    Scope::new(11, 22, 33, 44).expect("positive scope")
}

fn grant() -> EnterpriseGrant<'static> {
    EnterpriseGrant {
        scope: scope(),
        version: TARGET,
        valid_from: PUBLISHED,
        valid_until: "2027-11-01T00:00:00Z",
        grace_until: "2027-12-01T00:00:00Z",
    }
}

fn artifacts() -> Vec<Artifact<'static>> {
    [
        ("setjoind", "0755", "server"),
        ("mailctl", "0755", "cli"),
        ("webmail/index.html", "0644", "html"),
        ("webmail/_app/version.json", "0644", "version"),
        ("webmail/static-representations.v1.json", "0644", "assets"),
        ("sql/dbschema/V001__baseline.sql", "0644", "base"),
        ("sql/dbschema/V002__mail.sql", "0644", "migration"),
        ("webmail/empty", "0644", ""),
    ]
    .into_iter()
    .map(|(path, mode, data)| Artifact {
        path,
        mode,
        bytes: data.as_bytes(),
    })
    .collect()
}

fn document() -> Value {
    let files: Vec<_> = artifacts()
        .iter()
        .map(|a| {
            json!({
                "path": a.path, "mode": a.mode, "size": a.bytes.len(), "sha256": sha256(a.bytes)
            })
        })
        .collect();
    json!({
        "format": "setjoin.package.v1", "version": TARGET,
        "sourceCommit": "a".repeat(40), "channels": ["community", "enterprise"],
        "os": "linux", "arch": "amd64", "publishedAt": PUBLISHED, "expiresAt": EXPIRES,
        "minimumFreeBytes": 1, "schemaFloor": 1, "schemaVersion": 2,
        "registrySha256": "b".repeat(64), "majorBoundaries": ["2027.9.0", TARGET],
        "webmailBuildId": "fixture", "legacySources": [], "files": files,
        "migrations": [{"version": 2, "file": "V002__mail.sql",
            "sha256": sha256(b"migration"), "impact": "additive"}]
    })
}

struct Signed {
    raw: Vec<u8>,
    digest: String,
    signatures: Vec<Value>,
    roots: Vec<ReleaseKey<'static>>,
}

impl Signed {
    fn new(document: Value) -> Self {
        Self::sign(document.to_string().into_bytes())
    }

    fn sign(raw: Vec<u8>) -> Self {
        let mut roots = Vec::new();
        let mut signatures = Vec::new();
        for id in ["first", "second"] {
            let der = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).expect("test key");
            let key = Ed25519KeyPair::from_pkcs8(der.as_ref()).expect("read test key");
            roots.push(ReleaseKey {
                id,
                public_key: key.public_key().as_ref().try_into().expect("Ed25519 key"),
            });
            signatures.push(json!({
                "keyId": id, "signature": STANDARD_NO_PAD.encode(key.sign(&raw).as_ref())
            }));
        }
        Self {
            digest: sha256(&raw),
            raw,
            signatures,
            roots,
        }
    }

    fn plan(&self) -> Plan<'_> {
        Plan {
            scope: scope(),
            high_water: Checkpoint {
                scope: scope(),
                release: ReleasePin {
                    version: "2027.9.65535",
                    manifest_sha256:
                        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                },
            },
            target: ReleasePin {
                version: TARGET,
                manifest_sha256: &self.digest,
            },
            channel: Channel::Community,
            arch: "amd64",
            now: PUBLISHED,
            grant: None,
        }
    }

    fn run(&self, plan: &Plan<'_>, files: &[Artifact<'_>]) -> Result<Access, Rejection> {
        let detached = serde_json::to_vec(&self.signatures).expect("signature list");
        verify(plan, &self.roots, &self.raw, &detached, files)
    }

    fn check(&self) -> Result<Access, Rejection> {
        self.run(&self.plan(), &artifacts())
    }
}

#[test]
fn authenticates_original_bytes_and_every_distinct_signer() {
    let mut signed = Signed::new(document());
    assert_eq!(signed.check(), Ok(Access::Community));
    signed.raw.push(b' ');
    assert_eq!(signed.check(), Err(Rejection::Signatures));
    signed.raw.pop();
    let originals = signed.signatures.clone();
    for invalid in [
        vec![],
        vec![originals[0].clone()],
        vec![originals[0].clone(), originals[0].clone()],
        vec![
            originals[0].clone(),
            json!({"keyId":"unknown","signature":"AA"}),
        ],
        vec![
            originals[0].clone(),
            json!({"keyId":"second","signature":"AA=="}),
        ],
        vec![
            originals[0].clone(),
            json!({"keyId":"second","signature":originals[0]["signature"]}),
        ],
    ] {
        signed.signatures = invalid;
        assert_eq!(signed.check(), Err(Rejection::Signatures));
    }
    signed.signatures = originals;
    let second = signed.roots[1];
    signed.roots[1].public_key = signed.roots[0].public_key;
    assert_eq!(signed.check(), Err(Rejection::Signatures));
    signed.roots[1] = ReleaseKey {
        id: "first",
        ..second
    };
    assert_eq!(signed.check(), Err(Rejection::Signatures));
    signed.roots[1] = second;
    signed.roots.pop();
    assert_eq!(signed.check(), Err(Rejection::Signatures));
}

#[test]
fn document_limits_and_strict_detached_signature_shape() {
    let signed = Signed::new(document());
    let plan = signed.plan();
    let files = artifacts();
    let run = |raw: &[u8], detached: &[u8]| verify(&plan, &signed.roots, raw, detached, &files);
    assert_eq!(run(&vec![0; (8 << 20) + 1], &[]), Err(Rejection::Manifest));
    assert_eq!(
        run(&signed.raw, &vec![0; (64 << 10) + 1]),
        Err(Rejection::Signatures)
    );
    let list = serde_json::to_string(&signed.signatures).expect("signature list");
    for bad in [
        list.replacen('{', r#"{"keyId":"first","#, 1),
        list.replacen('{', r#"{"unexpected":0,"#, 1),
        format!("{list} []"),
    ] {
        assert_eq!(run(&signed.raw, bad.as_bytes()), Err(Rejection::Signatures));
    }
}

#[test]
fn numeric_order_exact_pins_and_cross_channel_high_water() {
    let signed = Signed::new(document());
    let mut plan = signed.plan();
    let files = artifacts();
    for prior in ["2026.12.65535", "2027.9.65535", "2027.10.9"] {
        plan.high_water.release.version = prior;
        assert_eq!(signed.run(&plan, &files), Ok(Access::Community));
    }
    plan.channel = Channel::Enterprise;
    plan.grant = Some(grant());
    for prior in ["2027.10.11", "2027.11.0", "2028.1.0"] {
        plan.high_water.release.version = prior;
        assert_eq!(signed.run(&plan, &files), Err(Rejection::Downgrade));
    }
    plan.high_water.release.version = TARGET;
    assert_eq!(signed.run(&plan, &files), Err(Rejection::Equivocation));
    plan.high_water.release = plan.target;
    assert_eq!(signed.run(&plan, &files), Ok(Access::Enterprise));
    let mut bytes = signed.raw.clone();
    bytes.push(b'\n');
    let changed = Signed::sign(bytes);
    plan.target.manifest_sha256 = &changed.digest;
    assert_eq!(changed.run(&plan, &files), Err(Rejection::Equivocation));
    let mut plan = signed.plan();
    plan.target.version = "2027.10.1";
    assert_eq!(signed.run(&plan, &files), Err(Rejection::TargetMismatch));
    plan.target.version = TARGET;
    plan.target.manifest_sha256 = &changed.digest;
    assert_eq!(signed.run(&plan, &files), Err(Rejection::TargetMismatch));
    plan.high_water.release.manifest_sha256 = "short";
    assert_eq!(signed.run(&plan, &files), Err(Rejection::Manifest));
}

#[test]
fn strict_calver_and_ordered_boundaries() {
    for bad in [
        "",
        "0.0.0",
        "027.1.1",
        "2027.0.1",
        "2027.01.1",
        "2027.13.1",
        "2027.1.01",
        "2027.1.+1",
        "2027.1.65536",
        "2027.1.0-rc1",
        "2027.1.0 ",
        "2027.1.0.1",
    ] {
        let mut doc = document();
        doc["version"] = json!(bad);
        assert_eq!(Signed::new(doc).check(), Err(Rejection::Version), "{bad}");
    }
    for boundaries in [
        json!([TARGET, TARGET]),
        json!([TARGET, "2027.9.0"]),
        json!(["2027.10.11"]),
    ] {
        let mut doc = document();
        doc["majorBoundaries"] = boundaries;
        assert_eq!(Signed::new(doc).check(), Err(Rejection::Version));
    }
}

#[test]
fn signed_json_still_requires_an_unambiguous_package_identity() {
    let raw = document().to_string();
    for malformed in [
        raw.replacen('{', r#"{"version":"2027.10.10","#, 1),
        format!("{raw} null"),
        "[]".to_owned(),
    ] {
        assert_eq!(
            Signed::sign(malformed.into_bytes()).check(),
            Err(Rejection::Manifest)
        );
    }
    for (field, value) in [
        ("format", json!("setjoin.package.v2")),
        ("arch", json!("arm64")),
        ("os", json!("other")),
        ("schemaFloor", json!(0)),
        ("schemaVersion", json!(0)),
        ("legacySources", json!([{}])),
        ("registrySha256", json!("A".repeat(64))),
        ("ownerId", json!(22)),
    ] {
        let mut doc = document();
        doc[field] = value;
        assert_eq!(
            Signed::new(doc).check(),
            Err(Rejection::Manifest),
            "{field}"
        );
    }
    for channels in [
        json!([]),
        json!(["enterprise"]),
        json!(["Community"]),
        json!(["community", "community"]),
        json!(["community", "preview"]),
    ] {
        let mut doc = document();
        doc["channels"] = channels;
        assert_eq!(Signed::new(doc).check(), Err(Rejection::Channel));
    }
}

#[test]
fn grant_cannot_expand_channels_and_a_single_signed_channel_is_enough() {
    let mut doc = document();
    doc["channels"] = json!(["community"]);
    let community = Signed::new(doc.clone());
    assert_eq!(community.check(), Ok(Access::Community));
    let mut plan = community.plan();
    plan.channel = Channel::Enterprise;
    plan.grant = Some(grant());
    assert_eq!(community.run(&plan, &artifacts()), Err(Rejection::Channel));

    doc["channels"] = json!(["enterprise"]);
    let enterprise = Signed::new(doc);
    let mut plan = enterprise.plan();
    plan.channel = Channel::Enterprise;
    plan.grant = Some(grant());
    assert_eq!(enterprise.run(&plan, &artifacts()), Ok(Access::Enterprise));
}

#[test]
fn inventory_is_a_bijection_over_exact_bytes_modes_and_sizes() {
    assert_eq!(
        sha256(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    let signed = Signed::new(document());
    let plan = signed.plan();
    let mut files = artifacts();
    files.reverse();
    assert_eq!(signed.run(&plan, &files), Ok(Access::Community));
    files.pop();
    assert_eq!(signed.run(&plan, &files), Err(Rejection::Inventory));
    for copy in [
        Artifact {
            bytes: b"SERVER",
            ..artifacts()[0]
        },
        Artifact {
            mode: "0644",
            ..artifacts()[0]
        },
        Artifact {
            path: "unexpected",
            ..artifacts()[0]
        },
        artifacts()[1],
    ] {
        let mut files = artifacts();
        files[0] = copy;
        assert_eq!(signed.run(&plan, &files), Err(Rejection::Inventory));
    }
    let mut extra = artifacts();
    extra.push(artifacts()[0]);
    assert_eq!(signed.run(&plan, &extra), Err(Rejection::Inventory));
    for value in [
        "a".repeat(63),
        "a".repeat(65),
        "g".repeat(64),
        sha256(b"server").to_uppercase(),
    ] {
        let mut doc = document();
        doc["files"][0]["sha256"] = json!(value);
        assert_eq!(Signed::new(doc).check(), Err(Rejection::Inventory));
    }
    let mut doc = document();
    doc["files"][0]["size"] = json!(7);
    assert_eq!(Signed::new(doc).check(), Err(Rejection::Inventory));
    let mut doc = document();
    doc["files"][0] = doc["files"][1].clone();
    assert_eq!(Signed::new(doc).check(), Err(Rejection::Inventory));
    let mut doc = document();
    doc["minimumFreeBytes"] = json!(u64::MAX);
    assert_eq!(Signed::new(doc).check(), Err(Rejection::Inventory));
}

#[test]
fn even_a_resigned_inventory_cannot_drop_core_files_or_skip_schema_history() {
    for index in 0..7 {
        let mut doc = document();
        let mut files = artifacts();
        files.remove(index);
        doc["files"]
            .as_array_mut()
            .expect("inventory")
            .remove(index);
        let signed = Signed::new(doc);
        assert_eq!(
            signed.run(&signed.plan(), &files),
            Err(Rejection::Inventory)
        );
    }
    let mut baseline = document();
    let mut files = artifacts();
    baseline["schemaVersion"] = json!(1);
    baseline["migrations"] = json!([]);
    baseline["files"]
        .as_array_mut()
        .expect("inventory")
        .remove(6);
    files.remove(6);
    let signed = Signed::new(baseline);
    assert_eq!(signed.run(&signed.plan(), &files), Ok(Access::Community));
}

#[test]
fn matching_unsafe_paths_and_divergent_migrations_are_refused() {
    for path in [
        "webmail/../x",
        "webmail//x",
        "webmail/./x",
        "webmail/\\x",
        "webmail/\0",
    ] {
        let mut doc = document();
        let mut files = artifacts();
        files[7].path = path;
        doc["files"][7]["path"] = json!(path);
        let signed = Signed::new(doc);
        assert_eq!(
            signed.run(&signed.plan(), &files),
            Err(Rejection::Inventory)
        );
    }
    for (field, value) in [
        ("version", json!(3)),
        ("file", json!("V002__other.sql")),
        ("sha256", json!(sha256(b"base"))),
        ("impact", json!("unknown")),
    ] {
        let mut doc = document();
        doc["migrations"][0][field] = value;
        assert_eq!(Signed::new(doc).check(), Err(Rejection::Inventory));
    }
}

#[test]
fn positive_and_exact_scope_required_on_checkpoint_and_enterprise_grant() {
    for bad in [i64::MIN, -1, 0] {
        assert!(Scope::new(bad, 22, 33, 44).is_err());
        assert!(Scope::new(11, bad, 33, 44).is_err());
        assert!(Scope::new(11, 22, bad, 44).is_err());
        assert!(Scope::new(11, 22, 33, bad).is_err());
    }
    let signed = Signed::new(document());
    for other in [
        Scope {
            tenant_id: 12,
            ..scope()
        },
        Scope {
            owner_id: 23,
            ..scope()
        },
        Scope {
            installation_id: 34,
            ..scope()
        },
        Scope {
            generation: 43,
            ..scope()
        },
        Scope {
            generation: 45,
            ..scope()
        },
    ] {
        let mut plan = signed.plan();
        plan.high_water.scope = other;
        assert_eq!(signed.run(&plan, &artifacts()), Err(Rejection::Scope));
        plan.high_water.scope = scope();
        plan.channel = Channel::Enterprise;
        plan.grant = Some(EnterpriseGrant {
            scope: other,
            ..grant()
        });
        assert_eq!(signed.run(&plan, &artifacts()), Err(Rejection::Scope));
    }
}

#[test]
fn manifest_lifetime_is_independent_of_entitlement() {
    let signed = Signed::new(document());
    let mut plan = signed.plan();
    for bad in ["2027-09-30T23:59:59Z", "2027-11-31T00:00:00Z", EXPIRES, ""] {
        plan.now = bad;
        assert_eq!(signed.run(&plan, &artifacts()), Err(Rejection::Lifetime));
    }
    plan.now = "2027-12-31T23:59:59Z";
    assert_eq!(signed.run(&plan, &artifacts()), Ok(Access::Community));
    let mut doc = document();
    doc["expiresAt"] = json!(PUBLISHED);
    assert_eq!(Signed::new(doc).check(), Err(Rejection::Lifetime));
}

#[test]
fn expiry_pauses_only_new_enterprise_access_without_community_fallback() {
    let signed = Signed::new(document());
    let mut plan = signed.plan();
    plan.channel = Channel::Enterprise;
    let files = artifacts();
    assert_eq!(signed.run(&plan, &files), Err(Rejection::Entitlement));
    for invalid in [
        EnterpriseGrant {
            version: "2027.10.1",
            ..grant()
        },
        EnterpriseGrant {
            valid_from: "2027-10-02T00:00:00Z",
            ..grant()
        },
        EnterpriseGrant {
            valid_until: PUBLISHED,
            ..grant()
        },
        EnterpriseGrant {
            grace_until: PUBLISHED,
            ..grant()
        },
        EnterpriseGrant {
            grace_until: "2027-12-01T00:00:00+00:00",
            ..grant()
        },
    ] {
        plan.grant = Some(invalid);
        assert_eq!(signed.run(&plan, &files), Err(Rejection::Entitlement));
    }
    plan.grant = Some(grant());
    for (now, expected) in [
        (PUBLISHED, Ok(Access::Enterprise)),
        ("2027-10-31T23:59:59Z", Ok(Access::Enterprise)),
        (grant().valid_until, Ok(Access::EnterpriseGrace)),
        ("2027-11-30T23:59:59Z", Ok(Access::EnterpriseGrace)),
        (grant().grace_until, Err(Rejection::EnterpriseExpired)),
        ("2027-12-31T23:59:59Z", Err(Rejection::EnterpriseExpired)),
    ] {
        plan.now = now;
        assert_eq!(signed.run(&plan, &files), expected);
    }
    plan.channel = Channel::Community;
    assert_eq!(signed.run(&plan, &files), Ok(Access::Community));
    plan.channel = Channel::Enterprise;
    plan.now = grant().valid_until;
    plan.grant = Some(EnterpriseGrant {
        grace_until: plan.now,
        ..grant()
    });
    assert_eq!(signed.run(&plan, &files), Err(Rejection::EnterpriseExpired));
}

#[test]
fn debug_does_not_emit_scope_payload_keys_or_plan_details() {
    let signed = Signed::new(document());
    assert_eq!(format!("{:?}", scope()), "Scope [redacted]");
    assert_eq!(format!("{:?}", signed.plan()), "Plan [redacted]");
    assert_eq!(format!("{:?}", grant()), "EnterpriseGrant [redacted]");
    assert_eq!(format!("{:?}", signed.roots[0]), "ReleaseKey [redacted]");
    assert_eq!(format!("{:?}", artifacts()[0]), "Artifact [redacted]");
}

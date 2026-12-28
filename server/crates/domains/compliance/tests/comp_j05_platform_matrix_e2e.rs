//! J05 (#1055) audit integrity for synthetic deployment, offline and accessibility evidence.
//! A verified log preserves the observations. The comparison verdict belongs to conditional access.

use setjoin_compliance::audit_hash_chain_guard::{
    verify, AuditEntry, Checkpoint, Error, Link, VerificationSummary,
};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    envelope::{Classification, Envelope, Expected, Kind, Scope, SCHEMA_VERSION},
    error::ContractError,
    ids::{ActorId, Digest, Generation},
};

const START: Checkpoint = Checkpoint {
    tenant_id: 7,
    sequence: 0,
    occurred_at_us: 0,
    digest: Digest([0; 32]),
};
const HEAD_DIGEST: &str = "27f7fe230d80d99e1d612e5d8d7be1378e31c06c941a6f12a1fbd166cbdb08a0";

// One receipt per platformDeployMatrix profile, including distinct Web and mobile devices.
// Independent audit-log v1 vectors use the one-based device number for sequence and time.
const RECEIPTS: [(&str, &str, &str); 10] = [
    (
        "j05.web-edge-nvda",
        "device=1 deployment=Available offline=none accessibility=keyboard+NVDA",
        "d6c36f2c9514fb8a29bbc52cfbdc1cdf34eaf45cc5ee898e5495d2af09d2bc50",
    ),
    (
        "j05.web-chrome-jaws",
        "device=2 deployment=Available offline=none accessibility=focus-lost",
        "eacfcbd6fc4468a5edd6a1f3ae17ee1e07c470734903cd62ec3c9cecea6bf4a6",
    ),
    (
        "j05.web-firefox-nvda",
        "device=3 deployment=WorkloadDisabled offline=pending accessibility=pending",
        "018d8a357e2a6ee1eea60a5dc74572b3ca7c2e897721b0ed25054894b019fc00",
    ),
    (
        "j05.web-safari-voiceover",
        "device=4 deployment=Available offline=read accessibility=keyboard+VoiceOver",
        "4bac4fbf92b81fd424a534c939a5a24b4b20ceddd14cc209439f49bc4f1c121e",
    ),
    (
        "j05.windows-narrator",
        "device=5 deployment=Available offline=edit-recheck-before-replay accessibility=keyboard+Narrator",
        "ab0143a694140b3207b1935199cb57f538bdb3d31ee845c33125b4744776f8fa",
    ),
    (
        "j05.mac-voiceover",
        "device=6 deployment=CannotInstall offline=pending accessibility=pending",
        "74964380eb4e5d247978cd596c7c85292da82c6b62930bf464ba8a67559d44cc",
    ),
    (
        "j05.ios-voiceover",
        "device=7 deployment=Available offline=read accessibility=VoiceOver",
        "b0d7bee675706572ae43651366063851ee787fe07062036ff7bcc13a3b2e80fd",
    ),
    (
        "j05.android-talkback",
        "device=8 deployment=Available offline=revoked-cache-cleared accessibility=TalkBack",
        "acbe7fc39137d5243df6cc9c36f9a042f11e04eed0d3559982c624b7cbafdebd",
    ),
    (
        "j05.vdi-nvda",
        "device=9 deployment=UserUnauthorized offline=pending accessibility=pending",
        "93721f20e1b3e69f69f15bdd2dcd44460f0b702fba4723cf4720f7250a642a46",
    ),
    (
        "j05.isolated-narrator",
        "device=10 deployment=Available offline=edit-no-replay accessibility=pending",
        HEAD_DIGEST,
    ),
];

fn matrix() -> [Link<'static>; 10] {
    let mut parent = START.digest;
    let mut sequence = 0;
    RECEIPTS.map(|(action, payload, hex)| {
        sequence += 1;
        let digest = Digest::from_hex(hex).unwrap();
        let link = Link {
            entry: AuditEntry {
                tenant_id: START.tenant_id,
                sequence,
                occurred_at_us: sequence,
                action,
                payload,
            },
            parent_digest: parent,
            digest,
        };
        parent = digest;
        link
    })
}

fn verify_matrix(links: &[Link<'_>]) -> Result<VerificationSummary, Error> {
    let end = Checkpoint {
        tenant_id: START.tenant_id,
        sequence: 10,
        occurred_at_us: 10,
        digest: Digest::from_hex(HEAD_DIGEST).unwrap(),
    };
    verify(START.tenant_id, START, end, links)
}

#[test]
fn complete_matrix_includes_denied_and_pending_observations() {
    let links = matrix();
    assert_eq!(
        verify_matrix(&links),
        Ok(VerificationSummary { checked: 10 })
    );

    // Removing the blocked Mac profile leaves a gap. Dropping the isolated device
    // leaves a valid prefix that must still fail against the independent checkpoint.
    let mut missing = links.to_vec();
    missing.remove(5);
    assert_eq!(verify_matrix(&missing), Err(Error::Gap));
    assert_eq!(verify_matrix(&links[..9]), Err(Error::Truncated));
}

#[test]
fn changing_a_single_deployment_offline_or_accessibility_result_breaks_the_chain() {
    for (profile, recorded, replacement) in [
        ("j05.web-firefox-nvda", "WorkloadDisabled", "Available"),
        ("j05.mac-voiceover", "CannotInstall", "Available"),
        ("j05.vdi-nvda", "UserUnauthorized", "Available"),
        ("j05.web-edge-nvda", "offline=none", "offline=read"),
        ("j05.windows-narrator", "edit-recheck-before-replay", "edit"),
        ("j05.ios-voiceover", "offline=read", "offline=edit"),
        ("j05.android-talkback", "revoked-cache-cleared", "edit"),
        ("j05.web-chrome-jaws", "focus-lost", "keyboard+JAWS"),
        (
            "j05.web-safari-voiceover",
            "keyboard+VoiceOver",
            "VoiceOver",
        ),
    ] {
        let mut links: [Link<'_>; 10] = matrix();
        let row = links
            .iter_mut()
            .find(|link| link.entry.action == profile)
            .unwrap();
        let changed = row.entry.payload.replace(recorded, replacement);
        assert_ne!(row.entry.payload, changed.as_str(), "{profile}");
        row.entry.payload = &changed;
        assert_eq!(
            verify_matrix(&links),
            Err(Error::DigestMismatch),
            "{profile}"
        );
    }
}

#[test]
fn queued_offline_reports_require_current_authority_and_identical_evidence_on_replay() {
    let owner = ActorId::new(11).unwrap();
    let current = Scope {
        tenant_id: START.tenant_id,
        owner,
        authority: AuthorityKey {
            actor: owner,
            scope: ResourceScope::User(owner),
            generation: Generation(3),
        },
    };
    let mut renewed = current;
    renewed.authority.generation = Generation(4);

    let links = matrix();
    verify_matrix(&links).unwrap();
    for link in links {
        let entry = link.entry;
        let key = format!("sample-9.{}", entry.action);
        let report = format!("record {} {}", entry.action, entry.payload);
        let stored = Envelope {
            schema_version: SCHEMA_VERSION,
            correlation_id: "initial",
            scope: current,
            kind: Kind::Idempotency { key: &key },
            payload: report.as_bytes(),
        };
        let mut retry = Envelope {
            correlation_id: "reconnect",
            ..stored
        };
        let recorded = Expected::Recorded(&stored);
        assert_eq!(
            retry.validate(current, recorded),
            Ok(Classification::Replay)
        );
        assert_eq!(
            retry.validate(renewed, recorded),
            Err(ContractError::StaleAuthority)
        );
        // A fresh request cannot revive a record from the previous grant.
        retry.scope = renewed;
        assert_eq!(
            retry.validate(renewed, recorded),
            Err(ContractError::StaleAuthority)
        );

        let (before, offline) = report.split_once("offline=").unwrap();
        let (_, after) = offline.split_once(' ').unwrap();
        let changed = format!("{before}offline=unverified {after}");
        let amended = Envelope {
            payload: changed.as_bytes(),
            ..stored
        };
        assert_eq!(
            amended.validate(current, recorded),
            Ok(Classification::Conflict)
        );
    }
}

#[test]
fn rehashing_a_claimed_screen_reader_pass_cannot_replace_pending_isolated_evidence() {
    let mut links = matrix();
    let isolated = &mut links[9];
    isolated.entry.payload =
        "device=10 deployment=Available offline=edit-no-replay accessibility=keyboard+Narrator";
    assert_eq!(verify_matrix(&links), Err(Error::DigestMismatch));

    // Even a valid v1 link for the changed observation conflicts with the pinned head.
    links[9].digest =
        Digest::from_hex("f72da09f849dcea334db8e409560f92df2aaf2dba1eb52cf2ce9948704a85d4a")
            .unwrap();
    assert_eq!(verify_matrix(&links), Err(Error::Fork));
}

#[test]
fn results_cannot_move_between_profiles_devices_or_tenants() {
    let mut relabeled = matrix();
    relabeled[0].entry.action = relabeled[1].entry.action;
    assert_eq!(verify_matrix(&relabeled), Err(Error::DigestMismatch));

    let mut substituted = matrix();
    substituted[7].entry.payload = substituted[6].entry.payload;
    assert_eq!(verify_matrix(&substituted), Err(Error::DigestMismatch));

    let mut foreign = matrix();
    foreign[4].entry.tenant_id += 1;
    assert_eq!(verify_matrix(&foreign), Err(Error::InvalidTenant));
}

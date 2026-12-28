//! I16 (#1008) in-memory grant, outbound mail DLP and consent audit checks.
//! Scope names and provider/region audiences are synthetic policy inputs.
//! The assistant planner and human approval workflow live in other domains.

use setjoin_authz::scope_token_binding_guard::{
    Binding, Denied, GrantStatus, ProofBinding, ScopeToken, ScopeTokenBindingGuard,
};
use setjoin_compliance::{
    audit_hash_chain_guard::{verify, AuditEntry, Checkpoint, Error, Link, VerificationSummary},
    dlp_exchange_policy::{
        evaluate, Action, DlpRule, OverrideError, OverrideStatus, PolicyTipOverride, SitMatch,
    },
};
use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};

const GRANT: Binding<'static> = Binding {
    tenant_id: 7,
    subject_id: 19,
    generation: 3,
    issuer: "policy.example",
    audience: "assistant/provider-a/eu",
};
const PROOF: ProofBinding = ProofBinding::Dpop([4; 32]);
const READ: &str = "assistant:read";
const ACT: &str = "assistant:act";
const EGRESS: &str = "assistant:egress";
const LOCAL_EDIT: &[&str] = &[READ, ACT];
const DISPATCH: &[&str] = &[READ, EGRESS];
const WRITEBACK: &[&str] = &[READ, ACT, EGRESS];
const CLAIMS: ScopeToken<'static> = ScopeToken {
    binding: GRANT,
    confirmation: Some(PROOF),
    scopes: WRITEBACK,
    nbf: 100,
    exp: 160,
};

fn guard() -> ScopeTokenBindingGuard<'static> {
    ScopeTokenBindingGuard::new(GRANT, PROOF, WRITEBACK, 0).unwrap()
}

#[test]
fn external_processing_and_writeback_require_distinct_permissions() {
    let mut guard = guard();
    for (scopes, dispatch, writeback) in [
        (&[READ][..], Err(Denied), Err(Denied)),
        (LOCAL_EDIT, Err(Denied), Err(Denied)),
        (&[ACT, EGRESS][..], Err(Denied), Err(Denied)),
        (DISPATCH, Ok(()), Err(Denied)),
        (WRITEBACK, Ok(()), Ok(())),
    ] {
        let claims = ScopeToken { scopes, ..CLAIMS };
        for (required, expected) in [(DISPATCH, dispatch), (WRITEBACK, writeback)] {
            assert_eq!(
                guard.authorize(
                    GrantStatus::Active(GRANT),
                    &claims,
                    Some(PROOF),
                    required,
                    100
                ),
                expected,
                "granted {scopes:?}, required {required:?}"
            );
        }
    }
    // A policy permitting only local work must reject even a signed wider grant.
    let mut local = ScopeTokenBindingGuard::new(GRANT, PROOF, LOCAL_EDIT, 0).unwrap();
    let local_claims = ScopeToken {
        scopes: LOCAL_EDIT,
        ..CLAIMS
    };
    let mut edit = |claims| {
        local.authorize(
            GrantStatus::Active(GRANT),
            claims,
            Some(PROOF),
            LOCAL_EDIT,
            100,
        )
    };
    assert_eq!(edit(&local_claims), Ok(()));
    assert_eq!(edit(&CLAIMS), Err(Denied));
    assert_eq!(
        local.authorize(
            GrantStatus::Active(GRANT),
            &CLAIMS,
            Some(PROOF),
            DISPATCH,
            100
        ),
        Err(Denied)
    );
}

#[test]
fn dispatch_rechecks_the_exact_destination_owner_and_live_grant_window() {
    let mut guard = guard();
    let mut dispatch = |status, now| guard.authorize(status, &CLAIMS, Some(PROOF), DISPATCH, now);
    assert_eq!(dispatch(GrantStatus::Active(GRANT), 99), Err(Denied));
    assert_eq!(dispatch(GrantStatus::Active(GRANT), 100), Ok(()));
    assert_eq!(dispatch(GrantStatus::Unavailable, 101), Err(Denied));
    for changed in [
        Binding {
            audience: "assistant/provider-b/eu",
            ..GRANT
        },
        Binding {
            audience: "assistant/provider-a/us",
            ..GRANT
        },
        Binding {
            tenant_id: 8,
            ..GRANT
        },
        Binding {
            subject_id: 20,
            ..GRANT
        },
    ] {
        assert_eq!(dispatch(GrantStatus::Active(changed), 101), Err(Denied));
    }
    assert_eq!(dispatch(GrantStatus::Active(GRANT), 159), Ok(()));
    assert_eq!(dispatch(GrantStatus::Active(GRANT), 160), Err(Denied));
    assert_eq!(dispatch(GrantStatus::Active(GRANT), 159), Err(Denied));
}

#[test]
fn an_external_grant_cannot_override_a_block_on_assistant_drafted_mail() {
    assert_eq!(
        guard().authorize(
            GrantStatus::Active(GRANT),
            &CLAIMS,
            Some(PROOF),
            WRITEBACK,
            110
        ),
        Ok(())
    );
    let rule = DlpRule {
        sit_id: "restricted-record",
        min_confidence: 80,
        min_count: 1,
        action: Action::OverrideWithJustification,
    };
    let rules = [
        rule,
        DlpRule {
            min_confidence: 95,
            action: Action::Block,
            ..rule
        },
    ];
    let request = PolicyTipOverride {
        justification: "Reviewed for release",
        false_positive: true,
    };
    let incident = |confidence| {
        let hit = SitMatch {
            sit_id: rule.sit_id,
            confidence,
            count: 1,
        };
        evaluate(&rules, &[hit], Some(request)).unwrap().unwrap()
    };
    let reviewed = incident(94);
    assert!(reviewed.allows_send());
    assert_eq!(
        reviewed.override_status,
        OverrideStatus::Accepted {
            false_positive: true
        }
    );
    let blocked = incident(95);
    assert_eq!(blocked.matched_rules.len(), 2);
    assert_eq!(blocked.action, Action::Block);
    assert_eq!(
        blocked.override_status,
        OverrideStatus::Rejected(OverrideError::NotAllowed)
    );
    assert!(!blocked.allows_send());
}

#[test]
fn withdrawal_stops_reuse_and_keeps_selection_and_result_evidence_verifiable() {
    // Independent v1 checkpoints cover metadata and digests only. The reviewed
    // selection excludes both surrounding pieces of the source message.
    let source = b"before project update after";
    let consent = format!(
        "op=41 actor={} generation={} action=rewrite object=8 revision=2 bytes=7..21 \
         input={:x} audience={} retention=none exit=settings",
        GRANT.subject_id,
        GRANT.generation,
        Sha256::digest(&source[7..21]),
        GRANT.audience
    );
    let confirmation = format!(
        "op=41 actor=19 result={:x}",
        Sha256::digest(b"status report")
    );
    let start = Checkpoint {
        tenant_id: GRANT.tenant_id,
        sequence: 0,
        occurred_at_us: 0,
        digest: Digest([0; 32]),
    };
    let first =
        Digest::from_hex("4c19b38e4314f1c4018c3c47208f672621c5708723ef92077d846cd5351a6b05")
            .unwrap();
    let second =
        Digest::from_hex("5872071fc67b6094dd4316e5fd8d0b0629f61d6dbb478cc6388103f78e806425")
            .unwrap();
    let end = Checkpoint {
        tenant_id: GRANT.tenant_id,
        sequence: 3,
        occurred_at_us: 120_000_000,
        digest: Digest::from_hex(
            "bf5f6a211aa3329f17cf724e654100efaf1e0afbdba93ef58014b2943a9d6fd9",
        )
        .unwrap(),
    };
    let links = [
        Link {
            entry: AuditEntry {
                tenant_id: GRANT.tenant_id,
                sequence: 1,
                occurred_at_us: 100_000_000,
                action: "assistant.consent",
                payload: &consent,
            },
            parent_digest: start.digest,
            digest: first,
        },
        Link {
            entry: AuditEntry {
                tenant_id: GRANT.tenant_id,
                sequence: 2,
                occurred_at_us: 110_000_000,
                action: "assistant.confirm",
                payload: &confirmation,
            },
            parent_digest: first,
            digest: second,
        },
        Link {
            entry: AuditEntry {
                tenant_id: GRANT.tenant_id,
                sequence: 3,
                occurred_at_us: 120_000_000,
                action: "assistant.withdraw",
                payload: "op=41 actor=19 generation=3",
            },
            parent_digest: second,
            digest: end.digest,
        },
    ];
    assert_eq!(
        verify(GRANT.tenant_id, start, end, &links),
        Ok(VerificationSummary { checked: 3 })
    );

    // Recheck independent live authority at the audited transitions. Even
    // verified history cannot restore access after the grant is withdrawn.
    let [consented, confirmed, withdrawn] = links.map(|link| link.entry.occurred_at_us / 1_000_000);
    let mut guard = guard();
    let mut check =
        |status, required, now| guard.authorize(status, &CLAIMS, Some(PROOF), required, now);
    assert_eq!(
        check(GrantStatus::Active(GRANT), DISPATCH, consented),
        Ok(())
    );
    assert_eq!(
        check(GrantStatus::Active(GRANT), WRITEBACK, confirmed),
        Ok(())
    );
    assert_eq!(
        check(GrantStatus::Revoked(GRANT), DISPATCH, withdrawn),
        Err(Denied)
    );
    for required in [DISPATCH, WRITEBACK] {
        assert_eq!(
            check(GrantStatus::Active(GRANT), required, withdrawn + 1),
            Err(Denied)
        );
    }

    assert_eq!(
        verify(GRANT.tenant_id, start, end, &links[..2]),
        Err(Error::Truncated)
    );
    for (index, payload) in [
        (0, consent.replace("7..21", "0..21")),
        (0, consent.replace("revision=2", "revision=3")),
        (0, consent.replace("retention=none", "retention=30d")),
        (1, confirmation.replace("op=41", "op=42")),
        (
            1,
            format!(
                "op=41 actor=19 result={:x}",
                Sha256::digest(b"other result")
            ),
        ),
    ] {
        let mut changed = links;
        changed[index].entry.payload = &payload;
        assert_eq!(
            verify(GRANT.tenant_id, start, end, &changed),
            Err(Error::DigestMismatch)
        );
    }
}

use super::*;
use VoucherDenial::*;

const VIEWER: RecapScope = RecapScope {
    tenant_id: 1,
    meeting_id: 2,
    viewer_id: 3,
    generation: 4,
};
const ACCESS: RecapAccess = RecapAccess {
    scope: VIEWER,
    attended: true,
    revoked: false,
    recap_allowed: true,
    valid_from_utc_secs: 100,
    expires_at_utc_secs: 200,
};
const RECORDING: Citation = Citation {
    tenant_id: 1,
    meeting_id: 2,
    source: Source::Recording(5),
    revision: 6,
};
const PLAYBACK: SourceGrant = SourceGrant {
    scope: VIEWER,
    source: RECORDING.source,
    revision: RECORDING.revision,
    readable: true,
};
const RECAP: Recap<'static> = Recap::new(VIEWER, "Meeting summary", &[RECORDING]);

#[test]
fn only_one_active_attendee_record_can_reveal_text() {
    let show = |access: &[RecapAccess]| RECAP.visible_to(VIEWER, access, &[PLAYBACK], 100);
    assert_eq!(show(&[ACCESS]), Some(RECAP.text));
    let revoked = RecapAccess {
        revoked: true,
        ..ACCESS
    };
    for denied in [
        revoked,
        RecapAccess {
            attended: false,
            ..ACCESS
        },
        RecapAccess {
            recap_allowed: false,
            ..ACCESS
        },
    ] {
        assert_eq!(show(&[denied]), None);
    }
    assert_eq!(show(&[]), None);
    assert_eq!(show(&[ACCESS, ACCESS]), None);
    assert_eq!(show(&[ACCESS, revoked]), None);
    assert_eq!(show(&[revoked, ACCESS]), None);
    for text in ["", " \t\n"] {
        let empty = Recap::new(VIEWER, text, &[RECORDING]);
        assert_eq!(empty.visible_to(VIEWER, &[ACCESS], &[PLAYBACK], 100), None);
    }
}

#[test]
fn recap_window_has_an_exclusive_end_and_no_clock_arithmetic() {
    let show = |access, now| RECAP.visible_to(VIEWER, &[access], &[PLAYBACK], now);
    for now in [i64::MIN, 0, 99, 200, i64::MAX] {
        assert_eq!(show(ACCESS, now), None);
    }
    assert_eq!(show(ACCESS, 199), Some(RECAP.text));
    for start in [0, 200, i64::MAX] {
        let access = RecapAccess {
            valid_from_utc_secs: start,
            ..ACCESS
        };
        assert_eq!(show(access, 150), None);
    }
}

fn scopes(id: i64) -> [RecapScope; 4] {
    [
        RecapScope {
            tenant_id: id,
            ..VIEWER
        },
        RecapScope {
            meeting_id: id,
            ..VIEWER
        },
        RecapScope {
            viewer_id: id,
            ..VIEWER
        },
        RecapScope {
            generation: id,
            ..VIEWER
        },
    ]
}

#[test]
fn viewer_rendering_membership_and_grants_must_agree() {
    for scope in scopes(9) {
        let other_access = RecapAccess { scope, ..ACCESS };
        let other_grant = SourceGrant { scope, ..PLAYBACK };
        assert_eq!(RECAP.visible_to(scope, &[ACCESS], &[PLAYBACK], 100), None);
        assert_eq!(
            RECAP.visible_to(VIEWER, &[other_access], &[PLAYBACK], 100),
            None
        );
        assert_eq!(
            RECAP.visible_to(VIEWER, &[ACCESS], &[other_grant], 100),
            None
        );
        assert_eq!(
            RECAP.visible_to(scope, &[other_access], &[other_grant], 100),
            None
        );
    }
    for scope in scopes(0) {
        let access = RecapAccess { scope, ..ACCESS };
        let grant = SourceGrant { scope, ..PLAYBACK };
        let citation = Citation {
            tenant_id: scope.tenant_id,
            meeting_id: scope.meeting_id,
            ..RECORDING
        };
        let recap = Recap::new(scope, RECAP.text, std::slice::from_ref(&citation));
        assert_eq!(recap.visible_to(scope, &[access], &[grant], 100), None);
    }
}

#[test]
fn every_distinct_source_requires_its_own_current_grant() {
    let transcript = Citation {
        source: Source::Transcript(5),
        ..RECORDING
    };
    let read = SourceGrant {
        source: transcript.source,
        ..PLAYBACK
    };
    let show = |citations: &[Citation], grants: &[SourceGrant]| {
        let recap = Recap::new(VIEWER, RECAP.text, citations);
        recap.visible_to(VIEWER, &[ACCESS], grants, 100) == Some(RECAP.text)
    };
    let both = [RECORDING, transcript];
    assert!(show(&both, &[read, PLAYBACK]));
    assert!(!show(&[], &[]));
    assert!(!show(&both, &[PLAYBACK]));
    assert!(!show(&[RECORDING], &[PLAYBACK, read]));
    assert!(!show(&[transcript], &[PLAYBACK]));
    assert!(!show(&both, &[PLAYBACK, PLAYBACK]));
    assert!(!show(&[RECORDING, RECORDING], &[PLAYBACK, read]));
    for denied in [
        SourceGrant {
            readable: false,
            ..read
        },
        SourceGrant {
            revision: 7,
            ..read
        },
        SourceGrant {
            source: Source::Transcript(7),
            ..read
        },
    ] {
        assert!(!show(&both, &[PLAYBACK, denied]));
    }
    for foreign in [
        Citation {
            tenant_id: 7,
            ..RECORDING
        },
        Citation {
            meeting_id: 7,
            ..RECORDING
        },
    ] {
        assert!(!show(&[foreign], &[PLAYBACK]));
    }
    for invalid in [
        Citation {
            source: Source::Recording(0),
            ..RECORDING
        },
        Citation {
            source: Source::Transcript(-1),
            ..RECORDING
        },
        Citation {
            revision: 0,
            ..RECORDING
        },
    ] {
        let grant = SourceGrant {
            source: invalid.source,
            revision: invalid.revision,
            ..PLAYBACK
        };
        assert!(!show(&[invalid], &[grant]));
    }
}

#[test]
fn excess_sources_suppress_the_whole_recap() {
    let mut citations = Vec::new();
    let mut grants = Vec::new();
    for id in 1..=257 {
        let source = Source::Recording(id);
        citations.push(Citation {
            source,
            ..RECORDING
        });
        grants.push(SourceGrant { source, ..PLAYBACK });
    }
    let show = |len: usize| {
        let recap = Recap::new(VIEWER, RECAP.text, &citations[..len]);
        recap.visible_to(VIEWER, &[ACCESS], &grants[..len], 100) == Some(RECAP.text)
    };
    assert!(show(256));
    assert!(!show(257));
}

const POLICY: VoucherPolicy = VoucherPolicy {
    tenant_id: 1,
    company_id: 2,
    min_confidence_bps: 9_500,
};
const PAYLOAD: &str = r#"{"amount_minor":4250,"currency":"USD"}"#;

fn voucher() -> VoucherExtraction {
    VoucherExtraction {
        tenant_id: 1,
        company_id: 2,
        node_id: 3,
        version_id: 4,
        payload_sha256: Sha256::digest(PAYLOAD.as_bytes()).into(),
        confidence_bps: 9_500,
        extracted_at_utc_secs: 100,
    }
}

fn claim() -> ReviewClaim {
    ReviewClaim {
        reviewer_id: 5,
        reviewer_kind: ReviewerKind::DirectHuman,
        tenant_id: 1,
        company_id: 2,
        decision: ReviewDecision::Approved,
        reviewed: voucher(),
        reviewed_at_utc_secs: 110,
        expires_at_utc_secs: 150,
    }
}

fn denied(
    policy: VoucherPolicy,
    draft: VoucherExtraction,
    payload: &str,
    approval: Option<HumanApproval>,
    now: i64,
    reason: VoucherDenial,
) {
    let mut called = false;
    let result = policy.submit_to_ledger(&draft, payload, approval, now, |_, _, _| called = true);
    assert_eq!(result, Err(reason));
    assert!(!called);
}

#[test]
fn even_perfect_ocr_requires_review_before_the_ledger_callback() -> Result<(), VoucherDenial> {
    for confidence_bps in [9_500, 10_000] {
        let draft = VoucherExtraction {
            confidence_bps,
            ..voucher()
        };
        POLICY.check_extraction(&draft, 100)?;
        denied(POLICY, draft, PAYLOAD, None, 110, HumanReviewRequired);
        let approval = POLICY.approval_from_claim(ReviewClaim {
            reviewed: draft,
            ..claim()
        })?;
        let reviewer = POLICY.submit_to_ledger(
            &draft,
            PAYLOAD,
            Some(approval),
            110,
            |submitted, bytes, reviewer| {
                assert!(*submitted == draft);
                assert_eq!(bytes, PAYLOAD);
                reviewer
            },
        )?;
        assert_eq!(reviewer, 5);
    }
    Ok(())
}

#[test]
fn only_explicit_approval_by_a_direct_human_in_scope_is_eligible() {
    let reject = |review| {
        assert_eq!(
            POLICY.approval_from_claim(review).err(),
            Some(HumanReviewRequired)
        );
    };
    for decision in [
        ReviewDecision::Pending,
        ReviewDecision::Rejected,
        ReviewDecision::Revoked,
    ] {
        reject(ReviewClaim {
            decision,
            ..claim()
        });
    }
    for reviewer_kind in [
        ReviewerKind::Agent,
        ReviewerKind::Guest,
        ReviewerKind::Impersonated,
    ] {
        reject(ReviewClaim {
            reviewer_kind,
            ..claim()
        });
    }
    reject(ReviewClaim {
        tenant_id: 9,
        ..claim()
    });
    reject(ReviewClaim {
        company_id: 9,
        ..claim()
    });
    reject(ReviewClaim {
        reviewer_id: 0,
        ..claim()
    });
}

#[test]
fn extraction_review_and_submission_must_be_in_order() -> Result<(), VoucherDenial> {
    let early = ReviewClaim {
        reviewed_at_utc_secs: 99,
        ..claim()
    };
    assert_eq!(
        POLICY.approval_from_claim(early).err(),
        Some(InvalidExtraction)
    );
    for expires_at_utc_secs in [i64::MIN, 110] {
        let invalid = ReviewClaim {
            expires_at_utc_secs,
            ..claim()
        };
        assert_eq!(
            POLICY.approval_from_claim(invalid).err(),
            Some(HumanReviewRequired)
        );
    }
    for now in [109, 150, i64::MAX] {
        let approval = POLICY.approval_from_claim(claim())?;
        denied(
            POLICY,
            voucher(),
            PAYLOAD,
            Some(approval),
            now,
            HumanReviewRequired,
        );
    }
    let approval = POLICY.approval_from_claim(claim())?;
    POLICY.submit_to_ledger(&voucher(), PAYLOAD, Some(approval), 149, |_, _, _| ())
}

#[test]
fn malformed_policy_extraction_and_low_scores_fail_closed() {
    let draft = voucher();
    for min_confidence_bps in [i64::MIN, 0, 10_001, i64::MAX] {
        let policy = VoucherPolicy {
            min_confidence_bps,
            ..POLICY
        };
        assert_eq!(policy.check_extraction(&draft, 100), Err(InvalidPolicy));
    }
    for policy in [
        VoucherPolicy {
            tenant_id: 0,
            ..POLICY
        },
        VoucherPolicy {
            company_id: -1,
            ..POLICY
        },
    ] {
        assert_eq!(policy.check_extraction(&draft, 100), Err(InvalidPolicy));
    }
    for reviewed in [
        VoucherExtraction {
            tenant_id: 2,
            ..draft
        },
        VoucherExtraction {
            company_id: 1,
            ..draft
        },
        VoucherExtraction {
            node_id: 0,
            ..draft
        },
        VoucherExtraction {
            version_id: -1,
            ..draft
        },
        VoucherExtraction {
            payload_sha256: [0; 32],
            ..draft
        },
        VoucherExtraction {
            confidence_bps: -1,
            ..draft
        },
        VoucherExtraction {
            confidence_bps: 10_001,
            ..draft
        },
        VoucherExtraction {
            confidence_bps: i64::MAX,
            ..draft
        },
        VoucherExtraction {
            extracted_at_utc_secs: 0,
            ..draft
        },
        VoucherExtraction {
            extracted_at_utc_secs: i64::MAX,
            ..draft
        },
    ] {
        let review = ReviewClaim {
            reviewed,
            ..claim()
        };
        assert_eq!(
            POLICY.approval_from_claim(review).err(),
            Some(InvalidExtraction)
        );
    }
    for confidence_bps in [0, 9_499] {
        let reviewed = VoucherExtraction {
            confidence_bps,
            ..draft
        };
        let review = ReviewClaim {
            reviewed,
            ..claim()
        };
        assert_eq!(
            POLICY.approval_from_claim(review).err(),
            Some(LowConfidence)
        );
    }
}

#[test]
fn changing_the_draft_or_policy_invalidates_approval() -> Result<(), VoucherDenial> {
    let draft = voucher();
    for changed in [
        VoucherExtraction {
            node_id: 7,
            ..draft
        },
        VoucherExtraction {
            version_id: 7,
            ..draft
        },
        VoucherExtraction {
            payload_sha256: [7; 32],
            ..draft
        },
        VoucherExtraction {
            confidence_bps: 9_501,
            ..draft
        },
        VoucherExtraction {
            extracted_at_utc_secs: 101,
            ..draft
        },
    ] {
        let approval = POLICY.approval_from_claim(claim())?;
        denied(
            POLICY,
            changed,
            PAYLOAD,
            Some(approval),
            120,
            HumanReviewRequired,
        );
    }
    for (min_confidence_bps, reason) in [(9_000, HumanReviewRequired), (9_501, LowConfidence)] {
        let changed = VoucherPolicy {
            min_confidence_bps,
            ..POLICY
        };
        let approval = POLICY.approval_from_claim(claim())?;
        denied(changed, draft, PAYLOAD, Some(approval), 120, reason);
    }
    Ok(())
}

#[test]
fn payload_is_checked_in_full_before_handoff() -> Result<(), VoucherDenial> {
    let approval = POLICY.approval_from_claim(claim())?;
    denied(
        POLICY,
        voucher(),
        "changed",
        Some(approval),
        120,
        InvalidExtraction,
    );
    let oversized = "x".repeat(MAX_PAYLOAD_BYTES + 1);
    for payload in ["", "  \n", oversized.as_str()] {
        let reviewed = VoucherExtraction {
            payload_sha256: Sha256::digest(payload.as_bytes()).into(),
            ..voucher()
        };
        let approval = POLICY.approval_from_claim(ReviewClaim {
            reviewed,
            ..claim()
        })?;
        denied(
            POLICY,
            reviewed,
            payload,
            Some(approval),
            120,
            InvalidExtraction,
        );
    }
    Ok(())
}

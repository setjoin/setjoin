//! J01 (#1010) in-memory preflight. All candidates and owner snapshots are synthetic.

use setjoin_conditional_access::first_round_candidate_audit::{
    verify_roster, Audit, AuditError, Candidate, ClassicDates, ClassicLifecycle, Disposition,
    Evidence, Original, OwnerSignOff, Review, FIRST_ROUND_SIZE,
};

const TENANT: i64 = 17;
const AS_OF: &str = "2024-03-01";
const CLASSIC: ClassicDates<'static> = ClassicDates {
    tenant_id: TENANT,
    retirement: Some("2027-06-30"),
    deprecation: Some("2026-06-30"),
};

fn ids() -> [String; 68] {
    std::array::from_fn(|i| format!("round1:{}", i + 1))
}

fn reviewed(candidate: Candidate<'_>) -> Review<'_> {
    Review {
        candidate,
        sign_off: Some(OwnerSignOff {
            owner_id: 23,
            signed_on: AS_OF,
            reviewed: candidate,
        }),
    }
}

fn roster(ids: &[String]) -> Vec<Review<'_>> {
    ids.iter()
        .map(|id| {
            reviewed(Candidate {
                tenant_id: TENANT,
                original_id: id,
                app: "Mail",
                requirement: "Preserve the selected folder after reconnect",
                source_url: "https://example.invalid/guide#reconnect",
                source_date: "2024-02-29",
                product_version: "fixture-v1",
                applicability: "Desktop client after offline use",
                evidence_url: "https://example.invalid/comparison?run=1",
                evidence: Evidence::SyntheticComparison,
                expected: "Selected folder",
                actual: "Inbox",
                difference: "Selection reset on reconnect",
                classic_lifecycle: ClassicLifecycle::Unrelated,
                proposed: Disposition::ProposeNew,
                duplicate_of: None,
            })
        })
        .collect()
}

fn audit<'a>(reviews: &'a [Review<'a>]) -> Result<Audit<'a>, AuditError> {
    verify_roster(TENANT, AS_OF, &CLASSIC, reviews)
}

// A separate synthetic extract. It has no owner verdicts or signatures.
fn originals(ids: &[String; 68]) -> [Original<'_>; 68] {
    ids.each_ref().map(|id| Original {
        tenant_id: TENANT,
        original_id: id,
        app: "Mail",
        requirement: "Preserve the selected folder after reconnect",
        source_url: "https://example.invalid/guide#reconnect",
        source_date: "2024-02-29",
        product_version: "fixture-v1",
        applicability: "Desktop client after offline use",
        evidence_url: "https://example.invalid/comparison?run=1",
        evidence: Evidence::SyntheticComparison,
        expected: "Selected folder",
        actual: "Inbox",
        difference: "Selection reset on reconnect",
        classic_lifecycle: ClassicLifecycle::Unrelated,
        duplicate_of: None,
    })
}

#[test]
fn a_matching_signature_cannot_fill_another_originals_place() -> Result<(), AuditError> {
    let labels = ids();
    let mut reviews = roster(&labels);
    let mut extract = originals(&labels);
    let draft = audit(&reviews)?;
    assert_eq!(draft.complete_for(&extract), Ok(true));
    extract.reverse();
    assert_eq!(draft.complete_for(&extract), Ok(true));
    let last = reviews[67].candidate;
    for original_id in ["round1:69", "round1:068", "ROUND1:68"] {
        reviews[67] = reviewed(Candidate {
            original_id,
            ..last
        });
        assert_eq!(
            audit(&reviews)?.complete_for(&extract),
            Err(AuditError::OriginalMismatch)
        );
    }
    reviews[67] = reviewed(Candidate {
        proposed: Disposition::KeepAsEvidence,
        ..last
    });
    assert_eq!(audit(&reviews)?.complete_for(&extract), Ok(true));
    reviews[0].sign_off = None;
    assert_eq!(audit(&reviews)?.complete_for(&extract), Ok(false));
    reviews[67] = reviewed(Candidate {
        evidence_url: "https://example.invalid/comparison?run=2",
        ..last
    });
    assert_eq!(
        audit(&reviews)?.complete_for(&extract),
        Err(AuditError::OriginalMismatch)
    );
    Ok(())
}

#[test]
fn completion_requires_a_complete_distinct_tenant_extract() -> Result<(), AuditError> {
    let labels = ids();
    let reviews = roster(&labels);
    let draft = audit(&reviews)?;
    let mut extract = originals(&labels).to_vec();
    assert_eq!(draft.complete_for(&[]), Err(AuditError::WrongCount));
    assert_eq!(
        draft.complete_for(&extract[..67]),
        Err(AuditError::WrongCount)
    );
    let first = extract[0];
    extract.push(first);
    assert_eq!(draft.complete_for(&extract), Err(AuditError::WrongCount));
    extract[67] = first;
    assert_eq!(
        draft.complete_for(&extract[..68]),
        Err(AuditError::DuplicateId)
    );
    extract[67].original_id = " ";
    assert_eq!(
        draft.complete_for(&extract[..68]),
        Err(AuditError::InvalidId)
    );
    extract[67].original_id = "round1:68";
    extract[67].tenant_id = TENANT + 1;
    assert_eq!(
        draft.complete_for(&extract[..68]),
        Err(AuditError::InvalidTenant)
    );
    Ok(())
}

#[test]
fn original_facts_survive_repeated_review_and_classic_stays_pending() -> Result<(), AuditError> {
    let labels = ids();
    let mut reviews = roster(&labels);
    let mut extract = originals(&labels);
    let current = reviews[0].candidate;
    let reject = |change: fn(&mut Candidate<'_>)| -> Result<(), AuditError> {
        let mut changed = current;
        change(&mut changed);
        let mut submitted = roster(&labels);
        submitted[0] = reviewed(changed);
        assert_eq!(
            audit(&submitted)?.complete_for(&extract),
            Err(AuditError::OriginalMismatch),
            "{changed:?}"
        );
        Ok(())
    };
    reject(|c| c.app = "Notes")?;
    reject(|c| c.requirement = "A different requirement")?;
    reject(|c| c.source_url = "https://example.invalid/other")?;
    reject(|c| c.source_date = "2024-02-28")?;
    reject(|c| c.product_version = "fixture-v2")?;
    reject(|c| c.applicability = "Mobile")?;
    reject(|c| c.evidence_url = "https://example.invalid/other")?;
    reject(|c| c.evidence = Evidence::Document)?;
    reject(|c| c.expected = "New target")?;
    reject(|c| c.actual = "New observation")?;
    reject(|c| c.difference = "New difference")?;
    reject(|c| c.classic_lifecycle = ClassicLifecycle::Conflict)?;
    reject(|c| {
        c.proposed = Disposition::Merge;
        c.duplicate_of = Some("existing:91");
    })?;
    extract[0].app = "Outlook Classic";
    extract[0].classic_lifecycle = ClassicLifecycle::Conflict;
    reviews[0] = reviewed(Candidate {
        app: "Outlook Classic",
        classic_lifecycle: ClassicLifecycle::Conflict,
        ..current
    });
    let draft = audit(&reviews)?;
    assert_eq!(draft.complete_for(&extract), Ok(false));
    assert_eq!(draft.classic, &CLASSIC);
    Ok(())
}

#[test]
fn mixed_roster_preserves_every_candidate_and_never_assigns_implementation() {
    assert_eq!(FIRST_ROUND_SIZE, 68);
    let ids = ids();
    let mut reviews = roster(&ids);
    let mut expected = [Disposition::ProposeNew; 68];
    for (i, proposed) in [
        Disposition::Merge,
        Disposition::KeepAsEvidence,
        Disposition::ProposeNew,
        Disposition::NeedsDecision,
    ]
    .into_iter()
    .enumerate()
    {
        let candidate = Candidate {
            proposed,
            duplicate_of: (proposed == Disposition::Merge).then_some("existing:42"),
            evidence: Evidence::Document,
            ..reviews[i].candidate
        };
        reviews[i] = reviewed(candidate);
        expected[i] = proposed;
    }

    reviews[4].sign_off = None;
    reviews[5].candidate.evidence_url = "https://example.invalid/comparison?run=2";
    reviews[6].candidate.proposed = Disposition::KeepAsEvidence;
    reviews[7] = reviewed(Candidate {
        original_id: &ids[7],
        ..reviews[0].candidate
    });
    reviews[7].candidate.duplicate_of = Some("existing:43");
    reviews[8] = reviewed(Candidate {
        evidence: Evidence::DeviceCheckPending,
        ..reviews[8].candidate
    });
    reviews[9] = reviewed(Candidate {
        evidence: Evidence::Unverified,
        ..reviews[9].candidate
    });
    reviews[10] = reviewed(Candidate {
        app: "Outlook Classic",
        classic_lifecycle: ClassicLifecycle::Conflict,
        expected: "Retirement 2027-06-30, deprecation 2026-06-30",
        actual: "Supplement gives earlier dates",
        difference: "Disputed retirement 2026-01-01 and deprecation 2025-01-01",
        ..reviews[10].candidate
    });
    expected[4..=10].fill(Disposition::NeedsDecision);

    let result = audit(&reviews).expect("unresolved proposals remain visible");
    assert_eq!(result.classic, &CLASSIC);
    assert_eq!(result.findings().len(), 68);
    for (review, disposition) in reviews.iter().zip(expected) {
        let id = review.candidate.original_id;
        let finding = &result.findings()[id];
        assert_eq!(finding.candidate, &review.candidate, "{id}");
        assert_eq!(finding.disposition, disposition, "{id}");
        assert!(!finding.disposition.can_assign_implementation(), "{id}");
    }
}

#[test]
fn count_and_original_ids_are_roster_wide_across_apps() {
    let ids = ids();
    let mut reviews = roster(&ids);
    assert_eq!(audit(&reviews[..67]), Err(AuditError::WrongCount));
    reviews.push(reviewed(Candidate {
        original_id: "round1:69",
        ..reviews[0].candidate
    }));
    assert_eq!(audit(&reviews), Err(AuditError::WrongCount));
    reviews.truncate(68);
    reviews[67] = reviewed(Candidate {
        app: "Notes",
        ..reviews[0].candidate
    });
    assert_eq!(audit(&reviews), Err(AuditError::DuplicateId));
}

#[test]
fn classic_conflicts_cannot_supply_missing_dates_or_override_invalid_context() {
    let ids = ids();
    let mut reviews = roster(&ids);
    reviews[67] = reviewed(Candidate {
        app: "Outlook Classic",
        classic_lifecycle: ClassicLifecycle::Conflict,
        difference: "Supplement claims a retirement date of 2026-01-01",
        ..reviews[67].candidate
    });
    let partial = ClassicDates {
        retirement: None,
        ..CLASSIC
    };
    let result = verify_roster(TENANT, AS_OF, &partial, &reviews).expect("retirement is optional");
    assert_eq!(result.classic, &partial);
    assert_eq!(
        result.findings()[ids[67].as_str()].disposition,
        Disposition::NeedsDecision
    );

    let invalid = ClassicDates {
        deprecation: Some("2026-02-29"),
        ..partial
    };
    assert_eq!(
        verify_roster(TENANT, AS_OF, &invalid, &reviews),
        Err(AuditError::InvalidDate)
    );
    assert_eq!(
        verify_roster(TENANT, "2024-03-32", &partial, &reviews),
        Err(AuditError::InvalidDate)
    );
}

#[test]
fn foreign_candidates_and_owner_snapshots_reject_the_entire_roster() {
    let ids = ids();
    let mut reviews = roster(&ids);
    let foreign = ClassicDates {
        tenant_id: TENANT + 1,
        ..CLASSIC
    };
    assert_eq!(
        verify_roster(TENANT, AS_OF, &foreign, &reviews),
        Err(AuditError::InvalidTenant)
    );
    let last = reviews[67];
    reviews[67].candidate.tenant_id = foreign.tenant_id;
    assert_eq!(audit(&reviews), Err(AuditError::InvalidTenant));
    reviews[67] = last;
    let snapshot = reviews[67]
        .sign_off
        .as_mut()
        .expect("fixture has a snapshot");
    snapshot.reviewed.tenant_id = foreign.tenant_id;
    assert_eq!(audit(&reviews), Err(AuditError::InvalidTenant));
}

#[test]
fn owner_and_review_day_must_be_valid_and_stale_evidence_is_revalidated() {
    let ids = ids();
    let mut reviews = roster(&ids);
    let original = reviews[67].sign_off.expect("fixture has a snapshot");
    for (owner_id, signed_on) in [
        (0, AS_OF),
        (-1, AS_OF),
        (23, "2024-02-28"),
        (23, "2024-02-30"),
        (23, "2024-03-02"),
    ] {
        reviews[67].sign_off = Some(OwnerSignOff {
            owner_id,
            signed_on,
            ..original
        });
        assert_eq!(
            audit(&reviews),
            Err(AuditError::InvalidSignOff),
            "{owner_id} {signed_on}"
        );
    }
    reviews[67].sign_off = Some(OwnerSignOff {
        signed_on: original.reviewed.source_date,
        ..original
    });
    let result = audit(&reviews).expect("review on the source day is valid");
    assert_eq!(
        result.findings()[original.reviewed.original_id].disposition,
        Disposition::ProposeNew
    );
    let mut stale = original;
    stale.reviewed.actual = "";
    reviews[67].sign_off = Some(stale);
    assert_eq!(audit(&reviews), Err(AuditError::InvalidEvidence));
}

#[test]
fn unsigned_rows_still_require_complete_provenance_and_valid_merge_targets() {
    let ids = ids();
    let mut reviews = roster(&ids);
    let base = reviews[67].candidate;
    reviews[67].sign_off = None;
    let mut reject = |change: fn(&mut Candidate<'_>), error| {
        let mut candidate = base;
        change(&mut candidate);
        reviews[67].candidate = candidate;
        assert_eq!(audit(&reviews), Err(error), "{candidate:?}");
    };
    reject(|c| c.original_id = "-_:.", AuditError::InvalidId);
    reject(
        |c| c.source_url = "http://example.invalid/doc",
        AuditError::InvalidSource,
    );
    reject(|c| c.source_date = "2024-03-02", AuditError::InvalidDate);
    reject(|c| c.product_version = " v2", AuditError::InvalidVersion);
    reject(|c| c.app = "", AuditError::InvalidScope);
    reject(|c| c.requirement = "", AuditError::InvalidScope);
    reject(|c| c.applicability = "", AuditError::InvalidScope);
    reject(
        |c| c.evidence_url = "https://example.invalid/%5C",
        AuditError::InvalidEvidence,
    );
    reject(|c| c.expected = " ", AuditError::InvalidEvidence);
    reject(|c| c.actual = "one\ntwo", AuditError::InvalidEvidence);
    reject(|c| c.difference = "", AuditError::InvalidEvidence);
    reject(
        |c| c.proposed = Disposition::Merge,
        AuditError::InvalidMergeTarget,
    );
    reject(
        |c| {
            c.proposed = Disposition::Merge;
            c.duplicate_of = Some(c.original_id);
        },
        AuditError::InvalidMergeTarget,
    );
    reject(
        |c| c.duplicate_of = Some("existing:42"),
        AuditError::InvalidMergeTarget,
    );
}

#[test]
fn labels_observations_and_citations_are_bounded_in_bytes() {
    let ids = ids();
    let mut reviews = roster(&ids);
    let label = "é".repeat(64);
    let observation = "é".repeat(1024);
    let host = "https://example.invalid/";
    let citation = format!("{host}{}", "a".repeat(2048 - host.len()));
    let at_limit = Candidate {
        product_version: &label,
        difference: &observation,
        evidence_url: &citation,
        source_date: AS_OF,
        ..reviews[67].candidate
    };
    reviews[67] = reviewed(at_limit);
    let result = audit(&reviews).expect("inclusive byte limits and same-day provenance");
    assert_eq!(
        result.findings()[at_limit.original_id].disposition,
        Disposition::ProposeNew
    );

    let long_label = format!("{label}x");
    let long_observation = format!("{observation}x");
    let long_citation = format!("{citation}x");
    reviews[67].candidate.product_version = &long_label;
    assert_eq!(audit(&reviews), Err(AuditError::InvalidVersion));
    reviews[67].candidate = at_limit;
    reviews[67].candidate.difference = &long_observation;
    assert_eq!(audit(&reviews), Err(AuditError::InvalidEvidence));
    reviews[67].candidate = at_limit;
    reviews[67].candidate.evidence_url = &long_citation;
    assert_eq!(audit(&reviews), Err(AuditError::InvalidEvidence));
}

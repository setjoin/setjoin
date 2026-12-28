use super::*;

const TENANT: i64 = 7;
const OWNER: i64 = 10;

// Synthetic original numbers. F-1 and F-001 deliberately name different rows.
fn numbers() -> Vec<String> {
    (1..=65).map(|n| format!("F-{n:03}")).collect()
}

struct Fixture<'a> {
    baseline: Vec<&'a str>,
    candidates: Vec<Candidate<'a>>,
    advice: Vec<Downgrade<'a>>,
    review: Review<'a>,
}

fn key(original_id: &str) -> Key<'_> {
    Key {
        tenant_id: TENANT,
        original_id,
    }
}

impl<'a> Fixture<'a> {
    fn new(ids: &'a [String]) -> Self {
        Self {
            baseline: ids.iter().take(64).map(String::as_str).collect(),
            candidates: ids
                .iter()
                .zip((1..=12).cycle())
                .map(|(id, round)| Candidate {
                    key: key(id),
                    round,
                    title: "Preview",
                    source_ref: "table/preview",
                    kind: Kind::Feature,
                    hardware_pending: false,
                })
                .collect(),
            advice: ids
                .iter()
                .take(17)
                .rev()
                .map(|id| Downgrade {
                    key: key(id),
                    source_ref: "advice/preview",
                    impact: Impact::ReduceScope,
                    proposal: "Desktop only",
                    rationale: "  Mobile not documented.\n",
                })
                .collect(),
            review: Review {
                key: key("F-001"),
                scope: "Desktop and mobile",
                evidence: Evidence::SourceComparison,
                evidence_ref: "  source/1\nsource/2  ",
                expected: "Open on both",
                actual: "Desktop documented",
                difference: "  Mobile?\n未确认  ",
                rationale: "Keep the original scope",
                disagreement: None,
                recommendation: Recommendation::Adopt,
            },
        }
    }

    fn dossier(&self) -> Dossier<'_> {
        Dossier {
            baseline: Checklist {
                tenant_id: TENANT,
                source_ref: "base",
                ids: &self.baseline,
            },
            first_round: Checklist {
                tenant_id: TENANT,
                source_ref: "first",
                ids: &["F-1", "F-064", "F-065"],
            },
            still_pending: Checklist {
                tenant_id: TENANT,
                source_ref: "pending",
                ids: &["F-003", "F-018"],
            },
            candidates: &self.candidates,
            downgrades: &self.advice,
            reviews: std::slice::from_ref(&self.review),
        }
    }
}

fn audit<'a>(input: Dossier<'a>, approvals: &[Approval<'_>]) -> Audit<'a> {
    verify(TENANT, OWNER, &input, approvals).expect("valid dossier")
}

fn approve<'a>(input: Dossier<'a>) -> Approval<'a> {
    let draft = audit(input, &[]);
    Approval {
        owner_id: OWNER,
        receipt_ref: "owner/1",
        target: draft.rows()[0].approval_target.expect("eligible feature"),
    }
}

fn rejects(input: Dossier<'_>, error: AuditError) {
    assert_eq!(verify(TENANT, OWNER, &input, &[]).unwrap_err(), error);
}

#[test]
fn exact_coverage_and_pending_intersection_use_original_numbers() {
    let ids = numbers();
    let f = Fixture::new(&ids);
    let input = f.dossier();
    let report = audit(input, &[]);
    assert_eq!(report.rows().len(), 65);
    assert_eq!(
        report
            .rows()
            .iter()
            .filter(|r| r.downgrade.is_some())
            .count(),
        17
    );
    assert_eq!(
        report
            .pending_downgrades()
            .map(|d| d.key.original_id)
            .collect::<Vec<_>>(),
        ["F-003"]
    );
    assert_eq!(report.rows()[0].downgrade, f.advice.last());
    assert!(!report.rows()[0].in_first_round);
    assert!(report.rows()[63].in_baseline && report.rows()[63].in_first_round);
    assert!(!report.rows()[64].in_baseline && report.rows()[64].in_first_round);
    assert_eq!(report.rows()[17].status, Status::PendingVerification);

    let mut candidates = f.candidates.clone();
    candidates.push(candidates[0]);
    for count in [64, 66] {
        rejects(
            Dossier {
                candidates: &candidates[..count],
                ..input
            },
            AuditError::CandidateCount,
        );
    }
    let mut advice = f.advice.clone();
    advice.push(advice[0]);
    for count in [16, 18] {
        rejects(
            Dossier {
                downgrades: &advice[..count],
                ..input
            },
            AuditError::DowngradeCount,
        );
    }
}

#[test]
fn annotations_duplicates_and_first_round_add_no_features_even_with_prior_approval() {
    let ids = numbers();
    let f = Fixture::new(&ids);
    let input = f.dossier();
    let mut candidates = f.candidates.clone();
    candidates[0].kind = Kind::LicenseFootnote;
    candidates[1].kind = Kind::VersionFootnote;
    candidates[3].kind = Kind::Duplicate { of: "F-005" };
    candidates[5].kind = Kind::Duplicate { of: "F-1" };
    let report = audit(
        Dossier {
            candidates: &candidates,
            ..input
        },
        &[approve(input)],
    );
    assert_eq!(report.standalone_features(), 59);
    for index in [0, 1, 3, 5, 63, 64] {
        assert_eq!(report.rows()[index].status, Status::ReferenceOnly);
        assert!(report.rows()[index].approval_target.is_none());
    }
    for of in ["F-001", "F-002", "F-004", "F-006", "absent"] {
        candidates[3].kind = Kind::Duplicate { of };
        rejects(
            Dossier {
                candidates: &candidates,
                ..input
            },
            AuditError::InvalidDuplicate,
        );
    }
}

#[test]
fn rejects_orphans_and_repeated_keys_in_each_source() {
    let ids = numbers();
    let f = Fixture::new(&ids);
    let input = f.dossier();
    for (id, error) in [
        ("unknown", AuditError::Orphan),
        ("F-002", AuditError::DuplicateId),
    ] {
        let mut candidates = f.candidates.clone();
        candidates[0].key = key(id);
        rejects(
            Dossier {
                candidates: &candidates,
                ..input
            },
            error,
        );
        let mut advice = f.advice.clone();
        advice[0].key = key(id);
        rejects(
            Dossier {
                downgrades: &advice,
                ..input
            },
            error,
        );
        let reviews = [
            Review {
                key: key("F-002"),
                ..f.review
            },
            Review {
                key: key(id),
                ..f.review
            },
        ];
        rejects(
            Dossier {
                reviews: &reviews,
                ..input
            },
            error,
        );
    }
    let mut repeated = input;
    repeated.first_round.ids = &["F-001", "F-001"];
    rejects(repeated, AuditError::DuplicateId);
    let mut orphan = input;
    orphan.still_pending.ids = &["unknown"];
    rejects(orphan, AuditError::Orphan);
}

#[test]
fn preserves_disputes_and_evidence_before_and_after_resolution() {
    let ids = numbers();
    let mut f = Fixture::new(&ids);
    let dispute = Disagreement {
        statement: "  Mobile scope contested.\n保留  ",
        resolution_ref: None,
    };
    f.review.disagreement = Some(dispute);
    let open = audit(f.dossier(), &[]);
    let row = &open.rows()[0];
    assert_eq!(row.status, Status::PendingVerification);
    assert_eq!(row.review, Some(&f.review));
    assert!(row.approval_target.is_none());
    f.review.disagreement = Some(Disagreement {
        resolution_ref: Some("decision/2"),
        ..dispute
    });
    let resolved = audit(f.dossier(), &[approve(f.dossier())]);
    assert_eq!(resolved.rows()[0].review, Some(&f.review));
    assert_eq!(
        resolved.rows()[0].status,
        Status::Adopted {
            scope: f.review.scope
        }
    );
}

#[test]
fn unverified_hardware_or_weak_evidence_blocks_even_a_signed_feature() {
    let ids = numbers();
    let f = Fixture::new(&ids);
    let input = f.dossier();
    let signed = [approve(input)];
    let pending = |dossier: Dossier<'_>| {
        let result = audit(dossier, &signed);
        assert_eq!(result.rows()[0].status, Status::PendingVerification);
        assert!(result.rows()[0].approval_target.is_none());
    };
    let mut listed = input;
    listed.still_pending.ids = &["F-001"];
    pending(listed);
    let mut candidates = f.candidates.clone();
    candidates[0].hardware_pending = true;
    pending(Dossier {
        candidates: &candidates,
        ..input
    });
    pending(Dossier {
        reviews: &[],
        ..input
    });
    for evidence in [
        Evidence::Unverified,
        Evidence::Installation,
        Evidence::Screenshot,
        Evidence::Mock,
    ] {
        pending(Dossier {
            reviews: &[Review {
                evidence,
                ..f.review
            }],
            ..input
        });
    }
    pending(Dossier {
        reviews: &[Review {
            evidence_ref: "  ",
            ..f.review
        }],
        ..input
    });
}

#[test]
fn owner_approval_binds_the_exact_record_and_the_original_proposal() {
    let ids = numbers();
    let mut f = Fixture::new(&ids);
    f.review.recommendation = Recommendation::AcceptDowngrade;
    let input = f.dossier();
    let mut receipt = approve(input);
    assert_eq!(
        audit(input, &[]).rows()[0].status,
        Status::PendingVerification
    );
    receipt.owner_id = 99;
    assert_eq!(
        audit(input, &[receipt]).rows()[0].status,
        Status::PendingVerification
    );
    let signed = [approve(input)];
    assert_eq!(
        audit(input, &signed).rows()[0].status,
        Status::Reduced {
            scope: "Desktop only"
        }
    );
    let edited = [Review {
        difference: "Mobile?",
        ..f.review
    }];
    let revised = Dossier {
        reviews: &edited,
        ..input
    };
    assert_eq!(
        audit(revised, &signed).rows()[0].status,
        Status::PendingVerification
    );
    let mut advice = f.advice.clone();
    for (impact, expected) in [
        (Impact::Defer, Status::Deferred),
        (Impact::Exclude, Status::Excluded),
    ] {
        advice.last_mut().expect("first original").impact = impact;
        let changed = Dossier {
            downgrades: &advice,
            ..input
        };
        assert_eq!(
            audit(changed, &signed).rows()[0].status,
            Status::PendingVerification
        );
        assert_eq!(
            audit(changed, &[approve(changed)]).rows()[0].status,
            expected
        );
    }
    let orphan = [Review {
        key: key("F-019"),
        ..f.review
    }];
    rejects(
        Dossier {
            reviews: &orphan,
            ..input
        },
        AuditError::MissingDowngrade,
    );
}

#[test]
fn rejects_foreign_sources_invalid_rounds_and_oversize_input() {
    let ids = numbers();
    let long = "x".repeat(MAX_TEXT_BYTES + 1);
    let mut f = Fixture::new(&ids);
    assert_eq!(
        verify(0, OWNER, &f.dossier(), &[]).unwrap_err(),
        AuditError::InvalidScope
    );
    let mut foreign = f.dossier();
    foreign.baseline.tenant_id = 8;
    rejects(foreign, AuditError::InvalidScope);
    let too_many = vec!["F"; MAX_CHECKLIST + 1];
    let mut large = f.dossier();
    large.first_round.ids = &too_many;
    rejects(large, AuditError::InvalidChecklist);
    f.review.actual = &long;
    rejects(f.dossier(), AuditError::InvalidText);
    f.review.actual = "Desktop documented";
    for round in [0, 13] {
        f.candidates[0].round = round;
        rejects(f.dossier(), AuditError::InvalidRound);
    }
    f.candidates[0].round = 12;
    f.advice[0].key.tenant_id = 8;
    rejects(f.dossier(), AuditError::InvalidScope);
}

#[test]
fn rejects_ambiguous_receipts_foreign_reviews_and_malformed_source_fields() {
    let ids = numbers();
    let mut f = Fixture::new(&ids);
    let input = f.dossier();
    let mut blank = approve(input);
    blank.receipt_ref = " ";
    assert_eq!(
        verify(TENANT, OWNER, &input, &[blank]).unwrap_err(),
        AuditError::InvalidText
    );
    assert_eq!(
        verify(TENANT, OWNER, &input, &[approve(input), approve(input)]).unwrap_err(),
        AuditError::DuplicateId
    );
    f.review.key.tenant_id = 8;
    rejects(f.dossier(), AuditError::InvalidScope);
    f.review.key = key(" F-001");
    rejects(f.dossier(), AuditError::InvalidId);
    f.review.key = key("F-001");
    f.advice[0].rationale = "";
    rejects(f.dossier(), AuditError::InvalidText);
}

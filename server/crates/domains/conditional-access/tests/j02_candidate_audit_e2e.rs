//! J02 (#1011) offline preflight with synthetic extracts and receipts only.

use setjoin_conditional_access::j02_candidate_audit::{
    verify, Approval, Audit, AuditError, Candidate, Checklist, Disagreement, Dossier, Downgrade,
    Evidence, Impact, Key, Kind, Recommendation, Review, Status, MAX_CHECKLIST, MAX_ID_BYTES,
    MAX_TEXT_BYTES,
};

const TENANT: i64 = 41;
const OWNER: i64 = 72;

fn originals() -> Vec<String> {
    (1..=65).map(|n| format!("{n:03}")).collect()
}

#[derive(Clone)]
struct Batch<'a> {
    baseline: Vec<&'a str>,
    candidates: Vec<Candidate<'a>>,
    downgrades: Vec<Downgrade<'a>>,
    reviews: Vec<Review<'a>>,
}

impl<'a> Batch<'a> {
    fn new(ids: &'a [String]) -> Self {
        let candidates: Vec<_> = ids
            .iter()
            .zip((1..=12).cycle())
            .map(|(id, round)| Candidate {
                key: Key {
                    tenant_id: TENANT,
                    original_id: id,
                },
                round,
                title: "Document preview",
                source_ref: "catalog/preview",
                kind: Kind::Feature,
                hardware_pending: false,
            })
            .collect();
        let downgrades = candidates[..17]
            .iter()
            .map(|c| Downgrade {
                key: c.key,
                source_ref: "proposals/preview",
                impact: match c.key.original_id {
                    "002" => Impact::Defer,
                    "003" => Impact::Exclude,
                    _ => Impact::ReduceScope,
                },
                proposal: "Desktop only",
                rationale: "Mobile coverage disputed",
            })
            .collect();
        let reviews = candidates
            .iter()
            .map(|c| Review {
                key: c.key,
                scope: "Desktop and mobile",
                evidence: Evidence::SourceComparison,
                evidence_ref: "  catalog/desktop\ncatalog/mobile  ",
                expected: "Both platforms",
                actual: "Desktop documented",
                difference: "Mobile unspecified",
                rationale: "Keep documented behavior",
                disagreement: None,
                recommendation: match c.key.original_id {
                    "001" | "002" | "003" => Recommendation::AcceptDowngrade,
                    "004" => Recommendation::Decline,
                    _ => Recommendation::Adopt,
                },
            })
            .collect();
        Self {
            baseline: ids[..64].iter().map(String::as_str).collect(),
            candidates,
            downgrades,
            reviews,
        }
    }

    fn dossier(&self) -> Dossier<'_> {
        let baseline = Checklist {
            tenant_id: TENANT,
            source_ref: "baseline",
            ids: &self.baseline,
        };
        Dossier {
            baseline,
            first_round: Checklist {
                source_ref: "round-one",
                ids: &["1", "064", "065"],
                ..baseline
            },
            still_pending: Checklist {
                source_ref: "pending",
                ids: &["016", "017", "018"],
                ..baseline
            },
            candidates: &self.candidates,
            downgrades: &self.downgrades,
            reviews: &self.reviews,
        }
    }
}

fn audit<'a>(input: Dossier<'a>, receipts: &[Approval<'_>]) -> Audit<'a> {
    verify(TENANT, OWNER, &input, receipts).expect("valid synthetic dossier")
}

fn receipt<'a>(draft: &Audit<'a>, index: usize) -> Approval<'a> {
    let row = &draft.rows()[index];
    Approval {
        owner_id: OWNER,
        receipt_ref: row.candidate.key.original_id,
        target: row.approval_target.expect("eligible comparison"),
    }
}

fn rejects(input: Dossier<'_>, error: AuditError) {
    assert_eq!(verify(TENANT, OWNER, &input, &[]).unwrap_err(), error);
}

#[test]
fn original_numbers_join_independent_extracts_without_counting_references_twice() {
    let ids = originals();
    let mut batch = Batch::new(&ids);
    batch.candidates[5].kind = Kind::Duplicate { of: "001" };
    batch.candidates[6].kind = Kind::Duplicate { of: "1" };
    batch.candidates[7].kind = Kind::LicenseFootnote;
    batch.candidates[8].kind = Kind::VersionFootnote;
    batch.candidates[14].hardware_pending = true;
    batch.downgrades.reverse();
    batch.reviews.rotate_left(11);

    let report = audit(batch.dossier(), &[]);
    let rows = report.rows();
    assert_eq!(rows.len(), 65);
    assert_eq!(report.standalone_features(), 59);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row.candidate, &batch.candidates[i]);
        assert_eq!(row.review.expect("review").key, row.candidate.key);
        assert_eq!(
            row.downgrade.map(|d| d.key),
            (i < 17).then_some(row.candidate.key)
        );
        assert_eq!(row.in_baseline, i < 64);
        assert_eq!(row.in_first_round, i >= 63);
        assert_eq!(row.still_pending, (15..=17).contains(&i));
    }
    // Round number 1 alone does not put "001" on the "1" checklist.
    assert!(rows[0].approval_target.is_some());
    for i in [5, 6, 7, 8, 63, 64] {
        assert_eq!(rows[i].status, Status::ReferenceOnly);
        assert!(rows[i].approval_target.is_none());
    }
    for row in &rows[14..=17] {
        assert_eq!(row.status, Status::PendingVerification);
        assert!(row.approval_target.is_none());
    }
    assert_eq!(
        report
            .pending_downgrades()
            .map(|d| d.key.original_id)
            .collect::<Vec<_>>(),
        ["016", "017"]
    );
}

#[test]
fn known_numbers_cannot_hide_duplicate_chains_cycles_or_footnote_targets() {
    let ids = originals();
    let mut batch = Batch::new(&ids);
    batch.candidates[5].kind = Kind::Duplicate { of: "001" };
    batch.candidates[6].kind = Kind::LicenseFootnote;
    batch.candidates[7].kind = Kind::VersionFootnote;
    for of in ["010", "006", "007", "008", "missing"] {
        batch.candidates[9].kind = Kind::Duplicate { of };
        rejects(batch.dossier(), AuditError::InvalidDuplicate);
    }
    batch.candidates[8].kind = Kind::Duplicate { of: "010" };
    batch.candidates[9].kind = Kind::Duplicate { of: "009" };
    rejects(batch.dossier(), AuditError::InvalidDuplicate);
}

#[test]
fn receipts_apply_by_original_id_and_only_accepted_advice_changes_scope() {
    let ids = originals();
    let batch = Batch::new(&ids);
    let draft = audit(batch.dossier(), &[]);
    let receipts = [4, 2, 0, 3, 1].map(|i| receipt(&draft, i));
    for row in &draft.rows()[..5] {
        assert_eq!(row.status, Status::PendingVerification);
    }

    let mut reordered = batch.clone();
    reordered.reviews.reverse();
    reordered.downgrades.rotate_right(3);
    let report = audit(reordered.dossier(), &receipts);
    let rows = report.rows();
    assert_eq!(
        rows[0].status,
        Status::Reduced {
            scope: "Desktop only"
        }
    );
    assert_eq!(rows[1].status, Status::Deferred);
    assert_eq!(rows[2].status, Status::Excluded);
    assert_eq!(rows[3].status, Status::Declined);
    assert_eq!(
        rows[4].status,
        Status::Adopted {
            scope: "Desktop and mobile"
        }
    );
    assert_eq!(rows[4].downgrade, Some(&batch.downgrades[4]));
    assert_eq!(rows[5].status, Status::PendingVerification);

    let mut changed = batch.clone();
    changed.reviews[0].recommendation = Recommendation::Adopt;
    let stale = audit(changed.dossier(), &receipts);
    assert_eq!(stale.rows()[0].status, Status::PendingVerification);
    let refreshed = audit(changed.dossier(), &[receipt(&stale, 0)]);
    assert_eq!(refreshed.rows()[0].status, rows[4].status);

    changed.reviews[18].recommendation = Recommendation::AcceptDowngrade;
    rejects(changed.dossier(), AuditError::MissingDowngrade);
}

#[test]
fn revisions_invalidate_receipts_even_when_the_recommended_scope_is_unchanged() {
    let ids = originals();
    let mut batch = Batch::new(&ids);
    let dispute = Disagreement {
        statement: "  Include mobile?\n",
        resolution_ref: Some("resolution/1"),
    };
    batch.reviews[0].disagreement = Some(dispute);
    let input = batch.dossier();
    let draft = audit(input, &[]);
    let receipts = [receipt(&draft, 0), receipt(&draft, 1)];
    let original = audit(input, &receipts);
    assert_eq!(original.rows()[0].review, Some(&batch.reviews[0]));
    assert_eq!(
        original.rows()[0].status,
        Status::Reduced {
            scope: "Desktop only"
        }
    );

    let check_revision = |changed: Dossier<'_>, neighbor: Status<'_>| {
        let report = audit(changed, &receipts);
        let row = &report.rows()[0];
        assert_eq!(row.status, Status::PendingVerification);
        assert_ne!(row.approval_target, Some(receipts[0].target));
        assert_eq!(report.rows()[1].status, neighbor);
        let refreshed = audit(changed, &[receipt(&report, 0)]);
        assert_eq!(refreshed.rows()[0].status, original.rows()[0].status);
    };
    let mut revised = input;
    revised.baseline.source_ref = "baseline/v2";
    check_revision(revised, Status::PendingVerification);
    revised = input;
    revised.first_round.source_ref = "round-one/v2";
    check_revision(revised, Status::PendingVerification);
    revised = input;
    revised.still_pending.source_ref = "pending/v2";
    check_revision(revised, Status::PendingVerification);

    let mut edited = batch.clone();
    edited.candidates[0].source_ref = "catalog/revised";
    check_revision(edited.dossier(), Status::Deferred);
    edited = batch.clone();
    edited.downgrades[0].source_ref = "proposals/revised";
    check_revision(edited.dossier(), Status::Deferred);
    edited = batch.clone();
    edited.reviews[0].evidence_ref = batch.reviews[0].evidence_ref.trim();
    check_revision(edited.dossier(), Status::Deferred);
    edited = batch.clone();
    edited.reviews[0].disagreement = Some(Disagreement {
        resolution_ref: Some("resolution/2"),
        ..dispute
    });
    check_revision(edited.dossier(), Status::Deferred);
}

#[test]
fn missing_comparisons_and_holds_withhold_the_target_even_with_an_old_receipt() {
    let ids = originals();
    let batch = Batch::new(&ids);
    let draft = audit(batch.dossier(), &[]);
    let receipts = [receipt(&draft, 0)];
    let held = |input: Dossier<'_>| {
        let report = audit(input, &receipts);
        let row = &report.rows()[0];
        assert_eq!(row.status, Status::PendingVerification);
        assert!(row.approval_target.is_none());
        assert_eq!(row.review, input.reviews.first());
    };
    let mut input = batch.dossier();
    input.still_pending.ids = &["001"];
    held(input);
    let mut changed = batch.clone();
    changed.candidates[0].hardware_pending = true;
    held(changed.dossier());
    changed.candidates[0].hardware_pending = false;
    let review = batch.reviews[0];
    for evidence in [
        Evidence::Installation,
        Evidence::Screenshot,
        Evidence::Mock,
        Evidence::Unverified,
    ] {
        changed.reviews[0] = Review { evidence, ..review };
        held(changed.dossier());
    }
    for incomplete in [
        Review {
            scope: "",
            ..review
        },
        Review {
            evidence_ref: " \n ",
            ..review
        },
        Review {
            expected: "",
            ..review
        },
        Review {
            actual: "",
            ..review
        },
        Review {
            difference: "",
            ..review
        },
        Review {
            rationale: "",
            ..review
        },
        Review {
            disagreement: Some(Disagreement {
                statement: "Missing mobile source",
                resolution_ref: None,
            }),
            ..review
        },
    ] {
        changed.reviews[0] = incomplete;
        held(changed.dossier());
    }
    changed.reviews.clear();
    held(changed.dossier());
}

#[test]
fn ambiguous_receipts_reject_the_batch_and_wrong_owners_cannot_apply_decisions() {
    let ids = originals();
    let batch = Batch::new(&ids);
    let input = batch.dossier();
    let draft = audit(input, &[]);
    let reject = |receipts: &[Approval<'_>], error| {
        assert_eq!(verify(TENANT, OWNER, &input, receipts).unwrap_err(), error);
    };
    let first = receipt(&draft, 0);
    let mut second = receipt(&draft, 1);
    second.receipt_ref = first.receipt_ref;
    reject(&[first, second], AuditError::InvalidApproval);
    let mut repeated = receipt(&draft, 0);
    repeated.receipt_ref = "another";
    reject(&[receipt(&draft, 0), repeated], AuditError::DuplicateId);
    let mut wrong = receipt(&draft, 0);
    wrong.owner_id = OWNER + 1;
    assert_eq!(
        audit(input, &[wrong]).rows()[0].status,
        Status::PendingVerification
    );
    let mut reassigned = receipt(&draft, 0);
    reassigned.owner_id = OWNER + 1;
    let report = verify(TENANT, OWNER + 1, &input, &[reassigned]).expect("valid new owner");
    assert_eq!(report.rows()[0].status, Status::PendingVerification);
    let mut invalid = receipt(&draft, 0);
    invalid.owner_id = 0;
    reject(&[invalid], AuditError::InvalidApproval);
}

#[test]
fn batch_sizes_and_rounds_have_strict_bounds() {
    let ids = originals();
    let batch = Batch::new(&ids);
    let mut changed = batch.clone();
    let mut extra = batch.candidates[0];
    extra.key.original_id = "1";
    changed.candidates.push(extra);
    for count in [64, 66] {
        let mut input = batch.dossier();
        input.candidates = &changed.candidates[..count];
        rejects(input, AuditError::CandidateCount);
    }
    changed.downgrades.push(Downgrade {
        key: batch.candidates[17].key,
        ..batch.downgrades[0]
    });
    for count in [16, 18] {
        let mut input = batch.dossier();
        input.downgrades = &changed.downgrades[..count];
        rejects(input, AuditError::DowngradeCount);
    }
    let mut changed = batch.clone();
    changed.reviews.push(batch.reviews[0]);
    rejects(changed.dossier(), AuditError::TooManyRecords);
    let mut changed = batch.clone();
    for round in [0, 13] {
        changed.candidates[64].round = round;
        rejects(changed.dossier(), AuditError::InvalidRound);
    }
}

#[test]
fn original_keys_must_be_unique_in_scope_and_link_to_the_correct_source() {
    let ids = originals();
    let batch = Batch::new(&ids);
    for (id, error) in [
        ("1", AuditError::Orphan),
        ("002", AuditError::DuplicateId),
        (" 001", AuditError::InvalidId),
    ] {
        let mut changed = batch.clone();
        changed.downgrades[0].key.original_id = id;
        rejects(changed.dossier(), error);
        changed = batch.clone();
        changed.reviews[0].key.original_id = id;
        rejects(changed.dossier(), error);
    }
    let mut changed = batch.clone();
    changed.candidates[64].key = batch.candidates[0].key;
    rejects(changed.dossier(), AuditError::DuplicateId);
    changed = batch.clone();
    changed.reviews[64].key.tenant_id = TENANT + 1;
    rejects(changed.dossier(), AuditError::InvalidScope);
    let mut input = batch.dossier();
    input.first_round.ids = &["1", "064"];
    rejects(input, AuditError::Orphan);
    input = batch.dossier();
    input.still_pending.ids = &["unknown"];
    rejects(input, AuditError::Orphan);
}

#[test]
fn rejects_empty_required_checklist_even_when_other_list_covers_all_ids() {
    let ids = originals();
    let mut batch = Batch::new(&ids);
    batch.baseline.push(&ids[64]);
    let mut input = batch.dossier();
    input.still_pending.ids = &[];
    let draft = audit(input, &[]);
    let receipts = [receipt(&draft, 0)];
    let original = audit(input, &receipts);
    let rows = original.rows();
    assert_eq!(rows.len(), 65);
    assert_eq!(original.standalone_features(), 63);
    assert_eq!(original.pending_downgrades().next(), None);
    for (i, row) in rows.iter().enumerate() {
        assert_eq!(row.candidate.key.original_id, ids[i].as_str());
        assert!(row.in_baseline);
        assert_eq!(row.in_first_round, i >= 63);
    }
    assert_eq!(
        rows[0].status,
        Status::Reduced {
            scope: "Desktop only"
        }
    );
    for row in &rows[63..] {
        assert_eq!(row.status, Status::ReferenceOnly);
        assert!(row.approval_target.is_none());
    }

    let check_rejection = |invalid: Dossier<'_>| {
        assert_eq!(
            verify(TENANT, OWNER, &invalid, &receipts).unwrap_err(),
            AuditError::InvalidChecklist
        );
        let restored = audit(input, &receipts);
        assert_eq!(restored.standalone_features(), 63);
        assert_eq!(restored.pending_downgrades().next(), None);
        assert_eq!(restored.rows().len(), rows.len());
        for (actual, expected) in restored.rows().iter().zip(rows) {
            assert_eq!(actual.candidate.key, expected.candidate.key);
            assert_eq!(actual.status, expected.status);
            assert_eq!(actual.approval_target, expected.approval_target);
            assert_eq!(actual.in_baseline, expected.in_baseline);
            assert_eq!(actual.in_first_round, expected.in_first_round);
        }
    };

    let mut no_first_round = input;
    no_first_round.first_round.ids = &[];
    check_rejection(no_first_round);

    let mut overlap = input;
    overlap.first_round.ids = input.baseline.ids;
    let references = audit(overlap, &receipts);
    assert_eq!(references.rows().len(), 65);
    for row in references.rows() {
        assert!(row.in_baseline && row.in_first_round);
        assert_eq!(row.status, Status::ReferenceOnly);
        assert!(row.approval_target.is_none());
    }
    overlap.baseline.ids = &[];
    check_rejection(overlap);
}

#[test]
fn byte_limits_are_inclusive_and_malformed_links_fail_even_on_held_rows() {
    let ids = originals();
    let max_id = "é".repeat(MAX_ID_BYTES / 2);
    let long_id = format!("{max_id}x");
    let max_text = "é".repeat(MAX_TEXT_BYTES / 2);
    let long_text = format!("{max_text}x");
    let mut batch = Batch::new(&ids);
    batch.baseline.push(&max_id);
    batch.reviews[0].evidence_ref = &max_text;
    let report = audit(batch.dossier(), &[]);
    assert!(report.rows()[0].approval_target.is_some());

    batch.baseline.push(&long_id);
    rejects(batch.dossier(), AuditError::InvalidId);
    batch.baseline.pop();
    for malformed in [long_text.as_str(), "source\0suffix"] {
        batch.reviews[15].evidence_ref = malformed;
        rejects(batch.dossier(), AuditError::InvalidText);
    }
    batch.reviews[15].evidence_ref = "catalog/mobile";
    batch.downgrades[15].source_ref = "  ";
    rejects(batch.dossier(), AuditError::InvalidText);
}

#[test]
fn baseline_accepts_other_families_up_to_the_checklist_limit() {
    let ids = originals();
    let extra: Vec<_> = (64..=MAX_CHECKLIST).map(|n| format!("other-{n}")).collect();
    let mut batch = Batch::new(&ids);
    batch.baseline.extend(extra.iter().map(String::as_str));
    rejects(batch.dossier(), AuditError::InvalidChecklist);
    batch.baseline.pop();
    assert_eq!(batch.baseline.len(), MAX_CHECKLIST);
    assert_eq!(audit(batch.dossier(), &[]).rows().len(), 65);
}

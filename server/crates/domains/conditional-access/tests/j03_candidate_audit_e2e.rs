//! J03 (#1012) offline preflight with synthetic host records and submissions.
//! The host classifies public GA evidence as OfficialPublicDoc before the audit.

use setjoin_conditional_access::rolling_candidate_audit::{
    verify_roster, AuditWindow, Candidate, Change, Denial,
    Disposition::{Excluded, LeadForOwnerReview, ObservationOnly},
    Provenance,
    SourceClass::{OfficialPublicDoc, Preview, Retired, TenantAnnouncement},
};

const WINDOW: AuditWindow<'static> = AuditWindow {
    tenant_id: 41,
    final_round: 12,
    as_of: "2024-02-29",
};

// Pin the frozen population independently of the verifier's roster size.
type Labels = [(String, String); 68];

fn labels() -> Labels {
    std::array::from_fn(|i| (format!("change-{i}"), format!("fixture:section-{i}")))
}

fn roster(labels: &Labels) -> [Provenance<'_>; 68] {
    std::array::from_fn(|i| {
        let (change_id, source_ref) = &labels[i];
        Provenance {
            recorded: Candidate {
                tenant_id: WINDOW.tenant_id,
                slot: i + 1,
                change: Change {
                    product: "Mail",
                    scope: "Desktop",
                    change_id,
                    from_version: "v1",
                    to_version: "v2",
                },
                source_ref,
                class: OfficialPublicDoc,
            },
            round: 10,
            applicable: true,
            published_on: "2024-02-28",
            verified_on: WINDOW.as_of,
        }
    })
}

#[test]
fn rolling_the_window_never_auto_adopts_a_public_lead_or_promotes_preview() -> Result<(), Denial> {
    let labels = labels();
    let mut sources = roster(&labels);
    let [ga, preview, notice, retired, unrelated, previous, last, ..] = &mut sources;
    for (source, class) in [
        (preview, Preview),
        (notice, TenantAnnouncement),
        (retired, Retired),
    ] {
        source.recorded.change = ga.recorded.change;
        source.recorded.class = class;
    }
    unrelated.applicable = false;
    previous.round = 11;
    last.round = 12;

    let mut rows = sources.map(|source| source.recorded);
    rows.reverse();
    sources.rotate_left(7);
    for (final_round, round_11, round_12) in [
        (12, ObservationOnly, ObservationOnly),
        (13, LeadForOwnerReview, ObservationOnly),
        (14, LeadForOwnerReview, LeadForOwnerReview),
    ] {
        let window = AuditWindow {
            final_round,
            ..WINDOW
        };
        let result = verify_roster(window, &sources, &rows)?;
        assert!(result.keys().copied().eq(1..=68));
        for (slot, disposition) in result {
            let expected = match slot {
                2 | 4 | 5 => Excluded,
                3 => ObservationOnly,
                6 => round_11,
                7 => round_12,
                _ => LeadForOwnerReview,
            };
            assert_eq!(disposition, expected, "round {final_round}, slot {slot}");
        }
    }
    Ok(())
}

#[test]
fn the_minimum_window_has_no_round_eligible_for_owner_review() -> Result<(), Denial> {
    let labels = labels();
    let mut sources = roster(&labels);
    for source in &mut sources {
        source.round = if source.recorded.slot <= 34 { 1 } else { 2 };
    }
    let rows = sources.map(|source| source.recorded);
    let window = AuditWindow {
        final_round: 2,
        ..WINDOW
    };
    let result = verify_roster(window, &sources, &rows)?;
    assert_eq!(result.len(), 68);
    assert!(result.values().all(|value| *value == ObservationOnly));

    for invalid in [
        AuditWindow {
            final_round: 1,
            ..window
        },
        AuditWindow {
            as_of: "2024-02-30",
            ..window
        },
    ] {
        assert_eq!(
            verify_roster(invalid, &sources, &rows),
            Err(Denial::InvalidWindow)
        );
    }
    Ok(())
}

#[test]
fn a_submission_cannot_relabel_preview_or_borrow_a_public_citation() -> Result<(), Denial> {
    let labels = labels();
    let mut sources = roster(&labels);
    sources[67].recorded.class = Preview;
    let rows = sources.map(|source| source.recorded);
    assert_eq!(verify_roster(WINDOW, &sources, &rows)?[&68], Excluded);

    let mut relabelled = rows;
    relabelled[67].class = OfficialPublicDoc;
    let mut borrowed = rows;
    borrowed[67].source_ref = rows[0].source_ref;
    for submitted in [relabelled, borrowed] {
        assert_eq!(
            verify_roster(WINDOW, &sources, &submitted),
            Err(Denial::ConflictingSource)
        );
    }

    // Agreement between both sets cannot give one reference two classes.
    sources[67].recorded = borrowed[67];
    assert_eq!(
        verify_roster(WINDOW, &sources, &borrowed),
        Err(Denial::ConflictingSource)
    );
    Ok(())
}

#[test]
fn a_single_unbound_slot_withholds_the_entire_roster() {
    let labels = labels();
    let sources = roster(&labels);
    let rows = sources.map(|source| source.recorded);
    assert_eq!(
        verify_roster(WINDOW, &sources[..67], &rows),
        Err(Denial::WrongCount)
    );
    assert_eq!(
        verify_roster(WINDOW, &sources, &rows[..67]),
        Err(Denial::WrongCount)
    );

    let mut submitted = rows;
    submitted[67] = rows[0];
    assert_eq!(
        verify_roster(WINDOW, &sources, &submitted),
        Err(Denial::DuplicateSlot)
    );
    submitted[67] = Candidate {
        tenant_id: 42,
        ..rows[67]
    };
    assert_eq!(
        verify_roster(WINDOW, &sources, &submitted),
        Err(Denial::InvalidTenant)
    );
    let mut foreign = sources;
    foreign[67].recorded = submitted[67];
    assert_eq!(
        verify_roster(WINDOW, &foreign, &rows),
        Err(Denial::InvalidTenant)
    );

    let change = rows[67].change;
    for altered in [
        Change {
            product: "MAIL",
            ..change
        },
        Change {
            scope: "Mobile",
            ..change
        },
        Change {
            change_id: "other",
            ..change
        },
        Change {
            from_version: "v0",
            ..change
        },
        Change {
            to_version: "v3",
            ..change
        },
    ] {
        submitted[67] = Candidate {
            change: altered,
            ..rows[67]
        };
        assert_eq!(
            verify_roster(WINDOW, &sources, &submitted),
            Err(Denial::ChangeMismatch)
        );
    }
}

#[test]
fn excluded_evidence_still_requires_valid_rounds_and_dated_provenance() -> Result<(), Denial> {
    let labels = labels();
    let mut sources = roster(&labels);
    sources[67].recorded.class = Retired;
    sources[67].published_on = WINDOW.as_of;
    let rows = sources.map(|source| source.recorded);
    assert_eq!(verify_roster(WINDOW, &sources, &rows)?[&68], Excluded);

    let original = sources[67];
    for round in [0, 13] {
        sources[67] = Provenance { round, ..original };
        assert_eq!(
            verify_roster(WINDOW, &sources, &rows),
            Err(Denial::InvalidRound)
        );
    }
    for (published_on, verified_on) in [
        ("2023-02-29", WINDOW.as_of),
        (WINDOW.as_of, "2024-02-28"),
        (WINDOW.as_of, "2024-03-01"),
        (WINDOW.as_of, ""),
    ] {
        sources[67] = Provenance {
            published_on,
            verified_on,
            ..original
        };
        assert_eq!(
            verify_roster(WINDOW, &sources, &rows),
            Err(Denial::InvalidProvenance),
            "published {published_on}, verified {verified_on}"
        );
    }
    Ok(())
}

#[test]
fn later_public_citations_cannot_repeat_a_change_but_version_case_matters() -> Result<(), Denial> {
    let labels = labels();
    let mut sources = roster(&labels);
    sources[67].round = 12;
    sources[67].recorded.change = Change {
        product: "MAIL",
        scope: "desktop",
        change_id: "CHANGE-0",
        ..sources[0].recorded.change
    };
    for (version, denial) in [
        ("", Denial::InvalidVersionDelta),
        ("v1", Denial::InvalidVersionDelta),
        ("v2", Denial::DuplicateChange),
    ] {
        sources[67].recorded.change.to_version = version;
        let rows = sources.map(|source| source.recorded);
        assert_eq!(verify_roster(WINDOW, &sources, &rows), Err(denial));
    }

    sources[67].recorded.change.to_version = "V2";
    let rows = sources.map(|source| source.recorded);
    let result = verify_roster(WINDOW, &sources, &rows)?;
    assert_eq!(result[&1], LeadForOwnerReview);
    assert_eq!(result[&68], ObservationOnly);
    Ok(())
}

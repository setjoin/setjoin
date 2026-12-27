use super::*;
use setjoin_contracts::ids::{NodeId, VersionId};
use setjoin_presentation_format::compat_365::{
    Capability::{Editable, PlayOnly, Unavailable},
    DeltaGroup,
    Effect::{Animation, Font, Media, Transition},
    M365,
};

fn scope() -> DeckScope {
    DeckScope {
        tenant_id: 1,
        deck_id: NodeId::new(2).unwrap(),
        source_version: VersionId::new(3).unwrap(),
    }
}

fn plan() -> Plan<'static> {
    Plan {
        setup: Setup {
            scope: scope(),
            sample_id: "legacy-01",
            sample_sha256: Digest([7; 32]),
            procedure: "probe-4",
            role: "editor",
            language: "zh-CN",
            region: "CN",
            configuration: "isolated",
            font_set: "fonts-1",
            device: "display-1",
            resolution: (1920, 1080),
            fps: 60,
            scale_percent: 100,
        },
        ltsc_build: "ltsc-1",
        m365_build: "365-2",
        candidate_build: "deck-3",
        m365_inventory: M365,
    }
}

fn pair<'a>(
    edition: Edition,
    reference: &'a [Observation<'a>],
    candidate: &'a [Observation<'a>],
) -> Pair<'a> {
    let plan = plan();
    let (build, left, right) = match edition {
        Edition::Ltsc2024 => (plan.ltsc_build, 1, 2),
        Edition::M365 => (plan.m365_build, 3, 4),
    };
    let reference = Capture {
        setup: plan.setup,
        edition,
        build,
        copy_id: left,
        deck_opened: true,
        observations: reference,
    };
    Pair {
        reference,
        candidate: Capture {
            build: plan.candidate_build,
            copy_id: right,
            observations: candidate,
            ..reference
        },
    }
}

fn trace(trigger_ms: u32, start_ms: u32) -> Playback {
    Playback {
        trigger_ms,
        start_ms,
        keyframes_sha256: Digest([8; 32]),
    }
}

fn probe(effect: Effect, re_edit: Option<&'static str>) -> Observation<'static> {
    Observation {
        effect,
        open: true,
        play: true,
        select: re_edit.is_some(),
        re_edit,
        playback: matches!(effect, Animation(_) | Transition(_, _)).then_some(trace(50, 250)),
    }
}

fn row(rows: &[Row], effect: Effect) -> &Row {
    rows.iter().find(|r| r.comparison.effect == effect).unwrap()
}

fn check(reference: Observation<'_>, candidate: Observation<'_>) -> Finding {
    let left = [reference];
    let right = [candidate];
    let runs = pair(Edition::M365, &left, &right);
    let rows = review(scope(), &plan(), None, Some(runs)).unwrap();
    row(&rows, reference.effect).m365
}

#[test]
fn planned_groups_do_not_imply_measured_support() {
    let rows = review(scope(), &plan(), None, None).unwrap();
    for (effect, group) in [
        (Font("variable-axes"), DeltaGroup::Added),
        (Media("audio-trim"), DeltaGroup::Changed),
        (Animation("ink-replay"), DeltaGroup::Preview),
        (Transition("random", "default"), DeltaGroup::LegacyPlayOnly),
    ] {
        assert_eq!(row(&rows, effect).comparison.group(), Some(group));
    }
    assert!(rows
        .iter()
        .all(|r| r.ltsc_2024 == Finding::Pending && r.m365 == Finding::Pending));
    let preview = probe(Animation("ink-replay"), Some("ink"));
    assert_eq!(check(preview, preview), Finding::Pending);
}

#[test]
fn revised_inventory_never_backfills_ltsc_or_inherits_its_findings() {
    let old = [probe(Media("legacy-narration"), None)];
    let ltsc = pair(Edition::Ltsc2024, &old, &old);
    let new = [probe(Media("legacy-narration"), Some("restored"))];
    let revised = Plan {
        m365_inventory: &[
            (Media("legacy-narration"), Editable("restored")),
            (Transition("ripple", "lu"), Editable("origin")),
        ],
        ..plan()
    };
    let rows = review(
        scope(),
        &revised,
        Some(ltsc),
        Some(pair(Edition::M365, &new, &new)),
    )
    .unwrap();
    let known = row(&rows, Media("legacy-narration"));
    assert_eq!(known.comparison.ltsc_2024, Some(PlayOnly));
    assert_eq!(known.comparison.group(), Some(DeltaGroup::Changed));
    assert_eq!(known.ltsc_2024, Finding::Consistent);
    assert_eq!(known.m365, Finding::Consistent);
    let unknown = row(&rows, Transition("ripple", "lu"));
    assert!(unknown.comparison.pending());
    assert_eq!(unknown.comparison.group(), None);
    assert_eq!(unknown.ltsc_2024, Finding::Pending);
    let missing = row(&rows, Font("variable-axes"));
    assert_eq!(missing.comparison.ltsc_2024, Some(Unavailable));
    assert_eq!(missing.comparison.m365, None);
    assert_eq!(missing.m365, Finding::Pending);
    let no_365 = review(scope(), &plan(), Some(ltsc), None).unwrap();
    assert_eq!(
        row(&no_365, Media("legacy-narration")).ltsc_2024,
        known.ltsc_2024
    );
    assert!(no_365.iter().all(|r| r.m365 == Finding::Pending));
}

#[test]
fn added_font_requires_explicit_ltsc_denial_and_separate_365_edit() {
    let effect = Font("variable-axes");
    let denied = [Observation {
        open: false,
        play: false,
        ..probe(effect, None)
    }];
    let editable = [probe(effect, Some("weight"))];
    let m365 = pair(Edition::M365, &editable, &editable);
    for (actual, expected) in [
        (&denied[..], Finding::Consistent),
        (&editable[..], Finding::OperationMismatch(Operation::Open)),
        (&[][..], Finding::Pending),
    ] {
        let ltsc = pair(Edition::Ltsc2024, &denied, actual);
        let rows = review(scope(), &plan(), Some(ltsc), Some(m365)).unwrap();
        let font = row(&rows, effect);
        assert_eq!(font.comparison.group(), Some(DeltaGroup::Added));
        assert_eq!(font.ltsc_2024, expected);
        assert_eq!(font.m365, Finding::Consistent);
    }
}

#[test]
fn agreement_cannot_promote_read_only_or_hide_changed_behavior() {
    let legacy = probe(Media("legacy-narration"), None);
    let edited = probe(legacy.effect, Some("edit"));
    assert_eq!(check(legacy, legacy), Finding::Consistent);
    assert_eq!(
        check(edited, edited),
        Finding::OperationMismatch(Operation::Select)
    );
    let changed = probe(Media("audio-trim"), Some("milliseconds"));
    let stale = probe(changed.effect, Some("whole-seconds"));
    assert_eq!(check(stale, stale), Finding::BehaviorMismatch);
    let mut selected = changed;
    selected.re_edit = None;
    assert_eq!(
        check(changed, selected),
        Finding::OperationMismatch(Operation::ReEdit)
    );
    let mut silent = legacy;
    silent.play = false;
    assert_eq!(
        check(legacy, silent),
        Finding::OperationMismatch(Operation::Play)
    );
    silent.open = false;
    assert_eq!(
        check(silent, legacy),
        Finding::OperationMismatch(Operation::Open)
    );
}

#[test]
fn deck_open_failure_is_distinct_from_missing_effect_evidence() {
    let mut runs = pair(Edition::M365, &[], &[]);
    let effect = Font("fallback");
    let rows = review(scope(), &plan(), None, Some(runs)).unwrap();
    assert_eq!(row(&rows, effect).m365, Finding::Pending);
    runs.candidate.deck_opened = false;
    let rows = review(scope(), &plan(), None, Some(runs)).unwrap();
    assert_eq!(row(&rows, effect).m365, Finding::DeckOpenFailed);
}

#[test]
fn animation_error_is_absolute_and_trigger_relative() {
    let fade = probe(Animation("fade"), Some("on-click"));
    let mut actual = fade;
    for start in [1100, 1300] {
        actual.playback = Some(trace(1000, start));
        assert_eq!(check(fade, actual), Finding::Consistent);
    }
    for start in [1099, 1301] {
        actual.playback = Some(trace(1000, start));
        assert_eq!(
            check(fade, actual),
            Finding::StartMismatch { error_ms: 101 }
        );
    }
    actual.playback = None;
    assert_eq!(check(fade, actual), Finding::Pending);
    let mut other = trace(50, 250);
    other.keyframes_sha256 = Digest([9; 32]);
    actual.playback = Some(other);
    assert_eq!(check(fade, actual), Finding::KeyframeMismatch);
}

#[test]
fn each_slide_variant_needs_its_own_trace() {
    let smooth = probe(Transition("fade", "smooth"), Some("duration-and-sound"));
    let black = probe(Transition("fade", "thruBlk"), Some("duration"));
    let animation = probe(Animation("fade"), Some("on-click"));
    let reference = [smooth, black, animation];
    let candidate = [animation, black];
    let runs = pair(Edition::M365, &reference, &candidate);
    let rows = review(scope(), &plan(), None, Some(runs)).unwrap();
    assert_eq!(row(&rows, smooth.effect).m365, Finding::Pending);
    assert_eq!(row(&rows, black.effect).m365, Finding::Consistent);
    assert_eq!(row(&rows, animation.effect).m365, Finding::Consistent);
    let late = Observation {
        playback: Some(trace(50, 251)),
        ..smooth
    };
    assert_eq!(check(smooth, late), Finding::StartMismatch { error_ms: 1 });
}

#[test]
fn rejects_mixed_scope_build_setup_and_copy_reuse() {
    let original = pair(Edition::M365, &[], &[]);
    let verify = |runs| review(scope(), &plan(), None, Some(runs));
    for wrong in [
        DeckScope {
            tenant_id: 9,
            ..scope()
        },
        DeckScope {
            deck_id: NodeId::new(9).unwrap(),
            ..scope()
        },
        DeckScope {
            source_version: VersionId::new(9).unwrap(),
            ..scope()
        },
    ] {
        let mut runs = original;
        runs.candidate.setup.scope = wrong;
        assert_eq!(verify(runs), Err(Error::WrongScope));
        assert_eq!(review(wrong, &plan(), None, None), Err(Error::WrongScope));
    }
    let mut runs = original;
    runs.reference.build = plan().ltsc_build;
    assert_eq!(verify(runs), Err(Error::WrongBuild));
    let mut runs = original;
    runs.candidate.edition = Edition::Ltsc2024;
    assert_eq!(verify(runs), Err(Error::WrongBuild));
    let mut runs = original;
    runs.reference.setup.fps = 30;
    assert_eq!(verify(runs), Err(Error::InvalidSetup));
    let mut runs = original;
    runs.candidate.setup.sample_sha256 = Digest([1; 32]);
    assert_eq!(verify(runs), Err(Error::InvalidSetup));
    let mut runs = original;
    runs.candidate.copy_id = runs.reference.copy_id;
    assert_eq!(verify(runs), Err(Error::ReusedCopy));
    let ltsc = pair(Edition::Ltsc2024, &[], &[]);
    runs.candidate.copy_id = ltsc.reference.copy_id;
    assert_eq!(
        review(scope(), &plan(), Some(ltsc), Some(runs)),
        Err(Error::ReusedCopy)
    );
}

#[test]
fn rejects_bad_or_ambiguous_evidence_before_returning_any_rows() {
    let verify = |observations: &[Observation<'_>]| {
        review(
            scope(),
            &plan(),
            None,
            Some(pair(Edition::M365, observations, &[])),
        )
    };
    let legacy = probe(Animation("legacy-build"), None);
    assert_eq!(
        verify(&[legacy, legacy]),
        Err(Error::DuplicateEffect(legacy.effect))
    );
    let invalid = Error::InvalidObservation(legacy.effect);
    assert_eq!(
        verify(&[Observation {
            playback: Some(trace(10, 9)),
            ..legacy
        }]),
        Err(invalid)
    );
    assert_eq!(
        verify(&[Observation {
            re_edit: Some("edit"),
            ..legacy
        }]),
        Err(invalid)
    );
    let unknown = probe(Transition("fade", "default"), None);
    assert_eq!(
        verify(&[unknown]),
        Err(Error::OutsideInventory(unknown.effect))
    );
    assert_eq!(verify(&[legacy; MAX_EFFECTS + 1]), Err(Error::Limit));
    let mut input = plan();
    input.m365_inventory = &[(Font("a"), PlayOnly), (Font("a"), Unavailable)];
    assert_eq!(
        review(scope(), &input, None, None),
        Err(Error::DuplicateEffect(Font("a")))
    );
    input.m365_inventory = &[(Font("a"), Editable(""))];
    assert_eq!(
        review(scope(), &input, None, None),
        Err(Error::InvalidEffect)
    );
    input.m365_inventory = &[(Font("a"), Unavailable); MAX_EFFECTS + 1];
    assert_eq!(review(scope(), &input, None, None), Err(Error::Limit));
    let long = "a".repeat(MAX_ID_BYTES + 1);
    let setup = Setup {
        sample_id: &long,
        ..plan().setup
    };
    let input = Plan { setup, ..plan() };
    assert_eq!(
        review(scope(), &input, None, None),
        Err(Error::InvalidSetup)
    );
}

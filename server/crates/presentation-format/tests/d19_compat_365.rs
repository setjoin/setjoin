//! D19 in-memory comparisons only. No native Office evidence.
#![forbid(unsafe_code)]

use setjoin_presentation_format::compat_365::{
    Capability::{self, Editable, PlayOnly, Preview, Unavailable},
    Catalog, DeltaGroup, DuplicateEffect,
    Effect::{self, Animation, Font, Media, Transition},
    Operation::{Open, Play, ReEdit, Select},
    LTSC_2024, M365,
};
use setjoin_presentation_format::{
    basic_transition_variant_catalog, complex_transition_variant_catalog,
};
use std::collections::BTreeMap;

fn effects(catalog: &Catalog, group: DeltaGroup) -> Vec<Effect> {
    catalog.group(group).map(|row| row.effect).collect()
}

#[test]
fn synthetic_deltas_are_disjoint_and_keep_unchanged_rows_visible() {
    let catalog = Catalog::compare(M365).unwrap();
    assert_eq!(
        effects(&catalog, DeltaGroup::Added),
        [Font("variable-axes"), Transition("ripple", "center")]
    );
    assert_eq!(
        effects(&catalog, DeltaGroup::Changed),
        [
            Font("fallback"),
            Media("audio-trim"),
            Transition("fade", "smooth"),
        ]
    );
    let previews = effects(&catalog, DeltaGroup::Preview);
    assert_eq!(previews, [Animation("ink-replay")]);
    assert_eq!(
        effects(&catalog, DeltaGroup::LegacyPlayOnly),
        [
            Media("legacy-narration"),
            Animation("legacy-build"),
            Transition("random", "default"),
        ]
    );
    assert!(catalog.rows().all(|row| !row.pending()));
    let unchanged: Vec<_> = catalog
        .rows()
        .filter(|row| row.group().is_none())
        .map(|row| row.effect)
        .collect();
    let expected = [Animation("fade"), Transition("fade", "thruBlk")];
    assert_eq!(unchanged, expected);
}

#[test]
fn transition_keys_match_individual_library_variants() {
    let variants = basic_transition_variant_catalog()
        .into_iter()
        .chain(complex_transition_variant_catalog())
        .map(|entry| Transition(entry.family, entry.variant_key))
        .collect::<Vec<_>>();
    let catalog = Catalog::compare(M365).unwrap();
    for row in catalog.rows() {
        if let Transition(_, _) = row.effect {
            assert!(variants.contains(&row.effect), "{row:?}");
        }
    }
    assert_eq!(catalog.get(Transition("fade", "default")), None);
    let smooth = catalog.get(Transition("fade", "smooth")).unwrap();
    assert_eq!(smooth.ltsc_2024, Some(Editable("duration")));
    assert_eq!(smooth.m365, Some(Editable("duration-and-sound")));
}

fn operations(capability: Capability) -> [Option<bool>; 4] {
    [Open, Play, Select, ReEdit].map(|op| capability.allows(op))
}

#[test]
fn playing_an_old_effect_never_grants_selection_or_reediting() {
    let catalog = Catalog::compare(M365).unwrap();
    for row in catalog.group(DeltaGroup::LegacyPlayOnly) {
        for profile in [row.ltsc_2024, row.m365] {
            assert_eq!(
                operations(profile.unwrap()),
                [Some(true), Some(true), Some(false), Some(false)]
            );
        }
    }
    assert_eq!(operations(Editable("duration")), [Some(true); 4]);
    assert_eq!(operations(Unavailable), [Some(false); 4]);
    assert_eq!(operations(Preview), [None; 4]);
}

#[test]
fn candidate_revisions_cannot_rewrite_or_expand_the_ltsc_report() {
    let baseline = BTreeMap::from([
        (Font("fallback"), Editable("per-script")),
        (Font("variable-axes"), Unavailable),
        (Media("audio-trim"), Editable("whole-seconds")),
        (Media("legacy-narration"), PlayOnly),
        (Animation("fade"), Editable("on-click")),
        (Animation("ink-replay"), Unavailable),
        (Animation("legacy-build"), PlayOnly),
        (Transition("fade", "smooth"), Editable("duration")),
        (Transition("fade", "thruBlk"), Editable("duration")),
        (Transition("ripple", "center"), Unavailable),
        (Transition("random", "default"), PlayOnly),
    ]);
    let revised = [
        (Animation("legacy-build"), Editable("restored")),
        (Media("audio-trim"), Unavailable),
        (Transition("ripple", "lu"), Editable("origin")),
        (Animation("fade"), Preview),
    ];
    for snapshot in [M365, LTSC_2024, &revised[..], &[]] {
        let catalog = Catalog::compare(snapshot).unwrap();
        let report: BTreeMap<_, _> = catalog
            .rows()
            .filter_map(|row| row.ltsc_2024.map(|access| (row.effect, access)))
            .collect();
        assert_eq!(report, baseline);
    }
    let catalog = Catalog::compare(&revised).unwrap();
    assert_eq!(
        effects(&catalog, DeltaGroup::Changed),
        [Media("audio-trim"), Animation("legacy-build")]
    );
    let previews = effects(&catalog, DeltaGroup::Preview);
    assert_eq!(previews, [Animation("fade")]);
    assert!(catalog.group(DeltaGroup::Added).next().is_none());
    let unknown = catalog.get(Transition("ripple", "lu")).unwrap();
    assert!(unknown.pending());
    assert_eq!(unknown.ltsc_2024, None);
    assert_eq!(unknown.m365, Some(Editable("origin")));
    assert_eq!(unknown.group(), None);
}

#[test]
fn missing_candidate_keeps_every_effect_pending() {
    let missing = Catalog::compare(&[]).unwrap();
    assert_eq!(missing.rows().count(), LTSC_2024.len());
    for row in missing.rows() {
        assert!(row.pending());
        assert_eq!(row.m365, None);
        assert_eq!(row.group(), None);
    }
}

#[test]
fn ordering_is_stable_and_duplicate_observations_are_rejected() {
    let mut reversed = M365.to_vec();
    reversed.reverse();
    assert_eq!(Catalog::compare(&reversed), Catalog::compare(M365));
    for other in [Preview, PlayOnly] {
        let key = Animation("legacy-build");
        assert_eq!(
            Catalog::compare(&[(key, PlayOnly), (key, other)]),
            Err(DuplicateEffect(key))
        );
    }
}

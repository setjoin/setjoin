//! I03 (#1007) reviews synthetic extension metadata without executing any sample.

use setjoin_office::office_addon_inventory::{
    inventory, Binding, Evidence, ExtensionKind, Field, InventoryError, Labels, NativeRebuild,
    Observation, OriginalRetention, PluginCompatibility, Profile, Requirement, Scope, Status,
};

const SCOPE: Scope = Scope {
    tenant_id: 17,
    inventory_id: 42,
    revision: 3,
};

const SUMMARY: Profile<'static> = Profile {
    kind: Some(ExtensionKind::Vba),
    version: Some("1.0"),
    host: Some("Excel"),
    host_version: Some("16.0"),
    host_requirements: Some(&["Windows", "x64"]),
    invocation: Some("Summarize"),
    events: Some(&["WorkbookOpen"]),
    inputs: Some(&["orders", "returns"]),
    results: Some(&["net sales"]),
    side_effects: Some(&["update summary"]),
    permissions: Some(&["read rows", "write cells"]),
    external_dependencies: Some(&[]),
};

fn requirement<'a>(id: u64, expected: &'a Profile<'a>) -> Requirement<'a> {
    Requirement {
        binding: Binding {
            scope: SCOPE,
            extension_id: id,
            sample_sha256: [23; 32],
        },
        synthetic_approval_id: Some(1000 + id),
        expected,
        replacement_operations: &["sum orders", "subtract returns"],
    }
}

fn capture<'a>(binding: Binding, actual: &'a Profile<'a>, gaps: Labels<'a>) -> Observation<'a> {
    Observation {
        binding,
        evidence: Evidence::StaticInventory {
            record_id: 2000 + binding.extension_id,
            actual,
            unknown_capabilities: gaps,
        },
    }
}

#[test]
fn shared_sample_keeps_workflows_in_manifest_order() -> Result<(), InventoryError> {
    use ExtensionKind::{Com, OfficeJs, OfficeScripts, Vba, Vsto, Xlm};
    let [vba, xlm, script, com, vsto, js] =
        [Vba, Xlm, OfficeScripts, Com, Vsto, OfficeJs].map(|kind| Profile {
            kind: Some(kind),
            ..SUMMARY
        });
    let mut manifest = [
        requirement(90, &vba),
        requirement(20, &xlm),
        requirement(70, &script),
        requirement(10, &com),
        requirement(50, &vsto),
        requirement(30, &js),
    ];
    manifest[1].replacement_operations = &[];
    manifest[4].synthetic_approval_id = None;

    let reordered = Profile {
        inputs: Some(&["returns", "orders"]),
        permissions: Some(&["write cells", "read rows"]),
        ..vba
    };
    let changed = Profile {
        host_version: Some("16.1"),
        invocation: Some("Publish"),
        results: Some(&["gross sales"]),
        side_effects: Some(&["publish report"]),
        external_dependencies: Some(&["report service"]),
        ..script
    };
    let incomplete = Profile {
        events: Some(&[]),
        permissions: None,
        external_dependencies: None,
        ..com
    };
    let observations = [
        capture(manifest[4].binding, &vsto, &[]),
        capture(manifest[3].binding, &incomplete, &["callback target"]),
        capture(manifest[2].binding, &changed, &[]),
        capture(manifest[1].binding, &xlm, &[]),
        capture(manifest[0].binding, &reordered, &[]),
    ];
    let rows = inventory(SCOPE, &manifest, &observations)?;
    assert_eq!(rows.len(), manifest.len());
    for (row, entry) in rows.iter().zip(manifest) {
        assert_eq!(row.requirement, entry);
        assert_eq!(row.plugin_compatibility, PluginCompatibility::Untested);
    }
    for row in &rows[2..] {
        assert_eq!(row.native_rebuild, NativeRebuild::PendingReview);
    }
    assert_eq!(rows[0].status, Status::StaticMatch);
    assert_eq!(rows[0].evidence, Some(observations[4].evidence));
    assert_eq!(rows[0].native_rebuild, NativeRebuild::Candidate);
    assert_eq!(rows[1].status, Status::StaticMatch);
    assert_eq!(
        rows[1].native_rebuild,
        NativeRebuild::NoReplacementIdentified
    );
    assert_eq!(rows[2].status, Status::Differences);
    assert_eq!(
        rows[2].differences,
        [
            Field::HostVersion,
            Field::Invocation,
            Field::Results,
            Field::SideEffects,
            Field::ExternalDependencies,
        ]
    );
    assert_eq!(rows[3].status, Status::PendingDetails);
    assert_eq!(rows[3].differences, [Field::Events]);
    assert_eq!(
        rows[3].unknown_fields,
        [Field::Permissions, Field::ExternalDependencies]
    );
    assert_eq!(rows[3].evidence, Some(observations[1].evidence));
    assert_eq!(rows[4].status, Status::PendingApproval);
    assert_eq!(rows[4].evidence, None);
    assert_eq!(
        rows[4].original_retention,
        OriginalRetention::PendingApproval
    );
    assert_eq!(rows[5].status, Status::PendingEvidence);
    assert_eq!(rows[5].evidence, None);
    assert_eq!(
        rows[5].original_retention,
        OriginalRetention::RecommendPreservingUnchanged
    );
    Ok(())
}

#[test]
fn installation_and_ui_evidence_cannot_promote_an_add_in() -> Result<(), InventoryError> {
    let profile = Profile {
        kind: Some(ExtensionKind::OfficeJs),
        ..SUMMARY
    };
    let entry = requirement(7, &profile);
    for evidence in [
        Evidence::FilePresence,
        Evidence::Installation,
        Evidence::Screenshot,
        Evidence::SimulatedUi,
    ] {
        let observation = Observation {
            binding: entry.binding,
            evidence,
        };
        let rows = inventory(SCOPE, &[entry], &[observation])?;
        assert_eq!(rows[0].evidence, Some(evidence));
        assert_eq!(rows[0].status, Status::PendingEvidence);
        assert_eq!(rows[0].native_rebuild, NativeRebuild::PendingReview);
        assert_eq!(rows[0].plugin_compatibility, PluginCompatibility::Untested);
    }
    Ok(())
}

#[test]
fn pending_approval_does_not_exempt_a_record_from_batch_validation() -> Result<(), InventoryError> {
    let first = requirement(1, &SUMMARY);
    let mut pending = requirement(2, &SUMMARY);
    pending.synthetic_approval_id = None;
    let manifest = [first, pending];
    let valid = capture(first.binding, &SUMMARY, &[]);
    let second = capture(pending.binding, &SUMMARY, &[]);
    let rows = inventory(SCOPE, &manifest, &[valid, second])?;
    assert_eq!(rows[0].status, Status::StaticMatch);
    assert_eq!(rows[1].status, Status::PendingApproval);

    for scope in [
        Scope {
            tenant_id: 18,
            ..SCOPE
        },
        Scope {
            inventory_id: 43,
            ..SCOPE
        },
        Scope {
            revision: 2,
            ..SCOPE
        },
    ] {
        let mut foreign = second;
        foreign.binding.scope = scope;
        assert_eq!(
            inventory(SCOPE, &manifest, &[valid, foreign]),
            Err(InventoryError::ScopeMismatch)
        );
    }
    let mut changed = second;
    changed.binding.sample_sha256 = [24; 32];
    let mut unlisted = second;
    unlisted.binding.extension_id = 3;
    for (record, error) in [
        (changed, InventoryError::SampleMismatch),
        (unlisted, InventoryError::UnlistedExtension),
        (valid, InventoryError::DuplicateObservation),
    ] {
        assert_eq!(inventory(SCOPE, &manifest, &[valid, record]), Err(error));
    }
    assert_eq!(
        inventory(SCOPE, &[first, first], &[valid]),
        Err(InventoryError::DuplicateExtension)
    );
    Ok(())
}

#[test]
fn zero_identifiers_are_rejected_even_when_bindings_agree() {
    let entry = requirement(1, &SUMMARY);
    for scope in [
        Scope {
            tenant_id: 0,
            ..SCOPE
        },
        Scope {
            inventory_id: 0,
            ..SCOPE
        },
        Scope {
            revision: 0,
            ..SCOPE
        },
    ] {
        let mut invalid = entry;
        invalid.binding.scope = scope;
        assert_eq!(
            inventory(scope, &[invalid], &[]),
            Err(InventoryError::InvalidBinding)
        );
    }
    let mut missing_sample = entry;
    missing_sample.binding.sample_sha256 = [0; 32];
    for invalid in [requirement(0, &SUMMARY), missing_sample] {
        let record = capture(invalid.binding, &SUMMARY, &[]);
        assert_eq!(
            inventory(SCOPE, &[invalid], &[record]),
            Err(InventoryError::InvalidBinding)
        );
    }
    let mut invalid = entry;
    invalid.synthetic_approval_id = Some(0);
    assert_eq!(
        inventory(SCOPE, &[invalid], &[]),
        Err(InventoryError::InvalidReference)
    );
    let record = Observation {
        binding: entry.binding,
        evidence: Evidence::StaticInventory {
            record_id: 0,
            actual: &SUMMARY,
            unknown_capabilities: &[],
        },
    };
    assert_eq!(
        inventory(SCOPE, &[entry], &[record]),
        Err(InventoryError::InvalidReference)
    );
}

#[test]
fn both_rosters_accept_128_distinct_extensions_and_reject_a_129th() -> Result<(), InventoryError> {
    let manifest: Vec<_> = (1..=129).map(|id| requirement(id, &SUMMARY)).collect();
    let observations: Vec<_> = manifest
        .iter()
        .map(|entry| capture(entry.binding, &SUMMARY, &[]))
        .collect();
    let rows = inventory(SCOPE, &manifest[..128], &observations[..128])?;
    assert_eq!(rows.len(), 128);
    for (row, observation) in rows.iter().zip(&observations) {
        assert_eq!(row.status, Status::StaticMatch);
        assert_eq!(row.evidence, Some(observation.evidence));
    }
    assert_eq!(
        inventory(SCOPE, &[], &[]),
        Err(InventoryError::InvalidCount)
    );
    assert_eq!(
        inventory(SCOPE, &manifest, &observations[..128]),
        Err(InventoryError::InvalidCount)
    );
    assert_eq!(
        inventory(SCOPE, &manifest[..128], &observations),
        Err(InventoryError::InvalidCount)
    );
    Ok(())
}

#[test]
fn label_counts_apply_per_list_and_named_gaps_prevent_a_match() -> Result<(), InventoryError> {
    let names: Vec<_> = (1..=33).map(|n| format!("step-{n}")).collect();
    let labels: Vec<_> = names.iter().map(String::as_str).collect();
    let limit = &labels[..32];
    let profile = Profile {
        events: Some(limit),
        inputs: Some(limit),
        ..SUMMARY
    };
    let mut entry = requirement(1, &profile);
    entry.replacement_operations = limit;
    let observed = capture(entry.binding, &profile, limit);
    let rows = inventory(SCOPE, &[entry], &[observed])?;
    assert_eq!(rows[0].status, Status::PendingDetails);
    assert_eq!(rows[0].evidence, Some(observed.evidence));
    assert!(rows[0].unknown_fields.is_empty());
    assert!(rows[0].differences.is_empty());
    assert_eq!(rows[0].native_rebuild, NativeRebuild::PendingReview);

    for (invalid, error) in [
        (labels.as_slice(), InventoryError::TooManyLabels),
        (&["open", "open"][..], InventoryError::DuplicateLabel),
        (&["open", "close "][..], InventoryError::InvalidLabel),
    ] {
        let bad_profile = Profile {
            events: Some(invalid),
            ..profile
        };
        let bad_entry = Requirement {
            replacement_operations: invalid,
            ..entry
        };
        assert_eq!(inventory(SCOPE, &[bad_entry], &[]), Err(error));
        assert_eq!(
            inventory(SCOPE, &[requirement(1, &bad_profile)], &[]),
            Err(error)
        );
        let mut pending = entry;
        pending.synthetic_approval_id = None;
        for bad_record in [
            capture(entry.binding, &bad_profile, &[]),
            capture(entry.binding, &profile, invalid),
        ] {
            assert_eq!(inventory(SCOPE, &[pending], &[bad_record]), Err(error));
        }
    }
    Ok(())
}

#[test]
fn scalar_and_nested_labels_are_limited_to_160_utf8_bytes() -> Result<(), InventoryError> {
    let name = "é".repeat(80);
    let oversized = format!("{name}x");
    let inputs = [name.as_str()];
    let profile = Profile {
        invocation: Some(&name),
        inputs: Some(&inputs),
        ..SUMMARY
    };
    let entry = requirement(1, &profile);
    let observed = capture(entry.binding, &profile, &[]);
    let rows = inventory(SCOPE, &[entry], &[observed])?;
    assert_eq!(rows[0].status, Status::StaticMatch);

    for invalid in [oversized.as_str(), "", " open", "line\nbreak"] {
        let labels = [invalid];
        for actual in [
            Profile {
                invocation: Some(invalid),
                ..profile
            },
            Profile {
                inputs: Some(&labels),
                ..profile
            },
        ] {
            let record = capture(entry.binding, &actual, &[]);
            assert_eq!(
                inventory(SCOPE, &[entry], &[record]),
                Err(InventoryError::InvalidLabel)
            );
        }
    }
    Ok(())
}

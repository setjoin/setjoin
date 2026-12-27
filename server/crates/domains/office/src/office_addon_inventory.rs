//! I03 (#1007). Compare decoded synthetic metadata only. The trusted caller
//! authenticates the scope, manifest, approvals, sample hashes and evidence.
//! No package reader, plug-in loader, interpreter or execution authority.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

pub const MAX_EXTENSIONS: usize = 128;
pub const MAX_LABELS: usize = 32;
pub const MAX_LABEL_BYTES: usize = 160;

pub type Labels<'a> = &'a [&'a str];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: u64,
    pub inventory_id: u64,
    pub revision: u64,
}

/// Extension IDs are unique within a manifest. Several extensions may share a sample.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub scope: Scope,
    pub extension_id: u64,
    pub sample_sha256: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExtensionKind {
    Vba,
    Xlm,
    OfficeScripts,
    Com,
    Vsto,
    OfficeJs,
}

/// None means unknown on either side. An empty set explicitly records no
/// items. Labels describe behavior and data categories, never sample contents.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Profile<'a> {
    pub kind: Option<ExtensionKind>,
    pub version: Option<&'a str>,
    pub host: Option<&'a str>,
    pub host_version: Option<&'a str>,
    pub host_requirements: Option<Labels<'a>>,
    pub invocation: Option<&'a str>,
    pub events: Option<Labels<'a>>,
    pub inputs: Option<Labels<'a>>,
    pub results: Option<Labels<'a>>,
    pub side_effects: Option<Labels<'a>>,
    pub permissions: Option<Labels<'a>>,
    pub external_dependencies: Option<Labels<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Requirement<'a> {
    pub binding: Binding,
    /// Independently supplied approval for this exact synthetic fixture.
    pub synthetic_approval_id: Option<u64>,
    pub expected: &'a Profile<'a>,
    pub replacement_operations: Labels<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Evidence<'a> {
    StaticInventory {
        record_id: u64,
        actual: &'a Profile<'a>,
        /// Individually named gaps beyond the profile's missing fields.
        unknown_capabilities: Labels<'a>,
    },
    FilePresence,
    Installation,
    Screenshot,
    SimulatedUi,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Observation<'a> {
    pub binding: Binding,
    pub evidence: Evidence<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Field {
    Kind,
    Version,
    Host,
    HostVersion,
    HostRequirements,
    Invocation,
    Events,
    Inputs,
    Results,
    SideEffects,
    Permissions,
    ExternalDependencies,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Status {
    PendingApproval,
    PendingEvidence,
    PendingDetails,
    Differences,
    StaticMatch,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeRebuild {
    PendingReview,
    NoReplacementIdentified,
    Candidate,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OriginalRetention {
    PendingApproval,
    RecommendPreservingUnchanged,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PluginCompatibility {
    Untested,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Review<'a> {
    pub requirement: Requirement<'a>,
    pub evidence: Option<Evidence<'a>>,
    pub status: Status,
    pub differences: Vec<Field>,
    pub unknown_fields: Vec<Field>,
    pub native_rebuild: NativeRebuild,
    pub original_retention: OriginalRetention,
    pub plugin_compatibility: PluginCompatibility,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InventoryError {
    InvalidCount,
    InvalidBinding,
    ScopeMismatch,
    DuplicateExtension,
    UnlistedExtension,
    SampleMismatch,
    DuplicateObservation,
    InvalidReference,
    InvalidLabel,
    TooManyLabels,
    DuplicateLabel,
}

fn validate_label(label: &str) -> Result<(), InventoryError> {
    if label.is_empty()
        || label.len() > MAX_LABEL_BYTES
        || label.trim() != label
        || label.chars().any(char::is_control)
    {
        return Err(InventoryError::InvalidLabel);
    }
    Ok(())
}

fn validate_labels(labels: Labels<'_>) -> Result<(), InventoryError> {
    if labels.len() > MAX_LABELS {
        return Err(InventoryError::TooManyLabels);
    }
    let mut seen = BTreeSet::new();
    for &label in labels {
        validate_label(label)?;
        if !seen.insert(label) {
            return Err(InventoryError::DuplicateLabel);
        }
    }
    Ok(())
}

impl<'a> Profile<'a> {
    fn sets(&self) -> [(Field, Option<Labels<'a>>); 7] {
        [
            (Field::HostRequirements, self.host_requirements),
            (Field::Events, self.events),
            (Field::Inputs, self.inputs),
            (Field::Results, self.results),
            (Field::SideEffects, self.side_effects),
            (Field::Permissions, self.permissions),
            (Field::ExternalDependencies, self.external_dependencies),
        ]
    }

    fn scalars(&self) -> [(Field, Option<&'a str>); 4] {
        [
            (Field::Version, self.version),
            (Field::Host, self.host),
            (Field::HostVersion, self.host_version),
            (Field::Invocation, self.invocation),
        ]
    }

    fn validate(&self) -> Result<(), InventoryError> {
        for (_, label) in self.scalars() {
            if let Some(label) = label {
                validate_label(label)?;
            }
        }
        for (_, labels) in self.sets() {
            if let Some(labels) = labels {
                validate_labels(labels)?;
            }
        }
        Ok(())
    }
}

struct ValidatedEvidence<'a>(Evidence<'a>);

fn validate_static_evidence(
    evidence: Evidence<'_>,
) -> Result<ValidatedEvidence<'_>, InventoryError> {
    if let Evidence::StaticInventory {
        record_id,
        actual,
        unknown_capabilities,
    } = evidence
    {
        if record_id == 0 {
            return Err(InventoryError::InvalidReference);
        }
        actual.validate()?;
        validate_labels(unknown_capabilities)?;
    }
    Ok(ValidatedEvidence(evidence))
}

impl<'a> Review<'a> {
    // Each of the twelve fixed fields contributes at most one finding.
    fn record(&mut self, field: Field, equal: Option<bool>) {
        match equal {
            None => self.unknown_fields.push(field),
            Some(false) => self.differences.push(field),
            Some(true) => {}
        }
    }

    fn compare(&mut self, actual: &Profile<'_>) {
        let expected = self.requirement.expected;
        self.record(
            Field::Kind,
            expected.kind.zip(actual.kind).map(|(a, b)| a == b),
        );
        for ((field, left), (_, right)) in expected.scalars().into_iter().zip(actual.scalars()) {
            self.record(field, left.zip(right).map(|(a, b)| a == b));
        }
        for ((field, left), (_, right)) in expected.sets().into_iter().zip(actual.sets()) {
            // Both sets have already passed the uniqueness and size checks.
            let equal = left
                .zip(right)
                .map(|(a, b)| a.len() == b.len() && a.iter().all(|label| b.contains(label)));
            self.record(field, equal);
        }
    }

    fn assess(requirement: Requirement<'a>, evidence: Option<ValidatedEvidence<'a>>) -> Self {
        let mut review = Self {
            requirement,
            evidence: None,
            status: Status::PendingApproval,
            differences: Vec::new(),
            unknown_fields: Vec::new(),
            native_rebuild: NativeRebuild::PendingReview,
            original_retention: OriginalRetention::PendingApproval,
            plugin_compatibility: PluginCompatibility::Untested,
        };
        if requirement.synthetic_approval_id.is_none() {
            return review;
        }
        review.original_retention = OriginalRetention::RecommendPreservingUnchanged;
        review.evidence = evidence.map(|validated| validated.0);
        let Some(Evidence::StaticInventory {
            actual,
            unknown_capabilities,
            ..
        }) = review.evidence
        else {
            review.status = Status::PendingEvidence;
            return review;
        };
        review.compare(actual);
        review.status = if !review.unknown_fields.is_empty() || !unknown_capabilities.is_empty() {
            Status::PendingDetails
        } else if !review.differences.is_empty() {
            Status::Differences
        } else {
            review.native_rebuild = if requirement.replacement_operations.is_empty() {
                NativeRebuild::NoReplacementIdentified
            } else {
                NativeRebuild::Candidate
            };
            Status::StaticMatch
        };
        review
    }
}

/// Return the entire roster in manifest order, including missing observations.
/// Foreign, duplicate or stale bindings invalidate the whole batch.
/// Invalid static evidence also rejects the batch, even when approval is pending.
pub fn inventory<'a>(
    scope: Scope,
    manifest: &[Requirement<'a>],
    observations: &[Observation<'a>],
) -> Result<Vec<Review<'a>>, InventoryError> {
    if manifest.is_empty() || manifest.len() > MAX_EXTENSIONS || observations.len() > MAX_EXTENSIONS
    {
        return Err(InventoryError::InvalidCount);
    }
    if scope.tenant_id == 0 || scope.inventory_id == 0 || scope.revision == 0 {
        return Err(InventoryError::InvalidBinding);
    }
    let mut samples = BTreeMap::new();
    for entry in manifest {
        let binding = entry.binding;
        if binding.scope != scope {
            return Err(InventoryError::ScopeMismatch);
        }
        if binding.extension_id == 0 || binding.sample_sha256 == [0; 32] {
            return Err(InventoryError::InvalidBinding);
        }
        if samples
            .insert(binding.extension_id, binding.sample_sha256)
            .is_some()
        {
            return Err(InventoryError::DuplicateExtension);
        }
        if entry.synthetic_approval_id == Some(0) {
            return Err(InventoryError::InvalidReference);
        }
        entry.expected.validate()?;
        validate_labels(entry.replacement_operations)?;
    }
    let mut records = BTreeMap::new();
    for observation in observations {
        let binding = observation.binding;
        if binding.scope != scope {
            return Err(InventoryError::ScopeMismatch);
        }
        let sample = samples
            .get(&binding.extension_id)
            .ok_or(InventoryError::UnlistedExtension)?;
        if sample != &binding.sample_sha256 {
            return Err(InventoryError::SampleMismatch);
        }
        let evidence = validate_static_evidence(observation.evidence)?;
        if records.insert(binding.extension_id, evidence).is_some() {
            return Err(InventoryError::DuplicateObservation);
        }
    }
    Ok(manifest
        .iter()
        .map(|&entry| Review::assess(entry, records.remove(&entry.binding.extension_id)))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        inventory_id: 7,
        revision: 2,
    };
    const BINDING: Binding = Binding {
        scope: SCOPE,
        extension_id: 9,
        sample_sha256: [7; 32],
    };
    const EXPECTED: Profile<'static> = Profile {
        kind: Some(ExtensionKind::Vba),
        version: Some("1.2"),
        host: Some("Excel"),
        host_version: Some("16.0"),
        host_requirements: Some(&["Windows", "x64"]),
        invocation: Some("RefreshSummary"),
        events: Some(&["WorkbookOpen"]),
        inputs: Some(&["sales rows"]),
        results: Some(&["monthly totals"]),
        side_effects: Some(&["write summary sheet"]),
        permissions: Some(&["read rows", "write cells"]),
        external_dependencies: Some(&[]),
    };
    const ENTRY: Requirement<'static> = Requirement {
        binding: BINDING,
        synthetic_approval_id: Some(17),
        expected: &EXPECTED,
        replacement_operations: &["group rows", "sum amounts"],
    };
    const UNAPPROVED: Requirement<'static> = Requirement {
        synthetic_approval_id: None,
        ..ENTRY
    };

    fn capture<'a>(actual: &'a Profile<'a>, gaps: Labels<'a>) -> Observation<'a> {
        Observation {
            binding: BINDING,
            evidence: Evidence::StaticInventory {
                record_id: 21,
                actual,
                unknown_capabilities: gaps,
            },
        }
    }

    fn single<'a>(entry: Requirement<'a>, observations: &[Observation<'a>]) -> Review<'a> {
        let mut rows = inventory(SCOPE, &[entry], observations).unwrap();
        assert_eq!(rows.len(), 1);
        rows.pop().unwrap()
    }

    #[test]
    fn six_families_remain_distinct_and_even_a_match_is_only_static() {
        use ExtensionKind::*;
        for kind in [Vba, Xlm, OfficeScripts, Com, Vsto, OfficeJs] {
            let expected = Profile {
                kind: Some(kind),
                ..EXPECTED
            };
            let entry = Requirement {
                expected: &expected,
                ..ENTRY
            };
            let actual = Profile {
                permissions: Some(&["write cells", "read rows"]),
                ..expected
            };
            let observation = capture(&actual, &[]);
            let row = single(entry, &[observation]);
            assert_eq!(row.status, Status::StaticMatch);
            assert_eq!(row.requirement, entry);
            assert_eq!(row.evidence, Some(observation.evidence));
            assert_eq!(row.native_rebuild, NativeRebuild::Candidate);
            assert_eq!(
                row.original_retention,
                OriginalRetention::RecommendPreservingUnchanged
            );
            assert_eq!(row.plugin_compatibility, PluginCompatibility::Untested);

            let other = if kind == Vba { Xlm } else { Vba };
            let changed = Profile {
                kind: Some(other),
                ..actual
            };
            assert_eq!(
                single(entry, &[capture(&changed, &[])]).differences,
                [Field::Kind]
            );
        }
    }

    #[test]
    fn compares_host_versions_and_workflow_without_promoting_a_rebuild() {
        let actual = Profile {
            version: Some("1.20"),
            host: Some("Word"),
            host_version: Some("16.1"),
            invocation: Some("BuildSummary"),
            host_requirements: Some(&["Windows"]),
            events: Some(&[]),
            inputs: Some(&["all rows"]),
            results: Some(&["annual totals"]),
            side_effects: Some(&["send report"]),
            permissions: Some(&["read rows", "send mail"]),
            external_dependencies: Some(&["mail service"]),
            ..EXPECTED
        };
        let observation = capture(&actual, &[]);
        let row = single(ENTRY, &[observation]);
        assert_eq!(row.status, Status::Differences);
        assert_eq!(row.native_rebuild, NativeRebuild::PendingReview);
        assert_eq!(row.evidence, Some(observation.evidence));
        assert_eq!(
            row.differences,
            [
                Field::Version,
                Field::Host,
                Field::HostVersion,
                Field::Invocation,
                Field::HostRequirements,
                Field::Events,
                Field::Inputs,
                Field::Results,
                Field::SideEffects,
                Field::Permissions,
                Field::ExternalDependencies,
            ]
        );
    }

    #[test]
    fn unknowns_are_itemized_even_alongside_known_differences() {
        let actual = Profile {
            kind: None,
            version: Some("2"),
            permissions: None,
            external_dependencies: None,
            ..EXPECTED
        };
        let row = single(ENTRY, &[capture(&actual, &[])]);
        assert_eq!(row.status, Status::PendingDetails);
        assert_eq!(row.differences, [Field::Version]);
        assert_eq!(
            row.unknown_fields,
            [Field::Kind, Field::Permissions, Field::ExternalDependencies]
        );

        let gaps = capture(&EXPECTED, &["dynamic dispatch", "callback target"]);
        let row = single(ENTRY, &[gaps]);
        assert_eq!(row.evidence, Some(gaps.evidence));
        assert_eq!(row.status, Status::PendingDetails);
        assert_eq!(row.native_rebuild, NativeRebuild::PendingReview);
        let incomplete = Profile {
            host_version: None,
            ..EXPECTED
        };
        let entry = Requirement {
            expected: &incomplete,
            ..ENTRY
        };
        assert_eq!(
            single(entry, &[capture(&incomplete, &[])]).unknown_fields,
            [Field::HostVersion]
        );
    }

    #[test]
    fn unapproved_or_weak_evidence_never_supports_comparison() {
        let row = single(UNAPPROVED, &[capture(&EXPECTED, &[])]);
        assert_eq!(row.status, Status::PendingApproval);
        assert_eq!(row.original_retention, OriginalRetention::PendingApproval);
        assert_eq!(row.evidence, None);
        for evidence in [
            Evidence::FilePresence,
            Evidence::Installation,
            Evidence::Screenshot,
            Evidence::SimulatedUi,
        ] {
            let row = single(
                ENTRY,
                &[Observation {
                    binding: BINDING,
                    evidence,
                }],
            );
            assert_eq!(row.status, Status::PendingEvidence);
            assert_eq!(row.evidence, Some(evidence));
            assert_eq!(row.native_rebuild, NativeRebuild::PendingReview);
            assert_eq!(row.plugin_compatibility, PluginCompatibility::Untested);
        }
    }

    #[test]
    fn retains_missing_rows_in_manifest_order_and_keeps_conclusions_separate() {
        let first = Requirement {
            binding: Binding {
                extension_id: 10,
                ..BINDING
            },
            ..ENTRY
        };
        let second = Requirement {
            replacement_operations: &[],
            ..ENTRY
        };
        let rows = inventory(SCOPE, &[first, second], &[capture(&EXPECTED, &[])]).unwrap();
        let [missing, matched] = rows.as_slice() else {
            panic!("incomplete inventory")
        };
        assert_eq!(missing.requirement, first);
        assert_eq!(missing.status, Status::PendingEvidence);
        assert_eq!(matched.status, Status::StaticMatch);
        assert_eq!(
            matched.native_rebuild,
            NativeRebuild::NoReplacementIdentified
        );
        assert_eq!(
            matched.original_retention,
            OriginalRetention::RecommendPreservingUnchanged
        );
        assert_eq!(matched.plugin_compatibility, PluginCompatibility::Untested);
    }

    #[test]
    fn rejects_foreign_or_stale_bindings_even_without_approval() {
        let entry = UNAPPROVED;
        for scope in [
            Scope {
                tenant_id: 2,
                ..SCOPE
            },
            Scope {
                inventory_id: 8,
                ..SCOPE
            },
            Scope {
                revision: 1,
                ..SCOPE
            },
        ] {
            assert_eq!(
                inventory(scope, &[entry], &[]),
                Err(InventoryError::ScopeMismatch)
            );
            let mut observed = capture(&EXPECTED, &[]);
            observed.binding.scope = scope;
            assert_eq!(
                inventory(SCOPE, &[entry], &[observed]),
                Err(InventoryError::ScopeMismatch)
            );
        }
        let mut observed = capture(&EXPECTED, &[]);
        observed.binding.sample_sha256 = [8; 32];
        assert_eq!(
            inventory(SCOPE, &[entry], &[observed]),
            Err(InventoryError::SampleMismatch)
        );
    }

    #[test]
    fn duplicate_or_unlisted_entries_invalidate_the_batch() {
        let observed = capture(&EXPECTED, &[]);
        assert_eq!(
            inventory(SCOPE, &[ENTRY; 2], &[]),
            Err(InventoryError::DuplicateExtension)
        );
        assert_eq!(
            inventory(SCOPE, &[ENTRY], &[observed; 2]),
            Err(InventoryError::DuplicateObservation)
        );
        let mut extra = observed;
        extra.binding.extension_id = 42;
        assert_eq!(
            inventory(SCOPE, &[ENTRY], &[observed, extra]),
            Err(InventoryError::UnlistedExtension)
        );
    }

    #[test]
    fn rejects_blank_pins_and_references() {
        let mut entry = ENTRY;
        entry.binding.sample_sha256 = [0; 32];
        assert_eq!(
            inventory(SCOPE, &[entry], &[]),
            Err(InventoryError::InvalidBinding)
        );
        let entry = Requirement {
            synthetic_approval_id: Some(0),
            ..ENTRY
        };
        assert_eq!(
            inventory(SCOPE, &[entry], &[]),
            Err(InventoryError::InvalidReference)
        );
    }

    #[test]
    fn rejects_zero_record_id_even_without_approval() {
        let observed = Observation {
            binding: BINDING,
            evidence: Evidence::StaticInventory {
                record_id: 0,
                actual: &EXPECTED,
                unknown_capabilities: &[],
            },
        };
        for entry in [ENTRY, UNAPPROVED] {
            assert_eq!(
                inventory(SCOPE, &[entry], &[observed]),
                Err(InventoryError::InvalidReference)
            );
        }
    }

    #[test]
    fn rejects_duplicate_profile_labels_without_approval() {
        let actual = Profile {
            events: Some(&["open", "open"]),
            ..EXPECTED
        };
        assert_eq!(
            inventory(SCOPE, &[UNAPPROVED], &[capture(&actual, &[])]),
            Err(InventoryError::DuplicateLabel)
        );
    }

    #[test]
    fn rejects_empty_unknown_capability_without_approval() {
        assert_eq!(
            inventory(SCOPE, &[UNAPPROVED], &[capture(&EXPECTED, &[""])]),
            Err(InventoryError::InvalidLabel)
        );
    }

    #[test]
    fn joins_a_full_inventory_by_id_at_the_metadata_limits() {
        let name = "a".repeat(MAX_LABEL_BYTES);
        let labels: Vec<_> = (0..MAX_LABELS).map(|n| format!("event-{n}")).collect();
        let events: Vec<_> = labels.iter().map(String::as_str).collect();
        let profile = Profile {
            invocation: Some(&name),
            events: Some(&events),
            ..EXPECTED
        };
        let mut manifest = Vec::new();
        let mut observations = Vec::new();
        for extension_id in (1_u64..).take(MAX_EXTENSIONS) {
            let binding = Binding {
                extension_id,
                ..BINDING
            };
            manifest.push(Requirement {
                binding,
                expected: &profile,
                ..ENTRY
            });
            observations.push(Observation {
                binding,
                evidence: Evidence::StaticInventory {
                    record_id: extension_id,
                    actual: &profile,
                    unknown_capabilities: &[],
                },
            });
        }
        observations.reverse();
        let rows = inventory(SCOPE, &manifest, &observations).unwrap();
        assert_eq!(rows.len(), MAX_EXTENSIONS);
        for (row, entry) in rows.iter().zip(manifest) {
            assert_eq!(row.requirement, entry);
            assert_eq!(row.status, Status::StaticMatch);
            assert!(matches!(row.evidence,
                Some(Evidence::StaticInventory { record_id, .. })
                    if record_id == entry.binding.extension_id
            ));
        }
    }

    #[test]
    fn bounds_both_rosters_and_nested_metadata_before_comparing() {
        let observed = capture(&EXPECTED, &[]);
        assert_eq!(
            inventory(SCOPE, &[], &[]),
            Err(InventoryError::InvalidCount)
        );
        assert_eq!(
            inventory(SCOPE, &[ENTRY; MAX_EXTENSIONS + 1], &[]),
            Err(InventoryError::InvalidCount)
        );
        assert_eq!(
            inventory(SCOPE, &[ENTRY], &[observed; MAX_EXTENSIONS + 1]),
            Err(InventoryError::InvalidCount)
        );
        let long = "a".repeat(MAX_LABEL_BYTES + 1);
        for host in ["", " Excel", "bad\nlabel", long.as_str()] {
            let actual = Profile {
                host: Some(host),
                ..EXPECTED
            };
            assert_eq!(
                inventory(SCOPE, &[ENTRY], &[capture(&actual, &[])]),
                Err(InventoryError::InvalidLabel)
            );
        }
        let actual = Profile {
            events: Some(&["open", "open"]),
            ..EXPECTED
        };
        assert_eq!(
            inventory(SCOPE, &[ENTRY], &[capture(&actual, &[])]),
            Err(InventoryError::DuplicateLabel)
        );
        let excessive = &["label"; MAX_LABELS + 1];
        let entry = Requirement {
            replacement_operations: excessive,
            ..ENTRY
        };
        assert_eq!(
            inventory(SCOPE, &[entry], &[]),
            Err(InventoryError::TooManyLabels)
        );
        assert_eq!(
            inventory(SCOPE, &[ENTRY], &[capture(&EXPECTED, excessive)]),
            Err(InventoryError::TooManyLabels)
        );
    }
}

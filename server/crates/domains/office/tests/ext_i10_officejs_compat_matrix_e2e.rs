//! I10 (#1170) synthetic Office.js preflight. Host admission, static inventory and
//! local comparisons are separate findings. External sign-off remains pending.

use setjoin_contracts::ids::{ActorId, Digest, Generation, NodeId, OperationId, SpaceId};
use setjoin_office::{
    office_addon_inventory as inventory,
    office_js_caps::{
        inspect, Access, Capabilities, Entry, Error, Gap, Host, Manifest, Original, Profile,
        Requirement, Scope, Status, Target,
    },
    office_js_sample::{self as sample, Action, Comparison, Event, LocalResult, Receipt, State},
    version_relay::File,
};

const ORIGINAL: Original<'static> = Original {
    id: "example.caption",
    source: "https://addin.example.org/caption",
    version: "2.3",
    sha256: Digest([1; 32]),
};
const API: Requirement<'static> = Requirement {
    name: "PowerPointApi",
    version: "1.4",
};
const COMMAND: Entry<'static> = Entry::Command("Caption");
const PANE: Entry<'static> = Entry::TaskPane("Preview");
const HOOK: Entry<'static> = Entry::LifecycleHook("SelectionChanged");
const MANIFEST: Manifest<'static> = Manifest {
    kind: "office-js",
    original: ORIGINAL,
    host: Host::PowerPoint,
    min_host_version: "16.9",
    required: Capabilities {
        requirements: &[API],
        commands: &["Caption"],
        task_panes: &["Preview"],
        lifecycle_hooks: &["SelectionChanged"],
        permissions: &["ReadWriteDocument"],
    },
};
const PROFILE: Profile<'static> = Profile {
    target: Target {
        host: Host::PowerPoint,
        build: "16.10",
    },
    verified: Capabilities {
        requirements: &[Requirement {
            name: "PowerPointApi",
            version: "1.5",
        }],
        commands: &["Caption", "Export"],
        task_panes: &["Preview", "Caption"],
        lifecycle_hooks: &["SelectionChanged"],
        permissions: &["ReadWriteDocument", "ReadAllDocument"],
    },
};

fn scope() -> Scope<'static> {
    Scope {
        tenant_id: 11,
        account: ActorId::new(12).expect("synthetic editor"),
        generation: Generation(3),
        original: ORIGINAL,
        target: PROFILE.target,
    }
}

fn grant(owner: Scope<'_>) -> Access<'_> {
    Access::Granted {
        scope: owner,
        permissions: &["ReadWriteDocument"],
    }
}

#[test]
fn full_host_evidence_cannot_admit_a_rewrite_or_an_unpinned_package() {
    let reject = |manifest, reason| {
        assert_eq!(
            inspect(scope(), manifest, Some(PROFILE)).err(),
            Some(reason)
        );
    };
    let mut manifest = MANIFEST;
    manifest.kind = "rewrite";
    reject(manifest, Error::NotOriginal);

    for (source, reason) in [
        ("http://addin.example.org/caption", Error::InvalidSource),
        ("https://addin.example.org/other", Error::WrongScope),
    ] {
        let mut manifest = MANIFEST;
        manifest.original.source = source;
        reject(manifest, reason);
    }
    let mut manifest = MANIFEST;
    manifest.original.sha256 = Digest([0; 32]);
    reject(manifest, Error::NotOriginal);
    manifest.original.sha256 = Digest([2; 32]);
    reject(manifest, Error::WrongScope);

    let mut manifest = MANIFEST;
    manifest.original.id = "example.other";
    reject(manifest, Error::WrongScope);
    let mut manifest = MANIFEST;
    manifest.original.version = "2.3.0";
    reject(manifest, Error::WrongScope);
    let mut manifest = MANIFEST;
    manifest.required.commands = &["Caption", "Caption"];
    reject(manifest, Error::Duplicate);
    let mut manifest = MANIFEST;
    manifest.min_host_version = "16.*";
    reject(manifest, Error::InvalidVersion);
}

#[test]
fn identical_capabilities_cannot_transfer_across_hosts_or_builds() -> Result<(), Error> {
    let owner = scope();
    for host in [Host::Word, Host::Excel, Host::PowerPoint, Host::Outlook] {
        let mut active = owner;
        active.target.host = host;
        let mut profile = PROFILE;
        profile.target = active.target;
        let review = inspect(active, MANIFEST, Some(profile))?;
        if host == Host::PowerPoint {
            assert_eq!(review.manifest().original, ORIGINAL);
            assert_eq!(review.status(), Status::Supported);
            assert_eq!(review.matched(), &[COMMAND, PANE, HOOK]);
            assert!(review.gaps().is_empty());
            review.approve(grant(active))?;
        } else {
            assert_eq!(review.status(), Status::Unsupported);
            assert!(review.matched().is_empty());
            assert_eq!(
                review.gaps(),
                &[Gap::Host {
                    required: Host::PowerPoint,
                    actual: host,
                }]
            );
            assert_eq!(
                review.approve(grant(active)).err(),
                Some(Error::Unsupported)
            );
            let foreign = inspect(owner, MANIFEST, Some(profile))?;
            assert_eq!(foreign.gaps(), &[Gap::UnverifiedBuild(owner.target)]);
            assert_eq!(
                foreign.approve(grant(owner)).err(),
                Some(Error::Unsupported)
            );
        }
    }

    let mut nearby = PROFILE;
    nearby.target.build = "16.10.0";
    for profile in [None, Some(nearby)] {
        let review = inspect(owner, MANIFEST, profile)?;
        assert_eq!(review.status(), Status::Unsupported);
        assert!(review.matched().is_empty());
        assert_eq!(review.gaps(), &[Gap::UnverifiedBuild(owner.target)]);
        assert_eq!(review.approve(grant(owner)).err(), Some(Error::Unsupported));
    }
    let mut old = owner;
    old.target.build = "16.8";
    let mut profile = PROFILE;
    profile.target = old.target;
    let review = inspect(old, MANIFEST, Some(profile))?;
    assert_eq!(review.status(), Status::Unsupported);
    assert_eq!(
        review.gaps(),
        &[Gap::HostVersion {
            minimum: "16.9",
            actual: "16.8",
        }]
    );
    assert_eq!(review.approve(grant(old)).err(), Some(Error::Unsupported));
    Ok(())
}

#[test]
fn complementary_builds_keep_their_own_missing_calls_and_cannot_combine() -> Result<(), Error> {
    let mut first = PROFILE;
    first.verified.requirements = &[Requirement {
        name: "PowerPointApi",
        version: "1.3",
    }];
    first.verified.commands = &["Caption", "SelectionChanged"];
    first.verified.lifecycle_hooks = &[];
    let mut second = PROFILE;
    second.target.build = "16.11";
    second.verified.commands = &[];
    second.verified.permissions = &["ReadAllDocument"];

    let first_gaps = [
        Gap::Requirement {
            required: API,
            available: Some("1.3"),
        },
        Gap::Entry(HOOK),
    ];
    let second_gaps = [Gap::Entry(COMMAND), Gap::Permission("ReadWriteDocument")];
    for (profile, matched, gaps) in [
        (first, [COMMAND, PANE], first_gaps),
        (second, [PANE, HOOK], second_gaps),
    ] {
        let owner = Scope {
            target: profile.target,
            ..scope()
        };
        let review = inspect(owner, MANIFEST, Some(profile))?;
        assert_eq!(review.status(), Status::Partial);
        assert_eq!(review.matched(), &matched);
        assert_eq!(review.gaps(), &gaps);
        assert_eq!(review.approve(grant(owner)).err(), Some(Error::Unsupported));
    }
    Ok(())
}

#[test]
fn queued_work_requires_the_same_live_grant_package_and_build() -> Result<(), Error> {
    let owner = scope();
    let live = grant(owner);
    let review = || inspect(owner, MANIFEST, Some(PROFILE));
    let excess = Access::Granted {
        scope: owner,
        permissions: PROFILE.verified.permissions,
    };
    let missing = Access::Granted {
        scope: owner,
        permissions: &[],
    };
    let mut other_tenant = owner;
    other_tenant.tenant_id = 21;
    let mut other_account = owner;
    other_account.account = ActorId::new(22).expect("other editor");
    let mut upgraded = owner;
    upgraded.target.build = "16.11";
    let mut replaced = owner;
    replaced.original.sha256 = Digest([2; 32]);
    let mut reinstalled = owner;
    reinstalled.generation = Generation(4);
    for (changed, reason) in [
        (excess, Error::Permissions),
        (missing, Error::Permissions),
        (grant(other_tenant), Error::WrongScope),
        (grant(other_account), Error::WrongScope),
        (grant(upgraded), Error::WrongScope),
        (grant(replaced), Error::WrongScope),
        (grant(reinstalled), Error::WrongScope),
        (Access::Disabled, Error::Disabled),
        (Access::Revoked, Error::Revoked),
        (Access::Uninstalled, Error::Uninstalled),
    ] {
        assert_eq!(review()?.approve(changed).err(), Some(reason));
        let mut session = review()?.approve(live)?;
        for extra in [Entry::Command("Export"), Entry::TaskPane("Caption")] {
            assert_eq!(session.begin(live, extra).err(), Some(Error::Undeclared));
        }
        let command = session.begin(live, COMMAND)?;
        let pane = session.begin(live, PANE)?;
        let queued = session.begin(live, HOOK)?;
        session.recheck(live, &queued)?;
        assert_eq!(session.recheck(changed, &queued), Err(reason));
        assert!(command.is_closed() && pane.is_closed() && queued.is_closed());
        assert_eq!(session.refresh(live), Err(Error::Closed));
        let mut fresh = review()?.approve(live)?;
        assert_eq!(fresh.recheck(live, &queued), Err(Error::Closed));
    }
    Ok(())
}

#[test]
fn even_a_complete_static_match_leaves_plugin_compatibility_untested() {
    use inventory::{Evidence, PluginCompatibility, Status as Finding};

    let roster = inventory::Scope {
        tenant_id: 11,
        inventory_id: 8,
        revision: 4,
    };
    let binding = inventory::Binding {
        scope: roster,
        extension_id: 7,
        sample_sha256: ORIGINAL.sha256.0,
    };
    let expected = inventory::Profile {
        kind: Some(inventory::ExtensionKind::OfficeJs),
        version: Some(ORIGINAL.version),
        host: Some("PowerPoint"),
        host_version: Some(PROFILE.target.build),
        host_requirements: Some(&["PowerPointApi"]),
        invocation: Some("Caption"),
        events: Some(MANIFEST.required.lifecycle_hooks),
        inputs: Some(&["selection"]),
        results: Some(&["caption"]),
        side_effects: Some(&["edit"]),
        permissions: Some(MANIFEST.required.permissions),
        external_dependencies: Some(&[]),
    };
    let requirement = inventory::Requirement {
        binding,
        synthetic_approval_id: Some(9),
        expected: &expected,
        replacement_operations: &[],
    };
    let record = |unknown_capabilities: inventory::Labels<'static>| Evidence::StaticInventory {
        record_id: 10,
        actual: &expected,
        unknown_capabilities,
    };
    for (evidence, status) in [
        (None, Finding::PendingEvidence),
        (Some(Evidence::Installation), Finding::PendingEvidence),
        (Some(Evidence::SimulatedUi), Finding::PendingEvidence),
        (Some(record(&["offline"])), Finding::PendingDetails),
        (Some(record(&[])), Finding::StaticMatch),
    ] {
        let observation = evidence.map(|evidence| inventory::Observation { binding, evidence });
        let rows = inventory::inventory(roster, &[requirement], observation.as_slice())
            .expect("valid synthetic inventory");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].status, status);
        assert_eq!(rows[0].evidence, evidence);
        assert_eq!(rows[0].plugin_compatibility, PluginCompatibility::Untested);
    }
}

fn slide_copies() -> (sample::Run<'static>, sample::Run<'static>) {
    let owner = scope();
    let reference = sample::Run {
        sample: sample::Sample {
            source: sample::Source::ApprovedIsolatedOriginal,
            add_in: owner.original.id,
            add_in_version: owner.original.version,
            package_sha256: owner.original.sha256,
            host: sample::Host::PowerPoint,
            target: sample::Target::SlideObject { slide: 1, shape: 3 },
            sample_id: "caption-shape",
            input_sha256: Digest([3; 32]),
            steps_sha256: Digest([4; 32]),
            role: "editor",
            language: "en",
            region: "US",
            settings_sha256: Digest([5; 32]),
        },
        build: "16.9",
        file: File {
            tenant_id: owner.tenant_id,
            space: SpaceId::new(13).expect("synthetic space"),
            node: NodeId::new(14).expect("reference copy"),
        },
        actor: owner.account,
        operation: OperationId([1; 16]),
        base_revision: 2,
        permission_epoch: 7,
    };
    let mut candidate = reference;
    candidate.build = owner.target.build;
    candidate.file.node = NodeId::new(15).expect("candidate copy");
    candidate.operation = OperationId([2; 16]);
    candidate.base_revision = 8;
    (reference, candidate)
}

#[test]
fn comparisons_require_independent_copies_and_the_same_original_input_and_steps() {
    use sample::{Error as Failure, Source};

    let (reference, candidate) = slide_copies();
    for source in [Source::Rewrite, Source::Unavailable, Source::Unapproved] {
        let mut other = candidate;
        other.sample.source = source;
        assert_eq!(
            Comparison::new(reference, other).err(),
            Some(Failure::OriginalRequired)
        );
    }
    let reject = |other| {
        assert_eq!(
            Comparison::new(reference, other).err(),
            Some(Failure::ScopeMismatch)
        );
    };
    let mut other = candidate;
    other.file = reference.file;
    reject(other);
    let mut other = candidate;
    other.operation = reference.operation;
    reject(other);
    let mut other = candidate;
    other.sample.package_sha256 = Digest([2; 32]);
    reject(other);
    let mut other = candidate;
    other.sample.input_sha256 = Digest([6; 32]);
    reject(other);
    let mut other = candidate;
    other.sample.steps_sha256 = Digest([7; 32]);
    reject(other);
    let mut other = candidate;
    other.sample.region = "GB";
    reject(other);
}

fn record_edit(
    pair: &mut Comparison<'_>,
    run: &sample::Run<'_>,
    log: Digest,
    output: Option<Digest>,
) {
    use sample::{Error as Failure, Live, Snapshot, Trace};
    let mut live = Live {
        run,
        permission_epoch: run.permission_epoch,
        can_read_write: true,
        head: Snapshot {
            revision: run.base_revision,
            file_sha256: run.sample.input_sha256,
        },
    };
    let edited = Digest([12; 32]);
    let events = [
        Event::Selected(run.sample.target),
        Event::Read(Digest([11; 32])),
        Event::Edited(edited),
        Event::Triggered(run.sample.host, log),
    ];
    let missing = Trace {
        run,
        events: &events[..3],
    };
    assert_eq!(pair.prepare(&live, &missing), Err(Failure::InvalidTrace));
    assert_eq!(pair.review().local, LocalResult::Pending);
    let trace = Trace {
        run,
        events: &events,
    };
    assert_eq!(pair.prepare(&live, &trace), Ok(Action::PlanOnce));
    assert!(matches!(
        pair.settle(&live, &trace, Receipt::Unknown),
        Ok(State::Reserved(_))
    ));
    assert_eq!(pair.prepare(&live, &trace), Ok(Action::AwaitReceipt));
    assert_eq!(pair.review().local, LocalResult::Pending);

    let Some(file_sha256) = output else {
        assert!(matches!(
            pair.settle(&live, &trace, Receipt::Failed(run.operation)),
            Ok(State::Failed(_))
        ));
        assert_eq!(pair.prepare(&live, &trace), Err(Failure::Failed));
        return;
    };
    let saved = Snapshot {
        revision: run.base_revision + 1,
        file_sha256,
    };
    let receipt = |reopened| Receipt::Committed {
        operation: run.operation,
        saved,
        reopened,
        target: run.sample.target,
        value: edited,
    };
    let stale = live.head;
    live.head = saved;
    live.can_read_write = false;
    assert_eq!(
        pair.settle(&live, &trace, receipt(saved)),
        Err(Failure::Denied)
    );
    live.can_read_write = true;
    assert_eq!(
        pair.settle(&live, &trace, receipt(stale)),
        Err(Failure::InvalidReceipt)
    );
    assert_eq!(pair.review().local, LocalResult::Pending);
    assert!(matches!(
        pair.settle(&live, &trace, receipt(saved)),
        Ok(State::Saved(_, head)) if head == saved
    ));
    assert_eq!(pair.prepare(&live, &trace), Ok(Action::Replay(saved)));
}

#[test]
fn missing_calls_and_uncertain_saves_stay_pending_and_differences_survive_reopen() {
    let (reference, candidate) = slide_copies();
    let callbacks = Digest([8; 32]);
    let output = Some(Digest([9; 32]));
    let changed = Digest([10; 32]);
    for (candidate_log, candidate_file, expected) in [
        (callbacks, output, LocalResult::SyntheticMatch),
        (changed, output, LocalResult::Difference),
        (callbacks, Some(changed), LocalResult::Difference),
        (callbacks, None, LocalResult::Failed),
    ] {
        let mut pair = Comparison::new(reference, candidate).expect("independent slide copies");
        record_edit(&mut pair, &reference, callbacks, output);
        assert_eq!(pair.review().local, LocalResult::Pending);
        assert_eq!(pair.review().candidate.state, State::Fresh);
        record_edit(&mut pair, &candidate, candidate_log, candidate_file);
        let review = pair.review();
        assert_eq!(review.reference.run, reference);
        assert_eq!(review.candidate.run, candidate);
        assert_eq!(review.local, expected);
    }
}

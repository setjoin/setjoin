//! I07 (#1124) exercises the public review and session API with synthetic host evidence.
//! No Office host or add-in code runs here.

use setjoin_contracts::ids::{ActorId, Digest, Generation};
use setjoin_office::office_js_caps::{
    inspect, Access, Capabilities, Entry, Error, Gap, Host, Manifest, Original, Profile,
    Requirement, Scope, Status, Target, MAX_PENDING,
};
use std::net::Ipv4Addr;

const ORIGINAL: Original<'static> = Original {
    id: "org.example.summary",
    source: "https://addin.example.org/summary.html",
    version: "2.1",
    sha256: Digest([42; 32]),
};
const EXCEL: Target<'static> = Target {
    host: Host::Excel,
    build: "16.10",
};
const EXCEL_API: Requirement<'static> = Requirement {
    name: "ExcelApi",
    version: "1.10",
};
const COMMAND: Entry<'static> = Entry::Command("Summarize");
const PANE: Entry<'static> = Entry::TaskPane("SummaryPane");
const EVENT: Entry<'static> = Entry::LifecycleHook("SelectionChanged");
const MANIFEST: Manifest<'static> = Manifest {
    kind: "office-js",
    original: ORIGINAL,
    host: Host::Excel,
    min_host_version: "16.9",
    required: Capabilities {
        requirements: &[EXCEL_API],
        commands: &["Summarize"],
        task_panes: &["SummaryPane"],
        lifecycle_hooks: &["SelectionChanged"],
        permissions: &["ReadDocument", "WriteDocument"],
    },
};

// The shell has verified more than this particular add-in declares.
const PROFILE: Profile<'static> = Profile {
    target: EXCEL,
    verified: Capabilities {
        requirements: &[Requirement {
            name: "ExcelApi",
            version: "1.10.0",
        }],
        commands: &["Summarize", "Export"],
        task_panes: &["SummaryPane", "Summarize"],
        lifecycle_hooks: &["SelectionChanged", "SheetChanged"],
        permissions: &["ReadDocument", "WriteDocument", "ReadAllDocument"],
    },
};

fn scope() -> Scope<'static> {
    Scope {
        tenant_id: 17,
        account: ActorId::new(29).expect("positive account id"),
        generation: Generation(3),
        original: ORIGINAL,
        target: EXCEL,
    }
}

fn granted(scope: Scope<'_>) -> Access<'_> {
    Access::Granted {
        scope,
        permissions: &["WriteDocument", "ReadDocument"],
    }
}

#[test]
fn exact_build_and_numeric_minima_admit_only_declared_entries() -> Result<(), Error> {
    let review = inspect(scope(), MANIFEST, Some(PROFILE))?;
    assert_eq!(review.manifest().original, ORIGINAL);
    assert_eq!(review.status(), Status::Supported);
    assert_eq!(review.matched(), &[COMMAND, PANE, EVENT]);
    assert!(review.gaps().is_empty());

    let live = granted(scope());
    let mut session = review.approve(live)?;
    for entry in [
        Entry::Command("Export"),
        Entry::TaskPane("Summarize"),
        Entry::LifecycleHook("SheetChanged"),
    ] {
        assert_eq!(session.begin(live, entry).err(), Some(Error::Undeclared));
    }
    for entry in [COMMAND, PANE, EVENT] {
        let handle = session.begin(live, entry)?;
        assert_eq!(handle.entry(), entry);
        assert!(!handle.is_closed());
        session.recheck(live, &handle)?;
    }
    Ok(())
}

#[test]
fn a_host_permission_or_api_gap_blocks_all_matched_entries() -> Result<(), Error> {
    let old_api = Capabilities {
        requirements: &[Requirement {
            name: "ExcelApi",
            version: "1.9",
        }],
        ..PROFILE.verified
    };
    let read_only = Capabilities {
        permissions: &["ReadDocument", "ReadAllDocument"],
        ..PROFILE.verified
    };
    for (verified, gap) in [
        (
            old_api,
            Gap::Requirement {
                required: EXCEL_API,
                available: Some("1.9"),
            },
        ),
        (read_only, Gap::Permission("WriteDocument")),
    ] {
        let profile = Profile {
            verified,
            ..PROFILE
        };
        let review = inspect(scope(), MANIFEST, Some(profile))?;
        assert_eq!(review.status(), Status::Partial);
        assert_eq!(review.matched(), &[COMMAND, PANE, EVENT]);
        assert_eq!(review.gaps(), &[gap]);
        assert_eq!(
            review.approve(granted(scope())).err(),
            Some(Error::Unsupported)
        );
    }
    Ok(())
}

#[test]
fn a_requirement_alone_makes_a_review_partial_without_any_entries() -> Result<(), Error> {
    let gaps = [
        Gap::Requirement {
            required: EXCEL_API,
            available: None,
        },
        Gap::Entry(COMMAND),
        Gap::Entry(PANE),
        Gap::Entry(EVENT),
        Gap::Permission("ReadDocument"),
        Gap::Permission("WriteDocument"),
    ];
    for (requirements, status, expected) in [
        (PROFILE.verified.requirements, Status::Partial, &gaps[1..]),
        (&[][..], Status::Unsupported, &gaps[..]),
    ] {
        let profile = Profile {
            target: EXCEL,
            verified: Capabilities {
                requirements,
                ..Capabilities::default()
            },
        };
        let review = inspect(scope(), MANIFEST, Some(profile))?;
        assert_eq!(review.status(), status);
        assert!(review.matched().is_empty());
        assert_eq!(review.gaps(), expected);
        assert_eq!(
            review.approve(granted(scope())).err(),
            Some(Error::Unsupported)
        );
    }
    Ok(())
}

#[test]
fn host_and_build_evidence_never_transfers_between_targets() -> Result<(), Error> {
    for host in [Host::Word, Host::PowerPoint, Host::Outlook] {
        let target = Target { host, ..EXCEL };
        let other = Scope { target, ..scope() };
        let profile = Profile { target, ..PROFILE };
        let wrong_app = inspect(other, MANIFEST, Some(profile))?;
        assert_eq!(wrong_app.status(), Status::Unsupported);
        assert_eq!(
            wrong_app.gaps(),
            &[Gap::Host {
                required: Host::Excel,
                actual: host,
            }]
        );
        assert!(wrong_app.matched().is_empty());
        assert_eq!(
            wrong_app.approve(granted(other)).err(),
            Some(Error::Unsupported)
        );

        let foreign = inspect(scope(), MANIFEST, Some(profile))?;
        assert_eq!(foreign.gaps(), &[Gap::UnverifiedBuild(EXCEL)]);
        assert_eq!(
            foreign.approve(granted(scope())).err(),
            Some(Error::Unsupported)
        );
    }

    let old = Target {
        build: "16.8",
        ..EXCEL
    };
    let outdated = Scope {
        target: old,
        ..scope()
    };
    let profile = Profile {
        target: old,
        ..PROFILE
    };
    let review = inspect(outdated, MANIFEST, Some(profile))?;
    assert_eq!(
        review.gaps(),
        &[Gap::HostVersion {
            minimum: "16.9",
            actual: "16.8",
        }]
    );
    assert_eq!(
        review.approve(granted(outdated)).err(),
        Some(Error::Unsupported)
    );

    // Even a trailing zero changes the build identity.
    for build in ["16.10.0", "16.11"] {
        let target = Target { build, ..EXCEL };
        let current = Scope { target, ..scope() };
        for evidence in [None, Some(PROFILE)] {
            let review = inspect(current, MANIFEST, evidence)?;
            assert_eq!(review.status(), Status::Unsupported);
            assert_eq!(review.gaps(), &[Gap::UnverifiedBuild(target)]);
            assert!(review.matched().is_empty());
            assert_eq!(
                review.approve(granted(current)).err(),
                Some(Error::Unsupported)
            );
        }
    }
    Ok(())
}

#[test]
fn package_identity_is_checked_even_with_full_host_support() {
    let local = format!("https://{}/summary.html", Ipv4Addr::LOCALHOST);
    for (original, error) in [
        (
            Original {
                sha256: Digest([0; 32]),
                ..ORIGINAL
            },
            Error::NotOriginal,
        ),
        (
            Original {
                sha256: Digest([43; 32]),
                ..ORIGINAL
            },
            Error::WrongScope,
        ),
        (
            Original {
                source: &local,
                ..ORIGINAL
            },
            Error::InvalidSource,
        ),
        (
            Original {
                source: "http://addin.example.org/summary.html",
                ..ORIGINAL
            },
            Error::InvalidSource,
        ),
        (
            Original {
                version: "2.2",
                ..ORIGINAL
            },
            Error::WrongScope,
        ),
    ] {
        let manifest = Manifest {
            original,
            ..MANIFEST
        };
        assert_eq!(inspect(scope(), manifest, Some(PROFILE)).err(), Some(error));
    }
    let rewrite = Manifest {
        kind: "replacement",
        ..MANIFEST
    };
    assert_eq!(
        inspect(scope(), rewrite, Some(PROFILE)).err(),
        Some(Error::NotOriginal)
    );
}

#[test]
fn approval_and_event_delivery_both_require_the_exact_live_grants() -> Result<(), Error> {
    let live = granted(scope());
    let invalid: &[(&[&str], Error)] = &[
        (&["ReadDocument"], Error::Permissions),
        (&["ReadDocument", "ReadAllDocument"], Error::Permissions),
        (PROFILE.verified.permissions, Error::Permissions),
        (&["ReadDocument", "ReadDocument"], Error::Duplicate),
    ];
    for &(permissions, reason) in invalid {
        let changed = Access::Granted {
            scope: scope(),
            permissions,
        };
        let review = inspect(scope(), MANIFEST, Some(PROFILE))?;
        assert_eq!(review.approve(changed).err(), Some(reason));

        let mut session = inspect(scope(), MANIFEST, Some(PROFILE))?.approve(live)?;
        let pane = session.begin(live, PANE)?;
        let event = session.begin(live, EVENT)?;
        session.recheck(live, &pane)?;
        assert_eq!(session.recheck(changed, &event), Err(reason));
        assert!(pane.is_closed() && event.is_closed());
        assert_eq!(session.begin(live, COMMAND).err(), Some(Error::Closed));
    }
    Ok(())
}

#[test]
fn concurrent_sessions_cannot_share_events_or_revive_retired_handles() -> Result<(), Error> {
    let live = granted(scope());
    let mut first = inspect(scope(), MANIFEST, Some(PROFILE))?.approve(live)?;
    let mut second = inspect(scope(), MANIFEST, Some(PROFILE))?.approve(live)?;
    let queued = first.begin(live, EVENT)?;
    let pane = first.begin(live, PANE)?;
    let independent = second.begin(live, EVENT)?;
    assert_eq!(second.recheck(live, &queued), Err(Error::Closed));
    second.recheck(live, &independent)?;
    first.recheck(live, &queued)?;

    let replacement = Scope {
        generation: Generation(4),
        ..scope()
    };
    let current = granted(replacement);
    assert_eq!(first.recheck(current, &pane), Err(Error::WrongScope));
    assert!(queued.is_closed() && pane.is_closed());
    assert_eq!(first.refresh(live), Err(Error::Closed));
    assert_eq!(
        second.begin(current, COMMAND).err(),
        Some(Error::WrongScope)
    );
    assert!(independent.is_closed());

    let mut fresh = inspect(replacement, MANIFEST, Some(PROFILE))?.approve(current)?;
    assert_eq!(fresh.recheck(current, &queued), Err(Error::Closed));
    let new_event = fresh.begin(current, EVENT)?;
    fresh.recheck(current, &new_event)?;
    Ok(())
}

#[test]
fn idle_access_loss_cancels_commands_panes_and_queued_events_together() -> Result<(), Error> {
    let live = granted(scope());
    for (loss, reason) in [
        (Access::Disabled, Error::Disabled),
        (Access::Revoked, Error::Revoked),
        (Access::Uninstalled, Error::Uninstalled),
        (
            granted(Scope {
                tenant_id: 18,
                ..scope()
            }),
            Error::WrongScope,
        ),
        (
            granted(Scope {
                account: ActorId::new(30).expect("other account"),
                ..scope()
            }),
            Error::WrongScope,
        ),
    ] {
        let mut session = inspect(scope(), MANIFEST, Some(PROFILE))?.approve(live)?;
        let command = session.begin(live, COMMAND)?;
        let pane = session.begin(live, PANE)?;
        let event = session.begin(live, EVENT)?;
        assert_eq!(session.refresh(loss), Err(reason));
        assert!(command.is_closed() && pane.is_closed() && event.is_closed());
        assert_eq!(session.recheck(live, &event), Err(Error::Closed));
        assert_eq!(session.begin(live, PANE).err(), Some(Error::Closed));
    }
    Ok(())
}

#[test]
fn pending_limit_is_shared_by_entry_types_and_released_on_drop() -> Result<(), Error> {
    let live = granted(scope());
    let mut session = inspect(scope(), MANIFEST, Some(PROFILE))?.approve(live)?;
    let pane = session.begin(live, PANE)?;
    let events = (1..MAX_PENDING)
        .map(|_| session.begin(live, EVENT))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(session.begin(live, COMMAND).err(), Some(Error::Limit));
    drop(pane);
    let command = session.begin(live, COMMAND)?;
    for event in &events {
        session.recheck(live, event)?;
    }
    drop(session);
    assert!(command.is_closed());
    assert!(events.iter().all(|event| event.is_closed()));
    Ok(())
}

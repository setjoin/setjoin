use super::*;

const ORIGINAL: Original<'static> = Original {
    id: "com.example.review",
    source: "https://addin.example.org/original.html",
    version: "1.0.0.0",
    sha256: Digest([7; 32]),
};
const TARGET: Target<'static> = Target {
    host: Host::Outlook,
    build: "16.0.10.0",
};
const REQUIRED: Capabilities<'static> = Capabilities {
    requirements: &[Requirement {
        name: "Mailbox",
        version: "1.9",
    }],
    commands: &["MessageReadCommandSurface"],
    task_panes: &["ShowTaskpane"],
    permissions: &["ReadItem"],
    lifecycle_hooks: &["ItemChanged"],
};
const MANIFEST: Manifest<'static> = Manifest {
    kind: "office-js",
    original: ORIGINAL,
    host: Host::Outlook,
    min_host_version: "16.0.9",
    required: REQUIRED,
};
const PROFILE: Profile<'static> = Profile {
    target: TARGET,
    verified: Capabilities {
        requirements: &[Requirement {
            name: "Mailbox",
            version: "1.10",
        }],
        commands: &["MessageReadCommandSurface", "MessageComposeCommandSurface"],
        permissions: &["ReadWriteMailbox", "ReadItem"],
        lifecycle_hooks: &["ItemChanged", "RecipientsChanged"],
        ..REQUIRED
    },
};
const COMMAND: Entry<'static> = Entry::Command("MessageReadCommandSurface");
const PANE: Entry<'static> = Entry::TaskPane("ShowTaskpane");
const EVENT: Entry<'static> = Entry::LifecycleHook("ItemChanged");

fn scope() -> Scope<'static> {
    Scope {
        tenant_id: 1,
        account: ActorId::new(2).expect("synthetic account"),
        generation: Generation(3),
        original: ORIGINAL,
        target: TARGET,
    }
}

fn granted(scope: Scope<'_>) -> Access<'_> {
    Access::Granted {
        scope,
        permissions: REQUIRED.permissions,
    }
}

fn review() -> Result<Review<'static>, Error> {
    inspect(scope(), MANIFEST, Some(PROFILE))
}

#[test]
fn numeric_minima_and_exact_declarations() -> Result<(), Error> {
    let review = review()?;
    assert_eq!(review.status(), Status::Supported);
    assert_eq!(review.manifest().original, ORIGINAL);
    assert_eq!(review.matched(), &[COMMAND, PANE, EVENT]);
    assert!(review.gaps().is_empty());
    let live = granted(scope());
    let mut session = review.approve(live)?;
    for entry in [COMMAND, PANE, EVENT] {
        let handle = session.begin(live, entry)?;
        assert_eq!(handle.entry(), entry);
        session.recheck(live, &handle)?;
    }
    for entry in [
        Entry::Command("MessageComposeCommandSurface"),
        Entry::TaskPane("MessageReadCommandSurface"),
        Entry::LifecycleHook("RecipientsChanged"),
    ] {
        assert_eq!(session.begin(live, entry).err(), Some(Error::Undeclared));
    }
    Ok(())
}

#[test]
fn document_hosts_need_their_own_profile() -> Result<(), Error> {
    for (host, name) in [
        (Host::Word, "WordApi"),
        (Host::Excel, "ExcelApi"),
        (Host::PowerPoint, "PowerPointApi"),
    ] {
        let target = Target { host, ..TARGET };
        let active = Scope { target, ..scope() };
        let wrong = inspect(active, MANIFEST, Some(PROFILE))?;
        assert_eq!(
            wrong.gaps(),
            &[Gap::Host {
                required: Host::Outlook,
                actual: host
            }]
        );
        let required = Capabilities {
            requirements: &[Requirement {
                name,
                version: "1.1",
            }],
            task_panes: &["ShowTaskpane"],
            ..Capabilities::default()
        };
        let same_app = Manifest {
            host,
            required,
            ..MANIFEST
        };
        let foreign = inspect(active, same_app, Some(PROFILE))?;
        assert_eq!(foreign.gaps(), &[Gap::UnverifiedBuild(target)]);
        assert_eq!(
            foreign.approve(granted(active)).err(),
            Some(Error::Unsupported)
        );
        let profile = Profile {
            target,
            verified: required,
        };
        let local = inspect(active, same_app, Some(profile))?;
        assert_eq!(local.status(), Status::Supported);
        assert_eq!(local.matched(), &[PANE]);
    }
    Ok(())
}

#[test]
fn no_host_build_fallback() -> Result<(), Error> {
    let old = Target {
        build: "16.0.8.99",
        ..TARGET
    };
    let blocked = inspect(
        Scope {
            target: old,
            ..scope()
        },
        MANIFEST,
        Some(PROFILE),
    )?;
    assert_eq!(
        blocked.gaps(),
        &[Gap::HostVersion {
            minimum: "16.0.9",
            actual: old.build
        }]
    );
    for build in ["17.0", "16.0.10"] {
        let target = Target { build, ..TARGET };
        let unknown = inspect(Scope { target, ..scope() }, MANIFEST, Some(PROFILE))?;
        assert_eq!(unknown.status(), Status::Unsupported);
        assert_eq!(unknown.gaps(), &[Gap::UnverifiedBuild(target)]);
        assert!(unknown.matched().is_empty());
    }
    assert_eq!(
        inspect(scope(), MANIFEST, None)?.gaps(),
        &[Gap::UnverifiedBuild(TARGET)]
    );
    Ok(())
}

#[test]
fn partial_reports_all_gaps_and_blocks_even_matching_commands() -> Result<(), Error> {
    let old = Requirement {
        name: "Mailbox",
        version: "1.11",
    };
    let missing = Requirement {
        name: "IdentityAPI",
        version: "1.3",
    };
    let required = Capabilities {
        requirements: &[old, missing],
        commands: &[
            "MessageReadCommandSurface",
            "AppointmentOrganizerCommandSurface",
        ],
        task_panes: &["PinnedPane"],
        permissions: &["ReadWriteItem"],
        lifecycle_hooks: &["OnMessageSend"],
    };
    let review = inspect(
        scope(),
        Manifest {
            required,
            ..MANIFEST
        },
        Some(PROFILE),
    )?;
    assert_eq!(review.status(), Status::Partial);
    assert_eq!(review.matched(), &[COMMAND]);
    assert_eq!(
        review.gaps(),
        &[
            Gap::Requirement {
                required: old,
                available: Some("1.10")
            },
            Gap::Requirement {
                required: missing,
                available: None
            },
            Gap::Entry(Entry::Command("AppointmentOrganizerCommandSurface")),
            Gap::Entry(Entry::TaskPane("PinnedPane")),
            Gap::Entry(Entry::LifecycleHook("OnMessageSend")),
            Gap::Permission("ReadWriteItem"),
        ]
    );
    let exact = Access::Granted {
        scope: scope(),
        permissions: required.permissions,
    };
    assert_eq!(review.approve(exact).err(), Some(Error::Unsupported));
    let empty = Profile {
        target: TARGET,
        verified: Capabilities::default(),
    };
    assert_eq!(
        inspect(scope(), MANIFEST, Some(empty))?.status(),
        Status::Unsupported
    );
    Ok(())
}

#[test]
fn rejects_rewrites_invalid_sources_and_unpinned_originals() {
    let rewritten = Manifest {
        kind: "rewritten-plugin",
        ..MANIFEST
    };
    assert_eq!(
        inspect(scope(), rewritten, Some(PROFILE)).err(),
        Some(Error::NotOriginal)
    );
    for source in [
        "javascript:void(0)",
        "https:///missing",
        "https://a:b@example.org/",
        "https://bad host.example.org/",
        "https://example.org\\pane",
    ] {
        let original = Original { source, ..ORIGINAL };
        let input = Manifest {
            original,
            ..MANIFEST
        };
        assert_eq!(
            inspect(scope(), input, Some(PROFILE)).err(),
            Some(Error::InvalidSource)
        );
    }
    for original in [
        Original {
            id: "other",
            ..ORIGINAL
        },
        Original {
            version: "1.0.0.1",
            ..ORIGINAL
        },
        Original {
            source: "https://other.example.org/",
            ..ORIGINAL
        },
        Original {
            sha256: Digest([9; 32]),
            ..ORIGINAL
        },
    ] {
        let input = Manifest {
            original,
            ..MANIFEST
        };
        assert_eq!(
            inspect(scope(), input, Some(PROFILE)).err(),
            Some(Error::WrongScope)
        );
    }
}

#[test]
fn invalid_or_oversized_declarations_are_never_truncated() -> Result<(), Error> {
    for raw in [
        "",
        ".1",
        "1.",
        "1..2",
        "1.2.3.4.5",
        "1234567890",
        "1.2beta",
        "NaN",
        "-1",
    ] {
        assert_eq!(version(raw), Err(Error::InvalidVersion));
    }
    assert_eq!(version("1.10")?, version("1.10.0.0")?);
    let duplicate = Requirement {
        name: "Mailbox",
        version: "1.1",
    };
    let oversized = "a".repeat(MAX_ID_BYTES + 1);
    let over_limit = ["id"; MAX_IDS + 1];
    for (caps, error) in [
        (
            Capabilities {
                commands: &["a", "a"],
                ..REQUIRED
            },
            Error::Duplicate,
        ),
        (
            Capabilities {
                task_panes: &["bad id"],
                ..REQUIRED
            },
            Error::InvalidIdentifier,
        ),
        (
            Capabilities {
                lifecycle_hooks: &[&oversized],
                ..REQUIRED
            },
            Error::Limit,
        ),
        (
            Capabilities {
                permissions: &over_limit,
                ..REQUIRED
            },
            Error::Limit,
        ),
        (
            Capabilities {
                requirements: &[duplicate, duplicate],
                ..REQUIRED
            },
            Error::Duplicate,
        ),
        (
            Capabilities {
                requirements: &[duplicate; MAX_IDS + 1],
                ..REQUIRED
            },
            Error::Limit,
        ),
    ] {
        let input = Manifest {
            required: caps,
            ..MANIFEST
        };
        let profile = Profile {
            verified: caps,
            ..PROFILE
        };
        assert_eq!(inspect(scope(), input, Some(PROFILE)).err(), Some(error));
        assert_eq!(inspect(scope(), MANIFEST, Some(profile)).err(), Some(error));
    }
    assert_eq!(source(&"a".repeat(MAX_SOURCE_BYTES + 1)), Err(Error::Limit));
    Ok(())
}

#[test]
fn approval_requires_the_exact_grant_set() -> Result<(), Error> {
    let mismatches: [&[&str]; 3] = [
        &[],
        &["ReadWriteMailbox"],
        &["ReadItem", "ReadWriteMailbox"],
    ];
    for permissions in mismatches {
        let access = Access::Granted {
            scope: scope(),
            permissions,
        };
        assert_eq!(review()?.approve(access).err(), Some(Error::Permissions));
    }
    let duplicate = Access::Granted {
        scope: scope(),
        permissions: &["ReadItem", "ReadItem"],
    };
    assert_eq!(review()?.approve(duplicate).err(), Some(Error::Duplicate));
    let required = Capabilities {
        permissions: &["ReadItem", "ReadWriteMailbox"],
        ..REQUIRED
    };
    let both = inspect(
        scope(),
        Manifest {
            required,
            ..MANIFEST
        },
        Some(PROFILE),
    )?;
    both.approve(Access::Granted {
        scope: scope(),
        permissions: PROFILE.verified.permissions,
    })?;
    Ok(())
}

#[test]
fn revoked_disabled_or_uninstalled_closes_entries_and_pending_events() -> Result<(), Error> {
    let live = granted(scope());
    for (loss, reason) in [
        (Access::Disabled, Error::Disabled),
        (Access::Revoked, Error::Revoked),
        (Access::Uninstalled, Error::Uninstalled),
        (
            Access::Granted {
                scope: scope(),
                permissions: &[],
            },
            Error::Permissions,
        ),
    ] {
        assert_eq!(review()?.approve(loss).err(), Some(reason));
        let mut session = review()?.approve(live)?;
        let command = session.begin(live, COMMAND)?;
        let pane = session.begin(live, PANE)?;
        let pending = session.begin(live, EVENT)?;
        assert_eq!(session.refresh(loss), Err(reason));
        assert!(command.is_closed() && pane.is_closed() && pending.is_closed());
        assert_eq!(session.recheck(live, &pane), Err(Error::Closed));
        assert_eq!(session.recheck(live, &pending), Err(Error::Closed));
        for entry in [COMMAND, PANE, EVENT] {
            assert_eq!(session.begin(live, entry).err(), Some(Error::Closed));
        }
        let mut fresh = review()?.approve(live)?;
        assert_eq!(fresh.recheck(live, &pending), Err(Error::Closed));
    }
    Ok(())
}

#[test]
fn changed_scope_retires_the_session_even_during_a_read() -> Result<(), Error> {
    let live = granted(scope());
    for changed in [
        Scope {
            tenant_id: 2,
            ..scope()
        },
        Scope {
            account: ActorId::new(7).expect("other account"),
            ..scope()
        },
        Scope {
            generation: Generation(4),
            ..scope()
        },
        Scope {
            target: Target {
                build: "17",
                ..TARGET
            },
            ..scope()
        },
        Scope {
            original: Original {
                version: "1.0.0.1",
                ..ORIGINAL
            },
            ..scope()
        },
    ] {
        assert_eq!(
            review()?.approve(granted(changed)).err(),
            Some(Error::WrongScope)
        );
        let mut session = review()?.approve(live)?;
        let pane = session.begin(live, PANE)?;
        let event = session.begin(live, EVENT)?;
        assert_eq!(
            session.recheck(granted(changed), &pane),
            Err(Error::WrongScope)
        );
        assert!(event.is_closed());
        assert_eq!(session.begin(live, COMMAND).err(), Some(Error::Closed));
    }
    Ok(())
}

#[test]
fn event_dispatch_itself_rechecks_live_authority() -> Result<(), Error> {
    let live = granted(scope());
    let mut session = review()?.approve(live)?;
    let pane = session.begin(live, PANE)?;
    assert_eq!(
        session.begin(Access::Revoked, EVENT).err(),
        Some(Error::Revoked)
    );
    assert!(pane.is_closed());
    assert_eq!(session.recheck(live, &pane), Err(Error::Closed));
    Ok(())
}

#[test]
fn pending_work_is_bounded_and_dropping_session_cancels_it() -> Result<(), Error> {
    let live = granted(scope());
    let mut session = review()?.approve(live)?;
    let mut entries = (0..MAX_PENDING)
        .map(|_| session.begin(live, PANE))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(session.begin(live, EVENT).err(), Some(Error::Limit));
    entries.pop();
    let pending = session.begin(live, EVENT)?;
    assert!(entries.iter().all(|e| !e.is_closed()));
    drop(session);
    assert!(pending.is_closed());
    Ok(())
}

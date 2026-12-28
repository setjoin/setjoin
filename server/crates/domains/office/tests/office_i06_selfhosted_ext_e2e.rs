//! I06 (#1050) at the Office host boundary. The host supplies fresh policy
//! decisions for a synthetic self-hosted extension. No extension code runs.

use setjoin_contracts::ids::{ActorId, Digest, Generation};
use setjoin_office::office_js_caps::{
    inspect, Access, Capabilities, Entry, Error, Host, Manifest, Original, Profile, Review, Scope,
    Status, Target, MAX_PENDING,
};

const PACKAGE: Original<'static> = Original {
    id: "org.example.annotations",
    source: "https://extensions.example.org/annotations",
    version: "2.1",
    sha256: Digest([41; 32]),
};
const MANIFEST: Manifest<'static> = Manifest {
    kind: "office-js",
    original: PACKAGE,
    host: Host::Word,
    min_host_version: "16.0",
    required: Capabilities {
        requirements: &[],
        commands: &["Annotate"],
        task_panes: &["Annotations"],
        permissions: &["ReadDocument", "WriteDocument"],
        lifecycle_hooks: &["SelectionChanged"],
    },
};
const PROFILE: Profile<'static> = Profile {
    target: Target {
        host: Host::Word,
        build: "16.0.8",
    },
    verified: Capabilities {
        requirements: &[],
        commands: &["Annotate", "Export"],
        task_panes: &["Annotations"],
        permissions: &["ReadDocument", "WriteDocument", "ExportDocument"],
        lifecycle_hooks: &["SelectionChanged"],
    },
};
const COMMAND: Entry<'static> = Entry::Command("Annotate");
const PANE: Entry<'static> = Entry::TaskPane("Annotations");
const EVENT: Entry<'static> = Entry::LifecycleHook("SelectionChanged");

fn scope() -> Scope<'static> {
    Scope {
        tenant_id: 12,
        account: ActorId::new(23).expect("synthetic account"),
        generation: Generation(7),
        original: PACKAGE,
        target: PROFILE.target,
    }
}

fn review(scope: Scope<'static>) -> Result<Review<'static>, Error> {
    inspect(scope, MANIFEST, Some(PROFILE))
}

fn granted(scope: Scope<'static>) -> Access<'static> {
    Access::Granted {
        scope,
        permissions: &["WriteDocument", "ReadDocument"],
    }
}

#[test]
fn approval_binds_the_displayed_package_to_the_current_installation() -> Result<(), Error> {
    let pinned = scope();
    let inspected = review(pinned)?;
    assert_eq!(inspected.status(), Status::Supported);
    assert_eq!(inspected.manifest().original, PACKAGE);
    assert_eq!(inspected.matched(), &[COMMAND, PANE, EVENT]);

    for original in [
        Original {
            id: "org.example.other",
            ..PACKAGE
        },
        Original {
            source: "https://mirror.example.org/annotations",
            ..PACKAGE
        },
        Original {
            version: "2.1.0",
            ..PACKAGE
        },
        Original {
            sha256: Digest([42; 32]),
            ..PACKAGE
        },
    ] {
        let changed = Scope { original, ..pinned };
        assert_eq!(review(changed).err(), Some(Error::WrongScope));
        assert_eq!(
            review(pinned)?.approve(granted(changed)).err(),
            Some(Error::WrongScope)
        );
    }
    let mut session = inspected.approve(granted(pinned))?;
    let command = session.begin(granted(pinned), COMMAND)?;
    session.recheck(granted(pinned), &command)
}

#[test]
fn permission_order_is_irrelevant_but_substitution_ends_the_session() -> Result<(), Error> {
    let pinned = scope();
    let live = granted(pinned);
    let substituted = Access::Granted {
        scope: pinned,
        permissions: &["ReadDocument", "ExportDocument"],
    };
    assert_eq!(
        review(pinned)?.approve(substituted).err(),
        Some(Error::Permissions)
    );

    let mut session = review(pinned)?.approve(live)?;
    let pane = session.begin(live, PANE)?;
    let queued = session.begin(live, EVENT)?;
    let reordered = Access::Granted {
        scope: pinned,
        permissions: &["ReadDocument", "WriteDocument"],
    };
    session.recheck(reordered, &pane)?;
    assert_eq!(
        session.recheck(substituted, &queued),
        Err(Error::Permissions)
    );
    assert!(pane.is_closed() && queued.is_closed());
    assert_eq!(session.refresh(live), Err(Error::Closed));
    Ok(())
}

#[test]
fn revocation_takes_precedence_over_a_full_queue_and_cancels_every_entry() -> Result<(), Error> {
    let pinned = scope();
    let live = granted(pinned);
    let mut session = review(pinned)?.approve(live)?;
    let pane = session.begin(live, PANE)?;
    let command = session.begin(live, COMMAND)?;
    let pending = (2..MAX_PENDING)
        .map(|_| session.begin(live, EVENT))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(session.begin(live, EVENT).err(), Some(Error::Limit));
    session.recheck(live, pending.first().expect("queued event"))?;
    assert!(pending.iter().all(|event| !event.is_closed()));

    assert_eq!(
        session.begin(Access::Revoked, EVENT).err(),
        Some(Error::Revoked)
    );
    assert!(command.is_closed() && pane.is_closed());
    assert!(pending.iter().all(|event| event.is_closed()));
    assert_eq!(session.begin(live, COMMAND).err(), Some(Error::Closed));
    Ok(())
}

#[test]
fn a_foreign_event_cannot_mask_revocation_or_cancel_its_owner() -> Result<(), Error> {
    let pinned = scope();
    let live = granted(pinned);
    for other in [
        Scope {
            account: ActorId::new(24).expect("second synthetic account"),
            ..pinned
        },
        Scope {
            tenant_id: 13,
            ..pinned
        },
    ] {
        let independent = granted(other);
        assert_eq!(
            review(pinned)?.approve(independent).err(),
            Some(Error::WrongScope)
        );
        let mut local = review(pinned)?.approve(live)?;
        let mut owner = review(other)?.approve(independent)?;
        let pane = local.begin(live, PANE)?;
        let event = owner.begin(independent, EVENT)?;

        assert_eq!(local.recheck(live, &event), Err(Error::Closed));
        local.recheck(live, &pane)?;
        assert_eq!(local.recheck(Access::Revoked, &event), Err(Error::Revoked));
        assert!(pane.is_closed());
        assert_eq!(local.recheck(live, &pane), Err(Error::Closed));
        owner.recheck(independent, &event)?;
    }
    Ok(())
}

#[test]
fn reinstalling_identical_bytes_cannot_restore_a_revoked_approval() -> Result<(), Error> {
    let pinned = scope();
    let live = granted(pinned);
    let mut old = review(pinned)?.approve(live)?;
    let queued = old.begin(live, EVENT)?;
    old.recheck(live, &queued)?;
    assert_eq!(old.refresh(Access::Revoked), Err(Error::Revoked));
    assert!(queued.is_closed());

    let reinstalled = Scope {
        generation: Generation(8),
        ..pinned
    };
    let current = granted(reinstalled);
    assert_eq!(old.refresh(current), Err(Error::Closed));
    assert_eq!(
        review(reinstalled)?.approve(live).err(),
        Some(Error::WrongScope)
    );
    let mut fresh = review(reinstalled)?.approve(current)?;
    let replacement = fresh.begin(current, EVENT)?;
    assert_eq!(fresh.recheck(current, &queued), Err(Error::Closed));
    fresh.recheck(current, &replacement)?;

    // Even a temporary return to the prior generation retires the new handles.
    assert_eq!(fresh.refresh(live), Err(Error::WrongScope));
    assert!(replacement.is_closed());
    assert_eq!(fresh.recheck(current, &replacement), Err(Error::Closed));
    Ok(())
}

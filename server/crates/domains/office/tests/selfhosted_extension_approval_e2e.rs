//! Office host boundary for self-hosted extensions (#1050). The host supplies
//! live approval decisions. These checks stop before executing extension code.

use setjoin_contracts::ids::{ActorId, Digest, Generation};
use setjoin_office::office_js_caps::{
    inspect, Access, Capabilities, Entry, Error, Gap, Host, Manifest, Original, Profile, Scope,
    Status, Target,
};

const PACKAGE: Original<'static> = Original {
    id: "org.example.proofreader",
    source: "https://extensions.example.org/proofreader/index.html",
    version: "1.2.0",
    sha256: Digest([17; 32]),
};
const MANIFEST: Manifest<'static> = Manifest {
    kind: "office-js",
    original: PACKAGE,
    host: Host::Word,
    min_host_version: "16.0",
    required: Capabilities {
        requirements: &[],
        commands: &["ReviewSelection"],
        task_panes: &["Suggestions"],
        permissions: &["ReadDocument"],
        lifecycle_hooks: &["SelectionChanged"],
    },
};
const HOST: Profile<'static> = Profile {
    target: Target {
        host: Host::Word,
        build: "16.0.12",
    },
    verified: Capabilities {
        requirements: &[],
        commands: &["ReviewSelection", "ApplySuggestion"],
        task_panes: &["Suggestions"],
        permissions: &["ReadDocument", "WriteDocument"],
        lifecycle_hooks: &["SelectionChanged"],
    },
};
const COMMAND: Entry<'static> = Entry::Command("ReviewSelection");
const PANE: Entry<'static> = Entry::TaskPane("Suggestions");
const EVENT: Entry<'static> = Entry::LifecycleHook("SelectionChanged");

fn scope() -> Scope<'static> {
    Scope {
        tenant_id: 7,
        account: ActorId::new(21).expect("synthetic account"),
        generation: Generation(3),
        original: PACKAGE,
        target: HOST.target,
    }
}

fn granted(scope: Scope<'static>) -> Access<'static> {
    Access::Granted {
        scope,
        permissions: &["ReadDocument"],
    }
}

#[test]
fn matching_commands_cannot_bypass_an_incomplete_host_review() -> Result<(), Error> {
    let mut partial = HOST;
    partial.verified.lifecycle_hooks = &[];
    let review = inspect(scope(), MANIFEST, Some(partial))?;
    assert_eq!(review.status(), Status::Partial);
    assert_eq!(review.matched(), &[COMMAND, PANE]);
    assert_eq!(review.gaps(), &[Gap::Entry(EVENT)]);
    assert_eq!(
        review.approve(granted(scope())).err(),
        Some(Error::Unsupported)
    );

    let unknown = inspect(scope(), MANIFEST, None)?;
    assert_eq!(unknown.status(), Status::Unsupported);
    assert_eq!(unknown.gaps(), &[Gap::UnverifiedBuild(HOST.target)]);
    assert_eq!(
        unknown.approve(granted(scope())).err(),
        Some(Error::Unsupported)
    );
    Ok(())
}

#[test]
fn host_support_alone_grants_neither_approval_nor_extra_commands() -> Result<(), Error> {
    let review = || inspect(scope(), MANIFEST, Some(HOST));
    assert_eq!(review()?.status(), Status::Supported);
    assert_eq!(
        review()?.approve(Access::Revoked).err(),
        Some(Error::Revoked)
    );
    let mismatches: [&[&str]; 3] = [&[], &["WriteDocument"], HOST.verified.permissions];
    for permissions in mismatches {
        let access = Access::Granted {
            scope: scope(),
            permissions,
        };
        assert_eq!(review()?.approve(access).err(), Some(Error::Permissions));
    }

    let live = granted(scope());
    let mut session = review()?.approve(live)?;
    for entry in [
        Entry::Command("ApplySuggestion"),
        Entry::Command("SelectionChanged"),
    ] {
        assert_eq!(session.begin(live, entry).err(), Some(Error::Undeclared));
    }
    let command = session.begin(live, COMMAND)?;
    assert_eq!(command.entry(), COMMAND);
    session.recheck(live, &command)
}

#[test]
fn revocation_at_delivery_cancels_all_work_and_reapproval_cannot_replay_it() -> Result<(), Error> {
    let live = granted(scope());
    let mut session = inspect(scope(), MANIFEST, Some(HOST))?.approve(live)?;
    let command = session.begin(live, COMMAND)?;
    let pane = session.begin(live, PANE)?;
    let pending = session.begin(live, EVENT)?;
    session.recheck(live, &pane)?;
    assert!(!pending.is_closed());

    assert_eq!(
        session.recheck(Access::Revoked, &pending),
        Err(Error::Revoked)
    );
    for handle in [&command, &pane, &pending] {
        assert!(handle.is_closed());
        assert_eq!(session.recheck(live, handle), Err(Error::Closed));
    }
    assert_eq!(session.begin(live, COMMAND).err(), Some(Error::Closed));

    let renewed = Scope {
        generation: Generation(4),
        ..scope()
    };
    let current = granted(renewed);
    let mut fresh = inspect(renewed, MANIFEST, Some(HOST))?.approve(current)?;
    assert_eq!(fresh.recheck(current, &pending), Err(Error::Closed));
    let replacement = fresh.begin(current, EVENT)?;
    fresh.recheck(current, &replacement)
}

#[test]
fn identical_approvals_do_not_make_live_event_handles_transferable() -> Result<(), Error> {
    let live = granted(scope());
    let mut first = inspect(scope(), MANIFEST, Some(HOST))?.approve(live)?;
    let mut second = inspect(scope(), MANIFEST, Some(HOST))?.approve(live)?;
    let left = first.begin(live, EVENT)?;
    let right = second.begin(live, EVENT)?;

    assert_eq!(second.recheck(live, &left), Err(Error::Closed));
    first.recheck(live, &left)?;
    second.recheck(live, &right)?;
    drop(first);
    assert!(left.is_closed());
    assert!(!right.is_closed());
    second.recheck(live, &right)
}

#[test]
fn dispatch_rechecks_package_identity_scope_and_grants_before_starting_work() -> Result<(), Error> {
    let pinned = scope();
    let live = granted(pinned);
    let mut replaced = pinned;
    replaced.original.sha256 = Digest([18; 32]);
    let mut redirected = pinned;
    redirected.original.source = "https://mirror.example.org/proofreader/index.html";
    let other_tenant = Scope {
        tenant_id: 8,
        ..pinned
    };
    let other_account = Scope {
        account: ActorId::new(22).expect("second synthetic account"),
        ..pinned
    };
    let reinstall = Scope {
        generation: Generation(4),
        ..pinned
    };
    let widened = Access::Granted {
        scope: pinned,
        permissions: HOST.verified.permissions,
    };
    let withdrawn = Access::Granted {
        scope: pinned,
        permissions: &[],
    };

    for (changed, reason) in [
        (granted(replaced), Error::WrongScope),
        (granted(redirected), Error::WrongScope),
        (granted(other_tenant), Error::WrongScope),
        (granted(other_account), Error::WrongScope),
        (granted(reinstall), Error::WrongScope),
        (widened, Error::Permissions),
        (withdrawn, Error::Permissions),
        (Access::Revoked, Error::Revoked),
        (Access::Disabled, Error::Disabled),
        (Access::Uninstalled, Error::Uninstalled),
    ] {
        let mut session = inspect(pinned, MANIFEST, Some(HOST))?.approve(live)?;
        let pane = session.begin(live, PANE)?;
        assert_eq!(session.begin(changed, COMMAND).err(), Some(reason));
        assert!(pane.is_closed());
        assert_eq!(session.refresh(live), Err(Error::Closed));
        assert_eq!(session.begin(live, COMMAND).err(), Some(Error::Closed));
    }
    Ok(())
}

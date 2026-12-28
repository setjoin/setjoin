//! Office-side preflight for Outlook Web scenarios (#1156, I09).
//! The separate conditional-access guard checks mailbox rights and send approval.

use setjoin_contracts::ids::{ActorId, Digest, Generation};
use setjoin_office::office_js_caps::{
    inspect, Access, Capabilities, Entry, Error, Gap, Host, Manifest, Original, Profile,
    Requirement, Scope, Status, Target, MAX_PENDING,
};

const OUTLOOK: Target<'static> = Target {
    host: Host::Outlook,
    build: "16.1",
};
const READ: Entry<'static> = Entry::Command("MessageReadCommandSurface");
const COMPOSE: Entry<'static> = Entry::Command("MessageComposeCommandSurface");
const SEND: Entry<'static> = Entry::LifecycleHook("OnMessageSend");

const fn mailbox(version: &str) -> Requirement<'_> {
    Requirement {
        name: "Mailbox",
        version,
    }
}

const PROFILE: Profile<'static> = Profile {
    target: OUTLOOK,
    verified: Capabilities {
        requirements: &[mailbox("1.13")],
        commands: &["MessageReadCommandSurface", "MessageComposeCommandSurface"],
        task_panes: &[],
        permissions: &["ReadItem", "ReadWriteItem", "ReadWriteMailbox"],
        lifecycle_hooks: &["OnMessageSend"],
    },
};

const READER: Manifest<'static> = Manifest {
    kind: "office-js",
    original: Original {
        id: "example.reader",
        source: "https://addin.example.org/read",
        version: "1.0",
        sha256: Digest([1; 32]),
    },
    host: Host::Outlook,
    min_host_version: "16.0",
    required: Capabilities {
        requirements: &[mailbox("1.3")],
        commands: &["MessageReadCommandSurface"],
        task_panes: &[],
        permissions: &["ReadItem"],
        lifecycle_hooks: &[],
    },
};
const REVIEWER: Manifest<'static> = Manifest {
    original: Original {
        id: "example.reviewer",
        source: "https://addin.example.org/review",
        version: "2.0",
        sha256: Digest([2; 32]),
    },
    required: Capabilities {
        requirements: &[mailbox("1.12")],
        commands: &["MessageComposeCommandSurface"],
        permissions: &["ReadWriteItem"],
        lifecycle_hooks: &["OnMessageSend"],
        task_panes: &[],
    },
    ..READER
};

fn scope(manifest: Manifest<'static>) -> Scope<'static> {
    Scope {
        tenant_id: 7,
        account: ActorId::new(23).unwrap(),
        generation: Generation(5),
        original: manifest.original,
        target: OUTLOOK,
    }
}

fn grant<'a>(scope: Scope<'a>, permissions: &'a [&'a str]) -> Access<'a> {
    Access::Granted { scope, permissions }
}

#[test]
fn mailbox_scenarios_require_the_declared_minor_version() -> Result<(), Error> {
    // The shell supplies the minima for body read, attachment access, send review
    // and shared mailbox use. The Office host compares the declared versions.
    const ATTACHMENTS: Manifest<'static> = Manifest {
        original: Original {
            version: "1.1",
            sha256: Digest([3; 32]),
            ..READER.original
        },
        required: Capabilities {
            requirements: &[mailbox("1.8")],
            ..READER.required
        },
        ..READER
    };
    const SHARED: Manifest<'static> = Manifest {
        original: Original {
            version: "2.1",
            sha256: Digest([4; 32]),
            ..REVIEWER.original
        },
        required: Capabilities {
            requirements: &[mailbox("1.13")],
            permissions: &["ReadWriteMailbox"],
            ..REVIEWER.required
        },
        ..REVIEWER
    };
    for (manifest, below, minimum, entries) in [
        (READER, "1.2", "1.3", &[READ][..]),
        (ATTACHMENTS, "1.7", "1.8", &[READ][..]),
        (REVIEWER, "1.9", "1.12", &[COMPOSE, SEND][..]),
        (REVIEWER, "1.11", "1.12", &[COMPOSE, SEND][..]),
        (SHARED, "1.12", "1.13", &[COMPOSE, SEND][..]),
    ] {
        let owner = scope(manifest);
        let live = grant(owner, manifest.required.permissions);
        for available in [below, minimum] {
            let requirements = [mailbox(available)];
            let profile = Profile {
                verified: Capabilities {
                    requirements: &requirements,
                    ..PROFILE.verified
                },
                ..PROFILE
            };
            let review = inspect(owner, manifest, Some(profile))?;
            assert_eq!(review.matched(), entries);
            if available == below {
                assert_eq!(review.status(), Status::Partial);
                assert_eq!(
                    review.gaps(),
                    &[Gap::Requirement {
                        required: mailbox(minimum),
                        available: Some(below),
                    }]
                );
                assert_eq!(review.approve(live).err(), Some(Error::Unsupported));
                continue;
            }
            assert_eq!(review.status(), Status::Supported);
            assert!(review.gaps().is_empty());
            let mut session = review.approve(live)?;
            for &entry in entries {
                let handle = session.begin(live, entry)?;
                assert_eq!(handle.entry(), entry);
                session.recheck(live, &handle)?;
            }
        }
    }
    Ok(())
}

#[test]
fn compose_support_cannot_substitute_for_mailbox_evidence_or_a_send_hook() -> Result<(), Error> {
    let owner = scope(REVIEWER);
    let live = grant(owner, &["ReadWriteItem"]);
    let mut document = owner;
    document.target.host = Host::Word;
    let wrong_host = inspect(document, REVIEWER, Some(PROFILE))?;
    assert_eq!(
        wrong_host.gaps(),
        &[Gap::Host {
            required: Host::Outlook,
            actual: Host::Word,
        }]
    );
    let document_access = grant(document, &["ReadWriteItem"]);
    assert_eq!(
        wrong_host.approve(document_access).err(),
        Some(Error::Unsupported)
    );

    let mut nearby = PROFILE;
    nearby.target.build = "16.1.0";
    let unknown = inspect(owner, REVIEWER, Some(nearby))?;
    assert_eq!(unknown.status(), Status::Unsupported);
    assert_eq!(unknown.gaps(), &[Gap::UnverifiedBuild(OUTLOOK)]);
    assert_eq!(unknown.approve(live).err(), Some(Error::Unsupported));

    let mut incomplete = PROFILE;
    incomplete.verified.requirements = &[];
    incomplete.verified.commands = &["MessageComposeCommandSurface", "OnMessageSend"];
    incomplete.verified.lifecycle_hooks = &[];
    let review = inspect(owner, REVIEWER, Some(incomplete))?;
    assert_eq!(review.status(), Status::Partial);
    assert_eq!(review.matched(), &[COMPOSE]);
    assert_eq!(
        review.gaps(),
        &[
            Gap::Requirement {
                required: mailbox("1.12"),
                available: None,
            },
            Gap::Entry(SEND),
        ]
    );
    assert_eq!(review.approve(live).err(), Some(Error::Unsupported));
    Ok(())
}

#[test]
fn a_read_only_original_cannot_borrow_host_entries_or_broader_grants() -> Result<(), Error> {
    let owner = scope(READER);
    let inspect_reader = || inspect(owner, READER, Some(PROFILE));
    let excessive: [&[&str]; 2] = [&["ReadWriteMailbox"], &["ReadItem", "ReadWriteItem"]];
    for permissions in excessive {
        assert_eq!(
            inspect_reader()?.approve(grant(owner, permissions)).err(),
            Some(Error::Permissions)
        );
    }
    let live = grant(owner, &["ReadItem"]);
    let mut session = inspect_reader()?.approve(live)?;
    let read = session.begin(live, READ)?;
    for entry in [COMPOSE, SEND, Entry::TaskPane("MessageReadCommandSurface")] {
        assert_eq!(session.begin(live, entry).err(), Some(Error::Undeclared));
    }
    session.recheck(live, &read)
}

#[test]
fn pending_send_hook_cannot_survive_an_approval_change() -> Result<(), Error> {
    let owner = scope(REVIEWER);
    let live = grant(owner, &["ReadWriteItem"]);
    let changed = Scope {
        generation: Generation(6),
        ..owner
    };
    let fresh = grant(changed, &["ReadWriteItem"]);
    let mut other_account = owner;
    other_account.account = ActorId::new(24).unwrap();
    let mut other_tenant = owner;
    other_tenant.tenant_id = 8;
    let mut replaced = owner;
    replaced.original.sha256 = Digest([9; 32]);
    for (current, reason) in [
        (fresh, Error::WrongScope),
        (grant(other_account, &["ReadWriteItem"]), Error::WrongScope),
        (grant(other_tenant, &["ReadWriteItem"]), Error::WrongScope),
        (grant(replaced, &["ReadWriteItem"]), Error::WrongScope),
        (grant(owner, &["ReadItem"]), Error::Permissions),
        (Access::Revoked, Error::Revoked),
    ] {
        let mut session = inspect(owner, REVIEWER, Some(PROFILE))?.approve(live)?;
        let draft = session.begin(live, COMPOSE)?;
        let event = session.begin(live, SEND)?;
        session.recheck(live, &draft)?;
        assert_eq!(session.recheck(current, &event), Err(reason));
        assert!(draft.is_closed() && event.is_closed());
        assert_eq!(session.recheck(live, &draft), Err(Error::Closed));

        let mut replacement = inspect(changed, REVIEWER, Some(PROFILE))?.approve(fresh)?;
        assert_eq!(replacement.recheck(fresh, &event), Err(Error::Closed));
        let new_event = replacement.begin(fresh, SEND)?;
        replacement.recheck(fresh, &new_event)?;
    }
    Ok(())
}

#[test]
fn compose_and_send_share_one_pending_limit_per_session() -> Result<(), Error> {
    let owner = scope(REVIEWER);
    let live = grant(owner, &["ReadWriteItem"]);
    let mut session = inspect(owner, REVIEWER, Some(PROFILE))?.approve(live)?;
    let draft = session.begin(live, COMPOSE)?;
    let events = (1..MAX_PENDING)
        .map(|_| session.begin(live, SEND))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(events.len() + 1, 128);
    assert_eq!(session.begin(live, SEND).err(), Some(Error::Limit));
    let mut other = inspect(owner, REVIEWER, Some(PROFILE))?.approve(live)?;
    let independent = other.begin(live, COMPOSE)?;
    assert_eq!(other.recheck(live, &draft), Err(Error::Closed));
    session.recheck(live, &draft)?;
    drop(draft);
    let last = session.begin(live, SEND)?;
    assert_eq!(session.begin(live, COMPOSE).err(), Some(Error::Limit));
    session.recheck(live, &last)?;
    drop(session);
    assert!(last.is_closed());
    assert!(events.iter().all(|event| event.is_closed()));
    other.recheck(live, &independent)
}

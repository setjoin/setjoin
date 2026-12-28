#![forbid(unsafe_code)]

use super::*;
use setjoin_contracts::ids::{InvalidId, MailboxId};
use SendMode::{SendAs, SendOnBehalf};

const BEHALF: &str = "aaaaaaaa-1111-4222-8333-444444444444";
const AS: &str = "bbbbbbbb-1111-4222-8333-444444444444";
const ACTOR: &str = "delegate@example.test";
const SHARED: &str = "team@example.test";
const FIRST: Window = Window { start: 30, end: 60 };
const ORIGINAL: Window = Window {
    start: 1470,
    end: 1500,
};
const MOVED: Window = Window {
    start: 1500,
    end: 1530,
};
const CANCELLED: Window = Window {
    start: 2910,
    end: 2940,
};
const SERIES: [Occurrence; 3] = [
    Occurrence {
        original: FIRST,
        effective: Some(FIRST),
        status: BusyStatus::Busy,
        detail_digest: Some(Digest([1; 32])),
    },
    Occurrence {
        original: ORIGINAL,
        effective: Some(MOVED),
        status: BusyStatus::Busy,
        detail_digest: Some(Digest([2; 32])),
    },
    Occurrence {
        original: CANCELLED,
        effective: None,
        status: BusyStatus::Free,
        detail_digest: None,
    },
];
const NORMAL: Slot = Slot {
    original_start: 30,
    interval: FIRST,
    status: BusyStatus::Busy,
    detail_digest: Some(Digest([1; 32])),
};
const EXCEPTION: Slot = Slot {
    original_start: 1470,
    interval: MOVED,
    status: BusyStatus::Busy,
    detail_digest: Some(Digest([2; 32])),
};
const RESOURCE_SLOTS: [Slot; 2] = [
    Slot {
        detail_digest: None,
        ..NORMAL
    },
    Slot {
        detail_digest: None,
        ..EXCEPTION
    },
];

fn sample() -> Result<(Fixture<'static>, Observations<'static>), InvalidId> {
    let scope = Scope {
        tenant_id: 1,
        actor: ActorId::new(11)?,
        address_book: NonZeroU64::MIN,
    };
    let mailbox = |id| {
        Ok::<_, InvalidId>(Mailbox {
            tenant_id: 1,
            mailbox_id: MailboxId::new(id)?,
        })
    };
    let namesake = Entry {
        mailbox: mailbox(20)?,
        address_book: scope.address_book,
        kind: Kind::Person,
        name: NonZeroU64::MIN,
    };
    let intended = Entry {
        mailbox: mailbox(21)?,
        ..namesake
    };
    let resource = Entry {
        mailbox: mailbox(22)?,
        kind: Kind::Room,
        name: NonZeroU64::MAX,
        ..namesake
    };
    let shared = mailbox(23)?;
    let series = MeetingId::new(10)?;
    let window = Window {
        start: 30,
        end: 2940,
    };
    let grant = |owner_mailbox_id, role| acl::LiveGrant {
        scope: acl::Scope {
            tenant_id: 1,
            owner_mailbox_id,
            delegate_id: 11,
        },
        role,
        revoked: false,
        expires_at: Some(100),
        can_view_private: false,
    };
    let opened = inbox::Scope {
        delegate: inbox::Principal {
            tenant_id: 1,
            actor_id: 11,
        },
        folder: inbox::Folder {
            tenant_id: 1,
            mailbox_id: 23,
            folder_id: 5,
        },
        generation: 8,
    };
    let fixture = Fixture {
        scope,
        now: 99,
        people: [namesake, intended],
        intended,
        resource,
        series,
        window,
        occurrences: &SERIES,
        attendee_acl: grant(21, acl::DelegateRole::LimitedDetails),
        resource_acl: grant(22, acl::DelegateRole::AvailabilityOnly),
        shared,
        folder_acl: inbox::LiveGrant {
            scope: opened,
            state: inbox::GrantState::Active,
            role: inbox::DelegateRole::Reviewer,
            can_see_private_items: false,
        },
        delegation: LiveDelegation {
            actor_id: scope.actor,
            mailbox_id: shared.mailbox_id,
            actor_address: ACTOR,
            mailbox_address: SHARED,
            send_as: Some(AS),
            send_on_behalf: Some(BEHALF),
            full_access: false,
        },
    };
    let trial = |mode, grant_instance, sender, probe, retry| {
        let send = DelegateSend {
            actor_id: scope.actor,
            mailbox_id: shared.mailbox_id,
            mode,
            grant_instance,
        };
        let before = Attempt {
            session: NonZeroU64::MIN,
            send,
            probe,
            captured_probe: probe,
            recipient: intended.mailbox,
            receipt: Receipt::Delivered {
                from: SHARED,
                sender,
            },
        };
        SendTrial {
            before,
            active_epoch: 6,
            revoked: send,
            revoked_epoch: 7,
            after: Attempt {
                probe: retry,
                captured_probe: retry,
                receipt: Receipt::ConfirmedAbsent,
                ..before
            },
            rejected_as_revoked: true,
        }
    };
    let marker = |n| NonZeroU64::new(n).ok_or(InvalidId);
    let observed = Observations {
        scope,
        matches: [intended, namesake],
        selected: intended,
        attendee: View {
            query: Query {
                scope,
                target: intended,
                window,
                level: acl::ReadLevel::Limited,
            },
            series,
            slots: &[NORMAL, EXCEPTION],
        },
        resource: View {
            query: Query {
                scope,
                target: resource,
                window,
                level: acl::ReadLevel::Availability,
            },
            series,
            slots: &RESOURCE_SLOTS,
        },
        opened,
        on_behalf: trial(SendOnBehalf, BEHALF, Some(ACTOR), marker(1)?, marker(2)?),
        send_as: trial(SendAs, AS, None, marker(3)?, marker(4)?),
    };
    Ok((fixture, observed))
}

#[test]
fn matches_by_identity_across_reordered_directory_results() -> Result<(), InvalidId> {
    let (fixture, mut observed) = sample()?;
    assert_eq!(fixture.verify(observed), Ok(()));
    let [other, intended] = fixture.people;
    observed.matches = fixture.people;
    observed.selected = other;
    assert_eq!(fixture.verify(observed), Err(Error::Directory));
    observed.selected = intended;
    observed.matches = [intended, intended];
    assert_eq!(fixture.verify(observed), Err(Error::Directory));
    observed.matches = fixture.people;
    observed.attendee.query.target = other;
    assert_eq!(fixture.verify(observed), Err(Error::CalendarAccess));
    Ok(())
}

#[test]
fn refuses_mixed_tenants_segments_and_resource_substitution() -> Result<(), InvalidId> {
    let (mut fixture, mut observed) = sample()?;
    observed.scope.tenant_id = 2;
    assert_eq!(fixture.verify(observed), Err(Error::Scope));
    observed.scope = fixture.scope;
    fixture.resource.kind = Kind::Person;
    assert_eq!(fixture.verify(observed), Err(Error::Directory));
    fixture.resource.kind = Kind::Equipment;
    observed.resource.query.target = fixture.resource;
    assert_eq!(fixture.verify(observed), Ok(()));
    fixture.resource.address_book = NonZeroU64::MAX;
    assert_eq!(fixture.verify(observed), Err(Error::Scope));
    Ok(())
}

#[test]
fn shared_folder_requires_current_access_independent_of_send_rights() -> Result<(), InvalidId> {
    let (mut fixture, mut observed) = sample()?;
    observed.opened.generation = 7;
    assert_eq!(fixture.verify(observed), Err(Error::SharedFolder));
    observed.opened = fixture.folder_acl.scope;
    fixture.folder_acl.state = inbox::GrantState::Revoked;
    assert_eq!(fixture.verify(observed), Err(Error::SharedFolder));
    Ok(())
}

#[test]
fn verifies_exact_visibility_and_scope_even_when_both_views_look_valid() -> Result<(), InvalidId> {
    let (mut fixture, mut observed) = sample()?;
    observed.resource.slots = observed.attendee.slots;
    assert_eq!(fixture.verify(observed), Err(Error::Projection));
    let (_, observed) = sample()?;
    fixture.attendee_acl.role = acl::DelegateRole::AvailabilityOnly;
    assert_eq!(fixture.verify(observed), Err(Error::CalendarAccess));
    fixture.attendee_acl.role = acl::DelegateRole::Reviewer;
    fixture.resource_acl.scope.tenant_id = 2;
    assert_eq!(fixture.verify(observed), Err(Error::CalendarAccess));
    fixture.resource_acl.scope.tenant_id = 1;
    fixture.now = 100;
    assert_eq!(fixture.verify(observed), Err(Error::CalendarAccess));
    Ok(())
}

#[test]
fn rejects_stale_exceptions_wrong_details_and_cancelled_ghosts() -> Result<(), InvalidId> {
    let (fixture, observed) = sample()?;
    for wrong in [
        Slot {
            interval: ORIGINAL,
            ..EXCEPTION
        },
        Slot {
            original_start: 1500,
            ..EXCEPTION
        },
        Slot {
            status: BusyStatus::Tentative,
            ..EXCEPTION
        },
        Slot {
            detail_digest: NORMAL.detail_digest,
            ..EXCEPTION
        },
    ] {
        let slots = [NORMAL, wrong];
        let changed = Observations {
            attendee: View {
                slots: &slots,
                ..observed.attendee
            },
            ..observed
        };
        assert_eq!(fixture.verify(changed), Err(Error::Projection));
    }
    let mut changed = observed;
    changed.attendee.slots = &[NORMAL];
    assert_eq!(fixture.verify(changed), Err(Error::Projection));
    const GHOST: Slot = Slot {
        original_start: 2910,
        interval: CANCELLED,
        ..NORMAL
    };
    changed.attendee.slots = &[NORMAL, EXCEPTION, GHOST];
    assert_eq!(fixture.verify(changed), Err(Error::Projection));
    changed.attendee = observed.attendee;
    changed.resource.series = MeetingId::new(99)?;
    assert_eq!(fixture.verify(changed), Err(Error::Series));
    Ok(())
}

#[test]
fn requires_complete_bounded_series_and_matching_windows() -> Result<(), InvalidId> {
    let (mut fixture, mut observed) = sample()?;
    observed.resource.query.window.start = 29;
    assert_eq!(fixture.verify(observed), Err(Error::Window));
    observed.resource.query.window = fixture.window;
    let [first, moved, cancelled] = SERIES;
    let incomplete = [first, moved];
    let duplicate = [
        first,
        Occurrence {
            original: FIRST,
            ..moved
        },
        cancelled,
    ];
    for occurrences in [incomplete.as_slice(), duplicate.as_slice()] {
        let invalid = Fixture {
            occurrences,
            ..fixture
        };
        assert_eq!(invalid.verify(observed), Err(Error::Series));
    }
    observed.attendee.slots = &[NORMAL; MAX_OCCURRENCES + 1];
    assert_eq!(fixture.verify(observed), Err(Error::Series));
    for window in [
        Window {
            start: 0,
            end: MAX_WINDOW_MINUTES + 1,
        },
        Window {
            start: u64::MAX,
            end: 1,
        },
        Window { start: 1, end: 1 },
    ] {
        fixture.window = window;
        observed.attendee.query.window = window;
        assert_eq!(fixture.verify(observed), Err(Error::Window));
    }
    Ok(())
}

#[test]
fn checks_both_receiver_identities_and_the_selected_recipient() -> Result<(), InvalidId> {
    let (fixture, observed) = sample()?;
    let mut changed = observed;
    changed.on_behalf.before.receipt = observed.send_as.before.receipt;
    assert_eq!(fixture.verify(changed), Err(Error::Recipient(SendOnBehalf)));
    changed = observed;
    changed.send_as.before.receipt = observed.on_behalf.before.receipt;
    assert_eq!(fixture.verify(changed), Err(Error::Recipient(SendAs)));
    changed.send_as.before.receipt = Receipt::Delivered {
        from: ACTOR,
        sender: None,
    };
    assert_eq!(fixture.verify(changed), Err(Error::Recipient(SendAs)));
    changed = observed;
    let [other, _] = fixture.people;
    changed.send_as.before.recipient = other.mailbox;
    assert_eq!(fixture.verify(changed), Err(Error::Recipient(SendAs)));
    Ok(())
}

#[test]
fn receiver_capture_cannot_be_reused_for_another_attempt() -> Result<(), InvalidId> {
    let (fixture, observed) = sample()?;
    let mut changed = observed;
    changed.on_behalf.before.captured_probe = observed.send_as.before.probe;
    assert_eq!(fixture.verify(changed), Err(Error::Recipient(SendOnBehalf)));
    changed = observed;
    changed.send_as.after.captured_probe = observed.on_behalf.after.probe;
    assert_eq!(fixture.verify(changed), Err(Error::Revocation(SendAs)));
    changed.send_as.after.probe = observed.on_behalf.after.probe;
    assert_eq!(fixture.verify(changed), Err(Error::Scope));
    Ok(())
}

#[test]
fn full_access_and_replaced_grants_cannot_substitute_for_send_rights() -> Result<(), InvalidId> {
    let (mut fixture, mut observed) = sample()?;
    fixture.delegation.full_access = true;
    for grant in [
        None,
        Some(BEHALF),
        Some("invalid"),
        Some("cccccccc-1111-4222-8333-444444444444"),
    ] {
        fixture.delegation.send_as = grant;
        assert_eq!(fixture.verify(observed), Err(Error::Grant));
    }
    fixture.delegation.send_as = Some(AS);
    observed.on_behalf.before.send.actor_id = ActorId::new(12)?;
    assert_eq!(fixture.verify(observed), Err(Error::Grant));
    Ok(())
}

#[test]
fn rejects_oversized_evidence_and_non_fixture_addresses() -> Result<(), InvalidId> {
    let (mut fixture, observed) = sample()?;
    let oversized = "a".repeat(255);
    let mut changed = Observations {
        on_behalf: SendTrial {
            before: Attempt {
                receipt: Receipt::Delivered {
                    from: SHARED,
                    sender: Some(&oversized),
                },
                ..observed.on_behalf.before
            },
            ..observed.on_behalf
        },
        ..observed
    };
    assert_eq!(fixture.verify(changed), Err(Error::Recipient(SendOnBehalf)));
    changed.on_behalf.before.send.grant_instance = &oversized;
    assert_eq!(fixture.verify(changed), Err(Error::Grant));
    fixture.delegation.actor_address = "delegate@example.invalid";
    assert_eq!(fixture.verify(observed), Err(Error::Grant));
    Ok(())
}

#[test]
fn revocation_requires_old_session_denial_and_non_delivery() -> Result<(), InvalidId> {
    let (fixture, observed) = sample()?;
    let trial = observed.on_behalf;
    for wrong in [
        SendTrial {
            rejected_as_revoked: false,
            ..trial
        },
        SendTrial {
            revoked_epoch: 6,
            ..trial
        },
        SendTrial {
            active_epoch: u64::MAX,
            ..trial
        },
        SendTrial {
            revoked: observed.send_as.revoked,
            ..trial
        },
        SendTrial {
            after: trial.before,
            ..trial
        },
        SendTrial {
            after: Attempt {
                session: NonZeroU64::MAX,
                ..trial.after
            },
            ..trial
        },
        SendTrial {
            after: Attempt {
                receipt: Receipt::Unknown,
                ..trial.after
            },
            ..trial
        },
    ] {
        let changed = Observations {
            on_behalf: wrong,
            ..observed
        };
        assert_eq!(
            fixture.verify(changed),
            Err(Error::Revocation(SendOnBehalf))
        );
    }
    let mut changed = observed;
    changed.send_as.after.receipt = observed.send_as.before.receipt;
    assert_eq!(fixture.verify(changed), Err(Error::Revocation(SendAs)));
    Ok(())
}

#[test]
fn only_a_demonstrated_scoped_availability_gap_can_add_a_contract() -> Result<(), InvalidId> {
    let (mut fixture, observed) = sample()?;
    let query = observed.resource.query;
    let trace = NonZeroU64::MIN;
    let missing = Coverage::Missing(AvailabilityContract { query, trace });
    let read = Operation::GetUserAvailability;
    assert_eq!(
        plan_extra_contract(&fixture, query, read, Coverage::Existing),
        Ok(None)
    );
    assert_eq!(
        plan_extra_contract(&fixture, query, read, missing),
        Ok(Some(AvailabilityContract { query, trace }))
    );
    assert_eq!(
        plan_extra_contract(&fixture, query, read, Coverage::Unknown),
        Err(Error::ServiceContract)
    );
    assert_eq!(
        plan_extra_contract(&fixture, observed.attendee.query, read, missing),
        Err(Error::ServiceContract)
    );
    assert_eq!(
        plan_extra_contract(&fixture, query, Operation::AddDelegate, missing),
        Err(Error::ServiceContract)
    );
    let broad = Query {
        level: acl::ReadLevel::Full,
        ..query
    };
    assert_eq!(
        plan_extra_contract(&fixture, broad, read, missing),
        Err(Error::CalendarAccess)
    );
    fixture.resource_acl.revoked = true;
    assert_eq!(
        plan_extra_contract(&fixture, query, read, missing),
        Err(Error::CalendarAccess)
    );
    Ok(())
}

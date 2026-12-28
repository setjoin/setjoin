//! Exchange delegate preflight from source probes through cutover retries (#1563).

use setjoin_admin_identity::estate_delegate_collector_guard::{
    collect, Denial, Grant, LiveMailbox, LiveRight, MailboxKind, MailboxProperties, Probe,
    ProbeStatus, Scope, SourceMailbox, State, Trustee, MAX_TRUSTEES,
};
use setjoin_authz::principals::DelegatePermission::{
    self, FullAccess, ManageCalendar, Read, SendAs, SendOnBehalf,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

const SHARED: MailboxProperties = MailboxProperties {
    kind: MailboxKind::Shared,
    hidden_from_address_lists: true,
    copy_for_sent_as: true,
    copy_for_send_on_behalf: false,
};

fn scope() -> Scope {
    Scope {
        tenant_id: 12,
        company_id: 34,
        mailbox_id: MailboxId::new(56).expect("valid mailbox"),
        generation: Generation(7),
    }
}

fn trustee(id: i64) -> Trustee {
    Trustee {
        scope: scope(),
        actor_id: ActorId::new(id).expect("valid trustee"),
    }
}

fn probe(trustees: &[Trustee]) -> Probe<'_> {
    Probe {
        status: if trustees.is_empty() {
            ProbeStatus::CompleteZero
        } else {
            ProbeStatus::Complete(trustees.len())
        },
        trustees,
    }
}

fn report<'a>(
    readers: &'a [Trustee],
    senders: &'a [Trustee],
    representatives: &'a [Trustee],
) -> SourceMailbox<'a> {
    SourceMailbox {
        scope: scope(),
        enumeration_complete: true,
        properties: SHARED,
        full_access: probe(readers),
        send_as: probe(senders),
        send_on_behalf: probe(representatives),
    }
}

fn grant(trustee: Trustee, permission: DelegatePermission) -> Grant {
    Grant {
        scope: trustee.scope,
        delegate: trustee.actor_id,
        permission,
    }
}

fn active(grant: Grant) -> LiveRight {
    LiveRight {
        grant,
        state: State::Active,
    }
}

fn live(rights: &[LiveRight]) -> LiveMailbox<'_> {
    LiveMailbox {
        scope: scope(),
        state: State::Active,
        properties: SHARED,
        independent_send_rights: true,
        rights,
    }
}

#[test]
fn shared_mailbox_replays_in_any_order_without_widening_permissions() -> Result<(), Denial> {
    let analyst = trustee(101);
    let lead = trustee(102);
    let backup = trustee(103);
    let mut proposed = [
        grant(analyst, Read),
        grant(lead, Read),
        grant(lead, SendAs),
        grant(backup, SendOnBehalf),
    ];
    let mut decisions = proposed.map(active);
    for readers in [[analyst, lead], [lead, analyst]] {
        let estate = collect(scope(), report(&readers, &[lead], &[backup]))?;
        assert!(estate.properties() == SHARED);
        decisions.reverse();
        for _ in 0..proposed.len() {
            proposed.rotate_left(1);
            estate.verify_migration(live(&decisions), &proposed)?;
        }

        // Even a fresh target approval cannot expand the source delegation.
        for extra in [
            grant(analyst, FullAccess),
            grant(analyst, ManageCalendar),
            grant(analyst, SendAs),
            grant(lead, SendOnBehalf),
            grant(backup, Read),
        ] {
            let mut rights = decisions.to_vec();
            rights.push(active(extra));
            let mut batch = proposed.to_vec();
            batch.push(extra);
            assert_eq!(
                estate.verify_migration(live(&rights), &batch),
                Err(Denial::Forbidden)
            );
        }
        estate.verify_migration(live(&decisions), &proposed)?;
    }
    Ok(())
}

#[test]
fn foreign_tail_invalidates_the_whole_batch_at_each_boundary() -> Result<(), Denial> {
    let team = [trustee(201), trustee(202)];
    let source = report(&team, &[], &[]);
    let estate = collect(scope(), source)?;
    let [first, last] = team.map(|member| grant(member, Read));
    let rights = [active(first), active(last)];
    for other in [
        Scope {
            tenant_id: 13,
            ..scope()
        },
        Scope {
            company_id: 35,
            ..scope()
        },
        Scope {
            mailbox_id: MailboxId::new(57).expect("other mailbox"),
            ..scope()
        },
        Scope {
            generation: Generation(6),
            ..scope()
        },
    ] {
        let foreign = Trustee {
            scope: other,
            ..team[1]
        };
        let mixed = [team[0], foreign];
        assert_eq!(collect(other, source).err(), Some(Denial::InvalidScope));
        assert_eq!(
            collect(scope(), report(&mixed, &[], &[])).err(),
            Some(Denial::InvalidScope)
        );

        let wrong = grant(foreign, Read);
        let target = LiveMailbox {
            scope: other,
            ..live(&rights)
        };
        assert_eq!(
            estate.verify_migration(target, &[first, last]),
            Err(Denial::InvalidScope)
        );
        // A foreign decision is invalid even if the proposal omits that delegate.
        assert_eq!(
            estate.verify_migration(live(&[active(first), active(wrong)]), &[first]),
            Err(Denial::InvalidScope)
        );
        assert_eq!(
            estate.verify_migration(live(&rights), &[first, wrong]),
            Err(Denial::InvalidScope)
        );
    }
    estate.verify_migration(live(&rights), &[first, last])
}

#[test]
fn cutover_rechecks_rights_and_rejects_conflicts_in_either_order() -> Result<(), Denial> {
    let team = [trustee(301)];
    let estate = collect(scope(), report(&team, &team, &[]))?;
    let read = grant(team[0], Read);
    let send = grant(team[0], SendAs);
    let batch = [read, send];
    let approvals = batch.map(active);
    estate.verify_migration(live(&approvals), &batch)?;
    assert_eq!(
        estate.verify_migration(live(&approvals[..1]), &batch),
        Err(Denial::Forbidden)
    );
    assert_eq!(
        estate.verify_migration(live(&approvals), &[read, send, read]),
        Err(Denial::Duplicate)
    );

    for state in [State::Revoked, State::Unavailable] {
        let blocked = LiveRight { grant: send, state };
        let rights = [active(read), blocked];
        assert_eq!(
            estate.verify_migration(live(&rights), &batch),
            Err(Denial::Forbidden)
        );
        estate.verify_migration(live(&rights), &[read])?;
        for pair in [[blocked, active(send)], [active(send), blocked]] {
            let conflict = [active(read), pair[0], pair[1]];
            assert_eq!(
                estate.verify_migration(live(&conflict), &batch),
                Err(Denial::Duplicate)
            );
        }
    }
    Ok(())
}

#[test]
fn generation_change_expires_the_snapshot_before_mailbox_checks() -> Result<(), Denial> {
    let sender = trustee(401);
    let old = collect(scope(), report(&[], &[sender], &[]))?;
    let send = grant(sender, SendAs);
    old.verify_migration(live(&[active(send)]), &[send])?;

    let mut target = live(&[]);
    target.properties.hidden_from_address_lists = false;
    assert_eq!(
        old.verify_migration(target, &[]),
        Err(Denial::PropertyMismatch)
    );
    target.state = State::Revoked;
    assert_eq!(old.verify_migration(target, &[]), Err(Denial::Forbidden));
    target.scope.generation = Generation(8);
    assert_eq!(old.verify_migration(target, &[]), Err(Denial::InvalidScope));

    // Re-enumeration after revocation confirms that no senders remain.
    let refreshed = SourceMailbox {
        scope: target.scope,
        properties: target.properties,
        ..report(&[], &[], &[])
    };
    let current = collect(target.scope, refreshed)?;
    target.state = State::Active;
    current.verify_migration(target, &[])?;
    let replay = Grant {
        scope: target.scope,
        ..send
    };
    let rights = [active(replay)];
    target.rights = &rights;
    assert_eq!(
        current.verify_migration(target, &[replay]),
        Err(Denial::Forbidden)
    );
    Ok(())
}

#[test]
fn user_mailbox_requires_distinct_delegates_and_matching_target_properties() -> Result<(), Denial> {
    let owner = trustee(501);
    let assistant = trustee(502);
    let delegates = [assistant];
    let mut source = report(&[], &[], &delegates);
    source.properties.kind = MailboxKind::User {
        owner: owner.actor_id,
    };
    for (tail, denial) in [(owner, Denial::Forbidden), (assistant, Denial::Duplicate)] {
        let rows = [assistant, tail];
        let invalid = SourceMailbox {
            send_on_behalf: probe(&rows),
            ..source
        };
        assert_eq!(collect(scope(), invalid).err(), Some(denial));
    }

    let estate = collect(scope(), source)?;
    let send = grant(assistant, SendOnBehalf);
    let rights = [active(send)];
    let mut target = live(&rights);
    target.properties = source.properties;
    estate.verify_migration(target, &[send])?;
    target.properties.copy_for_send_on_behalf = true;
    assert_eq!(
        estate.verify_migration(target, &[send]),
        Err(Denial::PropertyMismatch)
    );
    target.properties = source.properties;
    target.independent_send_rights = false;
    assert_eq!(
        estate.verify_migration(target, &[send]),
        Err(Denial::Forbidden)
    );
    Ok(())
}

#[test]
fn final_probe_must_account_for_every_row_before_cutover() -> Result<(), Denial> {
    let team = [trustee(601), trustee(602)];
    let mut source = report(&team, &[], &team);
    source.enumeration_complete = false;
    assert_eq!(
        collect(scope(), source).err(),
        Some(Denial::IncompleteEvidence)
    );
    source.enumeration_complete = true;
    for status in [
        ProbeStatus::Incomplete,
        ProbeStatus::CompleteZero,
        ProbeStatus::Complete(1),
        ProbeStatus::Complete(3),
        ProbeStatus::Complete(usize::MAX),
    ] {
        source.send_on_behalf.status = status;
        assert_eq!(
            collect(scope(), source).err(),
            Some(Denial::IncompleteEvidence)
        );
    }
    source.send_on_behalf = probe(&[]);
    source.send_on_behalf.status = ProbeStatus::Complete(0);
    assert_eq!(
        collect(scope(), source).err(),
        Some(Denial::IncompleteEvidence)
    );

    source.send_on_behalf = probe(&team);
    let estate = collect(scope(), source)?;
    let grants = team.map(|member| grant(member, SendOnBehalf));
    estate.verify_migration(live(&grants.map(active)), &grants)
}

#[test]
fn all_three_probes_fit_exactly_and_each_overflow_is_rejected() -> Result<(), Denial> {
    let rows: Vec<_> = (1..=MAX_TRUSTEES + 1)
        .map(|id| trustee(i64::try_from(id).expect("bounded actor id")))
        .collect();
    let team = &rows[..MAX_TRUSTEES];
    assert_eq!(
        collect(scope(), report(&rows, &[], &[])).err(),
        Some(Denial::IncompleteEvidence)
    );
    let estate = collect(scope(), report(team, team, team))?;
    let mut grants = Vec::with_capacity(3 * MAX_TRUSTEES + 1);
    for permission in [Read, SendAs, SendOnBehalf] {
        grants.extend(team.iter().map(|&member| grant(member, permission)));
    }
    let mut rights = Vec::with_capacity(grants.len() + 1);
    rights.extend(grants.iter().copied().map(active));
    estate.verify_migration(live(&rights), &grants)?;
    let limit = grants.len();
    assert_eq!(
        estate.verify_migration(live(&rights[..limit - 1]), &grants),
        Err(Denial::Forbidden)
    );

    // Both oversized slices have an otherwise valid prefix at the exact limit.
    let extra = grant(rows[MAX_TRUSTEES], Read);
    rights.push(active(extra));
    assert_eq!(
        estate.verify_migration(live(&rights), &grants),
        Err(Denial::IncompleteEvidence)
    );
    grants.push(extra);
    assert_eq!(
        estate.verify_migration(live(&rights[..limit]), &grants),
        Err(Denial::IncompleteEvidence)
    );
    Ok(())
}

//! Exercise identity review, trustee collection and live delegate checks together.

use setjoin_admin_identity::estate_delegate_collector_guard::{
    collect, Denial, Estate, Grant, LiveMailbox, LiveRight, MailboxKind, MailboxProperties, Probe,
    ProbeStatus, Scope, SourceMailbox, State, Trustee,
};
use setjoin_admin_identity::migration_identity_disposition::{
    self as identity, Disposition, IdentityKind, Inventory, ItemDecision, MappingApproval,
    Principal, Protection, SourceIdentity, SourceItem,
};
use setjoin_authz::principals::DelegatePermission::{
    self, FullAccess, ManageCalendar, Read, SendAs, SendOnBehalf,
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};

const TENANT: i64 = 7;
const SHARED: MailboxProperties = MailboxProperties {
    kind: MailboxKind::Shared,
    hidden_from_address_lists: true,
    copy_for_sent_as: true,
    copy_for_send_on_behalf: false,
};

fn mailbox(tenant_id: i64) -> Scope {
    Scope {
        tenant_id,
        company_id: 17,
        mailbox_id: MailboxId::new(42).expect("positive mailbox id"),
        generation: Generation(3),
    }
}

fn manifest(tenant_id: i64) -> identity::Scope {
    identity::Scope {
        tenant_id,
        manifest_id: 11,
    }
}

fn approvals(tenant_id: i64) -> [MappingApproval; 3] {
    // Review order differs from inventory order. Only immutable IDs link the two.
    [(12, 202), (13, 303), (11, 101)].map(|(source_id, id)| MappingApproval {
        scope: manifest(tenant_id),
        source_id,
        target: Principal { tenant_id, id },
        reviewer: Principal { tenant_id, id: 99 },
        name_collision_reviewed: source_id != 13,
        expired_guest_reviewed_at: None,
    })
}

fn mapped_trustees(
    tenant_id: i64,
    reviews: &[MappingApproval],
) -> Result<[Trustee; 3], identity::Denial> {
    let scope = manifest(tenant_id);
    let identities = [(11, "Alex Lee"), (12, "  ALEX lee "), (13, "Sam Park")].map(
        |(source_id, display_name)| SourceIdentity {
            scope,
            source_id,
            display_name,
            kind: IdentityKind::Member,
        },
    );
    let item = SourceItem {
        scope,
        item_id: 51,
        owner_source_id: 11,
        protection: Protection::Recognized,
    };
    let inventory = Inventory {
        identities: &identities,
        items: &[item],
    };
    let decision = ItemDecision {
        scope,
        item_id: item.item_id,
        disposition: Disposition::MigratePreserve,
        protection_reviewer: None,
    };
    identity::verify_cutover(scope, 100, inventory, reviews, &[decision], &[])?;

    Ok(identities.map(|source| {
        let target = reviews
            .iter()
            .find(|review| review.source_id == source.source_id)
            .expect("cutover requires an approval for every source")
            .target;
        Trustee {
            scope: mailbox(target.tenant_id),
            actor_id: ActorId::new(target.id).expect("verified target id"),
        }
    }))
}

fn probe(trustee: &Trustee) -> Probe<'_> {
    Probe {
        status: ProbeStatus::Complete(1),
        trustees: std::slice::from_ref(trustee),
    }
}

fn collect_delegates([reader, sender, proxy]: [Trustee; 3]) -> Result<Estate, Denial> {
    let source = SourceMailbox {
        scope: mailbox(TENANT),
        enumeration_complete: true,
        properties: SHARED,
        full_access: probe(&reader),
        send_as: probe(&sender),
        send_on_behalf: probe(&proxy),
    };
    collect(mailbox(TENANT), source)
}

fn grant(id: i64, permission: DelegatePermission) -> Grant {
    Grant {
        scope: mailbox(TENANT),
        delegate: ActorId::new(id).expect("positive delegate id"),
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
        scope: mailbox(TENANT),
        state: State::Active,
        properties: SHARED,
        independent_send_rights: true,
        rights,
    }
}

#[test]
fn reviewed_namesakes_keep_separate_rights_even_with_broader_live_approval() -> Result<(), Denial> {
    let trustees = mapped_trustees(TENANT, &approvals(TENANT)).expect("reviewed mappings");
    let estate = collect_delegates(trustees)?;
    let read = grant(101, Read);
    let send = grant(202, SendAs);
    let proxy = grant(303, SendOnBehalf);
    let batch = [read, send, proxy];
    estate.verify_migration(live(&batch.map(active)), &batch)?;

    for extra in [
        grant(101, FullAccess),
        grant(101, ManageCalendar),
        grant(101, SendAs),
        grant(202, Read),
        grant(202, SendOnBehalf),
        grant(303, SendAs),
        grant(11, Read),
    ] {
        let widened = [read, send, proxy, extra];
        assert_eq!(
            estate.verify_migration(live(&widened.map(active)), &widened),
            Err(Denial::Forbidden),
            "unexpected {:?} for actor {:?}",
            extra.permission,
            extra.delegate
        );
    }

    let mut rights = batch.map(active);
    rights[1].state = State::Revoked;
    assert_eq!(
        estate.verify_migration(live(&rights), &batch),
        Err(Denial::Forbidden)
    );
    estate.verify_migration(live(&rights), &[read, proxy])
}

#[test]
fn ambiguous_mappings_fail_before_trustee_collection() {
    let [sender, proxy, reader] = approvals(TENANT);
    for mut reviews in [[sender, proxy, reader], [reader, proxy, sender]] {
        reviews[0].name_collision_reviewed = false;
        assert_eq!(
            mapped_trustees(TENANT, &reviews).err(),
            Some(identity::Denial::NameCollision)
        );
    }
    let merged = MappingApproval {
        target: reader.target,
        ..sender
    };
    let conflicting = MappingApproval {
        target: Principal {
            id: 404,
            ..reader.target
        },
        ..reader
    };
    for reviews in [
        &[reader, proxy, merged][..],
        &[reader, sender, proxy, conflicting][..],
        &[conflicting, sender, proxy, reader][..],
    ] {
        assert_eq!(
            mapped_trustees(TENANT, reviews).err(),
            Some(identity::Denial::IdentityCollision)
        );
    }
    assert_eq!(
        mapped_trustees(TENANT, &[sender, proxy]).err(),
        Some(identity::Denial::MissingApproval)
    );
}

#[test]
fn matching_numeric_ids_cannot_carry_delegation_between_tenants() -> Result<(), Denial> {
    let local = approvals(TENANT);
    let other = approvals(TENANT + 1);
    let mut mixed = local;
    mixed[0] = other[0];
    assert_eq!(
        mapped_trustees(TENANT, &mixed).err(),
        Some(identity::Denial::InvalidScope)
    );
    for review in [
        MappingApproval {
            target: other[0].target,
            ..local[0]
        },
        MappingApproval {
            reviewer: other[0].reviewer,
            ..local[0]
        },
    ] {
        mixed[0] = review;
        assert_eq!(
            mapped_trustees(TENANT, &mixed).err(),
            Some(identity::Denial::InvalidPrincipal)
        );
    }

    let trustees = mapped_trustees(TENANT, &local).expect("local mappings");
    let foreign = mapped_trustees(TENANT + 1, &other).expect("valid in the other tenant");
    let [reader, sender, proxy] = trustees;
    assert_eq!(sender.actor_id, foreign[1].actor_id);
    assert_eq!(
        collect_delegates([reader, foreign[1], proxy]).err(),
        Some(Denial::InvalidScope)
    );

    let estate = collect_delegates(trustees)?;
    let read = grant(101, Read);
    let send = grant(202, SendAs);
    let foreign_send = Grant {
        scope: foreign[1].scope,
        ..send
    };
    let rights = [active(read), active(send)];
    let foreign_mailbox = LiveMailbox {
        scope: foreign[1].scope,
        ..live(&rights)
    };
    assert_eq!(
        estate.verify_migration(foreign_mailbox, &[read, send]),
        Err(Denial::InvalidScope)
    );
    assert_eq!(
        estate.verify_migration(live(&[active(read), active(foreign_send)]), &[read, send]),
        Err(Denial::InvalidScope)
    );
    assert_eq!(
        estate.verify_migration(live(&rights), &[read, foreign_send]),
        Err(Denial::InvalidScope)
    );
    estate.verify_migration(live(&rights), &[read, send])
}

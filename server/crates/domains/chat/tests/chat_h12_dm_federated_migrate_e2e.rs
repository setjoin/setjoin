//! H12 (#1192) verifies local and cross-organization conversations independently.

use setjoin_chat::{
    direct_msg_block_guard::{Actor, DirectMsgBlockGuard, List, User},
    dm_group_send_policy::{
        Access, Conversation, Decision, Denial::Forbidden, Direct, FederationGrant, Membership,
        Message, SendPolicy, Thread,
    },
    dm_switch_recovery_fence::{
        verify_dm,
        Denial::{self, Unavailable},
        DmApproval, DmKind, DmSnapshot, Identity, Mapping, Scope,
    },
};

const HOME: Scope = Scope {
    tenant_id: 11,
    mailbox_id: 22,
    company_id: 33,
    org_id: 44,
};

const fn person(org_id: i64, user_id: i64) -> Identity {
    Identity { org_id, user_id }
}

const fn approved(source: Identity, destination: Identity) -> Mapping {
    Mapping {
        source,
        destination,
        active: true,
    }
}

// All three directories have a user 8. Only the external directory moves.
const OWNER: Identity = person(HOME.org_id, 7);
const LOCAL: Identity = person(HOME.org_id, 8);
const PEER: Identity = person(55, 8);
const MOVED: Identity = person(66, 8);

#[derive(Clone, Copy)]
struct Migration {
    approval: DmApproval<'static>,
    source: DmSnapshot<'static>,
    target: DmSnapshot<'static>,
}

impl Migration {
    fn verify(self) -> Result<(), Denial> {
        verify_dm(self.approval, self.source, self.target)
    }
}

const INTERNAL: Migration = Migration {
    approval: DmApproval {
        scope: HOME,
        source_id: 101,
        destination_id: 201,
        private_approved: true,
        federation_approved: false,
        mappings: &[approved(OWNER, OWNER), approved(LOCAL, LOCAL)],
    },
    source: DmSnapshot {
        scope: HOME,
        thread_id: 101,
        kind: DmKind::Direct,
        members: &[OWNER, LOCAL],
        message_count: 37,
    },
    target: DmSnapshot {
        scope: HOME,
        thread_id: 201,
        kind: DmKind::Direct,
        members: &[LOCAL, OWNER],
        message_count: 37,
    },
};
const FEDERATED: Migration = Migration {
    approval: DmApproval {
        source_id: 102,
        destination_id: 202,
        federation_approved: true,
        mappings: &[approved(OWNER, OWNER), approved(PEER, MOVED)],
        ..INTERNAL.approval
    },
    source: DmSnapshot {
        thread_id: 102,
        members: &[OWNER, PEER],
        ..INTERNAL.source
    },
    target: DmSnapshot {
        thread_id: 202,
        members: &[MOVED, OWNER],
        ..INTERNAL.target
    },
};

#[test]
fn local_and_federated_dms_cannot_exchange_rosters_or_thread_ids() {
    for (original, other) in [(INTERNAL, FEDERATED), (FEDERATED, INTERNAL)] {
        assert_eq!(original.verify(), Ok(()));

        let mut swapped = original;
        swapped.source.members = other.source.members;
        assert_eq!(swapped.verify(), Err(Unavailable));

        let mut swapped = original;
        swapped.target.members = other.target.members;
        assert_eq!(swapped.verify(), Err(Unavailable));

        let mut swapped = original;
        swapped.source.thread_id = other.source.thread_id;
        assert_eq!(swapped.verify(), Err(Unavailable));

        let mut swapped = original;
        swapped.target.thread_id = other.target.thread_id;
        assert_eq!(swapped.verify(), Err(Unavailable));
    }
}

#[test]
fn matching_thread_ids_and_rosters_cannot_reuse_another_mailbox_approval() {
    for mut migration in [INTERNAL, FEDERATED] {
        let other = Scope {
            mailbox_id: 23,
            ..HOME
        };
        migration.source.scope = other;
        migration.target.scope = other;
        assert_eq!(migration.verify(), Err(Unavailable));

        migration.approval.scope = other;
        assert_eq!(migration.verify(), Ok(()));
    }
}

#[test]
fn moving_a_message_between_conversations_fails_both_checkpoints() {
    let mut local = INTERNAL;
    let mut federated = FEDERATED;
    assert_eq!(local.verify(), Ok(()));
    assert_eq!(federated.verify(), Ok(()));

    // The combined count still matches the source.
    local.target.message_count -= 1;
    federated.target.message_count += 1;
    assert_eq!(local.verify(), Err(Unavailable));
    assert_eq!(federated.verify(), Err(Unavailable));
}

#[test]
fn private_consent_is_required_for_both_and_federation_only_for_external_peers() {
    let mut local = INTERNAL;
    let mut federated = FEDERATED;
    federated.approval.federation_approved = false;
    assert_eq!(local.verify(), Ok(()));
    assert_eq!(federated.verify(), Err(Unavailable));

    federated.approval.federation_approved = true;
    assert_eq!(federated.verify(), Ok(()));
    local.approval.private_approved = false;
    federated.approval.private_approved = false;
    assert_eq!(local.verify(), Err(Unavailable));
    assert_eq!(federated.verify(), Err(Unavailable));
}

#[test]
fn even_approved_mappings_cannot_move_users_across_the_home_boundary() {
    // Match the recovered rosters to the proposed mappings in both directions.
    const EXPORT: &[Mapping] = &[approved(OWNER, OWNER), approved(LOCAL, MOVED)];
    const IMPORT: &[Mapping] = &[approved(OWNER, OWNER), approved(PEER, LOCAL)];
    let mut exported = INTERNAL;
    exported.approval.federation_approved = true;
    assert_eq!(exported.verify(), Ok(()));
    exported.approval.mappings = EXPORT;
    exported.target.members = FEDERATED.target.members;
    assert_eq!(exported.verify(), Err(Unavailable));

    let mut imported = FEDERATED;
    imported.approval.mappings = IMPORT;
    imported.target.members = INTERNAL.target.members;
    assert_eq!(imported.verify(), Err(Unavailable));
}

#[test]
fn mixed_group_requires_each_mapping_even_for_an_unchanged_external_peer() {
    const OTHER: Identity = person(77, 8);
    let source = DmSnapshot {
        thread_id: 103,
        kind: DmKind::Group,
        members: &[OWNER, LOCAL, PEER, OTHER],
        ..INTERNAL.source
    };
    let target = DmSnapshot {
        thread_id: 203,
        members: &[OTHER, MOVED, LOCAL, OWNER],
        ..source
    };
    let mappings = [
        approved(OWNER, OWNER),
        approved(LOCAL, LOCAL),
        approved(PEER, MOVED),
        approved(OTHER, OTHER),
    ];
    let check = |grants: &[Mapping], recovered| {
        let approval = DmApproval {
            source_id: 103,
            destination_id: 203,
            mappings: grants,
            ..FEDERATED.approval
        };
        verify_dm(approval, source, recovered)
    };
    assert_eq!(check(&mappings, target), Ok(()));
    let mut reclassified = target;
    reclassified.kind = DmKind::Direct;
    assert_eq!(check(&mappings, reclassified), Err(Unavailable));

    for index in 0..mappings.len() {
        let mut revoked = mappings;
        revoked[index].active = false;
        assert_eq!(check(&revoked, target), Err(Unavailable));
    }
    let duplicated = DmSnapshot {
        members: &[MOVED, MOVED, LOCAL, OWNER],
        ..target
    };
    assert_eq!(check(&mappings, duplicated), Err(Unavailable));
    let mut merged = mappings;
    merged[3] = approved(OTHER, person(66, 9));
    let collapsed = DmSnapshot {
        members: &[person(66, 9), MOVED, LOCAL, OWNER],
        ..target
    };
    assert_eq!(check(&merged, collapsed), Err(Unavailable));
}

fn access(user: User) -> Access {
    Access {
        actor: Actor {
            tenant_id: user.tenant_id,
            user_id: user.user_id,
            guest: false,
        },
        active: true,
        chat_entitled: true,
        can_send: true,
        tenant_allows_external_dms: true,
    }
}

fn preferences(user: User) -> DirectMsgBlockGuard {
    const EMPTY: List<'static> = List {
        peers: &[],
        total: 0,
    };
    DirectMsgBlockGuard::from_snapshot(user, EMPTY, EMPTY).expect("complete preference snapshot")
}

#[test]
fn recovered_threads_keep_live_grants_and_client_retries_separate() {
    assert_eq!(INTERNAL.verify(), Ok(()));
    assert_eq!(FEDERATED.verify(), Ok(()));
    let sender = User {
        tenant_id: HOME.tenant_id,
        user_id: OWNER.user_id,
    };
    let local = User {
        tenant_id: HOME.tenant_id,
        user_id: LOCAL.user_id,
    };
    // The destination directory resolves the peer's tenant independently of its org ID.
    let remote = User {
        tenant_id: 12,
        user_id: MOVED.user_id,
    };
    let grant = FederationGrant {
        sender,
        recipient: remote,
    };
    let outgoing = preferences(sender);
    let mut policy = SendPolicy::default();
    let mut send = |target: DmSnapshot<'_>, peer, federation| {
        let incoming = preferences(peer);
        let thread = Thread {
            tenant_id: target.scope.tenant_id,
            thread_id: target.thread_id,
        };
        let member = Membership {
            thread,
            user_id: sender.user_id,
            active: true,
            blocked: false,
            conversation: Conversation::Direct(Direct {
                peer,
                recipient: access(peer),
                sender_blocks: &outgoing,
                recipient_blocks: &incoming,
                federation,
            }),
        };
        let message = Message {
            thread,
            client_message_id: [9; 16],
            body: "After migration",
            mentions: &[],
            attachments: &[],
        };
        policy.admit(access(sender), Some(member), message)
    };

    assert_eq!(send(INTERNAL.target, local, None), Ok(Decision::Send));
    assert_eq!(send(FEDERATED.target, remote, None), Err(Forbidden));
    assert_eq!(
        send(FEDERATED.target, remote, Some(grant)),
        Ok(Decision::Send)
    );
    assert_eq!(send(FEDERATED.target, remote, None), Err(Forbidden));
    assert_eq!(send(INTERNAL.target, local, None), Ok(Decision::Duplicate));
    assert_eq!(
        send(FEDERATED.target, remote, Some(grant)),
        Ok(Decision::Duplicate)
    );
}

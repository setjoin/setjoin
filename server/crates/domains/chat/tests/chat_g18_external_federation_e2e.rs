//! G18 (#1189) in-memory checks for remote admission and shared channel delivery.

use setjoin_chat::{
    channel_federation_policy::{
        Action, Attachment, Denial, DlpVerdict, FederationPolicy,
        GuestAccess::{ReadAndPost, ReadOnly},
        ShareScope, MAX_ATTACHMENTS, MAX_ATTACHMENT_BYTES, MAX_DOMAINS_PER_LIST,
        MAX_REMOTE_SESSIONS,
    },
    collaboration_guard::{
        Access,
        Action::{ManageMembers, PostText, ReadInternalRoster, ReadText},
        Audience::{Internal, SharedWith},
        Binding, Channel, CollaborationGuard, Denied, Membership, PeerGrant, Principal, Sharing,
    },
};
use std::sync::mpsc::TryRecvError::{Disconnected, Empty};

const HOME: &str = "home.test";
const EAST: &str = "east.test";
const WEST: &str = "west.test";
const ROOM: Channel = Channel {
    owner: Principal {
        tenant_id: 1,
        org_id: 10,
        user_id: 7,
    },
    channel_id: 42,
    generation: 3,
};
const EAST_SHARE: PeerGrant = PeerGrant {
    channel: ROOM,
    peer_org_id: 20,
    access: ReadAndPost,
};
const WEST_SHARE: PeerGrant = PeerGrant {
    peer_org_id: 30,
    access: ReadOnly,
    ..EAST_SHARE
};
const SCOPE: ShareScope<'static> = ShareScope {
    local_domain: HOME,
    peer_domain: EAST,
    channel_id: ROOM.channel_id,
};

// All three directories assign the same numeric user ID.
const OWNER: Membership = Membership {
    binding: Binding {
        channel: ROOM,
        actor: ROOM.owner,
        membership_generation: 1,
    },
    access: Access::PostAndShare,
    history_floor: 0,
};

fn member(share: PeerGrant) -> Membership {
    Membership {
        binding: Binding {
            actor: Principal {
                org_id: share.peer_org_id,
                ..ROOM.owner
            },
            ..OWNER.binding
        },
        access: Access::Post,
        history_floor: 12,
    }
}

fn shared() -> CollaborationGuard {
    CollaborationGuard::new(
        ROOM,
        Sharing::Shared(&[EAST_SHARE, WEST_SHARE]),
        &[OWNER, member(EAST_SHARE), member(WEST_SHARE)],
    )
    .expect("valid two-peer roster")
}

fn enabled() -> FederationPolicy {
    let mut policy = FederationPolicy::new(HOME, &[EAST, WEST], &[], MAX_ATTACHMENT_BYTES)
        .expect("valid federation policy");
    policy.enable();
    policy
}

#[test]
fn exact_domain_admission_checks_both_list_bounds_before_deduplication() -> Result<(), Denial> {
    let mut allows = [EAST; MAX_DOMAINS_PER_LIST];
    allows[..3].copy_from_slice(&[HOME, "team.west.test", "northwest.test"]);
    let blocks = [WEST; MAX_DOMAINS_PER_LIST];
    let excessive = [EAST; MAX_DOMAINS_PER_LIST + 1];
    for invalid in [
        FederationPolicy::new(HOME, &excessive, &blocks, 0),
        FederationPolicy::new(HOME, &allows, &excessive, 0),
        FederationPolicy::new(HOME, &allows, &blocks, MAX_ATTACHMENT_BYTES + 1),
    ] {
        assert_eq!(invalid.err(), Some(Denial::InvalidPolicy));
    }

    let mut policy = FederationPolicy::new(HOME, &allows, &blocks, 0)?;
    let join = |policy: &mut FederationPolicy, domain: &str| {
        policy.admit([1; 16], ROOM.channel_id, domain, ReadOnly)
    };
    assert_eq!(join(&mut policy, EAST).err(), Some(Denial::Disabled));
    policy.enable();
    for (domain, denial) in [
        ("HOME.test", Denial::LocalDomain),
        ("east.test.", Denial::InvalidDomain),
        ("team.east.test", Denial::NotAllowed),
        ("team.WEST.test", Denial::Blocked),
    ] {
        assert_eq!(join(&mut policy, domain).err(), Some(denial), "{domain}");
    }
    let (guest, _watch) = join(&mut policy, "NorthWest.TEST")?;
    assert_eq!(guest.domain(), "northwest.test");
    assert_eq!(guest.badge(), "External");
    assert_eq!(
        policy.authorize(
            &guest,
            ROOM.channel_id,
            Action::PostMessage { attachments: &[] }
        ),
        Err(Denial::Forbidden)
    );
    policy.authorize(&guest, ROOM.channel_id, Action::ReadMessages)
}

#[test]
fn shared_text_is_delivered_only_to_its_named_organization() -> Result<(), Denied> {
    let mut room = shared();
    let east = member(EAST_SHARE).binding;
    let west = member(WEST_SHARE).binding;
    let publisher = room.admit(OWNER.binding)?;
    let writer = room.admit(east)?;
    let reader = room.admit(west)?;
    let to_east = SharedWith(east.actor.org_id);
    let to_west = SharedWith(west.actor.org_id);
    let read = |audience| ReadText {
        audience,
        sequence: 13,
    };

    room.authorize(&publisher, OWNER.binding, PostText(to_east))?;
    room.authorize(&writer, east, read(to_east))?;
    room.authorize(&writer, east, PostText(to_east))?;
    room.authorize(&publisher, OWNER.binding, read(to_east))?;
    room.authorize(&publisher, OWNER.binding, PostText(to_west))?;
    room.authorize(&reader, west, read(to_west))?;
    assert_eq!(
        room.authorize(&reader, west, PostText(to_west)),
        Err(Denied)
    );
    assert_eq!(room.authorize(&reader, west, read(to_east)), Err(Denied));
    assert_eq!(room.authorize(&writer, west, read(to_west)), Err(Denied));
    for action in [
        read(Internal),
        PostText(Internal),
        read(to_west),
        PostText(to_west),
        ReadInternalRoster,
        ManageMembers,
    ] {
        assert_eq!(room.authorize(&writer, east, action), Err(Denied));
    }
    Ok(())
}

#[test]
fn rejoining_a_shared_room_requires_fresh_sessions_and_a_new_history_floor() -> Result<(), Denial> {
    let mut policy = enabled();
    let (remote, watch) = policy.admit([1; 16], ROOM.channel_id, EAST, ReadAndPost)?;
    policy.authorize(&remote, ROOM.channel_id, Action::ReadMessages)?;
    let east = member(EAST_SHARE);
    let mut foreign = east;
    foreign.binding.actor.tenant_id += 1;
    let load = |peer| CollaborationGuard::new(ROOM, Sharing::Shared(&[EAST_SHARE]), &[OWNER, peer]);
    assert_eq!(load(foreign).err(), Some(Denied));
    let mut internal = CollaborationGuard::new(ROOM, Sharing::Internal, &[OWNER]).unwrap();
    assert_eq!(internal.admit(east.binding).err(), Some(Denied));
    let mut room = load(east).unwrap();
    let old = room.admit(east.binding).unwrap();
    let read = |sequence| ReadText {
        audience: SharedWith(EAST_SHARE.peer_org_id),
        sequence,
    };
    room.authorize(&old, east.binding, read(50)).unwrap();
    room.revoke(east.binding);
    policy.revoke(&remote);
    assert_eq!(old.eviction.try_recv(), Err(Disconnected));
    assert_eq!(watch.try_recv(), Err(Disconnected));
    assert_eq!(room.admit(east.binding).err(), Some(Denied));
    drop(room);

    let mut rejoined = east;
    rejoined.binding.membership_generation += 1;
    rejoined.history_floor = 50;
    let mut room = load(rejoined).unwrap();
    assert_eq!(room.admit(east.binding).err(), Some(Denied));
    let live = room.admit(rejoined.binding).unwrap();
    let (fresh, _watch) = policy.admit([1; 16], ROOM.channel_id, EAST, ReadAndPost)?;
    assert_eq!(
        policy.authorize(&remote, ROOM.channel_id, Action::ReadMessages),
        Err(Denial::InvalidSession)
    );
    assert_eq!(
        room.authorize(&old, rejoined.binding, read(51)),
        Err(Denied)
    );
    for (sequence, domain_result, room_result) in [
        (50, Err(Denial::Forbidden), Err(Denied)),
        (51, Ok(()), Ok(())),
    ] {
        let replay = Action::ReadHistory {
            scope: SCOPE,
            message_seq: sequence,
            history_floor_seq: rejoined.history_floor,
        };
        assert_eq!(
            policy.authorize(&fresh, ROOM.channel_id, replay),
            domain_result
        );
        assert_eq!(
            room.authorize(&live, rejoined.binding, read(sequence)),
            room_result
        );
    }
    Ok(())
}

#[test]
fn replay_and_mixed_file_posts_cannot_cross_shares() -> Result<(), Denial> {
    // This exercises the policy ceiling only. Live room reducers still require text.
    let mut policy = enabled();
    let (remote, _watch) = policy.admit([1; 16], ROOM.channel_id, EAST, ReadAndPost)?;
    let file = Attachment {
        scope: SCOPE,
        mime: "application/pdf",
        bytes: 1,
        sha256: [5; 32],
        dlp: DlpVerdict::Clean { sha256: [5; 32] },
    };
    let post = |attachments: &[Attachment<'_>]| {
        policy.authorize(
            &remote,
            ROOM.channel_id,
            Action::PostMessage { attachments },
        )
    };
    post(&[file; MAX_ATTACHMENTS])?;
    assert_eq!(
        post(&[file; MAX_ATTACHMENTS + 1]),
        Err(Denial::AttachmentLimit)
    );
    let large = Attachment {
        bytes: MAX_ATTACHMENT_BYTES - 1,
        sha256: [6; 32],
        dlp: DlpVerdict::Clean { sha256: [6; 32] },
        ..file
    };
    post(&[large, file])?;
    for action in [
        Action::UploadToDrive,
        Action::ManageMembers,
        Action::Compliance,
        Action::Retention,
        Action::Admin,
    ] {
        assert_eq!(
            policy.authorize(&remote, ROOM.channel_id, action),
            Err(Denial::Forbidden)
        );
    }
    assert_eq!(post(&[large, file, file]), Err(Denial::AttachmentLimit));
    for scope in [
        ShareScope {
            local_domain: "other.test",
            ..SCOPE
        },
        ShareScope {
            peer_domain: WEST,
            ..SCOPE
        },
        ShareScope {
            channel_id: ROOM.channel_id + 1,
            ..SCOPE
        },
    ] {
        let replay = Action::ReadHistory {
            scope,
            message_seq: 13,
            history_floor_seq: 12,
        };
        assert_eq!(
            policy.authorize(&remote, ROOM.channel_id, replay),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            post(&[large, Attachment { scope, ..file }]),
            Err(Denial::Forbidden)
        );
    }
    for dlp in [
        DlpVerdict::Pending,
        DlpVerdict::Blocked,
        DlpVerdict::Unavailable,
        large.dlp,
    ] {
        assert_eq!(
            post(&[large, Attachment { dlp, ..file }]),
            Err(Denial::DlpDenied)
        );
    }
    let html = Attachment {
        mime: "text/html",
        ..file
    };
    assert_eq!(post(&[large, html]), Err(Denial::MimeDenied));
    Ok(())
}

#[test]
fn peer_withdrawal_stops_queued_delivery_and_shutdown_preserves_local_chat() -> Result<(), Denial> {
    let mut policy = enabled();
    let mut room = shared();
    let host = room.admit(OWNER.binding).unwrap();
    let east = member(EAST_SHARE).binding;
    let west = member(WEST_SHARE).binding;
    let first = room.admit(east).unwrap();
    let second = room.admit(west).unwrap();
    let (remote, watch) = policy.admit([1; 16], ROOM.channel_id, EAST, ReadAndPost)?;
    let (other, other_watch) = policy.admit([2; 16], ROOM.channel_id, WEST, ReadOnly)?;
    let publish = PostText(SharedWith(east.actor.org_id));
    let delivery = ReadText {
        audience: SharedWith(east.actor.org_id),
        sequence: 13,
    };
    room.authorize(&host, OWNER.binding, publish).unwrap();
    room.authorize(&first, east, delivery).unwrap();
    policy.authorize(&remote, ROOM.channel_id, Action::ReadMessages)?;

    room.revoke_peer(ROOM, east.actor.org_id);
    policy.revoke_peer("EAST.test")?;
    assert_eq!(first.eviction.try_recv(), Err(Disconnected));
    assert_eq!(watch.try_recv(), Err(Disconnected));
    assert_eq!(room.authorize(&first, east, delivery), Err(Denied));
    assert_eq!(room.authorize(&host, OWNER.binding, publish), Err(Denied));
    assert_eq!(
        policy.authorize(&remote, ROOM.channel_id, Action::ReadMessages),
        Err(Denial::InvalidSession)
    );
    assert_eq!(second.eviction.try_recv(), Err(Empty));
    assert_eq!(other_watch.try_recv(), Err(Empty));
    policy.authorize(&other, ROOM.channel_id, Action::ReadMessages)?;

    room.disable_federation(ROOM);
    assert_eq!(policy.kill_switch(), 1);
    assert_eq!(other_watch.try_recv(), Err(Disconnected));
    assert_eq!(second.eviction.try_recv(), Err(Disconnected));
    assert_eq!(
        room.authorize(&host, OWNER.binding, PostText(Internal)),
        Ok(())
    );
    policy.enable();
    assert_eq!(
        policy.admit([1; 16], ROOM.channel_id, EAST, ReadOnly).err(),
        Some(Denial::NotAllowed)
    );
    let (fresh, _watch) = policy.admit([2; 16], ROOM.channel_id, WEST, ReadOnly)?;
    policy.revoke(&other);
    assert_eq!(
        policy.authorize(&other, ROOM.channel_id, Action::ReadMessages),
        Err(Denial::InvalidSession)
    );
    assert_eq!(room.admit(west).err(), Some(Denied));
    policy.authorize(&fresh, ROOM.channel_id, Action::ReadMessages)
}

#[test]
fn session_capacity_is_shared_across_rooms_and_released_by_peer() -> Result<(), Denial> {
    let mut policy = enabled();
    let mut sessions = Vec::new();
    for n in 1..=MAX_REMOTE_SESSIONS {
        let id = (n as u128).to_be_bytes();
        sessions.push(policy.admit(id, ROOM.channel_id, EAST, ReadOnly)?);
    }
    let join =
        |policy: &mut FederationPolicy| policy.admit([9; 16], ROOM.channel_id + 1, WEST, ReadOnly);
    assert_eq!(join(&mut policy).err(), Some(Denial::SessionLimit));
    policy.revoke_peer(EAST)?;
    for (_, watch) in &sessions {
        assert_eq!(watch.try_recv(), Err(Disconnected));
    }
    let (guest, _watch) = join(&mut policy)?;
    assert_eq!(join(&mut policy).err(), Some(Denial::DuplicateSession));
    assert_eq!(
        policy.authorize(&guest, ROOM.channel_id, Action::ReadMessages),
        Err(Denial::WrongChannel)
    );
    policy.authorize(&guest, ROOM.channel_id + 1, Action::ReadMessages)
}

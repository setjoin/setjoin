#![forbid(unsafe_code)]

use setjoin_chat::{
    bot_slash_cmd_guard as bot,
    channel_federation_policy::{Action, Denial, FederationPolicy, GuestAccess},
    channel_retention_guard::{ChannelRetentionGuard, GuardError, MessageProtection, Policy},
    message_edit_ledger::MessageKey,
    outbound_webhook_guard as webhook,
    reaction_pin_policy::Channel,
    retention_purge_fence::{self as fence, ChannelPolicy, Message},
    retention_purge_plan::{Holds, PlanError, Protections, PurgeTarget},
    thread_summary::Parent,
};

const ROOM: Channel = Channel {
    tenant_id: 1,
    channel_id: 42,
};
const FOREIGN: Channel = Channel {
    tenant_id: 2,
    ..ROOM
};

#[test]
fn federation_requires_exact_allow_and_honors_parent_blocks() -> Result<(), Denial> {
    let mut policy = FederationPolicy::new(
        "example.com",
        &["example.net", "team.example.org"],
        &["example.org"],
        0,
    )?;
    let join = |policy: &mut FederationPolicy, domain: &str| {
        policy.admit([1; 16], ROOM.channel_id, domain, GuestAccess::ReadOnly)
    };
    assert_eq!(
        join(&mut policy, "example.net").err(),
        Some(Denial::Disabled)
    );
    policy.enable();
    for (domain, reason) in [
        ("EXAMPLE.COM", Denial::LocalDomain),
        ("team.example.net", Denial::NotAllowed),
        ("team.EXAMPLE.ORG", Denial::Blocked),
    ] {
        assert_eq!(join(&mut policy, domain).err(), Some(reason), "{domain}");
    }
    let (reader, _watch) = join(&mut policy, "EXAMPLE.NET")?;
    policy.authorize(&reader, ROOM.channel_id, Action::ReadMessages)?;
    assert_eq!(
        policy.authorize(
            &reader,
            ROOM.channel_id,
            Action::PostMessage { attachments: &[] }
        ),
        Err(Denial::Forbidden)
    );
    Ok(())
}

#[test]
fn matching_session_and_channel_ids_do_not_transfer_between_organizations() -> Result<(), Denial> {
    let registry = |local: &str| -> Result<_, Denial> {
        let mut policy = FederationPolicy::new(local, &["example.net"], &[], 0)?;
        policy.enable();
        let (session, eviction) = policy.admit(
            [7; 16],
            ROOM.channel_id,
            "example.net",
            GuestAccess::ReadAndPost,
        )?;
        Ok((policy, session, eviction))
    };
    let (first, guest, _watch) = registry("example.com")?;
    let (mut second, own_guest, watch) = registry("example.org")?;
    assert_eq!(
        second.authorize(&guest, ROOM.channel_id, Action::ReadMessages),
        Err(Denial::InvalidSession)
    );
    second.revoke(&guest);
    second.authorize(
        &own_guest,
        ROOM.channel_id,
        Action::PostMessage { attachments: &[] },
    )?;
    assert_eq!(
        first.authorize(&guest, ROOM.channel_id + 1, Action::ReadMessages),
        Err(Denial::WrongChannel)
    );
    for action in [
        Action::Retention,
        Action::Compliance,
        Action::ManageMembers,
        Action::Admin,
    ] {
        assert_eq!(
            first.authorize(&guest, ROOM.channel_id, action),
            Err(Denial::Forbidden)
        );
    }
    second.revoke(&own_guest);
    assert_eq!(
        watch.try_recv(),
        Err(std::sync::mpsc::TryRecvError::Disconnected)
    );
    assert_eq!(
        second.authorize(&own_guest, ROOM.channel_id, Action::ReadMessages),
        Err(Denial::InvalidSession)
    );
    Ok(())
}

const CLEAR: Holds = Holds {
    legal: false,
    litigation: false,
};
const POLICY: Policy = Policy {
    channel: ChannelPolicy {
        tenant_id: ROOM.tenant_id,
        channel_id: ROOM.channel_id,
        tenant_days: Some(1),
        channel_days: None,
        is_gxp: false,
        tenant_holds: Some(CLEAR),
        channel_holds: Some(CLEAR),
    },
    preserve_pinned: false,
    keep_latest: 1,
    batch_size: 1,
};
const FREE: MessageProtection = MessageProtection {
    pinned: false,
    compliance: Protections {
        in_active_export: false,
        compliance_thread_pinned: false,
    },
};

fn root(id: i64) -> Message {
    Message {
        tenant_id: ROOM.tenant_id,
        target: MessageKey {
            channel_id: ROOM.channel_id,
            message_id: id,
        },
        seq: id + 10,
        created_at_secs: id,
        holds: Some(CLEAR),
        tombstoned: false,
        parent: Parent::Root,
        has_live_replies: Some(false),
    }
}

#[test]
fn expiry_requires_clear_hold_evidence_at_every_scope() -> Result<(), GuardError> {
    let mut guard = ChannelRetentionGuard::new(ROOM, 0)?;
    let now = 86_401;
    let rows = [root(1), root(2)];
    for evidence in [
        Some(Holds {
            legal: true,
            ..CLEAR
        }),
        Some(Holds {
            litigation: true,
            ..CLEAR
        }),
        None,
    ] {
        let mut tenant = POLICY;
        tenant.channel.tenant_holds = evidence;
        let mut channel = POLICY;
        channel.channel.channel_holds = evidence;
        let mut held = rows;
        held[0].holds = evidence;
        for (scope, policy, snapshot) in [
            ("tenant", tenant, rows),
            ("channel", channel, rows),
            ("message", POLICY, held),
        ] {
            let batch = guard.plan(policy, now, &snapshot, |_| Some(FREE))?;
            assert!(batch.targets.is_empty(), "{scope}: {evidence:?}");
            assert_eq!(batch.audit.retained_by_plan, 2);
        }
    }
    // The older row is exactly at expiry. Clearing the holds releases only that version.
    let batch = guard.plan(POLICY, now, &rows, |_| Some(FREE))?;
    assert_eq!(
        batch.targets,
        [PurgeTarget {
            id: 1,
            seq: 11,
            thread_root_id: 1
        }]
    );
    Ok(())
}

#[test]
fn purge_rejects_invalid_rows_even_beyond_the_batch_limit() -> Result<(), GuardError> {
    let mut guard = ChannelRetentionGuard::new(ROOM, 0)?;
    let mut rows = [root(1), root(2), root(3)];
    assert_eq!(
        guard
            .plan(POLICY, 90_000, &rows, |row| (row.target.message_id != 3)
                .then_some(FREE))
            .err(),
        Some(GuardError::Plan(PlanError::MissingProtection))
    );
    rows[2].tenant_id = FOREIGN.tenant_id;
    assert_eq!(
        guard.plan(POLICY, 90_000, &rows, |_| Some(FREE)).err(),
        Some(GuardError::Plan(PlanError::Fence(
            fence::PlanError::InvalidScope
        )))
    );
    Ok(())
}

#[test]
fn slash_dispatch_requires_live_local_moderator_and_installation() -> Result<(), bot::Denial> {
    use bot::{Access, Actor, Command, Membership, Role};
    let mut guard = bot::SlashCommandGuard::default();
    let actor = Actor {
        tenant_id: ROOM.tenant_id,
        user_id: 8,
        guest: false,
    };
    let member = Membership {
        channel: ROOM,
        user_id: actor.user_id,
        role: Role::Moderator,
        can_post: true,
    };
    let access = Access {
        actor,
        chat_entitled: true,
        membership: Some(member),
    };
    let command = Command {
        channel: ROOM,
        bot_id: 9,
        name: "announce",
        required_role: Role::Moderator,
    };
    let line = "/announce release";
    let dispatch = guard.admit(access, ROOM, &[command], line, 0)?;
    assert_eq!(
        dispatch.audit(),
        bot::Audit {
            channel: ROOM,
            user_id: 8,
            bot_id: 9,
            command: "announce"
        }
    );
    assert_eq!(dispatch.arguments(), "release");

    let with_member = |membership| Access {
        membership: Some(membership),
        ..access
    };
    for denied in [
        Access {
            membership: None,
            ..access
        },
        Access {
            chat_entitled: false,
            ..access
        },
        Access {
            actor: Actor {
                guest: true,
                ..actor
            },
            ..access
        },
        Access {
            actor: Actor {
                tenant_id: FOREIGN.tenant_id,
                ..actor
            },
            ..access
        },
        with_member(Membership {
            channel: FOREIGN,
            ..member
        }),
        with_member(Membership {
            can_post: false,
            ..member
        }),
        with_member(Membership {
            role: Role::Member,
            ..member
        }),
    ] {
        assert_eq!(
            guard.admit(denied, ROOM, &[command], line, 1).err(),
            Some(bot::Denial::Forbidden),
            "{denied:?}"
        );
    }
    assert_eq!(
        guard.admit(access, ROOM, &[], line, 1).err(),
        Some(bot::Denial::Forbidden)
    );
    let foreign = Command {
        channel: FOREIGN,
        ..command
    };
    assert_eq!(
        guard.admit(access, ROOM, &[foreign], line, 1).err(),
        Some(bot::Denial::InvalidPolicy)
    );
    Ok(())
}

#[test]
fn webhook_revocation_and_unsafe_dns_block_signing() -> Result<(), webhook::Denial> {
    use webhook::Denial::{Disabled, InvalidState, InvalidUrl, UnsafeDns};
    let mut guard = webhook::WebhookGuard::default();
    let url = "https://hooks.example.com/chat";
    let body = br#"{"event":"message"}"#;
    assert_eq!(guard.plan(url, body).err(), Some(Disabled));
    guard.enable();
    assert_eq!(
        guard.plan("http://hooks.example.com/chat", body).err(),
        Some(InvalidUrl)
    );
    let mut old = guard.plan(url, body)?;
    assert_eq!(old.dns_name(0), Ok("hooks.example.com"));
    guard.kill_switch();
    guard.enable();
    let answers = [std::net::IpAddr::from([192, 0, 2, 10])];
    let no_signing = |_: &[u8], _: i64| unreachable!("denied delivery reached signer");
    assert_eq!(
        old.dispatch(1, &answers, 100, no_signing).err(),
        Some(Disabled)
    );
    let mut fresh = guard.plan(url, body)?;
    assert_eq!(
        fresh.dispatch(1, &answers, 100, no_signing).err(),
        Some(UnsafeDns)
    );
    assert_eq!(fresh.dns_name(2), Err(InvalidState));
    Ok(())
}

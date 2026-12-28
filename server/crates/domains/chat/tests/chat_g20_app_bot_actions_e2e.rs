//! G20 (#1168) in-memory admission across Chat and the tenant installation gate.

use setjoin_chat::{
    bot_slash_cmd_guard as slash, collaboration_guard as chat, slash_rate_guard as rate,
};
use setjoin_contracts::ids::Digest;

// Compile the Stage A gate in this test target without a family crate dependency.
// Its only Agent inputs are these two bounds from agent_rate_budget_guard.rs.
mod agent_rate_budget_guard {
    pub const MAX_TENANT_EVENTS: usize = 4_096;
    pub const MAX_WINDOW_MS: i64 = 86_400_000;
}
#[path = "../../agent/src/collab_bot_policy.rs"]
pub mod collab_bot_policy;

use collab_bot_policy::{
    Action::{self, DeleteMessage, ExternalEgress, PostLocalMessage, ReadMessages},
    Binding, Budget, Client, CollabBotPolicy, Denial, Installation, Request,
};

const ROOM: slash::Channel = slash::Channel {
    tenant_id: 7,
    channel_id: 23,
};
// Equal client numbers in distinct namespaces must never share grants.
const APP: Binding = Binding {
    tenant_id: ROOM.tenant_id,
    installation_id: 31,
    client: Client::App(42),
};
const BOT: Binding = Binding {
    tenant_id: ROOM.tenant_id,
    installation_id: 32,
    client: Client::Bot(42),
};

fn gate() -> Result<CollabBotPolicy, Denial> {
    let budget = Budget {
        calls: 3,
        cost_micros: 10,
    };
    CollabBotPolicy::new(
        ROOM.tenant_id,
        100,
        budget,
        [
            Installation {
                binding: APP,
                scopes: [ReadMessages, ExternalEgress].into(),
                budget,
            },
            Installation {
                binding: BOT,
                scopes: [PostLocalMessage, DeleteMessage].into(),
                budget: Budget {
                    calls: 1,
                    cost_micros: 6,
                },
            },
        ],
    )
}

fn request(caller: Binding, action: Action, cost_micros: u64) -> Request {
    Request {
        caller,
        target_tenant_id: ROOM.tenant_id,
        action,
        payload_digest: Digest([1; 32]),
        cost_micros,
    }
}

#[test]
fn moderator_dispatch_cannot_approve_deletion_or_outlive_bot_revocation() -> Result<(), Denial> {
    let access = slash::Access {
        actor: slash::Actor {
            tenant_id: ROOM.tenant_id,
            user_id: 19,
            guest: false,
        },
        chat_entitled: true,
        membership: Some(slash::Membership {
            channel: ROOM,
            user_id: 19,
            role: slash::Role::Moderator,
            can_post: true,
        }),
    };
    let command = slash::Command {
        channel: ROOM,
        bot_id: 42,
        name: "announce",
        required_role: slash::Role::Moderator,
    };
    let mut commands = slash::SlashCommandGuard::default();
    let mut handoffs = rate::SlashRateGuard::default();
    let mut policy = gate()?;
    let dispatch = commands
        .admit(access, ROOM, &[command], "/announce release ready", 0)
        .expect("live moderator and channel installation");
    let context = handoffs
        .admit(&dispatch, rate::Origin::User, 0)
        .expect("first user handoff");
    let audit = dispatch.audit();
    let caller = Binding {
        tenant_id: audit.channel.tenant_id,
        installation_id: BOT.installation_id,
        client: Client::Bot(audit.bot_id),
    };
    assert_eq!(caller, BOT);
    assert_eq!(dispatch.arguments(), "release ready");
    assert_eq!(
        policy.admit(request(caller, DeleteMessage, 1), None, 0),
        Err(Denial::ConfirmationRequired)
    );
    let post = request(caller, PostLocalMessage, 6);
    policy.admit(post, None, 0)?;
    assert_eq!(
        handoffs.admit(&dispatch, rate::Origin::Bot(context), 1),
        Err(rate::Denial::BotLoop)
    );
    policy.revoke(caller)?;
    assert_eq!(policy.admit(post, None, 1), Err(Denial::NotInstalled));
    policy.admit(request(APP, ReadMessages, 1), None, 1)
}

#[test]
fn client_kind_scope_and_tenant_are_checked_before_spending_the_budget() -> Result<(), Denial> {
    let mut policy = gate()?;
    let read = request(APP, ReadMessages, 10);
    let swapped = Binding {
        client: BOT.client,
        ..APP
    };
    assert_eq!(policy.revoke(swapped), Err(Denial::NotInstalled));
    let swapped_read = request(swapped, ReadMessages, 10);
    assert_eq!(
        policy.admit(swapped_read, None, 0),
        Err(Denial::NotInstalled)
    );
    let foreign = ROOM.tenant_id + 1;
    let other = Binding {
        tenant_id: foreign,
        ..APP
    };
    for denied in [
        Request {
            caller: other,
            ..read
        },
        Request {
            target_tenant_id: foreign,
            ..read
        },
    ] {
        assert_eq!(policy.admit(denied, None, 0), Err(Denial::WrongTenant));
    }
    for (caller, action) in [
        (APP, PostLocalMessage),
        (BOT, ReadMessages),
        (BOT, ExternalEgress),
    ] {
        assert_eq!(
            policy.admit(request(caller, action, 1), None, 0),
            Err(Denial::ScopeDenied)
        );
    }
    assert_eq!(
        policy.admit(request(APP, ExternalEgress, 1), None, 0),
        Err(Denial::ConfirmationRequired)
    );
    assert_eq!(policy.kill_switch(foreign), Err(Denial::WrongTenant));
    policy.admit(read, None, 0)?;
    policy.kill_switch(ROOM.tenant_id)?;
    for denied in [read, request(BOT, PostLocalMessage, 1)] {
        assert_eq!(policy.admit(denied, None, 100), Err(Denial::NotInstalled));
    }
    Ok(())
}

#[test]
fn revoked_bot_cost_expires_separately_from_later_app_reads() -> Result<(), Denial> {
    let mut policy = gate()?;
    let post = request(BOT, PostLocalMessage, 6);
    let read = request(APP, ReadMessages, 4);
    assert_eq!(
        policy.admit(request(BOT, PostLocalMessage, 7), None, 0),
        Err(Denial::CostLimit)
    );
    policy.admit(post, None, 0)?;
    assert_eq!(
        policy.admit(request(BOT, PostLocalMessage, 1), None, 1),
        Err(Denial::RateLimit)
    );
    policy.admit(read, None, 50)?;
    policy.revoke(BOT)?;
    assert_eq!(policy.admit(read, None, 99), Err(Denial::CostLimit));
    assert_eq!(policy.admit(read, None, 98), Err(Denial::InvalidTime));
    policy.admit(read, None, 100)?;
    let small = request(APP, ReadMessages, 2);
    policy.admit(small, None, 100)?;
    assert_eq!(policy.admit(small, None, 149), Err(Denial::RateLimit));
    policy.admit(read, None, 150)
}

#[test]
fn installed_reader_still_needs_live_access_to_each_history_row() -> Result<(), chat::Denied> {
    let owner = chat::Principal {
        tenant_id: ROOM.tenant_id,
        org_id: 3,
        user_id: 11,
    };
    let channel = chat::Channel {
        owner,
        channel_id: ROOM.channel_id,
        generation: 1,
    };
    let member = |actor, access, history_floor| chat::Membership {
        binding: chat::Binding {
            channel,
            actor,
            membership_generation: 2,
        },
        access,
        history_floor,
    };
    let reader = member(
        chat::Principal {
            user_id: 12,
            ..owner
        },
        chat::Access::ReadOnly,
        50,
    );
    let mut room = chat::CollaborationGuard::new(
        channel,
        chat::Sharing::Internal,
        &[member(owner, chat::Access::Post, 0), reader],
    )?;
    let session = room.admit(reader.binding)?;
    let mut policy = gate().expect("valid installation roster");
    let read = Request {
        target_tenant_id: channel.owner.tenant_id,
        ..request(APP, ReadMessages, 1)
    };
    let row = |sequence| chat::Action::ReadText {
        audience: chat::Audience::Internal,
        sequence,
    };
    assert_eq!(policy.admit(read, None, 0), Ok(()));
    assert_eq!(
        room.authorize(&session, reader.binding, row(50)),
        Err(chat::Denied)
    );
    room.authorize(&session, reader.binding, row(51))?;
    room.revoke(reader.binding);
    assert_eq!(policy.admit(read, None, 1), Ok(()));
    assert_eq!(
        room.authorize(&session, reader.binding, row(51)),
        Err(chat::Denied)
    );
    Ok(())
}

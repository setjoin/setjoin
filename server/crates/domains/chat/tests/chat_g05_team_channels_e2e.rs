//! G05 (#1166) team roster and private channel isolation through the public policy.

use setjoin_chat::channel_membership_policy::{
    Channel,
    ChannelKind::{self, Private, Standard},
    ChannelMembershipPolicy, Denial, Team,
    TeamRole::{Member, Owner},
    User,
};

const TEAM: Team = Team {
    tenant_id: 1,
    team_id: 10,
};

const fn user(user_id: i64) -> User {
    User {
        tenant_id: TEAM.tenant_id,
        user_id,
    }
}

const ALICE: User = user(11);
const BOB: User = user(12);
const CAROL: User = user(13);
const DANA: User = user(14);

const fn channel(channel_id: i64) -> Channel {
    Channel {
        team: TEAM,
        channel_id,
    }
}

const GENERAL: Channel = channel(21);
const UPDATES: Channel = channel(22);
const DESIGN: Channel = channel(23);
const BUDGET: Channel = channel(24);
const MISSING: Channel = channel(25);

fn policy() -> Result<ChannelMembershipPolicy, Denial> {
    ChannelMembershipPolicy::new(
        TEAM,
        ALICE,
        &[
            (GENERAL, Standard),
            (UPDATES, Standard),
            (DESIGN, Private),
            (BUDGET, Private),
        ],
    )
}

fn assert_audience(
    policy: &ChannelMembershipPolicy,
    channel: Channel,
    kind: ChannelKind,
    expected: &[User],
) {
    for viewer in [ALICE, BOB, CAROL, DANA] {
        assert_eq!(
            policy.visible_channel(viewer, channel),
            expected.contains(&viewer).then_some(kind),
            "channel {channel:?}, viewer {}",
            viewer.user_id
        );
    }
}

#[test]
fn standard_channels_follow_the_roster_and_private_grants_can_overlap() -> Result<(), Denial> {
    let mut team = policy()?;
    team.add_team_member(BOB, Member)?;
    team.add_team_member(CAROL, Member)?;
    for room in [DESIGN, BUDGET] {
        assert_audience(&team, room, Private, &[]);
    }

    team.grant_private(BOB, DESIGN)?;
    team.grant_private(CAROL, DESIGN)?;
    team.grant_private(ALICE, BUDGET)?;
    team.grant_private(BOB, BUDGET)?;
    assert_eq!(
        team.grant_private(DANA, DESIGN),
        Err(Denial::NotActiveMember)
    );
    for room in [GENERAL, UPDATES] {
        assert_audience(&team, room, Standard, &[ALICE, BOB, CAROL]);
    }
    assert_audience(&team, DESIGN, Private, &[BOB, CAROL]);
    assert_audience(&team, BUDGET, Private, &[ALICE, BOB]);
    for viewer in [ALICE, BOB, CAROL, DANA] {
        assert_eq!(team.visible_channel(viewer, MISSING), None);
    }

    team.remove_team_member(BOB)?;
    for room in [GENERAL, UPDATES] {
        assert_audience(&team, room, Standard, &[ALICE, CAROL]);
    }
    assert_audience(&team, DESIGN, Private, &[CAROL]);
    assert_audience(&team, BUDGET, Private, &[ALICE]);
    assert_eq!(
        team.grant_private(BOB, BUDGET),
        Err(Denial::NotActiveMember)
    );

    // Rejoining as an owner still requires fresh grants for both private channels.
    team.add_team_member(BOB, Owner)?;
    for room in [GENERAL, UPDATES] {
        assert_audience(&team, room, Standard, &[ALICE, BOB, CAROL]);
    }
    assert_audience(&team, DESIGN, Private, &[CAROL]);
    assert_audience(&team, BUDGET, Private, &[ALICE]);
    team.grant_private(BOB, DESIGN)?;
    assert_audience(&team, DESIGN, Private, &[BOB, CAROL]);
    assert_audience(&team, BUDGET, Private, &[ALICE]);
    Ok(())
}

#[test]
fn failed_role_changes_preserve_grants_and_handoff_never_transfers_them() -> Result<(), Denial> {
    let mut team = policy()?;
    team.add_team_member(BOB, Member)?;
    team.grant_private(ALICE, BUDGET)?;
    team.grant_private(BOB, DESIGN)?;

    assert_eq!(
        team.add_team_member(BOB, Owner),
        Err(Denial::DuplicateMember)
    );
    assert_eq!(
        team.add_team_member(ALICE, Member),
        Err(Denial::DuplicateMember)
    );
    assert_eq!(team.remove_team_member(ALICE), Err(Denial::LastOwner));
    assert_audience(&team, GENERAL, Standard, &[ALICE, BOB]);
    assert_audience(&team, BUDGET, Private, &[ALICE]);
    assert_audience(&team, DESIGN, Private, &[BOB]);

    team.add_team_member(CAROL, Owner)?;
    team.remove_team_member(ALICE)?;
    assert_eq!(team.remove_team_member(ALICE), Err(Denial::NotActiveMember));
    assert_eq!(team.remove_team_member(CAROL), Err(Denial::LastOwner));
    assert_audience(&team, GENERAL, Standard, &[BOB, CAROL]);
    assert_audience(&team, BUDGET, Private, &[]);
    assert_audience(&team, DESIGN, Private, &[BOB]);
    Ok(())
}

#[test]
fn matching_channel_ids_in_two_teams_keep_independent_kinds_and_grants() -> Result<(), Denial> {
    let mut first = policy()?;
    first.add_team_member(BOB, Member)?;
    first.grant_private(BOB, DESIGN)?;

    let other = Team {
        team_id: 20,
        ..TEAM
    };
    let general = Channel {
        team: other,
        ..GENERAL
    };
    let design = Channel {
        team: other,
        ..DESIGN
    };
    assert!(matches!(
        ChannelMembershipPolicy::new(TEAM, ALICE, &[(GENERAL, Standard), (design, Standard)]),
        Err(Denial::InvalidScope)
    ));
    let mut second =
        ChannelMembershipPolicy::new(other, BOB, &[(general, Private), (design, Standard)])?;
    second.grant_private(BOB, general)?;
    assert_eq!(first.visible_channel(BOB, GENERAL), Some(Standard));
    assert_eq!(first.visible_channel(BOB, DESIGN), Some(Private));
    assert_eq!(second.visible_channel(BOB, general), Some(Private));
    assert_eq!(second.visible_channel(BOB, design), Some(Standard));

    for room in [general, design] {
        assert_eq!(first.visible_channel(BOB, room), None);
        assert_eq!(
            first.grant_private(ALICE, room),
            Err(Denial::UnavailableChannel)
        );
    }
    for room in [GENERAL, DESIGN] {
        assert_eq!(second.visible_channel(BOB, room), None);
    }
    assert_eq!(first.visible_channel(ALICE, DESIGN), None);
    first.remove_team_member(BOB)?;
    assert_eq!(first.visible_channel(BOB, DESIGN), None);
    assert_eq!(second.visible_channel(BOB, general), Some(Private));
    assert_eq!(second.visible_channel(BOB, design), Some(Standard));
    Ok(())
}

#[test]
fn foreign_tenant_cannot_use_matching_user_team_or_channel_ids() -> Result<(), Denial> {
    let mut team = policy()?;
    team.add_team_member(BOB, Member)?;
    team.grant_private(BOB, DESIGN)?;
    let foreign = User {
        tenant_id: 2,
        ..BOB
    };
    let other = Team {
        tenant_id: 2,
        ..TEAM
    };

    for room in [GENERAL, DESIGN] {
        let remote = Channel {
            team: other,
            ..room
        };
        assert_eq!(team.visible_channel(foreign, room), None);
        assert_eq!(team.visible_channel(BOB, remote), None);
        assert_eq!(
            team.grant_private(ALICE, remote),
            Err(Denial::UnavailableChannel)
        );
    }
    assert_eq!(
        team.add_team_member(foreign, Owner),
        Err(Denial::InvalidScope)
    );
    assert_eq!(
        team.grant_private(foreign, BUDGET),
        Err(Denial::InvalidScope)
    );
    assert_eq!(team.remove_team_member(foreign), Err(Denial::InvalidScope));
    assert_audience(&team, GENERAL, Standard, &[ALICE, BOB]);
    assert_audience(&team, DESIGN, Private, &[BOB]);
    assert_audience(&team, BUDGET, Private, &[]);
    Ok(())
}

#[test]
fn ambiguous_catalogs_and_grants_outside_the_private_catalog_are_rejected() -> Result<(), Denial> {
    for first in [Standard, Private] {
        for second in [Standard, Private] {
            assert!(matches!(
                ChannelMembershipPolicy::new(TEAM, ALICE, &[(DESIGN, first), (DESIGN, second)]),
                Err(Denial::DuplicateChannel)
            ));
        }
    }

    let mut team = policy()?;
    for room in [GENERAL, MISSING] {
        assert_eq!(
            team.grant_private(ALICE, room),
            Err(Denial::UnavailableChannel)
        );
    }
    assert_eq!(team.visible_channel(ALICE, GENERAL), Some(Standard));
    assert_eq!(team.visible_channel(ALICE, MISSING), None);
    assert_eq!(team.visible_channel(ALICE, DESIGN), None);
    team.grant_private(ALICE, DESIGN)?;
    assert_eq!(team.visible_channel(ALICE, DESIGN), Some(Private));
    Ok(())
}

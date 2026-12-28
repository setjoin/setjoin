//! H09 (#1191) freezes one team's dual writes before a two-reviewer cutover.

use setjoin_chat::channel_membership_policy::{
    Channel, ChannelKind, ChannelMembershipPolicy, Team, TeamRole, User,
};
use setjoin_contracts::ids::ActorId;

// Exercise the standalone gate without linking the two domain crates.
#[path = "../../approvals/src/team_freeze_gate.rs"]
mod team_freeze_gate;
use team_freeze_gate::{
    Approval, BatchState, Binding, GateError, TeamFreezeGate,
    Transition::{ApproveCutover, BeginReconciliation, Complete, Freeze, RollBack},
};

const BATCH: Binding = Binding {
    tenant_id: 12,
    batch_id: 31,
    manifest_sha256: [0x4a; 32],
    epoch: 7,
};

fn decisions(binding: Binding) -> [Approval; 2] {
    [81, 82].map(|id| Approval {
        approver: ActorId::new(id).expect("valid reviewer"),
        binding,
    })
}

#[test]
fn freeze_keeps_both_rosters_stable_until_target_takes_over() -> Result<(), GateError> {
    let team = Team {
        tenant_id: i64::try_from(BATCH.tenant_id).unwrap(),
        team_id: 42,
    };
    let owner = User {
        tenant_id: team.tenant_id,
        user_id: 1,
    };
    let member = User {
        user_id: 2,
        ..owner
    };
    let lobby = Channel {
        team,
        channel_id: 3,
    };
    let private = Channel {
        team,
        channel_id: 4,
    };
    let catalog = [
        (lobby, ChannelKind::Standard),
        (private, ChannelKind::Private),
    ];
    let mut source = ChannelMembershipPolicy::new(team, owner, &catalog).unwrap();
    let mut target = ChannelMembershipPolicy::new(team, owner, &catalog).unwrap();
    let mut gate = TeamFreezeGate::new(BATCH)?;
    assert_eq!(gate.state(), BatchState::Preparing);
    gate.with_dual_write(&BATCH, || {
        for roster in [&mut source, &mut target] {
            roster.add_team_member(member, TeamRole::Member).unwrap();
            roster.grant_private(member, private).unwrap();
        }
    })?;

    let pair = decisions(BATCH);
    for (step, expected) in [
        (Freeze, BatchState::Frozen),
        (BeginReconciliation, BatchState::Reconciling),
        (ApproveCutover(&pair), BatchState::ApprovedCutover),
        (Complete, BatchState::Completed),
    ] {
        gate.transition(&BATCH, step)?;
        assert_eq!(gate.state(), expected);
        assert_eq!(
            gate.with_dual_write(&BATCH, || {
                source.remove_team_member(member).unwrap();
                target.remove_team_member(member).unwrap();
            }),
            Err(GateError::DualWriteBlocked)
        );
        for roster in [&source, &target] {
            for (channel, kind) in catalog {
                assert_eq!(roster.visible_channel(member, channel), Some(kind));
            }
            assert_eq!(roster.visible_channel(owner, private), None);
        }
    }

    // Only the target receives the next roster change after completion.
    target.remove_team_member(member).unwrap();
    for (channel, kind) in catalog {
        assert_eq!(target.visible_channel(member, channel), None);
        assert_eq!(source.visible_channel(member, channel), Some(kind));
    }
    assert_eq!(
        gate.transition(&BATCH, RollBack),
        Err(GateError::InvalidTransition)
    );
    assert_eq!(gate.state(), BatchState::Completed);
    Ok(())
}

#[test]
fn foreign_or_changed_batch_cannot_write_freeze_or_supply_a_second_vote() -> Result<(), GateError> {
    let mut gate = TeamFreezeGate::new(BATCH)?;
    let mismatches = [
        (
            Binding {
                tenant_id: 13,
                ..BATCH
            },
            GateError::WrongBatch,
        ),
        (
            Binding {
                batch_id: 32,
                ..BATCH
            },
            GateError::WrongBatch,
        ),
        (Binding { epoch: 6, ..BATCH }, GateError::EpochMismatch),
        (
            Binding {
                manifest_sha256: [0x4b; 32],
                ..BATCH
            },
            GateError::ManifestDrift,
        ),
    ];
    let mut writes = 0;
    for (other, error) in mismatches {
        assert_eq!(gate.with_dual_write(&other, || writes += 1), Err(error));
        assert_eq!(gate.transition(&other, Freeze), Err(error));
        assert_eq!(gate.state(), BatchState::Preparing);
    }
    assert_eq!(writes, 0);
    gate.transition(&BATCH, Freeze)?;
    let pair = decisions(BATCH);
    assert_eq!(
        gate.transition(&BATCH, ApproveCutover(&pair)),
        Err(GateError::InvalidTransition)
    );
    gate.transition(&BATCH, BeginReconciliation)?;
    for (other, error) in mismatches {
        let mixed = [pair[0], decisions(other)[1]];
        assert_eq!(gate.transition(&BATCH, ApproveCutover(&mixed)), Err(error));
        assert_eq!(gate.state(), BatchState::Reconciling);
    }
    // Separate requests cannot accumulate votes. Even a valid pair must
    // be rejected if it arrives with an extra decision.
    let duplicate = [pair[0]; 2];
    let third = Approval {
        approver: ActorId::new(83).expect("valid reviewer"),
        binding: BATCH,
    };
    let extra = [pair[0], pair[1], third];
    for votes in [&pair[..1], &pair[1..], &duplicate[..], &extra[..]] {
        assert_eq!(
            gate.transition(&BATCH, ApproveCutover(votes)),
            Err(GateError::DualControlRequired)
        );
        assert_eq!(gate.state(), BatchState::Reconciling);
    }
    assert_eq!(
        gate.transition(&BATCH, Complete),
        Err(GateError::InvalidTransition)
    );
    gate.transition(&BATCH, ApproveCutover(&pair))?;
    for (other, error) in mismatches {
        assert_eq!(gate.transition(&other, Complete), Err(error));
        assert_eq!(gate.state(), BatchState::ApprovedCutover);
    }
    gate.transition(&BATCH, Complete)?;
    assert_eq!(gate.state(), BatchState::Completed);
    Ok(())
}

#[test]
fn rollback_seals_the_attempt_and_retry_needs_fresh_decisions() -> Result<(), GateError> {
    let mut gate = TeamFreezeGate::new(BATCH)?;
    let original = decisions(BATCH);
    gate.transition(&BATCH, Freeze)?;
    gate.transition(&BATCH, BeginReconciliation)?;
    gate.transition(&BATCH, ApproveCutover(&original))?;
    gate.transition(&BATCH, RollBack)?;
    assert_eq!(
        gate.with_dual_write(&BATCH, || ()),
        Err(GateError::DualWriteBlocked)
    );
    assert_eq!(
        gate.transition(&BATCH, Complete),
        Err(GateError::InvalidTransition)
    );
    assert_eq!(gate.state(), BatchState::RolledBack);

    let next = Binding {
        epoch: BATCH.epoch + 1,
        ..BATCH
    };
    let mut retry = TeamFreezeGate::new(next)?;
    retry.transition(&next, Freeze)?;
    retry.transition(&next, BeginReconciliation)?;
    assert_eq!(
        retry.transition(&next, ApproveCutover(&original)),
        Err(GateError::EpochMismatch)
    );
    assert_eq!(retry.state(), BatchState::Reconciling);
    retry.transition(&next, ApproveCutover(&decisions(next)))?;
    retry.transition(&next, Complete)?;
    assert_eq!(retry.state(), BatchState::Completed);
    Ok(())
}

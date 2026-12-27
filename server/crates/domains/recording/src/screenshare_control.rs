//! One serialized authority per live meeting. Supply authenticated actors and
//! a verified roster. Keep the original fence with queued commands and frames
//! through dispatch. A replacement authority must start above all prior epochs.
//! The host grants presentation. Only the active presenter may approve remote
//! control of their screen. The host and presenter can revoke either grant.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, MeetingId};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: MeetingId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fence {
    pub scope: Scope,
    pub session_epoch: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Presenting {
        presenter: ActorId,
    },
    ControlRequested {
        presenter: ActorId,
        requester: ActorId,
    },
    ControlGranted {
        presenter: ActorId,
        controller: ActorId,
    },
}

impl State {
    fn presenter(self) -> Option<ActorId> {
        match self {
            Self::Idle => None,
            Self::Presenting { presenter }
            | Self::ControlRequested { presenter, .. }
            | Self::ControlGranted { presenter, .. } => Some(presenter),
        }
    }

    fn control_parties(self) -> Option<(ActorId, ActorId)> {
        match self {
            Self::ControlRequested {
                presenter,
                requester,
            } => Some((presenter, requester)),
            Self::ControlGranted {
                presenter,
                controller,
            } => Some((presenter, controller)),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    GrantPresenter(ActorId),
    RequestControl,
    ApproveControl(ActorId),
    /// Also cancels or denies a pending request.
    RevokeControl,
    RevokePresenter,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ControlError {
    InvalidScope,
    StaleEpoch,
    UnknownParticipant,
    InvalidTransition,
    Forbidden,
    WrongRequester,
    EpochExhausted,
}

pub struct ScreenShareControl {
    fence: Fence,
    state: State,
    presentation_epoch: Option<u64>,
    control_epoch: Option<u64>,
    host: ActorId,
    participants: BTreeSet<ActorId>,
}

impl ScreenShareControl {
    /// The roster includes the host and can only shrink during this session.
    pub fn new(fence: Fence, host: ActorId, roster: &[ActorId]) -> Result<Self, ControlError> {
        if fence.scope.tenant_id <= 0 {
            return Err(ControlError::InvalidScope);
        }
        if !roster.contains(&host) {
            return Err(ControlError::UnknownParticipant);
        }
        Ok(Self {
            fence,
            state: State::Idle,
            presentation_epoch: None,
            control_epoch: None,
            host,
            participants: roster.iter().copied().collect(),
        })
    }

    pub fn state(&self) -> State {
        self.state
    }

    pub fn fence(&self) -> Fence {
        self.fence
    }

    fn check(&self, fence: Fence, actor: ActorId, earliest_epoch: u64) -> Result<(), ControlError> {
        if fence.scope != self.fence.scope {
            return Err(ControlError::InvalidScope);
        }
        if !(earliest_epoch..=self.fence.session_epoch).contains(&fence.session_epoch) {
            return Err(ControlError::StaleEpoch);
        }
        if !self.participants.contains(&actor) {
            return Err(ControlError::UnknownParticipant);
        }
        Ok(())
    }

    /// Every accepted action replaces the fence, including a new request for
    /// the same controller. Only the host can assign the single presenter.
    /// Revocations accept fences back to the start of the active presentation
    /// or control phase. Approval starts a new phase after the pending request.
    pub fn apply(
        &mut self,
        fence: Fence,
        actor: ActorId,
        action: Action,
    ) -> Result<Fence, ControlError> {
        let earliest_epoch = match action {
            Action::RevokePresenter => self.presentation_epoch,
            Action::RevokeControl => self.control_epoch,
            _ => None,
        }
        .unwrap_or(self.fence.session_epoch);
        self.check(fence, actor, earliest_epoch)?;
        let manages_share = actor == self.host || self.state.presenter() == Some(actor);
        let next = match (self.state, action) {
            (State::Idle, Action::GrantPresenter(presenter)) => {
                if actor != self.host {
                    return Err(ControlError::Forbidden);
                }
                if !self.participants.contains(&presenter) {
                    return Err(ControlError::UnknownParticipant);
                }
                State::Presenting { presenter }
            }
            (State::Presenting { presenter }, Action::RequestControl) => {
                if actor == presenter {
                    return Err(ControlError::Forbidden);
                }
                State::ControlRequested {
                    presenter,
                    requester: actor,
                }
            }
            (
                State::ControlRequested {
                    presenter,
                    requester,
                },
                Action::ApproveControl(target),
            ) => {
                if actor != presenter {
                    return Err(ControlError::Forbidden);
                }
                if target != requester {
                    return Err(ControlError::WrongRequester);
                }
                State::ControlGranted {
                    presenter,
                    controller: requester,
                }
            }
            (state, Action::RevokeControl) => {
                let (presenter, other) = state
                    .control_parties()
                    .ok_or(ControlError::InvalidTransition)?;
                if !manages_share && actor != other {
                    return Err(ControlError::Forbidden);
                }
                return self.advance(State::Presenting { presenter });
            }
            (_, Action::RevokePresenter) if self.state.presenter().is_some() => {
                if !manages_share {
                    return Err(ControlError::Forbidden);
                }
                return self.advance(State::Idle);
            }
            _ => return Err(ControlError::InvalidTransition),
        };

        // Reserve the last epoch for unconditional withdrawal.
        if self.fence.session_epoch >= u64::MAX - 1 {
            return Err(ControlError::EpochExhausted);
        }
        self.advance(next)
    }

    fn advance(&mut self, next: State) -> Result<Fence, ControlError> {
        let epoch = self
            .fence
            .session_epoch
            .checked_add(1)
            .ok_or(ControlError::EpochExhausted)?;
        let next = if epoch == u64::MAX { State::Idle } else { next };

        // Bystander departures change only the fence. Control transitions
        // leave the presentation intact, even when control changes hands.
        if self.state.presenter() != next.presenter() {
            self.presentation_epoch = next.presenter().map(|_| epoch);
        }
        if self.state != next {
            self.control_epoch = next.control_parties().map(|_| epoch);
        }
        self.fence.session_epoch = epoch;
        self.state = next;
        Ok(self.fence)
    }

    /// Trusted roster event. A concurrent grant cannot make a departure stale.
    /// Every departure fences queued frames, including a bystander's departure.
    pub fn participant_left(
        &mut self,
        scope: Scope,
        actor: ActorId,
    ) -> Result<Fence, ControlError> {
        if scope != self.fence.scope {
            return Err(ControlError::InvalidScope);
        }
        if !self.participants.contains(&actor) {
            return Err(ControlError::UnknownParticipant);
        }
        let next = match self.state.control_parties() {
            _ if self.state.presenter() == Some(actor) => State::Idle,
            Some((presenter, other)) if other == actor => State::Presenting { presenter },
            _ => self.state,
        };
        let fence = self.advance(next)?;
        self.participants.remove(&actor);
        Ok(fence)
    }

    /// Check at the point of use. Apply the input synchronously inside this
    /// borrow so revocation cannot interleave between validation and dispatch.
    pub fn apply_control_frame(
        &self,
        fence: Fence,
        actor: ActorId,
        dispatch: impl FnOnce(),
    ) -> Result<(), ControlError> {
        self.check(fence, actor, self.fence.session_epoch)?;
        match self.state {
            State::ControlGranted { controller, .. } if controller == actor => {
                dispatch();
                Ok(())
            }
            _ => Err(ControlError::Forbidden),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Action::*;
    use ControlError::*;

    fn actor(id: i64) -> ActorId {
        ActorId::new(id).unwrap()
    }

    fn initial() -> Fence {
        Fence {
            scope: Scope {
                tenant_id: 1,
                meeting_id: MeetingId::new(10).unwrap(),
            },
            session_epoch: 7,
        }
    }

    fn session(fence: Fence) -> ScreenShareControl {
        ScreenShareControl::new(fence, actor(1), &[actor(1), actor(2), actor(3), actor(4)]).unwrap()
    }

    fn grant(share: &mut ScreenShareControl) -> Fence {
        let presenter = actor(2);
        let presenting = share
            .apply(share.fence(), actor(1), GrantPresenter(presenter))
            .unwrap();
        let requested = share.apply(presenting, actor(3), RequestControl).unwrap();
        share
            .apply(requested, presenter, ApproveControl(actor(3)))
            .unwrap()
    }

    fn denied(share: &ScreenShareControl, fence: Fence, sender: ActorId, error: ControlError) {
        let mut dispatched = false;
        assert_eq!(
            share.apply_control_frame(fence, sender, || dispatched = true),
            Err(error)
        );
        assert!(!dispatched);
    }

    #[test]
    fn only_host_assigns_a_single_active_presenter() {
        let mut share = session(initial());
        let host = actor(1);
        let presenter = actor(2);
        let guest = actor(3);
        assert_eq!(
            share.apply(initial(), guest, RequestControl),
            Err(InvalidTransition)
        );
        assert_eq!(
            share.apply(initial(), guest, GrantPresenter(guest)),
            Err(Forbidden)
        );
        assert_eq!(
            share.apply(initial(), host, GrantPresenter(actor(5))),
            Err(UnknownParticipant)
        );
        let live = share
            .apply(initial(), host, GrantPresenter(presenter))
            .unwrap();
        assert_eq!(
            share.apply(live, host, GrantPresenter(guest)),
            Err(InvalidTransition)
        );
        assert_eq!(share.apply(live, presenter, RequestControl), Err(Forbidden));
        assert_eq!(share.apply(live, guest, RevokePresenter), Err(Forbidden));
        assert_eq!(
            share.apply(live, host, ApproveControl(guest)),
            Err(InvalidTransition)
        );
        assert_eq!(share.state(), State::Presenting { presenter });
        assert_eq!(share.fence(), live);
    }

    #[test]
    fn only_the_presenter_can_approve_the_exact_pending_request() {
        let host = actor(1);
        let guest = actor(3);
        for presenter in [actor(2), host] {
            let mut share = session(initial());
            let live = share
                .apply(initial(), host, GrantPresenter(presenter))
                .unwrap();
            let pending = share.apply(live, guest, RequestControl).unwrap();
            if host != presenter {
                assert_eq!(
                    share.apply(pending, host, ApproveControl(guest)),
                    Err(Forbidden)
                );
                assert_eq!(share.fence(), pending);
            }
            denied(&share, pending, guest, Forbidden);
            assert_eq!(
                share.apply(pending, guest, ApproveControl(guest)),
                Err(Forbidden)
            );
            assert_eq!(
                share.apply(pending, actor(4), ApproveControl(guest)),
                Err(Forbidden)
            );
            assert_eq!(
                share.apply(pending, presenter, ApproveControl(actor(4))),
                Err(WrongRequester)
            );
            assert_eq!(
                share.apply(pending, actor(4), RequestControl),
                Err(InvalidTransition)
            );
            assert_eq!(
                share.state(),
                State::ControlRequested {
                    presenter,
                    requester: guest
                }
            );

            let active = share
                .apply(pending, presenter, ApproveControl(guest))
                .unwrap();
            assert_eq!(
                share.state(),
                State::ControlGranted {
                    presenter,
                    controller: guest
                }
            );
            assert!(initial().session_epoch < live.session_epoch);
            assert!(live.session_epoch < pending.session_epoch);
            assert!(pending.session_epoch < active.session_epoch);
            assert_eq!(
                share.apply(active, actor(4), RequestControl),
                Err(InvalidTransition)
            );
            assert_eq!(share.apply(active, actor(4), RevokeControl), Err(Forbidden));
            denied(&share, pending, guest, StaleEpoch);
            for sender in [host, actor(2), actor(4)] {
                denied(&share, active, sender, Forbidden);
            }
            let mut count = 0;
            share
                .apply_control_frame(active, guest, || count += 1)
                .unwrap();
            assert_eq!(count, 1);
        }
    }

    #[test]
    fn queued_control_revocation_survives_bystander_departure_in_either_phase() {
        let host = actor(1);
        let presenter = actor(2);
        let guest = actor(3);
        for approved in [false, true] {
            let mut share = session(initial());
            let live = share
                .apply(initial(), host, GrantPresenter(presenter))
                .unwrap();
            let pending = share.apply(live, guest, RequestControl).unwrap();
            let queued = if approved {
                share
                    .apply(pending, presenter, ApproveControl(guest))
                    .unwrap()
            } else {
                pending
            };
            let current = share.participant_left(queued.scope, actor(4)).unwrap();
            denied(&share, queued, guest, StaleEpoch);
            if !approved {
                assert_eq!(
                    share.apply(queued, presenter, ApproveControl(guest)),
                    Err(StaleEpoch)
                );
            }
            let revoked = share.apply(queued, host, RevokeControl).unwrap();
            assert!(revoked.session_epoch > current.session_epoch);
            assert_eq!(share.state(), State::Presenting { presenter });
            denied(&share, revoked, guest, Forbidden);
        }
    }

    #[test]
    fn queued_presenter_revocation_survives_departure_and_control_churn() {
        let host = actor(1);
        let presenter = actor(2);
        let guest = actor(3);
        for manager in [host, presenter] {
            let mut share = session(initial());
            let queued = share
                .apply(initial(), host, GrantPresenter(presenter))
                .unwrap();
            share.participant_left(queued.scope, actor(4)).unwrap();
            for _ in 0..3 {
                let pending = share.apply(share.fence(), guest, RequestControl).unwrap();
                share.apply(pending, guest, RevokeControl).unwrap();
            }
            let pending = share.apply(share.fence(), guest, RequestControl).unwrap();
            let active = share
                .apply(pending, presenter, ApproveControl(guest))
                .unwrap();
            assert_eq!(share.apply(queued, guest, RevokePresenter), Err(Forbidden));
            let idle = share.apply(queued, manager, RevokePresenter).unwrap();
            assert!(idle.session_epoch > active.session_epoch);
            assert_eq!(share.state(), State::Idle);
            denied(&share, active, guest, StaleEpoch);
        }
    }

    #[test]
    fn future_fences_cannot_revoke_either_grant() {
        let mut share = session(initial());
        let active = grant(&mut share);
        let future = Fence {
            session_epoch: active.session_epoch + 1,
            ..active
        };
        for action in [RevokeControl, RevokePresenter] {
            assert_eq!(share.apply(future, actor(1), action), Err(StaleEpoch));
        }
        assert_eq!(share.fence(), active);
        assert_eq!(share.apply_control_frame(active, actor(3), || {}), Ok(()));
    }

    #[test]
    fn cancelled_request_cannot_authorize_a_later_request_from_the_same_actor() {
        let mut share = session(initial());
        let host = actor(1);
        let guest = actor(3);
        let live = share
            .apply(initial(), host, GrantPresenter(actor(2)))
            .unwrap();
        let first = share.apply(live, guest, RequestControl).unwrap();
        let cancelled = share.apply(first, guest, RevokeControl).unwrap();
        let second = share.apply(cancelled, guest, RequestControl).unwrap();
        assert_eq!(
            share.apply(first, actor(2), ApproveControl(guest)),
            Err(StaleEpoch)
        );
        assert_eq!(share.apply(first, host, RevokeControl), Err(StaleEpoch));
        denied(&share, second, guest, Forbidden);
        assert_eq!(share.fence(), second);
    }

    #[test]
    fn revoked_controller_frames_never_dispatch_even_after_regrant() {
        let mut share = session(initial());
        let presenter = actor(2);
        let guest = actor(3);
        let old = grant(&mut share);
        let live = share.apply(old, presenter, RevokeControl).unwrap();
        assert!(live.session_epoch > old.session_epoch);
        assert_eq!(share.state(), State::Presenting { presenter });
        denied(&share, old, guest, StaleEpoch);
        denied(&share, live, guest, Forbidden);
        let pending = share.apply(live, guest, RequestControl).unwrap();
        let new = share
            .apply(pending, presenter, ApproveControl(guest))
            .unwrap();
        assert_eq!(share.apply(old, presenter, RevokeControl), Err(StaleEpoch));
        assert_eq!(
            share.apply(pending, presenter, RevokeControl),
            Err(StaleEpoch)
        );
        assert_eq!(share.fence(), new);
        denied(&share, old, guest, StaleEpoch);
        assert_eq!(share.apply_control_frame(new, guest, || {}), Ok(()));
    }

    #[test]
    fn switching_controllers_requires_release_and_fresh_approval() {
        let mut share = session(initial());
        let host = actor(1);
        let presenter = actor(2);
        let guest = actor(3);
        let first = grant(&mut share);
        assert_eq!(
            share.apply(first, host, RequestControl),
            Err(InvalidTransition)
        );
        let live = share.apply(first, guest, RevokeControl).unwrap();
        let pending = share.apply(live, host, RequestControl).unwrap();
        assert_eq!(
            share.apply(pending, host, ApproveControl(host)),
            Err(Forbidden)
        );
        let second = share
            .apply(pending, presenter, ApproveControl(host))
            .unwrap();
        denied(&share, first, guest, StaleEpoch);
        denied(&share, second, guest, Forbidden);
        assert_eq!(share.apply_control_frame(second, host, || {}), Ok(()));
    }

    #[test]
    fn revoking_presenter_ends_both_grants_before_restart() {
        let mut share = session(initial());
        let old = grant(&mut share);
        let idle = share.apply(old, actor(1), RevokePresenter).unwrap();
        assert!(idle.session_epoch > old.session_epoch);
        assert_eq!(share.state(), State::Idle);
        denied(&share, old, actor(3), StaleEpoch);
        denied(&share, idle, actor(3), Forbidden);
        let new = grant(&mut share);
        denied(&share, old, actor(3), StaleEpoch);
        assert_eq!(share.apply(old, actor(1), RevokePresenter), Err(StaleEpoch));
        assert_eq!(share.fence(), new);
    }

    #[test]
    fn every_departure_fences_frames_and_removes_the_departing_actor() {
        for leaving in [actor(1), actor(2), actor(3), actor(4)] {
            let mut share = session(initial());
            let active = grant(&mut share);
            let prior = share.state();
            let current = share.participant_left(active.scope, leaving).unwrap();
            assert!(current.session_epoch > active.session_epoch);
            denied(&share, active, actor(3), StaleEpoch);
            assert_eq!(
                share.apply(current, leaving, RequestControl),
                Err(UnknownParticipant)
            );
            match leaving.get() {
                2 => {
                    assert_eq!(share.state(), State::Idle);
                    denied(&share, current, actor(3), Forbidden);
                    assert_eq!(
                        share.apply(current, actor(1), GrantPresenter(leaving)),
                        Err(UnknownParticipant)
                    );
                }
                3 => {
                    assert_eq!(
                        share.state(),
                        State::Presenting {
                            presenter: actor(2)
                        }
                    );
                    denied(&share, current, leaving, UnknownParticipant);
                }
                _ => assert_eq!(share.state(), prior),
            }
        }
    }

    #[test]
    fn requester_departure_cancels_pending_approval() {
        let mut share = session(initial());
        let host = actor(1);
        let guest = actor(3);
        let live = share
            .apply(initial(), host, GrantPresenter(actor(2)))
            .unwrap();
        let pending = share.apply(live, guest, RequestControl).unwrap();
        let current = share.participant_left(live.scope, guest).unwrap();
        assert_eq!(
            share.apply(pending, actor(2), ApproveControl(guest)),
            Err(StaleEpoch)
        );
        assert_eq!(
            share.apply(current, actor(2), ApproveControl(guest)),
            Err(InvalidTransition)
        );
    }

    #[test]
    fn identical_actors_and_epochs_cannot_cross_tenants_or_meetings() {
        let mut share = session(initial());
        let active = grant(&mut share);
        for scope in [
            Scope {
                tenant_id: 2,
                ..active.scope
            },
            Scope {
                meeting_id: MeetingId::new(11).unwrap(),
                ..active.scope
            },
        ] {
            let mut other = session(Fence { scope, ..initial() });
            let foreign = grant(&mut other);
            assert_eq!(active.session_epoch, foreign.session_epoch);
            denied(&share, foreign, actor(3), InvalidScope);
            assert_eq!(
                share.apply(foreign, actor(1), RevokePresenter),
                Err(InvalidScope)
            );
            assert_eq!(share.participant_left(scope, actor(2)), Err(InvalidScope));
            assert_eq!(share.apply_control_frame(active, actor(3), || {}), Ok(()));
        }
    }

    #[test]
    fn final_epoch_is_reserved_for_revocation_and_never_wraps() {
        let mut share = session(Fence {
            session_epoch: u64::MAX - 4,
            ..initial()
        });
        let active = grant(&mut share);
        let terminal = share.apply(active, actor(1), RevokeControl).unwrap();
        assert_eq!(terminal.session_epoch, u64::MAX);
        assert_eq!(share.state(), State::Idle);
        denied(&share, active, actor(3), StaleEpoch);
        assert_eq!(
            share.apply(terminal, actor(1), GrantPresenter(actor(2))),
            Err(EpochExhausted)
        );
    }
}

//! One in-memory guard per meeting, room and poll. Serialize operations with
//! committed admission and role changes. Supply fresh verified facts on every
//! call, never request-supplied roles, identities or guest permissions. Bind
//! reconnects to the same principal and never reuse a poll ID in this scope.
//! Retire the guard on meeting end or loss of authority. No I/O or persistence.
#![forbid(unsafe_code)]

use super::rtc_session_policy::{Identity, Role, RoomId};
use std::collections::BTreeSet;

pub const MAX_TITLE_BYTES: usize = 256;
pub const MAX_OPTION_BYTES: usize = 128;
pub const MAX_OPTIONS: usize = 10;
pub const MAX_VOTERS: usize = 256;
pub const ANONYMITY_K: usize = 3;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub meeting_id: i64,
    pub room: RoomId,
    pub poll_id: u64,
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub enum GuestAccess {
    #[default]
    Denied,
    ViewOnly,
    Vote,
}

/// The current host ID comes from the meeting roster independently of the
/// caller's role. Active requires live admission and entitlement in this room.
#[derive(Clone, Copy)]
pub struct Participant {
    pub scope: Scope,
    pub identity: Identity,
    pub role: Role,
    pub host_user_id: i64,
    pub active: bool,
    pub guest_access: GuestAccess,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Privacy {
    #[default]
    Anonymous,
    Standard,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    InvalidTitle,
    InvalidOptions,
    InvalidChoice,
    Capacity,
    Closed,
    StillOpen,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Vote {
    Recorded,
    AlreadyVoted,
}

/// Only the final published projection can carry counts, in option order.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State<'a> {
    Open,
    Closed,
    Suppressed,
    Published(&'a [usize]),
}

/// Aggregate projection only. Neither views nor vote receipts carry voter IDs.
pub struct PollView<'a> {
    pub title: &'a str,
    pub options: &'a [String],
    pub privacy: Privacy,
    pub state: State<'a>,
}

enum Action {
    Manage,
    Vote,
    View,
}

impl Participant {
    fn authorize(self, scope: Scope, action: Action) -> Result<(), Denial> {
        if self.scope != scope || !self.active || self.host_user_id <= 0 {
            return Err(Denial::Forbidden);
        }
        if self.identity == Identity::User(self.host_user_id) {
            return (self.role == Role::Host)
                .then_some(())
                .ok_or(Denial::Forbidden);
        }
        let allowed = match (self.identity, self.role) {
            (Identity::User(1..), Role::Member) => matches!(action, Action::Vote | Action::View),
            (Identity::User(1..), Role::GuestAccount)
            | (Identity::Guest(1..), Role::PublicGuest) => match action {
                Action::Manage => false,
                Action::Vote => self.guest_access == GuestAccess::Vote,
                Action::View => {
                    matches!(self.guest_access, GuestAccess::ViewOnly | GuestAccess::Vote)
                }
            },
            _ => false,
        };
        allowed.then_some(()).ok_or(Denial::Forbidden)
    }
}

enum Phase {
    Open {
        // The guard's immutable scope supplies the poll ID for every key.
        voters: BTreeSet<Identity>,
        counts: Vec<usize>,
    },
    // Closing discards all identities and any suppressed tally.
    Closed(Option<Vec<usize>>),
    Published(Option<Vec<usize>>),
}

// Keep participation separate from counts. Neither the guard nor the caller
// facts implement Debug, and no per-voter choice or vote history is retained.
pub struct LivePollGuard {
    scope: Scope,
    title: String,
    options: Vec<String>,
    privacy: Privacy,
    phase: Phase,
}

fn label(raw: &str, limit: usize) -> Option<&str> {
    if raw.len() > limit
        || raw.chars().any(|c| {
            c.is_control()
                || matches!(
                    c,
                    '\u{ad}' | '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}'
                )
        })
    {
        return None;
    }
    let trimmed = raw.trim();
    crate::has_visible_text(trimmed).then_some(trimmed)
}

impl LivePollGuard {
    /// Bound raw UTF-8 before trimming and reject duplicate labels under
    /// Unicode lowercase comparison. Privacy is immutable once voting opens.
    pub fn create(
        host: Participant,
        title: &str,
        options: &[&str],
        privacy: Privacy,
    ) -> Result<Self, Denial> {
        let scope = host.scope;
        if scope.meeting_id <= 0 || scope.room == 0 || scope.poll_id == 0 {
            return Err(Denial::InvalidScope);
        }
        host.authorize(scope, Action::Manage)?;
        let title = label(title, MAX_TITLE_BYTES).ok_or(Denial::InvalidTitle)?;
        if !(2..=MAX_OPTIONS).contains(&options.len()) {
            return Err(Denial::InvalidOptions);
        }
        let mut labels: Vec<String> = Vec::with_capacity(options.len());
        for raw in options {
            let text = label(raw, MAX_OPTION_BYTES).ok_or(Denial::InvalidOptions)?;
            if labels.iter().any(|prior| {
                prior
                    .chars()
                    .flat_map(char::to_lowercase)
                    .eq(text.chars().flat_map(char::to_lowercase))
            }) {
                return Err(Denial::InvalidOptions);
            }
            labels.push(text.to_owned());
        }
        Ok(Self {
            scope,
            title: title.to_owned(),
            options: labels,
            privacy,
            phase: Phase::Open {
                voters: BTreeSet::new(),
                counts: vec![0; options.len()],
            },
        })
    }

    /// Zero-based choice. The first valid vote wins. Every subsequent valid
    /// choice gets the same no-op receipt so retries cannot probe the ballot.
    pub fn vote(&mut self, actor: Participant, choice: usize) -> Result<Vote, Denial> {
        actor.authorize(self.scope, Action::Vote)?;
        let Phase::Open { voters, counts } = &mut self.phase else {
            return Err(Denial::Closed);
        };
        let count = counts.get_mut(choice).ok_or(Denial::InvalidChoice)?;
        if voters.contains(&actor.identity) {
            return Ok(Vote::AlreadyVoted);
        }
        if voters.len() >= MAX_VOTERS {
            return Err(Denial::Capacity);
        }
        let next = count.checked_add(1).ok_or(Denial::Capacity)?;
        voters.insert(actor.identity);
        *count = next;
        Ok(Vote::Recorded)
    }

    /// Drop the entire participation set immediately, including on small polls.
    /// A retry after publication cannot roll the poll back to unpublished.
    pub fn close(&mut self, actor: Participant) -> Result<(), Denial> {
        actor.authorize(self.scope, Action::Manage)?;
        if let Phase::Open { counts, .. } = &mut self.phase {
            let tally = if self.privacy == Privacy::Anonymous && Self::suppress_tally(counts) {
                None
            } else {
                Some(std::mem::take(counts))
            };
            self.phase = Phase::Closed(tally);
        }
        Ok(())
    }

    pub fn publish(&mut self, actor: Participant) -> Result<(), Denial> {
        actor.authorize(self.scope, Action::Manage)?;
        match &mut self.phase {
            Phase::Open { .. } => return Err(Denial::StillOpen),
            Phase::Closed(tally) => self.phase = Phase::Published(tally.take()),
            Phase::Published(_) => {}
        }
        Ok(())
    }

    // Withhold turnout and every option if any nonempty group is too small.
    // Otherwise a suppressed count could be recovered by subtraction.
    fn suppress_tally(counts: &[usize]) -> bool {
        counts
            .iter()
            .copied()
            .filter(|&n| n > 0)
            .min()
            .is_none_or(|n| n < ANONYMITY_K)
    }

    /// Even the host gets no preview or individual ballots.
    pub fn view(&self, actor: Participant) -> Result<PollView<'_>, Denial> {
        actor.authorize(self.scope, Action::View)?;
        let state = match &self.phase {
            Phase::Open { .. } => State::Open,
            Phase::Closed(_) => State::Closed,
            Phase::Published(None) => State::Suppressed,
            Phase::Published(Some(counts)) => State::Published(counts),
        };
        Ok(PollView {
            title: &self.title,
            options: &self.options,
            privacy: self.privacy,
            state,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        meeting_id: 7,
        room: 8,
        poll_id: 9,
    };
    const HOST: Participant = Participant {
        scope: SCOPE,
        identity: Identity::User(1),
        role: Role::Host,
        host_user_id: 1,
        active: true,
        guest_access: GuestAccess::Denied,
    };
    const OPTIONS: &[&str] = &["Yes", "No"];

    fn member(id: i64) -> Participant {
        Participant {
            identity: Identity::User(id),
            role: Role::Member,
            ..HOST
        }
    }

    fn poll(privacy: Privacy) -> Result<LivePollGuard, Denial> {
        LivePollGuard::create(HOST, "Ready?", OPTIONS, privacy)
    }

    #[test]
    fn validates_raw_bytes_and_preserves_trimmed_option_order() -> Result<(), Denial> {
        let title = "é".repeat(MAX_TITLE_BYTES / 2);
        let option = "é".repeat(MAX_OPTION_BYTES / 2);
        let poll = LivePollGuard::create(HOST, &title, &[" 是 ", &option], Privacy::Anonymous)?;
        let view = poll.view(HOST)?;
        assert_eq!(view.title, title);
        assert_eq!(view.options, &["是", option.as_str()]);
        assert_eq!(view.privacy, Privacy::Anonymous);
        assert_eq!(view.state, State::Open);
        let mut options = vec!["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
        assert_eq!(options.len(), MAX_OPTIONS);
        let create = |choices: &[&str]| {
            LivePollGuard::create(HOST, "Title", choices, Privacy::Anonymous).err()
        };
        assert_eq!(create(&options), None);
        options.push("10");
        for choices in [&[][..], &["one"], &options, &["Ä", " ä "], &["Yes", "YES"]] {
            assert_eq!(create(choices), Some(Denial::InvalidOptions));
        }
        assert_eq!(
            create(&["a", &format!("{option} ")]),
            Some(Denial::InvalidOptions)
        );
        assert_eq!(
            LivePollGuard::create(HOST, &format!(" {title}"), OPTIONS, Privacy::Standard).err(),
            Some(Denial::InvalidTitle)
        );
        Ok(())
    }

    #[test]
    fn rejects_invisible_labels_and_controls_even_at_edges() {
        for raw in [
            "",
            " \u{3000}",
            "\u{200d}",
            "\u{034f}",
            "\u{2800} \u{fe0f}",
            "\u{fe0f}",
            "\nabc",
            "a\0b",
            "a\u{202e}",
            "\u{2066}a",
            "a\u{200b}",
        ] {
            assert_eq!(
                LivePollGuard::create(HOST, raw, OPTIONS, Privacy::Anonymous).err(),
                Some(Denial::InvalidTitle)
            );
            assert_eq!(
                LivePollGuard::create(HOST, "Title", &["Yes", raw], Privacy::Anonymous).err(),
                Some(Denial::InvalidOptions)
            );
        }
        assert_eq!(label("❤\u{fe0f}", MAX_OPTION_BYTES), Some("❤\u{fe0f}"));
    }

    #[test]
    fn wrong_scope_inactive_and_mismatched_roles_fail_closed() -> Result<(), Denial> {
        for scope in [
            Scope {
                meeting_id: -1,
                ..SCOPE
            },
            Scope { room: 0, ..SCOPE },
            Scope {
                poll_id: 0,
                ..SCOPE
            },
        ] {
            assert_eq!(
                LivePollGuard::create(
                    Participant { scope, ..HOST },
                    "Title",
                    OPTIONS,
                    Privacy::Anonymous
                )
                .err(),
                Some(Denial::InvalidScope)
            );
        }
        let mut poll = poll(Privacy::Anonymous)?;
        for actor in [
            Participant {
                scope: Scope {
                    meeting_id: 2,
                    ..SCOPE
                },
                ..HOST
            },
            Participant {
                scope: Scope { room: 2, ..SCOPE },
                ..HOST
            },
            Participant {
                scope: Scope {
                    poll_id: 2,
                    ..SCOPE
                },
                ..HOST
            },
            Participant {
                active: false,
                ..HOST
            },
            Participant {
                host_user_id: 0,
                ..HOST
            },
            Participant {
                identity: Identity::User(2),
                ..HOST
            },
            Participant {
                identity: Identity::Guest(1),
                ..HOST
            },
            Participant {
                role: Role::GuestAccount,
                guest_access: GuestAccess::Vote,
                ..HOST
            },
            Participant {
                role: Role::PublicGuest,
                guest_access: GuestAccess::Vote,
                ..member(2)
            },
            member(0),
        ] {
            assert_eq!(poll.view(actor).err(), Some(Denial::Forbidden));
            assert_eq!(poll.vote(actor, 0), Err(Denial::Forbidden));
            assert_eq!(poll.close(actor), Err(Denial::Forbidden));
            assert_eq!(poll.publish(actor), Err(Denial::Forbidden));
        }
        assert_eq!(poll.view(HOST)?.state, State::Open);
        Ok(())
    }

    #[test]
    fn guest_grants_are_live_and_never_grant_management() -> Result<(), Denial> {
        let mut poll = poll(Privacy::Standard)?;
        let account = Participant {
            role: Role::GuestAccount,
            ..member(2)
        };
        let public = Participant {
            role: Role::PublicGuest,
            identity: Identity::Guest(2),
            ..HOST
        };
        for guest in [account, public] {
            assert_eq!(poll.view(guest).err(), Some(Denial::Forbidden));
            assert_eq!(poll.vote(guest, 0), Err(Denial::Forbidden));
            let reader = Participant {
                guest_access: GuestAccess::ViewOnly,
                ..guest
            };
            assert_eq!(poll.view(reader)?.state, State::Open);
            assert_eq!(poll.vote(reader, 0), Err(Denial::Forbidden));
            let voter = Participant {
                guest_access: GuestAccess::Vote,
                ..guest
            };
            assert_eq!(
                LivePollGuard::create(voter, "Title", OPTIONS, Privacy::Standard).err(),
                Some(Denial::Forbidden)
            );
            assert_eq!(poll.close(voter), Err(Denial::Forbidden));
            assert_eq!(poll.vote(voter, 0), Ok(Vote::Recorded));
            assert_eq!(poll.vote(guest, 0), Err(Denial::Forbidden));
        }
        // A guest account upgraded to a member is still the same user.
        assert_eq!(poll.vote(member(2), 1), Ok(Vote::AlreadyVoted));
        poll.close(HOST)?;
        for guest in [account, public] {
            let voter = Participant {
                guest_access: GuestAccess::Vote,
                ..guest
            };
            assert_eq!(poll.publish(voter), Err(Denial::Forbidden));
        }
        poll.publish(HOST)?;
        assert_eq!(poll.view(public).err(), Some(Denial::Forbidden));
        assert_eq!(poll.view(HOST)?.state, State::Published(&[2, 0]));
        Ok(())
    }

    #[test]
    fn only_the_current_host_can_manage_a_poll() -> Result<(), Denial> {
        let member = member(2);
        assert_eq!(
            LivePollGuard::create(member, "Title", OPTIONS, Privacy::Standard).err(),
            Some(Denial::Forbidden)
        );
        let mut poll = poll(Privacy::Standard)?;
        assert_eq!(poll.publish(HOST), Err(Denial::StillOpen));
        assert_eq!(poll.close(member), Err(Denial::Forbidden));
        let successor = Participant {
            role: Role::Host,
            host_user_id: 2,
            ..member
        };
        let former = Participant {
            host_user_id: 2,
            ..HOST
        };
        assert_eq!(poll.close(former), Err(Denial::Forbidden));
        poll.close(successor)?;
        assert_eq!(poll.publish(former), Err(Denial::Forbidden));
        poll.publish(successor)?;
        assert_eq!(poll.view(successor)?.state, State::Published(&[0, 0]));
        Ok(())
    }

    #[test]
    fn first_valid_vote_wins_and_close_locks_even_retries() -> Result<(), Denial> {
        let mut poll = poll(Privacy::Standard)?;
        let actor = member(2);
        for invalid in [OPTIONS.len(), usize::MAX] {
            assert_eq!(poll.vote(actor, invalid), Err(Denial::InvalidChoice));
        }
        assert_eq!(poll.vote(actor, 1), Ok(Vote::Recorded));
        for choice in [1, 0] {
            assert_eq!(poll.vote(actor, choice), Ok(Vote::AlreadyVoted));
        }
        assert_eq!(poll.view(HOST)?.state, State::Open);
        poll.close(HOST)?;
        assert!(matches!(poll.phase, Phase::Closed(Some(_))));
        assert_eq!(poll.view(HOST)?.state, State::Closed);
        assert_eq!(poll.vote(actor, 1), Err(Denial::Closed));
        assert_eq!(poll.vote(HOST, 0), Err(Denial::Closed));
        poll.publish(HOST)?;
        poll.close(HOST)?;
        poll.publish(HOST)?;
        assert_eq!(poll.vote(member(3), 0), Err(Denial::Closed));
        assert_eq!(poll.view(actor)?.state, State::Published(&[0, 1]));
        Ok(())
    }

    #[test]
    fn a_voter_has_one_independent_ballot_per_poll() -> Result<(), Denial> {
        let mut first = poll(Privacy::Standard)?;
        let other_host = Participant {
            scope: Scope {
                poll_id: SCOPE.poll_id + 1,
                ..SCOPE
            },
            ..HOST
        };
        let mut second = LivePollGuard::create(other_host, "Ready?", OPTIONS, Privacy::Standard)?;
        let voter = member(2);
        let other_voter = Participant {
            scope: other_host.scope,
            ..voter
        };
        assert_eq!(first.vote(voter, 0), Ok(Vote::Recorded));
        assert_eq!(second.vote(voter, 1), Err(Denial::Forbidden));
        assert_eq!(second.vote(other_voter, 1), Ok(Vote::Recorded));
        assert_eq!(first.vote(voter, 1), Ok(Vote::AlreadyVoted));
        assert_eq!(second.vote(other_voter, 0), Ok(Vote::AlreadyVoted));
        first.close(HOST)?;
        second.close(other_host)?;
        first.publish(HOST)?;
        second.publish(other_host)?;
        assert_eq!(first.view(HOST)?.state, State::Published(&[1, 0]));
        assert_eq!(second.view(other_host)?.state, State::Published(&[0, 1]));
        Ok(())
    }

    #[test]
    fn anonymous_close_keeps_only_publishable_counts_and_denies_all_votes() -> Result<(), Denial> {
        let mut poll = poll(Privacy::Anonymous)?;
        for id in (1001..).take(ANONYMITY_K) {
            assert_eq!(poll.vote(member(id), 0), Ok(Vote::Recorded));
        }
        poll.close(HOST)?;
        assert_eq!(poll.vote(member(1001), 1), Err(Denial::Closed));
        assert_eq!(poll.vote(member(2), usize::MAX), Err(Denial::Closed));
        poll.publish(HOST)?;
        assert_eq!(poll.vote(member(2), 0), Err(Denial::Closed));
        for viewer in [HOST, member(1001), member(2)] {
            // Exhaustive destructuring makes additions to this projection explicit.
            let PollView {
                title,
                options,
                privacy,
                state,
            } = poll.view(viewer)?;
            assert_eq!(title, "Ready?");
            assert_eq!(options, OPTIONS);
            assert_eq!(privacy, Privacy::Anonymous);
            assert_eq!(state, State::Published(&[ANONYMITY_K, 0]));
        }
        Ok(())
    }

    #[test]
    fn anonymous_publication_suppresses_small_groups_and_turnout() -> Result<(), Denial> {
        for choices in [
            &[][..],
            &[0],
            &[0, 0],
            &[0, 0, 1],
            &[1, 1, 1, 0],
            &[0, 0, 0, 1, 1],
        ] {
            let mut poll = poll(Privacy::default())?;
            for (id, &choice) in (2..).zip(choices) {
                let actor = member(id);
                poll.vote(actor, choice)?;
                assert_eq!(poll.vote(actor, 0), Ok(Vote::AlreadyVoted));
            }
            assert_eq!(poll.view(HOST)?.state, State::Open);
            poll.close(HOST)?;
            assert!(matches!(poll.phase, Phase::Closed(None)));
            assert_eq!(poll.view(HOST)?.state, State::Closed);
            poll.publish(HOST)?;
            for viewer in [HOST, member(2)] {
                assert_eq!(poll.view(viewer)?.state, State::Suppressed);
            }
        }
        Ok(())
    }

    #[test]
    fn only_distinct_participants_can_reach_the_threshold() -> Result<(), Denial> {
        let mut poll = poll(Privacy::Anonymous)?;
        for actor in [HOST, member(2), member(3)] {
            assert_eq!(poll.vote(actor, 1), Ok(Vote::Recorded));
            assert_eq!(poll.vote(actor, 1), Ok(Vote::AlreadyVoted));
        }
        poll.close(HOST)?;
        poll.publish(HOST)?;
        assert_eq!(poll.view(HOST)?.state, State::Published(&[0, ANONYMITY_K]));
        Ok(())
    }

    #[test]
    fn anonymous_counts_are_released_at_k_in_option_order() -> Result<(), Denial> {
        let mut poll = LivePollGuard::create(HOST, "Choose", &["A", "B", "C"], Privacy::Anonymous)?;
        for (id, choice) in (2..).zip([0, 2, 0, 2, 2, 0, 2]) {
            poll.vote(member(id), choice)?;
        }
        poll.close(HOST)?;
        poll.publish(HOST)?;
        assert_eq!(poll.view(member(2))?.state, State::Published(&[3, 0, 4]));
        Ok(())
    }

    #[test]
    fn capacity_does_not_evict_voters_or_count_failed_votes() -> Result<(), Denial> {
        let mut poll = poll(Privacy::Anonymous)?;
        for id in (2..).take(MAX_VOTERS) {
            assert_eq!(poll.vote(member(id), 0), Ok(Vote::Recorded));
        }
        assert_eq!(poll.vote(HOST, 1), Err(Denial::Capacity));
        assert_eq!(poll.vote(member(2), 1), Ok(Vote::AlreadyVoted));
        poll.close(HOST)?;
        poll.publish(HOST)?;
        assert_eq!(poll.view(HOST)?.state, State::Published(&[MAX_VOTERS, 0]));
        Ok(())
    }
}

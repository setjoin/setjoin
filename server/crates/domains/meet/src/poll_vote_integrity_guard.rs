//! One in-memory guard per tenant, meeting and poll. Serialize commands with
//! committed membership and host changes. Supply fresh server facts on every
//! call, including retries. Keep the same guard and principal across reconnects.
//! Retire it on meeting end or loss of authority. Never reuse a poll ID.
#![forbid(unsafe_code)]

pub use super::live_poll_guard::{
    GuestAccess, Privacy, State, ANONYMITY_K, MAX_OPTIONS, MAX_OPTION_BYTES, MAX_TITLE_BYTES,
    MAX_VOTERS,
};
use super::rtc_session_policy::{Identity, Role};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub poll_id: u64,
}

/// Resolve the target and current host independently of the caller.
#[derive(Clone, Copy)]
pub struct Authority {
    pub scope: Scope,
    pub host_user_id: i64,
}

/// Verified session facts. Active requires live admission and entitlement.
/// Guest access is the current grant for this principal in this poll.
#[derive(Clone, Copy)]
pub struct Participant {
    pub scope: Scope,
    pub identity: Identity,
    pub role: Role,
    pub active: bool,
    pub guest_access: GuestAccess,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    Forbidden,
    InvalidQuestion,
    InvalidOptions,
    InvalidSelectionLimit,
    NotStarted,
    AlreadyStarted,
    StillOpen,
    Closed,
    InvalidSelection,
    AlreadyVoted,
    Capacity,
}

enum Action {
    Manage,
    Vote,
    View,
}

impl Authority {
    fn authorize(self, scope: Scope, actor: Participant, action: Action) -> Result<(), Denial> {
        if self.scope != scope || actor.scope != scope {
            return Err(Denial::InvalidScope);
        }
        if !actor.active || self.host_user_id <= 0 {
            return Err(Denial::Forbidden);
        }
        let allowed = match (actor.identity, actor.role) {
            (Identity::User(id), role) if id == self.host_user_id => role == Role::Host,
            (Identity::User(1..), Role::Member) => matches!(action, Action::Vote | Action::View),
            (Identity::User(1..), Role::GuestAccount)
            | (Identity::Guest(1..), Role::PublicGuest) => match action {
                Action::Manage => false,
                Action::Vote => actor.guest_access == GuestAccess::Vote,
                Action::View => matches!(
                    actor.guest_access,
                    GuestAccess::ViewOnly | GuestAccess::Vote
                ),
            },
            _ => false,
        };
        allowed.then_some(()).ok_or(Denial::Forbidden)
    }
}

enum Phase {
    Draft,
    Open(Vec<Identity>),
    Closed,
    Published,
}

// Participation is separate from counts. No per-voter ballot or debug dump.
pub struct PollVoteIntegrityGuard {
    scope: Scope,
    question: String,
    options: Vec<String>,
    max_selections: usize,
    privacy: Privacy,
    counts: [usize; MAX_OPTIONS],
    phase: Phase,
}

pub struct PollView<'a> {
    pub question: &'a str,
    pub options: &'a [String],
    pub max_selections: usize,
    pub privacy: Privacy,
    pub state: State<'a>,
}

fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}' | '\u{17b5}' | '\u{180b}'..='\u{180f}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn label(raw: &str, limit: usize, invalid: Denial) -> Result<String, Denial> {
    if raw.len() > limit || raw.chars().any(invisible) {
        return Err(invalid);
    }
    let text = raw.trim();
    if text.is_empty() {
        return Err(invalid);
    }
    let mut owned = String::new();
    owned
        .try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    owned.push_str(text);
    Ok(owned)
}

// Compare lowercase words with one separator per word, preserving display text.
// Meet has no unicode-normalization dependency, so this does not apply NFC.
fn option_key(text: &str) -> impl Iterator<Item = char> + '_ {
    text.split_whitespace()
        .flat_map(|word| word.chars().chain([' ']))
        .flat_map(char::to_lowercase)
}

impl PollVoteIntegrityGuard {
    /// Create a draft with immutable zero-based option IDs in display order.
    /// A limit of one selects single-choice voting.
    pub fn create(
        authority: Authority,
        host: Participant,
        question: &str,
        options: &[&str],
        max_selections: usize,
        privacy: Privacy,
    ) -> Result<Self, Denial> {
        let scope = authority.scope;
        if scope.tenant_id <= 0 || scope.meeting_id <= 0 || scope.poll_id == 0 {
            return Err(Denial::InvalidScope);
        }
        authority.authorize(scope, host, Action::Manage)?;
        if !(2..=MAX_OPTIONS).contains(&options.len()) {
            return Err(Denial::InvalidOptions);
        }
        if !(1..=options.len()).contains(&max_selections) {
            return Err(Denial::InvalidSelectionLimit);
        }
        let question = label(question, MAX_TITLE_BYTES, Denial::InvalidQuestion)?;
        let mut labels: Vec<String> = Vec::new();
        labels
            .try_reserve_exact(options.len())
            .map_err(|_| Denial::Capacity)?;
        for raw in options {
            let option = label(raw, MAX_OPTION_BYTES, Denial::InvalidOptions)?;
            if labels
                .iter()
                .any(|prior| option_key(prior).eq(option_key(&option)))
            {
                return Err(Denial::InvalidOptions);
            }
            labels.push(option);
        }
        Ok(Self {
            scope,
            question,
            options: labels,
            max_selections,
            privacy,
            counts: [0; MAX_OPTIONS],
            phase: Phase::Draft,
        })
    }

    pub fn start(&mut self, authority: Authority, host: Participant) -> Result<(), Denial> {
        authority.authorize(self.scope, host, Action::Manage)?;
        match self.phase {
            Phase::Draft => self.phase = Phase::Open(Vec::new()),
            Phase::Open(_) => return Err(Denial::AlreadyStarted),
            Phase::Closed | Phase::Published => return Err(Denial::Closed),
        }
        Ok(())
    }

    /// The authenticated principal casts exactly one ballot, including hosts.
    /// Stage every increment before claiming the voter slot or changing totals.
    pub fn vote(
        &mut self,
        authority: Authority,
        actor: Participant,
        selections: &[usize],
    ) -> Result<(), Denial> {
        authority.authorize(self.scope, actor, Action::Vote)?;
        let voters = match &mut self.phase {
            Phase::Draft => return Err(Denial::NotStarted),
            Phase::Open(voters) => voters,
            Phase::Closed | Phase::Published => return Err(Denial::Closed),
        };
        if !(1..=self.max_selections).contains(&selections.len()) {
            return Err(Denial::InvalidSelection);
        }
        let mut next = self.counts;
        for (position, &id) in selections.iter().enumerate() {
            if id >= self.options.len() || selections.iter().take(position).any(|&prev| prev == id)
            {
                return Err(Denial::InvalidSelection);
            }
            let count = next.get_mut(id).ok_or(Denial::InvalidSelection)?;
            *count = count.checked_add(1).ok_or(Denial::Capacity)?;
        }
        if voters.contains(&actor.identity) {
            return Err(Denial::AlreadyVoted);
        }
        if voters.len() >= MAX_VOTERS {
            return Err(Denial::Capacity);
        }
        voters.try_reserve(1).map_err(|_| Denial::Capacity)?;
        voters.push(actor.identity);
        self.counts = next;
        Ok(())
    }

    /// Closing drops all identities. Repeated closes cannot undo publication.
    pub fn close(&mut self, authority: Authority, host: Participant) -> Result<(), Denial> {
        authority.authorize(self.scope, host, Action::Manage)?;
        match self.phase {
            Phase::Draft => return Err(Denial::NotStarted),
            Phase::Open(_) => self.phase = Phase::Closed,
            Phase::Closed | Phase::Published => {}
        }
        Ok(())
    }

    pub fn publish(&mut self, authority: Authority, host: Participant) -> Result<(), Denial> {
        authority.authorize(self.scope, host, Action::Manage)?;
        match self.phase {
            Phase::Draft => return Err(Denial::NotStarted),
            Phase::Open(_) => return Err(Denial::StillOpen),
            Phase::Closed | Phase::Published => self.phase = Phase::Published,
        }
        Ok(())
    }

    /// No live counts, even for the host. As in live_poll_guard, withhold the
    /// entire anonymous tally if any nonempty option has too few distinct voters.
    pub fn view(&self, authority: Authority, actor: Participant) -> Result<PollView<'_>, Denial> {
        authority.authorize(self.scope, actor, Action::View)?;
        let state = match self.phase {
            Phase::Draft => return Err(Denial::NotStarted),
            Phase::Open(_) => State::Open,
            Phase::Closed => State::Closed,
            Phase::Published => {
                let counts = self
                    .counts
                    .get(..self.options.len())
                    .ok_or(Denial::InvalidOptions)?;
                let smallest = counts.iter().copied().filter(|&n| n > 0).min();
                if self.privacy == Privacy::Anonymous && smallest.is_none_or(|n| n < ANONYMITY_K) {
                    State::Suppressed
                } else {
                    State::Published(counts)
                }
            }
        };
        Ok(PollView {
            question: &self.question,
            options: &self.options,
            max_selections: self.max_selections,
            privacy: self.privacy,
            state,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 5,
        meeting_id: 7,
        poll_id: 9,
    };
    const AUTH: Authority = Authority {
        scope: SCOPE,
        host_user_id: 1,
    };
    const HOST: Participant = Participant {
        scope: SCOPE,
        identity: Identity::User(1),
        role: Role::Host,
        active: true,
        guest_access: GuestAccess::Denied,
    };
    const OPTIONS: &[&str] = &["A", "B", "C"];

    fn member(id: i64) -> Participant {
        Participant {
            identity: Identity::User(id),
            role: Role::Member,
            ..HOST
        }
    }

    fn draft(limit: usize, privacy: Privacy) -> Result<PollVoteIntegrityGuard, Denial> {
        PollVoteIntegrityGuard::create(AUTH, HOST, "Which?", OPTIONS, limit, privacy)
    }

    #[test]
    fn creation_bounds_raw_text_option_count_and_selection_limit() -> Result<(), Denial> {
        let create = |question: &str, options: &[&str]| {
            PollVoteIntegrityGuard::create(AUTH, HOST, question, options, 1, Privacy::Standard)
        };
        let question = "é".repeat(MAX_TITLE_BYTES / 2);
        let option = "é".repeat(MAX_OPTION_BYTES / 2);
        let mut poll = create(&question, &[" 是 ", &option])?;
        poll.start(AUTH, HOST)?;
        let view = poll.view(AUTH, member(2))?;
        assert_eq!(view.question, question);
        assert_eq!(view.options, &["是", option.as_str()]);
        assert_eq!(view.max_selections, 1);
        assert_eq!(
            create(&format!("{question} "), OPTIONS).err(),
            Some(Denial::InvalidQuestion)
        );
        let mut options = vec!["0", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
        assert_eq!(options.len(), MAX_OPTIONS);
        create("Q", &options)?;
        options.push("10");
        let long = format!(" {option}");
        for invalid in [&[][..], &["A"], &["Ä", " ä "], &["A", &long], &options] {
            assert_eq!(create("Q", invalid).err(), Some(Denial::InvalidOptions));
        }
        for limit in [0, 4, usize::MAX] {
            assert_eq!(
                draft(limit, Privacy::Anonymous).err(),
                Some(Denial::InvalidSelectionLimit)
            );
        }
        Ok(())
    }

    #[test]
    fn duplicate_options_collapse_whitespace_only_for_comparison() -> Result<(), Denial> {
        let create = |options: &[&str]| {
            PollVoteIntegrityGuard::create(AUTH, HOST, "Q", options, 1, Privacy::Standard)
        };
        for duplicate in ["Ä  B", " ä\u{a0}\u{3000}b ", "Ä\u{2003}B"] {
            assert_eq!(
                create(&["ä b", duplicate]).err(),
                Some(Denial::InvalidOptions)
            );
        }
        let mut poll = create(&[" Ä  B ", "ÄB"])?;
        poll.start(AUTH, HOST)?;
        assert_eq!(poll.view(AUTH, HOST)?.options, &["Ä  B", "ÄB"]);
        Ok(())
    }

    #[test]
    fn rejects_hidden_characters_in_both_fields_before_trimming() {
        for raw in [
            "",
            " \u{3000}",
            "\tQ",
            "Q\r",
            "Q\n",
            "Q\0",
            "Q\u{0085}",
            "Q\u{00ad}",
            "Q\u{034f}",
            "Q\u{061c}",
            "Q\u{180e}",
            "Q\u{200b}",
            "Q\u{200c}",
            "Q\u{200d}",
            "Q\u{200f}",
            "Q\u{2028}",
            "Q\u{2029}",
            "Q\u{202e}",
            "Q\u{2060}",
            "Q\u{2066}",
            "Q\u{feff}",
            "Q\u{e0001}",
            "Q\u{e007f}",
            "\u{2800}",
        ] {
            let create = |q: &str, opts: &[&str]| {
                PollVoteIntegrityGuard::create(AUTH, HOST, q, opts, 1, Privacy::Anonymous).err()
            };
            assert_eq!(create(raw, OPTIONS), Some(Denial::InvalidQuestion));
            assert_eq!(create("Q", &["A", raw]), Some(Denial::InvalidOptions));
        }
    }

    #[test]
    fn scope_precedes_authorization_state_and_ballot_checks() -> Result<(), Denial> {
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                meeting_id: -1,
                ..SCOPE
            },
            Scope {
                poll_id: 0,
                ..SCOPE
            },
        ] {
            let result = PollVoteIntegrityGuard::create(
                Authority { scope, ..AUTH },
                Participant { scope, ..HOST },
                "Q",
                OPTIONS,
                1,
                Privacy::Standard,
            );
            assert_eq!(result.err(), Some(Denial::InvalidScope));
        }
        let mut poll = draft(1, Privacy::Standard)?;
        for scope in [
            Scope {
                tenant_id: 6,
                ..SCOPE
            },
            Scope {
                meeting_id: 8,
                ..SCOPE
            },
            Scope {
                poll_id: 10,
                ..SCOPE
            },
        ] {
            let other = Authority { scope, ..AUTH };
            let foreign = Participant { scope, ..HOST };
            for (auth, actor) in [(AUTH, foreign), (other, HOST), (other, foreign)] {
                assert_eq!(poll.start(auth, actor), Err(Denial::InvalidScope));
                assert_eq!(poll.vote(auth, actor, &[]), Err(Denial::InvalidScope));
                assert_eq!(poll.close(auth, actor), Err(Denial::InvalidScope));
                assert_eq!(poll.publish(auth, actor), Err(Denial::InvalidScope));
                assert_eq!(poll.view(auth, actor).err(), Some(Denial::InvalidScope));
            }
        }
        poll.start(AUTH, HOST)?;
        poll.close(AUTH, HOST)?;
        let foreign = Participant {
            scope: Scope {
                tenant_id: 6,
                ..SCOPE
            },
            active: false,
            ..HOST
        };
        assert_eq!(poll.vote(AUTH, foreign, &[0]), Err(Denial::InvalidScope));
        Ok(())
    }

    #[test]
    fn single_choice_and_close_fence_survive_retries() -> Result<(), Denial> {
        let mut poll = draft(1, Privacy::Standard)?;
        assert_eq!(poll.vote(AUTH, HOST, &[1]), Err(Denial::NotStarted));
        assert_eq!(poll.close(AUTH, HOST), Err(Denial::NotStarted));
        assert_eq!(poll.publish(AUTH, HOST), Err(Denial::NotStarted));
        assert_eq!(poll.view(AUTH, HOST).err(), Some(Denial::NotStarted));
        poll.start(AUTH, HOST)?;
        assert_eq!(poll.publish(AUTH, HOST), Err(Denial::StillOpen));
        assert_eq!(
            poll.vote(AUTH, HOST, &[0, 1]),
            Err(Denial::InvalidSelection)
        );
        poll.vote(AUTH, HOST, &[2])?;
        assert_eq!(poll.start(AUTH, HOST), Err(Denial::AlreadyStarted));
        for choice in [2, 1] {
            assert_eq!(poll.vote(AUTH, HOST, &[choice]), Err(Denial::AlreadyVoted));
        }
        assert_eq!(poll.view(AUTH, HOST)?.state, State::Open);
        poll.close(AUTH, HOST)?;
        assert_eq!(poll.view(AUTH, HOST)?.state, State::Closed);
        assert_eq!(poll.vote(AUTH, HOST, &[2]), Err(Denial::Closed));
        poll.publish(AUTH, HOST)?;
        poll.close(AUTH, HOST)?;
        assert_eq!(poll.start(AUTH, HOST), Err(Denial::Closed));
        assert_eq!(poll.vote(AUTH, member(2), &[1]), Err(Denial::Closed));
        assert_eq!(poll.view(AUTH, HOST)?.state, State::Published(&[0, 0, 1]));
        Ok(())
    }

    #[test]
    fn multi_select_is_atomic_even_on_last_increment_overflow() -> Result<(), Denial> {
        let mut poll = draft(2, Privacy::Standard)?;
        poll.start(AUTH, HOST)?;
        let actor = member(2);
        for ballot in [&[][..], &[0, 1, 2], &[0, 0], &[0, 3], &[0, usize::MAX]] {
            assert_eq!(
                poll.vote(AUTH, actor, ballot),
                Err(Denial::InvalidSelection)
            );
        }
        poll.counts[1] = usize::MAX;
        assert_eq!(poll.vote(AUTH, actor, &[0, 1]), Err(Denial::Capacity));
        assert_eq!(poll.counts[1], usize::MAX);
        poll.counts[1] = 0;
        poll.vote(AUTH, actor, &[2, 1])?;
        assert_eq!(poll.vote(AUTH, actor, &[0]), Err(Denial::AlreadyVoted));
        poll.vote(AUTH, HOST, &[2])?;
        poll.close(AUTH, HOST)?;
        poll.publish(AUTH, HOST)?;
        assert_eq!(poll.view(AUTH, actor)?.state, State::Published(&[0, 1, 2]));
        Ok(())
    }

    #[test]
    fn live_host_authority_cannot_reset_or_override_a_vote() -> Result<(), Denial> {
        let mut poll = draft(1, Privacy::Standard)?;
        for actor in [
            Participant {
                active: false,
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
            member(0),
            member(1),
        ] {
            assert_eq!(poll.start(AUTH, actor), Err(Denial::Forbidden));
            assert_eq!(poll.vote(AUTH, actor, &[1]), Err(Denial::Forbidden));
            assert_eq!(poll.view(AUTH, actor).err(), Some(Denial::Forbidden));
        }
        assert_eq!(
            poll.start(
                Authority {
                    host_user_id: 0,
                    ..AUTH
                },
                HOST
            ),
            Err(Denial::Forbidden)
        );
        assert_eq!(poll.start(AUTH, member(2)), Err(Denial::Forbidden));
        poll.start(AUTH, HOST)?;
        poll.vote(AUTH, member(2), &[1])?;
        let transfer = Authority {
            host_user_id: 2,
            ..AUTH
        };
        let successor = Participant {
            role: Role::Host,
            ..member(2)
        };
        assert_eq!(poll.close(transfer, HOST), Err(Denial::Forbidden));
        assert_eq!(
            poll.vote(transfer, successor, &[0]),
            Err(Denial::AlreadyVoted)
        );
        poll.close(transfer, successor)?;
        assert_eq!(poll.publish(transfer, HOST), Err(Denial::Forbidden));
        poll.publish(transfer, successor)?;
        assert_eq!(
            poll.view(transfer, successor)?.state,
            State::Published(&[0, 1, 0])
        );
        Ok(())
    }

    #[test]
    fn guest_permissions_are_live_and_principal_namespaces_are_distinct() -> Result<(), Denial> {
        let mut poll = draft(1, Privacy::Standard)?;
        poll.start(AUTH, HOST)?;
        for guest in [
            Participant {
                role: Role::GuestAccount,
                ..member(2)
            },
            Participant {
                identity: Identity::Guest(2),
                role: Role::PublicGuest,
                ..HOST
            },
        ] {
            let reader = Participant {
                guest_access: GuestAccess::ViewOnly,
                ..guest
            };
            let voter = Participant {
                guest_access: GuestAccess::Vote,
                ..guest
            };
            assert_eq!(poll.view(AUTH, guest).err(), Some(Denial::Forbidden));
            assert_eq!(poll.view(AUTH, reader)?.state, State::Open);
            assert_eq!(poll.vote(AUTH, reader, &[0]), Err(Denial::Forbidden));
            assert_eq!(
                PollVoteIntegrityGuard::create(AUTH, voter, "Q", OPTIONS, 1, Privacy::Standard)
                    .err(),
                Some(Denial::Forbidden)
            );
            assert_eq!(poll.close(AUTH, voter), Err(Denial::Forbidden));
            assert_eq!(poll.publish(AUTH, voter), Err(Denial::Forbidden));
            poll.vote(AUTH, voter, &[0])?;
            assert_eq!(poll.vote(AUTH, guest, &[0]), Err(Denial::Forbidden));
            assert_eq!(poll.vote(AUTH, voter, &[1]), Err(Denial::AlreadyVoted));
        }
        assert_eq!(poll.vote(AUTH, member(2), &[2]), Err(Denial::AlreadyVoted));
        poll.close(AUTH, HOST)?;
        poll.publish(AUTH, HOST)?;
        assert_eq!(poll.view(AUTH, HOST)?.state, State::Published(&[2, 0, 0]));
        Ok(())
    }

    #[test]
    fn anonymous_counts_require_distinct_voters_per_nonempty_option() -> Result<(), Denial> {
        for n in 0..=ANONYMITY_K {
            let mut poll = draft(2, Privacy::Anonymous)?;
            poll.start(AUTH, HOST)?;
            for (i, id) in (2..).take(ANONYMITY_K).enumerate() {
                let ballot: &[usize] = if i < n { &[0, 2] } else { &[0] };
                poll.vote(AUTH, member(id), ballot)?;
            }
            assert_eq!(poll.view(AUTH, HOST)?.state, State::Open);
            poll.close(AUTH, HOST)?;
            assert!(matches!(poll.phase, Phase::Closed));
            poll.publish(AUTH, HOST)?;
            let counts = [ANONYMITY_K, 0, n];
            let expected = if n == 0 || n == ANONYMITY_K {
                State::Published(&counts)
            } else {
                State::Suppressed
            };
            for viewer in [HOST, member(2)] {
                assert_eq!(poll.view(AUTH, viewer)?.state, expected);
            }
        }
        Ok(())
    }

    #[test]
    fn capacity_never_evicts_voters_or_starves_another_tenant() -> Result<(), Denial> {
        let mut poll = draft(1, Privacy::Standard)?;
        poll.start(AUTH, HOST)?;
        for id in (2..).take(MAX_VOTERS) {
            poll.vote(AUTH, member(id), &[0])?;
        }
        assert_eq!(poll.vote(AUTH, HOST, &[1]), Err(Denial::Capacity));
        assert_eq!(poll.vote(AUTH, member(2), &[2]), Err(Denial::AlreadyVoted));
        let scope = Scope {
            tenant_id: 6,
            ..SCOPE
        };
        let auth = Authority { scope, ..AUTH };
        let host = Participant { scope, ..HOST };
        let mut other =
            PollVoteIntegrityGuard::create(auth, host, "Q", OPTIONS, 1, Privacy::Standard)?;
        other.start(auth, host)?;
        other.vote(auth, host, &[1])?;
        poll.close(AUTH, HOST)?;
        poll.publish(AUTH, HOST)?;
        assert_eq!(
            poll.view(AUTH, HOST)?.state,
            State::Published(&[MAX_VOTERS, 0, 0])
        );
        Ok(())
    }
}

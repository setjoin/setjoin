//! Host-only co-host changes on a serialized projection of a live Meet room.
//! Supply the actor from current server authority, independently of the request.
//! Only the target identity and destination role are client strings. Apply
//! committed departures and revocations before serving another request.
//! Reducers retain durable authority and must recheck the facts at commit.
#![forbid(unsafe_code)]

pub use super::host_transfer_guard::{Membership, Role};
pub use super::participant_role_cap::{MAX_COHOSTS, MAX_PARTICIPANTS};
pub use super::rtc_session_policy::{Identity, RoomId};

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting_id: i64,
    pub room: RoomId,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Participant {
    pub scope: Scope,
    pub identity: Identity,
    pub role: Role,
    /// Directory classification in this tenant, independent of the room role.
    pub membership: Membership,
    /// Current admission and entitlement, with no revocation.
    pub active: bool,
}

impl Participant {
    fn eligible(self) -> bool {
        self.active
            && self.membership == Membership::TenantMember
            && matches!(self.identity, Identity::User(1..))
    }
}

pub struct Room<'a> {
    pub scope: Scope,
    pub active: bool,
    /// Complete active roster, one entry per identity.
    pub participants: &'a mut [Participant],
}

#[derive(Clone, Copy)]
pub struct Change<'a> {
    pub scope: Scope,
    pub identity: &'a str,
    pub role: &'a str,
}

/// Internal reasons only. No request text, identifiers or roster counts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    Forbidden,
    InvalidRequest,
    InvalidRoster,
    Ineligible,
    InvalidTransition,
    CoHostLimit,
    Capacity,
}

impl Change<'_> {
    fn parse(self) -> Result<(Identity, Role), Denial> {
        // Exact ASCII wire forms exclude aliases, controls and invisible text.
        let role = match self.role {
            "cohost" => Role::CoHost,
            "member" => Role::Member,
            _ => return Err(Denial::InvalidRequest),
        };
        let digits = self
            .identity
            .strip_prefix("u:")
            .ok_or(Denial::InvalidRequest)?;
        if digits.len() > 19
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Denial::InvalidRequest);
        }
        let id = digits.parse::<i64>().map_err(|_| Denial::InvalidRequest)?;
        Ok((Identity::User(id), role))
    }
}

pub struct CohostLimitAclGuard {
    tenant_id: i64,
    max_cohosts: usize,
}

impl CohostLimitAclGuard {
    pub fn new(tenant_id: i64, max_cohosts: usize) -> Result<Self, Denial> {
        if tenant_id <= 0 || !(1..=MAX_COHOSTS).contains(&max_cohosts) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            max_cohosts,
        })
    }

    /// Resolve the room only after checking the verified host and request.
    /// Recheck authority and capacity under the same borrow as the role change.
    pub fn change<'a>(
        &self,
        actor: Participant,
        change: Change<'_>,
        lookup: impl FnOnce(Scope) -> Option<Room<'a>>,
    ) -> Result<(), Denial> {
        let scope = change.scope;
        if scope.tenant_id != self.tenant_id
            || scope.meeting_id <= 0
            || scope.room == 0
            || actor.scope != scope
            || !actor.eligible()
            || actor.role != Role::Host
        {
            return Err(Denial::Forbidden);
        }
        let (target, next) = change.parse()?;
        if target == actor.identity {
            return Err(Denial::Forbidden);
        }

        let room = lookup(scope).ok_or(Denial::Forbidden)?;
        let roster = room.participants;
        if room.scope != scope || !room.active || roster.len() > MAX_PARTICIPANTS {
            return Err(Denial::Forbidden);
        }
        // The verified live host is distinct from the target and cannot leave
        // during this borrow. This preserves the host floor even at one host.
        let mut callers = roster.iter().filter(|p| p.identity == actor.identity);
        if callers.next() != Some(&actor) || callers.next().is_some() {
            return Err(Denial::Forbidden);
        }

        let cohosts = self.validate_roster(scope, roster)?;
        let participant = roster
            .iter_mut()
            .find(|p| p.identity == target)
            .ok_or(Denial::Ineligible)?;
        if !participant.eligible() {
            return Err(Denial::Ineligible);
        }
        // Host transfer and re-admission are separate operations.
        let after = match (participant.role, next) {
            (Role::Member, Role::CoHost) => cohosts.checked_add(1),
            (Role::CoHost, Role::Member) => cohosts.checked_sub(1),
            _ => return Err(Denial::InvalidTransition),
        }
        .ok_or(Denial::InvalidRoster)?;
        if after > self.max_cohosts {
            return Err(Denial::CoHostLimit);
        }
        participant.role = next;
        Ok(())
    }

    fn validate_roster(&self, scope: Scope, roster: &[Participant]) -> Result<usize, Denial> {
        let mut identities = Vec::new();
        identities
            .try_reserve_exact(roster.len())
            .map_err(|_| Denial::Capacity)?;
        let mut cohosts = 0usize;
        for p in roster {
            if p.scope != scope
                || !p.active
                || !matches!(p.identity, Identity::User(1..) | Identity::Guest(1..))
                || (p.role != Role::Member && !p.eligible())
            {
                return Err(Denial::InvalidRoster);
            }
            if p.role == Role::CoHost {
                cohosts = cohosts.checked_add(1).ok_or(Denial::InvalidRoster)?;
                if cohosts > self.max_cohosts {
                    return Err(Denial::InvalidRoster);
                }
            }
            identities.push(p.identity);
        }
        identities.sort_unstable();
        if identities
            .chunk_by(|a, b| a == b)
            .any(|group| group.len() > 1)
        {
            return Err(Denial::InvalidRoster);
        }
        Ok(cohosts)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Identity::{Guest, User};
    use Membership::{External, GuestAccount, TenantMember, Unverified};
    use Role::{CoHost, Host, Member};

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        meeting_id: 8,
        room: 9,
    };
    const HOST: Participant = Participant {
        scope: SCOPE,
        identity: User(1),
        role: Host,
        membership: TenantMember,
        active: true,
    };
    const MEMBER: Participant = Participant {
        identity: User(2),
        role: Member,
        ..HOST
    };
    const PROMOTE: Change<'static> = Change {
        scope: SCOPE,
        identity: "u:2",
        role: "cohost",
    };
    const DEMOTE: Change<'static> = Change {
        role: "member",
        ..PROMOTE
    };

    fn no_lookup(_: Scope) -> Option<Room<'static>> {
        panic!("unauthorized room lookup")
    }

    fn apply(
        guard: &CohostLimitAclGuard,
        roster: &mut [Participant],
        change: Change<'_>,
    ) -> Result<(), Denial> {
        let before = roster.to_vec();
        let result = guard.change(HOST, change, |scope| {
            assert!(scope == SCOPE);
            Some(Room {
                scope,
                active: true,
                participants: roster,
            })
        });
        if result.is_err() {
            assert!(roster == before);
        }
        result
    }

    #[test]
    fn policy_bounds_are_strict() {
        for (tenant, limit) in [
            (0, 1),
            (-1, 1),
            (7, 0),
            (7, MAX_COHOSTS + 1),
            (7, usize::MAX),
        ] {
            assert!(matches!(
                CohostLimitAclGuard::new(tenant, limit),
                Err(Denial::InvalidPolicy)
            ));
        }
        assert!(CohostLimitAclGuard::new(7, MAX_COHOSTS).is_ok());
    }

    #[test]
    fn tenant_room_and_host_authority_precede_lookup() -> Result<(), Denial> {
        let guard = CohostLimitAclGuard::new(7, 1)?;
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                meeting_id: 10,
                ..SCOPE
            },
            Scope { room: 11, ..SCOPE },
        ] {
            assert_eq!(
                guard.change(HOST, Change { scope, ..PROMOTE }, no_lookup),
                Err(Denial::Forbidden)
            );
        }
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                meeting_id: 0,
                ..SCOPE
            },
            Scope { room: 0, ..SCOPE },
        ] {
            let actor = Participant { scope, ..HOST };
            assert_eq!(
                guard.change(actor, Change { scope, ..PROMOTE }, no_lookup),
                Err(Denial::Forbidden)
            );
        }
        for actor in [
            Participant {
                role: CoHost,
                ..HOST
            },
            Participant {
                role: Member,
                ..HOST
            },
            Participant {
                identity: Guest(1),
                ..HOST
            },
            Participant {
                identity: User(0),
                ..HOST
            },
            Participant {
                active: false,
                ..HOST
            },
            Participant {
                membership: GuestAccount,
                ..HOST
            },
            Participant {
                membership: External,
                ..HOST
            },
            Participant {
                membership: Unverified,
                ..HOST
            },
        ] {
            for change in [PROMOTE, DEMOTE] {
                assert_eq!(
                    guard.change(actor, change, no_lookup),
                    Err(Denial::Forbidden)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn self_demotion_and_cohost_demotion_of_host_never_resolve_a_room() -> Result<(), Denial> {
        let guard = CohostLimitAclGuard::new(7, 1)?;
        let deputy = Participant {
            role: CoHost,
            ..MEMBER
        };
        for role in ["member", "cohost"] {
            let change = Change {
                identity: "u:1",
                role,
                ..PROMOTE
            };
            for actor in [HOST, deputy] {
                assert_eq!(
                    guard.change(actor, change, no_lookup),
                    Err(Denial::Forbidden)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn request_grammar_rejects_guests_aliases_overflow_and_invisible_text() -> Result<(), Denial> {
        let guard = CohostLimitAclGuard::new(7, 1)?;
        for identity in [
            "",
            "g:2",
            "u:",
            "u:0",
            "u:01",
            "u:+2",
            "u:-2",
            "u: 2",
            "u:9223372036854775808",
            "u:10000000000000000000",
        ] {
            assert_eq!(
                guard.change(
                    HOST,
                    Change {
                        identity,
                        ..PROMOTE
                    },
                    no_lookup
                ),
                Err(Denial::InvalidRequest)
            );
        }
        for role in ["host", "CoHost", "member "] {
            assert_eq!(
                guard.change(HOST, Change { role, ..PROMOTE }, no_lookup),
                Err(Denial::InvalidRequest)
            );
        }
        for ch in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{ad}',
            '\u{34f}',
            '\u{180e}',
            '\u{200b}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{feff}',
            '\u{e0061}',
        ] {
            let identity = format!("u:2{ch}");
            let role = format!("cohost{ch}");
            for change in [
                Change {
                    identity: &identity,
                    ..PROMOTE
                },
                Change {
                    role: &role,
                    ..PROMOTE
                },
            ] {
                let denied = guard.change(HOST, change, no_lookup);
                assert_eq!(denied, Err(Denial::InvalidRequest));
                assert_eq!(format!("{denied:?}"), "Err(InvalidRequest)");
            }
        }
        Ok(())
    }

    #[test]
    fn missing_foreign_ended_and_stale_rooms_share_one_denial() -> Result<(), Denial> {
        let guard = CohostLimitAclGuard::new(7, 1)?;
        assert_eq!(
            guard.change(HOST, PROMOTE, |_| None),
            Err(Denial::Forbidden)
        );
        for (scope, active) in [
            (
                Scope {
                    tenant_id: 6,
                    ..SCOPE
                },
                true,
            ),
            (
                Scope {
                    meeting_id: 6,
                    ..SCOPE
                },
                true,
            ),
            (Scope { room: 6, ..SCOPE }, true),
            (SCOPE, false),
        ] {
            let mut roster = [HOST, MEMBER];
            assert_eq!(
                guard.change(HOST, PROMOTE, |_| Some(Room {
                    scope,
                    active,
                    participants: &mut roster
                })),
                Err(Denial::Forbidden)
            );
            assert!(roster == [HOST, MEMBER]);
        }
        for stale in [
            Participant {
                role: CoHost,
                ..HOST
            },
            Participant {
                active: false,
                ..HOST
            },
            Participant {
                membership: External,
                ..HOST
            },
            Participant {
                identity: User(3),
                ..HOST
            },
        ] {
            assert_eq!(
                apply(&guard, &mut [stale, MEMBER], PROMOTE),
                Err(Denial::Forbidden)
            );
        }
        assert_eq!(
            apply(&guard, &mut [HOST, HOST, MEMBER], PROMOTE),
            Err(Denial::Forbidden)
        );
        Ok(())
    }

    #[test]
    fn user_ids_do_not_prove_membership_and_guests_cannot_alias_users() -> Result<(), Denial> {
        let guard = CohostLimitAclGuard::new(7, 1)?;
        let guest = Participant {
            identity: Guest(2),
            membership: External,
            ..MEMBER
        };
        assert_eq!(
            apply(&guard, &mut [HOST, guest], PROMOTE),
            Err(Denial::Ineligible)
        );
        for membership in [GuestAccount, External, Unverified] {
            let target = Participant {
                membership,
                ..MEMBER
            };
            assert_eq!(
                apply(&guard, &mut [HOST, target], PROMOTE),
                Err(Denial::Ineligible)
            );
        }
        let mut roster = [HOST, guest, MEMBER];
        apply(&guard, &mut roster, PROMOTE)?;
        assert!(
            roster
                == [
                    HOST,
                    guest,
                    Participant {
                        role: CoHost,
                        ..MEMBER
                    }
                ]
        );
        Ok(())
    }

    #[test]
    fn final_slot_is_exclusive_and_demotion_releases_it() -> Result<(), Denial> {
        let guard = CohostLimitAclGuard::new(7, 1)?;
        let other = Participant {
            identity: User(3),
            ..MEMBER
        };
        let mut roster = [HOST, MEMBER, other];
        let second = Change {
            identity: "u:3",
            ..PROMOTE
        };
        apply(&guard, &mut roster, PROMOTE)?;
        assert_eq!(
            apply(&guard, &mut roster, PROMOTE),
            Err(Denial::InvalidTransition)
        );
        assert_eq!(apply(&guard, &mut roster, second), Err(Denial::CoHostLimit));
        apply(&guard, &mut roster, DEMOTE)?;
        assert_eq!(
            apply(&guard, &mut roster, DEMOTE),
            Err(Denial::InvalidTransition)
        );
        apply(&guard, &mut roster, second)?;
        assert!(
            roster
                == [
                    HOST,
                    MEMBER,
                    Participant {
                        role: CoHost,
                        ..other
                    }
                ]
        );
        Ok(())
    }

    #[test]
    fn full_roster_accepts_exactly_the_policy_maximum() -> Result<(), Denial> {
        let guard = CohostLimitAclGuard::new(7, MAX_COHOSTS)?;
        let mut roster = vec![
            HOST,
            MEMBER,
            Participant {
                identity: User(i64::MAX),
                ..MEMBER
            },
        ];
        for id in 3..MAX_PARTICIPANTS {
            roster.push(Participant {
                identity: User(i64::try_from(id).map_err(|_| Denial::Capacity)?),
                role: if id <= MAX_COHOSTS + 1 {
                    CoHost
                } else {
                    Member
                },
                ..MEMBER
            });
        }
        apply(&guard, &mut roster, PROMOTE)?;
        assert_eq!(
            roster.iter().filter(|p| p.role == CoHost).count(),
            MAX_COHOSTS
        );
        let last = Change {
            identity: "u:9223372036854775807",
            ..PROMOTE
        };
        roster.push(Participant {
            identity: Guest(1),
            membership: External,
            ..MEMBER
        });
        assert_eq!(apply(&guard, &mut roster, last), Err(Denial::Forbidden));
        roster.pop();
        assert_eq!(apply(&guard, &mut roster, last), Err(Denial::CoHostLimit));
        apply(&guard, &mut roster, DEMOTE)?;
        apply(&guard, &mut roster, last)?;
        Ok(())
    }

    #[test]
    fn invalid_rosters_and_host_transfers_fail_without_mutation() -> Result<(), Denial> {
        let guard = CohostLimitAclGuard::new(7, 1)?;
        let deputy = Participant {
            role: CoHost,
            identity: User(3),
            ..MEMBER
        };
        for invalid in [
            MEMBER,
            Participant {
                active: false,
                ..MEMBER
            },
            Participant {
                scope: Scope {
                    tenant_id: 6,
                    ..SCOPE
                },
                ..deputy
            },
            Participant {
                membership: GuestAccount,
                ..deputy
            },
            Participant {
                identity: Guest(4),
                ..deputy
            },
            Participant {
                identity: User(0),
                ..MEMBER
            },
        ] {
            assert_eq!(
                apply(&guard, &mut [HOST, MEMBER, invalid], PROMOTE),
                Err(Denial::InvalidRoster)
            );
        }
        let peer = Participant {
            role: Host,
            ..MEMBER
        };
        assert_eq!(
            apply(&guard, &mut [HOST, peer], DEMOTE),
            Err(Denial::InvalidTransition)
        );
        let over = Participant {
            role: CoHost,
            ..MEMBER
        };
        assert_eq!(
            apply(&guard, &mut [HOST, over, deputy], DEMOTE),
            Err(Denial::InvalidRoster)
        );
        Ok(())
    }
}

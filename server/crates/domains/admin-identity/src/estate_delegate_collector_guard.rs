//! EX13-15 (#1563). Collect delegation properties for one mapped Exchange mailbox.
//! Resolve individual trustees, aliases, groups, inheritance and denies before collection.
//! Report-local hashes cannot identify actors. This preflight neither grants access nor writes.

use setjoin_authz::principals::DelegatePermission;
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use std::collections::{BTreeMap, BTreeSet};

/// Per permission probe, as in the v2 estate report.
pub const MAX_TRUSTEES: usize = 100_000;
const MAX_RIGHTS: usize = 3 * MAX_TRUSTEES;

/// Advance the generation on source, mapping, policy or revocation changes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox_id: MailboxId,
    pub generation: Generation,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum MailboxKind {
    User { owner: ActorId },
    Shared,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct MailboxProperties {
    pub kind: MailboxKind,
    pub hidden_from_address_lists: bool,
    pub copy_for_sent_as: bool,
    pub copy_for_send_on_behalf: bool,
}

#[derive(Clone, Copy)]
pub struct Trustee {
    pub scope: Scope,
    pub actor_id: ActorId,
}

/// Supply the reported count independently of the rows. Partial, failed,
/// missing and unauthorized probes all map to Incomplete.
#[derive(Clone, Copy)]
pub enum ProbeStatus {
    Complete(usize),
    CompleteZero,
    Incomplete,
}

#[derive(Clone, Copy)]
pub struct Probe<'a> {
    pub status: ProbeStatus,
    pub trustees: &'a [Trustee],
}

#[derive(Clone, Copy)]
pub struct SourceMailbox<'a> {
    pub scope: Scope,
    pub enumeration_complete: bool,
    pub properties: MailboxProperties,
    pub full_access: Probe<'a>,
    pub send_as: Probe<'a>,
    pub send_on_behalf: Probe<'a>,
}

#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    pub delegate: ActorId,
    pub permission: DelegatePermission,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Revoked,
    Unavailable,
}

/// Independent, current decision for this exact principal and permission.
/// Active requires an eligible individual and effective, unrevoked authority.
#[derive(Clone, Copy)]
pub struct LiveRight {
    pub grant: Grant,
    pub state: State,
}

#[derive(Clone, Copy)]
pub struct LiveMailbox<'a> {
    pub scope: Scope,
    pub state: State,
    pub properties: MailboxProperties,
    /// The target separates send permissions from content access (V025).
    pub independent_send_rights: bool,
    pub rights: &'a [LiveRight],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    IncompleteEvidence,
    Duplicate,
    PropertyMismatch,
    Forbidden,
}

type Right = (ActorId, DelegatePermission);

/// Immutable upper bound for a decoupled target. No ordering of permissions
/// implies that one right includes another.
pub struct Estate {
    scope: Scope,
    properties: MailboxProperties,
    ceiling: BTreeSet<Right>,
}

/// Bind the report to a trusted scope supplied independently of the source.
pub fn collect(scope: Scope, source: SourceMailbox<'_>) -> Result<Estate, Denial> {
    if scope.tenant_id <= 0
        || scope.company_id <= 0
        || scope.generation == Generation(0)
        || scope != source.scope
    {
        return Err(Denial::InvalidScope);
    }
    if !source.enumeration_complete {
        return Err(Denial::IncompleteEvidence);
    }

    let owner = match source.properties.kind {
        MailboxKind::User { owner } => Some(owner),
        MailboxKind::Shared => None,
    };
    let mut ceiling = BTreeSet::new();
    // FullAccess maps only to read. Mailbox edits can also enable calendar responses.
    for (probe, permission) in [
        (source.full_access, DelegatePermission::Read),
        (source.send_as, DelegatePermission::SendAs),
        (source.send_on_behalf, DelegatePermission::SendOnBehalf),
    ] {
        let count = match probe.status {
            ProbeStatus::Complete(n) if (1..=MAX_TRUSTEES).contains(&n) => n,
            ProbeStatus::CompleteZero => 0,
            _ => return Err(Denial::IncompleteEvidence),
        };
        if count != probe.trustees.len() {
            return Err(Denial::IncompleteEvidence);
        }
        for trustee in probe.trustees {
            if trustee.scope != scope {
                return Err(Denial::InvalidScope);
            }
            if owner == Some(trustee.actor_id) {
                return Err(Denial::Forbidden);
            }
            if !ceiling.insert((trustee.actor_id, permission)) {
                return Err(Denial::Duplicate);
            }
        }
    }
    Ok(Estate {
        scope,
        properties: source.properties,
        ceiling,
    })
}

impl Estate {
    pub fn properties(&self) -> MailboxProperties {
        self.properties
    }

    /// Recheck the entire proposed grant set against fresh, independently loaded
    /// decisions at cutover. A missing decision cannot authorize a migration.
    pub fn verify_migration(
        &self,
        live: LiveMailbox<'_>,
        proposed: &[Grant],
    ) -> Result<(), Denial> {
        if live.scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        if live.state != State::Active || !live.independent_send_rights {
            return Err(Denial::Forbidden);
        }
        if live.properties != self.properties {
            return Err(Denial::PropertyMismatch);
        }
        if live.rights.len() > MAX_RIGHTS || proposed.len() > MAX_RIGHTS {
            return Err(Denial::IncompleteEvidence);
        }

        let mut decisions = BTreeMap::new();
        for right in live.rights {
            let grant = right.grant;
            if grant.scope != self.scope {
                return Err(Denial::InvalidScope);
            }
            let key = (grant.delegate, grant.permission);
            if decisions.insert(key, right.state).is_some() {
                return Err(Denial::Duplicate);
            }
        }

        let mut requested = BTreeSet::new();
        for grant in proposed {
            if grant.scope != self.scope {
                return Err(Denial::InvalidScope);
            }
            let key = (grant.delegate, grant.permission);
            if !self.ceiling.contains(&key) || decisions.get(&key) != Some(&State::Active) {
                return Err(Denial::Forbidden);
            }
            if !requested.insert(key) {
                return Err(Denial::Duplicate);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use DelegatePermission::{FullAccess, ManageCalendar, Read, SendAs, SendOnBehalf};
    use Denial::{Duplicate, Forbidden, IncompleteEvidence, InvalidScope, PropertyMismatch};
    use ProbeStatus::{Complete, CompleteZero, Incomplete};

    const EMPTY: Probe<'static> = Probe {
        status: CompleteZero,
        trustees: &[],
    };
    const SHARED: MailboxProperties = MailboxProperties {
        kind: MailboxKind::Shared,
        hidden_from_address_lists: true,
        copy_for_sent_as: false,
        copy_for_send_on_behalf: true,
    };

    fn scope() -> Scope {
        Scope {
            tenant_id: 1,
            company_id: 2,
            mailbox_id: MailboxId::new(3).expect("positive mailbox"),
            generation: Generation(4),
        }
    }

    fn trustee(id: i64) -> Trustee {
        Trustee {
            scope: scope(),
            actor_id: ActorId::new(id).expect("positive actor"),
        }
    }

    fn probe(trustees: &[Trustee]) -> Probe<'_> {
        Probe {
            status: Complete(trustees.len()),
            trustees,
        }
    }

    fn source<'a>() -> SourceMailbox<'a> {
        SourceMailbox {
            scope: scope(),
            enumeration_complete: true,
            properties: SHARED,
            full_access: EMPTY,
            send_as: EMPTY,
            send_on_behalf: EMPTY,
        }
    }

    fn grant(id: i64, permission: DelegatePermission) -> Grant {
        Grant {
            scope: scope(),
            delegate: trustee(id).actor_id,
            permission,
        }
    }

    fn active(grant: Grant) -> LiveRight {
        LiveRight {
            grant,
            state: State::Active,
        }
    }

    fn live(rights: &[LiveRight]) -> LiveMailbox<'_> {
        LiveMailbox {
            scope: scope(),
            state: State::Active,
            properties: SHARED,
            independent_send_rights: true,
            rights,
        }
    }

    #[test]
    fn every_source_combination_keeps_the_three_modes_independent() -> Result<(), Denial> {
        let rows = [trustee(5)];
        for mask in 0..8 {
            let observed = |bit| if mask & bit != 0 { probe(&rows) } else { EMPTY };
            let report = SourceMailbox {
                full_access: observed(1),
                send_as: observed(2),
                send_on_behalf: observed(4),
                ..source()
            };
            let estate = collect(scope(), report)?;
            for (permission, bit) in [
                (Read, 1),
                (SendAs, 2),
                (SendOnBehalf, 4),
                (FullAccess, 0),
                (ManageCalendar, 0),
            ] {
                let candidate = grant(5, permission);
                let result = estate.verify_migration(live(&[active(candidate)]), &[candidate]);
                assert_eq!(
                    result,
                    if mask & bit != 0 {
                        Ok(())
                    } else {
                        Err(Forbidden)
                    }
                );
            }
        }
        Ok(())
    }

    #[test]
    fn only_a_confirmed_zero_can_establish_absence() -> Result<(), Denial> {
        let estate = collect(scope(), source())?;
        estate.verify_migration(live(&[]), &[])?;
        let mut report = source();
        report.enumeration_complete = false;
        assert_eq!(collect(scope(), report).err(), Some(IncompleteEvidence));

        let rows = [trustee(5)];
        for (status, trustees) in [
            (Complete(0), &[][..]),
            (Complete(1), &[][..]),
            (Incomplete, &[][..]),
            (Incomplete, &rows[..]),
            (CompleteZero, &rows[..]),
            (Complete(2), &rows[..]),
            (Complete(usize::MAX), &rows[..]),
        ] {
            let bad = Probe { status, trustees };
            for report in [
                SourceMailbox {
                    full_access: bad,
                    ..source()
                },
                SourceMailbox {
                    send_as: bad,
                    ..source()
                },
                SourceMailbox {
                    send_on_behalf: bad,
                    ..source()
                },
            ] {
                assert_eq!(collect(scope(), report).err(), Some(IncompleteEvidence));
            }
        }
        Ok(())
    }

    #[test]
    fn probe_limit_applies_before_deduplication() {
        let rows = vec![trustee(5); MAX_TRUSTEES + 1];
        let report = SourceMailbox {
            full_access: probe(&rows),
            ..source()
        };
        assert_eq!(collect(scope(), report).err(), Some(IncompleteEvidence));
        let at_limit = SourceMailbox {
            full_access: probe(&rows[..MAX_TRUSTEES]),
            ..source()
        };
        assert_eq!(collect(scope(), at_limit).err(), Some(Duplicate));
    }

    #[test]
    fn rejects_invalid_scope_even_when_the_report_agrees() {
        for invalid in [
            Scope {
                tenant_id: 0,
                ..scope()
            },
            Scope {
                company_id: -1,
                ..scope()
            },
            Scope {
                generation: Generation(0),
                ..scope()
            },
        ] {
            let report = SourceMailbox {
                scope: invalid,
                ..source()
            };
            assert_eq!(collect(invalid, report).err(), Some(InvalidScope));
        }
    }

    #[test]
    fn all_inputs_bind_to_the_same_tenant_company_mailbox_and_generation() -> Result<(), Denial> {
        let rows = [trustee(5)];
        let report = SourceMailbox {
            send_as: probe(&rows),
            ..source()
        };
        let estate = collect(scope(), report)?;
        let send = grant(5, SendAs);
        let decisions = [active(send)];
        for foreign in [
            Scope {
                tenant_id: 99,
                ..scope()
            },
            Scope {
                company_id: 99,
                ..scope()
            },
            Scope {
                mailbox_id: MailboxId::new(99).expect("positive mailbox"),
                ..scope()
            },
            Scope {
                generation: Generation(5),
                ..scope()
            },
        ] {
            let wrong = SourceMailbox {
                scope: foreign,
                ..report
            };
            assert_eq!(collect(scope(), wrong).err(), Some(InvalidScope));
            let mixed = [
                trustee(5),
                Trustee {
                    scope: foreign,
                    ..trustee(6)
                },
            ];
            let wrong = SourceMailbox {
                send_as: probe(&mixed),
                ..report
            };
            assert_eq!(collect(scope(), wrong).err(), Some(InvalidScope));

            let wrong = LiveMailbox {
                scope: foreign,
                ..live(&decisions)
            };
            assert_eq!(estate.verify_migration(wrong, &[send]), Err(InvalidScope));
            let wrong = Grant {
                scope: foreign,
                ..send
            };
            assert_eq!(
                estate.verify_migration(live(&[active(wrong)]), &[send]),
                Err(InvalidScope)
            );
            assert_eq!(
                estate.verify_migration(live(&decisions), &[wrong]),
                Err(InvalidScope)
            );
        }
        Ok(())
    }

    #[test]
    fn mixed_batch_requires_both_source_and_live_proof_for_each_trustee() -> Result<(), Denial> {
        let readers = [trustee(5), trustee(6)];
        let senders = [trustee(6)];
        let report = SourceMailbox {
            full_access: probe(&readers),
            send_on_behalf: probe(&senders),
            ..source()
        };
        let estate = collect(scope(), report)?;
        let read = grant(5, Read);
        let send = grant(6, SendOnBehalf);
        let wrong = grant(5, SendOnBehalf);
        let decisions = [active(send), active(read), active(wrong)];
        estate.verify_migration(live(&decisions), &[read, send])?;
        estate.verify_migration(live(&decisions), &[send])?;
        assert_eq!(
            estate.verify_migration(live(&decisions), &[read, wrong]),
            Err(Forbidden)
        );
        assert_eq!(
            estate.verify_migration(live(&decisions[1..]), &[read, send]),
            Err(Forbidden)
        );
        assert_eq!(
            estate.verify_migration(live(&decisions), &[read, read]),
            Err(Duplicate)
        );
        Ok(())
    }

    #[test]
    fn a_retry_rechecks_mailbox_and_exact_right_even_after_success() -> Result<(), Denial> {
        let rows = [trustee(5)];
        let report = SourceMailbox {
            send_as: probe(&rows),
            ..source()
        };
        let estate = collect(scope(), report)?;
        let send = grant(5, SendAs);
        let decisions = [active(send)];
        estate.verify_migration(live(&decisions), &[send])?;
        let other_modes = [active(grant(5, SendOnBehalf)), active(grant(5, Read))];
        assert_eq!(
            estate.verify_migration(live(&other_modes), &[send]),
            Err(Forbidden)
        );
        for state in [State::Revoked, State::Unavailable] {
            let disabled = LiveMailbox {
                state,
                ..live(&decisions)
            };
            assert_eq!(estate.verify_migration(disabled, &[send]), Err(Forbidden));
            let blocked = LiveRight { grant: send, state };
            assert_eq!(
                estate.verify_migration(live(&[blocked]), &[send]),
                Err(Forbidden)
            );
            for conflict in [[blocked, active(send)], [active(send), blocked]] {
                assert_eq!(
                    estate.verify_migration(live(&conflict), &[send]),
                    Err(Duplicate)
                );
            }
        }
        let legacy = LiveMailbox {
            independent_send_rights: false,
            ..live(&decisions)
        };
        assert_eq!(estate.verify_migration(legacy, &[send]), Err(Forbidden));
        Ok(())
    }

    #[test]
    fn shared_mailbox_visibility_kind_and_sent_copies_must_match() -> Result<(), Denial> {
        let estate = collect(scope(), source())?;
        assert!(estate.properties() == SHARED);
        for properties in [
            MailboxProperties {
                kind: MailboxKind::User {
                    owner: trustee(5).actor_id,
                },
                ..SHARED
            },
            MailboxProperties {
                hidden_from_address_lists: false,
                ..SHARED
            },
            MailboxProperties {
                copy_for_sent_as: true,
                ..SHARED
            },
            MailboxProperties {
                copy_for_send_on_behalf: false,
                ..SHARED
            },
        ] {
            let changed = LiveMailbox {
                properties,
                ..live(&[])
            };
            assert_eq!(estate.verify_migration(changed, &[]), Err(PropertyMismatch));
        }
        Ok(())
    }

    #[test]
    fn user_mailbox_rejects_self_delegation_and_duplicate_rows() -> Result<(), Denial> {
        let owner = trustee(5);
        let properties = MailboxProperties {
            kind: MailboxKind::User {
                owner: owner.actor_id,
            },
            ..SHARED
        };
        let readers = [trustee(6)];
        let report = SourceMailbox {
            properties,
            full_access: probe(&readers),
            ..source()
        };
        let estate = collect(scope(), report)?;
        let read = grant(6, Read);
        let rights = [active(read)];
        let target = LiveMailbox {
            properties,
            ..live(&rights)
        };
        estate.verify_migration(target, &[read])?;
        let owners = [owner];
        let invalid = SourceMailbox {
            send_as: probe(&owners),
            ..report
        };
        assert_eq!(collect(scope(), invalid).err(), Some(Forbidden));
        let duplicates = [trustee(6), trustee(6)];
        let invalid = SourceMailbox {
            full_access: probe(&duplicates),
            ..report
        };
        assert_eq!(collect(scope(), invalid).err(), Some(Duplicate));
        Ok(())
    }
}

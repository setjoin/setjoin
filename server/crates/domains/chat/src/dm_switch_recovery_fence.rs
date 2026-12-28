//! Offline recovery checks for private DMs (#1192) and team deltas (#1196).
//! Resolve approvals and source evidence independently of the recovered data.
//! Recheck with fresh evidence after revocation. Success grants no read or write access.

use std::collections::{BTreeMap, BTreeSet};

/// The local recovery boundary. Federation never changes these coordinates.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub company_id: i64,
    pub org_id: i64,
}

impl Scope {
    fn valid(self) -> bool {
        self.tenant_id > 0 && self.mailbox_id > 0 && self.company_id > 0 && self.org_id > 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Unavailable,
    InvalidWindow,
}

/// User IDs are local to an organization within the scoped tenant.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct Identity {
    pub org_id: i64,
    pub user_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum DmKind {
    Direct,
    Group,
}

#[derive(Clone, Copy)]
pub struct DmSnapshot<'a> {
    pub scope: Scope,
    pub thread_id: i64,
    pub kind: DmKind,
    pub members: &'a [Identity],
    pub message_count: u64,
}

#[derive(Clone, Copy)]
pub struct Mapping {
    pub source: Identity,
    pub destination: Identity,
    /// Both identities confirmed and currently authorized for this private thread.
    pub active: bool,
}

/// Trusted, complete mapping for this pair of threads, including unchanged peers.
#[derive(Clone, Copy)]
pub struct DmApproval<'a> {
    pub scope: Scope,
    pub source_id: i64,
    pub destination_id: i64,
    pub private_approved: bool,
    pub federation_approved: bool,
    pub mappings: &'a [Mapping],
}

/// Compare complete rosters at one checkpoint. Only external identities may be remapped.
pub fn verify_dm(
    approval: DmApproval<'_>,
    source: DmSnapshot<'_>,
    recovered: DmSnapshot<'_>,
) -> Result<(), Denial> {
    let count = approval.mappings.len();
    let valid_size = match source.kind {
        DmKind::Direct => count == 2,
        DmKind::Group => count >= 3,
    };
    if !approval.private_approved
        || !approval.scope.valid()
        || source.scope != approval.scope
        || recovered.scope != approval.scope
        || approval.source_id <= 0
        || approval.destination_id <= 0
        || source.thread_id != approval.source_id
        || recovered.thread_id != approval.destination_id
        || !valid_size
        || recovered.kind != source.kind
        || source.message_count != recovered.message_count
        || source.members.len() != count
        || recovered.members.len() != count
    {
        return Err(Denial::Unavailable);
    }

    let home = approval.scope.org_id;
    let mut local = false;
    let mut sources = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    let mut orgs = BTreeMap::new();
    let mut target_orgs = BTreeSet::new();
    for mapping in approval.mappings {
        let from = mapping.source;
        let to = mapping.destination;
        if !mapping.active
            || from.user_id <= 0
            || to.user_id <= 0
            || from.org_id <= 0
            || to.org_id <= 0
            || !sources.insert(from)
            || !destinations.insert(to)
        {
            return Err(Denial::Unavailable);
        }
        if from.org_id == home {
            if from != to {
                return Err(Denial::Unavailable);
            }
            local = true;
        } else {
            if !approval.federation_approved || to.org_id == home {
                return Err(Denial::Unavailable);
            }
            // Neither split one external organization nor merge two into one.
            match orgs.insert(from.org_id, to.org_id) {
                Some(previous) if previous != to.org_id => return Err(Denial::Unavailable),
                None if !target_orgs.insert(to.org_id) => return Err(Denial::Unavailable),
                _ => {}
            }
        }
    }
    if !local
        || !source.members.iter().all(|id| sources.remove(id))
        || !recovered.members.iter().all(|id| destinations.remove(id))
    {
        return Err(Denial::Unavailable);
    }
    Ok(())
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct TeamSwitch {
    pub scope: Scope,
    pub team_id: i64,
    pub epoch: u64,
}

/// Dense source log positions in (after, through], starting at the cutover cursor.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Window {
    pub switch: TeamSwitch,
    pub after: u64,
    pub through: u64,
}

/// Fresh authorization for this exact switch and complete source window.
#[derive(Clone, Copy)]
pub struct TeamReview {
    pub window: Window,
    pub authorized: bool,
    pub target_paused: bool,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub enum Membership {
    Active,
    Revoked,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Change {
    Membership {
        member_id: i64,
        version: u64,
        state: Membership,
    },
    Message {
        channel_id: i64,
        message_id: i64,
        author_id: i64,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Delta {
    pub switch: TeamSwitch,
    pub position: u64,
    pub change: Change,
}

/// Verify the complete post-switch projection, including removal tombstones.
/// Supply the original source positions on recovered rows. Membership versions
/// are independent of log order. Historical authorship survives a removal.
pub fn verify_team_recovery(
    review: TeamReview,
    source: &[Delta],
    recovered_window: Window,
    recovered: &[Delta],
) -> Result<(), Denial> {
    let window = review.window;
    let switch = window.switch;
    if !review.authorized
        || !review.target_paused
        || !switch.scope.valid()
        || switch.team_id <= 0
        || switch.epoch == 0
        || recovered_window != window
    {
        return Err(Denial::Unavailable);
    }
    if window.through <= window.after
        || usize::try_from(window.through - window.after) != Ok(source.len())
    {
        return Err(Denial::InvalidWindow);
    }

    let mut positions = BTreeSet::new();
    let mut seen_memberships = BTreeSet::new();
    let mut members = BTreeMap::new();
    let mut messages = BTreeMap::new();
    for row in source {
        if row.switch != switch
            || row.position <= window.after
            || row.position > window.through
            || !positions.insert(row.position)
        {
            return Err(Denial::Unavailable);
        }
        match row.change {
            Change::Membership {
                member_id,
                version,
                state,
            } => {
                if member_id <= 0
                    || version == 0
                    || !seen_memberships.insert((member_id, version, state))
                {
                    return Err(Denial::Unavailable);
                }
                // A removal wins ties even when a stale add arrives later.
                let key = (version, state == Membership::Revoked);
                let current = members.entry(member_id).or_insert((key, row));
                if key > current.0 {
                    *current = (key, row);
                }
            }
            Change::Message {
                channel_id,
                message_id,
                author_id,
            } => {
                if channel_id <= 0
                    || message_id <= 0
                    || author_id <= 0
                    || messages.insert(message_id, row).is_some()
                {
                    return Err(Denial::Unavailable);
                }
            }
        }
    }

    for row in recovered {
        let expected = match row.change {
            Change::Membership { member_id, .. } => members.remove(&member_id).map(|(_, row)| row),
            Change::Message { message_id, .. } => messages.remove(&message_id),
        };
        if expected != Some(row) {
            return Err(Denial::Unavailable);
        }
    }
    if !members.is_empty() || !messages.is_empty() {
        return Err(Denial::Unavailable);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::Unavailable;
    use Membership::{Active, Revoked};

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        mailbox_id: 2,
        company_id: 3,
        org_id: 4,
    };

    const fn identity(org_id: i64, user_id: i64) -> Identity {
        Identity { org_id, user_id }
    }

    const fn grant(source: Identity, destination: Identity) -> Mapping {
        Mapping {
            source,
            destination,
            active: true,
        }
    }

    const LOCAL: Identity = identity(SCOPE.org_id, 7);
    const PEER: Identity = identity(5, 7);
    const MAPPED: Identity = identity(6, 8);
    const HOME: Mapping = grant(LOCAL, LOCAL);
    const EXTERNAL: Mapping = grant(PEER, MAPPED);
    const APPROVAL: DmApproval<'static> = DmApproval {
        scope: SCOPE,
        source_id: 10,
        destination_id: 11,
        private_approved: true,
        federation_approved: true,
        mappings: &[HOME, EXTERNAL],
    };
    const SOURCE: DmSnapshot<'static> = DmSnapshot {
        scope: SCOPE,
        thread_id: 10,
        kind: DmKind::Direct,
        members: &[LOCAL, PEER],
        message_count: 12,
    };
    const TARGET: DmSnapshot<'static> = DmSnapshot {
        thread_id: 11,
        members: &[MAPPED, LOCAL],
        ..SOURCE
    };

    #[test]
    fn cross_org_ids_are_distinct_and_each_approval_is_required() {
        assert_eq!(verify_dm(APPROVAL, SOURCE, TARGET), Ok(()));
        let mut approval = APPROVAL;
        approval.private_approved = false;
        assert_eq!(verify_dm(approval, SOURCE, TARGET), Err(Unavailable));

        let mut internal = APPROVAL;
        internal.federation_approved = false;
        assert_eq!(verify_dm(internal, SOURCE, TARGET), Err(Unavailable));
        const UNCHANGED: &[Mapping] = &[HOME, grant(PEER, PEER)];
        internal.mappings = UNCHANGED;
        let target = DmSnapshot {
            members: SOURCE.members,
            ..TARGET
        };
        assert_eq!(verify_dm(internal, SOURCE, target), Err(Unavailable));

        for index in [0, 1] {
            let mut mappings = [HOME, EXTERNAL];
            mappings[index].active = false;
            let revoked = DmApproval {
                mappings: &mappings,
                ..APPROVAL
            };
            assert_eq!(verify_dm(revoked, SOURCE, TARGET), Err(Unavailable));
        }
    }

    #[test]
    fn local_dm_needs_no_federation_but_cannot_remap_a_local_member() {
        let other = identity(4, 9);
        let second = grant(other, other);
        let approval = DmApproval {
            federation_approved: false,
            mappings: &[HOME, second],
            ..APPROVAL
        };
        let source = DmSnapshot {
            members: &[LOCAL, other],
            ..SOURCE
        };
        let target = DmSnapshot {
            members: &[other, LOCAL],
            ..TARGET
        };
        assert_eq!(verify_dm(approval, source, target), Ok(()));
        let changed = Mapping {
            destination: MAPPED,
            ..second
        };
        let approval = DmApproval {
            mappings: &[HOME, changed],
            ..APPROVAL
        };
        assert_eq!(verify_dm(approval, source, TARGET), Err(Unavailable));
    }

    #[test]
    fn dm_checks_both_threads_exact_rosters_kind_and_counts() {
        for target in [
            DmSnapshot {
                thread_id: SOURCE.thread_id,
                ..TARGET
            },
            DmSnapshot {
                kind: DmKind::Group,
                ..TARGET
            },
            DmSnapshot {
                members: &[LOCAL],
                ..TARGET
            },
            DmSnapshot {
                members: &[LOCAL, LOCAL],
                ..TARGET
            },
            DmSnapshot {
                members: SOURCE.members,
                ..TARGET
            },
            DmSnapshot {
                message_count: 11,
                ..TARGET
            },
        ] {
            assert_eq!(verify_dm(APPROVAL, SOURCE, target), Err(Unavailable));
        }
        for source in [
            DmSnapshot {
                thread_id: 0,
                ..SOURCE
            },
            DmSnapshot {
                members: &[PEER, PEER],
                ..SOURCE
            },
        ] {
            assert_eq!(verify_dm(APPROVAL, source, TARGET), Err(Unavailable));
        }
    }

    // Supply matching rosters so that only the mapping itself can fail.
    fn check_mappings(kind: DmKind, mappings: &[Mapping]) -> Result<(), Denial> {
        let before: Vec<_> = mappings.iter().map(|m| m.source).collect();
        let after: Vec<_> = mappings.iter().map(|m| m.destination).collect();
        verify_dm(
            DmApproval {
                mappings,
                ..APPROVAL
            },
            DmSnapshot {
                kind,
                members: &before,
                ..SOURCE
            },
            DmSnapshot {
                kind,
                members: &after,
                ..TARGET
            },
        )
    }

    #[test]
    fn external_mappings_preserve_organization_and_user_boundaries() {
        let third = grant(identity(5, 9), identity(6, 10));
        let group = [HOME, EXTERNAL, third];
        assert_eq!(check_mappings(DmKind::Group, &group), Ok(()));
        assert_eq!(check_mappings(DmKind::Direct, &group), Err(Unavailable));
        assert_eq!(
            check_mappings(DmKind::Group, &[HOME, EXTERNAL]),
            Err(Unavailable)
        );
        assert_eq!(
            check_mappings(DmKind::Direct, &[EXTERNAL, third]),
            Err(Unavailable)
        );

        for invalid in [
            grant(PEER, third.destination),
            grant(third.source, MAPPED),
            grant(identity(0, 9), third.destination),
            grant(third.source, identity(6, -1)),
            grant(third.source, identity(4, 9)),
            grant(identity(12, 9), third.destination),
            grant(third.source, identity(12, 10)),
        ] {
            let group = [HOME, EXTERNAL, invalid];
            assert_eq!(check_mappings(DmKind::Group, &group), Err(Unavailable));
        }
    }

    const SWITCH: TeamSwitch = TeamSwitch {
        scope: SCOPE,
        team_id: 14,
        epoch: 2,
    };
    const WINDOW: Window = Window {
        switch: SWITCH,
        after: 20,
        through: 23,
    };
    const REVIEW: TeamReview = TeamReview {
        window: WINDOW,
        authorized: true,
        target_paused: true,
    };

    const fn membership(position: u64, version: u64, state: Membership) -> Delta {
        Delta {
            switch: SWITCH,
            position,
            change: Change::Membership {
                member_id: 7,
                version,
                state,
            },
        }
    }

    const fn message(channel_id: i64, message_id: i64, author_id: i64) -> Delta {
        Delta {
            switch: SWITCH,
            position: 22,
            change: Change::Message {
                channel_id,
                message_id,
                author_id,
            },
        }
    }

    const ADD: Delta = membership(21, 1, Active);
    const MESSAGE: Delta = message(15, 16, 7);
    const REMOVE: Delta = membership(23, 2, Revoked);
    const LOG: [Delta; 3] = [ADD, MESSAGE, REMOVE];
    const RECOVERED: [Delta; 2] = [REMOVE, MESSAGE];

    #[test]
    fn matching_invalid_scope_is_still_denied() {
        let scope = Scope {
            mailbox_id: 0,
            ..SCOPE
        };
        let approval = DmApproval { scope, ..APPROVAL };
        let source = DmSnapshot { scope, ..SOURCE };
        let target = DmSnapshot { scope, ..TARGET };
        assert_eq!(verify_dm(approval, source, target), Err(Unavailable));

        for switch in [
            TeamSwitch { scope, ..SWITCH },
            TeamSwitch {
                team_id: -1,
                ..SWITCH
            },
            TeamSwitch { epoch: 0, ..SWITCH },
        ] {
            let window = Window { switch, ..WINDOW };
            let review = TeamReview { window, ..REVIEW };
            let log = LOG.map(|row| Delta { switch, ..row });
            let rows = RECOVERED.map(|row| Delta { switch, ..row });
            assert_eq!(
                verify_team_recovery(review, &log, window, &rows),
                Err(Unavailable)
            );
        }
    }

    #[test]
    fn scope_is_checked_independently_on_both_sides() {
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                mailbox_id: 9,
                ..SCOPE
            },
            Scope {
                company_id: 9,
                ..SCOPE
            },
            Scope { org_id: 9, ..SCOPE },
        ] {
            let source = DmSnapshot { scope, ..SOURCE };
            let target = DmSnapshot { scope, ..TARGET };
            assert_eq!(verify_dm(APPROVAL, source, TARGET), Err(Unavailable));
            assert_eq!(verify_dm(APPROVAL, SOURCE, target), Err(Unavailable));
            check_foreign_switch(TeamSwitch { scope, ..SWITCH });
        }
        check_foreign_switch(TeamSwitch {
            team_id: 9,
            ..SWITCH
        });
        check_foreign_switch(TeamSwitch { epoch: 1, ..SWITCH });
    }

    fn check_foreign_switch(switch: TeamSwitch) {
        let window = Window { switch, ..WINDOW };
        assert_eq!(
            verify_team_recovery(REVIEW, &LOG, window, &RECOVERED),
            Err(Unavailable)
        );
        for index in [0, 1] {
            let mut log = LOG;
            log[index].switch = switch;
            assert_eq!(
                verify_team_recovery(REVIEW, &log, WINDOW, &RECOVERED),
                Err(Unavailable)
            );
            let mut rows = RECOVERED;
            rows[index].switch = switch;
            assert_eq!(
                verify_team_recovery(REVIEW, &LOG, WINDOW, &rows),
                Err(Unavailable)
            );
        }
    }

    #[test]
    fn removal_wins_over_older_or_tied_adds_without_erasing_authorship() {
        for version in [1, 2] {
            let add = membership(21, version, Active);
            for log in [[add, MESSAGE, REMOVE], [REMOVE, MESSAGE, add]] {
                assert_eq!(
                    verify_team_recovery(REVIEW, &log, WINDOW, &RECOVERED),
                    Ok(())
                );
                for rows in [
                    &[add, MESSAGE][..],
                    &[MESSAGE],
                    &[REMOVE],
                    &[REMOVE, REMOVE],
                ] {
                    assert_eq!(
                        verify_team_recovery(REVIEW, &log, WINDOW, rows),
                        Err(Unavailable)
                    );
                }
            }
        }
    }

    #[test]
    fn strictly_newer_rejoin_supersedes_a_tombstone() {
        let rejoin = membership(21, 3, Active);
        let log = [REMOVE, rejoin, MESSAGE];
        let rows = [MESSAGE, rejoin];
        assert_eq!(verify_team_recovery(REVIEW, &log, WINDOW, &rows), Ok(()));
        assert_eq!(
            verify_team_recovery(REVIEW, &log, WINDOW, &RECOVERED),
            Err(Unavailable)
        );
    }

    #[test]
    fn recovery_requires_current_authority_and_exact_window() {
        for review in [
            TeamReview {
                authorized: false,
                ..REVIEW
            },
            TeamReview {
                target_paused: false,
                ..REVIEW
            },
        ] {
            assert_eq!(
                verify_team_recovery(review, &LOG, WINDOW, &RECOVERED),
                Err(Unavailable)
            );
        }
        let stale = Window {
            after: 19,
            ..WINDOW
        };
        assert_eq!(
            verify_team_recovery(REVIEW, &LOG, stale, &RECOVERED),
            Err(Unavailable)
        );
        for through in [0, 20, 22, 24, u64::MAX] {
            let window = Window { through, ..WINDOW };
            let review = TeamReview { window, ..REVIEW };
            assert_eq!(
                verify_team_recovery(review, &LOG, window, &RECOVERED),
                Err(Denial::InvalidWindow)
            );
        }
    }

    #[test]
    fn reject_gaps_duplicates_and_invalid_source_rows() {
        for invalid in [message(0, 16, 7), message(15, -1, 7), message(15, 16, 0)] {
            let log = [ADD, invalid, REMOVE];
            let rows = [REMOVE, invalid];
            assert_eq!(
                verify_team_recovery(REVIEW, &log, WINDOW, &rows),
                Err(Unavailable)
            );
        }
        for invalid in [
            Delta {
                position: 20,
                ..ADD
            },
            Delta {
                position: 22,
                ..ADD
            },
            Delta {
                position: 24,
                ..ADD
            },
            Delta {
                position: 21,
                ..MESSAGE
            },
            membership(21, 0, Active),
            membership(21, 2, Revoked),
        ] {
            let log = [invalid, MESSAGE, REMOVE];
            assert_eq!(
                verify_team_recovery(REVIEW, &log, WINDOW, &RECOVERED),
                Err(Unavailable)
            );
        }
    }

    #[test]
    fn message_identity_channel_author_and_position_must_survive() {
        for changed in [
            Delta {
                position: 21,
                ..MESSAGE
            },
            message(17, 16, 7),
            message(15, 17, 7),
            message(15, 16, 8),
        ] {
            let rows = [REMOVE, changed];
            assert_eq!(
                verify_team_recovery(REVIEW, &LOG, WINDOW, &rows),
                Err(Unavailable)
            );
        }
    }
}

//! Preview the complete proposed tag hierarchy for one item. Supply the
//! organization's trusted floor independently of the proposed tags. Every
//! enabled duration, including an archive fallback, must meet that floor.
//! Retain on error and recheck authority, policy and holds before writing.
//! Expiry permits disposition review only. This guard cannot release a lock.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::{self as protections, Hold, Item, SearchMatches};
use crate::retention_label_cascade::{
    self as cascade, PolicyTags, RetentionAction, RetentionPolicyTag,
};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct RegulatoryFloor {
    pub tenant_id: i64,
    pub days: i64,
}

/// A server-resolved assignment projected onto the exact target item.
#[derive(Clone, Copy)]
pub struct Assignment {
    pub item: Item,
    pub tag: RetentionPolicyTag,
}

/// Use one verified snapshot. Missing tags mean verified absence. A present
/// disabled tag stops inheritance. Archive is a move-only fallback.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub item: Item,
    pub start_unix_seconds: i64,
    pub folder: Option<Assignment>,
    pub default_policy: Option<Assignment>,
    pub archive: Option<Assignment>,
    /// None means incomplete. Some(&[]) means confirmed empty.
    pub holds: Option<&'a [Hold]>,
    /// Unknown membership leaves applicable in-place holds in force.
    pub matches: Option<SearchMatches<'a>>,
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Resolution {
    LegalHold,
    ExplicitLock,
    Tags {
        report: cascade::Resolution,
        /// First instant the selected action is due, including any longer
        /// preservation period. Disabled and untagged items have no deadline.
        expires_at_unix_seconds: Option<i64>,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidTime,
    InvalidFloor,
    InvalidTag,
    BelowRegulatoryFloor,
    IncompleteHolds,
    Hold(protections::Error),
}

fn require_direct_user(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if user != admin || guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Both principals must come from the same live request. Even a global
/// compliance writer is restricted here to the authenticated user's tenant.
pub fn resolve(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    floor: RegulatoryFloor,
    snapshot: Snapshot<'_>,
    now_unix_seconds: i64,
) -> Result<Resolution, Error> {
    require_direct_user(
        (user.user(), user.generation()),
        (admin.actor(), admin.generation()),
        user.is_guest(),
        user.impersonator(),
        user.agent_grant_id(),
    )?;
    resolve_for(
        user.domain_id(),
        |required| admin.require_global_permission(required).is_ok(),
        floor,
        snapshot,
        now_unix_seconds,
    )
}

fn resolve_for(
    tenant: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    floor: RegulatoryFloor,
    snapshot: Snapshot<'_>,
    now: i64,
) -> Result<Resolution, Error> {
    let item = snapshot.item;
    let assignments = [snapshot.folder, snapshot.default_policy, snapshot.archive];
    if item.tenant_id <= 0
        || tenant != Some(item.tenant_id)
        || floor.tenant_id != item.tenant_id
        || item.mailbox_id <= 0
        || item.item_id <= 0
        || !has_global(&["compliance.write"])
        || assignments.iter().flatten().any(|a| a.item != item)
        || snapshot.matches.is_some_and(|m| m.item != item)
    {
        return Err(Error::Forbidden);
    }
    let start = snapshot.start_unix_seconds;
    if !(0..=MAX_UNIX_SECONDS).contains(&now) || !(0..=now).contains(&start) {
        return Err(Error::InvalidTime);
    }
    let holds = snapshot.holds.ok_or(Error::IncompleteHolds)?;
    if holds.len() > protections::MAX_HOLDS {
        return Err(Error::Hold(protections::Error::TooManyHolds));
    }
    if holds.iter().any(|h| h.tenant_id != item.tenant_id) {
        return Err(Error::Forbidden);
    }

    // Check even masked schedules before resolving hold membership. A hold
    // today must not make an unsafe policy admissible after its release.
    protections::expiry_after_days(start, floor.days).map_err(|_| Error::InvalidFloor)?;
    for assignment in assignments.into_iter().flatten() {
        // One tag may be assigned twice, but cannot have two definitions.
        if assignments
            .iter()
            .flatten()
            .any(|other| other.tag.id == assignment.tag.id && other.tag != assignment.tag)
        {
            return Err(Error::InvalidTag);
        }
        if let Some(days) = assignment.tag.retention_days {
            protections::expiry_after_days(start, days).map_err(|_| Error::InvalidTime)?;
            if days < floor.days {
                return Err(Error::BelowRegulatoryFloor);
            }
        }
    }
    let protection = protections::resolve(item.tenant_id, item, holds, snapshot.matches, now)
        .map_err(Error::Hold)?
        .retention_holds();
    let report = cascade::resolve(
        PolicyTags {
            personal: None,
            folder: snapshot.folder.map(|a| a.tag),
            default: snapshot.default_policy.map(|a| a.tag),
        },
        snapshot.archive.map(|a| a.tag),
        protection,
        start,
        now,
    )
    .map_err(|_| Error::InvalidTag)?;
    if protection.litigation || protection.in_place {
        return Ok(Resolution::LegalHold);
    }
    if protection.retention_lock {
        return Ok(Resolution::ExplicitLock);
    }

    let days = match report.inherited {
        Some((_, tag)) if tag.action == RetentionAction::MoveToArchive => tag.retention_days,
        Some((_, tag)) if tag.retention_days.is_some() => report
            .preservation
            .and_then(|(_, policy)| policy.retention_days),
        _ => None,
    };
    let expires_at_unix_seconds = days
        .map(|days| protections::expiry_after_days(start, days))
        .transpose()
        .map_err(|_| Error::InvalidTime)?;
    Ok(Resolution::Tags {
        report,
        expires_at_unix_seconds,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use cascade::{Decision, Source};
    use protections::Scope;

    const DAY: i64 = 86_400;
    const ITEM: Item = Item {
        tenant_id: 1,
        mailbox_id: 2,
        item_id: 3,
    };
    const FLOOR: RegulatoryFloor = RegulatoryFloor {
        tenant_id: 1,
        days: 2,
    };
    const FOLDER: Assignment = Assignment {
        item: ITEM,
        tag: RetentionPolicyTag {
            id: 10,
            action: RetentionAction::MarkAsPastRetentionLimit,
            retention_days: Some(2),
        },
    };
    const DEFAULT: Assignment = Assignment {
        item: ITEM,
        tag: RetentionPolicyTag {
            id: 11,
            action: RetentionAction::PermanentlyDelete,
            retention_days: Some(3),
        },
    };
    const ARCHIVE: Assignment = Assignment {
        item: ITEM,
        tag: RetentionPolicyTag {
            id: 12,
            action: RetentionAction::MoveToArchive,
            retention_days: Some(4),
        },
    };
    const SNAPSHOT: Snapshot<'static> = Snapshot {
        item: ITEM,
        start_unix_seconds: 7,
        folder: Some(FOLDER),
        default_policy: Some(DEFAULT),
        archive: Some(ARCHIVE),
        holds: Some(&[]),
        matches: None,
    };
    const LOCK: Hold = Hold {
        tenant_id: 1,
        hold_id: 20,
        scope: Scope::PreservationLock {
            mailbox_id: Some(2),
        },
        placed_at_unix_seconds: 0,
        expires_at_unix_seconds: Some(6 * DAY),
        released_at_unix_seconds: None,
    };
    const LEGAL: Hold = Hold {
        hold_id: 21,
        scope: Scope::Litigation { mailbox_id: 2 },
        expires_at_unix_seconds: Some(5 * DAY),
        ..LOCK
    };

    fn evaluate(snapshot: Snapshot<'_>, now: i64) -> Result<Resolution, Error> {
        resolve_for(Some(1), |p| p == ["compliance.write"], FLOOR, snapshot, now)
    }

    #[test]
    fn only_matching_direct_principals_can_enter() -> Result<(), setjoin_contracts::ids::InvalidId>
    {
        let actor = ActorId::new(1)?;
        let user = (actor, Generation(4));
        assert_eq!(require_direct_user(user, user, false, None, None), Ok(()));
        for (admin, guest, impersonator, grant) in [
            ((ActorId::new(2)?, Generation(4)), false, None, None),
            ((actor, Generation(5)), false, None, None),
            (user, true, None, None),
            (user, false, Some(actor), None),
            (user, false, None, Some("")),
            (user, false, None, Some("agent")),
        ] {
            assert_eq!(
                require_direct_user(user, admin, guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
        Ok(())
    }

    #[test]
    fn tenant_and_write_authority_precede_clock_and_policy_errors() {
        let check = |tenant, permission: &str, floor| {
            resolve_for(tenant, |p| p == [permission], floor, SNAPSHOT, -1)
        };
        for tenant in [None, Some(-1), Some(0), Some(2)] {
            assert_eq!(
                check(tenant, "compliance.write", FLOOR),
                Err(Error::Forbidden)
            );
        }
        for permission in ["compliance.read", "audit.export", "mail.export", ""] {
            assert_eq!(check(Some(1), permission, FLOOR), Err(Error::Forbidden));
        }
        let foreign = RegulatoryFloor {
            tenant_id: 2,
            ..FLOOR
        };
        assert_eq!(
            check(Some(1), "compliance.write", foreign),
            Err(Error::Forbidden)
        );
        assert_eq!(
            check(Some(1), "compliance.write", FLOOR),
            Err(Error::InvalidTime)
        );
    }

    #[test]
    fn even_shadowed_evidence_must_match_the_target() {
        for item in [
            Item {
                tenant_id: 2,
                ..ITEM
            },
            Item {
                mailbox_id: 3,
                ..ITEM
            },
            Item { item_id: 4, ..ITEM },
        ] {
            let archive = Some(Assignment { item, ..ARCHIVE });
            assert_eq!(
                evaluate(
                    Snapshot {
                        archive,
                        ..SNAPSHOT
                    },
                    DAY
                ),
                Err(Error::Forbidden)
            );
            let matches = Some(SearchMatches {
                item,
                search_ids: &[],
            });
            assert_eq!(
                evaluate(
                    Snapshot {
                        matches,
                        ..SNAPSHOT
                    },
                    DAY
                ),
                Err(Error::Forbidden)
            );
        }
        let foreign = [Hold {
            tenant_id: 2,
            ..LOCK
        }];
        assert_eq!(
            evaluate(
                Snapshot {
                    holds: Some(&foreign),
                    ..SNAPSHOT
                },
                DAY
            ),
            Err(Error::Forbidden)
        );
    }

    #[test]
    fn legal_hold_then_lock_block_all_actions_until_exclusive_expiry() {
        for holds in [[LOCK, LEGAL], [LEGAL, LOCK]] {
            for folder in [Some(FOLDER), None] {
                let snapshot = Snapshot {
                    holds: Some(&holds),
                    folder,
                    default_policy: None,
                    ..SNAPSHOT
                };
                assert_eq!(evaluate(snapshot, 5 * DAY - 1), Ok(Resolution::LegalHold));
                assert_eq!(evaluate(snapshot, 5 * DAY), Ok(Resolution::ExplicitLock));
                assert_eq!(
                    evaluate(snapshot, 6 * DAY),
                    evaluate(
                        Snapshot {
                            folder,
                            default_policy: None,
                            ..SNAPSHOT
                        },
                        6 * DAY
                    )
                );
            }
        }
    }

    #[test]
    fn incomplete_evidence_never_clears_protection() {
        let mut snapshot = Snapshot {
            holds: None,
            ..SNAPSHOT
        };
        assert_eq!(evaluate(snapshot, DAY), Err(Error::IncompleteHolds));
        let holds = [
            Hold {
                scope: Scope::InPlaceQuery {
                    mailbox_id: 2,
                    search_id: 8,
                },
                ..LEGAL
            },
            LOCK,
        ];
        snapshot.holds = Some(&holds);
        assert_eq!(evaluate(snapshot, DAY), Ok(Resolution::LegalHold));
        snapshot.matches = Some(SearchMatches {
            item: ITEM,
            search_ids: &[],
        });
        assert_eq!(evaluate(snapshot, DAY), Ok(Resolution::ExplicitLock));
        snapshot.holds = Some(&[LOCK, LOCK]);
        assert_eq!(
            evaluate(snapshot, DAY),
            Err(Error::Hold(protections::Error::DuplicateHold))
        );
    }

    #[test]
    fn specificity_selects_action_but_longer_preservation_delays_it() -> Result<(), Error> {
        let mut snapshot = SNAPSHOT;
        for (source, days, decision) in [
            (Source::Folder, 3, Decision::MarkAsPastRetentionLimit),
            (Source::Default, 3, Decision::RetainExpired),
            (Source::Archive, 4, Decision::MoveToArchive),
        ] {
            let expiry = 7 + days * DAY;
            for (now, expected) in [(expiry - 1, Decision::RetainNotDue), (expiry, decision)] {
                let Resolution::Tags {
                    report,
                    expires_at_unix_seconds,
                } = evaluate(snapshot, now)?
                else {
                    panic!("expected a tag decision");
                };
                assert_eq!(report.inherited.map(|(s, _)| s), Some(source));
                assert_eq!(report.decision, expected);
                assert_eq!(expires_at_unix_seconds, Some(expiry));
            }
            match source {
                Source::Folder => snapshot.folder = None,
                Source::Default => snapshot.default_policy = None,
                _ => {}
            }
        }
        Ok(())
    }

    #[test]
    fn disabled_folder_and_absent_tags_never_schedule_deletion() {
        let mut disabled = FOLDER;
        disabled.tag.retention_days = None;
        let snapshot = Snapshot {
            folder: Some(disabled),
            ..SNAPSHOT
        };
        assert!(matches!(
            evaluate(snapshot, 9 * DAY),
            Ok(Resolution::Tags {
                report: cascade::Resolution {
                    decision: Decision::RetainDisabled,
                    ..
                },
                expires_at_unix_seconds: None,
            })
        ));
        let empty = Snapshot {
            folder: None,
            default_policy: None,
            archive: None,
            ..SNAPSHOT
        };
        assert!(matches!(
            evaluate(empty, 9 * DAY),
            Ok(Resolution::Tags {
                report: cascade::Resolution {
                    decision: Decision::RetainUntagged,
                    ..
                },
                expires_at_unix_seconds: None,
            })
        ));
    }

    #[test]
    fn floor_applies_to_every_proposed_duration_even_under_hold() {
        for mut assignment in [FOLDER, DEFAULT, ARCHIVE] {
            assignment.tag.retention_days = Some(1);
            let mut snapshot = Snapshot {
                holds: Some(&[LEGAL]),
                ..SNAPSHOT
            };
            match assignment.tag.action {
                RetentionAction::MoveToArchive => snapshot.archive = Some(assignment),
                RetentionAction::PermanentlyDelete => snapshot.default_policy = Some(assignment),
                _ => snapshot.folder = Some(assignment),
            }
            assert_eq!(evaluate(snapshot, DAY), Err(Error::BelowRegulatoryFloor));
        }
        let mut reduced = DEFAULT;
        reduced.tag.retention_days = Some(FLOOR.days);
        let snapshot = Snapshot {
            default_policy: Some(reduced),
            ..SNAPSHOT
        };
        assert!(matches!(
            evaluate(snapshot, DAY),
            Ok(Resolution::Tags {
                expires_at_unix_seconds: Some(172_807),
                ..
            })
        ));
    }

    #[test]
    fn repeated_tag_ids_must_agree_even_under_lock() {
        let mut snapshot = Snapshot {
            default_policy: Some(FOLDER),
            holds: Some(&[LOCK]),
            ..SNAPSHOT
        };
        assert_eq!(evaluate(snapshot, DAY), Ok(Resolution::ExplicitLock));
        let mut conflicting = FOLDER;
        conflicting.tag.retention_days = Some(3);
        snapshot.default_policy = Some(conflicting);
        assert_eq!(evaluate(snapshot, DAY), Err(Error::InvalidTag));
        conflicting.tag.retention_days = FOLDER.tag.retention_days;
        conflicting.tag.action = RetentionAction::PermanentlyDelete;
        snapshot.default_policy = Some(conflicting);
        assert_eq!(evaluate(snapshot, DAY), Err(Error::InvalidTag));
    }

    #[test]
    fn invalid_archive_and_tag_identity_fail_even_when_masked() {
        let mut snapshot = Snapshot {
            archive: Some(DEFAULT),
            holds: Some(&[LOCK]),
            ..SNAPSHOT
        };
        assert_eq!(evaluate(snapshot, DAY), Err(Error::InvalidTag));
        let mut archive = ARCHIVE;
        archive.tag.id = 0;
        snapshot.archive = Some(archive);
        assert_eq!(evaluate(snapshot, DAY), Err(Error::InvalidTag));
    }

    #[test]
    fn clock_floor_and_deadlines_are_checked_without_clamping() {
        for now in [-1, 6, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(evaluate(SNAPSHOT, now), Err(Error::InvalidTime));
        }
        for days in [-1, 0, i64::MAX] {
            let floor = RegulatoryFloor { days, ..FLOOR };
            assert_eq!(
                resolve_for(Some(1), |_| true, floor, SNAPSHOT, DAY),
                Err(Error::InvalidFloor)
            );
            let mut archive = ARCHIVE;
            archive.tag.retention_days = Some(days);
            assert_eq!(
                evaluate(
                    Snapshot {
                        archive: Some(archive),
                        ..SNAPSHOT
                    },
                    DAY
                ),
                Err(Error::InvalidTime)
            );
        }
        let mut snapshot = Snapshot {
            start_unix_seconds: -1,
            ..SNAPSHOT
        };
        assert_eq!(evaluate(snapshot, DAY), Err(Error::InvalidTime));
        snapshot.start_unix_seconds = MAX_UNIX_SECONDS - 4 * DAY;
        assert!(evaluate(snapshot, MAX_UNIX_SECONDS).is_ok());
        snapshot.start_unix_seconds += 1;
        assert_eq!(
            evaluate(snapshot, MAX_UNIX_SECONDS),
            Err(Error::InvalidTime)
        );
    }
}

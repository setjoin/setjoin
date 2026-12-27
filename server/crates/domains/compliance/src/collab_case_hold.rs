//! G21 Stage A. Evaluate a complete, trusted snapshot for one authenticated tenant.
//! The caller supplies live grants and a trusted clock, and must recheck protection
//! at commit. Errors block purge. No decision grants read access or performs I/O.
#![forbid(unsafe_code)]

use crate::hold_scope_resolver::expiry_after_days;
use std::collections::btree_map::{BTreeMap, Entry};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    ChatMessage,
    Attachment,
    Recording,
    Transcript,
}

/// Related artifacts share the source of their conversation or meeting.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Source {
    Channel(i64),
    Meeting(i64),
}

impl Source {
    fn valid(self) -> bool {
        match self {
            Self::Channel(id) | Self::Meeting(id) => id > 0,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Item {
    pub tenant_id: i64,
    pub source: Source,
    pub kind: Kind,
    pub item_id: i64,
    pub created_at_unix_seconds: i64,
}

#[derive(Clone, Copy)]
pub enum Scope {
    Tenant,
    Source(Source),
    Kind(Kind),
    /// Item IDs are unique within a tenant and kind.
    Item {
        kind: Kind,
        item_id: i64,
    },
}

#[derive(Clone, Copy)]
pub struct Target {
    pub tenant_id: i64,
    pub scope: Scope,
}

impl Target {
    fn validate(self, tenant_id: i64) -> Result<(), Error> {
        if self.tenant_id != tenant_id {
            return Err(Error::TenantMismatch);
        }
        match self.scope {
            Scope::Source(source) if !source.valid() => Err(Error::InvalidId),
            Scope::Item { item_id, .. } if item_id <= 0 => Err(Error::InvalidId),
            _ => Ok(()),
        }
    }

    fn covers(self, item: Item) -> bool {
        match self.scope {
            Scope::Tenant => true,
            Scope::Source(source) => source == item.source,
            Scope::Kind(kind) => kind == item.kind,
            Scope::Item { kind, item_id } => (kind, item_id) == (item.kind, item.item_id),
        }
    }
}

#[derive(Clone, Copy)]
pub struct RetentionPolicy {
    pub target: Target,
    /// Positive 24-hour days from creation. None means indefinite retention.
    pub retain_days: Option<i64>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Case {
    pub tenant_id: i64,
    pub case_id: i64,
    pub custodian_id: i64,
}

/// Authenticated identity, independent of the grant and requested hold.
#[derive(Clone, Copy)]
pub struct Actor {
    pub tenant_id: i64,
    pub user_id: i64,
}

/// Current authority from the server for this exact tenant, case, custodian and hold.
#[derive(Clone, Copy)]
pub struct ReleaseGrant {
    pub case: Case,
    pub hold_id: i64,
}

struct Hold {
    case: Case,
    target: Target,
    released: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidId,
    InvalidTime,
    TenantMismatch,
    DuplicateHold,
    UnknownHold,
    AlreadyReleased,
    Forbidden,
}

/// Only EligibleForPurge clears this preflight.
#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    LegalHold,
    RetainIndefinitely,
    RetainUntil { unix_seconds: i64 },
    NoMatchingPolicy,
    EligibleForPurge,
}

/// Hold IDs stay reserved after release. A case can cover multiple targets.
pub struct CaseHolds {
    tenant_id: i64,
    holds: BTreeMap<i64, Hold>,
}

impl CaseHolds {
    /// Bind the inventory to the authenticated tenant before loading any rows.
    pub fn new(tenant_id: i64) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidId);
        }
        Ok(Self {
            tenant_id,
            holds: BTreeMap::new(),
        })
    }

    pub fn place(&mut self, hold_id: i64, case: Case, target: Target) -> Result<(), Error> {
        if case.tenant_id != self.tenant_id {
            return Err(Error::TenantMismatch);
        }
        target.validate(self.tenant_id)?;
        if hold_id <= 0 || case.case_id <= 0 || case.custodian_id <= 0 {
            return Err(Error::InvalidId);
        }
        let Entry::Vacant(slot) = self.holds.entry(hold_id) else {
            return Err(Error::DuplicateHold);
        };
        slot.insert(Hold {
            case,
            target,
            released: false,
        });
        Ok(())
    }

    /// Release just one binding. Custodian identity alone is insufficient.
    pub fn release(
        &mut self,
        hold_id: i64,
        actor: Actor,
        grant: Option<ReleaseGrant>,
    ) -> Result<(), Error> {
        let grant = grant.ok_or(Error::Forbidden)?;
        if actor.tenant_id != self.tenant_id || grant.case.tenant_id != self.tenant_id {
            return Err(Error::TenantMismatch);
        }
        if actor.user_id != grant.case.custodian_id || grant.hold_id != hold_id {
            return Err(Error::Forbidden);
        }
        let hold = self.holds.get_mut(&hold_id).ok_or(Error::UnknownHold)?;
        if grant.case != hold.case {
            return Err(Error::Forbidden);
        }
        if hold.released {
            return Err(Error::AlreadyReleased);
        }
        hold.released = true;
        Ok(())
    }

    /// Supply all policies. Any active matching hold or retention window vetoes
    /// purge. A finite window ends exactly at its exclusive UTC deadline.
    pub fn evaluate(
        &self,
        item: Item,
        policies: &[RetentionPolicy],
        now_unix_seconds: i64,
    ) -> Result<Decision, Error> {
        if item.tenant_id != self.tenant_id {
            return Err(Error::TenantMismatch);
        }
        if item.item_id <= 0 || !item.source.valid() {
            return Err(Error::InvalidId);
        }
        if !(0..=now_unix_seconds).contains(&item.created_at_unix_seconds)
            || now_unix_seconds > MAX_UNIX_SECONDS
        {
            return Err(Error::InvalidTime);
        }

        let mut longest = None;
        let mut indefinite = false;
        for policy in policies {
            policy.target.validate(self.tenant_id)?;
            if !policy.target.covers(item) {
                continue;
            }
            match policy.retain_days {
                None => indefinite = true,
                Some(days) => {
                    let until = expiry_after_days(item.created_at_unix_seconds, days)
                        .map_err(|_| Error::InvalidTime)?;
                    longest = longest.max(Some(until));
                }
            }
        }

        if self
            .holds
            .values()
            .any(|h| !h.released && h.target.covers(item))
        {
            return Ok(Decision::LegalHold);
        }
        if indefinite {
            return Ok(Decision::RetainIndefinitely);
        }
        match longest {
            None => Ok(Decision::NoMatchingPolicy),
            Some(unix_seconds) if now_unix_seconds < unix_seconds => {
                Ok(Decision::RetainUntil { unix_seconds })
            }
            Some(_) => Ok(Decision::EligibleForPurge),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: i64 = 86_400;
    const ALL: Target = Target {
        tenant_id: 1,
        scope: Scope::Tenant,
    };
    const SHORT: RetentionPolicy = RetentionPolicy {
        target: ALL,
        retain_days: Some(1),
    };
    const CASE: Case = Case {
        tenant_id: 1,
        case_id: 10,
        custodian_id: 20,
    };
    const ACTOR: Actor = Actor {
        tenant_id: 1,
        user_id: 20,
    };
    const GRANT: ReleaseGrant = ReleaseGrant {
        case: CASE,
        hold_id: 30,
    };

    fn item(kind: Kind) -> Item {
        Item {
            tenant_id: 1,
            source: match kind {
                Kind::ChatMessage | Kind::Attachment => Source::Channel(5),
                Kind::Recording | Kind::Transcript => Source::Meeting(5),
            },
            kind,
            item_id: 7,
            created_at_unix_seconds: 100,
        }
    }

    #[test]
    fn every_artifact_stays_held_until_the_last_case_releases() -> Result<(), Error> {
        let other = Case {
            case_id: 11,
            ..CASE
        };
        let second = ReleaseGrant {
            case: other,
            hold_id: 31,
        };
        for kind in [
            Kind::ChatMessage,
            Kind::Attachment,
            Kind::Recording,
            Kind::Transcript,
        ] {
            let item = item(kind);
            let source = Target {
                scope: Scope::Source(item.source),
                ..ALL
            };
            let mut holds = CaseHolds::new(1)?;
            holds.place(30, CASE, ALL)?;
            holds.place(31, other, source)?;
            let check = |holds: &CaseHolds| holds.evaluate(item, &[SHORT], 2 * DAY);
            assert_eq!(check(&holds), Ok(Decision::LegalHold));
            holds.release(30, ACTOR, Some(GRANT))?;
            assert_eq!(check(&holds), Ok(Decision::LegalHold));
            holds.release(31, ACTOR, Some(second))?;
            assert_eq!(check(&holds), Ok(Decision::EligibleForPurge));
        }
        Ok(())
    }

    #[test]
    fn release_preserves_longest_retention_in_either_policy_order() -> Result<(), Error> {
        let mut holds = CaseHolds::new(1)?;
        let item = item(Kind::Recording);
        let long = RetentionPolicy {
            target: Target {
                scope: Scope::Kind(Kind::Recording),
                ..ALL
            },
            retain_days: Some(3),
        };
        let end = 100 + 3 * DAY;
        holds.place(30, CASE, ALL)?;
        assert_eq!(
            holds.evaluate(item, &[long], end - 1),
            Ok(Decision::LegalHold)
        );
        holds.release(30, ACTOR, Some(GRANT))?;
        for policies in [[long, SHORT], [SHORT, long]] {
            assert_eq!(
                holds.evaluate(item, &policies, end - 1),
                Ok(Decision::RetainUntil { unix_seconds: end })
            );
            assert_eq!(
                holds.evaluate(item, &policies, end),
                Ok(Decision::EligibleForPurge)
            );
        }
        Ok(())
    }

    #[test]
    fn indefinite_or_missing_coverage_never_permits_purge() -> Result<(), Error> {
        let holds = CaseHolds::new(1)?;
        let forever = RetentionPolicy {
            target: Target {
                scope: Scope::Source(Source::Meeting(5)),
                ..ALL
            },
            retain_days: None,
        };
        let message = item(Kind::ChatMessage);
        assert_eq!(
            holds.evaluate(item(Kind::Transcript), &[forever, SHORT], 2 * DAY),
            Ok(Decision::RetainIndefinitely)
        );
        for policies in [&[][..], std::slice::from_ref(&forever)] {
            assert_eq!(
                holds.evaluate(message, policies, 2 * DAY),
                Ok(Decision::NoMatchingPolicy)
            );
        }
        Ok(())
    }

    #[test]
    fn release_is_limited_to_one_binding_even_within_a_case() -> Result<(), Error> {
        let mut holds = CaseHolds::new(1)?;
        let meeting = Target {
            scope: Scope::Source(Source::Meeting(5)),
            ..ALL
        };
        let second = ReleaseGrant {
            hold_id: 31,
            ..GRANT
        };
        holds.place(30, CASE, ALL)?;
        assert_eq!(
            holds.release(31, ACTOR, Some(second)),
            Err(Error::UnknownHold)
        );
        assert_eq!(holds.place(30, CASE, meeting), Err(Error::DuplicateHold));
        holds.place(31, CASE, meeting)?;
        holds.release(30, ACTOR, Some(GRANT))?;
        let check = |kind| holds.evaluate(item(kind), &[SHORT], 2 * DAY);
        assert_eq!(check(Kind::ChatMessage), Ok(Decision::EligibleForPurge));
        assert_eq!(check(Kind::Recording), Ok(Decision::LegalHold));
        assert_eq!(check(Kind::Transcript), Ok(Decision::LegalHold));
        Ok(())
    }

    #[test]
    fn item_scope_distinguishes_both_kind_and_id() -> Result<(), Error> {
        let mut holds = CaseHolds::new(1)?;
        let target = Target {
            scope: Scope::Item {
                kind: Kind::Attachment,
                item_id: 7,
            },
            ..ALL
        };
        holds.place(30, CASE, target)?;
        let attachment = item(Kind::Attachment);
        let check = |item| holds.evaluate(item, &[SHORT], 2 * DAY);
        assert_eq!(check(attachment), Ok(Decision::LegalHold));
        for other in [
            item(Kind::ChatMessage),
            Item {
                item_id: 8,
                ..attachment
            },
        ] {
            assert_eq!(check(other), Ok(Decision::EligibleForPurge));
        }
        Ok(())
    }

    #[test]
    fn release_requires_a_live_grant_for_the_bound_custodian_case_and_hold() -> Result<(), Error> {
        let mut holds = CaseHolds::new(1)?;
        holds.place(30, CASE, ALL)?;
        let stranger = Actor {
            user_id: 21,
            ..ACTOR
        };
        let other_custodian = Case {
            custodian_id: 21,
            ..CASE
        };
        let other_case = Case {
            case_id: 11,
            ..CASE
        };
        for (actor, grant) in [
            (ACTOR, None),
            (stranger, Some(GRANT)),
            (
                stranger,
                Some(ReleaseGrant {
                    case: other_custodian,
                    ..GRANT
                }),
            ),
            (
                ACTOR,
                Some(ReleaseGrant {
                    case: other_case,
                    ..GRANT
                }),
            ),
            (
                ACTOR,
                Some(ReleaseGrant {
                    hold_id: 31,
                    ..GRANT
                }),
            ),
        ] {
            assert_eq!(holds.release(30, actor, grant), Err(Error::Forbidden));
            assert_eq!(
                holds.evaluate(item(Kind::Attachment), &[SHORT], 2 * DAY),
                Ok(Decision::LegalHold)
            );
        }
        holds.release(30, ACTOR, Some(GRANT))?;
        assert_eq!(
            holds.release(30, ACTOR, Some(GRANT)),
            Err(Error::AlreadyReleased)
        );
        assert_eq!(holds.place(30, CASE, ALL), Err(Error::DuplicateHold));
        Ok(())
    }

    #[test]
    fn tenant_checks_reject_colliding_ids_before_changing_coverage() -> Result<(), Error> {
        let mut holds = CaseHolds::new(1)?;
        let foreign_case = Case {
            tenant_id: 2,
            ..CASE
        };
        let foreign_target = Target {
            tenant_id: 2,
            ..ALL
        };
        let foreign_actor = Actor {
            tenant_id: 2,
            ..ACTOR
        };
        let foreign_grant = ReleaseGrant {
            case: foreign_case,
            ..GRANT
        };
        assert_eq!(
            holds.place(30, foreign_case, ALL),
            Err(Error::TenantMismatch)
        );
        assert_eq!(
            holds.place(30, CASE, foreign_target),
            Err(Error::TenantMismatch)
        );
        holds.place(30, CASE, ALL)?;
        for (actor, grant) in [
            (foreign_actor, GRANT),
            (ACTOR, foreign_grant),
            (foreign_actor, foreign_grant),
        ] {
            assert_eq!(
                holds.release(30, actor, Some(grant)),
                Err(Error::TenantMismatch)
            );
        }
        let local = item(Kind::Transcript);
        let foreign = Item {
            tenant_id: 2,
            ..local
        };
        let policy = RetentionPolicy {
            target: foreign_target,
            ..SHORT
        };
        assert_eq!(
            holds.evaluate(foreign, &[SHORT], 2 * DAY),
            Err(Error::TenantMismatch)
        );
        assert_eq!(
            holds.evaluate(local, &[SHORT, policy], 2 * DAY),
            Err(Error::TenantMismatch)
        );
        assert_eq!(
            holds.evaluate(local, &[SHORT], 2 * DAY),
            Ok(Decision::LegalHold)
        );
        Ok(())
    }

    #[test]
    fn invalid_identity_clock_or_duration_fails_closed() -> Result<(), Error> {
        assert!(matches!(CaseHolds::new(0), Err(Error::InvalidId)));
        let mut holds = CaseHolds::new(1)?;
        assert_eq!(holds.place(0, CASE, ALL), Err(Error::InvalidId));
        let message = item(Kind::ChatMessage);
        for now in [-1, 99, i64::MAX] {
            assert_eq!(
                holds.evaluate(message, &[SHORT], now),
                Err(Error::InvalidTime)
            );
        }
        for days in [-1, 0, i64::MAX] {
            let invalid = RetentionPolicy {
                retain_days: Some(days),
                ..SHORT
            };
            assert_eq!(
                holds.evaluate(message, &[SHORT, invalid], 2 * DAY),
                Err(Error::InvalidTime)
            );
        }
        Ok(())
    }
}

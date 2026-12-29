//! Admission for one new eDiscovery or In-Place hold policy, effective now.
//! Supply trusted limits, a complete tenant snapshot and independent directory
//! lookups. Serialize the recheck with placement and audit at commit time.
//! No result permits replacing, releasing or trimming an existing hold.
#![forbid(unsafe_code)]

use crate::discovery_scope_cap::{Location, MAX_MAILBOXES};
use crate::hold_scope_resolver::MAX_HOLDS;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::ActorId;
use std::collections::{HashMap, HashSet};

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub per_tenant: usize,
    pub per_mailbox: usize,
    pub locations_per_hold: usize,
    /// Each active (policy, mailbox) pair spends one unit, including overlaps.
    pub active_locations: usize,
}

impl Limits {
    fn validate(self) -> Result<(), Error> {
        if !(1..=MAX_HOLDS).contains(&self.per_tenant)
            || !(1..=self.per_tenant).contains(&self.per_mailbox)
            || !(1..=MAX_MAILBOXES).contains(&self.locations_per_hold)
            || !(1..=MAX_HOLDS * MAX_MAILBOXES).contains(&self.active_locations)
        {
            return Err(Error::InvalidLimits);
        }
        Ok(())
    }
}

/// One record per tenant-unique policy ID. Include every covered mailbox
/// even for query holds. Expired and released IDs remain reserved.
/// Only a committed release can free capacity before the exclusive expiry.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Hold<'a> {
    pub tenant_id: i64,
    pub policy_id: i64,
    pub locations: &'a [Location],
    pub placed_at_unix_seconds: i64,
    pub expires_at_unix_seconds: Option<i64>,
    pub released_at_unix_seconds: Option<i64>,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub tenant_id: i64,
    pub now_unix_seconds: i64,
    /// None for missing or partial evidence. Some(&[]) means verified empty.
    pub holds: Option<&'a [Hold<'a>]>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub policy_id: i64,
    pub mailbox_ids: &'a [i64],
    /// Exclusive UTC deadline. None means indefinite.
    pub expires_at_unix_seconds: Option<i64>,
}

/// Projected usage after admitting the entire request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    pub active_holds: usize,
    pub active_locations: usize,
    pub busiest_requested_mailbox: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidLimits,
    IncompleteInventory,
    InventoryTooLarge,
    InvalidPolicyId,
    DuplicatePolicy,
    InvalidWindow,
    InvalidScope,
    ScopeLimit,
    TenantLimit,
    MailboxLimit,
    LocationLimit,
    AllocationFailed,
    CountOverflow,
}

fn require_direct_user(
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant_id: Option<&str>,
) -> Result<(), Error> {
    if guest || impersonator.is_some() || agent_grant_id.is_some() {
        return Err(Error::Forbidden);
    }
    Ok(())
}

/// Use principals minted for the same direct user request. Resolve exactly
/// the requested mailbox IDs from server state, in any order.
pub fn admit(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    limits: Limits,
    snapshot: Snapshot<'_>,
    resolved: &[Location],
    request: Request<'_>,
) -> Result<Usage, Error> {
    require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
    if admin.actor() != user.user() || admin.generation() != user.generation() {
        return Err(Error::Forbidden);
    }
    admit_for(
        user.domain_id(),
        |required| admin.require_global_permission(required).is_ok(),
        limits,
        snapshot,
        resolved,
        request,
    )
}

fn validate_expiry(start: i64, expiry: Option<i64>) -> Result<(), Error> {
    if expiry.is_some_and(|end| end <= start || end > MAX_UNIX_SECONDS) {
        return Err(Error::InvalidWindow);
    }
    Ok(())
}

impl Hold<'_> {
    fn active_at(self, now: i64) -> Result<bool, Error> {
        let start = self.placed_at_unix_seconds;
        if !(0..=now).contains(&start)
            || self
                .released_at_unix_seconds
                .is_some_and(|t| !(start..=now).contains(&t))
        {
            return Err(Error::InvalidWindow);
        }
        validate_expiry(start, self.expires_at_unix_seconds)?;
        Ok(self.released_at_unix_seconds.is_none()
            && self.expires_at_unix_seconds.is_none_or(|end| now < end))
    }
}

fn validate_scope(
    tenant_id: i64,
    locations: &[Location],
    seen: &mut HashSet<i64>,
) -> Result<(), Error> {
    if locations.is_empty() || locations.len() > MAX_MAILBOXES {
        return Err(Error::InvalidScope);
    }
    seen.clear();
    for location in locations {
        if location.tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if location.mailbox_id <= 0 || !seen.insert(location.mailbox_id) {
            return Err(Error::InvalidScope);
        }
    }
    Ok(())
}

fn admit_for(
    tenant: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    limits: Limits,
    snapshot: Snapshot<'_>,
    resolved: &[Location],
    request: Request<'_>,
) -> Result<Usage, Error> {
    let tenant_id = tenant.filter(|id| *id > 0).ok_or(Error::Forbidden)?;
    if !has_global(&["compliance.write"]) || snapshot.tenant_id != tenant_id {
        return Err(Error::Forbidden);
    }
    limits.validate()?;
    let holds = snapshot.holds.ok_or(Error::IncompleteInventory)?;
    if holds.len() > MAX_HOLDS {
        return Err(Error::InventoryTooLarge);
    }
    let now = snapshot.now_unix_seconds;
    if !(0..=MAX_UNIX_SECONDS).contains(&now) {
        return Err(Error::InvalidWindow);
    }
    validate_expiry(now, request.expires_at_unix_seconds)?;
    if request.policy_id <= 0 {
        return Err(Error::InvalidPolicyId);
    }

    // Remove each requested ID exactly once to prove a full directory match.
    let mut seen = HashSet::new();
    seen.try_reserve(MAX_MAILBOXES)
        .map_err(|_| Error::AllocationFailed)?;
    validate_scope(tenant_id, resolved, &mut seen)?;
    if request.mailbox_ids.len() != resolved.len()
        || request.mailbox_ids.iter().any(|id| !seen.remove(id))
    {
        return Err(Error::InvalidScope);
    }

    // Only requested mailboxes can gain a hold. Bound the counters by the
    // request size even if every prior policy targets different mailboxes.
    let mut counts = HashMap::new();
    counts
        .try_reserve(resolved.len())
        .map_err(|_| Error::AllocationFailed)?;
    for location in resolved {
        counts.insert(location.mailbox_id, 1_usize);
    }
    let mut policies = HashSet::new();
    policies
        .try_reserve(holds.len())
        .map_err(|_| Error::AllocationFailed)?;
    let mut usage = Usage {
        active_holds: 1,
        active_locations: resolved.len(),
        busiest_requested_mailbox: 1,
    };
    for hold in holds {
        if hold.tenant_id != tenant_id {
            return Err(Error::Forbidden);
        }
        if hold.policy_id <= 0 {
            return Err(Error::InvalidPolicyId);
        }
        // Validate even inactive records before excluding them from usage.
        validate_scope(tenant_id, hold.locations, &mut seen)?;
        let active = hold.active_at(now)?;
        if !policies.insert(hold.policy_id) {
            return Err(Error::DuplicatePolicy);
        }
        if !active {
            continue;
        }
        usage.active_holds = usage
            .active_holds
            .checked_add(1)
            .ok_or(Error::CountOverflow)?;
        usage.active_locations = usage
            .active_locations
            .checked_add(hold.locations.len())
            .ok_or(Error::CountOverflow)?;
        for location in hold.locations {
            if let Some(count) = counts.get_mut(&location.mailbox_id) {
                *count = count.checked_add(1).ok_or(Error::CountOverflow)?;
                usage.busiest_requested_mailbox = usage.busiest_requested_mailbox.max(*count);
            }
        }
    }

    // IDs remain reserved after expiry or release. A lowered scope limit only
    // restricts new placements, never the coverage of a prior policy.
    if policies.contains(&request.policy_id) {
        return Err(Error::DuplicatePolicy);
    }
    if resolved.len() > limits.locations_per_hold {
        return Err(Error::ScopeLimit);
    }
    if usage.active_holds > limits.per_tenant {
        return Err(Error::TenantLimit);
    }
    if usage.busiest_requested_mailbox > limits.per_mailbox {
        return Err(Error::MailboxLimit);
    }
    if usage.active_locations > limits.active_locations {
        return Err(Error::LocationLimit);
    }
    if holds.len() == MAX_HOLDS {
        return Err(Error::InventoryTooLarge);
    }
    Ok(usage)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: Location = Location {
        tenant_id: 7,
        mailbox_id: i64::MAX,
    };
    const B: Location = Location { mailbox_id: 2, ..A };
    const C: Location = Location { mailbox_id: 3, ..A };
    const FOREIGN: Location = Location { tenant_id: 8, ..A };
    const HOLD: Hold<'static> = Hold {
        tenant_id: 7,
        policy_id: 10,
        locations: &[A, C],
        placed_at_unix_seconds: 5,
        expires_at_unix_seconds: None,
        released_at_unix_seconds: None,
    };
    const REQUEST: Request<'static> = Request {
        policy_id: 11,
        mailbox_ids: &[B.mailbox_id, A.mailbox_id],
        expires_at_unix_seconds: Some(21),
    };
    const LIMITS: Limits = Limits {
        per_tenant: 2,
        per_mailbox: 2,
        locations_per_hold: 2,
        active_locations: 4,
    };
    const SNAPSHOT: Snapshot<'static> = Snapshot {
        tenant_id: 7,
        now_unix_seconds: 20,
        holds: Some(&[HOLD]),
    };

    fn writer(required: &[&str]) -> bool {
        required == ["compliance.write"]
    }

    fn check(limits: Limits, holds: &[Hold<'_>]) -> Result<Usage, Error> {
        admit_for(
            Some(7),
            writer,
            limits,
            Snapshot {
                holds: Some(holds),
                ..SNAPSHOT
            },
            &[A, B],
            REQUEST,
        )
    }

    #[test]
    fn only_direct_users_can_place_holds() {
        let actor = ActorId::new(7).unwrap();
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor), None),
            (false, None, Some("grant")),
            (false, None, Some("")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn requires_global_writer_and_complete_matching_snapshot() {
        for permission in ["compliance.read", "mail.export", "chat.ediscovery", ""] {
            assert_eq!(
                admit_for(
                    Some(7),
                    |required| required.contains(&permission),
                    LIMITS,
                    SNAPSHOT,
                    &[],
                    REQUEST
                ),
                Err(Error::Forbidden)
            );
        }
        for tenant in [None, Some(-1), Some(0), Some(8)] {
            assert_eq!(
                admit_for(tenant, writer, LIMITS, SNAPSHOT, &[A, B], REQUEST),
                Err(Error::Forbidden)
            );
        }
        assert_eq!(
            admit_for(
                Some(7),
                writer,
                LIMITS,
                Snapshot {
                    holds: None,
                    ..SNAPSHOT
                },
                &[A, B],
                REQUEST
            ),
            Err(Error::IncompleteInventory)
        );
    }

    #[test]
    fn accepts_indefinite_placement_at_epoch_for_a_full_sized_scope() {
        let ids: Vec<_> = (1_i64..).take(MAX_MAILBOXES).collect();
        let resolved: Vec<_> = ids
            .iter()
            .rev()
            .map(|&mailbox_id| Location { mailbox_id, ..A })
            .collect();
        let limits = Limits {
            locations_per_hold: MAX_MAILBOXES,
            active_locations: MAX_MAILBOXES,
            ..LIMITS
        };
        let snapshot = Snapshot {
            now_unix_seconds: 0,
            holds: Some(&[]),
            ..SNAPSHOT
        };
        let request = Request {
            mailbox_ids: &ids,
            expires_at_unix_seconds: None,
            ..REQUEST
        };
        assert_eq!(
            admit_for(Some(7), writer, limits, snapshot, &resolved, request),
            Ok(Usage {
                active_holds: 1,
                active_locations: MAX_MAILBOXES,
                busiest_requested_mailbox: 1,
            })
        );
        let invalid = Request {
            policy_id: 0,
            ..request
        };
        assert_eq!(
            admit_for(Some(7), writer, limits, snapshot, &resolved, invalid),
            Err(Error::InvalidPolicyId)
        );
    }

    #[test]
    fn exact_limits_count_policies_once_and_each_mailbox_binding() {
        assert_eq!(
            check(LIMITS, &[HOLD]),
            Ok(Usage {
                active_holds: 2,
                active_locations: 4,
                busiest_requested_mailbox: 2
            })
        );
        let other = Hold {
            locations: &[C],
            ..HOLD
        };
        assert_eq!(
            check(
                Limits {
                    per_mailbox: 1,
                    ..LIMITS
                },
                &[other]
            ),
            Ok(Usage {
                active_holds: 2,
                active_locations: 3,
                busiest_requested_mailbox: 1
            })
        );
    }

    #[test]
    fn rejects_whole_placement_without_eviction_or_truncation() {
        let inventory = [HOLD];
        for (limits, error) in [
            (
                Limits {
                    per_tenant: 1,
                    per_mailbox: 1,
                    ..LIMITS
                },
                Error::TenantLimit,
            ),
            (
                Limits {
                    per_mailbox: 1,
                    ..LIMITS
                },
                Error::MailboxLimit,
            ),
            (
                Limits {
                    locations_per_hold: 1,
                    ..LIMITS
                },
                Error::ScopeLimit,
            ),
            (
                Limits {
                    active_locations: 3,
                    ..LIMITS
                },
                Error::LocationLimit,
            ),
        ] {
            assert_eq!(check(limits, &inventory), Err(error));
            assert!(inventory == [HOLD]);
        }
    }

    #[test]
    fn new_hold_must_fit_alongside_reserved_history() {
        let history: Vec<_> = (100_i64..)
            .take(MAX_HOLDS)
            .map(|policy_id| Hold {
                policy_id,
                expires_at_unix_seconds: Some(20),
                ..HOLD
            })
            .collect();
        assert!(check(LIMITS, &history[..MAX_HOLDS - 1]).is_ok());
        assert_eq!(check(LIMITS, &history), Err(Error::InventoryTooLarge));
    }

    #[test]
    fn inactive_policies_free_capacity_but_keep_their_identity() {
        let expired = Hold {
            expires_at_unix_seconds: Some(20),
            ..HOLD
        };
        let released = Hold {
            policy_id: 12,
            released_at_unix_seconds: Some(20),
            ..HOLD
        };
        assert_eq!(
            check(LIMITS, &[expired, released]),
            Ok(Usage {
                active_holds: 1,
                active_locations: 2,
                busiest_requested_mailbox: 1
            })
        );
        for hold in [HOLD, expired, released] {
            let conflict = Hold {
                policy_id: REQUEST.policy_id,
                locations: &[C],
                ..hold
            };
            assert_eq!(check(LIMITS, &[conflict]), Err(Error::DuplicatePolicy));
        }
        assert_eq!(check(LIMITS, &[HOLD, expired]), Err(Error::DuplicatePolicy));
    }

    #[test]
    fn directory_must_match_exactly_and_stay_in_tenant() {
        for resolved in [&[A][..], &[A, A], &[A, C], &[A, B, C]] {
            assert_eq!(
                admit_for(Some(7), writer, LIMITS, SNAPSHOT, resolved, REQUEST),
                Err(Error::InvalidScope)
            );
        }
        assert_eq!(
            admit_for(Some(7), writer, LIMITS, SNAPSHOT, &[B, FOREIGN], REQUEST),
            Err(Error::Forbidden)
        );
        for mailbox_ids in [&[][..], &[2, 2], &[0, 2], &[-1, 2]] {
            let request = Request {
                mailbox_ids,
                ..REQUEST
            };
            assert_eq!(
                admit_for(Some(7), writer, LIMITS, SNAPSHOT, &[A, B], request),
                Err(Error::InvalidScope)
            );
        }
    }

    #[test]
    fn validates_history_before_reporting_full_quota_or_conflict() {
        let expired = Hold {
            policy_id: 12,
            expires_at_unix_seconds: Some(15),
            ..HOLD
        };
        for (bad, error) in [
            (
                Hold {
                    tenant_id: 8,
                    ..expired
                },
                Error::Forbidden,
            ),
            (
                Hold {
                    locations: &[FOREIGN],
                    ..expired
                },
                Error::Forbidden,
            ),
            (
                Hold {
                    locations: &[],
                    ..expired
                },
                Error::InvalidScope,
            ),
            (
                Hold {
                    locations: &[A, A],
                    ..expired
                },
                Error::InvalidScope,
            ),
            (
                Hold {
                    locations: &[Location { mailbox_id: 0, ..A }],
                    ..expired
                },
                Error::InvalidScope,
            ),
            (
                Hold {
                    policy_id: 0,
                    ..expired
                },
                Error::InvalidPolicyId,
            ),
        ] {
            let full = Limits {
                per_tenant: 1,
                per_mailbox: 1,
                ..LIMITS
            };
            assert_eq!(check(full, &[HOLD, bad]), Err(error));
            let duplicate = Hold {
                policy_id: REQUEST.policy_id,
                ..HOLD
            };
            assert_eq!(check(LIMITS, &[duplicate, bad]), Err(error));
        }
    }

    #[test]
    fn rejects_invalid_utc_windows_including_released_evidence() {
        for now_unix_seconds in [-1, i64::MAX] {
            let snapshot = Snapshot {
                now_unix_seconds,
                ..SNAPSHOT
            };
            assert_eq!(
                admit_for(Some(7), writer, LIMITS, snapshot, &[A, B], REQUEST),
                Err(Error::InvalidWindow)
            );
        }
        for end in [i64::MIN, -1, 19, 20, MAX_UNIX_SECONDS + 1] {
            let request = Request {
                expires_at_unix_seconds: Some(end),
                ..REQUEST
            };
            assert_eq!(
                admit_for(Some(7), writer, LIMITS, SNAPSHOT, &[A, B], request),
                Err(Error::InvalidWindow)
            );
        }
        for hold in [
            Hold {
                placed_at_unix_seconds: -1,
                ..HOLD
            },
            Hold {
                placed_at_unix_seconds: 21,
                ..HOLD
            },
            Hold {
                expires_at_unix_seconds: Some(-1),
                ..HOLD
            },
            Hold {
                expires_at_unix_seconds: Some(5),
                ..HOLD
            },
            Hold {
                expires_at_unix_seconds: Some(i64::MAX),
                ..HOLD
            },
            Hold {
                released_at_unix_seconds: Some(-1),
                ..HOLD
            },
            Hold {
                released_at_unix_seconds: Some(4),
                ..HOLD
            },
            Hold {
                released_at_unix_seconds: Some(21),
                ..HOLD
            },
        ] {
            assert_eq!(check(LIMITS, &[hold]), Err(Error::InvalidWindow));
        }
    }

    #[test]
    fn invalid_limits_and_unbounded_inputs_fail_even_before_counting() {
        for limits in [
            Limits {
                per_tenant: 0,
                ..LIMITS
            },
            Limits {
                per_tenant: MAX_HOLDS + 1,
                ..LIMITS
            },
            Limits {
                per_mailbox: 0,
                ..LIMITS
            },
            Limits {
                per_mailbox: 3,
                ..LIMITS
            },
            Limits {
                locations_per_hold: 0,
                ..LIMITS
            },
            Limits {
                locations_per_hold: MAX_MAILBOXES + 1,
                ..LIMITS
            },
            Limits {
                active_locations: 0,
                ..LIMITS
            },
            Limits {
                active_locations: usize::MAX,
                ..LIMITS
            },
        ] {
            assert_eq!(check(limits, &[]), Err(Error::InvalidLimits));
        }
        let excessive = vec![HOLD; MAX_HOLDS + 1];
        assert_eq!(check(LIMITS, &excessive), Err(Error::InventoryTooLarge));
        let wide = Hold {
            locations: &[A; MAX_MAILBOXES + 1],
            ..HOLD
        };
        assert_eq!(check(LIMITS, &[wide]), Err(Error::InvalidScope));
    }
}

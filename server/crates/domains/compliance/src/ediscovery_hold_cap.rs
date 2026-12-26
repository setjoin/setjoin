//! Preflight for a single eDiscovery case in a complete tenant snapshot.
//! Supply live server-side counts, verified approval records and search hits.
//! Serialize the recheck with the change and audit. Export still requires a
//! committed export authorization before reading content. On error retain holds.
#![forbid(unsafe_code)]

use crate::custodian_hold_matrix::MAX_ROWS;
use crate::ediscovery_export_manifest::MAX_ITEMS;
use crate::ediscovery_hold::{Release, ReleaseApproval};
use crate::hold_scope_resolver::{MAX_HOLDS, MAX_SEARCH_IDS};
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::ActorId;
use std::collections::HashSet;

const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy)]
pub struct Limits {
    pub tenant_id: i64,
    pub holds_per_case: usize,
    pub holds_per_tenant: usize,
    pub custodians_per_tenant: usize,
    pub queries_per_tenant: usize,
}

impl Limits {
    fn validate(self) -> Result<(), Error> {
        if !(1..=MAX_HOLDS).contains(&self.holds_per_tenant)
            || !(1..=self.holds_per_tenant).contains(&self.holds_per_case)
            || !(1..=MAX_ROWS).contains(&self.custodians_per_tenant)
            || !(1..=MAX_SEARCH_IDS).contains(&self.queries_per_tenant)
        {
            return Err(Error::InvalidLimits);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum CaseState {
    Active,
    HoldPending,
    Closed,
}

#[derive(Clone, Copy)]
pub enum HoldState {
    HoldPending,
    Active {
        /// Verified first signature on the current, outstanding release request.
        first_approval: Option<ReleaseApproval>,
    },
    Released(Release),
}

#[derive(Clone, Copy)]
pub struct Hold {
    pub tenant_id: i64,
    pub case_id: i64,
    /// Unique across the tenant, including committed releases.
    pub hold_id: i64,
    pub creator_id: i64,
    pub placed_at_unix_seconds: i64,
    pub state: HoldState,
}

#[derive(Clone, Copy)]
pub struct Case<'a> {
    pub tenant_id: i64,
    pub case_id: i64,
    pub state: CaseState,
    /// Count every case assignment, even if another case has the same custodian.
    pub custodians: usize,
    pub queries: usize,
    pub holds: &'a [Hold],
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub tenant_id: i64,
    pub now_unix_seconds: i64,
    /// None for missing or partial inventory. Include closed cases with holds.
    pub cases: Option<&'a [Case<'a>]>,
}

/// Server-resolved membership in a completed search for this case.
#[derive(Clone, Copy)]
pub struct CompletedHit {
    pub tenant_id: i64,
    pub case_id: i64,
    pub message_id: i64,
    pub completed_at_unix_seconds: i64,
}

#[derive(Clone, Copy)]
pub enum Action<'a> {
    /// Bind these deltas to the full proposed batch before assigning IDs.
    Add {
        custodians: usize,
        queries: usize,
        holds: usize,
    },
    /// The direct caller supplies the second signature at the snapshot time.
    Release {
        hold_id: i64,
        request_id: i64,
    },
    DeleteCase,
    Export {
        message_ids: &'a [i64],
        coverage: &'a [CompletedHit],
    },
}

/// Pre-change counts. Both pending and active holds consume capacity.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Usage {
    pub case_holds: usize,
    pub tenant_holds: usize,
    pub tenant_custodians: usize,
    pub tenant_queries: usize,
}

/// Fieldless denials and aggregate counts are safe for telemetry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Forbidden,
    InvalidLimits,
    InvalidTime,
    InvalidInventory,
    InvalidRequest,
    ProtectedCase,
    InvalidApproval,
    ExportDenied,
    CaseHoldLimit,
    TenantHoldLimit,
    CustodianLimit,
    QueryLimit,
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

/// Use principals minted for the same request. Global authority never widens
/// the inventory beyond the authenticated user's own tenant.
pub fn admit(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    limits: Limits,
    snapshot: Snapshot<'_>,
    case_id: i64,
    action: Action<'_>,
) -> Result<Usage, Error> {
    require_direct_user(user.is_guest(), user.impersonator(), user.agent_grant_id())?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Error::Forbidden);
    }
    admit_for(
        user.user(),
        user.domain_id(),
        |required| admin.require_global_permission(required).is_ok(),
        limits,
        snapshot,
        case_id,
        action,
    )
}

fn admit_for(
    actor: ActorId,
    tenant: Option<i64>,
    has_global: impl FnOnce(&[&str]) -> bool,
    limits: Limits,
    snapshot: Snapshot<'_>,
    case_id: i64,
    action: Action<'_>,
) -> Result<Usage, Error> {
    let permission = match action {
        Action::Export { .. } => "mail.export",
        Action::Add { .. } | Action::Release { .. } | Action::DeleteCase => "compliance.write",
    };
    if snapshot.tenant_id <= 0
        || tenant != Some(snapshot.tenant_id)
        || limits.tenant_id != snapshot.tenant_id
        || !has_global(&[permission])
    {
        return Err(Error::Forbidden);
    }
    limits.validate()?;
    let now = snapshot.now_unix_seconds;
    if !(0..=MAX_UNIX_SECONDS).contains(&now) {
        return Err(Error::InvalidTime);
    }
    if case_id <= 0 {
        return Err(Error::InvalidRequest);
    }
    let (case, usage, records) = snapshot.inspect(case_id)?;
    match action {
        Action::Add {
            custodians,
            queries,
            holds,
        } => {
            if case.state != CaseState::Active || (custodians == 0 && queries == 0 && holds == 0) {
                return Err(Error::InvalidRequest);
            }
            if sum(usage.case_holds, holds)? > limits.holds_per_case {
                return Err(Error::CaseHoldLimit);
            }
            if sum(usage.tenant_holds, holds)? > limits.holds_per_tenant
                || sum(records, holds)? > MAX_HOLDS
            {
                return Err(Error::TenantHoldLimit);
            }
            if sum(usage.tenant_custodians, custodians)? > limits.custodians_per_tenant {
                return Err(Error::CustodianLimit);
            }
            if sum(usage.tenant_queries, queries)? > limits.queries_per_tenant {
                return Err(Error::QueryLimit);
            }
        }
        Action::Release {
            hold_id,
            request_id,
        } => {
            let hold = case
                .holds
                .iter()
                .find(|h| h.hold_id == hold_id)
                .ok_or(Error::InvalidApproval)?;
            let HoldState::Active {
                first_approval: Some(first),
            } = hold.state
            else {
                return Err(Error::InvalidApproval);
            };
            let second = ReleaseApproval {
                hold_id,
                request_id,
                approver_id: actor.get(),
                approved_at_unix_seconds: now,
            };
            hold.check_release(
                Release {
                    approvals: [first, second],
                    released_at_unix_seconds: now,
                },
                now,
            )?;
        }
        Action::DeleteCase => {
            if case.state != CaseState::Closed || usage.case_holds != 0 {
                return Err(Error::ProtectedCase);
            }
        }
        Action::Export {
            message_ids,
            coverage,
        } => case.check_export(message_ids, coverage, now)?,
    }
    Ok(usage)
}

fn sum(current: usize, additional: usize) -> Result<usize, Error> {
    current.checked_add(additional).ok_or(Error::CountOverflow)
}

impl<'a> Snapshot<'a> {
    fn inspect(self, case_id: i64) -> Result<(Case<'a>, Usage, usize), Error> {
        let cases = self.cases.ok_or(Error::InvalidInventory)?;
        if cases.len() > MAX_ROWS {
            return Err(Error::InvalidInventory);
        }
        let records = cases
            .iter()
            .try_fold(0, |n, case| sum(n, case.holds.len()))?;
        if records > MAX_HOLDS {
            return Err(Error::InvalidInventory);
        }

        let mut case_ids = HashSet::new();
        let mut hold_ids = HashSet::new();
        case_ids
            .try_reserve(cases.len())
            .map_err(|_| Error::AllocationFailed)?;
        hold_ids
            .try_reserve(records)
            .map_err(|_| Error::AllocationFailed)?;
        let mut usage = Usage::default();
        let mut target = None;
        for &case in cases {
            if case.tenant_id != self.tenant_id {
                return Err(Error::Forbidden);
            }
            if case.case_id <= 0 || !case_ids.insert(case.case_id) {
                return Err(Error::InvalidInventory);
            }
            usage.tenant_custodians = sum(usage.tenant_custodians, case.custodians)?;
            usage.tenant_queries = sum(usage.tenant_queries, case.queries)?;
            if usage.tenant_custodians > MAX_ROWS || usage.tenant_queries > MAX_SEARCH_IDS {
                return Err(Error::InvalidInventory);
            }
            let mut live = 0;
            for hold in case.holds {
                if hold.tenant_id != case.tenant_id || hold.case_id != case.case_id {
                    return Err(Error::Forbidden);
                }
                if hold.hold_id <= 0 || hold.creator_id <= 0 || !hold_ids.insert(hold.hold_id) {
                    return Err(Error::InvalidInventory);
                }
                if hold.is_live(self.now_unix_seconds)? {
                    live = sum(live, 1)?;
                }
            }
            usage.tenant_holds = sum(usage.tenant_holds, live)?;
            if case.case_id == case_id {
                target = Some(case);
                usage.case_holds = live;
            }
        }
        Ok((target.ok_or(Error::Forbidden)?, usage, records))
    }
}

impl Hold {
    fn is_live(self, now: i64) -> Result<bool, Error> {
        if !(0..=now).contains(&self.placed_at_unix_seconds) {
            return Err(Error::InvalidTime);
        }
        match self.state {
            HoldState::Released(release) => {
                self.check_release(release, now)?;
                Ok(false)
            }
            HoldState::Active {
                first_approval: Some(first),
            } => {
                self.check_approval(first, now)?;
                Ok(true)
            }
            HoldState::Active {
                first_approval: None,
            }
            | HoldState::HoldPending => Ok(true),
        }
    }

    fn check_approval(self, approval: ReleaseApproval, until: i64) -> Result<(), Error> {
        if approval.hold_id != self.hold_id
            || approval.request_id <= 0
            || approval.approver_id <= 0
            || approval.approver_id == self.creator_id
        {
            return Err(Error::InvalidApproval);
        }
        if !(self.placed_at_unix_seconds..=until).contains(&approval.approved_at_unix_seconds) {
            return Err(Error::InvalidTime);
        }
        Ok(())
    }

    // Apply the same separation of duties to proposed and historical releases.
    // An invalid historical release must never free capacity or permit deletion.
    fn check_release(self, release: Release, now: i64) -> Result<(), Error> {
        let end = release.released_at_unix_seconds;
        if !(self.placed_at_unix_seconds..=now).contains(&end) {
            return Err(Error::InvalidTime);
        }
        let [first, second] = release.approvals;
        self.check_approval(first, end)?;
        self.check_approval(second, end)?;
        if first.request_id != second.request_id || first.approver_id == second.approver_id {
            return Err(Error::InvalidApproval);
        }
        Ok(())
    }
}

impl Case<'_> {
    fn check_export(self, ids: &[i64], hits: &[CompletedHit], now: i64) -> Result<(), Error> {
        if self.state != CaseState::Active
            || self.queries == 0
            || !(1..=MAX_ITEMS).contains(&ids.len())
            || !(1..=MAX_ITEMS).contains(&hits.len())
        {
            return Err(Error::ExportDenied);
        }
        for hit in hits {
            if hit.tenant_id != self.tenant_id
                || hit.case_id != self.case_id
                || hit.message_id <= 0
                || !ids.contains(&hit.message_id)
            {
                return Err(Error::ExportDenied);
            }
            if !(0..=now).contains(&hit.completed_at_unix_seconds) {
                return Err(Error::InvalidTime);
            }
        }
        // Repeated IDs are legal. A repeated hit cannot cover a missing ID.
        if ids
            .iter()
            .any(|id| !hits.iter().any(|hit| hit.message_id == *id))
        {
            return Err(Error::ExportDenied);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        tenant_id: 7,
        holds_per_case: 2,
        holds_per_tenant: 3,
        custodians_per_tenant: 4,
        queries_per_tenant: 5,
    };
    const FIRST: ReleaseApproval = ReleaseApproval {
        hold_id: 17,
        request_id: 27,
        approver_id: 32,
        approved_at_unix_seconds: 8,
    };
    const RELEASED: HoldState = HoldState::Released(Release {
        approvals: [
            FIRST,
            ReleaseApproval {
                approver_id: 33,
                ..FIRST
            },
        ],
        released_at_unix_seconds: 9,
    });
    const HOLD: Hold = Hold {
        tenant_id: 7,
        case_id: 11,
        hold_id: 17,
        creator_id: 31,
        placed_at_unix_seconds: 5,
        state: HoldState::Active {
            first_approval: Some(FIRST),
        },
    };
    const CASE: Case<'static> = Case {
        tenant_id: 7,
        case_id: 11,
        state: CaseState::Active,
        custodians: 1,
        queries: 2,
        holds: &[HOLD],
    };
    const OTHER: Case<'static> = Case {
        case_id: 12,
        holds: &[Hold {
            hold_id: 18,
            case_id: 12,
            state: HoldState::HoldPending,
            ..HOLD
        }],
        ..CASE
    };
    const SNAPSHOT: Snapshot<'static> = Snapshot {
        tenant_id: 7,
        now_unix_seconds: 10,
        cases: Some(&[CASE, OTHER]),
    };
    const RELEASE: Action<'static> = Action::Release {
        hold_id: 17,
        request_id: 27,
    };
    const HIT: CompletedHit = CompletedHit {
        tenant_id: 7,
        case_id: 11,
        message_id: i64::MAX,
        completed_at_unix_seconds: 10,
    };
    const EXPORT: Action<'static> = Action::Export {
        message_ids: &[i64::MAX, i64::MAX],
        coverage: &[HIT],
    };

    fn add(custodians: usize, queries: usize, holds: usize) -> Action<'static> {
        Action::Add {
            custodians,
            queries,
            holds,
        }
    }

    fn check(
        snapshot: Snapshot<'_>,
        actor: i64,
        grant: &str,
        action: Action<'_>,
    ) -> Result<Usage, Error> {
        admit_for(
            ActorId::new(actor).unwrap(),
            Some(7),
            |required| required == [grant],
            LIMITS,
            snapshot,
            11,
            action,
        )
    }

    fn write(cases: &[Case<'_>], action: Action<'_>) -> Result<Usage, Error> {
        check(
            Snapshot {
                cases: Some(cases),
                ..SNAPSHOT
            },
            33,
            "compliance.write",
            action,
        )
    }

    #[test]
    fn direct_user_and_exact_global_permissions_are_required() {
        let actor = ActorId::new(33).unwrap();
        assert_eq!(require_direct_user(false, None, None), Ok(()));
        for (guest, impersonator, grant) in [
            (true, None, None),
            (false, Some(actor), None),
            (false, None, Some("")),
            (false, None, Some("agent")),
        ] {
            assert_eq!(
                require_direct_user(guest, impersonator, grant),
                Err(Error::Forbidden)
            );
        }
        for action in [add(1, 0, 0), RELEASE, Action::DeleteCase] {
            for grant in ["compliance.read", "mail.export", "audit.export", ""] {
                assert_eq!(check(SNAPSHOT, 33, grant, action), Err(Error::Forbidden));
            }
        }
        for grant in ["compliance.read", "compliance.write", "audit.export", ""] {
            assert_eq!(check(SNAPSHOT, 33, grant, EXPORT), Err(Error::Forbidden));
        }
        for tenant in [None, Some(0), Some(-1), Some(8)] {
            assert_eq!(
                admit_for(actor, tenant, |_| true, LIMITS, SNAPSHOT, 11, RELEASE),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn case_and_tenant_caps_include_pending_holds_and_the_entire_batch() {
        let cases = [CASE, OTHER];
        assert_eq!(
            write(&cases, add(2, 1, 1)),
            Ok(Usage {
                case_holds: 1,
                tenant_holds: 2,
                tenant_custodians: 2,
                tenant_queries: 4,
            })
        );
        assert_eq!(write(&cases, add(3, 1, 1)), Err(Error::CustodianLimit));
        assert_eq!(write(&cases, add(2, 2, 1)), Err(Error::QueryLimit));
        assert_eq!(write(&cases, add(0, 0, 2)), Err(Error::CaseHoldLimit));
        let empty = Case { holds: &[], ..CASE };
        let full = Case {
            holds: &[
                Hold {
                    hold_id: 19,
                    state: HoldState::HoldPending,
                    ..HOLD
                },
                HOLD,
            ],
            ..CASE
        };
        assert_eq!(
            write(&[full, OTHER], add(0, 0, 1)),
            Err(Error::CaseHoldLimit)
        );
        let extra = Case {
            case_id: 13,
            queries: 0,
            holds: &[Hold {
                case_id: 13,
                hold_id: 20,
                state: HoldState::HoldPending,
                ..HOLD
            }],
            ..CASE
        };
        assert_eq!(
            write(&[empty, OTHER, extra], add(0, 0, 2)),
            Err(Error::TenantHoldLimit)
        );
        assert_eq!(write(&cases, add(0, 0, 0)), Err(Error::InvalidRequest));
        for batch in [
            add(usize::MAX, 0, 0),
            add(0, usize::MAX, 0),
            add(0, 0, usize::MAX),
        ] {
            assert_eq!(write(&cases, batch), Err(Error::CountOverflow));
        }
    }

    #[test]
    fn a_full_tenant_cannot_spend_another_tenants_capacity() {
        let actor = ActorId::new(33).unwrap();
        let full = Case {
            custodians: 4,
            ..CASE
        };
        assert_eq!(write(&[full], add(1, 0, 0)), Err(Error::CustodianLimit));

        // Same case ID, different authenticated tenant and inventory.
        let cases = [Case {
            tenant_id: 8,
            holds: &[],
            ..CASE
        }];
        let snapshot = Snapshot {
            tenant_id: 8,
            cases: Some(&cases),
            ..SNAPSHOT
        };
        let admit_other =
            |limits| admit_for(actor, Some(8), |_| true, limits, snapshot, 11, add(1, 0, 0));
        assert_eq!(admit_other(LIMITS), Err(Error::Forbidden));
        let usage = admit_other(Limits {
            tenant_id: 8,
            ..LIMITS
        })
        .unwrap();
        assert_eq!(usage.tenant_custodians, 1);
        assert_eq!(usage.tenant_holds, 0);
    }

    #[test]
    fn scope_and_inventory_must_be_complete_even_after_finding_the_case() {
        for invalid in [
            Case {
                tenant_id: 8,
                ..CASE
            },
            Case {
                holds: OTHER.holds,
                ..CASE
            },
            Case {
                holds: &[Hold {
                    tenant_id: 8,
                    ..HOLD
                }],
                ..CASE
            },
        ] {
            assert_eq!(write(&[invalid], RELEASE), Err(Error::Forbidden));
        }
        assert_eq!(write(&[CASE, CASE], RELEASE), Err(Error::InvalidInventory));
        let duplicate = Case {
            holds: &[Hold {
                case_id: 12,
                ..HOLD
            }],
            ..OTHER
        };
        assert_eq!(
            write(&[CASE, duplicate], RELEASE),
            Err(Error::InvalidInventory)
        );
        assert_eq!(write(&[OTHER], RELEASE), Err(Error::Forbidden));
        assert_eq!(
            check(
                Snapshot {
                    cases: None,
                    ..SNAPSHOT
                },
                33,
                "compliance.write",
                RELEASE
            ),
            Err(Error::InvalidInventory)
        );
        let oversized = vec![HOLD; MAX_HOLDS + 1];
        assert_eq!(
            write(
                &[Case {
                    holds: &oversized,
                    ..CASE
                }],
                RELEASE
            ),
            Err(Error::InvalidInventory)
        );
        let actor = ActorId::new(33).unwrap();
        for limits in [
            Limits {
                holds_per_case: 4,
                ..LIMITS
            },
            Limits {
                holds_per_tenant: MAX_HOLDS + 1,
                ..LIMITS
            },
            Limits {
                queries_per_tenant: 0,
                ..LIMITS
            },
            Limits {
                custodians_per_tenant: usize::MAX,
                ..LIMITS
            },
        ] {
            assert_eq!(
                admit_for(actor, Some(7), |_| true, limits, SNAPSHOT, 11, EXPORT),
                Err(Error::InvalidLimits)
            );
        }
    }

    #[test]
    fn only_an_independent_second_signer_can_release_the_exact_active_hold() {
        for actor in [HOLD.creator_id, FIRST.approver_id] {
            assert_eq!(
                check(SNAPSHOT, actor, "compliance.write", RELEASE),
                Err(Error::InvalidApproval)
            );
        }
        for (hold_id, request_id) in [(18, 27), (17, 28), (0, 27), (17, 0)] {
            assert_eq!(
                write(
                    &[CASE, OTHER],
                    Action::Release {
                        hold_id,
                        request_id
                    }
                ),
                Err(Error::InvalidApproval)
            );
        }
        for state in [
            HoldState::HoldPending,
            RELEASED,
            HoldState::Active {
                first_approval: None,
            },
            HoldState::Active {
                first_approval: Some(ReleaseApproval {
                    approver_id: HOLD.creator_id,
                    ..FIRST
                }),
            },
            HoldState::Active {
                first_approval: Some(ReleaseApproval {
                    hold_id: 18,
                    ..FIRST
                }),
            },
        ] {
            let holds = [Hold { state, ..HOLD }];
            assert_eq!(
                write(
                    &[Case {
                        holds: &holds,
                        ..CASE
                    }],
                    RELEASE
                ),
                Err(Error::InvalidApproval)
            );
        }
        assert!(write(&[CASE, OTHER], RELEASE).is_ok());
    }

    #[test]
    fn only_a_closed_unprotected_case_can_be_deleted() {
        for state in [CaseState::Active, CaseState::HoldPending] {
            assert_eq!(
                write(
                    &[Case {
                        state,
                        holds: &[],
                        ..CASE
                    }],
                    Action::DeleteCase
                ),
                Err(Error::ProtectedCase)
            );
        }
        let closed = Case {
            state: CaseState::Closed,
            ..CASE
        };
        for state in [HOLD.state, HoldState::HoldPending] {
            let holds = [Hold { state, ..HOLD }];
            assert_eq!(
                write(
                    &[Case {
                        holds: &holds,
                        ..closed
                    }],
                    Action::DeleteCase
                ),
                Err(Error::ProtectedCase)
            );
        }
        let invalid = HoldState::Released(Release {
            approvals: [FIRST, FIRST],
            released_at_unix_seconds: 9,
        });
        let holds = [Hold {
            state: invalid,
            ..HOLD
        }];
        assert_eq!(
            write(
                &[Case {
                    holds: &holds,
                    ..closed
                }],
                Action::DeleteCase
            ),
            Err(Error::InvalidApproval)
        );
        let released = Case {
            holds: &[Hold {
                state: RELEASED,
                ..HOLD
            }],
            ..closed
        };
        let usage = write(&[released, OTHER], Action::DeleteCase).unwrap();
        assert_eq!((usage.case_holds, usage.tenant_holds), (0, 1));
    }

    #[test]
    fn timestamps_must_be_nonnegative_and_ordered() {
        for now_unix_seconds in [-1, i64::MIN, MAX_UNIX_SECONDS + 1, 7] {
            let snapshot = Snapshot {
                now_unix_seconds,
                ..SNAPSHOT
            };
            assert_eq!(
                check(snapshot, 33, "compliance.write", RELEASE),
                Err(Error::InvalidTime)
            );
        }
        for placed_at_unix_seconds in [-1, 9, 11] {
            let holds = [Hold {
                placed_at_unix_seconds,
                ..HOLD
            }];
            assert_eq!(
                write(
                    &[Case {
                        holds: &holds,
                        ..CASE
                    }],
                    RELEASE
                ),
                Err(Error::InvalidTime)
            );
        }
        for completed_at_unix_seconds in [-1, 11] {
            let coverage = [CompletedHit {
                completed_at_unix_seconds,
                ..HIT
            }];
            let action = Action::Export {
                message_ids: &[i64::MAX],
                coverage: &coverage,
            };
            assert_eq!(
                check(SNAPSHOT, 33, "mail.export", action),
                Err(Error::InvalidTime)
            );
        }
    }

    #[test]
    fn invalid_release_times_cannot_free_capacity() {
        for (approved_at_unix_seconds, released_at_unix_seconds) in
            [(-1, 9), (4, 9), (10, 9), (9, -1), (9, 11)]
        {
            let second = ReleaseApproval {
                approver_id: 33,
                approved_at_unix_seconds,
                ..FIRST
            };
            let release = Release {
                approvals: [FIRST, second],
                released_at_unix_seconds,
            };
            let holds = [Hold {
                state: HoldState::Released(release),
                ..HOLD
            }];
            let case = Case {
                holds: &holds,
                ..CASE
            };
            assert_eq!(write(&[case], add(0, 0, 2)), Err(Error::InvalidTime));
        }
    }

    #[test]
    fn export_requires_an_active_case_and_exact_completed_search_coverage() {
        assert!(check(SNAPSHOT, 33, "mail.export", EXPORT).is_ok());
        for case in [
            Case {
                state: CaseState::HoldPending,
                ..CASE
            },
            Case {
                state: CaseState::Closed,
                ..CASE
            },
            Case { queries: 0, ..CASE },
        ] {
            let cases = [case];
            let snapshot = Snapshot {
                cases: Some(&cases),
                ..SNAPSHOT
            };
            assert_eq!(
                check(snapshot, 33, "mail.export", EXPORT),
                Err(Error::ExportDenied)
            );
        }
        let export = |message_ids: &[i64], coverage: &[CompletedHit]| {
            check(
                SNAPSHOT,
                33,
                "mail.export",
                Action::Export {
                    message_ids,
                    coverage,
                },
            )
        };
        for hit in [
            CompletedHit {
                tenant_id: 8,
                ..HIT
            },
            CompletedHit { case_id: 12, ..HIT },
            CompletedHit {
                message_id: 0,
                ..HIT
            },
            CompletedHit {
                message_id: 4,
                ..HIT
            },
        ] {
            assert_eq!(export(&[i64::MAX], &[HIT, hit]), Err(Error::ExportDenied));
        }
        assert_eq!(export(&[], &[]), Err(Error::ExportDenied));
        assert_eq!(
            export(&[i64::MAX, 1], &[HIT, HIT]),
            Err(Error::ExportDenied)
        );
        assert_eq!(
            export(&[i64::MAX; MAX_ITEMS + 1], &[HIT]),
            Err(Error::ExportDenied)
        );
        assert!(export(&[i64::MAX; MAX_ITEMS], &[HIT]).is_ok());
    }
}

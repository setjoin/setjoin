//! Resource admission for one Drive SHA-256 shallow fetch. The caller must
//! negotiate the capability, verify access and boundary reachability, and
//! enforce the selected history cut. This guard grants no object access.
#![forbid(unsafe_code)]

use crate::git_pack_index::MAX_OBJECTS;
use crate::git_pack_negotiation::{MAX_DEEPEN, MAX_PAYLOAD_BYTES, MAX_SHALLOWS};
use crate::git_packfile_cap::MAX_TOTAL_INFLATED_BYTES;
use crate::git_smart_http::{validate_ref_name, MAX_ARGUMENTS};
use crate::git_version_graph::{Oid, MAX_COMMITS};
use crate::lfs_pointer::MAX_OBJECT_BYTES;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_DEEPEN_NOT: usize = 32;
pub const MAX_SINCE_AGE_SECS: u64 = 365 * 24 * 60 * 60;
// Leave room for the verb, separator and final LF in the fetch packet.
const MAX_REF_BYTES: usize = MAX_PAYLOAD_BYTES - b"deepen-not \n".len();
const END_OF_YEAR_9999: u64 = 253_402_300_799;

/// Decoded arguments. Reject repeated scalar arguments and noncanonical
/// numbers at the wire boundary. Preserve every boundary before deduplication.
#[derive(Default)]
pub struct ShallowRequest<'a> {
    pub depth: Option<usize>,
    /// Positive Unix seconds within the last MAX_SINCE_AGE_SECS, inclusive.
    pub deepen_since: Option<u64>,
    /// Full names of advertised heads or tags.
    pub deepen_not: &'a [&'a str],
    pub boundaries: &'a [Oid],
    /// Explicit full-history operation. An oversized depth never implies this.
    pub unshallow: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cost {
    pub objects: u64,
    pub inflated_bytes: u64,
}

/// Trusted observations from one tenant and repository snapshot. Supply
/// remaining quota after reservations and an independently computed upper
/// bound for the entire unshallow operation. Never use client estimates.
pub struct ShallowPolicy<'a> {
    pub tenant_id: i64,
    pub now_unix_secs: u64,
    pub advertised_refs: &'a BTreeMap<String, Oid>,
    pub remaining: Cost,
    pub unshallow_cost: Option<Cost>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShallowError {
    Denied,
    InvalidMode,
    InvalidDepth,
    InvalidSince,
    RefLimit,
    InvalidRef,
    BoundaryLimit,
    InvalidBoundary,
    UnknownCost,
    WalkLimit,
    ObjectLimit,
    ByteLimit,
}

fn check_refs(refs: &[&str], advertised: &BTreeMap<String, Oid>) -> Result<(), ShallowError> {
    if refs.len() > MAX_DEEPEN_NOT || advertised.len() > MAX_ARGUMENTS {
        return Err(ShallowError::RefLimit);
    }
    let mut seen = BTreeSet::new();
    for &name in refs {
        if name.len() > MAX_REF_BYTES
            || !(name.starts_with("refs/heads/") || name.starts_with("refs/tags/"))
            || validate_ref_name(name).is_err()
            || !seen.insert(name)
        {
            return Err(ShallowError::InvalidRef);
        }
        if advertised.get(name).is_none_or(|oid| oid.0 == [0; 32]) {
            return Err(ShallowError::Denied);
        }
    }
    Ok(())
}

/// Admit before walking history. Depth is absolute and exclusive of both
/// revision filters. A shallow client may also keep its existing boundaries.
/// Use the authenticated tenant ID and recheck quota before serving the pack.
pub fn admit_shallow(
    tenant_id: i64,
    request: &ShallowRequest<'_>,
    policy: &ShallowPolicy<'_>,
) -> Result<ShallowBudget, ShallowError> {
    if tenant_id <= 0 || tenant_id != policy.tenant_id {
        return Err(ShallowError::Denied);
    }
    let filters = request.deepen_since.is_some() || !request.deepen_not.is_empty();
    let limited = request.depth.is_some() || filters;
    if (request.depth.is_some() && filters)
        || (request.unshallow && limited)
        || (!limited && request.boundaries.is_empty())
    {
        return Err(ShallowError::InvalidMode);
    }
    if request
        .depth
        .is_some_and(|d| !(1..=MAX_DEEPEN).contains(&d))
    {
        return Err(ShallowError::InvalidDepth);
    }
    if let Some(since) = request.deepen_since {
        if since == 0
            || policy.now_unix_secs > END_OF_YEAR_9999
            || policy
                .now_unix_secs
                .checked_sub(since)
                .is_none_or(|age| age > MAX_SINCE_AGE_SECS)
        {
            return Err(ShallowError::InvalidSince);
        }
    }
    let boundaries = MAX_SHALLOWS
        .checked_sub(request.boundaries.len())
        .ok_or(ShallowError::BoundaryLimit)?;
    if request.boundaries.contains(&Oid([0; 32])) {
        return Err(ShallowError::InvalidBoundary);
    }
    // Every input counts, but full history needs one reply per distinct OID.
    // Leave the allowance intact for charging the actual response lines.
    if request.unshallow && request.boundaries.len() > boundaries {
        let distinct = request.boundaries.iter().collect::<BTreeSet<_>>();
        if distinct.len() > boundaries {
            return Err(ShallowError::BoundaryLimit);
        }
    }
    check_refs(request.deepen_not, policy.advertised_refs)?;

    let mut remaining = Cost {
        objects: policy.remaining.objects.min(u64::from(MAX_OBJECTS)),
        inflated_bytes: policy
            .remaining
            .inflated_bytes
            .min(MAX_TOTAL_INFLATED_BYTES),
    };
    if remaining.objects == 0 {
        return Err(ShallowError::ObjectLimit);
    }
    if remaining.inflated_bytes == 0 {
        return Err(ShallowError::ByteLimit);
    }
    if request.unshallow {
        let cost = policy.unshallow_cost.ok_or(ShallowError::UnknownCost)?;
        if cost.objects == 0 || cost.inflated_bytes == 0 {
            return Err(ShallowError::UnknownCost);
        }
        if cost.objects > remaining.objects {
            return Err(ShallowError::ObjectLimit);
        }
        if cost.inflated_bytes > remaining.inflated_bytes {
            return Err(ShallowError::ByteLimit);
        }
        remaining = cost;
    }
    Ok(ShallowBudget {
        steps: MAX_COMMITS,
        boundaries,
        remaining,
    })
}

#[derive(Debug)]
pub enum Work {
    /// Charge each root and each parent edge, even on a repeated visit.
    WalkStep,
    /// Both shallow and unshallow response lines share the input allowance.
    Boundary(Oid),
    /// Charge before materializing each object, including delta bases.
    Object { inflated_bytes: u64 },
}

/// One non-cloneable allowance shared by all roots, exclusions and pack work.
#[derive(Debug)]
#[must_use]
pub struct ShallowBudget {
    steps: usize,
    boundaries: usize,
    remaining: Cost,
}

impl ShallowBudget {
    /// Call before each unit of work. A refusal consumes the allowance so
    /// the caller cannot continue with a partially charged fetch.
    pub fn charge(mut self, work: Work) -> Result<Self, ShallowError> {
        match work {
            Work::WalkStep => {
                self.steps = self.steps.checked_sub(1).ok_or(ShallowError::WalkLimit)?;
            }
            Work::Boundary(oid) => {
                if oid.0 == [0; 32] {
                    return Err(ShallowError::InvalidBoundary);
                }
                self.boundaries = self
                    .boundaries
                    .checked_sub(1)
                    .ok_or(ShallowError::BoundaryLimit)?;
            }
            Work::Object { inflated_bytes } => {
                if inflated_bytes > MAX_OBJECT_BYTES {
                    return Err(ShallowError::ByteLimit);
                }
                self.remaining.objects = self
                    .remaining
                    .objects
                    .checked_sub(1)
                    .ok_or(ShallowError::ObjectLimit)?;
                self.remaining.inflated_bytes = self
                    .remaining
                    .inflated_bytes
                    .checked_sub(inflated_bytes)
                    .ok_or(ShallowError::ByteLimit)?;
            }
        }
        Ok(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TENANT: i64 = 7;
    const NOW: u64 = 1_800_000_000;
    const TIP: Oid = Oid([1; 32]);
    const COST: Cost = Cost {
        objects: 2,
        inflated_bytes: 100,
    };

    fn policy(refs: &BTreeMap<String, Oid>) -> ShallowPolicy<'_> {
        ShallowPolicy {
            tenant_id: TENANT,
            now_unix_secs: NOW,
            advertised_refs: refs,
            remaining: COST,
            unshallow_cost: None,
        }
    }

    fn depth(value: usize) -> ShallowRequest<'static> {
        ShallowRequest {
            depth: Some(value),
            ..ShallowRequest::default()
        }
    }

    fn full() -> ShallowRequest<'static> {
        ShallowRequest {
            boundaries: &[TIP],
            unshallow: true,
            ..ShallowRequest::default()
        }
    }

    #[test]
    fn depth_is_positive_absolute_and_never_a_full_history_sentinel() {
        let refs = BTreeMap::new();
        let policy = policy(&refs);
        for d in [1, MAX_DEEPEN] {
            assert!(admit_shallow(TENANT, &depth(d), &policy).is_ok());
        }
        for d in [0, MAX_DEEPEN + 1, 2_147_483_647, usize::MAX] {
            assert_eq!(
                admit_shallow(TENANT, &depth(d), &policy).unwrap_err(),
                ShallowError::InvalidDepth
            );
        }
    }

    #[test]
    fn rejects_empty_and_conflicting_requests() {
        let refs = BTreeMap::new();
        let policy = policy(&refs);
        for request in [
            ShallowRequest::default(),
            ShallowRequest {
                boundaries: &[],
                ..full()
            },
            ShallowRequest {
                depth: Some(1),
                ..full()
            },
            ShallowRequest {
                deepen_since: Some(NOW),
                ..full()
            },
            ShallowRequest {
                deepen_not: &["refs/heads/main"],
                ..full()
            },
            ShallowRequest {
                deepen_since: Some(NOW),
                ..depth(1)
            },
            ShallowRequest {
                deepen_not: &["refs/heads/main"],
                ..depth(1)
            },
        ] {
            assert_eq!(
                admit_shallow(TENANT, &request, &policy).unwrap_err(),
                ShallowError::InvalidMode
            );
        }
    }

    #[test]
    fn since_window_is_inclusive_and_rejects_future_or_invalid_clocks() {
        let refs = BTreeMap::new();
        let mut policy = policy(&refs);
        let since = |timestamp| ShallowRequest {
            deepen_since: Some(timestamp),
            ..ShallowRequest::default()
        };
        let earliest = NOW - MAX_SINCE_AGE_SECS;
        for t in [earliest, NOW] {
            assert!(admit_shallow(TENANT, &since(t), &policy).is_ok());
        }
        for t in [0, earliest - 1, NOW + 1, u64::MAX] {
            assert_eq!(
                admit_shallow(TENANT, &since(t), &policy).unwrap_err(),
                ShallowError::InvalidSince
            );
        }
        for clock in [0, u64::MAX] {
            policy.now_unix_secs = clock;
            assert_eq!(
                admit_shallow(TENANT, &since(clock), &policy).unwrap_err(),
                ShallowError::InvalidSince
            );
        }
    }

    #[test]
    fn since_and_exclusions_can_share_the_same_walk() {
        let mut names: Vec<_> = (0..MAX_DEEPEN_NOT)
            .map(|n| format!("refs/heads/b{n}"))
            .collect();
        names.push("refs/tags/release".to_owned());
        let refs = names.iter().map(|name| (name.clone(), TIP)).collect();
        let policy = policy(&refs);
        let mut names: Vec<_> = names.iter().map(String::as_str).collect();
        let request = ShallowRequest {
            deepen_not: &names,
            ..ShallowRequest::default()
        };
        assert_eq!(
            admit_shallow(TENANT, &request, &policy).unwrap_err(),
            ShallowError::RefLimit
        );
        names.remove(0);
        let mut request = ShallowRequest {
            deepen_not: &names,
            ..ShallowRequest::default()
        };
        assert!(admit_shallow(TENANT, &request, &policy).is_ok());
        request.deepen_since = Some(NOW);
        assert!(admit_shallow(TENANT, &request, &policy).is_ok());
    }

    #[test]
    fn exclusions_require_distinct_valid_advertised_heads_or_tags() {
        let long = format!("refs/heads/{}", "a".repeat(MAX_REF_BYTES));
        let refs = BTreeMap::from([
            ("refs/heads/main".into(), TIP),
            ("refs/tags/null".into(), Oid([0; 32])),
        ]);
        let policy = policy(&refs);
        for name in [
            "",
            "main",
            "refs/other/x",
            "refs/heads/",
            "refs/heads/a..b",
            "refs/tags/x.lock",
            "refs/heads/a\n",
            "refs/heads/*",
            &long,
        ] {
            let request = ShallowRequest {
                deepen_not: &[name],
                ..ShallowRequest::default()
            };
            assert_eq!(
                admit_shallow(TENANT, &request, &policy).unwrap_err(),
                ShallowError::InvalidRef
            );
        }
        for name in ["refs/heads/hidden", "refs/tags/null"] {
            let request = ShallowRequest {
                deepen_not: &[name],
                ..ShallowRequest::default()
            };
            assert_eq!(
                admit_shallow(TENANT, &request, &policy).unwrap_err(),
                ShallowError::Denied
            );
        }
        let request = ShallowRequest {
            deepen_not: &["refs/heads/main"; 2],
            ..ShallowRequest::default()
        };
        assert_eq!(
            admit_shallow(TENANT, &request, &policy).unwrap_err(),
            ShallowError::InvalidRef
        );
    }

    #[test]
    fn every_input_and_output_boundary_counts_even_when_repeated() {
        let refs = BTreeMap::new();
        let policy = policy(&refs);
        let mut request = ShallowRequest {
            boundaries: &[TIP; MAX_SHALLOWS + 1],
            ..ShallowRequest::default()
        };
        assert_eq!(
            admit_shallow(TENANT, &request, &policy).unwrap_err(),
            ShallowError::BoundaryLimit
        );
        request.boundaries = &[TIP; MAX_SHALLOWS - 1];
        let budget = admit_shallow(TENANT, &request, &policy).unwrap();
        let budget = budget.charge(Work::Boundary(TIP)).unwrap();
        assert_eq!(
            budget.charge(Work::Boundary(TIP)).unwrap_err(),
            ShallowError::BoundaryLimit
        );
        request.boundaries = &[TIP, Oid([0; 32])];
        assert_eq!(
            admit_shallow(TENANT, &request, &policy).unwrap_err(),
            ShallowError::InvalidBoundary
        );
        let budget = admit_shallow(TENANT, &depth(1), &policy).unwrap();
        assert_eq!(
            budget.charge(Work::Boundary(Oid([0; 32]))).unwrap_err(),
            ShallowError::InvalidBoundary
        );
    }

    #[test]
    fn unshallow_must_fit_all_distinct_replies_before_the_walk() {
        let refs = BTreeMap::new();
        let mut policy = policy(&refs);
        policy.unshallow_cost = Some(COST);
        let mut ids: Vec<_> = (1..=64).map(|n| Oid([n; 32])).collect();
        let admit = |boundaries: &[Oid]| {
            admit_shallow(
                TENANT,
                &ShallowRequest {
                    boundaries,
                    ..full()
                },
                &policy,
            )
        };
        let mut budget = admit(&ids).unwrap();
        for &oid in &ids {
            budget = budget.charge(Work::Boundary(oid)).unwrap();
        }
        assert_eq!(
            budget.charge(Work::Boundary(TIP)).unwrap_err(),
            ShallowError::BoundaryLimit
        );

        ids.push(Oid([65; 32]));
        assert_eq!(admit(&ids).unwrap_err(), ShallowError::BoundaryLimit);
        assert_eq!(
            admit(&[TIP; MAX_SHALLOWS]).unwrap_err(),
            ShallowError::BoundaryLimit
        );
        assert!(admit(&[TIP; MAX_SHALLOWS - 1])
            .unwrap()
            .charge(Work::Boundary(TIP))
            .is_ok());
    }

    #[test]
    fn unshallow_requires_matching_tenant_and_complete_positive_cost() {
        let refs = BTreeMap::new();
        let mut policy = policy(&refs);
        for tenant in [-1, 0, TENANT + 1] {
            assert_eq!(
                admit_shallow(tenant, &full(), &policy).unwrap_err(),
                ShallowError::Denied
            );
        }
        for estimate in [
            None,
            Some(Cost { objects: 0, ..COST }),
            Some(Cost {
                inflated_bytes: 0,
                ..COST
            }),
        ] {
            policy.unshallow_cost = estimate;
            assert_eq!(
                admit_shallow(TENANT, &full(), &policy).unwrap_err(),
                ShallowError::UnknownCost
            );
        }
    }

    #[test]
    fn preflights_each_quota_independently_and_preserves_hard_pack_limits() {
        let refs = BTreeMap::new();
        let mut policy = policy(&refs);
        policy.unshallow_cost = Some(COST);
        assert!(admit_shallow(TENANT, &full(), &policy).is_ok());
        for n in [0, COST.objects - 1] {
            policy.remaining = Cost { objects: n, ..COST };
            assert_eq!(
                admit_shallow(TENANT, &full(), &policy).unwrap_err(),
                ShallowError::ObjectLimit
            );
        }
        for n in [0, COST.inflated_bytes - 1] {
            policy.remaining = Cost {
                inflated_bytes: n,
                ..COST
            };
            assert_eq!(
                admit_shallow(TENANT, &full(), &policy).unwrap_err(),
                ShallowError::ByteLimit
            );
        }
        policy.remaining = Cost {
            objects: u64::MAX,
            inflated_bytes: u64::MAX,
        };
        policy.unshallow_cost = Some(Cost {
            objects: u64::from(MAX_OBJECTS) + 1,
            ..COST
        });
        assert_eq!(
            admit_shallow(TENANT, &full(), &policy).unwrap_err(),
            ShallowError::ObjectLimit
        );
        policy.unshallow_cost = Some(Cost {
            inflated_bytes: MAX_TOTAL_INFLATED_BYTES + 1,
            ..COST
        });
        assert_eq!(
            admit_shallow(TENANT, &full(), &policy).unwrap_err(),
            ShallowError::ByteLimit
        );
    }

    #[test]
    fn metering_stops_at_estimate_even_with_spare_quota() {
        let refs = BTreeMap::new();
        let mut policy = policy(&refs);
        policy.unshallow_cost = Some(COST);
        policy.remaining = Cost {
            objects: 10,
            inflated_bytes: 1_000,
        };
        let object = |inflated_bytes| Work::Object { inflated_bytes };
        let start = || {
            admit_shallow(TENANT, &full(), &policy)
                .unwrap()
                .charge(object(60))
                .unwrap()
        };
        let budget = start().charge(object(40)).unwrap();
        assert_eq!(
            budget.charge(object(0)).unwrap_err(),
            ShallowError::ObjectLimit
        );
        assert_eq!(
            start().charge(object(41)).unwrap_err(),
            ShallowError::ByteLimit
        );
        assert_eq!(
            start().charge(object(u64::MAX)).unwrap_err(),
            ShallowError::ByteLimit
        );
    }

    #[test]
    fn ordinary_fetch_charges_tenant_quota_and_checks_individual_object_size() {
        let refs = BTreeMap::new();
        let mut policy = policy(&refs);
        let object = |inflated_bytes| Work::Object { inflated_bytes };
        let budget = admit_shallow(TENANT, &depth(1), &policy).unwrap();
        let budget = budget.charge(object(COST.inflated_bytes)).unwrap();
        assert_eq!(
            budget.charge(object(1)).unwrap_err(),
            ShallowError::ByteLimit
        );

        policy.remaining.inflated_bytes = MAX_TOTAL_INFLATED_BYTES;
        let budget = admit_shallow(TENANT, &depth(1), &policy).unwrap();
        assert_eq!(
            budget.charge(object(MAX_OBJECT_BYTES + 1)).unwrap_err(),
            ShallowError::ByteLimit
        );
        let budget = admit_shallow(TENANT, &depth(1), &policy).unwrap();
        let budget = budget.charge(object(MAX_OBJECT_BYTES)).unwrap();
        let budget = budget.charge(object(0)).unwrap();
        assert_eq!(
            budget.charge(object(0)).unwrap_err(),
            ShallowError::ObjectLimit
        );
    }

    #[test]
    fn even_a_depth_one_walk_cannot_visit_unlimited_edges() {
        let refs = BTreeMap::new();
        let mut budget = admit_shallow(TENANT, &depth(1), &policy(&refs)).unwrap();
        for _ in 0..MAX_COMMITS {
            budget = budget.charge(Work::WalkStep).unwrap();
        }
        assert_eq!(
            budget.charge(Work::WalkStep).unwrap_err(),
            ShallowError::WalkLimit
        );
    }
}

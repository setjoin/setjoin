//! Preflight reconstruction of one self-contained Drive pack. Supply the live
//! repository scope separately from the complete, scoped record inventory.
//! Resolve OFS_DELTA offsets to indexed IDs and retain REF_DELTA IDs as-is.
//! Use exact zlib member spans and sizes from bounded decoding (see
//! `git_packfile_cap`). Enforce those lengths again on every reconstruction
//! write and verify object identities before use. This guard grants no access.
#![forbid(unsafe_code)]

use crate::git_pack_index::{ObjectId, MAX_DELTA_DEPTH, MAX_OBJECTS};
use crate::git_packfile_cap::{MAX_COMPRESSION_RATIO, MAX_PACK_BYTES, MAX_TOTAL_INFLATED_BYTES};
use crate::lfs_pointer::MAX_OBJECT_BYTES;
use setjoin_contracts::ids::SpaceId;

/// One whole base, all intermediate bodies, instructions and final output.
pub const MAX_CHAIN_BYTES: u64 = 256 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepoScope {
    pub tenant_id: i64,
    /// A Drive space identifies the repository.
    pub space_id: SpaceId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Delta {
    pub base: ObjectId,
    /// Source and target sizes from the delta program's two leading varints.
    pub base_bytes: u64,
    pub result_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackObject {
    pub scope: RepoScope,
    pub oid: ObjectId,
    /// Only the compressed member, excluding headers, references and padding.
    pub compressed_bytes: u64,
    /// Whole body or delta program (including both size fields).
    pub inflated_bytes: u64,
    pub delta: Option<Delta>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeltaError {
    InvalidScope,
    InputLimit,
    AllocationFailed,
    DuplicateObject,
    MixedObjectFormats,
    InvalidSize,
    MissingBase,
    BaseSizeMismatch,
    Cycle,
    DepthLimit,
    ChainLimit,
    TotalLimit,
    RatioLimit,
    Overflow,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DeltaUsage {
    pub max_delta_depth: u8,
    pub max_chain_bytes: u64,
    /// Each record is charged once, including copied bytes in every result.
    pub total_inflated_bytes: u64,
}

fn ratio_allowance(input: u64) -> Result<u64, DeltaError> {
    input
        .checked_mul(MAX_COMPRESSION_RATIO)
        .ok_or(DeltaError::Overflow)
}

impl PackObject {
    fn result_bytes(&self) -> u64 {
        self.delta.map_or(self.inflated_bytes, |d| d.result_bytes)
    }

    fn charge(&self) -> Result<u64, DeltaError> {
        if self.compressed_bytes == 0 || self.inflated_bytes > MAX_OBJECT_BYTES {
            return Err(DeltaError::InvalidSize);
        }
        let remaining = ratio_allowance(self.compressed_bytes)?
            .checked_sub(self.inflated_bytes)
            .ok_or(DeltaError::RatioLimit)?;
        let Some(delta) = self.delta else {
            return Ok(self.inflated_bytes);
        };
        if self.inflated_bytes < 2
            || delta.base_bytes > MAX_OBJECT_BYTES
            || delta.result_bytes > MAX_OBJECT_BYTES
        {
            return Err(DeltaError::InvalidSize);
        }
        // A small program can copy its base once. Credit only the source
        // length checked against the actual parent during graph resolution.
        let growth = remaining.min(ratio_allowance(self.inflated_bytes)?);
        let limit = delta
            .base_bytes
            .checked_add(growth)
            .ok_or(DeltaError::Overflow)?;
        if delta.result_bytes > limit {
            return Err(DeltaError::RatioLimit);
        }
        self.inflated_bytes
            .checked_add(delta.result_bytes)
            .ok_or(DeltaError::Overflow)
    }
}

#[derive(Clone, Copy, Default)]
struct Chain {
    depth: u8,
    compressed: u64,
    expanded: u64,
}

struct Node<'a> {
    object: &'a PackObject,
    charge: u64,
    resolved: Option<Chain>,
}

impl Chain {
    fn extend(&mut self, node: &Node<'_>) -> Result<(), DeltaError> {
        if node.object.delta.is_some() {
            self.depth = self.depth.checked_add(1).ok_or(DeltaError::Overflow)?;
            if self.depth > MAX_DELTA_DEPTH {
                return Err(DeltaError::DepthLimit);
            }
        }
        self.compressed = self
            .compressed
            .checked_add(node.object.compressed_bytes)
            .ok_or(DeltaError::Overflow)?;
        self.expanded = self
            .expanded
            .checked_add(node.charge)
            .ok_or(DeltaError::Overflow)?;
        if self.expanded > MAX_CHAIN_BYTES {
            return Err(DeltaError::ChainLimit);
        }
        if self.expanded > ratio_allowance(self.compressed)? {
            return Err(DeltaError::RatioLimit);
        }
        Ok(())
    }
}

/// Admit all records or return a single refusal. Input order is immaterial.
/// Reconstruct each object once, sharing resolved bases across branches.
pub fn check_pack_deltas(
    scope: RepoScope,
    objects: &[PackObject],
) -> Result<DeltaUsage, DeltaError> {
    if scope.tenant_id <= 0 {
        return Err(DeltaError::InvalidScope);
    }
    if u32::try_from(objects.len()).map_err(|_| DeltaError::InputLimit)? > MAX_OBJECTS {
        return Err(DeltaError::InputLimit);
    }
    let Some(first) = objects.first() else {
        return Ok(DeltaUsage::default());
    };
    let format = std::mem::discriminant(&first.oid);
    let pack_limit = u64::try_from(MAX_PACK_BYTES).map_err(|_| DeltaError::Overflow)?;
    let mut nodes = Vec::new();
    nodes
        .try_reserve_exact(objects.len())
        .map_err(|_| DeltaError::AllocationFailed)?;
    let mut usage = DeltaUsage::default();
    let mut compressed = 0_u64;
    for object in objects {
        if object.scope != scope {
            return Err(DeltaError::InvalidScope);
        }
        if std::mem::discriminant(&object.oid) != format
            || object
                .delta
                .is_some_and(|delta| std::mem::discriminant(&delta.base) != format)
        {
            return Err(DeltaError::MixedObjectFormats);
        }
        compressed = compressed
            .checked_add(object.compressed_bytes)
            .ok_or(DeltaError::Overflow)?;
        if compressed > pack_limit {
            return Err(DeltaError::InputLimit);
        }
        let charge = object.charge()?;
        usage.total_inflated_bytes = usage
            .total_inflated_bytes
            .checked_add(charge)
            .ok_or(DeltaError::Overflow)?;
        if usage.total_inflated_bytes > MAX_TOTAL_INFLATED_BYTES {
            return Err(DeltaError::TotalLimit);
        }
        nodes.push(Node {
            object,
            charge,
            resolved: None,
        });
    }
    nodes.sort_unstable_by_key(|node| node.object.oid);
    if !nodes.is_sorted_by(|a, b| a.object.oid < b.object.oid) {
        return Err(DeltaError::DuplicateObject);
    }
    resolve_chains(&mut nodes, &mut usage)?;
    if usage.total_inflated_bytes > ratio_allowance(compressed)? {
        return Err(DeltaError::RatioLimit);
    }
    Ok(usage)
}

fn resolve_chains(nodes: &mut [Node<'_>], usage: &mut DeltaUsage) -> Result<(), DeltaError> {
    // Only unresolved edges enter the path. Cache the complete prefix so a
    // shared base neither looks cyclic nor resets any descendant's budget.
    let mut path = Vec::new();
    path.try_reserve_exact(usize::from(MAX_DELTA_DEPTH))
        .map_err(|_| DeltaError::AllocationFailed)?;
    for start in 0..nodes.len() {
        let mut current = start;
        let mut chain = loop {
            let node = nodes.get_mut(current).ok_or(DeltaError::MissingBase)?;
            if let Some(prefix) = node.resolved {
                break prefix;
            }
            let Some(delta) = node.object.delta else {
                let mut root = Chain::default();
                root.extend(node)?;
                node.resolved = Some(root);
                break root;
            };
            if path.contains(&current) {
                return Err(DeltaError::Cycle);
            }
            if path.len() >= usize::from(MAX_DELTA_DEPTH) {
                return Err(DeltaError::DepthLimit);
            }
            path.push(current);
            current = nodes
                .binary_search_by_key(&delta.base, |n| n.object.oid)
                .map_err(|_| DeltaError::MissingBase)?;
            let base = nodes.get(current).ok_or(DeltaError::MissingBase)?;
            if base.object.result_bytes() != delta.base_bytes {
                return Err(DeltaError::BaseSizeMismatch);
            }
        };
        while let Some(index) = path.pop() {
            let node = nodes.get_mut(index).ok_or(DeltaError::MissingBase)?;
            chain.extend(node)?;
            node.resolved = Some(chain);
        }
        usage.max_delta_depth = usage.max_delta_depth.max(chain.depth);
        usage.max_chain_bytes = usage.max_chain_bytes.max(chain.expanded);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::git_version_graph::Oid;
    use DeltaError::*;

    fn scope() -> RepoScope {
        RepoScope {
            tenant_id: 7,
            space_id: SpaceId::new(11).unwrap(),
        }
    }

    fn id(n: u8) -> ObjectId {
        ObjectId::Sha256(Oid([n; 32]))
    }

    fn whole(n: u8, compressed: u64, bytes: u64) -> PackObject {
        PackObject {
            scope: scope(),
            oid: id(n),
            compressed_bytes: compressed,
            inflated_bytes: bytes,
            delta: None,
        }
    }

    fn delta(n: u8, base: u8, source: u64, result: u64) -> PackObject {
        PackObject {
            delta: Some(Delta {
                base: id(base),
                base_bytes: source,
                result_bytes: result,
            }),
            ..whole(n, 20, 10)
        }
    }

    fn check(objects: &[PackObject]) -> Result<DeltaUsage, DeltaError> {
        check_pack_deltas(scope(), objects)
    }

    #[test]
    fn shared_forward_base_is_charged_once_per_pack_and_in_each_chain() {
        let mut records = [
            delta(1, 3, 90, 80),
            whole(4, 80, 100),
            delta(3, 4, 100, 90),
            delta(2, 3, 90, 110),
        ];
        let expected = DeltaUsage {
            max_delta_depth: 2,
            max_chain_bytes: 320,
            total_inflated_bytes: 410,
        };
        assert_eq!(check(&records), Ok(expected));
        records.reverse();
        assert_eq!(check(&records), Ok(expected));
        assert_eq!(check(&[]), Ok(DeltaUsage::default()));
        assert_eq!(check(&[whole(1, 8, 0)]), Ok(DeltaUsage::default()));
    }

    #[test]
    fn tenant_and_repository_must_match_every_record() {
        for foreign in [
            RepoScope {
                tenant_id: 8,
                ..scope()
            },
            RepoScope {
                space_id: SpaceId::new(12).unwrap(),
                ..scope()
            },
        ] {
            let base = PackObject {
                scope: foreign,
                ..whole(2, 10, 1)
            };
            let records = [delta(1, 2, 1, 2), base];
            assert_eq!(check(&records), Err(InvalidScope));
            assert_eq!(check_pack_deltas(foreign, &records), Err(InvalidScope));
            assert_eq!(check(&[whole(3, 10, 1), base]), Err(InvalidScope));
        }
        for tenant_id in [0, -1] {
            let invalid = RepoScope {
                tenant_id,
                ..scope()
            };
            assert_eq!(check_pack_deltas(invalid, &[]), Err(InvalidScope));
        }
    }

    #[test]
    fn ambiguous_or_unresolvable_bases_fail_closed() {
        let base = whole(1, 10, 1);
        let other_format = PackObject {
            oid: ObjectId::Sha1([2; 20]),
            ..base
        };
        assert_eq!(check(&[base, other_format]), Err(MixedObjectFormats));
        assert_eq!(check(&[base, whole(1, 12, 3)]), Err(DuplicateObject));
        assert_eq!(check(&[base, delta(2, 3, 1, 2)]), Err(MissingBase));
        assert_eq!(check(&[base, delta(2, 1, 99, 2)]), Err(BaseSizeMismatch));
        assert_eq!(
            check(&[base, delta(2, 1, 1, 20), delta(3, 2, 10, 2)]),
            Err(BaseSizeMismatch)
        );
    }

    #[test]
    fn mismatched_base_format_is_distinct_from_a_missing_base() {
        let sha1 = ObjectId::Sha1([1; 20]);
        for (oid, base) in [(id(2), sha1), (sha1, id(2))] {
            let object = PackObject {
                oid,
                delta: Some(Delta {
                    base,
                    base_bytes: 1,
                    result_bytes: 2,
                }),
                ..whole(2, 20, 10)
            };
            assert_eq!(check(&[object]), Err(MixedObjectFormats));
        }
    }

    #[test]
    fn rejects_self_reference_and_cycles_below_an_acyclic_tip() {
        assert_eq!(check(&[delta(1, 1, 1, 1)]), Err(Cycle));
        assert_eq!(
            check(&[delta(1, 2, 1, 1), delta(2, 3, 1, 1), delta(3, 2, 1, 1)]),
            Err(Cycle)
        );
    }

    #[test]
    fn depth_counts_edges_in_both_fresh_and_cached_paths() {
        for forward in [true, false] {
            let key = |n: u8| if forward { u8::MAX - n } else { n + 1 };
            let mut records = vec![whole(key(0), 10, 1)];
            for n in 1..=MAX_DELTA_DEPTH {
                records.push(delta(key(n), key(n - 1), 1, 1));
            }
            assert_eq!(check(&records).unwrap().max_delta_depth, MAX_DELTA_DEPTH);
            records.push(delta(key(MAX_DELTA_DEPTH + 1), key(MAX_DELTA_DEPTH), 1, 1));
            assert_eq!(check(&records), Err(DepthLimit));
        }
    }

    #[test]
    fn chain_limit_includes_all_programs_and_intermediate_bodies() {
        let size = MAX_OBJECT_BYTES;
        let last = MAX_CHAIN_BYTES - 2 * size - 20;
        let mut records = [
            whole(1, 4 << 20, size),
            delta(2, 1, size, size),
            delta(3, 2, size, last),
        ];
        assert_eq!(check(&records).unwrap().max_chain_bytes, MAX_CHAIN_BYTES);
        records[2].inflated_bytes += 1;
        assert_eq!(check(&records), Err(ChainLimit));
    }

    #[test]
    fn zlib_and_delta_growth_ratios_are_exact_and_local() {
        let padding = whole(3, 100, 100);
        assert!(check(&[padding, whole(1, 10, 1000)]).is_ok());
        assert_eq!(check(&[padding, whole(1, 10, 1001)]), Err(RatioLimit));
        // Ten instruction bytes allow at most 1,000 bytes of growth.
        assert!(check(&[padding, delta(1, 3, 100, 1100)]).is_ok());
        assert_eq!(check(&[padding, delta(1, 3, 100, 1101)]), Err(RatioLimit));
        // Instructions plus growth must also fit the compressed allowance.
        let mut program = delta(1, 3, 100, 1100);
        program.inflated_bytes = 1000;
        assert!(check(&[padding, program]).is_ok());
        program.inflated_bytes += 1;
        assert_eq!(check(&[padding, program]), Err(RatioLimit));
    }

    #[test]
    fn unrelated_members_cannot_subsidize_a_chain_and_fanout_costs_full_copies() {
        let base = whole(1, 40, 3000);
        let copy = delta(2, 1, 3000, 2990);
        assert_eq!(check(&[base, copy]).unwrap().max_chain_bytes, 6000);
        let larger = delta(2, 1, 3000, 2991);
        assert_eq!(check(&[base, larger, whole(4, 100, 100)]), Err(RatioLimit));
        assert_eq!(
            check(&[base, copy, delta(3, 1, 3000, 2990)]),
            Err(RatioLimit)
        );
    }

    #[test]
    fn malformed_sizes_and_overflow_never_supply_budget() {
        let base = whole(1, 10, 1);
        let short = PackObject {
            inflated_bytes: 1,
            ..delta(2, 1, 1, 0)
        };
        for bad in [
            whole(2, 0, 0),
            whole(2, 10, MAX_OBJECT_BYTES + 1),
            short,
            delta(2, 1, u64::MAX, 1),
            delta(2, 1, 1, u64::MAX),
        ] {
            assert_eq!(check(&[base, bad]), Err(InvalidSize));
        }
        assert_eq!(check(&[base, whole(2, u64::MAX, 1)]), Err(Overflow));
        assert_eq!(ratio_allowance(u64::MAX), Err(Overflow));
    }

    #[test]
    fn count_compressed_and_aggregate_caps_bound_independent_objects() {
        let many = vec![whole(1, 10, 1); MAX_OBJECTS as usize + 1];
        assert_eq!(check(&many), Err(InputLimit));
        assert_eq!(
            check(&[whole(1, MAX_PACK_BYTES as u64 + 1, 1)]),
            Err(InputLimit)
        );
        let mut records: Vec<_> = (1..=16).map(|n| whole(n, 1 << 20, 64 << 20)).collect();
        assert_eq!(
            check(&records).unwrap().total_inflated_bytes,
            MAX_TOTAL_INFLATED_BYTES
        );
        records.push(whole(17, 10, 1));
        assert_eq!(check(&records), Err(TotalLimit));
    }
}

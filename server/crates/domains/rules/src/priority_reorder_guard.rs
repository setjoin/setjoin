//! In-memory reorder of one authorized tenant's complete transport inventory.
//! Load rule classifications and the version from trusted storage. All changes
//! to membership, enablement, classification or priority must share that version.
//! A persistent writer must lock the tenant inventory and commit the priorities
//! and version together under the same compare-and-swap check.
#![forbid(unsafe_code)]

pub use crate::rule_eval_budget::MAX_RULES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RuleKind {
    MandatoryCompliance,
    MandatoryDlp,
    User,
    Routing,
}

impl RuleKind {
    fn mandatory(self) -> bool {
        match self {
            Self::MandatoryCompliance | Self::MandatoryDlp => true,
            Self::User | Self::Routing => false,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Rule {
    pub tenant_id: i64,
    pub id: i64,
    pub enabled: bool,
    pub kind: RuleKind,
    /// Lower runs first. Disabled rules retain their slots.
    pub priority: i32,
}

pub struct Inventory<'a> {
    pub tenant_id: i64,
    pub version: i64,
    pub rules: &'a mut [Rule],
}

/// Fixed diagnostics. Unknown, foreign, disabled and repeated request IDs
/// all fail with the same error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidInventory,
    RuleLimit,
    VersionConflict,
    VersionExhausted,
    InvalidPermutation,
    MandatoryOrder,
    Capacity,
}

impl Inventory<'_> {
    /// Supply the authenticated tenant separately from the loaded inventory.
    /// Every accepted permutation consumes one version, even an unchanged order.
    /// Failure leaves both the inventory and the version untouched.
    pub fn reorder(
        &mut self,
        tenant_id: i64,
        expected_version: i64,
        ordered_ids: &[i64],
    ) -> Result<i64, Error> {
        if tenant_id <= 0 || tenant_id != self.tenant_id {
            return Err(Error::InvalidScope);
        }
        if self.rules.len() > MAX_RULES || ordered_ids.len() > MAX_RULES {
            return Err(Error::RuleLimit);
        }
        if self.version < 0 || expected_version != self.version {
            return Err(Error::VersionConflict);
        }
        let next = self.version.checked_add(1).ok_or(Error::VersionExhausted)?;

        let mut slots = Vec::new();
        slots
            .try_reserve_exact(self.rules.len())
            .map_err(|_| Error::Capacity)?;
        for (index, rule) in self.rules.iter().enumerate() {
            if rule.tenant_id != tenant_id
                || rule.id <= 0
                || !(0..=100).contains(&rule.priority)
                || self
                    .rules
                    .iter()
                    .take(index)
                    .any(|prior| prior.id == rule.id || prior.priority == rule.priority)
            {
                return Err(Error::InvalidInventory);
            }
            if rule.enabled {
                slots.push(rule.priority);
            }
        }
        if slots.len() != ordered_ids.len() {
            return Err(Error::InvalidPermutation);
        }
        slots.sort_unstable();

        // With equal lengths and unique inventory IDs, finding every active
        // ID proves bijection. No request entry can be left over or repeated.
        let mut active = Vec::new();
        active
            .try_reserve_exact(slots.len())
            .map_err(|_| Error::Capacity)?;
        for rule in self.rules.iter_mut().filter(|rule| rule.enabled) {
            let rank = ordered_ids
                .iter()
                .position(|&id| id == rule.id)
                .ok_or(Error::InvalidPermutation)?;
            active.push((rank, rule));
        }
        active.sort_unstable_by_key(|(rank, _)| *rank);
        // Mandatory rules form a prefix. Either group may reorder internally.
        if !active.is_sorted_by_key(|(_, rule)| !rule.kind.mandatory()) {
            return Err(Error::MandatoryOrder);
        }

        for ((_, rule), priority) in active.into_iter().zip(slots) {
            rule.priority = priority;
        }
        self.version = next;
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use RuleKind::*;

    const TENANT: i64 = 7;

    fn rule(id: i64, priority: i32, kind: RuleKind) -> Rule {
        Rule {
            tenant_id: TENANT,
            id,
            priority,
            enabled: true,
            kind,
        }
    }

    fn inventory(rules: &mut [Rule]) -> Inventory<'_> {
        Inventory {
            tenant_id: TENANT,
            version: 9,
            rules,
        }
    }

    fn sample() -> [Rule; 5] {
        [
            rule(3, 50, User),
            rule(2, 10, MandatoryDlp),
            Rule {
                enabled: false,
                ..rule(5, 30, MandatoryCompliance)
            },
            rule(4, 100, Routing),
            rule(1, 0, MandatoryCompliance),
        ]
    }

    fn denied(state: &mut Inventory<'_>, tenant: i64, expected: i64, ids: &[i64], error: Error) {
        let before = state.rules.to_vec();
        let version = state.version;
        assert_eq!(state.reorder(tenant, expected, ids), Err(error));
        assert_eq!(state.rules, before.as_slice());
        assert_eq!(state.version, version);
    }

    #[test]
    fn only_exact_permutations_with_a_mandatory_prefix_pass() {
        // Enumerate all four positions over active IDs 1..=4, disabled 5
        // and foreign 6, including every possible repetition.
        for mut code in 0..6_i64.pow(4) {
            let ids: [i64; 4] = std::array::from_fn(|_| {
                let id = code % 6 + 1;
                code /= 6;
                id
            });
            let mut rules = sample();
            let mut state = inventory(&mut rules);
            let mut sorted = ids;
            sorted.sort_unstable();
            if sorted != [1, 2, 3, 4] {
                denied(&mut state, TENANT, 9, &ids, Error::InvalidPermutation);
            } else if ids[0] > 2 || ids[1] > 2 {
                denied(&mut state, TENANT, 9, &ids, Error::MandatoryOrder);
            } else {
                assert_eq!(state.reorder(TENANT, 9, &ids), Ok(10));
                assert_eq!(state.version, 10);
                assert_eq!(rules[2], sample()[2]);
                rules.sort_unstable_by_key(|r| r.priority);
                assert_eq!(rules.map(|r| r.priority), [0, 10, 30, 50, 100]);
                assert_eq!(rules.map(|r| r.id), [ids[0], ids[1], 5, ids[2], ids[3]]);
            }
        }
    }

    #[test]
    fn rejects_drops_extras_and_nonpositive_ids_without_partial_writes() {
        let mut rules = sample();
        let mut state = inventory(&mut rules);
        for ids in [
            &[][..],
            &[1, 2, 3],
            &[1, 2, 3, 4, 5],
            &[1, 2, 3, 0],
            &[1, 2, 3, -1],
        ] {
            denied(&mut state, TENANT, 9, ids, Error::InvalidPermutation);
        }
    }

    #[test]
    fn matching_ids_and_version_cannot_authorize_a_foreign_rule() {
        let mut rules = sample();
        rules[3].tenant_id = TENANT + 1;
        let mut state = inventory(&mut rules);
        let order = [2, 1, 4, 3];
        denied(&mut state, TENANT, 9, &order, Error::InvalidInventory);
        denied(&mut state, TENANT + 1, 9, &order, Error::InvalidScope);
    }

    #[test]
    fn checks_scope_and_all_rows_even_when_no_rules_are_enabled() {
        let mut rules = sample();
        for row in &mut rules {
            row.enabled = false;
        }
        let mut state = inventory(&mut rules);
        denied(&mut state, TENANT + 1, 9, &[], Error::InvalidScope);
        for invalid in [0, -1] {
            state.tenant_id = invalid;
            denied(&mut state, invalid, 9, &[], Error::InvalidScope);
        }
        state.tenant_id = TENANT;
        let last = state.rules[4];
        for bad in [
            Rule {
                tenant_id: TENANT + 1,
                ..last
            },
            Rule { id: 0, ..last },
            Rule { id: -1, ..last },
            Rule { id: 3, ..last },
            Rule {
                priority: 10,
                ..last
            },
            Rule {
                priority: -1,
                ..last
            },
            Rule {
                priority: 101,
                ..last
            },
        ] {
            state.rules[4] = bad;
            denied(&mut state, TENANT, 9, &[], Error::InvalidInventory);
        }
        state.rules[4] = last;
        assert_eq!(state.reorder(TENANT, 9, &[]), Ok(10));
    }

    #[test]
    fn version_is_consumed_once_and_never_wraps() {
        let mut rules = sample();
        let mut state = inventory(&mut rules);
        let first = [2, 1, 4, 3];
        let second = [1, 2, 3, 4];
        assert_eq!(state.reorder(TENANT, 9, &first), Ok(10));
        for stale_or_future in [9, 11] {
            denied(
                &mut state,
                TENANT,
                stale_or_future,
                &second,
                Error::VersionConflict,
            );
        }
        assert_eq!(state.reorder(TENANT, 10, &second), Ok(11));
        state.version = -1;
        denied(&mut state, TENANT, -1, &first, Error::VersionConflict);
        state.version = i64::MAX - 1;
        assert_eq!(state.reorder(TENANT, i64::MAX - 1, &first), Ok(i64::MAX));
        denied(
            &mut state,
            TENANT,
            i64::MAX,
            &second,
            Error::VersionExhausted,
        );
    }

    #[test]
    fn cap_bounds_both_inputs_and_counts_disabled_slots() {
        let mut rules: Vec<_> = (0..100)
            .map(|i| rule(i64::from(i) + 1, i, Routing))
            .collect();
        let ids: Vec<_> = rules.iter().rev().map(|r| r.id).collect();
        assert_eq!(ids.len(), MAX_RULES);
        let mut state = inventory(&mut rules);
        assert_eq!(state.reorder(TENANT, 9, &ids), Ok(10));
        assert!(state.rules.iter().rev().is_sorted_by_key(|r| r.priority));
        denied(
            &mut state,
            TENANT,
            10,
            &[1; MAX_RULES + 1],
            Error::RuleLimit,
        );
        rules.push(Rule {
            enabled: false,
            ..rule(101, 100, User)
        });
        denied(
            &mut inventory(&mut rules),
            TENANT,
            9,
            &ids,
            Error::RuleLimit,
        );
    }

    #[test]
    fn diagnostics_are_fixed_codes_without_rule_data() {
        let mut rules = sample();
        let mut state = inventory(&mut rules);
        for id in [3, 5, 987654] {
            let failure = state.reorder(TENANT, 9, &[1, 2, 3, id]);
            assert_eq!(format!("{failure:?}"), "Err(InvalidPermutation)");
        }
        let failure = state.reorder(TENANT, 9, &[3, 1, 2, 4]);
        assert_eq!(format!("{failure:?}"), "Err(MandatoryOrder)");
    }
}

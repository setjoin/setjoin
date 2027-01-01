//! ARCH-041/042 Stage B. An in-memory configuration guard, scoped to one
//! authenticated administrator session. No persistence or sidecar activation.
#![forbid(unsafe_code)]

use crate::feature_flags::Scope;
use crate::registry_data::{metadata, SwitchCategory};
use crate::SYSTEM_CONFIG;
use setjoin_authz::principals::AdminPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Unauthorized,
    UnknownWorkload,
    DuplicateDependency,
    DependencyCycle,
    UnsatisfiedDependency,
    EmptyChange,
    DuplicateChange,
    StaleRevision,
    RevisionExhausted,
}

/// An exact, case-sensitive workload key from the compiled admin registry.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct WorkloadKey(&'static str);

impl TryFrom<&str> for WorkloadKey {
    type Error = Denial;

    fn try_from(key: &str) -> Result<Self, Denial> {
        key.parse()
    }
}

impl std::str::FromStr for WorkloadKey {
    type Err = Denial;

    fn from_str(key: &str) -> Result<Self, Self::Err> {
        metadata(key)
            .filter(|entry| entry.category == SwitchCategory::Workload)
            .map(|entry| Self(entry.key))
            .ok_or(Denial::UnknownWorkload)
    }
}

impl WorkloadKey {
    pub fn as_str(self) -> &'static str {
        self.0
    }
}

/// Supply trusted session scope and a freshly minted principal for each call.
/// The principal generation alone need not distinguish two login sessions.
#[derive(Eq, PartialEq)]
pub struct Access {
    scope: Scope,
    principal_generation: Generation,
}

impl fmt::Debug for Access {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Access([redacted])")
    }
}

impl Access {
    pub fn authorize(scope: Scope, admin: &AdminPrincipal) -> Result<Self, Denial> {
        Self::checked(
            scope,
            admin.actor(),
            admin.generation(),
            admin.require_global_permission(&SYSTEM_CONFIG).is_ok(),
        )
    }

    fn checked(
        scope: Scope,
        owner: ActorId,
        principal_generation: Generation,
        global_config: bool,
    ) -> Result<Self, Denial> {
        if !global_config
            || scope.tenant <= 0
            || scope.actor != owner.get()
            || scope.auth_generation == 0
            || principal_generation.0 == 0
        {
            return Err(Denial::Unauthorized);
        }
        Ok(Self {
            scope,
            principal_generation,
        })
    }
}

// (dependent, prerequisite). Include the Drive checks at recording and Office launch.
const REQUIRED: &[(&str, &str)] = &[
    ("chat.channel_creation", "feature.chat"),
    ("drive.space_creation", "feature.drive"),
    ("feature.meet_breakouts", "feature.meet"),
    ("feature.meet_captions", "feature.meet"),
    ("feature.meet_document_presentation", "feature.meet"),
    ("feature.meet_document_presentation", "feature.drive"),
    ("feature.meet_local_recording", "feature.meet"),
    ("feature.meet_recording", "feature.meet"),
    ("feature.meet_recording", "feature.drive"),
    ("feature.meet_semantic_recording", "feature.meet"),
    ("feature.office_editing", "feature.drive"),
    ("feature.office_local_open", "feature.drive"),
];

type Dependencies = BTreeMap<WorkloadKey, BTreeSet<WorkloadKey>>;

fn dependency_closure(additional: &[(&str, &str)]) -> Result<Dependencies, Denial> {
    let mut needs = Dependencies::new();
    for &(key, required) in REQUIRED.iter().chain(additional) {
        let key = WorkloadKey::try_from(key)?;
        let required = WorkloadKey::try_from(required)?;
        if !needs.entry(key).or_default().insert(required) {
            return Err(Denial::DuplicateDependency);
        }
    }

    // Warshall's algorithm over the finite registry. A prerequisite with
    // no outgoing edges cannot add a path or participate in a cycle.
    for via in needs.keys().copied().collect::<Vec<_>>() {
        if let Some(required) = needs.get(&via).cloned() {
            for dependencies in needs.values_mut() {
                if dependencies.contains(&via) {
                    dependencies.extend(&required);
                }
            }
        }
    }
    if needs.iter().any(|(key, required)| required.contains(key)) {
        return Err(Denial::DependencyCycle);
    }
    Ok(needs)
}

pub struct WorkloadSwitches {
    owner: Access,
    revision: u64,
    needs: Dependencies,
    enabled: BTreeSet<WorkloadKey>,
}

impl fmt::Debug for WorkloadSwitches {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WorkloadSwitches([redacted])")
    }
}

impl WorkloadSwitches {
    /// Start all workloads OFF, independently of the live registry defaults.
    /// Trusted deployment policy can add hard edges, never remove built-ins.
    pub fn new(owner: Access, revision: u64, additional: &[(&str, &str)]) -> Result<Self, Denial> {
        if revision == 0 {
            return Err(Denial::StaleRevision);
        }
        Ok(Self {
            owner,
            revision,
            needs: dependency_closure(additional)?,
            enabled: BTreeSet::new(),
        })
    }

    pub fn enabled(
        &self,
        access: Access,
        expected_revision: u64,
    ) -> Result<&BTreeSet<WorkloadKey>, Denial> {
        if access != self.owner {
            return Err(Denial::Unauthorized);
        }
        if expected_revision != self.revision {
            return Err(Denial::StaleRevision);
        }
        Ok(&self.enabled)
    }

    /// Validate the entire proposed state. Never silently enable prerequisites.
    pub fn apply(
        &mut self,
        access: Access,
        expected_revision: u64,
        changes: &[(WorkloadKey, bool)],
    ) -> Result<u64, Denial> {
        let mut proposed = self.enabled(access, expected_revision)?.clone();
        if changes.is_empty() {
            return Err(Denial::EmptyChange);
        }
        let mut seen = BTreeSet::new();
        for &(key, enabled) in changes {
            if !seen.insert(key) {
                return Err(Denial::DuplicateChange);
            }
            if enabled {
                proposed.insert(key);
            } else {
                proposed.remove(&key);
            }
        }
        for (key, required) in &self.needs {
            if proposed.contains(key) && !required.is_subset(&proposed) {
                return Err(Denial::UnsatisfiedDependency);
            }
        }
        self.commit(proposed)
    }

    /// Remove the target and all transitive dependents in one step. No
    /// enable path, readiness check or ordered shutdown can block the cut.
    pub fn emergency_disable(
        &mut self,
        access: Access,
        expected_revision: u64,
        target: WorkloadKey,
    ) -> Result<u64, Denial> {
        let mut proposed = self.enabled(access, expected_revision)?.clone();
        proposed.remove(&target);
        for (key, required) in &self.needs {
            if required.contains(&target) {
                proposed.remove(key);
            }
        }
        self.commit(proposed)
    }

    fn commit(&mut self, proposed: BTreeSet<WorkloadKey>) -> Result<u64, Denial> {
        if proposed != self.enabled {
            let next = self
                .revision
                .checked_add(1)
                .ok_or(Denial::RevisionExhausted)?;
            // Reserve one revision per remaining switch so even independent
            // emergency cuts can always advance the fence without wrapping.
            if u64::MAX - next < proposed.len() as u64 {
                return Err(Denial::RevisionExhausted);
            }
            self.revision = next;
            self.enabled = proposed;
        }
        Ok(self.revision)
    }
}

#[cfg(test)]
mod tests;

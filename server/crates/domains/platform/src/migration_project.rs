//! H01 Stage A (#1006). Read-only migration inventory, one run per project.
//! The host supplies the authenticated project key, live grant and clock
//! independently of the requested source and the worker's report.
#![forbid(unsafe_code)]

use jiff::Timestamp;
use setjoin_contracts::ids::ActorId;
use std::num::NonZeroU64;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProjectKey {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub project_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ObjectScope {
    Files { root_id: i64 },
    Teams { team_id: i64 },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Source {
    pub source_id: i64,
    pub organization_id: i64,
    pub scope: ObjectScope,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding {
    pub project: ProjectKey,
    pub source: Source,
}

/// Evidence from the source authority. Never infer an inventory grant
/// from a mailbox connection or a signed-in desktop session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authorization {
    Missing,
    DesktopSignIn,
    Mailbox,
    Inventory {
        binding: Binding,
        expires_at: Timestamp,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidId,
    Unauthorized,
    ExpiredAuthorization,
    StaleRun,
    ClockRegression,
    IncompleteInventory,
    EmptyCollection,
}

impl Authorization {
    fn verify(self, requested: Binding, now: Timestamp) -> Result<Timestamp, Denial> {
        match self {
            Self::Missing | Self::DesktopSignIn | Self::Mailbox => Err(Denial::Unauthorized),
            Self::Inventory {
                binding,
                expires_at,
            } => {
                if binding != requested {
                    return Err(Denial::Unauthorized);
                }
                if now >= expires_at {
                    return Err(Denial::ExpiredAuthorization);
                }
                Ok(expires_at)
            }
        }
    }
}

/// Keep this opaque generation with the dispatched work. A live handle
/// prevents reuse of its allocation, even across identical project creations.
#[derive(Debug)]
pub struct InventoryRun {
    generation: Arc<()>,
    binding: Binding,
    started_at: Timestamp,
    expires_at: Timestamp,
}

impl InventoryRun {
    /// Stage A only plans reads. There is no write-enabled mode.
    pub const TARGET_WRITES: u64 = 0;

    pub fn binding(&self) -> Binding {
        self.binding
    }

    pub fn expires_at(&self) -> Timestamp {
        self.expires_at
    }
}

/// The worker returns the original handle and the actual scope it read.
/// Take the expected count from the independent source manifest.
pub struct Inventory<'a> {
    pub run: &'a InventoryRun,
    pub binding: Binding,
    pub complete: bool,
    pub expected: Option<u64>,
    pub observed: u64,
}

#[derive(Debug)]
pub struct MigrationProject {
    key: ProjectKey,
    active: Option<Arc<()>>,
}

impl MigrationProject {
    pub fn create(
        key: ProjectKey,
        source: Source,
        authorization: Authorization,
        now: Timestamp,
    ) -> Result<(Self, InventoryRun), Denial> {
        if key.tenant_id <= 0 || key.project_id <= 0 {
            return Err(Denial::InvalidId);
        }
        let mut project = Self { key, active: None };
        let run = project.switch_source(key, source, authorization, now)?;
        Ok((project, run))
    }

    pub fn cancel(&mut self, key: ProjectKey) -> Result<(), Denial> {
        if key != self.key {
            return Err(Denial::Unauthorized);
        }
        self.active = None;
        Ok(())
    }

    /// Even a failed switch by the owner retires the prior run. Restarting
    /// the same source also requires explicit authorization and a new handle.
    pub fn switch_source(
        &mut self,
        key: ProjectKey,
        source: Source,
        authorization: Authorization,
        now: Timestamp,
    ) -> Result<InventoryRun, Denial> {
        self.cancel(key)?;
        let object_id = match source.scope {
            ObjectScope::Files { root_id } => root_id,
            ObjectScope::Teams { team_id } => team_id,
        };
        if source.source_id <= 0 || source.organization_id <= 0 || object_id <= 0 {
            return Err(Denial::InvalidId);
        }
        let binding = Binding {
            project: key,
            source,
        };
        let expires_at = authorization.verify(binding, now)?;
        let generation = Arc::new(());
        self.active = Some(Arc::clone(&generation));
        Ok(InventoryRun {
            generation,
            binding,
            started_at: now,
            expires_at,
        })
    }

    /// Consume one current result. A renewed grant cannot extend the run's
    /// original deadline. Only a complete, nonempty count can succeed.
    pub fn finish(
        &mut self,
        key: ProjectKey,
        inventory: Inventory<'_>,
        authorization: Authorization,
        now: Timestamp,
    ) -> Result<NonZeroU64, Denial> {
        if key != self.key {
            return Err(Denial::Unauthorized);
        }
        let run = inventory.run;
        if !self
            .active
            .as_ref()
            .is_some_and(|g| Arc::ptr_eq(g, &run.generation))
        {
            return Err(Denial::StaleRun);
        }
        self.active = None;
        if inventory.binding != run.binding {
            return Err(Denial::Unauthorized);
        }
        if now < run.started_at {
            return Err(Denial::ClockRegression);
        }
        authorization.verify(run.binding, now)?;
        if now >= run.expires_at {
            return Err(Denial::ExpiredAuthorization);
        }
        if !inventory.complete || inventory.expected != Some(inventory.observed) {
            return Err(Denial::IncompleteInventory);
        }
        NonZeroU64::new(inventory.observed).ok_or(Denial::EmptyCollection)
    }
}

#[cfg(test)]
mod tests;

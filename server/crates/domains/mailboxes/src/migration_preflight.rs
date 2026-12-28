//! H02-H04 Stage B (#1045-#1047). Account for a pinned source inventory before migration.
//! The host supplies current principals, approved directory pairs and independent source keys.
//! Never take those from an import. Recheck live authority and disposition at cutover.
//! No provider calls, writes or access grants.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

pub const MAX_IDENTITIES: usize = 10_000;
pub const MAX_ITEMS: usize = 100_000;

/// Issue a new manifest ID when either the inventory or directory snapshot changes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub generation: Generation,
    pub manifest_id: i64,
}

/// One approved immutable pair. Addresses detect ambiguity and never select a target.
#[derive(Clone, Copy)]
pub struct Mapping<'a> {
    pub scope: Scope,
    pub source_id: i64,
    pub source_address: &'a str,
    pub target_tenant_id: i64,
    pub target: ActorId,
    pub target_address: &'a str,
}

impl fmt::Debug for Mapping<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Mapping").finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Workload {
    OneDrive,
    Teams,
}

/// Stable source IDs assigned by the host within each workload, including container scope.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct ItemKey {
    pub workload: Workload,
    pub id: i64,
}

#[derive(Clone, Copy)]
pub struct SourceItem {
    pub scope: Scope,
    pub key: ItemKey,
    pub owner_source_id: i64,
}

/// Complete independent enumeration, including tombstones and incomplete histories.
#[derive(Clone, Copy)]
pub struct Inventory<'a> {
    pub scope: Scope,
    pub mappings: &'a [Mapping<'a>],
    pub items: &'a [SourceItem],
}

/// A live cloud file can be absent from the desktop or undownloaded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OneDriveState {
    /// No unresolved protection, sharing, download, retention or hold finding.
    Live,
    Deleted,
    Blocked,
    UnknownProtection,
    ExternalLinkReview,
    RetentionConflict,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TeamsState {
    /// Complete history, attribution and effective file access evidence.
    Collected,
    VerifiedEmpty,
    Unreadable,
    NotCollected,
    Partial,
    RestrictedFile,
    Unsupported,
}

/// Supply verified Stage A evidence. Only authoritative zero coverage is VerifiedEmpty.
#[derive(Clone, Copy)]
pub enum Evidence {
    OneDrive(OneDriveState),
    Teams(TeamsState),
}

#[derive(Clone, Copy)]
pub struct Observation {
    pub item: SourceItem,
    pub evidence: Evidence,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SkipReason {
    Tombstone,
    VerifiedEmpty,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Blocker {
    UnmappedOwner,
    DownloadBlocked,
    UnknownProtection,
    ExternalLinkReview,
    RetentionConflict,
    Unreadable,
    NotCollected,
    PartialHistory,
    RestrictedFile,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Eligible,
    Skipped(SkipReason),
    Unmigratable(Blocker),
}

#[derive(Clone, Copy)]
pub struct Entry {
    pub owner_source_id: i64,
    pub disposition: Disposition,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counts {
    pub eligible: usize,
    pub skipped: usize,
    pub unmigratable: usize,
}

/// A complete accounting can include blockers. It does not authorize a migration.
#[must_use]
pub struct Manifest {
    scope: Scope,
    targets: BTreeMap<i64, ActorId>,
    entries: BTreeMap<ItemKey, Entry>,
    counts: Counts,
}

impl fmt::Debug for Manifest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Manifest")
            .field("counts", &self.counts)
            .finish_non_exhaustive()
    }
}

impl Manifest {
    pub fn scope(&self) -> Scope {
        self.scope
    }

    pub fn targets(&self) -> &BTreeMap<i64, ActorId> {
        &self.targets
    }

    pub fn entries(&self) -> &BTreeMap<ItemKey, Entry> {
        &self.entries
    }

    pub fn counts(&self) -> Counts {
        self.counts
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    ScopeMismatch,
    InvalidSize,
    InvalidId,
    InvalidAddress,
    IdentityCollision,
    DuplicateItem,
    InventoryMismatch,
    WrongWorkload,
}

#[derive(Clone, Copy)]
struct Access {
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    tenant: Option<i64>,
    direct: bool,
    global_pipeline: bool,
}

/// Use fresh principals from the same session. The inventory pins the current job independently
/// of the observed rows. No partial result escapes on denial.
pub fn verify(
    user: &UserPrincipal,
    admin: &AdminPrincipal,
    inventory: Inventory<'_>,
    observations: &[Observation],
) -> Result<Manifest, Denial> {
    let access = Access {
        user: (user.user(), user.generation()),
        admin: (admin.actor(), admin.generation()),
        tenant: user.domain_id(),
        direct: !user.is_guest()
            && user.impersonator().is_none()
            && user.agent_grant_id().is_none(),
        global_pipeline: admin
            .require_global_permission(&crate::migration::PIPELINE)
            .is_ok(),
    };
    evaluate(access, inventory, observations)
}

fn canonical(address: &str) -> Result<String, Denial> {
    if address.len() > 254 {
        return Err(Denial::InvalidAddress);
    }
    let (local, domain) = address.split_once('@').ok_or(Denial::InvalidAddress)?;
    if local.len() > 64
        || !local.split('.').all(|atom| {
            !atom.is_empty()
                && atom
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-/=?^_`{|}~".contains(&b))
        })
        || setjoin_http_wire::input::domain(domain).is_err()
        || !domain
            .rsplit('.')
            .next()
            .is_some_and(|label| label.len() >= 2 && label.bytes().all(|b| b.is_ascii_alphabetic()))
    {
        return Err(Denial::InvalidAddress);
    }
    Ok(address.to_ascii_lowercase())
}

fn map_identities(
    scope: Scope,
    mappings: &[Mapping<'_>],
) -> Result<BTreeMap<i64, ActorId>, Denial> {
    let mut targets = BTreeMap::new();
    let mut claimed = BTreeSet::new();
    let mut addresses = BTreeSet::new();
    for row in mappings {
        if row.scope != scope || row.target_tenant_id != scope.tenant_id {
            return Err(Denial::ScopeMismatch);
        }
        if row.source_id <= 0 {
            return Err(Denial::InvalidId);
        }
        let source = canonical(row.source_address)?;
        let target = canonical(row.target_address)?;
        // An unchanged address belongs to one pair. No other pair may claim either side.
        if targets.insert(row.source_id, row.target).is_some()
            || !claimed.insert(row.target)
            || (source != target && !addresses.insert(target))
            || !addresses.insert(source)
        {
            return Err(Denial::IdentityCollision);
        }
    }
    Ok(targets)
}

fn classify(workload: Workload, evidence: Evidence, mapped: bool) -> Result<Disposition, Denial> {
    use Disposition::{Eligible, Skipped, Unmigratable};
    use OneDriveState as Drive;
    use TeamsState as Teams;

    let disposition = match (workload, evidence) {
        (Workload::OneDrive, Evidence::OneDrive(state)) => match state {
            Drive::Live => Eligible,
            Drive::Deleted => Skipped(SkipReason::Tombstone),
            Drive::Blocked => Unmigratable(Blocker::DownloadBlocked),
            Drive::UnknownProtection => Unmigratable(Blocker::UnknownProtection),
            Drive::ExternalLinkReview => Unmigratable(Blocker::ExternalLinkReview),
            Drive::RetentionConflict => Unmigratable(Blocker::RetentionConflict),
            Drive::Unsupported => Unmigratable(Blocker::Unsupported),
        },
        (Workload::Teams, Evidence::Teams(state)) => match state {
            Teams::Collected => Eligible,
            Teams::VerifiedEmpty => Skipped(SkipReason::VerifiedEmpty),
            Teams::Unreadable => Unmigratable(Blocker::Unreadable),
            Teams::NotCollected => Unmigratable(Blocker::NotCollected),
            Teams::Partial => Unmigratable(Blocker::PartialHistory),
            Teams::RestrictedFile => Unmigratable(Blocker::RestrictedFile),
            Teams::Unsupported => Unmigratable(Blocker::Unsupported),
        },
        _ => return Err(Denial::WrongWorkload),
    };
    if disposition == Eligible && !mapped {
        return Ok(Unmigratable(Blocker::UnmappedOwner));
    }
    Ok(disposition)
}

fn evaluate(
    access: Access,
    inventory: Inventory<'_>,
    observations: &[Observation],
) -> Result<Manifest, Denial> {
    let scope = inventory.scope;
    if !access.direct
        || !access.global_pipeline
        || scope.tenant_id <= 0
        || scope.manifest_id <= 0
        || scope.generation == Generation(0)
        || access.tenant != Some(scope.tenant_id)
        || access.user != (scope.owner, scope.generation)
        || access.admin != access.user
    {
        return Err(Denial::Forbidden);
    }
    if !(1..=MAX_IDENTITIES).contains(&inventory.mappings.len())
        || !(1..=MAX_ITEMS).contains(&inventory.items.len())
    {
        return Err(Denial::InvalidSize);
    }
    if inventory.items.len() != observations.len() {
        return Err(Denial::InventoryMismatch);
    }
    let targets = map_identities(scope, inventory.mappings)?;
    let mut pending = BTreeMap::new();
    for item in inventory.items {
        if item.scope != scope {
            return Err(Denial::ScopeMismatch);
        }
        if item.key.id <= 0 || item.owner_source_id <= 0 {
            return Err(Denial::InvalidId);
        }
        if pending.insert(item.key, item.owner_source_id).is_some() {
            return Err(Denial::DuplicateItem);
        }
    }

    let mut entries = BTreeMap::new();
    let mut counts = Counts::default();
    for observation in observations {
        let SourceItem {
            scope: observed,
            key,
            owner_source_id,
        } = observation.item;
        if observed != scope {
            return Err(Denial::ScopeMismatch);
        }
        if pending.remove(&key) != Some(owner_source_id) {
            return Err(Denial::InventoryMismatch);
        }
        let disposition = classify(
            key.workload,
            observation.evidence,
            targets.contains_key(&owner_source_id),
        )?;
        // Each iteration consumes one unique source key, bounded by MAX_ITEMS.
        match disposition {
            Disposition::Eligible => counts.eligible += 1,
            Disposition::Skipped(_) => counts.skipped += 1,
            Disposition::Unmigratable(_) => counts.unmigratable += 1,
        }
        entries.insert(
            key,
            Entry {
                owner_source_id,
                disposition,
            },
        );
    }
    if !pending.is_empty() {
        return Err(Denial::InventoryMismatch);
    }
    Ok(Manifest {
        scope,
        targets,
        entries,
        counts,
    })
}

#[cfg(test)]
mod tests;

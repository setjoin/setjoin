//! Delete-Protected Version purge planning (#1528). Legal hold, active WORM
//! and the DPV tag independently retain each version and its content manifest.
//! Recheck authority, protection and manifests under the V023 locks before
//! applying a plan. No result authorizes physical deletion by Drive GC.

use crate::git_blob_gc_plan::BlobDigest;
use crate::sync_restore_history::Protection;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, MailboxId, NodeId, SpaceId, VersionId};
use std::collections::{BTreeMap, BTreeSet};

// V023 content streams use 4 MiB chunks except for the final chunk.
const CHUNK_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileScope {
    pub tenant_id: i64,
    pub mailbox: MailboxId,
    pub company_id: i64,
    pub space: SpaceId,
    pub file: NodeId,
}

/// Fresh server-side purge authority for this file and actor only.
#[derive(Clone, Copy)]
pub struct PurgeGrant {
    pub scope: FileScope,
    pub actor: ActorId,
    pub generation: Generation,
    pub expires_at_secs: u64,
    pub revoked: bool,
    /// Independent count from the same snapshot, before loading manifests.
    pub version_count: usize,
}

#[derive(Clone, Copy)]
pub struct Version<'a> {
    pub scope: FileScope,
    pub id: VersionId,
    pub sha256: BlobDigest,
    pub size_bytes: u64,
    /// Ordered content chunk digests from this version's verified manifest.
    pub chunks: &'a [BlobDigest],
    /// Include all referencing channel holds. Use None for incomplete evidence,
    /// including pending WORM. A known absent WORM deadline means no WORM.
    pub protection: Option<Protection>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disposition {
    /// Preserve this version's strong SHA-256 reference and manifest.
    Retain(BlobDigest),
    /// Only this version's logical references may be released.
    Release,
}

#[derive(Debug, PartialEq, Eq)]
#[must_use]
pub struct PurgePlan {
    pub scope: FileScope,
    pub versions: BTreeMap<VersionId, Disposition>,
    /// Union across retained manifests in this file's storage scope.
    pub pinned_chunks: BTreeSet<BlobDigest>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    InvalidSnapshot,
}

/// Supply the authenticated mailbox and company context independently of the
/// live grant. Any error blocks the entire purge and all reference releases.
pub fn plan_purge(
    user: &UserPrincipal,
    scope: FileScope,
    live: Option<PurgeGrant>,
    versions: &[Version<'_>],
    now_secs: u64,
) -> Result<PurgePlan, Error> {
    if user.is_guest() || user.impersonator().is_some() || user.agent_grant_id().is_some() {
        return Err(Error::Denied);
    }
    plan(
        user.domain_id(),
        user.user(),
        user.generation(),
        scope,
        live,
        versions,
        now_secs,
    )
}

fn plan(
    tenant: Option<i64>,
    actor: ActorId,
    generation: Generation,
    scope: FileScope,
    live: Option<PurgeGrant>,
    versions: &[Version<'_>],
    now_secs: u64,
) -> Result<PurgePlan, Error> {
    let grant = live.ok_or(Error::Denied)?;
    if scope.tenant_id <= 0
        || tenant != Some(scope.tenant_id)
        || scope.company_id <= 0
        || grant.scope != scope
        || grant.actor != actor
        || generation.0 == 0
        || grant.generation != generation
        || grant.revoked
        || now_secs == 0
        || now_secs >= grant.expires_at_secs
        || versions.iter().any(|v| v.scope != scope)
    {
        return Err(Error::Denied);
    }
    if versions.is_empty() || versions.len() != grant.version_count {
        return Err(Error::InvalidSnapshot);
    }

    let mut decisions = BTreeMap::new();
    let mut pinned_chunks = BTreeSet::new();
    for version in versions {
        let protection = version.protection.ok_or(Error::InvalidSnapshot)?;
        if protection.worm_until_secs == Some(0)
            || version.sha256 == [0; 32]
            || version.size_bytes.div_ceil(CHUNK_BYTES) != version.chunks.len() as u64
            || version.chunks.contains(&[0; 32])
        {
            return Err(Error::InvalidSnapshot);
        }
        // Check legal_hold || worm || dpv and the exact version's strong
        // reference before deduplicating any shared chunks.
        let retained = protection
            .verified_retention(version.sha256, now_secs)
            .map_err(|_| Error::InvalidSnapshot)?;
        let decision = if retained {
            pinned_chunks.extend(version.chunks.iter().copied());
            Disposition::Retain(version.sha256)
        } else {
            Disposition::Release
        };
        if decisions.insert(version.id, decision).is_some() {
            return Err(Error::InvalidSnapshot);
        }
    }
    Ok(PurgePlan {
        scope,
        versions: decisions,
        pinned_chunks,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Disposition::{Release, Retain};
    use Error::{Denied, InvalidSnapshot};

    const NOW: u64 = 100;
    const SHA: BlobDigest = [7; 32];
    const SHARED: BlobDigest = [8; 32];
    const OTHER: BlobDigest = [9; 32];
    const CLEAR: Protection = Protection {
        legal_hold: false,
        worm_until_secs: None,
        delete_protected: false,
        strong_reference: None,
    };
    const TAGGED: Protection = Protection {
        delete_protected: true,
        strong_reference: Some(SHA),
        ..CLEAR
    };

    fn scope() -> FileScope {
        FileScope {
            tenant_id: 1,
            mailbox: MailboxId::new(2).unwrap(),
            company_id: 3,
            space: SpaceId::new(4).unwrap(),
            file: NodeId::new(5).unwrap(),
        }
    }

    fn grant() -> PurgeGrant {
        PurgeGrant {
            scope: scope(),
            actor: ActorId::new(6).unwrap(),
            generation: Generation(7),
            expires_at_secs: NOW + 5,
            revoked: false,
            version_count: 1,
        }
    }

    fn version(id: i64, protection: Protection) -> Version<'static> {
        Version {
            scope: scope(),
            id: VersionId::new(id).unwrap(),
            sha256: SHA,
            size_bytes: 1,
            chunks: &[SHARED],
            protection: Some(protection),
        }
    }

    fn assess(rows: &[Version<'_>]) -> Result<PurgePlan, Error> {
        let mut live = grant();
        live.version_count = rows.len();
        plan(
            Some(1),
            live.actor,
            live.generation,
            scope(),
            Some(live),
            rows,
            NOW,
        )
    }

    #[test]
    fn all_eight_combinations_control_both_release_and_gc() {
        for mask in 0..8 {
            let protection = Protection {
                legal_hold: mask & 1 != 0,
                worm_until_secs: (mask & 2 != 0).then_some(NOW + 1),
                delete_protected: mask & 4 != 0,
                strong_reference: Some(SHA),
            };
            let row = version(10, protection);
            let result = assess(&[row]).unwrap();
            let (decision, pins) = if mask == 0 {
                (Release, BTreeSet::new())
            } else {
                (Retain(SHA), BTreeSet::from([SHARED]))
            };
            assert_eq!(result.versions, BTreeMap::from([(row.id, decision)]));
            assert_eq!(result.pinned_chunks, pins);
            if mask != 0 {
                let missing = Protection {
                    strong_reference: None,
                    ..protection
                };
                assert_eq!(assess(&[version(10, missing)]), Err(InvalidSnapshot));
            }
        }
    }

    #[test]
    fn tag_release_and_worm_expiry_never_clear_a_remaining_hold() {
        let expired = Protection {
            worm_until_secs: Some(NOW),
            ..TAGGED
        };
        let untagged = Protection {
            delete_protected: false,
            ..expired
        };
        for protection in [
            expired,
            Protection {
                legal_hold: true,
                ..untagged
            },
        ] {
            let row = version(10, protection);
            assert_eq!(
                assess(&[row]).unwrap().pinned_chunks,
                BTreeSet::from([SHARED])
            );
        }
        let row = version(10, untagged);
        assert_eq!(assess(&[row]).unwrap().versions[&row.id], Release);
    }

    #[test]
    fn mixed_purge_keeps_per_version_references_and_unions_shared_chunks() {
        let tagged = version(12, TAGGED);
        let held = Version {
            size_bytes: 2 * CHUNK_BYTES + 1,
            chunks: &[SHARED, SHARED, OTHER],
            sha256: [3; 32],
            ..version(
                10,
                Protection {
                    legal_hold: true,
                    strong_reference: Some([3; 32]),
                    ..CLEAR
                },
            )
        };
        let clear = version(11, CLEAR);
        let result = assess(&[tagged, held, clear]).unwrap();
        assert_eq!(assess(&[clear, held, tagged]).unwrap(), result);
        assert_eq!(
            result.versions,
            BTreeMap::from([
                (held.id, Retain(held.sha256)),
                (clear.id, Release),
                (tagged.id, Retain(SHA)),
            ])
        );
        assert_eq!(result.pinned_chunks, BTreeSet::from([SHARED, OTHER]));
    }

    #[test]
    fn invalid_evidence_never_returns_a_partial_plan_or_borrows_a_sibling_pin() {
        let valid = version(10, TAGGED);
        let row = version(11, TAGGED);
        for protection in [
            None,
            Some(Protection {
                strong_reference: None,
                ..TAGGED
            }),
            Some(Protection {
                strong_reference: Some(OTHER),
                ..TAGGED
            }),
            Some(Protection {
                strong_reference: Some(OTHER),
                ..CLEAR
            }),
            Some(Protection {
                worm_until_secs: Some(0),
                ..CLEAR
            }),
        ] {
            let invalid = Version { protection, ..row };
            assert_eq!(assess(&[valid, invalid]), Err(InvalidSnapshot));
        }
    }

    #[test]
    fn empty_file_retains_its_digest_but_incomplete_manifests_fail() {
        let row = version(10, TAGGED);
        let empty = Version {
            size_bytes: 0,
            chunks: &[],
            ..row
        };
        let result = assess(&[empty]).unwrap();
        assert_eq!(result.versions[&row.id], Retain(SHA));
        assert!(result.pinned_chunks.is_empty());
        for invalid in [
            Version { chunks: &[], ..row },
            Version {
                size_bytes: 0,
                ..row
            },
            Version {
                size_bytes: u64::MAX,
                ..row
            },
            Version {
                chunks: &[[0; 32]],
                ..row
            },
            Version {
                sha256: [0; 32],
                ..version(11, CLEAR)
            },
        ] {
            assert_eq!(assess(&[invalid]), Err(InvalidSnapshot));
        }
    }

    #[test]
    fn empty_truncated_and_duplicate_inventories_fail_closed() {
        let row = version(10, CLEAR);
        assert_eq!(assess(&[]), Err(InvalidSnapshot));
        assert_eq!(assess(&[row, row]), Err(InvalidSnapshot));
        assert_eq!(assess(&[row, version(10, TAGGED)]), Err(InvalidSnapshot));
        let live = PurgeGrant {
            version_count: 2,
            ..grant()
        };
        assert_eq!(
            plan(
                Some(1),
                live.actor,
                live.generation,
                scope(),
                Some(live),
                &[row],
                NOW
            ),
            Err(InvalidSnapshot)
        );
    }

    #[test]
    fn foreign_grants_and_rows_are_denied_before_inspecting_protection() {
        let local = scope();
        let live = grant();
        let row = version(10, CLEAR);
        for foreign in [
            FileScope {
                tenant_id: 2,
                ..local
            },
            FileScope {
                mailbox: MailboxId::new(9).unwrap(),
                ..local
            },
            FileScope {
                company_id: 4,
                ..local
            },
            FileScope {
                space: SpaceId::new(9).unwrap(),
                ..local
            },
            FileScope {
                file: NodeId::new(9).unwrap(),
                ..local
            },
        ] {
            let wrong = PurgeGrant {
                scope: foreign,
                ..live
            };
            assert_eq!(
                plan(
                    Some(1),
                    live.actor,
                    live.generation,
                    local,
                    Some(wrong),
                    &[row],
                    NOW
                ),
                Err(Denied)
            );
            let unknown = Version {
                protection: None,
                ..row
            };
            let other = Version {
                scope: foreign,
                ..version(11, TAGGED)
            };
            assert_eq!(assess(&[unknown, other]), Err(Denied));
            assert_eq!(assess(&[other, unknown]), Err(Denied));
        }
    }

    #[test]
    fn matching_invalid_scope_or_generation_still_denies_access() {
        let mut invalid_tenant = grant();
        invalid_tenant.scope.tenant_id = 0;
        let mut invalid_company = grant();
        invalid_company.scope.company_id = -1;
        let mut invalid_generation = grant();
        invalid_generation.generation = Generation(0);
        for live in [invalid_tenant, invalid_company, invalid_generation] {
            let mut row = version(10, CLEAR);
            row.scope = live.scope;
            let result = plan(
                Some(live.scope.tenant_id),
                live.actor,
                live.generation,
                live.scope,
                Some(live),
                &[row],
                NOW,
            );
            assert_eq!(result, Err(Denied));
        }
    }

    #[test]
    fn missing_revoked_stale_or_expired_authority_blocks_even_clear_versions() {
        let live = grant();
        let check = |tenant, grant, now| {
            plan(
                tenant,
                live.actor,
                live.generation,
                scope(),
                grant,
                &[version(10, CLEAR)],
                now,
            )
        };
        assert!(check(Some(1), Some(live), live.expires_at_secs - 1).is_ok());
        assert_eq!(check(None, Some(live), NOW), Err(Denied));
        assert_eq!(check(Some(2), Some(live), NOW), Err(Denied));
        assert_eq!(check(Some(1), None, NOW), Err(Denied));
        assert_eq!(check(Some(1), Some(live), 0), Err(Denied));
        assert_eq!(
            check(Some(1), Some(live), live.expires_at_secs),
            Err(Denied)
        );
        for invalid in [
            PurgeGrant {
                revoked: true,
                ..live
            },
            PurgeGrant {
                actor: ActorId::new(9).unwrap(),
                ..live
            },
            PurgeGrant {
                generation: Generation(8),
                ..live
            },
        ] {
            assert_eq!(check(Some(1), Some(invalid), NOW), Err(Denied));
        }
    }
}

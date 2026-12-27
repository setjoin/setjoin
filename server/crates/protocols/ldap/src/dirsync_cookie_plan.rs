//! Validate a local AD watermark alongside the opaque DirSync control cookie.
//! Load the committed watermark from trusted storage. Never reconstruct it
//! from the batch. Persist the next watermark and opaque cookie only with the
//! applied changes, conditional on the same checkpoint still being current.
//! A full resync discards the incremental window and requires a fresh baseline.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub const MAX_DN_BYTES: usize = 1024;
pub const MAX_BATCH_SIZE: usize = 1_000;
pub const MAX_TOMBSTONES: usize = 100;
pub const MAX_COOKIE_AGE_SECONDS: u64 = 30 * 24 * 60 * 60;

/// Authenticated tenant and configured scope, with a pre-read DC snapshot.
/// Bases support single-valued ASCII OU components followed by DC labels.
/// Entry DNs may also contain CN components. Escapes are unsupported.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirSyncSource<'a> {
    pub tenant_id: i64,
    pub base_dn: &'a str,
    pub dc_invocation_id: [u8; 16],
    pub highest_committed_usn: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DirSyncCookie<'a> {
    pub tenant_id: i64,
    pub dc_invocation_id: [u8; 16],
    pub base_dn: &'a str,
    pub highest_usn: i64,
    /// Unix seconds at the start of the completed read.
    pub issued_at: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Change<'a> {
    Upsert {
        dn: &'a str,
    },
    /// Require the original parent. The Deleted Objects container alone
    /// cannot establish which OU owned the object.
    Tombstone {
        last_known_parent: &'a str,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Delta<'a> {
    pub tenant_id: i64,
    pub object_guid: [u8; 16],
    pub usn_changed: i64,
    pub change: Change<'a>,
}

/// One bounded, strictly USN-ordered window. The reader must verify completion
/// of all pages through the requested upper bound on the same DC.
pub struct DeltaBatch<'a> {
    pub from: DirSyncCookie<'a>,
    pub through_usn: i64,
    /// Re-read after the last page to detect a restore or failover mid-read.
    pub dc_invocation_id: [u8; 16],
    pub complete: bool,
    pub changes: &'a [Delta<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResyncReason {
    MissingCookie,
    InvocationChanged,
    CookieExpired,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncError {
    FullResyncRequired(ResyncReason),
    InvalidSource,
    InvalidCookie,
    TenantMismatch,
    BaseDnMismatch,
    ClockRollback,
    UsnRegression,
    WindowMismatch,
    IncompleteBatch,
    BatchTooLarge,
    TooManyTombstones,
    InvalidObjectGuid,
    DuplicateObject,
    OutOfScope,
    UsnAboveWindow,
}

#[derive(Debug, Eq, PartialEq)]
pub struct DeltaWindow<'a> {
    from: DirSyncCookie<'a>,
    through_usn: i64,
    started_at: u64,
}

/// Plan (committed USN, highest committed USN]. Supply trusted Unix seconds
/// and an exclusive age limit shorter than the directory's tombstone lifetime.
pub fn plan_dirsync<'a>(
    source: DirSyncSource<'_>,
    committed: Option<DirSyncCookie<'a>>,
    now: u64,
    max_age_seconds: u64,
) -> Result<DeltaWindow<'a>, SyncError> {
    use SyncError::*;

    if source.tenant_id <= 0
        || source.dc_invocation_id == [0; 16]
        || source.highest_committed_usn < 0
        || !valid_dn(source.base_dn, false)
        || now == 0
        || !(1..=MAX_COOKIE_AGE_SECONDS).contains(&max_age_seconds)
    {
        return Err(InvalidSource);
    }
    let from = committed.ok_or(FullResyncRequired(ResyncReason::MissingCookie))?;
    if from.tenant_id != source.tenant_id {
        return Err(TenantMismatch);
    }
    if !from.base_dn.eq_ignore_ascii_case(source.base_dn) {
        return Err(BaseDnMismatch);
    }
    if from.dc_invocation_id == [0; 16] || from.highest_usn < 0 || from.issued_at == 0 {
        return Err(InvalidCookie);
    }
    let age = now.checked_sub(from.issued_at).ok_or(ClockRollback)?;
    // USNs are only comparable within one invocation.
    if from.dc_invocation_id != source.dc_invocation_id {
        return Err(FullResyncRequired(ResyncReason::InvocationChanged));
    }
    if source.highest_committed_usn < from.highest_usn {
        return Err(UsnRegression);
    }
    if age >= max_age_seconds {
        return Err(FullResyncRequired(ResyncReason::CookieExpired));
    }
    Ok(DeltaWindow {
        from,
        through_usn: source.highest_committed_usn,
        started_at: now,
    })
}

impl<'a> DeltaWindow<'a> {
    /// Only a complete window can advance over gaps (including an empty OU).
    /// Never advance to a newer DC high-water mark observed after the read.
    pub fn validate_batch(self, batch: DeltaBatch<'_>) -> Result<DirSyncCookie<'a>, SyncError> {
        use SyncError::*;

        if batch.from != self.from || batch.through_usn != self.through_usn {
            return Err(WindowMismatch);
        }
        if batch.dc_invocation_id == [0; 16] {
            return Err(InvalidSource);
        }
        if batch.dc_invocation_id != self.from.dc_invocation_id {
            return Err(FullResyncRequired(ResyncReason::InvocationChanged));
        }
        if !batch.complete {
            return Err(IncompleteBatch);
        }
        if batch.changes.len() > MAX_BATCH_SIZE {
            return Err(BatchTooLarge);
        }

        let mut previous = self.from.highest_usn;
        let mut seen = BTreeSet::new();
        let mut tombstones = 0_usize;
        for delta in batch.changes {
            if delta.tenant_id != self.from.tenant_id {
                return Err(TenantMismatch);
            }
            if delta.usn_changed <= previous {
                return Err(UsnRegression);
            }
            if delta.usn_changed > self.through_usn {
                return Err(UsnAboveWindow);
            }
            if delta.object_guid == [0; 16] {
                return Err(InvalidObjectGuid);
            }
            if !seen.insert(delta.object_guid) {
                return Err(DuplicateObject);
            }
            let (dn, allow_base) = match delta.change {
                Change::Upsert { dn } => (dn, false),
                Change::Tombstone { last_known_parent } => {
                    tombstones = tombstones.checked_add(1).ok_or(TooManyTombstones)?;
                    if tombstones > MAX_TOMBSTONES {
                        return Err(TooManyTombstones);
                    }
                    (last_known_parent, true)
                }
            };
            if !in_scope(dn, self.from.base_dn, allow_base) {
                return Err(OutOfScope);
            }
            previous = delta.usn_changed;
        }
        Ok(DirSyncCookie {
            highest_usn: self.through_usn,
            issued_at: self.started_at,
            ..self.from
        })
    }
}

fn in_scope(dn: &str, base: &str, allow_base: bool) -> bool {
    // The Deleted Objects container shares the domain suffix but cannot
    // establish a live DN or the original parent of a tombstone.
    if !valid_dn(dn, true) {
        return false;
    }
    // Ignore case and repeated interior spaces in the CN value.
    if dn.split(',').any(|rdn| {
        rdn.split_once(' ').is_some_and(|(head, tail)| {
            head.eq_ignore_ascii_case("CN=Deleted")
                && tail.trim_start().eq_ignore_ascii_case("Objects")
        })
    }) {
        return false;
    }
    let mut parts = dn.rsplit(',');
    for expected in base.rsplit(',') {
        if !parts
            .next()
            .is_some_and(|rdn| rdn.eq_ignore_ascii_case(expected))
        {
            return false;
        }
    }
    // A child domain shares the suffix but has its own naming context.
    match parts.next() {
        None => allow_base,
        Some(rdn) => rdn
            .split_once('=')
            .is_some_and(|(key, _)| !key.eq_ignore_ascii_case("dc")),
    }
}

// Conservative single-valued AD profile. Reject escaped separators and
// multi-valued RDNs rather than interpreting them as scope boundaries.
fn valid_dn(dn: &str, allow_cn: bool) -> bool {
    if dn.len() > MAX_DN_BYTES {
        return false;
    }
    let mut has_dc = false;
    for rdn in dn.split(',') {
        let Some((key, value)) = rdn.split_once('=') else {
            return false;
        };
        if value.is_empty() {
            return false;
        }
        if key.eq_ignore_ascii_case("dc") {
            if value.len() > 63
                || value.starts_with('-')
                || value.ends_with('-')
                || !value
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return false;
            }
            has_dc = true;
        } else if has_dc
            || !(key.eq_ignore_ascii_case("ou") || (allow_cn && key.eq_ignore_ascii_case("cn")))
            || value.trim() != value
            || !value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b" ._-'()".contains(&b))
        {
            return false;
        }
    }
    has_dc
}

#[cfg(test)]
mod tests {
    use super::{Change::*, ResyncReason::*, SyncError::*, *};

    const SOURCE: DirSyncSource<'static> = DirSyncSource {
        tenant_id: 7,
        base_dn: "OU=People,DC=example,DC=org",
        dc_invocation_id: [1; 16],
        highest_committed_usn: 50,
    };
    const COOKIE: DirSyncCookie<'static> = DirSyncCookie {
        tenant_id: SOURCE.tenant_id,
        dc_invocation_id: SOURCE.dc_invocation_id,
        base_dn: SOURCE.base_dn,
        highest_usn: 40,
        issued_at: 100,
    };
    const LIVE: Change<'static> = Upsert {
        dn: "CN=Ada,OU=Lab,ou=people,dc=example,dc=org",
    };
    const DELETED: Change<'static> = Tombstone {
        last_known_parent: SOURCE.base_dn,
    };

    fn delta(usn: i64, change: Change<'_>) -> Delta<'_> {
        Delta {
            tenant_id: SOURCE.tenant_id,
            object_guid: i128::from(usn).to_be_bytes(),
            usn_changed: usn,
            change,
        }
    }

    fn batch<'a>(changes: &'a [Delta<'a>]) -> DeltaBatch<'a> {
        DeltaBatch {
            from: COOKIE,
            through_usn: SOURCE.highest_committed_usn,
            dc_invocation_id: SOURCE.dc_invocation_id,
            complete: true,
            changes,
        }
    }

    fn validate(batch: DeltaBatch<'_>) -> Result<DirSyncCookie<'static>, SyncError> {
        plan_dirsync(SOURCE, Some(COOKIE), 120, 60)?.validate_batch(batch)
    }

    #[test]
    fn complete_window_accepts_gaps_and_binds_next_cookie() -> Result<(), SyncError> {
        let changes = [delta(41, LIVE), delta(50, DELETED)];
        let next = validate(batch(&changes))?;
        assert_eq!(
            next,
            DirSyncCookie {
                highest_usn: 50,
                issued_at: 120,
                ..COOKIE
            }
        );
        let window = plan_dirsync(SOURCE, Some(next), 121, 60)?;
        assert_eq!(window.validate_batch(batch(&changes)), Err(WindowMismatch));
        Ok(())
    }

    #[test]
    fn only_complete_reads_can_advance_over_an_empty_window() -> Result<(), SyncError> {
        assert_eq!(
            validate(DeltaBatch {
                complete: false,
                ..batch(&[])
            }),
            Err(IncompleteBatch)
        );
        assert_eq!(validate(batch(&[]))?.highest_usn, 50);
        let source = DirSyncSource {
            highest_committed_usn: 40,
            ..SOURCE
        };
        let window = plan_dirsync(source, Some(COOKIE), 120, 60)?;
        let next = window.validate_batch(DeltaBatch {
            through_usn: 40,
            ..batch(&[])
        })?;
        assert_eq!(next.highest_usn, 40);
        Ok(())
    }

    #[test]
    fn scope_precedes_invocation_change_and_usns_never_cross_invocations() {
        let restored = DirSyncSource {
            dc_invocation_id: [2; 16],
            highest_committed_usn: 1,
            ..SOURCE
        };
        assert_eq!(
            plan_dirsync(SOURCE, None, 120, 60),
            Err(FullResyncRequired(MissingCookie))
        );
        assert_eq!(
            plan_dirsync(restored, Some(COOKIE), 120, 60),
            Err(FullResyncRequired(InvocationChanged))
        );
        let foreign = DirSyncCookie {
            tenant_id: 8,
            ..COOKIE
        };
        assert_eq!(
            plan_dirsync(restored, Some(foreign), 120, 60),
            Err(TenantMismatch)
        );
        for base_dn in [
            "DC=example,DC=org",
            "OU=Lab,OU=People,DC=example,DC=org",
            "OU=People,DC=other,DC=org",
        ] {
            let foreign = DirSyncCookie { base_dn, ..COOKIE };
            assert_eq!(
                plan_dirsync(restored, Some(foreign), 120, 60),
                Err(BaseDnMismatch)
            );
        }
        assert_eq!(
            validate(DeltaBatch {
                dc_invocation_id: [2; 16],
                ..batch(&[])
            }),
            Err(FullResyncRequired(InvocationChanged))
        );
        assert_eq!(
            validate(DeltaBatch {
                dc_invocation_id: [0; 16],
                ..batch(&[])
            }),
            Err(InvalidSource)
        );
    }

    #[test]
    fn batch_must_echo_the_exact_checkpoint_and_upper_bound() {
        for from in [
            DirSyncCookie {
                tenant_id: 8,
                ..COOKIE
            },
            DirSyncCookie {
                dc_invocation_id: [2; 16],
                ..COOKIE
            },
            DirSyncCookie {
                base_dn: "DC=example,DC=org",
                ..COOKIE
            },
            DirSyncCookie {
                highest_usn: 39,
                ..COOKIE
            },
            DirSyncCookie {
                highest_usn: 41,
                ..COOKIE
            },
            DirSyncCookie {
                issued_at: 101,
                ..COOKIE
            },
        ] {
            assert_eq!(
                validate(DeltaBatch { from, ..batch(&[]) }),
                Err(WindowMismatch)
            );
        }
        for through_usn in [49, 51] {
            assert_eq!(
                validate(DeltaBatch {
                    through_usn,
                    ..batch(&[])
                }),
                Err(WindowMismatch)
            );
        }
    }

    #[test]
    fn rejects_dc_rollback_replayed_unsorted_and_future_changes() {
        let source = DirSyncSource {
            highest_committed_usn: 39,
            ..SOURCE
        };
        assert_eq!(
            plan_dirsync(source, Some(COOKIE), 120, 60),
            Err(UsnRegression)
        );
        for usn in [i64::MIN, 0, 39, 40] {
            assert_eq!(validate(batch(&[delta(usn, LIVE)])), Err(UsnRegression));
        }
        for usn in [41, 42] {
            assert_eq!(
                validate(batch(&[delta(42, LIVE), delta(usn, DELETED)])),
                Err(UsnRegression)
            );
        }
        assert_eq!(validate(batch(&[delta(51, LIVE)])), Err(UsnAboveWindow));
    }

    #[test]
    fn expiry_is_exclusive_and_clock_rollback_is_refused() {
        assert_eq!(
            plan_dirsync(SOURCE, Some(COOKIE), 99, 60),
            Err(ClockRollback)
        );
        assert!(plan_dirsync(SOURCE, Some(COOKIE), 159, 60).is_ok());
        for now in [160, u64::MAX] {
            assert_eq!(
                plan_dirsync(SOURCE, Some(COOKIE), now, 60),
                Err(FullResyncRequired(CookieExpired))
            );
        }
        for age in [0, MAX_COOKIE_AGE_SECONDS + 1] {
            assert_eq!(
                plan_dirsync(SOURCE, Some(COOKIE), 120, age),
                Err(InvalidSource)
            );
        }
    }

    #[test]
    fn malformed_source_or_checkpoint_never_starts_a_new_baseline() {
        for source in [
            DirSyncSource {
                tenant_id: 0,
                ..SOURCE
            },
            DirSyncSource {
                dc_invocation_id: [0; 16],
                ..SOURCE
            },
            DirSyncSource {
                highest_committed_usn: -1,
                ..SOURCE
            },
        ] {
            assert_eq!(plan_dirsync(source, None, 120, 60), Err(InvalidSource));
        }
        for cookie in [
            DirSyncCookie {
                dc_invocation_id: [0; 16],
                ..COOKIE
            },
            DirSyncCookie {
                highest_usn: -1,
                ..COOKIE
            },
            DirSyncCookie {
                issued_at: 0,
                ..COOKIE
            },
        ] {
            assert_eq!(
                plan_dirsync(SOURCE, Some(cookie), 120, 60),
                Err(InvalidCookie)
            );
        }
    }

    #[test]
    fn validates_whole_base_components_and_dn_byte_limit() {
        let max = format!("OU={},DC=x", "a".repeat(MAX_DN_BYTES - "OU=,DC=x".len()));
        for base_dn in [
            "dc=example,dc=org",
            "OU=Sales Team,OU=People,DC=example,DC=org",
            &max,
        ] {
            let source = DirSyncSource { base_dn, ..SOURCE };
            let cookie = DirSyncCookie {
                base_dn: &base_dn.to_ascii_uppercase(),
                ..COOKIE
            };
            assert!(plan_dirsync(source, Some(cookie), 120, 60).is_ok());
        }
        for base_dn in [
            "",
            "OU=People",
            "OU=,DC=x",
            "OU= *,DC=x",
            "OU=People ,DC=x",
            "DC=x,OU=People,DC=y",
            "OU=People,,DC=x",
            "DC=-x",
            "DC=x\0",
            "OU=A+OU=B,DC=x",
            "OU=A\\,OU=B,DC=x",
            &format!("{max}x"),
        ] {
            let source = DirSyncSource { base_dn, ..SOURCE };
            assert_eq!(plan_dirsync(source, None, 120, 60), Err(InvalidSource));
        }
    }

    #[test]
    fn domain_scope_does_not_cross_into_a_child_domain() {
        let base = "DC=example,DC=org";
        assert!(in_scope("CN=Ada,CN=Users,DC=example,DC=org", base, false));
        assert!(in_scope(base, base, true));
        assert!(!in_scope("CN=Ada,dc=child,DC=example,DC=org", base, false));
        assert!(!in_scope(
            "OU=People,DC=child,DC=example,DC=org",
            base,
            true
        ));
    }

    #[test]
    fn domain_root_rejects_deleted_objects_at_any_depth() -> Result<(), SyncError> {
        let base_dn = "DC=example,DC=org";
        let source = DirSyncSource { base_dn, ..SOURCE };
        let from = DirSyncCookie { base_dn, ..COOKIE };
        for dn in [
            "CN=Deleted Objects,DC=example,DC=org",
            "CN=Ada,cN=dElEtEd ObJeCtS,DC=example,DC=org",
            "CN=Ada,CN=Deleted  Objects,DC=example,DC=org",
            "CN=Ada,CN=Deleted Objects,OU=People,DC=example,DC=org",
        ] {
            for change in [
                Upsert { dn },
                Tombstone {
                    last_known_parent: dn,
                },
            ] {
                let window = plan_dirsync(source, Some(from), 120, 60)?;
                assert_eq!(
                    window.validate_batch(DeltaBatch {
                        from,
                        ..batch(&[delta(41, LIVE), delta(42, change)])
                    }),
                    Err(OutOfScope)
                );
            }
        }
        assert!(in_scope(
            "CN=Deleted Objects Archive,DC=example,DC=org",
            base_dn,
            false
        ));
        Ok(())
    }

    #[test]
    fn live_and_deleted_objects_must_belong_to_the_tenant_and_subtree() {
        for dn in [
            "",
            "DC=example,DC=org",
            "OU=Other,DC=example,DC=org",
            "CN=Ada,OU=People,DC=example,DC=org,DC=other",
            "CN=Ada\\,OU=People,DC=example,DC=org",
            "CN=Ada+OU=People,DC=example,DC=org",
            "CN=Deleted Objects,DC=example,DC=org",
        ] {
            for change in [
                Upsert { dn },
                Tombstone {
                    last_known_parent: dn,
                },
            ] {
                assert_eq!(validate(batch(&[delta(41, change)])), Err(OutOfScope));
            }
        }
        assert_eq!(
            validate(batch(&[delta(41, Upsert { dn: SOURCE.base_dn })])),
            Err(OutOfScope)
        );
        for change in [LIVE, DELETED] {
            let foreign = Delta {
                tenant_id: 8,
                ..delta(41, change)
            };
            assert_eq!(validate(batch(&[foreign])), Err(TenantMismatch));
        }
    }

    #[test]
    fn refuses_missing_and_duplicate_object_identities_across_change_types() {
        let first = delta(41, LIVE);
        let missing = Delta {
            object_guid: [0; 16],
            ..first
        };
        assert_eq!(validate(batch(&[missing])), Err(InvalidObjectGuid));
        let duplicate = Delta {
            object_guid: first.object_guid,
            ..delta(42, DELETED)
        };
        assert_eq!(validate(batch(&[first, duplicate])), Err(DuplicateObject));
    }

    #[test]
    fn batch_and_tombstone_caps_are_independent_and_inclusive() {
        let source = DirSyncSource {
            highest_committed_usn: i64::MAX,
            ..SOURCE
        };
        for (limit, change, error) in [
            (MAX_BATCH_SIZE, LIVE, BatchTooLarge),
            (MAX_TOMBSTONES, DELETED, TooManyTombstones),
        ] {
            let changes: Vec<_> = (41..)
                .take(limit + 1)
                .map(|usn| delta(usn, change))
                .collect();
            let check = |rows| {
                plan_dirsync(source, Some(COOKIE), 120, 60)?.validate_batch(DeltaBatch {
                    through_usn: i64::MAX,
                    ..batch(rows)
                })
            };
            assert!(check(&changes[..limit]).is_ok());
            assert_eq!(check(&changes), Err(error));
        }
    }
}

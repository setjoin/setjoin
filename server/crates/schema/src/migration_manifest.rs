//! Stage B preflight for an append-only migration manifest. The host supplies
//! current owner authority and an independently pinned history. This check
//! neither hashes SQL nor authorizes DDL.
#![forbid(unsafe_code)]

use std::fmt;

/// The owner's authorization generation is independent of the schema generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub generation: i64,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Migration<'a> {
    pub version: i32,
    pub name: &'a str,
    /// Lowercase hexadecimal SHA-256 of the original migration bytes.
    pub sha256: &'a str,
    pub timestamp_micros: i64,
}

impl fmt::Debug for Migration<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Migration([redacted])")
    }
}

pub struct Manifest<'a> {
    pub scope: Scope,
    pub schema_generation: &'a str,
    pub entries: &'a [Migration<'a>],
}

impl fmt::Debug for Manifest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Manifest([redacted])")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManifestError {
    Denied,
    Empty,
    InvalidVersion { index: usize },
    InvalidTimestamp { version: i32 },
    EmptyName { version: i32 },
    InvalidChecksum { version: i32 },
    HistoryChanged,
}

/// Accept a replay or extension of a nonempty, trusted baseline. Pass `None`
/// without a current owner grant. Never derive the grant from either manifest.
/// Versions start at one and positive Unix microseconds must strictly increase.
pub fn validate_manifest(
    authorized: Option<Scope>,
    pinned: &Manifest<'_>,
    proposed: &Manifest<'_>,
) -> Result<(), ManifestError> {
    let scope = authorized.ok_or(ManifestError::Denied)?;
    if scope.tenant_id <= 0 || scope.owner_id <= 0 || scope.generation <= 0 {
        return Err(ManifestError::Denied);
    }
    for manifest in [pinned, proposed] {
        if manifest.scope != scope
            || crate::verify_generation(Some(manifest.schema_generation)).is_err()
        {
            return Err(ManifestError::Denied);
        }
    }
    if pinned.entries.is_empty() || proposed.entries.is_empty() {
        return Err(ManifestError::Empty);
    }

    let mut previous_timestamp = 0;
    for (index, entry) in proposed.entries.iter().enumerate() {
        let version = entry.version;
        if usize::try_from(version).ok() != Some(index + 1) {
            return Err(ManifestError::InvalidVersion { index });
        }
        if entry.timestamp_micros <= previous_timestamp {
            return Err(ManifestError::InvalidTimestamp { version });
        }
        if entry.name.trim().is_empty() {
            return Err(ManifestError::EmptyName { version });
        }
        if entry.sha256.len() != 64
            || !entry
                .sha256
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ManifestError::InvalidChecksum { version });
        }
        previous_timestamp = entry.timestamp_micros;
    }

    // Exact prefix equality also proves every pinned entry passed the checks above.
    if !proposed.entries.starts_with(pinned.entries) {
        return Err(ManifestError::HistoryChanged);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SCHEMA_GENERATION;

    const OWNER: Scope = Scope {
        tenant_id: 11,
        owner_id: 22,
        generation: 33,
    };
    const FIRST: Migration<'static> = Migration {
        version: 1,
        name: "V001__baseline.sql",
        sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        timestamp_micros: 1,
    };
    const SECOND: Migration<'static> = Migration {
        version: 2,
        name: "V002__patch.sql",
        sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        timestamp_micros: 10,
    };
    const THIRD: Migration<'static> = Migration {
        version: 3,
        name: "V003__next.sql",
        timestamp_micros: i64::MAX,
        ..FIRST
    };

    fn manifest<'a>(entries: &'a [Migration<'a>]) -> Manifest<'a> {
        Manifest {
            scope: OWNER,
            schema_generation: SCHEMA_GENERATION,
            entries,
        }
    }

    fn check(pinned: &[Migration<'_>], proposed: &[Migration<'_>]) -> Result<(), ManifestError> {
        validate_manifest(Some(OWNER), &manifest(pinned), &manifest(proposed))
    }

    #[test]
    fn accepts_replay_and_contiguous_appends() {
        let entries = [FIRST, SECOND, THIRD];
        for length in 1..=entries.len() {
            assert_eq!(check(&entries[..length], &entries), Ok(()));
        }
        assert_eq!(check(&[FIRST], &[FIRST]), Ok(()));
    }

    #[test]
    fn requires_a_baseline_on_both_sides() {
        assert_eq!(check(&[], &[FIRST]), Err(ManifestError::Empty));
        assert_eq!(check(&[FIRST], &[]), Err(ManifestError::Empty));
        assert_eq!(check(&[], &[]), Err(ManifestError::Empty));
    }

    #[test]
    fn rejects_truncation_and_each_kind_of_valid_looking_rewrite() {
        let pinned = [FIRST, SECOND];
        assert_eq!(check(&pinned, &[FIRST]), Err(ManifestError::HistoryChanged));
        for changed in [
            Migration {
                name: "V002__patch.sql ",
                ..SECOND
            },
            Migration {
                sha256: FIRST.sha256,
                ..SECOND
            },
            Migration {
                timestamp_micros: 11,
                ..SECOND
            },
        ] {
            assert_eq!(
                check(&pinned, &[FIRST, changed, THIRD]),
                Err(ManifestError::HistoryChanged)
            );
        }
    }

    #[test]
    fn rejects_bad_baselines_gaps_duplicates_and_reordering_without_sorting() {
        for version in [i32::MIN, -1, 0, 2, i32::MAX] {
            let bad = [Migration { version, ..FIRST }];
            assert_eq!(
                check(&bad, &bad),
                Err(ManifestError::InvalidVersion { index: 0 })
            );
        }
        for version in [1, 2, 4, i32::MAX] {
            let entries = [FIRST, SECOND, Migration { version, ..THIRD }];
            assert_eq!(
                check(&[FIRST], &entries),
                Err(ManifestError::InvalidVersion { index: 2 })
            );
        }
        assert_eq!(
            check(&[FIRST], &[FIRST, THIRD, SECOND]),
            Err(ManifestError::InvalidVersion { index: 1 })
        );
    }

    #[test]
    fn rejects_nonpositive_tied_and_decreasing_timestamps() {
        for timestamp_micros in [i64::MIN, -1, 0] {
            let bad = [Migration {
                timestamp_micros,
                ..FIRST
            }];
            assert_eq!(
                check(&bad, &bad),
                Err(ManifestError::InvalidTimestamp { version: 1 })
            );
        }
        for timestamp_micros in [9, 10] {
            let entries = [
                FIRST,
                SECOND,
                Migration {
                    timestamp_micros,
                    ..THIRD
                },
            ];
            assert_eq!(
                check(&entries[..2], &entries),
                Err(ManifestError::InvalidTimestamp { version: 3 })
            );
        }
    }

    #[test]
    fn rejects_blank_names_including_unicode_whitespace() {
        for name in ["", " \t\n", "\u{2003}"] {
            let entries = [FIRST, Migration { name, ..SECOND }];
            assert_eq!(
                check(&[FIRST], &entries),
                Err(ManifestError::EmptyName { version: 2 })
            );
        }
    }

    #[test]
    fn requires_exactly_64_lowercase_ascii_hex_bytes() {
        for sha256 in [
            String::new(),
            "a".repeat(63),
            "a".repeat(65),
            FIRST.sha256.to_ascii_uppercase(),
            format!("{}g", "0".repeat(63)),
            format!("{} ", "0".repeat(63)),
            format!("{}\u{e9}", "0".repeat(62)),
            format!("sha256:{}", FIRST.sha256),
        ] {
            let entries = [
                FIRST,
                Migration {
                    sha256: &sha256,
                    ..SECOND
                },
            ];
            assert_eq!(
                check(&[FIRST], &entries),
                Err(ManifestError::InvalidChecksum { version: 2 })
            );
        }
    }

    fn altered_scopes(value: i64) -> [Scope; 3] {
        [
            Scope {
                tenant_id: value,
                ..OWNER
            },
            Scope {
                owner_id: value,
                ..OWNER
            },
            Scope {
                generation: value,
                ..OWNER
            },
        ]
    }

    #[test]
    fn missing_or_nonpositive_authority_fails_even_with_matching_manifests() {
        let mut m = manifest(&[FIRST]);
        assert_eq!(validate_manifest(None, &m, &m), Err(ManifestError::Denied));
        for invalid in [i64::MIN, -1, 0] {
            for scope in altered_scopes(invalid) {
                m.scope = scope;
                assert_eq!(
                    validate_manifest(Some(scope), &m, &m),
                    Err(ManifestError::Denied)
                );
            }
        }
    }

    #[test]
    fn both_manifests_must_match_live_authority_and_schema_generation() {
        let current = manifest(&[FIRST]);
        let assert_denied = |stale: &Manifest<'_>| {
            for (pinned, proposed) in [(stale, &current), (&current, stale), (stale, stale)] {
                assert_eq!(
                    validate_manifest(Some(OWNER), pinned, proposed),
                    Err(ManifestError::Denied)
                );
            }
        };
        for scope in altered_scopes(1) {
            assert_denied(&Manifest {
                scope,
                ..manifest(&[FIRST])
            });
        }
        for schema_generation in ["", "setjoin.schema.unknown"] {
            assert_denied(&Manifest {
                schema_generation,
                ..manifest(&[FIRST])
            });
        }
    }

    #[test]
    fn debug_omits_identifiers_names_digests_and_markers() {
        assert_eq!(format!("{OWNER:?}"), "Scope([redacted])");
        assert_eq!(format!("{FIRST:?}"), "Migration([redacted])");
        assert_eq!(format!("{:?}", manifest(&[FIRST])), "Manifest([redacted])");
    }
}

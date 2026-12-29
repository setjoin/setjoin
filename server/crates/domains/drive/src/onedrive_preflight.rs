//! H02 Stage A (#1045). Verify one decoded OneDrive snapshot without I/O.
//! The host authenticates the scope, resolves aliases, supplies complete
//! histories and effective permissions, and binds observations at acquisition.
//! A transport or metadata failure must never become an empty terminal page.
#![forbid(unsafe_code)]

use crate::git_blob_gc_plan::BlobDigest;
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_PAGES: usize = 1_024;
pub const MAX_PAGE_FILES: usize = 256;
pub const MAX_VERSIONS: usize = 4_096;
pub const MAX_RENAMES: usize = 128;
pub const MAX_SHARES: usize = 256;
/// Count files and all nested observations across deliveries, including retries.
pub const MAX_OBSERVATIONS: usize = 131_072;
pub const MAX_ID_BYTES: usize = 256;
pub const MAX_CURSOR_BYTES: usize = 4_096;
pub const MAX_PATH_BYTES: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PreflightError {
    InvalidId,
    OutOfScope,
    InvalidPath,
    InvalidRename,
    InvalidHistory,
    InvalidDigest,
    DuplicateGrant,
    InputLimit,
    InvalidCursor,
    ChangedRetry,
    Incomplete,
    ConflictingObject,
    PathCollision,
}

/// One approved subtree in one drive at a pinned snapshot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope<'a> {
    pub tenant_id: i64,
    pub drive_id: &'a str,
    pub root_path: &'a str,
    pub snapshot_id: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version<'a> {
    pub id: &'a str,
    pub sha256: BlobDigest,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Audience<'a> {
    User(&'a str),
    Group(&'a str),
    OrganizationLink,
    ExternalLink,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    Read,
    Write,
    Owner,
}

/// The tenant owns the grant. Link identifiers are opaque, never bearer URLs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectiveShare<'a> {
    pub tenant_id: i64,
    pub grant_id: &'a str,
    pub audience: Audience<'a>,
    pub role: Role,
    pub inherited: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Download {
    Downloaded,
    Undownloaded,
    Blocked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceState {
    Live {
        desktop_visible: bool,
        download: Download,
    },
    /// Explicit source tombstone with last-known file metadata.
    Deleted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Protection {
    Unprotected,
    Protected,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Conflict {
    Retention,
    Hold,
    RetentionAndHold,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CloudFile<'a> {
    pub scope: Scope<'a>,
    pub object_id: &'a str,
    /// Decoded absolute drive path. Previous paths run oldest to newest.
    pub path: &'a str,
    pub previous_paths: &'a [&'a str],
    /// Source summary checked against the oldest-to-newest history.
    pub version_count: usize,
    pub latest_version: Version<'a>,
    pub versions: &'a [Version<'a>],
    pub effective_shares: &'a [EffectiveShare<'a>],
    pub state: SourceState,
    pub protection: Protection,
    pub conflict: Option<Conflict>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Page<'a> {
    pub scope: Scope<'a>,
    /// None requests the first page. Only a terminal response has no next cursor.
    pub cursor: Option<&'a str>,
    pub next: Option<&'a str>,
    pub files: &'a [CloudFile<'a>],
}

#[derive(Debug, Eq, PartialEq)]
pub struct InventoryRow<'a> {
    pub parent_path: &'a str,
    pub name: &'a str,
    pub file: &'a CloudFile<'a>,
}

#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct Inventory<'a> {
    pub scope: Scope<'a>,
    /// Stable object ID is the key even after a rename or deletion.
    pub cloud: BTreeMap<&'a str, InventoryRow<'a>>,
    pub desktop_visible: BTreeSet<&'a str>,
    pub unknown_protection: BTreeSet<&'a str>,
    /// (object ID, grant ID) for each effective external link.
    pub external_links: BTreeSet<(&'a str, &'a str)>,
    pub retention_conflicts: BTreeMap<&'a str, Conflict>,
}

fn check_id(id: &str) -> Result<(), PreflightError> {
    if matches!(id, "" | "." | "..")
        || id.len() > MAX_ID_BYTES
        || id.contains(['/', '\\', ':'])
        || id.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(PreflightError::InvalidId);
    }
    Ok(())
}

fn check_path(path: &str) -> Result<(), PreflightError> {
    let relative = path.strip_prefix('/').ok_or(PreflightError::InvalidPath)?;
    if path.len() > MAX_PATH_BYTES
        || path.contains(['\\', ':', '"', '*', '<', '>', '?', '|'])
        || path.chars().any(char::is_control)
        || relative
            .split('/')
            .any(|part| part.is_empty() || part != part.trim() || part.ends_with('.'))
    {
        return Err(PreflightError::InvalidPath);
    }
    Ok(())
}

impl Scope<'_> {
    fn check_file_path(&self, path: &str) -> Result<(), PreflightError> {
        check_path(path)?;
        if self.root_path != "/"
            && !path
                .strip_prefix(self.root_path)
                .is_some_and(|rest| rest.starts_with('/'))
        {
            return Err(PreflightError::OutOfScope);
        }
        Ok(())
    }
}

impl CloudFile<'_> {
    fn validate(&self, approved: Scope<'_>, remaining: &mut usize) -> Result<(), PreflightError> {
        if self.scope != approved {
            return Err(PreflightError::OutOfScope);
        }
        if self.previous_paths.len() > MAX_RENAMES
            || self.versions.len() > MAX_VERSIONS
            || self.effective_shares.len() > MAX_SHARES
        {
            return Err(PreflightError::InputLimit);
        }
        for count in [
            1,
            self.previous_paths.len(),
            self.versions.len(),
            self.effective_shares.len(),
        ] {
            *remaining = remaining
                .checked_sub(count)
                .ok_or(PreflightError::InputLimit)?;
        }
        check_id(self.object_id)?;
        let mut newer = self.path;
        approved.check_file_path(newer)?;
        for &prior in self.previous_paths.iter().rev() {
            approved.check_file_path(prior)?;
            if prior == newer {
                return Err(PreflightError::InvalidRename);
            }
            newer = prior;
        }
        if self.version_count != self.versions.len()
            || self.versions.last() != Some(&self.latest_version)
        {
            return Err(PreflightError::InvalidHistory);
        }
        let mut versions = BTreeSet::new();
        for version in self.versions {
            check_id(version.id)?;
            if version.sha256 == [0; 32] {
                return Err(PreflightError::InvalidDigest);
            }
            if !versions.insert(version.id) {
                return Err(PreflightError::InvalidHistory);
            }
        }
        let mut grants = BTreeSet::new();
        for share in self.effective_shares {
            if share.tenant_id != approved.tenant_id {
                return Err(PreflightError::OutOfScope);
            }
            check_id(share.grant_id)?;
            if let Audience::User(id) | Audience::Group(id) = share.audience {
                check_id(id)?;
            }
            if !grants.insert(share.grant_id) {
                return Err(PreflightError::DuplicateGrant);
            }
        }
        Ok(())
    }
}

/// Verify a complete cursor chain in delivery order. Exact retries can arrive
/// late, even after the terminal page. No partial report escapes an error.
pub fn preflight<'a>(
    approved: Scope<'a>,
    pages: &[Page<'a>],
) -> Result<Inventory<'a>, PreflightError> {
    if approved.tenant_id <= 0 {
        return Err(PreflightError::InvalidId);
    }
    check_id(approved.drive_id)?;
    check_id(approved.snapshot_id)?;
    if approved.root_path != "/" {
        check_path(approved.root_path)?;
    }
    if pages.len() > MAX_PAGES {
        return Err(PreflightError::InputLimit);
    }
    let mut remaining = MAX_OBSERVATIONS;
    let mut seen = BTreeMap::new();
    let mut expected = None;
    let mut files = BTreeMap::new();
    for page in pages {
        if page.scope != approved {
            return Err(PreflightError::OutOfScope);
        }
        if page.files.len() > MAX_PAGE_FILES {
            return Err(PreflightError::InputLimit);
        }
        for cursor in [page.cursor, page.next].into_iter().flatten() {
            if cursor.is_empty()
                || cursor.len() > MAX_CURSOR_BYTES
                || cursor.chars().any(|c| c.is_control() || c.is_whitespace())
            {
                return Err(PreflightError::InvalidCursor);
            }
        }
        for file in page.files {
            file.validate(approved, &mut remaining)?;
        }
        if let Some(prior) = seen.get(&page.cursor) {
            if prior != page {
                return Err(PreflightError::ChangedRetry);
            }
            continue;
        }
        if page.cursor != expected {
            return Err(PreflightError::InvalidCursor);
        }
        seen.insert(page.cursor, *page);
        if page.next.is_some() && seen.contains_key(&page.next) {
            return Err(PreflightError::InvalidCursor);
        }
        expected = page.next;
        for file in page.files {
            if files
                .insert(file.object_id, file)
                .is_some_and(|prior| prior != file)
            {
                return Err(PreflightError::ConflictingObject);
            }
        }
    }
    if seen.is_empty() || expected.is_some() {
        return Err(PreflightError::Incomplete);
    }
    inventory(approved, files)
}

fn inventory<'a>(
    scope: Scope<'a>,
    files: BTreeMap<&'a str, &'a CloudFile<'a>>,
) -> Result<Inventory<'a>, PreflightError> {
    let mut result = Inventory {
        scope,
        cloud: BTreeMap::new(),
        desktop_visible: BTreeSet::new(),
        unknown_protection: BTreeSet::new(),
        external_links: BTreeSet::new(),
        retention_conflicts: BTreeMap::new(),
    };
    let mut live_paths = BTreeSet::new();
    for (id, file) in files {
        if let SourceState::Live {
            desktop_visible, ..
        } = file.state
        {
            if !live_paths.insert(file.path.to_lowercase()) {
                return Err(PreflightError::PathCollision);
            }
            if desktop_visible {
                result.desktop_visible.insert(id);
            }
        }
        if file.protection == Protection::Unknown {
            result.unknown_protection.insert(id);
        }
        for share in file.effective_shares {
            if share.audience == Audience::ExternalLink {
                result.external_links.insert((id, share.grant_id));
            }
        }
        if let Some(conflict) = file.conflict {
            result.retention_conflicts.insert(id, conflict);
        }
        let (parent, name) = file
            .path
            .rsplit_once('/')
            .ok_or(PreflightError::InvalidPath)?;
        let parent_path = if parent.is_empty() { "/" } else { parent };
        result.cloud.insert(
            id,
            InventoryRow {
                parent_path,
                name,
                file,
            },
        );
    }
    if crate::has_file_directory_collision(&live_paths) {
        return Err(PreflightError::PathCollision);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use PreflightError::*;

    const SCOPE: Scope<'static> = Scope {
        tenant_id: 42,
        drive_id: "b!team",
        root_path: "/Project",
        snapshot_id: "snapshot-1",
    };
    const V1: Version<'static> = Version {
        id: "1.0",
        sha256: [1; 32],
    };
    const V2: Version<'static> = Version {
        id: "2.0",
        sha256: [2; 32],
    };
    const FILE: CloudFile<'static> = CloudFile {
        scope: SCOPE,
        object_id: "01A",
        path: "/Project/team/budget.xlsx",
        previous_paths: &[],
        version_count: 1,
        latest_version: V1,
        versions: &[V1],
        effective_shares: &[],
        state: SourceState::Live {
            desktop_visible: true,
            download: Download::Downloaded,
        },
        protection: Protection::Unprotected,
        conflict: None,
    };
    const LINK: EffectiveShare<'static> = EffectiveShare {
        tenant_id: 42,
        grant_id: "link-1",
        audience: Audience::ExternalLink,
        role: Role::Read,
        inherited: true,
    };
    const EMPTY: Page<'static> = Page {
        scope: SCOPE,
        cursor: None,
        next: None,
        files: &[],
    };

    fn scan<'a>(files: &'a [CloudFile<'a>]) -> Result<Inventory<'a>, PreflightError> {
        preflight(SCOPE, &[Page { files, ..EMPTY }])
    }

    #[test]
    fn stable_id_preserves_moves_versions_and_shares() -> Result<(), PreflightError> {
        let shares = [
            EffectiveShare {
                grant_id: "direct",
                audience: Audience::User("u1"),
                role: Role::Owner,
                inherited: false,
                ..LINK
            },
            EffectiveShare {
                grant_id: "team",
                audience: Audience::Group("g1"),
                role: Role::Write,
                ..LINK
            },
            EffectiveShare {
                grant_id: "internal",
                audience: Audience::OrganizationLink,
                ..LINK
            },
            LINK,
            EffectiveShare {
                grant_id: "link-2",
                inherited: false,
                ..LINK
            },
        ];
        let files = [
            CloudFile {
                previous_paths: &["/Project/draft", "/Project/review/budget.xlsx"],
                versions: &[V1, V2],
                version_count: 2,
                latest_version: V2,
                effective_shares: &shares,
                protection: Protection::Unknown,
                conflict: Some(Conflict::RetentionAndHold),
                ..FILE
            },
            CloudFile {
                object_id: "01B",
                path: "/Project/draft",
                protection: Protection::Protected,
                conflict: Some(Conflict::Hold),
                ..FILE
            },
            CloudFile {
                object_id: "01C",
                state: SourceState::Deleted,
                conflict: Some(Conflict::Retention),
                ..FILE
            },
        ];
        let report = scan(&files)?;
        let row = report.cloud.get("01A").ok_or(Incomplete)?;
        assert_eq!(
            (row.parent_path, row.name),
            ("/Project/team", "budget.xlsx")
        );
        assert_eq!(
            row.file.previous_paths,
            ["/Project/draft", "/Project/review/budget.xlsx"]
        );
        assert_eq!(row.file.versions, [V1, V2]);
        assert_eq!(row.file.version_count, 2);
        assert_eq!(row.file.latest_version, V2);
        assert_eq!(row.file.effective_shares, shares);
        assert_eq!(report.unknown_protection, BTreeSet::from(["01A"]));
        assert_eq!(
            report.external_links,
            BTreeSet::from([("01A", "link-1"), ("01A", "link-2")])
        );
        assert_eq!(
            report.retention_conflicts,
            BTreeMap::from([
                ("01A", Conflict::RetentionAndHold),
                ("01B", Conflict::Hold),
                ("01C", Conflict::Retention),
            ])
        );
        Ok(())
    }

    #[test]
    fn retries_preserve_inherited_and_explicit_grants_for_one_user() -> Result<(), PreflightError> {
        let inherited = EffectiveShare {
            grant_id: "parent",
            audience: Audience::User("u1"),
            ..LINK
        };
        let explicit = EffectiveShare {
            grant_id: "direct",
            role: Role::Write,
            inherited: false,
            ..inherited
        };
        let page = Page {
            files: &[CloudFile {
                effective_shares: &[inherited, explicit],
                ..FILE
            }],
            ..EMPTY
        };
        let report = preflight(SCOPE, &[page, page])?;
        let row = report.cloud.get(FILE.object_id).ok_or(Incomplete)?;
        assert_eq!(row.file.effective_shares, [inherited, explicit]);

        let changed = EffectiveShare {
            inherited: false,
            ..inherited
        };
        let retry = Page {
            files: &[CloudFile {
                effective_shares: &[changed, explicit],
                ..FILE
            }],
            ..EMPTY
        };
        assert_eq!(preflight(SCOPE, &[page, retry]), Err(ChangedRetry));
        assert_eq!(
            scan(&[CloudFile {
                effective_shares: &[inherited, changed],
                ..FILE
            }]),
            Err(DuplicateGrant)
        );
        Ok(())
    }

    #[test]
    fn desktop_and_download_state_never_imply_deletion() -> Result<(), PreflightError> {
        let files = [
            FILE,
            CloudFile {
                object_id: "placeholder",
                path: "/Project/placeholder",
                state: SourceState::Live {
                    desktop_visible: true,
                    download: Download::Undownloaded,
                },
                ..FILE
            },
            CloudFile {
                object_id: "online",
                path: "/Project/online",
                state: SourceState::Live {
                    desktop_visible: false,
                    download: Download::Undownloaded,
                },
                ..FILE
            },
            CloudFile {
                object_id: "blocked",
                path: "/Project/blocked",
                state: SourceState::Live {
                    desktop_visible: false,
                    download: Download::Blocked,
                },
                ..FILE
            },
            CloudFile {
                object_id: "trash",
                state: SourceState::Deleted,
                ..FILE
            },
        ];
        let report = scan(&files)?;
        assert_eq!(
            report.desktop_visible,
            BTreeSet::from(["01A", "placeholder"])
        );
        assert_eq!(report.cloud.len(), files.len());
        for file in &files {
            assert_eq!(
                report.cloud.get(file.object_id).map(|row| row.file.state),
                Some(file.state)
            );
        }
        Ok(())
    }

    const FIRST: Page<'static> = Page {
        files: &[FILE],
        next: Some("second"),
        ..EMPTY
    };
    const MIDDLE: Page<'static> = Page {
        cursor: Some("second"),
        next: Some("third"),
        ..EMPTY
    };
    const LAST: Page<'static> = Page {
        cursor: Some("third"),
        files: &[
            FILE,
            CloudFile {
                object_id: "01B",
                path: "/Project/other",
                effective_shares: &[LINK],
                ..FILE
            },
        ],
        ..EMPTY
    };

    #[test]
    fn retries_empty_pages_and_overlap_are_idempotent() -> Result<(), PreflightError> {
        let once = preflight(SCOPE, &[FIRST, MIDDLE, LAST])?;
        let replay = preflight(
            SCOPE,
            &[FIRST, FIRST, MIDDLE, FIRST, MIDDLE, LAST, LAST, FIRST],
        )?;
        assert_eq!(replay, once);
        assert_eq!(
            replay.cloud.keys().copied().collect::<Vec<_>>(),
            ["01A", "01B"]
        );
        assert_eq!(replay.external_links, BTreeSet::from([("01B", "link-1")]));
        Ok(())
    }

    #[test]
    fn changed_retry_or_conflicting_object_never_overwrites_evidence() {
        for changed in [
            Page {
                files: &[],
                ..FIRST
            },
            Page {
                files: &[CloudFile {
                    effective_shares: &[LINK],
                    ..FILE
                }],
                ..FIRST
            },
            Page {
                next: None,
                ..FIRST
            },
        ] {
            assert_eq!(
                preflight(SCOPE, &[FIRST, changed, MIDDLE, LAST]),
                Err(ChangedRetry)
            );
        }
        let changed = Page {
            files: &[CloudFile {
                state: SourceState::Deleted,
                ..FILE
            }],
            ..LAST
        };
        assert_eq!(
            preflight(SCOPE, &[FIRST, MIDDLE, changed]),
            Err(ConflictingObject)
        );
        assert_eq!(
            scan(&[
                FILE,
                CloudFile {
                    object_id: "01B",
                    ..FILE
                }
            ]),
            Err(PathCollision)
        );
    }

    #[test]
    fn live_paths_collide_across_case_variants_but_keep_original_spelling() {
        for path in ["/Project/TEAM/Budget.xlsx", "/Project/Team"] {
            let other = CloudFile {
                object_id: "01B",
                path,
                ..FILE
            };
            assert_eq!(scan(&[FILE, other]), Err(PathCollision));
            let files = [
                CloudFile {
                    state: SourceState::Deleted,
                    ..FILE
                },
                other,
            ];
            let report = scan(&files).unwrap();
            assert_eq!(report.cloud["01B"].file.path, path);
        }
    }

    #[test]
    fn live_file_cannot_also_be_a_directory() {
        let parent = CloudFile {
            object_id: "01B",
            path: "/Project/team",
            ..FILE
        };
        let sibling = CloudFile {
            object_id: "01C",
            path: "/Project/team.txt",
            ..FILE
        };
        assert!(scan(&[parent, sibling]).is_ok());
        assert_eq!(scan(&[parent, sibling, FILE]), Err(PathCollision));
        let deleted = CloudFile {
            state: SourceState::Deleted,
            ..parent
        };
        assert!(scan(&[deleted, sibling, FILE]).is_ok());
    }

    #[test]
    fn only_a_complete_chain_from_the_first_cursor_can_finish() {
        assert_eq!(preflight(SCOPE, &[]), Err(Incomplete));
        assert_eq!(preflight(SCOPE, &[FIRST, FIRST]), Err(Incomplete));
        assert_eq!(preflight(SCOPE, &[LAST]), Err(InvalidCursor));
        assert_eq!(preflight(SCOPE, &[FIRST, LAST]), Err(InvalidCursor));
        assert_eq!(preflight(SCOPE, &[EMPTY, MIDDLE]), Err(InvalidCursor));
        let self_loop = Page {
            next: Some("second"),
            ..MIDDLE
        };
        let cycle = Page {
            next: Some("second"),
            ..LAST
        };
        assert_eq!(preflight(SCOPE, &[FIRST, self_loop]), Err(InvalidCursor));
        assert_eq!(
            preflight(SCOPE, &[FIRST, MIDDLE, cycle]),
            Err(InvalidCursor)
        );
        assert!(preflight(SCOPE, &[EMPTY]).is_ok_and(|report| report.cloud.is_empty()));
    }

    #[test]
    fn pages_objects_and_grants_cannot_change_scope_even_on_retry() {
        for scope in [
            Scope {
                tenant_id: 1,
                ..SCOPE
            },
            Scope {
                drive_id: "other",
                ..SCOPE
            },
            Scope {
                root_path: "/",
                ..SCOPE
            },
            Scope {
                snapshot_id: "other",
                ..SCOPE
            },
        ] {
            assert_eq!(
                preflight(SCOPE, &[Page { scope, ..EMPTY }]),
                Err(OutOfScope)
            );
            let foreign = [CloudFile { scope, ..FILE }];
            assert_eq!(scan(&foreign), Err(OutOfScope));
            let retry = Page {
                files: &foreign,
                ..FIRST
            };
            assert_eq!(preflight(SCOPE, &[FIRST, retry]), Err(OutOfScope));
            let late = Page {
                files: &foreign,
                ..LAST
            };
            assert_eq!(preflight(SCOPE, &[FIRST, MIDDLE, late]), Err(OutOfScope));
        }
        let grants = [EffectiveShare {
            tenant_id: 43,
            ..LINK
        }];
        assert_eq!(
            scan(&[CloudFile {
                effective_shares: &grants,
                ..FILE
            }]),
            Err(OutOfScope)
        );
    }

    #[test]
    fn check_current_and_every_old_path_at_component_boundaries() {
        for path in ["/Project", "/Projects/file", "/Other/file", "/project/file"] {
            assert_eq!(scan(&[CloudFile { path, ..FILE }]), Err(OutOfScope));
            assert_eq!(
                scan(&[CloudFile {
                    previous_paths: &[path, "/Project/ok"],
                    ..FILE
                }]),
                Err(OutOfScope)
            );
        }
        for path in [
            "",
            "/",
            "Project/a",
            "/Project/",
            "/Project//a",
            "/Project/./a",
            "/Project/../a",
            "/Project/.. /a",
            "/Project/a\\b",
            "/Project/a:b",
            "/Project/a\nb",
        ] {
            assert_eq!(scan(&[CloudFile { path, ..FILE }]), Err(InvalidPath));
        }
        for previous_paths in [[FILE.path].as_slice(), &["/Project/a", "/Project/a"]] {
            assert_eq!(
                scan(&[CloudFile {
                    previous_paths,
                    ..FILE
                }]),
                Err(InvalidRename)
            );
        }
    }

    #[test]
    fn reject_empty_truncated_duplicate_or_inconsistent_history_and_zero_digests() {
        for file in [
            CloudFile {
                version_count: 0,
                versions: &[],
                ..FILE
            },
            CloudFile {
                version_count: 2,
                ..FILE
            },
            CloudFile {
                version_count: 2,
                versions: &[V1, V1],
                ..FILE
            },
            CloudFile {
                latest_version: V2,
                ..FILE
            },
            CloudFile {
                latest_version: Version {
                    sha256: V2.sha256,
                    ..V1
                },
                ..FILE
            },
        ] {
            assert_eq!(scan(&[file]), Err(InvalidHistory));
        }
        let bad = Version {
            sha256: [0; 32],
            ..V1
        };
        let bad_head = CloudFile {
            versions: &[bad],
            latest_version: bad,
            ..FILE
        };
        let bad_prior = CloudFile {
            versions: &[bad, V2],
            latest_version: V2,
            version_count: 2,
            ..FILE
        };
        assert_eq!(scan(&[bad_head]), Err(InvalidDigest));
        assert_eq!(scan(&[bad_prior]), Err(InvalidDigest));
    }

    #[test]
    fn invalid_authority_identifiers_and_duplicate_grants_fail_closed() {
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                tenant_id: -1,
                ..SCOPE
            },
            Scope {
                drive_id: "",
                ..SCOPE
            },
            Scope {
                snapshot_id: " ",
                ..SCOPE
            },
        ] {
            assert_eq!(preflight(scope, &[Page { scope, ..EMPTY }]), Err(InvalidId));
        }
        let scope = Scope {
            root_path: "/Project/..",
            ..SCOPE
        };
        assert_eq!(
            preflight(scope, &[Page { scope, ..EMPTY }]),
            Err(InvalidPath)
        );
        let long = "x".repeat(MAX_ID_BYTES + 1);
        for id in ["", " ", "..", "a/b", "a\nb", &long] {
            let object = CloudFile {
                object_id: id,
                ..FILE
            };
            assert_eq!(scan(&[object]), Err(InvalidId));
            let version = Version { id, ..V1 };
            assert_eq!(
                scan(&[CloudFile {
                    versions: &[version],
                    latest_version: version,
                    ..FILE
                }]),
                Err(InvalidId)
            );
            for share in [
                EffectiveShare {
                    grant_id: id,
                    ..LINK
                },
                EffectiveShare {
                    audience: Audience::Group(id),
                    ..LINK
                },
            ] {
                let file = CloudFile {
                    effective_shares: &[share],
                    ..FILE
                };
                assert_eq!(scan(&[file]), Err(InvalidId));
            }
        }
        assert_eq!(
            scan(&[CloudFile {
                effective_shares: &[LINK, LINK],
                ..FILE
            }]),
            Err(DuplicateGrant)
        );
    }

    #[test]
    fn root_files_and_strings_at_the_byte_limits() -> Result<(), PreflightError> {
        let scope = Scope {
            root_path: "/",
            ..SCOPE
        };
        let object_id = "a".repeat(MAX_ID_BYTES);
        let name = "x".repeat(MAX_PATH_BYTES - 1);
        let path = format!("/{name}");
        let files = [CloudFile {
            scope,
            object_id: &object_id,
            path: &path,
            ..FILE
        }];
        let cursor = "c".repeat(MAX_CURSOR_BYTES);
        let report = preflight(
            scope,
            &[
                Page {
                    scope,
                    files: &files,
                    next: Some(&cursor),
                    ..EMPTY
                },
                Page {
                    scope,
                    cursor: Some(&cursor),
                    ..EMPTY
                },
            ],
        )?;
        let row = report.cloud.get(object_id.as_str()).ok_or(Incomplete)?;
        assert_eq!((row.parent_path, row.name), ("/", name.as_str()));
        assert_eq!(check_path(&format!("{path}x")), Err(InvalidPath));
        for bad in ["", " ", "a\nb", &format!("{cursor}x")] {
            assert_eq!(
                preflight(
                    SCOPE,
                    &[Page {
                        next: Some(bad),
                        ..EMPTY
                    }]
                ),
                Err(InvalidCursor)
            );
        }
        Ok(())
    }

    #[test]
    fn nested_limits_accept_complete_evidence_and_never_truncate() -> Result<(), PreflightError> {
        let ids: Vec<_> = (0..MAX_VERSIONS).map(|n| n.to_string()).collect();
        let mut versions: Vec<_> = ids.iter().map(|id| Version { id, ..V1 }).collect();
        let mut shares: Vec<_> = ids
            .iter()
            .take(MAX_SHARES)
            .map(|id| EffectiveShare {
                grant_id: id,
                ..LINK
            })
            .collect();
        let mut paths: Vec<_> = ["/Project/a", "/Project/b"]
            .into_iter()
            .cycle()
            .take(MAX_RENAMES)
            .collect();
        let file = CloudFile {
            version_count: versions.len(),
            latest_version: versions.last().copied().ok_or(Incomplete)?,
            versions: &versions,
            previous_paths: &paths,
            effective_shares: &shares,
            ..FILE
        };
        assert!(scan(&[file]).is_ok());
        versions.push(V1);
        shares.push(LINK);
        paths.push("/Project/extra");
        for oversized in [
            CloudFile {
                versions: &versions,
                ..FILE
            },
            CloudFile {
                effective_shares: &shares,
                ..FILE
            },
            CloudFile {
                previous_paths: &paths,
                ..FILE
            },
        ] {
            assert_eq!(scan(&[oversized]), Err(InputLimit));
        }
        Ok(())
    }

    #[test]
    fn page_and_total_work_limits_include_replays() {
        let mut pages = vec![EMPTY; MAX_PAGES];
        assert!(preflight(SCOPE, &pages).is_ok());
        pages.push(EMPTY);
        assert_eq!(preflight(SCOPE, &pages), Err(InputLimit));
        let mut files = vec![FILE; MAX_PAGE_FILES];
        // Each delivery costs one file and one version per entry.
        let page = Page {
            files: &files,
            ..EMPTY
        };
        let mut deliveries = vec![page; MAX_OBSERVATIONS / (2 * MAX_PAGE_FILES)];
        assert!(preflight(SCOPE, &deliveries).is_ok());
        deliveries.push(page);
        assert_eq!(preflight(SCOPE, &deliveries), Err(InputLimit));
        files.push(FILE);
        assert_eq!(scan(&files), Err(InputLimit));
    }
}

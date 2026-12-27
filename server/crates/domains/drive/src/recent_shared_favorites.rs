//! F11 Stage A. Plan over a complete, bounded projection for one member.
//! References establish view membership only. Live files supply names,
//! locations and effective permissions. No I/O or original-byte authority.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId, VersionId};
use std::collections::BTreeMap;

pub const MAX_FILES: usize = 4096;
pub const MAX_REFERENCES: usize = 16384;
pub const MAX_NAME_CHARS: usize = 255;
pub const MAX_NAME_BYTES: usize = 1020;
pub const MAX_QUERY_BYTES: usize = 256;
pub const MAX_PAGE: usize = 200;

/// Trusted member scope. Advance the revision for every change to grants
/// (including revoke and regrant), file metadata, versions or references.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub revision: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct FileKey {
    pub space: SpaceId,
    pub node: NodeId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Denied,
    Metadata,
    MetadataAndPreview,
}

/// Supply current, non-deleted files only. A missing file grants nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File<'a> {
    pub scope: Scope,
    pub key: FileKey,
    pub version: VersionId,
    /// Canonical parent within key.space, or None for the space root.
    pub parent: Option<NodeId>,
    pub name: &'a str,
    pub modified_at: u64,
    pub access: Access,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Collection {
    Recent,
    SharedWithMe,
    SharedByMe,
    Favorites,
}

/// Actor-specific evidence from the same snapshot. SharedByMe requires an
/// active share made by this actor. Managing another user's ACL is insufficient.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Reference {
    pub scope: Scope,
    pub key: FileKey,
    pub collection: Collection,
    pub occurred_at: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View<'q> {
    List(Collection),
    Search {
        text: &'q str,
        within: Option<Collection>,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sort {
    Name,
    /// Latest matching reference, or modification time for all-file search.
    Newest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Query<'q> {
    pub view: View<'q>,
    pub space: Option<SpaceId>,
    pub sort: Sort,
    pub limit: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    InvalidFile,
    InvalidQuery,
    TooManyRows,
    ConflictingFile,
    InvalidCursor,
    Denied,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cursor<'q> {
    scope: Scope,
    query: Query<'q>,
    offset: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub struct Page<'q> {
    pub total: usize,
    pub hits: Vec<Hit>,
    pub next: Option<Cursor<'q>>,
}

/// Cache only this handle, without names, paths, snippets or rendered bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    scope: Scope,
    key: FileKey,
    version: VersionId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Surface {
    Result,
    Suggestion,
    Summary,
    Thumbnail,
    Preview,
}

impl Access {
    fn allows(self, surface: Surface) -> bool {
        match surface {
            Surface::Result | Surface::Suggestion => self != Self::Denied,
            Surface::Summary | Surface::Thumbnail | Surface::Preview => {
                self == Self::MetadataAndPreview
            }
        }
    }
}

impl Hit {
    pub fn key(self) -> FileKey {
        self.key
    }

    /// Recheck even on a cache hit. Supply fresh authority independently of
    /// the handle and serialize disclosure with revocation in the host.
    pub fn resolve<'a>(
        self,
        current: Scope,
        live: Option<File<'a>>,
        surface: Surface,
    ) -> Result<File<'a>, Error> {
        let file = live.ok_or(Error::Denied)?;
        if current != self.scope
            || file.scope != current
            || file.key != self.key
            || file.version != self.version
            || !file.access.allows(surface)
            || !file.valid()
        {
            return Err(Error::Denied);
        }
        Ok(file)
    }
}

fn valid_text(text: &str, max_bytes: usize) -> bool {
    text.len() <= max_bytes && !text.trim().is_empty() && !text.chars().any(char::is_control)
}

impl File<'_> {
    fn valid(self) -> bool {
        // Match drive_nodes_name_check before treating the name as a single segment.
        self.parent != Some(self.key.node)
            && valid_text(self.name, MAX_NAME_BYTES)
            && self.name.chars().count() <= MAX_NAME_CHARS
            && self.name.trim_matches(' ') == self.name
            && !self.name.contains('/')
            && !matches!(self.name, "." | "..")
    }
}

/// Reject inconsistent canonical rows even if one is denied or off-page.
fn canonical_files<'a>(
    scope: Scope,
    files: &[File<'a>],
) -> Result<BTreeMap<FileKey, File<'a>>, Error> {
    let mut unique = BTreeMap::new();
    for &file in files {
        if file.scope != scope {
            return Err(Error::WrongScope);
        }
        if !file.valid() {
            return Err(Error::InvalidFile);
        }
        if unique.insert(file.key, file).is_some_and(|old| old != file) {
            return Err(Error::ConflictingFile);
        }
    }
    Ok(unique)
}

/// Validate all rows before exposing a total. Select the newest reference
/// per canonical file within the requested collection, independent of input order.
pub fn plan_page<'q>(
    scope: Scope,
    files: &[File<'_>],
    references: &[Reference],
    query: Query<'q>,
    cursor: Option<Cursor<'_>>,
) -> Result<Page<'q>, Error> {
    if scope.tenant_id <= 0 || scope.revision == 0 {
        return Err(Error::WrongScope);
    }
    if files.len() > MAX_FILES || references.len() > MAX_REFERENCES {
        return Err(Error::TooManyRows);
    }
    if !(1..=MAX_PAGE).contains(&query.limit) {
        return Err(Error::InvalidQuery);
    }
    let (collection, needle) = match query.view {
        View::List(collection) => (Some(collection), None),
        View::Search { text, within } => {
            if !valid_text(text, MAX_QUERY_BYTES) {
                return Err(Error::InvalidQuery);
            }
            (within, Some(text.trim().to_lowercase()))
        }
    };
    let offset = match cursor {
        None => 0,
        Some(c) if c.scope == scope && c.query == query => c.offset,
        Some(_) => return Err(Error::InvalidCursor),
    };

    let unique = canonical_files(scope, files)?;
    let mut latest = BTreeMap::new();
    for reference in references {
        if reference.scope != scope {
            return Err(Error::WrongScope);
        }
        if Some(reference.collection) == collection {
            let time = latest.entry(reference.key).or_insert(reference.occurred_at);
            *time = (*time).max(reference.occurred_at);
        }
    }

    let mut matches = Vec::new();
    for (key, file) in unique {
        if !file.access.allows(Surface::Result)
            || query.space.is_some_and(|space| space != key.space)
        {
            continue;
        }
        let time = if collection.is_some() {
            let Some(&at) = latest.get(&key) else {
                continue;
            };
            at
        } else {
            file.modified_at
        };
        let name = file.name.to_lowercase();
        if needle.as_deref().is_some_and(|text| !name.contains(text)) {
            continue;
        }
        let hit = Hit {
            scope,
            key,
            version: file.version,
        };
        matches.push((hit, name, time));
    }
    matches.sort_unstable_by(|(a, name_a, time_a), (b, name_b, time_b)| {
        let order = match query.sort {
            Sort::Name => name_a.cmp(name_b),
            Sort::Newest => time_b.cmp(time_a),
        };
        order.then_with(|| a.key.cmp(&b.key))
    });
    let total = matches.len();
    if offset != 0 && offset >= total {
        return Err(Error::InvalidCursor);
    }
    let end = offset
        .checked_add(query.limit)
        .ok_or(Error::InvalidCursor)?;
    let hits = matches
        .into_iter()
        .skip(offset)
        .take(query.limit)
        .map(|(hit, _, _)| hit)
        .collect();
    let next = (end < total).then_some(Cursor {
        scope,
        query,
        offset: end,
    });
    Ok(Page { total, hits, next })
}

#[cfg(test)]
mod tests {
    use super::Collection::{Favorites, Recent, SharedByMe, SharedWithMe};
    use super::*;

    fn scope() -> Scope {
        Scope {
            tenant_id: 7,
            actor: ActorId::new(8).unwrap(),
            revision: 10,
        }
    }

    fn file(space: i64, node: i64, name: &str) -> File<'_> {
        File {
            scope: scope(),
            key: FileKey {
                space: SpaceId::new(space).unwrap(),
                node: NodeId::new(node).unwrap(),
            },
            version: VersionId::new(31).unwrap(),
            parent: Some(NodeId::new(42).unwrap()),
            name,
            modified_at: 100,
            access: Access::MetadataAndPreview,
        }
    }

    fn reference(file: File<'_>, collection: Collection, occurred_at: u64) -> Reference {
        Reference {
            scope: file.scope,
            key: file.key,
            collection,
            occurred_at,
        }
    }

    fn search(text: &str) -> Query<'_> {
        Query {
            view: View::Search { text, within: None },
            space: None,
            sort: Sort::Name,
            limit: MAX_PAGE,
        }
    }

    fn keys(page: &Page<'_>) -> Vec<FileKey> {
        page.hits.iter().map(|hit| hit.key()).collect()
    }

    #[test]
    fn views_preserve_location_and_share_direction() -> Result<(), Error> {
        let a = file(1, 2, "Plan");
        let b = file(1, 3, "Budget");
        let refs = [
            reference(a, Recent, 20),
            reference(a, SharedWithMe, 12),
            reference(a, SharedWithMe, 13),
            reference(a, Favorites, 9),
            reference(b, SharedByMe, 14),
        ];
        for view in [
            View::List(Recent),
            View::List(SharedWithMe),
            View::List(Favorites),
            search("plan").view,
        ] {
            let query = Query {
                view,
                ..search("plan")
            };
            let page = plan_page(scope(), &[b, a, a], &refs, query, None)?;
            assert_eq!(page.total, 1);
            assert_eq!(keys(&page), [a.key]);
            let hit = page.hits.first().ok_or(Error::Denied)?;
            assert_eq!(hit.resolve(scope(), Some(a), Surface::Result)?, a);
        }
        let outgoing = Query {
            view: View::List(SharedByMe),
            ..search("plan")
        };
        let page = plan_page(scope(), &[a, b], &refs, outgoing, None)?;
        assert_eq!(keys(&page), [b.key]);
        Ok(())
    }

    #[test]
    fn latest_matching_activity_wins_regardless_of_reference_order() -> Result<(), Error> {
        let a = file(1, 2, "Zeta");
        let b = file(1, 1, "Alpha");
        let mut refs = [
            reference(a, Recent, 30),
            reference(a, Recent, 1),
            reference(b, Recent, 15),
            reference(b, Favorites, 99),
        ];
        let query = Query {
            view: View::List(Recent),
            sort: Sort::Newest,
            ..search("a")
        };
        let page = plan_page(scope(), &[a, b], &refs, query, None)?;
        assert_eq!(keys(&page), [a.key, b.key]);
        refs.reverse();
        assert_eq!(plan_page(scope(), &[b, a], &refs, query, None)?, page);
        Ok(())
    }

    #[test]
    fn literal_search_filters_before_count_sort_and_pagination() -> Result<(), Error> {
        let a = file(1, 1, "Z%_计划");
        let b = file(1, 2, "A%_计划");
        let c = file(1, 3, "a%_计划");
        let foreign_space = file(2, 1, "A%_计划");
        let denied = File {
            access: Access::Denied,
            ..file(1, 4, "!%_计划")
        };
        let unrelated = file(1, 5, "AB计划");
        let other_view = file(1, 6, "X%_计划");
        let mut files = [c, denied, foreign_space, a, c, b, unrelated, other_view];
        let refs = [
            c,
            denied,
            foreign_space,
            a,
            c,
            b,
            unrelated,
            file(1, 7, "Gone"),
        ]
        .map(|f| reference(f, Favorites, 1));
        let query = Query {
            view: View::Search {
                text: " %_计划 ",
                within: Some(Favorites),
            },
            space: Some(a.key.space),
            sort: Sort::Name,
            limit: 2,
        };
        let first = plan_page(scope(), &files, &refs, query, None)?;
        assert_eq!(first.total, 3);
        assert_eq!(keys(&first), [b.key, c.key]);
        assert!(first.next.is_some());
        files.reverse();
        let last = plan_page(scope(), &files, &refs, query, first.next)?;
        assert_eq!(last.total, 3);
        assert_eq!(keys(&last), [a.key]);
        assert_eq!(last.next, None);

        let all = plan_page(scope(), &files, &refs, search("%_计划"), None)?;
        assert_eq!(all.total, 5);
        assert_eq!(
            keys(&all),
            [b.key, c.key, foreign_space.key, other_view.key, a.key]
        );
        Ok(())
    }

    #[test]
    fn continuation_binds_the_entire_query_and_snapshot() -> Result<(), Error> {
        let files = [file(1, 1, "Ab"), file(1, 2, "Ac")];
        let query = Query {
            limit: 1,
            ..search("a")
        };
        let cursor = plan_page(scope(), &files, &[], query, None)?.next;
        assert!(cursor.is_some());
        for changed in [
            Query {
                view: search("b").view,
                ..query
            },
            Query {
                view: View::List(Recent),
                ..query
            },
            Query {
                space: Some(SpaceId::new(1).unwrap()),
                ..query
            },
            Query {
                sort: Sort::Newest,
                ..query
            },
            Query { limit: 2, ..query },
        ] {
            assert_eq!(
                plan_page(scope(), &files, &[], changed, cursor),
                Err(Error::InvalidCursor)
            );
        }
        for changed in other_scopes() {
            assert_eq!(
                plan_page(changed, &[], &[], query, cursor),
                Err(Error::InvalidCursor)
            );
        }
        Ok(())
    }

    fn other_scopes() -> [Scope; 3] {
        [
            Scope {
                tenant_id: 9,
                ..scope()
            },
            Scope {
                actor: ActorId::new(9).unwrap(),
                ..scope()
            },
            Scope {
                revision: 11,
                ..scope()
            },
        ]
    }

    #[test]
    fn stale_rows_and_conflicting_grants_fail_the_whole_page() {
        let a = file(1, 1, "Plan");
        let query = search("plan");
        for other in other_scopes() {
            let wrong = File {
                scope: other,
                ..file(2, 2, "Unmatched")
            };
            assert_eq!(
                plan_page(scope(), &[a, wrong], &[], query, None),
                Err(Error::WrongScope)
            );
            let refs = [reference(wrong, Favorites, 2)];
            assert_eq!(
                plan_page(scope(), &[a], &refs, query, None),
                Err(Error::WrongScope)
            );
        }
        for conflicting in [
            File {
                access: Access::Denied,
                ..a
            },
            File { parent: None, ..a },
            File { name: "Alias", ..a },
        ] {
            assert_eq!(
                plan_page(scope(), &[a, conflicting], &[], query, None),
                Err(Error::ConflictingFile)
            );
        }
    }

    #[test]
    fn revocation_invalidates_all_surfaces_even_after_regrant() -> Result<(), Error> {
        let a = file(1, 1, "Plan");
        let query = search("plan");
        let page = plan_page(scope(), &[a], &[], query, None)?;
        let hit = page.hits.first().ok_or(Error::Denied)?;
        let denied = File {
            access: Access::Denied,
            ..a
        };
        let metadata = File {
            access: Access::Metadata,
            ..a
        };
        assert_eq!(plan_page(scope(), &[denied], &[], query, None)?.total, 0);
        for surface in [
            Surface::Result,
            Surface::Suggestion,
            Surface::Summary,
            Surface::Thumbnail,
            Surface::Preview,
        ] {
            assert_eq!(hit.resolve(scope(), Some(a), surface), Ok(a));
            assert_eq!(hit.resolve(scope(), None, surface), Err(Error::Denied));
            assert_eq!(
                hit.resolve(scope(), Some(denied), surface),
                Err(Error::Denied)
            );
            for other in other_scopes() {
                let fresh = File { scope: other, ..a };
                assert_eq!(hit.resolve(other, Some(fresh), surface), Err(Error::Denied));
                assert_eq!(
                    hit.resolve(scope(), Some(fresh), surface),
                    Err(Error::Denied)
                );
            }
            let expected = match surface {
                Surface::Result | Surface::Suggestion => Ok(metadata),
                _ => Err(Error::Denied),
            };
            assert_eq!(hit.resolve(scope(), Some(metadata), surface), expected);
        }
        for wrong in [
            file(2, 1, "Plan"),
            file(1, 2, "Plan"),
            File {
                version: VersionId::new(32).unwrap(),
                ..a
            },
        ] {
            assert_eq!(
                hit.resolve(scope(), Some(wrong), Surface::Preview),
                Err(Error::Denied)
            );
        }
        Ok(())
    }

    #[test]
    fn exact_limits_allow_one_distinct_file() -> Result<(), Error> {
        let name = "\u{20000}".repeat(MAX_NAME_CHARS);
        let text = "\u{20000}".repeat(64);
        assert_eq!(name.len(), MAX_NAME_BYTES);
        assert_eq!(text.len(), MAX_QUERY_BYTES);
        let a = file(1, 1, &name);
        let files = vec![a; MAX_FILES];
        let refs = vec![reference(a, Favorites, 1); MAX_REFERENCES];
        let query = Query {
            view: View::Search {
                text: &text,
                within: Some(Favorites),
            },
            ..search(&text)
        };
        let page = plan_page(scope(), &files, &refs, query, None)?;
        assert_eq!(keys(&page), [a.key]);
        assert_eq!(page.total, 1);
        assert_eq!(page.next, None);
        Ok(())
    }

    #[test]
    fn invalid_or_oversized_inputs_never_return_partial_results() {
        let a = file(1, 1, "Plan");
        let query = search("p");
        for invalid in [
            Scope {
                tenant_id: 0,
                ..scope()
            },
            Scope {
                revision: 0,
                ..scope()
            },
        ] {
            assert_eq!(
                plan_page(invalid, &[], &[], query, None),
                Err(Error::WrongScope)
            );
        }
        for limit in [0, usize::MAX] {
            assert_eq!(
                plan_page(scope(), &[a], &[], Query { limit, ..query }, None),
                Err(Error::InvalidQuery)
            );
        }
        let long = "x".repeat(MAX_NAME_CHARS + 1);
        let oversized = "x".repeat(MAX_NAME_BYTES + 1);
        for name in [
            "  ", "a\0b", " x", "x ", ".", "..", "x/y", &long, &oversized,
        ] {
            let bad = File { name, ..a };
            assert_eq!(
                plan_page(scope(), &[a, bad], &[], query, None),
                Err(Error::InvalidFile)
            );
        }
        let cycle = File {
            parent: Some(a.key.node),
            ..a
        };
        assert_eq!(
            plan_page(scope(), &[cycle], &[], query, None),
            Err(Error::InvalidFile)
        );
        let long = "é".repeat(MAX_QUERY_BYTES);
        for text in ["", "  ", "p\n", &long] {
            assert_eq!(
                plan_page(scope(), &[a], &[], search(text), None),
                Err(Error::InvalidQuery)
            );
        }
        let files = vec![a; MAX_FILES + 1];
        let refs = vec![reference(a, Recent, 1); MAX_REFERENCES + 1];
        assert_eq!(
            plan_page(scope(), &files, &[], query, None),
            Err(Error::TooManyRows)
        );
        assert_eq!(
            plan_page(scope(), &[a], &refs, query, None),
            Err(Error::TooManyRows)
        );
    }
}

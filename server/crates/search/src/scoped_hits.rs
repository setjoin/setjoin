#![forbid(unsafe_code)]
//! Stage B search disclosure for Drive files (#1002) and meeting recaps (#1194).
//! Index candidates carry keys only. Recheck the query against the viewer's current
//! projection, including transcript redactions, before supplying the ACL snapshot.

use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, NodeId, RecordingId, VersionId},
};
use std::collections::HashMap;
use std::fmt;

/// One authenticated viewer, resource owner and Drive space or meeting.
/// The generation is the live authority revision, independent of the index epoch.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner: ActorId,
    pub authority: AuthorityKey,
}

#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub enum Item {
    File(NodeId),
    Recap(RecordingId),
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Candidate {
    pub scope: Scope,
    pub item: Item,
    pub version: VersionId,
}

impl Scope {
    fn accepts(self, item: Item) -> bool {
        matches!(
            (self.authority.scope, item),
            (ResourceScope::Drive(_), Item::File(_)) | (ResourceScope::Meeting(_), Item::Recap(_))
        )
    }
}

/// Effective search permission for the exact item. Recaps require an explicit
/// recap search decision even when the viewer can attend the meeting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Denied,
    TitleOnly,
    TitleAndExcerpt,
}

/// Evidence from rechecking the same query against current, reviewed text.
/// Use Title when both fields match independently.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchSource {
    NoMatch,
    Title,
    ExcerptOnly,
}

/// One independently hydrated row. Never use an index title or raw transcript.
pub struct AclEntry<'a> {
    pub key: Candidate,
    pub access: Access,
    pub matched: MatchSource,
    pub title: &'a str,
    pub excerpt: Option<&'a str>,
}

impl fmt::Debug for AclEntry<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AclEntry([redacted])")
    }
}

#[derive(Eq, PartialEq)]
pub struct AuthorizedHit<'a> {
    pub item: Item,
    pub title: &'a str,
    pub excerpt: Option<&'a str>,
}

impl fmt::Debug for AuthorizedHit<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AuthorizedHit([redacted])")
    }
}

impl<'a> AclEntry<'a> {
    fn disclose(&self) -> Option<AuthorizedHit<'a>> {
        let excerpt = match self.access {
            Access::Denied => return None,
            Access::TitleOnly => None,
            Access::TitleAndExcerpt => self.excerpt.filter(|text| !text.trim().is_empty()),
        };
        // A match on hidden words would disclose them through the hit count alone.
        let visible_match = match self.matched {
            MatchSource::NoMatch => false,
            MatchSource::Title => true,
            MatchSource::ExcerptOnly => excerpt.is_some(),
        };
        if !visible_match || self.title.trim().is_empty() {
            return None;
        }
        Some(AuthorizedHit {
            item: self.key.item,
            title: self.title,
            excerpt,
        })
    }
}

/// Only the distinct hits in this batch contribute to the visible count.
#[derive(Default, Eq, PartialEq)]
pub struct Results<'a>(Vec<AuthorizedHit<'a>>);

impl fmt::Debug for Results<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Results([redacted])")
    }
}

impl<'a> Results<'a> {
    pub fn hits(&self) -> &[AuthorizedHit<'a>] {
        &self.0
    }

    pub fn count(&self) -> usize {
        self.0.len()
    }
}

/// Supply the current scope independently of the candidates and snapshot. Keep
/// authority current through delivery. Apply pagination only after this check.
/// A missing snapshot produces the same response as an empty search.
#[must_use]
pub fn authorize_hits<'a>(
    current: Scope,
    candidates: &[Candidate],
    snapshot: Option<&[AclEntry<'a>]>,
) -> Results<'a> {
    let Some(rows) = snapshot else {
        return Results::default();
    };
    if current.tenant_id <= 0 || !(1..=i64::MAX as u64).contains(&current.authority.generation.0) {
        return Results::default();
    }

    // One current row per item. Ambiguous grants deny that item in either order.
    let mut live = HashMap::new();
    for row in rows {
        if row.key.scope == current && current.accepts(row.key.item) {
            live.entry(row.key.item)
                .and_modify(|entry| *entry = None)
                .or_insert(Some(row));
        }
    }

    let mut hits = Vec::new();
    for candidate in candidates {
        let Some(Some(row)) = live.get(&candidate.item) else {
            continue;
        };
        if row.key == *candidate {
            hits.extend(row.disclose());
            live.remove(&candidate.item);
        }
    }
    Results(hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::{Generation, InvalidId, MeetingId, SpaceId};

    fn file() -> Result<Candidate, InvalidId> {
        Ok(Candidate {
            scope: Scope {
                tenant_id: 1,
                owner: ActorId::new(2)?,
                authority: AuthorityKey {
                    actor: ActorId::new(3)?,
                    scope: ResourceScope::Drive(SpaceId::new(4)?),
                    generation: Generation(5),
                },
            },
            item: Item::File(NodeId::new(6)?),
            version: VersionId::new(7)?,
        })
    }

    fn recap() -> Result<Candidate, InvalidId> {
        let mut key = file()?;
        key.scope.authority.scope = ResourceScope::Meeting(MeetingId::new(4)?);
        key.item = Item::Recap(RecordingId::new(6)?);
        Ok(key)
    }

    fn entry(key: Candidate) -> AclEntry<'static> {
        AclEntry {
            key,
            access: Access::TitleAndExcerpt,
            matched: MatchSource::Title,
            title: "Current title",
            excerpt: Some("Reviewed excerpt"),
        }
    }

    #[test]
    fn missing_denied_and_empty_are_indistinguishable() -> Result<(), InvalidId> {
        for key in [file()?, recap()?] {
            let empty = authorize_hits(key.scope, &[], Some(&[]));
            assert_eq!(empty.count(), 0);
            assert_eq!(authorize_hits(key.scope, &[key], None), empty);
            assert_eq!(authorize_hits(key.scope, &[key], Some(&[])), empty);
            assert_eq!(authorize_hits(key.scope, &[], Some(&[entry(key)])), empty);
            let mut row = entry(key);
            row.access = Access::Denied;
            assert_eq!(authorize_hits(key.scope, &[key], Some(&[row])), empty);
        }
        Ok(())
    }

    #[test]
    fn only_visible_fields_can_produce_matches_and_counts() -> Result<(), InvalidId> {
        use Access::{Denied, TitleAndExcerpt, TitleOnly};
        use MatchSource::{ExcerptOnly, NoMatch, Title};

        for key in [file()?, recap()?] {
            for access in [Denied, TitleOnly, TitleAndExcerpt] {
                for matched in [NoMatch, Title, ExcerptOnly] {
                    for excerpt in [None, Some("  "), Some("Reviewed excerpt")] {
                        let row = AclEntry {
                            access,
                            matched,
                            excerpt,
                            ..entry(key)
                        };
                        let results = authorize_hits(key.scope, &[key], Some(&[row]));
                        let visible = access == TitleAndExcerpt && excerpt == entry(key).excerpt;
                        let expected = match (access, matched) {
                            (Denied, _) | (_, NoMatch) => false,
                            (_, Title) => true,
                            (_, ExcerptOnly) => visible,
                        };
                        assert_eq!(results.count(), usize::from(expected));
                        if expected {
                            let hit = AuthorizedHit {
                                item: key.item,
                                title: "Current title",
                                excerpt: visible.then_some("Reviewed excerpt"),
                            };
                            assert_eq!(results.hits(), &[hit]);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    #[test]
    fn hidden_duplicates_and_stale_candidates_do_not_change_results() -> Result<(), InvalidId> {
        let first = file()?;
        let second = Candidate {
            item: Item::File(NodeId::new(8)?),
            ..first
        };
        let hidden = Candidate {
            item: Item::File(NodeId::new(9)?),
            ..first
        };
        let stale = Candidate {
            version: VersionId::new(1)?,
            ..first
        };
        let mut denied = entry(hidden);
        denied.access = Access::Denied;
        let rows = [entry(second), denied, entry(first)];
        let search = |keys: &[Candidate]| authorize_hits(first.scope, keys, Some(&rows));
        let expected = search(&[first, second]);
        assert_eq!(expected.count(), 2);
        assert!(expected
            .hits()
            .iter()
            .map(|hit| hit.item)
            .eq([first.item, second.item]));
        assert_eq!(
            search(&[hidden, stale, first, first, hidden, second, first]),
            expected
        );
        Ok(())
    }

    #[test]
    fn ambiguous_live_rows_never_choose_a_winner() -> Result<(), InvalidId> {
        let key = recap()?;
        let mut denied = entry(key);
        denied.access = Access::Denied;
        let mut rows = [entry(key), denied, entry(key)];
        for _ in 0..rows.len() {
            assert_eq!(authorize_hits(key.scope, &[key], Some(&rows)).count(), 0);
            rows.rotate_left(1);
        }
        Ok(())
    }

    #[test]
    fn scope_must_match_independently_on_all_three_inputs() -> Result<(), InvalidId> {
        for key in [file()?, recap()?] {
            let current = key.scope;
            let other_space = match key.item {
                Item::File(_) => ResourceScope::Drive(SpaceId::new(8)?),
                Item::Recap(_) => ResourceScope::Meeting(MeetingId::new(8)?),
            };
            let authority = |authority| Scope {
                authority,
                ..current
            };
            for scope in [
                Scope {
                    tenant_id: 8,
                    ..current
                },
                Scope {
                    owner: ActorId::new(8)?,
                    ..current
                },
                authority(AuthorityKey {
                    actor: ActorId::new(8)?,
                    ..current.authority
                }),
                authority(AuthorityKey {
                    scope: other_space,
                    ..current.authority
                }),
                authority(AuthorityKey {
                    generation: Generation(4),
                    ..current.authority
                }),
                authority(AuthorityKey {
                    generation: Generation(6),
                    ..current.authority
                }),
            ] {
                let other = Candidate { scope, ..key };
                let rows = [entry(key)];
                assert_eq!(authorize_hits(scope, &[key], Some(&rows)).count(), 0);
                assert_eq!(authorize_hits(current, &[other], Some(&rows)).count(), 0);
                assert_eq!(
                    authorize_hits(current, &[key], Some(&[entry(other)])).count(),
                    0
                );
            }
        }
        Ok(())
    }

    #[test]
    fn wrong_item_version_or_resource_kind_cannot_reuse_a_grant() -> Result<(), InvalidId> {
        for key in [file()?, recap()?] {
            let different = match key.item {
                Item::File(_) => Item::File(NodeId::new(8)?),
                Item::Recap(_) => Item::Recap(RecordingId::new(8)?),
            };
            let other = Candidate {
                item: different,
                ..key
            };
            let newer = Candidate {
                version: VersionId::new(8)?,
                ..key
            };
            let rows = [entry(key)];
            assert_eq!(
                authorize_hits(key.scope, &[other, newer], Some(&rows)).count(),
                0
            );
        }
        let drive = file()?;
        let meeting = recap()?;
        for key in [
            Candidate {
                item: drive.item,
                ..meeting
            },
            Candidate {
                item: meeting.item,
                ..drive
            },
        ] {
            assert_eq!(
                authorize_hits(key.scope, &[key], Some(&[entry(key)])).count(),
                0
            );
        }
        Ok(())
    }

    #[test]
    fn matching_invalid_scope_still_denies_at_bigint_boundaries() -> Result<(), InvalidId> {
        let mut key = file()?;
        for tenant in [i64::MIN, -1, 0, 1, i64::MAX] {
            key.scope.tenant_id = tenant;
            let max = i64::MAX as u64;
            for (generation, allowed) in [
                (0, false),
                (1, true),
                (max, true),
                (max + 1, false),
                (u64::MAX, false),
            ] {
                key.scope.authority.generation = Generation(generation);
                let results = authorize_hits(key.scope, &[key], Some(&[entry(key)]));
                assert_eq!(results.count(), usize::from(tenant > 0 && allowed));
            }
        }
        Ok(())
    }

    #[test]
    fn empty_titles_are_withheld_and_debug_omits_content_and_counts() -> Result<(), InvalidId> {
        let key = recap()?;
        let mut row = entry(key);
        assert_eq!(format!("{row:?}"), "AclEntry([redacted])");
        let results = authorize_hits(key.scope, &[key], Some(std::slice::from_ref(&row)));
        assert_eq!(format!("{results:#?}"), "Results([redacted])");
        assert_eq!(
            format!("{:?}", results.hits()),
            "[AuthorizedHit([redacted])]"
        );
        row.title = " \t";
        assert_eq!(authorize_hits(key.scope, &[key], Some(&[row])).count(), 0);
        Ok(())
    }
}

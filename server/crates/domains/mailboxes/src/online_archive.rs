//! U12 Stage A. Supply fresh owner principals and an independent directory
//! read for every operation. A query selects one store and grants no rights.
//! Results contain revision keys only. Recheck the item before fetching its
//! contents and recheck restore rights under the reducer's write lock.
#![forbid(unsafe_code)]

use crate::archive_mailbox_policy::{Binding, Mailbox, State};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use std::collections::HashSet;

pub const MAX_QUERY_BYTES: usize = 512;
pub const MAX_MATCHES: usize = 256;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidQuery,
    InvalidResults,
    StaleResults,
    StaleItem,
    AllocationFailed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Scope {
    Primary,
    OnlineArchive,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rights {
    Denied,
    Read,
    /// Effective permission to read and restore into this writable primary.
    ReadAndRestore,
}

/// Trusted directory evidence. Advance the binding generation on replacement
/// or access changes. Missing and incomplete reads supply Unavailable.
#[derive(Clone, Copy)]
pub enum Source {
    Unavailable,
    StorageTier,
    ArchiveTag,
    ProtocolOnly,
    Independent {
        owner: ActorId,
        binding: Binding,
        state: State,
        rights: Rights,
    },
}

/// Tree entry and exclusive query target, including the real archive origin.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Entry {
    Primary(Mailbox),
    OnlineArchive(Binding),
}

impl Entry {
    pub fn mailbox(self) -> Mailbox {
        match self {
            Self::Primary(primary) => primary,
            Self::OnlineArchive(binding) => binding.archive,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
struct Member {
    actor: ActorId,
    generation: Generation,
    primary: Mailbox,
}

pub struct Live {
    member: Member,
    source: Source,
}

impl Live {
    /// Resolve the configured primary from the authenticated account.
    pub fn new(
        user: &UserPrincipal,
        primary: &MailboxPrincipal,
        source: Source,
    ) -> Result<Self, Denial> {
        let tenant_id = user.domain_id().ok_or(Denial::Forbidden)?;
        if tenant_id <= 0
            || user.is_guest()
            || !user.has_entitlement("mail")
            || user.impersonator().is_some()
            || user.agent_grant_id().is_some()
            || primary.impersonator().is_some()
            || primary.agent_grant_id().is_some()
            || !primary.authority().is_owner()
            || user.user() != primary.actor()
            || user.generation() == Generation(0)
            || user.generation() != primary.generation()
        {
            return Err(Denial::Forbidden);
        }
        Ok(Self {
            member: Member {
                actor: user.user(),
                generation: user.generation(),
                primary: Mailbox {
                    tenant_id,
                    mailbox_id: primary.mailbox().get(),
                },
            },
            source,
        })
    }

    /// Omit a denied entry altogether. Never fall back to a different store.
    pub fn entry(&self, scope: Scope) -> Result<Entry, Denial> {
        if scope == Scope::Primary {
            return Ok(Entry::Primary(self.member.primary));
        }
        match self.source {
            Source::Independent {
                owner,
                binding,
                state: State::Active,
                rights: Rights::Read | Rights::ReadAndRestore,
            } if owner == self.member.actor && binding.belongs_to(self.member.primary) => {
                Ok(Entry::OnlineArchive(binding))
            }
            _ => Err(Denial::Forbidden),
        }
    }

    pub fn plan<'q>(&self, scope: Scope, query: &'q str) -> Result<SearchPlan<'q>, Denial> {
        let entry = self.entry(scope)?;
        if query.len() > MAX_QUERY_BYTES
            || query.trim().is_empty()
            || query.chars().any(char::is_control)
        {
            return Err(Denial::InvalidQuery);
        }
        Ok(SearchPlan {
            member: self.member,
            entry,
            query,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Item {
    pub mailbox: Mailbox,
    pub message_id: i64,
    pub revision: u64,
}

#[derive(Eq, PartialEq)]
pub struct SearchPlan<'q> {
    member: Member,
    entry: Entry,
    query: &'q str,
}

impl<'q> SearchPlan<'q> {
    pub fn entry(&self) -> Entry {
        self.entry
    }

    pub fn query(&self) -> &'q str {
        self.query
    }

    /// Supply the complete response from this search, including its actual
    /// source even on zero matches. A page cannot establish an exact count.
    pub fn verify<'a>(
        self,
        source: Entry,
        query: &str,
        total: usize,
        rows: &'a [Item],
    ) -> Result<CachedResults<'a>, Denial>
    where
        'q: 'a,
    {
        if source != self.entry
            || query.len() > MAX_QUERY_BYTES
            || query != self.query
            || rows.len() > MAX_MATCHES
            || total != rows.len()
        {
            return Err(Denial::InvalidResults);
        }
        let mut seen = HashSet::new();
        seen.try_reserve(rows.len())
            .map_err(|_| Denial::AllocationFailed)?;
        for item in rows {
            if item.mailbox != source.mailbox()
                || item.message_id <= 0
                || item.revision == 0
                || !seen.insert(item.message_id)
            {
                return Err(Denial::InvalidResults);
            }
        }
        Ok(CachedResults(Some((self, rows))))
    }
}

/// No public access to cached entries, rows or counts without a fresh check.
/// Drop the cache if principals cannot be resolved.
pub struct CachedResults<'a>(Option<(SearchPlan<'a>, &'a [Item])>);

#[derive(Debug, Eq, PartialEq)]
pub struct View<'a> {
    pub entry: Entry,
    pub items: &'a [Item],
}

impl View<'_> {
    pub fn count(&self) -> usize {
        self.items.len()
    }
}

/// Copy only. The destination is always derived from the active binding.
#[derive(Debug, Eq, PartialEq)]
#[must_use]
pub struct RestorePlan {
    pub source: Item,
    pub binding: Binding,
}

impl CachedResults<'_> {
    /// Discard the entire result on a scope switch, failed authorization or
    /// stale response. Regranting access cannot revive an evicted result.
    pub fn display(&mut self, live: &Live, scope: Scope, query: &str) -> Result<View<'_>, Denial> {
        let (plan, items) = self.0.take().ok_or(Denial::StaleResults)?;
        let current = live.plan(scope, query)?;
        if plan != current {
            return Err(Denial::StaleResults);
        }
        let entry = plan.entry;
        self.0 = Some((plan, items));
        Ok(View { entry, items })
    }

    /// Supply an independent live lookup of the selected revision. A missing,
    /// moved or changed item cannot be served from a cached preview.
    pub fn open(
        &mut self,
        live: &Live,
        query: &str,
        selected: Item,
        current: Option<Item>,
    ) -> Result<Item, Denial> {
        let view = self.display(live, Scope::OnlineArchive, query)?;
        if current != Some(selected) || !view.items.contains(&selected) {
            return Err(Denial::StaleItem);
        }
        Ok(selected)
    }

    pub fn restore(
        &mut self,
        live: &Live,
        query: &str,
        selected: Item,
        current: Option<Item>,
    ) -> Result<RestorePlan, Denial> {
        let source = self.open(live, query, selected, current)?;
        let Source::Independent {
            binding,
            rights: Rights::ReadAndRestore,
            ..
        } = live.source
        else {
            return Err(Denial::Forbidden);
        };
        Ok(RestorePlan { source, binding })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PRIMARY: Mailbox = Mailbox {
        tenant_id: 3,
        mailbox_id: 11,
    };
    const ARCHIVE: Mailbox = Mailbox {
        mailbox_id: 12,
        ..PRIMARY
    };
    const BINDING: Binding = Binding {
        primary: PRIMARY,
        archive: ARCHIVE,
        generation: 7,
    };
    const ENTRY: Entry = Entry::OnlineArchive(BINDING);
    const QUERY: &str = "年度报告";
    const OLD: Item = Item {
        mailbox: ARCHIVE,
        message_id: 51,
        revision: 4,
    };
    const OTHER: Item = Item {
        message_id: 52,
        ..OLD
    };
    const ROWS: &[Item] = &[OLD, OTHER];

    fn actor(id: i64) -> Result<ActorId, Denial> {
        ActorId::new(id).map_err(|_| Denial::Forbidden)
    }

    fn live() -> Result<Live, Denial> {
        let owner = actor(8)?;
        Ok(Live {
            member: Member {
                actor: owner,
                generation: Generation(5),
                primary: PRIMARY,
            },
            source: Source::Independent {
                owner,
                binding: BINDING,
                state: State::Active,
                rights: Rights::ReadAndRestore,
            },
        })
    }

    fn cache(live: &Live) -> Result<CachedResults<'static>, Denial> {
        live.plan(Scope::OnlineArchive, QUERY)?
            .verify(ENTRY, QUERY, 2, ROWS)
    }

    #[test]
    fn same_query_has_distinct_nodes_targets_and_exact_counts() -> Result<(), Denial> {
        let live = live()?;
        let primary = live.plan(Scope::Primary, QUERY)?;
        assert_eq!(primary.entry(), Entry::Primary(PRIMARY));
        assert_eq!(primary.query(), QUERY);
        let rows = [Item {
            mailbox: PRIMARY,
            ..OLD
        }];
        let mut inbox = primary.verify(Entry::Primary(PRIMARY), QUERY, 1, &rows)?;
        let view = inbox.display(&live, Scope::Primary, QUERY)?;
        assert_eq!(view.entry.mailbox(), PRIMARY);
        assert_eq!(view.count(), 1);
        assert_eq!(view.items, rows);

        let mut archive = cache(&live)?;
        let view = archive.display(&live, Scope::OnlineArchive, QUERY)?;
        assert_eq!(view.entry, ENTRY);
        assert_eq!(view.entry.mailbox(), ARCHIVE);
        assert_eq!(view.count(), 2);
        assert_eq!(view.items, ROWS);
        let mut empty =
            live.plan(Scope::OnlineArchive, "absent")?
                .verify(ENTRY, "absent", 0, &[])?;
        assert_eq!(
            empty
                .display(&live, Scope::OnlineArchive, "absent")?
                .count(),
            0
        );
        Ok(())
    }

    #[test]
    fn no_archive_entry_or_cached_data_without_live_independent_access() -> Result<(), Denial> {
        let active = live()?;
        let grant = |state, rights| Source::Independent {
            owner: active.member.actor,
            binding: BINDING,
            state,
            rights,
        };
        for source in [
            Source::StorageTier,
            Source::ArchiveTag,
            Source::ProtocolOnly,
            Source::Unavailable,
            grant(State::Unprovisioned, Rights::Read),
            grant(State::Disabled, Rights::Read),
            grant(State::Revoked, Rights::ReadAndRestore),
            grant(State::Active, Rights::Denied),
        ] {
            let denied = Live { source, ..active };
            assert_eq!(denied.entry(Scope::Primary), Ok(Entry::Primary(PRIMARY)));
            assert_eq!(denied.entry(Scope::OnlineArchive), Err(Denial::Forbidden));
            let mut cached = cache(&active)?;
            assert_eq!(
                cached.display(&denied, Scope::OnlineArchive, QUERY),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                cached.display(&active, Scope::OnlineArchive, QUERY),
                Err(Denial::StaleResults)
            );
            assert_eq!(
                cache(&active)?.open(&denied, QUERY, OLD, Some(OLD)),
                Err(Denial::Forbidden)
            );
            assert_eq!(
                cache(&active)?.restore(&denied, QUERY, OLD, Some(OLD)),
                Err(Denial::Forbidden)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_wrong_owner_foreign_alias_and_invalid_bindings() -> Result<(), Denial> {
        let mut live = live()?;
        let grant = |owner, binding| Source::Independent {
            owner,
            binding,
            state: State::Active,
            rights: Rights::Read,
        };
        live.source = grant(actor(9)?, BINDING);
        assert_eq!(live.entry(Scope::OnlineArchive), Err(Denial::Forbidden));
        for binding in [
            Binding {
                primary: Mailbox {
                    mailbox_id: 99,
                    ..PRIMARY
                },
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    tenant_id: 4,
                    ..ARCHIVE
                },
                ..BINDING
            },
            Binding {
                archive: Mailbox {
                    mailbox_id: 0,
                    ..ARCHIVE
                },
                ..BINDING
            },
            Binding {
                archive: PRIMARY,
                ..BINDING
            },
            Binding {
                generation: 0,
                ..BINDING
            },
        ] {
            live.source = grant(live.member.actor, binding);
            assert_eq!(live.entry(Scope::OnlineArchive), Err(Denial::Forbidden));
        }
        Ok(())
    }

    #[test]
    fn delayed_results_cannot_cross_scopes_sessions_or_bindings() -> Result<(), Denial> {
        let active = live()?;
        let mut changed = live()?;
        changed.member.generation = Generation(6);
        let replace = |owner, binding| Live {
            member: Member {
                actor: owner,
                ..active.member
            },
            source: Source::Independent {
                owner,
                binding,
                state: State::Active,
                rights: Rights::ReadAndRestore,
            },
        };
        let other = replace(actor(9)?, BINDING);
        let renewed = replace(
            active.member.actor,
            Binding {
                generation: 8,
                ..BINDING
            },
        );
        let moved = replace(
            active.member.actor,
            Binding {
                archive: Mailbox {
                    mailbox_id: 13,
                    ..ARCHIVE
                },
                ..BINDING
            },
        );
        for (live, scope, query) in [
            (&active, Scope::Primary, QUERY),
            (&active, Scope::OnlineArchive, "different"),
            (&changed, Scope::OnlineArchive, QUERY),
            (&other, Scope::OnlineArchive, QUERY),
            (&renewed, Scope::OnlineArchive, QUERY),
            (&moved, Scope::OnlineArchive, QUERY),
        ] {
            let mut cached = cache(&active)?;
            assert_eq!(
                cached.display(live, scope, query),
                Err(Denial::StaleResults)
            );
            assert_eq!(
                cached.open(&active, QUERY, OLD, Some(OLD)),
                Err(Denial::StaleResults)
            );
        }
        assert_eq!(
            cache(&active)?.restore(&renewed, QUERY, OLD, Some(OLD)),
            Err(Denial::StaleResults)
        );
        Ok(())
    }

    #[test]
    fn mixed_partial_duplicate_and_forged_results_fail_as_a_whole() -> Result<(), Denial> {
        let live = live()?;
        let plan = || live.plan(Scope::OnlineArchive, QUERY);
        let invalid = Some(Denial::InvalidResults);
        assert_eq!(
            plan()?.verify(Entry::Primary(PRIMARY), QUERY, 0, &[]).err(),
            invalid
        );
        assert_eq!(plan()?.verify(ENTRY, "different", 2, ROWS).err(), invalid);
        for total in [1, 3, usize::MAX] {
            assert_eq!(plan()?.verify(ENTRY, QUERY, total, ROWS).err(), invalid);
        }
        for bad in [
            Item {
                mailbox: PRIMARY,
                ..OTHER
            },
            Item {
                mailbox: Mailbox {
                    tenant_id: 4,
                    ..ARCHIVE
                },
                ..OTHER
            },
            Item {
                message_id: 0,
                ..OTHER
            },
            Item {
                revision: 0,
                ..OTHER
            },
            Item { revision: 5, ..OLD },
        ] {
            assert_eq!(plan()?.verify(ENTRY, QUERY, 2, &[OLD, bad]).err(), invalid);
        }
        Ok(())
    }

    #[test]
    fn query_and_complete_match_set_are_bounded_without_truncation() -> Result<(), Denial> {
        let live = live()?;
        let oversized = "x".repeat(MAX_QUERY_BYTES + 1);
        for query in ["", "  ", "foo\0bar", "x\ny", &oversized] {
            assert_eq!(
                live.plan(Scope::OnlineArchive, query).err(),
                Some(Denial::InvalidQuery)
            );
        }
        let query = "x".repeat(MAX_QUERY_BYTES);
        let mut rows = Vec::new();
        for id in 1..=MAX_MATCHES {
            let message_id = i64::try_from(id).map_err(|_| Denial::InvalidResults)?;
            rows.push(Item { message_id, ..OLD });
        }
        let plan = || live.plan(Scope::OnlineArchive, &query);
        let mut cached = plan()?.verify(ENTRY, &query, MAX_MATCHES, &rows)?;
        assert_eq!(
            cached.display(&live, Scope::OnlineArchive, &query)?.count(),
            MAX_MATCHES
        );
        rows.push(Item {
            message_id: i64::MAX,
            ..OLD
        });
        assert_eq!(
            plan()?.verify(ENTRY, &query, rows.len(), &rows).err(),
            Some(Denial::InvalidResults)
        );
        Ok(())
    }

    #[test]
    fn open_and_restore_recheck_revision_membership_and_effective_rights() -> Result<(), Denial> {
        let active = live()?;
        let mut cached = cache(&active)?;
        let reader = Live {
            source: Source::Independent {
                owner: active.member.actor,
                binding: BINDING,
                state: State::Active,
                rights: Rights::Read,
            },
            ..active
        };
        assert_eq!(cached.open(&reader, QUERY, OLD, Some(OLD)), Ok(OLD));
        assert_eq!(
            cached.restore(&reader, QUERY, OLD, Some(OLD)),
            Err(Denial::Forbidden)
        );
        let unlisted = Item {
            message_id: 53,
            ..OLD
        };
        let primary = Item {
            mailbox: PRIMARY,
            ..OLD
        };
        for (selected, current) in [
            (OLD, None),
            (OLD, Some(OTHER)),
            (OLD, Some(Item { revision: 5, ..OLD })),
            (primary, Some(primary)),
            (unlisted, Some(unlisted)),
        ] {
            assert_eq!(
                cached.open(&active, QUERY, selected, current),
                Err(Denial::StaleItem)
            );
            assert_eq!(
                cached.restore(&active, QUERY, selected, current),
                Err(Denial::StaleItem)
            );
        }
        let plan = cached.restore(&active, QUERY, OLD, Some(OLD))?;
        assert_eq!(plan.source, OLD);
        assert_eq!(plan.binding, BINDING);
        assert_eq!(plan.binding.primary, PRIMARY);
        Ok(())
    }
}

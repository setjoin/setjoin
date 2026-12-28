//! U12 (#1021) in-memory search, display and restore across two mailbox stores.

use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_mailboxes::{mailbox_quota, recoverable_items};

// Supply only the sealed principal inputs. Compile both local modules together
// so Live uses the production crate-private binding check.
extern crate self as setjoin_authz;
#[path = "../src/archive_mailbox_policy.rs"]
mod archive_mailbox_policy;
#[path = "../src/online_archive.rs"]
mod online_archive;

mod principals {
    extern crate setjoin_authz as authz;
    pub use self::authz::principals::{DelegatePermission, MailboxAuthority};
    use super::{ActorId, Generation, MailboxId};

    #[derive(Clone, Copy)]
    pub struct UserPrincipal {
        pub actor: ActorId,
        pub tenant: i64,
        pub generation: Generation,
        pub mail: bool,
    }

    impl UserPrincipal {
        pub fn user(&self) -> ActorId {
            self.actor
        }
        pub fn domain_id(&self) -> Option<i64> {
            Some(self.tenant)
        }
        pub fn generation(&self) -> Generation {
            self.generation
        }
        pub fn has_entitlement(&self, app: &str) -> bool {
            self.mail && app == "mail"
        }
        pub fn is_guest(&self) -> bool {
            false
        }
        pub fn impersonator(&self) -> Option<ActorId> {
            None
        }
        pub fn agent_grant_id(&self) -> Option<&str> {
            None
        }
    }

    pub struct MailboxPrincipal {
        pub actor: ActorId,
        pub id: MailboxId,
        pub generation: Generation,
        pub authority: MailboxAuthority,
    }

    impl MailboxPrincipal {
        pub fn actor(&self) -> ActorId {
            self.actor
        }
        pub fn mailbox(&self) -> MailboxId {
            self.id
        }
        pub fn generation(&self) -> Generation {
            self.generation
        }
        pub fn authority(&self) -> &MailboxAuthority {
            &self.authority
        }
        pub fn impersonator(&self) -> Option<ActorId> {
            None
        }
        pub fn agent_grant_id(&self) -> Option<&str> {
            None
        }
    }
}

use archive_mailbox_policy::{Binding, Mailbox, State};
use online_archive::{
    CachedResults, Denial, Entry, Item, Live, RestorePlan, Rights, Scope, Source,
};
use principals::{DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal};

const QUERY: &str = "quarterly review";
const PRIMARY: Mailbox = Mailbox {
    tenant_id: 17,
    mailbox_id: 31,
};
// The stores share the low 32 bits of their IDs and one identical message key.
const ARCHIVE: Mailbox = Mailbox {
    mailbox_id: PRIMARY.mailbox_id + (1 << 32),
    ..PRIMARY
};
const BINDING: Binding = Binding {
    primary: PRIMARY,
    archive: ARCHIVE,
    generation: 9,
};
const INBOX_HIT: Item = Item {
    mailbox: PRIMARY,
    message_id: 47,
    revision: 3,
};
const ARCHIVE_HIT: Item = Item {
    mailbox: ARCHIVE,
    ..INBOX_HIT
};
const ARCHIVE_ROWS: &[Item] = &[
    ARCHIVE_HIT,
    Item {
        message_id: 48,
        ..ARCHIVE_HIT
    },
];

fn owner() -> UserPrincipal {
    UserPrincipal {
        actor: ActorId::new(23).expect("owner"),
        tenant: PRIMARY.tenant_id,
        generation: Generation(5),
        mail: true,
    }
}

fn primary(user: UserPrincipal) -> MailboxPrincipal {
    MailboxPrincipal {
        actor: user.actor,
        id: MailboxId::new(PRIMARY.mailbox_id).expect("primary"),
        generation: user.generation,
        authority: MailboxAuthority::Owner,
    }
}

fn directory(binding: Binding, state: State, rights: Rights) -> Source {
    Source::Independent {
        owner: owner().actor,
        binding,
        state,
        rights,
    }
}

fn live(source: Source) -> Live {
    let user = owner();
    Live::new(&user, &primary(user), source).expect("authenticated primary owner")
}

fn active() -> Live {
    live(directory(BINDING, State::Active, Rights::ReadAndRestore))
}

fn archive_results() -> Result<CachedResults<'static>, Denial> {
    active().plan(Scope::OnlineArchive, QUERY)?.verify(
        Entry::OnlineArchive(BINDING),
        QUERY,
        2,
        ARCHIVE_ROWS,
    )
}

#[test]
fn archive_requires_the_same_entitled_owner_and_session_as_the_primary() {
    let user = owner();
    let source = directory(BINDING, State::Active, Rights::Read);
    let mut mailbox = primary(user);
    for invalid in [
        UserPrincipal {
            mail: false,
            ..user
        },
        UserPrincipal {
            actor: ActorId::new(24).expect("other user"),
            ..user
        },
        UserPrincipal {
            generation: Generation(6),
            ..user
        },
    ] {
        assert_eq!(
            Live::new(&invalid, &mailbox, source).err(),
            Some(Denial::Forbidden)
        );
    }
    mailbox.authority = MailboxAuthority::Delegated([DelegatePermission::FullAccess].into());
    assert!(mailbox.authority.can_read());
    assert_eq!(
        Live::new(&user, &mailbox, source).err(),
        Some(Denial::Forbidden)
    );
}

#[test]
fn colliding_message_keys_keep_separate_counts_and_restore_targets() -> Result<(), Denial> {
    let plan = active().plan(Scope::Primary, QUERY)?;
    assert_eq!(plan.entry(), Entry::Primary(PRIMARY));
    assert_eq!(plan.query(), QUERY);
    let mut inbox = plan.verify(Entry::Primary(PRIMARY), QUERY, 1, &[INBOX_HIT])?;
    let mut archive = archive_results()?;

    let view = archive.display(&active(), Scope::OnlineArchive, QUERY)?;
    assert_eq!(view.entry, Entry::OnlineArchive(BINDING));
    assert_eq!(view.count(), 2);
    assert_eq!(view.items, ARCHIVE_ROWS);
    let view = inbox.display(&active(), Scope::Primary, QUERY)?;
    assert_eq!(view.entry, Entry::Primary(PRIMARY));
    assert_eq!(view.count(), 1);
    assert_eq!(view.items, &[INBOX_HIT]);

    assert_eq!(
        inbox.restore(&active(), QUERY, INBOX_HIT, Some(INBOX_HIT)),
        Err(Denial::StaleResults)
    );
    assert_eq!(
        archive.restore(&active(), QUERY, ARCHIVE_HIT, Some(ARCHIVE_HIT)),
        Ok(RestorePlan {
            source: ARCHIVE_HIT,
            binding: BINDING,
        })
    );
    Ok(())
}

#[test]
fn both_scopes_reject_swapped_empty_responses_and_mixed_pages() -> Result<(), Denial> {
    let live = active();
    let primary = Entry::Primary(PRIMARY);
    let archive = Entry::OnlineArchive(BINDING);
    for (scope, expected, swapped, hit, foreign) in [
        (Scope::Primary, primary, archive, INBOX_HIT, ARCHIVE_HIT),
        (
            Scope::OnlineArchive,
            archive,
            primary,
            ARCHIVE_HIT,
            INBOX_HIT,
        ),
    ] {
        let plan = || live.plan(scope, QUERY);
        let mut empty = plan()?.verify(expected, QUERY, 0, &[])?;
        let view = empty.display(&active(), scope, QUERY)?;
        assert_eq!(view.entry, expected);
        assert_eq!(view.count(), 0);
        let invalid = Some(Denial::InvalidResults);
        assert_eq!(plan()?.verify(swapped, QUERY, 0, &[]).err(), invalid);
        assert_eq!(
            plan()?.verify(expected, QUERY, 1, &[foreign]).err(),
            invalid
        );
        // A distinct second ID ensures duplicate detection cannot mask a scope leak.
        let mixed = [
            hit,
            Item {
                message_id: 49,
                ..foreign
            },
        ];
        assert_eq!(plan()?.verify(expected, QUERY, 2, &mixed).err(), invalid);
        assert_eq!(plan()?.verify(expected, QUERY, 2, &[hit]).err(), invalid);
        assert_eq!(
            plan()?
                .verify(expected, "Quarterly review", 1, &[hit])
                .err(),
            invalid
        );
    }
    Ok(())
}

#[test]
fn missing_archive_access_evicts_only_archive_results_without_fallback() -> Result<(), Denial> {
    let mut inbox = active().plan(Scope::Primary, QUERY)?.verify(
        Entry::Primary(PRIMARY),
        QUERY,
        1,
        &[INBOX_HIT],
    )?;
    let foreign = Mailbox {
        tenant_id: 18,
        ..ARCHIVE
    };
    for source in [
        Source::ArchiveTag,
        Source::StorageTier,
        Source::ProtocolOnly,
        Source::Unavailable,
        Source::Independent {
            owner: ActorId::new(24).expect("other owner"),
            binding: BINDING,
            state: State::Active,
            rights: Rights::ReadAndRestore,
        },
        directory(BINDING, State::Unprovisioned, Rights::Read),
        directory(BINDING, State::Disabled, Rights::Read),
        directory(BINDING, State::Revoked, Rights::ReadAndRestore),
        directory(BINDING, State::Active, Rights::Denied),
        directory(
            Binding {
                archive: foreign,
                ..BINDING
            },
            State::Active,
            Rights::Read,
        ),
    ] {
        let denied = live(source);
        assert_eq!(denied.entry(Scope::OnlineArchive), Err(Denial::Forbidden));
        assert_eq!(
            denied.plan(Scope::OnlineArchive, QUERY).err(),
            Some(Denial::Forbidden)
        );
        let mut archive = archive_results()?;
        assert_eq!(
            archive.display(&denied, Scope::OnlineArchive, QUERY),
            Err(Denial::Forbidden)
        );
        assert_eq!(
            archive.open(&active(), QUERY, ARCHIVE_HIT, Some(ARCHIVE_HIT)),
            Err(Denial::StaleResults)
        );
        assert_eq!(
            inbox.display(&denied, Scope::Primary, QUERY)?.items,
            &[INBOX_HIT]
        );
    }
    Ok(())
}

#[test]
fn switching_scope_query_session_or_binding_permanently_discards_old_hits() -> Result<(), Denial> {
    let renewed = UserPrincipal {
        generation: Generation(6),
        ..owner()
    };
    let source = directory(BINDING, State::Active, Rights::ReadAndRestore);
    let session = Live::new(&renewed, &primary(renewed), source)?;
    let binding = Binding {
        generation: 10,
        ..BINDING
    };
    let rebound = live(directory(binding, State::Active, Rights::ReadAndRestore));
    assert_eq!(
        rebound.entry(Scope::OnlineArchive)?,
        Entry::OnlineArchive(binding)
    );
    for (current, scope, query) in [
        (active(), Scope::Primary, QUERY),
        (active(), Scope::OnlineArchive, "quarterly review "),
        (session, Scope::OnlineArchive, QUERY),
        (rebound, Scope::OnlineArchive, QUERY),
    ] {
        let mut archive = archive_results()?;
        assert_eq!(
            archive.display(&current, scope, query),
            Err(Denial::StaleResults)
        );
        assert_eq!(
            archive.restore(&active(), QUERY, ARCHIVE_HIT, Some(ARCHIVE_HIT)),
            Err(Denial::StaleResults)
        );
    }
    Ok(())
}

#[test]
fn read_only_regrant_requires_a_new_search_even_for_unchanged_rows() -> Result<(), Denial> {
    let binding = Binding {
        generation: BINDING.generation + 1,
        ..BINDING
    };
    let reader = live(directory(binding, State::Active, Rights::Read));
    let hit = ARCHIVE_HIT;
    assert_eq!(
        archive_results()?.restore(&reader, QUERY, hit, Some(hit)),
        Err(Denial::StaleResults)
    );
    let plan = || reader.plan(Scope::OnlineArchive, QUERY);
    assert_eq!(
        plan()?
            .verify(Entry::OnlineArchive(BINDING), QUERY, 2, ARCHIVE_ROWS)
            .err(),
        Some(Denial::InvalidResults)
    );
    let mut archive = plan()?.verify(Entry::OnlineArchive(binding), QUERY, 2, ARCHIVE_ROWS)?;
    assert_eq!(archive.open(&reader, QUERY, hit, Some(hit)), Ok(hit));
    assert_eq!(
        archive.restore(&reader, QUERY, hit, Some(hit)),
        Err(Denial::Forbidden)
    );
    Ok(())
}

#[test]
fn open_and_restore_require_an_archive_hit_and_its_current_revision() -> Result<(), Denial> {
    let mut archive = archive_results()?;
    let hit = ARCHIVE_HIT;
    let revised = Item { revision: 4, ..hit };
    for (selected, current) in [
        (hit, None),
        (hit, Some(INBOX_HIT)),
        (INBOX_HIT, Some(INBOX_HIT)),
        (hit, Some(revised)),
        (revised, Some(revised)),
    ] {
        assert_eq!(
            archive.open(&active(), QUERY, selected, current),
            Err(Denial::StaleItem)
        );
        assert_eq!(
            archive.restore(&active(), QUERY, selected, current),
            Err(Denial::StaleItem)
        );
    }
    Ok(())
}

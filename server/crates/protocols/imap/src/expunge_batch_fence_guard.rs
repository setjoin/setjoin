//! Preflight for UID EXPUNGE and the purge side of read-write CLOSE.
//! Keep one guard for the lifetime of the selection. Serialize checks and
//! purge under the same locks, using fresh principals and protection evidence.
//! Read-only CLOSE only deselects and must never invoke a purge.
#![forbid(unsafe_code)]

use crate::conn::MAX_LINE;
pub use crate::expunge_batch_guard::MAX_BATCH_UIDS;
pub use crate::expunge_vanished_plan::MAX_RANGES;
use crate::notify_event_guard::Folder;
use crate::select_mailbox_acl_guard::Selection;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub folder: Folder,
    pub generation: Generation,
    pub uid_validity: u32,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_ranges: usize,
    pub max_uids: usize,
}

/// Trusted, current evidence for the bound folder. Include any hold on a
/// purge target in legal_hold. Withhold the snapshot on incomplete evidence.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub immutable: bool,
    pub legal_hold: bool,
    pub read_only: bool,
    /// Effective RFC 4314 rights after negative rights have been applied.
    pub grant: Grant<'a>,
    pub policy: Policy,
    /// Complete count of all `\Deleted` rows, required for CLOSE only.
    pub deleted_count: Option<usize>,
}

#[derive(Clone, Copy)]
pub enum Command<'a> {
    UidExpunge(&'a str),
    Close,
}

/// Fixed diagnostics only. Map denials to a generic failure on the wire.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    Revoked,
    Immutable,
    LegalHold,
    InvalidTime,
    InvalidPolicy,
    InvalidUidSet,
    LimitExceeded,
    MissingCount,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
}

impl Binding {
    fn validate(self) -> Result<(), Denial> {
        let key = self.folder.key;
        if self.folder.tenant_id <= 0
            || key.user_id <= 0
            || key.mailbox_id <= 0
            || key.tag_id <= 0
            || self.uid_validity == 0
            || self.generation == Generation(0)
        {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }

    fn verify(self, user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Result<(), Denial> {
        self.validate()?;
        let key = self.folder.key;
        if user.domain_id() != Some(self.folder.tenant_id)
            || user.user().get() != key.user_id
            || user.generation() != self.generation
            || mailbox.actor() != user.user()
            || mailbox.mailbox().get() != key.mailbox_id
            || mailbox.generation() != self.generation
        {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }
}

fn require_direct_user(user: &UserPrincipal, mailbox: &MailboxPrincipal) -> Result<(), Denial> {
    if user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().can_mutate()
    {
        return Err(Denial::AccessDenied);
    }
    Ok(())
}

impl Guard {
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        selected: &Selection,
    ) -> Result<Self, Denial> {
        let binding = Binding {
            folder: selected.folder(),
            generation: user.generation(),
            uid_validity: selected.checkpoint().uid_validity,
        };
        binding.verify(user, mailbox)?;
        require_direct_user(user, mailbox)?;
        if selected.is_read_only() {
            return Err(Denial::AccessDenied);
        }
        Ok(Self {
            binding,
            terminal: None,
        })
    }

    /// Record trusted lifecycle evidence without needing live principals.
    /// Binding is checked first so foreign snapshots cannot read or set latches.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        if live.legal_hold {
            return self.latch(Denial::LegalHold);
        }
        if live.immutable {
            return self.latch(Denial::Immutable);
        }
        if matches!(live.grant, Grant::Revoked) || live.revoked {
            return self.latch(Denial::Revoked);
        }
        Ok(())
    }

    /// Admission applies only to this command and locked snapshot. Purge
    /// only matching deleted rows. CLOSE suppresses individual removals.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        command: Command<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        self.admit(live, command, now, || {
            live.binding.verify(user, mailbox)?;
            require_direct_user(user, mailbox)
        })
    }

    fn admit(
        &mut self,
        live: Snapshot<'_>,
        command: Command<'_>,
        now: i64,
        eligible: impl FnOnce() -> Result<(), Denial>,
    ) -> Result<(), Denial> {
        // Matching terminal evidence survives a bad clock, lost authority,
        // invalid policy or malformed command. Never replace the first veto.
        self.observe(live)?;
        let rights = match live.grant {
            Grant::Revoked => return self.latch(Denial::Revoked),
            Grant::Active(rights) => rights,
        };
        eligible()?;
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        // 't' permits setting the deleted flag. Only 'e' permits expunging.
        if live.read_only
            || rights.len() > 11
            || !rights.contains(&Permission::Read)
            || !rights.contains(&Permission::Expunge)
        {
            return Err(Denial::AccessDenied);
        }
        let policy = live.policy;
        if !(1..=MAX_RANGES).contains(&policy.max_ranges)
            || !(1..=MAX_BATCH_UIDS).contains(&policy.max_uids)
        {
            return Err(Denial::InvalidPolicy);
        }
        match command {
            Command::UidExpunge(set) => check_set(set, policy),
            Command::Close => {
                if live.deleted_count.ok_or(Denial::MissingCount)? > policy.max_uids {
                    return Err(Denial::LimitExceeded);
                }
                Ok(())
            }
        }
    }

    fn latch(&mut self, reason: Denial) -> Result<(), Denial> {
        self.terminal = Some(reason);
        Err(reason)
    }
}

fn uid(token: &str) -> Result<u32, Denial> {
    if token.len() > 10 || token.starts_with('0') || !token.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Denial::InvalidUidSet);
    }
    token.parse().map_err(|_| Denial::InvalidUidSet)
}

/// Match expunge_batch_guard's explicit UID grammar. Charge overlaps,
/// duplicates and holes at full width without expanding or allocating.
fn check_set(set: &str, policy: Policy) -> Result<(), Denial> {
    if set.len() > MAX_LINE {
        return Err(Denial::LimitExceeded);
    }
    let mut remaining = policy.max_uids;
    for (index, part) in set.split(',').enumerate() {
        if index >= policy.max_ranges {
            return Err(Denial::LimitExceeded);
        }
        let width = match part.split_once(':') {
            Some((start, end)) => uid(end)?
                .checked_sub(uid(start)?)
                .ok_or(Denial::InvalidUidSet)?
                .checked_add(1)
                .and_then(|n| usize::try_from(n).ok())
                .ok_or(Denial::LimitExceeded)?,
            None => {
                uid(part)?;
                1
            }
        };
        remaining = remaining.checked_sub(width).ok_or(Denial::LimitExceeded)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use Command::{Close, UidExpunge};
    use Denial::*;
    use Permission::{Administer, DeleteMailbox, Expunge, Read, SetDeleted};

    const KEY: FolderKey = FolderKey {
        user_id: 2,
        mailbox_id: 3,
        tag_id: 4,
    };
    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: KEY,
    };
    const BINDING: Binding = Binding {
        folder: FOLDER,
        generation: Generation(5),
        uid_validity: 6,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        revoked: false,
        immutable: false,
        legal_hold: false,
        read_only: false,
        grant: Grant::Active(&[Read, Expunge]),
        policy: Policy {
            max_ranges: 3,
            max_uids: 5,
        },
        deleted_count: Some(5),
    };

    fn guard() -> Guard {
        Guard {
            binding: BINDING,
            terminal: None,
        }
    }

    fn check(live: Snapshot<'_>, command: Command<'_>) -> Result<(), Denial> {
        guard().admit(live, command, 0, || Ok(()))
    }

    #[test]
    fn invalid_and_foreign_bindings_neither_read_nor_set_a_latch() {
        let folder = |folder| Binding { folder, ..BINDING };
        let key = |key| folder(Folder { key, ..FOLDER });
        for binding in [
            folder(Folder {
                tenant_id: 0,
                ..FOLDER
            }),
            key(FolderKey { user_id: -1, ..KEY }),
            key(FolderKey {
                mailbox_id: 0,
                ..KEY
            }),
            key(FolderKey { tag_id: 0, ..KEY }),
            Binding {
                generation: Generation(0),
                ..BINDING
            },
            Binding {
                uid_validity: 0,
                ..BINDING
            },
        ] {
            assert_eq!(binding.validate(), Err(AccessDenied));
        }
        for binding in [
            folder(Folder {
                tenant_id: 9,
                ..FOLDER
            }),
            key(FolderKey { user_id: 9, ..KEY }),
            key(FolderKey {
                mailbox_id: 9,
                ..KEY
            }),
            key(FolderKey { tag_id: 9, ..KEY }),
            Binding {
                generation: Generation(9),
                ..BINDING
            },
            Binding {
                uid_validity: 9,
                ..BINDING
            },
        ] {
            let mut g = guard();
            let foreign = Snapshot {
                binding,
                revoked: true,
                ..LIVE
            };
            assert_eq!(g.admit(foreign, Close, -1, || Ok(())), Err(AccessDenied));
            assert_eq!(g.admit(LIVE, Close, 0, || Ok(())), Ok(()));
            let held = Snapshot {
                legal_hold: true,
                ..LIVE
            };
            assert_eq!(g.admit(held, Close, 0, || Ok(())), Err(LegalHold));
            assert_eq!(g.admit(foreign, Close, -1, || Ok(())), Err(AccessDenied));
            assert_eq!(g.admit(LIVE, Close, 0, || Ok(())), Err(LegalHold));
        }
    }

    #[test]
    fn first_matching_fence_survives_invalid_inputs_and_later_clean_snapshots() {
        let bad = Snapshot {
            policy: Policy {
                max_ranges: 0,
                max_uids: usize::MAX,
            },
            read_only: true,
            deleted_count: None,
            grant: Grant::Active(&[]),
            ..LIVE
        };
        for (live, reason) in [
            (
                Snapshot {
                    legal_hold: true,
                    ..bad
                },
                LegalHold,
            ),
            (
                Snapshot {
                    immutable: true,
                    ..bad
                },
                Immutable,
            ),
            (
                Snapshot {
                    revoked: true,
                    ..bad
                },
                Revoked,
            ),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..bad
                },
                Revoked,
            ),
        ] {
            let mut g = guard();
            let denied = || Err(AccessDenied);
            assert_eq!(g.admit(live, UidExpunge("2:1"), -1, denied), Err(reason));
            assert_eq!(g.admit(bad, Close, -1, denied), Err(reason));
            let other = Snapshot {
                revoked: reason != Revoked,
                immutable: true,
                ..LIVE
            };
            assert_eq!(g.admit(other, Close, 0, || Ok(())), Err(reason));
            assert_eq!(g.admit(LIVE, UidExpunge("1"), 0, || Ok(())), Err(reason));
            assert_eq!(g.admit(LIVE, Close, 0, || Ok(())), Err(reason));
        }
    }

    #[test]
    fn both_commands_need_fresh_mutation_authority_and_explicit_expunge() {
        let stripped = evaluate(DelegateRole::Owner.grant(), "-e");
        let too_many = [Read, Expunge].repeat(6);
        for cmd in [Close, UidExpunge("1")] {
            let mut g = guard();
            for grant in [
                Grant::Active(&[Read, SetDeleted, DeleteMailbox, Administer]),
                Grant::Active(&[Expunge]),
                Grant::Active(&too_many),
                stripped.as_grant(),
            ] {
                let live = Snapshot { grant, ..LIVE };
                assert_eq!(g.admit(live, cmd, 0, || Ok(())), Err(AccessDenied));
            }
            let read_only = Snapshot {
                read_only: true,
                ..LIVE
            };
            assert_eq!(g.admit(read_only, cmd, 0, || Ok(())), Err(AccessDenied));
            assert_eq!(
                g.admit(LIVE, cmd, 0, || Err(AccessDenied)),
                Err(AccessDenied)
            );
            assert_eq!(g.admit(LIVE, cmd, -1, || Ok(())), Err(InvalidTime));
            assert_eq!(g.admit(LIVE, cmd, 0, || Ok(())), Ok(()));
        }
    }

    #[test]
    fn policy_limits_are_independent_and_never_clamped() {
        for (max_ranges, max_uids) in [
            (0, 1),
            (MAX_RANGES + 1, 1),
            (1, 0),
            (1, MAX_BATCH_UIDS + 1),
            (usize::MAX, usize::MAX),
        ] {
            let policy = Policy {
                max_ranges,
                max_uids,
            };
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(check(live, UidExpunge("1")), Err(InvalidPolicy));
            assert_eq!(check(live, Close), Err(InvalidPolicy));
        }
        let policy = Policy {
            max_ranges: MAX_RANGES,
            max_uids: MAX_BATCH_UIDS,
        };
        let live = Snapshot { policy, ..LIVE };
        assert_eq!(check(live, UidExpunge("1:4096")), Ok(()));
        assert_eq!(check(live, UidExpunge("1:4097")), Err(LimitExceeded));
        assert_eq!(check(LIVE, UidExpunge("1,2,3,4")), Err(LimitExceeded));
        assert_eq!(check(LIVE, UidExpunge("1:3,3,3")), Ok(()));
        assert_eq!(check(LIVE, UidExpunge("1:3,1:3")), Err(LimitExceeded));
        assert_eq!(check(LIVE, UidExpunge("1:4294967295")), Err(LimitExceeded));
        assert_eq!(check(LIVE, UidExpunge("4294967291:4294967295")), Ok(()));
        assert_eq!(
            check(LIVE, UidExpunge(&"1".repeat(MAX_LINE + 1))),
            Err(LimitExceeded)
        );
    }

    #[test]
    fn close_requires_a_complete_bounded_deleted_count() {
        let close = |deleted_count| {
            check(
                Snapshot {
                    deleted_count,
                    ..LIVE
                },
                Close,
            )
        };
        assert_eq!(close(None), Err(MissingCount));
        assert_eq!(close(Some(0)), Ok(()));
        assert_eq!(close(Some(5)), Ok(()));
        assert_eq!(close(Some(6)), Err(LimitExceeded));
        assert_eq!(close(Some(usize::MAX)), Err(LimitExceeded));
    }

    #[test]
    fn reject_the_entire_set_without_echoing_input() {
        for set in [
            "",
            "0",
            "01",
            "+1",
            "-1",
            "1:",
            ":1",
            "1:2:3",
            "1:0",
            "1,3:2",
            "1,",
            ",1",
            "1,,2",
            "1:*",
            "*",
            "4294967296",
            "1, 2",
            "1\r\n",
            "1\0",
            "1\u{115f}",
            "1\u{fe0f}",
            "1\u{e0100}",
            "1\u{202e}",
            "1,private",
        ] {
            assert_eq!(check(LIVE, UidExpunge(set)), Err(InvalidUidSet));
        }
        assert_eq!(
            format!("{:?}", check(LIVE, UidExpunge("private"))),
            "Err(InvalidUidSet)"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0000_0064),
            ..ProptestConfig::default()
        })]

        #[test]
        fn every_inclusive_span_is_charged_before_deduplication(
            spans in proptest::collection::vec((1u32..=128, 0u32..=15), 2..32),
        ) {
            let max_ranges = spans.len();
            let max_uids = spans.iter().map(|(_, d)| *d as usize + 1).sum();
            let set = spans.iter().map(|(a, d)| format!("{a}:{}", a + d))
                .collect::<Vec<_>>().join(",");
            let run = |max_ranges, max_uids| {
                let policy = Policy { max_ranges, max_uids };
                check(Snapshot { policy, ..LIVE }, UidExpunge(&set))
            };
            prop_assert_eq!(run(max_ranges, max_uids), Ok(()));
            prop_assert_eq!(run(max_ranges - 1, max_uids), Err(LimitExceeded));
            prop_assert_eq!(run(max_ranges, max_uids - 1), Err(LimitExceeded));
        }
    }
}

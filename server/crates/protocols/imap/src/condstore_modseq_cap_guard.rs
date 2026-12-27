//! RFC 7162 FETCH CHANGEDSINCE admission for one selection. Keep the guard
//! across commands and discard it on reselection. Serialize observation,
//! admission and delivery. Supply one complete, committed, authorized snapshot.
//! Report cancellation or an interrupted delivery as an abort before reuse.
//!
//! CHANGEDSINCE is a client watermark. It can lag HIGHESTMODSEQ, including
//! on a retry or when fetching different UID ranges. Track the two separately.
#![forbid(unsafe_code)]

pub use crate::condstore_sync_guard::MAX_TARGETS as MAX_ENTRIES;
pub use crate::fetch_body_budget_guard::MAX_WINDOW_BYTES as MAX_BYTES;
use crate::notify_event_guard::Folder;
use crate::qresync_plan::{Checkpoint, Fetch};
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
    pub max_entries: usize,
    pub max_bytes: u64,
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Error> {
        if !(1..=ceiling.max_entries).contains(&self.max_entries)
            || !(1..=ceiling.max_bytes).contains(&self.max_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

/// Trusted host evidence. Keep the original selection binding distinct
/// from the freshly observed UIDVALIDITY in the checkpoint.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub checkpoint: Checkpoint,
    pub revoked: bool,
    pub aborted: bool,
    pub eligible: bool,
    /// Current effective rights after applying negative rights.
    pub grant: Grant<'a>,
    pub policy: Policy,
}

#[derive(Clone, Copy)]
pub struct Entry {
    pub binding: Binding,
    pub fetch: Fetch,
    /// Trusted upper bound including all attributes, literals and framing.
    pub response_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub changed_since: u64,
    /// Resolved targets in folder order, before CHANGEDSINCE filtering.
    pub targets: &'a [Entry],
    /// Remaining wire cost including tagged completion.
    pub other_response_bytes: u64,
}

/// Fixed categories only. Map refusals to generic protocol failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    UidValidityChanged,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    InvalidModSeq,
    ModSeqRegression,
    InvalidSnapshot,
    EntryLimit,
    ByteLimit,
    Capacity,
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    last_now: i64,
    last_since: u64,
    highest_modseq: u64,
    terminal: Option<Error>,
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    binding: Binding,
) -> Result<(), Error> {
    let folder = binding.folder;
    if user.domain_id() != Some(folder.tenant_id)
        || user.user().get() != folder.key.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != folder.key.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().can_read()
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

impl Guard {
    /// Use the tenant-budgeted SELECT or EXAMINE and a trusted policy ceiling.
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        selected: &Selection,
        ceiling: Policy,
    ) -> Result<Self, Error> {
        let checkpoint = selected.checkpoint();
        let binding = Binding {
            folder: selected.folder(),
            generation: user.generation(),
            uid_validity: checkpoint.uid_validity,
        };
        require_direct_user(user, mailbox, binding)?;
        Self::bind_verified(binding, checkpoint.highest_modseq, ceiling)
    }

    fn bind_verified(
        binding: Binding,
        highest_modseq: u64,
        ceiling: Policy,
    ) -> Result<Self, Error> {
        let folder = binding.folder;
        if folder.tenant_id <= 0
            || folder.key.user_id <= 0
            || folder.key.mailbox_id <= 0
            || folder.key.tag_id <= 0
            || binding.generation == Generation(0)
            || binding.uid_validity == 0
        {
            return Err(Error::AccessDenied);
        }
        if !(1..=i64::MAX as u64).contains(&highest_modseq) {
            return Err(Error::InvalidModSeq);
        }
        ceiling.validate(Policy {
            max_entries: MAX_ENTRIES,
            max_bytes: MAX_BYTES,
        })?;
        Ok(Self {
            binding,
            ceiling,
            last_now: 0,
            last_since: 1,
            highest_modseq,
            terminal: None,
        })
    }

    /// Record terminal evidence even between commands. A foreign event
    /// cannot read or set a latch. Success alone grants no access.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.checkpoint.uid_validity != self.binding.uid_validity {
            Error::UidValidityChanged
        } else if live.revoked || matches!(live.grant, Grant::Revoked) {
            Error::Revoked
        } else if live.aborted {
            Error::Aborted
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Return all matches in (changed_since, highest_modseq] or no plan.
    pub fn changed_since(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
    ) -> Result<Vec<Fetch>, Error> {
        self.admit(live, request, now, || {
            require_direct_user(user, mailbox, live.binding)
        })
    }

    fn admit(
        &mut self,
        live: Snapshot<'_>,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<Vec<Fetch>, Error> {
        self.observe(live)?;
        authorize()?;
        let Grant::Active(rights) = live.grant else {
            return Err(Error::Revoked);
        };
        if !live.eligible
            || rights.len() > 11
            || !rights.contains(&Permission::Lookup)
            || !rights.contains(&Permission::Read)
        {
            return Err(Error::AccessDenied);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        live.policy.validate(self.ceiling)?;
        let highest = live.checkpoint.highest_modseq;
        let since = request.changed_since;
        if !(1..=i64::MAX as u64).contains(&highest) || !(1..=highest).contains(&since) {
            return Err(Error::InvalidModSeq);
        }
        if highest < self.highest_modseq || since < self.last_since {
            return Err(Error::ModSeqRegression);
        }

        let changed = live.collect_changes(request)?;
        self.last_now = now;
        self.last_since = since;
        self.highest_modseq = highest;
        Ok(changed)
    }
}

impl Snapshot<'_> {
    fn collect_changes(self, request: Request<'_>) -> Result<Vec<Fetch>, Error> {
        if request.targets.len() > MAX_ENTRIES {
            return Err(Error::EntryLimit);
        }
        if request.other_response_bytes == 0 {
            return Err(Error::InvalidSnapshot);
        }
        let mut remaining = self
            .policy
            .max_bytes
            .checked_sub(request.other_response_bytes)
            .ok_or(Error::ByteLimit)?;
        let mut changed = Vec::new();
        let (mut sequence, mut uid) = (0, 0);
        for entry in request.targets {
            if entry.binding != self.binding {
                return Err(Error::AccessDenied);
            }
            // Validate excluded rows too. Expunges can widen the UID gap.
            // A transaction may stamp multiple UIDs with the same MODSEQ.
            let row = entry.fetch;
            let gap = row
                .sequence
                .checked_sub(sequence)
                .ok_or(Error::InvalidSnapshot)?;
            if gap == 0 || row.uid.checked_sub(uid).ok_or(Error::InvalidSnapshot)? < gap {
                return Err(Error::InvalidSnapshot);
            }
            (sequence, uid) = (row.sequence, row.uid);
            if !(1..=self.checkpoint.highest_modseq).contains(&row.modseq) {
                return Err(Error::InvalidModSeq);
            }
            if row.modseq <= request.changed_since {
                continue;
            }
            if changed.len() >= self.policy.max_entries {
                return Err(Error::EntryLimit);
            }
            if entry.response_bytes == 0 {
                return Err(Error::InvalidSnapshot);
            }
            remaining = remaining
                .checked_sub(entry.response_bytes)
                .ok_or(Error::ByteLimit)?;
            changed.try_reserve(1).map_err(|_| Error::Capacity)?;
            changed.push(row);
        }
        Ok(changed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;
    use Error::*;
    use Permission::{Lookup, Read};

    const KEY: FolderKey = FolderKey {
        user_id: 2,
        mailbox_id: 3,
        tag_id: 4,
    };
    const BINDING: Binding = Binding {
        folder: Folder {
            tenant_id: 1,
            key: KEY,
        },
        generation: Generation(5),
        uid_validity: 6,
    };
    const POLICY: Policy = Policy {
        max_entries: 2,
        max_bytes: 100,
    };
    const LIVE: Snapshot<'static> = Snapshot {
        binding: BINDING,
        checkpoint: Checkpoint {
            uid_validity: 6,
            highest_modseq: 10,
        },
        revoked: false,
        aborted: false,
        eligible: true,
        grant: Grant::Active(&[Lookup, Read]),
        policy: POLICY,
    };
    const EMPTY: Request<'static> = Request {
        changed_since: 5,
        targets: &[],
        other_response_bytes: 20,
    };

    fn entry(sequence: u32, uid: u32, modseq: u64) -> Entry {
        Entry {
            binding: BINDING,
            fetch: Fetch {
                sequence,
                uid,
                modseq,
            },
            response_bytes: 40,
        }
    }

    fn guard() -> Guard {
        Guard::bind_verified(BINDING, 7, POLICY).unwrap()
    }

    #[test]
    fn invalid_selection_or_ceiling_cannot_bind() {
        for field in 0..6 {
            let mut binding = BINDING;
            match field {
                0 => binding.folder.tenant_id = 0,
                1 => binding.folder.key.user_id = -1,
                2 => binding.folder.key.mailbox_id = 0,
                3 => binding.folder.key.tag_id = 0,
                4 => binding.generation = Generation(0),
                _ => binding.uid_validity = 0,
            }
            assert_eq!(
                Guard::bind_verified(binding, 1, POLICY).err(),
                Some(AccessDenied)
            );
        }
        for highest in [0, i64::MAX as u64 + 1, u64::MAX] {
            assert_eq!(
                Guard::bind_verified(BINDING, highest, POLICY).err(),
                Some(InvalidModSeq)
            );
        }
        for policy in [
            Policy {
                max_entries: 0,
                ..POLICY
            },
            Policy {
                max_entries: MAX_ENTRIES + 1,
                ..POLICY
            },
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_bytes: MAX_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                Guard::bind_verified(BINDING, 1, policy).err(),
                Some(InvalidPolicy)
            );
        }
    }

    #[test]
    fn foreign_evidence_cannot_install_or_read_a_latch() {
        for field in 0..6 {
            let mut foreign = Snapshot {
                revoked: true,
                ..LIVE
            };
            match field {
                0 => foreign.binding.folder.tenant_id = 9,
                1 => foreign.binding.folder.key.user_id = 9,
                2 => foreign.binding.folder.key.mailbox_id = 9,
                3 => foreign.binding.folder.key.tag_id = 9,
                4 => foreign.binding.generation = Generation(9),
                _ => foreign.binding.uid_validity = 9,
            }
            let mut guard = guard();
            assert_eq!(guard.observe(foreign), Err(AccessDenied));
            assert_eq!(guard.observe(LIVE), Ok(()));
            assert_eq!(
                guard.observe(Snapshot {
                    aborted: true,
                    ..LIVE
                }),
                Err(Aborted)
            );
            assert_eq!(guard.observe(foreign), Err(AccessDenied));
            assert_eq!(guard.observe(LIVE), Err(Aborted));
        }
    }

    #[test]
    fn matching_terminal_evidence_precedes_authorization_clock_policy_and_input() {
        for (evidence, reason) in [
            (
                Snapshot {
                    checkpoint: Checkpoint {
                        uid_validity: 0,
                        ..LIVE.checkpoint
                    },
                    ..LIVE
                },
                UidValidityChanged,
            ),
            (
                Snapshot {
                    checkpoint: Checkpoint {
                        uid_validity: 7,
                        ..LIVE.checkpoint
                    },
                    revoked: true,
                    aborted: true,
                    ..LIVE
                },
                UidValidityChanged,
            ),
            (
                Snapshot {
                    revoked: true,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    grant: Grant::Revoked,
                    ..LIVE
                },
                Revoked,
            ),
            (
                Snapshot {
                    aborted: true,
                    ..LIVE
                },
                Aborted,
            ),
        ] {
            let mut guard = guard();
            let bad = Snapshot {
                eligible: false,
                policy: Policy {
                    max_bytes: 0,
                    ..POLICY
                },
                ..evidence
            };
            let invalid = Request {
                changed_since: 0,
                ..EMPTY
            };
            assert_eq!(
                guard.admit(bad, invalid, -1, || panic!("authorization ran")),
                Err(reason)
            );
            assert_eq!(
                guard.admit(LIVE, EMPTY, i64::MAX, || Err(AccessDenied)),
                Err(reason)
            );
            assert_eq!(guard.admit(LIVE, EMPTY, 0, || Ok(())), Err(reason));
            assert_eq!(
                guard.observe(Snapshot {
                    revoked: true,
                    ..LIVE
                }),
                Err(reason)
            );
        }
    }

    #[test]
    fn transient_denials_and_invalid_policies_leave_clock_and_cursors_untouched() {
        let mut guard = guard();
        assert_eq!(
            guard.admit(LIVE, EMPTY, 100, || Err(AccessDenied)),
            Err(AccessDenied)
        );
        for live in [
            Snapshot {
                eligible: false,
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Lookup]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[Read]),
                ..LIVE
            },
            Snapshot {
                grant: Grant::Active(&[
                    Lookup, Read, Read, Read, Read, Read, Read, Read, Read, Read, Read, Read,
                ]),
                ..LIVE
            },
        ] {
            assert_eq!(guard.admit(live, EMPTY, 100, || Ok(())), Err(AccessDenied));
        }
        for policy in [
            Policy {
                max_entries: 0,
                ..POLICY
            },
            Policy {
                max_entries: 3,
                ..POLICY
            },
            Policy {
                max_bytes: 0,
                ..POLICY
            },
            Policy {
                max_bytes: 101,
                ..POLICY
            },
            Policy {
                max_bytes: u64::MAX,
                ..POLICY
            },
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(guard.admit(live, EMPTY, 100, || Ok(())), Err(InvalidPolicy));
        }
        for now in [-1, i64::MAX] {
            assert_eq!(guard.admit(LIVE, EMPTY, now, || Ok(())), Err(InvalidTime));
        }
        assert_eq!(
            (guard.last_now, guard.last_since, guard.highest_modseq),
            (0, 1, 7)
        );
        assert_eq!(guard.admit(LIVE, EMPTY, 0, || Ok(())), Ok(vec![]));
    }

    #[test]
    fn client_and_mailbox_watermarks_are_independently_monotonic_even_on_empty_results() {
        let mut guard = guard();
        let mut check = |since, highest_modseq, now| {
            let live = Snapshot {
                checkpoint: Checkpoint {
                    highest_modseq,
                    ..LIVE.checkpoint
                },
                ..LIVE
            };
            guard.admit(
                live,
                Request {
                    changed_since: since,
                    ..EMPTY
                },
                now,
                || Ok(()),
            )
        };
        assert_eq!(check(1, 6, 1), Err(ModSeqRegression));
        assert_eq!(check(5, 10, 1), Ok(vec![]));
        assert_eq!(check(5, 10, 1), Ok(vec![]));
        assert_eq!(check(5, 10, 0), Err(InvalidTime));
        assert_eq!(check(4, 11, 100), Err(ModSeqRegression));
        assert_eq!(check(6, 9, 100), Err(ModSeqRegression));
        for (since, highest) in [(0, 10), (11, 10), (6, 0), (6, u64::MAX)] {
            assert_eq!(check(since, highest, 100), Err(InvalidModSeq));
        }
        assert_eq!(check(6, 10, 2), Ok(vec![]));
        assert_eq!(check(i64::MAX as u64, i64::MAX as u64, 2), Ok(vec![]));
    }

    #[test]
    fn only_matches_consume_budget_and_equality_is_excluded() {
        let mut guard = guard();
        let rows = [entry(1, 3, 5), entry(2, 7, 10), entry(4, 9, 6)];
        let request = Request {
            targets: &rows,
            ..EMPTY
        };
        assert_eq!(
            guard.admit(LIVE, request, 1, || Ok(())),
            Ok(vec![rows[1].fetch, rows[2].fetch])
        );
        let retry = Request {
            changed_since: 10,
            ..request
        };
        assert_eq!(guard.admit(LIVE, retry, 1, || Ok(())), Ok(vec![]));
    }

    #[test]
    fn no_truncation_or_partial_state_on_count_byte_or_overflow_failure() {
        let mut guard = guard();
        let rows = [entry(1, 1, 6), entry(2, 2, 6)];
        let request = Request {
            targets: &rows,
            ..EMPTY
        };
        for (policy, error) in [
            (
                Policy {
                    max_entries: 1,
                    ..POLICY
                },
                EntryLimit,
            ),
            (
                Policy {
                    max_bytes: 99,
                    ..POLICY
                },
                ByteLimit,
            ),
        ] {
            assert_eq!(
                guard.admit(Snapshot { policy, ..LIVE }, request, 100, || Ok(())),
                Err(error)
            );
        }
        let huge = vec![entry(1, 1, 1); MAX_ENTRIES + 1];
        assert_eq!(
            guard.admit(
                LIVE,
                Request {
                    targets: &huge,
                    ..EMPTY
                },
                100,
                || Ok(())
            ),
            Err(EntryLimit)
        );
        for (bytes, error) in [(0, InvalidSnapshot), (u64::MAX, ByteLimit)] {
            let mut bad = rows;
            bad[1].response_bytes = bytes;
            assert_eq!(
                guard.admit(
                    LIVE,
                    Request {
                        targets: &bad,
                        ..EMPTY
                    },
                    100,
                    || Ok(())
                ),
                Err(error)
            );
            assert_eq!(
                guard.admit(
                    LIVE,
                    Request {
                        other_response_bytes: bytes,
                        ..EMPTY
                    },
                    100,
                    || Ok(())
                ),
                Err(error)
            );
        }
        assert_eq!(
            (guard.last_now, guard.last_since, guard.highest_modseq),
            (0, 1, 7)
        );
        assert_eq!(
            guard.admit(LIVE, request, 0, || Ok(())),
            Ok(vec![rows[0].fetch, rows[1].fetch])
        );
    }

    #[test]
    fn invalid_late_rows_reject_the_entire_result_even_when_filtered() {
        let mut guard = guard();
        let mut foreign = entry(2, 4, 5);
        foreign.binding.generation = Generation(8);
        for (last, error) in [
            (foreign, AccessDenied),
            (entry(2, 4, 0), InvalidModSeq),
            (entry(2, 4, 11), InvalidModSeq),
            (entry(2, 3, 5), InvalidSnapshot),
            (entry(1, 4, 5), InvalidSnapshot),
            (entry(3, 4, 5), InvalidSnapshot),
            (entry(2, 0, 5), InvalidSnapshot),
        ] {
            let rows = [entry(1, 3, 6), last];
            let request = Request {
                targets: &rows,
                ..EMPTY
            };
            assert_eq!(guard.admit(LIVE, request, 100, || Ok(())), Err(error));
        }
        assert_eq!(guard.admit(LIVE, EMPTY, 1, || Ok(())), Ok(vec![]));
    }
}

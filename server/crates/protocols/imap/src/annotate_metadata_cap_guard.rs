//! RFC 5464 preflight for a complete batch of decoded mailbox entries.
//! Keep one guard per authenticated mailbox generation. Serialize observation,
//! admission and execution under the same snapshot. Resolve private owners
//! from the session and apply SET (including NIL deletions) atomically.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::metadata_annot_guard as metadata;
pub use crate::metadata_annot_guard::{Entry, Operation, MAX_ENTRIES};
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;

pub const MAX_KEY_BYTES: u64 = metadata::MAX_NAME_BYTES as u64;
pub const MAX_VALUE_BYTES: u64 = metadata::MAX_VALUE_BYTES as u64;
pub const MAX_TOTAL_BYTES: u64 = metadata::MAX_TOTAL_BYTES as u64;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub user_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub max_entries: usize,
    pub max_key_bytes: u64,
    pub max_value_bytes: u64,
    /// All decoded keys and values together, including keys of NIL deletions.
    pub max_total_bytes: u64,
}

impl Policy {
    pub const MAX: Self = Self {
        max_entries: MAX_ENTRIES,
        max_key_bytes: MAX_KEY_BYTES,
        max_value_bytes: MAX_VALUE_BYTES,
        max_total_bytes: MAX_TOTAL_BYTES,
    };

    fn validate(self, ceiling: Self) -> Result<(), Error> {
        if !(1..=ceiling.max_entries).contains(&self.max_entries)
            || !(1..=ceiling.max_key_bytes).contains(&self.max_key_bytes)
            || !(1..=ceiling.max_value_bytes).contains(&self.max_value_bytes)
            || !(1..=ceiling.max_total_bytes).contains(&self.max_total_bytes)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }
}

/// Additional namespace restrictions on the effective mailbox rights.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Access {
    Denied,
    ReadOnly,
    ReadWrite,
}

/// Trusted, fresh host evidence. Deny unresolved namespaces and withhold
/// write access on read-only selections. Apply negative rights before use.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub revoked: bool,
    pub aborted: bool,
    pub eligible: bool,
    pub rights: &'a EffectiveRights,
    pub private: Access,
    pub shared: Access,
    pub policy: Policy,
}

/// Fixed diagnostics only. Map denials to generic protocol failures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    Revoked,
    Aborted,
    InvalidTime,
    InvalidPolicy,
    EntryLimit,
    KeyLimit,
    ValueLimit,
    TotalLimit,
    InvalidKey,
    DuplicateKey,
    InvalidValue,
    UnexpectedValue,
}

pub struct Guard {
    binding: Binding,
    ceiling: Policy,
    terminal: Option<Error>,
    last_now: i64,
}

fn require_direct_user(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    binding: Binding,
    operation: Operation,
) -> Result<(), Error> {
    if user.domain_id() != Some(binding.tenant_id)
        || user.user().get() != binding.user_id
        || user.generation() != binding.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != binding.mailbox_id
        || mailbox.generation() != binding.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
        || !mailbox.authority().can_read()
        || (operation == Operation::Set && !mailbox.authority().can_mutate())
    {
        return Err(Error::AccessDenied);
    }
    Ok(())
}

impl Guard {
    pub fn new(
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        binding: Binding,
        ceiling: Policy,
    ) -> Result<Self, Error> {
        require_direct_user(user, mailbox, binding, Operation::Get)?;
        Self::bind_verified(binding, ceiling)
    }

    fn bind_verified(binding: Binding, ceiling: Policy) -> Result<Self, Error> {
        if binding.tenant_id <= 0
            || binding.mailbox_id <= 0
            || binding.user_id <= 0
            || binding.generation == Generation(0)
        {
            return Err(Error::AccessDenied);
        }
        ceiling.validate(Policy::MAX)?;
        Ok(Self {
            binding,
            ceiling,
            terminal: None,
            last_now: 0,
        })
    }

    /// Also deliver lifecycle changes between commands. Foreign evidence
    /// cannot inspect or change the first terminal reason.
    pub fn observe(&mut self, live: Snapshot<'_>) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::AccessDenied);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = if live.revoked || matches!(live.rights.as_grant(), Grant::Revoked) {
            Error::Revoked
        } else if live.aborted {
            Error::Aborted
        } else {
            return Ok(());
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Recheck both sealed principals on every command. Only the exact
    /// submitted batch is authorized, and only on complete success.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        mailbox: &MailboxPrincipal,
        live: Snapshot<'_>,
        operation: Operation,
        entries: &[Entry<'_>],
        now: i64,
    ) -> Result<(), Error> {
        self.admit(live, operation, entries, now, || {
            require_direct_user(user, mailbox, live.binding, operation)
        })
    }

    fn admit(
        &mut self,
        live: Snapshot<'_>,
        operation: Operation,
        entries: &[Entry<'_>],
        now: i64,
        authorize: impl FnOnce() -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.observe(live)?;
        authorize()?;
        if !live.eligible
            || !live.rights.allows(Permission::Lookup)
            || (operation == Operation::Set && !live.rights.allows(Permission::WriteFlags))
        {
            return Err(Error::AccessDenied);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidTime);
        }
        live.policy.validate(self.ceiling)?;
        live.validate_entries(operation, entries)?;
        self.last_now = now;
        Ok(())
    }
}

impl Snapshot<'_> {
    fn validate_entries(self, operation: Operation, entries: &[Entry<'_>]) -> Result<(), Error> {
        if entries.is_empty() || entries.len() > self.policy.max_entries {
            return Err(Error::EntryLimit);
        }
        let mut total = 0u64;
        for (index, entry) in entries.iter().enumerate() {
            let key_bytes = u64::try_from(entry.name.len()).map_err(|_| Error::KeyLimit)?;
            if key_bytes > self.policy.max_key_bytes {
                return Err(Error::KeyLimit);
            }
            self.check_key(operation, entry)?;
            // At most 64 bounded ASCII keys. Compare in place without
            // allocating normalized names or retaining user data.
            if entries
                .iter()
                .take(index)
                .any(|prior| prior.name.eq_ignore_ascii_case(entry.name))
            {
                return Err(Error::DuplicateKey);
            }
            if operation == Operation::Get && entry.value.is_some() {
                return Err(Error::UnexpectedValue);
            }
            let value = entry.value.unwrap_or_default();
            let value_bytes = u64::try_from(value.len()).map_err(|_| Error::ValueLimit)?;
            if value_bytes > self.policy.max_value_bytes {
                return Err(Error::ValueLimit);
            }
            total = total
                .checked_add(key_bytes)
                .and_then(|n| n.checked_add(value_bytes))
                .filter(|&n| n <= self.policy.max_total_bytes)
                .ok_or(Error::TotalLimit)?;
            if value.chars().any(forbidden) {
                return Err(Error::InvalidValue);
            }
        }
        Ok(())
    }

    fn check_key(self, operation: Operation, entry: &Entry<'_>) -> Result<(), Error> {
        let (path, owner, access) = if let Some(path) = entry.name.strip_prefix("/private/") {
            (path, Some(self.binding.user_id), self.private)
        } else if let Some(path) = entry.name.strip_prefix("/shared/") {
            (path, None, self.shared)
        } else {
            return Err(Error::InvalidKey);
        };
        if owner != entry.private_user_id
            || access == Access::Denied
            || (operation == Operation::Set && access != Access::ReadWrite)
        {
            return Err(Error::AccessDenied);
        }
        // Literal components only. Permit dotted vendor names, never
        // traversal, escapes, wildcards or ambiguous separators.
        if path.contains("..")
            || path.split('/').any(|part| {
                matches!(part, "" | ".")
                    || !part
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
            })
        {
            return Err(Error::InvalidKey);
        }
        Ok(())
    }
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use Error::*;
    use Operation::{Get, Set};

    const BINDING: Binding = Binding {
        tenant_id: 1,
        mailbox_id: 2,
        user_id: 3,
        generation: Generation(4),
    };
    const PRIVATE: Entry<'static> = Entry {
        name: "/private/comment",
        private_user_id: Some(BINDING.user_id),
        value: None,
    };
    const SHARED: Entry<'static> = Entry {
        name: "/shared/comment",
        private_user_id: None,
        value: None,
    };

    fn live(rights: &EffectiveRights) -> Snapshot<'_> {
        Snapshot {
            binding: BINDING,
            revoked: false,
            aborted: false,
            eligible: true,
            rights,
            private: Access::ReadWrite,
            shared: Access::ReadWrite,
            policy: Policy::MAX,
        }
    }

    fn check(live: Snapshot<'_>, op: Operation, entries: &[Entry<'_>]) -> Result<(), Error> {
        Guard::bind_verified(BINDING, Policy::MAX)?.admit(live, op, entries, 0, || Ok(()))
    }

    #[test]
    fn invalid_and_foreign_bindings_cannot_create_read_or_set_latches() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let mut event = live(&rights);
        event.revoked = true;
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                mailbox_id: -1,
                ..BINDING
            },
            Binding {
                user_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                Guard::bind_verified(binding, Policy::MAX).err(),
                Some(AccessDenied)
            );
        }
        for binding in [
            Binding {
                tenant_id: 9,
                ..BINDING
            },
            Binding {
                mailbox_id: 9,
                ..BINDING
            },
            Binding {
                user_id: 9,
                ..BINDING
            },
            Binding {
                generation: Generation(9),
                ..BINDING
            },
        ] {
            let mut guard = Guard::bind_verified(BINDING, Policy::MAX)?;
            let foreign = Snapshot { binding, ..event };
            assert_eq!(guard.observe(foreign), Err(AccessDenied));
            guard.observe(live(&rights))?;
            assert_eq!(guard.observe(event), Err(Revoked));
            assert_eq!(guard.observe(foreign), Err(AccessDenied));
        }
        Ok(())
    }

    #[test]
    fn first_terminal_event_precedes_authorization_time_policy_and_payload() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let removed = evaluate(Grant::Revoked, "");
        let fresh = live(&rights);
        for (mut event, reason) in [
            (
                Snapshot {
                    aborted: true,
                    ..fresh
                },
                Aborted,
            ),
            (
                Snapshot {
                    revoked: true,
                    aborted: true,
                    ..fresh
                },
                Revoked,
            ),
            (live(&removed), Revoked),
        ] {
            let mut guard = Guard::bind_verified(BINDING, Policy::MAX)?;
            event.policy.max_entries = 0;
            event.eligible = false;
            assert_eq!(
                guard.admit(event, Set, &[], -1, || Err(AccessDenied)),
                Err(reason)
            );
            assert_eq!(guard.observe(live(&removed)), Err(reason));
            for now in [i64::MAX, -1, 0] {
                assert_eq!(
                    guard.admit(fresh, Get, &[PRIVATE], now, || Ok(())),
                    Err(reason)
                );
            }
        }
        Ok(())
    }

    #[test]
    fn invalid_limits_and_failed_commands_never_advance_the_clock() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let mut live = live(&rights);
        let ceiling = Policy {
            max_entries: 2,
            max_key_bytes: 32,
            max_value_bytes: 12,
            max_total_bytes: 64,
        };
        let mut guard = Guard::bind_verified(BINDING, ceiling)?;
        live.policy = ceiling;
        guard.admit(live, Get, &[PRIVATE], 5, || Ok(()))?;
        for base in [Policy::MAX, ceiling] {
            for policy in [
                Policy {
                    max_entries: 0,
                    ..base
                },
                Policy {
                    max_entries: base.max_entries + 1,
                    ..base
                },
                Policy {
                    max_key_bytes: 0,
                    ..base
                },
                Policy {
                    max_key_bytes: base.max_key_bytes + 1,
                    ..base
                },
                Policy {
                    max_value_bytes: 0,
                    ..base
                },
                Policy {
                    max_value_bytes: base.max_value_bytes + 1,
                    ..base
                },
                Policy {
                    max_total_bytes: 0,
                    ..base
                },
                Policy {
                    max_total_bytes: base.max_total_bytes + 1,
                    ..base
                },
            ] {
                if base.max_entries == MAX_ENTRIES {
                    assert_eq!(
                        Guard::bind_verified(BINDING, policy).err(),
                        Some(InvalidPolicy)
                    );
                }
                let bad = Snapshot { policy, ..live };
                assert_eq!(
                    guard.admit(bad, Set, &[PRIVATE], 99, || Ok(())),
                    Err(InvalidPolicy)
                );
            }
        }
        for now in [-1, 4, i64::MAX] {
            assert_eq!(
                guard.admit(live, Set, &[PRIVATE], now, || Ok(())),
                Err(InvalidTime)
            );
        }
        assert_eq!(guard.admit(live, Get, &[], 99, || Ok(())), Err(EntryLimit));
        assert_eq!(
            guard.admit(live, Get, &[SHARED], 99, || Err(AccessDenied)),
            Err(AccessDenied)
        );
        guard.admit(live, Set, &[SHARED], 5, || Ok(()))
    }

    #[test]
    fn namespace_and_mailbox_rights_intersect_even_for_deletions() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let no_write = evaluate(DelegateRole::Owner.grant(), "-w");
        let no_lookup = evaluate(DelegateRole::Owner.grant(), "-l");
        let both = [PRIVATE, SHARED];
        assert_eq!(check(live(&no_write), Get, &both), Ok(()));
        assert_eq!(check(live(&no_write), Set, &both), Err(AccessDenied));
        for op in [Get, Set] {
            assert_eq!(check(live(&rights), op, &both), Ok(()));
            assert_eq!(check(live(&no_lookup), op, &both), Err(AccessDenied));
            let mut snapshot = live(&rights);
            snapshot.eligible = false;
            assert_eq!(check(snapshot, op, &both), Err(AccessDenied));
            for entry in [
                Entry {
                    private_user_id: None,
                    ..PRIVATE
                },
                Entry {
                    private_user_id: Some(4),
                    ..PRIVATE
                },
                Entry {
                    private_user_id: Some(3),
                    ..SHARED
                },
            ] {
                assert_eq!(check(live(&rights), op, &[entry]), Err(AccessDenied));
            }
        }
        for (restricted, allowed) in [(PRIVATE, SHARED), (SHARED, PRIVATE)] {
            for access in [Access::Denied, Access::ReadOnly] {
                let mut snapshot = live(&rights);
                if restricted.private_user_id.is_some() {
                    snapshot.private = access;
                } else {
                    snapshot.shared = access;
                }
                assert_eq!(check(snapshot, Set, &[allowed]), Ok(()));
                let read = if access == Access::ReadOnly {
                    Ok(())
                } else {
                    Err(AccessDenied)
                };
                assert_eq!(check(snapshot, Get, &both), read);
                for value in [None, Some("new")] {
                    let batch = [
                        allowed,
                        Entry {
                            value,
                            ..restricted
                        },
                    ];
                    assert_eq!(check(snapshot, Set, &batch), Err(AccessDenied));
                }
            }
        }
    }

    #[test]
    fn count_and_utf8_byte_limits_are_inclusive_and_charge_nil_keys() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let mut snapshot = live(&rights);
        snapshot.policy = Policy {
            max_entries: 2,
            max_key_bytes: 16,
            max_value_bytes: 4,
            max_total_bytes: 35,
        };
        let text = Entry {
            value: Some("éé"),
            ..PRIVATE
        };
        assert_eq!(check(snapshot, Set, &[text, SHARED]), Ok(()));
        assert_eq!(check(snapshot, Set, &[]), Err(EntryLimit));
        assert_eq!(
            check(snapshot, Set, &[text, SHARED, PRIVATE]),
            Err(EntryLimit)
        );
        assert_eq!(check(snapshot, Get, &[text]), Err(UnexpectedValue));
        let empty = Entry {
            value: Some(""),
            ..PRIVATE
        };
        assert_eq!(check(snapshot, Set, &[empty]), Ok(()));
        assert_eq!(check(snapshot, Get, &[empty]), Err(UnexpectedValue));
        snapshot.policy.max_total_bytes = 34;
        assert_eq!(check(snapshot, Set, &[text, SHARED]), Err(TotalLimit));
        snapshot.policy.max_value_bytes = 3;
        assert_eq!(check(snapshot, Set, &[text]), Err(ValueLimit));
        snapshot.policy.max_key_bytes = 15;
        assert_eq!(check(snapshot, Get, &[PRIVATE]), Err(KeyLimit));
    }

    #[test]
    fn only_literal_distinct_keys_are_allowed() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let snapshot = live(&rights);
        for name in [
            "/shared",
            "/shared/",
            "/Shared/x",
            "/server/x",
            "/sharedX/a",
            "/shared//x",
            "/shared/x/",
            "/shared/./x",
            "/shared/a/../x",
            "/shared/a..b",
            "/shared/a b",
            "/shared/%2f",
            "/shared/*",
            "/shared/a\\b",
        ] {
            assert_eq!(
                check(snapshot, Set, &[Entry { name, ..SHARED }]),
                Err(InvalidKey)
            );
        }
        let vendor = Entry {
            name: "/shared/vendor/example.org/a-b_1",
            ..SHARED
        };
        for op in [Get, Set] {
            assert_eq!(check(snapshot, op, &[SHARED, vendor]), Ok(()));
            for name in [SHARED.name, "/shared/Comment"] {
                let duplicate = Entry { name, ..SHARED };
                assert_eq!(
                    check(snapshot, op, &[SHARED, vendor, duplicate]),
                    Err(DuplicateKey)
                );
            }
        }
    }

    #[test]
    fn controls_and_invisibles_in_either_field_fail_without_echoing_input() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let snapshot = live(&rights);
        let valid = Entry {
            value: Some("résumé 文"),
            ..PRIVATE
        };
        assert_eq!(check(snapshot, Set, &[valid]), Ok(()));
        for c in [
            '\0',
            '\t',
            '\n',
            '\r',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200d}',
            '\u{200f}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{2800}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e007f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let key = format!("/shared/example{c}key");
            let value = format!("example{c}value");
            let bad_key = Entry {
                name: &key,
                ..SHARED
            };
            let bad_value = Entry {
                value: Some(&value),
                ..SHARED
            };
            assert_eq!(check(snapshot, Set, &[valid, bad_key]), Err(InvalidKey));
            let result = check(snapshot, Set, &[valid, bad_value]);
            assert_eq!(result, Err(InvalidValue));
            assert_eq!(format!("{result:?}"), "Err(InvalidValue)");
        }
    }
}

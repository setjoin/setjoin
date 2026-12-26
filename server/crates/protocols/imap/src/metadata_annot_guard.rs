//! Validate one decoded batch of exact RFC 5464 mailbox entries. The host
//! supplies the authenticated user, current effective rights for that user
//! and mailbox, and private ownership from the same trusted snapshot.
//! Validate the whole batch before reading or applying any entry.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
use crate::shared_namespace::Permission;
use std::collections::BTreeSet;

pub const MAX_ENTRIES: usize = 64;
pub const MAX_NAME_BYTES: usize = 255;
pub const MAX_VALUE_BYTES: usize = 4096;
/// Sum of decoded name and value bytes, including names of NIL deletions.
pub const MAX_TOTAL_BYTES: usize = 65_536;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation {
    Get,
    Set,
}

#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub name: &'a str,
    /// None for shared entries. Resolve private keys from session identity,
    /// never from a path component or a client-supplied identifier.
    pub private_user_id: Option<i64>,
    /// GET takes no value. On SET, None deletes and Some("") stores empty text.
    pub value: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    InvalidCount,
    InvalidName,
    DuplicateName,
    UnexpectedValue,
    InvalidValue,
    ValueTooLarge,
    TotalTooLarge,
}

fn validate_name(user_id: i64, entry: Entry<'_>) -> Result<(), Error> {
    if entry.name.len() > MAX_NAME_BYTES {
        return Err(Error::InvalidName);
    }
    let (path, owner) = if let Some(path) = entry.name.strip_prefix("/shared/") {
        (path, None)
    } else if let Some(path) = entry.name.strip_prefix("/private/") {
        (path, Some(user_id))
    } else {
        return Err(Error::InvalidName);
    };
    if entry.private_user_id != owner {
        return Err(Error::AccessDenied);
    }
    // Accept only literal ASCII components, including dotted vendor names.
    // Never normalize separators, dot segments, escapes or wildcard patterns.
    for part in path.split('/') {
        if matches!(part, "" | "." | "..")
            || !part
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(Error::InvalidName);
        }
    }
    Ok(())
}

/// Require lookup (`l`) for both operations and write (`w`) for every SET,
/// including private updates and NIL deletions. Re-evaluate rights for each
/// command with [`crate::acl_rights_matrix::evaluate`].
pub fn validate(
    user_id: i64,
    rights: &EffectiveRights,
    operation: Operation,
    entries: &[Entry<'_>],
) -> Result<(), Error> {
    if user_id <= 0
        || !rights.allows(Permission::Lookup)
        || (operation == Operation::Set && !rights.allows(Permission::WriteFlags))
    {
        return Err(Error::AccessDenied);
    }
    if !(1..=MAX_ENTRIES).contains(&entries.len()) {
        return Err(Error::InvalidCount);
    }

    let mut names = BTreeSet::new();
    let mut total = 0usize;
    for &entry in entries {
        validate_name(user_id, entry)?;
        if !names.insert(entry.name.to_ascii_lowercase()) {
            return Err(Error::DuplicateName);
        }
        if operation == Operation::Get && entry.value.is_some() {
            return Err(Error::UnexpectedValue);
        }
        let value = entry.value.unwrap_or_default();
        if value.len() > MAX_VALUE_BYTES {
            return Err(Error::ValueTooLarge);
        }
        total = total
            .checked_add(entry.name.len())
            .and_then(|n| n.checked_add(value.len()))
            .filter(|&n| n <= MAX_TOTAL_BYTES)
            .ok_or(Error::TotalTooLarge)?;
        if value.chars().any(char::is_control) {
            return Err(Error::InvalidValue);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{Error::*, Operation::*, *};
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::shared_namespace::{Grant, Permission::*};

    const USER: i64 = 7;
    const SHARED: Entry<'_> = Entry {
        name: "/shared/comment",
        private_user_id: None,
        value: None,
    };
    const PRIVATE: Entry<'_> = Entry {
        name: "/private/vendor/example.org/mail-color_1",
        private_user_id: Some(USER),
        value: None,
    };

    fn writer() -> EffectiveRights {
        evaluate(Grant::Active(&[Lookup, WriteFlags]), "")
    }

    #[test]
    fn lookup_allows_reads_but_only_lookup_and_write_allow_changes() {
        let entries = [SHARED, PRIVATE];
        let lookup = evaluate(Grant::Active(&[Lookup]), "");
        assert_eq!(validate(USER, &lookup, Get, &entries), Ok(()));
        for rights in [
            lookup,
            evaluate(DelegateRole::Reviewer.grant(), ""),
            evaluate(DelegateRole::Owner.grant(), "-w"),
        ] {
            for entry in entries {
                for value in [None, Some("new")] {
                    assert_eq!(
                        validate(USER, &rights, Set, &[Entry { value, ..entry }]),
                        Err(AccessDenied)
                    );
                }
            }
        }
        assert_eq!(validate(USER, &writer(), Set, &entries), Ok(()));
    }

    #[test]
    fn missing_lookup_or_invalid_identity_denies_both_operations() {
        for op in [Get, Set] {
            for rights in [
                evaluate(Grant::Revoked, ""),
                evaluate(Grant::Active(&[WriteFlags, Administer]), ""),
                evaluate(DelegateRole::Owner.grant(), "-l"),
                evaluate(DelegateRole::Owner.grant(), "-?"),
            ] {
                assert_eq!(validate(USER, &rights, op, &[SHARED]), Err(AccessDenied));
            }
            for user in [0, -1] {
                assert_eq!(validate(user, &writer(), op, &[SHARED]), Err(AccessDenied));
            }
        }
    }

    #[test]
    fn even_admins_cannot_mix_private_owners_or_relabel_entries() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        for op in [Get, Set] {
            for private_user_id in [None, Some(0), Some(8)] {
                let other = Entry {
                    private_user_id,
                    ..PRIVATE
                };
                assert_eq!(
                    validate(USER, &rights, op, &[SHARED, other]),
                    Err(AccessDenied)
                );
            }
            let mislabeled = Entry {
                private_user_id: Some(USER),
                ..SHARED
            };
            assert_eq!(
                validate(USER, &rights, op, &[mislabeled]),
                Err(AccessDenied)
            );
        }
    }

    #[test]
    fn only_exact_names_under_the_two_roots_are_accepted() {
        for name in [
            "",
            "shared/comment",
            "/server/comment",
            "/Shared/comment",
            "/sharedX/comment",
            "/private-other/comment",
            "/private",
            "/shared",
            "/shared/",
            "/shared//comment",
            "/shared/a/",
            "/shared/./comment",
            "/shared/a/../private/comment",
            "/shared/a b",
            "/shared/a\\b",
            "/shared/\"quoted\"",
            "/shared/*",
            "/shared/%2f",
            "/shared/é",
            "/shared/a\r\nb",
            "/shared/a\0b",
            "/shared/\u{7f}",
        ] {
            let entry = Entry { name, ..SHARED };
            assert_eq!(
                validate(USER, &writer(), Get, &[entry]),
                Err(InvalidName),
                "{name:?}"
            );
        }
        let name = format!(
            "/private/{}",
            "a".repeat(MAX_NAME_BYTES - "/private/".len())
        );
        let entry = Entry {
            name: &name,
            ..PRIVATE
        };
        assert_eq!(validate(USER, &writer(), Get, &[entry]), Ok(()));
        let longer = format!("{name}a");
        let entry = Entry {
            name: &longer,
            ..PRIVATE
        };
        assert_eq!(validate(USER, &writer(), Get, &[entry]), Err(InvalidName));
    }

    #[test]
    fn duplicate_names_ignore_ascii_case_within_each_namespace() {
        let mixed = Entry {
            name: "/shared/Comment",
            ..SHARED
        };
        let private = Entry {
            name: "/private/comment",
            ..PRIVATE
        };
        let vendor = Entry {
            name: "/private/vendor/EXAMPLE.org/Mail-Color_1",
            ..PRIVATE
        };
        for op in [Get, Set] {
            assert_eq!(
                validate(USER, &writer(), op, &[SHARED, mixed]),
                Err(DuplicateName)
            );
            assert_eq!(
                validate(USER, &writer(), op, &[PRIVATE, vendor]),
                Err(DuplicateName)
            );
            assert_eq!(validate(USER, &writer(), op, &[private, mixed]), Ok(()));
        }
    }

    #[test]
    fn get_never_accepts_a_value_and_set_allows_empty_text_and_nil() {
        let empty = Entry {
            value: Some(""),
            ..SHARED
        };
        assert_eq!(
            validate(USER, &writer(), Get, &[empty]),
            Err(UnexpectedValue)
        );
        assert_eq!(validate(USER, &writer(), Set, &[empty, PRIVATE]), Ok(()));
        assert_eq!(
            validate(USER, &writer(), Set, &[empty, SHARED]),
            Err(DuplicateName)
        );
    }

    #[test]
    fn reject_controls_anywhere_in_utf8_values() {
        for text in ["a\0b", "\t", "\r", "\n", "a\r\n* OK", "\u{7f}", "a\u{85}"] {
            let entry = Entry {
                value: Some(text),
                ..PRIVATE
            };
            assert_eq!(
                validate(USER, &writer(), Set, &[SHARED, entry]),
                Err(InvalidValue)
            );
        }
    }

    #[test]
    fn value_limit_counts_utf8_bytes() {
        let text = "é".repeat(MAX_VALUE_BYTES / 2);
        let entry = Entry {
            value: Some(&text),
            ..PRIVATE
        };
        assert_eq!(validate(USER, &writer(), Set, &[entry]), Ok(()));
        let longer = format!("{text}a");
        let entry = Entry {
            value: Some(&longer),
            ..PRIVATE
        };
        assert_eq!(validate(USER, &writer(), Set, &[entry]), Err(ValueTooLarge));
    }

    #[test]
    fn count_includes_every_requested_name_and_deletion() {
        let names: Vec<_> = (0..=MAX_ENTRIES).map(|n| format!("/shared/{n}")).collect();
        let mut entries: Vec<_> = names.iter().map(|name| Entry { name, ..SHARED }).collect();
        for op in [Get, Set] {
            assert_eq!(validate(USER, &writer(), op, &[]), Err(InvalidCount));
            assert_eq!(validate(USER, &writer(), op, &entries), Err(InvalidCount));
        }
        entries.pop();
        for op in [Get, Set] {
            assert_eq!(validate(USER, &writer(), op, &entries), Ok(()));
        }
    }

    #[test]
    fn total_includes_names_and_values_across_both_namespaces() {
        let names: Vec<_> = (0..MAX_TOTAL_BYTES / MAX_VALUE_BYTES)
            .map(|n| format!("/shared/{n:02}"))
            .collect();
        let value = "a".repeat(MAX_VALUE_BYTES - "/shared/00".len());
        let mut entries: Vec<_> = names
            .iter()
            .map(|name| Entry {
                name,
                value: Some(&value),
                ..SHARED
            })
            .collect();
        assert_eq!(validate(USER, &writer(), Set, &entries), Ok(()));
        entries.push(PRIVATE);
        assert_eq!(validate(USER, &writer(), Set, &entries), Err(TotalTooLarge));
    }
}

//! RFC 4314 rights for one resolved delegate and mailbox. Re-evaluate from
//! the current snapshot on each request. Use [`Grant::Revoked`] for missing
//! or withdrawn authority. No IMAP right authorizes Send As or Send on Behalf.
#![forbid(unsafe_code)]

use crate::shared_namespace::{Grant, Permission};
use Permission::*;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DelegateRole {
    Reviewer,
    Author,
    Editor,
    Owner,
    FullAccess,
}

impl DelegateRole {
    /// Base permissions for an active Exchange role. Only an explicit IMAP
    /// grant can confer Post. Of these roles, only Owner grants Administer.
    pub const fn grant(self) -> Grant<'static> {
        Grant::Active(match self {
            Self::Reviewer => &[Lookup, Read],
            // RFC 4314 cannot limit edits or deletions to the author's own items.
            Self::Author => &[Lookup, Read, Insert],
            Self::Editor => &[
                Lookup, Read, SetSeen, WriteFlags, Insert, SetDeleted, Expunge,
            ],
            Self::FullAccess => &[
                Lookup,
                Read,
                SetSeen,
                WriteFlags,
                Insert,
                CreateMailbox,
                DeleteMailbox,
                SetDeleted,
                Expunge,
            ],
            Self::Owner => &[
                Lookup,
                Read,
                SetSeen,
                WriteFlags,
                Insert,
                CreateMailbox,
                DeleteMailbox,
                SetDeleted,
                Expunge,
                Administer,
            ],
        })
    }
}

const RIGHTS: [(u8, Permission, u16); 11] = [
    (b'l', Lookup, 1 << 0),
    (b'r', Read, 1 << 1),
    (b's', SetSeen, 1 << 2),
    (b'w', WriteFlags, 1 << 3),
    (b'i', Insert, 1 << 4),
    (b'p', Post, 1 << 5),
    (b'k', CreateMailbox, 1 << 6),
    (b'x', DeleteMailbox, 1 << 7),
    (b't', SetDeleted, 1 << 8),
    (b'e', Expunge, 1 << 9),
    (b'a', Administer, 1 << 10),
];

/// At most one entry per RFC 4314 permission, in wire order.
#[derive(Debug, Default, Eq, PartialEq)]
pub struct EffectiveRights(Vec<Permission>);

impl EffectiveRights {
    pub fn allows(&self, permission: Permission) -> bool {
        self.0.contains(&permission)
    }

    /// Bits 0 through 10 correspond to `lrswipkxtea`, respectively.
    pub fn bits(&self) -> u16 {
        let mut bits = 0;
        for (_, permission, bit) in RIGHTS {
            if self.allows(permission) {
                bits |= bit;
            }
        }
        bits
    }

    /// Borrow the result for MYRIGHTS, GETACL or extension dispatch.
    pub fn as_grant(&self) -> Grant<'_> {
        if self.0.is_empty() {
            Grant::Revoked
        } else {
            Grant::Active(&self.0)
        }
    }
}

/// Apply one removal such as `-te`, or pass an empty string for no removal.
/// Repeated letters are idempotent. Malformed or oversized inputs deny all
/// rights, including any valid prefix. Both lists are limited to 11 entries.
#[must_use]
pub fn evaluate(grant: Grant<'_>, negative_rights: &str) -> EffectiveRights {
    let Grant::Active(permissions) = grant else {
        return EffectiveRights::default();
    };
    if permissions.len() > RIGHTS.len() {
        return EffectiveRights::default();
    }
    let removed: &[u8] = match negative_rights.as_bytes() {
        [] => &[],
        [b'-', letters @ ..] if !letters.is_empty() && letters.len() <= RIGHTS.len() => letters,
        _ => return EffectiveRights::default(),
    };
    for byte in removed {
        if !RIGHTS.iter().any(|(letter, ..)| letter == byte) {
            return EffectiveRights::default();
        }
    }
    let mut effective = Vec::with_capacity(permissions.len());
    for (letter, permission, _) in RIGHTS {
        if permissions.contains(&permission) && !removed.contains(&letter) {
            effective.push(permission);
        }
    }
    EffectiveRights(effective)
}

#[cfg(test)]
mod tests {
    use super::{evaluate, DelegateRole::*, Grant, Permission::*};
    use crate::shared_namespace::{
        getacl_response, myrights_response, ResponseError::AccessDenied,
    };

    #[test]
    fn delegate_roles_grant_only_representable_mailbox_operations() {
        for (role, expected) in [
            (Reviewer, "lr"),
            (Author, "lri"),
            (Editor, "lrswite"),
            (Owner, "lrswikxtea"),
            (FullAccess, "lrswikxte"),
        ] {
            let rights = evaluate(role.grant(), "");
            assert_eq!(rights.as_grant().rights(), expected, "{role:?}");
            assert!(!rights.allows(Post));
        }
    }

    #[test]
    fn every_right_has_one_independent_bit_and_can_be_removed_alone() {
        let all = [
            Lookup,
            Read,
            SetSeen,
            WriteFlags,
            Insert,
            Post,
            CreateMailbox,
            DeleteMailbox,
            SetDeleted,
            Expunge,
            Administer,
        ];
        let letters = "lrswipkxtea";
        for (index, (permission, letter)) in all.into_iter().zip(letters.chars()).enumerate() {
            let single = evaluate(Grant::Active(&[permission]), "");
            assert_eq!(single.bits(), 1 << index);
            assert_eq!(single.as_grant().rights(), letter.to_string());
            let remaining = evaluate(Grant::Active(&all), &format!("-{letter}"));
            assert_eq!(remaining.as_grant().rights(), letters.replace(letter, ""));
            assert!(!remaining.allows(permission));
        }
        assert_eq!(evaluate(Grant::Active(&all), "-lrswipkxtea").bits(), 0);
    }

    #[test]
    fn lookup_never_restores_read_after_subtraction() {
        let lookup = evaluate(Reviewer.grant(), "-r");
        assert!(lookup.allows(Lookup));
        assert!(!lookup.allows(Read));
        assert_eq!(
            myrights_response("INBOX", lookup.as_grant()).as_deref(),
            Ok("* MYRIGHTS \"INBOX\" l\r\n")
        );
        assert_eq!(lookup, evaluate(Grant::Active(&[Lookup]), ""));
    }

    #[test]
    fn duplicate_and_absent_removals_are_idempotent() {
        let grant = Grant::Active(&[Read, Lookup, Read, Insert]);
        let rights = evaluate(grant, "-ipi");
        assert_eq!(rights.as_grant().rights(), "lr");
        assert_eq!(evaluate(rights.as_grant(), "-pi"), rights);
        assert_eq!(evaluate(Editor.grant(), "-te").as_grant().rights(), "lrswi");
    }

    #[test]
    fn getacl_requires_administer_even_with_full_access() {
        assert!(getacl_response("INBOX", evaluate(Owner.grant(), "").as_grant(), &[]).is_ok());
        for rights in [
            evaluate(Owner.grant(), "-a"),
            evaluate(FullAccess.grant(), ""),
        ] {
            assert_eq!(
                getacl_response("INBOX", rights.as_grant(), &[]),
                Err(AccessDenied)
            );
        }
    }

    #[test]
    fn revoked_missing_and_fully_removed_grants_disclose_nothing() {
        for grant in [
            Grant::Revoked,
            Grant::default(),
            Grant::Active(&[]),
            Reviewer.grant(),
        ] {
            let rights = evaluate(grant, "-lr");
            assert_eq!(rights.bits(), 0);
            assert!(matches!(rights.as_grant(), Grant::Revoked));
            assert_eq!(
                myrights_response("INBOX", rights.as_grant()),
                Err(AccessDenied)
            );
        }
        assert!(evaluate(Grant::Revoked, "").as_grant().rights().is_empty());
    }

    #[test]
    fn invalid_or_oversized_inputs_deny_the_entire_grant() {
        for invalid in [
            "-",
            "+p",
            "r",
            "--r",
            "-r-l",
            "-R",
            "-rc",
            "-d",
            "-r ",
            "-r\n",
            "-r\0",
            "-é",
            "-rrrrrrrrrrrr",
        ] {
            assert_eq!(evaluate(Owner.grant(), invalid).bits(), 0, "{invalid:?}");
        }
        assert_eq!(evaluate(Grant::Active(&[Read; 12]), "").bits(), 0);
    }
}

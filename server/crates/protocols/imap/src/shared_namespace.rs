//! Complete untagged IMAP responses, including the leading star and CRLF.
//! Callers supply current, effective grants for the exact mailbox being
//! reported. These projections do not authorize commands or cache grants.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

/// RFC 2342 orders the namespaces as personal, other users, then shared.
pub const fn namespace_response() -> &'static str {
    "* NAMESPACE ((\"\" \"/\")) NIL ((\"Shared/\" \"/\"))\r\n"
}

/// Independent mailbox operations. In particular, reading does not grant
/// permission to set \Seen, and sending as a user does not imply posting.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Permission {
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
}

/// A missing or revoked grant cannot carry stale permissions.
#[derive(Clone, Copy, Debug, Default)]
pub enum Grant<'a> {
    #[default]
    Revoked,
    Active(&'a [Permission]),
}

impl Grant<'_> {
    fn allows(self, permission: Permission) -> bool {
        matches!(self, Self::Active(permissions) if permissions.contains(&permission))
    }

    /// Emit each RFC 4314 right once, in a stable order. Never infer another
    /// operation from a grant, including the legacy composite rights c and d.
    pub fn rights(self) -> String {
        use Permission::*;

        [
            (Lookup, 'l'),
            (Read, 'r'),
            (SetSeen, 's'),
            (WriteFlags, 'w'),
            (Insert, 'i'),
            (Post, 'p'),
            (CreateMailbox, 'k'),
            (DeleteMailbox, 'x'),
            (SetDeleted, 't'),
            (Expunge, 'e'),
            (Administer, 'a'),
        ]
        .into_iter()
        .filter_map(|(permission, right)| self.allows(permission).then_some(right))
        .collect()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResponseError {
    AccessDenied,
    InvalidMailbox,
    InvalidIdentifier,
    DuplicateIdentifier,
}

fn quoted(value: &str) -> Option<String> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return None;
    }
    Some(format!(
        "\"{}\"",
        value.replace('\\', "\\\\").replace('"', "\\\"")
    ))
}

fn quoted_mailbox(mailbox: &str) -> Result<String, ResponseError> {
    if mailbox.contains(['*', '%']) {
        return Err(ResponseError::InvalidMailbox);
    }
    quoted(mailbox).ok_or(ResponseError::InvalidMailbox)
}

/// RFC 4314 §4, Table 1 requires at least one of l, r, i, k, x or a for MYRIGHTS.
pub fn myrights_response(mailbox: &str, requester: Grant<'_>) -> Result<String, ResponseError> {
    let rights = requester.rights();
    if !rights.contains(['l', 'r', 'i', 'k', 'x', 'a']) {
        return Err(ResponseError::AccessDenied);
    }
    let mailbox = quoted_mailbox(mailbox)?;
    Ok(format!("* MYRIGHTS {mailbox} {rights}\r\n"))
}

/// GETACL returns an ACL response. Supply one resolved grant per identifier
/// from the same snapshot as the requester. Conflicting rows, including an
/// active row alongside a revocation, invalidate the entire response.
pub fn getacl_response(
    mailbox: &str,
    requester: Grant<'_>,
    entries: &[(&str, Grant<'_>)],
) -> Result<String, ResponseError> {
    if !requester.allows(Permission::Administer) {
        return Err(ResponseError::AccessDenied);
    }
    let mailbox = quoted_mailbox(mailbox)?;
    let mut response = format!("* ACL {mailbox}");
    let mut seen = BTreeSet::new();
    for &(identifier, grant) in entries {
        if !seen.insert(identifier) {
            return Err(ResponseError::DuplicateIdentifier);
        }
        let identifier = quoted(identifier).ok_or(ResponseError::InvalidIdentifier)?;
        let rights = grant.rights();
        if rights.is_empty() {
            continue;
        }
        response.push(' ');
        response.push_str(&identifier);
        response.push(' ');
        response.push_str(&rights);
    }
    response.push_str("\r\n");
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::ResponseError::*;
    use super::{getacl_response, myrights_response, namespace_response, Grant, Permission::*};

    const READER: Grant<'_> = Grant::Active(&[Lookup, Read]);
    const ADMIN: Grant<'_> = Grant::Active(&[Administer]);

    #[test]
    fn namespaces_use_slashes_and_no_other_users_prefix() {
        assert_eq!(
            namespace_response(),
            "* NAMESPACE ((\"\" \"/\")) NIL ((\"Shared/\" \"/\"))\r\n"
        );
    }

    #[test]
    fn every_permission_grants_only_its_own_right() {
        for (permission, right) in [
            (Lookup, "l"),
            (Read, "r"),
            (SetSeen, "s"),
            (WriteFlags, "w"),
            (Insert, "i"),
            (Post, "p"),
            (CreateMailbox, "k"),
            (DeleteMailbox, "x"),
            (SetDeleted, "t"),
            (Expunge, "e"),
            (Administer, "a"),
        ] {
            assert_eq!(Grant::Active(&[permission]).rights(), right);
        }
    }

    #[test]
    fn rights_are_canonical_and_deduplicated() {
        let grant = Grant::Active(&[
            Administer,
            Expunge,
            SetDeleted,
            DeleteMailbox,
            CreateMailbox,
            Post,
            Insert,
            WriteFlags,
            SetSeen,
            Read,
            Lookup,
            Read,
        ]);
        assert_eq!(grant.rights(), "lrswipkxtea");
        assert_eq!(
            myrights_response("INBOX", READER).as_deref(),
            Ok("* MYRIGHTS \"INBOX\" lr\r\n")
        );
    }

    #[test]
    fn quoted_names_preserve_spaces_unicode_and_escape_wire_syntax() {
        let mailbox = "Shared/Team  \"A\"\\收件箱";
        assert_eq!(
            myrights_response(mailbox, READER).as_deref(),
            Ok("* MYRIGHTS \"Shared/Team  \\\"A\\\"\\\\收件箱\" lr\r\n")
        );
        let entries = [
            ("user \"A\"\\team", READER),
            ("former", Grant::Revoked),
            ("none", Grant::Active(&[])),
            ("editor", Grant::Active(&[WriteFlags, SetSeen])),
        ];
        assert_eq!(
            getacl_response(mailbox, ADMIN, &entries).as_deref(),
            Ok("* ACL \"Shared/Team  \\\"A\\\"\\\\收件箱\" \"user \\\"A\\\"\\\\team\" lr \"editor\" sw\r\n")
        );
    }

    #[test]
    fn no_rights_or_revoked_grants_disclose_nothing() {
        for grant in [Grant::default(), Grant::Revoked, Grant::Active(&[])] {
            assert!(grant.rights().is_empty());
            assert_eq!(myrights_response("Shared/Team", grant), Err(AccessDenied));
            assert_eq!(
                getacl_response("Shared/Team", grant, &[("user", READER)]),
                Err(AccessDenied)
            );
        }
    }

    #[test]
    fn myrights_requires_a_table_one_right_and_returns_all_granted_rights() {
        for permission in [Post, SetSeen, WriteFlags, SetDeleted, Expunge] {
            assert_eq!(
                myrights_response("INBOX", Grant::Active(&[permission])),
                Err(AccessDenied)
            );
        }
        for permission in [
            Lookup,
            Read,
            Insert,
            CreateMailbox,
            DeleteMailbox,
            Administer,
        ] {
            assert!(myrights_response("INBOX", Grant::Active(&[permission])).is_ok());
        }
        assert_eq!(
            myrights_response("INBOX", Grant::Active(&[Insert, Post, WriteFlags])).as_deref(),
            Ok("* MYRIGHTS \"INBOX\" wip\r\n")
        );
    }

    #[test]
    fn getacl_requires_the_requesters_own_admin_right() {
        let entries = [("owner", ADMIN)];
        assert_eq!(
            getacl_response("INBOX", READER, &entries),
            Err(AccessDenied)
        );
        assert_eq!(
            getacl_response("INBOX", ADMIN, &[]).as_deref(),
            Ok("* ACL \"INBOX\"\r\n")
        );
    }

    #[test]
    fn both_commands_reject_invalid_mailboxes() {
        for name in [
            "",
            "a\r",
            "a\n",
            "a\r\n* OK",
            "a\0b",
            "Shared/*",
            "Shared/a%b",
        ] {
            assert_eq!(myrights_response(name, READER), Err(InvalidMailbox));
            assert_eq!(getacl_response(name, ADMIN, &[]), Err(InvalidMailbox));
        }
    }

    #[test]
    fn invalid_or_conflicting_entries_fail_the_whole_acl() {
        for id in ["", "a\r", "a\n", "a\0", "a\r\n* OK"] {
            for grant in [ADMIN, Grant::Revoked, Grant::Active(&[])] {
                let entries = [("first", READER), (id, grant)];
                assert_eq!(
                    getacl_response("INBOX", ADMIN, &entries),
                    Err(InvalidIdentifier)
                );
            }
        }
        for grants in [[READER, Grant::Revoked], [Grant::Revoked, READER]] {
            let entries = grants.map(|grant| ("same", grant));
            assert_eq!(
                getacl_response("INBOX", ADMIN, &entries),
                Err(DuplicateIdentifier)
            );
        }
    }
}

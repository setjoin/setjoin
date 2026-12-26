//! RFC 2342 projection for one authenticated session and committed snapshot.
//! Supply resolved ownership, decoded full paths and current ACLs together.
//! Fold the inventory through [Guard::consider] before [Guard::finish]. A
//! namespace advertisement never confers lookup on another folder.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::evaluate;
use crate::list_status_guard::{MAX_DEPTH, MAX_VISIBLE_FOLDERS};
use crate::notify_event_guard::{Acl, Folder};
use crate::shared_namespace::Permission;
use crate::special_use_mapper::MAX_NAME_BYTES;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Namespace {
    Personal,
    OtherUsers,
    Shared,
}

/// Server-configured ASCII roots. A single final hierarchy delimiter is
/// optional on input and always present on nonempty advertised prefixes.
#[derive(Clone, Copy)]
pub struct Prefixes<'a> {
    pub personal: &'a str,
    pub other_users: &'a str,
    pub shared: &'a str,
}

impl Default for Prefixes<'_> {
    fn default() -> Self {
        Self {
            personal: "",
            other_users: "Other Users",
            shared: "Shared",
        }
    }
}

pub struct Mailbox<'a> {
    /// The folder key's user is the authenticated recipient.
    pub folder: Folder,
    /// None denotes a confirmed shared mailbox. Omit unresolved rows.
    pub owner_user_id: Option<i64>,
    pub path: &'a str,
    pub acl: Option<Acl<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidDelimiter,
    InvalidPrefix,
    InvalidPath,
    DepthLimit,
    AccessDenied,
    Capacity,
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '*' | '%' | '\\' | '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
        )
}

fn depth(path: &str, delimiter: char) -> Result<usize, Error> {
    if path.is_empty()
        || path.len() > MAX_NAME_BYTES
        || path.contains("..")
        || (delimiter == '.' && path.contains('/'))
        || path.chars().any(forbidden)
    {
        return Err(Error::InvalidPath);
    }
    let mut levels = 0usize;
    for component in path.split(delimiter) {
        if component.is_empty() || component == "." || component.trim() != component {
            return Err(Error::InvalidPath);
        }
        levels = levels.checked_add(1).ok_or(Error::DepthLimit)?;
        if levels > MAX_DEPTH {
            return Err(Error::DepthLimit);
        }
    }
    Ok(levels)
}

fn root(prefix: &str, delimiter: char) -> Result<&str, Error> {
    let name = prefix.strip_suffix(delimiter).unwrap_or(prefix);
    // Leave room for the delimiter and at least one mailbox byte. Only
    // wire-invariant roots can be emitted unchanged in both IMAP encodings.
    if name.len() > MAX_NAME_BYTES - 2
        || !name.is_ascii()
        || name.contains(['"', '&'])
        || (delimiter == '/' && name.contains('.'))
    {
        return Err(Error::InvalidPrefix);
    }
    match depth(name, delimiter) {
        Ok(MAX_DEPTH) | Err(Error::DepthLimit) => Err(Error::DepthLimit),
        Err(_) => Err(Error::InvalidPrefix),
        Ok(_) => Ok(name),
    }
}

// Reserve whole components, including case and separator aliases, so a
// malformed delegated path cannot fall through to the empty personal root.
fn reserves(root: &str, path: &str) -> bool {
    let mut parts = path.split(['/', '.']);
    !root.is_empty()
        && root.split(['/', '.']).all(|part| {
            parts
                .next()
                .is_some_and(|candidate| part.eq_ignore_ascii_case(candidate))
        })
}

pub struct Guard<'a> {
    tenant_id: i64,
    user_id: i64,
    delimiter: char,
    roots: Prefixes<'a>,
    remaining: usize,
    other_users: bool,
    shared: bool,
}

impl<'a> Guard<'a> {
    pub fn new(
        tenant_id: i64,
        user_id: i64,
        delimiter: char,
        prefixes: Prefixes<'a>,
    ) -> Result<Self, Error> {
        if tenant_id <= 0 || user_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if !matches!(delimiter, '/' | '.') {
            return Err(Error::InvalidDelimiter);
        }
        let roots = Prefixes {
            personal: if prefixes.personal.is_empty() {
                ""
            } else {
                root(prefixes.personal, delimiter)?
            },
            other_users: root(prefixes.other_users, delimiter)?,
            shared: root(prefixes.shared, delimiter)?,
        };
        for (a, b) in [
            (roots.personal, roots.other_users),
            (roots.personal, roots.shared),
            (roots.other_users, roots.shared),
        ] {
            if reserves(a, b) || reserves(b, a) {
                return Err(Error::InvalidPrefix);
            }
        }
        Ok(Self {
            tenant_id,
            user_id,
            delimiter,
            roots,
            remaining: MAX_VISIBLE_FOLDERS,
            other_users: false,
            shared: false,
        })
    }

    /// Require effective lookup for the exact recipient and folder before
    /// inspecting the name. Read and Administer never substitute for Lookup.
    pub fn lookup(&self, mailbox: &Mailbox<'_>) -> Result<Namespace, Error> {
        let folder = mailbox.folder;
        if folder.tenant_id != self.tenant_id
            || folder.key.user_id != self.user_id
            || folder.key.mailbox_id <= 0
            || folder.key.tag_id <= 0
            || mailbox.owner_user_id.is_some_and(|id| id <= 0)
        {
            return Err(Error::AccessDenied);
        }
        let acl = mailbox.acl.as_ref().ok_or(Error::AccessDenied)?;
        if acl.folder != folder
            || !evaluate(acl.grant, acl.negative_rights).allows(Permission::Lookup)
        {
            return Err(Error::AccessDenied);
        }

        let path = mailbox.path;
        depth(path, self.delimiter)?;
        let (namespace, prefix) = match mailbox.owner_user_id {
            None => (Namespace::Shared, self.roots.shared),
            Some(id) if id != self.user_id => (Namespace::OtherUsers, self.roots.other_users),
            Some(_) => {
                if reserves(self.roots.shared, path) || reserves(self.roots.other_users, path) {
                    return Err(Error::InvalidPath);
                }
                (Namespace::Personal, self.roots.personal)
            }
        };
        if !prefix.is_empty()
            && !path
                .strip_prefix(prefix)
                .is_some_and(|tail| tail.starts_with(self.delimiter))
        {
            return Err(Error::InvalidPath);
        }
        Ok(namespace)
    }

    /// Hidden folders consume no visible slots. A malformed visible row
    /// consumes the guard so the caller cannot finish a partial response.
    pub fn consider(mut self, mailbox: &Mailbox<'_>) -> Result<Self, Error> {
        let namespace = match self.lookup(mailbox) {
            Err(Error::AccessDenied) => return Ok(self),
            result => result?,
        };
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::Capacity)?;
        match namespace {
            Namespace::Personal => {}
            Namespace::OtherUsers => self.other_users = true,
            Namespace::Shared => self.shared = true,
        }
        Ok(self)
    }

    /// One descriptor per visible namespace, in RFC order. Only configured
    /// prefixes reach the wire, never individual mailbox or owner names.
    pub fn finish(self) -> Result<String, Error> {
        let descriptors = [
            (true, self.roots.personal),
            (self.other_users, self.roots.other_users),
            (self.shared, self.roots.shared),
        ];
        // The framing, three pairs of delimiters and CRLF fit in 64 bytes.
        let capacity = descriptors
            .iter()
            .filter(|(visible, _)| *visible)
            .try_fold(64usize, |size, (_, root)| size.checked_add(root.len()))
            .ok_or(Error::Capacity)?;
        let mut response = String::new();
        response
            .try_reserve_exact(capacity)
            .map_err(|_| Error::Capacity)?;
        response.push_str("* NAMESPACE");
        for (visible, root) in descriptors {
            if !visible {
                response.push_str(" NIL");
                continue;
            }
            response.push_str(" ((\"");
            response.push_str(root);
            if !root.is_empty() {
                response.push(self.delimiter);
            }
            response.push_str("\" \"");
            response.push(self.delimiter);
            response.push_str("\"))");
        }
        response.push_str("\r\n");
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::{namespace_response, Grant, Permission::*};

    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const PERSONAL_ONLY: &str = "* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n";

    fn guard() -> Result<Guard<'static>, Error> {
        Guard::new(1, 2, '/', Prefixes::default())
    }

    fn mailbox(owner_user_id: Option<i64>, path: &str) -> Mailbox<'_> {
        Mailbox {
            folder: FOLDER,
            owner_user_id,
            path,
            acl: Some(Acl {
                folder: FOLDER,
                grant: Grant::Active(&[Lookup]),
                negative_rights: "",
            }),
        }
    }

    #[test]
    fn advertises_only_visible_roots_once_in_rfc_order() -> Result<(), Error> {
        let personal = mailbox(Some(2), "INBOX");
        let shared = mailbox(None, "Shared/支付 Team");
        let other = mailbox(Some(5), "Other Users/Alice/Private");
        let session = guard()?;
        assert_eq!(session.lookup(&personal), Ok(Namespace::Personal));
        assert_eq!(session.lookup(&shared), Ok(Namespace::Shared));
        assert_eq!(session.lookup(&other), Ok(Namespace::OtherUsers));
        assert_eq!(session.consider(&personal)?.finish()?, PERSONAL_ONLY);
        assert_eq!(guard()?.consider(&shared)?.finish()?, namespace_response());
        assert_eq!(
            guard()?
                .consider(&shared)?
                .consider(&other)?
                .consider(&shared)?
                .finish()?,
            "* NAMESPACE ((\"\" \"/\")) ((\"Other Users/\" \"/\")) ((\"Shared/\" \"/\"))\r\n"
        );
        Ok(())
    }

    #[test]
    fn normalizes_each_prefix_and_checks_the_complete_path() -> Result<(), Error> {
        let prefixes = Prefixes {
            personal: "Home.",
            other_users: "Public.Users",
            shared: "Public.Teams.",
        };
        let session = Guard::new(1, 2, '.', prefixes)?;
        for path in ["INBOX", "Home", "Home.", "Home.X/Y", "Homes.INBOX"] {
            assert_eq!(
                session.lookup(&mailbox(Some(2), path)),
                Err(Error::InvalidPath)
            );
        }
        assert_eq!(
            session
                .consider(&mailbox(Some(2), "Home.INBOX"))?
                .consider(&mailbox(Some(7), "Public.Users.A"))?
                .consider(&mailbox(None, "Public.Teams.News"))?
                .finish()?,
            "* NAMESPACE ((\"Home.\" \".\")) ((\"Public.Users.\" \".\")) ((\"Public.Teams.\" \".\"))\r\n"
        );
        Ok(())
    }

    #[test]
    fn rejects_invalid_policy_even_with_no_inventory() {
        for (tenant, user) in [(0, 2), (1, 0), (-1, 2), (1, -1)] {
            assert_eq!(
                Guard::new(tenant, user, '/', Prefixes::default()).err(),
                Some(Error::InvalidScope)
            );
        }
        for delimiter in ['\0', '\t', ' ', '%', '*', '"', '\\', '字', '\u{200b}'] {
            assert_eq!(
                Guard::new(1, 2, delimiter, Prefixes::default()).err(),
                Some(Error::InvalidDelimiter)
            );
        }
        for shared in [
            "",
            "/",
            "/Shared",
            "Shared//",
            "S/./T",
            "S/../T",
            "S.T",
            "S\r\n",
            "S\"",
            "S&",
            "S*",
            "S\u{202e}",
            "OTHER USERS/",
            "Other Users/Team",
        ] {
            let prefixes = Prefixes {
                shared,
                ..Prefixes::default()
            };
            assert_eq!(
                Guard::new(1, 2, '/', prefixes).err(),
                Some(Error::InvalidPrefix)
            );
        }
        let overlap = Prefixes {
            personal: "Shared/Team",
            ..Prefixes::default()
        };
        assert_eq!(
            Guard::new(1, 2, '/', overlap).err(),
            Some(Error::InvalidPrefix)
        );
    }

    #[test]
    fn namespace_ownership_cannot_be_spoofed_with_a_prefix() -> Result<(), Error> {
        let session = guard()?;
        for (owner, path) in [
            (Some(2), "Shared"),
            (Some(2), "SHARED/Team"),
            (Some(2), "Other Users.Alice"),
            (Some(5), "Shared/Team"),
            (None, "Other Users/Alice"),
            (None, "SharedMore/Team"),
            (None, "Shared"),
        ] {
            assert_eq!(
                session.lookup(&mailbox(owner, path)),
                Err(Error::InvalidPath)
            );
        }
        assert_eq!(
            session.lookup(&mailbox(Some(2), "SharedMore/Report.v2")),
            Ok(Namespace::Personal)
        );
        Ok(())
    }

    fn denied(row: &Mailbox<'_>) -> Result<(), Error> {
        assert_eq!(guard()?.lookup(row), Err(Error::AccessDenied));
        assert_eq!(guard()?.consider(row)?.finish()?, PERSONAL_ONLY);
        Ok(())
    }

    #[test]
    fn lookup_must_be_explicit_current_and_unmasked() -> Result<(), Error> {
        for (owner, path) in [(Some(5), "Other Users/Alice"), (None, "Shared/Finance")] {
            let mut row = mailbox(owner, path);
            for (grant, negative_rights) in [
                (Grant::Revoked, ""),
                (Grant::Active(&[]), ""),
                (Grant::Active(&[Read, Administer]), ""),
                (Grant::Active(&[Lookup, Read]), "-l"),
                (Grant::Active(&[Lookup]), "-?"),
                (Grant::Active(&[Lookup; 12]), ""),
            ] {
                row.acl = Some(Acl {
                    folder: FOLDER,
                    grant,
                    negative_rights,
                });
                denied(&row)?;
            }
            row.acl = None;
            denied(&row)?;
        }
        Ok(())
    }

    #[test]
    fn foreign_or_mismatched_grants_never_authorize_enumeration() -> Result<(), Error> {
        let key = FOLDER.key;
        for folder in [
            Folder {
                tenant_id: 9,
                ..FOLDER
            },
            Folder {
                key: FolderKey { user_id: 9, ..key },
                ..FOLDER
            },
            Folder {
                key: FolderKey {
                    mailbox_id: 9,
                    ..key
                },
                ..FOLDER
            },
            Folder {
                key: FolderKey { tag_id: 9, ..key },
                ..FOLDER
            },
            Folder {
                key: FolderKey { tag_id: 0, ..key },
                ..FOLDER
            },
            Folder {
                key: FolderKey {
                    mailbox_id: 0,
                    ..key
                },
                ..FOLDER
            },
        ] {
            let mut row = mailbox(Some(5), "Other Users/Alice");
            row.acl = Some(Acl {
                folder,
                grant: Grant::Active(&[Lookup]),
                negative_rights: "",
            });
            denied(&row)?;
            if folder.tenant_id != 1
                || folder.key.user_id != 2
                || folder.key.tag_id == 0
                || folder.key.mailbox_id == 0
            {
                row.folder = folder;
                denied(&row)?;
            }
        }
        denied(&mailbox(Some(0), "Other Users/Alice"))?;
        Ok(())
    }

    #[test]
    fn concrete_names_reject_traversal_and_invisible_characters() -> Result<(), Error> {
        let session = guard()?;
        for path in [
            "", ".", "..", "/a", "a/", "a//b", "a/./b", "a/../b", "a\\..\\b", "a/ .. /b", "a/*",
            "a/%", "a/ b", "a/b ",
        ] {
            assert_eq!(
                session.lookup(&mailbox(Some(2), path)),
                Err(Error::InvalidPath)
            );
        }
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{85}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{feff}',
            '\u{e0001}',
            '\u{e0061}',
            '\u{e007f}',
        ] {
            let path = format!("Shared/A{c}B");
            assert_eq!(
                session.lookup(&mailbox(None, &path)),
                Err(Error::InvalidPath)
            );
        }
        Ok(())
    }

    #[test]
    fn counts_prefix_and_leaf_in_depth_and_byte_limits() -> Result<(), Error> {
        let root = vec!["X"; MAX_DEPTH - 1].join("/");
        let prefixes = Prefixes {
            shared: &root,
            ..Prefixes::default()
        };
        let session = Guard::new(1, 2, '/', prefixes)?;
        let path = format!("{root}/Y");
        assert_eq!(session.lookup(&mailbox(None, &path)), Ok(Namespace::Shared));
        let deep = format!("{path}/Z");
        assert_eq!(
            session.consider(&mailbox(None, &deep)).err(),
            Some(Error::DepthLimit)
        );
        let prefixes = Prefixes {
            shared: &path,
            ..prefixes
        };
        assert_eq!(
            Guard::new(1, 2, '/', prefixes).err(),
            Some(Error::DepthLimit)
        );
        let name = "é".repeat(MAX_NAME_BYTES / 2);
        assert_eq!(
            guard()?.lookup(&mailbox(Some(2), &name)),
            Ok(Namespace::Personal)
        );
        assert_eq!(
            guard()?.lookup(&mailbox(Some(2), &format!("{name}a"))),
            Err(Error::InvalidPath)
        );
        Ok(())
    }

    #[test]
    fn hidden_rows_neither_spend_capacity_nor_disclose_path_errors() -> Result<(), Error> {
        let mut hidden = mailbox(None, "Shared/Secret/\0");
        hidden.acl = None;
        denied(&hidden)?;
        let visible = mailbox(None, "Shared/Team");
        let mut session = guard()?;
        for _ in 0..MAX_VISIBLE_FOLDERS {
            session = session.consider(&hidden)?.consider(&visible)?;
        }
        assert_eq!(session.consider(&visible).err(), Some(Error::Capacity));
        let error = guard()?
            .consider(&visible)?
            .consider(&mailbox(None, hidden.path))
            .err();
        assert_eq!(format!("{error:?}"), "Some(InvalidPath)");
        Ok(())
    }
}

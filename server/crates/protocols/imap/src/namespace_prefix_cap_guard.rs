//! RFC 2342 NAMESPACE for one command against a committed snapshot. A
//! single lookup-visible folder suffices to advertise a delegated root.
//! Never enumerate its children or retain visibility across commands.
#![forbid(unsafe_code)]

use crate::namespace_acl_guard::{self, Guard};
pub use crate::namespace_acl_guard::{Mailbox, Namespace, Prefixes};

/// Reserve room for at least one single-byte child in a complete LIST path.
pub const MAX_PREFIX_BYTES: usize = crate::special_use_mapper::MAX_NAME_BYTES - 1;
pub const MAX_PREFIX_DEPTH: usize = crate::list_status_guard::MAX_DEPTH - 1;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub user_id: i64,
}

/// Only the host's current, eligible principal can supply an authenticated
/// scope. A selected mailbox is neither required nor evidence of identity.
#[derive(Clone, Copy)]
pub enum Session {
    Unauthenticated,
    Authenticated(Scope),
}

/// Server configuration and disclosure policy resolved for this recipient.
/// All three roots are reserved, even when disclosure is disabled.
#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub scope: Scope,
    pub delimiter: char,
    pub prefixes: Prefixes<'a>,
    /// Per configured prefix in wire form, including its single final delimiter.
    pub max_prefix_bytes: usize,
    /// Nonempty components, excluding the mailbox below the prefix.
    pub max_prefix_depth: usize,
    pub show_other_users: bool,
    pub show_shared: bool,
}

impl Policy<'_> {
    pub fn new(scope: Scope) -> Self {
        Self {
            scope,
            delimiter: '/',
            prefixes: Prefixes::default(),
            max_prefix_bytes: MAX_PREFIX_BYTES,
            max_prefix_depth: MAX_PREFIX_DEPTH,
            show_other_users: false,
            show_shared: false,
        }
    }
}

/// Supply at most one candidate with its current, exact ACL. A failed
/// snapshot read must abort the whole response.
pub enum Resolution<'a> {
    Hidden,
    Candidate(Mailbox<'a>),
    Unavailable,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AuthenticationRequired,
    InvalidScope,
    InvalidPolicy,
    PrefixLimit,
    Unavailable,
    Namespace(namespace_acl_guard::Error),
}

/// Return one complete untagged line. The resolver runs at most once per
/// enabled delegated class, under the authenticated scope. Return Hidden
/// for absent or denied grants and omit unresolved owners. A confirmed
/// shared mailbox has no individual owner.
pub fn namespace_response<'a>(
    session: Session,
    policy: Policy<'_>,
    mut resolve: impl FnMut(Scope, Namespace) -> Resolution<'a>,
) -> Result<String, Error> {
    let Session::Authenticated(scope) = session else {
        return Err(Error::AuthenticationRequired);
    };
    if scope.tenant_id <= 0 || scope.user_id <= 0 || scope != policy.scope {
        return Err(Error::InvalidScope);
    }
    if !(1..=MAX_PREFIX_BYTES).contains(&policy.max_prefix_bytes)
        || !(1..=MAX_PREFIX_DEPTH).contains(&policy.max_prefix_depth)
    {
        return Err(Error::InvalidPolicy);
    }

    // Bound and validate all roots before splitting. LIST and SELECT must
    // agree on delimiters, traversal, reserved aliases and root collisions.
    let prefixes = policy.prefixes;
    let delimiter = policy.delimiter;
    let mut guard = Guard::new(scope.tenant_id, scope.user_id, delimiter, prefixes)
        .map_err(Error::Namespace)?;
    for prefix in [prefixes.personal, prefixes.other_users, prefixes.shared] {
        if prefix.is_empty() {
            continue;
        }
        let root = prefix.strip_suffix(delimiter).unwrap_or(prefix);
        let bytes = root
            .len()
            .checked_add(delimiter.len_utf8())
            .ok_or(Error::PrefixLimit)?;
        if bytes > policy.max_prefix_bytes
            || root.split(delimiter).count() > policy.max_prefix_depth
        {
            return Err(Error::PrefixLimit);
        }
    }

    for (namespace, enabled) in [
        (Namespace::OtherUsers, policy.show_other_users),
        (Namespace::Shared, policy.show_shared),
    ] {
        if !enabled {
            continue;
        }
        let row = match resolve(scope, namespace) {
            Resolution::Hidden => continue,
            Resolution::Unavailable => return Err(Error::Unavailable),
            Resolution::Candidate(row) => row,
        };
        // Evidence returned for one class must never enable the other.
        // Guard::consider checks recipient, folder and effective Lookup
        // before inspecting the path, silently skipping inaccessible rows.
        match (namespace, row.owner_user_id) {
            (Namespace::OtherUsers, Some(owner)) if owner != scope.user_id => {}
            (Namespace::Shared, None) => {}
            _ => continue,
        }
        guard = guard.consider(&row).map_err(Error::Namespace)?;
    }
    guard.finish().map_err(Error::Namespace)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::idle_notify::FolderKey;
    use crate::namespace_acl_guard::Error as NamespaceError;
    use crate::notify_event_guard::{Acl, Folder};
    use crate::shared_namespace::{Grant, Permission::*};

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        user_id: 2,
    };
    const AUTH: Session = Session::Authenticated(SCOPE);
    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const PERSONAL: &str = "* NAMESPACE ((\"\" \"/\")) NIL NIL\r\n";

    fn enabled() -> Policy<'static> {
        Policy {
            show_other_users: true,
            show_shared: true,
            ..Policy::new(SCOPE)
        }
    }

    fn mailbox(owner_user_id: Option<i64>, path: &str) -> Mailbox<'_> {
        let mut folder = FOLDER;
        if owner_user_id.is_some() {
            folder.key.mailbox_id = 6;
        }
        Mailbox {
            folder,
            owner_user_id,
            path,
            acl: Some(Acl {
                folder,
                grant: Grant::Active(&[Lookup]),
                negative_rights: "",
            }),
        }
    }

    fn no_lookup(session: Session, policy: Policy<'_>) -> Result<String, Error> {
        namespace_response(session, policy, |_, _| {
            panic!("unexpected namespace lookup")
        })
    }

    #[test]
    fn admission_precedes_policy_and_resolution() {
        let bad = Policy {
            delimiter: '*',
            max_prefix_bytes: 0,
            ..enabled()
        };
        assert_eq!(
            no_lookup(Session::Unauthenticated, bad),
            Err(Error::AuthenticationRequired)
        );
        for (tenant_id, user_id) in [(0, 2), (-1, 2), (1, 0), (1, -1), (9, 2), (1, 9)] {
            let scope = Scope { tenant_id, user_id };
            assert_eq!(
                no_lookup(AUTH, Policy { scope, ..bad }),
                Err(Error::InvalidScope)
            );
            if tenant_id <= 0 || user_id <= 0 {
                assert_eq!(
                    no_lookup(Session::Authenticated(scope), Policy { scope, ..bad }),
                    Err(Error::InvalidScope)
                );
            }
        }
        assert_eq!(no_lookup(AUTH, Policy::new(SCOPE)).as_deref(), Ok(PERSONAL));
    }

    #[test]
    fn resolves_only_enabled_classes_and_never_discloses_children() -> Result<(), Error> {
        for (other, shared, expected) in [
            (
                true,
                false,
                "* NAMESPACE ((\"\" \"/\")) ((\"Other Users/\" \"/\")) NIL\r\n",
            ),
            (false, true, crate::shared_namespace::namespace_response()),
            (
                true,
                true,
                "* NAMESPACE ((\"\" \"/\")) ((\"Other Users/\" \"/\")) ((\"Shared/\" \"/\"))\r\n",
            ),
        ] {
            let policy = Policy {
                show_other_users: other,
                show_shared: shared,
                ..enabled()
            };
            let mut calls = Vec::new();
            let line = namespace_response(AUTH, policy, |scope, namespace| {
                assert!(scope == SCOPE);
                assert!(!calls.contains(&namespace));
                calls.push(namespace);
                Resolution::Candidate(match namespace {
                    Namespace::OtherUsers if other => mailbox(Some(5), "Other Users/Alice"),
                    Namespace::Shared if shared => mailbox(None, "Shared/支付 Team"),
                    _ => panic!("unexpected namespace lookup"),
                })
            })?;
            assert_eq!(line, expected);
        }
        assert_eq!(
            namespace_response(AUTH, enabled(), |_, _| Resolution::Hidden)?,
            PERSONAL
        );
        Ok(())
    }

    #[test]
    fn no_cross_class_grant_or_personal_fallback() -> Result<(), Error> {
        for (other, shared) in [(true, false), (false, true)] {
            let policy = Policy {
                show_other_users: other,
                show_shared: shared,
                ..enabled()
            };
            for owner in [
                Some(SCOPE.user_id),
                Some(0),
                if other { None } else { Some(5) },
            ] {
                let line = namespace_response(AUTH, policy, |_, _| {
                    Resolution::Candidate(mailbox(owner, "bad/\r\n"))
                })?;
                assert_eq!(line, PERSONAL);
            }
        }
        Ok(())
    }

    #[test]
    fn denied_or_foreign_evidence_is_indistinguishable_from_absence() -> Result<(), Error> {
        fn hidden(change: impl Fn(&mut Mailbox<'static>)) -> Result<String, Error> {
            namespace_response(AUTH, enabled(), |_, namespace| {
                let owner = (namespace == Namespace::OtherUsers).then_some(5);
                let mut row = mailbox(owner, "private/\0");
                change(&mut row);
                Resolution::Candidate(row)
            })
        }
        assert_eq!(hidden(|row| row.acl = None)?, PERSONAL);
        for (grant, negative_rights) in [
            (Grant::Revoked, ""),
            (Grant::Active(&[Read, Administer]), ""),
            (Grant::Active(&[Lookup]), "-l"),
            (Grant::Active(&[Lookup]), "-?"),
            (Grant::Active(&[Lookup; 12]), ""),
        ] {
            assert_eq!(
                hidden(|row| {
                    row.acl = Some(Acl {
                        folder: row.folder,
                        grant,
                        negative_rights,
                    });
                })?,
                PERSONAL
            );
        }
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
        ] {
            assert_eq!(hidden(|row| row.folder = folder)?, PERSONAL);
            if folder.tenant_id != 1 || folder.key.user_id != 2 {
                assert_eq!(
                    hidden(|row| {
                        row.folder = folder;
                        row.acl = Some(Acl {
                            folder,
                            grant: Grant::Active(&[Lookup]),
                            negative_rights: "",
                        });
                    })?,
                    PERSONAL
                );
            }
        }
        Ok(())
    }

    #[test]
    fn rejects_invalid_limits_instead_of_clamping() {
        for n in [0, MAX_PREFIX_BYTES + 1, usize::MAX] {
            let policy = Policy {
                max_prefix_bytes: n,
                ..enabled()
            };
            assert_eq!(no_lookup(AUTH, policy), Err(Error::InvalidPolicy));
        }
        for n in [0, MAX_PREFIX_DEPTH + 1, usize::MAX] {
            let policy = Policy {
                max_prefix_depth: n,
                ..enabled()
            };
            assert_eq!(no_lookup(AUTH, policy), Err(Error::InvalidPolicy));
        }
    }

    #[test]
    fn charges_canonical_delimiter_once_and_counts_root_components() -> Result<(), Error> {
        for shared in ["org.team", "org.team."] {
            let policy = Policy {
                prefixes: Prefixes {
                    personal: "Home.",
                    other_users: "Users",
                    shared,
                },
                delimiter: '.',
                max_prefix_bytes: 9,
                max_prefix_depth: 2,
                show_shared: true,
                ..Policy::new(SCOPE)
            };
            let line = namespace_response(AUTH, policy, |_, _| {
                Resolution::Candidate(mailbox(None, "org.team.News"))
            })?;
            assert_eq!(
                line,
                "* NAMESPACE ((\"Home.\" \".\")) NIL ((\"org.team.\" \".\"))\r\n"
            );
            let short = Policy {
                max_prefix_bytes: 8,
                ..policy
            };
            let shallow = Policy {
                max_prefix_depth: 1,
                ..policy
            };
            assert_eq!(no_lookup(AUTH, short), Err(Error::PrefixLimit));
            assert_eq!(no_lookup(AUTH, shallow), Err(Error::PrefixLimit));
        }
        Ok(())
    }

    #[test]
    fn hard_limits_leave_room_for_one_child_and_count_utf8_bytes() -> Result<(), Error> {
        fn project(root: &str, leaf: &str) -> Result<String, Error> {
            let policy = Policy {
                prefixes: Prefixes {
                    shared: root,
                    ..Prefixes::default()
                },
                show_shared: true,
                ..Policy::new(SCOPE)
            };
            let path = format!("{root}/{leaf}");
            namespace_response(AUTH, policy, |_, _| {
                Resolution::Candidate(mailbox(None, &path))
            })
        }

        let wide = "x".repeat(MAX_PREFIX_BYTES - 1);
        let deep = vec!["x"; MAX_PREFIX_DEPTH].join("/");
        for root in [&wide, &deep] {
            assert_eq!(
                project(root, "y")?,
                format!("* NAMESPACE ((\"\" \"/\")) NIL ((\"{root}/\" \"/\"))\r\n")
            );
        }
        assert_eq!(
            project(&wide, "é"),
            Err(Error::Namespace(NamespaceError::InvalidPath))
        );
        assert_eq!(
            project(&deep, "y/z"),
            Err(Error::Namespace(NamespaceError::DepthLimit))
        );
        Ok(())
    }

    #[test]
    fn rejects_ambiguous_roots_and_delimiters_before_resolution() {
        for delimiter in ['\0', ' ', '*', '%', '\\', '"', '字', '\u{200b}'] {
            let policy = Policy {
                delimiter,
                ..enabled()
            };
            assert_eq!(
                no_lookup(AUTH, policy),
                Err(Error::Namespace(NamespaceError::InvalidDelimiter))
            );
        }
        for shared in [
            "",
            "/",
            "/root",
            "root//",
            "a/./b",
            "a/../b",
            "a.b/",
            "a\\b",
            "a%2fb",
            "a*",
            "a\"",
            "a&",
            "a\t",
            "a\r\n",
            "a\u{202e}",
            "a\u{e0061}",
            "OTHER USERS/a",
        ] {
            let prefixes = Prefixes {
                shared,
                ..Prefixes::default()
            };
            let policy = Policy {
                prefixes,
                ..enabled()
            };
            assert_eq!(
                no_lookup(AUTH, policy),
                Err(Error::Namespace(NamespaceError::InvalidPrefix))
            );
        }
    }

    #[test]
    fn failed_or_malformed_visible_snapshot_returns_no_partial_line() {
        for path in [
            "Shared/../secret",
            "Shared//secret",
            "Shared.secret",
            "SharedMore/secret",
            "Shared/a\u{ad}",
            "Shared/a\u{34f}",
            "Shared/a\u{180e}",
            "Shared/a\u{200b}",
            "Shared/a\u{2028}",
            "Shared/a\u{2029}",
            "Shared/a\u{2066}",
            "Shared/a\u{feff}",
            "Shared/a\u{e007f}",
        ] {
            let result = namespace_response(AUTH, enabled(), |_, namespace| {
                Resolution::Candidate(if namespace == Namespace::Shared {
                    mailbox(None, path)
                } else {
                    mailbox(Some(5), "Other Users/Alice")
                })
            });
            assert_eq!(result, Err(Error::Namespace(NamespaceError::InvalidPath)));
            assert_eq!(format!("{result:?}"), "Err(Namespace(InvalidPath))");
        }
        assert_eq!(
            namespace_response(AUTH, enabled(), |_, namespace| match namespace {
                Namespace::OtherUsers =>
                    Resolution::Candidate(mailbox(Some(5), "Other Users/Alice")),
                _ => Resolution::Unavailable,
            }),
            Err(Error::Unavailable)
        );
    }
}

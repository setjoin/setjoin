//! RFC 4314 SETACL and DELETEACL for individual, positive ACL entries.
//! Resolve the decoded identifier and load the ACL under the same lock as
//! the write. Apply the validated change by user ID and commit its audit
//! record in that transaction. This guard performs no lookup or write.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::evaluate;
use crate::notify_event_guard::{Acl, Folder};
use crate::shared_namespace::{Grant, Permission};

pub const MAX_IDENTIFIER_BYTES: usize = 512;
pub const MAX_ENTRIES: usize = 4096;
const RIGHTS: &str = "lrswipkxtea";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Operation<'a> {
    /// Decoded replacement, addition (+) or removal (-).
    SetAcl(&'a str),
    DeleteAcl,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Request<'a> {
    /// Authenticated actor and exact command target, independent of SELECT.
    pub folder: Folder,
    pub identifier: &'a str,
    pub operation: Operation<'a>,
}

/// Trusted, unique directory resolution of the exact input spelling.
/// Never infer the tenant or user ID from an address or alias.
#[derive(Clone, Copy)]
pub struct Identifier<'a> {
    pub name: &'a str,
    pub tenant_id: i64,
    pub user_id: i64,
}

#[derive(Clone, Copy)]
pub struct AuditTarget<'a> {
    pub request: Request<'a>,
    pub target_user_id: i64,
}

/// Current policy and complete ACL for the acting user and target folder.
/// Each row's folder key identifies its grantee. Supply one positive grant
/// and its unchanged negative mask per user, ordered by increasing user ID.
pub struct Snapshot<'a> {
    pub folder: Folder,
    pub owner_user_id: Option<i64>,
    pub shared: bool,
    pub entries: &'a [Acl<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    InvalidIdentifier,
    InvalidRights,
    InvalidSnapshot,
    AccessDenied,
    SelfEscalation,
    LastAdmin,
    AuditMismatch,
}

fn valid_identifier(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_IDENTIFIER_BYTES
        && !name.starts_with('-')
        && !name.eq_ignore_ascii_case("anyone")
        && !name.eq_ignore_ascii_case("anonymous")
        && !name.eq_ignore_ascii_case("authenticated")
        && !name.chars().any(|c| {
            c.is_control()
                || c.is_whitespace()
                || matches!(
                    c,
                    '*' | '%' | '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2066}'..='\u{206f}' | '\u{feff}'
                )
        })
}

fn valid_letters(letters: &[u8]) -> bool {
    letters.len() <= RIGHTS.len() && letters.iter().all(|b| RIGHTS.as_bytes().contains(b))
}

fn valid_mask(mask: &str) -> bool {
    match mask.as_bytes() {
        [] => true,
        [b'-', letters @ ..] => !letters.is_empty() && valid_letters(letters),
        _ => false,
    }
}

/// Empty replacement clears the entry's rights. A sign alone is ambiguous.
fn set_rights(current: &str, input: &str) -> Result<String, Error> {
    let (mode, letters) = match input.as_bytes() {
        [b'+' | b'-'] => return Err(Error::InvalidRights),
        [sign @ (b'+' | b'-'), rest @ ..] => (Some(*sign), rest),
        letters => (None, letters),
    };
    if !valid_letters(letters) {
        return Err(Error::InvalidRights);
    }
    Ok(RIGHTS
        .bytes()
        .filter(|right| match mode {
            Some(b'+') => current.as_bytes().contains(right) || letters.contains(right),
            Some(b'-') => current.as_bytes().contains(right) && !letters.contains(right),
            _ => letters.contains(right),
        })
        .map(char::from)
        .collect())
}

/// Validate every row before trusting the administrator set. A revoked or
/// masked grant cannot keep a shared mailbox under administration.
fn current_rights(snapshot: &Snapshot<'_>, target: i64) -> Result<(Option<String>, bool), Error> {
    let folder = snapshot.folder;
    let mut previous = 0;
    let mut current = None;
    let mut actor_admin = false;
    let mut other_admin = false;
    for entry in snapshot.entries {
        let user_id = entry.folder.key.user_id;
        if user_id <= previous
            || entry.folder.tenant_id != folder.tenant_id
            || entry.folder.key.mailbox_id != folder.key.mailbox_id
            || entry.folder.key.tag_id != folder.key.tag_id
            || matches!(entry.grant, Grant::Active(p) if p.len() > RIGHTS.len())
            || !valid_mask(entry.negative_rights)
        {
            return Err(Error::InvalidSnapshot);
        }
        previous = user_id;
        if user_id == target {
            current = Some(entry.grant.rights());
        }
        // Avoid constructing effective rights for every reader in a large ACL.
        if (user_id == folder.key.user_id || !other_admin)
            && matches!(entry.grant, Grant::Active(p) if p.contains(&Permission::Administer))
            && evaluate(entry.grant, entry.negative_rights).allows(Permission::Administer)
        {
            actor_admin |= user_id == folder.key.user_id;
            other_admin |= user_id != target;
        }
    }
    if !actor_admin {
        return Err(Error::AccessDenied);
    }
    Ok((current, other_admin))
}

/// Return canonical positive rights for SETACL, or None for DELETEACL.
/// The host must keep negative masks intact. Treat errors as internal
/// diagnostics and avoid disclosing foreign principals on the wire.
pub fn validate(
    request: Request<'_>,
    snapshot: &Snapshot<'_>,
    resolved: Identifier<'_>,
    audit: AuditTarget<'_>,
) -> Result<Option<String>, Error> {
    let folder = request.folder;
    let actor = folder.key.user_id;
    if folder.tenant_id <= 0
        || actor <= 0
        || folder.key.mailbox_id <= 0
        || folder.key.tag_id <= 0
        || snapshot.folder != folder
        || snapshot.owner_user_id.is_some_and(|id| id <= 0)
        || (!snapshot.shared && snapshot.owner_user_id.is_none())
        || snapshot.entries.len() > MAX_ENTRIES
    {
        return Err(Error::InvalidScope);
    }
    if !valid_identifier(request.identifier)
        || resolved.name != request.identifier
        || resolved.user_id <= 0
        || resolved.tenant_id != folder.tenant_id
    {
        return Err(Error::InvalidIdentifier);
    }
    let (entry, other_admin) = current_rights(snapshot, resolved.user_id)?;
    let current = entry.as_deref().unwrap_or_default();
    let next = match request.operation {
        Operation::SetAcl(_) if entry.is_none() && snapshot.entries.len() == MAX_ENTRIES => {
            return Err(Error::InvalidSnapshot);
        }
        Operation::SetAcl(input) => Some(set_rights(current, input)?),
        Operation::DeleteAcl => None,
    };
    if audit.request != request || audit.target_user_id != resolved.user_id {
        return Err(Error::AuditMismatch);
    }
    let rights = next.as_deref().unwrap_or_default();
    if actor == resolved.user_id
        && snapshot.owner_user_id != Some(actor)
        && rights.chars().any(|right| !current.contains(right))
    {
        return Err(Error::SelfEscalation);
    }
    // Without another admin the target must be the authorized actor,
    // whose negative mask therefore cannot remove 'a'.
    if snapshot.shared && !other_admin && !rights.contains('a') {
        return Err(Error::LastAdmin);
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::{Error::*, Operation::*, *};
    use crate::acl_rights_matrix::DelegateRole;
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::Permission::*;

    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const ADMIN: Grant<'_> = Grant::Active(&[Administer]);
    const SELF: Identifier<'_> = Identifier {
        name: "alias@example.org",
        tenant_id: 1,
        user_id: 2,
    };
    const OTHER: Identifier<'_> = Identifier {
        name: "team@example.org",
        tenant_id: 1,
        user_id: 5,
    };

    fn row(user_id: i64, grant: Grant<'_>) -> Acl<'_> {
        Acl {
            folder: Folder {
                key: FolderKey {
                    user_id,
                    ..FOLDER.key
                },
                ..FOLDER
            },
            grant,
            negative_rights: "",
        }
    }

    fn shared<'a>(entries: &'a [Acl<'a>]) -> Snapshot<'a> {
        Snapshot {
            folder: FOLDER,
            owner_user_id: None,
            shared: true,
            entries,
        }
    }

    fn check(
        snapshot: &Snapshot<'_>,
        target: Identifier<'_>,
        operation: Operation<'_>,
    ) -> Result<Option<String>, Error> {
        let request = Request {
            folder: FOLDER,
            identifier: target.name,
            operation,
        };
        let audit = AuditTarget {
            request,
            target_user_id: target.user_id,
        };
        validate(request, snapshot, target, audit)
    }

    #[test]
    fn administer_alone_allows_canonical_replacement_add_remove_and_delete() {
        let entries = [row(2, ADMIN), row(5, Grant::Active(&[Read, Lookup]))];
        let acl = shared(&entries);
        for (input, expected) in [
            ("aaw", "wa"),
            ("+prp", "lrp"),
            ("-rrt", "l"),
            ("", ""),
            ("aetxkpiwsrl", "lrswipkxtea"),
        ] {
            assert_eq!(check(&acl, OTHER, SetAcl(input)), Ok(Some(expected.into())));
        }
        assert_eq!(check(&acl, OTHER, DeleteAcl), Ok(None));
        let new = Identifier {
            user_id: 6,
            ..OTHER
        };
        assert_eq!(check(&acl, new, SetAcl("+l")), Ok(Some("l".into())));
        assert_eq!(check(&acl, new, DeleteAcl), Ok(None));
    }

    #[test]
    fn owner_and_full_access_still_need_current_administer_on_this_folder() {
        for op in [SetAcl("+a"), DeleteAcl] {
            assert_eq!(check(&shared(&[]), OTHER, op), Err(AccessDenied));
            for actor in [
                row(2, Grant::Revoked),
                row(2, DelegateRole::FullAccess.grant()),
                Acl {
                    negative_rights: "-a",
                    ..row(2, DelegateRole::Owner.grant())
                },
            ] {
                let entries = [actor, row(5, ADMIN)];
                let acl = Snapshot {
                    owner_user_id: Some(2),
                    ..shared(&entries)
                };
                assert_eq!(check(&acl, OTHER, op), Err(AccessDenied));
            }
        }
    }

    #[test]
    fn aliases_do_not_bypass_the_non_owner_self_escalation_check() {
        let entries = [row(2, Grant::Active(&[Read, Administer])), row(5, ADMIN)];
        let acl = shared(&entries);
        for input in ["+w", "wa", "l", "+rp"] {
            assert_eq!(check(&acl, SELF, SetAcl(input)), Err(SelfEscalation));
        }
        for input in ["ar", "+a", "-r", "r"] {
            assert!(check(&acl, SELF, SetAcl(input)).is_ok());
        }
        let owner = Snapshot {
            owner_user_id: Some(2),
            ..acl
        };
        assert_eq!(check(&owner, SELF, SetAcl("+w")), Ok(Some("rwa".into())));
    }

    #[test]
    fn shared_removal_requires_a_distinct_surviving_effective_admin() {
        for op in [SetAcl("-a"), SetAcl("r"), SetAcl(""), DeleteAcl] {
            for other in [
                row(5, Grant::Revoked),
                row(5, DelegateRole::FullAccess.grant()),
                Acl {
                    negative_rights: "-a",
                    ..row(5, ADMIN)
                },
            ] {
                let entries = [row(2, DelegateRole::Owner.grant()), other];
                let mut acl = shared(&entries);
                assert_eq!(check(&acl, SELF, op), Err(LastAdmin));
                acl.owner_user_id = Some(2);
                assert_eq!(check(&acl, SELF, op), Err(LastAdmin));
                acl.shared = false;
                assert!(check(&acl, SELF, op).is_ok());
            }
            let entries = [row(2, DelegateRole::Owner.grant()), row(5, ADMIN)];
            assert!(check(&shared(&entries), SELF, op).is_ok());
        }
    }

    #[test]
    fn reject_invalid_rights_as_a_whole() {
        let entries = [row(2, ADMIN)];
        let acl = shared(&entries);
        for bad in [
            "+",
            "-",
            "++r",
            "a-r",
            "-+a",
            "lrA",
            "+c",
            "-d",
            "a ",
            "r\r\n",
            "l\0",
            "r\u{202e}",
            "\u{2028}",
            "\u{2029}",
            "é",
            "aaaaaaaaaaaa",
            "+aaaaaaaaaaaa",
        ] {
            assert_eq!(
                check(&acl, OTHER, SetAcl(bad)),
                Err(InvalidRights),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn only_exact_tenant_local_positive_identifiers_are_accepted() {
        let entries = [row(2, ADMIN)];
        let acl = shared(&entries);
        let limit = "x".repeat(MAX_IDENTIFIER_BYTES);
        for op in [SetAcl("a"), DeleteAcl] {
            assert!(check(
                &acl,
                Identifier {
                    name: &limit,
                    ..OTHER
                },
                op
            )
            .is_ok());
            for target in [
                Identifier {
                    tenant_id: 9,
                    ..OTHER
                },
                Identifier {
                    user_id: 0,
                    ..OTHER
                },
            ] {
                assert_eq!(check(&acl, target, op), Err(InvalidIdentifier));
            }
            for name in [
                "",
                " ",
                "AnyOne",
                "anonymous",
                "authenticated",
                "-user",
                "a*",
                "%",
                "a\r\n",
                "a\0",
                "a\u{85}",
                "a\u{061c}",
                "a\u{200e}",
                "a\u{202e}",
                "a\u{2067}",
                "a\u{2028}",
                "a\u{2029}",
                &format!("{limit}x"),
            ] {
                assert_eq!(
                    check(&acl, Identifier { name, ..OTHER }, op),
                    Err(InvalidIdentifier)
                );
            }
        }
    }

    fn changed_folders(value: i64) -> [Folder; 4] {
        let key = FOLDER.key;
        [
            Folder {
                tenant_id: value,
                ..FOLDER
            },
            Folder {
                key: FolderKey {
                    user_id: value,
                    ..key
                },
                ..FOLDER
            },
            Folder {
                key: FolderKey {
                    mailbox_id: value,
                    ..key
                },
                ..FOLDER
            },
            Folder {
                key: FolderKey {
                    tag_id: value,
                    ..key
                },
                ..FOLDER
            },
        ]
    }

    #[test]
    fn resolution_snapshot_and_audit_must_bind_the_exact_command() {
        let entries = [row(2, ADMIN)];
        let acl = shared(&entries);
        let request = Request {
            folder: FOLDER,
            identifier: OTHER.name,
            operation: SetAcl("+a"),
        };
        let audit = AuditTarget {
            request,
            target_user_id: OTHER.user_id,
        };
        let run = |audit| validate(request, &acl, OTHER, audit);
        assert_eq!(
            run(AuditTarget {
                target_user_id: 8,
                ..audit
            }),
            Err(AuditMismatch)
        );
        let wrong_name = Request {
            identifier: "another",
            ..request
        };
        assert_eq!(
            validate(wrong_name, &acl, OTHER, audit),
            Err(InvalidIdentifier)
        );
        for wrong in [
            wrong_name,
            Request {
                operation: DeleteAcl,
                ..request
            },
            Request {
                operation: SetAcl("-a"),
                ..request
            },
        ] {
            assert_eq!(
                run(AuditTarget {
                    request: wrong,
                    ..audit
                }),
                Err(AuditMismatch)
            );
        }
        for folder in changed_folders(9) {
            let wrong = Request { folder, ..request };
            assert_eq!(
                run(AuditTarget {
                    request: wrong,
                    ..audit
                }),
                Err(AuditMismatch)
            );
            assert_eq!(validate(wrong, &acl, OTHER, audit), Err(InvalidScope));
        }
    }

    #[test]
    fn invalid_scope_or_policy_blocks_even_an_absent_entry_delete() {
        let entries = [row(2, ADMIN)];
        for (shared_mailbox, owner_user_id) in [(false, None), (true, Some(0)), (false, Some(-1))] {
            let acl = Snapshot {
                shared: shared_mailbox,
                owner_user_id,
                ..shared(&entries)
            };
            assert_eq!(check(&acl, OTHER, DeleteAcl), Err(InvalidScope));
        }
        for folder in changed_folders(0) {
            let request = Request {
                folder,
                identifier: OTHER.name,
                operation: DeleteAcl,
            };
            let audit = AuditTarget {
                request,
                target_user_id: OTHER.user_id,
            };
            let acl = Snapshot {
                folder,
                ..shared(&entries)
            };
            assert_eq!(validate(request, &acl, OTHER, audit), Err(InvalidScope));
        }
    }

    #[test]
    fn malformed_or_foreign_rows_invalidate_even_no_ops() {
        let foreign = |mut folder: Folder| {
            folder.key.user_id = 5;
            Acl {
                folder,
                ..row(5, ADMIN)
            }
        };
        let [tenant, _, mailbox, tag] = changed_folders(9);
        for bad in [
            row(2, ADMIN),
            row(1, ADMIN),
            row(5, Grant::Active(&[Administer; 12])),
            Acl {
                negative_rights: "-?",
                ..row(5, ADMIN)
            },
            foreign(tenant),
            foreign(mailbox),
            foreign(tag),
        ] {
            let entries = [row(2, ADMIN), bad];
            assert_eq!(
                check(&shared(&entries), SELF, SetAcl("+a")),
                Err(InvalidSnapshot)
            );
        }
        let mut rows: Vec<_> = (1..=4096).map(|id| row(id, ADMIN)).collect();
        let absent = Identifier {
            user_id: 5000,
            ..OTHER
        };
        assert_eq!(
            check(&shared(&rows), absent, SetAcl("a")),
            Err(InvalidSnapshot)
        );
        assert!(check(&shared(&rows), SELF, DeleteAcl).is_ok());
        rows.push(row(4097, ADMIN));
        assert_eq!(check(&shared(&rows), SELF, DeleteAcl), Err(InvalidScope));
    }
}

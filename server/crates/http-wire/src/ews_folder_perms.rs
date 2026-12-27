//! Evaluate decoded EWS PermissionSet and CalendarPermissionSet entries.
//!
//! The host supplies the actual folder, authenticated caller, current directory
//! and live mailbox grants. Only the entries come from the ACL. Decode exactly
//! one UserId selector and one named level per entry. Reject conflicting
//! overrides and unknown fields before calling this module. Custom levels
//! are unsupported. Default and Anonymous can only receive read-only levels.
//!
//! Use an evaluation only for that folder and snapshot. A successful evaluation
//! may grant no rights. Errors deny the entire request, including fallback.
//! No SOAP parsing, persistence or message submission happens here.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

pub use crate::ews_impersonation_guard::Principal;

pub const MAX_ENTRIES: usize = 256;
pub const MAX_DIRECTORY_ENTRIES: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    AccessDenied,
    LimitExceeded,
    DuplicateUser,
    InvalidPermission,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Account<'a> {
    pub principal: Principal,
    pub sid: &'a str,
}

/// Failed authentication or SID resolution must never become Anonymous.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Caller<'a> {
    Anonymous,
    Authenticated(Account<'a>),
}

/// Supply only explicit grants for this actor and mailbox. In particular,
/// do not derive the send flags from a general mailbox submission check.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MailboxGrants {
    pub grantee: Principal,
    pub mailbox_id: i64,
    pub full_access: bool,
    pub send_as: bool,
    pub send_on_behalf: bool,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum UserId<'a> {
    Sid(&'a str),
    Default,
    Anonymous,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Permission<'a> {
    pub user: UserId<'a>,
    /// Literal PermissionLevel or CalendarPermissionLevel text.
    pub level: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PermissionSet<'a> {
    Folder(&'a [Permission<'a>]),
    Calendar(&'a [Permission<'a>]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FolderKind {
    Ordinary,
    Calendar,
}

pub struct Folder<'a> {
    pub owner: Principal,
    pub mailbox_id: i64,
    pub kind: FolderKind,
    /// One canonical account per relevant SID in the folder's tenant.
    /// Include the authenticated caller even if they have no explicit entry.
    pub directory: &'a [Account<'a>],
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ReadItems {
    #[default]
    None,
    TimeOnly,
    TimeAndSubjectAndLocation,
    FullDetails,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ItemScope {
    #[default]
    None,
    Owned(Principal),
    All,
}

impl ItemScope {
    /// Use the stored creator in this folder, never the message From field.
    pub fn allows(self, creator: Option<Principal>) -> bool {
        match self {
            Self::None => false,
            Self::Owned(actor) => creator == Some(actor),
            Self::All => true,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Rights {
    pub folder_visible: bool,
    pub read_items: ReadItems,
    pub create_items: bool,
    pub create_subfolders: bool,
    pub edit_items: ItemScope,
    pub delete_items: ItemScope,
    pub change_permissions: bool,
    /// Delegated sending only. Sending as oneself is outside this evaluator.
    pub send_as: bool,
    pub send_on_behalf: bool,
}

impl Folder<'_> {
    /// Evaluate the complete stored ACL. An explicit entry (including None)
    /// replaces Default. Anonymous never inherits Default or a mailbox grant.
    pub fn evaluate(
        &self,
        caller: Caller<'_>,
        set: PermissionSet<'_>,
        grants: Option<MailboxGrants>,
    ) -> Result<Rights, Error> {
        let mut rights = self.acl_rights(caller, set)?;
        let Caller::Authenticated(account) = caller else {
            return if grants.is_some() {
                Err(Error::AccessDenied)
            } else {
                Ok(rights)
            };
        };

        if grants.is_some_and(|g| g.grantee != account.principal || g.mailbox_id != self.mailbox_id)
        {
            return Err(Error::AccessDenied);
        }
        let owner = account.principal == self.owner;
        if owner || grants.is_some_and(|g| g.full_access) {
            rights = full_folder_access();
        }
        rights.change_permissions = owner;
        rights.send_as = grants.is_some_and(|g| g.send_as);
        rights.send_on_behalf = grants.is_some_and(|g| g.send_on_behalf);
        Ok(rights)
    }

    /// Check the actual owner independently of both the old and proposed ACL.
    /// Validate the whole replacement before the host applies it atomically.
    pub fn authorize_replacement(
        &self,
        caller: Caller<'_>,
        proposed: PermissionSet<'_>,
    ) -> Result<(), Error> {
        match caller {
            Caller::Authenticated(account) if account.principal == self.owner => {
                self.acl_rights(caller, proposed).map(|_| ())
            }
            _ => Err(Error::AccessDenied),
        }
    }

    fn acl_rights(&self, caller: Caller<'_>, set: PermissionSet<'_>) -> Result<Rights, Error> {
        let entries = match (self.kind, set) {
            (FolderKind::Ordinary, PermissionSet::Folder(entries))
            | (FolderKind::Calendar, PermissionSet::Calendar(entries)) => entries,
            _ => return Err(Error::InvalidPermission),
        };
        if entries.len() > MAX_ENTRIES || self.directory.len() > MAX_DIRECTORY_ENTRIES {
            return Err(Error::LimitExceeded);
        }
        if self.owner.tenant_id <= 0 || self.owner.user_id <= 0 || self.mailbox_id <= 0 {
            return Err(Error::AccessDenied);
        }

        // Refuse ambiguous SID mappings in either direction. Otherwise a
        // second SID for the same account could bypass an explicit None.
        let mut by_sid = BTreeMap::new();
        let mut users = BTreeSet::new();
        for account in self.directory {
            let principal = account.principal;
            if principal.tenant_id != self.owner.tenant_id
                || principal.user_id <= 0
                || !valid_sid(account.sid)
                || !users.insert(principal.user_id)
                || by_sid.insert(account.sid, principal).is_some()
            {
                return Err(Error::AccessDenied);
            }
        }
        let target = match caller {
            Caller::Anonymous => UserId::Anonymous,
            Caller::Authenticated(account) => {
                if !valid_sid(account.sid) || by_sid.get(account.sid) != Some(&account.principal) {
                    return Err(Error::AccessDenied);
                }
                UserId::Sid(account.sid)
            }
        };

        let mut seen = BTreeSet::new();
        let mut explicit = None;
        let mut default = Rights::default();
        for entry in entries {
            let principal = match entry.user {
                UserId::Sid(sid) => {
                    if !valid_sid(sid) {
                        return Err(Error::AccessDenied);
                    }
                    Some(*by_sid.get(sid).ok_or(Error::AccessDenied)?)
                }
                UserId::Anonymous | UserId::Default => None,
            };
            if !seen.insert(entry.user) {
                return Err(Error::DuplicateUser);
            }
            let rights = level_rights(self.kind, entry.level, principal)?;
            if entry.user == target {
                explicit = Some(rights);
            } else if entry.user == UserId::Default && target != UserId::Anonymous {
                default = rights;
            }
        }
        Ok(explicit.unwrap_or(default))
    }
}

// Same canonical domain-account SID profile as ews_impersonation_guard.
fn valid_sid(sid: &str) -> bool {
    if sid.len() > 64 {
        return false;
    }
    let Some(account) = sid.strip_prefix("S-1-5-21-") else {
        return false;
    };
    let mut parts = account.split('-');
    for _ in 0..4 {
        let Some(part) = parts.next() else {
            return false;
        };
        if !part.bytes().all(|b| b.is_ascii_digit())
            || (part.len() > 1 && part.starts_with('0'))
            || part.parse::<u32>().is_err()
        {
            return false;
        }
    }
    parts.next().is_none()
}

fn full_folder_access() -> Rights {
    Rights {
        folder_visible: true,
        read_items: ReadItems::FullDetails,
        create_items: true,
        create_subfolders: true,
        edit_items: ItemScope::All,
        delete_items: ItemScope::All,
        ..Rights::default()
    }
}

fn level_rights(
    kind: FolderKind,
    level: &str,
    principal: Option<Principal>,
) -> Result<Rights, Error> {
    if level.len() > "FreeBusyTimeAndSubjectAndLocation".len() {
        return Err(Error::InvalidPermission);
    }
    let mut rights = Rights::default();
    match (level, principal) {
        ("None", _) => {}
        ("FreeBusyTimeOnly", _) if kind == FolderKind::Calendar => {
            rights.read_items = ReadItems::TimeOnly;
        }
        ("FreeBusyTimeAndSubjectAndLocation", _) if kind == FolderKind::Calendar => {
            rights.read_items = ReadItems::TimeAndSubjectAndLocation;
        }
        ("Reviewer", _) => {
            rights.folder_visible = true;
            rights.read_items = ReadItems::FullDetails;
        }
        // Every writable role below requires an individual account.
        ("Contributor", Some(_)) => {
            rights.folder_visible = true;
            rights.create_items = true;
        }
        ("NoneditingAuthor" | "Author" | "PublishingAuthor", Some(actor)) => {
            let own = ItemScope::Owned(actor);
            rights.folder_visible = true;
            rights.read_items = ReadItems::FullDetails;
            rights.create_items = true;
            rights.create_subfolders = level == "PublishingAuthor";
            if level != "NoneditingAuthor" {
                rights.edit_items = own;
            }
            rights.delete_items = own;
        }
        // The ACL label Owner conveys folder rights only. It cannot establish
        // mailbox ownership, even on an otherwise empty permission set.
        ("Editor" | "PublishingEditor" | "Owner", Some(_)) => {
            rights = full_folder_access();
            rights.create_subfolders = level != "Editor";
        }
        _ => return Err(Error::InvalidPermission),
    }
    Ok(rights)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ItemScope::{All, Owned};
    use PermissionSet::{Calendar, Folder as Ordinary};
    use UserId::{Anonymous, Default, Sid};

    const OWNER: Account<'_> = Account {
        principal: Principal {
            tenant_id: 1,
            user_id: 11,
        },
        sid: "S-1-5-21-1-2-3-1001",
    };
    const USER: Account<'_> = Account {
        principal: Principal {
            tenant_id: 1,
            user_id: 22,
        },
        sid: "S-1-5-21-1-2-3-1002",
    };
    const ACTOR: Caller<'_> = Caller::Authenticated(USER);
    const FULL: MailboxGrants = MailboxGrants {
        grantee: USER.principal,
        mailbox_id: 71,
        full_access: true,
        send_as: false,
        send_on_behalf: false,
    };

    fn folder() -> Folder<'static> {
        Folder {
            owner: OWNER.principal,
            mailbox_id: 71,
            kind: FolderKind::Ordinary,
            directory: &[OWNER, USER],
        }
    }

    fn entry<'a>(user: UserId<'a>, level: &'a str) -> Permission<'a> {
        Permission { user, level }
    }

    #[test]
    fn named_roles_keep_create_edit_and_delete_scopes_distinct() {
        let own = Owned(USER.principal);
        let no = ItemScope::None;
        for (level, create, subfolders, edit, delete) in [
            ("Owner", true, true, All, All),
            ("PublishingEditor", true, true, All, All),
            ("Editor", true, false, All, All),
            ("PublishingAuthor", true, true, own, own),
            ("Author", true, false, own, own),
            ("NoneditingAuthor", true, false, no, own),
            ("Reviewer", false, false, no, no),
            ("Contributor", true, false, no, no),
        ] {
            let entries = [entry(Sid(USER.sid), level)];
            let expected = Rights {
                folder_visible: true,
                read_items: if level == "Contributor" {
                    ReadItems::None
                } else {
                    ReadItems::FullDetails
                },
                create_items: create,
                create_subfolders: subfolders,
                edit_items: edit,
                delete_items: delete,
                ..Rights::default()
            };
            assert_eq!(
                folder().evaluate(ACTOR, Ordinary(&entries), None),
                Ok(expected),
                "{level}"
            );
            let calendar = Folder {
                kind: FolderKind::Calendar,
                ..folder()
            };
            assert_eq!(
                calendar.evaluate(ACTOR, Calendar(&entries), None),
                Ok(expected),
                "{level}"
            );
        }
        assert!(own.allows(Some(USER.principal)));
        assert!(!own.allows(Some(OWNER.principal)));
        assert!(!own.allows(Some(Principal {
            tenant_id: 2,
            ..USER.principal
        })));
        assert!(!own.allows(None));
        assert!(All.allows(Some(OWNER.principal)));
        assert!(!no.allows(Some(USER.principal)));
    }

    #[test]
    fn free_busy_is_calendar_only_and_never_reads_whole_items() {
        let calendar = Folder {
            kind: FolderKind::Calendar,
            ..folder()
        };
        for (level, read_items) in [
            ("FreeBusyTimeOnly", ReadItems::TimeOnly),
            (
                "FreeBusyTimeAndSubjectAndLocation",
                ReadItems::TimeAndSubjectAndLocation,
            ),
        ] {
            let entries = [entry(Default, level)];
            assert_eq!(
                calendar.evaluate(ACTOR, Calendar(&entries), None),
                Ok(Rights {
                    read_items,
                    ..Rights::default()
                })
            );
            let invalid = Err(Error::InvalidPermission);
            assert_eq!(folder().evaluate(ACTOR, Ordinary(&entries), None), invalid);
            assert_eq!(folder().evaluate(ACTOR, Calendar(&entries), None), invalid);
            assert_eq!(calendar.evaluate(ACTOR, Ordinary(&entries), None), invalid);
        }
    }

    #[test]
    fn fallback_is_disjoint_and_explicit_none_wins_in_either_order() {
        let review = entry(Default, "Reviewer");
        let deny = entry(Sid(USER.sid), "None");
        let public = entry(Anonymous, "Reviewer");
        let evaluate =
            |caller, entries: &[Permission<'_>]| folder().evaluate(caller, Ordinary(entries), None);
        let none = Ok(Rights::default());
        let reviewer = Ok(Rights {
            folder_visible: true,
            read_items: ReadItems::FullDetails,
            ..Rights::default()
        });
        assert_eq!(evaluate(ACTOR, &[]), none);
        assert_eq!(evaluate(ACTOR, &[review]), reviewer);
        assert_eq!(evaluate(ACTOR, &[public]), none);
        assert_eq!(evaluate(Caller::Anonymous, &[review]), none);
        assert_eq!(evaluate(Caller::Anonymous, &[public]), reviewer);
        assert_eq!(evaluate(ACTOR, &[review, deny]), none);
        assert_eq!(evaluate(ACTOR, &[deny, review]), none);
        for user in [Anonymous, Default] {
            for level in ["Contributor", "Editor", "Owner"] {
                assert_eq!(
                    evaluate(ACTOR, &[entry(user, level)]),
                    Err(Error::InvalidPermission)
                );
            }
        }
    }

    #[test]
    fn only_the_verified_owner_can_replace_a_valid_set() {
        let owner = Caller::Authenticated(OWNER);
        let entries = [entry(Sid(USER.sid), "Owner")];
        let set = Ordinary(&entries);
        let folder = folder();
        assert!(
            folder
                .evaluate(owner, Ordinary(&[]), None)
                .unwrap()
                .change_permissions
        );
        assert_eq!(folder.authorize_replacement(owner, set), Ok(()));
        assert_eq!(folder.authorize_replacement(owner, Ordinary(&[])), Ok(()));
        for caller in [
            ACTOR,
            Caller::Anonymous,
            Caller::Authenticated(Account {
                sid: USER.sid,
                ..OWNER
            }),
        ] {
            assert_eq!(
                folder.authorize_replacement(caller, set),
                Err(Error::AccessDenied)
            );
        }
        for level in [
            "",
            "Custom",
            "owner",
            "Owner ",
            "FullAccess",
            "SendAs",
            "Unknown",
        ] {
            let bad = [entries[0], entry(Sid(OWNER.sid), level)];
            assert_eq!(
                folder.authorize_replacement(owner, Ordinary(&bad)),
                Err(Error::InvalidPermission)
            );
            assert_eq!(
                folder.evaluate(ACTOR, Ordinary(&bad), Some(FULL)),
                Err(Error::InvalidPermission)
            );
        }
    }

    #[test]
    fn mailbox_grants_are_independent_and_bound_to_the_request() {
        let evaluate = |caller, grant| folder().evaluate(caller, Ordinary(&[]), Some(grant));
        let full = Rights {
            folder_visible: true,
            read_items: ReadItems::FullDetails,
            create_items: true,
            create_subfolders: true,
            edit_items: All,
            delete_items: All,
            ..Rights::default()
        };
        assert_eq!(evaluate(ACTOR, FULL), Ok(full));
        for (send_as, send_on_behalf) in [(true, false), (false, true), (true, true)] {
            let grant = MailboxGrants {
                full_access: false,
                send_as,
                send_on_behalf,
                ..FULL
            };
            assert_eq!(
                evaluate(ACTOR, grant),
                Ok(Rights {
                    send_as,
                    send_on_behalf,
                    ..Rights::default()
                })
            );
            assert_eq!(
                evaluate(
                    ACTOR,
                    MailboxGrants {
                        full_access: true,
                        ..grant
                    }
                ),
                Ok(Rights {
                    send_as,
                    send_on_behalf,
                    ..full
                })
            );
        }
        assert_eq!(evaluate(Caller::Anonymous, FULL), Err(Error::AccessDenied));
        for grant in [
            MailboxGrants {
                mailbox_id: 72,
                ..FULL
            },
            MailboxGrants {
                grantee: OWNER.principal,
                ..FULL
            },
            MailboxGrants {
                grantee: Principal {
                    tenant_id: 2,
                    ..USER.principal
                },
                ..FULL
            },
        ] {
            assert_eq!(evaluate(ACTOR, grant), Err(Error::AccessDenied));
        }
    }

    #[test]
    fn unknown_or_foreign_accounts_cannot_receive_fallback_or_grants() {
        let entries = [entry(Default, "Reviewer"), entry(Anonymous, "Reviewer")];
        let foreign = Account {
            principal: Principal {
                tenant_id: 2,
                ..USER.principal
            },
            ..USER
        };
        let unknown = Account {
            sid: "S-1-5-21-1-2-3-9999",
            ..USER
        };
        let denied = Err(Error::AccessDenied);
        for caller in [
            foreign,
            unknown,
            Account {
                sid: OWNER.sid,
                ..USER
            },
        ] {
            assert_eq!(
                folder().evaluate(Caller::Authenticated(caller), Ordinary(&entries), None),
                denied
            );
        }
        for directory in [
            [OWNER, foreign],
            [USER, unknown],
            [
                USER,
                Account {
                    sid: USER.sid,
                    ..OWNER
                },
            ],
        ] {
            let folder = Folder {
                directory: &directory,
                ..folder()
            };
            assert_eq!(
                folder.evaluate(ACTOR, Ordinary(&entries), Some(FULL)),
                denied
            );
        }
        let bad = [
            entry(Sid(USER.sid), "Editor"),
            entry(Sid(unknown.sid), "None"),
        ];
        assert_eq!(folder().evaluate(ACTOR, Ordinary(&bad), None), denied);
        assert_eq!(
            folder().authorize_replacement(Caller::Authenticated(OWNER), Ordinary(&bad)),
            Err(Error::AccessDenied)
        );
    }

    #[test]
    fn malformed_sids_are_denied_even_when_the_directory_matches() {
        for sid in [
            "",
            "Anonymous",
            "Default",
            "S-1-5-21-1-2-3-1002 ",
            "S-1-5-21-1-2-3-01002",
            "S-1-5-21-1-2-3-4294967296",
            "S-1-5-21-1-2-3",
            "S-1-5-21-1-2-3-1002-4",
            &"x".repeat(65),
        ] {
            let account = Account { sid, ..USER };
            let target = Folder {
                directory: &[OWNER, account],
                ..folder()
            };
            let entries = [entry(Sid(sid), "Editor")];
            assert_eq!(
                target.evaluate(
                    Caller::Authenticated(account),
                    Ordinary(&entries),
                    Some(FULL)
                ),
                Err(Error::AccessDenied)
            );
        }
    }

    #[test]
    fn duplicates_are_rejected_even_after_an_explicit_match() {
        for user in [Sid(USER.sid), Default, Anonymous] {
            let entries = [entry(user, "Reviewer"), entry(user, "None")];
            assert_eq!(
                folder().evaluate(ACTOR, Ordinary(&entries), None),
                Err(Error::DuplicateUser)
            );
        }
    }

    #[test]
    fn limits_are_inclusive_and_never_truncate() {
        let sids: Vec<_> = (1..=MAX_DIRECTORY_ENTRIES)
            .map(|rid| format!("S-1-5-21-2-3-4-{rid}"))
            .collect();
        let mut directory: Vec<_> = sids
            .iter()
            .enumerate()
            .map(|(index, sid)| Account {
                principal: Principal {
                    tenant_id: 1,
                    user_id: i64::try_from(index).unwrap() + 1,
                },
                sid,
            })
            .collect();
        let entries: Vec<_> = sids
            .iter()
            .take(MAX_ENTRIES + 1)
            .map(|sid| entry(Sid(sid), "Reviewer"))
            .collect();
        let caller = Caller::Authenticated(directory[0]);
        let target = Folder {
            directory: &directory,
            ..folder()
        };
        assert_eq!(
            target
                .evaluate(caller, Ordinary(&entries[..MAX_ENTRIES]), None)
                .unwrap()
                .read_items,
            ReadItems::FullDetails
        );
        assert_eq!(
            target.evaluate(caller, Ordinary(&entries), None),
            Err(Error::LimitExceeded)
        );
        directory.push(USER);
        let target = Folder {
            directory: &directory,
            ..folder()
        };
        assert_eq!(
            target.evaluate(caller, Ordinary(&[]), None),
            Err(Error::LimitExceeded)
        );
    }
}

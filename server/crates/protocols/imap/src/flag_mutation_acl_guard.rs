//! RFC 4314 preflight for STORE and UID STORE, including .SILENT.
//! Check every target against the same locked snapshot before writing any
//! rows. The caller owns sequence resolution, version checks and commit.
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::EffectiveRights;
pub use crate::condstore_sync_guard::Operation;
use crate::multiappend_batch_plan::{MAX_FLAGS, MAX_FLAG_BYTES};
use crate::notify_event_guard::Folder;
use crate::shared_namespace::Permission;

/// Fresh authority and policy for the authenticated selection.
pub struct Snapshot<'a> {
    pub folder: Folder,
    pub rights: &'a EffectiveRights,
    pub read_only: bool,
    /// Complete list of server-managed keywords. An empty list explicitly
    /// permits ordinary keywords subject to the w right.
    pub immutable_keywords: &'a [&'a str],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidScope,
    AccessDenied,
    ReadOnly,
    InvalidPolicy,
    InvalidFlag,
    ImmutableFlag,
    LimitExceeded,
}

fn contains(flags: &[&str], name: &str) -> bool {
    flags.iter().any(|flag| flag.eq_ignore_ascii_case(name))
}

// Bound each list before comparing names. Duplicate spellings would make
// both the stored state and the resulting flag count ambiguous.
fn validate_list(mut flags: &[&str]) -> Result<(), Error> {
    if flags.len() > MAX_FLAGS {
        return Err(Error::LimitExceeded);
    }
    while let Some((flag, rest)) = flags.split_first() {
        if flag.is_empty() || flag.len() > MAX_FLAG_BYTES || contains(rest, flag) {
            return Err(Error::InvalidFlag);
        }
        flags = rest;
    }
    Ok(())
}

fn keyword_atom(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_graphic() && !b"(){%*\"\\]".contains(&b))
}

fn required_right(flag: &str) -> Result<Permission, Error> {
    if flag.eq_ignore_ascii_case(r"\Seen") {
        return Ok(Permission::SetSeen);
    }
    if flag.eq_ignore_ascii_case(r"\Deleted") {
        return Ok(Permission::SetDeleted);
    }
    if contains(&[r"\Answered", r"\Flagged", r"\Draft"], flag) {
        return Ok(Permission::WriteFlags);
    }
    // Never let a keyword patch address a system flag via its storage name.
    if flag.eq_ignore_ascii_case(r"\Recent")
        || contains(
            &[
                "$seen",
                "$deleted",
                "$answered",
                "$flagged",
                "$draft",
                "$recent",
            ],
            flag,
        )
    {
        return Err(Error::ImmutableFlag);
    }
    if !keyword_atom(flag) {
        return Err(Error::InvalidFlag);
    }
    Ok(Permission::WriteFlags)
}

impl Snapshot<'_> {
    /// Supply the row's authoritative folder and complete persistent flags.
    /// Session-only \Recent must stay outside the stored set. Flags compare
    /// case-insensitively. As in CONDSTORE, the 64-flag ceiling includes both
    /// keywords and system flags, each at most 64 bytes.
    pub fn authorize_store(
        &self,
        folder: Folder,
        current: &[&str],
        operation: Operation,
        requested: &[&str],
    ) -> Result<(), Error> {
        let key = folder.key;
        if folder != self.folder
            || folder.tenant_id <= 0
            || key.user_id <= 0
            || key.mailbox_id <= 0
            || key.tag_id <= 0
        {
            return Err(Error::InvalidScope);
        }
        if !self.rights.allows(Permission::Read) {
            return Err(Error::AccessDenied);
        }
        if self.read_only {
            return Err(Error::ReadOnly);
        }
        validate_list(self.immutable_keywords).map_err(|_| Error::InvalidPolicy)?;
        if !self
            .immutable_keywords
            .iter()
            .all(|name| keyword_atom(name))
        {
            return Err(Error::InvalidPolicy);
        }
        validate_list(current)?;
        validate_list(requested)?;

        // FLAGS can implicitly clear any old flag. Match CONDSTORE by
        // checking rights over both sets, even for retained flags.
        for &flag in current {
            let right = required_right(flag)?;
            if operation == Operation::Replace {
                if !self.rights.allows(right) {
                    return Err(Error::AccessDenied);
                }
                if contains(self.immutable_keywords, flag) && !contains(requested, flag) {
                    return Err(Error::ImmutableFlag);
                }
            }
        }
        let mut count = current.len();
        for &flag in requested {
            if !self.rights.allows(required_right(flag)?) {
                return Err(Error::AccessDenied);
            }
            let present = contains(current, flag);
            if contains(self.immutable_keywords, flag)
                && !(operation == Operation::Replace && present)
            {
                return Err(Error::ImmutableFlag);
            }
            if operation == Operation::Add && !present {
                count = count.checked_add(1).ok_or(Error::LimitExceeded)?;
                if count > MAX_FLAGS {
                    return Err(Error::LimitExceeded);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole};
    use crate::idle_notify::FolderKey;
    use crate::shared_namespace::Grant;
    use Operation::{Add, Remove, Replace};
    use Permission::{Read, SetDeleted, SetSeen, WriteFlags};

    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };

    fn snapshot(rights: &EffectiveRights) -> Snapshot<'_> {
        Snapshot {
            folder: FOLDER,
            rights,
            read_only: false,
            immutable_keywords: &["Locked"],
        }
    }

    #[test]
    fn each_operation_requires_the_exact_right_in_addition_to_read() {
        for (flag, required) in [
            (r"\sEEn", SetSeen),
            (r"\DELETED", SetDeleted),
            (r"\Answered", WriteFlags),
            (r"\Flagged", WriteFlags),
            (r"\draft", WriteFlags),
            ("$Forwarded", WriteFlags),
            ("Project-1", WriteFlags),
        ] {
            for grant in [SetSeen, SetDeleted, WriteFlags] {
                let rights = evaluate(Grant::Active(&[Read, grant]), "");
                let acl = snapshot(&rights);
                let expected = if grant == required {
                    Ok(())
                } else {
                    Err(Error::AccessDenied)
                };
                for op in [Add, Remove, Replace] {
                    assert_eq!(acl.authorize_store(FOLDER, &[], op, &[flag]), expected);
                    assert_eq!(acl.authorize_store(FOLDER, &[flag], op, &[flag]), expected);
                }
                assert_eq!(acl.authorize_store(FOLDER, &[flag], Replace, &[]), expected);
            }
        }
    }

    #[test]
    fn mixed_requests_and_implicit_clears_honor_negative_rights() {
        let all = [r"\Seen", "Project", r"\Deleted"];
        for mask in ["-s", "-w", "-t"] {
            let rights = evaluate(DelegateRole::Owner.grant(), mask);
            let acl = snapshot(&rights);
            for op in [Add, Remove, Replace] {
                assert_eq!(
                    acl.authorize_store(FOLDER, &all, op, &all),
                    Err(Error::AccessDenied)
                );
            }
            assert_eq!(
                acl.authorize_store(FOLDER, &all, Replace, &[]),
                Err(Error::AccessDenied)
            );
        }
        let rights = evaluate(Grant::Active(&[Read, SetSeen]), "");
        for op in [Add, Remove] {
            assert_eq!(
                snapshot(&rights).authorize_store(FOLDER, &all, op, &[r"\Seen"]),
                Ok(())
            );
        }
    }

    #[test]
    fn empty_requests_still_check_scope_authority_and_policy() {
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let acl = snapshot(&owner);
        let check = |s: Snapshot<'_>| s.authorize_store(FOLDER, &[], Add, &[]);
        for rights in [
            evaluate(Grant::Revoked, ""),
            evaluate(DelegateRole::Owner.grant(), "-r"),
        ] {
            assert_eq!(check(snapshot(&rights)), Err(Error::AccessDenied));
        }
        assert_eq!(
            check(Snapshot {
                read_only: true,
                ..acl
            }),
            Err(Error::ReadOnly)
        );
        for folder in [
            Folder {
                tenant_id: 2,
                ..FOLDER
            },
            Folder {
                key: FolderKey {
                    tag_id: 5,
                    ..FOLDER.key
                },
                ..FOLDER
            },
        ] {
            assert_eq!(check(Snapshot { folder, ..acl }), Err(Error::InvalidScope));
        }
        let invalid = Folder {
            tenant_id: 0,
            ..FOLDER
        };
        assert_eq!(
            Snapshot {
                folder: invalid,
                ..acl
            }
            .authorize_store(invalid, &[], Add, &[]),
            Err(Error::InvalidScope)
        );
        for immutable_keywords in [
            &["dup", "DUP"][..],
            &[r"\Seen"],
            &["a\n"],
            &["a"; MAX_FLAGS + 1],
        ] {
            assert_eq!(
                check(Snapshot {
                    immutable_keywords,
                    ..acl
                }),
                Err(Error::InvalidPolicy)
            );
        }
    }

    #[test]
    fn immutable_membership_survives_replacement_and_cannot_be_targeted() {
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let acl = snapshot(&owner);
        for op in [Add, Remove, Replace] {
            assert_eq!(
                acl.authorize_store(FOLDER, &[], op, &["lOcKeD"]),
                Err(Error::ImmutableFlag)
            );
        }
        let old = ["LOCKED", "other"];
        assert_eq!(
            acl.authorize_store(FOLDER, &old, Remove, &["locked"]),
            Err(Error::ImmutableFlag)
        );
        assert_eq!(
            acl.authorize_store(FOLDER, &old, Replace, &["other"]),
            Err(Error::ImmutableFlag)
        );
        assert_eq!(
            acl.authorize_store(FOLDER, &old, Replace, &["Locked"]),
            Ok(())
        );
        assert_eq!(
            acl.authorize_store(FOLDER, &old, Remove, &["OTHER"]),
            Ok(())
        );
    }

    #[test]
    fn recent_and_system_aliases_are_never_writable() {
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let acl = snapshot(&owner);
        for name in [
            r"\rECENT",
            "$Seen",
            "$DELETED",
            "$answered",
            "$Flagged",
            "$draft",
            "$recent",
        ] {
            for op in [Add, Remove, Replace] {
                assert_eq!(
                    acl.authorize_store(FOLDER, &[], op, &[name]),
                    Err(Error::ImmutableFlag)
                );
            }
            assert_eq!(
                acl.authorize_store(FOLDER, &[name], Replace, &[]),
                Err(Error::ImmutableFlag)
            );
        }
    }

    #[test]
    fn malformed_or_duplicate_names_in_either_list_deny_the_whole_request() {
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let acl = snapshot(&owner);
        let invalid = |flags: &[&str]| {
            assert_eq!(
                acl.authorize_store(FOLDER, &[], Add, flags),
                Err(Error::InvalidFlag)
            );
            assert_eq!(
                acl.authorize_store(FOLDER, flags, Replace, &[]),
                Err(Error::InvalidFlag)
            );
        };
        for name in ["", r"\*", r"\Other", r"\Seen ", "a\u{e0001}"] {
            invalid(&["ok", name]);
        }
        for ch in " (){%*\"\\]\t\r\n\0\u{7f}\u{200b}\u{202e}\u{feff}".chars() {
            invalid(&[&format!("a{ch}b")]);
        }
        invalid(&["project", "PROJECT"]);
        invalid(&[r"\seen", r"\Seen"]);
        invalid(&[&"x".repeat(MAX_FLAG_BYTES + 1)]);
    }

    #[test]
    fn caps_cover_input_and_result_without_double_counting_existing_keywords() {
        let owner = evaluate(DelegateRole::Owner.grant(), "");
        let acl = snapshot(&owner);
        let names: Vec<_> = (0..MAX_FLAGS).map(|n| format!("k{n}")).collect();
        let full: Vec<_> = names.iter().map(String::as_str).collect();
        let longest = "x".repeat(MAX_FLAG_BYTES);
        assert_eq!(acl.authorize_store(FOLDER, &[], Add, &full), Ok(()));
        assert_eq!(acl.authorize_store(FOLDER, &full, Add, &["K0"]), Ok(()));
        assert_eq!(
            acl.authorize_store(FOLDER, &full, Replace, &[&longest]),
            Ok(())
        );
        assert_eq!(
            acl.authorize_store(FOLDER, &full, Add, &["new"]),
            Err(Error::LimitExceeded)
        );
        let oversized = ["a"; MAX_FLAGS + 1];
        assert_eq!(
            acl.authorize_store(FOLDER, &[], Remove, &oversized),
            Err(Error::LimitExceeded)
        );
        assert_eq!(
            acl.authorize_store(FOLDER, &oversized, Replace, &[]),
            Err(Error::LimitExceeded)
        );
    }
}

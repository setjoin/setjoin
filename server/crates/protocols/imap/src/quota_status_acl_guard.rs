//! RFC 2087/9208 user commands for one resolved mailbox. Supply a fresh,
//! complete snapshot and an independent authenticated scope on every call.
//! Only errors are suitable for logging. Encode successful replies with
//! [crate::quota_move] after the read transaction completes.
#![forbid(unsafe_code)]

use crate::quota_move::{QuotaResource, QuotaRoot};
pub use crate::quota_root_guard::{Delta, Error, Receipt, Scope, Snapshot, MAX_NAME_BYTES};

pub enum Command<'a> {
    /// Decoded, case-sensitive root name. The default root is "".
    GetQuota(&'a str),
    GetQuotaRoot,
    /// Reject before resolving a root or inspecting proposed limits.
    SetQuota,
}

pub enum Response<'a> {
    Quota(QuotaRoot<'a>),
    QuotaRoot(Vec<QuotaRoot<'a>>),
}

fn validate_name(name: &str) -> Result<(), Error> {
    if name.len() > MAX_NAME_BYTES
        || name.chars().any(|ch| {
            ch.is_control()
                || matches!(
                    ch,
                    '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                        | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                        | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
                )
        })
    {
        return Err(Error::InvalidRoot);
    }
    Ok(())
}

fn checked_roots<'a>(
    authenticated: Scope,
    snapshot: &Snapshot<'a>,
    delta: Delta,
) -> Result<Vec<QuotaRoot<'a>>, Error> {
    // The shared guard checks Lookup and Read, bounds and uniqueness, and
    // binds every row to the same tenant, user and mailbox before disclosure.
    let roots = snapshot.get_quota_root(authenticated)?.data;
    for root in &roots {
        validate_name(root.name)?;
        for quota in root.resources {
            let charge = match quota.resource {
                QuotaResource::Storage => delta.storage,
                QuotaResource::Message => delta.messages,
                QuotaResource::Mailbox => delta.mailboxes,
                QuotaResource::AnnotationStorage => 0,
            };
            let projected = quota.usage.checked_add(charge).ok_or(Error::Overflow)?;
            if projected > i64::MAX as u64 || quota.limit > i64::MAX as u64 {
                return Err(Error::Overflow);
            }
        }
    }
    Ok(roots)
}

/// Mailbox Administer never grants server quota administration. GETQUOTA
/// can only name a root in the same authorized set as GETQUOTAROOT.
pub fn authorize<'a>(
    authenticated: Scope,
    snapshot: &Snapshot<'a>,
    command: Command<'_>,
) -> Result<Response<'a>, Error> {
    match command {
        Command::SetQuota => Err(Error::AccessDenied),
        Command::GetQuotaRoot => {
            checked_roots(authenticated, snapshot, Delta::default()).map(Response::QuotaRoot)
        }
        Command::GetQuota(name) => {
            let roots = checked_roots(authenticated, snapshot, Delta::default())?;
            validate_name(name)?;
            roots
                .into_iter()
                .find(|root| root.name == name)
                .map(Response::Quota)
                .ok_or(Error::AccessDenied)
        }
    }
}

/// Check projected counters before applying the existing per-root limits.
/// STORAGE is in 1024-octet units. This neither reserves space nor grants
/// write access. Recheck quota and permissions in the committing transaction.
pub fn preflight(
    authenticated: Scope,
    snapshot: &Snapshot<'_>,
    delta: Delta,
) -> Result<Receipt, Error> {
    checked_roots(authenticated, snapshot, delta)?;
    snapshot.preflight(authenticated, delta)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::{evaluate, DelegateRole, EffectiveRights};
    use crate::quota_move::{encode_getquotaroot, Quota, QuotaResource::*};
    use crate::quota_root_guard::{ScopedRoot, MAX_ROOTS};
    use crate::shared_namespace::{Grant, Permission};

    const AUTH: Scope = Scope {
        tenant_id: 1,
        user_id: 2,
        mailbox_id: 3,
    };
    const MAX: u64 = i64::MAX as u64;

    fn row<'a>(name: &'a str, resources: &'a [Quota]) -> ScopedRoot<'a> {
        ScopedRoot {
            scope: AUTH,
            root: QuotaRoot { name, resources },
        }
    }

    fn snapshot<'a>(rights: &'a EffectiveRights, roots: &'a [ScopedRoot<'a>]) -> Snapshot<'a> {
        Snapshot {
            scope: AUTH,
            rights,
            roots,
        }
    }

    fn rejected(auth: Scope, view: &Snapshot<'_>, error: Error) {
        for command in [Command::GetQuota(""), Command::GetQuotaRoot] {
            assert_eq!(authorize(auth, view, command).err(), Some(error));
        }
        assert_eq!(preflight(auth, view, Delta::default()), Err(error));
    }

    #[test]
    fn lookup_and_read_are_independent_even_for_empty_mailboxes() {
        let roots = [row("", &[])];
        for rights in [
            evaluate(Grant::Revoked, ""),
            evaluate(Grant::Active(&[Permission::Read]), ""),
            evaluate(Grant::Active(&[Permission::Lookup]), ""),
            evaluate(DelegateRole::Owner.grant(), "-l"),
            evaluate(DelegateRole::Owner.grant(), "-r"),
            evaluate(DelegateRole::Owner.grant(), "-?"),
        ] {
            rejected(AUTH, &snapshot(&rights, &roots), Error::AccessDenied);
            rejected(AUTH, &snapshot(&rights, &[]), Error::AccessDenied);
        }
    }

    #[test]
    fn setquota_always_denies_without_probing_the_snapshot() {
        let roots = [row("", &[])];
        let invalid = [row("\n", &[])];
        for grant in [
            Grant::Revoked,
            DelegateRole::FullAccess.grant(),
            DelegateRole::Owner.grant(),
        ] {
            let rights = evaluate(grant, "");
            for view in [snapshot(&rights, &roots), snapshot(&rights, &invalid)] {
                assert_eq!(
                    authorize(AUTH, &view, Command::SetQuota).err(),
                    Some(Error::AccessDenied)
                );
            }
        }
    }

    #[test]
    fn foreign_rows_deny_the_whole_response_before_name_or_counter_errors() {
        let rights = evaluate(DelegateRole::Owner.grant(), "");
        let invalid = [Quota {
            resource: Storage,
            usage: u64::MAX,
            limit: 0,
        }];
        for foreign in [
            Scope {
                tenant_id: 4,
                ..AUTH
            },
            Scope { user_id: 4, ..AUTH },
            Scope {
                mailbox_id: 4,
                ..AUTH
            },
        ] {
            rejected(foreign, &snapshot(&rights, &[]), Error::AccessDenied);
            let roots = [
                row("", &invalid),
                ScopedRoot {
                    scope: foreign,
                    ..row("", &[])
                },
            ];
            rejected(AUTH, &snapshot(&rights, &roots), Error::AccessDenied);
        }
        for scope in [
            Scope {
                tenant_id: 0,
                ..AUTH
            },
            Scope {
                user_id: -1,
                ..AUTH
            },
            Scope {
                mailbox_id: 0,
                ..AUTH
            },
        ] {
            let view = Snapshot {
                scope,
                ..snapshot(&rights, &[])
            };
            rejected(scope, &view, Error::AccessDenied);
        }
    }

    #[test]
    fn exact_reads_preserve_order_default_root_and_existing_overages() -> Result<(), Error> {
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let resources = [Quota {
            resource: Message,
            usage: 2,
            limit: 1,
        }];
        let roots = [row("", &[]), row("Team", &resources)];
        let view = snapshot(&rights, &roots);
        for row in roots {
            let Response::Quota(root) = authorize(AUTH, &view, Command::GetQuota(row.root.name))?
            else {
                panic!("expected one QUOTA");
            };
            assert_eq!(root, row.root);
        }
        for missing in ["team", "unknown"] {
            assert_eq!(
                authorize(AUTH, &view, Command::GetQuota(missing)).err(),
                Some(Error::AccessDenied)
            );
        }
        let Response::QuotaRoot(all) = authorize(AUTH, &view, Command::GetQuotaRoot)? else {
            panic!("expected QUOTAROOT");
        };
        assert_eq!(
            encode_getquotaroot("INBOX", &all).as_deref(),
            Ok(concat!(
                "* QUOTAROOT \"INBOX\" \"\" \"Team\"\r\n",
                "* QUOTA \"\" ()\r\n",
                "* QUOTA \"Team\" (MESSAGE 2 1)\r\n"
            ))
        );
        assert_eq!(
            preflight(AUTH, &view, Delta::default()),
            Err(Error::OverQuota(Message))
        );
        let empty = snapshot(&rights, &[]);
        assert!(matches!(
            authorize(AUTH, &empty, Command::GetQuotaRoot)?,
            Response::QuotaRoot(roots) if roots.is_empty()
        ));
        assert_eq!(
            authorize(AUTH, &empty, Command::GetQuota("")).err(),
            Some(Error::AccessDenied)
        );
        Ok(())
    }

    #[test]
    fn invalid_names_are_rejected_on_both_sides_without_echoing_input() {
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        let boundary = "x".repeat(MAX_NAME_BYTES);
        let roots = [row(&boundary, &[])];
        let view = snapshot(&rights, &roots);
        assert!(authorize(AUTH, &view, Command::GetQuota(&boundary)).is_ok());
        for ch in [
            '\t',
            '\n',
            '\r',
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
            '\u{e007f}',
        ] {
            let name = format!("private{ch}root");
            let error = authorize(AUTH, &view, Command::GetQuota(&name)).err();
            assert_eq!(format!("{error:?}"), "Some(InvalidRoot)");
            let bad = [row("", &[]), row(&name, &[])];
            rejected(AUTH, &snapshot(&rights, &bad), Error::InvalidRoot);
        }
        let oversized = format!("{boundary}x");
        assert_eq!(
            authorize(AUTH, &view, Command::GetQuota(&oversized)).err(),
            Some(Error::InvalidRoot)
        );
        let repeated = row("", &[]);
        rejected(
            AUTH,
            &snapshot(&rights, &[repeated; 2]),
            Error::DuplicateRoot,
        );
        rejected(
            AUTH,
            &snapshot(&rights, &[repeated; MAX_ROOTS + 1]),
            Error::Capacity,
        );
    }

    #[test]
    fn storage_and_message_counts_reject_unsigned_and_signed_overflow() {
        let rights = evaluate(DelegateRole::Reviewer.grant(), "");
        for resource in [Storage, Message] {
            for (usage, limit) in [(MAX + 1, 0), (0, MAX + 1), (u64::MAX, u64::MAX)] {
                let resources = [Quota {
                    resource,
                    usage,
                    limit,
                }];
                let roots = [row("", &[]), row("late", &resources)];
                rejected(AUTH, &snapshot(&rights, &roots), Error::Overflow);
            }
            let resources = [Quota {
                resource,
                usage: MAX - 1,
                limit: MAX,
            }];
            let roots = [row("", &resources)];
            let view = snapshot(&rights, &roots);
            assert!(authorize(AUTH, &view, Command::GetQuota("")).is_ok());
            for charge in [1, 2, u64::MAX] {
                let mut delta = Delta::default();
                if resource == Storage {
                    delta.storage = charge;
                } else {
                    delta.messages = charge;
                }
                let result = preflight(AUTH, &view, delta);
                if charge == 1 {
                    assert!(result.is_ok());
                } else {
                    assert_eq!(result, Err(Error::Overflow));
                }
            }
        }
    }
}

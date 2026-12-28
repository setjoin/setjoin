//! Stage B (#1553, #1568). Check each resolved target before disclosing it
//! or accepting a literal. Omit denied LIST entries. For other commands use
//! the tagged failure body from [Denial::response].
//!
//! Supply fresh principals after protocol admission and recheck under the
//! reducer's locks. This preflight reserves no bytes and grants no purge or
//! submission capability. EXPUNGE still needs [crate::imap_recoverable_hold_guard].
#![forbid(unsafe_code)]

use crate::acl_rights_matrix::evaluate;
use crate::shared_namespace::{Grant, Permission};
use setjoin_authz::principals::{
    DelegatePermission, MailboxAuthority, MailboxPrincipal, UserPrincipal,
};
use setjoin_contracts::ids::Generation;
use std::fmt;

/// Pin the owner independently of the authenticated actor, including on
/// delegated selections. Never derive these fields from a client path.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub owner_id: i64,
    pub actor_id: i64,
    pub generation: Generation,
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

/// Classify by server identity, even through aliases. Omit the entire ACL
/// on unknown classification. Only explicitly exposed Deletions can be read.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum FolderKind {
    Ordinary,
    RecoverableItems,
    Deletions { owner_visible: bool },
    Versions,
    Purges,
    DiscoveryHolds,
    SubstrateHolds,
}

#[derive(Clone, Copy)]
pub struct FolderAcl<'a> {
    pub scope: Scope,
    pub tag_id: i64,
    pub kind: FolderKind,
    pub grant: Grant<'a>,
    pub negative_rights: &'a str,
    /// Include both the session's read-only selection and current restrictions.
    pub read_only: bool,
}

/// Primary mailbox bytes, including outstanding reservations. Never credit
/// uncommitted deletions or substitute the Recoverable Items store's usage.
#[derive(Clone, Copy)]
pub struct Quota {
    pub scope: Scope,
    pub used: i64,
    pub issue_warning: i64,
    pub prohibit_send: i64,
    pub prohibit_send_receive: i64,
}

/// Independently resolved live state. Use None for missing, ambiguous or
/// incomplete evidence. Never fill a failed lookup from a cached selection.
#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub scope: Scope,
    pub active: bool,
    pub authority: &'a MailboxAuthority,
    pub folder: Option<FolderAcl<'a>>,
    pub quota: Option<Quota>,
}

impl fmt::Debug for Snapshot<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Snapshot([redacted])")
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Operation {
    List,
    /// SELECT for reading, EXAMINE, STATUS and non-mutating FETCH.
    Read,
    SetSeen,
    WriteFlags,
    SetDeleted,
    /// Destination charge for APPEND or COPY, in exact octets.
    Append {
        bytes: i64,
    },
}

#[derive(Clone, Copy)]
pub enum Command {
    Folder {
        tag_id: i64,
        operation: Operation,
    },
    /// Independent identity and quota check for a submission handoff.
    /// Supply zero when no copy will be stored. This grants no folder access.
    SendAs {
        sent_copy_bytes: i64,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub enum Admission {
    Allow,
    IssueWarning,
    /// Incoming storage is still allowed at the send-only threshold.
    ReceiveOnly,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    AccessDenied,
    OverQuota,
}

impl Denial {
    pub const fn response(self) -> &'static str {
        match self {
            Self::AccessDenied => "NO [NOPERM] Access denied",
            Self::OverQuota => "NO [OVERQUOTA] Mailbox quota exceeded",
        }
    }
}

/// Check every affected right for multi-flag STORE and both targets for COPY.
/// Require a direct, eligible session. The principal and the locked lookup
/// must agree even if a delegation has changed within the pinned generation.
pub fn preflight(
    user: &UserPrincipal,
    mailbox: &MailboxPrincipal,
    pinned: Scope,
    command: Command,
    live: Option<Snapshot<'_>>,
) -> Result<Admission, Denial> {
    if user.domain_id() != Some(pinned.tenant_id)
        || user.user().get() != pinned.actor_id
        || user.generation() != pinned.generation
        || user.is_guest()
        || user.impersonator().is_some()
        || user.agent_grant_id().is_some()
        || mailbox.actor() != user.user()
        || mailbox.mailbox().get() != pinned.mailbox_id
        || mailbox.generation() != pinned.generation
        || mailbox.impersonator().is_some()
        || mailbox.agent_grant_id().is_some()
    {
        return Err(Denial::AccessDenied);
    }
    check(pinned, mailbox.authority(), command, live)
}

fn check(
    pinned: Scope,
    authority: &MailboxAuthority,
    command: Command,
    live: Option<Snapshot<'_>>,
) -> Result<Admission, Denial> {
    let live = live.ok_or(Denial::AccessDenied)?;
    if pinned.tenant_id <= 0
        || pinned.mailbox_id <= 0
        || pinned.owner_id <= 0
        || pinned.actor_id <= 0
        || pinned.generation == Generation(0)
        || pinned != live.scope
        || !live.active
        || authority != live.authority
        || authority.is_owner() != (pinned.actor_id == pinned.owner_id)
    {
        return Err(Denial::AccessDenied);
    }

    // Finish authorization before evaluating quota to avoid a usage oracle.
    let (added, sending) = match command {
        Command::SendAs { sent_copy_bytes } => {
            if !authority.can_send_as() {
                return Err(Denial::AccessDenied);
            }
            (sent_copy_bytes, true)
        }
        Command::Folder { tag_id, operation } => {
            let acl = live.folder.ok_or(Denial::AccessDenied)?;
            if tag_id <= 0 || tag_id != acl.tag_id || pinned != acl.scope {
                return Err(Denial::AccessDenied);
            }
            acl.authorize(authority, operation)?;
            let Operation::Append { bytes } = operation else {
                return Ok(Admission::Allow);
            };
            (bytes, false)
        }
    };

    let quota = live.quota.ok_or(Denial::AccessDenied)?;
    if quota.scope != pinned {
        return Err(Denial::AccessDenied);
    }
    quota.project(added, sending)
}

impl FolderAcl<'_> {
    fn authorize(self, authority: &MailboxAuthority, op: Operation) -> Result<(), Denial> {
        // The general can_read gate also admits submission-only delegates.
        if !authority.has(DelegatePermission::Read) && !authority.can_mutate() {
            return Err(Denial::AccessDenied);
        }
        let rights = evaluate(self.grant, self.negative_rights);
        let needs_read = op != Operation::List || self.kind != FolderKind::Ordinary;
        if !rights.allows(Permission::Lookup) || (needs_read && !rights.allows(Permission::Read)) {
            return Err(Denial::AccessDenied);
        }
        match self.kind {
            FolderKind::Ordinary => {}
            FolderKind::Deletions {
                owner_visible: true,
            } if authority.is_owner() && matches!(op, Operation::List | Operation::Read) => {}
            _ => return Err(Denial::AccessDenied),
        }
        let required = match op {
            Operation::List | Operation::Read => return Ok(()),
            Operation::SetSeen => Permission::SetSeen,
            Operation::WriteFlags => Permission::WriteFlags,
            Operation::SetDeleted => Permission::SetDeleted,
            Operation::Append { .. } => Permission::Insert,
        };
        if self.read_only || !authority.can_mutate() || !rights.allows(required) {
            return Err(Denial::AccessDenied);
        }
        Ok(())
    }
}

impl Quota {
    // Match the signed mailbox storage contract. Thresholds are inclusive
    // and may coincide, so evaluate the strictest limit first.
    fn project(self, added: i64, sending: bool) -> Result<Admission, Denial> {
        if self.used < 0
            || added < 0
            || self.issue_warning < 0
            || self.issue_warning > self.prohibit_send
            || self.prohibit_send > self.prohibit_send_receive
        {
            return Err(Denial::AccessDenied);
        }
        let projected = self.used.checked_add(added).ok_or(Denial::AccessDenied)?;
        if projected >= self.prohibit_send_receive || (sending && projected >= self.prohibit_send) {
            Err(Denial::OverQuota)
        } else if projected >= self.prohibit_send {
            Ok(Admission::ReceiveOnly)
        } else if projected >= self.issue_warning {
            Ok(Admission::IssueWarning)
        } else {
            Ok(Admission::Allow)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl_rights_matrix::DelegateRole;
    use Admission::{Allow, IssueWarning, ReceiveOnly};
    use DelegatePermission::{FullAccess, ManageCalendar, Read, SendAs, SendOnBehalf};
    use Denial::{AccessDenied, OverQuota};
    use MailboxAuthority::Delegated;

    static OWNER_AUTHORITY: MailboxAuthority = MailboxAuthority::Owner;

    const OWNER: Scope = Scope {
        tenant_id: 11,
        mailbox_id: 22,
        owner_id: 33,
        actor_id: 33,
        generation: Generation(44),
    };
    const DELEGATE: Scope = Scope {
        actor_id: 55,
        ..OWNER
    };
    const TAG: i64 = 66;
    const WRITES: [Operation; 4] = [
        Operation::SetSeen,
        Operation::WriteFlags,
        Operation::SetDeleted,
        Operation::Append { bytes: 1 },
    ];

    fn folder(operation: Operation) -> Command {
        Command::Folder {
            tag_id: TAG,
            operation,
        }
    }

    fn append(bytes: i64) -> Command {
        folder(Operation::Append { bytes })
    }

    fn send(sent_copy_bytes: i64) -> Command {
        Command::SendAs { sent_copy_bytes }
    }

    fn quota(scope: Scope) -> Quota {
        Quota {
            scope,
            used: 0,
            issue_warning: 10,
            prohibit_send: 20,
            prohibit_send_receive: 30,
        }
    }

    fn acl(scope: Scope) -> FolderAcl<'static> {
        FolderAcl {
            scope,
            tag_id: TAG,
            kind: FolderKind::Ordinary,
            grant: DelegateRole::Owner.grant(),
            negative_rights: "",
            read_only: false,
        }
    }

    fn snapshot(scope: Scope, authority: &MailboxAuthority) -> Snapshot<'_> {
        Snapshot {
            scope,
            active: true,
            authority,
            folder: Some(acl(scope)),
            quota: Some(quota(scope)),
        }
    }

    fn admit(live: Snapshot<'_>, command: Command) -> Result<Admission, Denial> {
        check(live.scope, live.authority, command, Some(live))
    }

    #[test]
    fn rejects_nonpositive_keys_even_when_all_evidence_agrees() {
        let full = Delegated([FullAccess].into());
        for id in [i64::MIN, -1, 0] {
            for scope in [
                Scope {
                    tenant_id: id,
                    ..DELEGATE
                },
                Scope {
                    mailbox_id: id,
                    ..DELEGATE
                },
                Scope {
                    owner_id: id,
                    ..DELEGATE
                },
                Scope {
                    actor_id: id,
                    ..DELEGATE
                },
            ] {
                assert_eq!(admit(snapshot(scope, &full), append(1)), Err(AccessDenied));
            }
            let mut live = snapshot(OWNER, &OWNER_AUTHORITY);
            live.folder = Some(FolderAcl {
                tag_id: id,
                ..acl(OWNER)
            });
            let cmd = Command::Folder {
                tag_id: id,
                operation: Operation::Read,
            };
            assert_eq!(admit(live, cmd), Err(AccessDenied));
        }
        let zero = Scope {
            generation: Generation(0),
            ..OWNER
        };
        assert_eq!(
            admit(snapshot(zero, &OWNER_AUTHORITY), send(0)),
            Err(AccessDenied)
        );
    }

    #[test]
    fn independently_binds_authority_folder_and_quota_to_every_scope_field() {
        let both = Delegated([FullAccess, SendAs].into());
        let live = snapshot(DELEGATE, &both);
        for foreign in [
            Scope {
                tenant_id: 12,
                ..DELEGATE
            },
            Scope {
                mailbox_id: 23,
                ..DELEGATE
            },
            Scope {
                owner_id: 34,
                ..DELEGATE
            },
            Scope {
                actor_id: 56,
                ..DELEGATE
            },
            Scope {
                generation: Generation(43),
                ..DELEGATE
            },
            Scope {
                generation: Generation(45),
                ..DELEGATE
            },
        ] {
            let wrong = snapshot(foreign, &both);
            let wrong_acl = Snapshot {
                folder: wrong.folder,
                ..live
            };
            let wrong_quota = Snapshot {
                quota: wrong.quota,
                ..live
            };
            for cmd in [append(1), send(1)] {
                assert_eq!(check(DELEGATE, &both, cmd, Some(wrong)), Err(AccessDenied));
                assert_eq!(admit(wrong_quota, cmd), Err(AccessDenied));
            }
            assert_eq!(admit(wrong_acl, append(1)), Err(AccessDenied));
        }
        let other = Command::Folder {
            tag_id: TAG + 1,
            operation: Operation::List,
        };
        assert_eq!(admit(live, other), Err(AccessDenied));
    }

    #[test]
    fn rejects_missing_inactive_stale_or_contradictory_authority() {
        let full = Delegated([FullAccess].into());
        let both = Delegated([FullAccess, SendAs].into());
        let live = snapshot(DELEGATE, &both);
        let inactive = Snapshot {
            active: false,
            ..live
        };
        let downgraded = snapshot(DELEGATE, &full);
        let false_owner = snapshot(DELEGATE, &OWNER_AUTHORITY);
        for cmd in [folder(Operation::Read), append(1), send(0)] {
            assert_eq!(check(DELEGATE, &both, cmd, None), Err(AccessDenied));
            assert_eq!(admit(inactive, cmd), Err(AccessDenied));
            assert_eq!(check(DELEGATE, &full, cmd, Some(live)), Err(AccessDenied));
            assert_eq!(
                check(DELEGATE, &both, cmd, Some(downgraded)),
                Err(AccessDenied)
            );
            assert_eq!(admit(false_owner, cmd), Err(AccessDenied));
            assert_eq!(admit(snapshot(OWNER, &both), cmd), Err(AccessDenied));
        }
        let missing_acl = Snapshot {
            folder: None,
            ..live
        };
        let missing_quota = Snapshot {
            quota: None,
            ..live
        };
        assert_eq!(admit(missing_acl, append(1)), Err(AccessDenied));
        for cmd in [append(1), send(0)] {
            assert_eq!(admit(missing_quota, cmd), Err(AccessDenied));
        }
    }

    #[test]
    fn delegate_grants_never_imply_each_other_even_with_all_folder_rights() {
        for (permissions, read, write, send_as) in [
            (vec![], false, false, false),
            (vec![ManageCalendar], false, false, false),
            (vec![SendOnBehalf], false, false, false),
            (vec![SendAs], false, false, true),
            (vec![Read], true, false, false),
            (vec![Read, SendAs], true, false, true),
            (vec![FullAccess], true, true, false),
            (vec![FullAccess, SendOnBehalf], true, true, false),
            (vec![FullAccess, SendAs], true, true, true),
        ] {
            let authority = Delegated(permissions.into_iter().collect());
            let live = snapshot(DELEGATE, &authority);
            let expected = |allowed: bool| allowed.then_some(Allow).ok_or(AccessDenied);
            for op in [Operation::List, Operation::Read] {
                assert_eq!(admit(live, folder(op)), expected(read));
            }
            for op in WRITES {
                assert_eq!(admit(live, folder(op)), expected(write));
            }
            let handoff = Snapshot {
                folder: None,
                ..live
            };
            assert_eq!(admit(handoff, send(1)), expected(send_as));
        }
    }

    #[test]
    fn lookup_read_and_individual_mutation_rights_are_independent() {
        let mut live = snapshot(OWNER, &OWNER_AUTHORITY);
        for negative_rights in ["-l", "-", "-r?", "-llllllllllll"] {
            live.folder = Some(FolderAcl {
                negative_rights,
                ..acl(OWNER)
            });
            for op in [Operation::List, Operation::Read].into_iter().chain(WRITES) {
                assert_eq!(admit(live, folder(op)), Err(AccessDenied));
            }
        }
        live.folder = Some(FolderAcl {
            grant: Grant::Revoked,
            ..acl(OWNER)
        });
        assert_eq!(admit(live, folder(Operation::List)), Err(AccessDenied));
        live.folder = Some(FolderAcl {
            negative_rights: "-r",
            ..acl(OWNER)
        });
        assert_eq!(admit(live, folder(Operation::List)), Ok(Allow));
        assert_eq!(admit(live, folder(Operation::Read)), Err(AccessDenied));
        for op in WRITES {
            assert_eq!(admit(live, folder(op)), Err(AccessDenied));
        }
        for (removed, negative_rights) in WRITES.into_iter().zip(["-s", "-w", "-t", "-i"]) {
            live.folder = Some(FolderAcl {
                negative_rights,
                ..acl(OWNER)
            });
            for op in WRITES {
                let expected = if op == removed {
                    Err(AccessDenied)
                } else {
                    Ok(Allow)
                };
                assert_eq!(admit(live, folder(op)), expected);
            }
        }
        live.folder = Some(FolderAcl {
            read_only: true,
            ..acl(OWNER)
        });
        assert_eq!(admit(live, folder(Operation::Read)), Ok(Allow));
        for op in WRITES {
            assert_eq!(admit(live, folder(op)), Err(AccessDenied));
        }
    }

    #[test]
    fn recoverable_items_are_hidden_except_explicit_read_only_owner_deletions() {
        use FolderKind::*;
        let exposed = Deletions {
            owner_visible: true,
        };
        let full = Delegated([FullAccess, SendAs].into());
        for (scope, authority) in [(OWNER, &OWNER_AUTHORITY), (DELEGATE, &full)] {
            let mut live = snapshot(scope, authority);
            for kind in [
                RecoverableItems,
                Deletions {
                    owner_visible: false,
                },
                exposed,
                Versions,
                Purges,
                DiscoveryHolds,
                SubstrateHolds,
            ] {
                let row = FolderAcl { kind, ..acl(scope) };
                live.folder = Some(row);
                let visible = scope == OWNER && kind == exposed;
                for op in [Operation::List, Operation::Read] {
                    let expected = if visible {
                        Ok(Allow)
                    } else {
                        Err(AccessDenied)
                    };
                    assert_eq!(admit(live, folder(op)), expected);
                }
                for op in WRITES {
                    assert_eq!(admit(live, folder(op)), Err(AccessDenied));
                }
                live.folder = Some(FolderAcl {
                    negative_rights: "-r",
                    ..row
                });
                assert_eq!(admit(live, folder(Operation::List)), Err(AccessDenied));
            }
        }
    }

    #[test]
    fn projected_octets_enforce_inclusive_thresholds_on_the_delegated_mailbox() {
        let both = Delegated([FullAccess, SendAs].into());
        let mut live = snapshot(DELEGATE, &both);
        live.quota = Some(Quota {
            used: 8,
            ..quota(DELEGATE)
        });
        for (added, receive, submit) in [
            (1, Ok(Allow), Ok(Allow)),
            (2, Ok(IssueWarning), Ok(IssueWarning)),
            (3, Ok(IssueWarning), Ok(IssueWarning)),
            (11, Ok(IssueWarning), Ok(IssueWarning)),
            (12, Ok(ReceiveOnly), Err(OverQuota)),
            (13, Ok(ReceiveOnly), Err(OverQuota)),
            (21, Ok(ReceiveOnly), Err(OverQuota)),
            (22, Err(OverQuota), Err(OverQuota)),
            (23, Err(OverQuota), Err(OverQuota)),
        ] {
            assert_eq!(admit(live, append(added)), receive);
            assert_eq!(admit(live, send(added)), submit);
        }
    }

    #[test]
    fn ties_and_zero_cost_submissions_cannot_bypass_the_strictest_limit() {
        let mut live = snapshot(OWNER, &OWNER_AUTHORITY);
        live.quota = Some(Quota {
            used: 20,
            issue_warning: 20,
            ..quota(OWNER)
        });
        assert_eq!(admit(live, append(0)), Ok(ReceiveOnly));
        assert_eq!(admit(live, send(0)), Err(OverQuota));
        for limit in [0, 20, i64::MAX] {
            live.quota = Some(Quota {
                scope: OWNER,
                used: limit,
                issue_warning: limit,
                prohibit_send: limit,
                prohibit_send_receive: limit,
            });
            assert_eq!(admit(live, append(0)), Err(OverQuota));
            assert_eq!(admit(live, send(0)), Err(OverQuota));
            assert_eq!(admit(live, folder(Operation::Read)), Ok(Allow));
            assert_eq!(admit(live, folder(Operation::SetDeleted)), Ok(Allow));
        }
    }

    #[test]
    fn malformed_usage_limits_and_checked_addition_fail_closed() {
        let mut live = snapshot(OWNER, &OWNER_AUTHORITY);
        let normal = quota(OWNER);
        for malformed in [
            Quota { used: -1, ..normal },
            Quota {
                issue_warning: -1,
                ..normal
            },
            Quota {
                prohibit_send: -1,
                ..normal
            },
            Quota {
                prohibit_send_receive: -1,
                ..normal
            },
            Quota {
                issue_warning: 21,
                ..normal
            },
            Quota {
                prohibit_send: 31,
                ..normal
            },
        ] {
            live.quota = Some(malformed);
            assert_eq!(admit(live, append(1)), Err(AccessDenied));
            assert_eq!(admit(live, send(1)), Err(AccessDenied));
        }
        live.quota = Some(Quota {
            used: 1,
            prohibit_send_receive: i64::MAX,
            ..normal
        });
        assert_eq!(admit(live, append(i64::MAX - 2)), Ok(ReceiveOnly));
        assert_eq!(admit(live, append(i64::MAX - 1)), Err(OverQuota));
        for invalid in [i64::MIN, -1, i64::MAX] {
            assert_eq!(admit(live, append(invalid)), Err(AccessDenied));
            assert_eq!(admit(live, send(invalid)), Err(AccessDenied));
        }
    }

    #[test]
    fn unauthorized_commands_cannot_probe_quota_or_log_sensitive_evidence() {
        let full = Delegated([FullAccess].into());
        let mut live = snapshot(DELEGATE, &full);
        live.quota = Some(Quota {
            used: 30,
            ..quota(DELEGATE)
        });
        assert_eq!(admit(live, send(1)), Err(AccessDenied));
        assert_eq!(admit(live, append(1)), Err(OverQuota));
        live.folder = Some(FolderAcl {
            negative_rights: "-i",
            ..acl(DELEGATE)
        });
        assert_eq!(admit(live, append(1)), Err(AccessDenied));
        assert_eq!(AccessDenied.response(), "NO [NOPERM] Access denied");
        assert_eq!(
            OverQuota.response(),
            "NO [OVERQUOTA] Mailbox quota exceeded"
        );
        assert_eq!(format!("{live:?}"), "Snapshot([redacted])");
        assert_eq!(format!("{DELEGATE:?}"), "Scope([redacted])");
    }
}

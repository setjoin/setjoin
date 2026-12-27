//! Preflight one synchronizing APPEND with privately staged bytes. Keep the
//! registry receiver and namespace guard for the authenticated session and
//! share the literal budget across the tenant. Apply transport bounds before
//! staging. Discard the command on refusal and never expose reasons on the wire.
#![forbid(unsafe_code)]

use crate::{
    acl_rights_matrix, appendlimit_guard as append, flag_mutation_acl_guard as flags,
    literal_plus_cap_guard as literal, namespace_acl_guard as namespace,
    notify_event_guard::Folder, quota_root_guard as roots, quota_status_acl_guard as quota,
    quota_tree_guard as tree,
};
use tokio::sync::watch;

/// Trusted target and current locked snapshot. Missing ACLs and empty quota
/// inventories cannot authorize an append.
pub struct Destination<'a> {
    pub target: Folder,
    pub mailbox: &'a namespace::Mailbox<'a>,
    pub read_only: bool,
    pub immutable_keywords: &'a [&'a str],
    pub limits: append::Policy,
    pub mailbox_bytes: Option<u64>,
    pub roots: &'a [roots::ScopedRoot<'a>],
}

pub struct Append<'a> {
    /// Exact digits inside the synchronizing marker, without braces.
    pub digits: &'a str,
    pub flags: &'a [&'a str],
    pub message: &'a [u8],
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Denial {
    Revoked,
    SessionUnavailable,
    Namespace(namespace::Error),
    Append(append::Error),
    Flags(flags::Error),
    Literal(literal::Error),
    Quota(roots::Error),
    Reservation(tree::Error),
}

pub struct ImapRuntimeGuardChain<'a, 'tree> {
    /// Close signal registered for this authenticated connection.
    pub close: &'a watch::Receiver<bool>,
    pub namespace: &'a namespace::Guard<'a>,
    pub literals: &'a literal::TenantBudget,
    pub quotas: &'a mut tree::Guard<'tree>,
}

impl ImapRuntimeGuardChain<'_, '_> {
    fn check_session(&self) -> Result<(), Denial> {
        self.close
            .has_changed()
            .map_err(|_| Denial::SessionUnavailable)?;
        if *self.close.borrow() {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    /// Check session, namespace, insert and flag rights, framing, then quota.
    /// Serialize with revocation and recheck authority and durable quota at
    /// commit. Commit or roll back the returned reservation on the same tree.
    pub fn evaluate(
        &mut self,
        destination: Destination<'_>,
        command: Append<'_>,
        now: i64,
    ) -> Result<tree::Reservation, Denial> {
        self.check_session()?;

        let mailbox = destination.mailbox;
        self.namespace.lookup(mailbox).map_err(Denial::Namespace)?;
        let acl = mailbox
            .acl
            .as_ref()
            .ok_or(Denial::Namespace(namespace::Error::AccessDenied))?;
        let rights = acl_rights_matrix::evaluate(acl.grant, acl.negative_rights);
        let target = destination.target;
        let mut limit = destination
            .limits
            .start(
                target,
                append::Snapshot {
                    folder: mailbox.folder,
                    rights: &rights,
                    read_only: destination.read_only,
                    mailbox_bytes: destination.mailbox_bytes,
                },
            )
            .map_err(Denial::Append)?;

        flags::Snapshot {
            folder: mailbox.folder,
            rights: &rights,
            read_only: destination.read_only,
            immutable_keywords: destination.immutable_keywords,
        }
        .authorize_store(target, &[], flags::Operation::Add, command.flags)
        .map_err(Denial::Flags)?;

        // APPENDLIMIT bounds the original digit string before formatting it
        // for the shared framing guard. Never normalize a malformed number.
        limit
            .begin_literal(command.digits)
            .map_err(Denial::Append)?;
        let mut framing = self
            .literals
            .start(
                target.tenant_id,
                literal::AuthState::Authenticated,
                literal::Capability::Disabled,
            )
            .map_err(Denial::Literal)?;
        framing
            .begin_literal(&format!("{{{}}}", command.digits), now)
            .map_err(Denial::Literal)?;
        for chunk in command.message.chunks(append::MAX_CHUNK_BYTES) {
            limit.charge(chunk.len()).map_err(Denial::Append)?;
            framing.consume(chunk.len()).map_err(Denial::Literal)?;
        }
        let totals = limit.finish().map_err(Denial::Append)?;
        framing.finish().map_err(Denial::Literal)?;

        let scope = roots::Scope {
            tenant_id: target.tenant_id,
            user_id: target.key.user_id,
            mailbox_id: target.key.mailbox_id,
        };
        quota::preflight(
            scope,
            &roots::Snapshot {
                scope,
                rights: &rights,
                roots: destination.roots,
            },
            roots::Delta {
                storage: totals.bytes.div_ceil(1024),
                messages: 1,
                mailboxes: 0,
            },
        )
        .map_err(Denial::Quota)?;

        // The registry can close the connection while checking the literal.
        self.check_session()?;
        self.quotas
            .reserve_append(target, totals.bytes)
            .map_err(Denial::Reservation)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        idle_notify::FolderKey,
        notify_event_guard::Acl,
        quota_move::{Quota, QuotaResource, QuotaRoot},
        shared_namespace::{Grant, Permission},
    };

    const FOLDER: Folder = Folder {
        tenant_id: 1,
        key: FolderKey {
            user_id: 2,
            mailbox_id: 3,
            tag_id: 4,
        },
    };
    const SCOPE: roots::Scope = roots::Scope {
        tenant_id: 1,
        user_id: 2,
        mailbox_id: 3,
    };
    const ROOTS: &[roots::ScopedRoot<'_>] = &[roots::ScopedRoot {
        scope: SCOPE,
        root: QuotaRoot {
            name: "",
            resources: &[
                Quota {
                    resource: QuotaResource::Message,
                    usage: 0,
                    limit: 1,
                },
                Quota {
                    resource: QuotaResource::Storage,
                    usage: 0,
                    limit: 1,
                },
            ],
        },
    }];
    const COMMAND: Append<'static> = Append {
        digits: "4",
        flags: &[],
        message: b"mail",
    };

    fn mailbox() -> namespace::Mailbox<'static> {
        namespace::Mailbox {
            folder: FOLDER,
            owner_user_id: Some(2),
            path: "Inbox",
            acl: Some(Acl {
                folder: FOLDER,
                grant: Grant::Active(&[Permission::Lookup, Permission::Read, Permission::Insert]),
                negative_rights: "",
            }),
        }
    }

    fn destination<'a>(mailbox: &'a namespace::Mailbox<'a>) -> Destination<'a> {
        Destination {
            target: FOLDER,
            mailbox,
            read_only: false,
            immutable_keywords: &[],
            limits: append::Policy {
                tenant_id: 1,
                server_bytes: 4096,
                tenant_bytes: 4096,
                per_mailbox: false,
            },
            mailbox_bytes: None,
            roots: ROOTS,
        }
    }

    fn with_chain(test: impl FnOnce(&mut ImapRuntimeGuardChain<'_, '_>, watch::Sender<bool>)) {
        let (sender, close) = watch::channel(false);
        let namespace = namespace::Guard::new(1, 2, '/', namespace::Prefixes::default()).unwrap();
        let literals = literal::TenantBudget::new(
            1,
            literal::Policy {
                max_command_literals: 1,
                max_tenant_literals: 1,
                ..Default::default()
            },
        )
        .unwrap();
        let mut quotas = tree::Guard::new(
            SCOPE,
            &[tree::Root {
                scope: SCOPE,
                name: "",
                parent: None,
                used: tree::Usage::default(),
                storage_limit: Some(1),
                message_limit: Some(1),
            }],
            &[tree::Binding {
                folder: FOLDER,
                root: "",
                role: tree::Role::Ordinary,
            }],
        )
        .unwrap();
        test(
            &mut ImapRuntimeGuardChain {
                close: &close,
                namespace: &namespace,
                literals: &literals,
                quotas: &mut quotas,
            },
            sender,
        );
    }

    #[test]
    fn authorized_append_reserves_one_rounded_storage_unit() {
        with_chain(|chain, _sender| {
            let reservation = chain.evaluate(destination(&mailbox()), COMMAND, 1).unwrap();
            chain.quotas.commit(&reservation).unwrap();
            assert_eq!(
                chain.quotas.usage(SCOPE, "").unwrap().0,
                tree::Usage {
                    storage: 1,
                    messages: 1
                }
            );
        });
    }

    #[test]
    fn flag_denial_precedes_bad_marker_and_leaves_literal_budget_unused() {
        with_chain(|chain, _sender| {
            let bad = Append {
                flags: &[r"\Seen"],
                digits: "bad",
                ..COMMAND
            };
            assert_eq!(
                chain.evaluate(destination(&mailbox()), bad, 1).err(),
                Some(Denial::Flags(flags::Error::AccessDenied))
            );
            let reservation = chain.evaluate(destination(&mailbox()), COMMAND, 1).unwrap();
            chain.quotas.rollback(&reservation).unwrap();
        });
    }

    #[test]
    fn revoked_or_missing_session_precedes_missing_acl() {
        with_chain(|chain, sender| {
            let target = namespace::Mailbox {
                acl: None,
                ..mailbox()
            };
            assert_eq!(
                chain.evaluate(destination(&target), COMMAND, 1).err(),
                Some(Denial::Namespace(namespace::Error::AccessDenied))
            );
            sender.send(true).unwrap();
            assert_eq!(
                chain.evaluate(destination(&target), COMMAND, 1).err(),
                Some(Denial::Revoked)
            );
        });
        with_chain(|chain, sender| {
            drop(sender);
            assert_eq!(
                chain.evaluate(destination(&mailbox()), COMMAND, 1).err(),
                Some(Denial::SessionUnavailable)
            );
        });
    }

    #[test]
    fn malformed_and_truncated_literals_fail_closed() {
        with_chain(|chain, _sender| {
            for (digits, expected) in [
                ("4\r\n", append::Error::InvalidLiteral),
                ("5", append::Error::IncompleteLiteral),
            ] {
                assert_eq!(
                    chain
                        .evaluate(destination(&mailbox()), Append { digits, ..COMMAND }, 1)
                        .err(),
                    Some(Denial::Append(expected))
                );
            }
        });
    }

    #[test]
    fn outstanding_reservation_blocks_an_otherwise_valid_append() {
        with_chain(|chain, _sender| {
            let prior = chain.quotas.reserve_append(FOLDER, 4).unwrap();
            assert_eq!(
                chain.evaluate(destination(&mailbox()), COMMAND, 1).err(),
                Some(Denial::Reservation(tree::Error::OverQuota(
                    QuotaResource::Storage
                )))
            );
            chain.quotas.rollback(&prior).unwrap();
            assert_eq!(
                chain.quotas.usage(SCOPE, "").unwrap().1,
                tree::Usage::default()
            );
        });
    }

    #[test]
    fn missing_quota_never_reserves_space() {
        with_chain(|chain, _sender| {
            let target = mailbox();
            let mut dest = destination(&target);
            dest.roots = &[];
            assert_eq!(
                chain.evaluate(dest, COMMAND, 1).err(),
                Some(Denial::Quota(roots::Error::MissingLimit))
            );
            assert_eq!(
                chain.quotas.usage(SCOPE, "").unwrap().1,
                tree::Usage::default()
            );
        });
    }
}

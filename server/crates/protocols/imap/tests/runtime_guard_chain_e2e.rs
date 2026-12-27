#![forbid(unsafe_code)]

use std::{sync::Arc, time::SystemTime};

use setjoin_imap::{
    appendlimit_guard as append,
    idle_notify::FolderKey,
    literal_plus_cap_guard::TenantBudget,
    namespace_acl_guard as namespace,
    notify_event_guard::{Acl, Folder},
    quota_move::{Quota, QuotaResource, QuotaRoot},
    quota_root_guard::{self as roots, ScopedRoot},
    quota_tree_guard::{self as tree, Scope, Usage},
    runtime_guard_chain::{Append, Denial, Destination, ImapRuntimeGuardChain},
    shared_namespace::{Grant, Permission},
};
use setjoin_threat::registry::{Closer, ProtocolSessionRegistry, RevocationRow};
use tokio::sync::watch;

const LOCAL: Scope = Scope {
    tenant_id: 1,
    user_id: 2,
    mailbox_id: 3,
};
const OTHER: Scope = Scope {
    mailbox_id: 4,
    ..LOCAL
};
const COMMAND: Append<'static> = Append {
    digits: "1025",
    message: &[b'x'; 1025],
    flags: &[],
};
const CHARGE: Usage = Usage {
    storage: 2,
    messages: 1,
};

fn mailbox(scope: Scope) -> namespace::Mailbox<'static> {
    let folder = Folder {
        tenant_id: scope.tenant_id,
        key: FolderKey {
            user_id: scope.user_id,
            mailbox_id: scope.mailbox_id,
            tag_id: 5,
        },
    };
    namespace::Mailbox {
        folder,
        owner_user_id: Some(scope.user_id),
        path: "Inbox",
        acl: Some(Acl {
            folder,
            grant: Grant::Active(&[Permission::Lookup, Permission::Read, Permission::Insert]),
            negative_rights: "",
        }),
    }
}

const fn root(scope: Scope) -> ScopedRoot<'static> {
    ScopedRoot {
        scope,
        root: QuotaRoot {
            name: "",
            resources: &[
                Quota {
                    resource: QuotaResource::Storage,
                    usage: 0,
                    limit: 2,
                },
                Quota {
                    resource: QuotaResource::Message,
                    usage: 0,
                    limit: 2,
                },
            ],
        },
    }
}

fn destination<'a>(mailbox: &'a namespace::Mailbox<'a>) -> Destination<'a> {
    Destination {
        target: mailbox.folder,
        mailbox,
        read_only: false,
        immutable_keywords: &[],
        limits: append::Policy {
            tenant_id: LOCAL.tenant_id,
            server_bytes: 4096,
            tenant_bytes: 4096,
            per_mailbox: false,
        },
        mailbox_bytes: None,
        roots: &LOCAL_ROOTS,
    }
}

const LOCAL_ROOTS: [ScopedRoot<'static>; 1] = [root(LOCAL)];
const OTHER_ROOTS: [ScopedRoot<'static>; 1] = [root(OTHER)];

fn with_chain(test: impl FnOnce(&mut ImapRuntimeGuardChain<'_, '_>, Closer)) {
    let (sender, close) = watch::channel(false);
    let namespace =
        namespace::Guard::new(LOCAL.tenant_id, LOCAL.user_id, '/', Default::default()).unwrap();
    let literals = TenantBudget::new(LOCAL.tenant_id, Default::default()).unwrap();
    let mut quotas = tree::Guard::new(
        LOCAL,
        &[tree::Root {
            scope: LOCAL,
            name: "",
            parent: None,
            used: Usage::default(),
            storage_limit: Some(2),
            message_limit: Some(2),
        }],
        &[tree::Binding {
            folder: mailbox(LOCAL).folder,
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
        Arc::new(sender),
    );
}

fn assert_usage(chain: &ImapRuntimeGuardChain<'_, '_>, committed: Usage, pending: Usage) {
    assert_eq!(chain.quotas.usage(LOCAL, ""), Ok((committed, pending)));
}

#[test]
fn disconnected_session_cannot_reserve_quota() {
    with_chain(|chain, sender| {
        drop(sender);
        assert_eq!(
            chain
                .evaluate(destination(&mailbox(LOCAL)), COMMAND, 1)
                .err(),
            Some(Denial::SessionUnavailable)
        );
        assert_usage(chain, Usage::default(), Usage::default());
    });
}

#[test]
fn registry_revocation_blocks_the_next_append() {
    with_chain(|chain, sender| {
        let registry = Arc::new(ProtocolSessionRegistry::default());
        let authenticated = SystemTime::now();
        // Keep the connection's sender alive when the registry releases its copy.
        let _session = registry.register(LOCAL.user_id, authenticated, sender.clone());
        let inbox = mailbox(LOCAL);
        let first = chain.evaluate(destination(&inbox), COMMAND, 1).unwrap();
        chain.quotas.rollback(&first).unwrap();
        registry.apply(&RevocationRow {
            user_id: LOCAL.user_id,
            scope_all: true,
            not_before: authenticated,
            expires_at: None,
        });
        assert_eq!(
            chain.evaluate(destination(&inbox), COMMAND, 2).err(),
            Some(Denial::Revoked)
        );
        assert_usage(chain, Usage::default(), Usage::default());
    });
}

#[test]
fn rollback_releases_rounded_storage_and_message_for_retry() {
    with_chain(|chain, _sender| {
        let inbox = mailbox(LOCAL);
        let first = chain.evaluate(destination(&inbox), COMMAND, 1).unwrap();
        assert_usage(chain, Usage::default(), CHARGE);
        assert_eq!(
            chain.evaluate(destination(&inbox), COMMAND, 2).err(),
            Some(Denial::Reservation(tree::Error::OverQuota(
                QuotaResource::Storage
            )))
        );
        assert_usage(chain, Usage::default(), CHARGE);
        chain.quotas.rollback(&first).unwrap();
        assert_usage(chain, Usage::default(), Usage::default());

        let retry = chain.evaluate(destination(&inbox), COMMAND, 3).unwrap();
        assert_eq!(
            chain.quotas.commit(&first),
            Err(tree::Error::UnknownReservation)
        );
        assert_usage(chain, Usage::default(), CHARGE);
        chain.quotas.commit(&retry).unwrap();
        assert_usage(chain, CHARGE, Usage::default());
    });
}

#[test]
fn identical_tag_and_root_names_do_not_authorize_another_mailbox() {
    with_chain(|chain, _sender| {
        let local = mailbox(LOCAL);
        let other = mailbox(OTHER);
        let swapped_target = Destination {
            target: other.folder,
            ..destination(&local)
        };
        assert_eq!(
            chain.evaluate(swapped_target, COMMAND, 1).err(),
            Some(Denial::Append(append::Error::AccessDenied))
        );
        let swapped_roots = Destination {
            roots: &OTHER_ROOTS,
            ..destination(&local)
        };
        assert_eq!(
            chain.evaluate(swapped_roots, COMMAND, 2).err(),
            Some(Denial::Quota(roots::Error::AccessDenied))
        );
        let other_destination = Destination {
            roots: &OTHER_ROOTS,
            ..destination(&other)
        };
        assert_eq!(
            chain.evaluate(other_destination, COMMAND, 3).err(),
            Some(Denial::Reservation(tree::Error::InvalidScope))
        );
        assert_usage(chain, Usage::default(), Usage::default());
        let valid = chain.evaluate(destination(&local), COMMAND, 4).unwrap();
        chain.quotas.rollback(&valid).unwrap();
    });
}

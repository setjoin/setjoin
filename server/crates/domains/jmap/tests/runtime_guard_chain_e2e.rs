#![forbid(unsafe_code)]

use futures_util::FutureExt;
use hyper::HeaderMap;
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_conformance::{fixture, harness};
use setjoin_contracts::ids::ActorId;
use setjoin_jmap::{
    blob, blob_upload_rate_guard, email_import_mime_cap_guard, email_query_budget_guard,
    email_set_batch_cap_guard, jmap_mailbox_set_acl_guard, mailbox_import_quota_guard,
    mailbox_set_acl_guard, sql, Failure,
};
use std::panic::AssertUnwindSafe;

// JmapScope constructors are crate-private. Compile the production scope and
// evaluator together, including the local OwnedBlobs trait implemented by ports.
#[allow(dead_code)] // Only the ports dependency is exercised in this target.
#[path = "../src/http"]
pub mod http {
    pub use setjoin_jmap::{http::ws_request, Body};
    pub mod blob;
    pub mod envelope;
    pub mod reply;
}
#[allow(dead_code)] // The other transports are outside this test.
#[path = "../src/ports.rs"]
pub mod ports;
#[path = "../src/runtime_guard_chain.rs"]
pub mod runtime_guard_chain;

use blob_upload_rate_guard as upload;
use email_import_mime_cap_guard as mime;
use jmap_mailbox_set_acl_guard as acl;
use mailbox_import_quota_guard as quota;
use mailbox_set_acl_guard as folders;
use runtime_guard_chain::{Admission, Denial, JmapRuntimeGuardChain, Operation, Principals};

struct Owner {
    user: UserPrincipal,
    mailbox: MailboxPrincipal,
    binding: acl::Binding,
}

impl Owner {
    fn principals(&self) -> Principals<'_> {
        Principals {
            user: &self.user,
            mailbox: &self.mailbox,
        }
    }

    fn evaluate<'a>(&self, operation: Operation<'a>, now: i64) -> Result<Admission<'a>, Denial> {
        let b = self.binding;
        JmapRuntimeGuardChain {
            tenant_id: b.tenant_id,
            scope: &ports::JmapScope::for_mailbox(b.user_id, b.account_id, b.generation),
        }
        .evaluate(&HeaderMap::new(), "https", Some(b), operation, now)
    }
}

async fn with_owner(check: fn(&Owner)) -> Result<(), harness::BoxError> {
    let db = harness::Db::for_case("runtime_guard_chain_e2e").expect("requires a test database");
    let tx = harness::request_tx(db.app_dsn(), 2)?;
    let client = db.connect().await?;
    let account = fixture::account(&client, "guard").await?;
    let result = AssertUnwindSafe(async {
        let actor = ActorId::new(account.user).unwrap();
        let user = tx.mint_capability_user(actor, "", "192.0.2.1").await?;
        let mailbox = tx
            .mint_capability_primary_mailbox(actor, "", "192.0.2.1")
            .await?;
        assert_eq!(mailbox.mailbox().get(), account.mailbox);
        let binding = acl::Binding {
            tenant_id: account.domain,
            account_id: mailbox.mailbox(),
            user_id: actor,
            generation: user.generation(),
        };
        check(&Owner {
            user,
            mailbox,
            binding,
        });
        Ok(())
    })
    .catch_unwind()
    .await;
    fixture::remove(&client, &account).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[tokio::test]
async fn import_latches_both_fences_before_validating_the_batch() -> Result<(), harness::BoxError> {
    with_owner(|owner| {
        let b = owner.binding;
        let binding = quota::Binding {
            tenant_id: b.tenant_id,
            account_id: b.account_id,
            owner: b.user_id,
            generation: b.generation,
        };
        let charge = quota::Usage {
            bytes: 64,
            blobs: 1,
        };
        let limit = quota::Quota {
            used: Default::default(),
            reserved: Default::default(),
            limit: charge,
        };
        let mut quota = quota::MailboxImportQuotaGuard::new(
            b.tenant_id,
            limit,
            &[quota::Account {
                binding,
                quota: limit,
                fence: None,
            }],
        )
        .unwrap();
        let mut mime = mime::EmailImportMimeCapGuard::new(binding).unwrap();
        let targets = [quota::Target {
            folder_id: 1,
            grant: Some(quota::FolderGrant {
                binding,
                folder_id: 1,
                may_add_items: true,
            }),
        }];
        let emails = [mime::Email {
            creation_id: "import1",
            received_at: None,
            import: quota::Import {
                blob_id: [7; 32],
                verified: Some(quota::Blob {
                    binding,
                    sha256: [7; 32],
                    bytes: charge.bytes,
                }),
                targets: &targets,
            },
        }];
        let mut import = |mime: &mut mime::EmailImportMimeCapGuard,
                          legal_hold,
                          fence,
                          emails: &[mime::Email<'_>]| {
            let operation = Operation::EmailImport {
                principals: owner.principals(),
                mime,
                live: mime::Live {
                    binding,
                    legal_hold,
                    revoked: false,
                    writable: true,
                    policy: mime::Policy {
                        max_emails: 1,
                        max_blob_bytes: 64,
                        max_batch_bytes: 64,
                        max_received_at_skew_secs: 0,
                    },
                },
                quota: &mut quota,
                budget: quota::Live {
                    binding,
                    fence,
                    writable: true,
                    valid_until: 200,
                    limits: quota::Limits {
                        max_blobs: 1,
                        max_blob_bytes: 64,
                        max_batch_bytes: 64,
                    },
                },
                request: mime::Request {
                    account_id: b.account_id,
                    emails,
                },
            };
            owner
                .evaluate(operation, 100)
                .map(|admission| match admission {
                    Admission::ImportReserved(usage) => usage,
                    _ => panic!("expected an import reservation"),
                })
        };
        assert_eq!(
            import(&mut mime, false, None, &[]),
            Err(Denial::Mime(mime::Denial::InvalidBatch))
        );
        assert_eq!(import(&mut mime, false, None, &emails), Ok(charge));

        let fence = quota::Fence::QuotaBlocked;
        let held = Err(Denial::Mime(mime::Denial::LegalHold));
        assert_eq!(import(&mut mime, true, Some(fence), &[]), held);
        assert_eq!(import(&mut mime, false, None, &emails), held);

        // Isolate the quota latch behind the higher-priority MIME denial.
        let mut clear = mime::EmailImportMimeCapGuard::new(binding).unwrap();
        assert_eq!(
            import(&mut clear, false, None, &emails),
            Err(Denial::Quota(quota::Denial::Fenced(fence)))
        );
    })
    .await
}

#[tokio::test]
async fn upload_drop_preserves_charges_and_revocation() -> Result<(), harness::BoxError> {
    with_owner(|owner| {
        let b = owner.binding;
        let binding = upload::Binding {
            tenant_id: b.tenant_id,
            account_id: b.account_id,
            owner: b.user_id,
            generation: b.generation,
        };
        let guard = upload::BlobUploadRateGuard::new(b.tenant_id, 10, &[binding]).unwrap();
        let upload = |now, revoked| {
            owner
                .evaluate(
                    Operation::Upload {
                        principals: owner.principals(),
                        guard: &guard,
                        live: upload::Live {
                            binding,
                            quota_locked: false,
                            suspended: false,
                            revoked,
                            writable: true,
                            valid_until: 200,
                            policy: upload::Policy {
                                max_upload_bytes: 32,
                                max_concurrent_uploads: 1,
                                bytes_per_window: 64,
                            },
                        },
                        request: upload::Upload {
                            account_id: b.account_id,
                            bytes: 32,
                            media_type: Some("text/plain"),
                        },
                    },
                    now,
                )
                .map(|admission| match admission {
                    Admission::Upload(permit) => permit,
                    _ => panic!("expected an upload permit"),
                })
        };
        let first = upload(100, false).unwrap();
        assert_eq!(
            upload(100, false).err(),
            Some(Denial::Upload(upload::Denial::ConcurrentLimit))
        );
        drop(first);
        drop(upload(100, false).unwrap());
        assert_eq!(
            upload(109, false).err(),
            Some(Denial::Upload(upload::Denial::ByteLimit))
        );
        let active = upload(110, false).unwrap();
        let revoked = Some(Denial::Upload(upload::Denial::Revoked));
        assert_eq!(upload(110, true).err(), revoked);
        drop(active);
        assert_eq!(upload(120, false).err(), revoked);
    })
    .await
}

#[tokio::test]
async fn mailbox_set_checks_folder_and_account_access() -> Result<(), harness::BoxError> {
    with_owner(|owner| {
        let b = owner.binding;
        let mut guard = acl::MailboxSetAclGuard::new(b).unwrap();
        let scope = folders::Scope {
            tenant_id: b.tenant_id,
            account_id: b.account_id,
        };
        let folder = folders::Folder {
            scope,
            id: 1,
            parent_id: None,
            role: None,
            legal_hold: false,
            email_count: 0,
        };
        let active = acl::Status {
            writable: true,
            revoked: false,
            legal_hold: false,
        };
        let mut destroy = |target, status| {
            let snapshot = folders::Snapshot {
                scope,
                folders: &[target],
                policy: folders::Policy {
                    tenant_id: b.tenant_id,
                    max_folders: 10,
                    max_depth: 4,
                },
            };
            let operation = Operation::MailboxSet {
                principals: Some(owner.principals()),
                guard: &mut guard,
                status,
                snapshot: Some(&snapshot),
                request: acl::Request {
                    account_id: b.account_id,
                    changes: &[acl::Change::Destroy {
                        id: folder.id,
                        remove_emails: false,
                    }],
                },
            };
            owner
                .evaluate(operation, 100)
                .map(|admission| assert!(matches!(admission, Admission::MailboxSet)))
        };
        let foreign = folders::Scope {
            tenant_id: b.tenant_id + 1,
            ..scope
        };
        assert_eq!(
            destroy(
                folders::Folder {
                    scope: foreign,
                    ..folder
                },
                active
            ),
            Err(Denial::Folder(folders::Denial::Forbidden))
        );
        assert_eq!(
            destroy(
                folders::Folder {
                    legal_hold: true,
                    ..folder
                },
                active
            ),
            Err(Denial::Folder(folders::Denial::LegalHold))
        );
        assert_eq!(
            destroy(
                folders::Folder {
                    role: Some(folders::Role::Inbox),
                    ..folder
                },
                active
            ),
            Err(Denial::Folder(folders::Denial::ProtectedRole))
        );
        assert_eq!(
            destroy(
                folder,
                acl::Status {
                    writable: false,
                    ..active
                }
            ),
            Err(Denial::MailboxSet(acl::Denial::Forbidden))
        );
        assert_eq!(destroy(folder, active), Ok(()));
        let revoked = Err(Denial::MailboxSet(acl::Denial::Revoked));
        assert_eq!(
            destroy(
                folder,
                acl::Status {
                    revoked: true,
                    ..active
                }
            ),
            revoked
        );
        assert_eq!(destroy(folder, active), revoked);
    })
    .await
}

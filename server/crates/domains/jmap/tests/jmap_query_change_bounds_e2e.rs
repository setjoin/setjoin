//! Exercise scoped reads and cursor publication with two independently admitted owners.
use std::net::Ipv4Addr;
use std::panic::AssertUnwindSafe;
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_authz::principals::{MailboxPrincipal, UserPrincipal};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::{self, BoxError},
};
use setjoin_contracts::{
    command::{CommandEnvelope, OperationResult, SetMessageSeen},
    ids::{Digest, MessageId, OperationId},
};
use setjoin_jmap::{
    email_changes, email_query_sort_cap_guard as window,
    http::{changes, query, ws_request},
    jmap_email_query_sort_cap_guard as search, jmap_query_changes_cap_guard as delta,
    ports::JmapScope,
    query_email, set_message_seen, thread_changes_cap_guard as thread, ChangesError, SeenEffect,
    TxFactory,
};
use sha2::{Digest as _, Sha256};
use tokio_postgres::{types::Type, Client};

struct Owner {
    account: Account,
    session: setjoin_authz::Authorized,
    user: UserPrincipal,
    mailbox: MailboxPrincipal,
}

impl Owner {
    async fn admit(tx: &TxFactory, account: &Account) -> Result<Self, BoxError> {
        let session =
            setjoin_authz::authorize_basic_member(tx.app_pool(), account.user, String::new())
                .await
                .expect("active fixture member");
        let ip = Ipv4Addr::LOCALHOST.to_string();
        let user = tx.mint_user_from_authorized(&session, &ip).await?;
        let mailbox = tx
            .mint_primary_mailbox_from_authorized(&session, &ip)
            .await?;
        assert_eq!(user.domain_id(), Some(account.domain));
        assert_eq!(mailbox.mailbox().get(), account.mailbox);
        Ok(Self {
            account: account.clone(),
            session,
            user,
            mailbox,
        })
    }

    async fn mark_seen(&self, tx: &TxFactory, message: i64) -> (i64, i64) {
        let envelope = CommandEnvelope {
            operation: OperationId(rand::random()),
            authority: JmapScope::from_owner(&self.mailbox).unwrap().authority(),
            binding: setjoin_db::lifecycle::accepted_contract(),
            payload_digest: Digest(Sha256::digest(message.to_be_bytes()).into()),
            command: SetMessageSeen {
                mailbox: self.mailbox.mailbox(),
                message: MessageId::new(message).unwrap(),
                seen: true,
            },
        };
        let cap = self.mailbox.require_mutate().unwrap();
        let deadline = Instant::now() + Duration::from_secs(30);
        let reply = set_message_seen(tx, &envelope, &cap, deadline).await;
        match reply.result {
            OperationResult::Accepted(SeenEffect::Changed {
                old_state,
                email_state,
            }) => {
                assert_eq!(email_state, old_state + 1);
                (old_state, email_state)
            }
            other => panic!("expected a committed flag change, got {other:?}"),
        }
    }
}

async fn with_owners(
    check: impl AsyncFnOnce(&Client, &TxFactory, &Owner, &Owner),
) -> Result<(), BoxError> {
    let db =
        harness::Db::for_case("jmap_query_change_bounds_e2e").expect("requires a test database");
    let tx = harness::request_tx(db.app_dsn(), 2)?;
    let client = db.connect().await?;
    let first = fixture::account(&client, "query").await?;
    let second = match fixture::account(&client, "peer").await {
        Ok(account) => account,
        Err(error) => {
            fixture::remove(&client, &first).await?;
            return Err(error);
        }
    };
    let outcome = AssertUnwindSafe(async {
        assert_ne!(first.domain, second.domain);
        let owner = Owner::admit(&tx, &first).await?;
        let peer = Owner::admit(&tx, &second).await?;
        check(&client, &tx, &owner, &peer).await;
        Ok(())
    })
    .catch_unwind()
    .await;
    let peer_cleanup = fixture::remove(&client, &second).await;
    fixture::remove(&client, &first).await?;
    peer_cleanup?;
    outcome.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

#[test]
fn websocket_keeps_query_and_change_integer_boundaries_distinct() {
    let wire = json!({
        "@type": "Request", "using": [ws_request::CORE, ws_request::MAIL],
        "methodCalls": [
            ["Email/query", {"accountId":"42", "limit":256}, "page"],
            ["Email/changes", {"accountId":"42", "sinceState":"0", "maxChanges":i32::MAX}, "max"],
            ["Email/changes", {"accountId":"42", "sinceState":"0", "maxChanges":2147483648_i64}, "over"]
        ]
    });
    let calls = ws_request::decode(&serde_json::to_vec(&wire).unwrap())
        .unwrap()
        .calls
        .unwrap();
    let [page, max, over] = calls.as_slice() else {
        panic!("expected all three calls")
    };
    assert!(matches!(
        query::classify_call(page.args.get(), &page.id)
            .unwrap()
            .args,
        query::QueryArgs::Valid {
            position: Ok(0),
            limit: 256,
            ..
        }
    ));
    assert!(matches!(
        changes::classify_call(max.args.get(), &max.id)
            .unwrap()
            .args,
        changes::ChangesArgs::Valid {
            max_changes: Some(i32::MAX),
            ..
        }
    ));
    assert!(changes::classify_call(over.args.get(), &over.id).is_none());
    assert!(changes::since_state_is_well_formed("9223372036854775807"));
    assert!(!changes::since_state_is_well_formed("9223372036854775808"));
}

#[tokio::test]
async fn bounded_query_rechecks_revocation_after_the_read() -> Result<(), BoxError> {
    with_owners(async |client, tx, owner, peer| {
        use window::Denial;
        let a = &owner.account;
        let binding = window::Binding {
            tenant_id: a.domain,
            actor_id: owner.user.user(),
            account_id: owner.mailbox.mailbox(),
            generation: owner.user.generation(),
        };
        let slots = window::UserSlots::new(a.domain, binding.actor_id).unwrap();
        let guard = window::Guard::new(binding, &slots).unwrap();
        let live = window::Live {
            binding,
            state: window::State::Active,
            policy: window::Policy {
                max_depth: window::MAX_FILTER_DEPTH,
                max_nodes: window::MAX_FILTER_NODES,
                max_limit: window::MAX_LIMIT,
                max_window: window::MAX_WINDOW,
                max_concurrent: 1,
            },
            readable_mailbox_ids: &[a.inbox, a.label],
        };
        let admit = |args: &Value| guard.admit(&owner.user, &owner.mailbox, live, args, 1);
        let mut args = json!({
            "accountId": a.mailbox.to_string(), "filter": {"inMailbox": a.inbox.to_string()},
            "sort": [{"property": "receivedAt", "isAscending": false}],
            "position": window::MAX_WINDOW - window::MAX_LIMIT, "limit": 256
        });
        let permit = admit(&args).unwrap();
        assert_eq!(permit.page().unwrap().limit, 256);
        assert_eq!(admit(&args).err(), Some(Denial::TooManyQueries));
        drop(permit);
        args["position"] = json!(window::MAX_WINDOW - window::MAX_LIMIT + 1);
        assert_eq!(admit(&args).err(), Some(Denial::InvalidWindow));
        args["position"] = json!(0);
        for limit in [json!(0), json!(257), json!(1.5), json!("1")] {
            args["limit"] = limit;
            assert_eq!(admit(&args).err(), Some(Denial::InvalidWindow));
        }
        args["limit"] = json!(1);
        args["filter"]["inMailbox"] = json!(peer.account.inbox.to_string());
        assert_eq!(admit(&args).err(), Some(Denial::Forbidden));
        // Both fixtures have the same subject. A unique Inbox tag would
        // independently exclude the peer even if account scoping regressed.
        args["filter"] = json!({"subject": "oracle"});
        let read = owner.mailbox.require_read().unwrap();
        for (position, expected) in [(0, a.inbox_only), (1, a.two_labels)] {
            args["position"] = json!(position);
            let permit = admit(&args).unwrap();
            let page = permit.page().unwrap();
            let raw = query_email(
                tx,
                &read,
                Some(&args["filter"].to_string()),
                Some(&args["sort"].to_string()),
                page.position,
                page.limit,
            )
            .await
            .unwrap();
            let result: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(result["accountId"], a.mailbox.to_string());
            assert_eq!(result["position"], position);
            assert_eq!(result["total"], 2);
            assert_eq!(result["ids"], json!([expected.to_string()]));
            assert_eq!(result["canCalculateChanges"], false);
            let foreign = window::Binding {
                tenant_id: peer.account.domain,
                ..binding
            };
            assert_eq!(
                guard.observe(foreign, window::State::Revoked),
                Err(Denial::BindingMismatch)
            );
            assert_eq!(permit.page(), Ok(page));
            if position == 1 {
                // Commit after dispatch, before releasing the result. Fixture user
                // deletion cascades to this revocation even on assertion failure.
                let actor = owner.user.user().get();
                client
                    .query_typed_one(
                        "INSERT INTO session_revocations (user_id, scope, reason, expires_at) \
                         VALUES ($1, 'all', 'query-bounds', now() + interval '10 minutes') \
                         RETURNING id",
                        &[(&actor, Type::INT8)],
                    )
                    .await
                    .unwrap();
                let recheck = |user| {
                    setjoin_authz::authorize_basic_member(tx.app_pool(), user, String::new())
                };
                assert!(matches!(
                    recheck(actor).await,
                    Err(setjoin_authz::Refusal::Revoked)
                ));
                assert_eq!(
                    recheck(peer.account.user)
                        .await
                        .unwrap()
                        .context()
                        .mailbox_id(),
                    peer.account.mailbox
                );
                assert_eq!(
                    guard.observe(binding, window::State::Revoked),
                    Err(Denial::Revoked)
                );
                assert_eq!(permit.page(), Err(Denial::Revoked));
            }
        }
        assert_eq!(admit(&args).err(), Some(Denial::Revoked));
    })
    .await
}

#[tokio::test]
async fn email_changes_pages_only_local_commits_and_rejects_future_state() -> Result<(), BoxError> {
    with_owners(async |client, tx, owner, peer| {
        let a = &owner.account;
        let (start, middle) = owner.mark_seen(tx, a.two_labels).await;
        peer.mark_seen(tx, peer.account.inbox_only).await;
        let (previous, head) = owner.mark_seen(tx, a.inbox_only).await;
        assert_eq!(previous, middle);
        let read = owner.mailbox.require_read().unwrap();
        let before = fixture::snapshot(client, a.mailbox).await.unwrap();
        assert_eq!(before.email_state, head);
        for (old, new, more, updated) in [
            (start, middle, true, vec![a.two_labels.to_string()]),
            (middle, head, false, vec![a.inbox_only.to_string()]),
            (head, head, false, vec![]),
        ] {
            let raw = email_changes(tx, &read, &old.to_string(), Some(1))
                .await
                .unwrap();
            let page: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(
                page,
                json!({
                    "accountId": a.mailbox.to_string(), "oldState": old.to_string(),
                    "newState": new.to_string(), "hasMoreChanges": more,
                    "created": [], "updated": updated, "destroyed": []
                })
            );
        }
        assert_eq!(
            email_changes(tx, &read, &(head + 1).to_string(), None).await,
            Err(ChangesError::CannotCalculateChanges)
        );
        assert_eq!(fixture::snapshot(client, a.mailbox).await.unwrap(), before);
    })
    .await
}

#[tokio::test]
async fn query_checks_session_and_tenant_before_limits() -> Result<(), BoxError> {
    with_owners(async |_, _, owner, peer| {
        use search::Denial;
        let a = &owner.account;
        let binding = search::Binding {
            tenant_id: a.domain,
            account_id: owner.mailbox.mailbox(),
            generation: owner.user.generation(),
        };
        let policy = search::Policy {
            tenant_id: a.domain,
            max_depth: 2,
            max_predicates: 2,
            max_sort_keys: 2,
            max_limit: 50,
            allowed_sort_keys: search::RECEIVED_AT | search::SIZE,
            allow_calculate_total: false,
            allow_collapse_threads: false,
        };
        let live = search::Live {
            binding,
            status: search::Status::default(),
            policy: Some(policy),
            readable_mailbox_ids: &[a.inbox, a.label],
        };
        let mut guard = search::Guard::new(binding, policy).unwrap();
        let proof = search::Proof::new(owner.session.context(), &owner.user, &owner.mailbox, None);
        let mixed = search::Proof::new(peer.session.context(), &owner.user, &owner.mailbox, None);
        let mut args = json!({
            "accountId": a.mailbox.to_string(), "limit": 51,
            "sort": [{"property":"size"}, {"property":"receivedAt"}]
        });
        let mut admit = |proof: &search::Proof<'_>, live, args: &Value| {
            guard.admit(proof, live, search::Request { binding, args }, 1)
        };
        assert_eq!(admit(&mixed, live, &args), Err(Denial::Forbidden));
        args["accountId"] = json!(peer.account.mailbox.to_string());
        assert_eq!(admit(&proof, live, &args), Err(Denial::Forbidden));
        args["accountId"] = json!(a.mailbox.to_string());
        assert_eq!(admit(&proof, live, &args), Err(Denial::InvalidLimit));
        args["limit"] = json!(50);
        assert_eq!(
            admit(&proof, live, &args),
            Ok(search::Page {
                position: 0,
                limit: 50
            })
        );
        let tighter = search::Live {
            policy: Some(search::Policy {
                max_sort_keys: 1,
                ..policy
            }),
            ..live
        };
        assert_eq!(admit(&proof, tighter, &args), Err(Denial::InvalidSort));
        assert_eq!(admit(&proof, live, &args), Err(Denial::InvalidSort));
        args["sort"] = json!([{"property":"size"}]);
        assert_eq!(admit(&proof, live, &args).unwrap().limit, 50);
        let revoked = search::Live {
            status: search::Status {
                revoked: true,
                ..live.status
            },
            ..live
        };
        assert_eq!(admit(&proof, revoked, &args), Err(Denial::Revoked));
        assert_eq!(admit(&proof, live, &args), Err(Denial::Revoked));
    })
    .await
}

#[tokio::test]
async fn query_changes_charge_moves_twice_and_rotate_only_on_success() -> Result<(), BoxError> {
    with_owners(async |_, _, owner, peer| {
        use delta::Denial;
        let binding = delta::Binding {
            tenant_id: owner.account.domain,
            account_id: owner.mailbox.mailbox(),
            user_id: owner.user.user(),
            generation: owner.user.generation(),
        };
        let proof = delta::Proof::new(owner.session.context(), &owner.user, &owner.mailbox, None);
        // A change-capable snapshot is separate from the current SQL query result.
        let cursor = delta::Cursor {
            state_sha256: Sha256::digest(b"q1").into(),
            query_sha256: Sha256::digest(br#"{"filter":{},"sort":[],"collapseThreads":false}"#)
                .into(),
            anchor_sha256: Some(Sha256::digest(b"end").into()),
            expires_at: 30,
        };
        let mut guard = delta::Guard::new(binding, cursor).unwrap();
        let live = delta::Live {
            binding,
            status: delta::Status::default(),
            policy: Some(delta::Policy {
                tenant_id: binding.tenant_id,
                max_changes: 2,
            }),
            can_calculate_changes: true,
        };
        let request = delta::Request {
            binding,
            query: delta::Query {
                query_sha256: cursor.query_sha256,
                up_to_id: Some("end"),
            },
            since_query_state: "q1",
            max_changes: None,
        };
        let unavailable = delta::Live {
            can_calculate_changes: false,
            ..live
        };
        assert_eq!(
            guard.prepare(&proof, unavailable, request, 1).err(),
            Some(Denial::CannotCalculateChanges)
        );
        for limit in [-1, 0, 3, i64::MAX] {
            let invalid = delta::Request {
                max_changes: Some(limit),
                ..request
            };
            assert_eq!(
                guard.prepare(&proof, live, invalid, 1).err(),
                Some(Denial::InvalidMaxChanges)
            );
        }
        let mut unanchored = request;
        unanchored.query.up_to_id = None;
        assert_eq!(
            guard.prepare(&proof, live, unanchored, 1).err(),
            Some(Denial::CannotCalculateChanges)
        );

        let moved = delta::Change {
            binding,
            id: "moved",
        };
        let added = [delta::Added {
            email: moved,
            index: 1,
        }];
        let removed = [moved];
        let mut page = delta::Page {
            binding,
            query: request.query,
            complete: true,
            old_query_state: "q1",
            new_query_state: "q2",
            expires_at: 40,
            removed: &removed,
            added: &added,
        };
        let small = delta::Request {
            max_changes: Some(1),
            ..request
        };
        let read = guard.prepare(&proof, live, small, 1).unwrap();
        assert_eq!(
            guard.accept(&proof, live, read, &page, 1),
            Err(Denial::TooManyChanges)
        );

        let mut foreign = added;
        foreign[0].email.binding.tenant_id = peer.account.domain;
        page.added = &foreign;
        let read = guard.prepare(&proof, live, request, 2).unwrap();
        assert_eq!(
            guard.accept(&proof, live, read, &page, 2),
            Err(Denial::Forbidden)
        );
        page.added = &added;
        page.complete = false;
        let read = guard.prepare(&proof, live, request, 3).unwrap();
        assert_eq!(
            guard.accept(&proof, live, read, &page, 3),
            Err(Denial::CannotCalculateChanges)
        );
        page.complete = true;
        let read = guard.prepare(&proof, live, request, 4).unwrap();
        assert_eq!(read.max_changes(), 2);
        guard.accept(&proof, live, read, &page, 4).unwrap();
        assert_eq!(
            guard.prepare(&proof, live, request, 5).err(),
            Some(Denial::CannotCalculateChanges)
        );

        let next = delta::Request {
            since_query_state: "q2",
            ..request
        };
        let read = guard.prepare(&proof, live, next, 5).unwrap();
        let revoked = delta::Live {
            status: delta::Status {
                revoked: true,
                ..live.status
            },
            ..live
        };
        page.old_query_state = "q2";
        page.new_query_state = "q3";
        assert_eq!(
            guard.accept(&proof, revoked, read, &page, 6),
            Err(Denial::Revoked)
        );
        assert_eq!(
            guard.prepare(&proof, live, next, 7).err(),
            Some(Denial::Revoked)
        );
    })
    .await
}

#[tokio::test]
async fn query_changes_keep_tied_messages_in_absolute_index_order() -> Result<(), BoxError> {
    with_owners(async |client, tx, owner, _| {
        use delta::Denial;
        let a = &owner.account;
        let mailbox = owner.mailbox.mailbox().get();
        // The fixture's Inbox-only message is newer. Give its older sibling a
        // second message at exactly the same instant, independent of the clock.
        let twin: i64 = client
            .query_typed_one(
                "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, \
                 size_bytes, thread_id, raw_ref, received_at) \
                 SELECT $1, $2, '<' || u || '@oracle.test>', 'oracle', 'oracle@example.test', \
                        10, 'thr-' || u, 'raw-' || u, m.received_at \
                 FROM messages m CROSS JOIN (SELECT gen_random_uuid()::text AS u) g \
                 WHERE m.mailbox_id = $1 AND m.id = $3 RETURNING id",
                &[
                    (&mailbox, Type::INT8),
                    (&a.inbox, Type::INT8),
                    (&a.two_labels, Type::INT8),
                ],
            )
            .await
            .unwrap()
            .get(0);
        let query = json!({
            "filter": {"subject":"oracle", "hasKeyword":"$seen"},
            "sort": [{"property":"receivedAt", "isAscending":false}],
            "collapseThreads": false
        });
        let filter = query["filter"].to_string();
        let sort = query["sort"].to_string();
        let read = owner.mailbox.require_read().unwrap();
        let fetch = async |position, limit| {
            let raw = query_email(tx, &read, Some(&filter), Some(&sort), position, limit)
                .await
                .unwrap();
            let result: Value = serde_json::from_str(&raw).unwrap();
            assert_eq!(result["accountId"], mailbox.to_string());
            assert_eq!(result["position"], position);
            assert_eq!(result["canCalculateChanges"], false);
            result
        };
        assert_eq!(fetch(0, 1).await["ids"], json!([]));
        owner.mark_seen(tx, a.inbox_only).await;
        let before = fetch(0, 1).await;
        assert_eq!(before["ids"], json!([a.inbox_only.to_string()]));
        assert_eq!(before["total"], 1);

        // Commit in the opposite order from #223's receivedAt DESC, id DESC.
        let low = twin.min(a.two_labels);
        let high = twin.max(a.two_labels);
        owner.mark_seen(tx, low).await;
        let (_, head) = owner.mark_seen(tx, high).await;
        let (low, high) = (low.to_string(), high.to_string());
        let fresh = fetch(0, 3).await;
        assert_eq!(fresh["ids"], json!([a.inbox_only.to_string(), high, low]));
        for (position, ids) in [
            (0, json!([a.inbox_only.to_string()])),
            (1, json!([high])),
            (2, json!([low])),
            (3, json!([])),
        ] {
            let result = fetch(position, 1).await;
            assert_eq!(result["total"], 3);
            assert_eq!(result["state"], head.to_string());
            assert_eq!(result["ids"], ids);
        }

        // Only a synthetic change-capable cursor can publish a delta. The SQL
        // reads above provide an independent comparison for the cached IDs.
        let binding = delta::Binding {
            tenant_id: a.domain,
            account_id: owner.mailbox.mailbox(),
            user_id: owner.user.user(),
            generation: owner.user.generation(),
        };
        let proof = delta::Proof::new(owner.session.context(), &owner.user, &owner.mailbox, None);
        let cursor = delta::Cursor {
            state_sha256: Sha256::digest(b"q1").into(),
            query_sha256: Sha256::digest(query.to_string().as_bytes()).into(),
            anchor_sha256: None,
            expires_at: 30,
        };
        let mut guard = delta::Guard::new(binding, cursor).unwrap();
        let live = delta::Live {
            binding,
            status: delta::Status::default(),
            policy: Some(delta::Policy {
                tenant_id: a.domain,
                max_changes: 4,
            }),
            can_calculate_changes: true,
        };
        let request = delta::Request {
            binding,
            query: delta::Query {
                query_sha256: cursor.query_sha256,
                up_to_id: None,
            },
            since_query_state: "q1",
            max_changes: Some(4),
        };
        let added = [
            delta::Added {
                email: delta::Change { binding, id: &high },
                index: 1,
            },
            delta::Added {
                email: delta::Change { binding, id: &low },
                index: 2,
            },
        ];
        // $seen is mutable. RFC 8620 §5.6 reinserts both changed IDs even
        // if the old cache did not contain them. Each side uses two slots.
        let removed = [added[1].email, added[0].email];
        let page = delta::Page {
            binding,
            query: request.query,
            complete: true,
            old_query_state: "q1",
            new_query_state: "q2",
            expires_at: 40,
            removed: &removed,
            added: &added,
        };
        // Retry both errors on the same cursor. Only the added indexes need
        // to increase, independent of the order in which the flags changed.
        let reversed = [added[1], added[0]];
        for (limit, rows, outcome) in [
            (3, &added, Err(Denial::TooManyChanges)),
            (4, &reversed, Err(Denial::InvalidPage)),
            (4, &added, Ok(())),
        ] {
            let retry = delta::Request {
                max_changes: Some(limit),
                ..request
            };
            let prepared = guard.prepare(&proof, live, retry, 1).unwrap();
            let response = delta::Page {
                added: rows,
                ..page
            };
            assert_eq!(guard.accept(&proof, live, prepared, &response, 1), outcome);
        }
        let mut cached: Vec<String> = serde_json::from_value(before["ids"].clone()).unwrap();
        cached.retain(|id| !page.removed.iter().any(|item| item.id == id.as_str()));
        for item in page.added {
            cached.insert(item.index as usize, item.email.id.to_owned());
        }
        assert_eq!(json!(cached), fresh["ids"]);
        assert_eq!(
            guard.prepare(&proof, live, request, 2).err(),
            Some(Denial::CannotCalculateChanges)
        );
        let next = delta::Request {
            since_query_state: "q2",
            ..request
        };
        let prepared = guard.prepare(&proof, live, next, 2).unwrap();
        let unchanged = delta::Page {
            old_query_state: "q2",
            removed: &[],
            added: &[],
            ..page
        };
        guard.accept(&proof, live, prepared, &unchanged, 2).unwrap();
    })
    .await
}

#[tokio::test]
async fn thread_changes_share_one_budget_and_recheck_access() -> Result<(), BoxError> {
    with_owners(async |_, _, owner, peer| {
        use thread::Denial;
        let binding = thread::Binding {
            tenant_id: owner.account.domain,
            account_id: owner.mailbox.mailbox(),
            user_id: owner.user.user(),
            generation: owner.user.generation(),
        };
        let proof = thread::Proof::new(&owner.user, &owner.mailbox);
        let peer_proof = thread::Proof::new(&peer.user, &peer.mailbox);
        let mut guard = thread::Guard::new(binding, Sha256::digest(b"7").into()).unwrap();
        let live = thread::Live {
            binding,
            state: thread::State::Readable,
            policy: Some(thread::Policy {
                tenant_id: binding.tenant_id,
                max_changes: 3,
            }),
            oldest_state: 7,
            current_state: 9,
        };
        let request = thread::Request {
            account_id: binding.account_id,
            since_state: "7",
            max_changes: Some(3),
        };
        assert_eq!(
            guard.prepare(&peer_proof, live, request, 1).err(),
            Some(Denial::Forbidden)
        );
        let pruned = thread::Live {
            oldest_state: 8,
            ..live
        };
        assert_eq!(
            guard.prepare(&proof, pruned, request, 1).err(),
            Some(Denial::InvalidState)
        );
        let row = |thread_id| thread::Change {
            tenant_id: binding.tenant_id,
            account_id: binding.account_id,
            thread_id,
        };
        let page = thread::Page {
            account_id: binding.account_id,
            old_state: "7",
            new_state: "8",
            has_more_changes: true,
            created: &[row("created")],
            updated: &[row("updated")],
            destroyed: &[row("gone")],
        };
        let small = thread::Request {
            max_changes: Some(2),
            ..request
        };
        let read = guard.prepare(&proof, live, small, 1).unwrap();
        assert_eq!(
            guard.accept(&proof, live, read, &page, 1),
            Err(Denial::TooManyChanges)
        );
        let foreign = thread::Page {
            destroyed: &[thread::Change {
                tenant_id: peer.account.domain,
                ..row("gone")
            }],
            ..page
        };
        let read = guard.prepare(&proof, live, request, 2).unwrap();
        assert_eq!(
            guard.accept(&proof, live, read, &foreign, 2),
            Err(Denial::Forbidden)
        );
        let read = guard.prepare(&proof, live, request, 3).unwrap();
        guard.accept(&proof, live, read, &page, 3).unwrap();
        assert_eq!(
            guard.prepare(&proof, live, request, 4).err(),
            Some(Denial::InvalidState)
        );
        let next = thread::Request {
            since_state: "8",
            ..request
        };
        let read = guard.prepare(&proof, live, next, 4).unwrap();
        let last = thread::Page {
            old_state: "8",
            new_state: "9",
            has_more_changes: false,
            created: &[],
            updated: &[],
            destroyed: &[],
            ..page
        };
        let revoked = thread::Live {
            state: thread::State::Revoked,
            ..live
        };
        assert_eq!(guard.observe(revoked), Err(Denial::Revoked));
        assert_eq!(
            guard.accept(&proof, live, read, &last, 5),
            Err(Denial::Revoked)
        );
        assert_eq!(
            guard.prepare(&proof, live, next, 6).err(),
            Some(Denial::Revoked)
        );
    })
    .await
}

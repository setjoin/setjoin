//! Exercise delegated Mailbox/get through the wire classifier, sealed principals
//! and the live reducer. Only fixture setup and teardown use the owner connection.

use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_authz::principals::PrincipalError;
use setjoin_conformance::{
    fixture::{self, Account},
    harness::{self, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_jmap::{
    classify_failure,
    http::other::{self, OtherArgs},
    jmap_mailbox_set_acl_guard::{Binding, Denial, MailboxSetAclGuard, Status},
    mailbox, session, Failure, TxFactory,
};
use std::panic::AssertUnwindSafe;
use tokio_postgres::Client;

#[test]
fn folder_revocation_is_terminal_only_for_the_matching_tenant_and_grant() {
    let binding = Binding {
        tenant_id: 11,
        account_id: MailboxId::new(21).unwrap(),
        user_id: ActorId::new(31).unwrap(),
        generation: Generation(1),
    };
    let active = Status {
        legal_hold: false,
        revoked: false,
        writable: true,
    };
    let revoked = Status {
        revoked: true,
        writable: false,
        ..active
    };
    let mut guard = MailboxSetAclGuard::new(binding).unwrap();
    for other in [
        Binding {
            tenant_id: 12,
            ..binding
        },
        Binding {
            account_id: MailboxId::new(22).unwrap(),
            ..binding
        },
        Binding {
            user_id: ActorId::new(32).unwrap(),
            ..binding
        },
        Binding {
            generation: Generation(2),
            ..binding
        },
    ] {
        assert_eq!(guard.observe(other, revoked), Err(Denial::BindingMismatch));
        assert_eq!(guard.observe(binding, active), Ok(()));
    }
    assert_eq!(guard.observe(binding, revoked), Err(Denial::Revoked));
    assert_eq!(guard.observe(binding, active), Err(Denial::Revoked));
}

fn folder_request(
    delegate: &Account,
    owner: &Account,
    foreign: &Account,
) -> Result<(MailboxId, mailbox::Read), BoxError> {
    // All three fixtures have a user folder with the same display name.
    let wire = serde_json::to_vec(&json!({
        "using": ["urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail"],
        "methodCalls": [["Mailbox/get", {
            "accountId": owner.mailbox.to_string(),
            "ids": [delegate.label.to_string(), owner.label.to_string(), foreign.label.to_string()],
            "properties": ["name", "myRights"]
        }, "folders"]]
    }))?;
    let call = other::classify(&wire).expect("Mailbox/get");
    let OtherArgs::Valid {
        read,
        bad,
        too_many: false,
    } = call.args
    else {
        panic!("valid folder selectors rejected");
    };
    assert!(bad.is_empty());
    let target = MailboxId::new(call.raw_account_id.parse()?).unwrap();
    assert_eq!(target.get(), owner.mailbox);
    Ok((target, read))
}

async fn check_folders(
    tx: &TxFactory,
    admin: &Client,
    delegate: &Account,
    owner: &Account,
    foreign: &Account,
) -> Result<(), BoxError> {
    assert_ne!(delegate.domain, owner.domain);
    assert_ne!(foreign.domain, delegate.domain);
    assert_ne!(foreign.domain, owner.domain);

    let (target, read) = folder_request(delegate, owner, foreign)?;
    let actor = ActorId::new(delegate.user).unwrap();
    let primary = tx
        .mint_capability_primary_mailbox(actor, "", "")
        .await?
        .require_read()?;
    assert!(session::delegated(tx, &primary).await.unwrap().is_empty());
    assert!(matches!(
        tx.mint_capability_mailbox(actor, target, "", "").await,
        Err(PrincipalError::Forbidden(_))
    ));

    assert_eq!(
        admin
            .execute(
                "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) \
                 VALUES ($1, $2, 'read', $3)",
                &[&owner.mailbox, &delegate.user, &owner.user],
            )
            .await?,
        1
    );
    let accounts = session::delegated(tx, &primary).await.unwrap();
    assert_eq!(accounts.len(), 1);
    assert_eq!(accounts[0].id, owner.mailbox);
    assert_eq!(accounts[0].grants, ["read"]);

    // Change one side of the grant at a time.
    let outsider = ActorId::new(foreign.user).unwrap();
    let unrelated = MailboxId::new(foreign.mailbox).unwrap();
    for (user, account) in [(outsider, target), (actor, unrelated)] {
        assert!(matches!(
            tx.mint_capability_mailbox(user, account, "", "").await,
            Err(PrincipalError::Forbidden(_))
        ));
    }
    let shared = tx.mint_capability_mailbox(actor, target, "", "").await?;
    assert!(matches!(
        shared.require_mutate(),
        Err(PrincipalError::Forbidden(_))
    ));
    let grant = shared.require_read()?;
    assert_eq!(grant.actor(), actor);
    assert_eq!(grant.mailbox(), target);
    let reply: Value = serde_json::from_str(&mailbox::read(tx, &grant, &read).await.unwrap())?;
    assert_eq!(reply["accountId"], owner.mailbox.to_string());
    assert_eq!(
        reply["notFound"],
        json!([delegate.label.to_string(), foreign.label.to_string()])
    );
    assert_eq!(
        reply["list"],
        json!([{
            "id": owner.label.to_string(), "name": "Oracle Label",
            "myRights": {
                "mayReadItems": true, "maySetSeen": true, "mayAddItems": false,
                "mayRemoveItems": false, "maySetKeywords": false, "mayCreateChild": false,
                "mayRename": false, "mayDelete": false, "maySubmit": false
            }
        }])
    );

    assert_eq!(
        admin
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2 \
                 AND permission = 'read' AND granted_by = $3",
                &[&owner.mailbox, &delegate.user, &owner.user],
            )
            .await?,
        1
    );
    assert!(session::delegated(tx, &primary).await.unwrap().is_empty());
    assert!(matches!(
        tx.mint_capability_mailbox(actor, target, "", "").await,
        Err(PrincipalError::Forbidden(_))
    ));

    // Replay the already authorized read to exercise the reducer's own live grant check.
    let failure = mailbox::read(tx, &grant, &read).await.unwrap_err();
    assert_eq!(classify_failure(&failure), Failure::AccountNotFound);

    let owner_read = tx
        .mint_capability_mailbox(ActorId::new(owner.user).unwrap(), target, "", "")
        .await?
        .require_read()?;
    let retained: Value =
        serde_json::from_str(&mailbox::read(tx, &owner_read, &read).await.unwrap())?;
    assert_eq!(retained["accountId"], owner.mailbox.to_string());
    assert_eq!(retained["notFound"], reply["notFound"]);
    assert_eq!(retained["list"].as_array().unwrap().len(), 1);
    assert_eq!(retained["list"][0]["id"], owner.label.to_string());
    assert_eq!(retained["list"][0]["myRights"]["mayRename"], true);
    Ok(())
}

#[tokio::test]
async fn delegate_reads_only_the_granted_account_until_revocation() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("delegate_folder_isolation_e2e") else {
        return Ok(());
    };
    let tx = harness::request_tx(db.app_dsn(), 2)?;
    let admin = db.connect().await?;
    let mut accounts = Vec::new();
    let result = AssertUnwindSafe(async {
        for label in ["delegate", "owner", "foreign"] {
            accounts.push(fixture::account(&admin, label).await?);
        }
        check_folders(&tx, &admin, &accounts[0], &accounts[1], &accounts[2]).await
    })
    .catch_unwind()
    .await;
    let mut cleanup = Ok(());
    for account in accounts.iter().rev() {
        cleanup = cleanup.and(fixture::remove(&admin, account).await);
    }
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))?;
    cleanup
}

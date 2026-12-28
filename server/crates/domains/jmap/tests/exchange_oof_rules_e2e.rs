//! Exchange wire inputs, JMAP admission and the mailbox-scoped vacation reducers.
//! VacationResponse has no mounted JMAP handler. The whole-day translation below
//! is specific to this fixture.

use futures_util::FutureExt;
use serde_json::{json, Value};
use setjoin_authz::{
    exchange_delegate_matrix as exchange,
    principals::{PrincipalError, TxFactory},
};
use setjoin_conformance::{
    fixture::{self, Account},
    harness::{self, BoxError, Db},
};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_wire::{
    ews_oof_settings as ews, mapi_notification::Session, mapi_nspi::SessionContext,
    mapi_oof_rule_props as rules, mapi_session_engine::SessionScope,
};
use setjoin_jmap::{
    jmap_vacation_reply_cap_guard as oof, mailbox, ports::JmapScope, session,
    vacation_response_guard,
};
use std::panic::AssertUnwindSafe;
use tokio_postgres::{error::SqlState, types::Type, Client, Transaction};

fn live(binding: oof::Binding) -> oof::Live {
    oof::Live {
        binding,
        legal_hold: false,
        immutable: false,
        locked: false,
        state: oof::State::Active,
        policy: Some(oof::Policy {
            tenant_id: binding.tenant_id,
            ban_external: false,
            max_duration_secs: 3 * oof::COOLDOWN_SECS,
            max_body_bytes: 256,
            per_user_day: 1,
            per_tenant_day: 2,
        }),
    }
}

fn store(binding: oof::Binding) -> SessionScope<'static> {
    SessionScope::new(
        SessionContext::new(binding.tenant_id, "Sales", [1; 16]).unwrap(),
        Session {
            mailbox_id: binding.account_id.get(),
            session_id: 9,
        },
        "/o=Example/cn=Sales",
        [2; 16],
    )
    .unwrap()
}

#[test]
fn oof_switch_rule_and_jmap_lifecycle_are_bound_to_the_same_tenant_and_store() {
    let binding = oof::Binding {
        tenant_id: 11,
        account_id: MailboxId::new(23).unwrap(),
        user_id: ActorId::new(37).unwrap(),
        generation: Generation(1),
    };
    let mut guard = oof::Guard::new(live(binding).policy.unwrap(), &[binding]).unwrap();
    let validator = rules::Validator::new(
        store(binding),
        rules::Policy {
            mailbox: "sales@example.test",
            internal_domains: &["example.test"],
            aliases: &[],
            forwarding: rules::Forwarding::Disabled,
            oof_template: Some(rules::OofTemplate {
                folder_id: 41,
                message_id: 53,
                guid: [7; 16],
            }),
        },
    )
    .unwrap();

    // One OP_OOF_REPLY, 9 bytes of action header and 32 bytes of template identity.
    let mut action = vec![1, 0, 41, 0, 4];
    action.extend([0; 8]);
    action.extend(41_u64.to_le_bytes());
    action.extend(53_u64.to_le_bytes());
    action.extend([7; 16]);
    let flags = rules::ST_ENABLED | rules::ST_ONLY_WHEN_OOF | rules::ST_KEEP_OOF_HIST;
    let rule = |target, state: u32, bytes: &[u8]| {
        validator.validate_rule(
            store(target),
            &[
                (rules::RULE_NAME, &[b'O', 0, b'O', 0, b'F', 0, 0, 0]),
                (rules::RULE_SEQUENCE, &1_i32.to_le_bytes()),
                (rules::RULE_STATE, &state.to_le_bytes()),
                (rules::RULE_ACTIONS, bytes),
            ],
        )
    };
    for foreign in [
        oof::Binding {
            tenant_id: 12,
            ..binding
        },
        oof::Binding {
            account_id: MailboxId::new(24).unwrap(),
            ..binding
        },
    ] {
        assert_eq!(
            validator.validate_oof(store(foreign), rules::OUT_OF_OFFICE_STATE, &[0]),
            Err(rules::Error::WrongSession)
        );
        assert_eq!(
            rule(foreign, flags, &action),
            Err(rules::Error::WrongSession)
        );
        assert_eq!(
            guard.observe(oof::Live {
                state: oof::State::Revoked,
                ..live(foreign)
            }),
            Err(oof::Denial::Forbidden)
        );
    }
    assert_eq!(guard.observe(live(binding)), Ok(()));
    assert_eq!(
        validator.validate_oof(store(binding), rules::OUT_OF_OFFICE_STATE, &[1]),
        Ok(true)
    );
    assert_eq!(rule(binding, flags, &action), Ok(()));
    assert_eq!(
        rule(binding, flags & !rules::ST_KEEP_OOF_HIST, &action),
        Err(rules::Error::InvalidAction)
    );
    *action.last_mut().unwrap() ^= 1;
    assert_eq!(
        rule(binding, flags, &action),
        Err(rules::Error::InvalidTemplate)
    );
}

async fn scoped<'a>(app: &'a mut Client, account: &Account) -> Result<Transaction<'a>, BoxError> {
    let tx = app.transaction().await?;
    tx.query_typed_one(
        "SELECT set_config('app.current_user_id', $1, true), \
                set_config('app.current_mailbox_id', $2, true)",
        &[
            (&account.user.to_string(), Type::TEXT),
            (&account.mailbox.to_string(), Type::TEXT),
        ],
    )
    .await?;
    Ok(tx)
}

async fn settings(tx: &Transaction<'_>, mailbox: i64) -> Result<Option<Value>, BoxError> {
    let row = tx
        .query_typed_opt(
            "SELECT (to_jsonb(v) - 'created_at' - 'updated_at')::text \
             FROM get_vacation($1) AS v WHERE v.mailbox_id = $1",
            &[(&mailbox, Type::INT8)],
        )
        .await?;
    match row {
        Some(row) => Ok(Some(serde_json::from_str(row.try_get(0)?)?)),
        None => Ok(None),
    }
}

async fn scheduled_replies(
    factory: &TxFactory,
    admin: &Client,
    app: &mut Client,
    owner: &Account,
    peer: &Account,
) -> Result<(), BoxError> {
    assert_ne!(owner.domain, peer.domain);
    let before = fixture::snapshot(admin, owner.mailbox).await?;
    let peer_before = fixture::snapshot(admin, peer.mailbox).await?;
    let actor = ActorId::new(owner.user).unwrap();
    let user = factory.mint_capability_user(actor, "", "").await?;
    let primary = factory
        .mint_capability_primary_mailbox(actor, "", "")
        .await?;
    let scope = JmapScope::from_owner(&primary)?;
    let binding = oof::Binding {
        tenant_id: user.domain_id().unwrap(),
        account_id: scope.mailbox_optional().unwrap(),
        user_id: scope.actor(),
        generation: scope.authority().generation,
    };
    assert_eq!(binding.tenant_id, owner.domain);
    assert_eq!(binding.account_id.get(), owner.mailbox);
    let row = admin
        .query_typed_one(
            "SELECT email, jmap_mailbox_state FROM mailboxes WHERE id = $1 AND user_id = $2",
            &[(&owner.mailbox, Type::INT8), (&owner.user, Type::INT8)],
        )
        .await?;
    let address: String = row.try_get(0)?;
    let state: i64 = row.try_get(1)?;
    let read = primary.require_read()?;
    let get = mailbox::Read::Get {
        ids: Some(vec![owner.inbox, peer.inbox]),
        properties: Some(vec!["role".into(), "unreadEmails".into()]),
    };
    let expected = json!({
        "accountId": owner.mailbox.to_string(), "state": state.to_string(),
        "list": [{"id": owner.inbox.to_string(), "role": "inbox", "unreadEmails": before.unread(owner.inbox)}],
        "notFound": [peer.inbox.to_string()]
    });
    let initial = mailbox::read(factory, &read, &get).await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&initial)?, expected);
    let xml = format!(
        r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
            xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"
            xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types">
          <s:Body><m:SetUserOofSettingsRequest>
            <t:Mailbox><t:Address>{address}</t:Address></t:Mailbox>
            <t:UserOofSettings>
              <t:OofState>Scheduled</t:OofState><t:ExternalAudience>Known</t:ExternalAudience>
              <t:Duration><t:StartTime>2030-01-01T00:00:00Z</t:StartTime>
                <t:EndTime>2030-01-03T00:00:00Z</t:EndTime></t:Duration>
              <t:InternalReply><t:Message>Ask the team</t:Message></t:InternalReply>
              <t:ExternalReply><t:Message>Back Thursday</t:Message></t:ExternalReply>
            </t:UserOofSettings>
          </m:SetUserOofSettingsRequest></s:Body></s:Envelope>"#
    );
    let ews::Request::SetUserOofSettings {
        mailbox,
        settings: decoded,
    } = ews::decode_request(xml.as_bytes()).unwrap()
    else {
        panic!("expected EWS SetUserOofSettings");
    };
    assert_eq!(mailbox, address);
    assert_eq!(decoded.state, ews::OofState::Scheduled);
    assert_eq!(decoded.external_audience, ews::ExternalAudience::Known);
    let duration = decoded.duration.unwrap();
    let [start, end] = [duration.start, duration.end].map(|date| {
        let parts = setjoin_contracts::rfc3339::parse_strict(date).unwrap();
        assert_eq!(
            (
                parts.hour,
                parts.minute,
                parts.second,
                parts.nanosecond,
                parts.offset_secs
            ),
            (0, 0, 0, 0, 0)
        );
        date.parse::<jiff::Timestamp>().unwrap().as_second()
    });
    let response = oof::VacationResponse {
        scope: oof::Scope {
            tenant_id: binding.tenant_id,
            account_id: binding.account_id,
        },
        schedule: Some(oof::Schedule {
            from_date: start,
            to_date: end,
        }),
        external_audience: oof::ExternalAudience::Contacts,
        subject: Some("Away"),
        body: oof::Body {
            text: Some(decoded.internal_reply.unwrap().message),
            html: None,
        },
        external_body: oof::Body {
            text: Some(decoded.external_reply.unwrap().message),
            html: None,
        },
    };
    let proof = oof::Proof::new(&user, &primary);
    let live = live(binding);
    let mut guard = oof::Guard::new(live.policy.unwrap(), &[binding]).unwrap();
    let foreign = oof::VacationResponse {
        scope: oof::Scope {
            tenant_id: peer.domain,
            ..response.scope
        },
        ..response
    };
    assert_eq!(
        guard.validate_set(&proof, live, foreign, start - 1),
        Err(oof::Denial::Forbidden)
    );
    assert_eq!(
        guard.validate_set(&proof, live, response, start - 1),
        Ok(())
    );

    // The reducer stores inclusive dates. Only the fixture's midnight UTC bounds
    // can be represented exactly by subtracting one day from the exclusive end.
    let tx = scoped(app, owner).await?;
    tx.query_typed_one(
        "SELECT set_vacation($1, true, $2, $3, NULL, $4, NULL, \
            ($5::timestamptz AT TIME ZONE 'UTC')::date, \
            ($6::timestamptz AT TIME ZONE 'UTC')::date - 1, 'contacts')::text",
        &[
            (&binding.account_id.get(), Type::INT8),
            (&response.subject, Type::TEXT),
            (&response.body.text, Type::TEXT),
            (&response.external_body.text, Type::TEXT),
            (&duration.start, Type::TEXT),
            (&duration.end, Type::TEXT),
        ],
    )
    .await?;
    tx.commit().await?;

    let tx = scoped(app, peer).await?;
    assert_eq!(settings(&tx, owner.mailbox).await?, None);
    let denied = tx
        .query_typed_one(
            "SELECT set_vacation($1, false, NULL, NULL, NULL, NULL, NULL)::text",
            &[(&owner.mailbox, Type::INT8)],
        )
        .await
        .unwrap_err();
    assert_eq!(denied.code(), Some(&SqlState::INSUFFICIENT_PRIVILEGE));
    tx.rollback().await?;

    let tx = scoped(app, owner).await?;
    assert_eq!(
        settings(&tx, owner.mailbox).await?,
        Some(json!({
            "mailbox_id": owner.mailbox, "enabled": true, "subject": "Away",
            "body_text": "Ask the team", "body_external": "Back Thursday",
            "body_html": null, "body_external_html": null, "only_contacts": false,
            "external_audience": "contacts", "start_date": "2030-01-01", "end_date": "2030-01-02"
        }))
    );
    tx.commit().await?;

    let mut message = oof::Message {
        binding,
        sender: "contact@example.test",
        kind: oof::SenderKind::ExternalContact,
        self_addresses: &[mailbox],
        headers: &[],
    };
    let mut reply =
        |message: &oof::Message<'_>, now| guard.admit_reply(&proof, live, response, message, now);
    assert_eq!(reply(&message, start - 1), Err(oof::Denial::Inactive));
    message.binding.tenant_id = peer.domain;
    assert_eq!(reply(&message, start), Err(oof::Denial::Forbidden));
    message.binding = binding;
    message.kind = oof::SenderKind::ExternalOther;
    assert_eq!(reply(&message, start), Err(oof::Denial::ExternalForbidden));
    message.kind = oof::SenderKind::ExternalContact;
    message.headers = &[("X-Auto-Response-Suppress", "OOF")];
    assert_eq!(reply(&message, start), Err(oof::Denial::Suppressed));
    message.headers = &[];
    assert_eq!(reply(&message, start), Ok(()));
    message.sender = "CONTACT+retry@example.test";
    assert_eq!(reply(&message, start + 1), Err(oof::Denial::Cooldown));
    assert_eq!(reply(&message, start + oof::COOLDOWN_SECS), Ok(()));
    assert_eq!(reply(&message, end), Err(oof::Denial::InvalidSchedule));
    let after = mailbox::read(factory, &read, &get).await.unwrap();
    assert_eq!(serde_json::from_str::<Value>(&after)?, expected);
    assert_eq!(fixture::snapshot(admin, owner.mailbox).await?, before);
    assert_eq!(fixture::snapshot(admin, peer.mailbox).await?, peer_before);
    Ok(())
}

#[tokio::test]
async fn scheduled_ews_replies_are_isolated_and_preserve_mail_state() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("exchange_scheduled_oof") else {
        return Ok(());
    };
    let factory = harness::request_tx(db.app_dsn(), 2)?;
    let mut app = db.connect_command().await?;
    let admin = db.connect().await?;
    let owner = fixture::account(&admin, "owner").await?;
    let peer = match fixture::account(&admin, "peer").await {
        Ok(peer) => peer,
        Err(err) => {
            fixture::remove(&admin, &owner).await?;
            return Err(err);
        }
    };
    let result = AssertUnwindSafe(scheduled_replies(&factory, &admin, &mut app, &owner, &peer))
        .catch_unwind()
        .await;
    let peer_cleanup = fixture::remove(&admin, &peer).await;
    fixture::remove(&admin, &owner).await?;
    peer_cleanup?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

async fn check_delegate(
    factory: &TxFactory,
    admin: &Client,
    account: &Account,
    shared: i64,
) -> Result<(), BoxError> {
    let actor = ActorId::new(account.user).unwrap();
    let user = factory.mint_capability_user(actor, "", "").await?;
    let primary = factory
        .mint_capability_primary_mailbox(actor, "", "")
        .await?;
    let read = primary.require_read()?;
    let target = MailboxId::new(shared).unwrap();
    assert!(matches!(
        factory.mint_capability_mailbox(actor, target, "", "").await,
        Err(PrincipalError::Forbidden(_))
    ));
    admin
        .execute(
            "INSERT INTO mailbox_delegates (mailbox_id, user_id, permission, granted_by) \
             VALUES ($1, $2, 'full_access', $2), ($1, $2, 'send_as', $2)",
            &[&shared, &account.user],
        )
        .await?;
    let accounts = session::delegated(factory, &read).await.unwrap();
    let [listed] = accounts.as_slice() else {
        panic!("expected just the shared mailbox");
    };
    assert_eq!(listed.id, shared);
    assert_eq!(listed.grants, ["full_access", "send_as"]);
    let delegated = factory
        .mint_capability_mailbox(actor, target, "", "")
        .await?;
    let scope = JmapScope::from_principal(&delegated);
    assert_eq!(scope.actor(), actor);
    assert_eq!(scope.mailbox_optional(), Some(target));
    delegated.require_mutate()?;
    delegated.require_send_as()?;
    let folders = mailbox::read(
        factory,
        &delegated.require_read()?,
        &mailbox::Read::Get {
            ids: None,
            properties: Some(vec!["role".into(), "myRights".into()]),
        },
    )
    .await
    .unwrap();
    let folders: Value = serde_json::from_str(&folders)?;
    assert_eq!(folders["accountId"], listed.id.to_string());
    let inbox = folders["list"]
        .as_array()
        .unwrap()
        .iter()
        .find(|folder| folder["role"] == "inbox")
        .expect("shared inbox");
    assert_eq!(inbox["myRights"]["mayCreateChild"], true);
    assert_eq!(inbox["myRights"]["maySubmit"], true);
    assert!(matches!(
        JmapScope::from_owner(&delegated),
        Err(PrincipalError::Forbidden(_))
    ));

    let grant = exchange::Delegation {
        binding: exchange::Binding {
            tenant_id: account.domain,
            actor,
            mailbox: target,
            generation: user.generation(),
        },
        valid_from_utc: 100,
        expires_at_utc: 200,
        revoked: false,
        revoked_permissions: Default::default(),
        shared_mailbox: true,
        mobile_enabled: false,
    };
    for op in [
        exchange::Operation::OpenMailbox,
        exchange::Operation::SendAs,
    ] {
        assert_eq!(
            grant.authorize(&user, &delegated, exchange::Channel::Exchange, op, 100),
            Ok(())
        );
    }
    let foreign = exchange::Delegation {
        binding: exchange::Binding {
            tenant_id: account.domain + 1,
            ..grant.binding
        },
        ..grant
    };
    assert_eq!(
        foreign.authorize(
            &user,
            &delegated,
            exchange::Channel::Exchange,
            exchange::Operation::OpenMailbox,
            100
        ),
        Err(exchange::Denial::BindingMismatch)
    );

    // Keep the grantee, tenant and generation identical so only ownership
    // distinguishes the two attempts to disable automatic replies.
    let policy = vacation_response_guard::Policy {
        tenant_id: account.domain,
        allow_external: false,
        max_duration_secs: oof::COOLDOWN_SECS,
        senders_per_tenant: 2,
    };
    for (mailbox, expected, capped) in [
        (&primary, Ok(()), Ok(())),
        (
            &delegated,
            Err(vacation_response_guard::Denial::Forbidden),
            Err(oof::Denial::Forbidden),
        ),
    ] {
        let response = oof::VacationResponse {
            scope: oof::Scope {
                tenant_id: account.domain,
                account_id: mailbox.mailbox(),
            },
            schedule: None,
            external_audience: oof::ExternalAudience::None,
            subject: None,
            body: oof::Body::default(),
            external_body: oof::Body::default(),
        };
        assert_eq!(
            vacation_response_guard::validate_set(&user, mailbox, policy, response, 100),
            expected
        );
        let live = live(oof::Binding {
            tenant_id: account.domain,
            account_id: mailbox.mailbox(),
            user_id: actor,
            generation: user.generation(),
        });
        let mut guard = oof::Guard::new(live.policy.unwrap(), &[live.binding]).unwrap();
        assert_eq!(
            guard.validate_set(&oof::Proof::new(&user, mailbox), live, response, 100),
            capped
        );
    }

    assert_eq!(
        admin
            .execute(
                "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2",
                &[&shared, &account.user],
            )
            .await?,
        2
    );
    assert!(session::delegated(factory, &read).await.unwrap().is_empty());
    assert!(matches!(
        factory.mint_capability_mailbox(actor, target, "", "").await,
        Err(PrincipalError::Forbidden(_))
    ));
    Ok(())
}

#[tokio::test]
async fn full_access_and_send_as_never_confer_personal_oof_rights() -> Result<(), BoxError> {
    let Some(db) = Db::for_case("exchange_delegate_oof") else {
        return Ok(());
    };
    let factory = harness::request_tx(db.app_dsn(), 2)?;
    let admin = db.connect().await?;
    let account = fixture::account(&admin, "delegate").await?;
    let result = AssertUnwindSafe(async {
        let shared: i64 = admin
            .query_one(
                "INSERT INTO mailboxes (domain_id, email, display_name, type, is_primary) \
                 SELECT domain_id, 'shared-' || email, 'Shared', 'personal', false \
                 FROM mailboxes WHERE id = $1 AND user_id = $2 RETURNING id",
                &[&account.mailbox, &account.user],
            )
            .await?
            .try_get(0)?;
        let check = AssertUnwindSafe(check_delegate(&factory, &admin, &account, shared))
            .catch_unwind()
            .await;
        admin
            .execute(
                "DELETE FROM mailboxes WHERE id = $1 AND domain_id = $2 AND user_id IS NULL",
                &[&shared, &account.domain],
            )
            .await?;
        check.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
    })
    .catch_unwind()
    .await;
    fixture::remove(&admin, &account).await?;
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

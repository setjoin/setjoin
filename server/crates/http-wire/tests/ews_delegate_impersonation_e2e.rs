//! Complete EWS entities with a shared mailbox, directory and in-memory ACL snapshots.

use setjoin_http_wire::ews_delegate_ops::{
    self as delegate, DeliverMeetingRequests, PermissionLevel, Request as DelegateRequest,
};
use setjoin_http_wire::ews_dispatch::{self as dispatch, Operation, Route};
use setjoin_http_wire::ews_folder_perms::{
    self as acl, Account, Caller, Folder, FolderKind, ItemScope, MailboxGrants, Permission,
    PermissionSet, ReadItems, Rights, UserId,
};
use setjoin_http_wire::ews_impersonation_guard::{
    self as guard, ApplicationImpersonationScope, HeaderKind, Mailbox, Principal,
};
use setjoin_http_wire::ews_oof_settings::{self as oof, ExternalAudience, OofState};
use setjoin_http_wire::ews_soap::{classify_request, validate_response, SoapError};

const OWNER: Account<'static> = Account {
    principal: Principal {
        tenant_id: 7,
        user_id: 11,
    },
    sid: "S-1-5-21-1-2-3-1001",
};
const DELEGATE: Account<'static> = Account {
    principal: Principal {
        tenant_id: 7,
        user_id: 12,
    },
    sid: "S-1-5-21-1-2-3-1002",
};
const MAILBOX: Mailbox<'static> = Mailbox {
    owner: OWNER.principal,
    mailbox_id: 42,
    admin_only: false,
    primary_smtp: "owner@example.test",
    sid: OWNER.sid,
};
const CALLER: Caller<'static> = Caller::Authenticated(DELEGATE);
const TARGET: &str = "<m:Mailbox><t:EmailAddress>Owner@example.test</t:EmailAddress></m:Mailbox>";
const USER: &str =
    "<t:UserId><t:PrimarySmtpAddress>lee@example.test</t:PrimarySmtpAddress></t:UserId>";
const OOF_TARGET: &str = "<t:Mailbox><t:Address>owner@example.test</t:Address></t:Mailbox>";

fn envelope(header: &str, body: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>"
    )
}

fn folder(kind: FolderKind) -> Folder<'static> {
    Folder {
        owner: MAILBOX.owner,
        mailbox_id: MAILBOX.mailbox_id,
        kind,
        directory: &[OWNER, DELEGATE],
    }
}

fn owner_request(xml: &str, op: Operation) -> delegate::AuthorizedRequest<'_> {
    let body = xml.as_bytes();
    assert_eq!(dispatch::classify(body), Ok(op));
    assert_eq!(op.route(), Route::Delegate);
    assert_eq!(
        delegate::decode_request(body, DELEGATE.principal, &MAILBOX),
        Err(delegate::Error::AccessDenied)
    );
    let request = delegate::decode_request(body, MAILBOX.owner, &MAILBOX).expect("owner request");
    assert_eq!(request.mailbox_id(), MAILBOX.mailbox_id);
    request
}

fn assert_success(xml: &str, op: Operation) {
    assert_eq!(validate_response(xml.as_bytes(), op), Ok(()));
    assert!(xml.contains(r#"ResponseClass="Success"><m:ResponseCode>NoError</m:ResponseCode>"#));
}

const FREE_BUSY: Permission<'static> = Permission {
    user: UserId::Default,
    level: "FreeBusyTimeOnly",
};

fn calendar_rights_from_readback(reply: &str) -> Rights {
    // This filtered GetDelegate response has one user, resolved by the host to Lee's SID.
    let (_, value) = reply
        .split_once("<t:CalendarFolderPermissionLevel>")
        .expect("calendar level");
    let (level, _) = value
        .split_once("</t:CalendarFolderPermissionLevel>")
        .expect("complete calendar level");
    let entries = [
        FREE_BUSY,
        Permission {
            user: UserId::Sid(DELEGATE.sid),
            level,
        },
    ];
    let calendar = folder(FolderKind::Calendar);
    let set = PermissionSet::Calendar(&entries);
    assert_eq!(
        calendar.authorize_replacement(Caller::Authenticated(OWNER), set),
        Ok(())
    );
    calendar.evaluate(CALLER, set, None).expect("calendar ACL")
}

#[test]
fn calendar_author_then_explicit_none_overrides_the_free_busy_default() {
    let get_xml = envelope(
        "",
        &format!(
            "<m:GetDelegate IncludePermissions='true'>{TARGET}\
             <m:UserIds>{USER}</m:UserIds></m:GetDelegate>"
        ),
    );
    let get = owner_request(&get_xml, Operation::GetDelegate);
    let mode = DeliverMeetingRequests::DelegatesAndMe;
    for (op, level, expected) in [
        (Operation::AddDelegate, "Author", PermissionLevel::Author),
        (Operation::UpdateDelegate, "None", PermissionLevel::None),
    ] {
        let name = op.name();
        let field =
            format!("<t:CalendarFolderPermissionLevel>{level}</t:CalendarFolderPermissionLevel>");
        let xml = envelope(
            "",
            &format!(
                "<m:{name}>{TARGET}<m:DelegateUsers><t:DelegateUser>{USER}\
                 <t:DelegatePermissions>{field}</t:DelegatePermissions>\
                 </t:DelegateUser></m:DelegateUsers></m:{name}>"
            ),
        );
        let change = owner_request(&xml, op);
        let users = match change.request() {
            DelegateRequest::AddDelegate { delegates, .. }
            | DelegateRequest::UpdateDelegate { delegates, .. } => delegates,
            _ => panic!("unexpected delegate change"),
        };
        let [user] = users.as_slice() else {
            panic!("expected one delegate")
        };
        assert_eq!(user.primary_smtp, "lee@example.test");
        assert_eq!(user.permissions.calendar, Some(expected));
        assert_eq!(user.permissions.inbox, None);
        assert!(!user.view_private_items);

        assert_success(
            &change.encode_mutation_response().expect("change response"),
            op,
        );
        let result = get
            .encode_get_response(users, mode)
            .expect("delegate readback");
        assert_success(&result, Operation::GetDelegate);
        assert!(result.contains("<t:PrimarySmtpAddress>lee@example.test</t:PrimarySmtpAddress>"));
        assert!(result.contains(&field));
        assert!(!result.contains("InboxFolderPermissionLevel"));
        let rights = calendar_rights_from_readback(&result);
        if op == Operation::AddDelegate {
            assert!(rights.create_items);
            assert_eq!(rights.read_items, ReadItems::FullDetails);
            for scope in [rights.edit_items, rights.delete_items] {
                assert!(scope.allows(Some(DELEGATE.principal)));
                assert!(!scope.allows(Some(OWNER.principal)));
                assert!(!scope.allows(None));
            }
            assert!(!rights.change_permissions && !rights.send_as && !rights.send_on_behalf);
        } else {
            assert_eq!(rights, Rights::default());
        }
    }

    let xml = envelope(
        "",
        &format!("<m:RemoveDelegate>{TARGET}<m:UserIds>{USER}</m:UserIds></m:RemoveDelegate>"),
    );
    let remove = owner_request(&xml, Operation::RemoveDelegate);
    assert_eq!(
        remove.request(),
        &DelegateRequest::RemoveDelegate {
            user_ids: vec!["lee@example.test"]
        }
    );
    assert_success(
        &remove.encode_mutation_response().expect("remove response"),
        Operation::RemoveDelegate,
    );
    assert_eq!(
        get.encode_get_response(&[], mode),
        Err(delegate::Error::MismatchedResponse)
    );
    let calendar = folder(FolderKind::Calendar);
    let remaining = PermissionSet::Calendar(&[FREE_BUSY]);
    assert_eq!(
        calendar.evaluate(CALLER, remaining, None),
        Ok(Rights {
            read_items: ReadItems::TimeOnly,
            ..Rights::default()
        })
    );
    assert_eq!(
        calendar.evaluate(Caller::Anonymous, remaining, None),
        Ok(Rights::default())
    );
}

#[test]
fn folder_owner_label_and_full_access_do_not_confer_mailbox_ownership_or_send_as() {
    let inbox = folder(FolderKind::Ordinary);
    let entry = Permission {
        user: UserId::Sid(DELEGATE.sid),
        level: "Owner",
    };
    let entries = [entry];
    let set = PermissionSet::Folder(&entries);
    let full = MailboxGrants {
        grantee: DELEGATE.principal,
        mailbox_id: MAILBOX.mailbox_id,
        full_access: true,
        send_as: false,
        send_on_behalf: false,
    };
    for (permissions, grant) in [(set, None), (PermissionSet::Folder(&[]), Some(full))] {
        let rights = inbox
            .evaluate(CALLER, permissions, grant)
            .expect("folder access");
        assert_eq!(rights.edit_items, ItemScope::All);
        assert!(rights.create_subfolders);
        assert!(!rights.change_permissions && !rights.send_as && !rights.send_on_behalf);
    }
    assert_eq!(
        inbox.authorize_replacement(CALLER, set),
        Err(acl::Error::AccessDenied)
    );
    let send = MailboxGrants {
        full_access: false,
        send_on_behalf: true,
        ..full
    };
    assert_eq!(
        inbox.evaluate(CALLER, PermissionSet::Folder(&[]), Some(send)),
        Ok(Rights {
            send_on_behalf: true,
            ..Rights::default()
        })
    );
    for other in [
        MailboxGrants {
            mailbox_id: 43,
            ..send
        },
        MailboxGrants {
            grantee: OWNER.principal,
            ..send
        },
    ] {
        assert_eq!(
            inbox.evaluate(CALLER, set, Some(other)),
            Err(acl::Error::AccessDenied)
        );
    }
    let duplicate = [
        entry,
        Permission {
            level: "None",
            ..entry
        },
    ];
    let invalid = PermissionSet::Folder(&duplicate);
    assert_eq!(
        inbox.evaluate(CALLER, invalid, Some(full)),
        Err(acl::Error::DuplicateUser)
    );
    assert_eq!(
        inbox.authorize_replacement(Caller::Authenticated(OWNER), invalid),
        Err(acl::Error::DuplicateUser)
    );
}

const EXCHANGE: &str = "<t:ExchangeImpersonation><t:ConnectingSID>\
    <t:PrimarySmtpAddress>OWNER@example.test</t:PrimarySmtpAddress>\
    </t:ConnectingSID></t:ExchangeImpersonation>";
const CONTEXT: &str = "<t:SerializedSecurityContext>\
    <t:UserSid>S-1-5-21-1-2-3-1001</t:UserSid></t:SerializedSecurityContext>";
const FIND: &str = "<m:FindItem Traversal='Shallow'>\
    <m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
    <m:ParentFolderIds><t:DistinguishedFolderId Id='inbox'/></m:ParentFolderIds></m:FindItem>";

fn scope(header: HeaderKind, operation: Operation) -> ApplicationImpersonationScope {
    ApplicationImpersonationScope {
        grantee: DELEGATE.principal,
        mailbox_id: MAILBOX.mailbox_id,
        header,
        operation,
    }
}

#[test]
fn smtp_and_sid_resolve_the_same_mailbox_but_require_separate_assignments() {
    let smtp = scope(HeaderKind::ExchangeImpersonation, Operation::FindItem);
    let sid = scope(HeaderKind::SerializedSecurityContext, Operation::FindItem);
    for (header, grant, other) in [(EXCHANGE, smtp, sid), (CONTEXT, sid, smtp)] {
        let xml = envelope(header, FIND);
        let body = xml.as_bytes();
        assert_eq!(classify_request(body), Ok(Operation::FindItem));
        assert_eq!(dispatch::classify(body), Err(dispatch::Error::MailboxScope));
        let authorize = |directory: &[Mailbox<'_>], grants: &[ApplicationImpersonationScope]| {
            guard::authorize(body, DELEGATE.principal, directory, grants)
        };
        assert_eq!(
            authorize(&[MAILBOX], &[grant]),
            Ok(guard::AuthorizedRequest {
                caller: DELEGATE.principal,
                target: OWNER.principal,
                mailbox_id: MAILBOX.mailbox_id,
                header: grant.header,
                operation: Operation::FindItem,
            })
        );
        let wrong_operation = ApplicationImpersonationScope {
            operation: Operation::GetItem,
            ..grant
        };
        assert_eq!(
            authorize(&[MAILBOX], &[other, wrong_operation]),
            Err(guard::Error::AccessDenied)
        );
        assert_eq!(authorize(&[MAILBOX], &[]), Err(guard::Error::AccessDenied));
        let excluded = Mailbox {
            mailbox_id: 43,
            admin_only: true,
            ..MAILBOX
        };
        assert_eq!(
            authorize(&[MAILBOX, excluded], &[grant]),
            Err(guard::Error::AccessDenied)
        );
        let foreign = Mailbox {
            owner: Principal {
                tenant_id: 8,
                ..OWNER.principal
            },
            ..MAILBOX
        };
        assert_eq!(
            authorize(&[foreign], &[grant]),
            Err(guard::Error::AccessDenied)
        );
    }
    let both = envelope(&format!("{EXCHANGE}{CONTEXT}"), FIND);
    assert_eq!(
        guard::authorize(
            both.as_bytes(),
            DELEGATE.principal,
            &[MAILBOX],
            &[smtp, sid]
        ),
        Err(guard::Error::ConflictingHeaders)
    );
}

fn scheduled_oof(message: &str) -> String {
    // Leap day falls on Tuesday in 1972. The interval ends 24 hours later in March.
    format!(
        "<m:SetUserOofSettingsRequest>{OOF_TARGET}<t:UserOofSettings>\
         <t:OofState>Scheduled</t:OofState><t:ExternalAudience>Known</t:ExternalAudience>\
         <t:Duration><t:StartTime>1972-02-29T09:00:00Z</t:StartTime>\
         <t:EndTime>1972-03-01T09:00:00Z</t:EndTime></t:Duration>\
         <t:InternalReply xml:lang='en-GB'><t:Message>{message}</t:Message></t:InternalReply>\
         <t:ExternalReply><t:Message>Away</t:Message></t:ExternalReply>\
         </t:UserOofSettings></m:SetUserOofSettingsRequest>"
    )
}

#[test]
fn explicit_impersonation_scopes_cannot_admit_delegate_or_oof_changes() {
    let update = format!(
        "<m:UpdateDelegate>{TARGET}\
         <m:DeliverMeetingRequests>NoForward</m:DeliverMeetingRequests></m:UpdateDelegate>"
    );
    let ordinary = envelope("", &update);
    let request = owner_request(&ordinary, Operation::UpdateDelegate);
    assert_eq!(
        request.request(),
        &DelegateRequest::UpdateDelegate {
            delegates: vec![],
            delivery: Some(DeliverMeetingRequests::NoForward),
        }
    );
    let reply = request
        .encode_mutation_response()
        .expect("delivery-only change");
    assert_success(&reply, Operation::UpdateDelegate);
    assert!(!reply.contains("DelegateUserResponseMessageType"));

    for (op, payload) in [
        (Operation::UpdateDelegate, update),
        (Operation::SetUserOofSettings, scheduled_oof("Out today")),
    ] {
        for (header, kind) in [
            (EXCHANGE, HeaderKind::ExchangeImpersonation),
            (CONTEXT, HeaderKind::SerializedSecurityContext),
        ] {
            let xml = envelope(header, &payload);
            let body = xml.as_bytes();
            assert_eq!(classify_request(body), Ok(op));
            assert_eq!(dispatch::classify(body), Err(dispatch::Error::MailboxScope));
            assert_eq!(
                guard::authorize(body, DELEGATE.principal, &[MAILBOX], &[scope(kind, op)]),
                Err(guard::Error::AccessDenied)
            );
            if op == Operation::UpdateDelegate {
                assert_eq!(
                    delegate::decode_request(body, OWNER.principal, &MAILBOX),
                    Err(delegate::Error::AccessDenied)
                );
            }
        }
    }
}

#[test]
fn scheduled_oof_readback_preserves_replies_and_separates_the_policy_limit() {
    let set = envelope("", &scheduled_oof("Lee's cover\nDesk > 2"));
    let op = dispatch::classify(set.as_bytes()).expect("Set route");
    assert_eq!(op, Operation::SetUserOofSettings);
    assert_eq!(op.route(), Route::Oof);
    let oof::Request::SetUserOofSettings { mailbox, settings } =
        oof::decode_request(set.as_bytes()).expect("scheduled settings")
    else {
        panic!("expected SetUserOofSettings")
    };
    assert_eq!(mailbox, MAILBOX.primary_smtp);
    assert_eq!(settings.state, OofState::Scheduled);
    assert_eq!(settings.external_audience, ExternalAudience::Known);
    assert_eq!(
        settings.duration,
        Some(oof::Duration {
            start: "1972-02-29T09:00:00Z",
            end: "1972-03-01T09:00:00Z"
        })
    );
    let ack = oof::encode_set_response();
    assert_success(&ack, op);
    assert!(!ack.contains(mailbox) && !ack.contains("Lee") && !ack.contains("Away"));

    let get = envelope(
        "",
        &format!("<m:GetUserOofSettingsRequest>{OOF_TARGET}</m:GetUserOofSettingsRequest>"),
    );
    assert_eq!(
        dispatch::classify(get.as_bytes()),
        Ok(Operation::GetUserOofSettings)
    );
    assert_eq!(
        oof::decode_request(get.as_bytes()),
        Ok(oof::Request::GetUserOofSettings { mailbox })
    );
    let reply = oof::encode_get_response(&settings, ExternalAudience::All).expect("OOF readback");
    assert_success(&reply, Operation::GetUserOofSettings);
    assert_eq!(
        validate_response(reply.as_bytes(), op),
        Err(SoapError::InvalidEnvelope)
    );
    assert!(reply.contains("<t:ExternalAudience>Known</t:ExternalAudience>"));
    assert!(reply.contains("<m:AllowExternalOof>All</m:AllowExternalOof>"));
    assert!(reply.contains(
        "<t:Duration><t:StartTime>1972-02-29T09:00:00Z</t:StartTime>\
         <t:EndTime>1972-03-01T09:00:00Z</t:EndTime></t:Duration>"
    ));
    assert!(reply.contains(
        "<t:InternalReply xml:lang=\"en-GB\">\
         <t:Message>Lee&#39;s cover&#xA;Desk &gt; 2</t:Message></t:InternalReply>"
    ));
    assert!(reply.contains("<t:ExternalReply><t:Message>Away</t:Message></t:ExternalReply>"));
}

#[test]
fn oof_checks_the_interval_and_utf8_reply_budget_after_dispatch() {
    let message = "é".repeat(oof::MAX_REPLY_BYTES / 2);
    let xml = envelope("", &scheduled_oof(&message));
    let oof::Request::SetUserOofSettings { settings, .. } =
        oof::decode_request(xml.as_bytes()).expect("exact byte limit")
    else {
        panic!("expected SetUserOofSettings")
    };
    let reply = oof::encode_get_response(&settings, ExternalAudience::Known).expect("full reply");
    assert_success(&reply, Operation::GetUserOofSettings);
    assert!(reply.contains(&message));
    for (invalid, error) in [
        (
            xml.replace("1972-03-01T09:00:00Z", "1972-02-29T09:00:00.000Z"),
            oof::Error::InvalidDuration,
        ),
        (
            xml.replace("owner@example.test", "owner@@example.test"),
            oof::Error::InvalidMailbox,
        ),
        (
            envelope("", &scheduled_oof(&format!("{message}!"))),
            oof::Error::ReplyTooLarge,
        ),
    ] {
        assert_eq!(
            dispatch::classify(invalid.as_bytes()),
            Ok(Operation::SetUserOofSettings)
        );
        assert_eq!(oof::decode_request(invalid.as_bytes()), Err(error));
    }
}

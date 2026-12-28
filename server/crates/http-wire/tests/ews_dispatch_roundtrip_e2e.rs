//! Exercise complete EWS entities through the public wire APIs. The host supplies
//! mailbox identities, grants and operation results in memory.

use setjoin_http_wire::ews_create_item::{self as item, ItemId, ItemResult};
use setjoin_http_wire::ews_delegate_ops::{
    self as delegate, DeliverMeetingRequests, PermissionLevel, Request as DelegateRequest,
};
use setjoin_http_wire::ews_dispatch::{self as dispatch, Operation, Request, Response, Route};
use setjoin_http_wire::ews_impersonation_guard::{
    self as guard, ApplicationImpersonationScope, HeaderKind, Mailbox, Principal,
};
use setjoin_http_wire::ews_soap::{self as soap, SoapError};

const MAILBOX: Mailbox<'static> = Mailbox {
    owner: Principal {
        tenant_id: 7,
        user_id: 11,
    },
    mailbox_id: 42,
    admin_only: false,
    primary_smtp: "owner@example.test",
    sid: "S-1-5-21-1-2-3-1001",
};
const CALLER: Principal = Principal {
    tenant_id: 7,
    user_id: 12,
};
const GRANT: ApplicationImpersonationScope = ApplicationImpersonationScope {
    grantee: CALLER,
    mailbox_id: MAILBOX.mailbox_id,
    header: HeaderKind::ExchangeImpersonation,
    operation: Operation::GetItem,
};
const IMPERSONATION: &str = "<t:ExchangeImpersonation><t:ConnectingSID>\
    <t:PrimarySmtpAddress>OWNER@example.test</t:PrimarySmtpAddress>\
    </t:ConnectingSID></t:ExchangeImpersonation>";
const TARGET: &str = "<m:Mailbox><t:EmailAddress>Owner@example.test</t:EmailAddress></m:Mailbox>";
const GET_ITEM: &str = "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
    <m:ItemIds><t:ItemId Id='one'/></m:ItemIds></m:GetItem>";

fn envelope(header: &str, body: &str) -> String {
    format!(
        "<?xml version='1.0' encoding='UTF-8'?>\
         <s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
                     xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
                     xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>"
    )
}

fn assert_route(body: &[u8], expected: Operation, route: Route) {
    assert_eq!(soap::classify_request(body), Ok(expected));
    let op = dispatch::classify(body).expect("mailbox classification");
    assert_eq!(op, expected);
    assert_eq!(op.route(), route);
}

#[test]
fn body_selects_the_route_and_aliases_use_the_canonical_response_stem() {
    for (name, op, route) in [
        ("GetItem", Operation::GetItem, Route::Read),
        ("MoveItem", Operation::MoveItem, Route::Batch),
        ("GetDelegate", Operation::GetDelegate, Route::Delegate),
        ("UpdateFolder", Operation::UpdateFolder, Route::Folder),
        (
            "GetUserAvailabilityRequest",
            Operation::GetUserAvailability,
            Route::Oof,
        ),
        (
            "GetUserOofSettingsRequest",
            Operation::GetUserOofSettings,
            Route::Oof,
        ),
        (
            "SetUserOofSettingsRequest",
            Operation::SetUserOofSettings,
            Route::Oof,
        ),
        (
            "GetStreamingEvents",
            Operation::GetStreamingEvents,
            Route::Streaming,
        ),
    ] {
        let xml = envelope("<m:DeleteItem/>", &format!("<m:{name}/>"));
        assert_route(xml.as_bytes(), op, route);
        assert_eq!(op.name(), name.strip_suffix("Request").unwrap_or(name));
        let canonical = envelope("", &format!("<m:{}/>", op.name()));
        assert_route(canonical.as_bytes(), op, route);
    }
}

#[test]
fn send_item_round_trips_ordered_results_only_for_the_original_request() {
    let xml = envelope(
        "<t:RequestServerVersion Version='Exchange2016'/>",
        "<m:SendItem SaveItemToFolder='false'><m:ItemIds>\
         <t:ItemId Id='one&amp;two' ChangeKey='v1'/><t:ItemId Id='three'/>\
         </m:ItemIds></m:SendItem>",
    );
    let body = xml.as_bytes();
    assert_route(body, Operation::SendItem, Route::Oof);
    assert_eq!(
        dispatch::dispatch(body, 0, &[0; 32]).err(),
        Some(dispatch::Error::MailboxScope)
    );
    let call = dispatch::dispatch(body, MAILBOX.mailbox_id, &[0; 32]).expect("decode SendItem");
    assert_eq!(call.mailbox_id(), MAILBOX.mailbox_id);
    assert_eq!(
        call.request(),
        &Request::Item(item::Request::SendItem {
            save_item_to_folder: false,
            saved_item_folder_id: None,
            item_ids: vec![
                ItemId {
                    id: "one&two".into(),
                    change_key: Some("v1".into())
                },
                ItemId {
                    id: "three".into(),
                    change_key: None
                },
            ],
        })
    );
    assert_eq!(
        call.encode_response(Response::GetUserAvailability(&[])),
        Err(dispatch::Error::MismatchedResponse)
    );
    assert_eq!(
        call.encode_response(Response::Item(&[ItemResult::Sent])),
        Err(dispatch::Error::Item(item::Error::InvalidResponse))
    );
    let reply = call
        .encode_response(Response::Item(&[
            ItemResult::Sent,
            ItemResult::Error {
                code: "ErrorItemNotFound",
                message: "Missing <three> & copy",
            },
        ]))
        .expect("one status per item");
    assert_eq!(
        soap::validate_response(reply.as_bytes(), Operation::SendItem),
        Ok(())
    );
    assert!(reply.contains(concat!(
        "<m:ResponseCode>NoError</m:ResponseCode></m:SendItemResponseMessage>",
        "<m:SendItemResponseMessage ResponseClass=\"Error\">",
        "<m:MessageText>Missing &lt;three&gt; &amp; copy</m:MessageText>",
        "<m:ResponseCode>ErrorItemNotFound</m:ResponseCode>"
    )));
    assert_eq!(
        soap::validate_response(reply.as_bytes(), Operation::CreateItem),
        Err(SoapError::InvalidEnvelope)
    );
}

fn assert_framing_error(body: &[u8], error: SoapError) {
    assert_eq!(soap::classify_request(body), Err(error));
    assert_eq!(dispatch::classify(body), Err(dispatch::Error::Soap(error)));
    assert_eq!(
        guard::authorize(body, CALLER, &[MAILBOX], &[GRANT]),
        Err(guard::Error::Soap(error))
    );
}

#[test]
fn framing_errors_precede_operation_and_identity_checks() {
    let xml = envelope(IMPERSONATION, GET_ITEM);
    for (bad, error) in [
        (format!("{xml}trailing"), SoapError::InvalidXml),
        (
            format!("<!DOCTYPE Envelope>{xml}"),
            SoapError::ForbiddenMarkup,
        ),
        (
            xml.replace("</s:Body>", "<m:FindItem/></s:Body>"),
            SoapError::InvalidEnvelope,
        ),
        (
            xml.replace("2006/messages", "2006/types"),
            SoapError::InvalidEnvelope,
        ),
        (
            envelope("", "<m:Unknown/>"),
            SoapError::UnsupportedOperation,
        ),
    ] {
        assert_framing_error(bad.as_bytes(), error);
    }
    assert_framing_error(&[0xff], SoapError::InvalidXml);
}

#[test]
fn complete_entity_byte_limit_applies_to_all_decoders() {
    let mut body = envelope(
        "",
        &format!("<m:GetDelegate IncludePermissions='false'>{TARGET}</m:GetDelegate>"),
    )
    .into_bytes();
    body.resize(soap::MAX_BODY_BYTES, b' ');
    assert_route(&body, Operation::GetDelegate, Route::Delegate);
    assert!(delegate::decode_request(&body, MAILBOX.owner, &MAILBOX).is_ok());
    body.push(b' ');
    assert_framing_error(&body, SoapError::TooLarge);
    assert_eq!(
        delegate::decode_request(&body, MAILBOX.owner, &MAILBOX),
        Err(delegate::Error::Soap(SoapError::TooLarge))
    );
}

#[test]
fn empty_leaf_counts_toward_each_depth_limit() {
    let nested = |depth: usize| {
        // Envelope, Header and the empty leaf each occupy one level.
        let wrappers = depth - 3;
        let header = format!(
            "{}<t:Leaf/>{}",
            "<t:X>".repeat(wrappers),
            "</t:X>".repeat(wrappers)
        );
        envelope(
            &header,
            &format!("<m:GetDelegate IncludePermissions='true'>{TARGET}</m:GetDelegate>"),
        )
    };
    let body = nested(delegate::MAX_DEPTH + 1);
    assert_route(body.as_bytes(), Operation::GetDelegate, Route::Delegate);
    assert_eq!(
        delegate::decode_request(body.as_bytes(), MAILBOX.owner, &MAILBOX),
        Err(delegate::Error::Soap(SoapError::TooDeep))
    );
    assert_route(
        nested(dispatch::MAX_DEPTH).as_bytes(),
        Operation::GetDelegate,
        Route::Delegate,
    );
    for depth in [dispatch::MAX_DEPTH + 1, soap::MAX_DEPTH] {
        let xml = nested(depth);
        assert_eq!(
            soap::classify_request(xml.as_bytes()),
            Ok(Operation::GetDelegate)
        );
        assert_eq!(
            dispatch::classify(xml.as_bytes()),
            Err(dispatch::Error::Soap(SoapError::TooDeep))
        );
    }
    assert_framing_error(nested(soap::MAX_DEPTH + 1).as_bytes(), SoapError::TooDeep);
}

#[test]
fn namespace_declarations_share_the_attribute_budget_with_include_permissions() {
    let request = |count: usize| {
        let declarations: String = (1..count)
            .map(|i| format!(" xmlns:x{i}='urn:example'"))
            .collect();
        envelope(
            "",
            &format!(
                "<m:GetDelegate{declarations} IncludePermissions='false'>{TARGET}</m:GetDelegate>"
            ),
        )
    };
    // The delegate reader permits 16 attributes per element, SOAP permits 64.
    let xml = request(16);
    owner_request(&xml, Operation::GetDelegate);
    for count in [17, 64] {
        let xml = request(count);
        assert_route(xml.as_bytes(), Operation::GetDelegate, Route::Delegate);
        assert_eq!(
            delegate::decode_request(xml.as_bytes(), MAILBOX.owner, &MAILBOX),
            Err(delegate::Error::Soap(SoapError::TooManyAttributes))
        );
    }
    assert_framing_error(request(65).as_bytes(), SoapError::TooManyAttributes);
}

#[test]
fn impersonation_requires_one_exact_grant_and_never_enters_mailbox_dispatch() {
    let xml = envelope(IMPERSONATION, GET_ITEM);
    let body = xml.as_bytes();
    assert_eq!(soap::classify_request(body), Ok(Operation::GetItem));
    assert_eq!(dispatch::classify(body), Err(dispatch::Error::MailboxScope));
    assert_eq!(
        guard::authorize(body, CALLER, &[MAILBOX], &[GRANT]),
        Ok(guard::AuthorizedRequest {
            caller: CALLER,
            target: MAILBOX.owner,
            mailbox_id: MAILBOX.mailbox_id,
            header: HeaderKind::ExchangeImpersonation,
            operation: Operation::GetItem,
        })
    );
    let split = [
        ApplicationImpersonationScope {
            mailbox_id: 43,
            ..GRANT
        },
        ApplicationImpersonationScope {
            operation: Operation::FindItem,
            ..GRANT
        },
        ApplicationImpersonationScope {
            header: HeaderKind::SerializedSecurityContext,
            ..GRANT
        },
    ];
    for scopes in [split.as_slice(), &[]] {
        assert_eq!(
            guard::authorize(body, CALLER, &[MAILBOX], scopes),
            Err(guard::Error::AccessDenied)
        );
    }
    let foreign = Mailbox {
        owner: Principal {
            tenant_id: 8,
            ..MAILBOX.owner
        },
        ..MAILBOX
    };
    assert_eq!(
        guard::authorize(body, CALLER, &[foreign], &[GRANT]),
        Err(guard::Error::AccessDenied)
    );
    let ordinary = envelope("", GET_ITEM);
    assert_route(ordinary.as_bytes(), Operation::GetItem, Route::Read);
    assert_eq!(
        guard::authorize(ordinary.as_bytes(), CALLER, &[MAILBOX], &[GRANT]),
        Err(guard::Error::MissingHeader)
    );

    let context = format!(
        "<t:SerializedSecurityContext><t:UserSid>{}</t:UserSid></t:SerializedSecurityContext>",
        MAILBOX.sid
    );
    for (header, error) in [
        (
            format!("{IMPERSONATION}{context}"),
            guard::Error::ConflictingHeaders,
        ),
        (context, guard::Error::AccessDenied),
    ] {
        let xml = envelope(&header, GET_ITEM);
        assert_eq!(
            dispatch::classify(xml.as_bytes()),
            Err(dispatch::Error::MailboxScope)
        );
        assert_eq!(
            guard::authorize(xml.as_bytes(), CALLER, &[MAILBOX], &[GRANT]),
            Err(error)
        );
    }
}

const FIRST: &str =
    "<t:UserId><t:PrimarySmtpAddress>lee@example.test</t:PrimarySmtpAddress></t:UserId>";
const SECOND: &str =
    "<t:UserId><t:PrimarySmtpAddress>o'neal@example.test</t:PrimarySmtpAddress></t:UserId>";

fn owner_request(xml: &str, op: Operation) -> delegate::AuthorizedRequest<'_> {
    let body = xml.as_bytes();
    assert_route(body, op, Route::Delegate);
    assert_eq!(
        delegate::decode_request(body, CALLER, &MAILBOX),
        Err(delegate::Error::AccessDenied)
    );
    let call = delegate::decode_request(body, MAILBOX.owner, &MAILBOX).expect("owner request");
    assert_eq!(call.mailbox_id(), MAILBOX.mailbox_id);
    call
}

fn assert_mutation(call: &delegate::AuthorizedRequest<'_>, op: Operation, count: usize) {
    assert_eq!(
        soap::response_envelope(op, "NoError", None),
        Err(SoapError::UnsupportedOperation)
    );
    let reply = call.encode_mutation_response().expect("delegate result");
    assert_eq!(soap::validate_response(reply.as_bytes(), op), Ok(()));
    assert_eq!(
        reply.matches("<m:DelegateUserResponseMessageType ").count(),
        count
    );
    assert_eq!(
        reply
            .matches("<m:ResponseCode>NoError</m:ResponseCode>")
            .count(),
        count + 1
    );
}

#[test]
fn add_then_get_binds_ordered_delegates_and_filters_private_fields() {
    let add_xml = envelope(
        "<t:RequestServerVersion Version='Exchange2016'/>",
        &format!(
            "<m:AddDelegate>{TARGET}<m:DelegateUsers>\
             <t:DelegateUser>{FIRST}<t:DelegatePermissions>\
             <t:CalendarFolderPermissionLevel>Editor</t:CalendarFolderPermissionLevel>\
             </t:DelegatePermissions><t:ViewPrivateItems>true</t:ViewPrivateItems></t:DelegateUser>\
             <t:DelegateUser>{SECOND}</t:DelegateUser></m:DelegateUsers>\
             <m:DeliverMeetingRequests>DelegatesOnly</m:DeliverMeetingRequests></m:AddDelegate>"
        ),
    );
    let add = owner_request(&add_xml, Operation::AddDelegate);
    let DelegateRequest::AddDelegate {
        delegates,
        delivery: Some(mode),
    } = add.request()
    else {
        panic!("expected AddDelegate with delivery policy")
    };
    assert_eq!(*mode, DeliverMeetingRequests::DelegatesOnly);
    let [first, second] = delegates.as_slice() else {
        panic!("expected both delegates")
    };
    assert_eq!(first.permissions.calendar, Some(PermissionLevel::Editor));
    assert!(first.view_private_items);
    assert!(!second.view_private_items);
    assert_mutation(&add, Operation::AddDelegate, 2);

    for include in [true, false] {
        let get_xml = envelope(
            "",
            &format!(
                "<m:GetDelegate IncludePermissions='{include}'>{TARGET}\
                 <m:UserIds>{FIRST}{SECOND}</m:UserIds></m:GetDelegate>"
            ),
        );
        let get = owner_request(&get_xml, Operation::GetDelegate);
        assert_eq!(
            get.encode_mutation_response(),
            Err(delegate::Error::MismatchedResponse)
        );
        assert_eq!(
            get.encode_get_response(&[*second, *first], *mode),
            Err(delegate::Error::MismatchedResponse)
        );
        let reply = get
            .encode_get_response(delegates, *mode)
            .expect("ordered results");
        assert_eq!(
            soap::validate_response(reply.as_bytes(), Operation::GetDelegate),
            Ok(())
        );
        let (lee, oneal) = reply
            .split_once("o&#39;neal@example.test")
            .expect("escaped address");
        assert!(lee.contains("lee@example.test"));
        assert_eq!(
            lee.contains(
                "<t:CalendarFolderPermissionLevel>Editor</t:CalendarFolderPermissionLevel>"
            ),
            include
        );
        assert_eq!(
            lee.contains("<t:ViewPrivateItems>true</t:ViewPrivateItems>"),
            include
        );
        assert_eq!(
            oneal.contains("<t:ViewPrivateItems>false</t:ViewPrivateItems>"),
            include
        );
        assert_eq!(reply.contains("DelegatePermissions"), include);
        assert_eq!(reply.contains("ReceiveCopiesOfMeetingMessages"), include);
        assert!(
            reply.contains("<m:DeliverMeetingRequests>DelegatesOnly</m:DeliverMeetingRequests>")
        );
    }
}

#[test]
fn update_distinguishes_revocation_from_omission_and_remove_preserves_ids() {
    let xml = envelope(
        "",
        &format!(
            "<m:UpdateDelegate>{TARGET}<m:DelegateUsers><t:DelegateUser>{FIRST}\
             <t:DelegatePermissions>\
             <t:CalendarFolderPermissionLevel>None</t:CalendarFolderPermissionLevel>\
             </t:DelegatePermissions></t:DelegateUser></m:DelegateUsers></m:UpdateDelegate>"
        ),
    );
    let update = owner_request(&xml, Operation::UpdateDelegate);
    let DelegateRequest::UpdateDelegate {
        delegates,
        delivery: None,
    } = update.request()
    else {
        panic!("expected a delegate-only update")
    };
    let [user] = delegates.as_slice() else {
        panic!("expected one updated delegate")
    };
    assert_eq!(user.primary_smtp, "lee@example.test");
    assert_eq!(user.permissions.calendar, Some(PermissionLevel::None));
    assert_eq!(user.permissions.inbox, None);
    assert!(!user.view_private_items);
    assert_mutation(&update, Operation::UpdateDelegate, 1);

    let xml = envelope(
        "",
        &format!(
            "<m:RemoveDelegate>{TARGET}<m:UserIds>{SECOND}{FIRST}</m:UserIds></m:RemoveDelegate>"
        ),
    );
    let remove = owner_request(&xml, Operation::RemoveDelegate);
    assert_eq!(
        remove.request(),
        &DelegateRequest::RemoveDelegate {
            user_ids: vec!["o'neal@example.test", "lee@example.test"]
        }
    );
    assert_mutation(&remove, Operation::RemoveDelegate, 2);
}

#[test]
fn even_an_explicit_impersonation_scope_cannot_manage_delegates() {
    let op = format!("<m:GetDelegate IncludePermissions='true'>{TARGET}</m:GetDelegate>");
    let grant = ApplicationImpersonationScope {
        operation: Operation::GetDelegate,
        ..GRANT
    };
    let xml = envelope(IMPERSONATION, &op);
    let body = xml.as_bytes();
    assert_eq!(soap::classify_request(body), Ok(Operation::GetDelegate));
    assert_eq!(dispatch::classify(body), Err(dispatch::Error::MailboxScope));
    assert_eq!(
        guard::authorize(body, CALLER, &[MAILBOX], &[grant]),
        Err(guard::Error::AccessDenied)
    );
    assert_eq!(
        delegate::decode_request(body, MAILBOX.owner, &MAILBOX),
        Err(delegate::Error::AccessDenied)
    );

    let other = envelope("", &op.replace("Owner@", "other@"));
    assert_route(other.as_bytes(), Operation::GetDelegate, Route::Delegate);
    assert_eq!(
        delegate::decode_request(other.as_bytes(), MAILBOX.owner, &MAILBOX),
        Err(delegate::Error::AccessDenied)
    );
}

#[test]
fn delegate_list_checks_apply_after_successful_soap_classification() {
    let remove = |ids: &str| {
        envelope(
            "",
            &format!("<m:RemoveDelegate>{TARGET}<m:UserIds>{ids}</m:UserIds></m:RemoveDelegate>"),
        )
    };
    let full: String = (0..delegate::MAX_DELEGATES)
        .map(|i| FIRST.replace("lee@", &format!("user{i}@")))
        .collect();
    let xml = remove(&full);
    let call = owner_request(&xml, Operation::RemoveDelegate);
    assert_mutation(&call, Operation::RemoveDelegate, delegate::MAX_DELEGATES);
    for (ids, error) in [
        (format!("{full}{FIRST}"), delegate::Error::TooManyDelegates),
        (
            format!("{FIRST}{}", FIRST.replace("lee@", "LEE@")),
            delegate::Error::DuplicateDelegate,
        ),
        (
            FIRST.replace("lee@", "OWNER@"),
            delegate::Error::SelfDelegation,
        ),
        (
            FIRST.replace('@', "&#64;"),
            delegate::Error::Soap(SoapError::ForbiddenMarkup),
        ),
    ] {
        let xml = remove(&ids);
        assert_route(xml.as_bytes(), Operation::RemoveDelegate, Route::Delegate);
        assert_eq!(
            delegate::decode_request(xml.as_bytes(), MAILBOX.owner, &MAILBOX),
            Err(error)
        );
    }
}

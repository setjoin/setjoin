//! EWS SOAP exchanges with in-memory mailbox snapshots and confirmed outcomes.

use setjoin_http_wire::ews_batch_item_ops::{
    self as batch, FolderId, FolderState, ItemError, ItemState, MailboxState, MAX_BATCH_ITEMS,
};
use setjoin_http_wire::ews_dispatch::{self as dispatch, classify, Operation};
use setjoin_http_wire::ews_folder_perms::{
    self as acl, Account, Caller, Folder, FolderKind, MailboxGrants, Permission, PermissionSet,
    Principal, Rights, UserId,
};
use setjoin_http_wire::ews_oof_settings::{self as oof, ExternalAudience};
use setjoin_http_wire::ews_soap::{validate_response, SoapError};

const MAILBOX: i64 = 42;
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
const CALLER: Caller<'static> = Caller::Authenticated(DELEGATE);

fn soap(body: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Body>{body}</s:Body></s:Envelope>"
    )
}

fn row(id: &str) -> ItemState<'_> {
    ItemState {
        mailbox_id: MAILBOX,
        id,
        change_key: "v1",
        legal_hold: false,
    }
}

fn snapshot<'a>(items: &'a [ItemState<'a>]) -> MailboxState<'a> {
    MailboxState {
        mailbox_id: MAILBOX,
        legal_hold: false,
        items,
        destination: None,
    }
}

fn response_codes(xml: &str, operation: Operation) -> Vec<&str> {
    validate_response(xml.as_bytes(), operation).expect("complete SOAP response");
    xml.split("<m:ResponseCode>")
        .skip(1)
        .map(|tail| tail.split_once("</m:ResponseCode>").unwrap().0)
        .collect()
}

#[test]
fn item_ids_and_changes_count_every_position_before_planning() {
    let ids: Vec<_> = (0..MAX_BATCH_ITEMS).map(|i| format!("item-{i}")).collect();
    let mut rows: Vec<_> = ids.iter().rev().map(|id| row(id)).collect();
    rows.push(row("extra"));
    let mut items = String::new();
    let mut changes = String::new();
    for id in &ids {
        let item = format!("<t:ItemId Id='{id}' ChangeKey='v1'/>");
        items.push_str(&item);
        changes.push_str(&format!(
            "<t:ItemChange>{item}<t:Updates><t:SetItemField>\
             <t:FieldURI FieldURI='message:IsRead'/><t:Message><t:IsRead>true</t:IsRead></t:Message>\
             </t:SetItemField></t:Updates></t:ItemChange>"
        ));
    }
    for (operation, open, entries, extra, close) in [
        (
            Operation::DeleteItem,
            "<m:DeleteItem DeleteType='SoftDelete'><m:ItemIds>",
            items,
            "<t:ItemId/>",
            "</m:ItemIds></m:DeleteItem>",
        ),
        (
            Operation::UpdateItem,
            "<m:UpdateItem ConflictResolution='NeverOverwrite'><m:ItemChanges>",
            changes,
            "<t:ItemChange/>",
            "</m:ItemChanges></m:UpdateItem>",
        ),
    ] {
        let decode = |list: &str| {
            let xml = soap(&format!("{open}{list}{close}"));
            assert_eq!(classify(xml.as_bytes()), Ok(operation));
            batch::decode_request(xml.as_bytes(), MAILBOX)
        };
        assert_eq!(decode(""), Err(batch::Error::InvalidRequest));
        // A malformed final entry still consumes a slot.
        assert_eq!(
            decode(&format!("{entries}{extra}")),
            Err(batch::Error::TooManyItems)
        );
        let request = decode(&entries).unwrap();
        assert_eq!(
            request.plan(&snapshot(&rows)),
            Err(batch::Error::TooManyItems)
        );
        let plan = request.plan(&snapshot(&rows[..MAX_BATCH_ITEMS])).unwrap();
        assert!(plan
            .mutations()
            .map(|m| m.id)
            .eq(ids.iter().map(String::as_str)));
        assert_eq!(
            plan.encode_response(&[]),
            Err(batch::Error::InvalidResponse)
        );
        let xml = plan.encode_response(&[Ok(()); MAX_BATCH_ITEMS]).unwrap();
        assert_eq!(
            response_codes(&xml, operation),
            ["NoError"; MAX_BATCH_ITEMS]
        );
    }
}

fn folder() -> Folder<'static> {
    Folder {
        owner: OWNER.principal,
        mailbox_id: MAILBOX,
        kind: FolderKind::Ordinary,
        directory: &[OWNER, DELEGATE],
    }
}

#[test]
fn move_and_copy_lose_the_destination_when_create_rights_are_revoked() {
    let folder = folder();
    let target = FolderId::Distinguished("inbox".into());
    let rows = [row("first"), row("second")];
    for operation in [Operation::MoveItem, Operation::CopyItem] {
        let name = operation.name();
        let xml = soap(&format!(
            "<m:{name}><m:ToFolderId><t:DistinguishedFolderId Id='inbox'/></m:ToFolderId>\
             <m:ItemIds><t:ItemId Id='first' ChangeKey='v1'/>\
             <t:ItemId Id='second' ChangeKey='old'/>\
             <t:ItemId Id='second' ChangeKey='v1'/></m:ItemIds></m:{name}>"
        ));
        assert_eq!(classify(xml.as_bytes()), Ok(operation));
        let request = batch::decode_request(xml.as_bytes(), MAILBOX).unwrap();
        for level in ["Contributor", "Reviewer", "None"] {
            let entries = [Permission {
                user: UserId::Sid(DELEGATE.sid),
                level,
            }];
            let set = PermissionSet::Folder(&entries);
            folder
                .authorize_replacement(Caller::Authenticated(OWNER), set)
                .unwrap();
            let rights = folder.evaluate(CALLER, set, None).unwrap();
            // The host only supplies a destination authorized for creation.
            let mut state = snapshot(&rows);
            state.destination = rights.create_items.then_some(FolderState {
                mailbox_id: folder.mailbox_id,
                folder: &target,
            });
            let plan = request.plan(&state).unwrap();
            if level == "Contributor" {
                assert_eq!(
                    plan.mutations().map(|m| m.id).collect::<Vec<_>>(),
                    ["first", "second"]
                );
                let reply = plan
                    .encode_response(&[Ok(()), Err(ItemError::AccessDenied)])
                    .unwrap();
                assert_eq!(
                    response_codes(&reply, operation),
                    ["NoError", "ErrorInvalidChangeKey", "ErrorAccessDenied"]
                );
            } else {
                assert_eq!(plan.mutations().count(), 0);
                let reply = plan.encode_response(&[]).unwrap();
                assert_eq!(
                    response_codes(&reply, operation),
                    ["ErrorFolderNotFound"; 3]
                );
            }
        }
    }
}

#[test]
fn explicit_denial_and_mailbox_grants_require_a_valid_complete_acl() {
    let folder = folder();
    let review = Permission {
        user: UserId::Default,
        level: "Reviewer",
    };
    let deny = Permission {
        user: UserId::Sid(DELEGATE.sid),
        level: "None",
    };
    let entries = [review, deny];
    let set = PermissionSet::Folder(&entries);
    let fallback = folder
        .evaluate(CALLER, PermissionSet::Folder(&[review]), None)
        .unwrap();
    assert_eq!(fallback.read_items, acl::ReadItems::FullDetails);
    assert!(!fallback.create_items);
    assert_eq!(folder.evaluate(CALLER, set, None), Ok(Rights::default()));
    assert_eq!(
        folder.evaluate(Caller::Anonymous, set, None),
        Ok(Rights::default())
    );
    let grant = MailboxGrants {
        grantee: DELEGATE.principal,
        mailbox_id: MAILBOX,
        full_access: true,
        send_as: false,
        send_on_behalf: false,
    };
    let rights = folder.evaluate(CALLER, set, Some(grant)).unwrap();
    assert!(rights.create_items && rights.delete_items.allows(Some(OWNER.principal)));
    assert!(!rights.change_permissions && !rights.send_as && !rights.send_on_behalf);
    assert_eq!(
        folder.authorize_replacement(CALLER, set),
        Err(acl::Error::AccessDenied)
    );
    let duplicate = [review, deny, review];
    let invalid = PermissionSet::Folder(&duplicate);
    assert_eq!(
        folder.evaluate(CALLER, invalid, Some(grant)),
        Err(acl::Error::DuplicateUser)
    );
    assert_eq!(
        folder.authorize_replacement(Caller::Authenticated(OWNER), invalid),
        Err(acl::Error::DuplicateUser)
    );
    for foreign in [
        MailboxGrants {
            mailbox_id: MAILBOX + 1,
            ..grant
        },
        MailboxGrants {
            grantee: Principal {
                tenant_id: 8,
                ..DELEGATE.principal
            },
            ..grant
        },
    ] {
        assert_eq!(
            folder.evaluate(CALLER, set, Some(foreign)),
            Err(acl::Error::AccessDenied)
        );
    }
}

const TARGET: &str = "<t:Mailbox><t:Address>owner@example.test</t:Address></t:Mailbox>";

fn scheduled(internal: &str, external: &str) -> String {
    // One nanosecond on a Tuesday leap day, with different fractional widths.
    soap(&format!(
        "<m:SetUserOofSettingsRequest>{TARGET}<t:UserOofSettings>\
         <t:OofState>Scheduled</t:OofState><t:ExternalAudience>Known</t:ExternalAudience>\
         <t:Duration><t:StartTime>1972-02-29T12:00:00.1Z</t:StartTime>\
         <t:EndTime>1972-02-29T12:00:00.100000001Z</t:EndTime></t:Duration>\
         <t:InternalReply><t:Message>{internal}</t:Message></t:InternalReply>\
         <t:ExternalReply><t:Message>{external}</t:Message></t:ExternalReply>\
         </t:UserOofSettings></m:SetUserOofSettingsRequest>"
    ))
}

#[test]
fn oof_counts_each_utf8_reply_before_escaping_and_rechecks_stored_values() {
    let internal = "\u{e9}".repeat(oof::MAX_REPLY_BYTES / 2);
    let external = ">".repeat(oof::MAX_REPLY_BYTES);
    let xml = scheduled(&internal, &external);
    assert_eq!(classify(xml.as_bytes()), Ok(Operation::SetUserOofSettings));
    let oof::Request::SetUserOofSettings { mailbox, settings } =
        oof::decode_request(xml.as_bytes()).unwrap()
    else {
        panic!("expected a scheduled Set request");
    };
    assert_eq!(mailbox, "owner@example.test");
    assert_eq!(
        settings.duration,
        Some(oof::Duration {
            start: "1972-02-29T12:00:00.1Z",
            end: "1972-02-29T12:00:00.100000001Z",
        })
    );
    let ack = oof::encode_set_response();
    assert_eq!(
        response_codes(&ack, Operation::SetUserOofSettings),
        ["NoError"]
    );
    assert!(!ack.contains(mailbox) && !ack.contains("<t:Message>"));

    let get = soap(&format!(
        "<m:GetUserOofSettingsRequest>{TARGET}</m:GetUserOofSettingsRequest>"
    ));
    assert_eq!(classify(get.as_bytes()), Ok(Operation::GetUserOofSettings));
    assert_eq!(
        oof::decode_request(get.as_bytes()),
        Ok(oof::Request::GetUserOofSettings { mailbox })
    );
    let reply = oof::encode_get_response(&settings, ExternalAudience::All).unwrap();
    assert_eq!(
        response_codes(&reply, Operation::GetUserOofSettings),
        ["NoError"]
    );
    assert!(reply.contains(&format!(
        "<t:InternalReply><t:Message>{internal}</t:Message></t:InternalReply>"
    )));
    let escaped = "&gt;".repeat(oof::MAX_REPLY_BYTES);
    assert!(reply.contains(&format!(
        "<t:ExternalReply><t:Message>{escaped}</t:Message></t:ExternalReply>"
    )));
    assert!(reply.contains("<t:ExternalAudience>Known</t:ExternalAudience>"));
    assert!(reply.contains("<m:AllowExternalOof>All</m:AllowExternalOof>"));

    let over = format!("{internal}!");
    for bad in [scheduled(&over, ""), scheduled("", &over)] {
        assert_eq!(
            oof::decode_request(bad.as_bytes()),
            Err(oof::Error::ReplyTooLarge)
        );
    }
    let oversized = oof::Reply {
        language: None,
        message: &over,
    };
    for bad in [
        oof::OofSettings {
            internal_reply: Some(oversized),
            ..settings
        },
        oof::OofSettings {
            external_reply: Some(oversized),
            ..settings
        },
    ] {
        assert_eq!(
            oof::encode_get_response(&bad, ExternalAudience::All),
            Err(oof::Error::ReplyTooLarge)
        );
    }
}

#[test]
fn scheduled_oof_requires_increasing_utc_instants_with_at_most_nine_fractional_digits() {
    let xml = scheduled("away", "");
    for end in [".100000000Z", ".099999999Z", ".1000000001Z", ".2+01:00"] {
        let bad = xml.replace(".100000001Z", end);
        assert_eq!(classify(bad.as_bytes()), Ok(Operation::SetUserOofSettings));
        assert_eq!(
            oof::decode_request(bad.as_bytes()),
            Err(oof::Error::InvalidDuration),
            "{end}"
        );
    }
}

#[test]
fn dispatch_and_both_codecs_count_trailing_whitespace_in_the_entity_limit() {
    let mut delete = soap(
        "<m:DeleteItem DeleteType='SoftDelete'><m:ItemIds>\
         <t:ItemId Id='first' ChangeKey='v1'/></m:ItemIds></m:DeleteItem>",
    )
    .into_bytes();
    let mut set = scheduled("away", "").into_bytes();
    delete.resize(batch::MAX_BODY_BYTES, b' ');
    set.resize(oof::MAX_XML_BYTES, b' ');
    assert_eq!(classify(&delete), Ok(Operation::DeleteItem));
    assert_eq!(classify(&set), Ok(Operation::SetUserOofSettings));
    assert!(batch::decode_request(&delete, MAILBOX).is_ok());
    assert!(oof::decode_request(&set).is_ok());
    for body in [&mut delete, &mut set] {
        body.push(b' ');
        assert_eq!(
            classify(body),
            Err(dispatch::Error::Soap(SoapError::TooLarge))
        );
    }
    assert_eq!(
        batch::decode_request(&delete, MAILBOX),
        Err(batch::Error::TooLarge)
    );
    assert_eq!(
        oof::decode_request(&set),
        Err(oof::Error::Soap(SoapError::TooLarge))
    );
}

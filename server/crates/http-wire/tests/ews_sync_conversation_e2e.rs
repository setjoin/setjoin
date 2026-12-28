//! Complete EWS SOAP exchanges with mailbox snapshots and execution outcomes supplied in memory.

use setjoin_http_wire::ews_batch_item_ops::{self as batch, ItemError, ItemState, MailboxState};
use setjoin_http_wire::ews_conversation::{self as conv, ConversationError, ThreadItem};
use setjoin_http_wire::ews_create_item::{self as item, ItemId, ItemResult};
use setjoin_http_wire::ews_dispatch::{
    self as dispatch, Error, Operation, Request, Response, Route,
};
use setjoin_http_wire::ews_soap::validate_response;
use setjoin_http_wire::ews_sync_hierarchy::{self as hierarchy, Change, Folder};

const MAILBOX: i64 = 42;
const FOLDER: Folder<'static> = Folder {
    id: "projects",
    change_key: Some("f1"),
    parent_id: Some("root"),
    folder_class: "IPF.Note",
    display_name: "Research & Design",
    total_count: 8,
    child_folder_count: 0,
    unread_count: 3,
};

fn soap(operation: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Body>{operation}</s:Body></s:Envelope>"
    )
}

fn call(xml: &str) -> dispatch::Dispatch<'_, 'static> {
    dispatch::dispatch(xml.as_bytes(), MAILBOX, &[0; 32]).expect("mailbox request")
}

fn batch_request(xml: &str, operation: Operation) -> batch::Request {
    assert_eq!(dispatch::classify(xml.as_bytes()), Ok(operation));
    assert_eq!(operation.route(), Route::Batch);
    batch::decode_request(xml.as_bytes(), MAILBOX).expect("batch request")
}

fn assert_reply(xml: &str, operation: Operation, expected: &[&str]) {
    validate_response(xml.as_bytes(), operation).expect("complete response for this operation");
    let codes: Vec<_> = xml
        .split("<m:ResponseCode>")
        .skip(1)
        .map(|tail| tail.split_once("</m:ResponseCode>").unwrap().0)
        .collect();
    assert_eq!(codes, expected);
}

fn between<'a>(xml: &'a str, start: &str, end: &str) -> &'a str {
    let (_, tail) = xml.split_once(start).expect("opening delimiter");
    tail.split_once(end).expect("closing delimiter").0
}

#[test]
fn sync_pages_resume_in_the_original_mailbox_and_keep_the_requested_projection() {
    let sync = |state: &str| {
        soap(&format!(
            "<m:SyncFolderHierarchy>\
             <m:FolderShape><t:BaseShape>IdOnly</t:BaseShape><t:AdditionalProperties>\
             <t:FieldURI FieldURI='folder:DisplayName'/></t:AdditionalProperties></m:FolderShape>\
             <m:SyncFolderId><t:DistinguishedFolderId Id='msgfolderroot'/></m:SyncFolderId>\
             {state}</m:SyncFolderHierarchy>"
        ))
    };
    let initial = sync("");
    let first = call(&initial);
    let expected = |sync_state| {
        Request::Hierarchy(hierarchy::Request::SyncFolderHierarchy {
            shape: hierarchy::FolderShape {
                display_name: true,
                ..Default::default()
            },
            sync_folder_id: Some(hierarchy::FolderId::Distinguished("msgfolderroot")),
            sync_state,
        })
    };
    assert_eq!(first.request(), &expected(None));
    let page = first
        .encode_response(Response::SyncFolderHierarchy {
            changes: &[Change::Create(FOLDER)],
            cursor: 17,
            includes_last: false,
        })
        .unwrap();
    assert_reply(&page, Operation::SyncFolderHierarchy, &["NoError"]);
    assert!(page.contains("<m:IncludesLastFolderInRange>false</m:IncludesLastFolderInRange>"));
    assert!(page.contains(concat!(
        r#"<t:Create><t:Folder><t:FolderId Id="projects" ChangeKey="f1"/>"#,
        "<t:DisplayName>Research &amp; Design</t:DisplayName></t:Folder></t:Create>"
    )));

    let state = between(&page, "<m:SyncState>", "</m:SyncState>");
    let next = sync(&format!("<m:SyncState>{state}</m:SyncState>"));
    assert_eq!(
        dispatch::dispatch(next.as_bytes(), MAILBOX + 1, &[0; 32]).err(),
        Some(Error::Hierarchy(hierarchy::Error::InvalidSyncState))
    );
    let resumed = call(&next);
    assert_eq!(resumed.request(), &expected(Some(17)));
    let renamed = Folder {
        change_key: Some("f2"),
        display_name: "Projects",
        ..FOLDER
    };
    let last = resumed
        .encode_response(Response::SyncFolderHierarchy {
            changes: &[Change::Update(renamed), Change::Delete("retired")],
            cursor: 24,
            includes_last: true,
        })
        .unwrap();
    assert_reply(&last, Operation::SyncFolderHierarchy, &["NoError"]);
    assert!(last.contains("<m:IncludesLastFolderInRange>true</m:IncludesLastFolderInRange>"));
    assert!(last.contains(concat!(
        r#"<t:Update><t:Folder><t:FolderId Id="projects" ChangeKey="f2"/>"#,
        "<t:DisplayName>Projects</t:DisplayName></t:Folder></t:Update>",
        r#"<t:Delete><t:FolderId Id="retired"/></t:Delete>"#
    )));
    let end = between(&last, "<m:SyncState>", "</m:SyncState>");
    let poll = sync(&format!("<m:SyncState>{end}</m:SyncState>"));
    assert_eq!(call(&poll).request(), &expected(Some(24)));
}

#[test]
fn move_and_copy_recheck_the_folder_version_returned_by_find_folder() {
    let xml = soap(
        "<m:FindFolder Traversal='Deep'>\
         <m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>\
         <m:IndexedPageFolderView MaxEntriesReturned='1' Offset='2' BasePoint='Beginning'/>\
         <m:ParentFolderIds><t:DistinguishedFolderId Id='msgfolderroot'/></m:ParentFolderIds>\
         </m:FindFolder>",
    );
    let find = call(&xml);
    assert_eq!(
        find.encode_response(Response::FindFolder {
            folders: &[],
            total: 3,
        }),
        Err(Error::Hierarchy(hierarchy::Error::InvalidPage))
    );
    let page = find
        .encode_response(Response::FindFolder {
            folders: &[FOLDER],
            total: 3,
        })
        .unwrap();
    assert_reply(&page, Operation::FindFolder, &["NoError"]);
    assert!(page.contains(
        r#"<m:RootFolder IndexedPagingOffset="3" TotalItemsInView="3" IncludesLastItemInRange="true">"#
    ));
    let target = between(&page, "<t:Folder>", "</t:Folder>");
    assert_eq!(target, r#"<t:FolderId Id="projects" ChangeKey="f1"/>"#);

    for op in [Operation::MoveItem, Operation::CopyItem] {
        let name = op.name();
        let xml = soap(&format!(
            "<m:{name}><m:ToFolderId>{target}</m:ToFolderId>\
             <m:ItemIds><t:ItemId Id='note' ChangeKey='n1'/></m:ItemIds></m:{name}>"
        ));
        let request = batch_request(&xml, op);
        for (owner, version, code) in [
            (MAILBOX + 1, "f1", "ErrorFolderNotFound"),
            (MAILBOX, "f2", "ErrorInvalidChangeKey"),
            (MAILBOX, "f1", "NoError"),
        ] {
            let folder = batch::FolderId::Folder(ItemId {
                id: "projects".into(),
                change_key: Some(version.into()),
            });
            let plan = request
                .plan(&MailboxState {
                    mailbox_id: MAILBOX,
                    legal_hold: false,
                    items: &[row("note", "n1")],
                    destination: Some(batch::FolderState {
                        mailbox_id: owner,
                        folder: &folder,
                    }),
                })
                .unwrap();
            let outcomes: &[Result<(), ItemError>] =
                if code == "NoError" { &[Ok(())] } else { &[] };
            assert_eq!(plan.mutations().count(), outcomes.len());
            let reply = plan.encode_response(outcomes).unwrap();
            assert_reply(&reply, op, &[code]);
        }
    }
}

#[test]
fn find_conversation_id_round_trips_into_a_descending_thread_with_a_missing_parent() {
    let xml = soap(
        "<m:FindConversation Traversal='Shallow'>\
         <m:IndexedPageItemView MaxEntriesReturned='1' Offset='4' BasePoint='Beginning'/>\
         <m:ParentFolderId><t:FolderId Id='projects'/></m:ParentFolderId>\
         </m:FindConversation>",
    );
    let summary = conv::ConversationSummary {
        conversation_id: "topic&1",
        topic: "Plan <A>",
        message_count: 3,
        unread_count: 1,
    };
    let page = call(&xml)
        .encode_response(Response::FindConversation {
            conversations: &[summary],
            total: 6,
        })
        .unwrap();
    assert_reply(&page, Operation::FindConversation, &["NoError"]);
    assert!(page.contains("<t:ConversationTopic>Plan &lt;A&gt;</t:ConversationTopic>"));
    assert!(page.contains("<m:IndexedOffset>5</m:IndexedOffset>"));
    let id = between(&page, "<t:Conversation>", "<t:ConversationTopic>");
    assert_eq!(id, r#"<t:ConversationId Id="topic&amp;1"/>"#);

    let xml = soap(&format!(
        "<m:GetConversationItems>\
         <m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
         <m:MaxItemsToReturn>2</m:MaxItemsToReturn>\
         <m:SortOrder>TreeOrderDescending</m:SortOrder>\
         <m:Conversations><t:Conversation>{id}</t:Conversation></m:Conversations>\
         </m:GetConversationItems>"
    ));
    let get = call(&xml);
    assert_eq!(
        get.request(),
        &Request::Conversation(conv::Request::GetConversationItems(
            conv::GetConversationItemsRequest {
                conversation_ids: vec!["topic&1".into()],
                max_items: 2,
                descending: true,
                shape: conv::BaseShape::IdOnly,
            }
        ))
    );
    // The 22-byte root and its grandchild are visible, but the middle reply is missing.
    let root = [1; 22];
    let mut reply_index = root.to_vec();
    reply_index.extend([0, 0, 0, 1, 7, 0, 0, 0, 2, 8]);
    let items = [
        ThreadItem {
            item_id: "first",
            internet_message_id: "<root@example.test>",
            subject: "Plan",
            conversation_index: &root,
        },
        ThreadItem {
            item_id: "last",
            internet_message_id: "<reply@example.test>",
            subject: "Re: Plan",
            conversation_index: &reply_index,
        },
    ];
    let result = conv::ConversationItems {
        conversation_id: summary.conversation_id,
        items: &items,
    };
    assert_eq!(
        get.encode_response(Response::GetConversationItems(&[conv::ConversationItems {
            conversation_id: "different",
            ..result
        }])),
        Err(Error::Conversation(ConversationError::InvalidResponse))
    );
    let reply = get
        .encode_response(Response::GetConversationItems(&[result]))
        .unwrap();
    assert_reply(&reply, Operation::GetConversationItems, &["NoError"]);
    let nodes: Vec<_> = reply.split("<t:ConversationNode>").skip(1).collect();
    let [child, parent] = nodes.as_slice() else {
        panic!("expected exactly two conversation nodes")
    };
    assert!(child.contains(r#"<t:ItemId Id="last"/>"#));
    assert!(child.contains(
        "<t:ParentInternetMessageId>&lt;root@example.test&gt;</t:ParentInternetMessageId>"
    ));
    assert!(parent.contains(r#"<t:ItemId Id="first"/>"#));
    assert!(!parent.contains("<t:ParentInternetMessageId>"));
    assert!(!reply.contains("<t:Subject>"));
}

fn row<'a>(id: &'a str, change_key: &'a str) -> ItemState<'a> {
    ItemState {
        mailbox_id: MAILBOX,
        id,
        change_key,
        legal_hold: false,
    }
}

#[test]
fn hard_delete_keeps_refusals_in_place_when_an_admitted_write_fails() {
    let xml = soap(
        "<m:DeleteItem DeleteType='HardDelete'><m:ItemIds>\
         <t:ItemId Id='held' ChangeKey='old'/>\
         <t:ItemId Id='a' ChangeKey='v1'/>\
         <t:ItemId Id='foreign' ChangeKey='v1'/>\
         <t:ItemId Id='a' ChangeKey='v1'/>\
         <t:ItemId Id='b' ChangeKey='v2'/>\
         <t:ItemId Id='b' ChangeKey='v3'/>\
         </m:ItemIds></m:DeleteItem>",
    );
    let request = batch_request(&xml, Operation::DeleteItem);
    let items = [
        ItemState {
            legal_hold: true,
            ..row("held", "current")
        },
        ItemState {
            mailbox_id: MAILBOX + 1,
            ..row("foreign", "v1")
        },
        row("b", "v3"),
        row("a", "v1"),
    ];
    let state = MailboxState {
        mailbox_id: MAILBOX,
        legal_hold: false,
        items: &items,
        destination: None,
    };
    let plan = request.plan(&state).unwrap();
    assert_eq!(
        plan.mutations()
            .map(|m| (m.id, m.expected_change_key))
            .collect::<Vec<_>>(),
        [("a", "v1"), ("b", "v3")]
    );
    assert_eq!(
        plan.encode_response(&[Ok(())]),
        Err(batch::Error::InvalidResponse)
    );
    let reply = plan
        .encode_response(&[Err(ItemError::Internal), Ok(())])
        .unwrap();
    assert_reply(
        &reply,
        Operation::DeleteItem,
        &[
            "ErrorAccessDenied",
            "ErrorInternalServerError",
            "ErrorItemNotFound",
            "ErrorInvalidRequest",
            "ErrorInvalidChangeKey",
            "NoError",
        ],
    );
    assert!(!reply.contains("<m:Items"));
    let held = request
        .plan(&MailboxState {
            legal_hold: true,
            ..state
        })
        .unwrap();
    assert_eq!(held.mutations().count(), 0);
    assert_eq!(
        held.encode_response(&[Ok(())]),
        Err(batch::Error::InvalidResponse)
    );
}

fn save_draft() -> (ItemId, String) {
    let xml = soap(
        "<m:CreateItem MessageDisposition='SaveOnly'>\
         <m:SavedItemFolderId><t:DistinguishedFolderId Id='drafts'/></m:SavedItemFolderId>\
         <m:Items><t:Message><t:Subject>Draft</t:Subject>\
         <t:ToRecipients><t:Mailbox><t:EmailAddress>one@example.test</t:EmailAddress>\
         </t:Mailbox></t:ToRecipients></t:Message></m:Items></m:CreateItem>",
    );
    let draft = call(&xml);
    assert_eq!(
        draft.encode_response(Response::Item(&[ItemResult::Sent])),
        Err(Error::Item(item::Error::InvalidResponse))
    );
    let saved = ItemId {
        id: "a&b".into(),
        change_key: Some("v<1>".into()),
    };
    let reply = draft
        .encode_response(Response::Item(&[ItemResult::Saved(&saved)]))
        .unwrap();
    assert_reply(&reply, Operation::CreateItem, &["NoError"]);
    let id = between(&reply, "<t:Message>", "</t:Message>");
    assert_eq!(id, r#"<t:ItemId Id="a&amp;b" ChangeKey="v&lt;1&gt;"/>"#);
    (saved, id.to_owned())
}

#[test]
fn send_item_uses_the_saved_draft_version_and_does_not_return_a_second_draft() {
    let (saved, id) = save_draft();
    let xml = soap(&format!(
        "<m:SendItem SaveItemToFolder='true'><m:ItemIds>{id}</m:ItemIds>\
         <m:SavedItemFolderId><t:DistinguishedFolderId Id='sentitems'/></m:SavedItemFolderId>\
         </m:SendItem>"
    ));
    let send = call(&xml);
    assert_eq!(
        send.request(),
        &Request::Item(item::Request::SendItem {
            save_item_to_folder: true,
            saved_item_folder_id: Some(item::FolderId::Distinguished("sentitems".into())),
            item_ids: vec![saved.clone()],
        })
    );
    assert_eq!(
        send.encode_response(Response::Item(&[ItemResult::Saved(&saved)])),
        Err(Error::Item(item::Error::InvalidResponse))
    );
    let reply = send
        .encode_response(Response::Item(&[ItemResult::Sent]))
        .unwrap();
    assert_reply(&reply, Operation::SendItem, &["NoError"]);
    assert!(!reply.contains("<m:Items"));
}

#[test]
fn saved_draft_id_and_change_key_survive_an_update_with_an_invalid_first_patch() {
    let (saved, id) = save_draft();
    let change = |read: &str| {
        format!(
            "<t:ItemChange>{id}<t:Updates>\
             <t:SetItemField><t:FieldURI FieldURI='item:Subject'/>\
             <t:Message><t:Subject>Plan &amp; review</t:Subject></t:Message></t:SetItemField>\
             <t:SetItemField><t:FieldURI FieldURI='message:IsRead'/>\
             <t:Message><t:IsRead>{read}</t:IsRead></t:Message></t:SetItemField>\
             </t:Updates></t:ItemChange>"
        )
    };
    let update = soap(&format!(
        "<m:UpdateItem ConflictResolution='NeverOverwrite' MessageDisposition='SaveOnly'>\
         <m:ItemChanges>{}{}</m:ItemChanges></m:UpdateItem>",
        change("invalid"),
        change("true")
    ));
    let request = batch_request(&update, Operation::UpdateItem);
    assert_eq!(request.item_ids().collect::<Vec<_>>(), ["a&b"]);
    let plan = request
        .plan(&MailboxState {
            mailbox_id: MAILBOX,
            legal_hold: false,
            items: &[row("a&b", "v<1>")],
            destination: None,
        })
        .unwrap();
    let [batch::Receipt::Error(ItemError::InvalidUpdate), batch::Receipt::Success(write)] =
        plan.receipts()
    else {
        panic!("only the complete patch should be admitted")
    };
    assert_eq!(write.mailbox_id, MAILBOX);
    assert_eq!(write.id, saved.id);
    assert_eq!(write.expected_change_key, "v<1>");
    let patch = write.updates.expect("subject and read state");
    assert_eq!(patch.subject.as_deref(), Some("Plan & review"));
    assert_eq!(patch.is_read, Some(true));
    let reply = plan.encode_response(&[Ok(())]).unwrap();
    assert_reply(
        &reply,
        Operation::UpdateItem,
        &["ErrorInvalidPropertyUpdate", "NoError"],
    );
}

#[test]
fn create_and_send_decodes_structured_mail_and_preserves_per_message_results() {
    let xml = soap(
        "<m:CreateItem MessageDisposition='SendAndSaveCopy'>\
         <m:SavedItemFolderId><t:DistinguishedFolderId Id='sentitems'/></m:SavedItemFolderId>\
         <m:Items><t:Message><t:Subject>A &amp; B</t:Subject>\
         <t:Body BodyType='HTML'>&lt;p&gt;A &amp;amp; B&lt;/p&gt;</t:Body>\
         <t:Attachments><t:FileAttachment><t:Name>note.txt</t:Name>\
         <t:ContentType>text/plain</t:ContentType><t:Content>SGk=</t:Content>\
         </t:FileAttachment></t:Attachments>\
         <t:ToRecipients><t:Mailbox><t:EmailAddress>one@example.test</t:EmailAddress>\
         </t:Mailbox></t:ToRecipients></t:Message>\
         <t:Message><t:CcRecipients><t:Mailbox><t:EmailAddress>two@example.test</t:EmailAddress>\
         </t:Mailbox></t:CcRecipients></t:Message></m:Items></m:CreateItem>",
    );
    let create = call(&xml);
    let Request::Item(item::Request::CreateItem {
        disposition: item::MessageDisposition::SendAndSaveCopy,
        saved_item_folder_id: Some(item::FolderId::Distinguished(folder)),
        messages,
    }) = create.request()
    else {
        panic!("expected submission with a saved copy")
    };
    assert_eq!(folder, "sentitems");
    let [first, second] = messages.as_slice() else {
        panic!("expected both messages")
    };
    assert_eq!(first.subject.as_deref(), Some("A & B"));
    assert_eq!(
        first.body,
        Some(item::Body::Html("<p>A &amp; B</p>".into()))
    );
    assert_eq!(first.to[0].email_address, "one@example.test");
    assert_eq!(first.attachments[0].content, b"Hi");
    assert_eq!(second.cc[0].email_address, "two@example.test");
    assert!(second.attachments.is_empty());
    assert_eq!(
        create.encode_response(Response::Item(&[ItemResult::Sent])),
        Err(Error::Item(item::Error::InvalidResponse))
    );
    let reply = create
        .encode_response(Response::Item(&[
            ItemResult::Sent,
            ItemResult::Error {
                code: "ErrorAccessDenied",
                message: "Refused <copy> & send",
            },
        ]))
        .unwrap();
    assert_reply(
        &reply,
        Operation::CreateItem,
        &["NoError", "ErrorAccessDenied"],
    );
    assert!(reply.contains("<m:MessageText>Refused &lt;copy&gt; &amp; send</m:MessageText>"));
    assert!(!reply.contains("<t:ItemId"));
    for (invalid, error) in [
        (
            xml.replace("SendAndSaveCopy", "SendOnly"),
            item::Error::InvalidDisposition,
        ),
        (xml.replace("SGk=", "SG!="), item::Error::InvalidAttachment),
        (
            xml.replace("two@example.test", "invalid"),
            item::Error::InvalidAddress,
        ),
    ] {
        assert_eq!(
            dispatch::dispatch(invalid.as_bytes(), MAILBOX, &[0; 32]).err(),
            Some(Error::Item(error))
        );
    }
}

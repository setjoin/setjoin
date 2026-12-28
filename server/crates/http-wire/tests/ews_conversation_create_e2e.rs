//! Exercise conversation and message codecs through mailbox dispatch and SOAP validation.

use setjoin_http_wire::ews_conversation::{
    self as conv, ConversationError, ConversationItems, ConversationSummary, ThreadItem,
};
use setjoin_http_wire::ews_create_item::{self as item, ItemId, ItemResult};
use setjoin_http_wire::ews_dispatch::{self as dispatch, Error, Request, Response};
use setjoin_http_wire::ews_soap::{self as soap, Operation, SoapError};

fn envelope(operation: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Body>{operation}</s:Body></s:Envelope>"
    )
}

fn call(xml: &str, operation: Operation) -> dispatch::Dispatch<'_, 'static> {
    assert_eq!(soap::classify_request(xml.as_bytes()), Ok(operation));
    dispatch::dispatch(xml.as_bytes(), 42, &[0; 32]).expect("valid mailbox request")
}

const FIND: &str = "<m:FindConversation>\
    <m:IndexedPageItemView Offset='1' MaxEntriesReturned='2'/>\
    <m:ParentFolderId><t:DistinguishedFolderId Id='inbox'/></m:ParentFolderId>\
    <m:ConversationShape><t:BaseShape>IdOnly</t:BaseShape></m:ConversationShape>\
    </m:FindConversation>";

#[test]
fn id_only_page_round_trips_in_request_order_with_independent_threads() {
    let xml = envelope(FIND);
    let find = call(&xml, Operation::FindConversation);
    let first = ConversationSummary {
        conversation_id: "z&1",
        topic: "Shared topic",
        message_count: 1,
        unread_count: 1,
    };
    let second = ConversationSummary {
        conversation_id: "a",
        ..first
    };
    let page = find
        .encode_response(Response::FindConversation {
            conversations: &[first, second],
            total: 3,
        })
        .unwrap();
    soap::validate_response(page.as_bytes(), Operation::FindConversation).unwrap();
    assert!(page.contains("<m:IndexedOffset>3</m:IndexedOffset>"));
    let (_, tail) = page.split_once("<m:Conversations>").unwrap();
    let (rows, _) = tail.split_once("</m:Conversations>").unwrap();
    assert_eq!(
        rows,
        concat!(
            r#"<t:Conversation><t:ConversationId Id="z&amp;1"/></t:Conversation>"#,
            r#"<t:Conversation><t:ConversationId Id="a"/></t:Conversation>"#
        )
    );

    let xml = envelope(&format!(
        "<m:GetConversationItems><m:MaxItemsToReturn>1</m:MaxItemsToReturn>\
         <m:Conversations>{rows}</m:Conversations></m:GetConversationItems>"
    ));
    let get = call(&xml, Operation::GetConversationItems);
    // A shared index prefix must never create a link across conversations.
    let mut path = vec![1; 22];
    path.extend([0, 0, 0, 1, 7]);
    let root = ThreadItem {
        item_id: "one",
        internet_message_id: "<one@example.test>",
        subject: first.topic,
        conversation_index: &path[..22],
    };
    let reply = ThreadItem {
        item_id: "two",
        internet_message_id: "<two@example.test>",
        conversation_index: &path,
        ..root
    };
    let first_result = ConversationItems {
        conversation_id: first.conversation_id,
        items: &[root],
    };
    let second_result = ConversationItems {
        conversation_id: second.conversation_id,
        items: &[reply],
    };
    assert_eq!(
        get.encode_response(Response::GetConversationItems(&[
            second_result,
            first_result
        ])),
        Err(Error::Conversation(ConversationError::InvalidResponse))
    );
    let reply = get
        .encode_response(Response::GetConversationItems(&[
            first_result,
            second_result,
        ]))
        .unwrap();
    soap::validate_response(reply.as_bytes(), Operation::GetConversationItems).unwrap();
    assert_eq!(reply.matches("<t:ConversationNode>").count(), 2);
    assert!(!reply.contains("<t:ParentInternetMessageId>"));
    let (left, right) = reply
        .split_once("</m:GetConversationItemsResponseMessage>")
        .unwrap();
    assert!(left.contains(r#"<t:ItemId Id="one"/>"#));
    assert!(right.contains(r#"<t:ItemId Id="two"/>"#));
}

const GET: &str = "<m:GetConversationItems><m:Conversations>\
    <t:Conversation><t:ConversationId Id='thread'/></t:Conversation>\
    </m:Conversations></m:GetConversationItems>";

fn thread_item<'a>(id: &'a str, index: &'a [u8]) -> ThreadItem<'a> {
    ThreadItem {
        item_id: id,
        internet_message_id: id,
        subject: "A & B",
        conversation_index: index,
    }
}

#[test]
fn shuffled_siblings_and_a_missing_level_keep_the_nearest_visible_parent() {
    let xml = envelope(GET);
    let get = call(&xml, Operation::GetConversationItems);
    let mut path = vec![1; 22];
    path.extend([0, 0, 0, 1, 7]);
    let mut sibling = path.clone();
    sibling[26] = 8;
    path.extend([0, 0, 0, 2, 4, 0x80, 0, 0, 3, 1]);
    let items = [
        thread_item("last", &sibling),
        thread_item("leaf", &path),
        thread_item("root", &path[..22]),
        thread_item("left&branch", &path[..27]),
    ];
    let reply = get
        .encode_response(Response::GetConversationItems(&[ConversationItems {
            conversation_id: "thread",
            items: &items,
        }]))
        .unwrap();
    soap::validate_response(reply.as_bytes(), Operation::GetConversationItems).unwrap();
    let nodes: Vec<_> = reply.split("<t:ConversationNode>").skip(1).collect();
    assert_eq!(nodes.len(), 4);
    for (node, (id, parent)) in nodes.iter().zip([
        ("root", None),
        ("left&amp;branch", Some("root")),
        ("leaf", Some("left&amp;branch")),
        ("last", Some("root")),
    ]) {
        assert!(node.contains(&format!(r#"<t:ItemId Id="{id}"/>"#)));
        assert!(node.contains("<t:Subject>A &amp; B</t:Subject>"));
        assert_eq!(
            node.split_once("<t:ParentInternetMessageId>")
                .map(|(_, tail)| tail.split_once("</t:ParentInternetMessageId>").unwrap().0),
            parent
        );
    }
}

#[test]
fn ambiguous_or_truncated_thread_data_cannot_produce_a_partial_reply() {
    let xml = envelope(GET);
    let get = call(&xml, Operation::GetConversationItems);
    let path = [1; 27];
    let root = thread_item("root", &path[..22]);
    let child = thread_item("child", &path);
    for (bad, error) in [
        (
            thread_item("child", &path[..22]),
            ConversationError::DuplicateIndex,
        ),
        (
            thread_item("child", &path[..26]),
            ConversationError::InvalidIndex,
        ),
        (
            ThreadItem {
                item_id: root.item_id,
                ..child
            },
            ConversationError::DuplicateItem,
        ),
        (
            ThreadItem {
                internet_message_id: root.internet_message_id,
                ..child
            },
            ConversationError::DuplicateItem,
        ),
    ] {
        assert_eq!(
            get.encode_response(Response::GetConversationItems(&[ConversationItems {
                conversation_id: "thread",
                items: &[root, bad],
            }])),
            Err(Error::Conversation(error))
        );
    }
}

#[test]
fn deepest_binary_thread_still_fits_a_flat_soap_response() {
    let xml = envelope(GET);
    let get = call(&xml, Operation::GetConversationItems);
    let mut path = vec![1; 22];
    for _ in 0..conv::MAX_INDEX_DEPTH {
        path.extend([0x80, 0, 0, 3, 7]);
    }
    let index = conv::parse_conversation_index(&path).unwrap();
    assert_eq!(index.levels.len(), conv::MAX_INDEX_DEPTH);
    assert_eq!(
        index.levels.last(),
        Some(&conv::ResponseLevel {
            delta_code: true,
            time_delta: 3,
            random: 7
        })
    );
    let ids: Vec<_> = (0..=conv::MAX_INDEX_DEPTH).map(|n| n.to_string()).collect();
    let items: Vec<_> = ids
        .iter()
        .enumerate()
        .map(|(n, id)| thread_item(id, &path[..22 + 5 * n]))
        .collect();
    let reply = get
        .encode_response(Response::GetConversationItems(&[ConversationItems {
            conversation_id: "thread",
            items: &items,
        }]))
        .unwrap();
    soap::validate_response(reply.as_bytes(), Operation::GetConversationItems).unwrap();
    assert_eq!(
        reply.matches("<t:ParentInternetMessageId>").count(),
        conv::MAX_INDEX_DEPTH
    );
    path.extend([0; 5]);
    assert_eq!(
        get.encode_response(Response::GetConversationItems(&[ConversationItems {
            conversation_id: "thread",
            items: &[thread_item("too-deep", &path)],
        }])),
        Err(Error::Conversation(ConversationError::IndexTooDeep))
    );
}

fn create(disposition: &str, messages: &str) -> String {
    envelope(&format!(
        "<m:CreateItem MessageDisposition='{disposition}'>\
         <m:Items>{messages}</m:Items></m:CreateItem>"
    ))
}

const MAILBOX: &str = "<t:Mailbox><t:EmailAddress>reader@example.test</t:EmailAddress></t:Mailbox>";

#[test]
fn later_message_must_pass_its_own_delivery_and_field_checks() {
    let to = format!("<t:ToRecipients>{MAILBOX}</t:ToRecipients>");
    let first = format!("<t:Message>{to}</t:Message>");
    let missing = format!("{first}<t:Message/>");
    for disposition in ["SendOnly", "SendAndSaveCopy"] {
        assert_eq!(
            item::decode_request(create(disposition, &missing).as_bytes()),
            Err(item::Error::InvalidAddress)
        );
    }
    assert_eq!(
        item::decode_request(create("Send", &first).as_bytes()),
        Err(item::Error::InvalidDisposition)
    );
    for (field, error) in [
        (
            "<t:Subject>Re&#13;&#10;Bcc</t:Subject>",
            item::Error::InvalidHeader,
        ),
        ("<t:Subject/><t:Subject/>", item::Error::InvalidRequest),
        (
            "<t:MimeContent>QQ==</t:MimeContent>",
            item::Error::InvalidRequest,
        ),
        (
            "<t:CcRecipients><t:Mailbox><t:EmailAddress>a..b@example.test</t:EmailAddress>\
             </t:Mailbox></t:CcRecipients>",
            item::Error::InvalidAddress,
        ),
        (
            "<t:InternetMessageHeaders><t:InternetMessageHeader HeaderName='x-Loop'>\
             local</t:InternetMessageHeader></t:InternetMessageHeaders>",
            item::Error::InvalidHeader,
        ),
        (
            "<t:Attachments><t:FileAttachment><t:Name>part.bin</t:Name>\
             <t:Content>AB==</t:Content></t:FileAttachment></t:Attachments>",
            item::Error::InvalidAttachment,
        ),
    ] {
        let xml = create(
            "SendOnly",
            &format!("{first}<t:Message>{to}{field}</t:Message>"),
        );
        assert_eq!(
            soap::classify_request(xml.as_bytes()),
            Ok(Operation::CreateItem)
        );
        assert_eq!(
            dispatch::dispatch(xml.as_bytes(), 42, &[0; 32]).err(),
            Some(Error::Item(error)),
            "{field}"
        );
    }
}

#[test]
fn recipient_limit_is_shared_across_messages_and_recipient_lists() {
    let batch = |count| {
        let recipients = MAILBOX.repeat(count);
        create(
            "SendAndSaveCopy",
            &format!(
                "<t:Message><t:ToRecipients>{recipients}</t:ToRecipients></t:Message>\
                 <t:Message><t:CcRecipients>{MAILBOX}</t:CcRecipients>\
                 <t:BccRecipients>{MAILBOX}</t:BccRecipients></t:Message>"
            ),
        )
    };
    let xml = batch(item::MAX_RECIPIENTS - 2);
    let send = call(&xml, Operation::CreateItem);
    let Request::Item(item::Request::CreateItem { messages, .. }) = send.request() else {
        panic!("expected structured messages")
    };
    let [first, second] = messages.as_slice() else {
        panic!("expected two messages")
    };
    assert_eq!(first.to.len(), item::MAX_RECIPIENTS - 2);
    assert_eq!((second.cc.len(), second.bcc.len()), (1, 1));
    let reply = send
        .encode_response(Response::Item(&[ItemResult::Sent; 2]))
        .unwrap();
    soap::validate_response(reply.as_bytes(), Operation::CreateItem).unwrap();
    assert_eq!(reply.matches("<m:Items/>").count(), 2);
    assert_eq!(
        item::decode_request(batch(item::MAX_RECIPIENTS - 1).as_bytes()),
        Err(item::Error::TooManyRecipients)
    );
}

#[test]
fn draft_batch_charges_decoded_bytes_and_returns_ids_only_for_saved_items() {
    // Each full file ends in a single byte encoded with two padding characters.
    let blocks = "AAAA".repeat(item::MAX_ATTACHMENT_BYTES / 3);
    let draft = |content: &str| {
        format!(
            "<t:Message><t:Attachments><t:FileAttachment><t:Name>part.bin</t:Name>\
             <t:Content>{content}</t:Content></t:FileAttachment></t:Attachments></t:Message>"
        )
    };
    let pair = draft(&format!("{blocks}\n/w==")).repeat(2);
    let xml = create("SaveOnly", &pair);
    let save = call(&xml, Operation::CreateItem);
    let Request::Item(item::Request::CreateItem { messages, .. }) = save.request() else {
        panic!("expected drafts")
    };
    let mut total = 0;
    for message in messages {
        let [file] = message.attachments.as_slice() else {
            panic!("expected one attachment per draft")
        };
        assert_eq!(file.content.len(), item::MAX_ATTACHMENT_BYTES);
        assert_eq!(file.content.last(), Some(&255));
        total += file.content.len();
    }
    assert_eq!(total, item::MAX_TOTAL_ATTACHMENT_BYTES);
    let overflow = create("SaveOnly", &format!("{pair}{}", draft("AA==")));
    assert_eq!(
        soap::classify_request(overflow.as_bytes()),
        Ok(Operation::CreateItem)
    );
    assert_eq!(
        item::decode_request(overflow.as_bytes()),
        Err(item::Error::TooLarge)
    );

    let saved = ItemId {
        id: "draft&2".into(),
        change_key: Some("v2".into()),
    };
    let failure = ItemResult::Error {
        code: "ErrorQuotaExceeded",
        message: "Cannot save <part.bin>",
    };
    assert_eq!(
        save.encode_response(Response::Item(&[failure, ItemResult::Sent])),
        Err(Error::Item(item::Error::InvalidResponse))
    );
    let reply = save
        .encode_response(Response::Item(&[failure, ItemResult::Saved(&saved)]))
        .unwrap();
    soap::validate_response(reply.as_bytes(), Operation::CreateItem).unwrap();
    let (failed, success) = reply.split_once("</m:CreateItemResponseMessage>").unwrap();
    assert!(failed.contains("<m:MessageText>Cannot save &lt;part.bin&gt;</m:MessageText>"));
    assert!(failed.contains("<m:ResponseCode>ErrorQuotaExceeded</m:ResponseCode><m:Items/>"));
    assert!(!failed.contains("<t:ItemId"));
    assert!(success.contains(r#"<t:ItemId Id="draft&amp;2" ChangeKey="v2"/>"#));
    assert_eq!(
        soap::validate_response(reply.as_bytes(), Operation::SendItem),
        Err(SoapError::InvalidEnvelope)
    );
}

#[test]
fn complete_entity_limit_counts_utf8_bytes_and_soap_framing() {
    let draft = |body: &str| {
        create(
            "SaveOnly",
            &format!("<t:Message><t:Body BodyType='Text'>{body}</t:Body></t:Message>"),
        )
    };
    let available = soap::MAX_BODY_BYTES - draft("").len();
    let mut body = "é".repeat(available / 2);
    body.push_str(&"x".repeat(available % 2));
    let xml = draft(&body);
    assert_eq!(xml.len(), soap::MAX_BODY_BYTES);
    let save = call(&xml, Operation::CreateItem);
    let Request::Item(item::Request::CreateItem { messages, .. }) = save.request() else {
        panic!("expected a draft")
    };
    assert_eq!(messages[0].body, Some(item::Body::Text(body)));
    let oversized = format!("{xml} ");
    assert_eq!(
        soap::classify_request(oversized.as_bytes()),
        Err(SoapError::TooLarge)
    );
    assert_eq!(
        item::decode_request(oversized.as_bytes()),
        Err(item::Error::TooLarge)
    );
}

#[test]
fn conversation_header_depth_counts_empty_leaf_at_both_limits() {
    let nested = |depth: usize| {
        // Envelope, Header and empty leaf account for three levels.
        let header = format!(
            "<s:Header>{}<t:Leaf/>{}</s:Header><s:Body>",
            "<t:Level>".repeat(depth - 3),
            "</t:Level>".repeat(depth - 3)
        );
        envelope(FIND).replace("<s:Body>", &header)
    };
    let exact = nested(conv::MAX_DEPTH);
    let find = call(&exact, Operation::FindConversation);
    assert!(matches!(
        find.request(),
        Request::Conversation(conv::Request::FindConversation(_))
    ));
    let deeper = nested(conv::MAX_DEPTH + 1);
    assert_eq!(
        soap::classify_request(deeper.as_bytes()),
        Ok(Operation::FindConversation)
    );
    assert_eq!(
        conv::decode_request(deeper.as_bytes()),
        Err(ConversationError::Soap(SoapError::TooDeep))
    );
    assert_eq!(
        dispatch::classify(deeper.as_bytes()),
        Err(Error::Soap(SoapError::TooDeep))
    );
    assert_eq!(
        soap::classify_request(nested(soap::MAX_DEPTH).as_bytes()),
        Ok(Operation::FindConversation)
    );
    assert_eq!(
        soap::classify_request(nested(soap::MAX_DEPTH + 1).as_bytes()),
        Err(SoapError::TooDeep)
    );
}

#[test]
fn namespace_declarations_share_attribute_limits_with_message_disposition() {
    let request = |count| {
        let namespaces: String = (0..count)
            .map(|n| format!(" xmlns:p{n}='urn:test:{n}'"))
            .collect();
        create("SaveOnly", "<t:Message/>")
            .replace("<m:CreateItem ", &format!("<m:CreateItem{namespaces} "))
    };
    let exact = request(15);
    call(&exact, Operation::CreateItem);
    for count in [16, 63] {
        let xml = request(count);
        assert_eq!(
            soap::classify_request(xml.as_bytes()),
            Ok(Operation::CreateItem)
        );
        assert_eq!(
            item::decode_request(xml.as_bytes()),
            Err(item::Error::TooLarge)
        );
    }
    assert_eq!(
        soap::classify_request(request(64).as_bytes()),
        Err(SoapError::TooManyAttributes)
    );
}

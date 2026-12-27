//! Mailbox-scoped EWS dispatch for complete SOAP 1.1 documents.
//!
//! Supply the authenticated mailbox and server-held hierarchy key. Match the
//! typed request, authorize its targets in that mailbox's context, then pass
//! the results to [Dispatch::encode_response]. In particular, a sender, folder,
//! item, conversation or free/busy address in the request grants no access.
//! This module performs no storage operations or message submission.
#![forbid(unsafe_code)]

use crate::ews_soap::{self, Operation, SoapError};
use crate::{
    ews_availability as availability, ews_conversation as conversation, ews_create_item as item,
    ews_sync_hierarchy as hierarchy,
};

pub use crate::ews_soap::MAX_BODY_BYTES;

/// The strictest request depth, counting the Envelope, Header and empty tags.
pub const MAX_DEPTH: usize = hierarchy::MAX_DEPTH;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Soap(SoapError),
    /// Invalid authenticated mailbox or an attempt to change identity in SOAP.
    MailboxScope,
    Hierarchy(hierarchy::Error),
    Availability(availability::AvailabilityError),
    Conversation(conversation::ConversationError),
    Item(item::Error),
    MismatchedResponse,
}

#[derive(Debug, Eq, PartialEq)]
pub enum Request<'a> {
    Hierarchy(hierarchy::Request<'a>),
    Availability(availability::AvailabilityRequest),
    Conversation(conversation::Request),
    Item(item::Request),
}

/// Supply authorized results in request order. The item codec distinguishes
/// drafts, submissions and per-item errors using the original request.
pub enum Response<'a> {
    SyncFolderHierarchy {
        changes: &'a [hierarchy::Change<'a>],
        cursor: u64,
        includes_last: bool,
    },
    FindFolder {
        folders: &'a [hierarchy::Folder<'a>],
        total: u32,
    },
    GetUserAvailability(&'a [availability::FreeBusyView]),
    FindConversation {
        conversations: &'a [conversation::ConversationSummary<'a>],
        total: u32,
    },
    GetConversationItems(&'a [conversation::ConversationItems<'a>]),
    Item(&'a [item::ItemResult<'a>]),
}

/// Keep the authenticated scope, verified request and cursor signer together.
/// The request is read-only so response validation uses the original fields.
pub struct Dispatch<'body, 'key> {
    mailbox_id: i64,
    hierarchy: hierarchy::HierarchyCodec<'key>,
    request: Request<'body>,
}

/// Route a single complete request. SOAP operations with no field decoder
/// (FindItem, GetItem and SyncFolderItems) remain unsupported.
pub fn dispatch<'body, 'key>(
    body: &'body [u8],
    mailbox_id: i64,
    key: &'key [u8; 32],
) -> Result<Dispatch<'body, 'key>, Error> {
    let hierarchy =
        hierarchy::HierarchyCodec::new(mailbox_id, key).map_err(|_| Error::MailboxScope)?;
    // The shared classifier checks the byte bound before reading any XML.
    // It stops at an unknown Body child, so only that error may continue to
    // an extended codec, which must validate the entire original document.
    let operation = match ews_soap::classify_request(body) {
        Ok(op) => Some(op),
        Err(SoapError::UnsupportedOperation) => None,
        Err(err) => return Err(Error::Soap(err)),
    };
    let request = match (operation, check_scope_and_depth(body)?) {
        (Some(Operation::FindFolder | Operation::SyncFolderHierarchy), _) => {
            Request::Hierarchy(hierarchy.parse_request(body).map_err(Error::Hierarchy)?)
        }
        (Some(Operation::GetUserAvailability), _) => {
            Request::Availability(availability::decode_request(body).map_err(Error::Availability)?)
        }
        (None, "FindConversation" | "GetConversationItems") => {
            Request::Conversation(conversation::decode_request(body).map_err(Error::Conversation)?)
        }
        (None, "CreateItem" | "SendItem") => {
            Request::Item(item::decode_request(body).map_err(Error::Item)?)
        }
        _ => return Err(Error::Soap(SoapError::UnsupportedOperation)),
    };
    Ok(Dispatch {
        mailbox_id,
        hierarchy,
        request,
    })
}

// The classifier has excluded DTDs, comments, CDATA and all processing
// instructions except a leading XML declaration. Literal '<' cannot occur in
// attributes or text. Count tags without allocating a second tree. Local names
// only select a candidate decoder; that decoder checks the expanded names.
fn check_scope_and_depth(body: &[u8]) -> Result<&str, Error> {
    use SoapError::{InvalidEnvelope, InvalidXml, TooDeep};

    let xml = std::str::from_utf8(body).map_err(|_| Error::Soap(InvalidXml))?;
    let mut depth = 0usize;
    let mut in_body = false;
    let mut operation = None;
    for tag in xml.split('<').skip(1) {
        if tag.starts_with('?') {
            continue;
        }
        if tag.starts_with('/') {
            depth = depth.checked_sub(1).ok_or(Error::Soap(InvalidXml))?;
            continue;
        }
        let level = depth.checked_add(1).ok_or(Error::Soap(TooDeep))?;
        if level > MAX_DEPTH {
            return Err(Error::Soap(TooDeep));
        }
        let start = start_tag(tag).ok_or(Error::Soap(InvalidXml))?;
        let name = start
            .split_ascii_whitespace()
            .next()
            .ok_or(Error::Soap(InvalidXml))?;
        let name = name.strip_suffix('/').unwrap_or(name);
        let local = name.rsplit_once(':').map_or(name, |(_, local)| local);
        if level == 2 {
            in_body = local == "Body";
        } else if in_body && level == 3 {
            if operation.replace(local).is_some() {
                return Err(Error::Soap(InvalidEnvelope));
            }
        } else if !in_body && matches!(local, "ExchangeImpersonation" | "SerializedSecurityContext")
        {
            return Err(Error::MailboxScope);
        }
        if !start.ends_with('/') {
            depth = level;
        }
    }
    if depth != 0 {
        return Err(Error::Soap(InvalidXml));
    }
    operation.ok_or(Error::Soap(InvalidEnvelope))
}

// A quoted '>' or '/>' must not affect the nesting count.
fn start_tag(tag: &str) -> Option<&str> {
    let mut quote = None;
    for (index, ch) in tag.char_indices() {
        match quote {
            Some(q) if ch == q => quote = None,
            None if matches!(ch, '"' | '\'') => quote = Some(ch),
            None if ch == '>' => return tag.get(..index),
            _ => {}
        }
    }
    None
}

impl<'body> Dispatch<'body, '_> {
    pub fn mailbox_id(&self) -> i64 {
        self.mailbox_id
    }

    pub fn request(&self) -> &Request<'body> {
        &self.request
    }

    /// Encode with the matching bounded codec, including the verified mailbox
    /// for the next hierarchy cursor. No handler-supplied XML is accepted.
    pub fn encode_response(&self, response: Response<'_>) -> Result<String, Error> {
        match (&self.request, response) {
            (
                Request::Hierarchy(hierarchy::Request::SyncFolderHierarchy { shape, .. }),
                Response::SyncFolderHierarchy {
                    changes,
                    cursor,
                    includes_last,
                },
            ) => self
                .hierarchy
                .sync_folder_hierarchy_response(*shape, changes, cursor, includes_last)
                .map_err(Error::Hierarchy),
            (
                Request::Hierarchy(hierarchy::Request::FindFolder(find)),
                Response::FindFolder { folders, total },
            ) => find.response(folders, total).map_err(Error::Hierarchy),
            (Request::Availability(req), Response::GetUserAvailability(views)) => {
                availability::encode_response(req, views).map_err(Error::Availability)
            }
            (
                Request::Conversation(conversation::Request::FindConversation(find)),
                Response::FindConversation {
                    conversations,
                    total,
                },
            ) => conversation::encode_find_conversation_response(find, conversations, total)
                .map_err(Error::Conversation),
            (
                Request::Conversation(conversation::Request::GetConversationItems(get)),
                Response::GetConversationItems(items),
            ) => conversation::encode_get_conversation_items_response(get, items)
                .map_err(Error::Conversation),
            (Request::Item(req), Response::Item(results)) => {
                item::encode_response(req, results).map_err(Error::Item)
            }
            _ => Err(Error::MismatchedResponse),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: &[u8; 32] = &[7; 32];
    const SHAPE: &str = "<m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>";
    const AVAILABILITY: &str = "<m:GetUserAvailabilityRequest>
        <m:MailboxDataArray><t:MailboxData><t:Email>
        <t:Address>guest&#64;example.test</t:Address>
        </t:Email></t:MailboxData></m:MailboxDataArray>
        <t:FreeBusyViewOptions><t:TimeWindow>
        <t:StartTime>2026-01-01T10:00:00Z</t:StartTime>
        <t:EndTime>2026-01-01T10:30:00Z</t:EndTime>
        </t:TimeWindow></t:FreeBusyViewOptions></m:GetUserAvailabilityRequest>";
    const FIND: &str = "<m:FindConversation><m:ParentFolderId>
        <t:DistinguishedFolderId Id='inbox'/></m:ParentFolderId></m:FindConversation>";
    const SEND: &str = "<m:SendItem SaveItemToFolder='false'><m:ItemIds>
        <t:ItemId Id='draft'/></m:ItemIds></m:SendItem>";

    fn envelope(header: &str, op: &str) -> String {
        format!(
            "<?xml version='1.0'?>\
            <s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
             xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
             xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
             {header}<s:Body>{op}</s:Body></s:Envelope>"
        )
    }

    fn route(xml: &str) -> Result<Dispatch<'_, 'static>, Error> {
        dispatch(xml.as_bytes(), 42, KEY)
    }

    #[test]
    fn sync_response_resumes_only_in_its_authenticated_mailbox() {
        let sync = |state: &str| {
            envelope(
                "",
                &format!("<m:SyncFolderHierarchy>{SHAPE}{state}</m:SyncFolderHierarchy>"),
            )
        };
        let initial = sync("");
        let call = route(&initial).unwrap();
        assert_eq!(call.mailbox_id(), 42);
        assert!(matches!(
            call.request(),
            Request::Hierarchy(hierarchy::Request::SyncFolderHierarchy {
                sync_state: None,
                ..
            })
        ));
        let reply = call
            .encode_response(Response::SyncFolderHierarchy {
                changes: &[hierarchy::Change::Delete("gone&old")],
                cursor: 103,
                includes_last: true,
            })
            .unwrap();
        assert!(reply.contains(r#"<t:FolderId Id="gone&amp;old"/>"#));
        let (_, rest) = reply.split_once("<m:SyncState>").unwrap();
        let (token, _) = rest.split_once("</m:SyncState>").unwrap();
        let resume = sync(&format!("<m:SyncState>{token}</m:SyncState>"));
        assert!(matches!(
            route(&resume).unwrap().request(),
            Request::Hierarchy(hierarchy::Request::SyncFolderHierarchy {
                sync_state: Some(103),
                ..
            })
        ));
        for (mailbox, key) in [(43, KEY), (42, &[8; 32])] {
            assert_eq!(
                dispatch(resume.as_bytes(), mailbox, key).err(),
                Some(Error::Hierarchy(hierarchy::Error::InvalidSyncState))
            );
        }
    }

    #[test]
    fn find_folder_preserves_page_and_rejects_wrong_response() {
        let xml = envelope(
            "",
            &format!(
                "<m:FindFolder Traversal='Deep'>{SHAPE}
            <m:IndexedPageFolderView MaxEntriesReturned='2' BasePoint='Beginning' Offset='5'/>
            <m:ParentFolderIds><t:FolderId Id='parent'/></m:ParentFolderIds></m:FindFolder>"
            ),
        );
        let call = route(&xml).unwrap();
        assert!(matches!(
            call.request(),
            Request::Hierarchy(hierarchy::Request::FindFolder(hierarchy::FindFolder {
                offset: 5,
                traversal: hierarchy::Traversal::Deep,
                ..
            }))
        ));
        let reply = call
            .encode_response(Response::FindFolder {
                folders: &[],
                total: 5,
            })
            .unwrap();
        assert!(reply.contains(r#"<m:RootFolder IndexedPagingOffset="5""#));
        assert_eq!(
            call.encode_response(Response::Item(&[])),
            Err(Error::MismatchedResponse)
        );
    }

    #[test]
    fn availability_uses_body_addresses_and_preserves_scope_for_both_spellings() {
        let header = "<s:Header><m:SendItem note='a /> b'><t:Address>other@example.test</t:Address></m:SendItem></s:Header>";
        for op in [
            AVAILABILITY.to_owned(),
            AVAILABILITY.replace("AvailabilityRequest", "Availability"),
        ] {
            let xml = envelope(header, &op);
            let call = route(&xml).unwrap();
            assert_eq!(call.mailbox_id(), 42);
            let Request::Availability(req) = call.request() else {
                panic!()
            };
            assert_eq!(req.attendees.first().unwrap().address, "guest@example.test");
            let view = availability::FreeBusyView {
                merged: vec![availability::BusyStatus::Busy],
                ..Default::default()
            };
            let reply = call
                .encode_response(Response::GetUserAvailability(&[view]))
                .unwrap();
            assert!(reply.contains("<t:MergedFreeBusy>2</t:MergedFreeBusy>"));
        }
    }

    #[test]
    fn find_conversation_then_read_its_items() {
        let xml = envelope("<s:Header><m:CreateItem/></s:Header>", FIND)
            .replace("m:", "x:")
            .replace("xmlns:m=", "xmlns:x=");
        let call = route(&xml).unwrap();
        let reply = call
            .encode_response(Response::FindConversation {
                conversations: &[conversation::ConversationSummary {
                    conversation_id: "a&b",
                    topic: "A < B",
                    message_count: 1,
                    unread_count: 1,
                }],
                total: 1,
            })
            .unwrap();
        assert!(reply.contains("<t:ConversationTopic>A &lt; B</t:ConversationTopic>"));
        let xml = envelope("", "<m:GetConversationItems><m:Conversations>
            <t:Conversation><t:ConversationId Id='a&amp;b'/></t:Conversation>
            </m:Conversations><m:MailboxScope>PrimaryOnly</m:MailboxScope></m:GetConversationItems>");
        let call = route(&xml).unwrap();
        let row = conversation::ThreadItem {
            item_id: "one",
            internet_message_id: "<id@example.test>",
            subject: "Test",
            conversation_index: &[1; 22],
        };
        let reply = call
            .encode_response(Response::GetConversationItems(&[
                conversation::ConversationItems {
                    conversation_id: "a&b",
                    items: &[row],
                },
            ]))
            .unwrap();
        assert!(reply.contains(r#"<t:ItemId Id="one"/>"#));
        assert!(route(&xml.replace("PrimaryOnly", "All")).is_err());
    }

    #[test]
    fn create_draft_then_send() {
        let xml = envelope("", "<CreateItem xmlns='http://schemas.microsoft.com/exchange/services/2006/messages' MessageDisposition='SaveOnly'>
            <Items><t:Message><t:Subject>A &amp; B</t:Subject></t:Message></Items></CreateItem>");
        let call = route(&xml).unwrap();
        let Request::Item(item::Request::CreateItem { messages, .. }) = call.request() else {
            panic!()
        };
        assert_eq!(messages.first().unwrap().subject.as_deref(), Some("A & B"));
        let id = item::ItemId {
            id: "draft".into(),
            change_key: None,
        };
        let reply = call
            .encode_response(Response::Item(&[item::ItemResult::Saved(&id)]))
            .unwrap();
        assert!(reply.contains(r#"<t:ItemId Id="draft"/>"#));
        let xml = envelope("", SEND);
        let call = route(&xml).unwrap();
        assert_eq!(call.mailbox_id(), 42);
        let reply = call
            .encode_response(Response::Item(&[item::ItemResult::Sent]))
            .unwrap();
        assert!(reply.contains(r#"<m:SendItemResponseMessage ResponseClass="Success">"#));
    }

    #[test]
    fn no_impersonation_or_unscoped_requests() {
        for op in [
            SEND,
            AVAILABILITY,
            FIND,
            &format!("<m:SyncFolderHierarchy>{SHAPE}</m:SyncFolderHierarchy>"),
        ] {
            let xml = envelope("", op);
            assert_eq!(
                dispatch(xml.as_bytes(), 0, KEY).err(),
                Some(Error::MailboxScope)
            );
            let xml = envelope("<s:Header><t:ExchangeImpersonation/></s:Header>", op);
            assert_eq!(route(&xml).err(), Some(Error::MailboxScope));
        }
    }

    #[test]
    fn rejects_forbidden_markup_and_partial_or_ambiguous_envelopes() {
        for op in [AVAILABILITY, SEND, FIND] {
            let xml = envelope("", op);
            for bad in [
                format!("<!DOCTYPE x [<!ENTITY ext SYSTEM 'urn:external'>]>{xml}"),
                format!("{xml}<?extra?>"),
                xml.replace("<s:Body>", "<s:Body><!--comment-->"),
                format!("{xml}\0"),
            ] {
                assert_eq!(
                    route(&bad).err(),
                    Some(Error::Soap(SoapError::ForbiddenMarkup))
                );
            }
            for bad in [
                format!("{xml}trailing"),
                xml.replace("</s:Body>", "<m:GetItem/></s:Body>"),
                xml.replace("</s:Envelope>", ""),
                xml.replace("2006/messages", "2006/other"),
                xml.replace("</s:Body>", "</s:Header>"),
            ] {
                assert!(route(&bad).is_err());
            }
        }
        assert!(route(&envelope("", &SEND.replace("draft", "&external;"))).is_err());
        assert_eq!(
            dispatch(&[0xff], 42, KEY).err(),
            Some(Error::Soap(SoapError::InvalidXml))
        );
        for op in [
            "<m:DeleteItem/>",
            "<m:FindItem/>",
            "<m:GetItem/>",
            "<m:SyncFolderItems/>",
        ] {
            assert_eq!(
                route(&envelope("", op)).err(),
                Some(Error::Soap(SoapError::UnsupportedOperation))
            );
        }
        assert_eq!(
            route(&envelope("", "<m:CreateItem/>")).err(),
            Some(Error::Item(item::Error::InvalidDisposition))
        );
        assert_eq!(
            route(&envelope("", "<m:FindConversation/>")).err(),
            Some(Error::Conversation(
                conversation::ConversationError::InvalidRequest
            ))
        );
    }

    #[test]
    fn response_budget_counts_escaped_bytes() {
        let xml = envelope(
            "",
            &format!("<m:SyncFolderHierarchy>{SHAPE}</m:SyncFolderHierarchy>"),
        );
        let id = "&".repeat(MAX_BODY_BYTES.checked_div(5).unwrap());
        let reply = route(&xml)
            .unwrap()
            .encode_response(Response::SyncFolderHierarchy {
                changes: &[hierarchy::Change::Delete(&id)],
                cursor: 1,
                includes_last: true,
            });
        assert_eq!(
            reply,
            Err(Error::Hierarchy(hierarchy::Error::Soap(
                SoapError::TooLarge
            )))
        );
    }

    #[test]
    fn shared_limits_include_framing_headers_and_empty_tags() {
        let mut bytes = envelope("", SEND).into_bytes();
        bytes.resize(MAX_BODY_BYTES, b' ');
        assert!(dispatch(&bytes, 42, KEY).is_ok());
        bytes.push(0xff);
        assert_eq!(
            dispatch(&bytes, 42, KEY).err(),
            Some(Error::Soap(SoapError::TooLarge))
        );

        let nested = |levels: usize| {
            format!(
                "<s:Header>{}<t:Leaf/>{}</s:Header>",
                "<t:X a='/> >'>".repeat(levels),
                "</t:X>".repeat(levels)
            )
        };
        let levels = MAX_DEPTH.checked_sub(3).unwrap();
        assert!(route(&envelope(&nested(levels), AVAILABILITY)).is_ok());
        for op in [AVAILABILITY, FIND, SEND] {
            let xml = envelope(&nested(levels.checked_add(1).unwrap()), op);
            assert_eq!(route(&xml).err(), Some(Error::Soap(SoapError::TooDeep)));
        }
    }
}

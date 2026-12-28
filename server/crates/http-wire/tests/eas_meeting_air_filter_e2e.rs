//! ActiveSync requests through gateway dispatch, wire validation and response planning.

use setjoin_http_wire::eas_activesync_air_filter::{
    self as air, Body, Change, PlannedChange, SyncOptions, UtcDateTime,
};
use setjoin_http_wire::eas_meeting_response::{
    self as meeting, Invitation, InvitationState, MeetingResponse, UserResponse,
};
use setjoin_http_wire::eas_search::{self as search, MailboxScope, Matches, Query};
use setjoin_http_wire::eas_smart_reply_mime::Owner;
use setjoin_http_wire::exchange_gateway_dispatch_codec::{self as gateway, EasCommand};
use setjoin_http_wire::wbxml::{self, Document, Element, Node};

const BINDING: gateway::Binding = gateway::Binding {
    tenant_id: 11,
    company_id: 12,
    actor_id: 13,
    mailbox_id: 14,
    generation: 2,
};
const OWNER: Owner = Owner {
    tenant_id: BINDING.tenant_id,
    user_id: BINDING.actor_id,
    mailbox_id: BINDING.mailbox_id,
};
const SCOPE: MailboxScope = MailboxScope {
    tenant_id: OWNER.tenant_id,
    mailbox_id: OWNER.mailbox_id,
};

fn post(command: &str, body: &[u8], expected: EasCommand) {
    let query = format!("Cmd={command}&DeviceId=Handset7");
    let request = gateway::Request {
        method: "POST",
        path: "/Microsoft-Server-ActiveSync",
        query: Some(&query),
        body,
    };
    let grant = gateway::Grant {
        binding: BINDING,
        revoked: false,
        service: gateway::Service::Eas {
            device_id: "Handset7",
        },
    };
    assert_eq!(
        gateway::dispatch(request, BINDING, Some(grant)),
        Ok(gateway::Operation::Eas(expected))
    );
}

fn children<'d, 'a>(node: &'d Node<'a>, page: u8, tag: u8) -> &'d [Node<'a>] {
    let Node::Element(element) = node else {
        panic!("expected a WBXML element")
    };
    assert_eq!((element.page, element.tag), (page, tag));
    &element.children
}

fn scalar<'a>(node: &Node<'a>, page: u8, tag: u8) -> &'a str {
    let &[Node::Text(value)] = children(node, page, tag) else {
        panic!("expected a single inline value")
    };
    value
}

fn answer(bytes: &[u8]) -> MeetingResponse<'_> {
    post("MeetingResponse", bytes, EasCommand::MeetingResponse);
    let doc = wbxml::decode(bytes).unwrap();
    let [request] = doc.root.children.as_slice() else {
        panic!("expected one Request")
    };
    let [folder, id, response] = children(request, 8, 9) else {
        panic!("expected CollectionId, RequestId and UserResponse")
    };
    MeetingResponse {
        collection_id: scalar(folder, 8, 6),
        request_id: scalar(id, 8, 8),
        user_response: scalar(response, 8, 12).parse().unwrap(),
        proposed_start_ms: None,
        proposed_end_ms: None,
    }
}

const PENDING: Invitation<'static> = Invitation {
    owner: OWNER,
    collection_id: "inbox",
    request_id: "14:82",
    state: InvitationState::Pending,
};

#[test]
fn meeting_state_is_visible_only_for_the_exact_attendee_copy() {
    use meeting::Error::{AccessDenied, InvalidTransition};

    for (code, expected) in [
        (1, UserResponse::Accept),
        (2, UserResponse::Tentative),
        (3, UserResponse::Decline),
    ] {
        let wire = format!(
            "\x03\x01\x6a\0\0\x08\x47\x49\x46\x03inbox\0\x01\
             \x48\x0314:82\0\x01\x4c\x03{code}\0\x01\x01\x01"
        );
        let reply = answer(wire.as_bytes());
        let decision = reply.validate_for(OWNER, &PENDING).unwrap();
        assert_eq!(decision, expected);
        for state in [
            InvitationState::Answered(decision),
            InvitationState::Cancelled,
            InvitationState::Superseded,
        ] {
            let closed = Invitation { state, ..PENDING };
            assert_eq!(reply.validate_for(OWNER, &closed), Err(InvalidTransition));
            for owner in [
                Owner {
                    tenant_id: 21,
                    ..OWNER
                },
                Owner {
                    user_id: 22,
                    ..OWNER
                },
                Owner {
                    mailbox_id: 23,
                    ..OWNER
                },
            ] {
                assert_eq!(reply.validate_for(owner, &closed), Err(AccessDenied));
            }
            for other in [
                Invitation {
                    collection_id: "Inbox",
                    ..closed
                },
                Invitation {
                    request_id: "14:83",
                    ..closed
                },
            ] {
                assert_eq!(reply.validate_for(OWNER, &other), Err(AccessDenied));
            }
        }
    }
}

#[test]
fn meeting_ids_are_bounded_in_utf8_bytes_and_only_tentative_can_propose_a_new_time() {
    use meeting::Error;

    let limit = "é".repeat(meeting::MAX_ID_BYTES / 2);
    let wire = format!(
        "\x03\x01\x6a\0\0\x08\x47\x49\x46\x03{limit}\0\x01\
         \x48\x03{limit}\0\x01\x4c\x032\0\x01\x01\x01"
    );
    let reply = answer(wire.as_bytes());
    let invitation = Invitation {
        collection_id: &limit,
        request_id: &limit,
        ..PENDING
    };
    assert_eq!(
        reply.validate_for(OWNER, &invitation),
        Ok(UserResponse::Tentative)
    );
    let over = format!("{limit}x");
    let validate = |request: MeetingResponse<'_>| request.validate_for(OWNER, &invitation);
    for id in ["0", "inbox\u{2003}", over.as_str()] {
        assert_eq!(
            validate(MeetingResponse {
                collection_id: id,
                ..reply
            }),
            Err(Error::InvalidCollectionId)
        );
        assert_eq!(
            validate(MeetingResponse {
                request_id: id,
                ..reply
            }),
            Err(Error::InvalidRequestId)
        );
    }
    for user_response in [0, 4] {
        assert_eq!(
            validate(MeetingResponse {
                user_response,
                ..reply
            }),
            Err(Error::InvalidUserResponse)
        );
    }
    let proposal = MeetingResponse {
        proposed_start_ms: Some(0),
        proposed_end_ms: Some(1),
        ..reply
    };
    assert_eq!(validate(proposal), Ok(UserResponse::Tentative));
    for (user_response, proposed_start_ms, proposed_end_ms) in [
        (1, Some(0), Some(1)),
        (3, Some(0), Some(1)),
        (2, Some(0), None),
        (2, None, Some(1)),
        (2, Some(1), Some(1)),
        (2, Some(1), Some(0)),
    ] {
        assert_eq!(
            validate(MeetingResponse {
                user_response,
                proposed_start_ms,
                proposed_end_ms,
                ..reply
            }),
            Err(Error::InvalidProposedTime)
        );
    }
}

fn sync_options(window: &str, filter: &str) -> Result<SyncOptions, air::Error> {
    // Sync / Collections / Collection, with WindowSize and Options after the scope.
    let wire = format!(
        "\x03\x01\x6a\0\x45\x5c\x4f\x4b\x039\0\x01\x52\x03inbox\0\x01\
         \x55\x03{window}\0\x01\x57\x58\x03{filter}\0\x01\x01\x01\x01\x01"
    );
    post("Sync", wire.as_bytes(), EasCommand::Sync);
    let doc = wbxml::decode(wire.as_bytes()).unwrap();
    let [collections] = doc.root.children.as_slice() else {
        panic!("expected Collections")
    };
    let [collection] = children(collections, 0, 0x1c) else {
        panic!("expected one Collection")
    };
    let [key, id, options @ ..] = children(collection, 0, 0x0f) else {
        panic!("missing collection scope")
    };
    assert_eq!(scalar(key, 0, 0x0b), "9");
    assert_eq!(scalar(id, 0, 0x12), "inbox");
    SyncOptions::from_wbxml(&doc, options)
}

fn change(received_at: UtcDateTime) -> Change<'static> {
    Change {
        received_at,
        client_changed: false,
        text: "invite",
        mime: None,
        is_smime: false,
    }
}

#[test]
fn every_dated_filter_includes_both_endpoints_and_skips_adjacent_milliseconds() {
    let now = UtcDateTime::new(2024, 5, 31, 1).unwrap();
    for (code, year, month, day) in [
        ("1", 2024, 5, 30),
        ("2", 2024, 5, 28),
        ("3", 2024, 5, 24),
        ("4", 2024, 5, 17),
        ("5", 2024, 4, 30),
        ("6", 2024, 2, 29),
        ("7", 2023, 11, 30),
    ] {
        let options = sync_options("1", code).unwrap();
        let changes = [
            change(UtcDateTime::new(year, month, day, 0).unwrap()),
            change(UtcDateTime::new(year, month, day, 1).unwrap()),
            change(UtcDateTime::new(2024, 5, 31, 2).unwrap()),
            change(now),
        ];
        let first = air::plan_sync(&changes, options, now, 12).unwrap();
        assert_eq!(first.changes.len(), 1, "FilterType {code}");
        assert_eq!(first.changes[0].index, 1, "FilterType {code}");
        let cursor = first.next_cursor.unwrap();
        assert_eq!(cursor.offset(), 3);
        let last = cursor.page().unwrap();
        assert_eq!(last.changes.len(), 1);
        assert_eq!(last.changes[0].index, 3);
        assert_eq!(last.more_available_element(), None);
    }
}

#[test]
fn sync_caps_the_input_snapshot_even_when_most_changes_are_filtered_out() {
    use air::Error;

    let now = UtcDateTime::new(2025, 1, 1, 0).unwrap();
    let old = change(UtcDateTime::new(2024, 12, 30, 0).unwrap());
    let mut changes = vec![old; air::MAX_CHANGES];
    let window = air::MAX_WINDOW_SIZE as usize;
    changes[..window].fill(change(now));
    changes[air::MAX_CHANGES - 1] = change(now);
    let options = sync_options("512", "1").unwrap();
    let first = air::plan_sync(&changes, options, now, wbxml::MAX_BODY_BYTES).unwrap();
    assert_eq!(first.changes.len(), window);
    let cursor = first.next_cursor.unwrap();
    assert_eq!(cursor.offset(), air::MAX_CHANGES - 1);
    let last = cursor.page().unwrap();
    assert_eq!(last.changes.len(), 1);
    assert_eq!(last.changes[0].index, air::MAX_CHANGES - 1);
    assert!(!last.more_available());

    changes.push(old);
    assert_eq!(
        air::plan_sync(&changes, options, now, 1).err(),
        Some(Error::TooManyChanges)
    );
    for budget in [0, wbxml::MAX_BODY_BYTES + 1] {
        assert_eq!(
            air::plan_sync(&changes[..1], options, now, budget).err(),
            Some(Error::InvalidBudget)
        );
    }
    for window in ["0", "513"] {
        assert_eq!(sync_options(window, "1"), Err(Error::InvalidWindowSize));
    }
    assert_eq!(sync_options("1", "8"), Err(Error::InvalidFilterType));
    assert_eq!(sync_options("1", "01"), Err(Error::MalformedOptions));
}

#[test]
fn a_partial_utf8_character_costs_no_bytes_but_still_uses_a_window_slot() {
    let now = UtcDateTime::new(2025, 1, 1, 0).unwrap();
    let changes = [
        Change {
            text: "€",
            ..change(UtcDateTime::new(1, 1, 1, 0).unwrap())
        },
        Change {
            text: "ok",
            ..change(now)
        },
        Change {
            text: "",
            ..change(now)
        },
    ];
    let options = sync_options("2", "0").unwrap();
    let first = air::plan_sync(&changes, options, now, 2).unwrap();
    assert_eq!(
        first.changes,
        [
            PlannedChange {
                index: 0,
                body: Body::PlainText(""),
                estimated_data_size: 3,
                truncated: true
            },
            PlannedChange {
                index: 1,
                body: Body::PlainText("ok"),
                estimated_data_size: 2,
                truncated: false
            },
        ]
    );
    let cursor = first.next_cursor.unwrap();
    assert_eq!(cursor.offset(), 2);
    let last = cursor.page().unwrap();
    assert_eq!(last.changes, cursor.page().unwrap().changes);
    assert_eq!(
        last.changes,
        [PlannedChange {
            index: 2,
            body: Body::PlainText(""),
            estimated_data_size: 0,
            truncated: false
        }]
    );
    assert!(!last.more_available());
}

// MS-ASWBXML code pages and local tokens used in the Search fixtures.
type Tag = (u8, u8);
const SEARCH: Tag = (15, 0x05);
const STORE: Tag = (15, 0x07);
const NAME: Tag = (15, 0x08);
const QUERY: Tag = (15, 0x09);
const OPTIONS: Tag = (15, 0x0a);
const RANGE: Tag = (15, 0x0b);
const STATUS: Tag = (15, 0x0c);
const RESPONSE: Tag = (15, 0x0d);
const RESULT: Tag = (15, 0x0e);
const PROPERTIES: Tag = (15, 0x0f);
const TOTAL: Tag = (15, 0x10);
const EQUAL_TO: Tag = (15, 0x11);
const VALUE: Tag = (15, 0x12);
const AND: Tag = (15, 0x17);
const OR: Tag = (15, 0x18);
const FREE_TEXT: Tag = (15, 0x19);
const LONG_ID: Tag = (15, 0x1b);
const CLASS: Tag = (0, 0x10);
const COLLECTION_ID: Tag = (0, 0x12);
const SUBJECT: Tag = (2, 0x14);
const GAL_NAME: Tag = (16, 0x05);
const GAL_EMAIL: Tag = (16, 0x0f);
const LINK_ID: Tag = (19, 0x05);
const DOCUMENT_NAME: Tag = (19, 0x06);

fn element((page, tag): Tag, children: Vec<Node<'_>>) -> Node<'_> {
    Node::Element(Element {
        page,
        tag,
        children,
    })
}

fn field(tag: Tag, value: &str) -> Node<'_> {
    element(tag, vec![Node::Text(value)])
}

fn search_wire(table: &str, store: &str, query: Node<'_>, range: &str) -> Vec<u8> {
    let fields = vec![
        field(NAME, store),
        element(QUERY, vec![query]),
        element(OPTIONS, vec![field(RANGE, range)]),
    ];
    let wire = wbxml::encode(&Document {
        string_table: table,
        root: Element {
            page: SEARCH.0,
            tag: SEARCH.1,
            children: vec![element(STORE, fields)],
        },
    })
    .unwrap();
    post("Search", &wire, EasCommand::Search);
    wire
}

// Each fixture asks for a page with at most one visible match.
fn assert_page<'a>(bytes: &[u8], result: Vec<Node<'a>>, range: Option<&'a str>, total: &'a str) {
    let doc = wbxml::decode(bytes).unwrap();
    let mut store = vec![field(STATUS, "1"), element(RESULT, result)];
    if let Some(range) = range {
        store.push(field(RANGE, range));
    }
    store.push(field(TOTAL, total));
    assert_eq!(doc.string_table, "");
    assert_eq!(
        Node::Element(doc.root),
        element(
            SEARCH,
            vec![
                field(STATUS, "1"),
                element(RESPONSE, vec![element(STORE, store)])
            ]
        )
    );
}

#[test]
fn mailbox_search_counts_only_owned_rows_even_on_a_page_past_the_end() {
    use search::MailboxQuery::{And, CollectionId, Email, FreeText};

    let query = element(
        AND,
        vec![
            field(CLASS, "Email"),
            field(COLLECTION_ID, "inbox"),
            field(FREE_TEXT, "review"),
        ],
    );
    let wire = search_wire("", "Mailbox", query, "1-99");
    let request = search::decode_scoped(&wire, SCOPE, None).unwrap();
    assert_eq!(
        request.query(),
        &Query::Mailbox {
            scope: SCOPE,
            expression: And(vec![Email, CollectionId("inbox"), FreeText("review")]),
        }
    );
    assert_eq!(request.range(), search::SearchRange { start: 1, end: 99 });
    let first = search::MailboxEntry {
        scope: SCOPE,
        collection_id: "inbox",
        long_id: "item-1",
        subject: "First review",
    };
    let rows = [
        search::MailboxEntry {
            scope: MailboxScope {
                tenant_id: 51,
                ..SCOPE
            },
            subject: "\0",
            ..first
        },
        first,
        search::MailboxEntry {
            scope: MailboxScope {
                mailbox_id: 52,
                ..SCOPE
            },
            subject: "\0",
            ..first
        },
        search::MailboxEntry {
            long_id: "item-2",
            subject: "Review & sign",
            ..first
        },
    ];
    let empty = request
        .encode_response(Matches::Mailbox(&rows[..3]))
        .unwrap();
    assert_page(&empty, vec![], None, "1");
    let page = request.encode_response(Matches::Mailbox(&rows)).unwrap();
    assert_page(
        &page,
        vec![
            field(CLASS, "Email"),
            field(LONG_ID, "item-2"),
            field(COLLECTION_ID, "inbox"),
            element(PROPERTIES, vec![field(SUBJECT, "Review & sign")]),
        ],
        Some("1-1"),
        "2",
    );
}

#[test]
fn directory_search_counts_visible_rows_across_the_first_window_boundary() {
    let grant = search::GalScope {
        tenant_id: SCOPE.tenant_id,
        abp_id: 31,
    };
    let wire = search_wire("", "GAL", Node::Text("Lee"), "99-99");
    assert_eq!(
        search::decode_scoped(&wire, SCOPE, None),
        Err(search::Error::InvalidScope)
    );
    let request = search::decode_scoped(&wire, SCOPE, Some(grant)).unwrap();
    let entry = search::GalEntry {
        tenant_id: grant.tenant_id,
        abp_id: grant.abp_id,
        hidden: false,
        display_name: "Lee",
        email_address: "lee@example.org",
    };
    let mut rows = vec![entry; 99];
    rows.extend([
        search::GalEntry {
            hidden: true,
            ..entry
        },
        search::GalEntry {
            abp_id: 32,
            ..entry
        },
        search::GalEntry {
            tenant_id: 33,
            ..entry
        },
        search::GalEntry {
            display_name: "Lee Chen",
            email_address: "chen@example.org",
            ..entry
        },
        entry,
    ]);
    let page = request.encode_response(Matches::Gal(&rows)).unwrap();
    assert_page(
        &page,
        vec![element(
            PROPERTIES,
            vec![
                field(GAL_NAME, "Lee Chen"),
                field(GAL_EMAIL, "chen@example.org"),
            ],
        )],
        Some("99-99"),
        "101",
    );
    let crossing = search_wire("", "GAL", Node::Text("Lee"), "99-100");
    assert_eq!(
        search::decode(&crossing, Some(grant)).unwrap().range(),
        search::SearchRange {
            start: 99,
            end: 100
        }
    );
    let over = search_wire("", "GAL", Node::Text("Lee"), "100-200");
    assert_eq!(
        search::decode(&over, Some(grant)),
        Err(search::Error::InvalidRange)
    );
}

#[test]
fn document_search_requires_separate_scope_and_exact_link_equality() {
    let link = "https://example.org/review";
    let query = element(EQUAL_TO, vec![element(LINK_ID, vec![]), field(VALUE, link)]);
    let wire = search_wire("", "DocumentLibrary", query, "0-1");
    assert_eq!(
        search::decode_scoped(&wire, SCOPE, None),
        Err(search::Error::InvalidScope)
    );
    let request = search::decode_document(&wire, SCOPE).unwrap();
    assert_eq!(
        request.query(),
        &Query::DocumentLibrary {
            scope: SCOPE,
            link_id: link
        }
    );
    assert_eq!(
        request.encode_response(Matches::Mailbox(&[])),
        Err(search::Error::InvalidResults)
    );
    let entry = search::DocumentEntry {
        scope: SCOPE,
        link_id: link,
        display_name: "Review",
    };
    let rows = [
        search::DocumentEntry {
            link_id: "https://example.org/Review",
            ..entry
        },
        search::DocumentEntry {
            scope: MailboxScope {
                mailbox_id: 52,
                ..SCOPE
            },
            ..entry
        },
        entry,
    ];
    let page = request
        .encode_response(Matches::DocumentLibrary(&rows))
        .unwrap();
    assert_page(
        &page,
        vec![element(
            PROPERTIES,
            vec![field(LINK_ID, link), field(DOCUMENT_NAME, "Review")],
        )],
        Some("0-0"),
        "1",
    );
}

#[test]
fn mailbox_query_charges_each_resolved_table_suffix_in_every_branch() {
    // The first byte is deliberately outside the referenced string. Each
    // occurrence of its suffix contributes 32 UTF-8 bytes and one term.
    let term = "é".repeat(16);
    let reference = element(FREE_TEXT, vec![Node::TableString(1)]);
    let query = element(
        AND,
        vec![
            element(OR, vec![reference.clone(); 16]),
            element(OR, vec![reference; 16]),
        ],
    );
    let wire = search_wire(&format!("!{term}\0"), "Mailbox", query.clone(), "0-0");
    let request = search::decode_scoped(&wire, SCOPE, None).unwrap();
    let branch = search::MailboxQuery::Or(vec![search::MailboxQuery::FreeText(&term); 16]);
    assert_eq!(
        request.query(),
        &Query::Mailbox {
            scope: SCOPE,
            expression: search::MailboxQuery::And(vec![branch.clone(), branch]),
        }
    );
    for (suffix, error) in [
        (format!("{term}x"), search::Error::QueryTooLarge),
        ("a b".to_owned(), search::Error::QueryTooLarge),
        ("review*".to_owned(), search::Error::InvalidQuery),
    ] {
        let wire = search_wire(&format!("!{suffix}\0"), "Mailbox", query.clone(), "0-0");
        assert_eq!(search::decode_scoped(&wire, SCOPE, None), Err(error));
    }
}

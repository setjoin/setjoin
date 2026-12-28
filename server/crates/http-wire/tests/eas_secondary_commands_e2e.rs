//! ActiveSync secondary commands from gateway admission through the wire APIs.

use setjoin_http_wire::exchange_gateway_dispatch_codec::{
    dispatch, Binding, EasCommand, Error as GatewayError, Grant, Operation, Request, Service,
};
use setjoin_http_wire::wbxml::{self, Element, Node};
use setjoin_http_wire::{
    eas_attachment_fetch as fetch, eas_meeting_response as meeting,
    eas_oof_and_settings as settings, eas_policy as policy, eas_provision as provision,
    eas_search as search, eas_smart_reply_mime as smart, eas_sync as sync, ews_oof_settings as ews,
};

const AUTH: Binding = Binding {
    tenant_id: 7,
    company_id: 9,
    actor_id: 11,
    mailbox_id: 17,
    generation: 3,
};
const OWNER: smart::Owner = smart::Owner {
    tenant_id: AUTH.tenant_id,
    user_id: AUTH.actor_id,
    mailbox_id: AUTH.mailbox_id,
};
const LIVE: Grant<'static> = Grant {
    binding: AUTH,
    revoked: false,
    service: Service::Eas {
        device_id: "Phone7",
    },
};

// Independent WBXML fixtures. Fetch switches to AirSyncBase for FileReference.
const GET_OOF: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x49\x47\x53\x03TEXT\0\x01\x01\x01\x01";
const SEARCH: &[u8] = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03GAL\0\x01\x49\x03Lee\0\x01\
    \x4a\x4b\x030-0\0\x01\x01\x01\x01";
const FETCH: &[u8] = b"\x03\x01\x6a\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\
    \0\x11\x51\x03part-7\0\x01\0\x14\x48\x49\x032-5\0\x01\x01\x01\x01";
const ANSWER: &[u8] = b"\x03\x01\x6a\0\0\x08\x47\x49\x46\x03inbox\0\x01\
    \x48\x033:21\0\x01\x4c\x032\0\x01\x01\x01";

fn route(
    command: &str,
    body: &[u8],
    grant: Option<Grant<'static>>,
) -> Result<Operation<'static>, GatewayError> {
    let query = format!("Cmd={command}&DeviceId=Phone7");
    dispatch(
        Request {
            method: "POST",
            path: "/Microsoft-Server-ActiveSync",
            query: Some(&query),
            body,
        },
        AUTH,
        grant,
    )
}

#[test]
fn secondary_posts_require_live_device_binding_and_one_matching_document() {
    let fixtures = [
        ("Settings", EasCommand::Settings, GET_OOF),
        ("Search", EasCommand::Search, SEARCH),
        ("ItemOperations", EasCommand::ItemOperations, FETCH),
        ("MeetingResponse", EasCommand::MeetingResponse, ANSWER),
    ];
    for (name, command, body) in fixtures {
        assert_eq!(route(name, body, Some(LIVE)), Ok(Operation::Eas(command)));
        for grant in [
            None,
            Some(Grant {
                revoked: true,
                ..LIVE
            }),
            Some(Grant {
                binding: Binding {
                    generation: AUTH.generation + 1,
                    ..AUTH
                },
                ..LIVE
            }),
            Some(Grant {
                service: Service::Eas {
                    device_id: "Phone8",
                },
                ..LIVE
            }),
        ] {
            assert_eq!(
                route(name, body, grant),
                Err(GatewayError::Denied),
                "{name}"
            );
        }
        for (other, _, bytes) in fixtures {
            if other != name {
                assert_eq!(
                    route(name, bytes, Some(LIVE)),
                    Err(GatewayError::InvalidRequest)
                );
            }
        }
        let doubled = [body, body].concat();
        for malformed in [&body[..body.len() - 1], doubled.as_slice()] {
            assert_eq!(
                route(name, malformed, Some(LIVE)),
                Err(GatewayError::InvalidRequest)
            );
        }
    }
}

fn children<'d, 'a>(node: &'d Node<'a>, page: u8, tag: u8) -> &'d [Node<'a>] {
    let Node::Element(element) = node else {
        panic!("expected element")
    };
    assert_eq!((element.page, element.tag), (page, tag));
    &element.children
}

fn scalar<'a>(node: &Node<'a>, page: u8, tag: u8) -> &'a str {
    let [Node::Text(value)] = children(node, page, tag) else {
        panic!("expected text")
    };
    value
}

const CLIENT: policy::Software<'static> = policy::Software {
    id: "client",
    version: "1",
};
const DEVICE: policy::DeviceState<'static> = policy::DeviceState {
    pin: Some(policy::PinEvidence {
        length: 6,
        simple: false,
        alphanumeric: false,
        character_groups: 1,
        age_days: 1,
    }),
    failed_attempts: Some(0),
    encrypted: Some(true),
    inactivity_lock_seconds: Some(300),
    os: CLIENT,
    app: CLIENT,
};

fn provisioned() -> (provision::Provisioner<'static>, provision::PolicyKey) {
    const RULE: policy::VersionRule<'static> = policy::VersionRule {
        id: CLIENT.id,
        minimum: policy::Version([1, 0, 0, 0]),
        allowed_versions: None,
    };
    let mut state = provision::Provisioner::new(policy::DevicePolicy {
        provision: policy::ProvisionDoc {
            min_pin_length: 6,
            allow_simple_pin: false,
            alphanumeric_min_groups: None,
            pin_expiration_days: 90,
            max_failed_attempts: 8,
            require_device_encryption: true,
            max_inactivity_seconds: 300,
        },
        operating_systems: &[RULE],
        applications: &[RULE],
    })
    .unwrap();
    let offer = state
        .handle(provision::Request::RequestPolicy, &DEVICE)
        .unwrap();
    let provision::Response::PolicyOffer(temp, _) = offer else {
        panic!("missing offer")
    };
    let ack = provision::Request::AckPolicy(temp, provision::PolicyStatus::Applied);
    let provision::Response::Provisioned(key) = state.handle(ack, &DEVICE).unwrap() else {
        panic!("missing final key")
    };
    (state, key)
}

#[test]
fn oof_get_round_trips_to_set_without_widening_the_external_audience() {
    let (mut state, key) = provisioned();
    let get = settings::decode_request(GET_OOF, &mut state, key, &DEVICE).unwrap();
    assert_eq!(
        get.operation(),
        settings::Operation::Get(settings::BodyType::Text)
    );
    let stored = ews::OofSettings {
        state: ews::OofState::Enabled,
        duration: None,
        external_audience: ews::ExternalAudience::Known,
        internal_reply: Some(ews::Reply {
            language: None,
            message: "Team only",
        }),
        external_reply: Some(ews::Reply {
            language: None,
            message: "Away",
        }),
    };
    let bytes = get
        .encode_get_response(&mut state, &DEVICE, settings::GetResponse::Text(stored))
        .unwrap();
    let mut doc = wbxml::decode(&bytes).unwrap();
    assert_eq!((doc.root.page, doc.root.tag), (18, 5));
    let [status, oof] = doc.root.children.as_slice() else {
        panic!("expected Settings status and Oof")
    };
    assert_eq!(scalar(status, 18, 6), "1");
    let [status, result] = children(oof, 18, 9) else {
        panic!("expected Oof status and Get")
    };
    assert_eq!(scalar(status, 18, 6), "1");

    // Simulate a client saving the returned fields unchanged under a new tenant policy.
    let fields = children(result, 18, 7).to_vec();
    doc.root.children = vec![Node::Element(Element {
        page: 18,
        tag: 9,
        children: vec![Node::Element(Element {
            page: 18,
            tag: 8,
            children: fields,
        })],
    })];
    let set = wbxml::encode(&doc).unwrap();
    assert_eq!(
        settings::decode_request(&set, &mut state, key, &DEVICE),
        Err(settings::Error::ExternalReplyDenied)
    );
    let request = settings::decode_request_with_policy(
        &set,
        &mut state,
        key,
        &DEVICE,
        ews::ExternalAudience::Known,
    )
    .unwrap();
    let settings::Operation::Set(value) = request.operation() else {
        panic!("expected Oof Set")
    };
    assert_eq!(value.state, stored.state);
    assert_eq!(value.external_audience(), Ok(ews::ExternalAudience::Known));
    assert_eq!(
        value.internal.unwrap().reply,
        Some(settings::Reply::Text("Team only"))
    );
    assert_eq!(
        value.external_known.unwrap().reply,
        Some(settings::Reply::Text("Away"))
    );
    assert_eq!(
        value.external_unknown,
        Some(settings::Message {
            enabled: false,
            reply: None
        })
    );
    state.request_wipe();
    assert_eq!(
        request.encode_set_response(&mut state, &DEVICE),
        Err(settings::Error::Provision(provision::Error::WipePending))
    );
}

#[test]
fn settings_check_policy_before_size_and_refuse_ambiguous_sections() {
    let (mut state, key) = provisioned();
    let oversized = vec![0; settings::MAX_SETTINGS_BYTES + 1];
    assert_eq!(
        settings::decode_request(&oversized, &mut state, provision::PolicyKey(0), &DEVICE),
        Err(settings::Error::Provision(
            provision::Error::InvalidPolicyKey
        ))
    );
    assert_eq!(
        settings::decode_request(&oversized, &mut state, key, &DEVICE),
        Err(settings::Error::TooLarge)
    );
    let mut doc = wbxml::decode(GET_OOF).unwrap();
    doc.root.children.extend_from_within(..);
    let duplicate = wbxml::encode(&doc).unwrap();
    assert_eq!(
        route("Settings", &duplicate, Some(LIVE)),
        Ok(Operation::Eas(EasCommand::Settings))
    );
    assert_eq!(
        settings::decode_request(&duplicate, &mut state, key, &DEVICE),
        Err(settings::Error::Malformed)
    );
}

const VIEWER: search::GalScope = search::GalScope {
    tenant_id: AUTH.tenant_id,
    abp_id: 5,
};

#[test]
fn search_applies_directory_visibility_before_paging_and_counting() {
    let scope = search::MailboxScope {
        tenant_id: AUTH.tenant_id,
        mailbox_id: AUTH.mailbox_id,
    };
    let foreign = search::GalScope {
        tenant_id: AUTH.tenant_id + 1,
        ..VIEWER
    };
    for grant in [None, Some(foreign)] {
        assert_eq!(
            search::decode_scoped(SEARCH, scope, grant),
            Err(search::Error::InvalidScope)
        );
    }
    let request = search::decode_scoped(SEARCH, scope, Some(VIEWER)).unwrap();
    assert_eq!(
        request.query(),
        &search::Query::Gal {
            scope: VIEWER,
            text: "Lee"
        }
    );
    assert_eq!(request.range(), search::SearchRange { start: 0, end: 0 });
    let visible = search::GalEntry {
        tenant_id: VIEWER.tenant_id,
        abp_id: VIEWER.abp_id,
        hidden: false,
        display_name: "Lee",
        email_address: "lee@example.org",
    };
    let excluded = search::GalEntry {
        display_name: "Excluded",
        ..visible
    };
    let rows = [
        search::GalEntry {
            tenant_id: foreign.tenant_id,
            ..excluded
        },
        search::GalEntry {
            abp_id: VIEWER.abp_id + 1,
            ..excluded
        },
        search::GalEntry {
            hidden: true,
            ..excluded
        },
        visible,
        search::GalEntry {
            display_name: "Lee B",
            email_address: "lee-b@example.org",
            ..visible
        },
    ];
    let bytes = request
        .encode_response(search::Matches::Gal(&rows))
        .unwrap();
    let doc = wbxml::decode(&bytes).unwrap();
    assert_eq!((doc.root.page, doc.root.tag), (15, 5));
    let [status, response] = doc.root.children.as_slice() else {
        panic!("missing Search response")
    };
    assert_eq!(scalar(status, 15, 12), "1");
    let [store] = children(response, 15, 13) else {
        panic!("expected one store")
    };
    let [status, result, range, total] = children(store, 15, 7) else {
        panic!("expected one result")
    };
    assert_eq!(scalar(status, 15, 12), "1");
    assert_eq!(scalar(range, 15, 11), "0-0");
    assert_eq!(scalar(total, 15, 16), "2");
    let [properties] = children(result, 15, 14) else {
        panic!("missing properties")
    };
    let [name, email] = children(properties, 15, 15) else {
        panic!("missing directory fields")
    };
    assert_eq!(scalar(name, 16, 5), visible.display_name);
    assert_eq!(scalar(email, 16, 15), visible.email_address);
}

// Pad only the unused string table so the command stays valid on both sides
// of the byte limit. An 8 KiB table length needs one extra header byte.
fn padded(body: &[u8], size: usize) -> Vec<u8> {
    let mut doc = wbxml::decode(body).unwrap();
    let table = "\0".repeat(size - body.len() - 1);
    doc.string_table = &table;
    let bytes = wbxml::encode(&doc).unwrap();
    assert_eq!(bytes.len(), size);
    bytes
}

#[test]
fn search_and_fetch_charge_the_entire_wbxml_document() {
    let search_limit = padded(SEARCH, search::MAX_REQUEST_BYTES);
    assert_eq!(
        search::decode(&search_limit, Some(VIEWER)).unwrap(),
        search::decode(SEARCH, Some(VIEWER)).unwrap()
    );
    let large_search = padded(SEARCH, search::MAX_REQUEST_BYTES + 1);
    assert_eq!(
        search::decode(&large_search, Some(VIEWER)),
        Err(search::Error::RequestTooLarge)
    );

    let fetch_limit = padded(FETCH, fetch::MAX_REQUEST_BYTES);
    assert_eq!(
        fetch::decode_item_operations(&fetch_limit).unwrap(),
        fetch::decode_item_operations(FETCH).unwrap()
    );
    let large_fetch = padded(FETCH, fetch::MAX_REQUEST_BYTES + 1);
    assert_eq!(
        fetch::decode_item_operations(&large_fetch),
        Err(fetch::Error::RequestTooLarge)
    );
}

#[test]
fn ranged_fetch_rechecks_device_grant_and_transfer_cap_on_retry() {
    let request = fetch::decode_item_operations(FETCH).unwrap();
    let legacy = fetch::FetchRequest::get_attachment("part-7", Some("bytes=2-5")).unwrap();
    assert_eq!(request, legacy);

    let mut device = sync::DeviceState::default();
    let sync::ProvisionResponse::PolicyOffer(temp) =
        device.provision(sync::Provision::RequestPolicy).unwrap()
    else {
        panic!("missing offer")
    };
    let sync::ProvisionResponse::Provisioned(key) =
        device.provision(sync::Provision::AckPolicy(temp)).unwrap()
    else {
        panic!("missing final key")
    };
    assert_eq!(
        request.plan_for(&device, temp, OWNER, 4, |_, _| panic!("premature lookup")),
        Err(fetch::Error::Sync(sync::Error::InvalidPolicyKey))
    );

    let grant = fetch::SharedGrant {
        grantee: OWNER,
        can_read_attachments: true,
        revoked: false,
    };
    let plan = |limit, current| {
        request.plan_for(&device, key, OWNER, limit, |actor, reference| {
            assert_eq!((actor, reference), (OWNER, "part-7"));
            Some(fetch::ResolvedAttachment {
                tenant_id: AUTH.tenant_id,
                access: fetch::MailboxAccess::Shared { grant: current },
                attachment: fetch::Attachment {
                    mailbox_id: AUTH.mailbox_id,
                    file_reference: "part-7",
                    size_bytes: 6,
                    mime_type: "text/plain",
                    prefix: b"abcdef",
                    zip: None,
                },
            })
        })
    };
    assert_eq!(plan(3, Some(grant)), Err(fetch::Error::TransferTooLarge));
    assert_eq!(
        plan(4, Some(grant)),
        Ok(fetch::FetchPlan {
            offset: 2,
            length: 4,
            total: 6,
            ranged: true,
            content_type: "text/plain",
            content_disposition: "attachment",
            x_content_type_options: "nosniff",
        })
    );
    for denied in [
        None,
        Some(fetch::SharedGrant {
            revoked: true,
            ..grant
        }),
        Some(fetch::SharedGrant {
            grantee: smart::Owner {
                user_id: OWNER.user_id + 1,
                ..OWNER
            },
            ..grant
        }),
    ] {
        assert_eq!(plan(4, denied), Err(fetch::Error::AccessDenied));
    }
    device.request_wipe().unwrap();
    assert_eq!(
        legacy.plan_for(&device, key, OWNER, 4, |_, _| panic!("lookup during wipe")),
        Err(fetch::Error::Sync(sync::Error::DeviceBlocked(
            sync::RemoteWipe::Pending
        )))
    );
}

#[test]
fn well_framed_commands_still_reject_invalid_ranges_and_references() {
    let search = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03GAL\0\x01\x49\x03Lee\0\x01\
        \x4a\x4b\x030-100\0\x01\x01\x01\x01";
    assert_eq!(
        route("Search", search, Some(LIVE)),
        Ok(Operation::Eas(EasCommand::Search))
    );
    assert_eq!(
        search::decode(search, Some(VIEWER)),
        Err(search::Error::InvalidRange)
    );
    let invalid = b"\x03\x01\x6a\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\
        \0\x11\x51\x03part/7\0\x01\x01\x01";
    assert_eq!(
        route("ItemOperations", invalid, Some(LIVE)),
        Ok(Operation::Eas(EasCommand::ItemOperations))
    );
    assert_eq!(
        fetch::decode_item_operations(invalid),
        Err(fetch::Error::InvalidReference)
    );
    let range = format!("0-{}", fetch::MAX_TRANSFER_BYTES);
    assert_eq!(
        fetch::FetchRequest::item_operations("part-7", Some(&range)),
        Err(fetch::Error::TransferTooLarge)
    );
    assert_eq!(
        fetch::FetchRequest::get_attachment("part-7", Some(&format!("bytes={range}"))),
        Err(fetch::Error::TransferTooLarge)
    );
}

#[test]
fn meeting_answer_requires_the_pending_attendee_copy() {
    use meeting::{Error, InvitationState, UserResponse};

    // The wire API accepts decoded fields. Read them from the same routed fixture.
    let doc = wbxml::decode(ANSWER).unwrap();
    let [request] = doc.root.children.as_slice() else {
        panic!("expected one request")
    };
    let [folder, id, response] = children(request, 8, 9) else {
        panic!("missing answer fields")
    };
    let mut answer = meeting::MeetingResponse {
        collection_id: scalar(folder, 8, 6),
        request_id: scalar(id, 8, 8),
        user_response: scalar(response, 8, 12).parse().unwrap(),
        proposed_start_ms: None,
        proposed_end_ms: None,
    };
    let mut invitation = meeting::Invitation {
        owner: OWNER,
        collection_id: "inbox",
        request_id: "3:21",
        state: InvitationState::Pending,
    };
    let decision = answer.validate_for(OWNER, &invitation).unwrap();
    assert_eq!(decision, UserResponse::Tentative);
    invitation.state = InvitationState::Answered(decision);
    assert_eq!(
        answer.validate_for(OWNER, &invitation),
        Err(Error::InvalidTransition)
    );
    let other = smart::Owner {
        mailbox_id: OWNER.mailbox_id + 1,
        ..OWNER
    };
    assert_eq!(
        answer.validate_for(other, &invitation),
        Err(Error::AccessDenied)
    );

    answer.proposed_end_ms = Some(1);
    assert_eq!(answer.validate(), Err(Error::InvalidProposedTime));
    answer.proposed_end_ms = None;
    answer.user_response = 4;
    assert_eq!(answer.validate(), Err(Error::InvalidUserResponse));
    answer.user_response = 2;
    let oversized = "a".repeat(meeting::MAX_ID_BYTES + 1);
    answer.request_id = &oversized;
    assert_eq!(answer.validate(), Err(Error::InvalidRequestId));
}

#[test]
fn smart_reply_checks_source_ownership_and_mime_before_quoting() {
    let (mut state, key) = provisioned();
    let mailbox = smart::AuthenticatedMailbox {
        owner: OWNER,
        sender: "sender@example.org",
    };
    let source = meeting::Source {
        folder_id: "inbox",
        item_id: "3:21",
    };
    let original = smart::SourceMessage {
        owner: OWNER,
        source,
        text: Some("Original"),
        attachments: Some(&[]),
    };
    let reply = meeting::MailEnvelope {
        command: meeting::MailCommand::SmartReply,
        client_id: "Reply-7",
        save_in_sent_items: true,
        replace_mime: false,
        source: Some(source),
        mime: b"To: lee@example.org\r\nSubject: Re: plans\r\n\r\nThanks",
    };
    let mut compose = |snapshot, envelope| {
        smart::compose(&mut state, &DEVICE, key, mailbox, Some(snapshot), envelope)
    };
    let foreign = smart::SourceMessage {
        owner: smart::Owner {
            tenant_id: OWNER.tenant_id + 1,
            ..OWNER
        },
        ..original
    };
    assert_eq!(
        compose(foreign, reply).err(),
        Some(smart::Error::SourceDenied)
    );
    let malformed = meeting::MailEnvelope {
        mime: b"To: lee@example.org\r\nSubject: plans\r\nBcc: late@example.org\r\n\r\nThanks",
        ..reply
    };
    assert_eq!(
        compose(original, malformed).err(),
        Some(smart::Error::Envelope(meeting::Error::InvalidHeader))
    );
    let mail = compose(original, reply).unwrap();
    assert_eq!(mail.client_id.as_str(), reply.client_id);
    assert_eq!(mail.recipients, ["lee@example.org"]);
    assert!(mail.mime.ends_with("Thanks\r\n\r\n> Original\r\n"));
}

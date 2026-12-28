//! ActiveSync wire scenarios using independent WBXML requests and trusted snapshots.

use setjoin_http_wire::eas_activesync_air_filter::{
    self as air, Body, Change, PlannedChange, SyncOptions, UtcDateTime,
};
use setjoin_http_wire::eas_meeting_response::{
    self as meeting, Invitation, InvitationState, MailCommand, MailEnvelope, MeetingResponse,
    Source, UserResponse,
};
use setjoin_http_wire::eas_policy::{
    DevicePolicy, DeviceState, Disposition, PinEvidence, ProvisionDoc, Reason, Software,
    SoftwareKind, Version, VersionRule,
};
use setjoin_http_wire::eas_provision::{
    self as provision, PartnershipState, PolicyKey, PolicyStatus, Provisioner, Request, Response,
};
use setjoin_http_wire::eas_smart_reply_mime::{
    self as smart, AuthenticatedMailbox, Owner, SourceMessage,
};
use setjoin_http_wire::exchange_gateway_dispatch_codec::{self as gateway, EasCommand};
use setjoin_http_wire::wbxml::{self, Document, Node};

const BINDING: gateway::Binding = gateway::Binding {
    tenant_id: 2,
    company_id: 3,
    actor_id: 5,
    mailbox_id: 7,
    generation: 11,
};
const MAILBOX: AuthenticatedMailbox<'static> = AuthenticatedMailbox {
    owner: Owner {
        tenant_id: BINDING.tenant_id,
        user_id: BINDING.actor_id,
        mailbox_id: BINDING.mailbox_id,
    },
    sender: "author@example.org",
};

fn post<'a>(name: &str, command: EasCommand, body: &'a [u8]) -> Document<'a> {
    let query = format!("Cmd={name}&DeviceId=Mobile1");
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
            device_id: "Mobile1",
        },
    };
    assert_eq!(
        gateway::dispatch(request, BINDING, Some(grant)),
        Ok(gateway::Operation::Eas(command))
    );
    wbxml::decode(body).unwrap()
}

// Extract only the known fixture shapes. The host owns field decoding.
fn children<'d, 'a>(node: &'d Node<'a>, page: u8, tag: u8) -> &'d [Node<'a>] {
    let Node::Element(element) = node else {
        panic!("expected an element")
    };
    assert_eq!((element.page, element.tag), (page, tag));
    &element.children
}

fn scalar<'a>(node: &Node<'a>, page: u8, tag: u8) -> &'a str {
    let &[Node::Text(value)] = children(node, page, tag) else {
        panic!("expected inline text")
    };
    value
}

fn sync_options(fields: &[u8]) -> Result<SyncOptions, air::Error> {
    // Sync / Collections / Collection with a string table entry for FilterType.
    let prefix = b"\x03\x01\x6a\x025\0\x45\x5c\x4f\x4b\x0317\0\x01\x52\x03sent\0\x01";
    let bytes = [prefix.as_slice(), fields, b"\x01\x01\x01"].concat();
    let doc = post("Sync", EasCommand::Sync, &bytes);
    let [collections] = doc.root.children.as_slice() else {
        panic!("expected Collections")
    };
    let [collection] = children(collections, 0, 0x1c) else {
        panic!("expected one Collection")
    };
    let [key, id, options @ ..] = children(collection, 0, 0x0f) else {
        panic!("missing Sync scope")
    };
    assert_eq!(scalar(key, 0, 0x0b), "17");
    assert_eq!(scalar(id, 0, 0x12), "sent");
    SyncOptions::from_wbxml(&doc, options)
}

#[test]
fn sync_filters_before_paging_and_retries_the_deferred_mime_intact() {
    // WindowSize 2, one month via STR_T, client wins, S/MIME only.
    // AirSyncBase requests MIME with a four-byte truncation limit.
    let options = sync_options(
        b"\x55\x032\0\x01\x57\x58\x83\0\x01\x5b\x030\0\x01\x62\x031\0\x01\
          \0\x11\x45\x46\x034\0\x01\x47\x034\0\x01\x01\x01",
    )
    .unwrap();
    let now = UtcDateTime::new(2024, 3, 31, 500).unwrap();
    let cutoff = UtcDateTime::new(2024, 2, 29, 500).unwrap();
    assert_eq!(options.filter_type.cutoff(now), Some(cutoff));
    let item = Change {
        received_at: now,
        client_changed: false,
        text: "ab€",
        mime: Some(b"\xff\0ab"),
        is_smime: false,
    };
    let changes = [
        Change {
            received_at: UtcDateTime::new(2024, 2, 29, 499).unwrap(),
            ..item
        },
        Change {
            received_at: cutoff,
            ..item
        },
        Change {
            client_changed: true,
            ..item
        },
        Change {
            is_smime: true,
            ..item
        },
        Change { text: "", ..item },
        Change { text: "y", ..item },
        Change {
            received_at: UtcDateTime::new(2024, 3, 31, 501).unwrap(),
            ..item
        },
    ];
    // Five bytes cannot fit both the UTF-8 prefix and the opaque body.
    let first = air::plan_sync(&changes, options, now, 5).unwrap();
    assert_eq!(
        first.changes,
        [PlannedChange {
            index: 1,
            body: Body::PlainText("ab"),
            estimated_data_size: 5,
            truncated: true,
        }]
    );
    let marker = first.more_available_element().unwrap();
    assert_eq!(
        (marker.page, marker.tag, marker.children.len()),
        (0, 0x14, 0)
    );
    let cursor = first.next_cursor.unwrap();
    assert_eq!(cursor.offset(), 3);
    let second = cursor.page().unwrap();
    assert_eq!(second.changes, cursor.page().unwrap().changes);
    assert_eq!(
        second.changes,
        [
            PlannedChange {
                index: 3,
                body: Body::Mime(b"\xff\0ab"),
                estimated_data_size: 4,
                truncated: false,
            },
            PlannedChange {
                index: 4,
                body: Body::PlainText(""),
                estimated_data_size: 0,
                truncated: false,
            },
        ]
    );
    // One byte remains, but the empty body consumed the second window slot.
    let last = second.next_cursor.unwrap().page().unwrap();
    assert_eq!(
        last.changes,
        [PlannedChange {
            index: 5,
            body: Body::PlainText("y"),
            estimated_data_size: 1,
            truncated: false,
        }]
    );
    assert_eq!(last.more_available_element(), None);
}

#[test]
fn well_framed_sync_cannot_silently_relax_invalid_options() {
    use air::Error::*;
    let cases: &[(&[u8], air::Error)] = &[
        (b"\x55\x03513\0\x01", InvalidWindowSize),
        (b"\x57\x58\x038\0\x01\x01", InvalidFilterType),
        (b"\x57\x5b\x032\0\x01\x01", InvalidConflict),
        (b"\x57\x62\x033\0\x01\x01", InvalidMimeSupport),
        (b"\x57\x58\x83\0\x01\x58\x030\0\x01\x01", MalformedOptions),
        (b"\x57\0\x11\x58\x031\0\x01\x01", MalformedOptions),
    ];
    for &(fields, error) in cases {
        assert_eq!(sync_options(fields), Err(error), "{fields:?}");
    }
}

const POLICY: DevicePolicy<'static> = DevicePolicy {
    provision: ProvisionDoc {
        min_pin_length: 6,
        allow_simple_pin: false,
        alphanumeric_min_groups: Some(2),
        pin_expiration_days: 90,
        max_failed_attempts: 5,
        require_device_encryption: true,
        max_inactivity_seconds: 120,
    },
    operating_systems: &[VersionRule {
        id: "MobileOS",
        minimum: Version([4, 9, 0, 0]),
        allowed_versions: None,
    }],
    applications: &[VersionRule {
        id: "Mail",
        minimum: Version([2, 0, 0, 0]),
        allowed_versions: Some(&[Version([2, 1, 0, 0])]),
    }],
};
const DEVICE: DeviceState<'static> = DeviceState {
    pin: Some(PinEvidence {
        length: 6,
        simple: false,
        alphanumeric: true,
        character_groups: 2,
        age_days: 89,
    }),
    failed_attempts: Some(4),
    encrypted: Some(true),
    inactivity_lock_seconds: Some(120),
    os: Software {
        id: "MobileOS",
        version: "4.10",
    },
    app: Software {
        id: "Mail",
        version: "2.1.0",
    },
};

fn exchange(state: &mut Provisioner<'_>, request: Request) -> Response {
    let bytes = request.encode().unwrap();
    let decoded = Request::decode(&bytes).unwrap();
    assert_eq!(decoded, request);
    let response = state.handle(decoded, &DEVICE).unwrap();
    Response::decode(&response.encode().unwrap()).unwrap()
}

fn activate(state: &mut Provisioner<'_>) -> PolicyKey {
    let Response::PolicyOffer(temporary, doc) = exchange(state, Request::RequestPolicy) else {
        panic!("expected a policy offer")
    };
    assert_eq!(doc, POLICY.provision);
    assert_eq!(
        state.verify(temporary, &DEVICE),
        Err(provision::Error::InvalidPolicyKey)
    );
    let ack = Request::AckPolicy(temporary, PolicyStatus::Applied);
    let Response::Provisioned(key) = exchange(state, ack) else {
        panic!("expected a final policy key")
    };
    assert_ne!(key, temporary);
    key
}

#[test]
fn changing_a_meeting_answer_requires_a_new_pending_request() {
    let doc = post(
        "MeetingResponse",
        EasCommand::MeetingResponse,
        b"\x03\x01\x6a\0\0\x08\x47\x49\x46\x03inbox\0\x01\
          \x48\x037:14\0\x01\x4c\x031\0\x01\x01\x01",
    );
    let [request] = doc.root.children.as_slice() else {
        panic!("expected one meeting request")
    };
    let [collection, id, code] = children(request, 8, 9) else {
        panic!("missing meeting fields")
    };
    let accept = MeetingResponse {
        collection_id: scalar(collection, 8, 6),
        request_id: scalar(id, 8, 8),
        user_response: scalar(code, 8, 12).parse().unwrap(),
        proposed_start_ms: None,
        proposed_end_ms: None,
    };
    let mut invitation = Invitation {
        owner: MAILBOX.owner,
        collection_id: "inbox",
        request_id: "7:14",
        state: InvitationState::Pending,
    };
    let answer = accept.validate_for(MAILBOX.owner, &invitation).unwrap();
    assert_eq!(answer, UserResponse::Accept);
    invitation.state = InvitationState::Answered(answer);
    let decline = MeetingResponse {
        user_response: 3,
        ..accept
    };
    assert_eq!(
        decline.validate_for(MAILBOX.owner, &invitation),
        Err(meeting::Error::InvalidTransition)
    );
    let other = Owner {
        user_id: 9,
        ..MAILBOX.owner
    };
    assert_eq!(
        decline.validate_for(other, &invitation),
        Err(meeting::Error::AccessDenied)
    );

    invitation.request_id = "7:15";
    invitation.state = InvitationState::Pending;
    assert_eq!(
        decline.validate_for(MAILBOX.owner, &invitation),
        Err(meeting::Error::AccessDenied)
    );
    let current = MeetingResponse {
        request_id: "7:15",
        ..decline
    };
    assert_eq!(
        current.validate_for(MAILBOX.owner, &invitation),
        Ok(UserResponse::Decline)
    );
    let proposal = |user_response, proposed_start_ms, proposed_end_ms| {
        MeetingResponse {
            user_response,
            proposed_start_ms,
            proposed_end_ms,
            ..current
        }
        .validate_for(MAILBOX.owner, &invitation)
    };
    let invalid = Err(meeting::Error::InvalidProposedTime);
    assert_eq!(proposal(2, Some(0), Some(1)), Ok(UserResponse::Tentative));
    assert_eq!(proposal(1, Some(0), Some(1)), invalid);
    assert_eq!(proposal(3, Some(0), Some(1)), invalid);
    assert_eq!(proposal(2, Some(0), None), invalid);
    assert_eq!(proposal(2, None, Some(1)), invalid);
    assert_eq!(proposal(2, Some(1), Some(1)), invalid);
    assert_eq!(proposal(2, Some(1), Some(0)), invalid);
}

const ORIGINAL: SourceMessage<'static> = SourceMessage {
    owner: MAILBOX.owner,
    source: Source {
        folder_id: "inbox",
        item_id: "7:18",
    },
    text: Some("Review\r\n\r\nFrom: body text"),
    attachments: Some(&["Content-Type: text/plain\r\n\r\nattachment"]),
};

fn reply() -> MailEnvelope<'static> {
    // ComposeMail page 21, ClientId, SaveInSentItems, Source and 99 OPAQUE octets.
    let doc = post(
        "SmartReply",
        EasCommand::SmartReply,
        b"\x03\x01\x6a\0\0\x15\x47\x51\x03Reply-A\0\x01\x08\
          \x4b\x4c\x03inbox\0\x01\x4d\x037:18\0\x01\x01\x50\xc3\x63\
          To: team@example.org\r\nCc: lead@example.org\r\nBcc: archive@example.org\r\n\
          Subject: Re: review\r\n\r\nAgreed\x01\x01",
    );
    let [client, save, source, body] = doc.root.children.as_slice() else {
        panic!("missing reply fields")
    };
    let [folder, item] = children(source, 21, 0x0b) else {
        panic!("missing source identifiers")
    };
    let &[Node::Opaque(mime)] = children(body, 21, 0x10) else {
        panic!("expected opaque MIME")
    };
    assert!(children(save, 21, 8).is_empty());
    MailEnvelope {
        command: MailCommand::SmartReply,
        client_id: scalar(client, 21, 0x11),
        save_in_sent_items: true,
        replace_mime: false,
        source: Some(Source {
            folder_id: scalar(folder, 21, 0x0c),
            item_id: scalar(item, 21, 0x0d),
        }),
        mime,
    }
}

#[test]
fn smart_reply_keeps_blind_recipients_out_of_sent_items_sync() {
    let mut state = Provisioner::new(POLICY).unwrap();
    let key = activate(&mut state);
    let request = reply();
    let mail = smart::compose(&mut state, &DEVICE, key, MAILBOX, Some(ORIGINAL), request).unwrap();
    assert!(mail.save_in_sent_items);
    assert_eq!(mail.client_id.as_str(), "Reply-A");
    assert_eq!(mail.sender, MAILBOX.sender);
    assert_eq!(
        mail.recipients,
        [
            "team@example.org",
            "lead@example.org",
            "archive@example.org",
        ]
    );

    let now = UtcDateTime::new(2025, 1, 1, 0).unwrap();
    let sent = [Change {
        received_at: now,
        client_changed: false,
        text: "Agreed",
        mime: Some(mail.mime.as_bytes()),
        is_smime: false,
    }];
    let options = sync_options(b"\x57\x62\x032\0\x01\x01").unwrap();
    let page = air::plan_sync(&sent, options, now, 1024).unwrap();
    let expected = b"From: author@example.org\r\nTo: team@example.org\r\nCc: lead@example.org\r\n\
                     Subject: Re: review\r\nMIME-Version: 1.0\r\n\
                     Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n\
                     Agreed\r\n\r\n> Review\r\n> \r\n> From: body text\r\n";
    assert_eq!(
        page.changes,
        [PlannedChange {
            index: 0,
            body: Body::Mime(expected),
            estimated_data_size: expected.len() as u32,
            truncated: false,
        }]
    );
}

#[test]
fn replacement_requires_the_same_source_and_explicit_authenticated_sender() {
    let mut state = Provisioner::new(POLICY).unwrap();
    let key = activate(&mut state);
    let request = reply();
    let mut compose = |source, mime: &'static [u8]| {
        let request = MailEnvelope {
            replace_mime: true,
            mime,
            ..request
        };
        smart::compose(&mut state, &DEVICE, key, MAILBOX, Some(source), request)
    };
    let metadata = SourceMessage {
        text: None,
        attachments: None,
        ..ORIGINAL
    };
    let complete = b"From: author@example.org\r\nTo: team@example.org\r\n\r\nUpdated";
    let stale = SourceMessage {
        source: Source {
            item_id: "7:19",
            ..ORIGINAL.source
        },
        ..metadata
    };
    assert_eq!(
        compose(stale, complete).err(),
        Some(smart::Error::SourceDenied)
    );
    assert_eq!(
        compose(metadata, request.mime).err(),
        Some(smart::Error::InvalidReplacement)
    );
    let spoofed = b"From: other@example.org\r\nTo: team@example.org\r\n\r\nUpdated";
    assert_eq!(
        compose(metadata, spoofed).err(),
        Some(smart::Error::InvalidSender)
    );
    let replaced = compose(metadata, complete).unwrap();
    assert_eq!(
        replaced.mime.split_once("\r\n\r\n").unwrap().1,
        "Updated\r\n"
    );
    assert_eq!(compose(ORIGINAL, complete).unwrap().mime, replaced.mime);
}

#[test]
fn live_policy_violations_revoke_reply_access_until_reprovisioned() {
    let mut state = Provisioner::new(POLICY).unwrap();
    let mut key = activate(&mut state);
    let request = reply();
    for (device, reason, disposition, denied) in [
        (
            DeviceState {
                inactivity_lock_seconds: Some(121),
                ..DEVICE
            },
            Reason::LockTimeoutTooLong,
            Disposition::Quarantine,
            PartnershipState::Quarantined,
        ),
        (
            DeviceState {
                app: Software {
                    version: "2.2",
                    ..DEVICE.app
                },
                ..DEVICE
            },
            Reason::VersionNotAllowed(SoftwareKind::App),
            Disposition::Block,
            PartnershipState::Blocked,
        ),
    ] {
        let decision = POLICY.evaluate(&device);
        assert_eq!(decision.disposition, disposition);
        assert_eq!(decision.reasons, [reason]);
        for evidence in [device, DEVICE] {
            assert_eq!(
                smart::compose(&mut state, &evidence, key, MAILBOX, Some(ORIGINAL), request).err(),
                Some(smart::Error::Provision(provision::Error::Denied))
            );
            assert_eq!(state.partnership_state(), denied);
        }
        state.replace_policy(POLICY).unwrap();
        let old = key;
        key = activate(&mut state);
        assert_eq!(
            smart::compose(&mut state, &DEVICE, old, MAILBOX, Some(ORIGINAL), request).err(),
            Some(smart::Error::Provision(provision::Error::InvalidPolicyKey))
        );
        smart::compose(&mut state, &DEVICE, key, MAILBOX, Some(ORIGINAL), request).unwrap();
    }
}

#[test]
fn retry_limit_preempts_missing_source_and_wipe_receipt_keeps_replies_closed() {
    let mut state = Provisioner::new(POLICY).unwrap();
    let key = activate(&mut state);
    let failed = DeviceState {
        failed_attempts: Some(5),
        encrypted: None,
        ..DEVICE
    };
    let decision = POLICY.evaluate(&failed);
    assert_eq!(decision.disposition, Disposition::RemoteWipe);
    assert_eq!(
        decision.reasons,
        [
            Reason::FailedAttemptsLimitReached,
            Reason::EncryptionUnknown,
        ]
    );
    let request = reply();
    assert_eq!(
        smart::compose(&mut state, &failed, key, MAILBOX, None, request).err(),
        Some(smart::Error::Provision(provision::Error::WipePending))
    );
    assert_eq!(
        exchange(&mut state, Request::RequestPolicy),
        Response::RemoteWipe
    );
    assert_eq!(
        exchange(&mut state, Request::AckRemoteWipe { success: true }),
        Response::WipeAcked
    );
    assert_eq!(
        state.partnership_state(),
        PartnershipState::WipeAcknowledged
    );
    assert_eq!(
        smart::compose(&mut state, &DEVICE, key, MAILBOX, Some(ORIGINAL), request).err(),
        Some(smart::Error::Provision(provision::Error::WipeAcked))
    );
}

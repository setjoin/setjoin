//! ActiveSync exchanges from gateway dispatch through a serialized partnership.

use setjoin_http_wire::eas_folder_sync::{self as folder, Folder};
use setjoin_http_wire::eas_policy::{
    DevicePolicy, DeviceState, Partnership, PinEvidence, ProvisionDoc, Software, Version,
    VersionRule,
};
use setjoin_http_wire::eas_provision::{
    parse_policy_key, Error as ProvisionError, PartnershipState, PolicyStatus, Request, Response,
};
use setjoin_http_wire::eas_session_engine::{Access, Error, Phase, Session};
use setjoin_http_wire::eas_sync::{
    Error as SyncError, PolicyKey, SyncKey, SyncWindow, MAX_WINDOW_SIZE,
};
use setjoin_http_wire::eas_wbxml_vectors::{
    self as wire, negotiate_version, request_version, validate_frame, Frame, ProtocolVersion,
    FOLDER_SYNC, SYNC,
};
use setjoin_http_wire::exchange_gateway_dispatch_codec::{self as gateway, EasCommand, Operation};
use setjoin_http_wire::wbxml;

const PHONE: Partnership<'static> = Partnership {
    tenant_id: 1,
    mailbox_id: 2,
    device_id: "Phone7",
};
const OS: VersionRule<'static> = VersionRule {
    id: "mobile",
    minimum: Version([1, 0, 0, 0]),
    allowed_versions: None,
};
const APP: VersionRule<'static> = VersionRule {
    id: "MailSet",
    ..OS
};
const POLICY: DevicePolicy<'static> = DevicePolicy {
    provision: ProvisionDoc {
        min_pin_length: 6,
        allow_simple_pin: false,
        alphanumeric_min_groups: Some(2),
        pin_expiration_days: 90,
        max_failed_attempts: 6,
        require_device_encryption: true,
        max_inactivity_seconds: 300,
    },
    operating_systems: &[OS],
    applications: &[APP],
};
const DEVICE: DeviceState<'static> = DeviceState {
    pin: Some(PinEvidence {
        length: 8,
        simple: false,
        alphanumeric: true,
        character_groups: 3,
        age_days: 1,
    }),
    failed_attempts: Some(0),
    encrypted: Some(true),
    inactivity_lock_seconds: Some(60),
    os: Software {
        id: OS.id,
        version: "2",
    },
    app: Software {
        id: APP.id,
        version: "1",
    },
};
const ACCESS: Access<'static> = Access {
    partnership: PHONE,
    policy_version: 1,
    evidence: &DEVICE,
    key: None,
};
const INBOX: Folder<'static> = Folder {
    server_id: "inbox",
    parent_id: "0",
    display_name: "Inbox",
    folder_type: 2,
};
const ZERO: SyncKey = SyncKey(0);

fn route(cmd: Option<&str>, body: &[u8]) -> Result<Operation<'static>, gateway::Error> {
    let binding = gateway::Binding {
        tenant_id: PHONE.tenant_id,
        company_id: 3,
        mailbox_id: PHONE.mailbox_id,
        actor_id: 4,
        generation: 1,
    };
    let query = cmd.map(|name| format!("Cmd={name}&DeviceId={}&DeviceType=Phone", PHONE.device_id));
    gateway::dispatch(
        gateway::Request {
            method: if cmd.is_some() { "POST" } else { "OPTIONS" },
            path: "/Microsoft-Server-ActiveSync",
            query: query.as_deref(),
            body,
        },
        binding,
        Some(gateway::Grant {
            binding,
            revoked: false,
            service: gateway::Service::Eas {
                device_id: PHONE.device_id,
            },
        }),
    )
}

#[test]
fn options_sets_the_post_floor_and_dispatch_checks_the_command_page() {
    use ProtocolVersion::{V14_1, V16_1};

    assert_eq!(route(None, &[]), Ok(Operation::Eas(EasCommand::Options)));
    let version = negotiate_version("14.0, 16.1,\t14.1,16.0", V14_1).unwrap();
    assert_eq!(version, V16_1);
    assert_eq!(request_version(&["16.1"], version), Ok(version));
    assert_eq!(
        request_version(&["16.0"], version),
        Err(wire::Error::Downgrade)
    );
    assert_eq!(
        request_version(&["16.1", "16.1"], version),
        Err(wire::Error::InvalidVersion)
    );
    assert_eq!(
        negotiate_version("16.1,17.0", V14_1),
        Err(wire::Error::InvalidVersion)
    );

    // Provision and Sync share token 5 on different code pages.
    let policy = Request::RequestPolicy.encode().unwrap();
    assert_eq!(
        route(Some("Provision"), &policy),
        Ok(Operation::Eas(EasCommand::Provision))
    );
    assert_eq!(
        route(Some("Sync"), &policy),
        Err(gateway::Error::InvalidRequest)
    );
    assert_eq!(validate_frame(&policy, SYNC), Err(wire::Error::WrongRoot));
    let truncated = &policy[..policy.len() - 1];
    assert_eq!(
        route(Some("Provision"), truncated),
        Err(gateway::Error::InvalidRequest)
    );
    assert_eq!(
        Request::decode(truncated),
        Err(ProvisionError::Wire(wbxml::Error::Truncated))
    );

    // A matching root alone does not guarantee an unambiguous cursor.
    let duplicate = b"\x03\x01\x6a\0\0\x07\x56\x52\x030\0\x01\x52\x031\0\x01\x01";
    assert_eq!(
        route(Some("FolderSync"), duplicate),
        Ok(Operation::Eas(EasCommand::FolderSync))
    );
    assert_eq!(
        validate_frame(duplicate, FOLDER_SYNC),
        Err(wire::Error::DuplicateSyncKey)
    );
    assert_eq!(
        folder::Request::decode(duplicate),
        Err(folder::Error::Malformed)
    );
    let padded = b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x0301\0\x01\x52\x03inbox\0\x01\x01\x01\x01";
    assert_eq!(
        validate_frame(padded, SYNC),
        Err(wire::Error::InvalidSyncKey)
    );
}

fn provision(
    session: &mut Session<'_>,
    access: Access<'_>,
    request: Request,
) -> Result<Response, Error> {
    let body = request.encode().unwrap();
    assert_eq!(
        route(Some("Provision"), &body),
        Ok(Operation::Eas(EasCommand::Provision))
    );
    assert!(matches!(
        validate_frame(&body, (14, 5)),
        Ok(Frame::Other(_))
    ));
    let decoded = Request::decode(&body).unwrap();
    assert_eq!(decoded, request);
    let response = session.provision(decoded, access)?;
    let reply = Response::decode(&response.encode().unwrap()).unwrap();
    assert_eq!(reply, response);
    Ok(reply)
}

fn offer(session: &mut Session<'_>, access: Access<'_>) -> PolicyKey {
    let reply = provision(session, access, Request::RequestPolicy).unwrap();
    let Response::PolicyOffer(key, doc) = reply else {
        panic!("expected a policy offer, got {reply:?}");
    };
    assert_eq!(doc, POLICY.provision);
    assert_eq!(session.phase(), Phase::AwaitingPolicyAck);
    assert_eq!(
        provision(session, access, Request::RequestPolicy),
        Ok(reply)
    );
    key
}

fn activate<'a>(session: &mut Session<'_>, access: Access<'a>, temporary: PolicyKey) -> Access<'a> {
    let ack = Request::AckPolicy(temporary, PolicyStatus::Applied);
    let Response::Provisioned(key) = provision(session, access, ack).unwrap() else {
        panic!("missing final PolicyKey");
    };
    assert_ne!(key, temporary);
    assert_eq!(session.phase(), Phase::FolderSyncRequired);
    let header = parse_policy_key(&key.0.to_string()).unwrap();
    assert_eq!(header, key);
    Access {
        key: Some(header),
        ..access
    }
}

fn folders(
    session: &mut Session<'_>,
    access: Access<'_>,
    key: SyncKey,
    snapshot: &[Folder<'_>],
) -> Result<(SyncKey, Vec<u8>), Error> {
    let request = folder::Request {
        sync_key: key,
        command: folder::Command::FolderSync,
    };
    let body = request.encode().unwrap();
    assert_eq!(
        route(Some("FolderSync"), &body),
        Ok(Operation::Eas(EasCommand::FolderSync))
    );
    let decoded = folder::Request::decode(&body).unwrap();
    assert_eq!(decoded, request);
    assert_eq!(
        validate_frame(&body, FOLDER_SYNC),
        Ok(Frame::FolderSync {
            sync_key: decoded.sync_key
        })
    );
    session.folder_sync(access, decoded.sync_key, snapshot)
}

fn sync(
    session: &mut Session<'_>,
    access: Access<'_>,
    id: &str,
    key: SyncKey,
    size: u32,
) -> Result<SyncWindow, Error> {
    // AirSync / Collections / Collection, with inline decimal fields.
    let body = format!(
        "\x03\x01\x6a\0\x45\x5c\x4f\x4b\x03{}\0\x01\x52\x03{id}\0\x01\
         \x55\x03{size}\0\x01\x01\x01\x01",
        key.0
    );
    assert_eq!(
        route(Some("Sync"), body.as_bytes()),
        Ok(Operation::Eas(EasCommand::Sync))
    );
    let Frame::Sync {
        collection_id,
        sync_key,
        window_size,
    } = validate_frame(body.as_bytes(), SYNC).unwrap()
    else {
        panic!("expected an AirSync collection");
    };
    assert_eq!(
        (collection_id, sync_key, window_size),
        (id, key, size.min(MAX_WINDOW_SIZE))
    );
    session.sync(access, collection_id, sync_key, window_size)
}

fn ready() -> (Session<'static>, Access<'static>, SyncKey) {
    let mut session = Session::new(PHONE, 1, POLICY).unwrap();
    let temporary = offer(&mut session, ACCESS);
    let active = activate(&mut session, ACCESS, temporary);
    let (hierarchy, reply) = folders(&mut session, active, ZERO, &[INBOX]).unwrap();
    assert_eq!(hierarchy, SyncKey(1));
    // Status 1, SyncKey 1, one Add with the server's complete Inbox record.
    assert_eq!(
        reply,
        b"\x03\x01\x6a\0\0\x07\x56\x4c\x031\0\x01\x52\x031\0\x01\
          \x4e\x57\x031\0\x01\x4f\x48\x03inbox\0\x01\x49\x030\0\x01\
          \x47\x03Inbox\0\x01\x4a\x032\0\x01\x01\x01\x01"
    );
    assert_eq!(session.phase(), Phase::Ready);
    (session, active, hierarchy)
}

#[test]
fn only_the_current_final_policy_key_unlocks_a_fresh_hierarchy() {
    let mut session = Session::new(PHONE, 1, POLICY).unwrap();
    let missing = folders(&mut session, ACCESS, ZERO, &[INBOX]).unwrap_err();
    assert_eq!(missing, Error::NeedsProvision);
    assert_eq!(missing.http_status(), Some(449));
    for invalid in ["0", "01", "4294967296"] {
        assert_eq!(
            parse_policy_key(invalid),
            Err(ProvisionError::InvalidPolicyKey)
        );
    }
    let temporary = offer(&mut session, ACCESS);
    let pending = Access {
        key: Some(temporary),
        ..ACCESS
    };
    assert_eq!(folders(&mut session, pending, ZERO, &[INBOX]), Err(missing));
    let active = activate(&mut session, ACCESS, temporary);
    let replay = Request::AckPolicy(temporary, PolicyStatus::Applied);
    assert_eq!(
        provision(&mut session, ACCESS, replay),
        Err(Error::Provision(ProvisionError::InvalidPolicyKey))
    );
    assert_eq!(folders(&mut session, pending, ZERO, &[INBOX]), Err(missing));
    assert_eq!(
        sync(&mut session, active, "inbox", ZERO, 1),
        Err(Error::FolderSyncRequired)
    );
    let (first, _) = folders(&mut session, active, ZERO, &[INBOX]).unwrap();
    let old = sync(&mut session, active, "inbox", ZERO, 1).unwrap();

    session.replace_policy(2, POLICY).unwrap();
    let current = Access {
        policy_version: 2,
        ..ACCESS
    };
    let new_offer = offer(&mut session, current);
    assert_ne!(new_offer, temporary);
    assert_eq!(
        provision(&mut session, current, replay),
        Err(Error::Provision(ProvisionError::InvalidPolicyKey))
    );
    let renewed = activate(&mut session, current, new_offer);
    assert_ne!(renewed.key, active.key);
    for stale in [
        Access {
            policy_version: 1,
            ..renewed
        },
        Access {
            key: active.key,
            ..renewed
        },
    ] {
        assert_eq!(folders(&mut session, stale, ZERO, &[INBOX]), Err(missing));
    }
    assert_eq!(
        folders(&mut session, renewed, first, &[INBOX]),
        Err(Error::Folder(folder::Error::InvalidSyncKey))
    );
    let (next, _) = folders(&mut session, renewed, ZERO, &[INBOX]).unwrap();
    assert_eq!(next.0, old.sync_key.0 + 1);
    assert_eq!(
        sync(&mut session, renewed, "inbox", old.sync_key, 1),
        Err(Error::Sync(SyncError::InvalidSyncKey))
    );
    assert_eq!(
        sync(&mut session, renewed, "inbox", ZERO, 1)
            .unwrap()
            .sync_key
            .0,
        next.0 + 1
    );
}

#[test]
fn folder_add_ids_work_verbatim_in_initial_sync_and_bad_pages_consume_no_keys() {
    // MS-ASCMD FolderSync ServerId becomes the Sync CollectionId. Exercise
    // the actual collection reader with case-sensitive, byte-counted IDs.
    let mut session = Session::new(PHONE, 1, POLICY).unwrap();
    let temporary = offer(&mut session, ACCESS);
    let active = activate(&mut session, ACCESS, temporary);
    let id255 = format!("A{}", "é".repeat(127));
    let id256 = format!("{id255}B");
    let id257 = format!("{id256}C");
    fn row(server_id: &str) -> Folder<'_> {
        Folder {
            server_id,
            display_name: "A B",
            folder_type: 12,
            ..INBOX
        }
    }
    for id in ["A B", "A\u{00a0}B", "A\u{2003}B", " A", "A ", &id257] {
        assert_eq!(
            folders(&mut session, active, ZERO, &[INBOX, row(id)]),
            Err(Error::Folder(folder::Error::InvalidId)),
            "{id:?}"
        );
        assert_eq!(session.phase(), Phase::FolderSyncRequired);
    }
    let ids = ["AB", "ab", &id255, &id256];
    let snapshot = ids.map(row);
    let (key, bytes) = folders(&mut session, active, ZERO, &snapshot).unwrap();
    assert_eq!(key, SyncKey(1));
    let doc = wbxml::decode(&bytes).unwrap();
    let [_, _, wbxml::Node::Element(changes)] = doc.root.children.as_slice() else {
        panic!("missing FolderSync Changes");
    };
    assert_eq!(changes.children.len(), 1 + ids.len());
    for (index, id) in ids.into_iter().enumerate() {
        let wbxml::Node::Element(add) = &changes.children[index + 1] else {
            panic!("missing Add");
        };
        assert_eq!((add.page, add.tag), (7, 0x0f));
        let wbxml::Node::Element(field) = &add.children[0] else {
            panic!("missing ServerId");
        };
        assert_eq!((field.page, field.tag), (7, 0x08));
        assert_eq!(field.children, [wbxml::Node::Text(id)]);
        let window = sync(&mut session, active, id, ZERO, 1).unwrap();
        assert_eq!(window.sync_key, SyncKey(2 + index as u64));
    }
    // A late invalid Add cannot remove siblings or replace their cursors.
    assert_eq!(
        folders(&mut session, active, key, &[INBOX, row("A B")]),
        Err(Error::Folder(folder::Error::InvalidId))
    );
    assert_eq!(
        sync(&mut session, active, "ab", SyncKey(3), 1)
            .unwrap()
            .sync_key,
        SyncKey(6)
    );
    let (next, _) = folders(&mut session, active, key, &snapshot).unwrap();
    assert_eq!(next, SyncKey(7));
}

#[test]
fn hierarchy_deltas_and_collection_conflicts_share_one_monotonic_issuer() {
    let (mut session, active, first) = ready();
    let inbox = sync(&mut session, active, "inbox", ZERO, 999).unwrap();
    assert_eq!(
        inbox,
        SyncWindow {
            sync_key: SyncKey(2),
            window_size: MAX_WINDOW_SIZE
        }
    );
    let Error::Folder(reason) = folders(&mut session, active, inbox.sync_key, &[]).unwrap_err()
    else {
        panic!("expected a hierarchy conflict");
    };
    assert_eq!(reason, folder::Error::InvalidSyncKey);
    assert_eq!(reason.status(), 9);
    let rejected = folder::Request {
        sync_key: inbox.sync_key,
        command: folder::Command::FolderSync,
    };
    assert_eq!(
        rejected.encode_error(reason).unwrap(),
        b"\x03\x01\x6a\0\0\x07\x56\x4c\x039\0\x01\x52\x030\0\x01\x01"
    );

    let projects = Folder {
        server_id: "p",
        parent_id: "inbox",
        display_name: "Projects",
        folder_type: 12,
    };
    let (second, delta) = folders(&mut session, active, first, &[INBOX, projects]).unwrap();
    assert_eq!(second, SyncKey(3));
    assert_eq!(
        delta,
        b"\x03\x01\x6a\0\0\x07\x56\x4c\x031\0\x01\x52\x033\0\x01\
          \x4e\x57\x031\0\x01\x4f\x48\x03p\0\x01\x49\x03inbox\0\x01\
          \x47\x03Projects\0\x01\x4a\x0312\0\x01\x01\x01\x01"
    );
    // A delayed snapshot must not roll back membership or consume a key.
    assert_eq!(
        folders(&mut session, active, first, &[INBOX]),
        Err(Error::Folder(folder::Error::InvalidSyncKey))
    );
    let sibling = sync(&mut session, active, "p", ZERO, 10).unwrap();
    assert_eq!(sibling.sync_key, SyncKey(4));
    let resumed = sync(&mut session, active, "inbox", inbox.sync_key, 25).unwrap();
    assert_eq!(
        resumed,
        SyncWindow {
            sync_key: SyncKey(5),
            window_size: 25
        }
    );
    for wrong in [ZERO, inbox.sync_key, sibling.sync_key, second] {
        let Error::Sync(conflict) = sync(&mut session, active, "inbox", wrong, 25).unwrap_err()
        else {
            panic!("expected a collection conflict for {wrong:?}");
        };
        assert_eq!(conflict, SyncError::InvalidSyncKey);
        assert_eq!(conflict.status(), Some(3));
    }
    let (third, deletion) = folders(&mut session, active, second, &[INBOX]).unwrap();
    assert_eq!(third, SyncKey(6));
    assert_eq!(
        deletion,
        b"\x03\x01\x6a\0\0\x07\x56\x4c\x031\0\x01\x52\x036\0\x01\
          \x4e\x57\x031\0\x01\x50\x48\x03p\0\x01\x01\x01\x01"
    );
    assert_eq!(
        sync(&mut session, active, "p", sibling.sync_key, 10),
        Err(Error::Sync(SyncError::InvalidCollection))
    );
    folders(&mut session, active, third, &[INBOX, projects]).unwrap();
    assert_eq!(
        sync(&mut session, active, "p", sibling.sync_key, 10),
        Err(Error::Sync(SyncError::InvalidSyncKey))
    );
    assert_eq!(
        sync(&mut session, active, "p", ZERO, 10).unwrap().sync_key,
        SyncKey(8)
    );
    assert_eq!(
        sync(&mut session, active, "inbox", resumed.sync_key, 25)
            .unwrap()
            .sync_key,
        SyncKey(9)
    );
}

#[test]
fn conflicting_uploads_leave_the_decoded_collection_cursor_available_for_retry() {
    use setjoin_http_wire::eas_sync::{
        ApplicationData, Collection, CollectionClass, DeviceBinding, DeviceState as SyncDevice,
        Provision, ProvisionResponse, SyncAction, SyncCommand, SyncRequest,
    };

    // Bidirectional Sync has its own enrollment and policy issuer.
    let binding = DeviceBinding {
        tenant_id: PHONE.tenant_id,
        mailbox_id: PHONE.mailbox_id,
        device_id: 7,
    };
    let mut last_enrollment = 0;
    let mut device = SyncDevice::enroll(binding, &mut last_enrollment).unwrap();
    let ProvisionResponse::PolicyOffer(temporary) =
        device.provision(Provision::RequestPolicy).unwrap()
    else {
        panic!("expected a policy offer");
    };
    let ProvisionResponse::Provisioned(active) =
        device.provision(Provision::AckPolicy(temporary)).unwrap()
    else {
        panic!("missing final PolicyKey");
    };
    let collection = Collection {
        binding,
        collection_id: INBOX.server_id,
        class: CollectionClass::Mail,
        server_ids: ["item"].into(),
        receipts: Default::default(),
    };

    // The wire profile decodes the initial read. Uploads use typed commands.
    let body = b"\x03\x01\x6a\x06inbox\0\x45\x5c\x4f\x4b\x030\0\x01\x52\x83\0\x01\x01\x01\x01";
    assert_eq!(
        route(Some("Sync"), body),
        Ok(Operation::Eas(EasCommand::Sync))
    );
    let Frame::Sync {
        collection_id,
        sync_key,
        window_size,
    } = validate_frame(body, SYNC).unwrap()
    else {
        panic!("missing initial collection");
    };
    let initial = SyncRequest {
        collection_id,
        sync_key,
        window_size,
        commands: &[],
    };
    let first = device.sync_commands(active, &collection, initial).unwrap();
    assert!(first.actions.is_empty());
    assert_eq!(first.window.window_size, MAX_WINDOW_SIZE);
    let change = SyncCommand::Change {
        server_id: "item",
        data: ApplicationData::Mail {
            subject: None,
            read: Some(true),
        },
    };
    let conflicting = SyncRequest {
        commands: &[change, SyncCommand::Delete { server_id: "item" }],
        sync_key: first.window.sync_key,
        ..initial
    };
    assert_eq!(
        device.sync_commands(active, &collection, conflicting),
        Err(SyncError::DuplicateCommand)
    );
    let retry = SyncRequest {
        commands: &[change],
        ..conflicting
    };
    let plan = device.sync_commands(active, &collection, retry).unwrap();
    assert_eq!(plan.actions, [SyncAction::Apply(change)]);
    assert_eq!(plan.window.sync_key.0, first.window.sync_key.0 + 1);
    assert_eq!(
        device.sync_commands(active, &collection, retry),
        Err(SyncError::InvalidSyncKey)
    );
}

#[test]
fn retry_limit_preempts_policy_ack_even_when_administrative_wipe_is_ineligible() {
    let mut session = Session::new(PHONE, 1, POLICY).unwrap();
    let temporary = offer(&mut session, ACCESS);
    assert_eq!(
        session.request_wipe(),
        Err(Error::Provision(ProvisionError::InvalidTransition))
    );
    let locked = DeviceState {
        failed_attempts: Some(POLICY.provision.max_failed_attempts),
        ..DEVICE
    };
    let ack = Request::AckPolicy(temporary, PolicyStatus::Applied);
    assert_eq!(
        provision(
            &mut session,
            Access {
                evidence: &locked,
                ..ACCESS
            },
            ack
        ),
        Ok(Response::RemoteWipe)
    );
    assert_eq!(session.phase(), Phase::WipePending);
    assert_eq!(
        provision(&mut session, ACCESS, ack),
        Ok(Response::RemoteWipe)
    );
    assert_eq!(
        folders(&mut session, ACCESS, ZERO, &[INBOX]),
        Err(Error::Provision(ProvisionError::WipePending))
    );
}

#[test]
fn wipe_refusal_reissues_the_directive_and_acknowledgement_never_restores_access() {
    let (mut session, active, hierarchy) = ready();
    let cursor = sync(&mut session, active, "inbox", ZERO, 10)
        .unwrap()
        .sync_key;
    let ack = Request::AckRemoteWipe { success: true };
    assert_eq!(
        provision(&mut session, ACCESS, ack),
        Err(Error::Provision(ProvisionError::UnexpectedWipeAck))
    );
    session.request_wipe().unwrap();
    let pending = Error::Provision(ProvisionError::WipePending);
    assert_eq!(
        sync(&mut session, active, "inbox", cursor, 10),
        Err(pending)
    );
    assert_eq!(
        folders(&mut session, active, hierarchy, &[INBOX]),
        Err(pending)
    );
    assert_eq!(session.replace_policy(2, POLICY), Err(pending));

    // The device must receive the directive before it can acknowledge it.
    for request in [
        ack,
        Request::AckRemoteWipe { success: false },
        Request::RequestPolicy,
    ] {
        assert_eq!(
            provision(&mut session, ACCESS, request),
            Ok(Response::RemoteWipe)
        );
        assert_eq!(session.phase(), Phase::WipePending);
        assert_eq!(
            session.complete_wipe(),
            Err(Error::Sync(SyncError::InvalidWipeTransition))
        );
    }
    assert_eq!(
        provision(&mut session, ACCESS, ack),
        Ok(Response::WipeAcked)
    );
    let closed = Error::Provision(ProvisionError::WipeAcked);
    for state in [PartnershipState::WipeAcknowledged, PartnershipState::Wiped] {
        assert_eq!(session.state(), state);
        assert_eq!(sync(&mut session, active, "inbox", cursor, 10), Err(closed));
        assert_eq!(folders(&mut session, active, ZERO, &[INBOX]), Err(closed));
        assert_eq!(
            provision(&mut session, ACCESS, Request::RequestPolicy),
            Err(closed)
        );
        assert_eq!(session.replace_policy(2, POLICY), Err(closed));
        assert_eq!(
            session.request_wipe(),
            Err(Error::Provision(ProvisionError::InvalidTransition))
        );
        if state == PartnershipState::WipeAcknowledged {
            session.complete_wipe().unwrap();
        }
    }
}

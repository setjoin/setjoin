//! ActiveSync #1562. Drive the public HTTP adapters with provisioned devices
//! and change live grants at the point where the host crosses an I/O boundary.

use std::cell::Cell;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::{Request, Response, StatusCode};
use setjoin_authz::principals::{DelegatePermission, MailboxAuthority};
use setjoin_contracts::ids::{ActorId, MessageId};
use setjoin_http_adapters::{
    eas_air_filter_adapter as air, eas_attachment_fetch_adapter as fetch,
    eas_command_adapter as command, eas_oof_settings_adapter as oof,
    eas_smart_reply_adapter as smart,
};
use setjoin_http_wire::{
    eas_activesync_air_filter::{Change, UtcDateTime},
    eas_attachment_fetch::{self as attachment, Attachment, FetchPlan, MailboxAccess, SharedGrant},
    eas_folder_sync::Folder,
    eas_meeting_response::{Invitation, InvitationState},
    eas_oof_and_settings::{self as settings, ExternalAudience, Operation},
    eas_policy::{
        DevicePolicy, DeviceState, PinEvidence, ProvisionDoc, Software, Version, VersionRule,
    },
    eas_provision::{self as provision, PolicyKey, PolicyStatus, Provisioner},
    eas_smart_reply_mime::{AuthenticatedMailbox, Owner},
    eas_sync::{self as sync, SyncKey},
    eas_wbxml_vectors::ProtocolVersion,
    ews_oof_settings::{OofSettings, Reply},
    response::Body,
    wbxml,
};
use tokio::sync::watch;

#[path = "eas_secondary_commands_bounds_e2e/meeting_receipts.rs"]
mod meeting_receipts;

const OWNER: Owner = Owner {
    tenant_id: 4,
    user_id: 7,
    mailbox_id: 12,
};
const DELEGATE: Owner = Owner {
    user_id: 9,
    ..OWNER
};
const SOFTWARE: Software<'static> = Software {
    id: "mobile",
    version: "1",
};
const EVIDENCE: DeviceState<'static> = DeviceState {
    pin: Some(PinEvidence {
        length: 6,
        simple: false,
        alphanumeric: false,
        character_groups: 1,
        age_days: 1,
    }),
    failed_attempts: Some(0),
    encrypted: Some(true),
    inactivity_lock_seconds: Some(60),
    os: SOFTWARE,
    app: SOFTWARE,
};

fn provisioned() -> Provisioner<'static> {
    const RULES: &[VersionRule<'static>] = &[VersionRule {
        id: "mobile",
        minimum: Version([1, 0, 0, 0]),
        allowed_versions: None,
    }];
    let mut device = Provisioner::new(DevicePolicy {
        provision: ProvisionDoc {
            min_pin_length: 6,
            allow_simple_pin: false,
            alphanumeric_min_groups: None,
            pin_expiration_days: 90,
            max_failed_attempts: 5,
            require_device_encryption: true,
            max_inactivity_seconds: 300,
        },
        operating_systems: RULES,
        applications: RULES,
    })
    .expect("device policy");
    let offer = device.handle(provision::Request::RequestPolicy, &EVIDENCE);
    assert!(matches!(
        offer,
        Ok(provision::Response::PolicyOffer(PolicyKey(1), _))
    ));
    let ack = provision::Request::AckPolicy(PolicyKey(1), PolicyStatus::Applied);
    assert_eq!(
        device.handle(ack, &EVIDENCE),
        Ok(provision::Response::Provisioned(PolicyKey(2)))
    );
    device
}

const WBXML: &str = "application/vnd.ms-sync.wbxml";

fn post(cmd: &str, bytes: impl Into<Bytes>) -> Request<Full<Bytes>> {
    Request::post(format!("/Microsoft-Server-ActiveSync?Cmd={cmd}"))
        .header("ms-asprotocolversion", "16.1")
        .header("x-ms-policykey", "2")
        .header("content-type", WBXML)
        .body(Full::new(bytes.into()))
        .expect("ActiveSync POST")
}

async fn check(response: Response<Body>, expected: StatusCode) -> Bytes {
    assert_eq!(response.status(), expected);
    let (parts, body) = response.into_parts();
    assert_eq!(parts.headers["cache-control"], "no-store");
    let bytes = body.collect().await.expect("response body").to_bytes();
    if !expected.is_success() {
        assert!(bytes.is_empty());
        for header in ["content-type", "content-range", "content-disposition"] {
            assert!(!parts.headers.contains_key(header), "leaked {header}");
        }
    } else if expected == StatusCode::OK && !bytes.is_empty() {
        assert_eq!(parts.headers["content-type"], WBXML);
        wbxml::decode(&bytes).expect("complete WBXML response");
    }
    bytes
}

const SETTINGS: oof::EasOofSettingsAdapter = oof::EasOofSettingsAdapter { enabled: true };

fn owner_grant(revoked: bool) -> oof::MailboxGrant<'static> {
    oof::MailboxGrant {
        grantee: OWNER,
        owner_user_id: Some(ActorId::new(OWNER.user_id).expect("owner")),
        authority: &MailboxAuthority::Owner,
        revoked,
    }
}

#[tokio::test]
async fn settings_get_rechecks_access_before_disclosing_the_stored_reply() {
    const GET: &[u8] = b"\x03\x01\x6a\0\0\x12\x45\x49\x47\x53\x03TEXT\0\x01\x01\x01\x01";
    let mut device = provisioned();
    let revoked = Cell::new(false);
    for (revoke_on_read, expected, checks, reads) in [
        (false, StatusCode::OK, 2, 1),
        (true, StatusCode::FORBIDDEN, 2, 1),
        (false, StatusCode::FORBIDDEN, 1, 0),
    ] {
        let mut grants = 0;
        let mut loads = 0;
        let response = SETTINGS
            .handle_scoped(
                post("Settings", GET),
                Some(oof::Session {
                    provisioner: &mut device,
                    evidence: EVIDENCE,
                }),
                OWNER,
                ExternalAudience::None,
                |actor| {
                    assert_eq!(actor, OWNER);
                    grants += 1;
                    Some(owner_grant(revoked.get()))
                },
                |op, _| {
                    assert_eq!(op, Operation::Get(settings::BodyType::Text));
                    loads += 1;
                    revoked.set(revoke_on_read);
                    Some(oof::Reply::Get(settings::GetResponse::Text(OofSettings {
                        state: settings::OofState::Enabled,
                        duration: None,
                        external_audience: ExternalAudience::None,
                        internal_reply: Some(Reply {
                            language: None,
                            message: "staff only",
                        }),
                        external_reply: None,
                    })))
                },
            )
            .await;
        let body = check(response, expected).await;
        assert_eq!((grants, loads), (checks, reads));
        if expected == StatusCode::OK {
            assert!(body.windows(10).any(|w| w == b"staff only"));
        }
    }
}

#[tokio::test]
async fn settings_charges_html_bytes_before_conversion_and_requires_a_known_commit() {
    // Both bodies fit after markup removal. Only the first fits on the wire.
    let text = format!(
        "{}é",
        "x".repeat(settings::MAX_REPLY_BYTES - "<b>é</b>".len())
    );
    let set = |extra: &str| {
        format!(
            "\x03\x01\x6a\0\0\x12\x45\x49\x48\x4a\x031\0\x01\x4d\x0e\x51\x031\0\x01\
             \x52\x03<b>{text}{extra}</b>\0\x01\x53\x03HTML\0\x01\x01\x01\x01\x01"
        )
    };
    let mut device = provisioned();
    for (request, committed, revoke, expected) in [
        (set(""), true, false, StatusCode::OK),
        (set(""), false, false, StatusCode::SERVICE_UNAVAILABLE),
        (set(""), true, true, StatusCode::FORBIDDEN),
        (set("x"), true, false, StatusCode::PAYLOAD_TOO_LARGE),
        (
            " ".repeat(settings::MAX_SETTINGS_BYTES + 1),
            true,
            false,
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
    ] {
        let executed = Cell::new(false);
        let response = SETTINGS
            .handle_scoped(
                post("Settings", request),
                Some(oof::Session {
                    provisioner: &mut device,
                    evidence: EVIDENCE,
                }),
                OWNER,
                ExternalAudience::None,
                |_| Some(owner_grant(revoke && executed.get())),
                |op, _| {
                    let Operation::Set(set) = op else {
                        panic!("expected OOF Set")
                    };
                    assert_eq!(
                        set.internal.expect("internal reply").reply,
                        Some(settings::Reply::Text(&text))
                    );
                    executed.set(true);
                    committed.then_some(oof::Reply::SetCommitted)
                },
            )
            .await;
        let body = check(response, expected).await;
        assert_eq!(executed.get(), expected != StatusCode::PAYLOAD_TOO_LARGE);
        if expected == StatusCode::OK {
            assert_eq!(
                &body[..],
                b"\x03\x01\x6a\0\0\x12\x45\x46\x031\0\x01\x49\x46\x031\0\x01\x01\x01"
            );
        }
    }
}

fn command_session<'a>(device: &'a mut Provisioner<'static>) -> command::Session<'a, 'static> {
    command::Session {
        provisioner: device,
        evidence: EVIDENCE,
        folder_key: SyncKey(7),
        folders: &[Folder {
            server_id: "in",
            parent_id: "0",
            display_name: "Inbox",
            folder_type: 2,
        }],
        gal_scope: None,
    }
}

#[tokio::test]
async fn meeting_response_cannot_consume_an_invitation_after_revocation_or_owner_change() {
    const ACCEPT: &[u8] = b"\x03\x01\x6a\0\0\x08\x47\x49\x4c\x031\0\x01\
        \x46\x03in\0\x01\x48\x03invite\0\x01\x01\x01";
    let mut device = provisioned();
    let authority = MailboxAuthority::Delegated([DelegatePermission::ManageCalendar].into());
    for (new_owner, revoked, expected) in [
        (OWNER.user_id, false, StatusCode::OK),
        (OWNER.user_id, true, StatusCode::FORBIDDEN),
        (OWNER.user_id + 1, false, StatusCode::FORBIDDEN),
    ] {
        let fetched = Cell::new(false);
        let mut checks = 0;
        let mut consumed = false;
        let response = SETTINGS
            .handle_command(
                post("MeetingResponse", ACCEPT),
                Some((DELEGATE, command_session(&mut device))),
                |grantee| {
                    assert_eq!(grantee, DELEGATE);
                    checks += 1;
                    let user = if fetched.get() {
                        new_owner
                    } else {
                        OWNER.user_id
                    };
                    Some(oof::MailboxGrant {
                        grantee,
                        owner_user_id: Some(ActorId::new(user).expect("attendee")),
                        authority: &authority,
                        revoked: fetched.get() && revoked,
                    })
                },
                |owner, answer| {
                    assert_eq!(owner, OWNER);
                    assert_eq!(
                        (
                            answer.collection_id,
                            answer.request_id,
                            answer.user_response
                        ),
                        ("in", "invite", 1)
                    );
                    fetched.set(true);
                    Some(Invitation {
                        owner,
                        collection_id: "in",
                        request_id: "invite",
                        state: InvitationState::Pending,
                    })
                },
                |owner, op| {
                    assert_eq!(owner, OWNER);
                    assert!(matches!(op, command::Command::MeetingResponse(_)));
                    consumed = true;
                    Some(command::Reply::MeetingResponse {
                        calendar_id: Some("event"),
                    })
                },
            )
            .await;
        let body = check(response, expected).await;
        assert!(fetched.get());
        assert_eq!(checks, 2);
        assert_eq!(consumed, expected == StatusCode::OK);
        if consumed {
            assert!(body.windows(5).any(|w| w == b"event"));
        }
    }
}

#[tokio::test]
async fn send_mail_retry_requires_current_send_as_for_the_same_client_id() {
    use DelegatePermission::{FullAccess, SendAs};

    const MIME: &[u8] = b"To: recipient@example.org\r\n\r\nhello";
    let request = [
        b"\x03\x01\x6a\0\0\x15\x45\x51\x03retry-1\0\x01\x50\xc3".as_slice(),
        &[u8::try_from(MIME.len()).expect("short MIME")],
        MIME,
        b"\x01\x01",
    ]
    .concat();
    let mut device = provisioned();
    for (permission, revoked, expected) in [
        (SendAs, false, StatusCode::OK),
        (SendAs, true, StatusCode::FORBIDDEN),
        (FullAccess, false, StatusCode::FORBIDDEN),
    ] {
        let authority = MailboxAuthority::Delegated([permission].into());
        let mut sent = false;
        let response = SETTINGS
            .handle_command(
                post("SendMail", request.clone()),
                Some((DELEGATE, command_session(&mut device))),
                |grantee| {
                    assert_eq!(grantee, DELEGATE);
                    Some(oof::MailboxGrant {
                        grantee,
                        owner_user_id: None,
                        authority: &authority,
                        revoked,
                    })
                },
                |_, _| panic!("SendMail cannot read invitations"),
                |actor, op| {
                    assert_eq!(actor, DELEGATE);
                    let command::Command::SendMail {
                        client_id, mime, ..
                    } = op
                    else {
                        panic!("expected SendMail")
                    };
                    assert_eq!((client_id.as_str(), mime), ("retry-1", MIME));
                    sent = true;
                    Some(command::Reply::Sent)
                },
            )
            .await;
        assert!(check(response, expected).await.is_empty());
        assert_eq!(sent, expected == StatusCode::OK);
    }
}

const FETCH: fetch::EasAttachmentFetchAdapter = fetch::EasAttachmentFetchAdapter { enabled: true };

fn fetch_device() -> sync::DeviceState {
    let mut device = sync::DeviceState::default();
    assert_eq!(
        device.provision(sync::Provision::RequestPolicy),
        Ok(sync::ProvisionResponse::PolicyOffer(PolicyKey(1)))
    );
    assert_eq!(
        device.provision(sync::Provision::AckPolicy(PolicyKey(1))),
        Ok(sync::ProvisionResponse::Provisioned(PolicyKey(2)))
    );
    device
}

fn legacy(range: &str) -> Request<Full<Bytes>> {
    Request::post("/Microsoft-Server-ActiveSync?Cmd=GetAttachment&AttachmentName=part")
        .header("ms-asprotocolversion", "2.5")
        .header("x-ms-policykey", "2")
        .header("range", format!("bytes={range}"))
        .body(Full::new(Bytes::new()))
        .expect("GetAttachment POST")
}

fn item(range: &str) -> Request<Full<Bytes>> {
    post(
        "ItemOperations",
        format!(
            "\x03\x01\x6a\0\0\x14\x45\x46\x47\x03Mailbox\0\x01\
             \0\x11\x51\x03part\0\x01\0\x14\x48\x49\x03{range}\0\x01\x01\x01\x01"
        ),
    )
}

#[tokio::test]
async fn both_fetch_transports_bound_inclusive_ranges_before_reference_lookup() {
    let device = fetch_device();
    // At the wire limit the missing reference produces 404. One more byte
    // must produce 413 without even asking whether the reference exists.
    for (range, expected) in [
        (
            format!("1-{}", attachment::MAX_TRANSFER_BYTES),
            StatusCode::NOT_FOUND,
        ),
        (
            format!("0-{}", attachment::MAX_TRANSFER_BYTES),
            StatusCode::PAYLOAD_TOO_LARGE,
        ),
        ("3-2".into(), StatusCode::RANGE_NOT_SATISFIABLE),
        (format!("0-{}", u64::MAX), StatusCode::RANGE_NOT_SATISFIABLE),
    ] {
        for request in [legacy(&range), item(&range)] {
            let mut looked_up = false;
            let session = fetch::Session {
                device: &device,
                mailbox_id: DELEGATE.mailbox_id,
                max_transfer_bytes: attachment::MAX_TRANSFER_BYTES,
            };
            let response = FETCH
                .handle_scoped::<fn(&FetchPlan) -> Option<Bytes>>(
                    request,
                    Some(session),
                    DELEGATE,
                    |actor, reference| {
                        assert_eq!((actor, reference), (DELEGATE, "part"));
                        looked_up = true;
                        None
                    },
                    |_, _| panic!("unissued reference reached metadata"),
                    |_, _| panic!("unissued reference reached grant lookup"),
                )
                .await;
            check(response, expected).await;
            assert_eq!(looked_up, expected == StatusCode::NOT_FOUND);
        }
    }
}

#[tokio::test]
async fn attachment_budget_and_live_grant_gate_every_read_and_retry() {
    let device = fetch_device();
    let message = MessageId::new(31).expect("issued message");
    let revoked = Cell::new(false);
    for (budget, revoke_on_read, expected, resolutions, reads) in [
        (2, false, StatusCode::PAYLOAD_TOO_LARGE, 1, 0),
        (3, false, StatusCode::PARTIAL_CONTENT, 1, 1),
        (3, true, StatusCode::NOT_FOUND, 1, 1),
        (3, false, StatusCode::NOT_FOUND, 0, 0),
    ] {
        let session = fetch::Session {
            device: &device,
            mailbox_id: DELEGATE.mailbox_id,
            max_transfer_bytes: budget,
        };
        let mut resolved = 0;
        let mut checks = 0;
        let read = Cell::new(0);
        let response = FETCH
            .handle_scoped(
                legacy("1-3"),
                Some(session),
                DELEGATE,
                |actor, reference| {
                    assert_eq!((actor, reference), (DELEGATE, "part"));
                    Some(message)
                },
                |target, reference| {
                    assert_eq!(
                        (target.actor, target.message_id, reference),
                        (DELEGATE, message, "part")
                    );
                    resolved += 1;
                    Some(fetch::MessageAttachment {
                        tenant_id: DELEGATE.tenant_id,
                        message_id: message,
                        attachment: Attachment {
                            mailbox_id: DELEGATE.mailbox_id,
                            file_reference: "part",
                            size_bytes: 5,
                            prefix: b"hello",
                            mime_type: "text/plain",
                            zip: None,
                        },
                        read: |plan: &FetchPlan| {
                            assert_eq!((plan.offset, plan.length, plan.total), (1, 3, 5));
                            read.set(read.get() + 1);
                            revoked.set(revoke_on_read);
                            Some(Bytes::from_static(b"ell"))
                        },
                    })
                },
                |target, reference| {
                    assert_eq!(
                        (target.actor, target.message_id, reference),
                        (DELEGATE, message, "part")
                    );
                    checks += 1;
                    Some(MailboxAccess::Shared {
                        grant: Some(SharedGrant {
                            grantee: DELEGATE,
                            can_read_attachments: true,
                            revoked: revoked.get(),
                        }),
                    })
                },
            )
            .await;
        assert_eq!(
            (resolved, read.get(), checks),
            (resolutions, reads, 1 + reads)
        );
        if expected == StatusCode::PARTIAL_CONTENT {
            assert_eq!(response.headers()["content-range"], "bytes 1-3/5");
            assert_eq!(response.headers()["content-type"], "text/plain");
            assert_eq!(&check(response, expected).await[..], b"ell");
        } else {
            check(response, expected).await;
        }
    }
}

fn smart_session<'a>(device: &'a mut Provisioner<'static>) -> smart::Session<'a, 'static> {
    smart::Session {
        provisioner: device,
        evidence: EVIDENCE,
        minimum_version: ProtocolVersion::V16_0,
        mailbox: AuthenticatedMailbox {
            owner: OWNER,
            sender: "sender@example.org",
        },
    }
}

const SMART: smart::EasSmartReplyAdapter = smart::EasSmartReplyAdapter { enabled: true };

#[tokio::test]
async fn missing_send_grant_refuses_smart_mail_before_body_or_source_access() {
    let mut device = provisioned();
    for cmd in ["SmartReply", "SmartForward"] {
        let request = post(cmd, "unread").map(|body| body.inspect_frame(|_| panic!("polled mail")));
        let response = SMART
            .handle(
                request,
                Some(smart_session(&mut device)),
                |_, _| panic!("loaded source"),
                |_, _| panic!("submitted mail"),
            )
            .await;
        check(response, StatusCode::FORBIDDEN).await;
    }
}

// Grow only the unused WBXML string table. Both sides of each HTTP body
// limit remain complete, otherwise identical commands.
fn padded(command: &[u8], size: usize) -> Vec<u8> {
    let doc = wbxml::decode(command).expect("fixture");
    // The original empty table has a one-byte length. Each additional
    // seven-bit group in the new length takes one byte from the padding.
    let padding = size - command.len();
    let extra_length_bytes = if padding > (1 << 14) { 2 } else { 1 };
    let table = "\0".repeat(padding - extra_length_bytes);
    let bytes = wbxml::encode(&wbxml::Document {
        string_table: &table,
        root: doc.root,
    })
    .expect("padded fixture");
    assert_eq!(bytes.len(), size);
    bytes
}

#[tokio::test(start_paused = true)]
async fn ping_revocation_or_channel_loss_wins_over_a_ready_folder_change() {
    const PING: &[u8] = b"\x03\x01\x6a\0\0\x0d\x45\x48\x0360\0\x01\x49\
        \x4a\x4b\x03in\0\x01\x4c\x03Email\0\x01\x01\x01\x01";
    const CAP: usize = 32 * 1024;
    let mut device = provisioned();
    for (size, signal, expected) in [
        (CAP, Some(false), StatusCode::OK),
        (CAP, Some(true), StatusCode::FORBIDDEN),
        (CAP, None, StatusCode::FORBIDDEN),
        (CAP + 1, Some(false), StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let (revoke, revoked) = watch::channel(false);
        let (change, folder) = watch::channel(());
        let mut request = post("Ping", padded(PING, size));
        request.extensions_mut().insert(smart::PingSubscription {
            owner: OWNER,
            revoked,
            folders: [("in".to_owned(), folder)].into(),
        });
        let mut pending = Box::pin(SMART.handle(
            request,
            Some(smart_session(&mut device)),
            |_, _| panic!("Ping loaded mail"),
            |_, _| panic!("Ping submitted mail"),
        ));
        if size == CAP {
            assert!(futures_util::poll!(&mut pending).is_pending());
            change.send(()).expect("active folder watch");
            match signal {
                Some(value) => revoke.send(value).expect("active revocation watch"),
                None => drop(revoke),
            }
        }
        let body = check(pending.await, expected).await;
        if expected == StatusCode::OK {
            assert_eq!(
                &body[..],
                b"\x03\x01\x6a\0\0\x0d\x45\x47\x032\0\x01\x49\x4a\x03in\0\x01\x01\x01"
            );
        }
    }
}

#[tokio::test]
async fn sync_bounds_requests_and_withholds_the_page_when_publication_fails() {
    const SYNC: &[u8] = b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x037\0\x01\x52\x03in\0\x01\x01\x01\x01";
    let mut device = provisioned();
    let now = UtcDateTime::new(2026, 1, 2, 0).expect("date");
    let change = Change {
        received_at: now,
        client_changed: false,
        text: "ab\u{e9}z",
        mime: None,
        is_smime: false,
    };
    let changes = [
        change,
        Change {
            text: "xyz",
            ..change
        },
    ];
    for (size, collection, commit, expected) in [
        (8192, "in", true, StatusCode::OK),
        (8192, "in", false, StatusCode::SERVICE_UNAVAILABLE),
        (8192, "other", true, StatusCode::FORBIDDEN),
        (8193, "in", true, StatusCode::PAYLOAD_TOO_LARGE),
    ] {
        let session = air::Session {
            provisioner: &mut device,
            evidence: EVIDENCE,
            minimum_version: ProtocolVersion::V16_0,
            collection_id: collection,
            sync_key: SyncKey(7),
        };
        let mut loaded = false;
        let mut published = false;
        let response = air::EasAirFilterAdapter { enabled: true }
            .handle(
                post("Sync", padded(SYNC, size)),
                Some(session),
                |_| {
                    loaded = true;
                    Some(air::Snapshot {
                        changes: &changes,
                        server_ids: &["first", "next"],
                        now,
                        body_budget: 3,
                        next_key: SyncKey(8),
                    })
                },
                |key, cursor| {
                    published = true;
                    assert_eq!(key, SyncKey(8));
                    assert_eq!(cursor.expect("second item deferred").offset(), 1);
                    commit
                },
            )
            .await;
        let body = check(response, expected).await;
        assert_eq!(loaded, !expected.is_client_error());
        assert_eq!(published, loaded);
        if expected == StatusCode::OK {
            // Key 8, MoreAvailable, first item only. The three-byte budget
            // ends inside a UTF-8 character, so only "ab" can be returned.
            assert_eq!(
                &body[..],
                b"\x03\x01\x6a\0\x45\x5c\x4f\x4b\x038\0\x01\x52\x03in\0\x01\x4e\x031\0\x01\
                \x14\x56\x48\x4d\x03first\0\x01\x5d\0\x11\x4a\x46\x031\0\x01\x4c\x035\0\x01\
                \x4d\x031\0\x01\x4b\x03ab\0\x01\x01\x01\x01\x01\x01\x01\x01"
            );
        }
    }
}

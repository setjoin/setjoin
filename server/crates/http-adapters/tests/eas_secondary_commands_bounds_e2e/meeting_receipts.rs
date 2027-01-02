//! MS-ASCMD MeetingResponse and Sync, MS-ASCAL AttendeeStatus.
//! The host supplies the attendee copy and the calendar delta independently.

use super::{
    air, check, command, command_session, owner_grant, post, provisioned, sync, Folder, Invitation,
    InvitationState, ProtocolVersion, StatusCode, SyncKey, UtcDateTime, EVIDENCE, OWNER, SETTINGS,
};
use bytes::Bytes;
use command::{SyncContext, SyncState, SyncStore};
use setjoin_http_wire::{
    eas_activesync_air_filter::SyncOptions,
    eas_meeting_response::UserResponse,
    wbxml::{Element, Node},
};
use std::sync::{Arc, Mutex};

#[tokio::test]
async fn meeting_response_retries_until_committed_and_consumes_the_invitation_once() {
    use UserResponse::{Accept, Decline, Tentative};

    for (code, decision, calendar) in [
        ("1", Accept, "\x45\x03日:7\0\x01"),
        ("2", Tentative, "\x45\x03日:7\0\x01"),
        ("3", Decline, ""),
    ] {
        let request = format!(
            "\x03\x01\x6a\0\0\x08\x47\x49\x4c\x03{code}\0\x01\
             \x46\x03in\0\x01\x48\x03邀:7\0\x01\x01\x01"
        );
        let mut invitation = Invitation {
            owner: OWNER,
            collection_id: "in",
            request_id: "邀:7",
            state: InvitationState::Pending,
        };
        let mut attempts = 0;
        // #1562 consumes only a pending copy. A failed write leaves it pending.
        for (status, count) in [
            (StatusCode::SERVICE_UNAVAILABLE, 1),
            (StatusCode::OK, 2),
            (StatusCode::FORBIDDEN, 2),
        ] {
            let mut device = provisioned();
            let mut staged = None;
            let reply = SETTINGS
                .handle_command(
                    post("MeetingResponse", request.clone()),
                    Some((OWNER, command_session(&mut device))),
                    |_| Some(owner_grant(false)),
                    |_, _| Some(invitation),
                    |owner, op| {
                        assert_eq!(owner, OWNER);
                        let command::Command::MeetingResponse(answer) = op else {
                            panic!("expected MeetingResponse")
                        };
                        let answer = answer.validate().expect("decoded answer");
                        assert_eq!(answer, decision);
                        attempts += 1;
                        if attempts == 1 {
                            return None;
                        }
                        staged = Some(InvitationState::Answered(answer));
                        Some(command::Reply::MeetingResponse {
                            calendar_id: (answer != Decline).then_some("日:7"),
                        })
                    },
                )
                .await;
            let body = check(reply, status).await;
            assert_eq!(attempts, count);
            if status == StatusCode::OK {
                let expected = format!(
                    "\x03\x01\x6a\0\0\x08\x47\x4a\x48\x03邀:7\0\x01\
                     \x4b\x031\0\x01{calendar}\x01\x01"
                );
                assert_eq!(&body[..], expected.as_bytes());
                invitation.state = staged.expect("committed answer");
            } else {
                assert_eq!(staged, None);
            }
        }
        assert_eq!(invitation.state, InvitationState::Answered(decision));
    }
}

// Each reload retains only the public checkpoint. A later poll can have a
// different attendee list even while the previous response is replayable.
struct Calendar {
    state: Mutex<SyncState>,
    fields: Vec<Node<'static>>,
    writable: bool,
}

fn calendar(state: SyncState, status: Option<&'static str>, writable: bool) -> Arc<dyn SyncStore> {
    let field = |tag, children| {
        Node::Element(Element {
            page: 4,
            tag,
            children,
        })
    };
    let attendee = |email, status| {
        field(
            0x08,
            vec![
                field(0x09, vec![Node::Text(email)]),
                field(0x29, vec![Node::Text(status)]),
            ],
        )
    };
    let mut fields = Vec::new();
    if let Some(status) = status {
        fields.push(field(
            0x07,
            vec![
                attendee("ada@example.test", status),
                attendee("leo@example.test", "5"),
            ],
        ));
    }
    Arc::new(Calendar {
        state: Mutex::new(state),
        fields,
        writable,
    })
}

const BINDING: sync::DeviceBinding = sync::DeviceBinding {
    tenant_id: OWNER.tenant_id,
    mailbox_id: OWNER.mailbox_id,
    device_id: 3,
};

impl SyncStore for Calendar {
    fn checkpoint(&self) -> Option<SyncState> {
        Some(self.state.lock().ok()?.clone())
    }

    fn collection(
        &self,
        request: sync::SyncRequest<'_>,
        _: SyncOptions,
    ) -> Option<air::ItemSnapshot<'_>> {
        assert_eq!(request.collection_id, "cal");
        assert_eq!(request.sync_key, self.checkpoint()?.item_key("cal"));
        let now = UtcDateTime::new(2026, 12, 28, 0).expect("date");
        let mut changes = Vec::new();
        if !self.fields.is_empty() {
            changes.push(air::ServerChange {
                server_id: "event",
                command: air::ServerCommand::Change(&self.fields),
                filter_time: Some(now),
            });
        }
        Some(air::ItemSnapshot {
            collection: sync::Collection {
                binding: BINDING,
                collection_id: "cal",
                class: sync::CollectionClass::Calendar,
                server_ids: ["event"].into(),
                receipts: Default::default(),
            },
            changes,
            now,
        })
    }

    fn reserve_id(&self, _: &str, _: &str) -> Option<String> {
        panic!("read-only Sync cannot reserve IDs")
    }

    fn commit(
        &self,
        expected: SyncKey,
        next: SyncState,
        items: Option<air::ItemCommit<'_>>,
    ) -> bool {
        let mut current = self.state.lock().expect("checkpoint");
        assert_eq!(current.high_water(), expected);
        if let Some(items) = items {
            assert!(items.mutations.is_empty() && items.pending.is_empty());
        }
        if !self.writable {
            return false;
        }
        *current = next;
        true
    }
}

async fn poll(ctx: &SyncContext, key: SyncKey, status: StatusCode) -> Bytes {
    let body = format!(
        "\x03\x01\x6a\0\x45\x5c\x4f\x4b\x03{}\0\x01\x52\x03cal\0\x01\x01\x01\x01",
        key.0
    );
    let mut request = post("Sync", body);
    request.extensions_mut().insert(ctx.clone());
    let mut device = provisioned();
    let session = air::Session {
        provisioner: &mut device,
        evidence: EVIDENCE,
        minimum_version: ProtocolVersion::V16_0,
        collection_id: "cal",
        sync_key: ctx.store.checkpoint().expect("checkpoint").item_key("cal"),
    };
    let reply = air::EasAirFilterAdapter { enabled: true }
        .handle(
            request,
            Some(session),
            |_| panic!("unexpected legacy load"),
            |_, _| panic!("unexpected legacy publish"),
        )
        .await;
    check(reply, status).await
}

#[tokio::test]
async fn attendee_changes_replay_from_the_last_committed_calendar_checkpoint() {
    let mut enrollment = 0;
    let state = SyncState::enroll(BINDING, &mut enrollment).expect("enrolled");
    let mut ctx = SyncContext {
        binding: BINDING,
        enrollment,
        grant_generation: 1,
        store: calendar(state, None, true),
    };
    let hierarchy: &[u8] = b"\x03\x01\x6a\0\0\x07\x56\x52\x030\0\x01\x01";
    let mut request = post("FolderSync", hierarchy);
    request.extensions_mut().insert(ctx.clone());
    let mut device = provisioned();
    let mut session = command_session(&mut device);
    session.folder_key = SyncKey(0);
    session.folders = &[Folder {
        server_id: "cal",
        parent_id: "0",
        display_name: "Calendar",
        folder_type: 8,
    }];
    let reply = command::EasCommandAdapter { enabled: true }
        .handle(request, Some(session), |_| panic!("legacy folder"))
        .await;
    assert!(!check(reply, StatusCode::OK).await.is_empty());

    // A baseline, status-only changes, then an empty delta. Calendar status
    // values are distinct from the MeetingResponse UserResponse values.
    for status in [None, Some("5"), Some("2"), Some("3"), Some("4"), None] {
        let prior = ctx.store.checkpoint().expect("prior checkpoint");
        let key = prior.item_key("cal");
        let next = SyncKey(prior.high_water().0 + 1);
        ctx.store = calendar(prior, status, true);
        let page = poll(&ctx, key, StatusCode::OK).await;
        let commands = status.map_or_else(String::new, |value| {
            format!(
                "\x56\x48\x4d\x03event\0\x01\x5d\0\x04\x47\
                 \x48\x49\x03ada@example.test\0\x01\x69\x03{value}\0\x01\x01\
                 \x48\x49\x03leo@example.test\0\x01\x69\x035\0\x01\x01\
                 \x01\x01\x01\x01"
            )
        });
        let expected = format!(
            "\x03\x01\x6a\0\x45\x5c\x4f\x4b\x03{}\0\x01\x52\x03cal\0\x01\x4e\x031\0\x01\
             {commands}\x01\x01\x01",
            next.0
        );
        assert_eq!(&page[..], expected.as_bytes());
        let saved = ctx.store.checkpoint().expect("saved checkpoint");
        assert_eq!(saved.item_key("cal"), next);
        assert_eq!(saved.high_water(), next);

        // #1560 keeps the last receipt even when committing a newer delta fails.
        ctx.store = calendar(saved, Some("2"), false);
        let failed = poll(&ctx, next, StatusCode::SERVICE_UNAVAILABLE).await;
        assert!(failed.is_empty());
        assert_eq!(poll(&ctx, key, StatusCode::OK).await, page);
        assert_eq!(ctx.store.checkpoint().expect("intact").high_water(), next);
    }
}

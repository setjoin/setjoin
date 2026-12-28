//! Private-store MAPI exchanges with a host-supplied policy and schedule.
//! Schedule changes carry property tags in RopNotify, while Execute returns
//! the store's separate out-of-office switch in a property row.

use setjoin_http_wire::{
    mapi_freebusy::{self as fb, BusyStatus, Entry, FreeBusy, MonthBlock},
    mapi_http::{self as http, Frame},
    mapi_notification::{
        self as notify, Event, Properties, RopNotify, RopRegisterNotification, Target,
    },
    mapi_nspi::SessionContext,
    mapi_oof_rule_props::{self as rules, Error as RuleError, PropertySet, Validator},
    mapi_rop::{decode_rgb_out, RopCode, EMPTY_HANDLE},
    mapi_rop_codec as rop,
    mapi_session_engine::{Error as SessionError, MapiSessionEngine, Object, SessionScope},
};

fn schedule(status: BusyStatus) -> FreeBusy {
    FreeBusy {
        status,
        blocks: vec![
            MonthBlock {
                year_month: fb::pack_year_month(2028, 2).unwrap(),
                entries: vec![Entry {
                    start_min: 40_320,
                    end_min: 41_760,
                }],
            },
            MonthBlock {
                year_month: fb::pack_year_month(2028, 4).unwrap(),
                entries: vec![],
            },
        ],
    }
}

#[test]
fn sparse_schedule_keeps_leap_day_and_empty_month_aligned_for_each_status() {
    for (status, months_tag, events_tag) in [
        (BusyStatus::Tentative, 0x6851_1003, 0x6852_1102),
        (BusyStatus::Busy, 0x6853_1003, 0x6854_1102),
        (BusyStatus::OOF, 0x6855_1003, 0x6856_1102),
    ] {
        let wire = fb::EncodedFreeBusy {
            months_tag,
            months: vec![0xc2, 0x7e, 0, 0, 0xc4, 0x7e, 0, 0],
            events_tag,
            events: vec![vec![0x80, 0x9d, 0x20, 0xa3], vec![]],
        };
        assert_eq!(fb::encode(&schedule(status)).unwrap(), wire);
        assert_eq!(fb::decode(&wire).unwrap(), schedule(status));
    }
}

#[test]
fn mismatched_or_damaged_properties_reject_the_whole_publication() {
    let wire = fb::encode(&schedule(BusyStatus::OOF)).unwrap();
    let mut bad = wire.clone();
    bad.events_tag = BusyStatus::Busy.property_tags().1;
    assert_eq!(fb::decode(&bad), Err(fb::Error::InvalidPropertyPair));
    bad = wire.clone();
    bad.events.pop();
    assert_eq!(fb::decode(&bad), Err(fb::Error::CountMismatch));
    bad = wire.clone();
    bad.months.copy_within(0..4, 4);
    assert_eq!(fb::decode(&bad), Err(fb::Error::MonthOrder));
    bad = wire;
    bad.events[1] = vec![0, 0, 60];
    assert_eq!(fb::decode(&bad), Err(fb::Error::Truncated));
    bad.events[1].extend([0, 59, 0, 90, 0]);
    assert_eq!(fb::decode(&bad), Err(fb::Error::OutOfOrderOrOverlapping));
    bad.events[1].clear();
    bad.months[..4].copy_from_slice(&fb::pack_year_month(2027, 2).unwrap().to_le_bytes());
    assert_eq!(fb::decode(&bad), Err(fb::Error::InvalidInterval));
}

const DN: &str = "/o=Example/cn=Alex";
const GUID: [u8; 16] = [4; 16];
const LOGON: u8 = 7;

fn scope(session_id: u64) -> SessionScope<'static> {
    SessionScope::new(
        SessionContext::new(1, "Sales", [3; 16]).unwrap(),
        notify::Session {
            mailbox_id: 12,
            session_id,
        },
        DN,
        GUID,
    )
    .unwrap()
}

fn validator(owner: SessionScope<'static>) -> Validator<'static> {
    Validator::new(
        owner,
        rules::Policy {
            mailbox: "alex@example.test",
            internal_domains: &["example.test"],
            aliases: &[
                ("team@example.test", "alex@example.test"),
                ("list@example.test", "relay@outside.test"),
            ],
            forwarding: rules::Forwarding::InternalOnly,
            oof_template: Some(rules::OofTemplate {
                folder_id: 15,
                message_id: 27,
                guid: [6; 16],
            }),
        },
    )
    .unwrap()
}

fn action(kind: u8, payload: &[u8]) -> Vec<u8> {
    let mut bytes = vec![1, 0]; // one action
    bytes.extend(u16::try_from(9 + payload.len()).unwrap().to_le_bytes());
    bytes.push(kind);
    bytes.extend([0; 8]); // flavor and flags
    bytes.extend_from_slice(payload);
    bytes
}

fn rule<'a>(state: &'a [u8], actions: &'a [u8]) -> [(rop::PropertyTag, &'a [u8]); 5] {
    [
        (rules::RULE_NAME, b"A\0w\0a\0y\0\0\0"),
        (rules::RULE_SEQUENCE, &[1, 0, 0, 0]),
        (rules::RULE_STATE, state),
        (rules::RULE_CONDITION, &[8, 0x1f, 0, 0x37, 0]), // Subject exists
        (rules::RULE_ACTIONS, actions),
    ]
}

#[test]
fn oof_reply_requires_the_current_session_history_and_approved_template() {
    let owner = scope(1);
    let validator = validator(owner);
    let mut template = 15u64.to_le_bytes().to_vec();
    template.extend(27u64.to_le_bytes());
    template.extend([6; 16]);
    let reply = action(4, &template);
    let flags = rules::ST_ENABLED | rules::ST_ONLY_WHEN_OOF;
    let state = (flags | rules::ST_KEEP_OOF_HIST).to_le_bytes();
    let row = rule(&state, &reply);
    assert_eq!(validator.validate_rule(owner, &row), Ok(()));
    assert_eq!(
        validator.validate_rule(scope(2), &row),
        Err(RuleError::WrongSession)
    );
    assert_eq!(
        validator.validate_rule(owner, &rule(&flags.to_le_bytes(), &reply)),
        Err(RuleError::InvalidAction)
    );
    template[16] ^= 1;
    assert_eq!(
        validator.validate_rule(owner, &rule(&state, &action(4, &template))),
        Err(RuleError::InvalidTemplate)
    );
    assert_eq!(
        validator.validate_rule(owner, &rule(&state, &reply[..reply.len() - 1])),
        Err(RuleError::InvalidValue)
    );
}

#[test]
fn disabled_forward_rules_still_resolve_internal_aliases_before_admission() {
    let owner = scope(1);
    let validator = validator(owner);
    for (address, expected) in [
        ("desk@example.test", Ok(())),
        ("TEAM@example.test", Err(RuleError::ForwardingLoop)),
        ("list@example.test", Err(RuleError::ForwardingBlocked)),
    ] {
        // One recipient, reserved byte, one PidTagSmtpAddress value.
        let mut data = vec![1, 0, 0, 1, 0, 0x1f, 0, 0xfe, 0x39];
        data.extend(address.encode_utf16().chain([0]).flat_map(u16::to_le_bytes));
        let forward = action(7, &data);
        assert_eq!(
            validator.validate_rule(owner, &rule(&[0; 4], &forward)),
            expected
        );
    }
}

#[test]
fn store_switch_requires_one_boolean_byte_and_the_exact_store_tag() {
    let owner = scope(1);
    let validator = validator(owner);
    let tag = rules::OUT_OF_OFFICE_STATE;
    assert_eq!(validator.validate_oof(owner, tag, &[0]), Ok(false));
    for bytes in [&[][..], &[2], &[1, 0]] {
        assert_eq!(
            validator.validate_oof(owner, tag, bytes),
            Err(RuleError::InvalidValue)
        );
    }
    let integer = rop::PropertyTag {
        property_type: rop::PTYP_INTEGER32,
        ..tag
    };
    assert_eq!(
        validator.validate_oof(owner, integer, &[1]),
        Err(RuleError::WrongType)
    );
    assert_eq!(
        validator.validate_oof(scope(2), tag, &[1]),
        Err(RuleError::WrongSession)
    );
    assert_eq!(
        rules::validate_tags(PropertySet::Rules, &[tag]),
        Err(RuleError::UnknownProperty)
    );
}

fn frame<T>(body: T) -> Frame<'static, T> {
    Frame {
        body,
        auxiliary: vec![],
    }
}

// One plain final RPC block. RopSize includes its own word but excludes handles.
fn rpc(records: &[u8], handles: &[u32]) -> Vec<u8> {
    let rop_size = u16::try_from(2 + records.len()).unwrap();
    let size = u16::try_from(usize::from(rop_size) + 4 * handles.len()).unwrap();
    let mut bytes = Vec::new();
    for word in [0, 4, size, size, rop_size] {
        bytes.extend(word.to_le_bytes());
    }
    bytes.extend_from_slice(records);
    for handle in handles {
        bytes.extend(handle.to_le_bytes());
    }
    bytes
}

fn execute_request(records: &[u8], handles: &[u32], max_rop_out: u32) -> Vec<u8> {
    http::encode_request(&frame(http::Request::Execute {
        flags: 0,
        rop_buffer: &rpc(records, handles),
        max_rop_out,
    }))
    .unwrap()
}

fn execute_output(bytes: &[u8]) -> &[u8] {
    let reply = http::parse_response(http::RequestType::Execute, bytes).unwrap();
    let http::Response::Execute {
        error_code: 0,
        flags: 0,
        rop_buffer,
    } = reply.body
    else {
        panic!("expected a successful Execute")
    };
    rop_buffer
}

fn logged_on(owner: SessionScope<'static>) -> (MapiSessionEngine<'static>, u32) {
    let connect = http::encode_request(&frame(http::Request::Connect {
        user_dn: DN,
        flags: 0,
        default_code_page: 1252,
        lcid_string: 1033,
        lcid_sort: 1033,
    }))
    .unwrap();
    let reply = frame(http::Response::Connect {
        error_code: 0,
        polls_max: 1,
        retry_count: 0,
        retry_delay: 0,
        dn_prefix: "/o=Example",
        display_name: "Alex".into(),
    });
    let (mut engine, bytes) = MapiSessionEngine::connect(owner, &connect, &reply).unwrap();
    assert_eq!(
        http::parse_response(http::RequestType::Connect, &bytes).unwrap(),
        reply
    );

    let logon = rop::Request::Logon {
        logon_id: LOGON,
        output_handle_index: 0,
        logon_flags: 1,
        open_flags: 0,
        store_state: 0,
        essdn: Some(DN),
    };
    let records = rop::encode_requests(std::slice::from_ref(&logon)).unwrap();
    let request = execute_request(&records, &[EMPTY_HANDLE], 4096);
    let bytes = engine
        .execute(owner, &request, |current, input, request| {
            assert!(current == owner);
            assert_eq!(input, None);
            assert_eq!(request, &logon);
            Ok(rop::Response::Logon {
                logon_flags: 1,
                folder_ids: [42; 13],
                store: rop::LogonStore::Private {
                    response_flags: 0,
                    mailbox_guid: GUID,
                    repl_id: 1,
                    repl_guid: [5; 16],
                    logon_time: [0; 8],
                    gwart_time: 0,
                    store_state: 0,
                },
            })
        })
        .unwrap();
    let output = decode_rgb_out(execute_output(&bytes)).unwrap();
    assert_eq!(output.rops.len(), 1);
    assert_eq!(output.rops[0].opcode, RopCode::Logon);
    assert_eq!(output.rops[0].return_value, 0);
    let &[store] = output.handles.as_slice() else {
        panic!("expected one store handle")
    };
    assert_ne!(store, EMPTY_HANDLE);
    (engine, store)
}

fn subscribe(
    engine: &mut MapiSessionEngine<'_>,
    owner: SessionScope<'_>,
    store: u32,
    target: Target,
) -> u32 {
    let registration = RopRegisterNotification {
        logon_id: LOGON,
        input_handle_index: 0,
        output_handle_index: 1,
        event_mask: notify::OBJECT_MODIFIED,
        target,
    };
    let wire = registration.encode().unwrap();
    let decoded = RopRegisterNotification::decode(&wire).unwrap();
    assert_eq!(decoded, registration);
    let mut table = [store, EMPTY_HANDLE];
    let handle = engine
        .register_notification(owner, &mut table, decoded, |current, requested| {
            current == owner && requested == target
        })
        .unwrap();
    assert_eq!(table, [store, handle]);
    assert_ne!(handle, store);
    assert_ne!(handle, EMPTY_HANDLE);
    handle
}

fn check_wait(engine: &mut MapiSessionEngine<'_>, owner: SessionScope<'_>, pending: bool) {
    let bytes = engine.notification_wait(owner, &[0; 8]).unwrap();
    assert_eq!(
        notify::decode_notification_wait_response(&bytes).unwrap(),
        frame(notify::NotificationWaitResponse::Result {
            error_code: 0,
            pending
        })
    );
}

fn change(message_id: u64, properties: Properties) -> Event {
    Event::ObjectModified {
        folder_id: 42,
        message_id: Some(message_id),
        properties,
    }
}

#[test]
fn execute_delivers_the_oof_property_before_the_matching_schedule_notification() {
    let owner = scope(1);
    let (mut engine, store) = logged_on(owner);
    let target = Target::Message {
        folder_id: 42,
        message_id: 9,
    };
    let handle = subscribe(&mut engine, owner, store, target);
    let table = [store, handle];
    let wire = fb::encode(&schedule(BusyStatus::OOF)).unwrap();
    let tags = Properties::Tags(Box::new([wire.months_tag, wire.events_tag]));
    let event = change(9, tags.clone());
    assert!(!engine.enqueue(owner, handle, change(10, tags)).unwrap());
    let deleted = Event::ObjectDeleted {
        object: notify::Location::Message {
            folder_id: 42,
            message_id: 9,
        },
    };
    assert!(!engine.enqueue(owner, handle, deleted).unwrap());
    check_wait(&mut engine, owner, false);
    assert!(engine.enqueue(owner, handle, event.clone()).unwrap());
    assert!(!engine.enqueue(owner, handle, event.clone()).unwrap());
    check_wait(&mut engine, owner, true);

    // GetPropertiesSpecific for PidTagOutOfOfficeState on the logon object.
    let get = [7, LOGON, 0, 0, 0, 1, 0, 1, 0, 0x0b, 0, 0x1d, 0x66];
    let validator = validator(owner);
    let resolve = |current: SessionScope<'_>, input: Option<Object>, request: &rop::Request<'_>| {
        assert!(current == owner);
        assert_eq!(input, Some(Object::Store));
        let rop::Request::GetPropertiesSpecific { property_tags, .. } = request else {
            panic!("expected a store property read")
        };
        rules::validate_tags(PropertySet::Store, property_tags).unwrap();
        let enabled = validator
            .validate_oof(current, property_tags[0], &[1])
            .unwrap();
        Ok(rop::Response::GetPropertiesSpecific {
            flagged: false,
            values: vec![rop::PropertyValue::PtypBoolean(enabled)],
        })
    };
    let row = [7, 0, 0, 0, 0, 0, 0, 1];
    let short = rpc(&row, &table);
    let budget = u32::try_from(short.len()).unwrap();
    let read = |limit| execute_request(&get, &table, limit);
    assert_eq!(
        engine.execute(owner, &read(budget - 1), resolve),
        Err(SessionError::LimitExceeded)
    );
    let bytes = engine.execute(owner, &read(budget), resolve).unwrap();
    assert_eq!(execute_output(&bytes), short);
    check_wait(&mut engine, owner, true);

    let bytes = engine.execute(owner, &read(4096), resolve).unwrap();
    let output = execute_output(&bytes);
    let mut records = row.to_vec();
    records.push(0x2a); // RopNotify uses the actual handle, not the slot.
    records.extend(handle.to_le_bytes());
    records.extend([LOGON, 0x10, 0x80]); // message modified
    records.extend(42u64.to_le_bytes());
    records.extend(9u64.to_le_bytes());
    records.extend([2, 0, 3, 0x10, 0x55, 0x68, 2, 0x11, 0x56, 0x68]);
    assert_eq!(output, rpc(&records, &table));
    let list_start = 8 + 2; // RPC_HEADER_EXT and RopSize
    let notification = &output[list_start + row.len()..list_start + records.len()];
    assert_eq!(
        RopNotify::decode(notification).unwrap(),
        RopNotify {
            notification_handle: handle,
            logon_id: LOGON,
            event,
        }
    );
    check_wait(&mut engine, owner, false);
}

#[test]
fn overflow_reloads_only_the_affected_subscription() {
    let owner = scope(1);
    let (mut engine, store) = logged_on(owner);
    let folder = subscribe(&mut engine, owner, store, Target::Folder(42));
    let other = subscribe(&mut engine, owner, store, Target::WholeStore);
    let delta = change(1, Properties::TooMany);
    assert!(engine.enqueue(owner, other, delta.clone()).unwrap());
    for id in 1..=u64::try_from(notify::MAX_PENDING_PER_HANDLE).unwrap() + 1 {
        assert!(engine
            .enqueue(owner, folder, change(id, Properties::TooMany))
            .unwrap());
    }
    assert!(!engine.enqueue(owner, folder, delta.clone()).unwrap());
    assert_eq!(
        engine.pop_notification(owner, folder).unwrap(),
        Some(RopNotify {
            notification_handle: folder,
            logon_id: LOGON,
            event: Event::TableReloadRequired,
        })
    );
    assert_eq!(engine.pop_notification(owner, folder), Ok(None));
    check_wait(&mut engine, owner, true);
    assert_eq!(
        engine.pop_notification(owner, other).unwrap(),
        Some(RopNotify {
            notification_handle: other,
            logon_id: LOGON,
            event: delta.clone()
        })
    );
    check_wait(&mut engine, owner, false);
    assert!(engine.enqueue(owner, folder, delta).unwrap());
}

#[test]
fn registration_denial_session_mismatch_and_release_preserve_handle_ownership() {
    let owner = scope(1);
    let (mut engine, store) = logged_on(owner);
    let mut table = [store, EMPTY_HANDLE];
    let request = RopRegisterNotification::decode(&[0x29, LOGON, 0, 1, 0x10, 0, 1]).unwrap();
    assert_eq!(
        engine.register_notification(owner, &mut table, request, |_, _| false),
        Err(SessionError::AccessDenied)
    );
    assert_eq!(table, [store, EMPTY_HANDLE]);
    let handle = subscribe(&mut engine, owner, store, Target::WholeStore);
    assert!(engine
        .enqueue(owner, handle, change(9, Properties::TooMany))
        .unwrap());
    let other = scope(2);
    assert_eq!(
        engine.pop_notification(other, handle),
        Err(SessionError::WrongSession)
    );
    assert_eq!(
        engine.release(other, handle),
        Err(SessionError::WrongSession)
    );
    assert_eq!(
        engine.release(owner, store),
        Err(SessionError::InvalidHandle)
    );
    assert_eq!(
        engine.notification_wait(owner, &[1, 0, 0, 0, 0, 0, 0, 0]),
        Err(SessionError::Notification(notify::Error::InvalidFlags))
    );
    check_wait(&mut engine, owner, true);
    engine.release(owner, handle).unwrap();
    check_wait(&mut engine, owner, false);
    assert_eq!(
        engine.pop_notification(owner, handle),
        Err(SessionError::Notification(notify::Error::UnknownHandle))
    );
    let replacement = subscribe(&mut engine, owner, store, Target::WholeStore);
    assert_ne!(replacement, handle);
    let stale = execute_request(&[], &[store, handle], 4096);
    assert_eq!(
        engine.execute(owner, &stale, |_, _, _| unreachable!()),
        Err(SessionError::InvalidHandle)
    );
    engine.release(owner, replacement).unwrap();
    engine.release(owner, store).unwrap();
    let disconnect = http::encode_request(&frame(http::Request::Disconnect)).unwrap();
    let bytes = engine.disconnect(owner, &disconnect).unwrap();
    assert_eq!(
        http::parse_response(http::RequestType::Disconnect, &bytes).unwrap(),
        frame(http::Response::Disconnect { error_code: 0 })
    );
    assert_eq!(
        engine.notification_wait(owner, &[0; 8]),
        Err(SessionError::Closed)
    );
}

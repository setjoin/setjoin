//! Execute framing and typed ROP lists share bounds. SubmitMessage consumes
//! a separate unframed request and properties from the resolved message.

use setjoin_http_wire::mapi_rop::{encode_rgb_out, RopCode, RopError, EMPTY_HANDLE};
use setjoin_http_wire::mapi_rop_bounds::{preflight_rgb_in, Error as BoundsError};
use setjoin_http_wire::mapi_rop_codec::{self as codec, Error as CodecError, Request, Response};
use setjoin_http_wire::mapi_submit_message::{
    validate_submit_message, Error as SubmitError, MailboxRights, Message, SendMode, Sensitivity,
    SentCopyPolicy, SubmitContext, SubmitPlan, SubmitPolicy,
};

const OPEN: &[u8] = &[2, 7, 0, 1, 1, 2, 3, 4, 5, 6, 7, 8, 0];
const OPEN_REPLY: &[u8] = &[
    2, 1, 0, 0, 0, 0, // success in slot 1
    1, 1, 2, 0, 1, 0, b'a', 0, b'b', 0, // rules, two ghost servers, one cheap
];
const SLOTS: [u32; 2] = [42, EMPTY_HANDLE];

// Build a plain final RPC block independently of the response encoder.
fn frame(records: &[u8], handles: &[u32]) -> Vec<u8> {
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

#[test]
fn open_folder_round_trips_at_the_exact_execute_output_budget() {
    let requests = [Request::OpenFolder {
        logon_id: 7,
        input_handle_index: 0,
        output_handle_index: 1,
        folder_id: 0x0807_0605_0403_0201,
        open_mode_flags: 0,
    }];
    let records = codec::encode_requests(&requests).unwrap();
    assert_eq!(records, OPEN);
    let input = frame(&records, &SLOTS);
    let output = frame(OPEN_REPLY, &SLOTS);
    let budget = u32::try_from(output.len()).unwrap();
    let chain = preflight_rgb_in(&input, budget).unwrap();
    assert_eq!(chain.input().rops[0].opcode, RopCode::OpenFolder);
    assert_eq!(chain.input().rops[0].payload, &OPEN[4..]);

    let reply = chain.preflight_rgb_out(&output).unwrap();
    assert_eq!(encode_rgb_out(&reply.rops, &reply.handles).unwrap(), output);
    let responses = codec::decode_responses(OPEN_REPLY, &requests).unwrap();
    assert_eq!(
        responses,
        [Response::OpenFolder {
            has_rules: true,
            ghost: Some(codec::GhostServers {
                cheap_servers: 1,
                servers: vec!["a", "b"],
            }),
        }]
    );
    assert_eq!(
        codec::encode_responses(&requests, &responses).unwrap(),
        OPEN_REPLY
    );

    let short = preflight_rgb_in(&input, budget - 1).unwrap();
    assert_eq!(
        short.preflight_rgb_out(&output),
        Err(BoundsError::OutputLimit)
    );
    assert_eq!(
        chain.preflight_rgb_out(&frame(OPEN_REPLY, &[42, 43])),
        Err(BoundsError::HandleMismatch)
    );
    let local = [2, 1, 0, 0, 0, 0, 1, 0];
    let local_reply = chain
        .preflight_rgb_out(&frame(&local, &[42, 43]))
        .unwrap()
        .handles;
    assert_eq!(local_reply, [42, 43]);
    assert_eq!(
        chain.preflight_rgb_out(&frame(&local, &SLOTS)),
        Err(BoundsError::HandleMismatch)
    );
}

#[test]
fn one_extra_operation_rejects_the_entire_typed_and_framed_list() {
    let mut requests = vec![codec::decode_request(OPEN).unwrap(); codec::MAX_ROPS];
    let mut records = codec::encode_requests(&requests).unwrap();
    assert_eq!(codec::decode_requests(&records).unwrap(), requests);
    let input = frame(&records, &SLOTS);
    let chain = preflight_rgb_in(&input, 8192).unwrap();
    assert_eq!(chain.input().rops.len(), codec::MAX_ROPS);

    requests.push(codec::decode_request(OPEN).unwrap());
    records.extend_from_slice(OPEN);
    assert_eq!(
        codec::encode_requests(&requests),
        Err(CodecError::TooManyRops)
    );
    assert_eq!(
        codec::decode_requests(&records),
        Err(CodecError::TooManyRops)
    );
    assert_eq!(
        preflight_rgb_in(&frame(&records, &SLOTS), 8192).unwrap_err(),
        BoundsError::Wire(RopError::TooManyRops)
    );
}

#[test]
fn logon_string_budget_excludes_only_the_wire_terminator() {
    let name = "x".repeat(codec::MAX_STRING_BYTES);
    let request = Request::Logon {
        logon_id: 7,
        output_handle_index: 0,
        logon_flags: 1,
        open_flags: 0,
        store_state: 0,
        essdn: Some(&name),
    };
    let mut record = codec::encode_requests(std::slice::from_ref(&request)).unwrap();
    assert_eq!(codec::decode_request(&record).unwrap(), request);
    preflight_rgb_in(&frame(&record, &[EMPTY_HANDLE]), 256).unwrap();

    // Keep EssdnSize and both framing lengths valid while growing the name.
    let size = u16::try_from(name.len() + 2).unwrap();
    record[12..14].copy_from_slice(&size.to_le_bytes());
    record.insert(14, b'x');
    assert_eq!(
        codec::decode_request(&record),
        Err(CodecError::StringTooLong)
    );
    assert_eq!(
        preflight_rgb_in(&frame(&record, &[EMPTY_HANDLE]), 256).unwrap_err(),
        BoundsError::Wire(RopError::InvalidPayload)
    );
}

#[test]
fn truncated_records_cannot_consume_handle_bytes() {
    let requests = codec::decode_requests(OPEN).unwrap();
    let input = frame(OPEN, &SLOTS);
    let output = frame(OPEN_REPLY, &SLOTS);
    let chain = preflight_rgb_in(&input, 256).unwrap();
    for end in 0..input.len() {
        assert!(preflight_rgb_in(&input[..end], 256).is_err(), "input {end}");
    }
    for end in 0..output.len() {
        assert!(
            chain.preflight_rgb_out(&output[..end]).is_err(),
            "output {end}"
        );
    }

    // Recompute outer sizes for each cut so the record readers see the short field.
    for end in 1..OPEN.len() {
        let short = &OPEN[..end];
        assert_eq!(codec::decode_requests(short), Err(CodecError::Truncated));
        assert_eq!(
            preflight_rgb_in(&frame(short, &SLOTS), 256).unwrap_err(),
            BoundsError::Wire(RopError::Truncated)
        );
    }
    for end in 1..OPEN_REPLY.len() {
        let short = &OPEN_REPLY[..end];
        assert_eq!(
            codec::decode_responses(short, &requests),
            Err(CodecError::Truncated)
        );
        assert_eq!(
            chain.preflight_rgb_out(&frame(short, &SLOTS)),
            Err(BoundsError::Wire(RopError::Truncated))
        );
    }
}

#[test]
fn a_complete_typed_request_still_needs_valid_framing_and_live_slots() {
    let records = codec::encode_requests(&codec::decode_requests(OPEN).unwrap()).unwrap();
    let input = frame(&records, &SLOTS);
    for (offset, value, error) in [
        (6, 0, RopError::InvalidRpcHeader), // SizeActual disagrees with Size
        (8, 1, RopError::InvalidRopSize),   // RopSize includes its own word
        (8, 16, RopError::InvalidHandleTable), // one byte taken from the table
        (13, 2, RopError::InvalidHandleIndex), // output beyond the last slot
    ] {
        let mut malformed = input.clone();
        malformed[offset] = value;
        assert_eq!(
            preflight_rgb_in(&malformed, 256).unwrap_err(),
            BoundsError::Wire(error)
        );
    }
    assert_eq!(
        preflight_rgb_in(&frame(&records, &[EMPTY_HANDLE; 2]), 256).unwrap_err(),
        BoundsError::Wire(RopError::UnsetHandle)
    );
}

#[test]
fn malformed_counts_and_mismatched_response_slots_fail_both_readers() {
    let requests = codec::decode_requests(OPEN).unwrap();
    let input = frame(OPEN, &SLOTS);
    let chain = preflight_rgb_in(&input, 256).unwrap();
    for (offset, value, typed, framed) in [
        (
            6,
            2,
            CodecError::InvalidField,
            BoundsError::Wire(RopError::InvalidPayload),
        ),
        (
            7,
            2,
            CodecError::InvalidField,
            BoundsError::Wire(RopError::InvalidPayload),
        ),
        (
            12,
            0x80,
            CodecError::InvalidString,
            BoundsError::Wire(RopError::InvalidPayload),
        ),
        (
            10,
            3,
            CodecError::InvalidField,
            BoundsError::Wire(RopError::InvalidPayload),
        ),
        (
            1,
            0,
            CodecError::ResponseMismatch,
            BoundsError::ResponseMismatch,
        ),
    ] {
        let mut reply = OPEN_REPLY.to_vec();
        reply[offset] = value;
        assert_eq!(codec::decode_responses(&reply, &requests), Err(typed));
        assert_eq!(chain.preflight_rgb_out(&frame(&reply, &SLOTS)), Err(framed));
    }
}

#[test]
fn open_folder_referrals_share_server_count_and_name_limits() {
    let requests = codec::decode_requests(OPEN).unwrap();
    let input = frame(OPEN, &SLOTS);
    let chain = preflight_rgb_in(&input, 8192).unwrap();
    for (count, len, error) in [
        (256u16, 1, None),
        (257, 1, Some(CodecError::InvalidField)),
        (1, 4096, None),
        (1, 4097, Some(CodecError::StringTooLong)),
    ] {
        let mut reply = OPEN_REPLY[..8].to_vec();
        reply.extend(count.to_le_bytes());
        reply.extend([0, 0]);
        for _ in 0..count {
            reply.resize(reply.len() + len, b'a');
            reply.push(0);
        }
        assert_eq!(codec::decode_responses(&reply, &requests).err(), error);
        assert_eq!(
            chain.preflight_rgb_out(&frame(&reply, &SLOTS)).err(),
            error.map(|_| BoundsError::Wire(RopError::InvalidPayload))
        );
    }
}

const SUBMIT: &[u8] = &[0x32, 7, 2, 0];
const NOW: u64 = 134_000_000_000_000_000;
const GET_PROPERTIES: &[u8] = &[
    7, 7, 2, 0, 0, 1, 0, 2, 0, // GetPropertiesSpecific, message slot 2
    0x40, 0, 0xef, 0x3f, // PidTagDeferredSendTime
    3, 0, 0x36, 0, // PidTagSensitivity
];
const ROW: &[u8] = &[
    7, 2, 0, 0, 0, 0, 0, // success, unflagged
    0x80, 0x96, 0x7f, 0x40, 0x4a, 0x10, 0xdc, 0x01, // NOW + one second
    2, 0, 0, 0, // Private
];

fn context() -> SubmitContext<'static> {
    SubmitContext {
        logon_id: 7,
        input_handle_index: 2,
        sender_mailbox_id: 11,
        actor_address: "author@example.test",
        represented_address: "team@example.test",
        rights: MailboxRights {
            mailbox_id: 22,
            full_access: true,
            send_as: true,
            send_on_behalf: false,
        },
        policy: SubmitPolicy {
            max_recipients: 2,
            max_delay_seconds: 1,
            minimum_sensitivity: Sensitivity::Personal,
            encrypt_from: Some(Sensitivity::Private),
            sent_copy: SentCopyPolicy::Both,
        },
        now_utc_filetime: NOW,
        encryption_verified: true,
    }
}

fn message<'a>(responses: &'a [Response<'a>]) -> Message<'a> {
    let [Response::GetPropertiesSpecific { values, .. }] = responses else {
        panic!("expected one property row");
    };
    Message {
        represented_mailbox_id: 22,
        mode: SendMode::SendAs,
        from: "team@example.test",
        sender: None,
        to: &["reader@example.test"],
        cc: &[],
        bcc: &["archive@example.test"],
        non_attachment_content: b"draft",
        attachments: &[],
        deferred_send_time: Some(&values[0]),
        sensitivity: Some(&values[1]),
    }
}

#[test]
fn decoded_properties_bind_submit_to_live_policy_and_send_rights() {
    let requests = codec::decode_requests(GET_PROPERTIES).unwrap();
    let responses = codec::decode_responses(ROW, &requests).unwrap();
    assert_eq!(codec::encode_responses(&requests, &responses).unwrap(), ROW);
    let msg = message(&responses);
    let mut ctx = context();
    assert_eq!(
        validate_submit_message(SUBMIT, &msg, &ctx),
        Ok(SubmitPlan {
            mode: SendMode::SendAs,
            recipient_count: 2,
            sensitivity: Sensitivity::Private,
            deferred_send_time_utc: Some(NOW + 10_000_000),
            sent_mailbox_ids: vec![11, 22],
        })
    );
    ctx.now_utc_filetime -= 1;
    assert_eq!(
        validate_submit_message(SUBMIT, &msg, &ctx),
        Err(SubmitError::DelayTooLong)
    );
    ctx.now_utc_filetime = NOW;
    ctx.encryption_verified = false;
    assert_eq!(
        validate_submit_message(SUBMIT, &msg, &ctx),
        Err(SubmitError::EncryptionRequired)
    );
    ctx.encryption_verified = true;
    ctx.rights.send_as = false;
    assert_eq!(
        validate_submit_message(SUBMIT, &msg, &ctx),
        Err(SubmitError::SendAsDenied)
    );
}

#[test]
fn flagged_property_failures_cannot_select_submit_defaults() {
    let requests = codec::decode_requests(GET_PROPERTIES).unwrap();
    let mut ctx = context();
    ctx.policy.minimum_sensitivity = Sensitivity::Normal;
    let mut missing_time = vec![7, 2, 0, 0, 0, 0, 1, 1, 0];
    missing_time.extend_from_slice(&ROW[15..]);
    let mut failed_sensitivity = vec![7, 2, 0, 0, 0, 0, 1, 0];
    failed_sensitivity.extend_from_slice(&ROW[7..15]);
    failed_sensitivity.extend([0x0a, 0x0f, 1, 4, 0x80]);
    for (row, error) in [
        (missing_time, SubmitError::InvalidDeferredSendTime),
        (failed_sensitivity, SubmitError::InvalidSensitivity),
    ] {
        let responses = codec::decode_responses(&row, &requests).unwrap();
        assert_eq!(
            validate_submit_message(SUBMIT, &message(&responses), &ctx),
            Err(error)
        );
    }
}

#[test]
fn submit_requires_complete_properties_and_one_matching_unframed_record() {
    let requests = codec::decode_requests(GET_PROPERTIES).unwrap();
    for end in 0..ROW.len() {
        assert_eq!(
            codec::decode_responses(&ROW[..end], &requests),
            Err(CodecError::Truncated)
        );
    }
    assert_eq!(
        codec::decode_responses(&[ROW, SUBMIT].concat(), &requests),
        Err(CodecError::TrailingBytes)
    );
    let responses = codec::decode_responses(ROW, &requests).unwrap();
    let msg = message(&responses);
    let check = |bytes: &[u8]| validate_submit_message(bytes, &msg, &context());
    for end in 0..SUBMIT.len() {
        assert_eq!(check(&SUBMIT[..end]), Err(SubmitError::InvalidRequest));
    }
    assert_eq!(check(&[0x33, 7, 2, 0]), Err(SubmitError::InvalidRequest));
    assert_eq!(
        check(&[SUBMIT, SUBMIT].concat()),
        Err(SubmitError::InvalidRequest)
    );
    assert_eq!(check(&[0x32, 8, 2, 0]), Err(SubmitError::WrongHandle));
    assert_eq!(check(&[0x32, 7, 1, 0]), Err(SubmitError::WrongHandle));
    assert_eq!(
        check(&[0x32, 7, 2, 1]),
        Err(SubmitError::UnsupportedSubmitFlags)
    );
}

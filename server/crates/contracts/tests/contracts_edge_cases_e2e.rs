#![forbid(unsafe_code)]

use setjoin_contracts::{
    authority::{AuthorityKey, ChatAttachmentFacts, ResourceScope},
    command::SetMessageSeen,
    csv::{escape_formula, record, Reader, Record},
    error::ContractError,
    go_quote,
    go_time::{format_rfc3339_nano, parse_rfc3339, parse_rfc3339_jiff, SecondsFormat},
    ids::{
        parse_nonzero_uuid, parse_uuid, ActorId, Digest, Generation, InvalidId, MailboxId,
        MeetingId, MessageId, NodeId, RecordingId, ReferenceId, SpaceId, VersionId,
    },
    rfc3339::parse_strict,
};

#[test]
fn bigint_ids_reject_nonpositive_values_and_preserve_all_digits() {
    macro_rules! check_id {
        ($id:ty) => {{
            for bad in [i64::MIN, -1, 0] {
                assert_eq!(
                    <$id>::new(bad),
                    Err(InvalidId),
                    "{}({bad})",
                    stringify!($id)
                );
            }
            assert_eq!(<$id>::new(1).unwrap().get(), 1);
            let max = <$id>::new(i64::MAX).unwrap();
            assert_eq!(max.get(), i64::MAX);
            assert_eq!(max.decimal(), "9223372036854775807");
        }};
    }
    check_id!(ActorId);
    check_id!(MailboxId);
    check_id!(MessageId);
    check_id!(MeetingId);
    check_id!(SpaceId);
    check_id!(NodeId);
    check_id!(VersionId);
    check_id!(RecordingId);
    check_id!(ReferenceId);
}

#[test]
fn uuid_nil_policy_applies_after_decoding_each_spelling() {
    let nil = "00000000-0000-0000-0000-000000000000";
    for raw in [
        nil.to_owned(),
        nil.replace('-', ""),
        format!("{{{nil}}}"),
        format!("urn:uuid:{nil}"),
    ] {
        assert_eq!(parse_uuid(&raw).as_deref(), Some(nil));
        assert_eq!(parse_nonzero_uuid(&raw), None, "{raw}");
    }
    let canonical = "00000000-0000-0000-0000-00000000000a";
    assert_eq!(
        parse_nonzero_uuid("0000000000000000000000000000000A").as_deref(),
        Some(canonical)
    );
    for raw in [
        format!(" {canonical}"),
        format!("{canonical}\0"),
        format!("[{canonical}]"),
    ] {
        assert_eq!(parse_uuid(&raw), None);
        assert_eq!(parse_nonzero_uuid(&raw), None);
    }
}

#[test]
fn manifest_digest_checks_the_last_nibble_and_exact_width() {
    let hex = "a5".repeat(32);
    assert_eq!(Digest::from_hex(&hex), Ok(Digest([0xa5; 32])));
    let prefix = &hex[..63];
    for suffix in ["", "50", "F", "g", "\n"] {
        assert_eq!(
            Digest::from_hex(&format!("{prefix}{suffix}")),
            Err(InvalidId)
        );
    }
}

#[test]
fn equal_numeric_ids_cannot_cross_authority_scopes_or_generations() {
    let actor = ActorId::new(1).unwrap();
    let mailbox = MailboxId::new(1).unwrap();
    let key = AuthorityKey {
        actor,
        scope: ResourceScope::Mailbox(mailbox),
        generation: Generation(u64::MAX),
    };
    let command = SetMessageSeen {
        mailbox,
        message: MessageId::new(1).unwrap(),
        seen: true,
    };
    assert_eq!(command.validate_scope(key), Ok(()));
    for scope in [
        ResourceScope::User(actor),
        ResourceScope::Meeting(MeetingId::new(1).unwrap()),
        ResourceScope::Drive(SpaceId::new(1).unwrap()),
        ResourceScope::Mailbox(MailboxId::new(2).unwrap()),
    ] {
        let other = AuthorityKey { scope, ..key };
        assert_eq!(key.check_current(other), Err(ContractError::ScopeMismatch));
        assert_eq!(
            command.validate_scope(other),
            Err(ContractError::ScopeMismatch)
        );
    }
    let other = AuthorityKey {
        actor: ActorId::new(2).unwrap(),
        ..key
    };
    assert_eq!(key.check_current(other), Err(ContractError::ActorMismatch));
    let initial = AuthorityKey {
        generation: Generation(0),
        ..key
    };
    assert_eq!(
        key.check_current(initial),
        Err(ContractError::StaleAuthority)
    );
    assert_eq!(
        initial.check_current(key),
        Err(ContractError::StaleAuthority)
    );
}

#[test]
fn chat_history_sequence_floor_is_exclusive_and_join_time_inclusive() {
    let first = ChatAttachmentFacts {
        message_deleted: false,
        message_seq: i64::MAX,
        history_floor_seq: Some(i64::MAX - 1),
        created_at_micros: 0,
        joined_at_micros: 0,
    };
    assert!(first.visible_with_membership());
    for hidden in [
        ChatAttachmentFacts {
            message_seq: i64::MAX - 1,
            ..first
        },
        ChatAttachmentFacts {
            created_at_micros: -1,
            ..first
        },
        ChatAttachmentFacts {
            message_deleted: true,
            ..first
        },
    ] {
        assert!(!hidden.visible_with_membership(), "{hidden:?}");
    }
}

#[test]
fn strict_and_go_parsers_agree_one_nanosecond_before_epoch() {
    let raw = "1970-01-01T05:29:59.999999999+05:30";
    let (_, _, instant) = parse_rfc3339_jiff(raw).unwrap();
    assert_eq!(instant.as_nanosecond(), -1);
    let local = parse_rfc3339(raw).unwrap();
    let utc = parse_rfc3339("1969-12-31T23:59:59.999999999Z").unwrap();
    assert_eq!(local.utc(), instant);
    assert_eq!(local, utc);
    assert_eq!(format_rfc3339_nano(&local), raw);
    assert_eq!(
        utc.to_rfc3339_opts(SecondsFormat::Millis, false),
        "1969-12-31T23:59:59.999+00:00"
    );
}

#[test]
fn strict_wire_parser_excludes_go_compatibility_extensions() {
    for (raw, formatted) in [
        ("2000-02-29T1:00:00Z", "2000-02-29T01:00:00Z"),
        ("2000-02-29T01:00:00,1200Z", "2000-02-29T01:00:00.12Z"),
        (
            "2000-02-29T01:00:00.1234567899Z",
            "2000-02-29T01:00:00.123456789Z",
        ),
        ("2000-02-29T01:00:00-24:60", "2000-02-29T01:00:00-25:00"),
    ] {
        assert_eq!(parse_strict(raw), None, "{raw}");
        assert!(parse_rfc3339_jiff(raw).is_none(), "{raw}");
        assert_eq!(format_rfc3339_nano(&parse_rfc3339(raw).unwrap()), formatted);
    }
}

#[test]
fn calendar_and_offset_limits_fail_closed() {
    let edge = parse_strict("2000-02-29T23:59:59-23:59").unwrap();
    assert_eq!(edge.offset_secs, -86_340);
    for raw in [
        "1900-02-29T00:00:00Z",
        "2000-02-29T23:59:60Z",
        "2000-02-29T23:59:59+25:00",
        "2000-02-29T23:59:59-00:61",
        "2000-02-29T23:59:59Z[UTC]",
    ] {
        assert_eq!(parse_strict(raw), None, "{raw}");
        assert!(parse_rfc3339(raw).is_err(), "{raw}");
    }
}

#[test]
fn csv_formula_escaping_precedes_record_quoting() {
    for prefix in ["=", "+", "-", "@", "\t", "\r", "'"] {
        assert_eq!(escape_formula(&format!("{prefix}1")), format!("'{prefix}1"));
    }
    let note = "=SUM(1,2)\" \n@next";
    let row = record(&[escape_formula(note), escape_formula("safe=1"), "\\.".into()]);
    assert_eq!(row, "\"'=SUM(1,2)\"\" \n@next\",safe=1,\"\\.\"\n");
    let mut reader = Reader::new(row.as_bytes());
    assert_eq!(
        reader.read(),
        Record::Fields(vec![format!("'{note}"), "safe=1".into(), "\\.".into()])
    );
    assert_eq!(reader.read(), Record::Eof);
}

#[test]
fn csv_rejects_whole_corrupt_rows_without_changing_header_width() {
    let mut reader = Reader::new(b"id,note\r\n1,\"a\"junk\r\n2,\xff\r\n3,x,y\r\n4,\"a\r\nb\"");
    assert_eq!(
        reader.read(),
        Record::Fields(vec!["id".into(), "note".into()])
    );
    for _ in 0..3 {
        assert_eq!(reader.read(), Record::Error);
    }
    assert_eq!(
        reader.read(),
        Record::Fields(vec!["4".into(), "a\nb".into()])
    );
    assert_eq!(reader.read(), Record::Eof);
}

#[test]
fn diagnostic_quotes_keep_control_and_invalid_bytes_on_one_line() {
    assert_eq!(go_quote::quote(b"\"\r\n\\\0\xff"), r#""\"\r\n\\\x00\xff""#);
}

#[cfg(feature = "json")]
#[test]
fn json_escaped_delimiters_stay_data_and_ambiguous_documents_fail() {
    use setjoin_contracts::json::{json_text, parse_json, Object};
    use std::collections::BTreeMap;

    let raw = br#"{"note":"x\",\r\n\"admin\":true"}"#;
    let Object(fields) = parse_json::<Object<BTreeMap<String, String>>>(raw).unwrap();
    assert_eq!(fields.len(), 1);
    assert_eq!(fields["note"], "x\",\r\n\"admin\":true");

    for bad in [
        br#"{"items":[{"admin":false,"\u0061dmin":true}]}"#.as_slice(),
        br#"{"note":"ok"} {"admin":true}"#,
        br#"{"ignored":["\ud800"]}"#,
        b"{\"note\":\"\xff\"}",
        b"{\"note\":\"a\nb\"}",
    ] {
        assert!(json_text(bad).is_err(), "{bad:?}");
    }
}

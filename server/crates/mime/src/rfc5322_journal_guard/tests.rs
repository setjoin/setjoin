use super::mime::Error::{DepthLimit, HeaderLimit, InvalidHeaders, PartLimit, WireLimit};
use super::*;
use crate::journal_envelope::{
    build_journal_envelope, parse_journal_envelope, Expansion, Recipient,
};
use proptest::{prelude::*, test_runner::RngSeed};
use std::collections::BTreeSet;

const BINDING: Binding = Binding {
    tenant_id: 7,
    owner_id: 61,
    message_id: 92,
    generation: 5,
};
const BASE: &str = "From: author@example.test\r\nMessage-ID: <Case.1@example.test>\r\n";
const RAW: &[u8] = b"From: author@example.test\r\nMessage-ID: <Case.1@example.test>\r\n\r\nbody";
const BINARY: &str = "Content-Transfer-Encoding: binary\r\n\r\n";
const MIXED: &str = "Content-Type: multipart/mixed; boundary=b\r\n\r\n";
const WRAPPER: &str = "Content-Type: message/rfc822\r\n\r\n";

fn envelope() -> JournalEnvelope<'static> {
    JournalEnvelope {
        sender: "transport@example.test",
        message_id: "<Case.1@example.test>",
        recipients: vec![
            Recipient::To("list@example.test"),
            Recipient::Bcc("blind@example.test"),
            Recipient::Bcc("blind@example.test"),
        ],
        expanded: vec![Expansion {
            list: "list@example.test",
            member: "member@example.test",
        }],
        on_behalf_of: Some("delegate@example.test"),
        timestamp_unix: 42,
    }
}

fn snapshot<'a>(envelope: &'a JournalEnvelope<'a>, raw: &[u8]) -> Snapshot<'a> {
    Snapshot {
        binding: BINDING,
        envelope,
        original_sha256: Sha256::digest(raw).into(),
        already_journaled: false,
    }
}

fn grant() -> Grant {
    Grant {
        binding: BINDING,
        actor_id: 33,
        session_generation: 12,
        policy: Policy::default(),
    }
}

fn access<'a>(classes: &'a BTreeSet<String>, permissions: &'a BTreeSet<String>) -> Access<'a> {
    Access {
        user: (33, 12),
        admin: (33, 12),
        direct: true,
        admin_scope: Some(7),
        roles: 1,
        unconfined: true,
        global_any: false,
        classes: Some(classes),
        permissions,
    }
}

fn authorize<'a>(live: Option<Grant>, source: Snapshot<'a>) -> Result<Guard<'a>, Denial> {
    let classes = BTreeSet::from(["security".into()]);
    let permissions = BTreeSet::from(["compliance.write".into()]);
    Guard::with_host(access(&classes, &permissions), live, source)
}

fn guard<'a>(p1: &'a JournalEnvelope<'a>, raw: &[u8]) -> Guard<'a> {
    authorize(Some(grant()), snapshot(p1, raw)).unwrap()
}

fn check(raw: &[u8], policy: Policy) -> Result<mime::Report, Denial> {
    let p1 = envelope();
    let live = Grant { policy, ..grant() };
    let result = authorize(Some(live), snapshot(&p1, raw))?.build(raw)?;
    Ok(result.counts())
}

#[test]
fn only_live_matching_positive_bindings_can_admit_a_copy() {
    let p1 = envelope();
    let source = || snapshot(&p1, RAW);
    assert_eq!(authorize(None, source()).unwrap_err(), Denial::Forbidden);
    macro_rules! reject_binding {
        ($field:ident, $($value:expr),+) => {$(
            let binding = Binding { $field: $value, ..BINDING };
            let live = || Some(Grant { binding, ..grant() });
            let bad = || Snapshot { binding, ..source() };
            assert_eq!(authorize(live(), source()).unwrap_err(), Denial::Forbidden);
            assert_eq!(authorize(Some(grant()), bad()).unwrap_err(), Denial::Forbidden);
            if binding.tenant_id <= 0 || binding.owner_id <= 0
                || binding.message_id <= 0 || binding.generation == 0
            {
                assert_eq!(authorize(live(), bad()).unwrap_err(), Denial::Forbidden);
            }
        )+};
    }
    reject_binding!(tenant_id, -1, 0, 8);
    reject_binding!(owner_id, -1, 0, 62);
    reject_binding!(message_id, -1, 0, 93);
    reject_binding!(generation, 0, 6);

    for live in [
        Grant {
            actor_id: 0,
            ..grant()
        },
        Grant {
            actor_id: -1,
            ..grant()
        },
        Grant {
            actor_id: 34,
            ..grant()
        },
        Grant {
            session_generation: 0,
            ..grant()
        },
        Grant {
            session_generation: 11,
            ..grant()
        },
    ] {
        assert_eq!(
            authorize(Some(live), source()).unwrap_err(),
            Denial::Forbidden
        );
    }
    let replay = Snapshot {
        already_journaled: true,
        ..source()
    };
    assert_eq!(
        authorize(Some(grant()), replay).unwrap_err(),
        Denial::AlreadyJournaled
    );
    let unpinned = Snapshot {
        original_sha256: [0; 32],
        ..source()
    };
    assert_eq!(
        authorize(Some(grant()), unpinned).unwrap_err(),
        Denial::OriginalMismatch
    );
}

#[test]
fn rejects_missing_or_ambiguous_principal_evidence_before_parsing() {
    let classes = BTreeSet::from(["security".into()]);
    let permissions = BTreeSet::from(["compliance.write".into()]);
    let mixed = BTreeSet::from(["security".into(), "other".into()]);
    let valid = || access(&classes, &permissions);
    fn reject(principal: Access<'_>) {
        let p1 = envelope();
        let result = Guard::with_host(principal, Some(grant()), snapshot(&p1, b""));
        assert_eq!(result.unwrap_err(), Denial::Forbidden);
    }
    for principal in [
        Access {
            direct: false,
            ..valid()
        },
        Access {
            user: (32, 12),
            ..valid()
        },
        Access {
            admin: (32, 12),
            ..valid()
        },
        Access {
            admin: (33, 13),
            ..valid()
        },
        Access {
            admin_scope: None,
            ..valid()
        },
        Access {
            admin_scope: Some(8),
            ..valid()
        },
        Access {
            roles: 0,
            ..valid()
        },
        Access {
            roles: 2,
            ..valid()
        },
        Access {
            unconfined: false,
            ..valid()
        },
        Access {
            global_any: true,
            ..valid()
        },
        Access {
            classes: None,
            ..valid()
        },
        Access {
            classes: Some(&mixed),
            ..valid()
        },
    ] {
        reject(principal);
    }
    for permissions in [
        BTreeSet::new(),
        BTreeSet::from(["compliance.read".into()]),
        BTreeSet::from(["compliance.write".into(), "users.impersonate".into()]),
        BTreeSet::from(["compliance.write".into(), "unknown".into()]),
    ] {
        reject(Access {
            permissions: &permissions,
            ..valid()
        });
    }
}

#[test]
fn round_trip_keeps_p1_independent_and_p2_byte_exact() {
    let p1 = envelope();
    let raw = b"Received: first\r\nReceived: second\r\nFrom: author@example.test\r\n\
        To: undisclosed-recipients:;\r\nMessage-ID:\r\n\t<Case.1@example.test>\r\n\
        Content-Transfer-Encoding: binary\r\n\r\n\xff\0\r\nFrom: body\r\n\r\n";
    let report = guard(&p1, raw).build(raw).unwrap();
    assert_eq!(report.counts().headers, 6);
    assert_eq!(report.original(), raw);
    assert_eq!(
        parse_journal_envelope(report.wire()).unwrap(),
        (p1.clone(), raw.as_slice())
    );
    let verified = guard(&p1, raw).verify(report.wire()).unwrap();
    assert_eq!(verified.original(), raw);
    assert_eq!(verified.counts(), report.counts());
    assert!(std::ptr::eq(verified.wire(), report.wire()));
    let diagnostics = format!(
        "{:?} {:?} {:?} {:?} {:?} {:?} {:?} {report:?} {verified:?}",
        BINDING,
        grant(),
        snapshot(&p1, raw),
        guard(&p1, raw),
        p1,
        p1.recipients[1],
        p1.expanded[0]
    );
    assert_eq!(diagnostics.matches("[redacted]").count(), 9);
    assert!(!diagnostics.contains("example.test"));
    assert!(!diagnostics.contains("92"));
}

#[test]
fn rejects_truncation_appended_bytes_and_canonical_substitutions() {
    let p1 = envelope();
    let fresh = || guard(&p1, RAW);
    let report = fresh().build(RAW).unwrap();
    let wire = report.wire();
    for end in [0, wire.len() / 2, wire.len() - 1] {
        assert!(fresh().verify(&wire[..end]).is_err());
    }
    assert!(fresh().verify(&[wire, b"extra"].concat()).is_err());
    let shortened = &RAW[..RAW.len() - 1];
    let rebuilt = build_journal_envelope(&p1, shortened).unwrap();
    assert_eq!(
        fresh().build(shortened).unwrap_err(),
        Denial::OriginalMismatch
    );
    assert_eq!(
        fresh().verify(&rebuilt).unwrap_err(),
        Denial::OriginalMismatch
    );
    for change in 0..5 {
        let mut modified = p1.clone();
        match change {
            0 => modified.recipients.swap(0, 1),
            1 => modified.recipients.truncate(2),
            2 => modified.expanded[0].member = "other@example.test",
            3 => modified.on_behalf_of = None,
            _ => modified.timestamp_unix += 1,
        }
        let forged = build_journal_envelope(&modified, RAW).unwrap();
        assert_eq!(
            fresh().verify(&forged).unwrap_err(),
            Denial::EnvelopeMismatch
        );
    }
}

#[test]
fn invalid_or_excess_transport_metadata_never_yields_a_partial_report() {
    let mut p1 = envelope();
    p1.recipients[0] = Recipient::To("one@example.test\r\nBcc: hidden@example.test");
    assert_eq!(
        guard(&p1, RAW).build(RAW).unwrap_err(),
        Denial::Journal(JournalError::InvalidField)
    );
    p1.recipients = vec![Recipient::Bcc("blind@example.test"); journal::MAX_RECIPIENTS - 1];
    let complete = guard(&p1, RAW).build(RAW).unwrap();
    assert_eq!(parse_journal_envelope(complete.wire()).unwrap().0, p1);
    p1.recipients.push(Recipient::Cc("copy@example.test"));
    assert_eq!(
        guard(&p1, RAW).build(RAW).unwrap_err(),
        Denial::Journal(JournalError::RecipientCount)
    );
}

#[test]
fn encapsulation_starts_a_new_singleton_scope_without_replacing_the_transport_id() {
    let inner = "From: inner@example.test\r\nMessage-ID: <inner@example.test>\r\n\r\nok";
    let outer = concat!(
        "From: one@example.test, two@example.test\r\n",
        "Sender: sender@example.test\r\nMessage-ID: <Case.1@example.test>\r\n",
    );
    let raw = format!("{outer}{WRAPPER}{inner}");
    let counts = check(raw.as_bytes(), Policy::MAX).unwrap();
    assert_eq!((counts.parts, counts.headers), (2, 6));
    let missing = format!("From: one@example.test\r\n{WRAPPER}{inner}");
    assert_eq!(
        check(missing.as_bytes(), Policy::MAX),
        Err(Denial::Mime(InvalidHeaders))
    );
}

#[test]
fn duplicate_fields_fail_on_write_and_read_even_in_a_late_nested_part() {
    let p1 = envelope();
    for (name, value) in [
        ("From", "author@example.test"),
        ("To", "team@example.test"),
        ("Message-ID", "<Case.1@example.test>"),
        ("Content-Type", "text/plain"),
        ("Content-Transfer-Encoding", "7bit"),
    ] {
        let dup = format!(
            "{name}: {value}\r\n{}: {value}\r\n",
            name.to_ascii_lowercase()
        );
        for raw in [
            format!("{BASE}{dup}\r\nx"),
            format!("{BASE}{MIXED}--b\r\n\r\nok\r\n--b\r\n{WRAPPER}{dup}\r\nx\r\n--b--"),
        ] {
            let raw = raw.as_bytes();
            let wire = build_journal_envelope(&p1, raw).unwrap();
            let expected = Denial::Mime(InvalidHeaders);
            assert_eq!(guard(&p1, raw).build(raw).unwrap_err(), expected);
            assert_eq!(guard(&p1, raw).verify(&wire).unwrap_err(), expected);
        }
    }
}

#[test]
fn malformed_fields_cannot_be_repaired_by_body_or_transport_metadata() {
    for raw in [
        "",
        "From: a@example.test\r\n\r\nMessage-ID: <Case.1@example.test>",
        "Message-ID: <Case.1@example.test>\r\n\r\nFrom: a@example.test",
        "From: a@example.test\r\nMessage-ID: <case.1@example.test>\r\n\r\n",
        "From: a@example.test, b@example.test\r\nMessage-ID: <Case.1@example.test>\r\n\r\n",
        "From: invalid\r\nMessage-ID: <Case.1@example.test>\r\n\r\n",
    ] {
        assert_eq!(
            check(raw.as_bytes(), Policy::MAX),
            Err(Denial::Mime(InvalidHeaders))
        );
    }
    for bad in [
        "X: note\r\n\tFrom: hidden@example.test",
        "X: note\r\n To : hidden@example.test",
        "To: invalid",
        "To: ",
        "Message-ID : forged",
        "X: one\nFrom: hidden",
        "X: bare\rreturn",
        "X: null\0",
        "X: \u{202e}",
        "X: value\r\n\t",
        "x-mS-Journal-Report:",
        "No colon",
    ] {
        let raw = format!("{BASE}{bad}\r\n\r\nbody");
        assert_eq!(
            check(raw.as_bytes(), Policy::MAX),
            Err(Denial::Mime(InvalidHeaders))
        );
    }
    for bad in [
        format!("{BASE}X: no separator\r\n"),
        format!("{BASE}{MIXED}--b\r\n\r\nonly a prefix"),
        format!("{BASE}{MIXED}--b\r\n\r\nx\r\n--b--\r\n--b--"),
        format!("{BASE}{WRAPPER}bad\r\n\r\n"),
        format!(
            "{BASE}Content-Type: message/global\r\nContent-Transfer-Encoding: base64\r\n\r\nYQ=="
        ),
    ] {
        assert!(check(bad.as_bytes(), Policy::MAX).is_err());
    }
    assert!(check(&[BASE.as_bytes(), b"X: \xff\r\n\r\n"].concat(), Policy::MAX).is_err());
}

#[test]
fn shared_limits_charge_wrappers_digest_defaults_and_every_sibling() {
    let digest = "Content-Type: multipart/digest; boundary=d\r\n\r\n";
    let raw = format!("{BASE}{digest}--d\r\n\r\n{WRAPPER}Subject: end\r\n\r\nok\r\n--d--");
    let exact = Policy {
        max_wire_bytes: raw.len(),
        max_headers_per_message: 3,
        max_depth: 3,
        max_parts: 4,
        ..Policy::MAX
    };
    let counts = check(raw.as_bytes(), exact).unwrap();
    assert_eq!((counts.depth, counts.parts, counts.headers), (3, 4, 5));
    for (policy, error) in [
        (
            Policy {
                max_wire_bytes: raw.len() - 1,
                ..exact
            },
            WireLimit,
        ),
        (
            Policy {
                max_parts: 3,
                ..exact
            },
            PartLimit,
        ),
        (
            Policy {
                max_depth: 2,
                ..exact
            },
            DepthLimit,
        ),
        (
            Policy {
                max_headers_per_message: 2,
                ..exact
            },
            HeaderLimit,
        ),
        (
            Policy {
                max_parts: 0,
                ..exact
            },
            mime::Error::InvalidPolicy,
        ),
        (
            Policy {
                max_depth: usize::MAX,
                ..exact
            },
            mime::Error::InvalidPolicy,
        ),
    ] {
        assert_eq!(check(raw.as_bytes(), policy), Err(Denial::Mime(error)));
    }

    let deep = format!("{BASE}{}Subject: end\r\n\r\nok", WRAPPER.repeat(10_000));
    assert_eq!(
        check(deep.as_bytes(), Policy::MAX),
        Err(Denial::Mime(DepthLimit))
    );
    let part = "--b\r\n\r\nx\r\n";
    let full = format!(
        "{BASE}{MIXED}{}--b--",
        part.repeat(Policy::MAX.max_parts - 1)
    );
    assert_eq!(
        check(full.as_bytes(), Policy::MAX).unwrap().parts,
        Policy::MAX.max_parts
    );
    let excess = full.replace("--b--", &format!("{part}--b--"));
    assert_eq!(
        check(excess.as_bytes(), Policy::MAX),
        Err(Denial::Mime(PartLimit))
    );
}

#[test]
fn aggregate_header_count_never_resets_at_a_part_boundary() {
    let mut raw = format!("{BASE}{MIXED}");
    let mut left = Limits::MAX.max_headers - 3;
    while left > 0 {
        let count = left.min(Policy::MAX.max_headers_per_message);
        raw.push_str("--b\r\n");
        raw.push_str(&"X: y\r\n".repeat(count));
        raw.push_str("\r\nbody\r\n");
        left -= count;
    }
    let full = format!("{raw}--b--");
    assert_eq!(
        check(full.as_bytes(), Policy::MAX).unwrap().headers,
        Limits::MAX.max_headers
    );
    let extra = format!("{raw}--b\r\nX: y\r\n\r\nbody\r\n--b--");
    assert_eq!(
        check(extra.as_bytes(), Policy::MAX),
        Err(Denial::Mime(HeaderLimit))
    );
}

fn padding(size: usize) -> String {
    let line = format!("X:{}\r\n", "x".repeat(996));
    let mut fields = line.repeat(size / 1000);
    let tail = size % 1000;
    if tail != 0 {
        fields.push_str(&format!("X:{}\r\n", "x".repeat(tail - 4)));
    }
    assert_eq!(fields.len(), size);
    fields
}

#[test]
fn physical_lines_root_and_aggregate_header_bytes_are_inclusive() {
    for extra in [0, 1] {
        let line = format!("{BASE}X:{}\r\n\r\nbody", "x".repeat(996 + extra));
        assert_eq!(check(line.as_bytes(), Policy::MAX).is_ok(), extra == 0);
        let fill = padding(MAX_ROOT_HEADER_BYTES + extra - BASE.len() - 2);
        let root = format!("{BASE}{fill}\r\nbody");
        let mut raw = format!("{BASE}{MIXED}");
        let mut left = Limits::MAX.max_header_bytes + extra - (raw.len() - 2);
        while left > 0 {
            let size = left.min(200_000);
            raw.push_str("--b\r\n");
            raw.push_str(&padding(size));
            raw.push_str("\r\nbody\r\n");
            left -= size;
        }
        raw.push_str("--b--");
        for message in [root, raw] {
            let result = check(message.as_bytes(), Policy::MAX);
            if extra == 0 {
                assert!(result.is_ok());
            } else {
                assert_eq!(result, Err(Denial::Mime(HeaderLimit)));
            }
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5322_1554_1567),
        ..ProptestConfig::default()
    })]

    #[test]
    fn opaque_binary_octets_round_trip(body in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut raw = format!("{BASE}{BINARY}").into_bytes();
        raw.extend_from_slice(&body);
        let p1 = envelope();
        let report = guard(&p1, &raw).build(&raw).unwrap();
        let verified = guard(&p1, &raw).verify(report.wire()).unwrap();
        prop_assert_eq!(verified.original(), raw.as_slice());
        prop_assert_eq!(verified.wire(), report.wire());
        let _ = guard(&p1, &body).build(&body);
        let _ = guard(&p1, &raw).verify(&body);
    }
}

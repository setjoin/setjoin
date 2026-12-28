#![forbid(unsafe_code)]

use std::sync::Arc;

use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::Value;
use setjoin_blobs::{
    content::serve_live_ranges,
    gc::{is_bare_sha256, is_inline_message, is_s3_object_lock_403, GcMode},
    retention::{self, Config, BLOB_STAGING_PREFIX},
    sql::BLOB_OWNED,
    store::{Body, S3Store},
};
use setjoin_mime::office::{
    assess_office_open_with_limits, AdmissionOutcome, AdmissionReason, Integrity,
    OfficePreflightLimits, OfficePreflightReport, OfficePreflightRequest, OriginalLocator,
    PermissionFacts, PermissionState,
};
use tokio_postgres::{Client, NoTls, Transaction};
use tokio_util::sync::CancellationToken;

// Published SHA-256 vector for "abc", also a one-field CSV record.
const KEY: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const MANIFEST: &str = include_str!("../../../../../config/blob-reference-manifest.json");

// Exercise the byte consumer independently of PUT. A valid key alone says
// nothing about whether the retrieved bytes belong to that key.
fn inspect_csv(bytes: &[u8], mime: &str, max_input_bytes: usize) -> OfficePreflightReport {
    assess_office_open_with_limits(
        &OfficePreflightRequest {
            original: &OriginalLocator {
                space_id: 1,
                node_id: 2,
                version_id: 3,
                content_sha256: KEY.into(),
            },
            display_name: "record.csv",
            declared_mime: Some(mime),
            declared_size: Some(3),
            bytes,
            permissions: PermissionFacts {
                read: PermissionState::Allowed,
                download: PermissionState::Allowed,
                edit: PermissionState::Allowed,
            },
        },
        &OfficePreflightLimits {
            max_input_bytes,
            ..Default::default()
        },
    )
}

#[tokio::test]
async fn verified_digest_is_the_canonical_key_only_without_bucket_or_staging_prefix() {
    let report = inspect_csv(b"abc", "text/csv; charset=utf-8", 3);
    assert!(report
        .reasons
        .contains(&AdmissionReason::CsvRequiresExternalApplication));
    let digest = report.actual_sha256.unwrap();
    assert_eq!(digest, KEY);
    assert!(is_bare_sha256(&digest));

    let store = S3Store::new("https://objects.example.com", "mailblobs", "", "").unwrap();
    let reference = store.blob_reference(&digest);
    assert_eq!(reference, format!("mailblobs/{KEY}"));
    for invalid in [
        reference,
        format!("{BLOB_STAGING_PREFIX}{KEY}"),
        KEY.to_ascii_uppercase(),
        KEY[1..].to_owned(),
        format!("{KEY}0"),
        format!("g{}", &KEY[1..]),
        format!("{}\0", &KEY[..63]),
    ] {
        assert!(!is_bare_sha256(&invalid), "{invalid:?}");
    }
}

#[tokio::test]
async fn same_length_bit_flip_fails_identity_even_with_a_well_formed_digest() {
    let report = inspect_csv(b"abb", "text/csv", 3);
    let observed = report.actual_sha256.unwrap();
    assert!(is_bare_sha256(&observed));
    assert_ne!(observed, KEY);
    assert_eq!(report.integrity, Integrity::IdentityMismatch);
    assert_eq!(report.outcome, AdmissionOutcome::Blocked);
    assert!(report
        .reasons
        .contains(&AdmissionReason::ContentDigestMismatch));
    assert!(!report.writeback.permitted);

    let request = Request::builder()
        .method(Method::GET)
        .header("if-match", format!("\"{observed}\""))
        .header("range", "bytes=0-1")
        .body(empty())
        .unwrap();
    let response = Response::builder()
        .header("etag", format!("\"{KEY}\""))
        .header("content-length", "3")
        .body(empty())
        .unwrap();
    let store = S3Store::new("https://objects.example.com", "mailblobs", "", "").unwrap();
    let response = serve_live_ranges(
        &request,
        response,
        Arc::new(store),
        KEY,
        3,
        CancellationToken::new(),
        (),
    )
    .await
    .unwrap_or_else(|_| panic!("failed to evaluate If-Match"));
    assert_eq!(response.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(!response.headers().contains_key("content-length"));
    assert!(!response.headers().contains_key("content-range"));
    assert!(response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());
}

#[test]
fn csv_consumer_checks_length_and_budget_before_hashing_then_checks_media_type() {
    let truncated = inspect_csv(b"ab", "text/csv", 3);
    assert_eq!(truncated.outcome, AdmissionOutcome::Blocked);
    assert!(truncated
        .reasons
        .contains(&AdmissionReason::DeclaredSizeMismatch));
    assert!(truncated.actual_sha256.is_none());

    let oversized = inspect_csv(b"abc", "text/csv", 2);
    assert_eq!(oversized.integrity, Integrity::LimitExceeded);
    assert!(oversized.reasons.contains(&AdmissionReason::InputTooLarge));
    assert!(oversized.actual_sha256.is_none());
    assert!(!oversized.writeback.permitted);

    let mislabeled = inspect_csv(b"abc", "application/msword", 3);
    assert_eq!(mislabeled.actual_sha256.as_deref(), Some(KEY));
    assert!(is_bare_sha256(mislabeled.actual_sha256.as_deref().unwrap()));
    assert_eq!(mislabeled.outcome, AdmissionOutcome::Blocked);
    assert!(mislabeled
        .reasons
        .contains(&AdmissionReason::FormatMismatch));
}

fn empty() -> Body {
    Empty::<Bytes>::new()
        .map_err(|never| match never {})
        .boxed()
}

#[tokio::test]
async fn live_head_clamps_the_last_byte_and_strips_immutable_headers_past_eof() {
    let store = Arc::new(S3Store::new("https://objects.example.com", "mailblobs", "", "").unwrap());
    for (range, status, expected) in [
        ("bytes=2-9", StatusCode::PARTIAL_CONTENT, "bytes 2-2/3"),
        ("bytes=3-", StatusCode::RANGE_NOT_SATISFIABLE, "bytes */3"),
    ] {
        let request = Request::builder()
            .method(Method::HEAD)
            .header("range", range)
            .body(empty())
            .unwrap();
        let response = Response::builder()
            .header("content-type", "text/csv")
            .header("etag", format!("\"{KEY}\""))
            .header("cache-control", "private, immutable")
            .body(empty())
            .unwrap();
        let response = serve_live_ranges(
            &request,
            response,
            store.clone(),
            KEY,
            3,
            CancellationToken::new(),
            (),
        )
        .await
        .unwrap_or_else(|_| panic!("HEAD failed for {range}"));
        assert_eq!(response.status(), status);
        let headers = response.headers();
        assert_eq!(headers["content-range"], expected);
        if status == StatusCode::PARTIAL_CONTENT {
            assert_eq!(headers["content-length"], "1");
            assert_eq!(headers["content-type"], "text/csv");
        } else {
            assert!(!headers.contains_key("etag"));
            assert_eq!(headers["cache-control"], "no-store");
            assert_eq!(headers["content-type"], "text/plain; charset=utf-8");
        }
        assert!(response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .is_empty());
    }
}

#[test]
fn manifest_protects_downloadable_references_but_not_accounting_or_gc_state() {
    let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
    let roots = manifest["live_roots"].as_array().unwrap();
    for (table, column) in [
        ("message_attachments", "blob_sha256"),
        ("contacts", "avatar_sha256"),
    ] {
        assert!(roots
            .iter()
            .any(|r| r["table"] == table && r["column"] == column));
    }
    let internal = manifest["blobs_internal"].as_array().unwrap();
    for table in ["blob_gc_state", "blob_user_charges", "blob_dedup_uploads"] {
        assert!(
            internal
                .iter()
                .any(|r| r["table"] == table && r["column"] == "blob_sha256"),
            "{table}"
        );
    }
    for entry in internal {
        assert!(
            !roots
                .iter()
                .any(|r| r["table"] == entry["table"] && r["column"] == entry["column"]),
            "{entry}"
        );
    }
}

#[test]
fn raw_message_roots_require_bare_keys_and_inline_mail_never_qualifies() {
    let manifest: Value = serde_json::from_str(MANIFEST).unwrap();
    let roots = manifest["live_roots"].as_array().unwrap();
    let mut approvals = roots
        .iter()
        .filter(|r| r["table"] == "approval_requests" && r["column"] == "payload");
    assert_eq!(
        approvals.next().and_then(|r| r["predicate"].as_str()),
        Some(
            "ar.consumer_type='mail.external_send' AND ar.status IN ('pending','approved') AND ar.payload->>'p_raw_ref' = p_sha256"
        )
    );
    assert!(approvals.next().is_none());
    for table in [
        "messages",
        "outbound_queue",
        "outbound_queue_hot",
        "journal_queue",
        "held_inbound_messages",
    ] {
        assert!(
            roots
                .iter()
                .any(|r| r["table"] == table && r["column"] == "raw_ref"),
            "{table}"
        );
    }
    assert!(is_bare_sha256(KEY));
    assert!(!is_inline_message(KEY));
    for newline in ["\r", "\n", "\r\n"] {
        let raw = format!("Subject: {KEY}{newline}{newline}abc");
        assert!(is_inline_message(&raw));
        assert!(!is_bare_sha256(&raw));
    }
}

async fn test_db() -> Option<Client> {
    let Some(dsn) = std::env::var("TEST_DB_DSN")
        .ok()
        .filter(|s| !s.trim().is_empty())
    else {
        if matches!(std::env::var("REQUIRE_DB").as_deref(), Ok("1" | "true")) {
            panic!("REQUIRE_DB requires TEST_DB_DSN");
        }
        eprintln!("CONFORMANCE-SKIP blobs_gc_manifest_e2e missing TEST_DB_DSN");
        return None;
    };
    let (client, connection) = tokio_postgres::connect(&dsn, NoTls)
        .await
        .unwrap_or_else(|_| panic!("failed to connect to TEST_DB_DSN"));
    tokio::spawn(connection);
    Some(client)
}

async fn account(tx: &Transaction<'_>) -> (i64, i64) {
    let row = tx
        .query_one(
            "SELECT (a->>'user_id')::bigint, (a->>'mailbox_id')::bigint
             FROM provision_account(gen_random_uuid()::text || '@gc-' || txid_current() || '.test') AS a",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

async fn seed_blob(tx: &Transaction<'_>) -> String {
    tx.query_one(
        "INSERT INTO blobs (sha256, minio_ref, size_bytes, content_type)
         SELECT sha, 'mailblobs/' || sha, 3, 'image/png'
         FROM (SELECT encode(sha256(uuid_send(gen_random_uuid())), 'hex') AS sha) AS fixture
         RETURNING sha256",
        &[],
    )
    .await
    .unwrap()
    .get(0)
}

async fn owned(tx: &Transaction<'_>, key: &str, user: i64) -> bool {
    tx.query_one(BLOB_OWNED.sql, &[&key, &user])
        .await
        .unwrap()
        .get(0)
}

async fn live(tx: &Transaction<'_>, key: &str) -> bool {
    tx.query_one("SELECT public.blob_has_live_reference($1)", &[&key])
        .await
        .unwrap()
        .get(0)
}

const INSERT_MESSAGE: &str =
    "INSERT INTO messages (raw_ref, mailbox_id, folder_id, thread_id, imap_uid, message_id, from_addr)
     VALUES ($1, $2, get_tag_id('Inbox', $2), 'gc', 1001, '<gc@blob-gc.test>', 'a@blob-gc.test')";

#[tokio::test]
async fn attachment_and_avatar_downloads_require_ownership() {
    let Some(mut db) = test_db().await else {
        return;
    };
    let tx = db.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL app.audit_hmac_key = 'blob-gc-test'")
        .await
        .unwrap();
    let (owner, mailbox) = account(&tx).await;
    let (other, _) = account(&tx).await;
    let attachment = seed_blob(&tx).await;
    let avatar = seed_blob(&tx).await;
    tx.execute(INSERT_MESSAGE, &[&"Subject: inline\r\n\r\nabc", &mailbox])
        .await
        .unwrap();
    tx.execute(
        "INSERT INTO message_attachments (message_id, received_at, blob_sha256, filename, content_type, size_bytes)
         SELECT id, received_at, $1, 'a.png', 'image/png', 3 FROM messages
         WHERE mailbox_id = $2 AND message_id = '<gc@blob-gc.test>'",
        &[&attachment, &mailbox],
    ).await.unwrap();
    assert!(owned(&tx, &attachment, owner).await);
    assert!(!owned(&tx, &attachment, other).await);
    assert!(live(&tx, &attachment).await);

    // The other user uploaded the same bytes but has no linked contact.
    tx.execute(
        "INSERT INTO blob_user_charges (user_id, blob_sha256, size_bytes) VALUES ($1,$2,3)",
        &[&other, &avatar],
    )
    .await
    .unwrap();
    assert!(!live(&tx, &avatar).await);
    tx.execute(
        "WITH book AS (INSERT INTO addressbooks (mailbox_id, name) VALUES ($1, 'gc') RETURNING id)
         INSERT INTO contacts (addressbook_id, vcard_uid, display_name, avatar_sha256)
         SELECT id, 'gc-contact', 'Alice', $2 FROM book",
        &[&mailbox, &avatar],
    )
    .await
    .unwrap();
    assert!(live(&tx, &avatar).await);
    assert!(!owned(&tx, &avatar, owner).await);
    assert!(!owned(&tx, &avatar, other).await);
    let unlinked = seed_blob(&tx).await;
    tx.execute(
        "INSERT INTO blob_dedup_uploads (user_id, blob_sha256) VALUES ($1,$2), ($1,$3)",
        &[&owner, &avatar, &unlinked],
    )
    .await
    .unwrap();
    assert!(owned(&tx, &avatar, owner).await);
    assert!(!owned(&tx, &unlinked, owner).await);
    tx.rollback().await.unwrap();
}

#[tokio::test]
async fn gc_keeps_only_exact_bare_raw_references() {
    let Some(mut db) = test_db().await else {
        return;
    };
    let mut tx = db.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL app.audit_hmac_key = 'blob-gc-test'")
        .await
        .unwrap();
    let (owner, mailbox) = account(&tx).await;
    let key = seed_blob(&tx).await;
    let unrelated = seed_blob(&tx).await;
    let inline = format!("Subject: {key}\r\n\r\nabc");
    let prefixed = format!("mailblobs/{key}");
    let smtp = format!("blobs/{key}");
    let uppercase = KEY.to_ascii_uppercase();
    let held = tx.query_one(
        "WITH grp AS (INSERT INTO distribution_groups (mailbox_id) VALUES ($1) RETURNING id),
         req AS (INSERT INTO approval_requests (consumer_type, requester_user_id, subject, payload,
                 approver_kind, approver_ref, expires_at)
                 VALUES ('mail.group_moderation', $2, 'gc', '{}', 'user', $2, now() + interval '1 day')
                 RETURNING id)
         SELECT req.id, grp.id FROM req, grp", &[&mailbox, &owner],
    ).await.unwrap();
    let request: i64 = held.get(0);
    let group: i64 = held.get(1);
    for (raw, expected) in [
        (&inline, false),
        (&prefixed, false),
        (&smtp, false),
        (&uppercase, false),
        (&key, true),
    ] {
        type Params<'a> = &'a [&'a (dyn tokio_postgres::types::ToSql + Sync)];
        let cases: [(&str, &str, Params<'_>); 6] = [
            ("messages", INSERT_MESSAGE, &[raw, &mailbox]),
            ("approval_requests", "INSERT INTO approval_requests (consumer_type, requester_user_id, subject,
              payload, approver_kind, approver_ref, expires_at) VALUES ('mail.external_send', $2, 'gc',
              jsonb_build_object('p_raw_ref', $1::text), 'user', $2, now() + interval '1 day')", &[raw, &owner]),
            ("outbound_queue", "INSERT INTO outbound_queue (message_id, from_addr, rcpt_addrs, raw_ref)
              VALUES ('<gc@blob-gc.test>', 'a@blob-gc.test', ARRAY['b@blob-gc.test'], $1)", &[raw]),
            ("outbound_queue_hot", "INSERT INTO outbound_queue_hot (message_id, from_addr, rcpt_addrs, raw_ref)
              VALUES ('<gc@blob-gc.test>', 'a@blob-gc.test', ARRAY['b@blob-gc.test'], $1)", &[raw]),
            ("journal_queue", "INSERT INTO journal_queue (message_id, envelope_from, envelope_to, raw_ref, journal_mailbox_id)
              VALUES ('<gc@blob-gc.test>', 'a@blob-gc.test', 'b@blob-gc.test', $1, $2)", &[raw, &mailbox]),
            ("held_inbound_messages", "INSERT INTO held_inbound_messages (raw_ref, approval_request_id, group_id, envelope, deliver_params)
              VALUES ($1, $2, $3, '{}', '{}')", &[raw, &request, &group]),
        ];
        for (table, insert, params) in cases {
            // Each source must retain the digest on its own.
            let case = tx.transaction().await.unwrap();
            assert_eq!(case.execute(insert, params).await.unwrap(), 1);
            assert_eq!(live(&case, &key).await, expected, "{table}");
            if expected {
                assert!(!live(&case, &unrelated).await, "{table}");
            } else {
                assert!(!live(&case, raw).await, "{table}");
            }
            case.rollback().await.unwrap();
            assert!(!live(&tx, &key).await, "{table}");
        }
    }
    tx.rollback().await.unwrap();
}

#[test]
fn sweep_configuration_and_retention_refusals_are_unambiguous() {
    assert_eq!(GcMode::parse(" SHADOW "), Some(GcMode::Shadow));
    assert_eq!(GcMode::parse("live"), Some(GcMode::Live));
    for invalid in ["", "on", "live now", "live\0"] {
        assert_eq!(GcMode::parse(invalid), None);
    }
    for days in ["0", "-1", "1.5", "9223372036854775808"] {
        assert_eq!(
            retention::parse(Some("compliance"), Some(days)),
            Config::Invalid
        );
    }
    assert!(
        matches!(retention::parse(Some("compliance"), Some("1")), Config::On(worm) if worm.days == 1)
    );
    assert!(is_s3_object_lock_403(
        "403 AccessDenied: Object Lock retention"
    ));
    assert!(!is_s3_object_lock_403("403 AccessDenied"));
    assert!(!is_s3_object_lock_403("403 SignatureDoesNotMatch"));
}

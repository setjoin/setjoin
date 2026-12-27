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
        let root = roots
            .iter()
            .find(|r| r["table"] == table && r["column"] == column)
            .unwrap();
        let predicate = root["predicate"]
            .as_str()
            .unwrap()
            .replace(" = p_sha256", "=$1");
        assert!(BLOB_OWNED.sql.contains(&predicate), "{table}.{column}");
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
    for table in [
        "messages",
        "outbound_queue",
        "outbound_queue_hot",
        "journal_queue",
        "held_inbound_messages",
    ] {
        let root = roots
            .iter()
            .find(|r| r["table"] == table && r["column"] == "raw_ref")
            .unwrap();
        let predicate = root["predicate"].as_str().unwrap();
        assert!(predicate.contains("~ '^[0-9a-f]{64}$'"), "{table}");
        assert!(predicate.contains(".raw_ref = p_sha256"), "{table}");
    }
    assert!(is_bare_sha256(KEY));
    assert!(!is_inline_message(KEY));
    for newline in ["\r", "\n", "\r\n"] {
        let raw = format!("Subject: {KEY}{newline}{newline}abc");
        assert!(is_inline_message(&raw));
        assert!(!is_bare_sha256(&raw));
    }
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

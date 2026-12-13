//! Blob ownership and bytes are observed through the front door.
use crate::{
    common,
    f16_download::{self, Fault, Read, ReadWindow, Representation, Source, ID},
    f16_http::Server,
};
use hyper::Request;
use setjoin_conformance::{fixture, harness::Db};
use sha2::{Digest, Sha256};
#[tokio::test]
async fn user_downloads_an_attachment_from_their_mailbox_through_http(
) -> Result<(), common::BoxError> {
    run_case(Case::Owned).await
}

#[tokio::test]
async fn foreign_user_cannot_fetch_another_mailboxs_blob() -> Result<(), common::BoxError> {
    run_case(Case::Foreign).await
}

#[tokio::test]
async fn a_cached_blob_uses_serve_content_headers_on_repeat() -> Result<(), common::BoxError> {
    run_case(Case::Repeat).await
}

#[tokio::test]
async fn malformed_blob_identifier_is_hidden_as_not_found() -> Result<(), common::BoxError> {
    run_case(Case::Invalid).await
}

#[derive(Clone, Copy)]
enum Case {
    Owned,
    Foreign,
    Repeat,
    Invalid,
    Head,
    Missing,
    Encoded,
    Large,
    Range,
    CachedRange,
    InvalidUtf8,
    StorageGetFails,
    OwnershipReadFails,
    Truncated,
}

#[tokio::test]
async fn head_returns_the_owned_blob_headers_without_body() -> Result<(), common::BoxError> {
    run_case(Case::Head).await
}

#[tokio::test]
async fn owned_blob_missing_from_storage_returns_not_found() -> Result<(), common::BoxError> {
    run_case(Case::Missing).await
}

#[tokio::test]
async fn percent_encoded_blob_hash_uses_decoded_path_value() -> Result<(), common::BoxError> {
    run_case(Case::Encoded).await
}

#[tokio::test]
async fn large_blob_streams_the_complete_owned_object() -> Result<(), common::BoxError> {
    run_case(Case::Large).await
}

#[tokio::test]
async fn cold_blob_range_returns_only_the_requested_bytes() -> Result<(), common::BoxError> {
    run_case(Case::Range).await
}

#[tokio::test]
async fn cached_blob_range_returns_only_the_requested_bytes() -> Result<(), common::BoxError> {
    run_case(Case::CachedRange).await
}

#[tokio::test]
async fn non_utf8_hash_is_rejected_before_storage() -> Result<(), common::BoxError> {
    run_case(Case::InvalidUtf8).await
}
#[tokio::test]
async fn storage_get_failure_is_not_found() -> Result<(), common::BoxError> {
    run_case(Case::StorageGetFails).await
}
#[tokio::test]
async fn ownership_read_failure_is_internal_error() -> Result<(), common::BoxError> {
    run_case(Case::OwnershipReadFails).await
}
#[tokio::test]
async fn truncated_object_never_delivers_a_complete_body() -> Result<(), common::BoxError> {
    run_case(Case::Truncated).await
}
async fn run_case(case: Case) -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let foreign_caller = matches!(case, Case::Foreign);
    let repeat = matches!(case, Case::Repeat | Case::CachedRange);
    let invalid_hash = matches!(case, Case::Invalid);
    let head = matches!(case, Case::Head);
    let encoded = matches!(case, Case::Encoded);
    let large = matches!(case, Case::Large);
    let ranged = matches!(case, Case::Range | Case::CachedRange);
    let invalid_utf8 = matches!(case, Case::InvalidUtf8);
    let ownership_fails = matches!(case, Case::OwnershipReadFails);
    let Some(db) = Db::for_case("blob-download-owned") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "blobs1-download").await?;
    let foreign = fixture::account(&owner, "blobs1-foreign").await?;
    let caller = if foreign_caller { &foreign } else { &account };
    let bytes = if large {
        "x".repeat(10 << 20)
    } else {
        format!("attachment for {}", account.user)
    };
    let hash = format!("{:x}", Sha256::digest(bytes.as_bytes()));
    let encoded_hash = format!("%{:02X}{}", hash.as_bytes()[0], &hash[1..]);
    let target = if invalid_hash {
        "not-a-sha256"
    } else if invalid_utf8 {
        "%FF"
    } else if encoded {
        &encoded_hash
    } else {
        &hash
    };
    f16_download::attach(&owner, &account, &hash, bytes.len(), "file.txt").await?;

    let result = async {
        let fault = match case {
            Case::Missing => Fault::Missing,
            Case::StorageGetFails => Fault::GetFailed,
            Case::Truncated => Fault::Truncated,
            _ => Fault::None,
        };
        let source = Source::new(&hash, bytes.as_bytes(), fault).await?;
        let worker = if ownership_fails {
            "host=127.0.0.1 port=1 user=none dbname=none connect_timeout=1"
        } else {
            db.worker_dsn()
        };
        common::assert_native_route(16, "GET", "/blobs/{sha256}");
        let server = Server::start(f16_download::route(&db, source.store.clone(), worker)?).await?;
        let accounts = [&account, &foreign];
        for iteration in 0..if repeat { 2 } else { 1 } {
            let window = ReadWindow::open(&db, &owner, &accounts, &hash).await?;
            let partial = ranged && (!repeat || iteration == 1);
            let mut request = Request::builder()
                .method(if head { "HEAD" } else { "GET" })
                .uri(format!("/api/blobs/{target}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", ID)
                .header(
                    "authorization",
                    format!("Bearer {}", common::recovery_token(caller.user)),
                );
            if partial {
                request = request.header("range", "bytes=2-5");
            }
            let response = common::send(server.address, request.body(common::full(""))?).await;
            let reads: &[Read] = match case {
                Case::InvalidUtf8 => {
                    f16_download::problem(
                        response,
                        400,
                        setjoin_conformance::check::problem(400, "", "invalid URL encoding"),
                    )
                    .await?;
                    &[]
                }
                Case::OwnershipReadFails => {
                    f16_download::plain(response, 500, b"internal error\n").await?;
                    &[]
                }
                Case::Invalid | Case::Foreign | Case::Missing | Case::StorageGetFails => {
                    f16_download::plain(response, 404, b"blob not found\n").await?;
                    match case {
                        Case::Missing => &[Read::Head],
                        Case::StorageGetFails => &[Read::Head, Read::Full],
                        _ => &[],
                    }
                }
                Case::Truncated => {
                    Representation::Truncated
                        .check(response, bytes.as_bytes(), None, false)
                        .await?;
                    &[Read::Head, Read::Full, Read::Full]
                }
                Case::Owned
                | Case::Encoded
                | Case::Head
                | Case::Large
                | Case::Range
                | Case::CachedRange
                | Case::Repeat => {
                    let expected = if partial {
                        Representation::Partial(2, 6)
                    } else {
                        Representation::Full
                    };
                    expected
                        .check(response, bytes.as_bytes(), None, head)
                        .await?;
                    if iteration == 1 {
                        &[]
                    } else if partial {
                        &[Read::Head, Read::Part(2, 5)]
                    } else {
                        &[Read::Head, Read::Full]
                    }
                }
            };
            source.check(reads)?;
            window.check().await?;
        }
        Ok::<_, common::BoxError>(())
    }
    .await;
    common::remove_blob_account(&owner, &foreign).await?;
    common::remove_blob_account(&owner, &account).await?;
    owner
        .execute("DELETE FROM blobs WHERE sha256=$1", &[&hash])
        .await?;
    result
}

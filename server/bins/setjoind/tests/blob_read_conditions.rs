//! Cold, cached and streamed validator precedence through the HTTP listener.
use crate::{
    common,
    f16_download::{self, Fault, Read, ReadWindow, Representation, Source, ID, SAMPLE},
    f16_http::Server,
};
use hyper::Request;
use setjoin_conformance::{fixture, harness::Db};
use sha2::{Digest, Sha256};
struct Case {
    name: &'static str,
    headers: &'static [(&'static str, &'static str)],
}
fn cases() -> Vec<Case> {
    vec![
        Case {
            name: "cold-if-none",
            headers: &[("if-none-match", "*")],
        },
        Case {
            name: "cold-if-match",
            headers: &[("if-match", "\"other\"")],
        },
        Case {
            name: "cached-if-none",
            headers: &[("if-none-match", "*")],
        },
        Case {
            name: "cached-if-match",
            headers: &[("if-match", "\"other\"")],
        },
        Case {
            name: "cached-date",
            headers: &[("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT")],
        },
        Case {
            name: "streamed-modified",
            headers: &[
                ("range", "bytes=0-16"),
                ("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT"),
            ],
        },
        Case {
            name: "streamed-unmodified",
            headers: &[
                ("range", "bytes=0-16"),
                ("if-unmodified-since", "Mon, 01 Jan 1900 00:00:00 GMT"),
            ],
        },
        Case {
            name: "match-over-date",
            headers: &[
                ("range", "bytes=0-16"),
                ("if-match", "*"),
                ("if-unmodified-since", "Mon, 01 Jan 1900 00:00:00 GMT"),
            ],
        },
        Case {
            name: "none-over-date",
            headers: &[
                ("range", "bytes=0-16"),
                ("if-none-match", "\"other\""),
                ("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT"),
            ],
        },
        Case {
            name: "if-range-date",
            headers: &[
                ("range", "bytes=2-5"),
                ("if-range", "Sat, 31 Oct 2026 00:00:00 GMT"),
            ],
        },
        Case {
            name: "if-range-old-date",
            headers: &[
                ("range", "bytes=2-5"),
                ("if-range", "Fri, 30 Oct 2026 00:00:00 GMT"),
            ],
        },
        Case {
            name: "if-range-etag",
            headers: &[("range", "bytes=2-5"), ("if-range", "\"fixture\"")],
        },
        Case {
            name: "none-before-invalid-range",
            headers: &[("range", "wrong"), ("if-none-match", "*")],
        },
        Case {
            name: "cached-multipart",
            headers: &[("range", "bytes=0-1,14-16")],
        },
        Case {
            name: "invalid-range",
            headers: &[("range", "bytes=wrong")],
        },
        Case {
            name: "unsatisfiable-range",
            headers: &[("range", "bytes=99-")],
        },
        Case {
            name: "range-head",
            headers: &[("range", "bytes=2-5")],
        },
        Case {
            name: "empty-range",
            headers: &[("range", "bytes=99-")],
        },
        Case {
            name: "zero-suffix",
            headers: &[("range", "bytes=-0")],
        },
        Case {
            name: "wrong-range-unit",
            headers: &[("range", "items=0-1")],
        },
        Case {
            name: "clamped-range",
            headers: &[("range", "bytes=12-999")],
        },
        Case {
            name: "amplifying-ranges",
            headers: &[("range", "bytes=0-16,0-16")],
        },
        Case {
            name: "empty-range-header",
            headers: &[("range", "")],
        },
        Case {
            name: "empty-range-list",
            headers: &[("range", "bytes=,,")],
        },
        Case {
            name: "http-date-rfc850",
            headers: &[
                ("range", "bytes=2-5"),
                ("if-modified-since", "Saturday, 31-Oct-26 00:00:00 GMT"),
            ],
        },
        Case {
            name: "http-date-asctime",
            headers: &[
                ("range", "bytes=2-5"),
                ("if-range", "Sat Oct 31 00:00:00 2026"),
            ],
        },
        Case {
            name: "http-date-1969",
            headers: &[
                ("range", "bytes=2-5"),
                ("if-unmodified-since", "Wednesday, 01-Jan-69 00:00:00 GMT"),
            ],
        },
        Case {
            name: "http-date-invalid",
            headers: &[("range", "bytes=2-5"), ("if-modified-since", "not a date")],
        },
        Case {
            name: "foreign-condition",
            headers: &[("range", "bytes=0-16"), ("if-none-match", "*")],
        },
    ]
}

async fn run_case(case: &Case) -> Result<(), common::BoxError> {
    let _serial = common::recovery::SERIAL.lock().await;
    let Some(db) = Db::for_case("blobs3-read") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = fixture::account(&owner, "blobs3-read").await?;
    let foreign = fixture::account(&owner, "blobs3-read-foreign").await?;
    let caller = if case.name == "foreign-condition" {
        &foreign
    } else {
        &account
    };
    let bytes = if case.name == "empty-range" {
        Vec::new()
    } else {
        SAMPLE.to_vec()
    };
    let hash = format!("{:x}", Sha256::digest(&bytes));
    f16_download::attach(&owner, &account, &hash, bytes.len(), "x.txt").await?;

    let result = async {
        common::assert_native_route(16, "GET", "/blobs/{sha256}");
        let source = Source::new(&hash, &bytes, Fault::None).await?;
        let server = Server::start(f16_download::route(
            &db,
            source.store.clone(),
            db.worker_dsn(),
        )?)
        .await?;
        let request = |head: bool| {
            Request::builder()
                .method(if head { "HEAD" } else { "GET" })
                .uri(format!("/api/blobs/{hash}"))
                .header("host", "mail.test")
                .header("origin", "http://mail.test")
                .header("x-request-id", ID)
                .header(
                    "authorization",
                    format!("Bearer {}", common::recovery_token(caller.user)),
                )
        };
        let accounts = [&account, &foreign];
        let cached = case.name.starts_with("cached-");
        if cached {
            let window = ReadWindow::open(&db, &owner, &accounts, &hash).await?;
            let response =
                common::send(server.address, request(false).body(common::full(""))?).await;
            Representation::Full
                .check(response, &bytes, None, false)
                .await?;
            source.check(&[Read::Head, Read::Full])?;
            window.check().await?;
        }
        let window = ReadWindow::open(&db, &owner, &accounts, &hash).await?;
        let head = case.name == "range-head";
        let mut req = request(head);
        for (name, value) in case.headers {
            req = req.header(*name, *value);
        }
        let response = common::send(server.address, req.body(common::full(""))?).await;
        let mut reads = Vec::new();
        if !cached && case.name != "foreign-condition" {
            reads.push(Read::Head);
        }
        let (expected, body_read) = match case.name {
            "cold-if-none" | "cold-date" => (Representation::Unmodified, Some(Read::Full)),
            "cold-if-match" => (Representation::PreconditionFailed, Some(Read::Full)),
            "cached-if-none"
            | "cached-date"
            | "streamed-modified"
            | "none-before-invalid-range"
            | "http-date-rfc850" => (Representation::Unmodified, None),
            "cached-if-match" | "streamed-unmodified" | "http-date-1969" => {
                (Representation::PreconditionFailed, None)
            }
            "match-over-date" | "none-over-date" => {
                (Representation::Partial(0, 17), Some(Read::Part(0, 16)))
            }
            "if-range-date" | "http-date-asctime" | "http-date-invalid" => {
                (Representation::Partial(2, 6), Some(Read::Part(2, 5)))
            }
            "if-range-old-date" | "if-range-etag" | "amplifying-ranges" | "empty-range-header"
            | "empty-range-list" => (Representation::Full, Some(Read::Full)),
            "empty-range" => (Representation::Full, None),
            "cached-multipart" => (Representation::Multipart, None),
            "unsatisfiable-range" => (Representation::Disjoint, None),
            "invalid-range" | "wrong-range-unit" => (Representation::InvalidRange, None),
            "range-head" => (Representation::Partial(2, 6), None),
            "zero-suffix" => (Representation::Partial(17, 17), None),
            "clamped-range" => (Representation::Partial(12, 17), Some(Read::Part(12, 16))),
            "foreign-condition" => {
                f16_download::plain(response, 404, b"blob not found\n").await?;
                source.check(&[])?;
                window.check().await?;
                return f16_download::metrics(server.address).await;
            }
            _ => return Err("missing read expectation".into()),
        };
        reads.extend(body_read);
        expected.check(response, &bytes, None, head).await?;
        source.check(&reads)?;
        window.check().await?;
        f16_download::metrics(server.address).await
    }
    .await;
    common::remove_blob_account(&owner, &account).await?;
    common::remove_blob_account(&owner, &foreign).await?;
    owner
        .execute("DELETE FROM blobs WHERE sha256=$1", &[&hash])
        .await?;
    result
}
macro_rules! blob_read_case {
    ($name:ident,$case:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), common::BoxError> {
            let case = cases().into_iter().find(|c| c.name == $case).unwrap();
            run_case(&case).await
        }
    };
}
blob_read_case!(blob_read_cold_if_none, "cold-if-none");
blob_read_case!(blob_read_cold_if_match, "cold-if-match");
blob_read_case!(blob_read_cached_if_none, "cached-if-none");
blob_read_case!(blob_read_cached_if_match, "cached-if-match");
blob_read_case!(blob_read_cached_date, "cached-date");
blob_read_case!(blob_read_streamed_modified, "streamed-modified");
blob_read_case!(blob_read_streamed_unmodified, "streamed-unmodified");
blob_read_case!(blob_read_match_over_date, "match-over-date");
blob_read_case!(blob_read_none_over_date, "none-over-date");
blob_read_case!(blob_read_if_range_date, "if-range-date");
blob_read_case!(blob_read_if_range_old_date, "if-range-old-date");
blob_read_case!(blob_read_if_range_etag, "if-range-etag");
blob_read_case!(
    blob_read_none_before_invalid_range,
    "none-before-invalid-range"
);
blob_read_case!(blob_read_cached_multipart, "cached-multipart");
blob_read_case!(blob_read_invalid_range, "invalid-range");
blob_read_case!(blob_read_unsatisfiable_range, "unsatisfiable-range");
blob_read_case!(blob_read_range_head, "range-head");
blob_read_case!(blob_read_empty_range, "empty-range");
blob_read_case!(blob_read_zero_suffix, "zero-suffix");
blob_read_case!(blob_read_wrong_range_unit, "wrong-range-unit");
blob_read_case!(blob_read_clamped_range, "clamped-range");
blob_read_case!(blob_read_amplifying_ranges, "amplifying-ranges");
blob_read_case!(blob_read_empty_range_header, "empty-range-header");
blob_read_case!(blob_read_empty_range_list, "empty-range-list");
blob_read_case!(blob_read_foreign_condition, "foreign-condition");
blob_read_case!(blob_read_http_date_rfc850, "http-date-rfc850");
blob_read_case!(blob_read_http_date_asctime, "http-date-asctime");
blob_read_case!(blob_read_http_date_1969, "http-date-1969");
blob_read_case!(blob_read_http_date_invalid, "http-date-invalid");

#[tokio::test]
async fn cold_small_blob_honors_if_none_match_and_if_modified_since() -> Result<(), common::BoxError>
{
    for (name, headers) in [
        ("cold-if-none", &[("if-none-match", "*")][..]),
        (
            "cold-date",
            &[("if-modified-since", "Fri, 01 Jan 2100 00:00:00 GMT")][..],
        ),
    ] {
        run_case(&Case { name, headers }).await?;
    }
    Ok(())
}

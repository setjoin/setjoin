//! Unconfigured RTC requests use the root fallback, including an operator SPA when present.
use crate::common;
use futures_util::FutureExt;
use serde_json::json;
use setjoin_conformance::{check, fixture, harness::Db};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
#[path = "catchall_oracle/assets.rs"]
mod assets;
use common::BoxError;
use hyper::Request;
use setjoin_http_adapters::catchall::CatchallRoute;
use setjoin_http_adapters::rtc::{RtcRoute, SFU_SIGNAL};
use setjoind::RouteTable;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

type Website = Option<Arc<setjoin_static::website::Website>>;

fn table(exec: setjoin_pg::AppPool, website: Website) -> RouteTable {
    let keys = Arc::new(common::recovery_keys());
    let mut catchall =
        CatchallRoute::new().with_auth(exec.clone(), keys.clone(), "mailserver".into());
    catchall.website = website;
    RouteTable::default()
        .with(
            RtcRoute::new(
                exec,
                keys,
                "mailserver".into(),
                false,
                SFU_SIGNAL.parse().expect("SFU signal address"),
            )
            .with_fallback(Arc::new(catchall.clone())),
        )
        .with_catchall(catchall)
}

async fn run(
    name: &str,
    method: &str,
    uri: &str,
    member: bool,
    serve_site: bool,
    if_none_match: Option<String>,
) -> Result<(), BoxError> {
    let Some(db) = Db::for_case(name) else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let account = if member {
        Some(fixture::account(&owner, "rtc-fallback").await?)
    } else {
        None
    };
    let result = std::panic::AssertUnwindSafe(async {
        let site = serve_site.then(|| assets::website(name)).transpose()?;
        let website = site
            .as_ref()
            .map(|s| setjoin_static::website::Website::load(&s.0).map(Arc::new))
            .transpose()?;
        let exec =
            setjoin_pg::AppPool::from_dsn(db.app.as_deref().ok_or("RTC app pool required")?, 2)
                .map_err(|e| e.0)?;
        let gateway = setjoind::Gateway::new(
            setjoind::Config {
                trusted_proxies: setjoin_http_adapters::TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            table(exec, website),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let server = tokio::spawn(gateway.serve(listener));
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", "mail.test")
            .header("x-request-id", "rtc-fallback");
        if let Some(validator) = if_none_match {
            request = request.header("if-none-match", validator);
        }
        if let Some(a) = &account {
            request = request.header(
                "authorization",
                format!("Bearer {}", common::recovery_token(a.user)),
            );
        }
        let response = common::send(address, request.body(common::full(""))?).await;
        let status = response.status().as_u16();
        let mut headers = response.headers().clone();
        let bytes = common::body_bytes(response).await;
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        let metrics = common::body_bytes(metrics).await;
        server.abort();
        let _ = server.await;
        assert!(setjoin_conformance::active_metrics(std::str::from_utf8(
            &metrics
        )?));
        let missing = b"404 page not found\n";
        if serve_site {
            let html = b"<html>catchall SPA</html>\n".repeat(40);
            assert_eq!(bytes.as_ref(), html);
            let etag = format!("\"sha256-{:x}\"", Sha256::digest(&html));
            check::reply(
                status,
                &headers,
                &bytes,
                200,
                Some("text/html; charset=utf-8"),
            )?;
            check::header(&headers, "cache-control", Some("no-cache"))?;
            // The static file profile shares the API policy except for its cache directive.
            headers.insert("cache-control", "no-store".parse()?);
            check::api_headers(
                &headers,
                "rtc-fallback",
                &[
                    ("accept-ranges", "bytes"),
                    ("vary", "Accept-Encoding"),
                    ("etag", &etag),
                    ("last-modified", "Tue, 14 Nov 2023 22:13:20 GMT"),
                ],
            )?;
        } else {
            assert_eq!(status, 404);
            check::api_headers(&headers, "rtc-fallback", &[])?;
            check::header(&headers, "content-type", Some("text/plain; charset=utf-8"))?;
            check::header(&headers, "content-length", Some(&missing.len().to_string()))?;
            if method == "HEAD" {
                assert!(bytes.is_empty());
            } else {
                assert_eq!(bytes.as_ref(), missing);
            }
        }
        Ok::<_, BoxError>(())
    })
    .catch_unwind()
    .await;
    if let Some(a) = account {
        fixture::remove(&owner, &a).await?;
    }
    result.unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

macro_rules! case {
    ($name:ident, $method:literal, $uri:literal, $bearer:literal, $website:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            run(stringify!($name), $method, $uri, $bearer, $website, None).await
        }
    };
}

case!(rtc_unconfigured_root, "GET", "/rtc", false, false);
case!(
    rtc_unconfigured_signal,
    "GET",
    "/rtc/rtc/validate?access_token=x",
    false,
    false
);
case!(rtc_unconfigured_head, "HEAD", "/rtc/", false, false);
case!(rtc_unconfigured_post, "POST", "/rtc/x", false, false);
case!(rtc_unconfigured_member, "GET", "/rtc", true, false);
case!(rtc_unconfigured_website, "GET", "/rtc/x", false, true);

/// The SPA index has its own validator. A matching JavaScript build must not
/// make the gateway send a bodyless 304 for the HTML fallback.
#[tokio::test]
async fn rtc_unconfigured_website_ignores_script_etag() -> Result<(), BoxError> {
    run(
        "rtc_unconfigured_website_ignores_script_etag",
        "GET",
        "/rtc/x",
        false,
        true,
        Some(assets::etag()),
    )
    .await
}

/// Without a catch-all fallback, unconfigured `/rtc` still answers 404 natively.
#[tokio::test]
async fn without_a_fallback_unconfigured_rtc_answers_404_natively() -> Result<(), BoxError> {
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    let upstream = common::fake_upstream(move |_| {
        seen.fetch_add(1, Ordering::SeqCst);
        async { hyper::Response::new(common::full("unexpected upstream")) }
    })
    .await;
    let exec = setjoin_pg::AppPool::from_dsn(
        "host=127.0.0.1 port=1 user=none dbname=none connect_timeout=1",
        1,
    )
    .map_err(|e| e.0)?;
    let rtc = RtcRoute::new(
        exec,
        Arc::new(common::recovery_keys()),
        "mailserver".into(),
        false,
        SFU_SIGNAL.parse()?,
    );
    let gw = common::gateway(upstream, "", RouteTable::default().with(rtc)).await;
    let response = common::send(
        gw,
        Request::get("/rtc")
            .header("host", "mail.test")
            .body(common::full(""))?,
    )
    .await;
    assert_eq!(response.status().as_u16(), 404);
    let bad_escape = common::send(
        gw,
        Request::get("/rtc/%ZZ")
            .header("host", "mail.test")
            .body(common::full(""))?,
    )
    .await;
    assert_eq!(bad_escape.status().as_u16(), 400);
    let bad_plus = common::send(
        gw,
        Request::get("/rtc/%+a")
            .header("host", "mail.test")
            .body(common::full(""))?,
    )
    .await;
    assert_eq!(bad_plus.status().as_u16(), 400);
    let encoded_dots = common::send(
        gw,
        Request::get("/rtc/%2e%2e/x")
            .header("host", "mail.test")
            .body(common::full(""))?,
    )
    .await;
    assert_eq!(encoded_dots.status().as_u16(), 404);
    let unclean = common::send(
        gw,
        Request::get("/rtc//x")
            .header("host", "mail.test")
            .body(common::full(""))?,
    )
    .await;
    assert_eq!(unclean.status().as_u16(), 307);
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    Ok(())
}

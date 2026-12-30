//! Check TLS reports at the real loopback HTTPS and queued MIME boundaries.
//! Unsuccessful delivery must retain exactly the original sessions for retry.
//! The missing-table case uses a schema-restricted connection without DDL.
use crate::common::BoxError;
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::tls_rpt::TlsRptReport;
use std::sync::{Arc, Mutex};

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const HOST: &str = "mx.oracle.test";
const CERT: &str = "-----BEGIN CERTIFICATE-----\nMIIBvTCCAWOgAwIBAgIUeTsVydbKk2JhFxxWUH2SpAhMa9kwCgYIKoZIzj0EAwIw\nMzEXMBUGA1UECgwOU2V0am9pbiBPcmFjbGUxGDAWBgNVBAMMD3Rscy1vcmFjbGUu\ndGVzdDAgFw0yNjExMDMxMjU4MzBaGA8yMDk1MDQxNTEyNTgzMFowMzEXMBUGA1UE\nCgwOU2V0am9pbiBPcmFjbGUxGDAWBgNVBAMMD3Rscy1vcmFjbGUudGVzdDBZMBMG\nByqGSM49AgEGCCqGSM49AwEHA0IABFme8wfeFa3l6j63tPkbzV70HdtDxb1KVfhg\nQJYT8wRJB5xrpb8Gp9WJ3ivSJUKecfUrx/t5ABoLihU6g5a01xqjUzBRMB0GA1Ud\nDgQWBBRLDw9lvjbFwf8EVrrNPbuqx0F4hTAfBgNVHSMEGDAWgBRLDw9lvjbFwf8E\nVrrNPbuqx0F4hTAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIBGi\nSxI25ek6TMsn9qbHXjo6zsaEggo4Trl2UcNxx4obAiEA7D/adTkpQAambjZr/GEv\n3szZWVRFwOqP6f4Iq3S89i8=\n-----END CERTIFICATE-----";
const KEY: &str = "-----BEGIN PRIVATE KEY-----\nMIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgC2pGDY0ZIGMQWFHg\nLCe8vS59NebOjL0n69B7ThNghzuhRANCAARZnvMH3hWt5eo+t7T5G81e9B3bQ8W9\nSlX4YECWE/MESQeca6W/BqfVid4r0iVCnnH1K8f7eQAaC4oVOoOWtNca\n-----END PRIVATE KEY-----";
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum Uri {
    Null,
    Raw(&'static str),
    /// `https://127.0.0.1:<receiver port><path>`.
    Https(&'static str),
    /// Port 1: nothing listens.
    Refused,
    FailedPostThenEmail,
}

#[derive(Clone, Copy)]
struct Row {
    domain: &'static str,
    mx: &'static str,
    ip: Option<&'static str>,
    result: &'static str,
    failure: Option<&'static str>,
    count: i32,
    uri: Uri,
    /// Days from today: -1 is the report date.
    day: i32,
}
const fn row(domain: &'static str, result: &'static str, count: i32, uri: Uri) -> Row {
    Row {
        domain,
        mx: "mx1.remote.test",
        ip: Some("192.0.2.1"),
        result,
        failure: None,
        count,
        uri,
        day: -1,
    }
}

struct Case {
    name: &'static str,
    guard: bool,
    table: bool,
    rows: Vec<Row>,
}
fn case(name: &'static str, rows: Vec<Row>) -> Case {
    Case {
        name,
        guard: false,
        table: true,
        rows,
    }
}

fn cases() -> Vec<Case> {
    let ok = Uri::Https("/ok");
    vec![
        case(
            "tls-rpt-post-success-deletes",
            vec![
                row("a.test", "success", 5, ok),
                Row {
                    mx: "mx2.remote.test",
                    ..row("a.test", "success", 2, ok)
                },
                row("other.test", "success", 1, Uri::Raw("mailto:x@other.test")),
            ],
        ),
        case(
            "tls-rpt-failures-and-escapes",
            vec![
                Row {
                    failure: Some("cert <bad> & \"worse\" \u{2028}"),
                    ip: None,
                    ..row("b.test", "certificate-expired", 3, ok)
                },
                row("b.test", "success", 7, ok),
                Row {
                    mx: "mx3.remote.test",
                    failure: None,
                    ..row("b.test", "starttls-not-supported", 1, ok)
                },
                Row {
                    mx: "mx\u{e9}.remote.test",
                    ..row("b.test", "validation-failure", 2, ok)
                },
            ],
        ),
        case(
            "tls-rpt-only-failures",
            vec![row("c.test", "validation-failure", 4, ok)],
        ),
        case(
            "tls-rpt-server-error-keeps-rows",
            vec![row("d.test", "success", 1, Uri::Https("/five"))],
        ),
        case(
            "tls-rpt-client-error-keeps-rows",
            vec![row("d.test", "success", 1, Uri::Https("/rejected"))],
        ),
        case(
            "tls-rpt-refused-keeps-rows",
            vec![row("e.test", "success", 1, Uri::Refused)],
        ),
        case(
            "tls-rpt-non-https-keeps-rows",
            vec![
                row(
                    "f1.test",
                    "success",
                    1,
                    Uri::Raw("http://127.0.0.1:1/plain"),
                ),
                row("f2.test", "success", 1, Uri::Raw("ftp://x.test/r")),
                row("f3.test", "success", 1, Uri::Raw("mailto:ops@f3.test!10m")),
                row("f4.test", "success", 1, Uri::FailedPostThenEmail),
                row("f5.test", "success", 1, Uri::Null),
                row("f6.test", "success", 1, Uri::Raw("")),
            ],
        ),
        case(
            "tls-rpt-other-dates-untouched",
            vec![
                row("g.test", "success", 1, ok),
                Row {
                    day: 0,
                    ..row("g.test", "success", 9, ok)
                },
                Row {
                    day: -2,
                    ..row("g.test", "success", 8, ok)
                },
                Row {
                    day: 0,
                    ..row("today-only.test", "success", 1, ok)
                },
                Row {
                    day: -2,
                    ..row("old-only.test", "success", 1, ok)
                },
            ],
        ),
        case(
            "tls-rpt-two-domains",
            vec![
                row("h1.test", "success", 1, Uri::Https("/one")),
                row("h2.test", "validation-failure", 2, Uri::Https("/two")),
                row("h3.test", "success", 1, Uri::Refused),
            ],
        ),
        case(
            "tls-rpt-multiple-uris-one-domain",
            vec![
                row("i.test", "success", 1, Uri::Https("/first")),
                Row {
                    mx: "mx2.remote.test",
                    ..row("i.test", "success", 2, Uri::Https("/second"))
                },
                Row {
                    mx: "mx3.remote.test",
                    ..row("i.test", "success", 3, Uri::Https("/five"))
                },
            ],
        ),
        case("tls-rpt-no-sessions", vec![]),
        Case {
            name: "tls-rpt-table-missing",
            guard: false,
            table: false,
            rows: vec![row("missing.test", "success", 1, ok)],
        },
        Case {
            guard: true,
            ..case(
                "tls-rpt-guarded-loopback-keeps-rows",
                vec![row("e.test", "success", 1, ok)],
            )
        },
    ]
}

/// A loopback TLS receiver: every request is recorded; the path picks the status.
struct Receiver {
    port: u16,
    seen: Arc<Mutex<Vec<Value>>>,
    task: tokio::task::JoinHandle<()>,
}
impl Drop for Receiver {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn receiver() -> Result<Receiver, BoxError> {
    use base64::Engine;
    use http_body_util::BodyExt;
    use tokio_rustls::rustls::{pki_types::PrivateKeyDer, ServerConfig};
    let der = |pem: &str| {
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        base64::engine::general_purpose::STANDARD.decode(body)
    };
    let cert = tokio_rustls::rustls::pki_types::CertificateDer::from(der(CERT)?);
    let key = PrivateKeyDer::try_from(der(KEY)?).map_err(|e| e.to_string())?;
    let mut config = ServerConfig::builder_with_provider(setjoin_tls::standard_server_provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let task = tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, log) = (acceptor.clone(), log.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(stream).await else {
                    return;
                };
                let service = hyper::service::service_fn(
                    move |request: hyper::Request<hyper::body::Incoming>| {
                        let log = log.clone();
                        async move {
                            let (parts, body) = request.into_parts();
                            let bytes = body
                                .collect()
                                .await
                                .map(|b| b.to_bytes())
                                .unwrap_or_default();
                            let path = parts.uri.path().to_owned();
                            log.lock().unwrap().push(json!({
                            "method": parts.method.as_str(),
                            "path": path,
                            "content_type": parts.headers.get("content-type").and_then(|v| v.to_str().ok()).unwrap_or(""),
                            "body": String::from_utf8(bytes.to_vec()).unwrap(),
                        }));
                            let status = match path.as_str() {
                                "/five" => 500,
                                "/rejected" => 400,
                                _ => 200,
                            };
                            Ok::<_, std::convert::Infallible>(
                                hyper::Response::builder()
                                    .status(status)
                                    .body(http_body_util::Full::new(bytes::Bytes::from_static(
                                        b"answer",
                                    )))
                                    .unwrap(),
                            )
                        }
                    },
                );
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(tls), service)
                    .await;
            });
        }
    });
    Ok(Receiver { port, seen, task })
}

#[tokio::test(flavor = "multi_thread")]
async fn tls_rpt_seed_plus_one_tick() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("tls-rpt-tick") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let cases = cases();
    assert_eq!(cases.len(), 13);
    for case in cases {
        let result = run_case(&db, &owner, &case).await;
        owner.batch_execute(
            "DELETE FROM tls_rpt_sessions; DELETE FROM outbound_queue WHERE from_addr = 'tls-rpt@mx.oracle.test'",
        ).await?;
        result.map_err(|e| format!("{}: {e}", case.name))?;
    }
    Ok(())
}

fn check_report(raw: &str, route: &Row, date: &str, input: &[Row]) -> Result<(), BoxError> {
    let domain = route.domain;
    let report: Value = serde_json::from_str(raw)?;
    assert_eq!(
        raw,
        serde_json::to_string_pretty(&report)?,
        "pretty JSON should preserve literal non-ASCII and symbols"
    );
    assert_eq!(report.as_object().unwrap().len(), 5);
    assert_eq!(report["organization-name"], HOST);
    assert_eq!(report["contact-info"], format!("tls-rpt@{HOST}"));
    assert_eq!(
        report["report-id"],
        format!("{}.{domain}", date.replace('-', ""))
    );
    let next = date.parse::<jiff::civil::Date>()?.tomorrow()?;
    assert_eq!(
        report["date-range"],
        json!({
            "start-datetime":format!("{date}T00:00:00Z"), "end-datetime":format!("{next}T00:00:00Z"),
        })
    );
    let policies = report["policies"].as_array().unwrap();
    assert_eq!(policies.len(), 1);
    let policy = &policies[0];
    assert_eq!(
        policy["policy"],
        json!({
            "policy-type":"sts",
            "policy-domain":domain,
            "policy-string":[],
            "mx-host":[],
        })
    );
    let (success, failures): (Vec<_>, Vec<_>) = input
        .iter()
        .filter(|r| r.domain == domain && r.uri == route.uri && r.day == -1)
        .partition(|r| r.result == "success");
    let count = |rows: &[&Row]| rows.iter().map(|r| r.count).sum::<i32>();
    assert_eq!(
        policy["summary"],
        json!({
            "total-successful-session-count":count(&success),
            "total-failure-session-count":count(&failures),
        })
    );
    if failures.is_empty() {
        assert_eq!(policy.as_object().unwrap().len(), 2);
        assert!(policy.get("failure-details").is_none());
    } else {
        assert_eq!(policy.as_object().unwrap().len(), 3);
        let details = policy["failure-details"].as_array().unwrap();
        assert_eq!(details.len(), failures.len());
        for (actual, row) in details.iter().zip(failures) {
            assert_eq!(actual.as_object().unwrap().len(), 6);
            assert_eq!(actual["result-type"], row.result);
            assert_eq!(actual["sending-mta-ip"], "0.0.0.0");
            assert_eq!(actual["receiving-ip"], row.ip.unwrap_or_default());
            assert_eq!(actual["receiving-mx-hostname"], row.mx);
            assert_eq!(actual["failed-session-count"], row.count);
            assert_eq!(
                actual["additional-information"],
                row.failure.unwrap_or_default()
            );
        }
    }
    Ok(())
}

fn check_email(
    row: &tokio_postgres::Row,
    route: &Row,
    to: &str,
    date: &str,
    inputs: &[Row],
) -> Result<(), BoxError> {
    use mailparse::MailHeaderMap;
    use std::io::Read;
    let domain = route.domain;
    let raw = row.get::<_, &str>(1);
    let email = mailparse::parse_mail(raw.as_bytes())?;
    let header = |key: &str| email.headers.get_first_value(key).unwrap();
    assert_eq!(row.get::<_, Vec<String>>(0), [to]);
    assert_eq!(row.get::<_, &str>(2), "pending");
    assert_eq!(row.get::<_, i32>(3), 0);
    assert_eq!(header("From"), format!("TLS-RPT Reporter <tls-rpt@{HOST}>"));
    assert_eq!(header("To"), to);
    assert_eq!(header("TLS-Report-Submitter"), HOST);
    assert_eq!(header("TLS-Report-Domain"), domain);
    assert_eq!(header("MIME-Version"), "1.0");
    let report_id = format!("{}.{domain}", date.replace('-', ""));
    assert_eq!(
        header("Subject"),
        format!("Report Domain: {domain} Submitter: {HOST} Report-ID: <{report_id}>")
    );
    let epoch = mailparse::dateparse(&header("Date"))?;
    assert_eq!(
        header("Message-ID"),
        format!("<tls-rpt-{domain}-{date}-{epoch}@{HOST}>")
    );
    assert_eq!(row.get::<_, &str>(4), header("Message-ID"));
    assert_eq!(email.ctype.mimetype, "multipart/report");
    assert_eq!(email.ctype.params["report-type"], "tlsrpt");
    assert_eq!(email.subparts.len(), 2);
    assert_eq!(email.subparts[0].ctype.mimetype, "text/plain");
    assert_eq!(
        email.subparts[0].get_body()?.trim_end(),
        format!("This is a TLS-RPT aggregate report for {domain} ({date}).")
    );
    let file = &email.subparts[1];
    let name = format!("{HOST}!{domain}!{date}.json.gz");
    assert_eq!(file.ctype.mimetype, "application/tlsrpt+gzip");
    assert_eq!(file.ctype.params["name"], name);
    assert_eq!(file.get_content_disposition().params["filename"], name);
    assert_eq!(
        file.headers
            .get_first_value("Content-Transfer-Encoding")
            .as_deref(),
        Some("base64")
    );
    let mut json = String::new();
    let bytes = file.get_body_raw()?;
    flate2::read::GzDecoder::new(bytes.as_slice()).read_to_string(&mut json)?;
    check_report(&json, route, date, inputs)
}

async fn run_case(db: &Db, owner: &tokio_postgres::Client, case: &Case) -> Result<(), BoxError> {
    owner
        .batch_execute(
            "DELETE FROM tls_rpt_sessions; DELETE FROM outbound_queue WHERE from_addr = 'tls-rpt@mx.oracle.test'",
        )
        .await?;
    let receiver = receiver().await?;
    let uri = |u: Uri| -> Option<String> {
        match u {
            Uri::Null => None,
            Uri::Raw(text) => Some(text.to_owned()),
            Uri::Https(path) => Some(format!("https://127.0.0.1:{}{path}", receiver.port)),
            Uri::FailedPostThenEmail => Some(format!(
                "https://127.0.0.1:{}/five,mailto:ops@f4.test",
                receiver.port
            )),
            Uri::Refused => Some("https://127.0.0.1:1/refused".into()),
        }
    };
    let mut before = vec![];
    for r in &case.rows {
        let inserted=owner
            .query_one(
                "INSERT INTO tls_rpt_sessions (policy_domain, mx_host, mx_ip, result, failure_reason, session_count, report_uri, report_date) \
                 VALUES ($1,$2,$3,$4,$5,$6,$7,(now() AT TIME ZONE 'UTC')::date + $8::int) RETURNING to_jsonb(tls_rpt_sessions)::text",
                &[&r.domain, &r.mx, &r.ip, &r.result, &r.failure, &r.count, &uri(r.uri), &r.day],
            )
            .await?;
        before.push(inserted.get::<_, String>(0));
    }
    let dsn = db.worker_dsn();
    let worker_dsn = if case.table {
        dsn.to_owned()
    } else {
        let sep = if dsn.contains('?') { '&' } else { '?' };
        format!("{dsn}{sep}options=-csearch_path%3Dpg_catalog")
    };
    let database = WorkerPool::from_dsn(&worker_dsn, 2)?;
    let worker = if case.guard {
        TlsRptReport::new(database, HOST.into())
    } else {
        TlsRptReport::unguarded_for_tests(database, HOST.into())
    };
    let date = owner
        .query_one(
            "SELECT to_char((now() AT TIME ZONE 'UTC')::date - 1,'YYYY-MM-DD')",
            &[],
        )
        .await?
        .get::<_, String>(0);
    worker.tick().await;

    // Route expectations come from each fixture's supported recipients.
    // Each stored URI has its own totals, fallback order and retirement.
    let mut posts = vec![];
    let mut mails = vec![];
    let mut attempted = std::collections::BTreeSet::new();
    let mut sent = std::collections::BTreeSet::new();
    for r in &case.rows {
        if r.day != -1 || !case.table || case.guard || !attempted.insert((r.domain, r.uri)) {
            continue;
        }
        match r.uri {
            Uri::Https(path) => {
                posts.push((r, path));
                if matches!(path, "/five" | "/rejected") {
                    continue;
                }
            }
            Uri::Raw("mailto:x@other.test") => mails.push((r, "x@other.test")),
            Uri::Raw("mailto:ops@f3.test!10m") => mails.push((r, "ops@f3.test")),
            Uri::FailedPostThenEmail => {
                posts.push((r, "/five"));
                mails.push((r, "ops@f4.test"));
            }
            Uri::Null | Uri::Refused | Uri::Raw(_) => continue,
        }
        sent.insert((r.domain, r.uri));
    }
    let mut requests = receiver.seen.lock().unwrap().clone();
    assert_eq!(requests.len(), posts.len(), "{}: POST count", case.name);
    for (route, path) in posts {
        let idx = requests
            .iter()
            .position(|r| r["path"] == path)
            .ok_or_else(|| format!("missing POST {path}"))?;
        let request = requests.swap_remove(idx);
        assert_eq!(request["method"], "POST");
        assert_eq!(request["content_type"], "application/tlsrpt+json");
        check_report(request["body"].as_str().unwrap(), route, &date, &case.rows)?;
    }
    let mut queued = owner
        .query(
            "SELECT rcpt_addrs,raw_ref,status,attempt_count::int,message_id
         FROM outbound_queue WHERE from_addr=$1 ORDER BY id",
            &[&format!("tls-rpt@{HOST}")],
        )
        .await?;
    assert_eq!(queued.len(), mails.len(), "{}: mail count", case.name);
    for (route, recipient) in mails {
        let idx = queued
            .iter()
            .position(|r| r.get::<_, Vec<String>>(0) == [recipient])
            .ok_or_else(|| format!("missing TLS report to {recipient}"))?;
        check_email(
            &queued.swap_remove(idx),
            route,
            recipient,
            &date,
            &case.rows,
        )?;
    }
    let expected = before
        .into_iter()
        .zip(&case.rows)
        .filter_map(|(stored, r)| {
            (r.day != -1 || !sent.contains(&(r.domain, r.uri))).then_some(stored)
        })
        .collect::<Vec<_>>();
    let after = owner
        .query(
            "SELECT to_jsonb(s)::text FROM tls_rpt_sessions s ORDER BY id",
            &[],
        )
        .await?
        .iter()
        .map(|r| r.get::<_, String>(0))
        .collect::<Vec<_>>();
    assert_eq!(after, expected, "{}: remaining sessions", case.name);
    Ok(())
}

/// Explicit settings take precedence over the enabled default.
#[tokio::test]
async fn toggle_default_is_on_and_a_stored_row_wins() -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("tls-rpt-toggle") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute("DELETE FROM feature_toggles WHERE key='feature.tls_rpt'")
        .await?;
    let database = WorkerPool::from_dsn(db.worker_dsn(), 2)?;
    let default = setjoin_worker_adapters::tls_rpt::enabled(&database).await;
    owner
        .batch_execute(
            "INSERT INTO feature_toggles(key, enabled) VALUES ('feature.tls_rpt', false)",
        )
        .await?;
    let off = setjoin_worker_adapters::tls_rpt::enabled(&database).await;
    owner
        .batch_execute("UPDATE feature_toggles SET enabled=true WHERE key='feature.tls_rpt'")
        .await?;
    let on = setjoin_worker_adapters::tls_rpt::enabled(&database).await;
    owner
        .batch_execute("DELETE FROM feature_toggles WHERE key='feature.tls_rpt'")
        .await?;
    assert!(default && !off && on, "default={default} off={off} on={on}");
    Ok(())
}

/// #282 B4: comma-separated `rua=` entries must try `https://` first, never enqueue `mailto:`
/// when primary `https://` returns 2xx, and fall back in order on primary failure.
#[tokio::test(flavor = "multi_thread")]
async fn rua_comma_separated_prefers_https_and_falls_back_only_on_failure() -> Result<(), BoxError>
{
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("tls-rpt-rua-fallback") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    owner
        .batch_execute(
            "DELETE FROM tls_rpt_sessions; DELETE FROM outbound_queue WHERE from_addr = 'tls-rpt@mx.oracle.test'",
        )
        .await?;
    let recv = receiver().await?;
    let ok_uri = format!("https://127.0.0.1:{}/ok", recv.port);
    let fail_uri = format!("https://127.0.0.1:{}/five", recv.port);
    let cases = [
        ("p1.test", format!("{ok_uri},mailto:unused@p1.test")),
        ("p2.test", format!("{fail_uri},mailto:fallback@p2.test")),
        ("p3.test", format!("{fail_uri},{ok_uri}")),
    ];
    for (domain, rua) in &cases {
        owner
            .execute(
                "INSERT INTO tls_rpt_sessions (policy_domain, mx_host, mx_ip, result, failure_reason, session_count, report_uri, report_date) \
                 VALUES ($1,'mx1.remote.test','192.0.2.1','success',NULL,1,$2,(now() AT TIME ZONE 'UTC')::date - 1)",
                &[domain, rua],
            )
            .await?;
    }
    let worker =
        TlsRptReport::unguarded_for_tests(WorkerPool::from_dsn(db.worker_dsn(), 2)?, HOST.into());
    worker.tick().await;

    let remaining: i64 = owner
        .query_one("SELECT COUNT(*) FROM tls_rpt_sessions", &[])
        .await?
        .get(0);
    let queued: Vec<Vec<String>> = owner
        .query(
            "SELECT rcpt_addrs FROM outbound_queue WHERE from_addr = 'tls-rpt@mx.oracle.test' ORDER BY id",
            &[],
        )
        .await?
        .into_iter()
        .map(|r| r.get(0))
        .collect();
    let seen = recv.seen.lock().unwrap().clone();

    owner
        .batch_execute(
            "DELETE FROM tls_rpt_sessions; DELETE FROM outbound_queue WHERE from_addr = 'tls-rpt@mx.oracle.test'",
        )
        .await?;

    assert_eq!(
        remaining, 0,
        "all 3 domains must succeed via primary or fallback"
    );
    // Only p2.test should enqueue a mailto report; p1.test succeeded via primary https://!
    assert_eq!(
        queued,
        vec![vec!["fallback@p2.test".to_string()]],
        "mailto must be enqueued only when primary https fails (B4): {queued:?}"
    );
    // p1 -> /ok; p2 -> /five; p3 -> /five then /ok (4 total HTTPS requests).
    let mut paths: Vec<&str> = seen
        .iter()
        .map(|r| r["path"].as_str().unwrap_or(""))
        .collect();
    paths.sort();
    assert_eq!(paths, vec!["/five", "/five", "/ok", "/ok"]);
    Ok(())
}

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
    sessions_available: bool,
    rows: Vec<Row>,
}
fn case(name: &'static str, rows: Vec<Row>) -> Case {
    Case {
        name,
        guard: false,
        sessions_available: true,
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
            name: "tls-rpt-session-read-blocked",
            guard: false,
            sessions_available: false,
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
    let worker_dsn = if case.sessions_available {
        dsn.to_owned()
    } else {
        let sep = if dsn.contains('?') { '&' } else { '?' };
        format!("{dsn}{sep}options=-c%20lock_timeout%3D150ms")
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
    if !case.sessions_available {
        owner
            .batch_execute("BEGIN; LOCK TABLE public.tls_rpt_sessions IN ACCESS EXCLUSIVE MODE")
            .await?;
    }
    worker.tick().await;
    if !case.sessions_available {
        owner.batch_execute("ROLLBACK").await?;
    }

    // Route expectations come from each fixture's supported recipients.
    // Each stored URI has its own totals, fallback order and retirement.
    let mut posts = vec![];
    let mut mails = vec![];
    let mut attempted = std::collections::BTreeSet::new();
    let mut sent = std::collections::BTreeSet::new();
    for r in &case.rows {
        if r.day != -1
            || !case.sessions_available
            || case.guard
            || !attempted.insert((r.domain, r.uri))
        {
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

mod evidence {
    use super::*;
    use futures_util::future::BoxFuture;
    use setjoin_mail_security::tlsrpt_report_parser::{parse_report, ReportSummary};
    use setjoin_smtp::{
        mail_auth::{Dns, DnsError, DnsType},
        outbound::{
            transport::{TlsaAnswer, TlsaLookup, TlsaRecord, TransportSecurity},
            Network, OutboundWorker, RawSource,
        },
    };
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct Peer(AtomicUsize);

    impl RawSource for Peer {
        fn get<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<Vec<u8>, String>> {
            panic!("the queue carries an inline message")
        }
    }

    impl Network for Peer {
        fn mx<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
            assert_eq!(domain, "evidence.test");
            Box::pin(async { Ok(vec!["mx.evidence.test.".into()]) })
        }

        fn connect<'a>(
            &'a self,
            _: &'a str,
        ) -> BoxFuture<'a, Result<tokio::net::TcpStream, String>> {
            Box::pin(async { Err("connection refused".into()) })
        }
    }

    impl Dns for Peer {
        fn lookup<'a>(
            &'a self,
            kind: DnsType,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Vec<String>, DnsError>> {
            assert_eq!((kind, name), (DnsType::Txt, "_smtp._tls.evidence.test"));
            Box::pin(async { Ok(vec!["v=TLSRPTv1; rua=mailto:report@evidence.test".into()]) })
        }
    }

    impl TlsaLookup for Peer {
        fn lookup<'a>(&'a self, _: &'a str) -> BoxFuture<'a, Result<TlsaAnswer, String>> {
            let attempt = self.0.fetch_add(1, Ordering::SeqCst);
            Box::pin(async move {
                Ok(TlsaAnswer {
                    authenticated: attempt != 3,
                    rcode: 0,
                    records: vec![TlsaRecord {
                        usage: 3,
                        selector: 1,
                        matching: 1,
                        association: vec![if attempt < 2 { 0xab } else { 0xcd }; 32],
                    }],
                })
            })
        }
    }

    #[tokio::test]
    async fn smtp_attempts_survive_restart_and_round_trip_through_queued_gzip(
    ) -> Result<(), BoxError> {
        use std::io::Read;
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("tls-rpt-smtp-evidence") else {
            return Ok(());
        };
        let owner = db.connect().await?;
        let pool = || WorkerPool::from_dsn(db.worker_dsn(), 2);
        // Both workers poll an entire disposable database. Refuse unrelated work.
        let idle: bool = owner.query_one(
            "SELECT NOT EXISTS (SELECT FROM outbound_queue WHERE status='sending'
                                  OR (status IN ('pending','deferred') AND next_attempt_at <= now()))
                AND NOT EXISTS (SELECT FROM tls_rpt_sessions WHERE policy_domain='evidence.test'
                                  OR report_date=(now() AT TIME ZONE 'UTC')::date - 1)",
            &[],
        ).await?.get(0);
        assert!(
            idle,
            "SMTP evidence fixture needs an idle queue and report window"
        );
        let id: i64 = owner
            .query_one(
                "INSERT INTO outbound_queue(message_id,from_addr,rcpt_addrs,raw_ref)
             VALUES ('<tls-evidence@sender.test>','sender@sender.test',
                  ARRAY['a@evidence.test','b@evidence.test','c@evidence.test','d@evidence.test'],
                  E'From: sender@sender.test\r\nSubject: test\r\n\r\nbody\r\n') RETURNING id",
                &[],
            )
            .await?
            .get(0);
        let peer = Arc::new(Peer::default());
        let security = TransportSecurity::new(peer.clone()).with_reporting(pool()?, peer.clone());
        OutboundWorker::new(pool()?, peer.clone(), peer.clone(), HOST.into())
            .with_transport_security(Arc::new(security))
            .tick()
            .await?;
        assert_eq!(peer.0.load(Ordering::SeqCst), 4);
        assert_eq!(
            owner
                .execute(
                    "DELETE FROM outbound_queue WHERE id=$1 AND status='deferred'",
                    &[&id],
                )
                .await?,
            1
        );
        assert_eq!(
            owner
                .execute(
                    "UPDATE tls_rpt_sessions SET report_date=(now() AT TIME ZONE 'UTC')::date - 1
             WHERE policy_domain='evidence.test' AND mx_host='mx.evidence.test'
               AND report_uri='mailto:report@evidence.test'",
                    &[],
                )
                .await?,
            3
        );

        let sts_lines = [
            "version: STSv1",
            "mode: enforce",
            "mx: *.evidence.test",
            "mx: backup.test",
            "max_age: 900",
        ];
        let sts_hosts = ["*.evidence.test", "backup.test"];
        owner
            .execute(
                "INSERT INTO tls_rpt_sessions(policy_domain,policy_type,policy_evidence,mx_host,
                                         result,session_count,report_date,report_uri)
             VALUES ('evidence.test','sts',$1::text::jsonb,'mx.evidence.test','success',5,
                     (now() AT TIME ZONE 'UTC')::date - 1,'mailto:report@evidence.test')",
                &[&json!({"policy_string":sts_lines,"mx_host":sts_hosts}).to_string()],
            )
            .await?;

        // Recreate the report worker and its pool for each tick.
        for _ in 0..2 {
            TlsRptReport::new(pool()?, HOST.into()).tick().await;
        }
        let queued = owner
            .query_one(
                "DELETE FROM outbound_queue WHERE from_addr='tls-rpt@mx.oracle.test'
             AND rcpt_addrs=ARRAY['report@evidence.test'] AND status='pending' RETURNING raw_ref",
                &[],
            )
            .await?;
        assert!(owner
            .query(
                "SELECT id FROM tls_rpt_sessions WHERE policy_domain='evidence.test'",
                &[]
            )
            .await?
            .is_empty());
        let raw: &str = queued.get(0);
        let email = mailparse::parse_mail(raw.as_bytes())?;
        let bytes = email.subparts[1].get_body_raw()?;
        let mut body = Vec::new();
        flate2::read::GzDecoder::new(bytes.as_slice()).read_to_end(&mut body)?;
        assert_eq!(
            parse_report(&body),
            Ok(ReportSummary {
                policy_count: 4,
                successful_sessions: 5,
                failed_sessions: 4,
                failure_detail_count: 3,
                failure_occurrences: 4,
            })
        );
        let report: Value = serde_json::from_slice(&body)?;
        let policies = report["policies"].as_array().unwrap();
        for (kind, lines, hosts, success, failure) in [
            ("no-policy-found", json!([]), json!([]), 0, 1),
            ("sts", json!(sts_lines), json!(sts_hosts), 5, 0),
            (
                "tlsa",
                json!([format!("3 1 1 {}", "ab".repeat(32))]),
                json!([]),
                0,
                2,
            ),
            (
                "tlsa",
                json!([format!("3 1 1 {}", "cd".repeat(32))]),
                json!([]),
                0,
                1,
            ),
        ] {
            let expected = json!({
                "policy-domain":"evidence.test", "policy-type":kind,
                "policy-string":lines, "mx-host":hosts,
            });
            let actual = policies.iter().find(|p| p["policy"] == expected).unwrap();
            assert_eq!(
                actual["summary"],
                json!({
                    "total-successful-session-count":success,
                    "total-failure-session-count":failure,
                })
            );
            if failure > 0 {
                assert_eq!(
                    actual["failure-details"],
                    json!([{
                        "result-type":"validation-failure",
                        "receiving-mx-hostname":"mx.evidence.test",
                        "failed-session-count":failure,
                        "failure-reason-code":"connect: connection refused",
                    }])
                );
            } else {
                assert!(actual.get("failure-details").is_none());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn mixed_upgrade_reports_have_distinct_ids_and_no_replay() -> Result<(), BoxError> {
        mixed_upgrade("mixed.test", HOST, 3).await
    }

    #[tokio::test]
    async fn mixed_invalid_current_report_retains_only_current_rows() -> Result<(), BoxError> {
        // A syntactically valid sender can still fail the strict contact-info profile.
        mixed_upgrade("current.test", "mx.internal", 3).await
    }

    #[tokio::test]
    async fn mixed_invalid_historical_count_retains_only_historical_rows() -> Result<(), BoxError> {
        mixed_upgrade("historical.test", HOST, -1).await
    }

    async fn mixed_upgrade(
        domain: &str,
        host: &str,
        historical_count: i32,
    ) -> Result<(), BoxError> {
        use mailparse::MailHeaderMap;
        use std::io::Read;

        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("tls-rpt-mixed-upgrade") else {
            return Ok(());
        };
        let owner = db.connect().await?;
        let recipient = format!("report@{domain}");
        let uri = format!("mailto:{recipient}");
        let pool = || WorkerPool::from_dsn(db.worker_dsn(), 2);
        // #2126. V035 used the sts default. An upgrade cannot supply missing policy lines.
        let historical = owner.query_one(
            "INSERT INTO tls_rpt_sessions(policy_domain,mx_host,mx_ip,result,session_count,report_date,report_uri)
             VALUES ($1,'mx.remote.test','192.0.2.1','success',$2,(now() AT TIME ZONE 'UTC')::date - 1,$3)
             RETURNING report_date::text, id::text || ':' || xmin::text || ':' || ctid::text",
            &[&domain, &historical_count, &uri],
        ).await?;
        let date: &str = historical.get(0);
        let lines = [
            "version: STSv1",
            "mode: enforce",
            "mx: mx.remote.test",
            "max_age: 300",
        ];
        let evidence = json!({"policy_string": lines, "mx_host": ["mx.remote.test"]});
        let current = owner.query_one(
            "INSERT INTO tls_rpt_sessions(policy_domain,policy_type,policy_evidence,mx_host,mx_ip,
                                         result,session_count,report_date,report_uri)
             VALUES ($1,'sts',$2::text::jsonb,'mx.remote.test','192.0.2.1','success',7,$3::text::date,$4)
             RETURNING id::text || ':' || xmin::text || ':' || ctid::text",
            &[&domain, &evidence.to_string(), &date, &uri],
        ).await?;

        TlsRptReport::new(pool()?, host.into()).tick().await;
        let remaining = owner
            .query(
                "SELECT id::text || ':' || xmin::text || ':' || ctid::text
             FROM tls_rpt_sessions WHERE policy_domain=$1",
                &[&domain],
            )
            .await?;
        let first_count: i64 = owner
            .query_one(
                "SELECT count(*) FROM outbound_queue WHERE rcpt_addrs=ARRAY[$1::text]",
                &[&recipient],
            )
            .await?
            .get(0);
        if historical_count < 0 {
            owner
                .execute(
                    "UPDATE tls_rpt_sessions SET session_count=3
                 WHERE policy_domain=$1 AND policy_evidence='{}'::jsonb",
                    &[&domain],
                )
                .await?;
        }
        for _ in 0..2 {
            TlsRptReport::new(pool()?, HOST.into()).tick().await;
        }
        let pending = owner
            .execute(
                "DELETE FROM tls_rpt_sessions WHERE policy_domain=$1",
                &[&domain],
            )
            .await?;
        let queued = owner
            .query(
                "DELETE FROM outbound_queue WHERE rcpt_addrs=ARRAY[$1::text]
             RETURNING raw_ref, message_id, status",
                &[&recipient],
            )
            .await?;

        let expected = if historical_count < 0 {
            vec![historical.get::<_, &str>(1)]
        } else if host != HOST {
            vec![current.get::<_, &str>(0)]
        } else {
            vec![]
        };
        let versions: Vec<_> = remaining.iter().map(|r| r.get::<_, &str>(0)).collect();
        assert_eq!(versions, expected);
        assert_eq!(first_count, 2 - expected.len() as i64);
        assert_eq!(pending, 0);
        assert_eq!(queued.len(), 2);
        assert_ne!(queued[0].get::<_, &str>(1), queued[1].get::<_, &str>(1));

        let legacy_id = format!("{}.{domain}", date.replace('-', ""));
        let mut report_ids = std::collections::BTreeSet::new();
        for row in queued {
            assert_eq!(row.get::<_, &str>(2), "pending");
            let email = mailparse::parse_mail(row.get::<_, &str>(0).as_bytes())?;
            let header = |key: &str| email.headers.get_first_value(key).unwrap();
            assert_eq!(header("Message-ID"), row.get::<_, &str>(1));
            assert_eq!(header("To"), recipient);
            let compressed = email.subparts[1].get_body_raw()?;
            let mut body = Vec::new();
            flate2::read::GzDecoder::new(compressed.as_slice()).read_to_end(&mut body)?;
            let report: Value = serde_json::from_slice(&body)?;
            let id = report["report-id"].as_str().unwrap();
            assert!(report_ids.insert(id.to_owned()));
            let legacy = id == legacy_id;
            let sender = if legacy { host } else { HOST };
            assert_eq!(
                header("Subject"),
                format!("Report Domain: {domain} Submitter: {sender} Report-ID: <{id}>")
            );
            assert_eq!(report["contact-info"], format!("tls-rpt@{sender}"));
            let (strings, hosts, count) = if legacy {
                (json!([]), json!([]), 3)
            } else {
                assert_eq!(
                    parse_report(&body),
                    Ok(ReportSummary {
                        policy_count: 1,
                        successful_sessions: 7,
                        ..ReportSummary::default()
                    })
                );
                (json!(lines), json!(["mx.remote.test"]), 7)
            };
            assert_eq!(
                report["policies"],
                json!([{
                    "policy": {
                        "policy-type": "sts", "policy-domain": domain,
                        "policy-string": strings, "mx-host": hosts,
                    },
                    "summary": {
                        "total-successful-session-count": count,
                        "total-failure-session-count": 0,
                    }
                }])
            );
        }
        assert!(report_ids.contains(&legacy_id));
        Ok(())
    }

    #[tokio::test]
    async fn malformed_evidence_blocks_the_whole_pair_before_https_or_mail() -> Result<(), BoxError>
    {
        let _serial = SERIAL.lock().await;
        let Some(db) = Db::for_case("tls-rpt-invalid-evidence") else {
            return Ok(());
        };
        let owner = db.connect().await?;
        let recv = receiver().await?;
        let uri = format!(
            "https://127.0.0.1:{}/five,mailto:bad@evidence.test",
            recv.port
        );
        let before = owner.query(
            "INSERT INTO tls_rpt_sessions(policy_domain,policy_type,policy_evidence,mx_host,
                                         result,report_date,report_uri)
             SELECT 'bad-evidence.test','tlsa',jsonb_build_object('policy_string',lines,'mx_host','[]'::jsonb),
                    host,'success',(now() AT TIME ZONE 'UTC')::date - 1,$1
             FROM (VALUES ('a.test', '[\"3 1 1 ab\"]'::jsonb), ('b.test','[]'::jsonb)) s(host,lines)
             RETURNING to_jsonb(tls_rpt_sessions)::text",
            &[&uri],
        ).await?;
        TlsRptReport::unguarded_for_tests(WorkerPool::from_dsn(db.worker_dsn(), 2)?, HOST.into())
            .tick()
            .await;
        let after = owner.query(
            "DELETE FROM tls_rpt_sessions WHERE policy_domain='bad-evidence.test' AND report_uri=$1
             RETURNING to_jsonb(tls_rpt_sessions)::text", &[&uri],
        ).await?;
        let queued = owner
            .execute(
                "DELETE FROM outbound_queue WHERE from_addr='tls-rpt@mx.oracle.test'
             AND rcpt_addrs=ARRAY['bad@evidence.test']",
                &[],
            )
            .await?;
        let rows = |rs: Vec<tokio_postgres::Row>| {
            let mut values: Vec<_> = rs.iter().map(|r| r.get::<_, String>(0)).collect();
            values.sort();
            values
        };
        assert_eq!(before.len(), 2);
        assert!(recv.seen.lock().unwrap().is_empty());
        assert_eq!(queued, 0);
        assert_eq!(rows(before), rows(after));
        Ok(())
    }
}

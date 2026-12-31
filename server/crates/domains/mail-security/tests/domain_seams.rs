use base64::{engine::general_purpose::URL_SAFE, Engine as _};
use bytes::Bytes;
use hmac::{Hmac, Mac};
use http_body_util::{BodyExt, Empty};
use hyper::{Method, Request, StatusCode};
use setjoin_mail_security::http::link_protect::{
    handle_request as handle_link_protect, Dns, DnsFailure, LinkProtectStore, Scanners, TokenKeys,
};
use setjoin_mail_security::http::{action, gate, Action, BoxFuture};
use setjoin_mail_security::smime::trust::TrustCache;
use setjoin_mail_security::worker::dmarc_report::{
    DmarcReportRunner, DmarcReportStore, DmarcRowAggregate, DmarcSnapshot, DomainReportData,
};
use setjoin_mail_security::worker::smime_trust::SmimeTrustController;
use setjoin_mail_security::worker::spam_trainer::{
    SpamModelRecord, SpamTrainItem, SpamTrainerObjectStore, SpamTrainerRunner, SpamTrainerStore,
};
use setjoin_mail_security::worker::tls_rpt::{
    TlsRptEvaluation, TlsRptPolicy, TlsRptRunner, TlsRptSessionRow, TlsRptSnapshot, TlsRptStore,
};
use setjoin_mail_security::worker::ReportMail;
use sha2::Sha256;
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

fn sign_link_token(url: &str, secret: &[u8], version: i64, expires: i64) -> String {
    let payload = format!(r#"{{"u":{url:?},"m":"<m@example>","b":7,"e":{expires}}}"#);
    let b64 = URL_SAFE.encode(payload);
    let derived = TokenKeys::derive(secret, version);
    let mut mac = <Hmac<Sha256>>::new_from_slice(&derived).unwrap();
    mac.update(b64.as_bytes());
    let sig = URL_SAFE.encode(mac.finalize().into_bytes());
    format!("{b64}.{sig}")
}

struct MockDns;
impl Dns for MockDns {
    fn lookup(
        &self,
        _name: String,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<String>, DnsFailure>> + Send>> {
        Box::pin(async { Err(DnsFailure::NotFound) })
    }
}

#[derive(Debug, PartialEq)]
struct RecordedClick {
    mailbox: i64,
    url: String,
    message_id: String,
    scanner: String,
    strict: bool,
}

struct MockLinkStore {
    strict: Result<bool, ()>,
    verdict: Result<String, ()>,
    audits: Mutex<Vec<RecordedClick>>,
}
impl LinkProtectStore for MockLinkStore {
    fn strict_mode(&self) -> BoxFuture<'_, Result<bool, ()>> {
        Box::pin(async { self.strict })
    }

    fn click_audit<'a>(
        &'a self,
        mailbox: i64,
        url: &'a str,
        message_id: &'a str,
        scanner: &'a str,
        _scanner_json: &'a str,
        _all_errors: bool,
        strict: bool,
        _client_ip: &'a str,
    ) -> BoxFuture<'a, setjoin_mail_security::dlp::Click> {
        let out = match &self.verdict {
            Ok(v) => {
                self.audits.lock().unwrap().push(RecordedClick {
                    mailbox,
                    url: url.to_owned(),
                    message_id: message_id.to_owned(),
                    scanner: scanner.to_owned(),
                    strict,
                });
                setjoin_mail_security::dlp::Click::Verdict(v.clone())
            }
            Err(()) => setjoin_mail_security::dlp::Click::Failed,
        };
        Box::pin(async { out })
    }
}

#[test]
fn route_classification_and_gates_match_f06_slices() {
    assert_eq!(
        action(&Method::GET, "/api/admin/queue"),
        Some(Action::QueueList)
    );
    assert_eq!(
        action(&Method::POST, "/api/quarantine/42/release"),
        Some(Action::QuarantineUserRelease)
    );
    assert_eq!(
        action(&Method::DELETE, "/api/admin/smime/trust-anchors/7"),
        Some(Action::SmimeDelete)
    );
    assert_eq!(gate(Action::QuarantineUserRelease), None);
    assert_eq!(
        gate(Action::QueueRetry),
        Some(setjoin_mail_security::QUEUE_WRITE.as_slice())
    );
    assert_eq!(
        gate(Action::SmimeImport),
        Some(setjoin_mail_security::MAIL_SECURITY.as_slice())
    );
}

#[tokio::test]
async fn link_protect_seam_enforces_signed_tokens_and_fail_closed_verdicts() {
    let keys = TokenKeys::new(b"secret-key-for-testing-32bytes!!", b"", 1);
    let scanners = Scanners {
        safe_browsing_key: String::new(),
        safe_browsing_endpoint: String::new(),
        dns: Arc::new(MockDns),
    };
    let future = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
        + 3600;
    let tok = sign_link_token(
        "https://example.org/path",
        b"secret-key-for-testing-32bytes!!",
        1,
        future,
    );

    // 1. Safe verdict -> 302 Location redirect
    let store = MockLinkStore {
        strict: Ok(false),
        verdict: Ok("safe".into()),
        audits: Mutex::new(Vec::new()),
    };
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("/link-protect?token={tok}"))
        .body(Empty::<Bytes>::new().map_err(|n| match n {}).boxed())
        .unwrap();
    let resp = handle_link_protect(
        req,
        "http",
        IpAddr::from([127, 0, 0, 1]),
        &keys,
        &scanners,
        &store,
    )
    .await;
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(
        resp.headers().get("location").unwrap(),
        "https://example.org/path"
    );
    assert_eq!(
        *store.audits.lock().unwrap(),
        [RecordedClick {
            mailbox: 7,
            url: "https://example.org/path".into(),
            message_id: "<m@example>".into(),
            scanner: "safe".into(),
            strict: false,
        }]
    );

    // 2. Audit failure -> fail-closed 200 warn page, never redirect
    let fail_store = MockLinkStore {
        strict: Ok(false),
        verdict: Err(()),
        audits: Mutex::new(Vec::new()),
    };
    let req2 = Request::builder()
        .method(Method::GET)
        .uri(format!("/link-protect?token={tok}"))
        .body(Empty::<Bytes>::new().map_err(|n| match n {}).boxed())
        .unwrap();
    let resp2 = handle_link_protect(
        req2,
        "http",
        IpAddr::from([127, 0, 0, 1]),
        &keys,
        &scanners,
        &fail_store,
    )
    .await;
    assert_eq!(resp2.status(), StatusCode::OK);
    assert!(resp2.headers().get("location").is_none());
}

struct MailReport {
    message_id: String,
    sender: String,
    recipients: Vec<String>,
    raw: String,
}

fn assert_report(reports: &[MailReport], sender: &str, recipient: &str) {
    assert_eq!(reports.len(), 1);
    let report = &reports[0];
    assert_eq!(report.sender, sender);
    assert_eq!(report.recipients, [recipient]);
    assert!(report
        .raw
        .contains(&format!("Message-ID: {}", report.message_id)));
}

struct MockDmarcStore {
    pairs: Vec<(String, String)>,
    report_data: HashMap<String, DomainReportData>,
    enqueued: Mutex<Vec<MailReport>>,
    deleted: Mutex<Vec<String>>,
}
impl DmarcReportStore for MockDmarcStore {
    fn pending_domain_uris(&self) -> BoxFuture<'_, Result<Vec<(String, String)>, String>> {
        let pairs = self.pairs.clone();
        Box::pin(async { Ok(pairs) })
    }

    fn load_snapshot<'a>(
        &'a self,
        domain: &'a str,
        uri: &'a str,
    ) -> BoxFuture<'a, Result<Option<DmarcSnapshot>, String>> {
        Box::pin(async move {
            if !self.pairs.iter().any(|(u, d)| u == uri && d == domain) {
                return Ok(None);
            }
            Ok(self
                .report_data
                .get(domain)
                .cloned()
                .map(|data| DmarcSnapshot {
                    data,
                    fence: vec![42],
                }))
        })
    }

    fn enqueue_snapshot<'a>(
        &'a self,
        domain: &'a str,
        uri: &'a str,
        snapshot: &'a DmarcSnapshot,
        mail: ReportMail<'a>,
    ) -> BoxFuture<'a, Result<(), String>> {
        Box::pin(async move {
            if snapshot.fence != [42]
                || !self.pairs.iter().any(|(u, d)| u == uri && d == domain)
                || self.report_data.get(domain) != Some(&snapshot.data)
            {
                return Err("DMARC report snapshot changed".into());
            }
            self.enqueued.lock().unwrap().push(MailReport {
                message_id: mail.message_id.to_owned(),
                sender: mail.from.to_owned(),
                recipients: mail.rcpts.to_vec(),
                raw: mail.raw.to_owned(),
            });
            self.deleted.lock().unwrap().push(domain.to_owned());
            Ok(())
        })
    }
}

fn dmarc_report_store() -> MockDmarcStore {
    let mut report_data = HashMap::new();
    report_data.insert(
        "news.example.com".into(),
        DomainReportData {
            policy_domain: "example.com".into(),
            policy_pct: 75,
            policy_p: "reject".into(),
            policy_sp: "none".into(),
            policy_adkim: "S".into(),
            policy_aspf: "r".into(),
            rows: vec![DmarcRowAggregate {
                total: 2,
                count_none: 0,
                count_pass: 2,
                count_fail: 0,
                count_temperror: 0,
                count_permerror: 0,
                spf_pass: 2,
                dkim_pass: 0,
                begin_epoch: 1_700_000_000,
                end_epoch: 1_700_003_600,
                source_ip: "198.51.100.10".into(),
            }],
        },
    );
    MockDmarcStore {
        pairs: vec![
            (
                "mailto:dmarc@example.com!10m".into(),
                "news.example.com".into(),
            ),
            ("https://ignored.example/rua".into(), "other.com".into()),
        ],
        report_data,
        enqueued: Mutex::new(Vec::new()),
        deleted: Mutex::new(Vec::new()),
    }
}

#[tokio::test]
async fn dmarc_report_worker_builds_and_enqueues_mailto_report_and_skips_https() {
    use setjoin_mail_security::dmarc_rua_parser::{parse_report, ReportSummary};
    use std::io::Read;

    let store = dmarc_report_store();
    let runner = DmarcReportRunner::new(store, "mail.test.internal".into());
    runner.tick().await;
    let enqueued = runner.store().enqueued.lock().unwrap();
    assert_report(
        &enqueued,
        "dmarc-reports@mail.test.internal",
        "dmarc@example.com",
    );
    let mail = mailparse::parse_mail(enqueued[0].raw.as_bytes()).unwrap();
    let compressed = mail.subparts[1].get_body_raw().unwrap();
    let mut xml = String::new();
    flate2::read::GzDecoder::new(compressed.as_slice())
        .read_to_string(&mut xml)
        .unwrap();
    assert_eq!(
        parse_report(xml.as_bytes()),
        Ok(ReportSummary {
            record_count: 1,
            message_count: 2,
            disposition_none: 2,
            spf_aligned: 2,
            dmarc_pass: 2,
            ..ReportSummary::default()
        })
    );
    let compact = xml.split_whitespace().collect::<String>();
    assert!(compact.contains(concat!(
        "<policy_published><domain>example.com</domain><adkim>s</adkim><aspf>r</aspf>",
        "<p>reject</p><sp>none</sp><pct>75</pct></policy_published>"
    )));
    assert!(xml.contains("<header_from>news.example.com</header_from>"));
    assert_eq!(
        *runner.store().deleted.lock().unwrap(),
        vec!["news.example.com".to_owned()]
    );
}

#[tokio::test]
async fn dmarc_report_rejects_changed_observations_and_destinations() {
    let store = dmarc_report_store();
    let (uri, domain) = &store.pairs[0];
    let expected = &store.report_data[domain];
    let mut changed = expected.clone();
    changed.rows[0].total += 1;
    changed.rows[0].count_fail += 1;
    for (target, data, fence) in [
        (uri.as_str(), changed, vec![42]),
        ("mailto:stale@example.com", expected.clone(), vec![42]),
        (uri.as_str(), expected.clone(), vec![]),
        (uri.as_str(), expected.clone(), vec![1]),
    ] {
        let snapshot = DmarcSnapshot { data, fence };
        let mail = ReportMail {
            message_id: "<test@mx.example.test>",
            from: "dmarc-reports@mx.example.test",
            rcpts: &["dmarc@example.com".into()],
            raw: "stale",
        };
        assert!(store
            .enqueue_snapshot(domain, target, &snapshot, mail)
            .await
            .is_err());
    }
    assert!(store.enqueued.lock().unwrap().is_empty());
    assert!(store.deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dmarc_report_worker_preserves_unattributed_and_mixed_pass_counts() {
    use setjoin_mail_security::dmarc_rua_parser::parse_report;
    use std::io::Read;

    let max = i64::MAX;
    for (pass, spf, dkim, records, aligned) in [
        (2, 0, 0, 1, (2, 2)),
        (2, 1, 1, 2, (1, 1)),
        (4, 3, 2, 3, (3, 2)),
        (max, max, max, 1, (max as u64, max as u64)),
    ] {
        let mut store = dmarc_report_store();
        let data = store.report_data.get_mut("news.example.com").unwrap();
        let row = &mut data.rows[0];
        row.total = pass;
        row.count_pass = pass;
        row.spf_pass = spf;
        row.dkim_pass = dkim;
        let runner = DmarcReportRunner::new(store, "mx.example.test".into());
        runner.tick().await;
        let enqueued = runner.store().enqueued.lock().unwrap();
        assert_eq!(enqueued.len(), 1);
        let mail = mailparse::parse_mail(enqueued[0].raw.as_bytes()).unwrap();
        let compressed = mail.subparts[1].get_body_raw().unwrap();
        let mut xml = Vec::new();
        flate2::read::GzDecoder::new(compressed.as_slice())
            .read_to_end(&mut xml)
            .unwrap();
        let summary = parse_report(&xml).unwrap();
        assert_eq!(summary.record_count, records);
        assert_eq!(summary.message_count, pass as u64);
        assert_eq!(summary.dmarc_pass, pass as u64);
        assert_eq!((summary.spf_aligned, summary.dkim_aligned), aligned);
        assert_eq!(
            *runner.store().deleted.lock().unwrap(),
            ["news.example.com"]
        );
    }
}

#[tokio::test]
async fn dmarc_report_worker_keeps_the_whole_batch_on_invalid_counts() {
    for (total, pass, fail, spf, dkim) in [
        (2, 1, 0, 1, 0),
        (2, 2, 1, 2, 0),
        (2, 3, -1, 2, 1),
        (2, 2, 0, 3, 0),
        (2, 2, 0, 2, -1),
        (2, 2, 0, 1, 0),
        (2, 2, 0, 0, 1),
        (4, 3, 1, 1, 1),
        (i64::MAX, i64::MAX, 1, i64::MAX, 0),
        (i64::MAX, i64::MAX, 0, i64::MAX, 0),
    ] {
        let mut store = dmarc_report_store();
        let data = store.report_data.get_mut("news.example.com").unwrap();
        let mut row = data.rows[0].clone();
        row.total = total;
        row.count_pass = pass;
        row.count_fail = fail;
        row.spf_pass = spf;
        row.dkim_pass = dkim;
        data.rows.push(row);
        let runner = DmarcReportRunner::new(store, "mx.example.test".into());
        runner.tick().await;
        assert!(runner.store().enqueued.lock().unwrap().is_empty());
        assert!(runner.store().deleted.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn dmarc_report_worker_keeps_the_whole_batch_on_invalid_range_or_source() {
    for (begin, end, source) in [
        (-1, 1, "2001:db8::1"),
        (1_700_000_100, 1_700_000_100, "2001:db8::1"),
        (1_700_000_101, 1_700_000_100, "2001:db8::1"),
        (253_402_300_799, 253_402_300_800, "2001:db8::1"),
        (1_700_000_000, 1_700_003_600, "mx.example.test"),
    ] {
        let mut store = dmarc_report_store();
        let data = store.report_data.get_mut("news.example.com").unwrap();
        data.rows.push(DmarcRowAggregate {
            begin_epoch: begin,
            end_epoch: end,
            source_ip: source.into(),
            ..data.rows[0].clone()
        });
        let runner = DmarcReportRunner::new(store, "mx.example.test".into());
        runner.tick().await;
        assert!(runner.store().enqueued.lock().unwrap().is_empty());
        assert!(runner.store().deleted.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn dmarc_report_worker_keeps_rows_on_invalid_header_input() {
    let runner = DmarcReportRunner::new(dmarc_report_store(), "mx.example.test\r\n".into());
    runner.tick().await;
    assert!(runner.store().enqueued.lock().unwrap().is_empty());
    assert!(runner.store().deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn dmarc_report_worker_keeps_rows_for_invalid_report_domains() {
    for (hostname, domain, policy) in [
        ("mx..test", "news.example.com", "example.com"),
        ("mx.example.test", "news..example.com", "example.com"),
        ("mx.example.test", "news.example.com", "-bad.example"),
    ] {
        let mut store = dmarc_report_store();
        let mut data = store.report_data.remove("news.example.com").unwrap();
        data.policy_domain = policy.into();
        store.pairs[0].1 = domain.into();
        store.report_data.insert(domain.into(), data);
        let runner = DmarcReportRunner::new(store, hostname.into());
        runner.tick().await;
        assert!(runner.store().enqueued.lock().unwrap().is_empty());
        assert!(runner.store().deleted.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn dmarc_report_worker_keeps_rows_for_invalid_policy_or_unusable_size_limit() {
    for (policy, limit) in [
        ("invalid", "10m"),
        ("reject", "1"),
        ("reject", "0"),
        ("reject", "10mb"),
        ("reject", "18446744073709551615t"),
    ] {
        let mut store = dmarc_report_store();
        let data = store.report_data.get_mut("news.example.com").unwrap();
        data.policy_p = policy.into();
        store.pairs[0].0 = format!("mailto:dmarc@example.com!{limit}");
        let runner = DmarcReportRunner::new(store, "mx.example.test".into());
        runner.tick().await;
        assert!(runner.store().enqueued.lock().unwrap().is_empty());
        assert!(runner.store().deleted.lock().unwrap().is_empty());
    }
}

fn evaluated(outcome: &str) -> TlsRptEvaluation {
    TlsRptEvaluation {
        legacy: true,
        outcome: outcome.into(),
        policy: TlsRptPolicy {
            policy_type: "no-policy-found".into(),
            policy_string: Vec::new(),
            mx_host: Vec::new(),
        },
    }
}

struct MockTlsRptStore {
    queue_full: bool,
    fence: Vec<u8>,
    attempts: Mutex<Vec<Vec<u8>>>,
    domains: Vec<(String, String)>,
    rows: HashMap<String, Vec<TlsRptSessionRow<TlsRptEvaluation>>>,
    session_reads: Mutex<Vec<String>>,
    enqueued: Mutex<Vec<MailReport>>,
    deleted: Mutex<Vec<(String, String)>>,
}
impl TlsRptStore for MockTlsRptStore {
    fn enabled(&self) -> BoxFuture<'_, bool> {
        Box::pin(async { true })
    }
    fn due_domains<'a>(
        &'a self,
        _date: &'a str,
    ) -> BoxFuture<'a, Result<Vec<(String, String)>, String>> {
        let domains = self.domains.clone();
        Box::pin(async { Ok(domains) })
    }
    fn load_snapshots<'a>(
        &'a self,
        domain: &'a str,
        date: &'a str,
        uri: &'a str,
    ) -> BoxFuture<'a, Result<Vec<TlsRptSnapshot>, String>> {
        self.session_reads.lock().unwrap().push(domain.to_owned());
        let snapshot = TlsRptSnapshot {
            domain: domain.into(),
            date: date.into(),
            uri: uri.into(),
            fence: self.fence.clone(),
            sessions: self.rows.get(domain).cloned().unwrap_or_default(),
        };
        Box::pin(async { Ok(vec![snapshot]) })
    }
    fn retire_snapshot<'a>(
        &'a self,
        snapshot: &'a TlsRptSnapshot,
        mail: Option<ReportMail<'a>>,
    ) -> BoxFuture<'a, Result<(), String>> {
        self.attempts.lock().unwrap().push(snapshot.fence.clone());
        if snapshot.fence != [1] || self.queue_full {
            return Box::pin(async { Err("snapshot changed or queue full".into()) });
        }
        let mail = mail.expect("mailto must be queued during retirement");
        self.enqueued.lock().unwrap().push(MailReport {
            message_id: mail.message_id.to_owned(),
            sender: mail.from.to_owned(),
            recipients: mail.rcpts.to_vec(),
            raw: mail.raw.to_owned(),
        });
        self.deleted
            .lock()
            .unwrap()
            .push((snapshot.domain.clone(), snapshot.date.clone()));
        Box::pin(async { Ok(()) })
    }
}

fn tls_rpt_store(domain: &str) -> MockTlsRptStore {
    let mut rows = HashMap::new();
    rows.insert(
        domain.into(),
        vec![TlsRptSessionRow {
            mx_host: "mx.partner.example".into(),
            mx_ip: "203.0.113.5".into(),
            result: evaluated("success"),
            failure_reason: String::new(),
            session_count: 3,
        }],
    );
    MockTlsRptStore {
        queue_full: false,
        fence: vec![1],
        attempts: Mutex::new(Vec::new()),
        domains: vec![(domain.into(), "mailto:tlsrpt@partner.example".into())],
        rows,
        session_reads: Mutex::new(Vec::new()),
        enqueued: Mutex::new(Vec::new()),
        deleted: Mutex::new(Vec::new()),
    }
}

#[tokio::test]
async fn report_workers_enforce_the_complete_sender_mailbox_limit() {
    use setjoin_mail_security::worker::tls_rpt::build_mailto_mime;

    setjoin_tls::install_default_provider();
    let client = reqwest::Client::new();
    let label = "a".repeat(63);
    let prefix = format!("{label}.{label}.{label}.");
    for (bytes, queued) in [(254, 1), (255, 0)] {
        let hostname = |sender: &str| {
            let remaining = bytes - sender.len() - prefix.len() - ".test".len();
            format!("{prefix}{}.test", "b".repeat(remaining))
        };
        let dmarc = DmarcReportRunner::new(dmarc_report_store(), hostname("dmarc-reports@"));
        dmarc.tick().await;
        assert_eq!(dmarc.store().enqueued.lock().unwrap().len(), queued);
        assert_eq!(dmarc.store().deleted.lock().unwrap().len(), queued);

        let host = hostname("tls-rpt@");
        let mime = build_mailto_mime(
            &host,
            "partner.example",
            "ops@partner.example",
            "{}",
            "2026-11-28",
            jiff::Timestamp::now(),
            None,
        );
        assert_eq!(mime.is_ok(), queued == 1);
        let store = tls_rpt_store("partner.example");
        let tls = TlsRptRunner::with_client(store, host, client.clone(), true);
        tls.tick().await;
        assert_eq!(tls.store().enqueued.lock().unwrap().len(), queued);
        assert_eq!(tls.store().deleted.lock().unwrap().len(), queued);
    }
}

#[tokio::test]
async fn tls_rpt_worker_keeps_sessions_for_invalid_submitter_or_policy_domain() {
    setjoin_tls::install_default_provider();
    let client = reqwest::Client::new();
    for (hostname, domain) in [
        ("", "partner.example"),
        ("mail", "partner.example"),
        ("mx..test", "partner.example"),
        ("192.0.2.1", "partner.example"),
        ("mx.self.test", "-bad.example"),
    ] {
        let store = tls_rpt_store(domain);
        let runner = TlsRptRunner::with_client(store, hostname.into(), client.clone(), true);
        runner.tick().await;
        assert!(runner.store().session_reads.lock().unwrap().is_empty());
        assert!(runner.store().enqueued.lock().unwrap().is_empty());
        assert!(runner.store().deleted.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn tls_rpt_worker_keeps_sessions_for_malformed_mailbox() {
    setjoin_tls::install_default_provider();
    let mut store = tls_rpt_store("partner.example");
    store.domains[0].1 = "mailto:ops..tls@partner.example!10m".into();
    let runner =
        TlsRptRunner::with_client(store, "mx.self.test".into(), reqwest::Client::new(), true);
    runner.tick().await;
    assert!(runner.store().enqueued.lock().unwrap().is_empty());
    assert!(runner.store().deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn tls_rpt_worker_keeps_the_whole_batch_on_invalid_counts() {
    setjoin_tls::install_default_provider();
    let client = reqwest::Client::new();
    for (result, session_count) in [
        ("success", -1),
        ("certificate-expired", -1),
        ("certificate-expired", 0),
    ] {
        let mut store = tls_rpt_store("partner.example");
        let rows = store.rows.get_mut("partner.example").unwrap();
        rows.push(TlsRptSessionRow {
            result: evaluated(result),
            session_count,
            ..rows[0].clone()
        });
        let runner = TlsRptRunner::with_client(store, "mx.self.test".into(), client.clone(), true);
        runner.tick().await;
        assert!(runner.store().enqueued.lock().unwrap().is_empty());
        assert!(runner.store().deleted.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn tls_rpt_worker_skips_only_invalid_details_and_keeps_session_totals() {
    use serde_json::{json, Value};

    setjoin_tls::install_default_provider();
    let client = reqwest::Client::new();
    let reason = "cert <bad> & \"worse\" \u{2028}";
    let failure = TlsRptSessionRow {
        mx_host: "mx.remote.test".into(),
        mx_ip: String::new(),
        result: evaluated("certificate-expired"),
        failure_reason: reason.into(),
        session_count: 2,
    };
    for include_valid in [true, false] {
        let mut store = tls_rpt_store("partner.example");
        let rows = store.rows.get_mut("partner.example").unwrap();
        rows.extend([
            TlsRptSessionRow {
                mx_host: "mx..remote.test".into(),
                ..failure.clone()
            },
            TlsRptSessionRow {
                failure_reason: "invalid\r\nreason".into(),
                ..failure.clone()
            },
            TlsRptSessionRow {
                failure_reason: "a".repeat(2049),
                ..failure.clone()
            },
            TlsRptSessionRow {
                result: evaluated("unknown"),
                ..failure.clone()
            },
            TlsRptSessionRow {
                mx_ip: "invalid".into(),
                ..failure.clone()
            },
        ]);
        if include_valid {
            rows.push(TlsRptSessionRow {
                mx_host: "mxé.remote.test".into(),
                ..failure.clone()
            });
        }
        let runner = TlsRptRunner::with_client(store, "mx.self.test".into(), client.clone(), true);
        runner.tick().await;
        let queued = runner.store().enqueued.lock().unwrap();
        assert_report(&queued, "tls-rpt@mx.self.test", "tlsrpt@partner.example");
        assert_eq!(runner.store().deleted.lock().unwrap().len(), 1);
        let mail = mailparse::parse_mail(queued[0].raw.as_bytes()).unwrap();
        let compressed = mail.subparts[1].get_body_raw().unwrap();
        let decoder = flate2::read::GzDecoder::new(compressed.as_slice());
        let report: Value = serde_json::from_reader(decoder).unwrap();
        let policy = &report["policies"][0];
        assert_eq!(
            policy["summary"],
            json!({
                "total-successful-session-count": 3,
                "total-failure-session-count": if include_valid { 12 } else { 10 },
            })
        );
        if include_valid {
            let expected = json!([{
                "result-type": "certificate-expired",
                "sending-mta-ip": "0.0.0.0",
                "receiving-mx-hostname": "mxé.remote.test",
                "receiving-ip": "",
                "failed-session-count": 2,
                "additional-information": reason,
            }]);
            assert_eq!(policy.get("failure-details"), Some(&expected));
        } else {
            assert!(policy.get("failure-details").is_none());
        }
    }
}

#[tokio::test]
async fn tls_rpt_worker_rejects_a_shared_fence_for_mixed_evidence() {
    setjoin_tls::install_default_provider();
    for legacy_first in [true, false] {
        let mut store = tls_rpt_store("partner.example");
        let rows = store.rows.get_mut("partner.example").unwrap();
        rows[0].result.legacy = legacy_first;
        let mut other = rows[0].clone();
        other.result.legacy = !legacy_first;
        rows.push(other);
        let runner =
            TlsRptRunner::with_client(store, "mx.self.test".into(), reqwest::Client::new(), true);
        runner.tick().await;
        assert!(runner.store().attempts.lock().unwrap().is_empty());
        assert!(runner.store().enqueued.lock().unwrap().is_empty());
        assert!(runner.store().deleted.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn tls_rpt_worker_partitions_totals_by_evaluated_policy() {
    use serde_json::{json, Value};
    use std::io::Read;

    setjoin_tls::install_default_provider();
    let mut store = tls_rpt_store("partner.example");
    let rows = store.rows.get_mut("partner.example").unwrap();
    rows[0].result.legacy = false;
    let mut sts = rows[0].clone();
    sts.result.policy = TlsRptPolicy {
        policy_type: "sts".into(),
        policy_string: vec!["version: STSv1".into(), "mode: enforce".into()],
        mx_host: vec!["mx.partner.example".into()],
    };
    sts.session_count = 2;
    rows.extend([sts.clone(), sts]);
    let runner =
        TlsRptRunner::with_client(store, "mx.self.test".into(), reqwest::Client::new(), true);
    runner.tick().await;
    let queued = runner.store().enqueued.lock().unwrap();
    assert_eq!(queued.len(), 1);
    let mail = mailparse::parse_mail(queued[0].raw.as_bytes()).unwrap();
    let compressed = mail.subparts[1].get_body_raw().unwrap();
    let mut data = Vec::new();
    flate2::read::GzDecoder::new(compressed.as_slice())
        .read_to_end(&mut data)
        .unwrap();
    let summary = setjoin_mail_security::tlsrpt_report_parser::parse_report(&data).unwrap();
    assert_eq!((summary.policy_count, summary.successful_sessions), (2, 7));
    let report: Value = serde_json::from_slice(&data).unwrap();
    let policies = &report["policies"];
    assert_eq!(policies[0]["policy"]["policy-type"], "no-policy-found");
    assert_eq!(policies[0]["summary"]["total-successful-session-count"], 3);
    assert_eq!(
        policies[1]["policy"],
        json!({
            "policy-type": "sts",
            "policy-domain": "partner.example",
            "policy-string": ["version: STSv1", "mode: enforce"],
            "mx-host": ["mx.partner.example"],
        })
    );
    assert_eq!(policies[1]["summary"]["total-successful-session-count"], 4);
}

#[tokio::test]
async fn tls_rpt_worker_preserves_persisted_policy_types_without_inventing_policy_lines() {
    use serde_json::{json, Value};

    setjoin_tls::install_default_provider();
    let mut store = tls_rpt_store("partner.example");
    let rows = store.rows.get_mut("partner.example").unwrap();
    for kind in ["sts", "tlsa"] {
        let mut row = rows[0].clone();
        row.result.policy.policy_type = kind.into();
        rows.push(row);
    }
    let runner =
        TlsRptRunner::with_client(store, "mx.self.test".into(), reqwest::Client::new(), true);
    runner.tick().await;
    let queued = runner.store().enqueued.lock().unwrap();
    assert_eq!(queued.len(), 1);
    let mail = mailparse::parse_mail(queued[0].raw.as_bytes()).unwrap();
    let compressed = mail.subparts[1].get_body_raw().unwrap();
    let report: Value =
        serde_json::from_reader(flate2::read::GzDecoder::new(compressed.as_slice())).unwrap();
    let policies = report["policies"].as_array().unwrap();
    assert_eq!(policies.len(), 3);
    for (entry, kind) in policies.iter().zip(["no-policy-found", "sts", "tlsa"]) {
        assert_eq!(
            entry["policy"],
            json!({
                "policy-type": kind,
                "policy-domain": "partner.example",
                "policy-string": [],
                "mx-host": [],
            })
        );
        assert_eq!(entry["summary"]["total-successful-session-count"], 3);
        assert!(entry.get("failure-details").is_none());
    }
}

#[tokio::test]
async fn tls_rpt_worker_retains_missing_or_stale_snapshots_and_invalid_evidence() {
    setjoin_tls::install_default_provider();
    let client = reqwest::Client::new();
    for fence in [vec![], vec![1], vec![2]] {
        let mut store = tls_rpt_store("partner.example");
        store.domains[0].1.push_str(",mailto:other@partner.example");
        store.fence = fence.clone();
        if fence == [1] {
            let rows = store.rows.get_mut("partner.example").unwrap();
            let mut invalid = rows[0].clone();
            invalid.result.policy.policy_type = "sts".into();
            invalid.result.policy.policy_string.push(" ".into());
            rows.push(invalid);
        }
        let runner = TlsRptRunner::with_client(store, "mx.self.test".into(), client.clone(), true);
        runner.tick().await;
        let attempts = runner.store().attempts.lock().unwrap();
        if fence == [2] {
            assert_eq!(*attempts, [fence]);
        } else {
            assert!(attempts.is_empty());
        }
        assert!(runner.store().enqueued.lock().unwrap().is_empty());
        assert!(runner.store().deleted.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn tls_rpt_worker_enqueues_mailto_report_and_deletes_sessions() {
    let store = tls_rpt_store("partner.example");
    setjoin_tls::install_default_provider();
    let runner =
        TlsRptRunner::with_client(store, "mx.self.test".into(), reqwest::Client::new(), true);
    runner.tick().await;
    assert_eq!(
        *runner.store().session_reads.lock().unwrap(),
        ["partner.example"]
    );
    assert_report(
        &runner.store().enqueued.lock().unwrap(),
        "tls-rpt@mx.self.test",
        "tlsrpt@partner.example",
    );
    assert_eq!(runner.store().deleted.lock().unwrap().len(), 1);
}

struct MockSpamStore {
    models: Mutex<HashMap<i64, SpamModelRecord>>,
    raw_refs: HashMap<(i64, i64), String>,
}
impl SpamTrainerStore for MockSpamStore {
    fn load_model(&self, user: i64) -> BoxFuture<'_, Result<Option<SpamModelRecord>, String>> {
        let record = self
            .models
            .lock()
            .unwrap()
            .get(&user)
            .cloned()
            .unwrap_or_else(|| SpamModelRecord {
                bytes: Vec::new(),
                disabled: false,
            });
        let out = if record.disabled { None } else { Some(record) };
        Box::pin(async { Ok(out) })
    }
    fn save_model<'a>(
        &'a self,
        user: i64,
        bytes: &'a [u8],
        _expect: &'a [u8],
        _trained: i32,
    ) -> BoxFuture<'a, Result<bool, String>> {
        self.models.lock().unwrap().insert(
            user,
            SpamModelRecord {
                bytes: bytes.to_vec(),
                disabled: false,
            },
        );
        Box::pin(async { Ok(true) })
    }
    fn message_raw_ref(&self, user: i64, message: i64) -> BoxFuture<'_, Result<String, String>> {
        let out = self
            .raw_refs
            .get(&(user, message))
            .cloned()
            .ok_or_else(|| "message not owned by training user".to_owned());
        Box::pin(async { out })
    }
}

struct EmptyObjectStore;
impl SpamTrainerObjectStore for EmptyObjectStore {
    fn fetch_blob(&self, _raw_ref: &str) -> BoxFuture<'_, Result<Vec<u8>, String>> {
        Box::pin(async { Err("unexpected blob fetch".into()) })
    }
}

#[tokio::test]
async fn spam_training_requires_an_explicit_label_and_named_fields() {
    let store = MockSpamStore {
        models: Mutex::new(HashMap::new()),
        raw_refs: HashMap::from([((7, 101), "Subject: Sample\r\n\r\nBody".into())]),
    };
    let mut runner = SpamTrainerRunner::new(store, Some(EmptyObjectStore));
    for payload in [r#"{"user_id":7,"message_id":101}"#, "[7,101,false]"] {
        runner.on_notification(payload);
        runner.tick().await;
        assert!(runner.store().models.lock().unwrap().is_empty());
    }
    runner.on_notification(r#"{"user_id":7,"message_id":101,"is_spam":false}"#);
    runner.tick().await;
    assert!(runner.store().models.lock().unwrap().contains_key(&7));
}

#[tokio::test]
async fn spam_training_cancels_opposite_labels_only_for_the_same_user() {
    let store = MockSpamStore {
        models: Mutex::new(HashMap::new()),
        raw_refs: HashMap::from([((7, 101), "Subject: Sample\r\n\r\nBody".into())]),
    };
    let mut runner = SpamTrainerRunner::new(store, Some(EmptyObjectStore));
    let event = |user_id, is_spam| SpamTrainItem {
        user_id,
        message_id: 101,
        is_spam,
    };
    runner.train(vec![event(7, true), event(7, false)]).await;
    assert!(runner.store().models.lock().unwrap().is_empty());
    runner.train(vec![event(7, true), event(8, false)]).await;
    let models = runner.store().models.lock().unwrap();
    assert!(models.contains_key(&7));
    assert!(!models.contains_key(&8));
}

#[tokio::test]
async fn spam_trainer_worker_trains_inline_samples_and_persists_model() {
    let mut raw_refs = HashMap::new();
    raw_refs.insert(
        (7, 101),
        "Subject: Win prize now\r\n\r\nClick here for free money".into(),
    );
    raw_refs.insert(
        (7, 102),
        "Subject: Weekly standup notes\r\n\r\nAgenda for tomorrow morning".into(),
    );
    let store = MockSpamStore {
        models: Mutex::new(HashMap::new()),
        raw_refs,
    };
    let mut runner = SpamTrainerRunner::new(store, Some(EmptyObjectStore));
    runner
        .train(vec![
            SpamTrainItem {
                user_id: 7,
                message_id: 101,
                is_spam: true,
            },
            SpamTrainItem {
                user_id: 7,
                message_id: 102,
                is_spam: false,
            },
        ])
        .await;
    let saved = runner
        .store()
        .models
        .lock()
        .unwrap()
        .get(&7)
        .cloned()
        .unwrap();
    assert!(!saved.bytes.is_empty());
}

#[tokio::test]
async fn smime_trust_controller_fails_closed_across_disconnect_and_reconnect() {
    let cache = Arc::new(TrustCache::default());
    let ctl = SmimeTrustController::new(cache.clone());
    assert!(!ctl.listening());
    let _ = cache.pool_with(1, async { vec![] }).await;
    assert_eq!(cache.cached_domains(), 0);
    ctl.on_connected();
    assert!(ctl.listening());
    let _ = cache.pool_with(1, async { vec![] }).await;
    assert_eq!(cache.cached_domains(), 1);
    ctl.on_notification();
    assert_eq!(cache.cached_domains(), 0);
    let _ = cache.pool_with(1, async { vec![] }).await;
    assert_eq!(cache.cached_domains(), 1);
    ctl.on_disconnected();
    assert!(!ctl.listening());
    assert_eq!(cache.cached_domains(), 0);
    ctl.on_connected();
    assert!(ctl.listening());
    let _ = cache.pool_with(1, async { vec![] }).await;
    assert_eq!(cache.cached_domains(), 1);
    ctl.on_disconnected();
    assert_eq!(cache.cached_domains(), 0);
}

#[tokio::test]
async fn tls_report_keeps_rows_when_size_cap_and_queue_refuse_delivery() {
    let mut store = tls_rpt_store("partner.example");
    store.queue_full = true;
    store.domains[0].1 =
        "mailto:bad address,mailto:first@partner.example!8,mailto:second@partner.example".into();
    setjoin_tls::install_default_provider();
    let runner =
        TlsRptRunner::with_client(store, "mx.self.test".into(), reqwest::Client::new(), true);
    runner.tick().await;
    assert_eq!(*runner.store().attempts.lock().unwrap(), [vec![1]]);
    assert!(runner.store().enqueued.lock().unwrap().is_empty());
    assert!(runner.store().deleted.lock().unwrap().is_empty());
}

#[tokio::test]
async fn spam_training_skips_foreign_messages_failed_fetches_and_disabled_models() {
    let store = MockSpamStore {
        models: Mutex::new(HashMap::from([(
            3,
            SpamModelRecord {
                bytes: vec![],
                disabled: true,
            },
        )])),
        raw_refs: HashMap::from([
            ((2, 101), "Subject: Foreign message\r\n\r\nBody".into()),
            ((3, 102), "Subject: Disabled model\r\n\r\nBody".into()),
            ((1, 103), "missing-object".into()),
        ]),
    };
    let mut runner = SpamTrainerRunner::new(store, Some(EmptyObjectStore));
    runner
        .train(vec![
            SpamTrainItem {
                user_id: 1,
                message_id: 101,
                is_spam: true,
            },
            SpamTrainItem {
                user_id: 3,
                message_id: 102,
                is_spam: true,
            },
            SpamTrainItem {
                user_id: 1,
                message_id: 103,
                is_spam: false,
            },
        ])
        .await;
    let models = runner.store().models.lock().unwrap();
    assert_eq!(models.len(), 1);
    assert!(models.get(&3).unwrap().disabled);
}

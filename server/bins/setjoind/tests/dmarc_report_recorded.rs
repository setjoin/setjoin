//! Frozen-Go seed-plus-one-tick oracle for the `dmarc-report` worker (#324). Recording runs
//! one `sendReports` pass of Go's real worker (overlay test) in the CI image; replay seeds the
//! same rows and runs ONE tick of the Rust worker. No Go process during replay.
use crate::drain_oracle;
use drain_oracle::{BoxError, GoTick};
use serde_json::{json, Value};
use setjoin_conformance::harness::Db;
use setjoin_worker_adapters::dmarc_report::DmarcReport;
use setjoin_pg::WorkerPool;

const HOST: &str = "mx.dmarc5-oracle.test";
const SUFFIX: &str = "dmarc5-oracle.test";
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// `(domain, report_uri, begin, end, total, none, pass, fail, temperror, permerror, policy, created)`
struct Row(
    &'static str,
    &'static str,
    &'static str,
    &'static str,
    i32,
    [i32; 5],
    Option<&'static str>,
    &'static str,
);
const OLD: &str = "2 hours";
const NEW: &str = "10 minutes";
const D1: (&str, &str) = ("2026-10-01T00:00:00Z", "2026-10-02T00:00:00Z");
const D2: (&str, &str) = ("2026-10-02T00:00:00Z", "2026-10-03T00:00:00Z");

fn seeds(case: &str) -> Vec<Row> {
    let rua = "mailto:rua@reports.test";
    match case {
        "mailto-basic" => vec![
            Row(
                "one",
                rua,
                D1.0,
                D1.1,
                4,
                [1, 3, 0, 0, 0],
                Some("one.dmarc5-oracle.test"),
                OLD,
            ),
            Row(
                "one",
                rua,
                D2.0,
                D2.1,
                5,
                [0, 4, 0, 1, 0],
                Some("one.dmarc5-oracle.test"),
                OLD,
            ),
        ],
        "failures-fail" => vec![Row(
            "two",
            rua,
            D1.0,
            D1.1,
            7,
            [0, 3, 3, 1, 0],
            Some("Org & <Co> \"q\" 'a'"),
            OLD,
        )],
        "rua-forms" => vec![
            Row(
                "size",
                "mailto:a@x.test!10m",
                D1.0,
                D1.1,
                2,
                [0, 2, 0, 0, 0],
                None,
                OLD,
            ),
            Row(
                "list",
                "https://x.test/r,mailto:b@x.test,mailto:c@x.test",
                D1.0,
                D1.1,
                3,
                [0, 3, 0, 0, 0],
                None,
                OLD,
            ),
            Row(
                "https",
                "https://only.test/r",
                D1.0,
                D1.1,
                1,
                [0, 1, 0, 0, 0],
                None,
                OLD,
            ),
            Row(
                "space",
                " mailto:d@x.test ",
                D1.0,
                D1.1,
                1,
                [0, 1, 0, 0, 0],
                None,
                OLD,
            ),
            Row("empty", "", D1.0, D1.1, 1, [0, 1, 0, 0, 0], None, OLD),
        ],
        "recent-and-zero" => vec![
            Row("fresh", rua, D1.0, D1.1, 3, [0, 3, 0, 0, 0], None, NEW),
            Row("zero", rua, D1.0, D1.1, 0, [0, 0, 0, 0, 0], None, OLD),
        ],
        "two-uris" => vec![
            Row(
                "twice",
                "mailto:first@x.test",
                D1.0,
                D1.1,
                2,
                [0, 2, 0, 0, 0],
                None,
                OLD,
            ),
            Row(
                "twice",
                "mailto:second@x.test",
                D2.0,
                D2.1,
                2,
                [0, 2, 0, 0, 0],
                None,
                OLD,
            ),
        ],
        "null-policy" => vec![Row("plain", rua, D1.0, D1.1, 2, [0, 2, 0, 0, 0], None, OLD)],
        "mixed-age" => vec![
            Row("mixed", rua, D1.0, D1.1, 2, [0, 2, 0, 0, 0], None, OLD),
            Row("mixed", rua, D2.0, D2.1, 2, [0, 0, 2, 0, 0], None, NEW),
        ],
        "empty" => vec![],
        other => panic!("unknown case {other}"),
    }
}

/// Digit runs of ten or more (unix seconds and nanoseconds) become `<n>`.
fn digits(line: &str) -> String {
    let mut out = String::new();
    let mut run = String::new();
    for c in line.chars().chain(std::iter::once('\0')) {
        if c.is_ascii_digit() {
            run.push(c);
            continue;
        }
        out.push_str(&if run.len() >= 10 {
            "<n>".to_owned()
        } else {
            run.clone()
        });
        run.clear();
        if c != '\0' {
            out.push(c);
        }
    }
    out
}

/// Run-specific times and counters are replaced; gzip+base64 attachments are
/// decoded and decompressed to verify valid RFC 1952 gzip before normalizing
/// `<report_id>` timestamps (#245).
fn tidy(raw: &str) -> String {
    use base64::Engine as _;
    use flate2::read::GzDecoder;
    use std::io::Read;

    let marker = "Content-Transfer-Encoding: base64\r\n\r\n";
    let decoded_raw = if let Some(pos) = raw.find(marker) {
        let body_start = pos + marker.len();
        if let Some(rel_end) = raw[body_start..].find("\r\n--dmarc-") {
            let body_end = body_start + rel_end;
            let b64: String = raw[body_start..body_end]
                .chars()
                .filter(|c| !c.is_whitespace())
                .collect();
            let gz = base64::engine::general_purpose::STANDARD
                .decode(&b64)
                .expect("DMARC attachment must be valid base64");
            let mut xml = String::new();
            GzDecoder::new(&gz[..])
                .read_to_string(&mut xml)
                .expect("DMARC attachment must be valid gzip");
            format!(
                "{}[gzip+base64 verified]\r\n{}{}",
                &raw[..body_start],
                xml,
                &raw[body_end..]
            )
        } else {
            raw.to_owned()
        }
    } else {
        raw.to_owned()
    };

    decoded_raw
        .split('\n')
        .map(|line| {
            if line.starts_with("Date: ") {
                "Date: <date>\r".to_owned()
            } else if line.contains("Message-ID:")
                || line.contains("report_id")
                || line.contains("boundary=")
                || line.starts_with("--dmarc-")
            {
                digits(line)
            } else {
                line.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

async fn case(name: &str, omit_tick: bool) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case(name) else {
        return Ok(());
    };
    let owner = db.connect().await?;
    // Go sweeps every row of the table: move foreign rows aside, put them back after.
    let stash: Vec<String> = owner
        .query("SELECT to_jsonb(r)::text FROM dmarc_reports r", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .batch_execute(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM dmarc_reports; COMMIT;",
        )
        .await?;
    let result = async {
        for Row(domain, uri, begin, end, total, c, policy, age) in seeds(name) {
            let domain = format!("{domain}.{SUFFIX}");
            owner
                .execute(
                    &format!("INSERT INTO dmarc_reports (domain, report_uri, begin_time, end_time, total_count, count_none, count_pass, count_fail, count_temperror, count_permperror, policy_domain, created_at) \
                     VALUES ($1,$2,$3::text::timestamptz,$4::text::timestamptz,$5,$6,$7,$8,$9,$10,$11,now() - interval '{age}')"),
                    &[&domain, &uri, &begin, &end, &total, &c[0], &c[1], &c[2], &c[3], &c[4], &policy],
                )
                .await?;
        }
        let recording = std::env::var_os("GOFREE_RECORD_DRAIN").is_some() && !omit_tick;
        if recording {
            GoTick {
                package: "internal/smtp",
                overlay: "dmarc_report_tick_test.go.txt",
                test: "TestGoFreeDMARCReportTick",
                file: "gofree_dmarc_report_tick_test.go",
                env: vec![
                    ("GOFREE_DRAIN_DSN".into(), db.dsn.clone()),
                    ("GOFREE_DMARC_HOSTNAME".into(), HOST.into()),
                ],
                docker: vec![],
            }
            .run()?;
        } else if !omit_tick {
            DmarcReport::new(WorkerPool::from_dsn(&db.dsn, 2)?, HOST.into()).tick().await;
        }
        let queued: Vec<Value> = owner
            .query(
                "SELECT jsonb_build_array(message_id, from_addr, rcpt_addrs, status, raw_ref, attempt_count)::text FROM outbound_queue WHERE from_addr = 'dmarc-reports@mx.dmarc5-oracle.test' ORDER BY id",
                &[],
            )
            .await?
            .iter()
            .map(|r| {
                let mut v: Value = serde_json::from_str(&r.get::<_, String>(0)).unwrap();
                let id = digits(v[0].as_str().unwrap());
                v[0] = json!(id);
                let raw = tidy(v[4].as_str().unwrap());
                v[4] = json!(raw);
                v
            })
            .collect();
        let remaining: Vec<Value> = owner
            .query(
                "SELECT jsonb_build_array(domain, report_uri, total_count, count_none, count_pass, count_fail, count_temperror, count_permperror, policy_domain)::text FROM dmarc_reports ORDER BY domain, report_uri, begin_time",
                &[],
            )
            .await?
            .iter()
            .map(|r| serde_json::from_str(&r.get::<_, String>(0)).unwrap())
            .collect();
        drain_oracle::settle(
            &format!("dmarc-report-{name}"),
            json!({"queued":queued,"remaining":remaining}),
            recording,
        )
    }
    .await;
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM dmarc_reports; DELETE FROM outbound_queue WHERE from_addr = 'dmarc-reports@mx.dmarc5-oracle.test'; COMMIT;")
        .await?;
    for row in &stash {
        owner
            .execute("INSERT INTO dmarc_reports SELECT * FROM jsonb_populate_record(NULL::dmarc_reports, $1::text::jsonb)", &[row])
            .await?;
    }
    result
}

macro_rules! cases {
    ($($fn:ident = $name:literal;)*) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $fn() -> Result<(), BoxError> {
            case($name, false).await
        }
    )*};
}
cases! {
    mailto_basic_tick = "mailto-basic";
    failures_fail_tick = "failures-fail";
    rua_forms_tick = "rua-forms";
    recent_and_zero_tick = "recent-and-zero";
    two_uris_tick = "two-uris";
    null_policy_tick = "null-policy";
    mixed_age_tick = "mixed-age";
    empty_tick = "empty";
}

/// A worker that never ticks must fail the recorded observation.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn planted_no_tick_mutant_fails_the_golden() -> Result<(), BoxError> {
    if std::env::var_os("GOFREE_RECORD_DRAIN").is_some() {
        return Ok(());
    }
    if Db::for_case("dmarc-report-mutant").is_none() {
        return Ok(());
    }
    match case("failures-fail", true).await {
        Err(_) => {
            eprintln!("MUTANT-REJECTED: dmarc-report :: no-tick");
            Ok(())
        }
        Ok(()) => Err("planted no-tick mutant survived".into()),
    }
}

/// Regression for #245: verifies that `dmarc-report` resolves real `source_ip` from
/// `message_trace`, splits passing vs failing messages into accurate per-outcome
/// `<record>` blocks with per-row `spf`/`dkim` results, picks org name deterministically
/// (`ORDER BY end_time DESC, id DESC`), and base64+gzip encodes the XML attachment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dmarc_report_resolves_real_source_ip_and_splits_outcomes() -> Result<(), BoxError> {
    use base64::Engine as _;
    use flate2::read::GzDecoder;
    use std::io::Read;

    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("dmarc-report-real-source-ip") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let stash: Vec<String> = owner
        .query("SELECT to_jsonb(r)::text FROM dmarc_reports r", &[])
        .await?
        .iter()
        .map(|r| r.get(0))
        .collect();
    owner
        .batch_execute(
            "BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM dmarc_reports; COMMIT;",
        )
        .await?;
    let domain = format!("realip.{SUFFIX}");
    let trace_msg_id = format!("<trace-realip-{}@test>", std::process::id());
    let result = async {
        owner
            .execute(
                "INSERT INTO dmarc_reports \
                 (domain, report_uri, begin_time, end_time, total_count, count_none, count_pass, count_fail, \
                  count_temperror, count_permperror, policy_domain, policy_pct, spf_pass_count, dkim_pass_count, created_at) \
                 VALUES \
                 ($1, 'mailto:rua@realip.test', '2026-10-01T00:00:00Z'::timestamptz, '2026-10-02T00:00:00Z'::timestamptz, \
                  5, 0, 3, 2, 0, 0, 'older-org.test', 50, 3, 0, now() - interval '3 hours'), \
                 ($1, 'mailto:rua@realip.test', '2026-10-02T00:00:00Z'::timestamptz, '2026-10-03T00:00:00Z'::timestamptz, \
                  2, 0, 2, 0, 0, 0, 'latest-org.test', 100, 2, 2, now() - interval '2 hours')",
                &[&domain],
            )
            .await?;
        owner
            .execute(
                "INSERT INTO message_trace (message_id, event, from_addr, rcpt_addr, remote_host, details, occurred_at) \
                 VALUES ($1, 'received', $2, 'rcpt@local.test', '203.0.113.99', '{\"source_ip\":\"203.0.113.99\"}'::jsonb, '2026-10-01T12:00:00Z'::timestamptz)",
                &[&trace_msg_id, &format!("sender@{domain}")],
            )
            .await?;
        DmarcReport::new(WorkerPool::from_dsn(&db.dsn, 2)?, HOST.into())
            .tick()
            .await;
        let raw: String = owner
            .query_one(
                "SELECT raw_ref FROM outbound_queue WHERE from_addr = 'dmarc-reports@mx.dmarc5-oracle.test' AND rcpt_addrs = ARRAY['rua@realip.test'] ORDER BY id DESC LIMIT 1",
                &[],
            )
            .await?
            .get(0);
        assert!(raw.contains("Content-Disposition: attachment; filename=dmarc.xml.gz\r\n"));
        assert!(!raw.contains("<feedback>"));
        let marker = "Content-Transfer-Encoding: base64\r\n\r\n";
        let start = raw.find(marker).ok_or("missing base64 marker")? + marker.len();
        let end = raw[start..]
            .find("\r\n--dmarc-")
            .ok_or("missing closing boundary")?
            + start;
        let b64: String = raw[start..end]
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect();
        let gz = base64::engine::general_purpose::STANDARD.decode(&b64)?;
        let mut xml = String::new();
        GzDecoder::new(&gz[..]).read_to_string(&mut xml)?;
        assert!(
            xml.contains("<org_name>latest-org.test</org_name>"),
            "expected deterministic latest org_name, got: {xml}"
        );
        assert!(
            xml.contains("<source_ip>203.0.113.99</source_ip>"),
            "expected resolved source_ip 203.0.113.99, got: {xml}"
        );
        // First row had 3 pass (spf pass, dkim fail) and 2 fail — must NOT collapse all 5 to fail.
        assert!(
            xml.contains("<count>3</count>")
                && xml.contains("<dkim>fail</dkim>")
                && xml.contains("<spf>pass</spf>"),
            "expected accurate per-row spf/dkim evaluation, got: {xml}"
        );
        assert!(
            xml.contains("<count>2</count>"),
            "expected separate fail/pass records, got: {xml}"
        );
        Ok::<_, BoxError>(())
    }
    .await;
    owner
        .execute(
            "DELETE FROM message_trace WHERE message_id = $1",
            &[&trace_msg_id],
        )
        .await?;
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica; DELETE FROM dmarc_reports; DELETE FROM outbound_queue WHERE from_addr = 'dmarc-reports@mx.dmarc5-oracle.test'; COMMIT;")
        .await?;
    for row in &stash {
        owner
            .execute("INSERT INTO dmarc_reports SELECT * FROM jsonb_populate_record(NULL::dmarc_reports, $1::text::jsonb)", &[row])
            .await?;
    }
    result
}

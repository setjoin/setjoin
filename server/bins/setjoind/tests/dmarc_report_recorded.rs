//! Decode each queued message and check its aggregate against the exact
//! domain rows admitted by the report worker.
use crate::common::BoxError;
use serde::Deserialize;
use setjoin_conformance::harness::Db;
use setjoin_pg::WorkerPool;
use setjoin_worker_adapters::dmarc_report::DmarcReport;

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
        "mailto-basic" | "settlement-faults" => vec![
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
            Some("dmarc5-oracle.test"),
            OLD,
        )],
        "invalid-policy-domain" => vec![Row(
            "invalid",
            rua,
            D1.0,
            D1.1,
            1,
            [0, 0, 1, 0, 0],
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
        "two-uris" | "same-mailbox" => vec![
            Row(
                "twice",
                "mailto:first@x.test",
                D1.0,
                D1.1,
                2,
                [0, 2, 0, 0, 0],
                Some("first-policy.test"),
                OLD,
            ),
            Row(
                "twice",
                if case == "same-mailbox" {
                    "mailto:first@x.test!10m"
                } else {
                    "mailto:second@x.test"
                },
                D2.0,
                D2.1,
                7,
                [0, 0, 6, 1, 0],
                Some("second-policy.test"),
                OLD,
            ),
        ],
        "other-uris" => vec![
            Row("other", rua, D1.0, D1.1, 2, [0, 2, 0, 0, 0], None, OLD),
            Row(
                "other",
                "mailto:recent@x.test",
                D2.0,
                D2.1,
                3,
                [0, 0, 3, 0, 0],
                Some("recent.test"),
                NEW,
            ),
            Row(
                "other",
                "mailto:broken",
                "2026-10-03T00:00:00Z",
                "2026-10-04T00:00:00Z",
                4,
                [0, 0, 4, 0, 0],
                Some("invalid.test"),
                OLD,
            ),
            Row(
                "other",
                "mailto:rua@reports.test!1",
                "2026-10-04T00:00:00Z",
                "2026-10-05T00:00:00Z",
                5,
                [0, 0, 5, 0, 0],
                Some("tiny.test"),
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Feedback {
    version: u8,
    report_metadata: Metadata,
    policy_published: Policy,
    record: Vec<Record>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Metadata {
    org_name: String,
    email: String,
    report_id: String,
    date_range: Range,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Range {
    begin: i64,
    end: i64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    domain: String,
    adkim: String,
    aspf: String,
    p: String,
    sp: Option<String>,
    pct: u8,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    row: ReportRow,
    identifiers: Identifiers,
    auth_results: Results,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Identifiers {
    header_from: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportRow {
    source_ip: String,
    count: i32,
    policy_evaluated: Evaluation,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Evaluation {
    disposition: String,
    dkim: String,
    spf: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Results {
    dkim: Auth,
    spf: Auth,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Auth {
    domain: String,
    result: String,
}

#[test]
fn published_policy_allows_optional_sp_and_rejects_unknown_fields() -> Result<(), BoxError> {
    let decode = |extra: &str| {
        quick_xml::de::from_str::<Policy>(&format!(
            "<policy_published><domain>example.test</domain><adkim>r</adkim><aspf>r</aspf>\
             <p>reject</p>{extra}<pct>100</pct></policy_published>"
        ))
    };
    assert_eq!(decode("")?.sp, None);
    assert_eq!(decode("<sp>none</sp>")?.sp.as_deref(), Some("none"));
    assert!(decode("<unexpected>none</unexpected>").is_err());
    Ok(())
}

fn check_report(
    queued: &tokio_postgres::Row,
    domain: &str,
    recipient: &str,
    source: &[&Row],
    since: i64,
) -> Result<(i64, String), BoxError> {
    use mailparse::MailHeaderMap;
    use std::io::Read;
    let from = format!("dmarc-reports@{HOST}");
    let id = queued.get::<_, &str>(0);
    assert_eq!(queued.get::<_, &str>(1), from);
    assert_eq!(queued.get::<_, Vec<String>>(2), [recipient]);
    assert_eq!(queued.get::<_, &str>(3), "pending");
    assert_eq!(queued.get::<_, i32>(5), 0);
    let raw = queued.get::<_, &str>(4);
    assert!(raw.ends_with("--\r\n"));
    assert!(!raw.contains("<feedback>"));
    let mail = mailparse::parse_mail(raw.as_bytes())?;
    let header = |name: &str| mail.headers.get_first_value(name).unwrap();
    assert_eq!(mail.headers.len(), 7);
    assert_eq!(header("From"), format!("DMARC Reporter <{from}>"));
    assert_eq!(header("To"), recipient);
    assert_eq!(
        header("Subject"),
        format!("Report Domain: {domain} Submitter: {HOST}")
    );
    assert_eq!(header("Message-ID"), id);
    assert_eq!(header("MIME-Version"), "1.0");
    assert_eq!(mail.ctype.mimetype, "multipart/mixed");
    let seconds = mailparse::dateparse(&header("Date"))?;
    assert!((since..=jiff::Timestamp::now().as_second()).contains(&seconds));
    let boundary = &mail.ctype.params["boundary"];
    let nanos = boundary
        .strip_prefix("dmarc-")
        .ok_or("wrong MIME boundary")?
        .parse::<i64>()?;
    assert_eq!(nanos / 1_000_000_000, seconds);
    assert_eq!(raw.matches(&format!("--{boundary}")).count(), 3);
    assert_eq!(mail.subparts.len(), 2);
    let text = &mail.subparts[0];
    assert_eq!(text.ctype.mimetype, "text/plain");
    assert_eq!(text.ctype.params["charset"], "utf-8");
    assert_eq!(
        text.get_body()?.trim_end(),
        format!("This is a DMARC aggregate report for {domain}.")
    );
    let attachment = &mail.subparts[1];
    assert_eq!(attachment.ctype.mimetype, "application/gzip");
    assert_eq!(
        attachment
            .headers
            .get_first_value("Content-Disposition")
            .as_deref(),
        Some("attachment; filename=dmarc.xml.gz")
    );
    assert_eq!(
        attachment
            .headers
            .get_first_value("Content-Transfer-Encoding")
            .as_deref(),
        Some("base64")
    );
    let bytes = attachment.get_body_raw()?;
    let mut xml = String::new();
    flate2::read::GzDecoder::new(bytes.as_slice()).read_to_string(&mut xml)?;
    assert!(xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<feedback>"));
    let feedback: Feedback = quick_xml::de::from_str(&xml)?;
    assert_eq!(feedback.version, 1);
    let org = source.last().unwrap().6.unwrap_or(domain);
    let meta = feedback.report_metadata;
    assert_eq!(meta.org_name, org);
    assert_eq!(meta.email, from);
    let epoch = |v: &str| v.parse::<jiff::Timestamp>().unwrap().as_second();
    assert_eq!(
        meta.date_range.begin,
        source.iter().map(|r| epoch(r.2)).min().unwrap()
    );
    assert_eq!(
        meta.date_range.end,
        source.iter().map(|r| epoch(r.3)).max().unwrap()
    );
    let policy = feedback.policy_published;
    assert_eq!(policy.domain, org);
    assert_eq!(policy.adkim, "r");
    assert_eq!(policy.aspf, "r");
    assert_eq!(policy.p, "none");
    assert_eq!(policy.sp.as_deref(), Some("none"));
    assert_eq!(policy.pct, 100);
    let mut records = feedback.record.iter();
    for row in source {
        let [none, pass, fail, temp, perm] = row.5;
        assert_eq!(none + pass + fail + temp + perm, row.4);
        for (outcome, count) in [
            ("pass", pass),
            ("fail", fail),
            ("none", none),
            ("temperror", temp),
            ("permerror", perm),
        ] {
            if count == 0 {
                continue;
            }
            let record = records.next().ok_or("missing DMARC outcome")?;
            assert_eq!(record.identifiers.header_from, domain);
            assert_eq!(record.row.count, count);
            assert_eq!(record.row.source_ip, "0.0.0.0");
            let evaluated = &record.row.policy_evaluated;
            assert_eq!(evaluated.disposition, "none");
            let verdict = if outcome == "pass" { "pass" } else { "fail" };
            assert_eq!(evaluated.spf, verdict);
            assert_eq!(evaluated.dkim, verdict);
            for auth in [&record.auth_results.spf, &record.auth_results.dkim] {
                assert_eq!(auth.domain, org);
                assert_eq!(auth.result, outcome);
            }
        }
    }
    assert!(records.next().is_none(), "unexpected outcome");
    Ok((seconds, meta.report_id))
}

async fn observed_rows(owner: &tokio_postgres::Client) -> Result<Vec<String>, BoxError> {
    Ok(owner
        .query(
            "SELECT to_jsonb(r)::text FROM dmarc_reports r ORDER BY id",
            &[],
        )
        .await?
        .iter()
        .map(|row| row.get(0))
        .collect())
}

async fn case(name: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case(name) else {
        return Ok(());
    };
    let owner = db.connect().await?;
    // Isolate the worker-wide sweep and restore pre-existing rows.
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
        let source = seeds(name);
        for Row(domain, uri, begin, end, total, c, policy, age) in &source {
            let domain = format!("{domain}.{SUFFIX}");
            owner
                .execute(
                    "INSERT INTO dmarc_reports (domain, report_uri, begin_time, end_time, total_count, count_none, count_pass, count_fail, count_temperror, count_permperror, policy_domain, created_at) \
                     VALUES ($1,$2,$3::text::timestamptz,$4::text::timestamptz,$5,$6,$7,$8,$9,$10,$11,now() - $12::text::interval)",
                    &[&domain, &uri, &begin, &end, &total, &c[0], &c[1], &c[2], &c[3], &c[4], &policy, &age],
                )
                .await?;
        }
        // #2126. The fixture names the exact input rows each recipient may see.
        // A recent row joins only an eligible pair with the same stored RUA.
        let targets: &[(&[usize], &str)] = match name {
            "mailto-basic" | "settlement-faults" => &[(&[0, 1], "rua@reports.test")],
            "failures-fail" => &[(&[0], "rua@reports.test")],
            "rua-forms" => &[(&[3], "d@x.test"), (&[1], "b@x.test"), (&[0], "a@x.test")],
            "two-uris" => &[(&[0], "first@x.test"), (&[1], "second@x.test")],
            "same-mailbox" => &[(&[0], "first@x.test"), (&[1], "first@x.test")],
            "other-uris" | "null-policy" => &[(&[0], "rua@reports.test")],
            "mixed-age" => &[(&[0, 1], "rua@reports.test")],
            "empty" | "recent-and-zero" | "invalid-policy-domain" => &[],
            _ => unreachable!(),
        };
        let before = observed_rows(&owner).await?;
        assert_eq!(before.len(), source.len());
        let worker = || WorkerPool::from_dsn(db.worker_dsn(), 2).map(|pool| DmarcReport::new(pool, HOST.into()));
        let sender = format!("dmarc-reports@{HOST}");
        if name == "settlement-faults" {
            // Suppress the second retirement, then the entire queue insert. Both
            // failures must restore every source row and leave no pending mail.
            for (install, remove) in [
                (
                    "CREATE TRIGGER dmarc_reject_delete BEFORE DELETE ON public.dmarc_reports
                     FOR EACH ROW WHEN (OLD.domain = 'one.dmarc5-oracle.test' AND OLD.total_count = 5)
                     EXECUTE FUNCTION public.dmarc_fixture_suppress()",
                    "DROP TRIGGER dmarc_reject_delete ON public.dmarc_reports",
                ),
                (
                    "CREATE TRIGGER dmarc_reject_insert BEFORE INSERT ON public.outbound_queue
                     FOR EACH ROW WHEN (NEW.from_addr = 'dmarc-reports@mx.dmarc5-oracle.test')
                     EXECUTE FUNCTION public.dmarc_fixture_suppress()",
                    "DROP TRIGGER dmarc_reject_insert ON public.outbound_queue",
                ),
            ] {
                owner.batch_execute(
                    "CREATE FUNCTION public.dmarc_fixture_suppress() RETURNS trigger
                     LANGUAGE plpgsql AS $$ BEGIN RETURN NULL; END $$"
                ).await?;
                owner.batch_execute(install).await?;
                worker()?.tick().await;
                owner.batch_execute(remove).await?;
                owner.batch_execute("DROP FUNCTION public.dmarc_fixture_suppress()").await?;
                assert_eq!(observed_rows(&owner).await?, before);
                assert!(owner.query(
                    "SELECT id FROM outbound_queue WHERE from_addr = $1",
                    &[&sender],
                ).await?.is_empty());
            }
        }
        let retained = before.into_iter().enumerate().filter_map(|(i, row)| {
            (!targets.iter().any(|(inputs, _)| inputs.contains(&i))).then_some(row)
        }).collect::<Vec<_>>();
        let since = jiff::Timestamp::now().as_second();
        for _ in 0..2 {
            worker()?.tick().await;
            let rows = owner.query(
                "SELECT message_id,from_addr,rcpt_addrs,status,raw_ref,attempt_count::int
                 FROM outbound_queue WHERE from_addr=$1 ORDER BY id",
                &[&sender],
            ).await?;
            assert_eq!(rows.len(), targets.len(), "report count for {name}");
            let mut identities = Vec::new();
            for (queued, (indices, recipient)) in rows.iter().zip(targets) {
                let inputs = indices.iter().map(|&i| &source[i]).collect::<Vec<_>>();
                let domain = format!("{}.{SUFFIX}", inputs[0].0);
                let (seconds, report_id) = check_report(queued, &domain, recipient, &inputs, since)?;
                identities.push((domain, seconds, queued.get::<_, &str>(0), report_id));
            }
            if name == "same-mailbox" {
                // #2126. A collector can deduplicate by either identifier.
                let [(_, date_a, mail_a, report_a), (_, date_b, mail_b, report_b)] = &identities[..] else {
                    panic!("expected two reports for the same mailbox");
                };
                assert_eq!(date_a, date_b);
                assert_ne!(mail_a, mail_b);
                assert_ne!(report_a, report_b);
            }
            for (domain, seconds, message_id, report_id) in identities {
                let token = report_id.strip_prefix(&format!("{domain}.{seconds}."))
                    .ok_or("wrong report domain or timestamp")?;
                assert_eq!(token.len(), 32);
                assert!(token.bytes().all(|b| b.is_ascii_hexdigit()));
                assert_eq!(message_id, format!("<dmarc-report-{domain}-{seconds}-{token}@{HOST}>"));
            }
            assert_eq!(observed_rows(&owner).await?, retained, "{name}: untouched rows");
        }
        Ok(())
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
            case($name).await
        }
    )*};
}
cases! {
    mailto_basic_tick = "mailto-basic";
    failures_fail_tick = "failures-fail";
    invalid_policy_domain_is_retained = "invalid-policy-domain";
    rua_forms_tick = "rua-forms";
    recent_and_zero_tick = "recent-and-zero";
    two_uris_tick = "two-uris";
    same_second_quota_variants_have_distinct_report_ids = "same-mailbox";
    recent_invalid_and_over_limit_uris_are_retained = "other-uris";
    partial_retirement_and_queue_refusal_roll_back_before_retry = "settlement-faults";
    null_policy_tick = "null-policy";
    mixed_age_tick = "mixed-age";
    empty_tick = "empty";
}

/// Real source-IP attribution and separate SPF and DKIM results.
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
        DmarcReport::new(WorkerPool::from_dsn(db.worker_dsn(), 2)?, HOST.into())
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

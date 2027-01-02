//! Real SMTP listener, scripted client and independent database checks.
use super::*;
use crate::{auth_dns::FixtureDns, pipeline::Peers};
use futures_util::FutureExt;
use setjoin_smtp::mail_auth::{Features, MailAuth};

#[path = "mail_state.rs"]
mod state;
use state::State;

#[derive(Clone, Copy, Debug)]
pub(super) struct Policy {
    pub status: Reply,
    pub uploaded: bool,
    pub score: f64,
    pub symbols: &'static [&'static str],
    pub spf: &'static str,
    pub dkim: &'static str,
    pub dmarc: &'static str,
    pub unindexed: bool,
    pub calendar: imip::Change,
    pub links: Option<links::Targets>,
    pub badge: smime::Badge,
    pub group: Option<Group>,
    pub scans: usize,
    pub cape: scanners::Cape,
    pub quarantine: Option<&'static str>,
    pub warning: Option<&'static str>,
    pub batch: Option<bool>,
    pub arc_key: Option<arc::Key>,
    pub sealed: bool,
    pub report_pct: Option<u8>,
    pub external: bool,
    pub spoof: bool,
    pub attachment_flags: &'static [(&'static str, bool, bool)],
}
pub(super) const ACCEPT: Policy = Policy {
    status: OK,
    uploaded: true,
    score: 0.,
    symbols: &[],
    spf: "none",
    dkim: "none",
    dmarc: "none",
    unindexed: false,
    calendar: imip::Change::None,
    links: None,
    badge: smime::Badge::None,
    group: None,
    scans: 0,
    cape: scanners::Cape::Disabled,
    quarantine: None,
    warning: None,
    batch: None,
    arc_key: None,
    sealed: false,
    report_pct: None,
    external: false,
    spoof: false,
    attachment_flags: &[],
};

#[derive(Default)]
pub(super) struct Envelope {
    sender: String,
    recipients: Vec<String>,
}

fn addr_from(line: &str) -> String {
    line.split_once('<')
        .unwrap()
        .1
        .split_once('>')
        .unwrap()
        .0
        .to_owned()
}

pub(super) async fn group(input: &str, plans: &[(&str, Policy)], pipeline: bool) {
    let names = plans.iter().map(|(n, _)| *n).collect::<Vec<_>>();
    for (case, (_, policy)) in cases(input, &names).iter().zip(plans) {
        run(case, *policy, pipeline).await;
    }
}

pub(super) async fn run(case: &Value, policy: Policy, pipeline: bool) {
    let _serial = SERIAL.lock().await;
    let name = case["name"].as_str().unwrap();
    eprintln!("SMTP delivery {name}");
    let db = Db::for_case("smtp-delivery").expect("test database");
    let mut owner = db.connect().await.unwrap();
    const AUTH_RESET: &str = include_str!("../../../oracle/auth-cleanup.sql");
    owner.batch_execute(AUTH_RESET).await.unwrap();
    owner.batch_execute(CLEANUP).await.unwrap();
    owner.batch_execute(SEED).await.unwrap();
    if name == warnings::CONTACT_HISTORY {
        warnings::seed_contact_history(&mut owner, case).await;
    } else if let Some(sql) = case["setup_sql"].as_str() {
        owner.batch_execute(sql).await.unwrap();
    }
    if let Some(key) = policy.arc_key {
        arc::install(&owner, key).await;
    }
    if let Some(models) = case["train_models"].as_array() {
        scoring::train(&owner, models).await;
    }
    let before = crate::smtp_receipts(&owner, "inbound").await;
    let mut expected = State::seed(&owner, &db).await;
    let peers = Peers::start(case).await;
    let blobs = Arc::new(Blobs::default());
    let audit = pipeline || case["audit"] == true;
    let mut server = setjoin_smtp::Server::new()
        .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
        .with_blob_store(blobs.clone())
        .with_delivery_features(setjoin_smtp::DeliveryFeatures {
            audit,
            ..Default::default()
        })
        .with_inbound_config(peers.config.clone());
    if let Some(flags) = case.get("mail_auth") {
        let feature = |name: &str| flags[format!("feature.{name}")] == true;
        server = server.with_mail_auth(MailAuth::new(
            Features {
                spf: feature("spf"),
                dkim: feature("dkim"),
                dmarc: feature("dmarc"),
                arc: feature("arc"),
            },
            Arc::new(FixtureDns(case["dns"].clone())),
        ));
        if pipeline {
            let flags = flags.clone();
            server = server.with_flags(Arc::new(move |key: &str| flags[key] == true));
        }
    }
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = Arc::new(server);
    let task = tokio::spawn(server.clone().serve(listener, rx));
    let result = std::panic::AssertUnwindSafe(async {
        let mut peer = Peer::connect(addr).await;
        let mut envelope = Envelope::default();
        let mut reading = false;
        let mut deliveries = 0;
        let mut quit = false;
        let mut peer_calls = scanners::start(case, policy);
        let steps = case["steps"].as_array().unwrap();
        assert_eq!(input(&steps[0]), Vec::<u8>::new());
        peer.reply(220, "mailserver ESMTP").await;
        for (index, step) in steps.iter().enumerate().skip(1) {
            let bytes = input(step);
            if quit {
                assert!(
                    bytes.is_empty() && index == steps.len() - 1,
                    "unexpected command after QUIT"
                );
                continue;
            }
            peer.send(&bytes).await;
            if reading {
                let Code(code, text) = policy.status else {
                    unreachable!()
                };
                peer.reply(code, text).await;
                let raw = unstuff(&bytes);
                let raw = if policy.sealed {
                    arc::verified(&raw, &blobs)
                } else {
                    raw
                };
                let warned = policy
                    .warning
                    .map(|reason| warnings::warned(&raw, &blobs, reason));
                let stored = warned.as_deref().unwrap_or(&raw);
                scanners::observe(&mut peer_calls, policy, stored);
                let linked = policy
                    .links
                    .map(|plan| links::verified(case, stored, &blobs, plan));
                expected.deliver(
                    linked.as_deref().unwrap_or(stored),
                    linked.as_deref().unwrap_or(&raw),
                    &envelope,
                    policy,
                    audit,
                );
                envelope = Envelope::default();
                reading = false;
                deliveries += 1;
                continue;
            }
            let commands = std::str::from_utf8(&bytes)
                .unwrap()
                .strip_suffix("\r\n")
                .unwrap();
            for line in commands.split("\r\n") {
                match line.split_whitespace().next().unwrap() {
                    "EHLO" => peer.ehlo(None).await,
                    "MAIL" => {
                        assert!(envelope.recipients.is_empty());
                        envelope.sender = addr_from(line);
                        peer.reply(250, "OK").await;
                    }
                    "RCPT" => {
                        envelope.recipients.push(addr_from(line));
                        peer.reply(250, "OK").await;
                    }
                    "DATA" => {
                        assert!(!envelope.recipients.is_empty());
                        peer.reply(354, "Start mail input; end with <CRLF>.<CRLF>")
                            .await;
                        reading = true;
                    }
                    "NOOP" => {
                        peer.reply(250, "OK").await;
                        if let Some(bytes) = step.get("bytes_received") {
                            let sql = include_str!("../../../oracle/monitor.sql");
                            let raw: String = owner.query_one(sql, &[]).await.unwrap().get(0);
                            let snapshot: Value = serde_json::from_str(&raw).unwrap();
                            assert_eq!(
                                snapshot["sessions"],
                                json!([{
                                    "remote_ip": "127.0.0.1",
                                    "state": "ehlo",
                                    "bytes_received": bytes
                                }])
                            );
                        }
                        if step["observe_batch"] == true {
                            scoring::check_batch(
                                server.spam_stats(),
                                policy.batch.unwrap(),
                                deliveries,
                                true,
                            );
                        }
                    }
                    "QUIT" => {
                        peer.reply(221, "Bye").await;
                        quit = true;
                    }
                    _ => panic!("unplanned client command for {name} step {index}"),
                }
            }
        }
        assert!(quit && !reading && deliveries > 0);
        peer.closed().await;
        expected.check(&owner, &blobs).await;
        if !policy.attachment_flags.is_empty() {
            let rows = owner
                .query(
                    "SELECT m.message_id, m.has_attachments,
                            (message_to_jmap_email(m)->'hasAttachment')::boolean
                     FROM messages m WHERE m.mailbox_id = 9348021 ORDER BY m.message_id",
                    &[],
                )
                .await
                .unwrap();
            let flags: Vec<(&str, bool, bool)> = rows
                .iter()
                .map(|row| (row.get(0), row.get(1), row.get(2)))
                .collect();
            assert_eq!(flags, policy.attachment_flags, "Message-ID, stored, JMAP");
        }
        let accepted = if matches!(policy.status, Code(250, _)) {
            deliveries as i64
        } else {
            0
        };
        assert_eq!(
            crate::smtp_receipts(&owner, "inbound").await - before,
            accepted,
            "{name}: one receipt per accepted DATA, independent of recipient count"
        );
        assert_eq!(
            peers.observed(),
            json!(peer_calls),
            "peer requests and full message bytes"
        );
        if let Some(loaded) = policy.batch {
            assert_eq!(
                steps.iter().filter(|s| s["observe_batch"] == true).count(),
                deliveries
            );
            scoring::check_batch(server.spam_stats(), loaded, deliveries, false);
        }
    })
    .catch_unwind()
    .await;
    let stopped = stop.send(true);
    let joined = task.await;
    peers.finish().await;
    if let Some(sql) = case["teardown_sql"].as_str() {
        owner.batch_execute(sql).await.unwrap();
    }
    owner.batch_execute(AUTH_RESET).await.unwrap();
    owner.batch_execute(CLEANUP).await.unwrap();
    if name == warnings::CONTACT_HISTORY {
        warnings::refresh_after_cleanup(&owner).await;
    }
    if let Err(panic) = result {
        std::panic::resume_unwind(panic);
    }
    stopped.unwrap();
    joined.unwrap().unwrap();
}

#[tokio::test]
async fn data_size_counts_original_octets_across_envelopes() {
    // RFC 5321 §§4.5.2 and 4.5.3.1.6 exclude the transparency dot from
    // the line limit. Keep CRLF and the original dots in the message size.
    let headers = concat!(
        "From: Sender <sender@remote.test>\r\nTo: Alice <alice@smtp1.test>\r\n",
        "Message-Id: <dots@remote.test>\r\nSubject: Dots\r\n",
        "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
    );
    let line = format!(".é{}", "x".repeat(995));
    assert_eq!(line.len(), 998);
    let original = format!("{headers}{line}\r\n.\r\n..end\r\n\r\n");
    let wire = format!("{headers}.{line}\r\n..\r\n...end\r\n\r\n.\r\n");
    let frame = setjoin_smtp::mail_auth::outbound_data_frame(original.as_bytes());
    assert_eq!(frame, wire.as_bytes());
    assert_eq!(unstuff(wire.as_bytes()), original.as_bytes());

    let empty = concat!(
        "From: Sender <sender@remote.test>\r\nTo: Alice <alice@smtp1.test>\r\n",
        "Message-Id: <empty@remote.test>\r\nSubject: Empty\r\n\r\n"
    );
    let noop = format!("NOOP {}\r\n", "n".repeat(4096 - "NOOP ".len()));
    let size = original.len();
    let case = json!({
        "name": "data-size-and-dot-transparency",
        "steps": [
            {"send": ""},
            {"send": "EHLO remote.test\r\n"},
            {"send": format!("MAIL FROM:<sender@remote.test> BODY=8BITMIME SIZE={size}\r\n")},
            {"send": "RCPT TO:<alice@smtp1.test>\r\n"},
            {"send": "DATA\r\n"},
            {"send": wire},
            {"send": noop, "bytes_received": size},
            {"send": "MAIL FROM:<sender@remote.test>\r\n"},
            {"send": "RCPT TO:<alice@smtp1.test>\r\n"},
            {"send": "DATA\r\n"},
            {"send": format!("{empty}.\r\n")},
            {"send": "NOOP\r\n", "bytes_received": size + empty.len()},
            {"send": "QUIT\r\n"}
        ]
    });
    run(&case, ACCEPT, false).await;
}

#[tokio::test]
async fn attachment_flags_distinguish_nested_winmail_dat_from_quoted_text() {
    // RFC 2183 §2.2 applies to the MIME part's disposition header.
    let headers = concat!(
        "From: Sender <sender@remote.test>\r\nTo: Alice <alice@smtp1.test>\r\n",
        "Date: Tue, 10 Nov 2026 12:00:00 +0000\r\nMIME-Version: 1.0\r\n"
    );
    let nested = concat!(
        "Message-Id: <nested@remote.test>\r\nSubject: Enclosed file\r\n",
        "Content-Type: multipart/mixed; boundary=outer\r\n\r\n",
        "--outer\r\nContent-Type: text/plain\r\n\r\nSee enclosed file.\r\n",
        "--outer\r\nContent-Type: multipart/mixed; boundary=inner\r\n\r\n",
        "--inner\r\nContent-Type: application/ms-tnef\r\n",
        "content-disposition:\r\n\tAtTaChMeNt; filename=\"winmail.dat\"\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\nAAEC/w==\r\n",
        "--inner--\r\n--outer--\r\n"
    );
    let quoted = concat!(
        "Message-Id: <quoted@remote.test>\r\nSubject: Header example\r\n",
        "Content-Type: text/plain\r\n\r\n> Content-Disposition: attachment\r\n"
    );
    let case = json!({
        "name": "attachment-flags",
        "steps": [
            {"send": ""},
            {"send": "EHLO remote.test\r\n"},
            {"send": "MAIL FROM:<sender@remote.test>\r\n"},
            {"send": "RCPT TO:<alice@smtp1.test>\r\n"},
            {"send": "DATA\r\n"},
            {"send": format!("{headers}{nested}.\r\n")},
            {"send": "MAIL FROM:<sender@remote.test>\r\n"},
            {"send": "RCPT TO:<alice@smtp1.test>\r\n"},
            {"send": "DATA\r\n"},
            {"send": format!("{headers}{quoted}.\r\n")},
            {"send": "QUIT\r\n"}
        ]
    });
    let policy = Policy {
        attachment_flags: &[
            ("<nested@remote.test>", true, true),
            ("<quoted@remote.test>", false, false),
        ],
        ..ACCEPT
    };
    run(&case, policy, false).await;
}

#[tokio::test]
async fn attachment_flags_distinguish_explicit_disposition_from_container_name() {
    let file = concat!(
        "From: Sender <sender@remote.test>\r\nTo: Alice <alice@smtp1.test>\r\n",
        "Date: Tue, 10 Nov 2026 12:00:00 +0000\r\nMIME-Version: 1.0\r\n",
        "Message-Id: <file@remote.test>\r\nSubject: Enclosed file\r\n",
        "Content-Type: application/octet-stream\r\n",
        "Content-Disposition: attachment;\r\n\tfilename*=ISO-8859-1''caf%E9.bin\r\n",
        "Content-Transfer-Encoding: base64\r\n\r\nAAEC/w==\r\n"
    );
    // The root plus 20 inner containers exceeds the inbound walk limit.
    let mut deep = String::from(concat!(
        "From: Sender <sender@remote.test>\r\nTo: Alice <alice@smtp1.test>\r\n",
        "Date: Tue, 10 Nov 2026 12:00:00 +0000\r\nMIME-Version: 1.0\r\n",
        "Message-Id: <deep@remote.test>\r\nSubject: Named container\r\n",
        "Content-Type: multipart/mixed; boundary=d00; name=archive.mime\r\n\r\n--d00\r\n"
    ));
    for n in 1..=20 {
        deep.push_str(&format!(
            "Content-Type: multipart/mixed; boundary=d{n:02}\r\n\r\n--d{n:02}\r\n"
        ));
    }
    deep.push_str("Content-Type: text/plain\r\n\r\n\r\n");
    for n in (0..=20).rev() {
        deep.push_str(&format!("--d{n:02}--\r\n"));
    }
    let case = json!({
        "name": "attachment-flags-disposition-and-container",
        "steps": [
            {"send": ""},
            {"send": "EHLO remote.test\r\n"},
            {"send": "MAIL FROM:<sender@remote.test>\r\n"},
            {"send": "RCPT TO:<alice@smtp1.test>\r\n"},
            {"send": "DATA\r\n"},
            {"send": format!("{file}.\r\n")},
            {"send": "MAIL FROM:<sender@remote.test>\r\n"},
            {"send": "RCPT TO:<alice@smtp1.test>\r\n"},
            {"send": "DATA\r\n"},
            {"send": format!("{deep}.\r\n")},
            {"send": "QUIT\r\n"}
        ]
    });
    let policy = Policy {
        attachment_flags: &[
            ("<deep@remote.test>", false, false),
            ("<file@remote.test>", true, true),
        ],
        ..ACCEPT
    };
    run(&case, policy, false).await;
}

#[tokio::test]
async fn duplicate_delivery_preserves_the_wire_body() {
    group(
        include_str!("../../../oracle/delivery-requests.json"),
        &[("deliver-and-repeat", ACCEPT)],
        false,
    )
    .await;
}

#[tokio::test]
async fn each_delivery_bumps_once_and_notifies_only_its_mailbox() {
    group(
        include_str!("../../../oracle/effects-requests.json"),
        &[("audit-state-notifications", ACCEPT)],
        false,
    )
    .await;
}

#[tokio::test]
async fn recipient_ownership_and_atomic_quota() {
    let plans = [
        (
            "blocked-primary-and-alias",
            Policy {
                score: 10.,
                symbols: &["USER_BLOCKED"],
                ..ACCEPT
            },
        ),
        (
            "safe-primary-and-alias",
            Policy {
                symbols: &["USER_SAFE"],
                ..ACCEPT
            },
        ),
        ("rejecting-mailbox-cannot-receive", ACCEPT),
        ("envelope-recipients-own-delivery-across-domains", ACCEPT),
        (
            "partial-quota-failure-rolls-back-all",
            Policy {
                status: Code(552, "5.2.2 Mailbox full"),
                ..ACCEPT
            },
        ),
    ];
    for (case, (name, policy)) in cases(
        include_str!("../../../oracle/resolution-requests.json"),
        &plans.map(|(name, _)| name),
    )
    .iter()
    .zip(plans)
    {
        if name == "rejecting-mailbox-cannot-receive" {
            conversation(
                case,
                one(&[
                    HELLO,
                    Capabilities,
                    OK,
                    Code(550, "No such user here"),
                    OK,
                    BYE,
                    End,
                ]),
            )
            .await;
        } else {
            run(case, policy, false).await;
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Group {
    Hold,
    Fanout,
}

#[tokio::test]
async fn group_moderation_holds_or_fans_out_only_allowed_posts() {
    use scanners::{SCAN, TEMP};
    const HOLD: Policy = Policy {
        group: Some(Group::Hold),
        ..SCAN
    };
    const FANOUT: Policy = Policy {
        group: Some(Group::Fanout),
        ..SCAN
    };
    const DEFER: Policy = Policy {
        status: TEMP,
        ..SCAN
    };
    const REJECT: Policy = Policy {
        status: Code(
            550,
            "5.7.1 Message rejected: sender not permitted to post to this group",
        ),
        ..SCAN
    };
    group(
        include_str!("../../../oracle/security-group-requests.json"),
        &[
            ("group-open-hold", HOLD),
            ("group-closed-internal-hold", HOLD),
            ("group-closed-external-reject", REJECT),
            ("group-open-fanout", FANOUT),
            ("group-closed-internal-fanout", FANOUT),
            ("group-condemned-hold-defers", DEFER),
            (
                "group-condemned-fanout",
                Policy {
                    quarantine: Some("Group.Test"),
                    ..FANOUT
                },
            ),
            ("group-alias-hold", HOLD),
            ("group-no-moderator-tempfails", DEFER),
        ],
        true,
    )
    .await;
}

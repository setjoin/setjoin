//! SMTP scoring, list ownership, DNS reputation and model batches.
use super::{
    mail::{group, run, Policy, ACCEPT},
    *,
};

const fn scored(score: f64, symbols: &'static [&'static str]) -> Policy {
    Policy {
        score,
        symbols,
        ..ACCEPT
    }
}
const DATE: Policy = scored(0.5, &["MISSING_DATE"]);

#[tokio::test]
async fn recipient_lists_apply_to_direct_and_alias_delivery() {
    const OUTSIDE: Policy = Policy {
        external: true,
        ..DATE
    };
    const BLOCKED: Policy = Policy {
        external: true,
        ..scored(10., &["MISSING_DATE", "USER_BLOCKED"])
    };
    group(
        include_str!("../../../oracle/security-scoring-requests.json"),
        &[
            ("external-missing-date", OUTSIDE),
            ("internal-sender", DATE),
            (
                "external-name-spoof",
                Policy {
                    spoof: true,
                    ..OUTSIDE
                },
            ),
            (
                "html-suspicious",
                Policy {
                    external: true,
                    ..scored(3., &["MISSING_DATE", "SUSPICIOUS_SUBJECT", "ALL_CAPS"])
                },
            ),
            (
                "safe-retains-min-score",
                Policy {
                    external: true,
                    ..scored(0.5, &["MISSING_DATE", "USER_SAFE"])
                },
            ),
            ("blocked-retains-high-score", BLOCKED),
            ("foreign-safe-isolated", OUTSIDE),
            ("direct-mailbox-skips-lists", BLOCKED),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn reputation_requires_a_positive_answer_and_scoring() {
    group(
        include_str!("../../../oracle/security-rbl-requests.json"),
        &[
            (
                "rbl-three-hits",
                scored(
                    6.5,
                    &[
                        "RBL_zen.spamhaus.org",
                        "RBL_bl.spamcop.net",
                        "RBL_b.barracudacentral.org",
                        "MISSING_DATE",
                    ],
                ),
            ),
            (
                "rbl-one-hit",
                scored(2.5, &["RBL_zen.spamhaus.org", "MISSING_DATE"]),
            ),
            ("rbl-temporary-fails-open", DATE),
            ("rbl-nxdomain", DATE),
            ("rbl-no-scoring", ACCEPT),
        ],
        true,
    )
    .await;
}

const ML: &str = include_str!("../../../oracle/security-ml-requests.json");
#[tokio::test]
async fn detector_scores_follow_headers_text_and_envelope() {
    group(
        ML,
        &[
            ("ml-same-sender-no-signal", ACCEPT),
            ("ml-cross-domain", scored(10., &["ML_SENDER_MISMATCH"])),
            ("ml-same-domain", scored(5., &["ML_SENDER_MISMATCH"])),
            (
                "ml-forged-recipient",
                scored(10., &["ML_FORGED_RECIPIENTS"]),
            ),
            ("ml-bcc-only", ACCEPT),
            ("ml-mixed-scripts", scored(4., &["ML_MIXED_CHARSET"])),
            ("ml-hidden-html", scored(7.5, &["ML_FAKE_HTML"])),
            (
                "ml-safe-clamps-score",
                scored(1., &["ML_FORGED_RECIPIENTS", "USER_SAFE"]),
            ),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn binary_octets_are_never_projected_as_replacement_text() {
    let mut cases: Vec<Value> = serde_json::from_str(ML).unwrap();
    let case = cases
        .iter_mut()
        .find(|c| c["name"] == "ml-mixed-scripts")
        .unwrap();
    let data = &mut case["steps"][3];
    let header = data["send"]
        .as_str()
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
        .0;
    *data = json!({"send":format!("{header}\r\n\r\nhelloПривет"),"send_base64":STANDARD.encode(b"\xff\r\n.\r\n")});
    run(case, ACCEPT, true).await;
}

pub(super) async fn train(owner: &Client, plans: &[Value]) {
    use crate::reference::SparseModel;
    let features: &[&[u8]] = &[
        b"from:visitor@external.test",
        b"s:ordinary",
        b"s:message",
        b"w:hello",
        b"miss:date",
    ];
    for plan in plans {
        let raw = plan["raw"].as_str().unwrap();
        assert!(raw.starts_with("From: Visitor <visitor@external.test>\nTo: "));
        assert!(raw.ends_with("\nSubject: Ordinary message\n\nhello\n"));
        let user = plan["user"].as_i64().unwrap();
        let n = plan["steps"].as_i64().unwrap();
        assert_eq!(n, 100);
        let spam = plan["spam"].as_bool().unwrap();
        let mut model = SparseModel::new(user, features.iter().copied(), 0.);
        for _ in 0..n {
            model.learn(spam);
        }
        assert!(model.score() > 0.7, "fixture must trigger the classifier");
        assert_eq!(owner.execute(
            "INSERT INTO user_spam_model(user_id,model_bytes,sample_count) VALUES ($1,$2,100)",
            &[&user,&model.seal()]
        ).await.unwrap(),1);
    }
}

pub(super) fn check_batch(stats: setjoin_spam::BatchStats, loaded: bool, calls: usize, open: bool) {
    let models = i64::from(loaded && open);
    assert_eq!(
        stats,
        setjoin_spam::BatchStats {
            loads: i64::from(loaded),
            hits: if loaded { calls as i64 - 1 } else { 0 },
            resident_models: models,
            // One i64 user id and three dense tables of binary64 weights.
            resident_bytes: models * (8 + 24 * crate::reference::WIDTH as i64),
        }
    );
}

#[tokio::test]
async fn trained_models_are_scoped_cached_and_released_on_quit() {
    const COLD: Policy = Policy {
        batch: Some(true),
        ..ACCEPT
    };
    const UNAVAILABLE: Policy = Policy {
        batch: Some(false),
        ..ACCEPT
    };
    const TRAINED: Policy = Policy {
        batch: Some(true),
        ..scored(7., &["FTRL_SPAM"])
    };
    group(
        include_str!("../../../oracle/security-ftrl-requests.json"),
        &[
            ("ftrl-trained-spam", TRAINED),
            ("ftrl-cold", COLD),
            ("ftrl-disabled", UNAVAILABLE),
            ("ftrl-corrupt", UNAVAILABLE),
            ("ftrl-direct-skips-model", TRAINED),
            ("ftrl-foreign-model", COLD),
            ("ftrl-batch-reuse", TRAINED),
        ],
        true,
    )
    .await;
}

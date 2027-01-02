//! Delivery discloses warnings on raw messages while preserving the
//! authenticated header fields and the original indexed body.
use super::{
    mail::{group, run, Policy, ACCEPT},
    *,
};

pub(super) const REJECT: Policy = Policy {
    status: Code(550, "Message rejected per anti-phishing policy"),
    uploaded: false,
    ..ACCEPT
};
pub(super) const FUZZY: &str = "display_name_fuzzy_match:alice:0.62";

pub(super) fn warned(raw: &[u8], blobs: &Blobs, evidence: &str) -> Vec<u8> {
    let stored = blobs.0.lock().unwrap();
    assert_eq!(stored.len(), 1);
    let bytes = STANDARD.decode(stored.values().next().unwrap()).unwrap();
    let (n, sep, eol) = if let Some(i) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        (i, 4, "\r\n")
    } else {
        (raw.windows(2).position(|w| w == b"\n\n").unwrap(), 2, "\n")
    };
    let warning = format!("{eol}X-AntiPhish: warn; {evidence}{eol}{eol}");
    let body = bytes
        .strip_prefix(&raw[..n])
        .expect("original headers")
        .strip_prefix(warning.as_bytes())
        .expect("signed-off warning evidence");
    let end = body
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("banner separator");
    let banner = std::str::from_utf8(&body[..end]).unwrap();
    assert!(banner.starts_with("[WARNING] ") && !banner.contains(['\n', '\r']));
    for phrase in [
        "impersonation",
        "internal contact",
        "email address is unfamiliar",
        "Do not click links or open attachments",
        "verify the sender",
    ] {
        assert!(banner.contains(phrase), "warning omitted {phrase}");
    }
    [
        &raw[..n],
        warning.as_bytes(),
        banner.as_bytes(),
        b"\r\n\r\n",
        &raw[n + sep..],
    ]
    .concat()
}

const INPUT: &str = include_str!("../../../oracle/security-phish-requests.json");
const WARN: Policy = Policy {
    warning: Some(FUZZY),
    ..ACCEPT
};

pub(super) const CONTACT_HISTORY: &str = "phish-contact-skips-unresolved-mailbox";

pub(super) async fn seed_contact_history(owner: &mut Client, case: &Value) {
    // Match the listener's feature flags for this synthetic delivery only.
    // The ordinary teardown must still fail on any protected message.
    assert!(case["mail_auth"]["feature.antiphish_contact_graph"] == true);
    assert_ne!(case["mail_auth"]["feature.retention"], true);
    let tx = owner.transaction().await.unwrap();
    tx.batch_execute("SET LOCAL app.skip_retention = 'true'")
        .await
        .unwrap();
    tx.batch_execute(case["setup_sql"].as_str().unwrap())
        .await
        .unwrap();
    tx.commit().await.unwrap();

    let history = owner
        .query_one(
            "SELECT g.message_count,
                    current_setting('app.skip_retention', true) IS DISTINCT FROM 'true'
             FROM messages m
             JOIN antiphish_contact_graph g ON g.mailbox_id = m.mailbox_id
               AND g.sender_email = m.from_addr AND g.sender_name = m.from_name
             WHERE m.mailbox_id = 9348021 AND m.message_id = '<smtp6-trusted-history>'
               AND m.from_addr = 'trusted@example.com' AND m.from_name = 'Alice'
               AND m.raw_ref = 'inbound/smtp6-history'",
            &[],
        )
        .await
        .expect("trusted history and contact graph for the resolved alias");
    assert_eq!(history.get::<_, i64>(0), 1);
    assert!(history.get::<_, bool>(1), "fixture setting leaked");
}

pub(super) async fn refresh_after_cleanup(owner: &Client) {
    // The oracle refreshes after deleting history, while the new message
    // is still present. Refresh again after the shared message cleanup.
    owner
        .batch_execute("REFRESH MATERIALIZED VIEW antiphish_contact_graph")
        .await
        .unwrap();
    let contacts = owner
        .query_one(
            "SELECT count(*) FROM antiphish_contact_graph WHERE mailbox_id = 9348021",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(contacts.get::<_, i64>(0), 0);
}

#[tokio::test]
async fn policy_and_contact_evidence_follow_the_resolved_mailbox() {
    group(
        INPUT,
        &[
            ("phish-exact-rejected", REJECT),
            ("phish-internal-bypass", ACCEPT),
            ("phish-fuzzy-warn", WARN),
            ("phish-strict-upgrades-warn", REJECT),
            ("phish-homoglyph-reject", REJECT),
            (
                "phish-lookalike-warn",
                Policy {
                    warning: Some("lookalike_domain:examp1e.com:example.com:1"),
                    ..ACCEPT
                },
            ),
            ("phish-protected-exact-ok", ACCEPT),
            ("phish-lookalike-far-ok", ACCEPT),
            (
                CONTACT_HISTORY,
                Policy {
                    warning: Some(
                        "impersonation:Alice:visitor@external.test matches trusted@example.com",
                    ),
                    ..ACCEPT
                },
            ),
            ("phish-disabled-user-not-protected", ACCEPT),
            ("phish-detector-disabled", ACCEPT),
        ],
        true,
    )
    .await;
}

#[tokio::test]
async fn lf_header_block_receives_an_inline_warning() {
    let mut cases: Vec<Value> = serde_json::from_str(INPUT).unwrap();
    let case = cases
        .iter_mut()
        .find(|c| c["name"] == "phish-fuzzy-warn")
        .unwrap();
    let raw = case["steps"][3]["send"]
        .as_str()
        .unwrap()
        .strip_suffix("\r\n.\r\n")
        .unwrap();
    case["steps"][3]["send"] = json!(format!("{}\r\n.\r\n", raw.replace("\r\n", "\n")));
    run(case, WARN, true).await;
}

//! Verify claims with OpenSSL and compare each destination and untouched
//! sibling against the submitted message before checking the delivery.
use super::{
    mail::{group, run, Policy, ACCEPT},
    *,
};
use base64::engine::general_purpose::URL_SAFE;
use mailparse::MailHeaderMap;
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use scraper::{Html, Node};

#[derive(Clone, Copy, Debug)]
pub(super) enum Format {
    Plain,
    Html,
    Nested,
}
#[derive(Clone, Copy, Debug)]
pub(super) struct Targets {
    kind: Format,
    urls: &'static [&'static str],
}
pub(super) const fn rewrite(kind: Format, urls: &'static [&'static str]) -> Policy {
    Policy {
        links: Some(Targets { kind, urls }),
        ..ACCEPT
    }
}
pub(super) const PLAIN: Policy = rewrite(
    Format::Plain,
    &[
        "https://external.test/action?x=1&y=2",
        "http://other.test/end.",
    ],
);
pub(super) const UNINDEXED: Policy = Policy {
    unindexed: true,
    ..ACCEPT
};
pub(super) const MALFORMED: Policy = Policy {
    quarantine: Some("MIME:unparseable"),
    ..UNINDEXED
};

fn hmac(key: &[u8], data: &str) -> Vec<u8> {
    let key = PKey::hmac(key).unwrap();
    Signer::new(MessageDigest::sha256(), &key)
        .unwrap()
        .sign_oneshot_to_vec(data.as_bytes())
        .unwrap()
}
fn redirect(case: &Value, url: &str, id: &str) -> String {
    let options = &case["pipeline"];
    let secret = options["link_secret"].as_str().unwrap();
    let version = options["link_version"].as_i64().unwrap_or(1).max(1);
    let key = hmac(
        secret.as_bytes(),
        &format!("link-protect-v{version}: link-protect token hmac key"),
    );
    // The public verifier consumes a URL, message ID, resolved mailbox
    // and a Unix expiry thirty days after the injected test clock.
    let json = format!(
        r#"{{"u":{},"m":{},"b":9348021,"e":4102444800}}"#,
        json!(url),
        json!(id)
    );
    let payload = URL_SAFE.encode(json);
    let signature = URL_SAFE.encode(hmac(&key, &payload));
    format!("/link-protect?token={payload}.{signature}")
}
fn document(text: &str) -> Vec<(usize, Node)> {
    Html::parse_document(text)
        .tree
        .root()
        .descendants()
        .map(|n| (n.ancestors().count(), n.value().clone()))
        .collect()
}
fn split(bytes: &[u8]) -> (&[u8], &[u8]) {
    bytes.split_at(bytes.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4)
}
fn decoded(bytes: &[u8], output: bool) -> String {
    let part = mailparse::parse_mail(bytes).unwrap();
    let body = split(bytes).1;
    if part
        .headers
        .get_first_value("Content-Transfer-Encoding")
        .is_some()
    {
        if output {
            for line in body.split(|&b| b == b'\n') {
                assert!(line.strip_suffix(b"\r").unwrap_or(line).len() <= 76);
            }
        }
        return String::from_utf8(part.get_body_raw().unwrap()).unwrap();
    }
    String::from_utf8(body.to_vec()).unwrap()
}
pub(super) fn verified(case: &Value, source: &[u8], blobs: &Blobs, plan: Targets) -> Vec<u8> {
    let blobs = blobs.0.lock().unwrap();
    assert_eq!(blobs.len(), 1);
    let actual = STANDARD.decode(blobs.values().next().unwrap()).unwrap();
    assert_eq!(split(&actual).0, split(source).0);
    let id = mailparse::parse_mail(source)
        .unwrap()
        .headers
        .get_first_value("Message-ID")
        .unwrap();
    let mut expected = match case["name"].as_str().unwrap() {
        "link-qp-raw-utf8" | "link-qp-lowercase-hex" => {
            "café https://external.test/q\r\n".to_owned()
        }
        "link-qp-trailing-whitespace" => "one\r\nhttps://external.test/q\r\n".to_owned(),
        "link-qp-final-soft-break" => "hello https://external.test/q".to_owned(),
        _ => decoded(source, false),
    };
    for &url in plan.urls {
        let literal = match plan.kind {
            Format::Html => url.replace('&', "&amp;"),
            _ => url.to_owned(),
        };
        assert!(
            expected.contains(&literal),
            "missing test destination {url}"
        );
        expected = expected.replacen(&literal, &redirect(case, url, &id), 1);
    }
    let delivered = decoded(&actual, true);
    match plan.kind {
        Format::Plain => assert_eq!(delivered, expected),
        Format::Html => assert_eq!(document(&delivered), document(&expected)),
        Format::Nested => {
            let (before, rest) = expected.split_once("<a ").unwrap();
            let (inner, after) = rest.split_once("\r\n--inner--").unwrap();
            let body = delivered
                .strip_prefix(before)
                .unwrap()
                .strip_suffix(after)
                .unwrap()
                .strip_suffix("\r\n--inner--")
                .unwrap();
            assert_eq!(document(body), document(&format!("<a {inner}")));
        }
    }
    actual
}

const INPUT: &str = include_str!("../../../oracle/security-link-v2-requests.json");
fn script(name: &str) -> Value {
    let scripts: Vec<Value> = serde_json::from_str(INPUT).unwrap();
    scripts.into_iter().find(|c| c["name"] == name).unwrap()
}
#[tokio::test]
async fn wrapped_base64_html_preserves_click_and_visible_text() {
    let mut case = script("link-base64-html");
    let raw = case["steps"][3]["send"].as_str().unwrap();
    let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
    let (a, b) = body.split_at(76);
    case["steps"][3]["send"] = json!(format!("{headers}\r\n\r\n{a}\r\n{b}"));
    run(
        &case,
        rewrite(Format::Html, &["https://external.test/encoded?a=1&b=2"]),
        true,
    )
    .await;
}

#[tokio::test]
async fn invalid_destinations_are_never_signed() {
    let mut case = script("link-no-external-keeps-bytes");
    let headers = case["steps"][3]["send"]
        .as_str()
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
        .0;
    let mut raw = format!("{headers}\r\n\r\n");
    for target in [
        "https:///missing-authority",
        "https://bad.test:70000/x",
        "https://bad.test/%zz",
        "https://[::1",
        "https://bad.test/a\\b",
        "ftp://external.test/a",
        "/relative/path",
        "https://smtp1.TEST./internal",
        "//smtp1.test:8443/sub",
    ] {
        raw.push_str(&format!("<a href=\"{target}\">unchanged</a>\r\n"));
    }
    case["steps"][3]["send"] = json!(raw + ".\r\n");
    run(&case, ACCEPT, true).await;
}

#[tokio::test]
async fn strict_transfer_decoding_precedes_signing() {
    const Q: Policy = rewrite(Format::Plain, &["https://external.test/q"]);
    group(
        include_str!("../../../oracle/security-link-encodings-requests.json"),
        &[
            ("link-qp-invalid-hex", MALFORMED),
            ("link-qp-incomplete-hex", MALFORMED),
            ("link-qp-final-soft-break", Q),
            ("link-qp-raw-utf8", Q),
            ("link-qp-lowercase-hex", Q),
            ("link-qp-raw-control", MALFORMED),
            ("link-qp-trailing-whitespace", Q),
            (
                "link-qp-soft-url",
                rewrite(Format::Plain, &["https://external.test/q?x=1&y=2"]),
            ),
            ("link-qp-encoding-field", MALFORMED),
            ("link-base64-invalid-padding", MALFORMED),
            ("link-base64-nonmime-whitespace", MALFORMED),
        ],
        true,
    )
    .await;
}
#[tokio::test]
async fn invalid_qp_framing_preserves_the_quarantined_blob() {
    group(
        include_str!("../../../oracle/security-link-qp-framing-requests.json"),
        &[
            ("link-qp-equals-bare-cr", MALFORMED),
            ("link-qp-empty-soft-break-eof", MALFORMED),
            ("link-qp-eof-soft-break-with-space", MALFORMED),
            ("link-qp-equals-raw-utf8", MALFORMED),
            (
                "link-qp-long-physical",
                Policy {
                    uploaded: false,
                    status: Code(550, "Line too long: line 8 exceeds 998 characters (4121)"),
                    ..ACCEPT
                },
            ),
            ("link-qp-raw-nonutf8", MALFORMED),
        ],
        true,
    )
    .await;
    // This body is valid SMTP DATA but exceeds the transfer encoding limit.
    let mut case = script("link-quoted-printable-text");
    let headers = case["steps"][3]["send"]
        .as_str()
        .unwrap()
        .split_once("\r\n\r\n")
        .unwrap()
        .0;
    case["steps"][3]["send"] = json!(format!(
        "{headers}\r\n\r\n{} https://external.test/x\r\n.\r\n",
        "x".repeat(77)
    ));
    run(&case, MALFORMED, true).await;
}

const ACTION: Policy = rewrite(Format::Plain, &["https://external.test/action"]);
#[tokio::test]
async fn trusted_signatures_exempt_messages_and_av_has_priority() {
    const UNTRUSTED: Policy = Policy {
        links: ACTION.links,
        ..smime::UNTRUSTED
    };
    const FOUND: Policy = Policy {
        scans: 1,
        quarantine: Some("Precedence.Test"),
        ..ACCEPT
    };
    group(
        include_str!("../../../oracle/security-link-composition-requests.json"),
        &[
            ("link-valid-signature-exempts", smime::SIGNED),
            ("link-untrusted-signature-mutates", UNTRUSTED),
            (
                "link-invalid-signature-mutates",
                Policy {
                    links: ACTION.links,
                    ..smime::INVALID
                },
            ),
            ("link-revoked-signature-mutates", UNTRUSTED),
            (
                "link-warning-rebuilds-only-body",
                Policy {
                    warning: Some(warnings::FUZZY),
                    ..UNTRUSTED
                },
            ),
            (
                "link-av-marker-precedes-mime-failure",
                Policy {
                    unindexed: true,
                    ..FOUND
                },
            ),
            (
                "link-condemned-mail-still-rewrites",
                Policy {
                    links: PLAIN.links,
                    ..FOUND
                },
            ),
        ],
        true,
    )
    .await;
}
#[tokio::test]
async fn only_the_declared_multipart_contributes_rewritable_parts() {
    let mut scripts = cases(
        include_str!("../../../oracle/security-link-boundaries-requests.json"),
        &[
            "secfix12-preamble-part-links",
            "secfix12-trailing-part-links",
        ],
    );
    run(&scripts[0], MALFORMED, true).await;

    // Keep the body identical and leave only the mixed declaration.
    let raw = scripts[0]["steps"][3]["send"].as_str().unwrap();
    let (headers, body) = raw.split_once("\r\n\r\n").unwrap();
    let (mixed, _) = headers
        .split_once("\r\nContent-Type: multipart/signed;")
        .unwrap();
    scripts[0]["steps"][3]["send"] = json!(format!("{mixed}\r\n\r\n{body}"));
    run(
        &scripts[0],
        rewrite(Format::Plain, &["https://evil.example/x"]),
        true,
    )
    .await;
    run(
        &scripts[1],
        Policy {
            links: ACTION.links,
            ..smime::UNVERIFIED
        },
        true,
    )
    .await;
}
#[tokio::test]
async fn joint_policies_compose_with_delivery_and_quarantine() {
    const SCAN: Policy = Policy {
        external: true,
        score: 0.5,
        symbols: &["MISSING_DATE"],
        ..scanners::SCAN
    };
    for input in [
        include_str!("../../../oracle/security-joint-requests.json"),
        include_str!("../../../oracle/security-joint-pipeline-requests.json"),
    ] {
        group(
            input,
            &[
                ("joint-av-clean", SCAN),
                (
                    "joint-av-detected",
                    Policy {
                        quarantine: Some("Eicar.Test"),
                        ..SCAN
                    },
                ),
                (
                    "joint-sandbox-clean",
                    Policy {
                        cape: scanners::Cape::Polled,
                        ..SCAN
                    },
                ),
                (
                    "joint-link-plain-external",
                    Policy {
                        links: PLAIN.links,
                        ..SCAN
                    },
                ),
            ],
            true,
        )
        .await;
    }
}

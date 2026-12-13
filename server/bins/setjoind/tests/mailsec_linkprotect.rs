//! GET /link-protect with an isolated DNS responder and the real click reducer.
use crate::{
    common,
    mailsec_oracle::{
        self,
        checks::{
            generated, new_id, receipt_ids, rows, time, verify_http, Effects, Window, REQUEST_ID,
        },
    },
};
use common::BoxError;
use hmac::{Hmac, Mac};
use hyper::Request;
use serde_json::{json, Value};
use setjoin_conformance::{fixture, harness::Db};
use setjoin_http_adapters::{
    link_protect::{FixedDns, LinkProtectRoute, Scanners, TokenKeys, SAFE_BROWSING_ENDPOINT},
    TrustedProxies,
};
use setjoind::{Config, Gateway, RouteTable};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio::net::UdpSocket;

static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
const SECRET: &str = "blobs1-test-jwt-secret-for-recording";
const FAR: i64 = 4_102_444_800;

/// `SignTokenN`: base64(payload).base64(HMAC-SHA256(key, base64(payload))), key derived per version.
fn sign(
    url: &str,
    message: &str,
    mailbox: i64,
    expires: i64,
    secret: &str,
    version: i64,
) -> String {
    use base64::{engine::general_purpose::URL_SAFE, Engine};
    let payload = format!(
        "{{\"u\":{},\"m\":{},\"b\":{mailbox},\"e\":{expires}}}",
        serde_json::to_string(url)
            .unwrap()
            .replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('&', "\\u0026"),
        serde_json::to_string(message).unwrap()
    );
    let b64 = URL_SAFE.encode(payload);
    let mut kdf = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    kdf.update(format!("link-protect-v{version}: link-protect token hmac key").as_bytes());
    let mut mac = Hmac::<Sha256>::new_from_slice(&kdf.finalize().into_bytes()).unwrap();
    mac.update(b64.as_bytes());
    format!("{b64}.{}", URL_SAFE.encode(mac.finalize().into_bytes()))
}

/// A tiny DBL: `evil*` is listed (127.0.1.2), `servfail*` answers SERVFAIL, `refused*` REFUSED,
/// `other*` is listed outside the DBL's 127.0.1.x range, every other name is NXDOMAIN.
async fn serve_dns(socket: UdpSocket) {
    let mut buf = [0u8; 512];
    while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
        let p = &buf[..n];
        if p.len() < 17 {
            continue;
        }
        let mut at = 12;
        let mut first = String::new();
        let mut labels = 0;
        while p[at] != 0 {
            let len = p[at] as usize;
            if labels == 0 {
                first = String::from_utf8_lossy(&p[at + 1..at + 1 + len]).to_lowercase();
            }
            labels += 1;
            at += 1 + len;
        }
        let qtype = u16::from_be_bytes([p[at + 1], p[at + 2]]);
        let question = &p[12..at + 5];
        let (rcode, answer): (u8, Option<[u8; 4]>) = if first.starts_with("evil") {
            (0, (qtype == 1).then_some([127, 0, 1, 2]))
        } else if first.starts_with("other") {
            (0, (qtype == 1).then_some([127, 0, 2, 2]))
        } else if first.starts_with("servfail") {
            (2, None)
        } else if first.starts_with("refused") {
            (5, None)
        } else {
            (3, None)
        };
        let mut out = vec![
            p[0],
            p[1],
            0x81 | (p[2] & 1),
            0x80 | rcode,
            0,
            1,
            0,
            u8::from(answer.is_some()),
            0,
            0,
            0,
            0,
        ];
        out.extend_from_slice(question);
        if let Some(ip) = answer {
            out.extend_from_slice(&[0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4]);
            out.extend_from_slice(&ip);
        }
        let _ = socket.send_to(&out, peer).await;
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Decision {
    Missing,
    Invalid,
    Unscoped,
    Safe,
    Block,
    Warn,
    Confirmed,
}

impl Decision {
    fn for_case(label: &str) -> Result<Self, BoxError> {
        Ok(match label {
            "missing-token" | "empty-token" => Self::Missing,
            "bad-format"
            | "bad-sig"
            | "bad-sig-encoding"
            | "tampered"
            | "expired"
            | "wrong-key"
            | "rotated-old-after-drain"
            | "v1-token-at-v2" => Self::Invalid,
            "mailbox-zero" | "mailbox-negative" => Self::Unscoped,
            "malicious" | "rotated-current" | "previous-key" | "userinfo-decoy"
            | "port-and-case" | "opaque" => Self::Block,
            "bad-url" | "bad-escape" | "empty-url" | "dns-error" | "strict-on" | "refused" => {
                Self::Warn
            }
            "confirm" => Self::Confirmed,
            "safe" | "repeat" | "message-found" | "foreign-message" | "foreign-mailbox"
            | "no-message-id" | "outside-dbl-range" | "bare-domain" | "relative-dotdot"
            | "ipv6" | "escapes" | "unicode" | "ftp" | "confirm-on-safe" | "confirm-other"
            | "extra-params" | "double-token" => Self::Safe,
            _ => return Err(format!("unknown link protection case {label}").into()),
        })
    }

    fn audit(self) -> Option<&'static str> {
        match self {
            Self::Safe => Some("safe"),
            Self::Block => Some("malicious"),
            Self::Warn | Self::Confirmed => Some("unknown"),
            Self::Unscoped | Self::Missing | Self::Invalid => None,
        }
    }

    fn verify(
        self,
        label: &str,
        url: &str,
        token: &str,
        status: u16,
        headers: &hyper::HeaderMap,
        bytes: &[u8],
    ) -> Result<(), BoxError> {
        let text = std::str::from_utf8(bytes)?;
        let html = Some("text/html; charset=utf-8");
        match self {
            Self::Missing | Self::Invalid => {
                verify_http(
                    status,
                    headers,
                    bytes,
                    400,
                    Some("text/plain; charset=utf-8"),
                    vec![],
                )?;
                let expected = if self == Self::Missing {
                    "link_protect: missing token\n"
                } else {
                    "link_protect: invalid or expired token\n"
                };
                if text != expected {
                    return Err("incorrect link error text".into());
                }
            }
            Self::Safe | Self::Confirmed => {
                let target = match label {
                    "bare-domain" => "/ok.example/path?x=1",
                    "relative-dotdot" => "/x/",
                    _ => url,
                };
                let location = if label == "unicode" {
                    "https://ok.example/%c3%a9%e4%b8%ad"
                } else {
                    target
                };
                let mut extra = vec![("location", location)];
                if self == Self::Confirmed {
                    extra.push(("x-linkprotect-confirmed", "1"));
                }
                verify_http(status, headers, bytes, 302, html, extra)?;
                let href = match label {
                    "escapes" => {
                        "https://ok.example/?a=&lt;b&gt;&amp;c=&#34;d&#34;&amp;e=&#39;f&#39;"
                    }
                    "confirm" => "https://servfail.example/c?x=1&amp;y=2",
                    _ => target,
                };
                if text != format!("<a href=\"{href}\">Found</a>.\n\n") {
                    return Err("incorrect redirect link".into());
                }
            }
            Self::Block | Self::Warn | Self::Unscoped => {
                verify_http(status, headers, bytes, 200, html, vec![])?;
                let (title, icon, heading, explanation, action) = if self == Self::Block {
                    ("Blocked Link","&#x1F6AB;","This link has been blocked",
                     "The destination was flagged as malicious by our security systems. Your account and data have not been compromised.",String::new())
                } else {
                    ("Warning \u{2014} Unverified Link","&#x26A0;&#xFE0F;","Unverified Link",
                     "Our security systems could not verify the safety of this destination. It may be safe, or it may be a phishing or malware site. Proceed with caution.",
                     format!("<a class=\"btn-continue\" href=\"/link-protect?token={token}&confirm=1\">Continue</a>"))
                };
                // Check the complete visible document and allowed actions. CSS does
                // not change a click's result and is outside the routing contract.
                let (head, styled) = text.split_once("<style>").ok_or("missing page style")?;
                let (css, body) = styled.split_once("</style>").ok_or("unclosed page style")?;
                if head.lines().map(str::trim).collect::<String>()!=format!(
                    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\"><title>{title}</title>")
                    || css.trim().is_empty() || css.contains('<'){
                    return Err("incorrect link interstitial metadata".into());
                }
                let destination = url
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;");
                if body.lines().map(str::trim).collect::<String>()!=format!(
                    "</head><body><div class=\"glass-pane\"><div class=\"icon\">{icon}</div><h1>{heading}</h1><p>{explanation}</p><div class=\"url-box\">{destination}</div>{action}</div></body></html>"){
                    return Err("incorrect interstitial or continuation link".into());
                }
            }
        }
        Ok(())
    }
}

async fn audit_rows(owner: &tokio_postgres::Client) -> Result<Value, BoxError> {
    Ok(Value::Array(
        mailsec_oracle::rows(
            owner,
            "SELECT to_jsonb(t)::text FROM link_protect_audit t ORDER BY id",
        )
        .await?,
    ))
}

async fn run(label: &str) -> Result<(), BoxError> {
    let _serial = SERIAL.lock().await;
    let Some(db) = Db::for_case("mailsec1-http") else {
        return Ok(());
    };
    let owner = db.connect().await?;
    let a = fixture::account(&owner, "mailsec1-actor").await?;
    let b = fixture::account(&owner, "mailsec1-other").await?;
    let receipts_before = receipt_ids(&owner).await?;
    let strict_before: Option<bool> = owner
        .query_opt(
            "SELECT enabled FROM feature_toggles WHERE key='feature.link_protect_strict_mode'",
            &[],
        )
        .await?
        .map(|r| r.get(0));
    if label == "strict-on" {
        owner.execute("UPDATE feature_toggles SET enabled=true WHERE key='feature.link_protect_strict_mode'", &[]).await?;
    }
    let mut message_id = String::new();
    let mut message_row: Option<i64> = None;
    if matches!(label, "message-found" | "foreign-message") {
        let owner_of = if label == "message-found" { &a } else { &b };
        message_id = "<lp-oracle-1@oracle.test>".into();
        message_row=Some(owner.query_one(
            "INSERT INTO messages (mailbox_id, folder_id, message_id, subject, from_addr, size_bytes, thread_id, raw_ref, received_at, is_read) VALUES ($1,$2,$3,'lp','x@y.test',10,'thr-lp','raw-lp','2026-10-01T10:00:00Z',false) RETURNING id",
            &[&owner_of.mailbox, &owner_of.inbox, &message_id],
        ).await?.get(0));
    }
    let url: String = match label {
        "safe" | "repeat" | "message-found" | "foreign-message" | "strict-on-safe" => {
            "https://ok.example/page?a=1".into()
        }
        "malicious" | "rotated-current" | "previous-key" => "https://evil.example/phish".into(),
        "userinfo-decoy" => "http://internal.test:80@evil.example/".into(),
        "dns-error" | "strict-on" | "unknown-continue" | "refused" => {
            "https://servfail.example/x".into()
        }
        "confirm" => "https://servfail.example/c?x=1&y=2".into(),
        "outside-dbl-range" => "https://other.example/".into(),
        "bare-domain" => "ok.example/path?x=1".into(),
        "relative-dotdot" => "../up/../x/".into(),
        "bad-url" => "http://[bad/".into(),
        "opaque" => "mailto:a@evil.example".into(),
        "ipv6" => "http://[::1]:8080/p".into(),
        "port-and-case" => "HTTPS://EVIL.Example:8443/Case".into(),
        "escapes" => "https://ok.example/?a=<b>&c=\"d\"&e='f'".into(),
        "unicode" => "https://ok.example/\u{e9}\u{4e2d}".into(),
        "bad-escape" => "https://ok.example/%zz".into(),
        "empty-url" => String::new(),
        "ftp" => "ftp://ok.example/file".into(),
        _ => "https://ok.example/".into(),
    };
    let rotating = matches!(
        label,
        "rotated-current" | "previous-key" | "rotated-old-after-drain" | "v1-token-at-v2"
    );
    let token = match label {
        "bad-format" => "nodot".to_owned(),
        "bad-sig" => {
            let t = sign(&url, &message_id, a.mailbox, FAR, SECRET, 1);
            format!("{}.AAAA", t.split('.').next().unwrap())
        }
        "bad-sig-encoding" => {
            let t = sign(&url, &message_id, a.mailbox, FAR, SECRET, 1);
            format!("{}.@@@@", t.split('.').next().unwrap())
        }
        "tampered" => {
            let t = sign(&url, &message_id, a.mailbox, FAR, SECRET, 1);
            let (p, s) = t.split_once('.').unwrap();
            format!("{}x.{s}", p)
        }
        "expired" => sign(&url, &message_id, a.mailbox, 1_000_000_000, SECRET, 1),
        "wrong-key" => sign(&url, &message_id, a.mailbox, FAR, "some-other-secret", 1),
        "rotated-current" => sign(&url, &message_id, a.mailbox, FAR, SECRET, 2),
        "previous-key" | "rotated-old-after-drain" => sign(
            &url,
            &message_id,
            a.mailbox,
            FAR,
            "previous-secret-for-oracle-padded-to-32-chars",
            1,
        ),
        "v1-token-at-v2" => sign(&url, &message_id, a.mailbox, FAR, SECRET, 1),
        "missing-token" => String::new(),
        "foreign-mailbox" => sign(&url, &message_id, b.mailbox, FAR, SECRET, 1),
        "no-message-id" => sign(&url, "", a.mailbox, FAR, SECRET, 1),
        "mailbox-zero" => sign(&url, &message_id, 0, FAR, SECRET, 1),
        "mailbox-negative" => sign(&url, &message_id, -1, FAR, SECRET, 1),
        _ => sign(&url, &message_id, a.mailbox, FAR, SECRET, 1),
    };
    let query = match label {
        "missing-token" => String::new(),
        "empty-token" => "?token=".into(),
        "extra-params" => format!("?x=1&token={}&confirm=0", urlenc(&token)),
        "confirm" | "unknown-continue" | "confirm-on-safe" => {
            format!("?token={}&confirm=1", urlenc(&token))
        }
        "confirm-other" => format!("?token={}&confirm=yes", urlenc(&token)),
        _ => format!("?token={}", urlenc(&token)),
    };
    let query = if label == "double-token" {
        format!("?token={}&token=junk", urlenc(&token))
    } else {
        query
    };
    let mut tasks = tokio::task::JoinSet::new();
    let result = async {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        let dns = socket.local_addr()?;
        tasks.spawn(serve_dns(socket));
        let patient = std::time::Duration::from_secs(30);
        let timeouts = || setjoin_pg::Timeouts {
            pool_wait: patient,
            create: patient,
            statement: patient,
        };
        let worker = setjoin_pg::WorkerPool::from_dsn_with(&db.dsn, 4, timeouts())
            .map_err(|e| e.0)?
            .with_audit_keys("22".repeat(32), String::new());
        let (version, previous) = if rotating {
            (
                2,
                if label == "rotated-old-after-drain" {
                    ""
                } else {
                    "previous-secret-for-oracle-padded-to-32-chars"
                },
            )
        } else {
            (1, "")
        };
        let route = LinkProtectRoute {
            worker,
            keys: TokenKeys::new(SECRET.as_bytes(), previous.as_bytes(), version),
            scanners: Scanners {
                safe_browsing_key: String::new(),
                safe_browsing_endpoint: SAFE_BROWSING_ENDPOINT.into(),
                dns: Arc::new(FixedDns(dns)),
            },
        };

        let gateway = Gateway::new(
            Config {
                trusted_proxies: TrustedProxies::parse("")?,
                upstream_header_timeout: setjoin_http_adapters::proxy::DEFAULT_HEADER_TIMEOUT,
                edge_limit: None,
            },
            RouteTable::default().with(route),
        )?;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;

        tasks.spawn(async move {
            let _ = gateway.serve(listener).await;
        });
        let expected = Decision::for_case(label)?;
        let attempts = if label == "repeat" { 2 } else { 1 };
        for _ in 0..attempts {
            let before = audit_rows(&owner).await?;
            let watch = Window::listen(&db, &owner, &a, Some(&b)).await?;
            let request = Request::get(format!("/link-protect{query}"))
                .header("host", "mail.test")
                .header("x-request-id", REQUEST_ID)
                .body(common::full(""))?;
            let start = time(&owner).await?;
            let response = common::send(address, request).await;
            let status = response.status().as_u16();
            let headers = response.headers().clone();
            let bytes = common::body_bytes(response).await;
            let interval = start..=time(&owner).await?;
            expected.verify(label, &url, &token, status, &headers, &bytes)?;

            let after = audit_rows(&owner).await?;
            let mut effects = Effects::unchanged(&before);
            if let Some(verdict) = expected.audit() {
                let appended = rows(&after)?.last().ok_or("expected click audit")?;
                let mailbox = if label == "foreign-mailbox" {
                    b.mailbox
                } else {
                    a.mailbox
                };
                let resolved = if label == "message-found" {
                    message_row
                } else {
                    None
                };
                let audit = json!({
                    "id":new_id(appended,&before)?,
                    "created_at":generated(&interval,&appended["created_at"])?,
                    "url_hash":format!("{:x}",Sha256::digest(url.as_bytes())),
                    "verdict":verdict,"scanner":"spamhaus","message_id":resolved,
                    "mailbox_id":mailbox,"client_ip":"127.0.0.1"
                });
                effects
                    .rows
                    .as_array_mut()
                    .ok_or("missing audit history")?
                    .push(audit);
                effects.receipt = Some("link_protect.click");
            }
            effects
                .verify(&owner, &after, interval, watch, None)
                .await?;
        }
        let metrics = common::send(
            address,
            Request::get("/_gateway/metrics").body(common::full(""))?,
        )
        .await;
        if !setjoin_conformance::active_metrics(std::str::from_utf8(
            &common::body_bytes(metrics).await,
        )?) {
            return Err("missing active gateway metrics".into());
        }
        Ok::<_, BoxError>(())
    }
    .await;
    tasks.shutdown().await;
    // Scope cleanup to the two mailboxes allocated for this test. Earlier
    // audit rows stay in place throughout and are compared on every request.
    owner
        .batch_execute("BEGIN; SET LOCAL session_replication_role=replica;")
        .await?;
    owner
        .execute(
            "DELETE FROM link_protect_audit WHERE mailbox_id IN ($1,$2)",
            &[&a.mailbox, &b.mailbox],
        )
        .await?;
    owner.batch_execute("COMMIT;").await?;
    if let Some(id) = message_row {
        owner
            .execute(
                "DELETE FROM messages WHERE id=$1 AND mailbox_id IN ($2,$3)",
                &[&id, &a.mailbox, &b.mailbox],
            )
            .await?;
    }
    if let (true, Some(previous)) = (label == "strict-on", strict_before) {
        owner.execute("UPDATE feature_toggles SET enabled=$1 WHERE key='feature.link_protect_strict_mode'", &[&previous]).await?;
    }
    owner.execute("DELETE FROM rust_operation_receipts WHERE family='F06' AND command='link_protect.click'
                   AND operation_id::text<>ALL($1)",&[&receipts_before]).await?;
    for account in [&a, &b] {
        common::remove_blob_account(&owner, account).await?;
    }
    result
}

fn urlenc(text: &str) -> String {
    text.bytes()
        .map(|b| {
            if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
                (b as char).to_string()
            } else {
                format!("%{b:02X}")
            }
        })
        .collect()
}

macro_rules! case {
    ($name:ident, $kind:literal) => {
        #[tokio::test]
        async fn $name() -> Result<(), BoxError> {
            run($kind).await
        }
    };
}

case!(click_safe, "safe");
case!(click_malicious, "malicious");
case!(click_repeat, "repeat");
case!(click_missing_token, "missing-token");
case!(click_empty_token, "empty-token");
case!(click_bad_format, "bad-format");
case!(click_bad_sig, "bad-sig");
case!(click_bad_sig_encoding, "bad-sig-encoding");
case!(click_tampered, "tampered");
case!(click_expired, "expired");
case!(click_wrong_key, "wrong-key");
case!(click_dns_error, "dns-error");
case!(click_refused, "refused");
case!(click_confirm, "confirm");
case!(click_confirm_on_safe, "confirm-on-safe");
case!(click_confirm_other, "confirm-other");
case!(click_strict_on, "strict-on");
case!(click_outside_dbl_range, "outside-dbl-range");
case!(click_userinfo_decoy, "userinfo-decoy");
case!(click_bare_domain, "bare-domain");
case!(click_relative_dotdot, "relative-dotdot");
case!(click_bad_url, "bad-url");
case!(click_opaque, "opaque");
case!(click_ipv6, "ipv6");
case!(click_port_and_case, "port-and-case");
case!(click_escapes, "escapes");
case!(click_unicode, "unicode");
case!(click_bad_escape, "bad-escape");
case!(click_empty_url, "empty-url");
case!(click_ftp, "ftp");
case!(click_message_found, "message-found");
case!(click_mailbox_zero, "mailbox-zero");
case!(click_mailbox_negative, "mailbox-negative");
case!(click_foreign_message, "foreign-message");
case!(click_foreign_mailbox, "foreign-mailbox");
case!(click_no_message_id, "no-message-id");
case!(click_extra_params, "extra-params");
case!(click_double_token, "double-token");
case!(click_rotated_current, "rotated-current");
case!(click_previous_key, "previous-key");
case!(click_rotated_old_after_drain, "rotated-old-after-drain");
case!(click_v1_token_at_v2, "v1-token-at-v2");

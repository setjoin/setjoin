//! Mail authentication through the public verifier, signer and DNS adapter.
use crate::{auth_dns, dkim::*};
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use setjoin_smtp::mail_auth::MailAuth;
use std::sync::Arc;

const RELAXED: &str = "relaxed/relaxed";
const SIMPLE: &str = "simple/simple";
const RSA: &str = "rsa-sha256";

async fn check(name: &str, wire: &str, dns: Value, expected: &str, mode: &str, len: i64) {
    let auth = MailAuth::new(Default::default(), Arc::new(auth_dns::FixtureDns(dns)));
    let verdict = auth.verify_dkim(wire.as_bytes()).await;
    assert_eq!(verdict.result, expected, "{name}");
    assert_eq!(verdict.signed_len, len, "{name}");
    if expected == "pass" {
        assert_eq!(verdict.domain, DOMAIN, "{name}");
        assert_eq!(verdict.domains, [DOMAIN], "{name}");
        assert_eq!(verdict.canonical, mode, "{name}");
    } else {
        assert!(verdict.domains.is_empty(), "{name}");
        if !mode.is_empty() {
            assert_eq!(verdict.domain, DOMAIN, "{name}");
            assert_eq!(verdict.canonical, mode, "{name}");
        }
    }
}

#[tokio::test]
async fn dkim_signed_headers_and_body_lengths() {
    let wire = message(BODY);
    let relaxed = rsa_message();
    check("unsigned", &wire, dns(), "none", "", 0).await;
    check("rsa", &relaxed, dns(), "pass", RELAXED, 0).await;
    let simple = signed(&wire, BODY, SIMPLE, "", RSA);
    check("simple", &simple, dns(), "pass", SIMPLE, 0).await;
    for (name, variant) in [
        (
            "header whitespace",
            wire.replace("Subject: DKIM fixture", "suBJect:   DKIM\r\n \tfixture \t"),
        ),
        (
            "body relaxation",
            wire.replace(BODY, "body \tline  \r\nsecond line\t\r\n\r\n"),
        ),
    ] {
        check(
            name,
            &relaxed.replace(&wire, &variant),
            dns(),
            "pass",
            RELAXED,
            0,
        )
        .await;
        check(
            name,
            &simple.replace(&wire, &variant),
            dns(),
            "fail",
            SIMPLE,
            0,
        )
        .await;
    }
    let expired = signed(&wire, BODY, RELAXED, "t=1; x=2; ", RSA);
    check("expired", &expired, dns(), "fail", RELAXED, 0).await;
    // The strict verifier rejects every nonzero l= so a partial signature
    // can never authenticate the rest of a message.
    let limited = signed(&wire, "body", RELAXED, "l=4; ", RSA);
    check("signed prefix", &limited, dns(), "permerror", "", 0).await;
    check(
        "tail outside l=",
        &limited.replace("second line", "untrusted tail"),
        dns(),
        "permerror",
        "",
        0,
    )
    .await;
    check(
        "tampered prefix",
        &limited.replace("body line", "Body line"),
        dns(),
        "permerror",
        "",
        0,
    )
    .await;
    let empty = signed(&message(""), "", RELAXED, "l=0; ", RSA);
    check("empty body", &empty, dns(), "pass", RELAXED, 0).await;
    check(
        "tampered body",
        &relaxed.replace("second line", "modified"),
        dns(),
        "fail",
        RELAXED,
        0,
    )
    .await;
    check(
        "tampered header",
        &relaxed.replace("DKIM fixture", "modified"),
        dns(),
        "fail",
        RELAXED,
        0,
    )
    .await;

    let preceding_bad = format!("DKIM-Signature: d=other.test; s=bad; a=rsa-sha1\r\n{relaxed}");
    check(
        "valid second signature",
        &preceding_bad,
        dns(),
        "pass",
        RELAXED,
        0,
    )
    .await;
    let unsupported = relaxed.lines().next().unwrap().replace(RSA, "rsa-sha1");
    check(
        "RSA-SHA1 before RSA-SHA256",
        &format!("{unsupported}\r\n{relaxed}"),
        dns(),
        "pass",
        RELAXED,
        0,
    )
    .await;
    let duplicate_from = relaxed.replace("To: alice", "From: other@elsewhere.test\r\nTo: alice");
    check("duplicate from", &duplicate_from, dns(), "fail", RELAXED, 0).await;
}

#[tokio::test]
async fn dkim_key_discovery_and_signature_errors() {
    let valid = rsa_message();
    for (name, records, expected) in [
        ("nxdomain", json!(null), "permerror"),
        ("temporary", json!("temporary"), "temperror"),
        ("no key", json!(["v=spf1 +all"]), "permerror"),
        ("revoked", json!(["v=DKIM1; k=rsa; p="]), "fail"),
        (
            "invalid base64",
            json!(["v=DKIM1; k=rsa; p=%%%"]),
            "permerror",
        ),
        (
            "invalid public key",
            json!(["v=DKIM1; k=rsa; p=YWJj"]),
            "fail",
        ),
    ] {
        check(name, &valid, json!({(QUERY):records}), expected, RELAXED, 0).await;
    }
    for (name, variant, expected) in [
        (
            "missing selector",
            format!(
                "DKIM-Signature: d={DOMAIN}; a=rsa-sha256\r\n{}",
                message(BODY)
            ),
            "permerror",
        ),
        ("rsa-sha1", valid.replace(RSA, "rsa-sha1"), "permerror"),
        (
            "unsupported algorithm",
            valid.replace(RSA, "unknown"),
            "permerror",
        ),
        (
            "unsupported canonicalization",
            valid.replace(RELAXED, "unknown/unknown"),
            "permerror",
        ),
        ("bad signature", valid.replace("; b=", "; b=AAAA"), "fail"),
        (
            "duplicate domain",
            valid.replace("; d=", "; d=other.test; d="),
            "fail",
        ),
        (
            "unsigned tags",
            valid.replace("; b=", "; q=invalid; i=forged@victim.test; z=whatever; b="),
            "fail",
        ),
    ] {
        check(name, &variant, dns(), expected, "", 0).await;
    }
}

#[tokio::test]
async fn dkim_ed25519_authenticates_the_digest_and_requires_the_right_key_type() {
    let key = STANDARD.encode(ed_key().raw_public_key().unwrap());
    let ed_dns = json!({(QUERY):[format!("v=DKIM1; k=ed25519; p={key}")]});
    let wire = message(BODY);
    let ed = signed(&wire, BODY, RELAXED, "", "ed25519-sha256");
    check("Ed25519", &ed, ed_dns.clone(), "pass", RELAXED, 0).await;
    let direct = signed(&wire, BODY, RELAXED, "", "ed-direct");
    check("raw input", &direct, ed_dns.clone(), "fail", RELAXED, 0).await;
    check(
        "RSA signature with Ed25519 key",
        &rsa_message(),
        ed_dns,
        "fail",
        RELAXED,
        0,
    )
    .await;
    check(
        "Ed25519 signature with RSA key",
        &ed,
        dns(),
        "fail",
        RELAXED,
        0,
    )
    .await;
}

#[tokio::test]
async fn network_dns_preserves_txt_records_and_orders_mx_by_priority() {
    use hickory_resolver::{
        config::{NameServerConfig, ResolverConfig},
        net::runtime::TokioRuntimeProvider,
        proto::{
            op::{Message, ResponseCode},
            rr::{
                rdata::{A, MX, TXT},
                Name, RData, Record, RecordType,
            },
        },
    };
    use setjoin_smtp::mail_auth::{Dns, DnsError, DnsType, SystemDns};
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    struct Peer(tokio::task::JoinHandle<()>);
    impl Drop for Peer {
        fn drop(&mut self) {
            self.0.abort()
        }
    }
    let _peer = Peer(tokio::spawn(async move {
        let mut buffer = [0; 4096];
        loop {
            let (n, peer) = socket.recv_from(&mut buffer).await.unwrap();
            let query = Message::from_vec(&buffer[..n]).unwrap();
            let question = &query.queries[0];
            let mut reply = Message::response(query.metadata.id, query.metadata.op_code);
            reply.metadata.recursion_available = true;
            reply.add_query(question.clone());
            let name = question.name.to_utf8();
            let records = match (name.as_str(), question.query_type) {
                ("txt.smtp2.test.", RecordType::TXT) => vec![
                    RData::TXT(TXT::new(vec![
                        "v=spf1 ".into(),
                        "ip4:127.0.0.1 -all".into(),
                    ])),
                    RData::TXT(TXT::new(vec!["unrelated".into()])),
                ],
                ("invalid.smtp2.test.", RecordType::TXT) => {
                    vec![RData::TXT(TXT::from_bytes(vec![b"v=spf1 ", b"\xff"]))]
                }
                ("utf8.smtp2.test.", RecordType::TXT) => {
                    vec![RData::TXT(TXT::from_bytes(vec![b"caf\xc3", b"\xa9"]))]
                }
                ("mx.smtp2.test.", RecordType::MX) => vec![
                    RData::MX(MX::new(100, Name::from_ascii("late.test.").unwrap())),
                    RData::MX(MX::new(10, Name::from_ascii("early.test.").unwrap())),
                ],
                ("a.smtp2.test.", RecordType::A) => vec![RData::A(A::new(192, 0, 2, 1))],
                ("nodata.smtp2.test.", _) => vec![],
                ("temporary.smtp2.test.", _) => {
                    reply.metadata.response_code = ResponseCode::ServFail;
                    vec![]
                }
                _ => {
                    reply.metadata.response_code = ResponseCode::NXDomain;
                    vec![]
                }
            };
            for data in records {
                reply.add_answer(Record::from_rdata(question.name.clone(), 30, data));
            }
            socket
                .send_to(&reply.to_vec().unwrap(), peer)
                .await
                .unwrap();
        }
    }));
    let mut server = NameServerConfig::udp(addr.ip());
    for connection in &mut server.connections {
        connection.port = addr.port()
    }
    let resolver = hickory_resolver::Resolver::builder_with_config(
        ResolverConfig::from_name_servers(vec![server]),
        TokioRuntimeProvider::default(),
    )
    .build()
    .unwrap();
    let dns = SystemDns::from_resolver(resolver);
    assert_eq!(dns.has_a_record("a.smtp2.test").await, Ok(true));
    assert_eq!(dns.has_a_record("nodata.smtp2.test.").await, Ok(false));
    assert_eq!(
        dns.has_a_record("temporary.smtp2.test").await,
        Err(DnsError::Temporary)
    );
    assert_eq!(
        dns.lookup(DnsType::Txt, "utf8.smtp2.test").await.unwrap(),
        vec!["café"]
    );
    assert_eq!(
        dns.lookup(DnsType::Txt, "invalid.smtp2.test").await,
        Err(DnsError::Temporary)
    );
    assert_eq!(
        dns.lookup(DnsType::Txt, "txt.smtp2.test").await.unwrap(),
        vec!["v=spf1 ip4:127.0.0.1 -all", "unrelated"]
    );
    assert_eq!(
        dns.lookup(DnsType::Txt, "missing.smtp2.test").await,
        Err(DnsError::NotFound)
    );
    assert_eq!(
        dns.lookup(DnsType::Txt, "nodata.smtp2.test").await,
        Err(DnsError::NotFound)
    );
    assert_eq!(
        dns.lookup(DnsType::Txt, "temporary.smtp2.test").await,
        Err(DnsError::Temporary)
    );
    assert_eq!(
        dns.lookup(DnsType::Mx, "mx.smtp2.test").await.unwrap(),
        vec!["early.test.", "late.test."]
    );
}

// Verify the emitted field using OpenSSL over the header order the signature
// commits to. The underlying clear text and canonical body are independent
// inputs. The signed fields include absent headers so adding them breaks it.
fn verify_signed(header: &str, canonical_body: &str) {
    use openssl::{hash::MessageDigest, sha::sha256, sign::Verifier};
    use std::collections::{BTreeMap, BTreeSet};
    let value = header
        .strip_prefix("DKIM-Signature: ")
        .unwrap()
        .strip_suffix("\r\n")
        .unwrap();
    assert!(value
        .split("\r\n")
        .skip(1)
        .all(|s| s.starts_with([' ', '\t'])));
    let unfolded = value.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
    let mut tags = BTreeMap::new();
    for item in unfolded.split(';').map(str::trim).filter(|s| !s.is_empty()) {
        let (k, v) = item.split_once('=').unwrap();
        assert!(tags.insert(k, v.replace(' ', "")).is_none(), "repeated {k}");
    }
    assert_eq!(tags["v"], "1");
    assert_eq!(tags["d"], "dmarc.smtp2.test");
    assert_eq!(tags["s"], "current");
    assert_eq!(tags["a"], RSA);
    assert_eq!(tags["c"], RELAXED);
    let issued = tags["t"].parse::<u64>().unwrap();
    let expires = tags["x"].parse::<u64>().unwrap();
    assert_eq!(expires - issued, 7 * 24 * 3600);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    assert!((issued..expires).contains(&now));
    assert_eq!(
        tags["bh"],
        STANDARD.encode(sha256(canonical_body.as_bytes()))
    );
    let fields = tags["h"].to_ascii_lowercase();
    let mut names = BTreeSet::from([
        "from",
        "to",
        "cc",
        "subject",
        "date",
        "message-id",
        "in-reply-to",
        "references",
        "mime-version",
        "content-type",
    ]);
    let mut canonical = String::new();
    for field in fields.split(':') {
        assert!(names.remove(field), "unexpected or duplicate {field}");
        canonical.push_str(match field {
            "from" => "from:sender@dmarc.smtp2.test\r\n",
            "to" => "to:alice@smtp1.test\r\n",
            "subject" => "subject:outbound signed fixture\r\n",
            "date" => "date:Thu, 10 Sep 2026 10:00:00 +0000\r\n",
            "message-id" => "message-id:<sign@smtp2.test>\r\n",
            _ => "",
        });
    }
    assert!(names.is_empty(), "missing coverage {names:?}");
    canonical.push_str("dkim-signature:");
    let (before, signature) = unfolded.split_once("b=").unwrap();
    canonical.push_str(before);
    canonical.push_str("b=");
    if let Some((_, after)) = signature.split_once(';') {
        canonical.push(';');
        canonical.push_str(after);
    }
    let key = rsa();
    let mut verifier = Verifier::new(MessageDigest::sha256(), &key).unwrap();
    assert!(
        verifier
            .verify_oneshot(&STANDARD.decode(&tags["b"]).unwrap(), canonical.as_bytes())
            .unwrap(),
        "DKIM signature over canonical headers"
    );
}

const HEADERS:&str="From: sender@dmarc.smtp2.test\r\nTo: alice@smtp1.test\r\nSubject: outbound signed fixture\r\nDate: Thu, 10 Sep 2026 10:00:00 +0000\r\nMessage-Id: <sign@smtp2.test>\r\n\r\n";
const TEXT: &str = "first line\r\n.dot line\r\n";

#[test]
fn signer_covers_canonical_empty_whitespace_and_dot_lines() {
    use setjoin_smtp::mail_auth::Loaded;
    let signer = Loaded::new(
        "dmarc.smtp2.test",
        "current",
        RSA,
        include_str!("../oracle/auth-fixture/rsa.pem"),
    )
    .unwrap();
    for (body, canonical) in [
        (TEXT, TEXT),
        ("", ""),
        ("first \t line  \t\r\n.dot line\r\n", TEXT),
    ] {
        let raw = format!("{HEADERS}{body}");
        let header = signer.dkim_header(raw.as_bytes()).unwrap();
        verify_signed(&header, canonical);
    }
}

#[tokio::test]
async fn outbound_signer_uses_active_schema_and_recognized_key_encodings() {
    use setjoin_conformance::harness::Db;
    use setjoin_smtp::mail_auth::sign_outbound;
    let db = Db::for_case("smtp-signing").expect("isolated SMTP database");
    let owner = db.connect().await.unwrap();
    let worker = setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap();
    let domain: i64 = owner
        .query_one(
            "INSERT INTO domains(name,is_local) VALUES ('dmarc.smtp2.test',true) RETURNING id",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let cleartext = format!("{HEADERS}{TEXT}");
    let input = cleartext.as_bytes();
    let sender = "sender@dmarc.smtp2.test";
    assert_eq!(sign_outbound(&worker, sender, input, false).await, input);
    let key = rsa();
    let pkcs1 = String::from_utf8(key.rsa().unwrap().private_key_to_pem().unwrap()).unwrap();
    let pkcs8 = String::from_utf8(key.private_key_to_pem_pkcs8().unwrap()).unwrap();
    for (pem, active, sign) in [
        (pkcs1.as_str(), true, true),
        (&pkcs1, false, false),
        ("invalid PEM", true, false),
        (&pkcs8, true, true),
    ] {
        owner.execute(
            "INSERT INTO domain_signing_keys(domain_id,selector,algorithm,public_key_pem,private_key_pem,active)
             VALUES ($1,'current','rsa-sha256','test-only',$2,$3)",
            &[&domain,&pem,&active]
        ).await.unwrap();
        let output = sign_outbound(&worker, sender, input, false).await;
        if sign {
            let header = output.strip_suffix(input).unwrap();
            verify_signed(std::str::from_utf8(header).unwrap(), TEXT);
        } else {
            assert_eq!(output, input);
        }
        owner
            .execute(
                "DELETE FROM domain_signing_keys WHERE domain_id=$1",
                &[&domain],
            )
            .await
            .unwrap();
    }
    owner
        .execute("DELETE FROM domains WHERE id=$1", &[&domain])
        .await
        .unwrap();
}

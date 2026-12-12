//! Containerised independent SMTP client against the real listener/database.
#[path = "support/auth_blobs.rs"]
mod auth_blobs;
#[path = "support/auth_dns.rs"]
mod auth_dns;
#[path = "support/dkim.rs"]
mod dkim;
use base64::{engine::general_purpose::STANDARD, Engine};
use mailparse::MailHeaderMap;
use sha2::{Digest, Sha256};
use std::{process::Command, sync::Arc};
use tokio::{net::TcpListener, sync::watch};
use tokio_rustls::rustls::{
    pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
    ServerConfig,
};
/// Pinned in `.github/ci/images.lock` and preloaded by the lane (`scripts/build-interop-images.sh`
/// on a dev host); the test never builds, tags or removes images (#141).
const IMAGE: &str = "setjoin-interop-smtp:local";
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn test_smtp_container_clients() {
    let Some(db) = setjoin_conformance::harness::Db::for_case("smtp1-container") else {
        return;
    };
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let pid = std::process::id();
    eprintln!("pinned client image {IMAGE}; --rm client gofree-smtp6-interop-{pid}");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    let (stop, rx) = watch::channel(false);
    let mut tasks = Vec::new();
    let mut ports = Vec::new();
    let cert = CertificateDer::pem_slice_iter(include_bytes!(
        "../../../../tests/conformance/directory-sync/ldap-fixture/server.pem"
    ))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!(
        "../../../../tests/conformance/directory-sync/ldap-fixture/server.p8"
    ))
    .unwrap();
    let tls = Arc::new(
        ServerConfig::builder_with_provider(setjoin_tls::standard_server_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert, key)
            .unwrap(),
    );
    let blobs = Arc::new(auth_blobs::Blobs::default());
    let mut dns = dkim::dns();
    dns["txt:remote.test"] = serde_json::json!(["v=spf1 +all"]);
    dns["txt:_dmarc.remote.test"] = serde_json::json!(["v=DMARC1; p=reject"]);
    dns["txt:dkim.smtp2.test"] = serde_json::json!(["v=spf1 -all"]);
    dns["txt:_dmarc.dkim.smtp2.test"] = serde_json::json!(["v=DMARC1; p=reject"]);
    for implicit in [false, true] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        ports.push(l.local_addr().unwrap().port());
        let server = setjoin_smtp::Server::new()
            .with_database(setjoin_pg::WorkerPool::from_dsn(db.worker_dsn(), 8).unwrap())
            .with_blob_store(blobs.clone())
            .with_mail_auth(setjoin_smtp::mail_auth::MailAuth::new(
                setjoin_smtp::mail_auth::Features {
                    spf: true,
                    dkim: true,
                    dmarc: true,
                    arc: true,
                },
                Arc::new(auth_dns::FixtureDns(dns.clone())),
            ));
        let server = if implicit {
            server.with_tls(tls.clone())
        } else {
            server
        };
        tasks.push(tokio::spawn(Arc::new(server).serve(l, rx.clone())));
    }
    let image_name = IMAGE.to_string();
    let script = format!(
        "{}:/smtp2-client.py:ro",
        root.join("tests/interop_client.py").display()
    );
    let ca = format!(
        "{}:/smtp2-ca.pem:ro",
        root.join("../../../tests/conformance/directory-sync/ldap-fixture/ca.pem")
            .canonicalize()
            .unwrap()
            .display()
    );
    let signed_path =
        std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("smtp-interop-{pid}.eml"));
    let signed_wire = dkim::rsa_message();
    std::fs::write(&signed_path, &signed_wire).unwrap();
    let signed_fixture = format!("{}:/smtp2-dkim.eml:ro", signed_path.display());
    let out = tokio::task::spawn_blocking(move || {
        Command::new("docker")
            .args([
                "run",
                "--pull",
                "never",
                "--rm",
                "--name",
                &format!("gofree-smtp6-interop-{pid}"),
                "--label",
                "org.setjoin.task=gofree-smtp6",
                "--network",
                "host",
                "-v",
                &script,
                "-v",
                &ca,
                "-v",
                &signed_fixture,
                "--entrypoint",
                "timeout",
                &image_name,
                "30",
                "python3",
                "/smtp2-client.py",
                &ports[0].to_string(),
                &ports[1].to_string(),
            ])
            .output()
    })
    .await
    .unwrap()
    .unwrap();
    std::fs::remove_file(signed_path).unwrap();
    stop.send(true).unwrap();
    for task in tasks {
        task.await.unwrap().unwrap();
    }
    let rows=owner.query("SELECT message_id,body_text,spf_result,dkim_result,dmarc_result,raw_ref,size_bytes FROM messages WHERE mailbox_id=9348021 ORDER BY message_id",&[]).await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    assert!(
        out.status.success(),
        "SMTP container: {}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        rows.len(),
        4,
        "three client deliveries and a real Postfix MTA delivery"
    );
    let blobs = blobs.0.lock().unwrap();
    assert_eq!(blobs.len(), 4);
    for (row, id) in rows.into_iter().zip([
        "<smtp1-interop-plain@remote.test>",
        "<smtp1-interop-postfix@remote.test>",
        "<smtp1-interop-tls@remote.test>",
        "<smtp2-interop-dkim@remote.test>",
    ]) {
        assert_eq!(row.get::<_, String>(0), id);
        let signed = id == "<smtp2-interop-dkim@remote.test>";
        let body = if signed {
            dkim::BODY
        } else {
            ".dot-stuffed line\r\nhello\r\n"
        };
        assert_eq!(row.get::<_, String>(1), body.trim_end());
        let key: String = row.get(5);
        let raw = STANDARD.decode(&blobs[&key]).unwrap();
        assert_eq!(key, format!("inbound/{:x}", Sha256::digest(&raw)));
        assert_eq!(row.get::<_, i64>(6), raw.len() as i64);
        let msg = mailparse::parse_mail(&raw).unwrap();
        assert_eq!(msg.headers.get_first_value("Message-ID").unwrap(), id);
        assert_eq!(msg.get_body_raw().unwrap(), body.as_bytes());
        if signed {
            assert_eq!(raw, signed_wire.as_bytes());
        } else {
            assert_eq!(
                msg.headers.get_first_value("From").unwrap(),
                "Sender <sender@remote.test>"
            );
            assert_eq!(
                msg.headers.get_first_value("To").unwrap(),
                "Alice <alice@smtp1.test>"
            );
        }
        assert_eq!(
            row.get::<_, String>(2),
            if signed { "fail" } else { "pass" }
        );
        assert_eq!(
            row.get::<_, String>(3),
            if signed { "pass" } else { "none" }
        );
        assert_eq!(row.get::<_, String>(4), "pass");
    }
}

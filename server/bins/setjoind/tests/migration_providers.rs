//! Provider protocol seams: real HTTPS source, authentication and bounded pages.
use setjoin_admin_adapters::migration_runner::ews::{EwsConfig, EwsConnector};

#[tokio::test]
async fn ews_rejects_non_https_before_authentication() {
    let cfg = EwsConfig {
        server_url: "http://exchange.example/EWS".into(),
        ..Default::default()
    };
    assert_eq!(
        EwsConnector::new(cfg).err().unwrap(),
        "invalid EWS server URL: EWS server URL must use https scheme"
    );
}
use crate::common;
use crate::fake_microsoft;

#[tokio::test]
async fn ews_https_session_enumerates_mail_calendar_contacts_and_checkpoints(
) -> Result<(), common::BoxError> {
    let peer = fake_microsoft::Peer::start("127.0.0.1:0", "success").await?;
    let cfg = EwsConfig {
        server_url: format!("https://ews.mbox7.test:{}/EWS", peer.address.port()),
        username: "DOMAIN\\service".into(),
        password: "pw".into(),
        impersonate_as: "source@example.test".into(),
        ..Default::default()
    };
    let mut source = EwsConnector::with_client(cfg, peer.client.clone())?;
    source.test_connection().await?;
    let mut batches = vec![];
    while let Some(batch) = source.next_batch().await? {
        batches.push(batch);
    }
    assert_eq!(batches.len(), 3);
    assert_eq!(batches[0].items[0].raw, fake_microsoft::MAIL.as_bytes());
    assert_eq!(batches[1].items[0].ics, fake_microsoft::ICS);
    assert_eq!(batches[2].items[0].vcf, fake_microsoft::VCF);
    assert_eq!(batches[0].items[0].object_id, "inbox-item");
    assert_eq!(batches[0].items[0].version, "v1");
    assert!(
        matches!(&batches[2].checkpoint, setjoin_admin_adapters::migration_runner::Checkpoint::Delta {scope,kind,value,..} if scope=="contacts" && *kind=="ews_sync_state" && value=="state-contacts")
    );
    assert!(peer
        .seen
        .lock()
        .unwrap()
        .iter()
        .all(|r| r["anchor"] == "source@example.test"));
    Ok(())
}

#[tokio::test]
async fn ews_expired_watermark_requires_a_fresh_session() -> Result<(), common::BoxError> {
    let bind = format!("{}:0", std::net::Ipv4Addr::LOCALHOST);
    for code in ["ErrorInvalidSyncStateData", "ErrorInvalidWatermark"] {
        let peer = fake_microsoft::Peer::start(&bind, code).await?;
        let cfg = EwsConfig {
            server_url: format!("https://ews.mbox7.test:{}/EWS", peer.address.port()),
            ..Default::default()
        };
        let mut source = EwsConnector::with_client(cfg.clone(), peer.client.clone())?;
        let saved = ("inbox".into(), "ews_sync_state".into(), "restored".into());
        source.restore(&Default::default(), &[saved])?;
        for _ in 0..2 {
            assert_eq!(
                source.next_batch().await.err().as_deref(),
                Some("EWS SyncState is invalid or expired; full resync required")
            );
        }
        {
            let seen = peer.seen.lock().unwrap();
            assert_eq!(seen.len(), 2);
            assert_eq!(seen[0]["operation"], "FindFolder");
            assert_eq!(seen[1]["operation"], "SyncFolderItems");
        }

        // A separately started full sync must include the rejected folder.
        let mut fresh = EwsConnector::with_client(cfg, peer.client.clone())?;
        let mut ids = Vec::new();
        while let Some(batch) = fresh.next_batch().await? {
            ids.extend(batch.items.into_iter().map(|item| item.object_id));
        }
        assert_eq!(ids, ["inbox-item", "calendar-item", "contacts-item"]);
    }
    Ok(())
}

#[tokio::test]
async fn m365_https_session_uses_oauth_and_resolves_one_mailbox() -> Result<(), common::BoxError> {
    use setjoin_admin_adapters::migration_runner::m365::{M365Config, M365Connector};
    let peer = fake_microsoft::Peer::start("127.0.0.1:0", "success").await?;
    let cfg = M365Config {
        client_id: "client".into(),
        client_secret: "secret".into(),
        tenant_id: "tenant".into(),
        cloud: "global".into(),
        source_email: "source@example.test".into(),
        source_user_id: String::new(),
    };
    let mut source = M365Connector::with_client(cfg, peer.client.clone());
    let identity = source.identity().await?;
    assert_eq!(identity.0, "m365:source-user");
    let mut items = vec![];
    while let Some(batch) = source.next_batch().await? {
        items.extend(batch.items);
    }
    assert_eq!(items.len(), 3);
    assert!(items
        .iter()
        .any(|i| i.raw == fake_microsoft::MAIL.as_bytes()));
    assert!(items.iter().any(|i| i.ics.contains("UID:graph-event\r\n")));
    assert!(items
        .iter()
        .any(|i| i.vcf.contains("UID:contact-1\r\n") && i.vcf.contains("FN:Graph contact\r\n")));
    let seen = peer.seen.lock().unwrap();
    assert!(seen.iter().any(|r| r["path"]
        .as_str()
        .unwrap()
        .contains("/tenant/oauth2/v2.0/token")));
    assert_eq!(
        seen.iter()
            .filter(|r| r["path"]
                .as_str()
                .unwrap()
                .contains("/users/source%40example.test?"))
            .count(),
        1
    );
    assert!(seen
        .iter()
        .filter(|r| r["path"].as_str().unwrap().contains("/messages/"))
        .all(|r| r["prefer"] == "IdType=\"ImmutableId\""));
    Ok(())
}

#[tokio::test]
async fn ews_negotiates_connection_bound_authentication() -> Result<(), common::BoxError> {
    let peer = fake_microsoft::Peer::start("127.0.0.1:0", "negotiate").await?;
    let cfg = EwsConfig {
        server_url: format!("https://ews.mbox7.test:{}/EWS", peer.address.port()),
        username: "DOMAIN\\service".into(),
        password: "pw".into(),
        ..Default::default()
    };
    EwsConnector::with_client(cfg, peer.client.clone())?
        .test_connection()
        .await?;
    let seen = peer.seen.lock().unwrap();
    assert_eq!(seen.len(), 3);
    assert!(seen
        .iter()
        .all(|r| r["connection"] == seen[0]["connection"]));
    assert!(seen[1]["authorization"]
        .as_str()
        .unwrap()
        .starts_with("Negotiate "));
    assert!(seen[2]["authorization"]
        .as_str()
        .unwrap()
        .starts_with("Negotiate "));
    // Every request uses the real HTTPS handshake and the recorded provider frame.
    Ok(())
}

/// #317 item 5: EWS falls back to HTTPS Basic auth when the server challenges with Basic
/// (either directly or after Negotiate fails with 401).
#[tokio::test]
async fn ews_basic_auth_fallback_succeeds_over_https() -> Result<(), common::BoxError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use http_body_util::BodyExt;
    use hyper::{Request, Response};
    use std::sync::{Arc, Mutex};
    use tokio_rustls::{
        rustls::{self, pki_types::PrivatePkcs8KeyDer},
        TlsAcceptor,
    };

    const INBOX_RESPONSE: &str = r#"<s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"
        xmlns:m="http://schemas.microsoft.com/exchange/services/2006/messages"
        xmlns:t="http://schemas.microsoft.com/exchange/services/2006/types">
        <s:Body><m:GetFolderResponse><m:ResponseMessages>
        <m:GetFolderResponseMessage ResponseClass="Success">
        <m:ResponseCode>NoError</m:ResponseCode>
        <m:Folders><t:Folder><t:FolderId Id="inbox"/></t:Folder></m:Folders>
        </m:GetFolderResponseMessage></m:ResponseMessages></m:GetFolderResponse></s:Body>
        </s:Envelope>"#;

    for challenge_header in ["Basic realm=\"EWS\"", "Negotiate, Basic realm=\"EWS\""] {
        let rcgen::CertifiedKey { cert, signing_key } =
            rcgen::generate_simple_self_signed(vec!["ews.mbox7.test".into()])?;
        let ca = cert.pem();
        let config =
            rustls::ServerConfig::builder_with_provider(setjoin_tls::standard_server_provider())
                .with_safe_default_protocol_versions()?
                .with_no_client_auth()
                .with_single_cert(
                    vec![cert.der().clone()],
                    PrivatePkcs8KeyDer::from(signing_key.serialize_der()).into(),
                )?;
        let acceptor = TlsAcceptor::from(Arc::new(config));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let address = listener.local_addr()?;
        let expected_basic = format!("Basic {}", STANDARD.encode("DOMAIN\\service:pw"));
        let auths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec![]));
        let log = auths.clone();
        let header = challenge_header.to_owned();
        let expected = expected_basic.clone();
        let server = tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                let (acceptor, log, header, expected) = (
                    acceptor.clone(),
                    log.clone(),
                    header.clone(),
                    expected.clone(),
                );
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(socket).await else {
                        return;
                    };
                    let svc =
                        hyper::service::service_fn(move |r: Request<hyper::body::Incoming>| {
                            let (log, header, expected) =
                                (log.clone(), header.clone(), expected.clone());
                            async move {
                                let auth = r
                                    .headers()
                                    .get("authorization")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("")
                                    .to_owned();
                                let _ = r.into_body().collect().await;
                                log.lock().unwrap().push(auth.clone());
                                if auth == expected {
                                    return Ok::<_, std::convert::Infallible>(
                                        Response::builder()
                                            .status(200)
                                            .header("content-type", "text/xml")
                                            .body(common::full(INBOX_RESPONSE))
                                            .unwrap(),
                                    );
                                }
                                if let Some(tok) = auth
                                    .strip_prefix("Negotiate ")
                                    .and_then(|v| STANDARD.decode(v).ok())
                                {
                                    let kind = tok
                                        .get(8..12)
                                        .and_then(|b| b.try_into().ok())
                                        .map(u32::from_le_bytes);
                                    if kind == Some(1) {
                                        // Send a valid NTLM Type 2 challenge (with 4-byte MsvAvEOL TargetInfo),
                                        // then reject Type 3 with 401+Basic so the client exercises Basic fallback.
                                        let mut chal = b"NTLMSSP\0".to_vec();
                                        chal.extend(2u32.to_le_bytes()); // Type 2
                                        chal.extend([0u8; 4]); // TargetNameLen/MaxLen = 0
                                        chal.extend(48u32.to_le_bytes()); // TargetNameOffset = 48
                                        chal.extend(0x0088_0205u32.to_le_bytes()); // Flags (with TARGET_INFO)
                                        chal.extend([0x12; 8]); // ServerChallenge
                                        chal.extend([0u8; 8]); // Reserved
                                        chal.extend(4u16.to_le_bytes()); // TargetInfoLen = 4
                                        chal.extend(4u16.to_le_bytes()); // TargetInfoMaxLen = 4
                                        chal.extend(48u32.to_le_bytes()); // TargetInfoOffset = 48
                                        chal.extend([0u8; 4]); // MsvAvEOL (AvId=0, AvLen=0)
                                        return Ok(Response::builder()
                                            .status(401)
                                            .header(
                                                "www-authenticate",
                                                format!("Negotiate {}", STANDARD.encode(chal)),
                                            )
                                            .body(common::full(""))
                                            .unwrap());
                                    }
                                }
                                Ok(Response::builder()
                                    .status(401)
                                    .header("www-authenticate", header)
                                    .body(common::full(""))
                                    .unwrap())
                            }
                        });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(hyper_util::rt::TokioIo::new(tls), svc)
                        .await;
                });
            }
        });

        setjoin_tls::install_default_provider();
        let client = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(reqwest::Certificate::from_pem(ca.as_bytes())?)
            .resolve("ews.mbox7.test", address)
            .build()?;
        let cfg = EwsConfig {
            server_url: format!("https://ews.mbox7.test:{}/EWS", address.port()),
            username: "DOMAIN\\service".into(),
            password: "pw".into(),
            ..Default::default()
        };
        EwsConnector::with_client(cfg, client)?
            .test_connection()
            .await
            .map_err(|e| format!("Basic fallback failed for {challenge_header}: {e}"))?;
        server.abort();
        let seen = auths.lock().unwrap();
        assert!(seen.first().is_some_and(String::is_empty));
        assert_eq!(
            seen.iter().any(|auth| auth.starts_with("Negotiate ")),
            challenge_header.starts_with("Negotiate")
        );
        assert_eq!(
            seen.last().map(String::as_str),
            Some(expected_basic.as_str()),
            "expected final request to authenticate with Basic for {challenge_header}"
        );
    }
    Ok(())
}

/// #317 item 6: EWS folder discovery propagates provider errors (HTTP 403/500, SOAP errors)
/// instead of silently skipping them and returning an empty batch.
#[tokio::test]
async fn ews_discovery_surfaces_provider_errors() -> Result<(), common::BoxError> {
    let peer = fake_microsoft::Peer::start("127.0.0.1:0", "http-error").await?;
    let cfg = EwsConfig {
        server_url: format!("https://ews.mbox7.test:{}/EWS", peer.address.port()),
        username: "DOMAIN\\service".into(),
        password: "pw".into(),
        ..Default::default()
    };
    let mut source = EwsConnector::with_client(cfg, peer.client.clone())?;
    let err = match source.next_batch().await {
        Err(e) => e,
        Ok(_) => panic!("HTTP 403 during EWS folder discovery must return an error"),
    };
    assert!(
        err.contains("EWS HTTP 403"),
        "expected HTTP 403 discovery error, got: {err}"
    );
    Ok(())
}

//! The wire client against the in-process fake directory: both transports,
//! paging, manager anchors, bind classes and discovery.
use setjoin_conformance::ldap_fake::{Entry, FakeLdap, Transport, CA_PEM};
use setjoin_directory_sync::ad::{AdCheckpoint, AdClient, ClientConfig};
use setjoin_directory_sync::ldap::{ClientError, LdapClient};

/// Written once per process: parallel cases re-truncating one shared file let a
/// concurrent handshake read it empty (`UnknownIssuer`).
fn trust() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let path = std::env::temp_dir().join(format!(
            "setjoin-ldap-fixture-ca-{}.pem",
            std::process::id()
        ));
        std::fs::write(&path, CA_PEM).unwrap();
        std::env::set_var("SSL_CERT_FILE", path);
    });
}

fn people(n: usize) -> Vec<Entry> {
    (0..n)
        .map(|i| {
            Entry::new(
                &format!("uid=u{i:03},ou=people,dc=example,dc=test"),
                &[
                    ("objectClass", "person"),
                    ("mail", &format!("u{i:03}@example.test")),
                    ("entryUUID", &format!("uuid-{i:03}")),
                    ("manager", "uid=u000,ou=people,dc=example,dc=test"),
                    ("modifyTimestamp", &format!("202601010000{:02}Z", i % 60)),
                ],
            )
        })
        .collect()
}

async fn run(transport: Transport) {
    trust();
    let server = FakeLdap::start(transport).await.unwrap();
    server.set_credentials("cn=svc,dc=example,dc=test", "pw");
    server.set_entries(people(7));
    let mut client = LdapClient::new(
        "127.0.0.1",
        server.addr.port() as i64,
        transport == Transport::Ldaps,
        "cn=svc,dc=example,dc=test",
        "pw",
        "dc=example,dc=test",
    );
    client.set_subject_attribute("entryUUID").unwrap();
    let mut ldap = client.connect().await.unwrap();
    client.bind(&mut ldap).await.unwrap();
    let before = server.log();
    assert!(matches!(
        client.search_users(&mut ldap, "", u32::MAX).await,
        Err(ClientError::Search(_))
    ));
    assert_eq!(server.log(), before);
    let users = client.search_users(&mut ldap, "", 3).await.unwrap();
    assert_eq!(users.len(), 7);
    assert_eq!(users[1].immutable_subject, "uuid-001");
    assert_eq!(users[1].manager_subject, "uuid-000");
    let log = server.log();
    // Three pages of size 3 for seven entries.
    assert_eq!(
        log.iter()
            .filter(|l| l.contains("filter=(objectClass=person)"))
            .count(),
        3,
        "{log:?}"
    );
}

async fn ad_directory() -> (FakeLdap, AdClient) {
    trust();
    let server = FakeLdap::start(Transport::Ldaps).await.unwrap();
    let config = ClientConfig {
        host: server.addr.ip().to_string(),
        port: i64::from(server.addr.port()),
        transport: "ldaps".into(),
        base_dn: "dc=example,dc=test".into(),
        bind_dn: "cn=svc".into(),
        password: setjoin_directory_sync::ldap::new_uuid(),
        subject_attribute: "objectGUID".into(),
        ..Default::default()
    };
    server.set_credentials(&config.bind_dn, &config.password);
    (server, AdClient::configured(&config).unwrap())
}

#[tokio::test]
async fn ad_unbound_usn_never_reaches_the_ldap_filter() {
    let (server, client) = ad_directory().await;
    let (mut ldap, endpoint) = client.connect().await.unwrap();
    endpoint.bind(&mut ldap).await.unwrap();
    let (_, high) = client.search_users(&mut ldap, 900).await.unwrap();
    assert_eq!(high, 0);
    let legacy = AdCheckpoint::decode(r#"{"usn":"900"}"#).unwrap();
    let (_, full) = client
        .search_users_with_checkpoint(&mut ldap, legacy)
        .await
        .unwrap();
    assert_eq!(full.encode(), r#"{"usn":"0"}"#);
    // No RootDSE on this server. A bound resume must fail before user search.
    let previous = AdCheckpoint::decode(
        r#"{"usn":"900","invocationId":"00112233-4455-6677-8899-aabbccddeeff"}"#,
    )
    .unwrap();
    assert!(matches!(
        client
            .search_users_with_checkpoint(&mut ldap, previous)
            .await,
        Err(ClientError::Search(_))
    ));
    let log = server.log();
    let searches: Vec<_> = log
        .iter()
        .filter(|line| line.contains("uSNChanged>="))
        .collect();
    assert_eq!(searches.len(), 2, "{log:?}");
    for search in searches {
        assert!(search.contains("(uSNChanged>=0)"), "{log:?}");
    }
}

#[tokio::test]
async fn ad_only_resumes_on_the_same_invocation() {
    let (server, client) = ad_directory().await;
    let (mut ldap, endpoint) = client.connect().await.unwrap();
    endpoint.bind(&mut ldap).await.unwrap();
    let settings = "CN=NTDS Settings,CN=dc";
    let directory = |id: u8| {
        vec![
            Entry::new("", &[("dsServiceName", settings)]),
            Entry::new(settings, &[("objectClass", "nTDSDSA")]).with_bin("invocationId", &[id; 16]),
            Entry::new(
                "cn=user,dc=example,dc=test",
                &[
                    ("objectClass", "user"),
                    ("objectCategory", "person"),
                    ("uSNChanged", "12"),
                ],
            )
            .with_bin("objectGUID", &[3; 16]),
        ]
    };
    let saved = AdCheckpoint::decode(
        r#"{"usn":"900","invocationId":"01010101-0101-0101-0101-010101010101"}"#,
    )
    .unwrap();
    server.set_entries(directory(1));
    let (users, same) = client
        .search_users_with_checkpoint(&mut ldap, saved)
        .await
        .unwrap();
    assert!(users.is_empty());
    assert_eq!(Some(same), saved);

    server.set_entries(directory(2));
    let (users, next) = client
        .search_users_with_checkpoint(&mut ldap, saved)
        .await
        .unwrap();
    assert_eq!(users.len(), 1);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&next.encode()).unwrap(),
        serde_json::json!({"usn":"12","invocationId":"02020202-0202-0202-0202-020202020202"})
    );

    // An advertised but invalid identity must fail even on an initial read.
    server.set_entries(directory(0));
    assert!(matches!(
        client.search_users_with_checkpoint(&mut ldap, None).await,
        Err(ClientError::Search(_))
    ));
    let log = server.log();
    let searches: Vec<_> = log
        .iter()
        .filter(|line| line.contains("uSNChanged>="))
        .collect();
    assert_eq!(searches.len(), 2, "{log:?}");
    assert!(searches[0].contains("(uSNChanged>=900)"), "{log:?}");
    assert!(searches[1].contains("(uSNChanged>=0)"), "{log:?}");
}

#[tokio::test]
async fn ldaps_paged_search_with_manager_subjects() {
    run(Transport::Ldaps).await;
}

#[tokio::test]
async fn starttls_paged_search_with_manager_subjects() {
    run(Transport::StartTls).await;
}

#[tokio::test]
async fn wrong_password_is_invalid_credentials_and_empty_password_never_dials_bind() {
    trust();
    let server = FakeLdap::start(Transport::Ldaps).await.unwrap();
    server.set_credentials("cn=svc,dc=example,dc=test", "pw");
    let wrong = LdapClient::new(
        "127.0.0.1",
        server.addr.port() as i64,
        true,
        "cn=svc,dc=example,dc=test",
        "no",
        "dc=x",
    );
    let mut ldap = wrong.connect().await.unwrap();
    assert!(matches!(
        wrong.bind(&mut ldap).await,
        Err(ClientError::Bind {
            invalid_credentials: true,
            ..
        })
    ));
    let empty = LdapClient::new(
        "127.0.0.1",
        server.addr.port() as i64,
        true,
        "cn=svc,dc=example,dc=test",
        "",
        "dc=x",
    );
    assert!(matches!(
        empty.bind(&mut ldap).await,
        Err(ClientError::Bind {
            invalid_credentials: false,
            ..
        })
    ));
    assert_eq!(server.log().len(), 1);
}

#[tokio::test]
async fn untrusted_host_name_fails_closed() {
    trust();
    let server = FakeLdap::start(Transport::Ldaps).await.unwrap();
    // The fixture certificate names 127.0.0.1 and localhost only.
    let client = LdapClient::new(
        "127.0.0.2",
        server.addr.port() as i64,
        true,
        "x",
        "y",
        "dc=x",
    );
    assert!(client.connect().await.is_err());
}

#[tokio::test]
async fn discovery_reports_uniqueness() {
    trust();
    let server = FakeLdap::start(Transport::Ldaps).await.unwrap();
    server.set_credentials("cn=svc", "pw");
    let mut entries = people(3);
    entries[2].attrs.retain(|(n, _)| n != "entryUUID");
    entries[2]
        .attrs
        .push(("entryUUID".into(), vec!["uuid-000".into()]));
    server.set_entries(entries);
    let client = LdapClient::new(
        "127.0.0.1",
        server.addr.port() as i64,
        true,
        "cn=svc",
        "pw",
        "dc=example,dc=test",
    );
    let mut ldap = client.connect().await.unwrap();
    client.bind(&mut ldap).await.unwrap();
    let before = server.log();
    let duplicate = ["entryUUID".into(), "ENTRYUUID".into()];
    assert!(client
        .discover_immutable_attributes(&mut ldap, "", &duplicate)
        .await
        .is_err());
    assert_eq!(server.log(), before);
    let facts = client
        .discover_immutable_attributes(&mut ldap, "", &["entryUUID".into(), "mail".into()])
        .await
        .unwrap();
    assert_eq!(
        (facts[0].unique, facts[0].duplicates, facts[0].ready),
        (2, 2, false)
    );
    assert!(facts[1].ready);
}

#[tokio::test]
async fn ldaps_and_starttls_negotiate_pqc_and_honor_toggle() {
    trust();
    for transport in [Transport::Ldaps, Transport::StartTls] {
        let server = FakeLdap::start(transport).await.unwrap();
        server.set_credentials("cn=svc", "pw");
        let client = LdapClient::new(
            "127.0.0.1",
            server.addr.port() as i64,
            transport == Transport::Ldaps,
            "cn=svc",
            "pw",
            "dc=example,dc=test",
        );
        let mut ldap = client.connect().await.unwrap();
        // Bind completes one full LDAP roundtrip after TLS handshake so the
        // server task has recorded `last_kx_group`.
        client.bind(&mut ldap).await.unwrap();
        assert_eq!(
            server.last_kx_group().map(|g| format!("{g:?}")),
            Some("X25519MLKEM768".to_owned()),
            "expected hybrid PQC on {transport:?}"
        );

        let classical = client.with_pqc_enabled(false);
        let mut ldap2 = classical.connect().await.unwrap();
        classical.bind(&mut ldap2).await.unwrap();
        assert_eq!(
            server.last_kx_group().map(|g| format!("{g:?}")),
            Some("X25519".to_owned()),
            "expected classical X25519 fallback on {transport:?}"
        );
    }
}

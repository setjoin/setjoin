//! Exercise the public LDAP listener over TCP and verified TLS.
#[path = "client.rs"]
mod client;
#[path = "directory_contract.rs"]
mod directory_contract;
use ldap3_proto::proto::{LdapOp, LdapResultCode};
use serde_json::Value;
const BASE: &str = include_str!("../oracle/requests.json");
const EXTENDED: &str = include_str!("../oracle/extended-requests.json");
const EDGES: &str = include_str!("../oracle/edges-requests.json");
const CANCEL: &str = include_str!("../oracle/cancel-requests.json");
const THREAT: &str = include_str!("../oracle/threat-policy-requests.json");
fn session(raw: &str, name: &str) -> Value {
    let mut matching = serde_json::from_str::<Vec<Value>>(raw)
        .unwrap()
        .into_iter()
        .filter(|c| c["name"] == name);
    let found = matching
        .next()
        .unwrap_or_else(|| panic!("missing LDAP request {name}"));
    assert!(matching.next().is_none(), "duplicate LDAP request {name}");
    found
}

async fn plaintext(server: Server, raw: &str, names: &[&str]) {
    use LdapResultCode::*;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(Arc::new(server.with_threat_gate(Arc::new(FixtureGate))).serve(l, rx));
    for name in names {
        let c = session(raw, name);
        let steps = c["steps"].as_array().unwrap();
        let starttls = *name == "configured-starttls";
        assert_eq!(c["transport"], if starttls { "starttls" } else { "plain" });
        assert_eq!(steps.len(), if starttls { 2 } else { 1 });
        let mut socket = TcpStream::connect(addr).await.unwrap();
        for (i, step) in steps.iter().enumerate() {
            let reply = match (*name, i) {
                ("plaintext-bind" | "anonymous-bind", 0) | ("configured-starttls", 1) => {
                    client::bind(InappropriateAuthentication)
                }
                ("unbound-search", 0) => {
                    LdapOp::SearchResultDone(client::result(InsufficentAccessRights, ""))
                }
                ("unbound-compare", 0) => {
                    LdapOp::CompareResult(client::result(InsufficentAccessRights, ""))
                }
                ("unsupported-extension" | "starttls-unconfigured" | "configured-starttls", 0) => {
                    client::extended(UnwillingToPerform, "Operation not implemented by server")
                }
                ("cancel-missing", 0) => {
                    client::extended(ProtocolError, "cancel request: missing requestValue")
                }
                ("cancel-empty", 0) => {
                    client::extended(ProtocolError, "cancel request: malformed requestValue")
                }
                ("cancel-zero", 0) => {
                    client::extended(ProtocolError, "cancel request: invalid cancelID 0")
                }
                ("cancel-negative", 0) => {
                    client::extended(ProtocolError, "cancel request: invalid cancelID -1")
                }
                ("cancel-absent", 0) => client::extended(NoSuchOperation, ""),
                ("cancel-trailing", 0) => client::extended(
                    ProtocolError,
                    "cancel request: trailing data after requestValue",
                ),
                _ => panic!("unhandled LDAP request {name} {i}"),
            };
            client::exchange(&mut socket, name, step, vec![reply]).await;
        }
        client::verify_ready(&mut socket).await;
    }
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}
use setjoin_ldap::Server;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::watch,
};
/// Every DB-backed case seeds and cleans the same fixed `ldap1.test` identities, so
/// the cases of this file run one at a time under parallel libtest.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
fn unhex(s: &str) -> Vec<u8> {
    s.as_bytes()
        .chunks(2)
        .map(|b| u8::from_str_radix(std::str::from_utf8(b).unwrap(), 16).unwrap())
        .collect()
}
#[tokio::test]
async fn unbound_search_compare_and_extensions_return_protocol_errors() {
    plaintext(
        Server::default(),
        BASE,
        &[
            "unbound-search",
            "unbound-compare",
            "unsupported-extension",
            "starttls-unconfigured",
        ],
    )
    .await;
}

#[tokio::test]
async fn plaintext_bind_is_rejected() {
    plaintext(
        Server::default(),
        BASE,
        &["anonymous-bind", "plaintext-bind"],
    )
    .await;
}

fn tls_server() -> Arc<tokio_rustls::rustls::ServerConfig> {
    use tokio_rustls::rustls::{
        pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer},
        ServerConfig,
    };
    let cert = CertificateDer::pem_slice_iter(include_bytes!(
        "../../../../tests/conformance/directory-sync/ldap-fixture/server.pem"
    ))
    .collect::<Result<Vec<_>, _>>()
    .unwrap();
    let key = PrivateKeyDer::from_pem_slice(include_bytes!(
        "../../../../tests/conformance/directory-sync/ldap-fixture/server.p8"
    ))
    .unwrap();
    Arc::new(
        ServerConfig::builder_with_provider(setjoin_tls::standard_server_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(cert, key)
            .unwrap(),
    )
}
async fn tls_client(addr: std::net::SocketAddr) -> tokio_rustls::client::TlsStream<TcpStream> {
    use tokio_rustls::rustls::{
        pki_types::{pem::PemObject, CertificateDer, ServerName},
        ClientConfig, RootCertStore,
    };
    let ca = CertificateDer::from_pem_slice(include_bytes!(
        "../../../../tests/conformance/directory-sync/ldap-fixture/ca.pem"
    ))
    .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(ca).unwrap();
    let config = ClientConfig::builder_with_provider(setjoin_tls::client_provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(
            ServerName::try_from("localhost").unwrap(),
            TcpStream::connect(addr).await.unwrap(),
        )
        .await
        .unwrap()
}
#[tokio::test]
async fn implicit_tls_replaces_a_previous_starttls_configuration() {
    let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
        .await
        .unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = Server::default()
        .with_threat_gate(Arc::new(FixtureGate))
        .with_starttls(tls_server())
        .with_tls(tls_server());
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let mut socket = tokio::time::timeout(Duration::from_secs(5), tls_client(addr))
        .await
        .unwrap();
    client::verify_ready(&mut socket).await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn tls_auth_requires_the_directory() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(
        Arc::new(
            Server::default()
                .with_threat_gate(Arc::new(FixtureGate))
                .with_tls(tls_server()),
        )
        .serve(l, rx),
    );
    for name in ["bad-password", "unknown-user"] {
        let c = session(BASE, name);
        let mut socket = tls_client(addr).await;
        client::exchange(
            &mut socket,
            name,
            &c["steps"][0],
            vec![client::bind(LdapResultCode::InvalidCredentials)],
        )
        .await;
        client::verify_ready(&mut socket).await;
    }
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

async fn directory_case(name: &str, raw: &str, steps: usize, gal_worker: bool) {
    use futures_util::FutureExt;
    use setjoin_conformance::harness::Db;
    let _serial = SERIAL.lock().await;
    let db =
        Db::for_case("ldap-directory").expect("LDAP directory tests require disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    let c = session(raw, name);
    assert_eq!(c["transport"], "tls");
    let requests = c["steps"].as_array().unwrap();
    assert_eq!(requests.len(), steps);
    let extra = raw != BASE || !gal_worker;
    let hash = c["password_hash"]
        .as_str()
        .unwrap_or(include_str!("../oracle/password-hash.txt"));
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    if extra {
        owner
            .batch_execute(include_str!("../oracle/seed-extra.sql"))
            .await
            .unwrap();
    }
    if name == "contacts-search" {
        // Both mailboxes have shared books. Only Alice's is in scope.
        owner.batch_execute(
            "WITH book AS (
                INSERT INTO addressbooks(mailbox_id, name, is_shared) VALUES (9342022, 'Shared', true)
                RETURNING id
             )
             INSERT INTO contacts(addressbook_id, vcard_uid, display_name)
             SELECT id, 'ldap1-bob-contact', 'Bob Contact' FROM book"
        ).await.unwrap();
    }
    owner
        .execute(
            "UPDATE users SET password_hash=$1 WHERE email LIKE '%@ldap1.test'",
            &[&hash],
        )
        .await
        .unwrap();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = fixture_server(db.app_dsn(), db.worker_dsn(), "ldap1.test", gal_worker)
        .with_tls(tls_server());
    let task = tokio::spawn(Arc::new(server).serve(l, rx));
    let outcome = std::panic::AssertUnwindSafe(async {
        let mut socket = tls_client(addr).await;
        for (i, step) in requests.iter().enumerate() {
            let msg = client::decode(step);
            assert_eq!(
                matches!(msg.op, LdapOp::BindRequest(_)),
                i == 0
                    || i == 1 && matches!(name, "rehash-bcrypt" | "rehash-sm3" | "failed-rebind"),
                "{name} step {i}"
            );
            let replies = directory_contract::replies(name, i, msg, extra);
            client::exchange(&mut socket, name, step, replies).await;
        }
        if name == "people-cn-filter" {
            owner
                .batch_execute(
                    "UPDATE users SET display_name='Robert Builder' WHERE id=9342012;
                     UPDATE mailboxes SET display_name='Robert Builder'
                     WHERE id=9342022 AND user_id=9342012",
                )
                .await
                .unwrap();
            directory_contract::people_cn_after_rename(&mut socket).await;
        }
        if name == "people-boolean-filter" {
            directory_contract::domain_filters(&mut socket).await;
        }
        if matches!(
            name,
            "people" | "people-boolean-filter" | "people-all-attrs"
        ) {
            // Invalid rebinds clear the old session before credential verification.
            let mut rebind = client::decode(&requests[0]);
            let LdapOp::BindRequest(bind) = &mut rebind.op else {
                panic!("expected Bind")
            };
            let expected = if name == "people" {
                bind.cred = ldap3_proto::proto::LdapBindCred::Simple(String::new());
                LdapResultCode::InappropriateAuthentication
            } else if name == "people-all-attrs" {
                bind.dn = "cn=alice,ou=People,dc=other,dc=test".into();
                LdapResultCode::InvalidCredentials
            } else {
                bind.dn = r"cn=alice,ou=People,dc=ldap1,dc=test\2".into();
                LdapResultCode::InvalidCredentials
            };
            rebind.msgid = 524;
            client::send(&mut socket, rebind).await;
            assert_eq!(
                client::receive(&mut socket).await,
                client::message(524, client::bind(expected))
            );
            let mut search = client::decode(&requests[1]);
            search.msgid = 525;
            client::send(&mut socket, search).await;
            let denied = client::result(LdapResultCode::InsufficentAccessRights, "");
            assert_eq!(
                client::receive(&mut socket).await,
                client::message(525, LdapOp::SearchResultDone(denied))
            );
        }
        let target = match name {
            "compare-true" => Some((9342022_i64, "bob-alias@ldap1.test")),
            "groups-compare" => Some((9342031, "team@ldap1.test")),
            "resources-compare" => Some((9342032, "room@ldap1.test")),
            _ => None,
        };
        if let Some((mailbox, mail)) = target {
            // Keep the original Bind across committed changes. Check hidden and
            // disabled separately, then ensure visibility can be restored.
            for (hidden, enabled, visible) in [
                (false, true, true),
                (true, true, false),
                (false, false, false),
                (false, true, true),
            ] {
                let changed = owner
                    .execute(
                        "UPDATE mailboxes SET hidden_from_gal=$2, enabled=$3 \
                         WHERE id=$1 AND domain_id=9342001",
                        &[&mailbox, &hidden, &enabled],
                    )
                    .await
                    .unwrap();
                assert_eq!(changed, 1);
                directory_contract::mailbox_visibility(
                    &mut socket,
                    client::decode(&requests[1]),
                    mail,
                    visible,
                )
                .await;
            }
        }
        if matches!(name, "compare-true" | "contacts-compare") {
            use LdapResultCode::{CompareTrue, InvalidAttributeSyntax, NoSuchAttribute};
            let display = if name == "compare-true" {
                "Bob"
            } else {
                "External"
            };
            let mut cases = vec![
                ("unknown", display, NoSuchAttribute),
                ("displayName", display, CompareTrue),
                ("cn", "a\0b", InvalidAttributeSyntax),
            ];
            if name == "contacts-compare" {
                cases.extend([
                    ("telephoneNumber", "Example Inc", NoSuchAttribute),
                    ("O", "Example Inc", CompareTrue),
                    ("company", "example inc", CompareTrue),
                ]);
            }
            for (attribute, value, code) in cases {
                let mut message = client::decode(&requests[1]);
                let LdapOp::CompareRequest(compare) = &mut message.op else {
                    panic!("expected Compare")
                };
                compare.atype = attribute.into();
                compare.val = value.as_bytes().to_vec();
                message.msgid = 526;
                client::send(&mut socket, message).await;
                assert_eq!(
                    client::receive(&mut socket).await,
                    client::message(526, LdapOp::CompareResult(client::result(code, ""))),
                    "{attribute}"
                );
            }
        }
        if matches!(name, "compare-true" | "groups-compare") {
            let mut bad = client::decode(&requests[1]);
            bad.msgid = 527;
            let LdapOp::CompareRequest(compare) = &mut bad.op else {
                panic!("expected Compare")
            };
            compare.val = vec![0xff];
            client::send(&mut socket, bad).await;
            let failure = client::result(LdapResultCode::InvalidAttributeSyntax, "");
            assert_eq!(
                client::receive(&mut socket).await,
                client::message(527, LdapOp::CompareResult(failure))
            );
        }
        if matches!(name, "paged-offset" | "filter-unknown") {
            let mut next = client::decode(&requests[1]);
            next.msgid = 528;
            let LdapOp::SearchRequest(search) = &mut next.op else {
                panic!("expected search")
            };
            let expected = if name == "paged-offset" {
                let mut abandon = client::decode(&requests[1]);
                abandon.msgid = 529;
                abandon.ctrl = vec![ldap3_proto::control::LdapControl::SimplePagedResults {
                    size: 0,
                    cookie: vec![1],
                }];
                client::send(&mut socket, abandon).await;
                let refused = client::result(LdapResultCode::UnwillingToPerform, "");
                assert_eq!(
                    client::receive(&mut socket).await,
                    client::message(529, LdapOp::SearchResultDone(refused))
                );
                // A larger page may not overrule the caller's size limit.
                search.sizelimit = 1;
                next.ctrl = vec![ldap3_proto::control::LdapControl::SimplePagedResults {
                    size: 50,
                    cookie: vec![],
                }];
                "size-limit"
            } else {
                // An unknown attribute remains Undefined under NOT.
                search.filter =
                    ldap3_proto::proto::LdapFilter::Not(Box::new(search.filter.clone()));
                name
            };
            let replies = directory_contract::replies(expected, 1, next.clone(), extra);
            client::send(&mut socket, next).await;
            for reply in replies {
                assert_eq!(
                    client::receive(&mut socket).await,
                    client::message(528, reply)
                );
            }
        }
        client::verify_ready(&mut socket).await;
        let after: String = owner
            .query_one("SELECT password_hash FROM users WHERE id=9342011", &[])
            .await
            .unwrap()
            .get(0);
        let upgraded = matches!(name, "rehash-bcrypt" | "rehash-sm3");
        assert_eq!(after != hash, upgraded, "{name} password upgrade");
        if upgraded {
            assert!(after.starts_with("$2a$10$"), "standard-profile upgrade");
        }
        let events = owner
            .query(
                "SELECT event, provider, user_id, host(ip_address) FROM auth_event_log
            WHERE user_id BETWEEN 9342011 AND 9342014 OR email LIKE '%@ldap1.test' ORDER BY id",
                &[],
            )
            .await
            .unwrap();
        let logins: &[bool] = match name {
            "bad-password" | "unknown-user" => &[false],
            "failed-rebind" => &[true, false],
            "rehash-bcrypt" | "rehash-sm3" => &[true, true],
            _ => &[true],
        };
        assert_eq!(events.len(), logins.len(), "{name} bind events");
        for (row, &success) in events.iter().zip(logins) {
            assert_eq!(
                row.get::<_, String>(0),
                if success { "login" } else { "login_failed" }
            );
            assert_eq!(row.get::<_, String>(1), "ldap");
            assert_eq!(row.get::<_, Option<i64>>(2), success.then_some(9342011));
            assert_eq!(
                row.get::<_, Option<String>>(3).as_deref(),
                Some("127.0.0.1")
            );
        }
        if matches!(name, "add" | "delete" | "modify" | "modifydn") {
            let names: Vec<String> = owner
                .query(
                    "SELECT display_name FROM users WHERE domain_id=9342001 ORDER BY id",
                    &[],
                )
                .await
                .unwrap()
                .iter()
                .map(|r| r.get(0))
                .collect();
            assert_eq!(names, ["Alice", "Bob", "Hidden"]);
        }
    })
    .catch_unwind()
    .await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

macro_rules! directory_tests {
    ($($name:ident => $raw:ident, $count:literal;)+) => {
        $(
            #[tokio::test]
            async fn $name() {
                directory_case(&stringify!($name).replace('_',"-"),$raw,$count,true).await;
            }
        )+
        #[test]
        fn every_request_has_exactly_one_client_scenario() {
            let mut tests=vec![$(stringify!($name).replace('_',"-"),)+];
            tests.extend([
                "anonymous-bind","plaintext-bind","unbound-search","unbound-compare","unsupported-extension",
                "starttls-unconfigured","configured-starttls","cancel-missing","cancel-empty","cancel-zero",
                "cancel-negative","cancel-absent","cancel-trailing",
            ].map(str::to_owned));
            tests.extend(THREAT_NAMES.map(str::to_owned));
            tests.sort();
            let mut requests=vec![];
            for raw in [BASE,EXTENDED,EDGES,CANCEL,THREAT] {
                for case in serde_json::from_str::<Vec<Value>>(raw).unwrap() {
                    requests.push(case["name"].as_str().unwrap().to_owned());
                }
            }
            requests.sort();
            assert!(requests.windows(2).all(|pair|pair[0]!=pair[1]));
            assert_eq!(requests,tests);
        }
    };
}

directory_tests! {
    bad_password => BASE, 1;
    unknown_user => BASE, 1;
    people => BASE, 2;
    hidden_denial => BASE, 2;
    alias => BASE, 2;
    upn => BASE, 2;
    base_person => BASE, 2;
    types_only => BASE, 2;
    size_limit => BASE, 2;
    unknown_base => BASE, 2;
    root_empty => BASE, 2;
    root_children => BASE, 2;
    base_domain => BASE, 2;
    compare_true => BASE, 2;
    compare_false => BASE, 2;
    compare_missing => BASE, 2;
    compare_no_cn => BASE, 2;
    groups_empty => BASE, 2;
    resources_empty => BASE, 2;
    contacts_empty => BASE, 2;
    failed_rebind => BASE, 3;
    groups_missing_filter => EDGES, 2;
    resources_missing_filter => EDGES, 2;
    contacts_missing_filter => EDGES, 2;
    filter_not => EDGES, 2;
    filter_substring => EDGES, 2;
    filter_approx => EDGES, 2;
    filter_unknown => EDGES, 2;
    filter_greater_unsupported => EDGES, 2;
    filter_presence => EDGES, 2;
    add => EDGES, 2;
    delete => EDGES, 2;
    modify => EDGES, 2;
    modifydn => EDGES, 2;
    empty_extension => EDGES, 2;
    rehash_bcrypt => EDGES, 2;
    rehash_sm3 => EDGES, 2;
    sm3_bind => EDGES, 1;
    groups_search => EXTENDED, 2;
    groups_base => EXTENDED, 2;
    groups_filter => EXTENDED, 2;
    groups_compare => EXTENDED, 2;
    resources_search => EXTENDED, 2;
    resources_base => EXTENDED, 2;
    resources_filter => EXTENDED, 2;
    resources_compare => EXTENDED, 2;
    contacts_search => EXTENDED, 2;
    contacts_base => EXTENDED, 2;
    contacts_filter => EXTENDED, 2;
    contacts_compare => EXTENDED, 2;
    contact_private_denial => EXTENDED, 2;
    people_all_attrs => EXTENDED, 2;
    people_cn_filter => EXTENDED, 2;
    people_boolean_filter => EXTENDED, 2;
    people_department_subtree => EXTENDED, 2;
    people_department_miss => EXTENDED, 2;
    people_star_attrs => EXTENDED, 2;
    bind_dn => EXTENDED, 1;
    bind_mixed_cn => EXTENDED, 1;
    paged_offset => EXTENDED, 2;
}
#[tokio::test]
async fn oversized_declared_frame_is_closed_without_waiting_for_payload() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(
        Arc::new(Server::default().with_threat_gate(Arc::new(FixtureGate))).serve(l, rx),
    );
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket
        .write_all(&[0x30, 0x84, 0, 0x20, 0, 0])
        .await
        .unwrap();
    let mut byte = [0; 1];
    let closed = tokio::time::timeout(Duration::from_secs(1), socket.read(&mut byte)).await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    assert!(
        matches!(closed, Ok(Ok(0)) | Ok(Err(_))),
        "oversized length must be refused before payload allocation: {closed:?}"
    );
}

#[tokio::test]
async fn refusing_starttls_keeps_plaintext_bind_disabled() {
    plaintext(
        Server::default().with_starttls(tls_server()),
        EXTENDED,
        &["configured-starttls"],
    )
    .await;
}

#[tokio::test]
async fn read_only_operations_refuse_each_write_with_its_own_result_tag() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(
        Arc::new(Server::default().with_threat_gate(Arc::new(FixtureGate))).serve(l, rx),
    );
    let mut socket = TcpStream::connect(addr).await.unwrap();
    for name in ["add", "delete", "modify", "modifydn", "empty-extension"] {
        let c = session(EDGES, name);
        let err = client::result(
            LdapResultCode::UnwillingToPerform,
            "LDAP GAL is read-only; use admin console or JMAP for provisioning",
        );
        let op = match name {
            "add" => LdapOp::AddResponse(err),
            "delete" => LdapOp::DelResponse(err),
            "modify" => LdapOp::ModifyResponse(err),
            "modifydn" => LdapOp::ModifyDNResponse(err),
            "empty-extension" => client::extended(LdapResultCode::UnwillingToPerform, ""),
            _ => unreachable!(),
        };
        client::exchange(&mut socket, name, &c["steps"][1], vec![op]).await;
    }
    client::verify_ready(&mut socket).await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}

#[tokio::test]
async fn cancel_requires_a_single_minimal_message_id() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(
        Arc::new(Server::default().with_threat_gate(Arc::new(FixtureGate))).serve(l, rx),
    );
    let mut socket = TcpStream::connect(addr).await.unwrap();
    for (id, value) in [
        (1, vec![0x30, 6, 2, 1, 1, 2, 1, 2]),
        (2, vec![0x30, 4, 2, 2, 0, 1]),
    ] {
        client::send(
            &mut socket,
            client::message(
                id,
                LdapOp::ExtendedRequest(ldap3_proto::proto::LdapExtendedRequest {
                    name: "1.3.6.1.1.8".into(),
                    value: Some(value),
                }),
            ),
        )
        .await;
        assert_eq!(
            client::receive(&mut socket).await,
            client::message(
                id,
                client::extended(
                    LdapResultCode::ProtocolError,
                    "cancel request: malformed requestValue"
                )
            )
        );
    }
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}
#[tokio::test]
async fn connection_limit_backpressures_until_a_slot_is_released() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(
        Arc::new(
            Server::default()
                .with_threat_gate(Arc::new(FixtureGate))
                .with_max_connections(1),
        )
        .serve(l, rx),
    );
    let first = TcpStream::connect(addr).await.unwrap();
    // Give the first connection a complete operation, establishing its slot.
    let mut first = first;
    first
        .write_all(&unhex("300c020101600702010304008000"))
        .await
        .unwrap();
    let mut answer = [0; 14];
    first.read_exact(&mut answer).await.unwrap();
    let mut second = TcpStream::connect(addr).await.unwrap();
    second
        .write_all(&unhex("300c020101600702010304008000"))
        .await
        .unwrap();
    let held = tokio::time::timeout(Duration::from_millis(100), second.read_exact(&mut answer))
        .await
        .is_err();
    drop(first);
    let released =
        tokio::time::timeout(Duration::from_secs(3), second.read_exact(&mut answer)).await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    assert!(held, "second connection bypassed connection cap");
    released.unwrap().unwrap();
}

#[tokio::test]
async fn disconnect_cancels_a_blocked_directory_query() {
    blocked_directory_query(false).await;
}

#[tokio::test]
async fn search_deadline_cancels_a_blocked_query_and_discards_buffered_entries() {
    blocked_directory_query(true).await;
}

async fn blocked_directory_query(timed: bool) {
    use setjoin_conformance::harness::Db;
    let _serial = SERIAL.lock().await;
    let case = if timed {
        "ldap-search-deadline"
    } else {
        "ldap-disconnect-cancel"
    };
    let db = Db::for_case(case).expect("LDAP tests require disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    // Poll outside the lock transaction so each read gets fresh activity data.
    let observer = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET password_hash=$1 WHERE email LIKE '%@ldap1.test'",
            &[&include_str!("../oracle/password-hash.txt")],
        )
        .await
        .unwrap();
    let dsn = format!(
        "{}{}application_name=gofree-ldap1-cancel",
        db.app_dsn(),
        if db.app_dsn().contains('?') { "&" } else { "?" }
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = fixture_server(&dsn, db.worker_dsn(), "ldap1.test", true).with_tls(tls_server());
    let task = tokio::spawn(Arc::new(server).serve(l, rx));
    let session = session(BASE, "people");
    let mut socket = tls_client(address).await;
    socket
        .write_all(&unhex(session["steps"][0]["request"].as_str().unwrap()))
        .await
        .unwrap();
    let mut response = [0; 14];
    socket.read_exact(&mut response).await.unwrap();
    assert_eq!(response[9], 0);
    owner
        .batch_execute("BEGIN; LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    if timed {
        // Buffer domain and OU matches before reaching the locked People view.
        let mut message = client::decode(&session["steps"][1]);
        message.msgid = 530;
        let LdapOp::SearchRequest(search) = &mut message.op else {
            panic!("expected Search")
        };
        search.base = "dc=ldap1,dc=test".into();
        search.scope = ldap3_proto::proto::LdapSearchScope::Subtree;
        search.filter = ldap3_proto::proto::LdapFilter::Present("objectClass".into());
        search.timelimit = 1;
        client::send(&mut socket, message).await;
    } else {
        socket
            .write_all(&unhex(session["steps"][1]["request"].as_str().unwrap()))
            .await
            .unwrap();
    }
    let waiting = "SELECT EXISTS(SELECT 1 FROM pg_stat_activity
                   WHERE datname=current_database() AND application_name='gofree-ldap1-cancel'
                   AND wait_event_type='Lock')";
    let mut observed = false;
    for _ in 0..100 {
        observed = observer.query_one(waiting, &[]).await.unwrap().get(0);
        if observed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if timed {
        let expired = client::result(LdapResultCode::TimeLimitExceeded, "");
        assert_eq!(
            client::receive(&mut socket).await,
            client::message(530, LdapOp::SearchResultDone(expired))
        );
        client::verify_ready(&mut socket).await;
    } else {
        drop(socket);
    }
    let mut cancelled = false;
    for _ in 0..100 {
        let active: bool = observer.query_one(waiting, &[]).await.unwrap().get(0);
        if !active {
            cancelled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    owner.batch_execute("ROLLBACK").await.unwrap();
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    assert!(observed, "test did not reach the blocked real query");
    assert!(
        cancelled,
        "{case} left the directory query waiting for its SQL deadline"
    );
}
#[tokio::test]
async fn sixteen_abandons_release_admission_for_the_next_bind() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(
        Arc::new(Server::default().with_threat_gate(Arc::new(FixtureGate))).serve(l, rx),
    );
    let mut socket = TcpStream::connect(addr).await.unwrap();
    for id in 2..=17 {
        client::send(&mut socket, client::message(id, LdapOp::AbandonRequest(1))).await;
    }
    let c = session(BASE, "anonymous-bind");
    tokio::time::timeout(
        Duration::from_secs(2),
        client::exchange(
            &mut socket,
            "anonymous-bind",
            &c["steps"][0],
            vec![client::bind(LdapResultCode::InappropriateAuthentication)],
        ),
    )
    .await
    .expect("all admission permits exhausted");
    client::verify_ready(&mut socket).await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
}
#[tokio::test]
async fn global_operation_budget_sheds_before_authentication() {
    use setjoin_conformance::harness::Db;
    let _serial = SERIAL.lock().await;
    let db =
        Db::for_case("ldap-operation-budget").expect("LDAP tests require disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET password_hash=$1 WHERE email LIKE '%@ldap1.test'",
            &[&include_str!("../oracle/password-hash.txt")],
        )
        .await
        .unwrap();
    let dsn = format!(
        "{}{}application_name=gofree-ldap1-budget",
        db.app_dsn(),
        if db.app_dsn().contains('?') { "&" } else { "?" }
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = fixture_server(&dsn, db.worker_dsn(), "ldap1.test", true)
        .with_tls(tls_server())
        .with_max_inflight(1);
    let task = tokio::spawn(Arc::new(server).serve(l, rx));
    let session = session(BASE, "people");
    let mut first = tls_client(address).await;
    first
        .write_all(&unhex(session["steps"][0]["request"].as_str().unwrap()))
        .await
        .unwrap();
    let mut response = [0; 14];
    first.read_exact(&mut response).await.unwrap();
    assert_eq!(response[9], 0);
    owner
        .batch_execute("BEGIN; LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    first
        .write_all(&unhex(session["steps"][1]["request"].as_str().unwrap()))
        .await
        .unwrap();
    let mut observed = false;
    for _ in 0..100 {
        observed=owner.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name='gofree-ldap1-budget' AND wait_event_type='Lock')",&[]).await.unwrap().get(0);
        if observed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut second = tls_client(address).await;
    second
        .write_all(&unhex("300c020101600702010304008000"))
        .await
        .unwrap();
    second.read_exact(&mut response).await.unwrap();
    owner.batch_execute("ROLLBACK").await.unwrap();
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    assert!(observed, "test did not reach blocked work");
    assert_eq!(
        response[9], 51,
        "pool-wide saturation must reject before the anonymous-bind handler"
    );
}
#[tokio::test]
async fn cancel_rejects_invalid_requests_and_reports_missing_targets() {
    plaintext(
        Server::default(),
        CANCEL,
        &[
            "cancel-missing",
            "cancel-empty",
            "cancel-zero",
            "cancel-negative",
            "cancel-absent",
            "cancel-trailing",
        ],
    )
    .await;
}

#[tokio::test]
async fn cancel_stops_an_active_directory_query() {
    stop_active_directory_query(false).await;
}

#[tokio::test]
async fn abandon_stops_an_active_directory_query_without_a_reply() {
    stop_active_directory_query(true).await;
}

async fn stop_active_directory_query(abandon: bool) {
    use setjoin_conformance::harness::Db;
    let _serial = SERIAL.lock().await;
    let case = if abandon {
        "ldap-active-abandon"
    } else {
        "ldap-active-cancel"
    };
    let db = Db::for_case(case).expect("LDAP tests require disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET password_hash=$1 WHERE email LIKE '%@ldap1.test'",
            &[&include_str!("../oracle/password-hash.txt")],
        )
        .await
        .unwrap();
    let dsn = format!(
        "{}{}application_name=gofree-ldap1-active-cancel",
        db.app_dsn(),
        if db.app_dsn().contains('?') { "&" } else { "?" }
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = fixture_server(&dsn, db.worker_dsn(), "ldap1.test", true).with_tls(tls_server());
    let task = tokio::spawn(Arc::new(server).serve(l, rx));
    let session = session(BASE, "people");
    let mut socket = tls_client(address).await;
    socket
        .write_all(&unhex(session["steps"][0]["request"].as_str().unwrap()))
        .await
        .unwrap();
    let mut response = [0; 14];
    socket.read_exact(&mut response).await.unwrap();
    assert_eq!(response[9], 0);
    owner
        .batch_execute("BEGIN; LOCK TABLE users IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    socket
        .write_all(&unhex(session["steps"][1]["request"].as_str().unwrap()))
        .await
        .unwrap();
    let mut observed = false;
    for _ in 0..100 {
        observed=owner.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name='gofree-ldap1-active-cancel' AND wait_event_type='Lock')",&[]).await.unwrap().get(0);
        if observed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    if abandon {
        client::send(&mut socket, client::message(2, LdapOp::AbandonRequest(1))).await;
        // Bind drains earlier operations. Its reply must be the next message
        // even while the directory table remains locked.
        client::verify_ready(&mut socket).await;
    } else {
        let request = LdapOp::ExtendedRequest(ldap3_proto::proto::LdapExtendedRequest {
            name: "1.3.6.1.1.8".into(),
            value: Some(vec![0x30, 3, 2, 1, 1]),
        });
        client::send(&mut socket, client::message(2, request)).await;
        let mut replies = [
            client::receive(&mut socket).await,
            client::receive(&mut socket).await,
        ];
        replies.sort_by_key(|reply| reply.msgid);
        assert_eq!(
            replies,
            [
                client::message(
                    1,
                    LdapOp::SearchResultDone(client::result(LdapResultCode::Canceled, ""))
                ),
                client::message(2, client::extended(LdapResultCode::Success, "")),
            ]
        );
    }

    let mut cancelled = false;
    for _ in 0..100 {
        let active:bool=owner.query_one("SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND application_name='gofree-ldap1-active-cancel' AND wait_event_type='Lock')",&[]).await.unwrap().get(0);
        if !active {
            cancelled = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    owner.batch_execute("ROLLBACK").await.unwrap();
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    assert!(observed, "test did not reach the blocked real query");
    assert!(
        cancelled,
        "{case} left the directory query waiting for its SQL deadline"
    );
}
#[tokio::test]
async fn app_scoped_directory_reads_without_a_gal_worker() {
    // The extra fixture includes Team and Room. Their mailboxes do not belong to Alice.
    for name in ["groups-empty", "resources-empty"] {
        directory_case(name, BASE, 2, false).await;
    }
    for name in ["contacts-search", "contacts-base", "contacts-compare"] {
        directory_case(name, EXTENDED, 2, false).await;
    }
}

const THREAT_NAMES: [&str; 5] = ["allow", "feed", "ip", "lockout", "policy"];
#[tokio::test]
async fn bind_applies_shared_admission_and_user_policy() {
    use setjoin_conformance::harness::Db;
    use setjoin_threat::{Config, Gate};
    let _serial = SERIAL.lock().await;
    let db = Db::for_case("AUTHRT-LDAP").unwrap();
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET password_hash=$1 WHERE email LIKE '%@ldap1.test'",
            &[&include_str!("../oracle/password-hash.txt")],
        )
        .await
        .unwrap();
    for name in THREAT_NAMES {
        let case = session(THREAT, name);
        assert_eq!(case["transport"], "tls");
        assert_eq!(case["steps"].as_array().unwrap().len(), 1);
        owner
            .execute(
                "DELETE FROM auth_event_log WHERE email='alice@ldap1.test'",
                &[],
            )
            .await
            .unwrap();
        owner
            .batch_execute(include_str!("../oracle/threat/reset.sql"))
            .await
            .unwrap();
        let sql=match name {"feed"=>"INSERT INTO threat_feed_blocks(cidr,source) VALUES('127.0.0.1/32','authrt-ldap')","ip"=>"INSERT INTO ip_rules(cidr,action,description) VALUES('127.0.0.1/32','block','authrt-ldap')","lockout"=>"INSERT INTO auth_lockouts(lockout_key,locked_until) VALUES('user:alice@ldap1.test',now()+interval '5 seconds')","policy"=>r#"INSERT INTO conditional_access_policies(id,name,priority,state,scope_type,scope_target,conditions,actions) VALUES(9420422,'authrt-ldap',9422,'on','user','9342011','{}','{"action":"block"}')"#,_=>"SELECT 1"};
        owner.batch_execute(sql).await.unwrap();
        let app_pool = setjoin_pg::AppPool::from_dsn(db.app_dsn(), 4).unwrap();
        let mut config = Config::default();
        for key in [
            "geo_block",
            "spray_detect",
            "captcha",
            "tarpit",
            "rate_limit",
            "conditional_access",
        ] {
            config.overrides.insert(format!("feature.{key}"), false);
        }
        config.overrides.insert("feature.threat_feed".into(), true);
        config.overrides.insert(
            "feature.conditional_access".into(),
            case["name"] == "policy",
        );
        let gate = Gate::load(
            app_pool,
            setjoin_threat::WorkerPools::from_dsn(db.worker_dsn()).unwrap(),
            config,
            None,
        )
        .await
        .unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (stop, rx) = watch::channel(false);
        let server = fixture_server_for_db(&db, "ldap1.test")
            .with_tls(tls_server())
            .with_threat_gate(gate);
        let task = tokio::spawn(Arc::new(server).serve(listener, rx));
        let mut socket = tls_client(addr).await;
        let allowed = name == "allow";
        let code = if allowed {
            LdapResultCode::Success
        } else {
            LdapResultCode::InvalidCredentials
        };
        client::exchange(
            &mut socket,
            name,
            &case["steps"][0],
            vec![client::bind(code)],
        )
        .await;
        if !allowed {
            let search = session(BASE, "people");
            let denied = client::result(LdapResultCode::InsufficentAccessRights, "");
            client::exchange(
                &mut socket,
                name,
                &search["steps"][1],
                vec![LdapOp::SearchResultDone(denied)],
            )
            .await;
        }
        client::verify_ready(&mut socket).await;
        let event=owner.query_one(
            "SELECT event, user_id, host(ip_address) FROM auth_event_log WHERE provider='ldap' AND email='alice@ldap1.test'",
            &[],
        ).await.unwrap();
        assert_eq!(
            event.get::<_, String>(0),
            if allowed { "login" } else { "login_failed" },
            "{name}"
        );
        assert_eq!(
            event.get::<_, Option<i64>>(1),
            (allowed || name == "policy").then_some(9342011),
            "{name}"
        );
        assert_eq!(event.get::<_, String>(2), "127.0.0.1");
        drop(socket);
        stop.send(true).unwrap();
        task.await.unwrap().unwrap();
    }
    owner
        .batch_execute(include_str!("../oracle/threat/reset.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
}

/// Hold the first credential exchange while a pipelined failing Bind arrives.
struct InterleavedBinds {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
    failed: tokio::sync::Notify,
    tarpit_post_auth: std::sync::atomic::AtomicBool,
}
impl setjoin_threat::ThreatGate for InterleavedBinds {
    fn intercept<'a>(
        &'a self,
        meta: &'a setjoin_threat::ConnectionMeta,
    ) -> futures_util::future::BoxFuture<'a, (setjoin_threat::ThreatAction, Duration)> {
        Box::pin(async move {
            if meta.username == "alice@ldap1.test" {
                self.entered.notify_one();
                self.release.notified().await;
                (setjoin_threat::ThreatAction::Allow, Duration::ZERO)
            } else {
                self.failed.notify_one();
                (setjoin_threat::ThreatAction::Reject, Duration::ZERO)
            }
        })
    }
    fn record_result<'a>(
        &'a self,
        _: &'a setjoin_threat::ConnectionMeta,
        _: bool,
        _: i64,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn evaluate_post_auth<'a>(
        &'a self,
        _: &'a mut setjoin_threat::ConnectionMeta,
    ) -> futures_util::future::BoxFuture<'a, (setjoin_threat::ThreatAction, String)> {
        use setjoin_threat::ThreatAction;
        Box::pin(async move {
            let action = if self
                .tarpit_post_auth
                .swap(false, std::sync::atomic::Ordering::SeqCst)
            {
                ThreatAction::Tarpitted
            } else {
                ThreatAction::Allow
            };
            (action, String::new())
        })
    }
}

#[tokio::test]
async fn interleaved_valid_then_failed_binds_leave_connection_anonymous() {
    use futures_util::{FutureExt, SinkExt, StreamExt};
    use ldap3_proto::{proto::*, LdapCodec};
    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("AUTHRT-LDAP-bind-race").unwrap();
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET password_hash=$1 WHERE email LIKE '%@ldap1.test'",
            &[&include_str!("../oracle/password-hash.txt")],
        )
        .await
        .unwrap();
    let gate = Arc::new(InterleavedBinds {
        entered: Default::default(),
        release: Default::default(),
        failed: Default::default(),
        tarpit_post_auth: Default::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = fixture_server_for_db(&db, "ldap1.test")
        .with_tls(tls_server())
        .with_threat_gate(gate.clone());
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let outcome = std::panic::AssertUnwindSafe(async {
        let mut socket =
            tokio_util::codec::Framed::new(tls_client(addr).await, LdapCodec::default());
        let people = session(BASE, "people");
        let bind = client::decode(&people["steps"][0]);
        socket.send(bind).await.unwrap();
        tokio::time::timeout(Duration::from_secs(3), gate.entered.notified())
            .await
            .unwrap();
        socket
            .send(LdapMsg {
                msgid: 2,
                op: LdapOp::BindRequest(LdapBindRequest {
                    version: 3,
                    dn: "denied@ldap1.test".into(),
                    cred: LdapBindCred::Simple("wrong".into()),
                }),
                ctrl: vec![],
            })
            .await
            .unwrap();
        // Concurrent implementations enter the failing Bind before releasing A.
        // Serialized implementations defer B until A completes.
        let _ = tokio::time::timeout(Duration::from_millis(200), gate.failed.notified()).await;
        gate.release.notify_one();
        let mut codes = vec![];
        for _ in 0..2 {
            let reply = tokio::time::timeout(Duration::from_secs(5), socket.next())
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            let LdapOp::BindResponse(response) = reply.op else {
                panic!("expected Bind response")
            };
            codes.push((reply.msgid, response.res.code));
        }
        codes.sort_by_key(|r| r.0);
        assert_eq!(
            codes,
            vec![
                (1, LdapResultCode::Success),
                (2, LdapResultCode::InvalidCredentials)
            ]
        );
        let search = client::decode(&people["steps"][1]);
        socket.send(search).await.unwrap();
        let reply = tokio::time::timeout(Duration::from_secs(3), socket.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        assert!(
            matches!(
                reply.op,
                LdapOp::SearchResultDone(LdapResult {
                    code: LdapResultCode::InsufficentAccessRights,
                    ..
                })
            ),
            "failed pipelined Bind left an authenticated principal: {:?}",
            reply.op
        );

        // The same valid credentials now receive a non-Allow post-auth decision.
        gate.tarpit_post_auth
            .store(true, std::sync::atomic::Ordering::SeqCst);
        gate.release.notify_one();
        let mut socket = socket.into_inner();
        client::exchange(
            &mut socket,
            "post-auth tarpit",
            &people["steps"][0],
            vec![client::bind(LdapResultCode::InvalidCredentials)],
        )
        .await;
        assert!(!gate
            .tarpit_post_auth
            .load(std::sync::atomic::Ordering::SeqCst));
        let denied = client::result(LdapResultCode::InsufficentAccessRights, "");
        client::exchange(
            &mut socket,
            "post-auth tarpit",
            &people["steps"][1],
            vec![LdapOp::SearchResultDone(denied)],
        )
        .await;
    })
    .catch_unwind()
    .await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test]
async fn listener_stops_on_true_or_channel_closure_only() {
    use futures_util::FutureExt;

    for (initial, close) in [(true, false), (false, false), (false, true)] {
        let listener = TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let server = Arc::new(Server::default().with_threat_gate(Arc::new(FixtureGate)));
        let (stop, rx) = watch::channel(initial);
        let serving = server.serve(listener, rx);
        tokio::pin!(serving);
        if !initial {
            assert!(serving.as_mut().now_or_never().is_none());
            stop.send(false).unwrap();
            assert!(serving.as_mut().now_or_never().is_none());
            if close {
                drop(stop);
            } else {
                stop.send(true).unwrap();
            }
        }
        assert!(matches!(serving.now_or_never(), Some(Ok(()))));
    }
}

#[tokio::test]
async fn listener_refuses_missing_threat_policy() {
    for server in [
        Server::default(),
        Server::default().with_threat_policy(setjoin_ldap::ThreatPolicy::Disabled),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (_stop, rx) = watch::channel(false);
        let result = tokio::time::timeout(
            Duration::from_millis(200),
            Arc::new(server).serve(listener, rx),
        )
        .await;
        assert!(
            matches!(result, Ok(Err(ref error)) if error.kind() == std::io::ErrorKind::PermissionDenied),
            "LDAP accepted sessions without an enforced threat policy: {result:?}"
        );
    }
}

// Only the isolated listener fixture uses an allow-all policy. Production serve
// still requires explicit Enforced wiring, including for anonymous operations.
struct FixtureGate;
impl setjoin_threat::ThreatGate for FixtureGate {
    fn intercept<'a>(
        &'a self,
        _: &'a setjoin_threat::ConnectionMeta,
    ) -> futures_util::future::BoxFuture<'a, (setjoin_threat::ThreatAction, std::time::Duration)>
    {
        Box::pin(async {
            (
                setjoin_threat::ThreatAction::Allow,
                std::time::Duration::ZERO,
            )
        })
    }
    fn record_result<'a>(
        &'a self,
        _: &'a setjoin_threat::ConnectionMeta,
        _: bool,
        _: i64,
    ) -> futures_util::future::BoxFuture<'a, ()> {
        Box::pin(async {})
    }
    fn evaluate_post_auth<'a>(
        &'a self,
        _: &'a mut setjoin_threat::ConnectionMeta,
    ) -> futures_util::future::BoxFuture<'a, (setjoin_threat::ThreatAction, String)> {
        Box::pin(async { (setjoin_threat::ThreatAction::Allow, String::new()) })
    }
}
fn fixture_server(
    app_dsn: &str,
    worker_dsn: &str,
    domain: impl Into<String>,
    gal_worker: bool,
) -> Server {
    let app = setjoin_pg::AppPool::from_dsn(app_dsn, 4).unwrap();
    let worker = setjoin_pg::AdminWorkerPool::from_dsn(worker_dsn, 4).unwrap();
    let groups = Arc::new(setjoin_authz::groups::GroupResolver::new(app.clone()));
    let tx = setjoin_authz::principals::TxFactory::with_admin_pool(app, worker.clone(), groups);
    Server::new(tx, gal_worker.then_some(worker), domain).with_threat_gate(Arc::new(FixtureGate))
}

fn fixture_server_for_db(
    db: &setjoin_conformance::harness::Db,
    domain: impl Into<String>,
) -> Server {
    fixture_server(db.app_dsn(), db.worker_dsn(), domain, true)
}

#[tokio::test]
async fn disconnect_during_bind_releases_connection_admission() {
    use futures_util::SinkExt;
    use ldap3_proto::{proto::*, LdapCodec};
    let gate = Arc::new(InterleavedBinds {
        entered: Default::default(),
        release: Default::default(),
        failed: Default::default(),
        tarpit_post_auth: Default::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = Server::default()
        .with_tls(tls_server())
        .with_threat_gate(gate.clone())
        .with_max_connections(1);
    let task = tokio::spawn(Arc::new(server).serve(listener, rx));
    let mut first = tokio_util::codec::Framed::new(tls_client(addr).await, LdapCodec::default());
    first
        .send(LdapMsg {
            msgid: 1,
            op: LdapOp::BindRequest(LdapBindRequest {
                version: 3,
                dn: "alice@ldap1.test".into(),
                cred: LdapBindCred::Simple("irrelevant".into()),
            }),
            ctrl: vec![],
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(3), gate.entered.notified())
        .await
        .unwrap();
    drop(first);
    let second = tokio::time::timeout(Duration::from_secs(1), tls_client(addr)).await;
    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    assert!(
        second.is_ok(),
        "disconnected Bind retained the sole connection permit"
    );
}

/// #393: TOTP users' account passwords are refused with InvalidCredentials while
/// spending a constant-time dummy hash (F7/N3), whereas their app passwords bind
/// cleanly and can search the directory. Guest app passwords are refused.
#[tokio::test]
async fn totp_user_refuses_account_password_with_dummy_hash_and_accepts_app_password() {
    use futures_util::{FutureExt, SinkExt, StreamExt};
    use ldap3_proto::{proto::*, LdapCodec};

    let _serial = SERIAL.lock().await;
    let db = setjoin_conformance::harness::Db::for_case("ldap-totp-app-password")
        .expect("LDAP tests require disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET password_hash=$1, totp_enabled=true WHERE id=9342011",
            &[&include_str!("../oracle/password-hash.txt")],
        )
        .await
        .unwrap();
    let app_token = "ldap393-totp-app-password";
    owner
        .execute(
            "INSERT INTO app_passwords(user_id, name, label, token_hash) VALUES(9342011, 'ldap393', 'ldap393', encode(sha256(convert_to($1, 'UTF8')), 'hex'))",
            &[&app_token],
        )
        .await
        .unwrap();
    let guest_token = "ldap393-guest-app-password";
    owner
        .execute(
            "INSERT INTO guest_accounts(user_id, invited_email, invited_by_email, host_domain_id, status) \
             SELECT 9342012, 'bob@ldap1.test', 'alice@ldap1.test', domain_id, 'active' FROM users WHERE id=9342012",
            &[],
        )
        .await
        .unwrap();
    owner
        .execute(
            "INSERT INTO app_passwords(user_id, name, label, token_hash) VALUES(9342012, 'ldap393g', 'ldap393g', encode(sha256(convert_to($1, 'UTF8')), 'hex'))",
            &[&guest_token],
        )
        .await
        .unwrap();

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = Arc::new(fixture_server_for_db(&db, "ldap1.test").with_tls(tls_server()));
    let task = tokio::spawn(server.clone().serve(l, rx));

    let outcome = std::panic::AssertUnwindSafe(async {
        let mut framed =
            tokio_util::codec::Framed::new(tls_client(addr).await, LdapCodec::default());
        // 1. TOTP user presenting their real account password -> InvalidCredentials + dummy hash spent.
        let before_dummy = server.dummy_verifications();
        framed
            .send(LdapMsg {
                msgid: 1,
                op: LdapOp::BindRequest(LdapBindRequest {
                    version: 3,
                    dn: "alice@ldap1.test".into(),
                    cred: LdapBindCred::Simple("LDAP1-correct-password!".into()),
                }),
                ctrl: vec![],
            })
            .await
            .unwrap();
        let reply = framed.next().await.unwrap().unwrap();
        assert!(
            matches!(
                reply.op,
                LdapOp::BindResponse(LdapBindResponse {
                    res: LdapResult {
                        code: LdapResultCode::InvalidCredentials,
                        ..
                    },
                    ..
                })
            ),
            "TOTP account password must be refused: {reply:?}"
        );
        assert_eq!(
            server.dummy_verifications(),
            before_dummy + 1,
            "#393 F7/N3: TOTP account-password refusal must spend one dummy hash"
        );

        // 2. Guest user presenting an app password -> InvalidCredentials.
        framed
            .send(LdapMsg {
                msgid: 2,
                op: LdapOp::BindRequest(LdapBindRequest {
                    version: 3,
                    dn: "bob@ldap1.test".into(),
                    cred: LdapBindCred::Simple(guest_token.into()),
                }),
                ctrl: vec![],
            })
            .await
            .unwrap();
        let reply = framed.next().await.unwrap().unwrap();
        assert!(
            matches!(
                reply.op,
                LdapOp::BindResponse(LdapBindResponse {
                    res: LdapResult {
                        code: LdapResultCode::InvalidCredentials,
                        ..
                    },
                    ..
                })
            ),
            "guest app password must be refused on LDAP: {reply:?}"
        );

        // 3. Same TOTP user presenting their app password -> Success.
        framed
            .send(LdapMsg {
                msgid: 3,
                op: LdapOp::BindRequest(LdapBindRequest {
                    version: 3,
                    dn: "alice@ldap1.test".into(),
                    cred: LdapBindCred::Simple(app_token.into()),
                }),
                ctrl: vec![],
            })
            .await
            .unwrap();
        let reply = framed.next().await.unwrap().unwrap();
        assert!(
            matches!(
                reply.op,
                LdapOp::BindResponse(LdapBindResponse {
                    res: LdapResult {
                        code: LdapResultCode::Success,
                        ..
                    },
                    ..
                })
            ),
            "TOTP user app password must bind cleanly: {reply:?}"
        );
        let mut socket = framed.into_inner();
        directory_contract::guest_visibility(&mut socket).await;
        client::verify_ready(&mut socket).await;
    })
    .catch_unwind()
    .await;

    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner
        .execute("DELETE FROM guest_accounts WHERE user_id=9342012", &[])
        .await
        .unwrap();
    owner
        .execute(
            "DELETE FROM app_passwords WHERE user_id IN (9342011, 9342012)",
            &[],
        )
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

/// #296 item 6: LDAP simple Bind persists `login` and `login_failed` rows in
/// `auth_event_log` with `provider = 'ldap'` and a bare canonical INET peer IP.
#[tokio::test]
async fn ldap_bind_records_login_and_login_failed_auth_events_with_peer_ip() {
    use futures_util::{FutureExt, SinkExt, StreamExt};
    use ldap3_proto::{proto::*, LdapCodec};
    use setjoin_conformance::harness::Db;
    use tokio_util::codec::Framed;

    let _serial = SERIAL.lock().await;
    let db =
        Db::for_case("ldap-bind-auth-events").expect("LDAP tests require disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET password_hash=$1 WHERE email LIKE '%@ldap1.test'",
            &[&include_str!("../oracle/password-hash.txt")],
        )
        .await
        .unwrap();

    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let server = Arc::new(fixture_server_for_db(&db, "ldap1.test").with_tls(tls_server()));
    let task = tokio::spawn(server.serve(l, rx));

    let outcome = std::panic::AssertUnwindSafe(async {
        let mut framed = Framed::new(tls_client(addr).await, LdapCodec::default());
        // 1. Failed bind -> login_failed with provider='ldap' and valid INET IP.
        framed
            .send(LdapMsg {
                msgid: 1,
                op: LdapOp::BindRequest(LdapBindRequest {
                    version: 3,
                    dn: "alice@ldap1.test".into(),
                    cred: LdapBindCred::Simple("wrong-password".into()),
                }),
                ctrl: vec![],
            })
            .await
            .unwrap();
        let reply = framed.next().await.unwrap().unwrap();
        assert!(matches!(
            reply.op,
            LdapOp::BindResponse(LdapBindResponse {
                res: LdapResult {
                    code: LdapResultCode::InvalidCredentials,
                    ..
                },
                ..
            })
        ));

        // 2. Successful bind -> login with provider='ldap', user_id, and valid INET IP.
        framed
            .send(LdapMsg {
                msgid: 2,
                op: LdapOp::BindRequest(LdapBindRequest {
                    version: 3,
                    dn: "alice@ldap1.test".into(),
                    cred: LdapBindCred::Simple("LDAP1-correct-password!".into()),
                }),
                ctrl: vec![],
            })
            .await
            .unwrap();
        let reply = framed.next().await.unwrap().unwrap();
        assert!(matches!(
            reply.op,
            LdapOp::BindResponse(LdapBindResponse {
                res: LdapResult {
                    code: LdapResultCode::Success,
                    ..
                },
                ..
            })
        ));

        type AuthEvent = (String, String, Option<i64>, Option<String>, Option<String>);
        let rows: Vec<AuthEvent> = owner
            .query(
                "SELECT event, provider, user_id, email, host(ip_address) \
                 FROM auth_event_log \
                 WHERE email = 'alice@ldap1.test' AND provider = 'ldap' \
                 ORDER BY id",
                &[],
            )
            .await
            .unwrap()
            .into_iter()
            .map(|r| (r.get(0), r.get(1), r.get(2), r.get(3), r.get(4)))
            .collect();
        assert_eq!(
            rows,
            vec![
                (
                    "login_failed".into(),
                    "ldap".into(),
                    None,
                    Some("alice@ldap1.test".into()),
                    Some("127.0.0.1".into()),
                ),
                (
                    "login".into(),
                    "ldap".into(),
                    Some(9342011),
                    Some("alice@ldap1.test".into()),
                    Some("127.0.0.1".into()),
                ),
            ],
            "LDAP Bind must persist both login_failed and login auth_event_log rows with peer IP"
        );
    })
    .catch_unwind()
    .await;

    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

#[tokio::test]
async fn bind_fails_unavailable_when_ldap_gal_disabled_and_evicts_sessions() {
    use futures_util::{FutureExt, SinkExt, StreamExt};
    use ldap3_proto::{proto::*, LdapCodec};
    use setjoin_conformance::harness::Db;
    use tokio_util::codec::Framed;

    let _serial = SERIAL.lock().await;
    let db =
        Db::for_case("ldap-gal-disabled-762").expect("LDAP tests require disposable PostgreSQL");
    let owner = db.connect().await.unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/seed.sql"))
        .await
        .unwrap();
    owner
        .execute(
            "UPDATE users SET password_hash=$1 WHERE email LIKE '%@ldap1.test'",
            &[&include_str!("../oracle/password-hash.txt")],
        )
        .await
        .unwrap();
    let prev_ldap_gal: bool = owner
        .query_one(
            "SELECT enabled FROM feature_toggles WHERE key = 'feature.ldap_gal'",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = TRUE WHERE key = 'feature.ldap_gal'",
            &[],
        )
        .await
        .unwrap();

    let registry = Arc::new(setjoin_threat::registry::ProtocolSessionRegistry::default());
    let server = Arc::new(
        fixture_server_for_db(&db, "ldap1.test")
            .with_session_registry(registry)
            .with_tls(tls_server()),
    );
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (stop, rx) = watch::channel(false);
    let task = tokio::spawn(server.clone().serve(l, rx));

    let outcome = std::panic::AssertUnwindSafe(async {
        let request = LdapMsg {
            msgid: 1,
            op: LdapOp::BindRequest(LdapBindRequest {
                version: 3,
                dn: "alice@ldap1.test".into(),
                cred: LdapBindCred::Simple("LDAP1-correct-password!".into()),
            }),
            ctrl: vec![],
        };
        let mut active = Framed::new(tls_client(addr).await, LdapCodec::default());
        active.send(request.clone()).await.unwrap();
        let reply = active.next().await.unwrap().unwrap();
        assert!(matches!(
            reply.op,
            LdapOp::BindResponse(LdapBindResponse {
                res: LdapResult {
                    code: LdapResultCode::Success,
                    ..
                },
                ..
            })
        ));

        owner
            .execute(
                "UPDATE feature_toggles SET enabled = FALSE WHERE key = 'feature.ldap_gal'",
                &[],
            )
            .await
            .unwrap();
        server.evict_all_sessions();
        let closed = tokio::time::timeout(Duration::from_secs(5), active.next())
            .await
            .expect("LDAP eviction must close the authenticated connection");
        assert!(!matches!(closed, Some(Ok(_))));

        let mut framed = Framed::new(tls_client(addr).await, LdapCodec::default());
        framed.send(request).await.unwrap();
        let reply = framed.next().await.unwrap().unwrap();
        assert!(matches!(
            reply.op,
            LdapOp::BindResponse(LdapBindResponse {
                res: LdapResult {
                    code: LdapResultCode::Unavailable,
                    ..
                },
                ..
            })
        ));
    })
    .catch_unwind()
    .await;

    stop.send(true).unwrap();
    task.await.unwrap().unwrap();
    owner
        .execute(
            "UPDATE feature_toggles SET enabled = $1 WHERE key = 'feature.ldap_gal'",
            &[&prev_ldap_gal],
        )
        .await
        .unwrap();
    owner
        .batch_execute(include_str!("../oracle/cleanup.sql"))
        .await
        .unwrap();
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
}

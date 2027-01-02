//! Platform discovery with isolated DNS and HTTPS peers, plus startup and switch guards.
use hickory_resolver::{
    config::{LookupIpStrategy, NameServerConfig, ResolveHosts, ResolverConfig},
    net::runtime::TokioRuntimeProvider,
    proto::{
        op::Message,
        rr::{
            rdata::{A, MX, SRV},
            Name, RData, Record, RecordType,
        },
    },
    Resolver,
};
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    ssl::{SslAcceptor, SslMethod},
    x509::{extension::SubjectAlternativeName, X509Builder, X509NameBuilder},
};
use serde_json::{json, Value};
use setjoin_edge_contract::{
    AdminSwitch, SwitchCategory, SwitchChangeMode, SwitchDisableBehavior, SwitchSource,
};
use setjoin_platform::{
    acme,
    discovery::Discovery,
    feature_flags::{
        switches::{Mode, Registry, Row, Snapshot},
        Access, Error, Read, Scope, SystemAccess,
    },
    features,
    http::BoxError,
};
use setjoin_schema::feature_registry;
use sha2::{Digest, Sha256};
use std::{
    io::{BufRead, BufReader, Write},
    net::Ipv4Addr,
    time::Duration,
};
use tokio::net::{TcpListener, UdpSocket};

const HOST: &str = "peer.example.test";

async fn serve_dns(socket: UdpSocket) -> Result<(), BoxError> {
    let mut buf = [0; 4096];
    let peer = Name::from_ascii(format!("{HOST}."))?;
    // Derive a stable DNS answer locally. Discovery checks it before mapping HOST to loopback.
    let octets: [u8; 4] = Sha256::digest(HOST)[..4].try_into()?;
    let peer_ip = Ipv4Addr::from(octets);
    assert!(!setjoin_authz::ssrf::blocked(peer_ip.into()));
    loop {
        let (len, sender) = socket.recv_from(&mut buf).await?;
        let request = Message::from_vec(&buf[..len])?;
        let mut reply = Message::response(request.metadata.id, request.metadata.op_code);
        reply.metadata.authoritative = true;
        reply.metadata.recursion_available = true;
        reply.metadata.recursion_desired = request.metadata.recursion_desired;
        reply.edns = request.edns;
        for query in request.queries {
            let name = query.name().to_utf8().to_ascii_lowercase();
            let data = match (name.as_str(), query.query_type()) {
                ("_jmap._tcp.alpha.example.test.", RecordType::SRV) => {
                    Some(RData::SRV(SRV::new(0, 0, 443, peer.clone())))
                }
                ("_jmap._tcp.no-jmap.example.test.", RecordType::SRV) => {
                    Some(RData::SRV(SRV::new(0, 0, 0, Name::from_ascii(".")?)))
                }
                ("no-jmap.example.test.", RecordType::MX) => {
                    return Err("unexpected MX fallback after explicit JMAP refusal".into());
                }
                ("beta.example.test.", RecordType::MX) => {
                    Some(RData::MX(MX::new(10, peer.clone())))
                }
                ("no-mail.example.test.", RecordType::MX) => {
                    Some(RData::MX(MX::new(0, Name::from_ascii(".")?)))
                }
                (_, RecordType::A) if query.name() == &peer => Some(RData::A(A(peer_ip))),
                _ => None,
            };
            if let Some(data) = data {
                reply
                    .answers
                    .push(Record::from_rdata(query.name().clone(), 0, data));
            }
            reply.queries.push(query);
        }
        socket.send_to(&reply.to_vec()?, sender).await?;
    }
}

#[tokio::test]
async fn admin_dns_rejects_null_mx() -> Result<(), BoxError> {
    let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let resolver = setjoin_platform::dns::Resolver::Server(dns.local_addr()?);
    let cases = async {
        assert_eq!(
            resolver.mx("no-mail.example.test").await,
            Err("null MX record".into())
        );
        assert_eq!(
            resolver.mx("beta.example.test").await,
            Ok(vec![format!("{HOST}.")])
        );
        Ok::<_, BoxError>(())
    };
    tokio::select! {
        result = serve_dns(dns) => result,
        result = tokio::time::timeout(Duration::from_secs(10), cases) => result?,
    }
}

// Generate a certificate for the mapped host without changing process settings.
fn peer_tls() -> Result<(SslAcceptor, Vec<u8>), BoxError> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", HOST)?;
    let name = name.build();
    let mut cert = X509Builder::new()?;
    cert.set_version(2)?;
    cert.set_serial_number(BigNum::from_u32(1)?.to_asn1_integer()?.as_ref())?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_pubkey(&key)?;
    cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    let san = SubjectAlternativeName::new()
        .dns(HOST)
        .build(&cert.x509v3_context(None, None))?;
    cert.append_extension(san)?;
    cert.sign(&key, MessageDigest::sha256())?;
    let cert = cert.build();
    let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
    tls.set_certificate(&cert)?;
    tls.set_private_key(&key)?;
    Ok((tls.build(), cert.to_pem()?))
}

struct Peer {
    listener: TcpListener,
    tls: SslAcceptor,
    discovery: Discovery,
}

impl Peer {
    async fn lookup(&self, domain: &str, body: &str) -> Result<Option<String>, BoxError> {
        // Require the request even for a rejected document, so transport failure cannot pass.
        let serve = async {
            let stream = self.listener.accept().await?.0.into_std()?;
            let tls = self.tls.clone();
            let body = body.to_owned();
            tokio::task::spawn_blocking(move || -> Result<(), BoxError> {
                stream.set_nonblocking(false)?;
                stream.set_read_timeout(Some(Duration::from_secs(5)))?;
                stream.set_write_timeout(Some(Duration::from_secs(5)))?;
                let mut socket = tls.accept(stream)?;
                let mut lines = BufReader::new(&mut socket).lines();
                assert_eq!(
                    lines.next().transpose()?.as_deref(),
                    Some("GET /.well-known/setjoin HTTP/1.1")
                );
                let mut host = false;
                for line in lines {
                    let line = line?;
                    if line.is_empty() {
                        break;
                    }
                    host |= line.eq_ignore_ascii_case("Host: peer.example.test:443");
                }
                assert!(host);
                write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                )?;
                Ok(())
            })
            .await?
        };
        let (served, result) = tokio::join!(serve, self.discovery.get(domain));
        served?;
        Ok(result)
    }
}

#[tokio::test]
async fn discovery_validates_documents_and_caches_by_domain() -> Result<(), BoxError> {
    let dns = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = dns.local_addr()?;
    let mut server = NameServerConfig::udp(addr.ip());
    for connection in &mut server.connections {
        connection.port = addr.port();
    }
    let mut resolver = Resolver::builder_with_config(
        ResolverConfig::from_name_servers(vec![server]),
        TokioRuntimeProvider::default(),
    );
    resolver.options_mut().cache_size = 0;
    resolver.options_mut().ip_strategy = LookupIpStrategy::Ipv4AndIpv6;
    resolver.options_mut().use_hosts_file = ResolveHosts::Never;
    let resolver = resolver.build()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let (tls, ca) = peer_tls()?;
    let address = listener.local_addr()?;
    let mut malformed = ca.clone();
    let first_line = malformed.iter().position(|&b| b == b'\n').unwrap();
    malformed[first_line + 1] = b'!';
    assert!(Discovery::for_tests(resolver.clone(), HOST, address, &malformed).is_err());
    let peer = Peer {
        discovery: Discovery::for_tests(resolver, HOST, address, &ca)?,
        listener,
        tls,
    };
    let cases = async {
        let alpha = "alpha.example.test";
        let beta = "beta.example.test";
        assert_eq!(peer.discovery.get("no-jmap.example.test").await, None);
        for invalid in [
            r#"{"features":["mail"]}"#,
            r#"{"features":"jmap"}"#,
            r#"{"features":["jmap"],"login_field":false}"#,
            r#"{"features":["jmap"],"login_domain_hint":null}"#,
            r#"{"features":["jmap"],"features":["jmap"]}"#,
            r#"{"features":["jmap"]} {}"#,
        ] {
            assert_eq!(peer.lookup(alpha, invalid).await?, None, "{invalid}");
        }
        let doc = r#"{"features":["jmap"],"login_field":"email","login_domain_hint":"alpha.example.test"}"#;
        let limit = format!("{doc}{}", " ".repeat(65_536 - doc.len()));
        assert_eq!(limit.len(), 65_536);
        assert_eq!(peer.lookup(alpha, &format!("{limit} ")).await?, None);
        let first = peer
            .lookup(alpha, &limit)
            .await?
            .expect("valid SRV response");
        assert_eq!(
            serde_json::from_str::<Value>(&first)?,
            json!({
                "url": "https://peer.example.test:443", "login_field": "email",
                "login_domain_hint": alpha, "discovered_via": "srv"
            })
        );
        let second = peer
            .lookup(beta, r#"{"features":["jmap"],"login_field":"upn"}"#)
            .await?
            .expect("valid MX response");
        assert_eq!(
            serde_json::from_str::<Value>(&second)?,
            json!({
                "url": "https://peer.example.test:443", "login_field": "upn", "discovered_via": "mx"
            })
        );
        assert_eq!(peer.discovery.get(alpha).await, Some(first));
        assert_eq!(peer.discovery.get(beta).await, Some(second));
        Ok::<_, BoxError>(())
    };
    tokio::select! {
        result = serve_dns(dns) => result,
        result = tokio::time::timeout(Duration::from_secs(20), cases) => result?,
    }
}

#[test]
fn retired_acme_rejects_opt_ins_and_reports_only_effective_trigger_names() {
    let empty = std::iter::empty::<(&str, &str)>();
    assert_eq!(acme::retirement_error_os(empty), None);
    let disabled = [
        ("TLS_AUTOCERT_CACHE_DIR", "import-cache"),
        ("TLS_AUTOCERT_ROLLOUT", "false"),
        ("ACME_DOMAINS", "  "),
        ("RUST_WORKERS_ON", "cert-monitor,acme-renewal-preview"),
    ];
    assert_eq!(acme::retirement_error_os(disabled), None);
    let legacy = [
        ("TLS_DNS_PROVIDER", "example-provider"),
        ("TLS_AUTOCERT_ROLLOUT", " True "),
        ("ACME_DOMAINS", "alpha.example.test"),
        ("TLS_AUTOCERT_DOMAINS", "beta.example.test"),
        ("RUST_WORKERS_ON", "cert-monitor, acme-renewal "),
    ];
    let error = acme::retirement_error_os(disabled.into_iter().chain(legacy))
        .expect("retired issuance must block startup");
    assert!(error.contains(concat!(
        "triggers=[ACME_DOMAINS,RUST_WORKERS_ON=acme-renewal,",
        "TLS_AUTOCERT_DOMAINS,TLS_AUTOCERT_ROLLOUT,TLS_DNS_PROVIDER]"
    )));
    for (_, value) in legacy {
        assert!(!error.contains(value));
    }
    assert!(error.contains("EDGE_TLS_ACME_MIGRATION.md"));
    let cleared = [("TLS_DNS_PROVIDER", ""), ("TLS_AUTOCERT_DOMAINS", "\t")];
    assert_eq!(
        acme::retirement_error_os(legacy.into_iter().chain(disabled).chain(cleared)),
        None
    );
}

fn snapshot(federation: Option<bool>) -> Snapshot {
    let rows = feature_registry::SWITCHES
        .iter()
        .map(|meta| {
            let stored = if meta.key == "feature.federation" {
                federation
            } else {
                None
            };
            let enabled = stored.unwrap_or(meta.default_enabled);
            Row {
                name: meta.key.into(),
                switch: AdminSwitch {
                    key: meta.key.into(),
                    category: match meta.category {
                        feature_registry::SwitchCategory::Protocol => SwitchCategory::Protocol,
                        feature_registry::SwitchCategory::Workload => SwitchCategory::Workload,
                        feature_registry::SwitchCategory::SecurityPolicy => {
                            SwitchCategory::SecurityPolicy
                        }
                    },
                    display_group: meta.display_group.into(),
                    description: meta.key.into(),
                    impact: "Review before activation".into(),
                    enabled,
                    stored_enabled: stored,
                    default_enabled: meta.default_enabled,
                    gateway_effective: enabled,
                    gateway_source: if stored.is_some() {
                        SwitchSource::Database
                    } else {
                        SwitchSource::Default
                    },
                    change_mode: SwitchChangeMode::Live,
                    disable_behavior: SwitchDisableBehavior::Immediate,
                    dependencies: vec![],
                    confirmation_required: false,
                    sidecars: vec![],
                },
            }
        })
        .collect();
    Snapshot {
        rows,
        mode: Mode::Enforce,
        has_unknown_keys: false,
    }
}

#[test]
fn default_off_switch_changes_and_receipts_are_bound_to_one_tenant() {
    for key in [
        "feature.federation",
        "feature.guest_accounts",
        "feature.directory_group_authority",
    ] {
        assert_eq!(features::lookup(key), Some(false), "{key}");
    }
    let admin = Access {
        scope: Scope {
            tenant: 1,
            actor: 7,
            auth_generation: 3,
        },
        system: SystemAccess::ConfigureOrganization,
        office_manage: false,
    };
    let other = Access {
        scope: Scope {
            tenant: 2,
            ..admin.scope
        },
        ..admin
    };
    let load = |access: Access, scope, stored| {
        Registry::load(access, scope, Read::Ready(snapshot(stored)))
    };
    for tenant in [-1, 0] {
        let scope = Scope {
            tenant,
            ..admin.scope
        };
        assert_eq!(
            load(Access { scope, ..admin }, scope, None),
            Err(Error::Invalid)
        );
    }
    assert_eq!(load(admin, other.scope, None), Err(Error::Denied));
    let registry = load(admin, admin.scope, None).unwrap();
    let changes = [("feature.federation", true)];
    assert!(matches!(
        registry.preview(other, &changes),
        Err(Error::Denied)
    ));
    let preview = || registry.preview(admin, &changes).unwrap();
    assert!(matches!(
        preview().confirm(other, &registry, "Enable federation"),
        Err(Error::Denied)
    ));
    let submit = || {
        preview()
            .confirm(admin, &registry, "Enable federation")
            .unwrap()
    };
    assert_eq!(submit().writes(), &changes);
    let foreign = load(other, other.scope, Some(true)).unwrap();
    assert_eq!(submit().verify(&changes, &foreign), Err(Error::Unconfirmed));
    assert_eq!(
        submit().verify(&changes, &registry),
        Err(Error::Unconfirmed)
    );
    let refreshed = load(admin, admin.scope, Some(true)).unwrap();
    assert_eq!(submit().verify(&changes, &refreshed), Ok(()));
}

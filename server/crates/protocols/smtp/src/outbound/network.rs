//! Production DNS/socket operations; queue and protocol choices stay upstream.
use super::Network;
use crate::mail_auth::{Dns, DnsError, DnsType, SystemDns};
use futures_util::future::BoxFuture;
use hickory_resolver::{
    lookup::Lookup,
    net::{DnsError as ResolverError, NetError, NoRecords},
    proto::{
        op::{Query, ResponseCode},
        rr::{Name, RecordType},
    },
};
use std::{future::Future, net::IpAddr};
use tokio::net::TcpStream;
pub struct SystemNetwork {
    dns: SystemDns,
}
impl SystemNetwork {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            dns: SystemDns::new()?,
        })
    }
    pub async fn local_hostname(&self) -> String {
        if let Ok(mut addresses) = tokio::net::lookup_host(("localhost", 0)).await {
            if let Some(address) = addresses.next() {
                if let Ok(hosts) = std::fs::read_to_string("/etc/hosts") {
                    for line in hosts.lines() {
                        let mut fields = line
                            .split('#')
                            .next()
                            .unwrap_or_default()
                            .split_whitespace();
                        if fields
                            .next()
                            .and_then(|ip| ip.parse::<std::net::IpAddr>().ok())
                            == Some(address.ip())
                        {
                            if let Some(name) = fields.next() {
                                return name.trim_end_matches('.').into();
                            }
                        }
                    }
                }
                if let Ok(names) = self
                    .dns
                    .lookup(DnsType::Ptr, &address.ip().to_string())
                    .await
                {
                    if let Some(name) = names.first() {
                        return name.trim_end_matches('.').into();
                    }
                }
            }
        }
        "mailserver.local".into()
    }
}

// A recursive resolver can return NOERROR without answers for referrals too.
// Require the negative SOA for this exact MX question (RFC 2308 §§2.2, 3).
fn implicit_host(name: &str, negative: &NoRecords) -> Option<String> {
    let asked = Name::from_utf8(name).ok()?;
    let soa = negative.soa.as_deref()?;
    if negative.response_code != ResponseCode::NoError
        || *negative.query != Query::query(asked.clone(), RecordType::MX)
        || soa.dns_class != negative.query.query_class
        || !soa.name.zone_of(&asked)
    {
        return None;
    }
    let host = asked.to_ascii();
    let bare = host.strip_suffix('.')?;
    if bare.contains('_') || rustls_pki_types::DnsName::try_from(bare).is_err() {
        return None;
    }
    Some(host)
}

async fn delivery_mx(
    dns: &dyn Dns,
    name: &str,
    mx: impl Future<Output = Result<Lookup, NetError>>,
) -> Result<Vec<String>, DnsError> {
    let lookup = async {
        let host = match mx.await {
            Ok(records) => {
                // A null MX explicitly declines delivery (RFC 7505). Never
                // append the domain as a backup to an explicit MX list.
                let mut hosts = SystemDns::mx_hosts(records);
                hosts.retain(|host| !host.trim_end_matches('.').is_empty());
                return if hosts.is_empty() {
                    Err(DnsError::NotFound)
                } else {
                    Ok(hosts)
                };
            }
            Err(error) if error.is_nx_domain() => return Err(DnsError::NotFound),
            Err(NetError::Dns(ResolverError::NoRecordsFound(negative))) => {
                implicit_host(name, &negative).ok_or(DnsError::Temporary)?
            }
            Err(_) => return Err(DnsError::Temporary),
        };
        // RFC 5321 §5.1. Keep the hostname for MTA-STS, TLSA, TLS and the
        // ordinary connector. An address alone is never a new MX identity.
        let addresses = dns.lookup(DnsType::Ip, &host).await?;
        if addresses.iter().any(|ip| ip.parse::<IpAddr>().is_ok()) {
            Ok(vec![host])
        } else {
            Err(DnsError::NotFound)
        }
    };
    tokio::time::timeout(SystemDns::LOOKUP_TIMEOUT, lookup)
        .await
        .unwrap_or(Err(DnsError::Temporary))
}

impl Network for SystemNetwork {
    fn mx<'a>(&'a self, domain: &'a str) -> BoxFuture<'a, Result<Vec<String>, String>> {
        Box::pin(async move {
            let name = format!("{}.", domain.strip_suffix('.').unwrap_or(domain));
            delivery_mx(&self.dns, &name, self.dns.mx_records(&name))
                .await
                .map_err(|e| format!("{e:?}"))
        })
    }
    fn connect<'a>(&'a self, host: &'a str) -> BoxFuture<'a, Result<TcpStream, String>> {
        Box::pin(async move {
            let host = host.trim_end_matches('.');
            let addresses = tokio::net::lookup_host((host, 25))
                .await
                .map_err(|e| format!("dial tcp: {e}"))?;
            let mut last = None;
            for address in addresses {
                match TcpStream::connect(address).await {
                    Ok(socket) => return Ok(socket),
                    Err(error) => {
                        let detail = match error.kind() {
                            std::io::ErrorKind::ConnectionRefused => {
                                "connect: connection refused".into()
                            }
                            std::io::ErrorKind::TimedOut => "i/o timeout".into(),
                            _ => error.to_string(),
                        };
                        last = Some(format!("dial tcp {address}: {detail}"));
                    }
                }
            }
            Err(last.unwrap_or_else(|| format!("dial tcp: lookup {host}: no such host")))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mail_auth::{Features, MailAuth};
    use hickory_resolver::proto::rr::{
        rdata::{MX, SOA},
        DNSClass, RData, Record,
    };
    use std::{
        future::{pending, ready},
        sync::{
            atomic::{AtomicUsize, Ordering},
            Arc,
        },
    };

    const DOMAIN: &str = "mail.example.test.";

    struct StubDns {
        addresses: Result<Vec<String>, DnsError>,
        ip_calls: AtomicUsize,
    }

    impl StubDns {
        fn new(addresses: Result<Vec<String>, DnsError>) -> Self {
            Self {
                addresses,
                ip_calls: AtomicUsize::new(0),
            }
        }
    }

    impl Dns for StubDns {
        fn lookup<'a>(
            &'a self,
            kind: DnsType,
            name: &'a str,
        ) -> BoxFuture<'a, Result<Vec<String>, DnsError>> {
            Box::pin(async move {
                assert_eq!(name, DOMAIN);
                match kind {
                    DnsType::Ip => {
                        self.ip_calls.fetch_add(1, Ordering::Relaxed);
                        self.addresses.clone()
                    }
                    DnsType::Txt => Ok(vec!["v=spf1 mx -all".into()]),
                    DnsType::Mx => Err(DnsError::NotFound),
                    DnsType::Ptr => panic!("unexpected PTR query"),
                }
            })
        }
    }

    fn nodata() -> NoRecords {
        let query = Query::query(Name::from_ascii(DOMAIN).unwrap(), RecordType::MX);
        let mut negative = NoRecords::new(query, ResponseCode::NoError);
        negative.soa = Some(Box::new(Record::from_rdata(
            Name::from_ascii("example.test.").unwrap(),
            60,
            SOA::new(
                Name::from_ascii("ns.example.test.").unwrap(),
                Name::from_ascii("hostmaster.example.test.").unwrap(),
                1,
                60,
                60,
                600,
                60,
            ),
        )));
        negative
    }

    fn exchanges(records: &[(u16, &str)]) -> Lookup {
        let domain = Name::from_ascii(DOMAIN).unwrap();
        let answers = records.iter().map(|&(preference, host)| {
            Record::from_rdata(
                domain.clone(),
                60,
                RData::MX(MX::new(preference, Name::from_ascii(host).unwrap())),
            )
        });
        Lookup::new_with_max_ttl(Query::query(domain.clone(), RecordType::MX), answers)
    }

    // RFC 5321 §5.1: an implicit MX has exactly one hostname, regardless
    // of the number or family of its A/AAAA records.
    #[tokio::test]
    async fn authoritative_nodata_requires_an_address_and_keeps_the_mx_identity() {
        for addresses in [
            vec!["192.0.2.25".into()],
            vec!["2001:db8::25".into()],
            vec!["192.0.2.25".into(), "2001:db8::25".into()],
        ] {
            let dns = StubDns::new(Ok(addresses));
            for attempt in 1..=2 {
                let answer = ready(Err(nodata().into()));
                assert_eq!(
                    delivery_mx(&dns, "Mail.Example.Test.", answer).await,
                    Ok(vec![DOMAIN.to_owned()])
                );
                assert_eq!(dns.ip_calls.load(Ordering::Relaxed), attempt);
            }
        }
    }

    #[tokio::test]
    async fn absent_invalid_or_failed_addresses_do_not_create_a_route() {
        for (addresses, expected) in [
            (Ok(vec![]), DnsError::NotFound),
            (Ok(vec!["mx.example.test.".into()]), DnsError::NotFound),
            (Err(DnsError::NotFound), DnsError::NotFound),
            (Err(DnsError::Temporary), DnsError::Temporary),
        ] {
            let dns = StubDns::new(addresses);
            assert_eq!(
                delivery_mx(&dns, DOMAIN, ready(Err(nodata().into()))).await,
                Err(expected)
            );
            assert_eq!(dns.ip_calls.load(Ordering::Relaxed), 1);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn nxdomain_servfail_and_timeouts_never_request_addresses() {
        let dns = StubDns::new(Ok(vec!["192.0.2.25".into()]));
        let mut missing = nodata();
        missing.response_code = ResponseCode::NXDomain;
        assert_eq!(
            delivery_mx(&dns, DOMAIN, ready(Err(missing.into()))).await,
            Err(DnsError::NotFound)
        );
        let mut failed = nodata();
        failed.response_code = ResponseCode::ServFail;
        for error in [
            failed.into(),
            NetError::Dns(ResolverError::ResponseCode(ResponseCode::ServFail)),
            NetError::Dns(ResolverError::ResponseCode(ResponseCode::Refused)),
            NetError::Timeout,
        ] {
            assert_eq!(
                delivery_mx(&dns, DOMAIN, ready(Err(error))).await,
                Err(DnsError::Temporary)
            );
        }
        let start = tokio::time::Instant::now();
        assert_eq!(
            delivery_mx(&dns, DOMAIN, pending()).await,
            Err(DnsError::Temporary)
        );
        assert_eq!(start.elapsed(), std::time::Duration::from_secs(5));
        assert_eq!(dns.ip_calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn incomplete_or_unrelated_negative_answers_do_not_authorize_fallback() {
        let dns = StubDns::new(Ok(vec!["192.0.2.25".into()]));
        let mut no_soa = nodata();
        no_soa.soa = None;
        let mut wrong_zone = nodata();
        wrong_zone.soa.as_mut().unwrap().name = Name::from_ascii("other.test.").unwrap();
        let mut wrong_class = nodata();
        wrong_class.soa.as_mut().unwrap().dns_class = DNSClass::CH;
        let mut wrong_type = nodata();
        wrong_type.query.query_type = RecordType::A;
        let mut wrong_name = nodata();
        wrong_name.query.name = Name::from_ascii("other.example.test.").unwrap();
        let mut invalid = nodata();
        invalid.query.name = Name::from_ascii("_service.example.test.").unwrap();
        for (name, negative) in [
            (DOMAIN, no_soa),
            (DOMAIN, wrong_zone),
            (DOMAIN, wrong_class),
            (DOMAIN, wrong_type),
            (DOMAIN, wrong_name),
            ("_service.example.test.", invalid),
        ] {
            assert_eq!(
                delivery_mx(&dns, name, ready(Err(negative.into()))).await,
                Err(DnsError::Temporary)
            );
        }
        assert_eq!(dns.ip_calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn null_empty_and_explicit_mx_never_fall_back_to_the_domain() {
        let dns = StubDns::new(Ok(vec!["192.0.2.25".into()]));
        for hosts in [exchanges(&[(0, ".")]), exchanges(&[])] {
            assert_eq!(
                delivery_mx(&dns, DOMAIN, ready(Ok(hosts))).await,
                Err(DnsError::NotFound)
            );
        }
        // After exhausting all explicit routes, no implicit route may remain.
        let explicit = exchanges(&[
            (20, "backup.example.test."),
            (10, "preferred.example.test."),
        ]);
        let routes = delivery_mx(&dns, DOMAIN, ready(Ok(explicit)))
            .await
            .unwrap();
        assert_eq!(routes, ["preferred.example.test.", "backup.example.test."]);
        assert_eq!(dns.ip_calls.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_retry_replaces_the_implicit_route_when_mx_records_change() {
        let dns = StubDns::new(Ok(vec!["192.0.2.25".into()]));
        assert_eq!(
            delivery_mx(&dns, DOMAIN, ready(Err(nodata().into())))
                .await
                .unwrap(),
            [DOMAIN]
        );
        let explicit = exchanges(&[(0, "."), (20, "new.example.test.")]);
        assert_eq!(
            delivery_mx(&dns, DOMAIN, ready(Ok(explicit)))
                .await
                .unwrap(),
            ["new.example.test."]
        );
        let stop = exchanges(&[(0, ".")]);
        assert_eq!(
            delivery_mx(&dns, DOMAIN, ready(Ok(stop))).await,
            Err(DnsError::NotFound)
        );
        assert_eq!(dns.ip_calls.load(Ordering::Relaxed), 1);
    }

    // RFC 7208 §5.4 explicitly excludes the SMTP implicit MX rule for SPF.
    #[tokio::test]
    async fn smtp_nodata_must_not_make_an_spf_mx_mechanism_match() {
        let dns = Arc::new(StubDns::new(Ok(vec!["192.0.2.25".into()])));
        let auth = MailAuth::new(Features::default(), dns.clone());
        assert_eq!(
            auth.check_spf(DOMAIN, "192.0.2.25", "s@mail.example.test", DOMAIN)
                .await,
            "fail"
        );
        assert_eq!(dns.ip_calls.load(Ordering::Relaxed), 0);
    }
}

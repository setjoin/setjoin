//! Offline Autodiscover SRV selection. Supply complete SRV and address answers.
//! Connect only to a returned address on port 443, verify TLS for the target
//! hostname and disable automatic redirects. Revalidate any new DNS answers.
#![forbid(unsafe_code)]

use std::{cmp::Reverse, collections::BTreeMap, net::IpAddr};

pub const MAX_RECORDS: usize = 32;
pub const MAX_APPROVED_TARGETS: usize = 32;
pub const MAX_ADDRESSES: usize = 32;
pub const HTTPS_PORT: u16 = 443;
const PREFIX: &str = "_autodiscover._tcp.";
const MAX_NAME_BYTES: usize = 253;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidDomain,
    TooManyRecords,
    InvalidApproval,
    InvalidOwner,
    ServiceUnavailable,
    InvalidPort,
    InvalidTarget,
    OutOfScope,
    UnsafeAddress,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SrvRecord<'a> {
    pub owner: &'a str,
    pub priority: u16,
    pub weight: u16,
    pub port: u16,
    pub target: &'a str,
}

/// A canonical hostname paired with its checked A/AAAA answers for pinning.
#[derive(Debug, Eq, PartialEq)]
pub struct SrvEndpoint<'dns> {
    pub priority: u16,
    pub weight: u16,
    target: String,
    addresses: &'dns [IpAddr],
}

impl SrvEndpoint<'_> {
    pub fn target(&self) -> &str {
        &self.target
    }

    pub fn addresses(&self) -> &[IpAddr] {
        self.addresses
    }

    pub fn url(&self) -> String {
        format!("https://{}/autodiscover/autodiscover.xml", self.target)
    }
}

/// Bind the query and every answer owner to the original mailbox domain.
#[derive(Debug, Eq, PartialEq)]
pub struct SrvLookup {
    domain: String,
}

impl SrvLookup {
    pub fn new(domain: &str) -> Result<Self, Error> {
        let domain = dns_host(domain).ok_or(Error::InvalidDomain)?;
        if domain.len() > MAX_NAME_BYTES - PREFIX.len() {
            return Err(Error::InvalidDomain);
        }
        Ok(Self { domain })
    }

    /// Query this name as absolute, without resolver search suffixes.
    pub fn owner(&self) -> String {
        format!("{PREFIX}{}", self.domain)
    }

    /// Validate the entire RRset before looking up any host. Pass an empty
    /// approval list by default. Only trusted, exact hostnames can extend the
    /// mailbox domain and its descendants. Return an empty slice on DNS failure.
    ///
    /// Use RFC 2782 priority groups with a deterministic policy in place of
    /// weighted random draws. Prefer greater weight, then lexical hostname.
    /// Repeated endpoints retain their best rank and a single DNS snapshot.
    pub fn rank<'dns>(
        &self,
        records: &[SrvRecord<'_>],
        approved_targets: &[&str],
        mut resolve: impl FnMut(&str) -> &'dns [IpAddr],
    ) -> Result<Vec<SrvEndpoint<'dns>>, Error> {
        if records.is_empty() {
            return Err(Error::ServiceUnavailable);
        }
        if records.len() > MAX_RECORDS {
            return Err(Error::TooManyRecords);
        }
        if approved_targets.len() > MAX_APPROVED_TARGETS {
            return Err(Error::InvalidApproval);
        }
        let approved = approved_targets
            .iter()
            .map(|name| dns_host(name).ok_or(Error::InvalidApproval))
            .collect::<Result<Vec<_>, _>>()?;
        let owner = self.owner();
        let mut hosts = BTreeMap::new();
        for record in records {
            if !without_root(record.owner).eq_ignore_ascii_case(&owner) {
                return Err(Error::InvalidOwner);
            }
            if record.target == "." {
                return Err(Error::ServiceUnavailable);
            }
            if record.port != HTTPS_PORT {
                return Err(Error::InvalidPort);
            }
            let target = dns_host(record.target).ok_or(Error::InvalidTarget)?;
            if target != self.domain
                && !target
                    .strip_suffix(&self.domain)
                    .is_some_and(|prefix| prefix.ends_with('.'))
                && !approved.contains(&target)
            {
                return Err(Error::OutOfScope);
            }
            let rank = (record.priority, Reverse(record.weight));
            let best = hosts.entry(target).or_insert(rank);
            *best = rank.min(*best);
        }

        let mut endpoints = Vec::with_capacity(hosts.len());
        for (target, (priority, Reverse(weight))) in hosts {
            let addresses = resolve(&target);
            if addresses.is_empty()
                || addresses.len() > MAX_ADDRESSES
                || !addresses.iter().all(public_address)
            {
                return Err(Error::UnsafeAddress);
            }
            endpoints.push(SrvEndpoint {
                priority,
                weight,
                target,
                addresses,
            });
        }
        // BTreeMap iteration already broke ties by canonical hostname.
        endpoints.sort_by_key(|entry| (entry.priority, Reverse(entry.weight)));
        Ok(endpoints)
    }
}

fn without_root(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

fn dns_host(raw: &str) -> Option<String> {
    let name = without_root(raw);
    if name.len() > MAX_NAME_BYTES || !name.is_ascii() {
        return None;
    }
    let host = name.to_ascii_lowercase();
    let (_, tld) = host.rsplit_once('.')?;
    // An alphabetic final label excludes IPv4 including integer, octal and
    // hexadecimal forms. The label grammar excludes IPv6 and URL syntax.
    if tld.len() < 2
        || !tld.bytes().all(|b| b.is_ascii_alphabetic())
        || matches!(
            tld,
            "alt"
                | "arpa"
                | "corp"
                | "example"
                | "home"
                | "internal"
                | "intranet"
                | "invalid"
                | "lan"
                | "local"
                | "localdomain"
                | "onion"
                | "private"
                | "test"
        )
    {
        return None;
    }
    host.split('.')
        .all(|label| {
            (1..=63).contains(&label.len())
                && !matches!(label, "localhost" | "metadata" | "instance-data")
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        .then_some(host)
}

// Match the wire-feature Autodiscover conformance policy even in query-only
// builds. Reject special-use IPv4 and restrict IPv6 to global unicast without
// special allocations, documentation ranges or transition mechanisms.
fn public_address(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_documentation()
                && !matches!(
                    v4.octets(),
                    [0 | 224..=255, ..]
                        | [100, 64..=127, ..]
                        | [168, 63, 129, 16]
                        | [192, 0, 0, _]
                        | [192, 31, 196, _]
                        | [192, 52, 193, _]
                        | [192, 88, 99, _]
                        | [192, 175, 48, _]
                        | [198, 18..=19, ..]
                )
        }
        IpAddr::V6(v6) => {
            matches!(v6.segments(), [0x2000..=0x3fff, ..])
                && !matches!(
                    v6.segments(),
                    [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
                )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const PUBLIC: IpAddr = IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8));

    fn record(target: &str, priority: u16, weight: u16) -> SrvRecord<'_> {
        SrvRecord {
            owner: "_AUTODISCOVER._Tcp.Example.ORG.",
            priority,
            weight,
            port: 443,
            target,
        }
    }

    #[test]
    fn canonicalizes_dns_names_and_pins_https_answers() {
        let lookup = SrvLookup::new("Example.ORG.").unwrap();
        assert_eq!(lookup.owner(), "_autodiscover._tcp.example.org");
        let answers = [PUBLIC, "2606:4700:4700::1111".parse().unwrap()];
        let records = [record("MAIL.Example.org.", 1, 2)];
        let endpoints = lookup
            .rank(&records, &[], |name| {
                assert_eq!(name, "mail.example.org");
                &answers
            })
            .unwrap();
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].addresses(), answers);
        assert_eq!(
            endpoints[0].url(),
            "https://mail.example.org/autodiscover/autodiscover.xml"
        );
    }

    #[test]
    fn order_is_independent_of_dns_order_and_duplicates_keep_best_rank() {
        let lookup = SrvLookup::new("example.org").unwrap();
        let mut records = [
            record("example.org", 0, 0),
            record("b.example.org", 0, 7),
            record("backup.example.org", 1, u16::MAX),
            record("A.example.org.", 0, 7),
            record("b.example.org.", 0, 1),
            record("a.example.org", 2, u16::MAX),
            record("z.example.org", 0, u16::MAX),
        ];
        for _ in 0..records.len() {
            let mut calls = 0;
            let ranked = lookup
                .rank(&records, &[], |_| {
                    calls += 1;
                    &[PUBLIC]
                })
                .unwrap();
            assert_eq!(calls, 5);
            assert_eq!(
                ranked
                    .iter()
                    .map(|e| (e.target(), e.priority, e.weight))
                    .collect::<Vec<_>>(),
                [
                    ("z.example.org", 0, u16::MAX),
                    ("a.example.org", 0, 7),
                    ("b.example.org", 0, 7),
                    ("example.org", 0, 0),
                    ("backup.example.org", 1, u16::MAX),
                ]
            );
            records.rotate_left(1);
        }
    }

    #[test]
    fn binds_every_owner_and_port_before_address_lookups() {
        let lookup = SrvLookup::new("example.org").unwrap();
        let good = record("mail.example.org", 0, 0);
        let check = |bad| lookup.rank(&[good, bad], &[], |_| unreachable!());
        for owner in [
            "_autodiscover._udp.example.org",
            "_other._tcp.example.org",
            "_autodiscover._tcp.sub.example.org",
            "_autodiscover._tcp.example.org.net",
            "_autodiscover._tcp.example.org..",
        ] {
            assert_eq!(check(SrvRecord { owner, ..good }), Err(Error::InvalidOwner));
        }
        for port in [0, 80, 444, 8443, u16::MAX] {
            assert_eq!(check(SrvRecord { port, ..good }), Err(Error::InvalidPort));
        }
        assert_eq!(
            check(SrvRecord {
                target: ".",
                port: 0,
                ..good
            }),
            Err(Error::ServiceUnavailable)
        );
        assert_eq!(
            lookup.rank(&[], &[], |_| unreachable!()),
            Err(Error::ServiceUnavailable)
        );
    }

    #[test]
    fn approvals_are_exact_and_cannot_override_other_checks() {
        let lookup = SrvLookup::new("example.org").unwrap();
        let approved = ["MAIL.Example.net."];
        for target in [
            "badexample.org",
            "example.org.net",
            "sub.mail.example.net",
            "example.net",
        ] {
            assert_eq!(
                lookup.rank(&[record(target, 1, 0)], &approved, |_| unreachable!()),
                Err(Error::OutOfScope)
            );
        }
        let owner = lookup.owner();
        let records = [SrvRecord {
            owner: &owner,
            ..record("mail.example.net", 1, 0)
        }];
        assert_eq!(
            lookup.rank(&records, &[], |_| unreachable!()),
            Err(Error::OutOfScope)
        );
        assert!(lookup.rank(&records, &approved, |_| &[PUBLIC]).is_ok());
        assert_eq!(
            lookup.rank(&records, &approved, |_| &[]),
            Err(Error::UnsafeAddress)
        );
        for invalid in [
            "*.example.net",
            "mail.local",
            "127.0.0.1",
            "metadata.example.net",
        ] {
            assert_eq!(
                lookup.rank(&records, &[invalid], |_| unreachable!()),
                Err(Error::InvalidApproval)
            );
        }
    }

    #[test]
    fn rejects_non_public_names_literals_and_url_syntax() {
        let lookup = SrvLookup::new("example.org").unwrap();
        for bad in [
            "",
            "localhost",
            "localhost.example.org",
            "mail.localhost",
            "mail.local",
            "mail.lan",
            "mail.internal",
            "mail.localdomain",
            "mail.home.arpa",
            "mail.alt",
            "mail.corp",
            "metadata.google.internal",
            "MetaData.example.org",
            "instance-data.example.org",
            "127.0.0.1",
            "127.1",
            "0177.0.0.1",
            "2130706433",
            "0x7f.0x1",
            "8.8.8.8.",
            "169.254.169.254",
            "::1",
            "[::ffff:127.0.0.1]",
            "mail.123",
            "a..example.org",
            "-a.example.org",
            "a-.example.org",
            "example.org..",
            "*.example.org",
            "máil.example.org",
            "mail .example.org",
            "mail\0.example.org",
            "a_b.example.org",
            "https://mail.example.org",
            "mail.example.org:443",
            "user@mail.example.org",
            "mail.example.org/path",
            "mail%2eexample.org",
            "mail.example.org?x",
            "mail.example.org#",
        ] {
            assert_eq!(SrvLookup::new(bad), Err(Error::InvalidDomain), "{bad:?}");
            assert_eq!(
                lookup.rank(&[record(bad, 0, 0)], &[], |_| unreachable!()),
                Err(Error::InvalidTarget),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn enforces_dns_length_including_the_service_prefix() {
        let label = "a".repeat(63);
        let prefix = format!("{label}.{label}.{label}.");
        let max_domain = format!("{prefix}{}", "b".repeat(253 - PREFIX.len() - prefix.len()));
        let lookup = SrvLookup::new(&max_domain).unwrap();
        assert_eq!(lookup.owner().len(), 253);
        assert_eq!(
            SrvLookup::new(&format!("{max_domain}b")),
            Err(Error::InvalidDomain)
        );
        let limit = format!("{prefix}{}", "c".repeat(253 - prefix.len()));
        assert_eq!(dns_host(&format!("{limit}.")), Some(limit.clone()));
        assert_eq!(dns_host(&format!("{limit}c")), None);
        assert_eq!(dns_host(&format!("{label}a.example.org")), None);
    }

    #[test]
    fn caps_inputs_before_deduplication() {
        let lookup = SrvLookup::new("example.org").unwrap();
        let good = record("mail.example.org", 0, 0);
        let approved = ["mail.example.net"; MAX_APPROVED_TARGETS];
        let addresses = [PUBLIC; MAX_ADDRESSES];
        assert!(lookup
            .rank(&[good; MAX_RECORDS], &approved, |_| &addresses)
            .is_ok());
        assert_eq!(
            lookup.rank(&[good; MAX_RECORDS + 1], &[], |_| unreachable!()),
            Err(Error::TooManyRecords)
        );
        assert_eq!(
            lookup.rank(
                &[good],
                &["mail.example.net"; MAX_APPROVED_TARGETS + 1],
                |_| unreachable!()
            ),
            Err(Error::InvalidApproval)
        );
        assert_eq!(
            lookup.rank(&[good], &[], |_| &[PUBLIC; MAX_ADDRESSES + 1]),
            Err(Error::UnsafeAddress)
        );
    }

    #[test]
    fn refuses_entire_set_on_a_single_unsafe_fallback_address() {
        let lookup = SrvLookup::new("example.org").unwrap();
        let records = [record("a.example.org", 0, 1), record("b.example.org", 1, 1)];
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.2.1",
            "198.18.0.1",
            "224.0.0.1",
            "::",
            "::1",
            "fd00::1",
            "fe80::1",
            "::ffff:127.0.0.1",
            "64:ff9b::1",
            "2002:7f00:1::",
            "2001:db8::1",
            "ff02::1",
        ] {
            let mixed = [PUBLIC, bad.parse().unwrap()];
            assert_eq!(
                lookup.rank(&records, &[], |name| if name == "a.example.org" {
                    &[PUBLIC]
                } else {
                    &mixed
                }),
                Err(Error::UnsafeAddress),
                "{bad}"
            );
        }
    }
}

//! Generate DNS publication instructions and compare health checks against
//! DNS records. Missing data and lookup failures are distinct from query
//! errors, which must fail the entire request.
use super::{done, s, sql};
use setjoin_authz::principals::{AdminPermissionProof, TxFactory};
use setjoin_pg::StatementFailure;
use std::net::SocketAddr;

/// Where lookups go.
#[derive(Clone, Debug)]
pub enum Resolver {
    /// Configured system resolver.
    System,
    /// One UDP name server.
    Server(SocketAddr),
}

impl Resolver {
    async fn ask(
        &self,
        name: &str,
        kind: hickory_resolver::proto::rr::RecordType,
    ) -> Result<hickory_resolver::lookup::Lookup, String> {
        use hickory_resolver::config::{NameServerConfig, ResolverConfig};
        use hickory_resolver::net::runtime::TokioRuntimeProvider;

        let failed = || "DNS lookup failed".to_string();
        let resolver = match self {
            Resolver::System => hickory_resolver::TokioResolver::builder_tokio()
                .map_err(|_| failed())?
                .build()
                .map_err(|_| failed())?,
            Resolver::Server(addr) => {
                let mut server = NameServerConfig::udp(addr.ip());
                for connection in &mut server.connections {
                    connection.port = addr.port();
                }
                hickory_resolver::Resolver::builder_with_config(
                    ResolverConfig::from_name_servers(vec![server]),
                    TokioRuntimeProvider::default(),
                )
                .build()
                .map_err(|_| failed())?
            }
        };
        let absolute = if name.ends_with('.') {
            name.to_owned()
        } else {
            format!("{name}.")
        };
        match resolver.lookup(absolute, kind).await {
            Ok(found) if !found.answers().is_empty() => Ok(found),
            Ok(_) => Err("no records found".into()),
            Err(e) if e.is_no_records_found() => Err("no records found".into()),
            Err(hickory_resolver::net::NetError::Timeout) => Err("DNS lookup timed out".into()),
            Err(_) => Err(failed()),
        }
    }

    /// MX hosts by ascending preference with their trailing dot.
    pub async fn mx(&self, name: &str) -> Result<Vec<String>, String> {
        let found = self
            .ask(name, hickory_resolver::proto::rr::RecordType::MX)
            .await?;
        let mut hosts: Vec<(u16, String)> = found
            .answers()
            .iter()
            .filter_map(|r| match &r.data {
                hickory_resolver::proto::rr::RData::MX(mx) => {
                    Some((mx.preference, mx.exchange.to_utf8()))
                }
                _ => None,
            })
            .collect();
        if hosts.is_empty() {
            return Err("no records found".into());
        }
        // RFC 7505 forbids combining a null MX with ordinary mail exchangers.
        if hosts.iter().any(|(_, host)| host == ".") {
            return Err("null MX record".into());
        }
        hosts.sort_by_key(|(p, _)| *p);
        Ok(hosts.into_iter().map(|(_, h)| h).collect())
    }

    /// Concatenate the segments of a single TXT record before decoding so a
    /// valid code point can cross the boundary between character strings.
    pub async fn txt(&self, name: &str) -> Result<Vec<String>, String> {
        let found = self
            .ask(name, hickory_resolver::proto::rr::RecordType::TXT)
            .await?;

        let mut out = Vec::new();
        for record in found.answers() {
            if let hickory_resolver::proto::rr::RData::TXT(txt) = &record.data {
                let mut bytes = Vec::new();
                for part in &txt.txt_data {
                    bytes.extend_from_slice(part);
                }
                out.push(String::from_utf8(bytes).map_err(|_| "invalid TXT encoding")?);
            }
        }
        if out.is_empty() {
            return Err("no records found".into());
        }
        Ok(out)
    }
}

/// The scope name of a domain-scoped principal; `None` when the domain row is gone.
pub async fn scope_name(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain_scope: i64,
) -> Result<Option<String>, StatementFailure> {
    let rows = factory
        .run_admin_read_contract(admin, &sql::DNS_SCOPE_NAME, &[&domain_scope])
        .await?;
    match rows.as_slice() {
        [] => Ok(None),
        [row] => row.try_get(0).map(Some).map_err(|_| super::invalid()),
        _ => Err(super::invalid()),
    }
}

/// First active selector row of `domain_signing_keys`, or every active one.
async fn selectors(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain: &str,
    one: bool,
) -> Result<Vec<String>, StatementFailure> {
    let contract = if one {
        &sql::DNS_SELECTORS_ONE
    } else {
        &sql::DNS_SELECTORS_ALL
    };
    let rows = factory
        .run_admin_read_contract(admin, contract, &[&domain])
        .await?;
    rows.iter()
        .map(|r| r.try_get::<_, String>(0).map_err(|_| super::invalid()))
        .collect()
}

/// `GET /admin/dns/records`.
pub async fn records(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    domain: &str,
) -> Result<String, StatementFailure> {
    let host_rows = factory
        .run_admin_read_contract(admin, &sql::DNS_GATEWAY_HOSTNAME, &[])
        .await?;
    let host = match host_rows.as_slice() {
        [] => None,
        [row] => row
            .try_get::<_, Option<String>>(0)
            .map_err(|_| super::invalid())?,
        _ => return Err(super::invalid()),
    }
    .unwrap_or_default();
    let host = if host.is_empty() {
        format!("mail.{domain}")
    } else {
        host
    };
    let stamp_rows = factory
        .run_admin_read_contract(admin, &sql::DNS_UTC_STAMP, &[])
        .await?;
    let [row] = stamp_rows.as_slice() else {
        return Err(super::invalid());
    };
    let stamp: String = row.try_get(0).map_err(|_| super::invalid())?;
    let mut dkim: Vec<String> = selectors(factory, admin, domain, false)
        .await?
        .iter()
        .map(|sel| {
            format!(
                "{{\"selector\":{},\"record\":{}}}",
                s(sel),
                s(&format!(
                    "{sel}._domainkey.{domain} IN TXT \"v=DKIM1; k=rsa; p=<public-key>\""
                ))
            )
        })
        .collect();
    if dkim.is_empty() {
        dkim.push(format!(
            "{{\"selector\":\"default\",\"record\":{}}}",
            s(&format!(
                "default._domainkey.{domain} IN TXT \"v=DKIM1; k=rsa; p=<public-key>\""
            ))
        ));
    }
    Ok(done(format!(
        "{{\"domain\":{},\"mx\":{},\"spf\":{},\"dkim\":[{}],\"dmarc\":{},\"mtasts\":{},\"tlsa\":{},\"reverseDns\":{},\"recommendedA\":{}}}",
        s(domain),
        s(&format!("{domain} IN MX 10 {host}.")),
        s(&format!("{domain} IN TXT \"v=spf1 mx ~all\"")),
        dkim.join(","),
        s(&format!("_dmarc.{domain} IN TXT \"v=DMARC1; p=quarantine; rua=mailto:dmarc@{domain}; pct=100\"")),
        s(&format!("_mta-sts.{domain} IN TXT \"v=STSv1; id={stamp}\"")),
        s(&format!("_25._tcp.{host} IN TLSA 3 1 1 (<sha256-hex-of-server-cert>)")),
        s(&format!("<your-server-ip>.in-addr.arpa IN PTR {host}.")),
        s(&format!("{host} IN A <your-server-ip>")),
    )))
}

struct Check {
    kind: &'static str,
    name: String,
    status: &'static str,
    value: String,
    expected: String,
}
impl Check {
    fn render(&self) -> String {
        let mut out = format!(
            "{{\"type\":\"{}\",\"name\":{},\"status\":\"{}\"",
            self.kind,
            s(&self.name),
            self.status
        );
        if !self.value.is_empty() {
            out += &format!(",\"value\":{}", s(&self.value));
        }
        if !self.expected.is_empty() {
            out += &format!(",\"expected\":{}", s(&self.expected));
        }
        out + "}"
    }
}

fn select_txt(records: Vec<String>, version: &str) -> Option<String> {
    let mut matching = records.into_iter().filter(|record| {
        if version == "spf1" {
            // RFC 7208 section 4.5 requires SP or end of record after the version.
            return record
                .split(' ')
                .next()
                .is_some_and(|v| v.eq_ignore_ascii_case("v=spf1"));
        }
        record
            .split(';')
            .next()
            .and_then(|tag| tag.split_once('='))
            .is_some_and(|(key, value)| {
                key.trim_matches([' ', '\t']) == "v" && value.trim_matches([' ', '\t']) == version
            })
    });
    let record = matching.next()?;
    matching.next().is_none().then_some(record)
}

async fn txt_check(
    resolver: &Resolver,
    kind: &'static str,
    name: String,
    version: &str,
    expected: &str,
    checks: &mut Vec<Check>,
) -> bool {
    if let Ok(records) = resolver.txt(&name).await {
        if let Some(found) = select_txt(records, version) {
            checks.push(Check {
                kind,
                name,
                status: "pass",
                value: found,
                expected: String::new(),
            });
            return true;
        }
    }
    checks.push(Check {
        kind,
        name,
        status: "fail",
        value: String::new(),
        expected: expected.into(),
    });
    false
}

/// `GET /admin/dns/verify`.
pub async fn verify(
    factory: &TxFactory,
    admin: &AdminPermissionProof,
    resolver: &Resolver,
    domain: &str,
) -> Result<String, StatementFailure> {
    let mut checks = Vec::new();
    let mut all = true;
    match resolver.mx(domain).await {
        Ok(hosts) => checks.push(Check {
            kind: "MX",
            name: domain.into(),
            status: "pass",
            value: hosts.first().cloned().unwrap_or_default(),
            expected: String::new(),
        }),
        Err(e) => {
            checks.push(Check {
                kind: "MX",
                name: domain.into(),
                status: "fail",
                value: e,
                expected: String::new(),
            });
            all = false;
        }
    }
    all &= txt_check(
        resolver,
        "SPF",
        domain.into(),
        "spf1",
        "v=spf1 ...",
        &mut checks,
    )
    .await;
    all &= txt_check(
        resolver,
        "DMARC",
        format!("_dmarc.{domain}"),
        "DMARC1",
        "v=DMARC1; ...",
        &mut checks,
    )
    .await;
    if let Some(selector) = selectors(factory, admin, domain, true)
        .await?
        .into_iter()
        .next()
    {
        all &= txt_check(
            resolver,
            "DKIM",
            format!("{selector}._domainkey.{domain}"),
            "DKIM1",
            "v=DKIM1; ...",
            &mut checks,
        )
        .await;
    }
    Ok(done(format!(
        "{{\"domain\":{},\"checks\":{},\"allPass\":{all}}}",
        s(domain),
        if checks.is_empty() {
            "null".to_owned()
        } else {
            format!(
                "[{}]",
                checks
                    .iter()
                    .map(Check::render)
                    .collect::<Vec<_>>()
                    .join(",")
            )
        }
    )))
}

#[cfg(test)]
mod tests {
    use super::select_txt;

    #[test]
    fn spf_requires_one_record_with_an_exact_version_token() {
        for invalid in ["note=v=spf1", "v=spf10 -all", "v=spf1\t-all", " v=spf1"] {
            assert_eq!(select_txt(vec![invalid.into()], "spf1"), None);
        }
        let records = vec!["v=spf10".into(), "V=SpF1 mx -all".into()];
        assert_eq!(
            select_txt(records, "spf1").as_deref(),
            Some("V=SpF1 mx -all")
        );
        let duplicates = vec!["v=spf1".into(), "V=SPF1 -all".into()];
        assert_eq!(select_txt(duplicates, "spf1"), None);
    }

    #[test]
    fn policy_versions_must_be_the_first_complete_tag() {
        for (version, policy) in [("DMARC1", "p=reject"), ("DKIM1", "k=rsa")] {
            for invalid in [format!("x=1; v={version}"), format!("v={version}0;")] {
                assert_eq!(select_txt(vec![invalid], version), None);
            }
            let record = format!("v = {version}; {policy}");
            assert_eq!(
                select_txt(vec![record.clone(), format!("v={version}")], version),
                None
            );
            assert_eq!(select_txt(vec![record.clone()], version), Some(record));
        }
    }
}

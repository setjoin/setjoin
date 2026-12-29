use futures_util::future::BoxFuture;
use hickory_resolver::{lookup::Lookup, net::NetError, proto::rr::RData, TokioResolver};
use std::{
    net::{IpAddr, Ipv4Addr},
    time::Duration,
};
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsType {
    Txt,
    Ip,
    Mx,
    Ptr,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DnsError {
    NotFound,
    Temporary,
}
/// DNS operations used by the mail authentication pipeline. TXT chunks are joined
/// within a resource record; separate records must remain separate.
pub trait Dns: Send + Sync {
    fn lookup<'a>(
        &'a self,
        kind: DnsType,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Vec<String>, DnsError>>;

    /// SPF exists (RFC 7208 §5.7) requires an A record even for IPv6 clients.
    fn has_a_record<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<bool, DnsError>> {
        Box::pin(async move {
            let addresses = self.lookup(DnsType::Ip, name).await?;
            Ok(addresses.iter().any(|v| v.parse::<Ipv4Addr>().is_ok()))
        })
    }
}
pub struct SystemDns {
    resolver: TokioResolver,
}
impl SystemDns {
    pub(crate) const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);

    pub fn from_resolver(resolver: TokioResolver) -> Self {
        Self { resolver }
    }
    pub fn new() -> Result<Self, String> {
        let resolver = TokioResolver::builder_tokio()
            .map_err(|e| e.to_string())?
            .build()
            .map_err(|e| e.to_string())?;
        Ok(Self { resolver })
    }

    /// Both callers supply an absolute name and enforce LOOKUP_TIMEOUT. Keep
    /// the original negative response until SMTP routing has seen its RCODE.
    pub(crate) async fn mx_records(&self, name: &str) -> Result<Lookup, NetError> {
        self.resolver.mx_lookup(name).await
    }

    pub(crate) fn mx_hosts(records: Lookup) -> Vec<String> {
        let mut mx: Vec<_> = records
            .answers()
            .iter()
            .filter_map(|r| {
                if let RData::MX(mx) = &r.data {
                    Some((mx.preference, mx.exchange.to_utf8()))
                } else {
                    None
                }
            })
            .collect();
        mx.sort_by_key(|(preference, _)| *preference);
        mx.into_iter().map(|(_, host)| host).collect()
    }
}
impl Dns for SystemDns {
    fn has_a_record<'a>(&'a self, name: &'a str) -> BoxFuture<'a, Result<bool, DnsError>> {
        Box::pin(async move {
            let name = format!("{}.", name.trim_end_matches('.'));
            let lookup = self.resolver.ipv4_lookup(name);
            match tokio::time::timeout(Self::LOOKUP_TIMEOUT, lookup).await {
                Ok(Ok(records)) => Ok(records
                    .answers()
                    .iter()
                    .any(|r| matches!(r.data, RData::A(_)))),
                Ok(Err(e)) if e.is_no_records_found() => Ok(false),
                _ => Err(DnsError::Temporary),
            }
        })
    }

    fn lookup<'a>(
        &'a self,
        kind: DnsType,
        name: &'a str,
    ) -> BoxFuture<'a, Result<Vec<String>, DnsError>> {
        Box::pin(async move {
            let lookup = async {
                let name = format!("{}.", name.trim_end_matches('.'));
                match kind {
                    DnsType::Txt => match self.resolver.txt_lookup(name).await {
                        // Concatenate the character strings in each RR before
                        // decoding. A code point may span two DNS chunks.
                        Ok(records) => {
                            return records
                                .answers()
                                .iter()
                                .filter_map(|rr| {
                                    if let RData::TXT(txt) = &rr.data {
                                        Some(
                                            String::from_utf8(txt.txt_data.concat())
                                                .map_err(|_| DnsError::Temporary),
                                        )
                                    } else {
                                        None
                                    }
                                })
                                .collect()
                        }
                        Err(error) => Err(error),
                    },
                    DnsType::Ip => self
                        .resolver
                        .lookup_ip(name)
                        .await
                        .map(|v| v.iter().map(|ip| ip.to_canonical().to_string()).collect()),
                    DnsType::Mx => self.mx_records(&name).await.map(Self::mx_hosts),
                    DnsType::Ptr => {
                        let ip: IpAddr = name
                            .trim_end_matches('.')
                            .parse()
                            .map_err(|_| DnsError::NotFound)?;
                        self.resolver.reverse_lookup(ip).await.map(|v| {
                            v.answers()
                                .iter()
                                .filter_map(|r| {
                                    if let RData::PTR(n) = &r.data {
                                        Some(n.to_utf8())
                                    } else {
                                        None
                                    }
                                })
                                .collect()
                        })
                    }
                }
                .map_err(|e| {
                    if e.is_no_records_found() {
                        DnsError::NotFound
                    } else {
                        DnsError::Temporary
                    }
                })
            };
            tokio::time::timeout(Self::LOOKUP_TIMEOUT, lookup)
                .await
                .unwrap_or(Err(DnsError::Temporary))
        })
    }
}

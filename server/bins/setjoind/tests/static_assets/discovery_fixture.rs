//! Discovery misses must use an isolated empty zone, even on hosts with a real resolver.
use crate::common::BoxError;
use setjoin_conformance::dns_fake::FakeDns;
use setjoin_http_adapters::discovery::Discovery;
use std::sync::Arc;

pub(super) async fn for_path(
    path: &str,
) -> Result<(Option<FakeDns>, Option<Arc<Discovery>>), BoxError> {
    let dns = if path.starts_with("/api/discover") {
        Some(FakeDns::start("127.0.0.1:0".parse()?, vec![]).await?)
    } else {
        None
    };
    let discovery = if let Some(dns) = &dns {
        use hickory_resolver::{
            config::{NameServerConfig, ResolverConfig},
            net::runtime::TokioRuntimeProvider,
        };
        let mut server = NameServerConfig::udp(dns.addr.ip());
        for connection in &mut server.connections {
            connection.port = dns.addr.port();
        }
        let resolver = hickory_resolver::Resolver::builder_with_config(
            ResolverConfig::from_name_servers(vec![server]),
            TokioRuntimeProvider::default(),
        )
        .build()?;
        let certificate = rcgen::generate_simple_self_signed(vec!["unresolved.test".into()])?
            .cert
            .pem();
        Some(Arc::new(Discovery::for_tests(
            resolver,
            "unresolved.test",
            "127.0.0.1:1".parse()?,
            certificate.as_bytes(),
        )?))
    } else {
        None
    };
    Ok((dns, discovery))
}

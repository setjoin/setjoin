//! Thin gateway adapter for `GET /link-protect`; domain logic lives in
//! `setjoin_mail_security::http::link_protect`.

use crate::{Body, BoxFuture, Intercept, RequestContext};
use hyper::{Method, Request, Response};
use setjoin_pg::WorkerPool;
use std::sync::Arc;

pub use setjoin_mail_security::http::link_protect::{
    extract_domain, go_url_parse, is_domain_name, parse_url_host, verify_token, Claims, Dns,
    DnsFailure, FixedDns, GoUrl, LinkProtectStore, RefBoxFuture, Scanners, SystemDns, TokenKeys,
    Verdict, SAFE_BROWSING_ENDPOINT,
};

pub struct LinkProtectRoute {
    pub worker: WorkerPool,
    pub keys: TokenKeys,
    pub scanners: Scanners,
}

impl LinkProtectRoute {
    pub fn from_env(worker: WorkerPool) -> Self {
        let env = |name: &str| std::env::var(name).ok();
        let keys = if env("JWT_SECRET").is_some_and(|s| !s.is_empty()) {
            let version = env("JWT_LINK_PROTECT_TOKEN_VERSION")
                .and_then(|v| v.trim().parse::<i64>().ok())
                .unwrap_or(0);
            TokenKeys::new(
                env("JWT_SECRET").unwrap_or_default().as_bytes(),
                env("JWT_LINK_PROTECT_TOKEN_PREVIOUS_SECRET")
                    .unwrap_or_default()
                    .as_bytes(),
                version,
            )
        } else {
            match TokenKeys::from_derived_env(&env) {
                Ok(Some(keys)) => keys,
                _ => TokenKeys::default(),
            }
        };
        Self {
            worker,
            keys,
            scanners: Scanners {
                safe_browsing_key: env("SAFEBROWSING_API_KEY").unwrap_or_default(),
                safe_browsing_endpoint: SAFE_BROWSING_ENDPOINT.into(),
                dns: Arc::new(SystemDns),
            },
        }
    }

    pub fn with_dns(mut self, dns: Arc<dyn Dns>) -> Self {
        self.scanners.dns = dns;
        self
    }
}

pub fn token_keys_from_env() -> TokenKeys {
    let env = |name: &str| std::env::var(name).ok();
    if env("JWT_SECRET").is_some_and(|s| !s.is_empty()) {
        let version = env("JWT_LINK_PROTECT_TOKEN_VERSION")
            .and_then(|v| v.trim().parse::<i64>().ok())
            .unwrap_or(0);
        return TokenKeys::new(
            env("JWT_SECRET").unwrap_or_default().as_bytes(),
            env("JWT_LINK_PROTECT_TOKEN_PREVIOUS_SECRET")
                .unwrap_or_default()
                .as_bytes(),
            version,
        );
    }
    match TokenKeys::from_derived_env(&env) {
        Ok(Some(keys)) => keys,
        _ => TokenKeys::default(),
    }
}

struct GatewayLinkProtectStore<'a>(&'a WorkerPool);

impl LinkProtectStore for GatewayLinkProtectStore<'_> {
    fn strict_mode(&self) -> RefBoxFuture<'_, Result<bool, ()>> {
        Box::pin(async move {
            let mut tx = self.0.begin_repeatable_read_only().await.map_err(|_| ())?;
            let rows = tx
                .query_contract(&setjoin_mail_security::sql::DLP_STRICT_MODE, &[])
                .await
                .map_err(|_| ())?;
            tx.commit().await.map_err(|_| ())?;
            rows.first()
                .and_then(|r| r.try_get::<_, bool>(0).ok())
                .ok_or(())
        })
    }

    fn click_audit<'a>(
        &'a self,
        mailbox: i64,
        url: &'a str,
        message_id: &'a str,
        scanner: &'a str,
        scanner_json: &'a str,
        all_errors: bool,
        strict: bool,
        client_ip: &'a str,
        operation: [u8; 16],
    ) -> RefBoxFuture<'a, setjoin_mail_security::dlp::Click> {
        use setjoin_mail_security::dlp::Click;
        use setjoin_mail_security::http::link_protect::parse_click_verdict;
        Box::pin(async move {
            let Ok(mailbox_id) = setjoin_contracts::ids::MailboxId::new(mailbox) else {
                return Click::Unscoped;
            };
            let Ok(mut tx) = self.0.begin_read_write().await else {
                return Click::Failed;
            };
            let op_hex = setjoin_pg::operation_hex(setjoin_contracts::ids::OperationId(operation));
            let body: Result<String, setjoin_pg::StatementFailure> = async {
                let rows = tx
                    .query_contract(
                        &setjoin_mail_security::sql::DLP_CLICK_AUDIT,
                        &[
                            &url,
                            &message_id,
                            &mailbox_id.get(),
                            &scanner,
                            &scanner_json,
                            &all_errors,
                            &strict,
                            &client_ip,
                        ],
                    )
                    .await?;
                let text: String =
                    rows.first()
                        .and_then(|r| r.try_get(0).ok())
                        .ok_or_else(|| setjoin_pg::StatementFailure {
                            sqlstate: None,
                            hint: None,
                            message: "invalid link protect verdict".into(),
                        })?;
                let verdict = parse_click_verdict(&text)?;
                tx.execute(
                    "INSERT INTO public.rust_operation_receipts(operation_id, family, command) \
                     VALUES ($1::text::uuid, $2, $3)",
                    &[
                        (&op_hex, setjoin_pg::Type::TEXT),
                        (&setjoin_mail_security::FAMILY, setjoin_pg::Type::TEXT),
                        (&"link_protect.click", setjoin_pg::Type::TEXT),
                    ],
                )
                .await?;
                Ok(verdict)
            }
            .await;
            match body {
                Ok(verdict) => match tx.commit().await {
                    Ok(()) => Click::Verdict(verdict),
                    Err(_) => Click::Failed,
                },
                Err(_) => {
                    let _ = tx.rollback().await;
                    Click::Failed
                }
            }
        })
    }
}

impl Intercept for LinkProtectRoute {
    fn matches(&self, r: &Request<Body>) -> bool {
        matches!(*r.method(), Method::GET | Method::HEAD) && r.uri().path() == "/link-protect"
    }

    fn handle(&self, r: Request<Body>, c: RequestContext) -> BoxFuture<Response<Body>> {
        let (worker, keys, scanners) = (
            self.worker.clone(),
            self.keys.clone(),
            self.scanners.clone(),
        );
        Box::pin(async move {
            let store = GatewayLinkProtectStore(&worker);
            setjoin_mail_security::http::link_protect::handle_request(
                r,
                c.identity.proto,
                c.identity.client_ip,
                &keys,
                &scanners,
                &store,
            )
            .await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predrived_keys_are_byte_equal_to_master_derivation_both_ways() {
        let master = b"master-secret-0123456789abcdef0123".as_slice();
        for version in [1, 2, 7] {
            assert_eq!(
                setjoin_smtp::inbound::derive_link_key(master, version),
                TokenKeys::derive(master, version)
            );
        }
    }
}

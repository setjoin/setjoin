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
    /// Go's `cfg.JWTSecret`, `LinkProtectTokenKeys()` and `SafeBrowsingAPIKey` after koanf's
    /// defaults → `SETJOIN_CONFIG` YAML → environment layering. `main` resolves that layering
    /// (`configuration::Settings::install_startup_environment`) before any route is built, so
    /// `jwt.secret`, `jwt.link_protect_token_*` and `safebrowsing.api_key` from the file arrive
    /// here as `JWT_SECRET`, `JWT_LINK_PROTECT_TOKEN_*` and `SAFEBROWSING_API_KEY` (#357).
    /// A YAML parse failure refuses boot there, as Go does. Secrets are never logged.
    pub fn from_env(worker: WorkerPool) -> Self {
        let env = |name: &str| std::env::var(name).unwrap_or_default();
        Self {
            worker,
            keys: TokenKeys::from_env(),
            scanners: Scanners {
                safe_browsing_key: env("SAFEBROWSING_API_KEY"),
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
        use setjoin_mail_security::dlp::{parse_click_verdict, Click};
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
    use hmac::Mac;
    type Hs256 = hmac::Hmac<sha2::Sha256>;

    fn sign(url: &str, secret: &[u8], version: i64, expires: i64) -> String {
        use base64::{engine::general_purpose::URL_SAFE, Engine};
        let payload = format!("{{\"u\":{url:?},\"m\":\"<m@x>\",\"b\":7,\"e\":{expires}}}");
        let b64 = URL_SAFE.encode(payload);
        let mut mac = Hs256::new_from_slice(&TokenKeys::derive(secret, version)).unwrap();
        mac.update(b64.as_bytes());
        format!("{b64}.{}", URL_SAFE.encode(mac.finalize().into_bytes()))
    }

    #[tokio::test]
    async fn an_unreadable_strict_mode_toggle_answers_the_warn_page_without_go() {
        use http_body_util::{BodyExt, Full};
        let worker = WorkerPool::from_dsn(
            "host=127.0.0.1 port=1 user=none dbname=none connect_timeout=1",
            1,
        )
        .map_err(|e| e.0)
        .unwrap();
        let secret = b"strict-mode-fault-secret-0123456789";
        let route = LinkProtectRoute {
            worker,
            keys: TokenKeys::new(secret, b"", 1),
            scanners: Scanners {
                safe_browsing_key: String::new(),
                safe_browsing_endpoint: SAFE_BROWSING_ENDPOINT.into(),
                dns: Arc::new(SystemDns),
            },
        };
        let token = sign("https://ok.example/", secret, 1, 4_102_444_800).replace('=', "%3D");
        let request = Request::get(format!("/link-protect?token={token}"))
            .body(
                Full::new(bytes::Bytes::new())
                    .map_err(|n| match n {})
                    .boxed(),
            )
            .unwrap();
        let context = RequestContext {
            identity: crate::ClientIdentity {
                client_ip: "127.0.0.1".parse().unwrap(),
                proto: "http",
            },
        };
        let response = route.handle(request, context).await;
        assert_eq!(response.status(), 200);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert!(String::from_utf8_lossy(&body).contains("<title>Warning"));
    }

    #[test]
    fn token_verifies_current_then_retiring_key_and_rejects_the_rest() {
        let keys = TokenKeys::new(b"new", b"old", 2);
        let now = 1_000;
        let current = sign("https://a.test/", b"new", 2, 2_000);
        assert_eq!(verify_token(&current, &keys, now).unwrap().mailbox, 7);
        let retiring = sign("https://a.test/", b"old", 1, 2_000);
        assert!(verify_token(&retiring, &keys, now).is_some());
        // The retiring key stops verifying once drained, and a version-2 label is not version 1.
        assert!(verify_token(&retiring, &TokenKeys::new(b"new", b"", 2), now).is_none());
        assert!(verify_token(&sign("u", b"old", 2, 2_000), &keys, now).is_none());
        assert!(verify_token(&sign("u", b"new", 2, 999), &keys, now).is_none());
        assert!(verify_token("nodot", &keys, now).is_none());
        let (payload, _) = current.split_once('.').unwrap();
        assert!(verify_token(&format!("{payload}.AAAA"), &keys, now).is_none());
    }

    #[test]
    fn predrived_keys_are_byte_equal_to_master_derivation_both_ways() {
        let (master, old) = (
            b"master-secret-0123456789abcdef0123".as_slice(),
            b"old-master-secret".as_slice(),
        );
        // The SMTP crate signs with its own derivation: it must equal Go's tokenKeyN.
        for version in [1, 2, 7] {
            assert_eq!(
                setjoin_smtp::inbound::derive_link_key(master, version),
                TokenKeys::derive(master, version)
            );
        }
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let env = |version: &str, prev: bool| {
            let pairs = vec![
                (
                    "SMTP_LINK_PROTECT_KEY".to_owned(),
                    hex(&TokenKeys::derive(master, 2)),
                ),
                (
                    "SMTP_LINK_PROTECT_KEY_PREVIOUS".to_owned(),
                    if prev {
                        hex(&TokenKeys::derive(old, 1))
                    } else {
                        String::new()
                    },
                ),
                ("SMTP_LINK_PROTECT_VERSION".to_owned(), version.to_owned()),
            ];
            move |n: &str| pairs.iter().find(|p| p.0 == n).map(|p| p.1.clone())
        };
        let derived = TokenKeys::from_derived_env(&env("2", true))
            .unwrap()
            .unwrap();
        let from_master = TokenKeys::new(master, old, 2);
        let now = 1_000;
        // master-signed tokens verify under the pre-derived keys, current and retiring.
        assert!(verify_token(&sign("https://a.test/", master, 2, 2_000), &derived, now).is_some());
        assert!(verify_token(&sign("https://a.test/", old, 1, 2_000), &derived, now).is_some());
        assert!(verify_token(&sign("u", old, 2, 2_000), &derived, now).is_none());
        // tokens signed with the pre-derived key (the SMTP signer) verify under the master form.
        use base64::Engine as _;
        let payload = "{\"u\":\"https://b.test/\",\"m\":\"<m@x>\",\"b\":7,\"e\":2000}";
        let b64 = base64::engine::general_purpose::URL_SAFE.encode(payload);
        let sig = ring::hmac::sign(
            &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, derived.current_key()),
            b64.as_bytes(),
        );
        let token = format!(
            "{b64}.{}",
            base64::engine::general_purpose::URL_SAFE.encode(sig)
        );
        assert_eq!(
            verify_token(&token, &from_master, now).unwrap().url,
            "https://b.test/"
        );
        // drained previous: retiring tokens rejected; malformed or inconsistent settings refused.
        let drained = TokenKeys::from_derived_env(&env("2", false))
            .unwrap()
            .unwrap();
        assert!(verify_token(&sign("u", old, 1, 2_000), &drained, now).is_none());
        assert!(TokenKeys::from_derived_env(&env("1", true)).is_err());
        assert!(TokenKeys::from_derived_env(
            &|n: &str| (n == "SMTP_LINK_PROTECT_KEY").then(|| "abc".into())
        )
        .is_err());
        assert!(TokenKeys::from_derived_env(&|_: &str| None)
            .unwrap()
            .is_none());
        assert!(verify_token(&sign("u", master, 1, 2_000), &TokenKeys::default(), now).is_none());
    }
}

//! Discovery and address book routes. The host supplies a verified
//! mailbox and resolves its current settings independently of HTTP input.
#![forbid(unsafe_code)]

use crate::{
    autodiscover_handler::AutodiscoverHandler,
    autodiscover_mobileconfig_adapter::AutodiscoverMobileConfigAdapter,
    autodiscover_scp_adapter as scp, autodiscover_srv_adapter as srv,
    oab_handler::OabHandler,
    oab_manifest_adapter::{OabManifestAdapter, Publication},
    Body, RequestContext,
};
use bytes::Bytes;
use hyper::{
    header::{self, HeaderValue},
    Method, Request, Response, StatusCode,
};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::ids::MailboxId;
use setjoin_http_wire::{
    autodiscover, autodiscover_conformance::is_v2_path, autodiscover_mobile_config as profile,
    oab_binpatch::Scope, response,
};
use setjoin_mailboxes::oab_v4::AddressList;

/// Construct once per trusted publication. The tenant comes from the
/// publishing store, independently of the requesting mailbox's membership.
pub struct PublishedBook<'a> {
    scope: Scope,
    handler: OabHandler<'a>,
}

impl<'a> PublishedBook<'a> {
    pub fn new(tenant_id: i64, list: &'a AddressList<'a>) -> Self {
        Self {
            scope: Scope {
                tenant_id,
                abp_id: list.abp_id,
            },
            handler: OabHandler::new(tenant_id > 0, list),
        }
    }

    fn download(&self, authorized: Scope, filename: &str) -> Response<Body> {
        let abp =
            (authorized == self.scope && authorized.tenant_id > 0).then_some(authorized.abp_id);
        // Exact lookup against validated basenames only. Never decode or join paths.
        self.handler.get(abp, filename)
    }
}

/// One host-resolved mailbox. Optional services fail closed when absent.
/// Supply only static directory/DNS snapshots and an independently pinned
/// manifest for verification. The ABP is the mailbox's current grant.
pub struct MailboxSettings<'a> {
    pub scope: scp::Scope<'a>,
    pub discovery: autodiscover::Settings<'a>,
    pub scp: Option<scp::Snapshot<'a>>,
    pub srv: Option<srv::Snapshot<'a>>,
    pub mobile: Option<profile::Settings<'a>>,
    pub abp_id: Option<i64>,
    pub book: Option<&'a PublishedBook<'a>>,
    pub manifest: Option<&'a Publication>,
}

impl<'a> MailboxSettings<'a> {
    fn matches(&self, mailbox: MailboxId) -> bool {
        self.scope.mailbox == mailbox
            && self.scope.tenant_id > 0
            && self.scope.email == self.discovery.email
    }

    fn profile(&self) -> Option<&profile::Settings<'a>> {
        self.mobile.as_ref().filter(|p| p.email == self.scope.email)
    }
}

#[derive(Default)]
pub struct AutodiscoverOabService {
    pub enabled: bool,
}

enum Route<'a> {
    Discovery,
    Scp,
    Srv,
    Mobile,
    Verify,
    Download(&'a str),
}

impl<'a> Route<'a> {
    fn parse(path: &'a str) -> Option<Self> {
        let (family, leaf) = path.strip_prefix('/')?.split_once('/')?;
        if family.eq_ignore_ascii_case("Autodiscover") {
            if leaf.eq_ignore_ascii_case("Autodiscover.xml")
                || leaf.eq_ignore_ascii_case("Autodiscover.svc")
                || is_v2_path(path)
            {
                return Some(Self::Discovery);
            }
            return match leaf {
                "scp" => Some(Self::Scp),
                "srv" => Some(Self::Srv),
                "mobileconfig" => Some(Self::Mobile),
                _ => None,
            };
        }
        if !family.eq_ignore_ascii_case("OAB") {
            return None;
        }
        match leaf {
            "manifest/verify" => Some(Self::Verify),
            "" | "." => None,
            name if name.contains(['/', '\\', '%']) || name.contains("..") => None,
            name => Some(Self::Download(name)),
        }
    }
}

impl AutodiscoverOabService {
    /// Pass the listener's validated request ID. Neither Host nor the body
    /// participates in selecting the mailbox, publication or endpoint set.
    pub async fn handle<'a>(
        &self,
        request: Request<impl hyper::body::Body<Data = Bytes> + Unpin>,
        principal: Option<&MailboxPrincipal>,
        ctx: &RequestContext,
        request_id: &str,
        resolve: impl FnOnce(&MailboxPrincipal) -> Option<MailboxSettings<'a>>,
    ) -> Response<Body> {
        let reject = |status| response::empty_response(status, ctx.identity.proto, request_id);
        let hidden = || reject(StatusCode::NOT_FOUND);
        if !self.enabled {
            return hidden();
        }
        let Some(route) = Route::parse(request.uri().path()) else {
            return hidden();
        };
        let Some(principal) = principal else {
            let mut reply = reject(StatusCode::UNAUTHORIZED);
            let challenge = match route {
                Route::Download(_) => "NTLM",
                Route::Discovery => "Basic realm=\"mailserver\"",
                _ => "Negotiate, Bearer realm=\"mailserver\"",
            };
            reply.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static(challenge),
            );
            return reply;
        };
        let Ok(read) = principal.require_read() else {
            return reject(StatusCode::FORBIDDEN);
        };
        let Some(settings) = resolve(principal) else {
            return hidden();
        };
        let scope = settings.scope;
        if !settings.matches(read.mailbox()) {
            return hidden();
        }
        match route {
            Route::Discovery => {
                AutodiscoverHandler { enabled: true }
                    .handle(request, Some(principal), &settings.discovery)
                    .await
            }
            Route::Scp => {
                scp::AutodiscoverScpAdapter { enabled: true }
                    .handle(request, Some(principal), ctx, request_id, |_| {
                        Some((scope, settings.scp?))
                    })
                    .await
            }
            Route::Srv => {
                let mailbox = srv::Scope {
                    mailbox: scope.mailbox,
                    tenant_id: scope.tenant_id,
                    email: scope.email,
                };
                srv::AutodiscoverSrvAdapter { enabled: true }
                    .handle(request, Some(principal), ctx, request_id, |_| {
                        Some((mailbox, settings.srv?))
                    })
                    .await
            }
            Route::Mobile => {
                let Some(profile) = settings.profile() else {
                    return hidden();
                };
                AutodiscoverMobileConfigAdapter { enabled: true }
                    .handle(request, Some(principal), profile, ctx, request_id)
                    .await
            }
            Route::Verify | Route::Download(_) => {
                let Some(abp_id) = settings.abp_id.filter(|id| *id > 0) else {
                    return hidden();
                };
                let authorized = Scope {
                    tenant_id: scope.tenant_id,
                    abp_id,
                };
                if let Route::Download(name) = route {
                    if request.method() != Method::GET {
                        let mut reply = reject(StatusCode::METHOD_NOT_ALLOWED);
                        reply
                            .headers_mut()
                            .insert(header::ALLOW, HeaderValue::from_static("GET"));
                        return reply;
                    }
                    return settings
                        .book
                        .map_or_else(hidden, |book| book.download(authorized, name));
                }
                let Some(publication) = settings.manifest else {
                    return hidden();
                };
                OabManifestAdapter { enabled: true }
                    .handle(request, Some(authorized), publication)
                    .await
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{context, REQUEST_ID};
    use http_body_util::{BodyExt, Full};
    use setjoin_mailboxes::oab_v4::Download;

    #[tokio::test]
    async fn challenges_before_method_body_or_resolution() {
        let service = AutodiscoverOabService { enabled: true };
        for (path, scheme) in [
            ("/Autodiscover/Autodiscover.xml", "Basic"),
            ("/autodiscover/autodiscover.svc", "Basic"),
            ("/AutoDiscover/Autodiscover.json?Protocol=EWS", "Basic"),
            (
                "/autodiscover/autodiscover.json/v1.0/sam%40example.org",
                "Basic",
            ),
            ("/Autodiscover/scp", "Negotiate"),
            ("/Autodiscover/srv", "Negotiate"),
            ("/Autodiscover/mobileconfig", "Negotiate"),
            ("/OAB/manifest/verify", "Negotiate"),
            ("/OAB/oab.xml", "NTLM"),
            ("/OAB/3.binpatch", "NTLM"),
        ] {
            for method in [Method::GET, Method::POST, Method::DELETE] {
                let request = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::HOST, "untrusted.example.org")
                    .body(Full::new(Bytes::new()))
                    .unwrap();
                let reply = service
                    .handle(request, None, &context(), REQUEST_ID, |_| unreachable!())
                    .await;
                assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
                assert!(reply.headers()[header::WWW_AUTHENTICATE]
                    .to_str()
                    .unwrap()
                    .starts_with(scheme));
                assert!(!reply.headers().contains_key(header::ALLOW));
                assert!(reply
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty());
            }
        }
    }

    #[tokio::test]
    async fn disabled_and_unowned_routes_stay_hidden() {
        for (enabled, path) in [
            (false, "/OAB/oab.xml"),
            (false, "/autodiscover/autodiscover.json"),
            (true, "/autodiscover/autodiscover.json/v1.0/a%2fb"),
            (true, "/EWS/Exchange.asmx"),
            (true, "/Autodiscover/unknown"),
        ] {
            let reply = AutodiscoverOabService { enabled }
                .handle(
                    Request::get(path).body(Full::new(Bytes::new())).unwrap(),
                    None,
                    &context(),
                    REQUEST_ID,
                    |_| unreachable!(),
                )
                .await;
            assert_eq!(reply.status(), StatusCode::NOT_FOUND);
            assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
        }
    }

    #[test]
    fn rejects_traversal_without_decoding() {
        for leaf in [
            "",
            ".",
            "..",
            "../full.lzx",
            "a/../oab.xml",
            "/full.lzx",
            r"..\oab.xml",
            "%2e%2e%2foab.xml",
            "%252e%252e",
            "a%5Cb",
            "a..b",
            "oab%2exml",
        ] {
            assert!(Route::parse(&format!("/OAB/{leaf}")).is_none(), "{leaf}");
        }
    }

    #[tokio::test]
    async fn manifest_full_and_diff_require_both_tenant_and_policy() {
        fn words(values: &[u32]) -> Vec<u8> {
            values.iter().flat_map(|v| v.to_le_bytes()).collect()
        }
        let bytes = words(&[3, 1, 32, 16, 0, 16, 16, 0, 32, 7, 1, 4]);
        let patch = words(&[3, 2, 32, 12, 16, 11, 22, 4, 16, 12, 0, 42]);
        let diffs = [Download {
            abp_id: 7,
            seq: 3,
            filename: "3.binpatch",
            bytes: &patch,
        }];
        let list = AddressList {
            abp_id: 7,
            id: "team",
            dn: "/o=Team",
            name: "Team",
            full: Download {
                abp_id: 7,
                seq: 3,
                filename: "full.lzx",
                bytes: &bytes,
            },
            diffs: &diffs,
        };
        let book = PublishedBook::new(2, &list);
        let xml = setjoin_mailboxes::oab_v4::build_manifest(7, &list).unwrap();
        for (name, expected) in [
            ("oab.xml", xml.as_bytes()),
            ("full.lzx", &bytes[..]),
            ("3.binpatch", &patch[..]),
        ] {
            for (tenant_id, abp_id) in [(1, 7), (2, 8), (0, 7), (2, 0)] {
                let reply = book.download(Scope { tenant_id, abp_id }, name);
                assert_eq!(reply.status(), StatusCode::NOT_FOUND);
                assert!(!reply.headers().contains_key(header::ETAG));
                assert!(reply
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes()
                    .is_empty());
            }
            let reply = book.download(
                Scope {
                    tenant_id: 2,
                    abp_id: 7,
                },
                name,
            );
            assert_eq!(reply.status(), StatusCode::OK);
            assert_eq!(
                reply.into_body().collect().await.unwrap().to_bytes(),
                expected
            );
        }
    }

    fn settings() -> MailboxSettings<'static> {
        let endpoints = autodiscover::Endpoints {
            server: "mail.example.org",
            ews_url: "https://mail.example.org/EWS/Exchange.asmx",
            oab_url: "https://mail.example.org/OAB/",
            mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
            mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
        };
        let email = "sam@example.org";
        MailboxSettings {
            scope: scp::Scope {
                mailbox: MailboxId::new(4).unwrap(),
                tenant_id: 2,
                email,
                site: None,
            },
            discovery: autodiscover::Settings {
                email,
                display_name: "Sam",
                internal: endpoints,
                external: endpoints,
            },
            mobile: Some(profile::Settings {
                profile_uuid: 1,
                account_uuid: 2,
                email,
                display_name: "Sam & Co",
                account: profile::Account::ActiveSync {
                    url: "https://mail.example.org/Microsoft-Server-ActiveSync",
                },
            }),
            scp: None,
            srv: None,
            abp_id: None,
            book: None,
            manifest: None,
        }
    }

    #[test]
    fn pox_and_soap_share_only_the_bound_mailbox_settings() {
        let mut data = settings();
        assert!(data.matches(data.scope.mailbox));
        assert!(!data.matches(MailboxId::new(5).unwrap()));
        let pox = autodiscover::build_pox_response(&data.discovery).unwrap();
        let soap = autodiscover::build_get_user_settings_response(&data.discovery).unwrap();
        assert!(pox.contains("<AccountType>email</AccountType>"));
        assert!(soap.contains("<GetUserSettingsResponseMessage>"));
        for xml in [pox, soap] {
            assert!(xml.contains("https://mail.example.org/EWS/Exchange.asmx"));
        }
        data.scope.email = "sam@untrusted.example.org";
        assert!(!data.matches(data.scope.mailbox));
    }

    #[test]
    fn mobileconfig_requires_the_same_address_and_uses_configured_host() {
        let mut data = settings();
        let xml = profile::build_mobile_config(data.profile().unwrap()).unwrap();
        assert!(xml.contains("com.apple.eas.account"));
        assert!(xml.contains("<key>Host</key><string>mail.example.org</string>"));
        assert!(xml.contains("Sam &amp; Co"));
        data.mobile.as_mut().unwrap().email = "other@example.org";
        assert!(data.profile().is_none());
    }
}

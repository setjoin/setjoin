//! Discovery and address book routes. The host supplies a verified
//! mailbox and resolves its current settings independently of HTTP input.
#![forbid(unsafe_code)]

use crate::{
    autodiscover_handler::AutodiscoverHandler,
    autodiscover_mobileconfig_adapter::AutodiscoverMobileConfigAdapter,
    autodiscover_scp_adapter as scp, autodiscover_srv_adapter as srv,
    oab_handler::{self, OabHandler},
    oab_manifest_adapter::{directory_grant, OabManifestAdapter, Publication},
    Body, RequestContext,
};
use bytes::Bytes;
use hyper::{
    header::{self, HeaderValue},
    Method, Request, Response, StatusCode,
};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{Generation, MailboxId},
};
use setjoin_http_wire::{
    autodiscover, autodiscover_conformance::is_v2_path, autodiscover_mobile_config as profile,
    mapi_nspi::DirectoryPrincipal, oab_binpatch::Scope, oab_manifest_verifier::CachedBook,
    response,
};
use setjoin_mailboxes::oab_v4::AddressList;
use std::time::SystemTime;

/// Construct once per trusted publication. The tenant comes from the
/// publishing store, independently of the requesting mailbox's membership.
pub struct PublishedBook<'a> {
    handler: OabHandler<'a>,
}

impl<'a> PublishedBook<'a> {
    pub fn new(tenant_id: i64, list: &'a AddressList<'a>) -> Self {
        Self::publish(tenant_id, list, None, None)
    }

    /// Retire all deltas together. After the deadline the same Full remains
    /// available and the manifest no longer advertises any patches.
    pub fn with_diff_expiry(
        tenant_id: i64,
        list: &'a AddressList<'a>,
        expires: SystemTime,
    ) -> Self {
        Self::publish(tenant_id, list, None, Some(expires))
    }

    /// Verify the first Diff against its previously verified, decoded parent.
    /// Resolve the tenant and list independently of the cache. Publication
    /// borrows the parent only during replay and never serves it. An optional
    /// deadline retires the entire chain just as in `with_diff_expiry`.
    pub fn with_retained_parent(
        tenant_id: i64,
        list: &'a AddressList<'a>,
        parent: CachedBook<'_>,
        expires: Option<SystemTime>,
    ) -> Self {
        Self::publish(tenant_id, list, Some(parent), expires)
    }

    fn publish(
        tenant_id: i64,
        list: &'a AddressList<'a>,
        parent: Option<CachedBook<'_>>,
        expires: Option<SystemTime>,
    ) -> Self {
        let scope = Scope {
            tenant_id,
            abp_id: list.abp_id,
        };
        Self {
            handler: OabHandler::scoped(scope, list, parent, expires),
        }
    }

    fn download<B>(
        &self,
        request: &Request<B>,
        authorized: Scope,
        pin: Option<&Publication>,
        artifact: Artifact<'_>,
    ) -> Response<Body> {
        if artifact
            .scope
            .is_some_and(|id| id != authorized || request.uri().query().is_some())
        {
            return oab_handler::not_found();
        }
        let live = || directory_grant(request, DirectoryPrincipal::Active(authorized));
        if request.method() != Method::GET {
            if !self.handler.admits_scope(live(), pin) {
                return oab_handler::not_found();
            }
            let mut reply = oab_handler::not_found();
            *reply.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
            reply
                .headers_mut()
                .insert(header::ALLOW, HeaderValue::from_static("GET"));
            return reply;
        }
        self.handler.get_live(live, pin, artifact.name)
    }
}

/// Legacy Autodiscover URLs are relative to /OAB/. NSPI patch URLs carry
/// canonical numeric IDs. These are constraints on the grant, never selectors.
#[derive(Clone, Copy)]
struct Artifact<'a> {
    scope: Option<Scope>,
    name: &'a str,
}

impl<'a> Artifact<'a> {
    fn parse(leaf: &'a str) -> Option<Self> {
        fn id(value: &str) -> Option<i64> {
            if value.len() > 19
                || value.starts_with('0')
                || !value.bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            value.parse().ok()
        }
        let (scope, name) = match leaf.split_once('/') {
            None => (None, leaf),
            Some((tenant, rest)) => {
                let (policy, name) = rest.split_once('/')?;
                (
                    Some(Scope {
                        tenant_id: id(tenant)?,
                        abp_id: id(policy)?,
                    }),
                    name,
                )
            }
        };
        oab_handler::basename(name).then_some(Self { scope, name })
    }
}

/// One host-resolved mailbox. Optional services fail closed when absent.
/// Supply only static directory/DNS snapshots and an independently pinned
/// manifest for verification. A supplied pin also binds all GETs to the
/// exact current scoped XML, including the Full-only version after expiry.
/// Resolve the ABP on every request and attach LiveDirectory when the grant
/// can change while the response is being prepared.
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
    Download(Artifact<'a>),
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
            _ => Artifact::parse(leaf).map(Self::Download),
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
        let current = AuthorityKey {
            actor: principal.actor(),
            scope: ResourceScope::Mailbox(read.mailbox()),
            generation: principal.generation(),
        };
        if current.generation == Generation(0)
            || request
                .extensions()
                .get::<AuthorityKey>()
                .is_some_and(|key| key.check_current(current).is_err())
        {
            return hidden();
        }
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
                if let Route::Download(artifact) = route {
                    let Some(book) = settings.book else {
                        return hidden();
                    };
                    return book.download(&request, authorized, settings.manifest, artifact);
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
    use crate::oab_manifest_adapter::LiveDirectory;
    use crate::response_projection::{context, REQUEST_ID};
    use http_body_util::{BodyExt, Full};
    use setjoin_http_wire::{oab_manifest_verifier::verify_manifest, response::BoxError};
    use setjoin_mailboxes::oab_v4::Download;
    use sha2::{Digest, Sha256};
    use std::sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    };

    #[tokio::test]
    async fn challenges_before_method_body_or_resolution() -> Result<(), BoxError> {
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
            ("/OAB/2/7/oab.xml", "NTLM"),
            ("/OAB/3.binpatch", "NTLM"),
        ] {
            for method in [Method::GET, Method::POST, Method::DELETE] {
                let request = Request::builder()
                    .method(method)
                    .uri(path)
                    .header(header::HOST, "untrusted.example.org")
                    .body(Full::new(Bytes::new()))?;
                let resolved = std::cell::Cell::new(false);
                let reply = service
                    .handle(request, None, &context(), REQUEST_ID, |_| {
                        resolved.set(true);
                        None
                    })
                    .await;
                assert!(!resolved.get());
                assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
                assert!(reply.headers()[header::WWW_AUTHENTICATE]
                    .to_str()?
                    .starts_with(scheme));
                assert!(!reply.headers().contains_key(header::ALLOW));
                assert!(reply.into_body().collect().await?.to_bytes().is_empty());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn disabled_and_unowned_routes_stay_hidden() -> Result<(), BoxError> {
        for (enabled, path) in [
            (false, "/OAB/oab.xml"),
            (false, "/autodiscover/autodiscover.json"),
            (true, "/autodiscover/autodiscover.json/v1.0/a%2fb"),
            (true, "/EWS/Exchange.asmx"),
            (true, "/Autodiscover/unknown"),
        ] {
            let resolved = std::cell::Cell::new(false);
            let reply = AutodiscoverOabService { enabled }
                .handle(
                    Request::get(path).body(Full::new(Bytes::new()))?,
                    None,
                    &context(),
                    REQUEST_ID,
                    |_| {
                        resolved.set(true);
                        None
                    },
                )
                .await;
            assert_eq!(reply.status(), StatusCode::NOT_FOUND);
            assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
            assert!(!resolved.get());
        }
        Ok(())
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
            "2/7/../full.lzx",
            "2/7/%252e%252e",
            "2/7/a%5Cb",
            "2/7//oab.xml",
            "2/07/oab.xml",
            "+2/7/oab.xml",
            "0/7/oab.xml",
            "2/9223372036854775808/oab.xml",
        ] {
            assert!(Route::parse(&format!("/OAB/{leaf}")).is_none(), "{leaf}");
        }
    }

    #[tokio::test]
    async fn manifest_full_and_diff_require_both_tenant_and_policy() -> Result<(), BoxError> {
        let (bytes, patch) = oab_handler::fixture::files();
        let scope = oab_handler::fixture::SCOPE;
        let active = DirectoryPrincipal::Active(scope);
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
        let request = Request::new(());
        let manifest = Artifact::parse("2/7/oab.xml").ok_or("manifest route")?;
        let reply = book.download(&request, scope, None, manifest);
        assert_eq!(reply.status(), StatusCode::OK);
        let xml = reply.into_body().collect().await?.to_bytes();
        assert!(verify_manifest(&xml, scope, active).is_ok());
        let text = std::str::from_utf8(&xml)?;
        for file in [list.full, diffs[0]] {
            assert!(text.contains(&format!(
                "SHA=\"{:x}\">{}<",
                Sha256::digest(file.bytes),
                file.filename
            )));
        }
        let pin = Publication {
            scope,
            sha256: Sha256::digest(&xml).into(),
        };
        let retired = PublishedBook::with_diff_expiry(2, &list, SystemTime::UNIX_EPOCH);
        hidden(retired.download(&request, scope, Some(&pin), manifest)).await?;
        let retired_xml = retired.download(&request, scope, None, manifest);
        assert_eq!(retired_xml.status(), StatusCode::OK);
        let retired_xml = retired_xml.into_body().collect().await?.to_bytes();
        assert!(!std::str::from_utf8(&retired_xml)?.contains("<Diff"));
        let invalid = Publication {
            scope,
            sha256: [0; 32],
        };
        for (name, expected) in [
            ("oab.xml", xml.as_ref()),
            ("full.lzx", bytes.as_slice()),
            ("3.binpatch", patch.as_slice()),
        ] {
            let bare = Artifact::parse(name).ok_or("bare artifact")?;
            for (tenant_id, abp_id) in [(1, 7), (2, 8), (0, 7), (2, 0)] {
                let reply = book.download(&request, Scope { tenant_id, abp_id }, None, bare);
                hidden(reply).await?;
            }
            for prefix in ["1/7", "2/8"] {
                let leaf = format!("{prefix}/{name}");
                let other = Artifact::parse(&leaf).ok_or("foreign artifact")?;
                hidden(book.download(&request, scope, None, other)).await?;
            }
            let leaf = format!("2/7/{name}");
            let scoped = Artifact::parse(&leaf).ok_or("scoped artifact")?;
            for artifact in [bare, scoped] {
                let reply = book.download(&request, scope, Some(&pin), artifact);
                assert_eq!(reply.status(), StatusCode::OK);
                assert_eq!(reply.into_body().collect().await?.to_bytes(), expected);
                hidden(book.download(&request, scope, Some(&invalid), artifact)).await?;
            }
            for denied in [
                DirectoryPrincipal::Disabled,
                DirectoryPrincipal::Revoked,
                DirectoryPrincipal::Active(Scope { abp_id: 8, ..scope }),
                DirectoryPrincipal::Active(Scope {
                    tenant_id: 3,
                    ..scope
                }),
            ] {
                let mut revoked = Request::new(());
                revoked.extensions_mut().insert(denied);
                hidden(book.download(&revoked, scope, None, scoped)).await?;
            }
            let mut changing = Request::new(());
            let checked = AtomicBool::new(false);
            changing
                .extensions_mut()
                .insert(LiveDirectory(Arc::new(move || {
                    if checked.swap(true, Ordering::SeqCst) {
                        DirectoryPrincipal::Revoked
                    } else {
                        active
                    }
                })));
            hidden(book.download(&changing, scope, None, bare)).await?;
        }
        Ok(())
    }

    async fn hidden(reply: Response<Body>) -> Result<(), BoxError> {
        assert_eq!(reply.status(), StatusCode::NOT_FOUND);
        assert!(!reply.headers().contains_key(header::ETAG));
        assert!(reply.into_body().collect().await?.to_bytes().is_empty());
        Ok(())
    }

    fn settings() -> Result<MailboxSettings<'static>, &'static str> {
        let endpoints = autodiscover::Endpoints {
            server: "mail.example.org",
            ews_url: "https://mail.example.org/EWS/Exchange.asmx",
            oab_url: "https://mail.example.org/OAB/",
            mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
            mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
        };
        let email = "sam@example.org";
        Ok(MailboxSettings {
            scope: scp::Scope {
                mailbox: MailboxId::new(4).map_err(|_| "mailbox")?,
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
        })
    }

    #[test]
    fn pox_and_soap_share_only_the_bound_mailbox_settings() -> Result<(), &'static str> {
        let mut data = settings()?;
        assert!(data.matches(data.scope.mailbox));
        assert!(!data.matches(MailboxId::new(5).map_err(|_| "mailbox")?));
        let pox = autodiscover::build_pox_response(&data.discovery).map_err(|_| "discovery")?;
        let soap = autodiscover::build_get_user_settings_response(&data.discovery)
            .map_err(|_| "discovery")?;
        assert!(pox.contains("<AccountType>email</AccountType>"));
        assert!(soap.contains("<GetUserSettingsResponseMessage>"));
        for xml in [pox, soap] {
            assert!(xml.contains("https://mail.example.org/EWS/Exchange.asmx"));
        }
        data.scope.email = "sam@untrusted.example.org";
        assert!(!data.matches(data.scope.mailbox));
        Ok(())
    }

    #[test]
    fn mobileconfig_requires_the_same_address_and_uses_configured_host() -> Result<(), &'static str>
    {
        let mut data = settings()?;
        let xml = profile::build_mobile_config(data.profile().ok_or("profile")?)
            .map_err(|_| "mobile config")?;
        assert!(xml.contains("com.apple.eas.account"));
        assert!(xml.contains("<key>Host</key><string>mail.example.org</string>"));
        assert!(xml.contains("Sam &amp; Co"));
        data.mobile.as_mut().ok_or("mobile")?.email = "other@example.org";
        assert!(data.profile().is_none());
        Ok(())
    }
}

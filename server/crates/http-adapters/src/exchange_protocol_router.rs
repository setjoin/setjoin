//! Unmounted Exchange and Drive Git dispatch. The host supplies request-scoped
//! grants and operations. A route match never establishes identity or access.
#![forbid(unsafe_code)]

use std::future::{ready, Future};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{HeaderValue, ALLOW};
use hyper::{Method, Request, Response, StatusCode};
use serde_json::Value;
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_contracts::authority::AuthorityKey;
use setjoin_http_wire::{
    autodiscover::Settings, eas_sync::DeviceState, ews_soap::Operation, input::read_body,
    mapi_http, response::empty_response, wbxml::Node,
};

use crate::drive_git_handler::{
    DriveGitHandler, GitRef, LfsBatch, RepositoryAccess, MAX_BODY_BYTES,
};
use crate::eas_handler::{EasHandler, MailboxCommand};
use crate::ews_handler::EwsHandler;
use crate::mapi_http_handler::{MapiHttpHandler, ValidatedRequest};
use crate::oab_handler::OabHandler;
use crate::{autodiscover_handler, Body, RequestContext};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ProtocolSurfaceFlags {
    pub autodiscover: bool,
    pub ews: bool,
    pub eas: bool,
    pub mapi_http: bool,
    pub oab: bool,
    pub drive_git: bool,
}

#[derive(Default)]
pub struct ExchangeProtocolRouter {
    pub flags: ProtocolSurfaceFlags,
}

pub type EasExecute<'a> = Box<dyn FnOnce(MailboxCommand<'_>) -> Option<Vec<Node<'a>>> + Send + 'a>;
pub type LfsResolve<'a> = Box<dyn FnOnce(&LfsBatch) -> Result<Vec<Value>, StatusCode> + Send + 'a>;

/// The host serializes and commits this device snapshot with its mailbox effects.
pub struct EasSession<'a> {
    pub device: &'a mut DeviceState,
    pub collections: &'a [&'a str],
    pub execute: EasExecute<'a>,
}

/// Live access and refs for one exact, case-sensitive Git mount.
pub struct GitRepository<'a> {
    pub authenticated: Option<AuthorityKey>,
    pub access: RepositoryAccess,
    pub refs: &'a [GitRef<'a>],
    pub resolve: LfsResolve<'a>,
}

/// Implement only the admitted protocols. Supply verified settings, grants and
/// principals independently of request fields. Authorize each operation again
/// against its actual target, including MAPI session handles and LFS objects.
pub trait ProtocolHost {
    fn autodiscover(&self) -> Option<Settings<'_>> {
        None
    }

    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        None
    }

    fn ews(
        &self,
        _principal: &MailboxPrincipal,
        _operation: Operation,
        _body: Vec<u8>,
    ) -> impl Future<Output = Option<Response<Body>>> + Send {
        ready(None)
    }

    fn mapi(
        &self,
        _principal: &MailboxPrincipal,
        _request: ValidatedRequest<'_>,
    ) -> impl Future<Output = Result<Vec<u8>, mapi_http::Error>> + Send {
        ready(Err(mapi_http::Error::UnsupportedRequestType))
    }

    fn eas(&mut self) -> Option<EasSession<'_>> {
        None
    }

    /// Pair a trusted publication with the caller's live address book policy.
    fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
        None
    }

    /// Look up the exact raw mount (e.g. "/git/team/project.git"). Never
    /// substitute a default repository when the requested mount is unknown.
    fn repository(&self, _mount: &str) -> Option<GitRepository<'_>> {
        None
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Endpoint<'a> {
    Autodiscover,
    Ews,
    Eas,
    Mapi,
    Oab(&'a str),
    InfoRefs(&'a str),
    LfsBatch(&'a str),
}

impl Endpoint<'_> {
    fn method(self) -> &'static str {
        match self {
            Self::Oab(_) | Self::InfoRefs(_) => "GET",
            Self::Autodiscover | Self::Ews | Self::Eas | Self::Mapi | Self::LfsBatch(_) => "POST",
        }
    }
}

impl ExchangeProtocolRouter {
    pub fn new(flags: ProtocolSurfaceFlags) -> Self {
        Self { flags }
    }

    // Match raw path bytes once. Never decode or collapse ambiguous segments.
    // The query is left intact for the protocol's own parser.
    fn endpoint<'a>(&self, path: &'a str) -> Option<Endpoint<'a>> {
        let raw = path.strip_prefix('/')?;
        if raw.contains(['%', '\\'])
            || raw.split('/').any(|s| matches!(s, "." | ".."))
            || path.contains("//")
        {
            return None;
        }
        let flags = self.flags;
        if flags.eas && raw.eq_ignore_ascii_case("Microsoft-Server-ActiveSync") {
            return Some(Endpoint::Eas);
        }
        let (surface, tail) = raw.split_once('/')?;
        if flags.autodiscover
            && surface.eq_ignore_ascii_case("autodiscover")
            && (tail.eq_ignore_ascii_case("autodiscover.xml")
                || tail.eq_ignore_ascii_case("autodiscover.svc"))
        {
            return Some(Endpoint::Autodiscover);
        }
        if flags.ews
            && surface.eq_ignore_ascii_case("ews")
            && tail.eq_ignore_ascii_case("exchange.asmx")
        {
            return Some(Endpoint::Ews);
        }
        // This adapter implements only the mailbox endpoint.
        if flags.mapi_http
            && surface.eq_ignore_ascii_case("mapi")
            && tail
                .strip_suffix('/')
                .unwrap_or(tail)
                .eq_ignore_ascii_case("emsmdb")
        {
            return Some(Endpoint::Mapi);
        }
        if flags.oab
            && surface.eq_ignore_ascii_case("oab")
            && !tail.is_empty()
            && !tail.contains('/')
        {
            return Some(Endpoint::Oab(tail));
        }
        if flags.drive_git
            && surface == "git"
            && tail
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/._~-".contains(&b))
        {
            if let Some(mount) = path.strip_suffix("/info/refs") {
                return Some(Endpoint::InfoRefs(mount));
            }
            return path
                .strip_suffix("/info/lfs/objects/batch")
                .or_else(|| path.strip_suffix("/objects/batch"))
                .map(Endpoint::LfsBatch);
        }
        None
    }

    /// Disabled and unknown paths return the same empty 404 before method
    /// disclosure, host lookup or any body read.
    pub async fn dispatch(
        &self,
        mut request: Request<Body>,
        ctx: &RequestContext,
        request_id: &str,
        host: &mut impl ProtocolHost,
    ) -> Response<Body> {
        let reject = |status| empty_response(status, ctx.identity.proto, request_id);
        let Some(endpoint) = self.endpoint(request.uri().path()) else {
            return reject(StatusCode::NOT_FOUND);
        };
        let method = endpoint.method();
        if request.method().as_str() != method {
            let mut reply = reject(StatusCode::METHOD_NOT_ALLOWED);
            reply
                .headers_mut()
                .insert(ALLOW, HeaderValue::from_static(method));
            return reply;
        }

        match endpoint {
            Endpoint::Autodiscover => {
                let Some(settings) = host.autodiscover() else {
                    return reject(StatusCode::NOT_FOUND);
                };
                autodiscover_handler::handle(request, true, &settings).await
            }
            Endpoint::Ews => {
                EwsHandler { enabled: true }
                    .handle(
                        request,
                        host.mailbox(),
                        ctx,
                        request_id,
                        async |principal, op, body| {
                            host.ews(principal, op, body)
                                .await
                                .unwrap_or_else(|| reject(StatusCode::NOT_FOUND))
                        },
                    )
                    .await
            }
            Endpoint::Eas => {
                let Some(session) = host.eas() else {
                    return reject(StatusCode::NOT_FOUND);
                };
                EasHandler {
                    enabled: true,
                    collections: session.collections,
                }
                .handle(request, session.device, session.execute)
                .await
            }
            Endpoint::Mapi => {
                MapiHttpHandler { enabled: true }
                    .handle(request, host.mailbox(), async |principal, op| {
                        host.mapi(principal, op).await
                    })
                    .await
            }
            Endpoint::Oab(filename) => {
                let Some((handler, policy)) = host.oab() else {
                    return reject(StatusCode::NOT_FOUND);
                };
                handler.get(Some(policy), filename)
            }
            Endpoint::InfoRefs(mount) | Endpoint::LfsBatch(mount) => {
                let Some(repo) = host.repository(mount) else {
                    return reject(StatusCode::NOT_FOUND);
                };
                let bytes = match read_body(&mut request, MAX_BODY_BYTES).await {
                    Ok(bytes) => bytes,
                    Err(413) => return reject(StatusCode::PAYLOAD_TOO_LARGE),
                    Err(_) => return reject(StatusCode::BAD_REQUEST),
                };
                let request = request.map(|_| bytes.as_slice());
                let handler = DriveGitHandler {
                    enabled: true,
                    authenticated: repo.authenticated,
                };
                let reply = if request.method() == Method::GET {
                    handler.info_refs(&request, repo.access, repo.refs)
                } else {
                    handler.lfs_batch(&request, repo.access, repo.resolve)
                };
                reply.map(|bytes| {
                    Full::new(Bytes::from(bytes))
                        .map_err(|never| match never {})
                        .boxed()
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::drive_git_handler::LFS_MEDIA_TYPE;
    use crate::response_projection::{context, REQUEST_ID};
    use hyper::header::{CONTENT_TYPE, ETAG, WWW_AUTHENTICATE};
    use serde_json::json;
    use setjoin_contracts::authority::ResourceScope;
    use setjoin_contracts::ids::{ActorId, Generation, SpaceId};
    use setjoin_http_wire::autodiscover::{build_get_user_settings_request, Endpoints};
    use setjoin_mailboxes::oab_v4::{AddressList, Download};

    const DISCOVERY: &str = "/Autodiscover/Autodiscover.svc";
    const EWS: &str = "/EWS/Exchange.asmx";
    const EAS: &str = "/Microsoft-Server-ActiveSync?Cmd=Provision&User=a%40example.org";
    const MAPI: &str = "/mapi/emsmdb/?MailboxId=a%40example.org";
    const OAB: &str = "/OAB/oab.xml";
    const REFS: &str = "/git/team/App.git/info/refs?service=git-upload-pack";
    const BATCH: &str = "/git/team/App.git/info/lfs/objects/batch";

    #[derive(Default)]
    struct Host<'a> {
        device: DeviceState,
        book: OabHandler<'a>,
    }

    impl ProtocolHost for Host<'_> {
        fn autodiscover(&self) -> Option<Settings<'_>> {
            let endpoints = Endpoints {
                server: "mail.example.org",
                ews_url: "https://mail.example.org/EWS/Exchange.asmx",
                oab_url: "https://mail.example.org/OAB/",
                mapi_mail_store_url: "https://mail.example.org/mapi/emsmdb/",
                mapi_address_book_url: "https://mail.example.org/mapi/nspi/",
            };
            Some(Settings {
                email: "a@example.org",
                display_name: "A",
                internal: endpoints,
                external: endpoints,
            })
        }

        fn eas(&mut self) -> Option<EasSession<'_>> {
            Some(EasSession {
                device: &mut self.device,
                collections: &[],
                execute: Box::new(|op| matches!(op, MailboxCommand::Policy).then(Vec::new)),
            })
        }

        fn oab(&self) -> Option<(&OabHandler<'_>, i64)> {
            Some((&self.book, 7))
        }

        fn repository(&self, mount: &str) -> Option<GitRepository<'_>> {
            if mount != "/git/team/App.git" {
                return None;
            }
            let current = AuthorityKey {
                actor: ActorId::new(1).unwrap(),
                scope: ResourceScope::Drive(SpaceId::new(2).unwrap()),
                generation: Generation(3),
            };
            Some(GitRepository {
                authenticated: Some(current),
                access: RepositoryAccess {
                    current,
                    can_write: false,
                },
                refs: &[],
                resolve: Box::new(|batch| {
                    Ok(batch
                        .objects
                        .iter()
                        .map(|obj| json!({"oid": obj.0.oid, "size": obj.0.size}))
                        .collect())
                }),
            })
        }
    }

    fn request(method: Method, uri: &str, body: impl Into<Bytes>) -> Request<Body> {
        Request::builder()
            .method(method)
            .uri(uri)
            .body(
                Full::new(body.into())
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap()
    }

    async fn send(flags: ProtocolSurfaceFlags, req: Request<Body>) -> Response<Body> {
        ExchangeProtocolRouter::new(flags)
            .dispatch(req, &context(), REQUEST_ID, &mut Host::default())
            .await
    }

    #[tokio::test]
    async fn gates_hide_methods_and_only_enable_their_own_endpoints() {
        let off = ProtocolSurfaceFlags::default();
        assert_eq!(
            off,
            ProtocolSurfaceFlags {
                autodiscover: false,
                ews: false,
                eas: false,
                mapi_http: false,
                oab: false,
                drive_git: false,
            }
        );
        let git = ProtocolSurfaceFlags {
            drive_git: true,
            ..off
        };
        let cases = [
            (
                ProtocolSurfaceFlags {
                    autodiscover: true,
                    ..off
                },
                DISCOVERY,
                Method::POST,
            ),
            (ProtocolSurfaceFlags { ews: true, ..off }, EWS, Method::POST),
            (ProtocolSurfaceFlags { eas: true, ..off }, EAS, Method::POST),
            (
                ProtocolSurfaceFlags {
                    mapi_http: true,
                    ..off
                },
                MAPI,
                Method::POST,
            ),
            (ProtocolSurfaceFlags { oab: true, ..off }, OAB, Method::GET),
            (git, REFS, Method::GET),
            (git, BATCH, Method::POST),
        ];
        for (owner, uri, method) in &cases {
            let reply = ExchangeProtocolRouter::default()
                .dispatch(
                    request(method.clone(), uri, ""),
                    &context(),
                    REQUEST_ID,
                    &mut Host::default(),
                )
                .await;
            assert_eq!(reply.status(), 404, "{uri}");
            for flags in std::iter::once(off).chain(cases.iter().map(|c| c.0)) {
                let reply = send(flags, request(Method::DELETE, uri, "")).await;
                if flags == *owner {
                    assert_eq!(reply.status(), 405, "{uri}");
                    assert_eq!(reply.headers()[ALLOW], method.as_str());
                } else {
                    assert_eq!(reply.status(), 404, "{uri}");
                    assert!(!reply.headers().contains_key(ALLOW));
                }
            }
        }
    }

    #[test]
    fn rejects_ambiguous_paths_and_unsupported_neighbors() {
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            autodiscover: true,
            ews: true,
            eas: true,
            mapi_http: true,
            oab: true,
            drive_git: true,
        });
        for path in [
            "/autodiscover/../ews/exchange.asmx",
            "/ews/other",
            "/ewsx/exchange.asmx",
            "/microsoft-server-activesync/",
            "/mapi/nspi/",
            "/oab/dir/oab.xml",
            "/oab/..",
            "/oab/%6fab.xml",
            "//git/app/info/refs",
            "/git/a//b/info/refs",
            "/git/../app/info/refs",
            "/git/./app/info/refs",
            "/git/a\\b/info/refs",
            "/git/a%2fb/info/refs",
            "/git/%252E%252e/info/refs",
            "/git/%/objects/batch",
            "/git/app/git-upload-pack",
            "/git/app/info/refs/",
        ] {
            assert_eq!(router.endpoint(path), None, "{path}");
        }
        assert_eq!(
            router.endpoint("/autodiscover/autodiscover.xml"),
            Some(Endpoint::Autodiscover)
        );
        assert_eq!(router.endpoint("/mapi/emsmdb"), Some(Endpoint::Mapi));
        assert_eq!(
            router.endpoint("/git/app/objects/batch"),
            Some(Endpoint::LfsBatch("/git/app"))
        );
    }

    #[tokio::test]
    async fn enabling_a_surface_does_not_supply_missing_grants() {
        struct NoGrants;
        impl ProtocolHost for NoGrants {}

        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            autodiscover: true,
            eas: true,
            oab: true,
            drive_git: true,
            ..Default::default()
        });
        for (method, uri) in [
            (Method::POST, DISCOVERY),
            (Method::POST, EAS),
            (Method::GET, OAB),
            (Method::GET, REFS),
            (Method::POST, BATCH),
        ] {
            let reply = router
                .dispatch(
                    request(method, uri, ""),
                    &context(),
                    REQUEST_ID,
                    &mut NoGrants,
                )
                .await;
            assert_eq!(reply.status(), 404, "{uri}");
        }
    }

    #[tokio::test]
    async fn ews_and_mapi_keep_distinct_unauthenticated_responses() {
        let flags = ProtocolSurfaceFlags {
            ews: true,
            mapi_http: true,
            ..Default::default()
        };
        let ews = send(flags, request(Method::POST, EWS, "")).await;
        assert_eq!(ews.status(), 401);
        assert!(ews.headers().contains_key(WWW_AUTHENTICATE));
        let mapi = send(flags, request(Method::POST, MAPI, "")).await;
        assert_eq!(mapi.status(), 401);
        assert_eq!(mapi.headers()["x-responsecode"], "1");
    }

    #[tokio::test]
    async fn routes_autodiscover_and_preserves_activesync_query() {
        let flags = ProtocolSurfaceFlags {
            autodiscover: true,
            eas: true,
            ..Default::default()
        };
        let xml = build_get_user_settings_request(
            "a@example.org",
            "https://mail.example.org/autodiscover/autodiscover.svc",
        )
        .unwrap();
        let mut req = request(Method::POST, DISCOVERY, xml);
        req.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/xml"));
        let reply = send(flags, req).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[CONTENT_TYPE], "text/xml; charset=utf-8");

        // WBXML Provision / Policies / Policy / PolicyType, page 14.
        let body = b"\x03\x01\x6a\x00\x00\x0e\x45\x46\x47\x48\x03MS-EAS-Provisioning-WBXML\x00\x01\x01\x01\x01";
        let mut req = request(Method::POST, EAS, Bytes::from_static(body));
        let media = HeaderValue::from_static("application/vnd.ms-sync.wbxml");
        req.headers_mut().insert(CONTENT_TYPE, media.clone());
        req.headers_mut()
            .insert("ms-asprotocolversion", HeaderValue::from_static("16.1"));
        let reply = send(flags, req).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[CONTENT_TYPE], media);
    }

    #[tokio::test]
    async fn oab_passes_one_exact_filename_and_the_live_policy() {
        let bytes: Vec<_> = [3_u32, 1, 32, 16, 0, 16, 16, 0, 32, 7, 1, 4]
            .into_iter()
            .flat_map(u32::to_le_bytes)
            .collect();
        let list = AddressList {
            abp_id: 7,
            id: "team",
            dn: "/o=Team",
            name: "Team",
            full: Download {
                abp_id: 7,
                seq: 3,
                filename: "Full.lzx",
                bytes: &bytes,
            },
            diffs: &[],
        };
        let mut host = Host {
            book: OabHandler::new(true, &list),
            ..Default::default()
        };
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags {
            oab: true,
            ..Default::default()
        });
        for (uri, status) in [(OAB, 200), ("/oab/Full.lzx", 200), ("/oab/full.lzx", 404)] {
            let reply = router
                .dispatch(
                    request(Method::GET, uri, ""),
                    &context(),
                    REQUEST_ID,
                    &mut host,
                )
                .await;
            assert_eq!(reply.status(), status);
            assert_eq!(reply.headers().contains_key(ETAG), status == 200);
        }
    }

    #[tokio::test]
    async fn git_binds_exact_mount_and_bounds_batch_input() {
        let flags = ProtocolSurfaceFlags {
            drive_git: true,
            ..Default::default()
        };
        let reply = send(flags, request(Method::GET, REFS, "")).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(
            reply.headers()[CONTENT_TYPE],
            "application/x-git-upload-pack-advertisement"
        );
        let other = REFS.replace("App", "app");
        assert_eq!(
            send(flags, request(Method::GET, &other, "")).await.status(),
            404
        );

        let batch = json!({"operation":"download","objects":[{"oid":"a".repeat(64),"size":7}]});
        let mut req = request(Method::POST, BATCH, batch.to_string());
        req.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(LFS_MEDIA_TYPE));
        let reply = send(flags, req).await;
        assert_eq!(reply.status(), 200);
        assert_eq!(reply.headers()[CONTENT_TYPE], LFS_MEDIA_TYPE);
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["objects"],
            batch["objects"]
        );
        let oversized = vec![0; MAX_BODY_BYTES.checked_add(1).unwrap()];
        assert_eq!(
            send(flags, request(Method::POST, BATCH, oversized))
                .await
                .status(),
            413
        );
    }
}

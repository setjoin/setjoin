//! Sanitized Exchange SE 15.2.1748.39 unauthenticated probes.
//!
//! Run both "cargo test -p setjoin-http-adapters --lib exchange_se_conformance"
//! and "cargo test -p setjoin-http-adapters --doc exchange_se_conformance".
//! The gateway challenges before creating an ActiveSync session or resolving
//! an OAB policy. Compile its real admission function as an external consumer
//! here so the adapter library needs no dependency on the server binary.
//!
//! ~~~rust
//! #[path = "bins/setjoind/src/exchange_protocols.rs"]
//! mod gateway;
//! use gateway::AuthAuthorityProtocolHost;
//! use http_body_util::{BodyExt, Empty};
//! use hyper::{header, Method, Request, StatusCode};
//! use setjoin_http_adapters::exchange_protocol_router::{ExchangeProtocolRouter, ProtocolSurfaceFlags};
//! use setjoin_http_adapters::{ClientIdentity, RequestContext};
//!
//! #[tokio::main(flavor = "current_thread")]
//! async fn main() {
//!     let context = RequestContext {
//!         identity: ClientIdentity { client_ip: std::net::Ipv4Addr::UNSPECIFIED.into(), proto: "https" },
//!     };
//!     let provider = AuthAuthorityProtocolHost::new(None);
//!     let mailbox = "Negotiate, Bearer realm=\"mailserver\"";
//!     let svc = "/Autodiscover/Autodiscover.svc";
//!     for (path, method, se_status, challenge) in [
//!         ("/Autodiscover/Autodiscover.xml", Method::POST, 401, mailbox),
//!         (svc, Method::POST, 400, mailbox),
//!         ("/EWS/Exchange.asmx", Method::POST, 401, mailbox),
//!         ("/Microsoft-Server-ActiveSync", Method::POST, 401, "Basic realm=\"mailserver\""),
//!         ("/mapi/emsmdb/", Method::POST, 401, mailbox),
//!         ("/OAB/oab.xml", Method::GET, 401, mailbox),
//!     ] {
//!         for verb in [method.clone(), Method::DELETE, Method::OPTIONS] {
//!             for flags in [ProtocolSurfaceFlags::default(), ProtocolSurfaceFlags::ALL] {
//!                 let router = ExchangeProtocolRouter::new(flags);
//!                 let request = Request::builder().method(&verb).uri(path)
//!                     .header(header::HOST, "example.org")
//!                     .body(Empty::new().map_err(|never| match never {}).boxed()).unwrap();
//!                 let reply = gateway::dispatch(&router, &provider, request, &context).await;
//!                 let headers = reply.headers();
//!                 assert_eq!(headers[header::CACHE_CONTROL], "no-store", "{verb} {path}");
//!                 assert!(!headers.contains_key(header::ALLOW), "{verb} {path}");
//!                 if flags == ProtocolSurfaceFlags::ALL {
//!                     if path == svc && verb == Method::POST {
//!                         // Intentionally fail closed before inspecting SOAP framing.
//!                         assert_eq!(se_status, 400);
//!                         assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "empty POST {svc}");
//!                     } else if verb == method {
//!                         assert_eq!(reply.status(), se_status, "{verb} {path}");
//!                     } else {
//!                         assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "{verb} {path}");
//!                     }
//!                     let challenges: Vec<_> = headers.get_all(header::WWW_AUTHENTICATE)
//!                         .iter().map(|value| value.to_str().unwrap()).collect();
//!                     assert_eq!(challenges, [challenge], "{verb} {path}");
//!                 } else {
//!                     assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{verb} {path}");
//!                     assert!(!headers.contains_key(header::WWW_AUTHENTICATE));
//!                 }
//!                 assert!(reply.into_body().collect().await.unwrap().to_bytes().is_empty());
//!             }
//!         }
//!     }
//! }
//! ~~~
#![forbid(unsafe_code)]

use setjoin_http_adapters::drive_git_handler::{RepositoryAccess, LFS_MEDIA_TYPE};
use setjoin_http_adapters::exchange_protocol_router::{
    ExchangeProtocolRouter, GitRepository, ProtocolHost, ProtocolSurfaceFlags,
};
use setjoin_http_adapters::{Body, BoxError, ClientIdentity, RequestContext};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty, StreamBody};
use hyper::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE, HOST, WWW_AUTHENTICATE};
use hyper::{Method, Request, StatusCode};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{ActorId, Generation, SpaceId};
use setjoin_http_wire::autodiscover::{Endpoints, Settings};

struct Anonymous;

impl ProtocolHost for Anonymous {
    fn autodiscover(&self) -> Option<Settings<'_>> {
        let endpoints = Endpoints {
            server: "example.org",
            ews_url: "https://example.org/EWS/Exchange.asmx",
            oab_url: "https://example.org/OAB/",
            mapi_mail_store_url: "https://example.org/mapi/emsmdb/",
            mapi_address_book_url: "https://example.org/mapi/nspi/",
        };
        Some(Settings {
            email: "a@example.org",
            display_name: "A",
            internal: endpoints,
            external: endpoints,
        })
    }

    fn repository(&self, mount: &str) -> Option<GitRepository<'_>> {
        assert_eq!(mount, "/git/team/app.git");
        Some(GitRepository {
            authenticated: None,
            access: RepositoryAccess {
                current: AuthorityKey {
                    actor: ActorId::new(1).unwrap(),
                    scope: ResourceScope::Drive(SpaceId::new(2).unwrap()),
                    generation: Generation(3),
                },
                can_write: false,
            },
            refs: &[],
            resolve: Box::new(|_| panic!("anonymous LFS resolution")),
        })
    }
}

fn unread() -> Body {
    type Frame = Result<hyper::body::Frame<Bytes>, BoxError>;
    StreamBody::new(futures_util::stream::poll_fn::<Frame, _>(|_| {
        panic!("request body polled before authentication")
    }))
    .boxed()
}

#[tokio::test]
async fn router_hides_methods_and_never_buffers_anonymous_git_requests() {
    let context = RequestContext {
        identity: ClientIdentity {
            client_ip: std::net::Ipv4Addr::UNSPECIFIED.into(),
            proto: "https",
        },
    };
    let mailbox = Some("Negotiate, Bearer realm=\"mailserver\"");
    // Without gateway admission there is no device session or OAB policy.
    // The inner router must hide those resources even with flags enabled.
    for (path, method, challenge) in [
        ("/Autodiscover/Autodiscover.xml", Method::POST, mailbox),
        ("/Autodiscover/Autodiscover.svc", Method::POST, mailbox),
        ("/EWS/Exchange.asmx", Method::POST, mailbox),
        ("/Microsoft-Server-ActiveSync", Method::POST, None),
        ("/mapi/emsmdb/", Method::POST, mailbox),
        ("/OAB/oab.xml", Method::GET, None),
        (
            "/git/team/app.git/info/refs?service=git-upload-pack",
            Method::GET,
            Some("Bearer"),
        ),
        (
            "/git/team/app.git/info/lfs/objects/batch",
            Method::POST,
            Some("Bearer"),
        ),
    ] {
        for verb in [method, Method::DELETE, Method::OPTIONS] {
            for flags in [ProtocolSurfaceFlags::default(), ProtocolSurfaceFlags::ALL] {
                let router = ExchangeProtocolRouter::new(flags);
                let mut request = Request::builder()
                    .method(&verb)
                    .uri(path)
                    .header(HOST, "example.org");
                if path.ends_with("/batch") {
                    request = request.header(CONTENT_TYPE, LFS_MEDIA_TYPE);
                }
                let body = if path.ends_with(".svc") && verb == Method::POST {
                    Empty::new().map_err(|never| match never {}).boxed()
                } else {
                    unread()
                };
                let request = request.body(body).unwrap();
                let enabled = flags == ProtocolSurfaceFlags::ALL;
                assert_eq!(router.matches(request.uri().path()), enabled, "{path}");
                let reply = router
                    .dispatch(request, &context, "wire-test", &mut Anonymous)
                    .await;
                let headers = reply.headers();
                assert_eq!(headers[CACHE_CONTROL], "no-store", "{verb} {path}");
                assert!(!headers.contains_key(ALLOW), "{verb} {path}");
                if let Some(expected) = challenge.filter(|_| enabled) {
                    assert_eq!(reply.status(), StatusCode::UNAUTHORIZED, "{verb} {path}");
                    assert_eq!(headers[WWW_AUTHENTICATE], expected, "{verb} {path}");
                } else {
                    assert_eq!(reply.status(), StatusCode::NOT_FOUND, "{verb} {path}");
                    assert!(!headers.contains_key(WWW_AUTHENTICATE));
                }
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
}

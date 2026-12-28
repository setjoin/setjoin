//! EX13-03 (#1551) through the HTTPS gateway, live mailbox grants and EWS codecs.

#[path = "../../../crates/http-adapters/tests/support/exchange_auth.rs"]
mod exchange_auth;
#[path = "exchange_tls.rs"]
mod exchange_tls;

use std::net::Ipv4Addr;
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::sync::{mpsc, Arc};
use std::time::Duration;

use bytes::Bytes;
use futures_util::FutureExt;
use hyper::{header, HeaderMap, Response, StatusCode};
use reqwest::{Client, RequestBuilder};
use setjoin_authz::{
    auth_authority::AuthFuture,
    principals::{MailboxPrincipal, TxFactory},
};
use setjoin_conformance::{fixture, harness};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{parse_uuid, ActorId, MailboxId},
};
use setjoin_http_adapters::{
    exchange_protocol_router::{Endpoint, ExchangeAuth, ExchangeProtocolRouter, ProtocolHost},
    Body, RequestContext, TrustedProxies,
};
use setjoin_http_wire::{
    ews_dispatch::{self as ews, Operation, Route},
    ews_soap, ews_sync_hierarchy as hierarchy, exchange_gateway_dispatch_codec as gateway,
    response,
};
use setjoin_identity::exchange_auth_profile::ExchangeProtocol;
use setjoind::{
    parse_exchange_protocols, Config, ExchangeDenial, ExchangeHostProvider, ExchangeSession,
    Gateway, RouteTable,
};
use tokio::net::TcpListener;

const PATH: &str = "/EWS/Exchange.asmx";
const BINDING: gateway::Binding = gateway::Binding {
    tenant_id: 1,
    company_id: 2,
    mailbox_id: 3,
    actor_id: 4,
    generation: 5,
};
const GRANT: gateway::Grant<'static> = gateway::Grant {
    binding: BINDING,
    service: gateway::Service::Ews,
    revoked: false,
};
const FIND: &str = "<m:FindFolder Traversal='Shallow'>\
    <m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape>\
    <m:ParentFolderIds><t:DistinguishedFolderId Id='msgfolderroot'/></m:ParentFolderIds>\
    </m:FindFolder>";
const SYNC: &str = "<m:SyncFolderHierarchy>\
    <m:FolderShape><t:BaseShape>IdOnly</t:BaseShape></m:FolderShape></m:SyncFolderHierarchy>";

fn envelope(operation: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Body>{operation}</s:Body></s:Envelope>"
    )
}

fn post_ews(body: &[u8]) -> gateway::Request<'_> {
    gateway::Request {
        method: "POST",
        path: PATH,
        query: None,
        body,
    }
}

#[test]
fn only_the_exact_enabled_ews_mount_selects_the_soap_body() {
    let router = ExchangeProtocolRouter::new(parse_exchange_protocols(Some("ews")).unwrap());
    for path in [PATH, "/eWs/eXchange.ASMX"] {
        assert_eq!(gateway::classify(path), Ok(gateway::Endpoint::Ews));
        assert_eq!(ExchangeProtocolRouter::recognize(path), Some(Endpoint::Ews));
        assert!(router.matches(path));
        assert!(!ExchangeProtocolRouter::default().matches(path));
    }
    for path in [
        "/EWS/Exchange.asmx/",
        "/EWS/%45xchange.asmx",
        "/EWS//Exchange.asmx",
    ] {
        assert_eq!(
            gateway::classify(path),
            Err(gateway::Error::UnknownEndpoint)
        );
        assert_eq!(ExchangeProtocolRouter::recognize(path), None);
    }

    for (element, operation, route) in [
        (FIND, Operation::FindFolder, Route::Read),
        ("<m:DeleteItem/>", Operation::DeleteItem, Route::Batch),
        ("<m:GetDelegate/>", Operation::GetDelegate, Route::Delegate),
        ("<m:GetFolder/>", Operation::GetFolder, Route::Folder),
        (
            "<m:GetUserOofSettingsRequest/>",
            Operation::GetUserOofSettings,
            Route::Oof,
        ),
        (
            "<m:GetStreamingEvents/>",
            Operation::GetStreamingEvents,
            Route::Streaming,
        ),
    ] {
        let xml = envelope(element);
        let request = post_ews(xml.as_bytes());
        assert_eq!(
            gateway::dispatch(request, BINDING, Some(GRANT)),
            Ok(gateway::Operation::Ews(operation))
        );
        assert_eq!(ews::classify(request.body), Ok(operation));
        assert_eq!(operation.route(), route);
    }
}

#[test]
fn outer_dispatch_rejects_invalid_requests_before_selecting_an_operation() {
    use gateway::Error::{Denied, InvalidRequest, UnsupportedOperation};

    let mut body = envelope(FIND).into_bytes();
    let request = post_ews(&body);
    for invalid in [
        gateway::Request {
            method: "GET",
            ..request
        },
        gateway::Request {
            query: Some("op=FindFolder"),
            ..request
        },
    ] {
        assert_eq!(
            gateway::dispatch(invalid, BINDING, Some(GRANT)),
            Err(InvalidRequest)
        );
    }
    let revoked = gateway::Grant {
        revoked: true,
        ..GRANT
    };
    assert_eq!(
        gateway::dispatch(request, BINDING, Some(revoked)),
        Err(Denied)
    );
    for (element, error) in [
        ("<m:GetItem/><m:DeleteItem/>", InvalidRequest),
        ("<m:GetItem>", InvalidRequest),
        ("<m:Unknown/>", UnsupportedOperation),
        ("<m:FindFolder mailbox_id='7'/>", Denied),
    ] {
        let xml = envelope(element);
        assert_eq!(
            gateway::dispatch(post_ews(xml.as_bytes()), BINDING, Some(GRANT)),
            Err(error)
        );
    }
    body.resize(ews::MAX_BODY_BYTES + 1, b' ');
    assert_eq!(
        ews::classify(&body),
        Err(ews::Error::Soap(ews_soap::SoapError::TooLarge))
    );
    assert_eq!(
        gateway::dispatch(post_ews(&body), BINDING, Some(GRANT)),
        Err(InvalidRequest)
    );
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Admitted(String),
    Dispatched(Operation),
}

struct Provider {
    tx: TxFactory,
    account: fixture::Account,
    email: String,
    token: String,
    hierarchy_key: [u8; 32],
    events: mpsc::Sender<Event>,
}

impl ExchangeHostProvider for Provider {
    fn authenticate<'a>(
        &'a self,
        endpoint: Endpoint<'a>,
        headers: &'a HeaderMap,
        ctx: &'a RequestContext,
    ) -> AuthFuture<'a, Result<ExchangeSession, ExchangeDenial>> {
        Box::pin(async move {
            assert_eq!(endpoint, Endpoint::Ews);
            assert_eq!(ctx.identity.proto, "https");
            assert!(!headers.contains_key(header::COOKIE));
            assert_eq!(headers.get_all("x-request-id").iter().count(), 1);
            assert_eq!(headers["x-correlation-id"], "client-trace");
            if headers[header::AUTHORIZATION] != format!("Bearer {}", self.token) {
                return Err(ExchangeDenial::Unauthorized);
            }
            let principal = self
                .tx
                .mint_capability_mailbox(
                    ActorId::new(self.account.user).unwrap(),
                    MailboxId::new(self.account.mailbox).unwrap(),
                    &self.email,
                    &ctx.identity.client_ip.to_string(),
                )
                .await
                .map_err(|_| ExchangeDenial::Forbidden)?;
            let key = AuthorityKey {
                actor: principal.actor(),
                scope: ResourceScope::Mailbox(principal.mailbox()),
                generation: principal.generation(),
            };
            let id = headers["x-request-id"].to_str().unwrap().to_owned();
            self.events.send(Event::Admitted(id)).unwrap();
            Ok(ExchangeSession {
                authenticated: key,
                current: key,
                host: Box::new(Host {
                    principal,
                    key,
                    tenant: self.account.domain,
                    inbox: self.account.inbox.to_string(),
                    hierarchy_key: self.hierarchy_key,
                    events: self.events.clone(),
                }),
            })
        })
    }
}

struct Host {
    principal: MailboxPrincipal,
    key: AuthorityKey,
    tenant: i64,
    inbox: String,
    hierarchy_key: [u8; 32],
    events: mpsc::Sender<Event>,
}

impl ProtocolHost for Host {
    fn exchange_auth(&mut self, protocol: ExchangeProtocol) -> Option<ExchangeAuth<'_>> {
        assert_eq!(protocol, ExchangeProtocol::Ews);
        Some(exchange_auth::bearer(
            protocol,
            self.tenant,
            self.key,
            "ex13-03",
        ))
    }

    fn mailbox(&self) -> Option<&MailboxPrincipal> {
        Some(&self.principal)
    }

    fn ews<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        operation: Operation,
        body: Vec<u8>,
    ) -> AuthFuture<'a, Option<Response<Body>>> {
        Box::pin(async move {
            self.events.send(Event::Dispatched(operation)).unwrap();
            assert_eq!(principal, &self.principal);
            let call =
                ews::dispatch(&body, principal.mailbox().get(), &self.hierarchy_key).unwrap();
            assert_eq!(call.mailbox_id(), principal.mailbox().get());
            let inbox = hierarchy::Folder {
                id: &self.inbox,
                change_key: None,
                parent_id: None,
                folder_class: "IPF.Note",
                display_name: "Inbox",
                total_count: 0,
                child_folder_count: 0,
                unread_count: 0,
            };
            use hierarchy::Request::{FindFolder, SyncFolderHierarchy};
            let xml = match (operation, call.request()) {
                (Operation::FindFolder, ews::Request::Hierarchy(FindFolder(page))) => {
                    assert_eq!(
                        page.parent,
                        hierarchy::FolderId::Distinguished("msgfolderroot")
                    );
                    call.encode_response(ews::Response::FindFolder {
                        folders: &[inbox],
                        total: 1,
                    })
                }
                (
                    Operation::SyncFolderHierarchy,
                    ews::Request::Hierarchy(SyncFolderHierarchy {
                        sync_state: None, ..
                    }),
                ) => call.encode_response(ews::Response::SyncFolderHierarchy {
                    changes: &[hierarchy::Change::Create(inbox)],
                    cursor: 1,
                    includes_last: true,
                }),
                _ => panic!("unexpected EWS dispatch for {operation:?}"),
            }
            .unwrap();
            // The adapter's HTTP ID must be replaced without disturbing its other headers.
            let mut reply = response::plain_response(xml, StatusCode::OK, "https", "adapter-id");
            reply.headers_mut().insert(
                "x-correlation-id",
                header::HeaderValue::from_static("service-trace"),
            );
            Some(reply)
        })
    }
}

async fn send(
    request: RequestBuilder,
    events: &mpsc::Receiver<Event>,
    status: StatusCode,
    expected_id: Option<&str>,
    operation: Option<Operation>,
) -> String {
    let reply = request.send().await.unwrap();
    assert_eq!(reply.status(), status);
    let headers = reply.headers();
    assert_eq!(headers.get_all("x-request-id").iter().count(), 1);
    let id = headers["x-request-id"].to_str().unwrap();
    match expected_id {
        Some(expected) => assert_eq!(id, expected),
        None => assert_eq!(parse_uuid(id).as_deref(), Some(id)),
    }
    assert_eq!(events.try_recv().unwrap(), Event::Admitted(id.to_owned()));
    if let Some(op) = operation {
        assert_eq!(events.try_recv().unwrap(), Event::Dispatched(op));
        assert_eq!(headers["x-correlation-id"], "service-trace");
    }
    assert!(events.try_recv().is_err(), "unexpected extra dispatch");
    if status != StatusCode::PAYLOAD_TOO_LARGE {
        assert_eq!(headers[header::CONTENT_TYPE], "text/xml; charset=utf-8");
    }
    let xml = reply.text().await.unwrap();
    if let Some(op) = operation {
        ews_soap::validate_response(xml.as_bytes(), op).unwrap();
        assert!(xml.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
    }
    xml
}

async fn exercise(client: &Client, url: &str, provider: &Provider, events: &mpsc::Receiver<Event>) {
    let challenge = client
        .post(url)
        .header("x-request-id", "ews-anonymous")
        .send()
        .await
        .unwrap();
    assert_eq!(challenge.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(challenge.headers()["x-request-id"], "ews-anonymous");
    assert_eq!(
        challenge.headers()[header::WWW_AUTHENTICATE],
        r#"Negotiate, Bearer realm="mailserver""#
    );
    assert!(challenge.bytes().await.unwrap().is_empty());
    assert!(events.try_recv().is_err());

    let post = || {
        client
            .post(url)
            .bearer_auth(&provider.token)
            .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
            .header(header::COOKIE, "ignored")
            .header("x-correlation-id", "client-trace")
    };
    let find = post()
        .header("x-request-id", "ews-find")
        .header("soapaction", "DeleteItem")
        .body(envelope(FIND));
    let xml = send(
        find,
        events,
        StatusCode::OK,
        Some("ews-find"),
        Some(Operation::FindFolder),
    )
    .await;
    assert!(xml.contains(&format!(r#"<t:FolderId Id="{}"/>"#, provider.account.inbox)));

    let mut exact = envelope(SYNC).into_bytes();
    assert_eq!(ews::MAX_BODY_BYTES, 1024 * 1024);
    exact.resize(ews::MAX_BODY_BYTES, b' ');
    let sync = post()
        .header("x-request-id", "one")
        .header("x-request-id", "two")
        .body(exact.clone());
    let xml = send(
        sync,
        events,
        StatusCode::OK,
        None,
        Some(Operation::SyncFolderHierarchy),
    )
    .await;
    assert!(xml.contains("<m:SyncState>"));

    for (body, status, code) in [
        (
            envelope("<t:FindFolder/>"),
            StatusCode::BAD_REQUEST,
            "ErrorUnsupported",
        ),
        (
            envelope(&format!("{FIND}{SYNC}")),
            StatusCode::BAD_REQUEST,
            "ErrorUnsupported",
        ),
        (
            format!("{}trailing", envelope(FIND)),
            StatusCode::BAD_REQUEST,
            "ErrorUnsupported",
        ),
        (
            envelope("<m:GetItem/>"),
            StatusCode::BAD_REQUEST,
            "ErrorUnsupported",
        ),
        (
            envelope("<m:Unknown/>"),
            StatusCode::NOT_IMPLEMENTED,
            "ErrorUnsupported",
        ),
        (
            envelope("<m:FindFolder mailbox_id='7'/>"),
            StatusCode::FORBIDDEN,
            "ErrorAccessDenied",
        ),
    ] {
        let request = post().header("x-request-id", "invalid id").body(body);
        let fault = send(request, events, status, None, None).await;
        assert!(fault.contains("<s:Fault>"));
        assert!(fault.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
        assert!(!fault.contains("NoError"));
    }

    // Send the extra byte separately so the gateway must enforce the streaming limit.
    let (mut sender, body) = http_body_util::channel::Channel::<Bytes>::new(2);
    sender.send_data(Bytes::from(exact)).await.unwrap();
    sender.send_data(Bytes::from_static(b" ")).await.unwrap();
    drop(sender);
    let large = post()
        .header(header::TRANSFER_ENCODING, "chunked")
        .body(reqwest::Body::wrap(body));
    assert!(
        send(large, events, StatusCode::PAYLOAD_TOO_LARGE, None, None)
            .await
            .is_empty()
    );
}

#[tokio::test]
async fn https_dispatch_and_refusals_share_one_request_id_with_the_mailbox_provider() {
    let Some(db) = harness::Db::for_case("ex13-03-ews") else {
        return;
    };
    let tx = harness::request_tx(db.app_dsn(), 2).unwrap();
    let owner = db.connect().await.unwrap();
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (frontend, root) = exchange_tls::frontend();
    let client = Client::builder()
        .no_proxy()
        .http1_only()
        .resolve("localhost", addr)
        .add_root_certificate(root)
        .timeout(Duration::from_secs(20))
        .build()
        .unwrap();
    let url = format!("https://localhost:{}{PATH}", addr.port());
    let gateway = Gateway::new(
        Config {
            trusted_proxies: TrustedProxies::parse("").unwrap(),
            upstream_header_timeout: Duration::from_secs(5),
            edge_limit: None,
        },
        RouteTable::default(),
    )
    .unwrap()
    .with_exchange_protocols(parse_exchange_protocols(Some("ews")).unwrap());
    let account = fixture::account(&owner, "ex13-03-ews").await.unwrap();
    let result = AssertUnwindSafe(async {
        let email = owner
            .query_one(
                "SELECT email FROM mailboxes WHERE id = $1 AND user_id = $2 AND domain_id = $3",
                &[&account.mailbox, &account.user, &account.domain],
            )
            .await
            .unwrap()
            .get(0);
        let before = fixture::snapshot(&owner, account.mailbox).await.unwrap();
        let (events, received) = mpsc::channel();
        let mut hierarchy_key = [0; 32];
        getrandom::getrandom(&mut hierarchy_key).unwrap();
        let mut nonce = [0; 16];
        getrandom::getrandom(&mut nonce).unwrap();
        let provider = Arc::new(Provider {
            tx,
            account: account.clone(),
            email,
            token: response::request_id(None, nonce),
            hierarchy_key,
            events,
        });
        let gateway = gateway.with_exchange_host_provider(provider.clone());
        let (stop, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(gateway.serve_tls_until(listener, frontend, async {
            let _ = done.await;
        }));
        let checks = AssertUnwindSafe(exercise(&client, &url, &provider, &received))
            .catch_unwind()
            .await;
        drop(client);
        stop.send(()).unwrap();
        task.await.unwrap();
        if let Err(error) = checks {
            resume_unwind(error);
        }
        assert_eq!(
            fixture::snapshot(&owner, account.mailbox).await.unwrap(),
            before
        );
    })
    .catch_unwind()
    .await;
    fixture::remove(&owner, &account).await.unwrap();
    if let Err(error) = result {
        resume_unwind(error);
    }
}

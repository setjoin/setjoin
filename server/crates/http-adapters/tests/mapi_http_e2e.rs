//! Public MAPI dispatch with a disposable conformance mailbox and DB_APP_DSN.
#![forbid(unsafe_code)]

use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full};
use hyper::{header, Request, StatusCode};
use setjoin_authz::principals::MailboxPrincipal;
use setjoin_conformance::{fixture, harness};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    ids::{ActorId, MailboxId},
};
use setjoin_http_adapters::{
    exchange_protocol_router::ExchangeAuth,
    mapi_dispatch::{Admission, MapiDispatchService, Operation, Reply, Scope, Session},
    Body,
};
use setjoin_http_wire::{
    mapi_http as mapi, mapi_nspi as nspi, mapi_rop::EMPTY_HANDLE, mapi_rop_codec as rop,
};
use std::panic::{resume_unwind, AssertUnwindSafe};

#[path = "support/exchange_auth.rs"]
mod exchange_auth;

const STORE: &str = "/mapi/emsmdb/";
const DIRECTORY: &str = "/mapi/nspi/";
const DN: &str = "/o=Example/cn=Recipients/cn=Owner";
const OTHER: &str = "/o=Example/cn=Recipients/cn=Other";
const AUTH: &str = "Negotiate opaque";

struct Transport {
    principal: MailboxPrincipal,
    session: Session<'static>,
    scope: Scope<'static>,
    email: String,
    inbox: u64,
}

async fn with_transport(label: &str, check: impl AsyncFnOnce(&mut Transport)) {
    let db = harness::Db::for_case(label).expect("disposable conformance database required");
    let tx = harness::request_tx(db.app_dsn(), 2).unwrap();
    let owner = db.connect().await.unwrap();
    let account = fixture::account(&owner, label).await.unwrap();
    let result = AssertUnwindSafe(async {
        let email: String = owner
            .query_one(
                "SELECT email::text FROM mailboxes WHERE id = $1 AND user_id = $2",
                &[&account.mailbox, &account.user],
            )
            .await
            .unwrap()
            .get(0);
        let principal = tx
            .mint_capability_mailbox(
                ActorId::new(account.user).unwrap(),
                MailboxId::new(account.mailbox).unwrap(),
                &email,
                "192.0.2.23",
            )
            .await
            .unwrap();
        let scope = Scope {
            context: nspi::SessionContext::new(
                account.domain,
                "staff",
                i128::from(account.mailbox).to_le_bytes(),
            )
            .unwrap(),
            abp_id: 7,
        };
        check(&mut Transport {
            session: Session::new(&principal, scope).unwrap(),
            principal,
            scope,
            email,
            inbox: account.inbox.try_into().unwrap(),
        })
        .await;
    })
    .catch_unwind()
    .await;
    fixture::remove(&owner, &account).await.unwrap();
    if let Err(panic) = result {
        resume_unwind(panic);
    }
}

fn post(path: &str, verb: &str, bytes: Vec<u8>) -> Request<Body> {
    Request::post(path)
        .header(header::AUTHORIZATION, AUTH)
        .header(header::CONTENT_TYPE, mapi::CONTENT_TYPE)
        .header("x-requesttype", verb)
        .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
        .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
        .header("x-clientapplication", "Outlook/16.0.1234.5678")
        .body(
            Full::new(Bytes::from(bytes))
                .map_err(|never| match never {})
                .boxed(),
        )
        .unwrap()
}

fn connect(dn: &str) -> Request<Body> {
    let mut bytes = dn.as_bytes().to_vec();
    // DN terminator, four DWORD fields and an empty auxiliary buffer.
    bytes.extend([0; 21]);
    post(STORE, "Connect", bytes)
}

fn logon(slot: u8, dn: &str) -> rop::Request<'_> {
    rop::Request::Logon {
        logon_id: slot,
        output_handle_index: slot,
        logon_flags: 1,
        open_flags: 0,
        store_state: 0,
        essdn: Some(dn),
    }
}

fn execute(requests: &[rop::Request<'_>]) -> Request<Body> {
    let list = rop::encode_requests(requests).unwrap();
    execute_list(&list, &vec![EMPTY_HANDLE; requests.len()], 512)
}

fn execute_list(list: &[u8], handles: &[u32], max_rop_out: u32) -> Request<Body> {
    let rop_size = u16::try_from(2 + list.len()).unwrap();
    let size = rop_size + 4 * u16::try_from(handles.len()).unwrap();
    // Single uncompressed LAST block with the complete input table.
    let mut rgb = vec![0, 0, 4, 0];
    rgb.extend(size.to_le_bytes());
    rgb.extend(size.to_le_bytes());
    rgb.extend(rop_size.to_le_bytes());
    rgb.extend_from_slice(list);
    rgb.extend(handles.iter().copied().flat_map(u32::to_le_bytes));
    let bytes = mapi::encode_request(&mapi::Frame {
        body: mapi::Request::Execute {
            flags: 0,
            rop_buffer: &rgb,
            max_rop_out,
        },
        auxiliary: vec![],
    })
    .unwrap();
    post(STORE, "Execute", bytes)
}

impl Transport {
    async fn dispatch(
        &mut self,
        request: Request<Body>,
        status: StatusCode,
        response_code: &str,
        backend: impl FnOnce(Operation<'_>) -> Reply<'static>,
    ) -> Bytes {
        let principal = &self.principal;
        let scope = self.scope;
        let admission = Admission {
            principal,
            current: AuthorityKey {
                actor: principal.actor(),
                scope: ResourceScope::Mailbox(principal.mailbox()),
                generation: principal.generation(),
            },
            mailbox_dn: DN,
            scope,
            session: &mut self.session,
        };
        let response = MapiDispatchService { enabled: true }
            .dispatch(
                request,
                async move |credential| {
                    assert_eq!(credential, AUTH);
                    Some(admission)
                },
                async move |caller, current, operation| {
                    assert_eq!(caller, principal);
                    assert!(current == scope);
                    Ok(backend(operation))
                },
            )
            .await;
        assert_eq!(response.status(), status);
        let headers = response.headers();
        assert_eq!(headers[header::CACHE_CONTROL], "private, no-store");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        assert_eq!(headers["x-responsecode"], response_code);
        if status == StatusCode::OK {
            assert_eq!(headers[header::CONTENT_TYPE], mapi::CONTENT_TYPE);
            assert!(!headers.contains_key(header::WWW_AUTHENTICATE));
        } else {
            assert!(!headers.contains_key(header::CONTENT_TYPE));
        }
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        if status == StatusCode::OK {
            assert!(bytes.starts_with(b"DONE\r\n\r\n"));
            bytes.slice(8..)
        } else {
            assert!(bytes.is_empty());
            bytes
        }
    }

    async fn reject(&mut self, request: Request<Body>, status: StatusCode) {
        self.dispatch(request, status, "1", |_| {
            panic!("refused request reached backend")
        })
        .await;
    }

    async fn open(&mut self) {
        self.open_with(connect(DN)).await;
    }

    async fn open_with(&mut self, request: Request<Body>) {
        let display_name = self.email.clone();
        let bytes = self
            .dispatch(request, StatusCode::OK, "0", |op| {
                assert!(matches!(
                    op,
                    Operation::Connect(mapi::Request::Connect { user_dn: DN, .. })
                ));
                Reply::Mailbox(mapi::Response::Connect {
                    error_code: 0,
                    polls_max: 10,
                    retry_count: 3,
                    retry_delay: 5,
                    dn_prefix: "/o=Example",
                    display_name,
                })
            })
            .await;
        let reply = mapi::parse_response(mapi::RequestType::Connect, &bytes).unwrap();
        assert!(
            matches!(reply.body, mapi::Response::Connect { error_code: 0, display_name, .. } if display_name == self.email)
        );
    }
}

#[tokio::test]
async fn connect_execute_private_logon_and_disconnect() {
    with_transport("mapistore", async |transport| {
        let requests = [logon(0, DN)];
        // [MS-OXCMAPIHTTP] 3.2.5.4: ContextNotFound before Connect.
        let bytes = transport
            .dispatch(execute(&requests), StatusCode::OK, "10", |_| {
                panic!("Execute before Connect reached backend")
            })
            .await;
        assert_eq!(
            mapi::parse_response(mapi::RequestType::Execute, &bytes)
                .unwrap()
                .body,
            mapi::Response::Failure {
                status_code: 0x8004_0200, // MAPI_E_END_OF_SESSION
            }
        );
        transport.open().await;
        let inbox = transport.inbox;
        let guid = i128::from(transport.principal.mailbox().get()).to_le_bytes();
        let bytes = transport
            .dispatch(execute(&requests), StatusCode::OK, "0", |op| {
                let Operation::Execute {
                    requests: decoded,
                    handles,
                    message: None,
                    flags: 0,
                    max_out: 512,
                } = op
                else {
                    panic!("expected Execute");
                };
                assert_eq!(decoded, requests);
                assert_eq!(handles, [EMPTY_HANDLE]);
                let mut folder_ids = [0; 13];
                folder_ids[4] = inbox;
                Reply::Execute {
                    responses: vec![rop::Response::Logon {
                        logon_flags: 1,
                        folder_ids,
                        store: rop::LogonStore::Private {
                            response_flags: 0,
                            mailbox_guid: guid,
                            repl_id: 1,
                            repl_guid: [2; 16],
                            logon_time: [0; 8],
                            gwart_time: 0,
                            store_state: 0,
                        },
                    }],
                    handles: vec![42],
                }
            })
            .await;
        let reply = mapi::parse_response(mapi::RequestType::Execute, &bytes).unwrap();
        let mapi::Response::Execute {
            error_code: 0,
            flags: 0,
            rop_buffer,
        } = reply.body
        else {
            panic!("expected a successful Execute frame");
        };
        let end = 8 + usize::from(u16::from_le_bytes([rop_buffer[8], rop_buffer[9]]));
        assert_eq!(&rop_buffer[end..], &42u32.to_le_bytes());
        let replies = rop::decode_responses(&rop_buffer[10..end], &requests).unwrap();
        assert!(matches!(replies.as_slice(), [rop::Response::Logon {
            folder_ids, store: rop::LogonStore::Private { mailbox_guid, .. }, ..
        }] if folder_ids[4] == inbox && *mailbox_guid == guid));

        let bytes = transport
            .dispatch(
                post(STORE, "Disconnect", vec![0; 4]),
                StatusCode::OK,
                "0",
                |op| {
                    assert!(matches!(op, Operation::Disconnect));
                    Reply::Mailbox(mapi::Response::Disconnect { error_code: 0 })
                },
            )
            .await;
        assert_eq!(
            mapi::parse_response(mapi::RequestType::Disconnect, &bytes)
                .unwrap()
                .body,
            mapi::Response::Disconnect { error_code: 0 }
        );
        // Public dispatch rejects a retired mailbox before EMSMDB sees Phase::Closed.
        transport
            .reject(execute(&requests), StatusCode::FORBIDDEN)
            .await;
    })
    .await;
}

#[tokio::test]
async fn retained_execute_preserves_refusals_and_evicts_only_on_revocation() {
    use setjoin_authz::auth_authority::AuthFuture;
    use setjoin_http_adapters::{
        exchange_protocol_router::{ExchangeProtocolRouter, ProtocolHost, ProtocolSurfaceFlags},
        mapi_dispatch::{DispatchError, MapiBinding},
        ClientIdentity, RequestContext,
    };
    use setjoin_identity::exchange_auth_profile::ExchangeProtocol;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::sync::Mutex;

    struct Host<'a> {
        principal: &'a MailboxPrincipal,
        key: AuthorityKey,
        scope: Scope<'static>,
        session: Mutex<Session<'static>>,
        calls: AtomicUsize,
    }

    impl ProtocolHost for Host<'_> {
        fn exchange_auth(&mut self, protocol: ExchangeProtocol) -> Option<ExchangeAuth<'_>> {
            assert_eq!(protocol, ExchangeProtocol::MapiHttp);
            let tenant = self.scope.context.tenant_id();
            Some(exchange_auth::bearer(protocol, tenant, self.key, "session"))
        }

        fn mailbox(&self) -> Option<&MailboxPrincipal> {
            Some(self.principal)
        }

        fn mapi_execute_binding(&self) -> Option<(AuthorityKey, MapiBinding<'_>)> {
            Some((
                self.key,
                MapiBinding {
                    mailbox_dn: DN,
                    scope: self.scope,
                    session: &self.session,
                },
            ))
        }

        fn execute_mapi<'a>(
            &'a self,
            _: &'a MailboxPrincipal,
            _: Scope<'a>,
            op: Operation<'a>,
        ) -> AuthFuture<'a, Result<Reply<'static>, DispatchError>> {
            assert!(matches!(op, Operation::Execute { .. }));
            let error = match self.calls.fetch_add(1, Ordering::Relaxed) {
                0 => DispatchError::Unavailable,
                1 => DispatchError::Forbidden,
                _ => panic!("revoked transport reached the backend"),
            };
            Box::pin(std::future::ready(Err(error)))
        }
    }

    with_transport("mapiretained", async |transport| {
        transport.open().await;
        let principal = &transport.principal;
        let key = AuthorityKey {
            actor: principal.actor(),
            scope: ResourceScope::Mailbox(principal.mailbox()),
            generation: principal.generation(),
        };
        let scope = transport.scope;
        let fresh = Session::new(principal, scope).unwrap();
        let mut host = Host {
            principal,
            key,
            scope,
            session: Mutex::new(std::mem::replace(&mut transport.session, fresh)),
            calls: AtomicUsize::new(0),
        };
        let router = ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL);
        let ctx = RequestContext {
            identity: ClientIdentity {
                client_ip: std::net::Ipv4Addr::LOCALHOST.into(),
                proto: "https",
            },
        };
        for (status, calls) in [
            (StatusCode::SERVICE_UNAVAILABLE, 1),
            (StatusCode::FORBIDDEN, 2),
            (StatusCode::FORBIDDEN, 2),
        ] {
            let mut request = execute(&[logon(0, DN)]);
            request.headers_mut().insert(
                header::AUTHORIZATION,
                header::HeaderValue::from_static("Bearer fixture"),
            );
            request.extensions_mut().insert(key);
            let reply = router.dispatch(request, &ctx, "retained", &mut host).await;
            assert_eq!(reply.status(), status);
            assert_eq!(host.calls.load(Ordering::Relaxed), calls);
            assert_eq!(reply.headers()["x-responsecode"], "1");
            assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
            assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
            assert!(!reply.headers().contains_key(header::CONTENT_TYPE));
            assert!(reply
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .is_empty());
        }
    })
    .await;
}

#[tokio::test]
async fn store_release_uses_no_reply_bytes_and_commits_only_the_final_table() {
    use setjoin_http_adapters::mapi_emsmdb_adapter::{
        MailboxStore, StoreData, StoreOperation, StoreReply,
    };
    use setjoin_http_wire::mapi_rop::{decode_rgb_out, RopCode};
    use std::sync::Arc;

    struct ReadStore(u64);
    impl MailboxStore for ReadStore {
        fn execute<'a>(
            &'a self,
            principal: &'a MailboxPrincipal,
            scope: Scope<'a>,
            folder_id: u64,
            operation: StoreOperation<'a>,
        ) -> futures_util::future::BoxFuture<'a, Result<StoreReply, StatusCode>> {
            Box::pin(async move {
                assert_eq!(folder_id, self.0);
                assert!(matches!(operation, StoreOperation::OpenFolder));
                Ok(StoreReply {
                    tenant_id: scope.context.tenant_id(),
                    mailbox: principal.mailbox(),
                    folder_id,
                    data: StoreData::Folder { has_rules: true },
                })
            })
        }
    }

    with_transport("mapirelease", async |transport| {
        let inbox = transport.inbox;
        transport
            .dispatch(connect(DN), StatusCode::OK, "0", |_| Reply::StoreConnect {
                response: mapi::Response::Connect {
                    error_code: 0,
                    polls_max: 10,
                    retry_count: 3,
                    retry_delay: 5,
                    dn_prefix: "/o=Example",
                    display_name: "Owner".into(),
                },
                store: Arc::new(ReadStore(inbox)),
            })
            .await;
        let guid = i128::from(transport.principal.mailbox().get()).to_le_bytes();
        transport
            .dispatch(execute(&[logon(0, DN)]), StatusCode::OK, "0", |_| {
                Reply::Execute {
                    responses: vec![rop::Response::Logon {
                        logon_flags: 1,
                        folder_ids: [inbox; 13],
                        store: rop::LogonStore::Private {
                            response_flags: 0,
                            mailbox_guid: guid,
                            repl_id: 1,
                            repl_guid: [2; 16],
                            logon_time: [0; 8],
                            gwart_time: 0,
                            store_state: 0,
                        },
                    }],
                    handles: vec![42],
                }
            })
            .await;

        // A store without message resolution still handles properties on the root.
        let list = [7, 0, 0, 0, 0, 1, 0, 1, 0, 0x1f, 0, 1, 0x30];
        let properties = execute_list(&list, &[42], 512);
        transport
            .dispatch(properties, StatusCode::OK, "0", |op| {
                assert!(matches!(
                    op,
                    Operation::Execute {
                        message: None,
                        requests: [rop::Request::GetPropertiesSpecific { .. }],
                        ..
                    }
                ));
                Reply::Execute {
                    responses: vec![rop::Response::GetPropertiesSpecific {
                        flagged: false,
                        values: vec![rop::PropertyValue::PtypString("Inbox".into())],
                    }],
                    handles: vec![42],
                }
            })
            .await;

        let open = rop::encode_requests(&[rop::Request::OpenFolder {
            logon_id: 0,
            input_handle_index: 0,
            output_handle_index: 1,
            folder_id: inbox,
            open_mode_flags: 0,
        }])
        .unwrap();
        let slots = [42, EMPTY_HANDLE];
        let list = [&open[..], &[1, 0, 1]].concat();
        // 10 bytes of framing, 8 of handles and 8 for OpenFolder.
        for max in [25, 26] {
            let bytes = transport
                .dispatch(
                    execute_list(&list, &slots, max),
                    StatusCode::OK,
                    "0",
                    |_| panic!("store reads and Release do not reach the legacy backend"),
                )
                .await;
            let reply = mapi::parse_response(mapi::RequestType::Execute, &bytes).unwrap();
            if max == 25 {
                assert!(matches!(
                    reply.body,
                    mapi::Response::Execute {
                        error_code: 0x047d,
                        rop_buffer: [],
                        ..
                    }
                ));
            } else {
                let mapi::Response::Execute {
                    error_code: 0,
                    rop_buffer,
                    ..
                } = reply.body
                else {
                    panic!("expected a successful Execute");
                };
                assert_eq!(rop_buffer.len(), 26);
                let output = decode_rgb_out(rop_buffer).unwrap();
                assert_eq!(output.handles, slots);
                assert_eq!(output.rops.len(), 1);
                assert_eq!(output.rops[0].opcode, RopCode::OpenFolder);
                assert_eq!(output.rops[0].payload, [1, 0]);
            }
        }
        transport
            .reject(execute_list(&[1, 0, 0], &[43], 14), StatusCode::FORBIDDEN)
            .await;
        // The short attempt did not advance the allocator, but the successful
        // Release retired 43 permanently. The next folder gets 44.
        let bytes = transport
            .dispatch(execute_list(&open, &slots, 26), StatusCode::OK, "0", |_| {
                panic!("store OpenFolder reached the legacy backend")
            })
            .await;
        let mapi::Response::Execute {
            error_code: 0,
            rop_buffer,
            ..
        } = mapi::parse_response(mapi::RequestType::Execute, &bytes)
            .unwrap()
            .body
        else {
            panic!("expected a local folder")
        };
        assert_eq!(decode_rgb_out(rop_buffer).unwrap().handles, [42, 44]);

        // A failed new Logon plus Release of the original root fits exactly
        // one six-byte failure, including when that root still has children.
        let login = rop::encode_requests(&[logon(1, DN)]).unwrap();
        let list = [&login[..], &[1, 0, 0]].concat();
        let handles = [42, EMPTY_HANDLE, 44];
        for max in [27, 28] {
            let bytes = transport
                .dispatch(
                    execute_list(&list, &handles, max),
                    StatusCode::OK,
                    "0",
                    |op| {
                        assert_eq!(max, 28);
                        assert!(matches!(
                            op,
                            Operation::Execute {
                                requests: [rop::Request::Logon { logon_id: 1, .. }],
                                ..
                            }
                        ));
                        Reply::Execute {
                            responses: vec![rop::Response::Failure(0x8004_010f)],
                            handles: handles.to_vec(),
                        }
                    },
                )
                .await;
            let reply = mapi::parse_response(mapi::RequestType::Execute, &bytes).unwrap();
            if max == 27 {
                assert!(matches!(
                    reply.body,
                    mapi::Response::Execute {
                        error_code: 0x047d,
                        rop_buffer: [],
                        ..
                    }
                ));
            } else {
                let mapi::Response::Execute {
                    error_code: 0,
                    rop_buffer,
                    ..
                } = reply.body
                else {
                    panic!("expected the Logon failure record");
                };
                assert_eq!(rop_buffer.len(), 28);
                let output = decode_rgb_out(rop_buffer).unwrap();
                assert_eq!(output.handles, [EMPTY_HANDLE; 3]);
                assert_eq!(output.rops.len(), 1);
                assert_eq!(output.rops[0].opcode, RopCode::Logon);
                assert_eq!(output.rops[0].return_value, 0x8004_010f);
            }
        }
        for stale in [42, 44] {
            transport
                .reject(
                    execute_list(&[1, 0, 0], &[stale], 14),
                    StatusCode::FORBIDDEN,
                )
                .await;
        }
    })
    .await;
}

#[tokio::test]
async fn nspi_bind_is_independent_of_mailbox_connect() {
    with_transport("mapidirectory", async |transport| {
        let context = transport.scope.context;
        let mut client = nspi::SessionHandle::new(context);
        let bind = client
            .encode_request(
                context,
                &mapi::Frame {
                    body: nspi::Request::Bind {
                        flags: 0,
                        state: None,
                    },
                    auxiliary: vec![],
                },
            )
            .unwrap();
        // NspiBind uses the HTTP request type "Bind".
        transport
            .reject(
                post(DIRECTORY, "NspiBind", bind.clone()),
                StatusCode::BAD_REQUEST,
            )
            .await;
        let bytes = transport
            .dispatch(
                post(DIRECTORY, "Bind", bind.clone()),
                StatusCode::OK,
                "0",
                |op| {
                    assert!(matches!(
                        op,
                        Operation::Directory(nspi::Request::Bind {
                            flags: 0,
                            state: None
                        })
                    ));
                    Reply::Directory(nspi::Response::Bind {
                        error_code: 0,
                        server_guid: [7; 16],
                    })
                },
            )
            .await;
        assert_eq!(
            client.parse_response(context, &bytes).unwrap().body,
            nspi::Response::Bind {
                error_code: 0,
                server_guid: [7; 16]
            }
        );
        transport
            .reject(post(DIRECTORY, "Bind", bind), StatusCode::FORBIDDEN)
            .await;
        transport.open().await;
    })
    .await;
}

#[tokio::test]
async fn chunked_connect_is_bounded_and_gzip_is_refused_on_both_endpoints() {
    with_transport("mapiframing", async |transport| {
        let encoded = |mut request: Request<Body>, encoding: &'static str| {
            // Hyper supplies the decoded body to the adapter.
            *request.version_mut() = hyper::Version::HTTP_11;
            request.headers_mut().insert(
                header::TRANSFER_ENCODING,
                header::HeaderValue::from_static(encoding),
            );
            request
        };
        for request in [connect(DN), post(DIRECTORY, "Bind", vec![0; 9])] {
            transport
                .reject(encoded(request, "gzip"), StatusCode::BAD_REQUEST)
                .await;
        }
        let oversized = post(STORE, "Connect", vec![0; mapi::MAX_FRAME_BYTES + 1]);
        transport
            .reject(encoded(oversized, "chunked"), StatusCode::PAYLOAD_TOO_LARGE)
            .await;
        transport.open_with(encoded(connect(DN), "chunked")).await;
    })
    .await;
}

#[tokio::test]
async fn foreign_dn_blocks_connect_and_the_entire_logon_batch() {
    with_transport("mapitarget", async |transport| {
        transport
            .reject(connect(OTHER), StatusCode::FORBIDDEN)
            .await;
        // A forbidden Connect revokes this session. Exercise the batch on a fresh one.
        transport.reject(connect(DN), StatusCode::FORBIDDEN).await;
        transport.session = Session::new(&transport.principal, transport.scope).unwrap();
        transport.open().await;
        transport
            .reject(
                execute(&[logon(0, DN), logon(1, OTHER)]),
                StatusCode::FORBIDDEN,
            )
            .await;
    })
    .await;
}

mod ics {
    use super::*;
    use setjoin_contracts::ids::Generation;
    use setjoin_http_adapters::mapi_ics_sync_adapter::{
        HostError, IcsHost, Page, PendingSync, SyncBatch, SyncCommit, SyncReceipt, SyncStream,
        Watermark,
    };
    use setjoin_http_wire::{
        mapi_ics_sync_state::{
            ConflictKind, CounterRange, Error, MessageId, OstChange, OstOperation, SyncScope,
            SyncState, WatermarkError,
        },
        mapi_notification::{Event, Properties},
    };

    const ITEM: MessageId = MessageId {
        replica: [1; 16],
        counter: 1,
    };
    const KEY: &[u8] = &[1; 22];

    fn state(scope: SyncScope, cn: u64, deleted: bool) -> SyncState {
        let range = |last| CounterRange {
            replica: ITEM.replica,
            first: 1,
            last,
        };
        let ids = [range(1)];
        let snapshot = SyncState::new(
            scope,
            &[range(cn)],
            if deleted { &[] } else { &ids },
            if deleted { &ids } else { &[] },
        )
        .expect("valid scoped snapshot");
        if deleted {
            snapshot
                .with_confirmed_deletions(&ids)
                .expect("confirmed deletion of retired item")
        } else {
            snapshot
        }
    }

    struct Host {
        scope: SyncScope,
        saved: SyncState,
        snapshot: SyncState,
        successor: SyncState,
        commit_error: Option<HostError>,
        delivery_error: Option<HostError>,
        calls: Vec<&'static str>,
    }

    impl Host {
        fn new(transport: &Transport) -> Self {
            let scope = SyncScope {
                tenant_id: transport.scope.context.tenant_id(),
                mailbox_id: transport.principal.mailbox().get(),
                folder_id: transport.inbox,
            };
            Self {
                scope,
                saved: state(scope, 1, false),
                snapshot: state(scope, 1, false),
                successor: state(scope, 2, false),
                commit_error: None,
                delivery_error: None,
                calls: Vec::new(),
            }
        }

        async fn dispatch(
            &mut self,
            transport: &mut Transport,
            operation: OstOperation,
            current_key: Option<&[u8]>,
            generation: Generation,
        ) -> hyper::Response<Body> {
            let principal = &transport.principal;
            let admission = Admission {
                principal,
                current: AuthorityKey {
                    actor: principal.actor(),
                    scope: ResourceScope::Mailbox(principal.mailbox()),
                    generation,
                },
                mailbox_dn: DN,
                scope: transport.scope,
                session: &mut transport.session,
            };
            let changes = [OstChange {
                item: ITEM,
                operation,
                base_key: KEY,
                floor_key: KEY,
                current_key,
            }];
            let batch = SyncBatch {
                folder_id: self.scope.folder_id,
                configuration_id: 17,
                limit: 2,
                changes: &changes,
            };
            let request = Request::post("/")
                .header(header::AUTHORIZATION, AUTH)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(
                    Full::new(Bytes::from(self.saved.checkpoint().expect("saved floor")))
                        .map_err(|never| match never {})
                        .boxed(),
                )
                .expect("checkpoint POST");
            MapiDispatchService { enabled: true }
                .dispatch_ics(request, async move |_| Some((admission, batch)), self)
                .await
        }
    }

    impl IcsHost for Host {
        async fn load(&mut self, stream: SyncStream<'_>) -> Result<Watermark, HostError> {
            assert_eq!(stream.scope, self.scope);
            assert_eq!(stream.configuration_id, 17);
            self.calls.push("load");
            Ok(Watermark {
                floor: self.saved.clone(),
                current: stream.authority,
            })
        }

        async fn next_page(
            &mut self,
            _: SyncStream<'_>,
            floor: &SyncState,
            limit: usize,
            changes: &[OstChange<'_>],
        ) -> Result<Page, HostError> {
            assert_eq!(floor, &self.saved);
            assert_eq!(limit, 2);
            assert_eq!(changes.len(), 1);
            assert_eq!(changes[0].item, ITEM);
            self.calls.push("page");
            Ok(Page {
                next: self.snapshot.clone(),
                more: false,
            })
        }

        async fn compare_and_swap(
            &mut self,
            stream: SyncStream<'_>,
            commit: SyncCommit<'_>,
        ) -> Result<PendingSync, HostError> {
            self.calls.push("cas");
            assert_eq!(commit.floor, &self.saved);
            assert_eq!(commit.snapshot, &self.snapshot);
            let upload = commit.upload.as_ref().ok_or(HostError::Revoked)?;
            assert_eq!(upload.capability.actor(), stream.authority.actor);
            assert_eq!(upload.capability.mailbox().get(), self.scope.mailbox_id);
            assert_eq!(upload.changes[0].item, ITEM);
            if let Some(error) = self.commit_error.take() {
                return Err(error);
            }
            let pending = commit.prepare(self.successor.clone())?;
            self.saved = pending.state.clone();
            self.calls.push("commit");
            Ok(pending)
        }

        async fn deliver(
            &mut self,
            _: SyncStream<'_>,
            pending: &PendingSync,
        ) -> Result<(), HostError> {
            assert_eq!(self.saved, self.successor);
            assert_eq!(pending.state, self.saved);
            let floor = state(self.scope, 1, false);
            assert_eq!(
                pending.delta,
                floor.delta_to(&self.saved).map_err(HostError::Sync)?
            );
            self.calls.push("deliver");
            self.delivery_error.take().map_or(Ok(()), Err)
        }

        fn push(&mut self, _: SyncStream<'_>, event: Event) {
            assert_eq!(self.saved, self.successor);
            assert_eq!(
                event,
                Event::ObjectModified {
                    folder_id: self.scope.folder_id,
                    message_id: None,
                    properties: Properties::TooMany,
                }
            );
            self.calls.push("push");
        }
    }

    #[tokio::test]
    async fn upload_commits_before_delivery_and_retires_deleted_ids() {
        with_transport("icsupload", async |transport| {
            let generation = transport.principal.generation();
            for (operation, remote_cn) in [
                (OstOperation::Edit, 1),
                (OstOperation::Delete, 1),
                (OstOperation::Delete, 2),
            ] {
                let mut host = Host::new(transport);
                let deleted = operation == OstOperation::Delete;
                host.snapshot = state(host.scope, remote_cn, false);
                host.successor = state(host.scope, remote_cn + 1, deleted);
                let reply = host
                    .dispatch(transport, operation, Some(KEY), generation)
                    .await;
                assert_eq!(reply.status(), StatusCode::NO_CONTENT);
                assert_eq!(
                    host.calls,
                    ["load", "page", "cas", "commit", "push", "deliver"]
                );
                let receipt = reply.extensions().get::<SyncReceipt>().expect("receipt");
                assert!(!receipt.more);
                assert_eq!(
                    receipt.checkpoint,
                    host.saved.checkpoint().expect("committed")
                );
                assert_eq!(host.saved.idset_given().contains(ITEM.replica, 1), !deleted);
                assert_eq!(host.saved.retired_ids().contains(ITEM.replica, 1), deleted);
            }

            // Concurrent deletes agree. Deliver the remote removal without
            // creating a second change number or waking registrations.
            let mut host = Host::new(transport);
            host.snapshot = state(host.scope, 2, true);
            host.successor = host.snapshot.clone();
            let reply = host
                .dispatch(transport, OstOperation::Delete, None, generation)
                .await;
            assert_eq!(reply.status(), StatusCode::NO_CONTENT);
            assert_eq!(host.calls, ["load", "page", "cas", "commit", "deliver"]);
        })
        .await;
    }

    #[tokio::test]
    async fn concurrent_edit_and_delete_abort_before_cas_or_delivery() {
        with_transport("icsconflict", async |transport| {
            let generation = transport.principal.generation();
            let changed: &[u8] = &[2; 22];
            for (operation, current, kind) in [
                (
                    OstOperation::Edit,
                    Some(changed),
                    ConflictKind::ConcurrentEdit,
                ),
                (
                    OstOperation::Delete,
                    Some(changed),
                    ConflictKind::EditVsDelete,
                ),
                (OstOperation::Edit, None, ConflictKind::EditVsDelete),
            ] {
                let mut host = Host::new(transport);
                host.snapshot = state(host.scope, 2, current.is_none());
                let reply = host
                    .dispatch(transport, operation, current, generation)
                    .await;
                assert_eq!(reply.status(), StatusCode::CONFLICT);
                assert_eq!(
                    reply.extensions().get::<Error>(),
                    Some(&Error::ConflictDetected { item: ITEM, kind })
                );
                assert!(reply.extensions().get::<SyncReceipt>().is_none());
                assert_eq!(host.calls, ["load", "page"]);
                assert_eq!(host.saved, state(host.scope, 1, false));
            }
        })
        .await;
    }

    #[tokio::test]
    async fn failed_upload_never_delivers_and_revocation_evicts_the_session() {
        with_transport("icsrace", async |transport| {
            let generation = transport.principal.generation();
            for (error, status) in [
                // The proposed checkpoint still has the deleted message live.
                (None, StatusCode::CONFLICT),
                (
                    Some(HostError::Sync(Error::InvalidWatermark(
                        WatermarkError::FloorMismatch,
                    ))),
                    StatusCode::CONFLICT,
                ),
                (
                    Some(HostError::Unavailable),
                    StatusCode::SERVICE_UNAVAILABLE,
                ),
                (Some(HostError::Revoked), StatusCode::FORBIDDEN),
            ] {
                let mut host = Host::new(transport);
                if error.is_some() {
                    host.successor = state(host.scope, 2, true);
                }
                host.commit_error = error;
                let reply = host
                    .dispatch(transport, OstOperation::Delete, Some(KEY), generation)
                    .await;
                assert_eq!(reply.status(), status);
                assert!(reply.extensions().get::<SyncReceipt>().is_none());
                assert_eq!(host.calls, ["load", "page", "cas"]);
                assert_eq!(host.saved, state(host.scope, 1, false));
            }
            transport.reject(connect(DN), StatusCode::FORBIDDEN).await;
        })
        .await;
    }

    #[tokio::test]
    async fn failed_delivery_keeps_the_committed_upload_and_withholds_the_receipt() {
        with_transport("icsdelivery", async |transport| {
            let generation = transport.principal.generation();
            let mut host = Host::new(transport);
            host.delivery_error = Some(HostError::Unavailable);
            let reply = host
                .dispatch(transport, OstOperation::Edit, Some(KEY), generation)
                .await;
            assert_eq!(reply.status(), StatusCode::SERVICE_UNAVAILABLE);
            assert!(reply.extensions().get::<SyncReceipt>().is_none());
            assert_eq!(host.saved, host.successor);
            assert_eq!(
                host.calls,
                ["load", "page", "cas", "commit", "push", "deliver"]
            );
        })
        .await;
    }

    #[tokio::test]
    async fn emsmdb_revocation_blocks_ics_before_loading() {
        with_transport("icsrevoked", async |transport| {
            let generation = transport.principal.generation();
            transport
                .reject(connect(OTHER), StatusCode::FORBIDDEN)
                .await;
            let mut host = Host::new(transport);
            let reply = host
                .dispatch(transport, OstOperation::Edit, Some(KEY), generation)
                .await;
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
            assert!(reply.extensions().get::<SyncReceipt>().is_none());
            assert!(host.calls.is_empty());
        })
        .await;
    }

    #[tokio::test]
    async fn zero_generation_revokes_before_loading() {
        with_transport("icsgeneration", async |transport| {
            let mut host = Host::new(transport);
            let reply = host
                .dispatch(transport, OstOperation::Edit, Some(KEY), Generation(0))
                .await;
            assert_eq!(reply.status(), StatusCode::FORBIDDEN);
            assert!(host.calls.is_empty());
            transport.reject(connect(DN), StatusCode::FORBIDDEN).await;
        })
        .await;
    }
}

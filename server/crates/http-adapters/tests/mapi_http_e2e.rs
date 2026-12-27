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
    mapi_dispatch::{Admission, MapiDispatchService, Operation, Reply, Scope, Session},
    Body,
};
use setjoin_http_wire::{
    mapi_http as mapi, mapi_nspi as nspi, mapi_rop::EMPTY_HANDLE, mapi_rop_codec as rop,
};
use std::panic::{resume_unwind, AssertUnwindSafe};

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
    let rop_size = u16::try_from(2 + list.len()).unwrap();
    let size = rop_size + 4 * u16::try_from(requests.len()).unwrap();
    // Single uncompressed LAST block with one output slot per Logon.
    let mut rgb = vec![0, 0, 4, 0];
    rgb.extend(size.to_le_bytes());
    rgb.extend(size.to_le_bytes());
    rgb.extend(rop_size.to_le_bytes());
    rgb.extend(list);
    for _ in requests {
        rgb.extend(EMPTY_HANDLE.to_le_bytes());
    }
    let bytes = mapi::encode_request(&mapi::Frame {
        body: mapi::Request::Execute {
            flags: 0,
            rop_buffer: &rgb,
            max_rop_out: 512,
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
        if status == StatusCode::OK {
            assert_eq!(headers["x-responsecode"], "0");
            assert_eq!(headers[header::CONTENT_TYPE], mapi::CONTENT_TYPE);
        } else {
            assert_eq!(headers["x-responsecode"], "1");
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
        self.dispatch(request, status, |_| {
            panic!("refused request reached backend")
        })
        .await;
    }

    async fn open(&mut self) {
        let display_name = self.email.clone();
        let bytes = self
            .dispatch(connect(DN), StatusCode::OK, |op| {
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
        transport
            .reject(execute(&requests), StatusCode::FORBIDDEN)
            .await;
        transport.open().await;
        let inbox = transport.inbox;
        let guid = i128::from(transport.principal.mailbox().get()).to_le_bytes();
        let bytes = transport
            .dispatch(execute(&requests), StatusCode::OK, |op| {
                let Operation::Execute {
                    requests: decoded,
                    handles,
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
        transport
            .reject(execute(&requests), StatusCode::FORBIDDEN)
            .await;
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
async fn transfer_encoding_is_refused_on_both_endpoints() {
    with_transport("mapiframing", async |transport| {
        for mut request in [connect(DN), post(DIRECTORY, "Bind", vec![0; 9])] {
            request.headers_mut().insert(
                header::TRANSFER_ENCODING,
                header::HeaderValue::from_static("chunked"),
            );
            transport.reject(request, StatusCode::BAD_REQUEST).await;
        }
        transport.open().await;
    })
    .await;
}

#[tokio::test]
async fn foreign_dn_blocks_connect_and_the_entire_logon_batch() {
    with_transport("mapitarget", async |transport| {
        transport
            .reject(connect(OTHER), StatusCode::FORBIDDEN)
            .await;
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

//! Retained EMSMDB through the actual GatewayHost, router and HTTP handler.
//! The fixture supplies only typed backend results. All requests deliberately
//! reuse the same correlation fields, including competing Execute calls.
use super::*;
use setjoin_http_adapters::mapi_emsmdb_adapter::{
    MailboxStore, StoreData, StoreOperation, StoreReply,
};
use setjoin_http_wire::{
    mapi_rop::{self, RopCode, EMPTY_HANDLE as EMPTY},
    mapi_rop_codec as rop,
};

struct Folders;

impl MailboxStore for Folders {
    fn execute<'a>(
        &'a self,
        principal: &'a MailboxPrincipal,
        scope: mapi::Scope<'a>,
        folder_id: u64,
        operation: StoreOperation<'a>,
    ) -> AuthFuture<'a, Result<StoreReply, StatusCode>> {
        Box::pin(async move {
            assert!(matches!(operation, StoreOperation::OpenFolder));
            let data = match folder_id {
                9 => StoreData::Folder { has_rules: true },
                10 => std::future::pending().await,
                11 => return Err(StatusCode::SERVICE_UNAVAILABLE),
                12 => StoreData::Created { message_id: 1 },
                13 => return Err(StatusCode::FORBIDDEN),
                _ => panic!("unexpected folder"),
            };
            Ok(StoreReply {
                tenant_id: scope.context.tenant_id(),
                mailbox: principal.mailbox(),
                folder_id,
                data,
            })
        })
    }
}

pub(super) fn connect() -> mapi::Reply<'static> {
    mapi::Reply::StoreConnect {
        store: Arc::new(Folders),
        response: mapi_http::Response::Connect {
            error_code: 0,
            polls_max: 1,
            retry_count: 1,
            retry_delay: 1,
            dn_prefix: "/o=Team",
            display_name: "A".into(),
        },
    }
}

pub(super) fn logon(
    requests: &[rop::Request<'_>],
    handles: &[u32],
) -> Result<mapi::Reply<'static>, mapi::DispatchError> {
    let mut handles = handles.to_vec();
    let mut responses = Vec::new();
    for request in requests {
        let rop::Request::Logon {
            logon_id,
            output_handle_index,
            ..
        } = request
        else {
            return Err(mapi::DispatchError::Forbidden);
        };
        let slot = usize::from(*output_handle_index);
        match logon_id {
            4 => handles[slot] = 42,
            5 => handles[slot] = 50,
            6 => {
                responses.push(rop::Response::Failure(0x8004_010f));
                continue;
            }
            7 => {
                // A producer cannot also clear an unrelated live object.
                handles[slot] = 70;
                handles[0] = EMPTY;
            }
            _ => return Err(mapi::DispatchError::Forbidden),
        }
        responses.push(rop::Response::Logon {
            logon_flags: 1,
            folder_ids: [9; 13],
            store: rop::LogonStore::Private {
                response_flags: 0,
                mailbox_guid: [1; 16],
                repl_id: 1,
                repl_guid: [2; 16],
                logon_time: [0; 8],
                gwart_time: 0,
                store_state: 0,
            },
        });
    }
    Ok(mapi::Reply::Execute { responses, handles })
}

async fn post(store: &Store, verb: &str, body: mapi_http::Request<'_>) -> Response<Body> {
    let mut ctx = context();
    ctx.identity.proto = "https";
    let claims = json!({"scope":"fixture","jti":"live-session","iat":100,"exp":u64::MAX});
    let grant = store
        .resolve(Endpoint::Mapi, store.grant_actor, &claims, &ctx)
        .await
        .unwrap();
    let bytes = mapi_http::encode_request(&mapi_http::Frame {
        body,
        auxiliary: vec![],
    })
    .unwrap();
    let mut request = Request::post(MAPI)
        .header(AUTHORIZATION, "Bearer fixture")
        .header(CONTENT_TYPE, mapi_http::CONTENT_TYPE)
        .header("x-requesttype", verb)
        .header("x-clientinfo", "{00112233-4455-6677-8899-aabbccddeeff}:1")
        .header("x-requestid", "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23")
        .header("x-clientapplication", "Outlook/16.0.1234.5678")
        .body(full(bytes))
        .unwrap();
    request.extensions_mut().insert(grant.authenticated);
    let mut host = GatewayHost {
        grant,
        endpoint: Endpoint::Mapi,
        headers: request.headers().clone(),
        ctx: ctx.clone(),
    };
    ExchangeProtocolRouter::new(ProtocolSurfaceFlags::ALL)
        .dispatch(request, &ctx, "fixture", &mut host)
        .await
}

fn login(id: u8, slot: u8) -> Vec<u8> {
    rop::encode_requests(&[rop::Request::Logon {
        logon_id: id,
        output_handle_index: slot,
        logon_flags: 1,
        open_flags: 0,
        store_state: 0,
        essdn: Some(DN),
    }])
    .unwrap()
}

fn folder(id: u8, input: u8, output: u8, folder_id: u64) -> Vec<u8> {
    rop::encode_requests(&[rop::Request::OpenFolder {
        logon_id: id,
        input_handle_index: input,
        output_handle_index: output,
        folder_id,
        open_mode_flags: 0,
    }])
    .unwrap()
}

fn release(id: u8, input: u8) -> Vec<u8> {
    vec![RopCode::Release as u8, id, input]
}

async fn execute(store: &Store, list: &[u8], handles: &[u32], max_rop_out: u32) -> Response<Body> {
    let rop_size = u16::try_from(2 + list.len()).unwrap();
    let size = rop_size + u16::try_from(4 * handles.len()).unwrap();
    let mut rgb = vec![0, 0, 4, 0];
    for word in [size, size, rop_size] {
        rgb.extend(word.to_le_bytes());
    }
    rgb.extend(list);
    rgb.extend(handles.iter().copied().flat_map(u32::to_le_bytes));
    post(
        store,
        "Execute",
        mapi_http::Request::Execute {
            flags: 0,
            rop_buffer: &rgb,
            max_rop_out,
        },
    )
    .await
}

async fn payload(response: Response<Body>) -> Bytes {
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(response.headers()["x-responsecode"], "0");
    assert_eq!(
        response.headers()["x-requestid"],
        "{12345678-9ABC-DEF0-1234-56789ABCDEF0}:23"
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert!(bytes.starts_with(b"DONE\r\n\r\n"));
    bytes.slice(8..)
}

async fn accepted(response: Response<Body>, handles: &[u32], records: &[(RopCode, u8)]) {
    let bytes = payload(response).await;
    let mapi_http::Response::Execute {
        error_code: 0,
        flags: 0,
        rop_buffer,
    } = mapi_http::parse_response(mapi_http::RequestType::Execute, &bytes)
        .unwrap()
        .body
    else {
        panic!("expected Execute success")
    };
    let output = mapi_rop::decode_rgb_out(rop_buffer).unwrap();
    assert_eq!(output.handles, handles);
    assert_eq!(output.rops.len(), records.len());
    for (record, &(opcode, index)) in output.rops.iter().zip(records) {
        assert_eq!(
            (record.opcode, record.handle_index, record.return_value),
            (opcode, index, 0)
        );
        if opcode == RopCode::OpenFolder {
            assert_eq!(record.payload, [1, 0]);
        }
    }
}

async fn rejected_with(response: Response<Body>, status: StatusCode) {
    assert_eq!(response.status(), status);
    assert_eq!(response.headers()["x-responsecode"], "1");
    assert!(response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .is_empty());
}

async fn rejected(response: Response<Body>) {
    rejected_with(response, StatusCode::FORBIDDEN).await;
}

async fn connected() -> Store {
    let store = Store::new().await;
    let bytes = payload(
        post(
            &store,
            "Connect",
            mapi_http::Request::Connect {
                user_dn: DN,
                flags: 0,
                default_code_page: 65001,
                lcid_string: 1033,
                lcid_sort: 1033,
            },
        )
        .await,
    )
    .await;
    assert!(matches!(
        mapi_http::parse_response(mapi_http::RequestType::Connect, &bytes)
            .unwrap()
            .body,
        mapi_http::Response::Connect { error_code: 0, .. }
    ));
    let pair = [login(4, 0), login(5, 1)].concat();
    accepted(
        execute(&store, &pair, &[EMPTY, EMPTY], 512).await,
        &[42, 50],
        &[(RopCode::Logon, 0), (RopCode::Logon, 1)],
    )
    .await;
    store
}

async fn open(store: &Store, id: u8, root: u32, expected: u32) {
    accepted(
        execute(store, &folder(id, 0, 1, 9), &[root, EMPTY], 26).await,
        &[root, expected],
        &[(RopCode::OpenFolder, 1)],
    )
    .await;
}

#[tokio::test]
async fn retained_release_retires_only_its_root_and_preserves_reused_slots() {
    let store = connected().await;
    open(&store, 4, 42, 51).await;
    open(&store, 5, 50, 52).await;
    open(&store, 4, 42, 53).await;
    // 53 is omitted. 54 is opened and retired in this call. The surviving
    // root reuses slot 1 after the other root cascades over it.
    let list = [folder(4, 0, 4, 9), release(4, 0), folder(5, 2, 1, 9)].concat();
    accepted(
        execute(&store, &list, &[42, 51, 50, 52, EMPTY], 46).await,
        &[EMPTY, 55, 50, 52, EMPTY],
        &[(RopCode::OpenFolder, 4), (RopCode::OpenFolder, 1)],
    )
    .await;
    for stale in [42, 51, 53, 54] {
        rejected(execute(&store, &release(4, 0), &[stale], 14).await).await;
    }
    accepted(
        execute(&store, &release(5, 1), &[50, 55, 52], 22).await,
        &[50, EMPTY, 52],
        &[],
    )
    .await;
    rejected(execute(&store, &release(5, 0), &[55], 14).await).await;
    accepted(
        execute(&store, &release(5, 0), &[50, 52], 18).await,
        &[EMPTY, EMPTY],
        &[],
    )
    .await;
}

#[tokio::test]
async fn retained_failures_keep_previous_handles_and_allocator_until_revocation() {
    let store = connected().await;
    open(&store, 4, 42, 51).await;
    for (op, handles, limit) in [
        (release(4, 0), [42, 51], 17),
        (folder(4, 0, 1, 9), [42, EMPTY], 25),
    ] {
        let bytes = payload(execute(&store, &op, &handles, limit).await).await;
        assert!(matches!(
            mapi_http::parse_response(mapi_http::RequestType::Execute, &bytes)
                .unwrap()
                .body,
            mapi_http::Response::Execute {
                error_code: 0x047d,
                flags: 0,
                rop_buffer: []
            }
        ));
    }
    rejected(execute(&store, &release(4, 0), &[42, 42, 51], 22).await).await;
    rejected(execute(&store, &release(5, 0), &[42, 51], 18).await).await;
    rejected_with(
        execute(&store, &login(7, 1), &[42, EMPTY], 512).await,
        StatusCode::INTERNAL_SERVER_ERROR,
    )
    .await;
    let failed_producer = [login(6, 1), release(6, 1)].concat();
    rejected(execute(&store, &failed_producer, &[42, EMPTY], 512).await).await;
    for (id, status) in [
        (11, StatusCode::SERVICE_UNAVAILABLE),
        (12, StatusCode::INTERNAL_SERVER_ERROR),
    ] {
        let late = [release(4, 0), folder(5, 2, 1, id)].concat();
        rejected_with(execute(&store, &late, &[42, 51, 50], 512).await, status).await;
    }
    open(&store, 4, 42, 52).await;
    accepted(
        execute(&store, &release(4, 0), &[42, 51, 52, 50], 26).await,
        &[EMPTY, EMPTY, EMPTY, 50],
        &[],
    )
    .await;
    rejected(execute(&store, &folder(5, 0, 1, 13), &[50, EMPTY], 26).await).await;
    rejected(execute(&store, &release(5, 0), &[50], 14).await).await;
}

#[tokio::test]
async fn retained_cancelled_cascade_never_leaks_to_a_competing_execute() {
    let store = connected().await;
    open(&store, 4, 42, 51).await;
    let list = [release(4, 0), folder(5, 2, 1, 10)].concat();
    let mut blocked = Box::pin(execute(&store, &list, &[42, 51, 50], 512));
    assert!(futures_util::poll!(&mut blocked).is_pending());
    assert!(store.session.try_lock().is_err());
    let release = release(4, 0);
    let mut competing = Box::pin(execute(&store, &release, &[42, 51, 50], 22));
    assert!(futures_util::poll!(&mut competing).is_pending());
    drop(blocked);
    accepted(competing.await, &[EMPTY, EMPTY, 50], &[]).await;
    rejected(execute(&store, &release, &[42, 51, 50], 22).await).await;
    open(&store, 5, 50, 52).await;
}

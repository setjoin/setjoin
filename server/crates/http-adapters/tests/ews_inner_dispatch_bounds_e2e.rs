//! #1551. Exercise the mailbox dispatcher with a sealed conformance principal.
//! The body stream changes the host binding at the actual upload boundary.

use std::net::Ipv4Addr;
use std::panic::{resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::{stream, FutureExt};
use http_body_util::{BodyExt, StreamBody};
use hyper::{body::Frame, header, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxPrincipal, MutateCapability};
use setjoin_conformance::{fixture, harness};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_http_adapters::{
    ews_batch_item_ops_adapter as batch, ews_delegate_ops_adapter as delegate,
    ews_dispatch::{EwsDispatchService, EwsHost, MailboxScope},
    ews_folder_perms_adapter as folder,
    ews_oof_adapter::{DispatchError, EwsRequest},
    ews_streaming_notify_adapter as streaming, Body, BoxError, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{
    ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_create_item as item, ews_delegate_ops as delegates,
    ews_dispatch::{self as wire, Operation, Route},
    ews_soap::SoapError,
    response,
};

const ID: &str = "ews-inner";
const ENABLED: EwsDispatchService = EwsDispatchService { enabled: true };
const INVALID: (StatusCode, Option<&str>) = (StatusCode::BAD_REQUEST, Some("ErrorInvalidRequest"));
const SCHEMA: (StatusCode, Option<&str>) = (StatusCode::BAD_REQUEST, Some("ErrorSchemaValidation"));
const DENIED: (StatusCode, Option<&str>) = (StatusCode::FORBIDDEN, Some("ErrorAccessDenied"));
const GET: &str = "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
    <m:ItemIds><t:ItemId Id='item-1'/></m:ItemIds></m:GetItem>";
const SEND: &str = "<m:SendItem SaveItemToFolder='false'><m:ItemIds>\
    <t:ItemId Id='draft-1' ChangeKey='v2'/></m:ItemIds></m:SendItem>";

fn envelope(header: &str, body: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
         xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
         xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
         <s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>"
    )
}

#[derive(Clone, Copy, Default)]
struct Binding {
    key: Option<AuthorityKey>,
    scope: Option<MailboxScope>,
}

async fn with_owner(label: &str, check: impl AsyncFnOnce(&MailboxPrincipal, Binding)) {
    let db = harness::Db::for_case(label).expect("requires a disposable conformance database");
    let tx = harness::request_tx(db.app_dsn(), 2).unwrap();
    let owner = db.connect().await.unwrap();
    let account = fixture::account(&owner, label).await.unwrap();
    let result = AssertUnwindSafe(async {
        let actor = ActorId::new(account.user).unwrap();
        let mailbox = MailboxId::new(account.mailbox).unwrap();
        let principal = tx
            .mint_capability_mailbox(
                actor,
                mailbox,
                "owner@example.test",
                &Ipv4Addr::LOCALHOST.to_string(),
            )
            .await
            .unwrap();
        let live = Binding {
            key: Some(AuthorityKey {
                actor,
                scope: ResourceScope::Mailbox(mailbox),
                generation: principal.generation(),
            }),
            scope: Some(MailboxScope {
                tenant_id: account.domain,
                mailbox,
            }),
        };
        check(&principal, live).await;
    })
    .catch_unwind()
    .await;
    fixture::remove(&owner, &account).await.unwrap();
    if let Err(error) = result {
        resume_unwind(error);
    }
}

#[derive(Debug, Eq, PartialEq)]
enum Step {
    Authority,
    Scope,
    Upload,
    Read(Operation),
    Send,
}

use Step::{Authority, Read, Scope, Send, Upload};

struct Host<'a> {
    principal: Option<&'a MailboxPrincipal>,
    xml: &'a str,
    binding: Arc<Mutex<Binding>>,
    steps: Arc<Mutex<Vec<Step>>>,
}

impl Host<'_> {
    fn record(&self, principal: &MailboxPrincipal, step: Step) {
        assert_eq!(Some(principal), self.principal);
        self.steps.lock().unwrap().push(step);
    }
}

impl EwsHost for Host<'_> {
    async fn current_authority(&self, p: &MailboxPrincipal) -> Option<AuthorityKey> {
        self.record(p, Authority);
        self.binding.lock().unwrap().key
    }

    fn mailbox_scope(&self, p: &MailboxPrincipal) -> Option<MailboxScope> {
        self.record(p, Scope);
        self.binding.lock().unwrap().scope
    }

    async fn read(&self, p: &MailboxPrincipal, op: Operation, body: Vec<u8>) -> Response<Body> {
        self.record(p, Read(op));
        assert_eq!(body, self.xml.as_bytes());
        response::plain_response(
            envelope(
                "",
                "<m:GetItemResponse><m:ResponseCode>NoError</m:ResponseCode></m:GetItemResponse>",
            ),
            StatusCode::OK,
            "https",
            ID,
        )
    }

    async fn oof(&self, p: &MailboxPrincipal, op: EwsRequest<'_>) -> Result<String, DispatchError> {
        let EwsRequest::CreateItem(request) = op else {
            panic!("expected a decoded item operation");
        };
        assert_eq!(
            request,
            item::Request::SendItem {
                save_item_to_folder: false,
                saved_item_folder_id: None,
                item_ids: vec![item::ItemId {
                    id: "draft-1".into(),
                    change_key: Some("v2".into()),
                }],
            }
        );
        self.record(p, Send);
        item::encode_response(&request, &[item::ItemResult::Sent])
            .map_err(|_| DispatchError::Internal)
    }

    async fn lookup_batch(
        &self,
        _: &MutateCapability,
        _: &items::Request,
    ) -> Result<batch::Snapshot, DispatchError> {
        panic!("unexpected batch lookup")
    }

    async fn execute_batch(
        &self,
        _: &MutateCapability,
        _: &[items::Mutation<'_>],
    ) -> Result<batch::BatchResults, DispatchError> {
        panic!("unexpected batch execution")
    }

    fn delegate_scope(
        &self,
        _: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)> {
        panic!("unexpected delegate lookup")
    }

    async fn delegate(
        &self,
        _: &MailboxPrincipal,
        _: &delegates::AuthorizedRequest<'_>,
    ) -> Result<delegate::Outcome, DispatchError> {
        panic!("unexpected delegate operation")
    }

    async fn resolve_folder<'a>(
        &'a self,
        _: &MailboxPrincipal,
        _: &FolderId,
    ) -> Result<folder::Snapshot<'a>, DispatchError> {
        panic!("unexpected folder lookup")
    }

    async fn folder(
        &self,
        _: &MailboxPrincipal,
        _: &FolderId,
        _: folder::Operation<'_>,
    ) -> Result<String, DispatchError> {
        panic!("unexpected folder operation")
    }

    async fn subscription(
        &self,
        _: &MailboxPrincipal,
        _: &str,
    ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
        panic!("unexpected subscription lookup")
    }
}

async fn check(
    service: EwsDispatchService,
    principal: Option<&MailboxPrincipal>,
    before: Binding,
    after: Binding,
    xml: &str,
    (status, fault): (StatusCode, Option<&str>),
    expected: &[Step],
) {
    let host = Host {
        principal,
        xml,
        binding: Arc::new(Mutex::new(before)),
        steps: Arc::default(),
    };
    let binding = Arc::clone(&host.binding);
    let steps = Arc::clone(&host.steps);
    let bytes = Bytes::copy_from_slice(xml.as_bytes());
    let frames = stream::once(async move {
        steps.lock().unwrap().push(Upload);
        *binding.lock().unwrap() = after;
        Ok::<_, BoxError>(Frame::data(bytes))
    });
    let request = Request::post("/EWS/Exchange.asmx")
        .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
        .header("SOAPAction", "DeleteItem")
        .body(StreamBody::new(frames).boxed())
        .unwrap();
    let ctx = RequestContext {
        identity: ClientIdentity {
            client_ip: Ipv4Addr::LOCALHOST.into(),
            proto: "https",
        },
    };
    let reply = service.handle(request, principal, &ctx, ID, &host).await;
    assert_eq!(reply.status(), status, "{xml}");
    assert_eq!(host.steps.lock().unwrap().as_slice(), expected, "{xml}");
    assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
    assert_eq!(reply.headers()["x-request-id"], ID);
    if status == StatusCode::UNAUTHORIZED {
        assert_eq!(
            reply.headers()[header::WWW_AUTHENTICATE],
            r#"Negotiate, Basic realm="mailserver", Bearer realm="mailserver""#
        );
    } else {
        assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
    }
    if !matches!(status, StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED) {
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "text/xml; charset=utf-8"
        );
    }
    let bytes = reply.into_body().collect().await.unwrap().to_bytes();
    let body = std::str::from_utf8(&bytes).unwrap();
    let code = match (status, fault) {
        (StatusCode::OK, None) => {
            let response = match expected.last() {
                Some(Read(Operation::GetItem)) => "<m:GetItemResponse>",
                Some(Send) => "<m:SendItemResponse>",
                _ => panic!("successful response without a host operation"),
            };
            assert!(body.contains(response));
            assert!(body.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
            assert!(!body.contains("<s:Fault>"));
            return;
        }
        (StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED, None) => {
            assert!(body.is_empty());
            return;
        }
        (
            StatusCode::BAD_REQUEST | StatusCode::NOT_IMPLEMENTED | StatusCode::FORBIDDEN,
            Some(code),
        ) => code,
        _ => panic!("invalid status and fault pair {status} {fault:?}"),
    };
    assert!(body.contains("<s:Fault>"));
    assert!(body.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
    assert!(!body.contains("NoError"));
}

#[tokio::test]
async fn disabled_precedes_authentication_and_neither_refusal_polls_the_body() {
    for (service, status) in [
        (EwsDispatchService::default(), StatusCode::NOT_FOUND),
        (ENABLED, StatusCode::UNAUTHORIZED),
    ] {
        check(
            service,
            None,
            Binding::default(),
            Binding::default(),
            &envelope("", GET),
            (status, None),
            &[],
        )
        .await;
    }
}

#[tokio::test]
async fn body_selects_one_read_or_decoded_send_despite_conflicting_action() {
    with_owner("ewsinner", async |p, live| {
        let get = envelope("<m:SendItem/>", GET);
        check(
            EwsDispatchService::default(),
            Some(p),
            live,
            live,
            &get,
            (StatusCode::NOT_FOUND, None),
            &[],
        )
        .await;
        for (xml, step) in [(get, Read(Operation::GetItem)), (envelope("", SEND), Send)] {
            check(
                ENABLED,
                Some(p),
                live,
                live,
                &xml,
                (StatusCode::OK, None),
                &[Authority, Scope, Upload, Authority, Scope, step],
            )
            .await;
        }
        // A valid envelope still needs a decodable SendItem before the host can act.
        let invalid = envelope(
            "",
            &SEND.replace("SaveItemToFolder='false'", "SaveItemToFolder='maybe'"),
        );
        check(
            ENABLED,
            Some(p),
            live,
            live,
            &invalid,
            SCHEMA,
            &[Authority, Scope, Upload, Authority, Scope],
        )
        .await;
    })
    .await;
}

#[tokio::test]
async fn invalid_batch_schema_stops_before_mailbox_lookup_or_execution() {
    with_owner("ewsbatch", async |p, live| {
        for operation in [
            "<m:DeleteItem DeleteType='Bad'><m:ItemIds><t:ItemId Id='a'/></m:ItemIds></m:DeleteItem>",
            "<m:UpdateItem ConflictResolution='NeverOverwrite' MessageDisposition='SendOnly'>\
             <m:ItemChanges><t:ItemChange/></m:ItemChanges></m:UpdateItem>",
            "<m:UpdateItem ConflictResolution='NeverOverwrite'><m:ItemChanges/></m:UpdateItem>",
        ] {
            check(
                ENABLED,
                Some(p),
                live,
                live,
                &envelope("", operation),
                SCHEMA,
                &[Authority, Scope, Upload, Authority, Scope],
            )
            .await;
        }
    })
    .await;
}

#[tokio::test]
async fn invalid_documents_and_identity_overrides_stop_before_the_second_lookup() {
    with_owner("ewsxml", async |p, live| {
        let valid = envelope("", GET);
        for (xml, response) in [
            (valid.replace("</m:GetItem>", "</m:FindItem>"), INVALID),
            (format!("{valid}trailing"), INVALID),
            (envelope("", &format!("{GET}{SEND}")), SCHEMA),
            (
                valid.replace("<m:GetItem>", "<m:GetItem xmlns:m='urn:foreign'>"),
                SCHEMA,
            ),
            (envelope("", ""), SCHEMA),
            (
                envelope("<t:RequestServerVersion Version='Exchange9999'/>", GET),
                (StatusCode::BAD_REQUEST, Some("ErrorInvalidServerVersion")),
            ),
            (envelope("<t:ExchangeImpersonation/>", GET), DENIED),
            (
                valid.replace("<m:GetItem>", "<m:GetItem m:TenantId='7'>"),
                DENIED,
            ),
            (
                valid.replace("Id='item-1'", "Id='item-1' mailbox_id='8'"),
                DENIED,
            ),
            (
                envelope("", "<m:Unknown/>"),
                (StatusCode::NOT_IMPLEMENTED, Some("ErrorUnsupported")),
            ),
        ] {
            check(
                ENABLED,
                Some(p),
                live,
                live,
                &xml,
                response,
                &[Authority, Scope, Upload],
            )
            .await;
        }
    })
    .await;
}

#[tokio::test]
async fn live_principal_and_directory_must_still_match_when_the_body_arrives() {
    with_owner("ewsbounds", async |p, live| {
        let xml = envelope("", SEND);
        let key = live.key.unwrap();
        let scope = live.scope.unwrap();
        let other = MailboxId::new(scope.mailbox.get() + 1).unwrap();
        let refuse = async |before, after, response, steps: &[Step]| {
            check(ENABLED, Some(p), before, after, &xml, response, steps).await;
        };
        let unauthorized = (StatusCode::UNAUTHORIZED, None);
        let initial = &[Authority, Scope];
        let rechecked = &[Authority, Scope, Upload, Authority, Scope];
        for invalid in [
            AuthorityKey {
                actor: ActorId::new(key.actor.get() + 1).unwrap(),
                ..key
            },
            AuthorityKey {
                scope: ResourceScope::Mailbox(other),
                ..key
            },
            AuthorityKey {
                generation: Generation(key.generation.0 + 1),
                ..key
            },
        ] {
            let stale = Binding {
                key: Some(invalid),
                ..live
            };
            refuse(stale, live, unauthorized, initial).await;
            refuse(live, stale, unauthorized, rechecked).await;
        }
        refuse(
            live,
            Binding::default(),
            unauthorized,
            &[Authority, Scope, Upload, Authority],
        )
        .await;
        for invalid in [
            None,
            Some(MailboxScope {
                tenant_id: 0,
                ..scope
            }),
            Some(MailboxScope {
                mailbox: other,
                ..scope
            }),
        ] {
            let bad = Binding {
                scope: invalid,
                ..live
            };
            refuse(bad, live, DENIED, initial).await;
            refuse(live, bad, DENIED, rechecked).await;
        }
        let moved = Binding {
            scope: Some(MailboxScope {
                tenant_id: scope.tenant_id + 1,
                ..scope
            }),
            ..live
        };
        refuse(live, moved, DENIED, rechecked).await;
    })
    .await;
}

#[test]
fn only_the_direct_messages_child_selects_the_inner_route() {
    for (name, operation, route) in [
        ("FindItem", Operation::FindItem, Route::Read),
        ("MoveItem", Operation::MoveItem, Route::Batch),
        ("GetDelegate", Operation::GetDelegate, Route::Delegate),
        ("UpdateFolder", Operation::UpdateFolder, Route::Folder),
        (
            "GetUserAvailabilityRequest",
            Operation::GetUserAvailability,
            Route::Oof,
        ),
        (
            "GetStreamingEvents",
            Operation::GetStreamingEvents,
            Route::Streaming,
        ),
    ] {
        let xml = envelope(
            "<m:DeleteItem/>",
            &format!("<m:{name}><m:SendItem/></m:{name}>"),
        );
        assert_eq!(wire::classify(xml.as_bytes()), Ok(operation));
        assert_eq!(operation.route(), route);
    }
}

#[test]
fn mailbox_classifier_counts_the_complete_entity_and_empty_leaf_depth() {
    let mut xml = envelope("", GET);
    xml.push_str(&" ".repeat(wire::MAX_BODY_BYTES - xml.len()));
    assert_eq!(wire::classify(xml.as_bytes()), Ok(Operation::GetItem));
    xml.push(' ');
    assert_eq!(
        wire::classify(xml.as_bytes()),
        Err(wire::Error::Soap(SoapError::TooLarge))
    );

    // Envelope, Body, operation and the empty leaf each occupy one level.
    let nested = |levels| {
        envelope(
            "",
            &format!(
                "<m:FindItem>{}<t:FieldURI/>{}</m:FindItem>",
                "<t:Restriction>".repeat(levels),
                "</t:Restriction>".repeat(levels)
            ),
        )
    };
    assert_eq!(
        wire::classify(nested(wire::MAX_DEPTH - 4).as_bytes()),
        Ok(Operation::FindItem)
    );
    assert_eq!(
        wire::classify(nested(wire::MAX_DEPTH - 3).as_bytes()),
        Err(wire::Error::Soap(SoapError::TooDeep))
    );
}

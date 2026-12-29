//! [MS-OXWSCORE] SOAP dispatch with hand-authored envelopes, conformance
//! accounts and live mailbox grants. The host records drafts and push URLs
//! without sending notifications.
#![forbid(unsafe_code)]

use std::panic::{resume_unwind, AssertUnwindSafe};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::FutureExt;
use http_body_util::{BodyExt, Full};
use hyper::{header, Request, Response, StatusCode};
use setjoin_authz::principals::{MailboxPrincipal, MutateCapability, TxFactory};
use setjoin_conformance::{fixture, harness};
use setjoin_contracts::authority::{AuthorityKey, ResourceScope};
use setjoin_contracts::ids::{ActorId, MailboxId};
use setjoin_http_adapters::{
    ews_batch_item_ops_adapter as batch, ews_delegate_ops_adapter as delegate,
    ews_dispatch::{EwsDispatchService, EwsHost, MailboxScope},
    ews_folder_perms_adapter as folder,
    ews_handler::EwsHandler,
    ews_oof_adapter::{Delivery, DispatchError, EwsRequest, SubscriptionRequest},
    ews_streaming_notify_adapter as streaming, Body, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{
    ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_create_item as item, ews_delegate_ops as delegates, ews_dispatch as wire,
    ews_folder_perms as acl, ews_oof_settings as oof,
    ews_soap::{Operation, SoapError},
    ews_sync_hierarchy as hierarchy, response,
};

const IP: &str = "192.0.2.43";
const ID: &str = "ews-dispatch";

fn envelope(operation: &str) -> String {
    format!(
        "<s:Envelope xmlns:s='http://schemas.xmlsoap.org/soap/envelope/' \
        xmlns:m='http://schemas.microsoft.com/exchange/services/2006/messages' \
        xmlns:t='http://schemas.microsoft.com/exchange/services/2006/types'>\
        <s:Body>{operation}</s:Body></s:Envelope>"
    )
}

#[derive(Debug, Eq, PartialEq)]
struct SavedDraft {
    actor: ActorId,
    mailbox: MailboxId,
    item: item::ItemId,
    subject: Option<String>,
}

struct Host {
    tx: TxFactory,
    principal: MailboxPrincipal,
    caller: delegates::Principal,
    email: String,
    vacation_enabled: bool,
    delegate_addresses: Vec<String>,
    directory: [acl::Account<'static>; 1],
    inbox: FolderId,
    account: fixture::Account,
    reads: Mutex<Vec<(Operation, Vec<u8>)>>,
    push_urls: Mutex<Vec<String>>,
    drafts: Mutex<Vec<SavedDraft>>,
    next_item_reply: Mutex<Option<Result<String, DispatchError>>>,
    batch_lookups: Mutex<usize>,
    next_update_reply: Mutex<Option<Result<batch::BatchResults, DispatchError>>>,
}

async fn with_host(label: &str, check: impl AsyncFnOnce(&Host)) {
    with_fixture(label, async |host, _| check(host).await).await;
}

async fn with_fixture(label: &str, check: impl AsyncFnOnce(&mut Host, &tokio_postgres::Client)) {
    let db = harness::Db::for_case(label).expect("requires a disposable conformance database");
    let tx = harness::request_tx(db.app_dsn(), 2).unwrap();
    let owner = db.connect().await.unwrap();
    let account = fixture::account(&owner, label).await.unwrap();
    let result = AssertUnwindSafe(async {
        let row = owner
            .query_one(
                "SELECT mb.email::text,
                        EXISTS (SELECT 1 FROM vacation_settings v
                                WHERE v.mailbox_id = mb.id AND v.enabled),
                        ARRAY(SELECT DISTINCT u.email::text FROM mailbox_delegates d
                              JOIN users u ON u.id = d.user_id WHERE d.mailbox_id = mb.id)
                 FROM mailboxes mb WHERE mb.id = $1 AND mb.user_id = $2",
                &[&account.mailbox, &account.user],
            )
            .await
            .unwrap();
        let email: String = row.get(0);
        let principal = tx
            .mint_capability_mailbox(
                ActorId::new(account.user).unwrap(),
                MailboxId::new(account.mailbox).unwrap(),
                &email,
                IP,
            )
            .await
            .unwrap();
        let caller = delegates::Principal {
            tenant_id: account.domain,
            user_id: account.user,
        };
        let mut host = Host {
            tx,
            principal,
            caller,
            email,
            vacation_enabled: row.get(1),
            delegate_addresses: row.get(2),
            directory: [acl::Account {
                principal: caller,
                sid: "S-1-5-21-1-2-3-1001",
            }],
            inbox: FolderId::Folder(account.inbox.to_string()),
            account: account.clone(),
            reads: Mutex::default(),
            push_urls: Mutex::default(),
            drafts: Mutex::default(),
            next_item_reply: Mutex::default(),
            batch_lookups: Mutex::default(),
            next_update_reply: Mutex::default(),
        };
        check(&mut host, &owner).await;
    })
    .catch_unwind()
    .await;
    fixture::remove(&owner, &account).await.unwrap();
    if let Err(error) = result {
        resume_unwind(error);
    }
}

impl Host {
    async fn grant_delegate(
        &mut self,
        db: &tokio_postgres::Client,
        actor: &Host,
        permission: &str,
    ) {
        let target = &self.account;
        let inserted = db
            .execute(
                "INSERT INTO mailbox_delegates (mailbox_id, user_id, granted_by, permission)
             VALUES ($1, $2, $3, $4)",
                &[
                    &target.mailbox,
                    &actor.account.user,
                    &target.user,
                    &permission,
                ],
            )
            .await
            .unwrap();
        assert_eq!(inserted, 1);
        self.principal = self
            .tx
            .mint_capability_mailbox(
                actor.principal.actor(),
                MailboxId::new(target.mailbox).unwrap(),
                &actor.email,
                IP,
            )
            .await
            .unwrap();
        self.caller = actor.caller;
    }

    async fn post(
        &self,
        principal: &MailboxPrincipal,
        operation: &str,
        expected: StatusCode,
    ) -> String {
        self.post_xml(principal, envelope(operation), expected)
            .await
    }

    fn request(xml: String) -> (Request<Body>, RequestContext) {
        let request = Request::post("/EWS/Exchange.asmx")
            .header(header::CONTENT_TYPE, "text/xml; charset=utf-8")
            .header(header::CONTENT_LENGTH, xml.len())
            .body(
                Full::new(Bytes::from(xml))
                    .map_err(|never| match never {})
                    .boxed(),
            )
            .unwrap();
        let ctx = RequestContext {
            identity: ClientIdentity {
                client_ip: IP.parse().unwrap(),
                proto: "https",
            },
        };
        (request, ctx)
    }

    async fn post_xml(
        &self,
        principal: &MailboxPrincipal,
        xml: String,
        expected: StatusCode,
    ) -> String {
        let (request, ctx) = Self::request(xml);
        let reply = EwsDispatchService { enabled: true }
            .handle(request, Some(principal), &ctx, ID, self)
            .await;
        assert_eq!(reply.status(), expected);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        if expected == StatusCode::UNAUTHORIZED {
            assert!(reply.headers().contains_key(header::WWW_AUTHENTICATE));
        }
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        let xml = String::from_utf8(bytes.to_vec()).unwrap();
        if expected == StatusCode::FORBIDDEN {
            assert!(xml.contains("<s:Fault>"));
            assert!(xml.contains("<e:ResponseCode>ErrorAccessDenied</e:ResponseCode>"));
        } else if matches!(
            expected,
            StatusCode::BAD_REQUEST | StatusCode::NOT_IMPLEMENTED
        ) {
            assert!(xml.contains("<s:Fault>"));
            assert!(!xml.contains("NoError"));
        } else if expected.is_client_error() {
            assert!(xml.is_empty());
        }
        xml
    }
}

impl EwsHost for Host {
    fn mailbox_scope(&self, _: &MailboxPrincipal) -> Option<MailboxScope> {
        Some(MailboxScope {
            tenant_id: self.account.domain,
            mailbox: MailboxId::new(self.account.mailbox).ok()?,
        })
    }

    async fn current_authority(&self, _: &MailboxPrincipal) -> Option<AuthorityKey> {
        // Resolve the session's mailbox independently of the submitted principal.
        let live = self
            .tx
            .mint_capability_mailbox(
                self.principal.actor(),
                self.principal.mailbox(),
                &self.principal.audit_meta().email,
                IP,
            )
            .await
            .ok()?;
        Some(AuthorityKey {
            actor: live.actor(),
            scope: ResourceScope::Mailbox(live.mailbox()),
            generation: live.generation(),
        })
    }

    async fn read(&self, p: &MailboxPrincipal, op: Operation, body: Vec<u8>) -> Response<Body> {
        assert_eq!(p, &self.principal);
        self.reads.lock().unwrap().push((op, body.clone()));
        let key = [17; 32];
        let call = match wire::dispatch(&body, p.mailbox().get(), &key) {
            Ok(call) => call,
            Err(wire::Error::Soap(SoapError::UnsupportedOperation)) => {
                return response::empty_response(StatusCode::NOT_IMPLEMENTED, "https", ID);
            }
            Err(error) => panic!("invalid read request {error:?}"),
        };
        let ids = [
            self.account.inbox.to_string(),
            self.account.label.to_string(),
        ];
        let folders = ids.each_ref().map(|id| hierarchy::Folder {
            id,
            change_key: None,
            parent_id: None,
            folder_class: "IPF.Note",
            display_name: "",
            total_count: 0,
            child_folder_count: 0,
            unread_count: 0,
        });
        let id = item::ItemId {
            id: "aXRlbTE=".into(),
            change_key: Some("v1".into()),
        };
        let xml = match op {
            Operation::FindFolder => call.encode_response(wire::Response::FindFolder {
                folders: &folders,
                total: 2,
            }),
            Operation::FindItem => call.encode_response(wire::Response::FindItem {
                items: std::slice::from_ref(&id),
                total: 1,
            }),
            Operation::GetItem => {
                let wire::Request::GetItem { item_ids } = call.request() else {
                    panic!("expected GetItem")
                };
                let [requested] = item_ids.as_slice() else {
                    panic!("legacy host expects one item per read")
                };
                let drafts = self.drafts.lock().unwrap();
                let stored = std::iter::once(&id)
                    .chain(drafts.iter().map(|draft| &draft.item))
                    .find(|item| item.id == requested.id);
                let result = match stored {
                    None => wire::GetItemResult::NotFound,
                    Some(item)
                        if requested.change_key.is_some()
                            && requested.change_key != item.change_key =>
                    {
                        wire::GetItemResult::InvalidChangeKey
                    }
                    Some(item) if item == &id => wire::GetItemResult::Found(item),
                    Some(item) => wire::GetItemResult::Message(item),
                };
                call.encode_response(wire::Response::GetItem(&[result]))
            }
            Operation::SyncFolderItems => call.encode_response(wire::Response::SyncFolderItems {
                changes: &[wire::ItemChange::Create(&id)],
                sync_state: "ZGVm",
                includes_last: true,
            }),
            Operation::ResolveNames => call.encode_response(wire::Response::ResolveNames {
                mailboxes: &[item::Mailbox {
                    name: None,
                    email_address: self.email.clone(),
                }],
                includes_last: true,
            }),
            Operation::SyncFolderHierarchy => {
                return response::empty_response(StatusCode::NOT_IMPLEMENTED, "https", ID);
            }
            _ => panic!("unexpected read {op:?}"),
        }
        .unwrap();
        response::plain_response(xml, StatusCode::OK, "https", ID)
    }

    async fn oof(
        &self,
        p: &MailboxPrincipal,
        request: EwsRequest<'_>,
    ) -> Result<String, DispatchError> {
        assert_eq!(p, &self.principal);
        if let EwsRequest::Subscription(SubscriptionRequest::Subscribe {
            delivery: Delivery::Push { callback_url, .. },
            ..
        }) = &request
        {
            self.push_urls.lock().unwrap().push(callback_url.clone());
            return Ok(envelope(
                "<m:SubscribeResponse><m:ResponseMessages>\
                 <m:SubscribeResponseMessage ResponseClass='Success'>\
                 <m:ResponseCode>NoError</m:ResponseCode><m:SubscriptionId>sub</m:SubscriptionId>\
                 </m:SubscribeResponseMessage></m:ResponseMessages></m:SubscribeResponse>",
            ));
        }
        if let EwsRequest::CreateItem(ref op) = request {
            if let Some(reply) = self.next_item_reply.lock().unwrap().take() {
                return reply;
            }
            if matches!(
                op,
                item::Request::CreateItem {
                    disposition: item::MessageDisposition::SendOnly,
                    ..
                }
            ) {
                assert!(p.require_send_as().is_ok());
                return item::encode_response(op, &[item::ItemResult::Sent])
                    .map_err(|_| DispatchError::Internal);
            }
            let item::Request::CreateItem {
                disposition: item::MessageDisposition::SaveOnly,
                saved_item_folder_id: Some(item::FolderId::Folder(folder)),
                messages,
            } = op
            else {
                panic!("expected a SaveOnly draft with an explicit destination")
            };
            let [message] = messages.as_slice() else {
                panic!("expected one draft")
            };
            let from = message.from.as_ref().expect("explicit sender");
            if p.require_mutate().is_err()
                || folder.id != self.account.label.to_string()
                || !from.email_address.eq_ignore_ascii_case(&self.email)
            {
                return Err(DispatchError::Forbidden);
            }
            let mut drafts = self.drafts.lock().unwrap();
            let saved = item::ItemId {
                id: format!("draft-{}", drafts.len() + 1),
                change_key: Some("v1".into()),
            };
            let xml = item::encode_response(op, &[item::ItemResult::Saved(&saved)])
                .map_err(|_| DispatchError::Internal)?;
            drafts.push(SavedDraft {
                actor: p.actor(),
                mailbox: p.mailbox(),
                item: saved,
                subject: message.subject.clone(),
            });
            return Ok(xml);
        }
        let EwsRequest::Oof(oof::Request::GetUserOofSettings { mailbox }) = request else {
            panic!("unexpected OOF operation")
        };
        if !mailbox.eq_ignore_ascii_case(&self.email) {
            return Err(DispatchError::Forbidden);
        }
        oof::encode_get_response(
            &oof::OofSettings {
                state: if self.vacation_enabled {
                    oof::OofState::Enabled
                } else {
                    oof::OofState::Disabled
                },
                external_audience: oof::ExternalAudience::None,
                duration: None,
                internal_reply: None,
                external_reply: None,
            },
            oof::ExternalAudience::None,
        )
        .map_err(|_| DispatchError::Internal)
    }

    fn delegate_scope(
        &self,
        p: &MailboxPrincipal,
    ) -> Option<(delegates::Principal, delegates::Mailbox<'_>)> {
        assert_eq!(p, &self.principal);
        let owner = self.directory[0];
        Some((
            self.caller,
            delegates::Mailbox {
                owner: owner.principal,
                mailbox_id: self.account.mailbox,
                admin_only: false,
                primary_smtp: &self.email,
                sid: owner.sid,
            },
        ))
    }

    async fn delegate(
        &self,
        p: &MailboxPrincipal,
        request: &delegates::AuthorizedRequest<'_>,
    ) -> Result<delegate::Outcome, DispatchError> {
        assert_eq!(p, &self.principal);
        assert_eq!(request.mailbox_id(), self.account.mailbox);
        assert!(
            matches!(request.request(), delegates::Request::GetDelegate { include_permissions: true, user_ids } if user_ids.is_empty())
        );
        Ok(delegate::Outcome::Get {
            delegates: self
                .delegate_addresses
                .iter()
                .map(|address| delegate::Delegate {
                    primary_smtp: address.clone(),
                    permissions: delegates::DelegatePermissions::default(),
                    receive_copies_of_meeting_messages: false,
                    view_private_items: false,
                })
                .collect(),
            delivery: delegates::DeliverMeetingRequests::NoForward,
        })
    }

    async fn resolve_folder<'a>(
        &'a self,
        p: &MailboxPrincipal,
        id: &FolderId,
    ) -> Result<folder::Snapshot<'a>, DispatchError> {
        assert_eq!(p, &self.principal);
        assert_eq!(id, &self.inbox);
        Ok(folder::Snapshot {
            id: &self.inbox,
            caller: self.directory[0],
            folder: acl::Folder {
                owner: self.directory[0].principal,
                mailbox_id: self.account.mailbox,
                kind: acl::FolderKind::Ordinary,
                directory: &self.directory,
            },
            current: acl::PermissionSet::Folder(&[]),
        })
    }

    async fn folder(
        &self,
        p: &MailboxPrincipal,
        id: &FolderId,
        operation: folder::Operation<'_>,
    ) -> Result<String, DispatchError> {
        assert_eq!(p, &self.principal);
        assert_eq!(id, &self.inbox);
        let folder::Operation::EffectiveRights(rights) = operation else {
            panic!("unexpected permission operation")
        };
        assert!(rights.change_permissions && rights.folder_visible);
        assert!(!rights.send_as && !rights.send_on_behalf);
        Ok(envelope(&format!(
            "<m:GetFolderResponse><m:ResponseCode>NoError</m:ResponseCode><t:EffectiveRights>\
            <t:CreateContents>{}</t:CreateContents></t:EffectiveRights></m:GetFolderResponse>",
            rights.create_items
        )))
    }

    async fn lookup_batch(
        &self,
        cap: &MutateCapability,
        request: &items::Request,
    ) -> Result<batch::Snapshot, DispatchError> {
        assert_eq!(cap.actor(), self.principal.actor());
        assert_eq!(cap.mailbox(), self.principal.mailbox());
        assert_eq!(request.mailbox_id(), cap.mailbox().get());
        assert_eq!(request.operation(), &items::Operation::UpdateItem);
        *self.batch_lookups.lock().unwrap() += 1;
        let drafts = self.drafts.lock().unwrap();
        Ok(batch::Snapshot {
            mailbox_id: request.mailbox_id(),
            legal_hold: false,
            items: drafts
                .iter()
                .filter(|d| request.item_ids().any(|id| id == d.item.id))
                .map(|d| batch::Item {
                    mailbox_id: d.mailbox.get(),
                    id: d.item.id.clone(),
                    change_key: d.item.change_key.clone().unwrap(),
                    legal_hold: false,
                })
                .collect(),
            destination: None,
        })
    }
    async fn execute_batch(
        &self,
        cap: &MutateCapability,
        actions: &[items::Mutation<'_>],
    ) -> Result<batch::BatchResults, DispatchError> {
        assert_eq!(actions.len(), 1);
        let action = &actions[0];
        assert_eq!(action.mailbox_id, cap.mailbox().get());
        assert_eq!(action.operation, &items::Operation::UpdateItem);
        assert_eq!((action.id, action.expected_change_key), ("draft-1", "v1"));
        assert_eq!(action.updates.unwrap().is_read, Some(true));
        self.next_update_reply
            .lock()
            .unwrap()
            .take()
            .expect("unexpected batch mutation")
    }
    async fn subscription(
        &self,
        _: &MailboxPrincipal,
        _: &str,
    ) -> Result<Arc<streaming::Subscription>, streaming::LookupError> {
        panic!("unexpected subscription")
    }
}

const SYNC: &str = "<m:SyncFolderItems><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
    <m:SyncFolderId><t:DistinguishedFolderId Id='inbox'/></m:SyncFolderId>\
    <m:SyncState>YWJj</m:SyncState><m:MaxChangesReturned>25</m:MaxChangesReturned></m:SyncFolderItems>";
const GET: &str = "<m:GetItem><m:ItemShape><t:BaseShape>IdOnly</t:BaseShape></m:ItemShape>\
    <m:ItemIds><t:ItemId Id='aXRlbTE='/></m:ItemIds></m:GetItem>";
const FIND: &str =
    "<m:FindFolder Traversal='Shallow'><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
    </m:FolderShape><m:ParentFolderIds><t:DistinguishedFolderId Id='msgfolderroot'/>\
    </m:ParentFolderIds></m:FindFolder>";

#[tokio::test]
async fn mailbox_lifecycle_replays_each_read_once_and_attributes_the_draft() {
    with_host("ewsread", async |host| {
        let xml = host.post(&host.principal, FIND, StatusCode::OK).await;
        assert!(xml.contains("<m:FindFolderResponse>"));
        for id in [host.account.inbox, host.account.label] {
            assert!(xml.contains(&format!(r#"<t:FolderId Id="{id}"/>"#)));
        }
        let sync = host.post(&host.principal, SYNC, StatusCode::OK).await;
        assert!(sync.contains("<m:SyncState>ZGVm</m:SyncState>"));
        assert!(sync.contains(r#"<t:Create><t:Item><t:ItemId Id="aXRlbTE=" ChangeKey="v1"/>"#));
        let get = host.post(&host.principal, GET, StatusCode::OK).await;
        assert!(get.contains(r#"<m:Items><t:Item><t:ItemId Id="aXRlbTE=" ChangeKey="v1"/>"#));
        // The fixture lacks hierarchy sync. A host refusal must still yield a SOAP fault.
        let hierarchy = "<m:SyncFolderHierarchy><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
            </m:FolderShape></m:SyncFolderHierarchy>";
        let fault = host
            .post(&host.principal, hierarchy, StatusCode::NOT_IMPLEMENTED)
            .await;
        assert!(fault.contains("<e:ResponseCode>ErrorUnsupported</e:ResponseCode>"));
        assert_eq!(
            *host.reads.lock().unwrap(),
            [
                (Operation::FindFolder, envelope(FIND).into_bytes()),
                (Operation::SyncFolderItems, envelope(SYNC).into_bytes()),
                (Operation::GetItem, envelope(GET).into_bytes()),
                (
                    Operation::SyncFolderHierarchy,
                    envelope(hierarchy).into_bytes()
                ),
            ]
        );
        let draft = create_draft(host.account.label, &host.email);
        let xml = host.post(&host.principal, &draft, StatusCode::OK).await;
        assert!(xml.contains(r#"<m:CreateItemResponseMessage ResponseClass="Success">"#));
        assert!(xml.contains(r#"<t:ItemId Id="draft-1" ChangeKey="v1"/>"#));
        assert_eq!(
            *host.drafts.lock().unwrap(),
            [SavedDraft {
                actor: host.principal.actor(),
                mailbox: host.principal.mailbox(),
                item: item::ItemId {
                    id: "draft-1".into(),
                    change_key: Some("v1".into()),
                },
                subject: Some("Trip & notes".into()),
            }]
        );
    })
    .await;
}

// The legacy host receives one IdOnly envelope per position. Reuse the
// CreateItem receipts verbatim, including the versions issued by this host.
#[tokio::test]
async fn saved_drafts_round_trip_through_legacy_get_item() {
    fn receipt(xml: &str) -> &str {
        let (_, message) = xml
            .split_once("<m:ResponseCode>NoError</m:ResponseCode><m:Items><t:Message>")
            .unwrap();
        message.split_once("</t:Message>").unwrap().0
    }

    with_host("ewsdraftread", async |host| {
        let principal = &host.principal;
        // An older draft has an opaque ID and key with XML metacharacters.
        host.drafts.lock().unwrap().push(SavedDraft {
            actor: principal.actor(),
            mailbox: principal.mailbox(),
            item: item::ItemId {
                id: "旧稿&1".into(),
                change_key: Some("版<2>".into()),
            },
            subject: Some("旧稿".into()),
        });
        let draft = create_draft(host.account.label, &host.email);
        let titled = draft.replace("Trip &amp; notes", "行程 &amp; Cafe&#x301; &#x1F4DD;");
        let blank = draft.replace("<t:Subject>Trip &amp; notes</t:Subject>", "");
        let first = host.post(principal, &titled, StatusCode::OK).await;
        let second = host.post(principal, &blank, StatusCode::OK).await;
        assert_eq!(
            receipt(&first),
            r#"<t:ItemId Id="draft-2" ChangeKey="v1"/>"#
        );
        assert_eq!(
            receipt(&second),
            r#"<t:ItemId Id="draft-3" ChangeKey="v1"/>"#
        );

        let ids = [
            receipt(&second),
            "<t:ItemId Id='旧稿&#38;1' ChangeKey='版&lt;2&gt;'/>",
            "<t:ItemId Id='draft-2' ChangeKey='v0'/>",
            "<t:ItemId Id='aXRlbTE='/>",
            "<t:ItemId Id='missing'/>",
            receipt(&first),
            "<t:ItemId Id='draft-3'/>",
        ];
        let get = |items: &str| GET.replace("<t:ItemId Id='aXRlbTE='/>", items);
        let request = get(&ids.concat());
        let xml = host.post(principal, &request, StatusCode::OK).await;
        assert!(!xml.contains("<t:Subject>"));
        let message = |id: &str| format!("<m:Items><t:Message>{id}</t:Message></m:Items>");
        let first_item = message(receipt(&first));
        let second_item = message(receipt(&second));
        let legacy = message(r#"<t:ItemId Id="旧稿&amp;1" ChangeKey="版&lt;2&gt;"/>"#);
        let inbox =
            r#"<m:Items><t:Item><t:ItemId Id="aXRlbTE=" ChangeKey="v1"/></t:Item></m:Items>"#;
        let mut messages = xml.split("<m:GetItemResponseMessage ").skip(1);
        for (class, code, payload) in [
            ("Success", "NoError", second_item.as_str()),
            ("Success", "NoError", legacy.as_str()),
            ("Error", "ErrorInvalidChangeKey", ""),
            ("Success", "NoError", inbox),
            ("Error", "ErrorItemNotFound", ""),
            ("Success", "NoError", first_item.as_str()),
            ("Success", "NoError", second_item.as_str()),
        ] {
            let expected = format!(
                "ResponseClass=\"{class}\"><m:ResponseCode>{code}</m:ResponseCode>\
                 {payload}</m:GetItemResponseMessage>"
            );
            assert!(messages.next().unwrap().starts_with(&expected));
        }
        assert!(messages.next().is_none());
        assert_eq!(host.post(principal, &request, StatusCode::OK).await, xml);
        let expected: Vec<_> = ids
            .iter()
            .chain(&ids)
            .map(|id| (Operation::GetItem, envelope(&get(id)).into_bytes()))
            .collect();
        assert_eq!(*host.reads.lock().unwrap(), expected);
        let drafts = host.drafts.lock().unwrap();
        assert_eq!(drafts.len(), 3);
        assert_eq!(drafts[1].subject.as_deref(), Some("行程 & Cafe\u{301} 📝"));
        assert_eq!(drafts[2].subject, None);
    })
    .await;
}

fn get_oof(email: &str) -> String {
    format!(
        "<m:GetUserOofSettingsRequest><t:Mailbox><t:Address>{email}</t:Address>\
        </t:Mailbox></m:GetUserOofSettingsRequest>"
    )
}

#[tokio::test]
async fn find_pages_and_resolve_entries_are_bounded_before_host_reads() {
    with_host("ewsreadlimits", async |host| {
        let page = |kind: &str, parent: &str, count: u32| {
            format!(
                "<m:Find{kind} Traversal='Shallow'><m:{kind}Shape><t:BaseShape>IdOnly</t:BaseShape>\
                 </m:{kind}Shape><m:IndexedPage{kind}View MaxEntriesReturned='{count}' \
                 BasePoint='Beginning' Offset='0'/><m:ParentFolderIds>\
                 <t:DistinguishedFolderId Id='{parent}'/></m:ParentFolderIds></m:Find{kind}>"
            )
        };
        let resolve = |raw: &str| {
            format!("<m:ResolveNames><m:UnresolvedEntry>{raw}</m:UnresolvedEntry></m:ResolveNames>")
        };
        let full = format!("{}&#x41;!", "漢".repeat(83));
        assert_eq!(full.len(), 256);
        for invalid in [
            page("Item", "inbox", 101),
            page("Folder", "msgfolderroot", 101),
            resolve(&format!("{full}x")),
            resolve("\u{a0}\u{3000}"),
            resolve("&#160;&#x3000;"),
            resolve(" \u{2003}&#x3000;\t&#160;"),
        ] {
            let fault = host
                .post(&host.principal, &invalid, StatusCode::BAD_REQUEST)
                .await;
            assert!(fault.contains("<e:ResponseCode>ErrorSchemaValidation</e:ResponseCode>"));
        }
        assert!(host.reads.lock().unwrap().is_empty());
        let item = page("Item", "inbox", 100);
        let folder = page("Folder", "msgfolderroot", 100);
        let name = resolve(&full);
        let result = host.post(&host.principal, &item, StatusCode::OK).await;
        assert!(result.contains(r#"<t:ItemId Id="aXRlbTE=" ChangeKey="v1"/>"#));
        let result = host.post(&host.principal, &folder, StatusCode::OK).await;
        assert!(result.contains(&format!(r#"<t:FolderId Id="{}"/>"#, host.account.inbox)));
        let result = host.post(&host.principal, &name, StatusCode::OK).await;
        assert!(result.contains(&format!("<t:EmailAddress>{}</t:EmailAddress>", host.email)));
        assert_eq!(
            *host.reads.lock().unwrap(),
            [
                (Operation::FindItem, envelope(&item).into_bytes()),
                (Operation::FindFolder, envelope(&folder).into_bytes()),
                (Operation::ResolveNames, envelope(&name).into_bytes()),
            ]
        );
    })
    .await;
}

#[tokio::test]
async fn only_valid_decoded_push_urls_reach_the_host() {
    with_host("ewspushurl", async |host| {
        let push = |url: &str| {
            format!(
                "<m:Subscribe><m:PushSubscriptionRequest SubscribeToAllFolders='true'>\
                 <t:EventTypes><t:EventType>NewMailEvent</t:EventType></t:EventTypes>\
                 <t:StatusFrequency>5</t:StatusFrequency><t:URL>{url}</t:URL>\
                 </m:PushSubscriptionRequest></m:Subscribe>"
            )
        };
        let prefix = "https://notify.example.org/events?a=1&b=2&c=3&d=&amp;";
        let tail = "x".repeat(2048 - prefix.len());
        let full =
            format!("https://notify.example.org/events?a=1&amp;b=2&#38;c=3&#x26;d=&amp;amp;{tail}");
        for invalid in [
            push(&format!("{full}&#120;")),
            push("https://example.org/&#10;"),
            push("https://user&#64;example.org/"),
            push("https://example.org/?a=1&amp; &#98;=2"),
            push(&full).replace("t:URL", "m:URL"),
        ] {
            let fault = host
                .post(&host.principal, &invalid, StatusCode::BAD_REQUEST)
                .await;
            assert!(fault.contains("<e:ResponseCode>ErrorInvalidRequest</e:ResponseCode>"));
        }
        assert!(host.push_urls.lock().unwrap().is_empty());
        let result = host
            .post(&host.principal, &push(&full), StatusCode::OK)
            .await;
        assert!(result.contains("<m:SubscriptionId>sub</m:SubscriptionId>"));
        assert_eq!(*host.push_urls.lock().unwrap(), [format!("{prefix}{tail}")]);
    })
    .await;
}

#[tokio::test]
async fn optional_oof_headers_do_not_change_the_operation_or_mailbox() {
    with_host("ewsoofheader", async |host| {
        let header = "<s:Header><t:RequestServerVersion Version='Exchange2016'/>\
            <t:MailboxCulture>en-US</t:MailboxCulture></s:Header><s:Body>";
        let request = |body: &str| envelope(body).replace("<s:Body>", header);
        let get = get_oof(&host.email);
        let result = host
            .post_xml(&host.principal, request(&get), StatusCode::OK)
            .await;
        assert!(result.contains("<t:OofState>Disabled</t:OofState>"));
        for (invalid, status, code) in [
            (
                request("<m:Unsupported/>"),
                StatusCode::NOT_IMPLEMENTED,
                "ErrorUnsupported",
            ),
            (
                request(&get.replace("m:GetUserOofSettingsRequest", "t:GetUserOofSettingsRequest")),
                StatusCode::BAD_REQUEST,
                "ErrorSchemaValidation",
            ),
            (
                request(&get.replace("t:Mailbox", "m:Mailbox")),
                StatusCode::BAD_REQUEST,
                "ErrorInvalidRequest",
            ),
            (
                request(&get).replace("</s:Header>", "<t:ExchangeImpersonation/></s:Header>"),
                StatusCode::FORBIDDEN,
                "ErrorAccessDenied",
            ),
        ] {
            let fault = host.post_xml(&host.principal, invalid, status).await;
            assert!(fault.contains(&format!("<e:ResponseCode>{code}</e:ResponseCode>")));
        }
    })
    .await;
}

fn get_delegate(email: &str) -> String {
    format!("<m:GetDelegate IncludePermissions='true'><m:Mailbox><t:EmailAddress>{email}</t:EmailAddress>\
        </m:Mailbox></m:GetDelegate>")
}

fn create_draft(folder: i64, from: &str) -> String {
    format!(
        "<m:CreateItem MessageDisposition='SaveOnly'>\
        <m:SavedItemFolderId><t:FolderId Id='{folder}'/></m:SavedItemFolderId>\
        <m:Items><t:Message><t:Subject>Trip &amp; notes</t:Subject>\
        <t:From><t:Mailbox><t:EmailAddress>{from}</t:EmailAddress></t:Mailbox></t:From>\
        </t:Message></m:Items></m:CreateItem>"
    )
}

fn assert_write_fault(xml: &str) {
    assert_eq!(xml.matches("<s:Fault>").count(), 1);
    assert!(xml.contains("<e:ResponseCode>ErrorInternalServerError</e:ResponseCode>"));
    for forbidden in ["NoError", "ResponseMessage", "ItemId", "ChangeKey"] {
        assert!(!xml.contains(forbidden));
    }
}

#[tokio::test]
async fn incomplete_draft_receipts_and_unsupported_sends_never_publish_success() {
    with_host("ewsitemfault", async |host| {
        let principal = &host.principal;
        let draft = create_draft(host.account.label, &host.email);
        let saved = host.post(principal, &draft, StatusCode::OK).await;
        let id = r#"<t:ItemId Id="draft-1" ChangeKey="v1"/>"#;
        assert!(saved.contains(id));
        let send =
            format!("<m:SendItem SaveItemToFolder='true'><m:ItemIds>{id}</m:ItemIds></m:SendItem>");
        let direct = |mode| {
            format!(
                "<m:CreateItem MessageDisposition='{mode}'><m:Items><t:Message>\
                 <t:ToRecipients><t:Mailbox><t:EmailAddress>recipient@example.test</t:EmailAddress>\
                 </t:Mailbox></t:ToRecipients></t:Message></m:Items></m:CreateItem>"
            )
        };
        for operation in [
            direct("SendOnly"),
            direct("SendAndSaveCopy"),
            send.clone(),
            send.replace("v1", "stale"),
            send.replace(r#" ChangeKey="v1""#, ""),
        ] {
            *host.next_item_reply.lock().unwrap() = Some(Err(DispatchError::Unavailable));
            let xml = host
                .post(principal, &operation, StatusCode::SERVICE_UNAVAILABLE)
                .await;
            assert_write_fault(&xml);
            assert!(host.next_item_reply.lock().unwrap().is_none());
        }
        for (operation, reply) in [
            (draft.clone(), saved.replace(r#" ChangeKey="v1""#, "")),
            (draft, saved.replace(id, "")),
            (direct("SendOnly"), saved.clone()),
            (direct("SendAndSaveCopy"), saved),
        ] {
            *host.next_item_reply.lock().unwrap() = Some(Ok(reply));
            let xml = host
                .post(principal, &operation, StatusCode::INTERNAL_SERVER_ERROR)
                .await;
            assert_write_fault(&xml);
            assert!(host.next_item_reply.lock().unwrap().is_none());
        }
        assert_eq!(*host.batch_lookups.lock().unwrap(), 0);
        let drafts = host.drafts.lock().unwrap();
        assert_eq!(drafts.len(), 1);
        assert_eq!(drafts[0].item.change_key.as_deref(), Some("v1"));
    })
    .await;
}

#[tokio::test]
async fn update_item_checks_keys_before_execution_and_withholds_rolled_back_results() {
    with_host("ewsupdatefault", async |host| {
        let principal = &host.principal;
        let draft = create_draft(host.account.label, &host.email);
        let saved = host.post(principal, &draft, StatusCode::OK).await;
        let id = r#"<t:ItemId Id="draft-1" ChangeKey="v1"/>"#;
        assert!(saved.contains(id));
        let change = format!(
            "<t:ItemChange>{id}<t:Updates><t:SetItemField>\
             <t:FieldURI FieldURI='message:IsRead'/><t:Message><t:IsRead>true</t:IsRead>\
             </t:Message></t:SetItemField></t:Updates></t:ItemChange>"
        );
        let update = |changes: &str| {
            format!(
                "<m:UpdateItem ConflictResolution='NeverOverwrite' MessageDisposition='SaveOnly'>\
                 <m:ItemChanges>{changes}</m:ItemChanges></m:UpdateItem>"
            )
        };
        for invalid in [
            update(&change).replace("SaveOnly", "SendOnly"),
            update(&change).replace("SaveOnly", "SendAndSaveCopy"),
            update(&change).replace("NeverOverwrite", "AlwaysOverwrite"),
        ] {
            let xml = host
                .post(principal, &invalid, StatusCode::BAD_REQUEST)
                .await;
            assert!(xml.contains("<e:ResponseCode>ErrorSchemaValidation</e:ResponseCode>"));
        }
        host.post(
            principal,
            &update(&change.repeat(101)),
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
        assert_eq!(*host.batch_lookups.lock().unwrap(), 0);

        let stale = change.replace("v1", "v0");
        let missing = change.replace(r#" ChangeKey="v1""#, "");
        let refused = update(&format!("{stale}{missing}"));
        let xml = host.post(principal, &refused, StatusCode::OK).await;
        let codes: Vec<_> = xml
            .split("<m:ResponseCode>")
            .skip(1)
            .map(|field| field.split_once("</m:ResponseCode>").unwrap().0)
            .collect();
        assert_eq!(
            codes,
            [
                "ErrorInvalidChangeKey",
                "ErrorChangeKeyRequiredForWriteOperations"
            ]
        );
        assert_eq!(*host.batch_lookups.lock().unwrap(), 1);

        // Only one patch is eligible. An aborted write must suppress even
        // the already planned errors, and must not trigger an implicit retry.
        let mixed = update(&format!("{stale}{}", change.repeat(99)));
        *host.next_update_reply.lock().unwrap() = Some(Err(DispatchError::Unavailable));
        let fault = host
            .post(principal, &mixed, StatusCode::SERVICE_UNAVAILABLE)
            .await;
        assert_write_fault(&fault);
        assert!(host.next_update_reply.lock().unwrap().is_none());
        let get = GET.replace("<t:ItemId Id='aXRlbTE='/>", id);
        let read = host.post(principal, &get, StatusCode::OK).await;
        assert!(read.contains(id));

        // A concurrent writer can invalidate a key after the snapshot.
        *host.next_update_reply.lock().unwrap() =
            Some(Ok(batch::BatchResults::Updated(vec![Err(
                items::ItemError::InvalidChangeKey,
            )])));
        let late = host.post(principal, &update(&change), StatusCode::OK).await;
        assert!(host.next_update_reply.lock().unwrap().is_none());
        assert_eq!(*host.batch_lookups.lock().unwrap(), 3);
        assert!(late.contains("<m:ResponseCode>ErrorInvalidChangeKey</m:ResponseCode>"));
        assert!(!late.contains("NoError") && !late.contains("ItemId"));
    })
    .await;
}

#[tokio::test]
async fn owner_settings_and_delegate_requests_reach_the_typed_adapters() {
    with_host("ewssettings", async |host| {
        let xml = host
            .post(&host.principal, &get_oof(&host.email), StatusCode::OK)
            .await;
        assert!(xml.contains("<m:GetUserOofSettingsResponse"));
        assert!(xml.contains("<t:OofState>Disabled</t:OofState>"));
        let xml = host
            .post(&host.principal, &get_delegate(&host.email), StatusCode::OK)
            .await;
        assert!(xml.contains("<m:GetDelegateResponse "));
        assert!(!xml.contains("<m:DelegateUser>"));
        assert!(xml.contains("<m:DeliverMeetingRequests>NoForward</m:DeliverMeetingRequests>"));
    })
    .await;
}

#[tokio::test]
async fn folder_adapter_evaluates_owner_permissions_without_delegated_send() {
    with_fixture("ewsrights", async |host, _| {
        let get = format!(
            "<m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
            <t:AdditionalProperties><t:FieldURI FieldURI='folder:EffectiveRights'/>\
            </t:AdditionalProperties></m:FolderShape><m:FolderIds><t:FolderId Id='{}'/>\
            </m:FolderIds></m:GetFolder>",
            host.account.inbox
        );
        let xml = host.post(&host.principal, &get, StatusCode::OK).await;
        assert!(xml.contains("<t:CreateContents>true</t:CreateContents>"));

        host.directory[0].principal.tenant_id = if host.account.domain == 1 { 2 } else { 1 };
        host.post(&host.principal, &get, StatusCode::FORBIDDEN)
            .await;
    })
    .await;
}

#[tokio::test]
async fn rejects_another_mailbox_in_the_session_or_soap_target() {
    with_host("ewsowner", async |owner| {
        with_host("ewsother", async |other| {
            let draft = create_draft(owner.account.label, &owner.email);
            let settings = get_oof(&owner.email);
            for operation in [FIND, SYNC, GET, &draft, &settings] {
                owner
                    .post(&other.principal, operation, StatusCode::UNAUTHORIZED)
                    .await;
            }
            assert!(owner.reads.lock().unwrap().is_empty());
            for foreign in [
                create_draft(other.account.label, &owner.email),
                create_draft(owner.account.label, &other.email),
            ] {
                owner
                    .post(&owner.principal, &foreign, StatusCode::FORBIDDEN)
                    .await;
            }
            assert!(owner.drafts.lock().unwrap().is_empty());
            owner
                .post(
                    &owner.principal,
                    &get_delegate(&other.email),
                    StatusCode::FORBIDDEN,
                )
                .await;
            owner
                .post(
                    &owner.principal,
                    &get_oof(&other.email),
                    StatusCode::FORBIDDEN,
                )
                .await;
        })
        .await;
    })
    .await;
}

#[tokio::test]
async fn send_as_without_read_can_submit_but_cannot_read_or_save_through_either_gateway() {
    with_fixture("ewssendtarget", async |host, db| {
        with_host("ewssender", async |sender| {
            host.grant_delegate(db, sender, "send_as").await;
            let principal = &host.principal;
            assert_eq!(principal.actor(), sender.principal.actor());
            assert_eq!(principal.mailbox().get(), host.account.mailbox);
            assert!(principal.require_send_as().is_ok());
            assert!(principal.require_read().is_err());
            assert!(principal.require_mutate().is_err());
            let send = "<m:CreateItem MessageDisposition='SendOnly'><m:Items><t:Message>\
                <t:ToRecipients><t:Mailbox><t:EmailAddress>recipient@example.test</t:EmailAddress>\
                </t:Mailbox></t:ToRecipients></t:Message></m:Items></m:CreateItem>";
            let draft = create_draft(host.account.label, &host.email);
            for (operation, expected) in [
                (send, StatusCode::OK),
                (GET, StatusCode::FORBIDDEN),
                (draft.as_str(), StatusCode::FORBIDDEN),
            ] {
                let result = host.post(principal, operation, expected).await;
                if expected == StatusCode::OK {
                    assert!(result.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
                }
                let (request, ctx) = Host::request(envelope(operation));
                let reply = EwsHandler { enabled: true }
                    .handle(
                        request,
                        Some(principal),
                        &ctx,
                        ID,
                        |p, op, body| async move {
                            assert_eq!(p, principal);
                            assert_eq!(op, Operation::CreateItem);
                            assert_eq!(body, envelope(send).as_bytes());
                            let request = item::decode_request(&body).unwrap();
                            let xml =
                                item::encode_response(&request, &[item::ItemResult::Sent]).unwrap();
                            response::plain_response(xml, StatusCode::OK, "https", ID)
                        },
                    )
                    .await;
                assert_eq!(reply.status(), expected);
                assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
                assert_eq!(
                    reply.into_body().collect().await.unwrap().to_bytes(),
                    result
                );
            }
            assert!(host.reads.lock().unwrap().is_empty());
            assert!(host.drafts.lock().unwrap().is_empty());
        })
        .await;
    })
    .await;
}

#[tokio::test]
async fn read_delegate_keeps_actor_and_target_distinct_until_revocation() {
    with_fixture("ewstarget", async |host, db| {
        with_host("ewsreader", async |reader| {
            let owner = host.principal.clone();
            let actor = reader.principal.actor();
            let mailbox = owner.mailbox();
            host.grant_delegate(db, reader, "read").await;
            assert_eq!(host.principal.actor(), actor);
            assert_eq!(host.principal.mailbox(), mailbox);
            assert!(host.principal.require_owner().is_err());

            // Neither the same mailbox under its owner nor the same actor
            // in their personal mailbox identifies this delegated session.
            for wrong in [&owner, &reader.principal] {
                host.post(wrong, FIND, StatusCode::UNAUTHORIZED).await;
            }
            let xml = host.post(&host.principal, FIND, StatusCode::OK).await;
            assert!(xml.contains(&format!(r#"<t:FolderId Id="{}"/>"#, host.account.inbox)));
            host.post(
                &host.principal,
                &get_delegate(&host.email),
                StatusCode::FORBIDDEN,
            )
            .await;
            let draft = create_draft(host.account.label, &host.email);
            host.post(&host.principal, &draft, StatusCode::FORBIDDEN)
                .await;
            assert!(host.drafts.lock().unwrap().is_empty());
            host.post(
                &host.principal,
                &get_oof(&reader.email),
                StatusCode::FORBIDDEN,
            )
            .await;

            assert_eq!(
                db.execute(
                    "DELETE FROM mailbox_delegates WHERE mailbox_id = $1 AND user_id = $2
                     AND granted_by = $3 AND permission = 'read'",
                    &[&mailbox.get(), &actor.get(), &owner.actor().get()],
                )
                .await
                .unwrap(),
                1
            );
            host.post(&host.principal, FIND, StatusCode::UNAUTHORIZED)
                .await;
            // A fresh calendar-only grant resolves the same actor and mailbox
            // but cannot reach any of the generic mail read callbacks.
            host.grant_delegate(db, reader, "manage_calendar").await;
            for operation in [FIND, SYNC, GET] {
                host.post(&host.principal, operation, StatusCode::FORBIDDEN)
                    .await;
            }
            assert_eq!(
                *host.reads.lock().unwrap(),
                [(Operation::FindFolder, envelope(FIND).into_bytes())]
            );
        })
        .await;
    })
    .await;
}

//! Exercise public SOAP dispatch with conformance accounts and live mailbox grants.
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
    ews_dispatch::{EwsDispatchService, EwsHost},
    ews_folder_perms_adapter as folder,
    ews_oof_adapter::{DispatchError, EwsRequest},
    ews_streaming_notify_adapter as streaming, Body, ClientIdentity, RequestContext,
};
use setjoin_http_wire::{
    ews_batch_item_ops as items,
    ews_conversation::FolderId,
    ews_delegate_ops as delegates, ews_dispatch as wire, ews_folder_perms as acl,
    ews_oof_settings as oof,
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

struct Host {
    tx: TxFactory,
    principal: MailboxPrincipal,
    email: String,
    vacation_enabled: bool,
    delegate_addresses: Vec<String>,
    directory: [acl::Account<'static>; 1],
    inbox: FolderId,
    account: fixture::Account,
    reads: Mutex<Vec<(Operation, Vec<u8>)>>,
}

async fn with_host(label: &str, check: impl AsyncFnOnce(&Host)) {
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
        check(&Host {
            tx,
            principal,
            email,
            vacation_enabled: row.get(1),
            delegate_addresses: row.get(2),
            directory: [acl::Account {
                principal: acl::Principal {
                    tenant_id: account.domain,
                    user_id: account.user,
                },
                sid: "S-1-5-21-1-2-3-1001",
            }],
            inbox: FolderId::Folder(account.inbox.to_string()),
            account: account.clone(),
            reads: Mutex::default(),
        })
        .await;
    })
    .catch_unwind()
    .await;
    fixture::remove(&owner, &account).await.unwrap();
    if let Err(error) = result {
        resume_unwind(error);
    }
}

impl Host {
    async fn post(
        &self,
        principal: &MailboxPrincipal,
        operation: &str,
        expected: StatusCode,
    ) -> String {
        let xml = envelope(operation);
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
        let reply = EwsDispatchService { enabled: true }
            .handle(request, Some(principal), &ctx, ID, self)
            .await;
        assert_eq!(reply.status(), expected);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        if expected == StatusCode::UNAUTHORIZED {
            assert!(reply.headers().contains_key(header::WWW_AUTHENTICATE));
        }
        let bytes = reply.into_body().collect().await.unwrap().to_bytes();
        if expected.is_client_error() {
            assert!(bytes.is_empty());
        }
        String::from_utf8(bytes.to_vec()).unwrap()
    }
}

impl EwsHost for Host {
    async fn current_authority(&self, _: &MailboxPrincipal) -> Option<AuthorityKey> {
        // Resolve the session's mailbox independently of the submitted principal.
        let live = self
            .tx
            .mint_capability_mailbox(
                self.principal.actor(),
                self.principal.mailbox(),
                &self.email,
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
        let xml = call
            .encode_response(wire::Response::FindFolder {
                folders: &folders,
                total: 2,
            })
            .unwrap();
        response::plain_response(xml, StatusCode::OK, "https", ID)
    }

    async fn oof(
        &self,
        p: &MailboxPrincipal,
        request: EwsRequest<'_>,
    ) -> Result<String, DispatchError> {
        assert_eq!(p, &self.principal);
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
            owner.principal,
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
            "<m:GetFolderResponse><t:EffectiveRights>\
            <t:CreateContents>{}</t:CreateContents></t:EffectiveRights></m:GetFolderResponse>",
            rights.create_items
        )))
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
    ) -> Result<batch::Outcomes, DispatchError> {
        panic!("unexpected batch mutation")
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
const FIND: &str =
    "<m:FindFolder Traversal='Shallow'><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
    </m:FolderShape><m:ParentFolderIds><t:DistinguishedFolderId Id='msgfolderroot'/>\
    </m:ParentFolderIds></m:FindFolder>";

#[tokio::test]
async fn read_operations_replay_the_complete_original_envelope_once() {
    with_host("ewsread", async |host| {
        // Dispatch admits SyncFolderItems even though the field codec has no implementation.
        host.post(&host.principal, SYNC, StatusCode::NOT_IMPLEMENTED)
            .await;
        let xml = host.post(&host.principal, FIND, StatusCode::OK).await;
        assert!(xml.contains("<m:FindFolderResponse>"));
        for id in [host.account.inbox, host.account.label] {
            assert!(xml.contains(&format!(r#"<t:FolderId Id="{id}"/>"#)));
        }
        assert_eq!(
            *host.reads.lock().unwrap(),
            [
                (Operation::SyncFolderItems, envelope(SYNC).into_bytes()),
                (Operation::FindFolder, envelope(FIND).into_bytes()),
            ]
        );
    })
    .await;
}

fn get_oof(email: &str) -> String {
    format!(
        "<m:GetUserOofSettingsRequest><t:Mailbox><t:Address>{email}</t:Address>\
        </t:Mailbox></m:GetUserOofSettingsRequest>"
    )
}

fn get_delegate(email: &str) -> String {
    format!("<m:GetDelegate IncludePermissions='true'><m:Mailbox><t:EmailAddress>{email}</t:EmailAddress>\
        </m:Mailbox></m:GetDelegate>")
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
    with_host("ewsrights", async |host| {
        let get = format!(
            "<m:GetFolder><m:FolderShape><t:BaseShape>IdOnly</t:BaseShape>\
            <t:AdditionalProperties><t:FieldURI FieldURI='folder:EffectiveRights'/>\
            </t:AdditionalProperties></m:FolderShape><m:FolderIds><t:FolderId Id='{}'/>\
            </m:FolderIds></m:GetFolder>",
            host.account.inbox
        );
        let xml = host.post(&host.principal, &get, StatusCode::OK).await;
        assert!(xml.contains("<t:CreateContents>true</t:CreateContents>"));
    })
    .await;
}

#[tokio::test]
async fn rejects_another_mailbox_in_the_session_or_soap_target() {
    with_host("ewsowner", async |owner| {
        with_host("ewsother", async |other| {
            owner
                .post(&other.principal, FIND, StatusCode::UNAUTHORIZED)
                .await;
            assert!(owner.reads.lock().unwrap().is_empty());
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

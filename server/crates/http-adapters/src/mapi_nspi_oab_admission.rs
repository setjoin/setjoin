//! Pure admission for EX13-07/09/10. The host resolves all scopes, retains the
//! transport binding and refreshes it before use and delivery. Discard retained
//! handles on revocation. Decisions grant no persistent authority.
#![forbid(unsafe_code)]

use crate::{mapi_dispatch as mapi, oab_manifest_adapter::Publication};
use setjoin_authz::principals::{MailboxAuthority, MailboxPrincipal};
use setjoin_contracts::ids::{ActorId, Generation, MailboxId};
use setjoin_directory_sync::proxy_addresses::{LegacyExchangeDnResolver, Recipient, Resolution};
use setjoin_http_wire::{
    ews_create_item::Mailbox,
    ews_dispatch as ews,
    mapi_ics_sync_state::{Delta, Error as SyncError, SyncScope, SyncState, WatermarkError},
    mapi_nspi::{self as nspi, DirectoryPrincipal},
    mapi_rop::MAX_ROPS,
    oab_binpatch::{Error as BookError, Scope},
    oab_manifest_verifier::{verify_manifest, CachedBook, Error as ManifestError, Plan},
};
use std::time::SystemTime;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Denied,
    ResetRequired,
    InvalidWatermark,
    InvalidPublication,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct StoreScope {
    pub tenant_id: i64,
    pub company_id: i64,
    pub mailbox: MailboxId,
}

/// Snapshot of a verified transport. Never derive membership from a request.
#[derive(Clone, PartialEq, Eq)]
pub struct Binding {
    store: StoreScope,
    session_id: [u8; 16],
    abp_id: i64,
    actor: ActorId,
    generation: Generation,
    impersonator: Option<ActorId>,
    grant: Option<String>,
    authority: MailboxAuthority,
}

impl Binding {
    pub fn new(
        principal: &MailboxPrincipal,
        store: StoreScope,
        session_id: [u8; 16],
        abp_id: i64,
    ) -> Result<Self, Error> {
        if principal.mailbox() != store.mailbox {
            return Err(Error::Denied);
        }
        let binding = Self {
            store,
            session_id,
            abp_id,
            actor: principal.actor(),
            generation: principal.generation(),
            impersonator: principal.impersonator(),
            grant: principal.agent_grant_id().map(str::to_owned),
            authority: principal.authority().clone(),
        };
        binding.validate()?;
        Ok(binding)
    }

    fn validate(&self) -> Result<(), Error> {
        if self.store.tenant_id <= 0
            || self.store.company_id <= 0
            || self.abp_id <= 0
            || self.session_id == [0; 16]
            || self.generation == Generation(0)
            || self.grant.as_ref().is_some_and(|id| id.trim().is_empty())
            // A submit grant can bind the draft and submission operations
            // without granting a store, ICS or directory read.
            || !(self.authority.can_read() || self.authority.can_submit())
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}

pub struct Admission<'a> {
    pub bound: &'a Binding,
    /// Independently resolved for this operation. None on revocation or lookup failure.
    pub live: Option<&'a Binding>,
}

/// One live GAL read for this mailbox. Supply all visible recipients with
/// their current proxy lists, excluding hidden objects and removed aliases.
/// Never reuse a Bind-time snapshot or select the tenant from an IMCEAEX host.
pub struct LegacyDirectory<'a> {
    pub store: StoreScope,
    pub grant: DirectoryPrincipal,
    pub visible: &'a [Recipient<'a>],
}

#[derive(Clone, Copy)]
pub enum StoreAccess {
    Read,
    CreateMessage,
    Mutate,
    Submit,
}

/// The durable key includes fields absent from the ICS2 bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Stream {
    pub store: StoreScope,
    pub actor: ActorId,
    pub folder_id: u64,
    pub configuration_id: u64,
}

#[derive(Clone, Copy)]
pub struct Watermark<'a> {
    pub stream: Stream,
    pub state: &'a SyncState,
}

pub enum Nspi<'a> {
    Available,
    Denied,
    Unavailable(&'a OabFallback<'a>),
}

pub struct OabFallback<'a> {
    pub owner: StoreScope,
    pub grant: DirectoryPrincipal,
    pub publication: &'a Publication,
    pub xml: &'a [u8],
    pub cache: Option<OabCache<'a>>,
    pub now: SystemTime,
    /// Exclusive deadline for the authenticated suffix. None if unavailable.
    pub diffs_until: Option<SystemTime>,
}

#[derive(Clone, Copy)]
pub struct OabCache<'a> {
    pub owner: StoreScope,
    pub book: CachedBook<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectoryPlan {
    Nspi,
    Current,
    Incremental,
    Full,
}

impl Admission<'_> {
    /// The store still resolves object ownership and enforces the operation's
    /// capability in the owning transaction.
    pub fn admit_store(&self, target: StoreScope, access: StoreAccess) -> Result<(), Error> {
        let live = self.live.ok_or(Error::Denied)?;
        if live != self.bound || live.store != target {
            return Err(Error::Denied);
        }
        let allowed = match access {
            StoreAccess::Read => live.authority.can_read(),
            StoreAccess::CreateMessage => live.authority.can_collaborate(),
            StoreAccess::Mutate => live.authority.can_mutate(),
            StoreAccess::Submit => live.authority.can_submit(),
        };
        allowed.then_some(()).ok_or(Error::Denied)
    }

    /// Preview one download from the independent floor to the host's authorized
    /// page. An unchanged final page needs no delivery or checkpoint write.
    pub fn admit_ics(
        &self,
        floor: Watermark<'_>,
        checkpoint: &[u8],
        page: Watermark<'_>,
        more: bool,
    ) -> Result<Option<Delta>, Error> {
        let stream = page.stream;
        self.admit_store(stream.store, StoreAccess::Read)?;
        if floor.stream != stream
            || stream.actor != self.bound.actor
            || stream.folder_id == 0
            || stream.configuration_id == 0
        {
            return Err(Error::Denied);
        }
        let scope = SyncScope {
            tenant_id: stream.store.tenant_id,
            mailbox_id: stream.store.mailbox.get(),
            folder_id: stream.folder_id,
        };
        let state = SyncState::restore(scope, checkpoint, floor.state).map_err(sync_error)?;
        if !more && &state == page.state {
            return Ok(None);
        }
        state
            .download_delta_to(page.state, MAX_ROPS)
            .map(Some)
            .map_err(sync_error)
    }

    /// The target identifies the authorized directory or publication for this
    /// mailbox. NSPI denial never authorizes a switch to the offline book.
    pub fn admit_directory(
        &self,
        target: StoreScope,
        grant: DirectoryPrincipal,
        nspi: Nspi<'_>,
    ) -> Result<DirectoryPlan, Error> {
        let scope = self.check_directory(target, grant)?;
        match nspi {
            Nspi::Available => Ok(DirectoryPlan::Nspi),
            Nspi::Denied => Err(Error::Denied),
            Nspi::Unavailable(book) => book.plan(target, scope),
        }
    }

    fn check_directory(
        &self,
        target: StoreScope,
        grant: DirectoryPrincipal,
    ) -> Result<Scope, Error> {
        self.admit_store(target, StoreAccess::Read)?;
        let scope = Scope {
            tenant_id: target.tenant_id,
            abp_id: self.bound.abp_id,
        };
        if grant.scope() != Some(scope) {
            return Err(Error::Denied);
        }
        Ok(scope)
    }

    fn legacy_resolver<'a>(
        &self,
        directory: &LegacyDirectory<'a>,
    ) -> Result<LegacyExchangeDnResolver<'a>, Error> {
        self.check_directory(directory.store, directory.grant)?;
        LegacyExchangeDnResolver::from_snapshot(directory.visible).map_err(|_| Error::Denied)
    }

    /// EwsHost::read for directory DNs only. A disputed DN cannot supply
    /// a reply mailbox, even if just one claimant has a primary address.
    pub fn resolve_ews_dn(
        &self,
        directory: &LegacyDirectory<'_>,
        call: &ews::Dispatch<'_, '_>,
    ) -> Result<String, Error> {
        let ews::Request::ResolveNames {
            unresolved_entry,
            search_scope:
                ews::SearchScope::ActiveDirectory | ews::SearchScope::ActiveDirectoryContacts,
        } = call.request()
        else {
            return Err(Error::Denied);
        };
        if call.mailbox_id() != directory.store.mailbox.get() {
            return Err(Error::Denied);
        }
        let resolver = self.legacy_resolver(directory)?;
        let result = resolver.reply_address_for_x500(directory.store.tenant_id, unresolved_entry);
        let mailbox = match result {
            Ok(Resolution::Resolved(address)) => Some(Mailbox {
                name: None,
                email_address: address.to_owned(),
            }),
            Ok(Resolution::Ambiguous | Resolution::NotFound) | Err(_) => None,
        };
        call.encode_response(ews::Response::ResolveNames {
            mailboxes: mailbox.as_slice(),
            includes_last: true,
        })
        .map_err(|_| Error::Denied)
    }

    /// Project PidTagSmtpAddress for a bound NSPI ResolveNames. Keep the
    /// directory's original segment and compare it with the transport.
    /// The wire encoder emits rows only for unique hits.
    pub fn resolve_nspi_names<'s>(
        &self,
        directory: &LegacyDirectory<'_>,
        abp_segment: &'s str,
        scope: mapi::Scope<'_>,
        request: &nspi::Request,
    ) -> Result<mapi::Reply<'s>, Error> {
        let nspi::Request::ResolveNames {
            reserved: 0,
            state: None,
            columns: Some(columns),
            names,
        } = request
        else {
            return Err(Error::Denied);
        };
        let tenant_id = directory.store.tenant_id;
        let context = nspi::SessionContext::new(tenant_id, abp_segment, self.bound.session_id)
            .map_err(|_| Error::Denied)?
            .with_principal(directory.grant);
        if scope.context != context
            || scope.abp_id != self.bound.abp_id
            || columns.as_slice() != [0x39fe_001f]
            || names.len() > nspi::MAX_NAMES
        {
            return Err(Error::Denied);
        }
        let resolver = self.legacy_resolver(directory)?;
        let mut groups = Vec::with_capacity(names.len());
        for name in names {
            let mut group = Vec::new();
            if let Ok(matches) = resolver.directory_candidates(tenant_id, name) {
                let ambiguous = matches.len() > 1;
                for address in matches {
                    let value = match address {
                        Some(address) => nspi::Value::Unicode(address.to_owned()),
                        None if ambiguous => nspi::Value::Absent,
                        None => continue,
                    };
                    group.push(nspi::DirectoryEntry {
                        abp_id: scope.abp_id,
                        hidden_from_gal: false,
                        row: nspi::Row {
                            tenant_id,
                            abp_segment,
                            values: vec![value],
                        },
                    });
                }
            }
            groups.push(group);
        }
        Ok(mapi::Reply::DirectoryResolveNames {
            columns: columns.clone(),
            groups,
            code_page: 1252,
        })
    }
}

fn sync_error(error: SyncError) -> Error {
    match error {
        SyncError::InvalidWatermark(WatermarkError::WrongScope) => Error::Denied,
        SyncError::ResetRequired => Error::ResetRequired,
        _ => Error::InvalidWatermark,
    }
}

impl OabFallback<'_> {
    fn plan(&self, target: StoreScope, scope: Scope) -> Result<DirectoryPlan, Error> {
        if self.owner != target
            || self.grant.scope() != Some(scope)
            || self.publication.scope != scope
            || self
                .cache
                .is_some_and(|cache| cache.owner != target || cache.book.scope != scope)
        {
            return Err(Error::Denied);
        }
        self.publication
            .authenticate(self.xml, self.grant)
            .map_err(|_| Error::InvalidPublication)?;
        let manifest =
            verify_manifest(self.xml, scope, self.grant).map_err(|_| Error::InvalidPublication)?;
        // Check OAL identity and rollback even when the suffix has expired.
        match manifest.plan(self.grant, self.cache.map(|cache| cache.book)) {
            Ok(Plan::Current) => Ok(DirectoryPlan::Current),
            Ok(Plan::Incremental(_)) if self.diffs_until.is_some_and(|end| self.now < end) => {
                Ok(DirectoryPlan::Incremental)
            }
            Ok(Plan::Full(_) | Plan::Incremental(_)) | Err(ManifestError::FallbackToFullOab) => {
                Ok(DirectoryPlan::Full)
            }
            Err(ManifestError::InvalidManifest(BookError::WrongScope)) => Err(Error::Denied),
            Err(_) => Err(Error::InvalidPublication),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ews_handler::tests::sample;
    use setjoin_authz::principals::DelegatePermission;
    use setjoin_directory_sync::proxy_addresses::ProxyAddresses;
    use setjoin_http_wire::{
        ews_soap, mapi_http::Frame, mapi_ics_sync_state::CounterRange, oab_binpatch::Revision,
    };
    use sha2::{Digest, Sha256};
    use std::time::{Duration, UNIX_EPOCH};

    const POLICY: Scope = Scope {
        tenant_id: 3,
        abp_id: 5,
    };
    const ACTIVE: DirectoryPrincipal = DirectoryPrincipal::Active(POLICY);

    fn binding() -> Binding {
        Binding {
            store: StoreScope {
                tenant_id: POLICY.tenant_id,
                company_id: 7,
                mailbox: MailboxId::new(11).unwrap(),
            },
            session_id: [1; 16],
            abp_id: POLICY.abp_id,
            actor: ActorId::new(13).unwrap(),
            generation: Generation(17),
            impersonator: None,
            grant: None,
            authority: MailboxAuthority::Owner,
        }
    }

    fn active(bound: &Binding) -> Admission<'_> {
        Admission {
            bound,
            live: Some(bound),
        }
    }

    fn foreign(store: StoreScope) -> [StoreScope; 3] {
        [
            StoreScope {
                tenant_id: 4,
                ..store
            },
            StoreScope {
                company_id: 8,
                ..store
            },
            StoreScope {
                mailbox: MailboxId::new(12).unwrap(),
                ..store
            },
        ]
    }

    const CURRENT: &str = "/o=New/cn=Ada";
    const OLD: &str = "/o=Old/cn=Ada +_West";
    const ENCAPSULATED: &str = "IMCEAEX-_o=Old_cn=Ada+20+2B+5FWest@route.test";
    const DISPUTED: &str = "/o=Old/cn=Shared";
    const PRIMARY: &str = "Current@example.test";

    fn recipients(revoked: bool) -> [Recipient<'static>; 3] {
        let mut proxies = vec![
            "SMTP:Current@example.test",
            "smtp:previous@example.test",
            "X500:/o=New/cn=Ada",
            "X500:/o=Old/cn=Shared",
        ];
        if !revoked {
            proxies.push("X500:/o=Old/cn=Ada +_West");
        }
        [
            Recipient {
                tenant_id: POLICY.tenant_id,
                recipient_id: 41,
                legacy_exchange_dn: Some(CURRENT),
                proxy_addresses: ProxyAddresses::parse(&proxies).unwrap(),
            },
            Recipient {
                tenant_id: POLICY.tenant_id,
                recipient_id: 42,
                legacy_exchange_dn: Some(DISPUTED),
                proxy_addresses: ProxyAddresses::parse(&["smtp:alias@example.test"]).unwrap(),
            },
            Recipient {
                tenant_id: 4,
                recipient_id: 41,
                legacy_exchange_dn: Some(OLD),
                proxy_addresses: ProxyAddresses::parse(&["SMTP:foreign@example.test"]).unwrap(),
            },
        ]
    }

    #[test]
    fn legacy_dn_ews_roundtrip_requires_one_live_primary() {
        let bound = binding();
        for revoked in [false, true] {
            let rows = recipients(revoked);
            let directory = LegacyDirectory {
                store: bound.store,
                grant: ACTIVE,
                visible: &rows,
            };
            for (name, resolved) in [
                (CURRENT, true),
                (OLD, !revoked),
                ("x500:/O=OLD/CN=ADA +_WEST", !revoked),
                (ENCAPSULATED, !revoked),
                (
                    "smtp:IMCEAEX-_o=Old_cn=Ada+20+2B+5FWest@route.test",
                    !revoked,
                ),
                (DISPUTED, false),
                ("/o=Old/cn=Unknown", false),
                ("IMCEAEX-_o=New_cn=+41da@route.test", false),
                ("previous@example.test", false),
            ] {
                let xml = sample("ResolveNames").replace("Alice", name);
                let call = ews::dispatch(xml.as_bytes(), 11, &[7; 32]).unwrap();
                let reply = active(&bound).resolve_ews_dn(&directory, &call).unwrap();
                ews_soap::validate_response(reply.as_bytes(), ews::Operation::ResolveNames)
                    .unwrap();
                if resolved {
                    assert!(reply.contains("<m:ResponseCode>NoError</m:ResponseCode>"));
                    assert_eq!(reply.matches("<t:Resolution>").count(), 1);
                    assert!(reply.contains(&format!("<t:EmailAddress>{PRIMARY}</t:EmailAddress>")));
                    assert!(reply.contains("<t:RoutingType>SMTP</t:RoutingType>"));
                } else {
                    assert!(reply.contains("ErrorNameResolutionNoResults"));
                    assert!(!reply.contains("<m:ResolutionSet"));
                    assert!(!reply.contains("<t:EmailAddress>"));
                    assert!(!reply.contains("NoError"));
                }
            }
        }
    }

    fn frame<T>(body: T) -> Frame<'static, T> {
        Frame {
            body,
            auxiliary: vec![],
        }
    }

    fn nspi_scope() -> mapi::Scope<'static> {
        mapi::Scope {
            context: nspi::SessionContext::new(POLICY.tenant_id, "staff", [1; 16])
                .unwrap()
                .with_principal(ACTIVE),
            abp_id: POLICY.abp_id,
        }
    }

    fn resolve_request() -> nspi::Request {
        nspi::Request::ResolveNames {
            reserved: 0,
            state: None,
            columns: Some(vec![0x39fe_001f]),
            names: [
                OLD,
                "/o=Old/cn=Unknown",
                DISPUTED,
                ENCAPSULATED,
                "x500:/O=OLD/CN=ADA +_WEST",
                "IMCEAEX-_o=New_cn=+41da@route.test",
                CURRENT,
            ]
            .into_iter()
            .map(str::to_owned)
            .collect(),
        }
    }

    #[test]
    fn legacy_dn_nspi_roundtrip_rechecks_aliases_after_bind() {
        use nspi::RequestType::{Bind, ResolveNames};
        let bound = binding();
        let scope = nspi_scope();
        let ctx = scope.context;
        let mut client = nspi::SessionHandle::new(ctx);
        let mut server = nspi::SessionHandle::new(ctx);
        let bind = frame(nspi::Request::Bind {
            flags: 0,
            state: None,
        });
        let bytes = client.encode_request(ctx, &bind).unwrap();
        assert_eq!(server.parse_request(ctx, Bind, &bytes).unwrap(), bind);
        let success = frame(nspi::Response::Bind {
            error_code: 0,
            server_guid: [9; 16],
        });
        let bytes = server.encode_response(ctx, &success).unwrap();
        assert_eq!(client.parse_response(ctx, &bytes).unwrap(), success);

        for (revoked, ids, count) in [
            (false, vec![2, 0, 1, 2, 2, 0, 2], 4),
            (true, vec![0, 0, 1, 0, 0, 0, 2], 1),
        ] {
            let rows = recipients(revoked);
            let directory = LegacyDirectory {
                store: bound.store,
                grant: ACTIVE,
                visible: &rows,
            };
            let request = frame(resolve_request());
            let bytes = client.encode_request(ctx, &request).unwrap();
            let parsed = server.parse_request(ctx, ResolveNames, &bytes).unwrap();
            assert_eq!(parsed, request);
            let mapi::Reply::DirectoryResolveNames {
                columns,
                groups,
                code_page,
            } = active(&bound)
                .resolve_nspi_names(&directory, "staff", scope, &parsed.body)
                .unwrap()
            else {
                panic!("expected scoped ResolveNames groups");
            };
            let bytes = server
                .encode_resolve_names(ctx, columns, groups, code_page)
                .unwrap();
            let expected = (0..count)
                .map(|_| nspi::Row {
                    tenant_id: POLICY.tenant_id,
                    abp_segment: "staff",
                    values: vec![nspi::Value::Unicode(PRIMARY.into())],
                })
                .collect();
            assert_eq!(
                client.parse_response(ctx, &bytes).unwrap().body,
                nspi::Response::ResolveNames {
                    error_code: 0,
                    code_page: 1252,
                    minimal_ids: Some(ids),
                    rows: Some(nspi::RowSet {
                        columns: vec![0x39fe_001f],
                        rows: expected,
                    }),
                }
            );
        }
    }

    #[test]
    fn legacy_dn_rejects_lost_authority_before_projection() {
        let bound = binding();
        let xml = sample("ResolveNames").replace("Alice", OLD);
        let call = ews::dispatch(xml.as_bytes(), 11, &[7; 32]).unwrap();
        let rows = recipients(false);
        let request = resolve_request();
        let denied = |admission: Admission<'_>, store, grant| {
            let directory = LegacyDirectory {
                store,
                grant,
                visible: &rows,
            };
            assert_eq!(
                admission.resolve_ews_dn(&directory, &call),
                Err(Error::Denied)
            );
            assert!(matches!(
                admission.resolve_nspi_names(&directory, "staff", nspi_scope(), &request),
                Err(Error::Denied)
            ));
        };
        let revoked = Admission {
            bound: &bound,
            live: None,
        };
        denied(revoked, bound.store, ACTIVE);
        denied(active(&bound), bound.store, DirectoryPrincipal::Revoked);
        for store in foreign(bound.store) {
            denied(active(&bound), store, ACTIVE);
        }
        let directory = LegacyDirectory {
            store: bound.store,
            grant: ACTIVE,
            visible: &rows,
        };
        let other = ews::dispatch(xml.as_bytes(), 12, &[7; 32]).unwrap();
        assert_eq!(
            active(&bound).resolve_ews_dn(&directory, &other),
            Err(Error::Denied)
        );
        assert!(matches!(
            active(&bound).resolve_nspi_names(&directory, "other", nspi_scope(), &request),
            Err(Error::Denied)
        ));
    }

    #[test]
    fn invalid_bindings_fail_closed() {
        let store = binding().store;
        assert_eq!(binding().validate(), Ok(()));
        for invalid in [
            Binding {
                store: StoreScope {
                    tenant_id: -1,
                    ..store
                },
                ..binding()
            },
            Binding {
                store: StoreScope {
                    company_id: 0,
                    ..store
                },
                ..binding()
            },
            Binding {
                abp_id: 0,
                ..binding()
            },
            Binding {
                session_id: [0; 16],
                ..binding()
            },
            Binding {
                generation: Generation(0),
                ..binding()
            },
            Binding {
                grant: Some(" ".into()),
                ..binding()
            },
            Binding {
                authority: MailboxAuthority::Delegated(Default::default()),
                ..binding()
            },
        ] {
            assert_eq!(invalid.validate(), Err(Error::Denied));
        }
    }

    #[test]
    fn revocation_and_any_change_in_binding_deny_before_processing() {
        let bound = binding();
        let mut changed = vec![
            Binding {
                session_id: [2; 16],
                ..binding()
            },
            Binding {
                abp_id: 6,
                ..binding()
            },
            Binding {
                actor: ActorId::new(14).unwrap(),
                ..binding()
            },
            Binding {
                generation: Generation(18),
                ..binding()
            },
            Binding {
                impersonator: Some(bound.actor),
                ..binding()
            },
            Binding {
                grant: Some("limited".into()),
                ..binding()
            },
            Binding {
                authority: MailboxAuthority::Delegated([DelegatePermission::Read].into()),
                ..binding()
            },
        ];
        changed.extend(foreign(bound.store).map(|store| Binding { store, ..binding() }));
        let state = snapshot(&[], &[], &[]);
        let floor = watermark(&state);
        for live in std::iter::once(None).chain(changed.iter().map(Some)) {
            let admission = Admission {
                bound: &bound,
                live,
            };
            assert_eq!(
                admission.admit_store(bound.store, StoreAccess::Read),
                Err(Error::Denied)
            );
            assert_eq!(
                admission.admit_ics(floor, &[], floor, false),
                Err(Error::Denied)
            );
            assert_eq!(
                admission.admit_directory(bound.store, ACTIVE, Nspi::Available),
                Err(Error::Denied)
            );
        }
    }

    #[test]
    fn store_rights_distinguish_drafts_edits_and_submission() {
        use DelegatePermission::{FullAccess, Read, SendAs, SendOnBehalf};
        use StoreAccess::{CreateMessage, Mutate, Submit};
        for (permission, read, create, mutate, submit) in [
            (Read, true, false, false, false),
            (FullAccess, true, true, true, false),
            (SendAs, false, true, false, true),
            (SendOnBehalf, false, true, false, true),
        ] {
            let bound = Binding {
                authority: MailboxAuthority::Delegated([permission].into()),
                ..binding()
            };
            assert_eq!(bound.validate(), Ok(()));
            let check = |access| active(&bound).admit_store(bound.store, access).is_ok();
            assert_eq!(check(StoreAccess::Read), read);
            assert_eq!(check(CreateMessage), create);
            assert_eq!(check(Mutate), mutate);
            assert_eq!(check(Submit), submit);
            if !read {
                let admission = active(&bound);
                let state = snapshot(&[], &[], &[]);
                let floor = watermark(&state);
                assert_eq!(
                    admission.admit_ics(floor, &state.checkpoint().unwrap(), floor, false),
                    Err(Error::Denied)
                );
                assert_eq!(
                    admission.admit_directory(bound.store, ACTIVE, Nspi::Available),
                    Err(Error::Denied)
                );
                assert_eq!(
                    admission.admit_directory(
                        bound.store,
                        ACTIVE,
                        Nspi::Unavailable(&fallback(&publication()))
                    ),
                    Err(Error::Denied)
                );
                for target in foreign(bound.store) {
                    assert_eq!(admission.admit_store(target, Submit), Err(Error::Denied));
                }
            }
        }
        let bound = binding();
        for access in [StoreAccess::Read, CreateMessage, Mutate, Submit] {
            assert_eq!(active(&bound).admit_store(bound.store, access), Ok(()));
            for target in foreign(bound.store) {
                assert_eq!(
                    active(&bound).admit_store(target, access),
                    Err(Error::Denied)
                );
            }
        }
    }

    const FOLDER: SyncScope = SyncScope {
        tenant_id: 3,
        mailbox_id: 11,
        folder_id: 19,
    };

    fn range(first: u64, last: u64) -> CounterRange {
        CounterRange {
            replica: [1; 16],
            first,
            last,
        }
    }

    fn snapshot(cns: &[CounterRange], ids: &[CounterRange], retired: &[CounterRange]) -> SyncState {
        SyncState::new(FOLDER, cns, ids, retired).unwrap()
    }

    fn watermark(state: &SyncState) -> Watermark<'_> {
        let bound = binding();
        Watermark {
            stream: Stream {
                store: bound.store,
                actor: bound.actor,
                folder_id: FOLDER.folder_id,
                configuration_id: 23,
            },
            state,
        }
    }

    #[test]
    fn checkpoint_cannot_select_a_different_stream_or_folder() {
        let bound = binding();
        let admission = active(&bound);
        let state = snapshot(&[], &[], &[]);
        let bytes = state.checkpoint().unwrap();
        let floor = watermark(&state);
        let stream = floor.stream;
        for other in [
            Stream {
                configuration_id: 24,
                ..stream
            },
            Stream {
                actor: ActorId::new(14).unwrap(),
                ..stream
            },
            Stream {
                folder_id: 20,
                ..stream
            },
        ] {
            let page = Watermark {
                stream: other,
                ..floor
            };
            assert_eq!(
                admission.admit_ics(floor, &bytes, page, false),
                Err(Error::Denied)
            );
        }
        let invalid_streams = [
            Stream {
                configuration_id: 0,
                ..stream
            },
            Stream {
                folder_id: 0,
                ..stream
            },
            Stream {
                actor: ActorId::new(14).unwrap(),
                ..stream
            },
        ];
        let foreign_streams = foreign(stream.store).map(|store| Stream { store, ..stream });
        for invalid in invalid_streams.into_iter().chain(foreign_streams) {
            let other = Watermark {
                stream: invalid,
                ..floor
            };
            assert_eq!(
                admission.admit_ics(other, &bytes, other, false),
                Err(Error::Denied)
            );
        }
        let other = SyncState::new(
            SyncScope {
                folder_id: 20,
                ..FOLDER
            },
            &[],
            &[],
            &[],
        )
        .unwrap();
        assert_eq!(
            admission.admit_ics(floor, &other.checkpoint().unwrap(), floor, false),
            Err(Error::Denied)
        );
        assert_eq!(
            admission.admit_ics(floor, &bytes, watermark(&other), false),
            Err(Error::Denied)
        );
    }

    #[test]
    fn sparse_progress_and_retirements_require_the_exact_floor() {
        let bound = binding();
        let admission = active(&bound);
        let saved = snapshot(&[range(1, 1), range(3, 3)], &[range(7, 7)], &[]);
        let next = snapshot(&[range(1, 3)], &[], &[range(7, 7)]);
        let bytes = saved.checkpoint().unwrap();
        let floor = watermark(&saved);
        let page = watermark(&next);
        let delta = admission
            .admit_ics(floor, &bytes, page, true)
            .unwrap()
            .unwrap();
        assert_eq!(delta.unseen_changes.ranges(), &[range(2, 2)]);
        assert_eq!(delta.removed_ids.ranges(), &[range(7, 7)]);
        assert_eq!(admission.admit_ics(floor, &bytes, floor, false), Ok(None));
        assert_eq!(
            admission.admit_ics(floor, &bytes, floor, true),
            Err(Error::InvalidWatermark)
        );
        assert_eq!(
            admission.admit_ics(floor, &[], page, false),
            Err(Error::ResetRequired)
        );
        for wrong in [snapshot(&[], &[], &[]), next.clone()] {
            assert_eq!(
                admission.admit_ics(floor, &wrong.checkpoint().unwrap(), page, false),
                Err(Error::InvalidWatermark)
            );
        }
        for bad in [
            snapshot(&[range(1, 2)], &[range(7, 7)], &[]),
            snapshot(&[range(1, 3)], &[], &[]),
        ] {
            assert_eq!(
                admission.admit_ics(floor, &bytes, watermark(&bad), false),
                Err(Error::InvalidWatermark)
            );
        }
        assert_eq!(saved.checkpoint().unwrap(), bytes);
    }

    #[test]
    fn ics_preview_counts_read_and_unread_changes_alongside_content() {
        // #1557 and the independent review of r2-02-01. A newer read revision
        // can advance alone. Membership still needs a new change number.
        let bound = binding();
        let admission = active(&bound);
        let preview = |saved: &SyncState, bytes: &[u8], page: &SyncState| {
            admission.admit_ics(watermark(saved), bytes, watermark(page), false)
        };
        let page = |cn, last_id, revision, last_read| {
            snapshot(&[range(1, cn)], &[range(1, last_id)], &[])
                .with_read_state(revision, &[range(2, last_read)])
                .unwrap()
        };
        let saved = snapshot(&[range(1, 1)], &[range(1, 2)], &[])
            .with_read_state(7, &[range(1, 1)])
            .unwrap();
        let bytes = saved.checkpoint().unwrap();
        let read_only = page(1, 2, 8, 2);
        let flags = preview(&saved, &bytes, &read_only).unwrap().unwrap();
        assert_eq!(flags.read_ids.ranges(), &[range(2, 2)]);
        assert_eq!(flags.unread_ids.ranges(), &[range(1, 1)]);
        assert!(flags.unseen_changes.ranges().is_empty());
        assert!(flags.added_ids.ranges().is_empty());
        assert!(flags.removed_ids.ranges().is_empty());
        assert!(flags.deleted_ids.ranges().is_empty());

        let mixed = page(2, 3, 8, 2);
        let delta = preview(&saved, &bytes, &mixed).unwrap().unwrap();
        assert_eq!(delta.unseen_changes.ranges(), &[range(2, 2)]);
        assert_eq!(delta.added_ids.ranges(), &[range(3, 3)]);
        assert_eq!(delta.read_ids.ranges(), &[range(2, 2)]);
        assert_eq!(delta.unread_ids.ranges(), &[range(1, 1)]);
        assert!(delta.removed_ids.ranges().is_empty());
        assert!(delta.deleted_ids.ranges().is_empty());
        for bad in [page(2, 3, 7, 2), page(2, 3, 6, 2), page(1, 3, 8, 2)] {
            assert_eq!(preview(&saved, &bytes, &bad), Err(Error::InvalidWatermark));
        }
        assert_eq!(saved.checkpoint().unwrap(), bytes);
        assert_eq!(preview(&saved, &bytes, &read_only), Ok(Some(flags)));

        // 254 reads, one unread and one added message fill the 256-ID page.
        let saved = snapshot(&[range(1, 1)], &[range(1, 256)], &[])
            .with_read_state(7, &[range(1, 1)])
            .unwrap();
        let bytes = saved.checkpoint().unwrap();
        let full = page(2, 257, 8, 255);
        let delta = preview(&saved, &bytes, &full).unwrap().unwrap();
        assert_eq!(delta.read_ids.ranges(), &[range(2, 255)]);
        assert_eq!(delta.unread_ids.ranges(), &[range(1, 1)]);
        assert_eq!(delta.added_ids.ranges(), &[range(257, 257)]);
        assert_eq!(
            preview(&saved, &bytes, &page(2, 257, 8, 256)),
            Err(Error::InvalidWatermark)
        );
        assert_eq!(saved.checkpoint().unwrap(), bytes);
        assert_eq!(preview(&saved, &bytes, &full), Ok(Some(delta)));
    }

    #[test]
    fn compressed_ranges_cannot_bypass_page_limits() {
        let bound = binding();
        let saved = snapshot(&[], &[], &[]);
        let bytes = saved.checkpoint().unwrap();
        let limit = MAX_ROPS as u64;
        for (changes, ids, allowed) in [
            (limit, limit, true),
            (limit + 1, 1, false),
            (1, limit + 1, false),
        ] {
            let page = snapshot(&[range(1, changes)], &[range(1, ids)], &[]);
            let result =
                active(&bound).admit_ics(watermark(&saved), &bytes, watermark(&page), false);
            assert_eq!(result.is_ok(), allowed);
        }
    }

    const XML: &[u8] = br#"<OAB><OAL id="staff" dn="/o=Staff" name="Staff">
        <Full seq="3" ver="32" size="100" uncompressedsize="16"
            SHA="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">full.lzx</Full>
        <Diff seq="3" ver="32" size="48" uncompressedsize="16"
            SHA="bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb">3.binpatch</Diff>
        </OAL></OAB>"#;

    fn publication() -> Publication {
        Publication {
            scope: POLICY,
            sha256: Sha256::digest(XML).into(),
        }
    }

    fn fallback(publication: &Publication) -> OabFallback<'_> {
        let owner = binding().store;
        OabFallback {
            owner,
            grant: ACTIVE,
            publication,
            xml: XML,
            cache: Some(OabCache {
                owner,
                book: CachedBook {
                    scope: POLICY,
                    oal_id: "staff",
                    revision: Revision {
                        seq: 2,
                        size: 16,
                        crc: 1,
                    },
                    bytes: &[1; 16],
                },
            }),
            now: UNIX_EPOCH,
            diffs_until: Some(UNIX_EPOCH + Duration::from_secs(1)),
        }
    }

    fn offline(book: &OabFallback<'_>) -> Result<DirectoryPlan, Error> {
        let bound = binding();
        active(&bound).admit_directory(bound.store, ACTIVE, Nspi::Unavailable(book))
    }

    #[test]
    fn only_unavailability_with_both_grants_allows_fallback() {
        let bound = binding();
        let admission = active(&bound);
        let published = publication();
        let book = fallback(&published);
        let check = |grant, status| admission.admit_directory(bound.store, grant, status);
        assert_eq!(check(ACTIVE, Nspi::Available), Ok(DirectoryPlan::Nspi));
        assert_eq!(check(ACTIVE, Nspi::Denied), Err(Error::Denied));
        for denied in [
            DirectoryPrincipal::Disabled,
            DirectoryPrincipal::Revoked,
            DirectoryPrincipal::Active(Scope {
                tenant_id: 4,
                ..POLICY
            }),
            DirectoryPrincipal::Active(Scope {
                abp_id: 6,
                ..POLICY
            }),
        ] {
            assert_eq!(check(denied, Nspi::Available), Err(Error::Denied));
            assert_eq!(check(denied, Nspi::Unavailable(&book)), Err(Error::Denied));
            assert_eq!(
                offline(&OabFallback {
                    grant: denied,
                    ..book
                }),
                Err(Error::Denied)
            );
        }
    }

    #[test]
    fn publication_and_cache_ownership_are_independent_of_the_online_target() {
        let bound = binding();
        let published = publication();
        let mut book = fallback(&published);
        let cache = book.cache.unwrap();
        for owner in foreign(bound.store) {
            assert_eq!(
                active(&bound).admit_directory(owner, ACTIVE, Nspi::Available),
                Err(Error::Denied)
            );
            assert_eq!(offline(&OabFallback { owner, ..book }), Err(Error::Denied));
            book.cache = Some(OabCache { owner, ..cache });
            assert_eq!(offline(&book), Err(Error::Denied));
            book.cache = Some(cache);
        }
        let other = Scope {
            abp_id: 6,
            ..POLICY
        };
        let wrong = Publication {
            scope: other,
            ..publication()
        };
        assert_eq!(offline(&fallback(&wrong)), Err(Error::Denied));
        book.cache.as_mut().unwrap().book.scope = other;
        assert_eq!(offline(&book), Err(Error::Denied));
    }

    #[test]
    fn expired_or_missing_suffix_uses_full_but_keeps_a_current_cache() {
        let published = publication();
        let mut book = fallback(&published);
        book.cache.as_mut().unwrap().book.revision.seq = 1;
        assert_eq!(offline(&book), Ok(DirectoryPlan::Full));
        book.cache.as_mut().unwrap().book.revision.seq = 2;
        assert_eq!(offline(&book), Ok(DirectoryPlan::Incremental));
        book.now = book.diffs_until.unwrap();
        assert_eq!(offline(&book), Ok(DirectoryPlan::Full));
        book.diffs_until = None;
        assert_eq!(offline(&book), Ok(DirectoryPlan::Full));
        book.cache.as_mut().unwrap().book.revision.seq = 3;
        assert_eq!(offline(&book), Ok(DirectoryPlan::Current));
        book.cache = None;
        assert_eq!(offline(&book), Ok(DirectoryPlan::Full));
    }

    #[test]
    fn expired_diffs_never_mask_rollback_wrong_list_or_bad_manifest() {
        let published = publication();
        let mut book = fallback(&published);
        book.diffs_until = None;
        for seq in [0, 4] {
            book.cache.as_mut().unwrap().book.revision.seq = seq;
            assert_eq!(offline(&book), Err(Error::InvalidPublication));
        }
        book.cache.as_mut().unwrap().book.oal_id = "other";
        assert_eq!(offline(&book), Err(Error::Denied));
        book.cache = None;
        let invalid_xml = b"<OAB/>";
        let malformed = Publication {
            scope: POLICY,
            sha256: Sha256::digest(invalid_xml).into(),
        };
        book.publication = &malformed;
        // First reject valid XML under the wrong pin, then pinned malformed XML.
        assert_eq!(offline(&book), Err(Error::InvalidPublication));
        book.xml = invalid_xml;
        assert_eq!(offline(&book), Err(Error::InvalidPublication));
    }
}

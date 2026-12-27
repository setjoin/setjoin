//! F05 (#1041). Keep one guard per active mirror slot across account changes.
//! Start reconnect before awaiting live checks. Serialize admission and
//! each corresponding effect with revocation. This model performs no I/O.
#![forbid(unsafe_code)]

use crate::sync_fault_diagnosis::RootBinding;
use crate::sync_root_relocation::Access;
use crate::transfer_bandwidth_policy::TransferId;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation, NodeId, OperationId};
use std::sync::{Arc, Weak};

/// The host pins the authenticated server origin independently of the local
/// root marker. Directory names and paths carry no identity.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Source {
    pub origin_id: u128,
    pub root: RootBinding,
    pub generation: Generation,
    /// Zero is the initial Drive epoch. Never default a missing epoch to zero.
    pub acl_epoch: i64,
}

impl Source {
    fn valid(self) -> bool {
        self.origin_id != 0
            && self.root.tenant_id > 0
            && self.root.domain_id > 0
            && self.root.device_id != 0
            && self.root.root_id != 0
            && self.generation.0 != 0
            && self.acl_epoch >= 0
    }
}

/// Single observation of live rights. Supply None for denial, expiry or an
/// incomplete lookup. File rights include the verified ancestry under root.
pub struct Grant {
    source: Source,
    file: Option<NodeId>,
    access: Access,
}

impl Grant {
    /// Supply the current server projection, never the saved marker or request.
    /// Use None for the root itself and Some(file) for a file operation.
    pub fn for_user(
        user: &UserPrincipal,
        deployment: i64,
        source: Source,
        file: Option<NodeId>,
        access: Access,
    ) -> Option<Self> {
        if user.is_guest() || user.impersonator().is_some() || user.agent_grant_id().is_some() {
            return None;
        }
        let grant = Self {
            source,
            file,
            access,
        };
        grant.bind(deployment, user.domain_id(), user.user(), user.generation())
    }

    fn bind(
        self,
        deployment: i64,
        domain: Option<i64>,
        actor: ActorId,
        generation: Generation,
    ) -> Option<Self> {
        let root = self.source.root;
        if !self.source.valid()
            || root.tenant_id != deployment
            || Some(root.domain_id) != domain
            || root.owner != actor
            || self.source.generation != generation
        {
            return None;
        }
        Some(self)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    Read,
    OpenManagedCache,
    WriteBack,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Request {
    pub source: Source,
    pub transfer: TransferId,
    pub action: Action,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalCopy {
    ManagedCache,
    PlaintextExport,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyPlan {
    Quarantine,
    ReportNotRecallable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Denied,
    StaleSession,
    ReceiptMismatch,
}

/// Only the guard holds a strong reference. Even identical reconnects get
/// distinct allocations, and a delayed callback cannot keep a session live.
#[derive(Default)]
pub struct SyncGuard {
    active: Option<Arc<()>>,
    cap: Option<Access>,
}

pub struct Session {
    marker: Weak<()>,
    source: Source,
}

impl Session {
    /// Apply only to this retired session's inventory under the device lock.
    /// Quarantine blocks access while preserving unsynced work.
    pub fn plan_copy(&self, source: Source, copy: LocalCopy) -> Result<CopyPlan, Refusal> {
        if self.marker.upgrade().is_some() || source != self.source {
            return Err(Refusal::Denied);
        }
        Ok(match copy {
            LocalCopy::ManagedCache => CopyPlan::Quarantine,
            LocalCopy::PlaintextExport => CopyPlan::ReportNotRecallable,
        })
    }
}

/// Store with the pending operation. Completion consumes it exactly once.
pub struct Pending<'a> {
    session: &'a Session,
    request: Request,
}

/// Capture the originating session in the transport callback at dispatch.
/// Never infer it from the current account or a lookup by operation ID.
pub struct Receipt<'a> {
    pub origin: &'a Session,
    pub confirmed: Request,
}

impl SyncGuard {
    pub fn stop(&mut self) {
        self.active = None;
        self.cap = None;
    }

    /// Retire previous work immediately. The trusted local marker can identify
    /// copies for quarantine even when first admission fails after a restart.
    pub fn start_reconnect(&mut self, saved: Source) -> Result<Session, Refusal> {
        self.stop();
        if !saved.valid() {
            return Err(Refusal::Denied);
        }
        let marker = self.active.insert(Arc::new(()));
        Ok(Session {
            marker: Arc::downgrade(marker),
            source: saved,
        })
    }

    fn require_current(&self, session: &Session) -> Result<(), Refusal> {
        let marker = session.marker.upgrade().ok_or(Refusal::StaleSession)?;
        if !self
            .active
            .as_ref()
            .is_some_and(|a| Arc::ptr_eq(a, &marker))
        {
            return Err(Refusal::StaleSession);
        }
        Ok(())
    }

    /// A delayed authorization reply may only activate its original attempt.
    pub fn admit(&mut self, session: &Session, live: Option<Grant>) -> Result<(), Refusal> {
        self.require_current(session)?;
        let Some(grant) =
            live.filter(|g| self.cap.is_none() && session.source == g.source && g.file.is_none())
        else {
            self.stop();
            return Err(Refusal::Denied);
        };
        self.cap = Some(grant.access);
        Ok(())
    }

    /// Check before dispatching any bytes or opening the managed cache.
    pub fn begin<'a>(
        &mut self,
        session: &'a Session,
        request: Request,
        live: Option<Grant>,
    ) -> Result<Pending<'a>, Refusal> {
        let pending = Pending { session, request };
        self.recheck(&pending, live)?;
        Ok(pending)
    }

    /// Repeat before each subsequent chunk. A failed live check retires the
    /// session. A callback from an older session cannot stop its replacement.
    pub fn recheck(&mut self, pending: &Pending<'_>, live: Option<Grant>) -> Result<(), Refusal> {
        let session = pending.session;
        self.require_current(session)?;
        let request = pending.request;
        let id = request.transfer;
        let source = session.source;
        let permitted = match (self.cap, live) {
            (Some(cap), Some(grant)) if grant.source == source && grant.file == Some(id.file) => {
                match request.action {
                    Action::Read | Action::OpenManagedCache => true,
                    Action::WriteBack => {
                        cap == Access::ReadWrite && grant.access == Access::ReadWrite
                    }
                }
            }
            _ => false,
        };
        if !permitted
            || request.source != source
            || id.account != source.root.owner
            || id.space != source.root.space
            || id.operation == OperationId([0; 16])
        {
            self.stop();
            return Err(Refusal::Denied);
        }
        Ok(())
    }

    /// Check the authenticated reply before publishing bytes or settling a
    /// write. The host still owns content verification and durable idempotency.
    pub fn accept(
        &mut self,
        pending: Pending<'_>,
        receipt: Receipt<'_>,
        live: Option<Grant>,
    ) -> Result<(), Refusal> {
        if !Weak::ptr_eq(&receipt.origin.marker, &pending.session.marker) {
            return Err(Refusal::StaleSession);
        }
        self.recheck(&pending, live)?;
        if receipt.confirmed != pending.request {
            self.stop();
            return Err(Refusal::ReceiptMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::SpaceId;
    use Access::{ReadOnly, ReadWrite};
    use Action::{OpenManagedCache, Read, WriteBack};
    use Refusal::{Denied, ReceiptMismatch, StaleSession};

    impl SyncGuard {
        fn reconnect(&mut self, saved: Source, live: Option<Grant>) -> Result<Session, Refusal> {
            let session = self.start_reconnect(saved)?;
            self.admit(&session, live)?;
            Ok(session)
        }
    }

    fn source() -> Source {
        Source {
            origin_id: 1,
            root: RootBinding {
                tenant_id: 2,
                domain_id: 3,
                owner: ActorId::new(4).unwrap(),
                space: SpaceId::new(5).unwrap(),
                device_id: 6,
                root_id: 7,
            },
            generation: Generation(8),
            acl_epoch: 9,
        }
    }

    impl Source {
        fn grant(self, file: Option<NodeId>, access: Access) -> Option<Grant> {
            Grant {
                source: self,
                file,
                access,
            }
            .bind(2, Some(3), self.root.owner, Generation(8))
        }

        fn request(self, action: Action) -> Request {
            Request {
                source: self,
                transfer: TransferId {
                    account: self.root.owner,
                    space: self.root.space,
                    file: NodeId::new(10).unwrap(),
                    operation: OperationId([11; 16]),
                },
                action,
            }
        }
    }

    impl Request {
        fn rights(self, access: Access) -> Option<Grant> {
            self.source.grant(Some(self.transfer.file), access)
        }

        fn reply(self, origin: &Session) -> Receipt<'_> {
            Receipt {
                origin,
                confirmed: self,
            }
        }
    }

    #[test]
    fn insufficient_or_unbound_authority_never_mints_a_grant() {
        let a = source();
        let grant = || Grant {
            source: a,
            file: None,
            access: ReadWrite,
        };
        let actor = a.root.owner;
        let other = ActorId::new(40).unwrap();
        for (tenant, domain, user, generation) in [
            (20, Some(3), actor, 8),
            (2, None, actor, 8),
            (2, Some(30), actor, 8),
            (2, Some(3), other, 8),
            (2, Some(3), actor, 0),
            (2, Some(3), actor, 80),
        ] {
            assert!(grant()
                .bind(tenant, domain, user, Generation(generation))
                .is_none());
        }
        let invalidate: [fn(&mut Source); 4] = [
            |s| s.origin_id = 0,
            |s| s.root.device_id = 0,
            |s| s.root.root_id = 0,
            |s| s.acl_epoch = -1,
        ];
        for change in invalidate {
            let mut invalid = a;
            change(&mut invalid);
            assert!(invalid.grant(None, ReadWrite).is_none());
        }
    }

    #[test]
    fn only_current_reconnect_can_activate_and_denial_allows_quarantine() -> Result<(), Refusal> {
        let a = Source {
            acl_epoch: 0,
            ..source()
        };
        let mut guard = SyncGuard::default();
        let cold = guard.start_reconnect(a)?;
        assert_eq!(guard.admit(&cold, None), Err(Denied));
        assert_eq!(
            cold.plan_copy(a, LocalCopy::ManagedCache),
            Ok(CopyPlan::Quarantine)
        );
        let read = a.request(Read);
        let waiting = guard.start_reconnect(a)?;
        assert_eq!(
            guard.begin(&waiting, read, read.rights(ReadOnly)).err(),
            Some(Denied)
        );
        let late = guard.start_reconnect(a)?;
        let current = guard.start_reconnect(a)?;
        assert_eq!(
            guard.admit(&late, a.grant(None, ReadWrite)),
            Err(StaleSession)
        );
        guard.admit(&current, a.grant(None, ReadOnly))?;
        let pending = guard.begin(&current, read, read.rights(ReadOnly))?;
        guard.accept(pending, read.reply(&current), read.rights(ReadOnly))
    }

    #[test]
    fn reconnect_checks_every_source_component_and_retires_previous_work() -> Result<(), Refusal> {
        let a = source();
        let read = a.request(Read);
        let mut guard = SyncGuard::default();
        let changes: [fn(&mut Source); 9] = [
            |s| s.origin_id = 10,
            |s| s.root.tenant_id = 20,
            |s| s.root.domain_id = 30,
            |s| s.root.owner = ActorId::new(40).unwrap(),
            |s| s.root.space = SpaceId::new(50).unwrap(),
            |s| s.root.device_id = 60,
            |s| s.root.root_id = 70,
            |s| s.generation = Generation(80),
            |s| s.acl_epoch = 90,
        ];
        for change in changes {
            let session = guard.reconnect(a, a.grant(None, ReadOnly))?;
            let pending = guard.begin(&session, read, read.rights(ReadOnly))?;
            let mut saved = a;
            change(&mut saved);
            assert_eq!(
                guard.reconnect(saved, a.grant(None, ReadOnly)).err(),
                Some(Denied)
            );
            assert_eq!(
                guard.accept(pending, read.reply(&session), read.rights(ReadOnly)),
                Err(StaleSession)
            );
        }
        assert_eq!(
            guard.reconnect(a, read.rights(ReadWrite)).err(),
            Some(Denied)
        );
        Ok(())
    }

    #[test]
    fn switch_away_and_back_rejects_old_receipts_even_with_identical_ids() -> Result<(), Refusal> {
        let a = source();
        let mut b = a;
        b.root.owner = ActorId::new(40).unwrap();
        let mut guard = SyncGuard::default();
        let first = guard.reconnect(a, a.grant(None, ReadWrite))?;
        let read = a.request(Read);
        let write = a.request(WriteBack);
        let download = guard.begin(&first, read, read.rights(ReadOnly))?;
        let upload = guard.begin(&first, write, write.rights(ReadWrite))?;

        // Both users can have the same directory name and identical object IDs.
        let second = guard.reconnect(b, b.grant(None, ReadOnly))?;
        assert_eq!(
            guard.accept(download, read.reply(&first), read.rights(ReadOnly)),
            Err(StaleSession)
        );
        let own = b.request(Read);
        let current = guard.begin(&second, own, own.rights(ReadOnly))?;
        guard.accept(current, own.reply(&second), own.rights(ReadOnly))?;

        let back = guard.reconnect(a, a.grant(None, ReadWrite))?;
        assert_eq!(
            guard.accept(upload, write.reply(&first), write.rights(ReadWrite)),
            Err(StaleSession)
        );
        let retry = guard.begin(&back, write, write.rights(ReadWrite))?;
        assert_eq!(
            guard.accept(retry, write.reply(&first), write.rights(ReadWrite)),
            Err(StaleSession)
        );
        let fresh = guard.begin(&back, write, write.rights(ReadWrite))?;
        guard.accept(fresh, write.reply(&back), write.rights(ReadWrite))
    }

    #[test]
    fn denied_reconnect_blocks_old_work_even_after_regrant() -> Result<(), Refusal> {
        let a = source();
        let mut guard = SyncGuard::default();
        let session = guard.reconnect(a, a.grant(None, ReadWrite))?;
        let read = a.request(Read);
        let pending = guard.begin(&session, read, read.rights(ReadOnly))?;
        assert_eq!(guard.reconnect(a, None).err(), Some(Denied));
        assert_eq!(guard.recheck(&pending, None), Err(StaleSession));
        for action in [Read, WriteBack, OpenManagedCache] {
            let req = a.request(action);
            assert_eq!(
                guard.begin(&session, req, req.rights(ReadWrite)).err(),
                Some(StaleSession)
            );
        }
        let newer = Source { acl_epoch: 10, ..a };
        assert_eq!(
            guard.reconnect(a, newer.grant(None, ReadWrite)).err(),
            Some(Denied)
        );
        let _new = guard.reconnect(newer, newer.grant(None, ReadWrite))?;
        assert_eq!(
            guard.accept(pending, read.reply(&session), read.rights(ReadOnly)),
            Err(StaleSession)
        );
        Ok(())
    }

    #[test]
    fn live_checks_stop_sibling_work_on_revocation_or_scope_drift() -> Result<(), Refusal> {
        let a = source();
        let write = a.request(WriteBack);
        let mut guard = SyncGuard::default();
        let newer = Source { acl_epoch: 10, ..a };
        for live in [
            None,
            write.rights(ReadOnly),
            a.grant(None, ReadWrite),
            a.grant(Some(NodeId::new(20).unwrap()), ReadWrite),
            newer.request(WriteBack).rights(ReadWrite),
        ] {
            let session = guard.reconnect(a, a.grant(None, ReadWrite))?;
            let pending = guard.begin(&session, write, write.rights(ReadWrite))?;
            let read = a.request(Read);
            let sibling = guard.begin(&session, read, read.rights(ReadOnly))?;
            assert_eq!(
                guard.accept(pending, write.reply(&session), live),
                Err(Denied)
            );
            assert_eq!(
                guard.recheck(&sibling, read.rights(ReadOnly)),
                Err(StaleSession)
            );
        }
        Ok(())
    }

    #[test]
    fn read_only_root_caps_file_rights_and_rejects_unbound_transfers() -> Result<(), Refusal> {
        let a = source();
        let mut guard = SyncGuard::default();
        let cache = a.request(OpenManagedCache);
        let session = guard.reconnect(a, a.grant(None, ReadOnly))?;
        let local = guard.begin(&session, cache, cache.rights(ReadOnly))?;
        guard.accept(local, cache.reply(&session), cache.rights(ReadOnly))?;
        let mut account = a.request(Read);
        account.transfer.account = ActorId::new(40).unwrap();
        let mut space = a.request(Read);
        space.transfer.space = SpaceId::new(50).unwrap();
        let mut nil = a.request(Read);
        nil.transfer.operation = OperationId([0; 16]);
        let mut foreign = a.request(Read);
        foreign.source.root.tenant_id = 20;
        for req in [a.request(WriteBack), account, space, nil, foreign] {
            let session = guard.reconnect(a, a.grant(None, ReadOnly))?;
            assert_eq!(
                guard.begin(&session, req, cache.rights(ReadWrite)).err(),
                Some(Denied)
            );
        }
        Ok(())
    }

    #[test]
    fn receipt_must_match_the_exact_request() -> Result<(), Refusal> {
        let a = source();
        let read = a.request(Read);
        let mut guard = SyncGuard::default();
        let changes: [fn(&mut Request); 4] = [
            |r| r.source.origin_id = 10,
            |r| r.transfer.operation = OperationId([22; 16]),
            |r| r.transfer.file = NodeId::new(20).unwrap(),
            |r| r.action = WriteBack,
        ];
        for change in changes {
            let session = guard.reconnect(a, a.grant(None, ReadWrite))?;
            let pending = guard.begin(&session, read, read.rights(ReadOnly))?;
            let mut changed = read;
            change(&mut changed);
            assert_eq!(
                guard.accept(pending, changed.reply(&session), read.rights(ReadOnly)),
                Err(ReceiptMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn cleanup_only_quarantines_the_retired_managed_scope() -> Result<(), Refusal> {
        let a = source();
        let mut guard = SyncGuard::default();
        let session = guard.reconnect(a, a.grant(None, ReadWrite))?;
        assert_eq!(session.plan_copy(a, LocalCopy::ManagedCache), Err(Denied));
        guard.stop();
        assert_eq!(
            session.plan_copy(a, LocalCopy::ManagedCache),
            Ok(CopyPlan::Quarantine)
        );
        assert_eq!(
            session.plan_copy(a, LocalCopy::PlaintextExport),
            Ok(CopyPlan::ReportNotRecallable)
        );
        let mut other = a;
        other.root.owner = ActorId::new(40).unwrap();
        assert_eq!(
            session.plan_copy(other, LocalCopy::ManagedCache),
            Err(Denied)
        );
        Ok(())
    }
}

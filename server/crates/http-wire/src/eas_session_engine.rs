//! One serialized ActiveSync partnership per authenticated device and mailbox.
//! Supply fresh trusted evidence, authorized folder snapshots and the viewer's
//! current directory scope. Persist denial and wipe transitions even on errors.
//! The host owns mailbox I/O and commits successful cursors with the data.
//! Never recreate a partnership to recover from a command error.
#![forbid(unsafe_code)]

use crate::eas_folder_sync::{self as folder, Change, Folder};
use crate::eas_policy::{DevicePolicy, DeviceState as Evidence};
use crate::eas_provision::{self as provision, Provisioner, Request, Response, State};
use crate::eas_search::{self as search, GalEntry, GalScope};
use crate::eas_sync::{self as sync, PolicyKey, Provision, ProvisionResponse, RemoteWipe, SyncKey};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Initial,
    AwaitingPolicyAck,
    FolderSyncRequired,
    Ready,
    Denied,
    WipePending,
    WipeAcked,
    Wiped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Provision(provision::Error),
    FolderSyncRequired,
    Folder(folder::Error),
    Sync(sync::Error),
    Search(search::Error),
}

#[derive(Eq, PartialEq)]
struct FolderInfo {
    parent_id: String,
    display_name: String,
    folder_type: u8,
}

pub struct Session<'a> {
    provisioner: Provisioner<'a>,
    sync: sync::DeviceState,
    // Only Provisioner issues wire policy keys. Revoking an unacknowledged
    // offer can advance its issuer independently of the private sync issuer.
    sync_policy: Option<PolicyKey>,
    hierarchy: SyncKey,
    folders: BTreeMap<String, FolderInfo>,
}

impl<'a> Session<'a> {
    pub fn new(policy: DevicePolicy<'a>) -> Result<Self, Error> {
        Ok(Self {
            provisioner: Provisioner::new(policy).map_err(Error::Provision)?,
            sync: sync::DeviceState::default(),
            sync_policy: None,
            hierarchy: SyncKey(0),
            folders: BTreeMap::new(),
        })
    }

    pub fn phase(&self) -> Phase {
        match self.provisioner.state() {
            State::Initial => Phase::Initial,
            State::TempPolicyKey => Phase::AwaitingPolicyAck,
            State::Active if self.hierarchy == SyncKey(0) => Phase::FolderSyncRequired,
            State::Active => Phase::Ready,
            State::Denied => Phase::Denied,
            State::WipePending => Phase::WipePending,
            State::WipeAcked if self.sync.remote_wipe() == RemoteWipe::Wiped => Phase::Wiped,
            State::WipeAcked => Phase::WipeAcked,
        }
    }

    /// A trusted policy change revokes the current offer or active session.
    /// An invalid replacement leaves the device denied.
    pub fn replace_policy(&mut self, policy: DevicePolicy<'a>) -> Result<(), Error> {
        let result = self.provisioner.replace_policy(policy);
        self.reconcile()?;
        result.map_err(Error::Provision)
    }

    /// Trusted server event. Repeated requests preserve acknowledgement.
    pub fn request_wipe(&mut self) -> Result<(), Error> {
        self.provisioner.request_wipe();
        self.reconcile()
    }

    /// Record independent confirmation after the device acknowledged the wipe.
    pub fn complete_wipe(&mut self) -> Result<(), Error> {
        self.sync.complete_wipe().map_err(Error::Sync)
    }

    /// Force a full snapshot without rewinding the shared sync key issuer.
    pub fn reset_hierarchy(&mut self) {
        self.sync.reset_sync_key(None);
        self.hierarchy = SyncKey(0);
        for id in self.folders.keys() {
            self.sync.reset_sync_key(Some(id));
        }
        self.folders.clear();
    }

    // Both handle and verify can discover a wipe from trusted evidence.
    // Mirror it even when the triggering command failed authorization.
    fn reconcile(&mut self) -> Result<(), Error> {
        let state = self.provisioner.state();
        if state != State::Active {
            self.sync_policy = None;
            self.reset_hierarchy();
        }
        match (state, self.sync.remote_wipe()) {
            (State::WipePending, RemoteWipe::None) => self.sync.request_wipe().map_err(Error::Sync),
            (State::WipeAcked, RemoteWipe::Pending) => {
                self.sync
                    .provision(Provision::AckRemoteWipe)
                    .map_err(Error::Sync)?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    pub fn provision(
        &mut self,
        request: Request,
        device: &Evidence<'_>,
    ) -> Result<Response, Error> {
        let result = self.provisioner.handle(request, device);
        self.reconcile()?;
        let response = result.map_err(Error::Provision)?;
        if let Response::Provisioned(_) = response {
            // Preserve the shared hierarchy/collection counter across renewals.
            let ProvisionResponse::PolicyOffer(offer) = self
                .sync
                .provision(Provision::RequestPolicy)
                .map_err(Error::Sync)?
            else {
                return Err(Error::Sync(sync::Error::InvalidPolicyKey));
            };
            let ProvisionResponse::Provisioned(active) = self
                .sync
                .provision(Provision::AckPolicy(offer))
                .map_err(Error::Sync)?
            else {
                return Err(Error::Sync(sync::Error::InvalidPolicyKey));
            };
            self.sync_policy = Some(active);
        }
        Ok(response)
    }

    fn authorize(&mut self, policy: PolicyKey, device: &Evidence<'_>) -> Result<PolicyKey, Error> {
        let result = self.provisioner.verify(policy, device);
        self.reconcile()?;
        result.map_err(Error::Provision)?;
        self.sync_policy
            .ok_or(Error::Sync(sync::Error::InvalidPolicyKey))
    }

    fn ready(&mut self, policy: PolicyKey, device: &Evidence<'_>) -> Result<PolicyKey, Error> {
        let active = self.authorize(policy, device)?;
        if self.hierarchy == SyncKey(0) {
            return Err(Error::FolderSyncRequired);
        }
        Ok(active)
    }

    /// Compute the full Add list or net delta from the authorized snapshot.
    /// Publish the new cursor and membership only after WBXML encoding succeeds.
    pub fn folder_sync(
        &mut self,
        policy: PolicyKey,
        device: &Evidence<'_>,
        key: SyncKey,
        snapshot: &[Folder<'_>],
    ) -> Result<(SyncKey, Vec<u8>), Error> {
        let active = self.authorize(policy, device)?;
        let request = folder::Request {
            command: folder::Command::FolderSync,
            sync_key: key,
        };
        let validated = request
            .validate(self.hierarchy, snapshot)
            .map_err(Error::Folder)?;
        let mut staged = self.sync.clone();
        let next = staged.folder_sync(active, key).map_err(Error::Sync)?;
        let mut folders = BTreeMap::new();
        let mut changes = Vec::new();
        for entry in snapshot {
            let id = entry.server_id;
            let info = FolderInfo {
                parent_id: entry.parent_id.to_owned(),
                display_name: entry.display_name.to_owned(),
                folder_type: entry.folder_type,
            };
            match self.folders.get(id) {
                None => changes.push(Change::Add(id)),
                Some(old) if old != &info => changes.push(Change::Update(id)),
                Some(_) => {}
            }
            folders.insert(id.to_owned(), info);
        }
        for id in self.folders.keys() {
            if !folders.contains_key(id) {
                changes.push(Change::Delete(id));
                staged.reset_sync_key(Some(id));
            }
        }
        let bytes = validated
            .encode_success(next, folder::Success::Changes(&changes))
            .map_err(Error::Folder)?;
        self.sync = staged;
        self.folders = folders;
        self.hierarchy = next;
        Ok((next, bytes))
    }

    /// The host must still check current mailbox access for the requested ID.
    pub fn sync(
        &mut self,
        policy: PolicyKey,
        device: &Evidence<'_>,
        collection_id: &str,
        key: SyncKey,
        window_size: u32,
    ) -> Result<sync::SyncWindow, Error> {
        let active = self.ready(policy, device)?;
        if !self.folders.contains_key(collection_id) {
            return Err(Error::Sync(sync::Error::InvalidCollection));
        }
        self.sync
            .sync(active, collection_id, key, window_size)
            .map_err(Error::Sync)
    }

    /// Run the scoped lookup only after authorization and decoding. The host
    /// supplies ordered matches before paging. The encoder rechecks visibility.
    pub fn search_gal<'r>(
        &mut self,
        policy: PolicyKey,
        device: &Evidence<'_>,
        viewer: GalScope,
        bytes: &[u8],
        lookup: impl FnOnce(GalScope, &str) -> Result<&'r [GalEntry<'r>], search::Error>,
    ) -> Result<Vec<u8>, Error> {
        self.ready(policy, device)?;
        let request = search::decode(bytes, Some(viewer)).map_err(Error::Search)?;
        let search::Query::Gal { scope, text } = request.query() else {
            return Err(Error::Search(search::Error::UnsupportedStore));
        };
        let rows = lookup(*scope, text).map_err(Error::Search)?;
        request
            .encode_response(search::Matches::Gal(rows))
            .map_err(Error::Search)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::eas_policy::{PinEvidence, ProvisionDoc, Software, Version, VersionRule};
    use provision::PolicyStatus::Applied;
    use Request::{AckPolicy, AckRemoteWipe, RequestPolicy};
    use Response::{PolicyOffer, Provisioned, RemoteWipe as WipeCommand, WipeAcked};

    const RULE: VersionRule<'static> = VersionRule {
        id: "client",
        minimum: Version([1, 0, 0, 0]),
        allowed_versions: None,
    };
    const POLICY: DevicePolicy<'static> = DevicePolicy {
        provision: ProvisionDoc {
            min_pin_length: 6,
            allow_simple_pin: false,
            alphanumeric_min_groups: None,
            pin_expiration_days: 90,
            max_failed_attempts: 8,
            require_device_encryption: true,
            max_inactivity_seconds: 300,
        },
        operating_systems: &[RULE],
        applications: &[RULE],
    };
    const SOFTWARE: Software<'static> = Software {
        id: "client",
        version: "1",
    };
    const DEVICE: Evidence<'static> = Evidence {
        pin: Some(PinEvidence {
            length: 6,
            simple: false,
            alphanumeric: false,
            character_groups: 1,
            age_days: 1,
        }),
        failed_attempts: Some(0),
        encrypted: Some(true),
        inactivity_lock_seconds: Some(300),
        os: SOFTWARE,
        app: SOFTWARE,
    };
    const INBOX: Folder<'static> = Folder {
        server_id: "inbox",
        parent_id: "0",
        display_name: "Inbox",
        folder_type: 2,
    };
    const VIEWER: GalScope = GalScope {
        tenant_id: 3,
        abp_id: 7,
    };
    const GAL: &[u8] = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03GAL\0\x01\x49\x03Ada\0\x01\x4a\x4b\x030-0\0\x01\x01\x01\x01";
    const ACTIVE: PolicyKey = PolicyKey(2);
    const BAD_POLICY: Error = Error::Provision(provision::Error::InvalidPolicyKey);
    const ZERO: SyncKey = SyncKey(0);

    fn blocked(session: &mut Session<'_>, policy: PolicyKey, error: Error) {
        assert_eq!(session.sync(policy, &DEVICE, "inbox", ZERO, 1), Err(error));
        assert_eq!(
            session.search_gal(policy, &DEVICE, VIEWER, GAL, |_, _| panic!("early lookup")),
            Err(error)
        );
        if error != Error::FolderSyncRequired {
            assert_eq!(
                session.folder_sync(policy, &DEVICE, ZERO, &[INBOX]),
                Err(error)
            );
        }
    }

    fn provisioned() -> Session<'static> {
        let mut session = Session::new(POLICY).unwrap();
        assert_eq!(session.phase(), Phase::Initial);
        blocked(&mut session, PolicyKey(0), BAD_POLICY);
        for _ in 0..2 {
            assert_eq!(
                session.provision(RequestPolicy, &DEVICE),
                Ok(PolicyOffer(PolicyKey(1), POLICY.provision))
            );
        }
        assert_eq!(session.phase(), Phase::AwaitingPolicyAck);
        blocked(&mut session, PolicyKey(1), BAD_POLICY);
        blocked(&mut session, ACTIVE, BAD_POLICY);
        assert_eq!(
            session.provision(AckPolicy(ACTIVE, Applied), &DEVICE),
            Err(BAD_POLICY)
        );
        let ack = AckPolicy(PolicyKey(1), Applied).encode().unwrap();
        let response = session
            .provision(Request::decode(&ack).unwrap(), &DEVICE)
            .unwrap();
        assert_eq!(
            Response::decode(&response.encode().unwrap()),
            Ok(Provisioned(ACTIVE))
        );
        assert_eq!(session.phase(), Phase::FolderSyncRequired);
        blocked(&mut session, ACTIVE, Error::FolderSyncRequired);
        session
    }

    fn ready() -> Session<'static> {
        let mut session = provisioned();
        let (key, bytes) = session
            .folder_sync(ACTIVE, &DEVICE, ZERO, &[INBOX])
            .unwrap();
        assert_eq!(key, SyncKey(1));
        let request = folder::Request {
            sync_key: ZERO,
            command: folder::Command::FolderSync,
        };
        let full = folder::Success::Changes(&[Change::Add("inbox")]);
        assert_eq!(
            request
                .validate(ZERO, &[INBOX])
                .unwrap()
                .encode_success(key, full),
            Ok(bytes)
        );
        assert_eq!(session.phase(), Phase::Ready);
        session
    }

    #[test]
    fn renewal_and_revoked_offer_fence_every_command_and_preserve_the_issuer() {
        let mut session = ready();
        for key in [0, 1, 3, u32::MAX] {
            blocked(&mut session, PolicyKey(key), BAD_POLICY);
        }
        let old = session
            .sync(ACTIVE, &DEVICE, "inbox", ZERO, u32::MAX)
            .unwrap();
        assert_eq!(old.window_size, sync::MAX_WINDOW_SIZE);
        assert_eq!(old.sync_key, SyncKey(2));
        assert_eq!(
            session.provision(RequestPolicy, &DEVICE),
            Ok(PolicyOffer(PolicyKey(3), POLICY.provision))
        );
        blocked(&mut session, ACTIVE, BAD_POLICY);
        session.replace_policy(POLICY).unwrap();
        assert_eq!(
            session.provision(RequestPolicy, &DEVICE),
            Ok(PolicyOffer(PolicyKey(4), POLICY.provision))
        );
        assert_eq!(
            session.provision(AckPolicy(PolicyKey(3), Applied), &DEVICE),
            Err(BAD_POLICY)
        );
        let current = PolicyKey(5);
        assert_eq!(
            session.provision(AckPolicy(PolicyKey(4), Applied), &DEVICE),
            Ok(Provisioned(current))
        );
        blocked(&mut session, current, Error::FolderSyncRequired);
        for key in [ACTIVE, PolicyKey(3), PolicyKey(4)] {
            blocked(&mut session, key, BAD_POLICY);
        }
        assert_eq!(
            session.folder_sync(current, &DEVICE, SyncKey(1), &[INBOX]),
            Err(Error::Folder(folder::Error::InvalidSyncKey))
        );
        let (next, _) = session
            .folder_sync(current, &DEVICE, ZERO, &[INBOX])
            .unwrap();
        assert!(next.0 > old.sync_key.0);
        assert_eq!(
            session.sync(current, &DEVICE, "inbox", old.sync_key, 1),
            Err(Error::Sync(sync::Error::InvalidSyncKey))
        );
        assert!(session.sync(current, &DEVICE, "inbox", ZERO, 1).is_ok());
    }

    #[test]
    fn invalid_snapshot_and_removed_collection_cannot_advance_or_reuse_cursors() {
        let mut session = provisioned();
        assert_eq!(
            session.folder_sync(ACTIVE, &DEVICE, ZERO, &[INBOX, INBOX]),
            Err(Error::Folder(folder::Error::DuplicateId))
        );
        blocked(&mut session, ACTIVE, Error::FolderSyncRequired);
        let (first, _) = session
            .folder_sync(ACTIVE, &DEVICE, ZERO, &[INBOX])
            .unwrap();
        assert_eq!(first, SyncKey(1));
        assert_eq!(
            session.sync(ACTIVE, &DEVICE, "inbox", first, 1),
            Err(Error::Sync(sync::Error::InvalidSyncKey))
        );
        let old = session
            .sync(ACTIVE, &DEVICE, "inbox", ZERO, 1)
            .unwrap()
            .sync_key;
        let (second, _) = session.folder_sync(ACTIVE, &DEVICE, first, &[]).unwrap();
        assert!(second.0 > old.0);
        assert_eq!(
            session.sync(ACTIVE, &DEVICE, "inbox", old, 1),
            Err(Error::Sync(sync::Error::InvalidCollection))
        );
        session
            .folder_sync(ACTIVE, &DEVICE, second, &[INBOX])
            .unwrap();
        assert_eq!(
            session.sync(ACTIVE, &DEVICE, "inbox", old, 1),
            Err(Error::Sync(sync::Error::InvalidSyncKey))
        );
        assert!(session.sync(ACTIVE, &DEVICE, "inbox", ZERO, 1).is_ok());
    }

    #[test]
    fn oversized_delta_rolls_back_staged_deletion_and_key_issuance() {
        let mut session = ready();
        let old = session.sync(ACTIVE, &DEVICE, "inbox", ZERO, 1).unwrap();
        // A full replacement plus one deletion exceeds the response limit
        // even though each snapshot is valid on its own.
        let ids: Vec<_> = (0..folder::MAX_FOLDERS)
            .map(|i| format!("id-{i}"))
            .collect();
        let replacement: Vec<_> = ids
            .iter()
            .map(|id| Folder {
                server_id: id,
                folder_type: 12,
                ..INBOX
            })
            .collect();
        assert_eq!(
            session.folder_sync(ACTIVE, &DEVICE, SyncKey(1), &replacement),
            Err(Error::Folder(folder::Error::TooManyFolders))
        );
        let window = session
            .sync(ACTIVE, &DEVICE, "inbox", old.sync_key, 1)
            .unwrap();
        assert_eq!(window.sync_key, SyncKey(3));
        let (next, _) = session
            .folder_sync(ACTIVE, &DEVICE, SyncKey(1), &[INBOX])
            .unwrap();
        assert_eq!(next, SyncKey(4));
    }

    #[test]
    fn gal_filters_before_counting_and_paging_and_rejects_missing_scope() {
        let mut session = ready();
        let ada = GalEntry {
            tenant_id: VIEWER.tenant_id,
            abp_id: VIEWER.abp_id,
            hidden: false,
            display_name: "Ada",
            email_address: "ada@example.org",
        };
        let rows = [
            GalEntry {
                hidden: true,
                display_name: "Hidden",
                ..ada
            },
            GalEntry {
                tenant_id: 4,
                display_name: "Foreign",
                ..ada
            },
            GalEntry {
                abp_id: 8,
                display_name: "Other",
                ..ada
            },
            ada,
        ];
        let invalid = GalScope {
            abp_id: 0,
            ..VIEWER
        };
        assert_eq!(
            session.search_gal(ACTIVE, &DEVICE, invalid, GAL, |_, _| panic!("unscoped")),
            Err(Error::Search(search::Error::InvalidScope))
        );
        let bytes = session
            .search_gal(ACTIVE, &DEVICE, VIEWER, GAL, |scope, term| {
                assert_eq!((scope, term), (VIEWER, "Ada"));
                Ok(&rows)
            })
            .unwrap();
        let expected = search::decode(GAL, Some(VIEWER))
            .unwrap()
            .encode_response(search::Matches::Gal(&[ada]))
            .unwrap();
        assert_eq!(bytes, expected);
    }

    #[test]
    fn fresh_evidence_can_deny_and_then_preempt_even_a_stale_key() {
        let mut session = ready();
        let denied = Evidence {
            encrypted: Some(false),
            ..DEVICE
        };
        assert_eq!(
            session.search_gal(ACTIVE, &denied, VIEWER, GAL, |_, _| panic!("denied")),
            Err(Error::Provision(provision::Error::Denied))
        );
        assert_eq!(session.phase(), Phase::Denied);
        blocked(
            &mut session,
            ACTIVE,
            Error::Provision(provision::Error::Denied),
        );
        let wipe = Evidence {
            failed_attempts: Some(POLICY.provision.max_failed_attempts),
            ..denied
        };
        assert_eq!(
            session.sync(PolicyKey(0), &wipe, "unknown", ZERO, 0),
            Err(Error::Provision(provision::Error::WipePending))
        );
        assert_eq!(session.phase(), Phase::WipePending);
        assert_eq!(session.provision(RequestPolicy, &DEVICE), Ok(WipeCommand));
    }

    #[test]
    fn wipe_during_policy_ack_never_activates_the_offer() {
        let mut session = Session::new(POLICY).unwrap();
        let offer = PolicyKey(1);
        assert_eq!(
            session.provision(RequestPolicy, &DEVICE),
            Ok(PolicyOffer(offer, POLICY.provision))
        );
        let wipe = Evidence {
            failed_attempts: Some(POLICY.provision.max_failed_attempts),
            ..DEVICE
        };
        assert_eq!(
            session.provision(AckPolicy(offer, Applied), &wipe),
            Ok(WipeCommand)
        );
        assert_eq!(session.phase(), Phase::WipePending);
        blocked(
            &mut session,
            ACTIVE,
            Error::Provision(provision::Error::WipePending),
        );
        assert_eq!(
            session.provision(AckRemoteWipe { success: true }, &DEVICE),
            Ok(WipeAcked)
        );
        session.complete_wipe().unwrap();
        assert_eq!(session.phase(), Phase::Wiped);
    }

    #[test]
    fn wipe_preempts_active_access_and_neither_receipt_nor_completion_reopens_it() {
        let mut session = ready();
        session.sync(ACTIVE, &DEVICE, "inbox", ZERO, 1).unwrap();
        session.request_wipe().unwrap();
        let pending = Error::Provision(provision::Error::WipePending);
        blocked(&mut session, ACTIVE, pending);
        assert_eq!(session.replace_policy(POLICY), Err(pending));
        assert_eq!(
            session.complete_wipe(),
            Err(Error::Sync(sync::Error::InvalidWipeTransition))
        );
        let ack = AckRemoteWipe { success: true };
        // An unsolicited success cannot acknowledge a command never issued.
        assert_eq!(session.provision(ack, &DEVICE), Ok(WipeCommand));
        assert_eq!(
            session.provision(AckRemoteWipe { success: false }, &DEVICE),
            Ok(WipeCommand)
        );
        assert_eq!(
            session.provision(AckPolicy(ACTIVE, Applied), &DEVICE),
            Ok(WipeCommand)
        );
        assert_eq!(session.provision(ack, &DEVICE), Ok(WipeAcked));
        let terminal = Error::Provision(provision::Error::WipeAcked);
        for phase in [Phase::WipeAcked, Phase::Wiped] {
            session.request_wipe().unwrap();
            assert_eq!(session.phase(), phase);
            blocked(&mut session, ACTIVE, terminal);
            assert_eq!(session.replace_policy(POLICY), Err(terminal));
            assert_eq!(session.provision(RequestPolicy, &DEVICE), Err(terminal));
            assert_eq!(session.provision(ack, &DEVICE), Err(terminal));
            if phase == Phase::WipeAcked {
                session.complete_wipe().unwrap();
            }
        }
    }
}

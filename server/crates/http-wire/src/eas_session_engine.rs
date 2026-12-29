//! One serialized ActiveSync partnership per authenticated device and mailbox.
//! Supply fresh trusted evidence, authorized folder snapshots and the viewer's
//! current directory scope. Persist denial and wipe transitions even on errors.
//! The host owns mailbox I/O and commits successful cursors with the data.
//! Never recreate a partnership to recover from a command error.
//!
//! Serialize commands with policy changes and wipes through publication.
//! All data and send paths require the final key for the live partnership
//! and current policy version. Map NeedsProvision to HTTP 449. During a wipe,
//! only Provision can return the directive or consume its acknowledgement.
#![forbid(unsafe_code)]

use crate::eas_folder_sync::{self as folder, Change, Folder};
use crate::eas_meeting_response::{self as mail, ClientId, MailEnvelope};
use crate::eas_policy::{DevicePolicy, DeviceState as Evidence, Partnership};
use crate::eas_provision::{self as provision, PartnershipState, Provisioner, Request, Response};
use crate::eas_search::{self as search, GalEntry, GalScope};
use crate::eas_sync::{self as sync, PolicyKey, Provision, ProvisionResponse, RemoteWipe, SyncKey};
use std::collections::BTreeMap;

/// Resolve the live partnership, policy version and evidence independently
/// of the wire key. Pass None for a missing or malformed X-MS-PolicyKey.
/// Provision uses the key in the decoded body instead of the header.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub partnership: Partnership<'a>,
    pub policy_version: u64,
    pub evidence: &'a Evidence<'a>,
    pub key: Option<PolicyKey>,
}

/// Coarse host view, including whether hierarchy synchronization is due.
/// Use Session::state for the specific reason a partnership was denied.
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
    NeedsProvision,
    InvalidPartnership,
    InvalidPolicyVersion,
    Mail(mail::Error),
    Provision(provision::Error),
    FolderSyncRequired,
    Folder(folder::Error),
    Sync(sync::Error),
    Search(search::Error),
}

impl Error {
    /// Other errors require command-specific transport handling.
    pub fn http_status(self) -> Option<u16> {
        match self {
            Self::NeedsProvision => Some(449),
            _ => None,
        }
    }
}

#[derive(Eq, PartialEq)]
struct FolderInfo {
    parent_id: String,
    display_name: String,
    folder_type: u8,
}

pub struct Session<'a> {
    partnership: Partnership<'a>,
    policy_version: u64,
    provisioner: Provisioner<'a>,
    // Policy replacement revokes keys but cannot recall previously synced data.
    has_been_active: bool,
    sync: sync::DeviceState,
    // Only Provisioner issues wire policy keys. Revoking an unacknowledged
    // offer can advance its issuer independently of the private sync issuer.
    sync_policy: Option<PolicyKey>,
    hierarchy: SyncKey,
    folders: BTreeMap<String, FolderInfo>,
}

impl<'a> Session<'a> {
    pub fn new(
        partnership: Partnership<'a>,
        policy_version: u64,
        policy: DevicePolicy<'a>,
    ) -> Result<Self, Error> {
        if !partnership.valid() {
            return Err(Error::InvalidPartnership);
        }
        if policy_version == 0 {
            return Err(Error::InvalidPolicyVersion);
        }
        Ok(Self {
            partnership,
            policy_version,
            provisioner: Provisioner::for_session(policy).map_err(Error::Provision)?,
            has_been_active: false,
            sync: sync::DeviceState::default(),
            sync_policy: None,
            hierarchy: SyncKey(0),
            folders: BTreeMap::new(),
        })
    }

    pub fn state(&self) -> PartnershipState {
        self.provisioner.partnership_state()
    }

    pub fn phase(&self) -> Phase {
        use PartnershipState::*;
        match self.state() {
            Unprovisioned => Phase::Initial,
            ProvisionPending => Phase::AwaitingPolicyAck,
            Active if self.hierarchy == SyncKey(0) => Phase::FolderSyncRequired,
            Active => Phase::Ready,
            Quarantined | Blocked => Phase::Denied,
            WipePending => Phase::WipePending,
            WipeAcknowledged => Phase::WipeAcked,
            Wiped => Phase::Wiped,
        }
    }

    /// Only a strictly newer trusted policy can revoke the current offer or
    /// active key and restart negotiation. Invalid documents leave it blocked.
    pub fn replace_policy(&mut self, version: u64, policy: DevicePolicy<'a>) -> Result<(), Error> {
        if version <= self.policy_version {
            return Err(Error::InvalidPolicyVersion);
        }
        let result = self.provisioner.replace_policy(policy);
        if matches!(
            self.state(),
            PartnershipState::Unprovisioned | PartnershipState::Blocked
        ) {
            self.policy_version = version;
        }
        self.reconcile()?;
        result.map_err(Error::Provision)
    }

    /// Administrative wipes can preempt denial or policy renewal.
    /// During negotiation, only previously active partnerships are eligible.
    /// Trusted retry-limit evidence can still preempt any negotiation.
    pub fn request_wipe(&mut self) -> Result<(), Error> {
        use PartnershipState::*;
        let eligible = match self.state() {
            Active | Quarantined | Blocked => true,
            Unprovisioned | ProvisionPending => self.has_been_active,
            WipePending | WipeAcknowledged | Wiped => false,
        };
        if !eligible {
            return Err(Error::Provision(provision::Error::InvalidTransition));
        }
        self.provisioner.request_wipe();
        self.reconcile()
    }

    /// Record independent confirmation after the device acknowledged the wipe.
    pub fn complete_wipe(&mut self) -> Result<(), Error> {
        self.sync.complete_wipe().map_err(Error::Sync)?;
        self.provisioner.complete_wipe().map_err(Error::Provision)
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
        let state = self.state();
        if state == PartnershipState::Active {
            self.has_been_active = true;
        } else {
            self.sync_policy = None;
            self.reset_hierarchy();
        }
        match (state, self.sync.remote_wipe()) {
            (PartnershipState::WipePending, RemoteWipe::None) => {
                self.sync.request_wipe().map_err(Error::Sync)
            }
            (PartnershipState::WipeAcknowledged, RemoteWipe::Pending) => {
                self.sync
                    .provision(Provision::AckRemoteWipe)
                    .map_err(Error::Sync)?;
                Ok(())
            }
            _ => Ok(()),
        }
    }

    fn check_context(&self, access: Access<'_>) -> Result<(), Error> {
        // Never apply another device's evidence or accept its keyless wipe ACK.
        if access.partnership != self.partnership {
            return Err(Error::NeedsProvision);
        }
        // A policy change cannot suppress an outstanding wipe or reopen access.
        if access.policy_version != self.policy_version
            && !matches!(
                self.state(),
                PartnershipState::WipePending
                    | PartnershipState::WipeAcknowledged
                    | PartnershipState::Wiped
            )
        {
            return Err(Error::NeedsProvision);
        }
        Ok(())
    }

    pub fn provision(&mut self, request: Request, access: Access<'_>) -> Result<Response, Error> {
        self.check_context(access)?;
        let result = self.provisioner.handle(request, access.evidence);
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

    fn authorize(&mut self, access: Access<'_>) -> Result<PolicyKey, Error> {
        self.check_context(access)?;
        // Even a missing key must observe a trusted retry-limit wipe.
        let result = self
            .provisioner
            .verify(access.key.unwrap_or(PolicyKey(0)), access.evidence);
        self.reconcile()?;
        result.map_err(|error| match error {
            provision::Error::InvalidPolicyKey => Error::NeedsProvision,
            other => Error::Provision(other),
        })?;
        self.sync_policy.ok_or(Error::NeedsProvision)
    }

    fn ready(&mut self, access: Access<'_>) -> Result<PolicyKey, Error> {
        let active = self.authorize(access)?;
        if self.phase() != Phase::Ready {
            return Err(Error::FolderSyncRequired);
        }
        Ok(active)
    }

    /// Compute the full Add list or net delta from the authorized snapshot.
    /// Removed or retyped folders lose their item cursors. Renames and moves
    /// preserve them when the ServerId and Type stay the same.
    /// Publish the new cursor and membership only after WBXML encoding succeeds.
    pub fn folder_sync(
        &mut self,
        access: Access<'_>,
        key: SyncKey,
        snapshot: &[Folder<'_>],
    ) -> Result<(SyncKey, Vec<u8>), Error> {
        let active = self.authorize(access)?;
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
                Some(old) if old != &info => {
                    changes.push(Change::Update(id));
                    if old.folder_type != info.folder_type {
                        staged.reset_sync_key(Some(id));
                    }
                }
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
        access: Access<'_>,
        collection_id: &str,
        key: SyncKey,
        window_size: u32,
    ) -> Result<sync::SyncWindow, Error> {
        let active = self.ready(access)?;
        if !self.folders.contains_key(collection_id) {
            return Err(Error::Sync(sync::Error::InvalidCollection));
        }
        self.sync
            .sync(active, collection_id, key, window_size)
            .map_err(Error::Sync)
    }

    /// Validate SendMail, SmartReply or SmartForward before the host looks up
    /// a source or submits mail. Commit the ClientId receipt with submission.
    pub fn send_mail<'m>(
        &mut self,
        access: Access<'_>,
        envelope: MailEnvelope<'m>,
    ) -> Result<ClientId<'m>, Error> {
        self.authorize(access)?;
        envelope.validate().map_err(Error::Mail)
    }

    /// Authorize the entire batch before any host item or attachment read.
    pub fn item_operations(
        &mut self,
        access: Access<'_>,
        operations: &[sync::ItemOperation<'_>],
    ) -> Result<(), Error> {
        let active = self.ready(access)?;
        self.sync
            .item_operations(active, operations)
            .map_err(Error::Sync)?;
        for operation in operations {
            if let sync::ItemOperation::Fetch { collection_id, .. } = operation {
                if !self.folders.contains_key(*collection_id) {
                    return Err(Error::Sync(sync::Error::InvalidCollection));
                }
            }
        }
        Ok(())
    }

    /// Run the scoped lookup only after authorization and decoding. The host
    /// supplies ordered matches before paging. The encoder rechecks visibility.
    pub fn search_gal<'r>(
        &mut self,
        access: Access<'_>,
        viewer: GalScope,
        bytes: &[u8],
        lookup: impl FnOnce(GalScope, &str) -> Result<&'r [GalEntry<'r>], search::Error>,
    ) -> Result<Vec<u8>, Error> {
        self.ready(access)?;
        if viewer.tenant_id != self.partnership.tenant_id {
            return Err(Error::Search(search::Error::InvalidScope));
        }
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
    const PROJECTS: Folder<'static> = Folder {
        server_id: "p",
        parent_id: "0",
        display_name: "Projects",
        folder_type: 12,
    };
    const VIEWER: GalScope = GalScope {
        tenant_id: 3,
        abp_id: 7,
    };
    const GAL: &[u8] = b"\x03\x01\x6a\0\0\x0f\x45\x47\x48\x03GAL\0\x01\x49\x03Ada\0\x01\x4a\x4b\x030-0\0\x01\x01\x01\x01";
    const PHONE: Partnership<'static> = Partnership {
        tenant_id: VIEWER.tenant_id,
        mailbox_id: 1,
        device_id: "phone",
    };
    const ACCESS: Access<'static> = Access {
        partnership: PHONE,
        policy_version: 1,
        evidence: &DEVICE,
        key: None,
    };
    const MAIL: MailEnvelope<'static> = MailEnvelope {
        command: mail::MailCommand::SendMail,
        client_id: "send-1",
        save_in_sent_items: true,
        replace_mime: false,
        source: None,
        mime: b"To: ada@example.org\r\n\r\nhello",
    };
    const FETCH: sync::ItemOperation<'static> = sync::ItemOperation::Fetch {
        collection_id: "inbox",
        server_id: "item",
    };
    const BAD_ACK: Error = Error::Provision(provision::Error::InvalidPolicyKey);
    const ILLEGAL: Error = Error::Provision(provision::Error::InvalidTransition);
    const ZERO: SyncKey = SyncKey(0);

    fn blocked(session: &mut Session<'_>, access: Access<'_>, error: Error) {
        assert_eq!(session.sync(access, "inbox", ZERO, 1), Err(error));
        assert_eq!(
            session.search_gal(access, VIEWER, GAL, |_, _| panic!("early lookup")),
            Err(error)
        );
        assert_eq!(session.item_operations(access, &[FETCH]), Err(error));
        if error != Error::FolderSyncRequired {
            assert_eq!(session.folder_sync(access, ZERO, &[INBOX]), Err(error));
            assert_eq!(session.send_mail(access, MAIL), Err(error));
        }
    }

    fn offer(session: &mut Session<'_>, access: Access<'_>) -> PolicyKey {
        let PolicyOffer(key, doc) = session.provision(RequestPolicy, access).unwrap() else {
            panic!("missing offer")
        };
        assert_ne!(key, PolicyKey(0));
        assert_eq!(doc, POLICY.provision);
        assert_eq!(session.state(), PartnershipState::ProvisionPending);
        assert_eq!(
            session.provision(RequestPolicy, access),
            Ok(PolicyOffer(key, doc))
        );
        key
    }

    fn activate<'a>(session: &mut Session<'_>, access: Access<'a>, key: PolicyKey) -> Access<'a> {
        let ack = AckPolicy(key, Applied).encode().unwrap();
        let response = session
            .provision(Request::decode(&ack).unwrap(), access)
            .unwrap();
        let Provisioned(active) = Response::decode(&response.encode().unwrap()).unwrap() else {
            panic!("missing final key")
        };
        assert_ne!(active, key);
        assert_ne!(active, PolicyKey(0));
        assert_eq!(session.state(), PartnershipState::Active);
        assert_eq!(session.phase(), Phase::FolderSyncRequired);
        Access {
            key: Some(active),
            ..access
        }
    }

    fn provisioned() -> (Session<'static>, Access<'static>) {
        let mut session = Session::new(PHONE, 1, POLICY).unwrap();
        assert_eq!(session.state(), PartnershipState::Unprovisioned);
        blocked(&mut session, ACCESS, Error::NeedsProvision);
        let key = offer(&mut session, ACCESS);
        let temporary = Access {
            key: Some(key),
            ..ACCESS
        };
        blocked(&mut session, temporary, Error::NeedsProvision);
        let forged = PolicyKey(u32::MAX);
        assert_eq!(
            session.provision(AckPolicy(forged, Applied), ACCESS),
            Err(BAD_ACK)
        );
        let active = activate(&mut session, ACCESS, key);
        blocked(&mut session, temporary, Error::NeedsProvision);
        blocked(&mut session, active, Error::FolderSyncRequired);
        (session, active)
    }

    fn ready() -> (Session<'static>, Access<'static>) {
        let (mut session, active) = provisioned();
        let (key, bytes) = session.folder_sync(active, ZERO, &[INBOX]).unwrap();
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
        (session, active)
    }

    #[test]
    fn enrollment_requires_an_identified_partnership_and_policy() {
        for invalid in [
            Partnership {
                tenant_id: 0,
                ..PHONE
            },
            Partnership {
                mailbox_id: -1,
                ..PHONE
            },
            Partnership {
                device_id: "",
                ..PHONE
            },
            Partnership {
                device_id: "phone ",
                ..PHONE
            },
        ] {
            assert!(matches!(
                Session::new(invalid, 1, POLICY),
                Err(Error::InvalidPartnership)
            ));
        }
        assert!(matches!(
            Session::new(PHONE, 0, POLICY),
            Err(Error::InvalidPolicyVersion)
        ));
    }

    #[test]
    fn missing_forged_and_wrong_version_keys_fail_before_work() {
        let (mut session, active) = ready();
        assert_eq!(Error::NeedsProvision.http_status(), Some(449));
        for key in [
            None,
            Some(PolicyKey(0)),
            Some(PolicyKey(1)),
            Some(PolicyKey(u32::MAX)),
        ] {
            blocked(
                &mut session,
                Access { key, ..active },
                Error::NeedsProvision,
            );
        }
        for policy_version in [0, 2] {
            blocked(
                &mut session,
                Access {
                    policy_version,
                    ..active
                },
                Error::NeedsProvision,
            );
        }
        assert_eq!(
            session.send_mail(active, MAIL).unwrap().as_str(),
            MAIL.client_id
        );
        assert_eq!(session.item_operations(active, &[FETCH]), Ok(()));
        let foreign = sync::ItemOperation::Fetch {
            collection_id: "other",
            server_id: "item",
        };
        assert_eq!(
            session.item_operations(active, &[FETCH, foreign]),
            Err(Error::Sync(sync::Error::InvalidCollection))
        );
        let old = session.sync(active, "inbox", ZERO, u32::MAX).unwrap();
        assert_eq!(old.window_size, sync::MAX_WINDOW_SIZE);
        assert_eq!(old.sync_key, SyncKey(2));
    }

    #[test]
    fn renewal_and_revoked_offer_fence_every_command_and_preserve_the_issuer() {
        let (mut session, active) = ready();
        let old = session.sync(active, "inbox", ZERO, 1).unwrap();
        session.replace_policy(2, POLICY).unwrap();
        let second = Access {
            policy_version: 2,
            ..ACCESS
        };
        let revoked = offer(&mut session, second);
        blocked(&mut session, active, Error::NeedsProvision);
        session.replace_policy(3, POLICY).unwrap();
        let third = Access {
            policy_version: 3,
            ..ACCESS
        };
        let fresh = offer(&mut session, third);
        assert_ne!(fresh, revoked);
        assert_eq!(
            session.provision(AckPolicy(revoked, Applied), third),
            Err(BAD_ACK)
        );
        assert_eq!(
            session.provision(AckPolicy(fresh, Applied), second),
            Err(Error::NeedsProvision)
        );
        let current = activate(&mut session, third, fresh);
        blocked(&mut session, current, Error::FolderSyncRequired);
        for key in [active.key, Some(revoked), Some(fresh)] {
            blocked(
                &mut session,
                Access { key, ..current },
                Error::NeedsProvision,
            );
        }
        assert_eq!(
            session.folder_sync(current, SyncKey(1), &[INBOX]),
            Err(Error::Folder(folder::Error::InvalidSyncKey))
        );
        let (next, _) = session.folder_sync(current, ZERO, &[INBOX]).unwrap();
        assert!(next.0 > old.sync_key.0);
        assert_eq!(
            session.sync(current, "inbox", old.sync_key, 1),
            Err(Error::Sync(sync::Error::InvalidSyncKey))
        );
        assert!(session.sync(current, "inbox", ZERO, 1).is_ok());
    }

    #[test]
    fn offers_final_keys_and_wipe_receipts_are_bound_to_the_live_partnership() {
        for partnership in [
            Partnership {
                tenant_id: 4,
                ..PHONE
            },
            Partnership {
                device_id: "tablet",
                ..PHONE
            },
            Partnership {
                mailbox_id: 2,
                ..PHONE
            },
        ] {
            let other = Access {
                partnership,
                ..ACCESS
            };
            let mut a = Session::new(PHONE, 1, POLICY).unwrap();
            let mut b = Session::new(partnership, 1, POLICY).unwrap();
            let first = offer(&mut a, ACCESS);
            let second = offer(&mut b, other);
            assert_ne!(first, second);
            assert_eq!(b.provision(AckPolicy(first, Applied), other), Err(BAD_ACK));
            assert_eq!(
                b.provision(AckPolicy(second, Applied), ACCESS),
                Err(Error::NeedsProvision)
            );
            let phone = activate(&mut a, ACCESS, first);
            let tablet = activate(&mut b, other, second);
            assert_ne!(phone.key, tablet.key);
            blocked(
                &mut b,
                Access {
                    key: phone.key,
                    ..tablet
                },
                Error::NeedsProvision,
            );
            blocked(
                &mut a,
                Access {
                    key: tablet.key,
                    ..phone
                },
                Error::NeedsProvision,
            );
            blocked(
                &mut a,
                Access {
                    partnership,
                    ..phone
                },
                Error::NeedsProvision,
            );
            a.request_wipe().unwrap();
            assert_eq!(a.provision(RequestPolicy, ACCESS), Ok(WipeCommand));
            assert_eq!(
                a.provision(AckRemoteWipe { success: true }, other),
                Err(Error::NeedsProvision)
            );
            assert_eq!(a.state(), PartnershipState::WipePending);
            assert!(b.send_mail(tablet, MAIL).is_ok());
        }
    }

    #[test]
    fn administrative_wipe_rejects_initial_negotiation_without_disrupting_it() {
        let mut session = Session::new(PHONE, 1, POLICY).unwrap();
        assert_eq!(session.request_wipe(), Err(ILLEGAL));
        assert_eq!(session.state(), PartnershipState::Unprovisioned);
        let key = offer(&mut session, ACCESS);
        assert_eq!(session.request_wipe(), Err(ILLEGAL));
        assert_eq!(session.state(), PartnershipState::ProvisionPending);
        activate(&mut session, ACCESS, key);
    }

    #[test]
    fn illegal_transitions_do_not_advance_or_reopen_the_partnership() {
        let mut session = Session::new(PHONE, 1, POLICY).unwrap();
        assert_eq!(
            session.provision(AckPolicy(PolicyKey(1), Applied), ACCESS),
            Err(BAD_ACK)
        );
        assert_eq!(
            session.provision(AckRemoteWipe { success: true }, ACCESS),
            Err(Error::Provision(provision::Error::UnexpectedWipeAck))
        );
        let key = offer(&mut session, ACCESS);
        let active = activate(&mut session, ACCESS, key);
        assert_eq!(
            session.provision(AckPolicy(key, Applied), ACCESS),
            Err(BAD_ACK)
        );
        assert_eq!(session.provision(RequestPolicy, ACCESS), Err(ILLEGAL));
        assert_eq!(
            session.complete_wipe(),
            Err(Error::Sync(sync::Error::InvalidWipeTransition))
        );
        for version in [0, 1] {
            assert_eq!(
                session.replace_policy(version, POLICY),
                Err(Error::InvalidPolicyVersion)
            );
        }
        assert!(session.send_mail(active, MAIL).is_ok());
    }

    #[test]
    fn invalid_snapshot_and_removed_collection_cannot_advance_or_reuse_cursors() {
        let (mut session, active) = provisioned();
        assert_eq!(
            session.folder_sync(active, ZERO, &[INBOX, INBOX]),
            Err(Error::Folder(folder::Error::DuplicateId))
        );
        blocked(&mut session, active, Error::FolderSyncRequired);
        let (first, _) = session.folder_sync(active, ZERO, &[INBOX]).unwrap();
        assert_eq!(first, SyncKey(1));
        assert_eq!(
            session.sync(active, "inbox", first, 1),
            Err(Error::Sync(sync::Error::InvalidSyncKey))
        );
        let old = session.sync(active, "inbox", ZERO, 1).unwrap().sync_key;
        let (second, _) = session.folder_sync(active, first, &[]).unwrap();
        assert!(second.0 > old.0);
        assert_eq!(
            session.sync(active, "inbox", old, 1),
            Err(Error::Sync(sync::Error::InvalidCollection))
        );
        session.folder_sync(active, second, &[INBOX]).unwrap();
        assert_eq!(
            session.sync(active, "inbox", old, 1),
            Err(Error::Sync(sync::Error::InvalidSyncKey))
        );
        assert!(session.sync(active, "inbox", ZERO, 1).is_ok());
    }

    #[test]
    fn retyped_folder_restarts_only_its_own_item_sync() {
        let (mut session, active) = provisioned();
        let (first, _) = session
            .folder_sync(active, ZERO, &[INBOX, PROJECTS])
            .unwrap();
        let old = session.sync(active, "p", ZERO, 1).unwrap().sync_key;
        let inbox = session.sync(active, "inbox", ZERO, 1).unwrap().sync_key;
        let calendar = Folder {
            folder_type: 13,
            ..PROJECTS
        };

        // #1560: FolderHierarchy reports one Update, but the new collection
        // cannot resume the previous class's AirSync cursor.
        let (next, delta) = session
            .folder_sync(active, first, &[INBOX, calendar])
            .unwrap();
        assert_eq!(next, SyncKey(4));
        assert_eq!(
            delta,
            b"\x03\x01\x6a\0\0\x07\x56\x4c\x031\0\x01\x52\x034\0\x01\
              \x4e\x57\x031\0\x01\x51\x48\x03p\0\x01\x49\x030\0\x01\
              \x47\x03Projects\0\x01\x4a\x0313\0\x01\x01\x01\x01"
        );
        let stale = Err(Error::Sync(sync::Error::InvalidSyncKey));
        assert_eq!(session.sync(active, "p", old, 1), stale);
        assert_eq!(
            session.sync(active, "inbox", inbox, 1).unwrap().sync_key,
            SyncKey(5)
        );
        let fresh = session.sync(active, "p", ZERO, 1).unwrap().sync_key;
        assert_eq!(fresh, SyncKey(6));
        assert_eq!(session.sync(active, "p", old, 1), stale);
        assert_eq!(session.sync(active, "p", ZERO, 1), stale);

        // Neither a delayed hierarchy request nor an unchanged snapshot
        // invalidates the restarted cursor.
        assert_eq!(
            session.folder_sync(active, first, &[INBOX, PROJECTS]),
            Err(Error::Folder(folder::Error::InvalidSyncKey))
        );
        session
            .folder_sync(active, next, &[INBOX, calendar])
            .unwrap();
        assert_eq!(
            session.sync(active, "p", fresh, 1).unwrap().sync_key,
            SyncKey(8)
        );
    }

    #[test]
    fn rejected_retype_rename_and_move_preserve_item_sync() {
        let (mut session, active) = provisioned();
        let (mut hierarchy, _) = session
            .folder_sync(active, ZERO, &[INBOX, PROJECTS])
            .unwrap();
        let mut item = session.sync(active, "p", ZERO, 1).unwrap().sync_key;
        let retyped = Folder {
            folder_type: 13,
            ..PROJECTS
        };
        assert_eq!(
            session.folder_sync(active, hierarchy, &[retyped, INBOX, INBOX]),
            Err(Error::Folder(folder::Error::DuplicateId))
        );
        item = session.sync(active, "p", item, 1).unwrap().sync_key;
        assert_eq!(item, SyncKey(3));

        let renamed = Folder {
            display_name: "Work",
            ..PROJECTS
        };
        let moved = Folder {
            parent_id: "inbox",
            ..renamed
        };
        for folder in [renamed, moved] {
            (hierarchy, _) = session
                .folder_sync(active, hierarchy, &[INBOX, folder])
                .unwrap();
            item = session.sync(active, "p", item, 1).unwrap().sync_key;
        }
        assert_eq!(item, SyncKey(7));
    }

    #[test]
    fn oversized_snapshot_preserves_cursors_for_maximum_replacement() {
        let (mut session, active) = ready();
        let old = session.sync(active, "inbox", ZERO, 1).unwrap();
        let ids: Vec<_> = (0..=folder::MAX_FOLDERS)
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
            session.folder_sync(active, SyncKey(1), &replacement),
            Err(Error::Folder(folder::Error::TooManyFolders))
        );
        let window = session.sync(active, "inbox", old.sync_key, 1).unwrap();
        assert_eq!(window.sync_key, SyncKey(3));

        // The inbox deletion adds a change without counting toward the new snapshot.
        let valid = &replacement[..folder::MAX_FOLDERS];
        let (next, _) = session.folder_sync(active, SyncKey(1), valid).unwrap();
        assert_eq!(next, SyncKey(4));
        assert_eq!(session.folders.len(), folder::MAX_FOLDERS);
        assert!(!session.folders.contains_key("inbox"));
    }

    #[test]
    fn gal_filters_before_counting_and_paging_and_rejects_missing_scope() {
        let (mut session, active) = ready();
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
            session.search_gal(active, invalid, GAL, |_, _| panic!("unscoped")),
            Err(Error::Search(search::Error::InvalidScope))
        );
        let foreign = GalScope {
            tenant_id: 4,
            ..VIEWER
        };
        assert_eq!(
            session.search_gal(active, foreign, GAL, |_, _| panic!("foreign tenant")),
            Err(Error::Search(search::Error::InvalidScope))
        );
        let bytes = session
            .search_gal(active, VIEWER, GAL, |scope, term| {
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

    const DENIAL_CASES: [(Evidence<'static>, PartnershipState); 2] = [
        (
            Evidence {
                pin: None,
                ..DEVICE
            },
            PartnershipState::Quarantined,
        ),
        (
            Evidence {
                encrypted: Some(false),
                ..DEVICE
            },
            PartnershipState::Blocked,
        ),
    ];

    #[test]
    fn quarantine_and_block_are_sticky_until_a_trusted_policy_change() {
        for (evidence, state) in DENIAL_CASES {
            let (mut session, active) = ready();
            let denied = Error::Provision(provision::Error::Denied);
            assert_eq!(
                session.search_gal(
                    Access {
                        evidence: &evidence,
                        ..active
                    },
                    VIEWER,
                    GAL,
                    |_, _| panic!("denied")
                ),
                Err(denied)
            );
            assert_eq!(session.state(), state);
            blocked(&mut session, active, denied);
            assert_eq!(session.provision(RequestPolicy, ACCESS), Err(denied));
            assert_eq!(session.state(), state);
            session.replace_policy(2, POLICY).unwrap();
            assert_eq!(session.state(), PartnershipState::Unprovisioned);
            blocked(
                &mut session,
                Access {
                    policy_version: 2,
                    ..active
                },
                Error::NeedsProvision,
            );
        }
    }

    fn assert_administrative_wipe(session: &mut Session<'_>, active: Access<'_>) {
        assert_eq!(session.request_wipe(), Ok(()));
        assert_eq!(session.state(), PartnershipState::WipePending);
        assert_eq!(session.request_wipe(), Err(ILLEGAL));
        blocked(
            session,
            active,
            Error::Provision(provision::Error::WipePending),
        );
        assert_eq!(session.provision(RequestPolicy, ACCESS), Ok(WipeCommand));
    }

    #[test]
    fn administrative_wipe_preempts_quarantine_and_block() {
        for (evidence, state) in DENIAL_CASES {
            let (mut session, active) = ready();
            let denied = Access {
                evidence: &evidence,
                ..active
            };
            assert_eq!(
                session.send_mail(denied, MAIL),
                Err(Error::Provision(provision::Error::Denied))
            );
            assert_eq!(session.state(), state);
            assert_administrative_wipe(&mut session, active);
        }
    }

    #[test]
    fn administrative_wipe_preempts_policy_renewal_before_and_after_offer() {
        for state in [
            PartnershipState::Unprovisioned,
            PartnershipState::ProvisionPending,
        ] {
            let (mut session, active) = ready();
            session.replace_policy(2, POLICY).unwrap();
            if state == PartnershipState::ProvisionPending {
                offer(
                    &mut session,
                    Access {
                        policy_version: 2,
                        ..ACCESS
                    },
                );
            }
            assert_eq!(session.state(), state);
            assert_administrative_wipe(&mut session, active);
        }
    }

    #[test]
    fn trusted_retry_limit_preempts_denial_and_missing_key() {
        let (mut session, active) = ready();
        let denied = Evidence {
            encrypted: Some(false),
            ..DEVICE
        };
        assert_eq!(
            session.send_mail(
                Access {
                    evidence: &denied,
                    ..active
                },
                MAIL
            ),
            Err(Error::Provision(provision::Error::Denied))
        );
        let wipe = Evidence {
            failed_attempts: Some(POLICY.provision.max_failed_attempts),
            ..denied
        };
        assert_eq!(
            session.sync(
                Access {
                    evidence: &wipe,
                    ..ACCESS
                },
                "unknown",
                ZERO,
                0
            ),
            Err(Error::Provision(provision::Error::WipePending))
        );
        assert_eq!(session.state(), PartnershipState::WipePending);
        assert_eq!(session.provision(RequestPolicy, ACCESS), Ok(WipeCommand));
    }

    #[test]
    fn wipe_during_policy_ack_never_activates_the_offer() {
        let mut session = Session::new(PHONE, 1, POLICY).unwrap();
        let key = offer(&mut session, ACCESS);
        let wipe = Evidence {
            failed_attempts: Some(POLICY.provision.max_failed_attempts),
            ..DEVICE
        };
        assert_eq!(
            session.provision(
                AckPolicy(key, Applied),
                Access {
                    evidence: &wipe,
                    ..ACCESS
                }
            ),
            Ok(WipeCommand)
        );
        assert_eq!(session.state(), PartnershipState::WipePending);
        blocked(
            &mut session,
            ACCESS,
            Error::Provision(provision::Error::WipePending),
        );
        assert_eq!(
            session.provision(AckRemoteWipe { success: true }, ACCESS),
            Ok(WipeAcked)
        );
        session.complete_wipe().unwrap();
        assert_eq!(session.state(), PartnershipState::Wiped);
    }

    #[test]
    fn wipe_preempts_active_access_and_neither_receipt_nor_completion_reopens_it() {
        let (mut session, active) = ready();
        session.sync(active, "inbox", ZERO, 1).unwrap();
        session.request_wipe().unwrap();
        let pending = Error::Provision(provision::Error::WipePending);
        let stale = Access {
            policy_version: 2,
            ..ACCESS
        };
        for access in [active, ACCESS, stale] {
            blocked(&mut session, access, pending);
        }
        for command in [
            mail::MailCommand::SmartReply,
            mail::MailCommand::SmartForward,
        ] {
            // Even malformed source references must stop at the wipe barrier.
            assert_eq!(
                session.send_mail(active, MailEnvelope { command, ..MAIL }),
                Err(pending)
            );
        }
        assert_eq!(session.item_operations(active, &[]), Err(pending));
        assert!(session.folders.is_empty());
        assert_eq!(session.sync_policy, None);
        assert_eq!(session.replace_policy(2, POLICY), Err(pending));
        assert_eq!(
            session.complete_wipe(),
            Err(Error::Sync(sync::Error::InvalidWipeTransition))
        );
        let ack = AckRemoteWipe { success: true };
        // An unsolicited success cannot acknowledge a command never issued.
        assert_eq!(session.provision(ack, ACCESS), Ok(WipeCommand));
        assert_eq!(
            session.provision(AckRemoteWipe { success: false }, ACCESS),
            Ok(WipeCommand)
        );
        assert_eq!(
            session.provision(AckPolicy(active.key.unwrap(), Applied), ACCESS),
            Ok(WipeCommand)
        );
        assert_eq!(session.state(), PartnershipState::WipePending);
        assert_eq!(session.provision(ack, stale), Ok(WipeAcked));
        let terminal = Error::Provision(provision::Error::WipeAcked);
        for state in [PartnershipState::WipeAcknowledged, PartnershipState::Wiped] {
            assert_eq!(session.request_wipe(), Err(ILLEGAL));
            assert_eq!(session.state(), state);
            for access in [active, ACCESS, stale] {
                blocked(&mut session, access, terminal);
            }
            assert_eq!(session.replace_policy(2, POLICY), Err(terminal));
            assert_eq!(session.provision(RequestPolicy, ACCESS), Err(terminal));
            assert_eq!(session.provision(ack, ACCESS), Err(terminal));
            if state == PartnershipState::WipeAcknowledged {
                session.complete_wipe().unwrap();
            }
        }
        assert_eq!(
            session.complete_wipe(),
            Err(Error::Sync(sync::Error::InvalidWipeTransition))
        );
        assert_eq!(session.state(), PartnershipState::Wiped);
    }
}

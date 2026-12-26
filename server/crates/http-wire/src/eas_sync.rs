//! ActiveSync command transitions for one authenticated device and mailbox.
//!
//! The caller owns persistence, collection authorization and the actual data
//! operations. Supply only authorized collection IDs and commit the new state
//! together with a successful sync. Ping returns the interval to wait, and
//! ItemOperations validates a batch before the caller executes any fetch.
#![forbid(unsafe_code)]

use std::collections::BTreeMap;

pub const MAX_WINDOW_SIZE: u32 = 512;
pub const MIN_HEARTBEAT_SECONDS: u32 = 60;
pub const MAX_HEARTBEAT_SECONDS: u32 = 3540;
pub const MAX_ITEM_OPERATIONS: usize = 100;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SyncKey(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PolicyKey(pub u32);

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum RemoteWipe {
    #[default]
    None,
    Pending,
    Acked,
    Wiped,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provision {
    RequestPolicy,
    AckPolicy(PolicyKey),
    AckRemoteWipe,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProvisionResponse {
    PolicyOffer(PolicyKey),
    Provisioned(PolicyKey),
    RemoteWipe,
    WipeAcked,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ItemOperation<'a> {
    Fetch {
        collection_id: &'a str,
        server_id: &'a str,
    },
    FetchAttachment {
        file_reference: &'a str,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncWindow {
    pub sync_key: SyncKey,
    pub window_size: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidFolderSyncKey,
    InvalidSyncKey,
    InvalidPolicyKey,
    InvalidCollection,
    InvalidWindowSize,
    InvalidHeartbeat { retry_seconds: u32 },
    InvalidItemOperations,
    DeviceBlocked(RemoteWipe),
    InvalidWipeTransition,
    KeyExhausted,
}

impl Error {
    /// Command-specific EAS Status where defined by these transitions.
    /// Other failures need context from the transport or provisioning layer.
    pub fn status(self) -> Option<u8> {
        match self {
            Self::InvalidFolderSyncKey => Some(9),
            Self::InvalidSyncKey => Some(3),
            Self::InvalidHeartbeat { .. } => Some(5),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Policy {
    #[default]
    Unprovisioned,
    Offered(PolicyKey),
    Active(PolicyKey),
}

/// Keys are scoped to the hierarchy or one collection. A shared issuer keeps
/// keys distinct across scopes, including after a reset. Start unprovisioned
/// with `DeviceState::default()` and serialize updates per device and mailbox.
#[derive(Clone, Debug, Default)]
pub struct DeviceState {
    policy: Policy,
    wipe: RemoteWipe,
    last_issued: SyncKey,
    hierarchy: SyncKey,
    collections: BTreeMap<String, SyncKey>,
}

impl DeviceState {
    pub fn remote_wipe(&self) -> RemoteWipe {
        self.wipe
    }

    /// Trusted server event. Client commands cannot initiate a wipe.
    pub fn request_wipe(&mut self) -> Result<(), Error> {
        if self.wipe != RemoteWipe::None {
            return Err(Error::InvalidWipeTransition);
        }
        self.wipe = RemoteWipe::Pending;
        Ok(())
    }

    /// Record confirmed completion separately from the client's acknowledgement.
    pub fn complete_wipe(&mut self) -> Result<(), Error> {
        if self.wipe != RemoteWipe::Acked {
            return Err(Error::InvalidWipeTransition);
        }
        self.wipe = RemoteWipe::Wiped;
        self.policy = Policy::Unprovisioned;
        self.hierarchy = SyncKey(0);
        self.collections.clear();
        Ok(())
    }

    /// Provision issues a temporary key, then a distinct active key on ACK.
    /// Retrying an outstanding offer is idempotent. A pending wipe takes
    /// precedence even if the device has not finished policy negotiation.
    pub fn provision(&mut self, request: Provision) -> Result<ProvisionResponse, Error> {
        match (self.wipe, request) {
            (RemoteWipe::Pending, Provision::RequestPolicy) => Ok(ProvisionResponse::RemoteWipe),
            (RemoteWipe::Pending, Provision::AckRemoteWipe) => {
                self.wipe = RemoteWipe::Acked;
                Ok(ProvisionResponse::WipeAcked)
            }
            (RemoteWipe::None, Provision::AckRemoteWipe) => Err(Error::InvalidWipeTransition),
            (RemoteWipe::None, Provision::RequestPolicy) => {
                let key = match self.policy {
                    Policy::Unprovisioned => PolicyKey(1),
                    Policy::Offered(key) => key,
                    Policy::Active(key) => {
                        PolicyKey(key.0.checked_add(1).ok_or(Error::KeyExhausted)?)
                    }
                };
                // Keep the current policy if ACK could not issue a final key.
                if key.0 == u32::MAX {
                    return Err(Error::KeyExhausted);
                }
                self.policy = Policy::Offered(key);
                Ok(ProvisionResponse::PolicyOffer(key))
            }
            (RemoteWipe::None, Provision::AckPolicy(key)) => {
                if self.policy != Policy::Offered(key) {
                    return Err(Error::InvalidPolicyKey);
                }
                let active = PolicyKey(key.0.checked_add(1).ok_or(Error::KeyExhausted)?);
                self.policy = Policy::Active(active);
                Ok(ProvisionResponse::Provisioned(active))
            }
            (state, _) => Err(Error::DeviceBlocked(state)),
        }
    }

    fn authorize(&self, key: PolicyKey) -> Result<(), Error> {
        if self.wipe != RemoteWipe::None {
            return Err(Error::DeviceBlocked(self.wipe));
        }
        if self.policy != Policy::Active(key) {
            return Err(Error::InvalidPolicyKey);
        }
        Ok(())
    }

    fn issue_sync_key(&mut self) -> Result<SyncKey, Error> {
        let SyncKey(last) = self.last_issued;
        self.last_issued = SyncKey(last.checked_add(1).ok_or(Error::KeyExhausted)?);
        Ok(self.last_issued)
    }

    /// FolderSync has a single cursor independent of all item collections.
    pub fn folder_sync(&mut self, policy: PolicyKey, key: SyncKey) -> Result<SyncKey, Error> {
        self.authorize(policy)?;
        if key != self.hierarchy {
            return Err(Error::InvalidFolderSyncKey);
        }
        self.hierarchy = self.issue_sync_key()?;
        Ok(self.hierarchy)
    }

    /// Sync accepts zero only for a new or explicitly reset collection.
    /// A stale request cannot roll back another in-flight sync. Window sizes
    /// must be positive and are capped at `MAX_WINDOW_SIZE`.
    pub fn sync(
        &mut self,
        policy: PolicyKey,
        collection_id: &str,
        key: SyncKey,
        window_size: u32,
    ) -> Result<SyncWindow, Error> {
        self.authorize(policy)?;
        if collection_id.is_empty() {
            return Err(Error::InvalidCollection);
        }
        if window_size == 0 {
            return Err(Error::InvalidWindowSize);
        }
        let expected = self
            .collections
            .get(collection_id)
            .copied()
            .unwrap_or_default();
        if key != expected {
            return Err(Error::InvalidSyncKey);
        }
        let sync_key = self.issue_sync_key()?;
        self.collections.insert(collection_id.to_owned(), sync_key);
        Ok(SyncWindow {
            sync_key,
            window_size: window_size.min(MAX_WINDOW_SIZE),
        })
    }

    /// Pass `Some(id)` after Sync Status 3 for a collection or `None` after
    /// FolderSync Status 9 for the folder hierarchy.
    /// The next request in this scope must present zero.
    pub fn reset_sync_key(&mut self, collection_id: Option<&str>) {
        match collection_id {
            Some(id) => {
                self.collections.remove(id);
            }
            None => self.hierarchy = SyncKey(0),
        }
    }

    /// Ping reports the nearest acceptable interval on Status 5.
    pub fn ping(&self, policy: PolicyKey, heartbeat_seconds: u32) -> Result<u32, Error> {
        self.authorize(policy)?;
        let retry_seconds = heartbeat_seconds.clamp(MIN_HEARTBEAT_SECONDS, MAX_HEARTBEAT_SECONDS);
        if heartbeat_seconds != retry_seconds {
            return Err(Error::InvalidHeartbeat { retry_seconds });
        }
        Ok(heartbeat_seconds)
    }

    /// ItemOperations accepts a bounded, nonempty batch of fetches.
    pub fn item_operations(
        &self,
        policy: PolicyKey,
        operations: &[ItemOperation<'_>],
    ) -> Result<(), Error> {
        self.authorize(policy)?;
        if operations.is_empty() || operations.len() > MAX_ITEM_OPERATIONS {
            return Err(Error::InvalidItemOperations);
        }
        for operation in operations {
            let valid = match operation {
                ItemOperation::Fetch {
                    collection_id,
                    server_id,
                } => !collection_id.is_empty() && !server_id.is_empty(),
                ItemOperation::FetchAttachment { file_reference } => !file_reference.is_empty(),
            };
            if !valid {
                return Err(Error::InvalidItemOperations);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACTIVE: PolicyKey = PolicyKey(2);
    const FETCH: ItemOperation<'static> = ItemOperation::Fetch {
        collection_id: "inbox",
        server_id: "item",
    };

    fn provisioned() -> DeviceState {
        let mut device = DeviceState::default();
        assert_eq!(
            device.provision(Provision::RequestPolicy),
            Ok(ProvisionResponse::PolicyOffer(PolicyKey(1)))
        );
        assert_eq!(
            device.provision(Provision::AckPolicy(PolicyKey(1))),
            Ok(ProvisionResponse::Provisioned(ACTIVE))
        );
        device
    }

    fn assert_blocked(device: &mut DeviceState, policy: PolicyKey, error: Error) {
        assert_eq!(device.folder_sync(policy, SyncKey(0)), Err(error));
        assert_eq!(device.sync(policy, "inbox", SyncKey(0), 1), Err(error));
        assert_eq!(device.ping(policy, 300), Err(error));
        assert_eq!(device.item_operations(policy, &[FETCH]), Err(error));
    }

    #[test]
    fn policy_requires_the_outstanding_offer_and_rotates_on_renewal() {
        let mut device = DeviceState::default();
        assert_blocked(&mut device, PolicyKey(0), Error::InvalidPolicyKey);
        for (offer, active) in [(PolicyKey(1), ACTIVE), (PolicyKey(3), PolicyKey(4))] {
            for _ in 0..2 {
                assert_eq!(
                    device.provision(Provision::RequestPolicy),
                    Ok(ProvisionResponse::PolicyOffer(offer))
                );
            }
            assert_blocked(&mut device, offer, Error::InvalidPolicyKey);
            assert_blocked(&mut device, ACTIVE, Error::InvalidPolicyKey);
            assert_eq!(
                device.provision(Provision::AckPolicy(active)),
                Err(Error::InvalidPolicyKey)
            );
            assert_eq!(
                device.provision(Provision::AckPolicy(offer)),
                Ok(ProvisionResponse::Provisioned(active))
            );
            assert_eq!(
                device.provision(Provision::AckPolicy(offer)),
                Err(Error::InvalidPolicyKey)
            );
            assert_eq!(device.ping(active, 300), Ok(300));
        }
        assert_blocked(&mut device, ACTIVE, Error::InvalidPolicyKey);
    }

    #[test]
    fn mismatched_keys_report_command_specific_status() {
        let mut device = provisioned();
        let bad = SyncKey(1);
        let folder = device.folder_sync(ACTIVE, bad).unwrap_err();
        let items = device.sync(ACTIVE, "inbox", bad, 1).unwrap_err();
        assert_eq!(folder.status(), Some(9));
        assert_eq!(items.status(), Some(3));
        assert_eq!(device.folder_sync(ACTIVE, SyncKey(0)), Ok(SyncKey(1)));
    }

    #[test]
    fn keys_are_monotonic_and_bound_to_their_scope() {
        let mut device = provisioned();
        assert_eq!(
            device.folder_sync(ACTIVE, SyncKey(9)),
            Err(Error::InvalidFolderSyncKey)
        );
        let folder = device.folder_sync(ACTIVE, SyncKey(0)).unwrap();
        assert_eq!(
            device.sync(ACTIVE, "inbox", folder, 1),
            Err(Error::InvalidSyncKey)
        );
        let inbox = device
            .sync(ACTIVE, "inbox", SyncKey(0), 1)
            .unwrap()
            .sync_key;
        let sent = device.sync(ACTIVE, "sent", SyncKey(0), 1).unwrap().sync_key;
        assert!(folder.0 > 0 && inbox.0 > folder.0 && sent.0 > inbox.0);
        for bad in [SyncKey(0), folder, sent, SyncKey(u64::MAX)] {
            assert_eq!(
                device.sync(ACTIVE, "inbox", bad, 1),
                Err(Error::InvalidSyncKey)
            );
        }
        assert_eq!(
            device.folder_sync(ACTIVE, inbox),
            Err(Error::InvalidFolderSyncKey)
        );
        let next = device.sync(ACTIVE, "inbox", inbox, 1).unwrap().sync_key;
        assert_eq!(next, SyncKey(sent.0 + 1));
        assert_eq!(
            device.sync(ACTIVE, "inbox", inbox, 1),
            Err(Error::InvalidSyncKey)
        );
        assert!(device.folder_sync(ACTIVE, folder).unwrap().0 > next.0);
        assert_eq!(
            device.folder_sync(ACTIVE, folder),
            Err(Error::InvalidFolderSyncKey)
        );
        assert!(device.sync(ACTIVE, "sent", sent, 1).is_ok());
    }

    #[test]
    fn reset_accepts_zero_without_reissuing_old_keys() {
        let mut device = provisioned();
        let folder = device.folder_sync(ACTIVE, SyncKey(0)).unwrap();
        let inbox = device
            .sync(ACTIVE, "inbox", SyncKey(0), 1)
            .unwrap()
            .sync_key;
        device.reset_sync_key(Some("inbox"));
        assert_eq!(
            device.sync(ACTIVE, "inbox", inbox, 1),
            Err(Error::InvalidSyncKey)
        );
        let fresh = device
            .sync(ACTIVE, "inbox", SyncKey(0), 1)
            .unwrap()
            .sync_key;
        assert!(fresh.0 > inbox.0);
        let current = device.folder_sync(ACTIVE, folder).unwrap();
        assert!(current.0 > fresh.0);
        device.reset_sync_key(None);
        let stale = device.folder_sync(ACTIVE, current).unwrap_err();
        assert_eq!(stale.status(), Some(9));
        assert!(device.folder_sync(ACTIVE, SyncKey(0)).unwrap().0 > current.0);
        assert!(device.sync(ACTIVE, "inbox", fresh, 1).is_ok());
    }

    #[test]
    fn bad_inputs_do_not_consume_keys_and_windows_are_capped() {
        let mut device = provisioned();
        assert_eq!(
            device.sync(ACTIVE, "", SyncKey(0), 1),
            Err(Error::InvalidCollection)
        );
        assert_eq!(
            device.sync(ACTIVE, "inbox", SyncKey(0), 0),
            Err(Error::InvalidWindowSize)
        );
        let mut key = SyncKey(0);
        for size in [1, MAX_WINDOW_SIZE, MAX_WINDOW_SIZE + 1, u32::MAX] {
            let result = device.sync(ACTIVE, "inbox", key, size).unwrap();
            assert_eq!(result.window_size, size.min(MAX_WINDOW_SIZE));
            assert_eq!(result.sync_key, SyncKey(key.0 + 1));
            key = result.sync_key;
        }
    }

    #[test]
    fn ping_reports_the_nearest_boundary() {
        let device = provisioned();
        for seconds in [MIN_HEARTBEAT_SECONDS, MAX_HEARTBEAT_SECONDS] {
            assert_eq!(device.ping(ACTIVE, seconds), Ok(seconds));
        }
        for (seconds, retry_seconds) in [
            (0, MIN_HEARTBEAT_SECONDS),
            (MIN_HEARTBEAT_SECONDS - 1, MIN_HEARTBEAT_SECONDS),
            (MAX_HEARTBEAT_SECONDS + 1, MAX_HEARTBEAT_SECONDS),
            (u32::MAX, MAX_HEARTBEAT_SECONDS),
        ] {
            let error = device.ping(ACTIVE, seconds).unwrap_err();
            assert_eq!(error, Error::InvalidHeartbeat { retry_seconds });
            assert_eq!(error.status(), Some(5));
        }
    }

    #[test]
    fn item_operations_validate_the_entire_batch() {
        let device = provisioned();
        let attachment = ItemOperation::FetchAttachment {
            file_reference: "part",
        };
        assert_eq!(device.item_operations(ACTIVE, &[FETCH, attachment]), Ok(()));
        assert_eq!(
            device.item_operations(ACTIVE, &[FETCH; MAX_ITEM_OPERATIONS]),
            Ok(())
        );
        let invalid = Err(Error::InvalidItemOperations);
        assert_eq!(device.item_operations(ACTIVE, &[]), invalid);
        assert_eq!(
            device.item_operations(ACTIVE, &[FETCH; MAX_ITEM_OPERATIONS + 1]),
            invalid
        );
        for bad in [
            ItemOperation::Fetch {
                collection_id: "",
                server_id: "item",
            },
            ItemOperation::Fetch {
                collection_id: "inbox",
                server_id: "",
            },
            ItemOperation::FetchAttachment { file_reference: "" },
        ] {
            assert_eq!(device.item_operations(ACTIVE, &[FETCH, bad]), invalid);
        }
    }

    #[test]
    fn wipe_cannot_skip_reverse_or_reopen_a_state() {
        let mut device = provisioned();
        assert_eq!(device.remote_wipe(), RemoteWipe::None);
        assert_eq!(device.complete_wipe(), Err(Error::InvalidWipeTransition));
        assert_eq!(
            device.provision(Provision::AckRemoteWipe),
            Err(Error::InvalidWipeTransition)
        );
        assert_eq!(device.request_wipe(), Ok(()));
        assert_eq!(device.remote_wipe(), RemoteWipe::Pending);
        assert_eq!(device.complete_wipe(), Err(Error::InvalidWipeTransition));
        assert_eq!(device.request_wipe(), Err(Error::InvalidWipeTransition));
        assert_blocked(
            &mut device,
            ACTIVE,
            Error::DeviceBlocked(RemoteWipe::Pending),
        );
        assert_eq!(
            device.provision(Provision::RequestPolicy),
            Ok(ProvisionResponse::RemoteWipe)
        );
        assert_eq!(
            device.provision(Provision::AckRemoteWipe),
            Ok(ProvisionResponse::WipeAcked)
        );
        for state in [RemoteWipe::Acked, RemoteWipe::Wiped] {
            assert_eq!(device.remote_wipe(), state);
            assert_blocked(&mut device, ACTIVE, Error::DeviceBlocked(state));
            assert_eq!(device.request_wipe(), Err(Error::InvalidWipeTransition));
            assert_eq!(
                device.provision(Provision::RequestPolicy),
                Err(Error::DeviceBlocked(state))
            );
            assert_eq!(
                device.provision(Provision::AckRemoteWipe),
                Err(Error::DeviceBlocked(state))
            );
            if state == RemoteWipe::Acked {
                assert_eq!(device.complete_wipe(), Ok(()));
            }
        }
        assert_eq!(device.complete_wipe(), Err(Error::InvalidWipeTransition));
    }

    #[test]
    fn wipe_preempts_an_outstanding_policy_offer() {
        let mut device = DeviceState::default();
        device.provision(Provision::RequestPolicy).unwrap();
        device.request_wipe().unwrap();
        assert_eq!(
            device.provision(Provision::AckPolicy(PolicyKey(1))),
            Err(Error::DeviceBlocked(RemoteWipe::Pending))
        );
        assert_eq!(
            device.provision(Provision::RequestPolicy),
            Ok(ProvisionResponse::RemoteWipe)
        );
    }

    #[test]
    fn exhausted_sync_keys_never_wrap_to_zero() {
        let mut device = provisioned();
        device.last_issued = SyncKey(u64::MAX);
        assert_eq!(
            device.folder_sync(ACTIVE, SyncKey(0)),
            Err(Error::KeyExhausted)
        );
        assert_eq!(
            device.sync(ACTIVE, "inbox", SyncKey(0), 1),
            Err(Error::KeyExhausted)
        );
        assert_eq!(device.hierarchy, SyncKey(0));
        assert!(device.collections.is_empty());
    }

    #[test]
    fn renewal_needs_room_for_both_keys_before_replacing_the_active_policy() {
        let mut device = provisioned();
        for key in [PolicyKey(u32::MAX - 1), PolicyKey(u32::MAX)] {
            device.policy = Policy::Active(key);
            assert_eq!(
                device.provision(Provision::RequestPolicy),
                Err(Error::KeyExhausted)
            );
            assert_eq!(device.ping(key, 300), Ok(300));
        }
    }
}

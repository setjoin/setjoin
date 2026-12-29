//! ActiveSync command transitions for one authenticated device and mailbox.
//!
//! The caller owns persistence, collection authorization and the actual data
//! operations. Stage transitions on a clone and commit the new state, item
//! mutations and Add receipts together after successful response encoding.
//! For bidirectional Sync use DeviceState::enroll and sync_commands. The
//! read-only adapter also supports the original single-partnership profile.
//! Ping returns the interval to wait. ItemOperations validates a batch before
//! the caller executes any fetch.
#![forbid(unsafe_code)]

use crate::autodiscover::validate_email;
use crate::eas_activesync_air_filter::UtcDateTime;
use crate::eas_meeting_response::{MAX_CLIENT_ID_BYTES, MAX_ID_BYTES};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_WINDOW_SIZE: u32 = 512;
pub const MAX_SYNC_COMMANDS: usize = 100;
const MAX_FIELD_BYTES: usize = 2048;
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

/// Trusted server identities, independent of the client-supplied CollectionId.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DeviceBinding {
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub device_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectionClass {
    Mail,
    Calendar,
    Contacts,
}

/// Decoded Stage A fields. Reject duplicate or unsupported wire fields before
/// constructing these values. Calendar times are a single UTC interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ApplicationData<'a> {
    Mail {
        subject: Option<&'a str>,
        read: Option<bool>,
    },
    Calendar {
        subject: Option<&'a str>,
        times: Option<(UtcDateTime, UtcDateTime)>,
    },
    Contacts {
        first_name: Option<&'a str>,
        last_name: Option<&'a str>,
        email: Option<&'a str>,
    },
}

/// The variant fixes which identifiers and ApplicationData are legal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncCommand<'a> {
    Add {
        client_id: &'a str,
        data: ApplicationData<'a>,
    },
    Change {
        server_id: &'a str,
        data: ApplicationData<'a>,
    },
    Delete {
        server_id: &'a str,
    },
    SoftDelete {
        server_id: &'a str,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SyncRequest<'a> {
    pub collection_id: &'a str,
    pub sync_key: SyncKey,
    pub window_size: u32,
    pub commands: &'a [SyncCommand<'a>],
}

/// Original Add content and its committed ServerId, even after later edits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddReceipt<'a> {
    pub data: ApplicationData<'a>,
    pub server_id: &'a str,
}

/// Server evidence for exactly one authorized collection. Resolve all targeted
/// ServerIds (including receipt targets) and case-sensitive ClientIds in this
/// scope on every attempt, including after a cursor reset. Never populate
/// these maps from the request.
pub struct Collection<'a> {
    pub binding: DeviceBinding,
    pub collection_id: &'a str,
    pub class: CollectionClass,
    pub server_ids: BTreeSet<&'a str>,
    pub receipts: BTreeMap<&'a str, AddReceipt<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncAction<'a> {
    Apply(SyncCommand<'a>),
    /// Respond with the original correlation without applying a second Add.
    AlreadyAdded {
        client_id: &'a str,
        server_id: &'a str,
    },
}

#[derive(Debug, Eq, PartialEq)]
pub struct SyncPlan<'a> {
    pub window: SyncWindow,
    pub actions: Vec<SyncAction<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidFolderSyncKey,
    InvalidSyncKey,
    InvalidPolicyKey,
    InvalidCollection,
    InvalidWindowSize,
    TooManyCommands,
    InvalidApplicationData,
    InvalidClientId,
    InvalidServerId,
    DuplicateCommand,
    InvalidHeartbeat { retry_seconds: u32 },
    InvalidItemOperations,
    DeviceBlocked(RemoteWipe),
    InvalidWipeTransition,
    KeyExhausted,
}

impl Error {
    /// Command-specific EAS Status where defined by these transitions.
    /// Status 3 requires a full collection resync with a reset cursor.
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

pub(crate) fn valid_id(id: &str) -> bool {
    id.len() <= MAX_ID_BYTES
        && !id.is_empty()
        && id != "0"
        && !id.contains(|c: char| c.is_control() || c.is_whitespace())
}

fn valid_field(value: &str) -> bool {
    value.len() <= MAX_FIELD_BYTES && !value.trim().is_empty() && !value.contains(char::is_control)
}

impl ApplicationData<'_> {
    /// Check class and field constraints even when a tombstone precludes a write.
    pub fn validate(self, class: CollectionClass, adding: bool) -> Result<(), Error> {
        let valid = match (class, self) {
            (CollectionClass::Mail, Self::Mail { subject, read }) => {
                subject.is_none_or(valid_field)
                    && (subject.is_some() || (!adding && read.is_some()))
            }
            (CollectionClass::Calendar, Self::Calendar { subject, times }) => {
                subject.is_none_or(valid_field)
                    && times.is_none_or(|(start, end)| start < end)
                    && (times.is_some() || (!adding && subject.is_some()))
            }
            (
                CollectionClass::Contacts,
                Self::Contacts {
                    first_name,
                    last_name,
                    email,
                },
            ) => {
                let fields = [first_name, last_name, email];
                fields.iter().any(Option::is_some)
                    && fields.into_iter().flatten().all(valid_field)
                    && email.is_none_or(|address| validate_email(address).is_ok())
            }
            _ => false,
        };
        if !valid {
            return Err(Error::InvalidApplicationData);
        }
        Ok(())
    }
}

impl Collection<'_> {
    fn check_target(&self, server_id: &str) -> Result<(), Error> {
        if !valid_id(server_id) || !self.server_ids.contains(server_id) {
            return Err(Error::InvalidServerId);
        }
        Ok(())
    }

    fn plan<'a>(&'a self, commands: &[SyncCommand<'a>]) -> Result<Vec<SyncAction<'a>>, Error> {
        if commands.len() > MAX_SYNC_COMMANDS {
            return Err(Error::TooManyCommands);
        }
        let mut clients = BTreeSet::new();
        let mut targets = BTreeSet::new();
        let mut actions = Vec::with_capacity(commands.len());
        for &command in commands {
            match command {
                SyncCommand::Add { client_id, data } => {
                    if client_id.is_empty()
                        || client_id.len() > MAX_CLIENT_ID_BYTES
                        || !client_id.bytes().all(|b| b.is_ascii_graphic())
                    {
                        return Err(Error::InvalidClientId);
                    }
                    if !clients.insert(client_id) {
                        return Err(Error::DuplicateCommand);
                    }
                    data.validate(self.class, true)?;
                    if let Some(receipt) = self.receipts.get(client_id) {
                        if receipt.data != data {
                            return Err(Error::InvalidClientId);
                        }
                        self.check_target(receipt.server_id)?;
                        actions.push(SyncAction::AlreadyAdded {
                            client_id,
                            server_id: receipt.server_id,
                        });
                        continue;
                    }
                }
                SyncCommand::Change { server_id, .. }
                | SyncCommand::Delete { server_id }
                | SyncCommand::SoftDelete { server_id } => {
                    self.check_target(server_id)?;
                    if !targets.insert(server_id) {
                        return Err(Error::DuplicateCommand);
                    }
                    if let SyncCommand::Change { data, .. } = command {
                        data.validate(self.class, false)?;
                    }
                }
            }
            actions.push(SyncAction::Apply(command));
        }
        Ok(actions)
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
enum Policy {
    #[default]
    Unprovisioned,
    Offered(PolicyKey),
    Active(PolicyKey),
}

#[derive(Clone, Copy, Debug, Default)]
struct Cursor {
    key: SyncKey,
    class: Option<CollectionClass>,
}

/// Serialize updates per partnership. The hierarchy and all collections share
/// one issuer, which survives cursor resets and policy renewal.
#[derive(Clone, Debug, Default)]
pub struct DeviceState {
    binding: Option<DeviceBinding>,
    policy: Policy,
    wipe: RemoteWipe,
    last_issued: SyncKey,
    hierarchy: SyncKey,
    collections: BTreeMap<String, Cursor>,
}

impl DeviceState {
    /// Allocate a disjoint key range for a new authenticated partnership.
    /// Serialize and persist one high-water mark across *all* enrollments,
    /// starting at zero. Never recycle a range, even after wipe or re-enrollment.
    /// The upper 32 bits identify the enrollment and the lower 32 count issues.
    /// Range zero is reserved for the original read-only adapter.
    pub fn enroll(binding: DeviceBinding, last_enrollment: &mut u32) -> Result<Self, Error> {
        if binding.tenant_id <= 0 || binding.mailbox_id <= 0 || binding.device_id <= 0 {
            return Err(Error::InvalidSyncKey);
        }
        let enrollment = last_enrollment.checked_add(1).ok_or(Error::KeyExhausted)?;
        *last_enrollment = enrollment;
        Ok(Self {
            binding: Some(binding),
            last_issued: SyncKey(u64::from(enrollment) << 32),
            ..Self::default()
        })
    }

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
        let next = last.checked_add(1).ok_or(Error::KeyExhausted)?;
        if next >> 32 != last >> 32 {
            return Err(Error::KeyExhausted);
        }
        self.last_issued = SyncKey(next);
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
        let cursor = self.check_cursor(collection_id, key, window_size)?;
        self.advance(collection_id, cursor.class, window_size)
    }

    /// Validate the complete collection before issuing a key. Key zero only
    /// initializes a cursor. A retry must use a current key, even if the
    /// caller has a receipt for every Add in the batch.
    pub fn sync_commands<'a>(
        &mut self,
        policy: PolicyKey,
        collection: &'a Collection<'_>,
        request: SyncRequest<'a>,
    ) -> Result<SyncPlan<'a>, Error> {
        self.authorize(policy)?;
        if self.binding != Some(collection.binding)
            || request.collection_id != collection.collection_id
        {
            return Err(Error::InvalidSyncKey);
        }
        let cursor =
            self.check_cursor(request.collection_id, request.sync_key, request.window_size)?;
        if cursor.class.is_some_and(|class| class != collection.class)
            || (request.sync_key == SyncKey(0) && !request.commands.is_empty())
        {
            return Err(Error::InvalidSyncKey);
        }
        let actions = collection.plan(request.commands)?;
        let window = self.advance(
            request.collection_id,
            Some(collection.class),
            request.window_size,
        )?;
        Ok(SyncPlan { window, actions })
    }

    fn check_cursor(
        &self,
        collection_id: &str,
        key: SyncKey,
        window_size: u32,
    ) -> Result<Cursor, Error> {
        if !valid_id(collection_id) {
            return Err(Error::InvalidCollection);
        }
        let cursor = self
            .collections
            .get(collection_id)
            .copied()
            .unwrap_or_default();
        if key != cursor.key {
            return Err(Error::InvalidSyncKey);
        }
        if window_size == 0 {
            return Err(Error::InvalidWindowSize);
        }
        Ok(cursor)
    }

    fn advance(
        &mut self,
        collection_id: &str,
        class: Option<CollectionClass>,
        window_size: u32,
    ) -> Result<SyncWindow, Error> {
        let sync_key = self.issue_sync_key()?;
        self.collections.insert(
            collection_id.to_owned(),
            Cursor {
                key: sync_key,
                class,
            },
        );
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
                } => valid_id(collection_id) && valid_id(server_id),
                ItemOperation::FetchAttachment { file_reference } => {
                    crate::eas_attachment_fetch::FetchRequest::item_operations(file_reference, None)
                        .is_ok()
                }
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
        activate(DeviceState::default())
    }

    fn activate(mut device: DeviceState) -> DeviceState {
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

    const OWNER: DeviceBinding = DeviceBinding {
        tenant_id: 1,
        mailbox_id: 2,
        device_id: 3,
    };
    const MAIL: ApplicationData<'static> = ApplicationData::Mail {
        subject: Some("Draft"),
        read: None,
    };
    const ADD: SyncCommand<'static> = SyncCommand::Add {
        client_id: "A1",
        data: MAIL,
    };
    const INITIAL: SyncRequest<'static> = SyncRequest {
        collection_id: "inbox",
        sync_key: SyncKey(0),
        window_size: 1,
        commands: &[],
    };

    fn inbox() -> Collection<'static> {
        Collection {
            binding: OWNER,
            collection_id: INITIAL.collection_id,
            class: CollectionClass::Mail,
            server_ids: BTreeSet::from(["one", "two", "three"]),
            receipts: BTreeMap::new(),
        }
    }

    fn enrolled() -> DeviceState {
        let mut last = 0;
        activate(DeviceState::enroll(OWNER, &mut last).unwrap())
    }

    fn start(device: &mut DeviceState, collection: &Collection<'_>) -> SyncRequest<'static> {
        let plan = device.sync_commands(ACTIVE, collection, INITIAL).unwrap();
        assert!(plan.actions.is_empty());
        assert_ne!(plan.window.sync_key, SyncKey(0));
        SyncRequest {
            sync_key: plan.window.sync_key,
            ..INITIAL
        }
    }

    fn assert_resync(result: Result<SyncPlan<'_>, Error>) {
        let error = result.unwrap_err();
        assert_eq!(error, Error::InvalidSyncKey);
        assert_eq!(error.status(), Some(3));
    }

    #[test]
    fn simultaneous_first_keys_are_distinct_across_partnerships_and_collections() {
        let mut last = 0;
        let mut device = activate(DeviceState::enroll(OWNER, &mut last).unwrap());
        let collection = inbox();
        let current = start(&mut device, &collection);
        assert_resync(provisioned().sync_commands(ACTIVE, &collection, INITIAL));
        for binding in [
            DeviceBinding {
                tenant_id: 9,
                ..OWNER
            },
            DeviceBinding {
                mailbox_id: 9,
                ..OWNER
            },
            DeviceBinding {
                device_id: 9,
                ..OWNER
            },
        ] {
            let other = Collection { binding, ..inbox() };
            let mut peer = activate(DeviceState::enroll(binding, &mut last).unwrap());
            let foreign = start(&mut peer, &other);
            assert_ne!(current.sync_key, foreign.sync_key);
            // Wrong evidence with the correct key, and vice versa.
            assert_resync(device.sync_commands(ACTIVE, &other, current));
            assert_resync(device.sync_commands(ACTIVE, &collection, foreign));
            assert_resync(peer.sync_commands(ACTIVE, &other, current));
        }
        let sent = Collection {
            collection_id: "sent",
            ..inbox()
        };
        let request = SyncRequest {
            collection_id: "sent",
            ..INITIAL
        };
        let sent_key = device
            .sync_commands(ACTIVE, &sent, request)
            .unwrap()
            .window
            .sync_key;
        assert_resync(device.sync_commands(ACTIVE, &sent, current));
        for sync_key in [
            SyncKey(0),
            sent_key,
            SyncKey(sent_key.0 + 1),
            SyncKey(u64::MAX),
        ] {
            let request = SyncRequest {
                sync_key,
                ..current
            };
            assert_resync(device.sync_commands(ACTIVE, &collection, request));
        }
        let next = device.sync_commands(ACTIVE, &collection, current).unwrap();
        assert_eq!(next.window.sync_key.0, sent_key.0 + 1);
        assert_resync(device.sync_commands(ACTIVE, &collection, current));
        device.reset_sync_key(Some("inbox"));
        assert!(start(&mut device, &collection).sync_key.0 > next.window.sync_key.0);
    }

    #[test]
    fn enrollment_and_cursor_exhaustion_do_not_enter_another_range() {
        let mut last = u32::MAX;
        assert_eq!(
            DeviceState::enroll(OWNER, &mut last).unwrap_err(),
            Error::KeyExhausted
        );
        let mut device = enrolled();
        device.last_issued = SyncKey((2_u64 << 32) - 1);
        assert_eq!(
            device.sync_commands(ACTIVE, &inbox(), INITIAL),
            Err(Error::KeyExhausted)
        );
        assert_eq!(
            device.folder_sync(ACTIVE, SyncKey(0)),
            Err(Error::KeyExhausted)
        );
        assert!(device.collections.is_empty());
    }

    #[test]
    fn all_classes_validate_each_command_and_keep_delete_kinds_distinct() {
        let start_time = UtcDateTime::new(2026, 12, 28, 0).unwrap();
        let end_time = UtcDateTime::new(2026, 12, 28, 1).unwrap();
        for (class, data, patch) in [
            (
                CollectionClass::Mail,
                MAIL,
                ApplicationData::Mail {
                    subject: None,
                    read: Some(false),
                },
            ),
            (
                CollectionClass::Calendar,
                ApplicationData::Calendar {
                    subject: None,
                    times: Some((start_time, end_time)),
                },
                ApplicationData::Calendar {
                    subject: Some("Rescheduled"),
                    times: None,
                },
            ),
            (
                CollectionClass::Contacts,
                ApplicationData::Contacts {
                    first_name: Some("Ada"),
                    last_name: None,
                    email: None,
                },
                ApplicationData::Contacts {
                    first_name: None,
                    last_name: None,
                    email: Some("a@example.org"),
                },
            ),
        ] {
            let mut device = enrolled();
            let collection = Collection { class, ..inbox() };
            let current = start(&mut device, &collection);
            let commands = [
                SyncCommand::Add {
                    client_id: "A",
                    data,
                },
                SyncCommand::Change {
                    server_id: "one",
                    data: patch,
                },
                SyncCommand::Delete { server_id: "two" },
                SyncCommand::SoftDelete { server_id: "three" },
            ];
            let request = SyncRequest {
                commands: &commands,
                ..current
            };
            let plan = device.sync_commands(ACTIVE, &collection, request).unwrap();
            assert_eq!(plan.actions, commands.map(SyncAction::Apply));
            assert_eq!(plan.window.sync_key.0, current.sync_key.0 + 1);
        }
    }

    #[test]
    fn add_retry_uses_the_original_receipt_only_with_a_current_key_and_same_payload() {
        let mut device = enrolled();
        let mut collection = inbox();
        let initial_add = SyncRequest {
            commands: &[ADD],
            ..INITIAL
        };
        assert_eq!(
            device.sync_commands(ACTIVE, &collection, initial_add),
            Err(Error::InvalidSyncKey)
        );
        let current = start(&mut device, &collection);
        let request = SyncRequest {
            commands: &[ADD],
            ..current
        };
        let first = device.sync_commands(ACTIVE, &collection, request).unwrap();
        assert_eq!(first.actions, [SyncAction::Apply(ADD)]);
        collection.receipts.insert(
            "A1",
            AddReceipt {
                data: MAIL,
                server_id: "one",
            },
        );
        assert_eq!(
            device.sync_commands(ACTIVE, &collection, request),
            Err(Error::InvalidSyncKey)
        );
        device.reset_sync_key(Some("inbox"));
        let fresh = start(&mut device, &collection);
        let changed = SyncCommand::Add {
            client_id: "A1",
            data: ApplicationData::Mail {
                subject: Some("Different"),
                read: None,
            },
        };
        let conflict = SyncRequest {
            commands: &[changed],
            ..fresh
        };
        assert_eq!(
            device.sync_commands(ACTIVE, &collection, conflict),
            Err(Error::InvalidClientId)
        );
        let distinct = SyncCommand::Add {
            client_id: "a1",
            data: MAIL,
        };
        let retry = SyncRequest {
            commands: &[ADD, distinct],
            ..fresh
        };
        collection.server_ids.remove("one");
        assert_eq!(
            device.sync_commands(ACTIVE, &collection, retry),
            Err(Error::InvalidServerId)
        );
        collection.server_ids.insert("one");
        let plan = device.sync_commands(ACTIVE, &collection, retry).unwrap();
        assert_eq!(
            plan.actions,
            [
                SyncAction::AlreadyAdded {
                    client_id: "A1",
                    server_id: "one"
                },
                SyncAction::Apply(distinct),
            ]
        );
    }

    #[test]
    fn bad_targets_and_duplicate_commands_reject_the_whole_batch_without_advancing() {
        let mut device = enrolled();
        let collection = inbox();
        let current = start(&mut device, &collection);
        let sent = Collection {
            collection_id: "sent",
            server_ids: BTreeSet::from(["sent-only"]),
            ..inbox()
        };
        let too_long = "s".repeat(MAX_ID_BYTES + 1);
        for server_id in ["", "0", "bad\n", &too_long, "unknown", "sent-only"] {
            for command in [
                SyncCommand::Change {
                    server_id,
                    data: MAIL,
                },
                SyncCommand::Delete { server_id },
                SyncCommand::SoftDelete { server_id },
            ] {
                let request = SyncRequest {
                    commands: &[ADD, command],
                    ..current
                };
                assert_eq!(
                    device.sync_commands(ACTIVE, &collection, request),
                    Err(Error::InvalidServerId)
                );
                if server_id == "sent-only" {
                    assert!(sent.plan(&[command]).is_ok());
                }
            }
        }
        for commands in [
            [ADD, ADD],
            [
                SyncCommand::Delete { server_id: "one" },
                SyncCommand::SoftDelete { server_id: "one" },
            ],
        ] {
            let request = SyncRequest {
                commands: &commands,
                ..current
            };
            assert_eq!(
                device.sync_commands(ACTIVE, &collection, request),
                Err(Error::DuplicateCommand)
            );
        }
        for client_id in ["", "a b", "\0", &"a".repeat(MAX_CLIENT_ID_BYTES + 1)] {
            let command = SyncCommand::Add {
                client_id,
                data: MAIL,
            };
            assert_eq!(collection.plan(&[command]), Err(Error::InvalidClientId));
        }
        let plan = device.sync_commands(ACTIVE, &collection, current).unwrap();
        assert_eq!(plan.window.sync_key.0, current.sync_key.0 + 1);
    }

    #[test]
    fn wrong_class_empty_and_malformed_fields_are_rejected_for_add_and_change() {
        let mut device = enrolled();
        let current = start(&mut device, &inbox());
        let calendar = Collection {
            class: CollectionClass::Calendar,
            ..inbox()
        };
        assert_eq!(
            device.sync_commands(ACTIVE, &calendar, current),
            Err(Error::InvalidSyncKey)
        );
        let t = UtcDateTime::new(2026, 12, 28, 0).unwrap();
        let long = "x".repeat(MAX_FIELD_BYTES + 1);
        for (class, data) in [
            (CollectionClass::Calendar, MAIL),
            (CollectionClass::Contacts, MAIL),
            (
                CollectionClass::Mail,
                ApplicationData::Calendar {
                    subject: Some("Event"),
                    times: None,
                },
            ),
            (
                CollectionClass::Mail,
                ApplicationData::Mail {
                    subject: None,
                    read: None,
                },
            ),
            (
                CollectionClass::Mail,
                ApplicationData::Mail {
                    subject: Some("a\nb"),
                    read: Some(true),
                },
            ),
            (
                CollectionClass::Mail,
                ApplicationData::Mail {
                    subject: Some(&long),
                    read: None,
                },
            ),
            (
                CollectionClass::Calendar,
                ApplicationData::Calendar {
                    subject: None,
                    times: None,
                },
            ),
            (
                CollectionClass::Calendar,
                ApplicationData::Calendar {
                    subject: Some("Event"),
                    times: Some((t, t)),
                },
            ),
            (
                CollectionClass::Contacts,
                ApplicationData::Contacts {
                    first_name: None,
                    last_name: None,
                    email: None,
                },
            ),
            (
                CollectionClass::Contacts,
                ApplicationData::Contacts {
                    first_name: Some("Ada"),
                    last_name: None,
                    email: Some("bad@@example.org"),
                },
            ),
        ] {
            let collection = Collection { class, ..inbox() };
            for command in [
                SyncCommand::Add {
                    client_id: "A1",
                    data,
                },
                SyncCommand::Change {
                    server_id: "one",
                    data,
                },
            ] {
                assert_eq!(
                    collection.plan(&[command]),
                    Err(Error::InvalidApplicationData)
                );
            }
        }
    }

    #[test]
    fn window_and_upload_limits_are_independent_and_authorization_precedes_validation() {
        let mut device = enrolled();
        let collection = inbox();
        let mut current = start(&mut device, &collection);
        let zero = SyncRequest {
            window_size: 0,
            ..current
        };
        assert_eq!(
            device.sync_commands(PolicyKey(0), &collection, zero),
            Err(Error::InvalidPolicyKey)
        );
        assert_eq!(
            device.sync_commands(ACTIVE, &collection, zero),
            Err(Error::InvalidWindowSize)
        );
        let ids: Vec<_> = (0..=MAX_SYNC_COMMANDS).map(|id| id.to_string()).collect();
        let commands: Vec<_> = ids
            .iter()
            .map(|client_id| SyncCommand::Add {
                client_id,
                data: MAIL,
            })
            .collect();
        let oversized = SyncRequest {
            commands: &commands,
            ..current
        };
        assert_eq!(
            device.sync_commands(ACTIVE, &collection, oversized),
            Err(Error::TooManyCommands)
        );
        let batch = &commands[..MAX_SYNC_COMMANDS];
        for window_size in [1, MAX_WINDOW_SIZE, MAX_WINDOW_SIZE + 1, u32::MAX] {
            let request = SyncRequest {
                commands: batch,
                window_size,
                ..current
            };
            let plan = device.sync_commands(ACTIVE, &collection, request).unwrap();
            assert_eq!(plan.window.window_size, window_size.min(MAX_WINDOW_SIZE));
            assert_eq!(plan.actions.len(), MAX_SYNC_COMMANDS);
            assert_eq!(plan.window.sync_key.0, current.sync_key.0 + 1);
            current.sync_key = plan.window.sync_key;
        }
        device.request_wipe().unwrap();
        assert_eq!(
            device.sync_commands(ACTIVE, &collection, current),
            Err(Error::DeviceBlocked(RemoteWipe::Pending))
        );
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
    fn item_operations_apply_wire_limits_to_every_fetch() {
        use crate::eas_attachment_fetch::MAX_REFERENCE_BYTES;

        let device = provisioned();
        let id = "x".repeat(MAX_ID_BYTES);
        let reference = format!("a-{}", "_".repeat(MAX_REFERENCE_BYTES - 2));
        let fetch = ItemOperation::Fetch {
            collection_id: &id,
            server_id: &id,
        };
        let attachment = ItemOperation::FetchAttachment {
            file_reference: &reference,
        };
        assert_eq!(device.item_operations(ACTIVE, &[fetch, attachment]), Ok(()));

        for file_reference in ["a/b", "a%20b", "é", &format!("{reference}x")] {
            let bad = ItemOperation::FetchAttachment { file_reference };
            assert_eq!(
                device.item_operations(ACTIVE, &[fetch, bad]),
                Err(Error::InvalidItemOperations)
            );
        }
        for bad in ["0", "a b", "a\nb", &format!("{id}x")] {
            for (collection_id, server_id) in [(bad, "item"), ("inbox", bad)] {
                let op = ItemOperation::Fetch {
                    collection_id,
                    server_id,
                };
                assert_eq!(
                    device.item_operations(ACTIVE, &[attachment, op]),
                    Err(Error::InvalidItemOperations)
                );
            }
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

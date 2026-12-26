//! Notes invalidations never enter the attachable scope index. The connection
//! ID and download ID are independent generations, never reassigned on reuse.
use super::{
    send_control_or_restart, ActorId, ControlMessage, ControlTarget, HubConnectionGuard,
    RevocationScopeKind, Row, ScopeRevokedWire, SyncRead, SyncWakeupHub, ATTACH_AUTH_DEADLINE,
};
use futures_util::{stream, StreamExt};
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex, MutexGuard, PoisonError, Weak,
    },
    time::Duration,
};
use tokio_util::sync::CancellationToken;

const MAX_DOWNLOADS: usize = 2048;
const JOURNAL_PAGE: usize = 256;
const MAX_TRACKED: usize = 16_384;

pub type NotesSyncResolver = Arc<dyn Fn() -> Option<Arc<SyncWakeupHub>> + Send + Sync>;

#[derive(Default)]
pub(super) struct Delivery {
    online: AtomicBool,
    next_download: AtomicU64,
    downloads: Mutex<HashMap<u64, Transfer>>,
    // Only serializes overlapping resync requests. Ordinary bell delivery and
    // registration never wait on database work under this lock.
    resync: tokio::sync::Mutex<()>,
}

struct Transfer {
    user: i64,
    scope: Option<i64>,
    version: i64,
    _page: String,
    _attachment: String,
    cancel: CancellationToken,
}

impl Transfer {
    fn revoked_by(&self, event: &Event) -> bool {
        self.user == event.user && self.scope == Some(event.scope) && self.version < event.version
    }
}

/// Keep this registration in the response body, including lazy range bodies.
/// Dropping any response releases the slot even if the body was never polled.
pub struct NotesDownload {
    id: u64,
    hub: Weak<SyncWakeupHub>,
    cancel: CancellationToken,
}

impl NotesDownload {
    pub fn token(&self) -> CancellationToken {
        self.cancel.clone()
    }
}

impl Drop for NotesDownload {
    fn drop(&mut self) {
        if let Some(hub) = self.hub.upgrade() {
            hub.notes.downloads().remove(&self.id);
        }
        self.cancel.cancel();
    }
}

impl Delivery {
    fn downloads(&self) -> MutexGuard<'_, HashMap<u64, Transfer>> {
        self.downloads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    pub(super) fn set_online(&self, online: bool) {
        self.online.store(online, Ordering::Release);
        if !online {
            self.cancel_all();
        }
    }

    pub(super) fn cancel_all(&self) {
        self.cancel_where(|_, _| true);
    }

    fn cancel_where(&self, predicate: impl Fn(u64, &Transfer) -> bool) {
        let tokens: Vec<_> = self
            .downloads()
            .extract_if(|id, transfer| predicate(*id, transfer))
            .map(|(_, transfer)| transfer.cancel)
            .collect();
        for token in tokens {
            token.cancel();
        }
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Membership {
    scope_id: i64,
    acl_version: i64,
    role: String,
    can_download_attachments: bool,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Snapshot {
    high_water: i64,
    floor: i64,
    eligible: bool,
    memberships: Vec<Membership>,
}

impl Snapshot {
    fn parse(raw: &str) -> Option<Self> {
        let mut snapshot: Self = serde_json::from_str(raw).ok()?;
        let mut ids = HashSet::new();
        if snapshot.floor < 0
            || snapshot.high_water < 0
            || (!snapshot.eligible && !snapshot.memberships.is_empty())
            || snapshot.memberships.len() > MAX_TRACKED
            || snapshot.memberships.iter().any(|m| {
                m.scope_id <= 0
                    || m.acl_version <= 0
                    || !matches!(m.role.as_str(), "viewer" | "editor")
                    || !ids.insert(m.scope_id)
            })
        {
            return None;
        }
        // After the journal has been completely pruned, MAX(id) can be zero.
        snapshot.high_water = snapshot.high_water.max(snapshot.floor);
        Some(snapshot)
    }
}

pub(super) struct Event {
    id: i64,
    user: i64,
    scope: i64,
    version: i64,
    reason: String,
}

impl Event {
    pub(super) fn decode(row: &Row) -> Option<Self> {
        let event = Self {
            id: row.try_get(0).ok()?,
            user: row.try_get(1).ok()?,
            scope: row.try_get(3).ok()?,
            reason: row.try_get(5).ok()?,
            version: row.try_get(6).ok()?,
        };
        (row.try_get::<_, String>(2).ok()? == "notes"
            && row.try_get::<_, Option<i64>>(4).ok()?.is_none()
            && event.valid())
        .then_some(event)
    }

    fn valid(&self) -> bool {
        self.id > 0
            && self.user > 0
            && self.scope > 0
            && self.version > 0
            && matches!(
                self.reason.as_str(),
                "notes_member_revoked" | "notes_role_changed" | "notes_attachment_revoked"
            )
    }

    fn message(&self) -> ControlMessage {
        ControlMessage::ScopeRevoked(ScopeRevokedWire {
            scope_kind: RevocationScopeKind::Notes,
            scope_id: self.scope.to_string(),
            acl_version: Some(self.version.to_string()),
            subtree_anchor_id: None,
            reason: Some(self.reason.clone()),
        })
    }
}

#[derive(Default)]
pub(super) struct ConnectionState {
    // None while WS/SSE is waiting on the registration snapshot.
    registration_floor: Option<i64>,
    eligible: bool,
    delivery_watermark: i64,
    versions: HashMap<i64, i64>,
    terminal: HashSet<i64>,
    pending: HashSet<(i64, i64)>,
    seen: HashSet<i64>,
}

impl ConnectionState {
    fn install(&mut self, snapshot: Snapshot) {
        self.registration_floor = Some(snapshot.high_water);
        self.delivery_watermark = snapshot.high_water;
        self.eligible = snapshot.eligible;
        self.versions = snapshot
            .memberships
            .into_iter()
            .map(|m| (m.scope_id, m.acl_version))
            .collect();
    }

    fn reserve(&mut self, event: &Event) -> bool {
        let Some(floor) = self.registration_floor else {
            return false;
        };
        // For an observed grant, the version wins even when a lower journal
        // ID commits late. Unknown scopes at/below the floor are historical.
        if self.seen.contains(&event.id)
            || self.terminal.contains(&event.scope)
            || self
                .versions
                .get(&event.scope)
                .map_or(event.id <= floor, |version| event.version <= *version)
        {
            return false;
        }
        self.pending.insert((event.scope, event.version))
    }

    fn delivered(&mut self, event: &Event) {
        self.pending.remove(&(event.scope, event.version));
        self.delivery_watermark = self.delivery_watermark.max(event.id);
        self.seen.insert(event.id);
        self.versions
            .entry(event.scope)
            .and_modify(|v| *v = (*v).max(event.version))
            .or_insert(event.version);
        if event.reason == "notes_member_revoked" {
            self.terminal.insert(event.scope);
        }
    }
}

impl HubConnectionGuard {
    /// No inbound or outbound application traffic until the snapshot is
    /// installed. A concurrent signal forces a fresh read before admission.
    pub async fn initialize_notes(&self) -> bool {
        let hub = &self.hub;
        let user = {
            let reg = hub.registry.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(conn) = reg.connections.get(&self.id) else {
                return false;
            };
            if conn.is_guest || conn.notes.registration_floor.is_some() {
                return true;
            }
            conn.user_id
        };
        if !hub.wait_ready(ATTACH_AUTH_DEADLINE).await {
            return false;
        }
        for _ in 0..3 {
            let epoch = hub.revocation_signal_epoch.load(Ordering::Acquire);
            let Ok(Some(snapshot)) =
                tokio::time::timeout(ATTACH_AUTH_DEADLINE, hub.notes_snapshot(user)).await
            else {
                return false;
            };
            let mut reg = hub.registry.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(conn) = reg.connections.get_mut(&self.id) else {
                return false;
            };
            if conn.user_id != user || !hub.notes.online.load(Ordering::Acquire) {
                return false;
            }
            if epoch != hub.revocation_signal_epoch.load(Ordering::Acquire) {
                continue;
            }
            conn.notes.install(snapshot);
            return true;
        }
        false
    }
}

impl SyncWakeupHub {
    /// HTTP never needs a matching WebSocket. Callers reauthorize the exact
    /// page, attachment and generation after registration and before headers.
    pub async fn register_notes_download(
        self: &Arc<Self>,
        user_id: i64,
        member_scope_id: Option<i64>,
        acl_version: i64,
        page_id: String,
        attachment_id: String,
    ) -> Option<NotesDownload> {
        if user_id <= 0
            || acl_version < 0
            || member_scope_id.is_some_and(|s| s <= 0 || acl_version == 0)
            || !self.wait_ready(Duration::from_secs(2)).await
        {
            return None;
        }
        let mut downloads = self.notes.downloads();
        if !self.notes.online.load(Ordering::Acquire)
            || self.shutdown.is_cancelled()
            || downloads.len() >= MAX_DOWNLOADS
        {
            return None;
        }
        let id = self.notes.next_download.fetch_add(1, Ordering::Relaxed);
        let cancel = self.shutdown.child_token();
        downloads.insert(
            id,
            Transfer {
                user: user_id,
                scope: member_scope_id,
                version: acl_version,
                _page: page_id,
                _attachment: attachment_id,
                cancel: cancel.clone(),
            },
        );
        Some(NotesDownload {
            id,
            hub: Arc::downgrade(self),
            cancel,
        })
    }

    async fn notes_snapshot(&self, user: i64) -> Option<Snapshot> {
        let actor = ActorId::new(user).ok()?;
        let rows = self.read(SyncRead::NotesSnapshot(actor)).await.ok()?;
        let [row] = rows.as_slice() else { return None };
        Snapshot::parse(&row.try_get::<_, String>(0).ok()?)
    }

    pub(super) fn deliver_notes(&self, event: Event) {
        self.notes.cancel_where(|_, d| d.revoked_by(&event));

        let targets: Vec<(u64, ControlTarget)> = {
            let mut reg = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(ids) = reg.user_index.get(&event.user).cloned() else {
                return;
            };
            ids.into_iter()
                .filter_map(|id| {
                    let conn = reg.connections.get_mut(&id)?;
                    if conn.is_guest || conn.user_id != event.user || !conn.notes.reserve(&event) {
                        return None;
                    }
                    Some((id, (conn.control_tx.clone(), conn.restart_close.clone())))
                })
                .collect()
        };
        for (id, (tx, restart)) in targets {
            if !send_control_or_restart(&tx, &restart, event.message()) {
                continue;
            }
            let overflow = {
                let mut reg = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
                let Some(conn) = reg.connections.get_mut(&id) else {
                    continue;
                };
                conn.notes.delivered(&event);
                conn.notes.seen.len() > MAX_TRACKED || conn.notes.versions.len() > MAX_TRACKED
            };
            if overflow {
                restart("notes membership history saturated");
            }
        }
    }

    pub(super) async fn reconcile_notes(&self) {
        let _resync = self.notes.resync.lock().await;
        // Snapshot registration IDs before any I/O. Later connections and
        // transfers initialize with their own, possibly newer, authority.
        let mut users: HashMap<i64, Registrations> = HashMap::new();
        {
            let reg = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
            for (&user, ids) in &reg.user_index {
                for &id in ids {
                    let Some(conn) = reg.connections.get(&id) else {
                        continue;
                    };
                    if !conn.is_guest
                        && conn.user_id == user
                        && conn.notes.registration_floor.is_some()
                    {
                        users.entry(user).or_default().connections.push(id);
                    }
                }
            }
        }
        for (&id, transfer) in self.notes.downloads().iter() {
            users.entry(transfer.user).or_default().downloads.insert(id);
        }
        stream::iter(users)
            .for_each_concurrent(8, |(user, registrations)| async move {
                let ok = tokio::time::timeout(
                    ATTACH_AUTH_DEADLINE,
                    self.reconcile_notes_user(user, &registrations),
                )
                .await;
                if !matches!(ok, Ok(Some(()))) {
                    self.notes
                        .cancel_where(|id, _| registrations.downloads.contains(&id));
                    for id in registrations.connections {
                        self.restart_connection(id, "notes revocation history unavailable");
                    }
                }
            })
            .await;
    }

    async fn reconcile_notes_user(&self, user: i64, ids: &Registrations) -> Option<()> {
        let snapshot = self.notes_snapshot(user).await?;
        let active: HashMap<_, _> = snapshot
            .memberships
            .iter()
            .map(|m| (m.scope_id, m))
            .collect();
        self.notes.cancel_where(|id, d| {
            ids.downloads.contains(&id)
                && d.user == user
                && (!snapshot.eligible
                    || d.scope.is_some_and(|scope| {
                        active.get(&scope).is_none_or(|m| {
                            !m.can_download_attachments || m.acl_version != d.version
                        })
                    }))
        });
        let mut floor = snapshot.high_water;
        let mut missing = HashSet::new();
        {
            let reg = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
            for id in &ids.connections {
                let Some(conn) = reg.connections.get(id) else {
                    continue;
                };
                let state = &conn.notes;
                let registered = state.registration_floor?;
                if conn.user_id != user
                    || conn.is_guest
                    || state.eligible != snapshot.eligible
                    || snapshot.floor > registered
                    || state.delivery_watermark > snapshot.high_water
                {
                    return None;
                }
                floor = floor.min(registered);
                for (&scope, &version) in &state.versions {
                    if !state.terminal.contains(&scope)
                        && active.get(&scope).is_none_or(|m| m.acl_version > version)
                    {
                        missing.insert(scope);
                    }
                }
            }
        }
        // Include changed and disappeared scopes even below registration
        // floors. PostgreSQL sequence IDs are allocation, not commit, order.
        let missing: Vec<_> = missing.into_iter().collect();
        if floor < snapshot.high_water || !missing.is_empty() {
            let actor = ActorId::new(user).ok()?;
            let mut after = if missing.is_empty() { floor } else { 0 };
            loop {
                let rows = self
                    .read(SyncRead::NotesJournal {
                        actor,
                        after,
                        through: snapshot.high_water,
                        floor,
                        missing: &missing,
                    })
                    .await
                    .ok()?;
                for row in &rows {
                    let event = Event::decode(row)?;
                    if event.user != user || event.id <= after || event.id > snapshot.high_water {
                        return None;
                    }
                    after = event.id;
                    self.deliver_notes(event);
                }
                if rows.len() < JOURNAL_PAGE {
                    break;
                }
            }
        }

        // A mismatch after replay indicates a lost interval. Never invent a
        // terminal version or skip a downgrade merely because access remains.
        let mut reg = self.registry.lock().unwrap_or_else(PoisonError::into_inner);
        for id in &ids.connections {
            let Some(conn) = reg.connections.get_mut(id) else {
                continue;
            };
            let state = &mut conn.notes;
            if conn.user_id != user || conn.is_guest {
                return None;
            }
            if state.versions.iter().any(|(scope, version)| {
                !state.terminal.contains(scope)
                    && active.get(scope).is_none_or(|m| m.acl_version > *version)
            }) {
                return None;
            }
            for m in &snapshot.memberships {
                state.versions.entry(m.scope_id).or_insert(m.acl_version);
            }
        }
        Some(())
    }
}

#[derive(Default)]
struct Registrations {
    connections: Vec<u64>,
    downloads: HashSet<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sync_hub::ScopeKind;
    use serde_json::json;

    fn permission_change() -> Event {
        Event {
            id: 3,
            user: 123,
            scope: 74,
            version: 13,
            reason: "notes_attachment_revoked".to_owned(),
        }
    }

    #[test]
    fn notes_is_control_only_and_wire_numbers_are_decimal_strings() {
        assert_eq!(ScopeKind::parse("notes"), None);
        assert!(ScopeKind::try_from(RevocationScopeKind::Notes).is_err());
        for kind in [ScopeKind::Mailbox, ScopeKind::Space, ScopeKind::Channel] {
            assert_eq!(
                ScopeKind::try_from(RevocationScopeKind::from(kind)),
                Ok(kind)
            );
        }
        let mut event = permission_change();
        event.version = i64::MAX;
        let ControlMessage::ScopeRevoked(wire) = event.message() else {
            unreachable!()
        };
        assert_eq!(
            wire.to_event_json(),
            json!({
                "scopeKind": "notes", "scopeId": "74", "aclVersion": "9223372036854775807",
                "reason": "notes_attachment_revoked",
            })
        );
        assert!(wire.to_sse_frame().starts_with("event: scope_revoked"));
        event.reason = "mailbox_delegation_revoked".into();
        assert!(!event.valid());
        assert!(!Event {
            user: 0,
            ..permission_change()
        }
        .valid());
        assert!(!Event {
            scope: -1,
            ..permission_change()
        }
        .valid());
        assert!(!Event {
            version: 0,
            ..permission_change()
        }
        .valid());
    }

    #[test]
    fn known_versions_win_over_global_highwater_and_terminal_grants_do_not_reopen() {
        let event = permission_change();
        let mut state = ConnectionState::default();
        assert!(!state.reserve(&event));
        state.install(Snapshot::parse(r#"{"highWater":4000,"floor":0,"eligible":true,
            "memberships":[{"scopeId":74,"aclVersion":12,"role":"editor","canDownloadAttachments":true}]}"#).unwrap());
        assert!(!state.reserve(&Event {
            scope: 72,
            ..permission_change()
        }));
        assert!(state.reserve(&event));
        assert!(!state.reserve(&event));
        assert_eq!(state.versions.get(&74), Some(&12));
        state.delivered(&event);
        assert_eq!(state.versions.get(&74), Some(&13));
        assert!(!state.reserve(&event));
        let end = Event {
            id: 4,
            version: 14,
            reason: "notes_member_revoked".into(),
            ..permission_change()
        };
        assert!(state.reserve(&end));
        state.delivered(&end);
        assert!(!state.reserve(&Event {
            id: 4001,
            version: 15,
            ..permission_change()
        }));
        assert!(state.reserve(&Event {
            id: 4002,
            scope: 75,
            ..permission_change()
        }));
        let mut reconnect = ConnectionState::default();
        reconnect.install(Snapshot {
            high_water: 4002,
            floor: 0,
            eligible: true,
            memberships: vec![],
        });
        assert!(!reconnect.reserve(&end));
    }

    #[test]
    fn revoke_cancels_all_older_matching_transfers_without_any_push_registration() {
        let delivery = Delivery::default();
        let mut tokens = vec![];
        for (user, scope, version) in [
            (123, Some(74), 12),
            (123, Some(74), 11),
            (123, None, 0),
            (124, Some(74), 11),
            (123, Some(75), 11),
            (123, Some(74), 13),
        ] {
            let cancel = CancellationToken::new();
            delivery.downloads().insert(
                tokens.len() as u64,
                Transfer {
                    user,
                    scope,
                    version,
                    _page: "p".into(),
                    _attachment: "a".into(),
                    cancel: cancel.clone(),
                },
            );
            tokens.push(cancel);
        }
        delivery.cancel_where(|_, transfer| transfer.revoked_by(&permission_change()));
        assert!(tokens[..2].iter().all(CancellationToken::is_cancelled));
        assert!(tokens[2..].iter().all(|t| !t.is_cancelled()));
        assert_eq!(delivery.downloads().len(), 4);
        delivery.set_online(false);
        assert!(tokens.iter().all(CancellationToken::is_cancelled));
        assert!(delivery.downloads().is_empty());
    }
}

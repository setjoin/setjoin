//! Process-local revocation mirror and registry of stateful sessions (#678).
//!
//! Hoisted into `setjoin-authz` backed strictly by `AdminWorkerPool` (`setjoin_worker`,
//! `BYPASSRLS`) and `ListenHub` (`DirectListener` fallback when no shared hub is provided),
//! with zero `WorkerPool` dependency.

use jiff::Timestamp;
use setjoin_pg::{
    workers::{DirectListener, SessionRevocation},
    AdminWorkerPool, ListenEvent, ListenHub,
};
use std::{
    collections::HashMap,
    future::Future,
    sync::{Arc, Mutex, PoisonError, Weak},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;

pub type DenylistError = Box<dyn std::error::Error + Send + Sync>;
pub type CloseSession = Arc<dyn Fn() + Send + Sync>;

const RESYNC_TIMEOUT: Duration = Duration::from_secs(5);
const RESYNC_BACKOFF: [Duration; 3] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
];

async fn resync_with_retry<F, S>(
    mut refresh: impl FnMut() -> F,
    timeout: Duration,
    mut sleep: impl FnMut(Duration) -> S,
) where
    F: Future<Output = Result<(), DenylistError>>,
    S: Future<Output = ()>,
{
    let mut retries = RESYNC_BACKOFF.into_iter();
    while !matches!(tokio::time::timeout(timeout, refresh()).await, Ok(Ok(()))) {
        let Some(delay) = retries.next() else {
            eprintln!("session denylist: resync retries exhausted; keeping prior snapshot");
            return;
        };
        eprintln!("session denylist: resync failed; retrying in {delay:?}");
        sleep(delay).await;
    }
}

/// Scope=`all` protocol revocation record dispatched to attached protocol session
/// registries (IMAP, SMTP submission, LDAP) without introducing a crate cycle.
#[derive(Clone, Debug)]
pub struct ProtocolRevocationRow {
    pub user_id: i64,
    pub not_before: SystemTime,
    pub expires_at: Option<SystemTime>,
    pub scope_all: bool,
}

/// Zero-cycle sink implemented by protocol session registries (`setjoin-threat` / `setjoin-imap`).
pub trait ProtocolSessionSink: Send + Sync {
    fn reconcile(&self, rows: &[ProtocolRevocationRow]);
    fn apply(&self, row: &ProtocolRevocationRow);
}

struct LiveSession {
    user_id: i64,
    issued_at_nanos: i128,
    jti: String,
    family: String,
    close: CloseSession,
}

type RevocationIndex = HashMap<(i64, String, String), Vec<SessionRevocation>>;

#[derive(Default)]
struct DenylistState {
    rows: Vec<SessionRevocation>,
    protocol_rows: RevocationIndex,
    loaded: bool,
    listening: bool,
    next_session: u64,
    sessions: HashMap<u64, LiveSession>,
    protocol_registry: Option<Arc<dyn ProtocolSessionSink>>,
}

impl DenylistState {
    fn merge_snapshot(&mut self, mut rows: Vec<SessionRevocation>, now: i128) {
        prune_protocol_rows(self, now);
        for row in &rows {
            insert_revocation(&mut self.protocol_rows, row.clone(), now);
        }
        // Transactions can commit in reverse start order, so even a quiet
        // snapshot can omit a later cutoff. Keep each until dominated or expired.
        rows.append(&mut self.rows);
        self.rows = compact_rows(rows, now);
        self.loaded = true;
    }
}

/// Process-local revocation mirror and registry of stateful sessions.
///
/// The snapshot is fetched across tenants using only [`AdminWorkerPool`].
pub struct SessionDenylist {
    db: AdminWorkerPool,
    state: Arc<Mutex<DenylistState>>,
    refresh_gate: tokio::sync::Mutex<()>,
}

impl SessionDenylist {
    pub fn new(db: AdminWorkerPool) -> Self {
        Self {
            db,
            state: Arc::new(Mutex::new(DenylistState::default())),
            refresh_gate: tokio::sync::Mutex::new(()),
        }
    }

    /// Attach a protocol session registry (IMAP, SMTP submission, LDAP).
    pub fn attach_protocol(&self, registry: Arc<dyn ProtocolSessionSink>) {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        prune_protocol_rows(&mut state, utc_nanos(Timestamp::now()));
        let rows = state
            .protocol_rows
            .values()
            .flatten()
            .filter_map(protocol_row)
            .collect::<Vec<_>>();
        state.protocol_registry = Some(registry.clone());
        drop(state);
        registry.reconcile(&rows);
    }

    pub fn loaded(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .loaded
    }

    pub fn listening(&self) -> bool {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .listening
    }

    pub fn is_revoked(&self, user_id: i64, jti: &str, family: &str, issued_at: Timestamp) -> bool {
        let state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = utc_nanos(Timestamp::now());
        state.rows.iter().any(|row| {
            row.expires_at_nanos.is_none_or(|expires| expires > now)
                && matches_session(row, user_id, utc_nanos(issued_at), jti, family)
        })
    }

    /// A registration stays active until its handle is dropped or revoked.
    pub fn register_session(
        &self,
        user_id: i64,
        issued_at: Timestamp,
        jti: &str,
        family: &str,
        close: CloseSession,
    ) -> SessionRegistration {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if user_id <= 0 || utc_nanos(issued_at) == GO_ZERO_TIME {
            return SessionRegistration {
                state: Weak::new(),
                id: None,
            };
        }
        prune_protocol_rows(&mut state, utc_nanos(Timestamp::now()));
        if state
            .protocol_rows
            .values()
            .flatten()
            .any(|row| matches_session(row, user_id, utc_nanos(issued_at), jti, family))
        {
            drop(state);
            close();
            return SessionRegistration {
                state: Weak::new(),
                id: None,
            };
        }
        state.next_session += 1;
        let id = state.next_session;
        state.sessions.insert(
            id,
            LiveSession {
                user_id,
                issued_at_nanos: utc_nanos(issued_at),
                jti: jti.to_owned(),
                family: family.to_owned(),
                close,
            },
        );
        SessionRegistration {
            state: Arc::downgrade(&self.state),
            id: Some(id),
        }
    }

    /// Merge a successful read with all live revocations observed by this process.
    /// Failed reads leave the previous snapshot intact.
    pub async fn refresh_once(&self) -> Result<(), DenylistError> {
        let _guard = self.refresh_gate.lock().await;
        let rows = self
            .db
            .active_session_revocations()
            .await
            .map_err(|e| std::io::Error::other(e.message))?;
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        state.merge_snapshot(rows, utc_nanos(Timestamp::now()));
        let registry_snapshot = state.protocol_registry.as_ref().map(|registry| {
            let rows = state
                .protocol_rows
                .values()
                .flatten()
                .filter_map(protocol_row)
                .collect::<Vec<_>>();
            (registry.clone(), rows)
        });
        let closures = take_revoked_sessions(&mut state);
        drop(state);
        if let Some((registry, rows)) = registry_snapshot {
            registry.reconcile(&rows);
        }
        for close in closures {
            close();
        }
        Ok(())
    }

    fn apply_notification(&self, payload: &str) -> Result<(), DenylistError> {
        let value: serde_json::Value = serde_json::from_str(payload)?;
        let string = |key: &str| -> Result<&str, DenylistError> {
            match value.get(key) {
                None | Some(serde_json::Value::Null) => Ok(""),
                Some(serde_json::Value::String(value)) => Ok(value),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "invalid revocation field",
                )
                .into()),
            }
        };
        let user_id = match value.get("user_id") {
            None | Some(serde_json::Value::Null) => 0,
            Some(value) => value.as_i64().ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid revocation user")
            })?,
        };
        let not_before = utc_nanos(string("not_before")?.parse::<Timestamp>()?);
        let expires = match string("expires_at")? {
            "" => None,
            value => Some(utc_nanos(value.parse::<Timestamp>()?)),
        };
        let row = SessionRevocation {
            user_id,
            scope: string("scope")?.to_owned(),
            jti: string("jti")?.to_owned(),
            family: string("family_id")?.to_owned(),
            not_before_nanos: not_before,
            expires_at_nanos: expires,
        };
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let now = utc_nanos(Timestamp::now());
        prune_protocol_rows(&mut state, now);
        let inserted = insert_revocation(&mut state.protocol_rows, row.clone(), now);
        let event = if inserted {
            state.protocol_registry.clone().zip(protocol_row(&row))
        } else {
            None
        };
        let mut rows = std::mem::take(&mut state.rows);
        rows.push(row);
        state.rows = compact_rows(rows, now);
        let closures = take_revoked_sessions(&mut state);
        drop(state);
        if let Some((registry, row)) = event {
            registry.apply(&row);
        }
        for close in closures {
            close();
        }
        Ok(())
    }

    // Run alongside notification delivery. A gap during a read queues another
    // snapshot, and dropping the listener cancels any outstanding retry.
    async fn resync_on_request(&self, requests: &Notify) {
        loop {
            resync_with_retry(|| self.refresh_once(), RESYNC_TIMEOUT, tokio::time::sleep).await;
            requests.notified().await;
        }
    }

    async fn listen(self: Arc<Self>, direct_dsn: String) {
        let mut backoff = Duration::from_secs(1);
        loop {
            let connection = tokio::time::timeout(
                Duration::from_secs(2),
                DirectListener::connect(&direct_dsn, "session_revoke"),
            )
            .await;
            let mut listener = match connection {
                Ok(Ok(listener)) => listener,
                _ => {
                    eprintln!("session denylist: direct LISTEN unavailable; retrying");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                    continue;
                }
            };
            backoff = Duration::from_secs(1);
            self.state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .listening = true;
            let _guard = ListenerReadiness(self.state.clone());
            let requests = Notify::new();
            tokio::select! {
                _ = self.resync_on_request(&requests) => (),
                _ = async {
                    while let Some(notification) = listener.recv().await {
                        if self.apply_notification(notification.payload()).is_err() {
                            eprintln!("session denylist: malformed session_revoke notification");
                        }
                    }
                } => (),
            }
            let _ = listener.close().await;
            drop(_guard);
            tokio::time::sleep(backoff).await;
        }
    }

    /// Run reconciliation with a dedicated `DirectListener` fallback.
    pub async fn run(
        self: Arc<Self>,
        direct_dsn: String,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), DenylistError> {
        tokio::select! {
            _ = self.reconcile_until(Self::REFRESH_INTERVAL, shutdown) => Ok(()),
            _ = self.clone().listen(direct_dsn) => Err(std::io::Error::other("session listener stopped").into()),
        }
    }

    pub(crate) const REFRESH_INTERVAL: Duration = Duration::from_secs(30);

    pub(crate) async fn reconcile_until(
        &self,
        interval: Duration,
        shutdown: impl Future<Output = ()>,
    ) {
        tokio::pin!(shutdown);
        let mut ticker = tokio::time::interval(interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tokio::select! {
                _ = &mut shutdown => return,
                _ = ticker.tick() => {
                    if !matches!(tokio::time::timeout(Duration::from_secs(2), self.refresh_once()).await, Ok(Ok(()))) {
                        eprintln!("session denylist: reconcile failed; keeping prior snapshot");
                    }
                }
            }
        }
    }

    /// Multiplex `session_revoke` over a shared [`setjoin_pg::ListenHub`] (#543).
    pub async fn run_with_hub(
        self: Arc<Self>,
        hub: ListenHub,
        shutdown: impl Future<Output = ()>,
    ) -> Result<(), DenylistError> {
        let sub = hub.subscribe("session_revoke").await?;
        tokio::select! {
            _ = self.reconcile_until(Self::REFRESH_INTERVAL, shutdown) => (),
            _ = self.consume_subscription(sub) => (),
        }
        Ok(())
    }

    pub(crate) async fn consume_subscription(&self, mut sub: setjoin_pg::ListenSubscription) {
        self.state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .listening = true;
        let _guard = ListenerReadiness(self.state.clone());
        let requests = Notify::new();
        tokio::select! {
            _ = self.resync_on_request(&requests) => (),
            _ = async {
                while let Some(event) = sub.recv().await {
                    match event {
                        ListenEvent::Notification(notif) => {
                            if self.apply_notification(&notif.payload).is_err() {
                                eprintln!("session denylist: malformed session_revoke notification");
                            }
                        }
                        ListenEvent::ResyncRequired { .. } => requests.notify_one(),
                    }
                }
            } => (),
        }
    }
}

impl crate::policy_gate::DenylistView for SessionDenylist {
    fn loaded(&self) -> bool {
        self.loaded()
    }

    fn is_revoked(&self, user_id: i64, jti: &str, family: &str, issued_at: i64) -> bool {
        let ts = Timestamp::from_second(issued_at).unwrap_or(Timestamp::UNIX_EPOCH);
        self.is_revoked(user_id, jti, family, ts)
    }
}

fn protocol_row(row: &SessionRevocation) -> Option<ProtocolRevocationRow> {
    if row.scope != "all" || row.not_before_nanos <= 0 {
        return None;
    }
    let time = |n: i128| UNIX_EPOCH.checked_add(Duration::from_nanos(u64::try_from(n).ok()?));
    Some(ProtocolRevocationRow {
        user_id: row.user_id,
        not_before: time(row.not_before_nanos)?,
        expires_at: row.expires_at_nanos.and_then(time),
        scope_all: true,
    })
}

struct ListenerReadiness(Arc<Mutex<DenylistState>>);

impl Drop for ListenerReadiness {
    fn drop(&mut self) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .listening = false;
    }
}

fn utc_nanos(time: Timestamp) -> i128 {
    time.as_nanosecond()
}

const GO_ZERO_TIME: i128 = -62_135_596_800_i128 * 1_000_000_000;

fn prune_protocol_rows(state: &mut DenylistState, now: i128) {
    state.protocol_rows.retain(|_, rows| {
        rows.retain(|row| row.expires_at_nanos.is_none_or(|expires| expires > now));
        !rows.is_empty()
    });
}

fn dominates(a: &SessionRevocation, b: &SessionRevocation) -> bool {
    // Only account-wide revocations depend on issue time. A later cutoff
    // cannot replace an earlier one that will remain active for longer.
    a.expires_at_nanos >= b.expires_at_nanos
        && (a.scope != "all" || a.not_before_nanos >= b.not_before_nanos)
}

fn insert_revocation(index: &mut RevocationIndex, mut row: SessionRevocation, now: i128) -> bool {
    if row.user_id <= 0
        || row.not_before_nanos == GO_ZERO_TIME
        || row.expires_at_nanos.is_some_and(|expires| expires <= now)
    {
        return false;
    }
    let key_part = match row.scope.as_str() {
        "all" => "",
        "jti" if !row.jti.is_empty() => &row.jti,
        "family" if !row.family.is_empty() => &row.family,
        _ => return false,
    };
    let key = (row.user_id, row.scope.clone(), key_part.to_owned());
    // Go's protocol registry keeps pre-expires_at notifications for 31 days.
    if row.expires_at_nanos.is_none() {
        row.expires_at_nanos = Some(now + 31_i128 * 24 * 60 * 60 * 1_000_000_000);
    }
    let rows = index.entry(key).or_default();
    if rows.iter().any(|old| dominates(old, &row)) {
        return false;
    }
    rows.retain(|old| !dominates(&row, old));
    rows.push(row);
    true
}

fn matches_session(
    row: &SessionRevocation,
    user_id: i64,
    issued: i128,
    jti: &str,
    family: &str,
) -> bool {
    row.user_id == user_id
        && match row.scope.as_str() {
            "all" => issued <= row.not_before_nanos,
            "jti" => !jti.is_empty() && row.jti == jti,
            "family" => !family.is_empty() && row.family == family,
            _ => false,
        }
}

fn compact_rows(rows: Vec<SessionRevocation>, now: i128) -> Vec<SessionRevocation> {
    let mut compact = RevocationIndex::new();
    for row in rows {
        insert_revocation(&mut compact, row, now);
    }
    compact.into_values().flatten().collect()
}

fn take_revoked_sessions(state: &mut DenylistState) -> Vec<CloseSession> {
    let ids: Vec<_> = state
        .sessions
        .iter()
        .filter_map(|(id, session)| {
            state
                .protocol_rows
                .values()
                .flatten()
                .any(|row| {
                    matches_session(
                        row,
                        session.user_id,
                        session.issued_at_nanos,
                        &session.jti,
                        &session.family,
                    )
                })
                .then_some(*id)
        })
        .collect();
    ids.into_iter()
        .filter_map(|id| state.sessions.remove(&id).map(|s| s.close))
        .collect()
}

pub struct SessionRegistration {
    state: Weak<Mutex<DenylistState>>,
    id: Option<u64>,
}

impl Drop for SessionRegistration {
    fn drop(&mut self) {
        if let (Some(state), Some(id)) = (self.state.upgrade(), self.id) {
            state
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .sessions
                .remove(&id);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy_gate::DenylistView;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test]
    async fn resync_retries_errors_and_timeouts_then_stops_on_success() {
        let mut attempts = 0;
        let mut delays = Vec::new();
        resync_with_retry(
            || {
                attempts += 1;
                let attempt = attempts;
                async move {
                    match attempt {
                        1 => Err(std::io::Error::other("snapshot unavailable").into()),
                        2 => std::future::pending().await,
                        _ => Ok(()),
                    }
                }
            },
            Duration::from_millis(1),
            |delay| {
                delays.push(delay);
                std::future::ready(())
            },
        )
        .await;
        assert_eq!(attempts, 3);
        assert_eq!(delays, [250, 500].map(Duration::from_millis));
    }

    #[tokio::test]
    async fn resync_bounds_exponential_retries_before_periodic_refresh() {
        let mut attempts = 0_u32;
        let mut delays = Vec::new();
        resync_with_retry(
            || {
                attempts += 1;
                std::future::ready(Err(std::io::Error::other("snapshot unavailable").into()))
            },
            RESYNC_TIMEOUT,
            |delay| {
                delays.push(delay);
                std::future::ready(())
            },
        )
        .await;
        assert_eq!(attempts, 4);
        assert_eq!(RESYNC_TIMEOUT, Duration::from_secs(5));
        assert_eq!(delays, [250, 500, 1000].map(Duration::from_millis));
        let budget = delays.iter().sum::<Duration>() + RESYNC_TIMEOUT * attempts;
        assert!(budget < SessionDenylist::REFRESH_INTERVAL);
    }

    struct MockSink {
        reconciled: AtomicUsize,
        applied: AtomicUsize,
    }
    impl ProtocolSessionSink for MockSink {
        fn reconcile(&self, rows: &[ProtocolRevocationRow]) {
            self.reconciled.store(rows.len(), Ordering::SeqCst);
        }
        fn apply(&self, _row: &ProtocolRevocationRow) {
            self.applied.fetch_add(1, Ordering::SeqCst);
        }
    }

    fn test_denylist() -> SessionDenylist {
        SessionDenylist::new(AdminWorkerPool::from_dsn("postgres://localhost:1/db", 1).unwrap())
    }

    fn all_notification(cutoff: Timestamp, expiry: Timestamp) -> String {
        serde_json::json!({
            "user_id": 42,
            "scope": "all",
            "not_before": cutoff.to_string(),
            "expires_at": expiry.to_string(),
        })
        .to_string()
    }

    #[test]
    fn quiet_reload_preserves_inverted_cutoffs_until_their_own_expiry() {
        let denylist = test_denylist();
        let reload = |rows, at, expected: usize| {
            let mut state = denylist.state.lock().unwrap();
            state.merge_snapshot(rows, utc_nanos(at));
            assert_eq!(state.rows.len(), expected);
            assert_eq!(state.protocol_rows.values().flatten().count(), expected);
        };
        let later = Timestamp::now();
        let issued = later.checked_sub(jiff::Span::new().seconds(1)).unwrap();
        let earlier = later.checked_sub(jiff::Span::new().seconds(2)).unwrap();
        let short = later.checked_add(jiff::Span::new().hours(1)).unwrap();
        let long = later.checked_add(jiff::Span::new().hours(2)).unwrap();
        reload(vec![], earlier, 0);
        for (cutoff, expiry) in [(later, short), (earlier, long)] {
            denylist
                .apply_notification(&all_notification(cutoff, expiry))
                .unwrap();
        }
        assert!(denylist.is_revoked(42, "", "", issued));

        // The earlier transaction committed last, replacing the later cutoff.
        let surviving = SessionRevocation {
            user_id: 42,
            scope: "all".into(),
            jti: String::new(),
            family: String::new(),
            not_before_nanos: utc_nanos(earlier),
            expires_at_nanos: Some(utc_nanos(long)),
        };
        reload(vec![surviving], Timestamp::now(), 2);
        assert!(denylist.is_revoked(42, "", "", issued));
        assert!(!denylist.is_revoked(43, "", "", issued));

        reload(vec![], short, 1);
        assert!(!denylist.is_revoked(42, "", "", issued));
        assert!(denylist.is_revoked(42, "", "", earlier));
        reload(vec![], long, 0);
        assert!(!denylist.is_revoked(42, "", "", earlier));
    }

    #[test]
    fn inverted_all_revocations_survive_either_order_until_their_own_expiry() {
        let later = Timestamp::now();
        let earlier = later.checked_sub(jiff::Span::new().seconds(1)).unwrap();
        let short = later.checked_add(jiff::Span::new().hours(1)).unwrap();
        let long = later.checked_add(jiff::Span::new().hours(2)).unwrap();
        let newer = all_notification(later, short);
        let older = all_notification(earlier, long);
        for (first, second) in [(&newer, &older), (&older, &newer)] {
            let denylist = test_denylist();
            let sink = Arc::new(MockSink {
                reconciled: AtomicUsize::new(0),
                applied: AtomicUsize::new(0),
            });
            denylist.attach_protocol(sink.clone());
            denylist.apply_notification(first).unwrap();
            denylist.apply_notification(second).unwrap();
            denylist.apply_notification(first).unwrap();
            assert_eq!(sink.applied.load(Ordering::SeqCst), 2);
            denylist.attach_protocol(sink.clone());
            assert_eq!(sink.reconciled.load(Ordering::SeqCst), 2);
            assert!(denylist.is_revoked(42, "", "", later));

            // Advance both mirrors to the exact expiry of the later cutoff.
            {
                let mut state = denylist.state.lock().unwrap();
                prune_protocol_rows(&mut state, utc_nanos(short));
                state.rows = compact_rows(std::mem::take(&mut state.rows), utc_nanos(short));
            }
            assert!(denylist.is_revoked(42, "", "", earlier));
            assert!(!denylist.is_revoked(42, "", "", later));
            assert!(!denylist.is_revoked(43, "", "", earlier));
            denylist.attach_protocol(sink.clone());
            assert_eq!(sink.reconciled.load(Ordering::SeqCst), 1);
            let closed = Arc::new(AtomicUsize::new(0));
            for issued in [earlier, later] {
                let count = closed.clone();
                let _session = denylist.register_session(
                    42,
                    issued,
                    "",
                    "",
                    Arc::new(move || {
                        count.fetch_add(1, Ordering::SeqCst);
                    }),
                );
                assert_eq!(closed.load(Ordering::SeqCst), 1);
            }
        }
    }

    #[test]
    fn compaction_preserves_longer_expiry_for_equal_cutoffs_and_exact_scopes() {
        let denylist = test_denylist();
        for scope in ["all", "jti", "family"] {
            let long = SessionRevocation {
                user_id: 42,
                scope: scope.into(),
                jti: "j1".into(),
                family: "f1".into(),
                not_before_nanos: 10,
                expires_at_nanos: Some(40),
            };
            let short = SessionRevocation {
                not_before_nanos: if scope == "all" { 10 } else { 15 },
                expires_at_nanos: Some(30),
                ..long.clone()
            };
            for rows in [vec![short.clone(), long.clone()], vec![long, short]] {
                let compacted = compact_rows(rows, 20);
                assert_eq!(compacted.len(), 1);
                assert_eq!(compacted[0].expires_at_nanos, Some(40));
                // The snapshot can outlive its rows between refreshes.
                denylist.state.lock().unwrap().rows = compacted.clone();
                assert!(!denylist.is_revoked(42, "j1", "f1", Timestamp::UNIX_EPOCH));
                assert!(compact_rows(compacted, 40).is_empty());
            }
        }
    }

    #[test]
    fn compaction_protocol_rows_and_notification_cover_scopes() {
        let denylist = test_denylist();
        let sink = Arc::new(MockSink {
            reconciled: AtomicUsize::new(0),
            applied: AtomicUsize::new(0),
        });
        denylist.attach_protocol(sink.clone());
        assert!(!denylist.loaded());
        assert!(!denylist.listening());

        let now = utc_nanos(Timestamp::now());
        let future = Timestamp::now()
            .checked_add(jiff::Span::new().hours(2))
            .unwrap();
        let not_before = Timestamp::now();
        let closed = Arc::new(AtomicUsize::new(0));
        let close_fn = {
            let closed = closed.clone();
            Arc::new(move || {
                closed.fetch_add(1, Ordering::SeqCst);
            }) as CloseSession
        };
        let reg = denylist.register_session(
            42,
            Timestamp::UNIX_EPOCH,
            "jti-1",
            "fam-1",
            close_fn.clone(),
        );
        let _invalid_reg =
            denylist.register_session(0, Timestamp::UNIX_EPOCH, "j", "f", close_fn.clone());

        let notif_all = serde_json::json!({
            "user_id": 42,
            "scope": "all",
            "not_before": not_before.to_string(),
            "expires_at": null,
        })
        .to_string();
        denylist.apply_notification(&notif_all).unwrap();
        assert_eq!(closed.load(Ordering::SeqCst), 1);
        assert_eq!(sink.applied.load(Ordering::SeqCst), 1);
        assert!(DenylistView::is_revoked(&denylist, 42, "x", "y", 100));
        drop(reg);

        // Registering while already matching protocol_rows closes immediately.
        let _reg2 = denylist.register_session(42, Timestamp::UNIX_EPOCH, "j", "f", close_fn);
        assert_eq!(closed.load(Ordering::SeqCst), 2);

        // Duplicate older `all` and invalid/expired/unknown scopes are ignored cleanly.
        let mut st = RevocationIndex::new();
        insert_revocation(
            &mut st,
            SessionRevocation {
                user_id: 0,
                scope: "all".into(),
                jti: String::new(),
                family: String::new(),
                not_before_nanos: now,
                expires_at_nanos: None,
            },
            now,
        );
        insert_revocation(
            &mut st,
            SessionRevocation {
                user_id: 7,
                scope: "unknown".into(),
                jti: String::new(),
                family: String::new(),
                not_before_nanos: now,
                expires_at_nanos: None,
            },
            now,
        );
        insert_revocation(
            &mut st,
            SessionRevocation {
                user_id: 7,
                scope: "all".into(),
                jti: String::new(),
                family: String::new(),
                not_before_nanos: now + 100,
                expires_at_nanos: None,
            },
            now,
        );
        insert_revocation(
            &mut st,
            SessionRevocation {
                user_id: 7,
                scope: "all".into(),
                jti: String::new(),
                family: String::new(),
                not_before_nanos: now + 50,
                expires_at_nanos: None,
            },
            now,
        );
        assert_eq!(st.values().flatten().count(), 1);

        let compacted = compact_rows(
            vec![
                SessionRevocation {
                    user_id: 7,
                    scope: "jti".into(),
                    jti: "j1".into(),
                    family: String::new(),
                    not_before_nanos: now,
                    expires_at_nanos: Some(utc_nanos(future)),
                },
                SessionRevocation {
                    user_id: 7,
                    scope: "family".into(),
                    jti: String::new(),
                    family: "f1".into(),
                    not_before_nanos: now,
                    expires_at_nanos: None,
                },
                SessionRevocation {
                    user_id: 7,
                    scope: "bogus".into(),
                    jti: String::new(),
                    family: String::new(),
                    not_before_nanos: now,
                    expires_at_nanos: None,
                },
                SessionRevocation {
                    user_id: 7,
                    scope: "all".into(),
                    jti: String::new(),
                    family: String::new(),
                    not_before_nanos: now,
                    expires_at_nanos: Some(now - 10),
                },
            ],
            now,
        );
        assert_eq!(compacted.len(), 2);
        assert!(protocol_row(&compacted[0]).is_none());

        // Malformed notifications, unknown scope & DenylistView catch-up
        assert!(denylist.apply_notification("not-json").is_err());
        assert!(denylist
            .apply_notification(r#"{"scope":123,"user_id":1,"not_before":"2026-01-01T00:00:00Z"}"#)
            .is_err());
        assert!(denylist
            .apply_notification(
                r#"{"kind":"all","user_id":"bad","not_before":"2026-01-01T00:00:00Z"}"#
            )
            .is_err());
        assert!(denylist
            .apply_notification(
                r#"{"kind":"all","user_id":null,"not_before":"2026-01-01T00:00:00Z"}"#
            )
            .is_ok());

        let dup_compacted = compact_rows(
            vec![
                SessionRevocation {
                    user_id: 9,
                    scope: "all".into(),
                    jti: String::new(),
                    family: String::new(),
                    not_before_nanos: now + 10,
                    expires_at_nanos: None,
                },
                SessionRevocation {
                    user_id: 9,
                    scope: "all".into(),
                    jti: String::new(),
                    family: String::new(),
                    not_before_nanos: now + 20,
                    expires_at_nanos: None,
                },
            ],
            now,
        );
        assert_eq!(dup_compacted.len(), 1);
        let unknown_row = SessionRevocation {
            user_id: 7,
            scope: "other".into(),
            jti: String::new(),
            family: String::new(),
            not_before_nanos: now + 1000,
            expires_at_nanos: None,
        };
        assert!(!matches_session(&unknown_row, 7, now, "j1", "f1"));
    }
}

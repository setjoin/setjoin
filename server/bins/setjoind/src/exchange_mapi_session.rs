//! Bounded MAPI/HTTP session store, flat-arena memory accounting, unified
//! `Arc<OpReservationInner>` lifetime, arrival-fenced retry equivalence,
//! monotonic idle/absolute/auth deadlines, race-free wake timer, strict
//! protocol allowlists, mandatory `FixtureSpec`, and atomic publication fence
//! (P06). Zero unsafe code, zero dynamic maps, zero raw bearer storage.
#![forbid(unsafe_code)]

use crate::exchange_mapi_cookies::{
    encode_context_token, format_clear_cookie_headers, format_set_cookie_headers, ContextCookie,
    MapiCookieEndpoint, PrivateMapiCookies, SeqCookie, CONTEXT_TOKEN_LEN, CONTEXT_TOKEN_RAW_BYTES,
};
use bytes::Bytes;
use http_body_util::BodyExt as _;
use hyper::{
    body::{Body as HttpBody, Frame},
    header::{self, HeaderValue},
    Response, StatusCode,
};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
};
use setjoin_authz::auth_authority::AuthFuture;
use setjoin_http_adapters::Body;
use setjoin_http_wire::{mapi_http, mapi_nspi, mapi_rop};
use std::{
    mem::size_of,
    num::NonZeroU32,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard},
    task::{Context as TaskContext, Poll},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use tokio::sync::Notify;
use tokio_util::sync::CancellationToken;

pub(crate) const MAX_CONTEXTS_PER_USER: usize = 4;
pub(crate) const MAX_CONTEXTS_PER_TENANT: usize = 32;
pub(crate) const MAX_CONTEXTS_PER_PROCESS: usize = 128;
pub(crate) const MAX_LIVE_HANDLES_PER_CONTEXT: usize = 256;
pub(crate) const MAX_TABLES_PER_CONTEXT: usize = 4;
pub(crate) const MAX_DIRECTORY_QUERY_NAMES: usize = 16;
pub(crate) const MAX_CTX_NORMALIZED_INPUT: usize = 64 * 1024;
pub(crate) const MAX_CTX_RETRY_RESULT: usize = 96 * 1024;
pub(crate) const MAX_CTX_METADATA: usize = 96 * 1024;
pub(crate) const MAX_CTX_RETAINED: usize = 256 * 1024;
pub(crate) const MAX_PROC_RETAINED: usize = 32 * 1024 * 1024;
pub(crate) const MAX_GLOBAL_INFLIGHT: usize = 8;
pub(crate) const MAX_OP_SCRATCH: usize = 8 * 1024 * 1024;
pub(crate) const MAX_GLOBAL_SCRATCH: usize = 64 * 1024 * 1024;
pub(crate) const MAX_AUTH_PROOF_SLOTS: usize = 8;
pub(crate) const AUTH_PROOF_RESERVE_BYTES: usize = 768 * 1024;
pub(crate) const MAX_ISOLATED_WIRE_BYTES: usize = 128 * 1024;
pub(crate) const MAX_ISOLATED_FRAMES: usize = 64;
pub(crate) const MAX_ROP_PAYLOAD_BYTES: usize = 32 * 1024;
pub(crate) const MAX_TOKEN_COLLISION_RETRIES: usize = 4;
pub(crate) const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub(crate) const ABSOLUTE_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);
#[allow(dead_code)] // Referenced by P07 and unit tests.
pub(crate) const MAX_EXPIRATION_MS: u64 = 900_000;
pub(crate) const PROTOCOL_VERSION_V1: u16 = 1;
const RETRY_FORMAT_TAG: &[u8] = b"SJ-MAPI-RETRY-v1";
pub(crate) type OpenContextOutput = ([HeaderValue; 2], usize, u64, u64, Option<RetiredState>);
const INPUT_ARENA_BYTES: usize = MAX_CONTEXTS_PER_PROCESS * MAX_CTX_NORMALIZED_INPUT;
const RESULT_ARENA_BYTES: usize = MAX_CONTEXTS_PER_PROCESS * MAX_CTX_RETRY_RESULT;
const MAX_DEV_ID_LEN: usize = 128;
const MAX_FAMILY_LEN: usize = 64;
const MAX_JTI_LEN: usize = 64;

pub trait SessionClock: Send + Sync {
    fn mono_now(&self) -> Instant;
    fn wall_now(&self) -> SystemTime;
}

#[allow(dead_code)] // Wired by P07 isolated trial host.
pub struct SystemSessionClock;

impl SessionClock for SystemSessionClock {
    fn mono_now(&self) -> Instant {
        Instant::now()
    }
    fn wall_now(&self) -> SystemTime {
        SystemTime::now()
    }
}

#[allow(dead_code)] // Constructed by P07 isolated trial host and tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialLifecycleState {
    Off { generation: u64 },
    Probing { generation: u64 },
    Active { generation: u64 },
    Draining { generation: u64 },
}

#[allow(dead_code)] // Used by P07 isolated trial host and tests.
impl TrialLifecycleState {
    pub(crate) const fn generation(self) -> u64 {
        match self {
            Self::Off { generation }
            | Self::Probing { generation }
            | Self::Active { generation }
            | Self::Draining { generation } => generation,
        }
    }

    pub(crate) const fn is_admitting(self) -> bool {
        matches!(self, Self::Probing { .. } | Self::Active { .. })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TrialMode {
    Probing,
    Active,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AllowedIdentity {
    pub actor_id: i64,
    pub tenant_id: i64,
    pub mailbox_id: i64,
    pub device_id: Option<String>,
}

/// Mandatory non-optional fixture binding for every admitted isolated trial.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FixtureSpec {
    pub mailbox_dn: String,
    pub inbox_folder_id: i64,
    pub approved_message_id: i64,
    pub approved_contact_query: String,
    pub approved_contact_email: String,
    pub out_of_policy_query: String,
}

impl FixtureSpec {
    pub(crate) fn validate(&self) -> Result<(), &'static str> {
        if self.mailbox_dn.is_empty()
            || self.inbox_folder_id <= 0
            || self.approved_message_id <= 0
            || self.approved_contact_query.is_empty()
            || self.approved_contact_email.is_empty()
            || self.out_of_policy_query.is_empty()
        {
            return Err("invalid FixtureSpec");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct AccountBinding {
    pub(crate) actor_id: i64,
    pub(crate) tenant_id: i64,
    pub(crate) mailbox_id: i64,
    pub(crate) token_family: String,
    pub(crate) token_jti: String,
    pub(crate) issued_at: i64,
    pub(crate) expires_at: i64,
    pub(crate) device_id: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityBinding {
    pub(crate) account: AccountBinding,
    pub(crate) trial_generation: u64,
    pub(crate) authority_generation: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TrialAdmissionStamp {
    pub(crate) trial_generation: u64,
    pub(crate) authority_generation: u64,
    pub(crate) mode: TrialMode,
    pub(crate) auth_expires_at: i64,
}

#[allow(dead_code)] // Variants constructed by P07 host / tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateError {
    Disabled,
    Draining,
    Unauthorized,
    Forbidden,
    Unavailable,
    Exhausted,
}

#[allow(dead_code)] // Constructed by session_adapter / tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandleKind {
    Logon,
    Folder,
    Table,
    Message,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleEntry {
    pub(crate) id: NonZeroU32,
    pub(crate) parent: Option<NonZeroU32>,
    pub(crate) kind: HandleKind,
    pub(crate) logon_id: u8,
    pub(crate) obj_id: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TableCursorState {
    pub(crate) table_handle: NonZeroU32,
    pub(crate) columns_set: bool,
    pub(crate) column_tags: [u32; 3],
    pub(crate) column_count: u8,
    pub(crate) row_offset: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FixedStr<const N: usize> {
    buf: [u8; N],
    len: u8,
}

impl<const N: usize> FixedStr<N> {
    const EMPTY: Self = Self {
        buf: [0; N],
        len: 0,
    };

    fn from_str_checked(s: &str) -> Option<Self> {
        let bytes = s.as_bytes();
        if bytes.len() > N || bytes.len() > u8::MAX as usize {
            return None;
        }
        let mut buf = [0u8; N];
        buf[..bytes.len()].copy_from_slice(bytes);
        Some(Self {
            buf,
            len: bytes.len() as u8,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct InlineIdentity {
    actor_id: i64,
    tenant_id: i64,
    mailbox_id: i64,
    issued_at: i64,
    expires_at: i64,
    trial_generation: u64,
    authority_generation: u64,
    token_family: FixedStr<MAX_FAMILY_LEN>,
    token_jti: FixedStr<MAX_JTI_LEN>,
    has_device: bool,
    device_id: FixedStr<MAX_DEV_ID_LEN>,
}

impl InlineIdentity {
    fn from_binding(b: &IdentityBinding) -> Option<Self> {
        let device_id = match &b.account.device_id {
            Some(d) => FixedStr::from_str_checked(d)?,
            None => FixedStr::EMPTY,
        };
        Some(Self {
            actor_id: b.account.actor_id,
            tenant_id: b.account.tenant_id,
            mailbox_id: b.account.mailbox_id,
            issued_at: b.account.issued_at,
            expires_at: b.account.expires_at,
            trial_generation: b.trial_generation,
            authority_generation: b.authority_generation,
            token_family: FixedStr::from_str_checked(&b.account.token_family)?,
            token_jti: FixedStr::from_str_checked(&b.account.token_jti)?,
            has_device: b.account.device_id.is_some(),
            device_id,
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DirectoryPolicyMeta {
    pub(crate) tenant_id: i64,
    pub(crate) abp_id: i64,
    pub(crate) gal_id: i64,
    pub(crate) policy_generation: i64,
    pub(crate) assignment_generation: i64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HandleTable {
    pub(crate) next_id: u32,
    pub(crate) entries: [Option<HandleEntry>; MAX_LIVE_HANDLES_PER_CONTEXT],
    pub(crate) live_count: u16,
}

impl Default for HandleTable {
    fn default() -> Self {
        Self::new()
    }
}

impl HandleTable {
    pub(crate) const fn new() -> Self {
        Self {
            next_id: 1,
            entries: [None; MAX_LIVE_HANDLES_PER_CONTEXT],
            live_count: 0,
        }
    }

    #[allow(dead_code)] // Used by session_adapter / tests.
    pub(crate) fn allocate(
        &mut self,
        parent: Option<NonZeroU32>,
        kind: HandleKind,
        logon_id: u8,
        obj_id: i64,
    ) -> Result<NonZeroU32, StatusCode> {
        if usize::from(self.live_count) >= MAX_LIVE_HANDLES_PER_CONTEXT {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        // Final issuable wire handle is u32::MAX - 1; EMPTY_HANDLE (u32::MAX) is never issued.
        if self.next_id == 0 || self.next_id == mapi_rop::EMPTY_HANDLE {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        let id = NonZeroU32::new(self.next_id).ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
        let slot = self
            .entries
            .iter_mut()
            .find(|e| e.is_none())
            .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
        let next = self
            .next_id
            .checked_add(1)
            .ok_or(StatusCode::PAYLOAD_TOO_LARGE)?;
        *slot = Some(HandleEntry {
            id,
            parent,
            kind,
            logon_id,
            obj_id,
        });
        self.next_id = next;
        self.live_count += 1;
        Ok(id)
    }

    #[allow(dead_code)] // Used by session_adapter / tests.
    pub(crate) fn has_live_logon_id(&self, logon_id: u8) -> bool {
        self.entries
            .iter()
            .flatten()
            .any(|e| e.kind == HandleKind::Logon && e.logon_id == logon_id)
    }

    #[allow(dead_code)] // Used by session_adapter / tests.
    pub(crate) fn get(&self, id: NonZeroU32) -> Option<HandleEntry> {
        if id.get() == mapi_rop::EMPTY_HANDLE {
            return None;
        }
        self.entries.iter().filter_map(|e| *e).find(|e| e.id == id)
    }

    /// Releases `id` and all descendant handles whose ancestor chain includes `id`.
    #[allow(dead_code)] // Used by session_adapter / tests.
    pub(crate) fn release_cascading(&mut self, root: NonZeroU32) -> bool {
        if self.get(root).is_none() {
            return false;
        }
        let mut to_drop = [None::<NonZeroU32>; MAX_LIVE_HANDLES_PER_CONTEXT];
        let mut drop_len = 1usize;
        to_drop[0] = Some(root);
        let mut changed = true;
        while changed {
            changed = false;
            for entry in self.entries.iter().flatten() {
                if to_drop[..drop_len].contains(&Some(entry.id)) {
                    continue;
                }
                if entry
                    .parent
                    .is_some_and(|p| to_drop[..drop_len].contains(&Some(p)))
                    && drop_len < MAX_LIVE_HANDLES_PER_CONTEXT
                {
                    to_drop[drop_len] = Some(entry.id);
                    drop_len += 1;
                    changed = true;
                }
            }
        }
        for slot in &mut self.entries {
            if let Some(e) = *slot {
                if to_drop[..drop_len].contains(&Some(e.id)) {
                    *slot = None;
                    self.live_count = self.live_count.saturating_sub(1);
                }
            }
        }
        true
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ActivityState {
    Idle { idle_deadline: Instant },
    InFlight,
}

#[derive(Clone, Copy, Debug)]
struct SlotMeta {
    context_id: u64,
    endpoint: MapiCookieEndpoint,
    token: [u8; CONTEXT_TOKEN_LEN],
    identity: InlineIdentity,
    last_completed_seq: Option<u64>,
    next_seq: Option<u64>,
    last_commit_ticket: u64,
    last_op_ticket: u64,
    input_len: usize,
    result_len: usize,
    input_digest: [u8; 32],
    has_retry: bool,
    meta_logical_bytes: usize,
    abs_deadline: Instant,
    auth_deadline: Instant,
    activity: ActivityState,
    evicted: bool,
    in_flight: bool,
    inflight_ticket: Option<u64>,
    handles: HandleTable,
    tables: [Option<TableCursorState>; MAX_TABLES_PER_CONTEXT],
    directory_policy: Option<DirectoryPolicyMeta>,
    freshness: FreshnessEvidence,
}

impl SlotMeta {
    fn effective_deadline(&self) -> Instant {
        let base = self.abs_deadline.min(self.auth_deadline);
        match self.activity {
            ActivityState::Idle { idle_deadline } => base.min(idle_deadline),
            ActivityState::InFlight => base,
        }
    }

    fn total_retained(&self) -> Option<usize> {
        self.input_len
            .checked_add(self.result_len)?
            .checked_add(self.meta_logical_bytes)
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct QuotaSlot {
    active: bool,
    user_id: i64,
    tenant_id: i64,
}

#[allow(dead_code)] // Fields read by P07 expiry sweeper / tests.
#[derive(Clone, Copy, Debug)]
struct DeadlineSlot {
    context_id: u64,
    deadline: Instant,
}

/// Pre-allocated fixed staging/retirement slot (`<= 256 KiB` per slot).
#[allow(dead_code)] // Physical arena reservation accounted in STAGING_ARRAY_BYTES.
struct OpStaging {
    input_buf: [u8; MAX_CTX_NORMALIZED_INPUT],
    result_buf: [u8; MAX_CTX_RETRY_RESULT],
    meta: Option<SlotMeta>,
}

/// Shared synchronization core for `TrialAuthority` transitions, admission
/// epoch/arrival tickets, session commits, `PendingHeaderFence`, and
/// `GuardedBody::poll_frame()`.
pub struct TrialGateCore {
    lifecycle: TrialLifecycleState,
    authority_generation: u64,
    epoch: u64,
    next_ticket: u64,
    next_inflight_ticket: u64,
    exhausted: bool,
    last_wall: Option<SystemTime>,
    schedule_version: u64,
    next_context_id: u64,
    proc_retained: usize,
    global_inflight: usize,
    global_scratch: usize,
    auth_proof_inflight: usize,
    slots: Box<[Option<SlotMeta>; MAX_CONTEXTS_PER_PROCESS]>,
    quotas: Box<[QuotaSlot; MAX_CONTEXTS_PER_PROCESS]>,
    deadlines: Box<[Option<DeadlineSlot>; MAX_CONTEXTS_PER_PROCESS]>,
    #[allow(dead_code)] // Physical arena reservation accounted in STAGING_ARRAY_BYTES.
    staging_slots: Box<[Option<OpStaging>; MAX_GLOBAL_INFLIGHT]>,
}

// Compile-time physical arena proofs. `CONTROL_BASE` excludes `SlotMeta`, so
// inline `SlotMeta` is charged EXACTLY ONCE.
const CONTROL_BASE: usize = size_of::<TrialGateCore>()
    + size_of::<[QuotaSlot; MAX_CONTEXTS_PER_PROCESS]>()
    + size_of::<[Option<DeadlineSlot>; MAX_CONTEXTS_PER_PROCESS]>();
const CONTROL_SHARE_PER_SLOT: usize = CONTROL_BASE.div_ceil(MAX_CONTEXTS_PER_PROCESS);
const MAX_SLOT_META_BYTES: usize = MAX_CTX_METADATA - CONTROL_SHARE_PER_SLOT;
const STAGING_ARRAY_BYTES: usize = size_of::<[Option<OpStaging>; MAX_GLOBAL_INFLIGHT]>();
const STAGING_PER_OP: usize = STAGING_ARRAY_BYTES.div_ceil(MAX_GLOBAL_INFLIGHT);
const RETAINED_PHYSICAL_BYTES: usize = CONTROL_BASE
    + size_of::<[Option<SlotMeta>; MAX_CONTEXTS_PER_PROCESS]>()
    + INPUT_ARENA_BYTES
    + RESULT_ARENA_BYTES;

const _: () = assert!(size_of::<Option<HandleEntry>>() <= 32);
const _: () = assert!(size_of::<Option<SlotMeta>>() <= 16 * 1024);
const _: () = assert!(size_of::<Option<SlotMeta>>() <= MAX_SLOT_META_BYTES);
const _: () = assert!(CONTROL_SHARE_PER_SLOT * MAX_CONTEXTS_PER_PROCESS >= CONTROL_BASE);
const _: () = assert!(RETAINED_PHYSICAL_BYTES <= 24 * 1024 * 1024);
const _: () = assert!(STAGING_ARRAY_BYTES <= 2 * 1024 * 1024);
const _: () = assert!(STAGING_PER_OP + MAX_CTX_RETRY_RESULT <= MAX_OP_SCRATCH);
const _: () = assert!(MAX_GLOBAL_INFLIGHT * MAX_OP_SCRATCH <= MAX_GLOBAL_SCRATCH);

impl TrialGateCore {
    #[allow(dead_code)] // Constructed by P07 isolated trial host and tests.
    pub fn new(initial_state: TrialLifecycleState, authority_generation: u64) -> Self {
        Self {
            lifecycle: initial_state,
            authority_generation,
            epoch: 1,
            next_ticket: 1,
            next_inflight_ticket: 1,
            exhausted: authority_generation == 0 || initial_state.generation() == 0,
            last_wall: None,
            schedule_version: 0,
            next_context_id: 1,
            proc_retained: CONTROL_BASE,
            global_inflight: 0,
            global_scratch: STAGING_ARRAY_BYTES,
            auth_proof_inflight: 0,
            slots: vec![None; MAX_CONTEXTS_PER_PROCESS]
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!()),
            quotas: Box::new([QuotaSlot::default(); MAX_CONTEXTS_PER_PROCESS]),
            deadlines: Box::new([None; MAX_CONTEXTS_PER_PROCESS]),
            staging_slots: (0..MAX_GLOBAL_INFLIGHT)
                .map(|_| None)
                .collect::<Vec<_>>()
                .into_boxed_slice()
                .try_into()
                .unwrap_or_else(|_| unreachable!()),
        }
    }

    pub(crate) fn lifecycle(&self) -> TrialLifecycleState {
        self.lifecycle
    }

    pub(crate) fn authority_generation(&self) -> u64 {
        self.authority_generation
    }

    pub(crate) fn global_inflight_count(&self) -> usize {
        self.global_inflight
    }

    #[allow(dead_code)] // Read by P07 isolated trial host and tests.
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }

    #[allow(dead_code)] // Driven by P07 isolated trial host and tests.
    pub fn transition(&mut self, next: TrialLifecycleState) -> Result<(), GateError> {
        if self.exhausted {
            return Err(GateError::Exhausted);
        }
        let valid = matches!(
            (self.lifecycle, next),
            (
                TrialLifecycleState::Off { .. },
                TrialLifecycleState::Probing { .. }
            ) | (
                TrialLifecycleState::Probing { .. },
                TrialLifecycleState::Active { .. }
            ) | (
                TrialLifecycleState::Probing { .. } | TrialLifecycleState::Active { .. },
                TrialLifecycleState::Draining { .. }
            ) | (
                TrialLifecycleState::Draining { .. },
                TrialLifecycleState::Off { .. }
            )
        );
        if !valid {
            return Err(GateError::Forbidden);
        }
        let Some(next_epoch) = self.epoch.checked_add(1) else {
            self.exhausted = true;
            return Err(GateError::Exhausted);
        };
        if next.generation() <= self.lifecycle.generation() {
            return Err(GateError::Forbidden);
        }
        self.lifecycle = next;
        self.epoch = next_epoch;
        self.evict_all_slots_core();
        self.schedule_version = self.schedule_version.wrapping_add(1);
        Ok(())
    }

    #[allow(dead_code)] // Driven by P07 revocation watcher and tests.
    pub fn bump_authority_generation(&mut self) -> Result<u64, GateError> {
        if self.exhausted {
            return Err(GateError::Exhausted);
        }
        let Some(next_auth) = self.authority_generation.checked_add(1) else {
            self.exhausted = true;
            return Err(GateError::Exhausted);
        };
        let Some(next_epoch) = self.epoch.checked_add(1) else {
            self.exhausted = true;
            return Err(GateError::Exhausted);
        };
        self.authority_generation = next_auth;
        self.epoch = next_epoch;
        self.evict_all_slots_core();
        self.schedule_version = self.schedule_version.wrapping_add(1);
        Ok(next_auth)
    }

    fn alloc_inflight_ticket(&mut self) -> Result<u64, GateError> {
        if self.exhausted {
            return Err(GateError::Exhausted);
        }
        let t = self.next_inflight_ticket;
        let Some(next) = self.next_inflight_ticket.checked_add(1) else {
            self.exhausted = true;
            return Err(GateError::Exhausted);
        };
        self.next_inflight_ticket = next;
        Ok(t)
    }

    fn evict_all_slots_core(&mut self) {
        for idx in 0..MAX_CONTEXTS_PER_PROCESS {
            let Some(mut slot) = self.slots[idx] else {
                continue;
            };
            if slot.in_flight {
                slot.evicted = true;
                self.slots[idx] = Some(slot);
                self.deadlines[idx] = None;
            } else {
                let freed = slot.total_retained().unwrap_or(0);
                self.proc_retained = self.proc_retained.saturating_sub(freed);
                self.slots[idx] = None;
                self.quotas[idx] = QuotaSlot::default();
                self.deadlines[idx] = None;
            }
        }
    }

    fn alloc_ticket(&mut self) -> Result<u64, GateError> {
        if self.exhausted {
            return Err(GateError::Exhausted);
        }
        let ticket = self.next_ticket;
        match self.next_ticket.checked_add(1) {
            Some(next) => self.next_ticket = next,
            None => self.exhausted = true,
        }
        Ok(ticket)
    }

    pub(crate) fn capture_entry(&mut self) -> Result<(u64, u64), GateError> {
        let arrival = self.alloc_ticket()?;
        Ok((self.epoch, arrival))
    }

    fn check_wall_and_tighten(
        &mut self,
        wall_now: SystemTime,
        mono_now: Instant,
        auth_expires_at: i64,
        existing_auth_deadline: Option<Instant>,
    ) -> Result<Instant, StatusCode> {
        if wall_now < UNIX_EPOCH {
            return Err(StatusCode::OK); // untrustworthy clock -> protocol 10
        }
        if self.last_wall.is_some_and(|prev| wall_now < prev) {
            return Err(StatusCode::OK); // rollback -> protocol 10
        }
        self.last_wall = Some(self.last_wall.map_or(wall_now, |prev| prev.max(wall_now)));
        let exp_secs = u64::try_from(auth_expires_at).map_err(|_| StatusCode::UNAUTHORIZED)?;
        let cap = UNIX_EPOCH
            .checked_add(Duration::from_secs(exp_secs))
            .ok_or(StatusCode::UNAUTHORIZED)?;
        let rem = cap
            .duration_since(wall_now)
            .map_err(|_| StatusCode::UNAUTHORIZED)?;
        if rem.is_zero() {
            return Err(StatusCode::UNAUTHORIZED);
        }
        let fresh = mono_now.checked_add(rem).ok_or(StatusCode::UNAUTHORIZED)?;
        Ok(existing_auth_deadline.map_or(fresh, |prev| prev.min(fresh)))
    }

    fn validate_stamp(
        &self,
        stamp: &TrialAdmissionStamp,
        admission_epoch: u64,
    ) -> Result<(), GateError> {
        if self.exhausted {
            return Err(GateError::Unavailable);
        }
        match self.lifecycle {
            TrialLifecycleState::Off { .. } => return Err(GateError::Disabled),
            TrialLifecycleState::Draining { .. } => return Err(GateError::Draining),
            TrialLifecycleState::Probing { generation } => {
                if stamp.mode != TrialMode::Probing || stamp.trial_generation != generation {
                    return Err(GateError::Disabled);
                }
            }
            TrialLifecycleState::Active { generation } => {
                if stamp.mode != TrialMode::Active || stamp.trial_generation != generation {
                    return Err(GateError::Disabled);
                }
            }
        }
        if self.epoch != admission_epoch || self.authority_generation != stamp.authority_generation
        {
            return Err(GateError::Draining);
        }
        Ok(())
    }
}

/// Separate auth-proof permit guard consuming `AUTH_PROOF_RESERVE_BYTES` from
/// the unified `MAX_GLOBAL_SCRATCH` ceiling.
pub(crate) struct AuthProofPermit {
    gate: Arc<Mutex<TrialGateCore>>,
    released: bool,
}

impl Drop for AuthProofPermit {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.released = true;
        if let Ok(mut g) = self.gate.lock() {
            g.auth_proof_inflight = g.auth_proof_inflight.saturating_sub(1);
            g.global_scratch = g.global_scratch.saturating_sub(AUTH_PROOF_RESERVE_BYTES);
        }
    }
}

/// Single non-duplicable operation-slot owner. Held via `Arc` by
/// `OpReservation`, `RetiredState`, and `OwnedProtectedFrame` so the slot and
/// evicted-context retained/quota charges are released EXACTLY ONCE when the
/// final owner physically drops.
pub(crate) struct OpReservationInner {
    store: Arc<MapiSessionStore>,
    slot_binding: Mutex<Option<(usize, u64, u64, Instant)>>,
    dynamic_scratch: Mutex<usize>,
}

impl Drop for OpReservationInner {
    fn drop(&mut self) {
        let dyn_bytes = self
            .dynamic_scratch
            .lock()
            .map(|mut b| std::mem::take(&mut *b))
            .unwrap_or(0);
        let binding = self.slot_binding.lock().ok().and_then(|mut b| b.take());
        let mono_now = self.store.clock.mono_now();
        let mut notify = false;
        if let Ok(mut g) = self.store.gate.lock() {
            g.global_inflight = g.global_inflight.saturating_sub(1);
            g.global_scratch = g.global_scratch.saturating_sub(dyn_bytes);
            if let Some((idx, ctx_id, owner_ticket, previous_idle)) = binding {
                if let Some(slot) = g.slots[idx] {
                    if slot.context_id == ctx_id {
                        let owns_ticket =
                            owner_ticket != 0 && slot.inflight_ticket == Some(owner_ticket);
                        if slot.evicted && (owns_ticket || !slot.in_flight) {
                            let freed = slot.total_retained().unwrap_or(0);
                            g.proc_retained = g.proc_retained.saturating_sub(freed);
                            g.slots[idx] = None;
                            g.quotas[idx] = QuotaSlot::default();
                            g.deadlines[idx] = None;
                            g.schedule_version = g.schedule_version.wrapping_add(1);
                            notify = true;
                        } else if owns_ticket {
                            let eff = previous_idle.min(slot.abs_deadline).min(slot.auth_deadline);
                            if mono_now >= eff {
                                let freed = slot.total_retained().unwrap_or(0);
                                g.proc_retained = g.proc_retained.saturating_sub(freed);
                                g.slots[idx] = None;
                                g.quotas[idx] = QuotaSlot::default();
                                g.deadlines[idx] = None;
                            } else if let Some(s) = g.slots[idx].as_mut() {
                                s.in_flight = false;
                                s.inflight_ticket = None;
                                s.activity = ActivityState::Idle { idle_deadline: eff };
                                g.deadlines[idx] = Some(DeadlineSlot {
                                    context_id: ctx_id,
                                    deadline: eff,
                                });
                            }
                            g.schedule_version = g.schedule_version.wrapping_add(1);
                            notify = true;
                        }
                    }
                }
            }
        }
        if notify {
            self.store.notify.notify_waiters();
        }
    }
}

#[derive(Clone)]
pub(crate) struct OpReservation {
    inner: Arc<OpReservationInner>,
}

impl OpReservation {
    pub(crate) fn bind_slot(
        &self,
        slot_idx: usize,
        context_id: u64,
        owner_ticket: u64,
        previous_idle: Instant,
    ) {
        if let Ok(mut b) = self.inner.slot_binding.lock() {
            *b = Some((slot_idx, context_id, owner_ticket, previous_idle));
        }
    }

    pub(crate) fn mark_committed(&self) {
        if let Ok(mut b) = self.inner.slot_binding.lock() {
            if let Some(entry) = b.as_mut() {
                // Zero ticket prevents drop from clearing a later concurrent op
                // while still freeing evicted retained/quota charges.
                entry.2 = 0;
            }
        }
    }

    pub(crate) fn dynamic_used(&self) -> usize {
        self.inner.dynamic_scratch.lock().map(|d| *d).unwrap_or(0)
    }

    pub(crate) fn charge_dynamic(&self, extra: usize) -> Result<(), StatusCode> {
        let mut g = lock_gate(&self.inner.store.gate)?;
        let mut dyn_guard = self
            .inner
            .dynamic_scratch
            .lock()
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let next_op = STAGING_PER_OP
            .checked_add(*dyn_guard)
            .and_then(|v| v.checked_add(extra))
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if next_op > MAX_OP_SCRATCH {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let next_global = g
            .global_scratch
            .checked_add(extra)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if next_global > MAX_GLOBAL_SCRATCH {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        *dyn_guard += extra;
        g.global_scratch = next_global;
        Ok(())
    }

    pub(crate) fn inner(&self) -> Arc<OpReservationInner> {
        self.inner.clone()
    }
}

/// Displaced old state held during replacement commit. Refunds ONLY
/// `retired_bytes` on drop; NEVER releases `in_flight` or `global_inflight`.
pub(crate) struct RetiredState {
    old_data: Option<Box<[u8]>>,
    retired_bytes: usize,
    reservation: Arc<OpReservationInner>,
}

impl Drop for RetiredState {
    fn drop(&mut self) {
        // Physically drop displaced backing BEFORE refunding scratch accounting.
        let data = self.old_data.take();
        drop(data);
        if self.retired_bytes > 0 {
            if let Ok(mut g) = self.reservation.store.gate.lock() {
                g.global_scratch = g.global_scratch.saturating_sub(self.retired_bytes);
            }
            if let Ok(mut d) = self.reservation.dynamic_scratch.lock() {
                *d = d.saturating_sub(self.retired_bytes);
            }
        }
    }
}

/// Backing owner for `Bytes::from_owner(...)`. Keeps `OpReservationInner` alive
/// until Hyper and every clone of the emitted `Bytes` frame physically drop.
pub(crate) struct OwnedProtectedFrame {
    data: Box<[u8]>,
    _reservation: Arc<OpReservationInner>,
}

impl AsRef<[u8]> for OwnedProtectedFrame {
    fn as_ref(&self) -> &[u8] {
        &self.data
    }
}

/// Synchronized pre-header linearization fence run by `router.rs` right before
/// handing HTTP status and `Set-Cookie` headers to Hyper.
#[derive(Clone)]
pub(crate) struct PendingHeaderFence {
    gate: Arc<Mutex<TrialGateCore>>,
    clock: Arc<dyn SessionClock>,
    stamp: TrialAdmissionStamp,
    admission_epoch: u64,
    context_slot: Option<(usize, u64, u64)>,
    pinned_auth_deadline: Option<Instant>,
    headers_to_attach: Vec<HeaderValue>,
}

impl PendingHeaderFence {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        gate: Arc<Mutex<TrialGateCore>>,
        clock: Arc<dyn SessionClock>,
        stamp: TrialAdmissionStamp,
        admission_epoch: u64,
        context_slot: Option<(usize, u64, u64)>,
        pinned_auth_deadline: Option<Instant>,
        headers_to_attach: Vec<HeaderValue>,
    ) -> Self {
        Self {
            gate,
            clock,
            stamp,
            admission_epoch,
            context_slot,
            pinned_auth_deadline,
            headers_to_attach,
        }
    }

    pub(crate) fn finalize(self, response: &mut Response<Body>) -> bool {
        let suppress = match self.gate.lock() {
            Err(_) => Some(18),
            Ok(mut g) => {
                let mono_now = self.clock.mono_now();
                let wall_now = self.clock.wall_now();
                match g.validate_stamp(&self.stamp, self.admission_epoch) {
                    Ok(()) => {
                        match g.check_wall_and_tighten(
                            wall_now,
                            mono_now,
                            self.stamp.auth_expires_at,
                            self.pinned_auth_deadline,
                        ) {
                            Err(_) => Some(18),
                            Ok(tightened) if mono_now >= tightened => Some(10),
                            Ok(_) => {
                                if let Some((idx, ctx_id, commit_ticket)) = self.context_slot {
                                    let live = g.slots[idx].as_ref().is_some_and(|s| {
                                        s.context_id == ctx_id
                                            && !s.evicted
                                            && s.last_commit_ticket == commit_ticket
                                            && mono_now < s.effective_deadline()
                                    });
                                    (!live).then_some(10)
                                } else {
                                    None
                                }
                            }
                        }
                    }
                    Err(GateError::Disabled) => Some(16),
                    Err(_) => Some(18),
                }
            }
        };
        if let Some(code) = suppress {
            suppress_response(response, code);
            return false;
        }
        for hv in self.headers_to_attach {
            response.headers_mut().append(header::SET_COOKIE, hv);
        }
        true
    }
}

fn suppress_response(response: &mut Response<Body>, code: u8) {
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.remove(header::SET_COOKIE);
    headers.insert(
        "x-responsecode",
        HeaderValue::from_str(&code.to_string()).unwrap_or_else(|_| HeaderValue::from_static("18")),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    *response.body_mut() = http_body_util::Full::new(Bytes::new())
        .map_err(|n| match n {})
        .boxed();
}

/// Protected response body checking `TrialGateCore` synchronously on every
/// `poll_frame()`. Once `Poll::Ready(Some(Ok(Frame::data(bytes))))` returns,
/// the frame is irreversibly released to the transport while
/// `Bytes::from_owner(OwnedProtectedFrame)` retains `Arc<OpReservationInner>`.
pub(crate) struct GuardedBody {
    pending: Option<Box<[u8]>>,
    gate: Arc<Mutex<TrialGateCore>>,
    clock: Arc<dyn SessionClock>,
    stamp: TrialAdmissionStamp,
    admission_epoch: u64,
    context_slot: Option<(usize, u64, u64)>,
    pinned_auth_deadline: Option<Instant>,
    reservation: Arc<OpReservationInner>,
}

impl GuardedBody {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        bytes: Box<[u8]>,
        gate: Arc<Mutex<TrialGateCore>>,
        clock: Arc<dyn SessionClock>,
        stamp: TrialAdmissionStamp,
        admission_epoch: u64,
        context_slot: Option<(usize, u64, u64)>,
        pinned_auth_deadline: Option<Instant>,
        reservation: Arc<OpReservationInner>,
    ) -> Self {
        Self {
            pending: Some(bytes),
            gate,
            clock,
            stamp,
            admission_epoch,
            context_slot,
            pinned_auth_deadline,
            reservation,
        }
    }
}

/// Checks parity with `setjoin_http_adapters::http_gate`'s 5 device-proof headers.
pub(crate) fn has_all_device_proof_headers(headers: &hyper::HeaderMap) -> bool {
    const HEADERS: [&str; 5] = [
        "x-device-id",
        "x-device-hmac",
        "x-device-nonce",
        "x-device-timestamp",
        "x-device-body-sha256",
    ];
    HEADERS.iter().all(|h| headers.contains_key(*h))
}

#[derive(Debug)]
struct DeliveryAbortedError;

impl std::fmt::Display for DeliveryAbortedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("isolated MAPI delivery revoked or expired")
    }
}

impl std::error::Error for DeliveryAbortedError {}

impl HttpBody for GuardedBody {
    type Data = Bytes;
    type Error = Box<dyn std::error::Error + Send + Sync>;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let Some(data) = self.pending.take() else {
            return Poll::Ready(None);
        };
        let Ok(mut g) = self.gate.lock() else {
            drop(data);
            return Poll::Ready(Some(Err(Box::new(DeliveryAbortedError))));
        };
        let mono_now = self.clock.mono_now();
        let wall_now = self.clock.wall_now();
        if g.validate_stamp(&self.stamp, self.admission_epoch).is_err() {
            drop(data);
            return Poll::Ready(Some(Err(Box::new(DeliveryAbortedError))));
        }
        let Ok(tightened) = g.check_wall_and_tighten(
            wall_now,
            mono_now,
            self.stamp.auth_expires_at,
            self.pinned_auth_deadline,
        ) else {
            drop(data);
            return Poll::Ready(Some(Err(Box::new(DeliveryAbortedError))));
        };
        if mono_now >= tightened {
            drop(data);
            return Poll::Ready(Some(Err(Box::new(DeliveryAbortedError))));
        }
        if let Some((idx, ctx_id, commit_ticket)) = self.context_slot {
            let valid = g.slots[idx].as_ref().is_some_and(|s| {
                s.context_id == ctx_id
                    && !s.evicted
                    && s.last_commit_ticket == commit_ticket
                    && mono_now < s.effective_deadline()
            });
            if !valid {
                drop(data);
                return Poll::Ready(Some(Err(Box::new(DeliveryAbortedError))));
            }
        }
        let owner = OwnedProtectedFrame {
            data,
            _reservation: self.reservation.clone(),
        };
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_owner(owner)))))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RetryOpKind {
    Connect = 1,
    Execute = 2,
    Disconnect = 3,
    Bind = 4,
    ResolveNames = 5,
    Unbind = 6,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CanonicalRequest<'a> {
    pub(crate) protocol_version: u16,
    pub(crate) boot_id: [u8; 16],
    pub(crate) endpoint: MapiCookieEndpoint,
    pub(crate) context_id: u64,
    pub(crate) identity: &'a IdentityBinding,
    pub(crate) op_kind: RetryOpKind,
    pub(crate) seq: u64,
    pub(crate) content_type: &'a str,
    pub(crate) client_application: &'a str,
    pub(crate) anchor_mailbox: Option<&'a str>,
    pub(crate) body: &'a [u8],
}

/// Preserves SMTP local-part case and ASCII-lowercases only the DNS domain.
pub(crate) fn normalize_anchor_mailbox(raw: &str) -> Option<String> {
    let (local, domain) = raw.split_once('@')?;
    if local.is_empty() || domain.is_empty() || domain.contains('@') {
        return None;
    }
    Some(format!("{local}@{}", domain.to_ascii_lowercase()))
}

impl CanonicalRequest<'_> {
    /// Length-delimited binary encoding with zero bearer tokens, cookies,
    /// correlation headers, or unknown extension headers.
    pub(crate) fn encode(&self) -> Result<Vec<u8>, StatusCode> {
        let mut out = Vec::with_capacity(256 + self.body.len());
        let push_bytes = |dst: &mut Vec<u8>, b: &[u8]| -> Result<(), StatusCode> {
            let len = u32::try_from(b.len()).map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
            dst.extend_from_slice(&len.to_be_bytes());
            dst.extend_from_slice(b);
            Ok(())
        };
        let push_opt = |dst: &mut Vec<u8>, opt: Option<&str>| -> Result<(), StatusCode> {
            match opt {
                None => dst.push(0),
                Some(s) => {
                    dst.push(1);
                    push_bytes(dst, s.as_bytes())?;
                }
            }
            Ok(())
        };
        out.extend_from_slice(RETRY_FORMAT_TAG);
        out.extend_from_slice(&self.protocol_version.to_be_bytes());
        out.extend_from_slice(&self.boot_id);
        out.push(match self.endpoint {
            MapiCookieEndpoint::Emsmdb => 1,
            MapiCookieEndpoint::Nspi => 2,
        });
        out.extend_from_slice(&self.context_id.to_be_bytes());
        let id = &self.identity.account;
        out.extend_from_slice(&id.actor_id.to_be_bytes());
        out.extend_from_slice(&id.tenant_id.to_be_bytes());
        out.extend_from_slice(&id.mailbox_id.to_be_bytes());
        out.extend_from_slice(&id.issued_at.to_be_bytes());
        out.extend_from_slice(&id.expires_at.to_be_bytes());
        out.extend_from_slice(&self.identity.trial_generation.to_be_bytes());
        out.extend_from_slice(&self.identity.authority_generation.to_be_bytes());
        push_bytes(&mut out, id.token_family.as_bytes())?;
        push_bytes(&mut out, id.token_jti.as_bytes())?;
        push_opt(&mut out, id.device_id.as_deref())?;
        out.push(self.op_kind as u8);
        out.extend_from_slice(&self.seq.to_be_bytes());
        push_bytes(&mut out, self.content_type.to_ascii_lowercase().as_bytes())?;
        push_bytes(&mut out, self.client_application.as_bytes())?;
        match self.anchor_mailbox {
            None => out.push(0),
            Some(anchor) => {
                let norm = normalize_anchor_mailbox(anchor).ok_or(StatusCode::BAD_REQUEST)?;
                out.push(1);
                push_bytes(&mut out, norm.as_bytes())?;
            }
        }
        push_bytes(&mut out, self.body)?;
        if out.len() > MAX_CTX_NORMALIZED_INPUT {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(out)
    }

    pub(crate) fn digest(encoded: &[u8]) -> [u8; 32] {
        let hash = digest::digest(&digest::SHA256, encoded);
        let mut out = [0u8; 32];
        out.copy_from_slice(hash.as_ref());
        out
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FreshnessEvidence {
    pub(crate) folder_id: i64,
    pub(crate) folder_xmin: i64,
    pub(crate) message_id: i64,
    pub(crate) message_xmin: i64,
    pub(crate) is_read: bool,
    pub(crate) directory_policy: Option<DirectoryPolicyMeta>,
    pub(crate) directory_query_len: u8,
    pub(crate) directory_query_ids: [u8; MAX_DIRECTORY_QUERY_NAMES],
    pub(crate) directory_candidates_digest: [u8; 32],
}

#[allow(dead_code)] // Constructed by session_adapter / tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpEffect {
    AdvanceSequence,
    NoStateChange,
}

#[allow(dead_code)] // Read by session_adapter / tests.
#[derive(Clone, Copy, Debug)]
pub struct SessionView {
    pub endpoint: MapiCookieEndpoint,
    pub context_id: u64,
    pub handles: HandleTable,
    pub tables: [Option<TableCursorState>; MAX_TABLES_PER_CONTEXT],
    pub directory_policy: Option<DirectoryPolicyMeta>,
}

#[derive(Clone, Copy, Debug)]
pub struct ProposedSessionState {
    pub handles: HandleTable,
    pub tables: [Option<TableCursorState>; MAX_TABLES_PER_CONTEXT],
    pub directory_policy: Option<DirectoryPolicyMeta>,
}

pub struct StagedOpOutcome {
    pub wire_response: Box<[u8]>,
    pub next_state: ProposedSessionState,
    pub effect: OpEffect,
    pub freshness: FreshnessEvidence,
}

#[allow(dead_code)] // Constructed by session_adapter / tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecutorError {
    Forbidden,
    BadRequest,
    PayloadTooLarge,
    Unavailable,
}

#[allow(dead_code)] // Constructed by session_adapter / tests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FreshnessError {
    Stale,
    Unauthorized,
    Unavailable,
}

#[allow(dead_code)] // Read by session_adapter / tests.
#[derive(Clone, Debug)]
pub enum ValidatedIsolatedOp {
    Connect {
        user_dn: String,
    },
    ExecuteRop {
        opcode: u8,
        rop_buffer: Vec<u8>,
        max_rop_out: u32,
    },
    Disconnect,
    Bind,
    ResolveNames {
        columns: Option<Vec<u32>>,
        names: Vec<String>,
    },
    Unbind,
    Ping,
}

pub trait IsolatedMapiExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        identity: &'a IdentityBinding,
        fixture: &'a FixtureSpec,
        view: &'a SessionView,
        op: &'a ValidatedIsolatedOp,
    ) -> AuthFuture<'a, Result<StagedOpOutcome, ExecutorError>>;

    fn verify_freshness<'a>(
        &'a self,
        identity: &'a IdentityBinding,
        fixture: &'a FixtureSpec,
        evidence: &'a FreshnessEvidence,
    ) -> AuthFuture<'a, Result<(), FreshnessError>>;
}

/// Strictly validates the 8 approved EMSMDB ROPs, rejects `GetHierarchyTable`,
/// `SyncConfigure`, writes, mixed batches, >= 2 homogeneous reads, trailing
/// bytes, and non-empty auxiliary blocks. Enforces the 32 KiB payload cap
/// (excluding the 8-byte `RPC_HEADER_EXT`) and `mapi_rop::MAX_ROPS` (256).
pub(crate) fn validate_single_readonly_execute(
    rop_buffer: &[u8],
    aux_len: usize,
) -> Result<u8, StatusCode> {
    if aux_len != 0 {
        return Err(StatusCode::FORBIDDEN);
    }
    let Some((hdr, payload)) = rop_buffer.split_first_chunk::<8>() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    if !hdr.starts_with(&[0, 0, 4, 0]) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let size = u16::from_le_bytes([hdr[4], hdr[5]]) as usize;
    let actual = u16::from_le_bytes([hdr[6], hdr[7]]) as usize;
    if size != payload.len() || actual != payload.len() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if payload.len() > MAX_ROP_PAYLOAD_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let (list, handles) = mapi_rop::split_rgb(rop_buffer).map_err(|e| match e {
        mapi_rop::RopError::BufferTooLarge | mapi_rop::RopError::TooManyRops => {
            StatusCode::PAYLOAD_TOO_LARGE
        }
        mapi_rop::RopError::UnknownOpcode(_) | mapi_rop::RopError::UnsetHandle => {
            StatusCode::FORBIDDEN
        }
        _ => StatusCode::BAD_REQUEST,
    })?;
    let Some(&opcode) = list.first() else {
        return Err(StatusCode::BAD_REQUEST);
    };
    // Exact 8 approved mailbox ROPs:
    // Release(0x01), OpenFolder(0x02), OpenMessage(0x03), GetContentsTable(0x05),
    // GetPropertiesSpecific(0x07), SetColumns(0x12), QueryRows(0x15), Logon(0xFE).
    match opcode {
        0x12 => {
            // SetColumns: [0x12, logon, handle_idx, flags=0, count_lo, count_hi, tags...]
            if list.len() < 6 || list[3] != 0 {
                return Err(StatusCode::BAD_REQUEST);
            }
            let hidx = usize::from(list[2]);
            if handles
                .get(hidx)
                .is_none_or(|&h| h == mapi_rop::EMPTY_HANDLE)
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            let count = usize::from(u16::from_le_bytes([list[4], list[5]]));
            if count == 0 || count > 128 || list.len() != 6 + count * 4 {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(opcode)
        }
        0x15 => {
            // QueryRows: [0x15, logon, handle_idx, flags, forward=1, count_lo, count_hi]
            if list.len() != 7 || list[3] > 1 || list[4] != 1 {
                return Err(StatusCode::BAD_REQUEST);
            }
            let count = u16::from_le_bytes([list[5], list[6]]);
            if count == 0 || count > 16 {
                return Err(StatusCode::BAD_REQUEST);
            }
            let hidx = usize::from(list[2]);
            if handles
                .get(hidx)
                .is_none_or(|&h| h == mapi_rop::EMPTY_HANDLE)
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(opcode)
        }
        0x07 => {
            let req = setjoin_http_wire::mapi_rop_codec::decode_request(list)
                .map_err(|_| StatusCode::BAD_REQUEST)?;
            let setjoin_http_wire::mapi_rop_codec::Request::GetPropertiesSpecific {
                input_handle_index,
                ref property_tags,
                ..
            } = req
            else {
                return Err(StatusCode::BAD_REQUEST);
            };
            if property_tags.is_empty() || property_tags.len() > 6 {
                return Err(StatusCode::FORBIDDEN);
            }
            for (i, tag) in property_tags.iter().enumerate() {
                let supported = matches!(
                    (tag.property_id, tag.property_type),
                    (0x6748, setjoin_http_wire::mapi_rop_codec::PTYP_INTEGER64)
                        | (0x674a, setjoin_http_wire::mapi_rop_codec::PTYP_INTEGER64)
                        | (0x0037, setjoin_http_wire::mapi_rop_codec::PTYP_STRING)
                        | (0x1000, setjoin_http_wire::mapi_rop_codec::PTYP_STRING)
                        | (0x0e07, setjoin_http_wire::mapi_rop_codec::PTYP_INTEGER32)
                        | (0x0e69, setjoin_http_wire::mapi_rop_codec::PTYP_BOOLEAN)
                );
                if !supported
                    || property_tags[..i].iter().any(|prev| {
                        prev.property_id == tag.property_id
                            && prev.property_type == tag.property_type
                    })
                {
                    return Err(StatusCode::FORBIDDEN);
                }
            }
            if handles
                .get(usize::from(input_handle_index))
                .is_none_or(|&h| h == mapi_rop::EMPTY_HANDLE)
            {
                return Err(StatusCode::BAD_REQUEST);
            }
            Ok(opcode)
        }
        0x01 | 0x02 | 0x03 | 0x05 | 0xfe => {
            let batch = mapi_rop::decode_rgb_in(rop_buffer).map_err(|e| match e {
                mapi_rop::RopError::BufferTooLarge | mapi_rop::RopError::TooManyRops => {
                    StatusCode::PAYLOAD_TOO_LARGE
                }
                mapi_rop::RopError::UnknownOpcode(_) | mapi_rop::RopError::UnsetHandle => {
                    StatusCode::FORBIDDEN
                }
                _ => StatusCode::BAD_REQUEST,
            })?;
            if batch.rops.len() != 1 {
                return Err(StatusCode::FORBIDDEN);
            }
            Ok(opcode)
        }
        _ => Err(StatusCode::FORBIDDEN),
    }
}

/// Strictly validates the 3 approved NSPI operations (`Bind`, `ResolveNames`,
/// `Unbind`) plus `PING`. Rejects all other 6 NSPI request types.
pub(crate) fn validate_nspi_request_type(
    raw: &str,
) -> Result<Option<mapi_nspi::RequestType>, StatusCode> {
    if raw.eq_ignore_ascii_case("PING") {
        return Ok(None);
    }
    match raw {
        "Bind" => Ok(Some(mapi_nspi::RequestType::Bind)),
        "ResolveNames" => Ok(Some(mapi_nspi::RequestType::ResolveNames)),
        "Unbind" => Ok(Some(mapi_nspi::RequestType::Unbind)),
        _ => Err(StatusCode::FORBIDDEN),
    }
}

/// Checks exact `max_rop_out` against `rop_buffer.len()` (preserving
/// `ecBufferTooSmall = 0x047d` with empty `rop_buffer` and zero state advance).
#[allow(dead_code)] // Retained helper for P07/conformance tests.
pub(crate) fn check_execute_output_capacity(
    response_bytes: &[u8],
    max_rop_out: u32,
) -> Result<OpEffect, StatusCode> {
    let payload = response_bytes
        .strip_prefix(b"DONE\r\n\r\n")
        .ok_or(StatusCode::BAD_GATEWAY)?;
    let frame = mapi_http::parse_response(mapi_http::RequestType::Execute, payload)
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    match frame.body {
        mapi_http::Response::Execute {
            error_code: 0,
            flags: 0,
            rop_buffer,
        } => {
            if rop_buffer.len() > max_rop_out as usize {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Ok(OpEffect::AdvanceSequence)
        }
        mapi_http::Response::Execute {
            error_code: 0x047d,
            flags: 0,
            rop_buffer: [],
        } => Ok(OpEffect::NoStateChange),
        _ => Err(StatusCode::FORBIDDEN),
    }
}

pub(crate) fn lock_gate(
    gate: &Mutex<TrialGateCore>,
) -> Result<MutexGuard<'_, TrialGateCore>, StatusCode> {
    gate.lock().map_err(|_| StatusCode::SERVICE_UNAVAILABLE)
}

pub struct MapiSessionStore {
    gate: Arc<Mutex<TrialGateCore>>,
    clock: Arc<dyn SessionClock>,
    boot_id: [u8; 16],
    input_arena: Mutex<Box<[u8]>>,
    result_arena: Mutex<Box<[u8]>>,
    notify: Notify,
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

impl MapiSessionStore {
    #[allow(dead_code)] // Constructed by P07 isolated trial host and tests.
    pub fn new(
        gate: Arc<Mutex<TrialGateCore>>,
        clock: Arc<dyn SessionClock>,
    ) -> Result<Arc<Self>, &'static str> {
        let mut boot_id = [0u8; 16];
        SystemRandom::new()
            .fill(&mut boot_id)
            .map_err(|_| "CSPRNG unavailable")?;
        if boot_id == [0u8; 16] {
            return Err("zero boot_id entropy");
        }
        Ok(Arc::new(Self {
            gate,
            clock,
            boot_id,
            input_arena: Mutex::new(vec![0u8; INPUT_ARENA_BYTES].into_boxed_slice()),
            result_arena: Mutex::new(vec![0u8; RESULT_ARENA_BYTES].into_boxed_slice()),
            notify: Notify::new(),
        }))
    }

    pub(crate) fn boot_id(&self) -> [u8; 16] {
        self.boot_id
    }

    pub(crate) fn gate(&self) -> &Arc<Mutex<TrialGateCore>> {
        &self.gate
    }

    pub(crate) fn clock(&self) -> &Arc<dyn SessionClock> {
        &self.clock
    }

    pub(crate) fn acquire_auth_proof_permit(&self) -> Result<AuthProofPermit, StatusCode> {
        let mut g = lock_gate(&self.gate)?;
        if g.auth_proof_inflight >= MAX_AUTH_PROOF_SLOTS {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let next_scratch = g
            .global_scratch
            .checked_add(AUTH_PROOF_RESERVE_BYTES)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if next_scratch > MAX_GLOBAL_SCRATCH {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        g.auth_proof_inflight += 1;
        g.global_scratch = next_scratch;
        Ok(AuthProofPermit {
            gate: self.gate.clone(),
            released: false,
        })
    }

    pub(crate) fn reserve_op(
        self: &Arc<Self>,
        dynamic_bytes: usize,
    ) -> Result<OpReservation, StatusCode> {
        let mut g = lock_gate(&self.gate)?;
        if g.global_inflight >= MAX_GLOBAL_INFLIGHT {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let op_total = STAGING_PER_OP
            .checked_add(dynamic_bytes)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if op_total > MAX_OP_SCRATCH {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let next_global = g
            .global_scratch
            .checked_add(dynamic_bytes)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if next_global > MAX_GLOBAL_SCRATCH {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        g.global_inflight += 1;
        g.global_scratch = next_global;
        Ok(OpReservation {
            inner: Arc::new(OpReservationInner {
                store: self.clone(),
                slot_binding: Mutex::new(None),
                dynamic_scratch: Mutex::new(dynamic_bytes),
            }),
        })
    }

    fn mint_unique_token(g: &TrialGateCore) -> Result<[u8; CONTEXT_TOKEN_LEN], StatusCode> {
        let rng = SystemRandom::new();
        for _ in 0..MAX_TOKEN_COLLISION_RETRIES {
            let mut entropy = [0u8; CONTEXT_TOKEN_RAW_BYTES];
            rng.fill(&mut entropy)
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let tok = encode_context_token(&entropy);
            let exists = g
                .slots
                .iter()
                .flatten()
                .any(|s| !s.evicted && ct_eq(&s.token, &tok));
            if !exists {
                return Ok(tok);
            }
        }
        Err(StatusCode::SERVICE_UNAVAILABLE)
    }

    fn find_slot_by_token(g: &TrialGateCore, tok: &[u8; CONTEXT_TOKEN_LEN]) -> Option<usize> {
        let mut found = None;
        for (i, slot) in g.slots.iter().enumerate() {
            if let Some(s) = slot {
                if !s.evicted && ct_eq(&s.token, tok) {
                    found = Some(i);
                }
            }
        }
        found
    }

    fn check_quotas(
        g: &TrialGateCore,
        user_id: i64,
        tenant_id: i64,
        replacing_slot: Option<usize>,
    ) -> Result<usize, StatusCode> {
        let mut total = 0usize;
        let mut user_count = 0usize;
        let mut tenant_count = 0usize;
        let mut free_idx = None;
        for (i, q) in g.quotas.iter().enumerate() {
            if Some(i) == replacing_slot {
                continue;
            }
            if q.active {
                total += 1;
                if q.user_id == user_id {
                    user_count += 1;
                }
                if q.tenant_id == tenant_id {
                    tenant_count += 1;
                }
            } else if free_idx.is_none() {
                free_idx = Some(i);
            }
        }
        if total >= MAX_CONTEXTS_PER_PROCESS
            || user_count >= MAX_CONTEXTS_PER_USER
            || tenant_count >= MAX_CONTEXTS_PER_TENANT
        {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
        replacing_slot
            .or(free_idx)
            .ok_or(StatusCode::PAYLOAD_TOO_LARGE)
    }

    /// Pre-validates an open/replace request without mutating any slot so
    /// failed `Connect`/`Bind` execution never creates or destroys a context.
    pub(crate) fn validate_open_or_replace(
        &self,
        endpoint: MapiCookieEndpoint,
        identity: &IdentityBinding,
        stamp: &TrialAdmissionStamp,
        admission_epoch: u64,
        cookies: PrivateMapiCookies,
    ) -> Result<(), u8> {
        let ctx_cookie = match cookies {
            PrivateMapiCookies::InvalidHeader => return Err(6),
            PrivateMapiCookies::Parsed {
                seq: SeqCookie::Malformed,
                ..
            } => return Err(6),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Malformed,
                ..
            } => return Err(6),
            PrivateMapiCookies::Parsed { context, .. } => context,
        };
        let inline_id = InlineIdentity::from_binding(identity).ok_or(1u8)?;
        let mut g = self.gate.lock().map_err(|_| 1u8)?;
        match g.validate_stamp(stamp, admission_epoch) {
            Ok(()) => {}
            Err(GateError::Disabled) => return Err(16),
            Err(GateError::Draining) => return Err(18),
            Err(_) => return Err(1),
        }
        let mono_now = self.clock.mono_now();
        let wall_now = self.clock.wall_now();
        if g.check_wall_and_tighten(wall_now, mono_now, identity.account.expires_at, None)
            .is_err()
        {
            return Err(10);
        }
        let replacing = match ctx_cookie {
            ContextCookie::Absent => None,
            ContextCookie::Malformed => return Err(6),
            ContextCookie::Token(old_tok) => {
                let idx = Self::find_slot_by_token(&g, &old_tok).ok_or(10u8)?;
                let old = g.slots[idx].as_ref().ok_or(10u8)?;
                if old.endpoint != endpoint
                    || old.identity != inline_id
                    || mono_now >= old.effective_deadline()
                {
                    return Err(10);
                }
                if old.in_flight {
                    return Err(15);
                }
                Some(idx)
            }
        };
        let _ = Self::check_quotas(
            &g,
            identity.account.actor_id,
            identity.account.tenant_id,
            replacing,
        )
        .map_err(|_| 1u8)?;
        Ok(())
    }

    /// Creates a brand-new context (or stages & atomically replaces a valid old
    /// context on explicit `Connect`/`Bind`). Reuses the caller's single
    /// `OpReservation` without allocating a duplicate reservation or zero-filled
    /// retirement buffer. Returns `(headers, slot_idx, context_id, commit_ticket)`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn open_or_replace_context(
        self: &Arc<Self>,
        endpoint: MapiCookieEndpoint,
        identity: &IdentityBinding,
        stamp: &TrialAdmissionStamp,
        admission_epoch: u64,
        cookies: PrivateMapiCookies,
        policy: Option<DirectoryPolicyMeta>,
        reservation: &OpReservation,
    ) -> Result<OpenContextOutput, u8> {
        let (ctx_cookie, _seq_cookie) = match cookies {
            PrivateMapiCookies::InvalidHeader => return Err(6),
            PrivateMapiCookies::Parsed {
                seq: SeqCookie::Malformed,
                ..
            } => return Err(6),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Malformed,
                ..
            } => return Err(6),
            PrivateMapiCookies::Parsed { context, seq } => (context, seq),
        };
        let inline_id = InlineIdentity::from_binding(identity).ok_or(1u8)?;
        let mut g = self.gate.lock().map_err(|_| 1u8)?;
        match g.validate_stamp(stamp, admission_epoch) {
            Ok(()) => {}
            Err(GateError::Disabled) => return Err(16),
            Err(GateError::Draining) => return Err(18),
            Err(_) => return Err(1),
        }
        let mono_now = self.clock.mono_now();
        let wall_now = self.clock.wall_now();
        let auth_deadline =
            match g.check_wall_and_tighten(wall_now, mono_now, identity.account.expires_at, None) {
                Ok(d) => d,
                Err(_) => return Err(10),
            };
        let replacing = match ctx_cookie {
            ContextCookie::Absent => None,
            ContextCookie::Malformed => return Err(6),
            ContextCookie::Token(old_tok) => {
                let idx = Self::find_slot_by_token(&g, &old_tok).ok_or(10u8)?;
                let old = g.slots[idx].as_ref().ok_or(10u8)?;
                if old.endpoint != endpoint
                    || old.identity != inline_id
                    || mono_now >= old.effective_deadline()
                {
                    return Err(10);
                }
                if old.in_flight {
                    return Err(15);
                }
                Some(idx)
            }
        };
        let slot_idx = Self::check_quotas(
            &g,
            identity.account.actor_id,
            identity.account.tenant_id,
            replacing,
        )
        .map_err(|_| 1u8)?;
        let new_token = Self::mint_unique_token(&g).map_err(|_| 1u8)?;
        let new_ctx_id = g.next_context_id;
        let Some(next_id) = g.next_context_id.checked_add(1) else {
            g.exhausted = true;
            return Err(1);
        };
        let commit_ticket = g.alloc_ticket().map_err(|_| 1u8)?;
        let abs_deadline = mono_now.checked_add(ABSOLUTE_LIFETIME).ok_or(10u8)?;
        let idle_deadline = mono_now
            .checked_add(IDLE_TIMEOUT)
            .ok_or(10u8)?
            .min(abs_deadline)
            .min(auth_deadline);
        let meta_bytes = size_of::<Option<SlotMeta>>();
        let old_bytes = replacing
            .and_then(|i| g.slots[i].as_ref()?.total_retained())
            .unwrap_or(0);
        let retained_after = g
            .proc_retained
            .checked_sub(old_bytes)
            .and_then(|v| v.checked_add(meta_bytes))
            .ok_or(1u8)?;
        if retained_after > MAX_PROC_RETAINED {
            return Err(1);
        }
        let retired = if let Some(old_idx) = replacing {
            let old_len = g.slots[old_idx]
                .as_ref()
                .map(|s| s.input_len + s.result_len)
                .unwrap_or(0);
            if old_len > 0 {
                let mut dyn_guard = reservation.inner.dynamic_scratch.lock().map_err(|_| 1u8)?;
                let next_op = STAGING_PER_OP
                    .checked_add(*dyn_guard)
                    .and_then(|v| v.checked_add(old_len))
                    .ok_or(1u8)?;
                let next_global = g.global_scratch.checked_add(old_len).ok_or(1u8)?;
                if next_op > MAX_OP_SCRATCH || next_global > MAX_GLOBAL_SCRATCH {
                    return Err(1);
                }
                *dyn_guard += old_len;
                g.global_scratch = next_global;
                Some(RetiredState {
                    old_data: None,
                    retired_bytes: old_len,
                    reservation: reservation.inner(),
                })
            } else {
                None
            }
        } else {
            None
        };
        g.next_context_id = next_id;
        g.proc_retained = retained_after;
        g.slots[slot_idx] = Some(SlotMeta {
            context_id: new_ctx_id,
            endpoint,
            token: new_token,
            identity: inline_id,
            last_completed_seq: None,
            next_seq: Some(0),
            last_commit_ticket: commit_ticket,
            last_op_ticket: commit_ticket,
            input_len: 0,
            result_len: 0,
            input_digest: [0u8; 32],
            has_retry: false,
            meta_logical_bytes: meta_bytes,
            abs_deadline,
            auth_deadline,
            activity: ActivityState::Idle { idle_deadline },
            evicted: false,
            in_flight: false,
            inflight_ticket: None,
            handles: HandleTable::new(),
            tables: [None; MAX_TABLES_PER_CONTEXT],
            directory_policy: policy,
            freshness: FreshnessEvidence::default(),
        });
        g.quotas[slot_idx] = QuotaSlot {
            active: true,
            user_id: identity.account.actor_id,
            tenant_id: identity.account.tenant_id,
        };
        g.deadlines[slot_idx] = Some(DeadlineSlot {
            context_id: new_ctx_id,
            deadline: idle_deadline,
        });
        g.schedule_version = g.schedule_version.wrapping_add(1);
        drop(g);
        self.notify.notify_waiters();
        let headers = format_set_cookie_headers(endpoint, &new_token, 0).map_err(|_| 1u8)?;
        Ok((headers, slot_idx, new_ctx_id, commit_ticket, retired))
    }

    /// Evaluates sequence transitions, inclusive arrival overlap fencing on ALL
    /// sequenced operations, expiry, staged teardown, reserved replay, and
    /// canonical retry matching (propagating canonicalization errors before
    /// setting `in_flight`).
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn classify_request(
        &self,
        endpoint: MapiCookieEndpoint,
        identity: &IdentityBinding,
        stamp: &TrialAdmissionStamp,
        admission_epoch: u64,
        arrival_ticket: u64,
        cookies: PrivateMapiCookies,
        is_ping: bool,
        is_teardown: bool,
        make_canonical: impl FnOnce(u64) -> Result<Vec<u8>, StatusCode>,
    ) -> Result<ClassifyOutcome, ClassifyError> {
        let (ctx_tok, seq_cookie) = match cookies {
            PrivateMapiCookies::InvalidHeader => return Err(ClassifyError::Protocol(6)),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Malformed,
                ..
            } => return Err(ClassifyError::Protocol(6)),
            PrivateMapiCookies::Parsed {
                seq: SeqCookie::Malformed,
                ..
            } => return Err(ClassifyError::Protocol(6)),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                ..
            } => return Err(ClassifyError::Protocol(13)),
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Token(tok),
                seq,
            } => (tok, seq),
        };
        let inline_id = InlineIdentity::from_binding(identity).ok_or(ClassifyError::Protocol(1))?;
        let mut g = self.gate.lock().map_err(|_| ClassifyError::Protocol(1))?;
        match g.validate_stamp(stamp, admission_epoch) {
            Ok(()) => {}
            Err(GateError::Disabled) => return Err(ClassifyError::Protocol(16)),
            Err(GateError::Draining) => return Err(ClassifyError::Protocol(18)),
            Err(_) => return Err(ClassifyError::Protocol(1)),
        }
        let mono_now = self.clock.mono_now();
        let wall_now = self.clock.wall_now();
        let idx = Self::find_slot_by_token(&g, &ctx_tok).ok_or(ClassifyError::Protocol(10))?;
        let mut slot = g.slots[idx].ok_or(ClassifyError::Protocol(10))?;
        if slot.endpoint != endpoint || slot.identity != inline_id {
            return Err(ClassifyError::Protocol(10));
        }
        let tightened = match g.check_wall_and_tighten(
            wall_now,
            mono_now,
            identity.account.expires_at,
            Some(slot.auth_deadline),
        ) {
            Ok(d) => d,
            Err(_) => {
                self.evict_locked(&mut g, idx);
                return Err(ClassifyError::Protocol(10));
            }
        };
        slot.auth_deadline = tightened;
        if mono_now >= slot.effective_deadline() {
            self.evict_locked(&mut g, idx);
            return Err(ClassifyError::Protocol(10));
        }
        if slot.in_flight {
            g.slots[idx] = Some(slot);
            return Err(ClassifyError::Protocol(15));
        }
        if is_ping {
            let idle = mono_now
                .checked_add(IDLE_TIMEOUT)
                .ok_or(ClassifyError::Protocol(10))?
                .min(slot.abs_deadline)
                .min(slot.auth_deadline);
            slot.activity = ActivityState::Idle {
                idle_deadline: idle,
            };
            g.slots[idx] = Some(slot);
            g.deadlines[idx] = Some(DeadlineSlot {
                context_id: slot.context_id,
                deadline: idle,
            });
            g.schedule_version = g.schedule_version.wrapping_add(1);
            let rem = slot
                .effective_deadline()
                .saturating_duration_since(mono_now);
            let ctx_id = slot.context_id;
            let commit_ticket = slot.last_commit_ticket;
            drop(g);
            self.notify.notify_waiters();
            return Ok(ClassifyOutcome::Ping {
                slot_idx: idx,
                context_id: ctx_id,
                commit_ticket,
                remaining: rem,
            });
        }
        let seq = match seq_cookie {
            SeqCookie::Absent => return Err(ClassifyError::Protocol(13)),
            SeqCookie::Malformed => return Err(ClassifyError::Protocol(6)),
            SeqCookie::Value(s) => s,
        };
        // Inclusive arrival-ticket fence applies to ALL sequenced operations
        // (teardown, replay, and execute) before selecting an arm.
        if arrival_ticket <= slot.last_op_ticket {
            return Err(ClassifyError::Protocol(15));
        }
        if is_teardown {
            let expected = slot.next_seq.unwrap_or(u64::MAX);
            if seq != expected {
                return Err(ClassifyError::Protocol(15));
            }
            let previous_idle = match slot.activity {
                ActivityState::Idle { idle_deadline } => idle_deadline,
                ActivityState::InFlight => slot.effective_deadline(),
            };
            let owner_ticket = g
                .alloc_inflight_ticket()
                .map_err(|_| ClassifyError::Protocol(1))?;
            slot.in_flight = true;
            slot.inflight_ticket = Some(owner_ticket);
            slot.activity = ActivityState::InFlight;
            g.slots[idx] = Some(slot);
            g.deadlines[idx] = Some(DeadlineSlot {
                context_id: slot.context_id,
                deadline: slot.abs_deadline.min(slot.auth_deadline),
            });
            g.schedule_version = g.schedule_version.wrapping_add(1);
            let view = SessionView {
                endpoint: slot.endpoint,
                context_id: slot.context_id,
                handles: slot.handles,
                tables: slot.tables,
                directory_policy: slot.directory_policy,
            };
            return Ok(ClassifyOutcome::Teardown {
                slot_idx: idx,
                context_id: slot.context_id,
                owner_ticket,
                previous_idle,
                view: Box::new(view),
            });
        }
        let canonical_vec = make_canonical(slot.context_id).map_err(ClassifyError::Http)?;
        if slot.last_completed_seq == Some(seq) && slot.has_retry {
            if canonical_vec.len() != slot.input_len {
                return Err(ClassifyError::Protocol(15));
            }
            let digest = CanonicalRequest::digest(&canonical_vec);
            if !ct_eq(&digest, &slot.input_digest) {
                return Err(ClassifyError::Protocol(15));
            }
            let input_arena = self
                .input_arena
                .lock()
                .map_err(|_| ClassifyError::Protocol(1))?;
            let start = idx * MAX_CTX_NORMALIZED_INPUT;
            if &input_arena[start..start + slot.input_len] != canonical_vec.as_slice() {
                return Err(ClassifyError::Protocol(15));
            }
            drop(input_arena);
            let result_arena = self
                .result_arena
                .lock()
                .map_err(|_| ClassifyError::Protocol(1))?;
            let rstart = idx * MAX_CTX_RETRY_RESULT;
            let cached = result_arena[rstart..rstart + slot.result_len]
                .to_vec()
                .into_boxed_slice();
            drop(result_arena);
            let previous_idle = match slot.activity {
                ActivityState::Idle { idle_deadline } => idle_deadline,
                ActivityState::InFlight => slot.effective_deadline(),
            };
            let owner_ticket = g
                .alloc_inflight_ticket()
                .map_err(|_| ClassifyError::Protocol(1))?;
            let commit_ticket = slot.last_commit_ticket;
            slot.in_flight = true;
            slot.inflight_ticket = Some(owner_ticket);
            slot.activity = ActivityState::InFlight;
            g.slots[idx] = Some(slot);
            g.deadlines[idx] = Some(DeadlineSlot {
                context_id: slot.context_id,
                deadline: slot.abs_deadline.min(slot.auth_deadline),
            });
            g.schedule_version = g.schedule_version.wrapping_add(1);
            return Ok(ClassifyOutcome::Replay {
                slot_idx: idx,
                context_id: slot.context_id,
                owner_ticket,
                previous_idle,
                commit_ticket,
                cached_bytes: cached,
                freshness: slot.freshness,
            });
        }
        if slot.next_seq == Some(seq) {
            let previous_idle = match slot.activity {
                ActivityState::Idle { idle_deadline } => idle_deadline,
                ActivityState::InFlight => slot.effective_deadline(),
            };
            let owner_ticket = g
                .alloc_inflight_ticket()
                .map_err(|_| ClassifyError::Protocol(1))?;
            slot.in_flight = true;
            slot.inflight_ticket = Some(owner_ticket);
            slot.activity = ActivityState::InFlight;
            g.slots[idx] = Some(slot);
            g.deadlines[idx] = Some(DeadlineSlot {
                context_id: slot.context_id,
                deadline: slot.abs_deadline.min(slot.auth_deadline),
            });
            g.schedule_version = g.schedule_version.wrapping_add(1);
            let view = SessionView {
                endpoint: slot.endpoint,
                context_id: slot.context_id,
                handles: slot.handles,
                tables: slot.tables,
                directory_policy: slot.directory_policy,
            };
            return Ok(ClassifyOutcome::Execute {
                slot_idx: idx,
                context_id: slot.context_id,
                owner_ticket,
                seq,
                previous_idle,
                canonical_bytes: canonical_vec,
                view: Box::new(view),
            });
        }
        Err(ClassifyError::Protocol(15))
    }

    /// Completes a reserved replay after async freshness and live-authority
    /// rechecks, verifying the commit ticket is unchanged.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn finish_replay(
        &self,
        slot_idx: usize,
        context_id: u64,
        owner_ticket: u64,
        expected_commit_ticket: u64,
        stamp: &TrialAdmissionStamp,
        admission_epoch: u64,
    ) -> Result<[HeaderValue; 2], u8> {
        let mut g = self.gate.lock().map_err(|_| 1u8)?;
        match g.validate_stamp(stamp, admission_epoch) {
            Ok(()) => {}
            Err(GateError::Disabled) => return Err(16),
            Err(GateError::Draining) => return Err(18),
            Err(_) => return Err(1),
        }
        let mono_now = self.clock.mono_now();
        let wall_now = self.clock.wall_now();
        let mut slot = g.slots[slot_idx].ok_or(10u8)?;
        if slot.context_id != context_id
            || slot.evicted
            || slot.inflight_ticket != Some(owner_ticket)
            || slot.last_commit_ticket != expected_commit_ticket
        {
            return Err(10);
        }
        let tightened = match g.check_wall_and_tighten(
            wall_now,
            mono_now,
            stamp.auth_expires_at,
            Some(slot.auth_deadline),
        ) {
            Ok(d) => d,
            Err(_) => {
                self.evict_locked(&mut g, slot_idx);
                return Err(10);
            }
        };
        slot.auth_deadline = tightened;
        if mono_now >= slot.abs_deadline.min(slot.auth_deadline) {
            self.evict_locked(&mut g, slot_idx);
            return Err(10);
        }
        let idle = mono_now
            .checked_add(IDLE_TIMEOUT)
            .ok_or(10u8)?
            .min(slot.abs_deadline)
            .min(slot.auth_deadline);
        let op_ticket = g.alloc_ticket().map_err(|_| 1u8)?;
        slot.last_op_ticket = op_ticket;
        slot.in_flight = false;
        slot.inflight_ticket = None;
        slot.activity = ActivityState::Idle {
            idle_deadline: idle,
        };
        g.slots[slot_idx] = Some(slot);
        g.deadlines[slot_idx] = Some(DeadlineSlot {
            context_id,
            deadline: idle,
        });
        g.schedule_version = g.schedule_version.wrapping_add(1);
        let emit_seq = slot.next_seq.unwrap_or(u64::MAX);
        let tok = slot.token;
        let ep = slot.endpoint;
        drop(g);
        self.notify.notify_waiters();
        format_set_cookie_headers(ep, &tok, emit_seq).map_err(|_| 1u8)
    }

    /// Commits a staged teardown (`Disconnect` or `Unbind`), evicting the slot
    /// only after the wire reply has been encoded and live authority verified.
    pub(crate) fn commit_teardown(
        &self,
        slot_idx: usize,
        context_id: u64,
        owner_ticket: u64,
        stamp: &TrialAdmissionStamp,
        admission_epoch: u64,
    ) -> Result<([HeaderValue; 2], Instant), u8> {
        let mut g = self.gate.lock().map_err(|_| 1u8)?;
        match g.validate_stamp(stamp, admission_epoch) {
            Ok(()) => {}
            Err(GateError::Disabled) => return Err(16),
            Err(GateError::Draining) => return Err(18),
            Err(_) => return Err(1),
        }
        let mono_now = self.clock.mono_now();
        let wall_now = self.clock.wall_now();
        let mut slot = g.slots[slot_idx].ok_or(10u8)?;
        if slot.context_id != context_id
            || slot.evicted
            || slot.inflight_ticket != Some(owner_ticket)
        {
            return Err(10);
        }
        let tightened = match g.check_wall_and_tighten(
            wall_now,
            mono_now,
            stamp.auth_expires_at,
            Some(slot.auth_deadline),
        ) {
            Ok(d) => d,
            Err(_) => {
                self.evict_locked(&mut g, slot_idx);
                return Err(10);
            }
        };
        slot.auth_deadline = tightened;
        if mono_now >= slot.abs_deadline.min(slot.auth_deadline) {
            self.evict_locked(&mut g, slot_idx);
            return Err(10);
        }
        let ep = slot.endpoint;
        // Mark evicted and immediately release slot (teardown completed).
        let freed = slot.total_retained().unwrap_or(0);
        g.proc_retained = g.proc_retained.saturating_sub(freed);
        g.slots[slot_idx] = None;
        g.quotas[slot_idx] = QuotaSlot::default();
        g.deadlines[slot_idx] = None;
        g.schedule_version = g.schedule_version.wrapping_add(1);
        drop(g);
        self.notify.notify_waiters();
        Ok((format_clear_cookie_headers(ep), tightened))
    }

    /// Dual-equation atomic commit transitioning logical state back to `Idle`
    /// while updating retained memory, retry arenas, and commit ticket.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn commit_execution(
        &self,
        slot_idx: usize,
        context_id: u64,
        owner_ticket: u64,
        seq: u64,
        stamp: &TrialAdmissionStamp,
        admission_epoch: u64,
        canonical_input: &[u8],
        wire_response: &[u8],
        next_state: ProposedSessionState,
        effect: OpEffect,
        freshness: FreshnessEvidence,
        op_scratch_used: usize,
    ) -> Result<([HeaderValue; 2], u64), u8> {
        if canonical_input.len() > MAX_CTX_NORMALIZED_INPUT
            || wire_response.len() > MAX_CTX_RETRY_RESULT
        {
            return Err(1);
        }
        let mut g = self.gate.lock().map_err(|_| 1u8)?;
        match g.validate_stamp(stamp, admission_epoch) {
            Ok(()) => {}
            Err(GateError::Disabled) => return Err(16),
            Err(GateError::Draining) => return Err(18),
            Err(_) => return Err(1),
        }
        let mono_now = self.clock.mono_now();
        let wall_now = self.clock.wall_now();
        let mut slot = g.slots[slot_idx].ok_or(10u8)?;
        if slot.context_id != context_id
            || slot.evicted
            || slot.inflight_ticket != Some(owner_ticket)
        {
            return Err(10);
        }
        let tightened = match g.check_wall_and_tighten(
            wall_now,
            mono_now,
            stamp.auth_expires_at,
            Some(slot.auth_deadline),
        ) {
            Ok(d) => d,
            Err(_) => {
                self.evict_locked(&mut g, slot_idx);
                return Err(10);
            }
        };
        slot.auth_deadline = tightened;
        if mono_now >= slot.abs_deadline.min(slot.auth_deadline) {
            self.evict_locked(&mut g, slot_idx);
            return Err(10);
        }
        let old_retained = slot.total_retained().ok_or(1u8)?;
        let new_input_len = if matches!(effect, OpEffect::AdvanceSequence) {
            canonical_input.len()
        } else {
            slot.input_len
        };
        let new_result_len = if matches!(effect, OpEffect::AdvanceSequence) {
            wire_response.len()
        } else {
            slot.result_len
        };
        let new_retained = new_input_len
            .checked_add(new_result_len)
            .and_then(|v| v.checked_add(slot.meta_logical_bytes))
            .ok_or(1u8)?;
        if new_retained > MAX_CTX_RETAINED - CONTROL_SHARE_PER_SLOT {
            return Err(1);
        }
        let retained_after = g
            .proc_retained
            .checked_sub(old_retained)
            .and_then(|v| v.checked_add(new_retained))
            .ok_or(1u8)?;
        if retained_after > MAX_PROC_RETAINED {
            return Err(1);
        }
        // Scratch check: never subtract permanently allocated static staging.
        if STAGING_PER_OP
            .checked_add(op_scratch_used)
            .is_none_or(|v| v > MAX_OP_SCRATCH)
        {
            return Err(1);
        }
        let op_ticket = g.alloc_ticket().map_err(|_| 1u8)?;
        if matches!(effect, OpEffect::AdvanceSequence) {
            let mut input_arena = self.input_arena.lock().map_err(|_| 1u8)?;
            let istart = slot_idx * MAX_CTX_NORMALIZED_INPUT;
            input_arena[istart..istart + canonical_input.len()].copy_from_slice(canonical_input);
            drop(input_arena);
            let mut result_arena = self.result_arena.lock().map_err(|_| 1u8)?;
            let rstart = slot_idx * MAX_CTX_RETRY_RESULT;
            result_arena[rstart..rstart + wire_response.len()].copy_from_slice(wire_response);
            drop(result_arena);
            slot.input_len = canonical_input.len();
            slot.result_len = wire_response.len();
            slot.input_digest = CanonicalRequest::digest(canonical_input);
            slot.has_retry = true;
            slot.last_completed_seq = Some(seq);
            slot.next_seq = seq.checked_add(1);
            slot.last_commit_ticket = op_ticket;
            slot.handles = next_state.handles;
            slot.tables = next_state.tables;
            slot.directory_policy = next_state.directory_policy;
            slot.freshness = freshness;
        }
        slot.last_op_ticket = op_ticket;
        let idle = mono_now
            .checked_add(IDLE_TIMEOUT)
            .ok_or(10u8)?
            .min(slot.abs_deadline)
            .min(slot.auth_deadline);
        slot.in_flight = false;
        slot.inflight_ticket = None;
        slot.activity = ActivityState::Idle {
            idle_deadline: idle,
        };
        g.proc_retained = retained_after;
        g.slots[slot_idx] = Some(slot);
        g.deadlines[slot_idx] = Some(DeadlineSlot {
            context_id,
            deadline: idle,
        });
        g.schedule_version = g.schedule_version.wrapping_add(1);
        let emit_seq = slot.next_seq.unwrap_or(u64::MAX);
        let commit_ticket = slot.last_commit_ticket;
        let tok = slot.token;
        let ep = slot.endpoint;
        drop(g);
        self.notify.notify_waiters();
        let hdrs = format_set_cookie_headers(ep, &tok, emit_seq).map_err(|_| 1u8)?;
        Ok((hdrs, commit_ticket))
    }

    fn evict_locked(&self, g: &mut TrialGateCore, idx: usize) {
        let Some(mut slot) = g.slots[idx] else {
            return;
        };
        if slot.in_flight {
            // Safe expiry under full scratch saturation: never move an expired
            // in-flight slot into scratch. Mark evicted so lookup immediately
            // returns 10 while retained/quota charges stay alive until the
            // final Arc<OpReservationInner> drops.
            slot.evicted = true;
            g.slots[idx] = Some(slot);
            g.deadlines[idx] = None;
        } else {
            let freed = slot.total_retained().unwrap_or(0);
            g.proc_retained = g.proc_retained.saturating_sub(freed);
            g.slots[idx] = None;
            g.quotas[idx] = QuotaSlot::default();
            g.deadlines[idx] = None;
        }
        g.schedule_version = g.schedule_version.wrapping_add(1);
    }

    /// Runs one expiry sweep and returns the next earliest deadline.
    #[allow(dead_code)] // Called by spawn_expiry_task / tests.
    pub(crate) fn sweep_expired(&self) -> (Option<Instant>, u64) {
        let Ok(mut g) = self.gate.lock() else {
            return (None, 0);
        };
        let mono_now = self.clock.mono_now();
        let mut next: Option<Instant> = None;
        for idx in 0..MAX_CONTEXTS_PER_PROCESS {
            let Some(ds) = g.deadlines[idx] else {
                continue;
            };
            let matches_live = g.slots[idx]
                .as_ref()
                .is_some_and(|s| s.context_id == ds.context_id && !s.evicted);
            if !matches_live {
                g.deadlines[idx] = None;
                continue;
            }
            if mono_now >= ds.deadline {
                self.evict_locked(&mut g, idx);
            } else {
                next = Some(next.map_or(ds.deadline, |prev| prev.min(ds.deadline)));
            }
        }
        (next, g.schedule_version)
    }

    /// Race-free wake timer using `schedule_version` + pinned `Notify`.
    #[allow(dead_code)] // Called by IsolatedTrialRuntime::new (P07).
    pub(crate) fn spawn_expiry_task(
        self: &Arc<Self>,
        cancel: CancellationToken,
    ) -> tokio::task::JoinHandle<()> {
        let store = self.clone();
        tokio::spawn(async move {
            loop {
                let (next_deadline, seen_version) = store.sweep_expired();
                let notified = store.notify.notified();
                tokio::pin!(notified);
                let changed = store
                    .gate
                    .lock()
                    .map(|g| g.schedule_version != seen_version)
                    .unwrap_or(true);
                if changed {
                    continue;
                }
                match next_deadline {
                    Some(deadline) => {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = &mut notified => continue,
                            _ = tokio::time::sleep_until(deadline.into()) => continue,
                        }
                    }
                    None => {
                        tokio::select! {
                            _ = cancel.cancelled() => break,
                            _ = &mut notified => continue,
                        }
                    }
                }
            }
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClassifyError {
    Protocol(u8),
    Http(StatusCode),
}

pub(crate) enum ClassifyOutcome {
    Ping {
        slot_idx: usize,
        context_id: u64,
        commit_ticket: u64,
        remaining: Duration,
    },
    Teardown {
        slot_idx: usize,
        context_id: u64,
        owner_ticket: u64,
        previous_idle: Instant,
        view: Box<SessionView>,
    },
    Replay {
        slot_idx: usize,
        context_id: u64,
        owner_ticket: u64,
        previous_idle: Instant,
        commit_ticket: u64,
        cached_bytes: Box<[u8]>,
        freshness: FreshnessEvidence,
    },
    Execute {
        slot_idx: usize,
        context_id: u64,
        owner_ticket: u64,
        seq: u64,
        previous_idle: Instant,
        canonical_bytes: Vec<u8>,
        view: Box<SessionView>,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct FakeClock {
        mono_ms: AtomicU64,
        wall_ms: AtomicU64,
        base_mono: Instant,
    }

    impl FakeClock {
        fn new(wall_secs: u64) -> Arc<Self> {
            Arc::new(Self {
                mono_ms: AtomicU64::new(0),
                wall_ms: AtomicU64::new(wall_secs * 1000),
                base_mono: Instant::now(),
            })
        }
        fn adv_mono(&self, d: Duration) {
            self.mono_ms
                .fetch_add(d.as_millis() as u64, Ordering::SeqCst);
        }
        fn set_wall_secs(&self, s: u64) {
            self.wall_ms.store(s * 1000, Ordering::SeqCst);
        }
    }

    impl SessionClock for FakeClock {
        fn mono_now(&self) -> Instant {
            self.base_mono + Duration::from_millis(self.mono_ms.load(Ordering::SeqCst))
        }
        fn wall_now(&self) -> SystemTime {
            UNIX_EPOCH + Duration::from_millis(self.wall_ms.load(Ordering::SeqCst))
        }
    }

    fn make_store(clock: Arc<dyn SessionClock>) -> Arc<MapiSessionStore> {
        let gate = Arc::new(Mutex::new(TrialGateCore::new(
            TrialLifecycleState::Active { generation: 1 },
            1,
        )));
        MapiSessionStore::new(gate, clock).unwrap()
    }

    fn ident(actor: i64, tenant: i64, mailbox: i64, exp: i64) -> IdentityBinding {
        IdentityBinding {
            account: AccountBinding {
                actor_id: actor,
                tenant_id: tenant,
                mailbox_id: mailbox,
                token_family: "11111111-1111-4111-8111-111111111111".into(),
                token_jti: "0123456789abcdef0123456789abcdef".into(),
                issued_at: 1_700_000_000,
                expires_at: exp,
                device_id: Some("dev-1".into()),
            },
            trial_generation: 1,
            authority_generation: 1,
        }
    }

    fn stamp(exp: i64) -> TrialAdmissionStamp {
        TrialAdmissionStamp {
            trial_generation: 1,
            authority_generation: 1,
            mode: TrialMode::Active,
            auth_expires_at: exp,
        }
    }

    fn tok_from_headers(hdrs: &[HeaderValue; 2]) -> [u8; CONTEXT_TOKEN_LEN] {
        let s = hdrs[0].to_str().unwrap();
        let val = s.split_once('=').unwrap().1.split_once(';').unwrap().0;
        let mut out = [0u8; CONTEXT_TOKEN_LEN];
        out.copy_from_slice(val.as_bytes());
        out
    }

    #[test]
    fn arena_compile_time_bounds_and_single_meta_charge() {
        const {
            assert!(RETAINED_PHYSICAL_BYTES <= 24 * 1024 * 1024);
            assert!(MAX_PROC_RETAINED - RETAINED_PHYSICAL_BYTES >= 8 * 1024 * 1024);
            assert!(STAGING_ARRAY_BYTES <= 2 * 1024 * 1024);
            assert!(size_of::<Option<SlotMeta>>() <= MAX_SLOT_META_BYTES);
        }
    }

    #[test]
    fn handle_allocator_final_id_and_no_revive_past_256() {
        let mut ht = HandleTable::new();
        ht.next_id = mapi_rop::EMPTY_HANDLE - 1;
        let last = ht.allocate(None, HandleKind::Logon, 0, 1).unwrap();
        assert_eq!(last.get(), u32::MAX - 1);
        assert_eq!(
            ht.allocate(None, HandleKind::Folder, 0, 2),
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        assert!(ht
            .get(NonZeroU32::new(mapi_rop::EMPTY_HANDLE).unwrap())
            .is_none());

        let mut ht2 = HandleTable::new();
        let first = ht2.allocate(None, HandleKind::Logon, 0, 1).unwrap();
        for i in 0..300i64 {
            let h = ht2
                .allocate(Some(first), HandleKind::Message, 0, i)
                .unwrap();
            assert!(ht2.release_cascading(h));
            assert!(ht2.get(h).is_none());
        }
        assert!(ht2.next_id > 300);
        // Live capacity cap is 256.
        for i in 0..255i64 {
            assert!(ht2.allocate(Some(first), HandleKind::Folder, 0, i).is_ok());
        }
        assert_eq!(
            ht2.allocate(Some(first), HandleKind::Folder, 0, 999),
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        assert!(ht2.release_cascading(first));
        assert_eq!(ht2.live_count, 0);
    }

    #[test]
    fn context_quotas_4_user_32_tenant_128_process_combined() {
        let clk = FakeClock::new(1_700_000_100);
        let store = make_store(clk);
        let exp = 1_700_003_700;
        let st = stamp(exp);
        // 4 per user combined across EMSMDB + NSPI.
        let res = store.reserve_op(0).unwrap();
        for i in 0..4 {
            let ep = if i % 2 == 0 {
                MapiCookieEndpoint::Emsmdb
            } else {
                MapiCookieEndpoint::Nspi
            };
            assert!(store
                .open_or_replace_context(
                    ep,
                    &ident(1, 10, 100, exp),
                    &st,
                    1,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Absent,
                        seq: SeqCookie::Absent,
                    },
                    None,
                    &res,
                )
                .is_ok());
        }
        assert!(matches!(
            store.open_or_replace_context(
                MapiCookieEndpoint::Emsmdb,
                &ident(1, 10, 100, exp),
                &st,
                1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res,
            ),
            Err(1)
        ));
        // Fill tenant 10 to 32 contexts (already 4).
        for u in 2..=8 {
            for _ in 0..4 {
                assert!(store
                    .open_or_replace_context(
                        MapiCookieEndpoint::Emsmdb,
                        &ident(u, 10, 100 + u, exp),
                        &st,
                        1,
                        PrivateMapiCookies::Parsed {
                            context: ContextCookie::Absent,
                            seq: SeqCookie::Absent,
                        },
                        None,
                        &res,
                    )
                    .is_ok());
            }
        }
        assert!(store
            .open_or_replace_context(
                MapiCookieEndpoint::Nspi,
                &ident(99, 10, 199, exp),
                &st,
                1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res,
            )
            .is_err());
        // Fill remaining 3 tenants to 128 total.
        for t in 11..=13 {
            for u in 1..=8 {
                for _ in 0..4 {
                    assert!(store
                        .open_or_replace_context(
                            MapiCookieEndpoint::Emsmdb,
                            &ident(t * 100 + u, t, t * 1000 + u, exp),
                            &st,
                            1,
                            PrivateMapiCookies::Parsed {
                                context: ContextCookie::Absent,
                                seq: SeqCookie::Absent,
                            },
                            None,
                            &res,
                        )
                        .is_ok());
                }
            }
        }
        assert!(store
            .open_or_replace_context(
                MapiCookieEndpoint::Emsmdb,
                &ident(9999, 99, 9999, exp),
                &st,
                1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res,
            )
            .is_err());
    }

    #[test]
    fn adjacent_60k_90k_transfer_and_overlap_fence_and_release_retry() {
        let clk = FakeClock::new(1_700_000_100);
        let store = make_store(clk.clone());
        let exp = 1_700_003_700;
        let id = ident(1, 10, 100, exp);
        let st = stamp(exp);
        let res = store.reserve_op(0).unwrap();
        let (hdrs, idx, ctx_id, _, _) = store
            .open_or_replace_context(
                MapiCookieEndpoint::Emsmdb,
                &id,
                &st,
                1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res,
            )
            .unwrap();
        let tok = tok_from_headers(&hdrs);

        // Arrival ticket captured AFTER open (before op 0 commits).
        let (ep0, overlap_arrival) = store.gate.lock().unwrap().capture_entry().unwrap();
        let input60 = vec![b'a'; 60 * 1024];
        let resp90 = vec![b'r'; 90 * 1024];
        let (owner0, view) = match store
            .classify_request(
                MapiCookieEndpoint::Emsmdb,
                &id,
                &st,
                ep0,
                overlap_arrival,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Value(0),
                },
                false,
                false,
                |_| Ok(input60.clone()),
            )
            .unwrap()
        {
            ClassifyOutcome::Execute {
                owner_ticket, view, ..
            } => (owner_ticket, view),
            _ => panic!("expected Execute"),
        };
        let mut h = view.handles;
        let logon = h.allocate(None, HandleKind::Logon, 0, 1).unwrap();
        let (set0, commit0) = store
            .commit_execution(
                idx,
                ctx_id,
                owner0,
                0,
                &st,
                ep0,
                &input60,
                &resp90,
                ProposedSessionState {
                    handles: h,
                    tables: view.tables,
                    directory_policy: None,
                },
                OpEffect::AdvanceSequence,
                FreshnessEvidence::default(),
                0,
            )
            .unwrap();
        assert!(set0[1].to_str().unwrap().starts_with("sj_emsmdb_seq=1;"));

        // Request arriving at `overlap_arrival` (<= last_commit_ticket) is REJECTED as 15!
        let err = store.classify_request(
            MapiCookieEndpoint::Emsmdb,
            &id,
            &st,
            ep0,
            overlap_arrival,
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Token(tok),
                seq: SeqCookie::Value(0),
            },
            false,
            false,
            |_| Ok(input60.clone()),
        );
        assert!(matches!(err, Err(ClassifyError::Protocol(15))));

        // Request arriving AFTER commit replays cleanly and emits seq=1!
        let (ep1, after_arrival) = store.gate.lock().unwrap().capture_entry().unwrap();
        match store
            .classify_request(
                MapiCookieEndpoint::Emsmdb,
                &id,
                &st,
                ep1,
                after_arrival,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Value(0),
                },
                false,
                false,
                |_| Ok(input60.clone()),
            )
            .unwrap()
        {
            ClassifyOutcome::Replay {
                owner_ticket,
                cached_bytes,
                commit_ticket,
                ..
            } => {
                assert_eq!(commit_ticket, commit0);
                assert_eq!(&*cached_bytes, &resp90[..]);
                let set_cookies = store
                    .finish_replay(idx, ctx_id, owner_ticket, commit_ticket, &st, ep1)
                    .unwrap();
                assert!(set_cookies[1]
                    .to_str()
                    .unwrap()
                    .starts_with("sj_emsmdb_seq=1;"));
            }
            _ => panic!("expected Replay"),
        }

        // Op 1 reusing `after_arrival` (captured before `finish_replay` completed) is rejected as 15.
        let stale_err = store.classify_request(
            MapiCookieEndpoint::Emsmdb,
            &id,
            &st,
            ep1,
            after_arrival,
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Token(tok),
                seq: SeqCookie::Value(1),
            },
            false,
            false,
            |_| Ok(vec![b'z'; 60 * 1024]),
        );
        assert!(matches!(stale_err, Err(ClassifyError::Protocol(15))));

        // Op 1 arriving AFTER `finish_replay` releases `logon` handle, then exact retry succeeds.
        let (ep1_rel, rel_arrival) = store.gate.lock().unwrap().capture_entry().unwrap();
        let mut h2 = h;
        assert!(h2.release_cascading(logon));
        let rel_in = vec![b'z'; 60 * 1024];
        let rel_out = vec![b'q'; 90 * 1024];
        let owner1 = match store
            .classify_request(
                MapiCookieEndpoint::Emsmdb,
                &id,
                &st,
                ep1_rel,
                rel_arrival,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Value(1),
                },
                false,
                false,
                |_| Ok(rel_in.clone()),
            )
            .unwrap()
        {
            ClassifyOutcome::Execute { owner_ticket, .. } => owner_ticket,
            _ => panic!("expected Execute"),
        };
        let _ = store
            .commit_execution(
                idx,
                ctx_id,
                owner1,
                1,
                &st,
                ep1_rel,
                &rel_in,
                &rel_out,
                ProposedSessionState {
                    handles: h2,
                    tables: [None; MAX_TABLES_PER_CONTEXT],
                    directory_policy: None,
                },
                OpEffect::AdvanceSequence,
                FreshnessEvidence::default(),
                0,
            )
            .unwrap();
        let (ep2, retry_rel_arrival) = store.gate.lock().unwrap().capture_entry().unwrap();
        assert!(matches!(
            store.classify_request(
                MapiCookieEndpoint::Emsmdb,
                &id,
                &st,
                ep2,
                retry_rel_arrival,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Value(1),
                },
                false,
                false,
                |_| Ok(rel_in.clone()),
            ),
            Ok(ClassifyOutcome::Replay { .. })
        ));
    }

    #[test]
    fn full_scratch_expiry_and_unified_reservation_drop_orders() {
        let clk = FakeClock::new(1_700_000_100);
        let store = make_store(clk.clone());
        let exp = 1_700_003_700;
        let st = stamp(exp);
        let mut ops = Vec::new();
        for _ in 0..8 {
            let r = store.reserve_op(MAX_OP_SCRATCH - STAGING_PER_OP).unwrap();
            ops.push(r);
        }
        // 9th op refused immediately with 503.
        assert_eq!(
            store.reserve_op(0).err(),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );

        // Full-scratch expiry succeeds unconditionally without moving into scratch.
        let (hdrs, idx, ctx_id, _, _) = store
            .open_or_replace_context(
                MapiCookieEndpoint::Emsmdb,
                &ident(1, 10, 100, exp),
                &st,
                1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &ops[0],
            )
            .unwrap();
        let tok = tok_from_headers(&hdrs);
        {
            let mut g = store.gate.lock().unwrap();
            let s = g.slots[idx].as_mut().unwrap();
            s.in_flight = true;
            s.activity = ActivityState::InFlight;
            g.deadlines[idx] = Some(DeadlineSlot {
                context_id: ctx_id,
                deadline: clk.mono_now(),
            });
        }
        let _ = store.sweep_expired();
        {
            let g = store.gate.lock().unwrap();
            assert!(g.slots[idx].unwrap().evicted);
            assert!(MapiSessionStore::find_slot_by_token(&g, &tok).is_none());
        }
        drop(ops);
        assert_eq!(store.gate.lock().unwrap().global_inflight, 0);

        // Both destruction orders for RetiredState + OwnedProtectedFrame keep slot occupied until final drop.
        let res = store.reserve_op(100).unwrap();
        let frame = OwnedProtectedFrame {
            data: vec![1u8; 32].into_boxed_slice(),
            _reservation: res.inner(),
        };
        let retired = RetiredState {
            old_data: Some(vec![2u8; 64].into_boxed_slice()),
            retired_bytes: 64,
            reservation: res.inner(),
        };
        drop(res);
        assert_eq!(store.gate.lock().unwrap().global_inflight, 1);
        drop(retired);
        assert_eq!(store.gate.lock().unwrap().global_inflight, 1);
        drop(frame);
        assert_eq!(store.gate.lock().unwrap().global_inflight, 0);
    }

    #[test]
    fn canonical_encoding_forced_collision_forward_jump_and_rollback() {
        let clk = FakeClock::new(1_700_000_100);
        let store = make_store(clk.clone());
        let exp = 1_700_003_700;
        let id = ident(1, 10, 100, exp);
        let st = stamp(exp);
        let req1 = CanonicalRequest {
            protocol_version: PROTOCOL_VERSION_V1,
            boot_id: store.boot_id(),
            endpoint: MapiCookieEndpoint::Emsmdb,
            context_id: 1,
            identity: &id,
            op_kind: RetryOpKind::Execute,
            seq: 0,
            content_type: "application/mapi-http",
            client_application: "OUTLOOK.EXE/16.0.0.1",
            anchor_mailbox: Some("Alice.Smith@EXAMPLE.ORG"),
            body: b"body1",
        }
        .encode()
        .unwrap();
        let req2 = CanonicalRequest {
            protocol_version: PROTOCOL_VERSION_V1,
            boot_id: store.boot_id(),
            endpoint: MapiCookieEndpoint::Emsmdb,
            context_id: 1,
            identity: &id,
            op_kind: RetryOpKind::Execute,
            seq: 0,
            content_type: "application/mapi-http",
            client_application: "OUTLOOK.EXE/16.0.0.1",
            anchor_mailbox: Some("Alice.Smith@example.org"),
            body: b"body1",
        }
        .encode()
        .unwrap();
        assert_eq!(req1, req2);
        // Preserves local-part case!
        let req_lower_local = CanonicalRequest {
            protocol_version: PROTOCOL_VERSION_V1,
            boot_id: store.boot_id(),
            endpoint: MapiCookieEndpoint::Emsmdb,
            context_id: 1,
            identity: &id,
            op_kind: RetryOpKind::Execute,
            seq: 0,
            content_type: "application/mapi-http",
            client_application: "OUTLOOK.EXE/16.0.0.1",
            anchor_mailbox: Some("alice.smith@example.org"),
            body: b"body1",
        }
        .encode()
        .unwrap();
        assert_ne!(req1, req_lower_local);

        // Forced digest collision: same SHA-256 digest stored, unequal bytes -> 15!
        let res = store.reserve_op(0).unwrap();
        let (hdrs, idx, ctx_id, _, _) = store
            .open_or_replace_context(
                MapiCookieEndpoint::Emsmdb,
                &id,
                &st,
                1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res,
            )
            .unwrap();
        let tok = tok_from_headers(&hdrs);
        let owner_t = store.gate.lock().unwrap().alloc_inflight_ticket().unwrap();
        store.gate.lock().unwrap().slots[idx]
            .as_mut()
            .unwrap()
            .inflight_ticket = Some(owner_t);
        let _ = store.commit_execution(
            idx,
            ctx_id,
            owner_t,
            0,
            &st,
            1,
            &req1,
            b"ok",
            ProposedSessionState {
                handles: HandleTable::new(),
                tables: [None; MAX_TABLES_PER_CONTEXT],
                directory_policy: None,
            },
            OpEffect::AdvanceSequence,
            FreshnessEvidence::default(),
            0,
        );
        // Overwrite stored digest with digest of req_lower_local to force byte-for-byte check.
        store.gate.lock().unwrap().slots[idx]
            .as_mut()
            .unwrap()
            .input_digest = CanonicalRequest::digest(&req_lower_local);
        let (ep, arr) = store.gate.lock().unwrap().capture_entry().unwrap();
        assert!(matches!(
            store.classify_request(
                MapiCookieEndpoint::Emsmdb,
                &id,
                &st,
                ep,
                arr,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Value(0),
                },
                false,
                false,
                |_| Ok(req_lower_local.clone()),
            ),
            Err(ClassifyError::Protocol(15))
        ));

        // Forward wall-clock jump past expires_at rejects even if mono barely moved!
        clk.adv_mono(Duration::from_secs(10));
        clk.set_wall_secs(exp as u64 + 1);
        assert!(matches!(
            store.classify_request(
                MapiCookieEndpoint::Emsmdb,
                &id,
                &st,
                ep,
                arr,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Absent,
                },
                true,
                false,
                |_| Ok(Vec::new()),
            ),
            Err(ClassifyError::Protocol(10))
        ));

        // Wall-clock rollback across endpoints fails closed with 10.
        clk.set_wall_secs(exp as u64 - 500);
        assert!(matches!(
            store.open_or_replace_context(
                MapiCookieEndpoint::Nspi,
                &id,
                &st,
                1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res,
            ),
            Err(10)
        ));
    }

    #[test]
    fn rop_nspi_allowlists_and_guarded_body_and_wake_timer() {
        assert_eq!(validate_nspi_request_type("PING"), Ok(None));
        assert_eq!(
            validate_nspi_request_type("Bind"),
            Ok(Some(mapi_nspi::RequestType::Bind))
        );
        assert_eq!(
            validate_nspi_request_type("ResolveNames"),
            Ok(Some(mapi_nspi::RequestType::ResolveNames))
        );
        assert_eq!(
            validate_nspi_request_type("Unbind"),
            Ok(Some(mapi_nspi::RequestType::Unbind))
        );
        assert_eq!(
            validate_nspi_request_type("QueryRows"),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            validate_nspi_request_type("GetMatches"),
            Err(StatusCode::FORBIDDEN)
        );

        // Non-empty aux rejected before parsing.
        assert_eq!(
            validate_single_readonly_execute(&[0, 0, 4, 0, 0, 0, 0, 0], 1),
            Err(StatusCode::FORBIDDEN)
        );
        // Oversize 32 KiB + 1 ROP payload rejected with 413.
        let mut big = vec![0u8; 8 + MAX_ROP_PAYLOAD_BYTES + 1];
        big[..4].copy_from_slice(&[0, 0, 4, 0]);
        let sz = ((MAX_ROP_PAYLOAD_BYTES + 1) as u16).to_le_bytes();
        big[4..6].copy_from_slice(&sz);
        big[6..8].copy_from_slice(&sz);
        assert_eq!(
            validate_single_readonly_execute(&big, 0),
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );

        // GetHierarchyTable (0x04) rejected (rgbRop carries 2-byte LE size prefix).
        let mut hier = vec![0, 0, 4, 0, 3, 0, 3, 0, 3, 0, 0x04];
        assert_eq!(
            validate_single_readonly_execute(&hier, 0),
            Err(StatusCode::FORBIDDEN)
        );
        hier[10] = 0x70; // SyncConfigure
        assert_eq!(
            validate_single_readonly_execute(&hier, 0),
            Err(StatusCode::FORBIDDEN)
        );
    }

    #[tokio::test]
    async fn guarded_body_withholds_bytes_on_revocation_and_timer_shuts_down() {
        use http_body_util::BodyExt as _;
        let clk = FakeClock::new(1_700_000_100);
        let store = make_store(clk.clone());
        let cancel = CancellationToken::new();
        let handle = store.spawn_expiry_task(cancel.clone());
        let res = store.reserve_op(64).unwrap();
        let st = stamp(1_700_003_700);
        let mut body = GuardedBody::new(
            b"secret-body".to_vec().into_boxed_slice(),
            store.gate.clone(),
            clk.clone(),
            st,
            1,
            None,
            None,
            res.inner(),
        );
        // Expired pinned_auth_deadline withholds teardown bytes and headers even before slot reuse.
        let mut expired_body = GuardedBody::new(
            b"teardown".to_vec().into_boxed_slice(),
            store.gate.clone(),
            clk.clone(),
            st,
            1,
            None,
            Some(clk.mono_now()),
            res.inner(),
        );
        let err = expired_body.frame().await.unwrap().unwrap_err();
        assert!(format!("{err}").contains("revoked or expired"));
        let mut bad_slot_body = GuardedBody::new(
            b"slot".to_vec().into_boxed_slice(),
            store.gate.clone(),
            clk.clone(),
            st,
            1,
            Some((0, 999, 1)),
            None,
            res.inner(),
        );
        assert!(bad_slot_body.frame().await.unwrap().is_err());
        let mut resp_fence = Response::new(
            http_body_util::Full::new(Bytes::new())
                .map_err(|n| match n {})
                .boxed(),
        );
        assert!(!PendingHeaderFence::new(
            store.gate.clone(),
            clk.clone(),
            st,
            1,
            None,
            Some(clk.mono_now()),
            Vec::new(),
        )
        .finalize(&mut resp_fence));
        // Live pinned_auth_deadline with valid wall clock passes finalize.
        let mut ok_fence = Response::new(
            http_body_util::Full::new(Bytes::new())
                .map_err(|n| match n {})
                .boxed(),
        );
        assert!(PendingHeaderFence::new(
            store.gate.clone(),
            clk.clone(),
            st,
            1,
            None,
            Some(clk.mono_now() + Duration::from_secs(60)),
            Vec::new(),
        )
        .finalize(&mut ok_fence));
        // Wall-clock rollback fails finalize with 18.
        clk.set_wall_secs(1_699_000_000);
        let mut rb_fence = Response::new(
            http_body_util::Full::new(Bytes::new())
                .map_err(|n| match n {})
                .boxed(),
        );
        assert!(!PendingHeaderFence::new(
            store.gate.clone(),
            clk.clone(),
            st,
            1,
            None,
            None,
            Vec::new(),
        )
        .finalize(&mut rb_fence));
        drop(res);
        // Transition to Draining before poll_frame() -> protected bytes withheld!
        store
            .gate
            .lock()
            .unwrap()
            .transition(TrialLifecycleState::Draining { generation: 2 })
            .unwrap();
        let frame = body.frame().await.unwrap();
        assert!(frame.is_err());
        cancel.cancel();
        handle.await.unwrap();
    }

    #[test]
    fn error_paths_output_capacity_permits_and_lifecycle_fences() {
        // 1. check_execute_output_capacity branches.
        assert_eq!(
            check_execute_output_capacity(b"BAD", 1024),
            Err(StatusCode::BAD_GATEWAY)
        );
        assert_eq!(
            check_execute_output_capacity(b"DONE\r\n\r\n\x01", 1024),
            Err(StatusCode::BAD_GATEWAY)
        );
        let ok_exec = mapi_http::encode_response(&mapi_http::Frame {
            body: mapi_http::Response::Execute {
                error_code: 0,
                flags: 0,
                rop_buffer: &[0, 0, 4, 0, 2, 0, 2, 0, 2, 0],
            },
            auxiliary: Vec::new(),
        })
        .unwrap();
        let mut ok_wire = b"DONE\r\n\r\n".to_vec();
        ok_wire.extend_from_slice(&ok_exec);
        assert_eq!(
            check_execute_output_capacity(&ok_wire, 10),
            Ok(OpEffect::AdvanceSequence)
        );
        assert_eq!(
            check_execute_output_capacity(&ok_wire, 9),
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        let small_exec = mapi_http::encode_response(&mapi_http::Frame {
            body: mapi_http::Response::Execute {
                error_code: 0x047d,
                flags: 0,
                rop_buffer: &[],
            },
            auxiliary: Vec::new(),
        })
        .unwrap();
        let mut small_wire = b"DONE\r\n\r\n".to_vec();
        small_wire.extend_from_slice(&small_exec);
        assert_eq!(
            check_execute_output_capacity(&small_wire, 0),
            Ok(OpEffect::NoStateChange)
        );
        let err_exec = mapi_http::encode_response(&mapi_http::Frame {
            body: mapi_http::Response::Execute {
                error_code: 5,
                flags: 0,
                rop_buffer: &[],
            },
            auxiliary: Vec::new(),
        })
        .unwrap();
        let mut err_wire = b"DONE\r\n\r\n".to_vec();
        err_wire.extend_from_slice(&err_exec);
        assert_eq!(
            check_execute_output_capacity(&err_wire, 1024),
            Err(StatusCode::FORBIDDEN)
        );

        // 2. validate_single_readonly_execute error paths for SetColumns/QueryRows/GetPropertiesSpecific.
        let mk_rgb = |list: &[u8], handles: &[u32]| {
            let rop_size = (2 + list.len()) as u16;
            let total = (2 + list.len() + handles.len() * 4) as u16;
            let mut out = Vec::with_capacity(8 + usize::from(total));
            out.extend_from_slice(&[0, 0, 4, 0]);
            out.extend_from_slice(&total.to_le_bytes());
            out.extend_from_slice(&total.to_le_bytes());
            out.extend_from_slice(&rop_size.to_le_bytes());
            out.extend_from_slice(list);
            for h in handles {
                out.extend_from_slice(&h.to_le_bytes());
            }
            out
        };
        assert_eq!(
            validate_single_readonly_execute(&[0, 0, 4], 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&[1, 0, 4, 0, 0, 0, 0, 0], 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&[0, 0, 4, 0, 1, 0, 0, 0], 0),
            Err(StatusCode::BAD_REQUEST)
        );
        // SetColumns invalid flags/handle/count/len.
        assert_eq!(
            validate_single_readonly_execute(&mk_rgb(&[0x12, 0, 0, 1, 1, 0, 1, 0, 0, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(
                &mk_rgb(
                    &[0x12, 0, 0, 0, 1, 0, 1, 0, 0, 0],
                    &[mapi_rop::EMPTY_HANDLE]
                ),
                0
            ),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&mk_rgb(&[0x12, 0, 0, 0, 0, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        // QueryRows invalid len/flags/handle.
        assert_eq!(
            validate_single_readonly_execute(&mk_rgb(&[0x15, 0, 0, 0, 1], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&mk_rgb(&[0x15, 0, 0, 2, 1, 1, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(
                &mk_rgb(&[0x15, 0, 0, 0, 1, 1, 0], &[mapi_rop::EMPTY_HANDLE]),
                0
            ),
            Err(StatusCode::BAD_REQUEST)
        );
        // GetPropertiesSpecific invalid handle.
        let gp_bad = setjoin_http_wire::mapi_rop_codec::encode_requests(&[
            setjoin_http_wire::mapi_rop_codec::Request::GetPropertiesSpecific {
                logon_id: 0,
                input_handle_index: 0,
                property_size_limit: 256,
                want_unicode: true,
                property_tags: vec![setjoin_http_wire::mapi_rop_codec::PropertyTag {
                    property_id: 0x0037,
                    property_type: setjoin_http_wire::mapi_rop_codec::PTYP_STRING,
                }],
            },
        ])
        .unwrap();
        assert_eq!(
            validate_single_readonly_execute(&mk_rgb(&gp_bad, &[mapi_rop::EMPTY_HANDLE]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&mk_rgb(&[0x07, 0, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        // Unknown opcode.
        assert_eq!(
            validate_single_readonly_execute(&mk_rgb(&[0x0a, 0, 0], &[1]), 0),
            Err(StatusCode::FORBIDDEN)
        );

        // 3. validate_nspi_request_type all branches.
        assert_eq!(validate_nspi_request_type("ping"), Ok(None));
        assert_eq!(
            validate_nspi_request_type("Bind"),
            Ok(Some(mapi_nspi::RequestType::Bind))
        );
        assert_eq!(
            validate_nspi_request_type("ResolveNames"),
            Ok(Some(mapi_nspi::RequestType::ResolveNames))
        );
        assert_eq!(
            validate_nspi_request_type("Unbind"),
            Ok(Some(mapi_nspi::RequestType::Unbind))
        );
        assert_eq!(
            validate_nspi_request_type("QueryRows"),
            Err(StatusCode::FORBIDDEN)
        );

        // 4. acquire_auth_proof_permit limit & drop.
        let clk = FakeClock::new(1_700_000_100);
        let store = make_store(clk.clone());
        let mut permits = Vec::new();
        for _ in 0..MAX_AUTH_PROOF_SLOTS {
            permits.push(store.acquire_auth_proof_permit().unwrap());
        }
        assert_eq!(
            store.acquire_auth_proof_permit().err(),
            Some(StatusCode::SERVICE_UNAVAILABLE)
        );
        drop(permits);
        assert!(store.acquire_auth_proof_permit().is_ok());

        // 5. validate_open_or_replace, open_or_replace_context, classify_request,
        //    finish_replay, commit_teardown, transition, and bump_authority_generation errors.
        let id = ident(10, 20, 30, 1_700_003_700);
        let other = ident(11, 20, 31, 1_700_003_700);
        let st = stamp(1_700_003_700);
        let ep = MapiCookieEndpoint::Emsmdb;
        let (ep0, a0) = store.gate.lock().unwrap().capture_entry().unwrap();
        assert_eq!(
            store.validate_open_or_replace(ep, &id, &st, ep0, PrivateMapiCookies::InvalidHeader),
            Err(6)
        );
        assert_eq!(
            store.validate_open_or_replace(
                ep,
                &id,
                &st,
                ep0,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Malformed,
                    seq: SeqCookie::Absent,
                }
            ),
            Err(6)
        );
        let fake_tok = [b'A'; CONTEXT_TOKEN_LEN];
        assert_eq!(
            store.validate_open_or_replace(
                ep,
                &id,
                &st,
                ep0,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(fake_tok),
                    seq: SeqCookie::Absent,
                }
            ),
            Err(10)
        );
        assert_eq!(
            store
                .classify_request(
                    ep,
                    &id,
                    &st,
                    ep0,
                    a0,
                    PrivateMapiCookies::InvalidHeader,
                    false,
                    false,
                    |_| Ok(vec![])
                )
                .err(),
            Some(ClassifyError::Protocol(6))
        );
        assert_eq!(
            store
                .classify_request(
                    ep,
                    &id,
                    &st,
                    ep0,
                    a0,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Absent,
                        seq: SeqCookie::Absent,
                    },
                    false,
                    false,
                    |_| Ok(vec![])
                )
                .err(),
            Some(ClassifyError::Protocol(13))
        );
        assert_eq!(
            store
                .classify_request(
                    ep,
                    &id,
                    &st,
                    ep0,
                    a0,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Malformed,
                        seq: SeqCookie::Absent,
                    },
                    false,
                    false,
                    |_| Ok(vec![])
                )
                .err(),
            Some(ClassifyError::Protocol(6))
        );
        assert_eq!(
            store
                .classify_request(
                    ep,
                    &id,
                    &st,
                    ep0,
                    a0,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(fake_tok),
                        seq: SeqCookie::Malformed,
                    },
                    false,
                    false,
                    |_| Ok(vec![])
                )
                .err(),
            Some(ClassifyError::Protocol(6))
        );
        let res = store.reserve_op(64).unwrap();
        let (hdrs, idx, ctx_id, _ct, _) = store
            .open_or_replace_context(
                ep,
                &id,
                &st,
                ep0,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res,
            )
            .unwrap();
        drop(res);
        let tok_str = hdrs[0]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        let tok: [u8; CONTEXT_TOKEN_LEN] = tok_str.as_bytes().try_into().unwrap();
        // Wrong endpoint / wrong identity -> 10.
        let (ep1, a1) = store.gate.lock().unwrap().capture_entry().unwrap();
        assert_eq!(
            store
                .classify_request(
                    MapiCookieEndpoint::Nspi,
                    &id,
                    &st,
                    ep1,
                    a1,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(tok),
                        seq: SeqCookie::Absent,
                    },
                    true,
                    false,
                    |_| Ok(vec![])
                )
                .err(),
            Some(ClassifyError::Protocol(10))
        );
        assert_eq!(
            store
                .classify_request(
                    ep,
                    &other,
                    &st,
                    ep1,
                    a1,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(tok),
                        seq: SeqCookie::Absent,
                    },
                    true,
                    false,
                    |_| Ok(vec![])
                )
                .err(),
            Some(ClassifyError::Protocol(10))
        );
        // Absent / malformed seq on non-PING -> 13 / 6.
        assert_eq!(
            store
                .classify_request(
                    ep,
                    &id,
                    &st,
                    ep1,
                    a1,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(tok),
                        seq: SeqCookie::Absent,
                    },
                    false,
                    false,
                    |_| Ok(vec![])
                )
                .err(),
            Some(ClassifyError::Protocol(13))
        );
        // Bad sequence -> 15; canonicalization HTTP error propagates.
        assert_eq!(
            store
                .classify_request(
                    ep,
                    &id,
                    &st,
                    ep1,
                    a1,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(tok),
                        seq: SeqCookie::Value(9),
                    },
                    false,
                    false,
                    |_| Ok(vec![1, 2])
                )
                .err(),
            Some(ClassifyError::Protocol(15))
        );
        assert_eq!(
            store
                .classify_request(
                    ep,
                    &id,
                    &st,
                    ep1,
                    a1,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(tok),
                        seq: SeqCookie::Value(0),
                    },
                    false,
                    false,
                    |_| Err(StatusCode::PAYLOAD_TOO_LARGE)
                )
                .err(),
            Some(ClassifyError::Http(StatusCode::PAYLOAD_TOO_LARGE))
        );
        // Teardown commit with wrong owner ticket -> 10; replay finish with wrong ticket -> 10.
        assert_eq!(
            store.commit_teardown(idx, ctx_id, 9999, &st, ep1).err(),
            Some(10)
        );
        assert_eq!(store.finish_replay(idx, ctx_id, 9999, 0, &st, ep1), Err(10));
        // Invalid lifecycle transitions.
        assert_eq!(
            store
                .gate
                .lock()
                .unwrap()
                .transition(TrialLifecycleState::Probing { generation: 1 }),
            Err(GateError::Forbidden)
        );
        store
            .gate
            .lock()
            .unwrap()
            .transition(TrialLifecycleState::Draining { generation: 2 })
            .unwrap();
        assert_eq!(
            store
                .gate
                .lock()
                .unwrap()
                .transition(TrialLifecycleState::Active { generation: 3 }),
            Err(GateError::Forbidden)
        );
        assert_eq!(
            store
                .gate
                .lock()
                .unwrap()
                .transition(TrialLifecycleState::Off { generation: 2 }),
            Err(GateError::Forbidden)
        );
        assert_eq!(
            store.commit_teardown(idx, ctx_id, 0, &st, ep1).err(),
            Some(18)
        );
        assert_eq!(store.finish_replay(idx, ctx_id, 0, 0, &st, ep1), Err(18));
        assert_eq!(
            store
                .commit_execution(
                    idx,
                    ctx_id,
                    0,
                    0,
                    &st,
                    ep1,
                    &[],
                    &[],
                    ProposedSessionState {
                        handles: HandleTable::new(),
                        tables: [None; MAX_TABLES_PER_CONTEXT],
                        directory_policy: None,
                    },
                    OpEffect::AdvanceSequence,
                    FreshnessEvidence::default(),
                    0,
                )
                .err(),
            Some(18)
        );
        // Clock rollback tightens/evicts safely.
        clk.set_wall_secs(1_699_000_000);
        store
            .gate
            .lock()
            .unwrap()
            .transition(TrialLifecycleState::Off { generation: 3 })
            .unwrap();
        assert_eq!(
            store
                .gate
                .lock()
                .unwrap()
                .bump_authority_generation()
                .unwrap(),
            2
        );
        assert_eq!(
            store.validate_open_or_replace(
                ep,
                &id,
                &st,
                ep1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                }
            ),
            Err(16)
        );
        // Expired slot evicted by sweep_expired.
        let _ = store.sweep_expired();
    }

    #[test]
    fn open_replace_and_reservation_drop_branches() {
        let clk = FakeClock::new(1_700_000_000);
        let store = make_store(clk.clone());
        let st = stamp(1_700_003_600);
        let id = ident(10, 1, 100, 1_700_003_600);
        let other = ident(11, 1, 101, 1_700_003_600);
        let ep = MapiCookieEndpoint::Emsmdb;
        let (ep0, _) = store.gate.lock().unwrap().capture_entry().unwrap();
        // validate_open_or_replace and open_or_replace_context malformed/invalid cookies -> 6.
        for bad in [
            PrivateMapiCookies::InvalidHeader,
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Malformed,
                seq: SeqCookie::Absent,
            },
            PrivateMapiCookies::Parsed {
                context: ContextCookie::Absent,
                seq: SeqCookie::Malformed,
            },
        ] {
            assert_eq!(
                store.validate_open_or_replace(ep, &id, &st, ep0, bad),
                Err(6)
            );
            let res = store.reserve_op(64).unwrap();
            assert_eq!(
                store
                    .open_or_replace_context(ep, &id, &st, ep0, bad, None, &res)
                    .err(),
                Some(6)
            );
        }
        // Unknown token -> 10 on both validate and open_or_replace.
        let fake_tok = [b'a'; CONTEXT_TOKEN_LEN];
        assert_eq!(
            store.validate_open_or_replace(
                ep,
                &id,
                &st,
                ep0,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(fake_tok),
                    seq: SeqCookie::Absent,
                }
            ),
            Err(10)
        );
        let res = store.reserve_op(64).unwrap();
        assert_eq!(
            store
                .open_or_replace_context(
                    ep,
                    &id,
                    &st,
                    ep0,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(fake_tok),
                        seq: SeqCookie::Absent,
                    },
                    None,
                    &res,
                )
                .err(),
            Some(10)
        );
        // Open real context and commit payload so old_len > 0 for replacement.
        let (hdrs, idx, ctx_id, _t0, _ret) = store
            .open_or_replace_context(
                ep,
                &id,
                &st,
                ep0,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res,
            )
            .unwrap();
        drop(res);
        let tok_str = hdrs[0]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        let tok: [u8; CONTEXT_TOKEN_LEN] = tok_str.as_bytes().try_into().unwrap();
        // Wrong endpoint / wrong identity rejected as 10 on validate & open_or_replace.
        assert_eq!(
            store.validate_open_or_replace(
                MapiCookieEndpoint::Nspi,
                &id,
                &st,
                ep0,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Absent,
                }
            ),
            Err(10)
        );
        assert_eq!(
            store.validate_open_or_replace(
                ep,
                &other,
                &st,
                ep0,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Absent,
                }
            ),
            Err(10)
        );
        let res_bad = store.reserve_op(64).unwrap();
        assert_eq!(
            store
                .open_or_replace_context(
                    MapiCookieEndpoint::Nspi,
                    &id,
                    &st,
                    ep0,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(tok),
                        seq: SeqCookie::Absent,
                    },
                    None,
                    &res_bad,
                )
                .err(),
            Some(10)
        );
        assert_eq!(
            store
                .open_or_replace_context(
                    ep,
                    &other,
                    &st,
                    ep0,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(tok),
                        seq: SeqCookie::Absent,
                    },
                    None,
                    &res_bad,
                )
                .err(),
            Some(10)
        );
        drop(res_bad);
        // Commit one op so old_len > 0 (exercises RetiredState charge on replace).
        let (ep1, a1) = store.gate.lock().unwrap().capture_entry().unwrap();
        let owner = match store
            .classify_request(
                ep,
                &id,
                &st,
                ep1,
                a1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Value(0),
                },
                false,
                false,
                |_| Ok(b"hello-world".to_vec()),
            )
            .unwrap()
        {
            ClassifyOutcome::Execute { owner_ticket, .. } => owner_ticket,
            _ => panic!("expected Execute"),
        };
        let _ = store
            .commit_execution(
                idx,
                ctx_id,
                owner,
                0,
                &st,
                ep1,
                b"hello-world",
                b"reply-bytes",
                ProposedSessionState {
                    handles: HandleTable::new(),
                    tables: [None; MAX_TABLES_PER_CONTEXT],
                    directory_policy: None,
                },
                OpEffect::AdvanceSequence,
                FreshnessEvidence::default(),
                0,
            )
            .unwrap();
        // Replace while valid (with old_len > 0).
        let res_rep = store.reserve_op(64).unwrap();
        assert!(store
            .validate_open_or_replace(
                ep,
                &id,
                &st,
                ep1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Absent,
                }
            )
            .is_ok());
        let (hdrs2, idx2, ctx2, _t2, retired) = store
            .open_or_replace_context(
                ep,
                &id,
                &st,
                ep1,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok),
                    seq: SeqCookie::Absent,
                },
                None,
                &res_rep,
            )
            .unwrap();
        assert!(retired.is_some());
        drop(retired);
        drop(res_rep);
        // Mark in-flight then drop reservation while evicted -> cleans slot.
        let tok2_str = hdrs2[0]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        let tok2: [u8; CONTEXT_TOKEN_LEN] = tok2_str.as_bytes().try_into().unwrap();
        let (ep2, a2) = store.gate.lock().unwrap().capture_entry().unwrap();
        let owner2 = match store
            .classify_request(
                ep,
                &id,
                &st,
                ep2,
                a2,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok2),
                    seq: SeqCookie::Value(0),
                },
                false,
                false,
                |_| Ok(b"x".to_vec()),
            )
            .unwrap()
        {
            ClassifyOutcome::Execute { owner_ticket, .. } => owner_ticket,
            _ => panic!("expected Execute"),
        };
        let res_ev = store.reserve_op(64).unwrap();
        res_ev.bind_slot(idx2, ctx2, owner2, clk.mono_now() + Duration::from_secs(60));
        // While in_flight, validate_open_or_replace and open_or_replace_context return 15.
        assert_eq!(
            store.validate_open_or_replace(
                ep,
                &id,
                &st,
                ep2,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok2),
                    seq: SeqCookie::Absent,
                }
            ),
            Err(15)
        );
        assert_eq!(
            store
                .open_or_replace_context(
                    ep,
                    &id,
                    &st,
                    ep2,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Token(tok2),
                        seq: SeqCookie::Absent,
                    },
                    None,
                    &store.reserve_op(64).unwrap(),
                )
                .err(),
            Some(15)
        );
        // Evict slot while reserved, then drop reservation -> slot freed.
        if let Some(s) = store.gate.lock().unwrap().slots[idx2].as_mut() {
            s.evicted = true;
        }
        drop(res_ev);
        assert!(store.gate.lock().unwrap().slots[idx2].is_none());
        // Open again, bind context with expired previous_idle, drop -> slot freed.
        let res_exp = store.reserve_op(64).unwrap();
        let (hdrs3, idx3, ctx3, _t3, _) = store
            .open_or_replace_context(
                ep,
                &id,
                &st,
                ep2,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res_exp,
            )
            .unwrap();
        drop(res_exp);
        let tok3_str = hdrs3[0]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        let tok3: [u8; CONTEXT_TOKEN_LEN] = tok3_str.as_bytes().try_into().unwrap();
        let (ep3, a3) = store.gate.lock().unwrap().capture_entry().unwrap();
        let owner3 = match store
            .classify_request(
                ep,
                &id,
                &st,
                ep3,
                a3,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok3),
                    seq: SeqCookie::Value(0),
                },
                false,
                false,
                |_| Ok(b"y".to_vec()),
            )
            .unwrap()
        {
            ClassifyOutcome::Execute { owner_ticket, .. } => owner_ticket,
            _ => panic!("expected Execute"),
        };
        let res_bind = store.reserve_op(64).unwrap();
        res_bind.bind_slot(idx3, ctx3, owner3, clk.mono_now());
        drop(res_bind);
        assert!(store.gate.lock().unwrap().slots[idx3].is_none());
        // Live previous_idle restores Idle on reservation drop.
        let res_ok = store.reserve_op(64).unwrap();
        let (hdrs4, idx4, ctx4, _t4, _) = store
            .open_or_replace_context(
                ep,
                &id,
                &st,
                ep3,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res_ok,
            )
            .unwrap();
        drop(res_ok);
        let tok4_str = hdrs4[0]
            .to_str()
            .unwrap()
            .split(';')
            .next()
            .unwrap()
            .split_once('=')
            .unwrap()
            .1;
        let tok4: [u8; CONTEXT_TOKEN_LEN] = tok4_str.as_bytes().try_into().unwrap();
        let (ep4, a4) = store.gate.lock().unwrap().capture_entry().unwrap();
        let owner4 = match store
            .classify_request(
                ep,
                &id,
                &st,
                ep4,
                a4,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Token(tok4),
                    seq: SeqCookie::Value(0),
                },
                false,
                false,
                |_| Ok(b"z".to_vec()),
            )
            .unwrap()
        {
            ClassifyOutcome::Execute { owner_ticket, .. } => owner_ticket,
            _ => panic!("expected Execute"),
        };
        let res_restore = store.reserve_op(64).unwrap();
        res_restore.bind_slot(idx4, ctx4, owner4, clk.mono_now() + Duration::from_secs(60));
        drop(res_restore);
        assert!(store.gate.lock().unwrap().slots[idx4].is_some());
        // Wall-clock expired identity -> 10.
        let expired_id = ident(10, 1, 100, 1_699_999_999);
        let expired_st = stamp(1_699_999_999);
        assert_eq!(
            store.validate_open_or_replace(
                ep,
                &expired_id,
                &expired_st,
                ep4,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                }
            ),
            Err(10)
        );
        assert_eq!(
            store
                .open_or_replace_context(
                    ep,
                    &expired_id,
                    &expired_st,
                    ep4,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Absent,
                        seq: SeqCookie::Absent,
                    },
                    None,
                    &store.reserve_op(64).unwrap(),
                )
                .err(),
            Some(10)
        );
        // Draining -> 18 on validate/open_or_replace; Off -> 16.
        store
            .gate
            .lock()
            .unwrap()
            .transition(TrialLifecycleState::Draining { generation: 2 })
            .unwrap();
        assert_eq!(
            store.validate_open_or_replace(
                ep,
                &id,
                &st,
                ep4,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                }
            ),
            Err(18)
        );
        assert_eq!(
            store
                .open_or_replace_context(
                    ep,
                    &id,
                    &st,
                    ep4,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Absent,
                        seq: SeqCookie::Absent,
                    },
                    None,
                    &store.reserve_op(64).unwrap(),
                )
                .err(),
            Some(18)
        );
        store
            .gate
            .lock()
            .unwrap()
            .transition(TrialLifecycleState::Off { generation: 3 })
            .unwrap();
        assert_eq!(
            store
                .open_or_replace_context(
                    ep,
                    &id,
                    &st,
                    ep4,
                    PrivateMapiCookies::Parsed {
                        context: ContextCookie::Absent,
                        seq: SeqCookie::Absent,
                    },
                    None,
                    &store.reserve_op(64).unwrap(),
                )
                .err(),
            Some(16)
        );
    }

    #[test]
    fn rop_validation_and_gate_error_branches() {
        let wrap = |list: &[u8], handles: &[u32]| {
            let rop_size = (2 + list.len()) as u16;
            let total = (2 + list.len() + handles.len() * 4) as u16;
            let mut out = Vec::with_capacity(8 + total as usize);
            out.extend_from_slice(&[0, 0, 4, 0]);
            out.extend_from_slice(&total.to_le_bytes());
            out.extend_from_slice(&total.to_le_bytes());
            out.extend_from_slice(&rop_size.to_le_bytes());
            out.extend_from_slice(list);
            for h in handles {
                out.extend_from_slice(&h.to_le_bytes());
            }
            out
        };
        // Non-zero aux, truncated header, bad magic, size mismatch, oversize payload.
        assert_eq!(
            validate_single_readonly_execute(&[], 1),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            validate_single_readonly_execute(&[0, 0, 4], 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&[1, 0, 4, 0, 0, 0, 0, 0], 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&[0, 0, 4, 0, 2, 0, 1, 0, 0, 0], 0),
            Err(StatusCode::BAD_REQUEST)
        );
        let big_len = MAX_ROP_PAYLOAD_BYTES + 1;
        let mut big = vec![0u8; 8 + big_len];
        big[..4].copy_from_slice(&[0, 0, 4, 0]);
        big[4..6].copy_from_slice(&(big_len as u16).to_le_bytes());
        big[6..8].copy_from_slice(&(big_len as u16).to_le_bytes());
        assert_eq!(
            validate_single_readonly_execute(&big, 0),
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        // Empty list.
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[], &[]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        // 0x12 SetColumns: bad flags, unset handle, count=0, count mismatch, valid.
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x12, 0, 0, 1, 1, 0, 1, 0, 0, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(
                &wrap(
                    &[0x12, 0, 0, 0, 1, 0, 1, 0, 0, 0],
                    &[mapi_rop::EMPTY_HANDLE]
                ),
                0
            ),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x12, 0, 0, 0, 0, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x12, 0, 0, 0, 1, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(
                &wrap(&[0x12, 0, 0, 0, 1, 0, 0x37, 0, 0x1f, 0], &[1]),
                0
            ),
            Ok(0x12)
        );
        // 0x15 QueryRows: bad flags, backward, count=0, count=17, unset handle, valid.
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x15, 0, 0, 2, 1, 1, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x15, 0, 0, 0, 0, 1, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x15, 0, 0, 0, 1, 0, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x15, 0, 0, 0, 1, 17, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(
                &wrap(&[0x15, 0, 0, 0, 1, 1, 0], &[mapi_rop::EMPTY_HANDLE]),
                0
            ),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x15, 0, 0, 0, 1, 4, 0], &[1]), 0),
            Ok(0x15)
        );
        // 0x07 GetPropertiesSpecific: truncated, empty tags, unsupported, duplicate, unset handle, valid.
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x07, 0, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x07, 0, 0, 0, 0, 0, 0, 0, 0], &[1]), 0),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            validate_single_readonly_execute(
                &wrap(&[0x07, 0, 0, 0, 0, 0, 0, 1, 0, 0x03, 0, 0x99, 0x99], &[1]),
                0
            ),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            validate_single_readonly_execute(
                &wrap(
                    &[0x07, 0, 0, 0, 0, 0, 0, 2, 0, 0x1f, 0, 0x37, 0, 0x1f, 0, 0x37, 0],
                    &[1]
                ),
                0
            ),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            validate_single_readonly_execute(
                &wrap(
                    &[0x07, 0, 0, 0, 0, 0, 0, 1, 0, 0x1f, 0, 0x37, 0],
                    &[mapi_rop::EMPTY_HANDLE]
                ),
                0
            ),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(
                &wrap(&[0x07, 0, 0, 0, 0, 0, 0, 1, 0, 0x1f, 0, 0x37, 0], &[1]),
                0
            ),
            Ok(0x07)
        );
        // Unknown opcode -> Forbidden.
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x99, 0, 0], &[1]), 0),
            Err(StatusCode::FORBIDDEN)
        );
        // TrialGateCore::check_wall_and_tighten and validate_stamp edge branches.
        let mut core = TrialGateCore::new(TrialLifecycleState::Off { generation: 1 }, 1);
        assert_eq!(core.epoch(), 1);
        let now_mono = Instant::now();
        let t0 = UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        // Pre-epoch wall time -> OK (protocol 10).
        assert!(core
            .check_wall_and_tighten(UNIX_EPOCH, now_mono, 1_700_000_100, None)
            .is_ok());
        // Clock rollback -> Err(OK).
        assert!(core
            .check_wall_and_tighten(t0, now_mono, 1_700_000_100, None)
            .is_ok());
        assert_eq!(
            core.check_wall_and_tighten(t0 - Duration::from_secs(1), now_mono, 1_700_000_100, None),
            Err(StatusCode::OK)
        );
        // Negative/zero remaining expiry -> UNAUTHORIZED.
        assert_eq!(
            core.check_wall_and_tighten(t0, now_mono, -1, None),
            Err(StatusCode::UNAUTHORIZED)
        );
        assert_eq!(
            core.check_wall_and_tighten(t0, now_mono, 1_700_000_000, None),
            Err(StatusCode::UNAUTHORIZED)
        );
        // Tightens existing auth deadline.
        let prev = now_mono + Duration::from_secs(500);
        assert!(
            core.check_wall_and_tighten(t0, now_mono, 1_700_000_100, Some(prev))
                .unwrap()
                < prev
        );
        // validate_stamp: Off, Probing mismatch, Active mismatch, epoch mismatch, exhausted.
        let st_act = TrialAdmissionStamp {
            mode: TrialMode::Active,
            trial_generation: 3,
            authority_generation: 1,
            auth_expires_at: 1_700_003_600,
        };
        assert_eq!(core.validate_stamp(&st_act, 1), Err(GateError::Disabled));
        core.transition(TrialLifecycleState::Probing { generation: 2 })
            .unwrap();
        assert_eq!(core.validate_stamp(&st_act, 2), Err(GateError::Disabled));
        core.transition(TrialLifecycleState::Active { generation: 3 })
            .unwrap();
        assert_eq!(
            core.validate_stamp(
                &TrialAdmissionStamp {
                    mode: TrialMode::Probing,
                    trial_generation: 3,
                    authority_generation: 1,
                    auth_expires_at: 1_700_003_600,
                },
                3
            ),
            Err(GateError::Disabled)
        );
        assert_eq!(core.validate_stamp(&st_act, 99), Err(GateError::Draining));
        core.exhausted = true;
        assert_eq!(core.validate_stamp(&st_act, 3), Err(GateError::Unavailable));
        assert_eq!(
            core.transition(TrialLifecycleState::Draining { generation: 4 }),
            Err(GateError::Exhausted)
        );
        assert_eq!(core.bump_authority_generation(), Err(GateError::Exhausted));
        assert_eq!(core.alloc_inflight_ticket(), Err(GateError::Exhausted));
        // Exercise evict_all_slots_core with an in-flight slot and an idle slot.
        let clk = FakeClock::new(1_700_000_000);
        let st2 = make_store(clk);
        let id = ident(10, 1, 100, 1_700_003_600);
        let sp = stamp(1_700_003_600);
        let ep = MapiCookieEndpoint::Emsmdb;
        let (ep0, _) = st2.gate.lock().unwrap().capture_entry().unwrap();
        let res = st2.reserve_op(64).unwrap();
        let (h0, idx0, _, _, _) = st2
            .open_or_replace_context(
                ep,
                &id,
                &sp,
                ep0,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res,
            )
            .unwrap();
        drop(res);
        let res2 = st2.reserve_op(64).unwrap();
        let (_h1, idx1, _, _, _) = st2
            .open_or_replace_context(
                ep,
                &id,
                &sp,
                ep0,
                PrivateMapiCookies::Parsed {
                    context: ContextCookie::Absent,
                    seq: SeqCookie::Absent,
                },
                None,
                &res2,
            )
            .unwrap();
        drop(res2);
        let _ = h0;
        {
            let mut g = st2.gate.lock().unwrap();
            if let Some(s) = g.slots[idx0].as_mut() {
                s.in_flight = true;
            }
            let _ = g.bump_authority_generation().unwrap();
            assert!(g.slots[idx0].unwrap().evicted);
            assert!(g.slots[idx1].is_none());
        }
        // validate_single_readonly_execute: multi-ROP batch rejected as Forbidden.
        let multi = [0x01u8, 0, 0, 0x01, 0, 0];
        let mut buf = Vec::with_capacity(8 + 2 + multi.len() + 8);
        let total = (2 + multi.len() + 8) as u16;
        let rop_size = (2 + multi.len()) as u16;
        buf.extend_from_slice(&[0, 0, 4, 0]);
        buf.extend_from_slice(&total.to_le_bytes());
        buf.extend_from_slice(&total.to_le_bytes());
        buf.extend_from_slice(&rop_size.to_le_bytes());
        buf.extend_from_slice(&multi);
        buf.extend_from_slice(&1u32.to_le_bytes());
        buf.extend_from_slice(&2u32.to_le_bytes());
        assert_eq!(
            validate_single_readonly_execute(&buf, 0),
            Err(StatusCode::FORBIDDEN)
        );
        // Tiny uncovered helper branches: is_admitting, FixtureSpec::validate,
        // FixedStr overflow, HandleTable::default, release_cascading missing,
        // transition generation regression, and alloc_ticket exhaustion.
        assert!(!TrialLifecycleState::Off { generation: 1 }.is_admitting());
        assert!(TrialLifecycleState::Probing { generation: 2 }.is_admitting());
        assert!(TrialLifecycleState::Active { generation: 3 }.is_admitting());
        assert!(!TrialLifecycleState::Draining { generation: 4 }.is_admitting());
        assert!(FixtureSpec {
            mailbox_dn: String::new(),
            inbox_folder_id: 1,
            approved_message_id: 1,
            approved_contact_query: "a".into(),
            approved_contact_email: "a@b.c".into(),
            out_of_policy_query: "x".into(),
        }
        .validate()
        .is_err());
        assert!(FixedStr::<4>::from_str_checked("toolong").is_none());
        let mut ht = HandleTable::default();
        assert!(!ht.release_cascading(NonZeroU32::new(42).unwrap()));
        let mut c2 = TrialGateCore::new(TrialLifecycleState::Off { generation: 5 }, 1);
        assert_eq!(
            c2.transition(TrialLifecycleState::Probing { generation: 5 }),
            Err(GateError::Forbidden)
        );
        c2.next_ticket = u64::MAX;
        assert_eq!(c2.alloc_ticket(), Ok(u64::MAX));
        assert!(c2.exhausted);
        assert_eq!(c2.alloc_ticket(), Err(GateError::Exhausted));
        c2.exhausted = false;
        c2.next_inflight_ticket = u64::MAX;
        assert_eq!(c2.alloc_inflight_ticket(), Err(GateError::Exhausted));
        c2.exhausted = false;
        c2.authority_generation = u64::MAX;
        assert_eq!(c2.bump_authority_generation(), Err(GateError::Exhausted));
        c2.exhausted = false;
        c2.epoch = u64::MAX;
        assert_eq!(
            c2.transition(TrialLifecycleState::Probing { generation: 6 }),
            Err(GateError::Exhausted)
        );
        assert_eq!(c2.bump_authority_generation(), Err(GateError::Exhausted));
        // Validate exact 0x01/0xfe with empty handle error and unknown opcode.
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x01, 0, 0], &[mapi_rop::EMPTY_HANDLE]), 0),
            Err(StatusCode::FORBIDDEN)
        );
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x12, 0, 0, 0, 1, 0, 0, 0], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
        assert_eq!(
            validate_single_readonly_execute(&wrap(&[0x15, 0, 0, 0, 1, 1], &[1]), 0),
            Err(StatusCode::BAD_REQUEST)
        );
    }
}

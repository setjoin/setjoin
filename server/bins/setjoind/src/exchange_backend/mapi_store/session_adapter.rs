//! Real PG17 `IsolatedMapiExecutor` adapter for P06 (unmounted, `route-tests`).
//! Reuses `OWNER_READ_SQL`, `contents::CONTENTS_SQL`, `directory::*`, and the
//! existing typed MAPI/NSPI/ROP codecs under `setjoin_app` RLS.
#![forbid(unsafe_code)]

use super::{contents, directory, wire_guid, wire_id, AccountHost, Type, OWNER_READ_SQL};
use crate::exchange_mapi_session::{
    DirectoryPolicyMeta, ExecutorError, FixtureSpec, FreshnessError, FreshnessEvidence, HandleKind,
    IdentityBinding, IsolatedMapiExecutor, OpEffect, ProposedSessionState, SessionView,
    StagedOpOutcome, ValidatedIsolatedOp,
};
use ring::digest;
use setjoin_authz::auth_authority::AuthFuture;
use setjoin_http_wire::{
    mapi_http, mapi_nspi,
    mapi_rop::{self, RopCode, RopResponse, EMPTY_HANDLE},
    mapi_rop_codec as rop_codec,
};
use std::{
    num::NonZeroU32,
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

const TAG_FID: u32 = 0x6748_0014;
const TAG_MID: u32 = 0x674a_0014;
const TAG_READ: u32 = 0x0e69_000b;
const PR_SUBJECT: u16 = 0x0037;
const PR_BODY: u16 = 0x1000;
const PR_MESSAGE_FLAGS: u16 = 0x0e07;
const PR_FOLDER_ID: u16 = 0x6748;
const PR_MESSAGE_ID: u16 = 0x674a;
const PR_READ: u16 = 0x0e69;
const EC_BUFFER_TOO_SMALL: u32 = 0x047d;

const QUERY_ID_APPROVED: u8 = 1;
const QUERY_ID_OUT_OF_POLICY: u8 = 2;

pub struct Pg17SessionExecutor {
    host: Arc<AccountHost>,
}

struct FixtureSnapshot {
    folder_xmin: i64,
    message_xmin: i64,
    subject: String,
    body: String,
    is_read: bool,
}

impl Pg17SessionExecutor {
    pub(crate) fn new(host: Arc<AccountHost>) -> Self {
        Self { host }
    }

    async fn read_fixture_snapshot(
        &self,
        fixture: &FixtureSpec,
        with_body: bool,
    ) -> Result<FixtureSnapshot, ExecutorError> {
        fixture.validate().map_err(|_| ExecutorError::Forbidden)?;
        let auth = &self.host.session.evidence;
        let principal = &self.host.principal;
        let expires = auth.expires_at().ok_or(ExecutorError::Forbidden)?;
        let rows = self
            .host
            .mailbox_rows(
                OWNER_READ_SQL,
                &[
                    (&principal.actor().get(), Type::INT8),
                    (&auth.email(), Type::TEXT),
                    (&auth.token_family(), Type::TEXT),
                    (&auth.issued_at(), Type::INT8),
                    (&auth.token_id(), Type::TEXT),
                    (&expires, Type::INT8),
                    (&self.host.account.tenant, Type::INT8),
                    (&principal.mailbox().get(), Type::INT8),
                    (&Some(fixture.inbox_folder_id), Type::INT8),
                    (&Some(fixture.approved_message_id), Type::INT8),
                    (&(16_384i32), Type::INT4),
                    (&self.host.account.display_name, Type::TEXT),
                    (&true, Type::BOOL),
                    (&false, Type::BOOL),
                    (&with_body, Type::BOOL),
                ],
            )
            .await
            .map_err(|e| match e {
                setjoin_http_adapters::ews_oof_adapter::DispatchError::Forbidden => {
                    ExecutorError::Forbidden
                }
                _ => ExecutorError::Unavailable,
            })?;
        let [row] = rows.as_slice() else {
            return Err(ExecutorError::Forbidden);
        };
        let folder_id: i64 = row.try_get(2).map_err(|_| ExecutorError::Unavailable)?;
        let folder_xmin_s: String = row.try_get(3).map_err(|_| ExecutorError::Unavailable)?;
        let msg_id: Option<i64> = row.try_get(4).map_err(|_| ExecutorError::Unavailable)?;
        let msg_xmin_s: Option<String> = row.try_get(6).map_err(|_| ExecutorError::Unavailable)?;
        if folder_id != fixture.inbox_folder_id || msg_id != Some(fixture.approved_message_id) {
            return Err(ExecutorError::Forbidden);
        }
        let folder_xmin = folder_xmin_s
            .parse::<i64>()
            .map_err(|_| ExecutorError::Unavailable)?;
        let message_xmin = msg_xmin_s
            .as_deref()
            .ok_or(ExecutorError::Forbidden)?
            .parse::<i64>()
            .map_err(|_| ExecutorError::Unavailable)?;
        let is_read: bool = row.try_get(9).map_err(|_| ExecutorError::Unavailable)?;
        if !is_read {
            return Err(ExecutorError::Forbidden);
        }
        let subject: String = row
            .try_get::<_, Option<String>>(7)
            .map_err(|_| ExecutorError::Unavailable)?
            .ok_or(ExecutorError::Forbidden)?;
        let body: String = if with_body {
            row.try_get::<_, Option<String>>(10)
                .map_err(|_| ExecutorError::Unavailable)?
                .ok_or(ExecutorError::Forbidden)?
        } else {
            String::new()
        };

        // Cross-check CONTENTS_SQL: must contain exactly one non-null row
        // matching the approved message ID, xmins, and pre-read flag.
        let count_rows = self
            .host
            .mailbox_rows(
                contents::CONTENTS_SQL,
                &[
                    (&principal.actor().get(), Type::INT8),
                    (&auth.email(), Type::TEXT),
                    (&auth.token_family(), Type::TEXT),
                    (&auth.issued_at(), Type::INT8),
                    (&auth.token_id(), Type::TEXT),
                    (&expires, Type::INT8),
                    (&self.host.account.tenant, Type::INT8),
                    (&principal.mailbox().get(), Type::INT8),
                    (&fixture.inbox_folder_id, Type::INT8),
                    (&self.host.account.display_name, Type::TEXT),
                ],
            )
            .await
            .map_err(|_| ExecutorError::Unavailable)?;
        let [crow] = count_rows.as_slice() else {
            return Err(ExecutorError::Forbidden);
        };
        let c_folder_id: i64 = crow.try_get(2).map_err(|_| ExecutorError::Unavailable)?;
        let c_folder_xmin: i64 = crow.try_get(3).map_err(|_| ExecutorError::Unavailable)?;
        let c_msg_id: Option<i64> = crow.try_get(4).map_err(|_| ExecutorError::Unavailable)?;
        let c_msg_xmin: Option<i64> = crow.try_get(6).map_err(|_| ExecutorError::Unavailable)?;
        let c_is_read: Option<bool> = crow.try_get(7).map_err(|_| ExecutorError::Unavailable)?;
        if c_folder_id != fixture.inbox_folder_id
            || c_folder_xmin != folder_xmin
            || c_msg_id != Some(fixture.approved_message_id)
            || c_msg_xmin != Some(message_xmin)
            || c_is_read != Some(true)
        {
            return Err(ExecutorError::Forbidden);
        }
        Ok(FixtureSnapshot {
            folder_xmin,
            message_xmin,
            subject,
            body,
            is_read,
        })
    }

    async fn read_directory_policy(&self) -> Result<directory::PolicySnapshot, ExecutorError> {
        directory::fetch_viewer_policy(&self.host)
            .await
            .map_err(map_dir_err)
    }

    fn build_directory_session(
        &self,
        snap: directory::PolicySnapshot,
        bound: bool,
    ) -> Result<directory::DirectorySession, ExecutorError> {
        let now = Instant::now();
        let auth_rem = directory::auth_remaining(&self.host, SystemTime::now())
            .unwrap_or_else(|| Duration::from_secs(60));
        let lease = directory::EndpointLease::new(now, auth_rem).ok_or(ExecutorError::Forbidden)?;
        let mut dir =
            directory::DirectorySession::new(snap, lease).map_err(|_| ExecutorError::Forbidden)?;
        if bound {
            let ctx = directory::DirectorySession::session_context(
                &dir.policy,
                &dir.segment,
                dir.session_id,
            )
            .map_err(|_| ExecutorError::Forbidden)?;
            dir.handle
                .parse_request(ctx, mapi_nspi::RequestType::Bind, &[0u8; 9])
                .map_err(|_| ExecutorError::BadRequest)?;
            let _ = directory::encode_bind_reply(&mut dir).map_err(|_| ExecutorError::Forbidden)?;
        }
        Ok(dir)
    }

    fn verify_and_digest_candidates(
        pol: &directory::PolicySnapshot,
        fixture: &FixtureSpec,
        names: &[String],
        cands: &[directory::Candidate],
    ) -> Result<[u8; 32], ExecutorError> {
        for c in cands {
            if c.tenant_id != pol.tenant_id
                || c.abp_id != pol.abp_id
                || c.gal_id != pol.gal_id
                || c.policy_generation != pol.policy_generation
                || c.assignment_generation != pol.assignment_generation
            {
                return Err(ExecutorError::Forbidden);
            }
            let idx = usize::try_from(c.query_idx - 1).map_err(|_| ExecutorError::Forbidden)?;
            let q = names.get(idx).ok_or(ExecutorError::Forbidden)?;
            if q == &fixture.out_of_policy_query {
                return Err(ExecutorError::Forbidden);
            }
            if !c
                .email
                .eq_ignore_ascii_case(&fixture.approved_contact_email)
            {
                return Err(ExecutorError::Forbidden);
            }
        }
        Ok(candidates_digest(cands))
    }
}

fn candidates_digest(cands: &[directory::Candidate]) -> [u8; 32] {
    let mut keys: Vec<_> = cands
        .iter()
        .map(|c| {
            (
                c.query_idx,
                c.target_user_id,
                c.target_mailbox_id,
                c.email.as_str(),
                c.display_name.as_str(),
            )
        })
        .collect();
    keys.sort_unstable();
    let mut ctx = digest::Context::new(&digest::SHA256);
    ctx.update(b"SJ-NSPI-CANDIDATES-v1\0");
    ctx.update(&(keys.len() as u64).to_be_bytes());
    for (qi, uid, mid, email, name) in keys {
        ctx.update(&qi.to_be_bytes());
        ctx.update(&uid.to_be_bytes());
        ctx.update(&mid.to_be_bytes());
        ctx.update(&(email.len() as u32).to_be_bytes());
        ctx.update(email.as_bytes());
        ctx.update(&(name.len() as u32).to_be_bytes());
        ctx.update(name.as_bytes());
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn policy_meta(snap: &directory::PolicySnapshot) -> DirectoryPolicyMeta {
    DirectoryPolicyMeta {
        tenant_id: snap.tenant_id,
        abp_id: snap.abp_id,
        gal_id: snap.gal_id,
        policy_generation: snap.policy_generation,
        assignment_generation: snap.assignment_generation,
    }
}

fn map_dir_err(st: hyper::StatusCode) -> ExecutorError {
    match st {
        hyper::StatusCode::FORBIDDEN => ExecutorError::Forbidden,
        hyper::StatusCode::BAD_REQUEST => ExecutorError::BadRequest,
        hyper::StatusCode::PAYLOAD_TOO_LARGE => ExecutorError::PayloadTooLarge,
        _ => ExecutorError::Unavailable,
    }
}

fn map_fresh_dir_err(st: hyper::StatusCode) -> FreshnessError {
    match st {
        hyper::StatusCode::FORBIDDEN => FreshnessError::Stale,
        hyper::StatusCode::SERVICE_UNAVAILABLE => FreshnessError::Unavailable,
        _ => FreshnessError::Unauthorized,
    }
}

fn done_frame(bytes: &[u8]) -> Box<[u8]> {
    let mut out = Vec::with_capacity(8 + bytes.len());
    out.extend_from_slice(b"DONE\r\n\r\n");
    out.extend_from_slice(bytes);
    out.into_boxed_slice()
}

fn wrap_raw_rgb_out(list: &[u8], handles: &[u32]) -> Result<Vec<u8>, ExecutorError> {
    let rop_size = u16::try_from(2 + list.len()).map_err(|_| ExecutorError::PayloadTooLarge)?;
    let total = 2usize
        .checked_add(list.len())
        .and_then(|v| v.checked_add(handles.len().checked_mul(4)?))
        .ok_or(ExecutorError::PayloadTooLarge)?;
    if total > mapi_rop::MAX_BUFFER_SIZE {
        return Err(ExecutorError::PayloadTooLarge);
    }
    let total_u16 = u16::try_from(total).map_err(|_| ExecutorError::PayloadTooLarge)?;
    let mut out = Vec::with_capacity(8 + total);
    out.extend_from_slice(&0u16.to_le_bytes()); // version
    out.extend_from_slice(&4u16.to_le_bytes()); // LAST
    out.extend_from_slice(&total_u16.to_le_bytes());
    out.extend_from_slice(&total_u16.to_le_bytes());
    out.extend_from_slice(&rop_size.to_le_bytes());
    out.extend_from_slice(list);
    for h in handles {
        out.extend_from_slice(&h.to_le_bytes());
    }
    Ok(out)
}

fn buffer_too_small_outcome(
    next: ProposedSessionState,
    freshness: FreshnessEvidence,
) -> Result<StagedOpOutcome, ExecutorError> {
    let enc = mapi_http::encode_response(&mapi_http::Frame {
        body: mapi_http::Response::Execute {
            error_code: EC_BUFFER_TOO_SMALL,
            flags: 0,
            rop_buffer: &[],
        },
        auxiliary: Vec::new(),
    })
    .map_err(|_| ExecutorError::BadRequest)?;
    Ok(StagedOpOutcome {
        wire_response: done_frame(&enc),
        next_state: next,
        effect: OpEffect::NoStateChange,
        freshness,
    })
}

fn wrap_execute_outcome(
    rgb: &[u8],
    max_rop_out: u32,
    next: ProposedSessionState,
    freshness: FreshnessEvidence,
    unchanged_next: ProposedSessionState,
) -> Result<StagedOpOutcome, ExecutorError> {
    if rgb.len() > max_rop_out as usize {
        return buffer_too_small_outcome(unchanged_next, freshness);
    }
    let enc = mapi_http::encode_response(&mapi_http::Frame {
        body: mapi_http::Response::Execute {
            error_code: 0,
            flags: 0,
            rop_buffer: rgb,
        },
        auxiliary: Vec::new(),
    })
    .map_err(|_| ExecutorError::BadRequest)?;
    Ok(StagedOpOutcome {
        wire_response: done_frame(&enc),
        next_state: next,
        effect: OpEffect::AdvanceSequence,
        freshness,
    })
}

fn encode_query_ids(
    fixture: &FixtureSpec,
    names: &[String],
) -> Result<
    (
        u8,
        [u8; crate::exchange_mapi_session::MAX_DIRECTORY_QUERY_NAMES],
    ),
    ExecutorError,
> {
    if names.is_empty() {
        return Err(ExecutorError::BadRequest);
    }
    if names.len() > crate::exchange_mapi_session::MAX_DIRECTORY_QUERY_NAMES {
        return Err(ExecutorError::PayloadTooLarge);
    }
    let mut ids = [0u8; crate::exchange_mapi_session::MAX_DIRECTORY_QUERY_NAMES];
    for (idx, n) in names.iter().enumerate() {
        if n == &fixture.approved_contact_query {
            ids[idx] = QUERY_ID_APPROVED;
        } else if n == &fixture.out_of_policy_query {
            ids[idx] = QUERY_ID_OUT_OF_POLICY;
        } else {
            return Err(ExecutorError::Forbidden);
        }
    }
    Ok((names.len() as u8, ids))
}

fn names_for_query_ids(
    fixture: &FixtureSpec,
    len: u8,
    ids: &[u8; crate::exchange_mapi_session::MAX_DIRECTORY_QUERY_NAMES],
) -> Result<Vec<String>, ExecutorError> {
    let n = usize::from(len);
    if n == 0 || n > crate::exchange_mapi_session::MAX_DIRECTORY_QUERY_NAMES {
        return Err(ExecutorError::Forbidden);
    }
    let mut names = Vec::with_capacity(n);
    for &qid in &ids[..n] {
        match qid {
            QUERY_ID_APPROVED => names.push(fixture.approved_contact_query.clone()),
            QUERY_ID_OUT_OF_POLICY => names.push(fixture.out_of_policy_query.clone()),
            _ => return Err(ExecutorError::Forbidden),
        }
    }
    Ok(names)
}

fn lookup_live_handle(
    view: &SessionView,
    raw: u32,
    expected: HandleKind,
    logon_id: u8,
) -> Result<NonZeroU32, ExecutorError> {
    let nz = NonZeroU32::new(raw).ok_or(ExecutorError::Forbidden)?;
    let entry = view.handles.get(nz).ok_or(ExecutorError::Forbidden)?;
    if entry.kind != expected || entry.logon_id != logon_id {
        return Err(ExecutorError::Forbidden);
    }
    Ok(nz)
}

fn utf16_null(s: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity((s.len() + 1) * 2);
    for unit in s.encode_utf16() {
        out.extend_from_slice(&unit.to_le_bytes());
    }
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

impl IsolatedMapiExecutor for Pg17SessionExecutor {
    fn execute<'a>(
        &'a self,
        _identity: &'a IdentityBinding,
        fixture: &'a FixtureSpec,
        view: &'a SessionView,
        op: &'a ValidatedIsolatedOp,
    ) -> AuthFuture<'a, Result<StagedOpOutcome, ExecutorError>> {
        Box::pin(async move {
            fixture.validate().map_err(|_| ExecutorError::Forbidden)?;
            let unchanged = ProposedSessionState {
                handles: view.handles,
                tables: view.tables,
                directory_policy: view.directory_policy,
            };
            let mut next = unchanged;
            match op {
                ValidatedIsolatedOp::Connect { user_dn } => {
                    if user_dn != &fixture.mailbox_dn {
                        return Err(ExecutorError::Forbidden);
                    }
                    let encoded = mapi_http::encode_response(&mapi_http::Frame {
                        body: mapi_http::Response::Connect {
                            error_code: 0,
                            polls_max: 0,
                            retry_count: 0,
                            retry_delay: 0,
                            dn_prefix: "",
                            display_name: self.host.account.display_name.clone(),
                        },
                        auxiliary: Vec::new(),
                    })
                    .map_err(|_| ExecutorError::BadRequest)?;
                    Ok(StagedOpOutcome {
                        wire_response: done_frame(&encoded),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence::default(),
                    })
                }
                ValidatedIsolatedOp::Disconnect => {
                    let encoded = mapi_http::encode_response(&mapi_http::Frame {
                        body: mapi_http::Response::Disconnect { error_code: 0 },
                        auxiliary: Vec::new(),
                    })
                    .map_err(|_| ExecutorError::BadRequest)?;
                    Ok(StagedOpOutcome {
                        wire_response: done_frame(&encoded),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence::default(),
                    })
                }
                ValidatedIsolatedOp::ExecuteRop {
                    opcode,
                    rop_buffer,
                    max_rop_out,
                } => {
                    let (list, req_handles) =
                        mapi_rop::split_rgb(rop_buffer).map_err(|_| ExecutorError::BadRequest)?;
                    let snap = self.read_fixture_snapshot(fixture, *opcode == 0x07).await?;
                    let freshness = FreshnessEvidence {
                        folder_id: fixture.inbox_folder_id,
                        folder_xmin: snap.folder_xmin,
                        message_id: fixture.approved_message_id,
                        message_xmin: snap.message_xmin,
                        is_read: snap.is_read,
                        directory_policy: view.directory_policy,
                        directory_query_len: 0,
                        directory_query_ids: [0u8;
                            crate::exchange_mapi_session::MAX_DIRECTORY_QUERY_NAMES],
                        directory_candidates_digest: [0u8; 32],
                    };
                    let inbox_wire =
                        wire_id(fixture.inbox_folder_id).map_err(|_| ExecutorError::Forbidden)?;
                    let msg_wire = wire_id(fixture.approved_message_id)
                        .map_err(|_| ExecutorError::Forbidden)?;

                    let rgb = match *opcode {
                        0xfe => {
                            let req = rop_codec::decode_request(list)
                                .map_err(|_| ExecutorError::BadRequest)?;
                            let rop_codec::Request::Logon {
                                logon_id,
                                output_handle_index,
                                logon_flags,
                                essdn,
                                ..
                            } = req
                            else {
                                return Err(ExecutorError::BadRequest);
                            };
                            if logon_flags & 1 == 0 {
                                return Err(ExecutorError::Forbidden);
                            }
                            if next.handles.has_live_logon_id(logon_id) {
                                return Err(ExecutorError::Forbidden);
                            }
                            if let Some(dn) = essdn {
                                if dn != fixture.mailbox_dn {
                                    return Err(ExecutorError::Forbidden);
                                }
                            }
                            if req_handles.get(usize::from(output_handle_index)).copied()
                                != Some(EMPTY_HANDLE)
                            {
                                return Err(ExecutorError::BadRequest);
                            }
                            let h = next
                                .handles
                                .allocate(
                                    None,
                                    HandleKind::Logon,
                                    logon_id,
                                    self.host.principal.mailbox().get(),
                                )
                                .map_err(|_| ExecutorError::PayloadTooLarge)?;
                            let mut folder_ids = [0u64; 13];
                            folder_ids[4] = inbox_wire;
                            let guid = wire_guid(super::super::mailbox_guid_bytes(
                                self.host.account.tenant,
                                self.host.principal.mailbox(),
                            ));
                            let gwart_time = SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .map(|d| d.as_secs())
                                .unwrap_or(0);
                            let resp_bytes = rop_codec::encode_responses(
                                &[req],
                                &[rop_codec::Response::Logon {
                                    logon_flags: 1,
                                    folder_ids,
                                    store: rop_codec::LogonStore::Private {
                                        response_flags: 0,
                                        mailbox_guid: guid,
                                        repl_id: 1,
                                        repl_guid: guid,
                                        logon_time: [0u8; 8],
                                        gwart_time,
                                        store_state: 0,
                                    },
                                }],
                            )
                            .map_err(|_| ExecutorError::BadRequest)?;
                            let mut out_handles = req_handles;
                            out_handles[usize::from(output_handle_index)] = h.get();
                            wrap_raw_rgb_out(&resp_bytes, &out_handles)?
                        }
                        0x02 => {
                            let req = rop_codec::decode_request(list)
                                .map_err(|_| ExecutorError::BadRequest)?;
                            let rop_codec::Request::OpenFolder {
                                logon_id,
                                input_handle_index,
                                output_handle_index,
                                folder_id,
                                open_mode_flags,
                            } = req
                            else {
                                return Err(ExecutorError::BadRequest);
                            };
                            if open_mode_flags != 0 || folder_id != inbox_wire {
                                return Err(ExecutorError::Forbidden);
                            }
                            let raw_in = *req_handles
                                .get(usize::from(input_handle_index))
                                .ok_or(ExecutorError::BadRequest)?;
                            let parent =
                                lookup_live_handle(view, raw_in, HandleKind::Logon, logon_id)?;
                            if req_handles.get(usize::from(output_handle_index)).copied()
                                != Some(EMPTY_HANDLE)
                            {
                                return Err(ExecutorError::BadRequest);
                            }
                            let h = next
                                .handles
                                .allocate(
                                    Some(parent),
                                    HandleKind::Folder,
                                    logon_id,
                                    fixture.inbox_folder_id,
                                )
                                .map_err(|_| ExecutorError::PayloadTooLarge)?;
                            let resp_bytes = rop_codec::encode_responses(
                                &[req],
                                &[rop_codec::Response::OpenFolder {
                                    has_rules: false,
                                    ghost: None,
                                }],
                            )
                            .map_err(|_| ExecutorError::BadRequest)?;
                            let mut out_handles = req_handles;
                            out_handles[usize::from(output_handle_index)] = h.get();
                            wrap_raw_rgb_out(&resp_bytes, &out_handles)?
                        }
                        0x05 => {
                            let batch = mapi_rop::decode_rgb_in(rop_buffer)
                                .map_err(|_| ExecutorError::BadRequest)?;
                            let [call] = batch.rops.as_slice() else {
                                return Err(ExecutorError::Forbidden);
                            };
                            if call.payload != [0] {
                                return Err(ExecutorError::Forbidden);
                            }
                            let in_idx =
                                call.input_handle_index.ok_or(ExecutorError::BadRequest)?;
                            let out_idx =
                                call.output_handle_index.ok_or(ExecutorError::BadRequest)?;
                            let raw_in = *batch
                                .handles
                                .get(usize::from(in_idx))
                                .ok_or(ExecutorError::BadRequest)?;
                            let parent = lookup_live_handle(
                                view,
                                raw_in,
                                HandleKind::Folder,
                                call.logon_id,
                            )?;
                            if batch.handles.get(usize::from(out_idx)).copied()
                                != Some(EMPTY_HANDLE)
                            {
                                return Err(ExecutorError::BadRequest);
                            }
                            let slot = next
                                .tables
                                .iter_mut()
                                .find(|t| t.is_none())
                                .ok_or(ExecutorError::PayloadTooLarge)?;
                            let h = next
                                .handles
                                .allocate(
                                    Some(parent),
                                    HandleKind::Table,
                                    call.logon_id,
                                    fixture.inbox_folder_id,
                                )
                                .map_err(|_| ExecutorError::PayloadTooLarge)?;
                            *slot = Some(crate::exchange_mapi_session::TableCursorState {
                                table_handle: h,
                                columns_set: false,
                                column_tags: [0u32; 3],
                                column_count: 0,
                                row_offset: 0,
                            });
                            let mut out_handles = batch.handles;
                            out_handles[usize::from(out_idx)] = h.get();
                            let row_count = 1u32.to_le_bytes();
                            let payload = [row_count[0], row_count[1], row_count[2], row_count[3]];
                            mapi_rop::encode_rgb_out(
                                &[RopResponse {
                                    opcode: RopCode::GetContentsTable,
                                    handle_index: out_idx,
                                    return_value: 0,
                                    payload: &payload,
                                }],
                                &out_handles,
                            )
                            .map_err(|_| ExecutorError::BadRequest)?
                        }
                        0x12 => {
                            let logon_id = list[1];
                            let handle_idx = list[2];
                            let raw_in = *req_handles
                                .get(usize::from(handle_idx))
                                .ok_or(ExecutorError::BadRequest)?;
                            let table_h =
                                lookup_live_handle(view, raw_in, HandleKind::Table, logon_id)?;
                            let count = usize::from(u16::from_le_bytes([list[4], list[5]]));
                            if count == 0 || count > 3 {
                                return Err(ExecutorError::Forbidden);
                            }
                            let mut tags = [0u32; 3];
                            for i in 0..count {
                                let off = 6 + i * 4;
                                let tag = u32::from_le_bytes([
                                    list[off],
                                    list[off + 1],
                                    list[off + 2],
                                    list[off + 3],
                                ]);
                                if !matches!(tag, TAG_FID | TAG_MID | TAG_READ)
                                    || tags[..i].contains(&tag)
                                {
                                    return Err(ExecutorError::Forbidden);
                                }
                                tags[i] = tag;
                            }
                            let cursor = next
                                .tables
                                .iter_mut()
                                .flatten()
                                .find(|t| t.table_handle == table_h)
                                .ok_or(ExecutorError::Forbidden)?;
                            cursor.columns_set = true;
                            cursor.column_tags = tags;
                            cursor.column_count = count as u8;
                            wrap_raw_rgb_out(&[0x12, handle_idx, 0, 0, 0, 0, 0], &req_handles)?
                        }
                        0x15 => {
                            let logon_id = list[1];
                            let handle_idx = list[2];
                            let raw_in = *req_handles
                                .get(usize::from(handle_idx))
                                .ok_or(ExecutorError::BadRequest)?;
                            let table_h =
                                lookup_live_handle(view, raw_in, HandleKind::Table, logon_id)?;
                            let no_advance = list[3] == 1;
                            let forward = list[4];
                            let count = u16::from_le_bytes([list[5], list[6]]);
                            if forward != 1 || count == 0 || count > 16 {
                                return Err(ExecutorError::BadRequest);
                            }
                            let cursor = next
                                .tables
                                .iter_mut()
                                .flatten()
                                .find(|t| t.table_handle == table_h)
                                .ok_or(ExecutorError::Forbidden)?;
                            if !cursor.columns_set {
                                return Err(ExecutorError::Forbidden);
                            }
                            let mut resp = vec![0x15, handle_idx, 0, 0, 0, 0, 2, 0, 0];
                            if cursor.row_offset == 0 && count > 0 {
                                resp[7] = 1; // 1 row returned
                                resp.push(0); // StandardPropertyRow (no errors)
                                for &tag in &cursor.column_tags[..usize::from(cursor.column_count)]
                                {
                                    match tag {
                                        TAG_FID => {
                                            resp.extend_from_slice(&inbox_wire.to_le_bytes())
                                        }
                                        TAG_MID => resp.extend_from_slice(&msg_wire.to_le_bytes()),
                                        TAG_READ => resp.push(u8::from(snap.is_read)),
                                        _ => return Err(ExecutorError::Forbidden),
                                    }
                                }
                                if !no_advance {
                                    cursor.row_offset = 1;
                                }
                            }
                            wrap_raw_rgb_out(&resp, &req_handles)?
                        }
                        0x03 => {
                            let batch = mapi_rop::decode_rgb_in(rop_buffer)
                                .map_err(|_| ExecutorError::BadRequest)?;
                            let [call] = batch.rops.as_slice() else {
                                return Err(ExecutorError::Forbidden);
                            };
                            if call.payload.len() != 19 {
                                return Err(ExecutorError::BadRequest);
                            }
                            let fid = u64::from_le_bytes(
                                call.payload[2..10]
                                    .try_into()
                                    .map_err(|_| ExecutorError::BadRequest)?,
                            );
                            let open_mode = call.payload[10];
                            let mid = u64::from_le_bytes(
                                call.payload[11..19]
                                    .try_into()
                                    .map_err(|_| ExecutorError::BadRequest)?,
                            );
                            if open_mode != 0 || fid != inbox_wire || mid != msg_wire {
                                return Err(ExecutorError::Forbidden);
                            }
                            let in_idx =
                                call.input_handle_index.ok_or(ExecutorError::BadRequest)?;
                            let out_idx =
                                call.output_handle_index.ok_or(ExecutorError::BadRequest)?;
                            let raw_in = *batch
                                .handles
                                .get(usize::from(in_idx))
                                .ok_or(ExecutorError::BadRequest)?;
                            let parent = lookup_live_handle(
                                view,
                                raw_in,
                                HandleKind::Folder,
                                call.logon_id,
                            )?;
                            if batch.handles.get(usize::from(out_idx)).copied()
                                != Some(EMPTY_HANDLE)
                            {
                                return Err(ExecutorError::BadRequest);
                            }
                            let h = next
                                .handles
                                .allocate(
                                    Some(parent),
                                    HandleKind::Message,
                                    call.logon_id,
                                    fixture.approved_message_id,
                                )
                                .map_err(|_| ExecutorError::PayloadTooLarge)?;
                            let mut out_handles = batch.handles;
                            out_handles[usize::from(out_idx)] = h.get();
                            // RopOpenMessage reply: HasNamedProperties=0, SubjectPrefix=empty(1),
                            // NormalizedSubject=Unicode TypedString(4), RecipientCount=0.
                            let mut payload = vec![0u8, 1];
                            payload.push(4); // Unicode TypedString tag
                            payload.extend_from_slice(&utf16_null(&snap.subject));
                            payload.extend_from_slice(&0u16.to_le_bytes()); // RecipientCount
                            payload.extend_from_slice(&0u16.to_le_bytes()); // RecipientColumns count
                            payload.push(0); // RowCount
                            mapi_rop::encode_rgb_out(
                                &[RopResponse {
                                    opcode: RopCode::OpenMessage,
                                    handle_index: out_idx,
                                    return_value: 0,
                                    payload: &payload,
                                }],
                                &out_handles,
                            )
                            .map_err(|_| ExecutorError::BadRequest)?
                        }
                        0x07 => {
                            let req = rop_codec::decode_request(list)
                                .map_err(|_| ExecutorError::BadRequest)?;
                            let rop_codec::Request::GetPropertiesSpecific {
                                logon_id,
                                input_handle_index,
                                ref property_tags,
                                ..
                            } = req
                            else {
                                return Err(ExecutorError::BadRequest);
                            };
                            if property_tags.is_empty() || property_tags.len() > 6 {
                                return Err(ExecutorError::Forbidden);
                            }
                            for (i, tag) in property_tags.iter().enumerate() {
                                let ok = matches!(
                                    (tag.property_id, tag.property_type),
                                    (PR_FOLDER_ID, rop_codec::PTYP_INTEGER64)
                                        | (PR_MESSAGE_ID, rop_codec::PTYP_INTEGER64)
                                        | (PR_SUBJECT, rop_codec::PTYP_STRING)
                                        | (PR_BODY, rop_codec::PTYP_STRING)
                                        | (PR_MESSAGE_FLAGS, rop_codec::PTYP_INTEGER32)
                                        | (PR_READ, rop_codec::PTYP_BOOLEAN)
                                );
                                if !ok
                                    || property_tags[..i].iter().any(|prev| {
                                        prev.property_id == tag.property_id
                                            && prev.property_type == tag.property_type
                                    })
                                {
                                    return Err(ExecutorError::Forbidden);
                                }
                            }
                            let raw_in = *req_handles
                                .get(usize::from(input_handle_index))
                                .ok_or(ExecutorError::BadRequest)?;
                            let _msg_h =
                                lookup_live_handle(view, raw_in, HandleKind::Message, logon_id)?;
                            let mut flagged = false;
                            let mut values = Vec::with_capacity(property_tags.len());
                            for tag in property_tags {
                                let v = match (tag.property_id, tag.property_type) {
                                    (PR_FOLDER_ID, rop_codec::PTYP_INTEGER64) => {
                                        rop_codec::PropertyValue::PtypInteger64(inbox_wire as i64)
                                    }
                                    (PR_MESSAGE_ID, rop_codec::PTYP_INTEGER64) => {
                                        rop_codec::PropertyValue::PtypInteger64(msg_wire as i64)
                                    }
                                    (PR_SUBJECT, rop_codec::PTYP_STRING) => {
                                        rop_codec::PropertyValue::PtypString(snap.subject.clone())
                                    }
                                    (PR_BODY, rop_codec::PTYP_STRING) => {
                                        rop_codec::PropertyValue::PtypString(snap.body.clone())
                                    }
                                    (PR_MESSAGE_FLAGS, rop_codec::PTYP_INTEGER32) => {
                                        rop_codec::PropertyValue::PtypInteger32(i32::from(
                                            snap.is_read,
                                        ))
                                    }
                                    (PR_READ, rop_codec::PTYP_BOOLEAN) => {
                                        rop_codec::PropertyValue::PtypBoolean(snap.is_read)
                                    }
                                    _ => {
                                        flagged = true;
                                        rop_codec::PropertyValue::Unavailable
                                    }
                                };
                                values.push(v);
                            }
                            let resp_bytes = rop_codec::encode_responses(
                                &[req],
                                &[rop_codec::Response::GetPropertiesSpecific { flagged, values }],
                            )
                            .map_err(|_| ExecutorError::BadRequest)?;
                            wrap_raw_rgb_out(&resp_bytes, &req_handles)?
                        }
                        0x01 => {
                            let batch = mapi_rop::decode_rgb_in(rop_buffer)
                                .map_err(|_| ExecutorError::BadRequest)?;
                            let [call] = batch.rops.as_slice() else {
                                return Err(ExecutorError::Forbidden);
                            };
                            let in_idx =
                                call.input_handle_index.ok_or(ExecutorError::BadRequest)?;
                            let raw_in = *batch
                                .handles
                                .get(usize::from(in_idx))
                                .ok_or(ExecutorError::BadRequest)?;
                            let target = NonZeroU32::new(raw_in).ok_or(ExecutorError::Forbidden)?;
                            let entry = next.handles.get(target).ok_or(ExecutorError::Forbidden)?;
                            if entry.logon_id != call.logon_id {
                                return Err(ExecutorError::Forbidden);
                            }
                            if !next.handles.release_cascading(target) {
                                return Err(ExecutorError::Forbidden);
                            }
                            for tbl in &mut next.tables {
                                if tbl.is_some_and(|t| next.handles.get(t.table_handle).is_none()) {
                                    *tbl = None;
                                }
                            }
                            let mut out_handles = batch.handles;
                            out_handles[usize::from(in_idx)] = EMPTY_HANDLE;
                            mapi_rop::encode_rgb_out(&[], &out_handles)
                                .map_err(|_| ExecutorError::BadRequest)?
                        }
                        _ => return Err(ExecutorError::Forbidden),
                    };
                    wrap_execute_outcome(&rgb, *max_rop_out, next, freshness, unchanged)
                }
                ValidatedIsolatedOp::Bind => {
                    let pol = self.read_directory_policy().await?;
                    let meta = policy_meta(&pol);
                    let mut dir = self.build_directory_session(pol, false)?;
                    let ctx = directory::DirectorySession::session_context(
                        &dir.policy,
                        &dir.segment,
                        dir.session_id,
                    )
                    .map_err(|_| ExecutorError::Forbidden)?;
                    dir.handle
                        .parse_request(ctx, mapi_nspi::RequestType::Bind, &[0u8; 9])
                        .map_err(|_| ExecutorError::BadRequest)?;
                    let bytes = directory::encode_bind_reply(&mut dir)
                        .map_err(|_| ExecutorError::Forbidden)?;
                    next.directory_policy = Some(meta);
                    Ok(StagedOpOutcome {
                        wire_response: done_frame(&bytes),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence {
                            directory_policy: Some(meta),
                            ..FreshnessEvidence::default()
                        },
                    })
                }
                ValidatedIsolatedOp::ResolveNames { columns, names } => {
                    let pol = self.read_directory_policy().await?;
                    let meta = policy_meta(&pol);
                    if let Some(prev) = view.directory_policy {
                        if prev != meta {
                            return Err(ExecutorError::Forbidden);
                        }
                    }
                    let (qlen, qids) = encode_query_ids(fixture, names)?;
                    let cols =
                        directory::validate_columns(columns.clone()).map_err(|st| match st {
                            hyper::StatusCode::BAD_REQUEST => ExecutorError::BadRequest,
                            _ => ExecutorError::Forbidden,
                        })?;
                    let cands = directory::fetch_candidates(&self.host, names)
                        .await
                        .map_err(map_dir_err)?;
                    let c_digest =
                        Self::verify_and_digest_candidates(&pol, fixture, names, &cands)?;
                    let mut dir = self.build_directory_session(pol, true)?;
                    let ctx = directory::DirectorySession::session_context(
                        &dir.policy,
                        &dir.segment,
                        dir.session_id,
                    )
                    .map_err(|_| ExecutorError::Forbidden)?;
                    let mut enc_handle = mapi_nspi::SessionHandle::new(ctx);
                    enc_handle
                        .parse_request(ctx, mapi_nspi::RequestType::Bind, &[0u8; 9])
                        .map_err(|_| ExecutorError::BadRequest)?;
                    let _ = enc_handle
                        .encode_response(
                            ctx,
                            &mapi_http::Frame {
                                body: mapi_nspi::Response::Bind {
                                    error_code: 0,
                                    server_guid: [0u8; 16],
                                },
                                auxiliary: Vec::new(),
                            },
                        )
                        .map_err(|_| ExecutorError::Forbidden)?;
                    let req_bytes = enc_handle
                        .encode_request(
                            ctx,
                            &mapi_http::Frame {
                                body: mapi_nspi::Request::ResolveNames {
                                    reserved: 0,
                                    state: None,
                                    columns: columns.clone(),
                                    names: names.clone(),
                                },
                                auxiliary: Vec::new(),
                            },
                        )
                        .map_err(|_| ExecutorError::BadRequest)?;
                    dir.handle
                        .parse_request(ctx, mapi_nspi::RequestType::ResolveNames, &req_bytes)
                        .map_err(|_| ExecutorError::BadRequest)?;
                    let bytes = directory::build_resolve_reply(&mut dir, cols, names.len(), &cands)
                        .map_err(|st| match st {
                            hyper::StatusCode::PAYLOAD_TOO_LARGE => ExecutorError::PayloadTooLarge,
                            hyper::StatusCode::BAD_REQUEST => ExecutorError::BadRequest,
                            _ => ExecutorError::Forbidden,
                        })?;
                    Ok(StagedOpOutcome {
                        wire_response: done_frame(&bytes),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence {
                            directory_policy: Some(meta),
                            directory_query_len: qlen,
                            directory_query_ids: qids,
                            directory_candidates_digest: c_digest,
                            ..FreshnessEvidence::default()
                        },
                    })
                }
                ValidatedIsolatedOp::Unbind => {
                    let pol = self.read_directory_policy().await?;
                    let mut dir = self.build_directory_session(pol, true)?;
                    let ctx = directory::DirectorySession::session_context(
                        &dir.policy,
                        &dir.segment,
                        dir.session_id,
                    )
                    .map_err(|_| ExecutorError::Forbidden)?;
                    dir.handle
                        .parse_request(ctx, mapi_nspi::RequestType::Unbind, &[0u8; 8])
                        .map_err(|_| ExecutorError::BadRequest)?;
                    let bytes = directory::encode_unbind_reply(&mut dir)
                        .map_err(|_| ExecutorError::Forbidden)?;
                    Ok(StagedOpOutcome {
                        wire_response: done_frame(&bytes),
                        next_state: next,
                        effect: OpEffect::AdvanceSequence,
                        freshness: FreshnessEvidence::default(),
                    })
                }
                ValidatedIsolatedOp::Ping => Ok(StagedOpOutcome {
                    wire_response: done_frame(&[]),
                    next_state: next,
                    effect: OpEffect::NoStateChange,
                    freshness: FreshnessEvidence::default(),
                }),
            }
        })
    }

    fn verify_freshness<'a>(
        &'a self,
        _identity: &'a IdentityBinding,
        fixture: &'a FixtureSpec,
        evidence: &'a FreshnessEvidence,
    ) -> AuthFuture<'a, Result<(), FreshnessError>> {
        Box::pin(async move {
            if let Some(expected_pol) = evidence.directory_policy {
                let live_pol = self.read_directory_policy().await.map_err(|e| match e {
                    ExecutorError::Forbidden => FreshnessError::Stale,
                    ExecutorError::Unavailable => FreshnessError::Unavailable,
                    _ => FreshnessError::Unauthorized,
                })?;
                if policy_meta(&live_pol) != expected_pol {
                    return Err(FreshnessError::Stale);
                }
                if evidence.directory_query_len != 0 {
                    let names = names_for_query_ids(
                        fixture,
                        evidence.directory_query_len,
                        &evidence.directory_query_ids,
                    )
                    .map_err(|_| FreshnessError::Stale)?;
                    let cands = directory::fetch_candidates(&self.host, &names)
                        .await
                        .map_err(map_fresh_dir_err)?;
                    let live_digest =
                        Self::verify_and_digest_candidates(&live_pol, fixture, &names, &cands)
                            .map_err(|_| FreshnessError::Stale)?;
                    if live_digest != evidence.directory_candidates_digest {
                        return Err(FreshnessError::Stale);
                    }
                }
            }
            if evidence.message_id > 0 {
                let snap =
                    self.read_fixture_snapshot(fixture, false)
                        .await
                        .map_err(|e| match e {
                            ExecutorError::Forbidden => FreshnessError::Stale,
                            ExecutorError::Unavailable => FreshnessError::Unavailable,
                            _ => FreshnessError::Unauthorized,
                        })?;
                if snap.folder_xmin != evidence.folder_xmin
                    || snap.message_xmin != evidence.message_xmin
                    || snap.is_read != evidence.is_read
                {
                    return Err(FreshnessError::Stale);
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod adapter_unit_tests {
    use super::*;
    use crate::exchange_mapi_session::{
        HandleTable, MAX_DIRECTORY_QUERY_NAMES, MAX_TABLES_PER_CONTEXT,
    };

    fn test_fixture() -> FixtureSpec {
        FixtureSpec {
            mailbox_dn: "/o=Setjoin/cn=u".into(),
            inbox_folder_id: 1,
            approved_message_id: 2,
            approved_contact_query: "Approved Peer".into(),
            approved_contact_email: "peer@example.org".into(),
            out_of_policy_query: "Out Of Scope".into(),
        }
    }

    fn empty_state() -> ProposedSessionState {
        ProposedSessionState {
            handles: HandleTable::new(),
            tables: [None; MAX_TABLES_PER_CONTEXT],
            directory_policy: None,
        }
    }

    #[test]
    fn helpers_enforce_bounds_ordering_and_handle_ownership() {
        let fx = test_fixture();
        // wrap_raw_rgb_out ok + oversize.
        let ok = wrap_raw_rgb_out(&[1, 2, 3], &[7]).unwrap();
        assert_eq!(ok.len(), 8 + 2 + 3 + 4);
        assert_eq!(
            wrap_raw_rgb_out(&vec![0u8; mapi_rop::MAX_BUFFER_SIZE], &[]),
            Err(ExecutorError::PayloadTooLarge)
        );
        // buffer_too_small_outcome and wrap_execute_outcome fallback.
        let bts = buffer_too_small_outcome(empty_state(), FreshnessEvidence::default()).unwrap();
        assert_eq!(bts.effect, OpEffect::NoStateChange);
        let small = wrap_execute_outcome(
            &ok,
            4,
            empty_state(),
            FreshnessEvidence::default(),
            empty_state(),
        )
        .unwrap();
        assert_eq!(small.effect, OpEffect::NoStateChange);
        let fit = wrap_execute_outcome(
            &ok,
            ok.len() as u32,
            empty_state(),
            FreshnessEvidence::default(),
            empty_state(),
        )
        .unwrap();
        assert_eq!(fit.effect, OpEffect::AdvanceSequence);
        // encode_query_ids and names_for_query_ids.
        assert_eq!(encode_query_ids(&fx, &[]), Err(ExecutorError::BadRequest));
        let too_many: Vec<String> = (0..=MAX_DIRECTORY_QUERY_NAMES)
            .map(|_| fx.approved_contact_query.clone())
            .collect();
        assert_eq!(
            encode_query_ids(&fx, &too_many),
            Err(ExecutorError::PayloadTooLarge)
        );
        assert_eq!(
            encode_query_ids(&fx, &["Unknown".into()]),
            Err(ExecutorError::Forbidden)
        );
        let (qlen, qids) = encode_query_ids(
            &fx,
            &[
                fx.out_of_policy_query.clone(),
                fx.approved_contact_query.clone(),
                fx.out_of_policy_query.clone(),
            ],
        )
        .unwrap();
        assert_eq!(qlen, 3);
        let decoded = names_for_query_ids(&fx, qlen, &qids).unwrap();
        assert_eq!(
            decoded,
            vec![
                fx.out_of_policy_query.clone(),
                fx.approved_contact_query.clone(),
                fx.out_of_policy_query.clone(),
            ]
        );
        assert_eq!(
            names_for_query_ids(&fx, 0, &qids),
            Err(ExecutorError::Forbidden)
        );
        assert_eq!(
            names_for_query_ids(&fx, (MAX_DIRECTORY_QUERY_NAMES + 1) as u8, &qids),
            Err(ExecutorError::Forbidden)
        );
        let mut bad_ids = qids;
        bad_ids[0] = 99;
        assert_eq!(
            names_for_query_ids(&fx, 1, &bad_ids),
            Err(ExecutorError::Forbidden)
        );
        // lookup_live_handle checks zero, missing, wrong kind, wrong logon_id, and ok.
        let mut handles = HandleTable::new();
        let logon = handles.allocate(None, HandleKind::Logon, 3, 100).unwrap();
        let view = SessionView {
            context_id: 1,
            endpoint: crate::exchange_mapi_cookies::MapiCookieEndpoint::Emsmdb,
            handles,
            tables: [None; MAX_TABLES_PER_CONTEXT],
            directory_policy: None,
        };
        assert_eq!(
            lookup_live_handle(&view, 0, HandleKind::Logon, 3),
            Err(ExecutorError::Forbidden)
        );
        assert_eq!(
            lookup_live_handle(&view, 999, HandleKind::Logon, 3),
            Err(ExecutorError::Forbidden)
        );
        assert_eq!(
            lookup_live_handle(&view, logon.get(), HandleKind::Folder, 3),
            Err(ExecutorError::Forbidden)
        );
        assert_eq!(
            lookup_live_handle(&view, logon.get(), HandleKind::Logon, 0),
            Err(ExecutorError::Forbidden)
        );
        assert_eq!(
            lookup_live_handle(&view, logon.get(), HandleKind::Logon, 3),
            Ok(logon)
        );
        // utf16_null terminator.
        assert_eq!(utf16_null("A"), vec![b'A', 0, 0, 0]);
        // Directory status error mapping preserves Forbidden/BadRequest/PayloadTooLarge/Unavailable.
        assert_eq!(
            map_dir_err(hyper::StatusCode::FORBIDDEN),
            ExecutorError::Forbidden
        );
        assert_eq!(
            map_dir_err(hyper::StatusCode::BAD_REQUEST),
            ExecutorError::BadRequest
        );
        assert_eq!(
            map_dir_err(hyper::StatusCode::PAYLOAD_TOO_LARGE),
            ExecutorError::PayloadTooLarge
        );
        assert_eq!(
            map_dir_err(hyper::StatusCode::SERVICE_UNAVAILABLE),
            ExecutorError::Unavailable
        );
        assert_eq!(
            map_fresh_dir_err(hyper::StatusCode::FORBIDDEN),
            FreshnessError::Stale
        );
        assert_eq!(
            map_fresh_dir_err(hyper::StatusCode::SERVICE_UNAVAILABLE),
            FreshnessError::Unavailable
        );
        assert_eq!(
            map_fresh_dir_err(hyper::StatusCode::UNAUTHORIZED),
            FreshnessError::Unauthorized
        );
    }
}

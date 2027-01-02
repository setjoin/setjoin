//! Controlled, unmounted NSPI directory session and strict PING helpers for
//! `RetainedMapiTransport` (P05). Zero unsafe code, zero production routes.

use super::{
    full, mapi_http, response, AccountHost, Body, Result, Type, BAD, DENIED, LARGE, UNAUTHORIZED,
    UNAVAILABLE,
};
use crate::exchange_backend::MailboxQueryError;
use http_body_util::BodyExt as _;
use hyper::{header, header::HeaderValue, Request, Response, StatusCode};
use setjoin_http_wire::{mapi_nspi as nspi, oab_binpatch::Scope};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
pub const ABSOLUTE_LIFETIME: Duration = Duration::from_secs(8 * 60 * 60);
const PR_DISPLAY_NAME_W: u32 = 0x3001_001f;
const PR_SMTP_ADDRESS_W: u32 = 0x39fe_001f;
const PR_OBJECT_TYPE: u32 = 0x0ffe_0003;
const MAPI_MAILUSER: i32 = 6;
const DEFAULT_CODE_PAGE: u32 = 1200;
const UNBIND_SUCCESS: u32 = 1;
const SERVER_GUID: [u8; 16] = [
    0x53, 0x4a, 0x4e, 0x53, 0x50, 0x49, 0x40, 0x31, 0x80, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
];

pub const VIEWER_POLICY_SQL: &str =
    "SELECT tenant_id, abp_id, abp_name, gal_id, policy_generation, assignment_generation \
       FROM public.nspi_viewer_policy_resolve($1)";

pub const RESOLVE_NAMES_SQL: &str =
    "SELECT query_idx, target_user_id, target_mailbox_id, display_name, email, \
            tenant_id, abp_id, gal_id, policy_generation, assignment_generation \
       FROM public.nspi_gal_resolve_names($1, $2)";

pub trait Clock: Send + Sync {
    fn mono_now(&self) -> Instant;
    fn wall_now(&self) -> SystemTime;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn mono_now(&self) -> Instant {
        Instant::now()
    }

    fn wall_now(&self) -> SystemTime {
        SystemTime::now()
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct EndpointLease {
    pub(super) idle_deadline: Instant,
    pub(super) absolute_deadline: Instant,
}

impl EndpointLease {
    pub(super) fn new(mono_now: Instant, auth_remaining: Duration) -> Option<Self> {
        let absolute_deadline = mono_now.checked_add(ABSOLUTE_LIFETIME)?;
        let idle_deadline = mono_now
            .checked_add(IDLE_TIMEOUT)?
            .min(absolute_deadline)
            .min(mono_now.checked_add(auth_remaining)?);
        Some(Self {
            idle_deadline,
            absolute_deadline,
        })
    }

    pub(super) fn is_live(&self, mono_now: Instant) -> bool {
        mono_now < self.idle_deadline.min(self.absolute_deadline)
    }

    pub(super) fn renew(&mut self, mono_now: Instant, auth_remaining: Duration) -> bool {
        let Some(next_idle) = mono_now.checked_add(IDLE_TIMEOUT) else {
            return false;
        };
        let Some(auth_end) = mono_now.checked_add(auth_remaining) else {
            return false;
        };
        self.idle_deadline = next_idle.min(self.absolute_deadline).min(auth_end);
        true
    }

    pub(super) fn remaining(&self, mono_now: Instant, auth_remaining: Duration) -> Duration {
        self.idle_deadline
            .min(self.absolute_deadline)
            .saturating_duration_since(mono_now)
            .min(auth_remaining)
    }
}

/// Preserves fractional seconds from `wall_now` against `expires_at` epoch seconds.
pub(super) fn auth_remaining(host: &AccountHost, wall_now: SystemTime) -> Option<Duration> {
    let exp = u64::try_from(host.session.evidence.expires_at()?).ok()?;
    let cap = UNIX_EPOCH.checked_add(Duration::from_secs(exp))?;
    let rem = cap.duration_since(wall_now).ok()?;
    (!rem.is_zero()).then_some(rem)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PolicySnapshot {
    pub(super) tenant_id: i64,
    pub(super) abp_id: i64,
    pub(super) abp_name: String,
    pub(super) gal_id: i64,
    pub(super) policy_generation: i64,
    pub(super) assignment_generation: i64,
}

impl PolicySnapshot {
    pub(super) fn segment(&self) -> String {
        format!("abp-{}", self.abp_id)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Candidate {
    pub(super) query_idx: i32,
    pub(super) target_user_id: i64,
    pub(super) target_mailbox_id: i64,
    pub(super) display_name: String,
    pub(super) email: String,
    pub(super) tenant_id: i64,
    pub(super) abp_id: i64,
    pub(super) gal_id: i64,
    pub(super) policy_generation: i64,
    pub(super) assignment_generation: i64,
}

pub(super) struct DirectorySession {
    pub(super) handle: nspi::OwnedSessionHandle,
    pub(super) session_id: [u8; 16],
    pub(super) segment: String,
    pub(super) policy: PolicySnapshot,
    pub(super) lease: EndpointLease,
}

impl DirectorySession {
    pub(super) fn new(policy: PolicySnapshot, lease: EndpointLease) -> Result<Self> {
        let session_id = response::random_operation().ok_or(UNAVAILABLE)?;
        if session_id == [0; 16] {
            return Err(UNAVAILABLE);
        }
        let segment = policy.segment();
        let ctx = nspi::SessionContext::new(policy.tenant_id, &segment, session_id)
            .map_err(|_| DENIED)?
            .with_principal(nspi::DirectoryPrincipal::Active(Scope {
                tenant_id: policy.tenant_id,
                abp_id: policy.abp_id,
            }));
        Ok(Self {
            handle: nspi::OwnedSessionHandle::new(ctx),
            session_id,
            segment,
            policy,
            lease,
        })
    }

    pub(super) fn session_context<'a>(
        policy: &PolicySnapshot,
        segment: &'a str,
        session_id: [u8; 16],
    ) -> Result<nspi::SessionContext<'a>> {
        nspi::SessionContext::new(policy.tenant_id, segment, session_id)
            .map_err(|_| DENIED)
            .map(|ctx| {
                ctx.with_principal(nspi::DirectoryPrincipal::Active(Scope {
                    tenant_id: policy.tenant_id,
                    abp_id: policy.abp_id,
                }))
            })
    }

    pub(super) fn context(&self) -> Result<nspi::SessionContext<'_>> {
        Self::session_context(&self.policy, &self.segment, self.session_id)
    }
}

pub(super) fn map_query_error(err: MailboxQueryError) -> StatusCode {
    match err {
        MailboxQueryError::Forbidden => DENIED,
        MailboxQueryError::Timeout => UNAVAILABLE,
        MailboxQueryError::Sql(failure) => match failure.sqlstate.as_deref() {
            Some("54000") => LARGE,
            Some("42501") => DENIED,
            Some("22023") => BAD,
            _ => UNAVAILABLE,
        },
    }
}

pub(super) async fn fetch_viewer_policy(host: &AccountHost) -> Result<PolicySnapshot> {
    let mailbox_id = host.principal.mailbox().get();
    let rows = host
        .mailbox_rows_raw(VIEWER_POLICY_SQL, &[(&mailbox_id, Type::INT8)])
        .await
        .map_err(map_query_error)?;
    let [row] = rows.as_slice() else {
        return Err(DENIED);
    };
    let snap = PolicySnapshot {
        tenant_id: row.try_get(0).map_err(|_| UNAVAILABLE)?,
        abp_id: row.try_get(1).map_err(|_| UNAVAILABLE)?,
        abp_name: row.try_get(2).map_err(|_| UNAVAILABLE)?,
        gal_id: row.try_get(3).map_err(|_| UNAVAILABLE)?,
        policy_generation: row.try_get(4).map_err(|_| UNAVAILABLE)?,
        assignment_generation: row.try_get(5).map_err(|_| UNAVAILABLE)?,
    };
    if snap.tenant_id != host.account.tenant || snap.abp_id <= 0 || snap.gal_id <= 0 {
        return Err(DENIED);
    }
    Ok(snap)
}

pub(super) async fn fetch_candidates(
    host: &AccountHost,
    names: &[String],
) -> Result<Vec<Candidate>> {
    let mailbox_id = host.principal.mailbox().get();
    let rows = host
        .mailbox_rows_raw(
            RESOLVE_NAMES_SQL,
            &[(&mailbox_id, Type::INT8), (&names, Type::TEXT_ARRAY)],
        )
        .await
        .map_err(map_query_error)?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        out.push(Candidate {
            query_idx: row.try_get(0).map_err(|_| UNAVAILABLE)?,
            target_user_id: row.try_get(1).map_err(|_| UNAVAILABLE)?,
            target_mailbox_id: row.try_get(2).map_err(|_| UNAVAILABLE)?,
            display_name: row.try_get(3).map_err(|_| UNAVAILABLE)?,
            email: row.try_get(4).map_err(|_| UNAVAILABLE)?,
            tenant_id: row.try_get(5).map_err(|_| UNAVAILABLE)?,
            abp_id: row.try_get(6).map_err(|_| UNAVAILABLE)?,
            gal_id: row.try_get(7).map_err(|_| UNAVAILABLE)?,
            policy_generation: row.try_get(8).map_err(|_| UNAVAILABLE)?,
            assignment_generation: row.try_get(9).map_err(|_| UNAVAILABLE)?,
        });
    }
    Ok(out)
}

pub(super) fn validate_columns(columns: Option<Vec<u32>>) -> Result<Vec<u32>> {
    let cols =
        columns.unwrap_or_else(|| vec![PR_DISPLAY_NAME_W, PR_SMTP_ADDRESS_W, PR_OBJECT_TYPE]);
    if cols.is_empty() || cols.len() > nspi::MAX_COLUMNS {
        return Err(BAD);
    }
    for (idx, &tag) in cols.iter().enumerate() {
        if !matches!(tag, PR_DISPLAY_NAME_W | PR_SMTP_ADDRESS_W | PR_OBJECT_TYPE) {
            return Err(DENIED);
        }
        if cols[..idx].contains(&tag) {
            return Err(BAD);
        }
    }
    Ok(cols)
}

pub(super) fn build_resolve_reply(
    dir: &mut DirectorySession,
    columns: Vec<u32>,
    name_count: usize,
    candidates: &[Candidate],
) -> Result<Vec<u8>> {
    let mut groups: Vec<Vec<nspi::DirectoryEntry<'_>>> =
        (0..name_count).map(|_| Vec::new()).collect();
    for c in candidates {
        if c.tenant_id != dir.policy.tenant_id
            || c.abp_id != dir.policy.abp_id
            || c.gal_id != dir.policy.gal_id
            || c.policy_generation != dir.policy.policy_generation
            || c.assignment_generation != dir.policy.assignment_generation
        {
            return Err(DENIED);
        }
        let idx = usize::try_from(c.query_idx - 1).map_err(|_| DENIED)?;
        let group = groups.get_mut(idx).ok_or(DENIED)?;
        let mut values = Vec::with_capacity(columns.len());
        for &tag in &columns {
            values.push(match tag {
                PR_DISPLAY_NAME_W => nspi::Value::Unicode(c.display_name.clone()),
                PR_SMTP_ADDRESS_W => nspi::Value::Unicode(c.email.clone()),
                PR_OBJECT_TYPE => nspi::Value::Integer32(MAPI_MAILUSER),
                _ => return Err(DENIED),
            });
        }
        group.push(nspi::DirectoryEntry {
            abp_id: c.abp_id,
            hidden_from_gal: false,
            row: nspi::Row {
                tenant_id: c.tenant_id,
                abp_segment: &dir.segment,
                values,
            },
        });
    }
    let ctx = DirectorySession::session_context(&dir.policy, &dir.segment, dir.session_id)?;
    dir.handle
        .encode_resolve_names(ctx, columns, groups, DEFAULT_CODE_PAGE)
        .map_err(|err| match err {
            nspi::Error::LimitExceeded => LARGE,
            nspi::Error::InvalidScope | nspi::Error::InvalidSession => DENIED,
            _ => BAD,
        })
}

pub(super) fn encode_bind_reply(dir: &mut DirectorySession) -> Result<Vec<u8>> {
    let ctx = DirectorySession::session_context(&dir.policy, &dir.segment, dir.session_id)?;
    dir.handle
        .encode_response(
            ctx,
            &mapi_http::Frame {
                body: nspi::Response::Bind {
                    error_code: 0,
                    server_guid: SERVER_GUID,
                },
                auxiliary: Vec::new(),
            },
        )
        .map_err(|_| DENIED)
}

pub(super) fn encode_unbind_reply(dir: &mut DirectorySession) -> Result<Vec<u8>> {
    let ctx = DirectorySession::session_context(&dir.policy, &dir.segment, dir.session_id)?;
    dir.handle
        .encode_response(
            ctx,
            &mapi_http::Frame {
                body: nspi::Response::Unbind {
                    error_code: UNBIND_SUCCESS,
                },
                auxiliary: Vec::new(),
            },
        )
        .map_err(|_| DENIED)
}

pub(super) fn singleton_request_type(req: &Request<Body>) -> Result<&str> {
    let mut vals = req.headers().get_all("x-requesttype").iter();
    let first = vals.next().ok_or(BAD)?;
    if vals.next().is_some() {
        return Err(BAD);
    }
    first.to_str().map(str::trim_ascii).map_err(|_| BAD)
}

pub(super) fn request_type_is_ping(req_type: &str) -> bool {
    req_type.eq_ignore_ascii_case("PING")
}

pub(super) async fn read_strict_nspi_body(
    req: &mut Request<Body>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let headers = req.headers();
    if headers.contains_key(header::CONTENT_ENCODING) || headers.contains_key(header::TRAILER) {
        return Err(BAD);
    }
    let mut te = headers.get_all(header::TRANSFER_ENCODING).iter();
    let has_te = if let Some(first) = te.next() {
        if te.next().is_some()
            || req.version() != hyper::Version::HTTP_11
            || !first
                .to_str()
                .ok()
                .is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case("chunked"))
        {
            return Err(BAD);
        }
        true
    } else {
        false
    };
    let mut cl = headers.get_all(header::CONTENT_LENGTH).iter();
    let declared_len = if let Some(first) = cl.next() {
        if cl.next().is_some() || has_te {
            return Err(BAD);
        }
        let text = first.to_str().map_err(|_| BAD)?.trim_ascii();
        if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
            return Err(BAD);
        }
        let len = text.parse::<u64>().map_err(|_| BAD)?;
        if len > max_bytes as u64 {
            return Err(LARGE);
        }
        Some(len)
    } else {
        None
    };
    let mut out = Vec::new();
    while let Some(frame) = req.body_mut().frame().await {
        let frame = frame.map_err(|_| BAD)?;
        let Ok(data) = frame.into_data() else {
            return Err(BAD);
        };
        if out
            .len()
            .checked_add(data.len())
            .is_none_or(|n| n > max_bytes)
        {
            return Err(LARGE);
        }
        out.extend_from_slice(&data);
    }
    if let Some(expected) = declared_len {
        if out.len() as u64 != expected {
            return Err(BAD);
        }
    }
    Ok(out)
}

pub(super) fn header_pairs(req: &Request<Body>) -> Result<Vec<(&str, &str)>> {
    let mut pairs = Vec::with_capacity(req.headers().len());
    for (name, value) in req.headers() {
        let value = value.to_str().map_err(|_| BAD)?;
        pairs.push((name.as_str(), value));
    }
    Ok(pairs)
}

pub(super) async fn read_strict_empty_ping_body(req: &mut Request<Body>) -> Result<()> {
    let headers = req.headers();
    if headers.contains_key(header::CONTENT_ENCODING)
        || headers.contains_key(header::TRAILER)
        || headers.contains_key(header::TRANSFER_ENCODING)
    {
        return Err(BAD);
    }
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    if let Some(first) = lengths.next() {
        if lengths.next().is_some() {
            return Err(BAD);
        }
        let text = first.to_str().map_err(|_| BAD)?.trim_ascii();
        if text.is_empty()
            || !text.bytes().all(|b| b.is_ascii_digit())
            || text.parse::<u64>() != Ok(0)
        {
            return Err(BAD);
        }
    }
    while let Some(frame) = req.body_mut().frame().await {
        let frame = frame.map_err(|_| BAD)?;
        let Ok(data) = frame.into_data() else {
            return Err(BAD);
        };
        if !data.is_empty() {
            return Err(BAD);
        }
    }
    Ok(())
}

pub(super) fn ok_ping_response(proto: &str, remaining: Duration) -> Response<Body> {
    let mut reply = Response::new(full(b"DONE\r\n\r\n".as_slice()));
    *reply.status_mut() = StatusCode::OK;
    let headers = reply.headers_mut();
    headers.insert("x-responsecode", HeaderValue::from_static("0"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(mapi_http::CONTENT_TYPE),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    if let Ok(val) = HeaderValue::from_str(&mapi_http::format_expiration_info(remaining)) {
        headers.insert("x-expirationinfo", val);
    }
    let _ = proto;
    reply
}

pub(super) fn context_not_found_response(proto: &str) -> Response<Body> {
    let mut reply = response::empty_response(StatusCode::OK, proto, "mapi-store");
    let headers = reply.headers_mut();
    headers.insert("x-responsecode", HeaderValue::from_static("10"));
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    reply
}

pub(super) fn ok_nspi_response(bytes: Vec<u8>) -> Response<Body> {
    let mut body = Vec::with_capacity(8 + bytes.len());
    body.extend_from_slice(b"DONE\r\n\r\n");
    body.extend_from_slice(&bytes);
    let mut reply = Response::new(full(body));
    *reply.status_mut() = StatusCode::OK;
    let headers = reply.headers_mut();
    headers.insert("x-responsecode", HeaderValue::from_static("0"));
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static(mapi_http::CONTENT_TYPE),
    );
    headers.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("private, no-store"),
    );
    reply
}

pub(super) fn map_nspi_err(err: nspi::Error) -> StatusCode {
    match err {
        nspi::Error::LimitExceeded => LARGE,
        nspi::Error::InvalidScope | nspi::Error::InvalidSession => DENIED,
        _ => BAD,
    }
}

pub(super) fn auth_status(err: crate::exchange_backend::ResolveError) -> StatusCode {
    match err {
        crate::exchange_backend::ResolveError::Unauthorized => UNAUTHORIZED,
        crate::exchange_backend::ResolveError::Forbidden => DENIED,
        crate::exchange_backend::ResolveError::Unavailable => UNAVAILABLE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nspi_sql_queries_are_admitted_by_read_only_executor() {
        assert_eq!(
            setjoin_pg::statement::admit_select(VIEWER_POLICY_SQL),
            Ok(())
        );
        assert_eq!(
            setjoin_pg::statement::admit_select(RESOLVE_NAMES_SQL),
            Ok(())
        );
    }

    #[test]
    fn lease_caps_renewal_by_all_three_bounds() {
        let start = Instant::now();
        let mut lease = EndpointLease::new(start, Duration::from_secs(60)).unwrap();
        assert_eq!(
            lease.remaining(start, Duration::from_secs(60)),
            Duration::from_secs(60)
        );
        assert!(lease.renew(start + Duration::from_secs(10), Duration::from_secs(25)));
        assert_eq!(
            lease.remaining(start + Duration::from_secs(10), Duration::from_secs(25)),
            Duration::from_secs(25)
        );
        let later = start + Duration::from_secs(36);
        assert!(!lease.is_live(later));
        assert!(EndpointLease::new(start, Duration::MAX).is_none());
        assert!(!lease.renew(start, Duration::MAX));
    }

    #[test]
    fn error_and_column_helpers_preserve_distinct_statuses() {
        use crate::exchange_backend::ResolveError;
        use setjoin_pg::outcome::StatementFailure;

        assert_eq!(map_query_error(MailboxQueryError::Forbidden), DENIED);
        assert_eq!(map_query_error(MailboxQueryError::Timeout), UNAVAILABLE);
        let sql_err = |code: Option<&str>| {
            MailboxQueryError::Sql(StatementFailure {
                sqlstate: code.map(str::to_owned),
                message: "boom".into(),
                hint: None,
            })
        };
        assert_eq!(map_query_error(sql_err(Some("54000"))), LARGE);
        assert_eq!(map_query_error(sql_err(Some("42501"))), DENIED);
        assert_eq!(map_query_error(sql_err(Some("22023"))), BAD);
        assert_eq!(map_query_error(sql_err(Some("XX000"))), UNAVAILABLE);

        assert_eq!(map_nspi_err(nspi::Error::LimitExceeded), LARGE);
        assert_eq!(map_nspi_err(nspi::Error::InvalidScope), DENIED);
        assert_eq!(map_nspi_err(nspi::Error::InvalidSession), DENIED);
        assert_eq!(map_nspi_err(nspi::Error::Truncated), BAD);

        assert_eq!(auth_status(ResolveError::Unauthorized), UNAUTHORIZED);
        assert_eq!(auth_status(ResolveError::Forbidden), DENIED);
        assert_eq!(auth_status(ResolveError::Unavailable), UNAVAILABLE);

        assert_eq!(
            validate_columns(None),
            Ok(vec![PR_DISPLAY_NAME_W, PR_SMTP_ADDRESS_W, PR_OBJECT_TYPE])
        );
        assert_eq!(validate_columns(Some(vec![])), Err(BAD));
        assert_eq!(validate_columns(Some(vec![0xdead_beef])), Err(DENIED));
        assert_eq!(
            validate_columns(Some(vec![PR_DISPLAY_NAME_W, PR_DISPLAY_NAME_W])),
            Err(BAD)
        );
    }

    #[tokio::test]
    async fn strict_nspi_and_ping_body_readers_reject_ambiguous_framing() {
        use http_body_util::{BodyExt as _, Full, StreamBody};

        let make = |ver: hyper::Version, bytes: &'static [u8]| {
            Request::builder()
                .version(ver)
                .method(hyper::Method::POST)
                .uri("/mapi/nspi/")
                .body(
                    Full::new(bytes::Bytes::from_static(bytes))
                        .map_err(|n| match n {})
                        .boxed(),
                )
                .unwrap()
        };

        // Valid exact Content-Length.
        let mut ok_req = make(hyper::Version::HTTP_11, b"abc");
        ok_req
            .headers_mut()
            .insert(header::CONTENT_LENGTH, "3".parse().unwrap());
        assert_eq!(
            read_strict_nspi_body(&mut ok_req, 16).await,
            Ok(b"abc".to_vec())
        );

        // Mismatched Content-Length (e.g. 0 on non-empty body).
        let mut mismatch = make(hyper::Version::HTTP_11, b"abc");
        mismatch
            .headers_mut()
            .insert(header::CONTENT_LENGTH, "0".parse().unwrap());
        assert_eq!(read_strict_nspi_body(&mut mismatch, 16).await, Err(BAD));

        // Oversize declared Content-Length.
        let mut oversize = make(hyper::Version::HTTP_11, b"abc");
        oversize
            .headers_mut()
            .insert(header::CONTENT_LENGTH, "99".parse().unwrap());
        assert_eq!(read_strict_nspi_body(&mut oversize, 16).await, Err(LARGE));

        // Non-digit / duplicate Content-Length.
        let mut bad_cl = make(hyper::Version::HTTP_11, b"a");
        bad_cl
            .headers_mut()
            .insert(header::CONTENT_LENGTH, "+1".parse().unwrap());
        assert_eq!(read_strict_nspi_body(&mut bad_cl, 16).await, Err(BAD));
        let mut dup_cl = make(hyper::Version::HTTP_11, b"a");
        dup_cl
            .headers_mut()
            .append(header::CONTENT_LENGTH, "1".parse().unwrap());
        dup_cl
            .headers_mut()
            .append(header::CONTENT_LENGTH, "1".parse().unwrap());
        assert_eq!(read_strict_nspi_body(&mut dup_cl, 16).await, Err(BAD));

        // Content-Encoding / Trailer rejected.
        let mut ce = make(hyper::Version::HTTP_11, b"");
        ce.headers_mut()
            .insert(header::CONTENT_ENCODING, "gzip".parse().unwrap());
        assert_eq!(read_strict_nspi_body(&mut ce, 16).await, Err(BAD));

        // Chunked rejected on HTTP/1.0 and HTTP/2, allowed on HTTP/1.1 without CL.
        let mut te_h10 = make(hyper::Version::HTTP_10, b"hi");
        te_h10
            .headers_mut()
            .insert(header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        assert_eq!(read_strict_nspi_body(&mut te_h10, 16).await, Err(BAD));
        let mut te_h11 = make(hyper::Version::HTTP_11, b"hi");
        te_h11
            .headers_mut()
            .insert(header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        assert_eq!(
            read_strict_nspi_body(&mut te_h11, 16).await,
            Ok(b"hi".to_vec())
        );
        let mut te_and_cl = make(hyper::Version::HTTP_11, b"hi");
        te_and_cl
            .headers_mut()
            .insert(header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        te_and_cl
            .headers_mut()
            .insert(header::CONTENT_LENGTH, "2".parse().unwrap());
        assert_eq!(read_strict_nspi_body(&mut te_and_cl, 16).await, Err(BAD));
        let mut te_gzip = make(hyper::Version::HTTP_11, b"hi");
        te_gzip
            .headers_mut()
            .insert(header::TRANSFER_ENCODING, "gzip".parse().unwrap());
        assert_eq!(read_strict_nspi_body(&mut te_gzip, 16).await, Err(BAD));

        // Trailer frame rejected on both NSPI and PING.
        let trailer_body = || {
            let mut trailers = header::HeaderMap::new();
            trailers.insert("x-t", "1".parse().unwrap());
            StreamBody::new(futures_util::stream::once(async move {
                Ok::<_, Box<dyn std::error::Error + Send + Sync>>(hyper::body::Frame::trailers(
                    trailers,
                ))
            }))
            .boxed()
        };
        let mut tr_nspi = Request::builder()
            .method(hyper::Method::POST)
            .uri("/mapi/nspi/")
            .body(trailer_body())
            .unwrap();
        assert_eq!(read_strict_nspi_body(&mut tr_nspi, 16).await, Err(BAD));
        let mut tr_ping = Request::builder()
            .method(hyper::Method::POST)
            .uri("/mapi/nspi/")
            .body(trailer_body())
            .unwrap();
        assert_eq!(read_strict_empty_ping_body(&mut tr_ping).await, Err(BAD));

        // Oversize body stream without CL returns LARGE.
        let mut big = make(hyper::Version::HTTP_11, b"0123456789abcdef0");
        assert_eq!(read_strict_nspi_body(&mut big, 16).await, Err(LARGE));

        // PING rejects Content-Encoding, Transfer-Encoding, duplicate/nonzero CL.
        let mut p_te = make(hyper::Version::HTTP_11, b"");
        p_te.headers_mut()
            .insert(header::TRANSFER_ENCODING, "chunked".parse().unwrap());
        assert_eq!(read_strict_empty_ping_body(&mut p_te).await, Err(BAD));
        let mut p_dup = make(hyper::Version::HTTP_11, b"");
        p_dup
            .headers_mut()
            .append(header::CONTENT_LENGTH, "0".parse().unwrap());
        p_dup
            .headers_mut()
            .append(header::CONTENT_LENGTH, "0".parse().unwrap());
        assert_eq!(read_strict_empty_ping_body(&mut p_dup).await, Err(BAD));
        let mut p_nz = make(hyper::Version::HTTP_11, b"");
        p_nz.headers_mut()
            .insert(header::CONTENT_LENGTH, "1".parse().unwrap());
        assert_eq!(read_strict_empty_ping_body(&mut p_nz).await, Err(BAD));
    }
}

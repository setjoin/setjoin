//! Unmounted ActiveSync Provision command. No enrollment lookup is derived
//! from a query parameter, a header or the claimed device inventory.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant};

use hyper::{header, Method, Request, StatusCode};
use ring::digest;
use setjoin_authz::{policy_gate::ProtocolSurface, principals::TxFactory};
use setjoin_contracts::{
    command::CommandEnvelope,
    ids::{Digest, OperationId},
};
use setjoin_devices::eas_partnership_wipe_engine::{
    self as engine, Binding, Checkpoint, Event, Grant, Live, Outcome,
};
use setjoin_http_adapters::{
    exchange_protocol_router::{Endpoint, ProtocolHost},
    http_gate::HttpPolicyGate,
    Body, RequestContext,
};
use setjoin_http_wire::{
    eas_policy::{DevicePolicy, DeviceState, Disposition},
    eas_provision::{self as wire, PartnershipState, PolicyKey, PolicyStatus},
    eas_smart_reply_mime::Owner,
    eas_wbxml_vectors::{request_version, ProtocolVersion},
    input, query, response,
};
use setjoin_pg::{CommandOutcome, MailboxTx, ReadWrite, Rejection, Row, Type};

use super::{bearer, matches_account, AccountHost, ExchangeBackend, ProductionExchangeBackend};

const BAD: StatusCode = StatusCode::BAD_REQUEST;
const DENIED: StatusCode = StatusCode::FORBIDDEN;
const UNAVAILABLE: StatusCode = StatusCode::SERVICE_UNAVAILABLE;
type Result<T> = std::result::Result<T, StatusCode>;

/// Trusted, request-scoped authority. Recheck the live enrollment every time.
/// The host pins the original observed generation through publication. Only
/// an explicitly new enrollment can have generation zero. A lost response
/// requires a fresh lookup, never an assumed grant or a guessed receipt.
pub trait Enrollments: Sync {
    fn current(&self, owner: Owner, signed_fingerprint: &str) -> Option<Enrollment<'_>>;
}

#[derive(Clone, Copy)]
pub struct Enrollment<'a> {
    /// Includes the case-sensitive wire ID and enrollment/revocation epochs.
    pub binding: Binding<'a>,
    /// Independently selected devices.id. The signed device claim is a fingerprint.
    pub device_row: i64,
    pub grant_generation: i64,
    pub minimum_version: ProtocolVersion,
    pub policy: DevicePolicy<'a>,
    pub evidence: DeviceState<'a>,
    pub policy_version: u64,
    /// Policy version tied to the outstanding offer on this enrollment.
    pub offered_version: Option<u64>,
    /// Generation of the directive actually released to this enrollment.
    pub delivered_generation: Option<i64>,
}

/// Keep the grant generation on the trusted side of the wire.
pub struct Reply {
    pub wbxml: Vec<u8>,
    pub grant_generation: i64,
}

impl Enrollment<'_> {
    fn recheck(
        &self,
        source: &dyn Enrollments,
        fingerprint: &str,
        publication: &Publication,
    ) -> Result<()> {
        let live = source
            .current(self.binding.owner, fingerprint)
            .ok_or(DENIED)?;
        if live.binding != self.binding
            || live.device_row != self.device_row
            || live.grant_generation != self.grant_generation
            || live.minimum_version != self.minimum_version
            || live.policy_version != self.policy_version
            || live.offered_version != self.offered_version
            || live.delivered_generation != self.delivered_generation
            || live.policy.provision != self.policy.provision
            // An invalid allowlist and a valid policy violation both evaluate to Block.
            || (matches!(publication, Publication::Denied) && live.policy.validate().is_err())
            || live.policy.evaluate(&live.evidence).disposition
                != self.policy.evaluate(&self.evidence).disposition
        {
            return Err(DENIED);
        }
        Ok(())
    }
}

fn single<'a>(request: &'a Request<Body>, name: &str) -> Result<Option<&'a str>> {
    let mut values = request.headers().get_all(name).iter();
    let value = values
        .next()
        .map(|v| v.to_str())
        .transpose()
        .map_err(|_| BAD)?;
    if values.next().is_some() {
        return Err(BAD);
    }
    Ok(value)
}

fn bound_request(request: &Request<Body>) -> Result<()> {
    if !request
        .uri()
        .path()
        .eq_ignore_ascii_case("/Microsoft-Server-ActiveSync")
        || request.method() != Method::POST
    {
        return Err(StatusCode::NOT_IMPLEMENTED);
    }
    if request.uri().query().is_some_and(|q| q.len() > 4096) {
        return Err(StatusCode::URI_TOO_LONG);
    }
    let mut budget = 32 * 1024usize;
    if request.headers().len() > 64 {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    for (name, value) in request.headers() {
        budget = budget
            .checked_sub(name.as_str().len() + value.len())
            .filter(|_| value.len() <= 8192)
            .ok_or(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)?;
    }
    Ok(())
}

fn provision_headers(
    request: &Request<Body>,
    enrollment: Enrollment<'_>,
    email: &str,
) -> Result<Option<PolicyKey>> {
    let (fields, malformed) = query::parse_query(request.uri().query());
    let mut parameters = std::collections::BTreeMap::new();
    if malformed
        || fields.iter().any(|(k, v)| {
            !matches!(k.as_str(), "Cmd" | "DeviceId" | "DeviceType" | "User")
                || v.is_empty()
                || v.chars().any(char::is_control)
                || parameters.insert(k.as_str(), v.as_str()).is_some()
        })
    {
        return Err(BAD);
    }
    if parameters.get("Cmd").copied() != Some("Provision") {
        return Err(StatusCode::NOT_IMPLEMENTED);
    }
    if !matches_account(request, Endpoint::Eas, email, None)
        || parameters.get("DeviceId").copied() != Some(enrollment.binding.device_id)
    {
        return Err(DENIED);
    }
    if request.headers().contains_key(header::CONTENT_ENCODING)
        || !single(request, "content-type")?
            .is_some_and(|media| media.eq_ignore_ascii_case("application/vnd.ms-sync.wbxml"))
    {
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    request_version(
        &[single(request, "ms-asprotocolversion")?.ok_or(BAD)?],
        enrollment.minimum_version,
    )
    .map_err(|_| BAD)?;
    match single(request, "x-ms-policykey")? {
        None | Some("0") => Ok(None),
        Some(text) => wire::parse_policy_key(text).map(Some).map_err(|_| BAD),
    }
}

async fn body(request: &mut Request<Body>) -> Result<Vec<u8>> {
    let length = single(request, "content-length")?
        .map(|text| {
            if !text.bytes().all(|b| b.is_ascii_digit()) {
                return Err(BAD);
            }
            let size = text.parse::<usize>().map_err(|_| BAD)?;
            if size > wire::MAX_PROVISION_BYTES {
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }
            Ok(size)
        })
        .transpose()?;
    let bytes = input::read_body(request, wire::MAX_PROVISION_BYTES)
        .await
        .map_err(|code| {
            if code == 413 {
                StatusCode::PAYLOAD_TOO_LARGE
            } else {
                BAD
            }
        })?;
    if length.is_some_and(|declared| declared != bytes.len()) {
        return Err(BAD);
    }
    Ok(bytes)
}

// Repeat the complete signed-session check after reducer lock waits and on
// the independent post-COMMIT read. Count candidates before matching the JTI.
// clock_timestamp also fences expiry during a long transaction.
const SNAPSHOT: &str = concat!(
    "SELECT e.grant_generation, e.policy_key, e.policy_status, e.wipe_state,
            e.wipe_delivery_generation, e.wipe_delivered_at IS NOT NULL,
            d.revoked_at IS NULL AND NOT d.wipe_requested AND d.enroll_state IN ('approved','enrolled'),
            (e.company_id = $12 AND e.wire_device_id = $13
             AND e.enrollment_generation = $14::text::numeric
             AND e.revocation_generation = $15::text::numeric) IS TRUE,
            trunc(e.policy_version)::text, e.has_been_active
       FROM (SELECT a.*, count(*) OVER () AS candidates FROM (",
    live_account_sql!(),
    ") a) c
       JOIN public.oauth_tokens t ON t.user_id = c.user_id AND t.family_id = $3::text::uuid
       JOIN public.devices d ON d.user_id = c.user_id AND d.id = $9 AND d.fingerprint = $10
       LEFT JOIN public.eas_device_partnerships e ON e.tenant_id = c.domain_id AND e.user_id = c.user_id
          AND e.mailbox_id = c.id AND e.device_id = d.id
      WHERE c.candidates = 1 AND c.access_jti = $5 AND c.display_name = $11
        AND c.user_id = $1 AND c.id = $8 AND c.domain_id = $7
        AND t.token_type = 'refresh' AND t.rotated_at IS NULL AND t.revoked_at IS NULL
        AND t.expires_at > clock_timestamp() AND to_timestamp($6::bigint) > clock_timestamp()
        AND current_setting('app.current_tenant_id', true) = $7::text"
);

#[derive(Clone, Copy, PartialEq, Eq)]
struct Saved {
    generation: i64,
    key: PolicyKey,
    state: PartnershipState,
    policy_version: u64,
    has_been_active: bool,
    delivery: Option<i64>,
}

impl Saved {
    fn decode(rows: &[Row], enrollment: Enrollment<'_>) -> Result<Self> {
        use PartnershipState::*;
        let [row] = rows else { return Err(DENIED) };
        let allowed: bool = row.try_get(6).map_err(|_| UNAVAILABLE)?;
        let generation: Option<i64> = row.try_get(0).map_err(|_| UNAVAILABLE)?;
        let Some(generation) = generation else {
            return if allowed {
                Ok(Self {
                    generation: 0,
                    key: PolicyKey(0),
                    state: Unprovisioned,
                    policy_version: enrollment.policy_version,
                    has_been_active: false,
                    delivery: None,
                })
            } else {
                Err(DENIED)
            };
        };
        // Never treat a mismatched or unbound historical row as an empty
        // slot. The query compares the full original enrollment on every read.
        if !row.try_get::<_, bool>(7).map_err(|_| UNAVAILABLE)? {
            return Err(DENIED);
        }
        let policy_version = row
            .try_get::<_, &str>(8)
            .map_err(|_| UNAVAILABLE)?
            .parse::<u64>()
            .map_err(|_| UNAVAILABLE)?;
        let has_been_active = row.try_get(9).map_err(|_| UNAVAILABLE)?;
        let key: i64 = row.try_get(1).map_err(|_| UNAVAILABLE)?;
        let policy: &str = row.try_get(2).map_err(|_| UNAVAILABLE)?;
        let wipe: &str = row.try_get(3).map_err(|_| UNAVAILABLE)?;
        let delivery: Option<i64> = row.try_get(4).map_err(|_| UNAVAILABLE)?;
        let delivered: bool = row.try_get(5).map_err(|_| UNAVAILABLE)?;
        let state = match (policy, wipe) {
            ("offered", "none") if allowed => ProvisionPending,
            ("active", "none") if allowed => Active,
            ("blocked", "none") if allowed => Blocked,
            ("unprovisioned", "none") if allowed => Unprovisioned,
            // V035 allows an authenticated pending device to receive and
            // acknowledge the directive even when its data grant was revoked.
            ("revoked", "pending") => WipePending,
            ("revoked", "acknowledged") => WipeAcknowledged,
            _ => return Err(DENIED),
        };
        if generation < key || key <= 0 || delivered != delivery.is_some() {
            return Err(DENIED);
        }
        Ok(Self {
            generation,
            key: PolicyKey(key.try_into().map_err(|_| DENIED)?),
            state,
            policy_version,
            has_been_active,
            delivery,
        })
    }
}

async fn snapshot(
    host: &AccountHost,
    enrollment: Enrollment<'_>,
    tx: Option<&mut MailboxTx<ReadWrite>>,
) -> Result<Saved> {
    let auth = &host.session.evidence;
    let params: &[setjoin_pg::Param<'_>] = &[
        (&host.principal.actor().get(), Type::INT8),
        (&auth.email(), Type::TEXT),
        (&auth.token_family(), Type::TEXT),
        (&auth.issued_at(), Type::INT8),
        (&auth.token_id(), Type::TEXT),
        (&auth.expires_at().ok_or(DENIED)?, Type::INT8),
        (&host.account.tenant, Type::INT8),
        (&host.principal.mailbox().get(), Type::INT8),
        (&enrollment.device_row, Type::INT8),
        (&auth.device_id(), Type::TEXT),
        (&host.account.display_name, Type::TEXT),
        (&enrollment.binding.company_id, Type::INT8),
        (&enrollment.binding.device_id, Type::TEXT),
        (
            &enrollment.binding.enrollment_generation.0.to_string(),
            Type::TEXT,
        ),
        (
            &enrollment.binding.revocation_generation.0.to_string(),
            Type::TEXT,
        ),
    ];
    let rows = if let Some(tx) = tx {
        tx.query(SNAPSHOT, params).await.map_err(|_| UNAVAILABLE)?
    } else {
        host.mailbox_rows(SNAPSHOT, params)
            .await
            .map_err(|_| UNAVAILABLE)?
    };
    Saved::decode(&rows, enrollment)
}

// A valid negative ACK commits a state transition without producing WBXML.
// Transport errors and invalid requests still roll the transaction back.
enum Publication {
    Denied,
    Wbxml(Vec<u8>),
}

fn encode(response: wire::Response) -> Result<Publication> {
    response
        .encode()
        .map(Publication::Wbxml)
        .map_err(|_| UNAVAILABLE)
}

struct Transition {
    operation: &'static str,
    key: Option<i64>,
    next: Saved,
    response: Publication,
}

fn plan(
    grant: Enrollment<'_>,
    previous: Saved,
    header: Option<PolicyKey>,
    request: wire::Request,
) -> Result<Transition> {
    use PartnershipState::*;
    if previous.generation != grant.grant_generation
        || (previous.state == Active && header.is_some_and(|key| key != previous.key))
        || (previous.state == ProvisionPending
            && grant.offered_version != Some(grant.policy_version))
        || grant.delivered_generation.is_some_and(|observed| {
            previous.state != WipePending
                || observed != previous.generation
                || Some(observed) != previous.delivery
        })
    {
        return Err(DENIED);
    }
    let disposition = grant.policy.evaluate(&grant.evidence).disposition;
    // Applied can also produce Denied under Block. Only a negative ACK of
    // the current WBXML offer may consume it after compliance deteriorates.
    let negative_ack = previous.state == ProvisionPending
        && matches!(
            request,
            wire::Request::AckPolicy(
                key,
                PolicyStatus::NotApplied | PolicyStatus::PartiallyApplied | PolicyStatus::ExternallyManaged
            ) if key == previous.key
        );
    // InvalidPolicy also evaluates to Block. Only an existing administrative
    // wipe may deliver a directive, regardless of current compliance.
    if previous.state != WipePending
        && disposition != Disposition::Allow
        && (grant.policy.validate().is_err()
            || !matches!(disposition, Disposition::Block | Disposition::Quarantine)
            || !negative_ack)
    {
        return Err(DENIED);
    }
    let live = Live {
        binding: grant.binding,
        policy_version: grant.policy_version,
        revoked: false,
        grant: Grant::Device(disposition),
    };
    let checkpoint = if previous.generation == 0 {
        let new = Live {
            grant: Grant::Enroll(PolicyKey(0)),
            ..live
        };
        engine::plan(None, Some(new), Event::Enroll)
            .map_err(|_| DENIED)?
            .next
    } else {
        // Reserve the unused even partner of a superseded odd offer only
        // when issuing its successor. The persisted floor stays unchanged
        // on replacement and the generic engine keeps its full key range.
        let last_issued = if previous.state == Unprovisioned
            && request == wire::Request::RequestPolicy
            && previous.key.0 % 2 == 1
        {
            PolicyKey(previous.key.0.checked_add(1).ok_or(DENIED)?)
        } else {
            previous.key
        };
        Checkpoint {
            binding: grant.binding,
            policy_version: previous.policy_version,
            state: previous.state,
            last_issued,
            has_been_active: previous.has_been_active,
            wipe_delivered: grant.delivered_generation.is_some(),
        }
    };
    let result = engine::plan(Some(checkpoint), Some(live), Event::Provision(request))
        .map_err(|_| DENIED)?;
    let policy = Some(i64::from(previous.key.0));
    let (operation, key, response) = match result.outcome {
        Outcome::PolicyOffer(key) if disposition == Disposition::Allow => (
            "offer",
            policy,
            encode(wire::Response::PolicyOffer(key, grant.policy.provision))?,
        ),
        Outcome::Provisioned(key) if disposition == Disposition::Allow => (
            "ack_policy",
            policy,
            encode(wire::Response::Provisioned(key))?,
        ),
        Outcome::Denied if negative_ack && result.next.state == Blocked => {
            ("block_policy", policy, Publication::Denied)
        }
        Outcome::RemoteWipe if previous.state == WipePending => {
            ("deliver_wipe", None, encode(wire::Response::RemoteWipe)?)
        }
        Outcome::WipeAcked => ("ack_wipe", None, encode(wire::Response::WipeAcked)?),
        _ => return Err(DENIED),
    };
    let retry = previous.state == ProvisionPending && result.next.state == ProvisionPending;
    let generation = previous
        .generation
        .checked_add(i64::from(!retry))
        .ok_or(DENIED)?;
    let next = Saved {
        generation,
        key: result.next.last_issued,
        state: result.next.state,
        policy_version: result.next.policy_version,
        has_been_active: result.next.has_been_active,
        delivery: if result.next.wipe_delivered {
            Some(generation)
        } else {
            previous.delivery
        },
    };
    Ok(Transition {
        operation,
        key,
        next,
        response,
    })
}

async fn transition(
    tx: &mut MailboxTx<ReadWrite>,
    host: &AccountHost,
    source: &dyn Enrollments,
    enrollment: Enrollment<'_>,
    header: Option<PolicyKey>,
    request: wire::Request,
) -> Result<(Saved, Publication)> {
    let auth = &host.session.evidence;
    let device = enrollment.device_row;
    if !auth
        .bind_eas_device(tx, host.account.tenant, device)
        .await
        .map_err(|_| UNAVAILABLE)?
    {
        return Err(DENIED);
    }
    let previous = snapshot(host, enrollment, Some(tx)).await?;
    let step = plan(enrollment, previous, header, request)?;
    let binding = enrollment.binding;
    let rows = tx
        .query(
            "SELECT tenant_id, user_id, mailbox_id, device_id, grant_generation
           FROM public.eas_partnership_apply_bound($1,$2,$3,$4,$5,$6,$7,
                 $8::text::numeric,$9::text::numeric,$10::text::numeric)",
            &[
                (&host.principal.mailbox().get(), Type::INT8),
                (&device, Type::INT8),
                (&step.operation, Type::TEXT),
                (&previous.generation, Type::INT8),
                (&step.key, Type::INT8),
                (&binding.company_id, Type::INT8),
                (&binding.device_id, Type::TEXT),
                (&binding.enrollment_generation.0.to_string(), Type::TEXT),
                (&binding.revocation_generation.0.to_string(), Type::TEXT),
                (&step.next.policy_version.to_string(), Type::TEXT),
            ],
        )
        .await
        .map_err(|_| UNAVAILABLE)?;
    let [row] = rows.as_slice() else {
        return Err(UNAVAILABLE);
    };
    for (index, expected) in [
        host.account.tenant,
        host.principal.actor().get(),
        host.principal.mailbox().get(),
        device,
        step.next.generation,
    ]
    .into_iter()
    .enumerate()
    {
        if row.try_get::<_, i64>(index).map_err(|_| UNAVAILABLE)? != expected {
            return Err(UNAVAILABLE);
        }
    }
    // The reducer holds the owner, mailbox, device and partnership locks.
    // Fence refresh rotation too, then re-read live grants after lock waits.
    let tokens = tx
        .query(
            "SELECT 1 FROM public.oauth_tokens t
          WHERE t.user_id = $1 AND t.family_id = $2::text::uuid AND t.token_type = 'refresh'
            AND t.rotated_at IS NULL AND t.revoked_at IS NULL AND t.expires_at > clock_timestamp()
            AND left(encode(sha256(t.token_hash),'hex'),32) = $3 FOR SHARE OF t",
            &[
                (&auth.user_id(), Type::INT8),
                (&auth.token_family(), Type::TEXT),
                (&auth.token_id(), Type::TEXT),
            ],
        )
        .await
        .map_err(|_| UNAVAILABLE)?;
    if tokens.len() != 1 || snapshot(host, enrollment, Some(tx)).await? != step.next {
        return Err(DENIED);
    }
    enrollment.recheck(source, auth.device_id(), &step.response)?;
    Ok((step.next, step.response))
}

/// The stock Qualification path never calls this command. Only a separate,
/// trusted enrollment authority can supply the missing per-device evidence.
#[cfg_attr(
    not(feature = "route-tests"),
    expect(
        dead_code,
        reason = "Provision remains unmounted pending trusted enrollment"
    )
)]
pub async fn provision(
    factory: &TxFactory,
    gate: &dyn HttpPolicyGate,
    ctx: &RequestContext,
    source: &dyn Enrollments,
    mut request: Request<Body>,
) -> Result<Reply> {
    if ctx.identity.proto != "https" || bearer(request.headers()).is_none() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    request.headers_mut().remove(header::COOKIE);
    bound_request(&request)?;
    let admission = gate
        .admit_http(&mut request, ctx, ProtocolSurface::Http, true)
        .await
        .map_err(|_| StatusCode::UNAUTHORIZED)?
        .ok_or(StatusCode::UNAUTHORIZED)?;
    if admission.device_id().trim().is_empty() {
        return Err(DENIED);
    }
    let backend = ProductionExchangeBackend::new(factory, None).map_err(|_| UNAVAILABLE)?;
    let grant = tokio::time::timeout(
        setjoin_authz::precheck_timeout(),
        backend.resolve(Endpoint::Eas, admission.actor(), &admission, ctx),
    )
    .await
    .map_err(|_| UNAVAILABLE)?
    .ok_or(StatusCode::UNAUTHORIZED)?;
    let host = &grant.host;
    let principal = host.mailbox().ok_or(DENIED)?;
    principal.require_owner().map_err(|_| DENIED)?;
    let cap = principal.require_mutate().map_err(|_| DENIED)?;
    let owner = Owner {
        tenant_id: host.account.tenant,
        user_id: principal.actor().get(),
        mailbox_id: principal.mailbox().get(),
    };
    let enrollment = source.current(owner, admission.device_id()).ok_or(DENIED)?;
    if enrollment.binding.owner != owner
        || enrollment.device_row <= 0
        || enrollment.grant_generation < 0
    {
        return Err(DENIED);
    }
    let header = provision_headers(&request, enrollment, admission.email())?;
    let bytes = body(&mut request).await?;
    let action = wire::Request::decode(&bytes).map_err(|_| BAD)?;
    let envelope = CommandEnvelope {
        operation: OperationId(response::random_operation().ok_or(UNAVAILABLE)?),
        authority: host.account.key,
        binding: setjoin_pg::accepted_contract(),
        payload_digest: Digest(
            digest::digest(&digest::SHA256, &bytes)
                .as_ref()
                .try_into()
                .map_err(|_| UNAVAILABLE)?,
        ),
        command: (),
    };
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(30))
        .ok_or(UNAVAILABLE)?;
    let outcome = host
        .session
        .factory
        .run_mailbox_write(&cap, &envelope, deadline, async |tx| {
            transition(tx, host, source, enrollment, header, action).await
        })
        .await;
    let (next, publication) = match outcome {
        CommandOutcome::Committed(result) => result,
        CommandOutcome::RolledBack(Rejection::Body(status)) => return Err(status),
        CommandOutcome::RolledBack(Rejection::Statement(error))
            if error.sqlstate.as_deref() == Some("42501") =>
        {
            return Err(DENIED)
        }
        CommandOutcome::RolledBack(_) | CommandOutcome::Unknown { .. } => return Err(UNAVAILABLE),
    };
    if snapshot(host, enrollment, None).await? != next {
        return Err(DENIED);
    }
    enrollment.recheck(source, admission.device_id(), &publication)?;
    match publication {
        Publication::Denied => Err(DENIED),
        Publication::Wbxml(wbxml) => Ok(Reply {
            wbxml,
            grant_generation: next.generation,
        }),
    }
}

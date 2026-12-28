//! One V034 request per call. The host selects the reducer, bounds the complete
//! body and resolves fresh session evidence before dispatch. No routes are mounted.
//! Only direct users may submit query-free POSTs. A 401 includes an auth challenge.
//! Phase2 enters CompanyTx and rechecks membership in the reducer transaction.
#![forbid(unsafe_code)]

use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use hyper::{header, Method, Request, Response, StatusCode};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    erp_contracts::CompanyTxScope,
    ids::{Digest, OperationId},
    json::{parse_json, Object},
    rfc3339::parse_strict,
};
use setjoin_edge_contract::erp_api_contract::{self as api, ReducerRequest};
use setjoin_http_wire::{input::time::rfc3339, json_text_line, response};
use setjoin_pg::{
    accepted_contract,
    erp_v034_phase2::{ConsolidationTotals, Phase2},
    AppPool, CommandOutcome, Rejection, StatementFailure, VerifiedUser,
};
use sha2::{Digest as _, Sha256};

use crate::{
    erp_company_context_adapter::{
        AuthenticatedSession, Denial, ErpCompanyContextAdapter, LiveSession,
    },
    problem::Problem,
    Body, RequestContext,
};

pub const MAX_BODY_BYTES: usize = 64 * 1024;

#[derive(Default)]
pub struct ErpV034Http {
    pub context: ErpCompanyContextAdapter,
}

/// Server-side inputs for this attempt. Writes require a server-assigned
/// operation ID. A totals read needs no operation ID or command envelope.
pub struct Call<'a> {
    pub reducer: &'a str,
    pub authenticated: Option<AuthenticatedSession>,
    pub live: Option<LiveSession>,
    pub now_utc_ms: i64,
    pub operation: Option<OperationId>,
    pub deadline: Instant,
}

#[derive(Debug, PartialEq, Eq)]
enum Error {
    Denied(Denial),
    Method,
    MediaType,
    TooLarge,
    Invalid,
    Conflict,
    Unavailable,
    Unknown,
    Internal,
}

impl Error {
    fn problem(&self) -> Problem {
        match self {
            Self::Denied(denial) => denial.problem(),
            Self::Method => Problem::new(405, "method not allowed"),
            Self::MediaType => Problem::new(415, "unsupported media type"),
            Self::TooLarge => Problem::new(413, "request too large"),
            Self::Invalid => Problem::new(400, "invalid request"),
            Self::Conflict => Problem::new(409, "conflict"),
            Self::Unavailable => Problem::new(503, "service unavailable"),
            Self::Unknown => Problem::new(503, "commit outcome unknown").retryable(false),
            Self::Internal => Problem::new(500, "request failed"),
        }
    }
}

fn render(result: Result<String, Error>, ctx: &RequestContext, id: &str) -> Response<Body> {
    let scheme = ctx.identity.proto;
    match result {
        Ok(body) => response::json_response(json_text_line(body), StatusCode::OK, scheme, id),
        Err(error) => {
            let mut reply = response::render_problem(&error.problem(), None, scheme, id);
            if error == Error::Method {
                reply
                    .headers_mut()
                    .insert(header::ALLOW, header::HeaderValue::from_static("POST"));
            } else if reply.status() == StatusCode::UNAUTHORIZED {
                reply.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    header::HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
                );
            }
            reply
        }
    }
}

fn check_entity(request: &Request<Bytes>) -> Result<(), Error> {
    if request.method() != Method::POST {
        return Err(Error::Method);
    }
    if request.uri().query().is_some() {
        return Err(Error::Invalid);
    }
    if request.body().len() > MAX_BODY_BYTES {
        return Err(Error::TooLarge);
    }
    let headers = request.headers();
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    if let Some(length) = lengths.next() {
        let length = length.to_str().map_err(|_| Error::Invalid)?;
        if lengths.next().is_some()
            || headers.contains_key(header::TRANSFER_ENCODING)
            || !length.bytes().all(|b| b.is_ascii_digit())
            || length.parse::<usize>().ok() != Some(request.body().len())
        {
            return Err(Error::Invalid);
        }
    }
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let media = types
        .next()
        .and_then(|v| v.to_str().ok())
        .ok_or(Error::MediaType)?;
    let mut parts = media.split(';').map(str::trim);
    if types.next().is_some()
        || headers.contains_key(header::CONTENT_ENCODING)
        || !parts
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("application/json"))
        || parts.next().is_some_and(|v| {
            !v.eq_ignore_ascii_case("charset=utf-8") && !v.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        || parts.next().is_some()
    {
        return Err(Error::MediaType);
    }
    Ok(())
}

// Decode only the selected contract. Object rejects positional arrays, and
// parse_json checks the complete document, including duplicate keys.
macro_rules! requests {
    ($($variant:ident($dto:ident)),+ $(,)?) => {
        #[derive(Debug, PartialEq, Eq)]
        enum Operation {
            $($variant(api::$dto)),+
        }

        fn decode(name: &str, body: &[u8], scope: CompanyTxScope) -> Result<Operation, Error> {
            $(
                if name == api::$dto::CONTRACT.reducer {
                    let Object(dto) = parse_json::<Object<api::$dto>>(body).map_err(|_| Error::Invalid)?;
                    if dto.tenant_id != scope.tenant_id.get() || dto.company_id != scope.company_id.get() {
                        return Err(Error::Denied(Denial::Forbidden));
                    }
                    return Ok(Operation::$variant(dto));
                }
            )+
            Err(Error::Denied(Denial::Disabled))
        }
    };
}

requests! {
    MigrationBatchCreate(MigrationBatchCreateRequest),
    MigrationMappingAdd(MigrationMappingAddRequest),
    MigrationBatchTransition(MigrationBatchTransitionRequest),
    ConsolidationGroupCreate(ConsolidationGroupCreateRequest),
    IntercompanyEliminationPost(IntercompanyEliminationPostRequest),
    GroupConsolidationTotals(GroupConsolidationTotalsRequest),
    FixedAssetRegister(FixedAssetRegisterRequest),
    FixedAssetDepreciate(FixedAssetDepreciateRequest),
    PayrollRunPrepare(PayrollRunPrepareRequest),
    PayrollRunApprove(PayrollRunApproveRequest),
    HelpdeskTicketCreate(HelpdeskTicketCreateRequest),
    HelpdeskTicketTransition(HelpdeskTicketTransitionRequest),
    CustomFieldDefine(CustomFieldDefineRequest),
}

// AuthorityKey does not retain the agent grant. Filter before projecting it.
fn direct_user<T>(user: Option<&T>, agent_grant_id: impl FnOnce(&T) -> Option<&str>) -> Option<&T> {
    user.filter(|u| agent_grant_id(u).is_none())
}

impl ErpV034Http {
    fn prepare(
        &self,
        request: &Request<Bytes>,
        call: &Call<'_>,
        authority: Option<AuthorityKey>,
    ) -> Result<(CompanyTxScope, Operation), Error> {
        let scope = self
            .context
            .admit(
                request.headers(),
                call.authenticated,
                call.live,
                call.now_utc_ms,
            )
            .map_err(Error::Denied)?;
        let live = call.live.ok_or(Error::Denied(Denial::InvalidSession))?;
        if authority
            != Some(AuthorityKey {
                actor: scope.actor,
                scope: ResourceScope::User(scope.actor),
                generation: live.generation,
            })
        {
            return Err(Error::Denied(Denial::InvalidSession));
        }
        check_entity(request)?;
        let operation = decode(call.reducer, request.body(), scope)?;
        Ok((scope, operation))
    }

    pub async fn handle(
        &self,
        request: &Request<Bytes>,
        call: &Call<'_>,
        pool: &AppPool,
        user: Option<&VerifiedUser>,
        ctx: &RequestContext,
        request_id: &str,
    ) -> Response<Body> {
        let result = async {
            let user = direct_user(user, VerifiedUser::agent_grant_id);
            let (scope, operation) =
                self.prepare(request, call, user.map(VerifiedUser::authority))?;
            let user = user.ok_or(Error::Denied(Denial::InvalidSession))?;
            let db = Phase2::new(pool, user, scope.tenant_id.get(), scope.company_id.get());
            operation
                .execute(db, call, user.authority(), request.body())
                .await
        }
        .await;
        render(result, ctx, request_id)
    }
}

fn envelope(
    call: &Call<'_>,
    authority: AuthorityKey,
    body: &[u8],
) -> Result<CommandEnvelope<()>, Error> {
    let operation = call
        .operation
        .filter(|id| id.0 != [0; 16])
        .ok_or(Error::Internal)?;
    let mut digest = Sha256::new();
    digest.update(call.reducer.as_bytes());
    digest.update([0]);
    digest.update(body);
    Ok(CommandEnvelope {
        operation,
        authority,
        binding: accepted_contract(),
        payload_digest: Digest(digest.finalize().into()),
        command: (),
    })
}

fn database_error(sqlstate: Option<&str>) -> Error {
    match sqlstate {
        Some("42501") => Error::Denied(Denial::Forbidden),
        Some("23505") => Error::Conflict,
        Some("23514" | "22001" | "22003" | "22007" | "22008" | "22021") => Error::Invalid,
        _ => Error::Internal,
    }
}

fn committed<T>(outcome: CommandOutcome<T, StatementFailure>) -> Result<T, Error> {
    match outcome {
        CommandOutcome::Committed(value) => Ok(value),
        CommandOutcome::Unknown { .. } => Err(Error::Unknown),
        CommandOutcome::RolledBack(reason) => Err(match reason {
            Rejection::Statement(failure) | Rejection::Body(failure) => {
                database_error(failure.sqlstate.as_deref())
            }
            Rejection::CommitRefused(code) => database_error(Some(&code)),
            Rejection::Unavailable | Rejection::Authority(_) => Error::Unavailable,
        }),
    }
}

fn encode<R: ReducerRequest>(_: &R, result: R::Response) -> Result<String, Error> {
    serde_json::to_string(&result).map_err(|_| Error::Internal)
}

fn totals(row: Option<ConsolidationTotals>) -> Vec<api::ConsolidationTotal> {
    row.into_iter()
        .map(|row| api::ConsolidationTotal {
            currency_code: row.currency_code,
            debit_minor: row.debit_minor.to_string(),
            credit_minor: row.credit_minor.to_string(),
        })
        .collect()
}

fn calendar_date(text: &str) -> bool {
    text.len() == 10 && parse_strict(&format!("{text}T00:00:00Z")).is_some_and(|p| p.year > 0)
}

fn due_at(text: &str) -> Result<SystemTime, Error> {
    // Match PostgreSQL microsecond precision, including before the epoch.
    let instant = rfc3339(text).ok_or(Error::Invalid)?;
    let micros =
        i64::try_from(instant.as_nanosecond().div_euclid(1000)).map_err(|_| Error::Invalid)?;
    let delta = Duration::from_micros(micros.unsigned_abs());
    if micros < 0 {
        SystemTime::UNIX_EPOCH.checked_sub(delta)
    } else {
        SystemTime::UNIX_EPOCH.checked_add(delta)
    }
    .ok_or(Error::Invalid)
}

impl Operation {
    async fn execute(
        self,
        db: Phase2<'_>,
        call: &Call<'_>,
        authority: AuthorityKey,
        body: &[u8],
    ) -> Result<String, Error> {
        // Construct a command only for writes. The read completes its own
        // read-only transaction before exposing any totals.
        let write = || envelope(call, authority, body).map(|env| db.command(env, call.deadline));
        match self {
            Self::MigrationBatchCreate(r) => {
                let id = committed(write()?.erp_migration_batch_create(&r.source_ref).await)?;
                encode(&r, api::Id(id))
            }
            Self::MigrationMappingAdd(r) => {
                let id = committed(
                    write()?
                        .erp_migration_mapping_add(
                            r.batch_id,
                            &r.entity_kind,
                            &r.legacy_id,
                            r.target_id,
                        )
                        .await,
                )?;
                encode(&r, api::Id(id))
            }
            Self::MigrationBatchTransition(r) => {
                committed(
                    write()?
                        .erp_migration_batch_transition(r.batch_id, &r.state)
                        .await,
                )?;
                encode(&r, ())
            }
            Self::ConsolidationGroupCreate(r) => {
                let id = committed(
                    write()?
                        .erp_consolidation_group_create(&r.group_code, &r.currency_code)
                        .await,
                )?;
                encode(&r, api::Id(id))
            }
            Self::IntercompanyEliminationPost(r) => {
                let id = committed(
                    write()?
                        .erp_intercompany_elimination_post(
                            r.group_id,
                            r.counterparty_company_id,
                            &r.reference_key,
                            r.debit_minor,
                            r.credit_minor,
                        )
                        .await,
                )?;
                encode(&r, api::Id(id))
            }
            Self::GroupConsolidationTotals(r) => {
                let row = db
                    .erp_group_consolidation_totals(r.group_id)
                    .await
                    .map_err(|failure| database_error(failure.sqlstate.as_deref()))?;
                encode(&r, totals(row))
            }
            Self::FixedAssetRegister(r) => {
                let id = committed(
                    write()?
                        .erp_fixed_asset_register(
                            &r.asset_code,
                            r.acquisition_cost_minor,
                            r.salvage_value_minor,
                            r.useful_life_months,
                            &r.depreciation_method,
                        )
                        .await,
                )?;
                encode(&r, api::Id(id))
            }
            Self::FixedAssetDepreciate(r) => {
                let amount = committed(
                    write()?
                        .erp_fixed_asset_depreciate(r.asset_id, r.month)
                        .await,
                )?;
                encode(&r, amount)
            }
            Self::PayrollRunPrepare(r) => {
                if !calendar_date(&r.period_start) || !calendar_date(&r.period_end) {
                    return Err(Error::Invalid);
                }
                let id = committed(
                    write()?
                        .erp_payroll_run_prepare(
                            &r.period_start,
                            &r.period_end,
                            r.gross_minor,
                            r.social_minor,
                            r.tax_minor,
                            r.net_minor,
                        )
                        .await,
                )?;
                encode(&r, api::Id(id))
            }
            Self::PayrollRunApprove(r) => {
                committed(write()?.erp_payroll_run_approve(r.run_id).await)?;
                encode(&r, ())
            }
            Self::HelpdeskTicketCreate(r) => {
                let due = due_at(&r.due_at)?;
                let id = committed(
                    write()?
                        .erp_helpdesk_ticket_create(
                            &r.subject,
                            &r.priority,
                            due,
                            r.assignee_user_id,
                        )
                        .await,
                )?;
                encode(&r, api::Id(id))
            }
            Self::HelpdeskTicketTransition(r) => {
                committed(
                    write()?
                        .erp_helpdesk_ticket_transition(r.ticket_id, &r.state)
                        .await,
                )?;
                encode(&r, ())
            }
            Self::CustomFieldDefine(r) => {
                let id = committed(
                    write()?
                        .erp_custom_field_define(&r.entity_kind, &r.field_key, &r.field_type)
                        .await,
                )?;
                encode(&r, api::Id(id))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::response_projection::{assert_problem, context, failure, REQUEST_ID};
    use http_body_util::BodyExt;
    use hyper::header::HeaderValue;
    use serde_json::{json, Value};
    use setjoin_contracts::ids::{ActorId, Generation};
    use setjoin_edge_contract::erp_sidecar_gate::{CompanyScope, ErpSession};
    use std::collections::BTreeSet;

    const ON: ErpV034Http = ErpV034Http {
        context: ErpCompanyContextAdapter { erp_enabled: true },
    };
    const AUTH: AuthenticatedSession = AuthenticatedSession {
        session: ErpSession {
            scope: CompanyScope {
                tenant_id: 11,
                company_id: 22,
                subject_id: 33,
            },
            guest: false,
            issued_at_utc_ms: 100,
            expires_at_utc_ms: 200,
        },
        generation: Generation(7),
    };
    const CREATE: &str = "erp_migration_batch_create";
    const BATCH: &str = r#"{"tenantId":"11","companyId":"22","sourceRef":"import"}"#;

    fn scope() -> CompanyTxScope {
        CompanyTxScope::new(11, 22, 33).unwrap()
    }

    fn authority() -> AuthorityKey {
        AuthorityKey {
            actor: scope().actor,
            scope: ResourceScope::User(scope().actor),
            generation: AUTH.generation,
        }
    }

    fn live() -> LiveSession {
        LiveSession {
            scope: scope(),
            generation: AUTH.generation,
            revoked: false,
        }
    }

    fn call(reducer: &str) -> Call<'_> {
        Call {
            reducer,
            authenticated: Some(AUTH),
            live: Some(live()),
            now_utc_ms: 100,
            operation: Some(OperationId([34; 16])),
            deadline: Instant::now() + Duration::from_secs(10),
        }
    }

    fn request(body: impl Into<Bytes>) -> Request<Bytes> {
        Request::builder()
            .method(Method::POST)
            .header("x-tenant-id", "11")
            .header("x-company-id", "22")
            .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
            .body(body.into())
            .unwrap()
    }

    #[test]
    fn all_and_only_v034_contracts_accept_their_named_fields_and_require_scope() {
        let mut seen = BTreeSet::new();
        macro_rules! check {
            ($name:literal, $variant:ident, $fields:tt) => {{
                assert!(seen.insert($name));
                let mut wire = json!($fields);
                wire["tenantId"] = json!("11");
                wire["companyId"] = json!("22");
                let attempt = call($name);
                let prepare = |value: &Value| {
                    ON.prepare(&request(value.to_string()), &attempt, Some(authority()))
                };
                let (bound, op) = prepare(&wire).unwrap();
                assert_eq!(bound, scope());
                let Operation::$variant(dto) = op else {
                    panic!("wrong mapping for {}", $name)
                };
                assert_eq!(serde_json::to_value(dto).unwrap(), wire);
                for field in ["tenantId", "companyId"] {
                    let mut other = wire.clone();
                    other[field] = json!("99");
                    assert_eq!(prepare(&other), Err(Error::Denied(Denial::Forbidden)));
                }
                wire["actorId"] = json!("33");
                assert_eq!(prepare(&wire), Err(Error::Invalid));
            }};
        }
        check!("erp_migration_batch_create", MigrationBatchCreate, {"sourceRef":"import"});
        check!("erp_migration_mapping_add", MigrationMappingAdd, {
            "batchId":"9007199254740993", "entityKind":"party", "legacyId":"0004",
            "targetId":"9223372036854775807"
        });
        check!("erp_migration_batch_transition", MigrationBatchTransition, {"batchId":"4", "state":"frozen"});
        check!("erp_consolidation_group_create", ConsolidationGroupCreate, {"groupCode":"G", "currencyCode":"CNY"});
        check!("erp_intercompany_elimination_post", IntercompanyEliminationPost, {
            "groupId":"8", "counterpartyCompanyId":"23", "referenceKey":"A", "debitMinor":30, "creditMinor":30
        });
        check!("erp_group_consolidation_totals", GroupConsolidationTotals, {"groupId":"8"});
        check!("erp_fixed_asset_register", FixedAssetRegister, {
            "assetCode":"M", "acquisitionCostMinor":1001, "salvageValueMinor":100,
            "usefulLifeMonths":3, "depreciationMethod":"straight_line"
        });
        check!("erp_fixed_asset_depreciate", FixedAssetDepreciate, {"assetId":"9", "month":1});
        check!("erp_payroll_run_prepare", PayrollRunPrepare, {
            "periodStart":"2026-01-01", "periodEnd":"2026-01-31",
            "grossMinor":100, "socialMinor":10, "taxMinor":5, "netMinor":85
        });
        check!("erp_payroll_run_approve", PayrollRunApprove, {"runId":"10"});
        check!("erp_helpdesk_ticket_create", HelpdeskTicketCreate, {
            "subject":"Login", "priority":"high", "dueAt":"2026-01-01T00:00:00Z", "assigneeUserId":"41"
        });
        check!("erp_helpdesk_ticket_transition", HelpdeskTicketTransition, {"ticketId":"12", "state":"in_progress"});
        check!("erp_custom_field_define", CustomFieldDefine, {
            "entityKind":"party", "fieldKey":"region", "fieldType":"text"
        });

        let mut expected = BTreeSet::new();
        for contract in api::ERP_API_CONTRACTS {
            if contract.migration == 34 {
                assert!(!contract.default_enabled);
                assert!(expected.insert(contract.reducer));
            } else {
                assert_eq!(
                    decode(contract.reducer, BATCH.as_bytes(), scope()),
                    Err(Error::Denied(Denial::Disabled))
                );
            }
        }
        assert_eq!(seen.len(), 13);
        assert_eq!(seen, expected);
        for name in [
            "",
            "ERP_MIGRATION_BATCH_CREATE",
            "erp_migration_batch_create ",
        ] {
            assert_eq!(
                decode(name, BATCH.as_bytes(), scope()),
                Err(Error::Denied(Denial::Disabled))
            );
        }
    }

    #[test]
    fn off_and_revoked_sessions_fail_before_body_processing_for_reads_and_writes() {
        for name in [CREATE, "erp_group_consolidation_totals"] {
            let off = ErpV034Http::default();
            let bad = Request::new(Bytes::new());
            assert_eq!(
                off.prepare(&bad, &call(name), None),
                Err(Error::Denied(Denial::Disabled))
            );
            assert_eq!(
                off.prepare(&request(BATCH), &call(name), Some(authority())),
                Err(Error::Denied(Denial::Disabled))
            );
            let mut guest = AUTH;
            guest.session.guest = true;
            for attempt in [
                Call {
                    authenticated: None,
                    ..call(name)
                },
                Call {
                    authenticated: Some(guest),
                    ..call(name)
                },
                Call {
                    live: None,
                    ..call(name)
                },
                Call {
                    live: Some(LiveSession {
                        revoked: true,
                        ..live()
                    }),
                    ..call(name)
                },
                Call {
                    live: Some(LiveSession {
                        generation: Generation(8),
                        ..live()
                    }),
                    ..call(name)
                },
                Call {
                    now_utc_ms: 99,
                    ..call(name)
                },
                Call {
                    now_utc_ms: 200,
                    ..call(name)
                },
            ] {
                assert_eq!(
                    ON.prepare(&bad, &attempt, Some(authority())),
                    Err(Error::Denied(Denial::InvalidSession))
                );
            }
        }
    }

    #[test]
    fn agent_grants_deny_even_matching_authority_for_reads_and_writes() {
        for (name, body) in [
            (CREATE, BATCH),
            (
                "erp_group_consolidation_totals",
                r#"{"tenantId":"11","companyId":"22","groupId":"8"}"#,
            ),
        ] {
            let req = request(body);
            let attempt = call(name);
            let prepare = |grant: Option<&str>| {
                let principal = (authority(), grant);
                let user = direct_user(Some(&principal), |u| u.1);
                ON.prepare(&req, &attempt, user.map(|u| u.0))
            };
            assert!(prepare(None).is_ok());
            for grant in ["grant-1", ""] {
                let error = prepare(Some(grant)).unwrap_err();
                assert_eq!(error, Error::Denied(Denial::InvalidSession));
                let reply = render(Err(error), &context(), REQUEST_ID);
                assert_eq!(reply.status(), StatusCode::UNAUTHORIZED);
                assert_eq!(
                    reply.headers()[header::WWW_AUTHENTICATE],
                    "Negotiate, Bearer realm=\"mailserver\""
                );
            }
        }
    }

    #[test]
    fn verified_user_must_match_actor_scope_and_live_generation() {
        let other = ActorId::new(34).unwrap();
        for current in [
            None,
            Some(AuthorityKey {
                actor: other,
                scope: ResourceScope::User(other),
                ..authority()
            }),
            Some(AuthorityKey {
                scope: ResourceScope::User(other),
                ..authority()
            }),
            Some(AuthorityKey {
                generation: Generation(6),
                ..authority()
            }),
        ] {
            assert_eq!(
                ON.prepare(&request(BATCH), &call(CREATE), current),
                Err(Error::Denied(Denial::InvalidSession))
            );
        }
        let mut req = request(BATCH);
        req.headers_mut()
            .insert("x-actor-id", HeaderValue::from_static("34"));
        assert_eq!(
            ON.prepare(&req, &call(CREATE), Some(authority()))
                .unwrap()
                .0,
            scope()
        );
        req.headers_mut()
            .insert("x-company-id", HeaderValue::from_static("23"));
        assert_eq!(
            ON.prepare(&req, &call(CREATE), Some(authority())),
            Err(Error::Denied(Denial::Forbidden))
        );
        req.headers_mut()
            .append("x-company-id", HeaderValue::from_static("22"));
        assert_eq!(
            ON.prepare(&req, &call(CREATE), Some(authority())),
            Err(Error::Denied(Denial::InvalidHeaders))
        );
    }

    #[test]
    fn a_single_complete_object_with_canonical_ids_is_required() {
        for body in [
            r#"["11","22","import"]"#,
            r#"{"tenantId":"11","companyId":"22","sourceRef":"a","sourceRef":"b"}"#,
            r#"{"tenantId":"11","companyId":"22","sourceRef":"a"} {}"#,
            r#"{"tenantId":"11","companyId":"22","sourceRef":"a","erpEnabled":true}"#,
            r#"{"tenantId":"11","companyId":"22","sourceRef":"a","generation":7}"#,
            r#"{"tenantId":"11","companyId":"22"}"#,
            r#"{"tenantId":11,"companyId":"22","sourceRef":"a"}"#,
            r#"{"tenantId":"11","companyId":"022","sourceRef":"a"}"#,
        ] {
            assert_eq!(
                decode(CREATE, body.as_bytes(), scope()),
                Err(Error::Invalid)
            );
        }
        for id in [
            json!("0"),
            json!("-1"),
            json!("9223372036854775808"),
            json!(3),
        ] {
            let body = json!({"tenantId":"11","companyId":"22","runId":id});
            assert_eq!(
                decode(
                    "erp_payroll_run_approve",
                    body.to_string().as_bytes(),
                    scope()
                ),
                Err(Error::Invalid)
            );
        }
    }

    #[test]
    fn accepts_only_bounded_json_posts() {
        let mut req = request(BATCH);
        *req.method_mut() = Method::GET;
        assert_eq!(check_entity(&req), Err(Error::Method));
        let reply = render(Err(Error::Method), &context(), REQUEST_ID);
        assert_eq!(reply.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(reply.headers()[header::ALLOW], "POST");
        for uri in ["/?", "/?companyId=22"] {
            let mut req = request(BATCH);
            *req.uri_mut() = uri.parse().unwrap();
            let error = check_entity(&req).unwrap_err();
            assert_eq!(error, Error::Invalid);
            let reply = render(Err(error), &context(), REQUEST_ID);
            assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
            assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
        }
        let mut req = request(vec![b' '; MAX_BODY_BYTES]);
        assert_eq!(check_entity(&req), Ok(()));
        *req.body_mut() = Bytes::from(vec![b' '; MAX_BODY_BYTES + 1]);
        assert_eq!(check_entity(&req), Err(Error::TooLarge));
        for (header, value) in [
            (header::CONTENT_TYPE, "application/json"),
            (header::CONTENT_ENCODING, "gzip"),
        ] {
            let mut req = request(BATCH);
            req.headers_mut()
                .append(header, HeaderValue::from_static(value));
            assert_eq!(check_entity(&req), Err(Error::MediaType));
        }
        let mut req = request(BATCH);
        req.headers_mut().remove(header::CONTENT_TYPE);
        assert_eq!(check_entity(&req), Err(Error::MediaType));
        req.headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        assert_eq!(check_entity(&req), Err(Error::MediaType));
    }

    #[test]
    fn declared_length_must_unambiguously_match_the_complete_body() {
        let mut req = request(BATCH);
        let length = HeaderValue::from(BATCH.len() as u64);
        req.headers_mut()
            .insert(header::CONTENT_LENGTH, length.clone());
        assert_eq!(check_entity(&req), Ok(()));
        req.headers_mut()
            .append(header::CONTENT_LENGTH, length.clone());
        assert_eq!(check_entity(&req), Err(Error::Invalid));
        req.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        assert_eq!(check_entity(&req), Err(Error::Invalid));
        req.headers_mut().insert(header::CONTENT_LENGTH, length);
        req.headers_mut().insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert_eq!(check_entity(&req), Err(Error::Invalid));
    }

    #[test]
    fn writes_bind_the_server_operation_authority_reducer_and_payload() {
        let mut attempt = call(CREATE);
        let make = |c: &Call<'_>| envelope(c, authority(), BATCH.as_bytes());
        let env = make(&attempt).unwrap();
        assert_eq!(Some(env.operation), attempt.operation);
        assert!(env.validate(authority(), accepted_contract()).is_ok());
        assert_ne!(
            env.payload_digest,
            envelope(&attempt, authority(), b"{}")
                .unwrap()
                .payload_digest
        );
        assert_ne!(
            env.payload_digest,
            make(&call("erp_migration_mapping_add"))
                .unwrap()
                .payload_digest
        );
        for invalid in [None, Some(OperationId([0; 16]))] {
            attempt.operation = invalid;
            assert_eq!(make(&attempt), Err(Error::Internal));
        }
    }

    #[test]
    fn payroll_dates_and_ticket_instants_are_strict_and_offset_aware() {
        assert!(calendar_date("2024-02-29"));
        for invalid in [
            "2026-02-29",
            "2026-1-01",
            "0000-01-01",
            "today",
            "infinity",
            "2026-01-01T00:00:00Z",
        ] {
            assert!(!calendar_date(invalid));
        }
        assert_eq!(
            due_at("1970-01-01T05:30:00+05:30"),
            Ok(SystemTime::UNIX_EPOCH)
        );
        assert_eq!(
            due_at("1969-12-31T23:59:59.999999999Z"),
            Ok(SystemTime::UNIX_EPOCH - Duration::from_micros(1))
        );
        assert_eq!(
            due_at("1970-01-01T00:00:00.123456789Z"),
            Ok(SystemTime::UNIX_EPOCH + Duration::from_micros(123456))
        );
        for invalid in [
            "infinity",
            "2026-02-29T00:00:00Z",
            "2026-01-01T00:00:00",
            "2026-01-01T00:00:00Z[UTC]",
        ] {
            assert_eq!(due_at(invalid), Err(Error::Invalid));
        }
    }

    #[tokio::test]
    async fn successful_responses_distinguish_ids_amounts_void_and_exact_totals() {
        let create = api::MigrationBatchCreateRequest {
            tenant_id: 11,
            company_id: 22,
            source_ref: "import".into(),
        };
        let id = committed(CommandOutcome::Committed(i64::MAX)).unwrap();
        let reply = render(encode(&create, api::Id(id)), &context(), REQUEST_ID);
        assert_eq!(reply.status(), StatusCode::OK);
        assert_eq!(reply.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(reply.headers()["x-request-id"], REQUEST_ID);
        assert_eq!(
            reply.into_body().collect().await.unwrap().to_bytes(),
            "\"9223372036854775807\"\n"
        );
        assert_eq!(encode(&create, api::Id(0)), Err(Error::Internal));
        let amount = api::FixedAssetDepreciateRequest {
            tenant_id: 11,
            company_id: 22,
            asset_id: 9,
            month: 1,
        };
        assert_eq!(encode(&amount, 0).unwrap(), "0");
        let approve = api::PayrollRunApproveRequest {
            tenant_id: 11,
            company_id: 22,
            run_id: 10,
        };
        assert_eq!(encode(&approve, ()).unwrap(), "null");

        let read = api::GroupConsolidationTotalsRequest {
            tenant_id: 11,
            company_id: 22,
            group_id: 8,
        };
        assert_eq!(encode(&read, totals(None)).unwrap(), "[]");
        let row = ConsolidationTotals {
            currency_code: "CNY".into(),
            debit_minor: i128::from(i64::MAX) + 30,
            credit_minor: i128::MAX,
        };
        let result = encode(&read, totals(Some(row))).unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&result).unwrap(),
            json!([{
                "currencyCode":"CNY", "debitMinor":"9223372036854775837",
                "creditMinor":"170141183460469231731687303715884105727"
            }])
        );
    }

    #[tokio::test]
    async fn failed_transactions_never_expose_diagnostics_or_claim_success() {
        for (reason, status, detail) in [
            (Rejection::Statement(failure("42501")), 403, "forbidden"),
            (Rejection::Body(failure("42501")), 403, "forbidden"),
            (
                Rejection::Statement(failure("23514")),
                400,
                "invalid request",
            ),
            (Rejection::CommitRefused("23505".into()), 409, "conflict"),
            (Rejection::Body(failure("XX000")), 500, "request failed"),
            (Rejection::Unavailable, 503, "service unavailable"),
        ] {
            let result = committed::<String>(CommandOutcome::RolledBack(reason));
            let reply = render(result, &context(), REQUEST_ID);
            assert_problem(reply, status, detail, "", None, json!({})).await;
        }
        let result = committed::<String>(CommandOutcome::Unknown {
            operation: OperationId([34; 16]),
        });
        assert_problem(
            render(result, &context(), REQUEST_ID),
            503,
            "commit outcome unknown",
            "",
            None,
            json!({"retryable":false}),
        )
        .await;
    }
}

//! Unmounted V033 writes. The host selects the contract, bounds the body while
//! reading it and supplies fresh session evidence for this request. PostgreSQL
//! rechecks tenant opt-in, membership and command permissions inside CompanyTx.
#![forbid(unsafe_code)]

use crate::erp_company_context_adapter::{
    AuthenticatedSession, Denial, ErpCompanyContextAdapter, LiveSession,
};
use crate::{problem::Problem, Body};
use bytes::Bytes;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    erp_contracts::CompanyTxScope,
    ids::{Digest, OperationId},
    rfc3339,
};
use setjoin_edge_contract::erp_api_contract::{
    BankStatementImportRequest, BomEdgeAddRequest, CnEinvoiceIssueRequest, CnSealRecordRequest,
    ExpenseClaimApproveRequest, ExpenseClaimSubmitRequest, Id, JurisdictionPackActivateRequest,
    ReducerContract, ReducerRequest, SubscriptionTransitionRequest, TimesheetLogRequest,
};
use setjoin_http_wire::{
    input::{parse_json, Object},
    response,
};
use setjoin_pg::{
    accepted_contract,
    erp_v033_ops_cn::{self, OpsCnTx},
    AppPool, CommandOutcome, Rejection, StatementFailure, VerifiedUser,
};
use sha2::{Digest as _, Sha256};
use std::time::Instant;

pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Per-request evidence. Leave live state absent if the revocation lookup fails.
#[derive(Default)]
pub struct ErpV033Http {
    pub context: ErpCompanyContextAdapter,
    pub authenticated: Option<AuthenticatedSession>,
    pub live: Option<LiveSession>,
}

pub struct Write<'a> {
    pub pool: &'a AppPool,
    pub principal: &'a VerifiedUser,
    pub deadline: Instant,
}

impl ErpV033Http {
    /// Supply the verified listener scheme, request ID and UTC Unix milliseconds.
    pub async fn handle(
        &self,
        request: &Request<Bytes>,
        contract: ReducerContract,
        now_utc_ms: i64,
        write: Write<'_>,
        scheme: &str,
        request_id: &str,
    ) -> Response<Body> {
        let principal = write.principal;
        let authority = principal
            .agent_grant_id()
            .is_none()
            .then(|| principal.authority());
        let (scope, envelope) = match self.prepare(request, contract, now_utc_ms, authority) {
            Ok(prepared) => prepared,
            Err(error) => return refusal(error.problem(), scheme, request_id),
        };
        let outcome = erp_v033_ops_cn::run(
            write.pool,
            &envelope,
            principal,
            write.deadline,
            scope.tenant_id.get(),
            scope.company_id.get(),
            async |tx| envelope.command.execute(tx).await,
        )
        .await;
        reply(outcome, scheme, request_id)
    }

    fn prepare(
        &self,
        request: &Request<Bytes>,
        contract: ReducerContract,
        now_utc_ms: i64,
        authority: Option<AuthorityKey>,
    ) -> Result<(CompanyTxScope, CommandEnvelope<Command>), Error> {
        let scope = self
            .context
            .admit(request.headers(), self.authenticated, self.live, now_utc_ms)
            .map_err(Error::Context)?;
        let authority = authority
            .filter(|key| {
                key.actor == scope.actor
                    && key.scope == ResourceScope::User(scope.actor)
                    && self
                        .live
                        .is_some_and(|live| live.generation == key.generation)
            })
            .ok_or(Error::Context(Denial::InvalidSession))?;
        if request.method() != Method::POST {
            return Err(Error::Method);
        }
        if request.uri().query().is_some() {
            return Err(Error::Invalid);
        }
        let headers = request.headers();
        let mut types = headers.get_all(header::CONTENT_TYPE).iter();
        if headers.contains_key(header::CONTENT_ENCODING)
            || !types.next().is_some_and(json_type)
            || types.next().is_some()
        {
            return Err(Error::Media);
        }
        let body = request.body();
        if body.len() > MAX_BODY_BYTES {
            return Err(Error::TooLarge);
        }
        if let Some(length) = headers.get(header::CONTENT_LENGTH) {
            if headers.contains_key(header::TRANSFER_ENCODING)
                || headers.get_all(header::CONTENT_LENGTH).iter().count() != 1
                || !length.as_bytes().iter().all(u8::is_ascii_digit)
                || length.to_str().ok().and_then(|s| s.parse::<usize>().ok()) != Some(body.len())
            {
                return Err(Error::Invalid);
            }
        }
        let command = Command::decode(contract, scope, body)?;
        let operation = response::random_operation().ok_or(Error::Unavailable)?;
        let mut hash = Sha256::new();
        hash.update(contract.reducer.as_bytes());
        hash.update([0]);
        hash.update(body);
        let envelope = CommandEnvelope {
            operation: OperationId(operation),
            authority,
            binding: accepted_contract(),
            payload_digest: Digest(hash.finalize().into()),
            command,
        };
        Ok((scope, envelope))
    }
}

fn json_type(value: &HeaderValue) -> bool {
    let Ok(value) = value.to_str() else {
        return false;
    };
    let mut parts = value.split(';').map(str::trim_ascii);
    parts
        .next()
        .is_some_and(|s| s.eq_ignore_ascii_case("application/json"))
        && parts.next().is_none_or(|s| {
            s.eq_ignore_ascii_case("charset=utf-8") || s.eq_ignore_ascii_case("charset=\"utf-8\"")
        })
        && parts.next().is_none()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error {
    Context(Denial),
    Invalid,
    Method,
    Media,
    TooLarge,
    Unavailable,
}

impl Error {
    fn problem(self) -> Problem {
        match self {
            Self::Context(denial) => denial.problem(),
            Self::Invalid => Problem::new(400, "invalid request"),
            Self::Method => Problem::new(405, "method not allowed"),
            Self::Media => Problem::new(415, "unsupported media type"),
            Self::TooLarge => Problem::new(413, "request too large"),
            Self::Unavailable => Problem::new(503, "service unavailable"),
        }
    }
}

// Keep the DTO allowlist and scope check together. Only an exact catalog
// binding can select a command. The request cannot name a reducer.
macro_rules! commands {
    ($($variant:ident($dto:ident)),+ $(,)?) => {
        #[cfg_attr(test, derive(Debug, PartialEq, Eq))]
        enum Command {
            $($variant($dto)),+
        }

        impl Command {
            fn decode(
                contract: ReducerContract,
                scope: CompanyTxScope,
                body: &[u8],
            ) -> Result<Self, Error> {
                let command = match contract {
                    $($dto::CONTRACT => {
                        let Object(dto) = parse_json::<Object<$dto>>(body).map_err(|_| Error::Invalid)?;
                        if dto.tenant_id != scope.tenant_id.get()
                            || dto.company_id != scope.company_id.get()
                        {
                            return Err(Error::Context(Denial::Forbidden));
                        }
                        Self::$variant(dto)
                    })+
                    _ => return Err(Error::Context(Denial::Disabled)),
                };
                command.check_date()?;
                Ok(command)
            }
        }
    };
}

commands! {
    BomEdgeAdd(BomEdgeAddRequest),
    ExpenseClaimSubmit(ExpenseClaimSubmitRequest),
    ExpenseClaimApprove(ExpenseClaimApproveRequest),
    TimesheetLog(TimesheetLogRequest),
    JurisdictionPackActivate(JurisdictionPackActivateRequest),
    BankStatementImport(BankStatementImportRequest),
    SubscriptionTransition(SubscriptionTransitionRequest),
    CnEinvoiceIssue(CnEinvoiceIssueRequest),
    CnSealRecord(CnSealRecordRequest),
}

impl Command {
    // Both PG methods cast text to date. Exclude relative dates and ambiguous
    // input that would vary with the database session's date settings.
    fn check_date(&self) -> Result<(), Error> {
        let date = match self {
            Self::TimesheetLog(r) => &r.work_date,
            Self::BankStatementImport(r) => &r.statement_date,
            _ => return Ok(()),
        };
        if date.len() == 10
            && rfc3339::parse_strict(&format!("{date}T00:00:00Z")).is_some_and(|p| p.year > 0)
        {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }

    async fn execute(&self, mut tx: OpsCnTx<'_>) -> Result<String, StatementFailure> {
        match self {
            Self::BomEdgeAdd(r) => encode(
                r,
                tx.erp_bom_edge_add(r.parent_product_id, r.component_product_id, r.qty_milli)
                    .await,
            ),
            Self::ExpenseClaimSubmit(r) => encode(
                r,
                tx.erp_expense_claim_submit(r.total_minor, &r.currency_code, &r.receipt_sha256)
                    .await
                    .map(Id),
            ),
            Self::ExpenseClaimApprove(r) => {
                encode(r, tx.erp_expense_claim_approve(r.claim_id).await)
            }
            Self::TimesheetLog(r) => encode(
                r,
                tx.erp_timesheet_log(
                    r.employee_user_id,
                    &r.work_date,
                    r.minutes,
                    r.billable,
                    r.note_ref_id.as_deref(),
                )
                .await
                .map(Id),
            ),
            Self::JurisdictionPackActivate(r) => encode(
                r,
                tx.erp_jurisdiction_pack_activate(&r.pack_code, &r.pack_version)
                    .await,
            ),
            Self::BankStatementImport(r) => encode(
                r,
                tx.erp_bank_statement_import(
                    &r.external_ref,
                    &r.statement_date,
                    r.amount_minor,
                    &r.currency_code,
                    &r.format_kind,
                    r.reconciled_invoice_id,
                )
                .await
                .map(Id),
            ),
            Self::SubscriptionTransition(r) => {
                encode(r, tx.erp_subscription_transition(r.sub_id, &r.state).await)
            }
            Self::CnEinvoiceIssue(r) => encode(
                r,
                tx.erp_cn_einvoice_issue(
                    r.invoice_id,
                    &r.fapiao_code,
                    &r.fapiao_number,
                    r.vat_rate_bp,
                    r.is_red_letter,
                )
                .await
                .map(Id),
            ),
            Self::CnSealRecord(r) => encode(
                r,
                tx.erp_cn_seal_record(&r.seal_kind, &r.contract_digest_sha256, r.requested_by)
                    .await
                    .map(Id),
            ),
        }
    }
}

// Encode inside the transaction so an invalid generated ID aborts the write.
fn encode<R: ReducerRequest>(
    _: &R,
    result: Result<R::Response, StatementFailure>,
) -> Result<String, StatementFailure> {
    serde_json::to_string(&result?).map_err(|_| StatementFailure {
        sqlstate: None,
        message: "invalid ERP reducer result".into(),
        hint: None,
    })
}

fn refusal(problem: Problem, scheme: &str, request_id: &str) -> Response<Body> {
    let mut reply = response::render_problem(&problem, None, scheme, request_id);
    if problem.status() == StatusCode::METHOD_NOT_ALLOWED {
        reply
            .headers_mut()
            .insert(header::ALLOW, HeaderValue::from_static("POST"));
    } else if problem.status() == StatusCode::UNAUTHORIZED {
        reply.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Negotiate, Bearer realm=\"mailserver\""),
        );
    }
    reply
}

fn reply(
    outcome: CommandOutcome<String, StatementFailure>,
    scheme: &str,
    request_id: &str,
) -> Response<Body> {
    let rejection = match outcome {
        CommandOutcome::Committed(json) => {
            return response::json_response(json, StatusCode::OK, scheme, request_id);
        }
        CommandOutcome::Unknown { .. } => return response::unknown_outcome(scheme, request_id),
        CommandOutcome::RolledBack(reason) => reason,
    };
    let state = match &rejection {
        Rejection::Unavailable => {
            return response::status_problem(503, "service unavailable", scheme, request_id)
        }
        Rejection::Authority(_) => return refusal(Denial::Forbidden.problem(), scheme, request_id),
        Rejection::Statement(error) | Rejection::Body(error) => error.sqlstate.as_deref(),
        Rejection::CommitRefused(state) => Some(state.as_str()),
    };
    let problem = match state {
        Some("42501") => Denial::Forbidden.problem(),
        Some("BZ040" | "23514" | "22007" | "22008") => Error::Invalid.problem(),
        Some("23505") => Problem::new(409, "conflict"),
        _ => Problem::new(500, "write failed"),
    };
    refusal(problem, scheme, request_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use serde_json::{json, Value};
    use setjoin_contracts::ids::{ActorId, Generation};
    use setjoin_edge_contract::{
        erp_api_contract::ERP_API_CONTRACTS,
        erp_sidecar_gate::{CompanyScope, ErpSession},
    };

    const NOW: i64 = 100_000;
    const APPROVE: ReducerContract = ExpenseClaimApproveRequest::CONTRACT;
    const CLAIM: &str = r#"{"tenantId":"11","companyId":"22","claimId":"45"}"#;
    const AUTH: AuthenticatedSession = AuthenticatedSession {
        session: ErpSession {
            scope: CompanyScope {
                tenant_id: 11,
                company_id: 22,
                subject_id: 33,
            },
            guest: false,
            issued_at_utc_ms: NOW,
            expires_at_utc_ms: NOW + 1000,
        },
        generation: Generation(7),
    };

    fn live() -> LiveSession {
        LiveSession {
            scope: CompanyTxScope::new(11, 22, 33).unwrap(),
            generation: AUTH.generation,
            revoked: false,
        }
    }

    fn authority() -> AuthorityKey {
        let actor = live().scope.actor;
        AuthorityKey {
            actor,
            scope: ResourceScope::User(actor),
            generation: AUTH.generation,
        }
    }

    fn enabled() -> ErpV033Http {
        ErpV033Http {
            context: ErpCompanyContextAdapter { erp_enabled: true },
            authenticated: Some(AUTH),
            live: Some(live()),
        }
    }

    fn request(body: impl Into<Bytes>) -> Request<Bytes> {
        Request::builder()
            .method(Method::POST)
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-tenant-id", "11")
            .header("x-company-id", "22")
            .body(body.into())
            .unwrap()
    }

    fn case<R: ReducerRequest>(
        variant: fn(R) -> Command,
        mut fields: Value,
    ) -> (ReducerContract, Value, Command) {
        fields["tenantId"] = json!("11");
        fields["companyId"] = json!("22");
        let expected = variant(serde_json::from_value(fields.clone()).unwrap());
        (R::CONTRACT, fields, expected)
    }

    fn cases() -> [(ReducerContract, Value, Command); 9] {
        [
            case(
                Command::BomEdgeAdd,
                json!({
                    "parentProductId":"41","componentProductId":"42","qtyMilli":2000
                }),
            ),
            case(
                Command::ExpenseClaimSubmit,
                json!({
                    "totalMinor":1250,"currencyCode":"CNY","receiptSha256":"a".repeat(64)
                }),
            ),
            case(
                Command::ExpenseClaimApprove,
                json!({"claimId":"9223372036854775807"}),
            ),
            case(
                Command::TimesheetLog,
                json!({
                    "employeeUserId":"44","workDate":"2024-02-29","minutes":75,
                    "billable":true,"noteRefId":"note-A"
                }),
            ),
            case(
                Command::JurisdictionPackActivate,
                json!({
                    "packCode":"CN","packVersion":"1"
                }),
            ),
            case(
                Command::BankStatementImport,
                json!({
                    "externalRef":"REF","statementDate":"2026-02-02","amountMinor":-1200,
                    "currencyCode":"CNY","formatKind":"csv","reconciledInvoiceId":"9007199254740993"
                }),
            ),
            case(
                Command::SubscriptionTransition,
                json!({"subId":"46","state":"paused"}),
            ),
            case(
                Command::CnEinvoiceIssue,
                json!({
                    "invoiceId":"47","fapiaoCode":"CN","fapiaoNumber":"001",
                    "vatRateBp":600,"isRedLetter":true
                }),
            ),
            case(
                Command::CnSealRecord,
                json!({
                    "sealKind":"contract","contractDigestSha256":"b".repeat(64),"requestedBy":"48"
                }),
            ),
        ]
    }

    #[test]
    fn exact_catalog_and_typed_commands_under_live_authority() {
        let cases = cases();
        let catalog: Vec<_> = ERP_API_CONTRACTS
            .iter()
            .filter(|c| c.migration == 33)
            .collect();
        assert_eq!(catalog.len(), cases.len());
        for contract in catalog {
            assert!(!contract.default_enabled);
            assert!(cases.iter().any(|(c, _, _)| c == contract));
        }
        for (contract, body, expected) in cases {
            let mut req = request(body.to_string());
            req.headers_mut()
                .insert("x-actor-id", HeaderValue::from_static("48"));
            let (scope, envelope) = enabled()
                .prepare(&req, contract, NOW, Some(authority()))
                .unwrap();
            assert_eq!(scope, live().scope);
            assert_eq!(envelope.authority, authority());
            assert_eq!(envelope.binding, accepted_contract());
            assert_eq!(envelope.command, expected);
        }
    }

    #[test]
    fn other_migrations_and_modified_contracts_never_dispatch() {
        for contract in ERP_API_CONTRACTS
            .iter()
            .copied()
            .filter(|c| c.migration != 33)
            .chain([
                ReducerContract {
                    migration: 34,
                    ..APPROVE
                },
                ReducerContract {
                    default_enabled: true,
                    ..APPROVE
                },
                ReducerContract {
                    migration: 33,
                    ..ERP_API_CONTRACTS[0]
                },
            ])
        {
            assert_eq!(
                Command::decode(contract, live().scope, CLAIM.as_bytes()),
                Err(Error::Context(Denial::Disabled))
            );
        }
        assert_eq!(
            Command::decode(BomEdgeAddRequest::CONTRACT, live().scope, CLAIM.as_bytes()),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn every_command_requires_opt_in_and_matching_body_scope() {
        let off = ErpV033Http::default();
        assert_eq!(
            off.prepare(&Request::new(Bytes::new()), APPROVE, NOW, None)
                .unwrap_err(),
            Error::Context(Denial::Disabled)
        );
        for (contract, body, _) in cases() {
            let req = request(body.to_string());
            let disabled = ErpV033Http {
                context: ErpCompanyContextAdapter::default(),
                ..enabled()
            };
            assert_eq!(
                disabled
                    .prepare(&req, contract, NOW, Some(authority()))
                    .unwrap_err(),
                Error::Context(Denial::Disabled)
            );
            for key in ["tenantId", "companyId"] {
                let mut wrong = body.clone();
                wrong[key] = json!("99");
                assert_eq!(
                    Command::decode(contract, live().scope, wrong.to_string().as_bytes()),
                    Err(Error::Context(Denial::Forbidden))
                );
            }
        }
    }

    #[test]
    fn absent_revoked_guest_stale_and_expired_sessions_fail_before_decoding() {
        let req = request("invalid");
        let check = |handler: ErpV033Http, now, key| {
            assert_eq!(
                handler.prepare(&req, APPROVE, now, key).unwrap_err(),
                Error::Context(Denial::InvalidSession)
            );
        };
        check(
            ErpV033Http {
                authenticated: None,
                ..enabled()
            },
            NOW,
            Some(authority()),
        );
        check(
            ErpV033Http {
                live: None,
                ..enabled()
            },
            NOW,
            Some(authority()),
        );
        let mut guest = AUTH;
        guest.session.guest = true;
        check(
            ErpV033Http {
                authenticated: Some(guest),
                ..enabled()
            },
            NOW,
            Some(authority()),
        );
        for current in [
            LiveSession {
                revoked: true,
                ..live()
            },
            LiveSession {
                generation: Generation(8),
                ..live()
            },
            LiveSession {
                scope: CompanyTxScope::new(11, 22, 34).unwrap(),
                ..live()
            },
        ] {
            check(
                ErpV033Http {
                    live: Some(current),
                    ..enabled()
                },
                NOW,
                Some(authority()),
            );
        }
        check(enabled(), NOW - 1, Some(authority()));
        check(enabled(), NOW + 1000, Some(authority()));
        let other = ActorId::new(34).unwrap();
        for key in [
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
            check(enabled(), NOW, key);
        }
    }

    fn rejected(req: &Request<Bytes>) -> Error {
        enabled()
            .prepare(req, APPROVE, NOW, Some(authority()))
            .unwrap_err()
    }

    #[test]
    fn header_and_live_company_must_match_independently() {
        for name in ["x-tenant-id", "x-company-id"] {
            let mut req = request(CLAIM);
            let value = req.headers_mut().remove(name).unwrap();
            assert_eq!(rejected(&req), Error::Context(Denial::InvalidHeaders));
            req.headers_mut()
                .insert(name, HeaderValue::from_static("99"));
            assert_eq!(rejected(&req), Error::Context(Denial::Forbidden));
            req.headers_mut().append(name, value);
            assert_eq!(rejected(&req), Error::Context(Denial::InvalidHeaders));
        }
        let moved = LiveSession {
            scope: CompanyTxScope::new(11, 23, 33).unwrap(),
            ..live()
        };
        let handler = ErpV033Http {
            live: Some(moved),
            ..enabled()
        };
        assert_eq!(
            handler
                .prepare(&request(CLAIM), APPROVE, NOW, Some(authority()))
                .unwrap_err(),
            Error::Context(Denial::Forbidden)
        );
    }

    #[test]
    fn only_one_strict_named_object_with_canonical_ids_is_accepted() {
        for wire in [
            r#"["11","22","45"]"#,
            r#"{"tenantId":"11","companyId":"22","claimId":45}"#,
            r#"{"tenantId":"11","companyId":"22","claimId":"045"}"#,
            r#"{"tenantId":"11","companyId":"22","claimId":"9223372036854775808"}"#,
            r#"{"tenantId":"11","companyId":"22","claimId":"45","actorId":"33"}"#,
            r#"{"tenantId":"11","companyId":"22","claimId":"45","defaultEnabled":true}"#,
            r#"{"tenantId":"11","companyId":"22","claimId":"45","\u0063laimId":"46"}"#,
            r#"{"tenantId":"11","companyId":"22","claimId":"45"}{}"#,
        ] {
            assert_eq!(rejected(&request(wire)), Error::Invalid, "{wire}");
        }
        assert_eq!(rejected(&request(vec![0xff])), Error::Invalid);
    }

    #[test]
    fn optional_fields_and_date_spelling_follow_the_pg_boundary() {
        let decode = |contract, body: Value| {
            Command::decode(contract, live().scope, body.to_string().as_bytes())
        };
        let mut time = json!({
            "tenantId":"11","companyId":"22","employeeUserId":"33",
            "workDate":"2026-02-01","minutes":30
        });
        let mut bank = json!({
            "tenantId":"11","companyId":"22","externalRef":"bank-A","statementDate":"2026-02-02",
            "amountMinor":-125,"currencyCode":"CNY","formatKind":"csv"
        });
        assert!(
            matches!(decode(TimesheetLogRequest::CONTRACT, time.clone()),
            Ok(Command::TimesheetLog(r)) if !r.billable && r.note_ref_id.is_none())
        );
        assert!(
            matches!(decode(BankStatementImportRequest::CONTRACT, bank.clone()),
            Ok(Command::BankStatementImport(r)) if r.reconciled_invoice_id.is_none() && r.amount_minor == -125)
        );
        assert!(matches!(decode(CnEinvoiceIssueRequest::CONTRACT, json!({
            "tenantId":"11","companyId":"22","invoiceId":"47",
            "fapiaoCode":"CN","fapiaoNumber":"001","vatRateBp":600
        })), Ok(Command::CnEinvoiceIssue(r)) if !r.is_red_letter && r.fapiao_number == "001"));
        for bad in [
            "today",
            "01/02/2026",
            "2025-02-29",
            "0000-01-01",
            "2026-01-01T00:00:00Z",
        ] {
            time["workDate"] = json!(bad);
            bank["statementDate"] = json!(bad);
            assert_eq!(
                decode(TimesheetLogRequest::CONTRACT, time.clone()),
                Err(Error::Invalid)
            );
            assert_eq!(
                decode(BankStatementImportRequest::CONTRACT, bank.clone()),
                Err(Error::Invalid)
            );
        }
    }

    #[test]
    fn requires_a_bounded_unambiguous_json_post() {
        let mut req = request(CLAIM);
        *req.method_mut() = Method::GET;
        assert_eq!(rejected(&req), Error::Method);
        let denied = refusal(Error::Method.problem(), "https", "test");
        assert_eq!(denied.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(denied.headers()[header::ALLOW], "POST");
        let mut req = request(CLAIM);
        *req.uri_mut() = "/?companyId=22".parse().unwrap();
        assert_eq!(rejected(&req), Error::Invalid);
        for (name, value, error) in [
            (header::CONTENT_TYPE, "application/json", Error::Media),
            (header::CONTENT_ENCODING, "gzip", Error::Media),
            (header::CONTENT_LENGTH, "0", Error::Invalid),
        ] {
            let mut req = request(CLAIM);
            req.headers_mut()
                .append(name, HeaderValue::from_static(value));
            assert_eq!(rejected(&req), error);
        }
        let mut req = request(CLAIM);
        req.headers_mut().remove(header::CONTENT_TYPE);
        assert_eq!(rejected(&req), Error::Media);
        for media in ["text/plain", "application/json; charset=utf-16"] {
            req.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(media));
            assert_eq!(rejected(&req), Error::Media);
        }
        let mut req = request(format!(
            "{CLAIM}{}",
            " ".repeat(MAX_BODY_BYTES - CLAIM.len())
        ));
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        req.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from(MAX_BODY_BYTES as u64),
        );
        assert!(enabled()
            .prepare(&req, APPROVE, NOW, Some(authority()))
            .is_ok());
        req.headers_mut().insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert_eq!(rejected(&req), Error::Invalid);
        assert_eq!(
            rejected(&request(vec![b' '; MAX_BODY_BYTES + 1])),
            Error::TooLarge
        );
    }

    fn failure(state: &str) -> StatementFailure {
        StatementFailure {
            sqlstate: Some(state.into()),
            message: "private row detail".into(),
            hint: Some("private hint".into()),
        }
    }

    #[tokio::test]
    async fn success_uses_the_exact_scalar_or_unit_and_invalid_ids_abort() {
        let approve: ExpenseClaimApproveRequest = serde_json::from_str(CLAIM).unwrap();
        let submit = ExpenseClaimSubmitRequest {
            tenant_id: 11,
            company_id: 22,
            total_minor: 1250,
            currency_code: "CNY".into(),
            receipt_sha256: "a".repeat(64),
        };
        for invalid in [0, -1] {
            assert!(encode(&submit, Ok(Id(invalid))).is_err());
        }
        assert_eq!(
            encode(&approve, Err(failure("42501"))),
            Err(failure("42501"))
        );
        for (result, expected) in [
            (
                encode(&submit, Ok(Id(i64::MAX))),
                r#""9223372036854775807""#,
            ),
            (encode(&approve, Ok(())), "null"),
        ] {
            let answer = reply(CommandOutcome::Committed(result.unwrap()), "https", "test");
            assert_eq!(answer.status(), StatusCode::OK);
            assert_eq!(answer.headers()[header::CONTENT_TYPE], "application/json");
            assert_eq!(answer.headers()[header::CACHE_CONTROL], "no-store");
            let bytes = answer.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(bytes.as_ref(), expected.as_bytes());
        }
    }

    #[tokio::test]
    async fn rollback_and_unknown_never_disclose_row_data_or_operation_ids() {
        use CommandOutcome::{RolledBack, Unknown};
        for (outcome, status, detail) in [
            (
                RolledBack(Rejection::Statement(failure("42501"))),
                403,
                "forbidden",
            ),
            (
                RolledBack(Rejection::Body(failure("42501"))),
                403,
                "forbidden",
            ),
            (
                RolledBack(Rejection::Statement(failure("BZ040"))),
                400,
                "invalid request",
            ),
            (
                RolledBack(Rejection::Statement(failure("23514"))),
                400,
                "invalid request",
            ),
            (
                RolledBack(Rejection::CommitRefused("23505".into())),
                409,
                "conflict",
            ),
            (
                RolledBack(Rejection::Statement(failure("XX000"))),
                500,
                "write failed",
            ),
            (
                RolledBack(Rejection::Unavailable),
                503,
                "service unavailable",
            ),
            (
                Unknown {
                    operation: OperationId([33; 16]),
                },
                503,
                "operation outcome unknown",
            ),
        ] {
            let answer = reply(outcome, "https", "test");
            assert_eq!(answer.status().as_u16(), status);
            assert_eq!(
                answer.headers()[header::CONTENT_TYPE],
                "application/problem+json"
            );
            assert_eq!(answer.headers()["x-request-id"], "test");
            assert!(!answer.headers().contains_key("x-operation-id"));
            let bytes = answer.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(
                bytes.as_ref(),
                Problem::new(status, detail).body().as_bytes()
            );
        }
    }
}

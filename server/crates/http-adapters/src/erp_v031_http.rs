//! Unmounted V031 accounting handler. The host selects the Edge contract,
//! bounds the complete request, and supplies fresh session evidence. Only the
//! admitted company scope reaches PostgreSQL, which rechecks live membership.
#![forbid(unsafe_code)]

use bytes::Bytes;
use hyper::{header, Method, Request, Response, StatusCode};
use setjoin_contracts::{
    authority::{AuthorityKey, ResourceScope},
    command::CommandEnvelope,
    erp_contracts::CompanyTxScope,
    ids::{Digest, OperationId},
};
use setjoin_edge_contract::erp_api_contract::{
    AccountCreateRequest, FiscalPeriodTransitionRequest, Id, JournalCreateRequest,
    JournalEntryPostRequest, JournalEntryReverseRequest, PartyCreateRequest, ReducerContract,
    ReducerRequest, SequenceNextRequest,
};
use setjoin_http_wire::{
    input::{parse_json, Object},
    response,
};
use setjoin_pg::{
    erp_v031_accounting::{AccountingTx, JournalLine, Party},
    AppPool, CommandOutcome, Rejection, StatementFailure, VerifiedUser,
};
use sha2::{Digest as _, Sha256};
use std::time::Instant;

use crate::{
    erp_company_context_adapter::{
        AuthenticatedSession, Denial, ErpCompanyContextAdapter, LiveSession,
    },
    problem::Problem,
    Body, RequestContext,
};

pub const MAX_COMMAND_BYTES: usize = 1 << 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Error {
    Context(Denial),
    Invalid,
    Method,
    TooLarge,
    MediaType,
    Conflict,
    Unavailable,
    UnknownCommit,
    Failed,
}

impl Error {
    fn problem(self) -> Problem {
        match self {
            Self::Context(denial) => denial.problem(),
            Self::Invalid => Problem::new(400, "invalid accounting request"),
            Self::Method => Problem::new(405, "method not allowed"),
            Self::TooLarge => Problem::new(413, "request too large"),
            Self::MediaType => Problem::new(415, "expected JSON"),
            Self::Conflict => Problem::new(409, "accounting conflict"),
            Self::Unavailable => Problem::new(503, "service unavailable"),
            Self::UnknownCommit => Problem::new(503, "commit outcome unknown").retryable(false),
            Self::Failed => Problem::new(500, "accounting request failed"),
        }
    }
}

/// All fields come from the host. The operation ID is server-assigned and
/// must be unique for this write. A missing live lookup fails closed.
pub struct V031Context {
    pub contract: ReducerContract,
    pub authenticated: Option<AuthenticatedSession>,
    pub live: Option<LiveSession>,
    pub now_utc_ms: i64,
    pub operation: OperationId,
    pub deadline: Instant,
}

impl ErpCompanyContextAdapter {
    /// Uses the existing default-off gate. Route ownership stays with the host.
    pub async fn handle_v031(
        &self,
        request: &Request<Bytes>,
        context: V031Context,
        principal: &VerifiedUser,
        pool: &AppPool,
        http: &RequestContext,
        request_id: &str,
    ) -> Response<Body> {
        let result = match prepare(self, request, &context, principal.authority()) {
            Ok((scope, envelope)) => {
                let outcome = pool
                    .run_erp_v031(&envelope, principal, scope, context.deadline, async |tx| {
                        envelope.command.execute(tx).await
                    })
                    .await;
                committed(outcome)
            }
            Err(error) => Err(error),
        };
        reply(result, http.identity.proto, request_id)
    }
}

fn prepare(
    gate: &ErpCompanyContextAdapter,
    request: &Request<Bytes>,
    context: &V031Context,
    authority: AuthorityKey,
) -> Result<(CompanyTxScope, CommandEnvelope<Command>), Error> {
    let scope = gate
        .admit(
            request.headers(),
            context.authenticated,
            context.live,
            context.now_utc_ms,
        )
        .map_err(Error::Context)?;
    if authority.actor != scope.actor
        || authority.scope != ResourceScope::User(scope.actor)
        || context.live.map(|s| s.generation) != Some(authority.generation)
    {
        return Err(Error::Context(Denial::InvalidSession));
    }

    let command = Command::decode(context.contract, request, scope)?;
    let mut digest = Sha256::new();
    digest.update(context.contract.reducer.as_bytes());
    digest.update([0]);
    digest.update(request.body());
    let envelope = CommandEnvelope {
        operation: context.operation,
        authority,
        binding: setjoin_pg::accepted_contract(),
        payload_digest: Digest(digest.finalize().into()),
        command,
    };
    Ok((scope, envelope))
}

fn json_body(request: &Request<Bytes>) -> Result<&[u8], Error> {
    if request.method() != Method::POST {
        return Err(Error::Method);
    }
    if request.uri().query().is_some() {
        return Err(Error::Invalid);
    }
    if request.body().len() > MAX_COMMAND_BYTES {
        return Err(Error::TooLarge);
    }
    let headers = request.headers();
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let mut parts = types
        .next()
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default()
        .split(';')
        .map(str::trim_ascii);
    if headers.contains_key(header::CONTENT_ENCODING)
        || types.next().is_some()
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
    if headers.contains_key(header::CONTENT_LENGTH) {
        let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
        let length = lengths
            .next()
            .and_then(|v| v.to_str().ok())
            .ok_or(Error::Invalid)?;
        if lengths.next().is_some()
            || headers.contains_key(header::TRANSFER_ENCODING)
            || !length.bytes().all(|b| b.is_ascii_digit())
            || length.parse::<usize>().ok() != Some(request.body().len())
        {
            return Err(Error::Invalid);
        }
    }
    Ok(request.body())
}

// Bind each variant to its exact catalog entry and check both selectors
// uniformly. Never dispatch a SQL name or take the actor from the payload.
macro_rules! commands {
    ($($variant:ident($dto:ident)),+ $(,)?) => {
        enum Command {
            $($variant($dto)),+
        }

        impl Command {
            fn decode(
                contract: ReducerContract,
                request: &Request<Bytes>,
                scope: CompanyTxScope,
            ) -> Result<Self, Error> {
                let command = match contract {
                    $($dto::CONTRACT => {
                        let Object(dto) = parse_json::<Object<$dto>>(json_body(request)?)
                            .map_err(|_| Error::Invalid)?;
                        if dto.tenant_id != scope.tenant_id.get()
                            || dto.company_id != scope.company_id.get()
                        {
                            return Err(Error::Context(Denial::Forbidden));
                        }
                        Self::$variant(dto)
                    }),+,
                    _ => return Err(Error::Context(Denial::Disabled)),
                };
                command.check_shape(request.body())?;
                Ok(command)
            }
        }
    };
}

commands! {
    Account(AccountCreateRequest),
    Journal(JournalCreateRequest),
    Party(PartyCreateRequest),
    Sequence(SequenceNextRequest),
    Transition(FiscalPeriodTransitionRequest),
    Post(JournalEntryPostRequest),
    Reverse(JournalEntryReverseRequest),
}

impl Command {
    fn check_shape(&self, body: &[u8]) -> Result<(), Error> {
        let date = match self {
            Self::Post(post) => {
                // Derived nested structs also accept positional JSON arrays.
                // Require named line objects without duplicating the DTO fields.
                #[derive(serde::Deserialize)]
                struct NamedLines {
                    #[serde(rename = "lines")]
                    _lines: Vec<Object<serde::de::IgnoredAny>>,
                }
                serde_json::from_slice::<NamedLines>(body).map_err(|_| Error::Invalid)?;
                &post.posting_date
            }
            Self::Reverse(reverse) => &reverse.posting_date,
            _ => return Ok(()),
        };
        if date.len() != 10
            || !date
                .parse::<jiff::civil::Date>()
                .is_ok_and(|d| d.year() > 0 && d.to_string() == *date)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }

    async fn execute(&self, tx: &mut AccountingTx<'_>) -> Result<String, StatementFailure> {
        match self {
            Self::Account(r) => {
                let id = tx
                    .erp_account_create(&r.code, &r.name, &r.account_type)
                    .await?;
                encode(r, Id(id))
            }
            Self::Journal(r) => {
                let id = tx
                    .erp_journal_create(&r.code, &r.name, &r.journal_kind)
                    .await?;
                encode(r, Id(id))
            }
            Self::Party(r) => {
                let id = tx.erp_party_create(party(r)).await?;
                encode(r, Id(id))
            }
            Self::Sequence(r) => encode(r, tx.erp_sequence_next(&r.series_key).await?),
            Self::Transition(r) => {
                tx.erp_fiscal_period_transition(r.period_id, &r.state, r.reason.as_deref())
                    .await?;
                encode(r, ())
            }
            Self::Post(r) => {
                let lines = journal_lines(r);
                let id = tx
                    .erp_journal_entry_post(
                        r.journal_id,
                        r.period_id,
                        &r.posting_date,
                        &r.currency_code,
                        &lines,
                    )
                    .await?;
                encode(r, Id(id))
            }
            Self::Reverse(r) => {
                let id = tx
                    .erp_journal_entry_reverse(r.entry_id, r.period_id, &r.posting_date)
                    .await?;
                encode(r, Id(id))
            }
        }
    }
}

fn party(request: &PartyCreateRequest) -> Party<'_> {
    Party {
        code: &request.code,
        legal_name: &request.legal_name,
        tax_id: request.tax_id.as_deref(),
        is_customer: request.is_customer,
        is_vendor: request.is_vendor,
        currency_code: &request.currency_code,
    }
}

fn journal_lines(request: &JournalEntryPostRequest) -> Vec<JournalLine> {
    request
        .lines
        .iter()
        .map(|line| JournalLine {
            account_id: line.account_id,
            party_id: line.party_id,
            // Match the reducer's coalesce for absent sides, with no rounding.
            debit_minor: line.debit_minor.unwrap_or(0),
            credit_minor: line.credit_minor.unwrap_or(0),
        })
        .collect()
}

// Encode inside the transaction so an invalid scalar aborts the write.
fn encode<R: ReducerRequest>(_: &R, result: R::Response) -> Result<String, StatementFailure> {
    serde_json::to_string(&result).map_err(|_| StatementFailure {
        sqlstate: None,
        message: "invalid accounting result".into(),
        hint: None,
    })
}

fn committed(outcome: CommandOutcome<String, StatementFailure>) -> Result<String, Error> {
    let error = match outcome {
        CommandOutcome::Committed(body) => return Ok(body),
        CommandOutcome::Unknown { .. } => Error::UnknownCommit,
        CommandOutcome::RolledBack(rejection) => match rejection {
            Rejection::Unavailable => Error::Unavailable,
            Rejection::Authority(_) => Error::Context(Denial::Forbidden),
            Rejection::Statement(error) | Rejection::Body(error) => {
                match error.sqlstate.as_deref() {
                    Some("42501") => Error::Context(Denial::Forbidden),
                    Some("BZ040" | "23514" | "22003" | "22007" | "22008") => Error::Invalid,
                    Some("23505") => Error::Conflict,
                    _ => Error::Failed,
                }
            }
            Rejection::CommitRefused(_) => Error::Failed,
        },
    };
    Err(error)
}

fn reply(result: Result<String, Error>, scheme: &str, request_id: &str) -> Response<Body> {
    match result {
        Ok(body) => response::json_response(body, StatusCode::OK, scheme, request_id),
        Err(error) => {
            let problem = error.problem();
            let mut reply = response::render_problem(&problem, None, scheme, request_id);
            crate::erp_company_context_adapter::problem_headers(&mut reply);
            reply
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use hyper::header::HeaderValue;
    use serde_json::{json, Value};
    use setjoin_contracts::ids::{ActorId, Generation};
    use setjoin_edge_contract::{
        erp_api_contract::ERP_API_CONTRACTS,
        erp_sidecar_gate::{CompanyScope, ErpSession},
    };
    use std::time::Duration;

    const ON: ErpCompanyContextAdapter = ErpCompanyContextAdapter { erp_enabled: true };
    const SEQUENCE: ReducerContract = SequenceNextRequest::CONTRACT;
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

    fn context(contract: ReducerContract) -> V031Context {
        V031Context {
            contract,
            authenticated: Some(AUTH),
            live: Some(live()),
            now_utc_ms: 100,
            operation: OperationId([31; 16]),
            deadline: Instant::now() + Duration::from_secs(5),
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

    fn fixture(contract: ReducerContract) -> Value {
        match contract {
            AccountCreateRequest::CONTRACT => json!({
                "tenantId":"11", "companyId":"22", "code":"100", "name":"Cash", "accountType":"asset"
            }),
            JournalCreateRequest::CONTRACT => json!({
                "tenantId":"11", "companyId":"22", "code":"GL", "name":"General", "journalKind":"general"
            }),
            PartyCreateRequest::CONTRACT => json!({
                "tenantId":"11", "companyId":"22", "code":"P", "legalName":"Alpha", "taxId":null,
                "isCustomer":true, "isVendor":false, "currencyCode":"CNY"
            }),
            SEQUENCE => json!({"tenantId":"11", "companyId":"22", "seriesKey":"bill"}),
            FiscalPeriodTransitionRequest::CONTRACT => json!({
                "tenantId":"11", "companyId":"22", "periodId":"4", "state":"open", "reason":"Correction"
            }),
            JournalEntryPostRequest::CONTRACT => json!({
                "tenantId":"11", "companyId":"22", "journalId":"3", "periodId":"4",
                "postingDate":"2026-01-31", "currencyCode":"CNY",
                "lines":[
                    {"account_id":"5", "debit_minor":9007199254740993_i64},
                    {"account_id":"6", "party_id":"9223372036854775807", "credit_minor":9007199254740993_i64}
                ]
            }),
            JournalEntryReverseRequest::CONTRACT => json!({
                "tenantId":"11", "companyId":"22", "entryId":"9007199254740993",
                "periodId":"4", "postingDate":"2026-02-01"
            }),
            _ => panic!("missing fixture for {}", contract.reducer),
        }
    }

    fn decode(contract: ReducerContract, value: &Value) -> Result<Command, Error> {
        let req = request(value.to_string());
        prepare(&ON, &req, &context(contract), authority()).map(|(_, envelope)| envelope.command)
    }

    #[test]
    fn only_the_seven_canonical_contracts_are_accepted() {
        let sequence = fixture(SEQUENCE);
        assert_eq!(
            ERP_API_CONTRACTS
                .iter()
                .filter(|c| c.migration == 31)
                .count(),
            7
        );
        for &contract in ERP_API_CONTRACTS {
            if contract.migration == 31 {
                assert!(!contract.default_enabled);
                let body = fixture(contract);
                assert!(decode(contract, &body).is_ok(), "{}", contract.reducer);
                let req = request(body.to_string());
                assert_eq!(
                    prepare(
                        &ErpCompanyContextAdapter::default(),
                        &req,
                        &context(contract),
                        authority()
                    )
                    .err(),
                    Some(Error::Context(Denial::Disabled))
                );
            } else {
                assert_eq!(
                    decode(contract, &sequence).err(),
                    Some(Error::Context(Denial::Disabled))
                );
            }
        }
        for contract in [
            ReducerContract {
                migration: 30,
                ..SEQUENCE
            },
            ReducerContract {
                default_enabled: true,
                ..SEQUENCE
            },
        ] {
            assert_eq!(
                decode(contract, &sequence).err(),
                Some(Error::Context(Denial::Disabled))
            );
        }
    }

    #[test]
    fn disabled_and_invalid_sessions_precede_body_parsing() {
        let req = request("invalid");
        let off = ErpCompanyContextAdapter::default();
        let ctx = context(SEQUENCE);
        assert_eq!(
            prepare(&off, &req, &ctx, authority()).err(),
            Some(Error::Context(Denial::Disabled))
        );
        let guest = AuthenticatedSession {
            session: ErpSession {
                guest: true,
                ..AUTH.session
            },
            ..AUTH
        };
        for ctx in [
            V031Context {
                authenticated: None,
                ..context(SEQUENCE)
            },
            V031Context {
                authenticated: Some(guest),
                ..context(SEQUENCE)
            },
            V031Context {
                now_utc_ms: 99,
                ..context(SEQUENCE)
            },
            V031Context {
                now_utc_ms: 200,
                ..context(SEQUENCE)
            },
            V031Context {
                live: None,
                ..context(SEQUENCE)
            },
            V031Context {
                live: Some(LiveSession {
                    revoked: true,
                    ..live()
                }),
                ..context(SEQUENCE)
            },
            V031Context {
                live: Some(LiveSession {
                    generation: Generation(8),
                    ..live()
                }),
                ..context(SEQUENCE)
            },
        ] {
            let error = Error::Context(Denial::InvalidSession);
            assert_eq!(prepare(&ON, &req, &ctx, authority()).err(), Some(error));
            let response = reply(Err(error), "https", "request-1");
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(
                response.headers()[header::WWW_AUTHENTICATE],
                "Negotiate, Bearer realm=\"mailserver\""
            );
        }
    }

    #[test]
    fn principal_and_envelope_are_bound_to_the_live_actor() {
        let mut req = request(fixture(SEQUENCE).to_string());
        req.headers_mut()
            .insert("x-actor-id", HeaderValue::from_static("34"));
        let ctx = context(SEQUENCE);
        let other = ActorId::new(34).unwrap();
        for key in [
            AuthorityKey {
                actor: other,
                scope: ResourceScope::User(other),
                ..authority()
            },
            AuthorityKey {
                scope: ResourceScope::User(other),
                ..authority()
            },
            AuthorityKey {
                generation: Generation(6),
                ..authority()
            },
        ] {
            assert_eq!(
                prepare(&ON, &req, &ctx, key).err(),
                Some(Error::Context(Denial::InvalidSession))
            );
        }
        let (scope, envelope) = prepare(&ON, &req, &ctx, authority()).unwrap();
        assert_eq!(scope, live().scope);
        assert_eq!(envelope.operation, ctx.operation);
        assert!(envelope
            .validate(authority(), setjoin_pg::accepted_contract())
            .is_ok());
        let mut changed = fixture(SEQUENCE);
        changed["seriesKey"] = json!("journal");
        let (_, next) = prepare(&ON, &request(changed.to_string()), &ctx, authority()).unwrap();
        assert_ne!(envelope.payload_digest, next.payload_digest);
    }

    #[test]
    fn headers_and_every_dto_must_confirm_the_same_company() {
        for header in ["x-tenant-id", "x-company-id"] {
            let mut req = request(fixture(SEQUENCE).to_string());
            let check =
                |req: &Request<Bytes>| prepare(&ON, req, &context(SEQUENCE), authority()).err();
            req.headers_mut().remove(header);
            assert_eq!(check(&req), Some(Error::Context(Denial::InvalidHeaders)));
            req.headers_mut()
                .insert(header, HeaderValue::from_static("44"));
            assert_eq!(check(&req), Some(Error::Context(Denial::Forbidden)));
            req.headers_mut()
                .append(header, HeaderValue::from_static("44"));
            assert_eq!(check(&req), Some(Error::Context(Denial::InvalidHeaders)));
        }
        for &contract in ERP_API_CONTRACTS.iter().filter(|c| c.migration == 31) {
            let body = fixture(contract);
            for field in ["tenantId", "companyId"] {
                let mut bad = body.clone();
                bad[field] = json!("44");
                assert_eq!(
                    decode(contract, &bad).err(),
                    Some(Error::Context(Denial::Forbidden))
                );
                for value in [
                    json!(11),
                    json!("01"),
                    json!("0"),
                    json!("9223372036854775808"),
                ] {
                    bad[field] = value;
                    assert_eq!(decode(contract, &bad).err(), Some(Error::Invalid));
                }
            }
            for field in ["actorId", "role", "generation", "erpEnabled"] {
                let mut bad = body.clone();
                bad[field] = json!("33");
                assert_eq!(decode(contract, &bad).err(), Some(Error::Invalid));
            }
        }
    }

    #[test]
    fn exact_json_objects_only() {
        for raw in [
            r#"["11","22","bill"]"#,
            r#"{"tenantId":"11","companyId":"22","seriesKey":"bill"}{}"#,
            r#"{"tenantId":"11","companyId":"22","seriesKey":"bill","series\u004bey":"bill"}"#,
            r#"{"tenantId":"11","companyId":"22","seriesKey":"\ud800"}"#,
        ] {
            assert_eq!(
                Command::decode(SEQUENCE, &request(raw), live().scope).err(),
                Some(Error::Invalid)
            );
        }
        let post = fixture(JournalEntryPostRequest::CONTRACT);
        for line in [
            json!(["5", null, 125, null]),
            json!({"accountId":"5", "debit_minor":1}),
            json!({"account_id":"5", "party_id":7}),
            json!({"account_id":"5", "debit_minor":1.5}),
            json!({"account_id":"5", "actor_id":"33"}),
        ] {
            let mut bad = post.clone();
            bad["lines"][0] = line;
            assert_eq!(
                decode(JournalEntryPostRequest::CONTRACT, &bad).err(),
                Some(Error::Invalid)
            );
        }
        for contract in [
            JournalEntryPostRequest::CONTRACT,
            JournalEntryReverseRequest::CONTRACT,
        ] {
            for date in ["today", "0000-01-01", "2026-02-29", "2026-01-31T00:00:00Z"] {
                let mut bad = fixture(contract);
                bad["postingDate"] = json!(date);
                assert_eq!(decode(contract, &bad).err(), Some(Error::Invalid));
            }
        }
        for field in ["journalId", "currencyCode", "lines"] {
            let mut reverse = fixture(JournalEntryReverseRequest::CONTRACT);
            reverse[field] = post[field].clone();
            assert_eq!(
                decode(JournalEntryReverseRequest::CONTRACT, &reverse).err(),
                Some(Error::Invalid)
            );
        }
    }

    #[test]
    fn mappings_preserve_nullable_fields_and_exact_minor_units() {
        let contract = PartyCreateRequest::CONTRACT;
        let mut body = fixture(contract);
        for tax in [None, Some("001-A")] {
            body["taxId"] = json!(tax);
            let Command::Party(dto) = decode(contract, &body).unwrap() else {
                panic!("expected party");
            };
            let row = party(&dto);
            assert_eq!(
                (row.code, row.legal_name, row.currency_code),
                ("P", "Alpha", "CNY")
            );
            assert_eq!(row.tax_id, tax);
            assert!(row.is_customer && !row.is_vendor);
        }
        body.as_object_mut().unwrap().remove("taxId");
        assert_eq!(decode(contract, &body).err(), Some(Error::Invalid));

        let contract = JournalEntryPostRequest::CONTRACT;
        let Command::Post(post) = decode(contract, &fixture(contract)).unwrap() else {
            panic!("expected posting");
        };
        let lines = journal_lines(&post);
        let amount = 9_007_199_254_740_993_i64;
        assert_eq!(lines.len(), 2);
        assert_eq!((lines[0].account_id, lines[0].party_id), (5, None));
        assert_eq!((lines[0].debit_minor, lines[0].credit_minor), (amount, 0));
        assert_eq!(
            (lines[1].account_id, lines[1].party_id),
            (6, Some(i64::MAX))
        );
        assert_eq!((lines[1].debit_minor, lines[1].credit_minor), (0, amount));
        assert_eq!(
            encode(&post, Id(i64::MAX)).unwrap(),
            r#""9223372036854775807""#
        );
        assert!(encode(&post, Id(0)).is_err());

        let Command::Sequence(sequence) = decode(SEQUENCE, &fixture(SEQUENCE)).unwrap() else {
            panic!("expected sequence");
        };
        assert_eq!(encode(&sequence, "000001".into()).unwrap(), r#""000001""#);
        let contract = FiscalPeriodTransitionRequest::CONTRACT;
        let Command::Transition(period) = decode(contract, &fixture(contract)).unwrap() else {
            panic!("expected fiscal transition");
        };
        assert_eq!(period.reason.as_deref(), Some("Correction"));
        assert_eq!(encode(&period, ()).unwrap(), "null");
    }

    #[test]
    fn accepts_quoted_utf8_charset() {
        let mut req = request("{}");
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=\"UTF-8\""),
        );
        assert_eq!(json_body(&req), Ok(&b"{}"[..]));
        for media in [
            "application/json; charset=\"UTF-16\"",
            "application/json; charset=\"UTF-8",
            "application/json; charset=\"UTF-8\"; charset=utf-8",
        ] {
            req.headers_mut()
                .insert(header::CONTENT_TYPE, HeaderValue::from_static(media));
            assert_eq!(json_body(&req), Err(Error::MediaType));
        }
    }

    #[test]
    fn only_bounded_unambiguous_json_posts_reach_the_decoder() {
        let mut req = request("{}");
        *req.method_mut() = Method::GET;
        assert_eq!(json_body(&req), Err(Error::Method));
        *req.method_mut() = Method::POST;
        *req.uri_mut() = hyper::Uri::from_static("/?companyId=22");
        assert_eq!(json_body(&req), Err(Error::Invalid));
        for (key, value, error) in [
            ("content-type", "application/json", Error::MediaType),
            ("content-encoding", "gzip", Error::MediaType),
            ("content-length", "1", Error::Invalid),
            ("content-length", "+2", Error::Invalid),
        ] {
            let mut req = request("{}");
            req.headers_mut()
                .append(key, HeaderValue::from_static(value));
            assert_eq!(json_body(&req), Err(error));
        }
        let mut req = request("{}");
        req.headers_mut()
            .insert(header::CONTENT_LENGTH, HeaderValue::from_static("2"));
        assert!(json_body(&req).is_ok());
        req.headers_mut().insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert_eq!(json_body(&req), Err(Error::Invalid));
        assert!(json_body(&request(vec![0; MAX_COMMAND_BYTES])).is_ok());
        assert_eq!(
            json_body(&request(vec![0; MAX_COMMAND_BYTES + 1])),
            Err(Error::TooLarge)
        );
    }

    #[test]
    fn rollback_maps_only_known_states_without_database_details() {
        for (code, expected) in [
            (Some("42501"), Error::Context(Denial::Forbidden)),
            (Some("BZ040"), Error::Invalid),
            (Some("23514"), Error::Invalid),
            (Some("22003"), Error::Invalid),
            (Some("23505"), Error::Conflict),
            (Some("XX000"), Error::Failed),
            (None, Error::Failed),
        ] {
            let failure = StatementFailure {
                sqlstate: code.map(str::to_owned),
                message: "row detail".into(),
                hint: Some("server hint".into()),
            };
            for rejection in [
                Rejection::Statement(failure.clone()),
                Rejection::Body(failure),
            ] {
                assert_eq!(
                    committed(CommandOutcome::RolledBack(rejection)),
                    Err(expected)
                );
            }
        }
        assert_eq!(
            committed(CommandOutcome::RolledBack(Rejection::Unavailable)),
            Err(Error::Unavailable)
        );
        assert_eq!(
            committed(CommandOutcome::RolledBack(Rejection::CommitRefused(
                "23505".into()
            ))),
            Err(Error::Failed)
        );
    }

    #[tokio::test]
    async fn only_confirmed_commits_return_json_and_unknown_is_never_retryable() {
        let render = |result| reply(result, "https", "request-1");
        let success = render(committed(CommandOutcome::Committed(r#""000001""#.into())));
        assert_eq!(success.status(), StatusCode::OK);
        assert_eq!(success.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(success.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            success
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .as_ref(),
            br#""000001""#
        );

        let unknown = committed(CommandOutcome::Unknown {
            operation: OperationId([31; 16]),
        });
        assert_eq!(unknown, Err(Error::UnknownCommit));
        let failure = render(unknown);
        assert_eq!(failure.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            failure.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        assert_eq!(failure.headers()[header::CACHE_CONTROL], "no-store");
        let body = failure.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            json!({
                "type":"about:blank", "title":"Service Unavailable", "status":503,
                "detail":"commit outcome unknown", "instance":"", "retryable":false
            })
        );
        let method = render(Err(Error::Method));
        assert_eq!(method.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(method.headers()[header::ALLOW], "POST");
    }
}

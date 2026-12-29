//! Unmounted V032 trade commands. The host selects the canonical reducer,
//! bounds the request while reading it and supplies fresh session evidence.
//! PostgreSQL rechecks live membership and permissions in the write transaction.
#![forbid(unsafe_code)]

use crate::erp_company_context_adapter::{
    AuthenticatedSession, Denial, ErpCompanyContextAdapter, LiveSession,
};
use crate::problem::Problem;
use bytes::Bytes;
use hyper::{header, header::HeaderValue, Method, Request, Response, StatusCode};
use setjoin_contracts::{
    authority::AuthorityKey, command::CommandEnvelope, erp_contracts::CompanyTxScope, rfc3339,
};
use setjoin_edge_contract::erp_api_contract::{self as api, Id, ReducerRequest, ERP_API_CONTRACTS};
use setjoin_http_wire::input::{parse_json, Object};
use setjoin_pg::{
    accepted_contract,
    erp_v032_trade::{StockMove, TradeCommand},
    CommandOutcome, Rejection, StatementFailure,
};

pub const MAX_BODY_BYTES: usize = 16 * 1024;

// CompanyTx exposes its expected IDs only for this exact entry statement.
// This is a local comparison with the driver contract. Only TradeCommand runs SQL.
const ENTER_SQL: &str = "SELECT public.erp_company_tx_enter($1, $2)";

impl ErpCompanyContextAdapter {
    /// Build one command for the admitted scope using the verified principal,
    /// selected role and envelope for this request. Return None if unavailable.
    pub async fn handle_v032<'a>(
        &self,
        request: &Request<Bytes>,
        reducer: &str,
        authenticated: Option<AuthenticatedSession>,
        live: Option<LiveSession>,
        now_utc_ms: i64,
        command: impl FnOnce(CompanyTxScope) -> Option<TradeCommand<'a, ()>>,
    ) -> Response<Bytes> {
        let reject = |error| {
            let mut reply = problem(error);
            if request.method() == Method::HEAD {
                *reply.body_mut() = Bytes::new();
            }
            reply
        };
        if !self.erp_enabled
            || !ERP_API_CONTRACTS
                .iter()
                .any(|c| c.migration == 32 && c.reducer == reducer)
        {
            return reject(Denial::Disabled.problem());
        }
        let Some(live) = live else {
            return reject(Denial::InvalidSession.problem());
        };
        let scope = match self.admit(request.headers(), authenticated, Some(live), now_utc_ms) {
            Ok(scope) => scope,
            Err(denial) => return reject(denial.problem()),
        };
        let trade = match Trade::from_request(reducer, request, scope) {
            Ok(trade) => trade,
            Err(StatusCode::FORBIDDEN) => return reject(Denial::Forbidden.problem()),
            Err(status) => return reject(Problem::new(status.as_u16(), "invalid request")),
        };
        let Some(command) = command(scope) else {
            return reject(Problem::new(503, "service unavailable"));
        };
        if let Err(denial) = check_binding(
            live,
            command.principal.authority(),
            command.company.entry_parameters(ENTER_SQL).ok(),
            &command.envelope,
        ) {
            return reject(denial.problem());
        }
        trade.execute(command).await
    }
}

fn check_binding(
    live: LiveSession,
    principal: AuthorityKey,
    company: Option<[i64; 2]>,
    envelope: &CommandEnvelope<()>,
) -> Result<(), Denial> {
    if principal.actor != live.scope.actor
        || principal.generation != live.generation
        || envelope.validate(principal, accepted_contract()).is_err()
    {
        return Err(Denial::InvalidSession);
    }
    if company != Some([live.scope.tenant_id.get(), live.scope.company_id.get()]) {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn check_entity(request: &Request<Bytes>) -> Result<(), StatusCode> {
    if request.method() != Method::POST {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    if request.uri().query().is_some() {
        return Err(StatusCode::BAD_REQUEST);
    }
    if request.body().len() > MAX_BODY_BYTES {
        return Err(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let headers = request.headers();
    let mut lengths = headers.get_all(header::CONTENT_LENGTH).iter();
    if let Some(length) = lengths.next() {
        if lengths.next().is_some()
            || headers.contains_key(header::TRANSFER_ENCODING)
            || !length.as_bytes().iter().all(u8::is_ascii_digit)
            || length.to_str().ok().and_then(|v| v.parse::<usize>().ok())
                != Some(request.body().len())
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }
    let mut types = headers.get_all(header::CONTENT_TYPE).iter();
    let media = types
        .next()
        .and_then(|value| value.to_str().ok())
        .unwrap_or_default();
    let mut parts = media.split(';').map(str::trim_ascii);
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
        return Err(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    Ok(())
}

// Decode directly into the selected DTO so similarly shaped requests cannot
// select another command. Every variant must pass the same two scope checks.
macro_rules! trade_requests {
    ($($variant:ident($dto:ident)),+ $(,)?) => {
        enum Trade {
            $($variant(api::$dto)),+
        }

        impl Trade {
            fn decode(name: &str, body: &[u8], scope: CompanyTxScope) -> Result<Self, StatusCode> {
                $(
                    if name == api::$dto::CONTRACT.reducer {
                        let Object(dto) = parse_json::<Object<api::$dto>>(body)
                            .map_err(|_| StatusCode::BAD_REQUEST)?;
                        if dto.tenant_id != scope.tenant_id.get()
                            || dto.company_id != scope.company_id.get()
                        {
                            return Err(StatusCode::FORBIDDEN);
                        }
                        return Ok(Self::$variant(dto));
                    }
                )+
                Err(StatusCode::NOT_FOUND)
            }
        }
    };
}

trade_requests!(
    WarehouseCreate(WarehouseCreateRequest),
    ProductCreate(ProductCreateRequest),
    LotCreate(LotCreateRequest),
    SalesOrderCreate(SalesOrderCreateRequest),
    SalesOrderConfirm(SalesOrderConfirmRequest),
    PurchaseOrderCreate(PurchaseOrderCreateRequest),
    PurchaseOrderApprove(PurchaseOrderApproveRequest),
    StockMovePost(StockMovePostRequest),
    VendorBillThreeWayMatch(VendorBillThreeWayMatchRequest),
);

fn stock_move(dto: &api::StockMovePostRequest) -> StockMove<'_> {
    StockMove {
        product_id: dto.product_id,
        warehouse_id: dto.warehouse_id,
        lot_id: dto.lot_id,
        move_kind: &dto.move_kind,
        qty_milli: dto.qty_milli,
        unit_cost_minor: dto.unit_cost_minor,
        reference_key: &dto.reference_key,
        po_id: dto.po_id,
        order_id: dto.order_id,
    }
}

impl Trade {
    fn from_request(
        name: &str,
        request: &Request<Bytes>,
        scope: CompanyTxScope,
    ) -> Result<Self, StatusCode> {
        check_entity(request)?;
        let trade = Self::decode(name, request.body(), scope)?;
        // The driver rejects malformed dates without a SQLSTATE. Check the
        // same wire format here so we never need to interpret error text.
        if let Self::LotCreate(lot) = &trade {
            if lot.expires_on.as_deref().is_some_and(|date| {
                date.len() != 10
                    || rfc3339::parse_strict(&format!("{date}T00:00:00Z"))
                        .is_none_or(|parts| parts.year <= 0)
            }) {
                return Err(StatusCode::BAD_REQUEST);
            }
        }
        Ok(trade)
    }

    async fn execute(self, command: TradeCommand<'_, ()>) -> Response<Bytes> {
        match self {
            Self::WarehouseCreate(d) => {
                finish(&d, command.erp_warehouse_create(&d.code, &d.name).await, Id)
            }
            Self::ProductCreate(d) => finish(
                &d,
                command
                    .erp_product_create(
                        &d.sku,
                        &d.name,
                        &d.uom,
                        &d.cost_method,
                        d.unit_cost_minor,
                        d.track_lots,
                    )
                    .await,
                Id,
            ),
            Self::LotCreate(d) => finish(
                &d,
                command
                    .erp_lot_create(d.product_id, &d.lot_code, d.expires_on.as_deref())
                    .await,
                Id,
            ),
            Self::SalesOrderCreate(d) => finish(
                &d,
                command
                    .erp_sales_order_create(
                        &d.order_number,
                        d.party_id,
                        &d.currency_code,
                        d.total_minor,
                        d.margin_minor,
                    )
                    .await,
                Id,
            ),
            Self::SalesOrderConfirm(d) => finish(
                &d,
                command.erp_sales_order_confirm(d.order_id).await,
                std::convert::identity,
            ),
            Self::PurchaseOrderCreate(d) => finish(
                &d,
                command
                    .erp_purchase_order_create(
                        &d.po_number,
                        d.party_id,
                        &d.currency_code,
                        d.total_minor,
                    )
                    .await,
                Id,
            ),
            Self::PurchaseOrderApprove(d) => finish(
                &d,
                command.erp_purchase_order_approve(d.po_id).await,
                std::convert::identity,
            ),
            Self::StockMovePost(d) => {
                finish(&d, command.erp_stock_move_post(stock_move(&d)).await, Id)
            }
            Self::VendorBillThreeWayMatch(d) => finish(
                &d,
                command
                    .erp_vendor_bill_three_way_match(
                        d.po_id,
                        &d.invoice_number,
                        d.party_id,
                        &d.currency_code,
                        d.total_minor,
                        d.qty_milli,
                    )
                    .await,
                Id,
            ),
        }
    }
}

// Tie the successful wire value to the request's associated response type.
fn finish<R: ReducerRequest, T>(
    _: &R,
    outcome: CommandOutcome<T, StatementFailure>,
    convert: fn(T) -> R::Response,
) -> Response<Bytes> {
    let error = match outcome {
        CommandOutcome::Committed(value) => match serde_json::to_vec(&convert(value)) {
            Ok(body) => return response(StatusCode::OK, "application/json", body.into()),
            Err(_) => Problem::new(500, "request failed"),
        },
        CommandOutcome::RolledBack(Rejection::Body(failure) | Rejection::Statement(failure)) => {
            match failure.sqlstate.as_deref() {
                Some("42501") => Denial::Forbidden.problem(),
                Some("BZ040" | "BZ041" | "23514") => Problem::new(400, "invalid request"),
                Some("23505") => Problem::new(409, "conflict"),
                _ => Problem::new(500, "request failed"),
            }
        }
        CommandOutcome::RolledBack(_) => Problem::new(503, "service unavailable"),
        CommandOutcome::Unknown { .. } => {
            Problem::new(503, "commit outcome unknown").retryable(false)
        }
    };
    problem(error)
}

fn problem(error: Problem) -> Response<Bytes> {
    let mut reply = response(
        error.status(),
        "application/problem+json",
        error.body().into(),
    );
    crate::erp_company_context_adapter::problem_headers(&mut reply);
    reply
}

fn response(status: StatusCode, media: &'static str, body: Bytes) -> Response<Bytes> {
    let mut reply = Response::new(body);
    *reply.status_mut() = status;
    reply
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(media));
    reply
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    reply
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use setjoin_contracts::{
        authority::ResourceScope,
        ids::{ActorId, Digest, Generation, OperationId},
    };
    use setjoin_edge_contract::erp_sidecar_gate::{CompanyScope, ErpSession};
    use std::collections::BTreeSet;

    const ON: ErpCompanyContextAdapter = ErpCompanyContextAdapter { erp_enabled: true };
    const NOW: i64 = 100_000;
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
    const CONFIRM: &str = "erp_sales_order_confirm";
    const ORDER: &str = r#"{"tenantId":"11","companyId":"22","orderId":"44"}"#;

    fn live() -> LiveSession {
        LiveSession {
            scope: CompanyTxScope::new(11, 22, 33).unwrap(),
            generation: Generation(7),
            revoked: false,
        }
    }

    fn request(body: impl Into<Bytes>) -> Request<Bytes> {
        Request::builder()
            .method(Method::POST)
            .header("content-type", "application/json")
            .header("x-tenant-id", "11")
            .header("x-company-id", "22")
            .body(body.into())
            .unwrap()
    }

    fn assert_problem(reply: &Response<Bytes>, status: u16) -> Value {
        assert_eq!(reply.status().as_u16(), status);
        assert_eq!(reply.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(
            reply.headers()[header::CONTENT_TYPE],
            "application/problem+json"
        );
        let fields: Value = parse_json(reply.body()).unwrap();
        assert_eq!(fields["status"], status);
        assert_eq!(fields["type"], "about:blank");
        fields
    }

    fn unexpected(_: CompanyTxScope) -> Option<TradeCommand<'static, ()>> {
        panic!("denied request reached command construction")
    }

    async fn refused(req: &Request<Bytes>) -> Response<Bytes> {
        ON.handle_v032(req, CONFIRM, Some(AUTH), Some(live()), NOW, unexpected)
            .await
    }

    #[tokio::test]
    async fn default_off_and_out_of_catalog_names_are_hidden_before_auth() {
        let req = request(ORDER);
        let off = ErpCompanyContextAdapter::default();
        for session in [None, Some(AUTH)] {
            let reply = off
                .handle_v032(&req, CONFIRM, session, Some(live()), NOW, unexpected)
                .await;
            assert_problem(&reply, 404);
        }
        for name in ERP_API_CONTRACTS
            .iter()
            .filter(|c| c.migration != 32)
            .map(|c| c.reducer)
            .chain(["", "ERP_SALES_ORDER_CONFIRM", "erp_sales_order_confirm "])
        {
            let reply = ON
                .handle_v032(&req, name, None, None, NOW, unexpected)
                .await;
            assert_problem(&reply, 404);
        }
    }

    #[tokio::test]
    async fn live_session_and_headers_precede_body_decoding() {
        let mut guest = AUTH;
        guest.session.guest = true;
        let mut req = request("broken");
        for (auth, current, now) in [
            (None, Some(live()), NOW),
            (Some(AUTH), None, NOW),
            (Some(guest), Some(live()), NOW),
            (Some(AUTH), Some(live()), NOW - 1),
            (Some(AUTH), Some(live()), NOW + 1000),
            (
                Some(AUTH),
                Some(LiveSession {
                    revoked: true,
                    ..live()
                }),
                NOW,
            ),
            (
                Some(AUTH),
                Some(LiveSession {
                    generation: Generation(8),
                    ..live()
                }),
                NOW,
            ),
            (
                Some(AUTH),
                Some(LiveSession {
                    scope: CompanyTxScope::new(11, 22, 34).unwrap(),
                    ..live()
                }),
                NOW,
            ),
        ] {
            let reply = ON
                .handle_v032(&req, CONFIRM, auth, current, now, unexpected)
                .await;
            assert_problem(&reply, 401);
            assert_eq!(
                reply.headers()[header::WWW_AUTHENTICATE],
                "Negotiate, Bearer realm=\"mailserver\""
            );
        }
        req.headers_mut()
            .insert("x-company-id", HeaderValue::from_static("23"));
        let reply = refused(&req).await;
        assert_problem(&reply, 403);
        assert!(!reply.headers().contains_key(header::WWW_AUTHENTICATE));
        req.headers_mut()
            .append("x-company-id", HeaderValue::from_static("22"));
        let reply = refused(&req).await;
        assert_eq!(
            assert_problem(&reply, 400)["detail"],
            "invalid context headers"
        );
    }

    #[tokio::test]
    async fn only_the_live_scope_reaches_command_construction() {
        let mut req = request(ORDER);
        req.headers_mut()
            .insert("x-actor-id", HeaderValue::from_static("77"));
        req.headers_mut()
            .insert("x-generation", HeaderValue::from_static("9"));
        let mut seen = None;
        let reply = ON
            .handle_v032(&req, CONFIRM, Some(AUTH), Some(live()), NOW, |scope| {
                seen = Some(scope);
                None
            })
            .await;
        assert_eq!(seen, Some(live().scope));
        assert_problem(&reply, 503);
    }

    #[test]
    fn command_must_bind_the_same_actor_generation_company_and_envelope() {
        let principal = AuthorityKey {
            actor: live().scope.actor,
            scope: ResourceScope::User(live().scope.actor),
            generation: AUTH.generation,
        };
        let envelope = CommandEnvelope {
            operation: OperationId([1; 16]),
            authority: principal,
            binding: accepted_contract(),
            payload_digest: Digest([32; 32]),
            command: (),
        };
        let company = Some([11, 22]);
        assert_eq!(check_binding(live(), principal, company, &envelope), Ok(()));
        for wrong in [None, Some([12, 22]), Some([11, 23]), Some([22, 11])] {
            assert_eq!(
                check_binding(live(), principal, wrong, &envelope),
                Err(Denial::Forbidden)
            );
        }
        let other = ActorId::new(34).unwrap();
        for authority in [
            AuthorityKey {
                actor: other,
                scope: ResourceScope::User(other),
                ..principal
            },
            AuthorityKey {
                generation: Generation(6),
                ..principal
            },
        ] {
            let stale = CommandEnvelope {
                authority,
                ..envelope.clone()
            };
            for key in [principal, authority] {
                assert_eq!(
                    check_binding(live(), key, company, &stale),
                    Err(Denial::InvalidSession)
                );
            }
        }
        let mut invalid = envelope;
        invalid.operation = OperationId([0; 16]);
        assert_eq!(
            check_binding(live(), principal, company, &invalid),
            Err(Denial::InvalidSession)
        );
    }

    #[tokio::test]
    async fn requires_a_bounded_unambiguous_json_post() {
        let mut req = request(ORDER);
        *req.method_mut() = Method::GET;
        let reply = refused(&req).await;
        assert_problem(&reply, 405);
        assert_eq!(reply.headers()[header::ALLOW], "POST");
        *req.method_mut() = Method::HEAD;
        let head = refused(&req).await;
        assert_eq!(head.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert!(head.body().is_empty());

        let mut req = request(ORDER);
        *req.uri_mut() = "/?companyId=22".parse().unwrap();
        assert_eq!(check_entity(&req), Err(StatusCode::BAD_REQUEST));
        assert_eq!(
            check_entity(&request(vec![0; MAX_BODY_BYTES + 1])),
            Err(StatusCode::PAYLOAD_TOO_LARGE)
        );
        for (header, value, status) in [
            ("content-type", "application/json", 415),
            ("content-encoding", "gzip", 415),
            ("content-length", "3", 400),
        ] {
            let mut req = request(ORDER);
            req.headers_mut()
                .append(header, HeaderValue::from_static(value));
            let reply = refused(&req).await;
            assert_problem(&reply, status);
        }
        let mut req = request(ORDER);
        req.headers_mut().insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json; charset=utf-8"),
        );
        req.headers_mut().insert(
            header::CONTENT_LENGTH,
            HeaderValue::from(ORDER.len() as u64),
        );
        assert_eq!(check_entity(&req), Ok(()));
        req.headers_mut().insert(
            header::TRANSFER_ENCODING,
            HeaderValue::from_static("chunked"),
        );
        assert_eq!(check_entity(&req), Err(StatusCode::BAD_REQUEST));
    }

    #[tokio::test]
    async fn rejects_identity_overrides_arrays_duplicates_trailing_data_and_invalid_ids() {
        for body in [
            r#"["11","22","44"]"#,
            r#"{"tenantId":"11","companyId":"22","orderId":"44","actorId":"33"}"#,
            r#"{"tenantId":"11","companyId":"22","orderId":"44","role":"sales"}"#,
            r#"{"tenantId":"11","companyId":"22","orderId":"44","company\u0049d":"22"}"#,
            r#"{"tenantId":"11","companyId":"22","orderId":"44"}{}"#,
            r#"{"tenantId":"11","companyId":"22","orderId":44}"#,
            r#"{"tenantId":"11","companyId":"22","orderId":"044"}"#,
            r#"{"tenantId":"11","companyId":"22","orderId":"9223372036854775808"}"#,
            r#"{"tenantId":"11","companyId":"22","poId":"44"}"#,
        ] {
            let reply = refused(&request(body)).await;
            assert_eq!(assert_problem(&reply, 400)["detail"], "invalid request");
        }
    }

    #[test]
    fn every_v032_request_uses_its_own_contract_and_both_scope_ids() {
        let cases = [
            ("erp_warehouse_create", json!({"code":"WH","name":"Main"})),
            (
                "erp_product_create",
                json!({"sku":"A","name":"Item","uom":"ea",
                "costMethod":"fifo","unitCostMinor":50,"trackLots":true}),
            ),
            (
                "erp_lot_create",
                json!({"productId":"1","lotCode":"L","expiresOn":"2028-02-29"}),
            ),
            (
                "erp_sales_order_create",
                json!({"orderNumber":"SO","partyId":"2",
                "currencyCode":"CNY","totalMinor":125,"marginMinor":-25}),
            ),
            (CONFIRM, json!({"orderId":"9223372036854775807"})),
            (
                "erp_purchase_order_create",
                json!({"poNumber":"PO","partyId":"3",
                "currencyCode":"CNY","totalMinor":125}),
            ),
            ("erp_purchase_order_approve", json!({"poId":"4"})),
            (
                "erp_stock_move_post",
                json!({"productId":"5","warehouseId":"6","lotId":null,
                "moveKind":"receipt","qtyMilli":500,"unitCostMinor":125,"referenceKey":"R1","poId":"7"}),
            ),
            (
                "erp_vendor_bill_three_way_match",
                json!({"poId":"8","invoiceNumber":"BILL",
                "partyId":"9","currencyCode":"CNY","totalMinor":9007199254740993_i64,"qtyMilli":1000}),
            ),
        ];
        let expected: BTreeSet<_> = ERP_API_CONTRACTS
            .iter()
            .filter(|c| c.migration == 32)
            .map(|c| {
                assert!(!c.default_enabled);
                c.reducer
            })
            .collect();
        assert_eq!(
            cases.iter().map(|(name, _)| *name).collect::<BTreeSet<_>>(),
            expected
        );
        for (name, mut wire) in cases {
            wire["tenantId"] = json!("11");
            wire["companyId"] = json!("22");
            let decode = |value: &Value| {
                Trade::decode(name, &serde_json::to_vec(value).unwrap(), live().scope)
            };
            let decoded = match decode(&wire).unwrap() {
                Trade::WarehouseCreate(d) => serde_json::to_value(d),
                Trade::ProductCreate(d) => serde_json::to_value(d),
                Trade::LotCreate(d) => serde_json::to_value(d),
                Trade::SalesOrderCreate(d) => serde_json::to_value(d),
                Trade::SalesOrderConfirm(d) => serde_json::to_value(d),
                Trade::PurchaseOrderCreate(d) => serde_json::to_value(d),
                Trade::PurchaseOrderApprove(d) => serde_json::to_value(d),
                Trade::StockMovePost(d) => serde_json::to_value(d),
                Trade::VendorBillThreeWayMatch(d) => serde_json::to_value(d),
            };
            assert_eq!(decoded.unwrap(), wire, "{name}");
            for field in ["tenantId", "companyId"] {
                let mut other = wire.clone();
                other[field] = json!("99");
                assert_eq!(decode(&other).err(), Some(StatusCode::FORBIDDEN), "{name}");
            }
        }
    }

    #[test]
    fn product_and_lot_defaults_and_calendar_dates_follow_the_driver() {
        let product = request(
            json!({
                "tenantId":"11","companyId":"22","sku":"A","name":"Item",
                "uom":"ea","costMethod":"fifo","unitCostMinor":50
            })
            .to_string(),
        );
        let decoded = Trade::from_request("erp_product_create", &product, live().scope);
        assert!(matches!(decoded, Ok(Trade::ProductCreate(d)) if !d.track_lots));

        let lot = |wire: &Value| {
            Trade::from_request("erp_lot_create", &request(wire.to_string()), live().scope)
        };
        let mut wire = json!({"tenantId":"11","companyId":"22","productId":"1","lotCode":"A"});
        assert!(matches!(lot(&wire), Ok(Trade::LotCreate(d)) if d.expires_on.is_none()));
        wire["expiresOn"] = json!("2028-02-29");
        assert!(
            matches!(lot(&wire), Ok(Trade::LotCreate(d)) if d.expires_on.as_deref() == Some("2028-02-29"))
        );
        for date in [
            "",
            "0000-01-01",
            "2027-02-29",
            "2028-2-29",
            "2028-02-29T00:00:00Z",
        ] {
            wire["expiresOn"] = json!(date);
            assert_eq!(lot(&wire).err(), Some(StatusCode::BAD_REQUEST));
        }
    }

    #[test]
    fn stock_move_preserves_nullable_lot_and_independent_order_links() {
        let mut wire = json!({
            "tenantId":"11","companyId":"22","productId":"41","warehouseId":"42",
            "qtyMilli":501,"unitCostMinor":901,"referenceKey":"R1","moveKind":"receipt","poId":"44"
        });
        let decode = |value: &Value| {
            Trade::decode(
                api::StockMovePostRequest::CONTRACT.reducer,
                &serde_json::to_vec(value).unwrap(),
                live().scope,
            )
        };
        assert_eq!(decode(&wire).err(), Some(StatusCode::BAD_REQUEST));
        wire["lotId"] = Value::Null;
        let Trade::StockMovePost(receipt) = decode(&wire).unwrap() else {
            panic!()
        };
        let movement = stock_move(&receipt);
        assert_eq!((movement.product_id, movement.warehouse_id), (41, 42));
        assert_eq!(
            (movement.lot_id, movement.po_id, movement.order_id),
            (None, Some(44), None)
        );
        assert_eq!((movement.qty_milli, movement.unit_cost_minor), (501, 901));
        assert_eq!(
            (movement.move_kind, movement.reference_key),
            ("receipt", "R1")
        );

        wire["lotId"] = json!("43");
        wire["poId"] = Value::Null;
        wire["orderId"] = json!("45");
        wire["moveKind"] = json!("delivery");
        let Trade::StockMovePost(delivery) = decode(&wire).unwrap() else {
            panic!()
        };
        let movement = stock_move(&delivery);
        assert_eq!(
            (movement.lot_id, movement.po_id, movement.order_id),
            (Some(43), None, Some(45))
        );
        assert_eq!(movement.move_kind, "delivery");
    }

    #[test]
    fn only_committed_results_emit_the_contract_scalar() {
        let warehouse = api::WarehouseCreateRequest {
            tenant_id: 11,
            company_id: 22,
            code: "WH".into(),
            name: "Main".into(),
        };
        let id = finish(&warehouse, CommandOutcome::Committed(i64::MAX), Id);
        assert_eq!(id.status(), StatusCode::OK);
        assert_eq!(id.headers()[header::CONTENT_TYPE], "application/json");
        assert_eq!(id.headers()[header::CACHE_CONTROL], "no-store");
        assert_eq!(id.body().as_ref(), br#""9223372036854775807""#);
        assert_problem(&finish(&warehouse, CommandOutcome::Committed(0), Id), 500);

        let dto: api::SalesOrderConfirmRequest = parse_json(ORDER.as_bytes()).unwrap();
        let done = finish(&dto, CommandOutcome::Committed(()), std::convert::identity);
        assert_eq!(done.status(), StatusCode::OK);
        assert_eq!(done.body().as_ref(), b"null");
        let unknown = finish(
            &dto,
            CommandOutcome::Unknown {
                operation: OperationId([5; 16]),
            },
            std::convert::identity,
        );
        let fields = assert_problem(&unknown, 503);
        assert_eq!(fields["retryable"], false);
        assert_eq!(fields["detail"], "commit outcome unknown");
        assert!(fields.get("operation").is_none());
    }

    #[test]
    fn rollbacks_do_not_leak_diagnostics_or_report_success() {
        let dto: api::SalesOrderConfirmRequest = parse_json(ORDER.as_bytes()).unwrap();
        for (code, status) in [
            ("42501", 403),
            ("BZ040", 400),
            ("BZ041", 400),
            ("23514", 400),
            ("23505", 409),
            ("XX000", 500),
        ] {
            let failure = StatementFailure {
                sqlstate: Some(code.into()),
                message: "private message".into(),
                hint: Some("private hint".into()),
            };
            for reason in [
                Rejection::Statement(failure.clone()),
                Rejection::Body(failure),
            ] {
                let reply = finish(
                    &dto,
                    CommandOutcome::RolledBack(reason),
                    std::convert::identity,
                );
                let fields = assert_problem(&reply, status);
                assert!(!fields.to_string().contains("private"));
                assert!(!fields.to_string().contains(code));
            }
        }
        for reason in [
            Rejection::Unavailable,
            Rejection::CommitRefused("40001".into()),
        ] {
            let reply = finish(
                &dto,
                CommandOutcome::RolledBack(reason),
                std::convert::identity,
            );
            assert_eq!(assert_problem(&reply, 503)["detail"], "service unavailable");
        }
    }
}

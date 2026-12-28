//! V032 trade and inventory commands. PostgreSQL owns permissions, transitions,
//! exact matching, audit and notification. Each command consumes one envelope.
#![forbid(unsafe_code)]

use crate::{AppPool, CommandOutcome, Param, Rejection, Row, StatementFailure, Type, VerifiedUser};
use setjoin_contracts::{command::CommandEnvelope, rfc3339};
use setjoin_db::erp_company_tx::{Access, CompanyTx, SessionGucs, ENTER_SQL};
use std::time::Instant;

/// Supply the company and selected role from the authenticated session.
/// The pool installs the verified actor independently of the requested IDs.
pub struct TradeCommand<'a, C> {
    pub pool: &'a AppPool,
    pub principal: &'a VerifiedUser,
    pub company: CompanyTx<'a>,
    pub envelope: CommandEnvelope<C>,
    pub deadline: Instant,
}

#[derive(Clone, Copy)]
pub struct StockMove<'a> {
    pub product_id: i64,
    pub warehouse_id: i64,
    pub lot_id: Option<i64>,
    pub move_kind: &'a str,
    pub qty_milli: i64,
    pub unit_cost_minor: i64,
    pub reference_key: &'a str,
    pub po_id: Option<i64>,
    pub order_id: Option<i64>,
}

fn one(rows: &[Row]) -> Result<&Row, StatementFailure> {
    match rows {
        [row] => Ok(row),
        _ => Err(StatementFailure::refused("expected one ERP result")),
    }
}

fn id(row: &Row) -> Result<i64, StatementFailure> {
    row.try_get(0).map_err(|e| StatementFailure::from_db(&e))
}

fn void(row: &Row) -> Result<(), StatementFailure> {
    match row.columns() {
        [column] if column.type_() == &Type::VOID => Ok(()),
        _ => Err(StatementFailure::refused("expected void ERP result")),
    }
}

fn valid_expiry(expires_on: Option<&str>) -> bool {
    expires_on.is_none_or(|date| {
        // Reuse the strict calendar checks, excluding year zero for PostgreSQL.
        date.len() == 10
            && rfc3339::parse_strict(&format!("{date}T00:00:00Z")).is_some_and(|p| p.year > 0)
    })
}

impl<C> TradeCommand<'_, C> {
    async fn call<T>(
        self,
        sql: &'static str,
        args: &[Param<'_>],
        decode: fn(&Row) -> Result<T, StatementFailure>,
    ) -> CommandOutcome<T, StatementFailure> {
        self.pool
            .run_user_write(&self.envelope, self.principal, self.deadline, async |tx| {
                // ENTER_SQL is SELECT public.erp_company_tx_enter($1, $2).
                let [tenant, company] = self
                    .company
                    .entry_parameters(ENTER_SQL)
                    .map_err(|_| StatementFailure::refused("invalid company entry"))?;
                let mut params: Vec<Param<'_>> =
                    vec![(&tenant, Type::INT8), (&company, Type::INT8)];
                let entry = tx.query(ENTER_SQL, &params).await?;
                let roles: Vec<String> = one(&entry)?
                    .try_get(0)
                    .map_err(|e| StatementFailure::from_db(&e))?;
                let session = tx
                    .query(
                        "SELECT current_setting('app.current_tenant_id', true),
                            current_setting('app.current_company_id', true),
                            current_setting('app.current_user_id', true),
                            current_setting('app.erp_company_tx', true),
                            current_setting('transaction_read_only')::boolean",
                        &[],
                    )
                    .await?;
                let row = one(&session)?;
                let failure = |e| StatementFailure::from_db(&e);
                let gucs = SessionGucs {
                    current_tenant_id: row.try_get(0).map_err(failure)?,
                    current_company_id: row.try_get(1).map_err(failure)?,
                    current_user_id: row.try_get(2).map_err(failure)?,
                    erp_company_tx: row.try_get(3).map_err(failure)?,
                    transaction_read_only: row.try_get(4).map_err(failure)?,
                };
                let roles: Vec<_> = roles.iter().map(String::as_str).collect();
                self.company
                    .check_session(&gucs, &roles, Access::Write)
                    .map_err(|_| StatementFailure::refused("ERP company scope denied"))?;

                params.extend_from_slice(args);
                let rows = tx.query(sql, &params).await?;
                decode(one(&rows)?)
            })
            .await
    }

    pub async fn erp_warehouse_create(
        self,
        code: &str,
        name: &str,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.call(
            "SELECT public.erp_warehouse_create($1, $2, $3, $4)",
            &[(&code, Type::TEXT), (&name, Type::TEXT)],
            id,
        )
        .await
    }

    pub async fn erp_product_create(
        self,
        sku: &str,
        name: &str,
        uom: &str,
        cost_method: &str,
        unit_cost_minor: i64,
        track_lots: bool,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.call(
            "SELECT public.erp_product_create($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                (&sku, Type::TEXT),
                (&name, Type::TEXT),
                (&uom, Type::TEXT),
                (&cost_method, Type::TEXT),
                (&unit_cost_minor, Type::INT8),
                (&track_lots, Type::BOOL),
            ],
            id,
        )
        .await
    }

    /// Accept only a calendar date in YYYY-MM-DD form or no expiry.
    pub async fn erp_lot_create(
        self,
        product_id: i64,
        lot_code: &str,
        expires_on: Option<&str>,
    ) -> CommandOutcome<i64, StatementFailure> {
        if !valid_expiry(expires_on) {
            return CommandOutcome::RolledBack(Rejection::Body(StatementFailure::refused(
                "invalid lot expiry date",
            )));
        }
        self.call(
            "SELECT public.erp_lot_create($1, $2, $3, $4, $5::text::date)",
            &[
                (&product_id, Type::INT8),
                (&lot_code, Type::TEXT),
                (&expires_on, Type::TEXT),
            ],
            id,
        )
        .await
    }

    pub async fn erp_sales_order_create(
        self,
        order_number: &str,
        party_id: i64,
        currency_code: &str,
        total_minor: i64,
        margin_minor: i64,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.call(
            "SELECT public.erp_sales_order_create($1, $2, $3, $4, $5, $6, $7)",
            &[
                (&order_number, Type::TEXT),
                (&party_id, Type::INT8),
                (&currency_code, Type::TEXT),
                (&total_minor, Type::INT8),
                (&margin_minor, Type::INT8),
            ],
            id,
        )
        .await
    }

    pub async fn erp_sales_order_confirm(
        self,
        order_id: i64,
    ) -> CommandOutcome<(), StatementFailure> {
        self.call(
            "SELECT public.erp_sales_order_confirm($1, $2, $3)",
            &[(&order_id, Type::INT8)],
            void,
        )
        .await
    }

    pub async fn erp_purchase_order_create(
        self,
        po_number: &str,
        party_id: i64,
        currency_code: &str,
        total_minor: i64,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.call(
            "SELECT public.erp_purchase_order_create($1, $2, $3, $4, $5, $6)",
            &[
                (&po_number, Type::TEXT),
                (&party_id, Type::INT8),
                (&currency_code, Type::TEXT),
                (&total_minor, Type::INT8),
            ],
            id,
        )
        .await
    }

    pub async fn erp_purchase_order_approve(
        self,
        po_id: i64,
    ) -> CommandOutcome<(), StatementFailure> {
        self.call(
            "SELECT public.erp_purchase_order_approve($1, $2, $3)",
            &[(&po_id, Type::INT8)],
            void,
        )
        .await
    }

    pub async fn erp_stock_move_post(
        self,
        movement: StockMove<'_>,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.call(
            "SELECT public.erp_stock_move_post($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)",
            &[
                (&movement.product_id, Type::INT8),
                (&movement.warehouse_id, Type::INT8),
                (&movement.lot_id, Type::INT8),
                (&movement.move_kind, Type::TEXT),
                (&movement.qty_milli, Type::INT8),
                (&movement.unit_cost_minor, Type::INT8),
                (&movement.reference_key, Type::TEXT),
                (&movement.po_id, Type::INT8),
                (&movement.order_id, Type::INT8),
            ],
            id,
        )
        .await
    }

    pub async fn erp_vendor_bill_three_way_match(
        self,
        po_id: i64,
        invoice_number: &str,
        party_id: i64,
        currency_code: &str,
        total_minor: i64,
        qty_milli: i64,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.call(
            "SELECT public.erp_vendor_bill_three_way_match($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                (&po_id, Type::INT8),
                (&invoice_number, Type::TEXT),
                (&party_id, Type::INT8),
                (&currency_code, Type::TEXT),
                (&total_minor, Type::INT8),
                (&qty_milli, Type::INT8),
            ],
            id,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::valid_expiry;

    #[test]
    fn lot_expiry_requires_a_canonical_calendar_date() {
        assert!(valid_expiry(None));
        for date in ["0001-01-01", "2000-02-29", "2024-02-29", "9999-12-31"] {
            assert!(valid_expiry(Some(date)), "{date:?}");
        }
        for date in [
            "",
            "today",
            "tomorrow",
            "infinity",
            "0000-01-01",
            "1900-02-29",
            "2023-02-29",
            "2024-00-01",
            "2024-13-01",
            "2024-01-00",
            "2024-04-31",
            "2024-1-01",
            "2024-01-1",
            "2024/01/01",
            " 2024-01-01",
            "2024-01-01 ",
            "2024-01-01T00:00:00Z",
        ] {
            assert!(!valid_expiry(Some(date)), "{date:?}");
        }
    }
}

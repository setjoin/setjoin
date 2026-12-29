//! V033 operations and CN governance on an authenticated application transaction.
#![forbid(unsafe_code)]

use crate::erp_v031_accounting::PostingDate;
use crate::{
    AppPool, CommandOutcome, Param, ReadWrite, Row, StatementFailure, Type, UserTx, VerifiedUser,
};
use setjoin_contracts::command::CommandEnvelope;
use std::time::Instant;

/// The company binding is fixed for the lifetime of the transaction.
pub struct OpsCnTx<'a> {
    tx: &'a mut UserTx<ReadWrite>,
    tenant_id: i64,
    company_id: i64,
}

/// Enter CompanyTx after the pool installs the verified actor. The pool owns
/// rollback, commit and the distinction between refusal and unknown outcome.
pub async fn run<C, T>(
    pool: &AppPool,
    envelope: &CommandEnvelope<C>,
    principal: &VerifiedUser,
    deadline: Instant,
    tenant_id: i64,
    company_id: i64,
    body: impl AsyncFnOnce(OpsCnTx<'_>) -> Result<T, StatementFailure>,
) -> CommandOutcome<T, StatementFailure> {
    pool.run_user_write(envelope, principal, deadline, async move |tx| {
        tx.query(
            "SELECT public.erp_company_tx_enter($1, $2)",
            &[(&tenant_id, Type::INT8), (&company_id, Type::INT8)],
        )
        .await?;
        body(OpsCnTx {
            tx,
            tenant_id,
            company_id,
        })
        .await
    })
    .await
}

impl OpsCnTx<'_> {
    async fn call(
        &mut self,
        sql: &'static str,
        args: &[Param<'_>],
    ) -> Result<Row, StatementFailure> {
        let mut params: Vec<Param<'_>> = Vec::with_capacity(2 + args.len());
        params.push((&self.tenant_id, Type::INT8));
        params.push((&self.company_id, Type::INT8));
        params.extend_from_slice(args);
        let mut rows = self.tx.query(sql, &params).await?;
        match rows.pop() {
            Some(row) if rows.is_empty() && row.len() == 1 => Ok(row),
            _ => Err(StatementFailure::refused("expected one ERP reducer result")),
        }
        .inspect_err(|error| self.tx.record_statement_failure(error))
    }

    async fn void(
        &mut self,
        sql: &'static str,
        args: &[Param<'_>],
    ) -> Result<(), StatementFailure> {
        let row = self.call(sql, args).await?;
        if row.columns()[0].type_() != &Type::VOID {
            let error = StatementFailure::refused("expected void ERP result");
            self.tx.record_statement_failure(&error);
            return Err(error);
        }
        Ok(())
    }

    async fn id(&mut self, sql: &'static str, args: &[Param<'_>]) -> Result<i64, StatementFailure> {
        self.call(sql, args)
            .await?
            .try_get(0)
            .map_err(|e| StatementFailure::from_db(&e))
            .inspect_err(|error| self.tx.record_statement_failure(error))
    }

    pub async fn erp_bom_edge_add(
        &mut self,
        parent_product_id: i64,
        component_product_id: i64,
        qty_milli: i64,
    ) -> Result<(), StatementFailure> {
        self.void(
            "SELECT public.erp_bom_edge_add($1, $2, $3, $4, $5)",
            &[
                (&parent_product_id, Type::INT8),
                (&component_product_id, Type::INT8),
                (&qty_milli, Type::INT8),
            ],
        )
        .await
    }

    pub async fn erp_expense_claim_submit(
        &mut self,
        total_minor: i64,
        currency_code: &str,
        receipt_sha256: &str,
    ) -> Result<i64, StatementFailure> {
        self.id(
            "SELECT public.erp_expense_claim_submit($1, $2, $3, $4, $5)",
            &[
                (&total_minor, Type::INT8),
                (&currency_code, Type::TEXT),
                (&receipt_sha256, Type::TEXT),
            ],
        )
        .await
    }

    pub async fn erp_expense_claim_approve(
        &mut self,
        claim_id: i64,
    ) -> Result<(), StatementFailure> {
        self.void(
            "SELECT public.erp_expense_claim_approve($1, $2, $3)",
            &[(&claim_id, Type::INT8)],
        )
        .await
    }

    /// Supply the work date in ISO calendar form (YYYY-MM-DD).
    pub async fn erp_timesheet_log(
        &mut self,
        employee_user_id: i64,
        work_date: &str,
        minutes: i32,
        billable: bool,
        note_ref_id: Option<&str>,
    ) -> Result<i64, StatementFailure> {
        self.id(
            "SELECT public.erp_timesheet_log($1, $2, $3, $4, $5, $6, $7)",
            &[
                (&employee_user_id, Type::INT8),
                (&PostingDate(work_date), Type::DATE),
                (&minutes, Type::INT4),
                (&billable, Type::BOOL),
                (&note_ref_id, Type::TEXT),
            ],
        )
        .await
    }

    pub async fn erp_jurisdiction_pack_activate(
        &mut self,
        pack_code: &str,
        pack_version: &str,
    ) -> Result<(), StatementFailure> {
        self.void(
            "SELECT public.erp_jurisdiction_pack_activate($1, $2, $3, $4)",
            &[(&pack_code, Type::TEXT), (&pack_version, Type::TEXT)],
        )
        .await
    }

    /// Supply the statement date in ISO calendar form (YYYY-MM-DD).
    pub async fn erp_bank_statement_import(
        &mut self,
        external_ref: &str,
        statement_date: &str,
        amount_minor: i64,
        currency_code: &str,
        format_kind: &str,
        reconciled_invoice_id: Option<i64>,
    ) -> Result<i64, StatementFailure> {
        self.id(
            "SELECT public.erp_bank_statement_import($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                (&external_ref, Type::TEXT),
                (&PostingDate(statement_date), Type::DATE),
                (&amount_minor, Type::INT8),
                (&currency_code, Type::TEXT),
                (&format_kind, Type::TEXT),
                (&reconciled_invoice_id, Type::INT8),
            ],
        )
        .await
    }

    pub async fn erp_subscription_transition(
        &mut self,
        sub_id: i64,
        state: &str,
    ) -> Result<(), StatementFailure> {
        self.void(
            "SELECT public.erp_subscription_transition($1, $2, $3, $4)",
            &[(&sub_id, Type::INT8), (&state, Type::TEXT)],
        )
        .await
    }

    pub async fn erp_cn_einvoice_issue(
        &mut self,
        invoice_id: i64,
        fapiao_code: &str,
        fapiao_number: &str,
        vat_rate_bp: i32,
        is_red_letter: bool,
    ) -> Result<i64, StatementFailure> {
        self.id(
            "SELECT public.erp_cn_einvoice_issue($1, $2, $3, $4, $5, $6, $7)",
            &[
                (&invoice_id, Type::INT8),
                (&fapiao_code, Type::TEXT),
                (&fapiao_number, Type::TEXT),
                (&vat_rate_bp, Type::INT4),
                (&is_red_letter, Type::BOOL),
            ],
        )
        .await
    }

    pub async fn erp_cn_seal_record(
        &mut self,
        seal_kind: &str,
        contract_digest_sha256: &str,
        requested_by: i64,
    ) -> Result<i64, StatementFailure> {
        self.id(
            "SELECT public.erp_cn_seal_record($1, $2, $3, $4, $5)",
            &[
                (&seal_kind, Type::TEXT),
                (&contract_digest_sha256, Type::TEXT),
                (&requested_by, Type::INT8),
            ],
        )
        .await
    }
}

#[cfg(test)]
#[tokio::test]
async fn caught_ops_cn_result_error_rolls_back() {
    crate::tests::assert_erp_result_rollback(33, ("SELECT $1 + $2", 3), async |tx, scope, sql| {
        OpsCnTx {
            tx,
            tenant_id: scope.tenant_id.get(),
            company_id: scope.company_id.get(),
        }
        .id(sql, &[])
        .await
    })
    .await;
}

#[cfg(test)]
#[tokio::test]
async fn caught_ops_cn_void_result_error_rolls_back() {
    let valid = ("SELECT pg_catalog.pg_sleep(0) WHERE $1 < $2", ());
    crate::tests::assert_erp_result_rollback(33, valid, async |tx, scope, sql| {
        OpsCnTx {
            tx,
            tenant_id: scope.tenant_id.get(),
            company_id: scope.company_id.get(),
        }
        .void(sql, &[])
        .await
    })
    .await;
}

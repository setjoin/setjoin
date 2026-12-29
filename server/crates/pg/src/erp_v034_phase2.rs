//! V034 reducers. Company entry and the command share a verified user transaction.
#![forbid(unsafe_code)]

use crate::erp_v031_accounting::PostingDate;
use crate::{AppPool, CommandOutcome, Param, Row, StatementFailure, Type, VerifiedUser};
use setjoin_contracts::command::CommandEnvelope;
use std::time::{Instant, SystemTime};

const ENTER: &str = "SELECT public.erp_company_tx_enter($1, $2)";

/// Use tenant and company IDs from trusted session and store state.
/// PostgreSQL rechecks live membership on every operation.
#[derive(Clone, Copy)]
pub struct Phase2<'a> {
    pool: &'a AppPool,
    user: &'a VerifiedUser,
    tenant_id: i64,
    company_id: i64,
}

/// One attempt, with the caller's operation ID, authority and deadline.
pub struct Phase2Command<'a, C> {
    scope: Phase2<'a>,
    envelope: CommandEnvelope<C>,
    deadline: Instant,
}

#[derive(Debug, PartialEq, Eq)]
pub struct ConsolidationTotals {
    pub currency_code: String,
    pub debit_minor: i128,
    pub credit_minor: i128,
}

impl<'a> Phase2<'a> {
    pub fn new(pool: &'a AppPool, user: &'a VerifiedUser, tenant_id: i64, company_id: i64) -> Self {
        Self {
            pool,
            user,
            tenant_id,
            company_id,
        }
    }

    pub fn command<C>(
        self,
        envelope: CommandEnvelope<C>,
        deadline: Instant,
    ) -> Phase2Command<'a, C> {
        Phase2Command {
            scope: self,
            envelope,
            deadline,
        }
    }

    fn params(&self) -> [Param<'_>; 2] {
        [
            (&self.tenant_id, Type::INT8),
            (&self.company_id, Type::INT8),
        ]
    }

    /// A missing or foreign anchor yields no row. The aggregate is NUMERIC
    /// because a sum of bigint amounts can exceed i64. Decode it exactly.
    pub async fn erp_group_consolidation_totals(
        &self,
        group_id: i64,
    ) -> Result<Option<ConsolidationTotals>, StatementFailure> {
        let mut tx = self.pool.begin_user_read(self.user).await?;
        let scope = self.params();
        tx.query(ENTER, &scope).await?;
        let [tenant, company] = scope;
        let rows = tx
            .query(
                "SELECT currency_code, debit_minor::text, credit_minor::text \
                 FROM public.erp_group_consolidation_totals($1, $2, $3)",
                &[tenant, company, (&group_id, Type::INT8)],
            )
            .await?;
        let totals = match rows.as_slice() {
            [] => None,
            [row] => Some(ConsolidationTotals {
                currency_code: row.try_get(0).map_err(|e| StatementFailure::from_db(&e))?,
                debit_minor: amount(row, 1)?,
                credit_minor: amount(row, 2)?,
            }),
            _ => return Err(StatementFailure::refused("multiple consolidation totals")),
        };
        tx.finish().await?;
        Ok(totals)
    }
}

fn amount(row: &Row, column: usize) -> Result<i128, StatementFailure> {
    row.try_get::<_, &str>(column)
        .map_err(|e| StatementFailure::from_db(&e))?
        .parse()
        .map_err(|_| StatementFailure::refused("invalid consolidation amount"))
}

fn bigint(row: &Row) -> Result<i64, StatementFailure> {
    row.try_get(0).map_err(|e| StatementFailure::from_db(&e))
}

fn void(row: &Row) -> Result<(), StatementFailure> {
    if row
        .columns()
        .first()
        .is_some_and(|c| c.type_() == &Type::VOID)
    {
        Ok(())
    } else {
        Err(StatementFailure::refused("expected void reducer result"))
    }
}

impl<C> Phase2Command<'_, C> {
    async fn write<T>(
        self,
        sql: &'static str,
        args: &[Param<'_>],
        decode: fn(&Row) -> Result<T, StatementFailure>,
    ) -> CommandOutcome<T, StatementFailure> {
        let scope = self.scope;
        scope
            .pool
            .run_user_write(&self.envelope, scope.user, self.deadline, async |tx| {
                let mut params = Vec::with_capacity(2 + args.len());
                params.extend(scope.params());
                tx.query(ENTER, &params).await?;
                params.extend_from_slice(args);
                let rows = tx.query(sql, &params).await?;
                match rows.as_slice() {
                    [row] => decode(row),
                    _ => Err(StatementFailure::refused("expected one ERP reducer result")),
                }
            })
            .await
    }

    pub async fn erp_migration_batch_create(
        self,
        source_ref: &str,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.write(
            "SELECT public.erp_migration_batch_create($1, $2, $3)",
            &[(&source_ref, Type::TEXT)],
            bigint,
        )
        .await
    }

    pub async fn erp_migration_mapping_add(
        self,
        batch_id: i64,
        entity_kind: &str,
        legacy_id: &str,
        target_id: i64,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.write(
            "SELECT public.erp_migration_mapping_add($1, $2, $3, $4, $5, $6)",
            &[
                (&batch_id, Type::INT8),
                (&entity_kind, Type::TEXT),
                (&legacy_id, Type::TEXT),
                (&target_id, Type::INT8),
            ],
            bigint,
        )
        .await
    }

    pub async fn erp_migration_batch_transition(
        self,
        batch_id: i64,
        state: &str,
    ) -> CommandOutcome<(), StatementFailure> {
        self.write(
            "SELECT public.erp_migration_batch_transition($1, $2, $3, $4)",
            &[(&batch_id, Type::INT8), (&state, Type::TEXT)],
            void,
        )
        .await
    }

    pub async fn erp_consolidation_group_create(
        self,
        group_code: &str,
        currency_code: &str,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.write(
            "SELECT public.erp_consolidation_group_create($1, $2, $3, $4)",
            &[(&group_code, Type::TEXT), (&currency_code, Type::TEXT)],
            bigint,
        )
        .await
    }

    pub async fn erp_intercompany_elimination_post(
        self,
        group_id: i64,
        counterparty_company_id: i64,
        reference_key: &str,
        debit_minor: i64,
        credit_minor: i64,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.write(
            "SELECT public.erp_intercompany_elimination_post($1, $2, $3, $4, $5, $6, $7)",
            &[
                (&group_id, Type::INT8),
                (&counterparty_company_id, Type::INT8),
                (&reference_key, Type::TEXT),
                (&debit_minor, Type::INT8),
                (&credit_minor, Type::INT8),
            ],
            bigint,
        )
        .await
    }

    pub async fn erp_fixed_asset_register(
        self,
        asset_code: &str,
        acquisition_cost_minor: i64,
        salvage_value_minor: i64,
        useful_life_months: i32,
        depreciation_method: &str,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.write(
            "SELECT public.erp_fixed_asset_register($1, $2, $3, $4, $5, $6, $7)",
            &[
                (&asset_code, Type::TEXT),
                (&acquisition_cost_minor, Type::INT8),
                (&salvage_value_minor, Type::INT8),
                (&useful_life_months, Type::INT4),
                (&depreciation_method, Type::TEXT),
            ],
            bigint,
        )
        .await
    }

    /// Returns cumulative depreciation in minor units.
    pub async fn erp_fixed_asset_depreciate(
        self,
        asset_id: i64,
        month: i32,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.write(
            "SELECT public.erp_fixed_asset_depreciate($1, $2, $3, $4)",
            &[(&asset_id, Type::INT8), (&month, Type::INT4)],
            bigint,
        )
        .await
    }

    /// Period boundaries are ISO calendar dates, cast to DATE by PostgreSQL.
    pub async fn erp_payroll_run_prepare(
        self,
        period_start: &str,
        period_end: &str,
        gross_minor: i64,
        social_minor: i64,
        tax_minor: i64,
        net_minor: i64,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.write(
            "SELECT public.erp_payroll_run_prepare($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                (&PostingDate(period_start), Type::DATE),
                (&PostingDate(period_end), Type::DATE),
                (&gross_minor, Type::INT8),
                (&social_minor, Type::INT8),
                (&tax_minor, Type::INT8),
                (&net_minor, Type::INT8),
            ],
            bigint,
        )
        .await
    }

    pub async fn erp_payroll_run_approve(
        self,
        run_id: i64,
    ) -> CommandOutcome<(), StatementFailure> {
        self.write(
            "SELECT public.erp_payroll_run_approve($1, $2, $3)",
            &[(&run_id, Type::INT8)],
            void,
        )
        .await
    }

    pub async fn erp_helpdesk_ticket_create(
        self,
        subject: &str,
        priority: &str,
        due_at: SystemTime,
        assignee_user_id: i64,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.write(
            "SELECT public.erp_helpdesk_ticket_create($1, $2, $3, $4, $5, $6)",
            &[
                (&subject, Type::TEXT),
                (&priority, Type::TEXT),
                (&due_at, Type::TIMESTAMPTZ),
                (&assignee_user_id, Type::INT8),
            ],
            bigint,
        )
        .await
    }

    pub async fn erp_helpdesk_ticket_transition(
        self,
        ticket_id: i64,
        state: &str,
    ) -> CommandOutcome<(), StatementFailure> {
        self.write(
            "SELECT public.erp_helpdesk_ticket_transition($1, $2, $3, $4)",
            &[(&ticket_id, Type::INT8), (&state, Type::TEXT)],
            void,
        )
        .await
    }

    pub async fn erp_custom_field_define(
        self,
        entity_kind: &str,
        field_key: &str,
        field_type: &str,
    ) -> CommandOutcome<i64, StatementFailure> {
        self.write(
            "SELECT public.erp_custom_field_define($1, $2, $3, $4, $5)",
            &[
                (&entity_kind, Type::TEXT),
                (&field_key, Type::TEXT),
                (&field_type, Type::TEXT),
            ],
            bigint,
        )
        .await
    }
}

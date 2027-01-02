//! V031 accounting commands in a single authenticated CompanyTx.
//! PostgreSQL owns membership, field constraints, balancing, fiscal locks and audit.
#![forbid(unsafe_code)]

use crate::{
    AppPool, CommandOutcome, Param, ReadWrite, Row, StatementFailure, ToSql, Type, UserTx,
    VerifiedUser,
};
use setjoin_contracts::{command::CommandEnvelope, erp_contracts::CompanyTxScope};
use setjoin_db::erp_company_tx::{Access, CompanyTx, SessionGucs, ENTER_SQL};
use std::{error::Error, fmt::Write, time::Instant};
use tokio_postgres::types::{private::BytesMut, to_sql_checked, Format, FromSqlOwned, IsNull};

pub struct Party<'a> {
    pub code: &'a str,
    pub legal_name: &'a str,
    pub tax_id: Option<&'a str>,
    pub is_customer: bool,
    pub is_vendor: bool,
    pub currency_code: &'a str,
}

/// Minor units are exact signed bigints. V031 requires one positive side per line.
#[derive(Clone, Copy, Debug)]
pub struct JournalLine {
    pub account_id: i64,
    pub party_id: Option<i64>,
    pub debit_minor: i64,
    pub credit_minor: i64,
}

/// The callback receives this handle only after PostgreSQL accepts the company binding.
pub struct AccountingTx<'a> {
    tx: &'a mut UserTx<ReadWrite>,
    scope: CompanyTxScope,
}

impl AppPool {
    /// Use trusted session/store scope. Propagate the command's terminal outcome,
    /// including an unknown commit, without retrying an accounting mutation.
    pub async fn run_erp_v031<C, T, F>(
        &self,
        envelope: &CommandEnvelope<C>,
        principal: &VerifiedUser,
        scope: CompanyTxScope,
        deadline: Instant,
        body: F,
    ) -> CommandOutcome<T, StatementFailure>
    where
        F: AsyncFnOnce(&mut AccountingTx<'_>) -> Result<T, StatementFailure>,
    {
        self.run_user_write(envelope, principal, deadline, async move |tx| {
            if scope.actor != tx.actor() {
                return Err(StatementFailure::refused("ERP actor mismatch"));
            }
            let mut accounting = AccountingTx { tx, scope };
            accounting.enter().await?;
            body(&mut accounting).await
        })
        .await
    }
}

impl AccountingTx<'_> {
    async fn enter(&mut self) -> Result<(), StatementFailure> {
        let roles: Vec<String> = self.scalar(ENTER_SQL, &[]).await?;
        let observed = self
            .tx
            .query(
                "SELECT current_setting('app.current_tenant_id', true),
                        current_setting('app.current_company_id', true),
                        current_setting('app.current_user_id', true),
                        current_setting('app.erp_company_tx', true),
                        current_setting('transaction_read_only')::boolean,
                        public.erp_current_company_roles()",
                &[],
            )
            .await?;
        let [row] = observed.as_slice() else {
            return Err(StatementFailure::refused("expected one ERP session"));
        };
        let decode = |e| StatementFailure::from_db(&e);
        let gucs = SessionGucs {
            current_tenant_id: row.try_get(0).map_err(decode)?,
            current_company_id: row.try_get(1).map_err(decode)?,
            current_user_id: row.try_get(2).map_err(decode)?,
            erp_company_tx: row.try_get(3).map_err(decode)?,
            transaction_read_only: row.try_get(4).map_err(decode)?,
        };
        let live: Option<Vec<String>> = row.try_get(5).map_err(decode)?;
        if live.as_ref() != Some(&roles) {
            return Err(StatementFailure::refused(
                "ERP membership changed during entry",
            ));
        }

        // CompanyTxScope carries IDs only. Prefer the ordinary accounting role
        // when both are held. Reducers still enforce admin-only transitions.
        let roles: Vec<_> = roles.iter().map(String::as_str).collect();
        let role = ["accountant", "company_admin"]
            .into_iter()
            .find(|role| roles.contains(role))
            .ok_or_else(|| StatementFailure::refused("missing ERP accounting role"))?;
        let company = CompanyTx::new(
            &self.scope.tenant_id.get().to_string(),
            &self.scope.company_id.get().to_string(),
            &self.tx.actor().get().to_string(),
            role,
        )
        .map_err(|_| StatementFailure::refused("invalid ERP company scope"))?;
        company
            .check_session(&gucs, &roles, Access::Write)
            .map_err(|_| StatementFailure::refused("ERP company scope denied"))
    }

    // Entry and every reducer receive exactly the same first two parameters.
    async fn call(
        &mut self,
        sql: &'static str,
        args: &[Param<'_>],
    ) -> Result<Row, StatementFailure> {
        let tenant = self.scope.tenant_id.get();
        let company = self.scope.company_id.get();
        let mut params: Vec<Param<'_>> = vec![(&tenant, Type::INT8), (&company, Type::INT8)];
        params.extend_from_slice(args);
        let mut rows = self.tx.query(sql, &params).await?;
        match rows.pop() {
            Some(row) if rows.is_empty() && row.len() == 1 => Ok(row),
            _ => Err(StatementFailure::refused("expected one ERP reducer result")),
        }
        .inspect_err(|error| self.tx.record_statement_failure(error))
    }

    async fn scalar<T: FromSqlOwned>(
        &mut self,
        sql: &'static str,
        args: &[Param<'_>],
    ) -> Result<T, StatementFailure> {
        self.call(sql, args)
            .await?
            .try_get(0)
            .map_err(|e| StatementFailure::from_db(&e))
            .inspect_err(|error| self.tx.record_statement_failure(error))
    }

    pub async fn erp_account_create(
        &mut self,
        code: &str,
        name: &str,
        account_type: &str,
    ) -> Result<i64, StatementFailure> {
        self.scalar(
            "SELECT public.erp_account_create($1, $2, $3, $4, $5)",
            &[
                (&code, Type::TEXT),
                (&name, Type::TEXT),
                (&account_type, Type::TEXT),
            ],
        )
        .await
    }

    pub async fn erp_journal_create(
        &mut self,
        code: &str,
        name: &str,
        journal_kind: &str,
    ) -> Result<i64, StatementFailure> {
        self.scalar(
            "SELECT public.erp_journal_create($1, $2, $3, $4, $5)",
            &[
                (&code, Type::TEXT),
                (&name, Type::TEXT),
                (&journal_kind, Type::TEXT),
            ],
        )
        .await
    }

    pub async fn erp_party_create(&mut self, party: Party<'_>) -> Result<i64, StatementFailure> {
        self.scalar(
            "SELECT public.erp_party_create($1, $2, $3, $4, $5, $6, $7, $8)",
            &[
                (&party.code, Type::TEXT),
                (&party.legal_name, Type::TEXT),
                (&party.tax_id, Type::TEXT),
                (&party.is_customer, Type::BOOL),
                (&party.is_vendor, Type::BOOL),
                (&party.currency_code, Type::TEXT),
            ],
        )
        .await
    }

    pub async fn erp_sequence_next(
        &mut self,
        series_key: &str,
    ) -> Result<String, StatementFailure> {
        self.scalar(
            "SELECT public.erp_sequence_next($1, $2, $3)",
            &[(&series_key, Type::TEXT)],
        )
        .await
    }

    pub async fn erp_fiscal_period_transition(
        &mut self,
        period_id: i64,
        state: &str,
        reason: Option<&str>,
    ) -> Result<(), StatementFailure> {
        let row = self
            .call(
                "SELECT public.erp_fiscal_period_transition($1, $2, $3, $4, $5)",
                &[
                    (&period_id, Type::INT8),
                    (&state, Type::TEXT),
                    (&reason, Type::TEXT),
                ],
            )
            .await?;
        if row.columns()[0].type_() != &Type::VOID {
            let error = StatementFailure::refused("expected void fiscal transition");
            self.tx.record_statement_failure(&error);
            return Err(error);
        }
        Ok(())
    }

    /// Supply the posting date as YYYY-MM-DD, with no time or zone.
    pub async fn erp_journal_entry_post(
        &mut self,
        journal_id: i64,
        period_id: i64,
        posting_date: &str,
        currency_code: &str,
        lines: &[JournalLine],
    ) -> Result<i64, StatementFailure> {
        self.scalar(
            "SELECT public.erp_journal_entry_post($1, $2, $3, $4, $5, $6, $7)",
            &[
                (&journal_id, Type::INT8),
                (&period_id, Type::INT8),
                (&PostingDate(posting_date), Type::DATE),
                (&currency_code, Type::TEXT),
                (&JournalLines(lines), Type::JSONB),
            ],
        )
        .await
    }

    /// V031 derives the journal, currency and mirrored lines from the original.
    pub async fn erp_journal_entry_reverse(
        &mut self,
        entry_id: i64,
        period_id: i64,
        posting_date: &str,
    ) -> Result<i64, StatementFailure> {
        self.scalar(
            "SELECT public.erp_journal_entry_reverse($1, $2, $3, $4, $5)",
            &[
                (&entry_id, Type::INT8),
                (&period_id, Type::INT8),
                (&PostingDate(posting_date), Type::DATE),
            ],
        )
        .await
    }
}

// Use the date OID with PostgreSQL's text input format. Restrict the spelling
// to ISO dates so relative dates and infinities cannot enter a posting.
#[derive(Debug)]
pub(crate) struct PostingDate<'a>(pub(crate) &'a str);

impl ToSql for PostingDate<'_> {
    fn accepts(ty: &Type) -> bool {
        *ty == Type::DATE
    }

    fn encode_format(&self, _: &Type) -> Format {
        Format::Text
    }

    fn to_sql(&self, _: &Type, out: &mut BytesMut) -> Result<IsNull, Box<dyn Error + Sync + Send>> {
        if self.0.len() != 10
            || !self.0.bytes().enumerate().all(|(i, b)| match i {
                4 | 7 => b == b'-',
                _ => b.is_ascii_digit(),
            })
        {
            return Err("expected YYYY-MM-DD".into());
        }
        out.extend_from_slice(self.0.as_bytes());
        Ok(IsNull::No)
    }

    to_sql_checked!();
}

#[derive(Debug)]
struct JournalLines<'a>(&'a [JournalLine]);

impl ToSql for JournalLines<'_> {
    fn accepts(ty: &Type) -> bool {
        *ty == Type::JSONB
    }

    fn to_sql(&self, _: &Type, out: &mut BytesMut) -> Result<IsNull, Box<dyn Error + Sync + Send>> {
        // JSONB wire version 1 followed by UTF-8 JSON. Only integers are
        // interpolated, so no string escaping or floating point is involved.
        out.extend_from_slice(&[1, b'[']);
        for (index, line) in self.0.iter().enumerate() {
            if index != 0 {
                out.write_char(',')?;
            }
            write!(
                out,
                r#"{{"account_id":{},"debit_minor":{},"credit_minor":{}"#,
                line.account_id, line.debit_minor, line.credit_minor
            )?;
            if let Some(party) = line.party_id {
                write!(out, r#","party_id":{party}"#)?;
            }
            out.write_char('}')?;
        }
        out.write_char(']')?;
        Ok(IsNull::No)
    }

    to_sql_checked!();
}

#[cfg(test)]
#[tokio::test]
async fn caught_accounting_result_error_rolls_back() {
    crate::tests::assert_erp_result_rollback(31, ("SELECT $1 + $2", 3), async |tx, scope, sql| {
        AccountingTx { tx, scope }.scalar::<i64>(sql, &[]).await
    })
    .await;
}

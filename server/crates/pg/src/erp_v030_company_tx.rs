//! V030 company bootstrap and company-scoped reducers on the application pool.
//! Use AppPool::begin_user_read or AppPool::run_user_write for scoped calls.
//! Only the entry reducer installs the company binding.
#![forbid(unsafe_code)]

use crate::{
    operation_hex,
    pipeline::{execute_write_pipeline, EncodedStep, Preamble},
    AppPool, CommandOutcome, Param, ReadOnly, ReadWrite, Rejection, Row, StatementFailure, Type,
    UserTx, VerifiedAdmin,
};
use setjoin_contracts::command::CommandEnvelope;
use setjoin_db::erp_company_tx::{Access, CompanyTx, SessionGucs, ENTER_SQL};
use std::time::Instant;

const ADMIN: &str = "company_admin";
const CONSOLIDATION: &str = "group_consolidation_readonly";

/// The six arguments of public.erp_company_create, in declaration order.
/// The caller supplies the authenticated tenant and a distinct first admin.
pub struct CreateCompany<'a> {
    pub tenant_id: i64,
    pub code: &'a str,
    pub name: &'a str,
    pub currency_code: &'a str,
    pub admin_user_id: i64,
    pub jurisdiction_code: &'a str,
}

impl CreateCompany<'_> {
    fn step(&self, actor: i64) -> Result<EncodedStep, StatementFailure> {
        if self.tenant_id <= 0
            || self.admin_user_id <= 0
            || self.admin_user_id == actor
            || [self.code, self.name, self.jurisdiction_code]
                .iter()
                .any(|s| s.is_empty() || s.trim() != *s || s.chars().any(char::is_control))
            || self.currency_code.len() != 3
            || !self.currency_code.bytes().all(|b| b.is_ascii_uppercase())
        {
            return Err(StatementFailure::refused(
                "invalid company creation arguments",
            ));
        }

        // Bootstrap must run before CompanyTx. The function scan sets the one
        // local tenant GUC before projecting the reducer. The reducer fences
        // domains.write and verifies the actor's domain and the new admin.
        EncodedStep::new_infrastructure(
            "SELECT public.erp_company_create($1, $2, $3, $4, $5, $6) \
             FROM pg_catalog.set_config('app.current_tenant_id', \
                 CASE WHEN EXISTS (SELECT 1 FROM pg_catalog.pg_roles \
                                   WHERE rolname = current_user AND current_user = 'setjoin_app' \
                                     AND session_user = current_user AND NOT rolsuper AND NOT rolbypassrls) \
                      THEN $1::text ELSE '' END, true)",
            &[
                (&self.tenant_id, Type::INT8),
                (&self.code, Type::TEXT),
                (&self.name, Type::TEXT),
                (&self.currency_code, Type::TEXT),
                (&self.admin_user_id, Type::INT8),
                (&self.jurisdiction_code, Type::TEXT),
            ],
        )
    }
}

/// Bootstrap under a verified tenant administrator. V030 writes its own audit.
pub async fn erp_company_create(
    pool: &AppPool,
    admin: &VerifiedAdmin,
    envelope: &CommandEnvelope<CreateCompany<'_>>,
    deadline: Instant,
) -> CommandOutcome<i64, StatementFailure> {
    let step = match envelope.command.step(admin.actor().get()) {
        Ok(step) => step,
        Err(error) => return CommandOutcome::RolledBack(Rejection::Statement(error)),
    };
    let op = operation_hex(envelope.operation);
    let preamble = Preamble {
        actor: admin.actor().decimal(),
        mailbox: String::new(),
        agent_grant_id: String::new(),
        lock_key: Some(format!(
            "setjoin-admin-command:{}:{op}",
            admin.actor().get()
        )),
        operation_id: Some(op),
        audit_keys: pool.audit_keys_arc().clone(),
    };
    execute_write_pipeline(
        pool.setjoin_pool(),
        envelope,
        admin.authority(),
        deadline,
        &preamble,
        step,
        None,
        |rows| {
            let id: i64 = one(&rows)?
                .try_get(0)
                .map_err(|e| StatementFailure::from_db(&e))?;
            if id <= 0 {
                return Err(StatementFailure::refused("invalid company id"));
            }
            Ok(id)
        },
    )
    .await
}

fn one(rows: &[Row]) -> Result<&Row, StatementFailure> {
    match rows {
        [row] => Ok(row),
        _ => Err(StatementFailure::refused("expected one ERP result")),
    }
}

fn check_void(rows: &[Row]) -> Result<(), StatementFailure> {
    match one(rows)?.columns() {
        [column] if column.type_() == &Type::VOID => Ok(()),
        _ => Err(StatementFailure::refused("expected ERP void result")),
    }
}

fn scope(
    tenant_id: i64,
    company_id: i64,
    user_id: i64,
    role: &str,
) -> Result<CompanyTx<'_>, StatementFailure> {
    CompanyTx::new(
        &tenant_id.to_string(),
        &company_id.to_string(),
        &user_id.to_string(),
        role,
    )
    .map_err(|_| StatementFailure::refused("invalid company scope or role"))
}

// Keep the access classification tied to the actual capability. Both paths
// use the same lease for entry, fresh observations and the subsequent call.
enum Session<'a> {
    Read(&'a mut UserTx<ReadOnly>),
    Write(&'a mut UserTx<ReadWrite>),
}

impl Session<'_> {
    async fn query(
        &mut self,
        sql: &'static str,
        params: &[Param<'_>],
    ) -> Result<Vec<Row>, StatementFailure> {
        match self {
            Self::Read(tx) => tx.query(sql, params).await,
            Self::Write(tx) => tx.query(sql, params).await,
        }
    }

    async fn enter(
        &mut self,
        tenant_id: i64,
        company_id: i64,
        role: &str,
    ) -> Result<Vec<String>, StatementFailure> {
        let (actor, access) = match self {
            Self::Read(tx) => (tx.actor(), Access::Read),
            Self::Write(tx) => (tx.actor(), Access::Write),
        };
        let expected = scope(tenant_id, company_id, actor.get(), role)?;
        let [tenant, company] = expected
            .entry_parameters(ENTER_SQL)
            .map_err(|_| StatementFailure::refused("invalid company entry statement"))?;
        let entry = self
            .query(ENTER_SQL, &[(&tenant, Type::INT8), (&company, Type::INT8)])
            .await?;
        let decode = |e| StatementFailure::from_db(&e);
        let roles: Vec<String> = one(&entry)?.try_get(0).map_err(decode)?;
        let observed = self
            .query(
                "SELECT current_setting('app.current_tenant_id', true), \
                        current_setting('app.current_company_id', true), \
                        current_setting('app.current_user_id', true), \
                        current_setting('app.erp_company_tx', true), \
                        current_setting('transaction_read_only')::boolean, \
                        public.erp_current_company_roles() \
                 FROM pg_catalog.pg_roles WHERE rolname = current_user \
                   AND current_user = 'setjoin_app' AND session_user = current_user \
                   AND NOT rolsuper AND NOT rolbypassrls",
                &[],
            )
            .await?;
        let row = one(&observed)?;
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
                "company membership changed during entry",
            ));
        }
        let live_roles: Vec<_> = roles.iter().map(String::as_str).collect();
        expected
            .check_session(&gucs, &live_roles, access)
            .map_err(|_| StatementFailure::refused("company session denied"))?;
        Ok(roles)
    }
}

/// Enter one company for subsequent reads. The returned roles describe this
/// observation only and cannot authorize a later operation.
pub async fn erp_company_tx_enter(
    tx: &mut UserTx<ReadOnly>,
    tenant_id: i64,
    company_id: i64,
    role: &str,
) -> Result<Vec<String>, StatementFailure> {
    Session::Read(tx).enter(tenant_id, company_id, role).await
}

async fn change_membership(
    tx: &mut UserTx<ReadWrite>,
    sql: &'static str,
    tenant_id: i64,
    company_id: i64,
    user_id: i64,
    role_key: &str,
) -> Result<(), StatementFailure> {
    // Validate the target with the same closed role vocabulary as the actor.
    scope(tenant_id, company_id, user_id, role_key)?;
    if user_id == tx.actor().get() {
        return Err(StatementFailure::refused("self membership change denied"));
    }
    Session::Write(tx)
        .enter(tenant_id, company_id, ADMIN)
        .await?;
    let rows = tx
        .query(
            sql,
            &[
                (&tenant_id, Type::INT8),
                (&company_id, Type::INT8),
                (&user_id, Type::INT8),
                (&role_key, Type::TEXT),
            ],
        )
        .await?;
    check_void(&rows)
}

pub async fn erp_company_grant_membership(
    tx: &mut UserTx<ReadWrite>,
    tenant_id: i64,
    company_id: i64,
    user_id: i64,
    role_key: &str,
) -> Result<(), StatementFailure> {
    change_membership(
        tx,
        "SELECT public.erp_company_grant_membership($1, $2, $3, $4)",
        tenant_id,
        company_id,
        user_id,
        role_key,
    )
    .await
    .inspect_err(|error| tx.record_statement_failure(error))
}

pub async fn erp_company_revoke_membership(
    tx: &mut UserTx<ReadWrite>,
    tenant_id: i64,
    company_id: i64,
    user_id: i64,
    role_key: &str,
) -> Result<(), StatementFailure> {
    change_membership(
        tx,
        "SELECT public.erp_company_revoke_membership($1, $2, $3, $4)",
        tenant_id,
        company_id,
        user_id,
        role_key,
    )
    .await
    .inspect_err(|error| tx.record_statement_failure(error))
}

/// The company selects the local read scope. Only the tenant is passed to
/// the all-active-companies assertion, which does not widen that scope.
pub async fn erp_group_consolidation_assert_readonly(
    tx: &mut UserTx<ReadOnly>,
    tenant_id: i64,
    company_id: i64,
) -> Result<(), StatementFailure> {
    erp_company_tx_enter(tx, tenant_id, company_id, CONSOLIDATION).await?;
    let rows = tx
        .query(
            "SELECT public.erp_group_consolidation_assert_readonly($1)",
            &[(&tenant_id, Type::INT8)],
        )
        .await?;
    check_void(&rows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bootstrap_rejects_invalid_arguments_before_checkout() {
        let valid = CreateCompany {
            tenant_id: 1,
            code: "A",
            name: "Alpha Trading",
            currency_code: "CNY",
            admin_user_id: 2,
            jurisdiction_code: "CN",
        };
        assert!(valid.step(3).is_ok());
        assert!(valid.step(2).is_err());
        for invalid in [
            CreateCompany {
                tenant_id: 0,
                ..valid
            },
            CreateCompany {
                admin_user_id: -1,
                ..valid
            },
            CreateCompany { code: " ", ..valid },
            CreateCompany {
                name: "A\0B",
                ..valid
            },
            CreateCompany {
                currency_code: "usd",
                ..valid
            },
            CreateCompany {
                currency_code: "US",
                ..valid
            },
            CreateCompany {
                jurisdiction_code: "CN ",
                ..valid
            },
        ] {
            assert!(invalid.step(3).is_err());
        }
    }

    #[test]
    fn scope_and_membership_require_positive_ids_and_exact_roles() {
        assert!(scope(1, 2, 3, "viewer").is_ok());
        assert!(scope(-1, 2, 3, "viewer").is_err());
        assert!(scope(1, 0, 3, "viewer").is_err());
        assert!(scope(1, 2, 0, "viewer").is_err());
        for role in ["", "admin", "Viewer", "viewer ", "viewer,hr", "sales\0"] {
            assert!(scope(1, 2, 3, role).is_err());
        }
    }
}

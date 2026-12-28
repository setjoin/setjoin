//! Driver-free checks for the V030 CompanyTx contract (#1935, #1968).
//! The driver binds the authenticated user locally, enters one company, then
//! checks fresh settings and live roles on that same transaction before dispatch.
//! Only the reducer sets `app.erp_company_tx`. A scope check cannot authorize a
//! mutation or establish group-wide coverage for a consolidated report.

/// The only admitted entry statement. Bind both bigint parameters separately.
pub const ENTER_SQL: &str = "SELECT public.erp_company_tx_enter($1, $2)";

const CONSOLIDATION: &str = "group_consolidation_readonly";
const ROLES: &[&str] = &[
    "viewer",
    "accountant",
    "sales",
    "purchasing",
    "inventory",
    "hr",
    "approver",
    "company_admin",
    CONSOLIDATION,
];

/// Classify the operation by its effects. A SELECT calling a mutating reducer
/// is a write. Never accept the classification from the client.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Access {
    Read,
    Write,
}

/// Rejections omit supplied values and statement text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompanyTxError {
    InvalidTenant,
    InvalidCompany,
    InvalidUser,
    InvalidRole,
    InvalidEntryStatement,
    ScopeMismatch,
    InvalidLiveRoles,
    RoleNotHeld,
    UnknownTransactionMode,
    ReadOnlyRequired,
    WriteDenied,
}

/// Observed after entry. Each ID and the binding come from the corresponding
/// `app.*` setting. Missing observations must remain absent.
#[derive(Clone, Copy)]
pub struct SessionGucs<'a> {
    pub current_tenant_id: Option<&'a str>,
    pub current_company_id: Option<&'a str>,
    pub current_user_id: Option<&'a str>,
    pub erp_company_tx: Option<&'a str>,
    pub transaction_read_only: Option<bool>,
}

/// Immutable expected scope from authentication and a selected company role.
pub struct CompanyTx<'a> {
    tenant_id: i64,
    company_id: i64,
    user_id: i64,
    role: &'a str,
}

// Require the exact positive bigint spelling emitted by PostgreSQL. In
// particular, integer parsing alone accepts a leading plus or redundant zeros.
fn parse_id(text: &str) -> Option<i64> {
    if text.len() > 19 || !matches!(text.as_bytes(), [b'1'..=b'9', ..]) {
        return None;
    }
    text.parse().ok()
}

impl<'a> CompanyTx<'a> {
    pub fn new(
        tenant_id: &str,
        company_id: &str,
        user_id: &str,
        role: &'a str,
    ) -> Result<Self, CompanyTxError> {
        let tenant_id = parse_id(tenant_id).ok_or(CompanyTxError::InvalidTenant)?;
        let company_id = parse_id(company_id).ok_or(CompanyTxError::InvalidCompany)?;
        let user_id = parse_id(user_id).ok_or(CompanyTxError::InvalidUser)?;
        if !ROLES.contains(&role) {
            return Err(CompanyTxError::InvalidRole);
        }
        Ok(Self {
            tenant_id,
            company_id,
            user_id,
            role,
        })
    }

    /// Check the exact driver statement, including parameter order and absence
    /// of quotes around placeholders. The actor comes from the user GUC.
    pub fn entry_parameters(&self, sql: &str) -> Result<[i64; 2], CompanyTxError> {
        if sql != ENTER_SQL {
            return Err(CompanyTxError::InvalidEntryStatement);
        }
        Ok([self.tenant_id, self.company_id])
    }

    /// Supply the complete result of `erp_current_company_roles()` for this
    /// transaction. A second membership never upgrades the selected role.
    /// Reducers still enforce command-specific permissions and revocation.
    pub fn check_session(
        &self,
        gucs: &SessionGucs<'_>,
        live_roles: &[&str],
        access: Access,
    ) -> Result<(), CompanyTxError> {
        if gucs.current_tenant_id.and_then(parse_id) != Some(self.tenant_id)
            || gucs.current_company_id.and_then(parse_id) != Some(self.company_id)
            || gucs.current_user_id.and_then(parse_id) != Some(self.user_id)
        {
            return Err(CompanyTxError::ScopeMismatch);
        }
        let binding = format!("{}/{}/{}", self.user_id, self.tenant_id, self.company_id);
        if gucs.erp_company_tx != Some(binding.as_str()) {
            return Err(CompanyTxError::ScopeMismatch);
        }

        if live_roles.is_empty() || live_roles.len() > ROLES.len() {
            return Err(CompanyTxError::InvalidLiveRoles);
        }
        for (index, role) in live_roles.iter().enumerate() {
            if !ROLES.contains(role) || live_roles[..index].contains(role) {
                return Err(CompanyTxError::InvalidLiveRoles);
            }
        }
        if !live_roles.contains(&self.role) {
            return Err(CompanyTxError::RoleNotHeld);
        }

        let read_only = gucs
            .transaction_read_only
            .ok_or(CompanyTxError::UnknownTransactionMode)?;
        if access == Access::Write && (read_only || self.role == CONSOLIDATION) {
            return Err(CompanyTxError::WriteDenied);
        }
        if self.role == CONSOLIDATION && !read_only {
            return Err(CompanyTxError::ReadOnlyRequired);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SESSION: SessionGucs<'static> = SessionGucs {
        current_tenant_id: Some("11"),
        current_company_id: Some("22"),
        current_user_id: Some("33"),
        erp_company_tx: Some("33/11/22"),
        transaction_read_only: Some(false),
    };

    #[test]
    fn accepts_all_v030_roles_and_preserves_bigint_limits() -> Result<(), CompanyTxError> {
        let max = "9223372036854775807";
        let session = SessionGucs {
            current_tenant_id: Some("1"),
            current_company_id: Some(max),
            current_user_id: Some(max),
            erp_company_tx: Some("9223372036854775807/1/9223372036854775807"),
            transaction_read_only: Some(true),
        };
        let roles = [
            "accountant",
            "approver",
            "company_admin",
            "group_consolidation_readonly",
            "hr",
            "inventory",
            "purchasing",
            "sales",
            "viewer",
        ];
        for role in roles {
            let tx = CompanyTx::new("1", max, max, role)?;
            assert_eq!(tx.entry_parameters(ENTER_SQL), Ok([1, i64::MAX]));
            tx.check_session(&session, &roles, Access::Read)?;
        }
        Ok(())
    }

    #[test]
    fn rejects_noncanonical_or_overflowing_ids_in_every_position() {
        for bad in [
            "",
            " ",
            "0",
            "01",
            "+1",
            "-1",
            "1 ",
            "\t1",
            "1\n",
            "１",
            "1.0",
            "1\0",
            "'1'",
            "1/2",
            "1;--",
            "9223372036854775808",
            "10000000000000000000",
        ] {
            assert_eq!(
                CompanyTx::new(bad, "2", "3", "sales").err(),
                Some(CompanyTxError::InvalidTenant)
            );
            assert_eq!(
                CompanyTx::new("1", bad, "3", "sales").err(),
                Some(CompanyTxError::InvalidCompany)
            );
            assert_eq!(
                CompanyTx::new("1", "2", bad, "sales").err(),
                Some(CompanyTxError::InvalidUser)
            );
        }
    }

    #[test]
    fn requires_one_exact_role_and_a_complete_live_set() -> Result<(), CompanyTxError> {
        let tx = CompanyTx::new("11", "22", "33", "sales")?;
        for bad in [
            "",
            " ",
            "admin",
            "Sales",
            "sales ",
            "sales\0",
            "'sales'",
            "sales,hr",
            "group_consolidation",
            "company_admin'--",
        ] {
            assert_eq!(
                CompanyTx::new("11", "22", "33", bad).err(),
                Some(CompanyTxError::InvalidRole)
            );
            assert_eq!(
                tx.check_session(&SESSION, &["sales", bad], Access::Read),
                Err(CompanyTxError::InvalidLiveRoles)
            );
        }
        let invalid_sets: [&[&str]; 3] = [&[], &["sales", "hr", "sales"], &["sales"; 10]];
        for roles in invalid_sets {
            assert_eq!(
                tx.check_session(&SESSION, roles, Access::Read),
                Err(CompanyTxError::InvalidLiveRoles)
            );
        }
        assert_eq!(
            tx.check_session(&SESSION, &["company_admin"], Access::Write),
            Err(CompanyTxError::RoleNotHeld)
        );
        Ok(())
    }

    #[test]
    fn refuses_missing_malformed_or_switched_session_values() -> Result<(), CompanyTxError> {
        let tx = CompanyTx::new("11", "22", "33", "inventory")?;
        for bad in [None, Some(""), Some("44"), Some("9223372036854775808")] {
            for session in [
                SessionGucs {
                    current_tenant_id: bad,
                    ..SESSION
                },
                SessionGucs {
                    current_company_id: bad,
                    ..SESSION
                },
                SessionGucs {
                    current_user_id: bad,
                    ..SESSION
                },
                SessionGucs {
                    erp_company_tx: bad,
                    ..SESSION
                },
            ] {
                assert_eq!(
                    tx.check_session(&session, &["inventory"], Access::Read),
                    Err(CompanyTxError::ScopeMismatch)
                );
            }
        }
        let alias = SessionGucs {
            current_company_id: Some("022"),
            ..SESSION
        };
        assert_eq!(
            tx.check_session(&alias, &["inventory"], Access::Read),
            Err(CompanyTxError::ScopeMismatch)
        );
        for bad in [
            "11/22/33",
            "33/11/23",
            "33/12/22",
            "34/11/22",
            "33/11/022",
            "33/11/22/",
            "33/11/22\0",
            "'33/11/22'",
        ] {
            let session = SessionGucs {
                erp_company_tx: Some(bad),
                ..SESSION
            };
            assert_eq!(
                tx.check_session(&session, &["inventory"], Access::Write),
                Err(CompanyTxError::ScopeMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn consolidation_cannot_use_another_membership_to_write() -> Result<(), CompanyTxError> {
        let tx = CompanyTx::new("11", "22", "33", CONSOLIDATION)?;
        let roles = ["company_admin", CONSOLIDATION];
        let read_only = SessionGucs {
            transaction_read_only: Some(true),
            ..SESSION
        };
        tx.check_session(&read_only, &roles, Access::Read)?;
        assert_eq!(
            tx.check_session(&SESSION, &roles, Access::Read),
            Err(CompanyTxError::ReadOnlyRequired)
        );
        for session in [SESSION, read_only] {
            assert_eq!(
                tx.check_session(&session, &roles, Access::Write),
                Err(CompanyTxError::WriteDenied)
            );
        }
        Ok(())
    }

    #[test]
    fn rechecks_mode_and_membership_on_every_dispatch() -> Result<(), CompanyTxError> {
        let tx = CompanyTx::new("11", "22", "33", "accountant")?;
        let roles = ["accountant", "viewer"];
        let unknown = SessionGucs {
            transaction_read_only: None,
            ..SESSION
        };
        let read_only = SessionGucs {
            transaction_read_only: Some(true),
            ..SESSION
        };
        for access in [Access::Read, Access::Write] {
            assert_eq!(
                tx.check_session(&unknown, &roles, access),
                Err(CompanyTxError::UnknownTransactionMode)
            );
        }
        for _ in 0..2 {
            tx.check_session(&SESSION, &roles, Access::Write)?;
            assert_eq!(
                tx.check_session(&read_only, &roles, Access::Write),
                Err(CompanyTxError::WriteDenied)
            );
            assert_eq!(
                tx.check_session(&SESSION, &["viewer"], Access::Write),
                Err(CompanyTxError::RoleNotHeld)
            );
        }
        Ok(())
    }

    #[test]
    fn entry_requires_two_unquoted_bind_parameters_in_order() -> Result<(), CompanyTxError> {
        let tx = CompanyTx::new("11", "22", "33", "sales")?;
        assert_eq!(
            tx.entry_parameters("SELECT public.erp_company_tx_enter($1, $2)"),
            Ok([11, 22])
        );
        for sql in [
            "",
            "SELECT public.erp_company_tx_enter('$1', $2)",
            "SELECT public.erp_company_tx_enter($1, \"$2\")",
            "SELECT public.erp_company_tx_enter($1, $$ $2 $$)",
            "SELECT public.erp_company_tx_enter($2, $1)",
            "SELECT public.erp_company_tx_enter($1, $1)",
            "SELECT public.erp_company_tx_enter(11, 22)",
            "SELECT public.erp_company_tx_enter($1, $2); SELECT 1",
            "SELECT public.erp_company_tx_enter($1, $2)\0",
        ] {
            assert_eq!(
                tx.entry_parameters(sql),
                Err(CompanyTxError::InvalidEntryStatement)
            );
        }
        Ok(())
    }
}

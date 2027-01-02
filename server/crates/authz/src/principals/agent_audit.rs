//! Authority for the two Agent audit reads. A scoped proof cannot open a general admin transaction.

use super::{AdminPrincipal, PrincipalError, TxFactory};
use setjoin_pg::{
    AuditEvent, ColumnSpec, RlsCheck, Row, SqlAuditPosture, SqlContract, SqlScope,
    StatementFailure, Type, VerifiedAdmin,
};
use std::collections::{BTreeMap, BTreeSet};

pub const AUDIT_READ_PERMS: &[&str] = &["audit.read", "audit.export"];
pub const AUDIT_EXPORT_PERMS: &[&str] = &["audit.export"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AgentAuditAction {
    Query,
    Export,
}

impl AgentAuditAction {
    pub const fn permissions(self) -> &'static [&'static str] {
        match self {
            Self::Query => AUDIT_READ_PERMS,
            Self::Export => AUDIT_EXPORT_PERMS,
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub(super) struct AgentAuditAssignments {
    units: BTreeMap<&'static str, BTreeSet<i64>>,
    mixed: BTreeSet<&'static str>,
}

impl AgentAuditAssignments {
    pub(super) fn record(
        &mut self,
        permissions: &[String],
        scope: Option<&str>,
        unit: Option<i64>,
        path: Option<&str>,
    ) {
        let Some(scope) = scope else { return };
        for &key in AUDIT_READ_PERMS {
            if !permissions.iter().any(|p| p == key) {
                continue;
            }
            if let ("ou", Some(id), Some(name)) = (scope, unit, path) {
                if id > 0 && !name.trim().is_empty() {
                    self.units.entry(key).or_default().insert(id);
                    continue;
                }
            }
            // The reducer combines every grant for a key. A set grant would extend OU reach.
            self.mixed.insert(key);
        }
    }

    fn units_for(&self, key: &str) -> Vec<i64> {
        if self.mixed.contains(key) {
            return Vec::new();
        }
        self.units.get(key).into_iter().flatten().copied().collect()
    }
}

#[derive(Debug)]
pub struct AgentAuditProof {
    admin: VerifiedAdmin,
    action: AgentAuditAction,
    permissions: Vec<String>,
    global: bool,
    read_units: Vec<i64>,
    export_units: Vec<i64>,
    ip: String,
}

impl AgentAuditProof {
    pub const fn action(&self) -> AgentAuditAction {
        self.action
    }
}

impl AdminPrincipal {
    /// Discovery must retain a valid OU assignment even when a global key covers both actions.
    pub fn has_ou_agent_audit_assignment(&self) -> bool {
        self.enforced_domain_scope.is_none()
            && self
                .agent_audit
                .units
                .keys()
                .any(|key| self.has_permission(key) && !self.agent_audit.mixed.contains(key))
    }

    pub fn require_agent_audit(
        &self,
        action: AgentAuditAction,
    ) -> Result<AgentAuditProof, PrincipalError> {
        let denied = PrincipalError::Forbidden("Agent audit permission required");
        if self.enforced_domain_scope.is_some() {
            return Err(denied);
        }
        let global = self.global_any(action.permissions());
        let mut read_units = Vec::new();
        let mut export_units = Vec::new();
        let mut permissions = Vec::new();
        for &key in action.permissions() {
            if global {
                if !self.global_permissions.contains(key) {
                    continue;
                }
            } else {
                let ids = self.agent_audit.units_for(key);
                if ids.is_empty() || !self.has_permission(key) {
                    continue;
                }
                match key {
                    "audit.read" => read_units = ids,
                    "audit.export" => export_units = ids,
                    _ => return Err(denied),
                }
            }
            permissions.push(key.to_owned());
        }
        if permissions.is_empty() {
            return Err(denied);
        }
        Ok(AgentAuditProof {
            admin: self.verified_admin(),
            action,
            permissions,
            global,
            read_units,
            export_units,
            ip: self.audit_meta.client_ip.clone(),
        })
    }
}

#[derive(Clone, Debug, Default)]
pub struct AuditQueryFilter {
    pub user_id: Option<i64>,
    pub grant_id: Option<String>,
    pub client_id: Option<String>,
    pub tool: Option<String>,
    pub outcome: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub query: Option<String>,
    pub limit: Option<i32>,
    pub offset: Option<i32>,
}

#[derive(Debug)]
pub enum AgentAuditFailure {
    Forbidden,
    ReasonRequired,
    Database(StatementFailure),
}

impl From<StatementFailure> for AgentAuditFailure {
    fn from(error: StatementFailure) -> Self {
        if error.sqlstate.as_deref() == Some("BZ330") {
            Self::Forbidden
        } else {
            Self::Database(error)
        }
    }
}

pub const ADMIN_AUDIT_REASON_AREAS: SqlContract = SqlContract {
    id: "agent.admin_audit_reason_areas",
    domain: "agent",
    sql: "SELECT reason_required_areas FROM public.audit_policy WHERE id = 1",
    params: &[],
    columns: &[ColumnSpec::unnamed(Type::TEXT_ARRAY)],
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

pub const ADMIN_AUDIT_QUERY: SqlContract = SqlContract {
    id: "agent.admin_audit_query",
    domain: "agent",
    sql: include_str!("agent_audit.sql"),
    params: &[
        Type::INT8,
        Type::TEXT_ARRAY,
        Type::INT8,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::TEXT,
        Type::INT4,
        Type::INT4,
        Type::BOOL,
        Type::INT8_ARRAY,
        Type::INT8_ARRAY,
        Type::TEXT_ARRAY,
    ],
    columns: &[ColumnSpec::unnamed(Type::TEXT)],
    scope: SqlScope::AdminRead,
    rls_check: RlsCheck::PrepareAndExplain,
    audit: SqlAuditPosture::Standard,
};

fn invalid(message: &'static str) -> AgentAuditFailure {
    AgentAuditFailure::Database(StatementFailure {
        sqlstate: None,
        hint: None,
        message: message.into(),
    })
}

fn trimmed(value: &Option<String>) -> Option<&str> {
    value.as_deref().map(str::trim).filter(|s| !s.is_empty())
}

impl TxFactory {
    /// Core audit commits before the read. The SELECT rechecks the scoped grants and any
    /// missing-reason admission in the same snapshot as the page, count and filters.
    pub async fn run_agent_audit(
        &self,
        proof: &AgentAuditProof,
        filter: &AuditQueryFilter,
        reason: Option<&str>,
    ) -> Result<Vec<Row>, AgentAuditFailure> {
        let pool = self.require_admin_pool()?;
        let export = proof.action == AgentAuditAction::Export;
        let reason = reason.map(str::trim).filter(|v| !v.is_empty());
        const REQUIRED_AREAS: &[&str] = &["agent", "audit", "audit.export", "audit_export"];
        let checked_areas = if export && reason.is_none() {
            let rows = pool
                .run_admin_read_contract(&proof.admin, &ADMIN_AUDIT_REASON_AREAS, &[])
                .await?;
            let [row] = rows.as_slice() else {
                return Err(invalid("missing Agent export policy"));
            };
            let areas: Vec<String> = row
                .try_get(0)
                .map_err(|_| invalid("invalid Agent export policy"))?;
            if areas.iter().any(|area| {
                REQUIRED_AREAS
                    .iter()
                    .any(|key| area.trim().eq_ignore_ascii_case(key))
            }) {
                return Err(AgentAuditFailure::ReasonRequired);
            }
            Some(REQUIRED_AREAS)
        } else {
            None
        };
        let (action, limit) = if export {
            (
                "agent_audit.export",
                filter.limit.unwrap_or(5000).clamp(1, 5000),
            )
        } else {
            (
                "agent_audit.query",
                filter.limit.unwrap_or(50).clamp(1, 200),
            )
        };
        let mut audit = AuditEvent::new(action, "agent_audit_log")
            .map_err(|_| invalid("invalid Agent audit event"))?;
        if !proof.ip.trim().is_empty() {
            audit = audit.with_ip(proof.ip.trim());
        }
        if let Some(reason) = reason {
            audit = audit.with_notes(reason);
        }
        let rows = pool
            .run_admin_sensitive_read_with(&proof.admin, &audit, async |tx| {
                tx.query_contract(
                    &ADMIN_AUDIT_QUERY,
                    &[
                        &proof.admin.actor().get(),
                        &proof.permissions,
                        &filter.user_id,
                        &trimmed(&filter.grant_id),
                        &trimmed(&filter.client_id),
                        &trimmed(&filter.tool),
                        &trimmed(&filter.outcome),
                        &trimmed(&filter.from),
                        &trimmed(&filter.to),
                        &trimmed(&filter.query),
                        &limit,
                        &filter.offset.unwrap_or(0).max(0),
                        &proof.global,
                        &proof.read_units,
                        &proof.export_units,
                        &checked_areas,
                    ],
                )
                .await
            })
            .await?;
        let Some(row) = rows.first() else {
            return Err(AgentAuditFailure::Forbidden);
        };
        if checked_areas.is_some()
            && row
                .try_get::<_, Option<&str>>(0)
                .map_err(|_| invalid("invalid Agent audit result"))?
                .is_none()
        {
            return Err(AgentAuditFailure::ReasonRequired);
        }
        Ok(rows)
    }
}

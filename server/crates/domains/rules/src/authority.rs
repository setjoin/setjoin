//! Request-time governed grants; signed permission claims do not replace admin roles.
use super::{deadline, invalid, project_text0, user_envelope};
use setjoin_authz::{
    principals::{TxFactory, UserPrincipal},
    AuthContext,
};
use setjoin_pg::StatementFailure;

pub const MAIL_CONSOLE: [&str; 5] = [
    "domains.read",
    "queue.read",
    "reports.read",
    "mail.pipeline",
    "mail.security",
];
pub const PIPELINE: [&str; 1] = ["mail.pipeline"];

pub struct Authority {
    pub permissions: Vec<String>,
    pub domain: Option<i64>,
}

impl Authority {
    pub fn allows(&self, wanted: &[&str]) -> bool {
        self.first_matching(wanted).is_some()
    }

    pub fn first_matching<'a>(&self, wanted: &[&'a str]) -> Option<&'a str> {
        wanted
            .iter()
            .copied()
            .find(|v| self.permissions.iter().any(|p| p == v || p == "*"))
    }
}

/// Authority after a failed live lookup. Owner-approved security fix 2026-11-05
/// (#484): frozen Go kept the verified JWT's signed grants here, so a request kept
/// authority the lookup could not confirm. Now no grant survives.
pub fn lookup_failed() -> Authority {
    Authority {
        permissions: Vec::new(),
        domain: None,
    }
}

pub async fn resolve(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    a: &AuthContext,
) -> Result<Authority, StatementFailure> {
    if !a.signed_admin() {
        return Ok(Authority {
            permissions: a.signed_permissions().to_vec(),
            domain: a.signed_domain_scope(),
        });
    }
    let uid = user.user().get();
    let rows = tx_factory
        .run_user_read_contract(user, &crate::sql::AUTHORITY_RESOLVE, &[&uid])
        .await?;
    let r = rows.first().ok_or_else(invalid)?;
    Ok(Authority {
        permissions: r.get(0),
        domain: r.get(1),
    })
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeniedOperation {
    RuleList,
    RuleCreate,
    RuleForwardingCreate,
    RuleInstantiate,
    RuleRead,
    RuleUpdate,
    RuleDelete,
    RuleForwardingUpdate,
    RuleTemplateList,
    RuleTemplateCreate,
    RuleTemplateRead,
    RuleTemplateUpdate,
    RuleTemplateDelete,
    RuleTemplateResolve,
    RuleTemplateVisibilityRead,
    RuleTemplateVisibilitySet,
    TransportReplay,
    DlpReplay,
    Unknown,
}

impl DeniedOperation {
    fn metadata(self) -> (&'static str, &'static str) {
        match self {
            Self::RuleList => ("rule", "list"),
            Self::RuleCreate => ("rule", "create"),
            Self::RuleForwardingCreate => ("rule", "forwarding_create"),
            Self::RuleInstantiate => ("rule", "instantiate"),
            Self::RuleRead => ("rule", "read"),
            Self::RuleUpdate => ("rule", "update"),
            Self::RuleDelete => ("rule", "delete"),
            Self::RuleForwardingUpdate => ("rule", "forwarding_update"),
            Self::RuleTemplateList => ("rule_template", "list"),
            Self::RuleTemplateCreate => ("rule_template", "create"),
            Self::RuleTemplateRead => ("rule_template", "read"),
            Self::RuleTemplateUpdate => ("rule_template", "update"),
            Self::RuleTemplateDelete => ("rule_template", "delete"),
            Self::RuleTemplateResolve => ("rule_template", "resolve"),
            Self::RuleTemplateVisibilityRead => ("rule_template", "visibility_read"),
            Self::RuleTemplateVisibilitySet => ("rule_template", "visibility_set"),
            Self::TransportReplay => ("transport_policy", "replay"),
            Self::DlpReplay => ("dlp_policy", "replay"),
            Self::Unknown => ("console", "unknown"),
        }
    }
}

pub async fn denied(
    tx_factory: &TxFactory,
    user: &UserPrincipal,
    operation: DeniedOperation,
    op: [u8; 16],
) {
    let actor = user.user().get();
    let (surface, operation) = operation.metadata();
    let envelope = user_envelope(
        user,
        op,
        "console.denied",
        &format!("{actor}:{surface}:{operation}"),
    );
    let _ = tx_factory
        .run_user_write_contract_pipelined(
            user,
            &envelope,
            deadline(),
            &crate::sql::AUTHORITY_DENIED_AUDIT,
            &[&actor, &surface, &operation],
            project_text0,
        )
        .await;
}

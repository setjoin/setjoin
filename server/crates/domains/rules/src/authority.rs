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
    /// Every denied console operation. Tests and the HTTP audit oracle use this
    /// exhaustive list; adding an operation requires updating both.
    pub const ALL: [Self; 19] = [
        Self::RuleList,
        Self::RuleCreate,
        Self::RuleForwardingCreate,
        Self::RuleInstantiate,
        Self::RuleRead,
        Self::RuleUpdate,
        Self::RuleDelete,
        Self::RuleForwardingUpdate,
        Self::RuleTemplateList,
        Self::RuleTemplateCreate,
        Self::RuleTemplateRead,
        Self::RuleTemplateUpdate,
        Self::RuleTemplateDelete,
        Self::RuleTemplateResolve,
        Self::RuleTemplateVisibilityRead,
        Self::RuleTemplateVisibilitySet,
        Self::TransportReplay,
        Self::DlpReplay,
        Self::Unknown,
    ];

    /// Content-free `console.denied` projection: surface and operation only.
    pub fn metadata(self) -> (&'static str, &'static str) {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn denied_operation_metadata_is_exhaustive_and_content_free() {
        let expected = [
            (DeniedOperation::RuleList, ("rule", "list")),
            (DeniedOperation::RuleCreate, ("rule", "create")),
            (
                DeniedOperation::RuleForwardingCreate,
                ("rule", "forwarding_create"),
            ),
            (DeniedOperation::RuleInstantiate, ("rule", "instantiate")),
            (DeniedOperation::RuleRead, ("rule", "read")),
            (DeniedOperation::RuleUpdate, ("rule", "update")),
            (DeniedOperation::RuleDelete, ("rule", "delete")),
            (
                DeniedOperation::RuleForwardingUpdate,
                ("rule", "forwarding_update"),
            ),
            (DeniedOperation::RuleTemplateList, ("rule_template", "list")),
            (
                DeniedOperation::RuleTemplateCreate,
                ("rule_template", "create"),
            ),
            (DeniedOperation::RuleTemplateRead, ("rule_template", "read")),
            (
                DeniedOperation::RuleTemplateUpdate,
                ("rule_template", "update"),
            ),
            (
                DeniedOperation::RuleTemplateDelete,
                ("rule_template", "delete"),
            ),
            (
                DeniedOperation::RuleTemplateResolve,
                ("rule_template", "resolve"),
            ),
            (
                DeniedOperation::RuleTemplateVisibilityRead,
                ("rule_template", "visibility_read"),
            ),
            (
                DeniedOperation::RuleTemplateVisibilitySet,
                ("rule_template", "visibility_set"),
            ),
            (
                DeniedOperation::TransportReplay,
                ("transport_policy", "replay"),
            ),
            (DeniedOperation::DlpReplay, ("dlp_policy", "replay")),
            (DeniedOperation::Unknown, ("console", "unknown")),
        ];
        assert_eq!(DeniedOperation::ALL.len(), expected.len());
        let mut metadata = BTreeSet::new();
        for &(operation, expected_metadata) in &expected {
            assert_eq!(operation.metadata(), expected_metadata);
            for value in [operation.metadata().0, operation.metadata().1] {
                assert!(
                    value.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'),
                    "metadata value {value:?} is not a content-free label"
                );
            }
            assert!(
                metadata.insert(operation.metadata()),
                "duplicate denied metadata for {operation:?}"
            );
        }
        assert_eq!(
            DeniedOperation::ALL.map(DeniedOperation::metadata),
            expected.map(|(_, metadata)| metadata)
        );
        assert_eq!(metadata.len(), DeniedOperation::ALL.len());
        assert_eq!(DeniedOperation::Unknown.metadata(), ("console", "unknown"));
        assert_eq!(
            DeniedOperation::RuleForwardingUpdate.metadata(),
            ("rule", "forwarding_update")
        );
        assert_eq!(
            DeniedOperation::DlpReplay.metadata(),
            ("dlp_policy", "replay")
        );
    }

    #[test]
    fn authority_grants_require_an_exact_permission_or_wildcard() {
        let authority = Authority {
            permissions: vec!["mail.pipeline".into(), "*".into()],
            domain: None,
        };
        assert!(authority.allows(&PIPELINE));
        assert_eq!(
            authority.first_matching(&["reports.read", "*"]),
            Some("reports.read")
        );
        assert_eq!(
            authority.first_matching(&["mail.pipeline", "*"]),
            Some("mail.pipeline")
        );
        assert_eq!(
            authority.first_matching(&["domains.read"]),
            Some("domains.read")
        );
        let pipeline_only = Authority {
            permissions: vec!["mail.pipeline".into()],
            domain: None,
        };
        assert_eq!(pipeline_only.first_matching(&["domains.read"]), None);
        let wildcard = Authority {
            permissions: vec!["*".into()],
            domain: None,
        };
        assert_eq!(
            wildcard.first_matching(&["domains.read"]),
            Some("domains.read")
        );
        let empty = lookup_failed();
        assert!(!empty.allows(&MAIL_CONSOLE));
        assert!(!empty.allows(&PIPELINE));
        assert_eq!(empty.domain, None);
    }
}

//! AD sync runtime (#381): wire client, normalized engine connector, worker
//! state and the route bodies of `admin.ADHandler`.
//!
//! Go's handler-built worker always runs the generation-fenced identity-source
//! pipeline (`SetIdentitySourceStore` binds `legacy:ad` to every worker), so the
//! legacy `ad/sync.go` upsert path is unreachable through the handler and is not
//! ported. Only a checkpoint from the same AD database invocation can
//! supply a nonzero lower bound. Legacy numeric cursors require a full read.
pub mod client;
pub mod config;
pub use client::{
    escape_binary_filter, guid_from_string, guid_to_string, AdClient, AdUser, ClientConfig,
    NameServerResolver, SrvResolver, SystemResolver,
};
pub use config::{
    decode_prefixed_rows, decrypt_env_password, enabled_from_env, escape_like_prefix,
    load_env_codec_from_auth_db, read_prefixed_auth_db, resolve_ad_config, AdPasswordWriteback,
    AdWriteback, EnvConfig, ResolvedAdConfig,
};

use setjoin_contracts::command::{CommitObservation, ExternalEffectState};

/// The invocation ID identifies a controller's database incarnation, even
/// after a restore or when several controllers share one DNS alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdCheckpoint {
    invocation_id: Option<[u8; 16]>,
    usn: i64,
}

impl AdCheckpoint {
    /// A valid legacy checkpoint carries no evidence of its originating DC.
    pub fn decode(raw: &str) -> Result<Option<Self>, crate::ldap::ClientError> {
        let invalid = || crate::ldap::ClientError::Search("invalid AD checkpoint".into());
        let value: serde_json::Value =
            setjoin_contracts::json::parse_json(raw.as_bytes()).map_err(|_| invalid())?;
        let map = value.as_object().ok_or_else(invalid)?;
        let text = value["usn"].as_str().ok_or_else(invalid)?;
        let usn = text.parse::<i64>().map_err(|_| invalid())?;
        if usn < 0 || usn.to_string() != text {
            return Err(invalid());
        }
        if map.len() == 1 {
            return Ok(None);
        }
        let guid = value["invocationId"].as_str().ok_or_else(invalid)?;
        let invocation_id = guid_from_string(guid).ok_or_else(invalid)?;
        if map.len() != 2 || invocation_id == [0; 16] || guid_to_string(&invocation_id) != guid {
            return Err(invalid());
        }
        Ok(Some(Self {
            invocation_id: Some(invocation_id),
            usn,
        }))
    }

    pub fn encode(&self) -> String {
        let mut value = serde_json::json!({"usn": self.usn.to_string()});
        if let Some(id) = self.invocation_id {
            value["invocationId"] = guid_to_string(&id).into();
        }
        value.to_string()
    }

    fn resume(previous: Option<Self>, invocation_id: [u8; 16]) -> Self {
        previous
            .filter(|saved| saved.invocation_id == Some(invocation_id))
            .unwrap_or(Self {
                invocation_id: Some(invocation_id),
                usn: 0,
            })
    }
}

/// A skipped local create is distinct from a lost commit acknowledgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LocalCreation {
    NotIssued,
    Attempted(CommitObservation),
}

/// Creation evidence for one account in one directory scope (#17.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnifiedCreationReport {
    pub local: LocalCreation,
    pub ad: ExternalEffectState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CreationFailure {
    NeitherCreated(UnifiedCreationReport),
    Partial(UnifiedCreationReport),
    Unknown(UnifiedCreationReport),
}

/// Supply the local create command's observation and use AD `Accepted` only
/// for confirmed creation of the same identity. An unverified effect is
/// `Unknown`, even if the request was sent. Reconcile partial or unknown
/// effects before any further write.
///
/// This report grants no authority to enable an account or retry a write.
/// The AD client's only write is a password change. Creating a disabled AD
/// object and enabling the linked account require a separately approved
/// write and activation contract.
pub fn unified_creation_report(
    local: LocalCreation,
    ad: ExternalEffectState,
) -> Result<UnifiedCreationReport, CreationFailure> {
    use CommitObservation::{Committed, RolledBack, Unknown};
    use ExternalEffectState as Ad;
    use LocalCreation::{Attempted, NotIssued};

    let report = UnifiedCreationReport { local, ad };
    match (local, ad) {
        (Attempted(Committed), Ad::Accepted) => Ok(report),
        (Attempted(Unknown), _) | (_, Ad::Unknown) => Err(CreationFailure::Unknown(report)),
        (Attempted(Committed), Ad::Failed | Ad::NotIssued)
        | (Attempted(RolledBack) | NotIssued, Ad::Accepted) => {
            Err(CreationFailure::Partial(report))
        }
        (Attempted(RolledBack) | NotIssued, Ad::Failed | Ad::NotIssued) => {
            Err(CreationFailure::NeitherCreated(report))
        }
    }
}

#[cfg(test)]
mod unified_creation_tests {
    use super::*;
    use CommitObservation::{Committed, RolledBack, Unknown};
    use CreationFailure::{NeitherCreated, Partial};
    use ExternalEffectState as Ad;
    use LocalCreation::{Attempted, NotIssued};

    #[test]
    fn only_confirmed_creation_on_both_sides_succeeds() {
        let report = UnifiedCreationReport {
            local: Attempted(Committed),
            ad: Ad::Accepted,
        };
        assert_eq!(unified_creation_report(report.local, report.ad), Ok(report));
    }

    #[test]
    fn either_one_sided_creation_is_a_partial_failure() {
        for (local, ad) in [
            (Attempted(Committed), Ad::Failed),
            (Attempted(Committed), Ad::NotIssued),
            (Attempted(RolledBack), Ad::Accepted),
            (NotIssued, Ad::Accepted),
        ] {
            let report = UnifiedCreationReport { local, ad };
            assert_eq!(unified_creation_report(local, ad), Err(Partial(report)));
        }
    }

    #[test]
    fn skipped_or_rejected_creates_do_not_imply_partial_success() {
        for local in [NotIssued, Attempted(RolledBack)] {
            for ad in [Ad::NotIssued, Ad::Failed] {
                let report = UnifiedCreationReport { local, ad };
                let result = unified_creation_report(local, ad);
                assert_eq!(result, Err(NeitherCreated(report)));
            }
        }
    }

    #[test]
    fn lost_acknowledgement_on_either_side_requires_reconciliation() {
        for (local, ad) in [
            (Attempted(Unknown), Ad::Accepted),
            (Attempted(Unknown), Ad::Failed),
            (Attempted(Unknown), Ad::NotIssued),
            (Attempted(Unknown), Ad::Unknown),
            (Attempted(Committed), Ad::Unknown),
            (Attempted(RolledBack), Ad::Unknown),
            (NotIssued, Ad::Unknown),
        ] {
            let report = UnifiedCreationReport { local, ad };
            assert_eq!(
                unified_creation_report(local, ad),
                Err(CreationFailure::Unknown(report))
            );
        }
    }
}

#[cfg(test)]
mod checkpoint_tests {
    use super::*;

    #[test]
    fn failover_cannot_reuse_a_foreign_usn() {
        let saved = AdCheckpoint {
            invocation_id: Some([1; 16]),
            usn: 900,
        };
        let previous = AdCheckpoint::decode(&saved.encode()).unwrap();
        assert_eq!(AdCheckpoint::resume(previous, [1; 16]), saved);
        let mut next = AdCheckpoint::resume(previous, [2; 16]);
        assert_eq!(next.usn, 0);
        next.usn = 12;
        let committed = AdCheckpoint::decode(&next.encode()).unwrap();
        assert_eq!(AdCheckpoint::resume(committed, [2; 16]).usn, 12);
        assert_eq!(AdCheckpoint::resume(committed, [1; 16]).usn, 0);
        let legacy = AdCheckpoint::decode(r#"{"usn":"900"}"#).unwrap();
        assert_eq!(AdCheckpoint::resume(legacy, [1; 16]).usn, 0);
    }

    #[test]
    fn malformed_checkpoints_cannot_downgrade_to_a_full_read() {
        for raw in [
            "{}",
            r#"{"usn":"-1"}"#,
            r#"{"usn":"01"}"#,
            r#"{"usn":1}"#,
            r#"{"usn":"1","usn":"2"}"#,
            r#"{"usn":"1","dc":"unknown"}"#,
            r#"{"usn":"1","invocationId":null}"#,
            r#"{"usn":"1","invocationId":"00000000-0000-0000-0000-000000000000"}"#,
        ] {
            assert!(AdCheckpoint::decode(raw).is_err(), "{raw}");
        }
    }
}

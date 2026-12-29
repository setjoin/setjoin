//! AD sync runtime (#381): wire client, normalized engine connector, worker
//! state and the route bodies of `admin.ADHandler`.
//!
//! Go's handler-built worker always runs the generation-fenced identity-source
//! pipeline (`SetIdentitySourceStore` binds `legacy:ad` to every worker), so the
//! legacy `ad/sync.go` upsert path is unreachable through the handler and is not
//! ported; the cursor is the source row's committed `{"usn":"<n>"}`.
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

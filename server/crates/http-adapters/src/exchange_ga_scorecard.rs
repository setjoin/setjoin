//! ARCH-048 §5 (#1527). Validate declared Exchange interoperability evidence
//! in memory. Evidence references are opaque and are never opened here.
#![forbid(unsafe_code)]

use std::collections::BTreeSet;

/// Published Microsoft Open Specifications for the clean-room implementation.
pub const OPEN_SPEC_REFERENCES: [&str; 8] = [
    "[MS-OXDSCLI]",
    "[MS-OXCMAPIHTTP]",
    "[MS-OXCROPS]",
    "[MS-OXNSPI]",
    "[MS-OXOAB]",
    "[MS-ASCMD]",
    "[MS-ASWBXML]",
    "[MS-OXWSCORE]",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize)]
pub enum ExchangeClient {
    Outlook2024Ltsc,
    AndroidOutlook,
    IosOutlook,
    #[serde(alias = "IosMail")]
    IosMailProbe,
}

impl ExchangeClient {
    pub const ALL: [Self; 4] = [
        Self::Outlook2024Ltsc,
        Self::AndroidOutlook,
        Self::IosOutlook,
        Self::IosMailProbe,
    ];

    pub const fn required(self) -> bool {
        !matches!(self, Self::IosMailProbe)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Journey {
    AutodiscoverSignIn,
    AttachmentsAndSearch,
    SharedMailboxSendAndRevoke,
    CalendarScheduleAndCancel,
    OfflineRestartAndSync,
    AdDisableCrossProtocolRevocation,
    MigrationCutoverZeroLossZeroDup,
}

impl Journey {
    pub const ALL: [Self; 7] = [
        Self::AutodiscoverSignIn,
        Self::AttachmentsAndSearch,
        Self::SharedMailboxSendAndRevoke,
        Self::CalendarScheduleAndCancel,
        Self::OfflineRestartAndSync,
        Self::AdDisableCrossProtocolRevocation,
        Self::MigrationCutoverZeroLossZeroDup,
    ];
}

/// NSPI needs its own revocation observation even though it shares MAPI/HTTP.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize)]
pub enum ExchangeProtocol {
    Autodiscover,
    Ews,
    Eas,
    MapiHttp,
    Nspi,
    Oab,
}

impl ExchangeProtocol {
    pub const ALL: [Self; 6] = [
        Self::Autodiscover,
        Self::Ews,
        Self::Eas,
        Self::MapiHttp,
        Self::Nspi,
        Self::Oab,
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum V1Exclusion {
    PublicFolders,
    HybridDeployment,
    DatabaseAvailabilityGroup,
    ExchangePowerShellCmdlets,
}

impl V1Exclusion {
    pub const fn tracking_issue(self) -> Option<&'static str> {
        match self {
            Self::PublicFolders => Some("#990"),
            _ => None,
        }
    }
}

pub const V1_EXCLUSIONS: [V1Exclusion; 4] = [
    V1Exclusion::PublicFolders,
    V1Exclusion::HybridDeployment,
    V1Exclusion::DatabaseAvailabilityGroup,
    V1Exclusion::ExchangePowerShellCmdlets,
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellOutcome {
    Unverified,
    Pass { evidence_ref: String },
    Fail { reason: String },
    ProbeRecorded { summary: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MigrationCounts {
    pub messages_lost: u64,
    pub messages_duplicated: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScorecardCell {
    pub client: ExchangeClient,
    pub journey: Journey,
    pub outcome: CellOutcome,
    /// Protocols for which this client's evidence confirms denial after AD disable.
    pub revoked_protocols: BTreeSet<ExchangeProtocol>,
    /// Missing reconciliation is distinct from an observed pair of zeros.
    pub migration: Option<MigrationCounts>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scorecard {
    pub cells: Vec<ScorecardCell>,
    /// Any attempt to require one of these features invalidates the V1 claim.
    pub claimed_exclusions: Vec<V1Exclusion>,
}

impl Scorecard {
    /// Probe observations remain available even when readiness returns blockers.
    pub fn probe_cells(&self) -> impl Iterator<Item = &ScorecardCell> {
        self.cells.iter().filter(|cell| !cell.client.required())
    }
}

fn matrix() -> impl Iterator<Item = (ExchangeClient, Journey)> {
    ExchangeClient::ALL
        .into_iter()
        .flat_map(|client| Journey::ALL.map(|journey| (client, journey)))
}

pub fn default_baseline_scorecard() -> Scorecard {
    Scorecard {
        cells: matrix()
            .map(|(client, journey)| ScorecardCell {
                client,
                journey,
                outcome: CellOutcome::Unverified,
                revoked_protocols: BTreeSet::new(),
                migration: None,
            })
            .collect(),
        claimed_exclusions: Vec::new(),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GaVerdict {
    pub probe_cells: Vec<ScorecardCell>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GaBlocker {
    ExclusionClaimed(V1Exclusion),
    Cell {
        client: ExchangeClient,
        journey: Journey,
        reason: CellBlocker,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CellBlocker {
    Missing,
    Duplicate,
    Unverified,
    Failed(String),
    ProbeOnly,
    BlankEvidence,
    DuplicateEvidence,
    MissingRevocations(Vec<ExchangeProtocol>),
    MissingMigrationCounts,
    MigrationDiscrepancy(MigrationCounts),
}

impl ScorecardCell {
    fn required_blocker(&self) -> Option<CellBlocker> {
        match &self.outcome {
            CellOutcome::Unverified => return Some(CellBlocker::Unverified),
            CellOutcome::Fail { reason } => return Some(CellBlocker::Failed(reason.clone())),
            CellOutcome::ProbeRecorded { .. } => return Some(CellBlocker::ProbeOnly),
            CellOutcome::Pass { evidence_ref } if evidence_ref.trim().is_empty() => {
                return Some(CellBlocker::BlankEvidence);
            }
            CellOutcome::Pass { .. } => {}
        }

        match self.journey {
            Journey::AdDisableCrossProtocolRevocation => {
                let missing: Vec<_> = ExchangeProtocol::ALL
                    .into_iter()
                    .filter(|protocol| !self.revoked_protocols.contains(protocol))
                    .collect();
                (!missing.is_empty()).then_some(CellBlocker::MissingRevocations(missing))
            }
            Journey::MigrationCutoverZeroLossZeroDup => match self.migration {
                None => Some(CellBlocker::MissingMigrationCounts),
                Some(MigrationCounts {
                    messages_lost: 0,
                    messages_duplicated: 0,
                }) => None,
                Some(counts) => Some(CellBlocker::MigrationDiscrepancy(counts)),
            },
            _ => None,
        }
    }
}

/// Require exactly one record per matrix entry. Only the three Outlook clients
/// gate readiness on their outcomes and journey-specific proof.
pub fn evaluate_ga_readiness(scorecard: &Scorecard) -> Result<GaVerdict, Vec<GaBlocker>> {
    let mut blockers: Vec<_> = scorecard
        .claimed_exclusions
        .iter()
        .copied()
        .map(GaBlocker::ExclusionClaimed)
        .collect();

    let mut seen_evidence = BTreeSet::new();
    for (client, journey) in matrix() {
        let mut cells = scorecard
            .cells
            .iter()
            .filter(|cell| cell.client == client && cell.journey == journey);
        let reason = match (cells.next(), cells.next()) {
            (None, _) => Some(CellBlocker::Missing),
            (Some(_), Some(_)) => Some(CellBlocker::Duplicate),
            (Some(cell), None) if client.required() => match cell.required_blocker() {
                Some(reason) => Some(reason),
                None => match &cell.outcome {
                    CellOutcome::Pass { evidence_ref }
                        if !seen_evidence.insert(evidence_ref.trim()) =>
                    {
                        Some(CellBlocker::DuplicateEvidence)
                    }
                    _ => None,
                },
            },
            (Some(_), None) => None,
        };
        if let Some(reason) = reason {
            blockers.push(GaBlocker::Cell {
                client,
                journey,
                reason,
            });
        }
    }

    if blockers.is_empty() {
        Ok(GaVerdict {
            probe_cells: scorecard.probe_cells().cloned().collect(),
        })
    } else {
        Err(blockers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ExchangeClient::{AndroidOutlook, IosMailProbe, IosOutlook, Outlook2024Ltsc};
    use Journey::*;

    const REQUIRED: [ExchangeClient; 3] = [Outlook2024Ltsc, AndroidOutlook, IosOutlook];

    fn passing_scorecard() -> Scorecard {
        let mut card = default_baseline_scorecard();
        for cell in &mut card.cells {
            if cell.client == IosMailProbe {
                continue;
            }
            cell.outcome = CellOutcome::Pass {
                evidence_ref: format!("synthetic-{:?}-{:?}", cell.client, cell.journey),
            };
            match cell.journey {
                AdDisableCrossProtocolRevocation => {
                    cell.revoked_protocols = ExchangeProtocol::ALL.into();
                }
                MigrationCutoverZeroLossZeroDup => {
                    cell.migration = Some(MigrationCounts {
                        messages_lost: 0,
                        messages_duplicated: 0,
                    });
                }
                _ => {}
            }
        }
        card
    }

    fn cell_mut(
        card: &mut Scorecard,
        client: ExchangeClient,
        journey: Journey,
    ) -> &mut ScorecardCell {
        card.cells
            .iter_mut()
            .find(|cell| cell.client == client && cell.journey == journey)
            .unwrap()
    }

    fn assert_blocked(
        card: &Scorecard,
        client: ExchangeClient,
        journey: Journey,
        reason: CellBlocker,
    ) {
        assert_eq!(
            evaluate_ga_readiness(card),
            Err(vec![GaBlocker::Cell {
                client,
                journey,
                reason,
            }])
        );
    }

    #[test]
    fn default_baseline_scorecard_fails_closed() {
        let card = default_baseline_scorecard();
        assert_eq!(card.cells.len(), 28);
        assert!(card.cells.iter().all(|cell| {
            cell.outcome == CellOutcome::Unverified
                && cell.revoked_protocols.is_empty()
                && cell.migration.is_none()
        }));
        let blockers = evaluate_ga_readiness(&card).unwrap_err();
        assert_eq!(blockers.len(), 21);
        assert_eq!(card.probe_cells().count(), 7);
        for journey in [
            AutodiscoverSignIn,
            AttachmentsAndSearch,
            SharedMailboxSendAndRevoke,
            CalendarScheduleAndCancel,
            OfflineRestartAndSync,
            AdDisableCrossProtocolRevocation,
            MigrationCutoverZeroLossZeroDup,
        ] {
            for client in REQUIRED {
                assert!(blockers.contains(&GaBlocker::Cell {
                    client,
                    journey,
                    reason: CellBlocker::Unverified,
                }));
            }
            assert!(card
                .probe_cells()
                .any(|cell| cell.client == IosMailProbe && cell.journey == journey));
        }
    }

    #[test]
    fn all_21_required_pass_with_ios_mail_probe_fail_is_ga_ready() {
        let mut card = passing_scorecard();
        for cell in &mut card.cells {
            if cell.client == IosMailProbe {
                cell.outcome = CellOutcome::Fail {
                    reason: "synthetic probe failure".into(),
                };
            }
        }
        let verdict = evaluate_ga_readiness(&card).unwrap();
        assert_eq!(verdict.probe_cells.len(), 7);
        assert!(verdict.probe_cells.iter().all(|cell| {
            cell.client == IosMailProbe && matches!(cell.outcome, CellOutcome::Fail { .. })
        }));
    }

    #[test]
    fn probe_recording_is_reported_but_cannot_replace_a_required_pass() {
        let mut card = passing_scorecard();
        let journey = OfflineRestartAndSync;
        let recorded = CellOutcome::ProbeRecorded {
            summary: "synthetic observation".into(),
        };
        cell_mut(&mut card, IosMailProbe, journey).outcome = recorded.clone();
        let verdict = evaluate_ga_readiness(&card).unwrap();
        assert!(verdict
            .probe_cells
            .iter()
            .any(|cell| cell.outcome == recorded));

        cell_mut(&mut card, IosOutlook, journey).outcome = recorded;
        assert_blocked(&card, IosOutlook, journey, CellBlocker::ProbeOnly);
    }

    #[test]
    fn missing_or_blank_evidence_ref_blocks_ga() {
        let journey = AttachmentsAndSearch;
        for evidence_ref in ["", "  \t\n", "\u{2003}"] {
            let mut card = passing_scorecard();
            cell_mut(&mut card, AndroidOutlook, journey).outcome = CellOutcome::Pass {
                evidence_ref: evidence_ref.into(),
            };
            assert_blocked(&card, AndroidOutlook, journey, CellBlocker::BlankEvidence);
        }
    }

    #[test]
    fn single_required_client_failure_blocks_ga() {
        for client in REQUIRED {
            let mut card = passing_scorecard();
            let journey = SharedMailboxSendAndRevoke;
            cell_mut(&mut card, client, journey).outcome = CellOutcome::Fail {
                reason: "send allowed after revoke".into(),
            };
            let reason = CellBlocker::Failed("send allowed after revoke".into());
            assert_blocked(&card, client, journey, reason);
        }
    }

    #[test]
    fn ad_revocation_missing_any_protocol_blocks_ga() {
        use ExchangeProtocol::*;

        let journey = AdDisableCrossProtocolRevocation;
        for protocol in [Autodiscover, Ews, Eas, MapiHttp, Nspi, Oab] {
            let mut card = passing_scorecard();
            let cell = cell_mut(&mut card, Outlook2024Ltsc, journey);
            assert!(cell.revoked_protocols.remove(&protocol));
            let reason = CellBlocker::MissingRevocations(vec![protocol]);
            assert_blocked(&card, Outlook2024Ltsc, journey, reason);
        }
    }

    #[test]
    fn migration_cutover_nonzero_loss_or_dup_blocks_ga() {
        let journey = MigrationCutoverZeroLossZeroDup;
        let mut card = passing_scorecard();
        cell_mut(&mut card, AndroidOutlook, journey).migration = None;
        assert_blocked(
            &card,
            AndroidOutlook,
            journey,
            CellBlocker::MissingMigrationCounts,
        );
        for (messages_lost, messages_duplicated) in [(1, 0), (0, 1), (1, 1)] {
            let counts = MigrationCounts {
                messages_lost,
                messages_duplicated,
            };
            cell_mut(&mut card, AndroidOutlook, journey).migration = Some(counts);
            let reason = CellBlocker::MigrationDiscrepancy(counts);
            assert_blocked(&card, AndroidOutlook, journey, reason);
        }
    }

    #[test]
    fn v1_exclusions_match_arch_048() {
        use V1Exclusion::*;

        assert_eq!(
            V1_EXCLUSIONS,
            [
                PublicFolders,
                HybridDeployment,
                DatabaseAvailabilityGroup,
                ExchangePowerShellCmdlets,
            ]
        );
        assert_eq!(PublicFolders.tracking_issue(), Some("#990"));
        for exclusion in V1_EXCLUSIONS {
            let mut card = passing_scorecard();
            card.claimed_exclusions.push(exclusion);
            assert_eq!(
                evaluate_ga_readiness(&card),
                Err(vec![GaBlocker::ExclusionClaimed(exclusion)])
            );
        }
    }

    #[test]
    fn duplicate_evidence_ref_blocks_ga() {
        let mut card = passing_scorecard();
        let first_ref = match &cell_mut(&mut card, Outlook2024Ltsc, AutodiscoverSignIn).outcome {
            CellOutcome::Pass { evidence_ref } => evidence_ref.clone(),
            other => panic!("expected pass, got {other:?}"),
        };
        cell_mut(&mut card, AndroidOutlook, AutodiscoverSignIn).outcome = CellOutcome::Pass {
            evidence_ref: format!("  {first_ref}  "),
        };
        assert_blocked(
            &card,
            AndroidOutlook,
            AutodiscoverSignIn,
            CellBlocker::DuplicateEvidence,
        );
    }

    #[test]
    fn duplicate_cell_rejected() {
        let mut card = passing_scorecard();
        let journey = AutodiscoverSignIn;
        let duplicate = cell_mut(&mut card, IosOutlook, journey).clone();
        card.cells.push(duplicate);
        assert_blocked(&card, IosOutlook, journey, CellBlocker::Duplicate);
    }

    #[test]
    fn missing_cell_rejected() {
        let mut card = passing_scorecard();
        let journey = CalendarScheduleAndCancel;
        card.cells
            .retain(|cell| cell.client != AndroidOutlook || cell.journey != journey);
        assert_blocked(&card, AndroidOutlook, journey, CellBlocker::Missing);
    }
}

//! In-memory verification of sanitized Exchange evidence (#1530, #1531).
//! Callers establish artifact origin and supply independent release pins.
//! A digest binds bytes to a declaration but cannot authenticate the operator
//! or prove where a run occurred.
#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Deserializer};
use setjoin_contracts::rfc3339::parse_strict;
use setjoin_http_wire::input::{parse_json, Object};
use sha2::{Digest, Sha256};

use crate::exchange_ga_scorecard::{
    evaluate_ga_readiness, CellOutcome, ExchangeClient, ExchangeProtocol, GaBlocker, GaVerdict,
    Journey, MigrationCounts, Scorecard, ScorecardCell,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceTopology {
    Ex2019Lab,
    ExSeCu1,
    CustomerAcceptance,
}

/// Release inputs supplied independently of the candidate's evidence bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExpectedRelease<'a> {
    pub candidate_sha: &'a str,
    pub server_build: &'a str,
    pub topology: EvidenceTopology,
    pub fixture_id: &'a str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedGaVerdict {
    pub topology: EvidenceTopology,
    pub candidate_sha: String,
    pub ga_verdict: GaVerdict,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseGateError {
    Evidence(Vec<EvidenceError>),
    Readiness(Vec<GaBlocker>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceProvenance {
    pub client_build: String,
    pub server_build: String,
    pub candidate_sha: String,
    pub topology: EvidenceTopology,
    pub fixture_id: String,
    pub operator: String,
    pub executed_at_utc: String,
    pub artifact_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationObservation {
    pub client_observed: bool,
    pub protocol_observed: BTreeSet<ExchangeProtocol>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReconciliation {
    pub total_items: u64,
    pub matched_items: u64,
    pub messages_lost: u64,
    pub messages_duplicated: u64,
    pub durable_receipt_id: String,
    pub write_fencing_verified: bool,
}

/// A declared pass for a required client, or a separate iOS Mail observation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvidenceRecord {
    pub client: ExchangeClient,
    pub journey: Journey,
    pub provenance: EvidenceProvenance,
    pub revocation: Option<RevocationObservation>,
    pub migration: Option<MigrationReconciliation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EvidenceError {
    EmptyBundle,
    /// Zero-based input position, without echoing untrusted metadata or bytes.
    AtRecord {
        index: usize,
        errors: Vec<EvidenceError>,
    },
    TopologyMismatch,
    CandidateMismatch,
    ServerBuildMismatch,
    ClientBuildMismatch,
    FixtureMismatch,
    InvalidArtifactJson,
    OutcomeNotPass,
    InvalidArtifactOutcome,
    WrongCellArtifact,
    PayloadMetadataMismatch(&'static str),
    ObservationMismatch,
    InvalidProtocolProbe,
    InvalidSourceInventory,
    InvalidDestinationItem,
    UnexpectedDestinationItem,
    RecoveryRunMismatch,
    DuplicateArtifact,
    BlankField(&'static str),
    InvalidCandidateSha,
    InvalidExecutedAtUtc,
    InvalidArtifactSha256,
    EmptyArtifact,
    ArtifactDigestMismatch,
    MissingRevocation,
    MissingClientObservation,
    MissingProtocol(ExchangeProtocol),
    MissingMigration,
    EmptyMigration,
    ItemCountMismatch,
    MessagesLost,
    MessagesDuplicated,
    UnverifiedWriteFencing,
}

fn lowercase_hex(value: &str, len: usize) -> bool {
    value.len() == len
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

impl EvidenceProvenance {
    fn validate(&self, bytes: &[u8], errors: &mut Vec<EvidenceError>) {
        for (field, value) in [
            ("client_build", &self.client_build),
            ("server_build", &self.server_build),
            ("fixture_id", &self.fixture_id),
            ("operator", &self.operator),
        ] {
            if value.trim().is_empty() {
                errors.push(EvidenceError::BlankField(field));
            }
        }
        if !lowercase_hex(&self.candidate_sha, 40) {
            errors.push(EvidenceError::InvalidCandidateSha);
        }
        if !self.executed_at_utc.ends_with('Z') || parse_strict(&self.executed_at_utc).is_none() {
            errors.push(EvidenceError::InvalidExecutedAtUtc);
        }
        if bytes.is_empty() {
            errors.push(EvidenceError::EmptyArtifact);
        }
        if !lowercase_hex(&self.artifact_sha256, 64) {
            errors.push(EvidenceError::InvalidArtifactSha256);
        } else if format!("{:x}", Sha256::digest(bytes)) != self.artifact_sha256 {
            errors.push(EvidenceError::ArtifactDigestMismatch);
        }
    }

    fn evidence_ref(&self) -> String {
        let topology = match self.topology {
            EvidenceTopology::Ex2019Lab => "ex2019-lab",
            EvidenceTopology::ExSeCu1 => "ex-se-cu1",
            EvidenceTopology::CustomerAcceptance => "customer-acceptance",
        };
        format!("{topology}:{}:{}", self.candidate_sha, self.artifact_sha256)
    }
}

// Journey-specific fields may be omitted. A present field must have its
// declared JSON type, so explicit null cannot stand in for an absent field.
fn present<'de, T, D>(deserializer: D) -> Result<Option<T>, D::Error>
where
    T: Deserialize<'de>,
    D: Deserializer<'de>,
{
    T::deserialize(deserializer).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    client: String,
    journey: String,
    outcome: String,
    candidate_sha: String,
    server_build: String,
    client_build: String,
    topology: String,
    fixture_id: String,
    operator: String,
    executed_at_utc: String,
    #[serde(default, deserialize_with = "present")]
    client_observed: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    protocol_probes: Option<Vec<Object<ProtocolProbe>>>,
    #[serde(default, deserialize_with = "present")]
    migration_run_id: Option<String>,
    #[serde(default, deserialize_with = "present")]
    source_item_ids: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    destination_item_ids: Option<Vec<String>>,
    #[serde(default, deserialize_with = "present")]
    recovery_receipt: Option<Object<RecoveryReceipt>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProtocolProbe {
    protocol: String,
    status: u16,
    probe_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecoveryReceipt {
    migration_run_id: String,
    receipt_id: String,
    write_fencing_verified: bool,
}

fn client_name(client: ExchangeClient) -> &'static str {
    match client {
        ExchangeClient::Outlook2024Ltsc => "Outlook2024Ltsc",
        ExchangeClient::AndroidOutlook => "AndroidOutlook",
        ExchangeClient::IosOutlook => "IosOutlook",
        ExchangeClient::IosMailProbe => "IosMailProbe",
    }
}

fn journey_name(journey: Journey) -> &'static str {
    match journey {
        Journey::AutodiscoverSignIn => "AutodiscoverSignIn",
        Journey::AttachmentsAndSearch => "AttachmentsAndSearch",
        Journey::SharedMailboxSendAndRevoke => "SharedMailboxSendAndRevoke",
        Journey::CalendarScheduleAndCancel => "CalendarScheduleAndCancel",
        Journey::OfflineRestartAndSync => "OfflineRestartAndSync",
        Journey::AdDisableCrossProtocolRevocation => "AdDisableCrossProtocolRevocation",
        Journey::MigrationCutoverZeroLossZeroDup => "MigrationCutoverZeroLossZeroDup",
    }
}

impl Artifact {
    fn bind(bytes: &[u8], record: &EvidenceRecord) -> Result<Self, EvidenceError> {
        // parse_json allows trailing JSON whitespace. Artifacts end at the closing brace.
        if bytes.last() != Some(&b'}') {
            return Err(EvidenceError::InvalidArtifactJson);
        }
        let Object(payload) =
            parse_json::<Object<Self>>(bytes).map_err(|_| EvidenceError::InvalidArtifactJson)?;
        if payload.client != client_name(record.client)
            || payload.journey != journey_name(record.journey)
        {
            return Err(EvidenceError::WrongCellArtifact);
        }
        let p = &record.provenance;
        let topology = match p.topology {
            EvidenceTopology::Ex2019Lab => "Ex2019Lab",
            EvidenceTopology::ExSeCu1 => "ExSeCu1",
            EvidenceTopology::CustomerAcceptance => "CustomerAcceptance",
        };
        for (field, actual, declared) in [
            ("candidate_sha", &payload.candidate_sha, &p.candidate_sha),
            ("server_build", &payload.server_build, &p.server_build),
            ("client_build", &payload.client_build, &p.client_build),
            ("fixture_id", &payload.fixture_id, &p.fixture_id),
            ("operator", &payload.operator, &p.operator),
            (
                "executed_at_utc",
                &payload.executed_at_utc,
                &p.executed_at_utc,
            ),
        ] {
            if actual != declared {
                return Err(EvidenceError::PayloadMetadataMismatch(field));
            }
        }
        if payload.topology != topology {
            return Err(EvidenceError::PayloadMetadataMismatch("topology"));
        }
        if record.client.required() {
            if payload.outcome != "pass" {
                return Err(EvidenceError::OutcomeNotPass);
            }
        } else if !matches!(
            payload.outcome.as_str(),
            "pass" | "fail" | "blocked" | "probe_recorded"
        ) {
            return Err(EvidenceError::InvalidArtifactOutcome);
        }
        Ok(payload)
    }
}

impl RevocationObservation {
    fn observe(
        client_observed: bool,
        probes: &[Object<ProtocolProbe>],
        required: bool,
    ) -> Result<(Self, BTreeSet<String>), EvidenceError> {
        let mut protocols = BTreeSet::new();
        let mut refs = BTreeSet::new();
        let mut denied = BTreeSet::new();
        for Object(probe) in probes {
            let protocol = match probe.protocol.as_str() {
                "Autodiscover" => ExchangeProtocol::Autodiscover,
                "Ews" => ExchangeProtocol::Ews,
                "Eas" => ExchangeProtocol::Eas,
                "MapiHttp" => ExchangeProtocol::MapiHttp,
                "Nspi" => ExchangeProtocol::Nspi,
                "Oab" => ExchangeProtocol::Oab,
                _ => return Err(EvidenceError::InvalidProtocolProbe),
            };
            let reference = probe.probe_ref.trim();
            if reference.is_empty()
                || !refs.insert(reference.to_owned())
                || !protocols.insert(protocol)
            {
                return Err(EvidenceError::InvalidProtocolProbe);
            }
            if matches!(probe.status, 401 | 403) {
                denied.insert(protocol);
            } else if required {
                return Err(EvidenceError::InvalidProtocolProbe);
            }
        }
        Ok((
            Self {
                client_observed,
                protocol_observed: denied,
            },
            refs,
        ))
    }

    fn validate(&self, errors: &mut Vec<EvidenceError>) {
        if !self.client_observed {
            errors.push(EvidenceError::MissingClientObservation);
        }
        for protocol in ExchangeProtocol::ALL {
            if !self.protocol_observed.contains(&protocol) {
                errors.push(EvidenceError::MissingProtocol(protocol));
            }
        }
    }
}

impl MigrationReconciliation {
    fn reconcile(
        run_id: &str,
        source_ids: &[String],
        destination_ids: &[String],
        receipt: RecoveryReceipt,
    ) -> Result<Self, EvidenceError> {
        if run_id.trim().is_empty() || receipt.migration_run_id != run_id {
            return Err(EvidenceError::RecoveryRunMismatch);
        }
        if receipt.receipt_id.trim().is_empty() {
            return Err(EvidenceError::BlankField("receipt_id"));
        }
        let mut source = BTreeSet::new();
        for id in source_ids {
            if id.trim().is_empty() || !source.insert(id) {
                return Err(EvidenceError::InvalidSourceInventory);
            }
        }
        let mut destination = BTreeSet::new();
        let mut duplicates = 0;
        for id in destination_ids {
            if id.trim().is_empty() {
                return Err(EvidenceError::InvalidDestinationItem);
            }
            if !source.contains(id) {
                return Err(EvidenceError::UnexpectedDestinationItem);
            }
            if !destination.insert(id) {
                duplicates += 1;
            }
        }
        // Destination is a subset of source. Only the first occurrence matches.
        let total_items = source.len() as u64;
        let matched_items = destination.len() as u64;
        Ok(Self {
            total_items,
            matched_items,
            messages_lost: total_items - matched_items,
            messages_duplicated: duplicates,
            durable_receipt_id: receipt.receipt_id,
            write_fencing_verified: receipt.write_fencing_verified,
        })
    }

    fn validate(&self, errors: &mut Vec<EvidenceError>) {
        if self.total_items == 0 {
            errors.push(EvidenceError::EmptyMigration);
        }
        if self.matched_items != self.total_items {
            errors.push(EvidenceError::ItemCountMismatch);
        }
        if self.messages_lost != 0 {
            errors.push(EvidenceError::MessagesLost);
        }
        if self.messages_duplicated != 0 {
            errors.push(EvidenceError::MessagesDuplicated);
        }
        if self.durable_receipt_id.trim().is_empty() {
            errors.push(EvidenceError::BlankField("durable_receipt_id"));
        }
        if !self.write_fencing_verified {
            errors.push(EvidenceError::UnverifiedWriteFencing);
        }
    }
}

struct Observations {
    revocation: Option<RevocationObservation>,
    probe_refs: BTreeSet<String>,
    migration: Option<MigrationReconciliation>,
}

impl Observations {
    fn derive(record: &EvidenceRecord, artifact: Artifact) -> Result<Self, EvidenceError> {
        let required = record.client.required();
        let ad = record.journey == Journey::AdDisableCrossProtocolRevocation;
        let cutover = record.journey == Journey::MigrationCutoverZeroLossZeroDup;
        let (revocation, probe_refs) = match (artifact.client_observed, artifact.protocol_probes) {
            (Some(client), Some(probes)) if ad => {
                let (observed, refs) = RevocationObservation::observe(client, &probes, required)?;
                (Some(observed), refs)
            }
            (None, None) if !ad || !required => (None, BTreeSet::new()),
            _ => return Err(EvidenceError::InvalidArtifactJson),
        };
        let migration = match (
            artifact.migration_run_id,
            artifact.source_item_ids,
            artifact.destination_item_ids,
            artifact.recovery_receipt,
        ) {
            (Some(run), Some(source), Some(destination), Some(Object(receipt))) if cutover => {
                let reconciliation =
                    MigrationReconciliation::reconcile(&run, &source, &destination, receipt)?;
                Some(reconciliation)
            }
            (None, None, None, None) if !cutover || !required => None,
            _ => return Err(EvidenceError::InvalidArtifactJson),
        };
        Ok(Self {
            revocation,
            probe_refs,
            migration,
        })
    }

    fn validate(&self, record: &EvidenceRecord, errors: &mut Vec<EvidenceError>) {
        if record.client.required() {
            if let Some(observed) = &self.revocation {
                observed.validate(errors);
                match &record.revocation {
                    None => errors.push(EvidenceError::MissingRevocation),
                    Some(declared) if declared != observed => declared.validate(errors),
                    _ => {}
                }
            }
            if let Some(observed) = &self.migration {
                observed.validate(errors);
                match &record.migration {
                    None => errors.push(EvidenceError::MissingMigration),
                    Some(declared) if declared != observed => declared.validate(errors),
                    _ => {}
                }
            }
        }
        if errors.is_empty()
            && (self.revocation != record.revocation || self.migration != record.migration)
        {
            errors.push(EvidenceError::ObservationMismatch);
        }
    }
}

/// Verify one artifact and its declaration. Only the observations reconstructed
/// from the hashed bytes enter the scorecard.
pub fn verify_artifact_and_build_cell(
    record: &EvidenceRecord,
    artifact_bytes: &[u8],
) -> Result<ScorecardCell, Vec<EvidenceError>> {
    verify_artifact(record, artifact_bytes).map(|(cell, _)| cell)
}

fn verify_artifact(
    record: &EvidenceRecord,
    artifact_bytes: &[u8],
) -> Result<(ScorecardCell, BTreeSet<String>), Vec<EvidenceError>> {
    let mut errors = Vec::new();
    record.provenance.validate(artifact_bytes, &mut errors);
    if !errors.is_empty() {
        return Err(errors);
    }
    let observed = Artifact::bind(artifact_bytes, record)
        .and_then(|artifact| Observations::derive(record, artifact))
        .map_err(|error| vec![error])?;
    observed.validate(record, &mut errors);
    if !errors.is_empty() {
        return Err(errors);
    }

    let evidence_ref = record.provenance.evidence_ref();
    let outcome = if record.client.required() {
        CellOutcome::Pass { evidence_ref }
    } else {
        CellOutcome::ProbeRecorded {
            summary: evidence_ref,
        }
    };
    let cell = ScorecardCell {
        client: record.client,
        journey: record.journey,
        outcome,
        revoked_protocols: observed
            .revocation
            .map(|observation| observation.protocol_observed)
            .unwrap_or_default(),
        migration: observed.migration.map(|migration| MigrationCounts {
            messages_lost: migration.messages_lost,
            messages_duplicated: migration.messages_duplicated,
        }),
    };
    Ok((cell, observed.probe_refs))
}

/// Verify a single run's declarations, including provenance for every probe.
/// Each client must use one exact build across all its journeys. Different
/// clients can have different builds, and iOS Mail outcomes remain informational.
/// Trimmed revocation probe references must be unique across all clients,
/// including failed or partial iOS Mail observations.
/// Matrix completeness and readiness remain the responsibility of
/// [evaluate_ga_readiness](crate::exchange_ga_scorecard::evaluate_ga_readiness).
pub fn verify_bundle(
    records: &[(&EvidenceRecord, &[u8])],
    expected: &ExpectedRelease<'_>,
) -> Result<Scorecard, Vec<EvidenceError>> {
    if records.is_empty() {
        return Err(vec![EvidenceError::EmptyBundle]);
    }
    let mut cells = Vec::with_capacity(records.len());
    let mut seen_digests = BTreeSet::new();
    let mut seen_probe_refs = BTreeSet::new();
    let mut client_builds = BTreeMap::new();
    let mut errors = Vec::new();
    for (index, &(record, bytes)) in records.iter().enumerate() {
        let provenance = &record.provenance;
        let mut issues = Vec::new();
        if provenance.topology != expected.topology {
            issues.push(EvidenceError::TopologyMismatch);
        }
        if provenance.candidate_sha != expected.candidate_sha {
            issues.push(EvidenceError::CandidateMismatch);
        }
        if provenance.server_build != expected.server_build {
            issues.push(EvidenceError::ServerBuildMismatch);
        }
        if provenance.fixture_id != expected.fixture_id {
            issues.push(EvidenceError::FixtureMismatch);
        }
        if record.client.required() && !seen_digests.insert(&provenance.artifact_sha256) {
            issues.push(EvidenceError::DuplicateArtifact);
        }
        // Binding every payload to the declaration also binds it to all four pins.
        match verify_artifact(record, bytes) {
            Ok(_) if !issues.is_empty() => {}
            Ok((_, refs)) if !seen_probe_refs.is_disjoint(&refs) => {
                issues.push(EvidenceError::InvalidProtocolProbe);
            }
            Ok((cell, refs)) => {
                let build = provenance.client_build.as_str();
                let first_build = client_builds
                    .entry(client_name(record.client))
                    .or_insert(build);
                if *first_build != build {
                    issues.push(EvidenceError::ClientBuildMismatch);
                } else {
                    seen_probe_refs.extend(refs);
                    cells.push(cell);
                }
            }
            Err(invalid) => issues.extend(invalid),
        }
        if !issues.is_empty() {
            errors.push(EvidenceError::AtRecord {
                index,
                errors: issues,
            });
        }
    }
    if errors.is_empty() {
        Ok(Scorecard {
            cells,
            claimed_exclusions: Vec::new(),
        })
    } else {
        Err(errors)
    }
}

/// Release callers must supply the intended topology, including for lab runs.
pub fn evaluate_verified_release_readiness(
    records: &[(&EvidenceRecord, &[u8])],
    expected: &ExpectedRelease<'_>,
) -> Result<VerifiedGaVerdict, ReleaseGateError> {
    let card = verify_bundle(records, expected).map_err(ReleaseGateError::Evidence)?;
    let ga_verdict = evaluate_ga_readiness(&card).map_err(ReleaseGateError::Readiness)?;
    Ok(VerifiedGaVerdict {
        topology: expected.topology,
        candidate_sha: expected.candidate_sha.to_owned(),
        ga_verdict,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exchange_ga_scorecard::default_baseline_scorecard;
    use serde_json::{json, Value};
    use EvidenceError::*;
    use EvidenceTopology::{CustomerAcceptance, Ex2019Lab, ExSeCu1};
    use ExchangeClient::{AndroidOutlook, IosMailProbe, Outlook2024Ltsc};
    use Journey::{
        AdDisableCrossProtocolRevocation, AutodiscoverSignIn, MigrationCutoverZeroLossZeroDup,
    };

    const CANDIDATE: &str = "0123456789abcdef0123456789abcdef01234567";
    const RELEASE: ExpectedRelease<'static> = ExpectedRelease {
        candidate_sha: CANDIDATE,
        server_build: "synthetic-server-1",
        topology: ExSeCu1,
        fixture_id: "synthetic-01",
    };

    type Fixture = (EvidenceRecord, Vec<u8>);

    fn record(client: ExchangeClient, journey: Journey) -> EvidenceRecord {
        let required = client.required();
        EvidenceRecord {
            client,
            journey,
            provenance: EvidenceProvenance {
                client_build: "synthetic-client-1".into(),
                server_build: "synthetic-server-1".into(),
                candidate_sha: CANDIDATE.into(),
                topology: ExSeCu1,
                fixture_id: "synthetic-01".into(),
                operator: "operator@example.test".into(),
                executed_at_utc: "2024-02-29T23:59:59.123Z".into(),
                artifact_sha256: String::new(),
            },
            revocation: (required && journey == AdDisableCrossProtocolRevocation).then(|| {
                RevocationObservation {
                    client_observed: true,
                    protocol_observed: ExchangeProtocol::ALL.into(),
                }
            }),
            migration: (required && journey == MigrationCutoverZeroLossZeroDup).then(|| {
                MigrationReconciliation {
                    total_items: 3,
                    matched_items: 3,
                    messages_lost: 0,
                    messages_duplicated: 0,
                    durable_receipt_id: "synthetic-receipt".into(),
                    write_fencing_verified: true,
                }
            }),
        }
    }

    fn required(journey: Journey) -> EvidenceRecord {
        record(Outlook2024Ltsc, journey)
    }

    fn payload(record: &EvidenceRecord) -> Value {
        let p = &record.provenance;
        let mut json = json!({
            "client": format!("{:?}", record.client),
            "journey": format!("{:?}", record.journey),
            "outcome": if record.client.required() { "pass" } else { "probe_recorded" },
            "candidate_sha": p.candidate_sha,
            "server_build": p.server_build,
            "client_build": p.client_build,
            "topology": format!("{:?}", p.topology),
            "fixture_id": p.fixture_id,
            "operator": p.operator,
            "executed_at_utc": p.executed_at_utc,
        });
        if record.client.required() {
            match record.journey {
                AdDisableCrossProtocolRevocation => {
                    json["client_observed"] = json!(true);
                    json["protocol_probes"] = json!(ExchangeProtocol::ALL.map(|protocol| {
                        json!({
                            "protocol": format!("{protocol:?}"),
                            "status": if protocol == ExchangeProtocol::Eas { 403 } else { 401 },
                            "probe_ref": format!("synthetic-{:?}-{protocol:?}", record.client),
                        })
                    }));
                }
                MigrationCutoverZeroLossZeroDup => {
                    json["migration_run_id"] = json!("run-1");
                    json["source_item_ids"] = json!(["a", "b", "c"]);
                    json["destination_item_ids"] = json!(["c", "a", "b"]);
                    json["recovery_receipt"] = json!({
                        "migration_run_id": "run-1",
                        "receipt_id": "synthetic-receipt",
                        "write_fencing_verified": true,
                    });
                }
                _ => {}
            }
        }
        json
    }

    fn with_bytes(mut record: EvidenceRecord, bytes: Vec<u8>) -> Fixture {
        record.provenance.artifact_sha256 = format!("{:x}", Sha256::digest(&bytes));
        (record, bytes)
    }

    fn fixture(record: EvidenceRecord) -> Fixture {
        let bytes = payload(&record).to_string().into_bytes();
        with_bytes(record, bytes)
    }

    fn pair(fixture: &Fixture) -> (&EvidenceRecord, &[u8]) {
        (&fixture.0, &fixture.1)
    }

    fn matrix(topology: EvidenceTopology) -> Vec<Fixture> {
        default_baseline_scorecard()
            .cells
            .into_iter()
            .map(|cell| {
                let mut record = record(cell.client, cell.journey);
                record.provenance.topology = topology;
                fixture(record)
            })
            .collect()
    }

    fn assert_rejected(record: &EvidenceRecord, error: EvidenceError) {
        let (record, bytes) = fixture(record.clone());
        assert_eq!(
            verify_artifact_and_build_cell(&record, &bytes),
            Err(vec![error])
        );
    }

    fn reject_payload(record: &EvidenceRecord, json: Value, error: EvidenceError) {
        let (record, bytes) = with_bytes(record.clone(), json.to_string().into_bytes());
        let errors = verify_artifact_and_build_cell(&record, &bytes).unwrap_err();
        assert!(
            errors.contains(&error),
            "expected {error:?}, got {errors:?}"
        );
    }

    #[test]
    fn complete_bundle_has_21_passes_and_seven_separate_probes() {
        let fixtures = matrix(ExSeCu1);
        let records: Vec<_> = fixtures.iter().map(pair).collect();
        let card = verify_bundle(&records, &RELEASE).unwrap();
        assert_eq!(card.cells.len(), 28);
        assert_eq!(
            card.cells
                .iter()
                .filter(|cell| matches!(cell.outcome, CellOutcome::Pass { .. }))
                .count(),
            21
        );
        let result = evaluate_verified_release_readiness(&records, &RELEASE).unwrap();
        assert_eq!(result.topology, ExSeCu1);
        assert_eq!(result.candidate_sha, CANDIDATE);
        let verdict = result.ga_verdict;
        assert_eq!(verdict, evaluate_ga_readiness(&card).unwrap());
        assert_eq!(verdict.probe_cells.len(), 7);
        assert!(verdict.probe_cells.iter().all(|cell| {
            matches!(cell.outcome, CellOutcome::ProbeRecorded { .. }) && cell.client == IosMailProbe
        }));
    }

    // One build per client, as in scripts/qualify/exchange_4client_evidence.py:320
    // and server/tests/conformance/src/exchange_4client_conformance.rs:443.
    #[test]
    fn cutover_from_another_client_build_cannot_complete_the_matrix() {
        let fixtures: Vec<_> = matrix(ExSeCu1)
            .into_iter()
            .map(|(mut record, _)| {
                record.provenance.client_build = format!("build-{:?}", record.client);
                fixture(record)
            })
            .collect();
        for client in ExchangeClient::ALL {
            let index = fixtures
                .iter()
                .position(|(record, _)| {
                    record.client == client && record.journey == MigrationCutoverZeroLossZeroDup
                })
                .unwrap();
            let mut updated = fixtures[index].0.clone();
            updated.provenance.client_build.push_str("-2");
            let updated = fixture(updated);
            assert!(verify_artifact_and_build_cell(&updated.0, &updated.1).is_ok());

            let mut records: Vec<_> = fixtures.iter().map(pair).collect();
            records[index] = pair(&updated);
            assert_eq!(
                evaluate_verified_release_readiness(&records, &RELEASE),
                Err(ReleaseGateError::Evidence(vec![AtRecord {
                    index,
                    errors: vec![ClientBuildMismatch],
                }]))
            );

            records[index] = pair(&fixtures[index]);
            records.reverse();
            assert!(evaluate_verified_release_readiness(&records, &RELEASE).is_ok());
        }
    }

    #[test]
    fn rejected_records_neither_set_nor_replace_the_client_build() {
        let mut stale = required(AutodiscoverSignIn);
        stale.provenance.server_build.push_str("-old");
        stale.provenance.client_build.push_str("-old");
        let mut blank = required(Journey::AttachmentsAndSearch);
        blank.provenance.client_build.clear();
        let mut changed = required(Journey::OfflineRestartAndSync);
        changed.provenance.client_build.push_str("-2");
        let fixtures = [
            fixture(stale),
            fixture(blank),
            fixture(required(MigrationCutoverZeroLossZeroDup)),
            fixture(changed),
            fixture(required(Journey::CalendarScheduleAndCancel)),
        ];
        assert_eq!(
            verify_bundle(&fixtures.each_ref().map(pair), &RELEASE),
            Err(vec![
                AtRecord {
                    index: 0,
                    errors: vec![ServerBuildMismatch],
                },
                AtRecord {
                    index: 1,
                    errors: vec![BlankField("client_build")],
                },
                AtRecord {
                    index: 3,
                    errors: vec![ClientBuildMismatch],
                },
            ])
        );
    }

    #[test]
    fn cutover_traces_are_bound_to_their_own_client_even_with_a_shared_receipt() {
        let outlook = fixture(required(MigrationCutoverZeroLossZeroDup));
        let android = fixture(record(AndroidOutlook, MigrationCutoverZeroLossZeroDup));
        assert_eq!(outlook.0.migration, android.0.migration);
        assert!(verify_bundle(&[pair(&outlook), pair(&android)], &RELEASE).is_ok());

        let (record, bytes) = with_bytes(android.0, outlook.1);
        assert_eq!(
            verify_artifact_and_build_cell(&record, &bytes),
            Err(vec![WrongCellArtifact])
        );
    }

    #[test]
    fn references_bind_topology_candidate_and_known_digest() {
        for (topology, tag) in [
            (Ex2019Lab, "ex2019-lab"),
            (ExSeCu1, "ex-se-cu1"),
            (CustomerAcceptance, "customer-acceptance"),
        ] {
            let mut record = required(AutodiscoverSignIn);
            record.provenance.topology = topology;
            let (record, bytes) = fixture(record);
            let digest = format!("{:x}", Sha256::digest(&bytes));
            let cell = verify_artifact_and_build_cell(&record, &bytes).unwrap();
            assert_eq!(
                cell.outcome,
                CellOutcome::Pass {
                    evidence_ref: format!("{tag}:{CANDIDATE}:{digest}"),
                }
            );
        }
    }

    #[test]
    fn tampered_bytes_and_empty_artifacts_are_rejected() {
        let (original, mut bytes) = fixture(required(AutodiscoverSignIn));
        bytes.insert(0, b' ');
        assert_eq!(
            verify_artifact_and_build_cell(&original, &bytes),
            Err(vec![ArtifactDigestMismatch])
        );
        let (empty, bytes) = with_bytes(record(IosMailProbe, AutodiscoverSignIn), Vec::new());
        assert_eq!(
            verify_artifact_and_build_cell(&empty, &bytes),
            Err(vec![EmptyArtifact])
        );
    }

    #[test]
    fn a_bad_probe_digest_rejects_the_bundle_without_returning_partial_cells() {
        let pass = fixture(required(AutodiscoverSignIn));
        let mut probe = fixture(record(IosMailProbe, AutodiscoverSignIn));
        probe.1.insert(0, b' ');
        assert_eq!(
            verify_bundle(&[pair(&pass), pair(&probe)], &RELEASE),
            Err(vec![AtRecord {
                index: 1,
                errors: vec![ArtifactDigestMismatch],
            }])
        );
    }

    #[test]
    fn blank_metadata_is_reported_together() {
        let mut record = required(AutodiscoverSignIn);
        let p = &mut record.provenance;
        p.client_build.clear();
        p.server_build = " ".into();
        p.fixture_id = "\t\n".into();
        p.operator = "\u{2003}".into();
        let (record, bytes) = fixture(record);
        assert_eq!(
            verify_artifact_and_build_cell(&record, &bytes),
            Err(vec![
                BlankField("client_build"),
                BlankField("server_build"),
                BlankField("fixture_id"),
                BlankField("operator"),
            ])
        );
    }

    #[test]
    fn hashes_require_exact_lowercase_ascii_hex() {
        for invalid in [
            String::new(),
            "a".repeat(39),
            "0".repeat(41),
            "F".repeat(40),
            "g".repeat(40),
            "\u{00e9}".repeat(20),
        ] {
            let mut record = required(AutodiscoverSignIn);
            record.provenance.candidate_sha = invalid;
            assert_rejected(&record, InvalidCandidateSha);
        }
        for invalid in [
            String::new(),
            "a".repeat(63),
            "0".repeat(65),
            "F".repeat(64),
            "g".repeat(64),
            "\u{00e9}".repeat(32),
        ] {
            let (mut record, bytes) = fixture(required(AutodiscoverSignIn));
            record.provenance.artifact_sha256 = invalid;
            assert_eq!(
                verify_artifact_and_build_cell(&record, &bytes),
                Err(vec![InvalidArtifactSha256])
            );
        }
    }

    #[test]
    fn timestamps_require_valid_calendar_time_and_literal_utc_z() {
        for invalid in [
            "",
            "2025-02-29T00:00:00Z",
            "2024-04-31T00:00:00Z",
            "2024-01-01T24:00:00Z",
            "2024-01-01T23:60:00Z",
            "2024-01-01T23:59:60Z",
            "2024-01-01T00:00:00+00:00",
            "2024-01-01 00:00:00Z",
            "2024-01-01T00:00:00.Z",
            "2024-01-01T00:00:00z",
        ] {
            let mut record = required(AutodiscoverSignIn);
            record.provenance.executed_at_utc = invalid.into();
            assert_rejected(&record, InvalidExecutedAtUtc);
        }
    }

    #[test]
    fn lab_evidence_cannot_qualify_se_cu1_or_customer_acceptance() {
        let valid = fixture(required(AutodiscoverSignIn));
        let mut lab = record(AndroidOutlook, AutodiscoverSignIn);
        lab.provenance.topology = Ex2019Lab;
        let lab = fixture(lab);
        let mixed = [pair(&valid), pair(&lab)];
        assert_eq!(
            verify_bundle(&mixed, &RELEASE),
            Err(vec![AtRecord {
                index: 1,
                errors: vec![TopologyMismatch],
            }])
        );
        let customer = ExpectedRelease {
            topology: CustomerAcceptance,
            ..RELEASE
        };
        for pair in mixed {
            assert_eq!(
                verify_bundle(&[pair], &customer),
                Err(vec![AtRecord {
                    index: 0,
                    errors: vec![TopologyMismatch],
                }])
            );
        }
    }

    #[test]
    fn stale_candidate_and_mismatched_probe_topology_are_rejected() {
        let mut stale = required(AutodiscoverSignIn);
        stale.provenance.candidate_sha = "a".repeat(40);
        let mut probe = record(IosMailProbe, AutodiscoverSignIn);
        probe.provenance.candidate_sha = "b".repeat(40);
        probe.provenance.topology = CustomerAcceptance;
        let fixtures = [fixture(stale), fixture(probe)];
        assert_eq!(
            verify_bundle(&fixtures.each_ref().map(pair), &RELEASE),
            Err(vec![
                AtRecord {
                    index: 0,
                    errors: vec![CandidateMismatch],
                },
                AtRecord {
                    index: 1,
                    errors: vec![TopologyMismatch, CandidateMismatch],
                },
            ])
        );
    }

    #[test]
    fn empty_bundle_and_reused_required_artifacts_are_rejected() {
        assert_eq!(verify_bundle(&[], &RELEASE), Err(vec![EmptyBundle]));
        let pass = fixture(required(AutodiscoverSignIn));
        assert_eq!(
            verify_bundle(&[pair(&pass), pair(&pass)], &RELEASE),
            Err(vec![AtRecord {
                index: 1,
                errors: vec![DuplicateArtifact],
            }])
        );
    }

    #[test]
    fn revocation_needs_the_client_and_each_independent_protocol() {
        let mut missing = required(AdDisableCrossProtocolRevocation);
        missing.revocation = None;
        assert_rejected(&missing, MissingRevocation);

        let mut protocols_only = required(AdDisableCrossProtocolRevocation);
        protocols_only.revocation.as_mut().unwrap().client_observed = false;
        assert_rejected(&protocols_only, MissingClientObservation);
        for protocol in ExchangeProtocol::ALL {
            let mut record = required(AdDisableCrossProtocolRevocation);
            let observation = record.revocation.as_mut().unwrap();
            observation.protocol_observed.remove(&protocol);
            assert_rejected(&record, MissingProtocol(protocol));
        }
    }

    #[test]
    fn migration_requires_nonempty_exact_reconciliation_receipt_and_fencing() {
        let mut missing = required(MigrationCutoverZeroLossZeroDup);
        missing.migration = None;
        assert_rejected(&missing, MissingMigration);

        let check = |change: fn(&mut MigrationReconciliation), error| {
            let mut record = required(MigrationCutoverZeroLossZeroDup);
            change(record.migration.as_mut().unwrap());
            assert_rejected(&record, error);
        };
        check(
            |m| {
                m.total_items = 0;
                m.matched_items = 0;
            },
            EmptyMigration,
        );
        check(|m| m.matched_items -= 1, ItemCountMismatch);
        check(|m| m.matched_items += 1, ItemCountMismatch);
        check(|m| m.messages_lost = 1, MessagesLost);
        check(|m| m.messages_duplicated = 1, MessagesDuplicated);
        check(
            |m| m.durable_receipt_id = " \t".into(),
            BlankField("durable_receipt_id"),
        );
        check(|m| m.write_fencing_verified = false, UnverifiedWriteFencing);
    }

    fn partial_revocation_probe() -> (EvidenceRecord, Value) {
        let mut probe = record(IosMailProbe, AdDisableCrossProtocolRevocation);
        probe.revocation = Some(RevocationObservation {
            client_observed: false,
            protocol_observed: [ExchangeProtocol::Eas].into(),
        });
        let mut json = payload(&probe);
        json["client_observed"] = json!(false);
        json["protocol_probes"] = json!([
            {"protocol": "Eas", "status": 403, "probe_ref": "probe-eas"},
            {"protocol": "Ews", "status": 200, "probe_ref": "probe-ews"}
        ]);
        (probe, json)
    }

    // Both capture validators check the build before registering probe references.
    // See scripts/qualify/exchange_4client_evidence.py:320–327 and
    // server/tests/conformance/src/exchange_4client_conformance.rs:443–466.
    #[test]
    fn rejected_client_build_does_not_reserve_revocation_probe_refs() {
        let sign_in = fixture(required(AutodiscoverSignIn));
        let retry = fixture(required(AdDisableCrossProtocolRevocation));
        let mut changed = retry.0.clone();
        changed.provenance.client_build = "synthetic-client-2".into();
        let rejected = fixture(changed);
        let source = payload(&retry.0);
        assert_eq!(
            payload(&rejected.0)["protocol_probes"],
            source["protocol_probes"]
        );
        assert_ne!(
            rejected.0.provenance.artifact_sha256,
            retry.0.provenance.artifact_sha256
        );
        assert!(verify_bundle(&[pair(&sign_in), pair(&retry)], &RELEASE).is_ok());

        let check = |records: &[(&EvidenceRecord, &[u8])], errors: Vec<EvidenceError>| {
            assert_eq!(verify_bundle(records, &RELEASE), Err(errors.clone()));
            assert_eq!(
                evaluate_verified_release_readiness(records, &RELEASE),
                Err(ReleaseGateError::Evidence(errors))
            );
        };
        let records = [pair(&sign_in), pair(&rejected), pair(&retry)];
        let mismatch = AtRecord {
            index: 1,
            errors: vec![ClientBuildMismatch],
        };
        check(&records, vec![mismatch.clone()]);

        // The accepted retry owns its references, including when a later
        // unsuccessful iOS Mail observation shares a trimmed reference.
        let reference = source["protocol_probes"][1]["probe_ref"].as_str().unwrap();
        let android = record(AndroidOutlook, AdDisableCrossProtocolRevocation);
        let mut android_json = payload(&android);
        let (probe, mut probe_json) = partial_revocation_probe();
        for json in [&mut android_json, &mut probe_json] {
            json["protocol_probes"][1]["probe_ref"] = json!(format!(" \t{reference}\u{2003}"));
        }
        let android = with_bytes(android, android_json.to_string().into_bytes());
        let probe = with_bytes(probe, probe_json.to_string().into_bytes());
        for (extra, error) in [
            (&android, InvalidProtocolProbe),
            (&probe, InvalidProtocolProbe),
            (&rejected, DuplicateArtifact),
        ] {
            assert!(verify_artifact_and_build_cell(&extra.0, &extra.1).is_ok());
            let mut extended = records.to_vec();
            extended.push(pair(extra));
            check(
                &extended,
                vec![
                    mismatch.clone(),
                    AtRecord {
                        index: 3,
                        errors: vec![error],
                    },
                ],
            );
        }
    }

    #[test]
    fn bundle_rejects_reused_probe_refs_across_clients_even_with_distinct_digests() {
        let pass = fixture(required(AdDisableCrossProtocolRevocation));
        let source = payload(&pass.0);
        let reference = source["protocol_probes"][0]["probe_ref"].as_str().unwrap();
        let android = record(AndroidOutlook, AdDisableCrossProtocolRevocation);
        let ios = record(ExchangeClient::IosOutlook, AdDisableCrossProtocolRevocation);
        for (record, mut json) in [
            (android.clone(), payload(&android)),
            (ios.clone(), payload(&ios)),
            partial_revocation_probe(),
        ] {
            // Include a cross-protocol alias and an unsuccessful iOS Mail probe.
            if record.client == AndroidOutlook {
                json["protocol_probes"][0]["probe_ref"] = json!(reference);
            } else {
                json["protocol_probes"][1]["probe_ref"] = json!(format!(" \t{reference}\u{2003}"));
            }
            let alias = with_bytes(record, json.to_string().into_bytes());
            assert_ne!(
                pass.0.provenance.artifact_sha256,
                alias.0.provenance.artifact_sha256
            );
            assert!(verify_artifact_and_build_cell(&alias.0, &alias.1).is_ok());
            for records in [[pair(&pass), pair(&alias)], [pair(&alias), pair(&pass)]] {
                let errors = vec![AtRecord {
                    index: 1,
                    errors: vec![InvalidProtocolProbe],
                }];
                assert_eq!(verify_bundle(&records, &RELEASE), Err(errors.clone()));
                assert_eq!(
                    evaluate_verified_release_readiness(&records, &RELEASE),
                    Err(ReleaseGateError::Evidence(errors))
                );
            }
        }
    }

    #[test]
    fn probe_preserves_partial_observations_without_claiming_a_pass() {
        let pass = fixture(required(AdDisableCrossProtocolRevocation));
        let (probe, json) = partial_revocation_probe();
        let probe = with_bytes(probe, json.to_string().into_bytes());
        let card = verify_bundle(&[pair(&probe), pair(&pass)], &RELEASE).unwrap();
        let cell = card.probe_cells().next().unwrap();
        let observed = BTreeSet::from([ExchangeProtocol::Eas]);
        assert_eq!(cell.revoked_protocols, observed);
        assert_eq!(
            cell.outcome,
            CellOutcome::ProbeRecorded {
                summary: probe.0.provenance.evidence_ref(),
            }
        );
    }

    #[test]
    fn probe_migration_preserves_discrepancies_for_reporting() {
        let mut probe = required(MigrationCutoverZeroLossZeroDup);
        let mut json = payload(&probe);
        probe.client = IosMailProbe;
        json["client"] = json!("IosMailProbe");
        json["outcome"] = json!("probe_recorded");
        json["destination_item_ids"] = json!(["a", "a", "a", "c"]);
        let migration = probe.migration.as_mut().unwrap();
        migration.matched_items = 2;
        migration.messages_lost = 1;
        migration.messages_duplicated = 2;
        let (probe, bytes) = with_bytes(probe, json.to_string().into_bytes());
        let cell = verify_artifact_and_build_cell(&probe, &bytes).unwrap();
        assert!(matches!(cell.outcome, CellOutcome::ProbeRecorded { .. }));
        assert_eq!(
            cell.migration,
            Some(MigrationCounts {
                messages_lost: 1,
                messages_duplicated: 2,
            })
        );
    }

    #[test]
    fn non_pass_outcome_rejected_for_required_journeys() {
        for journey in [
            AutodiscoverSignIn,
            AdDisableCrossProtocolRevocation,
            MigrationCutoverZeroLossZeroDup,
        ] {
            let record = required(journey);
            for outcome in ["fail", "incomplete", "blocked", "probe_recorded", ""] {
                let mut json = payload(&record);
                json["outcome"] = json!(outcome);
                reject_payload(&record, json, OutcomeNotPass);
            }
            let mut missing = payload(&record);
            missing.as_object_mut().unwrap().remove("outcome");
            reject_payload(&record, missing, InvalidArtifactJson);
        }
    }

    #[test]
    fn ios_mail_probe_outcome_validation() {
        let probe = record(IosMailProbe, AutodiscoverSignIn);
        for outcome in ["probe_recorded", "pass", "fail", "blocked"] {
            let mut json = payload(&probe);
            json["outcome"] = json!(outcome);
            let (record, bytes) = with_bytes(probe.clone(), json.to_string().into_bytes());
            let cell = verify_artifact_and_build_cell(&record, &bytes).unwrap();
            assert_eq!(
                cell.outcome,
                CellOutcome::ProbeRecorded {
                    summary: record.provenance.evidence_ref(),
                }
            );
        }
        for outcome in ["", "unknown"] {
            let mut json = payload(&probe);
            json["outcome"] = json!(outcome);
            reject_payload(&probe, json, InvalidArtifactOutcome);
        }
    }

    #[test]
    fn wrong_cell_artifact_rejected() {
        let record = required(AutodiscoverSignIn);
        for (key, value) in [
            ("client", "AndroidOutlook"),
            ("journey", "AttachmentsAndSearch"),
            ("client", "outlook2024ltsc"),
        ] {
            let mut json = payload(&record);
            json[key] = json!(value);
            reject_payload(&record, json, WrongCellArtifact);
        }
    }

    #[test]
    fn every_payload_metadata_field_is_bound_to_its_declaration() {
        let record = required(AutodiscoverSignIn);
        for field in [
            "candidate_sha",
            "server_build",
            "client_build",
            "topology",
            "fixture_id",
            "operator",
            "executed_at_utc",
        ] {
            let mut json = payload(&record);
            json[field] = json!("other");
            reject_payload(&record, json, PayloadMetadataMismatch(field));
        }
    }

    #[test]
    fn stale_candidate_or_server_build_or_fixture_rejected() {
        let valid = fixture(required(AutodiscoverSignIn));
        for client in ExchangeClient::ALL {
            for error in [CandidateMismatch, ServerBuildMismatch, FixtureMismatch] {
                let mut other = record(client, Journey::AttachmentsAndSearch);
                let p = &mut other.provenance;
                match error {
                    CandidateMismatch => p.candidate_sha = "a".repeat(40),
                    ServerBuildMismatch => p.server_build = "other-build".into(),
                    FixtureMismatch => p.fixture_id = "other-fixture".into(),
                    _ => unreachable!(),
                }
                let other = fixture(other);
                assert_eq!(
                    verify_bundle(&[pair(&valid), pair(&other)], &RELEASE),
                    Err(vec![AtRecord {
                        index: 1,
                        errors: vec![error],
                    }])
                );
            }
        }
    }

    #[test]
    fn aliased_artifact_digest_under_different_evidence_ref_rejected() {
        let (first, bytes) = fixture(required(AutodiscoverSignIn));
        let mut alias = first.clone();
        alias.client = AndroidOutlook;
        alias.provenance.topology = Ex2019Lab;
        assert_ne!(
            first.provenance.evidence_ref(),
            alias.provenance.evidence_ref()
        );
        let records = [(&first, bytes.as_slice()), (&alias, bytes.as_slice())];
        assert_eq!(
            verify_bundle(&records, &RELEASE),
            Err(vec![AtRecord {
                index: 1,
                errors: vec![TopologyMismatch, DuplicateArtifact, WrongCellArtifact],
            }])
        );
    }

    #[test]
    fn duplicate_json_key_or_unknown_field_in_artifact_rejected() {
        let record = required(MigrationCutoverZeroLossZeroDup);
        let json = payload(&record);
        let text = json.to_string();
        for invalid in [
            text.replacen('{', r#"{"cl\u0069ent":"Outlook2024Ltsc","#, 1),
            text.replace(r#""receipt_id":"#, r#""receipt_id":"x","receipt_id":"#),
            text.replacen('{', r#"{"messages_lost":0,"#, 1),
            text.replace(r#""receipt_id":"#, r#""other":0,"receipt_id":"#),
            format!("{text}{{}}"),
            format!("{text}\n"),
            format!("[{text}]"),
            text.replace("synthetic-client-1", r#"\uD800"#),
        ] {
            let (record, bytes) = with_bytes(record.clone(), invalid.into_bytes());
            assert_eq!(
                verify_artifact_and_build_cell(&record, &bytes),
                Err(vec![InvalidArtifactJson])
            );
        }
        let mut invalid = text.into_bytes();
        invalid[2] = 0xff;
        let (record, bytes) = with_bytes(record, invalid);
        assert_eq!(
            verify_artifact_and_build_cell(&record, &bytes),
            Err(vec![InvalidArtifactJson])
        );
        let plain = required(AutodiscoverSignIn);
        let mut misplaced = payload(&plain);
        misplaced["client_observed"] = Value::Null;
        reject_payload(&plain, misplaced, InvalidArtifactJson);
        let mut misplaced = payload(&plain);
        misplaced["client_observed"] = json!(true);
        misplaced["protocol_probes"] = json!([]);
        reject_payload(&plain, misplaced, InvalidArtifactJson);
        let ad = required(AdDisableCrossProtocolRevocation);
        let mut json = payload(&ad);
        json["protocol_probes"][0]["extra"] = json!(true);
        reject_payload(&ad, json, InvalidArtifactJson);
        let mut json = payload(&ad);
        json["protocol_probes"][0] = json!(["Autodiscover", 401, "ref"]);
        reject_payload(&ad, json, InvalidArtifactJson);
    }

    #[test]
    fn derived_migration_reconciliation_catches_lost_dup_and_extra_items() {
        let record = required(MigrationCutoverZeroLossZeroDup);
        for (items, error) in [
            (json!([]), MessagesLost),
            (json!(["a", "b", "a"]), MessagesLost),
            (json!(["a", "b", "a"]), MessagesDuplicated),
            (json!(["a", "b", "c", "c"]), MessagesDuplicated),
            (json!(["a", "b", "c", "extra"]), UnexpectedDestinationItem),
            (json!(["a", "b", " "]), InvalidDestinationItem),
        ] {
            let mut json = payload(&record);
            json["destination_item_ids"] = items;
            reject_payload(&record, json, error);
        }
        for ids in [json!(["a", "a", "c"]), json!(["a", " ", "c"])] {
            let mut json = payload(&record);
            json["source_item_ids"] = ids;
            reject_payload(&record, json, InvalidSourceInventory);
        }
        let mut empty = payload(&record);
        empty["source_item_ids"] = json!([]);
        empty["destination_item_ids"] = json!([]);
        reject_payload(&record, empty, EmptyMigration);

        let mut other = payload(&record);
        other["source_item_ids"] = json!(["a"]);
        other["destination_item_ids"] = json!(["a"]);
        reject_payload(&record, other, ObservationMismatch);
    }

    #[test]
    fn migration_recovery_receipt_run_id_mismatch_rejected() {
        let record = required(MigrationCutoverZeroLossZeroDup);
        for (field, value, error) in [
            ("migration_run_id", json!("run-2"), RecoveryRunMismatch),
            ("receipt_id", json!(" "), BlankField("receipt_id")),
            ("receipt_id", json!("different"), ObservationMismatch),
            (
                "write_fencing_verified",
                json!(false),
                UnverifiedWriteFencing,
            ),
        ] {
            let mut json = payload(&record);
            json["recovery_receipt"][field] = value;
            reject_payload(&record, json, error);
        }
        let mut json = payload(&record);
        json["migration_run_id"] = json!(" ");
        json["recovery_receipt"]["migration_run_id"] = json!(" ");
        reject_payload(&record, json, RecoveryRunMismatch);
    }

    #[test]
    fn ad_revocation_requires_401_or_403_and_probe_ref_for_all_six_protocols() {
        let record = required(AdDisableCrossProtocolRevocation);
        let mut client = payload(&record);
        client["client_observed"] = json!(false);
        reject_payload(&record, client, MissingClientObservation);
        for (index, protocol) in ExchangeProtocol::ALL.into_iter().enumerate() {
            let mut missing = payload(&record);
            let probes = missing["protocol_probes"].as_array_mut().unwrap();
            probes.remove(index);
            reject_payload(&record, missing, MissingProtocol(protocol));
            for (field, value) in [
                ("status", json!(200)),
                ("status", json!(404)),
                ("probe_ref", json!(" \t")),
                ("protocol", json!("other")),
            ] {
                let mut json = payload(&record);
                json["protocol_probes"][index][field] = value;
                reject_payload(&record, json, InvalidProtocolProbe);
            }
        }
        for field in ["probe_ref", "protocol"] {
            let mut json = payload(&record);
            json["protocol_probes"][1][field] = json["protocol_probes"][0][field].clone();
            reject_payload(&record, json, InvalidProtocolProbe);
        }
    }

    #[test]
    fn required_journeys_reject_absent_proof_fields() {
        let migration = required(MigrationCutoverZeroLossZeroDup);
        for field in [
            "source_item_ids",
            "destination_item_ids",
            "migration_run_id",
            "recovery_receipt",
        ] {
            let mut json = payload(&migration);
            json.as_object_mut().unwrap().remove(field);
            reject_payload(&migration, json, InvalidArtifactJson);
        }
        let mut positional = payload(&migration);
        positional["recovery_receipt"] = json!(["run-1", "synthetic-receipt", true]);
        reject_payload(&migration, positional, InvalidArtifactJson);

        let ad = required(AdDisableCrossProtocolRevocation);
        for field in ["client_observed", "protocol_probes"] {
            let mut json = payload(&ad);
            json.as_object_mut().unwrap().remove(field);
            reject_payload(&ad, json, InvalidArtifactJson);
        }
        for field in ["protocol", "status", "probe_ref"] {
            let mut json = payload(&ad);
            let probe = json["protocol_probes"][0].as_object_mut().unwrap();
            probe.remove(field);
            reject_payload(&ad, json, InvalidArtifactJson);
        }
    }

    #[test]
    fn lab_topology_never_satisfies_se_cu1_or_customer_acceptance() {
        let lab = matrix(Ex2019Lab);
        let records: Vec<_> = lab.iter().map(pair).collect();
        let expected = ExpectedRelease {
            topology: Ex2019Lab,
            ..RELEASE
        };
        let result = evaluate_verified_release_readiness(&records, &expected).unwrap();
        assert_eq!(result.topology, Ex2019Lab);
        for topology in [ExSeCu1, CustomerAcceptance] {
            let expected = ExpectedRelease {
                topology,
                ..RELEASE
            };
            assert!(matches!(
                evaluate_verified_release_readiness(&records, &expected),
                Err(ReleaseGateError::Evidence(_))
            ));
        }
    }

    #[test]
    fn release_gate_rejects_structurally_incomplete_verified_evidence() {
        let pass = fixture(required(AutodiscoverSignIn));
        assert!(matches!(
            evaluate_verified_release_readiness(&[pair(&pass)], &RELEASE),
            Err(ReleaseGateError::Readiness(_))
        ));
    }
}

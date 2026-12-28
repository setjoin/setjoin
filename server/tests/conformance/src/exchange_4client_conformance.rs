//! Offline assertions for the ARCH-048 v1 capture (#1527, #1556).
//!
//! The caller supplies independent controller pins and the evaluation clock.
//! This verifies saved observations only. Client execution, custody, receipt
//! authentication and release approval remain outside this module.

use serde_json::Value;
use setjoin_contracts::{go_time::parse_rfc3339_jiff, ids::Digest, json::parse_json};
use std::collections::{BTreeMap, BTreeSet};
use tokio_rustls::rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256;

const MAX_BYTES: usize = 16 * 1024 * 1024;
const MAX_AGE_SECONDS: i64 = 7 * 24 * 60 * 60;
const PROBE: &str = "IosMailProbe";
const CLIENTS: [&str; 4] = ["Outlook2024Ltsc", "AndroidOutlook", "IosOutlook", PROBE];
const SHARED: &str = "SharedMailboxSendAndRevoke";
const DISABLE: &str = "AdDisableCrossProtocolRevocation";
const CUTOVER: &str = "MigrationCutoverZeroLossZeroDup";
const JOURNEYS: [&str; 7] = [
    "AutodiscoverSignIn",
    "AttachmentsAndSearch",
    SHARED,
    "CalendarScheduleAndCancel",
    "OfflineRestartAndSync",
    DISABLE,
    CUTOVER,
];
const PROTOCOLS: [&str; 6] = ["Autodiscover", "Ews", "Eas", "MapiHttp", "Nspi", "Oab"];
const SPECS: [&str; 8] = [
    "[MS-OXDSCLI]",
    "[MS-OXCMAPIHTTP]",
    "[MS-OXCROPS]",
    "[MS-OXNSPI]",
    "[MS-OXOAB]",
    "[MS-ASCMD]",
    "[MS-ASWBXML]",
    "[MS-OXWSCORE]",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Json,
    Sse,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Tier {
    SyntheticLab,
    ExchangeSeCu1,
    CustomerAcceptance,
}

#[derive(Clone, Copy)]
pub struct Pins<'a> {
    pub input_sha256: &'a str,
    pub candidate_sha: &'a str,
    pub tenant_sha256: &'a str,
    pub tier: Tier,
    pub customer_receipt_sha256: Option<&'a str>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// A fixture assertion conveys no live-client result.
    Synthetic {
        success: bool,
    },
    Pass,
    Fail,
}

#[derive(Debug, Eq, PartialEq)]
pub struct Report {
    pub tier: Tier,
    pub required: BTreeMap<(&'static str, &'static str), Outcome>,
    pub ios_mail: BTreeMap<&'static str, Outcome>,
}

/// Fixed diagnostics keep untrusted capture contents out of error messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Size,
    Framing,
    Json,
    Schema,
    Fingerprint,
    DigestMismatch,
    Provenance,
    Timestamp,
    Matrix,
    Observation,
    OutcomeMismatch,
    RequiredFailure {
        client: &'static str,
        journey: &'static str,
    },
}

fn fields(value: &Value, keys: &[&str]) -> Result<(), Error> {
    let object = value.as_object().ok_or(Error::Schema)?;
    if object.len() != keys.len() || !keys.iter().all(|key| object.contains_key(*key)) {
        return Err(Error::Schema);
    }
    Ok(())
}

fn string(value: &Value) -> Result<&str, Error> {
    value.as_str().ok_or(Error::Schema)
}

fn fingerprint(hex: &str) -> Result<Digest, Error> {
    let digest = Digest::from_hex(hex).map_err(|_| Error::Fingerprint)?;
    if digest.0 == [0; 32] {
        return Err(Error::Fingerprint);
    }
    Ok(digest)
}

// Use the SHA-256 provider already linked through tokio-rustls. No TLS
// connection or process-wide provider installation is needed.
fn sha256(bytes: &[u8]) -> Result<Digest, Error> {
    let suite = TLS13_AES_128_GCM_SHA256.tls13().ok_or(Error::Fingerprint)?;
    let output = suite.common.hash_provider.hash(bytes);
    Ok(Digest(
        output.as_ref().try_into().map_err(|_| Error::Fingerprint)?,
    ))
}

fn check_digest(bytes: &[u8], hex: &str) -> Result<(), Error> {
    if fingerprint(hex)? != sha256(bytes)? {
        return Err(Error::DigestMismatch);
    }
    Ok(())
}

fn utc_seconds(raw: &str) -> Result<i64, Error> {
    if raw.len() != 20 || !raw.ends_with('Z') || raw.starts_with("0000") {
        return Err(Error::Timestamp);
    }
    let (_, _, stamp) = parse_rfc3339_jiff(raw).ok_or(Error::Timestamp)?;
    Ok(stamp.as_second())
}

/// Decode exactly one dispatched capture. Preserve data-line boundaries and
/// ignore comments without treating EOF as a dispatch delimiter.
fn sse_data(text: &str) -> Result<String, Error> {
    let normalized = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .replace("\r\n", "\n")
        .replace('\r', "\n");
    let lines = normalized.strip_suffix('\n').ok_or(Error::Framing)?;
    let mut data = String::new();
    let mut named = false;
    let mut dispatched = false;
    for line in lines.split('\n') {
        if line.starts_with(':') {
            continue;
        }
        if line.is_empty() {
            if named && data.is_empty() {
                return Err(Error::Framing);
            }
            dispatched = !data.is_empty();
            continue;
        }
        if dispatched {
            return Err(Error::Framing);
        }
        let (key, value) = line.split_once(':').ok_or(Error::Framing)?;
        let value = value.strip_prefix(' ').unwrap_or(value);
        match key {
            "event" if !named && value == "capture" => named = true,
            "data" => {
                data.push_str(value);
                data.push('\n');
            }
            _ => return Err(Error::Framing),
        }
    }
    if !dispatched || data.trim().is_empty() {
        return Err(Error::Framing);
    }
    data.pop();
    Ok(data)
}

fn check_run(run: &Value, pins: Pins<'_>) -> Result<(), Error> {
    const FINGERPRINTS: [&str; 5] = [
        "tenant_sha256",
        "operator",
        "run_id",
        "server_build",
        "fixture_id",
    ];
    let mut keys = FINGERPRINTS.to_vec();
    keys.extend([
        "tier",
        "topology",
        "execution",
        "candidate_sha",
        "windows_server",
        "exchange_server",
    ]);
    let server = string(&run["exchange_server"])?;
    let (tier, topology, execution) = match (pins.tier, pins.customer_receipt_sha256, server) {
        (Tier::SyntheticLab, None, "Exchange2019") => ("synthetic_lab", "Ex2019Lab", "synthetic"),
        (Tier::ExchangeSeCu1, None, "ExchangeSeCu1") => {
            ("exchange_se_cu1", "ExSeCu1", "live_client")
        }
        (Tier::CustomerAcceptance, Some(receipt), "Exchange2019" | "ExchangeSeCu1") => {
            fingerprint(receipt)?;
            keys.push("customer_receipt_sha256");
            if run["customer_receipt_sha256"] != receipt {
                return Err(Error::Provenance);
            }
            ("customer_acceptance", "CustomerAcceptance", "live_client")
        }
        _ => return Err(Error::Provenance),
    };
    fields(run, &keys)?;
    for key in FINGERPRINTS {
        fingerprint(string(&run[key])?)?;
    }
    let candidate = pins.candidate_sha;
    if candidate.len() != 40
        || candidate.bytes().all(|b| b == b'0')
        || !candidate
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        || run["candidate_sha"] != candidate
        || run["tenant_sha256"] != pins.tenant_sha256
        || run["tier"] != tier
        || run["topology"] != topology
        || run["execution"] != execution
        || run["windows_server"] != "WindowsServer2019"
    {
        return Err(Error::Provenance);
    }
    Ok(())
}

fn revocation<'a>(obs: &'a Value, probe_refs: &mut BTreeSet<&'a str>) -> Result<bool, Error> {
    fields(obs, &["ad_disabled", "client_observed", "protocol_probes"])?;
    let rows = obs["protocol_probes"].as_array().ok_or(Error::Schema)?;
    if obs["ad_disabled"] != true || rows.len() != PROTOCOLS.len() {
        return Err(Error::Observation);
    }
    let mut remaining = BTreeSet::from(PROTOCOLS);
    for row in rows {
        fields(
            row,
            &[
                "protocol",
                "before_allowed",
                "status",
                "stale_session_leak",
                "probe_ref",
            ],
        )?;
        let reference = string(&row["probe_ref"])?;
        fingerprint(reference)?;
        if !remaining.remove(string(&row["protocol"])?)
            || !probe_refs.insert(reference)
            || row["before_allowed"] != true
            || !matches!(row["status"].as_u64(), Some(401 | 403))
            || row["stale_session_leak"] != false
        {
            return Err(Error::Observation);
        }
    }
    obs["client_observed"].as_bool().ok_or(Error::Schema)
}

fn inventory(items: &[Value]) -> Result<BTreeSet<&str>, Error> {
    items
        .iter()
        .map(|item| {
            let id = string(item)?;
            fingerprint(id)?;
            Ok(id)
        })
        .collect()
}

fn migration(obs: &Value, run_id: &Value) -> Result<bool, Error> {
    fields(
        obs,
        &[
            "migration_run_id",
            "source_item_ids",
            "destination_item_ids",
            "recovery_receipt",
            "new_mail_recovered",
        ],
    )?;
    let receipt = &obs["recovery_receipt"];
    fields(
        receipt,
        &["migration_run_id", "receipt_id", "write_fencing_verified"],
    )?;
    fingerprint(string(&receipt["receipt_id"])?)?;
    if &obs["migration_run_id"] != run_id
        || &receipt["migration_run_id"] != run_id
        || receipt["write_fencing_verified"] != true
    {
        return Err(Error::Observation);
    }
    let source = obs["source_item_ids"].as_array().ok_or(Error::Schema)?;
    let destination = obs["destination_item_ids"]
        .as_array()
        .ok_or(Error::Schema)?;
    let expected = inventory(source)?;
    let actual = inventory(destination)?;
    if expected.is_empty() || expected.len() != source.len() || !actual.is_subset(&expected) {
        return Err(Error::Observation);
    }
    let recovered = obs["new_mail_recovered"].as_bool().ok_or(Error::Schema)?;
    Ok(recovered && actual == expected && actual.len() == destination.len())
}

fn observed<'a>(
    journey: &str,
    obs: &'a Value,
    run_id: &Value,
    probe_refs: &mut BTreeSet<&'a str>,
) -> Result<bool, Error> {
    let steps: &[&str] = match journey {
        "AutodiscoverSignIn" => &["discovered", "signed_in"],
        "AttachmentsAndSearch" => &[
            "attachment_sent",
            "attachment_retrieved",
            "search_found_message",
        ],
        SHARED => &["sent", "access_revoked", "subsequent_send_denied"],
        "CalendarScheduleAndCancel" => &["scheduled", "cancelled", "attendees_updated"],
        "OfflineRestartAndSync" => &[
            "worked_offline",
            "cache_survived_restart",
            "synced_after_reconnect",
        ],
        DISABLE => return revocation(obs, probe_refs),
        CUTOVER => return migration(obs, run_id),
        _ => return Err(Error::Matrix),
    };
    fields(obs, steps)?;
    if journey == SHARED && obs["subsequent_send_denied"] != true {
        return Err(Error::Observation);
    }
    let mut success = true;
    for step in steps {
        success &= obs[*step].as_bool().ok_or(Error::Schema)?;
    }
    Ok(success)
}

fn known(value: &Value, allowed: &[&'static str]) -> Result<&'static str, Error> {
    let name = string(value)?;
    allowed
        .iter()
        .copied()
        .find(|&item| item == name)
        .ok_or(Error::Matrix)
}

fn parse_capture(raw: &[u8], format: Format, input_sha256: &str) -> Result<Value, Error> {
    if raw.is_empty() || raw.len() > MAX_BYTES {
        return Err(Error::Size);
    }
    check_digest(raw, input_sha256)?;
    let text = std::str::from_utf8(raw).map_err(|_| Error::Json)?;
    let data;
    let json = match format {
        Format::Json => text,
        Format::Sse => {
            data = sse_data(text)?;
            &data
        }
    };
    // No v1 field contains '$'. Block serde_json's reserved wrapper keys
    // even when another workspace dependency enables raw_value.
    if json.contains('$') || json.contains(r"\u0024") {
        return Err(Error::Json);
    }
    let mut doc: Value = parse_json(json.as_bytes()).map_err(|_| Error::Json)?;
    // All admitted field names and values are ASCII. Compact sorted JSON
    // therefore matches the controller's canonical payload bytes.
    doc.sort_all_objects();
    fields(&doc, &["schema", "run", "client_builds", "records"])?;
    if doc["schema"] != "setjoin.exchange.4client.capture/v1" {
        return Err(Error::Schema);
    }
    Ok(doc)
}

/// Verify a pinned v1 JSON document or saved SSE event at an explicit UTC
/// second (YYYY-MM-DDTHH:MM:SSZ). A report requires all 28 observations.
/// All 24 revocation probes must have distinct references across the capture.
/// Only a pinned live tier can yield Pass. Ordinary iOS Mail failures are
/// reported separately, while invalid evidence rejects the entire capture.
pub fn verify(raw: &[u8], format: Format, pins: Pins<'_>, now_utc: &str) -> Result<Report, Error> {
    let now = utc_seconds(now_utc)?;
    let doc = parse_capture(raw, format, pins.input_sha256)?;
    let run = &doc["run"];
    check_run(run, pins)?;
    let builds = &doc["client_builds"];
    fields(builds, &CLIENTS)?;
    for client in CLIENTS {
        fingerprint(string(&builds[client])?)?;
    }

    let records = doc["records"].as_array().ok_or(Error::Schema)?;
    if records.len() != CLIENTS.len() * JOURNEYS.len() {
        return Err(Error::Matrix);
    }
    let mut report = Report {
        tier: pins.tier,
        required: BTreeMap::new(),
        ios_mail: BTreeMap::new(),
    };
    let mut artifacts = BTreeSet::new();
    let mut probe_refs = BTreeSet::new();
    for record in records {
        fields(record, &["payload", "artifact_sha256"])?;
        let payload = &record["payload"];
        fields(
            payload,
            &[
                "client",
                "client_build",
                "journey",
                "run",
                "executed_at_utc",
                "no_binary_decompilation",
                "open_spec",
                "outcome",
                "observation",
            ],
        )?;
        let client = known(&payload["client"], &CLIENTS)?;
        let journey = known(&payload["journey"], &JOURNEYS)?;
        if &payload["run"] != run
            || payload["client_build"] != builds[client]
            || payload["no_binary_decompilation"] != true
            || !SPECS.contains(&string(&payload["open_spec"])?)
        {
            return Err(Error::Provenance);
        }
        let executed = utc_seconds(string(&payload["executed_at_utc"])?)?;
        let age = now.checked_sub(executed).ok_or(Error::Timestamp)?;
        if !(0..=MAX_AGE_SECONDS).contains(&age) {
            return Err(Error::Timestamp);
        }
        let artifact = string(&record["artifact_sha256"])?;
        check_digest(
            &serde_json::to_vec(payload).map_err(|_| Error::Json)?,
            artifact,
        )?;
        if !artifacts.insert(artifact) {
            return Err(Error::Matrix);
        }
        let success = observed(
            journey,
            &payload["observation"],
            &run["run_id"],
            &mut probe_refs,
        )?;
        let declared = if success { "pass" } else { "fail" };
        if payload["outcome"] != declared {
            return Err(Error::OutcomeMismatch);
        }
        if !success && client != PROBE {
            return Err(Error::RequiredFailure { client, journey });
        }
        let outcome = match (pins.tier, success) {
            (Tier::SyntheticLab, _) => Outcome::Synthetic { success },
            (_, true) => Outcome::Pass,
            (_, false) => Outcome::Fail,
        };
        let previous = if client == PROBE {
            report.ios_mail.insert(journey, outcome)
        } else {
            report.required.insert((client, journey), outcome)
        };
        if previous.is_some() {
            return Err(Error::Matrix);
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests;

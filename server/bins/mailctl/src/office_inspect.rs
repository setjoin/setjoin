//! Offline preflight for an independently captured Drive version and its copy.
use crate::client::Failure;
use serde::Deserialize;
use setjoin_mime::office::{
    assess_office_open, AdmissionOutcome, OfficePreflightReport, OfficePreflightRequest,
    OriginalLocator, PermissionFacts, PermissionState, MAX_PREFLIGHT_INPUT_BYTES,
};
use std::io::Read;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Facts {
    original: OriginalLocator,
    display_name: String,
    declared_mime: String,
    declared_size: u64,
    permissions: PermissionFacts,
}

fn read_regular(path: &str, limit: usize) -> Result<Vec<u8>, Failure> {
    let regular = std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file());
    if !regular {
        return Err("expected a regular file".into());
    }
    let file = std::fs::File::open(path).map_err(|_| "cannot open input")?;
    let meta = file.metadata().map_err(|_| "cannot inspect input")?;
    if !meta.is_file() || meta.len() > limit as u64 {
        return Err("blocked: invalid input or size limit exceeded".into());
    }
    let mut bytes = Vec::new();
    file.take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read input")?;
    if bytes.len() as u64 != meta.len() {
        return Err("blocked: input size changed".into());
    }
    Ok(bytes)
}

fn inspect(facts: Facts, path: &str) -> Result<OfficePreflightReport, Failure> {
    let bytes = if facts.permissions.read == PermissionState::Allowed {
        read_regular(path, MAX_PREFLIGHT_INPUT_BYTES)?
    } else {
        Vec::new()
    };
    Ok(assess_office_open(&OfficePreflightRequest {
        original: &facts.original,
        display_name: &facts.display_name,
        declared_mime: Some(&facts.declared_mime),
        declared_size: Some(facts.declared_size),
        permissions: facts.permissions,
        bytes: &bytes,
    }))
}

pub fn run(args: &[String]) -> Result<(), Failure> {
    let [manifest, path] = args else {
        return Err("usage: mailctl office inspect <facts.json> <copy>".into());
    };
    let facts = serde_json::from_slice(&read_regular(manifest, 16 * 1024)?)
        .map_err(|_| "invalid Office version facts")?;
    let report = inspect(facts, path)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&report).map_err(|_| "cannot render report")?
    );
    if report.outcome != AdmissionOutcome::Editable {
        return Err(Failure::from("do not edit this copy").exit(2));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_mime::office::{AdmissionReason, Integrity};

    #[test]
    fn denied_and_unknown_read_never_open_the_copy() {
        for read in ["denied", "unknown"] {
            let facts: Facts = serde_json::from_value(serde_json::json!({
                "original": {"spaceId": 1, "nodeId": 2, "versionId": 3, "contentSha256": "a".repeat(64)},
                "displayName": "example.docx", "declaredMime": "application/octet-stream",
                "declaredSize": 20, "permissions": {"read": read, "edit": "allowed", "download": "allowed"}
            })).unwrap();
            let report = inspect(facts, "").unwrap();
            assert_eq!(report.original.version_id, 3);
            assert_eq!(report.integrity, Integrity::NotInspected);
            assert_eq!(report.outcome, AdmissionOutcome::Blocked);
            assert_eq!(
                report.reasons,
                [if read == "denied" {
                    AdmissionReason::ReadPermissionDenied
                } else {
                    AdmissionReason::ReadPermissionUnknown
                }]
            );
            assert!(report.fallbacks.is_empty());
            assert!(!report.writeback.permitted);
        }
    }
}

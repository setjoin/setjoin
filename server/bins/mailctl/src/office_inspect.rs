//! Offline preflight for an independently captured Drive version and its copy.
use crate::client::Failure;
use serde::Deserialize;
use setjoin_contracts::json::{parse_json, Object};
use setjoin_mime::office::{
    assess_office_open, AdmissionOutcome, OfficePreflightReport, OfficePreflightRequest,
    OriginalLocator, PermissionFacts, PermissionState, MAX_PREFLIGHT_INPUT_BYTES,
};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Facts {
    original: Object<OriginalLocator>,
    display_name: String,
    declared_mime: String,
    declared_size: u64,
    permissions: Object<PermissionFacts>,
}

fn parse_facts(bytes: &[u8]) -> Result<Facts, Failure> {
    parse_json::<Object<Facts>>(bytes)
        .map(|facts| facts.0)
        .map_err(|_| "invalid Office version facts".into())
}

fn read_regular(path: &str, limit: usize) -> Result<Vec<u8>, Failure> {
    let before = std::fs::symlink_metadata(path).map_err(|_| "cannot inspect input")?;
    if !before.is_file() {
        return Err("expected a regular file".into());
    }
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| "cannot open input")?;
    let meta = file.metadata().map_err(|_| "cannot inspect input")?;
    if before.dev() != meta.dev() || before.ino() != meta.ino() || before.len() != meta.len() {
        return Err("blocked: input changed".into());
    }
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
    let permissions = facts.permissions.0;
    let bytes = if permissions.read == PermissionState::Allowed {
        read_regular(path, MAX_PREFLIGHT_INPUT_BYTES)?
    } else {
        Vec::new()
    };
    Ok(assess_office_open(&OfficePreflightRequest {
        original: &facts.original.0,
        display_name: &facts.display_name,
        declared_mime: Some(&facts.declared_mime),
        declared_size: Some(facts.declared_size),
        permissions,
        bytes: &bytes,
    }))
}

pub fn run(args: &[String]) -> Result<(), Failure> {
    let [manifest, path] = args else {
        return Err("usage: mailctl office inspect <facts.json> <copy>".into());
    };
    let facts = parse_facts(&read_regular(manifest, 16 * 1024)?)?;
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

    fn manifest(read: &str) -> serde_json::Value {
        serde_json::json!({
            "original": {"spaceId": 1, "nodeId": 2, "versionId": 3, "contentSha256": "a".repeat(64)},
            "displayName": "example.docx", "declaredMime": "application/octet-stream",
            "declaredSize": 20, "permissions": {"read": read, "edit": "denied", "download": "allowed"}
        })
    }

    #[test]
    fn facts_require_named_objects_with_only_known_fields() {
        use serde_json::json;
        let valid = manifest("allowed");
        let facts = parse_facts(valid.to_string().as_bytes()).unwrap();
        assert_eq!(facts.permissions.0.edit, PermissionState::Denied);
        assert_eq!(facts.permissions.0.download, PermissionState::Allowed);
        let positional = json!([
            valid["original"],
            "example.docx",
            "application/octet-stream",
            20,
            valid["permissions"]
        ]);
        assert!(parse_facts(positional.to_string().as_bytes()).is_err());
        for (key, value) in [
            ("original", json!([1, 2, 3, "a".repeat(64)])),
            ("permissions", json!(["allowed", "denied", "allowed"])),
        ] {
            let mut invalid = valid.clone();
            invalid[key] = value;
            assert!(parse_facts(invalid.to_string().as_bytes()).is_err());
        }
        for pointer in ["", "/original", "/permissions"] {
            let mut invalid = valid.clone();
            invalid.pointer_mut(pointer).unwrap()["extra"] = json!(true);
            assert!(parse_facts(invalid.to_string().as_bytes()).is_err());
        }
        let raw = valid.to_string();
        let tagged = raw.replace(r#""denied""#, r#"{"allowed":null}"#);
        assert!(parse_facts(tagged.as_bytes()).is_err());
        let duplicate = raw.replace(r#""edit":"#, r#""ed\u0069t":"allowed","edit":"#);
        assert!(parse_facts(duplicate.as_bytes()).is_err());
        assert!(parse_facts(format!("{raw} null").as_bytes()).is_err());
    }

    #[test]
    fn denied_and_unknown_read_never_open_the_copy() {
        for read in ["denied", "unknown"] {
            let facts = parse_facts(manifest(read).to_string().as_bytes()).unwrap();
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

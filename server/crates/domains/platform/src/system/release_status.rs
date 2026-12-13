//! The host verifies and publishes this non-secret projection atomically.
//! Nothing on disk can supply the running binary's version.
use jiff::Timestamp;
use serde::Deserialize;
use serde_json::{json, Value};
use setjoin_contracts::{
    json::{parse_json, Object},
    rfc3339::parse_strict,
};
use setjoin_schema::{parse_calver, BUILD_VERSION};
use std::path::Path;
use tokio::io::AsyncReadExt;

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Status {
    running_version: String,
    staged_version: Option<String>,
    staged_manifest_sha256: Option<String>,
    staged_expires_at: Option<String>,
    advisory: Option<Object<Advisory>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Advisory {
    channel: String,
    latest_version: String,
    published_at: String,
    expires_at: String,
}

fn utc(raw: &str) -> Option<Timestamp> {
    if parse_strict(raw)?.offset_secs != 0 || !raw.ends_with('Z') {
        return None;
    }
    raw.parse().ok()
}

fn staged(status: &Status, now: Timestamp) -> Option<&str> {
    let version = status.staged_version.as_deref()?;
    let digest = status.staged_manifest_sha256.as_deref()?;
    let expires = utc(status.staged_expires_at.as_deref()?)?;
    let candidate = parse_calver(version).ok()?;
    if digest.len() != 64
        || !digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        || now >= expires
        || (status.running_version != "0.0.0"
            && candidate <= parse_calver(&status.running_version).ok()?)
    {
        return None;
    }
    Some(version)
}

fn advisory(a: &Advisory, running: &str, channel: &str, now: Timestamp) -> Option<Value> {
    let published = utc(&a.published_at)?;
    let expires = utc(&a.expires_at)?;
    let latest = parse_calver(&a.latest_version).ok()?;
    let current = if running == "0.0.0" {
        (0, 0, 0)
    } else {
        parse_calver(running).ok()?
    };
    if !matches!(channel, "community" | "enterprise")
        || a.channel != channel
        || published > now
        || published >= expires
        || latest < current
    {
        return None;
    }
    let state = if now >= expires {
        "stale"
    } else if latest == current {
        "current"
    } else {
        "update_available"
    };
    Some(
        json!({"status":state, "latestVersion":a.latest_version, "publishedAt":a.published_at, "expiresAt":a.expires_at}),
    )
}

fn project(bytes: &[u8], running: &str, channel: &str, now: Timestamp) -> Value {
    let status = parse_json::<Object<Status>>(bytes)
        .ok()
        .map(|s| s.0)
        .filter(|s| s.running_version == running);
    let staged_version = status.as_ref().and_then(|s| staged(s, now));
    let info = status
        .as_ref()
        .and_then(|s| s.advisory.as_ref())
        .and_then(|a| advisory(&a.0, running, channel, now))
        .unwrap_or_else(
            || json!({"status":"unknown","latestVersion":null,"publishedAt":null,"expiresAt":null}),
        );
    json!({"version":running,"stagedVersion":staged_version,"advisory":info})
}

async fn bounded(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    let meta = tokio::fs::symlink_metadata(path).await?;
    if !meta.is_file() || meta.len() > limit {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    let mut bytes = Vec::new();
    tokio::fs::File::open(path)
        .await?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() as u64 > limit {
        return Err(std::io::ErrorKind::InvalidData.into());
    }
    Ok(bytes)
}

/// Trusted host configuration, never decoded from the request.
#[derive(Clone)]
pub struct ReleaseStatusPaths {
    pub status: std::path::PathBuf,
    pub channel: std::path::PathBuf,
}

impl Default for ReleaseStatusPaths {
    fn default() -> Self {
        Self {
            status: std::env::var_os("SETJOIN_RELEASE_STATUS_FILE")
                .map(Into::into)
                .unwrap_or_else(|| "/var/lib/setjoin/release-status.json".into()),
            channel: std::env::var_os("SETJOIN_UPDATE_CHANNEL_FILE")
                .map(Into::into)
                .unwrap_or_else(|| "/etc/setjoin/update-channel".into()),
        }
    }
}

pub(super) async fn read(paths: &ReleaseStatusPaths) -> Value {
    let bytes = bounded(&paths.status, 16384).await.unwrap_or_default();
    let channel = match bounded(&paths.channel, 64).await {
        Ok(raw) => String::from_utf8(raw).unwrap_or_default(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => "community".into(),
        Err(_) => String::new(),
    };
    project(&bytes, BUILD_VERSION, channel.trim(), Timestamp::now())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture() -> Value {
        json!({"runningVersion":"2027.9.1","stagedVersion":"2027.10.0","stagedManifestSha256":"a".repeat(64),
            "stagedExpiresAt":"2027-10-02T00:00:00Z","advisory":{"channel":"community","latestVersion":"2027.10.0",
            "publishedAt":"2027-10-01T00:00:00Z","expiresAt":"2027-10-02T00:00:00Z"}})
    }

    fn at(data: &Value, now: &str) -> Value {
        project(
            data.to_string().as_bytes(),
            "2027.9.1",
            "community",
            now.parse().unwrap(),
        )
    }

    #[test]
    fn expiry_and_version_order_are_checked_on_each_read() {
        let mut data = fixture();
        let live = at(&data, "2027-10-01T00:00:00Z");
        assert_eq!(live["version"], "2027.9.1");
        assert_eq!(live["stagedVersion"], "2027.10.0");
        assert_eq!(live["advisory"]["status"], "update_available");
        let expired = at(&data, "2027-10-02T00:00:00Z");
        assert!(expired["stagedVersion"].is_null());
        assert_eq!(expired["advisory"]["status"], "stale");
        assert_eq!(expired["advisory"]["latestVersion"], "2027.10.0");
        data["stagedManifestSha256"] = json!("bad");
        data["advisory"]["latestVersion"] = json!("2027.9.1");
        let current = at(&data, "2027-10-01T00:00:00Z");
        assert_eq!(current["advisory"]["status"], "current");
        assert!(current["stagedVersion"].is_null());
    }

    #[test]
    fn invalid_advisories_cannot_claim_currency() {
        let now = "2027-10-01T00:00:00Z";
        let unknown =
            json!({"status":"unknown","latestVersion":null,"publishedAt":null,"expiresAt":null});
        for (field, bad) in [
            ("channel", "enterprise"),
            ("latestVersion", "2027.8.1"),
            ("latestVersion", "0.0.0"),
            ("publishedAt", "2027-10-01T00:00:01Z"),
            ("expiresAt", "invalid"),
        ] {
            let mut data = fixture();
            data["advisory"][field] = json!(bad);
            assert_eq!(at(&data, now)["advisory"], unknown);
        }
        for bytes in [
            b"".as_slice(),
            b"{}",
            b"bad",
            b"{\"runningVersion\":\"x\",\"runningVersion\":\"0.0.0\"}",
        ] {
            assert_eq!(
                project(bytes, "0.0.0", "community", now.parse().unwrap())["advisory"],
                unknown
            );
        }
        let mut mismatch = fixture();
        mismatch["runningVersion"] = json!("2027.8.1");
        assert_eq!(
            at(&mismatch, now),
            json!({"version":"2027.9.1","stagedVersion":null,"advisory":unknown})
        );
    }
}

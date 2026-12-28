//! Stage B checks one acquisition against a trusted plan and the installation's
//! cross-channel high-water mark. It has no runtime, activation or data authority.

use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::Deserialize;
use setjoin_contracts::json::{parse_json, Object};
use setjoin_schema::parse_calver;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

#[cfg(test)]
mod tests;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Channel {
    Community,
    Enterprise,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Access {
    Community,
    Enterprise,
    EnterpriseGrace,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    Scope,
    Signatures,
    Manifest,
    Lifetime,
    Channel,
    Version,
    TargetMismatch,
    Downgrade,
    Equivocation,
    Inventory,
    Entitlement,
    /// Pause new Enterprise artifacts and support only. Keep the installation,
    /// mail, sign-in, data access, export and restore available.
    EnterpriseExpired,
}

/// Local authority supplied independently of the portable release.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    tenant_id: i64,
    owner_id: i64,
    installation_id: i64,
    generation: i64,
}

impl Scope {
    pub fn new(
        tenant_id: i64,
        owner_id: i64,
        installation_id: i64,
        generation: i64,
    ) -> Result<Self, Rejection> {
        if tenant_id <= 0 || owner_id <= 0 || installation_id <= 0 || generation <= 0 {
            return Err(Rejection::Scope);
        }
        Ok(Self {
            tenant_id,
            owner_id,
            installation_id,
            generation,
        })
    }
}

#[derive(Clone, Copy)]
pub struct ReleasePin<'a> {
    pub version: &'a str,
    pub manifest_sha256: &'a str,
}

#[derive(Clone, Copy)]
pub struct Checkpoint<'a> {
    pub scope: Scope,
    pub release: ReleasePin<'a>,
}

/// The entitlement authority must authenticate the offline document, resolve
/// installation ownership and intersect its version ranges with this exact target.
/// Never deserialize this projection from a request or from release.json.
#[derive(Clone, Copy)]
pub struct EnterpriseGrant<'a> {
    pub scope: Scope,
    pub version: &'a str,
    pub valid_from: &'a str,
    pub valid_until: &'a str,
    pub grace_until: &'a str,
}

/// Trusted host inputs. The high-water mark is mandatory even on channel changes.
pub struct Plan<'a> {
    pub scope: Scope,
    pub high_water: Checkpoint<'a>,
    pub target: ReleasePin<'a>,
    pub channel: Channel,
    pub arch: &'a str,
    pub now: &'a str,
    pub grant: Option<EnterpriseGrant<'a>>,
}

/// Approved production Ed25519 release root from the host trust store.
#[derive(Clone, Copy)]
pub struct ReleaseKey<'a> {
    pub id: &'a str,
    pub public_key: [u8; 32],
}

#[derive(Clone, Copy)]
pub struct Artifact<'a> {
    pub path: &'a str,
    pub mode: &'a str,
    pub bytes: &'a [u8],
}

macro_rules! redact {
    ($($name:ident $(<$lifetime:lifetime>)?),+ $(,)?) => {$(
        impl fmt::Debug for $name $(<$lifetime>)? {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(concat!(stringify!($name), " [redacted]"))
            }
        }
    )+};
}
redact!(
    Scope,
    ReleasePin<'_>,
    Checkpoint<'_>,
    EnterpriseGrant<'_>,
    Plan<'_>,
    ReleaseKey<'_>,
    Artifact<'_>,
);

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Signature {
    key_id: String,
    signature: String,
}

fn authenticate(raw: &[u8], detached: &[u8], roots: &[ReleaseKey<'_>]) -> Result<(), Rejection> {
    if !(2..=16).contains(&roots.len()) || detached.len() > 64 << 10 {
        return Err(Rejection::Signatures);
    }
    let mut trusted = BTreeMap::new();
    let mut keys = BTreeSet::new();
    for root in roots {
        let id = root.id.as_bytes();
        if id.len() > 128
            || !id.first().is_some_and(u8::is_ascii_alphanumeric)
            || !id
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(c))
            || !keys.insert(root.public_key)
            || trusted.insert(root.id, root.public_key).is_some()
        {
            return Err(Rejection::Signatures);
        }
    }
    let signatures: Vec<Object<Signature>> =
        parse_json(detached).map_err(|_| Rejection::Signatures)?;
    if !(2..=roots.len()).contains(&signatures.len()) {
        return Err(Rejection::Signatures);
    }
    for Object(signature) in signatures {
        // Consume both the ID and its unique key exactly once.
        let key = trusted
            .remove(signature.key_id.as_str())
            .ok_or(Rejection::Signatures)?;
        let bytes = STANDARD_NO_PAD
            .decode(signature.signature)
            .map_err(|_| Rejection::Signatures)?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(raw, &bytes)
            .map_err(|_| Rejection::Signatures)?;
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Manifest {
    format: String,
    version: String,
    source_commit: String,
    channels: Vec<String>,
    os: String,
    arch: String,
    published_at: String,
    expires_at: String,
    minimum_free_bytes: u64,
    schema_floor: i32,
    schema_version: i32,
    registry_sha256: String,
    migrations: Vec<Object<Migration>>,
    major_boundaries: Vec<String>,
    webmail_build_id: String,
    files: Vec<Object<File>>,
    legacy_sources: Vec<serde::de::IgnoredAny>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Migration {
    version: i32,
    file: String,
    sha256: String,
    impact: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    path: String,
    mode: String,
    size: u64,
    sha256: String,
}

impl File {
    fn matches(&self, artifact: &Artifact<'_>) -> bool {
        let path = self.path.as_str();
        if path.len() > 4096
            || path.split('/').any(|part| matches!(part, "" | "." | ".."))
            || path.contains(['\\', ':'])
            || path.chars().any(char::is_control)
        {
            return false;
        }
        let valid_mode = match path {
            "setjoind" | "mailctl" | "asrbotd" => self.mode == "0755" && self.size > 0,
            p if p.starts_with("webmail/") || p.starts_with("sql/") => self.mode == "0644",
            p if p.starts_with("deploy/") || p.starts_with("scripts/") => {
                matches!(self.mode.as_str(), "0644" | "0755")
            }
            _ => false,
        };
        valid_mode
            && self.mode == artifact.mode
            && self.size == artifact.bytes.len() as u64
            && self.sha256 == sha256(artifact.bytes)
    }
}

fn hex(value: &str, length: usize) -> bool {
    value.len() == length
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn sha256(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

// Fixed-width UTC seconds sort in chronological order after strict calendar validation.
fn utc(value: &str) -> bool {
    value.len() == 20
        && value.ends_with('Z')
        && setjoin_contracts::rfc3339::parse_strict(value).is_some()
}

fn version(value: &str) -> Result<(u16, u8, u16), Rejection> {
    parse_calver(value).map_err(|_| Rejection::Version)
}

impl Manifest {
    fn check_lineage(&self, plan: &Plan<'_>, digest: &str) -> Result<(), Rejection> {
        let prior = plan.high_water.release;
        let floor = version(prior.version)?;
        let head = version(&self.version)?;
        if !hex(prior.manifest_sha256, 64) {
            return Err(Rejection::Manifest);
        }
        if head < floor {
            return Err(Rejection::Downgrade);
        }
        if head == floor && digest != prior.manifest_sha256 {
            return Err(Rejection::Equivocation);
        }
        if self.version != plan.target.version || digest != plan.target.manifest_sha256 {
            return Err(Rejection::TargetMismatch);
        }
        let mut last = None;
        for boundary in &self.major_boundaries {
            let current = version(boundary)?;
            if current > head || last.is_some_and(|v| v >= current) {
                return Err(Rejection::Version);
            }
            last = Some(current);
        }
        Ok(())
    }

    fn check_identity(&self, plan: &Plan<'_>) -> Result<(), Rejection> {
        if self.format != "setjoin.package.v1"
            || self.os != "linux"
            || !matches!(self.arch.as_str(), "amd64" | "arm64" | "loong64")
            || self.arch != plan.arch
            || !hex(&self.source_commit, 40)
            || !hex(&self.registry_sha256, 64)
            || self.webmail_build_id.trim().is_empty()
            || self.schema_floor != 1
            || self.schema_version < 1
            || !self.legacy_sources.is_empty()
        {
            return Err(Rejection::Manifest);
        }
        let requested = match plan.channel {
            Channel::Community => "community",
            Channel::Enterprise => "enterprise",
        };
        let allowed = match self.channels.as_slice() {
            [only] => only == requested,
            [a, b] => matches!(
                (a.as_str(), b.as_str()),
                ("community", "enterprise") | ("enterprise", "community")
            ),
            _ => false,
        };
        if !allowed {
            return Err(Rejection::Channel);
        }
        if !utc(plan.now)
            || plan.now <= "1970-01-01T00:00:00Z"
            || !utc(&self.published_at)
            || !utc(&self.expires_at)
            || plan.now < self.published_at.as_str()
            || plan.now >= self.expires_at.as_str()
        {
            return Err(Rejection::Lifetime);
        }
        Ok(())
    }

    fn check_inventory(&self, artifacts: &[Artifact<'_>]) -> Result<(), Rejection> {
        if !(1..99_996).contains(&self.files.len()) || self.files.len() != artifacts.len() {
            return Err(Rejection::Inventory);
        }
        let mut remaining = BTreeMap::new();
        for artifact in artifacts {
            if remaining.insert(artifact.path, artifact).is_some() {
                return Err(Rejection::Inventory);
            }
        }
        for required in [
            "setjoind",
            "mailctl",
            "webmail/index.html",
            "webmail/_app/version.json",
            "webmail/static-representations.v1.json",
        ] {
            if !remaining.contains_key(required) {
                return Err(Rejection::Inventory);
            }
        }
        let mut reserve = self.minimum_free_bytes;
        let mut schema = BTreeMap::new();
        for Object(file) in &self.files {
            let path = file.path.as_str();
            let found = remaining.remove(path).ok_or(Rejection::Inventory)?;
            if !file.matches(found) {
                return Err(Rejection::Inventory);
            }
            reserve = reserve.checked_add(file.size).ok_or(Rejection::Inventory)?;
            if let Some(name) = path.strip_prefix("sql/dbschema/") {
                schema.insert(name, file.sha256.as_str());
            }
        }
        if schema.remove("V001__baseline.sql").is_none()
            || self.migrations.len() != (self.schema_version - 1) as usize
            || schema.len() != self.migrations.len()
        {
            return Err(Rejection::Inventory);
        }
        for (number, Object(row)) in (2..=self.schema_version).zip(&self.migrations) {
            let name = row
                .file
                .strip_prefix(&format!("V{number:03}__"))
                .and_then(|file| file.strip_suffix(".sql"))
                .ok_or(Rejection::Inventory)?;
            if row.version != number
                || name.is_empty()
                || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                || !matches!(row.impact.as_str(), "additive" | "major" | "destructive")
                || schema.remove(row.file.as_str()) != Some(row.sha256.as_str())
            {
                return Err(Rejection::Inventory);
            }
        }
        Ok(())
    }
}

fn access(plan: &Plan<'_>) -> Result<Access, Rejection> {
    if plan.channel == Channel::Community {
        return Ok(Access::Community);
    }
    let grant = plan.grant.ok_or(Rejection::Entitlement)?;
    if grant.scope != plan.scope {
        return Err(Rejection::Scope);
    }
    if grant.version != plan.target.version
        || !utc(grant.valid_from)
        || !utc(grant.valid_until)
        || !utc(grant.grace_until)
        || grant.valid_from >= grant.valid_until
        || grant.valid_until > grant.grace_until
        || plan.now < grant.valid_from
    {
        return Err(Rejection::Entitlement);
    }
    if plan.now < grant.valid_until {
        Ok(Access::Enterprise)
    } else if plan.now < grant.grace_until {
        Ok(Access::EnterpriseGrace)
    } else {
        Err(Rejection::EnterpriseExpired)
    }
}

/// Verify the exact release.json bytes, detached release.json.sig and complete payload.
/// Call under the install lock with trusted host state. Success covers only this acquisition.
/// The host still owns package preflight, immutable staging and high-water persistence.
pub fn verify(
    plan: &Plan<'_>,
    roots: &[ReleaseKey<'_>],
    raw: &[u8],
    detached: &[u8],
    artifacts: &[Artifact<'_>],
) -> Result<Access, Rejection> {
    if plan.scope != plan.high_water.scope {
        return Err(Rejection::Scope);
    }
    if raw.len() > 8 << 20 {
        return Err(Rejection::Manifest);
    }
    authenticate(raw, detached, roots)?;
    let Object(manifest): Object<Manifest> = parse_json(raw).map_err(|_| Rejection::Manifest)?;
    manifest.check_identity(plan)?;
    manifest.check_lineage(plan, &sha256(raw))?;
    let access = access(plan)?;
    manifest.check_inventory(artifacts)?;
    Ok(access)
}

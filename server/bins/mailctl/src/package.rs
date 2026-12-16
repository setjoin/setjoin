//! Admission of a local candidate. No DB or account configuration is read here.
use crate::offline::strict;
use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
use jiff::Timestamp;
use ring::signature::{UnparsedPublicKey, ED25519};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use setjoin_backup::digest;
use setjoin_schema::{feature_registry::COMPILED_REGISTRY_DIGEST, BUILD_VERSION, MIGRATIONS};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

mod files;
mod plan;
pub(crate) use files::ancestry;
pub(crate) use files::{active_path, managed, receipt};
use plan::SourceAccess;
pub(crate) use plan::{legacy_source, Active, PackagePlan};
#[cfg(test)]
pub(crate) use plan::{
    legacy_source_with_access, test_signed_legacy_candidate, SourceAccess as LegacySourceAccess,
};
type Result<T> = std::result::Result<T, String>;
const MAX: u64 = 8 << 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Roots {
    schema_version: u8,
    purpose: String,
    keys: Vec<Root>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Root {
    id: String,
    algorithm: String,
    public_key: String,
    #[serde(default)]
    test_only: bool,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Signature {
    key_id: String,
    signature: String,
}
type Trust = BTreeMap<String, Vec<u8>>;

pub(crate) fn roots(raw: &[u8], isolated: bool) -> Result<Trust> {
    let r: Roots = strict(raw)?;
    if r.purpose != "release" || r.schema_version != 1 || !(2..=16).contains(&r.keys.len()) {
        return Err("invalid release roots".into());
    }
    let mut trust = Trust::new();
    let mut distinct = BTreeSet::new();
    for k in r.keys {
        let key = STANDARD_NO_PAD
            .decode(k.public_key)
            .map_err(|_| "invalid release public key")?;
        if k.algorithm != "ed25519"
            || (k.test_only && !isolated)
            || key.len() != 32
            || !distinct.insert(key.clone())
            || !signer_id(&k.id)
            || trust.insert(k.id, key).is_some()
        {
            return Err("invalid or duplicate release key".into());
        }
    }
    Ok(trust)
}

pub(crate) fn authenticate(trust: &Trust, raw: &[u8], sig: &[u8]) -> Result<()> {
    let signatures: Vec<Signature> = strict(sig)?;
    let mut ids = BTreeSet::new();
    for s in signatures {
        let key = trust.get(&s.key_id).ok_or("unknown release signer")?;
        if !ids.insert(s.key_id) {
            return Err("duplicate release signer".into());
        }
        let bytes = STANDARD_NO_PAD
            .decode(s.signature)
            .map_err(|_| "invalid signature encoding")?;
        UnparsedPublicKey::new(&ED25519, key)
            .verify(raw, &bytes)
            .map_err(|_| "invalid release signature")?;
    }
    if ids.len() < 2 {
        return Err("two distinct approved signatures required".into());
    }
    Ok(())
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Release {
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
    migrations: Vec<Migration>,
    major_boundaries: Vec<String>,
    webmail_build_id: String,
    files: Vec<FileRecord>,
    legacy_sources: Vec<Legacy>,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Migration {
    version: i32,
    file: String,
    sha256: String,
    impact: Impact,
}
#[derive(Clone, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
enum Impact {
    Additive,
    Major,
    Destructive,
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRecord {
    path: String,
    size: u64,
    sha256: String,
    mode: String,
}
#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Legacy {
    tree_sha256: String,
    pub schema_version: i32,
    pub source_release_id: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Advisory {
    #[serde(skip_serializing)]
    format: String,
    channel: String,
    latest_version: String,
    published_at: String,
    expires_at: String,
}
pub(crate) struct Package {
    root: PathBuf,
    release: Release,
    pub digest: String,
    advisory: Option<Advisory>,
}
fn hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn signer_id(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._:-".contains(&c))
}
fn release_identifier(s: &str) -> bool {
    (1..=128).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
}
type Version = (u16, u8, u16);
fn version(raw: &str) -> Result<Version> {
    // Slice A, frozen contract 2.4
    setjoin_schema::parse_calver(raw).map_err(|_| "invalid release CalVer".into())
}

pub(crate) fn timestamp(s: &str) -> Result<Timestamp> {
    if !s.ends_with('Z') || setjoin_contracts::rfc3339::parse_strict(s).is_none() {
        return Err("expected RFC 3339 UTC timestamp".into());
    }
    s.parse().map_err(|_| "invalid timestamp".into())
}
fn lifetime(published: &str, expires: &str, now: Timestamp, active: bool) -> Result<()> {
    let (a, b) = (timestamp(published)?, timestamp(expires)?);
    if now.as_second() <= 0 || a > now || a >= b || (!active && now >= b) {
        return Err("release metadata outside validity interval".into());
    }
    Ok(())
}
fn arch() -> Result<&'static str> {
    match std::env::consts::ARCH {
        "x86_64" => Ok("amd64"),
        "aarch64" => Ok("arm64"),
        "loongarch64" => Ok("loong64"),
        _ => Err("unsupported package architecture".into()),
    }
}

impl Release {
    pub(crate) fn validate(&self, candidate: bool) -> Result<()> {
        self.validate_with(candidate, BUILD_VERSION)
    }

    pub(crate) fn validate_with(&self, candidate: bool, expected_version: &str) -> Result<()> {
        let head = version(&self.version)?;
        if self.format != "setjoin.package.v1"
            || self.os != "linux"
            || self.arch != arch()?
            || !hex(&self.source_commit, 40)
            || self.channels.is_empty()
            || self
                .channels
                .iter()
                .any(|s| !matches!(s.as_str(), "community" | "enterprise"))
            || self.channels.iter().collect::<BTreeSet<_>>().len() != self.channels.len()
            || self.webmail_build_id.trim().is_empty()
            || !hex(&self.registry_sha256, 64)
            || self.schema_floor <= 0
            || self.schema_floor > self.schema_version
            || !MIGRATIONS.iter().any(|m| m.0 == self.schema_floor)
            || !MIGRATIONS.iter().any(|m| m.0 == self.schema_version)
        {
            return Err("invalid package identity or schema range".into());
        }
        if candidate
            && (self.version != expected_version
                || self.registry_sha256 != COMPILED_REGISTRY_DIGEST
                || MIGRATIONS.last().map(|m| m.0) != Some(self.schema_version))
        {
            return Err("package differs from compiled candidate".into());
        }
        let mut last = None;
        for boundary in &self.major_boundaries {
            let v = version(boundary)?;
            if v > head || last.is_some_and(|prior| prior >= v) {
                return Err("invalid major release boundaries".into());
            }
            last = Some(v)
        }
        let mut trees = BTreeSet::new();
        for source in &self.legacy_sources {
            if !hex(&source.tree_sha256, 64)
                || !trees.insert(&source.tree_sha256)
                || !release_identifier(&source.source_release_id)
                || !(self.schema_floor..=336.min(self.schema_version))
                    .contains(&source.schema_version)
                || !MIGRATIONS.iter().any(|m| m.0 == source.schema_version)
            {
                return Err("invalid legacy source".into());
            }
        }
        let mut records = self.migrations.iter();
        for &(number, name, raw) in MIGRATIONS
            .iter()
            .filter(|m| m.0 > self.schema_floor && m.0 <= self.schema_version)
        {
            let record = records.next().ok_or("missing migration classification")?;
            if record.version != number
                || record.file != name
                || record.sha256 != digest(raw.as_bytes())
            {
                return Err(format!("migration classification differs from {name}"));
            }
        }
        if records.next().is_some() {
            return Err("unexpected migration classification".into());
        }
        Ok(())
    }
}

fn host_trust() -> Result<Trust> {
    roots(
        &files::read(Path::new("/etc/setjoin/release-roots.json"), 64 << 10)?,
        false,
    )
}

fn read_signed_mode(dir: &Path, name: &str, trust: &Trust, require_root: bool) -> Result<Vec<u8>> {
    let raw = files::read_checked(&dir.join(name), MAX, require_root)?;
    authenticate(
        trust,
        &raw,
        &files::read_checked(&dir.join(format!("{name}.sig")), 64 << 10, require_root)?,
    )?;
    Ok(raw)
}
fn read_advisory_mode(
    root: &Path,
    trust: &Trust,
    release: &Release,
    require_root: bool,
) -> Result<Option<Advisory>> {
    if !files::exists(&root.join("advisory.json"))?
        && !files::exists(&root.join("advisory.json.sig"))?
    {
        return Ok(None);
    }
    let a: Advisory = strict(&read_signed_mode(
        root,
        "advisory.json",
        trust,
        require_root,
    )?)?;
    if a.format != "setjoin.advisory.v1"
        || !release.channels.contains(&a.channel)
        || version(&a.latest_version)? < version(&release.version)?
    {
        return Err("advisory identity mismatch".into());
    }
    // Preserve authenticated expired metadata for the stale status projection.
    lifetime(&a.published_at, &a.expires_at, Timestamp::now(), true)?;
    Ok(Some(a))
}
impl Package {
    pub fn version(&self) -> &str {
        &self.release.version
    }
    pub fn expires(&self) -> Result<Timestamp> {
        timestamp(&self.release.expires_at)
    }
    pub fn valid_at(&self, now: Timestamp) -> Result<()> {
        lifetime(
            &self.release.published_at,
            &self.release.expires_at,
            now,
            false,
        )
    }
    pub(super) fn read_with(
        root: PathBuf,
        candidate: bool,
        trust: &Trust,
        access: &SourceAccess<'_>,
    ) -> Result<Self> {
        let bytes = read_signed_mode(&root, "release.json", trust, access.require_root)?;
        let release: Release = strict(&bytes)?;
        release.validate_with(candidate, access.expected_version)?;
        files::verify_with(
            &root,
            &release,
            candidate,
            access.require_root,
            access.current_exe_sha256,
        )?;
        lifetime(
            &release.published_at,
            &release.expires_at,
            Timestamp::now(),
            !candidate,
        )?;
        let advisory = if candidate {
            read_advisory_mode(&root, trust, &release, access.require_root).unwrap_or_else(|_| {
                eprintln!("Ignoring invalid release advisory");
                None
            })
        } else {
            None
        };
        Ok(Self {
            root,
            release,
            digest: digest(&bytes),
            advisory,
        })
    }
    pub(super) fn read(root: PathBuf, candidate: bool) -> Result<Self> {
        let access = SourceAccess::host(None, PathBuf::new());
        Self::read_with(root, candidate, &host_trust()?, &access)
    }
    pub(super) fn admit_with(
        root: PathBuf,
        trust: &Trust,
        access: &SourceAccess<'_>,
    ) -> Result<Self> {
        let mut p = Self::read_with(root, true, trust, access)?;
        files::advance_in(
            &mut p,
            access.state_dir,
            access.receipt_path,
            access.require_root,
            |pkg| files::retain_in(pkg, access.state_dir, trust, access.require_root),
        )?;
        Ok(p)
    }
    pub fn admit(root: PathBuf) -> Result<Self> {
        let result = host_trust().and_then(|trust| {
            let access = SourceAccess::host(None, root.clone());
            Self::admit_with(root.clone(), &trust, &access)
        });
        if result.is_err() {
            if let Err(reason) = files::quarantine(&root) {
                eprintln!("Cannot retain rejected package metadata: {reason}")
            }
        }
        result
    }
    pub fn recheck(&self) -> Result<()> {
        if Self::admit(self.root.clone())?.digest != self.digest {
            return Err("staged package changed".into());
        }
        Ok(())
    }
    fn summary(&self) -> Value {
        let r = &self.release;
        json!({"version":r.version,"manifestSha256":self.digest,"sourceCommit":r.source_commit,"arch":r.arch,"schemaVersion":r.schema_version,"webmailBuildId":r.webmail_build_id,"advisory":self.advisory})
    }
}
pub(crate) fn directory(flag: &str) -> Result<PathBuf> {
    if !flag.is_empty() {
        return std::path::absolute(flag).map_err(|e| e.to_string());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let dir = exe.parent().ok_or("cannot locate package")?;
    if matches!(
        dir.file_name().and_then(|s| s.to_str()),
        Some("bin" | "server")
    ) && !files::exists(&dir.join("release.json"))?
    {
        return dir
            .parent()
            .map(Path::to_owned)
            .ok_or_else(|| "missing package directory".into());
    }
    Ok(dir.to_owned())
}
pub(crate) fn run(action: &str, args: &[String]) -> Result<()> {
    if action != "verify" {
        return Err("expected package verify".into());
    }
    let f = crate::flags::parse("package verify", args, &["package"], &["json"], false);
    if !f.positional.is_empty() || (f.set("package") && f.get("package").is_empty()) {
        return Err("usage: mailctl package verify [--package DIR] --json".into());
    }
    println!(
        "{}",
        Package::admit(directory(f.get("package"))?)?.summary()
    );
    Ok(())
}
#[cfg(test)]
mod tests;

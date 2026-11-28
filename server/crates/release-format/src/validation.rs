use crate::*;
use chrono::{DateTime, SecondsFormat, Utc};
use regex::Regex;
use std::{cmp::Ordering, collections::HashSet, sync::LazyLock};

static IDENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$").unwrap());
static VERSION: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$").unwrap()
});
static GATE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[a-z][a-z0-9_]{0,63}$").unwrap());
pub(crate) fn identifier(s: &str) -> bool {
    IDENT.is_match(s)
}
pub(crate) fn is_digest(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Validates a canonical OCI SHA-256 content digest (`sha256:<64 lowercase hex>`).
pub fn is_oci_digest(s: &str) -> bool {
    s.strip_prefix("sha256:").is_some_and(is_digest)
}

static REGISTRY_HOST: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^[a-zA-Z0-9](?:[a-zA-Z0-9.-]*[a-zA-Z0-9])?(?::[0-9]{1,5})?$").unwrap()
});
static REPO_SEGMENT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[a-z0-9]+(?:[._-][a-z0-9]+)*$").unwrap());
static IMAGE_TAG: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$").unwrap());

/// Currently installed release metadata used for anti-replay validation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct InstalledRelease<'a> {
    pub version: Option<&'a str>,
    pub published_at: Option<&'a str>,
}

/// Direction of a release transition. Rollbacks are explicitly exempted from
/// anti-downgrade checks against the currently installed release.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReleaseTransition {
    Upgrade,
    Rollback,
}

/// Validates manifest freshness (`published_at`, `expires_at`, optional `not_after`)
/// and anti-replay monotonicity against the currently installed release.
pub fn validate_manifest_freshness(
    manifest: &Manifest,
    now: DateTime<Utc>,
    installed: Option<&InstalledRelease<'_>>,
    transition: ReleaseTransition,
) -> Result<()> {
    let published = timestamp(&manifest.published_at)?;
    let expires = timestamp(&manifest.expires_at)?;
    ensure!(expires > published, "expires_at must be after published_at");
    ensure!(now >= published, "release metadata is not yet valid");
    ensure!(now < expires, "release metadata is expired");
    if !manifest.not_after.is_empty() {
        let not_after = timestamp(&manifest.not_after)
            .map_err(|e| anyhow::anyhow!("invalid not_after timestamp: {e}"))?;
        ensure!(
            not_after > published,
            "not_after must be after published_at"
        );
        ensure!(
            now <= not_after,
            "release manifest is expired (past not_after)"
        );
    }
    if transition == ReleaseTransition::Upgrade {
        if let Some(inst) = installed {
            if let Some(inst_ver) = inst.version.filter(|v| !v.is_empty()) {
                let candidate_ver = parse_version(&manifest.version)?;
                let current_ver = parse_version(inst_ver)?;
                ensure!(
                    candidate_ver.compare(&current_ver) != Ordering::Less,
                    "release manifest version {} is older than installed version {}; refusing downgrade",
                    manifest.version,
                    inst_ver
                );
            }
            if let Some(inst_pub) = inst.published_at.filter(|s| !s.is_empty()) {
                let installed_published = timestamp(inst_pub)?;
                ensure!(
                    published >= installed_published,
                    "release manifest published_at {} is older than installed release {}; refusing stale replay",
                    manifest.published_at,
                    inst_pub
                );
            }
        }
    }
    Ok(())
}

/// Validates an OCI registry prefix (`host[:port][/namespace...]`), rejecting
/// URL schemes, embedded credentials, queries, fragments, or traversal segments.
pub fn validate_registry_prefix(prefix: &str) -> Result<String> {
    let trimmed = prefix.trim_end_matches('/');
    ensure!(
        !trimmed.is_empty() && trimmed.len() <= 256,
        "registry prefix must be 1..=256 characters"
    );
    ensure!(
        !trimmed.contains("://")
            && !trimmed.contains(['@', '?', '#', '\\'])
            && !trimmed.chars().any(|c| c.is_whitespace() || c.is_control()),
        "registry prefix must be host[:port][/path] without URL scheme or query"
    );
    let mut parts = trimmed.split('/');
    let host = parts.next().unwrap_or_default();
    ensure!(
        REGISTRY_HOST.is_match(host) && !host.contains(".."),
        "invalid registry host {host:?}"
    );
    if let Some((_, port_str)) = host.rsplit_once(':') {
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid registry port {port_str:?}"))?;
        ensure!(port > 0, "registry port must be positive");
    }
    for seg in parts {
        ensure!(
            REPO_SEGMENT.is_match(seg) && seg != "." && seg != "..",
            "invalid registry namespace segment {seg:?}"
        );
    }
    Ok(trimmed.to_owned())
}

fn split_image_name(name: &str) -> Result<(Option<&str>, &str, Option<&str>)> {
    ensure!(
        !name.is_empty()
            && name.len() <= 512
            && !name.contains("://")
            && !name.contains(['?', '#', '\\', '@'])
            && !name.chars().any(|c| c.is_whitespace() || c.is_control()),
        "invalid container image reference {name:?}"
    );
    // Split optional `:tag` only after the last `/` so registry `:port` is preserved.
    let (path_part, tag) = match name.rfind('/') {
        Some(slash) => match name[slash + 1..].split_once(':') {
            Some((tail_repo, t)) => (&name[..slash + 1 + tail_repo.len()], Some(t)),
            None => (name, None),
        },
        None => match name.split_once(':') {
            Some((r, t)) => (r, Some(t)),
            None => (name, None),
        },
    };
    if let Some(t) = tag {
        ensure!(IMAGE_TAG.is_match(t), "invalid container image tag {t:?}");
    }
    let (registry, repo) = match path_part.split_once('/') {
        Some((first, rest))
            if first.contains('.') || first.contains(':') || first == "localhost" =>
        {
            ensure!(
                REGISTRY_HOST.is_match(first) && !first.contains(".."),
                "invalid image registry {first:?}"
            );
            if let Some((_, port_str)) = first.rsplit_once(':') {
                let port: u16 = port_str
                    .parse()
                    .map_err(|_| anyhow::anyhow!("invalid image registry port {port_str:?}"))?;
                ensure!(port > 0, "image registry port must be positive");
            }
            (Some(first), rest)
        }
        _ => (None, path_part),
    };
    ensure!(
        !repo.is_empty() && repo.split('/').all(|seg| REPO_SEGMENT.is_match(seg)),
        "invalid container image repository {repo:?}"
    );
    Ok((registry, repo, tag))
}

/// Rewrites the registry prefix of a digest-pinned container image reference while
/// preserving its immutable `@sha256:<64-hex>` digest pin. Refuses unpinned images.
pub fn rewrite_image_registry(image_ref: &str, registry_prefix: &str) -> Result<String> {
    let (name_part, digest) = image_ref
        .split_once('@')
        .ok_or_else(|| anyhow::anyhow!("container image {image_ref:?} is not digest-pinned"))?;
    ensure!(
        is_oci_digest(digest),
        "container image {image_ref:?} has invalid digest {digest:?} (expected sha256:<64-hex>)"
    );
    let (registry, repo, tag) = split_image_name(name_part)?;
    if registry_prefix.is_empty() {
        return Ok(image_ref.to_owned());
    }
    let prefix = validate_registry_prefix(registry_prefix)?;
    let normalized_repo = if registry.is_none() && !repo.contains('/') {
        format!("library/{repo}")
    } else {
        repo.to_owned()
    };
    Ok(match tag {
        Some(t) => format!("{prefix}/{normalized_repo}:{t}@{digest}"),
        None => format!("{prefix}/{normalized_repo}@{digest}"),
    })
}

impl ContainerImage {
    /// Returns the canonical digest-pinned OCI image reference, refusing unpinned images.
    pub fn pinned_reference(&self) -> Result<String> {
        match self.reference.split_once('@') {
            Some((name_part, embedded)) => {
                ensure!(
                    is_oci_digest(embedded),
                    "image {:?} has invalid embedded digest {:?}",
                    self.id,
                    embedded
                );
                split_image_name(name_part)?;
                if !self.digest.is_empty() {
                    ensure!(
                        self.digest == embedded,
                        "image {:?} digest field differs from embedded reference digest",
                        self.id
                    );
                }
                Ok(self.reference.clone())
            }
            None => {
                split_image_name(&self.reference)?;
                ensure!(
                    is_oci_digest(&self.digest),
                    "image {:?} is not digest-pinned (missing valid sha256:<64-hex> digest)",
                    self.id
                );
                Ok(format!("{}@{}", self.reference, self.digest))
            }
        }
    }

    /// Rewrites this image's registry prefix while preserving its immutable `@sha256:...` pin.
    pub fn with_registry_prefix(&self, registry_prefix: &str) -> Result<String> {
        let pinned = self.pinned_reference()?;
        rewrite_image_registry(&pinned, registry_prefix)
    }
}
fn list<T>(v: &Option<Vec<T>>) -> &[T] {
    v.as_deref().unwrap_or_default()
}
fn sorted(name: &str, values: &[String]) -> Result<()> {
    ensure!(
        values.iter().all(|v| identifier(v)),
        "{name} contains invalid value"
    );
    ensure!(
        values.windows(2).all(|w| w[0] < w[1]),
        "{name} must be sorted and unique"
    );
    Ok(())
}
pub(crate) fn timestamp(value: &str) -> Result<DateTime<Utc>> {
    let t = DateTime::parse_from_rfc3339(value)?.with_timezone(&Utc);
    ensure!(
        value.len() == 20
            && t.timestamp_subsec_nanos() == 0
            && t.to_rfc3339_opts(SecondsFormat::Secs, true) == value,
        "must be canonical UTC RFC3339 seconds"
    );
    Ok(t)
}
#[derive(Clone, Debug)]
pub struct Version {
    numbers: [u64; 3],
    pre: Vec<String>,
}
fn numeric(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}
fn compare_numeric(a: &str, b: &str) -> Ordering {
    let a = a.trim_start_matches('0');
    let b = b.trim_start_matches('0');
    a.len().cmp(&b.len()).then_with(|| a.cmp(b))
}
pub fn parse_version(s: &str) -> Result<Version> {
    let c = VERSION
        .captures(s)
        .ok_or_else(|| anyhow::anyhow!("invalid semantic version {s:?}"))?;
    let numbers = [c[1].parse()?, c[2].parse()?, c[3].parse()?];
    let pre: Vec<String> = c
        .get(4)
        .map(|p| p.as_str().split('.').map(str::to_owned).collect())
        .unwrap_or_default();
    ensure!(
        !pre.iter()
            .any(|p| p.len() > 1 && p.starts_with('0') && numeric(p)),
        "numeric prerelease identifiers cannot have leading zeroes"
    );
    Ok(Version { numbers, pre })
}
impl Version {
    pub fn compare(&self, other: &Self) -> Ordering {
        let numbers = self.numbers.cmp(&other.numbers);
        if numbers != Ordering::Equal {
            return numbers;
        }
        if self.pre.is_empty() || other.pre.is_empty() {
            return other.pre.is_empty().cmp(&self.pre.is_empty()).reverse();
        }
        for (a, b) in self.pre.iter().zip(&other.pre) {
            if a == b {
                continue;
            }
            let cmp = match (numeric(a), numeric(b)) {
                (true, true) => compare_numeric(a, b),
                (true, false) => Ordering::Less,
                (false, true) => Ordering::Greater,
                _ => a.cmp(b),
            };
            if cmp != Ordering::Equal {
                return cmp;
            }
        }
        self.pre.len().cmp(&other.pre.len())
    }
}
fn constraints(raw: &str) -> Result<Vec<(&str, Version)>> {
    let parts: Vec<_> = raw.split_whitespace().collect();
    ensure!(
        !parts.is_empty() && parts.len() <= 4,
        "version range requires one to four constraints"
    );
    parts
        .into_iter()
        .map(|part| {
            let op = [">=", "<=", ">", "<", "="]
                .into_iter()
                .find(|op| part.starts_with(op))
                .unwrap_or("");
            Ok((op, parse_version(&part[op.len()..])?))
        })
        .collect()
}
pub fn version_in_range(version: &str, range: &str) -> Result<bool> {
    let v = parse_version(version)?;
    Ok(constraints(range)?.iter().all(|(op, b)| match *op {
        ">=" => v.compare(b) != Ordering::Less,
        "<=" => v.compare(b) != Ordering::Greater,
        ">" => v.compare(b) == Ordering::Greater,
        "<" => v.compare(b) == Ordering::Less,
        _ => v.compare(b) == Ordering::Equal,
    }))
}
impl Manifest {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.schema_version == 1,
            "unsupported release manifest schema {}",
            self.schema_version
        );
        ensure!(identifier(&self.release_id), "invalid release_id");
        parse_version(&self.version)?;
        ensure!(
            matches!(self.channel.as_str(), "community" | "enterprise"),
            "invalid channel"
        );
        let published = timestamp(&self.published_at)?;
        let expires = timestamp(&self.expires_at)?;
        ensure!(expires > published, "expires_at must be after published_at");
        if !self.not_after.is_empty() {
            let not_after = timestamp(&self.not_after)
                .map_err(|e| anyhow::anyhow!("invalid not_after timestamp: {e}"))?;
            ensure!(
                not_after > published,
                "not_after must be after published_at"
            );
        }
        ensure!(
            self.metadata_version > 0,
            "metadata_version must be positive"
        );
        parse_version(&self.previous_version_floor)?;
        sorted("platforms", list(&self.platforms))?;
        sorted("architectures", list(&self.architectures))?;
        ensure!(
            !list(&self.platforms).is_empty() && !list(&self.architectures).is_empty(),
            "platforms and architectures must not be empty"
        );
        constraints(&self.compatibility.source_version_range)?;
        constraints(&self.compatibility.postgres_range)?;
        if !self.compatibility.minimum_client.is_empty() {
            parse_version(&self.compatibility.minimum_client)?;
        }
        ensure!(
            self.schema_from >= 0 && self.schema_to >= self.schema_from,
            "invalid schema range"
        );
        let artifacts = list(&self.artifacts);
        ensure!(
            !artifacts.is_empty() && artifacts.len() <= 256,
            "artifacts count must be between 1 and 256"
        );
        let mut seen = HashSet::new();
        let mut fixed = HashSet::new();
        let mut classes = HashSet::new();
        let mut core = HashSet::new();
        let mut previous = "";
        for a in artifacts {
            ensure!(
                identifier(&a.id) && a.id != "." && a.id != "..",
                "artifact id is path-like or invalid"
            );
            ensure!(seen.insert(&a.id), "duplicate artifact id");
            ensure!(previous <= a.id.as_str(), "artifacts must be sorted by id");
            previous = &a.id;
            ensure!(
                a.size > 0
                    && is_digest(&a.sha256)
                    && !a.media_type.is_empty()
                    && a.media_type.len() <= 128,
                "artifact has invalid size, digest, or media type"
            );
            ensure!(
                list(&self.platforms).contains(&a.platform)
                    && list(&self.architectures).contains(&a.architecture),
                "artifact platform or architecture is undeclared"
            );
            let Some(target) = (match a.class.as_str() {
                "mailserverd" => Some("core_mailserverd"),
                "authserverd" => Some("core_authserverd"),
                "mailctl" => Some("core_mailctl"),
                "webmail" => Some("core_webmail"),
                "migration" => Some("core_migrations"),
                "recovery_guide" => Some("recovery_guide"),
                "sbom" => Some("release_sbom"),
                "provenance" => Some("release_provenance"),
                "sidecar" => Some("compatible_sidecar"),
                "setjoin-gateway" => Some("core_setjoin_gateway"),
                "setjoin-server" => Some("core_setjoin_server"),
                "setjoin-auth" => Some("core_setjoin_auth"),
                "setjoind" => Some("core_setjoind"),
                _ => None,
            }) else {
                anyhow::bail!("unknown artifact class {:?}", a.class);
            };
            ensure!(a.target == target, "artifact has invalid class/target pair");
            classes.insert(a.class.as_str());
            if a.target != "core_migrations" && a.target != "compatible_sidecar" {
                ensure!(fixed.insert(&a.target), "artifacts share fixed target");
            }
            if a.cohort == "core" {
                core.insert(a.class.as_str());
            } else {
                ensure!(identifier(&a.cohort), "artifact has invalid cohort");
            }
            if !a.compatible_with_core.is_empty() {
                constraints(&a.compatible_with_core)?;
            }
            ensure!(
                a.class != "sidecar" || !a.compatible_with_core.is_empty(),
                "sidecar artifact must declare core compatibility"
            );
        }
        ensure!(
            !(classes.contains("setjoin-server") && classes.contains("setjoin-gateway")),
            "release mixes setjoin-gateway and setjoin-server"
        );
        ensure!(
            !(classes.contains("setjoin-server")
                && (classes.contains("mailserverd") || classes.contains("authserverd"))),
            "release mixes setjoin-server with legacy Go binaries"
        );
        ensure!(
            !(classes.contains("setjoind")
                && (classes.contains("mailserverd")
                    || classes.contains("authserverd")
                    || classes.contains("setjoin-gateway"))),
            "release mixes setjoind with legacy Go binaries"
        );
        if classes.contains("setjoind") {
            ensure!(
                classes.contains("setjoin-server") == classes.contains("setjoin-auth"),
                "release with setjoind must include both shims or neither"
            );
        }
        if !core.is_empty() {
            let required: &[&str] = if core.contains("setjoind") {
                if core.contains("setjoin-server") || core.contains("setjoin-auth") {
                    &[
                        "setjoind",
                        "setjoin-server",
                        "setjoin-auth",
                        "mailctl",
                        "webmail",
                    ]
                } else {
                    &["setjoind", "mailctl", "webmail"]
                }
            } else if core.contains("setjoin-server") {
                &["setjoin-server", "setjoin-auth", "mailctl", "webmail"]
            } else {
                &["mailserverd", "authserverd", "mailctl", "webmail"]
            };
            for c in required {
                ensure!(core.contains(c), "core cohort is missing {c}");
            }
        }
        for c in ["sbom", "provenance", "recovery_guide"] {
            ensure!(
                artifacts.iter().filter(|a| a.class == c).count() == 1,
                "release must contain exactly one {c} artifact"
            );
        }
        let images = list(&self.images);
        ensure!(images.len() <= 64, "too many container images");
        let mut seen_images = HashSet::new();
        let mut prev_image = "";
        for img in images {
            ensure!(
                identifier(&img.id) && img.id != "." && img.id != "..",
                "container image id is invalid"
            );
            ensure!(seen_images.insert(&img.id), "duplicate container image id");
            ensure!(
                prev_image <= img.id.as_str(),
                "container images must be sorted by id"
            );
            prev_image = &img.id;
            if !img.digest.is_empty() {
                ensure!(
                    is_oci_digest(&img.digest),
                    "container image {:?} has invalid digest",
                    img.id
                );
            }
            match img.reference.split_once('@') {
                Some((name_part, embedded)) => {
                    split_image_name(name_part)?;
                    ensure!(
                        is_oci_digest(embedded),
                        "container image {:?} has invalid embedded digest",
                        img.id
                    );
                    if !img.digest.is_empty() {
                        ensure!(
                            img.digest == embedded,
                            "container image {:?} digest mismatches reference digest",
                            img.id
                        );
                    }
                }
                None => {
                    split_image_name(&img.reference)?;
                    ensure!(
                        is_oci_digest(&img.digest),
                        "container image {:?} must be digest-pinned (embedded @sha256:... or digest field)",
                        img.id
                    );
                }
            }
        }
        let migrations = list(&self.migrations);
        ensure!(migrations.len() <= 256, "too many migrations");
        let mut last = self.schema_from;
        let mut seen = HashSet::new();
        for m in migrations {
            ensure!(
                identifier(&m.id) && seen.insert(&m.id),
                "invalid or duplicate migration id"
            );
            ensure!(
                m.from_schema == last
                    && m.to_schema > m.from_schema
                    && m.to_schema <= self.schema_to,
                "migration is out of order"
            );
            last = m.to_schema;
            ensure!(
                is_digest(&m.sha256) && m.class == "expand",
                "migration is not an attested expand migration"
            );
            ensure!(
                identifier(&m.compatibility_evidence) && identifier(&m.previous_binary_evidence),
                "migration lacks compatibility evidence"
            );
            ensure!(m.transaction_required, "migration is nontransactional");
            ensure!(
                artifacts
                    .iter()
                    .any(|a| a.id == m.id && a.class == "migration" && a.sha256 == m.sha256),
                "migration does not match a hashed migration artifact"
            );
        }
        ensure!(
            last == self.schema_to,
            "migration chain ends at wrong schema"
        );
        for (name, gates) in [
            ("preflight", &self.health_gates.preflight),
            ("readiness", &self.health_gates.readiness),
            ("data_contract", &self.health_gates.data_contract),
            ("post_commit", &self.health_gates.post_commit),
        ] {
            ensure!(
                !list(gates).is_empty() && list(gates).len() <= 32,
                "{name} gates count must be between 1 and 32"
            );
            sorted(name, list(gates))?;
            ensure!(list(gates).iter().all(|v| GATE.is_match(v)), "invalid gate");
        }
        ensure!(
            self.schema_to < 183 || self.feature_registry.is_some(),
            "release must declare feature registry compatibility"
        );
        if let Some(f) = &self.feature_registry {
            ensure!(
                is_digest(&f.catalog_digest),
                "feature registry catalog digest is invalid"
            );
            let modes = list(&f.compatible_modes);
            let digests = list(&f.compatible_rollback_digests);
            ensure!(
                (1..=2).contains(&modes.len())
                    && modes.iter().all(|m| m == "observe" || m == "enforce")
                    && modes.windows(2).all(|w| w[0] < w[1])
                    && modes.iter().any(|m| m == "observe"),
                "invalid feature registry compatible modes"
            );
            ensure!(
                (1..=16).contains(&digests.len())
                    && digests.iter().all(|d| is_digest(d))
                    && digests.windows(2).all(|w| w[0] < w[1]),
                "invalid feature registry rollback digests"
            );
        }
        ensure!(
            (1..=30 * 24 * 60 * 60).contains(&self.recovery.maximum_age_seconds),
            "recovery maximum age must be between one second and 30 days"
        );
        ensure!(
            self.notes.downtime_maximum_seconds >= self.notes.downtime_minimum_seconds,
            "downtime maximum must not be less than minimum"
        );
        ensure!(
            !self.notes.summary.is_empty()
                && self.notes.summary.len() <= 4096
                && self.notes.support_channel.len() <= 256,
            "invalid release notes"
        );
        ensure!(
            (1..=8).contains(&self.signing.threshold),
            "signature threshold must be between 1 and 8"
        );
        sorted("rotation_key_ids", list(&self.signing.rotation_key_ids))?;
        ensure!(list(&self.signatures).len() <= 16, "too many signatures");
        let mut seen = HashSet::new();
        for s in list(&self.signatures) {
            ensure!(
                identifier(&s.key_id) && s.algorithm == "ed25519" && !s.value.is_empty(),
                "invalid signature entry"
            );
            ensure!(seen.insert(&s.key_id), "duplicate signature key_id");
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    fn base_manifest() -> Value {
        let doc: Value =
            serde_json::from_str(include_str!("../tests/goldens/updater-fixtures.json")).unwrap();
        doc["samples"][0]["manifest"].clone()
    }

    fn make_artifact(template: &Value, id: &str, class: &str, target: &str) -> Value {
        let mut a = template.clone();
        a["id"] = id.into();
        a["class"] = class.into();
        a["target"] = target.into();
        a["cohort"] = "core".into();
        a["media_type"] = "application/octet-stream".into();
        a
    }

    fn build_rust_manifest(extra: &[(&str, &str, &str)]) -> Manifest {
        let mut mv = base_manifest();
        let template = mv["artifacts"][0].clone();
        let mut arts: Vec<Value> = mv["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| {
                !matches!(
                    a["class"].as_str(),
                    Some("mailserverd" | "authserverd" | "setjoin-gateway")
                )
            })
            .cloned()
            .collect();
        for (id, class, target) in extra {
            arts.push(make_artifact(&template, id, class, target));
        }
        arts.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
        mv["artifacts"] = Value::Array(arts);
        Manifest::parse(&serde_json::to_vec(&mv).unwrap()).unwrap_or_else(|e| {
            // Return invalid manifest by parsing draft so validate() can be asserted directly.
            let m: Manifest = serde_json::from_value(mv).unwrap();
            let _ = e;
            m
        })
    }

    #[test]
    fn four_cohorts_validate_and_invalid_mixes_or_half_shims_fail_closed() {
        // 1. Release N-1 split
        let split = build_rust_manifest(&[
            ("setjoin-auth", "setjoin-auth", "core_setjoin_auth"),
            ("setjoin-server", "setjoin-server", "core_setjoin_server"),
        ]);
        split.validate().expect("Release N-1 split valid");

        // 2. Release N expand (setjoind + both shims)
        let expand = build_rust_manifest(&[
            ("setjoind", "setjoind", "core_setjoind"),
            ("setjoin-auth", "setjoin-auth", "core_setjoin_auth"),
            ("setjoin-server", "setjoin-server", "core_setjoin_server"),
        ]);
        expand.validate().expect("Release N expand valid");

        // 3. Release N+1 contract (setjoind-only)
        let unified = build_rust_manifest(&[("setjoind", "setjoind", "core_setjoind")]);
        unified.validate().expect("Release N+1 unified valid");

        // 4. Half-shim cohorts MUST fail closed
        let half_server = build_rust_manifest(&[
            ("setjoind", "setjoind", "core_setjoind"),
            ("setjoin-server", "setjoin-server", "core_setjoin_server"),
        ]);
        let err = half_server.validate().unwrap_err().to_string();
        assert!(err.contains("both shims or neither"), "{err}");

        let half_auth = build_rust_manifest(&[
            ("setjoind", "setjoind", "core_setjoind"),
            ("setjoin-auth", "setjoin-auth", "core_setjoin_auth"),
        ]);
        let err = half_auth.validate().unwrap_err().to_string();
        assert!(err.contains("both shims or neither"), "{err}");

        // 5. Mixing setjoind with ANY legacy Go binary MUST fail closed
        for (id, class, target) in [
            ("mailserverd", "mailserverd", "core_mailserverd"),
            ("authserverd", "authserverd", "core_authserverd"),
            ("setjoin-gateway", "setjoin-gateway", "core_setjoin_gateway"),
        ] {
            let mixed = build_rust_manifest(&[
                ("setjoind", "setjoind", "core_setjoind"),
                (id, class, target),
            ]);
            let err = mixed.validate().unwrap_err().to_string();
            assert!(err.contains("mixes setjoind with legacy Go"), "{err}");
        }
    }

    #[test]
    fn unknown_artifact_class_is_rejected_even_with_empty_target() {
        for (class, target) in [
            ("unknown-class", ""),
            ("future_binary", ""),
            ("", ""),
            ("unknown-class", "core_unknown"),
        ] {
            let mut mv = base_manifest();
            let template = mv["artifacts"][0].clone();
            let mut arts = mv["artifacts"].as_array().unwrap().clone();
            let mut extra = make_artifact(&template, "z-unknown-artifact", class, target);
            extra["cohort"] = "extras".into();
            arts.push(extra);
            arts.sort_by(|a, b| a["id"].as_str().cmp(&b["id"].as_str()));
            mv["artifacts"] = Value::Array(arts);
            let raw = serde_json::to_vec(&mv).unwrap();
            let err = Manifest::parse(&raw)
                .expect_err("unknown artifact class must be rejected")
                .to_string();
            assert!(
                err.contains("unknown artifact class"),
                "unexpected error for class={class:?} target={target:?}: {err}"
            );
        }
    }

    #[test]
    fn prerelease_numeric_overflow_ordering_is_total_transitive_and_antisymmetric() {
        // Strictly ascending SemVer 2.0.0 order spanning normal u64, u64::MAX,
        // u64::MAX+1, much larger decimal integers, alphanumeric identifiers, and release.
        let primary = [
            "1.0.0-0",
            "1.0.0-2",
            "1.0.0-10",
            "1.0.0-18446744073709551614", // u64::MAX - 1
            "1.0.0-18446744073709551615", // u64::MAX
            "1.0.0-18446744073709551616", // u64::MAX + 1
            "1.0.0-18446744073709551616.1",
            "1.0.0-18446744073709551616.2",
            "1.0.0-18446744073709551616.18446744073709551616",
            "1.0.0-18446744073709551616.18446744073709551617",
            "1.0.0-18446744073709551617", // u64::MAX + 2
            "1.0.0-99999999999999999998",
            "1.0.0-99999999999999999999",
            "1.0.0-100000000000000000000",
            "1.0.0-9999999999999999999999999999999999999999",
            "1.0.0-alpha",
            "1.0.0",
        ];
        let parsed: Vec<Version> = primary.iter().map(|s| parse_version(s).unwrap()).collect();
        for (i, a) in parsed.iter().enumerate() {
            for (j, b) in parsed.iter().enumerate() {
                assert_eq!(
                    a.compare(b),
                    i.cmp(&j),
                    "expected {} {:?} {}",
                    primary[i],
                    i.cmp(&j),
                    primary[j]
                );
                // Antisymmetry check
                assert_eq!(
                    a.compare(b),
                    b.compare(a).reverse(),
                    "antisymmetry violated for {} vs {}",
                    primary[i],
                    primary[j]
                );
            }
        }
        // Transitivity check across all triples (i < j < k)
        for i in 0..parsed.len() {
            for j in (i + 1)..parsed.len() {
                for k in (j + 1)..parsed.len() {
                    assert_eq!(parsed[i].compare(&parsed[j]), Ordering::Less);
                    assert_eq!(parsed[j].compare(&parsed[k]), Ordering::Less);
                    assert_eq!(parsed[i].compare(&parsed[k]), Ordering::Less);
                }
            }
        }
        assert!(version_in_range(
            "1.0.0-18446744073709551617",
            ">1.0.0-18446744073709551616 <1.0.0-99999999999999999999"
        )
        .unwrap());
        assert!(
            !version_in_range("1.0.0-18446744073709551616", ">1.0.0-18446744073709551617").unwrap()
        );
    }

    #[test]
    fn not_after_validation_and_freshness_anti_replay() {
        let mut mv = base_manifest();
        mv["published_at"] = "2026-11-01T00:00:00Z".into();
        mv["expires_at"] = "2026-12-01T00:00:00Z".into();
        mv["version"] = "2.2.0".into();

        // 1. Valid not_after parses, validates, and round-trips cleanly.
        mv["not_after"] = "2026-11-15T00:00:00Z".into();
        let valid = Manifest::parse(&serde_json::to_vec(&mv).unwrap()).expect("valid not_after");
        assert_eq!(valid.not_after, "2026-11-15T00:00:00Z");

        // Freshness passes at or before not_after, fails strictly after not_after.
        let before_expiry = DateTime::parse_from_rfc3339("2026-11-15T00:00:00Z")
            .unwrap()
            .with_timezone(&Utc);
        let after_expiry = DateTime::parse_from_rfc3339("2026-11-15T00:00:01Z")
            .unwrap()
            .with_timezone(&Utc);
        validate_manifest_freshness(&valid, before_expiry, None, ReleaseTransition::Upgrade)
            .expect("at exact not_after is still valid");
        let err =
            validate_manifest_freshness(&valid, after_expiry, None, ReleaseTransition::Upgrade)
                .unwrap_err()
                .to_string();
        assert!(err.contains("not_after"), "{err}");

        // Anti-replay: newer or equal installed version passes; strictly older manifest version fails on Upgrade.
        let older_installed = InstalledRelease {
            version: Some("2.1.0"),
            published_at: Some("2026-10-15T00:00:00Z"),
        };
        validate_manifest_freshness(
            &valid,
            before_expiry,
            Some(&older_installed),
            ReleaseTransition::Upgrade,
        )
        .expect("upgrade from older version allowed");

        let same_installed = InstalledRelease {
            version: Some("2.2.0"),
            published_at: Some("2026-11-01T00:00:00Z"),
        };
        validate_manifest_freshness(
            &valid,
            before_expiry,
            Some(&same_installed),
            ReleaseTransition::Upgrade,
        )
        .expect("idempotent same-release apply allowed");

        let newer_installed_ver = InstalledRelease {
            version: Some("2.3.0"),
            published_at: Some("2026-10-15T00:00:00Z"),
        };
        let err = validate_manifest_freshness(
            &valid,
            before_expiry,
            Some(&newer_installed_ver),
            ReleaseTransition::Upgrade,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("older than installed version"), "{err}");

        let newer_installed_pub = InstalledRelease {
            version: Some("2.2.0"),
            published_at: Some("2026-11-02T00:00:00Z"),
        };
        let err = validate_manifest_freshness(
            &valid,
            before_expiry,
            Some(&newer_installed_pub),
            ReleaseTransition::Upgrade,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("older than installed release"), "{err}");

        // Rollback explicitly allows older version and older published_at.
        validate_manifest_freshness(
            &valid,
            before_expiry,
            Some(&newer_installed_ver),
            ReleaseTransition::Rollback,
        )
        .expect("explicit rollback allowed for older version");
        validate_manifest_freshness(
            &valid,
            before_expiry,
            Some(&newer_installed_pub),
            ReleaseTransition::Rollback,
        )
        .expect("explicit rollback allowed for older published_at");

        // 2. Malformed not_after values are rejected.
        for bad in [
            "not-a-timestamp",
            "2026-11-15",
            "2026-11-15T00:00:00+08:00",
            "2026-11-15T00:00:00.123Z",
            "2026-11-15T23:59:60Z",
        ] {
            let mut m = mv.clone();
            m["not_after"] = bad.into();
            assert!(
                Manifest::parse(&serde_json::to_vec(&m).unwrap()).is_err(),
                "expected malformed not_after {bad:?} to fail"
            );
        }

        // 3. not_after <= published_at is rejected.
        for bad in ["2026-11-01T00:00:00Z", "2026-10-31T23:59:59Z"] {
            let mut m = mv.clone();
            m["not_after"] = bad.into();
            let err = Manifest::parse(&serde_json::to_vec(&m).unwrap())
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("not_after must be after published_at"),
                "bad={bad}: {err}"
            );
        }

        // 4. Backward compatibility: omitting not_after omits it from marshaled output.
        mv.as_object_mut().unwrap().remove("not_after");
        let legacy = Manifest::parse(&serde_json::to_vec(&mv).unwrap()).unwrap();
        assert!(legacy.not_after.is_empty());
        let marshaled = String::from_utf8(legacy.marshal().unwrap()).unwrap();
        assert!(!marshaled.contains("\"not_after\""));
    }

    #[test]
    fn container_image_digest_validation_and_registry_rewrite() {
        let digest = "sha256:980ff439431df2c773573721ab6da19e15bdc1f049ab7cb80e87470bf174c12f";
        let egress = format!("docker.io/livekit/egress:v1.13.0@{digest}");
        assert!(is_oci_digest(digest));
        assert!(!is_oci_digest("sha256:1234"));
        assert!(!is_oci_digest(
            "sha256:980FF439431DF2C773573721AB6DA19E15BDC1F049AB7CB80E87470BF174C12F"
        ));
        assert!(!is_oci_digest(
            "sha512:980ff439431df2c773573721ab6da19e15bdc1f049ab7cb80e87470bf174c12f"
        ));

        // Rewrite preserves repo, tag, and immutable @sha256:... pin.
        assert_eq!(
            rewrite_image_registry(&egress, "harbor.corp.internal").unwrap(),
            format!("harbor.corp.internal/livekit/egress:v1.13.0@{digest}")
        );
        assert_eq!(
            rewrite_image_registry(&egress, "harbor.corp.internal:8443/mirror/").unwrap(),
            format!("harbor.corp.internal:8443/mirror/livekit/egress:v1.13.0@{digest}")
        );
        // Empty registry prefix keeps original pinned reference unchanged.
        assert_eq!(rewrite_image_registry(&egress, "").unwrap(), egress);
        // Implicit docker.io single-segment image expands to library/<name>.
        assert_eq!(
            rewrite_image_registry(&format!("alpine:3.20@{digest}"), "reg.local:5000").unwrap(),
            format!("reg.local:5000/library/alpine:3.20@{digest}")
        );
        // Tag-less digest-pinned image works too.
        assert_eq!(
            rewrite_image_registry(
                &format!("registry.cn-hangzhou.aliyuncs.com/funasr_repo/funasr@{digest}"),
                "mirror.internal/oci"
            )
            .unwrap(),
            format!("mirror.internal/oci/funasr_repo/funasr@{digest}")
        );

        // Unpinned or invalid-digest images MUST be refused.
        for bad_img in [
            "docker.io/livekit/egress:v1.13.0",
            "docker.io/livekit/egress",
            "docker.io/livekit/egress@sha256:nothex",
            "CHANGEME-pin-at-deploy",
        ] {
            assert!(
                rewrite_image_registry(bad_img, "harbor.corp.internal").is_err(),
                "unpinned image {bad_img:?} must be refused"
            );
            assert!(
                rewrite_image_registry(bad_img, "").is_err(),
                "unpinned image {bad_img:?} must be refused even without override"
            );
        }

        // Malicious or scheme-bearing registry prefixes MUST be refused.
        for bad_prefix in [
            "https://harbor.corp.internal",
            "http://proxy.example/https://docker.io",
            "user:pass@harbor.corp.internal",
            "harbor.corp.internal/../escape",
            "harbor.corp.internal?url=evil",
            "harbor.corp.internal/UPPER",
            "harbor.corp.internal:0",
        ] {
            assert!(
                rewrite_image_registry(&egress, bad_prefix).is_err(),
                "bad registry prefix {bad_prefix:?} must be refused"
            );
        }

        // Manifest images validation: valid, mismatched digest, invalid digest, unpinned rewrite refused.
        let mut mv = base_manifest();
        mv["images"] = serde_json::json!([
            {
                "id": "egress",
                "reference": egress,
                "digest": digest
            },
            {
                "id": "funasr",
                "reference": "registry.cn-hangzhou.aliyuncs.com/funasr_repo/funasr:0.1.13",
                "digest": digest
            }
        ]);
        let parsed = Manifest::parse(&serde_json::to_vec(&mv).unwrap()).expect("valid images");
        let imgs = parsed.images.as_ref().unwrap();
        assert_eq!(
            imgs[1].with_registry_prefix("harbor.local").unwrap(),
            format!("harbor.local/funasr_repo/funasr:0.1.13@{digest}")
        );

        // Invalid digest syntax in manifest is rejected.
        let mut bad = mv.clone();
        bad["images"][0]["digest"] = "sha256:bad".into();
        assert!(Manifest::parse(&serde_json::to_vec(&bad).unwrap()).is_err());

        // Conflicting digest vs embedded digest is rejected.
        let mut mismatch = mv.clone();
        mismatch["images"][0]["digest"] = format!("sha256:{}", "b".repeat(64)).into();
        assert!(Manifest::parse(&serde_json::to_vec(&mismatch).unwrap()).is_err());

        // Unpinned image in manifest (mutable tag only, no digest) MUST fail closed at parse time.
        let mut unpinned_manifest = mv.clone();
        unpinned_manifest["images"] = serde_json::json!([
            {
                "id": "egress",
                "reference": "docker.io/livekit/egress:v1.13.0"
            }
        ]);
        let err = Manifest::parse(&serde_json::to_vec(&unpinned_manifest).unwrap())
            .unwrap_err()
            .to_string();
        assert!(err.contains("must be digest-pinned"), "{err}");

        // Out-of-range ports on image registry host MUST be rejected.
        for bad_port_ref in [
            format!("reg.local:0/livekit/egress:v1.13.0@{digest}"),
            format!("reg.local:65536/livekit/egress:v1.13.0@{digest}"),
        ] {
            assert!(
                rewrite_image_registry(&bad_port_ref, "harbor.local").is_err(),
                "expected bad port ref {bad_port_ref} to fail"
            );
        }

        // Unpinned ContainerImage refuses with_registry_prefix.
        let unpinned = ContainerImage {
            id: "unpinned".into(),
            reference: "docker.io/livekit/egress:v1.13.0".into(),
            digest: String::new(),
        };
        assert!(unpinned.with_registry_prefix("harbor.local").is_err());
    }
}

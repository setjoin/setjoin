//! Ordered release mirror list with canonical origin fallback and local cryptographic verification.
//!
//! Integrity never depends on the download source: every manifest is verified against the
//! configured Ed25519 `TrustStore`, freshness (`published_at`/`expires_at`/`not_after`), and
//! anti-replay policy, and every artifact is verified against its signed byte length and SHA-256
//! digest before being committed to disk. Redirects are disabled to prevent SSRF or cross-host
//! credential leakage across mirror hops, and URL-rewriting proxy patterns are rejected.
use crate::files::{identifier, sync_dir};
use anyhow::{anyhow, bail, ensure, Context, Result};
use reqwest::Url;
use setjoin_release_format::{
    validate_manifest_freshness, verify_artifact, Artifact, InstalledRelease, ReleaseTransition,
    TrustStore, VerifiedManifest, VerifyOptions, MAX_DOCUMENT_BYTES,
};
use std::{
    collections::{BTreeMap, HashSet},
    fs::{self, OpenOptions},
    io::{Seek, Write},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    time::Duration,
};

pub const ENV_RELEASE_MIRRORS: &str = "SETJOIN_RELEASE_MIRRORS";
pub const MAX_MIRRORS: usize = 16;

/// Ordered list of validated mirror base URLs followed by the canonical origin URL.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorList {
    mirrors: Vec<Url>,
    origin: Url,
}

impl MirrorList {
    /// Builds an ordered mirror list with canonical `origin` fallback.
    /// Duplicates are removed while preserving order; `origin` is always tried last.
    pub fn new(origin: &str, mirrors: &[String]) -> Result<Self> {
        let origin_url = validate_base_url(origin).context("invalid release origin URL")?;
        ensure!(
            mirrors.len() <= MAX_MIRRORS,
            "at most {MAX_MIRRORS} release mirrors may be configured"
        );
        let mut seen = HashSet::new();
        let mut validated = Vec::new();
        for raw in mirrors {
            let url = validate_base_url(raw)
                .with_context(|| format!("invalid release mirror URL {raw:?}"))?;
            if url == origin_url {
                continue;
            }
            if seen.insert(url.as_str().to_owned()) {
                validated.push(url);
            }
        }
        Ok(Self {
            mirrors: validated,
            origin: origin_url,
        })
    }

    /// Builds a `MirrorList` with strict source precedence:
    /// - Origin: `--origin` > `execution.json` `releaseOrigin`.
    /// - Mirrors: `--mirrors` > `SETJOIN_RELEASE_MIRRORS` > `execution.json` `releaseMirrors`.
    pub fn from_sources(
        cli_origin: Option<&str>,
        cli_mirrors: Option<&str>,
        env_mirrors: Option<&str>,
        config_origin: Option<&str>,
        config_mirrors: &[String],
    ) -> Result<Self> {
        let origin = cli_origin
            .filter(|v| !v.is_empty())
            .or_else(|| config_origin.filter(|v| !v.is_empty()))
            .ok_or_else(|| anyhow!("--origin or --execution-config with releaseOrigin required"))?;
        let mirrors = if let Some(raw) = cli_mirrors {
            parse_mirror_csv(raw)?
        } else if let Some(raw) = env_mirrors.filter(|v| !v.trim().is_empty()) {
            parse_mirror_csv(raw)?
        } else {
            config_mirrors.to_vec()
        };
        Self::new(origin, &mirrors)
    }

    #[cfg(test)]
    pub fn origin(&self) -> &Url {
        &self.origin
    }

    /// Ordered candidate base URLs: configured mirrors first, canonical origin last.
    pub fn candidates(&self) -> Vec<Url> {
        let mut out = Vec::with_capacity(self.mirrors.len() + 1);
        out.extend(self.mirrors.iter().cloned());
        out.push(self.origin.clone());
        out
    }
}

/// Parses a comma-separated list of mirror base URLs (e.g. `SETJOIN_RELEASE_MIRRORS`).
/// An empty or whitespace-only string returns an empty list; empty items between commas fail closed.
pub fn parse_mirror_csv(raw: &str) -> Result<Vec<String>> {
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in raw.split(',') {
        let trimmed = entry.trim();
        ensure!(
            !trimmed.is_empty(),
            "release mirror list contains an empty entry"
        );
        validate_base_url(trimmed)
            .with_context(|| format!("invalid release mirror URL {trimmed:?}"))?;
        out.push(trimmed.to_owned());
    }
    ensure!(
        out.len() <= MAX_MIRRORS,
        "at most {MAX_MIRRORS} release mirrors may be configured"
    );
    Ok(out)
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim_matches(['[', ']']).to_ascii_lowercase().as_str(),
        "127.0.0.1" | "::1" | "localhost"
    )
}

fn contains_url_rewriting_proxy_pattern(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    lower.contains("http://")
        || lower.contains("https://")
        || lower.contains("http:/")
        || lower.contains("https:/")
        || lower.contains("%3a%2f")
        || lower.contains(":%2f")
        || lower.contains("%2f%2f")
        || lower.contains("//")
        || path.contains('\\')
        || path.split('/').any(|seg| seg == ".." || seg == ".")
}

/// Validates a mirror or origin base URL:
/// - HTTPS required for non-loopback hosts (HTTP permitted only on `127.0.0.1`/`::1`/`localhost`).
/// - Rejects embedded credentials (userinfo), query strings, fragments, and control characters.
/// - Rejects URL-rewriting proxy path prefixes (embedded `http(s):/` schemes or `..` segments).
pub fn validate_base_url(raw: &str) -> Result<Url> {
    ensure!(
        !raw.is_empty()
            && raw.len() <= 2048
            && !raw.chars().any(|c| c.is_whitespace() || c.is_control()),
        "URL must be non-empty, <= 2048 bytes, and contain no whitespace or control characters"
    );
    if let Some((_, after_scheme)) = raw.split_once("://") {
        if let Some((_, raw_path)) = after_scheme.split_once('/') {
            let candidate_path = format!("/{raw_path}");
            ensure!(
                !contains_url_rewriting_proxy_pattern(&candidate_path),
                "URL path contains forbidden traversal or URL-rewriting proxy pattern"
            );
        }
    }
    let mut url = Url::parse(raw).context("malformed URL")?;
    ensure!(
        matches!(url.scheme(), "https" | "http"),
        "URL scheme must be https (or http for loopback only)"
    );
    let host = url
        .host_str()
        .ok_or_else(|| anyhow!("URL must include a host"))?;
    ensure!(
        url.scheme() == "https" || is_loopback_host(host),
        "URL must use https unless targeting a loopback host"
    );
    ensure!(
        url.username().is_empty() && url.password().is_none(),
        "URL must not contain embedded credentials"
    );
    ensure!(
        url.query().is_none() && url.fragment().is_none(),
        "URL must not contain query parameters or fragments"
    );
    ensure!(
        !contains_url_rewriting_proxy_pattern(url.path()),
        "URL path contains forbidden traversal or URL-rewriting proxy pattern"
    );
    // Normalize trailing slash so joining path segments is deterministic.
    let trimmed = url.path().trim_end_matches('/').to_owned();
    url.set_path(&trimmed);
    Ok(url)
}

/// Validates a direct origin URL for fetching signed installer scripts.
/// Signed scripts must never be fetched through a URL-rewriting proxy.
#[allow(dead_code)]
pub fn validate_script_origin_url(raw: &str) -> Result<Url> {
    let url = validate_base_url(raw).context("invalid signed script origin URL")?;
    ensure!(
        !url.path().is_empty() && url.path() != "/",
        "signed script URL must include a script path"
    );
    Ok(url)
}

/// Joins validated single-segment release/artifact identifiers onto a base URL without
/// allowing authority override, path traversal, or query/fragment injection.
pub fn join_release_path(base: &Url, segments: &[&str]) -> Result<Url> {
    ensure!(
        !segments.is_empty(),
        "release path requires at least one segment"
    );
    let mut url = base.clone();
    {
        let mut path = url
            .path_segments_mut()
            .map_err(|_| anyhow!("base URL cannot be a base"))?;
        path.pop_if_empty();
        for seg in segments {
            ensure!(
                identifier(seg)
                    && *seg != "."
                    && *seg != ".."
                    && !seg.contains(['/', '\\', '?', '#', '%']),
                "invalid release path segment {seg:?}"
            );
            path.push(seg);
        }
    }
    Ok(url)
}

/// Outcome of a single mirror/origin attempt (used for diagnostics and tests).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptError {
    pub source: String,
    pub reason: String,
}

#[derive(Debug)]
pub struct FetchedManifest {
    pub source: Url,
    pub verified: VerifiedManifest,
    pub raw_bytes: Vec<u8>,
    pub failed_attempts: Vec<AttemptError>,
}

#[derive(Debug)]
pub struct FetchedArtifact {
    pub source: Url,
    pub failed_attempts: Vec<AttemptError>,
}

#[derive(Debug)]
pub struct FetchedRelease {
    pub manifest_source: Url,
    pub verified: VerifiedManifest,
    pub artifact_sources: BTreeMap<String, Url>,
    pub dest_dir: PathBuf,
    pub fallback_count: usize,
}

/// HTTP release fetcher that tries configured mirrors in order and falls back to the
/// canonical origin while verifying signatures, expiry, anti-replay, and SHA-256 locally.
pub struct ReleaseFetcher {
    mirrors: MirrorList,
    client: reqwest::Client,
}

impl ReleaseFetcher {
    /// Builds a streaming-safe HTTP fetcher: 15s connect timeout and per-read idle timeout
    /// (`read_timeout`, default 30s) so stalled mirrors fail fast while steady large-artifact
    /// downloads succeed without hitting a short total-request wall-clock cap.
    pub fn new(mirrors: MirrorList, read_timeout: Duration) -> Result<Self> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .connect_timeout(Duration::from_secs(15))
            .read_timeout(read_timeout)
            .build()
            .context("build release fetcher HTTP client")?;
        Ok(Self { mirrors, client })
    }

    /// Fetches and cryptographically verifies `<release_id>/manifest.json` from the
    /// ordered mirror list with fallback to the canonical origin.
    pub async fn fetch_verified_manifest(
        &self,
        release_id: &str,
        trust_store: &TrustStore,
        verify_options: &VerifyOptions,
        installed: Option<&InstalledRelease<'_>>,
        transition: ReleaseTransition,
    ) -> Result<FetchedManifest> {
        ensure!(identifier(release_id), "invalid release_id {release_id:?}");
        let mut failed_attempts = Vec::new();
        for candidate in self.mirrors.candidates() {
            let url = join_release_path(&candidate, &[release_id, "manifest.json"])?;
            match self
                .fetch_and_verify_manifest_once(
                    &url,
                    release_id,
                    trust_store,
                    verify_options,
                    installed,
                    transition,
                )
                .await
            {
                Ok((verified, raw_bytes)) => {
                    return Ok(FetchedManifest {
                        source: candidate,
                        verified,
                        raw_bytes,
                        failed_attempts,
                    });
                }
                Err(err) => {
                    let reason = format!("{err:#}");
                    eprintln!(
                        "setjoin-updater: candidate {candidate} rejected for {release_id}/manifest.json: {reason}"
                    );
                    failed_attempts.push(AttemptError {
                        source: candidate.to_string(),
                        reason,
                    });
                }
            }
        }
        let summary = failed_attempts
            .iter()
            .map(|a| format!("{} ({})", a.source, a.reason))
            .collect::<Vec<_>>()
            .join("; ");
        bail!("failed to fetch verified manifest for {release_id} from all sources: {summary}")
    }

    async fn fetch_and_verify_manifest_once(
        &self,
        url: &Url,
        release_id: &str,
        trust_store: &TrustStore,
        verify_options: &VerifyOptions,
        installed: Option<&InstalledRelease<'_>>,
        transition: ReleaseTransition,
    ) -> Result<(VerifiedManifest, Vec<u8>)> {
        let mut resp = self
            .client
            .get(url.clone())
            .send()
            .await
            .context("HTTP transport error")?;
        let status = resp.status();
        ensure!(status.is_success(), "HTTP status {}", status.as_u16());
        if let Some(len) = resp.content_length() {
            ensure!(
                len <= MAX_DOCUMENT_BYTES as u64,
                "manifest exceeds {MAX_DOCUMENT_BYTES} byte limit"
            );
        }
        let mut raw = Vec::new();
        while let Some(chunk) = resp.chunk().await.context("HTTP body read error")? {
            ensure!(
                raw.len().saturating_add(chunk.len()) <= MAX_DOCUMENT_BYTES,
                "manifest exceeds {MAX_DOCUMENT_BYTES} byte limit"
            );
            raw.extend_from_slice(&chunk);
        }
        let verified = trust_store
            .verify_manifest(&raw, verify_options)
            .context("manifest signature/policy verification failed")?;
        ensure!(
            verified.manifest.release_id == release_id,
            "manifest release_id {:?} does not match requested {:?}",
            verified.manifest.release_id,
            release_id
        );
        validate_manifest_freshness(
            &verified.manifest,
            verify_options.now,
            installed,
            transition,
        )
        .context("manifest freshness/anti-replay check failed")?;
        Ok((verified, raw))
    }

    /// Fetches and SHA-256/size-verifies a single artifact from the ordered mirror list
    /// with fallback to the canonical origin, writing atomically to `dest_path`.
    pub async fn fetch_verified_artifact(
        &self,
        release_id: &str,
        artifact: &Artifact,
        dest_path: &Path,
    ) -> Result<FetchedArtifact> {
        ensure!(
            identifier(release_id) && identifier(&artifact.id),
            "invalid release or artifact identifier"
        );
        let parent = dest_path
            .parent()
            .ok_or_else(|| anyhow!("artifact destination has no parent directory"))?;
        fs::create_dir_all(parent)?;
        let mut failed_attempts = Vec::new();
        for candidate in self.mirrors.candidates() {
            let url = join_release_path(&candidate, &[release_id, &artifact.id])?;
            match self
                .fetch_and_verify_artifact_once(&url, artifact, parent, dest_path)
                .await
            {
                Ok(()) => {
                    return Ok(FetchedArtifact {
                        source: candidate,
                        failed_attempts,
                    });
                }
                Err(err) => {
                    let reason = format!("{err:#}");
                    eprintln!(
                        "setjoin-updater: candidate {candidate} rejected for {release_id}/{}: {reason}",
                        artifact.id
                    );
                    failed_attempts.push(AttemptError {
                        source: candidate.to_string(),
                        reason,
                    });
                }
            }
        }
        let summary = failed_attempts
            .iter()
            .map(|a| format!("{} ({})", a.source, a.reason))
            .collect::<Vec<_>>()
            .join("; ");
        bail!(
            "failed to fetch verified artifact {} for {release_id} from all sources: {summary}",
            artifact.id
        )
    }

    async fn fetch_and_verify_artifact_once(
        &self,
        url: &Url,
        artifact: &Artifact,
        parent: &Path,
        dest_path: &Path,
    ) -> Result<()> {
        let mut resp = self
            .client
            .get(url.clone())
            .send()
            .await
            .context("HTTP transport error")?;
        let status = resp.status();
        ensure!(status.is_success(), "HTTP status {}", status.as_u16());
        if let Some(len) = resp.content_length() {
            ensure!(
                len == artifact.size,
                "artifact {:?} Content-Length {len} differs from signed size {}",
                artifact.id,
                artifact.size
            );
        }
        let temp_path = parent.join(format!(
            ".fetch-{}-{}.tmp",
            artifact.id,
            uuid::Uuid::new_v4()
        ));
        let write_result = async {
            let mut file = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&temp_path)?;
            file.set_permissions(fs::Permissions::from_mode(0o400))?;
            let mut written = 0u64;
            while let Some(chunk) = resp.chunk().await.context("HTTP body read error")? {
                written = written
                    .checked_add(chunk.len() as u64)
                    .ok_or_else(|| anyhow!("artifact size overflow"))?;
                ensure!(
                    written <= artifact.size,
                    "artifact {:?} exceeds declared size {}",
                    artifact.id,
                    artifact.size
                );
                file.write_all(&chunk)?;
            }
            file.sync_all()?;
            file.rewind()?;
            verify_artifact(&mut file, artifact)?;
            fs::rename(&temp_path, dest_path)?;
            sync_dir(parent)?;
            Ok::<_, anyhow::Error>(())
        }
        .await;
        if write_result.is_err() {
            let _ = fs::remove_file(&temp_path);
        }
        write_result
    }

    /// Fetches and verifies a complete release directory (manifest + all declared artifacts)
    /// into a staging sibling and atomically renames it to `dest_dir`.
    pub async fn fetch_release_tree(
        &self,
        release_id: &str,
        trust_store: &TrustStore,
        verify_options: &VerifyOptions,
        installed: Option<&InstalledRelease<'_>>,
        transition: ReleaseTransition,
        dest_dir: &Path,
    ) -> Result<FetchedRelease> {
        check_dest_dir_not_symlink(dest_dir)?;
        let fetched_manifest = self
            .fetch_verified_manifest(
                release_id,
                trust_store,
                verify_options,
                installed,
                transition,
            )
            .await?;
        let parent = dest_dir
            .parent()
            .ok_or_else(|| anyhow!("destination directory has no parent"))?;
        fs::create_dir_all(parent)?;
        let staging = parent.join(format!(
            ".staging-fetch-{}-{}",
            release_id,
            uuid::Uuid::new_v4()
        ));
        fs::create_dir(&staging)?;
        fs::set_permissions(&staging, fs::Permissions::from_mode(0o700))?;
        let result = async {
            {
                let mut mf = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(staging.join("manifest.json"))?;
                mf.write_all(&fetched_manifest.raw_bytes)?;
                mf.sync_all()?;
                mf.set_permissions(fs::Permissions::from_mode(0o444))?;
            }
            let mut artifact_sources = BTreeMap::new();
            let mut fallback_count = fetched_manifest.failed_attempts.len();
            for artifact in fetched_manifest
                .verified
                .manifest
                .artifacts
                .iter()
                .flatten()
            {
                let fetched = self
                    .fetch_verified_artifact(release_id, artifact, &staging.join(&artifact.id))
                    .await?;
                fallback_count += fetched.failed_attempts.len();
                artifact_sources.insert(artifact.id.clone(), fetched.source);
            }
            sync_dir(&staging)?;
            match fs::symlink_metadata(dest_dir) {
                Ok(meta) => {
                    ensure!(
                        !meta.file_type().is_symlink() && meta.is_dir(),
                        "destination {} must be a real directory, not a symlink or file",
                        dest_dir.display()
                    );
                    fs::remove_dir_all(dest_dir)?;
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(e.into()),
            }
            fs::rename(&staging, dest_dir)?;
            sync_dir(parent)?;
            Ok::<_, anyhow::Error>(FetchedRelease {
                manifest_source: fetched_manifest.source,
                verified: fetched_manifest.verified,
                artifact_sources,
                dest_dir: dest_dir.to_path_buf(),
                fallback_count,
            })
        }
        .await;
        if result.is_err() {
            let _ = fs::remove_dir_all(&staging);
        }
        result
    }
}

fn check_dest_dir_not_symlink(dest_dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dest_dir) {
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink() && meta.is_dir(),
                "destination {} must be a real directory, not a symlink or file",
                dest_dir.display()
            );
            Ok(())
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
    }
}

/// CLI entrypoint for `setjoin-updater fetch ...`.
pub async fn execute_fetch(mut f: BTreeMap<String, String>) -> Result<()> {
    let origin_flag = f.remove("--origin");
    let mirrors_flag = f.remove("--mirrors");
    let config_flag = f.remove("--execution-config");
    let release_id = f
        .remove("--release-id")
        .ok_or_else(|| anyhow!("--release-id required"))?;
    let roots = f
        .remove("--trust-roots")
        .ok_or_else(|| anyhow!("--trust-roots required"))?;
    let dest = PathBuf::from(
        f.remove("--dest")
            .ok_or_else(|| anyhow!("--dest required"))?,
    );
    let read_timeout_secs: u64 = match f.remove("--read-timeout-seconds") {
        Some(raw) => {
            let secs: u64 = raw
                .parse()
                .context("--read-timeout-seconds must be a positive integer")?;
            ensure!(
                (1..=3600).contains(&secs),
                "--read-timeout-seconds must be between 1 and 3600"
            );
            secs
        }
        None => 30,
    };
    #[cfg(debug_assertions)]
    let allow_test = f.remove("--allow-test-roots").is_some();
    #[cfg(not(debug_assertions))]
    let allow_test = false;
    let mut options = VerifyOptions {
        minimum_threshold: setjoin_release_format::MIN_VERIFICATION_THRESHOLD,
        ..Default::default()
    };
    #[cfg(debug_assertions)]
    if let Some(now) = f.remove("--now") {
        options.now = chrono::DateTime::parse_from_rfc3339(&now)?.into();
    }
    if let Some(n) = f.remove("--minimum-threshold") {
        options.minimum_threshold = crate::effective_threshold(n.parse()?, cfg!(debug_assertions));
    }
    options.channel = f.remove("--channel").unwrap_or_default();
    options.current_version = f.remove("--current-version").unwrap_or_default();
    options.platform = f.remove("--platform").unwrap_or_default();
    options.architecture = f.remove("--architecture").unwrap_or_default();
    options.last_metadata_version = f
        .remove("--last-metadata-version")
        .unwrap_or_else(|| "0".into())
        .parse()?;
    options.last_metadata_digest = f.remove("--last-metadata-digest").unwrap_or_default();
    let installed_version = f.remove("--installed-version");
    let installed_published_at = f.remove("--installed-published-at");
    let transition = if f.remove("--rollback").is_some() {
        ReleaseTransition::Rollback
    } else {
        ReleaseTransition::Upgrade
    };
    ensure!(f.is_empty(), "unknown fetch flags: {:?}", f.keys());
    let (config_origin, config_mirrors) = match config_flag {
        Some(path) => crate::run::read_release_mirror_config(Path::new(&path))?,
        None => (String::new(), Vec::new()),
    };
    let env_mirrors = std::env::var(ENV_RELEASE_MIRRORS).ok();
    let mirror_list = MirrorList::from_sources(
        origin_flag.as_deref(),
        mirrors_flag.as_deref(),
        env_mirrors.as_deref(),
        (!config_origin.is_empty()).then_some(config_origin.as_str()),
        &config_mirrors,
    )?;
    let store = TrustStore::parse_roots(
        &fs::read(roots)?,
        setjoin_release_format::Purpose::Release,
        allow_test,
    )?;
    let installed = if installed_version.is_some() || installed_published_at.is_some() {
        Some(InstalledRelease {
            version: installed_version.as_deref(),
            published_at: installed_published_at.as_deref(),
        })
    } else {
        None
    };
    let fetcher = ReleaseFetcher::new(mirror_list, Duration::from_secs(read_timeout_secs))?;
    let fetched = fetcher
        .fetch_release_tree(
            &release_id,
            &store,
            &options,
            installed.as_ref(),
            transition,
            &dest,
        )
        .await?;
    let artifact_sources: BTreeMap<String, String> = fetched
        .artifact_sources
        .into_iter()
        .map(|(k, v)| (k, v.to_string()))
        .collect();
    println!(
        "{}",
        serde_json::json!({
            "fetched": true,
            "release_id": fetched.verified.manifest.release_id,
            "manifest_source": fetched.manifest_source.to_string(),
            "dest_dir": fetched.dest_dir,
            "fallback_count": fetched.fallback_count,
            "sha256": fetched.verified.digest,
            "signer_key_ids": fetched.verified.signer_key_ids,
            "artifact_sources": artifact_sources,
        })
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use serde_json::Value;
    use setjoin_release_format::{sha256, Manifest, Purpose, TrustedKey};
    use std::sync::Arc;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    type RouteMap = Arc<BTreeMap<String, (u16, Vec<u8>)>>;

    async fn spawn_http_server(routes: BTreeMap<String, (u16, Vec<u8>)>) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let routes: RouteMap = Arc::new(routes);
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let routes = Arc::clone(&routes);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/");
                    let (status, body) = routes
                        .get(path)
                        .cloned()
                        .unwrap_or_else(|| (404, b"not found".to_vec()));
                    let reason = match status {
                        200 => "OK",
                        302 => "Found",
                        500 => "Internal Server Error",
                        _ => "Not Found",
                    };
                    let extra_hdr = if status == 302 {
                        "Location: http://169.254.169.254/latest/meta-data/\r\n"
                    } else {
                        ""
                    };
                    let header = format!(
                        "HTTP/1.1 {status} {reason}\r\n{extra_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(header.as_bytes()).await;
                    let _ = socket.write_all(&body).await;
                });
            }
        });
        format!("http://127.0.0.1:{}", addr.port())
    }

    fn signed_manifest_fixture(
        release_id: &str,
        version: &str,
        published_at: &str,
        expires_at: &str,
        not_after: Option<&str>,
    ) -> (Vec<u8>, Manifest, TrustStore, BTreeMap<String, Vec<u8>>) {
        let doc: Value = serde_json::from_str(include_str!(
            "../../../crates/release-format/tests/goldens/updater-fixtures.json"
        ))
        .unwrap();
        let mut mv = doc["samples"][0]["manifest"].clone();
        mv["release_id"] = release_id.into();
        mv["version"] = version.into();
        mv["published_at"] = published_at.into();
        mv["expires_at"] = expires_at.into();
        if let Some(na) = not_after {
            mv["not_after"] = na.into();
        }
        mv["signatures"] = Value::Null;
        mv["signing"]["threshold"] = 2.into();

        let mut bodies = BTreeMap::new();
        for a in mv["artifacts"].as_array_mut().unwrap() {
            let id = a["id"].as_str().unwrap().to_owned();
            let payload = format!("payload-for-{id}-{version}").into_bytes();
            a["size"] = (payload.len() as u64).into();
            a["sha256"] = sha256(&payload).into();
            bodies.insert(id, payload);
        }

        let mut manifest = Manifest::parse(&serde_json::to_vec(&mv).unwrap()).unwrap();
        let k1 = Ed25519KeyPair::from_seed_unchecked(&[11u8; 32]).unwrap();
        let k2 = Ed25519KeyPair::from_seed_unchecked(&[22u8; 32]).unwrap();
        manifest
            .sign_with("rel-key-1", |b| Ok(k1.sign(b).as_ref().to_vec()))
            .unwrap();
        manifest
            .sign_with("rel-key-2", |b| Ok(k2.sign(b).as_ref().to_vec()))
            .unwrap();
        let raw = manifest.marshal().unwrap();
        let store = TrustStore::new(
            vec![
                TrustedKey {
                    id: "rel-key-1".into(),
                    purpose: Purpose::Release,
                    public_key: k1.public_key().as_ref().to_vec(),
                    test_only: false,
                    organization_artifact_set: Default::default(),
                },
                TrustedKey {
                    id: "rel-key-2".into(),
                    purpose: Purpose::Release,
                    public_key: k2.public_key().as_ref().to_vec(),
                    test_only: false,
                    organization_artifact_set: Default::default(),
                },
            ],
            false,
        )
        .unwrap();
        (raw, manifest, store, bodies)
    }

    #[test]
    fn mirror_url_and_script_origin_validation_rejects_proxy_ssrf_and_creds() {
        let list = MirrorList::new(
            "https://releases.setjoin.example/v1/",
            &[
                "https://mirror1.corp.internal/setjoin/".into(),
                "https://mirror1.corp.internal/setjoin".into(), // duplicate normalized away
                "http://127.0.0.1:8080/mirror".into(),
                "https://releases.setjoin.example/v1".into(), // equals origin, stays last
            ],
        )
        .unwrap();
        let candidates: Vec<String> = list
            .candidates()
            .into_iter()
            .map(|u| u.to_string())
            .collect();
        assert_eq!(
            candidates,
            vec![
                "https://mirror1.corp.internal/setjoin",
                "http://127.0.0.1:8080/mirror",
                "https://releases.setjoin.example/v1",
            ]
        );

        // Clean path joining preserves base prefix and rejects traversal.
        let joined = join_release_path(list.origin(), &["rel-2.2.0", "manifest.json"]).unwrap();
        assert_eq!(
            joined.as_str(),
            "https://releases.setjoin.example/v1/rel-2.2.0/manifest.json"
        );
        assert!(join_release_path(list.origin(), &["../etc", "passwd"]).is_err());
        assert!(join_release_path(list.origin(), &["rel/sub", "manifest.json"]).is_err());

        // Reject cleartext remote HTTP, credentials, queries, fragments, URL-rewriting proxies.
        for bad in [
            "http://mirror.example.com/releases",
            "https://user:secret@mirror.example.com/releases",
            "https://mirror.example.com/releases?url=https://releases.setjoin.example",
            "https://mirror.example.com/releases#frag",
            "https://proxy.example.com/https://releases.setjoin.example",
            "https://proxy.example.com/https:/releases.setjoin.example",
            "https://proxy.example.com/a%3a%2f%2fb",
            "https://mirror.example.com/a/../b",
            "file:///etc/passwd",
        ] {
            assert!(
                validate_base_url(bad).is_err(),
                "expected bad URL {bad:?} to be rejected"
            );
        }

        // Signed installer script URLs must be direct canonical origin URLs, never proxies.
        assert!(validate_script_origin_url("https://releases.setjoin.example/install.sh").is_ok());
        assert!(validate_script_origin_url("https://releases.setjoin.example/").is_err());
        assert!(validate_script_origin_url(
            "https://proxy.example/https://releases.setjoin.example/install.sh"
        )
        .is_err());
    }

    #[tokio::test]
    async fn ordered_mirror_fallback_rejects_500_redirect_tampered_sig_and_bad_sha256_then_succeeds_from_origin(
    ) {
        let rid = "rel-mirror-2.2.0";
        let (raw_manifest, manifest, store, bodies) = signed_manifest_fixture(
            rid,
            "2.2.0",
            "2026-11-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            Some("2026-11-20T00:00:00Z"),
        );

        // Mirror 1: HTTP 500 on manifest, HTTP 302 redirect (SSRF attempt) on artifacts.
        let mut m1_routes = BTreeMap::new();
        m1_routes.insert(format!("/{rid}/manifest.json"), (500, b"boom".to_vec()));
        for id in bodies.keys() {
            m1_routes.insert(format!("/{rid}/{id}"), (302, Vec::new()));
        }
        let m1_url = spawn_http_server(m1_routes).await;

        // Mirror 2: serves tampered manifest (bad Ed25519 signature) and tampered artifact (bad SHA-256).
        let mut tampered_manifest: Value = serde_json::from_slice(&raw_manifest).unwrap();
        tampered_manifest["notes"]["summary"] = "tampered by compromised mirror".into();
        let mut m2_routes = BTreeMap::new();
        m2_routes.insert(
            format!("/{rid}/manifest.json"),
            (200, serde_json::to_vec(&tampered_manifest).unwrap()),
        );
        for (id, body) in &bodies {
            let mut bad = body.clone();
            bad[0] ^= 0xff; // same length, wrong SHA-256!
            m2_routes.insert(format!("/{rid}/{id}"), (200, bad));
        }
        let m2_url = spawn_http_server(m2_routes).await;

        // Canonical origin: serves valid signed manifest and genuine SHA-256-matching artifacts.
        let mut origin_routes = BTreeMap::new();
        origin_routes.insert(format!("/{rid}/manifest.json"), (200, raw_manifest.clone()));
        for (id, body) in &bodies {
            origin_routes.insert(format!("/{rid}/{id}"), (200, body.clone()));
        }
        let origin_url = spawn_http_server(origin_routes).await;

        let list = MirrorList::new(&origin_url, &[m1_url.clone(), m2_url.clone()]).unwrap();
        let fetcher = ReleaseFetcher::new(list, Duration::from_secs(5)).unwrap();
        let options = VerifyOptions {
            now: chrono::DateTime::parse_from_rfc3339("2026-11-10T00:00:00Z")
                .unwrap()
                .into(),
            minimum_threshold: 2,
            ..Default::default()
        };

        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join(rid);
        let fetched = fetcher
            .fetch_release_tree(
                rid,
                &store,
                &options,
                None,
                ReleaseTransition::Upgrade,
                &dest,
            )
            .await
            .expect("fallback to canonical origin should succeed");

        assert_eq!(
            fetched.manifest_source.as_str().trim_end_matches('/'),
            origin_url
        );
        for a in manifest.artifacts.as_ref().unwrap() {
            assert_eq!(
                fetched
                    .artifact_sources
                    .get(&a.id)
                    .unwrap()
                    .as_str()
                    .trim_end_matches('/'),
                origin_url
            );
            assert_eq!(fs::read(dest.join(&a.id)).unwrap(), bodies[&a.id]);
        }

        // Verify all-sources-failing returns a clear error naming every attempted candidate.
        let bad_only = MirrorList::new(&m2_url, std::slice::from_ref(&m1_url)).unwrap();
        let bad_fetcher = ReleaseFetcher::new(bad_only, Duration::from_secs(5)).unwrap();
        let err = bad_fetcher
            .fetch_verified_manifest(rid, &store, &options, None, ReleaseTransition::Upgrade)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains(&m1_url), "{err}");
        assert!(err.contains(&m2_url), "{err}");
        assert!(err.contains("HTTP status 500"), "{err}");
        assert!(err.contains("verification failed"), "{err}");
    }

    #[tokio::test]
    async fn fetcher_refuses_expired_not_after_and_older_than_installed_but_allows_rollback() {
        let rid = "rel-expiry-2.1.0";
        let (raw_manifest, _, store, _) = signed_manifest_fixture(
            rid,
            "2.1.0",
            "2026-11-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            Some("2026-11-10T00:00:00Z"),
        );
        let mut routes = BTreeMap::new();
        routes.insert(format!("/{rid}/manifest.json"), (200, raw_manifest));
        let origin = spawn_http_server(routes).await;
        let fetcher = ReleaseFetcher::new(
            MirrorList::new(&origin, &[]).unwrap(),
            Duration::from_secs(5),
        )
        .unwrap();

        // 1. Expired (now > not_after, even though now < expires_at) is refused!
        let expired_opts = VerifyOptions {
            now: chrono::DateTime::parse_from_rfc3339("2026-11-11T00:00:00Z")
                .unwrap()
                .into(),
            minimum_threshold: 2,
            ..Default::default()
        };
        let err = fetcher
            .fetch_verified_manifest(rid, &store, &expired_opts, None, ReleaseTransition::Upgrade)
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("expired"), "{err}");

        // 2. Older than installed version is refused on Upgrade...
        let valid_opts = VerifyOptions {
            now: chrono::DateTime::parse_from_rfc3339("2026-11-05T00:00:00Z")
                .unwrap()
                .into(),
            minimum_threshold: 2,
            ..Default::default()
        };
        let installed = InstalledRelease {
            version: Some("2.2.0"),
            published_at: Some("2026-11-04T00:00:00Z"),
        };
        let err = fetcher
            .fetch_verified_manifest(
                rid,
                &store,
                &valid_opts,
                Some(&installed),
                ReleaseTransition::Upgrade,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("older than installed"), "{err}");

        // 3. ...but allowed on explicit Rollback!
        fetcher
            .fetch_verified_manifest(
                rid,
                &store,
                &valid_opts,
                Some(&installed),
                ReleaseTransition::Rollback,
            )
            .await
            .expect("explicit rollback should be allowed");
    }

    #[tokio::test]
    async fn from_sources_precedence_proxy_escapes_and_symlink_dest_refusal() {
        // Precedence: --mirrors > SETJOIN_RELEASE_MIRRORS > execution.json releaseMirrors.
        let cfg_mirrors = vec!["https://cfg.mirror.example/r".to_owned()];
        let from_cfg = MirrorList::from_sources(
            None,
            None,
            None,
            Some("https://origin.example/r"),
            &cfg_mirrors,
        )
        .unwrap();
        assert_eq!(
            from_cfg.candidates()[0].as_str(),
            "https://cfg.mirror.example/r"
        );
        let from_env = MirrorList::from_sources(
            None,
            None,
            Some("https://env.mirror.example/r"),
            Some("https://origin.example/r"),
            &cfg_mirrors,
        )
        .unwrap();
        assert_eq!(
            from_env.candidates()[0].as_str(),
            "https://env.mirror.example/r"
        );
        let from_cli = MirrorList::from_sources(
            Some("https://cli-origin.example/r"),
            Some("https://cli.mirror.example/r"),
            Some("https://env.mirror.example/r"),
            Some("https://origin.example/r"),
            &cfg_mirrors,
        )
        .unwrap();
        assert_eq!(
            from_cli.candidates()[0].as_str(),
            "https://cli.mirror.example/r"
        );
        assert_eq!(from_cli.origin().as_str(), "https://cli-origin.example/r");
        assert!(MirrorList::from_sources(None, None, None, None, &cfg_mirrors).is_err());

        // Single-slash encoded proxy patterns and backslashes are rejected.
        for bad in [
            "https://proxy.example/a%3a%2fb",
            "https://proxy.example/http:%2fexample.com",
            "https://mirror.example/a\\b",
        ] {
            assert!(
                validate_base_url(bad).is_err(),
                "expected bad URL {bad:?} to fail"
            );
        }

        // fetch_release_tree MUST refuse replacing a symlink destination.
        let rid = "rel-symlink-2.2.0";
        let (raw_manifest, _, store, _) = signed_manifest_fixture(
            rid,
            "2.2.0",
            "2026-11-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            Some("2026-11-20T00:00:00Z"),
        );
        let mut routes = BTreeMap::new();
        routes.insert(format!("/{rid}/manifest.json"), (200, raw_manifest));
        let origin = spawn_http_server(routes).await;
        let fetcher = ReleaseFetcher::new(
            MirrorList::new(&origin, &[]).unwrap(),
            Duration::from_secs(5),
        )
        .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let real_target = tmp.path().join("victim");
        fs::create_dir(&real_target).unwrap();
        let link_dest = tmp.path().join("dest-link");
        std::os::unix::fs::symlink(&real_target, &link_dest).unwrap();
        let opts = VerifyOptions {
            now: chrono::DateTime::parse_from_rfc3339("2026-11-10T00:00:00Z")
                .unwrap()
                .into(),
            minimum_threshold: 2,
            ..Default::default()
        };
        let err = fetcher
            .fetch_release_tree(
                rid,
                &store,
                &opts,
                None,
                ReleaseTransition::Upgrade,
                &link_dest,
            )
            .await
            .unwrap_err()
            .to_string();
        assert!(err.contains("symlink"), "{err}");
        assert!(real_target.exists(), "symlink target must not be deleted");
    }
}

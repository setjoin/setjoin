use crate::files::*;
use anyhow::{bail, ensure, Context, Result};
use jiff::Timestamp;
#[cfg(test)]
use jiff::{tz::TimeZone, SignedDuration};
use serde_json::json;
use setjoin_release_format::{
    sha256, validate_manifest_freshness, verify_artifact, Artifact, InstalledRelease, Manifest,
    ReleaseTransition,
};
use std::{
    collections::BTreeSet,
    fs,
    io::Seek,
    os::unix::fs::MetadataExt,
    path::{Component, Path, PathBuf},
};

pub fn verify_tree(store: &Path, id: &str, digest_value: &str) -> Result<Manifest> {
    verify_tree_at(
        store,
        id,
        digest_value,
        Timestamp::now(),
        None,
        ReleaseTransition::Upgrade,
    )
}

/// Verifies a staged release tree against both freshness (`published_at`/`expires_at`/`not_after`)
/// and the currently installed managed release's version and `published_at` (anti-replay).
/// Rollback paths (`stage::previous`, `recovery::activate`) do not go through this upgrade gate.
pub fn verify_tree_for_upgrade(
    store: &Path,
    install_root: &Path,
    id: &str,
    digest_value: &str,
) -> Result<Manifest> {
    let installed_manifest = installed_current_manifest(install_root)?;
    let installed = installed_manifest.as_ref().map(|m| InstalledRelease {
        version: Some(m.version.as_str()),
        published_at: Some(m.published_at.as_str()),
    });
    verify_tree_at(
        store,
        id,
        digest_value,
        Timestamp::now(),
        installed.as_ref(),
        ReleaseTransition::Upgrade,
    )
}

fn installed_current_manifest(install_root: &Path) -> Result<Option<Manifest>> {
    match fs::symlink_metadata(install_root.join("current")) {
        Ok(_) => crate::migration::installed_manifest(install_root, "current"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn store_owner_ok(uid: u32) -> bool {
    uid == 0 || (cfg!(test) && uid == unsafe { libc::geteuid() })
}

pub(crate) fn verify_tree_at(
    store: &Path,
    id: &str,
    digest_value: &str,
    now: Timestamp,
    installed: Option<&InstalledRelease<'_>>,
    transition: ReleaseTransition,
) -> Result<Manifest> {
    ensure!(
        identifier(id) && digest(digest_value),
        "invalid release identity"
    );
    existing_dir(store)?;
    ensure!(
        store_owner_ok(fs::symlink_metadata(store)?.uid()),
        "release store owner must be root"
    );
    let dir = store.join(id);
    existing_dir(&dir)?;
    ensure!(
        store_owner_ok(fs::symlink_metadata(&dir)?.uid()),
        "release tree owner must be root"
    );
    let path = dir.join("manifest.json");
    let file = open(&path, false)?;
    ensure!(
        store_owner_ok(file.metadata()?.uid()),
        "manifest owner must be root"
    );
    let m = Manifest::parse(&read(&path, 1 << 20, false)?)?;
    ensure!(
        m.release_id == id && sha256(&m.canonical()?) == digest_value,
        "canonical manifest identity differs"
    );
    validate_manifest_freshness(&m, now, installed, transition)?;
    Ok(m)
}
fn target(a: &Artifact) -> Result<PathBuf> {
    Ok(match a.target.as_str() {
        "core_mailctl" => "mailctl".into(),
        "core_setjoind" => "setjoind".into(),
        "core_migrations" => {
            ensure!(
                a.media_type == "application/sql",
                "invalid migration media type"
            );
            format!("share/migrations/{}.sql", a.id).into()
        }
        "recovery_guide" => {
            ensure!(
                a.media_type == "text/markdown",
                "invalid recovery guide media type"
            );
            "share/docs/UPGRADE_RECOVERY.md".into()
        }
        "release_sbom" => "share/evidence/sbom.json".into(),
        "release_provenance" => "share/evidence/provenance.json".into(),
        "compatible_sidecar" => format!("sidecars/{}", a.id).into(),
        other => bail!("unsupported install target {other}"),
    })
}
pub fn stage(store: &Path, root: &Path, id: &str, digest_value: &str) -> Result<PathBuf> {
    let m = verify_tree_for_upgrade(store, root, id, digest_value)?;
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "loongarch64" => "loong64",
        v => v,
    };
    let platform = std::env::consts::OS;
    let selected: Vec<_> = m
        .artifacts
        .iter()
        .flatten()
        .filter(|a| a.platform == platform && a.architecture == arch)
        .collect();
    let required_targets: &[&str] = &[
        "core_setjoind",
        "core_mailctl",
        "core_webmail",
        "recovery_guide",
        "release_sbom",
        "release_provenance",
    ];
    for required in required_targets {
        ensure!(
            selected.iter().filter(|a| a.target == *required).count() == 1,
            "target {required} must have exactly one artifact"
        );
    }
    let dir = store.join(id);
    let mut want: BTreeSet<_> = m
        .artifacts
        .iter()
        .flatten()
        .map(|a| a.id.as_str())
        .collect();
    want.insert("manifest.json");
    let entries: Vec<_> = fs::read_dir(&dir)?.collect::<std::io::Result<_>>()?;
    ensure!(entries.len() == want.len(), "release inventory differs");
    for entry in entries {
        ensure!(
            want.contains(entry.file_name().to_str().unwrap_or("")),
            "undeclared release file"
        );
        let f = open(&entry.path(), false)?;
        ensure!(f.metadata()?.uid() == 0, "inventory owner differs");
    }
    secure_dir(root, 0o755)?;
    let releases = root.join("releases");
    secure_dir(&releases, 0o755)?;
    let final_dir = releases.join(id);
    if final_dir.try_exists()? {
        verify_installed(&final_dir, id, digest_value)?;
        return Ok(final_dir);
    }
    let required = selected.iter().try_fold(0u64, |sum, a| {
        sum.checked_add(a.size)
            .filter(|s| *s <= 16 << 30)
            .ok_or_else(|| anyhow::anyhow!("declared release exceeds limit"))
    })?;
    let required = required
        .checked_add(m.recovery.minimum_free_bytes)
        .ok_or_else(|| anyhow::anyhow!("free-space overflow"))?;
    let path = std::ffi::CString::new(root.as_os_str().as_encoded_bytes())?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: valid NUL-terminated path and writable output; read only on success.
    let free = unsafe {
        ensure!(
            libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) == 0,
            "statvfs failed"
        );
        let s = stat.assume_init();
        #[allow(clippy::useless_conversion)]
        u64::from(s.f_bavail).saturating_mul(u64::from(s.f_frsize))
    };
    ensure!(free >= required, "insufficient release staging space");
    let staging = releases.join(format!(".staging-{id}"));
    remove_tree(&staging)?;
    secure_dir(&staging, 0o700)?;
    let result = (|| {
        for a in selected {
            let mut file = open(&dir.join(&a.id), false)?;
            verify_artifact(&mut file, a)?;
            file.rewind()?;
            if a.target == "core_webmail" {
                extract_webmail(file, &staging.join("webmail"), a)?;
            } else {
                let dest = staging.join(target(a)?);
                if let Some(p) = dest.parent() {
                    fs::create_dir_all(p)?;
                }
                let executable = matches!(
                    a.target.as_str(),
                    "core_mailctl" | "core_setjoind" | "compatible_sidecar"
                );
                let mut out = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&dest)?;
                std::io::copy(&mut file, &mut out)?;
                out.sync_all()?;
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(
                    dest,
                    fs::Permissions::from_mode(if executable { 0o500 } else { 0o400 }),
                )?;
            }
        }
        write_new(
            &staging.join("manifest.json"),
            &read(&dir.join("manifest.json"), 1 << 20, false)?,
            0o444,
        )?;
        write_new(
            &staging.join("manifest.digest"),
            format!("{digest_value}\n").as_bytes(),
            0o400,
        )?;
        let evidence = json!({"schema_version":1,"release_id":id,"manifest_sha256":digest_value,"content_sha256":tree_digest(&staging,"installed.evidence.json")?});
        write_new(
            &staging.join("installed.evidence.json"),
            &serde_json::to_vec_pretty(&evidence)?,
            0o400,
        )?;
        immutable(&staging)?;
        fs::rename(&staging, &final_dir)?;
        sync_dir(&releases)?;
        Ok(final_dir)
    })();
    if result.is_err() {
        let _ = remove_tree(&staging);
    }
    result
}
fn extract_webmail(file: fs::File, dest: &Path, a: &Artifact) -> Result<()> {
    ensure!(
        a.media_type == "application/vnd.setjoin.webmail.tar",
        "unsupported webmail media type"
    );
    fs::create_dir_all(dest)?;
    let mut archive = tar::Archive::new(file);
    let mut expanded = 0u64;
    for (i, entry) in archive.entries()?.enumerate() {
        ensure!(i < 100_000, "too many webmail entries");
        let mut entry = entry?;
        expanded = expanded
            .checked_add(entry.size())
            .ok_or_else(|| anyhow::anyhow!("archive size overflow"))?;
        ensure!(expanded <= 2 << 30, "archive expansion limit");
        let mut clean = PathBuf::new();
        for component in entry.path()?.components() {
            match component {
                Component::Normal(v) => clean.push(v),
                Component::CurDir => (),
                Component::ParentDir => ensure!(clean.pop(), "archive traversal"),
                _ => bail!("absolute archive path"),
            }
        }
        ensure!(!clean.as_os_str().is_empty(), "empty archive path");
        let path = dest.join(clean);
        let kind = entry.header().entry_type();
        if kind.is_dir() {
            fs::create_dir_all(path)?;
        } else if kind.is_file() {
            ensure!(
                entry.header().mode()? & 0o7000 == 0,
                "privileged archive mode"
            );
            if let Some(p) = path.parent() {
                fs::create_dir_all(p)?;
            }
            let mut out = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)?;
            std::io::copy(&mut entry, &mut out)?;
            out.sync_all()?;
        } else {
            bail!("archive links and special nodes are forbidden");
        }
    }
    ensure!(dest.join("index.html").exists(), "webmail lacks index.html");
    Ok(())
}
pub(crate) fn reject_obsolete(dir: &Path) -> Result<()> {
    for name in [
        "setjoin-server",
        "setjoin-auth",
        "setjoin-gateway",
        "mailserverd",
        "authserverd",
    ] {
        ensure!(
            !entry_exists(&dir.join(name))?,
            "obsolete executable {name} in release"
        );
    }
    Ok(())
}

pub(crate) fn require_unified(dir: &Path) -> Result<()> {
    reject_obsolete(dir)?;
    for name in ["setjoind", "mailctl"] {
        let metadata = open(&dir.join(name), false)?.metadata()?;
        ensure!(
            metadata.mode() & 0o111 != 0 && metadata.len() != 0,
            "missing executable {name}"
        );
    }
    ensure!(
        open(&dir.join("webmail/index.html"), false)?
            .metadata()?
            .len()
            != 0,
        "empty webmail entry point"
    );
    Ok(())
}

pub fn verify_installed(dir: &Path, id: &str, digest_value: &str) -> Result<()> {
    existing_dir(dir)?;
    ensure!(
        String::from_utf8(read(&dir.join("manifest.digest"), 1024, false)?)?.trim() == digest_value,
        "installed digest differs"
    );
    let m = Manifest::parse(&read(&dir.join("manifest.json"), 1 << 20, false)?)?;
    ensure!(
        m.release_id == id && sha256(&m.canonical()?) == digest_value,
        "installed manifest identity differs"
    );
    require_unified(dir)?;
    open(&dir.join("share/docs/UPGRADE_RECOVERY.md"), false)?;
    let e: serde_json::Value =
        serde_json::from_slice(&read(&dir.join("installed.evidence.json"), 1 << 20, false)?)?;
    ensure!(
        e["schema_version"] == 1
            && e["release_id"] == id
            && e["manifest_sha256"] == digest_value
            && e["content_sha256"] == tree_digest(dir, "installed.evidence.json")?,
        "installed content evidence differs"
    );
    Ok(())
}
pub fn active(root: &Path, name: &str) -> Result<String> {
    let target = fs::read_link(root.join(name))?;
    let id = target.file_name().and_then(|v| v.to_str()).unwrap_or("");
    ensure!(
        target.parent() == Some(Path::new("releases")) && identifier(id),
        "unsafe release symlink"
    );
    ensure!(
        fs::symlink_metadata(root.join(&target))?.is_dir(),
        "release target unavailable"
    );
    Ok(id.into())
}
fn switch(root: &Path, name: &str, id: &str) -> Result<()> {
    ensure!(identifier(id), "invalid release id");
    let temp = root.join(format!(".{name}.new"));
    if temp.symlink_metadata().is_ok() {
        fs::remove_file(&temp)?;
    }
    std::os::unix::fs::symlink(format!("releases/{id}"), &temp)?;
    fs::rename(temp, root.join(name))?;
    sync_dir(root)
}
pub fn validate_managed(root: &Path, id: &str) -> Result<()> {
    validate_cohort(root, id)
}
pub fn validate_adopted(root: &Path, id: &str) -> Result<()> {
    validate_cohort(root, id)
}
fn validate_cohort(root: &Path, id: &str) -> Result<()> {
    let dir = root.join("releases").join(id);
    existing_dir(&dir)?;
    let adopted = entry_exists(&dir.join("adoption.json"))?;
    let managed = entry_exists(&dir.join("manifest.json"))?;
    // #507: a stray adoption.json must never divert a managed release onto the
    // weaker self-hashed path.
    #[cfg(not(feature = "oracle-mutants"))]
    ensure!(
        !(adopted && managed),
        "release carries both adoption.json and manifest.json"
    );
    if adopted && !(managed && cfg!(not(feature = "oracle-mutants"))) {
        let e: serde_json::Value =
            serde_json::from_slice(&read(&dir.join("adoption.json"), 1 << 20, false)?)?;
        ensure!(
            e["schema_version"] == 1
                && e["release_id"] == id
                && e["database_schema"].as_i64().unwrap_or(0) > 0
                && e["config_sha256"].as_str().is_some_and(digest),
            "invalid adoption evidence"
        );
        let map = e["artifacts"]
            .as_object()
            .ok_or_else(|| anyhow::anyhow!("missing adoption artifacts"))?;
        ensure!(
            map.len() == 3
                && ["setjoind", "mailctl", "webmail"]
                    .iter()
                    .all(|name| map.contains_key(*name)),
            "invalid adoption inventory"
        );
        ensure!(
            fs::read_dir(&dir)?.count() == map.len() + 1,
            "adoption inventory differs"
        );
        require_unified(&dir)?;
        for (name, hash) in map {
            let actual = if name == "webmail" {
                tree_digest(&dir.join(name), "")?
            } else {
                setjoin_release_format::hash_artifact(open(&dir.join(name), false)?)?.1
            };
            ensure!(hash == &actual, "adoption content differs");
        }
        return Ok(());
    }
    let m = Manifest::parse(&read(&dir.join("manifest.json"), 1 << 20, false)?)?;
    verify_installed(&dir, id, &sha256(&m.canonical()?))
}
/// Adoption authenticity (#507): the stored manifest must carry a valid signature
/// quorum from the operator's release trust roots (freshness is not re-judged: the
/// clock is the manifest's own published_at), and every installed core file must
/// match its signed artifact size and SHA-256. Local `manifest.digest` and
/// `installed.evidence.json` are only self-consistency and prove nothing alone.
#[cfg_attr(feature = "oracle-mutants", allow(dead_code))]
pub fn verify_authentic(dir: &Path, id: &str, roots: &Path) -> Result<()> {
    use setjoin_release_format::{Purpose, TrustStore, VerifyOptions, MIN_VERIFICATION_THRESHOLD};
    let raw = read(&dir.join("manifest.json"), 1 << 20, false)?;
    let roots_raw = read(roots, 1 << 20, false).with_context(|| {
        format!(
            "release trust roots {} are required to adopt a managed release; install the vendor release-roots.json (root-owned) or pass --trust-roots",
            roots.display()
        )
    })?;
    let store = TrustStore::parse_roots(&roots_raw, Purpose::Release, false)?;
    let unsigned = Manifest::parse(&raw)?;
    let options = VerifyOptions {
        now: unsigned.published_at.parse()?,
        minimum_threshold: MIN_VERIFICATION_THRESHOLD,
        ..Default::default()
    };
    let verified = store.verify_manifest(&raw, &options)?;
    ensure!(
        verified.manifest.release_id == id,
        "signed release identity differs"
    );
    let arch = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        "loongarch64" => "loong64",
        v => v,
    };
    let mut checked = 0;
    for a in verified
        .manifest
        .artifacts
        .iter()
        .flatten()
        .filter(|a| a.platform == std::env::consts::OS && a.architecture == arch)
        .filter(|a| a.target != "core_webmail")
    {
        let mut file = open(&dir.join(target(a)?), false)?;
        verify_artifact(&mut file, a)
            .with_context(|| format!("installed {} differs from the signed manifest", a.id))?;
        checked += 1;
    }
    ensure!(
        checked > 0,
        "signed manifest lists no installable artifact for this host"
    );
    Ok(())
}
pub fn activate(root: &Path, id: &str) -> Result<()> {
    validate_managed(root, id)?;
    let current = active(root, "current")?;
    if current == id {
        return Ok(());
    }
    validate_managed(root, &current)?;
    switch(root, "previous", &current)?;
    switch(root, "current", id)
}
pub fn previous(root: &Path, failed: &str) -> Result<()> {
    validate_managed(root, failed)?;
    let current = active(root, "current")?;
    let old = active(root, "previous")?;
    if current != failed {
        if old == failed {
            return Ok(());
        }
        ensure!(old == current, "rollback layout differs");
        return switch(root, "previous", failed);
    }
    ensure!(old != failed, "previous equals failed release");
    validate_managed(root, &old)?;
    switch(root, "current", &old)?;
    switch(root, "previous", failed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn write_file(path: &Path, data: &[u8], mode: u32) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
            fs::set_permissions(p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        fs::write(path, data).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn staged_release_rejects_obsolete_targets_before_installation() {
        let mut artifact = Artifact {
            id: "setjoind".into(),
            class: "setjoind".into(),
            platform: "linux".into(),
            architecture: "amd64".into(),
            size: 3,
            sha256: "a".repeat(64),
            media_type: "application/octet-stream".into(),
            cohort: "core".into(),
            target: "core_setjoind".into(),
            compatible_with_core: String::new(),
            organization_repack: false,
        };
        assert_eq!(target(&artifact).unwrap(), PathBuf::from("setjoind"));
        for retired in [
            "core_setjoin_auth",
            "core_setjoin_server",
            "core_setjoin_gateway",
            "core_mailserverd",
            "core_authserverd",
        ] {
            artifact.target = retired.into();
            assert!(target(&artifact).is_err());
        }
    }

    #[test]
    fn verify_tree_for_upgrade_enforces_not_after_and_anti_replay_while_rollback_stays_allowed() {
        let tmp = tempfile::tempdir().unwrap();
        fs::set_permissions(tmp.path(), fs::Permissions::from_mode(0o755)).unwrap();
        let store = tmp.path().join("store");
        let root = tmp.path().join("install");
        fs::create_dir_all(&store).unwrap();
        fs::set_permissions(&store, fs::Permissions::from_mode(0o755)).unwrap();

        let doc: serde_json::Value = serde_json::from_str(include_str!(
            "../../../crates/release-format/tests/fixtures/updater-manifests.json"
        ))
        .unwrap();
        let base_mv = &doc["samples"][0]["manifest"];

        let now = Timestamp::now();
        let fmt_ts = |t: Timestamp| {
            t.to_zoned(TimeZone::UTC)
                .strftime("%Y-%m-%dT%H:%M:%SZ")
                .to_string()
        };

        // Install a managed current release v2.2.0 and an older previous release v2.1.0.
        let write_managed = |id: &str, ver: &str, pub_at: Timestamp, not_after: Timestamp| {
            let dir = root.join("releases").join(id);
            write_file(&dir.join("setjoind"), b"setjoind", 0o500);
            write_file(&dir.join("mailctl"), b"mailctl", 0o500);
            write_file(&dir.join("webmail/index.html"), b"webmail", 0o400);
            write_file(&dir.join("share/docs/UPGRADE_RECOVERY.md"), b"guide", 0o400);
            let mut mv = base_mv.clone();
            mv["release_id"] = id.into();
            mv["version"] = ver.into();
            mv["published_at"] = fmt_ts(pub_at).into();
            mv["expires_at"] = fmt_ts(now + SignedDuration::from_hours(30 * 24)).into();
            mv["not_after"] = fmt_ts(not_after).into();
            let raw = serde_json::to_vec(&mv).unwrap();
            let parsed = Manifest::parse(&raw).unwrap();
            let dig = sha256(&parsed.canonical().unwrap());
            write_file(&dir.join("manifest.json"), &raw, 0o444);
            write_file(
                &dir.join("manifest.digest"),
                format!("{dig}\n").as_bytes(),
                0o400,
            );
            let evidence = json!({
                "schema_version": 1,
                "release_id": id,
                "manifest_sha256": dig,
                "content_sha256": tree_digest(&dir, "installed.evidence.json").unwrap(),
            });
            write_file(
                &dir.join("installed.evidence.json"),
                &serde_json::to_vec(&evidence).unwrap(),
                0o400,
            );
            (raw, dig)
        };

        write_managed(
            "rel-2.1.0",
            "2.1.0",
            now - SignedDuration::from_hours(5 * 24),
            now - SignedDuration::from_hours(24), // even expired previous cohort stays rollback-able!
        );
        write_managed(
            "rel-2.2.0",
            "2.2.0",
            now - SignedDuration::from_hours(2 * 24),
            now + SignedDuration::from_hours(10 * 24),
        );
        std::os::unix::fs::symlink("releases/rel-2.2.0", root.join("current")).unwrap();
        std::os::unix::fs::symlink("releases/rel-2.1.0", root.join("previous")).unwrap();

        let stage_store_manifest =
            |id: &str, ver: &str, pub_at: Timestamp, not_after: Timestamp| {
                let mut mv = base_mv.clone();
                mv["release_id"] = id.into();
                mv["version"] = ver.into();
                mv["published_at"] = fmt_ts(pub_at).into();
                mv["expires_at"] = fmt_ts(now + SignedDuration::from_hours(30 * 24)).into();
                mv["not_after"] = fmt_ts(not_after).into();
                let raw = serde_json::to_vec(&mv).unwrap();
                let parsed = Manifest::parse(&raw).unwrap();
                let dig = sha256(&parsed.canonical().unwrap());
                let rel_dir = store.join(id);
                fs::create_dir_all(&rel_dir).unwrap();
                fs::set_permissions(&rel_dir, fs::Permissions::from_mode(0o755)).unwrap();
                write_file(&rel_dir.join("manifest.json"), &raw, 0o444);
                dig
            };

        // 1. Expired not_after (even while expires_at is in the future) is refused.
        let exp_dig = stage_store_manifest(
            "rel-expired",
            "2.3.0",
            now - SignedDuration::from_hours(3 * 24),
            now - SignedDuration::from_secs(10),
        );
        let err = verify_tree_for_upgrade(&store, &root, "rel-expired", &exp_dig)
            .unwrap_err()
            .to_string();
        assert!(err.contains("not_after"), "{err}");

        // 2. Older version than installed current (2.1.5 < 2.2.0) is refused.
        let old_ver_dig = stage_store_manifest(
            "rel-old-ver",
            "2.1.5",
            now - SignedDuration::from_hours(1),
            now + SignedDuration::from_hours(5 * 24),
        );
        let err = verify_tree_for_upgrade(&store, &root, "rel-old-ver", &old_ver_dig)
            .unwrap_err()
            .to_string();
        assert!(err.contains("older than installed version"), "{err}");

        // 3. Same version with older published_at than installed current is refused.
        let old_pub_dig = stage_store_manifest(
            "rel-old-pub",
            "2.2.0",
            now - SignedDuration::from_hours(4 * 24),
            now + SignedDuration::from_hours(5 * 24),
        );
        let err = verify_tree_for_upgrade(&store, &root, "rel-old-pub", &old_pub_dig)
            .unwrap_err()
            .to_string();
        assert!(err.contains("older than installed release"), "{err}");

        // 4. Newer version with fresh not_after succeeds.
        let new_dig = stage_store_manifest(
            "rel-2.3.0",
            "2.3.0",
            now - SignedDuration::from_hours(1),
            now + SignedDuration::from_hours(7 * 24),
        );
        verify_tree_for_upgrade(&store, &root, "rel-2.3.0", &new_dig)
            .expect("newer fresh manifest must succeed");

        // 5. Rollback path (`stage::previous`) to older/expired previous cohort remains allowed!
        previous(&root, "rel-2.2.0").expect("rollback to previous release must stay unaffected");
        assert_eq!(active(&root, "current").unwrap(), "rel-2.1.0");
    }
}

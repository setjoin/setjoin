use super::*;
use setjoin_pg::operator::MigrationEvidence;
use setjoin_schema::SchemaState;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Active {
    pub version: String,
    pub schema: i32,
    pub legacy: bool,
    pub registry: String,
    digest: String,
}
impl Package {
    pub fn is_active(&self) -> Result<bool> {
        let active = self.active()?;
        Ok(!active.legacy && active.digest == self.digest)
    }
    pub fn active(&self) -> Result<Active> {
        let path = active_path()?.ok_or("missing installed source generation")?;
        self.active_at(&path, true)
    }

    fn active_at(&self, path: &Path, require_root: bool) -> Result<Active> {
        if files::exists(&path.join("release.json"))? {
            let old = Package::read(path.to_owned(), false)?;
            if version(old.version())? > version(self.version())?
                || (old.version() == self.version() && old.digest != self.digest)
            {
                return Err("candidate conflicts with installed version".into());
            }
            return Ok(Active {
                version: old.release.version,
                schema: old.release.schema_version,
                legacy: false,
                registry: old.release.registry_sha256,
                digest: old.digest,
            });
        }
        let hash = files::legacy_hash_mode(path, require_root)?;
        let old = self
            .release
            .legacy_sources
            .iter()
            .find(|s| s.tree_sha256 == hash)
            .ok_or("unqualified legacy installation")?;
        Ok(Active {
            version: old.source_release_id.clone(),
            schema: old.schema_version,
            legacy: true,
            registry: self.release.registry_sha256.clone(),
            digest: hash,
        })
    }
}

/// Use the predecessor API only when the active tree is neither a signed
/// package (`release.json`) nor a V336+ source bootstrap (`bootstrap.json`).
/// Verifies the signed candidate read-only (`Package::read`) so unprivileged
/// backup operators (`legacy-backup` running without writable `/var/lib/setjoin`)
/// do not attempt package admission writes.
fn legacy_source_in(
    path: &Path,
    require_root: bool,
    verify_candidate: impl FnOnce() -> Result<Package>,
) -> Result<Option<Active>> {
    if files::exists(&path.join("release.json"))? || files::bootstrap_at(path, require_root)? {
        return Ok(None);
    }
    let candidate = verify_candidate()?;
    let source = candidate.active_at(path, require_root)?;
    if !source.legacy {
        return Err("active generation changed".into());
    }
    Ok(Some(source))
}

#[derive(Clone)]
pub(crate) struct SourceAccess<'a> {
    pub active: Option<&'a Path>,
    pub candidate: PathBuf,
    pub state_dir: &'a Path,
    pub receipt_path: &'a Path,
    pub trust: Option<&'a Trust>,
    pub expected_version: &'a str,
    pub current_exe_sha256: Option<&'a str>,
    pub require_root: bool,
}

impl<'a> SourceAccess<'a> {
    pub(super) fn host(active: Option<&'a Path>, candidate: PathBuf) -> Self {
        Self {
            active,
            candidate,
            state_dir: Path::new(files::STATE),
            receipt_path: Path::new(files::RECEIPT),
            trust: None,
            expected_version: BUILD_VERSION,
            current_exe_sha256: None,
            require_root: true,
        }
    }
}

pub(crate) fn legacy_source_with_access(access: &SourceAccess<'_>) -> Result<Option<Active>> {
    let Some(path) = access.active else {
        return Ok(None);
    };
    legacy_source_in(path, access.require_root, || {
        let owned_trust;
        let trust = match access.trust {
            Some(t) => t,
            None => {
                owned_trust = host_trust()?;
                &owned_trust
            }
        };
        Package::read_with(access.candidate.clone(), true, trust, access)
    })
}

pub(crate) fn legacy_source() -> Result<Option<Active>> {
    let Some(path) = active_path()? else {
        return Ok(None);
    };
    let access = SourceAccess::host(Some(&path), directory("")?);
    legacy_source_with_access(&access)
}

#[cfg(test)]
pub(crate) fn test_signed_legacy_candidate(
    base_dir: &Path,
    version_id: &str,
) -> Result<(PathBuf, PathBuf, Trust, String, String)> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::os::unix::fs::PermissionsExt;

    let legacy_dir = base_dir.join("legacy-v335");
    let cand_dir = base_dir.join("candidate-signed");
    std::fs::create_dir_all(&legacy_dir).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&legacy_dir, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let legacy_bin = legacy_dir.join("setjoind");
    std::fs::write(&legacy_bin, b"leg-bin\n").map_err(|e| e.to_string())?;
    std::fs::set_permissions(&legacy_bin, std::fs::Permissions::from_mode(0o755))
        .map_err(|e| e.to_string())?;
    let legacy_tree_hash = files::legacy_hash_mode(&legacy_dir, false)?;

    std::fs::create_dir_all(cand_dir.join("webmail/_app")).map_err(|e| e.to_string())?;
    std::fs::create_dir_all(cand_dir.join("sql/dbschema")).map_err(|e| e.to_string())?;
    for dir in [
        cand_dir.as_path(),
        cand_dir.join("webmail").as_path(),
        cand_dir.join("webmail/_app").as_path(),
        cand_dir.join("sql").as_path(),
        cand_dir.join("sql/dbschema").as_path(),
    ] {
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
    }

    let machine: u16 = match std::env::consts::ARCH {
        "x86_64" => 62,
        "aarch64" => 183,
        "loongarch64" => 258,
        other => return Err(format!("unsupported test arch {other}")),
    };
    let mut elf = vec![0u8; 64];
    elf[..6].copy_from_slice(b"\x7fELF\x02\x01");
    elf[18..20].copy_from_slice(&machine.to_le_bytes());
    let ver_json = format!(r#"{{"version":"{version_id}"}}"#).into_bytes();
    let idx_html = b"<!doctype html><html>setjoin</html>".to_vec();
    let rep_json = serde_json::to_vec(&json!({
        "schemaVersion": 1,
        "buildId": version_id,
        "parameters": {"gzip": {"level": 9, "mtime": 0}, "brotli": {"quality": 5}},
        "assets": [
            {
                "path": "/_app/version.json",
                "identityBytes": ver_json.len(),
                "identitySha256": digest(&ver_json),
                "representations": {}
            },
            {
                "path": "/index.html",
                "identityBytes": idx_html.len(),
                "identitySha256": digest(&idx_html),
                "representations": {}
            }
        ]
    }))
    .map_err(|e| e.to_string())?;

    let cli_sha = digest(&elf);
    let mut pkg_files: Vec<(String, Vec<u8>, u32)> = vec![
        ("mailctl".into(), elf.clone(), 0o755),
        ("setjoind".into(), elf, 0o755),
        ("webmail/_app/version.json".into(), ver_json, 0o644),
        ("webmail/index.html".into(), idx_html, 0o644),
        (
            "webmail/static-representations.v1.json".into(),
            rep_json,
            0o644,
        ),
    ];
    let head = MIGRATIONS.last().ok_or("empty migrations")?.0;
    let mut mig_records = Vec::new();
    for &(ver, file, sql) in MIGRATIONS.iter().filter(|m| m.0 > 335 && m.0 <= head) {
        let sha = digest(sql.as_bytes());
        mig_records.push(json!({
            "version": ver,
            "file": file,
            "sha256": sha,
            "impact": "additive"
        }));
        pkg_files.push((
            format!("sql/dbschema/{file}"),
            sql.as_bytes().to_vec(),
            0o644,
        ));
    }

    let mut file_records = Vec::new();
    for (rel, body, mode) in &pkg_files {
        let p = cand_dir.join(rel);
        std::fs::write(&p, body).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(*mode))
            .map_err(|e| e.to_string())?;
        file_records.push(json!({
            "path": rel,
            "size": body.len(),
            "sha256": digest(body),
            "mode": format!("{mode:04o}"),
        }));
    }

    let release_doc = json!({
        "format": "setjoin.package.v1",
        "version": version_id,
        "sourceCommit": "a".repeat(40),
        "channels": ["community"],
        "os": "linux",
        "arch": match std::env::consts::ARCH {
            "x86_64" => "amd64",
            "aarch64" => "arm64",
            "loongarch64" => "loong64",
            other => other,
        },
        "publishedAt": "2020-01-01T00:00:00Z",
        "expiresAt": "2099-01-01T00:00:00Z",
        "minimumFreeBytes": 0,
        "schemaFloor": 335,
        "schemaVersion": head,
        "registrySha256": COMPILED_REGISTRY_DIGEST,
        "migrations": mig_records,
        "majorBoundaries": [],
        "webmailBuildId": version_id,
        "files": file_records,
        "legacySources": [{
            "sourceReleaseId": "2027.7.0",
            "schemaVersion": 335,
            "treeSha256": legacy_tree_hash,
        }],
    });
    let rel_bytes = serde_json::to_vec(&release_doc).map_err(|e| e.to_string())?;
    let mut keys_json = Vec::new();
    let mut sigs_json = Vec::new();
    for i in [1u8, 2u8] {
        let kp = Ed25519KeyPair::from_seed_unchecked(&[i; 32]).map_err(|e| e.to_string())?;
        keys_json.push(json!({
            "id": i.to_string(),
            "algorithm": "ed25519",
            "public_key": STANDARD_NO_PAD.encode(kp.public_key().as_ref()),
            "test_only": true,
        }));
        sigs_json.push(json!({
            "keyId": i.to_string(),
            "signature": STANDARD_NO_PAD.encode(kp.sign(&rel_bytes).as_ref()),
        }));
    }
    let trust_raw = serde_json::to_vec(&json!({
        "schema_version": 1,
        "purpose": "release",
        "keys": keys_json,
    }))
    .map_err(|e| e.to_string())?;
    let trust = roots(&trust_raw, true)?;
    let sig_bytes = serde_json::to_vec(&sigs_json).map_err(|e| e.to_string())?;
    for (name, bytes) in [("release.json", rel_bytes), ("release.json.sig", sig_bytes)] {
        let p = cand_dir.join(name);
        std::fs::write(&p, bytes).map_err(|e| e.to_string())?;
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644))
            .map_err(|e| e.to_string())?;
    }
    Ok((legacy_dir, cand_dir, trust, legacy_tree_hash, cli_sha))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PackagePlan {
    pub current: i32,
    pub expected: i32,
    pub pending: Vec<&'static str>,
    pub versions: Vec<i32>,
    pub crossed_migrations: Vec<i32>,
    pub crossed_releases: Vec<String>,
    pub adoption_versions: Vec<i32>,
    pub adoption: bool,
    pub committed: bool,
}
impl PackagePlan {
    pub fn requires_recovery(&self) -> bool {
        !self.crossed_migrations.is_empty() || !self.crossed_releases.is_empty() || self.adoption
    }
    // LockedSchema::ledger supplies a complete compare_ledger-checked prefix.
    pub fn derive(
        active: &Active,
        p: &Package,
        ledger: SchemaState,
        evidence: &[MigrationEvidence],
    ) -> Result<Self> {
        Self::derive_with(active, p, ledger, evidence, files::historical_release)
    }

    fn derive_with(
        active: &Active,
        p: &Package,
        ledger: SchemaState,
        evidence: &[MigrationEvidence],
        mut load_release: impl FnMut(&str) -> Result<Release>,
    ) -> Result<Self> {
        let r = &p.release;
        // Candidate/build identity was checked at admission. Re-zip the
        // signed classifications against the catalog at the locked ledger.
        r.validate(false)?;
        if r.registry_sha256 != COMPILED_REGISTRY_DIGEST
            || ledger.expected != r.schema_version
            || active.schema < r.schema_floor
            || ledger.current < active.schema
            || ledger.current > ledger.expected
            || !MIGRATIONS.iter().any(|m| m.0 == active.schema)
        {
            return Err("unsupported installed schema".into());
        }
        let installed = MIGRATIONS
            .iter()
            .take_while(|m| m.0 <= ledger.current)
            .map(|m| m.0)
            .collect::<Vec<_>>();
        if setjoin_schema::compare_ledger(&installed).map_err(|e| e.to_string())? != ledger {
            return Err("invalid ledger prefix".into());
        }
        let mut seen = BTreeSet::new();
        let mut history = BTreeMap::new();
        for e in evidence {
            let &(n, name, raw) = MIGRATIONS
                .iter()
                .find(|m| m.0 == e.schema_version)
                .ok_or("unknown migration evidence")?;
            if n > ledger.current
                || !seen.insert(n)
                || digest(raw.as_bytes()) != e.migration_sha256
                || !hex(&e.manifest_digest, 64)
                || e.migration_id.is_empty()
                || e.release_id.is_empty()
            {
                return Err(format!("invalid migration evidence for {name}"));
            }
            if n > active.schema
                && (e.release_id != r.version
                    || e.manifest_digest != p.digest
                    || e.migration_id != name)
            {
                return Err("cannot resume a different package".into());
            }
            // Pre-cutover IDs retain their original spelling. From V336
            // onward, each committed file belongs to its own signed release.
            if n >= 336 && n <= active.schema {
                if active.legacy {
                    if e.release_id != r.version
                        || e.manifest_digest != p.digest
                        || e.migration_id != name
                    {
                        return Err("cannot resume a different package".into());
                    }
                    if !release_carries_migration(r, n, name, &e.migration_sha256) {
                        return Err("migration does not belong to the recorded release".into());
                    }
                } else {
                    let prior = match history.entry(&e.manifest_digest) {
                        std::collections::btree_map::Entry::Vacant(slot) => {
                            slot.insert(load_release(&e.manifest_digest)?)
                        }
                        std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
                    };
                    check_prior_migration(prior, active, e, n, name)?;
                }
            }
            if !active.legacy
                && e.release_id == active.version
                && e.manifest_digest != active.digest
            {
                return Err("conflicting active migration provenance".into());
            }
        }
        let adoption_versions = if active.legacy && active.schema >= 336 {
            MIGRATIONS
                .iter()
                .filter(|m| m.0 >= 336 && m.0 <= active.schema && !seen.contains(&m.0))
                .map(|m| m.0)
                .collect()
        } else {
            Vec::new()
        };
        for &v in &adoption_versions {
            let &(_, name, raw) = MIGRATIONS
                .iter()
                .find(|m| m.0 == v)
                .ok_or("unknown adoption migration")?;
            if !release_carries_migration(r, v, name, &digest(raw.as_bytes())) {
                return Err(format!(
                    "candidate release missing adoption migration {name}"
                ));
            }
        }
        let resumed = ledger.current > active.schema;
        let adoption_committed = active.legacy
            && active.schema >= 336
            && adoption_versions.is_empty()
            && MIGRATIONS
                .iter()
                .any(|m| m.0 >= 336 && m.0 <= active.schema);
        let missing_suffix = resumed
            && MIGRATIONS
                .iter()
                .any(|m| m.0 > active.schema && m.0 <= ledger.current && !seen.contains(&m.0));
        let missing_packaged_provenance = !active.legacy
            && ledger.current >= 336
            && MIGRATIONS
                .iter()
                .any(|m| m.0 >= 336 && m.0 <= ledger.current && !seen.contains(&m.0));
        if missing_suffix || missing_packaged_provenance {
            return Err("incomplete committed migration evidence".into());
        }
        let versions = MIGRATIONS[installed.len()..].iter().map(|m| m.0).collect();
        let committed = (resumed || adoption_committed) && ledger.current == ledger.expected;
        let adoption = active.legacy && !committed;
        let (mut crossed_migrations, mut crossed_releases) = crossings(active, r)?;
        if (resumed || adoption_committed)
            && (!crossed_migrations.is_empty() || !crossed_releases.is_empty() || active.legacy)
        {
            if !committed {
                return Err("partial maintenance commit requires operator recovery".into());
            }
            // All protected SQL and exact package evidence committed together.
            // A provisioning retry must neither rerun SQL nor gate on a new
            // proof from an old server that cannot serve the new schema.
            crossed_migrations.clear();
            crossed_releases.clear();
        }
        Ok(Self {
            current: ledger.current,
            expected: ledger.expected,
            pending: ledger.pending,
            versions,
            crossed_migrations,
            crossed_releases,
            adoption_versions,
            adoption,
            committed,
        })
    }
}
fn release_carries_migration(r: &Release, n: i32, name: &str, sha256: &str) -> bool {
    let expected_path = format!("sql/dbschema/{name}");
    if n <= r.schema_floor {
        n <= r.schema_version
            && r.files
                .iter()
                .any(|f| f.path == expected_path && f.sha256 == sha256)
    } else {
        r.migrations
            .iter()
            .any(|m| m.version == n && m.file == name && m.sha256 == sha256)
    }
}
fn check_prior_migration(
    prior: &Release,
    active: &Active,
    e: &MigrationEvidence,
    n: i32,
    name: &str,
) -> Result<()> {
    let provenance_matches = release_carries_migration(prior, n, name, &e.migration_sha256);
    if prior.version != e.release_id
        || version(&prior.version)? > version(&active.version)?
        || e.migration_id != name
        || !provenance_matches
    {
        return Err("migration does not belong to the recorded release".into());
    }
    Ok(())
}

fn crossings(active: &Active, r: &Release) -> Result<(Vec<i32>, Vec<String>)> {
    let mut steps = Vec::new();
    for m in &r.migrations {
        if m.version > active.schema
            && (m.impact != Impact::Additive || (active.legacy && m.version == 336))
        {
            steps.push(m.version)
        }
    }
    let mut releases = Vec::new();
    let target = version(&r.version)?;
    for b in &r.major_boundaries {
        let boundary = version(b)?;
        if (active.legacy || version(&active.version)? < boundary) && boundary <= target {
            releases.push(b.clone())
        }
    }
    if active.legacy && active.schema < 336 && !steps.contains(&336) {
        return Err("legacy cutover requires V336".into());
    }
    Ok((steps, releases))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Active, Release) {
        let source = Active {
            version: "2027.8.1".into(),
            schema: 333,
            registry: String::new(),
            legacy: false,
            digest: String::new(),
        };
        let mut r:Release=strict(json!({"format":"setjoin.package.v1","os":"linux","arch":arch().unwrap(),"version":"2027.10.1","channels":["community"],"sourceCommit":"a".repeat(40),
            "publishedAt":"2027-01-01T00:00:00Z","expiresAt":"2027-01-02T00:00:00Z","schemaFloor":332,"schemaVersion":MIGRATIONS.last().unwrap().0,"minimumFreeBytes":0,"registrySha256":COMPILED_REGISTRY_DIGEST,
            "migrations":[],"majorBoundaries":["2027.8.1","2027.9.0","2027.10.1"],"webmailBuildId":"a","files":[],"legacySources":[]}).to_string().as_bytes()).unwrap();
        r.migrations = MIGRATIONS
            .iter()
            .filter(|m| m.0 > 332)
            .map(|&(version, name, sql)| Migration {
                version,
                file: name.into(),
                sha256: digest(sql.as_bytes()),
                impact: if version == 334 {
                    Impact::Destructive
                } else {
                    Impact::Additive
                },
            })
            .collect();
        (source, r)
    }
    #[test]
    fn every_migration_and_skipped_boundary_counts() {
        let (source, mut r) = fixture();
        r.validate(false).unwrap();
        let (numbers, versions) = crossings(&source, &r).unwrap();
        assert_eq!(numbers, [334]);
        assert_eq!(versions, ["2027.9.0", "2027.10.1"]);
        let same = Active {
            schema: r.schema_version,
            ..source
        };
        assert_eq!(crossings(&same, &r).unwrap(), (vec![], versions));
        r.migrations.swap(0, 1);
        assert!(r.validate(false).is_err());
        r.migrations.swap(0, 1);
        r.migrations[0].sha256 = "b".repeat(64);
        assert!(r.validate(false).is_err());
        r.migrations.remove(0);
        assert!(r.validate(false).is_err());
    }

    #[test]
    fn legacy_cutover_is_always_destructive() {
        let (mut source, mut release) = fixture();
        source.legacy = true;
        source.version = "legacy".into();
        source.schema = 335;
        release.major_boundaries.clear();
        release.migrations.retain(|m| m.version < 336);
        assert!(crossings(&source, &release).is_err());
        release.migrations.push(Migration {
            version: 336,
            file: "V336__retire_transactional_updater.sql".into(),
            sha256: "a".repeat(64),
            impact: Impact::Additive,
        });
        assert_eq!(crossings(&source, &release).unwrap(), (vec![336], vec![]));
    }

    #[test]
    fn resume_only_an_exact_signed_suffix() {
        let (source, mut release) = fixture();
        release.major_boundaries.clear();
        let mut package = Package {
            release,
            root: PathBuf::new(),
            digest: "c".repeat(64),
            advisory: None,
        };
        let suffix = MIGRATIONS
            .iter()
            .filter(|m| m.0 > source.schema)
            .map(|&(schema_version, name, raw)| MigrationEvidence {
                schema_version,
                release_id: package.version().into(),
                manifest_digest: package.digest.clone(),
                migration_id: name.into(),
                migration_sha256: digest(raw.as_bytes()),
            })
            .collect::<Vec<_>>();
        let plan = |p: &Package, head, rows: &[MigrationEvidence]| {
            let ledger = MIGRATIONS
                .iter()
                .filter(|m| m.0 <= head)
                .map(|m| m.0)
                .collect::<Vec<_>>();
            PackagePlan::derive(
                &source,
                p,
                setjoin_schema::compare_ledger(&ledger).unwrap(),
                rows,
            )
        };
        let last = package.release.schema_version;
        assert!(plan(&package, source.schema, &[])
            .unwrap()
            .requires_recovery());
        assert!(plan(&package, 334, &suffix[..1]).is_err());
        assert!(plan(&package, last, &[]).is_err());
        let provision = plan(&package, last, &suffix).unwrap();
        assert!(
            provision.committed && provision.pending.is_empty() && !provision.requires_recovery()
        );
        for step in &mut package.release.migrations {
            step.impact = Impact::Additive
        }
        assert_eq!(plan(&package, 334, &suffix[..1]).unwrap().versions[0], 335);
        package.digest = "d".repeat(64);
        assert!(plan(&package, 334, &suffix[..1]).is_err());
    }

    #[test]
    fn bootstrap_floor_336_evidence_validates_files_and_rejects_tampering() {
        let head = MIGRATIONS.last().unwrap().0;
        let &(_, v336_name, v336_sql) = MIGRATIONS.iter().find(|m| m.0 == 336).unwrap();
        let mut prior = fixture().1;
        prior.version = "2027.1.0".into();
        prior.schema_floor = 336;
        prior.schema_version = head;
        prior.major_boundaries.clear();
        prior.migrations = MIGRATIONS
            .iter()
            .filter(|m| m.0 > 336 && m.0 <= head)
            .map(|&(version, name, sql)| Migration {
                version,
                file: name.into(),
                sha256: digest(sql.as_bytes()),
                impact: Impact::Additive,
            })
            .collect();
        prior.files = MIGRATIONS
            .iter()
            .filter(|m| m.0 >= 336 && m.0 <= head)
            .map(|&(_, name, sql)| FileRecord {
                path: format!("sql/dbschema/{name}"),
                size: sql.len() as u64,
                sha256: digest(sql.as_bytes()),
                mode: "0644".into(),
            })
            .collect();
        let prior_digest = "e".repeat(64);
        let active = Active {
            version: "2027.1.0".into(),
            schema: head,
            registry: COMPILED_REGISTRY_DIGEST.into(),
            legacy: false,
            digest: prior_digest.clone(),
        };
        let evidence = MIGRATIONS
            .iter()
            .filter(|m| m.0 >= 336 && m.0 <= head)
            .map(|&(version, name, sql)| MigrationEvidence {
                schema_version: version,
                release_id: "2027.1.0".into(),
                manifest_digest: prior_digest.clone(),
                migration_id: name.into(),
                migration_sha256: digest(sql.as_bytes()),
            })
            .collect::<Vec<_>>();

        // Case 1: same-schema upgrade from floor-336 / head release.
        let mut same_schema = prior.clone();
        same_schema.version = "2027.2.0".into();
        same_schema.validate(false).unwrap();
        let pkg_same = Package {
            root: PathBuf::new(),
            release: same_schema,
            digest: "f".repeat(64),
            advisory: None,
        };
        let make_ledger_head = || {
            setjoin_schema::compare_ledger(
                &MIGRATIONS
                    .iter()
                    .filter(|m| m.0 <= head)
                    .map(|m| m.0)
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };
        let plan_same =
            PackagePlan::derive_with(&active, &pkg_same, make_ledger_head(), &evidence, |_| {
                Ok(prior.clone())
            })
            .unwrap();
        assert!(plan_same.versions.is_empty());
        assert!(!plan_same.requires_recovery());

        // Case 2: tampered file digest in prior release inventory or evidence is rejected.
        let mut tampered_prior = prior.clone();
        tampered_prior.files[0].sha256 = "0".repeat(64);
        assert!(PackagePlan::derive_with(
            &active,
            &pkg_same,
            make_ledger_head(),
            &evidence,
            |_| { Ok(tampered_prior.clone()) }
        )
        .is_err());

        let tampered_evidence = evidence
            .iter()
            .enumerate()
            .map(|(i, e)| MigrationEvidence {
                schema_version: e.schema_version,
                release_id: e.release_id.clone(),
                manifest_digest: e.manifest_digest.clone(),
                migration_id: e.migration_id.clone(),
                migration_sha256: if i == 0 {
                    "0".repeat(64)
                } else {
                    e.migration_sha256.clone()
                },
            })
            .collect::<Vec<_>>();
        assert!(PackagePlan::derive_with(
            &active,
            &pkg_same,
            make_ledger_head(),
            &tampered_evidence,
            |_| { Ok(prior.clone()) }
        )
        .is_err());

        // Case 3: n > prior.schema_floor requires matching prior.migrations classification,
        // and a hypothetical V337 step checks its own classification against prior.migrations.
        let mut prior_floor_335 = fixture().1;
        prior_floor_335.version = "2027.1.0".into();
        prior_floor_335.schema_floor = 335;
        prior_floor_335.schema_version = 336;
        prior_floor_335.major_boundaries.clear();
        prior_floor_335.migrations = vec![Migration {
            version: 336,
            file: v336_name.into(),
            sha256: digest(v336_sql.as_bytes()),
            impact: Impact::Additive,
        }];
        check_prior_migration(&prior_floor_335, &active, &evidence[0], 336, v336_name).unwrap();

        let mut missing_classification = prior_floor_335.clone();
        missing_classification.migrations.clear();
        missing_classification.files = prior.files.clone();
        assert!(check_prior_migration(
            &missing_classification,
            &active,
            &evidence[0],
            336,
            v336_name,
        )
        .is_err());

        let v337_sql = "-- V337 synthetic";
        let v337_name = "V337__synthetic_additive.sql";
        let mut prior_337 = prior.clone();
        prior_337.version = "2027.2.0".into();
        prior_337.schema_floor = 336;
        prior_337.schema_version = 337;
        prior_337.migrations = vec![Migration {
            version: 337,
            file: v337_name.into(),
            sha256: digest(v337_sql.as_bytes()),
            impact: Impact::Additive,
        }];
        let active_337 = Active {
            version: "2027.2.0".into(),
            schema: 337,
            registry: COMPILED_REGISTRY_DIGEST.into(),
            legacy: false,
            digest: "2".repeat(64),
        };
        let evidence_337 = MigrationEvidence {
            schema_version: 337,
            release_id: "2027.2.0".into(),
            manifest_digest: "2".repeat(64),
            migration_id: v337_name.into(),
            migration_sha256: digest(v337_sql.as_bytes()),
        };
        check_prior_migration(&prior_337, &active_337, &evidence_337, 337, v337_name).unwrap();
        let tampered_337 = MigrationEvidence {
            schema_version: evidence_337.schema_version,
            release_id: evidence_337.release_id.clone(),
            manifest_digest: evidence_337.manifest_digest.clone(),
            migration_id: evidence_337.migration_id.clone(),
            migration_sha256: "0".repeat(64),
        };
        assert!(
            check_prior_migration(&prior_337, &active_337, &tampered_337, 337, v337_name).is_err()
        );
        let mut unlisted_337 = prior_337.clone();
        unlisted_337.migrations.clear();
        assert!(
            check_prior_migration(&unlisted_337, &active_337, &evidence_337, 337, v337_name)
                .is_err()
        );

        // R2-S1: packaged >= V336 installations must reject missing evidence or missing
        // prior manifests even on same-schema preflight (ledger.current == active.schema).
        assert!(
            PackagePlan::derive_with(&active, &pkg_same, make_ledger_head(), &[], |_| {
                Ok(prior.clone())
            })
            .is_err()
        );
        assert!(PackagePlan::derive_with(
            &active,
            &pkg_same,
            make_ledger_head(),
            &evidence,
            |_| Err("missing historical manifest".into()),
        )
        .is_err());

        let make_ledger_336 = || {
            setjoin_schema::compare_ledger(
                &MIGRATIONS
                    .iter()
                    .filter(|m| m.0 <= 336)
                    .map(|m| m.0)
                    .collect::<Vec<_>>(),
            )
            .unwrap()
        };

        // R3-S1 / R3-P2: Unsigned bootstrap at V336 requires adoption provenance + recovery,
        // resumes cleanly once V336 evidence commits under candidate R1, and rejects conflicts.
        let legacy_336 = Active {
            version: "2027.1.0-bootstrap".into(),
            schema: 336,
            registry: COMPILED_REGISTRY_DIGEST.into(),
            legacy: true,
            digest: "a".repeat(64),
        };
        let adopt_plan =
            PackagePlan::derive_with(&legacy_336, &pkg_same, make_ledger_336(), &[], |_| {
                unreachable!("legacy bootstrap should not load historical manifest")
            })
            .unwrap();
        assert!(adopt_plan.adoption);
        assert_eq!(adopt_plan.adoption_versions, vec![336]);
        assert!(adopt_plan.requires_recovery());
        assert!(!adopt_plan.committed);

        let r1_adopt_ev = MIGRATIONS
            .iter()
            .filter(|m| m.0 >= 336 && m.0 <= head)
            .map(|&(version, name, sql)| MigrationEvidence {
                schema_version: version,
                release_id: pkg_same.version().into(),
                manifest_digest: pkg_same.digest.clone(),
                migration_id: name.into(),
                migration_sha256: digest(sql.as_bytes()),
            })
            .collect::<Vec<_>>();
        let resume_adopt = PackagePlan::derive_with(
            &legacy_336,
            &pkg_same,
            make_ledger_head(),
            &r1_adopt_ev,
            |_| unreachable!("resumed adoption checks evidence against candidate package"),
        )
        .unwrap();
        assert!(resume_adopt.committed);
        assert!(!resume_adopt.adoption);
        assert!(resume_adopt.adoption_versions.is_empty());
        assert!(!resume_adopt.requires_recovery());

        let wrong_adopt_ev = r1_adopt_ev
            .iter()
            .enumerate()
            .map(|(i, e)| MigrationEvidence {
                schema_version: e.schema_version,
                release_id: if i == 0 {
                    "2027.99.0".into()
                } else {
                    e.release_id.clone()
                },
                manifest_digest: e.manifest_digest.clone(),
                migration_id: e.migration_id.clone(),
                migration_sha256: e.migration_sha256.clone(),
            })
            .collect::<Vec<_>>();
        assert!(PackagePlan::derive_with(
            &legacy_336,
            &pkg_same,
            make_ledger_head(),
            &wrong_adopt_ev,
            |_| Ok(prior.clone()),
        )
        .is_err());

        // Subsequent signed same-schema upgrade R1 -> R2 succeeds with R1's committed evidence.
        let active_r1 = Active {
            version: pkg_same.version().into(),
            schema: head,
            registry: COMPILED_REGISTRY_DIGEST.into(),
            legacy: false,
            digest: pkg_same.digest.clone(),
        };
        let mut r2_rel = prior.clone();
        r2_rel.version = "2027.3.0".into();
        r2_rel.validate(false).unwrap();
        let pkg_r2 = Package {
            root: PathBuf::new(),
            release: r2_rel,
            digest: "1".repeat(64),
            advisory: None,
        };
        let r2_plan = PackagePlan::derive_with(
            &active_r1,
            &pkg_r2,
            make_ledger_head(),
            &r1_adopt_ev,
            |_| Ok(pkg_same.release.clone()),
        )
        .unwrap();
        assert!(!r2_plan.adoption);
        assert!(!r2_plan.requires_recovery());
        assert!(r2_plan.versions.is_empty());

        // R2-S2 / R3-S2: signer_id allows ':', while release_identifier (legacySources) rejects ':'.
        assert!(signer_id("release:key-1"));
        assert!(!signer_id("release/key-1"));
        assert!(!signer_id("release key"));
        assert!(!release_identifier("2027.1.0-legacy_1:rc"));
        let mut legacy_rel = prior.clone();
        legacy_rel.version = "2027.2.0".into();
        legacy_rel.legacy_sources = vec![Legacy {
            source_release_id: "2027.1.0-legacy_1.rc".into(),
            schema_version: 336,
            tree_sha256: "a".repeat(64),
        }];
        legacy_rel.validate(false).unwrap();
        legacy_rel.legacy_sources[0].source_release_id = "2027.1.0-legacy_1:rc".into();
        assert!(legacy_rel.validate(false).is_err());

        // R2-P3: V336 bootstrap-* directory with bootstrap.json returns Ok(None) without
        // invoking Package::admit; pre-V336 directory without bootstrap.json triggers admit.
        let base_dir =
            std::env::temp_dir().join(format!("sj-p3-{}", crate::part_b::new_uuid().unwrap()));
        let boot_dir = base_dir.join("bootstrap-abcd");
        let legacy_dir = base_dir.join("source-v335");
        std::fs::create_dir_all(&boot_dir).unwrap();
        std::fs::create_dir_all(&legacy_dir).unwrap();
        std::fs::write(
            boot_dir.join("bootstrap.json"),
            r#"{"format":"setjoin.bootstrap.v1","schemaVersion":336}"#,
        )
        .unwrap();
        let mut admitted = false;
        assert_eq!(
            legacy_source_in(&boot_dir, false, || {
                admitted = true;
                Err("unexpected admit".into())
            })
            .unwrap(),
            None
        );
        assert!(!admitted);
        assert!(legacy_source_in(&legacy_dir, false, || Err("admit invoked".into())).is_err());

        // R2-P1-01 / R3-P2-03 / R4-P2-02: Exercise the exact shared candidate-mode production
        // lookup (`legacy_source_with_access`) with schemaFloor 335 + 2-of-2 Ed25519 signatures +
        // candidate identity/exe/expiry/space checks against an unwritable/missing state dir, and
        // demonstrate that switching to writable admission (`Package::admit_with`) fails.
        use std::os::unix::fs::PermissionsExt;
        let ro_state = base_dir.join("ro-state");
        std::fs::create_dir_all(&ro_state).unwrap();
        std::fs::set_permissions(&ro_state, std::fs::Permissions::from_mode(0o555)).unwrap();
        let (signed_legacy_dir, signed_cand_dir, trust, legacy_tree_hash, cli_sha) =
            test_signed_legacy_candidate(&base_dir.join("signed-case"), "2027.12.4").unwrap();
        let receipt = base_dir.join(".package-pending");
        let access = SourceAccess {
            active: Some(&signed_legacy_dir),
            candidate: signed_cand_dir.clone(),
            state_dir: &ro_state,
            receipt_path: &receipt,
            trust: Some(&trust),
            expected_version: "2027.12.4",
            current_exe_sha256: Some(&cli_sha),
            require_root: false,
        };
        if std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(ro_state.join(".write-probe"))
            .is_err()
        {
            assert!(Package::admit_with(signed_cand_dir.clone(), &trust, &access).is_err());
        } else {
            let _ = std::fs::remove_file(ro_state.join(".write-probe"));
        }
        let absent_state = base_dir.join("absent-state");
        let absent_access = SourceAccess {
            active: Some(&signed_legacy_dir),
            candidate: signed_cand_dir.clone(),
            state_dir: &absent_state,
            receipt_path: &receipt,
            trust: Some(&trust),
            expected_version: "2027.12.4",
            current_exe_sha256: Some(&cli_sha),
            require_root: false,
        };
        assert!(Package::admit_with(signed_cand_dir.clone(), &trust, &absent_access).is_err());

        let found = legacy_source_with_access(&access).unwrap();
        assert_eq!(
            found,
            Some(Active {
                version: "2027.7.0".into(),
                schema: 335,
                legacy: true,
                registry: COMPILED_REGISTRY_DIGEST.into(),
                digest: legacy_tree_hash.clone(),
            })
        );
        assert_eq!(
            legacy_source_with_access(&absent_access).unwrap(),
            Some(Active {
                version: "2027.7.0".into(),
                schema: 335,
                legacy: true,
                registry: COMPILED_REGISTRY_DIGEST.into(),
                digest: legacy_tree_hash,
            })
        );
        // Verify candidate-mode identity & mailctl executable checks enforce failures.
        let wrong_version = SourceAccess {
            expected_version: "2027.12.9",
            ..access.clone()
        };
        assert!(legacy_source_with_access(&wrong_version).is_err());
        let bad_exe = "0".repeat(64);
        let wrong_exe = SourceAccess {
            current_exe_sha256: Some(&bad_exe),
            ..access
        };
        assert!(legacy_source_with_access(&wrong_exe).is_err());
        assert_eq!(std::fs::read_dir(&ro_state).unwrap().count(), 0);
        let _ = std::fs::set_permissions(&ro_state, std::fs::Permissions::from_mode(0o755));
        let _ = std::fs::remove_dir_all(&base_dir);
    }

    fn ledger_through(schema: i32) -> SchemaState {
        let installed = MIGRATIONS
            .iter()
            .filter(|m| m.0 <= schema)
            .map(|m| m.0)
            .collect::<Vec<_>>();
        setjoin_schema::compare_ledger(&installed).unwrap()
    }

    #[test]
    fn preflight_rejects_a_ledger_behind_the_active_release_or_missing_pending_steps() {
        let (source, release) = fixture();
        let package = Package {
            root: PathBuf::new(),
            release,
            digest: "a".repeat(64),
            advisory: None,
        };
        let plan = |ledger| {
            PackagePlan::derive_with(&source, &package, ledger, &[], |_| {
                panic!("no historical release is needed for this ledger")
            })
        };
        let valid = plan(ledger_through(333)).unwrap();
        assert_eq!(valid.current, 333);
        assert_eq!(valid.versions.first(), Some(&334));
        assert!(valid.requires_recovery());
        assert_eq!(
            plan(ledger_through(332)).unwrap_err(),
            "unsupported installed schema"
        );
        let mut incomplete = ledger_through(333);
        incomplete.pending.clear();
        assert_eq!(plan(incomplete).unwrap_err(), "invalid ledger prefix");
    }

    #[test]
    fn adopting_the_schema_floor_requires_the_actual_catalog_file() {
        let (mut source, mut release) = fixture();
        source.schema = 336;
        source.legacy = true;
        release.schema_floor = 336;
        release.migrations.retain(|m| m.version > 336);
        release.major_boundaries.clear();
        let mut package = Package {
            root: PathBuf::new(),
            release,
            digest: "b".repeat(64),
            advisory: None,
        };
        let &(_, name, sql) = MIGRATIONS.iter().find(|m| m.0 == 336).unwrap();
        let record = MigrationEvidence {
            schema_version: 336,
            release_id: package.version().into(),
            manifest_digest: package.digest.clone(),
            migration_id: name.into(),
            migration_sha256: digest(sql.as_bytes()),
        };
        let plan = |pkg: &Package, rows: &[MigrationEvidence]| {
            PackagePlan::derive_with(&source, pkg, ledger_through(336), rows, |_| {
                panic!("bootstrap adoption uses the candidate inventory")
            })
        };
        assert_eq!(
            plan(&package, &[]).unwrap_err(),
            format!("candidate release missing adoption migration {name}")
        );
        assert_eq!(
            plan(&package, &[record]).unwrap_err(),
            "migration does not belong to the recorded release"
        );
        package.release.files.push(FileRecord {
            path: format!("sql/dbschema/{name}"),
            sha256: digest(sql.as_bytes()),
            size: sql.len() as u64,
            mode: "0644".into(),
        });
        let accepted = plan(&package, &[]).unwrap();
        assert_eq!(accepted.adoption_versions, [336]);
        assert!(accepted.requires_recovery());
        assert!(!accepted.versions.contains(&336));
    }
}

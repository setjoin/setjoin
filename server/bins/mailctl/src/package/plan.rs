use super::*;
use setjoin_pg::operator::MigrationEvidence;
use setjoin_schema::SchemaState;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Active {
    pub version: String,
    pub schema: i32,
    pub registry: String,
    digest: String,
}
impl Package {
    pub fn is_active(&self) -> Result<bool> {
        Ok(self.active()?.digest == self.digest)
    }

    pub fn active(&self) -> Result<Active> {
        let path = active_path()?.ok_or("missing installed source generation")?;
        if !files::exists(&path.join("release.json"))? {
            return Err("signed source package required".into());
        }
        let old = Package::read(path, false)?;
        self.active_package(old)
    }

    fn active_package(&self, old: Package) -> Result<Active> {
        if version(old.version())? > version(self.version())?
            || (old.version() == self.version() && old.digest != self.digest)
        {
            return Err("candidate conflicts with installed version".into());
        }
        Ok(Active {
            version: old.release.version,
            schema: old.release.schema_version,
            registry: old.release.registry_sha256,
            digest: old.digest,
        })
    }
}

pub(crate) struct SourceAccess<'a> {
    #[cfg(test)]
    pub candidate: PathBuf,
    pub state_dir: &'a Path,
    pub receipt_path: &'a Path,
    pub expected_version: &'a str,
    pub current_exe_sha256: Option<&'a str>,
    pub require_root: bool,
}

impl SourceAccess<'_> {
    pub(super) fn host() -> Self {
        Self {
            #[cfg(test)]
            candidate: PathBuf::new(),
            state_dir: Path::new(files::STATE),
            receipt_path: Path::new(files::RECEIPT),
            expected_version: BUILD_VERSION,
            current_exe_sha256: None,
            require_root: true,
        }
    }
}

#[cfg(test)]
pub(super) fn test_signed_candidate(
    base_dir: &Path,
    version_id: &str,
) -> Result<(PathBuf, Trust, String)> {
    use ring::signature::{Ed25519KeyPair, KeyPair};
    use std::os::unix::fs::PermissionsExt;

    let cand_dir = base_dir.join("candidate-signed");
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
    for &(ver, file, sql) in MIGRATIONS {
        let sha = digest(sql.as_bytes());
        if ver > 1 {
            mig_records.push(json!({
                "version": ver,
                "file": file,
                "sha256": sha,
                "impact": "additive"
            }));
        }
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
        "schemaFloor": 1,
        "schemaVersion": head,
        "registrySha256": COMPILED_REGISTRY_DIGEST,
        "migrations": mig_records,
        "majorBoundaries": [],
        "webmailBuildId": version_id,
        "files": file_records,
        "legacySources": [],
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
    Ok((cand_dir, trust, cli_sha))
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct PackagePlan {
    pub current: i32,
    pub expected: i32,
    pub pending: Vec<&'static str>,
    pub versions: Vec<i32>,
    pub crossed_migrations: Vec<i32>,
    pub crossed_releases: Vec<String>,
    pub committed: bool,
}
impl PackagePlan {
    pub fn requires_recovery(&self) -> bool {
        !self.crossed_migrations.is_empty() || !self.crossed_releases.is_empty()
    }
    // LockedSchema::ledger supplies a complete compare_ledger-checked prefix.
    pub fn derive(
        active: &Active,
        p: &Package,
        ledger: SchemaState,
        evidence: &[MigrationEvidence],
    ) -> Result<Self> {
        Self::derive_with(
            active,
            p,
            ledger,
            evidence,
            MIGRATIONS,
            files::historical_release,
        )
    }

    fn derive_with(
        active: &Active,
        p: &Package,
        ledger: SchemaState,
        evidence: &[MigrationEvidence],
        catalog: &[(i32, &'static str, &str)],
        mut load_release: impl FnMut(&str) -> Result<Release>,
    ) -> Result<Self> {
        let r = &p.release;
        // Candidate/build identity was checked at admission. Re-zip the
        // signed classifications against the catalog at the locked ledger.
        r.validate_catalog(false, BUILD_VERSION, catalog)?;
        if r.registry_sha256 != COMPILED_REGISTRY_DIGEST
            || ledger.expected != r.schema_version
            || active.schema < r.schema_floor
            || ledger.current < active.schema
            || ledger.current > ledger.expected
            || !catalog.iter().any(|m| m.0 == active.schema)
        {
            return Err("unsupported installed schema".into());
        }
        let installed = catalog.partition_point(|m| m.0 <= ledger.current);
        if !catalog.iter().any(|m| m.0 == ledger.current)
            || !catalog[installed..]
                .iter()
                .map(|m| m.1)
                .eq(ledger.pending.iter().copied())
        {
            return Err("invalid ledger prefix".into());
        }
        let mut seen = BTreeSet::new();
        let mut history = BTreeMap::new();
        for e in evidence {
            let &(n, name, raw) = catalog
                .iter()
                .find(|m| m.0 == e.schema_version)
                .ok_or("unknown migration evidence")?;
            if n > ledger.current
                || !seen.insert(n)
                || digest(raw.as_bytes()) != e.migration_sha256
                || !hex(&e.manifest_digest, 64)
                || e.migration_id != name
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
            if n <= active.schema {
                let prior = match history.entry(&e.manifest_digest) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(load_release(&e.manifest_digest)?)
                    }
                    std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
                };
                check_prior_migration(prior, active, e, n, name)?;
            }
            if e.release_id == active.version && e.manifest_digest != active.digest {
                return Err("conflicting active migration provenance".into());
            }
        }
        if seen.len() != installed {
            return Err("incomplete committed migration evidence".into());
        }
        let versions = catalog[installed..].iter().map(|m| m.0).collect();
        let resumed = ledger.current > active.schema;
        let committed = resumed && ledger.current == ledger.expected;
        let (mut crossed_migrations, mut crossed_releases) = crossings(active, r)?;
        if resumed && (!crossed_migrations.is_empty() || !crossed_releases.is_empty()) {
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
        if m.version > active.schema && m.impact != Impact::Additive {
            steps.push(m.version)
        }
    }
    let mut releases = Vec::new();
    let target = version(&r.version)?;
    for b in &r.major_boundaries {
        let boundary = version(b)?;
        if version(&active.version)? < boundary && boundary <= target {
            releases.push(b.clone())
        }
    }
    Ok((steps, releases))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CATALOG: &[(i32, &str, &str)] = &[
        (1, "V001__baseline.sql", "\\echo baseline\n"),
        (2, "V002__first.sql", "SELECT 2;\n"),
        (3, "V003__next.sql", "BEGIN;\nSELECT 3;\nCOMMIT;\n"),
    ];

    fn release(version: &str, head: i32) -> Release {
        let mut release: Release = strict(
            json!({
                "format": "setjoin.package.v1", "schemaFloor": 1, "schemaVersion": head,
                "version": version, "sourceCommit": "a".repeat(40), "channels": ["community"],
                "os": "linux", "arch": arch().unwrap(), "publishedAt": "2020-01-01T00:00:00Z",
                "expiresAt": "2099-01-01T00:00:00Z", "minimumFreeBytes": 0,
                "registrySha256": COMPILED_REGISTRY_DIGEST, "migrations": [], "majorBoundaries": [],
                "webmailBuildId": "a", "files": [], "legacySources": []
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        for &(number, name, raw) in CATALOG.iter().take_while(|m| m.0 <= head) {
            let sha256 = digest(raw.as_bytes());
            release.files.push(FileRecord {
                path: format!("sql/dbschema/{name}"),
                sha256: sha256.clone(),
                size: raw.len() as u64,
                mode: "0644".into(),
            });
            if number > 1 {
                release.migrations.push(Migration {
                    version: number,
                    file: name.into(),
                    sha256,
                    impact: Impact::Additive,
                });
            }
        }
        release
    }

    fn package(version: &str, head: i32) -> Package {
        Package {
            root: PathBuf::new(),
            release: release(version, head),
            digest: digest(version.as_bytes()),
            advisory: None,
        }
    }

    fn state(current: i32, head: i32) -> SchemaState {
        SchemaState {
            current,
            expected: head,
            pending: CATALOG
                .iter()
                .filter(|m| (current + 1..=head).contains(&m.0))
                .map(|m| m.1)
                .collect(),
        }
    }

    fn evidence(package: &Package, version: i32) -> MigrationEvidence {
        let &(_, name, raw) = CATALOG.iter().find(|m| m.0 == version).unwrap();
        MigrationEvidence {
            schema_version: version,
            release_id: package.release.version.clone(),
            manifest_digest: package.digest.clone(),
            migration_id: name.into(),
            migration_sha256: digest(raw.as_bytes()),
        }
    }

    #[test]
    fn signed_catalog_requires_the_baseline_and_every_reviewed_forward_file() {
        let validate = |r: &Release| r.validate_catalog(false, "", CATALOG);
        let mut release = self::release("2027.1.0", 1);
        assert!(validate(&release).is_ok());
        assert!(release.migrations.is_empty());
        let baseline = release.files.pop().unwrap();
        assert_eq!(
            validate(&release).unwrap_err(),
            "missing package schema file"
        );
        release.files.push(baseline.clone());
        release.files.push(baseline);
        assert_eq!(
            validate(&release).unwrap_err(),
            "duplicate package schema file"
        );
        release.files.pop();
        release.files[0].sha256 = "f".repeat(64);
        assert!(validate(&release)
            .unwrap_err()
            .contains("V001__baseline.sql"));
        release = self::release("2027.1.1", 2);
        assert!(validate(&release).is_ok());
        release.migrations.clear();
        assert_eq!(
            validate(&release).unwrap_err(),
            "missing migration classification"
        );
        release = self::release("2027.1.2", 3);
        release
            .files
            .retain(|file| !file.path.ends_with("V002__first.sql"));
        assert_eq!(
            validate(&release).unwrap_err(),
            "missing package schema file"
        );
        release = self::release("2027.1.0", 1);
        release.legacy_sources.push(json!({"schemaVersion": 1}));
        assert_eq!(
            validate(&release).unwrap_err(),
            "historical package sources are unsupported"
        );
        release.schema_floor = 335;
        release.schema_version = 340;
        assert!(validate(&release).is_err());
    }

    #[test]
    fn first_patch_and_forward_resume_require_complete_version_bound_evidence() {
        let first = package("2027.1.0", 1);
        let second = package("2027.1.1", 2);
        let third = package("2027.1.2", 3);
        let active = second.active_package(package("2027.1.0", 1)).unwrap();
        let baseline = || evidence(&first, 1);
        let patch = || evidence(&second, 2);
        let apply = |active: &Active, target: &Package, state, rows: &[MigrationEvidence]| {
            let catalog = &CATALOG[..target.release.schema_version as usize];
            PackagePlan::derive_with(active, target, state, rows, catalog, |hash| {
                if hash == first.digest {
                    Ok(first.release.clone())
                } else if hash == second.digest {
                    Ok(second.release.clone())
                } else {
                    Err("untrusted release digest".into())
                }
            })
        };

        let plan = apply(&active, &second, state(1, 2), &[baseline()]).unwrap();
        assert_eq!(plan.versions, [2]);
        assert!(!plan.requires_recovery() && !plan.committed);
        assert_eq!(
            apply(&active, &second, state(1, 2), &[]).unwrap_err(),
            "incomplete committed migration evidence"
        );
        let mut corrupted = baseline();
        corrupted.migration_sha256 = "f".repeat(64);
        assert!(apply(&active, &second, state(1, 2), &[corrupted]).is_err());
        let mut wrong_name = baseline();
        wrong_name.migration_id = "legacy".into();
        assert!(apply(&active, &second, state(1, 2), &[wrong_name]).is_err());
        let mut wrong_digest = baseline();
        wrong_digest.manifest_digest = "f".repeat(64);
        assert!(apply(&active, &second, state(1, 2), &[wrong_digest]).is_err());
        assert!(apply(&active, &second, state(1, 2), &[baseline(), baseline()]).is_err());
        assert!(apply(&active, &second, state(1, 2), &[baseline(), patch()]).is_err());

        let resumed = apply(&active, &second, state(2, 2), &[baseline(), patch()]).unwrap();
        assert!(resumed.committed && resumed.versions.is_empty());
        let mut wrong_patch = patch();
        wrong_patch.manifest_digest = "f".repeat(64);
        assert_eq!(
            apply(&active, &second, state(2, 2), &[baseline(), wrong_patch]).unwrap_err(),
            "cannot resume a different package"
        );
        assert!(apply(&active, &second, state(2, 2), &[baseline()]).is_err());

        let active_second = third.active_package(package("2027.1.1", 2)).unwrap();
        let plan = apply(&active_second, &third, state(2, 3), &[baseline(), patch()]).unwrap();
        assert_eq!(plan.versions, [3]);
        assert!(apply(&active_second, &third, state(3, 3), &[baseline(), patch()]).is_err());
        assert!(
            apply(
                &active_second,
                &third,
                state(3, 3),
                &[baseline(), patch(), evidence(&third, 3)]
            )
            .unwrap()
            .committed
        );
    }

    #[test]
    fn protected_cutover_refuses_partial_commit_and_major_same_schema_needs_a_backup() {
        let first = package("2027.1.0", 1);
        let mut same_schema = package("2027.2.0", 1);
        same_schema.release.major_boundaries.push("2027.2.0".into());
        let source = same_schema.active_package(package("2027.1.0", 1)).unwrap();
        let plan = PackagePlan::derive_with(
            &source,
            &same_schema,
            state(1, 1),
            &[evidence(&first, 1)],
            &CATALOG[..1],
            |_| Ok(first.release.clone()),
        )
        .unwrap();
        assert!(plan.requires_recovery() && plan.versions.is_empty());

        let mut third = package("2027.1.2", 3);
        third.release.migrations[1].impact = Impact::Destructive;
        let plan = |current, rows: &[MigrationEvidence]| {
            PackagePlan::derive_with(&source, &third, state(current, 3), rows, CATALOG, |_| {
                Ok(first.release.clone())
            })
        };
        assert!(plan(1, &[evidence(&first, 1)]).unwrap().requires_recovery());
        assert_eq!(
            plan(2, &[evidence(&first, 1), evidence(&third, 2)]).unwrap_err(),
            "partial maintenance commit requires operator recovery"
        );
        let done = plan(
            3,
            &[
                evidence(&first, 1),
                evidence(&third, 2),
                evidence(&third, 3),
            ],
        )
        .unwrap();
        assert!(done.committed && !done.requires_recovery());
    }
}

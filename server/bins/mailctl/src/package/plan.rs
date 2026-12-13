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
        if files::exists(&path.join("release.json"))? {
            let old = Package::read(path, false)?;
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
        let hash = files::legacy_hash(&path)?;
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

/// Use the predecessor API only when the adjacent signed candidate explicitly
/// admits the complete active tree. No HTTP error selects this mode.
pub(crate) fn legacy_source() -> Result<Option<Active>> {
    let Some(path) = active_path()? else {
        return Ok(None);
    };
    if files::exists(&path.join("release.json"))? {
        return Ok(None);
    }
    let candidate = Package::admit(directory("")?)?;
    let source = candidate.active()?;
    if !source.legacy {
        return Err("active generation changed".into());
    }
    Ok(Some(source))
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
                let prior = match history.entry(&e.manifest_digest) {
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(files::historical_release(&e.manifest_digest)?)
                    }
                    std::collections::btree_map::Entry::Occupied(slot) => slot.into_mut(),
                };
                if prior.version != e.release_id
                    || version(&prior.version)? > version(&active.version)?
                    || e.migration_id != name
                    || !prior.migrations.iter().any(|m| m.version == n)
                {
                    return Err("migration does not belong to the recorded release".into());
                }
            }
            if !active.legacy
                && e.release_id == active.version
                && e.manifest_digest != active.digest
            {
                return Err("conflicting active migration provenance".into());
            }
        }
        let resumed = ledger.current > active.schema;
        if resumed
            && MIGRATIONS
                .iter()
                .any(|m| m.0 > active.schema && m.0 <= ledger.current && !seen.contains(&m.0))
        {
            return Err("incomplete committed migration evidence".into());
        }
        let versions = MIGRATIONS[installed.len()..].iter().map(|m| m.0).collect();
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
    if active.legacy && !steps.contains(&336) {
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
}

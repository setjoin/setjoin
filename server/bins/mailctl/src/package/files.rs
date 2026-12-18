use super::*;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::Component,
};

pub(super) const STATE: &str = "/var/lib/setjoin";
const CURRENT: &str = "/opt/setjoin/current";
pub(super) const RECEIPT: &str = "/opt/setjoin/.package-pending";
const META: [&str; 4] = [
    "release.json",
    "release.json.sig",
    "advisory.json",
    "advisory.json.sig",
];

pub(super) fn exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}
fn controlled_mode(path: &Path, directory: bool, require_root: bool) -> Result<fs::Metadata> {
    let m = fs::symlink_metadata(path).map_err(|e| format!("inspect {}: {e}", path.display()))?;
    if (require_root && m.uid() != 0)
        || m.mode() & 0o6022 != 0
        || (if directory {
            !m.is_dir()
        } else {
            !m.is_file() || m.nlink() != 1
        })
    {
        return Err("expected root-controlled directory or regular single-link file".into());
    }
    Ok(m)
}
fn controlled(path: &Path, directory: bool) -> Result<fs::Metadata> {
    controlled_mode(path, directory, true)
}
pub(crate) fn ancestry(dir: &Path) -> Result<()> {
    if !dir.is_absolute() || dir.components().any(|c| matches!(c, Component::ParentDir)) {
        return Err("unsafe package directory".into());
    }
    for ancestor in dir.ancestors().collect::<Vec<_>>().into_iter().rev() {
        controlled(ancestor, true)?;
    }
    Ok(())
}
pub(super) fn read_checked(path: &Path, limit: u64, require_root: bool) -> Result<Vec<u8>> {
    if require_root {
        ancestry(path.parent().ok_or("missing parent")?)?;
    }
    let m = controlled_mode(path, false, require_root)?;
    if m.len() > limit {
        return Err("metadata too large".into());
    }
    let mut bytes = Vec::new();
    File::open(path)
        .map_err(|e| e.to_string())?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 != m.len() {
        return Err("metadata changed while reading".into());
    }
    Ok(bytes)
}
pub(super) fn read(path: &Path, limit: u64) -> Result<Vec<u8>> {
    read_checked(path, limit, true)
}

fn inventory_mode(root: &Path, require_root: bool) -> Result<BTreeMap<String, FileRecord>> {
    if require_root {
        ancestry(root)?;
    } else {
        if !root.is_absolute() || root.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err("unsafe package directory".into());
        }
        controlled_mode(root, true, false)?;
    }
    let mut entries = BTreeMap::new();
    let mut stack = vec![root.to_owned()];
    while let Some(dir) = stack.pop() {
        for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            let name = path
                .strip_prefix(root)
                .ok()
                .and_then(|p| p.to_str())
                .ok_or("invalid package filename")?;
            if name.contains(['\\', '\n', '\r']) || name.len() > 4096 || entries.len() >= 100_000 {
                return Err("invalid package tree".into());
            }
            if fs::symlink_metadata(&path)
                .map_err(|e| e.to_string())?
                .is_dir()
            {
                controlled_mode(&path, true, require_root)?;
                stack.push(path);
                continue;
            }
            let m = controlled_mode(&path, false, require_root)?;
            let (sha256, size) = setjoin_backup::file_digest(&path)?;
            entries.insert(
                name.to_owned(),
                FileRecord {
                    path: name.to_owned(),
                    mode: format!("{:04o}", m.mode() & 0o7777),
                    sha256,
                    size,
                },
            );
        }
    }
    Ok(entries)
}
fn inventory(root: &Path) -> Result<BTreeMap<String, FileRecord>> {
    inventory_mode(root, true)
}
pub(super) fn verify_with(
    root: &Path,
    r: &Release,
    candidate: bool,
    require_root: bool,
    current_exe_sha256: Option<&str>,
) -> Result<()> {
    let mut actual = inventory_mode(root, require_root)?;
    for name in META {
        actual.remove(name);
    }
    let mut mailctl = None;
    let mut server = None;
    let mut web = None;
    let mut reserve = r.minimum_free_bytes;
    let mut assets = BTreeMap::new();
    for record in &r.files {
        let p = record.path.as_str();
        let found = actual
            .remove(p)
            .ok_or("missing, duplicate or unsafe package file")?;
        if record.size != found.size
            || record.sha256 != found.sha256
            || record.mode != found.mode
            || !matches!(
                record.mode.as_str(),
                "0644" | "0755" | "0600" | "0640" | "0750"
            )
        {
            return Err(format!("invalid package file {p}"));
        }
        reserve = reserve
            .checked_add(found.size)
            .ok_or("package size overflow")?;
        if let Some(name) = p.strip_prefix("sql/dbschema/") {
            if !MIGRATIONS
                .iter()
                .any(|m| m.1 == name && digest(m.2.as_bytes()) == record.sha256)
            {
                return Err("packaged SQL differs from embedded catalog".into());
            }
        }
        if p.starts_with("webmail/") {
            assets.insert(p, record);
        }
        match p {
            "setjoind" | "server/setjoind" | "bin/setjoind" if server.is_none() => {
                server = Some(record)
            }
            "mailctl" | "server/mailctl" | "bin/mailctl" if mailctl.is_none() => {
                mailctl = Some(record)
            }
            "asrbotd" | "server/asrbotd" | "bin/asrbotd" => executable(root, record, &r.arch)?,
            "webmail/static-representations.v1.json"
            | "webmail/build/static-representations.v1.json"
                if web.is_some() =>
            {
                return Err("duplicate webmail roots".into())
            }
            "webmail/static-representations.v1.json"
            | "webmail/build/static-representations.v1.json"
                if web.is_none() =>
            {
                web = Some(root.join(p))
            }
            _ if p.starts_with("webmail/")
                || p.starts_with("sql/")
                || p.starts_with("deploy/")
                || p.starts_with("scripts/")
                || p.starts_with("config/")
                || p.starts_with("static/") => {}
            _ => return Err("unexpected package path".into()),
        }
    }
    if !actual.is_empty() {
        return Err("unlisted package files".into());
    }
    let cli = mailctl.ok_or("missing mailctl")?;
    executable(root, cli, &r.arch)?;
    executable(root, server.ok_or("missing server binary")?, &r.arch)?;
    if candidate {
        let exe_sha = match current_exe_sha256 {
            Some(sha) => sha.to_owned(),
            None => {
                setjoin_backup::file_digest(&std::env::current_exe().map_err(|e| e.to_string())?)?.0
            }
        };
        if exe_sha != cli.sha256 {
            return Err("run the matching candidate mailctl".into());
        }
    }
    let manifest = web.ok_or("missing static webmail manifest")?;
    let dir = manifest.parent().ok_or("invalid webmail location")?;
    let version: WebVersion = strict(&read_checked(
        &dir.join("_app/version.json"),
        4096,
        require_root,
    )?)?;
    let index: Static = strict(&read_checked(&manifest, MAX, require_root)?)?;
    if index.parameters.gzip.level != 9
        || index.parameters.gzip.mtime != 0
        || index.parameters.brotli.quality != 5
        || index.schema_version != 1
        || version.version != r.webmail_build_id
        || index.build_id != r.webmail_build_id
    {
        return Err("webmail build identity mismatch".into());
    }
    let prefix = dir
        .strip_prefix(root)
        .ok()
        .and_then(|s| s.to_str())
        .ok_or("invalid webmail location")?;
    let check = |path: &str, size: u64, hash: &str| -> Result<()> {
        let record = assets
            .get(format!("{prefix}{path}").as_str())
            .ok_or("missing webmail asset")?;
        if !path.starts_with('/') || record.size != size || record.sha256 != hash {
            return Err("webmail asset mismatch".into());
        }
        Ok(())
    };
    let mut paths = BTreeSet::new();
    for asset in index.assets {
        check(&asset.path, asset.identity_bytes, &asset.identity_sha256)?;
        if !paths.insert(asset.path) {
            return Err("duplicate webmail asset".into());
        }
        for encoded in [asset.representations.gzip, asset.representations.br]
            .into_iter()
            .flatten()
        {
            check(&encoded.path, encoded.bytes, &encoded.sha256)?;
            if !paths.insert(encoded.path) {
                return Err("duplicate webmail encoding".into());
            }
        }
    }
    if !paths.contains("/_app/version.json")
        || !paths.contains("/index.html")
        || paths.len() + 1 != assets.len()
    {
        return Err("incomplete static webmail inventory".into());
    }
    if candidate {
        space(root, reserve)?;
    }
    Ok(())
}

fn executable(root: &Path, record: &FileRecord, arch: &str) -> Result<()> {
    let mut header = [0u8; 20];
    File::open(root.join(&record.path))
        .and_then(|mut f| f.read_exact(&mut header))
        .map_err(|_| "missing ELF header")?;
    let machine = u16::from_le_bytes([header[18], header[19]]);
    if record.mode != "0755"
        || &header[..6] != b"\x7fELF\x02\x01"
        || !matches!(
            (arch, machine),
            ("amd64", 62) | ("arm64", 183) | ("loong64", 258)
        )
    {
        return Err("package executable mode or architecture mismatch".into());
    }
    Ok(())
}

fn space(root: &Path, minimum: u64) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let dir = std::ffi::CString::new(root.as_os_str().as_bytes()).map_err(|_| "invalid path")?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: dir is terminated and statvfs initializes the output on success.
    let stat = unsafe {
        if libc::statvfs(dir.as_ptr(), stat.as_mut_ptr()) != 0 {
            return Err("cannot determine free space".into());
        }
        stat.assume_init()
    };
    if stat
        .f_bavail
        .checked_mul(stat.f_frsize)
        .is_none_or(|n| n < minimum)
    {
        return Err("insufficient free space for package".into());
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WebVersion {
    version: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Static {
    schema_version: u8,
    build_id: String,
    parameters: Parameters,
    assets: Vec<Asset>,
}
macro_rules! shape {
    ($name:ident,$($field:ident:$kind:ty),+) => {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields,rename_all="camelCase")]
        struct $name{$($field:$kind),+}
    };
}
shape!(Parameters,gzip:Gzip,brotli:Brotli);
shape!(Gzip,level:u8,mtime:u64);
shape!(Brotli,quality:u8);
shape!(Asset,path:String,identity_bytes:u64,identity_sha256:String,representations:Encodings);
shape!(Encodings,gzip:Option<Encoding>,br:Option<Encoding>);
shape!(Encoding,path:String,bytes:u64,sha256:String);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Watermark {
    version: String,
    manifest_sha256: String,
    community: Option<String>,
    enterprise: Option<String>,
}
impl Watermark {
    fn check(&self, id: &str, hash: &str) -> Result<()> {
        if !hex(&self.manifest_sha256, 64)
            || version(id)? < version(&self.version)?
            || (id == self.version && hash != self.manifest_sha256)
        {
            return Err("package downgrade or same-version equivocation".into());
        }
        Ok(())
    }
}
fn private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|e| e.to_string())?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|e| e.to_string())
}
// Retain authenticated metadata independently of prunable release trees.
// Files are keyed by the digest recorded in the same transaction as the DDL.
fn history_in(state_dir: &Path, hash: &str) -> Result<PathBuf> {
    if !hex(hash, 64) {
        return Err("invalid release history digest".into());
    }
    Ok(state_dir.join(format!("release-{hash}")))
}
fn historical_release_in(
    state_dir: &Path,
    hash: &str,
    trust: &Trust,
    require_root: bool,
) -> Result<Release> {
    let raw = read_signed_mode(
        &history_in(state_dir, hash)?,
        "release.json",
        trust,
        require_root,
    )?;
    if digest(&raw) != hash {
        return Err("historical manifest digest mismatch".into());
    }
    let r: Release = strict(&raw)?;
    r.validate(false)?;
    Ok(r)
}
pub(super) fn historical_release(hash: &str) -> Result<Release> {
    historical_release_in(Path::new(STATE), hash, &host_trust()?, true)
}
pub(super) fn retain_in(
    p: &Package,
    state_dir: &Path,
    trust: &Trust,
    require_root: bool,
) -> Result<()> {
    let dir = history_in(state_dir, &p.digest)?;
    if exists(&dir)? {
        historical_release_in(state_dir, &p.digest, trust, require_root)?;
        return Ok(());
    }
    let raw = read_checked(&p.root.join("release.json"), MAX, require_root)?;
    let signatures = read_checked(&p.root.join("release.json.sig"), 64 << 10, require_root)?;
    if digest(&raw) != p.digest {
        return Err("package changed during admission".into());
    }
    authenticate(trust, &raw, &signatures)?;
    let temp = state_dir.join(format!(
        ".release-{}",
        crate::part_b::new_uuid().map_err(|e| e.to_string())?
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp)
        .map_err(|e| e.to_string())?;
    let result = (|| {
        private(&temp.join("release.json"), &raw)?;
        private(&temp.join("release.json.sig"), &signatures)?;
        File::open(&temp)
            .and_then(|d| d.sync_all())
            .and_then(|_| fs::rename(&temp, dir))
            .map_err(|e| e.to_string())
    })();
    if result.is_err() {
        let _ = fs::remove_file(temp.join("release.json"));
        let _ = fs::remove_file(temp.join("release.json.sig"));
        let _ = fs::remove_dir(temp);
    }
    result
}

fn check_pending_receipt(
    receipt: Option<&Receipt>,
    version: &str,
    digest: &str,
    activation_busy: bool,
) -> Result<()> {
    if let Some(r) = receipt {
        if (r.phase != "staged" || activation_busy)
            && (r.to_release_id != version || r.manifest_sha256 != digest)
        {
            return Err("conflicting in-progress package receipt".into());
        }
    }
    Ok(())
}

fn activation_locked(state_dir: &Path, require_root: bool) -> Result<bool> {
    let path = state_dir.join(".activation-lock");
    if !exists(&path)? {
        return Ok(false);
    }
    controlled_mode(&path, false, require_root)?;
    let file = File::open(&path).map_err(|e| e.to_string())?;
    match file.try_lock() {
        Ok(()) => Ok(false),
        Err(fs::TryLockError::WouldBlock) => Ok(true),
        Err(e) => Err(e.to_string()),
    }
}

pub(super) fn advance_in(
    p: &mut Package,
    state_dir: &Path,
    receipt_path: &Path,
    require_root: bool,
    retain_fn: impl FnOnce(&Package) -> Result<()>,
) -> Result<()> {
    if require_root {
        ancestry(state_dir)?;
    } else {
        controlled_mode(state_dir, true, false)?;
    }
    let lock = File::open(state_dir).map_err(|e| e.to_string())?;
    lock.try_lock().map_err(|_| "package state busy")?;
    let pending = receipt_at(receipt_path, require_root)?;
    let busy = activation_locked(state_dir, require_root)?;
    check_pending_receipt(pending.as_ref(), p.version(), &p.digest, busy)?;
    let path = state_dir.join("release-high-water.json");
    let mut mark = if exists(&path)? {
        let old: Watermark = strict(&read_checked(&path, 4096, require_root)?)?;
        old.check(p.version(), &p.digest)?;
        old
    } else {
        Watermark {
            version: String::new(),
            manifest_sha256: String::new(),
            community: None,
            enterprise: None,
        }
    };
    retain_fn(p)?;
    mark.version = p.version().into();
    mark.manifest_sha256 = p.digest.clone();
    if let Some(a) = &p.advisory {
        let field = if a.channel == "community" {
            &mut mark.community
        } else {
            &mut mark.enterprise
        };
        let prior = field.as_deref().map(timestamp).transpose()?;
        let published = timestamp(&a.published_at)?;
        if prior.is_some_and(|t| t > published) {
            eprintln!("Ignoring older release advisory");
            p.advisory = None;
        } else {
            *field = Some(a.published_at.clone());
        }
    }
    let temp = state_dir.join(format!(
        ".water-{}",
        crate::part_b::new_uuid().map_err(|e| e.to_string())?
    ));
    private(
        &temp,
        &serde_json::to_vec(&mark).map_err(|e| e.to_string())?,
    )?;
    fs::rename(temp, path)
        .and_then(|_| lock.sync_all())
        .map_err(|e| e.to_string())
}

pub(super) fn quarantine(root: &Path) -> Result<()> {
    // Retain rejected input without executing or moving package-manager owned
    // files or touching any installed generation.
    ancestry(Path::new(STATE))?;
    let dir = Path::new(STATE).join(format!(
        "quarantine-{}",
        crate::part_b::new_uuid().map_err(|e| e.to_string())?
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .map_err(|e| e.to_string())?;
    let mut hash = None;
    for name in META {
        if let Ok(bytes) = read(&root.join(name), MAX) {
            if name == "release.json" {
                hash = Some(digest(&bytes))
            }
            private(&dir.join(name), &bytes)?;
        }
    }
    private(
        &dir.join("rejection.json"),
        json!({"reason":"package verification failed","manifestSha256":hash})
            .to_string()
            .as_bytes(),
    )?;
    // Only copy payloads from the fixed incoming package namespace. Never
    // copy an arbitrary --package directory, an installed generation, or a
    // linked object into quarantine. Store the file bodies without +x.
    if root.parent() == Some(Path::new("/usr/lib/setjoin/packages")) {
        let payload = dir.join("payload");
        for name in inventory(root)?
            .keys()
            .filter(|n| !META.contains(&n.as_str()))
        {
            let path = payload.join(name);
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path.parent().ok_or("invalid quarantine path")?)
                .map_err(|e| e.to_string())?;
            let mut out = OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(path)
                .map_err(|e| e.to_string())?;
            let mut input = File::open(root.join(name)).map_err(|e| e.to_string())?;
            std::io::copy(&mut input, &mut out)
                .and_then(|_| out.sync_all())
                .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

pub(crate) fn managed() -> Result<bool> {
    for p in [
        CURRENT,
        RECEIPT,
        "/etc/setjoin/release-roots.json",
        "/var/lib/setjoin/release-high-water.json",
    ] {
        if exists(Path::new(p))? {
            return Ok(true);
        }
    }
    Ok(BUILD_VERSION != "0.0.0")
}
pub(crate) fn active_path() -> Result<Option<PathBuf>> {
    let path = Path::new(CURRENT);
    if !exists(path)? {
        return Ok(None);
    }
    ancestry(Path::new("/opt/setjoin"))?;
    let link = fs::read_link(path).map_err(|_| "invalid current generation")?;
    if link.parent() != Some(Path::new("releases")) || link.file_name().is_none() {
        return Err("invalid current link".into());
    }
    let active = Path::new("/opt/setjoin").join(link);
    ancestry(&active)?;
    Ok(Some(active))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct BootstrapMarker {
    format: String,
    schema_version: i32,
}

pub(super) fn bootstrap_at(path: &Path, require_root: bool) -> Result<Option<i32>> {
    let marker = path.join("bootstrap.json");
    if !exists(&marker)? {
        return Ok(None);
    }
    if require_root {
        ancestry(path)?;
    } else {
        controlled_mode(path, true, false)?;
    }
    if !path
        .file_name()
        .and_then(|s| s.to_str())
        .is_some_and(|s| s.starts_with("bootstrap-"))
    {
        return Err("unexpected source bootstrap directory".into());
    }
    let doc: BootstrapMarker = strict(&read_checked(&marker, 4096, require_root)?)?;
    if doc.format != "setjoin.bootstrap.v2" || !MIGRATIONS.iter().any(|m| m.0 == doc.schema_version)
    {
        return Err("unsupported source bootstrap marker".into());
    }
    Ok(Some(doc.schema_version))
}

pub(crate) struct BackupSource {
    pub schema: i32,
    pub release_id: Option<String>,
}

pub(crate) fn backup_source() -> Result<Option<BackupSource>> {
    let Some(path) = active_path()? else {
        return Ok(None);
    };
    let source = if exists(&path.join("release.json"))? {
        let active = Package::read(path, false)?;
        BackupSource {
            schema: active.release.schema_version,
            release_id: Some(active.release.version),
        }
    } else {
        BackupSource {
            schema: bootstrap_at(&path, true)?.ok_or("unsupported backup source generation")?,
            release_id: None,
        }
    };
    Ok(Some(source))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Receipt {
    format: String,
    pub phase: String,
    pub from_release_id: String,
    pub from_schema: i32,
    pub to_release_id: String,
    pub manifest_sha256: String,
    pub recovery_set_id: Option<String>,
}
fn receipt_at(path: &Path, require_root: bool) -> Result<Option<Receipt>> {
    if !exists(path)? {
        return Ok(None);
    }
    let r: Receipt = strict(&read_checked(path, 16384, require_root)?)?;
    if controlled_mode(path, false, require_root)?.mode() & 0o777 != 0o600
        || r.format.is_empty()
        || !matches!(
            r.phase.as_str(),
            "staged" | "draining" | "applying" | "activating" | "confirming"
        )
        || r.recovery_set_id
            .as_deref()
            .is_some_and(|s| !setjoin_backup::recovery::uuid(s))
    {
        return Err("invalid package receipt".into());
    }
    Ok(Some(r))
}
pub(crate) fn receipt() -> Result<Option<Receipt>> {
    receipt_at(Path::new(RECEIPT), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn monotonic_versions_allow_only_exact_replays() {
        let state = Watermark {
            version: "2027.10.1".into(),
            manifest_sha256: "a".repeat(64),
            community: None,
            enterprise: None,
        };
        assert!(state.check("2027.9.11", &state.manifest_sha256).is_err());
        assert!(state.check("2027.10.1", &"b".repeat(64)).is_err());
        state.check("2027.10.1", &state.manifest_sha256).unwrap();
        state.check("2027.10.2", &"b".repeat(64)).unwrap();
    }

    #[test]
    fn non_staged_receipt_blocks_watermark_advance_until_original_resumes() {
        struct Scratch(PathBuf);
        impl Drop for Scratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        fn stub_pkg(version: &str, digest_hex: &str) -> Package {
            let release: Release = strict(
                json!({
                    "format": "setjoin.package.v1",
                    "os": "linux",
                    "arch": arch().unwrap(),
                    "version": version,
                    "channels": ["community"],
                    "sourceCommit": "a".repeat(40),
                    "publishedAt": "2027-01-01T00:00:00Z",
                    "expiresAt": "2027-01-02T00:00:00Z",
                    "schemaFloor": 336,
                    "schemaVersion": 336,
                    "minimumFreeBytes": 0,
                    "registrySha256": COMPILED_REGISTRY_DIGEST,
                    "migrations": [],
                    "majorBoundaries": [],
                    "webmailBuildId": "a",
                    "files": [],
                    "legacySources": []
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap();
            Package {
                root: PathBuf::new(),
                release,
                digest: digest_hex.into(),
                advisory: None,
            }
        }
        let dir =
            std::env::temp_dir().join(format!("sj-p8-{}", crate::part_b::new_uuid().unwrap()));
        let _guard = Scratch(dir.clone());
        let state_dir = dir.join("state");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o755)
            .create(&state_dir)
            .unwrap();
        let receipt_path = dir.join(".package-pending");
        let digest_2 = "2".repeat(64);
        let digest_3 = "3".repeat(64);
        let mut p2 = stub_pkg("2027.2.0", &digest_2);
        let mut p3 = stub_pkg("2027.3.0", &digest_3);

        advance_in(&mut p2, &state_dir, &receipt_path, false, |_| Ok(())).unwrap();
        for phase in ["applying", "activating", "confirming"] {
            let _ = fs::remove_file(&receipt_path);
            private(
                &receipt_path,
                json!({
                    "format": "setjoin.package-pending.v1",
                    "phase": phase,
                    "fromReleaseId": "2027.1.0",
                    "fromSchema": 336,
                    "toReleaseId": "2027.2.0",
                    "manifestSha256": digest_2,
                    "recoverySetId": null
                })
                .to_string()
                .as_bytes(),
            )
            .unwrap();
            let mut retained = false;
            assert!(
                advance_in(&mut p3, &state_dir, &receipt_path, false, |_| {
                    retained = true;
                    Ok(())
                })
                .is_err(),
                "newer release must be rejected during {phase}"
            );
            assert!(!retained, "retain must not run when {phase} conflicts");
            let wm: Watermark = strict(
                &read_checked(&state_dir.join("release-high-water.json"), 4096, false).unwrap(),
            )
            .unwrap();
            assert_eq!(
                wm.version, "2027.2.0",
                "watermark stayed at 2027.2.0 during {phase}"
            );
            assert_eq!(wm.manifest_sha256, digest_2);
            advance_in(&mut p2, &state_dir, &receipt_path, false, |_| Ok(())).unwrap();
        }

        let _ = fs::remove_file(&receipt_path);
        private(
            &receipt_path,
            json!({
                "format": "setjoin.package-pending.v1",
                "phase": "staged",
                "fromReleaseId": "2027.1.0",
                "fromSchema": 336,
                "toReleaseId": "2027.2.0",
                "manifestSha256": digest_2,
                "recoverySetId": null
            })
            .to_string()
            .as_bytes(),
        )
        .unwrap();
        let mut p1 = stub_pkg("2027.1.0", &"1".repeat(64));
        assert!(advance_in(&mut p1, &state_dir, &receipt_path, false, |_| Ok(())).is_err());
        let mut p2_eq = stub_pkg("2027.2.0", &"b".repeat(64));
        assert!(advance_in(&mut p2_eq, &state_dir, &receipt_path, false, |_| Ok(())).is_err());

        // While staged transition holds .activation-lock, admitting N+1 fails closed
        // without clobbering the staged release watermark, while re-admitting N works.
        let act_lock_path = state_dir.join(".activation-lock");
        private(&act_lock_path, b"").unwrap();
        let act_lock = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&act_lock_path)
            .unwrap();
        act_lock.lock().unwrap();
        assert!(advance_in(&mut p3, &state_dir, &receipt_path, false, |_| Ok(())).is_err());
        advance_in(&mut p2, &state_dir, &receipt_path, false, |_| Ok(())).unwrap();
        drop(act_lock);

        advance_in(&mut p3, &state_dir, &receipt_path, false, |_| Ok(())).unwrap();
        let wm: Watermark =
            strict(&read_checked(&state_dir.join("release-high-water.json"), 4096, false).unwrap())
                .unwrap();
        assert_eq!(wm.version, "2027.3.0");
    }

    const FIXTURE_VERSION: &str = "2027.12.4";

    fn with_candidate(check: impl FnOnce(&SourceAccess<'_>, &Trust)) {
        struct Tree(PathBuf);
        impl Drop for Tree {
            fn drop(&mut self) {
                let removed = fs::remove_dir_all(&self.0);
                if !std::thread::panicking() {
                    removed.unwrap();
                    assert!(!self.0.try_exists().unwrap());
                }
            }
        }

        let root = std::env::temp_dir().join(format!(
            "mailctl-release-{}",
            crate::part_b::new_uuid().unwrap()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let tree = Tree(root);
        let state = tree.0.join("state");
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let (candidate, trust, cli_sha) =
            crate::package::plan::test_signed_candidate(&tree.0, FIXTURE_VERSION).unwrap();
        let access = SourceAccess {
            candidate,
            state_dir: &state,
            receipt_path: &tree.0.join("pending"),
            expected_version: FIXTURE_VERSION,
            current_exe_sha256: Some(&cli_sha),
            require_root: false,
        };
        check(&access, &trust);
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort_unstable();
        names
    }

    #[test]
    fn admission_keeps_only_release_metadata_for_replay_after_payload_pruning() {
        with_candidate(|access, trust| {
            let root = &access.candidate;
            let manifest = fs::read(root.join("release.json")).unwrap();
            let companion = fs::read(root.join("release.json.sig")).unwrap();
            let hash = digest(&manifest);
            let original: Value = serde_json::from_slice(&manifest).unwrap();
            let state = access.state_dir;
            let history = state.join(format!("release-{hash}"));
            let admit = || Package::admit_with(root.clone(), trust, access).unwrap();
            let package = admit();
            assert_eq!(
                package.summary(),
                json!({
                    "version": FIXTURE_VERSION, "manifestSha256": hash,
                    "sourceCommit": original["sourceCommit"], "arch": original["arch"],
                    "schemaVersion": original["schemaVersion"], "webmailBuildId": FIXTURE_VERSION,
                    "advisory": null
                })
            );
            assert_eq!(admit().summary(), package.summary());
            assert_eq!(
                names(state),
                [format!("release-{hash}"), "release-high-water.json".into()]
            );
            let watermark = fs::read(state.join("release-high-water.json")).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&watermark).unwrap(),
                json!({
                    "version": FIXTURE_VERSION, "manifestSha256": hash,
                    "community": null, "enterprise": null
                })
            );

            fs::rename(root, root.with_file_name("pruned")).unwrap();
            retain_in(&package, state, trust, false).unwrap();
            let saved = historical_release_in(state, &hash, trust, false).unwrap();
            assert_eq!(saved.version, FIXTURE_VERSION);
            assert_eq!(names(&history), ["release.json", "release.json.sig"]);
            assert_eq!(fs::read(history.join("release.json")).unwrap(), manifest);
            assert_eq!(
                fs::read(history.join("release.json.sig")).unwrap(),
                companion
            );
            assert_eq!(
                fs::read(state.join("release-high-water.json")).unwrap(),
                watermark
            );
        });
    }

    #[test]
    fn retention_failure_leaves_no_watermark_and_allows_retry() {
        with_candidate(|access, trust| {
            let mut package =
                Package::read_with(access.candidate.clone(), true, trust, access).unwrap();
            let state = access.state_dir;
            let failure = advance_in(&mut package, state, access.receipt_path, false, |_| {
                Err("fixture history unavailable".into())
            });
            assert_eq!(failure.unwrap_err(), "fixture history unavailable");
            assert!(names(state).is_empty());
            let retried = Package::admit_with(access.candidate.clone(), trust, access).unwrap();
            assert_eq!(retried.digest, package.digest);
            assert!(state.join("release-high-water.json").is_file());
            assert!(state.join(format!("release-{}", package.digest)).is_dir());
        });
    }

    #[test]
    fn exact_replay_disregards_rolled_back_advisories_per_channel() {
        with_candidate(|access, trust| {
            let mut package = Package::admit_with(access.candidate.clone(), trust, access).unwrap();
            let expiry = package.expires().unwrap();
            package
                .valid_at(timestamp("2027-12-03T00:00:00Z").unwrap())
                .unwrap();
            assert_eq!(
                package.valid_at(expiry).unwrap_err(),
                "release metadata outside validity interval"
            );

            // Test watermark ordering after parsing, independently of signed advisory selection.
            let state = access.state_dir;
            let community = "2027-12-03T00:00:00Z";
            let enterprise = "2027-12-02T00:00:00Z";
            for (channel, published, accepted) in [
                ("community", community, true),
                ("enterprise", enterprise, true),
                ("community", "2027-12-01T00:00:00Z", false),
                ("enterprise", enterprise, true),
            ] {
                package.advisory = Some(Advisory {
                    format: "setjoin.advisory.v1".into(),
                    channel: channel.into(),
                    latest_version: FIXTURE_VERSION.into(),
                    published_at: published.into(),
                    expires_at: "2028-01-01T00:00:00Z".into(),
                });
                advance_in(&mut package, state, access.receipt_path, false, |pkg| {
                    retain_in(pkg, state, trust, false)
                })
                .unwrap();
                assert_eq!(
                    package.advisory.is_some(),
                    accepted,
                    "{channel} {published}"
                );
            }
            let bytes = fs::read(state.join("release-high-water.json")).unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&bytes).unwrap(),
                json!({
                    "version": FIXTURE_VERSION, "manifestSha256": package.digest,
                    "community": community, "enterprise": enterprise
                })
            );
        });
    }

    #[test]
    fn draining_receipt_keeps_its_recovery_id_and_rejects_incomplete_metadata() {
        with_candidate(|access, _| {
            let path = access.receipt_path;
            let id = "22222222-2222-4222-8222-222222222222";
            let mut pending = json!({
                "format":"setjoin.package-pending.v1", "phase":"draining",
                "fromReleaseId":"2027.7.0", "fromSchema":335,
                "toReleaseId":FIXTURE_VERSION, "manifestSha256":"a".repeat(64),
                "recoverySetId": id
            });
            private(path, pending.to_string().as_bytes()).unwrap();
            let read = || receipt_at(path, false).map(|receipt| receipt.unwrap().recovery_set_id);
            assert_eq!(read().unwrap().as_deref(), Some(id));
            pending["recoverySetId"] = json!("incomplete");
            fs::write(path, pending.to_string()).unwrap();
            assert_eq!(read().unwrap_err(), "invalid package receipt");
            fs::write(path, vec![b' '; 16385]).unwrap();
            assert_eq!(read().unwrap_err(), "metadata too large");
        });
    }

    #[test]
    fn bootstrap_marker_requires_its_generation_directory_and_schema_floor() {
        with_candidate(|access, _| {
            let dir = access.state_dir.join("bootstrap-local");
            fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
            let marker = dir.join("bootstrap.json");
            private(
                &marker,
                br#"{"format":"setjoin.bootstrap.v1","schemaVersion":1}"#,
            )
            .unwrap();
            assert_eq!(
                bootstrap_at(&dir, false).unwrap_err(),
                "unsupported source bootstrap marker"
            );
            fs::write(
                &marker,
                br#"{"format":"setjoin.bootstrap.v2","schemaVersion":1}"#,
            )
            .unwrap();
            assert_eq!(bootstrap_at(&dir, false).unwrap(), Some(1));
            let other = dir.with_file_name("candidate");
            fs::rename(dir, &other).unwrap();
            assert_eq!(
                bootstrap_at(&other, false).unwrap_err(),
                "unexpected source bootstrap directory"
            );
        });
    }

    // These layout fixtures exercise the inventory check in isolation. Their
    // altered file lists never enter signed admission.
    fn check_inventory(access: &SourceAccess<'_>, release: &Release) -> Result<()> {
        let cli_sha = access.current_exe_sha256.unwrap();
        verify_with(&access.candidate, release, true, false, Some(cli_sha))
    }

    #[test]
    fn nested_binaries_and_web_build_form_one_complete_inventory() {
        with_candidate(|access, trust| {
            let root = &access.candidate;
            let mut release = Package::read_with(root.clone(), true, trust, access)
                .unwrap()
                .release;
            for dir in ["bin", "server"] {
                fs::DirBuilder::new()
                    .mode(0o755)
                    .create(root.join(dir))
                    .unwrap();
            }
            let web = root.join("webmail");
            let moved = root.with_file_name("web-build");
            fs::rename(&web, &moved).unwrap();
            fs::DirBuilder::new().mode(0o755).create(&web).unwrap();
            fs::rename(moved, web.join("build")).unwrap();
            for file in &mut release.files {
                if let Some(name) = file.path.strip_prefix("webmail/") {
                    file.path = format!("webmail/build/{name}");
                } else if matches!(file.path.as_str(), "mailctl" | "setjoind") {
                    let dir = if file.path == "mailctl" {
                        "bin"
                    } else {
                        "server"
                    };
                    let path = format!("{dir}/{}", file.path);
                    fs::rename(root.join(&file.path), root.join(&path)).unwrap();
                    file.path = path;
                }
            }
            let mut sidecar = release
                .files
                .iter()
                .find(|file| file.path == "server/setjoind")
                .unwrap()
                .clone();
            fs::copy(root.join(&sidecar.path), root.join("bin/asrbotd")).unwrap();
            sidecar.path = "bin/asrbotd".into();
            assert_eq!(
                check_inventory(access, &release).unwrap_err(),
                "unlisted package files"
            );
            release.files.push(sidecar);
            check_inventory(access, &release).unwrap();

            let mut duplicate = release
                .files
                .iter()
                .find(|file| file.path == "webmail/build/static-representations.v1.json")
                .unwrap()
                .clone();
            fs::copy(
                root.join(&duplicate.path),
                web.join("static-representations.v1.json"),
            )
            .unwrap();
            duplicate.path = "webmail/static-representations.v1.json".into();
            release.files.push(duplicate);
            assert_eq!(
                check_inventory(access, &release).unwrap_err(),
                "duplicate webmail roots"
            );
        });
    }

    #[test]
    fn web_inventory_accounts_for_each_encoded_asset_once() {
        with_candidate(|access, trust| {
            let root = &access.candidate;
            let mut release = Package::read_with(root.clone(), true, trust, access)
                .unwrap()
                .release;
            // gzip -9, mtime 0, of the fixture's index.html.
            let encoded = STANDARD_NO_PAD
                .decode("H4sIAAAAAAAC/7NRTMlPLqksSFXIKMnNsbMBk8WpJVn5mXk2+mAeAJ5AlMcjAAAA")
                .unwrap();
            let hash = "d37a106a8f085eefc62d78bd895be5ef8c35546d7229a6d1f1a41ae03651e6c3";
            private(&root.join("webmail/index.html.gz"), &encoded).unwrap();
            release.files.push(FileRecord {
                path: "webmail/index.html.gz".into(),
                size: 48,
                sha256: hash.into(),
                mode: "0600".into(),
            });
            let path = "webmail/static-representations.v1.json";
            let mut index: Value =
                serde_json::from_slice(&fs::read(root.join(path)).unwrap()).unwrap();
            let mut verify = |doc: &Value| {
                let bytes = serde_json::to_vec(doc).unwrap();
                fs::write(root.join(path), &bytes).unwrap();
                let record = release
                    .files
                    .iter_mut()
                    .find(|file| file.path == path)
                    .unwrap();
                record.size = bytes.len() as u64;
                record.sha256 = digest(&bytes);
                check_inventory(access, &release)
            };
            assert_eq!(
                verify(&index).unwrap_err(),
                "incomplete static webmail inventory"
            );
            let asset = index["assets"]
                .as_array()
                .unwrap()
                .iter()
                .position(|a| a["path"] == "/index.html")
                .unwrap();
            let gzip = json!({"path":"/index.html.gz","bytes":48,"sha256":hash});
            index["assets"][asset]["representations"]["gzip"] = gzip.clone();
            verify(&index).unwrap();
            let mut duplicate = index.clone();
            duplicate["assets"][asset]["representations"]["br"] = gzip;
            assert_eq!(
                verify(&duplicate).unwrap_err(),
                "duplicate webmail encoding"
            );
            let mut wrong = index.clone();
            wrong["assets"][asset]["representations"]["gzip"]["bytes"] = json!(47);
            assert_eq!(verify(&wrong).unwrap_err(), "webmail asset mismatch");
            index["buildId"] = json!("other-build");
            assert_eq!(
                verify(&index).unwrap_err(),
                "webmail build identity mismatch"
            );
        });
    }

    #[test]
    fn package_reserve_distinguishes_overflow_from_insufficient_space() {
        with_candidate(|access, trust| {
            let mut release = Package::read_with(access.candidate.clone(), true, trust, access)
                .unwrap()
                .release;
            let total: u64 = release.files.iter().map(|f| f.size).sum();
            release.minimum_free_bytes = u64::MAX - total;
            assert_eq!(
                check_inventory(access, &release).unwrap_err(),
                "insufficient free space for package"
            );
            release.minimum_free_bytes += 1;
            assert_eq!(
                check_inventory(access, &release).unwrap_err(),
                "package size overflow"
            );
        });
    }
}

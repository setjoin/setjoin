use super::*;
use sha2::{Digest, Sha256};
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
pub(super) fn legacy_hash_mode(root: &Path, require_root: bool) -> Result<String> {
    let mut h = Sha256::new();
    for (name, r) in inventory_mode(root, require_root)? {
        h.update(format!("{name}\0{}\0{}\0{}\n", r.mode, r.size, r.sha256));
    }
    Ok(setjoin_backup::hex(&h.finalize()))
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

pub(super) fn bootstrap_at(path: &Path, require_root: bool) -> Result<bool> {
    let marker = path.join("bootstrap.json");
    if !exists(&marker)? {
        return Ok(false);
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
    if doc.format != "setjoin.bootstrap.v1" || doc.schema_version < 336 {
        return Err("unsupported source bootstrap marker".into());
    }
    Ok(true)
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
}

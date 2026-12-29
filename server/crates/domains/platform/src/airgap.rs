//! Offline update store. Only authenticated metadata can advertise bytes.
use jiff::{tz::Offset, Timestamp};
use serde::{Deserialize, Serialize};
mod offline;
use offline::{marshal_go, TrustStore};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    sync::RwLock,
};

macro_rules! go_object {
    ($name:ident {$($field:ident:$ty:ty),+$(,)?})=>{
        #[derive(Default,Clone,Serialize)]
        pub struct $name {$(pub $field:$ty),+}
        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D:serde::Deserializer<'de>>(decoder:D)->Result<Self,D::Error>{
                struct Fields;
                impl<'de> serde::de::Visitor<'de> for Fields {
                    type Value=$name;
                    fn expecting(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("offline update metadata")}
                    fn visit_unit<E:serde::de::Error>(self)->Result<Self::Value,E>{Ok($name::default())}
                    fn visit_map<M:serde::de::MapAccess<'de>>(self,mut fields:M)->Result<Self::Value,M::Error>{
                        let mut body=$name::default();
                        while let Some(key)=fields.next_key::<String>()? {
                            match key.as_str() {$(stringify!($field)=>if let Some(value)=fields.next_value::<Option<$ty>>()? {body.$field=value;},)+
                                _=>return Err(serde::de::Error::custom("unknown offline metadata field")),
                            }
                        }
                        Ok(body)
                    }
                }
                decoder.deserialize_any(Fields)
            }
        }
    };
}
go_object!(Target {
    schema_version: i32,
    metadata_version: u64,
    expires_at: String,
    slug: String,
    version: String,
    platform: String,
    filename: String,
    size_bytes: i64,
    sha256: String,
    key_id: String,
    signature: String,
});
#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Bundle {
    pub version: String,
    pub platform: String,
    pub slug: String,
    pub filename: String,
    pub sha256: String,
    pub size_bytes: i64,
    pub uploaded_at: String,
    pub metadata_version: u64,
    pub expires_at: String,
    pub key_id: String,
    pub target_metadata: String,
}
struct Admitted {
    bundle: Bundle,
    expiry: Timestamp,
}
#[derive(Default)]
struct State {
    bundles: BTreeMap<String, Admitted>,
    floor: BTreeMap<String, u64>,
}
impl State {
    fn distinct_paths(&self, replacement: Option<&Bundle>) -> bool {
        let mut paths = BTreeSet::new();
        self.bundles
            .values()
            .map(|entry| &entry.bundle)
            .filter(|bundle| replacement.is_none_or(|next| next.slug != bundle.slug))
            .chain(replacement)
            .all(|bundle| {
                paths.insert(format!("{}.json", bundle.slug))
                    && paths.insert(format!("{}_{}", bundle.slug, bundle.filename))
            })
    }
}
pub struct Store {
    dir: PathBuf,
    trust: Option<TrustStore>,
    state: RwLock<State>,
}
/// Persisted per-slug anti-rollback floor (#542, owner-approved security fix 2026-11-05).
/// Frozen Go rebuilt the floor only from surviving sidecars, so pruning an old bundle (or an
/// operator deleting one) lowered it and a signed older target could be uploaded again. The
/// floor now lives in a sibling file of the store directory (`<dir>.floor`, never inside it:
/// the directory's contents are the served index) and only ever rises.
fn floor_path(dir: &Path) -> PathBuf {
    let mut name = dir.components().collect::<PathBuf>().into_os_string();
    name.push(".floor");
    PathBuf::from(name)
}
fn read_floor(dir: &Path) -> Result<BTreeMap<String, u64>, String> {
    let mut floor = BTreeMap::<String, u64>::new();
    // Earlier paths ending in "/" or "/." put the floor inside the store.
    for path in [floor_path(dir), dir.join(".floor"), dir.join("..floor")] {
        let raw = match std::fs::read(path) {
            Ok(raw) => raw,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.to_string()),
        };
        let saved: BTreeMap<String, u64> =
            setjoin_contracts::json::parse_json(&raw).map_err(|e| e.to_string())?;
        for (slug, version) in saved {
            let current = floor.entry(slug).or_default();
            *current = (*current).max(version);
        }
    }
    Ok(floor)
}
fn write_floor(dir: &Path, floor: &BTreeMap<String, u64>) -> std::io::Result<()> {
    use std::io::Write;
    let path = floor_path(dir);
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let mut file = tempfile::Builder::new()
        .prefix(".airgap-floor-")
        .tempfile_in(parent)?;
    file.write_all(&serde_json::to_vec(floor).map_err(std::io::Error::other)?)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}
impl Target {
    fn parse(raw: &str) -> Result<(Self, (Timestamp, Offset)), String> {
        let target: Self = setjoin_contracts::json::parse_json(raw.as_bytes())
            .map_err(|_| "invalid offline target metadata")?;
        if target.schema_version != 1
            || target.metadata_version == 0
            || target.slug.is_empty()
            || target.filename.is_empty()
            || target.size_bytes <= 0
            || target.sha256.len() != 64
        {
            return Err("invalid offline target metadata".into());
        }
        let parts = setjoin_contracts::rfc3339::parse_strict(&target.expires_at)
            .ok_or_else(|| "offline target metadata is expired".to_owned())?;
        let offset = Offset::from_seconds(parts.offset_secs)
            .map_err(|_| "offline target metadata is expired".to_owned())?;
        let dt = jiff::civil::DateTime::new(
            parts.year,
            parts.month,
            parts.day,
            parts.hour,
            parts.minute,
            parts.second,
            parts.nanosecond,
        )
        .map_err(|_| "offline target metadata is expired".to_owned())?;
        let expiry = offset
            .to_timestamp(dt)
            .map_err(|_| "offline target metadata is expired".to_owned())?;
        Ok((target, (expiry, offset)))
    }
    fn canonical(&self) -> Result<Vec<u8>, String> {
        let mut target = self.clone();
        target.signature.clear();
        marshal_go(&target).map_err(|e| e.to_string())
    }
}

pub fn valid_part(part: &str) -> bool {
    !part.is_empty() && !matches!(part, "." | "..") && !part.contains(['/', '\\', '\0'])
}
impl Store {
    pub fn load(dir: impl AsRef<Path>, root: impl AsRef<Path>) -> Result<Self, String> {
        use std::os::unix::fs::DirBuilderExt;
        let trust = match std::fs::read(root) {
            Ok(raw) => Some(
                TrustStore::parse_roots(&raw)
                    .map_err(|e| format!("updates: parse offline trust roots: {e}"))?,
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => return Err(format!("updates: read offline trust roots: {error}")),
        };
        let dir = dir.as_ref().to_owned();
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o750)
            .create(&dir)
            .map_err(|e| format!("updates: cannot create store dir: {e}"))?;
        let store = Self {
            dir,
            trust,
            state: RwLock::new(State::default()),
        };
        let mut paths = std::fs::read_dir(&store.dir)
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .map(|p| p.path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect::<Vec<_>>();
        paths.sort();
        let mut state = store.state.write().expect("airgap store");
        // Test-only bug restoration (airgap-floor-sidecar-only): ignore the persisted floor.
        {
            state.floor = read_floor(&store.dir)
                .map_err(|e| format!("updates: read anti-rollback floor: {e}"))?;
        }
        for path in paths {
            let Some(bundle) = std::fs::read(&path)
                .ok()
                .and_then(|raw| serde_json::from_slice::<Bundle>(&raw).ok())
            else {
                continue;
            };
            if path.file_stem() != Some(std::ffi::OsStr::new(&bundle.slug))
                || !valid_part(&bundle.slug)
                || !valid_part(&bundle.filename)
                || bundle.size_bytes < 0
            {
                continue;
            }
            let Ok((metadata, expiry)) = store.authenticate(&bundle) else {
                continue;
            };
            state
                .floor
                .entry(bundle.slug.clone())
                .and_modify(|floor| *floor = (*floor).max(metadata.metadata_version))
                .or_insert(metadata.metadata_version);
            if expiry.0 > Timestamp::now() {
                let mut bundle = bundle;
                bundle.expires_at = metadata.expires_at;
                bundle.key_id = metadata.key_id;
                state.bundles.insert(
                    bundle.slug.clone(),
                    Admitted {
                        bundle,
                        expiry: expiry.0,
                    },
                );
            }
        }
        if !state.distinct_paths(None) {
            return Err("updates: conflicting offline bundle paths".into());
        }
        drop(state);
        Ok(store)
    }
    fn authenticate(&self, bundle: &Bundle) -> Result<(Target, (Timestamp, Offset)), String> {
        let trust = self
            .trust
            .as_ref()
            .ok_or("air-gap bundle lacks authenticated target metadata")?;
        let (target, expiry) = Target::parse(&bundle.target_metadata)?;
        trust
            .verify_detached(&target.key_id, &target.canonical()?, &target.signature)
            .map_err(|e| e.to_string())?;
        if target.slug != bundle.slug
            || target.filename != bundle.filename
            || target.version != bundle.version
            || target.platform != bundle.platform
            || target.sha256 != bundle.sha256
            || target.size_bytes != bundle.size_bytes
            || target.metadata_version != bundle.metadata_version
        {
            return Err("air-gap bundle does not match its authenticated target metadata".into());
        }
        Ok((target, expiry))
    }
    pub fn file(&self, slug: &str, filename: &str) -> Option<PathBuf> {
        let state = self.state.read().expect("airgap store");
        let admitted = state.bundles.get(slug)?;
        (admitted.expiry > Timestamp::now() && admitted.bundle.filename == filename)
            .then(|| self.dir.join(format!("{slug}_{filename}")))
    }
    pub fn appcast(&self) -> String {
        #[derive(Serialize)]
        struct Entry<'a> {
            version: &'a str,
            slug: &'a str,
            url: String,
            sha256: &'a str,
            size_bytes: i64,
        }
        #[derive(Serialize)]
        struct Feed<'a> {
            updates: Vec<Entry<'a>>,
        }
        let state = self.state.read().expect("airgap store");
        let updates = state
            .bundles
            .values()
            .filter(|entry| entry.expiry > Timestamp::now())
            .map(|entry| {
                let b = &entry.bundle;
                Entry {
                    version: &b.version,
                    slug: &b.slug,
                    url: format!("/updates/{}/{}", b.slug, b.filename),
                    sha256: &b.sha256,
                    size_bytes: b.size_bytes,
                }
            })
            .collect();
        String::from_utf8(marshal_go(&Feed { updates }).expect("offline update feed"))
            .expect("JSON UTF8")
            + "\n"
    }
}

pub struct Failure {
    pub status: u16,
    pub detail: String,
}
fn failed(status: u16, detail: impl Into<String>) -> Failure {
    Failure {
        status,
        detail: detail.into(),
    }
}
fn internal(_: impl std::fmt::Display) -> Failure {
    failed(500, "internal server error")
}
fn time_text((ts, offset): (Timestamp, Offset)) -> String {
    let time = ts.to_zoned(offset.to_time_zone());
    let mut text = time.strftime("%Y-%m-%dT%H:%M:%S").to_string();
    let nanos = time.subsec_nanosecond();
    if nanos > 0 {
        text.push('.');
        text.push_str(format!("{nanos:09}").trim_end_matches('0'));
    }
    if offset.seconds() == 0 {
        text.push('Z');
    } else {
        text.push_str(&time.strftime("%:z").to_string());
    }
    text
}
impl Store {
    /// The HTTP adapter already read the bounded multipart form. Go similarly
    /// holds <=100MiB in memory before validating its fields and staging bytes.
    pub fn upload(
        &self,
        slug: String,
        raw: String,
        file: Option<(String, Vec<u8>)>,
    ) -> Result<Bundle, Failure> {
        use sha2::{Digest, Sha256};
        use std::io::Write;
        use std::os::unix::fs::PermissionsExt;
        if slug.is_empty() {
            return Err(failed(400, "slug is required"));
        }
        if !valid_part(&slug) {
            return Err(failed(400, "invalid slug"));
        }
        let trust = self
            .trust
            .as_ref()
            .ok_or_else(|| failed(503, "offline update trust roots are not installed"))?;
        let (target, expiry) = Target::parse(&raw)
            .map_err(|_| failed(400, "signed offline target metadata is required"))?;
        if expiry.0 <= Timestamp::now() {
            return Err(failed(400, "signed offline target metadata is required"));
        }
        let (filename, bytes) = file.ok_or_else(|| failed(400, "file is required"))?;
        // #323: reject backslash and path-traversal filenames at upload time so
        // bundles cannot vanish on restart when load() validates valid_part().
        let trimmed = filename.trim_end_matches('/');
        let safe = if filename.is_empty() {
            "."
        } else if trimmed.is_empty() {
            "/"
        } else {
            trimmed.rsplit('/').next().unwrap_or(trimmed)
        };
        if !valid_part(safe) {
            return Err(failed(400, "invalid filename"));
        }
        let mut staged = tempfile::Builder::new()
            .prefix(".airgap-upload-")
            .tempfile_in(&self.dir)
            .map_err(internal)?;
        staged.write_all(&bytes).map_err(internal)?;
        staged.as_file().sync_all().map_err(internal)?;
        let written = bytes.len() as i64;
        let hash = format!("{:x}", Sha256::digest(&bytes));
        if target.slug != slug
            || target.filename != safe
            || target.size_bytes != written
            || target.sha256 != hash
        {
            return Err(failed(
                400,
                "offline target metadata does not match uploaded bytes",
            ));
        }
        trust
            .verify_detached(
                &target.key_id,
                &target.canonical().map_err(internal)?,
                &target.signature,
            )
            .map_err(|_| failed(400, "offline target signature verification failed"))?;
        let bundle = Bundle {
            version: target.version.clone(),
            platform: target.platform.clone(),
            slug: slug.clone(),
            filename: safe.to_owned(),
            sha256: hash,
            size_bytes: written,
            uploaded_at: time_text((Timestamp::now(), Offset::UTC)),
            metadata_version: target.metadata_version,
            expires_at: time_text(expiry),
            key_id: target.key_id.clone(),
            target_metadata: raw,
        };
        let (_, checked_expiry) = self
            .authenticate(&bundle)
            .map_err(|_| failed(400, "offline target metadata failed re-verification"))?;
        if checked_expiry.0 <= Timestamp::now() {
            return Err(failed(
                400,
                "offline target metadata failed re-verification",
            ));
        }
        let mut state = self.state.write().expect("airgap store");
        let floor = state.floor.get(&slug).copied().unwrap_or(0).max(
            state
                .bundles
                .get(&slug)
                .map(|b| b.bundle.metadata_version)
                .unwrap_or(0),
        );
        if floor != 0 && target.metadata_version <= floor {
            return Err(failed(409, "offline target metadata rollback detected"));
        }
        if !state.distinct_paths(Some(&bundle)) {
            return Err(failed(409, "conflicting offline bundle paths"));
        }
        let used = state
            .bundles
            .iter()
            .filter(|(key, _)| **key != slug)
            .fold(0i64, |n, (_, b)| n.wrapping_add(b.bundle.size_bytes));
        if written < 0 || used > (20i64 << 30) - written {
            return Err(failed(507, "air-gap update store quota exceeded"));
        }
        let capacity = rustix::fs::statfs(&self.dir).map_err(|e| {
            failed(
                507,
                format!("cannot determine air-gap update filesystem capacity: {e}"),
            )
        })?;
        let total = capacity.f_blocks.wrapping_mul(capacity.f_bsize as u64);
        let free = capacity.f_bavail.wrapping_mul(capacity.f_bsize as u64);
        if total == 0 || free.wrapping_mul(100) < total.wrapping_mul(10) {
            return Err(failed(
                507,
                "air-gap update store requires at least 10% free filesystem space",
            ));
        }
        // Persist the raised floor before the new bytes become visible; it never decreases.
        let mut raised = state.floor.clone();
        raised
            .entry(slug.clone())
            .and_modify(|floor| *floor = (*floor).max(target.metadata_version))
            .or_insert(target.metadata_version);
        write_floor(&self.dir, &raised).map_err(internal)?;
        // The disk floor is already raised: keep memory in step even if publishing fails below.
        // Test-only bug restoration (airgap-floor-memory-lags): memory only follows a publish.
        {
            state.floor = raised;
        }
        let previous = state.bundles.get(&slug).map(|b| b.bundle.filename.clone());
        let destination = self.dir.join(format!("{slug}_{safe}"));
        // #323: prepare and sync the sidecar BEFORE touching the bundle destination,
        // and back up any same-filename previous bundle so a failed sidecar publish
        // never deletes the previously served bundle.
        let data = marshal_go(&bundle).map_err(internal)?;
        let mut sidecar = tempfile::Builder::new()
            .prefix(".airgap-metadata-")
            .tempfile_in(&self.dir)
            .map_err(internal)?;
        sidecar
            .as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o640))
            .map_err(internal)?;
        sidecar.write_all(&data).map_err(internal)?;
        sidecar.as_file().sync_all().map_err(internal)?;

        let replacing_same = previous.as_deref() == Some(safe) && destination.exists();
        let backup = if replacing_same {
            let tmp = tempfile::Builder::new()
                .prefix(".airgap-backup-")
                .tempfile_in(&self.dir)
                .map_err(internal)?;
            let backup_path = tmp.into_temp_path();
            std::fs::copy(&destination, &backup_path).map_err(internal)?;
            Some(backup_path)
        } else {
            None
        };

        staged.persist(&destination).map_err(internal)?;
        if let Err(error) = sidecar
            .persist(self.dir.join(format!("{slug}.json")))
            .map_err(internal)
        {
            if let Some(backup_path) = backup {
                let _ = backup_path.persist(&destination);
            } else {
                let _ = std::fs::remove_file(&destination);
            }
            return Err(error);
        }
        drop(backup);
        state.bundles.insert(
            slug.clone(),
            Admitted {
                bundle: bundle.clone(),
                expiry: checked_expiry.0,
            },
        );
        state
            .floor
            .entry(slug.clone())
            .and_modify(|floor| *floor = (*floor).max(target.metadata_version))
            .or_insert(target.metadata_version);
        if let Some(previous) = previous.filter(|previous| previous != safe) {
            let _ = std::fs::remove_file(self.dir.join(format!("{slug}_{previous}")));
        }
        let mut candidates = state
            .bundles
            .iter()
            .filter(|(_, b)| b.bundle.platform == target.platform)
            .map(|(slug, b)| {
                (
                    slug.clone(),
                    b.bundle
                        .uploaded_at
                        .parse::<Timestamp>()
                        .map(|at| i64::try_from(at.as_nanosecond()).unwrap_or(i64::MIN))
                        .unwrap_or(i64::MIN),
                    b.bundle.metadata_version,
                )
            })
            .collect::<Vec<_>>();
        candidates.sort_by(|a, b| b.1.cmp(&a.1).then(b.2.cmp(&a.2)));
        for (slug, _, _) in candidates.into_iter().skip(3) {
            if let Some(stale) = state.bundles.remove(&slug) {
                let _ = std::fs::remove_file(
                    self.dir.join(format!("{slug}_{}", stale.bundle.filename)),
                );
                let _ = std::fs::remove_file(self.dir.join(format!("{slug}.json")));
            }
        }
        Ok(bundle)
    }
    pub fn encode_bundle(bundle: &Bundle) -> String {
        String::from_utf8(marshal_go(bundle).expect("offline update bundle")).expect("JSON UTF8")
            + "\n"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_only_indexes_and_raises_the_floor_for_the_signed_slug_sidecar() {
        use base64::{engine::general_purpose::STANDARD_NO_PAD, Engine};
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use sha2::{Digest, Sha256};

        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("updates");
        std::fs::create_dir(&dir).unwrap();
        let roots = parent.path().join("roots.json");
        let key = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let pair = Ed25519KeyPair::from_pkcs8(key.as_ref()).unwrap();
        let document = serde_json::json!({"schema_version":1,"purpose":"offline-update","keys":[{
            "id":"client","algorithm":"ed25519","public_key":STANDARD_NO_PAD.encode(pair.public_key())
        }]});
        std::fs::write(&roots, document.to_string()).unwrap();
        let payload = dir.join("desktop.arm_client.bin");
        std::fs::write(&payload, b"data").unwrap();
        let mut target = Target {
            schema_version: 1,
            metadata_version: 7,
            expires_at: "2100-01-01T00:00:00Z".into(),
            slug: "desktop.arm".into(),
            version: "1.0".into(),
            platform: "desktop".into(),
            filename: "client.bin".into(),
            size_bytes: 4,
            sha256: format!("{:x}", Sha256::digest(b"data")),
            key_id: "client".into(),
            ..Target::default()
        };
        target.signature = STANDARD_NO_PAD.encode(pair.sign(&target.canonical().unwrap()).as_ref());
        let bundle = Bundle {
            target_metadata: serde_json::to_string(&target).unwrap(),
            slug: target.slug,
            version: target.version,
            platform: target.platform,
            filename: target.filename,
            size_bytes: target.size_bytes,
            sha256: target.sha256,
            metadata_version: target.metadata_version,
            expires_at: target.expires_at,
            key_id: target.key_id,
            ..Bundle::default()
        };
        let misplaced = dir.join("other_payload.json");
        std::fs::write(&misplaced, Store::encode_bundle(&bundle)).unwrap();
        let store = Store::load(&dir, &roots).unwrap();
        assert_eq!(store.appcast(), "{\"updates\":[]}\n");
        assert!(store.file(&bundle.slug, &bundle.filename).is_none());
        assert!(store.state.read().unwrap().floor.is_empty());

        std::fs::rename(misplaced, dir.join("desktop.arm.json")).unwrap();
        let store = Store::load(&dir, &roots).unwrap();
        assert_eq!(store.file(&bundle.slug, &bundle.filename), Some(payload));
        assert_eq!(store.state.read().unwrap().floor[&bundle.slug], 7);
    }

    #[test]
    fn bundle_paths_cannot_alias_another_payload_or_sidecar() {
        let bundle = |slug: &str, filename: &str| Bundle {
            slug: slug.into(),
            filename: filename.into(),
            ..Bundle::default()
        };
        let mut state = State::default();
        let current = bundle("desktop_arm", "client.json");
        state.bundles.insert(
            current.slug.clone(),
            Admitted {
                bundle: current.clone(),
                expiry: Timestamp::MAX,
            },
        );
        assert!(state.distinct_paths(None));
        assert!(state.distinct_paths(Some(&current)));
        assert!(state.distinct_paths(Some(&bundle("desktop_arm", "next.bin"))));
        assert!(state.distinct_paths(Some(&bundle("desktop", "client.json"))));
        assert!(!state.distinct_paths(Some(&bundle("desktop", "arm.json"))));
        assert!(!state.distinct_paths(Some(&bundle("desktop_arm_client", "other.bin"))));

        let alias = bundle("desktop", "arm_client.json");
        assert!(!state.distinct_paths(Some(&alias)));
        state.bundles.insert(
            alias.slug.clone(),
            Admitted {
                bundle: alias,
                expiry: Timestamp::MAX,
            },
        );
        assert!(!state.distinct_paths(None));
    }

    #[test]
    fn rollback_floor_survives_store_path_variants() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("updates");
        std::fs::create_dir(&dir).unwrap();
        let saved = BTreeMap::from([("desktop".to_owned(), 7), ("mobile".to_owned(), 4)]);
        write_floor(&dir.join(""), &saved).unwrap();
        assert!(parent.path().join("updates.floor").is_file());
        assert_eq!(read_floor(&dir).unwrap(), saved);
        std::fs::write(dir.join(".floor"), br#"{"desktop":5,"mobile":9}"#).unwrap();
        assert_eq!(read_floor(&dir.join(".")).unwrap()["desktop"], 7);
        std::fs::write(dir.join("..floor"), br#"{"desktop":8}"#).unwrap();
        let merged = read_floor(&dir.join(".")).unwrap();
        assert_eq!(merged["desktop"], 8);
        assert_eq!(merged["mobile"], 9);
        std::fs::write(dir.join(".floor"), b"{").unwrap();
        assert!(read_floor(&dir).is_err());
    }

    #[test]
    fn valid_part_rejects_backslashes_and_traversal() {
        assert!(valid_part("desktop-2.5.0.tar.gz"));
        assert!(!valid_part(r"foo\bar.tar.gz"));
        assert!(!valid_part("../evil.tar.gz"));
        assert!(!valid_part("a/b.tar.gz"));
        assert!(!valid_part("client\0.bin"));
        assert!(!valid_part(""));
    }

    #[test]
    fn target_parse_requires_strict_rfc3339_expires_at() {
        let make = |expires_at: &str| {
            serde_json::json!({
                "schema_version": 1,
                "metadata_version": 1,
                "slug": "desktop",
                "filename": "desktop-2.5.0.tar.gz",
                "size_bytes": 123,
                "sha256": "0".repeat(64),
                "expires_at": expires_at,
            })
            .to_string()
        };
        assert!(Target::parse(&make("2100-01-01T00:00:00Z")).is_ok());
        assert!(Target::parse(&make("2100-01-01T00:00:00.5+02:00")).is_ok());
        for bad in [
            "2100-01-01T00:00:00Z[UTC]",
            "2100-01-01T00:00+00:00",
            "2100-01-01T00Z",
            "2100-01-01T00:00:00+05",
            "2100-01-01T00:00:00+0530",
            "2100-01-01T00:00:00+05:30:15",
            "2100-01-01T00:00:00,5Z",
            "2100-01-01T00:00:00.Z",
            "2100-01-01T00:00:00z",
            "2100-01-01t00:00:00Z",
            "2100-01-01 00:00:00Z",
        ] {
            assert!(Target::parse(&make(bad)).is_err(), "must reject {bad}");
        }
    }
}

//! Frozen application recovery-set envelopes and their object verification.
use crate::{digest, hex, hmac, json, store::Store, Object};
use serde::{Deserialize, Serialize};
/// Authenticated recovery envelope generation for the GA schema catalog.
pub const MANIFEST_VERSION: i32 = 2;

#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Artifact {
    pub object_key: String,
    pub size: i64,
    pub sha256: String,
}
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProtectedKey {
    pub mode: String,
    pub key_id: String,
    pub fingerprint: String,
}
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Counts {
    pub blobs: i64,
    pub blob_bytes: i64,
    pub users: i64,
    pub mailboxes: i64,
}
#[derive(Default, Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Manifest {
    pub version: i32,
    pub recovery_set_id: String,
    pub installation_id: String,
    pub timeline_id: String,
    pub source_release_id: String,
    pub schema_version: i32,
    pub created_at: String,
    pub expires_at: String,
    #[serde(deserialize_with = "crate::deserialize_object")]
    pub database: Artifact,
    #[serde(deserialize_with = "crate::deserialize_object")]
    pub database_restore_list: Artifact,
    #[serde(deserialize_with = "crate::deserialize_object")]
    pub blobs: Artifact,
    #[serde(deserialize_with = "crate::deserialize_object")]
    pub configuration: Artifact,
    #[serde(deserialize_with = "crate::deserialize_object")]
    pub protected_key_evidence: ProtectedKey,
    pub feature_toggle_sha256: String,
    #[serde(deserialize_with = "crate::deserialize_object")]
    pub counts: Counts,
    pub representative_ids: Option<Vec<String>>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Envelope {
    #[serde(deserialize_with = "crate::deserialize_object")]
    pub manifest: Manifest,
    pub manifest_sha256: String,
    pub hmac_sha256: String,
}
pub fn time(t: jiff::Timestamp) -> String {
    t.to_string()
}
pub(crate) fn digest_shape(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
pub(crate) fn stable(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
}
pub fn uuid(s: &str) -> bool {
    s.len() == 36
        && s != "00000000-0000-0000-0000-000000000000"
        && s.bytes().enumerate().all(|(i, c)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}

use jiff::{SignedDuration, Timestamp};

pub fn instant(raw: &str) -> Result<Timestamp, String> {
    // v1 writers use UTC. Exclude Temporal extensions and leap second normalization.
    if !raw.is_ascii()
        || !raw.ends_with('Z')
        || !(20..=30).contains(&raw.len())
        || raw.as_bytes()[10] != b'T'
        || raw.as_bytes()[13] != b':'
        || raw.as_bytes()[16] != b':'
        || &raw[17..19] >= "60"
        || (raw.len() > 20
            && (raw.len() == 21
                || raw.as_bytes()[19] != b'.'
                || !raw[20..raw.len() - 1].bytes().all(|b| b.is_ascii_digit())))
    {
        return Err("invalid recovery timestamp".into());
    }
    raw.parse::<Timestamp>()
        .ok()
        .filter(|t| t.as_second() > 0)
        .ok_or_else(|| "invalid recovery timestamp".into())
}

fn window(m: &Manifest) -> Result<(Timestamp, Timestamp), String> {
    let created = instant(&m.created_at)?;
    let expires = instant(&m.expires_at)?;
    if expires <= created || expires.duration_since(created) > SignedDuration::from_hours(24) {
        return Err("invalid recovery set identity or freshness".into());
    }
    Ok((created, expires))
}
pub fn check_fresh(m: &Manifest, now: Timestamp) -> Result<(), String> {
    let (created, expires) = window(m)?;
    if now.as_second() <= 0
        || created > now
        || now >= expires
        || now.duration_since(created) >= SignedDuration::from_hours(24)
    {
        return Err("recovery set is stale".into());
    }
    Ok(())
}

fn stamp(m: &Manifest) -> Result<&str, String> {
    let stamp = m
        .blobs
        .object_key
        .strip_prefix("manifests/incr-")
        .and_then(|k| k.strip_suffix(".json"))
        .ok_or("invalid immutable inventory key")?;
    let base = format!("recovery-sets/{}", m.recovery_set_id);
    if stamp.len() != 16
        || !stamp.bytes().enumerate().all(|(i, c)| match i {
            8 => c == b'T',
            15 => c == b'Z',
            _ => c.is_ascii_digit(),
        })
        || m.configuration.object_key != format!("config-{stamp}.json")
        || m.database.object_key != format!("{base}/database.dump")
        || m.database_restore_list.object_key != format!("{base}/database.list")
    {
        return Err("recovery artifact locator mismatch".into());
    }
    let utc = format!(
        "{}-{}-{}T{}:{}:{}Z",
        &stamp[..4],
        &stamp[4..6],
        &stamp[6..8],
        &stamp[9..11],
        &stamp[11..13],
        &stamp[13..15]
    );
    instant(&utc).map_err(|_| "invalid immutable inventory timestamp")?;
    Ok(stamp)
}
fn artifact_valid(a: &Artifact) -> bool {
    a.size > 0
        && digest_shape(&a.sha256)
        && !a.object_key.is_empty()
        && a.object_key.len() <= 512
        && !a.object_key.contains('\\')
        && !a.object_key.starts_with('/')
        && a.object_key
            .split('/')
            .all(|s| !matches!(s, "" | "." | ".."))
}
pub(crate) fn validate(m: &Manifest) -> Result<(), String> {
    if m.version != MANIFEST_VERSION {
        return Err("unsupported recovery set manifest version".into());
    }
    for (id, msg) in [
        (&m.recovery_set_id, "invalid recovery set id"),
        (&m.installation_id, "invalid installation id"),
        (&m.timeline_id, "invalid timeline id"),
    ] {
        if !uuid(id) {
            return Err(msg.into());
        }
    }
    window(m)?;
    stamp(m)?;
    if !stable(&m.source_release_id) || m.schema_version <= 0 {
        return Err("invalid recovery set identity or freshness".into());
    }
    if [
        m.counts.blobs,
        m.counts.blob_bytes,
        m.counts.users,
        m.counts.mailboxes,
    ]
    .iter()
    .any(|n| *n < 0)
        || !digest_shape(&m.feature_toggle_sha256)
        || m.representative_ids.as_ref().is_some_and(|v| v.len() > 64)
    {
        return Err("invalid recovery set counts".into());
    }
    if !matches!(
        m.protected_key_evidence.mode.as_str(),
        "encrypted" | "external"
    ) {
        return Err("protected-key evidence is required".into());
    }
    if !stable(&m.protected_key_evidence.key_id)
        || !digest_shape(&m.protected_key_evidence.fingerprint)
    {
        return Err("invalid protected-key evidence".into());
    }
    let mut keys = std::collections::BTreeSet::new();
    for a in [
        &m.database,
        &m.database_restore_list,
        &m.blobs,
        &m.configuration,
    ] {
        if !artifact_valid(a) {
            return Err("invalid recovery artifact".into());
        }
        if !keys.insert(&a.object_key) {
            return Err("duplicate recovery artifact key".into());
        }
    }
    let samples = m.representative_ids.as_deref().unwrap_or_default();
    let mut rest = samples;
    for (prefix, count) in [
        ("user:", m.counts.users),
        ("mailbox:", m.counts.mailboxes),
        ("blob:", m.counts.blobs),
    ] {
        let (group, remaining) = rest
            .split_at_checked(count.min(4) as usize)
            .ok_or("missing representative IDs")?;
        if group.iter().any(|s| {
            !s.strip_prefix(prefix).is_some_and(|id| {
                if prefix == "blob:" {
                    digest_shape(id)
                } else {
                    id.parse::<i64>()
                        .is_ok_and(|n| n > 0 && n.to_string() == id)
                }
            })
        }) {
            return Err("invalid representative IDs".into());
        }
        rest = remaining;
    }
    if !rest.is_empty() {
        return Err("invalid representative count".into());
    }
    let mut ids = std::collections::BTreeSet::new();
    for id in m.representative_ids.as_deref().unwrap_or_default() {
        if !stable(id) || !ids.insert(id) {
            return Err("invalid representative id evidence".into());
        }
    }
    Ok(())
}
pub fn seal(manifest: Manifest, key: &[u8]) -> Result<Envelope, String> {
    validate(&manifest)?;
    if key.len() < 32 {
        return Err("recovery set HMAC key must be at least 32 bytes".into());
    }
    let raw = json(&manifest);
    Ok(Envelope {
        manifest,
        manifest_sha256: digest(raw.as_bytes()),
        hmac_sha256: hex(&hmac(key, raw.as_bytes())),
    })
}
pub async fn artifact(store: &Store, key: &str) -> Result<Artifact, String> {
    let size = store.head(key).await?;
    let (hash, n) = store.body_digest(key).await?;
    if n != size {
        return Err("recovery artifact changed while hashing".into());
    }
    Ok(Artifact {
        object_key: key.into(),
        size: size as i64,
        sha256: hash,
    })
}
pub async fn verify_artifact(store: &Store, a: &Artifact) -> Result<(), String> {
    if !artifact_valid(a) {
        return Err("invalid recovery artifact".into());
    }
    let size = store.head(&a.object_key).await?;
    if size as i64 != a.size {
        return Err(format!("size mismatch: expected {} got {size}", a.size));
    }
    let (hash, n) = store.body_digest(&a.object_key).await?;
    if n as i64 != a.size || hash != a.sha256 {
        return Err("artifact digest mismatch".into());
    }
    Ok(())
}
#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Inventory {
    #[serde(rename = "type")]
    kind: String,
    hashes: Vec<String>,
    #[serde(default, deserialize_with = "crate::restore::unique_primary_keys")]
    primary_keys: std::collections::BTreeMap<String, String>,
    count: i64,
    total_size: i64,
    timestamp: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigEntry {
    value: String,
    encrypted: bool,
}

fn protected_value(value: &serde_json::Value) -> bool {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    // Older configurations use a string. New config-secret records wrap
    // the EK01 bytes. Decryption belongs to the isolated restore rehearsal.
    if let Some(ciphertext) = value.as_str() {
        return !ciphertext.is_empty();
    }
    value["format"] == "setjoin-config-secret"
        && value["version"] == 1
        && value["keyVersion"]
            .as_u64()
            .is_some_and(|v| (1..=u32::MAX as u64).contains(&v))
        && value["sourceKey"].as_str().is_some_and(|v| !v.is_empty())
        && value["ciphertext"].as_str().is_some_and(|s| {
            URL_SAFE_NO_PAD
                .decode(s)
                .is_ok_and(|raw| raw.len() >= 41 && raw.starts_with(b"EK01"))
        })
}

// PostgreSQL rejects NUL even in a JSONB member hidden by a later duplicate.
fn has_jsonb_nul(mut raw: &str) -> bool {
    while let Some((_, escape)) = raw.split_once('\\') {
        if escape.starts_with("u0000") {
            return true;
        }
        raw = escape.strip_prefix('\\').unwrap_or(escape);
    }
    false
}

pub(crate) struct UniqueConfig;
impl<'de> serde::de::Visitor<'de> for UniqueConfig {
    type Value = Self;
    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("configuration object")
    }
    fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self, A::Error> {
        let mut names = std::collections::BTreeSet::new();
        while let Some((key, Object(entry))) = map.next_entry::<String, Object<ConfigEntry>>()? {
            // Workers export JSONB text and the original encrypted bit.
            let value: serde_json::Value = serde_json::from_str(&entry.value)
                .map_err(|_| serde::de::Error::custom("invalid configuration JSONB text"))?;
            if key.is_empty()
                || key.contains('\0')
                || !names.insert(key)
                || has_jsonb_nul(&entry.value)
                || (entry.encrypted && !protected_value(&value))
            {
                return Err(serde::de::Error::custom(
                    "invalid or duplicate configuration entry",
                ));
            }
        }
        Ok(self)
    }
}
impl<'de> Deserialize<'de> for UniqueConfig {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        de.deserialize_map(UniqueConfig)
    }
}
async fn checked_json(store: &Store, a: &Artifact) -> Result<Vec<u8>, String> {
    let size = store.head(&a.object_key).await?;
    if size > 256 << 20 || size as i64 != a.size {
        return Err("recovery component size mismatch".into());
    }
    let raw = store.get(&a.object_key, 256 << 20).await?;
    if raw.len() as u64 != size || digest(&raw) != a.sha256 {
        return Err(format!("verify {}: artifact digest mismatch", a.object_key));
    }
    Ok(raw)
}
pub async fn verify_components(store: &Store, m: &Manifest) -> Result<(), String> {
    validate(m)?;
    for a in [&m.database, &m.database_restore_list] {
        verify_artifact(store, a)
            .await
            .map_err(|e| format!("verify {}: {e}", a.object_key))?;
    }
    // Parse the very bytes whose signed digest was checked, even if a store
    // changes a component between reads.
    let inventory = checked_json(store, &m.blobs).await?;
    let config = checked_json(store, &m.configuration).await?;
    let _: UniqueConfig =
        serde_json::from_slice(&config).map_err(|_| "invalid protected configuration")?;
    let verify = async {
        let Object(i): Object<Inventory> =
            serde_json::from_slice(&inventory).map_err(|_| "invalid blob inventory JSON")?;
        let hashes = &i.hashes;
        if i.kind != "incr" || i.timestamp != stamp(m)? {
            return Err("invalid blob inventory type".into());
        }
        if i.count != hashes.len() as i64
            || i.count != m.counts.blobs
            || i.total_size != m.counts.blob_bytes
        {
            return Err("blob inventory counts do not match recovery manifest".into());
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut total = 0i64;
        for hash in hashes {
            if !digest_shape(hash) {
                return Err("blob inventory contains invalid digest".into());
            }
            if !seen.insert(hash) {
                return Err("blob inventory contains duplicate digest".into());
            }
            let key = format!("blobs/{hash}");
            let size = store
                .head(&key)
                .await
                .map_err(|e| format!("head {key}: {e}"))?;
            let (got, n) = store
                .body_digest(&key)
                .await
                .map_err(|e| format!("read {key}: {e}"))?;
            if n != size || got != *hash {
                return Err(format!("blob {hash} failed content verification"));
            }
            total = total
                .checked_add(
                    size.try_into()
                        .map_err(|_| "blob inventory size overflow")?,
                )
                .ok_or("blob inventory size overflow")?;
        }
        if !seen.iter().take(4).map(|s| s.as_str()).eq(m
            .representative_ids
            .iter()
            .flatten()
            .filter_map(|s| s.strip_prefix("blob:")))
        {
            return Err("blob representative IDs differ from inventory".into());
        }
        if i.primary_keys
            .iter()
            .any(|(hash, key)| hash != key || !seen.contains(hash))
        {
            return Err("invalid inventory primary keys".into());
        }
        if total != i.total_size {
            return Err("blob inventory byte count does not match stored objects".into());
        }
        Ok(())
    }
    .await;
    verify.map_err(|e| format!("verify blob inventory: {e}"))
}
pub async fn commit(store: &Store, m: Manifest, key: &[u8]) -> Result<Envelope, String> {
    verify_components(store, &m).await?;
    let e = seal(m, key)?;
    store
        .put(
            &format!("recovery-sets/{}/manifest.json", e.manifest.recovery_set_id),
            json(&e).into_bytes(),
        )
        .await
        .map_err(|e| format!("write recovery set commit point: {e}"))?;
    Ok(e)
}
async fn authenticated(
    store: &Store,
    id: &str,
    key: &[u8],
    expected: &ExpectedSet<'_>,
    now: Timestamp,
) -> Result<Envelope, String> {
    if !uuid(id) {
        return Err("invalid recovery set id".into());
    }
    let raw = store
        .get(&format!("recovery-sets/{id}/manifest.json"), 1 << 20)
        .await
        .map_err(|e| format!("read recovery set: {e}"))?;
    let Object(e): Object<Envelope> =
        serde_json::from_slice(&raw).map_err(|_| "invalid recovery set envelope JSON")?;
    validate(&e.manifest)?;
    if key.len() < 32 || !digest_shape(&e.manifest_sha256) || !digest_shape(&e.hmac_sha256) {
        return Err("invalid recovery set envelope".into());
    }
    let bytes = json(&e.manifest);
    if digest(bytes.as_bytes()) != e.manifest_sha256 {
        return Err("recovery set manifest digest mismatch".into());
    }
    let signature = (0..64)
        .step_by(2)
        .map(|i| u8::from_str_radix(&e.hmac_sha256[i..i + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "invalid HMAC")?;
    ring::hmac::verify(
        &ring::hmac::Key::new(ring::hmac::HMAC_SHA256, key),
        bytes.as_bytes(),
        &signature,
    )
    .map_err(|_| "recovery set HMAC mismatch")?;
    check_fresh(&e.manifest, now)?;
    if e.manifest.installation_id != expected.installation_id {
        return Err("recovery set installation mismatch".into());
    }
    if e.manifest.timeline_id != expected.timeline_id {
        return Err("recovery set timeline mismatch".into());
    }
    if e.manifest.recovery_set_id != id {
        return Err("recovery set manifest does not match the requested recovery set id".into());
    }
    if e.manifest.schema_version != expected.schema_version
        || e.manifest.source_release_id != expected.source_release_id
        || expected
            .manifest_digest
            .is_some_and(|d| d != e.manifest_sha256)
    {
        return Err("recovery set source or registration mismatch".into());
    }
    Ok(e)
}

pub struct Keys<'a> {
    pub hmac: &'a [u8],
    pub protected_id: &'a str,
    pub protected_key: &'a [u8],
}
#[derive(Clone, Copy)]
pub struct ExpectedSet<'a> {
    pub recovery_set_id: &'a str,
    pub installation_id: &'a str,
    pub timeline_id: &'a str,
    pub source_release_id: &'a str,
    pub schema_version: i32,
    pub manifest_digest: Option<&'a str>,
}
pub struct VerifiedSet(Envelope);
impl VerifiedSet {
    pub fn envelope(&self) -> &Envelope {
        &self.0
    }
    pub fn check_fresh(&self, now: Timestamp) -> Result<(), String> {
        check_fresh(&self.0.manifest, now)
    }
}

/// The caller supplies its trusted clock and rechecks it after I/O and
/// immediately before using this result to authorize a transition.
pub async fn verify_for_context(
    store: &Store,
    keys: Keys<'_>,
    expected: ExpectedSet<'_>,
    now: Timestamp,
) -> Result<VerifiedSet, String> {
    let e = authenticated(store, expected.recovery_set_id, keys.hmac, &expected, now).await?;
    let key = &e.manifest.protected_key_evidence;
    if keys.protected_key.len() < 32
        || key.key_id != keys.protected_id
        || key.fingerprint != digest(keys.protected_key)
    {
        return Err("protected configuration key does not match recovery-set evidence".into());
    }
    verify_components(store, &e.manifest).await?;
    Ok(VerifiedSet(e))
}

#[cfg(test)]
pub(crate) mod tests;

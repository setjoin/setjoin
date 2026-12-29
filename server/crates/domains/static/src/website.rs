//! Operator build validation and representation negotiation. HTTP framing belongs to the gateway.
use crate::asset_guard;
use serde::Deserialize;
use setjoin_http_wire::input::{parse_json, Object};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::{Path, PathBuf};

pub const MANIFEST: &str = "static-representations.v1.json";
#[derive(Clone, Deserialize, Default)]
pub struct Sidecar {
    pub path: String,
    pub bytes: i64,
    pub sha256: String,
}
#[derive(Clone, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct Asset {
    pub path: String,
    pub identity_bytes: i64,
    pub identity_sha256: String,
    #[serde(default, deserialize_with = "decode_representations")]
    pub representations: Option<HashMap<String, Sidecar>>,
}

fn decode_representations<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<HashMap<String, Sidecar>>, D::Error> {
    let entries = Option::<HashMap<String, Object<Sidecar>>>::deserialize(deserializer)?;
    Ok(entries.map(|map| map.into_iter().map(|(k, Object(v))| (k, v)).collect()))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Manifest {
    schema_version: i64,
    build_id: String,
    assets: Vec<Object<Asset>>,
}
pub struct Website {
    pub root: PathBuf,
    assets: HashMap<String, Asset>,
}
impl Website {
    pub fn load(root: &Path) -> Result<Self, String> {
        let root = std::path::absolute(root).map_err(|e| e.to_string())?;
        // A trailing separator can make even symlink_metadata follow a directory link.
        let root = root.components().collect::<PathBuf>();
        let manifest_path = asset_guard::checked_path(&root, &format!("/{MANIFEST}"))
            .ok_or("invalid static representation manifest path")?;
        let bytes = std::fs::read(manifest_path)
            .map_err(|e| format!("read static representation manifest: {e}"))?;
        let Object(manifest) = parse_json::<Object<Manifest>>(&bytes)
            .map_err(|e| format!("decode static representation manifest: {e:?}"))?;
        let version_path = asset_guard::checked_path(&root, "/_app/version.json")
            .ok_or("invalid webmail build version path")?;
        let version = parse_json::<serde_json::Value>(
            &std::fs::read(version_path).map_err(|e| format!("read webmail build version: {e}"))?,
        )
        .map_err(|e| format!("decode webmail build version: {e:?}"))?;
        if manifest.schema_version != 1
            || manifest.build_id.is_empty()
            || version["version"].as_str() != Some(&manifest.build_id)
        {
            return Err("static representation manifest does not match the webmail build".into());
        }
        let mut assets = HashMap::new();
        let mut declared = HashSet::new();
        for Object(asset) in manifest.assets {
            let path = asset.path.clone();
            if path == format!("/{MANIFEST}") || assets.contains_key(&path) {
                return Err("invalid or duplicate static identity path".into());
            }
            verify(&root, &path, asset.identity_bytes, &asset.identity_sha256)?;
            if let Some(representations) = &asset.representations {
                for (coding, sidecar) in representations {
                    let suffix = match coding.as_str() {
                        "br" => ".br",
                        "gzip" => ".gz",
                        _ => return Err("unsupported static encoding".into()),
                    };
                    if sidecar.path != format!("{path}{suffix}")
                        || sidecar.bytes <= 0
                        || sidecar.bytes >= asset.identity_bytes
                    {
                        return Err("misbound static sidecar".into());
                    }
                    verify(&root, &sidecar.path, sidecar.bytes, &sidecar.sha256)?;
                    declared.insert(sidecar.path.clone());
                }
            }
            assets.insert(path, asset);
        }
        fn walk(
            root: &Path,
            path: &Path,
            assets: &HashMap<String, Asset>,
            declared: &HashSet<String>,
        ) -> Result<(), String> {
            let meta = asset_guard::visible_metadata(path).ok_or("invalid webmail build entry")?;
            if meta.is_dir() {
                for entry in std::fs::read_dir(path).map_err(|e| e.to_string())? {
                    walk(
                        root,
                        &entry.map_err(|e| e.to_string())?.path(),
                        assets,
                        declared,
                    )?;
                }
                return Ok(());
            }
            let relative = path
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .to_str()
                .ok_or("invalid webmail build filename")?;
            #[cfg(windows)]
            let relative = relative.replace('\\', "/");
            let url = format!("/{relative}");
            if url.ends_with(".br") || url.ends_with(".gz") {
                if !declared.contains(&url) {
                    return Err(format!("undeclared static sidecar {url}"));
                }
            } else if url != format!("/{MANIFEST}") && !assets.contains_key(&url) {
                return Err(format!("undeclared static identity {url}"));
            }
            Ok(())
        }
        walk(&root, &root, &assets, &declared)?;
        Ok(Self { root, assets })
    }
    pub fn record(&self, path: &str) -> Asset {
        self.identity(path).cloned().unwrap_or_default()
    }
    pub(super) fn identity(&self, path: &str) -> Option<&Asset> {
        self.assets.get(path)
    }
}
fn verify(root: &Path, path: &str, size: i64, hash: &str) -> Result<(), String> {
    if size < 0 || hash.len() != 64 {
        return Err("invalid size or SHA-256".into());
    }
    let path = asset_guard::checked_path(root, path).ok_or("invalid static file path")?;
    let mut file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut digest = Sha256::new();
    let mut count = 0;
    let mut bytes = [0; 65536];
    loop {
        let n = file.read(&mut bytes).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        digest.update(&bytes[..n]);
        count += n as i64;
    }
    if count != size || format!("{:x}", digest.finalize()) != hash {
        return Err("static size or SHA-256 mismatch".into());
    }
    Ok(())
}
/// The gateway has already decoded the request. Preserve the SPA root and slash alias.
pub fn contained(path: &str) -> Option<String> {
    if path == "/" {
        return Some(path.into());
    }
    let path = path.strip_suffix('/').unwrap_or(path);
    asset_guard::relative(path)?;
    Some(path.into())
}
#[derive(Clone)]
pub struct Representation {
    pub coding: &'static str,
    pub path: String,
    pub hash: String,
}

fn encoding_weight(parameter: &str) -> f64 {
    let Some(value) = parameter.trim_matches([' ', '\t']).strip_prefix("q=") else {
        return 0.;
    };
    let (whole, fraction) = value.split_once('.').unwrap_or((value, ""));
    if fraction.len() > 3 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return 0.;
    }
    match whole {
        "1" if fraction.bytes().all(|b| b == b'0') => 1.,
        "0" | "" => value.parse().unwrap_or(0.), // Also accept leading-dot weights such as .4.
        _ => 0.,
    }
}

pub fn choose(asset: &Asset, header: &str, range: bool) -> Option<Representation> {
    // An unknown type must never reach the gateway's content sniffing fallback.
    response_type(&asset.path)?;
    let mut values: HashMap<String, f64> = HashMap::new();
    for item in header.to_lowercase().split(',') {
        let (name, q) = match item.split_once(';') {
            Some((name, parameter)) => (name, encoding_weight(parameter)),
            None => (item, 1.),
        };
        let name = match name.trim() {
            "" => continue,
            "x-gzip" => "gzip", // RFC 9110 §8.4.1.3
            name => name,
        };
        match values.get_mut(name) {
            Some(old) => {
                if q > *old {
                    *old = q;
                }
            }
            None => {
                values.insert(name.into(), q);
            }
        }
    }
    let quality = |name: &str| -> f64 {
        if let Some(q) = values.get(name) {
            *q
        } else if name != "identity" {
            *values.get("*").unwrap_or(&0.)
        } else if header.trim().is_empty() {
            1.
        } else if values.get("*") == Some(&0.) {
            0.
        } else {
            0.000001
        }
    };
    let identity = Representation {
        coding: "identity",
        path: asset.path.clone(),
        hash: asset.identity_sha256.clone(),
    };
    if range {
        return (quality("identity") > 0.).then_some(identity);
    }
    let mut choices = vec![(quality("identity"), 1, identity)];
    for (coding, rank) in [("br", 3), ("gzip", 2)] {
        if let Some(sidecar) = asset.representations.as_ref().and_then(|r| r.get(coding)) {
            choices.push((
                quality(coding),
                rank,
                Representation {
                    coding,
                    path: sidecar.path.clone(),
                    hash: sidecar.sha256.clone(),
                },
            ));
        }
    }
    choices.sort_by(|a, b| {
        if a.0 == b.0 {
            b.1.cmp(&a.1)
        } else {
            b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal)
        }
    });
    let (q, _, choice) = choices.remove(0);
    if q <= 0. {
        None
    } else {
        Some(choice)
    }
}
/// Mounted catch-all compatibility policy. Stage B derives its cache header in asset_guard.
pub fn cache(path: &str) -> &'static str {
    if path.starts_with("/_app/immutable/") {
        "public, max-age=31536000, immutable"
    } else if matches!(
        path,
        "/index.html"
            | "/service-worker.js"
            | "/critical-shell.v1.json"
            | "/static-representations.v1.json"
            | "/manifest.webmanifest"
            | "/_app/version.json"
    ) {
        "no-cache"
    } else {
        "public, max-age=3600"
    }
}
/// The mounted responder also serves directly requested gzip sidecars.
fn response_type(path: &str) -> Option<&'static str> {
    if path.ends_with(".gz") {
        asset_guard::relative(path)?;
        return Some("application/gzip");
    }
    asset_guard::media_type(path)
}

pub fn content_type(path: &str) -> Option<String> {
    response_type(path).map(str::to_owned)
}

/// The existing public first-boot predicate: disclose only whether setup is
/// required, never an identity row. Go serves normally on a database error.
pub async fn needs_setup(factory: &setjoin_authz::principals::TxFactory) -> bool {
    factory
        .run_public_read_contract(&crate::sql::WEBSITE_NEEDS_SETUP, &[])
        .await
        .is_ok_and(|rows| {
            rows.first()
                .and_then(|r| r.try_get::<_, bool>(0).ok())
                .is_some_and(|has_users| !has_users)
        })
}

/// Route-specific cache policy for static representations. When a request falls
/// back to the SPA shell (`/index.html`), never inherit a long-lived `max-age=`
/// policy from an unmatched API/asset prefix (#223).
pub fn request_cache(original: &str, resolved: &str) -> &'static str {
    let spa_fallback = resolved == "/index.html" && original != "/index.html" && original != "/";
    let prefix = |p: &str| {
        original == p
            || original
                .strip_prefix(p)
                .is_some_and(|tail| p.ends_with('/') || tail.starts_with('/'))
    };
    for (p, value, exact, suffix) in [
        (
            "/favicon.ico",
            "public, max-age=604800, immutable",
            false,
            "",
        ),
        (
            "/chat/unfurl/image/",
            "private, max-age=31536000, immutable",
            false,
            "",
        ),
        (
            "/jmap/download/",
            "private, max-age=31536000, immutable, no-transform",
            false,
            "",
        ),
        ("/blobs/", "private, max-age=31536000, immutable", false, ""),
        (
            "/api/fonts/",
            "public, max-age=31536000, immutable",
            false,
            "",
        ),
        (
            "/.well-known/autoconfig/",
            "public, max-age=86400",
            false,
            "",
        ),
        ("/.well-known/setjoin", "public, max-age=3600", false, ""),
        ("/updates/appcast", "public, max-age=300", true, ""),
        ("/downloads", "public, max-age=3600", true, ""),
        ("/api/openapi.yaml", "public, max-age=300", true, ""),
        ("/api/openapi.json", "public, max-age=300", true, ""),
        (
            "/api/redoc.standalone.js",
            "public, max-age=86400",
            true,
            "",
        ),
        ("/api/logo.svg", "public, max-age=86400", true, ""),
        ("/jmap/eventsource", "no-cache", false, ""),
        (
            "/mail-attachment/",
            "private, max-age=31536000, immutable, no-transform",
            false,
            "",
        ),
        (
            "/admin/identity/v2/diagnostics/",
            "private, no-store",
            false,
            "/download",
        ),
        ("/admin/identity/v2/", "private, no-cache", false, ""),
    ] {
        if (if exact { original == p } else { prefix(p) }) && original.ends_with(suffix) {
            if spa_fallback && value.contains("max-age=") {
                return cache(resolved);
            }
            return value;
        }
    }
    cache(resolved)
}

#[cfg(test)]
mod request_cache_tests {
    use super::request_cache;

    #[test]
    fn spa_fallback_never_inherits_long_lived_cache_headers() {
        assert_eq!(
            request_cache("/chat/unfurl/image/phantom", "/index.html"),
            "no-cache"
        );
        assert_eq!(
            request_cache("/jmap/download/phantom", "/index.html"),
            "no-cache"
        );
        assert_eq!(request_cache("/blobs/phantom", "/index.html"), "no-cache");
        assert_eq!(
            request_cache("/mail-attachment/phantom", "/index.html"),
            "no-cache"
        );
        assert_eq!(
            request_cache("/admin/identity/v2/people", "/index.html"),
            "private, no-cache"
        );
        assert_eq!(
            request_cache("/favicon.ico", "/favicon.ico"),
            "public, max-age=604800, immutable"
        );
    }
}

//! Stage B admission for assets in a verified, read-only webmail release.
//! The caller streams the returned handle and applies the headers to that response.

use crate::website::{self, Website};
use std::fs::{self, File, Metadata};
use std::path::{Path, PathBuf};

#[derive(Debug, PartialEq, Eq)]
pub enum Rejection {
    NotFound,
    NotAcceptable,
}

#[derive(Debug)]
pub struct GuardedAsset {
    pub file: File,
    pub headers: [(&'static str, &'static str); 3],
    pub coding: &'static str,
    pub sha256: String,
}

/// Takes the original URL path without a query. No decoding, SPA fallback or direct
/// sidecar access. The operator must keep the tree immutable for the website's lifetime.
pub fn open(
    site: &Website,
    path: &str,
    accept_encoding: &str,
    range: bool,
) -> Result<GuardedAsset, Rejection> {
    let mime = media_type(path).ok_or(Rejection::NotFound)?;
    let asset = site.identity(path).ok_or(Rejection::NotFound)?;
    let selected =
        website::choose(asset, accept_encoding, range).ok_or(Rejection::NotAcceptable)?;
    let identity = checked_path(&site.root, path).ok_or(Rejection::NotFound)?;
    let file_path = if selected.coding == "identity" {
        identity
    } else {
        checked_path(&site.root, &selected.path).ok_or(Rejection::NotFound)?
    };
    let file = File::open(file_path).map_err(|_| Rejection::NotFound)?;
    Ok(GuardedAsset {
        file,
        headers: [
            ("Content-Type", mime),
            ("X-Content-Type-Options", "nosniff"),
            ("Cache-Control", cache_control(path, mime)),
        ],
        coding: selected.coding,
        sha256: selected.hash,
    })
}

fn valid_segment(segment: &str) -> bool {
    if segment.is_empty()
        || segment.starts_with('.')
        || segment.ends_with(['.', ' '])
        || segment.contains(['\\', ':', '%', '?', '#'])
        || segment.chars().any(char::is_control)
    {
        return false;
    }
    // Device names retain their special meaning on Windows even with an extension.
    let stem = segment
        .split_once('.')
        .map_or(segment, |(stem, _)| stem)
        .trim_end();
    if !(3..=7).contains(&stem.len()) {
        return true;
    }
    let name = stem.to_ascii_uppercase();
    !matches!(
        name.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) && !name
        .strip_prefix("COM")
        .or_else(|| name.strip_prefix("LPT"))
        .is_some_and(|n| {
            matches!(n, "\u{b9}" | "\u{b2}" | "\u{b3}")
                || (n.len() == 1 && n.bytes().all(|b| b.is_ascii_digit()))
        })
}

/// Check the original components before Path can normalize them or replace the root.
pub(super) fn relative(path: &str) -> Option<&str> {
    let relative = path.strip_prefix('/')?;
    relative.split('/').all(valid_segment).then_some(relative)
}

pub(super) fn visible_metadata(path: &Path) -> Option<Metadata> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.is_symlink() {
        return None;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const HIDDEN: u32 = 0x2;
        const REPARSE_POINT: u32 = 0x400;
        if meta.file_attributes() & (HIDDEN | REPARSE_POINT) != 0 {
            return None;
        }
    }
    Some(meta)
}

/// Check each parent before looking up its children, including for startup metadata.
pub(super) fn checked_path(root: &Path, path: &str) -> Option<PathBuf> {
    let relative = relative(path)?;
    let mut file = root.to_path_buf();
    for part in relative.split('/') {
        if !visible_metadata(&file)?.is_dir() {
            return None;
        }
        file.push(part);
    }
    visible_metadata(&file)?.is_file().then_some(file)
}

pub(super) fn media_type(path: &str) -> Option<&'static str> {
    let extension = Path::new(relative(path)?).extension()?.to_str()?;
    Some(match extension.to_ascii_lowercase().as_str() {
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "webmanifest" => "application/manifest+json",
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "text/xml; charset=utf-8",
        "svg" => "image/svg+xml",
        "ico" => "image/x-icon",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "pdf" => "application/pdf",
        "wasm" => "application/wasm",
        "tflite" => "application/octet-stream",
        "woff" => "font/woff",
        "woff2" => "font/woff2",
        "ttf" => "font/ttf",
        "otf" => "font/otf",
        _ => return None,
    })
}

fn cache_control(path: &str, mime: &str) -> &'static str {
    if matches!(
        mime,
        "text/html; charset=utf-8" | "application/json" | "application/manifest+json"
    ) || path == "/service-worker.js"
    {
        return "no-cache";
    }
    let Some(name) = path.strip_prefix("/_app/immutable/") else {
        return "public, max-age=3600";
    };
    if fingerprinted(name) {
        "public, max-age=31536000, immutable"
    } else {
        "no-cache"
    }
}

fn fingerprinted(name: &str) -> bool {
    let filename = name.rsplit('/').next().unwrap_or_default();
    let Some((stem, _)) = filename.rsplit_once('.') else {
        return false;
    };
    // Recognize mixed-case Rollup IDs only in SvelteKit output directories.
    let token = stem.rsplit_once('.').map_or(stem, |(_, token)| token);
    let rollup = match name.split_once('/') {
        Some(("chunks", _)) => true,
        Some(("assets" | "nodes" | "entry", _)) => token != stem,
        _ => false,
    };
    if rollup
        && token.len() == 8
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        && token.bytes().any(|b| b.is_ascii_uppercase())
        && token.bytes().any(|b| b.is_ascii_lowercase())
    {
        return true;
    }
    stem.rsplit_once(['.', '-']).is_some_and(|(prefix, hash)| {
        !prefix.is_empty()
            && (8..=64).contains(&hash.len())
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::io::Read;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn paths_are_rejected_before_normalization_or_decoding() {
        for path in [
            "",
            "app.js",
            "//host/file.js",
            "/a//b.js",
            "/a/./b.js",
            "/a/../b.js",
            "/..",
            "/.env.js",
            "/.git/config.js",
            "/a/.secret/b.js",
            "/a/.. /b.js",
            "/%2e%2E/x.js",
            "/%252e%252e/x.js",
            "/a%2fb.js",
            "/a%5Cb.js",
            "/%zz.js",
            "/a\\b.js",
            "/C:/app.js",
            "/a.js:stream.js",
            "/nul.js",
            "/com1.js",
            "/a\0.js",
            "/a\r\n.js",
            "/a.js?x=.css",
            "/a.js#x",
            "/a./b.js",
        ] {
            assert_eq!(relative(path), None, "{path:?}");
            assert_eq!(website::contained(path), None, "{path:?}");
        }
        assert_eq!(website::contained("/").as_deref(), Some("/"));
        assert_eq!(
            website::contained("/settings/").as_deref(),
            Some("/settings")
        );
        assert_eq!(relative("/app.js/"), None);
    }

    #[test]
    fn only_known_identity_extensions_have_a_type() {
        for (path, mime) in [
            ("/index.html", "text/html; charset=utf-8"),
            ("/a.CSS", "text/css; charset=utf-8"),
            ("/a.mjs", "text/javascript; charset=utf-8"),
            ("/a.svg", "image/svg+xml"),
            ("/a.woff2", "font/woff2"),
            ("/a.wasm", "application/wasm"),
            ("/manifest.webmanifest", "application/manifest+json"),
            ("/model.tflite", "application/octet-stream"),
        ] {
            assert_eq!(media_type(path), Some(mime));
            assert_eq!(website::content_type(path).as_deref(), Some(mime));
        }
        for path in [
            "/readme",
            "/a.js.exe",
            "/a.php",
            "/a.js.map",
            "/a.js.br",
            "/a.js.gz",
        ] {
            assert_eq!(media_type(path), None);
        }
        let unknown = website::Asset {
            path: "/a.php".into(),
            ..Default::default()
        };
        assert!(website::choose(&unknown, "", false).is_none());
    }

    #[test]
    fn immutable_is_limited_to_fingerprinted_build_assets_for_one_year() {
        let cache = |path: &str| cache_control(path, media_type(path).unwrap());
        let year = "public, max-age=31536000, immutable";
        for length in [7, 8, 64, 65] {
            let path = format!("/_app/immutable/app.{}.js", "a".repeat(length));
            let expected = if matches!(length, 8 | 64) {
                year
            } else {
                "no-cache"
            };
            assert_eq!(cache(&path), expected);
        }
        assert_eq!(cache("/_app/immutable/chunks/Bn5-Y_z0.js"), year);
        assert_eq!(cache("/_app/immutable/theme-0123abcd.css"), year);
        for path in [
            "/index.html",
            "/_app/version.json",
            "/service-worker.js",
            "/manifest.webmanifest",
            "/_app/immutable/app.js",
            "/_app/immutable/app.abcdefgh.js",
            "/_app/immutable/abcde123/app.js",
            "/_app/immutable/app.abcde123.debug.js",
            "/_app/immutable/index.abcdef12.html",
            "/_app/immutable/meta.abcdef12.json",
        ] {
            assert_eq!(cache(path), "no-cache", "{path}");
        }
        assert_eq!(
            cache("/_app/immutable-other/a.abcde123.js"),
            "public, max-age=3600"
        );
    }

    const JS: &str = "/_app/immutable/app.0123abcd.js";
    struct Build(PathBuf);

    impl Build {
        fn new() -> Self {
            Self::with_version(r#"{"version":"v1"}"#)
        }

        fn with_version(version: &str) -> Self {
            static NEXT: AtomicUsize = AtomicUsize::new(0);
            let id = NEXT.fetch_add(1, Ordering::Relaxed);
            let root =
                std::env::temp_dir().join(format!("setjoin-assets-{}-{id}", std::process::id()));
            fs::create_dir(&root).unwrap();
            let build = Self(root);
            fs::create_dir_all(build.0.join("_app/immutable")).unwrap();
            let mut assets = Vec::new();
            for (path, body) in [
                ("/_app/version.json", version),
                (JS, "const value = 1;"),
                ("/unknown.php", "text"),
            ] {
                fs::write(build.0.join(&path[1..]), body).unwrap();
                let mut asset = json!({
                    "path": path, "identityBytes": body.len(),
                    "identitySha256": format!("{:x}", Sha256::digest(body.as_bytes()))
                });
                if path == JS {
                    fs::write(build.0.join(format!("{}.br", &path[1..])), b"br").unwrap();
                    asset["representations"] = json!({"br": {
                        "path": format!("{path}.br"), "bytes": 2,
                        "sha256": format!("{:x}", Sha256::digest(b"br"))
                    }});
                }
                assets.push(asset);
            }
            let manifest = json!({"schemaVersion": 1, "buildId": "v1", "assets": assets});
            fs::write(build.0.join(website::MANIFEST), manifest.to_string()).unwrap();
            build
        }
    }

    impl Drop for Build {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn duplicate_build_version_and_sidecar_keys_refuse_startup() {
        let build = Build::with_version(r#"{"version":"old","versi\u006fn":"v1"}"#);
        assert!(Website::load(&build.0).is_err());

        let build = Build::new();
        let path = build.0.join(website::MANIFEST);
        let manifest = fs::read_to_string(&path).unwrap();
        let duplicate = manifest.replace(
            r#""br":"#,
            r#""br":{"path":"/wrong.br","bytes":2,"sha256":""},"b\u0072":"#,
        );
        fs::write(path, duplicate).unwrap();
        assert!(Website::load(&build.0).is_err());
    }

    #[test]
    fn empty_sidecars_refuse_startup_even_with_matching_digests() -> Result<(), std::io::Error> {
        for (coding, suffix) in [("br", ".br"), ("gzip", ".gz")] {
            let build = Build::new();
            let path = build.0.join(website::MANIFEST);
            let mut manifest: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
            let sidecar = format!("{JS}{suffix}");
            fs::write(build.0.join(&sidecar[1..]), b"")?;
            manifest["assets"][1]["representations"][coding] = json!({
                "path": sidecar, "bytes": 0,
                "sha256": format!("{:x}", Sha256::digest(b""))
            });
            fs::write(path, manifest.to_string())?;
            assert_eq!(
                Website::load(&build.0).err().as_deref(),
                Some("misbound static sidecar"),
                "{coding}"
            );
        }
        Ok(())
    }

    #[test]
    fn positional_manifest_asset_and_sidecar_refuse_startup() {
        let build = Build::new();
        let path = build.0.join(website::MANIFEST);
        let bytes = fs::read(&path).unwrap();
        for (pointer, fields) in [
            ("", &["schemaVersion", "buildId", "assets"][..]),
            (
                "/assets/1",
                &["path", "identityBytes", "identitySha256", "representations"],
            ),
            ("/assets/1/representations/br", &["path", "bytes", "sha256"]),
        ] {
            let mut manifest: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let row = manifest.pointer_mut(pointer).unwrap();
            let values = fields.iter().map(|&field| row[field].clone()).collect();
            *row = serde_json::Value::Array(values);
            fs::write(&path, manifest.to_string()).unwrap();
            assert!(Website::load(&build.0).is_err(), "{pointer}");
        }
    }

    #[test]
    fn even_declared_dotfiles_and_directories_are_denied() {
        let build = Build::new();
        assert!(checked_path(&build.0, "/_app/immutable").is_none());
        let manifest = build.0.join(website::MANIFEST);
        let contents = fs::read_to_string(&manifest).unwrap();
        fs::rename(build.0.join("unknown.php"), build.0.join(".hidden.js")).unwrap();
        fs::write(manifest, contents.replace("/unknown.php", "/.hidden.js")).unwrap();
        assert!(Website::load(&build.0).is_err());
    }

    #[test]
    fn headers_follow_the_identity_and_the_handle_follows_negotiation() {
        let build = Build::new();
        let site = Website::load(&build.0).unwrap();
        let mut asset = open(&site, JS, "br", false).unwrap();
        assert_eq!(
            asset.headers,
            [
                ("Content-Type", "text/javascript; charset=utf-8"),
                ("X-Content-Type-Options", "nosniff"),
                ("Cache-Control", "public, max-age=31536000, immutable"),
            ]
        );
        assert_eq!(asset.coding, "br");
        let mut body = Vec::new();
        asset.file.read_to_end(&mut body).unwrap();
        assert_eq!(body, b"br");
        assert_eq!(asset.sha256, format!("{:x}", Sha256::digest(&body)));
        assert_eq!(open(&site, JS, "br", true).unwrap().coding, "identity");
        assert_eq!(
            open(&site, JS, "*;q=0", false).unwrap_err(),
            Rejection::NotAcceptable
        );
        fs::write(build.0.join("late.js"), "late").unwrap();
        for path in [
            "/late.js",
            "/unknown.php",
            "/.hidden.js",
            &format!("{JS}.br"),
        ] {
            assert_eq!(
                open(&site, path, "", false).unwrap_err(),
                Rejection::NotFound
            );
        }
    }

    #[test]
    fn nan_weight_cannot_select_identity_or_override_a_valid_coding() {
        let build = Build::new();
        let site = Website::load(&build.0).unwrap();
        let with_br = "identity;q=NaN, br";
        for (header, range) in [
            ("identity;q=NaN", false),
            ("*;q=NaN", false),
            ("*;q=NaN", true),
            (with_br, true),
        ] {
            assert_eq!(
                open(&site, JS, header, range).unwrap_err(),
                Rejection::NotAcceptable,
                "{header}, range={range}"
            );
        }
        assert_eq!(open(&site, JS, with_br, false).unwrap().coding, "br");
    }

    #[cfg(unix)]
    #[test]
    fn links_are_denied_at_startup_and_when_reopening_verified_files() {
        use std::os::unix::fs::symlink;

        let outer = Build::new();
        let inner = Build::new();
        let link = outer.0.join("root");
        symlink(&inner.0, &link).unwrap();
        assert!(Website::load(&link).is_err());
        assert!(Website::load(&link.join("")).is_err());

        for target in [
            website::MANIFEST,
            "_app",
            "_app/version.json",
            &JS[1..],
            &format!("{}.br", &JS[1..]),
        ] {
            let build = Build::new();
            let site = Website::load(&build.0).unwrap();
            let path = build.0.join(target);
            let original = build.0.join("original");
            fs::rename(&path, &original).unwrap();
            symlink(&original, &path).unwrap();
            assert!(checked_path(&build.0, &format!("/{target}")).is_none());
            assert!(Website::load(&build.0).is_err());
            if target == "_app" || target.ends_with(".js") || target.ends_with(".br") {
                let accept = if target.ends_with(".br") { "br" } else { "" };
                assert_eq!(
                    open(&site, JS, accept, false).unwrap_err(),
                    Rejection::NotFound
                );
            }
        }
    }
}

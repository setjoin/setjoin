//! Offline qualification of PdfSet shell assets (#1521, #1533) and the shared
//! web/desktop collaboration accessibility bundle (#1195). No rollout, access
//! grant, caption activation or HTTP header change occurs here.
//!
//! Supply integrity pins from the reviewed release independently of the bytes
//! being checked. Use the same path and integrity on the external script and
//! on Fetch requests for WASM and JSON. SRI alone cannot enable WASM compilation.

use crate::asset_guard;
use serde::Deserialize;
use setjoin_http_wire::input::{parse_json, Object};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

const MAX_PATH_BYTES: usize = 1024;
const MAX_SCRIPT_BYTES: usize = 4 * 1024 * 1024;
const MAX_WASM_BYTES: usize = 64 * 1024 * 1024;
const MAX_BUNDLE_BYTES: usize = 32 * 1024;
const MAX_LABEL_BYTES: usize = 256;
const SHA256_SRI_LEN: usize = "sha256-".len() + 44;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    AssetPath,
    AssetSize,
    Integrity,
    InvalidScript,
    InvalidWasmHeader,
    ContentSecurityPolicy,
    BundleSchema,
    InaccessibleControls,
    InvalidLabel,
    AmbiguousLabel,
}

/// Original root-relative URL (up to 1024 ASCII bytes), decoded identity bytes
/// and one canonical padded SHA-256 SRI token. Never supply a compressed sidecar.
#[derive(Clone, Copy)]
pub struct Asset<'a> {
    pub path: &'a str,
    pub bytes: &'a [u8],
    pub integrity: &'a str,
}

impl Asset<'_> {
    fn check(self, mime: &str, limit: usize) -> Result<(), Rejection> {
        if self.path.len() > MAX_PATH_BYTES
            || !self
                .path
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
            || asset_guard::media_type(self.path) != Some(mime)
        {
            return Err(Rejection::AssetPath);
        }
        if self.bytes.is_empty() || self.bytes.len() > limit {
            return Err(Rejection::AssetSize);
        }
        // Exact equality also excludes multiple tokens, options, noncanonical
        // padding, whitespace and attempts to inject another CSP source.
        if self.integrity.len() != SHA256_SRI_LEN || self.integrity != sha256_sri(self.bytes) {
            return Err(Rejection::Integrity);
        }
        Ok(())
    }
}

/// RFC 4648 standard Base64. A SHA-256 digest always has one padding character.
fn sha256_sri(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut padded = [0u8; 33];
    padded[..32].copy_from_slice(&Sha256::digest(bytes));
    let mut sri = String::with_capacity(SHA256_SRI_LEN);
    sri.push_str("sha256-");
    for &[a, b, c] in padded.as_chunks::<3>().0 {
        let bits = u32::from_be_bytes([0, a, b, c]);
        for shift in [18u32, 12, 6, 0] {
            sri.push(char::from(ALPHABET[((bits >> shift) & 63) as usize]));
        }
    }
    sri.pop();
    sri.push('=');
    sri
}

#[derive(Clone, Copy)]
pub struct ShellManifest<'a> {
    /// Self-contained UTF-8 JS or MJS entry point up to 4 MiB.
    pub dom_script: Asset<'a>,
    /// Absent for Phase A. Only the trusted host may opt into Phase B
    /// qualification with a WASM v1 binary up to 64 MiB.
    pub wasm_viewport: Option<Asset<'a>>,
}

impl ShellManifest<'_> {
    /// Build the complete policy for the isolated shell. Both modes pin the
    /// DOM script. Only the viewport mode adds the WASM compilation keyword,
    /// exclusively to script-src. The host separately isolates the renderer.
    pub fn content_security_policy(&self) -> Result<String, Rejection> {
        let script = self.dom_script;
        script.check("text/javascript; charset=utf-8", MAX_SCRIPT_BYTES)?;
        if !std::str::from_utf8(script.bytes).is_ok_and(|text| {
            !text.contains('\0') && text.chars().any(|c| c != '\u{feff}' && !c.is_whitespace())
        }) {
            return Err(Rejection::InvalidScript);
        }
        let (compilation, workers) = match self.wasm_viewport {
            None => ("", "'none'"),
            Some(wasm) => {
                wasm.check("application/wasm", MAX_WASM_BYTES)?;
                // Check the binary module preamble. Engine validation and
                // execution budgets are separate viewport responsibilities.
                if !wasm.bytes.starts_with(b"\0asm\x01\0\0\0") {
                    return Err(Rejection::InvalidWasmHeader);
                }
                (" 'wasm-unsafe-eval'", "'self'")
            }
        };
        Ok(format!(
            "default-src 'none'; base-uri 'none'; object-src 'none'; frame-ancestors 'none'; \
             form-action 'none'; script-src '{}'{compilation}; worker-src {workers}; \
             connect-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'",
            script.integrity
        ))
    }

    /// Require the canonical policy, including every directive. Never merge
    /// overrides, allow wildcard origins or accept a second script policy.
    pub fn validate_csp(&self, header: &str) -> Result<(), Rejection> {
        if header != self.content_security_policy()? {
            return Err(Rejection::ContentSecurityPolicy);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Bundle {
    en: Object<Labels>,
    zh: Object<Labels>,
    de: Object<Labels>,
    keyboard_navigation: bool,
    forced_colors_focus_visible: bool,
    state_clear_without_color: bool,
    keep_focus_on_status: bool,
    announce_each_final_once: bool,
    no_extra_tab_stop: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Labels {
    join: String,
    mute: String,
    captions: String,
    share: String,
    leave: String,
    live: String,
    unavailable: String,
    disabled: String,
    not_configured: String,
    not_permitted: String,
    availability_unknown: String,
}

impl Labels {
    fn validate(&self) -> Result<(), Rejection> {
        let mut seen = BTreeSet::new();
        for label in [
            &self.join,
            &self.mute,
            &self.captions,
            &self.share,
            &self.leave,
            &self.live,
            &self.unavailable,
            &self.disabled,
            &self.not_configured,
            &self.not_permitted,
            &self.availability_unknown,
        ] {
            if label.len() > MAX_LABEL_BYTES
                || label.trim() != label.as_str()
                || !label.chars().any(char::is_alphanumeric)
                || label.chars().any(|c| {
                    c.is_control()
                        || matches!(c, '<' | '>' | '\u{00ad}' | '\u{034f}' | '\u{061c}'
                            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                            | '\u{2060}'..='\u{206f}' | '\u{feff}'
                            // Hangul fillers are alphabetic but render as blank space.
                            | '\u{115f}' | '\u{1160}' | '\u{3164}' | '\u{ffa0}')
                })
            {
                return Err(Rejection::InvalidLabel);
            }
            let name = label.split_whitespace().collect::<Vec<_>>().join(" ");
            if !seen.insert(name.to_lowercase()) {
                return Err(Rejection::AmbiguousLabel);
            }
        }
        Ok(())
    }
}

/// Check one pinned JSON document up to 32 KiB. Require true for
/// `keyboardNavigation`, `forcedColorsFocusVisible`, `stateClearWithoutColor`,
/// `keepFocusOnStatus`, `announceEachFinalOnce` and `noExtraTabStop`.
/// Each of `en`, `zh` and `de` must provide distinct plain-text strings
/// up to 256 bytes for `join`, `mute`, `captions`, `share`, `leave`, `live`,
/// `unavailable`, `disabled`, `notConfigured`, `notPermitted` and `availabilityUnknown`.
///
/// Use the same plain text for visible status and its accessible
/// announcement. Status inspection is passive,
/// with no extra tab stop or command fields. Runtime behavior still requires
/// endpoint checks and independent authorization.
pub fn validate_collaboration_bundle(asset: Asset<'_>) -> Result<(), Rejection> {
    asset.check("application/json", MAX_BUNDLE_BYTES)?;
    let Object(bundle) =
        parse_json::<Object<Bundle>>(asset.bytes).map_err(|_| Rejection::BundleSchema)?;
    if !bundle.keyboard_navigation
        || !bundle.forced_colors_focus_visible
        || !bundle.state_clear_without_color
        || !bundle.keep_focus_on_status
        || !bundle.announce_each_final_once
        || !bundle.no_extra_tab_stop
    {
        return Err(Rejection::InaccessibleControls);
    }
    for labels in [bundle.en, bundle.zh, bundle.de] {
        labels.0.validate()?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    // Independent SHA-256/Base64 vectors, including a minimal WASM v1 module.
    const SCRIPT: Asset<'static> = Asset {
        path: "/pdf/shell.mjs",
        bytes: b"start();",
        integrity: "sha256-E6jQvrT2ZivWG9GJ4AAEZf4MhI7l3QkLroW4hgvUT4c=",
    };
    const WASM: Asset<'static> = Asset {
        path: "/pdf/view.wasm",
        bytes: b"\0asm\x01\0\0\0",
        integrity: "sha256-k6RLu5bHUSGOTADUeeTBQ1gSKjiazKFiBbHk0NxflHY=",
    };
    const DOM: ShellManifest<'static> = ShellManifest {
        dom_script: SCRIPT,
        wasm_viewport: None,
    };
    const VIEWPORT: ShellManifest<'static> = ShellManifest {
        wasm_viewport: Some(WASM),
        ..DOM
    };

    #[test]
    fn deterministic_policies_scope_compilation_to_the_viewport() -> Result<(), Rejection> {
        let dom = DOM.content_security_policy()?;
        let wasm = VIEWPORT.content_security_policy()?;
        assert_eq!(dom, DOM.content_security_policy()?);
        assert_eq!(wasm, VIEWPORT.content_security_policy()?);
        assert!(dom.contains(&format!(
            "script-src '{}'; worker-src 'none'",
            SCRIPT.integrity
        )));
        assert!(!dom.contains("wasm-unsafe-eval"));
        assert_eq!(wasm.matches("wasm-unsafe-eval").count(), 1);
        assert!(wasm.contains(&format!(
            "script-src '{}' 'wasm-unsafe-eval';",
            SCRIPT.integrity
        )));
        for (shell, policy) in [(DOM, &dom), (VIEWPORT, &wasm)] {
            assert!(!policy.contains('*'));
            assert!(!policy.contains("'unsafe-eval'"));
            assert!(!policy.contains("'unsafe-inline'"));
            assert!(policy.contains("default-src 'none'"));
            shell.validate_csp(policy)?;
        }
        assert_eq!(
            DOM.validate_csp(&wasm),
            Err(Rejection::ContentSecurityPolicy)
        );
        assert_eq!(
            VIEWPORT.validate_csp(&dom),
            Err(Rejection::ContentSecurityPolicy)
        );
        Ok(())
    }

    #[test]
    fn rejects_broadened_duplicate_and_misplaced_directives() -> Result<(), Rejection> {
        let csp = VIEWPORT.content_security_policy()?;
        for bad in [
            String::new(),
            csp.replace("connect-src 'self'", "connect-src *"),
            csp.replace("worker-src 'self'", "worker-src https://*.example.org"),
            csp.replace("'wasm-unsafe-eval'", "'unsafe-eval'"),
            csp.replace("default-src 'none'", "default-src 'wasm-unsafe-eval'"),
            csp.replace(SCRIPT.integrity, WASM.integrity),
            format!("{csp}; script-src 'self'"),
            format!("{csp}\r\nX-Extra: value"),
        ] {
            assert_eq!(
                VIEWPORT.validate_csp(&bad),
                Err(Rejection::ContentSecurityPolicy)
            );
        }
        Ok(())
    }

    #[test]
    fn original_paths_have_one_same_origin_identity_and_a_bounded_length() {
        for path in [
            "",
            "shell.js",
            "//example.org/shell.js",
            "https://*.example.org/shell.js",
            "/pdf/*/shell.js",
            "/pdf//shell.js",
            "/../shell.js",
            "/%2f/shell.js",
            "/pdf\\shell.js",
            "/shell.js?x",
            "/shell#x.js",
            "/x\n.js",
            "/nul.js",
            "/shell.wasm",
            "/shell.js.br",
        ] {
            let shell = ShellManifest {
                dom_script: Asset { path, ..SCRIPT },
                ..DOM
            };
            assert_eq!(
                shell.content_security_policy(),
                Err(Rejection::AssetPath),
                "{path:?}"
            );
        }
        let mut path = format!("/{}.js", "x".repeat(MAX_PATH_BYTES - 4));
        let valid = |path: &str| {
            Asset { path, ..SCRIPT }.check("text/javascript; charset=utf-8", MAX_SCRIPT_BYTES)
        };
        assert_eq!(valid(&path), Ok(()));
        path.insert(1, 'x');
        assert_eq!(valid(&path), Err(Rejection::AssetPath));
    }

    #[test]
    fn integrity_is_one_canonical_pin_on_each_identity() {
        assert_eq!(
            sha256_sri(b"test"),
            "sha256-n4bQgYhMfWWaL+qgxVrQFaO/TxsrC4Is0V1sFbDwCgg="
        );
        for integrity in [
            "",
            "sha256-",
            "sha1-abc",
            WASM.integrity,
            "sha256-E6jQvrT2ZivWG9GJ4AAEZf4MhI7l3QkLroW4hgvUT4d=",
            "sha256-E6jQvrT2ZivWG9GJ4AAEZf4MhI7l3QkLroW4hgvUT4c",
            &format!("{} {}", SCRIPT.integrity, WASM.integrity),
            &format!("{}' 'unsafe-inline", SCRIPT.integrity),
        ] {
            let shell = ShellManifest {
                dom_script: Asset {
                    integrity,
                    ..SCRIPT
                },
                ..DOM
            };
            assert_eq!(shell.content_security_policy(), Err(Rejection::Integrity));
        }
        let changed = Asset {
            bytes: b"\0asm\x01\0\0\0x",
            ..WASM
        };
        let shell = ShellManifest {
            wasm_viewport: Some(changed),
            ..DOM
        };
        assert_eq!(shell.content_security_policy(), Err(Rejection::Integrity));
    }

    #[test]
    fn size_and_format_checks_also_apply_to_matching_hashes() {
        assert_eq!(
            SCRIPT.check("text/javascript; charset=utf-8", SCRIPT.bytes.len()),
            Ok(())
        );
        assert_eq!(
            SCRIPT.check("text/javascript; charset=utf-8", SCRIPT.bytes.len() - 1),
            Err(Rejection::AssetSize)
        );
        for bytes in [b"".as_slice(), b" \t", b"\xef\xbb\xbf \t", b"\xff", b"a\0"] {
            let integrity = sha256_sri(bytes);
            let shell = ShellManifest {
                dom_script: Asset {
                    bytes,
                    integrity: &integrity,
                    ..SCRIPT
                },
                ..DOM
            };
            let error = if bytes.is_empty() {
                Rejection::AssetSize
            } else {
                Rejection::InvalidScript
            };
            assert_eq!(shell.content_security_policy(), Err(error));
        }
        let bytes = b"\xef\xbb\xbfstart();";
        let shell = ShellManifest {
            dom_script: Asset {
                bytes,
                integrity: &sha256_sri(bytes),
                ..SCRIPT
            },
            ..DOM
        };
        assert!(shell.content_security_policy().is_ok());
        for bytes in [b"\0asm".as_slice(), b"\0asm\x02\0\0\0"] {
            let integrity = sha256_sri(bytes);
            let wasm = Asset {
                bytes,
                integrity: &integrity,
                ..WASM
            };
            let shell = ShellManifest {
                wasm_viewport: Some(wasm),
                ..DOM
            };
            assert_eq!(
                shell.content_security_policy(),
                Err(Rejection::InvalidWasmHeader)
            );
        }
    }

    fn bundle() -> Value {
        json!({
            "keyboardNavigation": true, "forcedColorsFocusVisible": true,
            "stateClearWithoutColor": true, "keepFocusOnStatus": true,
            "announceEachFinalOnce": true, "noExtraTabStop": true,
            "en": {
                "join":"Join", "mute":"Mute", "captions":"Captions", "share":"Share", "leave":"Leave",
                "live":"Live captions", "unavailable":"Service lost", "disabled":"Disabled",
                "notConfigured":"Not configured", "notPermitted":"Access denied", "availabilityUnknown":"Unknown"
            },
            "zh": {
                "join":"加入", "mute":"静音", "captions":"字幕", "share":"共享", "leave":"离开",
                "live":"实时字幕", "unavailable":"服务不可用", "disabled":"已停用",
                "notConfigured":"未配置", "notPermitted":"无权访问", "availabilityUnknown":"状态未知"
            },
            "de": {
                "join":"Beitreten", "mute":"Stummschalten", "captions":"Untertitel", "share":"Teilen", "leave":"Verlassen",
                "live":"Live-Untertitel", "unavailable":"Dienst ausgefallen", "disabled":"Deaktiviert",
                "notConfigured":"Nicht konfiguriert", "notPermitted":"Zugriff verweigert", "availabilityUnknown":"Unbekannt"
            }
        })
    }

    fn check_bundle(bytes: &[u8]) -> Result<(), Rejection> {
        validate_collaboration_bundle(Asset {
            path: "/collab/labels.json",
            bytes,
            integrity: &sha256_sri(bytes),
        })
    }

    #[test]
    fn complete_bundle_is_repeatable_and_size_bound() {
        let mut bytes = bundle().to_string().into_bytes();
        assert_eq!(check_bundle(&bytes), Ok(()));
        assert_eq!(check_bundle(&bytes), Ok(()));
        bytes.resize(MAX_BUNDLE_BYTES, b' ');
        assert_eq!(check_bundle(&bytes), Ok(()));
        bytes.push(b' ');
        assert_eq!(check_bundle(&bytes), Err(Rejection::AssetSize));
        assert_eq!(check_bundle(&[]), Err(Rejection::AssetSize));
        let asset = Asset {
            path: "/collab/labels.json",
            bytes: b"{}",
            integrity: SCRIPT.integrity,
        };
        assert_eq!(
            validate_collaboration_bundle(asset),
            Err(Rejection::Integrity)
        );
    }

    #[test]
    fn requires_named_locales_unique_keys_and_passive_controls() {
        let text = bundle().to_string();
        for invalid in [
            text.replace("\"mute\":\"Mute\",", ""),
            text.replace("\"join\":\"Join\"", "\"join\":null"),
            text.replace("\"join\":\"Join\"", r#""join":"Join","j\u006fin":"Enter""#),
            text.replace("\"de\":", r#""de":{},"de":"#),
            text.replace("\"zh\":", "\"fr\":"),
            text.replace("\"notConfigured\":", "\"other\":"),
            format!("{text} {{}}"),
            "[]".to_owned(),
        ] {
            assert_eq!(
                check_bundle(invalid.as_bytes()),
                Err(Rejection::BundleSchema)
            );
        }
        assert_eq!(check_bundle(b"\xff"), Err(Rejection::BundleSchema));
        let mut data = bundle();
        data["zh"] = json!(["a", "b", "c", "d", "e", "f", "g", "h", "i", "j", "k"]);
        assert_eq!(
            check_bundle(data.to_string().as_bytes()),
            Err(Rejection::BundleSchema)
        );
        for field in ["captionStartRequested", "transcriptionStarted", "extra"] {
            let mut data = bundle();
            data[field] = json!(true);
            assert_eq!(
                check_bundle(data.to_string().as_bytes()),
                Err(Rejection::BundleSchema)
            );
        }
        for field in [
            "keyboardNavigation",
            "forcedColorsFocusVisible",
            "stateClearWithoutColor",
            "keepFocusOnStatus",
            "announceEachFinalOnce",
            "noExtraTabStop",
        ] {
            let mut data = bundle();
            data[field] = json!(false);
            assert_eq!(
                check_bundle(data.to_string().as_bytes()),
                Err(Rejection::InaccessibleControls)
            );
        }
    }

    #[test]
    fn status_labels_must_remain_distinct_after_accessible_name_whitespace_collapse() {
        let mut data = bundle();
        for label in [
            "Live  captions",
            "Live\u{00a0}captions",
            "Live \u{202f}\u{3000}captions",
        ] {
            data["en"]["unavailable"] = json!(label);
            assert_eq!(
                check_bundle(data.to_string().as_bytes()),
                Err(Rejection::AmbiguousLabel),
                "{label:?}"
            );
        }
        data["en"]["unavailable"] = json!("Service\u{00a0}lost");
        assert_eq!(check_bundle(data.to_string().as_bytes()), Ok(()));
    }

    #[test]
    fn labels_are_unambiguous_bounded_plain_text_in_every_locale() {
        let mut data = bundle();
        for invalid in [
            "",
            " ",
            "  Join",
            "Join\nnow",
            "<b>Join</b>",
            "J\u{202e}oin",
            "Jo\u{00ad}in",
            "Mu\u{034f}te",
            "\u{200b}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
        ] {
            data["en"]["join"] = json!(invalid);
            assert_eq!(
                check_bundle(data.to_string().as_bytes()),
                Err(Rejection::InvalidLabel)
            );
        }
        data["en"]["join"] = json!("MUTE");
        assert_eq!(
            check_bundle(data.to_string().as_bytes()),
            Err(Rejection::AmbiguousLabel)
        );
        let mut data = bundle();
        data["zh"]["live"] = json!("字".repeat(MAX_LABEL_BYTES / 3) + "a");
        assert_eq!(check_bundle(data.to_string().as_bytes()), Ok(()));
        data["zh"]["live"] = json!("字".repeat(MAX_LABEL_BYTES / 3 + 1));
        assert_eq!(
            check_bundle(data.to_string().as_bytes()),
            Err(Rejection::InvalidLabel)
        );
        let mut data = bundle();
        data["de"]["availabilityUnknown"] = json!("Deaktiviert");
        assert_eq!(
            check_bundle(data.to_string().as_bytes()),
            Err(Rejection::AmbiguousLabel)
        );
    }
}

//! `mailserver/api` (package `apispec`): the embedded OpenAPI documents.
//!
//! These snapshots retain the original Go visibility and serialization rules.
//! Apply endpoint and schema retirements to both formats and both audiences.
//! ARCH-042 §2 removed the client-assisted mail ingestion API.

pub const PUBLIC_YAML: &[u8] = include_bytes!("../assets/openapi.public.yaml");
pub const PUBLIC_JSON: &[u8] = include_bytes!("../assets/openapi.public.json");
pub const FULL_JSON: &[u8] = include_bytes!("../assets/openapi.full.json");
pub const FULL_YAML: &[u8] = include_bytes!("../assets/openapi.full.yaml");
pub const REDOC_JS: &[u8] = include_bytes!("../../../../../api/redoc.standalone.js");
pub const LOGO_SVG: &[u8] = include_bytes!("../../../../../api/logo.svg");
pub const FONT_REGULAR: &[u8] = include_bytes!("../../../../../api/ibm-plex-sans-400.woff2");
pub const FONT_MEDIUM: &[u8] = include_bytes!("../../../../../api/ibm-plex-sans-500.woff2");

/// `apispec.redocHTML`.
pub const DOCS_HTML: &str = include_str!("redoc.html");

/// `HandleFont`: medium only for a path ending in the 500 face.
pub fn font(path: &str) -> &'static [u8] {
    if path.ends_with("ibm-plex-sans-500.woff2") {
        FONT_MEDIUM
    } else {
        FONT_REGULAR
    }
}

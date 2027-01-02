//! Public documents and operator-provided artifacts. Compare binary responses to
//! independent source files, including length and representation-specific policy.
use super::{json, BoxError, Case, Expected};

const DAY: &str = "public, max-age=86400";
const HOUR: &str = "public, max-age=3600";
const SPEC: &str = "public, max-age=300";
const FONT: &str = "public, max-age=31536000, immutable";

pub(crate) fn well_known(profile: &str) -> Expected {
    login(profile, "email", None)
}

pub(crate) fn login(profile: &str, field: &str, hint: Option<&str>) -> Expected {
    let mut doc = json!({
        "version":"1.0","crypto_profile":profile,"crypto_algorithm":"AES-256-GCM",
        "mam_enabled":true,"mam_min_version":1,"features":["jmap","mam","push",profile],
        "login_field":field
    });
    if let Some(hint) = hint {
        doc["login_domain_hint"] = json!(hint);
    }
    Expected::json(200, doc)
        .cache(HOUR)
        .with("access-control-allow-origin", "*")
}

pub(crate) fn autoconfig(domain: &str, tls: bool) -> Expected {
    let (port, security) = if tls { (993, "SSL") } else { (143, "STARTTLS") };
    let mut xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<clientConfig version=\"1.1\">\n  <emailProvider id=\"{domain}\">\n    <domain>{domain}</domain>\n    <displayName>{domain}</displayName>\n"
    );
    for (direction, protocol, port, tls) in [
        ("incoming", "imap", port, security),
        ("outgoing", "smtp", 587, "STARTTLS"),
    ] {
        xml.push_str(&format!("    <{direction}Server type=\"{protocol}\">\n"));
        for (field, value) in [
            ("hostname", domain),
            ("port", &port.to_string()),
            ("socketType", tls),
            ("username", "%EMAILADDRESS%"),
            ("authentication", "password-cleartext"),
        ] {
            xml.push_str(&format!("      <{field}>{value}</{field}>\n"));
        }
        xml.push_str(&format!("    </{direction}Server>\n"));
    }
    xml.push_str("  </emailProvider>\n</clientConfig>\n");
    Expected::bytes(200, Some("application/xml"), xml).cache(DAY)
}

pub(crate) fn favicon() -> Expected {
    // The browser icon is a 32px mail glyph with its baseline at y=28.
    let glyph = '📧';
    let svg = format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32"><text y="28" font-size="28">{glyph}</text></svg>"#
    );
    Expected::bytes(200, Some("image/svg+xml"), svg).cache("public, max-age=604800, immutable")
}

pub(crate) fn redirect(status: u16, url: &str) -> Expected {
    let title = match status {
        301 => "Moved Permanently",
        302 => "Found",
        307 => "Temporary Redirect",
        _ => panic!("unrecognized redirect"),
    };
    let link = format!("<a href=\"{url}\">{title}</a>.\n\n");
    Expected::bytes(status, Some("text/html; charset=utf-8"), link).with("location", url)
}

fn platforms() -> Expected {
    let desktop = [
        ("macOS (Apple Silicon)", "macos-arm64", "dmg"),
        ("macOS (Intel)", "macos-x86_64", "dmg"),
        ("Windows (x64)", "windows-x86_64", "msi"),
        ("Windows (ARM64)", "windows-arm64", "msi"),
        ("Linux (x64 AppImage)", "linux-x86_64", "AppImage"),
        ("Linux (deb)", "linux-x86_64-deb", "deb"),
        ("Linux (rpm)", "linux-x86_64-rpm", "rpm"),
    ];
    let entries =
        desktop.map(|(name, slug, ext)| json!({"name":name,"slug":slug,"ext":ext,"store_url":""}));
    Expected::json(200, json!({"versions":{},"platforms":entries})).cache(HOUR)
}

pub(super) fn response(case: &Case, domain: &str) -> Result<Expected, BoxError> {
    if case.uri.contains("%zz") {
        return Ok(Expected::problem(400, "invalid URL encoding"));
    }
    let file = |path: &str, mime: &str, cache: &'static str| -> Result<Expected, BoxError> {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../..")
            .join(path);
        Ok(Expected::bytes(200, Some(mime), std::fs::read(source)?).cache(cache))
    };
    let spec = |which: &str, format: &str| {
        let mime = if format == "json" {
            "application/json; charset=utf-8"
        } else {
            "application/yaml; charset=utf-8"
        };
        file(
            &format!("server/crates/domains/static/assets/openapi.{which}.{format}"),
            mime,
            if which == "full" { "no-store" } else { SPEC },
        )
    };
    let text = |status, message: &str| {
        Expected::bytes(
            status,
            Some("text/plain; charset=utf-8"),
            format!("{message}\n"),
        )
    };
    let reply = match case.name {
        "yaml_success" | "yaml_foreign" | "yaml_head" => spec("public", "yaml")?,
        "json_success" | "json_foreign" | "json_head" => spec("public", "json")?,
        "docs_success" | "docs_foreign" | "docs_head" => file(
            "server/crates/domains/static/src/redoc.html",
            "text/html; charset=utf-8",
            "no-store",
        )?,
        "logo_success" | "logo_foreign" | "logo_head" => {
            file("api/logo.svg", "image/svg+xml", DAY)?
        }
        "redoc_success" | "redoc_foreign" | "redoc_head" => file(
            "api/redoc.standalone.js",
            "application/javascript; charset=utf-8",
            DAY,
        )?,
        "font400_success" | "font400_foreign" | "font400_head" => {
            file("api/ibm-plex-sans-400.woff2", "font/woff2", FONT)?
        }
        "font500_success" | "font500_foreign" | "font500_head" => {
            file("api/ibm-plex-sans-500.woff2", "font/woff2", FONT)?
        }
        "full_yaml_success" => spec("full", "yaml")?,
        "full_json_success" => spec("full", "json")?,
        "full_yaml_foreign"
        | "full_json_foreign"
        | "full_yaml_admin_without_role"
        | "full_json_admin_without_role" => Expected::problem(403, "Forbidden"),
        "full_yaml_invalid" | "full_json_invalid" => Expected::problem(401, "Unauthorized").with(
            "www-authenticate",
            r#"Negotiate, Bearer realm="mailserver""#,
        ),
        "cert_hint_success" | "cert_hint_foreign" | "cert_hint_head" => {
            Expected::json(200, json!({"cert_status":"none"})).with("x-cert-status", "none")
        }
        "ready_success" | "ready_foreign" | "ready_head" | "health_success" | "health_foreign"
        | "health_head" => Expected::health(200, "ok"),
        "health_warn" => Expected::health(200, "warn"),
        "health_error" => Expected::health(503, "error"),
        "metrics_unset" | "metrics_foreign" | "metrics_invalid" => Expected::empty(401),
        "setjoin_success" | "setjoin_foreign" | "setjoin_head" => well_known("standard"),
        "setjoin_configured" => well_known("hybrid"),
        "autoconfig_success" | "autoconfig_head" => autoconfig(domain, true),
        "autoconfig_imap_plain" => autoconfig(domain, false),
        "caldav_success" | "caldav_foreign" => redirect(301, "/caldav/"),
        "carddav_success" | "carddav_foreign" => redirect(301, "/carddav/"),
        "caldav_head" | "carddav_head" => {
            Expected::bytes(301, Some("text/html; charset=utf-8"), vec![]).with(
                "location",
                if case.name == "caldav_head" {
                    "/caldav/"
                } else {
                    "/carddav/"
                },
            )
        }
        "discover_success" | "discover_foreign" => {
            Expected::problem(404, "no server found for domain nonexistent.invalid")
        }
        "discover_invalid" | "discover_empty" => {
            Expected::problem(400, "domain parameter required")
        }
        "autoconfig_foreign" | "favicon_unconfigured" | "caldav_disabled" | "carddav_disabled" => {
            text(404, "404 page not found")
        }
        "favicon_success" | "favicon_foreign" => favicon(),
        "downloads_success" | "downloads_foreign" => platforms(),
        "downloads_head" | "platform_head" => text(405, "method not allowed").with("allow", "GET"),
        "platform_success" => redirect(302, "/downloads/asset/SetJoin_latest_linux-x86_64-deb.deb"),
        "platform_foreign" => redirect(302, "/downloads/asset/SetJoin_latest_macos-arm64.dmg"),
        "platform_invalid" => text(404, "unknown platform"),
        "asset_success" => redirect(302, "/updates/SetJoin_latest_linux-x86_64.deb"),
        "asset_foreign" => redirect(302, "/updates/SetJoin_latest_macos-arm64.dmg"),
        "asset_invalid" => text(400, "invalid asset name"),
        // The gateway cleans path segments before dispatch to the asset handler.
        "asset_dot" => redirect(307, "/downloads/asset"),
        "asset_unicode" => Expected::bytes(
            302,
            Some("text/html; charset=utf-8"),
            "<a href=\"/updates/é x?y\">Found</a>.\n\n",
        )
        .with("location", "/updates/%c3%a9 x?y"),
        "asset_head" => Expected::bytes(302, Some("text/html; charset=utf-8"), vec![])
            .with("location", "/updates/SetJoin_latest_windows-arm64.msi"),
        _ => return Err(format!("missing document expectation for {}", case.name).into()),
    };
    Ok(if case.method == "HEAD" {
        reply.into_head()
    } else {
        reply
    })
}

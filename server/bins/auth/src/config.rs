//! Boot configuration for the ported auth process. JWT key custody is startup-only in Go.
use setjoin_authz::es256::EcAlgorithm;
use setjoin_boot::HostConfig;
use setjoin_config_secret::CryptoProfile;
/// An omitted EC setting preserves the active key. Assigning "ES256"
/// explicitly also selects ES256 when the current signer is ES384.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct SigningSelection(Option<String>);

impl SigningSelection {
    /// The configured name or the fallback for a new EC keystore.
    pub fn as_str(&self) -> &str {
        self.requested().unwrap_or("ES256")
    }

    fn requested(&self) -> Option<&str> {
        self.0.as_deref()
    }
}

impl From<String> for SigningSelection {
    fn from(value: String) -> Self {
        Self((!value.is_empty()).then_some(value))
    }
}

impl From<&str> for SigningSelection {
    fn from(value: &str) -> Self {
        Self::from(value.to_owned())
    }
}

impl PartialEq<&str> for SigningSelection {
    fn eq(&self, other: &&str) -> bool {
        self.as_str() == *other
    }
}

impl std::fmt::Display for SigningSelection {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

pub struct Config {
    pub saml_enabled: bool,
    pub saml_cert_file: String,
    pub saml_key_file: String,
    pub oidc_rp_enabled: bool,
    pub jit_enabled: bool,
    pub sso_allow_super_admin_mapping: bool,
    pub oidc_enabled: bool,
    pub oidc_hostname: String,
    pub oidc_private_key: String,
    pub oidc_public_key: String,
    pub oidc_origins: String,
    pub vapid_private_key: String,
    pub threat: setjoin_threat::Config,
    pub direct_dsn: String,
    pub geoip_path: String,
    pub webauthn_rp_id: String,
    pub webauthn_rp_name: String,
    pub webauthn_rp_origin: String,
    pub db_encryption_key: String,
    pub audit_hmac_key: String,
    pub internal_api_key: String,
    pub client_proxy: String,
    pub secret: String,
    pub issuer: String,
    pub signing_alg: SigningSelection,
    pub profile: CryptoProfile,
    pub sm2_pem: Option<String>,
    pub access_seconds: i64,
    pub refresh_seconds: i64,
    pub tls_cert: Option<String>,
    pub tls_key: Option<String>,
    pub trust_proxy: bool,
    pub trusted_proxies: Vec<ipnet::IpNet>,
    pub listen: String,
    pub dsn: String,
    pub worker_dsn: Option<String>,
    pub cookie_secure: bool,
    pub ad_sync_enabled: bool,
    pub ad_env: setjoin_directory_sync::ad::EnvConfig,
}
impl Config {
    pub fn for_secret(secret: String) -> Self {
        Self {
            saml_enabled: false,
            saml_cert_file: String::new(),
            saml_key_file: String::new(),
            oidc_rp_enabled: false,
            jit_enabled: false,
            sso_allow_super_admin_mapping: false,
            oidc_enabled: false,
            oidc_hostname: "localhost".into(),
            oidc_private_key: "/opt/setjoin/oidc_key.pem".into(),
            oidc_public_key: "/opt/setjoin/oidc_pub.pem".into(),
            oidc_origins: String::new(),
            vapid_private_key: String::new(),
            threat: Self::quiet_threat(&secret),
            direct_dsn: String::new(),
            geoip_path: String::new(),
            webauthn_rp_id: "localhost".into(),
            webauthn_rp_name: "SetJoin".into(),
            webauthn_rp_origin: "http://localhost:8080".into(),
            db_encryption_key: String::new(),
            audit_hmac_key: String::new(),
            internal_api_key: String::new(),
            client_proxy: String::new(),
            secret,
            issuer: "mailserver".into(),
            signing_alg: SigningSelection::default(),
            profile: CryptoProfile::Standard,
            sm2_pem: None,
            access_seconds: 3600,
            refresh_seconds: 2592000,
            tls_cert: None,
            tls_key: None,
            trust_proxy: false,
            trusted_proxies: Vec::new(),
            listen: "127.0.0.1:8443".into(),
            dsn: String::new(),
            worker_dsn: std::env::var("DB_WORKER_DSN")
                .ok()
                .filter(|dsn| !dsn.trim().is_empty()),
            cookie_secure: false,
            ad_sync_enabled: false,
            ad_env: setjoin_directory_sync::ad::EnvConfig::default(),
        }
    }
    /// Library/test default (#349): the five env-overridable admission controls
    /// off, as the former `threat_controls: [false; 5]`; `from_env` replaces it.
    /// The captcha key is Go's derived default, and empty for an empty secret (F7).
    fn quiet_threat(secret: &str) -> setjoin_threat::Config {
        let mut threat = setjoin_threat::Config::default();
        for key in [
            "threat_feed",
            "geo_block",
            "spray_detect",
            "captcha",
            "tarpit",
        ] {
            threat.overrides.insert(format!("feature.{key}"), false);
        }
        if !secret.is_empty() {
            threat.captcha_secret =
                crate::captcha::derive_secret(secret.as_bytes(), CryptoProfile::Standard);
        }
        threat
    }
    /// Shared threat configuration (#349): Go's env/YAML knobs, then
    /// authserver/internal/config/config.go:271-273: an unset CAPTCHA_SECRET is
    /// HKDF-SHA256(JWT_SECRET, salt "mailserver-captcha-token-v1"), 32 bytes (16 for
    /// smx). An empty JWT secret leaves the key empty, so every solve fails (F7;
    /// `from_env` refuses short secrets anyway).
    pub fn threat_from_lookup(
        get: &dyn Fn(&str, &str) -> Option<String>,
        jwt_secret: &str,
        profile: CryptoProfile,
    ) -> Result<setjoin_threat::Config, String> {
        let mut threat = setjoin_threat::Config::from_lookup(get)?;
        if threat.captcha_secret.is_empty() && !jwt_secret.is_empty() {
            threat.captcha_secret = crate::captcha::derive_secret(jwt_secret.as_bytes(), profile);
        }
        Ok(threat)
    }
    pub fn from_env() -> Result<Self, String> {
        Self::from_env_for(false)
    }

    /// Load auth configuration. When `unified` is true (`setjoind` running both
    /// `http` and `auth` in one process), `auth` does not bind a standalone TCP
    /// listener, so standalone `LISTEN_ADDR` non-loopback TLS / `AUTHSERVER_URL`
    /// checks are skipped (the `http` listener / ACME owns public TLS).
    pub fn from_env_for(unified: bool) -> Result<Self, String> {
        let environment: Vec<_> = std::env::vars_os()
            .filter_map(|(k, v)| Some((k.into_string().ok()?, v.into_string().ok()?)))
            .collect();
        let host =
            HostConfig::load_ordered(&environment).map_err(|_| "could not load SETJOIN_CONFIG")?;
        Self::from_host(&host, unified)
    }

    /// Reuse the startup snapshot when co-located. Exact process keys include
    /// freshly bootstrapped settings that were unavailable at YAML load time.
    pub fn from_host(host: &HostConfig, unified: bool) -> Result<Self, String> {
        let get = |env: &str, path: &str| std::env::var(env).ok().or_else(|| host.explicit(path));
        let mut c = Self::for_secret(get("JWT_SECRET", "jwt.secret").unwrap_or_default());
        c.saml_enabled = get("SAML_ENABLED", "saml.enabled").is_some_and(|s| go_bool(&s));
        c.saml_cert_file = get("SAML_CERT_FILE", "saml.cert_file").unwrap_or_default();
        c.saml_key_file = get("SAML_KEY_FILE", "saml.key_file").unwrap_or_default();
        c.jit_enabled = get("JIT_ENABLED", "jit.enabled").is_some_and(|s| go_bool(&s));
        c.sso_allow_super_admin_mapping = get(
            "SSO_ALLOW_SUPER_ADMIN_MAPPING",
            "sso.allow_super_admin_mapping",
        )
        .is_some_and(|s| go_bool(&s));
        c.oidc_rp_enabled = get("OIDC_ENABLED", "oidc.enabled").is_some_and(|s| go_bool(&s));
        c.oidc_enabled =
            get("OIDC_PROVIDER_ENABLED", "oidc_provider.enabled").is_some_and(|s| go_bool(&s));
        c.oidc_hostname = get("HOSTNAME", "hostname").unwrap_or(c.oidc_hostname);
        c.oidc_private_key = get(
            "OIDC_PROVIDER_PRIVATE_KEY_FILE",
            "oidc_provider.private_key_file",
        )
        .unwrap_or(c.oidc_private_key);
        c.oidc_public_key = get(
            "OIDC_PROVIDER_PUBLIC_KEY_FILE",
            "oidc_provider.public_key_file",
        )
        .unwrap_or(c.oidc_public_key);
        c.oidc_origins = get(
            "OIDC_PROVIDER_ALLOWED_ORIGINS",
            "oidc_provider.allowed_origins",
        )
        .unwrap_or_default();
        if c.oidc_enabled && !setjoin_identity::oidc::valid_origins(&c.oidc_origins) {
            return Err("OIDC_PROVIDER_ALLOWED_ORIGINS requires exact HTTPS origins (HTTP only for loopback development)".into());
        }
        if c.oidc_enabled
            && (c.oidc_private_key.is_empty()
                || c.oidc_public_key.is_empty()
                || c.oidc_private_key == c.oidc_public_key)
        {
            return Err("OIDC provider key files must be non-empty and distinct".into());
        }
        c.vapid_private_key = get("VAPID_PRIVATE_KEY", "vapid.private_key").unwrap_or_default();
        c.webauthn_rp_id = get("WEBAUTHN_RP_ID", "webauthn.rp_id").unwrap_or(c.webauthn_rp_id);
        c.webauthn_rp_name =
            get("WEBAUTHN_RP_NAME", "webauthn.rp_name").unwrap_or(c.webauthn_rp_name);
        c.webauthn_rp_origin =
            get("WEBAUTHN_RP_ORIGIN", "webauthn.rp_origin").unwrap_or(c.webauthn_rp_origin);
        c.db_encryption_key = get("DB_ENCRYPTION_KEY", "db.encryption_key").unwrap_or_default();
        c.audit_hmac_key = get("AUDIT_HMAC_KEY", "audit.hmac_key").unwrap_or_default();
        c.internal_api_key = get("INTERNAL_API_KEY", "internal.api_key").unwrap_or_default();
        c.client_proxy = std::env::var("TRUSTED_PROXY_IP").unwrap_or_default();
        c.dsn = get("DB_DSN", "db.dsn")
            .filter(|dsn| !dsn.trim().is_empty())
            .ok_or("DB_DSN required")?;
        c.worker_dsn = get("DB_WORKER_DSN", "db.worker_dsn").filter(|dsn| !dsn.trim().is_empty());
        c.direct_dsn = get("DB_DIRECT_DSN", "db.direct_dsn")
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| c.dsn.clone());
        c.geoip_path = get("GEOIP_DB_PATH", "geoip.db_path").unwrap_or_default();
        c.issuer = get("JWT_ISSUER", "jwt.issuer").unwrap_or(c.issuer);
        c.signing_alg = get("JWT_SIGNING_ALG", "jwt.signing_alg")
            .unwrap_or_default()
            .into();
        let profile =
            get("CRYPTO_ALGORITHM_PROFILE", "crypto.algorithm_profile").unwrap_or_default();
        if !matches!(profile.as_str(), "" | "standard" | "smx" | "hybrid") {
            return Err("CRYPTO_ALGORITHM_PROFILE must be standard, smx, or hybrid".into());
        }
        c.profile = CryptoProfile::parse(&profile);
        c.threat = Self::threat_from_lookup(&get, &c.secret, c.profile)?;
        if matches!(c.profile, CryptoProfile::Smx | CryptoProfile::Hybrid) {
            if let Some(path) =
                get("SM2_PRIVATE_KEY_FILE", "sm2.private_key_file").filter(|s| !s.is_empty())
            {
                c.sm2_pem =
                    Some(std::fs::read_to_string(path).map_err(|_| "read SM2_PRIVATE_KEY_FILE")?);
            }
        }
        c.selected_ec_algorithm()?;
        if c.signing_alg.requested().is_none() && c.effective_signing_alg() == "SM2" {
            c.signing_alg = "SM2".into();
        }
        c.access_seconds = duration(&get("JWT_EXPIRY", "jwt.expiry").unwrap_or("1h".into()))?;
        c.refresh_seconds =
            duration(&get("JWT_REFRESH_EXPIRY", "jwt.refresh_expiry").unwrap_or("720h".into()))?;
        let min_secret = if c.profile == CryptoProfile::Smx {
            16
        } else {
            32
        };
        if !c.db_encryption_key.is_empty() {
            if c.profile == CryptoProfile::Smx && c.db_encryption_key.len() < 16 {
                return Err(
                    "DB_ENCRYPTION_KEY must be at least 16 characters for profile smx".into(),
                );
            }
            if c.profile != CryptoProfile::Smx && c.db_encryption_key.len() < 32 {
                return Err("DB_ENCRYPTION_KEY must be at least 32 characters or empty".into());
            }
        }
        if c.profile == CryptoProfile::Smx && c.sm2_pem.is_none() {
            return Err("SM2_PRIVATE_KEY_FILE required for smx".into());
        }
        c.session_times()?;
        if c.secret.len() < min_secret || c.issuer.is_empty() {
            return Err("invalid JWT configuration".into());
        }
        let auth = get("AUTHSERVER_URL", "authserver.url");
        let uri = auth
            .as_ref()
            .and_then(|s| s.parse::<hyper::Uri>().ok())
            .filter(|u| matches!(u.scheme_str(), Some("http" | "https")) && u.host().is_some());
        c.listen = get("LISTEN_ADDR", "listen.addr")
            .or_else(|| {
                uri.as_ref().and_then(|u| {
                    u.host()
                        .map(|h| format!("{h}:{}", u.port_u16().unwrap_or(8443)))
                })
            })
            .unwrap_or("127.0.0.1:8443".into());
        let loopback = c
            .listen
            .rsplit_once(':')
            .and_then(|(h, _)| h.trim_matches(['[', ']']).parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
            || c.listen.starts_with("localhost:");
        c.tls_cert = get("TLS_CERT", "tls.cert").filter(|s| !s.is_empty());
        c.tls_key = get("TLS_KEY", "tls.key").filter(|s| !s.is_empty());
        if c.tls_cert.is_some() != c.tls_key.is_some() {
            return Err("TLS_CERT and TLS_KEY must be configured together".into());
        }
        if !unified && !loopback && c.tls_cert.is_none() {
            return Err("non-loopback auth listener requires TLS".into());
        }
        c.trust_proxy = get("AUTH_TRUST_PROXY", "auth.trust_proxy").is_some_and(|s| go_bool(&s));
        for entry in get("AUTH_TRUSTED_PROXY_CIDRS", "auth.trusted_proxy_cidrs")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            c.trusted_proxies.push(
                entry
                    .parse()
                    .map_err(|_| "invalid AUTH_TRUSTED_PROXY_CIDRS")?,
            );
        }
        if !unified && !loopback && uri.is_none() {
            return Err("non-loopback auth listener requires valid AUTHSERVER_URL".into());
        }
        if c.listen.starts_with(':') {
            c.listen = format!("0.0.0.0{}", c.listen);
        }
        // authserverd derives HandlerConfig.CookieSecure from TLSCertFile.
        c.cookie_secure = c.tls_cert.is_some();
        c.ad_sync_enabled = get("AD_SYNC_ENABLED", "ad.sync_enabled").is_some_and(|s| go_bool(&s));
        c.ad_env = setjoin_directory_sync::ad::EnvConfig {
            domain: get("AD_SYNC_DOMAIN", "ad.sync_domain").unwrap_or_default(),
            bind_dn: get("AD_SYNC_BIND_DN", "ad.sync_bind_dn").unwrap_or_default(),
            password_enc: get("AD_SYNC_PASSWORD_ENC", "ad.sync_password_enc").unwrap_or_default(),
            ldap_host: get("AD_SYNC_LDAP_HOST", "ad.sync_ldap_host").unwrap_or_default(),
            interval_min: 15,
        };
        Ok(c)
    }

    /// Check issuance, access expiry and refresh expiry at load and again at rotation.
    pub(super) fn session_times(&self) -> Result<(i64, i64, i64), &'static str> {
        if self.access_seconds <= 0 || self.access_seconds > 2_592_000 {
            return Err("JWT_EXPIRY must be greater than zero and no more than 720h");
        }
        if self.refresh_seconds <= 0 {
            return Err("JWT_REFRESH_EXPIRY must be greater than zero");
        }
        let now = std::time::UNIX_EPOCH
            .elapsed()
            .ok()
            .and_then(|d| i64::try_from(d.as_secs()).ok())
            .ok_or("invalid JWT clock")?;
        let access = now
            .checked_add(self.access_seconds)
            .ok_or("JWT_EXPIRY exceeds the timestamp range")?;
        let refresh = now
            .checked_add(self.refresh_seconds)
            .ok_or("JWT_REFRESH_EXPIRY exceeds the timestamp range")?;
        Ok((now, access, refresh))
    }

    /// Only an explicit EC selection requests a change to the stored key.
    pub fn selected_ec_algorithm(&self) -> Result<Option<EcAlgorithm>, String> {
        let Some(alg) = self.signing_alg.requested() else {
            return Ok(None);
        };
        match alg {
            "HS256" => Err("JWT_SIGNING_ALG=HS256 is retired; use ES256, ES384 or SM2".into()),
            "SM2" if self.profile == CryptoProfile::Standard => {
                Err("JWT_SIGNING_ALG=SM2 requires CRYPTO_ALGORITHM_PROFILE=smx or hybrid".into())
            }
            "SM2" if self.profile == CryptoProfile::Hybrid && self.sm2_pem.is_none() => {
                Err("JWT_SIGNING_ALG=SM2 under hybrid requires SM2_PRIVATE_KEY_FILE".into())
            }
            "SM2" => Ok(None),
            alg => {
                let ec = EcAlgorithm::from_alg(alg)
                    .ok_or("JWT_SIGNING_ALG must be ES256, ES384 or SM2")?;
                if self.profile == CryptoProfile::Smx {
                    return Err(format!(
                        "JWT_SIGNING_ALG={alg} is not supported for profile smx"
                    ));
                }
                Ok(Some(ec))
            }
        }
    }

    /// Configured default before opening the keystore. See `AuthServer::signing_alg` at runtime.
    pub fn effective_signing_alg(&self) -> &str {
        let ec = self.signing_alg.requested().and_then(EcAlgorithm::from_alg);
        if self.profile == CryptoProfile::Smx
            || (self.profile == CryptoProfile::Hybrid && self.sm2_pem.is_some() && ec.is_none())
        {
            "SM2"
        } else {
            ec.unwrap_or(EcAlgorithm::Es256).as_str()
        }
    }
}
fn duration(raw: &str) -> Result<i64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("invalid JWT duration".into());
    }
    let mut rest = s;
    let mut total_secs: u64 = 0;
    let mut total_nanos: u64 = 0;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(rest.len());
        let (num_str, after_num) = rest.split_at(num_end);
        let value: u64 = num_str.parse().map_err(|_| "invalid JWT duration")?;
        let unit_end = after_num
            .find(|c: char| c.is_ascii_digit() || c.is_whitespace())
            .unwrap_or(after_num.len());
        let (unit, tail) = after_num.split_at(unit_end);
        let (secs, nanos_mul) = match unit {
            "ns" | "nsec" | "nsecs" | "nanosecond" | "nanoseconds" => (0, 1),
            "us" | "µs" | "μs" | "usec" | "usecs" | "microsecond" | "microseconds" => (0, 1_000),
            "ms" | "msec" | "msecs" | "millisecond" | "milliseconds" => (0, 1_000_000),
            "s" | "sec" | "secs" | "second" | "seconds" => (1, 0),
            "m" | "min" | "mins" | "minute" | "minutes" => (60, 0),
            "h" | "hr" | "hrs" | "hour" | "hours" => (3600, 0),
            "d" | "day" | "days" => (86_400, 0),
            "w" | "wk" | "wks" | "week" | "weeks" => (7 * 86_400, 0),
            _ => return Err("invalid JWT duration".into()),
        };
        if secs > 0 {
            total_secs = value
                .checked_mul(secs)
                .and_then(|v| total_secs.checked_add(v))
                .ok_or_else(|| "invalid JWT duration".to_owned())?;
        } else {
            total_nanos = value
                .checked_mul(nanos_mul)
                .and_then(|v| total_nanos.checked_add(v))
                .ok_or_else(|| "invalid JWT duration".to_owned())?;
            total_secs = total_secs
                .checked_add(total_nanos / 1_000_000_000)
                .ok_or_else(|| "invalid JWT duration".to_owned())?;
            total_nanos %= 1_000_000_000;
        }
        rest = tail.trim_start();
    }
    i64::try_from(total_secs).map_err(|_| "invalid JWT duration".into())
}

fn go_bool(raw: &str) -> bool {
    matches!(raw, "1" | "t" | "T" | "true" | "TRUE" | "True")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn worker_dsn_ignores_blank_settings() {
        const NAME: &str = "config::tests::worker_dsn_ignores_blank_settings";
        const WORKER: &str = " user=worker ";
        if let Ok(case) = std::env::var("AUTH_WORKER_CONFIG_CASE") {
            let expected = (case == "explicit").then_some(WORKER);
            let cfg = Config::for_secret("x".repeat(32));
            assert!(cfg.worker_dsn.as_deref() == expected);
            let host = HostConfig::parse_ordered("", &[]).unwrap();
            let cfg = Config::from_host(&host, true).unwrap();
            assert!(cfg.worker_dsn.as_deref() == expected);
            for (setting, fallback) in [
                ("   ", None),
                (WORKER, Some(WORKER)),
                ("user=file", Some("user=file")),
            ] {
                let yaml = format!("db:\n  worker_dsn: '{setting}'");
                let host = HostConfig::parse_ordered(&yaml, &[]).unwrap();
                let cfg = Config::from_host(&host, true).unwrap();
                let selected = if case == "missing" {
                    fallback
                } else {
                    expected
                };
                assert!(cfg.worker_dsn.as_deref() == selected);
            }
            return;
        }
        for (case, worker) in [
            ("missing", None),
            ("explicit", Some(WORKER)),
            ("blank", Some(" \t ")),
        ] {
            let mut cmd = std::process::Command::new(std::env::current_exe().unwrap());
            cmd.env_clear()
                .envs(setjoin_conformance::coverage_env())
                .args(["--exact", NAME])
                .env("AUTH_WORKER_CONFIG_CASE", case)
                .env("DB_DSN", "user=app")
                .env("JWT_SECRET", "x".repeat(32));
            if let Some(dsn) = worker {
                cmd.env("DB_WORKER_DSN", dsn);
            }
            let output = cmd.output().unwrap();
            assert!(
                output.status.success()
                    && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
                "worker configuration case {case} failed"
            );
        }
    }

    #[test]
    fn refresh_lifetime_must_fit_the_absolute_expiration() {
        let mut cfg = Config::for_secret(String::new());
        let (issued, access, refresh) = cfg.session_times().unwrap();
        assert_eq!(access - issued, 3600);
        assert_eq!(refresh - issued, 2_592_000);
        cfg.refresh_seconds = duration("9223372036854775807s").unwrap();
        assert_eq!(
            cfg.session_times(),
            Err("JWT_REFRESH_EXPIRY exceeds the timestamp range")
        );
    }

    #[test]
    fn effective_signing_alg_reflects_profile_and_sm2_key() {
        let mut cfg = Config::for_secret("test-secret-at-least-32-bytes-long".into());
        assert_eq!(cfg.effective_signing_alg(), "ES256");

        cfg.profile = CryptoProfile::Standard;
        cfg.sm2_pem = Some("dummy-pem".into());
        assert_eq!(cfg.effective_signing_alg(), "ES256");

        cfg.profile = CryptoProfile::Smx;
        assert_eq!(cfg.effective_signing_alg(), "SM2");

        cfg.profile = CryptoProfile::Hybrid;
        assert_eq!(cfg.effective_signing_alg(), "SM2");

        cfg.sm2_pem = None;
        assert_eq!(cfg.effective_signing_alg(), "ES256");

        cfg.sm2_pem = Some("dummy-pem".into());
        cfg.signing_alg = "ES256".into();
        assert_eq!(cfg.effective_signing_alg(), "ES256");
    }
}

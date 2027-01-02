use crate::error::CliError;
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    Token,
    Oauth,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionConfig {
    pub server_url: String,
    pub auth_kind: AuthKind,
    pub access_token: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_endpoint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at_epoch_secs: Option<u64>,
    #[serde(default)]
    pub scopes: Vec<String>,
}

pub fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn transport_url(raw: &str, require_https: bool) -> Option<url::Url> {
    if raw.contains('\\') || raw.chars().any(char::is_control) {
        return None;
    }
    let parsed = url::Url::parse(raw).ok()?;
    let host = parsed.host_str()?;
    // URL normalization can discard empty userinfo, extra slashes and
    // non-literal spellings of loopback. Check the original authority too.
    let authority = raw
        .get(parsed.scheme().len()..)?
        .strip_prefix("://")?
        .split(['/', '?', '#'])
        .next()?;
    if host.is_empty()
        || authority.is_empty()
        || authority.contains('@')
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    if parsed.scheme() == "https" {
        return Some(parsed);
    }
    let loopback = matches!(host, "127.0.0.1" | "[::1]" | "localhost")
        && authority.get(..host.len())?.eq_ignore_ascii_case(host)
        && matches!(authority.as_bytes().get(host.len()), None | Some(b':'));
    (!require_https && parsed.scheme() == "http" && loopback).then_some(parsed)
}

pub(crate) fn oauth_url(raw: &str, require_https: bool) -> Result<url::Url, CliError> {
    transport_url(raw, require_https)
        .filter(|url| url.fragment().is_none())
        .ok_or_else(|| CliError::Auth("invalid or insecure OAuth endpoint".into()))
}

pub fn normalize_server_url(raw: &str) -> Result<String, CliError> {
    let parsed = transport_url(raw.trim(), false).ok_or_else(|| {
        CliError::InvalidArgs(
            "server URL must be http(s) with host and no credentials, HTTP only on loopback".into(),
        )
    })?;
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CliError::InvalidArgs(
            "server URL must not include query or fragment".into(),
        ));
    }
    Ok(parsed.as_str().trim_end_matches('/').to_owned())
}

pub fn resolve_config_path(explicit: Option<&Path>) -> Result<PathBuf, CliError> {
    if let Some(p) = explicit {
        return Ok(p.to_path_buf());
    }
    if let Ok(env_path) = std::env::var("SETJOIN_AGENT_CONFIG") {
        let trimmed = env_path.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    default_config_path()
}

#[cfg(windows)]
fn default_config_path() -> Result<PathBuf, CliError> {
    if let Ok(appdata) = std::env::var("APPDATA") {
        if !appdata.trim().is_empty() {
            return Ok(PathBuf::from(appdata)
                .join("setjoin")
                .join("agent-session.json"));
        }
    }
    if let Ok(profile) = std::env::var("USERPROFILE") {
        if !profile.trim().is_empty() {
            return Ok(PathBuf::from(profile)
                .join(".config")
                .join("setjoin")
                .join("agent-session.json"));
        }
    }
    Err(CliError::Config(
        "cannot locate config directory (APPDATA/USERPROFILE unset); pass --config".into(),
    ))
}

#[cfg(not(windows))]
fn default_config_path() -> Result<PathBuf, CliError> {
    if let Ok(xdg) = std::env::var("XDG_CONFIG_HOME") {
        if !xdg.trim().is_empty() {
            return Ok(PathBuf::from(xdg)
                .join("setjoin")
                .join("agent-session.json"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.trim().is_empty() {
            return Ok(PathBuf::from(home)
                .join(".config")
                .join("setjoin")
                .join("agent-session.json"));
        }
    }
    Err(CliError::Config(
        "cannot locate config directory (XDG_CONFIG_HOME/HOME unset); pass --config".into(),
    ))
}

pub fn load_session(path: &Path) -> Result<SessionConfig, CliError> {
    let raw = fs::read_to_string(path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CliError::Auth(format!(
                "no saved session at {} — run `setjoin-agent login` first",
                path.display()
            ))
        } else {
            CliError::Io(e)
        }
    })?;
    let mut cfg: SessionConfig = serde_json::from_str(&raw)
        .map_err(|e| CliError::Config(format!("invalid session file {}: {e}", path.display())))?;
    cfg.server_url = normalize_server_url(&cfg.server_url)?;
    if let Some(endpoint) = &mut cfg.token_endpoint {
        *endpoint = oauth_url(endpoint, cfg.server_url.starts_with("https://"))?.into();
    }
    Ok(cfg)
}

pub fn save_session(path: &Path, session: &SessionConfig) -> Result<(), CliError> {
    let base = normalize_server_url(&session.server_url)?;
    if let Some(endpoint) = &session.token_endpoint {
        oauth_url(endpoint, base.starts_with("https://"))?;
    }
    let parent = path
        .parent()
        .ok_or_else(|| CliError::Config("session path has no parent directory".into()))?;
    create_dir_secure(parent)?;

    let bytes = serde_json::to_vec_pretty(session)?;
    let tmp_path = parent.join(session_temp_name());
    write_file_secure(&tmp_path, &bytes)?;
    if let Err(error) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(error.into());
    }
    Ok(())
}

fn session_temp_name() -> String {
    let mut random = [0u8; 16];
    rand::rng().fill_bytes(&mut random);
    format!(".session.tmp.{:032x}", u128::from_le_bytes(random))
}

pub fn delete_session(path: &Path) -> Result<bool, CliError> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CliError::Io(e)),
    }
}

#[cfg(unix)]
fn create_dir_secure(dir: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)?;
    Ok(())
}

#[cfg(not(unix))]
fn create_dir_secure(dir: &Path) -> Result<(), CliError> {
    fs::create_dir_all(dir)?;
    Ok(())
}

fn write_file_secure(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.create_new(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // O_CREAT|O_EXCL already refuses symlinks. Also request O_NOFOLLOW
        // explicitly on the supported desktop Unix ABIs.
        let no_follow = match (std::env::consts::OS, std::env::consts::ARCH) {
            ("macos" | "ios" | "freebsd" | "openbsd" | "netbsd" | "dragonfly", _) => 0x100,
            ("linux" | "android", "arm" | "aarch64" | "powerpc" | "powerpc64") => 0x8000,
            ("linux" | "android", "x86" | "x86_64" | "riscv64" | "s390x" | "loongarch64") => {
                0x20000
            }
            _ => return Err(CliError::Config("unsupported session file ABI".into())),
        };
        options.mode(0o600).custom_flags(no_follow);
    }
    let mut file = options.open(path)?;
    if let Err(error) = file.write_all(bytes).and_then(|_| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(error.into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_requires_a_host_and_literal_loopback_for_http() {
        for bad in [
            "http://mail.example",
            "http://x.localhost",
            "http://127.1",
            "http://0x7f000001",
            "http://[::2]",
            "https:///missing",
            "https://@mail.example",
            "https://user@mail.example",
            r"https://mail.example\path",
        ] {
            assert!(normalize_server_url(bad).is_err(), "{bad}");
            assert!(oauth_url(bad, false).is_err(), "{bad}");
        }
        for host in ["localhost", "127.0.0.1", "[::1]"] {
            let raw = format!("http://{host}:8080/tenant");
            assert_eq!(normalize_server_url(&raw).unwrap(), raw);
            assert!(oauth_url(&raw, false).is_ok());
            assert!(oauth_url(&raw, true).is_err());
        }
        assert!(oauth_url("https://id.example/token?tenant=1", true).is_ok());
    }

    #[test]
    fn saved_session_rejects_insecure_base_or_token_endpoint() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("session");
        for (server, endpoint) in [
            ("http://mail.example", "https://id.example/token"),
            ("https://mail.example", "http://localhost/token"),
            ("https://mail.example", "https://user@id.example/token"),
        ] {
            let cfg = serde_json::json!({
                "server_url": server, "auth_kind": "oauth",
                "access_token": "", "token_endpoint": endpoint,
            });
            fs::write(&path, cfg.to_string()).unwrap();
            assert!(load_session(&path).is_err());
            let session = serde_json::from_value(cfg).unwrap();
            assert!(save_session(&path, &session).is_err());
        }
    }

    #[test]
    fn session_temp_files_are_random_and_exclusive() {
        let dir = tempfile::tempdir().unwrap();
        let name = session_temp_name();
        assert_ne!(name, session_temp_name());
        let path = dir.path().join(name);
        write_file_secure(&path, b"first").unwrap();
        assert!(write_file_secure(&path, b"second").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"first");
        #[cfg(unix)]
        {
            use std::os::unix::fs::{symlink, PermissionsExt};
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let link = dir.path().join("link");
            symlink(&path, &link).unwrap();
            assert!(write_file_secure(&link, b"second").is_err());
            assert_eq!(fs::read(&path).unwrap(), b"first");
        }
    }
}

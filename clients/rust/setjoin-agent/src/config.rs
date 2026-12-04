use crate::error::CliError;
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

pub fn normalize_server_url(raw: &str) -> Result<String, CliError> {
    let trimmed = raw.trim().trim_end_matches('/');
    let parsed = url::Url::parse(trimmed)
        .map_err(|e| CliError::InvalidArgs(format!("invalid server URL '{raw}': {e}")))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none() {
        return Err(CliError::InvalidArgs(format!(
            "server URL must be http(s) with host: '{raw}'"
        )));
    }
    if parsed.query().is_some() || parsed.fragment().is_some() {
        return Err(CliError::InvalidArgs(
            "server URL must not include query or fragment".into(),
        ));
    }
    Ok(trimmed.to_owned())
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
    let cfg: SessionConfig = serde_json::from_str(&raw)
        .map_err(|e| CliError::Config(format!("invalid session file {}: {e}", path.display())))?;
    Ok(cfg)
}

pub fn save_session(path: &Path, session: &SessionConfig) -> Result<(), CliError> {
    let parent = path
        .parent()
        .ok_or_else(|| CliError::Config("session path has no parent directory".into()))?;
    create_dir_secure(parent)?;

    let bytes = serde_json::to_vec_pretty(session)?;
    let tmp_name = format!(
        ".{}.tmp.{}",
        path.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("session"),
        std::process::id()
    );
    let tmp_path = parent.join(tmp_name);
    write_file_secure(&tmp_path, &bytes)?;
    fs::rename(&tmp_path, path)?;
    ensure_file_mode(path)?;
    Ok(())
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

#[cfg(unix)]
fn write_file_secure(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn write_file_secure(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    f.write_all(bytes)?;
    f.sync_all()?;
    Ok(())
}

#[cfg(unix)]
fn ensure_file_mode(path: &Path) -> Result<(), CliError> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn ensure_file_mode(_path: &Path) -> Result<(), CliError> {
    Ok(())
}

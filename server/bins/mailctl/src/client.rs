#![forbid(unsafe_code)]

use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::Value;
use std::{env, io::Read};

#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Config {
    #[serde(deserialize_with = "null_as_zero")]
    pub server: String,
    #[serde(deserialize_with = "null_as_zero")]
    pub auth: Auth,
}
#[derive(Default, Deserialize)]
#[serde(default)]
pub(super) struct Auth {
    #[serde(deserialize_with = "null_as_zero")]
    pub token: String,
    #[serde(deserialize_with = "null_as_zero")]
    pub api_key: String,
    #[serde(deserialize_with = "null_as_zero")]
    pub mode: String,
    #[serde(deserialize_with = "null_as_zero")]
    pub refresh_token: String,
}

/// Configuration fields default to empty on YAML null (`~`,
/// `null`, or nothing after the colon).
fn null_as_zero<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

#[derive(Debug)]
pub struct Failure {
    pub message: String,
    pub code: i32,
    pub status: u16,
    pub problem_code: String,
    pub problem_type: String,
}
impl From<String> for Failure {
    fn from(message: String) -> Self {
        Self {
            message,
            code: 1,
            status: 0,
            problem_code: String::new(),
            problem_type: String::new(),
        }
    }
}
impl From<&str> for Failure {
    fn from(s: &str) -> Self {
        s.to_owned().into()
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}
impl Failure {
    pub fn exit(mut self, code: i32) -> Self {
        self.code = code;
        self
    }
}

pub struct Api {
    server: String,
    token: String,
    http: Client,
}

impl Api {
    pub(super) fn require_operator_token(&self) -> Result<(), Failure> {
        if self.token.is_empty() {
            return Err("authenticated operator token required".into());
        }
        Ok(())
    }
    pub(super) fn operator(&self, socket: &str) -> Result<Self, Failure> {
        if !std::path::Path::new(socket).is_absolute() {
            return Err("--unix-socket must be an absolute path".into());
        }
        let http = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(std::time::Duration::from_secs(30))
            .unix_socket(std::path::Path::new(socket))
            .build()
            .map_err(|_| "cannot create private operator client")?;
        Ok(Self {
            server: "http://localhost".into(),
            token: self.token.clone(),
            http,
        })
    }
    pub(super) fn override_server(mut self, server: &str) -> Self {
        if !server.is_empty() {
            self.server = server.to_owned();
        }
        self
    }
    pub fn at_server(server: &str) -> Result<Self, String> {
        setjoin_tls::install_default_provider();
        Ok(Self {
            server: server.into(),
            token: String::new(),
            http: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())?,
        })
    }
    pub fn load() -> Result<Self, String> {
        let path = account_home().join(".mailctl/config.yaml");
        let cfg: Config = match std::fs::read(&path) {
            Ok(data) => parse_config(&data).map_err(|e| {
                format!(
                    "Config error: parse {}: {e}\nRun 'mailctl login <server>' first.",
                    path.display()
                )
            })?,
            Err(_) => Config::default(),
        };
        let server = nonempty("MAILCTL_SERVER").unwrap_or(cfg.server);
        let token = nonempty("MAILCTL_TOKEN")
            .or_else(|| nonempty("MAILCTL_API_KEY"))
            .unwrap_or(if cfg.auth.token.is_empty() {
                cfg.auth.api_key
            } else {
                cfg.auth.token
            });
        setjoin_tls::install_default_provider();
        Ok(Self {
            server,
            token,
            http: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .build()
                .map_err(|e| e.to_string())?,
        })
    }

    pub fn stream_get(&self, path: &str) -> Result<reqwest::blocking::Response, Failure> {
        let mut req = self.http.get(format!("{}{}", self.server, api_path(path)));
        if !self.token.is_empty() {
            req = req.bearer_auth(&self.token);
        }
        checked_response(req.send().map_err(|e| format!("http: {e}"))?)
    }
    pub fn raw_json(
        &self,
        method: &str,
        path: &str,
        body: Vec<u8>,
        decode: bool,
    ) -> Result<Value, Failure> {
        let mut req = self
            .http
            .request(
                parse_method(method)?,
                format!("{}{}", self.server, api_path(path)),
            )
            .header("Content-Type", "application/json")
            .body(body);
        if !self.token.is_empty() {
            req = req.bearer_auth(&self.token);
        }
        decode_response(req.send().map_err(|e| format!("http: {e}"))?, decode, 0)
    }
    pub fn bytes(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: Option<Vec<u8>>,
        headers: &[(&str, String)],
        limit: u64,
    ) -> Result<(Vec<u8>, reqwest::header::HeaderMap), Failure> {
        let mut req = self.http.request(
            parse_method(method)?,
            format!("{}{}", self.server, api_path(path)),
        );
        if let Some(t) = content_type {
            req = req.header("Content-Type", t);
        }
        if let Some(b) = body {
            req = req.body(b);
        }
        if !self.token.is_empty() {
            req = req.bearer_auth(&self.token);
        }
        for (k, v) in headers {
            req = req.header(*k, v);
        }
        let response = checked_response(req.send().map_err(|e| format!("http: {e}"))?)?;
        let headers = response.headers().clone();
        let mut data = Vec::new();
        response
            .take(if limit > 0 { limit + 1 } else { u64::MAX })
            .read_to_end(&mut data)
            .map_err(|e| format!("read response: {e}"))?;
        if limit > 0 && data.len() as u64 > limit {
            return Err(format!("response exceeded the {limit}-byte client limit").into());
        }
        Ok((data, headers))
    }
    pub fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        decode: bool,
    ) -> Result<Value, String> {
        self.request(method, path, body, decode)
            .map_err(|e| e.message)
    }
    pub fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        decode: bool,
    ) -> Result<Value, Failure> {
        self.with_headers(method, path, body, decode, &[], 0)
    }
    pub fn with_headers(
        &self,
        method: &str,
        path: &str,
        body: Option<Value>,
        decode: bool,
        headers: &[(&str, String)],
        limit: u64,
    ) -> Result<Value, Failure> {
        let path = api_path(path);
        let url = format!("{}{path}", self.server);
        let method = parse_method(method)?;
        if !url.starts_with("http://") && !url.starts_with("https://") {
            let method = method.as_str();
            let verb = format!("{}{}", &method[..1], method[1..].to_ascii_lowercase());
            let scheme = url.split_once(':').map(|(s, _)| s).unwrap_or("");
            return Err(
                format!("http: {verb} {url:?}: unsupported protocol scheme {scheme:?}").into(),
            );
        }
        let mut request = self
            .http
            .request(method, url)
            .header("Content-Type", "application/json");
        if !self.token.is_empty() {
            request = request.bearer_auth(&self.token);
        }
        for (k, v) in headers {
            request = request.header(*k, v);
        }
        if let Some(body) = body {
            request = request.body(body.to_string());
        }
        let response = request.send().map_err(|e| format!("http: {e}"))?;
        if path.starts_with("/operator/backup/")
            && response.status().as_u16() < 400
            && response.status() != reqwest::StatusCode::OK
        {
            return Err("unexpected private operator HTTP status".into());
        }
        decode_response(response, decode, limit)
    }
}
fn parse_method(method: &str) -> Result<reqwest::Method, Failure> {
    method.parse().map_err(|_| "invalid HTTP method".into())
}

fn nonempty(key: &str) -> Option<String> {
    env::var(key).ok().filter(|s| !s.is_empty())
}
fn one_line(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

pub fn json_text(value: &Value, pretty: bool) -> String {
    if pretty {
        format!("{value:#}")
    } else {
        value.to_string()
    }
}

/// Keep human strings unquoted. Use JSON for structured values so large IDs
/// retain their precision, including inside tables.
pub fn display_value(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Decode the operator YAML configuration.
pub(super) fn parse_config(raw: &[u8]) -> Result<Config, String> {
    serde_saphyr::from_slice(raw).map_err(|e| e.to_string())
}

pub(super) fn account_home() -> std::path::PathBuf {
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::fs::MetadataExt;
        if let (Ok(metadata), Ok(passwd)) = (
            std::fs::metadata("/proc/self"),
            std::fs::read_to_string("/etc/passwd"),
        ) {
            for line in passwd.lines() {
                let fields: Vec<_> = line.split(':').collect();
                if fields.len() >= 6 && fields[2].parse::<u32>().ok() == Some(metadata.uid()) {
                    return fields[5].into();
                }
            }
        }
    }
    env::var_os("HOME").unwrap_or_default().into()
}

fn api_path(path: &str) -> String {
    const PINNED: &[&str] = &[
        "/auth",
        "/jmap",
        "/.well-known",
        "/caldav",
        "/carddav",
        "/scim",
        "/rtc",
        "/setup",
        "/operator/backup",
        "/approvals/email",
        "/link-protect",
        "/admin/migration/m365",
        "/updates",
        "/downloads",
        "/health",
        "/ready",
        "/metrics",
        "/api",
        "/terms",
        "/favicon.ico",
    ];
    let path_only = path.split_once('?').map_or(path, |(base, _)| base);
    if PINNED
        .iter()
        .any(|p| path_only == *p || path_only.starts_with(&format!("{p}/")))
    {
        path.to_owned()
    } else {
        format!("/api{path}")
    }
}

fn checked_response(
    response: reqwest::blocking::Response,
) -> Result<reqwest::blocking::Response, Failure> {
    if !response.status().is_success() {
        let status = response.status();
        let retry = response
            .headers()
            .get("Retry-After")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_owned();
        let mut bytes = Vec::new();
        response
            .take(1_048_577)
            .read_to_end(&mut bytes)
            .map_err(|e| format!("HTTP {}: read problem response: {e}", status.as_u16()))?;
        let mut code = String::new();
        let mut problem_type = String::new();
        let detail;
        let mut remediation = String::new();
        let mut retry = retry;
        if bytes.len() > 1_048_576 {
            detail = "problem response exceeded the 1 MiB client limit".to_owned();
            retry.clear();
        } else if let Ok(value) = crate::offline::strict::<Option<Problem>>(&bytes) {
            let value = value.unwrap_or_default();
            code = value.code;
            problem_type = value.problem_type;
            detail = if value.detail.is_empty() {
                status.canonical_reason().unwrap_or("").to_owned()
            } else {
                one_line(&value.detail)
            };
            remediation = one_line(&value.remediation);
            if retry.is_empty() {
                retry = value.retry_after;
            }
        } else {
            let d = std::str::from_utf8(&bytes)
                .map(one_line)
                .unwrap_or_default();
            detail = if d.is_empty() {
                status.canonical_reason().unwrap_or("").to_owned()
            } else {
                d
            };
        }
        let mut error = format!("HTTP {}", status.as_u16());
        if !code.is_empty() {
            error.push_str(&format!(" {code}"));
        }
        if !detail.is_empty() {
            error.push_str(&format!(": {detail}"));
        }
        if !remediation.is_empty() {
            error.push_str(&format!(" (remediation: {remediation})"));
        }
        if !retry.is_empty() {
            error.push_str(&format!(" (retry after: {})", one_line(&retry)));
        }
        return Err(Failure {
            message: error,
            code: 1,
            status: status.as_u16(),
            problem_code: code,
            problem_type,
        });
    }
    Ok(response)
}

fn decode_response(
    response: reqwest::blocking::Response,
    decode: bool,
    limit: u64,
) -> Result<Value, Failure> {
    let response = checked_response(response)?;
    if !decode {
        return Ok(Value::Null);
    }
    let mut bytes = Vec::new();
    response
        .take(if limit > 0 { limit + 1 } else { u64::MAX })
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if limit > 0 && bytes.len() as u64 > limit {
        return Err(format!("response exceeded the {limit}-byte client limit").into());
    }
    crate::offline::strict(&bytes).map_err(|e| format!("invalid JSON response: {e}").into())
}

#[derive(Default, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Problem {
    #[serde(rename = "type", deserialize_with = "crate::models::null_default")]
    problem_type: String,
    #[serde(deserialize_with = "crate::models::null_default")]
    code: String,
    #[serde(deserialize_with = "crate::models::null_default")]
    detail: String,
    #[serde(rename = "instance", deserialize_with = "crate::models::null_default")]
    _instance: String,
    #[serde(rename = "retryable")]
    _retryable: Option<bool>,
    #[serde(deserialize_with = "crate::models::null_default")]
    remediation: String,
    #[serde(deserialize_with = "crate::models::null_default")]
    retry_after: String,
}

#[cfg(test)]
mod tests {
    use super::parse_config;

    /// `(server, token, api_key, mode, refresh_token)`, or `None` = parse error.
    fn parsed(raw: &str) -> Option<[String; 5]> {
        parse_config(raw.as_bytes()).ok().map(|c| {
            [
                c.server,
                c.auth.token,
                c.auth.api_key,
                c.auth.mode,
                c.auth.refresh_token,
            ]
        })
    }

    /// Operator YAML shapes, aliases, null handling and parser errors.
    #[test]
    fn config_document_shapes() {
        #[rustfmt::skip]
        let cases: &[(&str, Option<[&str; 5]>)] = &[
            ("server: https://a.test\nauth:\n  token: cfg-token\n  api_key: cfg-key\n", Some(["https://a.test", "cfg-token", "cfg-key", "", ""])),
            ("server: \"https://a.test\"\nauth: { token: cfg-token }\n", Some(["https://a.test", "cfg-token", "", "", ""])),
            ("server: https://example.test\nauth:\n    mode: jwt\n    api_key: retained-key\n    token: old-access\n    refresh_token: old-refresh\n", Some(["https://example.test", "old-access", "retained-key", "jwt", "old-refresh"])),
            ("server: s\nextra: 1\nauth:\n  other: 2\n  token: t\n", Some(["s", "t", "", "", ""])),
            ("", Some(["", "", "", "", ""])),
            ("\n", Some(["", "", "", "", ""])),
            ("# only a comment\n", Some(["", "", "", "", ""])),
            ("---\n", Some(["", "", "", "", ""])),
            ("~\n", Some(["", "", "", "", ""])),
            ("null\n", Some(["", "", "", "", ""])),
            ("# c\nserver: s # trailing\n", Some(["s", "", "", "", ""])),
            ("server: \"a\\\tb\\u00e9\"\n", Some(["a\tb\u{e9}", "", "", "", ""])),
            ("server: 'it''s'\n", Some(["it's", "", "", "", ""])),
            ("server: 8080\n", Some(["8080", "", "", "", ""])),
            ("server: 1.5\n", Some(["1.5", "", "", "", ""])),
            ("server: 0x1F\n", Some(["0x1F", "", "", "", ""])),
            ("server: 1e3\n", Some(["1e3", "", "", "", ""])),
            ("auth: {token: true}\n", Some(["", "true", "", "", ""])),
            ("server: yes\n", Some(["yes", "", "", "", ""])),
            ("server: ~\n", Some(["", "", "", "", ""])),
            ("server: null\n", Some(["", "", "", "", ""])),
            ("server:\n", Some(["", "", "", "", ""])),
            ("server: !!str 1\n", Some(["1", "", "", "", ""])),
            ("server: !custom x\n", Some(["x", "", "", "", ""])),
            ("a: &x tok\nserver: *x\n", Some(["tok", "", "", "", ""])),
            ("server: |\n  line1\n  line2\n", Some(["line1\nline2\n", "", "", "", ""])),
            ("server: >\n  folded\n  text\n", Some(["folded text\n", "", "", "", ""])),
            ("server: [unclosed\n", None),
            ("- list\n", None),
            ("auth: str\n", None),
            ("server: [a, b]\n", None),
            ("server: {a: b}\n", None),
            ("server: a\nserver: b\n", None),
            ("server: a\n---\nserver: b\n", None),
            ("\u{feff}server: bom\n", Some(["bom", "", "", "", ""])),
            ("server:\ta\n", Some(["a", "", "", "", ""])),
            ("\tserver: a\n", Some(["a", "", "", "", ""])),
            ("server: a:b\n", Some(["a:b", "", "", "", ""])),
            ("server: http://h:1/p?q#f\n", Some(["http://h:1/p?q#f", "", "", "", ""])),
            ("server: \"\"\n", Some(["", "", "", "", ""])),
            ("auth:\n  token:\n", Some(["", "", "", "", ""])),
            ("auth: ~\n", Some(["", "", "", "", ""])),
            ("auth: {}\n", Some(["", "", "", "", ""])),
            ("{server: flow, auth: {api_key: k}}\n", Some(["flow", "", "k", "", ""])),
            ("server: -1\n", Some(["-1", "", "", "", ""])),
            ("server: .inf\n", Some([".inf", "", "", "", ""])),
            ("server: 0o17\n", Some(["0o17", "", "", "", ""])),
            ("server: 012\n", Some(["012", "", "", "", ""])),
            ("server: True\n", Some(["True", "", "", "", ""])),
            ("server: \"x\" trailing\n", None),
            ("server: a\n  b\n", Some(["a b", "", "", "", ""])),
            ("? server\n: complex\n", Some(["complex", "", "", "", ""])),
            ("%YAML 1.2\n---\nserver: directive\n", Some(["directive", "", "", "", ""])),
            ("server: a\n...\n", Some(["a", "", "", "", ""])),
            ("server: 99999999999999999999999\n", Some(["99999999999999999999999", "", "", "", ""])),
            ("auth:\n", Some(["", "", "", "", ""])),
            ("server: a\nauth:\n", Some(["a", "", "", "", ""])),
            ("server: \"~\"\n", Some(["~", "", "", "", ""])),
            ("auth:\n  token: ~\n  api_key: null\n  mode: jwt\n", Some(["", "", "", "jwt", ""])),
        ];
        let mismatches: Vec<String> = cases
            .iter()
            .copied()
            .filter_map(|(raw, expected)| {
                let (got, expected) = (parsed(raw), expected.map(|f| f.map(str::to_owned)));
                (got != expected).then(|| format!("{raw:?}: got {got:?}, want {expected:?}"))
            })
            .collect();
        assert!(mismatches.is_empty(), "{}", mismatches.join("\n"));
    }
}

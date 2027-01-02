use std::fmt;

#[derive(Debug)]
pub enum CliError {
    InvalidArgs(String),
    Config(String),
    Auth(String),
    Tls(String),
    Http(String),
    ResponseTooLarge,
    Api { status: u16, body: String },
    Io(std::io::Error),
    Json(serde_json::Error),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidArgs(msg) => write!(f, "invalid arguments: {msg}"),
            Self::Config(msg) => write!(f, "config error: {msg}"),
            Self::Auth(msg) => write!(f, "authentication error: {msg}"),
            Self::Tls(msg) => write!(f, "TLS error: {msg}"),
            Self::Http(msg) => write!(f, "HTTP error: {msg}"),
            Self::ResponseTooLarge => write!(f, "HTTP response exceeds 8 MiB"),
            Self::Api { status, body } => write!(f, "API error (HTTP {status}): {body}"),
            Self::Io(err) => write!(f, "I/O error: {err}"),
            Self::Json(err) => write!(f, "JSON error: {err}"),
        }
    }
}

impl std::error::Error for CliError {}

impl From<std::io::Error> for CliError {
    fn from(err: std::io::Error) -> Self {
        Self::Io(err)
    }
}

impl From<serde_json::Error> for CliError {
    fn from(err: serde_json::Error) -> Self {
        Self::Json(err)
    }
}

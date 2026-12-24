//! Error type for the spreadsheet engine.
//!
//! `Invalid` marks a package, XML part or model input that is corrupt.
//! `Unsupported` marks well-formed content outside the explicit C01 slice
//! profile: callers must keep the original rather than write through it.

use std::fmt;

/// Result alias used by the public API.
pub type Result<T> = std::result::Result<T, Error>;

/// Failure to read, edit or safely write a workbook.
#[derive(Debug)]
pub enum Error {
    /// Corrupt ZIP/XML, missing required parts or an inconsistent model.
    Invalid(String),
    /// Well-formed content outside the explicitly supported profile.
    Unsupported(String),
    /// A configured resource bound was exceeded.
    LimitExceeded(String),
    /// The requested edit or destination conflicts with current state.
    Conflict(String),
    /// Filesystem failure while reading or publishing a new file.
    Io(std::io::Error),
}

impl Error {
    /// True when the original must be kept read-only because a feature is
    /// outside the supported, safe-preservation profile.
    pub fn is_unsupported(&self) -> bool {
        matches!(self, Error::Unsupported(_))
    }

    /// True when the input is corrupt or structurally inconsistent.
    pub fn is_invalid(&self) -> bool {
        matches!(self, Error::Invalid(_))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Invalid(message) => write!(f, "invalid spreadsheet package: {message}"),
            Error::Unsupported(message) => {
                write!(
                    f,
                    "unsupported spreadsheet content (keep the original): {message}"
                )
            }
            Error::LimitExceeded(message) => write!(f, "spreadsheet limit exceeded: {message}"),
            Error::Conflict(message) => write!(f, "spreadsheet edit conflict: {message}"),
            Error::Io(error) => write!(f, "spreadsheet I/O error: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error::Io(error)
    }
}

impl PartialEq for Error {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Error::Invalid(left), Error::Invalid(right))
            | (Error::Unsupported(left), Error::Unsupported(right))
            | (Error::LimitExceeded(left), Error::LimitExceeded(right))
            | (Error::Conflict(left), Error::Conflict(right)) => left == right,
            (Error::Io(left), Error::Io(right)) => left.kind() == right.kind(),
            _ => false,
        }
    }
}

/// Prefix an error with the sheet/cell/defined-name being processed so callers
/// can tell which reference shape refused a structural edit.
pub(crate) fn with_context(error: Error, context: &str) -> Error {
    match error {
        Error::Invalid(message) => Error::Invalid(format!("{context}: {message}")),
        Error::Unsupported(message) => Error::Unsupported(format!("{context}: {message}")),
        Error::LimitExceeded(message) => Error::LimitExceeded(format!("{context}: {message}")),
        Error::Conflict(message) => Error::Conflict(format!("{context}: {message}")),
        Error::Io(error) => Error::Io(error),
    }
}

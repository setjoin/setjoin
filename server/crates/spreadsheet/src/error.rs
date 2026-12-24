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

#[cfg(test)]
mod tests {
    use super::*;
    use std::error::Error as _;

    #[test]
    fn display_and_classification_cover_every_variant() {
        let invalid = Error::Invalid("bad package".to_owned());
        let unsupported = Error::Unsupported("macro".to_owned());
        let limit = Error::LimitExceeded("too many cells".to_owned());
        let conflict = Error::Conflict("duplicate".to_owned());
        let io = Error::Io(std::io::Error::new(
            std::io::ErrorKind::NotFound,
            "missing file",
        ));

        assert_eq!(
            invalid.to_string(),
            "invalid spreadsheet package: bad package"
        );
        assert_eq!(
            unsupported.to_string(),
            "unsupported spreadsheet content (keep the original): macro"
        );
        assert_eq!(
            limit.to_string(),
            "spreadsheet limit exceeded: too many cells"
        );
        assert_eq!(conflict.to_string(), "spreadsheet edit conflict: duplicate");
        assert_eq!(io.to_string(), "spreadsheet I/O error: missing file");

        assert!(invalid.is_invalid());
        assert!(!invalid.is_unsupported());
        assert!(unsupported.is_unsupported());
        assert!(!unsupported.is_invalid());
        assert!(!limit.is_invalid());
        assert!(!conflict.is_unsupported());
    }

    #[test]
    fn source_and_io_conversion_preserve_the_underlying_error() {
        let io = Error::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "denied",
        ));
        assert_eq!(
            io.source().map(|error| error.to_string()),
            Some("denied".to_owned())
        );
        for error in [
            Error::Invalid("x".to_owned()),
            Error::Unsupported("x".to_owned()),
            Error::LimitExceeded("x".to_owned()),
            Error::Conflict("x".to_owned()),
        ] {
            assert!(error.source().is_none(), "non-I/O errors have no source");
        }
        let converted: Error = std::io::Error::other("boom").into();
        assert!(matches!(converted, Error::Io(_)));
        assert_eq!(converted.to_string(), "spreadsheet I/O error: boom");
    }

    #[test]
    fn equality_compares_messages_and_io_kinds() {
        assert_eq!(
            Error::Invalid("same".to_owned()),
            Error::Invalid("same".to_owned())
        );
        assert_ne!(
            Error::Invalid("same".to_owned()),
            Error::Invalid("other".to_owned())
        );
        assert_eq!(
            Error::Unsupported("same".to_owned()),
            Error::Unsupported("same".to_owned())
        );
        assert_eq!(
            Error::LimitExceeded("same".to_owned()),
            Error::LimitExceeded("same".to_owned())
        );
        assert_eq!(
            Error::Conflict("same".to_owned()),
            Error::Conflict("same".to_owned())
        );
        assert_ne!(
            Error::Conflict("same".to_owned()),
            Error::Conflict("other".to_owned())
        );
        assert_eq!(
            Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "left")),
            Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "right"))
        );
        assert_ne!(
            Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "left")),
            Error::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "right"
            ))
        );
        assert_ne!(
            Error::Invalid("same".to_owned()),
            Error::Unsupported("same".to_owned())
        );
        assert_ne!(
            Error::LimitExceeded("same".to_owned()),
            Error::Io(std::io::Error::other("same"))
        );
    }

    #[test]
    fn with_context_prefixes_message_variants_and_keeps_io() {
        assert_eq!(
            with_context(Error::Invalid("inner".to_owned()), "ctx").to_string(),
            "invalid spreadsheet package: ctx: inner"
        );
        assert_eq!(
            with_context(Error::Unsupported("inner".to_owned()), "ctx").to_string(),
            "unsupported spreadsheet content (keep the original): ctx: inner"
        );
        assert_eq!(
            with_context(Error::LimitExceeded("inner".to_owned()), "ctx").to_string(),
            "spreadsheet limit exceeded: ctx: inner"
        );
        assert_eq!(
            with_context(Error::Conflict("inner".to_owned()), "ctx").to_string(),
            "spreadsheet edit conflict: ctx: inner"
        );
        let io = with_context(
            Error::Io(std::io::Error::new(std::io::ErrorKind::NotFound, "inner")),
            "ctx",
        );
        assert_eq!(io.to_string(), "spreadsheet I/O error: inner");
    }
}

//! Metadata for a committed Graph delta page or EWS SyncFolderItems page.
//! Keep the opaque provider cursor in protected storage separately. The fingerprints
//! detect mismatched records. They do not authenticate an untrusted store.
//! The wire format is flat ASCII with no escaping or nested values.
//! Graph accepts canonical v1.0 message and contact folder delta links in
//! the selected cloud. EWS takes the opaque SyncState, without SOAP markup.
#![forbid(unsafe_code)]

use percent_encoding::percent_decode_str;
use sha2::{Digest, Sha256};
use std::fmt;
use url::Url;

pub const MAX_ID_BYTES: usize = 512;
pub const MAX_CURSOR_BYTES: usize = 16 * 1024;
// v1:scope:watermark:sequence:cursor (two SHA-256 hex strings and two u64s).
pub const MAX_CHECKPOINT_BYTES: usize = 2 + 4 + 2 * 64 + 2 * 20;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Provider {
    GraphGlobal,
    GraphChina,
    Ews,
}

/// Use the exact immutable source identifiers, never folder display names.
#[derive(Clone, Copy)]
pub struct Scope<'a> {
    pub provider: Provider,
    pub tenant: &'a str,
    pub mailbox: &'a str,
    pub folder: &'a str,
}

impl fmt::Debug for Scope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Scope")
            .field("provider", &self.provider)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Progress {
    pub watermark: u64,
    pub sequence: u64,
}

impl Progress {
    fn follows(self, previous: Self) -> bool {
        self.watermark >= previous.watermark && self.sequence > previous.sequence
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CheckpointError {
    InvalidScope,
    ScopeMismatch,
    InvalidCursor,
    CursorMismatch,
    InvalidEncoding,
    StaleProgress,
    FullResyncRequired,
}

#[derive(Clone, Copy)]
pub enum Cursor<'a> {
    Available(&'a str),
    ExpiredToken,
}

impl fmt::Debug for Cursor<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Available(_) => "Available([redacted])",
            Self::ExpiredToken => "ExpiredToken",
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResumeDecision {
    Resume,
    FullResyncRequired,
}

#[derive(Eq, PartialEq)]
pub struct DeltaCheckpoint {
    scope: String,
    progress: Progress,
    // None is a durable full-resync requirement. A missing wire field is invalid.
    cursor: Option<String>,
}

impl fmt::Debug for DeltaCheckpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DeltaCheckpoint")
            .field("progress", &self.progress)
            .finish_non_exhaustive()
    }
}

impl Scope<'_> {
    fn fingerprint(self) -> Result<String, CheckpointError> {
        let mut hash = Sha256::new();
        hash.update(match self.provider {
            Provider::GraphGlobal => "v1:graph-global",
            Provider::GraphChina => "v1:graph-china",
            Provider::Ews => "v1:ews",
        });
        for id in [self.tenant, self.mailbox, self.folder] {
            if id.is_empty()
                || id.len() > MAX_ID_BYTES
                || id.trim() != id
                || id.chars().any(char::is_control)
            {
                return Err(CheckpointError::InvalidScope);
            }
            hash.update([0]);
            hash.update(id);
        }
        Ok(format!("{:x}", hash.finalize()))
    }

    fn validate_cursor(self, value: &str) -> Result<(), CheckpointError> {
        if value.is_empty()
            || value.len() > MAX_CURSOR_BYTES
            || !value.bytes().all(|b| b.is_ascii_graphic())
        {
            return Err(CheckpointError::InvalidCursor);
        }
        let valid = match self.provider {
            Provider::GraphGlobal => self.graph_link(value, "graph.microsoft.com"),
            Provider::GraphChina => self.graph_link(value, "microsoftgraph.chinacloudapi.cn"),
            Provider::Ews => value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=_-".contains(&b)),
        };
        if !valid {
            return Err(CheckpointError::InvalidCursor);
        }
        Ok(())
    }

    fn graph_link(self, value: &str, host: &str) -> bool {
        let Ok(url) = Url::parse(value) else {
            return false;
        };
        if url.scheme() != "https"
            || url.as_str() != value
            || url.host_str() != Some(host)
            || url.port().is_some()
            || !url.username().is_empty()
            || url.password().is_some()
            || url.fragment().is_some()
            || value.contains('\\')
            || !valid_graph_escapes(value)
        {
            return false;
        }
        let mut path = url.path().split('/');
        let ["", "v1.0", "users", mailbox, collection, folder, resource, "delta"] =
            std::array::from_fn(|_| path.next().unwrap_or_default())
        else {
            return false;
        };
        if path.next().is_some()
            || !matches!(
                (collection, resource),
                ("mailFolders", "messages") | ("contactFolders", "contacts")
            )
            || !percent_decode_str(mailbox).eq(self.mailbox.bytes())
            || !percent_decode_str(folder).eq(self.folder.bytes())
        {
            return false;
        }
        let mut found = false;
        for (key, val) in url.query_pairs() {
            if key.chars().chain(val.chars()).any(char::is_control) {
                return false;
            }
            if key.eq_ignore_ascii_case("$deltatoken") || key.eq_ignore_ascii_case("$skiptoken") {
                if found || val.trim().is_empty() {
                    return false;
                }
                found = true;
            } else if !matches!(
                key.as_ref(),
                "$select" | "$top" | "$filter" | "$orderby" | "$expand"
            ) {
                return false;
            }
        }
        found
    }
}

pub(super) fn valid_graph_escapes(value: &str) -> bool {
    value
        .split('%')
        .skip(1)
        .all(|part| part.len() >= 2 && part.bytes().take(2).all(|b| b.is_ascii_hexdigit()))
}

fn cursor_fingerprint(scope: &str, progress: Progress, cursor: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(scope);
    hash.update(progress.watermark.to_be_bytes());
    hash.update(progress.sequence.to_be_bytes());
    hash.update(cursor);
    format!("{:x}", hash.finalize())
}

fn valid_fingerprint(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl DeltaCheckpoint {
    /// Start a generation only after the initial page or a full resync commits.
    pub fn new(
        scope: Scope<'_>,
        progress: Progress,
        cursor: &str,
    ) -> Result<Self, CheckpointError> {
        let binding = scope.fingerprint()?;
        scope.validate_cursor(cursor)?;
        Ok(Self {
            cursor: Some(cursor_fingerprint(&binding, progress, cursor)),
            scope: binding,
            progress,
        })
    }

    pub fn progress(&self) -> Progress {
        self.progress
    }

    /// Pages can share a watermark. Each committed page needs a newer sequence.
    pub fn advance(
        &mut self,
        scope: Scope<'_>,
        next: Progress,
        cursor: &str,
    ) -> Result<(), CheckpointError> {
        self.check_scope(scope)?;
        if self.cursor.is_none() {
            return Err(CheckpointError::FullResyncRequired);
        }
        if !next.follows(self.progress) {
            return Err(CheckpointError::StaleProgress);
        }
        scope.validate_cursor(cursor)?;
        self.cursor = Some(cursor_fingerprint(&self.scope, next, cursor));
        self.progress = next;
        Ok(())
    }

    /// Expiry invalidates the cursor until a new generation is created.
    pub fn validate_resume(
        &mut self,
        scope: Scope<'_>,
        cursor: Cursor<'_>,
    ) -> Result<ResumeDecision, CheckpointError> {
        self.check_scope(scope)?;
        let (value, expected) = match (cursor, &self.cursor) {
            (Cursor::ExpiredToken, _) => {
                self.cursor = None;
                return Ok(ResumeDecision::FullResyncRequired);
            }
            (Cursor::Available(_), None) => return Ok(ResumeDecision::FullResyncRequired),
            (Cursor::Available(value), Some(expected)) => (value, expected),
        };
        scope.validate_cursor(value)?;
        if cursor_fingerprint(&self.scope, self.progress, value) != *expected {
            return Err(CheckpointError::CursorMismatch);
        }
        Ok(ResumeDecision::Resume)
    }

    fn check_scope(&self, scope: Scope<'_>) -> Result<(), CheckpointError> {
        if scope.fingerprint()? != self.scope {
            return Err(CheckpointError::ScopeMismatch);
        }
        Ok(())
    }

    pub fn encode(&self) -> String {
        format!(
            "v1:{}:{}:{}:{}",
            self.scope,
            self.progress.watermark,
            self.progress.sequence,
            self.cursor.as_deref().unwrap_or("-")
        )
    }

    /// Restore at or above the last trusted progress for this generation.
    /// Validate the separately held cursor before issuing a provider request.
    pub fn decode(
        encoded: &str,
        scope: Scope<'_>,
        floor: Progress,
    ) -> Result<Self, CheckpointError> {
        use CheckpointError::InvalidEncoding;
        if encoded.len() > MAX_CHECKPOINT_BYTES || !encoded.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(InvalidEncoding);
        }
        let mut parts = encoded.split(':');
        let [Some("v1"), Some(binding), Some(watermark), Some(sequence), Some(cursor), None] =
            std::array::from_fn(|_| parts.next())
        else {
            return Err(InvalidEncoding);
        };
        if !valid_fingerprint(binding) {
            return Err(InvalidEncoding);
        }
        let progress = Progress {
            watermark: watermark.parse().map_err(|_| InvalidEncoding)?,
            sequence: sequence.parse().map_err(|_| InvalidEncoding)?,
        };
        let checkpoint = Self {
            scope: binding.to_owned(),
            progress,
            cursor: match cursor {
                "-" => None,
                s if valid_fingerprint(s) => Some(s.to_owned()),
                _ => return Err(InvalidEncoding),
            },
        };
        // Classify noncanonical counters as malformed even for another scope.
        if checkpoint.encode() != encoded {
            return Err(InvalidEncoding);
        }
        checkpoint.check_scope(scope)?;
        if progress != floor && !progress.follows(floor) {
            return Err(CheckpointError::StaleProgress);
        }
        Ok(checkpoint)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use CheckpointError::*;

    const EWS: Scope<'_> = Scope {
        provider: Provider::Ews,
        tenant: "tenant-one",
        mailbox: "mailbox-one",
        folder: "folder-one",
    };
    const GRAPH: Scope<'_> = Scope {
        provider: Provider::GraphGlobal,
        ..EWS
    };
    const PAGE: Progress = Progress {
        watermark: 42,
        sequence: 7,
    };
    const STATE: &str = "sync-state-one";
    const LINK: &str = "https://graph.microsoft.com/v1.0/users/mailbox-one/mailFolders/folder-one/messages/delta?$deltatoken=opaque-page";

    #[test]
    fn v1_wire_format_is_stable() {
        let wire = concat!(
            "v1:532bfbeee1ea72a47ae8406adab96a09653d9afa38028f3d677a562c97ef3133:42:7:",
            "5f703969cca1b5e59c5df40fa4fbfd78cd9c5b5a223d5f8034fca8c3f4a49c63",
        );
        let cp = DeltaCheckpoint::new(EWS, PAGE, STATE).unwrap();
        assert_eq!(cp.encode(), wire);
        assert_eq!(DeltaCheckpoint::decode(wire, EWS, PAGE), Ok(cp));
    }

    #[test]
    fn restores_both_providers_without_serializing_identifiers_or_cursors() {
        for (scope, raw) in [(GRAPH, LINK), (EWS, STATE)] {
            let original = DeltaCheckpoint::new(scope, PAGE, raw).unwrap();
            let wire = original.encode();
            let mut restored = DeltaCheckpoint::decode(&wire, scope, PAGE).unwrap();
            assert_eq!(restored, original);
            let cursor = Cursor::Available(raw);
            let debug = format!("{scope:?} {cursor:?} {restored:?}");
            for private in [
                scope.tenant,
                scope.mailbox,
                scope.folder,
                "opaque-page",
                STATE,
                "https://",
            ] {
                assert!(!wire.contains(private));
                assert!(!debug.contains(private));
            }
            assert_eq!(
                restored.validate_resume(scope, cursor),
                Ok(ResumeDecision::Resume)
            );
        }
    }

    #[test]
    fn binds_each_identity_and_refuses_cross_scope_expiry() {
        let mut cp = DeltaCheckpoint::new(GRAPH, PAGE, LINK).unwrap();
        let wire = cp.encode();
        for scope in [
            Scope {
                tenant: "tenant-two",
                ..GRAPH
            },
            Scope {
                mailbox: "mailbox-two",
                ..GRAPH
            },
            Scope {
                folder: "Folder-one",
                ..GRAPH
            },
            Scope {
                provider: Provider::GraphChina,
                ..GRAPH
            },
            EWS,
        ] {
            assert_eq!(
                DeltaCheckpoint::decode(&wire, scope, PAGE),
                Err(ScopeMismatch)
            );
            assert_eq!(
                cp.validate_resume(scope, Cursor::ExpiredToken),
                Err(ScopeMismatch)
            );
            assert_eq!(cp.advance(scope, PAGE, LINK), Err(ScopeMismatch));
        }
        assert_eq!(cp.encode(), wire);
    }

    #[test]
    fn stale_or_malformed_pages_leave_the_last_commit_intact() {
        let mut cp = DeltaCheckpoint::new(EWS, PAGE, STATE).unwrap();
        let wire = cp.encode();
        for next in [
            PAGE,
            Progress {
                watermark: 41,
                sequence: 8,
            },
            Progress {
                watermark: 43,
                sequence: 7,
            },
            Progress {
                watermark: 43,
                sequence: 6,
            },
        ] {
            assert_eq!(cp.advance(EWS, next, STATE), Err(StaleProgress));
        }
        let next = Progress {
            sequence: 8,
            ..PAGE
        };
        assert_eq!(cp.advance(EWS, next, ""), Err(InvalidCursor));
        assert_eq!(cp.encode(), wire);
        cp.advance(EWS, next, "next-state").unwrap();
        assert_eq!(cp.progress(), next);
        assert_eq!(
            cp.validate_resume(EWS, Cursor::Available(STATE)),
            Err(CursorMismatch)
        );
        assert_eq!(
            cp.validate_resume(EWS, Cursor::Available("next-state")),
            Ok(ResumeDecision::Resume)
        );
        assert_eq!(DeltaCheckpoint::decode(&cp.encode(), EWS, PAGE), Ok(cp));
        assert_eq!(
            DeltaCheckpoint::decode(&wire, EWS, next),
            Err(StaleProgress)
        );
        let higher_watermark = Progress {
            watermark: 43,
            sequence: 6,
        };
        assert_eq!(
            DeltaCheckpoint::decode(&wire, EWS, higher_watermark),
            Err(StaleProgress)
        );
    }

    #[test]
    fn expired_token_requires_full_resync_even_after_restore() {
        for (scope, raw) in [(GRAPH, LINK), (EWS, STATE)] {
            let mut cp = DeltaCheckpoint::new(scope, PAGE, raw).unwrap();
            assert_eq!(
                cp.validate_resume(scope, Cursor::ExpiredToken),
                Ok(ResumeDecision::FullResyncRequired)
            );
            let mut restored = DeltaCheckpoint::decode(&cp.encode(), scope, PAGE).unwrap();
            assert_eq!(
                restored.validate_resume(scope, Cursor::Available(raw)),
                Ok(ResumeDecision::FullResyncRequired)
            );
            assert_eq!(
                restored.advance(
                    scope,
                    Progress {
                        sequence: 8,
                        ..PAGE
                    },
                    raw
                ),
                Err(FullResyncRequired)
            );
            assert_eq!(restored.progress(), PAGE);
        }
    }

    #[test]
    fn malformed_graph_escapes_cannot_advance_a_checkpoint() -> Result<(), CheckpointError> {
        let mut cp = DeltaCheckpoint::new(GRAPH, PAGE, LINK)?;
        let original = cp.encode();
        let next = Progress {
            sequence: 8,
            ..PAGE
        };
        for token in ["%", "%A", "%G0", "%0G", "%2F%"] {
            let link = LINK.replace("opaque-page", token);
            assert_eq!(cp.advance(GRAPH, next, &link), Err(InvalidCursor));
            assert_eq!(cp.encode(), original);
        }
        cp.advance(GRAPH, next, &LINK.replace("opaque-page", "%25%2f"))
    }

    #[test]
    fn graph_pins_cloud_and_decodes_path_segments_and_continuation_names() {
        let china = Scope {
            provider: Provider::GraphChina,
            folder: "folder/one",
            ..GRAPH
        };
        let link = "https://microsoftgraph.chinacloudapi.cn/v1.0/users/mailbox-one/contactFolders/folder%2Fone/contacts/delta?$select=id&%24skipToken=page";
        assert!(DeltaCheckpoint::new(china, PAGE, link).is_ok());
        for bad in [
            LINK.replace("https:", "http:"),
            LINK.replace("graph.microsoft.com", "microsoftgraph.chinacloudapi.cn"),
            LINK.replace("graph.microsoft.com", "graph.microsoft.com:8443"),
            LINK.replace("graph.microsoft.com", "user@graph.microsoft.com"),
            LINK.replace("mailbox-one", "mailbox-two"),
            LINK.replace("folder-one", "folder-two"),
            LINK.replace("messages", "nested/messages"),
            LINK.replace("opaque-page", ""),
            LINK.replace("opaque-page", "%0a"),
            format!("{LINK}#fragment"),
            format!("{LINK}&$skiptoken=page"),
            format!("{LINK}&access_token=x"),
        ] {
            assert_eq!(DeltaCheckpoint::new(GRAPH, PAGE, &bad), Err(InvalidCursor));
        }
    }

    #[test]
    fn enforces_byte_limits_controls_and_counter_extremes() {
        let id = "a".repeat(MAX_ID_BYTES);
        let scope = Scope { tenant: &id, ..EWS };
        let state = "b".repeat(MAX_CURSOR_BYTES);
        let max = Progress {
            watermark: u64::MAX,
            sequence: u64::MAX,
        };
        let mut cp = DeltaCheckpoint::new(scope, max, &state).unwrap();
        assert_eq!(cp.encode().len(), MAX_CHECKPOINT_BYTES);
        assert_eq!(cp.advance(scope, PAGE, STATE), Err(StaleProgress));
        assert_eq!(DeltaCheckpoint::decode(&cp.encode(), scope, max), Ok(cp));
        for tenant in ["", " ", "a\0b", "a\u{85}", &format!("{id}a")] {
            assert_eq!(
                DeltaCheckpoint::new(Scope { tenant, ..EWS }, PAGE, STATE),
                Err(InvalidScope)
            );
        }
        for raw in [
            "",
            "a\rb",
            "a\u{7f}",
            "<state/>",
            LINK,
            &format!("{state}b"),
        ] {
            assert_eq!(DeltaCheckpoint::new(EWS, PAGE, raw), Err(InvalidCursor));
        }
    }

    #[test]
    fn malformed_wire_takes_precedence_over_scope_mismatch() {
        let binding = "a".repeat(64);
        let wire = format!("v1:{binding}:42:7:-");
        assert_eq!(
            DeltaCheckpoint::decode(&wire, EWS, PAGE),
            Err(ScopeMismatch)
        );
        for bad in [
            wire.replace(&binding, &"a".repeat(63)),
            wire.replace(&binding, &"a".repeat(65)),
            wire.replace(&binding, &"A".repeat(64)),
            wire.replace(&binding, &"g".repeat(64)),
            wire.replace(":42:", ":042:"),
            wire.replace(":7:", ":+7:"),
        ] {
            assert_eq!(
                DeltaCheckpoint::decode(&bad, EWS, PAGE),
                Err(InvalidEncoding)
            );
        }
    }

    #[test]
    fn wire_is_flat_canonical_and_bound_to_the_progress() {
        let wire = DeltaCheckpoint::new(EWS, PAGE, STATE).unwrap().encode();
        for bad in [
            "[".repeat(100),
            "x".repeat(MAX_CHECKPOINT_BYTES + 1),
            wire.replace("v1:", "v2:"),
            wire.replace(":42:", ":042:"),
            wire.replace(":42:", ":18446744073709551616:"),
            wire.replace(":7:", ":-7:"),
            format!("{wire}:extra"),
            format!("{wire}\n"),
            wire.replace(":7:", ":7:{{}}"),
        ] {
            assert_eq!(
                DeltaCheckpoint::decode(&bad, EWS, PAGE),
                Err(InvalidEncoding)
            );
        }
        let changed = wire.replace(":7:", ":8:");
        let mut cp = DeltaCheckpoint::decode(&changed, EWS, PAGE).unwrap();
        assert_eq!(
            cp.validate_resume(EWS, Cursor::Available(STATE)),
            Err(CursorMismatch)
        );
    }
}

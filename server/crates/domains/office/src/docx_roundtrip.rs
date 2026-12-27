//! B01 (#993) in-memory Save As for one paragraph of a pinned DOCX.
//! The host supplies the active account, live copy grant and resolved target.
//! No file creation, Drive submission or native Word qualification occurs here.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{
    parse_nonzero_uuid, ActorId, Digest, MailboxId, NodeId, SpaceId, VersionId,
};
use setjoin_mime::office::MAX_PREFLIGHT_INPUT_BYTES;
use setjoin_office_docx::{EditError, Paragraph};
use sha2::{Digest as _, Sha256};

use crate::docx_handoff::{DocxError, DocxHandoff};
use crate::{offline::Owner, Launch};

pub const MAX_RUNS: usize = 1024;
pub const MAX_REPLACEMENT_BYTES: usize = 262_144;
const MAX_NAME_BYTES: usize = 255;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileId {
    pub account: MailboxId,
    pub space: SpaceId,
    pub node: NodeId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Source {
    pub actor: ActorId,
    pub file: FileId,
    pub version: VersionId,
    pub sha256: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub source: Source,
    pub target: FileId,
}

/// A reserved, unused identity is required even when export is permitted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    Vacant(FileId),
    Occupied,
    Unknown,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Document(DocxError),
    ScopeMismatch,
    TargetUnavailable,
    CopyDenied,
    RunCountMismatch,
    Limit,
    SourceChanged,
    CopyMismatch,
}

impl From<DocxError> for Error {
    fn from(error: DocxError) -> Self {
        Self::Document(error)
    }
}

pub struct CopyPlan<'a> {
    source: Source,
    editor: DocxHandoff<'a>,
}

impl<'a> CopyPlan<'a> {
    /// Use the authenticated owner, independent selection and exact projection
    /// used for the download. Unsupported packages return reasons before edits.
    pub fn open(
        active: Owner,
        source: Source,
        launch: &'a Launch,
        bytes: &[u8],
    ) -> Result<Self, Error> {
        if bytes.len() > MAX_PREFLIGHT_INPUT_BYTES {
            return Err(Error::Limit);
        }
        let number = |key: &str| launch.get(key).and_then(|value| value.as_i64());
        if active.account_id != source.file.account
            || active.user_id != source.actor
            || launch.actor_user_id() != Some(active.user_id)
            || number("spaceId") != Some(source.file.space.get())
            || number("fileNodeId") != Some(source.file.node.get())
            || number("versionId") != Some(source.version.get())
        {
            return Err(Error::ScopeMismatch);
        }
        let field = |key: &str| launch.get(key).and_then(|value| value.as_str());
        let name = field("name").ok_or(DocxError::InvalidLaunch)?;
        if name.len() > MAX_NAME_BYTES
            || name.contains(['/', '\\', ':'])
            || name.chars().any(char::is_control)
            || name
                .rsplit_once('.')
                .is_none_or(|(stem, _)| stem.trim().is_empty())
            || field("launchId")
                .filter(|id| id.len() <= 45)
                .and_then(parse_nonzero_uuid)
                .is_none()
        {
            return Err(DocxError::InvalidLaunch.into());
        }
        if field("contentSha256").and_then(|s| Digest::from_hex(s).ok()) != Some(source.sha256) {
            return Err(DocxError::SourceMismatch.into());
        }
        let editor = DocxHandoff::open(launch, bytes)?;
        Ok(Self { source, editor })
    }

    pub fn paragraphs(&self) -> Result<&[Paragraph], Error> {
        self.editor
            .document()
            .paragraphs()
            .ok_or(DocxError::RoundTripMismatch.into())
    }

    /// Pass a fresh grant only for confirmed read, edit, export and create
    /// permission on this exact pair. A writable launch alone cannot export.
    /// Supply one text per original run, or one for an empty paragraph.
    /// Consuming the plan discards all intermediate edits on any failure.
    pub fn prepare(
        mut self,
        paragraph: usize,
        texts: &[&str],
        destination: Destination,
        grant: Option<Binding>,
    ) -> Result<PreparedCopy, Error> {
        let Destination::Vacant(target) = destination else {
            return Err(Error::TargetUnavailable);
        };
        let original = self.source.file;
        if target.account != original.account || target.space != original.space {
            return Err(Error::ScopeMismatch);
        }
        if target.node == original.node {
            return Err(Error::TargetUnavailable);
        }
        let binding = Binding {
            source: self.source,
            target,
        };
        if grant != Some(binding) {
            return Err(Error::CopyDenied);
        }
        self.replace_paragraph(paragraph, texts)?;
        let (bytes, sha) = self.editor.checked_bytes()?;
        let sha256 = Digest::from_hex(&sha).map_err(|_| DocxError::RoundTripMismatch)?;
        Ok(PreparedCopy {
            binding,
            sha256,
            bytes,
        })
    }

    fn replace_paragraph(&mut self, paragraph: usize, texts: &[&str]) -> Result<(), Error> {
        if texts.len() > MAX_RUNS {
            return Err(Error::Limit);
        }
        let paragraphs = self.paragraphs()?;
        let target =
            paragraphs
                .get(paragraph)
                .ok_or(DocxError::Edit(EditError::ParagraphOutOfRange {
                    index: paragraph,
                    count: paragraphs.len(),
                }))?;
        let count = target.runs().len();
        if texts.len() != count.max(1) {
            return Err(Error::RunCountMismatch);
        }
        let mut remaining = MAX_REPLACEMENT_BYTES;
        for (index, text) in texts.iter().enumerate() {
            remaining = remaining.checked_sub(text.len()).ok_or(Error::Limit)?;
            // Preserve untouched raw XML, including the original break kind.
            if count == 0 {
                if !text.is_empty() {
                    self.editor.set_text(paragraph, None, text)?;
                }
                continue;
            }
            let current = self
                .paragraphs()?
                .get(paragraph)
                .and_then(|p| p.runs().get(index))
                .ok_or(Error::RunCountMismatch)?;
            if current.text() != text.replace("\r\n", "\n").replace('\r', "\n") {
                self.editor.set_text(paragraph, Some(index), text)?;
            }
        }
        Ok(())
    }
}

/// Frozen output for create-only storage. Keep document bytes out of Debug.
pub struct PreparedCopy {
    binding: Binding,
    sha256: Digest,
    bytes: Vec<u8>,
}

impl PreparedCopy {
    pub fn binding(&self) -> Binding {
        self.binding
    }

    pub fn sha256(&self) -> Digest {
        self.sha256
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Check independently observed identities and both files immediately
    /// after creation, before a colleague starts another edit.
    pub fn verify_readback(
        &self,
        observed: Binding,
        original: &[u8],
        copy: &[u8],
    ) -> Result<(), Error> {
        if observed != self.binding {
            return Err(Error::ScopeMismatch);
        }
        if original.len() > MAX_PREFLIGHT_INPUT_BYTES
            || Digest(Sha256::digest(original).into()) != self.binding.source.sha256
        {
            return Err(Error::SourceChanged);
        }
        if copy.len() > MAX_PREFLIGHT_INPUT_BYTES || copy != self.bytes() {
            return Err(Error::CopyMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "docx_roundtrip_tests.rs"]
mod tests;

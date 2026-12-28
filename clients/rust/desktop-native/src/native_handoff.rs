//! Stage B local Office admission (#1062/#1063). No N-API export or process launch.
//!
//! The host resolves the authenticated session, current Drive head, installed editor
//! and encrypted mirror entry independently. Only the selection comes from IPC.
//! Validate immediately before use in an exclusively controlled workspace. A path
//! check cannot pin a file against later replacement. Revalidate after any delay
//! or authority change and keep package, digest and lock checks with Drive.
#![forbid(unsafe_code)]

use std::fmt;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::time::SystemTime;

const MAX_BYTES: u64 = 20 * 1024 * 1024;
const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const PPTX: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Editor {
    MicrosoftOffice,
    WpsOffice,
    LibreOffice,
    CollaboraOffice,
}

impl Editor {
    fn parse(id: &str) -> Option<Self> {
        match id {
            "microsoft-office" => Some(Self::MicrosoftOffice),
            "wps-office" => Some(Self::WpsOffice),
            "libreoffice" => Some(Self::LibreOffice),
            "collabora-office" => Some(Self::CollaboraOffice),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    Word,
    Sheet,
    Presentation,
}

impl Family {
    fn matches(self, name: &str, mime: &str) -> bool {
        let (extension, expected) = match self {
            Self::Word => ("docx", DOCX),
            Self::Sheet => ("xlsx", XLSX),
            Self::Presentation => ("pptx", PPTX),
        };
        mime == expected
            && name
                .rsplit_once('.')
                .is_some_and(|(_, suffix)| suffix.eq_ignore_ascii_case(extension))
    }
}

pub struct Selection<'a> {
    pub space_id: i64,
    pub node_id: i64,
    pub app_id: &'a str,
}

/// Pin both the owner's session and the selected editor policy revision.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub owner_id: i64,
    pub generation: i64,
    pub editor_generation: i64,
    pub space_id: i64,
    pub node_id: i64,
    pub version_id: i64,
}

impl Scope {
    fn valid(self) -> bool {
        self.tenant_id > 0
            && self.owner_id > 0
            && self.generation > 0
            && self.editor_generation > 0
            && self.space_id > 0
            && self.node_id > 0
            && self.version_id > 0
    }
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

/// Fresh production authority for exactly one installed editor and version.
/// Supply None on disabled, draining, unqualified, revoked or unknown policy,
/// or without confirmed read, download, desktop edit and lock ownership.
/// The deadline is the earliest of the applicable leases.
pub struct Grant<'a> {
    pub scope: Scope,
    pub editor: Editor,
    pub family: Family,
    pub name: &'a str,
    pub size: u64,
    pub issued_at: SystemTime,
    pub expires_at: SystemTime,
}

/// Snapshot from the mirror index for this selection. Paths use '/' separators.
pub struct MirrorFile<'a> {
    pub scope: Scope,
    pub relative_path: &'a str,
    pub mime: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    InvalidScope,
    Unauthorized,
    WrongEditor,
    InvalidLease,
    InvalidPath,
    WrongFormat,
    SizeMismatch,
}

/// Record the authenticated scope only. Unknown application strings, paths,
/// raw file metadata and OS errors never enter either kind of receipt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuditReceipt {
    pub scope: Option<Scope>,
    pub editor: Option<Editor>,
    pub checked_at: SystemTime,
    pub outcome: Result<Family, Refusal>,
}

/// Only an allowlisted identifier and one native path argument reach the host.
/// Resolve the executable from the installed catalog and keep shell mode off.
pub struct Handoff {
    editor: Editor,
    argument: PathBuf,
    receipt: AuditReceipt,
}

impl Handoff {
    pub fn editor(&self) -> Editor {
        self.editor
    }

    pub fn argument(&self) -> &Path {
        &self.argument
    }

    pub fn receipt(&self) -> AuditReceipt {
        self.receipt
    }
}

impl fmt::Debug for Handoff {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handoff")
            .field("receipt", &self.receipt)
            .finish_non_exhaustive()
    }
}

/// The authenticated host supplies the live scope, its managed root and time.
/// A missing grant denies access before any filesystem lookup.
pub fn validate(
    selection: &Selection<'_>,
    current: Scope,
    root: &Path,
    grant: Option<&Grant<'_>>,
    file: &MirrorFile<'_>,
    now: SystemTime,
) -> Result<Handoff, AuditReceipt> {
    let editor = Editor::parse(selection.app_id);
    let scope = current.valid().then_some(current);
    let receipt = |outcome| AuditReceipt {
        scope,
        editor,
        checked_at: now,
        outcome,
    };
    let deny = |reason| receipt(Err(reason));
    if scope.is_none() || selection.space_id <= 0 || selection.node_id <= 0 {
        return Err(deny(Refusal::InvalidScope));
    }
    let grant = grant.ok_or_else(|| deny(Refusal::Unauthorized))?;
    if current != grant.scope
        || current != file.scope
        || current.space_id != selection.space_id
        || current.node_id != selection.node_id
    {
        return Err(deny(Refusal::Unauthorized));
    }
    if editor != Some(grant.editor) {
        return Err(deny(Refusal::WrongEditor));
    }
    if now < grant.issued_at || now >= grant.expires_at {
        return Err(deny(Refusal::InvalidLease));
    }
    if !(1..=MAX_BYTES).contains(&grant.size) {
        return Err(deny(Refusal::SizeMismatch));
    }
    let relative = file.relative_path;
    if !valid_relative_path(relative) {
        return Err(deny(Refusal::InvalidPath));
    }
    if relative.rsplit('/').next() != Some(grant.name)
        || !grant.family.matches(grant.name, file.mime)
    {
        return Err(deny(Refusal::WrongFormat));
    }
    let argument = confined_file(root, relative, grant.size).map_err(deny)?;
    Ok(Handoff {
        editor: grant.editor,
        argument,
        receipt: receipt(Ok(grant.family)),
    })
}

// Check raw segments first. Path::components normalizes interior dots and slashes.
fn valid_relative_path(relative: &str) -> bool {
    relative.len() <= 4096 && relative.split('/').all(valid_component)
}

fn valid_component(name: &str) -> bool {
    if name.len() > 1020
        || name.encode_utf16().count() > 255
        || !name
            .chars()
            .next()
            .is_some_and(|c| c.is_alphanumeric() || c == '_')
        || !name
            .chars()
            .all(|c| c.is_alphanumeric() || " _().-".contains(c))
        || name.ends_with(['.', ' '])
        || name.contains("..")
    {
        return false;
    }

    // Windows resolves device names even with spaces and multiple suffixes.
    let stem = name.split_once('.').map_or(name, |(first, _)| first);
    let device = stem.trim_end().to_ascii_uppercase();
    if matches!(device.as_str(), "CON" | "PRN" | "AUX" | "NUL") {
        return false;
    }
    let port = device
        .strip_prefix("COM")
        .or_else(|| device.strip_prefix("LPT"));
    !port.is_some_and(|s| matches!(s.as_bytes(), [b'0'..=b'9']) || matches!(s, "¹" | "²" | "³"))
}

fn checked_metadata(path: &Path) -> Result<fs::Metadata, Refusal> {
    let metadata = fs::symlink_metadata(path).map_err(|_| Refusal::InvalidPath)?;
    if metadata.file_type().is_symlink() {
        return Err(Refusal::InvalidPath);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        // Junctions and other reparse points need not report as symlinks.
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(Refusal::InvalidPath);
        }
    }
    Ok(metadata)
}

fn checked_root(root: &Path) -> Result<PathBuf, Refusal> {
    if !root.is_absolute() || root.parent().is_none() {
        return Err(Refusal::InvalidPath);
    }

    // Walk from the volume down. Canonicalizing first would conceal even
    // in-root symlinks and links in the managed root's own ancestry.
    let mut path = PathBuf::new();
    for component in root.components() {
        match component {
            Component::Prefix(prefix) => {
                use std::path::Prefix;
                if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
                    return Err(Refusal::InvalidPath);
                }
            }
            Component::RootDir | Component::Normal(_) => {}
            _ => return Err(Refusal::InvalidPath),
        }
        path.push(component);
        if matches!(component, Component::Normal(_)) && !checked_metadata(&path)?.is_dir() {
            return Err(Refusal::InvalidPath);
        }
    }
    fs::canonicalize(path).map_err(|_| Refusal::InvalidPath)
}

fn confined_file(root: &Path, relative: &str, size: u64) -> Result<PathBuf, Refusal> {
    let canonical_root = checked_root(root)?;
    let mut path = canonical_root.clone();
    let mut parts = relative.split('/');
    let leaf = parts.next_back().ok_or(Refusal::InvalidPath)?;
    for part in parts {
        path.push(part);
        if !checked_metadata(&path)?.is_dir() {
            return Err(Refusal::InvalidPath);
        }
    }
    path.push(leaf);
    let metadata = checked_metadata(&path)?;
    if !metadata.is_file() {
        return Err(Refusal::InvalidPath);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() != 1 {
            return Err(Refusal::InvalidPath);
        }
    }
    if metadata.len() != size {
        return Err(Refusal::SizeMismatch);
    }
    let canonical = fs::canonicalize(path).map_err(|_| Refusal::InvalidPath)?;
    if canonical.strip_prefix(&canonical_root).ok() != Some(Path::new(relative)) {
        return Err(Refusal::InvalidPath);
    }
    Ok(canonical)
}

#[cfg(test)]
mod tests;

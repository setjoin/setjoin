//! Pure P04 checks. Only trusted adapters may supply live policy, resolved
//! editor identity, mirror metadata and path containment. No launch or save.
#![forbid(unsafe_code)]

use std::time::SystemTime;

use serde_json::Value;
use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Digest, NodeId, SpaceId, VersionId};
pub use setjoin_mime::office::OfficeFamily;
use setjoin_mime::office::{
    assess_office_open, AdmissionOutcome, OfficePreflightRequest, OriginalLocator, PermissionFacts,
    PermissionState::Allowed, MAX_PREFLIGHT_INPUT_BYTES,
};

pub use crate::docx_drive_handoff_guard::VersionScope;
use crate::{docx_handoff, pptx_handoff, token_hash_bytes, xlsx_handoff, Launch};

pub mod return_plan;

// Bound the top-level P02 projection. Never walk nested values.
const MAX_FIELDS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum App {
    MicrosoftOffice,
    WpsOffice,
    LibreOffice,
    CollaboraOffice,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Classification {
    Unrestricted,
    Restricted,
    Sensitive,
    UnclassifiedRestricted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Destination {
    Controlled,
    Uncontrolled,
    External,
}

/// Identifies the authenticated selection, resolved editor and held lock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub actor: ActorId,
    pub space: SpaceId,
    pub node: NodeId,
    pub base: VersionId,
    pub app: App,
    pub family: OfficeFamily,
    pub lock_sha256: Digest,
}

/// Fresh facts for this file. The session base can lag the Drive head.
/// Supply a grant only while read, download, desktop edit and lock ownership
/// are all confirmed for this exact binding.
pub struct Live<'a> {
    /// Authenticated tenant of the launch, resolved independently of the mirror.
    pub tenant_id: i64,
    pub launch: &'a Launch,
    pub grant: Option<Binding>,
    pub lock_expires_at: SystemTime,
    pub head: VersionScope,
    pub online_edits: bool,
    pub classification: Classification,
}

/// Independently observed mirror identity and digest at capture time.
pub struct LocalFile<'a> {
    pub binding: Binding,
    pub name: &'a str,
    pub destination: Destination,
    pub sha256: &'a str,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    RestrictedPath,
    GrantDenied,
    WrongApp,
    WrongFamily,
    LockMismatch,
    ExpiredLock,
    ClockRollback,
    StaleVersion,
    ConcurrentEdit,
    ContentMismatch,
    UnsafePackage,
    TooLarge,
}

impl Binding {
    fn same_file(self, version: VersionScope) -> bool {
        self.tenant_id == version.tenant_id
            && self.space == version.space_id
            && self.node == version.file_id
    }

    fn scope(self) -> VersionScope {
        VersionScope {
            tenant_id: self.tenant_id,
            space_id: self.space,
            file_id: self.node,
            version_id: self.base,
        }
    }

    fn check(self, observed: Binding) -> Result<(), Refusal> {
        if self.app != observed.app {
            return Err(Refusal::WrongApp);
        }
        if self.family != observed.family {
            return Err(Refusal::WrongFamily);
        }
        if self.lock_sha256 != observed.lock_sha256 || self.lock_sha256 == Digest([0; 32]) {
            return Err(Refusal::LockMismatch);
        }
        if self.base != observed.base {
            return Err(Refusal::StaleVersion);
        }
        if self != observed {
            return Err(Refusal::GrantDenied);
        }
        Ok(())
    }
}

// Retain only bounded, typed fields from the sealed launch. In particular the
// chunk manifest and provider configuration are never compared or copied.
#[derive(PartialEq, Eq)]
struct Authority<'a> {
    launch_id: &'a str,
    session_id: &'a str,
    fence: i64,
    acl_mode: &'a str,
    acl_epoch: i64,
    name: &'a str,
}

fn uuid_field<'a>(launch: &'a Launch, key: &str) -> Result<&'a str, Refusal> {
    launch
        .get(key)
        .and_then(Value::as_str)
        .filter(|id| id.len() == 36 && parse_nonzero_uuid(id).is_some())
        .ok_or(Refusal::GrantDenied)
}

fn check_live<'a>(
    live: &Live<'a>,
    file: &LocalFile<'_>,
    now: SystemTime,
) -> Result<Authority<'a>, Refusal> {
    let p = live.launch;
    let b = file.binding;
    if live.classification != Classification::Unrestricted
        && file.destination != Destination::Controlled
    {
        return Err(Refusal::RestrictedPath);
    }
    live.grant.ok_or(Refusal::GrantDenied)?.check(b)?;
    if live.tenant_id <= 0
        || live.tenant_id != b.tenant_id
        || !b.same_file(live.head)
        || p.as_object().is_none_or(|row| row.len() > MAX_FIELDS)
        || p.get("canWrite").and_then(Value::as_bool) != Some(true)
        || p.get("actorUserId").and_then(Value::as_i64) != Some(b.actor.get())
        || p.get("spaceId").and_then(Value::as_i64) != Some(b.space.get())
        || p.get("fileNodeId").and_then(Value::as_i64) != Some(b.node.get())
    {
        return Err(Refusal::GrantDenied);
    }
    if now >= live.lock_expires_at {
        return Err(Refusal::ExpiredLock);
    }
    if live.online_edits {
        return Err(Refusal::ConcurrentEdit);
    }
    if live.head.version_id != b.base
        || p.get("versionId").and_then(Value::as_i64) != Some(b.base.get())
    {
        return Err(Refusal::StaleVersion);
    }
    let (ext, mime) = format_for(b.family);
    let name = p
        .get("name")
        .and_then(Value::as_str)
        .filter(|s| valid_component(s, ext))
        .ok_or(Refusal::WrongFamily)?;
    if p.get("contentType").and_then(Value::as_str) != Some(mime) || name != file.name {
        return Err(Refusal::WrongFamily);
    }
    if file.bytes.len() > MAX_PREFLIGHT_INPUT_BYTES {
        return Err(Refusal::TooLarge);
    }
    Ok(Authority {
        launch_id: uuid_field(p, "launchId")?,
        session_id: uuid_field(p, "sessionId")?,
        fence: p
            .get("fenceGeneration")
            .and_then(Value::as_i64)
            .filter(|n| *n > 0)
            .ok_or(Refusal::GrantDenied)?,
        acl_mode: p
            .get("aclMode")
            .and_then(Value::as_str)
            .filter(|mode| matches!(*mode, "legacy" | "shadow" | "acl"))
            .ok_or(Refusal::GrantDenied)?,
        acl_epoch: p
            .get("aclEpoch")
            .and_then(Value::as_i64)
            .filter(|n| *n >= 0)
            .ok_or(Refusal::GrantDenied)?,
        name,
    })
}

fn valid_component(name: &str, extension: &str) -> bool {
    // Bound UTF-8 work before measuring the Windows component in UTF-16 units.
    if name.len() > 1020
        || name.encode_utf16().count() > 255
        || name.contains(['/', '\\', ':', '<', '>', '"', '|', '?', '*'])
        || name.chars().any(char::is_control)
    {
        return false;
    }
    let Some((stem, suffix)) = name.rsplit_once('.') else {
        return false;
    };
    if stem.trim().is_empty() || !suffix.eq_ignore_ascii_case(extension) {
        return false;
    }
    // Windows still resolves device names with extensions, e.g. NUL.old.docx.
    let device = stem.split_once('.').map_or(stem, |(first, _)| first);
    let device = device.trim_end().to_ascii_uppercase();
    const DEVICES: [&str; 6] = ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"];
    if DEVICES.contains(&device.as_str()) {
        return false;
    }
    let port = device
        .strip_prefix("COM")
        .or_else(|| device.strip_prefix("LPT"));
    !port.is_some_and(|s| {
        matches!(s.as_bytes(), [b'1'..=b'9']) || matches!(s, "\u{b9}" | "\u{b2}" | "\u{b3}")
    })
}

fn format_for(family: OfficeFamily) -> (&'static str, &'static str) {
    match family {
        OfficeFamily::Word => ("docx", docx_handoff::MIME),
        OfficeFamily::Sheet => ("xlsx", xlsx_handoff::CONTENT_TYPE),
        OfficeFamily::Presentation => ("pptx", pptx_handoff::CONTENT_TYPE),
    }
}

// P01 verifies the package itself, including its main part and relationships.
fn check_package(file: &LocalFile<'_>) -> Result<String, Refusal> {
    let b = file.binding;
    Digest::from_hex(file.sha256).map_err(|_| Refusal::ContentMismatch)?;
    let report = assess_office_open(&OfficePreflightRequest {
        original: &OriginalLocator {
            space_id: b.space.get(),
            node_id: b.node.get(),
            version_id: b.base.get(),
            content_sha256: file.sha256.into(),
        },
        display_name: file.name,
        declared_mime: Some(format_for(b.family).1),
        declared_size: None,
        bytes: file.bytes,
        permissions: PermissionFacts {
            read: Allowed,
            download: Allowed,
            edit: Allowed,
        },
    });
    let digest = report
        .actual_sha256
        .filter(|sha| sha == file.sha256)
        .ok_or(Refusal::ContentMismatch)?;
    if report.outcome != AdmissionOutcome::Editable || report.format.family != Some(b.family) {
        return Err(Refusal::UnsafePackage);
    }
    Ok(digest)
}

fn source(launch: &Launch) -> Result<(usize, &str), Refusal> {
    let size = launch
        .get("size")
        .and_then(Value::as_u64)
        .and_then(|n| usize::try_from(n).ok())
        .filter(|n| (1..=MAX_PREFLIGHT_INPUT_BYTES).contains(n))
        .ok_or(Refusal::ContentMismatch)?;
    let sha = launch
        .get("contentSha256")
        .and_then(Value::as_str)
        .filter(|sha| sha.len() == 64)
        .ok_or(Refusal::ContentMismatch)?;
    Ok((size, sha))
}

/// Comparison available before launch, without exposing the lock or session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenEvidence<'a> {
    pub version: VersionScope,
    pub app: App,
    pub family: OfficeFamily,
    pub source_sha256: &'a str,
    pub local_sha256: &'a str,
}

/// Private pin retains no file bytes, paths or raw lock credentials.
pub struct Handoff<'a> {
    authority: Authority<'a>,
    opened_at: SystemTime,
    lock_expires_at: SystemTime,
    source_size: usize,
    binding: Binding,
    destination: Destination,
    source_sha256: &'a str,
    local_sha256: String,
}

pub fn admit<'a>(
    live: &Live<'a>,
    file: &LocalFile<'_>,
    now: SystemTime,
) -> Result<Handoff<'a>, Refusal> {
    let authority = check_live(live, file, now)?;
    let (source_size, source_sha256) = source(live.launch)?;
    if source_size != file.bytes.len() || source_sha256 != file.sha256 {
        return Err(Refusal::ContentMismatch);
    }
    Ok(Handoff {
        authority,
        opened_at: now,
        lock_expires_at: live.lock_expires_at,
        source_size,
        binding: file.binding,
        destination: file.destination,
        source_sha256,
        local_sha256: check_package(file)?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub binding: Binding,
    pub head: VersionScope,
    pub source_sha256: String,
    pub local_sha256: String,
    /// Oversized returns are refused without hashing even on other failures.
    pub returned_sha256: Option<String>,
}

/// Evidence for both outcomes. Only a verified return can be proposed as a
/// new version, still subject to the authoritative atomic base check.
#[must_use]
#[derive(Debug, PartialEq, Eq)]
pub enum RoundTrip {
    Verified(Receipt),
    Refused(Refusal, Receipt),
}

impl Handoff<'_> {
    pub fn open_evidence(&self) -> OpenEvidence<'_> {
        OpenEvidence {
            version: self.binding.scope(),
            app: self.binding.app,
            family: self.binding.family,
            source_sha256: self.source_sha256,
            local_sha256: &self.local_sha256,
        }
    }

    fn check_return(
        &self,
        live: &Live<'_>,
        file: &LocalFile<'_>,
        now: SystemTime,
    ) -> Result<String, Refusal> {
        let authority = check_live(live, file, now)?;
        self.binding.check(file.binding)?;
        if file.destination != self.destination || authority != self.authority {
            return Err(Refusal::GrantDenied);
        }
        if now < self.opened_at {
            return Err(Refusal::ClockRollback);
        }
        if now >= self.lock_expires_at {
            return Err(Refusal::ExpiredLock);
        }
        if live.lock_expires_at != self.lock_expires_at {
            return Err(Refusal::LockMismatch);
        }
        if source(live.launch)? != (self.source_size, self.source_sha256) {
            return Err(Refusal::ContentMismatch);
        }
        check_package(file)
    }

    pub fn verify_return(
        &self,
        live: &Live<'_>,
        file: &LocalFile<'_>,
        now: SystemTime,
    ) -> RoundTrip {
        let receipt = |returned_sha256| Receipt {
            binding: self.binding,
            head: live.head,
            source_sha256: self.source_sha256.into(),
            local_sha256: self.local_sha256.clone(),
            returned_sha256,
        };
        match self.check_return(live, file, now) {
            Ok(sha) => RoundTrip::Verified(receipt(Some(sha))),
            Err(reason) => {
                let sha = (file.bytes.len() <= MAX_PREFLIGHT_INPUT_BYTES)
                    .then(|| token_hash_bytes(file.bytes));
                RoundTrip::Refused(reason, receipt(sha))
            }
        }
    }
}

#[cfg(test)]
#[path = "desktop_handoff/desktop_handoff_tests.rs"]
mod tests;

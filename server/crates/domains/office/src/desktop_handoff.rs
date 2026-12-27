//! Pure P04 checks. Only trusted adapters may supply live policy, resolved
//! editor identity, mirror metadata and path containment. No launch or save.
#![forbid(unsafe_code)]

use std::time::SystemTime;

use setjoin_contracts::ids::{parse_nonzero_uuid, ActorId, Digest, NodeId, SpaceId, VersionId};
pub use setjoin_mime::office::OfficeFamily;
use setjoin_mime::office::{
    assess_office_open, AdmissionOutcome, OfficePreflightRequest, OriginalLocator, PermissionFacts,
    PermissionState::Allowed,
};

use crate::{docx_handoff, pptx_handoff, token_hash_bytes, xlsx_handoff, Launch};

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
    pub launch: &'a Launch,
    pub grant: Option<Binding>,
    pub lock_expires_at: SystemTime,
    pub head: VersionId,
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
    StaleVersion,
    ConcurrentEdit,
    ContentMismatch,
    UnsafePackage,
}

impl Binding {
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

fn check_live(live: &Live<'_>, file: &LocalFile<'_>, now: SystemTime) -> Result<(), Refusal> {
    let p = live.launch;
    let b = file.binding;
    if live.classification != Classification::Unrestricted
        && file.destination != Destination::Controlled
    {
        return Err(Refusal::RestrictedPath);
    }
    live.grant.ok_or(Refusal::GrantDenied)?.check(b)?;
    if p["canWrite"] != true
        || p.actor_user_id() != Some(b.actor)
        || p["spaceId"] != b.space.get()
        || p["fileNodeId"] != b.node.get()
        || ["launchId", "sessionId"]
            .iter()
            .any(|k| p[*k].as_str().and_then(parse_nonzero_uuid).is_none())
        || p["fenceGeneration"].as_i64().is_none_or(|n| n <= 0)
        || p["aclEpoch"].as_i64().is_none_or(|n| n < 0)
        || !matches!(p["aclMode"].as_str(), Some("legacy" | "shadow" | "acl"))
    {
        return Err(Refusal::GrantDenied);
    }
    if now >= live.lock_expires_at {
        return Err(Refusal::ExpiredLock);
    }
    if live.online_edits {
        return Err(Refusal::ConcurrentEdit);
    }
    if live.head != b.base || p["versionId"] != b.base.get() {
        return Err(Refusal::StaleVersion);
    }
    let (ext, mime) = match b.family {
        OfficeFamily::Word => ("docx", docx_handoff::MIME),
        OfficeFamily::Sheet => ("xlsx", xlsx_handoff::CONTENT_TYPE),
        OfficeFamily::Presentation => ("pptx", pptx_handoff::CONTENT_TYPE),
    };
    if p["contentType"] != mime
        || p["name"] != file.name
        || file.name.contains(['/', '\\', ':', '\0'])
        || !file.name.rsplit_once('.').is_some_and(|(stem, suffix)| {
            !stem.trim().is_empty() && suffix.eq_ignore_ascii_case(ext)
        })
    {
        return Err(Refusal::WrongFamily);
    }
    Ok(())
}

// P01 verifies the package itself, including its main part and relationships.
fn check_package(p: &Launch, file: &LocalFile<'_>) -> Result<String, Refusal> {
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
        declared_mime: p["contentType"].as_str(),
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

/// Private pin retains no file bytes, paths or raw lock credentials.
pub struct Handoff<'a> {
    launch: &'a Launch,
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
    check_live(live, file, now)?;
    let source_sha256 = live.launch["contentSha256"]
        .as_str()
        .ok_or(Refusal::ContentMismatch)?;
    if live.launch["size"] != file.bytes.len() || source_sha256 != file.sha256 {
        return Err(Refusal::ContentMismatch);
    }
    Ok(Handoff {
        launch: live.launch,
        binding: file.binding,
        destination: file.destination,
        source_sha256,
        local_sha256: check_package(live.launch, file)?,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Receipt {
    pub binding: Binding,
    pub head: VersionId,
    pub source_sha256: String,
    pub local_sha256: String,
    pub returned_sha256: String,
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
    fn check_return(
        &self,
        live: &Live<'_>,
        file: &LocalFile<'_>,
        now: SystemTime,
    ) -> Result<String, Refusal> {
        check_live(live, file, now)?;
        self.binding.check(file.binding)?;
        if file.destination != self.destination
            || [
                "launchId",
                "sessionId",
                "fenceGeneration",
                "aclMode",
                "aclEpoch",
                "name",
            ]
            .iter()
            .any(|k| live.launch[*k] != self.launch[*k])
        {
            return Err(Refusal::GrantDenied);
        }
        if live.launch["contentSha256"] != self.source_sha256
            || live.launch["size"] != self.launch["size"]
        {
            return Err(Refusal::ContentMismatch);
        }
        check_package(live.launch, file)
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
            Ok(sha) => RoundTrip::Verified(receipt(sha)),
            Err(reason) => RoundTrip::Refused(reason, receipt(token_hash_bytes(file.bytes))),
        }
    }
}

#[cfg(test)]
#[path = "desktop_handoff/desktop_handoff_tests.rs"]
mod tests;

//! G24 participant access to archived meeting artifacts (#1194).
//! Serialize each delivery and revocation through one guard per authenticated
//! session. Resolve committed facts under a common fence and keep it through
//! use. Stop delivery on any refusal, expiry or revocation. Never cache a grant.
#![forbid(unsafe_code)]

use crate::transcript_retention_plan::{Consent, LegalHold};
use crate::watermark_burn_policy::DownloadDlp;
use crate::watermark_verify_plan::{plan_watermark_embedding, WatermarkBinding};
use setjoin_contracts::{
    command::request_digest_v1,
    ids::{ActorId, Digest, Generation, MeetingId, RecordingId},
    recording::RecordingState,
};
use std::fmt::{self, Write};

/// A single public refusal, including missing facts and failed verification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

/// Advance the participant generation on removal and re-entry, and the grant
/// generation on any policy or permission change, even if later reversed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Scope {
    pub tenant_id: i64,
    pub meeting: MeetingId,
    pub recording: RecordingId,
    pub owner: ActorId,
    pub viewer: ActorId,
    pub capture_generation: Generation,
    pub participant_generation: Generation,
    pub grant_generation: Generation,
}

impl Scope {
    fn validate(self) -> Result<(), Denied> {
        let generations = [
            self.capture_generation,
            self.participant_generation,
            self.grant_generation,
        ];
        if self.tenant_id <= 0
            || generations
                .iter()
                .any(|g| !(1..=i64::MAX as u64).contains(&g.0))
        {
            return Err(Denied);
        }
        Ok(())
    }
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Scope([redacted])")
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sources {
    Recording,
    Transcript,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Playback,
    TranscriptRead,
    RecapSummary(Sources),
    RecordingDownload,
    TranscriptExport,
}

/// Verified archive membership. Guest and external status override meeting titles.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Participant {
    Host,
    Organizer,
    Attendee,
    Guest,
    External,
    Revoked,
    Deleted,
}

#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    pub valid_from_secs: i64,
    pub expires_at_secs: i64,
    pub playback: bool,
    pub transcript_read: bool,
    pub recap_summary: bool,
    pub recording_download: bool,
    pub transcript_export: bool,
}

/// Aggregate consent for the exact reviewed version and its original exclusive
/// retention deadline. Unknown consent or a missing deadline withholds access.
#[derive(Clone, Copy)]
pub struct Retention {
    pub consent: Consent,
    pub retain_until_secs: Option<i64>,
}

impl Retention {
    fn deadline(self, now_secs: i64) -> Result<i64, Denied> {
        self.retain_until_secs
            .filter(|&end| self.consent == Consent::Granted && now_secs < end)
            .ok_or(Denied)
    }
}

#[derive(Clone, Copy)]
pub struct Recap {
    /// AI consent and retention for the summary itself.
    pub retention: Retention,
    /// Live tenant approval for the exact processor and processing location.
    pub processing_approved: bool,
}

/// Server facts resolved independently of both the stored grant and the caller.
#[derive(Clone, Copy)]
pub struct LiveAccess {
    pub scope: Scope,
    pub state: RecordingState,
    pub participant: Participant,
    pub hold: LegalHold,
    pub grant: Grant,
    /// Current inventory binding for the operation, independent of delivery evidence.
    pub artifact: Option<Artifact>,
    pub recording: Retention,
    pub transcript: Retention,
    pub recap: Option<Recap>,
    pub download_dlp: DownloadDlp,
}

impl LiveAccess {
    fn deadline(&self, op: Operation, now_secs: i64) -> Result<i64, Denied> {
        if self.state != RecordingState::Ready || self.hold != LegalHold::Clear {
            return Err(Denied);
        }
        let grant = self.grant;
        let transfer = matches!(self.participant, Participant::Host | Participant::Organizer)
            && self.download_dlp == DownloadDlp::Allow;
        let playback = || {
            if !grant.playback {
                return Err(Denied);
            }
            self.recording.deadline(now_secs)
        };
        let transcript = || {
            if !grant.transcript_read {
                return Err(Denied);
            }
            self.transcript.deadline(now_secs)
        };
        let end = match op {
            Operation::Playback => playback()?,
            Operation::TranscriptRead => transcript()?,
            Operation::RecordingDownload if transfer && grant.recording_download => playback()?,
            Operation::TranscriptExport if transfer && grant.transcript_export => transcript()?,
            Operation::RecapSummary(sources) if grant.recap_summary => {
                let recap = self.recap.filter(|r| r.processing_approved).ok_or(Denied)?;
                let source_end = match sources {
                    Sources::Recording => playback()?,
                    Sources::Transcript => transcript()?,
                    Sources::Both => playback()?.min(transcript()?),
                };
                source_end.min(recap.retention.deadline(now_secs)?)
            }
            _ => return Err(Denied),
        };
        Ok(end.min(grant.expires_at_secs))
    }
}

/// Immutable renderer inputs. The verified source digest covers the complete
/// pre-mark version, including the exact cited source set and versions for a recap.
#[derive(Clone, Copy)]
pub struct Artifact {
    pub scope: Scope,
    pub operation: Operation,
    pub source_sha256: Digest,
    pub nonce: [u8; 16],
}

/// Unkeyed commitments. Independently authenticate the renderer and verifier.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Digests {
    pub watermark: Digest,
    pub manifest: Digest,
}

impl fmt::Debug for Digests {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Digests([redacted])")
    }
}

// Versioned ASCII, decimal IDs and fixed-width lowercase hex. No escaping
// transformations apply to this alphabet in request_digest_v1.
fn commitment(mut prefix: String, parts: &[Digest]) -> Result<Digest, Denied> {
    for part in parts {
        if part.0 == [0; 32] {
            return Err(Denied);
        }
        prefix.push(' ');
        for byte in part.0 {
            write!(prefix, "{byte:02x}").map_err(|_| Denied)?;
        }
    }
    let digest = Digest::from_hex(&request_digest_v1(&prefix)).map_err(|_| Denied)?;
    if digest.0 == [0; 32] {
        return Err(Denied);
    }
    Ok(digest)
}

impl Artifact {
    /// Generate before rendering. Reserve a fresh nonzero nonce per issuance.
    pub fn watermark(&self) -> Result<Digest, Denied> {
        let s = self.scope;
        s.validate()?;
        let tag = match self.operation {
            Operation::Playback => "play",
            Operation::TranscriptRead => "read",
            Operation::RecapSummary(Sources::Recording) => "recap-recording",
            Operation::RecapSummary(Sources::Transcript) => "recap-transcript",
            Operation::RecapSummary(Sources::Both) => "recap-both",
            Operation::RecordingDownload => "download",
            Operation::TranscriptExport => "export",
        };
        let context = format!(
            "setjoin/recording/g24/viewer/v1 {tag} {} {} {} {} {} {} {} {}",
            s.tenant_id,
            s.meeting.get(),
            s.recording.get(),
            s.owner.get(),
            s.viewer.get(),
            s.capture_generation.0,
            s.participant_generation.0,
            s.grant_generation.0,
        );
        let binding = WatermarkBinding {
            tenant_id: s.tenant_id,
            recording: s.recording,
            viewer_digest: commitment(context, &[self.source_sha256])?,
            epoch: s.grant_generation.0,
            nonce: self.nonce,
        };
        plan_watermark_embedding(binding)
            .map(|receipt| receipt.commitment)
            .map_err(|_| Denied)
    }

    /// The manifest binds the scoped mark to the final watermarked bytes.
    pub fn digests(&self, rendition_sha256: Digest) -> Result<Digests, Denied> {
        let watermark = self.watermark()?;
        let manifest = commitment(
            "setjoin/recording/g24/manifest/v1".into(),
            &[watermark, rendition_sha256],
        )?;
        Ok(Digests {
            watermark,
            manifest,
        })
    }
}

/// Independently measure the bytes, extract the mark and read the persisted
/// manifest commitment. Never derive the observed fields from the live policy.
#[derive(Clone, Copy)]
pub struct Delivery {
    pub rendition_sha256: Digest,
    pub observed: Digests,
}

#[must_use]
pub struct Admission {
    pub rendition_sha256: Digest,
    pub expires_at_secs: i64,
}

impl fmt::Debug for Admission {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Admission([redacted])")
    }
}

pub struct RecapAccessGuard {
    session: Option<Scope>,
    last_checked_secs: i64,
}

impl fmt::Debug for RecapAccessGuard {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecapAccessGuard([redacted])")
    }
}

impl RecapAccessGuard {
    /// Bind an authenticated session. This alone authorizes no operation.
    pub fn new(scope: Scope) -> Result<Self, Denied> {
        scope.validate()?;
        Ok(Self {
            session: Some(scope),
            last_checked_secs: 0,
        })
    }

    /// Trusted revocation listener. Delayed events cannot evict a new generation.
    pub fn revoke(&mut self, scope: Scope) -> Result<(), Denied> {
        if self.session != Some(scope) {
            return Err(Denied);
        }
        self.session = None;
        Ok(())
    }

    /// On eviction the supervisor must cancel all deliveries for this session.
    pub fn is_evicted(&self) -> bool {
        self.session.is_none()
    }

    /// Recheck before each read or chunk. A missing session, membership loss
    /// or changed generation permanently evicts this session across operations.
    pub fn admit(
        &mut self,
        scope: Scope,
        operation: Operation,
        now_secs: i64,
        resolve: impl FnOnce(Scope, Operation) -> Option<LiveAccess>,
        verify: impl FnOnce(Scope, Operation) -> Option<Delivery>,
    ) -> Result<Admission, Denied> {
        if self.session != Some(scope) {
            return Err(Denied);
        }
        let Some(current) = resolve(scope, operation) else {
            self.session = None;
            return Err(Denied);
        };
        let grant = current.grant;
        if current.scope != scope
            || grant.scope != scope
            || !matches!(
                current.participant,
                Participant::Host | Participant::Organizer | Participant::Attendee
            )
            || grant.valid_from_secs < 0
            || !(grant.valid_from_secs..grant.expires_at_secs).contains(&now_secs)
            || now_secs < self.last_checked_secs
        {
            self.session = None;
            return Err(Denied);
        }
        self.last_checked_secs = now_secs;
        let expires_at_secs = current.deadline(operation, now_secs)?;
        let artifact = current.artifact.ok_or(Denied)?;
        if artifact.scope != scope || artifact.operation != operation {
            return Err(Denied);
        }
        let delivery = verify(scope, operation).ok_or(Denied)?;
        if artifact.digests(delivery.rendition_sha256)? != delivery.observed {
            return Err(Denied);
        }
        Ok(Admission {
            rendition_sha256: delivery.rendition_sha256,
            expires_at_secs,
        })
    }
}

#[cfg(test)]
#[path = "recap_access_guard_tests.rs"]
mod tests;

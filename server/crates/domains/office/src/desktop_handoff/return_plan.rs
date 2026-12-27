//! P04 save-back planning and comparison with trusted Drive commit evidence.
//! Verification alone never confirms a save or authorizes a write.
#![forbid(unsafe_code)]

use std::time::SystemTime;

use setjoin_contracts::ids::{ActorId, VersionId};

use super::{Handoff, Live, LocalFile, Receipt, Refusal, RoundTrip, VersionScope};

#[must_use]
pub enum ReturnPlan<'a> {
    Unchanged(Receipt),
    Append(Candidate<'a>),
    Preserve(Refusal, Receipt),
}

/// Keep the exact verified bytes borrowed through the proposed append.
pub struct Candidate<'a> {
    receipt: Receipt,
    bytes: &'a [u8],
}

impl Handoff<'_> {
    pub fn plan_return<'a>(
        &self,
        live: &Live<'_>,
        file: &LocalFile<'a>,
        now: SystemTime,
    ) -> ReturnPlan<'a> {
        match self.verify_return(live, file, now) {
            RoundTrip::Refused(reason, receipt) => ReturnPlan::Preserve(reason, receipt),
            RoundTrip::Verified(receipt) if file.sha256 == self.local_sha256 => {
                ReturnPlan::Unchanged(receipt)
            }
            RoundTrip::Verified(receipt) => ReturnPlan::Append(Candidate {
                receipt,
                bytes: file.bytes,
            }),
        }
    }
}

/// The host supplies the committed version and its parent from Drive, never
/// from the desktop application. An unknown commit outcome supplies None.
#[derive(Clone, Copy)]
pub struct SavedVersion<'a> {
    pub actor: ActorId,
    pub parent: VersionId,
    pub version: VersionScope,
    pub size: u64,
    pub sha256: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ConfirmationError {
    UnknownOutcome,
    WrongScope,
    WrongVersion,
    ContentMismatch,
}

impl<'a> Candidate<'a> {
    pub fn receipt(&self) -> &Receipt {
        &self.receipt
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Compare the committed child of the pinned base, allowing gaps in IDs.
    pub fn confirm(
        &self,
        saved: Option<SavedVersion<'_>>,
    ) -> Result<VersionScope, ConfirmationError> {
        let saved = saved.ok_or(ConfirmationError::UnknownOutcome)?;
        let binding = self.receipt.binding;
        let version = saved.version;
        if saved.actor != binding.actor || !binding.same_file(version) {
            return Err(ConfirmationError::WrongScope);
        }
        if saved.parent != binding.base || version.version_id <= binding.base {
            return Err(ConfirmationError::WrongVersion);
        }
        if usize::try_from(saved.size) != Ok(self.bytes.len())
            || self.receipt.returned_sha256.as_deref() != Some(saved.sha256)
        {
            return Err(ConfirmationError::ContentMismatch);
        }
        Ok(version)
    }
}

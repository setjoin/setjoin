//! P09 Stage A. Compare and swap one in-memory Drive head for a prepared DOCX.
//! Package inspection belongs to P01. A durable save must repeat the grant and
//! base checks atomically in Drive.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{NodeId, SpaceId, VersionId};

use crate::{docx_handoff::MIME, token_hash_bytes};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionScope {
    pub tenant_id: i64,
    pub space_id: SpaceId,
    pub file_id: NodeId,
    pub version_id: VersionId,
}

/// Trusted Drive state. Share one head across writers of this file.
pub struct DriveHead<'a> {
    pub current: VersionScope,
    pub file_name: &'a str,
}

/// The base and grant epoch are pinned when the editor opens the document.
/// The trusted exporter must attest that it preserved tracked changes and
/// comments, including their metadata, or that neither was present.
pub struct Handoff<'a> {
    pub base: VersionScope,
    pub grant_epoch: u64,
    pub mime: &'a str,
    pub sha256: &'a str,
    pub byte_length: u64,
    pub bytes: &'a [u8],
    pub review_metadata_retained: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    WrongScope,
    GrantDenied,
    BaseVersionConflict,
    NonMonotonicVersion,
    WrongFormat,
    ReviewMetadataLost,
    LengthMismatch,
    DigestMismatch,
}

impl DriveHead<'_> {
    /// Supply the caller's live write grant for this file on each attempt.
    /// Use None if missing or revoked. Drive assigns IDs with possible gaps.
    /// A refusal leaves the head intact. Success never modifies the base.
    pub fn validate_and_advance(
        &mut self,
        handoff: &Handoff<'_>,
        write_grant_epoch: Option<u64>,
        new_version_id: VersionId,
    ) -> Result<VersionScope, Refusal> {
        let base = handoff.base;
        if base.tenant_id <= 0
            || base.tenant_id != self.current.tenant_id
            || base.space_id != self.current.space_id
            || base.file_id != self.current.file_id
        {
            return Err(Refusal::WrongScope);
        }
        if handoff.grant_epoch == 0 || write_grant_epoch != Some(handoff.grant_epoch) {
            return Err(Refusal::GrantDenied);
        }
        if base.version_id != self.current.version_id {
            return Err(Refusal::BaseVersionConflict);
        }
        if new_version_id <= base.version_id {
            return Err(Refusal::NonMonotonicVersion);
        }
        if handoff.mime != MIME
            || self.file_name.contains(['/', '\\', ':', '\0'])
            || !self.file_name.rsplit_once('.').is_some_and(|(stem, ext)| {
                !stem.trim().is_empty() && ext.eq_ignore_ascii_case("docx")
            })
        {
            return Err(Refusal::WrongFormat);
        }
        if !handoff.review_metadata_retained {
            return Err(Refusal::ReviewMetadataLost);
        }
        if handoff.bytes.is_empty() || handoff.byte_length != handoff.bytes.len() as u64 {
            return Err(Refusal::LengthMismatch);
        }
        if handoff.sha256.len() != 64 || handoff.sha256 != token_hash_bytes(handoff.bytes) {
            return Err(Refusal::DigestMismatch);
        }

        self.current.version_id = new_version_id;
        Ok(self.current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIVE: Option<u64> = Some(5);

    fn version(id: i64) -> VersionId {
        VersionId::new(id).unwrap()
    }

    fn fixture() -> (DriveHead<'static>, Handoff<'static>) {
        let base = VersionScope {
            tenant_id: 1,
            space_id: SpaceId::new(2).unwrap(),
            file_id: NodeId::new(3).unwrap(),
            version_id: version(7),
        };
        let head = DriveHead {
            current: base,
            file_name: "draft.v2.DOCX",
        };
        let handoff = Handoff {
            base,
            grant_epoch: 5,
            mime: MIME,
            sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            byte_length: 3,
            bytes: b"abc",
            review_metadata_retained: true,
        };
        (head, handoff)
    }

    fn rejected(head: &mut DriveHead<'_>, handoff: &Handoff<'_>, next: i64, reason: Refusal) {
        let before = head.current;
        assert_eq!(
            head.validate_and_advance(handoff, LIVE, version(next)),
            Err(reason)
        );
        assert_eq!(head.current, before);
    }

    #[test]
    fn only_one_writer_can_advance_from_a_given_base() {
        let (mut head, first) = fixture();
        let (_, mut second) = fixture();
        second.bytes = b"def";
        second.sha256 = "cb8379ac2098aa165029e3938a51da0bcecfc008fd6795f401178647f96c5b34";
        let accepted = VersionScope {
            version_id: version(10),
            ..first.base
        };
        assert_eq!(
            head.validate_and_advance(&first, LIVE, version(10)),
            Ok(accepted)
        );
        assert_eq!(first.base.version_id, version(7));
        assert_eq!(head.current, accepted);
        rejected(&mut head, &second, 11, Refusal::BaseVersionConflict);
        rejected(&mut head, &first, 10, Refusal::BaseVersionConflict);
    }

    #[test]
    fn scope_must_match_even_when_version_and_epoch_are_identical() {
        let (mut head, mut edit) = fixture();
        let base = edit.base;
        for other in [
            VersionScope {
                tenant_id: 9,
                ..base
            },
            VersionScope {
                space_id: SpaceId::new(9).unwrap(),
                ..base
            },
            VersionScope {
                file_id: NodeId::new(9).unwrap(),
                ..base
            },
        ] {
            edit.base = other;
            rejected(&mut head, &edit, 8, Refusal::WrongScope);
        }
        head.current.tenant_id = 0;
        edit.base = head.current;
        rejected(&mut head, &edit, 8, Refusal::WrongScope);
    }

    #[test]
    fn rejects_future_base_and_non_increasing_versions_without_wraparound() {
        let (mut head, mut edit) = fixture();
        for next in [6, 7] {
            rejected(&mut head, &edit, next, Refusal::NonMonotonicVersion);
        }
        edit.base.version_id = version(8);
        rejected(&mut head, &edit, 9, Refusal::BaseVersionConflict);
        head.current.version_id = version(i64::MAX);
        edit.base = head.current;
        rejected(&mut head, &edit, 1, Refusal::NonMonotonicVersion);
    }

    #[test]
    fn requires_the_exact_live_write_grant() {
        let (mut head, mut edit) = fixture();
        for (pinned, live) in [(5, None), (5, Some(4)), (5, Some(6)), (0, Some(0))] {
            edit.grant_epoch = pinned;
            assert_eq!(
                head.validate_and_advance(&edit, live, version(8)),
                Err(Refusal::GrantDenied)
            );
            assert_eq!(head.current, edit.base);
        }
    }

    #[test]
    fn requires_docx_mime_and_a_docx_leaf_name() {
        let (mut head, mut edit) = fixture();
        edit.mime = "application/zip";
        rejected(&mut head, &edit, 8, Refusal::WrongFormat);
        edit.mime = MIME;
        for name in [
            ".docx",
            "a.docm",
            "a.docx.exe",
            "a.docx ",
            "dir/a.docx",
            "a\0.docx",
        ] {
            head.file_name = name;
            rejected(&mut head, &edit, 8, Refusal::WrongFormat);
        }
    }

    #[test]
    fn checks_nonempty_length_and_sha256_against_the_actual_bytes() {
        let (mut head, mut edit) = fixture();
        for len in [2, 4, u64::MAX] {
            edit.byte_length = len;
            rejected(&mut head, &edit, 8, Refusal::LengthMismatch);
        }
        edit.byte_length = 0;
        edit.bytes = b"";
        rejected(&mut head, &edit, 8, Refusal::LengthMismatch);

        let (_, mut edit) = fixture();
        edit.bytes = b"abd";
        rejected(&mut head, &edit, 8, Refusal::DigestMismatch);
        edit.bytes = b"abc";
        edit.sha256 = "ba7816bf";
        rejected(&mut head, &edit, 8, Refusal::DigestMismatch);
    }

    #[test]
    fn review_metadata_retention_is_mandatory() {
        let (mut head, mut edit) = fixture();
        edit.review_metadata_retained = false;
        rejected(&mut head, &edit, 8, Refusal::ReviewMetadataLost);
    }
}

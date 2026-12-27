//! P11 Stage A. Validate a complete PPTX against a pinned Drive file and model
//! a single in-memory head change. No storage, permissions or versions are issued.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::{ActorId, NodeId, SpaceId, VersionId};
use setjoin_presentation_format as pptx;

use crate::pptx_handoff::CONTENT_TYPE;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct File<'a> {
    pub tenant_id: i64,
    pub space_id: SpaceId,
    pub file_id: NodeId,
    pub name: &'a str,
    pub content_type: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteGrant {
    pub actor_id: ActorId,
    pub grant_epoch: u64,
}

/// Trusted Drive facts. Supply a grant only for an authenticated writer
/// currently authorized on this exact file.
#[derive(Debug, PartialEq, Eq)]
pub struct DriveHead<'a> {
    pub file: File<'a>,
    pub version_id: VersionId,
    pub write_grant: Option<WriteGrant>,
}

/// Pin the file, base and grant at edit time. Take the length and lowercase
/// SHA-256 from the finished export, independently of the transferred bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handoff<'a> {
    pub file: File<'a>,
    pub base_version_id: VersionId,
    pub grant: WriteGrant,
    pub byte_len: u64,
    pub sha256: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    WrongScope,
    GrantDenied,
    VersionConflict,
    NonIncreasingVersion,
    WrongFormat,
    InvalidLength,
    DigestMismatch,
    InvalidPackage,
}

impl Handoff<'_> {
    fn check_head(&self, head: &DriveHead<'_>) -> Result<(), Error> {
        let file = self.file;
        if file.tenant_id <= 0 || file != head.file {
            return Err(Error::WrongScope);
        }
        if self.grant.grant_epoch == 0 || head.write_grant != Some(self.grant) {
            return Err(Error::GrantDenied);
        }
        if self.base_version_id != head.version_id {
            return Err(Error::VersionConflict);
        }
        Ok(())
    }
}

/// Immutable candidate. The verified slice stays borrowed through the CAS.
#[must_use]
pub struct ValidatedVersion<'a> {
    handoff: Handoff<'a>,
    version_id: VersionId,
    bytes: &'a [u8],
}

/// Drive supplies a fresh version ID. IDs may have gaps across files.
pub fn validate<'a>(
    head: &DriveHead<'_>,
    handoff: Handoff<'a>,
    version_id: VersionId,
    bytes: &'a [u8],
) -> Result<ValidatedVersion<'a>, Error> {
    handoff.check_head(head)?;
    if version_id <= handoff.base_version_id {
        return Err(Error::NonIncreasingVersion);
    }
    let name = handoff.file.name;
    if handoff.file.content_type != CONTENT_TYPE
        || name.contains(['/', '\\', ':'])
        || name.chars().any(char::is_control)
        || !name
            .rsplit_once('.')
            .is_some_and(|(stem, ext)| !stem.trim().is_empty() && ext.eq_ignore_ascii_case("pptx"))
    {
        return Err(Error::WrongFormat);
    }
    if bytes.is_empty()
        || bytes.len() > pptx::MAX_ARCHIVE_BYTES
        || usize::try_from(handoff.byte_len) != Ok(bytes.len())
    {
        return Err(Error::InvalidLength);
    }
    // D01 hashes the entire original slice and rejects incomplete ZIPs even
    // when the supplied length and digest describe only the received prefix.
    let document = pptx::open(bytes.to_vec())
        .into_editable()
        .ok_or(Error::InvalidPackage)?;
    if document.original_sha256() != handoff.sha256 {
        return Err(Error::DigestMismatch);
    }
    Ok(ValidatedVersion {
        handoff,
        version_id,
        bytes,
    })
}

impl<'a> ValidatedVersion<'a> {
    pub fn handoff(&self) -> Handoff<'a> {
        self.handoff
    }

    pub fn version_id(&self) -> VersionId {
        self.version_id
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Recheck live facts under exclusive access to the shared in-memory head.
    /// A persistent adapter must repeat this CAS atomically with publication
    /// after durable verification of every byte.
    pub fn compare_and_swap(&self, head: &mut DriveHead<'_>) -> Result<(), Error> {
        self.handoff.check_head(head)?;
        head.version_id = self.version_id;
        Ok(())
    }
}

#[cfg(test)]
#[allow(
    clippy::duplicate_mod,
    reason = "Share the synthetic deck with the private PPTX and desktop handoff test modules"
)]
#[path = "../tests/support/deck.rs"]
mod fixture;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::token_hash_bytes;

    fn version(id: i64) -> VersionId {
        VersionId::new(id).unwrap()
    }

    fn setup<'a>(bytes: &[u8], sha256: &'a str) -> (DriveHead<'static>, Handoff<'a>) {
        let file = File {
            tenant_id: 1,
            space_id: SpaceId::new(2).unwrap(),
            file_id: NodeId::new(3).unwrap(),
            name: "Report.PPTX",
            content_type: CONTENT_TYPE,
        };
        let grant = WriteGrant {
            actor_id: ActorId::new(4).unwrap(),
            grant_epoch: 5,
        };
        let head = DriveHead {
            file,
            version_id: version(7),
            write_grant: Some(grant),
        };
        let handoff = Handoff {
            file,
            base_version_id: head.version_id,
            grant,
            byte_len: bytes.len() as u64,
            sha256,
        };
        (head, handoff)
    }

    #[test]
    fn only_one_complete_version_can_advance_the_same_base() {
        let bytes = fixture::deck(None);
        let sha = token_hash_bytes(&bytes);
        let (mut head, pin) = setup(&bytes, &sha);
        let first = validate(&head, pin, version(9), &bytes).unwrap();
        let second = validate(&head, pin, version(10), &bytes).unwrap();
        assert_eq!(head.version_id, version(7));
        assert_eq!(first.handoff(), pin);
        assert_eq!(first.bytes(), bytes.as_slice());
        first.compare_and_swap(&mut head).unwrap();
        assert_eq!(head.version_id, first.version_id());
        for candidate in [second, first] {
            assert_eq!(
                candidate.compare_and_swap(&mut head),
                Err(Error::VersionConflict)
            );
        }
        assert_eq!(head.version_id, version(9));
        assert_eq!(
            validate(&head, pin, version(11), &bytes).err(),
            Some(Error::VersionConflict)
        );
    }

    #[test]
    fn refuses_future_bases_and_non_increasing_version_ids() {
        let (mut head, mut pin) = setup(&[], "");
        for id in [6, 7] {
            assert_eq!(
                validate(&head, pin, version(id), &[]).err(),
                Some(Error::NonIncreasingVersion)
            );
        }
        pin.base_version_id = version(8);
        assert_eq!(
            validate(&head, pin, version(9), &[]).err(),
            Some(Error::VersionConflict)
        );
        head.version_id = version(i64::MAX);
        pin.base_version_id = head.version_id;
        assert_eq!(
            validate(&head, pin, head.version_id, &[]).err(),
            Some(Error::NonIncreasingVersion)
        );
    }

    #[test]
    fn file_binding_is_checked_again_at_swap() {
        let bytes = fixture::deck(None);
        let sha = token_hash_bytes(&bytes);
        let (mut head, pin) = setup(&bytes, &sha);
        let candidate = validate(&head, pin, version(8), &bytes).unwrap();
        let file = head.file;
        for other in [
            File {
                tenant_id: 2,
                ..file
            },
            File {
                space_id: SpaceId::new(9).unwrap(),
                ..file
            },
            File {
                file_id: NodeId::new(9).unwrap(),
                ..file
            },
            File {
                name: "Renamed.pptx",
                ..file
            },
            File {
                content_type: "application/zip",
                ..file
            },
        ] {
            head.file = other;
            assert_eq!(
                validate(&head, pin, version(8), &bytes).err(),
                Some(Error::WrongScope)
            );
            assert_eq!(
                candidate.compare_and_swap(&mut head),
                Err(Error::WrongScope)
            );
            assert_eq!(head.version_id, version(7));
        }
        head.file = File {
            tenant_id: 0,
            ..file
        };
        let invalid = Handoff {
            file: head.file,
            ..pin
        };
        assert_eq!(
            validate(&head, invalid, version(8), &bytes).err(),
            Some(Error::WrongScope)
        );
    }

    #[test]
    fn revoked_changed_or_unbound_grants_never_advance_the_head() {
        let bytes = fixture::deck(None);
        let sha = token_hash_bytes(&bytes);
        let (mut head, mut pin) = setup(&bytes, &sha);
        let candidate = validate(&head, pin, version(8), &bytes).unwrap();
        for grant in [
            None,
            Some(WriteGrant {
                actor_id: ActorId::new(8).unwrap(),
                ..pin.grant
            }),
            Some(WriteGrant {
                grant_epoch: 4,
                ..pin.grant
            }),
            Some(WriteGrant {
                grant_epoch: 6,
                ..pin.grant
            }),
        ] {
            head.write_grant = grant;
            assert_eq!(
                validate(&head, pin, version(8), &bytes).err(),
                Some(Error::GrantDenied)
            );
            assert_eq!(
                candidate.compare_and_swap(&mut head),
                Err(Error::GrantDenied)
            );
            assert_eq!(head.version_id, version(7));
        }
        pin.grant.grant_epoch = 0;
        head.write_grant = Some(pin.grant);
        assert_eq!(
            validate(&head, pin, version(8), &bytes).err(),
            Some(Error::GrantDenied)
        );
    }

    #[test]
    fn matching_metadata_still_requires_a_pptx_name_and_mime() {
        let (mut head, mut pin) = setup(&[], "");
        for (name, mime) in [
            ("deck.pptx", "application/zip"),
            ("deck.pptm", CONTENT_TYPE),
            ("deck.pptx.exe", CONTENT_TYPE),
            (".pptx", CONTENT_TYPE),
            ("../deck.pptx", CONTENT_TYPE),
            ("deck\0.pptx", CONTENT_TYPE),
        ] {
            head.file.name = name;
            head.file.content_type = mime;
            pin.file = head.file;
            assert_eq!(
                validate(&head, pin, version(8), &[]).err(),
                Some(Error::WrongFormat)
            );
        }
    }

    #[test]
    fn requires_exact_length_and_digest_of_the_entire_export() {
        let bytes = fixture::deck(None);
        let sha = token_hash_bytes(&bytes);
        let (head, pin) = setup(&bytes, &sha);
        for byte_len in [0, pin.byte_len - 1, pin.byte_len + 1, u64::MAX] {
            let wrong = Handoff { byte_len, ..pin };
            assert_eq!(
                validate(&head, wrong, version(8), &bytes).err(),
                Some(Error::InvalidLength)
            );
        }
        for sha256 in [&sha[..63], &sha.to_uppercase(), &"0".repeat(64)] {
            let wrong = Handoff { sha256, ..pin };
            assert_eq!(
                validate(&head, wrong, version(8), &bytes).err(),
                Some(Error::DigestMismatch)
            );
        }
        for invalid in [Vec::new(), vec![0; pptx::MAX_ARCHIVE_BYTES + 1]] {
            let (head, pin) = setup(&invalid, "");
            assert_eq!(
                validate(&head, pin, version(8), &invalid).err(),
                Some(Error::InvalidLength)
            );
        }
    }

    #[test]
    fn a_rehashed_partial_package_cannot_be_published() {
        let mut bytes = fixture::deck(None);
        bytes.truncate(bytes.len() / 2);
        let sha = token_hash_bytes(&bytes);
        let (head, pin) = setup(&bytes, &sha);
        assert_eq!(
            validate(&head, pin, version(8), &bytes).err(),
            Some(Error::InvalidPackage)
        );
        assert_eq!(head.version_id, version(7));
    }
}

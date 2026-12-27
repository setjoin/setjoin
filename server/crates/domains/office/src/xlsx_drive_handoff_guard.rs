//! P10 Stage A. Validate an already prepared workbook against a shared in-memory
//! Drive head. The host supplies live write authority and allocates version IDs.
#![forbid(unsafe_code)]

use crate::xlsx_handoff::CONTENT_TYPE;
use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use sha2::{Digest as _, Sha256};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileScope {
    pub tenant_id: i64,
    pub space_id: SpaceId,
    pub file_node_id: NodeId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriteGrant {
    pub file: FileScope,
    pub actor_id: ActorId,
    pub epoch: u64,
}

/// Supplied by the spreadsheet engine. Integrity alone cannot establish freshness.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FormulaCache {
    Fresh,
    Stale,
    Unknown,
}

/// Metadata pinned by the producer for these exact output bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Handoff<'a> {
    pub grant: WriteGrant,
    pub base_version_id: VersionId,
    pub filename: &'a str,
    pub content_type: &'a str,
    pub sha256: Digest,
    pub byte_len: usize,
    pub formula_cache: FormulaCache,
}

/// The original base, grant and cache marker remain bound to the verified bytes.
pub struct ImmutableVersion<'a> {
    version_id: VersionId,
    handoff: Handoff<'a>,
    bytes: &'a [u8],
}

impl<'a> ImmutableVersion<'a> {
    pub fn version_id(&self) -> VersionId {
        self.version_id
    }

    pub fn handoff(&self) -> &Handoff<'a> {
        &self.handoff
    }

    pub fn bytes(&self) -> &'a [u8] {
        self.bytes
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    WrongScope,
    GrantMismatch,
    BaseConflict,
    NonIncreasingVersion,
    WrongFormat,
    LengthMismatch,
    DigestMismatch,
}

/// Keep one head per file shared by all writers. Only success advances it.
pub struct DriveHead {
    file: FileScope,
    version_id: VersionId,
}

impl DriveHead {
    pub fn new(file: FileScope, version_id: VersionId) -> Result<Self, Refusal> {
        if file.tenant_id <= 0 {
            return Err(Refusal::WrongScope);
        }
        Ok(Self { file, version_id })
    }

    pub fn version_id(&self) -> VersionId {
        self.version_id
    }

    /// Supply None for revoked or unknown access. Drive IDs may have gaps.
    /// A durable save must repeat the grant and base checks in its transaction.
    pub fn validate_and_advance<'a>(
        &mut self,
        live_grant: Option<WriteGrant>,
        new_version_id: VersionId,
        handoff: Handoff<'a>,
        bytes: &'a [u8],
    ) -> Result<ImmutableVersion<'a>, Refusal> {
        if handoff.grant.file != self.file {
            return Err(Refusal::WrongScope);
        }
        if live_grant != Some(handoff.grant) {
            return Err(Refusal::GrantMismatch);
        }
        if handoff.base_version_id != self.version_id {
            return Err(Refusal::BaseConflict);
        }
        if new_version_id <= self.version_id {
            return Err(Refusal::NonIncreasingVersion);
        }
        let name = handoff.filename;
        if handoff.content_type != CONTENT_TYPE
            || name.contains(['/', '\\', '\0'])
            || !name.rsplit_once('.').is_some_and(|(stem, ext)| {
                !stem.trim().is_empty() && ext.eq_ignore_ascii_case("xlsx")
            })
        {
            return Err(Refusal::WrongFormat);
        }
        if bytes.is_empty() || bytes.len() != handoff.byte_len {
            return Err(Refusal::LengthMismatch);
        }
        if Digest(Sha256::digest(bytes).into()) != handoff.sha256 {
            return Err(Refusal::DigestMismatch);
        }
        self.version_id = new_version_id;
        Ok(ImmutableVersion {
            version_id: new_version_id,
            handoff,
            bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const XLSX: &[u8] =
        include_bytes!("../../../spreadsheet/tests/fixtures/openpyxl_workbook.xlsx");

    fn version(id: i64) -> VersionId {
        VersionId::new(id).expect("positive test version")
    }

    fn prepared() -> Handoff<'static> {
        Handoff {
            grant: WriteGrant {
                file: FileScope {
                    tenant_id: 1,
                    space_id: SpaceId::new(2).unwrap(),
                    file_node_id: NodeId::new(3).unwrap(),
                },
                actor_id: ActorId::new(4).unwrap(),
                epoch: 5,
            },
            base_version_id: version(10),
            filename: "Budget.2026.XLSX",
            content_type: CONTENT_TYPE,
            sha256: Digest::from_hex(
                "91b935c3bef30be1f938887e3d94f6e09cc368319bd887e953c134ea84514bd2",
            )
            .unwrap(),
            byte_len: 6335,
            formula_cache: FormulaCache::Stale,
        }
    }

    fn refused(handoff: Handoff<'_>, grant: Option<WriteGrant>, bytes: &[u8], expected: Refusal) {
        let mut head = DriveHead::new(prepared().grant.file, version(10)).unwrap();
        let result = head.validate_and_advance(grant, version(11), handoff, bytes);
        assert_eq!(result.err(), Some(expected));
        assert_eq!(head.version_id(), version(10));
    }

    #[test]
    fn preserves_verified_bytes_pin_and_every_cache_marker() {
        for formula_cache in [
            FormulaCache::Fresh,
            FormulaCache::Stale,
            FormulaCache::Unknown,
        ] {
            let edit = Handoff {
                formula_cache,
                ..prepared()
            };
            let mut head = DriveHead::new(edit.grant.file, edit.base_version_id).unwrap();
            let saved = head
                .validate_and_advance(Some(edit.grant), version(13), edit, XLSX)
                .unwrap();
            assert_eq!(saved.handoff(), &edit);
            assert_eq!(saved.bytes(), XLSX);
            assert_eq!(saved.version_id(), version(13));
            assert_eq!(head.version_id(), saved.version_id());
        }
    }

    #[test]
    fn rejects_invalid_tenant_and_cross_scope_even_with_matching_grant() {
        let file = prepared().grant.file;
        for tenant_id in [0, -1] {
            assert!(matches!(
                DriveHead::new(FileScope { tenant_id, ..file }, version(10)),
                Err(Refusal::WrongScope)
            ));
        }
        for other in [
            FileScope {
                tenant_id: 7,
                ..file
            },
            FileScope {
                space_id: SpaceId::new(7).unwrap(),
                ..file
            },
            FileScope {
                file_node_id: NodeId::new(7).unwrap(),
                ..file
            },
        ] {
            let mut edit = prepared();
            edit.grant.file = other;
            refused(edit, Some(edit.grant), XLSX, Refusal::WrongScope);
        }
    }

    #[test]
    fn requires_current_write_grant_for_same_actor_file_and_epoch() {
        let edit = prepared();
        let grant = edit.grant;
        let mut other = grant;
        other.file.tenant_id = 8;
        for live in [
            None,
            Some(other),
            Some(WriteGrant {
                actor_id: ActorId::new(9).unwrap(),
                ..grant
            }),
            Some(WriteGrant { epoch: 4, ..grant }),
            Some(WriteGrant { epoch: 6, ..grant }),
        ] {
            refused(edit, live, XLSX, Refusal::GrantMismatch);
        }
    }

    #[test]
    fn only_one_writer_can_advance_from_a_shared_base() {
        let first = prepared();
        let grant = Some(first.grant);
        let mut head = DriveHead::new(first.grant.file, first.base_version_id).unwrap();
        let saved = head
            .validate_and_advance(grant, version(11), first, XLSX)
            .unwrap();
        assert_eq!(
            head.validate_and_advance(grant, version(12), first, XLSX)
                .err(),
            Some(Refusal::BaseConflict)
        );
        assert_eq!(head.version_id(), version(11));
        let next = Handoff {
            base_version_id: version(11),
            formula_cache: FormulaCache::Fresh,
            ..first
        };
        head.validate_and_advance(grant, version(12), next, XLSX)
            .unwrap();
        assert_eq!(head.version_id(), version(12));
        assert_eq!(saved.version_id(), version(11));
        assert_eq!(saved.handoff(), &first);
    }

    #[test]
    fn rejects_future_base_and_non_increasing_versions_even_at_maximum() {
        let mut edit = prepared();
        edit.base_version_id = version(12);
        refused(edit, Some(edit.grant), XLSX, Refusal::BaseConflict);
        edit.base_version_id = version(i64::MAX);
        let mut head = DriveHead::new(edit.grant.file, edit.base_version_id).unwrap();
        for id in [i64::MAX, i64::MAX - 1] {
            assert_eq!(
                head.validate_and_advance(Some(edit.grant), version(id), edit, XLSX)
                    .err(),
                Some(Refusal::NonIncreasingVersion)
            );
            assert_eq!(head.version_id(), edit.base_version_id);
        }
    }

    #[test]
    fn requires_exact_mime_and_final_xlsx_extension() {
        let mut edit = prepared();
        edit.content_type = "application/vnd.ms-excel";
        refused(edit, Some(edit.grant), XLSX, Refusal::WrongFormat);
        for filename in [
            "book",
            ".xlsx",
            "book.xlsm",
            "book.xlsx.exe",
            "book.xlsx ",
            "../book.xlsx",
        ] {
            let edit = Handoff {
                filename,
                ..prepared()
            };
            refused(edit, Some(edit.grant), XLSX, Refusal::WrongFormat);
        }
    }

    #[test]
    fn checks_length_and_hash_independently() {
        let edit = prepared();
        let grant = Some(edit.grant);
        let mut changed = XLSX.to_vec();
        changed[0] ^= 1;
        refused(edit, grant, &changed, Refusal::DigestMismatch);
        for byte_len in [XLSX.len() - 1, XLSX.len() + 1, usize::MAX] {
            refused(
                Handoff { byte_len, ..edit },
                grant,
                XLSX,
                Refusal::LengthMismatch,
            );
        }
        let empty = Handoff {
            byte_len: 0,
            sha256: Digest(Sha256::digest([]).into()),
            ..edit
        };
        refused(empty, grant, &[], Refusal::LengthMismatch);
    }
}

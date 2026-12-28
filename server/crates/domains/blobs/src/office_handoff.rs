//! Stage B blob integrity for native Office saves and historical Drive versions.
//! The host resolves authority and history independently of storage. Package
//! admission stays with Office. Drive must recheck access and head at commit.
#![forbid(unsafe_code)]

use setjoin_contracts::{
    content::{Manifest, ManifestChunk, CHUNK_BYTES},
    ids::{ActorId, Digest, Generation, NodeId, SpaceId, VersionId},
};
use sha2::{Digest as _, Sha256};
use std::fmt;

const DOCX: &str = "application/vnd.openxmlformats-officedocument.wordprocessingml.document";
const XLSX: &str = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet";
const PPTX: &str = "application/vnd.openxmlformats-officedocument.presentationml.presentation";

/// Logical Drive ownership is independent of physical deduplication.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct FileScope {
    pub tenant_id: i64,
    pub owner_id: ActorId,
    pub space_id: SpaceId,
    pub file_id: NodeId,
    pub document_generation: Generation,
}

impl fmt::Debug for FileScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("FileScope [redacted]")
    }
}

/// Pin at edit or restore selection time. Resolve a fresh matching pin only
/// for a confirmed live writer. A delegate's actor ID differs from the owner.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct WritePin<'a> {
    pub file: FileScope,
    pub actor_id: ActorId,
    pub grant_generation: Generation,
    pub head_version: VersionId,
    pub filename: &'a str,
    pub mime: &'a str,
}

impl fmt::Debug for WritePin<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("WritePin [redacted]")
    }
}

/// Producer or history metadata, obtained separately from the received bytes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BlobRef<'a> {
    pub file: FileScope,
    pub version_id: VersionId,
    pub mime: &'a str,
    pub sha256: &'a str,
    pub byte_len: u64,
}

impl fmt::Debug for BlobRef<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("BlobRef [redacted]")
    }
}

/// Ordered Drive chunks, including repeated addresses. Treat a loaded
/// manifest as untrusted until checked against the selected history entry.
#[derive(Clone, Eq, PartialEq)]
pub struct OfficeManifest<'a> {
    pub reference: BlobRef<'a>,
    pub content: Manifest,
}

impl fmt::Debug for OfficeManifest<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OfficeManifest [redacted]")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    Denied,
    WrongScope,
    WrongVersion,
    WrongFormat,
    InvalidLength,
    InvalidDigest,
    ReferenceMismatch,
    ManifestMismatch,
}

impl WritePin<'_> {
    fn authorize(self, live: Option<WritePin<'_>>, file: FileScope) -> Result<(), Error> {
        if self.file.tenant_id <= 0
            || self.file.document_generation.0 == 0
            || self.grant_generation.0 == 0
            || live != Some(self)
        {
            return Err(Error::Denied);
        }
        if file != self.file {
            return Err(Error::WrongScope);
        }
        Ok(())
    }

    fn check_metadata(self, reference: BlobRef<'_>, measured: u64) -> Result<Digest, Error> {
        // Mirror the native DOCX preflight, single-chunk XLSX and PPTX profiles.
        let (extension, limit) = match self.mime {
            DOCX => (
                "docx",
                setjoin_mime::office::MAX_PREFLIGHT_INPUT_BYTES as u64,
            ),
            XLSX => ("xlsx", CHUNK_BYTES),
            PPTX => ("pptx", 32 * 1024 * 1024),
            _ => return Err(Error::WrongFormat),
        };
        if reference.mime != self.mime
            || self.filename.contains(['/', '\\', ':'])
            || self.filename.chars().any(char::is_control)
            || !self.filename.rsplit_once('.').is_some_and(|(stem, ext)| {
                stem.chars().any(|c| c != '.' && !c.is_whitespace())
                    && ext.eq_ignore_ascii_case(extension)
            })
        {
            return Err(Error::WrongFormat);
        }
        if !(1..=limit).contains(&reference.byte_len) || reference.byte_len != measured {
            return Err(Error::InvalidLength);
        }
        Digest::from_hex(reference.sha256).map_err(|_| Error::InvalidDigest)
    }
}

fn digest(bytes: &[u8]) -> Digest {
    Digest(Sha256::digest(bytes).into())
}

fn measure(pin: WritePin<'_>, reference: BlobRef<'_>, bytes: &[u8]) -> Result<Manifest, Error> {
    let expected = pin.check_metadata(reference, bytes.len() as u64)?;
    let whole_sha256 = digest(bytes);
    if expected != whole_sha256 {
        return Err(Error::InvalidDigest);
    }
    let chunks = bytes
        .chunks(CHUNK_BYTES as usize)
        .map(|part| ManifestChunk {
            sha256: if part.len() == bytes.len() {
                whole_sha256
            } else {
                digest(part)
            },
            bytes: part.len() as u64,
        })
        .collect();
    Ok(Manifest {
        whole_sha256,
        bytes: reference.byte_len,
        chunks,
    })
}

/// P09/P10/P11. Drive assigns the new version ID. Supply None for missing,
/// revoked or uncertain write access. This performs no publication or I/O.
pub fn handoff<'a>(
    pin: WritePin<'_>,
    live: Option<WritePin<'_>>,
    export: BlobRef<'a>,
    bytes: &[u8],
) -> Result<OfficeManifest<'a>, Error> {
    pin.authorize(live, export.file)?;
    if export.version_id <= pin.head_version {
        return Err(Error::WrongVersion);
    }
    Ok(OfficeManifest {
        reference: export,
        content: measure(pin, export, bytes)?,
    })
}

/// P03. Supply the independently pinned, readable historical source and the
/// freshly fetched storage record and bytes. Never derive source from stored.
/// A successful check permits proposing an append, never overwriting history.
pub fn validate_restore(
    pin: WritePin<'_>,
    live: Option<WritePin<'_>>,
    source: BlobRef<'_>,
    stored: &OfficeManifest<'_>,
    bytes: &[u8],
) -> Result<(), Error> {
    pin.authorize(live, source.file)?;
    if source.version_id >= pin.head_version {
        return Err(Error::WrongVersion);
    }
    if stored.reference != source {
        return Err(Error::ReferenceMismatch);
    }
    if stored.content != measure(pin, source, bytes)? {
        return Err(Error::ManifestMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    const FORMATS: [(&str, &str, u64); 3] = [
        ("Draft.v2.DoCx", DOCX, 20 << 20),
        ("Budget.XLSX", XLSX, 4 << 20),
        ("Slides.pptx", PPTX, 32 << 20),
    ];

    fn writer(head: i64) -> WritePin<'static> {
        WritePin {
            file: FileScope {
                tenant_id: 17,
                owner_id: ActorId::new(23).unwrap(),
                space_id: SpaceId::new(31).unwrap(),
                file_id: NodeId::new(37).unwrap(),
                document_generation: Generation(5),
            },
            actor_id: ActorId::new(41).unwrap(),
            grant_generation: Generation(7),
            head_version: VersionId::new(head).unwrap(),
            filename: "Draft.docx",
            mime: DOCX,
        }
    }

    fn export() -> BlobRef<'static> {
        BlobRef {
            file: writer(1).file,
            version_id: VersionId::new(4).unwrap(),
            mime: DOCX,
            sha256: ABC,
            byte_len: 3,
        }
    }

    fn saved() -> OfficeManifest<'static> {
        handoff(writer(1), Some(writer(1)), export(), b"abc").unwrap()
    }

    #[test]
    fn native_handoffs_round_trip_against_a_later_head() -> Result<(), Error> {
        for (filename, mime, _) in FORMATS {
            let pin = WritePin {
                filename,
                mime,
                ..writer(1)
            };
            let source = BlobRef { mime, ..export() };
            let stored = handoff(pin, Some(pin), source, b"abc")?;
            assert_eq!(stored.reference, source);
            let sha256 = Digest::from_hex(ABC).unwrap();
            assert_eq!(stored.content.whole_sha256, sha256);
            assert_eq!(stored.content.bytes, 3);
            assert_eq!(stored.content.chunks, [ManifestChunk { sha256, bytes: 3 }]);
            assert!(stored.content.validate_shape().is_ok());
            let current = WritePin {
                head_version: VersionId::new(9).unwrap(),
                ..pin
            };
            validate_restore(current, Some(current), source, &stored, b"abc")?;
        }
        Ok(())
    }

    #[test]
    fn live_writer_must_match_the_pin_before_content_checks() {
        let pin = writer(8);
        let next = BlobRef {
            version_id: VersionId::new(9).unwrap(),
            ..export()
        };
        let stored = saved();
        for live in [
            None,
            Some(WritePin {
                actor_id: pin.file.owner_id,
                ..pin
            }),
            Some(WritePin {
                grant_generation: Generation(8),
                ..pin
            }),
            Some(WritePin {
                filename: "Renamed.docx",
                ..pin
            }),
            Some(WritePin { mime: XLSX, ..pin }),
            Some(WritePin {
                file: FileScope {
                    tenant_id: 2,
                    ..pin.file
                },
                ..pin
            }),
            Some(writer(9)),
        ] {
            assert_eq!(handoff(pin, live, next, b""), Err(Error::Denied));
            assert_eq!(
                validate_restore(pin, live, export(), &stored, b""),
                Err(Error::Denied)
            );
        }
    }

    #[test]
    fn matching_invalid_tenants_or_generations_never_authorize() {
        let pin = writer(1);
        let file = pin.file;
        for invalid in [
            WritePin {
                file: FileScope {
                    tenant_id: 0,
                    ..file
                },
                ..pin
            },
            WritePin {
                file: FileScope {
                    tenant_id: -1,
                    ..file
                },
                ..pin
            },
            WritePin {
                file: FileScope {
                    document_generation: Generation(0),
                    ..file
                },
                ..pin
            },
            WritePin {
                grant_generation: Generation(0),
                ..pin
            },
        ] {
            let reference = BlobRef {
                file: invalid.file,
                ..export()
            };
            assert_eq!(
                handoff(invalid, Some(invalid), reference, b"abc"),
                Err(Error::Denied)
            );
        }
    }

    #[test]
    fn same_digest_cannot_cross_file_or_ownership_boundaries() {
        let file = export().file;
        let current = writer(8);
        for foreign in [
            FileScope {
                tenant_id: 18,
                ..file
            },
            FileScope {
                owner_id: ActorId::new(24).unwrap(),
                ..file
            },
            FileScope {
                space_id: SpaceId::new(32).unwrap(),
                ..file
            },
            FileScope {
                file_id: NodeId::new(38).unwrap(),
                ..file
            },
            FileScope {
                document_generation: Generation(6),
                ..file
            },
        ] {
            let reference = BlobRef {
                file: foreign,
                ..export()
            };
            let stored = OfficeManifest {
                reference,
                ..saved()
            };
            assert_eq!(
                handoff(writer(1), Some(writer(1)), reference, b"abc"),
                Err(Error::WrongScope)
            );
            assert_eq!(
                validate_restore(current, Some(current), reference, &stored, b"abc"),
                Err(Error::WrongScope)
            );
            assert_eq!(
                validate_restore(current, Some(current), export(), &stored, b"abc"),
                Err(Error::ReferenceMismatch)
            );
        }
    }

    #[test]
    fn saves_require_a_new_version_and_restores_require_history() {
        for head in [4, 5] {
            assert_eq!(
                handoff(writer(head), Some(writer(head)), export(), b"abc"),
                Err(Error::WrongVersion)
            );
        }
        for head in [3, 4] {
            assert_eq!(
                validate_restore(writer(head), Some(writer(head)), export(), &saved(), b"abc"),
                Err(Error::WrongVersion)
            );
        }
    }

    #[test]
    fn requires_canonical_mime_and_matching_final_leaf_extension() {
        for (filename, mime) in [
            ("draft.xlsx", DOCX),
            ("draft.pptx", XLSX),
            ("draft.docx", PPTX),
            ("draft.docx", "application/zip"),
            (
                "draft.docx",
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document;",
            ),
            ("draft.docm", DOCX),
            ("draft.docx.exe", DOCX),
            ("draft.docx ", DOCX),
            ("draft", DOCX),
            (".docx", DOCX),
            ("   .docx", DOCX),
            ("../draft.docx", DOCX),
            ("dir\\draft.docx", DOCX),
            ("draft:stream.docx", DOCX),
            ("draft\0.docx", DOCX),
            ("draft\n.docx", DOCX),
        ] {
            let pin = WritePin {
                filename,
                mime,
                ..writer(1)
            };
            let reference = BlobRef { mime, ..export() };
            assert_eq!(
                handoff(pin, Some(pin), reference, b"abc"),
                Err(Error::WrongFormat)
            );
        }
        let wrong = BlobRef {
            mime: XLSX,
            ..export()
        };
        assert_eq!(
            handoff(writer(1), Some(writer(1)), wrong, b"abc"),
            Err(Error::WrongFormat)
        );
    }

    #[test]
    fn checks_inclusive_profile_limits_before_hashing() {
        for (filename, mime, max) in FORMATS {
            let pin = WritePin {
                filename,
                mime,
                ..writer(1)
            };
            let check = |byte_len| {
                pin.check_metadata(
                    BlobRef {
                        mime,
                        byte_len,
                        ..export()
                    },
                    byte_len,
                )
            };
            assert_eq!(check(0), Err(Error::InvalidLength));
            assert!(check(1).is_ok());
            assert!(check(max).is_ok());
            assert_eq!(check(max + 1), Err(Error::InvalidLength));
            assert_eq!(check(u64::MAX), Err(Error::InvalidLength));
        }
    }

    #[test]
    fn rejects_noncanonical_or_incorrect_content_addresses() {
        let upper = ABC.to_ascii_uppercase();
        let extra = format!("{ABC}0");
        let invalid = format!("{}g", &ABC[..63]);
        let zeros = "0".repeat(64);
        for sha256 in ["", &ABC[..63], &upper, &extra, &invalid, &zeros] {
            let reference = BlobRef { sha256, ..export() };
            assert_eq!(
                handoff(writer(1), Some(writer(1)), reference, b"abc"),
                Err(Error::InvalidDigest)
            );
        }
    }

    #[test]
    fn both_paths_measure_actual_bytes_even_with_matching_metadata() {
        for (bytes, error) in [
            (b"".as_slice(), Error::InvalidLength),
            (b"ab".as_slice(), Error::InvalidLength),
            (b"abcd".as_slice(), Error::InvalidLength),
            (b"abd".as_slice(), Error::InvalidDigest),
        ] {
            assert_eq!(
                handoff(writer(1), Some(writer(1)), export(), bytes),
                Err(error)
            );
            assert_eq!(
                validate_restore(writer(8), Some(writer(8)), export(), &saved(), bytes),
                Err(error)
            );
        }
    }

    #[test]
    fn internally_consistent_substitutions_cannot_replace_the_selected_source() {
        let pin = writer(8);
        let mut stored = saved();
        stored.reference.version_id = VersionId::new(5).unwrap();
        assert_eq!(
            validate_restore(pin, Some(pin), export(), &stored, b"abc"),
            Err(Error::ReferenceMismatch)
        );
        let sha256 = crate::http::hex_lower(&digest(b"ab").0);
        let truncated = BlobRef {
            byte_len: 2,
            sha256: &sha256,
            ..export()
        };
        let replacement = handoff(writer(1), Some(writer(1)), truncated, b"ab").unwrap();
        assert_eq!(
            validate_restore(pin, Some(pin), export(), &replacement, b"ab"),
            Err(Error::ReferenceMismatch)
        );
    }

    #[test]
    fn restore_checks_every_manifest_field() {
        let pin = writer(8);
        let mutations: [fn(&mut Manifest); 5] = [
            |m| m.whole_sha256 = Digest([0; 32]),
            |m| m.bytes += 1,
            |m| m.chunks.clear(),
            |m| m.chunks[0].sha256 = Digest([0; 32]),
            |m| m.chunks[0].bytes -= 1,
        ];
        for change in mutations {
            let mut stored = saved();
            change(&mut stored.content);
            assert_eq!(
                validate_restore(pin, Some(pin), export(), &stored, b"abc"),
                Err(Error::ManifestMismatch)
            );
        }
    }

    #[test]
    fn preserves_repeated_chunks_and_rejects_reordering() -> Result<(), Error> {
        let mut bytes = vec![0; 2 * CHUNK_BYTES as usize];
        bytes.extend_from_slice(b"abc");
        let sha256 = crate::http::hex_lower(&digest(&bytes).0);
        let source = BlobRef {
            byte_len: bytes.len() as u64,
            sha256: &sha256,
            ..export()
        };
        let mut stored = handoff(writer(1), Some(writer(1)), source, &bytes)?;
        assert!(stored.content.validate_shape().is_ok());
        let chunks = &mut stored.content.chunks;
        assert_eq!(chunks.len(), 3);
        assert_eq!(chunks[0].bytes, CHUNK_BYTES);
        assert_eq!(chunks[0], chunks[1]);
        assert_eq!(chunks[2].sha256, Digest::from_hex(ABC).unwrap());
        assert_eq!(chunks[2].bytes, 3);
        chunks.swap(0, 2);
        assert_eq!(
            validate_restore(writer(8), Some(writer(8)), source, &stored, &bytes),
            Err(Error::ManifestMismatch)
        );
        Ok(())
    }

    #[test]
    fn debug_omits_identifiers_names_and_content_addresses() {
        let pin = writer(1);
        assert_eq!(format!("{:?}", pin.file), "FileScope [redacted]");
        assert_eq!(format!("{pin:?}"), "WritePin [redacted]");
        assert_eq!(format!("{:?}", export()), "BlobRef [redacted]");
        assert_eq!(format!("{:?}", saved()), "OfficeManifest [redacted]");
    }
}

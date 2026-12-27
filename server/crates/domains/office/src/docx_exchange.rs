//! B16 Stage A. Bind the format engine's preview and receipt to a Drive
//! selection. The host supplies authorized observations, never request IDs.
#![forbid(unsafe_code)]

use std::num::NonZeroU64;

use setjoin_contracts::ids::{ActorId, Digest, NodeId, SpaceId, VersionId};
use setjoin_office_docx::{
    exchange::{self, Disposition, ExchangeError, Output, Preview, Receipt},
    Limits,
};
use sha2::{Digest as _, Sha256};

/// A digest alone cannot identify which tenant's original to retrieve.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: NonZeroU64,
    pub actor: ActorId,
    pub space: SpaceId,
    pub node: NodeId,
    pub version: VersionId,
    pub sha256: Digest,
}

#[derive(Clone, Copy)]
pub struct Snapshot<'a> {
    pub binding: Binding,
    pub bytes: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Choice {
    Import,
    /// Proposed new identities within the original's tenant and space.
    ConvertToCopy {
        node: NodeId,
        version: VersionId,
    },
    PreserveOriginal,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    OriginalMismatch,
    WouldOverwrite,
    NoCopy,
    CopyMismatch,
    Format(ExchangeError),
}

impl Snapshot<'_> {
    fn check_original(self, selected: Binding) -> Result<(), Error> {
        if self.binding != selected {
            return Err(Error::OriginalMismatch);
        }
        if self.bytes.len() > Limits::default().max_package_bytes {
            return Err(Error::Format(ExchangeError::LimitExceeded));
        }
        if Digest(Sha256::digest(self.bytes).into()) != selected.sha256 {
            return Err(Error::OriginalMismatch);
        }
        Ok(())
    }
}

pub struct Plan<'a> {
    original: Binding,
    inner: exchange::Plan<'a>,
}

/// Check the independently selected version before inspecting any content.
pub fn plan(selected: Binding, source: Snapshot<'_>) -> Result<Plan<'_>, Error> {
    source.check_original(selected)?;
    Ok(Plan {
        original: selected,
        inner: exchange::plan(source.bytes).map_err(Error::Format)?,
    })
}

impl<'a> Plan<'a> {
    /// Show all fidelity and protection findings before taking a decision.
    pub fn preview(&self) -> &Preview {
        self.inner.preview()
    }

    /// Supply the fresh authorized source binding for this explicit choice.
    /// A format refusal retains the receipt and yields only Output::Refused.
    pub fn execute(self, live: Binding, choice: Choice) -> Result<(Record, Output<'a>), Error> {
        if live != self.original {
            return Err(Error::OriginalMismatch);
        }
        let (request, destination) = match choice {
            Choice::Import => (Disposition::Import, None),
            Choice::PreserveOriginal => (Disposition::PreserveOriginal, None),
            Choice::ConvertToCopy { node, version } => {
                if node == live.node || version == live.version {
                    return Err(Error::WouldOverwrite);
                }
                (Disposition::ConvertToCopy, Some((node, version)))
            }
        };
        let (receipt, output) = self.inner.execute(request).map_err(Error::Format)?;
        let copy = match (destination, &output, receipt.copy_sha256.as_deref()) {
            (Some((node, version)), Output::Converted(_), Some(digest)) => Some(Binding {
                node,
                version,
                sha256: Digest::from_hex(digest).map_err(|_| Error::CopyMismatch)?,
                ..live
            }),
            (_, Output::Refused, None)
            | (None, Output::Imported(_) | Output::Preserved(_), None) => None,
            _ => return Err(Error::CopyMismatch),
        };
        let record = Record {
            original: self.original,
            copy,
            receipt,
        };
        Ok((record, output))
    }
}

/// Retain alongside the result. Only the plan can pair these identities with
/// an engine receipt. Neither the record nor a successful replay grants access.
#[derive(Debug)]
pub struct Record {
    original: Binding,
    copy: Option<Binding>,
    receipt: Receipt,
}

impl Record {
    pub fn original(&self) -> Binding {
        self.original
    }

    pub fn copy(&self) -> Option<Binding> {
        self.copy
    }

    pub fn receipt(&self) -> &Receipt {
        &self.receipt
    }

    /// Supply fresh, independently read snapshots after export. A byte-exact
    /// DOCX copy can share the original's digest but never its node or version.
    pub fn verify_copy(&self, original: Snapshot<'_>, copy: Snapshot<'_>) -> Result<(), Error> {
        if copy.binding != self.copy.ok_or(Error::NoCopy)?
            || copy.bytes.len() > Limits::default().max_package_bytes
        {
            return Err(Error::CopyMismatch);
        }
        original.check_original(self.original)?;
        // Reproduce the entire receipt and payload, even for an exact copy.
        if !exchange::verify_copy(original.bytes, copy.bytes, &self.receipt) {
            return Err(Error::CopyMismatch);
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../tests/support/mod.rs"]
mod support;

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_office_docx::{
        exchange::{Fidelity, Finding, Format, Policy},
        Document,
    };
    use std::io::{Cursor, Write};
    use zip::{write::SimpleFileOptions, ZipWriter};

    const RTF: &[u8] = br"{\rtf1\ansi\f0 Synthetic}";

    fn source(bytes: &[u8]) -> Snapshot<'_> {
        Snapshot {
            binding: Binding {
                tenant_id: NonZeroU64::MIN,
                actor: ActorId::new(2).unwrap(),
                space: SpaceId::new(3).unwrap(),
                node: NodeId::new(4).unwrap(),
                version: VersionId::new(5).unwrap(),
                sha256: Digest::from_hex(&crate::token_hash_bytes(bytes)).unwrap(),
            },
            bytes,
        }
    }

    fn convert() -> Choice {
        Choice::ConvertToCopy {
            node: NodeId::new(6).unwrap(),
            version: VersionId::new(7).unwrap(),
        }
    }

    fn odt() -> Vec<u8> {
        let parts = [
            ("mimetype", "application/vnd.oasis.opendocument.text"),
            (
                "content.xml",
                r#"<o:document-content
                xmlns:o="urn:oasis:names:tc:opendocument:xmlns:office:1.0"
                xmlns:t="urn:oasis:names:tc:opendocument:xmlns:text:1.0">
                <o:body><o:text><t:p>Sample</t:p></o:text></o:body></o:document-content>"#,
            ),
        ];
        let mut zip = ZipWriter::new(Cursor::new(Vec::new()));
        for (name, data) in parts {
            zip.start_file(name, SimpleFileOptions::default()).unwrap();
            zip.write_all(data.as_bytes()).unwrap();
        }
        zip.finish().unwrap().into_inner()
    }

    fn export(bytes: &[u8], format: Format) -> (Record, Vec<u8>) {
        let original = source(bytes);
        let plan = plan(original.binding, original).unwrap();
        assert_eq!(plan.preview().format, format);
        let preview = plan.preview().clone();
        let (record, output) = plan.execute(original.binding, convert()).unwrap();
        assert_eq!(record.receipt().source, preview);
        assert_eq!(record.original(), original.binding);
        let Output::Converted(copy) = output else {
            panic!("expected a separate DOCX")
        };
        let mut observed = source(&copy);
        observed.binding.node = NodeId::new(6).unwrap();
        observed.binding.version = VersionId::new(7).unwrap();
        assert_eq!(record.copy(), Some(observed.binding));
        assert_eq!(record.verify_copy(source(bytes), observed), Ok(()));
        assert!(Document::open(&copy).unwrap().is_editable());
        (record, copy)
    }

    #[test]
    fn lossy_import_is_explicit_and_never_proves_export() {
        let original = source(RTF);
        let plan = plan(original.binding, original).unwrap();
        assert_eq!(plan.preview().fonts, Fidelity::Dropped);
        assert_eq!(plan.preview().fields, Fidelity::NotDetected);
        assert_eq!(plan.preview().content_controls, Fidelity::NotDetected);
        let (record, output) = plan.execute(original.binding, Choice::Import).unwrap();
        let Output::Imported(mut model) = output else {
            panic!("expected an imported model")
        };
        model.set_paragraph_text(0, "Edited").unwrap();
        assert_eq!(record.original(), source(RTF).binding);
        assert_eq!(record.receipt().applied, Policy::PlainTextToDocx);
        assert_eq!(record.copy(), None);
        assert_eq!(record.verify_copy(original, original), Err(Error::NoCopy));
    }

    #[test]
    fn open_format_converts_and_exact_docx_still_needs_separate_identity() {
        let (record, docx) = export(&odt(), Format::Odt);
        assert_eq!(record.receipt().applied, Policy::PlainTextToDocx);
        assert_ne!(record.original().sha256, record.copy().unwrap().sha256);

        let (exact, copy) = export(&docx, Format::Docx);
        assert_eq!(exact.receipt().applied, Policy::ExactDocx);
        assert_eq!(docx, copy);
        let original = source(&docx);
        assert_eq!(
            exact.verify_copy(original, original),
            Err(Error::CopyMismatch)
        );
        for choice in [
            Choice::ConvertToCopy {
                node: original.binding.node,
                version: VersionId::new(7).unwrap(),
            },
            Choice::ConvertToCopy {
                node: NodeId::new(6).unwrap(),
                version: original.binding.version,
            },
        ] {
            let plan = plan(original.binding, original).unwrap();
            assert_eq!(
                plan.execute(original.binding, choice).err(),
                Some(Error::WouldOverwrite)
            );
        }
    }

    #[test]
    fn protected_or_active_inputs_allow_only_explicit_opaque_preservation() {
        let signed = support::package(support::BODY, Some(("_xmlsignatures/sig1.xml", "opaque")));
        let restricted = support::package(
            support::BODY,
            Some((
                "word/settings.xml",
                "<settings><documentProtection/></settings>",
            )),
        );
        let active = support::package(
            "<w:sdt><w:r><w:rPr><w:rFonts/></w:rPr><w:instrText>PAGE</w:instrText></w:r></w:sdt>",
            Some(("word/vbaProject.bin", "inert fixture")),
        );
        let binary = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1WordDocument";
        let protected = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1EncryptedPackage\0DRMEncryptedDataSpace";
        let cases: [(&[u8], Format, Fidelity, &[Finding]); 5] = [
            (
                signed.as_slice(),
                Format::Docx,
                Fidelity::NotDetected,
                &[Finding::Signature],
            ),
            (
                restricted.as_slice(),
                Format::Docx,
                Fidelity::NotDetected,
                &[Finding::EditingRestriction],
            ),
            (
                active.as_slice(),
                Format::Docm,
                Fidelity::OriginalOnly,
                &[Finding::Vba, Finding::UnsupportedStructure],
            ),
            (
                binary.as_slice(),
                Format::BinaryDoc,
                Fidelity::Unknown,
                &[Finding::OpaqueBinary],
            ),
            (
                protected.as_slice(),
                Format::RightsManaged,
                Fidelity::Unknown,
                &[Finding::Encrypted, Finding::RightsManaged],
            ),
        ];
        for (bytes, format, fidelity, findings) in cases {
            let original = source(bytes);
            for choice in [Choice::Import, convert(), Choice::PreserveOriginal] {
                let plan = plan(original.binding, original).unwrap();
                let p = plan.preview();
                assert_eq!(p.format, format);
                assert_eq!(
                    (p.fonts, p.fields, p.content_controls),
                    (fidelity, fidelity, fidelity)
                );
                assert!(findings.iter().all(|f| p.findings.contains(f)));
                let (record, output) = plan.execute(original.binding, choice).unwrap();
                assert_eq!(record.copy(), None);
                assert_eq!(record.verify_copy(original, original), Err(Error::NoCopy));
                if choice == Choice::PreserveOriginal {
                    assert!(matches!(output, Output::Preserved(data) if std::ptr::eq(data, bytes)));
                } else {
                    assert_eq!(record.receipt().applied, Policy::Refused);
                    assert!(matches!(output, Output::Refused));
                }
            }
        }
    }

    #[test]
    fn identical_bytes_cannot_cross_scope_or_replace_a_reviewed_version() {
        let original = source(RTF);
        let selected = original.binding;
        let (record, docx) = export(RTF, Format::Rtf);
        let copy = Snapshot {
            binding: record.copy().unwrap(),
            bytes: &docx,
        };
        let changes: [fn(&mut Binding); 6] = [
            |b: &mut Binding| b.tenant_id = NonZeroU64::new(8).unwrap(),
            |b: &mut Binding| b.actor = ActorId::new(8).unwrap(),
            |b: &mut Binding| b.space = SpaceId::new(8).unwrap(),
            |b: &mut Binding| b.node = NodeId::new(8).unwrap(),
            |b: &mut Binding| b.version = VersionId::new(8).unwrap(),
            |b: &mut Binding| b.sha256 = Digest([8; 32]),
        ];
        for change in changes {
            let mut other = original;
            change(&mut other.binding);
            assert_eq!(plan(selected, other).err(), Some(Error::OriginalMismatch));
            let preview = plan(selected, original).unwrap();
            assert_eq!(
                preview.execute(other.binding, convert()).err(),
                Some(Error::OriginalMismatch)
            );
            assert_eq!(
                record.verify_copy(other, copy),
                Err(Error::OriginalMismatch)
            );
            let mut wrong_copy = copy;
            change(&mut wrong_copy.binding);
            assert_eq!(
                record.verify_copy(original, wrong_copy),
                Err(Error::CopyMismatch)
            );
        }
    }

    #[test]
    fn stale_hashes_cannot_hide_replaced_source_or_copy_bytes() {
        let original = source(RTF);
        let changed = Snapshot {
            bytes: br"{\rtf1 changed}",
            ..original
        };
        assert_eq!(
            plan(original.binding, changed).err(),
            Some(Error::OriginalMismatch)
        );
        let (record, docx) = export(RTF, Format::Rtf);
        let copy = Snapshot {
            binding: record.copy().unwrap(),
            bytes: &docx,
        };
        assert_eq!(
            record.verify_copy(changed, copy),
            Err(Error::OriginalMismatch)
        );
        let (_, other) = export(changed.bytes, Format::Rtf);
        let substituted = Snapshot {
            bytes: &other,
            ..copy
        };
        assert_eq!(
            record.verify_copy(original, substituted),
            Err(Error::CopyMismatch)
        );
    }

    #[test]
    fn malformed_and_over_budget_inputs_never_produce_a_plan() {
        let invalid = source(br"{\rtf1 unclosed");
        assert_eq!(
            plan(invalid.binding, invalid).err(),
            Some(Error::Format(ExchangeError::InvalidRtf))
        );
        let oversized = vec![0; 33 * 1024 * 1024];
        let over = Snapshot {
            bytes: &oversized,
            ..invalid
        };
        assert_eq!(
            plan(over.binding, over).err(),
            Some(Error::Format(ExchangeError::LimitExceeded))
        );
    }
}

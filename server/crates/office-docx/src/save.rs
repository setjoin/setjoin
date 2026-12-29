//! Independent-copy save: rebuild one selected XML part, raw-copy every
//! other entry, and never overwrite an existing destination file.

use std::fs::OpenOptions;
use std::io::{Cursor, Write};
use std::path::Path;

use zip::{ZipArchive, ZipWriter};

use crate::error::{SaveCopyError, SaveError};
use crate::package::DOCUMENT_PART;
use crate::{Document, Limits};

/// Rebuild the DOCX ZIP with `document_xml` replacing `word/document.xml`.
///
/// Every other entry is raw-copied: its compressed bytes, CRC, timestamps and
/// extra fields are unchanged. `word/document.xml` keeps its compression
/// method and entry metadata as reported by `zip`'s options helper.
pub(crate) fn rewrite_package(
    original: &[u8],
    document_xml: &[u8],
    limits: &Limits,
) -> Result<Vec<u8>, SaveError> {
    rewrite_part(original, DOCUMENT_PART, document_xml, limits)
}

/// Replace one existing part of an inspected package.
pub(crate) fn rewrite_part(
    original: &[u8],
    part: &str,
    replacement: &[u8],
    limits: &Limits,
) -> Result<Vec<u8>, SaveError> {
    let mut source = ZipArchive::new(Cursor::new(original))
        .map_err(|error| SaveError::Package(format!("reopen original package: {error}")))?;
    let comment = source.comment().to_vec();
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    if !comment.is_empty() {
        writer
            .set_raw_comment(comment.into_boxed_slice())
            .map_err(|error| SaveError::Package(format!("copy archive comment: {error}")))?;
    }
    // Count the replacement instead of the old part, even when it compresses well.
    let limit = limits.max_total_uncompressed_bytes as u64;
    let mut total = replacement.len() as u64;
    for index in 0..source.len() {
        let file = source
            .by_index_raw(index)
            .map_err(|error| SaveError::Package(format!("entry {index}: {error}")))?;
        let name = file
            .name()
            .map_err(|error| SaveError::Package(format!("entry {index} name: {error}")))?
            .into_owned();
        if name == part {
            let options = file.options();
            drop(file);
            writer
                .start_file(name, options)
                .map_err(|error| SaveError::Package(format!("start {part}: {error}")))?;
            writer
                .write_all(replacement)
                .map_err(|error| SaveError::Package(format!("write {part}: {error}")))?;
        } else {
            total = total
                .checked_add(file.size())
                .ok_or(SaveError::TotalUncompressedTooLarge {
                    bytes: u64::MAX,
                    limit,
                })?;
            writer
                .raw_copy_file(file)
                .map_err(|error| SaveError::Package(format!("copy entry {name}: {error}")))?;
        }
    }
    if total > limit {
        return Err(SaveError::TotalUncompressedTooLarge {
            bytes: total,
            limit,
        });
    }
    let cursor = writer
        .finish()
        .map_err(|error| SaveError::Package(format!("finish package: {error}")))?;
    let bytes = cursor.into_inner();
    if bytes.len() > limits.max_package_bytes {
        return Err(SaveError::PackageTooLarge {
            bytes: bytes.len(),
            limit: limits.max_package_bytes,
        });
    }
    Ok(bytes)
}

/// Save an independent copy to a path that must not already exist.
///
/// The engine never writes to the original input: this function only creates
/// `destination` with `create_new(true)`. If the destination exists (including
/// when it is the original document) the call fails before writing. If writing
/// the newly created file fails, the partial file created by this call is
/// removed; files that already existed are never modified.
pub(crate) fn save_as_new_file(
    document: &Document,
    destination: &Path,
) -> Result<usize, SaveCopyError> {
    let bytes = document.save()?;
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)
    {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            return Err(SaveCopyError::DestinationExists(destination.to_path_buf()));
        }
        Err(error) => {
            return Err(SaveCopyError::Io {
                path: destination.to_path_buf(),
                detail: error.to_string(),
            });
        }
    };
    let write_result = file.write_all(&bytes).and_then(|()| file.flush());
    if let Err(error) = write_result {
        drop(file);
        let _ = std::fs::remove_file(destination);
        return Err(SaveCopyError::Io {
            path: destination.to_path_buf(),
            detail: error.to_string(),
        });
    }
    Ok(bytes.len())
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    #[test]
    fn rejects_zip64_total_overflow_at_max_limit() {
        use crate::mail_merge::{parse_xlsx, MailMergeError, XlsxOptions};

        let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
        let options = SimpleFileOptions::default();
        writer.start_file(DOCUMENT_PART, options).expect("document");
        writer.write_all(b"x").expect("nonempty first entry");
        let other = "word/media/image.png";
        writer
            .start_file(other, options.large_file(true))
            .expect("ZIP64 entry");
        let mut original = writer.finish().expect("finish ZIP").into_inner();

        // The last filename is in the central directory. The ZIP64 extra field
        // starts with its ID and length, then the declared uncompressed size.
        let extra = original
            .windows(other.len())
            .rposition(|w| w == other.as_bytes())
            .expect("central entry")
            + other.len();
        assert_eq!(&original[extra..extra + 2], &[1, 0]);
        original[extra + 4..extra + 12].copy_from_slice(&u64::MAX.to_le_bytes());

        let limits = Limits {
            max_total_uncompressed_bytes: usize::MAX,
            ..Limits::default()
        };
        assert!(matches!(
            Document::open_with_limits(&original, &limits),
            Err(crate::OpenError::TotalUncompressedTooLarge { .. })
        ));
        let mut options = XlsxOptions::new("Sheet1");
        options.limits.max_uncompressed_bytes = usize::MAX;
        assert!(matches!(
            parse_xlsx(&original, &options),
            Err(MailMergeError::UncompressedTooLarge { .. })
        ));
        assert!(matches!(
            rewrite_package(&original, b"x", &limits),
            Err(SaveError::TotalUncompressedTooLarge { .. })
        ));
    }
}

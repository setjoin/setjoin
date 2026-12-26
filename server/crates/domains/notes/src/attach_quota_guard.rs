//! Owner-only preflight for one page's embedded attachments. Resolve the actor,
//! page, current usage and limits independently of the upload. A plan reserves
//! no space. Recheck grants and quotas atomically when publishing the batch.
#![forbid(unsafe_code)]

use crate::canonical::{valid_filename, NotesError, FILES_MAX, UPLOAD_BYTES_MAX};
use crate::hierarchy_cycle_guard::{Id, OwnerScope};
use crate::sharing::FileFacts;
use sha2::{Digest, Sha256};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub owner: OwnerScope,
    pub notebook_id: Id,
    pub page_id: Id,
}

/// Current logical usage. The notebook total already includes this page.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Usage {
    pub scope: Scope,
    pub page_files: usize,
    pub page_bytes: u64,
    pub notebook_bytes: u64,
}

/// Inclusive limits from trusted policy. Zero permits no new bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    pub page_bytes: u64,
    pub notebook_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct Attachment<'a> {
    pub scope: Scope,
    pub filename: &'a str,
    pub content_type: &'a str,
    /// Expected lowercase hex digest of the exact decoded payload.
    pub sha256: &'a str,
    pub bytes: &'a [u8],
}

pub struct AttachmentPlan {
    pub after: Usage,
    /// Verified upload facts in input order. No payload copies.
    pub files: Vec<FileFacts>,
}

fn charge(used: u64, additional: u64, limit: u64) -> Result<u64, NotesError> {
    used.checked_add(additional)
        .filter(|&total| total <= limit)
        .ok_or(NotesError::DocumentTooLarge)
}

fn valid_name(name: &str) -> bool {
    name.len() <= 255 * 4
        && valid_filename(name)
        && !name.chars().any(|c| {
            matches!(c, ':' | '\u{061c}' | '\u{200e}' | '\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}' | '\u{feff}')
        })
}

// Preserve only bare raster types with a matching suffix and framing. This is
// metadata, never permission to render inline. Downloads still require nosniff
// and attachment disposition, including for files with multiple interpretations.
fn content_type(file: &Attachment<'_>) -> &'static str {
    let extension = file.filename.rsplit_once('.').map(|(_, ext)| ext);
    if file.content_type.eq_ignore_ascii_case("image/png")
        && extension.is_some_and(|ext| ext.eq_ignore_ascii_case("png"))
        // Signature, complete IHDR (including data and CRC), and IEND.
        && file.bytes.len() >= 45
        && file.bytes.starts_with(b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR")
        && file.bytes.ends_with(b"\0\0\0\0IEND\xaeB\x60\x82")
    {
        "image/png"
    } else if file.content_type.eq_ignore_ascii_case("image/jpeg")
        && extension
            .is_some_and(|ext| ext.eq_ignore_ascii_case("jpg") || ext.eq_ignore_ascii_case("jpeg"))
        && file.bytes.len() >= 5
        && file.bytes.starts_with(b"\xff\xd8\xff")
        && file.bytes.ends_with(b"\xff\xd9")
    {
        "image/jpeg"
    } else {
        "application/octet-stream"
    }
}

/// Supply the verified tenant and actor as the owner scope. Validate the
/// whole batch before returning any file facts. Charge each reference even
/// when several files share one content-addressed blob.
pub fn plan_attachments(
    actor: OwnerScope,
    usage: Usage,
    limits: Limits,
    files: &[Attachment<'_>],
) -> Result<AttachmentPlan, NotesError> {
    if actor.tenant <= 0
        || actor.owner <= 0
        || actor != usage.scope.owner
        || usage.scope.notebook_id == [0; 16]
        || usage.scope.page_id == [0; 16]
    {
        return Err(NotesError::NotFound);
    }
    if files.len() > FILES_MAX {
        return Err(NotesError::DocumentTooLarge);
    }
    if files.iter().any(|file| file.scope != usage.scope) {
        return Err(NotesError::NotFound);
    }
    if files.is_empty() {
        return Err(NotesError::InvalidRequest);
    }

    let mut after = usage;
    after.page_files = usage
        .page_files
        .checked_add(files.len())
        .filter(|&count| count <= FILES_MAX)
        .ok_or(NotesError::DocumentTooLarge)?;
    // Each existing reference must account for at least one byte.
    let min_page_bytes = u64::try_from(usage.page_files).map_err(|_| NotesError::InvalidRequest)?;
    if usage.page_bytes > usage.notebook_bytes
        || (usage.page_files == 0 && usage.page_bytes != 0)
        || usage.page_bytes < min_page_bytes
    {
        return Err(NotesError::InvalidRequest);
    }

    let mut verified = Vec::with_capacity(files.len());
    let mut batch_bytes = 0;
    for file in files {
        if file.bytes.is_empty()
            || file.sha256.len() != 64
            || !file
                .sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
            || !valid_name(file.filename)
            || file.content_type.len() > 255
            || file.content_type.trim().is_empty()
            || !file
                .content_type
                .bytes()
                .all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err(NotesError::InvalidRequest);
        }
        let size_bytes =
            u64::try_from(file.bytes.len()).map_err(|_| NotesError::DocumentTooLarge)?;
        batch_bytes = charge(batch_bytes, size_bytes, UPLOAD_BYTES_MAX)?;
        after.page_bytes = charge(after.page_bytes, size_bytes, limits.page_bytes)?;
        after.notebook_bytes = charge(after.notebook_bytes, size_bytes, limits.notebook_bytes)?;

        let sha256 = format!("{:x}", Sha256::digest(file.bytes));
        if sha256 != file.sha256 {
            return Err(NotesError::InvalidRequest);
        }
        verified.push(FileFacts {
            filename: file.filename.to_owned(),
            content_type: content_type(file).to_owned(),
            size_bytes,
            sha256,
        });
    }
    Ok(AttachmentPlan {
        after,
        files: verified,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use NotesError::{DocumentTooLarge, InvalidRequest, NotFound};

    const OWNER: OwnerScope = OwnerScope {
        tenant: 1,
        owner: 2,
    };
    const PAGE: Scope = Scope {
        owner: OWNER,
        notebook_id: [3; 16],
        page_id: [4; 16],
    };
    const USED: Usage = Usage {
        scope: PAGE,
        page_files: 1,
        page_bytes: 4,
        notebook_bytes: 14,
    };
    const LIMITS: Limits = Limits {
        page_bytes: 10,
        notebook_bytes: 20,
    };
    const FILE: Attachment<'static> = Attachment {
        scope: PAGE,
        filename: "one.bin",
        content_type: "application/octet-stream",
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        bytes: b"abc",
    };

    #[test]
    fn identical_payloads_charge_each_reference_up_to_both_limits() {
        let second = Attachment {
            filename: "two.bin",
            ..FILE
        };
        let plan = plan_attachments(OWNER, USED, LIMITS, &[FILE, second]).unwrap();
        assert_eq!(
            plan.after,
            Usage {
                page_files: 3,
                page_bytes: 10,
                notebook_bytes: 20,
                ..USED
            }
        );
        assert_eq!(plan.files.len(), 2);
        for (facts, input) in plan.files.iter().zip([FILE, second]) {
            assert_eq!(facts.filename, input.filename);
            assert_eq!(facts.sha256, input.sha256);
            assert_eq!(facts.size_bytes, 3);
        }
        for limits in [
            Limits {
                page_bytes: 9,
                ..LIMITS
            },
            Limits {
                notebook_bytes: 19,
                ..LIMITS
            },
        ] {
            assert_eq!(
                plan_attachments(OWNER, USED, limits, &[FILE, second]).err(),
                Some(DocumentTooLarge)
            );
        }
    }

    #[test]
    fn a_new_page_shares_the_remaining_notebook_budget() {
        let first = plan_attachments(OWNER, USED, LIMITS, &[FILE]).unwrap();
        let scope = Scope {
            page_id: [5; 16],
            ..PAGE
        };
        let next = Usage {
            scope,
            page_files: 0,
            page_bytes: 0,
            notebook_bytes: first.after.notebook_bytes,
        };
        let file = Attachment { scope, ..FILE };
        let second = plan_attachments(OWNER, next, LIMITS, &[file]).unwrap();
        assert_eq!(second.after.page_bytes, 3);
        assert_eq!(second.after.notebook_bytes, LIMITS.notebook_bytes);
        assert_eq!(
            plan_attachments(OWNER, second.after, LIMITS, &[file]).err(),
            Some(DocumentTooLarge)
        );
    }

    #[test]
    fn malformed_or_mismatched_digest_rejects_the_entire_batch() {
        for bad in [
            Attachment {
                bytes: b"abd",
                ..FILE
            },
            Attachment {
                sha256: &FILE.sha256.to_ascii_uppercase(),
                ..FILE
            },
            Attachment {
                sha256: &"g".repeat(64),
                ..FILE
            },
            Attachment { sha256: "", ..FILE },
        ] {
            assert_eq!(
                plan_attachments(OWNER, USED, LIMITS, &[FILE, bad]).err(),
                Some(InvalidRequest)
            );
        }
    }

    #[test]
    fn invalid_digest_syntax_is_rejected_before_charging_bytes() {
        let full = Limits {
            page_bytes: USED.page_bytes,
            ..LIMITS
        };
        for sha256 in ["A".repeat(64), "g".repeat(64)] {
            let file = Attachment {
                sha256: &sha256,
                ..FILE
            };
            assert_eq!(
                plan_attachments(OWNER, USED, full, &[file]).err(),
                Some(InvalidRequest)
            );
        }
    }

    #[test]
    fn actor_and_all_targets_must_match_before_payload_checks() {
        for other in [
            OwnerScope { tenant: 9, ..OWNER },
            OwnerScope { owner: 9, ..OWNER },
        ] {
            assert_eq!(
                plan_attachments(other, USED, LIMITS, &[FILE]).err(),
                Some(NotFound)
            );
            let foreign = Attachment {
                scope: Scope {
                    owner: other,
                    ..PAGE
                },
                ..FILE
            };
            assert_eq!(
                plan_attachments(OWNER, USED, LIMITS, &[FILE, foreign]).err(),
                Some(NotFound)
            );
        }
        for scope in [
            Scope {
                notebook_id: [5; 16],
                ..PAGE
            },
            Scope {
                page_id: [5; 16],
                ..PAGE
            },
        ] {
            let foreign = Attachment {
                scope,
                sha256: "",
                ..FILE
            };
            assert_eq!(
                plan_attachments(OWNER, USED, LIMITS, &[FILE, foreign]).err(),
                Some(NotFound)
            );
        }
        for scope in [
            Scope {
                owner: OwnerScope { tenant: 0, ..OWNER },
                ..PAGE
            },
            Scope {
                owner: OwnerScope { owner: -1, ..OWNER },
                ..PAGE
            },
            Scope {
                notebook_id: [0; 16],
                ..PAGE
            },
            Scope {
                page_id: [0; 16],
                ..PAGE
            },
        ] {
            let usage = Usage { scope, ..USED };
            let file = Attachment { scope, ..FILE };
            assert_eq!(
                plan_attachments(scope.owner, usage, LIMITS, &[file]).err(),
                Some(NotFound)
            );
        }
    }

    #[test]
    fn overflow_and_inconsistent_snapshots_fail_closed() {
        let limits = Limits {
            page_bytes: u64::MAX,
            notebook_bytes: u64::MAX,
        };
        for usage in [
            Usage {
                page_files: usize::MAX,
                ..USED
            },
            Usage {
                page_bytes: u64::MAX,
                notebook_bytes: u64::MAX,
                ..USED
            },
            Usage {
                notebook_bytes: u64::MAX - 2,
                ..USED
            },
        ] {
            assert_eq!(
                plan_attachments(OWNER, usage, limits, &[FILE]).err(),
                Some(DocumentTooLarge)
            );
        }
        for usage in [
            Usage {
                page_files: 0,
                ..USED
            },
            Usage {
                page_bytes: 0,
                ..USED
            },
            Usage {
                page_files: 5,
                ..USED
            },
            Usage {
                notebook_bytes: 3,
                ..USED
            },
        ] {
            assert_eq!(
                plan_attachments(OWNER, usage, limits, &[FILE]).err(),
                Some(InvalidRequest)
            );
        }
        assert_eq!(
            charge(UPLOAD_BYTES_MAX, 1, UPLOAD_BYTES_MAX),
            Err(DocumentTooLarge)
        );
    }

    #[test]
    fn new_page_and_existing_page_counts_are_bounded() {
        let empty = Usage {
            page_files: 0,
            page_bytes: 0,
            ..USED
        };
        let limits = Limits {
            page_bytes: 100,
            notebook_bytes: 100,
        };
        let files = [FILE; FILES_MAX];
        assert!(plan_attachments(OWNER, empty, limits, &files).is_ok());
        assert_eq!(
            plan_attachments(OWNER, USED, limits, &files).err(),
            Some(DocumentTooLarge)
        );
        assert_eq!(
            plan_attachments(OWNER, empty, limits, &[FILE; FILES_MAX + 1]).err(),
            Some(DocumentTooLarge)
        );
        assert_eq!(
            plan_attachments(OWNER, empty, limits, &[]).err(),
            Some(InvalidRequest)
        );
    }

    #[test]
    fn rejects_unsafe_metadata_and_empty_payloads() {
        for filename in ["../path", "a:b", "x\u{202e}gnp", "a\0b", &"x".repeat(256)] {
            let file = Attachment { filename, ..FILE };
            assert_eq!(
                plan_attachments(OWNER, USED, LIMITS, &[file]).err(),
                Some(InvalidRequest)
            );
        }
        for content_type in ["", "  ", "image/png\r\nx: y", &"x".repeat(256)] {
            let file = Attachment {
                content_type,
                ..FILE
            };
            assert_eq!(
                plan_attachments(OWNER, USED, LIMITS, &[file]).err(),
                Some(InvalidRequest)
            );
        }
        let empty = Attachment {
            bytes: b"",
            sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ..FILE
        };
        assert_eq!(
            plan_attachments(OWNER, USED, LIMITS, &[empty]).err(),
            Some(InvalidRequest)
        );
    }

    #[test]
    fn active_unknown_and_disguised_files_are_download_only() {
        let jpeg = b"\xff\xd8\xff\xff\xd9";
        let png_frame = |padding: usize| {
            let mut bytes = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".to_vec();
            bytes.extend(std::iter::repeat_n(0, padding));
            bytes.extend_from_slice(b"\0\0\0\0IEND\xaeB\x60\x82");
            bytes
        };
        let png = &png_frame(17);
        let classify = |filename: &str, content_type: &str, bytes: &[u8]| {
            let sha256 = format!("{:x}", Sha256::digest(bytes));
            let file = Attachment {
                scope: PAGE,
                filename,
                content_type,
                bytes,
                sha256: &sha256,
            };
            let limits = Limits {
                page_bytes: 100,
                notebook_bytes: 100,
            };
            let plan = plan_attachments(OWNER, USED, limits, &[file]).unwrap();
            plan.files.into_iter().next().unwrap().content_type
        };
        assert_eq!(classify("a.PNG", "IMAGE/PNG", png), "image/png");
        assert_eq!(classify("a.jpg", "image/jpeg", jpeg), "image/jpeg");
        for (name, mime, bytes) in [
            ("a.html", "Text/HTML; charset=UTF-8", b"<html>".as_slice()),
            ("a.svg", "image/svg+xml", b"<svg/>"),
            ("a.js", "application/javascript", b"alert(1)"),
            ("a.exe", "application/x-msdownload", b"MZ"),
            ("a.png", "image/png", b"<svg/>"),
            ("a.png", "image/png", &png_frame(16)),
            ("a.jpg", "image/jpeg", b"\xff\xd8\xff\xd9"),
            ("a.jpg", "image/jpeg", b"MZ"),
            ("a.jpg", "image/jpeg", b"\x7fELF"),
            ("a.jpg", "text/html", jpeg),
            ("a.png.exe", "image/png", png),
            ("a.jpg", "image/jpeg; x=y", jpeg),
            ("a.png", "image/unknown", png),
            ("a.png", "image/png", jpeg),
        ] {
            assert_eq!(classify(name, mime, bytes), "application/octet-stream");
        }
    }
}

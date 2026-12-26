//! In-memory OCR admission for one attachment. Preflight the complete raster
//! inventory before decoding. The worker must enforce the deadline and byte
//! limit while extracting and discard partial results on failure.
//!
//! Supply fresh grants at both boundaries. Publication still requires the
//! page revision, digest and aggregate index checks in [crate::ocr_meta_guard].
#![forbid(unsafe_code)]

use crate::hierarchy_cycle_guard::Id;
use crate::ink::RecognitionFailure;
use crate::recovery::Protection;
use std::time::Duration;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub notebook_id: Id,
    pub section_id: Id,
    pub attachment_id: Id,
}

/// Resolve for the verified indexing audience. Supply None for a missing,
/// stale, redacted or unauthorized attachment or an unknown section state.
#[derive(Clone, Copy)]
pub struct Grant {
    pub scope: Scope,
    pub protection: Protection,
    pub legal_hold: Option<bool>,
}

#[derive(Clone, Copy)]
pub struct ImageSize {
    pub width: u64,
    pub height: u64,
}

/// Trusted policy may lower any ceiling. Pixels and bytes cover all pages.
#[derive(Clone, Copy)]
pub struct Limits {
    pub pages: usize,
    pub pixels: u64,
    pub text_bytes: usize,
    pub timeout: Duration,
}

pub const MAX_IMAGE_PIXELS: u64 = 16 * 1024 * 1024;
pub const MAX_LIMITS: Limits = Limits {
    pages: crate::ink_pdf_export_plan::MAX_PAGES,
    pixels: 64 * 1024 * 1024,
    text_bytes: crate::ocr_meta_guard::MAX_OCR_BYTES,
    timeout: Duration::from_secs(30),
};

/// No engine diagnostics, identifiers or extracted text cross this boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OcrError {
    Unavailable,
    InvalidLimits,
    InvalidTime,
    PageCount,
    InvalidImage,
    PixelLimit,
    Timeout,
    EngineFailure,
    TextLimit,
    InvalidText,
    AllocationFailed,
}

impl std::fmt::Display for OcrError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for OcrError {}

fn authorize(scope: Scope, grant: Option<Grant>) -> Result<(), OcrError> {
    let grant = grant.ok_or(OcrError::Unavailable)?;
    if scope.tenant_id <= 0
        || scope.notebook_id == [0; 16]
        || scope.section_id == [0; 16]
        || scope.attachment_id == [0; 16]
        || grant.scope != scope
        || grant.protection != Protection::Open
        || grant.legal_hold != Some(false)
    {
        return Err(OcrError::Unavailable);
    }
    Ok(())
}

/// One attempt, including all pages. Times share a trusted monotonic origin.
pub struct Extraction {
    scope: Scope,
    pages: usize,
    started: Duration,
    deadline: Duration,
    text_bytes: usize,
}

/// Bind the job's original scope to an independently resolved grant. Supply
/// measured dimensions in page order, including blank pages.
pub fn preflight(
    scope: Scope,
    grant: Option<Grant>,
    limits: Limits,
    pages: &[ImageSize],
    now: Duration,
) -> Result<Extraction, OcrError> {
    authorize(scope, grant)?;
    if !(1..=MAX_LIMITS.pages).contains(&limits.pages)
        || !(1..=MAX_LIMITS.pixels).contains(&limits.pixels)
        || !(1..=MAX_LIMITS.text_bytes).contains(&limits.text_bytes)
        || limits.timeout.is_zero()
        || limits.timeout > MAX_LIMITS.timeout
    {
        return Err(OcrError::InvalidLimits);
    }
    let deadline = now
        .checked_add(limits.timeout)
        .ok_or(OcrError::InvalidTime)?;
    if pages.is_empty() || pages.len() > limits.pages {
        return Err(OcrError::PageCount);
    }
    // The separators plus at least one nonblank byte must fit.
    if pages.len() > limits.text_bytes {
        return Err(OcrError::TextLimit);
    }
    let mut remaining = limits.pixels;
    for image in pages {
        if image.width == 0 || image.height == 0 {
            return Err(OcrError::InvalidImage);
        }
        let pixels = image
            .width
            .checked_mul(image.height)
            .filter(|&n| n <= MAX_IMAGE_PIXELS)
            .ok_or(OcrError::PixelLimit)?;
        remaining = remaining.checked_sub(pixels).ok_or(OcrError::PixelLimit)?;
    }
    Ok(Extraction {
        scope,
        pages: pages.len(),
        started: now,
        deadline,
        text_bytes: limits.text_bytes,
    })
}

/// Keep the worker's original scope and one body per page in source order.
pub struct Output<'a> {
    pub scope: Scope,
    pub pages: &'a [&'a str],
}

pub struct AdmittedText {
    scope: Scope,
    text: String,
}

impl AdmittedText {
    pub fn text_for(&self, destination: Scope) -> Option<&str> {
        (destination == self.scope).then_some(self.text.as_str())
    }
}

impl Extraction {
    /// Exclusive deadline for the whole job, including retries by the engine.
    pub fn deadline(&self) -> Duration {
        self.deadline
    }

    /// Recheck protection and hold status before inspecting any worker text.
    /// Never return a prefix, even when only the last page fails validation.
    pub fn admit(
        self,
        grant: Option<Grant>,
        now: Duration,
        result: Result<Output<'_>, RecognitionFailure>,
    ) -> Result<AdmittedText, OcrError> {
        authorize(self.scope, grant)?;
        if now < self.started {
            return Err(OcrError::InvalidTime);
        }
        if now >= self.deadline {
            return Err(OcrError::Timeout);
        }
        let output = result.map_err(|failure| match failure {
            RecognitionFailure::Timeout => OcrError::Timeout,
            RecognitionFailure::EngineError => OcrError::EngineFailure,
        })?;
        if output.scope != self.scope {
            return Err(OcrError::Unavailable);
        }
        if output.pages.len() != self.pages {
            return Err(OcrError::PageCount);
        }

        // Charge one LF between pages, even where a page has no text.
        let mut bytes = self.pages.checked_sub(1).ok_or(OcrError::PageCount)?;
        for page in output.pages {
            bytes = bytes
                .checked_add(page.len())
                .filter(|&n| n <= self.text_bytes)
                .ok_or(OcrError::TextLimit)?;
        }
        if output.pages.iter().any(|page| page.chars().any(forbidden))
            || output.pages.iter().all(|page| page.trim().is_empty())
        {
            return Err(OcrError::InvalidText);
        }
        let mut text = String::new();
        text.try_reserve_exact(bytes)
            .map_err(|_| OcrError::AllocationFailed)?;
        for (i, page) in output.pages.iter().enumerate() {
            if i != 0 {
                text.push('\n');
            }
            text.push_str(page);
        }
        Ok(AdmittedText {
            scope: self.scope,
            text,
        })
    }
}

// Reject formatting controls and default-ignorable characters at extraction,
// before the index tokenizer can turn them into ordinary word breaks.
fn forbidden(c: char) -> bool {
    if matches!(c, '\t' | '\r' | '\n') {
        return false;
    }
    c.is_control()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
            | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}'..='\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        notebook_id: [1; 16],
        section_id: [2; 16],
        attachment_id: [3; 16],
    };
    const OPEN: Grant = Grant {
        scope: SCOPE,
        protection: Protection::Open,
        legal_hold: Some(false),
    };
    const IMAGE: ImageSize = ImageSize {
        width: 32,
        height: 64,
    };
    const START: Duration = Duration::from_secs(5);

    fn start(pages: &[ImageSize], limits: Limits) -> Result<Extraction, OcrError> {
        preflight(SCOPE, Some(OPEN), limits, pages, START)
    }

    fn job() -> Extraction {
        start(&[IMAGE], MAX_LIMITS).unwrap()
    }

    fn output<'a>(pages: &'a [&'a str]) -> Output<'a> {
        Output {
            scope: SCOPE,
            pages,
        }
    }

    fn admit(pages: &[&str]) -> Result<AdmittedText, OcrError> {
        start(&vec![IMAGE; pages.len()], MAX_LIMITS)?.admit(Some(OPEN), START, Ok(output(pages)))
    }

    #[test]
    fn invalid_ids_fail_even_when_the_grant_matches() {
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                tenant_id: -1,
                ..SCOPE
            },
            Scope {
                notebook_id: [0; 16],
                ..SCOPE
            },
            Scope {
                section_id: [0; 16],
                ..SCOPE
            },
            Scope {
                attachment_id: [0; 16],
                ..SCOPE
            },
        ] {
            let grant = Some(Grant { scope, ..OPEN });
            assert_eq!(
                preflight(scope, grant, MAX_LIMITS, &[IMAGE], START).err(),
                Some(OcrError::Unavailable)
            );
        }
    }

    #[test]
    fn scope_is_bound_at_preflight_completion_and_read() {
        let text = admit(&["scan"]).unwrap();
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                notebook_id: [8; 16],
                ..SCOPE
            },
            Scope {
                section_id: [8; 16],
                ..SCOPE
            },
            Scope {
                attachment_id: [8; 16],
                ..SCOPE
            },
        ] {
            let grant = Some(Grant { scope, ..OPEN });
            assert_eq!(
                preflight(SCOPE, grant, MAX_LIMITS, &[IMAGE], START).err(),
                Some(OcrError::Unavailable)
            );
            assert_eq!(
                job().admit(grant, START, Ok(output(&["scan"]))).err(),
                Some(OcrError::Unavailable)
            );
            let foreign = Output {
                scope,
                pages: &["scan"],
            };
            assert_eq!(
                job().admit(Some(OPEN), START, Ok(foreign)).err(),
                Some(OcrError::Unavailable)
            );
            assert!(text.text_for(scope).is_none());
        }
    }

    #[test]
    fn protection_holds_and_missing_decisions_block_both_stages() {
        for grant in [
            None,
            Some(Grant {
                protection: Protection::Locked,
                ..OPEN
            }),
            Some(Grant {
                protection: Protection::UnlockedFor(7),
                ..OPEN
            }),
            Some(Grant {
                legal_hold: Some(true),
                ..OPEN
            }),
            Some(Grant {
                legal_hold: None,
                ..OPEN
            }),
        ] {
            assert_eq!(
                preflight(SCOPE, grant, MAX_LIMITS, &[IMAGE], START).err(),
                Some(OcrError::Unavailable)
            );
            assert_eq!(
                job().admit(grant, START, Ok(output(&["secret\0"]))).err(),
                Some(OcrError::Unavailable)
            );
        }
    }

    #[test]
    fn invalid_limits_fail_before_an_empty_batch() {
        for limits in [
            Limits {
                pages: 0,
                ..MAX_LIMITS
            },
            Limits {
                pages: MAX_LIMITS.pages + 1,
                ..MAX_LIMITS
            },
            Limits {
                pixels: 0,
                ..MAX_LIMITS
            },
            Limits {
                pixels: MAX_LIMITS.pixels + 1,
                ..MAX_LIMITS
            },
            Limits {
                text_bytes: 0,
                ..MAX_LIMITS
            },
            Limits {
                text_bytes: MAX_LIMITS.text_bytes + 1,
                ..MAX_LIMITS
            },
            Limits {
                timeout: Duration::ZERO,
                ..MAX_LIMITS
            },
            Limits {
                timeout: Duration::MAX,
                ..MAX_LIMITS
            },
        ] {
            assert_eq!(start(&[], limits).err(), Some(OcrError::InvalidLimits));
        }
    }

    #[test]
    fn dimensions_and_combined_pixels_are_bounded_before_extraction() {
        let full = ImageSize {
            width: 4096,
            height: 4096,
        };
        assert!(start(&[full; 4], MAX_LIMITS).is_ok());
        assert_eq!(
            start(&[full; 5], MAX_LIMITS).err(),
            Some(OcrError::PixelLimit)
        );
        for image in [
            ImageSize {
                width: MAX_IMAGE_PIXELS + 1,
                height: 1,
            },
            ImageSize {
                width: u64::MAX,
                height: 2,
            },
        ] {
            assert_eq!(
                start(&[image], MAX_LIMITS).err(),
                Some(OcrError::PixelLimit)
            );
        }
        for image in [
            ImageSize { width: 0, ..IMAGE },
            ImageSize { height: 0, ..IMAGE },
        ] {
            assert_eq!(
                start(&[image], MAX_LIMITS).err(),
                Some(OcrError::InvalidImage)
            );
        }
        let limits = Limits {
            pixels: 4095,
            ..MAX_LIMITS
        };
        assert_eq!(start(&[IMAGE; 2], limits).err(), Some(OcrError::PixelLimit));
    }

    #[test]
    fn page_count_must_be_nonzero_bounded_and_complete() {
        assert_eq!(start(&[], MAX_LIMITS).err(), Some(OcrError::PageCount));
        assert!(start(&[IMAGE; MAX_LIMITS.pages], MAX_LIMITS).is_ok());
        assert_eq!(
            start(&[IMAGE; MAX_LIMITS.pages + 1], MAX_LIMITS).err(),
            Some(OcrError::PageCount)
        );
        for pages in [&[][..], &["one", "two"][..]] {
            assert_eq!(
                job().admit(Some(OPEN), START, Ok(output(pages))).err(),
                Some(OcrError::PageCount)
            );
        }
    }

    #[test]
    fn one_exclusive_deadline_rejects_late_success_rollback_and_overflow() {
        let limits = Limits {
            timeout: Duration::from_millis(50),
            ..MAX_LIMITS
        };
        let run = || start(&[IMAGE; 2], limits).unwrap();
        let end = run().deadline();
        assert_eq!(end, START + limits.timeout);
        let finish = |now| run().admit(Some(OPEN), now, Ok(output(&["a", "b"])));
        assert!(finish(end - Duration::from_nanos(1)).is_ok());
        assert_eq!(finish(end).err(), Some(OcrError::Timeout));
        assert_eq!(finish(Duration::MAX).err(), Some(OcrError::Timeout));
        assert_eq!(finish(Duration::ZERO).err(), Some(OcrError::InvalidTime));
        assert_eq!(
            preflight(SCOPE, Some(OPEN), limits, &[IMAGE], Duration::MAX).err(),
            Some(OcrError::InvalidTime)
        );
    }

    #[test]
    fn early_engine_failure_or_timeout_never_admits_text() {
        for (failure, expected) in [
            (RecognitionFailure::Timeout, OcrError::Timeout),
            (RecognitionFailure::EngineError, OcrError::EngineFailure),
        ] {
            assert_eq!(
                job().admit(Some(OPEN), START, Err(failure)).err(),
                Some(expected)
            );
        }
    }

    #[test]
    fn utf8_bytes_include_separators_and_preserve_multiline_text() {
        let last = "中\t🚀\r\nend";
        let first = "a".repeat(MAX_LIMITS.text_bytes - last.len() - 2);
        let text = admit(&[&first, "", last]).unwrap();
        assert_eq!(text.text_for(SCOPE).unwrap(), format!("{first}\n\n{last}"));
        assert_eq!(admit(&[&first, "x", last]).err(), Some(OcrError::TextLimit));
        let limits = Limits {
            text_bytes: 3,
            ..MAX_LIMITS
        };
        let small = || start(&[IMAGE], limits).unwrap();
        assert!(small()
            .admit(Some(OPEN), START, Ok(output(&["中"])))
            .is_ok());
        assert_eq!(
            small().admit(Some(OPEN), START, Ok(output(&["🚀"]))).err(),
            Some(OcrError::TextLimit)
        );
        assert_eq!(start(&[IMAGE; 4], limits).err(), Some(OcrError::TextLimit));
        assert_eq!(admit(&["", " \t\r\n"]).err(), Some(OcrError::InvalidText));
    }

    #[test]
    fn controls_bidi_and_invisibles_reject_the_whole_result_without_echo() {
        let hidden = "\0\u{8}\u{b}\u{c}\u{1b}\u{7f}\u{85}\u{9f}\u{ad}\u{34f}\u{61c}\
            \u{115f}\u{17b4}\u{180e}\u{200b}\u{200c}\u{200d}\u{200e}\u{200f}\
            \u{2028}\u{2029}\u{202a}\u{202c}\u{202e}\u{2060}\u{2066}\u{2069}\
            \u{2800}\u{3164}\u{fe0f}\u{feff}\u{ffa0}\u{fff9}\u{1bca0}\u{1d173}\
            \u{e0001}\u{e0020}\u{e007f}\u{e0100}";
        for c in hidden.chars() {
            let bad = format!("private{c}recognition");
            let err = admit(&["secret", &bad]).err().unwrap();
            assert_eq!(err, OcrError::InvalidText);
            assert_eq!(format!("{err:?} / {err}"), "InvalidText / InvalidText");
        }
    }
}

//! One page revision's embedded-image OCR supplement. Rebuild under live
//! grants on every publication. Remove any previous supplement on denial,
//! redaction, relock or revision change. Never key the index by blob digest.
#![forbid(unsafe_code)]

use crate::canonical::FILES_MAX;
use crate::hierarchy_cycle_guard::Id;
use crate::recovery::{PageId, PageKey, Protection};
use crate::search_tokenizer::{self, SharedIndexDoc};

/// Reserve at most a quarter of the Notes search budget for OCR across all
/// images. Staying below the tokenizer's cutoff lets us detect overflow.
pub const MAX_OCR_BYTES: usize = search_tokenizer::MAX_INPUT_BYTES / 4;
pub const MAX_OCR_TOKENS: usize = search_tokenizer::MAX_TOKENS / 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub key: PageKey,
    pub revision: i64,
}

/// Current embedded image reference and verified storage digest.
#[derive(Clone, Copy)]
pub struct Image<'a> {
    pub attachment_id: Id,
    pub sha256: &'a str,
}

#[derive(Clone, Copy)]
pub struct Grant<'a> {
    pub scope: Scope,
    pub protection: Protection,
    pub redacted: bool,
    pub images: &'a [Image<'a>],
}

/// Preserve the original recognition job's scope, even for identical blobs.
#[derive(Clone, Copy)]
pub struct Ocr<'a> {
    pub scope: Scope,
    pub attachment_id: Id,
    pub sha256: &'a str,
    pub text: &'a str,
}

/// Bind both reads to one trusted snapshot and verified index audience.
/// Grant only live pages and images authorized for that audience. Return
/// None for missing permissions, stale revisions or lookup failures.
pub trait Access {
    fn grant(&self, scope: Scope) -> Option<Grant<'_>>;
    fn ocr(&self, scope: Scope) -> Option<&[Ocr<'_>]>;
}

/// Keep even owner-only tokens bound to their destination. Never expose
/// the tokenizer's unscoped document or the raw recognition text.
pub struct OcrIndexDoc {
    scope: Scope,
    doc: SharedIndexDoc,
}

impl OcrIndexDoc {
    pub fn tokens_for(&self, destination: Scope) -> Option<&[String]> {
        (destination == self.scope).then_some(self.doc.tokens())
    }
}

fn valid_digest(hex: &str) -> bool {
    hex.len() == 64
        && hex
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

// Treat formatting and default-ignorable characters as word breaks. Deleting
// them outright would join words and create spurious CJK bigrams. The search
// tokenizer additionally restricts output to its letter and digit allowlist.
fn separator(c: char) -> bool {
    c.is_control()
        || c.is_whitespace()
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

/// Supply the destination from the authenticated indexing context. Any
/// malformed, foreign or over-budget result suppresses the entire supplement.
pub fn admit_ocr(scope: Scope, access: &dyn Access) -> Option<OcrIndexDoc> {
    let page_id = match scope.key.page {
        PageId::PrivateOriginal(id) | PageId::SharedCopy(id) => id,
    };
    if scope.tenant_id <= 0
        || scope.key.owner <= 0
        || scope.key.section == [0; 16]
        || page_id == [0; 16]
        || scope.revision <= 0
    {
        return None;
    }
    let grant = access.grant(scope)?;
    if grant.scope != scope
        || grant.protection != Protection::Open
        || grant.redacted
        || grant.images.is_empty()
        || grant.images.len() > FILES_MAX
    {
        return None;
    }
    for (i, image) in grant.images.iter().enumerate() {
        if image.attachment_id == [0; 16]
            || !valid_digest(image.sha256)
            || grant
                .images
                .iter()
                .take(i)
                .any(|previous| previous.attachment_id == image.attachment_id)
        {
            return None;
        }
    }

    let records = access.ocr(scope)?;
    let bytes = validated_size(&grant, records)?;
    let mut text = String::new();
    // A replacement space never expands a scalar. Include image boundaries
    // in the reservation so no push can require another allocation.
    text.try_reserve_exact(bytes).ok()?;
    for (i, record) in records.iter().enumerate() {
        if i != 0 {
            text.push(' ');
        }
        for c in record.text.chars() {
            text.push(if separator(c) { ' ' } else { c });
        }
    }

    let doc = SharedIndexDoc::from_page("", &text);
    if doc.tokens().is_empty() || doc.tokens().len() > MAX_OCR_TOKENS {
        return None;
    }
    // Folding and overlapping CJK bigrams can expand the indexed byte count.
    doc.tokens()
        .iter()
        .try_fold(MAX_OCR_BYTES, |left, token| left.checked_sub(token.len()))?;
    Some(OcrIndexDoc { scope, doc })
}

// Check the whole batch before reading any text. Images without recognition
// may be absent. Each result must match one distinct authorized reference.
fn validated_size(grant: &Grant<'_>, records: &[Ocr<'_>]) -> Option<usize> {
    if records.len() > grant.images.len() {
        return None;
    }
    let mut bytes = records.len().checked_sub(1)?; // one space between images
    for (i, record) in records.iter().enumerate() {
        if record.scope != grant.scope
            || record.sha256.len() != 64
            || !grant.images.iter().any(|image| {
                image.attachment_id == record.attachment_id && image.sha256 == record.sha256
            })
            || records
                .iter()
                .take(i)
                .any(|previous| previous.attachment_id == record.attachment_id)
        {
            return None;
        }
        bytes = bytes.checked_add(record.text.len())?;
        if bytes > MAX_OCR_BYTES {
            return None;
        }
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    const PAGE: Scope = Scope {
        tenant_id: 1,
        key: PageKey {
            owner: 2,
            section: [3; 16],
            page: PageId::SharedCopy([4; 16]),
        },
        revision: 5,
    };
    const IMAGE: Image<'static> = Image {
        attachment_id: [6; 16],
        sha256: "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    };
    const OTHER: Image<'static> = Image {
        attachment_id: [7; 16],
        ..IMAGE
    };
    const FIRST: Ocr<'static> = Ocr {
        scope: PAGE,
        attachment_id: IMAGE.attachment_id,
        sha256: IMAGE.sha256,
        text: "Straße 中",
    };
    const SECOND: Ocr<'static> = Ocr {
        attachment_id: OTHER.attachment_id,
        text: "文 SCAN",
        ..FIRST
    };

    struct Snapshot<'a> {
        grant: Option<Grant<'a>>,
        records: Option<&'a [Ocr<'a>]>,
        reads: Cell<usize>,
    }

    impl Access for Snapshot<'_> {
        fn grant(&self, scope: Scope) -> Option<Grant<'_>> {
            assert_eq!(scope, PAGE);
            self.grant
        }

        fn ocr(&self, scope: Scope) -> Option<&[Ocr<'_>]> {
            assert_eq!(scope, PAGE);
            self.reads.set(self.reads.get() + 1);
            self.records
        }
    }

    fn snapshot<'a>(records: &'a [Ocr<'a>]) -> Snapshot<'a> {
        Snapshot {
            grant: Some(Grant {
                scope: PAGE,
                protection: Protection::Open,
                redacted: false,
                images: &[IMAGE, OTHER],
            }),
            records: Some(records),
            reads: Cell::new(0),
        }
    }

    fn project(first: &str, second: &str) -> Option<OcrIndexDoc> {
        let records = [
            Ocr {
                text: first,
                ..FIRST
            },
            Ocr {
                text: second,
                ..SECOND
            },
        ];
        admit_ocr(PAGE, &snapshot(&records))
    }

    #[test]
    fn same_blob_keeps_separate_image_boundaries_and_exact_destination() {
        let doc = admit_ocr(PAGE, &snapshot(&[FIRST, SECOND])).unwrap();
        assert_eq!(
            doc.tokens_for(PAGE).unwrap(),
            ["strasse", "中", "文", "scan"]
        );
        for foreign in [
            Scope {
                tenant_id: 2,
                ..PAGE
            },
            Scope {
                key: PageKey {
                    owner: 1,
                    ..PAGE.key
                },
                ..PAGE
            },
            Scope {
                key: PageKey {
                    section: [8; 16],
                    ..PAGE.key
                },
                ..PAGE
            },
            Scope {
                key: PageKey {
                    page: PageId::SharedCopy([8; 16]),
                    ..PAGE.key
                },
                ..PAGE
            },
            Scope {
                key: PageKey {
                    page: PageId::PrivateOriginal([4; 16]),
                    ..PAGE.key
                },
                ..PAGE
            },
            Scope {
                revision: 4,
                ..PAGE
            },
        ] {
            assert!(doc.tokens_for(foreign).is_none());
            let records = [
                FIRST,
                Ocr {
                    scope: foreign,
                    ..SECOND
                },
            ];
            assert!(admit_ocr(PAGE, &snapshot(&records)).is_none());
            let mut page = snapshot(&[FIRST]);
            page.grant.as_mut().unwrap().scope = foreign;
            assert!(admit_ocr(PAGE, &page).is_none());
            assert_eq!(page.reads.get(), 0);
        }
    }

    #[test]
    fn invalid_destination_never_reaches_grant_lookup() {
        for scope in [
            Scope {
                tenant_id: 0,
                ..PAGE
            },
            Scope {
                key: PageKey {
                    owner: -1,
                    ..PAGE.key
                },
                ..PAGE
            },
            Scope {
                key: PageKey {
                    section: [0; 16],
                    ..PAGE.key
                },
                ..PAGE
            },
            Scope {
                key: PageKey {
                    page: PageId::PrivateOriginal([0; 16]),
                    ..PAGE.key
                },
                ..PAGE
            },
            Scope {
                revision: 0,
                ..PAGE
            },
        ] {
            assert!(admit_ocr(scope, &snapshot(&[FIRST])).is_none());
        }
    }

    #[test]
    fn relock_personal_unlock_redaction_and_revocation_never_fetch_ocr() {
        let mut page = snapshot(&[FIRST]);
        assert!(admit_ocr(PAGE, &page).is_some());
        for protection in [
            Protection::Locked,
            Protection::UnlockedFor(PAGE.key.owner),
            Protection::UnlockedFor(9),
        ] {
            page.grant.as_mut().unwrap().protection = protection;
            assert!(admit_ocr(PAGE, &page).is_none());
        }
        let grant = page.grant.as_mut().unwrap();
        grant.protection = Protection::Open;
        grant.redacted = true;
        assert!(admit_ocr(PAGE, &page).is_none());
        page.grant = None;
        assert!(admit_ocr(PAGE, &page).is_none());
        assert_eq!(page.reads.get(), 1);
    }

    #[test]
    fn matching_malformed_hashes_and_ambiguous_images_are_denied_before_loading() {
        for sha256 in [
            "",
            &"a".repeat(63),
            &"a".repeat(65),
            &"g".repeat(64),
            &IMAGE.sha256.to_ascii_uppercase(),
            &format!("{}\0", "a".repeat(63)),
        ] {
            let images = [Image { sha256, ..IMAGE }];
            let records = [Ocr { sha256, ..FIRST }];
            let mut page = snapshot(&records);
            page.grant.as_mut().unwrap().images = &images;
            assert!(admit_ocr(PAGE, &page).is_none());
            assert_eq!(page.reads.get(), 0);
        }
        let mut page = snapshot(&[FIRST]);
        for images in [
            &[] as &[Image<'_>],
            &[IMAGE, IMAGE],
            &[IMAGE; FILES_MAX + 1],
            &[Image {
                attachment_id: [0; 16],
                ..IMAGE
            }],
        ] {
            page.grant.as_mut().unwrap().images = images;
            assert!(admit_ocr(PAGE, &page).is_none());
        }
        assert_eq!(page.reads.get(), 0);
    }

    #[test]
    fn missing_duplicate_or_mismatched_results_never_publish_a_prefix() {
        let mut page = snapshot(&[]);
        assert!(admit_ocr(PAGE, &page).is_none());
        page.records = None;
        assert!(admit_ocr(PAGE, &page).is_none());
        assert!(admit_ocr(PAGE, &snapshot(&[FIRST, SECOND, FIRST])).is_none());
        for bad in [
            FIRST,
            Ocr {
                attachment_id: [8; 16],
                ..SECOND
            },
            Ocr {
                sha256: &"a".repeat(64),
                ..SECOND
            },
            Ocr {
                sha256: &SECOND.sha256.to_ascii_uppercase(),
                ..SECOND
            },
        ] {
            assert!(admit_ocr(PAGE, &snapshot(&[FIRST, bad])).is_none());
        }
    }

    #[test]
    fn a_valid_digest_from_another_authorized_image_does_not_match() {
        let images = [
            IMAGE,
            Image {
                sha256: &"a".repeat(64),
                ..OTHER
            },
        ];
        let mut page = snapshot(&[FIRST, SECOND]);
        page.grant.as_mut().unwrap().images = &images;
        assert!(admit_ocr(PAGE, &page).is_none());
        page.records = Some(&[FIRST]);
        assert_eq!(
            admit_ocr(PAGE, &page).unwrap().tokens_for(PAGE).unwrap(),
            ["strasse", "中"]
        );
    }

    #[test]
    fn controls_bidi_and_invisibles_cannot_survive_or_join_tokens() {
        let hidden = "\0\t\r\n\u{7f}\u{85}\u{ad}\u{34f}\u{61c}\u{115f}\u{1160}\u{180e}\
            \u{200b}\u{200c}\u{200d}\u{200e}\u{200f}\u{2028}\u{2029}\u{202e}\u{2060}\
            \u{2066}\u{2069}\u{3164}\u{fe0f}\u{feff}\u{ffa0}\u{e0001}\u{e0100}";
        assert!(project(hidden, " ").is_none());
        for c in hidden.chars() {
            let doc = project(&format!("A{c}B"), &format!("中{c}文")).unwrap();
            assert_eq!(doc.tokens_for(PAGE).unwrap(), ["a", "b", "中", "文"]);
        }
    }

    #[test]
    fn raw_and_folded_byte_caps_include_all_images() {
        let exact = "x".repeat(MAX_OCR_BYTES - " 中".len());
        assert!(project(&exact, "中").is_some());
        assert!(project(&exact, "中\0").is_none());
        assert!(project(&"\0".repeat(MAX_OCR_BYTES), "x").is_none());
        // U+023A folds from two UTF-8 bytes to three.
        assert!(project(&"Ⱥ".repeat(MAX_OCR_BYTES / 2 - 1), "x").is_none());
    }

    #[test]
    fn repeated_words_and_cjk_bigrams_share_one_token_cap() {
        let words = "a ".repeat(MAX_OCR_TOKENS - 2);
        let doc = project(&words, "中文图").unwrap();
        assert_eq!(doc.tokens_for(PAGE).unwrap().len(), MAX_OCR_TOKENS);
        assert!(project(&words, "中文图片").is_none());
    }
}

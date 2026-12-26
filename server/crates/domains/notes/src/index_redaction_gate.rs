//! Admission for one shared Notes search document. Recheck on every build,
//! including retries. A temporary password unlock is personal and can never
//! authorize a shared index. Keep owner metadata in its separate projection.
//!
//! The caller owns publication and invalidation. Replace any previous entry
//! with the result, removing it on denial, expiry, revocation or relock.
#![forbid(unsafe_code)]

use crate::canonical::{normalize_title, CONTENT_NODES_MAX, TITLE_MAX};
use crate::ink::SearchTarget;
use crate::recovery::{PageId, PageKey, Protection};
use crate::search_tokenizer::{SharedIndexDoc, MAX_INPUT_BYTES};
use std::time::Duration;

/// Current authorization for the intended shared audience. Use the same
/// trusted clock for the exclusive deadline and the admission time.
#[derive(Clone, Copy)]
pub struct Grant {
    pub protection: Protection,
    pub expires_at: Duration,
    pub revoked: bool,
}

/// One independently sourced block. Keep quotations and their recognition
/// results separate from the containing page, even for readable mail.
#[derive(Clone, Copy)]
pub struct Fragment<'a> {
    pub source: SearchTarget,
    pub text: &'a str,
    pub ocr: Option<&'a str>,
}

pub struct Content<'a> {
    /// Canonical page title only. Never supply an enriched preview.
    pub title: &'a str,
    /// Canonical search text and recognition results in reading order.
    pub fragments: &'a [Fragment<'a>],
}

/// Bind both lookups to one trusted snapshot and verified audience. Check
/// entitlement, current non-deleted revision, section and copy ACL for the
/// exact key. Return None on a stale revision, missing data or lookup failure.
pub trait Access {
    fn grant(&self, key: PageKey, revision: i64) -> Option<Grant>;
    fn content(&self, key: PageKey, revision: i64) -> Option<Content<'_>>;
}

/// Only an open, live shared copy can contribute tokens. Reject oversized
/// input as a unit. The tokenizer keeps its bounded prefix of whole tokens.
pub fn admit_shared(
    key: PageKey,
    revision: i64,
    now: Duration,
    access: &dyn Access,
) -> Option<SharedIndexDoc> {
    let PageId::SharedCopy(id) = key.page else {
        return None;
    };
    if key.owner <= 0 || key.section == [0; 16] || id == [0; 16] || revision <= 0 {
        return None;
    }
    let grant = access.grant(key, revision)?;
    if grant.revoked || now >= grant.expires_at || grant.protection != Protection::Open {
        return None;
    }

    let page = access.content(key, revision)?;
    if page.fragments.len() > CONTENT_NODES_MAX || page.title.len() > TITLE_MAX * 4 {
        return None;
    }
    if normalize_title(page.title).ok()? != page.title {
        return None;
    }
    let mut remaining = MAX_INPUT_BYTES.checked_sub(page.title.len())?;
    let mut body = String::new();
    for fragment in page.fragments {
        // Match the namespace as well as the UUID. Mail, private originals
        // and other copies cannot spend text budgets or affect word breaks.
        if fragment.source != SearchTarget::SharedCopy(id) {
            continue;
        }
        for field in [Some(fragment.text), fragment.ocr].into_iter().flatten() {
            if field.is_empty() {
                continue;
            }
            remaining = remaining.checked_sub(field.len())?;
            if field.contains('\0') {
                return None;
            }
            if !body.is_empty() {
                remaining = remaining.checked_sub(1)?;
                body.push(' ');
            }
            body.push_str(field);
        }
    }

    let doc = SharedIndexDoc::from_page(page.title, &body);
    // Case folding can expand UTF-8, so bound the emitted bytes separately.
    doc.tokens()
        .iter()
        .try_fold(MAX_INPUT_BYTES, |left, token| left.checked_sub(token.len()))?;
    (!doc.tokens().is_empty()).then_some(doc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search_tokenizer::MAX_TOKENS;
    use std::cell::Cell;

    const ID: [u8; 16] = [2; 16];
    const KEY: PageKey = PageKey {
        owner: 7,
        section: [1; 16],
        page: PageId::SharedCopy(ID),
    };
    const LIVE: Grant = Grant {
        protection: Protection::Open,
        expires_at: Duration::from_secs(10),
        revoked: false,
    };
    const BLOCK: Fragment<'static> = Fragment {
        source: SearchTarget::SharedCopy(ID),
        text: "Straße 中",
        ocr: Some("文 OCR"),
    };

    struct Snapshot<'a> {
        grant: Option<Grant>,
        reads: Cell<usize>,
        title: &'a str,
        fragments: &'a [Fragment<'a>],
    }

    impl Access for Snapshot<'_> {
        fn grant(&self, key: PageKey, revision: i64) -> Option<Grant> {
            assert_eq!(key, KEY);
            assert!(revision > 0);
            self.grant.filter(|_| revision == 3)
        }

        fn content(&self, key: PageKey, revision: i64) -> Option<Content<'_>> {
            assert_eq!((key, revision), (KEY, 3));
            self.reads.set(self.reads.get() + 1);
            Some(Content {
                title: self.title,
                fragments: self.fragments,
            })
        }
    }

    fn snapshot<'a>(title: &'a str, fragments: &'a [Fragment<'a>]) -> Snapshot<'a> {
        Snapshot {
            grant: Some(LIVE),
            reads: Cell::new(0),
            title,
            fragments,
        }
    }

    #[test]
    fn only_the_exact_copy_contributes_text_and_ocr() {
        let oversized = "private".repeat(MAX_INPUT_BYTES);
        let hidden = Fragment {
            source: SearchTarget::EmailReference(ID),
            text: "mail snippet",
            ocr: Some("private scan"),
        };
        let fragments = [
            hidden,
            BLOCK,
            Fragment {
                text: &oversized,
                ocr: Some("\0"),
                ..hidden
            },
            Fragment {
                source: SearchTarget::PrivateOriginal(ID),
                ..hidden
            },
            Fragment {
                source: SearchTarget::SharedCopy([3; 16]),
                ..hidden
            },
            Fragment {
                text: "End",
                ocr: None,
                ..BLOCK
            },
        ];
        let page = snapshot("Title", &fragments);
        let doc = admit_shared(KEY, 3, Duration::ZERO, &page).unwrap();
        assert_eq!(doc.tokens(), ["title", "strasse", "中", "文", "ocr", "end"]);
        assert!(admit_shared(KEY, 3, Duration::ZERO, &snapshot("", &[hidden])).is_none());
    }

    #[test]
    fn locked_or_personally_unlocked_sections_never_load_content() {
        let mut page = snapshot("Hidden", &[BLOCK]);
        for protection in [
            Protection::Locked,
            Protection::UnlockedFor(KEY.owner),
            Protection::UnlockedFor(9),
        ] {
            page.grant = Some(Grant { protection, ..LIVE });
            assert!(admit_shared(KEY, 3, Duration::ZERO, &page).is_none());
        }
        assert_eq!(page.reads.get(), 0);
    }

    #[test]
    fn expiry_revocation_and_missing_grants_do_not_reuse_prior_admission() {
        let mut page = snapshot("Title", &[BLOCK]);
        let before = LIVE.expires_at - Duration::from_nanos(1);
        assert!(admit_shared(KEY, 3, before, &page).is_some());
        assert!(admit_shared(KEY, 3, LIVE.expires_at, &page).is_none());
        assert!(admit_shared(KEY, 3, Duration::MAX, &page).is_none());
        page.grant = Some(Grant {
            revoked: true,
            ..LIVE
        });
        assert!(admit_shared(KEY, 3, before, &page).is_none());
        page.grant = None;
        assert!(admit_shared(KEY, 3, before, &page).is_none());
        assert_eq!(page.reads.get(), 1);
    }

    #[test]
    fn private_invalid_and_stale_targets_fail_before_content_lookup() {
        let page = snapshot("Hidden", &[BLOCK]);
        for key in [
            PageKey { owner: 0, ..KEY },
            PageKey {
                section: [0; 16],
                ..KEY
            },
            PageKey {
                page: PageId::SharedCopy([0; 16]),
                ..KEY
            },
            PageKey {
                page: PageId::PrivateOriginal(ID),
                ..KEY
            },
        ] {
            assert!(admit_shared(key, 3, Duration::ZERO, &page).is_none());
        }
        for revision in [0, 2] {
            assert!(admit_shared(KEY, revision, Duration::ZERO, &page).is_none());
        }
        assert_eq!(page.reads.get(), 0);
    }

    fn project(title: &str, text: &str, ocr: &str) -> Option<SharedIndexDoc> {
        let fragments = [Fragment {
            text,
            ocr: Some(ocr),
            ..BLOCK
        }];
        admit_shared(KEY, 3, Duration::ZERO, &snapshot(title, &fragments))
    }

    #[test]
    fn byte_budget_includes_title_separators_ocr_and_folded_output() {
        let exact = "x".repeat(MAX_INPUT_BYTES - "T 中".len());
        let doc = project("T", &exact, "中").unwrap();
        assert_eq!(doc.tokens(), ["t", &exact, "中"]);
        assert!(project("T", &exact, "中a").is_none());
        // U+023A lowercases to U+2C65, growing from two to three bytes.
        let expands = "Ⱥ".repeat(MAX_INPUT_BYTES / 2);
        assert!(project("", "", &expands).is_none());
    }

    #[test]
    fn one_token_budget_covers_all_fields() {
        let text = "word ".repeat(MAX_TOKENS - 2);
        let doc = project("Title", &text, "scan overflow").unwrap();
        assert_eq!(doc.tokens().len(), MAX_TOKENS);
        assert_eq!(doc.tokens().first().map(String::as_str), Some("title"));
        assert_eq!(doc.tokens().last().map(String::as_str), Some("scan"));
    }

    #[test]
    fn invalid_or_oversized_content_leaves_no_partial_document() {
        assert!(project(&"字".repeat(TITLE_MAX + 1), "text", "scan").is_none());
        assert!(project("Title", "text", "bad\0scan").is_none());
        let fragments = vec![BLOCK; CONTENT_NODES_MAX + 1];
        let page = snapshot("Title", &fragments);
        assert!(admit_shared(KEY, 3, Duration::ZERO, &page).is_none());
    }
}

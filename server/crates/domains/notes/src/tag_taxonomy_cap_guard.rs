//! Read-only preflight for one page's complete proposed tag set. Resolve the
//! page, tag scopes and exclusive groups from trusted storage under live grants.
//! Recheck at publication. No tag keys or capacity are shared between pages.
#![forbid(unsafe_code)]

use crate::canonical::CATEGORY_LEN_MAX;
use crate::page_tag_acl_index::{Id, MAX_TAGS, MAX_TAG_BYTES, MAX_TAG_DEPTH};
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub notebook_id: Id,
}

/// Inclusive limits. A notebook policy may tighten the tag index bounds.
#[derive(Clone, Copy)]
pub struct Policy {
    pub max_tags_per_page: usize,
    pub max_depth: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_tags_per_page: MAX_TAGS,
            max_depth: MAX_TAG_DEPTH,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ExclusiveGroup {
    Location,
    Snooze,
}

#[derive(Clone, Copy)]
pub struct Tag<'a> {
    pub scope: Scope,
    /// Literal slash separates levels. A root tag has depth one.
    pub path: &'a str,
    /// Taxonomy metadata, independent of the display name. None means ordinary.
    pub exclusive_group: Option<ExclusiveGroup>,
}

pub struct PageTags<'a> {
    pub scope: Scope,
    pub page_id: Id,
    pub tags: &'a [Tag<'a>],
}

/// Denials never carry identifiers, tag text or existing slot contents.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TagError {
    Unavailable,
    InvalidPolicy,
    InvalidPath,
    DepthLimit,
    DuplicateKey,
    ExclusiveConflict,
    PageLimit,
    Capacity,
}

/// Bind the authorized scope independently of the page and every tag.
/// Validate the final set, including retained tags. An empty set clears both
/// slots and omitting the location tag leaves the page archived.
pub fn validate_page_tags(
    authorized: Scope,
    policy: Policy,
    page: &PageTags<'_>,
) -> Result<(), TagError> {
    if authorized.tenant_id <= 0
        || authorized.notebook_id == [0; 16]
        || page.scope != authorized
        || page.page_id == [0; 16]
    {
        return Err(TagError::Unavailable);
    }
    if !(1..=MAX_TAGS).contains(&policy.max_tags_per_page)
        || !(1..=MAX_TAG_DEPTH).contains(&policy.max_depth)
    {
        return Err(TagError::InvalidPolicy);
    }
    // Inspect at most a full page plus the first excess candidate. Check the
    // original count below so an oversized input can never pass by truncation.
    let candidates = page.tags.iter().take(MAX_TAGS + 1);
    if candidates.clone().any(|tag| tag.scope != authorized) {
        return Err(TagError::Unavailable);
    }

    let mut keys = Vec::new();
    keys.try_reserve_exact(candidates.len())
        .map_err(|_| TagError::Capacity)?;
    for tag in candidates {
        let key = tag_key(tag.path, policy.max_depth)?;
        if keys.contains(&key) {
            return Err(TagError::DuplicateKey);
        }
        keys.push(key);
    }
    if page.tags.len() > policy.max_tags_per_page {
        return Err(TagError::PageLimit);
    }
    for group in [ExclusiveGroup::Location, ExclusiveGroup::Snooze] {
        let mut members = page
            .tags
            .iter()
            .filter(|tag| tag.exclusive_group == Some(group));
        if members.nth(1).is_some() {
            return Err(TagError::ExclusiveConflict);
        }
    }
    Ok(())
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\\' | '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{fff0}'..='\u{fffb}' | '\u{1bca0}'..='\u{1bca3}'
            | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

fn push_path_char(path: &mut String, c: char) -> Result<(), TagError> {
    if path
        .len()
        .checked_add(c.len_utf8())
        .is_none_or(|len| len > MAX_TAG_BYTES)
    {
        return Err(TagError::InvalidPath);
    }
    path.push(c);
    Ok(())
}

fn fold_case(c: char) -> impl Iterator<Item = char> {
    c.to_uppercase().flat_map(move |upper| {
        // Preserve dotless i instead of mapping it through ASCII I.
        let letter = if c == '\u{0131}' { c } else { upper };
        letter.to_lowercase()
    })
}

fn tag_key(raw: &str, max_depth: usize) -> Result<String, TagError> {
    // Check before trimming so line separators and controls cannot disappear.
    if raw.len() > MAX_TAG_BYTES || raw.chars().any(forbidden) {
        return Err(TagError::InvalidPath);
    }
    let mut path = String::new();
    path.try_reserve_exact(MAX_TAG_BYTES)
        .map_err(|_| TagError::Capacity)?;
    for (depth, part) in raw.split('/').enumerate() {
        if depth >= max_depth {
            return Err(TagError::DepthLimit);
        }
        if matches!(part.trim(), "" | "." | "..") {
            return Err(TagError::InvalidPath);
        }
        if depth != 0 {
            push_path_char(&mut path, '/')?;
        }
        // Match the tag index's whitespace, NFC and lowercase length check.
        for (i, word) in part.split_whitespace().enumerate() {
            if i != 0 {
                push_path_char(&mut path, ' ')?;
            }
            for c in word.nfc().flat_map(char::to_lowercase).nfc() {
                push_path_char(&mut path, c)?;
            }
        }
    }
    if path.chars().count() > CATEGORY_LEN_MAX {
        return Err(TagError::InvalidPath);
    }

    // The comparison key can expand beyond the display path's byte limit.
    // Stream the final NFC form so every growth of the key is fallible.
    let mut folded = String::new();
    for c in path.nfd().flat_map(fold_case).nfc() {
        folded
            .try_reserve(c.len_utf8())
            .map_err(|_| TagError::Capacity)?;
        folded.push(c);
    }
    Ok(folded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use TagError::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        notebook_id: [1; 16],
    };

    fn tag(path: &str) -> Tag<'_> {
        Tag {
            scope: SCOPE,
            path,
            exclusive_group: None,
        }
    }

    fn page<'a>(tags: &'a [Tag<'a>]) -> PageTags<'a> {
        PageTags {
            scope: SCOPE,
            page_id: [2; 16],
            tags,
        }
    }

    fn check(tags: &[Tag<'_>]) -> Result<(), TagError> {
        validate_page_tags(SCOPE, Policy::default(), &page(tags))
    }

    #[test]
    fn scope_is_checked_even_for_empty_pages_and_before_tag_diagnostics() {
        assert_eq!(check(&[]), Ok(()));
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
        ] {
            let target = PageTags { scope, ..page(&[]) };
            assert_eq!(
                validate_page_tags(scope, Policy::default(), &target),
                Err(Unavailable)
            );
        }
        let missing = PageTags {
            page_id: [0; 16],
            ..page(&[])
        };
        assert_eq!(
            validate_page_tags(SCOPE, Policy::default(), &missing),
            Err(Unavailable)
        );
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                notebook_id: [3; 16],
                ..SCOPE
            },
        ] {
            assert_eq!(
                validate_page_tags(scope, Policy::default(), &page(&[])),
                Err(Unavailable)
            );
            let foreign = Tag {
                scope,
                ..tag("private")
            };
            assert_eq!(check(&[tag(""), foreign]), Err(Unavailable));
            let tags = [foreign];
            let target = PageTags {
                scope,
                ..page(&tags)
            };
            assert_eq!(
                validate_page_tags(scope, Policy::default(), &target),
                Ok(())
            );
        }
    }

    #[test]
    fn invalid_policies_cannot_even_clear_tags() {
        for (max_tags_per_page, max_depth) in [
            (0, 1),
            (1, 0),
            (MAX_TAGS + 1, MAX_TAG_DEPTH),
            (MAX_TAGS, MAX_TAG_DEPTH + 1),
            (usize::MAX, usize::MAX),
        ] {
            let policy = Policy {
                max_tags_per_page,
                max_depth,
            };
            assert_eq!(
                validate_page_tags(SCOPE, policy, &page(&[])),
                Err(InvalidPolicy)
            );
        }
    }

    #[test]
    fn duplicate_keys_use_the_whole_normalized_path() {
        for (left, right) in [
            ("  Café / 月  報 ", "cafe\u{301}/月\u{3000}報"),
            ("Straße", " STRASSE "),
            ("ẞ", "ß"),
            ("ΟΣ", "ος"),
            ("İ", "i\u{307}"),
        ] {
            assert_eq!(check(&[tag(left), tag(right)]), Err(DuplicateKey));
        }
        assert_eq!(
            check(&[tag("x"), tag("x/a"), tag("y/a"), tag("i"), tag("ı")]),
            Ok(())
        );
    }

    #[test]
    fn full_page_distinguishes_duplicates_from_new_keys() {
        let names: Vec<_> = (0..MAX_TAGS).map(|i| format!("Topic/{i}")).collect();
        let mut tags: Vec<_> = names.iter().map(|name| tag(name)).collect();
        assert_eq!(check(&tags), Ok(()));
        tags.push(tag(" topic / 0 "));
        assert_eq!(check(&tags), Err(DuplicateKey));
        tags.pop();
        tags.push(tag("new"));
        assert_eq!(check(&tags), Err(PageLimit));
        tags.push(tag("another"));
        assert_eq!(check(&tags), Err(PageLimit));
        assert_eq!(check(&[tag("x"); MAX_TAGS + 2]), Err(DuplicateKey));
    }

    #[test]
    fn stricter_policy_counts_explicit_tags_and_root_as_level_one() {
        let policy = Policy {
            max_tags_per_page: 1,
            max_depth: 2,
        };
        let validate = |tags: &[Tag<'_>]| validate_page_tags(SCOPE, policy, &page(tags));
        assert_eq!(validate(&[tag("a/b")]), Ok(()));
        assert_eq!(validate(&[tag("a/b/c")]), Err(DepthLimit));
        assert_eq!(validate(&[tag("a/b"), tag("a")]), Err(PageLimit));
        assert_eq!(
            validate(&[tag("a/b"), tag("c"), tag(" A / B ")]),
            Err(DuplicateKey)
        );
    }

    #[test]
    fn rejects_empty_or_ambiguous_levels_and_length_expansion() {
        for raw in ["", " ", "/a", "a/", "a//b", "a/  /b", ".", "a/ .. ", "a\\b"] {
            assert_eq!(check(&[tag(raw)]), Err(InvalidPath));
        }
        let deep = ["a"; MAX_TAG_DEPTH].join("/");
        assert_eq!(check(&[tag(&deep)]), Ok(()));
        assert_eq!(check(&[tag(&format!("{deep}/a"))]), Err(DepthLimit));
        let exact = "𠀀".repeat(CATEGORY_LEN_MAX);
        assert_eq!(check(&[tag(&exact)]), Ok(()));
        for raw in [
            format!("{exact} "),
            "a".repeat(CATEGORY_LEN_MAX + 1),
            "İ".repeat(CATEGORY_LEN_MAX),
        ] {
            assert_eq!(check(&[tag(&raw)]), Err(InvalidPath));
        }
    }

    #[test]
    fn normalized_path_checks_bytes_before_appending_expanded_text() {
        // U+1D15E decomposes into two four-byte scalars even under NFC.
        let exact = "\u{1d15e}".repeat(MAX_TAG_BYTES / 8);
        assert_eq!(check(&[tag(&exact)]), Ok(()));
        for suffix in ["a", "/a", " a"] {
            let raw = format!("{exact}{suffix}");
            assert_eq!(check(&[tag(&raw)]), Err(InvalidPath));
        }
        let mut path = "a".repeat(MAX_TAG_BYTES - 1);
        assert_eq!(push_path_char(&mut path, '\u{307}'), Err(InvalidPath));
        assert_eq!(path.len(), MAX_TAG_BYTES - 1);
    }

    #[test]
    fn expanded_comparison_keys_preserve_valid_paths() -> Result<(), TagError> {
        // Greek alpha with iota subscript folds to two letters.
        let raw = "\u{1f80}".repeat(CATEGORY_LEN_MAX);
        let key = tag_key(&raw, MAX_TAG_DEPTH)?;
        assert_eq!(key, "\u{1f00}ι".repeat(CATEGORY_LEN_MAX));
        assert!(key.len() > MAX_TAG_BYTES);
        assert_eq!(check(&[tag(&raw), tag(&raw)]), Err(DuplicateKey));
        Ok(())
    }

    #[test]
    fn forbidden_scalars_never_disappear_during_whitespace_normalization() {
        let hidden = "\0\t\r\n\u{7f}\u{85}\u{ad}\u{34f}\u{61c}\u{180e}\u{200b}\u{200c}\u{200d}\
            \u{200e}\u{200f}\u{2028}\u{2029}\u{202a}\u{202e}\u{2060}\u{2066}\u{2069}\u{feff}\
            \u{e0001}\u{e0020}\u{e007f}";
        for c in hidden.chars() {
            for raw in [format!("{c}a"), format!("a/{c}b"), format!("a{c}")] {
                assert_eq!(
                    check(&[tag(&raw)]),
                    Err(InvalidPath),
                    "U+{:04X}",
                    u32::from(c)
                );
            }
        }
    }

    #[test]
    fn slots_are_independent_and_cannot_disguise_duplicate_keys() {
        let location = Tag {
            exclusive_group: Some(ExclusiveGroup::Location),
            ..tag("Inbox")
        };
        let snooze = Tag {
            exclusive_group: Some(ExclusiveGroup::Snooze),
            ..tag("Tomorrow")
        };
        assert_eq!(check(&[location, snooze, tag("a"), tag("b")]), Ok(()));
        assert_eq!(check(&[snooze, tag("a")]), Ok(()));
        for occupied in [location, snooze] {
            let other = Tag {
                path: "other",
                ..occupied
            };
            assert_eq!(check(&[location, snooze, other]), Err(ExclusiveConflict));
            assert_eq!(check(&[occupied, occupied]), Err(DuplicateKey));
        }
        let disguised = Tag {
            path: " INBOX ",
            ..snooze
        };
        let denial = check(&[location, disguised]);
        assert_eq!(denial, Err(DuplicateKey));
        assert_eq!(format!("{denial:?}"), "Err(DuplicateKey)");
    }
}

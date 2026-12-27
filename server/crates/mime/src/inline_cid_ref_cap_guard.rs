//! Validate one message's complete set of inline image bindings and literal
//! RFC 2392 references. Use the same ASCII msg-id subset and case folding as
//! [crate::inline_image_svg_guard::matches_cid]. Never percent-decode, resolve
//! paths, or use a filename as a fallback. Only counts leave the preflight.
#![forbid(unsafe_code)]

use std::collections::HashSet;

use crate::header_folding_abuse_guard::MAX_LINE_BYTES;
use crate::inline_image_svg_guard::matches_cid;

const SCHEME: &str = "cid:";
const IMAGE_TYPES: [&str; 4] = ["image/png", "image/jpeg", "image/gif", "image/webp"];

/// Positive, inclusive limits per message. Larger values than [Policy::MAX]
/// are configuration errors even if the message has no inline parts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_entries: usize,
    /// Count every occurrence, including repeated uses of the same image.
    pub max_references: usize,
    /// Octets inside the angle brackets or after the URL scheme.
    pub max_id_bytes: usize,
}

impl Policy {
    pub const MAX: Self = Self {
        max_entries: 4096,
        max_references: 4096,
        max_id_bytes: 254,
    };

    fn validate(self) -> Result<(), Error> {
        for (limit, ceiling) in [
            (self.max_entries, Self::MAX.max_entries),
            (self.max_references, Self::MAX.max_references),
            (self.max_id_bytes, Self::MAX.max_id_bytes),
        ] {
            if !(1..=ceiling).contains(&limit) {
                return Err(Error::InvalidPolicy);
            }
        }
        Ok(())
    }
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_entries: 128,
            max_references: 512,
            ..Self::MAX
        }
    }
}

/// Unique unfolded fields from the same part. Omit Debug to keep raw fields
/// out of diagnostics. The media type must be bare, without parameters.
#[derive(Clone, Copy)]
pub struct Entry<'a> {
    pub content_id: &'a [u8],
    pub content_type: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Report {
    pub entries: usize,
    pub references: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    EntryLimit,
    ReferenceLimit,
    IdTooLong,
    InvalidContentId,
    InvalidContentType,
    DuplicateContentId,
    InvalidReference,
    Allocation,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "inline image references rejected ({self:?})")
    }
}

impl std::error::Error for Error {}

/// Reject duplicate singleton fields upstream. Include every candidate part,
/// even unreferenced ones, and every original URL before any URI decoding.
/// Check the actual transfer-decoded image separately before rendering.
pub fn inspect(
    entries: &[Entry<'_>],
    references: &[&str],
    policy: Policy,
) -> Result<Report, Error> {
    policy.validate()?;
    if entries.len() > policy.max_entries {
        return Err(Error::EntryLimit);
    }
    if references.len() > policy.max_references {
        return Err(Error::ReferenceLimit);
    }
    let max_url_bytes = SCHEME
        .len()
        .checked_add(policy.max_id_bytes)
        .ok_or(Error::InvalidPolicy)?;
    let mut bindings = HashSet::new();
    bindings
        .try_reserve(entries.len())
        .map_err(|_| Error::Allocation)?;
    for entry in entries {
        if !bindings.insert(binding(entry, policy)?) {
            return Err(Error::DuplicateContentId);
        }
    }

    // Only an exact match against a validated, complete URL is admissible.
    // This also rejects unknown IDs, extra delimiters and encoded aliases.
    let mut key = String::new();
    for url in references {
        if url.len() > max_url_bytes {
            return Err(Error::IdTooLong);
        }
        key.clear();
        key.try_reserve(url.len()).map_err(|_| Error::Allocation)?;
        key.push_str(url);
        key.make_ascii_lowercase();
        if !bindings.contains(&key) {
            return Err(Error::InvalidReference);
        }
    }
    Ok(Report {
        entries: entries.len(),
        references: references.len(),
    })
}

// RFC 5322 permits SP and HTAB around a field value. Never trim other controls.
fn field_value(field: &[u8]) -> Option<&str> {
    if field.len() > MAX_LINE_BYTES {
        return None;
    }
    Some(std::str::from_utf8(field).ok()?.trim_matches([' ', '\t']))
}

fn binding(entry: &Entry<'_>, policy: Policy) -> Result<String, Error> {
    let kind = field_value(entry.content_type).ok_or(Error::InvalidContentType)?;
    if !IMAGE_TYPES
        .iter()
        .any(|allowed| kind.eq_ignore_ascii_case(allowed))
    {
        return Err(Error::InvalidContentType);
    }
    let id = field_value(entry.content_id)
        .and_then(|s| s.strip_prefix('<'))
        .and_then(|s| s.strip_suffix('>'))
        .ok_or(Error::InvalidContentId)?;
    if id.len() > policy.max_id_bytes {
        return Err(Error::IdTooLong);
    }
    let mut url = String::new();
    let size = SCHEME.len().checked_add(id.len()).ok_or(Error::IdTooLong)?;
    url.try_reserve(size).map_err(|_| Error::Allocation)?;
    url.push_str(SCHEME);
    url.push_str(id);
    // Delegate the msg-id grammar to the renderer's matcher before indexing.
    if !matches_cid(entry.content_id, &url) {
        return Err(Error::InvalidContentId);
    }
    url.make_ascii_lowercase();
    Ok(url)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const LOGO: Entry<'static> = Entry {
        content_id: b"\t<Logo.1+blue@Mail.example> ",
        content_type: b" IMAGE/PNG\t",
    };
    const URL: &str = "cId:logo.1+BLUE@mail.EXAMPLE";

    fn png(id: &[u8]) -> Entry<'_> {
        Entry {
            content_id: id,
            content_type: b"image/png",
        }
    }

    #[test]
    fn resolves_only_within_the_message_and_counts_each_use() {
        let policy = Policy::default();
        let entries = [LOGO, png(b"<a@b>")];
        assert_eq!(
            inspect(&entries, &[URL, "cid:A@B", URL], policy),
            Ok(Report {
                entries: 2,
                references: 3
            })
        );
        assert_eq!(
            inspect(&entries, &[URL, "cid:b@a"], policy),
            Err(Error::InvalidReference)
        );
        assert_eq!(inspect(&[], &[URL], policy), Err(Error::InvalidReference));
        assert_eq!(
            inspect(&[], &[], policy),
            Ok(Report {
                entries: 0,
                references: 0
            })
        );
    }

    #[test]
    fn rejects_even_unused_collisions_before_resolving() {
        let other = Entry {
            content_id: b"<logo.1+blue@MAIL.EXAMPLE>",
            content_type: b"image/jpeg",
        };
        for entries in [[LOGO, LOGO], [LOGO, other], [other, LOGO]] {
            assert_eq!(
                inspect(&entries, &[], Policy::default()),
                Err(Error::DuplicateContentId)
            );
            assert_eq!(
                inspect(&entries, &[URL], Policy::default()),
                Err(Error::DuplicateContentId)
            );
        }
    }

    #[test]
    fn limits_are_inclusive_and_charge_repeats_and_unused_parts() {
        let policy = Policy {
            max_entries: 1,
            max_references: 2,
            max_id_bytes: 3,
        };
        let entry = png(b" \t<a@b>\t");
        assert_eq!(
            inspect(&[entry], &["cid:a@b"; 2], policy),
            Ok(Report {
                entries: 1,
                references: 2
            })
        );
        assert_eq!(inspect(&[entry, LOGO], &[], policy), Err(Error::EntryLimit));
        assert_eq!(
            inspect(&[entry], &["cid:a@b"; 3], policy),
            Err(Error::ReferenceLimit)
        );
        assert_eq!(
            inspect(&[png(b"<aa@b>")], &[], policy),
            Err(Error::IdTooLong)
        );
        assert_eq!(
            inspect(&[entry], &["cid:aa@b"], policy),
            Err(Error::IdTooLong)
        );
    }

    #[test]
    fn policy_errors_are_never_clamped_or_hidden_by_empty_input() {
        let max = Policy::MAX;
        assert!(inspect(&[], &[], max).is_ok());
        for bad in [
            Policy {
                max_entries: 0,
                ..max
            },
            Policy {
                max_references: 0,
                ..max
            },
            Policy {
                max_id_bytes: 0,
                ..max
            },
            Policy {
                max_entries: max.max_entries + 1,
                ..max
            },
            Policy {
                max_references: max.max_references + 1,
                ..max
            },
            Policy {
                max_id_bytes: max.max_id_bytes + 1,
                ..max
            },
            Policy {
                max_id_bytes: usize::MAX,
                ..max
            },
        ] {
            assert_eq!(inspect(&[], &[], bad), Err(Error::InvalidPolicy));
        }
    }

    #[test]
    fn bounds_raw_fields_and_the_longest_msg_id() {
        let label = "b".repeat(63);
        let id = format!("{}@{label}.{label}.{}", "a".repeat(64), "c".repeat(61));
        assert_eq!(id.len(), Policy::MAX.max_id_bytes);
        let field = format!("<{id}>");
        let url = format!("cid:{id}");
        assert!(inspect(&[png(field.as_bytes())], &[&url], Policy::MAX).is_ok());
        let over = format!("<{id}c>");
        assert_eq!(
            inspect(&[png(over.as_bytes())], &[], Policy::MAX),
            Err(Error::IdTooLong)
        );
        let padded = format!("{:>width$}", "<a@b>", width = MAX_LINE_BYTES + 1);
        assert_eq!(
            inspect(&[png(padded.as_bytes())], &[], Policy::MAX),
            Err(Error::InvalidContentId)
        );
        let kind = format!("{:>width$}", "image/png", width = MAX_LINE_BYTES + 1);
        assert_eq!(
            inspect(
                &[Entry {
                    content_type: kind.as_bytes(),
                    ..LOGO
                }],
                &[URL],
                Policy::MAX
            ),
            Err(Error::InvalidContentType)
        );
    }

    #[test]
    fn rejects_smuggled_wrappers_and_nonliteral_references() {
        for field in [
            b"".as_slice(),
            b"<>",
            b"a@b",
            b"<a@b",
            b"a@b>",
            b"<<a@b>>",
            b"<a@b><a@b>",
            b"x<a@b>",
            b"<a@b> x",
            b"<cid:a@b>",
            b"<a@b>\r\nX: x",
            b"\x0c<a@b>",
            b"<a\xff@b>",
            b"<a>",
            b"<a@@b>",
            b"<a..b@c>",
            b"<a@b..c>",
            b"<a@-b>",
        ] {
            assert_eq!(
                inspect(&[png(field)], &[], Policy::default()),
                Err(Error::InvalidContentId)
            );
        }
        for url in [
            "",
            "a@b",
            "cid:",
            "cid:<a@b>",
            "cid:%3Ca@b%3E",
            "cid:a%40b",
            "cid:%61@b",
            "cid://a@b",
            "cid:../a@b",
            "cid:a@b?x",
            "cid:a@b#x",
            "cid:a@b\t",
            " cid:a@b",
            "cid:a@b\r\n",
            "cid:a@b\x0c",
            "https://a@b",
            "mid:a@b",
        ] {
            assert_eq!(
                inspect(&[png(b"<a@b>")], &[url], Policy::default()),
                Err(Error::InvalidReference)
            );
        }
    }

    #[test]
    fn rejects_raw_and_encoded_traversal_controls_and_invisible_characters() {
        for token in [
            "/",
            "\\",
            "../",
            "..\\",
            "%2F",
            "%2f",
            "%5c",
            "%252F",
            "%2e%2e%2f",
            "%0D%0a",
            "%00",
            "%0C",
            "%7f",
            "%C2%85",
            "%E2%80%AE",
            "%E1%85%9F",
            "%EF%B8%8F",
            "%F3%A0%84%80",
            "%",
            "%3c",
            "%3E",
            "<",
            ">",
            " ",
            "\t",
            "\0",
            "\r",
            "\n",
            "\x0c",
            "\x7f",
            "\u{85}",
            "\u{a0}",
            "\u{034f}",
            "\u{115f}",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{200b}",
            "\u{202e}",
            "\u{2066}",
            "\u{fe00}",
            "\u{fe0f}",
            "\u{e0100}",
            "\u{e01ef}",
        ] {
            let field = format!("<a{token}b@c>");
            let url = format!("cid:a{token}b@c");
            assert_eq!(
                inspect(&[png(field.as_bytes())], &[&url], Policy::default()),
                Err(Error::InvalidContentId)
            );
            assert_eq!(
                inspect(&[png(b"<ab@c>")], &[&url], Policy::default()),
                Err(Error::InvalidReference)
            );
        }
    }

    #[test]
    fn requires_an_exact_raster_type_and_redacts_all_diagnostics() {
        let check = |kind: &str| {
            let entry = Entry {
                content_id: b"<private@example.test>",
                content_type: kind.as_bytes(),
            };
            inspect(&[entry], &["cid:private@example.test"], Policy::default())
        };
        for kind in ["image/png", "image/JPEG", "image/gif", "image/webp"] {
            let report = check(kind).unwrap();
            assert_eq!(
                format!("{report:?}"),
                "Report { entries: 1, references: 1 }"
            );
        }
        for kind in [
            "",
            "image/*",
            "image/jpg",
            "image/svg+xml",
            "IMAGE/SVG+XML",
            "text/html",
            "application/octet-stream",
            "image/pngx",
            "image/png, image/gif",
            "image/png; name=private.png",
            "image/png; name*=utf-8''private.png",
            "image/png\r\n\r\nprivate-body",
            "image/png\x0c",
            "image/png\u{fe0f}",
        ] {
            let err = check(kind).unwrap_err();
            assert_eq!(err, Error::InvalidContentType);
            let diagnostics = format!("{err} {err:?}");
            assert!(!diagnostics.contains("private"));
            assert!(!diagnostics.contains("example.test"));
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x2392_0000_0000_0001),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_the_matched_part_can_bind_even_under_case_changes(
            local in "[a-zA-Z0-9_+-]{1,64}",
            other in proptest::collection::vec(any::<u8>(), 0..300),
        ) {
            let field = format!("<{local}@mail.example>");
            let url = format!("CID:{}@MAIL.EXAMPLE", local.to_ascii_uppercase());
            let entry = png(field.as_bytes());
            let policy = Policy::default();
            prop_assert!(inspect(&[entry], &[&url], policy).is_ok());
            let alias = field.to_ascii_uppercase();
            prop_assert_eq!(
                inspect(&[entry, png(alias.as_bytes())], &[&url], policy),
                Err(Error::DuplicateContentId)
            );
            prop_assert_eq!(inspect(&[png(&other)], &[&url], policy).is_ok(), matches_cid(&other, &url));
        }
    }
}

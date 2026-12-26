//! Quick Notes plain-text capture. Render the result as text, never as HTML,
//! Markdown or a URL. Entity references remain literal text.
#![forbid(unsafe_code)]

use crate::canonical::{
    collapse_ws, normalize_categories, normalize_title, NotesError, CATEGORY_LEN_MAX, CATEGORY_MAX,
    SEARCH_TEXT_BYTES_MAX, TEXT_NODE_MAX, TITLE_MAX,
};
use crate::request_digest;
use unicode_normalization::UnicodeNormalization;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Visibility {
    Private,
    Shared,
}

/// Supply the message owner from a trusted mail lookup. This pair alone
/// cannot establish live access to the message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MailRef {
    pub owner_user_id: i64,
    pub message_id: i64,
}

pub struct QuickCapture<'a> {
    pub title: &'a str,
    pub body: &'a str,
    pub tags: &'a [String],
    pub mail_ref: Option<MailRef>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NormalizedCapture {
    owner_user_id: i64,
    visibility: Visibility,
    mail_ref: Option<MailRef>,
    pub title: String,
    pub body: String,
    pub tags: Vec<String>,
}

impl NormalizedCapture {
    pub fn owner_user_id(&self) -> i64 {
        self.owner_user_id
    }

    pub fn visibility(&self) -> Visibility {
        self.visibility
    }

    pub fn mail_ref(&self) -> Option<MailRef> {
        self.mail_ref
    }

    /// SHA-256 over the effective capture, including tag order and spelling.
    pub fn digest(&self) -> String {
        let owner = self.owner_user_id.to_string();
        let visibility = match self.visibility {
            Visibility::Private => "private",
            Visibility::Shared => "shared",
        };
        let message = self.mail_ref.map(|link| link.message_id.to_string());
        let mut fields = vec![
            ("owner", owner.as_str()),
            ("visibility", visibility),
            ("title", self.title.as_str()),
            ("body", self.body.as_str()),
        ];
        fields.extend(self.tags.iter().map(|tag| ("tag", tag.as_str())));
        if let Some(id) = message.as_deref() {
            fields.push(("message", id));
        }
        request_digest("quick_capture_v1", &fields)
    }
}

/// Validate even a reference that will be discarded at the sharing boundary.
pub fn validate_mail_ref(
    owner_user_id: i64,
    visibility: Visibility,
    mail_ref: Option<MailRef>,
) -> Result<Option<MailRef>, NotesError> {
    if owner_user_id <= 0 {
        return Err(NotesError::InvalidRequest);
    }
    if mail_ref.is_some_and(|link| link.owner_user_id != owner_user_id || link.message_id <= 0) {
        return Err(NotesError::InvalidLink);
    }
    Ok(match visibility {
        Visibility::Private => mail_ref,
        Visibility::Shared => None,
    })
}

/// Bind owner and destination to the authenticated caller and verified target.
/// Bound raw UTF-8 before allocating, then enforce the canonical Notes limits
/// after stripping and NFC. A private mail link can stand alone. Tag matching
/// ignores case and repeated whitespace, preserving the first display spelling.
pub fn normalize_quick_capture(
    owner_user_id: i64,
    visibility: Visibility,
    input: QuickCapture<'_>,
) -> Result<NormalizedCapture, NotesError> {
    let mail_ref = validate_mail_ref(owner_user_id, visibility, input.mail_ref)?;
    if input.title.len() > TITLE_MAX * 4 {
        return Err(NotesError::InvalidTitle);
    }
    if input.body.len() > SEARCH_TEXT_BYTES_MAX {
        return Err(NotesError::DocumentTooLarge);
    }
    if input.tags.len() > CATEGORY_MAX || input.tags.iter().any(|s| s.len() > CATEGORY_LEN_MAX * 4)
    {
        return Err(NotesError::InvalidCategory);
    }

    let title = normalize_title(&collapse_ws(&plain_text(input.title)))?;
    let body: String = plain_text(input.body).trim().nfc().collect();
    if body.len() > SEARCH_TEXT_BYTES_MAX || body.chars().count() > TEXT_NODE_MAX {
        return Err(NotesError::DocumentTooLarge);
    }
    if title.is_empty() && body.is_empty() && mail_ref.is_none() {
        return Err(NotesError::InvalidDocument);
    }
    let tags: Vec<_> = input.tags.iter().map(|tag| plain_text(tag)).collect();
    Ok(NormalizedCapture {
        owner_user_id,
        visibility,
        mail_ref,
        title,
        body,
        tags: normalize_categories(&tags)?,
    })
}

fn plain_text(raw: &str) -> String {
    let cleaned: String = raw
        .replace("\r\n", "\n")
        .chars()
        .filter_map(|c| match c {
            '\r' | '\n' | '\u{2028}' | '\u{2029}' => Some('\n'),
            '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{202a}'..='\u{202e}'
            | '\u{2066}'..='\u{206f}'
            | '\u{feff}' => None,
            c if c.is_whitespace() => Some(' '),
            c if c.is_control() => None,
            c => Some(c),
        })
        .collect();
    strip_markup(&cleaned)
}

// Consume each tag once, respecting quoted '>' in attributes. Even malformed
// input cannot pass either angle bracket into the plain-text result.
fn strip_markup(text: &str) -> String {
    let mut out = String::new();
    let mut chars = text.chars();
    let mut hidden = None;
    while let Some(c) = chars.next() {
        if c != '<' {
            if hidden.is_none() && c != '>' {
                out.push(c);
            }
            continue;
        }
        let rest = chars.as_str();
        if let Some(name) = hidden {
            if !rest
                .strip_prefix('/')
                .is_some_and(|s| tag_name(s).eq_ignore_ascii_case(name))
            {
                continue;
            }
            hidden = None;
        } else if let Some(comment) = rest.strip_prefix("!--") {
            let Some((_, tail)) = comment.split_once("-->") else {
                break;
            };
            chars = tail.chars();
            continue;
        } else if !rest
            .starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
        {
            continue;
        }
        let tag = tag_name(rest);
        if tag.eq_ignore_ascii_case("script") || tag.eq_ignore_ascii_case("style") {
            hidden = Some(tag);
        } else if tag.eq_ignore_ascii_case("br") || tag.eq_ignore_ascii_case("p") {
            out.push('\n');
        }
        let mut quote = None;
        for ch in chars.by_ref() {
            match quote {
                Some(q) if q == ch => quote = None,
                None if matches!(ch, '"' | '\'') => quote = Some(ch),
                None if ch == '>' => break,
                _ => {}
            }
        }
    }
    out
}

fn tag_name(text: &str) -> &str {
    text.split([' ', '\n', '>', '/', '<'])
        .next()
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use Visibility::{Private, Shared};

    const LINK: MailRef = MailRef {
        owner_user_id: 7,
        message_id: 42,
    };

    fn capture() -> QuickCapture<'static> {
        QuickCapture {
            title: "Plan",
            body: "Review",
            tags: &[],
            mail_ref: None,
        }
    }

    #[test]
    fn strips_markup_and_controls_before_normalizing_all_fields() -> Result<(), NotesError> {
        let tags = [
            " <b>Cafe\u{301}</b>\t team ".into(),
            "CAFÉ  \u{202e}Team".into(),
            "<img src=x onerror=run()>".into(),
            "Next".into(),
        ];
        let input = QuickCapture {
            title: "\0 <b title='a > b'>Plan</b>\n \u{061c}today\u{200f}",
            body: "a\r\nb\rC\u{85}D\u{2066}<!-- > -->\u{2069}<br>e\u{301}<ScRiPt>run()</script><style>x</style>",
            tags: &tags,
            mail_ref: None,
        };
        let note = normalize_quick_capture(7, Private, input)?;
        assert_eq!(note.title, "Plan today");
        assert_eq!(note.body, "a\nb\nC D\né");
        assert_eq!(note.tags, ["Café team", "Next"]);
        Ok(())
    }

    #[test]
    fn malformed_markup_cannot_leave_angle_brackets_or_decode_entities() {
        assert_eq!(
            plain_text("<<svg/onload=run()>>ok&lt;b&gt;<img src='unfinished>"),
            "ok&lt;b&gt;"
        );
        assert_eq!(plain_text("ok<script>if (a < b) run()</SCRIPT>!"), "ok!");
        assert_eq!(plain_text("ok<!-- unfinished"), "ok");
    }

    #[test]
    fn only_private_captures_keep_a_valid_owner_link() -> Result<(), NotesError> {
        for scope in [Private, Shared] {
            for id in [-1, 0] {
                assert_eq!(
                    validate_mail_ref(id, scope, None),
                    Err(NotesError::InvalidRequest)
                );
                for link in [
                    MailRef {
                        owner_user_id: id,
                        ..LINK
                    },
                    MailRef {
                        message_id: id,
                        ..LINK
                    },
                ] {
                    assert_eq!(
                        validate_mail_ref(7, scope, Some(link)),
                        Err(NotesError::InvalidLink)
                    );
                }
            }
            assert_eq!(
                normalize_quick_capture(
                    8,
                    scope,
                    QuickCapture {
                        mail_ref: Some(LINK),
                        ..capture()
                    }
                ),
                Err(NotesError::InvalidLink)
            );
        }
        let linked = || QuickCapture {
            mail_ref: Some(LINK),
            ..capture()
        };
        let private = normalize_quick_capture(7, Private, linked())?;
        assert_eq!(private.mail_ref(), Some(LINK));
        let shared = normalize_quick_capture(7, Shared, linked())?;
        assert_eq!(shared.mail_ref(), None);
        assert_eq!(
            shared.digest(),
            normalize_quick_capture(7, Shared, capture())?.digest()
        );
        assert_ne!(
            private.digest(),
            normalize_quick_capture(7, Private, capture())?.digest()
        );
        Ok(())
    }

    #[test]
    fn checks_for_empty_capture_after_stripping() {
        let empty = || QuickCapture {
            title: "<img src=x>",
            body: "\u{202a}\0",
            mail_ref: Some(LINK),
            ..capture()
        };
        assert!(normalize_quick_capture(7, Private, empty()).is_ok());
        assert_eq!(
            normalize_quick_capture(7, Shared, empty()),
            Err(NotesError::InvalidDocument)
        );
    }

    #[test]
    fn enforces_character_byte_and_count_limits_without_truncating() -> Result<(), NotesError> {
        let mut title = "é".repeat(TITLE_MAX);
        let mut body = "a".repeat(TEXT_NODE_MAX);
        let mut tags = vec!["é".repeat(CATEGORY_LEN_MAX); CATEGORY_MAX];
        let normalize = |title: &str, body: &str, tags: &[String]| {
            normalize_quick_capture(
                7,
                Private,
                QuickCapture {
                    title,
                    body,
                    tags,
                    mail_ref: None,
                },
            )
        };
        let note = normalize(&title, &body, &tags)?;
        assert_eq!(note.title, title);
        assert_eq!(note.body, body);
        assert_eq!(note.tags.len(), 1);
        title.push('x');
        body.push('x');
        tags.push("extra".into());
        assert_eq!(normalize(&title, "", &[]), Err(NotesError::InvalidTitle));
        assert_eq!(normalize("", &body, &[]), Err(NotesError::DocumentTooLarge));
        assert_eq!(
            normalize("", &"😀".repeat(TEXT_NODE_MAX), &[]),
            Err(NotesError::DocumentTooLarge)
        );
        assert_eq!(normalize("a", "", &tags), Err(NotesError::InvalidCategory));
        let mut long_tag = "a".repeat(CATEGORY_LEN_MAX);
        long_tag.push('b');
        assert_eq!(
            normalize("a", "", &[long_tag]),
            Err(NotesError::InvalidCategory)
        );
        Ok(())
    }

    #[test]
    fn digest_binds_scope_and_separate_normalized_fields() -> Result<(), NotesError> {
        let digest = normalize_quick_capture(7, Private, capture())?.digest();
        assert_eq!(
            digest,
            "32fd18bca1ff95ea06d6c9ee1a0d6c7c1235f558ea1c875adb6109db1feba50d"
        );
        assert_eq!(
            digest,
            normalize_quick_capture(
                7,
                Private,
                QuickCapture {
                    title: " <b>Plan</b> ",
                    body: "Rev\0iew",
                    ..capture()
                }
            )?
            .digest()
        );
        assert_ne!(
            digest,
            normalize_quick_capture(8, Private, capture())?.digest()
        );
        assert_ne!(
            digest,
            normalize_quick_capture(7, Shared, capture())?.digest()
        );
        let tagged = |tags: &[String]| {
            normalize_quick_capture(7, Private, QuickCapture { tags, ..capture() })
        };
        assert_ne!(
            tagged(&["a,b".into()])?.digest(),
            tagged(&["a".into(), "b".into()])?.digest()
        );
        Ok(())
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_00e0_1038),
            ..ProptestConfig::default()
        })]

        #[test]
        fn plain_text_is_stable(raw in any::<String>()) {
            let text = plain_text(&raw);
            prop_assert_eq!(plain_text(&text), text.as_str());
            prop_assert!(!text.contains(['<', '>']));
            let has_control = text.chars().any(|c| {
                (c.is_control() && c != '\n')
                    || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}'
                        | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            });
            prop_assert!(!has_control);
        }
    }
}

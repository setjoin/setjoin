//! In-memory preflight for a single Notes page template. Text is literal apart
//! from `{{name}}` placeholders. Names start with an ASCII letter and continue
//! with ASCII letters, digits or underscores. All braces are reserved. Repeated
//! names count each time, across the title and all blocks.
//! Only typed embeds can refer to resources. Never interpret
//! text as markup, links or expressions, or reparse substituted values.
//! Recheck grants and validate the expanded canonical page before saving.
#![forbid(unsafe_code)]

use crate::canonical::{CONTENT_BYTES_MAX, LIST_DEPTH_MAX, TEXT_NODE_MAX, TITLE_MAX};
pub use crate::conflict_merge_plan::MAX_BLOCKS;
use crate::hierarchy_cycle_guard::{Id, OwnerScope};
use crate::quick_capture_parser::Visibility;
use crate::recovery::{PageId, Protection};

/// Roots are at depth one. Groups and leaves both consume the block budget.
pub const MAX_BLOCK_DEPTH: usize = LIST_DEPTH_MAX;
pub const MAX_PLACEHOLDERS: usize = 128;
pub const MAX_TOKEN_BYTES: usize = 64;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemplateError {
    Unavailable,
    EmptyBlock,
    BlockLimit,
    DepthLimit,
    TextLimit,
    InvalidPlaceholder,
    PlaceholderLimit,
    AllocationFailed,
}

/// Trusted current scope of the template or a resolved target, including
/// the protection of its containing section.
#[derive(Clone, Copy)]
pub struct Source {
    pub scope: OwnerScope,
    pub protection: Protection,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Reference {
    Section(Id),
    Page(PageId),
    /// Opaque note-side reference only. Never copy mail metadata.
    Mail(Id),
}

#[derive(Clone, Copy)]
pub enum Block<'a> {
    Text(&'a str),
    Group(&'a [Block<'a>]),
    Embed(Reference),
}

pub struct PageTemplate<'a> {
    pub source: Source,
    pub title: &'a str,
    pub blocks: &'a [Block<'a>],
}

pub enum SafeBlock {
    Text(String),
    Group(Vec<SafeBlock>),
    Embed(Reference),
}

pub struct SafeTemplate {
    pub title: String,
    pub blocks: Vec<SafeBlock>,
    pub placeholders: usize,
}

/// Bind owner and visibility to the verified caller and intended destination.
/// Resolve each ID under that tenant with a fresh grant for the requested
/// audience. Return None for missing or denied targets. Private mail requires
/// both Notes and mail access. Use only the returned projection on success.
pub fn validate_template(
    owner: OwnerScope,
    visibility: Visibility,
    template: &PageTemplate<'_>,
    resolve: impl Fn(Reference, Visibility) -> Option<Source>,
) -> Result<SafeTemplate, TemplateError> {
    if owner.tenant <= 0
        || owner.owner <= 0
        || template.source.scope != owner
        || !accessible(template.source, owner, visibility)
    {
        return Err(TemplateError::Unavailable);
    }
    let mut guard = Guard {
        owner,
        visibility,
        resolve: &resolve,
        blocks_left: MAX_BLOCKS,
        bytes_left: CONTENT_BYTES_MAX,
        placeholders: 0,
    };
    let title = guard.text(template.title, TITLE_MAX)?;
    let blocks = guard.blocks(template.blocks, 1)?;
    Ok(SafeTemplate {
        title,
        blocks,
        placeholders: guard.placeholders,
    })
}

fn accessible(source: Source, actor: OwnerScope, visibility: Visibility) -> bool {
    source.scope.tenant == actor.tenant
        && source.scope.owner > 0
        && (source.protection == Protection::Open
            || (visibility == Visibility::Private
                && source.protection == Protection::UnlockedFor(actor.owner)))
}

struct Guard<'a> {
    owner: OwnerScope,
    visibility: Visibility,
    resolve: &'a dyn Fn(Reference, Visibility) -> Option<Source>,
    blocks_left: usize,
    bytes_left: usize,
    placeholders: usize,
}

impl Guard<'_> {
    fn embed(&self, reference: Reference) -> Result<SafeBlock, TemplateError> {
        let (id, owner_only) = match reference {
            Reference::Mail(id) | Reference::Page(PageId::PrivateOriginal(id)) => (id, true),
            Reference::Section(id) | Reference::Page(PageId::SharedCopy(id)) => (id, false),
        };
        if id == [0; 16] || (owner_only && self.visibility == Visibility::Shared) {
            return Err(TemplateError::Unavailable);
        }
        let source =
            (self.resolve)(reference, self.visibility).ok_or(TemplateError::Unavailable)?;
        if !accessible(source, self.owner, self.visibility)
            || (owner_only && source.scope != self.owner)
        {
            return Err(TemplateError::Unavailable);
        }
        Ok(SafeBlock::Embed(reference))
    }

    fn blocks(
        &mut self,
        input: &[Block<'_>],
        depth: usize,
    ) -> Result<Vec<SafeBlock>, TemplateError> {
        if depth > MAX_BLOCK_DEPTH {
            return Err(TemplateError::DepthLimit);
        }
        if input.is_empty() {
            return Err(TemplateError::EmptyBlock);
        }
        // Charge siblings before descending or allocating, even for aliased subtrees.
        self.blocks_left = self
            .blocks_left
            .checked_sub(input.len())
            .ok_or(TemplateError::BlockLimit)?;
        let mut out = Vec::new();
        out.try_reserve_exact(input.len())
            .map_err(|_| TemplateError::AllocationFailed)?;
        for &block in input {
            out.push(match block {
                Block::Group(children) => {
                    let next = depth.checked_add(1).ok_or(TemplateError::DepthLimit)?;
                    SafeBlock::Group(self.blocks(children, next)?)
                }
                Block::Text(raw) => {
                    let text = self.text(raw, TEXT_NODE_MAX)?;
                    if text.trim().is_empty() {
                        return Err(TemplateError::EmptyBlock);
                    }
                    SafeBlock::Text(text)
                }
                Block::Embed(reference) => self.embed(reference)?,
            });
        }
        Ok(out)
    }

    fn text(&mut self, raw: &str, max_chars: usize) -> Result<String, TemplateError> {
        self.bytes_left = self
            .bytes_left
            .checked_sub(raw.len())
            .ok_or(TemplateError::TextLimit)?;
        if raw.chars().count() > max_chars {
            return Err(TemplateError::TextLimit);
        }
        // Parse before stripping so invisible characters cannot create a token
        // or change its name. Every brace must belong to a complete placeholder.
        let mut out = String::new();
        out.try_reserve_exact(raw.len())
            .map_err(|_| TemplateError::AllocationFailed)?;
        let mut chars = raw.chars();
        while let Some(c) = chars.next() {
            match c {
                '{' => {
                    let (token, tail) = chars
                        .as_str()
                        .strip_prefix('{')
                        .and_then(|s| s.split_once("}}"))
                        .ok_or(TemplateError::InvalidPlaceholder)?;
                    if !valid_token(token) {
                        return Err(TemplateError::InvalidPlaceholder);
                    }
                    self.placeholders = self
                        .placeholders
                        .checked_add(1)
                        .filter(|&n| n <= MAX_PLACEHOLDERS)
                        .ok_or(TemplateError::PlaceholderLimit)?;
                    out.push_str("{{");
                    out.push_str(token);
                    out.push_str("}}");
                    chars = tail.chars();
                }
                '}' => return Err(TemplateError::InvalidPlaceholder),
                '\u{061c}'
                | '\u{200e}'
                | '\u{200f}'
                | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{206f}'
                | '\u{feff}' => {}
                c if c.is_control() => {}
                _ => out.push(c),
            }
        }
        Ok(out)
    }
}

// ASCII letter followed by ASCII letters, digits or underscores.
fn valid_token(token: &str) -> bool {
    let mut bytes = token.bytes();
    token.len() <= MAX_TOKEN_BYTES
        && bytes.next().is_some_and(|b| b.is_ascii_alphabetic())
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use TemplateError::*;
    use Visibility::{Private, Shared};

    const OWNER: OwnerScope = OwnerScope {
        tenant: 1,
        owner: 7,
    };
    const OPEN: Source = Source {
        scope: OWNER,
        protection: Protection::Open,
    };
    const SECTION: Reference = Reference::Section([1; 16]);
    const PAGE: Reference = Reference::Page(PageId::SharedCopy([2; 16]));
    const MAIL: Reference = Reference::Mail([3; 16]);
    const ORIGINAL: Reference = Reference::Page(PageId::PrivateOriginal([4; 16]));

    fn template<'a>(title: &'a str, blocks: &'a [Block<'a>]) -> PageTemplate<'a> {
        PageTemplate {
            source: OPEN,
            title,
            blocks,
        }
    }

    fn check(title: &str, blocks: &[Block<'_>]) -> Result<SafeTemplate, TemplateError> {
        validate_template(OWNER, Shared, &template(title, blocks), |_, _| None)
    }

    #[test]
    fn strips_controls_in_title_and_nested_text_preserving_tokens_and_order() {
        let noise = "\0\r\n\t\u{7f}\u{85}\u{061c}\u{200e}\u{200f}\u{2028}\u{2029}\
                     \u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\
                     \u{2068}\u{2069}\u{206f}\u{feff}";
        let text = format!("合{noise}同 {{{{Client_2}}}}");
        let children = [Block::Text(&text), Block::Embed(PAGE)];
        let blocks = [Block::Group(&children), Block::Embed(SECTION)];
        let safe = validate_template(OWNER, Shared, &template(&text, &blocks), |_, audience| {
            (audience == Shared).then_some(OPEN)
        })
        .unwrap();
        assert_eq!(safe.title, "合同 {{Client_2}}");
        assert_eq!(safe.placeholders, 2);
        let [SafeBlock::Group(group), SafeBlock::Embed(SECTION)] = safe.blocks.as_slice() else {
            panic!("expected group followed by section");
        };
        assert!(matches!(group.as_slice(),
            [SafeBlock::Text(s), SafeBlock::Embed(PAGE)] if s == &safe.title));
    }

    #[test]
    fn rejects_malformed_tokens_without_repairing_invisible_delimiters_or_names() {
        for raw in [
            "{",
            "}",
            "{x}",
            "{{}}",
            "{{x}",
            "{{x}}}",
            "{{{x}}}",
            "{{x{{y}}",
            "{{0x}}",
            "{{_x}}",
            "{{a.b}}",
            "{{a-b}}",
            "{{ x }}",
            "{{x()}}",
            "{{é}}",
            "{\u{200e}{x}}",
            "{{a\u{202e}b}}",
            "{{x}\n}",
            "{{x}}\0{",
        ] {
            assert_eq!(
                check("", &[Block::Text(raw)]).err(),
                Some(InvalidPlaceholder)
            );
            assert_eq!(
                check(raw, &[Block::Text("ok")]).err(),
                Some(InvalidPlaceholder)
            );
        }
        let token = |n| format!("{{{{{}}}}}", "a".repeat(n));
        assert!(check(&token(MAX_TOKEN_BYTES), &[Block::Text("x")]).is_ok());
        assert_eq!(
            check(&token(MAX_TOKEN_BYTES + 1), &[Block::Text("x")]).err(),
            Some(InvalidPlaceholder)
        );
    }

    #[test]
    fn repeated_adjacent_tokens_count_across_title_and_groups() {
        let raw = "{{x}}".repeat(MAX_PLACEHOLDERS - 1);
        let group = [Block::Text(&raw)];
        let blocks = [Block::Group(&group)];
        assert_eq!(
            check("{{x}}", &blocks).map(|t| t.placeholders),
            Ok(MAX_PLACEHOLDERS)
        );
        assert_eq!(check("{{x}}{{x}}", &blocks).err(), Some(PlaceholderLimit));
    }

    #[test]
    fn depth_and_block_budgets_are_inclusive_and_global() {
        fn nested(levels: usize, block: Block<'_>) -> Result<(), TemplateError> {
            if levels == 1 {
                return check("", &[block]).map(|_| ());
            }
            nested(levels - 1, Block::Group(&[block]))
        }
        assert_eq!(nested(MAX_BLOCK_DEPTH, Block::Text("x")), Ok(()));
        assert_eq!(
            nested(MAX_BLOCK_DEPTH + 1, Block::Text("x")),
            Err(DepthLimit)
        );

        let half = vec![Block::Text("x"); MAX_BLOCKS / 2 - 1];
        let group = Block::Group(&half);
        assert!(check("", &[group, group]).is_ok());
        assert_eq!(
            check("", &[group, group, Block::Text("x")]).err(),
            Some(BlockLimit)
        );
        assert_eq!(check("", &[]).err(), Some(EmptyBlock));
        assert_eq!(check("", &[Block::Group(&[])]).err(), Some(EmptyBlock));
        assert_eq!(
            check("", &[Block::Text("\u{061c} \n")]).err(),
            Some(EmptyBlock)
        );
    }

    #[test]
    fn charges_raw_text_even_when_controls_would_be_removed() {
        let title = "文".repeat(TITLE_MAX);
        let full = "a".repeat(TEXT_NODE_MAX);
        assert!(check(&title, &[Block::Text(&full)]).is_ok());
        assert_eq!(
            check(&(title + "\0"), &[Block::Text("x")]).err(),
            Some(TextLimit)
        );
        assert_eq!(
            check("", &[Block::Text(&(full + "\0"))]).err(),
            Some(TextLimit)
        );

        let chunk = format!("x{}", "\0".repeat(16_383));
        let blocks = vec![Block::Text(&chunk); CONTENT_BYTES_MAX / chunk.len()];
        assert!(check("", &blocks).is_ok());
        assert_eq!(check("x", &blocks).err(), Some(TextLimit));
    }

    #[test]
    fn scope_and_protection_precede_even_empty_or_malformed_content() {
        for owner in [
            OwnerScope { tenant: 0, ..OWNER },
            OwnerScope { owner: -1, ..OWNER },
        ] {
            let mut input = template("{", &[]);
            input.source.scope = owner;
            assert_eq!(
                validate_template(owner, Shared, &input, |_, _| None).err(),
                Some(Unavailable)
            );
        }
        for owner in [
            OwnerScope { tenant: 2, ..OWNER },
            OwnerScope { owner: 8, ..OWNER },
        ] {
            assert_eq!(
                validate_template(owner, Shared, &template("{", &[]), |_, _| None).err(),
                Some(Unavailable)
            );
        }
        for protection in [Protection::Locked, Protection::UnlockedFor(OWNER.owner)] {
            let mut input = template("", &[]);
            input.source.protection = protection;
            assert_eq!(
                validate_template(OWNER, Shared, &input, |_, _| None).err(),
                Some(Unavailable)
            );
        }
    }

    #[test]
    fn every_nested_reference_requires_a_live_in_tenant_grant() {
        for reference in [SECTION, PAGE, MAIL, ORIGINAL] {
            let children = [Block::Text("hidden"), Block::Embed(reference)];
            let blocks = [Block::Group(&children)];
            let input = template("", &blocks);
            for source in [
                None,
                Some(Source {
                    scope: OwnerScope { tenant: 2, ..OWNER },
                    ..OPEN
                }),
                Some(Source {
                    scope: OwnerScope { owner: 0, ..OWNER },
                    ..OPEN
                }),
                Some(Source {
                    protection: Protection::Locked,
                    ..OPEN
                }),
                Some(Source {
                    protection: Protection::UnlockedFor(8),
                    ..OPEN
                }),
            ] {
                for visibility in [Shared, Private] {
                    let result = validate_template(OWNER, visibility, &input, |_, _| source);
                    assert_eq!(result.err(), Some(Unavailable));
                }
            }
            let unlocked = Source {
                protection: Protection::UnlockedFor(OWNER.owner),
                ..OPEN
            };
            assert_eq!(
                validate_template(OWNER, Shared, &input, |_, _| Some(unlocked)).err(),
                Some(Unavailable)
            );
            assert!(validate_template(OWNER, Private, &input, |id, audience| {
                (id == reference && audience == Private).then_some(unlocked)
            })
            .is_ok());
        }
    }

    #[test]
    fn shared_templates_reject_owner_only_references_and_zero_ids_before_lookup() {
        for reference in [
            MAIL,
            ORIGINAL,
            Reference::Page(PageId::SharedCopy([0; 16])),
            Reference::Section([0; 16]),
        ] {
            let children = [Block::Embed(reference)];
            let blocks = [Block::Group(&children)];
            let result = validate_template(OWNER, Shared, &template("", &blocks), |_, _| {
                panic!("forbidden lookup")
            });
            assert_eq!(result.err(), Some(Unavailable));
        }
    }

    #[test]
    fn private_originals_and_mail_require_the_verified_owner() {
        let other = Source {
            scope: OwnerScope { owner: 8, ..OWNER },
            ..OPEN
        };
        for (reference, resolved) in [
            (MAIL, other),
            (ORIGINAL, other),
            (Reference::Mail([0; 16]), OPEN),
        ] {
            let blocks = [Block::Embed(reference)];
            let input = template("", &blocks);
            assert_eq!(
                validate_template(OWNER, Private, &input, |_, _| Some(resolved)).err(),
                Some(Unavailable)
            );
        }
    }

    #[test]
    fn errors_never_include_input_or_partial_results() {
        let blocks = [Block::Text("secret body"), Block::Embed(MAIL)];
        let error = check("secret title", &blocks).err().unwrap();
        assert_eq!(format!("{error:?}"), "Unavailable");
        let error = check("{{secret.token}}", &blocks).err().unwrap();
        assert_eq!(format!("{error:?}"), "InvalidPlaceholder");
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0713_0042_0001),
            ..ProptestConfig::default()
        })]
        #[test]
        fn accepted_text_is_stable_after_stripping(raw in any::<String>()) {
            if let Ok(safe) = check("", &[Block::Text(&raw)]) {
                let [SafeBlock::Text(text)] = safe.blocks.as_slice() else {
                    return Err(TestCaseError::fail("missing text"));
                };
                prop_assert!(!text.chars().any(char::is_control));
                prop_assert_eq!(safe.placeholders, text.matches("{{").count());
                let again = check("", &[Block::Text(text)]).unwrap();
                prop_assert!(matches!(again.blocks.as_slice(), [SafeBlock::Text(s)] if s == text));
            }
        }
    }
}

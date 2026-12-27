//! All-or-nothing preflight for a decoded section template. Supply the final
//! text after substitution. Instantiate only the returned pages, rendering
//! strings literally without markup, entity decoding or further expansion.
//! Typed macros and scripts are charged, checked and discarded. Inline
//! markup, template braces and URL syntax such as `//` fail the whole request.
//! Recheck access, protection, asset sizes and canonical pages at commit.
#![forbid(unsafe_code)]

use crate::canonical::{
    CONTENT_BYTES_MAX, CONTENT_NODES_MAX, FILES_MAX, SUBTREE_MAX, TEXT_NODE_MAX, TITLE_MAX,
    UPLOAD_BYTES_MAX,
};
use crate::hierarchy_cycle_guard::Id;
pub use crate::notebook_export_cap::Scope;
use crate::recovery::Protection;
pub use crate::template_safe_guard::MAX_BLOCK_DEPTH;

/// Inclusive section-wide limits. Each occurrence counts, even for shared
/// subtrees, discarded code and repeated references to the same asset.
pub const MAX_PAGES: usize = SUBTREE_MAX;
pub const MAX_NODES: usize = CONTENT_NODES_MAX;
pub const MAX_TEXT_BYTES: usize = CONTENT_BYTES_MAX;
pub const MAX_ASSETS: usize = FILES_MAX;
/// Combined raw UTF-8 and decoded image bytes.
pub const MAX_BYTES: u64 = UPLOAD_BYTES_MAX;

#[derive(Clone, Copy)]
pub struct TargetSection {
    pub scope: Scope,
    pub section_id: Id,
    /// Persisted credential state. Session unlocks never authorize instantiation.
    pub password_protected: bool,
    pub protection: Protection,
}

/// Trusted storage facts for a local raster image authorized for this target.
#[derive(Clone, Copy)]
pub struct ImageGrant {
    pub scope: Scope,
    pub id: Id,
    pub bytes: u64,
}

pub struct SectionTemplate<'a> {
    pub scope: Scope,
    pub pages: &'a [Page<'a>],
}

#[derive(Clone, Copy)]
pub struct Page<'a> {
    pub title: &'a str,
    pub blocks: &'a [Block<'a>],
}

#[derive(Clone, Copy)]
pub enum Block<'a> {
    Text(&'a str),
    Group(&'a [Block<'a>]),
    Image(Id),
    Macro(&'a str),
    Script(&'a str),
}

pub enum SafeBlock<'a> {
    Text(&'a str),
    Group(Vec<SafeBlock<'a>>),
    Image(Id),
}

pub struct SafePage<'a> {
    pub title: &'a str,
    pub blocks: Vec<SafeBlock<'a>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TemplateError {
    Unavailable,
    Empty,
    PageLimit,
    NodeLimit,
    DepthLimit,
    AssetLimit,
    ByteLimit,
    TextLimit,
    UnsafeText,
    AllocationFailed,
}

/// Bind scope to the verified caller and load the target with a current
/// write grant. Resolve each image for this destination and its audience.
/// Missing or denied images must resolve to None. Never fetch a resource.
pub fn validate_section_template<'a>(
    scope: Scope,
    target: TargetSection,
    template: &SectionTemplate<'a>,
    resolve: impl Fn(Id) -> Option<ImageGrant>,
) -> Result<Vec<SafePage<'a>>, TemplateError> {
    if scope.tenant_id <= 0
        || scope.notebook_id == [0; 16]
        || target.scope != scope
        || template.scope != scope
        || target.section_id == [0; 16]
        || target.password_protected
        || target.protection != Protection::Open
    {
        return Err(TemplateError::Unavailable);
    }
    if template.pages.is_empty() {
        return Err(TemplateError::Empty);
    }
    if template.pages.len() > MAX_PAGES {
        return Err(TemplateError::PageLimit);
    }
    let mut guard = Guard {
        scope,
        resolve: &resolve,
        nodes_left: MAX_NODES,
        assets_left: MAX_ASSETS,
        text_left: MAX_TEXT_BYTES,
        bytes_left: MAX_BYTES,
    };
    let mut pages = Vec::new();
    pages
        .try_reserve_exact(template.pages.len())
        .map_err(|_| TemplateError::AllocationFailed)?;
    for page in template.pages {
        guard.text(page.title, false)?;
        pages.push(SafePage {
            title: page.title,
            blocks: guard.blocks(page.blocks, 1)?,
        });
    }
    Ok(pages)
}

struct Guard<'a> {
    scope: Scope,
    resolve: &'a dyn Fn(Id) -> Option<ImageGrant>,
    nodes_left: usize,
    assets_left: usize,
    text_left: usize,
    bytes_left: u64,
}

impl Guard<'_> {
    fn charge(&mut self, bytes: u64) -> Result<(), TemplateError> {
        self.bytes_left = self
            .bytes_left
            .checked_sub(bytes)
            .ok_or(TemplateError::ByteLimit)?;
        Ok(())
    }

    fn image(&mut self, id: Id) -> Result<(), TemplateError> {
        if id == [0; 16] {
            return Err(TemplateError::Unavailable);
        }
        self.assets_left = self
            .assets_left
            .checked_sub(1)
            .ok_or(TemplateError::AssetLimit)?;
        let grant = (self.resolve)(id).ok_or(TemplateError::Unavailable)?;
        if grant.scope != self.scope || grant.id != id || grant.bytes == 0 {
            return Err(TemplateError::Unavailable);
        }
        self.charge(grant.bytes)
    }

    fn blocks<'a>(
        &mut self,
        input: &[Block<'a>],
        depth: usize,
    ) -> Result<Vec<SafeBlock<'a>>, TemplateError> {
        if depth > MAX_BLOCK_DEPTH {
            return Err(TemplateError::DepthLimit);
        }
        // Charge siblings before reserving or descending. Roots start at one.
        self.nodes_left = self
            .nodes_left
            .checked_sub(input.len())
            .ok_or(TemplateError::NodeLimit)?;
        let mut output = Vec::new();
        output
            .try_reserve_exact(input.len())
            .map_err(|_| TemplateError::AllocationFailed)?;
        for &block in input {
            match block {
                Block::Group(children) => {
                    let next = depth.checked_add(1).ok_or(TemplateError::DepthLimit)?;
                    output.push(SafeBlock::Group(self.blocks(children, next)?));
                }
                Block::Image(id) => {
                    self.image(id)?;
                    output.push(SafeBlock::Image(id));
                }
                Block::Text(raw) => {
                    self.text(raw, true)?;
                    if raw.trim().is_empty() {
                        return Err(TemplateError::Empty);
                    }
                    output.push(SafeBlock::Text(raw));
                }
                Block::Macro(raw) | Block::Script(raw) => self.text(raw, true)?,
            }
        }
        if output.is_empty() {
            return Err(TemplateError::Empty);
        }
        Ok(output)
    }

    fn text(&mut self, raw: &str, multiline: bool) -> Result<(), TemplateError> {
        self.text_left = self
            .text_left
            .checked_sub(raw.len())
            .ok_or(TemplateError::TextLimit)?;
        self.charge(u64::try_from(raw.len()).map_err(|_| TemplateError::ByteLimit)?)?;
        let max_chars = if multiline { TEXT_NODE_MAX } else { TITLE_MAX };
        if raw.chars().count() > max_chars {
            return Err(TemplateError::TextLimit);
        }
        // Match across allowed whitespace without altering the returned text.
        let mut compact = String::new();
        compact
            .try_reserve_exact(raw.len())
            .map_err(|_| TemplateError::AllocationFailed)?;
        for c in raw.chars() {
            if (c.is_control() && !(multiline && matches!(c, '\t' | '\r' | '\n')))
                || matches!(c,
                    '<' | '\\' | '{' | '}' | '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}'
                    | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                    | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
            {
                return Err(TemplateError::UnsafeText);
            }
            if !c.is_whitespace() {
                compact.push(c.to_ascii_lowercase());
            }
        }
        if [
            "javascript:",
            "vbscript:",
            "macro:",
            "![",
            "//",
            "url(",
            "data:image",
            "data:text/",
            "data:application/",
            "data:,",
            "data:;",
            "&#",
            "&colon;",
            "&lt;",
        ]
        .iter()
        .any(|token| compact.contains(token))
        {
            return Err(TemplateError::UnsafeText);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use TemplateError::*;

    const SCOPE: Scope = Scope {
        tenant_id: 7,
        notebook_id: [1; 16],
    };
    const TARGET: TargetSection = TargetSection {
        scope: SCOPE,
        section_id: [2; 16],
        password_protected: false,
        protection: Protection::Open,
    };
    const IMAGE: ImageGrant = ImageGrant {
        scope: SCOPE,
        id: [3; 16],
        bytes: 42,
    };

    fn page<'a>(blocks: &'a [Block<'a>]) -> Page<'a> {
        Page { title: "", blocks }
    }

    fn check(pages: &[Page<'_>]) -> Result<(), TemplateError> {
        let template = SectionTemplate {
            scope: SCOPE,
            pages,
        };
        validate_section_template(SCOPE, TARGET, &template, |_| Some(IMAGE)).map(|_| ())
    }

    #[test]
    fn strips_code_and_preserves_literal_text_and_local_images_in_order() {
        let body = "議事録\tline one\r\nline two";
        let group = [
            Block::Text(body),
            Block::Script("run()"),
            Block::Image(IMAGE.id),
        ];
        let blocks = [Block::Macro("auto_open"), Block::Group(&group)];
        let pages = [
            Page {
                title: "Notes",
                blocks: &blocks,
            },
            page(&[Block::Text("end")]),
        ];
        let template = SectionTemplate {
            scope: SCOPE,
            pages: &pages,
        };
        let safe = validate_section_template(SCOPE, TARGET, &template, |id| {
            (id == IMAGE.id).then_some(IMAGE)
        })
        .unwrap();
        let [first, second] = safe.as_slice() else {
            panic!("missing page")
        };
        assert_eq!(first.title, "Notes");
        let [SafeBlock::Group(children)] = first.blocks.as_slice() else {
            panic!("expected a single group");
        };
        assert!(
            matches!(children.as_slice(), [SafeBlock::Text(s), SafeBlock::Image(id)]
            if *s == body && *id == IMAGE.id)
        );
        assert!(matches!(second.blocks.as_slice(), [SafeBlock::Text("end")]));
    }

    #[test]
    fn verifies_both_scopes_and_refuses_protected_targets_before_content() {
        let denied = |scope, target, source| {
            let template = SectionTemplate {
                scope: source,
                pages: &[],
            };
            assert_eq!(
                validate_section_template(scope, target, &template, |_| None).err(),
                Some(Unavailable)
            );
        };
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
            denied(scope, TargetSection { scope, ..TARGET }, scope);
        }
        for scope in [
            Scope {
                tenant_id: 8,
                ..SCOPE
            },
            Scope {
                notebook_id: [4; 16],
                ..SCOPE
            },
        ] {
            denied(SCOPE, TARGET, scope);
            denied(SCOPE, TargetSection { scope, ..TARGET }, SCOPE);
        }
        for target in [
            TargetSection {
                section_id: [0; 16],
                ..TARGET
            },
            TargetSection {
                password_protected: true,
                ..TARGET
            },
            TargetSection {
                protection: Protection::Locked,
                ..TARGET
            },
            TargetSection {
                protection: Protection::UnlockedFor(7),
                ..TARGET
            },
        ] {
            denied(SCOPE, target, SCOPE);
        }
    }

    #[test]
    fn rejects_empty_structures_including_after_stripping() {
        assert_eq!(check(&[]), Err(Empty));
        for block in [
            Block::Text(" \r\n"),
            Block::Macro("run"),
            Block::Group(&[]),
            Block::Group(&[Block::Script("x")]),
        ] {
            assert_eq!(check(&[page(&[block])]), Err(Empty));
        }
    }

    #[test]
    fn rejects_inline_active_content_images_and_invisibles_in_titles_and_nested_text() {
        for raw in [
            "<ScRiPt src=x>",
            "before JaVaScRiPt:run()",
            "java\r\nscr\tipt : run()",
            "javascript&#58;run()",
            "macro:open",
            "{{run()}}",
            "<img src='https://example.org/x'>",
            "![remote](//example.org/image)",
            "![image][ref]",
            "https://example.org/x",
            "url(//example.org/x)",
            "data:image/svg+xml,code",
            "before DaTa:TeXt/html,content",
            "DATA:application/json,content",
            "data:,content",
            "DaTa:;base64,YQ==",
            "da ta : te xt /plain,content",
            "a\0b",
            "a\u{85}b",
            "a\u{061c}b",
            "a\u{200e}b",
            "a\u{202e}b",
            "a\u{2066}b",
            "a\u{200b}b",
            "a\u{feff}b",
            "a\u{00ad}b",
            "a\u{034f}b",
            "a\u{180e}b",
            "a\u{2028}b",
            "a\u{2029}b",
            "a\u{e0061}b",
        ] {
            assert_eq!(
                check(&[Page {
                    title: raw,
                    blocks: &[Block::Text("ok")]
                }]),
                Err(UnsafeText)
            );
            let nested = [Block::Text(raw)];
            assert_eq!(check(&[page(&[Block::Group(&nested)])]), Err(UnsafeText));
        }
        for title in ["a\tb", "a\rb", "a\nb"] {
            assert_eq!(
                check(&[Page {
                    title,
                    blocks: &[Block::Text("ok")]
                }]),
                Err(UnsafeText)
            );
        }
    }

    #[test]
    fn depth_pages_and_nodes_have_inclusive_independent_bounds() {
        fn nested(depth: usize, block: Block<'_>) -> Result<(), TemplateError> {
            if depth == 1 {
                return check(&[page(&[block])]);
            }
            nested(depth - 1, Block::Group(&[block]))
        }
        assert_eq!(nested(MAX_BLOCK_DEPTH, Block::Text("x")), Ok(()));
        assert_eq!(
            nested(MAX_BLOCK_DEPTH + 1, Block::Text("x")),
            Err(DepthLimit)
        );

        let mut pages = vec![page(&[Block::Text("x")]); MAX_PAGES];
        assert_eq!(check(&pages), Ok(()));
        pages.push(page(&[Block::Text("x")]));
        assert_eq!(check(&pages), Err(PageLimit));

        let children = vec![Block::Text("x"); MAX_NODES / 2 - 1];
        let group = Block::Group(&children);
        assert_eq!(check(&[page(&[group]), page(&[group])]), Ok(()));
        assert_eq!(
            check(&[page(&[group]), page(&[group, Block::Macro("x")])]),
            Err(NodeLimit)
        );
    }

    #[test]
    fn charges_utf8_titles_and_discarded_code_across_pages() {
        let chunk = "é".repeat(8_192);
        let blocks = vec![Block::Text(&chunk); MAX_TEXT_BYTES / chunk.len() / 2];
        let first = page(&blocks);
        assert_eq!(check(&[first, first]), Ok(()));
        assert_eq!(
            check(&[
                first,
                Page {
                    title: "x",
                    ..first
                }
            ]),
            Err(TextLimit)
        );
        let mut more = blocks.clone();
        more.push(Block::Script("x"));
        assert_eq!(check(&[first, page(&more)]), Err(TextLimit));
        let full = "a".repeat(TEXT_NODE_MAX);
        let title = "文".repeat(TITLE_MAX);
        let blocks = [Block::Text(&full)];
        assert_eq!(
            check(&[Page {
                title: &title,
                blocks: &blocks
            }]),
            Ok(())
        );
        assert_eq!(
            check(&[Page {
                title: &(title + "x"),
                blocks: &blocks
            }]),
            Err(TextLimit)
        );
        assert_eq!(
            check(&[page(&[Block::Text(&(full + "x"))])]),
            Err(TextLimit)
        );
    }

    #[test]
    fn each_image_needs_a_matching_live_grant_and_counts_toward_both_limits() {
        let blocks = [Block::Group(&[Block::Image(IMAGE.id)])];
        let pages = [Page {
            title: "x",
            blocks: &blocks,
        }];
        let template = SectionTemplate {
            scope: SCOPE,
            pages: &pages,
        };
        let validate =
            |grant| validate_section_template(SCOPE, TARGET, &template, |_| grant).map(|_| ());
        for grant in [
            None,
            Some(ImageGrant {
                id: [5; 16],
                ..IMAGE
            }),
            Some(ImageGrant {
                scope: Scope {
                    tenant_id: 8,
                    ..SCOPE
                },
                ..IMAGE
            }),
            Some(ImageGrant {
                scope: Scope {
                    notebook_id: [6; 16],
                    ..SCOPE
                },
                ..IMAGE
            }),
            Some(ImageGrant { bytes: 0, ..IMAGE }),
        ] {
            assert_eq!(validate(grant), Err(Unavailable));
        }
        assert_eq!(check(&[page(&[Block::Image([0; 16])])]), Err(Unavailable));
        assert_eq!(
            validate(Some(ImageGrant {
                bytes: MAX_BYTES - 1,
                ..IMAGE
            })),
            Ok(())
        );
        for bytes in [MAX_BYTES, u64::MAX] {
            assert_eq!(
                validate(Some(ImageGrant { bytes, ..IMAGE })),
                Err(ByteLimit)
            );
        }
        assert_eq!(check(&[page(&blocks); MAX_ASSETS]), Ok(()));
        assert_eq!(check(&[page(&blocks); MAX_ASSETS + 1]), Err(AssetLimit));
    }

    #[test]
    fn repeated_image_is_resolved_and_charged_again_on_the_next_page() {
        let pages = [page(&[Block::Image(IMAGE.id)]); 2];
        let template = SectionTemplate {
            scope: SCOPE,
            pages: &pages,
        };
        let first = std::cell::Cell::new(true);
        let result = validate_section_template(SCOPE, TARGET, &template, |_| {
            first.replace(false).then_some(IMAGE)
        });
        assert_eq!(result.err(), Some(Unavailable));
        let result = validate_section_template(SCOPE, TARGET, &template, |_| {
            Some(ImageGrant {
                bytes: MAX_BYTES / 2 + 1,
                ..IMAGE
            })
        });
        assert_eq!(result.err(), Some(ByteLimit));
    }

    #[test]
    fn late_failure_returns_only_a_fixed_error() {
        let pages = [
            page(&[Block::Text("private first page")]),
            Page {
                title: "private title",
                blocks: &[Block::Text("private <script>")],
            },
        ];
        assert_eq!(format!("{:?}", check(&pages)), "Err(UnsafeText)");
    }
}

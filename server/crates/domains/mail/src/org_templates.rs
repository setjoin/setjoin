//! U02 Stage A. Plan a save or preview a current organization template in memory.
//! All text is literal. Render as text nodes with whitespace preserved, never HTML.
#![forbid(unsafe_code)]

pub const MAX_NAME_BYTES: usize = 128;
pub const MAX_BODY_BYTES: usize = 65_536;
pub const MAX_SIGNATURE_BYTES: usize = 4_096;
pub const MAX_PLAIN_TEXT_BYTES: usize = 131_072;
const MAX_TOKEN_BYTES: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Organization {
    pub tenant_id: i64,
    pub organization_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Member {
    pub organization: Organization,
    pub user_id: i64,
    pub mailbox_id: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TemplateKey {
    pub organization: Organization,
    pub template_id: i64,
    pub revision: i64,
}

#[derive(Clone, Copy)]
pub struct Template<'a> {
    pub key: TemplateKey,
    pub name: &'a str,
    pub body: &'a str,
    pub signature: Option<&'a str>,
    pub font: &'a str,
    pub size_pt: f32,
    pub foreground: &'a str,
    pub background: &'a str,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Font {
    SansSerif,
    Serif,
    Monospace,
}

/// Opaque solid colors only. Both pairs have a contrast ratio of 21:1.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Palette {
    BlackOnWhite,
    WhiteOnBlack,
}

impl Palette {
    /// WCAG contrast against the solid background, expressed as a ratio to 1.
    pub fn contrast_ratio(self) -> u8 {
        match self {
            Self::BlackOnWhite | Self::WhiteOnBlack => 21,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Style {
    pub font: Font,
    pub size_pt: f32,
    pub palette: Palette,
}

/// A validated candidate. Saving does not confer publication or approval.
pub struct SavePlan<'a> {
    pub key: TemplateKey,
    pub name: &'a str,
    pub body: &'a str,
    pub signature: Option<&'a str>,
    pub style: Style,
}

#[derive(Clone, Copy)]
pub enum Action<'a> {
    Insert,
    Reply { quoted: &'a str },
}

/// Draft text excludes the template, signature and quoted history.
#[derive(Clone, Copy)]
pub struct Compose<'a> {
    pub owner: Member,
    pub selected: TemplateKey,
    pub draft: &'a str,
    pub action: Action<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Block<'a> {
    Body(&'a str),
    Draft(&'a str),
    Signature(&'a str),
    Quote(&'a str),
}

impl<'a> Block<'a> {
    pub fn text(self) -> &'a str {
        match self {
            Self::Body(s) | Self::Draft(s) | Self::Signature(s) | Self::Quote(s) => s,
        }
    }
}

pub struct Preview<'a> {
    pub key: TemplateKey,
    pub style: Style,
    blocks: [Option<Block<'a>>; 4],
    plain_text: String,
}

impl<'a> Preview<'a> {
    /// Visual and screen-reader order, with one LF between successive blocks.
    pub fn reading_order(&self) -> impl Iterator<Item = Block<'a>> + '_ {
        self.blocks.iter().flatten().copied()
    }

    pub fn plain_text(&self) -> &str {
        &self.plain_text
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Unavailable,
    InvalidName,
    InvalidText,
    InvalidFont,
    InvalidSize,
    InvalidPalette,
    TooLong,
}

/// The caller resolves the current editor grant independently of the candidate.
pub fn plan_save(
    editor_scope: Option<Organization>,
    candidate: Template<'_>,
) -> Result<SavePlan<'_>, Denial> {
    let organization = editor_scope.ok_or(Denial::Unavailable)?;
    verify(organization, candidate)
}

fn verify(organization: Organization, t: Template<'_>) -> Result<SavePlan<'_>, Denial> {
    if organization.tenant_id <= 0
        || organization.organization_id <= 0
        || t.key.organization != organization
        || t.key.template_id <= 0
        || t.key.revision <= 0
    {
        return Err(Denial::Unavailable);
    }
    if t.name.len() > MAX_NAME_BYTES
        || t.name.trim().is_empty()
        || t.name.chars().any(char::is_control)
    {
        return Err(Denial::InvalidName);
    }
    let style = verify_style(t)?;
    check_text(t.body, MAX_BODY_BYTES)?;
    if let Some(signature) = t.signature {
        check_text(signature, MAX_SIGNATURE_BYTES)?;
    }
    Ok(SavePlan {
        key: t.key,
        name: t.name,
        body: t.body,
        signature: t.signature,
        style,
    })
}

fn verify_style(t: Template<'_>) -> Result<Style, Denial> {
    if t.font.len() > MAX_TOKEN_BYTES {
        return Err(Denial::InvalidFont);
    }
    let font = match t.font {
        "sans-serif" => Font::SansSerif,
        "serif" => Font::Serif,
        "monospace" => Font::Monospace,
        _ => return Err(Denial::InvalidFont),
    };
    if !t.size_pt.is_finite() || !(12.0..=36.0).contains(&t.size_pt) {
        return Err(Denial::InvalidSize);
    }
    if t.foreground.len() > MAX_TOKEN_BYTES || t.background.len() > MAX_TOKEN_BYTES {
        return Err(Denial::InvalidPalette);
    }
    let palette = match (t.foreground, t.background) {
        ("black", "white") => Palette::BlackOnWhite,
        ("white", "black") => Palette::WhiteOnBlack,
        _ => return Err(Denial::InvalidPalette),
    };
    Ok(Style {
        font,
        size_pt: t.size_pt,
        palette,
    })
}

fn check_text(text: &str, limit: usize) -> Result<(), Denial> {
    if text.len() > limit {
        return Err(Denial::TooLong);
    }
    if text.trim().is_empty() {
        return Err(Denial::InvalidText);
    }
    // Preserve LF and CRLF exactly, rejecting stray carriage returns.
    let mut after_cr = false;
    for c in text.chars() {
        if (after_cr && c != '\n') || (c.is_control() && !matches!(c, '\t' | '\n' | '\r')) {
            return Err(Denial::InvalidText);
        }
        after_cr = c == '\r';
    }
    if after_cr {
        return Err(Denial::InvalidText);
    }
    Ok(())
}

/// Supply live membership and the entire approved catalog entry for this member
/// from authority. The request selects a revision and cannot override its content.
pub fn plan_preview<'a>(
    member: Option<Member>,
    approved: Option<Template<'a>>,
    request: Compose<'a>,
) -> Result<Preview<'a>, Denial> {
    let member = member.ok_or(Denial::Unavailable)?;
    let approved = approved.ok_or(Denial::Unavailable)?;
    if member.user_id <= 0
        || member.mailbox_id <= 0
        || member != request.owner
        || approved.key != request.selected
    {
        return Err(Denial::Unavailable);
    }
    let template = verify(member.organization, approved)?;
    let draft = if request.draft.is_empty() {
        None
    } else {
        check_text(request.draft, MAX_BODY_BYTES)?;
        Some(Block::Draft(request.draft))
    };
    let quote = match request.action {
        Action::Insert => None,
        Action::Reply { quoted } => {
            check_text(quoted, MAX_BODY_BYTES)?;
            Some(Block::Quote(quoted))
        }
    };
    let blocks = [
        Some(Block::Body(template.body)),
        draft,
        template.signature.map(Block::Signature),
        quote,
    ];
    let mut plain_text = String::new();
    for block in blocks.iter().flatten() {
        let separator = if plain_text.is_empty() { "" } else { "\n" };
        plain_text
            .len()
            .checked_add(separator.len())
            .and_then(|n| n.checked_add(block.text().len()))
            .filter(|&n| n <= MAX_PLAIN_TEXT_BYTES)
            .ok_or(Denial::TooLong)?;
        plain_text.push_str(separator);
        plain_text.push_str(block.text());
    }
    Ok(Preview {
        key: template.key,
        style: template.style,
        blocks,
        plain_text,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ORG: Organization = Organization {
        tenant_id: 7,
        organization_id: 9,
    };
    const MEMBER: Member = Member {
        organization: ORG,
        user_id: 12,
        mailbox_id: 15,
    };
    const TEMPLATE: Template<'static> = Template {
        key: TemplateKey {
            organization: ORG,
            template_id: 22,
            revision: 3,
        },
        name: "Weekly update",
        body: "周报\r\n\r\n\tR&D < 10",
        signature: Some("-- \nTeam Δ"),
        font: "sans-serif",
        size_pt: 12.0,
        foreground: "black",
        background: "white",
    };
    const INSERT: Compose<'static> = Compose {
        owner: MEMBER,
        selected: TEMPLATE.key,
        draft: "",
        action: Action::Insert,
    };

    #[test]
    fn insert_previews_the_saved_style_and_signature() -> Result<(), Denial> {
        let saved = plan_save(Some(ORG), TEMPLATE)?;
        let preview = plan_preview(Some(MEMBER), Some(TEMPLATE), INSERT)?;
        assert_eq!(preview.key, saved.key);
        assert_eq!(preview.style, saved.style);
        assert_eq!(preview.style.font, Font::SansSerif);
        assert_eq!(preview.style.size_pt, 12.0);
        assert_eq!(preview.style.palette, Palette::BlackOnWhite);
        assert_eq!(preview.style.palette.contrast_ratio(), 21);
        assert!(preview.reading_order().eq([
            Block::Body("周报\r\n\r\n\tR&D < 10"),
            Block::Signature("-- \nTeam Δ"),
        ]));
        assert_eq!(preview.plain_text(), "周报\r\n\r\n\tR&D < 10\n-- \nTeam Δ");
        Ok(())
    }

    #[test]
    fn reply_keeps_exact_text_in_reading_order() -> Result<(), Denial> {
        let request = Compose {
            draft: "  Answer\n\nnext  ",
            action: Action::Reply {
                quoted: "> Original\n> -- \n> Sender\n",
            },
            ..INSERT
        };
        let preview = plan_preview(Some(MEMBER), Some(TEMPLATE), request)?;
        assert!(preview.reading_order().eq([
            Block::Body(TEMPLATE.body),
            Block::Draft("  Answer\n\nnext  "),
            Block::Signature("-- \nTeam Δ"),
            Block::Quote("> Original\n> -- \n> Sender\n"),
        ]));
        assert_eq!(
            preview.plain_text(),
            "周报\r\n\r\n\tR&D < 10\n  Answer\n\nnext  \n-- \nTeam Δ\n> Original\n> -- \n> Sender\n"
        );
        Ok(())
    }

    #[test]
    fn optional_signature_adds_no_phantom_line_or_resource() -> Result<(), Denial> {
        let template = Template {
            body: "<img src='https://example.invalid/bg'>",
            signature: None,
            font: "serif",
            size_pt: 36.0,
            foreground: "white",
            background: "black",
            ..TEMPLATE
        };
        let preview = plan_preview(Some(MEMBER), Some(template), INSERT)?;
        assert_eq!(preview.style.font, Font::Serif);
        assert_eq!(preview.style.palette, Palette::WhiteOnBlack);
        assert!(preview.reading_order().eq([Block::Body(template.body)]));
        assert_eq!(preview.plain_text(), template.body);
        Ok(())
    }

    #[test]
    fn missing_authority_or_wrong_owner_withholds_preview() {
        assert_eq!(plan_save(None, TEMPLATE).err(), Some(Denial::Unavailable));
        for member in [
            None,
            Some(Member {
                user_id: 13,
                ..MEMBER
            }),
            Some(Member {
                mailbox_id: 16,
                ..MEMBER
            }),
        ] {
            assert_eq!(
                plan_preview(member, Some(TEMPLATE), INSERT).err(),
                Some(Denial::Unavailable)
            );
        }
        assert_eq!(
            plan_preview(Some(MEMBER), None, INSERT).err(),
            Some(Denial::Unavailable)
        );
    }

    #[test]
    fn even_matching_selections_cannot_cross_scope_or_use_invalid_ids() {
        for key in [
            TemplateKey {
                organization: Organization {
                    tenant_id: 8,
                    ..ORG
                },
                ..TEMPLATE.key
            },
            TemplateKey {
                organization: Organization {
                    organization_id: 10,
                    ..ORG
                },
                ..TEMPLATE.key
            },
            TemplateKey {
                template_id: 0,
                ..TEMPLATE.key
            },
            TemplateKey {
                revision: -1,
                ..TEMPLATE.key
            },
        ] {
            let template = Template { key, ..TEMPLATE };
            let request = Compose {
                selected: key,
                ..INSERT
            };
            assert_eq!(
                plan_save(Some(ORG), template).err(),
                Some(Denial::Unavailable)
            );
            assert_eq!(
                plan_preview(Some(MEMBER), Some(template), request).err(),
                Some(Denial::Unavailable)
            );
        }
    }

    #[test]
    fn wrong_id_or_stale_revision_fails_before_content_diagnostics() {
        for selected in [
            TemplateKey {
                template_id: 23,
                ..TEMPLATE.key
            },
            TemplateKey {
                revision: 2,
                ..TEMPLATE.key
            },
        ] {
            let request = Compose {
                selected,
                draft: "\0",
                ..INSERT
            };
            assert_eq!(
                plan_preview(Some(MEMBER), Some(TEMPLATE), request).err(),
                Some(Denial::Unavailable)
            );
        }
    }

    fn rejected(template: Template<'_>, denial: Denial) {
        assert_eq!(plan_save(Some(ORG), template).err(), Some(denial));
        assert_eq!(
            plan_preview(Some(MEMBER), Some(template), INSERT).err(),
            Some(denial)
        );
    }

    #[test]
    fn only_local_tokens_and_contrasting_solid_colors_are_admitted() {
        for background in [
            "black",
            "transparent",
            "stationery",
            "url(//host/bg)",
            "https://example.invalid/bg",
            "data:image/png;base64,AA",
            "white;@import",
        ] {
            rejected(
                Template {
                    background,
                    ..TEMPLATE
                },
                Denial::InvalidPalette,
            );
        }
        for font in [
            "",
            "Serif",
            "serif;src:url(x)",
            "url(https://example.invalid/font)",
        ] {
            rejected(Template { font, ..TEMPLATE }, Denial::InvalidFont);
        }
        for size_pt in [f32::NAN, f32::INFINITY, f32::NEG_INFINITY, 11.99, 36.01] {
            rejected(
                Template {
                    size_pt,
                    ..TEMPLATE
                },
                Denial::InvalidSize,
            );
        }
    }

    #[test]
    fn invalid_or_oversized_fields_never_yield_partial_text() {
        let too_long = "字".repeat(21_846);
        let signature = "x".repeat(4_097);
        rejected(
            Template {
                name: "x\ny",
                ..TEMPLATE
            },
            Denial::InvalidName,
        );
        rejected(
            Template {
                body: &too_long,
                ..TEMPLATE
            },
            Denial::TooLong,
        );
        rejected(
            Template {
                signature: Some(&signature),
                ..TEMPLATE
            },
            Denial::TooLong,
        );
        for body in ["", " \n\t", "a\0b", "a\rb", "a\r"] {
            rejected(Template { body, ..TEMPLATE }, Denial::InvalidText);
        }
        for request in [
            Compose {
                draft: &too_long,
                ..INSERT
            },
            Compose {
                action: Action::Reply { quoted: &too_long },
                ..INSERT
            },
        ] {
            assert_eq!(
                plan_preview(Some(MEMBER), Some(TEMPLATE), request).err(),
                Some(Denial::TooLong)
            );
        }
    }

    #[test]
    fn combined_budget_counts_block_separators() -> Result<(), Denial> {
        let body = "x".repeat(MAX_BODY_BYTES);
        let template = Template {
            body: &body,
            signature: None,
            ..TEMPLATE
        };
        let draft = "y".repeat(65_535);
        let request = Compose {
            draft: &draft,
            ..INSERT
        };
        let preview = plan_preview(Some(MEMBER), Some(template), request)?;
        assert_eq!(preview.plain_text().len(), MAX_PLAIN_TEXT_BYTES);
        assert!(preview.plain_text().ends_with(&draft));
        let overflow = Compose {
            draft: &body,
            ..INSERT
        };
        assert_eq!(
            plan_preview(Some(MEMBER), Some(template), overflow).err(),
            Some(Denial::TooLong)
        );
        Ok(())
    }
}

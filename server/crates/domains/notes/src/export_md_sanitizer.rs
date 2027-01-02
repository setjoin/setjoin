//! Bounded export of Notes text blocks as CommonMark or an HTML body fragment.
//! Regenerate simple inline links and images. Other Markdown formatting stays
//! literal in HTML. Never pre-decode the result, enable linkification
//! extensions, or use the fragment in attributes.
//! HTTPS images can contact remote hosts when viewed. No URLs are fetched here.
#![forbid(unsafe_code)]

use crate::canonical::{
    NotesError, CONTENT_BYTES_MAX, CONTENT_DEPTH_MAX, CONTENT_NODES_MAX, LINK_MAX, SUBTREE_MAX,
};
use crate::canvas::{Access, Content, Layout, Link, Source};
use crate::recovery::Protection;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Format {
    Markdown,
    Html,
}

/// Trusted current lock state and pages in export order.
pub struct Section<'a> {
    pub protection: Protection,
    pub pages: &'a [Layout],
}

/// Bind both the verified actor and the access resolver to this export and
/// its audience. Keep quotations and private links in separate source blocks.
/// Never resolve mail, even when the actor could read it in Notes. Omitted
/// content contributes no placeholder. Only text and image descriptions are
/// supported. Both input and output have a 256 KiB aggregate byte limit.
/// Any error discards the entire result.
pub fn sanitize_export(
    actor: i64,
    sections: &[Section<'_>],
    access: &impl Access,
    format: Format,
) -> Result<String, NotesError> {
    if actor <= 0 {
        return Err(NotesError::NotFound);
    }
    if sections.len() > SUBTREE_MAX {
        return Err(NotesError::SubtreeLimit);
    }
    let mut pages_left = SUBTREE_MAX;
    let mut blocks_left = CONTENT_NODES_MAX;
    let mut output = Export::new(format);
    for section in sections {
        match section.protection {
            Protection::Open => {}
            Protection::UnlockedFor(id) if id == actor => {}
            _ => continue,
        }
        pages_left = pages_left
            .checked_sub(section.pages.len())
            .ok_or(NotesError::SubtreeLimit)?;
        for page in section.pages {
            if matches!(page.page, Source::EmailReference(_)) || !access.can_read_page(page.page) {
                continue;
            }
            blocks_left = blocks_left
                .checked_sub(page.blocks.len())
                .ok_or(NotesError::DocumentTooLarge)?;
            let mut blocks: Vec<&_> = Vec::new();
            blocks
                .try_reserve(page.blocks.len())
                .map_err(|_| NotesError::DocumentTooLarge)?;
            blocks.extend(page.blocks.iter());
            blocks.sort_unstable_by_key(|b| (b.bounds.y, b.bounds.x, b.id));
            for block in blocks {
                if matches!(block.source, Source::EmailReference(_))
                    || matches!(block.link, Some(Link::Page(Source::EmailReference(_))))
                {
                    continue;
                }
                match access.resolve(block.source) {
                    Some(Content::Text(body)) => output.block(body, true)?,
                    Some(Content::Image { alt_text, .. }) => output.block(alt_text, false)?,
                    Some(Content::Table(_) | Content::Printout(_)) => {
                        return Err(NotesError::InvalidDocument);
                    }
                    None => continue,
                }
            }
        }
    }
    Ok(output.body)
}

fn dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.rsplit_once('.').is_some_and(|(_, suffix)| {
            suffix.len() >= 2 && suffix.bytes().all(|b| b.is_ascii_alphabetic())
        })
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

fn ends_with_escape(prefix: &str) -> bool {
    prefix.bytes().rev().take_while(|&b| b == b'\\').count() % 2 == 1
}

fn split_unescaped(input: &str, delimiter: char) -> Option<(&str, &str)> {
    let mut escaped = false;
    input.split_once(|c| {
        let end = !escaped && c == delimiter;
        escaped = !escaped && c == '\\';
        end
    })
}

// Typed references are excluded before resolution. Also omit labels from
// explicit mail links pasted into otherwise ordinary text.
fn mail_target(raw: &str) -> bool {
    // Ignore CommonMark wrappers and titles only for privacy classification.
    // Angle-bracketed destinations can themselves contain spaces.
    let raw = raw.trim();
    let url = if let Some(inner) = raw.strip_prefix('<') {
        split_unescaped(inner, '>').map_or(inner, |(url, _)| url)
    } else {
        raw.split_whitespace().next().unwrap_or_default()
    };
    // CommonMark permits escaped punctuation in destinations. Interpret it
    // only for redaction, leaving link admission on the original spelling.
    let mut unescaped = String::new();
    let url = if url.contains('\\') {
        let mut chars = url.chars().peekable();
        while let Some(c) = chars.next() {
            unescaped.push(if c == '\\' {
                chars.next_if(char::is_ascii_punctuation).unwrap_or(c)
            } else {
                c
            });
        }
        unescaped.as_str()
    } else {
        url
    };
    url.split([':', '/', '?', '=', '#', '&']).any(|part| {
        part.eq_ignore_ascii_case("mail-refs")
            || part.eq_ignore_ascii_case("by-mail")
            || part.eq_ignore_ascii_case("EmailReference")
    }) || url
        .split_at_checked("setjoin://mail".len())
        .is_some_and(|(prefix, suffix)| {
            prefix.eq_ignore_ascii_case("setjoin://mail")
                && (suffix.is_empty() || suffix.starts_with(['/', '?', '#']))
        })
}

// Validate the original spelling. Stripping controls, unescaping entities or
// decoding percent escapes before checking could turn a rejected URL into a link.
// The accepted alphabet is also safe verbatim in a quoted HTML attribute.
fn safe_destination(url: &str, image: bool) -> bool {
    if url.len() > LINK_MAX || !url.is_ascii() {
        return false;
    }
    let Some((scheme, rest)) = url.split_once(':') else {
        return false;
    };
    if scheme.eq_ignore_ascii_case("https") {
        let Some(address) = rest.strip_prefix("//") else {
            return false;
        };
        let location = address.split_once(['?', '#']).map_or(address, |(s, _)| s);
        let (host, path) = location.split_once('/').unwrap_or((location, ""));
        return dns_name(host)
            && address
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-._~?=#".contains(&b))
            && !path.split('/').any(|part| matches!(part, "." | ".."));
    }
    if image || !scheme.eq_ignore_ascii_case("mailto") {
        return false;
    }
    let Some((local, domain)) = rest.split_once('@') else {
        return false;
    };
    !local.is_empty()
        && local.len() <= 64
        && !local.starts_with('.')
        && !local.ends_with('.')
        && !local.contains("..")
        && local
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".+_-".contains(&b))
        && dns_name(domain)
}

fn invisible(c: char) -> bool {
    c.is_control()
        || matches!(c,
        '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
        | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        | '\u{e0000}'..='\u{e007f}')
}

struct Export {
    format: Format,
    body: String,
    pending_prefix: &'static str,
    input_left: usize,
}

impl Export {
    fn new(format: Format) -> Self {
        Self {
            format,
            body: String::new(),
            pending_prefix: "",
            input_left: CONTENT_BYTES_MAX,
        }
    }

    fn emit(&mut self, part: &str) -> Result<(), NotesError> {
        if part.is_empty() {
            return Ok(());
        }
        let prefix = std::mem::take(&mut self.pending_prefix);
        let additional = prefix
            .len()
            .checked_add(part.len())
            .filter(|&n| n <= CONTENT_BYTES_MAX.saturating_sub(self.body.len()))
            .ok_or(NotesError::DocumentTooLarge)?;
        self.body
            .try_reserve(additional)
            .map_err(|_| NotesError::DocumentTooLarge)?;
        self.body.push_str(prefix);
        self.body.push_str(part);
        Ok(())
    }

    fn block(&mut self, raw: &str, markdown: bool) -> Result<(), NotesError> {
        self.input_left = self
            .input_left
            .checked_sub(raw.len())
            .ok_or(NotesError::DocumentTooLarge)?;
        // Charge the input even when all spans are private. Only the first
        // emitted span can spend output bytes on paragraph markup or spacing.
        self.pending_prefix = match self.format {
            Format::Html => "<p>",
            Format::Markdown if !self.body.is_empty() => "\n\n",
            Format::Markdown => "",
        };
        if markdown {
            self.inline(raw)?;
        } else {
            self.text(raw)?;
        }
        if self.format == Format::Html && self.pending_prefix.is_empty() {
            self.emit("</p>")?;
        }
        Ok(())
    }

    // Reserve literal brackets and image markers for link(). Quote backslashes
    // and entity openers so input cannot change how a generated link parses.
    fn text(&mut self, raw: &str) -> Result<(), NotesError> {
        let md = self.format == Format::Markdown;
        let mut chars = raw.chars().peekable();
        while let Some(c) = chars.next() {
            let mut buf = [0; 4];
            self.emit(match c {
                '&' => "&amp;",
                '<' => "&lt;",
                '>' => "&gt;",
                '"' => "&quot;",
                '\'' => "&#39;",
                '[' if md => "&#91;",
                ']' if md => "&#93;",
                '!' if md => "&#33;",
                '\\' if md => "&#92;",
                '\x60' if md => "&#96;",
                ':' if md => "&#58;",
                '@' if md => "&#64;",
                '\r' if chars.peek() == Some(&'\n') => continue,
                '\r' | '\n' | '\u{2028}' | '\u{2029}' => {
                    if md {
                        "\n"
                    } else {
                        "<br>"
                    }
                }
                '\t' => " ",
                c if invisible(c) => continue,
                _ => c.encode_utf8(&mut buf),
            })?;
        }
        Ok(())
    }

    fn link(
        &mut self,
        label: &str,
        url: &str,
        image: bool,
        escaped: bool,
    ) -> Result<(), NotesError> {
        if mail_target(url) {
            return Ok(());
        }
        if !safe_destination(url, image)
            || split_unescaped(label, '[').is_some()
            || label.contains(['\r', '\n', '\u{2028}', '\u{2029}'])
        {
            return self.text(label);
        }
        if escaped {
            self.text("[")?;
            self.text(label)?;
            self.text("](")?;
            self.text(url)?;
            return self.text(")");
        }
        match self.format {
            Format::Markdown => {
                self.emit(if image { "![" } else { "[" })?;
                self.text(label)?;
                self.emit("](")?;
                self.emit(url)?;
                self.emit(")")
            }
            Format::Html if image => {
                self.emit("<img referrerpolicy=\"no-referrer\" src=\"")?;
                self.emit(url)?;
                self.emit("\" alt=\"")?;
                self.text(label)?;
                self.emit("\">")
            }
            Format::Html => {
                self.emit("<a rel=\"noreferrer noopener\" href=\"")?;
                self.emit(url)?;
                self.emit("\">")?;
                self.text(label)?;
                self.emit("</a>")
            }
        }
    }

    // Consume each span once. Only regenerate a complete [label](destination)
    // or ![alt](destination). All other brackets are inert, including references.
    fn inline(&mut self, mut input: &str) -> Result<(), NotesError> {
        while let Some(start) = input.find(['[', '<']) {
            let (prefix, token) = input
                .split_at_checked(start)
                .ok_or(NotesError::InvalidDocument)?;
            let Some(after) = token.strip_prefix('[') else {
                self.text(prefix)?;
                let (literal, rest) = html_literal(token)?;
                self.text(literal)?;
                input = rest;
                continue;
            };
            let escaped = ends_with_escape(prefix);
            let end = label_end(after, escaped)?;
            let (label, rest) = after
                .split_at_checked(end)
                .ok_or(NotesError::InvalidDocument)?;
            let Some(target) = rest.strip_prefix("](") else {
                if rest.starts_with("]:") {
                    // A reference definition can continue on another line.
                    // Do not export a private target as ordinary prose.
                    return Err(NotesError::InvalidDocument);
                }
                self.text(prefix)?;
                self.text("[")?;
                self.text(label)?;
                input = rest;
                continue;
            };
            let (url, remaining) = destination(target)?;
            let image = prefix.strip_suffix('!').filter(|s| !ends_with_escape(s));
            self.text(image.unwrap_or(prefix))?;
            self.link(label, url, image.is_some(), escaped)?;
            input = remaining;
        }
        self.text(input)
    }
}

// A bracketed phrase can be part of a private label. Do not emit a prefix
// before finding its destination. Nested links are outside the simple subset.
fn label_end(input: &str, escaped_opener: bool) -> Result<usize, NotesError> {
    let mut depth = 0usize;
    let mut chars = input.char_indices();
    while let Some((index, c)) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '[' if escaped_opener => return Ok(index),
            '[' => {
                depth = depth
                    .checked_add(1)
                    .filter(|n| *n <= CONTENT_DEPTH_MAX)
                    .ok_or(NotesError::DocumentTooLarge)?;
            }
            ']' if depth == 0 => return Ok(index),
            ']' if chars.as_str().starts_with(['(', ':']) => {
                return Err(NotesError::InvalidDocument);
            }
            ']' => depth -= 1,
            _ => {}
        }
    }
    Ok(input.len())
}

// Keep Markdown inside markup inert, including images in comments or quoted
// attributes. A comparison such as "x < y" must not swallow the next link.
fn html_literal(input: &str) -> Result<(&str, &str), NotesError> {
    let after = input.strip_prefix('<').ok_or(NotesError::InvalidDocument)?;
    let rest = if let Some(comment) = after.strip_prefix("!--") {
        comment.split_once("-->").map_or("", |(_, rest)| rest)
    } else if !after.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
    {
        return Ok(("<", after));
    } else {
        let mut chars = after.chars();
        let mut quote = None;
        for c in chars.by_ref() {
            match quote {
                Some(q) if c == q => quote = None,
                None if matches!(c, '"' | '\'') => quote = Some(c),
                None if c == '>' => break,
                _ => {}
            }
        }
        chars.as_str()
    };
    let end = input
        .len()
        .checked_sub(rest.len())
        .ok_or(NotesError::InvalidDocument)?;
    input
        .split_at_checked(end)
        .ok_or(NotesError::InvalidDocument)
}

// Consume even rejected destinations in full, including nested parentheses.
// Never resume parsing in the middle of a malformed target.
fn destination(input: &str) -> Result<(&str, &str), NotesError> {
    let rest = match input.trim_start().strip_prefix('<') {
        Some(inner) => {
            let (_, tail) = split_unescaped(inner, '>').ok_or(NotesError::InvalidDocument)?;
            tail
        }
        None => input,
    };
    let mut depth = 0usize;
    let mut chars = rest.chars();
    let mut after_space = false;
    while let Some(c) = chars.next() {
        match c {
            '\\' if chars
                .as_str()
                .starts_with(|c: char| c.is_ascii_punctuation()) =>
            {
                chars.next();
            }
            '"' | '\'' if after_space && depth == 0 => {
                let (_, tail) =
                    split_unescaped(chars.as_str(), c).ok_or(NotesError::InvalidDocument)?;
                chars = tail.chars();
            }
            '(' => {
                depth = depth
                    .checked_add(1)
                    .filter(|n| *n <= CONTENT_DEPTH_MAX)
                    .ok_or(NotesError::DocumentTooLarge)?;
            }
            ')' if depth == 0 => {
                let tail = chars.as_str();
                let url = input
                    .len()
                    .checked_sub(tail.len() + 1)
                    .and_then(|end| input.get(..end))
                    .ok_or(NotesError::InvalidDocument)?;
                return Ok((url, tail));
            }
            ')' => depth = depth.checked_sub(1).ok_or(NotesError::InvalidDocument)?,
            _ => {}
        }
        after_space = c.is_whitespace();
    }
    Err(NotesError::InvalidDocument)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::canvas::{Block, Rect, Viewport};
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    fn render(raw: &str, format: Format) -> Result<String, NotesError> {
        let mut output = Export::new(format);
        output.block(raw, true)?;
        Ok(output.body)
    }

    #[test]
    fn html_and_encoded_controls_stay_literal() {
        let raw = "<script>1 & 2</script><!--x-->&#x202e;<img onerror='x'>";
        assert_eq!(
            render(raw, Format::Html).unwrap(),
            "<p>&lt;script&gt;1 &amp; 2&lt;/script&gt;&lt;!--x--&gt;&amp;#x202e;&lt;img onerror=&#39;x&#39;&gt;</p>"
        );
        let md = render(raw, Format::Markdown).unwrap();
        assert!(md.contains("&lt;script&gt;"));
        assert!(md.contains("&amp;#x202e;"));
        assert!(!md.contains(['<', '>']));
    }

    #[test]
    fn controls_are_removed_from_text_but_never_repair_destinations() {
        let raw = "中\u{061c}\u{200b}\u{200c}\u{200d}\u{200e}\u{200f}\u{202e}\u{2060}\u{2066}\u{2069}\u{feff}\0文\r\n[a\u{202d}b](ht\u{200b}tps://example.org)";
        assert_eq!(render(raw, Format::Markdown).unwrap(), "中文\nab");
        assert_eq!(render(raw, Format::Html).unwrap(), "<p>中文<br>ab</p>");
    }

    #[test]
    fn rebuilds_only_simple_links_and_https_images() {
        let raw = "[a&b](HtTpS://example.org/docs?a=1#top) [write](mailto:a+b@example.org) ![a\"b](https://img.example.org/i.png)";
        assert_eq!(
            render(raw, Format::Markdown).unwrap(),
            "[a&amp;b](HtTpS://example.org/docs?a=1#top) [write](mailto:a+b@example.org) ![a&quot;b](https://img.example.org/i.png)"
        );
        assert_eq!(
            render(raw, Format::Html).unwrap(),
            concat!(
                "<p><a rel=\"noreferrer noopener\" href=\"HtTpS://example.org/docs?a=1#top\">a&amp;b</a> ",
                "<a rel=\"noreferrer noopener\" href=\"mailto:a+b@example.org\">write</a> ",
                "<img referrerpolicy=\"no-referrer\" src=\"https://img.example.org/i.png\" alt=\"a&quot;b\"></p>"
            )
        );
        assert_eq!(
            render("![x](mailto:a@example.org)", Format::Markdown).unwrap(),
            "x"
        );
        let query = "[x](https://example.org?next=/../#section)";
        assert_eq!(render(query, Format::Markdown).unwrap(), query);
    }

    #[test]
    fn escaped_link_opener_cannot_create_a_link() -> Result<(), NotesError> {
        let raw = r"\[note](https://example.org/note)";
        assert_eq!(
            render(raw, Format::Markdown)?,
            "&#92;&#91;note&#93;(https&#58;//example.org/note)"
        );
        assert_eq!(render(raw, Format::Html)?, format!("<p>{raw}</p>"));
        let private = r"\[subject](EmailReference:id)";
        assert_eq!(render(private, Format::Markdown)?, "&#92;");
        assert_eq!(render(private, Format::Html)?, r"<p>\</p>");
        Ok(())
    }

    #[test]
    fn escaped_image_marker_keeps_an_ordinary_link() -> Result<(), NotesError> {
        let raw = r"\![note](https://example.org/note)";
        assert_eq!(
            render(raw, Format::Markdown)?,
            "&#92;&#33;[note](https://example.org/note)"
        );
        assert_eq!(
            render(raw, Format::Html)?,
            r#"<p>\!<a rel="noreferrer noopener" href="https://example.org/note">note</a></p>"#
        );
        let paired = r"\\![note](https://example.org/note)";
        assert!(render(paired, Format::Markdown)?.contains("![note]("));
        assert!(render(paired, Format::Html)?.contains("<img "));
        Ok(())
    }

    #[test]
    fn rejected_targets_leave_only_the_escaped_label() {
        for target in [
            "JaVaScRiPt:alert(1)",
            "java\nscript:x",
            "javascript&#58;x",
            "javascript%3Ax",
            "data:image/svg+xml,x",
            "file:///x",
            "//example.org",
            "http://example.org",
            "https:example.org",
            "https://",
            "https://a@example.org",
            "https://example.org\\x",
            "https://example.org/\"x",
            "https://example.org/&quot;",
            "https://example.org/\u{2066}",
            "https://example.org/docs/..?a=1",
            "https://example.org/docs/..#top",
            "https://example.org/..#x",
            "https://example.org/docs/.?q=1",
            "https://example.org/docs?bad=%",
            r#"<https://example.org/docs> "title""#,
            "setjoin://mailbox",
            "mailto:bad",
            "mailto:a@example.org?bcc=b@example.org",
            "mailto:a@example.org%0A",
        ] {
            let raw = format!("[<a>]({target}) ![b]({target})");
            assert_eq!(
                render(&raw, Format::Markdown).unwrap(),
                "&lt;a&gt; b",
                "{target:?}"
            );
            assert_eq!(render(&raw, Format::Html).unwrap(), "<p>&lt;a&gt; b</p>");
        }
    }

    #[test]
    fn private_link_labels_and_reference_definitions_do_not_escape() {
        let raw = "a[subject](EmailReference:private)![name](setjoin://mail/private)[id](https://example.org/api/notes/page/mail-refs/private)b";
        assert_eq!(render(raw, Format::Markdown).unwrap(), "ab");
        assert_eq!(render(raw, Format::Html).unwrap(), "<p>ab</p>");
        assert_eq!(
            render("x < y [subject](EmailReference:id)", Format::Markdown).unwrap(),
            "x &lt; y "
        );
        for format in [Format::Markdown, Format::Html] {
            assert_eq!(
                render("[ref][id]\n[id]:\n  EmailReference:private", format),
                Err(NotesError::InvalidDocument)
            );
        }
    }

    #[test]
    fn omitted_inline_mail_leaves_no_paragraph_or_separator() {
        let hidden = "[subject](EmailReference:id)![name](setjoin://mail/id)";
        for (format, expected) in [
            (Format::Markdown, "first\n\nlast"),
            (Format::Html, "<p>first</p><p>last</p>"),
        ] {
            let mut output = Export::new(format);
            for raw in [hidden, "first", hidden, hidden, "last", hidden] {
                output.block(raw, true).unwrap();
            }
            assert_eq!(output.body, expected);
            assert_eq!(output.input_left, CONTENT_BYTES_MAX - 4 * hidden.len() - 9);
        }
    }

    #[test]
    fn omitted_block_fits_even_when_output_budget_is_exhausted() {
        for (format, markup) in [(Format::Markdown, 0), (Format::Html, 7)] {
            let mut output = Export::new(format);
            let budget = CONTENT_BYTES_MAX - markup;
            let text = format!("{}{}", "&".repeat(budget / 5), "x".repeat(budget % 5));
            output.block(&text, true).unwrap();
            assert_eq!(output.body.len(), CONTENT_BYTES_MAX);
            output.block("[private](setjoin://mail/id)", true).unwrap();
            assert_eq!(output.body.len(), CONTENT_BYTES_MAX);
        }
    }

    #[test]
    fn private_destinations_with_wrappers_titles_or_suffixes_omit_labels() {
        for target in [
            "<EmailReference:id>",
            "<setjoin://mail/id>",
            "setjoin://mail",
            "setjoin://mail?id=1",
            "setjoin://mail#1",
            r#"https://example.org/api/notes/page/mail-refs "title""#,
            "  <https://example.org/api/notes/by-mail>\t'title'  ",
            "<https://example.org/a b/mail-refs>",
            "https://example.org/api/notes/page/mail-refs (title)",
            r"setjoin://mail/a\)private",
            " <setjoin://mail/a)private>",
            r"<https://example.org/a\>b)/mail-refs/42>",
            r#"EmailReference:id "a\")private""#,
            "setjoin://mail/id 'a)private'",
            r#"setjoin://mail/id\ "a)private""#,
            concat!(r"EmailReference:id\\\", "\t'a)private'"),
        ] {
            let raw = format!("a[subject]({target})![name]({target})b");
            assert_eq!(render(&raw, Format::Markdown).unwrap(), "ab", "{target:?}");
            assert_eq!(
                render(&raw, Format::Html).unwrap(),
                "<p>ab</p>",
                "{target:?}"
            );
        }
    }

    #[test]
    fn escaped_destination_punctuation_only_affects_mail_redaction() -> Result<(), NotesError> {
        for target in [
            r"EmailReference\:id",
            r"setjoin\:\/\/mail/id",
            r"https://example.org/api/notes/page/mail\-refs/42",
            r#"<https://example.org/api/notes/by\-mail> "title""#,
        ] {
            let raw = format!("a[subject]({target})![name]({target})b");
            assert_eq!(render(&raw, Format::Markdown)?, "ab");
            assert_eq!(render(&raw, Format::Html)?, "<p>ab</p>");
        }
        let public = r"[note](https\://example.org/note)";
        assert_eq!(render(public, Format::Markdown)?, "note");
        assert_eq!(render(public, Format::Html)?, "<p>note</p>");
        Ok(())
    }

    #[test]
    fn bracketed_mail_labels_are_redacted_as_a_unit() -> Result<(), NotesError> {
        let raw = "a[Review [Q1]](setjoin://mail/id)![File [v2] copy](EmailReference:id)b";
        assert_eq!(render(raw, Format::Markdown)?, "ab");
        assert_eq!(render(raw, Format::Html)?, "<p>ab</p>");
        let image = "![File [v2]](https://example.org/image)";
        assert_eq!(render(image, Format::Html)?, "<p>File [v2]</p>");
        for format in [Format::Markdown, Format::Html] {
            for malformed in [
                "[outer [subject](EmailReference:id)](https://example.org)",
                "[subject](<setjoin://mail/id)",
                "[subject](setjoin://mail/id 'unfinished)",
                r#"[subject](setjoin://mail/id\ "unfinished)"#,
            ] {
                assert_eq!(render(malformed, format), Err(NotesError::InvalidDocument));
            }
        }
        Ok(())
    }

    #[test]
    fn escaped_brackets_do_not_hide_reference_definitions() {
        for raw in [
            r"[a\]b]: EmailReference:private",
            r"[a\\\]b]: EmailReference:private",
            r"[a\\]: EmailReference:private",
        ] {
            for format in [Format::Markdown, Format::Html] {
                assert_eq!(render(raw, format), Err(NotesError::InvalidDocument));
            }
        }
    }

    #[test]
    fn markup_cannot_activate_embedded_markdown_images() {
        let raw = "<!-- ![a](https://example.org) --><i title='> ![b](https://example.org)'>[ok](https://example.org)";
        let md = render(raw, Format::Markdown).unwrap();
        assert!(!md.contains("!["));
        assert!(md.ends_with("[ok](https://example.org)"));
        let html = render(raw, Format::Html).unwrap();
        assert!(!html.contains("<img"));
        assert!(html.contains(">ok</a>"));
    }

    #[test]
    fn brackets_and_backslashes_cannot_introduce_extra_destinations() {
        let raw = "\\[a[b](javascript:x)](data:x) [ref][id]\n<javascript:y> !\u{200b}[x](mailto:a@example.org)";
        let md = render(raw, Format::Markdown).unwrap();
        assert_eq!(md.matches('[').count(), 1);
        assert_eq!(md.matches(']').count(), 1);
        assert!(!md.contains("!["));
        assert!(!md.contains("javascript:"));
        assert!(md.ends_with("[x](mailto:a@example.org)"));
        assert_eq!(
            render("[x](unfinished", Format::Markdown),
            Err(NotesError::InvalidDocument)
        );
        let deep = format!("[x]({}", "(".repeat(CONTENT_DEPTH_MAX + 1));
        assert_eq!(
            render(&deep, Format::Markdown),
            Err(NotesError::DocumentTooLarge)
        );
    }

    const PAGE: Source = Source::SharedCopy([1; 16]);
    const FIRST: Source = Source::SharedCopy([2; 16]);
    const SECOND: Source = Source::SharedCopy([3; 16]);
    const MAIL: Source = Source::EmailReference([1; 16]);
    const HIDDEN: Source = Source::PrivateOriginal([1; 16]);

    struct Grants(Content, Content);

    impl Access for Grants {
        fn can_read_page(&self, page: Source) -> bool {
            assert_ne!(page, MAIL);
            page == PAGE
        }

        fn resolve(&self, source: Source) -> Option<&Content> {
            match source {
                FIRST => Some(&self.0),
                SECOND => Some(&self.1),
                HIDDEN => None,
                _ => panic!("must never resolve private content"),
            }
        }
    }

    fn block(id: u64, source: Source) -> Block {
        Block {
            id,
            source,
            link: None,
            layer: 0,
            bounds: Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
        }
    }

    fn layout(page: Source, blocks: Vec<Block>) -> Layout {
        Layout {
            page,
            blocks,
            viewport: Viewport::default(),
        }
    }

    #[test]
    fn lock_grants_and_mail_are_checked_before_lookup() {
        let access = Grants(
            Content::Text("first".into()),
            Content::Image {
                alt_text: "second".into(),
                recognized_text: Some("private".into()),
            },
        );
        let hidden = [layout(PAGE, vec![block(1, PAGE)])];
        let pages = [
            layout(MAIL, vec![block(1, PAGE)]),
            layout(HIDDEN, vec![block(1, PAGE)]),
            layout(
                PAGE,
                vec![
                    block(2, SECOND),
                    block(1, FIRST),
                    block(3, MAIL),
                    block(4, HIDDEN),
                    Block {
                        link: Some(Link::Page(MAIL)),
                        ..block(5, PAGE)
                    },
                ],
            ),
        ];
        let sections = [
            Section {
                protection: Protection::Locked,
                pages: &hidden,
            },
            Section {
                protection: Protection::UnlockedFor(2),
                pages: &hidden,
            },
            Section {
                protection: Protection::UnlockedFor(1),
                pages: &pages,
            },
        ];
        assert_eq!(
            sanitize_export(1, &sections, &access, Format::Markdown).unwrap(),
            "first\n\nsecond"
        );
        assert_eq!(
            sanitize_export(3, &sections, &access, Format::Html).unwrap(),
            ""
        );
        assert_eq!(
            sanitize_export(0, &sections, &access, Format::Html),
            Err(NotesError::NotFound)
        );
    }

    #[test]
    fn input_output_and_structure_limits_are_aggregate_and_atomic() {
        let limit = Err(NotesError::DocumentTooLarge);
        let exact = "é".repeat(CONTENT_BYTES_MAX / 2);
        assert_eq!(render(&exact, Format::Markdown).unwrap(), exact);
        assert_eq!(render(&exact, Format::Html), limit);
        let expanded = format!("{}&", "x".repeat(CONTENT_BYTES_MAX - 5));
        assert_eq!(
            render(&expanded, Format::Markdown).unwrap().len(),
            CONTENT_BYTES_MAX
        );
        assert_eq!(render(&format!("{expanded}x"), Format::Markdown), limit);
        let export = |first: String, blocks| {
            let pages = [layout(PAGE, blocks)];
            let access = Grants(Content::Text(first), Content::Text("x".into()));
            let section = Section {
                protection: Protection::Open,
                pages: &pages,
            };
            sanitize_export(1, &[section], &access, Format::Markdown)
        };
        let blocks = vec![block(1, FIRST), block(2, SECOND)];
        assert_eq!(
            export("\0".repeat(CONTENT_BYTES_MAX), blocks.clone()),
            limit
        );
        assert_eq!(export("x".repeat(CONTENT_BYTES_MAX - 2), blocks), limit);
        assert_eq!(
            export(String::new(), vec![block(1, FIRST); CONTENT_NODES_MAX + 1]),
            limit
        );
        let prefix = "https://example.org/";
        let url = format!("{prefix}{}", "a".repeat(LINK_MAX - prefix.len()));
        assert!(safe_destination(&url, false));
        assert!(!safe_destination(&format!("{url}x"), false));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_00e0_0131),
            ..ProptestConfig::default()
        })]

        #[test]
        fn only_generated_markdown_can_open_a_link(parts in prop::collection::vec(
            prop_oneof![
                any::<String>(), Just("[".to_owned()), Just("](".to_owned()),
                Just("![x](https://example.org)".to_owned()), Just(")".to_owned()),
                Just("<img>".to_owned()), Just("[x](javascript:alert(1))".to_owned()),
            ], 0..32
        )) {
            if let Ok(md) = render(&parts.concat(), Format::Markdown) {
                prop_assert!(md.len() <= CONTENT_BYTES_MAX);
                prop_assert!(!md.contains(['<', '>', '\\']));
                prop_assert!(!md.chars().any(|c| c != '\n' && invisible(c)));
                for link in md.split('[').skip(1) {
                    let (_, tail) = link.split_once("](").unwrap();
                    let (url, _) = tail.split_once(')').unwrap();
                    prop_assert!(safe_destination(url, false));
                }
            }
        }
    }
}

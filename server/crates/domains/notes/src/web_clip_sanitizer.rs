//! Admission for selected HTML fragments. Rebuild a small, balanced subset
//! from scratch. Never pass through a raw tag, CSS, or a resource URL.
//! Source and link URLs are for display/navigation only. DNS, redirects and
//! network access are outside this boundary. Never use admission as permission
//! to fetch a URL, including for previews.
#![forbid(unsafe_code)]

use crate::canonical::{
    NotesError, CONTENT_BYTES_MAX, CONTENT_DEPTH_MAX, CONTENT_NODES_MAX, LINK_MAX,
};
use std::collections::BTreeMap;
use std::num::NonZeroU64;

#[derive(Clone, Copy, Default)]
pub enum ImagePolicy<'a> {
    #[default]
    Block,
    /// Trusted, viewer-authorized proxy cache entries keyed by exact URL.
    /// Only inert numeric references leave this module. Recheck access before
    /// resolving one, and never fall back to the original URL on a miss.
    Proxy(&'a BTreeMap<&'a str, NonZeroU64>),
}

#[derive(Debug, Eq, PartialEq)]
pub struct SanitizedClip<'a> {
    pub source_url: &'a str,
    /// HTML body fragment only. Do not unescape or interpolate into attributes.
    pub html: String,
}

// Follow quick capture's ASCII DNS and simple path subset. No IP literals
// (including numeric aliases), credentials, ports, escapes, entities or query
// strings. The same grammar makes a quoted href safe without further decoding.
fn admissible_url(url: &str) -> bool {
    if url.len() > LINK_MAX || !url.is_ascii() {
        return false;
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return false;
    };
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let Some((_, suffix)) = host.rsplit_once('.') else {
        return false;
    };
    (scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        && host.len() <= 253
        && suffix.len() >= 2
        && suffix.bytes().all(|b| b.is_ascii_alphabetic())
        && !matches!(
            suffix.to_ascii_lowercase().as_str(),
            "localhost"
                | "local"
                | "localdomain"
                | "internal"
                | "intranet"
                | "lan"
                | "home"
                | "corp"
                | "arpa"
                | "onion"
                | "invalid"
        )
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        && path
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/-._~".contains(&b))
        && !path.split('/').any(|part| matches!(part, "." | ".."))
}

fn space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\r')
}

fn take_until<'a>(input: &mut &'a str, stop: impl Fn(char) -> bool) -> Result<&'a str, NotesError> {
    let end = input.find(stop).unwrap_or(input.len());
    let (token, rest) = input
        .split_at_checked(end)
        .ok_or(NotesError::InvalidDocument)?;
    *input = rest;
    Ok(token)
}

fn attribute_value<'a>(input: &mut &'a str) -> Result<&'a str, NotesError> {
    if let Some(quote @ ('"' | '\'')) = input.chars().next() {
        let (value, rest) = input
            .strip_prefix(quote)
            .and_then(|tail| tail.split_once(quote))
            .ok_or(NotesError::InvalidDocument)?;
        if value.contains('<') {
            return Err(NotesError::InvalidDocument);
        }
        *input = rest;
        return Ok(value);
    }
    let value = take_until(input, |c| space(c) || c == '>')?;
    if value.is_empty() || value.contains(['"', '\'', '<', '=', '\x60']) {
        return Err(NotesError::InvalidDocument);
    }
    Ok(value)
}

// Consume all attributes but retain only a single href on a or src on img.
// A quoted '>' cannot end the tag. Unknown attributes never reach the output.
fn attributes<'a>(input: &mut &'a str, tag: &str) -> Result<Option<&'a str>, NotesError> {
    let mut url = None;
    loop {
        let tail = input.trim_start_matches(space);
        if let Some(rest) = tail.strip_prefix('>') {
            *input = rest;
            return Ok(url);
        }
        if let Some(rest) = tail.strip_prefix("/>") {
            if !matches!(tag, "img" | "br" | "hr") {
                return Err(NotesError::InvalidDocument);
            }
            *input = rest;
            return Ok(url);
        }
        if tail.len() == input.len() {
            return Err(NotesError::InvalidDocument);
        }
        *input = tail;
        let name = take_until(input, |c| {
            !c.is_ascii_alphanumeric() && !matches!(c, '-' | '_' | ':')
        })?;
        if name.is_empty() {
            return Err(NotesError::InvalidDocument);
        }
        let value = if let Some(rest) = input.trim_start_matches(space).strip_prefix('=') {
            *input = rest.trim_start_matches(space);
            attribute_value(input)?
        } else {
            ""
        };
        let relevant = (tag == "a" && name.eq_ignore_ascii_case("href"))
            || (tag == "img" && name.eq_ignore_ascii_case("src"));
        if relevant && url.replace(value).is_some() {
            return Err(NotesError::InvalidDocument);
        }
    }
}

#[derive(Default)]
struct Fragment {
    html: String,
    open: Vec<String>,
    nodes: usize,
}

impl Fragment {
    // Charge every text run and opening tag, even images that will disappear.
    fn node(&mut self) -> Result<(), NotesError> {
        if self.open.len() >= CONTENT_DEPTH_MAX {
            return Err(NotesError::DocumentTooLarge);
        }
        self.nodes = self
            .nodes
            .checked_add(1)
            .filter(|count| *count <= CONTENT_NODES_MAX)
            .ok_or(NotesError::DocumentTooLarge)?;
        Ok(())
    }

    fn emit(&mut self, part: &str) -> Result<(), NotesError> {
        if self
            .html
            .len()
            .checked_add(part.len())
            .is_none_or(|n| n > CONTENT_BYTES_MAX)
        {
            return Err(NotesError::DocumentTooLarge);
        }
        self.html.push_str(part);
        Ok(())
    }

    fn text(&mut self, text: &str) -> Result<(), NotesError> {
        self.node()?;
        // '<' always starts a parsed tag. Keep only known text entities and
        // quote every other ampersand, including encoded control characters.
        let mut parts = text.split('&');
        if let Some(first) = parts.next() {
            self.emit(first)?;
        }
        for part in parts {
            let known = ["amp;", "lt;", "gt;", "quot;", "apos;", "#39;", "nbsp;"]
                .iter()
                .any(|entity| part.starts_with(entity));
            self.emit(if known { "&" } else { "&amp;" })?;
            self.emit(part)?;
        }
        Ok(())
    }

    fn tag(&mut self, input: &mut &str, images: ImagePolicy<'_>) -> Result<(), NotesError> {
        let closing = input.starts_with('/');
        if let Some(rest) = input.strip_prefix('/') {
            *input = rest;
        }
        let name = take_until(input, |c| !c.is_ascii_alphanumeric())?;
        if name.is_empty() || name.len() > 10 {
            return Err(NotesError::InvalidDocument);
        }
        let tag = name.to_ascii_lowercase();
        if closing {
            *input = input
                .trim_start_matches(space)
                .strip_prefix('>')
                .ok_or(NotesError::InvalidDocument)?;
            if self.open.pop().as_ref() != Some(&tag) {
                return Err(NotesError::InvalidDocument);
            }
            return self.emit(&format!("</{tag}>"));
        }

        self.node()?;
        // Exclude raw-text, foreign content and any element that could cause
        // an implicit close and reconstruct formatting outside this stack.
        let parent = self.open.last().map(String::as_str);
        let allowed = match tag.as_str() {
            "span" | "b" | "i" | "em" | "strong" | "u" | "s" | "code" | "br" | "img" => true,
            "a" => !self.open.iter().any(|t| t == "a"),
            "li" => matches!(parent, Some("ul" | "ol")),
            "p" | "div" | "blockquote" | "pre" | "ul" | "ol" | "hr" | "h1" | "h2" | "h3" | "h4"
            | "h5" | "h6" => {
                matches!(parent, None | Some("div" | "blockquote" | "li"))
            }
            _ => false,
        };
        if !allowed || (matches!(parent, Some("ul" | "ol")) && tag != "li") {
            return Err(NotesError::InvalidDocument);
        }
        let url = attributes(input, &tag)?.filter(|url| admissible_url(url));
        if tag == "img" {
            if let (ImagePolicy::Proxy(cache), Some(src)) = (images, url) {
                if let Some(id) = cache.get(src) {
                    self.emit(&format!(r#"<span data-clip-image="{id}"></span>"#))?;
                }
            }
            return Ok(());
        }
        self.emit("<")?;
        self.emit(&tag)?;
        if let Some(href) = url {
            self.emit(" href=\"")?;
            self.emit(href)?;
            self.emit("\" rel=\"noreferrer noopener\"")?;
        }
        self.emit(">")?;
        if !matches!(tag.as_str(), "br" | "hr") {
            self.open.push(tag);
        }
        Ok(())
    }
}

/// Reject the whole clip on malformed or unsupported markup or a budget
/// violation. Invalid anchor destinations lose their href but keep the label.
/// Depth includes leaves. Both input and regenerated HTML must fit the Notes
/// document byte budget, with a separate LINK_MAX bound on the source.
pub fn sanitize_web_clip<'a>(
    source_url: &'a str,
    html: &str,
    images: ImagePolicy<'_>,
) -> Result<SanitizedClip<'a>, NotesError> {
    if !admissible_url(source_url) {
        return Err(NotesError::InvalidLink);
    }
    if html.len() > CONTENT_BYTES_MAX {
        return Err(NotesError::DocumentTooLarge);
    }
    if html.chars().any(|c| {
        (c.is_control() && !space(c))
            || matches!(c, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }) {
        return Err(NotesError::InvalidDocument);
    }

    let mut fragment = Fragment::default();
    let mut input = html;
    while !input.is_empty() {
        if let Some(rest) = input.strip_prefix('<') {
            input = rest;
            fragment.tag(&mut input, images)?;
        } else {
            fragment.text(take_until(&mut input, |c| c == '<')?)?;
        }
    }
    if !fragment.open.is_empty() || fragment.html.trim().is_empty() {
        return Err(NotesError::InvalidDocument);
    }
    Ok(SanitizedClip {
        source_url,
        html: fragment.html,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;

    const SOURCE: &str = "https://example.org/articles/notes";

    fn clean(html: &str) -> Result<String, NotesError> {
        sanitize_web_clip(SOURCE, html, ImagePolicy::default()).map(|clip| clip.html)
    }

    #[test]
    fn rebuilds_only_permitted_markup_and_quoted_links() {
        let raw = r#"<DIV class="page"><p onclick='x > y' style="background:url(https://example.org/p)">
中文 &amp; café & tea<br/><A HREF = 'https://example.org/a-b_2' ping="//example.org" target="_blank" oNfocus=x><b>read</b></A></p></DIV>"#;
        let expected = r#"<div><p>
中文 &amp; café &amp; tea<br><a href="https://example.org/a-b_2" rel="noreferrer noopener"><b>read</b></a></p></div>"#;
        let clip = sanitize_web_clip(SOURCE, raw, ImagePolicy::Block).unwrap();
        assert_eq!(clip.source_url, SOURCE);
        assert_eq!(clip.html, expected);
        assert_eq!(clean(expected).unwrap(), expected);
        assert_eq!(
            clean("<ul><li><em>x</em></li></ul>&lt;x&gt;&#0;").unwrap(),
            "<ul><li><em>x</em></li></ul>&lt;x&gt;&amp;#0;"
        );
    }

    #[test]
    fn unsupported_elements_and_ambiguous_fragments_reject_the_whole_clip() {
        for tail in [
            "<ScRiPt>run()</script>",
            "<iframe></iframe>",
            "<object></object>",
            "<embed>",
            "<style>p{background:url(x)}</style>",
            "<link>",
            "<base>",
            "<meta>",
            "<svg></svg>",
            "<math></math>",
            "<form></form>",
            "<template></template>",
            "<!--comment-->",
            "<p",
            "</p>",
            "<p/>",
            "<p><strong></p></strong>",
            "<a><a></a></a>",
            "<p><div></div></p>",
            "<p style='missing></p>",
            "<p id='x'onload='y'></p>",
            "<a href=x HREF=y>label</a>",
            "<img src=x src=y>",
            "<br/ >",
            "<p>\0</p>",
            "\u{202e}text",
        ] {
            assert_eq!(
                clean(&format!("accepted prefix{tail}")),
                Err(NotesError::InvalidDocument),
                "{tail:?}"
            );
        }
        assert_eq!(clean(" \n\t"), Err(NotesError::InvalidDocument));
    }

    #[test]
    fn invalid_sources_fail_and_bad_links_keep_only_the_label() {
        for url in [
            "JaVaScRiPt:run()",
            "vbscript:x",
            "data:text/html,x",
            "file:///x",
            "java\tscript:x",
            "java&#x73;cript:x",
            "javascript&colon;x",
            "//example.org",
            "/relative",
            " https://example.org",
            "https://example.org@other.org",
            "https://example.org:443",
            "https://host",
            "http://localhost",
            "https://a.LOCALHOST",
            "https://printer.local",
            "http://metadata.google.internal",
            "http://127.0.0.1",
            "http://127.1",
            "http://2130706433",
            "http://0x7f000001",
            "http://[::1]",
            "http://[::ffff:127.0.0.1]",
            "http://169.254.169.254",
            "https://example.org.",
            "https://a..org",
            "https://-a.org",
            "https://a-.org",
            "https://exämple.org",
            "https://example.org/../a",
            "https://example.org/%2e",
            "https://example.org\\x",
            "https://example.org?x",
            "https://example.org/#x",
        ] {
            assert_eq!(
                sanitize_web_clip(url, "text", ImagePolicy::Block),
                Err(NotesError::InvalidLink),
                "{url:?}"
            );
            assert_eq!(
                clean(&format!("<a href='{url}'>read</a>")).unwrap(),
                "<a>read</a>",
                "{url:?}"
            );
        }
        let prefix = "http://example.org/";
        let url = format!("{prefix}{}", "x".repeat(LINK_MAX - prefix.len()));
        assert!(admissible_url(&url));
        assert!(!admissible_url(&format!("{url}x")));
    }

    #[test]
    fn no_pixel_or_proxy_reference_without_explicit_matching_grant() {
        let src = "https://example.org/image.png";
        let raw = format!(
            r#"ok<img src="{src}" width=1 height=1 onerror="x" srcset="//example.org/a 2x">
<img src="https://example.org/miss"><img src="data:image/png,x"><img src="http://localhost/x">
<span data-clip-image="99"></span>"#
        );
        assert_eq!(clean(&raw).unwrap(), "ok\n\n<span></span>");
        let cache = BTreeMap::from([
            (src, NonZeroU64::new(7).unwrap()),
            ("data:image/png,x", NonZeroU64::MIN),
            ("http://localhost/x", NonZeroU64::MIN),
        ]);
        let clip = sanitize_web_clip(SOURCE, &raw, ImagePolicy::Proxy(&cache)).unwrap();
        assert_eq!(
            clip.html,
            "ok<span data-clip-image=\"7\"></span>\n\n<span></span>"
        );
        assert_eq!(clean("<img src=x>"), Err(NotesError::InvalidDocument));
    }

    #[test]
    fn depth_counts_leaves_and_nodes_include_discarded_images_and_text() {
        let deep = |depth| format!("{}{}", "<div>".repeat(depth), "</div>".repeat(depth));
        assert!(clean(&deep(CONTENT_DEPTH_MAX)).is_ok());
        assert_eq!(
            clean(&deep(CONTENT_DEPTH_MAX + 1)),
            Err(NotesError::DocumentTooLarge)
        );
        assert_eq!(
            clean(&deep(CONTENT_DEPTH_MAX).replacen("</div>", "x</div>", 1)),
            Err(NotesError::DocumentTooLarge)
        );
        let many = format!("x{}", "<img>".repeat(CONTENT_NODES_MAX - 1));
        assert_eq!(clean(&many).unwrap(), "x");
        assert_eq!(
            clean(&format!("{many}y")),
            Err(NotesError::DocumentTooLarge)
        );
        assert_eq!(
            clean(&format!("{many}<br>")),
            Err(NotesError::DocumentTooLarge)
        );
    }

    #[test]
    fn input_and_escaped_output_have_independent_byte_limits() {
        let exact = "é".repeat(CONTENT_BYTES_MAX / 2);
        assert_eq!(clean(&exact).unwrap(), exact);
        assert_eq!(
            clean(&format!("{exact}x")),
            Err(NotesError::DocumentTooLarge)
        );
        let expanded = format!("{}&", "x".repeat(CONTENT_BYTES_MAX - 5));
        assert_eq!(clean(&expanded).unwrap().len(), CONTENT_BYTES_MAX);
        assert_eq!(
            clean(&format!("{expanded}x")),
            Err(NotesError::DocumentTooLarge)
        );
        let dropped = format!("<p style='{}'>ok</p>", "x".repeat(CONTENT_BYTES_MAX));
        assert_eq!(clean(&dropped), Err(NotesError::DocumentTooLarge));
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5e71_0713_00e0_0130),
            ..ProptestConfig::default()
        })]

        #[test]
        fn default_projection_is_stable(parts in prop::collection::vec(
            prop_oneof![
                any::<String>(), Just("<br>".to_owned()), Just("<img>".to_owned()),
                Just("&".to_owned()), Just("<p>ok</p>".to_owned()),
                Just(format!("<a href='{SOURCE}'>link</a>")),
            ], 0..32
        )) {
            if let Ok(projected) = clean(&parts.concat()) {
                prop_assert!(projected.len() <= CONTENT_BYTES_MAX);
                prop_assert_eq!(clean(&projected), Ok(projected));
            }
        }
    }
}

//! Conservative preflight for a complete, transfer-decoded UTF-8 HTML attachment.
//! The caller selects the authorized attachment and effective limits, and must
//! withhold it on any error (including incomplete reads or unsupported encodings).
//! This checks smuggling indicators, not browser safety. Never render the input
//! as trusted HTML or use a pass to release an existing quarantine.
#![forbid(unsafe_code)]

pub const MAX_BYTES: usize = 1_048_576;
pub const MAX_TAGS: usize = 16_384;
pub const MAX_DEPTH: usize = 128;

/// Inclusive limits. Each opening tag, closing tag, comment and doctype costs
/// one tag. Depth counts simultaneously open non-void elements.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_tags: usize,
    pub max_depth: usize,
}

/// Fixed internal diagnostics. Give the sender only an opaque refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    ByteLimit,
    TagLimit,
    DepthLimit,
    Capacity,
    InvalidEncoding,
    MalformedHtml,
    Obfuscation,
    Script,
    JavascriptUri,
    UnsafeDataUri,
    BlobDownload,
    DownloadAttribute,
    EmbeddedContent,
    EventHandler,
}

/// Inspect the entire attachment. Pass bytes directly, without lossy decoding,
/// prefix truncation, or prior HTML entity expansion.
pub fn inspect(bytes: &[u8], limits: Limits) -> Result<(), Denial> {
    if !(1..=MAX_BYTES).contains(&limits.max_bytes)
        || !(1..=MAX_TAGS).contains(&limits.max_tags)
        || !(1..=MAX_DEPTH).contains(&limits.max_depth)
    {
        return Err(Denial::InvalidLimits);
    }
    if bytes.len() > limits.max_bytes {
        return Err(Denial::ByteLimit);
    }
    let html = std::str::from_utf8(bytes).map_err(|_| Denial::InvalidEncoding)?;
    let html = html.strip_prefix('\u{feff}').unwrap_or(html);
    if html.trim().is_empty() {
        return Err(Denial::MalformedHtml);
    }
    if html.chars().any(forbidden) {
        return Err(Denial::Obfuscation);
    }

    let mut open: Vec<&str> = Vec::new();
    open.try_reserve_exact(limits.max_depth)
        .map_err(|_| Denial::Capacity)?;
    let mut signals = Signals::default();
    signals
        .scratch
        .try_reserve_exact(html.len())
        .map_err(|_| Denial::Capacity)?;
    let mut remaining = limits.max_tags;
    let mut rest = html;
    while let Some((text, tag)) = rest.split_once('<') {
        signals.check(text)?;
        remaining = remaining.checked_sub(1).ok_or(Denial::TagLimit)?;
        if let Some(comment) = tag.strip_prefix("!--") {
            let (body, tail) = comment.split_once("-->").ok_or(Denial::MalformedHtml)?;
            // Refuse ambiguous comment endings and hidden markup.
            if body.starts_with(['>', '-']) || body.contains("--") || body.contains('<') {
                return Err(Denial::MalformedHtml);
            }
            rest = tail;
        } else if let Some(declaration) = tag.strip_prefix('!') {
            let (doctype, tail) = declaration.split_once('>').ok_or(Denial::MalformedHtml)?;
            if !doctype
                .trim_ascii_end()
                .eq_ignore_ascii_case("doctype html")
            {
                return Err(Denial::MalformedHtml);
            }
            rest = tail;
        } else if let Some(end) = tag.strip_prefix('/') {
            let (name, tail) = take_name(end)?;
            if !open
                .pop()
                .is_some_and(|start| start.eq_ignore_ascii_case(name))
            {
                return Err(Denial::MalformedHtml);
            }
            rest = tail
                .trim_ascii_start()
                .strip_prefix('>')
                .ok_or(Denial::MalformedHtml)?;
        } else {
            let (name, tail) = take_name(tag)?;
            let local = local_name(name);
            if local.eq_ignore_ascii_case("script") {
                return Err(Denial::Script);
            }
            if one_of(local, &["object", "embed"]) {
                return Err(Denial::EmbeddedContent);
            }
            let void = one_of(
                name,
                &[
                    "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
                    "param", "source", "track", "wbr",
                ],
            );
            if !void {
                if open.len() >= limits.max_depth {
                    return Err(Denial::DepthLimit);
                }
                open.push(name);
            }
            rest = attributes(tail, local, void, &mut signals)?;
        }
    }
    signals.check(rest)?;
    if !open.is_empty() {
        return Err(Denial::MalformedHtml);
    }
    Ok(())
}

fn one_of(name: &str, choices: &[&str]) -> bool {
    choices
        .iter()
        .any(|choice| name.eq_ignore_ascii_case(choice))
}

fn local_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

// Restrict names to a simple ASCII grammar. Entities cannot stand in for
// delimiters, tag names or attribute names.
fn take_name(input: &str) -> Result<(&str, &str), Denial> {
    if !input.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return Err(Denial::MalformedHtml);
    }
    let len = input
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
        .count();
    input.split_at_checked(len).ok_or(Denial::MalformedHtml)
}

fn attributes<'a>(
    mut rest: &'a str,
    element: &str,
    void: bool,
    signals: &mut Signals,
) -> Result<&'a str, Denial> {
    loop {
        let next = rest.trim_ascii_start();
        if let Some(tail) = next.strip_prefix('>') {
            return Ok(tail);
        }
        // HTML ignores the trailing slash on non-void elements. Never let it
        // decrement the depth budget or conceal an unclosed element.
        if let Some(tail) = next.strip_prefix("/>") {
            return if void {
                Ok(tail)
            } else {
                Err(Denial::MalformedHtml)
            };
        }
        if next.len() == rest.len() {
            return Err(Denial::MalformedHtml);
        }
        let (name, tail) = take_name(next)?;
        let name = local_name(name);
        if name.get(..2).is_some_and(|s| s.eq_ignore_ascii_case("on")) {
            return Err(Denial::EventHandler);
        }
        if name.eq_ignore_ascii_case("download") {
            return Err(Denial::DownloadAttribute);
        }
        if element.eq_ignore_ascii_case("iframe") && name.eq_ignore_ascii_case("srcdoc") {
            return Err(Denial::EmbeddedContent);
        }
        let Some(value) = tail.trim_ascii_start().strip_prefix('=') else {
            rest = tail;
            continue;
        };
        let value = value.trim_ascii_start();
        let (value, tail) = match value.chars().next() {
            Some(quote @ ('\'' | '"')) => value
                .strip_prefix(quote)
                .and_then(|s| s.split_once(quote))
                .ok_or(Denial::MalformedHtml)?,
            _ => {
                let end = value
                    .find(|c: char| c.is_ascii_whitespace() || c == '>')
                    .ok_or(Denial::MalformedHtml)?;
                let (part, tail) = value.split_at_checked(end).ok_or(Denial::MalformedHtml)?;
                if part.is_empty() || part.contains(['\'', '"', '`']) {
                    return Err(Denial::MalformedHtml);
                }
                (part, tail)
            }
        };
        if value.contains('<') {
            return Err(Denial::MalformedHtml);
        }
        signals.check(value)?;
        rest = tail;
    }
}

fn forbidden(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
            | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
            | '\u{e0000}'..='\u{e0fff}')
}

#[derive(Default)]
struct Signals {
    scratch: String,
    decoder: bool,
    blob: bool,
}

impl Signals {
    // Decode only after tokenization. A reference that spells a quote must
    // never change which bytes are inside the current attribute.
    fn check(&mut self, part: &str) -> Result<(), Denial> {
        if part.is_empty() {
            return Ok(());
        }
        let text = &mut self.scratch;
        text.clear();
        let mut chars = part.chars();
        while let Some(mut c) = chars.next() {
            if c == '&' {
                let input = chars.as_str();
                let (decoded, tail) = reference(input)?;
                // Reject nested references without recursively expanding them.
                if decoded == '&'
                    && tail.len() < input.len()
                    && (tail.starts_with('#')
                        || tail
                            .trim_start_matches(|c: char| c.is_ascii_alphanumeric())
                            .starts_with(';'))
                {
                    return Err(Denial::Obfuscation);
                }
                c = decoded;
                chars = tail.chars();
            }
            // Each reference consumes at least as many bytes as it emits.
            text.push(c.to_ascii_lowercase());
        }
        // Keep word boundaries until after checking data URIs.
        check_data_uris(text)?;
        text.retain(|c| !c.is_whitespace());
        // Raw '<' never reaches this pass. Reject encoded markup but allow
        // ordinary comparisons such as "2 &lt; 3".
        if text.split('<').skip(1).any(|tail| {
            tail.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
        }) {
            return Err(Denial::Obfuscation);
        }
        if text.contains("javascript:") {
            return Err(Denial::JavascriptUri);
        }
        self.decoder |= text.contains("atob(") || text.contains("uint8array(");
        self.blob |= text.contains("blob(") || text.contains("createobjecturl(");
        if text.contains("mssaveoropenblob")
            || text.contains("mssaveblob")
            || (self.decoder && self.blob)
        {
            return Err(Denial::BlobDownload);
        }
        Ok(())
    }
}

// Match schemes at word boundaries, including after refresh delays and in
// srcset lists. "metadata:" is ordinary text. Only passive raster types pass.
fn check_data_uris(text: &str) -> Result<(), Denial> {
    for (offset, _) in text.match_indices('d') {
        let (before, uri) = text.split_at_checked(offset).ok_or(Denial::MalformedHtml)?;
        if before.ends_with(|c: char| c.is_ascii_alphanumeric()) {
            continue;
        }
        let Some(data) = "data:"
            .chars()
            .try_fold(uri, |s, c| s.trim_start().strip_prefix(c))
        else {
            continue;
        };
        if ![
            "image/png;base64,",
            "image/jpeg;base64,",
            "image/gif;base64,",
            "image/webp;base64,",
        ]
        .iter()
        .any(|prefix| data.starts_with(prefix))
        {
            return Err(Denial::UnsafeDataUri);
        }
    }
    Ok(())
}

/// Normalize numeric references (including HTML's optional semicolon) and
/// named ASCII syntax. Preserve ordinary literal ampersands in query strings.
fn reference(input: &str) -> Result<(char, &str), Denial> {
    if let Some(number) = input.strip_prefix('#') {
        let (digits, radix) = match number.strip_prefix(['x', 'X']) {
            Some(hex) => (hex, 16),
            None => (number, 10),
        };
        let mut chars = digits.chars();
        let mut code = 0_u32;
        while let Some(digit) = chars.clone().next().and_then(|c| c.to_digit(radix)) {
            chars.next();
            code = code
                .checked_mul(radix)
                .and_then(|n| n.checked_add(digit))
                .ok_or(Denial::Obfuscation)?;
        }
        let tail = chars.as_str();
        let c = char::from_u32(code).ok_or(Denial::Obfuscation)?;
        if forbidden(c) {
            return Err(Denial::Obfuscation);
        }
        return Ok((c, tail.strip_prefix(';').unwrap_or(tail)));
    }
    for (name, c) in [
        ("colon;", ':'),
        ("Tab;", '\t'),
        ("NewLine;", '\n'),
        ("nbsp;", ' '),
        ("ZeroWidthSpace;", '\u{200b}'),
        ("NegativeThinSpace;", '\u{200b}'),
        ("NegativeMediumSpace;", '\u{200b}'),
        ("NegativeThickSpace;", '\u{200b}'),
        ("NegativeVeryThinSpace;", '\u{200b}'),
        ("zwnj;", '\u{200c}'),
        ("zwj;", '\u{200d}'),
        ("lrm;", '\u{200e}'),
        ("rlm;", '\u{200f}'),
        ("NoBreak;", '\u{2060}'),
        ("ApplyFunction;", '\u{2061}'),
        ("af;", '\u{2061}'),
        ("InvisibleTimes;", '\u{2062}'),
        ("it;", '\u{2062}'),
        ("InvisibleComma;", '\u{2063}'),
        ("ic;", '\u{2063}'),
        ("shy", '\u{ad}'),
        ("lpar;", '('),
        ("period;", '.'),
        ("sol;", '/'),
        ("lt", '<'),
        ("amp", '&'),
    ] {
        let Some((prefix, tail)) = input.split_at_checked(name.len()) else {
            continue;
        };
        if !prefix.eq_ignore_ascii_case(name) {
            continue;
        }
        if forbidden(c) {
            if name == "shy"
                && tail
                    .as_bytes()
                    .first()
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'=')
            {
                continue;
            }
            return Err(Denial::Obfuscation);
        }
        if matches!(c, '<' | '&') {
            return Ok((c, tail.strip_prefix(';').unwrap_or(tail)));
        }
        return Ok((c, tail));
    }
    Ok(('&', input))
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_bytes: MAX_BYTES,
        max_tags: MAX_TAGS,
        max_depth: MAX_DEPTH,
    };

    fn check(html: &str) -> Result<(), Denial> {
        inspect(html.as_bytes(), LIMITS)
    }

    #[test]
    fn accepts_static_html_and_keeps_attribute_boundaries() {
        assert_eq!(
            check(concat!(
                "\u{feff}<!DOCTYPE html><HTML><body><!-- greeting -->",
                "<p title='2 > 1 &amp; 3 > 1' data-download='off'>",
                "Résumé &#x4e2d; &#25991; &amp; script downloads<br>",
                "<a href=\"https://example.test/?a=1&amp;b=2\">Link</a>",
                "<img alt='onclick' src='data:image/png;base64,AA==' />",
                "<input disabled checked type=checkbox></P></body></html>"
            )),
            Ok(())
        );
        assert_eq!(check("<div>Blob storage</div>"), Ok(()));
        assert_eq!(check("<p>Metadata: 2 &lt; 3 &#38; 4 &#x3c; 5</p>"), Ok(()));
    }

    #[test]
    fn refuses_invalid_limits_before_examining_content() {
        for bad in [0, usize::MAX] {
            for limits in [
                Limits {
                    max_bytes: bad,
                    ..LIMITS
                },
                Limits {
                    max_tags: bad,
                    ..LIMITS
                },
                Limits {
                    max_depth: bad,
                    ..LIMITS
                },
            ] {
                assert_eq!(inspect(b"\xff", limits), Err(Denial::InvalidLimits));
            }
        }
        for limits in [
            Limits {
                max_bytes: MAX_BYTES + 1,
                ..LIMITS
            },
            Limits {
                max_tags: MAX_TAGS + 1,
                ..LIMITS
            },
            Limits {
                max_depth: MAX_DEPTH + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(inspect(b"ok", limits), Err(Denial::InvalidLimits));
        }
    }

    #[test]
    fn charges_original_bytes_before_decoding_and_never_scans_a_prefix() {
        let limits = Limits {
            max_bytes: 2,
            ..LIMITS
        };
        assert_eq!(inspect("é".as_bytes(), limits), Ok(()));
        for bytes in ["éx".as_bytes(), b"ok<script>", b"\xff\xff\xff", b"&#65;"] {
            assert_eq!(inspect(bytes, limits), Err(Denial::ByteLimit));
        }
        assert_eq!(inspect(b"\xff", limits), Err(Denial::InvalidEncoding));
        let mut full = "a".repeat(MAX_BYTES);
        assert_eq!(check(&full), Ok(()));
        full.push('x');
        assert_eq!(check(&full), Err(Denial::ByteLimit));
    }

    #[test]
    fn charges_closers_void_elements_comments_and_real_nesting() {
        let limits = Limits {
            max_tags: 4,
            max_depth: 1,
            ..LIMITS
        };
        assert_eq!(inspect(b"<p><br><!--ok--></p>", limits), Ok(()));
        assert_eq!(
            inspect(b"<p><br><!--ok--><br></p>", limits),
            Err(Denial::TagLimit)
        );
        assert_eq!(inspect(b"<p><b></b></p>", limits), Err(Denial::DepthLimit));
        assert_eq!(inspect(b"<p></p><p></p>", limits), Ok(()));
        let deep = format!("{}{}", "<b>".repeat(MAX_DEPTH), "</b>".repeat(MAX_DEPTH));
        assert_eq!(check(&deep), Ok(()));
        assert_eq!(check(&format!("<i>{deep}</i>")), Err(Denial::DepthLimit));
        let many = "<br>".repeat(MAX_TAGS);
        assert_eq!(check(&many), Ok(()));
        assert_eq!(check(&format!("{many}<br>")), Err(Denial::TagLimit));
    }

    #[test]
    fn blocks_active_elements_and_attributes_even_without_values() {
        for html in ["<ScRiPt src=x></script>", "<script/>", "<svg:script>"] {
            assert_eq!(check(html), Err(Denial::Script));
        }
        for html in [
            "<OBJECT>",
            "<Embed src=x>",
            "<iframe title='>' SRCDOC='<p>'>",
        ] {
            assert_eq!(check(html), Err(Denial::EmbeddedContent));
        }
        for html in ["<img oNeRRoR = x>", "<body\nonload>", "<svg onbegin='x'>"] {
            assert_eq!(check(html), Err(Denial::EventHandler));
        }
        for html in ["<a download>", "<a href='x' DOWNload = 'y'>"] {
            assert_eq!(check(html), Err(Denial::DownloadAttribute));
        }
    }

    #[test]
    fn detects_schemes_after_reference_and_whitespace_normalization() {
        for html in [
            "<a href=JaVaScRiPt:x>x</a>",
            "<a href='&#106;ava&#x53;cr&#105pt&colon;x'>x</a>",
            "<a href='java&Tab;sc&NewLine;ript&#58;x'>x</a>",
            "<a title='&#39; >' href=\"ja\r\nva script:x\">x</a>",
            "<svg><a xlink:href='javascript:x'></a></svg>",
            "<meta content='0;url=javascript:x'>",
        ] {
            assert_eq!(check(html), Err(Denial::JavascriptUri));
        }
        for html in [
            "<a href='d&#97;ta&colon;text/html;base64,AA=='>x</a>",
            "<img src=DATA:image/svg+xml,x>",
            "<img srcset='data:image/png;base64,AA== 1x, data:text/html,x 2x'>",
            "<meta http-equiv=refresh content='0 d&Tab;ata:text/html,x'>",
            "<div style='background:url(data:application/javascript,x)'></div>",
            "<iframe src='data:application/octet-stream;base64,AA=='></iframe>",
            "<a href='data:,x'>x</a>",
        ] {
            assert_eq!(check(html), Err(Denial::UnsafeDataUri));
        }
    }

    #[test]
    fn every_scheme_character_can_be_an_entity() {
        for (scheme, denial) in [
            ("javascript:", Denial::JavascriptUri),
            ("data:", Denial::UnsafeDataUri),
        ] {
            for (i, byte) in scheme.bytes().enumerate() {
                let (left, right) = scheme.split_at(i);
                let rest = &right[1..];
                for entity in [format!("&#{byte};"), format!("&#X{byte:X};")] {
                    let html = format!("<a href='{left}{entity}{rest}text/html,x'>x</a>");
                    assert_eq!(check(&html), Err(denial));
                }
            }
        }
    }

    #[test]
    fn correlates_chain_signals_only_within_one_attachment() {
        for html in [
            "navigator.msSaveOrOpenBlob",
            "navigator.MSSAVEBLOB(x)",
            "new Blob([atob (s)])",
            "<p>new Uint8Array(1)</p><p>new Blob(bytes)</p>",
            "<div title='a&#116;ob&lpar;x)'>URL.createObjectURL(x)</div>",
        ] {
            assert_eq!(check(html), Err(Denial::BlobDownload));
        }
        assert_eq!(check("atob(s)"), Ok(()));
        assert_eq!(check("new Blob(bytes)"), Ok(()));
    }

    #[test]
    fn rejects_ambiguous_markup_and_obfuscation() {
        for html in [
            "",
            "   ",
            "<",
            "</p>",
            "<p>",
            "<div/>",
            "<a><b></a></b>",
            "<a title='unterminated>",
            "<img src='x'onerror=x>",
            "<!-->",
            "<!-- <script> -->",
            "<img/onload=x>",
            "<scr&#105;pt></script>",
            "<img o&#110;error=x>",
            "<a hr\0ef=x></a>",
            "java&#0;script:",
            "&lt;script&gt;",
            "&#60;script>",
            "&#xD800;",
            "&#9999999999999;",
            "java&amp;#x73;cript:",
            "<a href='javascript&amp;colon;x'>x</a>",
            "java&ZeroWidthSpace;script:",
            "&amp;lt;script&gt;",
            "&ltscript&gt;",
            "java\u{200b}script:",
            "&#x115f;",
            "\u{1160}",
            "\u{3164}",
            "\u{ffa0}",
            "\u{fe0f}",
            "\u{e0fff}",
        ] {
            assert!(check(html).is_err());
        }
    }

    #[test]
    fn denials_never_include_private_content() {
        let html = "<a title='sender@example.test' download='private.txt'>payload</a>";
        assert_eq!(format!("{:?}", check(html)), "Err(DownloadAttribute)");
        assert_eq!(
            format!("{:?}", check("<p title='sensitive")),
            "Err(MalformedHtml)"
        );
    }
}

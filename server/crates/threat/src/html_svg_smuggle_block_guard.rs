//! Offline screening for one complete, transfer-decoded UTF-8 HTML part,
//! including inline SVG. Pass original bytes before expanding references.
//! Withhold incomplete input and every denial. A pass is neither a sanitizer
//! nor permission to render active content or release quarantine.
//!
//! This accepts a conservative subset with explicit end tags, HTML void
//! elements and self-closing SVG. ASCII layout whitespace is allowed in
//! text and between attributes. Attribute values must be single-line.
//! All scripts, download attributes and data URIs are denied, including
//! inline data images. No URL is followed and no payload is decoded or run.
#![forbid(unsafe_code)]

pub const MAX_BYTES: usize = 1_048_576;
pub const MAX_ELEMENTS: usize = 16_384;
const MAX_DEPTH: usize = 128;
const MAX_ATTRIBUTES: usize = 64;

/// Positive, inclusive budgets. Each start tag costs one element, including
/// void and self-closing tags. Comments and end tags cost only bytes.
/// Depth is limited to 128 and each element to 64 attributes.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_elements: usize,
}

/// Internal reasons only. Never retain a filename, URL, body or parser error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    ByteLimit,
    ElementLimit,
    DepthLimit,
    AttributeLimit,
    Capacity,
    InvalidEncoding,
    MalformedHtml,
    Obfuscation,
    Script,
    BlobDownload,
    DownloadAttribute,
    UnsafeUri,
    FrameSrcdoc,
    EventHandler,
    ForeignObject,
    ExternalReference,
    ActivePlugin,
    ActiveSvg,
}

use Denial::MalformedHtml;

/// Inspect the entire part under caller-selected limits, without truncation.
pub fn inspect(bytes: &[u8], limits: Limits) -> Result<(), Denial> {
    if !(1..=MAX_BYTES).contains(&limits.max_bytes)
        || !(1..=MAX_ELEMENTS).contains(&limits.max_elements)
    {
        return Err(Denial::InvalidLimits);
    }
    if bytes.len() > limits.max_bytes {
        return Err(Denial::ByteLimit);
    }
    let mut rest = std::str::from_utf8(bytes).map_err(|_| Denial::InvalidEncoding)?;
    if rest.chars().any(forbidden) {
        return Err(Denial::Obfuscation);
    }
    if rest.trim_ascii().is_empty() {
        return Err(MalformedHtml);
    }

    let mut open: Vec<(&str, bool)> = Vec::new();
    open.try_reserve(MAX_DEPTH).map_err(|_| Denial::Capacity)?;
    let mut keys = Vec::new();
    keys.try_reserve(MAX_ATTRIBUTES)
        .map_err(|_| Denial::Capacity)?;
    let mut scratch = String::new();
    scratch
        .try_reserve(rest.len())
        .map_err(|_| Denial::Capacity)?;

    let mut remaining = limits.max_elements;
    while let Some((text, tag)) = rest.split_once('<') {
        check_part(text, &mut scratch, Part::Text)?;
        if let Some(comment) = tag.strip_prefix("!--") {
            let (body, tail) = comment.split_once("-->").ok_or(MalformedHtml)?;
            if body.starts_with(['>', '-']) || body.contains("--") || body.contains('<') {
                return Err(MalformedHtml);
            }
            check_part(body, &mut scratch, Part::Text)?;
            rest = tail;
        } else if let Some(declaration) = tag.strip_prefix('!') {
            let (kind, tail) = declaration.split_once('>').ok_or(MalformedHtml)?;
            if !kind.trim_ascii_end().eq_ignore_ascii_case("doctype html") {
                return Err(MalformedHtml);
            }
            rest = tail;
        } else if let Some(end) = tag.strip_prefix('/') {
            let (name, tail) = take_name(end)?;
            if !open
                .pop()
                .is_some_and(|(start, _)| start.eq_ignore_ascii_case(name))
            {
                return Err(MalformedHtml);
            }
            rest = tail
                .trim_ascii_start()
                .strip_prefix('>')
                .ok_or(MalformedHtml)?;
        } else {
            remaining = remaining.checked_sub(1).ok_or(Denial::ElementLimit)?;
            if open.len() >= MAX_DEPTH {
                return Err(Denial::DepthLimit);
            }
            let (name, fields) = take_name(tag)?;
            let local = local_name(name);
            let svg = local.eq_ignore_ascii_case("svg") || open.last().is_some_and(|&(_, svg)| svg);
            check_element(local, svg)?;
            let void = !svg
                && one_of(
                    name,
                    &[
                        "area", "base", "br", "col", "hr", "img", "input", "link", "meta", "param",
                        "source", "track", "wbr",
                    ],
                );
            let end = attributes(fields, local, svg, &mut keys, &mut scratch)?;
            if let Some(tail) = end.strip_prefix("/>") {
                // HTML ignores a slash on non-void elements.
                if !void && !svg {
                    return Err(MalformedHtml);
                }
                rest = tail;
            } else {
                rest = end.strip_prefix('>').ok_or(MalformedHtml)?;
                if !void {
                    open.push((name, svg));
                }
            }
        }
    }
    check_part(rest, &mut scratch, Part::Text)?;
    if !open.is_empty() {
        return Err(MalformedHtml);
    }
    Ok(())
}

fn one_of(name: &str, choices: &[&str]) -> bool {
    choices.iter().any(|s| name.eq_ignore_ascii_case(s))
}

fn local_name(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, local)| local)
}

fn take_name(input: &str) -> Result<(&str, &str), Denial> {
    let len = input
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
        .count();
    let (name, tail) = input.split_at_checked(len).ok_or(MalformedHtml)?;
    if !name
        .split(':')
        .all(|part| part.starts_with(|c: char| c.is_ascii_alphabetic()))
    {
        return Err(MalformedHtml);
    }
    Ok((name, tail))
}

fn check_element(local: &str, svg: bool) -> Result<(), Denial> {
    if local.eq_ignore_ascii_case("script") {
        return Err(Denial::Script);
    }
    if one_of(local, &["object", "embed"]) {
        return Err(Denial::ActivePlugin);
    }
    if local.eq_ignore_ascii_case("foreignObject") {
        return Err(Denial::ForeignObject);
    }
    if local.eq_ignore_ascii_case("style") {
        return Err(Denial::ActiveSvg);
    }
    // SMIL can replace an initially local reference after inspection.
    if svg
        && one_of(
            local,
            &[
                "set",
                "animate",
                "animateColor",
                "animateMotion",
                "animateTransform",
            ],
        )
    {
        return Err(Denial::ActiveSvg);
    }
    Ok(())
}

// Reject stray words from split names while allowing HTML flags and an
// iframe's empty sandbox restriction.
fn may_omit_value(element: &str, key: &str) -> bool {
    (element.eq_ignore_ascii_case("iframe") && key.eq_ignore_ascii_case("sandbox"))
        || one_of(
            key,
            &[
                "allowfullscreen",
                "autofocus",
                "autoplay",
                "checked",
                "controls",
                "default",
                "disabled",
                "formnovalidate",
                "hidden",
                "inert",
                "ismap",
                "loop",
                "multiple",
                "muted",
                "nomodule",
                "novalidate",
                "open",
                "playsinline",
                "readonly",
                "required",
                "reversed",
                "selected",
            ],
        )
}

fn attributes<'a>(
    mut rest: &'a str,
    element: &str,
    svg: bool,
    keys: &mut Vec<&'a str>,
    scratch: &mut String,
) -> Result<&'a str, Denial> {
    keys.clear();
    loop {
        let next = rest.trim_ascii_start();
        if next.starts_with('>') || next.starts_with("/>") {
            return Ok(next);
        }
        if next.len() == rest.len() {
            return Err(MalformedHtml);
        }
        if keys.len() >= MAX_ATTRIBUTES {
            return Err(Denial::AttributeLimit);
        }
        let (key, tail) = take_name(next)?;
        if keys.iter().any(|k| k.eq_ignore_ascii_case(key)) {
            return Err(MalformedHtml);
        }
        keys.push(key);
        let local = local_name(key);
        if local.get(..2).is_some_and(|s| s.eq_ignore_ascii_case("on")) {
            return Err(Denial::EventHandler);
        }
        if local.eq_ignore_ascii_case("download") {
            return Err(Denial::DownloadAttribute);
        }
        if element.eq_ignore_ascii_case("iframe") && local.eq_ignore_ascii_case("srcdoc") {
            return Err(Denial::FrameSrcdoc);
        }
        let href = local.eq_ignore_ascii_case("href");
        if key.eq_ignore_ascii_case("xml:base") || (href && element.eq_ignore_ascii_case("base")) {
            return Err(Denial::ExternalReference);
        }

        let Some(input) = tail.trim_ascii_start().strip_prefix('=') else {
            if svg || !may_omit_value(element, key) {
                return Err(MalformedHtml);
            }
            rest = tail;
            continue;
        };
        let (raw, tail) = take_value(input.trim_ascii_start())?;
        // Only literal fragments qualify. Never decode an external URL into
        // a local reference. Also cover namespace aliases and SVG fragments.
        if href
            && (svg || key.contains(':') || one_of(element, &["use", "image", "feImage"]))
            && !fragment(raw)
        {
            return Err(Denial::ExternalReference);
        }
        check_part(raw, scratch, Part::Attribute)?;
        rest = tail;
    }
}

fn fragment(raw: &str) -> bool {
    raw.strip_prefix('#').is_some_and(|id| {
        !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}

// Tokenize first. References that spell quotes or delimiters cannot hide a
// subsequent attribute, and a quoted '>' does not close the tag.
fn take_value(input: &str) -> Result<(&str, &str), Denial> {
    let (value, tail) = match input.chars().next() {
        Some(quote @ ('\'' | '"')) => input
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(MalformedHtml)?,
        _ => {
            let end = input
                .find(|c: char| c.is_ascii_whitespace() || c == '>')
                .ok_or(MalformedHtml)?;
            let (value, tail) = input.split_at_checked(end).ok_or(MalformedHtml)?;
            if value.is_empty() || value.contains(['\'', '"', '\x60']) {
                return Err(MalformedHtml);
            }
            (value, tail)
        }
    };
    if value.contains('<') {
        return Err(MalformedHtml);
    }
    Ok((value, tail))
}

fn forbidden(c: char) -> bool {
    (c.is_control() || c.is_whitespace()) && !matches!(c, ' ' | '\t' | '\n' | '\r')
        || matches!(c,
            '\u{ad}' | '\u{34f}' | '\u{600}'..='\u{605}' | '\u{61c}' | '\u{6dd}'
            | '\u{70f}' | '\u{890}'..='\u{891}' | '\u{8e2}' | '\u{115f}' | '\u{1160}'
            | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}'
            | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
            | '\u{fffe}' | '\u{ffff}' | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
            | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

// Decode one reference at a time, including semicolon-less numeric references.
// Unknown named entities are outside the accepted subset. A plain ampersand
// can still separate query parameters.
fn reference(input: &str) -> Result<(char, &str), Denial> {
    if let Some(number) = input.strip_prefix('#') {
        let (digits, radix) = number
            .strip_prefix(['x', 'X'])
            .map_or((number, 10), |hex| (hex, 16));
        let mut chars = digits.chars();
        let mut code = 0_u32;
        while let Some(digit) = chars.clone().next().and_then(|c| c.to_digit(radix)) {
            chars.next();
            code = code
                .checked_mul(radix)
                .and_then(|n| n.checked_add(digit))
                .ok_or(Denial::Obfuscation)?;
        }
        let c = char::from_u32(code).ok_or(Denial::Obfuscation)?;
        let tail = chars.as_str();
        return Ok((c, tail.strip_prefix(';').unwrap_or(tail)));
    }
    let tail = input.trim_start_matches(|c: char| c.is_ascii_alphanumeric());
    let Some(rest) = tail.strip_prefix(';') else {
        if ["nbsp", "shy", "lt", "LT", "amp", "AMP"]
            .iter()
            .any(|s| input.starts_with(s))
        {
            return Err(Denial::Obfuscation);
        }
        return Ok(('&', input));
    };
    let (name, _) = input.split_once(';').ok_or(Denial::Obfuscation)?;
    let c = match name {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "colon" => ':',
        "sol" => '/',
        "period" => '.',
        "lpar" => '(',
        "rpar" => ')',
        "equals" => '=',
        "Tab" => '\t',
        "NewLine" => '\n',
        "copy" | "COPY" => '©',
        "reg" | "REG" => '®',
        _ => return Err(Denial::Obfuscation),
    };
    Ok((c, rest))
}

enum Part {
    Text,
    Attribute,
}

fn check_part(part: &str, scratch: &mut String, kind: Part) -> Result<(), Denial> {
    if part.is_empty() {
        return Ok(());
    }
    scratch.clear();
    let mut chars = part.chars();
    while let Some(mut c) = chars.next() {
        if c == '&' {
            let (decoded, tail) = reference(chars.as_str())?;
            if forbidden(decoded) {
                return Err(Denial::Obfuscation);
            }
            c = decoded;
            chars = tail.chars();
        }
        // No reference or ASCII case fold grows its input, so the original
        // byte reservation covers even an entire part made of references.
        scratch.push(c.to_ascii_lowercase());
    }
    // Reject nested references and escaped markup without a second decoding.
    if scratch.split('&').skip(1).any(|tail| {
        tail.starts_with('#')
            || tail
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric())
                .starts_with(';')
    }) || scratch.split('<').skip(1).any(|tail| {
        tail.trim_ascii_start()
            .starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
    }) {
        return Err(Denial::Obfuscation);
    }
    check_schemes(scratch)?;
    let control = matches!(kind, Part::Attribute) && scratch.bytes().any(|b| b.is_ascii_control());
    scratch.retain(|c| !c.is_ascii_whitespace());
    if [
        "createobjecturl",
        "mssaveoropenblob",
        "mssaveblob",
        "blob(",
        "atob(",
        ".download=",
    ]
    .iter()
    .any(|signal| scratch.contains(signal))
    {
        return Err(Denial::BlobDownload);
    }
    if control {
        return Err(Denial::Obfuscation);
    }
    Ok(())
}

// Preserve word boundaries (e.g. "metadata:") while matching split schemes
// in attributes, CSS url(), refresh targets and text.
fn check_schemes(text: &str) -> Result<(), Denial> {
    for (offset, first) in text.char_indices() {
        let scheme = match first {
            'd' => "data:",
            'b' => "blob:",
            'j' => "javascript:",
            'v' => "vbscript:",
            _ => continue,
        };
        let (before, rest) = text.split_at_checked(offset).ok_or(MalformedHtml)?;
        if before.ends_with(|c: char| c.is_ascii_alphanumeric()) {
            continue;
        }
        let mut chars = rest.chars().filter(|c| !c.is_ascii_whitespace());
        if scheme.chars().all(|c| chars.next() == Some(c)) {
            return Err(Denial::UnsafeUri);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_bytes: MAX_BYTES,
        max_elements: MAX_ELEMENTS,
    };

    fn check(html: &str) -> Result<(), Denial> {
        inspect(html.as_bytes(), LIMITS)
    }

    #[test]
    fn accepts_static_html_and_scopes_fragment_rules_to_inline_svg() {
        assert_eq!(check(concat!(
            "<!DOCTYPE html>\r\n<!-- greeting --><HTML><body>",
            "<p title='2 > 1 &amp; 3' data-download='off'>Metadata: Résumé &#x4e2d;",
            " &lt; 3, Blob storage, onclick and download</p><input disabled checked>",
            "<img src=cid:logo /><SvG viewBox='0 0 8 8' xmlns:xlink='http://www.w3.org/1999/xlink'>",
            "<defs><path id='p' d='M0 0L1 1'/></defs><svg/><use xlink:href='#p'/>",
            "<g><a href='#p'><text>Link</text></a></g></sVg>",
            "<a href='https://example.test/?q=1&amp;r=2'>Open</a><br></body></html>"
        )), Ok(()));
        assert_eq!(check("<svg><circle r='1'/></svg>"), Ok(()));
        assert_eq!(check("<iframe src='about:blank'></iframe>"), Ok(()));
    }

    #[test]
    fn blocks_download_apis_in_text_and_attributes_even_without_script_tags() {
        for signal in [
            "URL.createObjectURL",
            "url \n. CREATEobjectURL (x)",
            "window['createObjectURL']",
            "navigator.msSaveOrOpenBlob(x)",
            "MSSaveBlob",
            "new Blob ([x])",
            "a&#116;ob&lpar;x)",
            "URL&period;create&#79;bjectURL(s)",
            "a.download = x",
        ] {
            assert_eq!(check(signal), Err(Denial::BlobDownload));
            assert_eq!(
                check(&format!("<div title=\"{signal}\"></div>")),
                Err(Denial::BlobDownload)
            );
        }
        for html in [
            "<a download>file</a>",
            "<a href='file' DoWnLoAd='report.pdf'>get</a>",
            "<area ns:download='x'>",
        ] {
            assert_eq!(check(html), Err(Denial::DownloadAttribute));
        }
        assert_eq!(
            check("<script>URL.createObjectURL(new Blob([atob(x)]))</script>"),
            Err(Denial::Script)
        );
    }

    #[test]
    fn detects_schemes_including_split_and_encoded_characters() {
        for html in [
            "<a href='d&#97;ta&colon;application/octet-stream;base64,AA==' download>get</a>",
            "<a href=DaTa:text/html,x>get</a>",
            "<a href='b&Tab;loB:x'>x</a>",
            "<iframe src='d a&NewLine;t a :text/html,x'></iframe>",
            "<meta content='0;url=data:text/html,x'>",
            "<div style='background:url(data:image/svg+xml,x)'></div>",
            "<a href='ja&#118ascript&#58;x'>x</a>",
        ] {
            assert_eq!(check(html), Err(Denial::UnsafeUri));
        }
        for scheme in ["data:", "blob:", "javascript:", "vbscript:"] {
            for (i, byte) in scheme.bytes().enumerate() {
                for reference in [format!("&#{byte};"), format!("&#X{byte:X};")] {
                    let mut value = scheme.to_owned();
                    value.replace_range(i..=i, &reference);
                    assert_eq!(
                        check(&format!("<a href='{value}x'>x</a>")),
                        Err(Denial::UnsafeUri)
                    );
                }
            }
        }
    }

    #[test]
    fn blocks_plugins_frames_and_handlers_before_reading_their_values() {
        for html in ["<ObJeCt data=x></object>", "<embed src=x>", "<ns:EMBED/>"] {
            assert_eq!(check(html), Err(Denial::ActivePlugin));
        }
        for html in [
            "<iframe srcdoc>",
            "<IFRAME title='&quot; >' sandbox \nSrcDoc = '<p>x</p>'>",
            "<iframe src='about:blank'\tns:srcdoc=&lt;svg&gt;></iframe>",
        ] {
            assert_eq!(check(html), Err(Denial::FrameSrcdoc));
        }
        for html in [
            "<svg onload='x'/>",
            "<svg><path title='>' ONBEGIN=x /></svg>",
            "<svg><g ns:onfuture='x'/></svg>",
            "<img \r\nOnError>",
        ] {
            assert_eq!(check(html), Err(Denial::EventHandler));
        }
    }

    #[test]
    fn denies_active_svg_and_reference_rewrites() {
        for name in ["script", "svg:ScRiPt", "other:script"] {
            assert_eq!(check(&format!("<svg><{name}/></svg>")), Err(Denial::Script));
        }
        for name in ["foreignObject", "svg:FOREIGNOBJECT"] {
            assert_eq!(
                check(&format!("<svg><{name}/></svg>")),
                Err(Denial::ForeignObject)
            );
        }
        for name in ["set", "animate", "animateTransform", "style"] {
            assert_eq!(
                check(&format!("<svg><{name}/></svg>")),
                Err(Denial::ActiveSvg)
            );
        }
        for href in ["xlink:href", "HREF", "other:HrEf"] {
            for value in [
                "",
                "#",
                " #p",
                "#p x",
                "//example.test/a",
                "https://example.test/a",
                "data:image/svg+xml,x",
                "/icon.svg#p",
                "../file",
                "&#35;p",
                "&#47;&#47;example.test",
            ] {
                let html = format!("<svg><svg/><g><use {href}='{value}'/></g></svg>");
                assert_eq!(check(&html), Err(Denial::ExternalReference));
            }
        }
        for html in [
            "<svg><use href='#ok' xlink:href='remote'/></svg>",
            "<svg xml:base='other'><use href='#local'/></svg>",
            "<base href='other'><svg><use href='#local'/></svg>",
            "<a XLINK:href='relative'>link</a>",
        ] {
            assert_eq!(check(html), Err(Denial::ExternalReference));
        }
    }

    #[test]
    fn limits_are_inclusive_and_checked_before_input() {
        for bad in [0, MAX_BYTES + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    b"\xff",
                    Limits {
                        max_bytes: bad,
                        ..LIMITS
                    }
                ),
                Err(Denial::InvalidLimits)
            );
        }
        for bad in [0, MAX_ELEMENTS + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    b"\xff",
                    Limits {
                        max_elements: bad,
                        ..LIMITS
                    }
                ),
                Err(Denial::InvalidLimits)
            );
        }
        let limits = Limits {
            max_bytes: 2,
            ..LIMITS
        };
        assert_eq!(inspect("é".as_bytes(), limits), Ok(()));
        assert_eq!(inspect(b"ok<script>", limits), Err(Denial::ByteLimit));
        assert_eq!(inspect(b"ok\xff", limits), Err(Denial::ByteLimit));
        assert_eq!(inspect(b"\xff", limits), Err(Denial::InvalidEncoding));
        let mut full = "a".repeat(MAX_BYTES);
        assert_eq!(check(&full), Ok(()));
        full.push('x');
        assert_eq!(check(&full), Err(Denial::ByteLimit));
        let limits = Limits {
            max_elements: 3,
            ..LIMITS
        };
        assert_eq!(inspect(b"<!--ok--><svg><g/></svg><br>", limits), Ok(()));
        assert_eq!(
            inspect(b"<svg><g/></svg><br><br>", limits),
            Err(Denial::ElementLimit)
        );
        let many = "<br>".repeat(MAX_ELEMENTS);
        assert_eq!(check(&many), Ok(()));
        assert_eq!(check(&format!("{many}<br>")), Err(Denial::ElementLimit));
    }

    #[test]
    fn caps_nesting_and_attribute_storage() {
        let deep = format!(
            "{}{}",
            "<div>".repeat(MAX_DEPTH),
            "</div>".repeat(MAX_DEPTH)
        );
        assert_eq!(check(&deep), Ok(()));
        assert_eq!(
            check(&format!("<div>{deep}</div>")),
            Err(Denial::DepthLimit)
        );
        let attrs: String = (0..MAX_ATTRIBUTES).map(|i| format!(" a{i}='x'")).collect();
        assert_eq!(check(&format!("<br{attrs}>")), Ok(()));
        assert_eq!(
            check(&format!("<br{attrs} b='x'>")),
            Err(Denial::AttributeLimit)
        );
    }

    #[test]
    fn rejects_controls_and_invisibles_in_raw_and_encoded_input() {
        for control in ["\r", "\n", "\t", "&#9;", "&NewLine;", "&Tab;"] {
            assert_eq!(
                check(&format!("<img alt='a{control}b'>")),
                Err(Denial::Obfuscation)
            );
        }
        for c in [
            '\0',
            '\u{b}',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(check(&format!("<p>{c}</p>")), Err(Denial::Obfuscation));
            assert_eq!(
                check(&format!("<br title='&#x{:X};'>", u32::from(c))),
                Err(Denial::Obfuscation)
            );
        }
    }

    #[test]
    fn ambiguous_or_incomplete_markup_fails_closed() {
        for html in [
            "",
            " \t\r\n",
            "<",
            "</a>",
            "<p>",
            "<div/>",
            "<p><b></p></b>",
            "<svg/onload=x>",
            "<svg o&#110;load='x'/>",
            "<svg><scr ipt/></svg>",
            "<img title='a'onerror=x>",
            "<a title='x' TITLE='y'></a>",
            "<br id=>",
            "<!-- <script> -->",
            "<!-->",
            "<!DOCTYPE svg SYSTEM 'x'>",
            "<?xml version='1.0'?>",
            "<a href='java&amp;#115;cript:x'>x</a>",
            "&lt;svg&gt;",
            "&#38;&#35;65;",
            "&#;",
            "&#x;",
            "&#xD800;",
            "&#1114112;",
            "&#999999999999;",
            "&ZeroWidthSpace;",
        ] {
            assert!(check(html).is_err());
        }
        let html = "<div><svg><text title='>'>é &amp; 2</text></svg></div>".as_bytes();
        assert_eq!(inspect(html, LIMITS), Ok(()));
        for end in 0..html.len() {
            assert!(inspect(html.split_at(end).0, LIMITS).is_err());
        }
    }

    #[test]
    fn denies_style_and_rawtext_comment_uri_or_blob_bypass() {
        for html in [
            "<style>body{color:red}</style>",
            "<STYLE><!-- body { background: url(data:image/svg+xml;base64,PHN2Zz4=); } --></STYLE>",
            "<style><!-- @import url(data:text/css,x); --></style>",
        ] {
            assert_eq!(check(html), Err(Denial::ActiveSvg));
        }
        assert_eq!(
            check("<!-- data:image/svg+xml,x -->"),
            Err(Denial::UnsafeUri)
        );
        assert_eq!(
            check("<textarea><!-- URL.createObjectURL(new Blob([atob(x)])) --></textarea>"),
            Err(Denial::BlobDownload)
        );
    }

    #[test]
    fn diagnostics_omit_filename_url_and_body() {
        let html = "<a href='https://example.test/private' download='private.txt'>sensitive</a>";
        assert_eq!(format!("{:?}", check(html)), "Err(DownloadAttribute)");
        assert_eq!(
            format!("{:?}", check("<p title='private")),
            "Err(MalformedHtml)"
        );
    }
}

//! Preflight for one complete, transfer-decoded UTF-8 SVG attachment. The
//! caller selects the authorized bytes and effective limits and must withhold
//! incomplete inputs and all denials. Never expand entities before inspection.
//!
//! Accept a static subset with local fragment references. No stylesheet,
//! animation, foreign namespace, DTD or general entity processing. A pass
//! neither authorizes rendering as trusted markup nor releases quarantine.
#![forbid(unsafe_code)]

pub const MAX_BYTES: usize = 1_048_576;
pub const MAX_ELEMENTS: usize = 16_384;
pub const MAX_DEPTH: usize = 128;
const MAX_ATTRIBUTES: usize = 64;

/// Positive, inclusive budgets. The root counts as one element at depth
/// one. Empty elements cost the same as an opening and closing pair.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_elements: usize,
    pub max_depth: usize,
}

/// Fixed internal diagnostics only. Never include attachment data in a refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    ByteLimit,
    ElementLimit,
    DepthLimit,
    AttributeLimit,
    Capacity,
    InvalidEncoding,
    MalformedSvg,
    UnsupportedContent,
    Declaration,
    Obfuscation,
    Script,
    ForeignObject,
    EventHandler,
    UnsafeUri,
    ExternalReference,
}

use Denial::MalformedSvg;

/// Check the original bytes without lossy decoding, truncation or any I/O.
pub fn inspect(bytes: &[u8], limits: Limits) -> Result<(), Denial> {
    if !(1..=MAX_BYTES).contains(&limits.max_bytes)
        || !(1..=MAX_ELEMENTS).contains(&limits.max_elements)
        || !(1..=MAX_DEPTH).contains(&limits.max_depth)
    {
        return Err(Denial::InvalidLimits);
    }
    if bytes.len() > limits.max_bytes {
        return Err(Denial::ByteLimit);
    }
    let xml = std::str::from_utf8(bytes).map_err(|_| Denial::InvalidEncoding)?;
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    if xml.chars().any(forbidden) {
        return Err(Denial::Obfuscation);
    }

    let mut open = Vec::new();
    open.try_reserve_exact(limits.max_depth)
        .map_err(|_| Denial::Capacity)?;
    let mut attrs = Vec::new();
    attrs
        .try_reserve_exact(MAX_ATTRIBUTES)
        .map_err(|_| Denial::Capacity)?;
    let mut scratch = String::new();
    scratch
        .try_reserve_exact(xml.len())
        .map_err(|_| Denial::Capacity)?;

    let mut rest = xml;
    if let Some(fields) = rest.strip_prefix("<?xml") {
        rest = attributes(fields, &mut attrs)?;
        if !valid_declaration(&attrs) {
            return Err(Denial::Declaration);
        }
        rest = rest.strip_prefix("?>").ok_or(Denial::Declaration)?;
    }

    let mut root_seen = false;
    let mut xlink = false;
    let mut remaining = limits.max_elements;
    while let Some((text, tag)) = rest.split_once('<') {
        if text.contains("]]>") || (open.is_empty() && !text.trim_ascii().is_empty()) {
            return Err(MalformedSvg);
        }
        check_value(text, &mut scratch)?;
        if let Some(comment) = tag.strip_prefix("!--") {
            let (body, tail) = comment.split_once("-->").ok_or(MalformedSvg)?;
            if body.contains("--")
                || body.ends_with('-')
                || body.contains('<')
                || body.starts_with(['>', '-'])
            {
                return Err(MalformedSvg);
            }
            rest = tail;
        } else if tag.starts_with(['!', '?']) {
            // Reject the introducer itself, before reading any internal subset.
            return Err(Denial::Declaration);
        } else if let Some(end) = tag.strip_prefix('/') {
            let (name, tail) = take_name(end)?;
            if open.pop() != Some(name) {
                return Err(MalformedSvg);
            }
            rest = tail
                .trim_ascii_start()
                .strip_prefix('>')
                .ok_or(MalformedSvg)?;
        } else {
            remaining = remaining.checked_sub(1).ok_or(Denial::ElementLimit)?;
            if open.len() >= limits.max_depth {
                return Err(Denial::DepthLimit);
            }
            let (name, fields) = take_name(tag)?;
            check_element(name)?;
            let root = open.is_empty();
            if root && (root_seen || name != "svg") {
                return Err(MalformedSvg);
            }
            let end = attributes(fields, &mut attrs)?;
            if root {
                root_seen = true;
                xlink = attrs.contains(&("xmlns:xlink", "http://www.w3.org/1999/xlink"));
            }
            for &(key, value) in &attrs {
                check_value(value, &mut scratch)?;
                check_attribute(key, value, root, xlink)?;
            }
            if let Some(tail) = end.strip_prefix("/>") {
                rest = tail;
            } else {
                rest = end.strip_prefix('>').ok_or(MalformedSvg)?;
                open.push(name);
            }
        }
    }
    if !root_seen || !open.is_empty() || !rest.trim_ascii().is_empty() {
        return Err(MalformedSvg);
    }
    Ok(())
}

fn take_name(input: &str) -> Result<(&str, &str), Denial> {
    if !input.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return Err(MalformedSvg);
    }
    let len = input
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
        .count();
    input.split_at_checked(len).ok_or(MalformedSvg)
}

type Attribute<'a> = (&'a str, &'a str);

// Parse quoted boundaries before inspecting references. A decoded quote or
// a literal '>' in a label cannot hide a subsequent attribute.
fn attributes<'a>(mut rest: &'a str, attrs: &mut Vec<Attribute<'a>>) -> Result<&'a str, Denial> {
    attrs.clear();
    loop {
        let next = rest.trim_ascii_start();
        if next.starts_with(['>', '/', '?']) {
            return Ok(next);
        }
        if next.len() == rest.len() {
            return Err(MalformedSvg);
        }
        if attrs.len() >= MAX_ATTRIBUTES {
            return Err(Denial::AttributeLimit);
        }
        let (key, tail) = take_name(next)?;
        let local = key.rsplit_once(':').map_or(key, |(_, local)| local);
        if local.get(..2).is_some_and(|s| s.eq_ignore_ascii_case("on")) {
            return Err(Denial::EventHandler);
        }
        if attrs.iter().any(|(name, _)| name.eq_ignore_ascii_case(key)) {
            return Err(MalformedSvg);
        }
        let quoted = tail
            .trim_ascii_start()
            .strip_prefix('=')
            .ok_or(MalformedSvg)?
            .trim_ascii_start();
        let Some(quote @ ('\'' | '"')) = quoted.chars().next() else {
            return Err(MalformedSvg);
        };
        let (value, tail) = quoted
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(MalformedSvg)?;
        if value.contains('<') {
            return Err(MalformedSvg);
        }
        attrs.push((key, value));
        rest = tail;
    }
}

fn valid_declaration(attrs: &[Attribute<'_>]) -> bool {
    let [("version", "1.0"), rest @ ..] = attrs else {
        return false;
    };
    let rest = match rest {
        [("encoding", enc), tail @ ..] if enc.eq_ignore_ascii_case("utf-8") => tail,
        _ => rest,
    };
    matches!(rest, [] | [("standalone", "yes" | "no")])
}

fn check_element(name: &str) -> Result<(), Denial> {
    let local = name.rsplit_once(':').map_or(name, |(_, local)| local);
    if local.eq_ignore_ascii_case("script") {
        return Err(Denial::Script);
    }
    if local.eq_ignore_ascii_case("foreignObject") {
        return Err(Denial::ForeignObject);
    }
    // In particular, SMIL set/animate can rewrite a previously safe href.
    match name {
        "svg" | "g" | "defs" | "symbol" | "use" | "a" | "image" | "title" | "desc" | "text"
        | "tspan" | "textPath" | "path" | "rect" | "circle" | "ellipse" | "line" | "polygon"
        | "polyline" | "linearGradient" | "radialGradient" | "stop" | "clipPath" | "mask"
        | "pattern" | "marker" => Ok(()),
        _ => Err(Denial::UnsupportedContent),
    }
}

fn fragment(value: &str) -> bool {
    value.strip_prefix('#').is_some_and(|id| {
        !id.is_empty()
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    })
}

fn check_attribute(key: &str, value: &str, root: bool, xlink: bool) -> Result<(), Denial> {
    match key {
        "xmlns" if root && value == "http://www.w3.org/2000/svg" => Ok(()),
        "xmlns:xlink" if root && xlink => Ok(()),
        "href" | "xlink:href" => {
            if !fragment(value) {
                return Err(Denial::ExternalReference);
            }
            if key == "xlink:href" && !xlink {
                return Err(MalformedSvg);
            }
            Ok(())
        }
        "xml:base" => Err(Denial::ExternalReference),
        "aria-label" | "aria-labelledby" | "aria-hidden" | "role" | "xml:lang" | "xml:space" => {
            Ok(())
        }
        "id"
        | "class"
        | "version"
        | "viewBox"
        | "preserveAspectRatio"
        | "width"
        | "height"
        | "x"
        | "y"
        | "x1"
        | "y1"
        | "x2"
        | "y2"
        | "cx"
        | "cy"
        | "r"
        | "rx"
        | "ry"
        | "fx"
        | "fy"
        | "dx"
        | "dy"
        | "d"
        | "points"
        | "pathLength" => plain(value),
        "fill-rule" | "fill-opacity" | "stroke-width" | "stroke-opacity" | "stroke-linecap"
        | "stroke-linejoin" | "stroke-dasharray" | "stroke-dashoffset" | "stroke-miterlimit"
        | "opacity" | "offset" | "stop-opacity" | "gradientUnits" | "spreadMethod"
        | "patternUnits" | "clip-rule" | "clipPathUnits" | "markerWidth" | "markerHeight"
        | "refX" | "refY" | "orient" | "font-family" | "font-size" | "font-weight"
        | "font-style" | "text-anchor" | "dominant-baseline" | "vector-effect" => plain(value),
        "transform" | "gradientTransform" | "patternTransform" => numeric_functions(
            value,
            &["translate", "scale", "rotate", "skewX", "skewY", "matrix"],
        ),
        "fill" | "stroke" | "color" | "stop-color" if value.contains('(') => {
            if matches!(key, "fill" | "stroke") && value.trim_ascii().starts_with("url(") {
                return local_url(value);
            }
            numeric_functions(value, &["rgb", "rgba", "hsl", "hsla"])
        }
        "fill" | "stroke" | "color" | "stop-color" => plain(value),
        "clip-path" | "mask" | "marker-start" | "marker-mid" | "marker-end" => {
            if value.trim_ascii() == "none" {
                return Ok(());
            }
            local_url(value)
        }
        _ => Err(Denial::UnsupportedContent),
    }
}

fn local_url(value: &str) -> Result<(), Denial> {
    if value
        .trim_ascii()
        .strip_prefix("url(")
        .and_then(|s| s.strip_suffix(')'))
        .is_some_and(fragment)
    {
        Ok(())
    } else {
        Err(Denial::ExternalReference)
    }
}

// Exclude CSS escapes, comments, functions and references from plain values.
fn plain(value: &str) -> Result<(), Denial> {
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b" \t\n\r.,+-_#%".contains(&b))
    {
        return Err(Denial::UnsupportedContent);
    }
    Ok(())
}

fn numeric_functions(value: &str, allowed: &[&str]) -> Result<(), Denial> {
    let mut rest = value.trim_ascii();
    while !rest.is_empty() {
        let (func, args) = rest.split_once('(').ok_or(Denial::UnsupportedContent)?;
        let (numbers, tail) = args.split_once(')').ok_or(MalformedSvg)?;
        if !allowed.contains(&func)
            || !numbers
                .bytes()
                .all(|b| b.is_ascii_digit() || b" \t\n\r.,+-eE%".contains(&b))
        {
            return Err(Denial::UnsupportedContent);
        }
        rest = tail.trim_ascii_start();
    }
    Ok(())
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

// Only XML's five predefined entities and complete numeric references.
// HTML-only names (including &colon; and &Tab;) and general entities fail closed.
fn reference(name: &str) -> Option<char> {
    match name {
        "amp" => Some('&'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "lt" => Some('<'),
        "gt" => Some('>'),
        _ => {
            let number = name.strip_prefix('#')?;
            let (digits, radix) = number
                .strip_prefix('x')
                .map_or((number, 10), |hex| (hex, 16));
            if digits.starts_with('+') {
                return None;
            }
            char::from_u32(u32::from_str_radix(digits, radix).ok()?).filter(|&c| !forbidden(c))
        }
    }
}

// Normalize only for detection, never to turn a non-local URL into a fragment.
// Each reference consumes at least as many bytes as it emits, and ASCII case
// folding cannot grow the pre-reserved buffer.
fn check_value(value: &str, scratch: &mut String) -> Result<(), Denial> {
    if value.is_empty() {
        return Ok(());
    }
    scratch.clear();
    let mut chars = value.chars();
    while let Some(mut c) = chars.next() {
        if c == '&' {
            let (name, tail) = chars.as_str().split_once(';').ok_or(Denial::Obfuscation)?;
            c = reference(name).ok_or(Denial::Obfuscation)?;
            chars = tail.chars();
        }
        if !c.is_ascii_whitespace() {
            scratch.push(c.to_ascii_lowercase());
        }
    }
    if scratch.contains("javascript:")
        || scratch.contains("vbscript:")
        || scratch.contains("data:text/html")
    {
        return Err(Denial::UnsafeUri);
    }
    // Do not recursively decode a second layer of references or markup.
    if scratch.split('&').skip(1).any(|s| {
        s.starts_with('#')
            || s.trim_start_matches(|c: char| c.is_ascii_alphanumeric())
                .starts_with(';')
    }) || scratch
        .split('<')
        .skip(1)
        .any(|s| s.starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?')))
    {
        return Err(Denial::Obfuscation);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: Limits = Limits {
        max_bytes: MAX_BYTES,
        max_elements: MAX_ELEMENTS,
        max_depth: MAX_DEPTH,
    };

    fn check(svg: &str) -> Result<(), Denial> {
        inspect(svg.as_bytes(), LIMITS)
    }

    #[test]
    fn accepts_static_shapes_text_gradients_and_local_references() {
        assert_eq!(check("<svg/>"), Ok(()));
        assert_eq!(
            check(concat!(
                "\u{feff}<?xml version='1.0' encoding=\"UTF-8\" standalone='yes'?>\r\n",
                "<!-- icon --><svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'\n",
                "\txmlns:xlink='http://www.w3.org/1999/xlink' aria-label='2 > 1 &amp; 3'>",
                "<title>Résumé &#x4e2d;&#25991; &lt; 3</title>",
                "<defs><linearGradient id='ink'><stop offset='0%' stop-color='rgb(1,2,3)'/>",
                "</linearGradient><path id='p' d='M0 0L5 5Z'/></defs>",
                "<g transform='translate(1 2) scale(2)' fill='url(#ink)'>",
                "<use xlink:href='#p'/><a href=\"#p\"><text>onclick</text></a></g>",
                "</svg><!-- end -->\n",
            )),
            Ok(())
        );
    }

    #[test]
    fn invalid_limits_precede_input_and_never_clamp() {
        for bad in [0, usize::MAX] {
            for limits in [
                Limits {
                    max_bytes: bad,
                    ..LIMITS
                },
                Limits {
                    max_elements: bad,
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
                max_elements: MAX_ELEMENTS + 1,
                ..LIMITS
            },
            Limits {
                max_depth: MAX_DEPTH + 1,
                ..LIMITS
            },
        ] {
            assert_eq!(inspect(b"<svg/>", limits), Err(Denial::InvalidLimits));
        }
    }

    #[test]
    fn charges_bytes_before_decoding_and_rejects_unsupported_encodings() {
        let bytes = "\u{feff}<svg>é</svg>".as_bytes();
        let exact = Limits {
            max_bytes: bytes.len(),
            ..LIMITS
        };
        let short = Limits {
            max_bytes: bytes.len() - 1,
            ..LIMITS
        };
        let prefix = Limits {
            max_bytes: 6,
            ..LIMITS
        };
        assert_eq!(inspect(bytes, exact), Ok(()));
        assert_eq!(inspect(bytes, short), Err(Denial::ByteLimit));
        assert_eq!(inspect(b"<svg/>\xff", prefix), Err(Denial::ByteLimit));
        assert_eq!(inspect(b"<svg/>\xff", LIMITS), Err(Denial::InvalidEncoding));
        assert_eq!(
            check("<?xml version='1.0' encoding='UTF-16'?><svg/>"),
            Err(Denial::Declaration)
        );
        let full = format!("<svg>{}</svg>", "a".repeat(MAX_BYTES - 11));
        assert_eq!(check(&full), Ok(()));
        assert_eq!(check(&format!("{full} ")), Err(Denial::ByteLimit));
    }

    #[test]
    fn charges_each_element_once_including_empty_elements_at_depth() {
        let limits = Limits {
            max_depth: 2,
            max_elements: 3,
            ..LIMITS
        };
        assert_eq!(inspect(b"<svg><!--x--><g></g><g/></svg>", limits), Ok(()));
        assert_eq!(
            inspect(b"<svg><g/><g/><g/></svg>", limits),
            Err(Denial::ElementLimit)
        );
        assert_eq!(
            inspect(b"<svg><g><g/></g></svg>", limits),
            Err(Denial::DepthLimit)
        );
        let deep = format!(
            "{}{}",
            "<svg>".repeat(MAX_DEPTH),
            "</svg>".repeat(MAX_DEPTH)
        );
        assert_eq!(check(&deep), Ok(()));
        assert_eq!(
            check(&format!("<svg>{deep}</svg>")),
            Err(Denial::DepthLimit)
        );
        let many = "<g/>".repeat(MAX_ELEMENTS - 1);
        assert_eq!(check(&format!("<svg>{many}</svg>")), Ok(()));
        assert_eq!(
            check(&format!("<svg>{many}<g/></svg>")),
            Err(Denial::ElementLimit)
        );
        let attrs: String = (0..=MAX_ATTRIBUTES).map(|i| format!(" a{i}='x'")).collect();
        assert_eq!(
            check(&format!("<svg{attrs}/>")),
            Err(Denial::AttributeLimit)
        );
    }

    #[test]
    fn blocks_active_local_names_and_event_handlers() {
        for name in ["script", "ScRiPt", "svg:SCRIPT", "other:script"] {
            assert_eq!(check(&format!("<svg><{name}/></svg>")), Err(Denial::Script));
        }
        for name in ["foreignObject", "FOREIGNobject", "svg:foreignObject"] {
            assert_eq!(
                check(&format!("<svg><{name}/></svg>")),
                Err(Denial::ForeignObject)
            );
        }
        for attr in [
            "onload",
            "oNclick='x'",
            "ns:OnBegin='x'",
            "onfuture = \"x\"",
        ] {
            assert_eq!(
                check(&format!("<svg aria-label='&apos; >' \n{attr}/>")),
                Err(Denial::EventHandler)
            );
        }
        for element in [
            "set",
            "animate",
            "animateTransform",
            "iframe",
            "style",
            "object",
            "embed",
        ] {
            assert_eq!(
                check(&format!("<svg><{element}/></svg>")),
                Err(Denial::UnsupportedContent)
            );
        }
    }

    #[test]
    fn never_processes_dtd_external_or_recursive_entities() {
        for xml in [
            "<!DOCTYPE svg SYSTEM 'https://example.test/a'><svg/>",
            "<!dOcTyPe svg [<!ENTITY a 'x'><!ENTITY b '&a;&a;'>]><svg>&b;</svg>",
            "<svg><!ENTITY x SYSTEM 'file:///example'></svg>",
            "<!EnTiTy % e SYSTEM 'https://example.test/'><svg/>",
            "<?xml-stylesheet href='https://example.test'?><svg/>",
            "<svg><![CDATA[<script/>]]></svg>",
            "<svg/><!--ok--><!DOCTYPE svg>",
            "<svg>&undeclared;</svg>",
        ] {
            assert!(check(xml).is_err());
        }
    }

    #[test]
    fn blocks_obfuscated_schemes_including_in_non_link_values() {
        for scheme in ["javascript:", "vbscript:", "data:text/html"] {
            for (i, byte) in scheme.bytes().enumerate() {
                let (prefix, suffix) = scheme.split_at(i);
                let suffix = &suffix[1..];
                for entity in [format!("&#{byte};"), format!("&#x{byte:x};")] {
                    let svg = format!("<svg aria-label='{prefix}{entity}{suffix},x'/>");
                    assert_eq!(check(&svg), Err(Denial::UnsafeUri));
                }
            }
        }
        for value in [
            "Ja\tva \r\n ScRiPt :x",
            "v&#9;b&#x0a;script:x",
            "D A T A : text / H T M L,x",
            "url(java&#115;cript&#58;x)",
            "java&Tab;script&colon;x",
            "vb&NewLine;script:x",
            "data&colon;text&sol;html,x",
            "java&amp;#115;cript:x",
            "javascript&amp;colon;x",
            "java&#115cript:x",
            "java\u{c}script:x",
            "java&#12;script:x",
        ] {
            for key in ["href", "aria-label", "fill", "style"] {
                assert!(check(&format!("<svg {key}='{value}'/>")).is_err());
            }
        }
    }

    #[test]
    fn only_literal_fragment_links_and_paint_servers_pass() {
        for url in [
            "",
            "#",
            " #p",
            "#p x",
            "https://example.test/a",
            "//example.test",
            "/icon.svg",
            "../icon#x",
            "file:///example",
            "data:image/svg+xml,x",
            "blob:x",
            "cid:x",
            "h&#x74;tps://example.test",
            "&#47;&#47;example.test",
            "\\\\example.test",
        ] {
            for key in ["href", "xlink:href"] {
                let svg = format!(
                    "<svg xmlns:xlink='http://www.w3.org/1999/xlink'><use {key}='{url}'/></svg>"
                );
                assert_eq!(check(&svg), Err(Denial::ExternalReference));
            }
        }
        for attrs in [
            "xml:base='https://example.test' href='#p'",
            "HREF='//example.test'",
            "other:href='x'",
            "xmlns='urn:other'",
            "xmlns:xlink='urn:other'",
            "xlink:href='#unbound'",
            "href='#ok' xlink:href='relative'",
            "fill='url(//example.test)'",
            "stroke='u\\72l(x)'",
            "mask='url(#x) url(x)'",
            "style='fill:url(x)'",
            "stroke='url(&quot;relative&quot;)'",
            "ping='x'",
            "width='url(#p)'",
            "transform='url(#p)'",
            "fill='rgb(url(x))'",
            "clip-path='url(../file#p)'",
        ] {
            assert!(check(&format!("<svg {attrs}/>")).is_err());
        }
    }

    #[test]
    fn rejects_controls_invisibles_and_invalid_numeric_references() {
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
            assert_eq!(check(&format!("<svg>{c}</svg>")), Err(Denial::Obfuscation));
            assert_eq!(
                check(&format!("<svg aria-label='&#x{:X};'/>", u32::from(c))),
                Err(Denial::Obfuscation)
            );
        }
        for reference in [
            "&#;",
            "&#x;",
            "&#xD800;",
            "&#1114112;",
            "&#+65;",
            "&#999999999999999999999;",
        ] {
            assert!(check(&format!("<svg>{reference}</svg>")).is_err());
        }
    }

    #[test]
    fn rejects_malformed_documents_and_every_truncated_prefix() {
        for svg in [
            "",
            " ",
            "<g/>",
            "before<svg/>",
            "<svg/>after",
            "<svg/><svg/>",
            "</svg>",
            "<svg><g></svg></g>",
            "<svg><g></G></svg>",
            "<svg/ >",
            "<svg id=x/>",
            "<svg id='x'width='2'/>",
            "<svg id='x' id='y'/>",
            "<svg id='<'/>",
            "<svg o&#110;load='x'/>",
            "<svg><scr&#105;pt/></svg>",
            "<svg>]]></svg>",
            "<svg><!-- <script/> --></svg>",
            "<!--a--b--><svg/>",
            "<svg>&lt;script&gt;</svg>",
            "<svg><?xml version='1.0'?></svg>",
            "<svg/><!--",
            "<svg><g/ >",
        ] {
            assert!(check(svg).is_err());
        }
        let svg = "<svg><!--ok--><text id='x'>é &amp; y</text></svg>".as_bytes();
        assert_eq!(inspect(svg, LIMITS), Ok(()));
        for end in 0..svg.len() {
            assert!(inspect(&svg[..end], LIMITS).is_err());
        }
    }

    #[test]
    fn diagnostics_never_echo_private_content() {
        let svg =
            "<svg><title>private.svg</title><image href='https://example.test/private'/></svg>";
        assert_eq!(format!("{:?}", check(svg)), "Err(ExternalReference)");
        assert_eq!(
            format!("{:?}", check("<svg id='private")),
            "Err(MalformedSvg)"
        );
    }
}

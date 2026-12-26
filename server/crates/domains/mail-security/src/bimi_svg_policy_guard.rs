//! Offline admission of a static subset of SVG Tiny PS for BIMI logos.
//! Requires a title and geometry. No styles, links (even fragments), entity
//! references, foreign namespaces or processing instructions. A successful
//! check applies only to the supplied bytes and grants no certificate trust.
#![forbid(unsafe_code)]

pub use crate::bimi_vmc_policy::MAX_SVG_BYTES;

/// Count the root as one and include empty elements.
pub const MAX_XML_DEPTH: usize = 16;
const MAX_ATTRIBUTES: usize = 16;
const SPACE: [char; 4] = [' ', '\t', '\r', '\n'];

/// Deliberately carries no input, parser diagnostic or location.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SvgError {
    TooLarge,
    TooDeep,
    ResourceLimit,
    InvalidSvg,
}

use SvgError::InvalidSvg;

/// Validate one complete, uncompressed UTF-8 document. Cap the transport
/// separately while reading. No network, rendering or rewriting occurs here.
pub fn validate_svg(input: &[u8]) -> Result<(), SvgError> {
    if input.len() > MAX_SVG_BYTES {
        return Err(SvgError::TooLarge);
    }
    let xml = std::str::from_utf8(input).map_err(|_| InvalidSvg)?;
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    if xml.chars().any(forbidden) {
        return Err(InvalidSvg);
    }

    let mut stack = Vec::new();
    stack
        .try_reserve_exact(MAX_XML_DEPTH)
        .map_err(|_| SvgError::ResourceLimit)?;
    let mut attrs = Vec::new();
    attrs
        .try_reserve_exact(MAX_ATTRIBUTES)
        .map_err(|_| SvgError::ResourceLimit)?;
    let mut rest = xml;
    let mut root = false;
    let mut title = false;
    let mut title_text = false;
    let mut shape = false;

    // Count actual open elements. Delimiters in comments and CDATA
    // never touch the stack.
    while let Some((text, markup)) = rest.split_once('<') {
        let parent = stack.last().copied();
        if text.contains('&') || text.contains("]]>") {
            return Err(InvalidSvg);
        }
        if !text.trim_matches(SPACE).is_empty() {
            match parent {
                Some("title") => title_text |= !text.trim().is_empty(),
                Some("desc") => {}
                _ => return Err(InvalidSvg),
            }
        }

        if let Some(body) = markup.strip_prefix("!--") {
            let (comment, tail) = body.split_once("-->").ok_or(InvalidSvg)?;
            if comment.contains("--") || comment.ends_with('-') {
                return Err(InvalidSvg);
            }
            rest = tail;
            continue;
        }
        if let Some(body) = markup.strip_prefix("![CDATA[") {
            let (data, tail) = body.split_once("]]>").ok_or(InvalidSvg)?;
            match parent {
                Some("title") => title_text |= !data.trim().is_empty(),
                Some("desc") => {}
                _ => return Err(InvalidSvg),
            }
            rest = tail;
            continue;
        }
        if let Some(body) = markup.strip_prefix('?') {
            let (declaration, tail) = body.split_once("?>").ok_or(InvalidSvg)?;
            if rest.len() != xml.len() || !text.is_empty() {
                return Err(InvalidSvg);
            }
            let ("xml", fields) = declaration.split_once(SPACE).ok_or(InvalidSvg)? else {
                return Err(InvalidSvg);
            };
            attributes(fields, &mut attrs)?;
            if !valid_declaration(&attrs) {
                return Err(InvalidSvg);
            }
            rest = tail;
            continue;
        }

        // No admitted attribute needs markup, references or a literal '>'.
        let (tag, tail) = markup.split_once('>').ok_or(InvalidSvg)?;
        rest = tail;
        if tag.starts_with('!') || tag.contains(['<', '&']) {
            return Err(InvalidSvg);
        }
        if let Some(end) = tag.strip_prefix('/') {
            if stack.pop() != Some(end.trim_end_matches(SPACE)) {
                return Err(InvalidSvg);
            }
            continue;
        }
        if stack.len() >= MAX_XML_DEPTH {
            return Err(SvgError::TooDeep);
        }
        let empty = tag.ends_with('/');
        let tag = tag.strip_suffix('/').unwrap_or(tag);
        let (name, fields) = tag.split_once(SPACE).unwrap_or((tag, ""));
        attributes(fields, &mut attrs)?;
        match (parent, name) {
            (None, "svg") if !root && valid_root(&attrs) => root = true,
            (Some("svg"), "title") if !title && attrs.is_empty() => title = true,
            (Some("svg"), "desc") if attrs.is_empty() => {}
            (Some("svg" | "g"), _) if graphic(name, &attrs) => shape |= name != "g",
            _ => return Err(InvalidSvg),
        }
        if !empty {
            stack.push(name);
        }
    }
    if stack.is_empty() && title_text && shape && rest.trim_matches(SPACE).is_empty() {
        Ok(())
    } else {
        Err(InvalidSvg)
    }
}

fn forbidden(c: char) -> bool {
    (c.is_control() && !SPACE.contains(&c))
        || matches!(
            c,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2066}'..='\u{206f}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
        )
}

type Attribute<'a> = (&'a str, &'a str);

// Reuse the same bounded scratch space for every tag. The caller checks
// every name and value against its exact, case-sensitive allowlist.
fn attributes<'a>(mut fields: &'a str, attrs: &mut Vec<Attribute<'a>>) -> Result<(), SvgError> {
    attrs.clear();
    fields = fields.trim_start_matches(SPACE);
    while !fields.is_empty() {
        let (key, value) = fields.split_once('=').ok_or(InvalidSvg)?;
        let key = key.trim_end_matches(SPACE);
        if attrs.len() >= MAX_ATTRIBUTES || attrs.iter().any(|&(k, _)| k == key) {
            return Err(InvalidSvg);
        }
        let value = value.trim_start_matches(SPACE);
        let quote @ ('\'' | '"') = value.chars().next().ok_or(InvalidSvg)? else {
            return Err(InvalidSvg);
        };
        let (value, tail) = value
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(InvalidSvg)?;
        if !tail.is_empty() && !tail.starts_with(SPACE) {
            return Err(InvalidSvg);
        }
        attrs.push((key, value));
        fields = tail.trim_start_matches(SPACE);
    }
    Ok(())
}

fn valid_declaration(attrs: &[Attribute<'_>]) -> bool {
    let [("version", "1.0"), rest @ ..] = attrs else {
        return false;
    };
    let rest = match rest {
        [("encoding", encoding), tail @ ..] if encoding.eq_ignore_ascii_case("UTF-8") => tail,
        _ => rest,
    };
    matches!(rest, [] | [("standalone", "yes" | "no")])
}

fn valid_root(attrs: &[Attribute<'_>]) -> bool {
    attrs.contains(&("xmlns", "http://www.w3.org/2000/svg"))
        && attrs.contains(&("version", "1.2"))
        && attrs.contains(&("baseProfile", "tiny-ps"))
        && attrs.iter().any(|&(key, _)| key == "viewBox")
        && attrs.iter().all(|&(key, value)| match key {
            "xmlns" | "version" | "baseProfile" => true,
            "viewBox" => square(value),
            _ => paint(key, value),
        })
}

// Restrict decimals to 15 bytes so distinct dimensions cannot compare
// equal through f64 rounding. Exponents and non-finite values are excluded.
fn number(token: &str) -> Option<f64> {
    if token.len() > 15
        || !token
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'.' | b'+' | b'-'))
    {
        return None;
    }
    token.parse::<f64>().ok().filter(|n| n.abs() <= 1_000_000.0)
}

fn square(value: &str) -> bool {
    let mut fields = value.split(',').flat_map(|part| {
        let mut words = part.split_ascii_whitespace();
        // Keep an empty token for a leading, trailing or doubled comma.
        std::iter::once(words.next().unwrap_or("")).chain(words)
    });
    let [Some(_), Some(_), Some(w), Some(h)] =
        std::array::from_fn(|_| fields.next().and_then(number))
    else {
        return false;
    };
    w > 0.0 && w == h && fields.next().is_none()
}

fn paint(key: &str, value: &str) -> bool {
    match key {
        "fill" | "stroke" => {
            matches!(value, "none" | "black" | "white")
                || value.strip_prefix('#').is_some_and(|hex| {
                    matches!(hex.len(), 3 | 6) && hex.bytes().all(|b| b.is_ascii_hexdigit())
                })
        }
        "fill-rule" => matches!(value, "evenodd" | "nonzero"),
        "stroke-width" => number(value).is_some_and(|n| n >= 0.0),
        "opacity" | "fill-opacity" | "stroke-opacity" => {
            number(value).is_some_and(|n| (0.0..=1.0).contains(&n))
        }
        _ => false,
    }
}

fn graphic(name: &str, attrs: &[Attribute<'_>]) -> bool {
    let has = |key| attrs.iter().any(|&(k, _)| k == key);
    let complete = match name {
        "g" => true,
        "path" => has("d"),
        "circle" => has("r"),
        "ellipse" => has("rx") && has("ry"),
        "rect" => has("width") && has("height"),
        _ => false,
    };
    complete
        && attrs.iter().all(|&(key, value)| match (name, key) {
            ("path", "d") => path(value),
            ("rect", "x" | "y") | ("circle" | "ellipse", "cx" | "cy") => number(value).is_some(),
            ("rect", "width" | "height") | ("circle", "r") | ("rect" | "ellipse", "rx" | "ry") => {
                number(value).is_some_and(|n| n > 0.0)
            }
            _ => paint(key, value),
        })
}

// Each command consumes complete groups of decimal operands. A sign can
// separate adjacent operands without a comma or whitespace.
fn path(mut rest: &str) -> bool {
    rest = rest.trim_matches(SPACE);
    if !rest.starts_with(['M', 'm']) {
        return false;
    }
    while let Some(command) = rest.chars().next() {
        let arity = match command.to_ascii_uppercase() {
            'Z' => 0,
            'H' | 'V' => 1,
            'M' | 'L' | 'T' => 2,
            'S' | 'Q' => 4,
            'C' => 6,
            _ => return false,
        };
        let Some(tail) = rest.strip_prefix(command) else {
            return false;
        };
        rest = tail.trim_start_matches(SPACE);
        let mut first = true;
        loop {
            for _ in 0..arity {
                if !first {
                    rest = rest
                        .strip_prefix(',')
                        .unwrap_or(rest)
                        .trim_start_matches(SPACE);
                }
                first = false;
                let unsigned = rest.strip_prefix(['+', '-']).unwrap_or(rest);
                let tail = unsigned.trim_start_matches(|c: char| c.is_ascii_digit() || c == '.');
                let token = rest
                    .len()
                    .checked_sub(tail.len())
                    .and_then(|n| rest.get(..n));
                if token.and_then(number).is_none() {
                    return false;
                }
                rest = tail.trim_start_matches(SPACE);
            }
            if arity == 0 || rest.is_empty() || rest.starts_with(|c: char| c.is_ascii_alphabetic())
            {
                break;
            }
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOGO: &str = r##"<svg xmlns="http://www.w3.org/2000/svg" version="1.2" baseProfile="tiny-ps" viewBox="0 0 32 32"><title>Brand</title><g fill="#f80"><path d="M0 0L32 0L0 32Z"/></g></svg>"##;

    fn validate(xml: &str) -> Result<(), SvgError> {
        validate_svg(xml.as_bytes())
    }

    fn with_extra(extra: &str) -> String {
        LOGO.replace("</svg>", &format!("{extra}</svg>"))
    }

    #[test]
    fn admits_static_geometry_and_inert_metadata() {
        assert_eq!(validate(LOGO), Ok(()));
        let xml = with_extra(
            "<desc>Multi\r\nline\ttext</desc><rect width='1' height='2'/>\
             <circle r='1'/><ellipse rx='2' ry='3'></ellipse>",
        )
        .replace("Brand", "<![CDATA[A & B]]><!-- </svg> -->")
        .replace("0 0 32 32", "-1, 0, 32.0, 32");
        let declaration = "<?xml version='1.0' encoding='UTF-8' standalone='yes'?>";
        assert_eq!(
            validate(&format!("\u{feff}{declaration}\n<!--logo-->{xml}\n")),
            Ok(())
        );
    }

    #[test]
    fn checks_raw_bytes_before_decoding() {
        let mut padded = format!("{LOGO}{}", " ".repeat(MAX_SVG_BYTES - LOGO.len())).into_bytes();
        assert_eq!(validate_svg(&padded), Ok(()));
        padded.push(0xff);
        assert_eq!(validate_svg(&padded), Err(SvgError::TooLarge));
        assert_eq!(validate_svg(&[0xff]), Err(InvalidSvg));
        assert_eq!(validate(""), Err(InvalidSvg));
    }

    #[test]
    fn requires_one_complete_tiny_ps_document() {
        for bad in [
            LOGO.replace("tiny-ps", "tiny"),
            LOGO.replace("1.2", "1.1"),
            LOGO.replace("xmlns", "xmlns:svg"),
            LOGO.replace("http://www.w3.org/2000/svg", "urn:other"),
            LOGO.replace("viewBox", "width"),
            LOGO.replace("Brand", " \t"),
            LOGO.replace("<title>Brand</title>", ""),
            LOGO.replace("<title>", "<g><title>")
                .replace("</title>", "</title></g>"),
            LOGO.replace("</g>", "</svg>"),
            LOGO.replace("</svg>", ""),
            LOGO.replace("fill=", "fill='none' fill="),
            LOGO.replace("<g ", "<g fill='none'opacity='1' "),
            LOGO.replace(
                r##"<g fill="#f80"><path d="M0 0L32 0L0 32Z"/></g>"##,
                "<g/>",
            ),
            with_extra("<title>duplicate</title>"),
            format!("{LOGO}{LOGO}"),
            format!("{LOGO}trailing"),
        ] {
            assert_eq!(validate(&bad), Err(InvalidSvg));
        }
    }

    #[test]
    fn paths_require_bounded_complete_command_groups() {
        let check = |data: &str| validate(&LOGO.replace("M0 0L32 0L0 32Z", data));
        assert_eq!(check("m.5-2 1,2 H3 v4 C1,2 3,4 5,6 Q3 4 1 2z"), Ok(()));
        for bad in [
            "",
            "L1 1",
            "M0 0L1",
            "M0 0L1 1,",
            "M0 0z1",
            "M0 0C1 2 3",
            "M0 0L1,,2",
            "M0 0L1000001 1",
            "M0 0L1e99 2",
            "M0 0url(x)",
        ] {
            assert_eq!(check(bad), Err(InvalidSvg));
        }
    }

    #[test]
    fn requires_exactly_four_bounded_numbers_and_positive_square() {
        for bad in [
            "0 0 32",
            "0 0 1 1 1",
            "0 0 0 0",
            "0 0 -2 -2",
            "0 0 31 32",
            "0 0 1 1.0000000000000001",
            "0 0 NaN NaN",
            "0 0 inf inf",
            "NaN 0 1 1",
            "0 0 1e999 1e999",
            "0 0 1000001 1000001",
            "0,,0,1,1",
            "0 0 1 1,",
        ] {
            assert_eq!(validate(&LOGO.replace("0 0 32 32", bad)), Err(InvalidSvg));
        }
    }

    #[test]
    fn rejects_active_content_anywhere_including_namespaced_forms() {
        for element in [
            "<script/>",
            "<ScRiPt/>",
            "<svg:script/>",
            "<foreignObject/>",
            "<image/>",
            "<animate/>",
            "<animateMotion/>",
            "<animateTransform/>",
            "<set/>",
            "<style/>",
            "<use href='#local'/>",
            "<g xmlns='urn:other'/>",
            "<g onload='x'/>",
            "<g ONCLICK='x'/>",
            "<g a:onfocus='x'/>",
            "<g style='fill:url(//example.org)'/>",
            "<g xml:base='https://example.org/'/>",
            "<g fill='url(https://example.org/paint)'/>",
            "<g stroke='u&#114;l(x)'/>",
        ] {
            assert_eq!(
                validate(&LOGO.replace("</g>", &format!("{element}</g>"))),
                Err(InvalidSvg)
            );
        }
        for key in ["href", "xlink:href", "other:href", "HREF"] {
            for value in [
                "javascript:x",
                " data:x",
                "http://example.org",
                "//example.org",
                "#x",
            ] {
                let xml = LOGO.replace("<path ", &format!("<path {key}='{value}' "));
                assert_eq!(validate(&xml), Err(InvalidSvg));
            }
        }
    }

    #[test]
    fn rejects_declarations_references_and_unsafe_text() {
        for prefix in [
            "<!DOCTYPE svg>",
            "<!DOCTYPE svg [<!ENTITY x 'x'>]>",
            "<!ENTITY x SYSTEM 'https://example.org'>",
            "<?xml-stylesheet href='x'?>",
            "<?xml version='1.0' encoding='UTF-16'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
        ] {
            assert_eq!(validate(&format!("{prefix}{LOGO}")), Err(InvalidSvg));
        }
        for text in [
            "&x;",
            "&#x202e;",
            "a\0b",
            "a\u{85}b",
            "a\u{061c}",
            "a\u{2028}",
            "a\u{2029}",
            "a\u{202e}",
            "a\u{2066}",
            "a]]>b",
        ] {
            assert_eq!(validate(&LOGO.replace("Brand", text)), Err(InvalidSvg));
        }
    }

    #[test]
    fn delimiters_cannot_overlap_or_hide_following_markup() {
        for bad in [
            "<!-->",
            "<!--->",
            "<!-- -- -->",
            "<??>",
            "<?>",
            "<![CDATA[]]>",
            "<!----><script/>",
            "<!--></g>--><script/>",
            "<!--<g/>--><image/>",
            "<?xml version='1.0'?>",
        ] {
            assert_eq!(validate(&with_extra(bad)), Err(InvalidSvg));
        }
        let xml = LOGO.replace("Brand", "<![CDATA[Brand]]><script/>");
        assert_eq!(validate(&xml), Err(InvalidSvg));
    }

    #[test]
    fn depth_includes_empty_elements_and_ignores_fake_closers() {
        let nested = |groups: usize| {
            let open = "<g><!--></g>-->".repeat(groups);
            let close = "</g>".repeat(groups);
            with_extra(&format!("{open}<circle r='1'/>{close}"))
        };
        assert_eq!(validate(&nested(MAX_XML_DEPTH - 2)), Ok(()));
        assert_eq!(validate(&nested(MAX_XML_DEPTH - 1)), Err(SvgError::TooDeep));
        assert_eq!(validate(&nested(MAX_XML_DEPTH)), Err(SvgError::TooDeep));
    }

    #[test]
    fn errors_do_not_disclose_logo_content() {
        let result = validate(&with_extra("<private-brand/>"));
        assert_eq!(format!("{result:?}"), "Err(InvalidSvg)");
    }
}

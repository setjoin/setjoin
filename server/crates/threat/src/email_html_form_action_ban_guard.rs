//! Offline form screening for one complete, transfer-decoded UTF-8 email body.
//! Supply the original bytes before HTML reference expansion. Withhold incomplete
//! input and all denials. A pass still requires separate active-content screening
//! and sanitization before display. No URL is resolved or fetched.
#![forbid(unsafe_code)]

pub const MAX_BYTES: usize = 1_048_576;
pub const MAX_ELEMENTS: usize = 16_384;

/// Inclusive budgets. Each start tag costs one element, including void elements.
/// Text, comments, the doctype and end tags are bounded by the byte budget.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_elements: usize,
}

/// Fixed internal reasons only. Never echo message content or parser errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    ByteLimit,
    ElementLimit,
    Capacity,
    InvalidEncoding,
    MalformedHtml,
    Obfuscation,
    Form,
    Action,
    PasswordInput,
    LegacyControl,
    Base,
}

use Denial::{MalformedHtml, Obfuscation};

/// Screen fragments without repairing malformed tokens. The strict profile
/// rejects controls (including line breaks), ambiguous markup and hidden text.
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
        return Err(Obfuscation);
    }
    if rest.trim_ascii().is_empty() {
        return Err(MalformedHtml);
    }

    let mut scratch = String::new();
    scratch
        .try_reserve(rest.len())
        .map_err(|_| Denial::Capacity)?;
    let mut remaining = limits.max_elements;
    while let Some((text, tag)) = rest.split_once('<') {
        decode(text, &mut scratch)?;
        if let Some(comment) = tag.strip_prefix("!--") {
            let (body, tail) = comment.split_once("-->").ok_or(MalformedHtml)?;
            if body.starts_with(['>', '-']) || body.contains("--") || body.contains('<') {
                return Err(MalformedHtml);
            }
            decode(body, &mut scratch)?;
            rest = tail;
        } else if let Some(declaration) = tag.strip_prefix('!') {
            let (kind, tail) = declaration.split_once('>').ok_or(MalformedHtml)?;
            if !kind.trim_ascii_end().eq_ignore_ascii_case("doctype html") {
                return Err(MalformedHtml);
            }
            rest = tail;
        } else if let Some(end) = tag.strip_prefix('/') {
            let (name, tail) = end_tag(end)?;
            check_element(local(name))?;
            rest = tail;
        } else {
            remaining = remaining.checked_sub(1).ok_or(Denial::ElementLimit)?;
            let (name, fields) = take_name(tag)?;
            let element = local(name);
            check_element(element)?;
            rest = attributes(fields, element, &mut scratch)?;
            if one_of(element, &["style", "title", "textarea"]) {
                // In RAWTEXT/RCDATA, a comment opener is just text. A closing
                // tag inside it could expose following markup to the browser.
                let (body, end) = rest.split_once('<').ok_or(MalformedHtml)?;
                let (close, tail) = end_tag(end.strip_prefix('/').ok_or(Obfuscation)?)?;
                if !close.eq_ignore_ascii_case(name) {
                    return Err(MalformedHtml);
                }
                decode(body, &mut scratch)?;
                if element.eq_ignore_ascii_case("style") && scratch.contains("/*") {
                    return Err(Obfuscation);
                }
                rest = tail;
            }
        }
    }
    decode(rest, &mut scratch)
}

fn one_of(name: &str, choices: &[&str]) -> bool {
    choices.iter().any(|s| name.eq_ignore_ascii_case(s))
}

fn check_element(name: &str) -> Result<(), Denial> {
    if name.eq_ignore_ascii_case("form") {
        return Err(Denial::Form);
    }
    if name.eq_ignore_ascii_case("base") {
        return Err(Denial::Base);
    }
    if one_of(name, &["isindex", "keygen"]) {
        return Err(Denial::LegacyControl);
    }
    // Other tokenizer modes are outside the supported mail subset.
    if one_of(
        name,
        &[
            "script",
            "xmp",
            "iframe",
            "noembed",
            "noframes",
            "noscript",
            "plaintext",
        ],
    ) {
        return Err(Obfuscation);
    }
    Ok(())
}

fn local(name: &str) -> &str {
    name.rsplit_once(':').map_or(name, |(_, suffix)| suffix)
}

// Parse on the wire spelling. References in names or between attributes
// are invalid, and a decoded quote or '>' cannot hide the next attribute.
fn take_name(input: &str) -> Result<(&str, &str), Denial> {
    if !input.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return Err(MalformedHtml);
    }
    let len = input
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
        .count();
    let (name, rest) = input.split_at_checked(len).ok_or(MalformedHtml)?;
    if local(name).is_empty() {
        return Err(MalformedHtml);
    }
    Ok((name, rest))
}

fn end_tag(input: &str) -> Result<(&str, &str), Denial> {
    let (name, rest) = take_name(input)?;
    Ok((
        name,
        rest.trim_ascii_start()
            .strip_prefix('>')
            .ok_or(MalformedHtml)?,
    ))
}

fn attributes<'a>(
    mut rest: &'a str,
    element: &str,
    scratch: &mut String,
) -> Result<&'a str, Denial> {
    loop {
        let next = rest.trim_ascii_start();
        if let Some(tail) = next.strip_prefix('>').or_else(|| next.strip_prefix("/>")) {
            return Ok(tail);
        }
        if next.len() == rest.len() {
            return Err(MalformedHtml);
        }
        let (name, tail) = take_name(next)?;
        let key = local(name);
        if one_of(key, &["action", "formaction"]) {
            return Err(Denial::Action);
        }
        if key.eq_ignore_ascii_case("srcdoc") {
            return Err(Obfuscation);
        }
        let Some(value) = tail.trim_ascii_start().strip_prefix('=') else {
            // Arbitrary bare words could be pieces of a split tag or key.
            if !one_of(
                name,
                &[
                    "autofocus",
                    "checked",
                    "disabled",
                    "download",
                    "hidden",
                    "inert",
                    "ismap",
                    "itemscope",
                    "multiple",
                    "open",
                    "readonly",
                    "required",
                    "selected",
                ],
            ) {
                return Err(MalformedHtml);
            }
            rest = tail;
            continue;
        };
        let value = value.trim_ascii_start();
        let quoted = value.starts_with(['\'', '"']);
        let (raw, tail) = take_value(value)?;
        decode(raw, scratch)?;
        if element.eq_ignore_ascii_case("input") && key.eq_ignore_ascii_case("type") {
            // Check every occurrence, including duplicates and an unquoted
            // trailing slash that HTML can absorb into the value.
            scratch.retain(|c| c != ' ');
            let kind = scratch.strip_suffix('/').unwrap_or(scratch);
            if kind.eq_ignore_ascii_case("password") {
                return Err(Denial::PasswordInput);
            }
            if kind.is_empty() || !kind.bytes().all(|b| b.is_ascii_alphabetic() || b == b'-') {
                return Err(Obfuscation);
            }
        } else if !quoted && scratch.contains([' ', '"', '\'', '<', '>']) {
            return Err(Obfuscation);
        }
        rest = tail;
    }
}

fn take_value(input: &str) -> Result<(&str, &str), Denial> {
    let (raw, rest) = match input.chars().next() {
        Some(quote @ ('\'' | '"')) => input
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(MalformedHtml)?,
        _ => {
            let end = input.find([' ', '>']).ok_or(MalformedHtml)?;
            let (value, tail) = input.split_at_checked(end).ok_or(MalformedHtml)?;
            if value.is_empty() || value.contains(['\'', '"', '\x60', '=']) {
                return Err(MalformedHtml);
            }
            (value, tail)
        }
    };
    if raw.contains('<') {
        return Err(Obfuscation);
    }
    Ok((raw, rest))
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c.is_whitespace() && c != ' ')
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

// Numeric references may omit the semicolon. Reject unknown named references
// while preserving literal ampersands in prose and query strings.
fn reference(input: &str) -> Result<(char, &str), Denial> {
    if let Some(number) = input.strip_prefix('#') {
        let (digits, radix) = number
            .strip_prefix(['x', 'X'])
            .map_or((number, 10), |s| (s, 16));
        let mut chars = digits.chars();
        let mut code = 0_u32;
        while let Some(digit) = chars.clone().next().and_then(|c| c.to_digit(radix)) {
            chars.next();
            code = code
                .checked_mul(radix)
                .and_then(|n| n.checked_add(digit))
                .ok_or(Obfuscation)?;
        }
        let tail = chars.as_str();
        let c = char::from_u32(code)
            .filter(|&c| !forbidden(c))
            .ok_or(Obfuscation)?;
        return Ok((c, tail.strip_prefix(';').unwrap_or(tail)));
    }
    let tail = input.trim_start_matches(|c: char| c.is_ascii_alphanumeric());
    let Some(rest) = tail.strip_prefix(';') else {
        return Ok(('&', input));
    };
    let (name, _) = input.split_once(';').ok_or(Obfuscation)?;
    let c = match name {
        "amp" | "AMP" => '&',
        "lt" | "LT" => '<',
        "gt" | "GT" => '>',
        "quot" | "QUOT" => '"',
        "apos" => '\'',
        "colon" => ':',
        "sol" => '/',
        "equals" => '=',
        "copy" | "COPY" => '©',
        "reg" | "REG" => '®',
        _ => return Err(Obfuscation),
    };
    Ok((c, rest))
}

fn decode(part: &str, scratch: &mut String) -> Result<(), Denial> {
    scratch.clear();
    let mut rest = part;
    while let Some((plain, entity)) = rest.split_once('&') {
        let (c, tail) = reference(entity)?;
        // Each accepted reference consumes at least as many bytes as it
        // emits. The single reservation covers even a body of references.
        scratch.push_str(plain);
        scratch.push(c);
        rest = tail;
    }
    scratch.push_str(rest);
    // Check the assembled span for nested references and encoded markup.
    // Legacy names can match a prefix even without a trailing semicolon.
    if scratch.split('&').skip(1).any(|tail| {
        tail.starts_with('#')
            || ["lt", "LT", "amp", "AMP", "nbsp", "shy"]
                .iter()
                .any(|name| tail.starts_with(name))
            || tail
                .trim_start_matches(|c: char| c.is_ascii_alphanumeric())
                .starts_with(';')
    }) || scratch.split('<').skip(1).any(|tail| {
        tail.trim_ascii_start()
            .starts_with(|c: char| c.is_ascii_alphabetic() || matches!(c, '/' | '!' | '?'))
    }) {
        return Err(Obfuscation);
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
    fn accepts_static_mail_and_unrelated_words() {
        assert_eq!(
            check(concat!(
                "<!doctype html><!-- greeting --><html><head><title>Update</title>",
                "<STYLE media='screen'>p { color: blue }</style></head><body>",
                "<p title='2 > 1 &amp; 3 &quot; 4'>Résumé &#x4e2d; &lt; 3</p>",
                "<a href='https://example.test/?action=view&amp;b=2'>Reset password</a>",
                "<img src='cid:logo'><input disabled type=text value='password' />",
                "<input type=checkbox checked><button data-action='save' type='button'>",
                "Form</button><baseball></baseball><format></format></body></html>"
            )),
            Ok(())
        );
    }

    #[test]
    fn blocks_controls_and_all_targets_regardless_of_destination() {
        for html in [
            "<form>",
            "<FoRm/>",
            "<form method=post>",
            "<x:form>",
            "</FORM>",
        ] {
            assert_eq!(check(html), Err(Denial::Form));
        }
        for html in ["<base>", "<BASE target='_blank'>", "<x:base href='/'>"] {
            assert_eq!(check(html), Err(Denial::Base));
        }
        for html in ["<IsIndex>", "<KEYGEN disabled>", "<x:keygen/>"] {
            assert_eq!(check(html), Err(Denial::LegacyControl));
        }
        for html in [
            "<button formaction>",
            "<button FORMAction = ''>",
            "<button action=/local>",
            "<input type=submit formaction='https://example.test/send'>",
            "<div x:action='#'>",
            "<a title='>&quot;&#62;' AcTiOn = 'relative'>",
            "<button title=\"&#34; >\" formaction=//example.test>",
        ] {
            assert_eq!(check(html), Err(Denial::Action));
        }
    }

    #[test]
    fn checks_every_input_type_after_decoding() {
        for html in [
            "<input type=password>",
            "<INPUT TYPE=PaSsWoRd/>",
            "<input disabled type = ' p a s s w o r d '>",
            "<input title='>' type=text TYPE=\"password\">",
            "<input type='pass&#32;word'>",
            "<input type=p&#97ss&#x77ord>",
            "<x:input x:type='&#000112;as&#x73;word'>",
        ] {
            assert_eq!(check(html), Err(Denial::PasswordInput));
        }
    }

    #[test]
    fn rejects_splits_and_references_at_every_keyword_position() {
        for (before, word, after) in [
            ("<", "form", ">"),
            ("<", "isindex", ">"),
            ("<", "keygen", ">"),
            ("<", "base", ">"),
            ("<", "input", " type=password>"),
            ("<input ", "type", "=password>"),
            ("<input type=", "password", ">"),
            ("<button ", "formaction", "=''>"),
            ("<div ", "action", "=''>"),
        ] {
            for (index, byte) in word.bytes().enumerate() {
                let (left, right) = word.split_at(index);
                let suffix = &right[1..];
                for entity in [format!("&#{byte};"), format!("&#X{byte:X};")] {
                    assert!(check(&format!("{before}{left}{entity}{suffix}{after}")).is_err());
                }
                if index != 0 {
                    for gap in [" ", "   ", "\t", "\r\n", "&Tab;", "&#32;", "<!-- -->"] {
                        assert!(check(&format!("{before}{left}{gap}{right}{after}")).is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn rejects_encoded_markup_and_ambiguous_references() {
        for html in [
            "&lt;f o r m&gt;",
            "&amp;ltform&gt;",
            "&#38;lt&#102;orm&gt;",
            "&#38;nbsp",
            "&#60;&#105;nput type=password&#62;",
            "<button formaction&equals;send>",
            "<input type=&quot;password&quot;>",
            "<input type='pass&amp;#119;ord'>",
            "<p title='&#38;&#35;60;form&gt;'>",
            "<iframe srcdoc='&lt;form&gt;'>",
            "<input type=pass/**/word>",
            "<input type='pass<!-- -->word'>",
            "<button title=x&#32;formaction=send>",
            "&#;",
            "&#x;",
            "&#xD800;",
            "&#1114112;",
            "&#4294967296;",
            "&unknown;",
            "&nbsp;",
            "&lrm;",
            "&ZeroWidthSpace;",
        ] {
            assert!(check(html).is_err());
        }
    }

    #[test]
    fn comments_cannot_hide_markup_or_escape_raw_text() {
        for html in [
            "<!--><form>-->",
            "<!-- --!><base> -->",
            "<!-- <input type=password> -->",
            "<!-- &lt;form&gt; -->",
            "<style><!-- safe --></style>",
            "<style>/* hidden */</style>",
            "<style><!--</STYLE><form>--></style>",
            "<style/><!--</style><input type=password>-->",
            "<style>p{color:blue}</style><form>",
            "<style>&lt;!--</style>",
            "<textarea><!--</textarea><form>-->",
            "<title><!--</title><base>-->",
            "<script><!--</script><form>-->",
            "<xmp><!--</xmp><keygen>-->",
            "<noscript><!--</noscript><form>-->",
        ] {
            assert!(check(html).is_err());
        }
    }

    #[test]
    fn rejects_controls_and_invisibles_raw_and_encoded() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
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
        ]) {
            assert_eq!(check(&format!("a{c}b")), Err(Obfuscation));
            assert_eq!(
                check(&format!("<p title='a&#{};b'>", u32::from(c))),
                Err(Obfuscation)
            );
            assert_eq!(
                check(&format!("<!--&#x{:x};-->", u32::from(c))),
                Err(Obfuscation)
            );
        }
    }

    #[test]
    fn inclusive_budgets_precede_decoding_and_never_clamp() {
        for max_bytes in [0, MAX_BYTES + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    b"\xff",
                    Limits {
                        max_bytes,
                        ..LIMITS
                    }
                ),
                Err(Denial::InvalidLimits)
            );
        }
        for max_elements in [0, MAX_ELEMENTS + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    b"\xff",
                    Limits {
                        max_elements,
                        ..LIMITS
                    }
                ),
                Err(Denial::InvalidLimits)
            );
        }
        let small = Limits {
            max_bytes: 2,
            max_elements: 1,
        };
        assert_eq!(inspect("é".as_bytes(), small), Ok(()));
        assert_eq!(inspect(b"ok\xff", small), Err(Denial::ByteLimit));
        assert_eq!(inspect(b"\xff", small), Err(Denial::InvalidEncoding));
        let one = Limits {
            max_elements: 1,
            ..LIMITS
        };
        assert_eq!(inspect(b"<!doctype html><p><!--ok--></p>", one), Ok(()));
        assert_eq!(inspect(b"<br><img>", one), Err(Denial::ElementLimit));
        let mut body = "a".repeat(MAX_BYTES);
        assert_eq!(check(&body), Ok(()));
        body.push('b');
        assert_eq!(check(&body), Err(Denial::ByteLimit));
        let mut elements = "<p><!--ok--></p>".repeat(MAX_ELEMENTS);
        assert_eq!(check(&elements), Ok(()));
        elements.push_str("<br/>");
        assert_eq!(check(&elements), Err(Denial::ElementLimit));
    }

    #[test]
    fn malformed_tokens_fail_closed_and_diagnostics_are_fixed() {
        for html in [
            "",
            " ",
            "<",
            "<!--",
            "<a title='x",
            "<a href=>",
            "<a title='x'id=y>",
            "<style>p{}",
            "<!unknown>",
            "</p x>",
            "<input/type=password>",
        ] {
            assert_eq!(check(html), Err(MalformedHtml));
        }
        let html = "<p>private body</p><button title='private header' formaction='https://example.test/?private'>";
        assert_eq!(format!("{:?}", check(html)), "Err(Action)");
    }
}

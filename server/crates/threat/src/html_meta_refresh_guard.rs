//! Offline redirect screening for a complete transfer-decoded HTML body or attachment.
//! Pass the original UTF-8 bytes before expanding HTML references. Withhold on
//! incomplete input or any error. This scans tags in fragments independently,
//! without rendering, resolving links, or authorizing release from quarantine.
//! Unsupported named references, ambiguous syntax and inline markup in
//! attributes fail closed. A pass still requires separate active-content
//! and sanitization checks.
#![forbid(unsafe_code)]

use crate::url_detonation_quota_guard::MAX_URL_BYTES;
use reqwest::Url;

pub const MAX_BYTES: usize = 1_048_576;
pub const MAX_TAGS: usize = 16_384;

/// Inclusive limits. Start tags, end tags, comments and doctypes each cost one.
#[derive(Clone, Copy)]
pub struct Limits {
    pub max_bytes: usize,
    pub max_tags: usize,
}

/// Internal diagnostics never carry input, URLs, filenames or parser errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidLimits,
    ByteLimit,
    TagLimit,
    Capacity,
    InvalidEncoding,
    MalformedHtml,
    Obfuscation,
    MetaRefresh,
    BaseHref,
    ScriptSource,
    UnsafeFormAction,
    UnsafeUri,
}

/// Reject all refresh directives, base URL overrides and script sources.
/// Explicit form targets (including submitter overrides) must be absolute
/// HTTPS URLs with DNS hosts and no user information.
pub fn inspect(bytes: &[u8], limits: Limits) -> Result<(), Denial> {
    if !(1..=MAX_BYTES).contains(&limits.max_bytes) || !(1..=MAX_TAGS).contains(&limits.max_tags) {
        return Err(Denial::InvalidLimits);
    }
    if bytes.len() > limits.max_bytes {
        return Err(Denial::ByteLimit);
    }
    let mut rest = std::str::from_utf8(bytes).map_err(|_| Denial::InvalidEncoding)?;
    if rest.trim_ascii().is_empty() {
        return Err(Denial::MalformedHtml);
    }
    if rest.chars().any(forbidden) {
        return Err(Denial::Obfuscation);
    }

    let mut scratch = String::new();
    scratch
        .try_reserve(rest.len())
        .map_err(|_| Denial::Capacity)?;
    let mut remaining = limits.max_tags;
    while let Some((text, tag)) = rest.split_once('<') {
        decode(text, &mut scratch)?;
        remaining = remaining.checked_sub(1).ok_or(Denial::TagLimit)?;
        if let Some(comment) = tag.strip_prefix("!--") {
            let (body, tail) = comment.split_once("-->").ok_or(Denial::MalformedHtml)?;
            if body.starts_with(['>', '-']) || body.contains("--") || body.contains('<') {
                return Err(Denial::MalformedHtml);
            }
            rest = tail;
        } else if let Some(declaration) = tag.strip_prefix('!') {
            let (kind, tail) = declaration.split_once('>').ok_or(Denial::MalformedHtml)?;
            if !kind.trim_ascii_end().eq_ignore_ascii_case("doctype html") {
                return Err(Denial::MalformedHtml);
            }
            rest = tail;
        } else if let Some(end) = tag.strip_prefix('/') {
            let (_, tail) = take_name(end)?;
            rest = tail
                .trim_ascii_start()
                .strip_prefix('>')
                .ok_or(Denial::MalformedHtml)?;
        } else {
            let (element, tail) = take_name(tag)?;
            rest = attributes(tail, element, &mut scratch)?;
        }
    }
    decode(rest, &mut scratch)
}

// Keep delimiters in the original input. In particular, decoded quotes and
// greater-than signs must never change which attributes are inspected.
fn take_name(input: &str) -> Result<(&str, &str), Denial> {
    if !input.starts_with(|c: char| c.is_ascii_alphabetic()) {
        return Err(Denial::MalformedHtml);
    }
    let len = input
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b':' | b'.'))
        .count();
    let (name, tail) = input.split_at_checked(len).ok_or(Denial::MalformedHtml)?;
    let local = name.rsplit_once(':').map_or(name, |(_, local)| local);
    if local.is_empty() {
        return Err(Denial::MalformedHtml);
    }
    Ok((local, tail))
}

// Refuse stray words such as the pieces of a whitespace-split tag or
// attribute name. Keep ordinary HTML boolean attributes usable.
fn boolean_attribute(key: &str) -> bool {
    [
        "allowfullscreen",
        "async",
        "autofocus",
        "autoplay",
        "checked",
        "controls",
        "default",
        "defer",
        "disabled",
        "download",
        "formnovalidate",
        "hidden",
        "inert",
        "ismap",
        "itemscope",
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
    ]
    .iter()
    .any(|s| key.eq_ignore_ascii_case(s))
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
            return Err(Denial::MalformedHtml);
        }
        let (key, tail) = take_name(next)?;
        if element.eq_ignore_ascii_case("base") && key.eq_ignore_ascii_case("href") {
            return Err(Denial::BaseHref);
        }
        if element.eq_ignore_ascii_case("script")
            && (key.eq_ignore_ascii_case("src") || key.eq_ignore_ascii_case("href"))
        {
            return Err(Denial::ScriptSource);
        }
        if key.eq_ignore_ascii_case("srcdoc") {
            return Err(Denial::Obfuscation);
        }
        let action = (element.eq_ignore_ascii_case("form") && key.eq_ignore_ascii_case("action"))
            || key.eq_ignore_ascii_case("formaction");
        let directive =
            element.eq_ignore_ascii_case("meta") && key.eq_ignore_ascii_case("http-equiv");
        let Some(value) = tail.trim_ascii_start().strip_prefix('=') else {
            if !boolean_attribute(key) {
                return Err(Denial::MalformedHtml);
            }
            rest = tail;
            continue;
        };
        let (raw, tail) = take_value(value.trim_ascii_start())?;
        decode(raw, scratch)?;
        if directive {
            let has_control = scratch.chars().any(char::is_control);
            scratch.retain(|c| !c.is_ascii_whitespace());
            let token = scratch.strip_suffix('/').unwrap_or(scratch);
            if token.eq_ignore_ascii_case("refresh") {
                return Err(Denial::MetaRefresh);
            }
            if has_control
                || token.is_empty()
                || !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            {
                return Err(Denial::Obfuscation);
            }
        } else if action {
            check_action(scratch)?;
        } else if scratch.chars().any(char::is_control) {
            return Err(Denial::Obfuscation);
        }
        rest = tail;
    }
}

fn take_value(input: &str) -> Result<(&str, &str), Denial> {
    let (value, tail) = match input.chars().next() {
        Some(quote @ ('\'' | '"')) => input
            .strip_prefix(quote)
            .and_then(|s| s.split_once(quote))
            .ok_or(Denial::MalformedHtml)?,
        _ => {
            let end = input
                .find(|c: char| c.is_ascii_whitespace() || c == '>')
                .ok_or(Denial::MalformedHtml)?;
            let (value, tail) = input.split_at_checked(end).ok_or(Denial::MalformedHtml)?;
            if value.is_empty() || value.contains(['\'', '"', '\x60']) {
                return Err(Denial::MalformedHtml);
            }
            (value, tail)
        }
    };
    // Never erase comments inside attributes. Doing so can manufacture a
    // valid HTTPS target from a value the browser interprets differently.
    if value.contains('<') {
        return Err(Denial::Obfuscation);
    }
    Ok((value, tail))
}

fn check_action(raw: &str) -> Result<(), Denial> {
    let deny = Denial::UnsafeFormAction;
    if raw.len() > MAX_URL_BYTES
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.contains(['\\', '"', '<', '>', '^', '\x60', '{', '|', '}'])
    {
        return Err(deny);
    }
    let (scheme, rest) = raw.split_once("://").ok_or(deny)?;
    let authority = rest.split(['/', '?', '#']).next().ok_or(deny)?;
    // Check before URL normalization can discard empty userinfo or extra slashes.
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
        || authority.ends_with(':')
    {
        return Err(deny);
    }
    check_escapes(raw)?;
    // reqwest re-exports url::Url. HTTPS uses the same special-host parser as
    // url::Host::parse. domain() excludes IPv6 and all legacy IPv4 spellings.
    let url = Url::parse(raw).map_err(|_| deny)?;
    let host = url.domain().ok_or(deny)?;
    if url.port() == Some(0)
        || !url.username().is_empty()
        || url.password().is_some()
        || host.len() > 253
        || !host.contains('.')
        || host.split('.').any(|label| {
            !(1..=63).contains(&label.len())
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(deny);
    }
    Ok(())
}

// Check escaped text separately so encoded delimiters never change URL parsing.
fn check_escapes(raw: &str) -> Result<(), Denial> {
    let Some((_, suffix)) = raw.split_once('%') else {
        return Ok(());
    };
    let deny = Denial::UnsafeFormAction;
    let mut bytes = Vec::new();
    bytes
        .try_reserve(suffix.len())
        .map_err(|_| Denial::Capacity)?;
    for part in suffix.split('%') {
        let (pair, rest) = part.split_at_checked(2).ok_or(deny)?;
        if !pair.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(deny);
        }
        bytes.push(u8::from_str_radix(pair, 16).map_err(|_| deny)?);
        bytes.extend_from_slice(rest.as_bytes());
    }
    let text = std::str::from_utf8(&bytes).map_err(|_| deny)?;
    if text
        .chars()
        .any(|c| forbidden(c) || c.is_control() || c == '\\')
    {
        return Err(deny);
    }
    Ok(())
}

// ASCII layout whitespace is valid between tags and attributes. Reject all
// other controls, non-ASCII spaces and invisible format characters.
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

// Numeric references can omit the semicolon. Accept a limited set of named
// references and ordinary raw ampersands in query strings.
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
                .ok_or(Denial::Obfuscation)?;
        }
        let tail = chars.as_str();
        let c = char::from_u32(code).ok_or(Denial::Obfuscation)?;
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
        "commat" => '@',
        "equals" => '=',
        "semi" => ';',
        "Tab" => '\t',
        "NewLine" => '\n',
        "copy" | "COPY" => '©',
        "reg" | "REG" => '®',
        _ => return Err(Denial::Obfuscation),
    };
    Ok((c, rest))
}

fn decode(part: &str, scratch: &mut String) -> Result<(), Denial> {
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
        // No accepted reference grows in UTF-8. One reservation covers all parts.
        scratch.push(c);
    }
    // Inspect the assembled text for nested references without expanding
    // another layer, even when the reference itself came from several parts.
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
    check_schemes(scratch)
}

// Match at word boundaries, including inside CSS url(), srcset lists and
// refresh content. Do not mistake a label such as "metadata:" for a URI.
fn check_schemes(text: &str) -> Result<(), Denial> {
    for (offset, first) in text.char_indices() {
        let scheme = match first.to_ascii_lowercase() {
            'd' => "data:",
            'j' => "javascript:",
            'v' => "vbscript:",
            'f' => "file:",
            _ => continue,
        };
        let (before, rest) = text.split_at_checked(offset).ok_or(Denial::MalformedHtml)?;
        if before.ends_with(|c: char| c.is_ascii_alphanumeric()) {
            continue;
        }
        let mut chars = rest.chars().filter(|c| !c.is_ascii_whitespace());
        if scheme
            .chars()
            .all(|c| chars.next().is_some_and(|v| v.eq_ignore_ascii_case(&c)))
        {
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
        max_tags: MAX_TAGS,
    };

    fn check(html: &str) -> Result<(), Denial> {
        inspect(html.as_bytes(), LIMITS)
    }

    #[test]
    fn static_mail_and_explicit_https_forms_pass() {
        assert_eq!(check(concat!(
            "<!doctype html>\r\n<!-- greeting --><html><head>",
            "<meta charset=utf-8><meta http-equiv='Content-Type' content='text/html'>",
            "<base target='_blank'></head><body>\n",
            "<p title='2 > 1 &amp; 3 &quot; 4'>Metadata: résumé &#x4e2d;</p>",
            "<a href='https://example.test/?a=1&amp;b=2'>Refresh</a>",
            "<img src='cid:logo' data-src='images/icon.png'>",
            "<form method=post action='HTTPS&colon;&sol;&sol;mail.example.test:443/a%20b?x=1&amp;y=2'>",
            "<input disabled><button formaction=https://other.test/send>Go</button>",
            "</form></body></html>"
        )), Ok(()));
    }

    #[test]
    fn refresh_is_independent_of_order_delay_case_and_encoding() {
        for html in [
            "<meta http-equiv=refresh>",
            "<meta http-equiv=refresh/>",
            "<MeTa content='3600;url=/next' HTTP-EQUIV = ' ReFreSh ' />",
            "<meta\nhttp-equiv\t=\r\n\"r&#101;f&#x72;es&#104;\">",
            "<meta title='>&quot;' http-equiv='re&Tab;f re&NewLine;sh'>",
            "<meta http-equiv=&#114efresh>",
            "<meta http-equiv=other HTTP-EQUIV=refresh>",
            "<!-- ok --><meta content='>' http-equiv='refresh'>",
        ] {
            assert_eq!(check(html), Err(Denial::MetaRefresh));
        }
    }

    #[test]
    fn refuses_split_syntax_ambiguous_comments_and_nested_references() {
        for html in [
            "<me<!-- -->ta http-equiv=refresh>",
            "<m e t a http-equiv=refresh>",
            "<scr ipt src='https://example.test/code.js'>",
            "<ba se href='https://example.test/'>",
            "<meta<!--gap-->http-equiv=refresh>",
            "<meta http-<!-- -->equiv=refresh>",
            "<meta http- equiv=refresh>",
            "<meta http-equiv='re<!--hi-->fresh'>",
            "<meta http-equiv='re/**/fresh'>",
            "<meta http-equiv=re fresh>",
            "<meta http-equiv='re&amp;#102;resh'>",
            "<m&#101;ta http-equiv=refresh>",
            "<meta http&#45;equiv=refresh>",
            "&lt;meta http-equiv=refresh&gt;",
            "<!--><meta http-equiv=refresh>-->",
            "<!-- --!><base href=x> -->",
            "<a href='java<!-- -->script:x'>",
            "<a href='javascript&#38;&#99;olon;x'>",
            "<iframe srcdoc='&lt;meta http-equiv=refresh&gt;'>",
        ] {
            assert!(check(html).is_err());
        }
    }

    #[test]
    fn blocks_base_and_script_sources_including_empty_and_namespaced() {
        for html in [
            "<base href>",
            "<BASE target=x HrEf = 'https://example.test/'>",
        ] {
            assert_eq!(check(html), Err(Denial::BaseHref));
        }
        for html in [
            "<script src=''></script>",
            "<ScRiPt type=module SRC=https://example.test/a.js>",
            "<svg:script xlink:href='source.js'/>",
        ] {
            assert_eq!(check(html), Err(Denial::ScriptSource));
        }
    }

    #[test]
    fn requires_absolute_https_dns_actions_including_overrides() {
        for url in [
            "",
            "/send",
            "//example.test",
            "http://example.test",
            "ftp://example.test",
            "https:////example.test",
            "https://@example.test",
            "https://a:b@example.test",
            "https://user&commat;example.test",
            "https://example.test\\@other.test",
            "https://example.test:",
            "https://example.test:0",
            "https://example.test:65536",
            "https://localhost",
            "https://bad..test",
            "https://-bad.test",
            "https://192.0.2.1",
            "https://[2001:db8::1]/",
            "https://[::ffff:192.0.2.1]/",
            "https://192.1",
            "https://0300.0.2.1",
            "https://0xc0000201",
            "https://3221225985",
            "https://192.0.2.1.",
            "https://%31%39%32.0.2.1",
            "https://192&period;0.2.1",
            "https://example.test/%0c",
            "https://example.test/%E2%80%AE",
            "https://example.test/%zz",
        ] {
            for tag in ["form ACTION", "input formaction", "button formAction"] {
                assert_eq!(
                    check(&format!("<{tag}='{url}'>")),
                    Err(Denial::UnsafeFormAction)
                );
            }
        }
        assert_eq!(
            check("<form action=https://safe.test action=http://other.test>"),
            Err(Denial::UnsafeFormAction)
        );
        let prefix = "https://example.test/";
        let exact = format!("{prefix}{}", "a".repeat(MAX_URL_BYTES - prefix.len()));
        assert_eq!(check(&format!("<form action='{exact}'>")), Ok(()));
        assert_eq!(
            check(&format!("<form action='{exact}x'>")),
            Err(Denial::UnsafeFormAction)
        );
    }

    #[test]
    fn rejects_active_schemes_in_values_lists_and_css() {
        for html in [
            "<a href=JaVaScRiPt:x>",
            "<img src='d&#97;ta&colon;image/png;base64,AA=='>",
            "<a href='v b&#x73;cri&Tab;pt&#58;x'>",
            "<a title='&#39; >' href=' F I L E :///a'>",
            "<img srcset='a.png 1x, data:text/html,x 2x'>",
            "<div style='background:url(da ta:text/html,x)'>",
            "<style>p{background:url(file:///x)}</style>",
            "<meta content='0;url=java\nscript:x'>",
            "<object data='data:,x'>",
        ] {
            assert_eq!(check(html), Err(Denial::UnsafeUri));
        }
        for scheme in ["data:", "javascript:", "vbscript:", "file:"] {
            for (index, byte) in scheme.bytes().enumerate() {
                let (left, right) = scheme.split_at(index);
                let rest = &right[1..];
                for entity in [format!("&#{byte};"), format!("&#X{byte:X};")] {
                    let html = format!("<a href='{left}{entity}{rest}x'>");
                    assert_eq!(check(&html), Err(Denial::UnsafeUri));
                }
            }
        }
    }

    #[test]
    fn checks_raw_and_decoded_controls_and_invisibles() {
        for c in [
            '\0',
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
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(check(&format!("a{c}b")), Err(Denial::Obfuscation));
            assert_eq!(
                check(&format!("<a href='a&#{};b'>", u32::from(c))),
                Err(Denial::Obfuscation)
            );
        }
        for part in [
            "&#;",
            "&#x;",
            "&#xD800;",
            "&#4294967296;",
            "&nbsp;",
            "&lrm;",
            "&ZeroWidthSpace;",
        ] {
            assert_eq!(check(part), Err(Denial::Obfuscation));
        }
    }

    #[test]
    fn limits_are_inclusive_and_checked_before_decoding() {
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
        for bad in [0, MAX_TAGS + 1, usize::MAX] {
            assert_eq!(
                inspect(
                    b"\xff",
                    Limits {
                        max_tags: bad,
                        ..LIMITS
                    }
                ),
                Err(Denial::InvalidLimits)
            );
        }
        let small = Limits {
            max_bytes: 2,
            ..LIMITS
        };
        assert_eq!(inspect("é".as_bytes(), small), Ok(()));
        assert_eq!(inspect(b"&#65;", small), Err(Denial::ByteLimit));
        assert_eq!(inspect(b"ok\xff", small), Err(Denial::ByteLimit));
        assert_eq!(inspect(b"\xff", small), Err(Denial::InvalidEncoding));
        let mut full = "a".repeat(MAX_BYTES);
        assert_eq!(check(&full), Ok(()));
        full.push('a');
        assert_eq!(check(&full), Err(Denial::ByteLimit));
        let mut tags = "<br>".repeat(MAX_TAGS);
        assert_eq!(check(&tags), Ok(()));
        tags.push_str("<br>");
        assert_eq!(check(&tags), Err(Denial::TagLimit));
        assert_eq!(
            inspect(
                b"<!doctype html><p><!--ok--></p>",
                Limits {
                    max_tags: 3,
                    ..LIMITS
                }
            ),
            Err(Denial::TagLimit)
        );
    }

    #[test]
    fn malformed_input_and_diagnostics_fail_closed() {
        for html in [
            "",
            " ",
            "<",
            "<!--",
            "<a href=>",
            "<a href='x",
            "<a title='x'href=y>",
            "<meta/ http-equiv=refresh>",
        ] {
            assert_eq!(check(html), Err(Denial::MalformedHtml));
        }
        let html =
            "<p>private body</p><form title='report.html' action='http://example.test/?private'>";
        assert_eq!(format!("{:?}", check(html)), "Err(UnsafeFormAction)");
    }
}

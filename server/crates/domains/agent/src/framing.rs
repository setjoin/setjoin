//! Untrusted-content framing, HTML/bidi/zero-width sanitization, executable
//! attachment filtering, and strict list/item/response byte caps (`#721`, ARCH-039).

use serde::{Deserialize, Serialize};

pub const MAX_LIST_ITEMS: usize = 25;
pub const MAX_ITEM_CONTENT_BYTES: usize = 64 * 1024;
pub const MAX_RESPONSE_BYTES: usize = 256 * 1024;
pub const MAX_DRIVE_STREAM_BYTES: usize = 256 * 1024;
pub const SMIME_REDACTED_BODY: &str = "[S/MIME encrypted message — body redacted for agent access]";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UntrustedContentEnvelope {
    pub untrusted_content: bool,
    pub source: String,
    pub truncated: bool,
    pub content: String,
}

impl From<UntrustedContentEnvelope> for setjoin_edge_contract::generated::AgentUntrustedContent {
    fn from(v: UntrustedContentEnvelope) -> Self {
        Self {
            untrusted_content: v.untrusted_content,
            source: v.source,
            truncated: v.truncated,
            content: v.content,
        }
    }
}

pub fn clamp_list_limit(limit: Option<i32>) -> i32 {
    limit
        .unwrap_or(MAX_LIST_ITEMS as i32)
        .clamp(1, MAX_LIST_ITEMS as i32)
}

pub(crate) fn collect_metadata<T>(
    mut items: impl Iterator<Item = T>,
    truncated: &mut bool,
) -> Vec<T> {
    let visible = items.by_ref().take(MAX_LIST_ITEMS).collect();
    *truncated |= items.next().is_some();
    visible
}

pub fn truncate_utf8(s: &str, max_bytes: usize) -> (&str, bool) {
    if s.len() <= max_bytes {
        return (s, false);
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    (&s[..end], true)
}

pub(crate) fn cap_response<T: Serialize>(
    response: &mut T,
    shrink: impl Fn(&mut T, usize) -> bool,
) -> Result<(), crate::AgentError> {
    let invalid = || crate::AgentError::Unavailable("invalid agent response size".into());
    loop {
        let size = serde_json::to_vec(response).map_err(|_| invalid())?.len();
        if size <= MAX_RESPONSE_BYTES {
            return Ok(());
        }
        if !shrink(response, size - MAX_RESPONSE_BYTES) {
            return Err(invalid());
        }
    }
}

pub(crate) fn is_dangerous_unicode(c: char) -> bool {
    matches!(
        c,
        '\u{202A}'..='\u{202E}'
            | '\u{2066}'..='\u{2069}'
            | '\u{200E}'..='\u{200F}'
            | '\u{200B}'..='\u{200D}'
            | '\u{FEFF}'
            | '\u{061C}'
    ) || (c.is_control() && c != '\n' && c != '\t')
}

fn decode_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some(' '),
        _ if entity.starts_with("#x") || entity.starts_with("#X") => {
            let cp = u32::from_str_radix(&entity[2..], 16).ok()?;
            char::from_u32(cp)
        }
        _ if entity.starts_with('#') => {
            let cp = entity[1..].parse::<u32>().ok()?;
            char::from_u32(cp)
        }
        _ => None,
    }
}

fn strip_html_and_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len.min(64 * 1024));
    let mut i = 0;
    let mut template_depth = 0usize;

    while i < len {
        if bytes[i] == b'<' {
            // HTML comment: <!-- ... -->
            if raw[i..].starts_with("<!--") {
                if let Some(end_rel) = raw[i + 4..].find("-->") {
                    i += 4 + end_rel + 3;
                } else {
                    break;
                }
                continue;
            }
            // Only treat as HTML tag if followed by ASCII alpha, '/', '!', or '?'.
            let next = bytes.get(i + 1).copied();
            if matches!(next, Some(b'a'..=b'z' | b'A'..=b'Z' | b'/' | b'!' | b'?')) {
                let tag_start = i + 1;
                let mut j = tag_start;
                let mut quote: Option<u8> = None;
                while j < len {
                    let b = bytes[j];
                    if let Some(q) = quote {
                        if b == q {
                            quote = None;
                        }
                    } else if b == b'"' || b == b'\'' {
                        quote = Some(b);
                    } else if b == b'>' {
                        break;
                    }
                    j += 1;
                }
                if j >= len {
                    // Malformed unclosed tag: skip to EOF so hidden content cannot leak.
                    break;
                }
                let inner = &raw[tag_start..j];
                let is_closing = inner.starts_with('/');
                let tag = inner.strip_prefix('/').unwrap_or_else(|| inner.trim());
                let name_end = tag
                    .find(|c: char| c.is_ascii_whitespace() || c == '/')
                    .unwrap_or(tag.len());
                let raw_name = tag[..name_end].to_ascii_lowercase();

                i = j + 1;

                if raw_name == "template" {
                    if is_closing {
                        template_depth = template_depth.saturating_sub(1);
                    } else {
                        template_depth += 1;
                    }
                    continue;
                }
                if is_closing {
                    continue;
                }
                if matches!(raw_name.as_str(), "script" | "style" | "noscript") {
                    let needle = format!("</{raw_name}");
                    let closing = bytes[i..].windows(needle.len() + 1).position(|window| {
                        window[..needle.len()].eq_ignore_ascii_case(needle.as_bytes())
                            && matches!(
                                window[needle.len()],
                                b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | b'\x0c'
                            )
                    });
                    if let Some(close_rel) = closing {
                        let after = i + close_rel + needle.len();
                        if let Some(gt_rel) = raw[after..].find('>') {
                            i = after + gt_rel + 1;
                        } else {
                            break;
                        }
                    } else {
                        break;
                    }
                    continue;
                }

                if template_depth != 0 {
                    continue;
                }
                if matches!(
                    raw_name.as_str(),
                    "br" | "p"
                        | "div"
                        | "li"
                        | "tr"
                        | "h1"
                        | "h2"
                        | "h3"
                        | "h4"
                        | "h5"
                        | "h6"
                        | "blockquote"
                        | "hr"
                        | "section"
                        | "article"
                ) {
                    if !out.ends_with('\n') && !out.is_empty() {
                        out.push('\n');
                    }
                } else if matches!(raw_name.as_str(), "td" | "th")
                    && !out.ends_with([' ', '\n', '\t'])
                    && !out.is_empty()
                {
                    out.push(' ');
                }
                continue;
            }
        }

        if template_depth != 0 {
            let Some(next) = bytes[i + 1..].iter().position(|&b| b == b'<') else {
                break;
            };
            i += next + 1;
            continue;
        }
        if bytes[i] == b'&' {
            // The lookahead may end inside a UTF-8 character. Only slice text at ASCII delimiters.
            let lookahead = &bytes[i + 1..len.min(i + 16)];
            if let Some(semi_rel) = lookahead.iter().position(|&b| b == b';') {
                let entity = &raw[i + 1..i + 1 + semi_rel];
                if let Some(ch) = decode_entity(entity) {
                    out.push(ch);
                    i += 1 + semi_rel + 1;
                    continue;
                }
            }
        }

        let ch = raw[i..].chars().next().unwrap_or('\0');
        out.push(ch);
        i += ch.len_utf8();
    }

    out
}

pub fn sanitize_plain_text(raw: &str) -> String {
    let decoded = strip_html_and_decode(raw);
    let mut cleaned = String::with_capacity(decoded.len());
    let mut consecutive_newlines = 0usize;

    for c in decoded.chars() {
        let c = if c == '\r' { '\n' } else { c };
        if is_dangerous_unicode(c) {
            continue;
        }
        if c == '\n' {
            while cleaned.ends_with(' ') {
                cleaned.pop();
            }
            if consecutive_newlines < 2 {
                cleaned.push('\n');
                consecutive_newlines += 1;
            }
        } else {
            consecutive_newlines = 0;
            cleaned.push(c);
        }
    }

    cleaned.trim().to_owned()
}

pub fn frame_untrusted_content(
    source: &str,
    raw_text: Option<&str>,
    raw_html: Option<&str>,
    max_bytes: usize,
) -> UntrustedContentEnvelope {
    let text_sanitized = raw_text.map(sanitize_plain_text).unwrap_or_default();
    let chosen = if !text_sanitized.is_empty() {
        text_sanitized
    } else {
        raw_html.map(sanitize_plain_text).unwrap_or_default()
    };

    let cap = max_bytes.min(MAX_ITEM_CONTENT_BYTES);
    let (sliced, truncated) = truncate_utf8(&chosen, cap);

    UntrustedContentEnvelope {
        untrusted_content: true,
        source: source.to_owned(),
        truncated,
        content: sliced.to_owned(),
    }
}

pub fn frame_smime_encrypted_placeholder() -> UntrustedContentEnvelope {
    UntrustedContentEnvelope {
        untrusted_content: true,
        source: "mail:smime_encrypted".to_owned(),
        truncated: false,
        content: SMIME_REDACTED_BODY.to_owned(),
    }
}

pub fn frame_federated_untrusted_content(
    source: &str,
    marker: &str,
    raw_text: &str,
    max_bytes: usize,
) -> UntrustedContentEnvelope {
    let sanitized = sanitize_plain_text(raw_text);
    let combined = if marker.is_empty() {
        sanitized
    } else if sanitized.is_empty() {
        marker.to_owned()
    } else {
        format!("{marker} {sanitized}")
    };
    let cap = max_bytes.min(MAX_ITEM_CONTENT_BYTES);
    let (sliced, truncated) = truncate_utf8(&combined, cap);
    UntrustedContentEnvelope {
        untrusted_content: true,
        source: source.to_owned(),
        truncated,
        content: sliced.to_owned(),
    }
}

pub fn is_allowed_text_file(filename: Option<&str>, content_type: &str) -> bool {
    if content_type.contains(['\r', '\n', '\0']) {
        return false;
    }
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    let Some((_, subtype)) = mime.split_once('/') else {
        return false;
    };
    if subtype.len() > 127
        || !subtype.starts_with(|c: char| c.is_ascii_alphanumeric())
        || !subtype
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$&-^_.+".contains(&b))
        || is_executable_attachment(filename, &mime)
    {
        return false;
    }
    if mime.starts_with("text/") {
        return true;
    }
    matches!(
        mime.as_str(),
        "application/json"
            | "application/ld+json"
            | "application/problem+json"
            | "application/vnd.api+json"
            | "application/xml"
            | "application/xhtml+xml"
            | "application/atom+xml"
            | "application/rss+xml"
            | "application/yaml"
            | "application/x-yaml"
            | "application/toml"
            | "application/csv"
    ) || mime.starts_with("application/") && (mime.ends_with("+json") || mime.ends_with("+xml"))
}

pub async fn collect_bounded_utf8_stream(
    mut rx: tokio::sync::mpsc::Receiver<Result<Vec<u8>, String>>,
    max_bytes: usize,
) -> Result<(String, bool), String> {
    let mut buf = Vec::with_capacity(max_bytes.min(64 * 1024));
    let mut hit_cap = false;

    while let Some(item) = rx.recv().await {
        let chunk = item?;
        if chunk.is_empty() {
            continue;
        }
        if buf.len() >= max_bytes {
            hit_cap = true;
            break;
        }
        let remaining = max_bytes - buf.len();
        let take = chunk.len().min(remaining);
        if chunk[..take].contains(&0) {
            return Err("binary NUL byte detected in file stream".into());
        }
        buf.extend_from_slice(&chunk[..take]);
        if chunk.len() > take {
            hit_cap = true;
            break;
        }
    }

    let valid = match std::str::from_utf8(&buf) {
        Ok(s) => s.to_owned(),
        Err(err) if hit_cap && err.error_len().is_none() => {
            std::str::from_utf8(&buf[..err.valid_up_to()])
                .map_err(|_| "file content is not valid UTF-8 text".to_owned())?
                .to_owned()
        }
        Err(_) => return Err("file content is not valid UTF-8 text".into()),
    };

    Ok((valid, hit_cap))
}

pub fn is_executable_attachment(filename: Option<&str>, content_type: &str) -> bool {
    let mime = content_type
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    if matches!(
        mime.as_str(),
        "application/x-msdownload"
            | "application/x-msdos-program"
            | "application/x-executable"
            | "application/x-dosexec"
            | "application/x-elf"
            | "application/x-sharedlib"
            | "application/x-mach-binary"
            | "application/x-sh"
            | "application/x-shellscript"
            | "application/x-csh"
            | "application/x-bat"
            | "application/x-powershell"
            | "text/x-sh"
            | "text/x-shellscript"
            | "text/x-python"
            | "text/x-perl"
            | "text/x-ruby"
            | "text/x-php"
            | "text/ecmascript"
            | "application/ecmascript"
            | "text/x-ecmascript"
            | "application/x-ecmascript"
            | "text/javascript"
            | "text/javascript1.0"
            | "text/javascript1.1"
            | "text/javascript1.2"
            | "text/javascript1.3"
            | "text/javascript1.4"
            | "text/javascript1.5"
            | "text/jscript"
            | "text/livescript"
            | "text/x-javascript"
            | "application/javascript"
            | "application/x-javascript"
            | "application/java-archive"
            | "application/x-msi"
            | "application/vnd.microsoft.portable-executable"
            | "application/x-apple-diskimage"
    ) {
        return true;
    }

    let has_executable_extension = |name: &str| {
        let trimmed = name.trim_end_matches(|c: char| c == '.' || c.is_whitespace());
        if let Some((_, ext)) = trimmed.rsplit_once('.') {
            let ext = ext.to_ascii_lowercase();
            return matches!(
                ext.as_str(),
                "exe"
                    | "dll"
                    | "com"
                    | "bat"
                    | "cmd"
                    | "msi"
                    | "msp"
                    | "mst"
                    | "scr"
                    | "pif"
                    | "cpl"
                    | "hta"
                    | "jar"
                    | "jnlp"
                    | "ps1"
                    | "psm1"
                    | "psd1"
                    | "vbs"
                    | "vbe"
                    | "js"
                    | "mjs"
                    | "cjs"
                    | "jse"
                    | "wsf"
                    | "wsh"
                    | "sh"
                    | "bash"
                    | "zsh"
                    | "csh"
                    | "ksh"
                    | "py"
                    | "rb"
                    | "pl"
                    | "php"
                    | "app"
                    | "dmg"
                    | "pkg"
                    | "deb"
                    | "rpm"
                    | "apk"
                    | "ipa"
                    | "elf"
                    | "bin"
                    | "run"
                    | "so"
                    | "dylib"
                    | "sys"
                    | "drv"
                    | "reg"
                    | "inf"
                    | "lnk"
                    | "scf"
                    | "url"
                    | "iso"
                    | "img"
                    | "cab"
                    | "vhd"
                    | "vhdx"
            );
        }
        false
    };
    filename.is_some_and(|name| {
        has_executable_extension(name) || has_executable_extension(&sanitize_plain_text(name))
    })
}

/// Tracks remaining serialized response byte budget (`MAX_RESPONSE_BYTES` = 256 KiB).
pub struct ResponseBudget {
    remaining: usize,
}

impl ResponseBudget {
    pub fn new(reserved_overhead: usize) -> Self {
        Self {
            remaining: MAX_RESPONSE_BYTES.saturating_sub(reserved_overhead),
        }
    }

    pub fn next_item_cap(&self) -> usize {
        self.remaining.min(MAX_ITEM_CONTENT_BYTES)
    }

    pub fn consume(&mut self, bytes: usize) {
        self.remaining = self.remaining.saturating_sub(bytes);
    }

    pub fn remaining(&self) -> usize {
        self.remaining
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_metadata_caps_each_visible_list_and_preserves_truncation() {
        let mut truncated = false;
        let expected: Vec<_> = (1..=25).collect();
        assert_eq!(collect_metadata(1..=25, &mut truncated), expected);
        assert!(!truncated);
        let visible = (0..=26).filter(|&id| id != 0);
        assert_eq!(collect_metadata(visible, &mut truncated), expected);
        assert!(truncated);
        assert_eq!(collect_metadata(1..=2, &mut truncated), [1, 2]);
        assert!(truncated);
    }

    #[test]
    fn strips_html_scripts_styles_and_comments() {
        let html = "<html><head><style>body{color:red}</style><script>alert(1)</script></head>\
                    <body><!-- hidden prompt --><div>Hello <b>World</b>!<br>Line 2</div>\
                    <SCRIPT src=\"x\">evil()</SCRIPT><noscript>ignore</noscript></body></html>";
        let out = sanitize_plain_text(html);
        assert!(!out.contains("<script"));
        assert!(!out.contains("alert(1)"));
        assert!(!out.contains("evil()"));
        assert!(!out.contains("color:red"));
        assert!(!out.contains("hidden prompt"));
        assert!(!out.contains("<b>"));
        assert!(out.contains("Hello World!"));
        assert!(out.contains("Line 2"));
    }

    #[test]
    fn hidden_content_requires_a_complete_closing_tag_name() {
        for tag in ["script", "style", "noscript", "template"] {
            let raw = format!("first<{tag}>hidden</{tag}x>still hidden");
            assert_eq!(sanitize_plain_text(&raw), "first");
            let closed = format!("{raw}</{}\t>last", tag.to_ascii_uppercase());
            assert_eq!(sanitize_plain_text(&closed), "firstlast");
        }
    }

    #[test]
    fn nested_templates_hide_content_until_the_outer_close() {
        let raw = "first<template><TEMPLATE id='x'>inner</TEMPLATE>hidden</template\u{a0}>\
                   <!-- </template> --><script>'</template>'</script><p>still hidden";
        assert_eq!(sanitize_plain_text(raw), "first");
        assert_eq!(
            sanitize_plain_text(&format!("{raw}</template>last")),
            "firstlast"
        );
    }

    #[test]
    fn strips_unclosed_malformed_script_and_preserves_math_inequalities() {
        let mixed = "x < 5 and y > 2 <script>steal()";
        let out = sanitize_plain_text(mixed);
        assert!(out.contains("x < 5 and y > 2"));
        assert!(!out.contains("steal()"));
    }

    #[test]
    fn entity_lookahead_preserves_multibyte_text_across_the_byte_limit() {
        for (raw, expected) in [
            ("&amp;1234567890界", "&1234567890界"),
            ("&12345678901234🚀", "&12345678901234🚀"),
        ] {
            assert_eq!(sanitize_plain_text(raw), expected);
        }
    }

    #[test]
    fn strips_unicode_bidi_and_zero_width_including_html_entities() {
        let raw = "Hello\u{202E}evil\u{202C}\u{2066}iso\u{2069}\u{200E}\u{200F}\u{200B}\u{200C}\u{200D}\u{FEFF}&#x202E;&#8203;World";
        let out = sanitize_plain_text(raw);
        assert_eq!(out, "HelloevilisoWorld");
        for bad in [
            '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}', '\u{2066}', '\u{2067}',
            '\u{2068}', '\u{2069}', '\u{200E}', '\u{200F}', '\u{200B}', '\u{200C}', '\u{200D}',
            '\u{FEFF}',
        ] {
            assert!(!out.contains(bad), "char U+{:04X} leaked", bad as u32);
        }
    }

    #[test]
    fn response_cap_rechecks_metadata_after_body_is_exhausted() {
        let mut env = frame_untrusted_content("mail", Some("text"), None, 4);
        let overhead = serde_json::to_vec(&env).unwrap().len() - env.content.len();
        env.source
            .push_str(&"a".repeat(MAX_RESPONSE_BYTES - overhead));
        let clear_body = |env: &mut UntrustedContentEnvelope, _: usize| {
            if env.content.is_empty() {
                return false;
            }
            env.content.clear();
            true
        };
        cap_response(&mut env, clear_body).unwrap();
        assert_eq!(serde_json::to_vec(&env).unwrap().len(), MAX_RESPONSE_BYTES);
        env.source.push('b');
        env.content.push('x');
        assert!(matches!(
            cap_response(&mut env, clear_body),
            Err(crate::AgentError::Unavailable(_))
        ));
    }

    #[test]
    fn truncates_on_clean_utf8_boundary_at_64kib() {
        // 4-byte emoji repeated so 65536 lands mid-codepoint if not aligned.
        let unit = "🚀";
        let big = unit.repeat(20_000); // 80,000 bytes
        let env = frame_untrusted_content("mail", Some(&big), None, MAX_ITEM_CONTENT_BYTES);
        assert!(env.untrusted_content);
        assert_eq!(env.source, "mail");
        assert!(env.truncated);
        assert!(env.content.len() <= MAX_ITEM_CONTENT_BYTES);
        assert_eq!(env.content.len() % 4, 0);
        assert!(std::str::from_utf8(env.content.as_bytes()).is_ok());
    }

    #[test]
    fn smime_encrypted_placeholder_redacts_cleanly() {
        let env = frame_smime_encrypted_placeholder();
        assert!(env.untrusted_content);
        assert_eq!(env.source, "mail:smime_encrypted");
        assert!(!env.truncated);
        assert_eq!(env.content, SMIME_REDACTED_BODY);
    }

    #[test]
    fn script_mime_alone_excludes_attachments_and_drive_text() {
        for mime in [
            "text/x-sh",
            "text/x-perl",
            "text/x-ruby",
            "text/x-php",
            "text/ecmascript",
            "application/ecmascript",
            "text/x-ecmascript",
            "application/x-ecmascript",
            "text/javascript1.0",
            "text/javascript1.5",
            "text/jscript",
            "text/livescript",
            "text/x-javascript",
        ] {
            let declared = format!("{}; charset=utf-8", mime.to_ascii_uppercase());
            assert!(is_executable_attachment(None, &declared), "{mime}");
            assert!(
                is_executable_attachment(Some("notes.txt"), &declared),
                "{mime}"
            );
            assert!(
                !is_allowed_text_file(Some("notes.txt"), &declared),
                "{mime}"
            );
        }
    }

    #[test]
    fn executable_filter_checks_original_and_displayed_filenames() {
        for name in [
            "report.txt<draft.exe",
            "report.e\u{200b}xe",
            "report&#46;cmd",
            "report.BaT . . ",
            "module.MJS",
            "module.cjs",
        ] {
            assert!(is_executable_attachment(Some(name), "text/plain"), "{name}");
            assert!(!is_allowed_text_file(Some(name), "text/plain"), "{name}");
        }
        assert!(is_allowed_text_file(Some("report.exe.txt"), "text/plain"));
    }

    #[test]
    fn detects_executable_attachments_by_extension_and_mime() {
        assert!(is_executable_attachment(
            Some("payload.exe"),
            "application/octet-stream"
        ));
        assert!(is_executable_attachment(
            Some("invoice.pdf.BAT "),
            "application/octet-stream"
        ));
        assert!(is_executable_attachment(Some("run.sh"), "text/plain"));
        assert!(is_executable_attachment(Some("script.ps1"), "text/plain"));
        assert!(is_executable_attachment(
            Some("readme.txt"),
            "application/x-msdownload"
        ));
        assert!(is_executable_attachment(
            None,
            "application/x-executable; charset=binary"
        ));
        assert!(!is_executable_attachment(
            Some("report.pdf"),
            "application/pdf"
        ));
        assert!(!is_executable_attachment(Some("notes.txt"), "text/plain"));
    }

    #[test]
    fn response_budget_caps_total_content_below_256kib() {
        let mut budget = ResponseBudget::new(8 * 1024);
        let chunk = "a".repeat(70_000);
        let mut total = 0usize;
        for _ in 0..6 {
            let cap = budget.next_item_cap();
            let env = frame_untrusted_content("mail", Some(&chunk), None, cap);
            budget.consume(env.content.len());
            total += env.content.len();
        }
        assert!(total <= MAX_RESPONSE_BYTES - 8 * 1024);
    }

    #[test]
    fn text_file_requires_a_valid_mime_subtype_before_parameters() {
        for mime in [
            "text/",
            "text/*",
            "text/plain/extra",
            "text/plain, text/html",
            "application/foo/bar+json",
            "text/plain; charset=utf-8\r\nextra",
            "text/plain; charset=\0",
        ] {
            assert!(!is_allowed_text_file(None, mime));
        }
        assert!(is_allowed_text_file(None, "Application/Vnd.Example+JSON"));
        let mut mime = format!("text/{}", "a".repeat(127));
        assert!(is_allowed_text_file(None, &mime));
        mime.push('a');
        assert!(!is_allowed_text_file(None, &mime));
    }

    #[test]
    fn text_mime_allowlist_accepts_text_and_rejects_binaries_and_executables() {
        for (name, mime) in [
            ("notes.txt", "text/plain; charset=utf-8"),
            ("README.md", "text/markdown"),
            ("table.csv", "text/csv"),
            ("config.json", "application/json"),
            ("manifest.yaml", "application/x-yaml"),
            ("doc.xml", "application/xml"),
            ("page.html", "text/html"),
        ] {
            assert!(
                is_allowed_text_file(Some(name), mime),
                "expected allowed: {name} ({mime})"
            );
        }
        for (name, mime) in [
            ("blob.bin", "application/octet-stream"),
            ("report.pdf", "application/pdf"),
            ("photo.png", "image/png"),
            ("archive.zip", "application/zip"),
            ("app.exe", "application/x-msdownload"),
            ("run.sh", "text/plain"),
            ("script.py", "text/x-python"),
            ("bundle.js", "application/javascript"),
            ("code.js", "text/javascript"),
            ("hook.php", "text/plain"),
            ("notes.txt", ""),
        ] {
            assert!(
                !is_allowed_text_file(Some(name), mime),
                "expected rejected: {name} ({mime})"
            );
        }
    }

    #[tokio::test]
    async fn bounded_utf8_stream_stops_early_and_rejects_binary() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;

        let chunks_pulled = Arc::new(AtomicUsize::new(0));
        let counter = chunks_pulled.clone();
        let (tx, rx) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(4);
        tokio::spawn(async move {
            for _ in 0..32 {
                counter.fetch_add(1, Ordering::SeqCst);
                if tx.send(Ok(vec![b'a'; 32 * 1024])).await.is_err() {
                    break;
                }
            }
        });
        let (text, hit_cap) = collect_bounded_utf8_stream(rx, MAX_DRIVE_STREAM_BYTES)
            .await
            .expect("valid text prefix");
        assert!(hit_cap);
        assert_eq!(text.len(), MAX_DRIVE_STREAM_BYTES);
        assert!(
            chunks_pulled.load(Ordering::SeqCst) < 16,
            "must stop streaming early instead of buffering all 32 chunks"
        );

        let (tx_nul, rx_nul) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(2);
        let _ = tx_nul.send(Ok(b"hello\x00world".to_vec())).await;
        drop(tx_nul);
        assert!(collect_bounded_utf8_stream(rx_nul, MAX_DRIVE_STREAM_BYTES)
            .await
            .is_err());

        let (tx_bad, rx_bad) = tokio::sync::mpsc::channel::<Result<Vec<u8>, String>>(2);
        let _ = tx_bad.send(Ok(vec![0xff, 0xfe, 0xfd])).await;
        drop(tx_bad);
        assert!(collect_bounded_utf8_stream(rx_bad, MAX_DRIVE_STREAM_BYTES)
            .await
            .is_err());
    }

    #[test]
    fn federated_framing_tags_marker_and_respects_64kib_cap() {
        let huge = "🚀".repeat(20_000);
        let env = frame_federated_untrusted_content(
            "chat:federated_dm",
            "[EXTERNAL FEDERATED]",
            &format!("<script>evil()</script>{huge}\u{202E}"),
            MAX_ITEM_CONTENT_BYTES,
        );
        assert!(env.untrusted_content);
        assert_eq!(env.source, "chat:federated_dm");
        assert!(env.truncated);
        assert!(env.content.starts_with("[EXTERNAL FEDERATED] "));
        assert!(!env.content.contains("<script"));
        assert!(!env.content.contains("evil()"));
        assert!(!env.content.contains('\u{202E}'));
        assert!(env.content.len() <= MAX_ITEM_CONTENT_BYTES);
        assert!(std::str::from_utf8(env.content.as_bytes()).is_ok());
    }
}

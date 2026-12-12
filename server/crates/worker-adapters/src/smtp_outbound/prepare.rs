//! Frozen Go's MIME-aware egress un-rewrite, using the existing token verifier.
use setjoin_mail_security::http::link_protect::{verify_token, TokenKeys};
use base64::Engine;
use regex::{Captures, Regex};
use setjoin_mime as mime;
use std::sync::LazyLock;

pub struct ForwardPreparation(pub TokenKeys);
static PROTECTED: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?:https?://[^ \t\n\r\x0c<>"'\]]*?)?/link-protect\?token=([A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+)"#).ok()
});
static CSS_URL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)url\([ \t\n\r\x0c]*['"]?(?:https?://[^ \t\n\r\x0c()'"]*?)?/link-protect\?token=([A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+)['"]?[ \t\n\r\x0c]*\)"#).ok()
});
static CSS_IMPORT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)@import[ \t\n\r\x0c]+["'](?:https?://[^ \t\n\r\x0c'"]*?)?/link-protect\?token=([A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+)["']"#).ok()
});
impl ForwardPreparation {
    fn destination(&self, token: &str) -> Option<String> {
        let claim = verify_token(token, &self.0, jiff::Timestamp::now().as_second())?;
        (!claim.url.is_empty() && !claim.url.contains(['\r', '\n', '\0'])).then_some(claim.url)
    }
    fn plain(&self, data: &[u8], inert: bool) -> (Vec<u8>, usize) {
        static BYTES: LazyLock<Option<regex::bytes::Regex>> = LazyLock::new(|| {
            regex::bytes::Regex::new(r#"(?-u:(?:https?://[^ \t\n\r\x0c<>"'\]]*?)?/link-protect\?token=([A-Za-z0-9_\-=]+\.[A-Za-z0-9_\-=]+))"#).ok()
        });
        let Some(bytes_re) = BYTES.as_ref() else {
            return (data.to_vec(), 0);
        };
        let mut count = 0;
        let output = bytes_re.replace_all(data, |captures: &regex::bytes::Captures<'_>| {
            let Some(destination) = std::str::from_utf8(&captures[1])
                .ok()
                .and_then(|token| self.destination(token))
            else {
                return captures[0].to_vec();
            };
            if inert
                && destination
                    .chars()
                    .any(|c| c < ' ' || c == '\u{7f}' || matches!(c, '<' | '>' | '"' | '\'' | '&'))
            {
                return captures[0].to_vec();
            };
            count += 1;
            destination.into_bytes()
        });
        (output.into_owned(), count)
    }
    fn full(&self, value: &str) -> Option<String> {
        let captures = PROTECTED.as_ref()?.captures(value)?;
        if captures.get(0)?.as_str() != value {
            return None;
        }
        self.destination(&captures[1])
    }
    fn text(&self, text: &str, inert: bool) -> (String, usize) {
        let Some(protected) = PROTECTED.as_ref() else {
            return (text.to_owned(), 0);
        };
        let mut count = 0;
        let output = protected.replace_all(text, |captures: &Captures<'_>| {
            let Some(destination) = self.destination(&captures[1]) else {
                return captures[0].into();
            };
            if inert
                && destination
                    .chars()
                    .any(|c| c < ' ' || c == '\u{7f}' || matches!(c, '<' | '>' | '"' | '\'' | '&'))
            {
                return captures[0].into();
            };
            count += 1;
            destination
        });
        (output.into_owned(), count)
    }
    fn css(&self, text: &str) -> (String, usize) {
        let mut count = 0;
        let mut output = text.to_owned();
        for (regex, prefix, suffix) in [
            (CSS_URL.as_ref(), "url(\"", "\")"),
            (CSS_IMPORT.as_ref(), "@import \"", "\""),
        ] {
            let Some(regex) = regex else {
                continue;
            };
            output = regex
                .replace_all(&output, |captures: &Captures<'_>| {
                    let Some(destination) = self.destination(&captures[1]) else {
                        return captures[0].into();
                    };
                    if destination.contains(['"', '\'', '(', ')', '\\', '\r', '\n', '<', '>']) {
                        return captures[0].into();
                    };
                    count += 1;
                    format!("{prefix}{destination}{suffix}")
                })
                .into_owned();
        }
        (output, count)
    }
    fn srcset(&self, text: &str) -> (String, usize) {
        let bytes = text.as_bytes();
        let mut pos = 0;
        let mut previous = 0;
        let mut count = 0;
        let mut output = String::new();
        while pos < bytes.len() {
            while pos < bytes.len() && (bytes[pos].is_ascii_whitespace() || bytes[pos] == b',') {
                pos += 1
            }
            if pos == bytes.len() {
                break;
            };
            let start = pos;
            while pos < bytes.len() && !matches!(bytes[pos], b' ' | b'\t' | b'\n' | b'\x0c' | b'\r')
            {
                pos += 1
            }
            let mut end = pos;
            if bytes[end - 1] == b',' {
                while end > start && bytes[end - 1] == b',' {
                    end -= 1
                }
            } else {
                while pos < bytes.len() && bytes[pos] != b',' {
                    pos += 1
                }
            };
            output.push_str(&text[previous..start]);
            let value = &text[start..end];
            if let Some(destination) = self
                .full(value)
                .filter(|v| !v.contains([' ', '\t', '\n', '\x0c', '\r']) && !v.ends_with(','))
            {
                output.push_str(&destination);
                count += 1
            } else {
                output.push_str(value)
            };
            previous = end;
        }
        output.push_str(&text[previous..]);
        (output, count)
    }
    fn html(&self, data: &[u8]) -> (Vec<u8>, usize) {
        let document = scraper::Html::parse_document(&mime::go_lossy(data));
        let mut output = String::new();
        let mut count = 0;
        let mut stack = vec![(document.tree.root(), false)];
        while let Some((node, closing)) = stack.pop() {
            match node.value() {
                scraper::Node::Element(element) => {
                    let name = element.name();
                    let void = matches!(
                        name,
                        "area"
                            | "base"
                            | "br"
                            | "col"
                            | "embed"
                            | "hr"
                            | "img"
                            | "input"
                            | "keygen"
                            | "link"
                            | "meta"
                            | "param"
                            | "source"
                            | "track"
                            | "wbr"
                    );
                    if closing {
                        if !void {
                            output.push_str("</");
                            output.push_str(name);
                            output.push('>');
                        }
                        continue;
                    }
                    output.push('<');
                    output.push_str(name);
                    for (key, value) in &element.attrs {
                        let attr = key.local.as_ref();
                        let (value, n) = if attr == "style" {
                            self.css(value)
                        } else if attr == "srcset" {
                            self.srcset(value)
                        } else if matches!(
                            attr,
                            "href"
                                | "src"
                                | "action"
                                | "formaction"
                                | "poster"
                                | "data"
                                | "background"
                                | "cite"
                                | "lowsrc"
                                | "longdesc"
                                | "codebase"
                                | "manifest"
                                | "profile"
                        ) {
                            match self.full(value) {
                                Some(v) => (v, 1),
                                None => (value.to_string(), 0),
                            }
                        } else {
                            (value.to_string(), 0)
                        };
                        count += n;
                        output.push(' ');
                        if let Some(prefix) = &key.prefix {
                            output.push_str(prefix);
                            output.push(':')
                        };
                        output.push_str(attr);
                        output.push_str("=\"");
                        output.push_str(&escape(&value));
                        output.push('"');
                    }
                    if void {
                        output.push_str("/>");
                        continue;
                    };
                    output.push('>');
                    if matches!(name, "pre" | "listing" | "textarea")
                        && node
                            .first_child()
                            .and_then(|n| n.value().as_text())
                            .is_some_and(|t| t.starts_with('\n'))
                    {
                        output.push('\n')
                    }
                    stack.push((node, true));
                    for child in node.children().rev() {
                        stack.push((child, false));
                    }
                }
                scraper::Node::Text(text) => {
                    let parent = node
                        .parent()
                        .and_then(|n| n.value().as_element())
                        .map(|e| e.name())
                        .unwrap_or_default();
                    let (text, n) = if parent == "style" {
                        self.css(text)
                    } else if raw_text(parent) {
                        (text.to_string(), 0)
                    } else {
                        self.text(text, false)
                    };
                    count += n;
                    if parent == "style" || raw_text(parent) {
                        output.push_str(&text)
                    } else {
                        output.push_str(&escape(&text))
                    }
                }
                scraper::Node::Comment(comment) => {
                    output.push_str("<!--");
                    output.push_str(comment);
                    output.push_str("-->");
                }
                scraper::Node::Doctype(doctype) => {
                    output.push_str("<!DOCTYPE ");
                    output.push_str(doctype.name());
                    if !doctype.public_id().is_empty() {
                        output.push_str(" PUBLIC \"");
                        output.push_str(doctype.public_id());
                        output.push('"');
                        if !doctype.system_id().is_empty() {
                            output.push_str(" \"");
                            output.push_str(doctype.system_id());
                            output.push('"');
                        }
                    } else if !doctype.system_id().is_empty() {
                        output.push_str(" SYSTEM \"");
                        output.push_str(doctype.system_id());
                        output.push('"')
                    };
                    output.push('>');
                }
                _ => {
                    for child in node.children().rev() {
                        stack.push((child, false));
                    }
                }
            }
        }
        if count == 0 {
            (data.to_vec(), 0)
        } else {
            (output.into_bytes(), count)
        }
    }
    fn decoded(&self, body: &[u8], ct: &str) -> (Vec<u8>, usize) {
        if ct.contains("text/html") {
            self.html(body)
        } else {
            self.plain(body, false)
        }
    }
    fn leaf(&self, headers: &[u8], body: &[u8], ct: &str) -> Result<Option<Vec<u8>>, String> {
        if ct.contains("text/calendar")
            || !(ct.is_empty() || ct.contains("text/plain") || ct.contains("text/html"))
        {
            return Ok(None);
        }
        let cte = mime::go_lossy(&header(headers, "Content-Transfer-Encoding"))
            .to_lowercase()
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_owned();
        let decoded = match cte.as_str() {
            "base64" => {
                let bytes = body
                    .iter()
                    .copied()
                    .filter(|c| !matches!(c, b' ' | b'\t' | b'\r' | b'\n'))
                    .collect::<Vec<_>>();
                base64_engine()
                    .decode(bytes)
                    .map_err(|_| "invalid base64 body")?
            }
            "quoted-printable" => {
                // #325: preserve raw high bytes (0x80..=0xFF) instead of letting
                // quoted_printable::ParseMode::Robust silently drop them, while still
                // rejecting malformed `=` escapes (e.g. `=ZZ`) so malformed bodies stay untouched.
                decode_quoted_printable_strict(body)?
            }
            "" | "7bit" | "8bit" | "binary" => body.to_vec(),
            _ => return Err("unsupported transfer encoding".into()),
        };
        if !decoded
            .windows(b"/link-protect?token=".len())
            .any(|w| w == b"/link-protect?token=")
        {
            return Ok(None);
        }
        let (output, n) = self.decoded(&decoded, ct);
        if n == 0 {
            return Ok(None);
        }
        Ok(Some(match cte.as_str() {
            "base64" => base64_engine()
                .encode(output)
                .as_bytes()
                .chunks(76)
                .collect::<Vec<_>>()
                .join(&b"\r\n"[..]),
            "quoted-printable" => quoted_printable::encode(output),
            _ => output,
        }))
    }
    fn message(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        let Some((end, sep)) = header_end(raw).filter(|(end, _)| valid_headers(&raw[..*end]))
        else {
            return Ok(self.plain(raw, true).0);
        };
        let headers = &raw[..end];
        let body = &raw[end + sep..];
        let ct = mime::go_lossy(&header(headers, "Content-Type")).to_lowercase();
        if ct.is_empty() && mime::trim_space(body).is_empty() {
            return Ok(self.plain(raw, true).0);
        }
        let multipart = if ct.is_empty() {
            false
        } else {
            mime::parse_media_type(ct.as_bytes())
                .map_err(|_| "invalid Content-Type")?
                .0
                .starts_with(b"multipart/")
        };
        if multipart {
            let mut error = None;
            let mut changed = false;
            let output = mime::rewrite_parts(ct.as_bytes(), raw, &mut |headers, body| {
                if error.is_some() {
                    return None;
                }
                let ct =
                    mime::go_lossy(&mime::extract_header(headers, "Content-Type")).to_lowercase();
                match self.leaf(headers, body, &ct) {
                    Ok(Some(bytes)) => {
                        changed = true;
                        Some(bytes)
                    }
                    Ok(None) => None,
                    Err(e) => {
                        error = Some(e);
                        None
                    }
                }
            })
            .map_err(|_| "invalid multipart framing")?;
            if let Some(e) = error {
                return Err(e);
            };
            return Ok(if changed { output } else { raw.to_vec() });
        }
        match self.leaf(headers, body, &ct)? {
            Some(body) => {
                let (end, sep) =
                    rebuild_end(raw).ok_or_else(|| "invalid header separator".to_owned())?;
                let mut output = raw[..end + sep].to_vec();
                output.extend(body);
                Ok(output)
            }
            None => Ok(raw.to_vec()),
        }
    }
}
impl setjoin_smtp::outbound::ForwardTransform for ForwardPreparation {
    fn apply(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        if self.0.current_key().is_empty() {
            Ok(raw.to_vec())
        } else {
            self.message(raw)
        }
    }
}
fn escape(text: &str) -> String {
    html_escape::encode_quoted_attribute(text)
        .replace("&quot;", "&#34;")
        .replace("&#x27;", "&#39;")
}
fn raw_text(name: &str) -> bool {
    matches!(
        name,
        "script" | "iframe" | "noembed" | "noframes" | "noscript" | "xmp" | "plaintext"
    )
}
fn base64_engine() -> base64::engine::general_purpose::GeneralPurpose {
    base64::engine::general_purpose::GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        base64::engine::general_purpose::GeneralPurposeConfig::new()
            .with_decode_allow_trailing_bits(true),
    )
}
fn header_end(raw: &[u8]) -> Option<(usize, usize)> {
    let cr = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4));
    let lf = raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2));
    match (cr, lf) {
        (Some(a), Some(b)) => Some(if a.0 < b.0 { a } else { b }),
        (a, b) => a.or(b),
    }
}
fn rebuild_end(raw: &[u8]) -> Option<(usize, usize)> {
    raw.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| (i, 4))
        .or_else(|| raw.windows(2).position(|w| w == b"\n\n").map(|i| (i, 2)))
}
fn valid_headers(raw: &[u8]) -> bool {
    let mut previous = false;
    for line in raw.split(|c| *c == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        if matches!(line.first(), Some(b' ' | b'\t')) {
            if !previous {
                return false;
            }
        } else {
            let Some(colon) = line.iter().position(|c| *c == b':') else {
                return false;
            };
            if colon == 0 || !line[..colon].iter().all(|c| *c > 32 && *c < 127) {
                return false;
            }
            previous = true
        };
        if line.iter().any(|c| (*c < 32 && *c != b'\t') || *c == 127) {
            return false;
        }
    }
    true
}
fn header(raw: &[u8], name: &str) -> Vec<u8> {
    let unfolded = mime::unfold_headers(raw);
    for line in unfolded.split(|c| *c == b'\n') {
        if let Some(colon) = line.iter().position(|c| *c == b':') {
            if line[..colon].eq_ignore_ascii_case(name.as_bytes()) {
                return mime::trim_space(&line[colon + 1..]).to_vec();
            }
        }
    }
    Vec::new()
}

/// Decode quoted-printable while preserving raw high bytes (`0x80..=0xFF`, #325)
/// and rejecting malformed `=` escapes (e.g. `=ZZ` or truncated escapes) with
/// `Err("invalid quoted-printable body")` so malformed bodies are left untouched.
fn decode_quoted_printable_strict(input: &[u8]) -> Result<Vec<u8>, &'static str> {
    fn hex_val(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'A'..=b'F' => Some(b - b'A' + 10),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    }
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0;
    while i < input.len() {
        if input[i] == b'=' {
            let mut j = i + 1;
            while j < input.len() && matches!(input[j], b' ' | b'\t') {
                j += 1;
            }
            if j < input.len() && input[j] == b'\n' {
                i = j + 1;
                continue;
            }
            if j + 1 < input.len() && input[j] == b'\r' && input[j + 1] == b'\n' {
                i = j + 2;
                continue;
            }
            if i + 2 < input.len() {
                if let (Some(hi), Some(lo)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                    continue;
                }
            }
            return Err("invalid quoted-printable body");
        }
        out.push(input[i]);
        i += 1;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hmac::{Hmac, Mac};
    use setjoin_smtp::outbound::ForwardTransform;
    use sha2::Sha256;

    fn sign_token(key: &[u8], url: &str) -> String {
        let payload = serde_json::json!({
            "u": url,
            "m": "<m@test>",
            "b": 1,
            "e": 4_102_444_800_i64,
        })
        .to_string();
        let b64 = base64::engine::general_purpose::URL_SAFE.encode(payload.as_bytes());
        let mut mac = Hmac::<Sha256>::new_from_slice(key).unwrap();
        mac.update(b64.as_bytes());
        let sig = base64::engine::general_purpose::URL_SAFE.encode(mac.finalize().into_bytes());
        format!("/link-protect?token={b64}.{sig}")
    }

    #[test]
    fn unwraps_lowsrc_and_preserves_qp_raw_high_bytes() {
        let key = b"wave6a-prepare-test-key";
        let keys = TokenKeys::from_derived(key, &[], 1);
        let prep = ForwardPreparation(keys);
        let tok = sign_token(key, "https://external.test/img.png");

        // 1. HTML lowsrc attribute must be unwrapped (#325).
        let html_msg = format!(
            "From: a@test\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<img src=\"{tok}\" lowsrc=\"{tok}\">"
        );
        let unwrapped_html = prep.apply(html_msg.as_bytes()).unwrap();
        let html_str = String::from_utf8(unwrapped_html).unwrap();
        assert!(
            html_str.contains("lowsrc=\"https://external.test/img.png\""),
            "lowsrc must be unwrapped: {html_str}"
        );
        assert!(
            !html_str.contains("/link-protect?token="),
            "no wrapped token may remain: {html_str}"
        );

        // 2. QP body containing raw high bytes (UTF-8 é = 0xC3 0xA9) must preserve them (#325).
        let mut qp_msg = Vec::from(
            b"From: a@test\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nCaf"
                .as_slice(),
        );
        qp_msg.extend_from_slice(&[0xC3, 0xA9]);
        qp_msg.extend_from_slice(format!(" {}\r\n", tok.replace('=', "=3D")).as_bytes());
        let unwrapped_qp = prep.apply(&qp_msg).unwrap();
        let sep = unwrapped_qp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let decoded = setjoin_mime::decode_quoted_printable_lossless(&unwrapped_qp[sep + 4..]);
        let decoded_str = String::from_utf8(decoded).unwrap();
        assert!(
            decoded_str.contains("Café https://external.test/img.png"),
            "raw high bytes in QP must survive unwrap: {decoded_str:?}"
        );

        // 3. Malformed QP escapes (e.g. `literal=ZZ`) must return Err so ForwardPreparation
        //    leaves malformed bodies untouched rather than rewriting them.
        let malformed_qp = format!(
            "From: a@test\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nliteral=ZZ {}\r\n",
            tok.replace('=', "=3D")
        );
        let err = prep
            .apply(malformed_qp.as_bytes())
            .expect_err("malformed QP escape =ZZ must return Err");
        assert_eq!(err, "invalid quoted-printable body");
    }
}

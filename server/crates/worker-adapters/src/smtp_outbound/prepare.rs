//! Restore verified link destinations when forwarding mail.
use regex::{Captures, Regex};
use setjoin_mail_security::http::link_protect::{verify_token, TokenKeys};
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
    fn html(&self, body: &[u8]) -> Result<Option<Vec<u8>>, mime::RewriteError> {
        let text = std::str::from_utf8(body).map_err(|_| mime::RewriteError::InvalidText)?;
        if text.contains('\0') {
            return Err(mime::RewriteError::InvalidText);
        }
        let mut document = scraper::Html::parse_document(text);
        let mut changed = false;
        for node in document.tree.values_mut() {
            let scraper::Node::Element(element) = node else {
                continue;
            };
            for (key, value) in &mut element.attrs {
                let replacement = match key.local.as_ref() {
                    "style" => self.css(value),
                    "srcset" => self.srcset(value),
                    "href" | "src" | "action" | "formaction" | "poster" | "data" | "background"
                    | "cite" | "lowsrc" | "longdesc" | "codebase" | "manifest" | "profile" => {
                        let Some(url) = self.full(value) else {
                            continue;
                        };
                        (url, 1)
                    }
                    _ => continue,
                };
                if replacement.1 > 0 {
                    *value = replacement.0.into();
                    changed = true;
                }
            }
        }
        // Literal contexts must never restore markup-looking link text.
        let edits = document
            .tree
            .nodes()
            .filter_map(|node| {
                let value = node.value().as_text()?;
                let parent = node.parent()?.value().as_element()?.name();
                let (output, n) = match parent {
                    "style" => self.css(value),
                    "script" | "iframe" | "noembed" | "noframes" | "noscript" | "xmp"
                    | "plaintext" => return None,
                    _ => self.text(value, false),
                };
                (n > 0).then_some((node.id(), output))
            })
            .collect::<Vec<_>>();
        for (id, output) in edits {
            if let Some(mut node) = document.tree.get_mut(id) {
                if let scraper::Node::Text(value) = node.value() {
                    value.text = output.into();
                    changed = true;
                }
            }
        }
        Ok(changed.then(|| document.html().into_bytes()))
    }
    fn message(&self, raw: &[u8]) -> Result<Vec<u8>, String> {
        const MARKER: &[u8] = b"/link-protect?token=";
        match mime::rewrite_text_parts(raw, &mut |part, bytes| {
            if !bytes.windows(MARKER.len()).any(|w| w == MARKER) {
                return Ok(None);
            }
            match part {
                mime::TextPart::Plain => {
                    let (output, n) = self.plain(bytes, false);
                    Ok((n > 0).then_some(output))
                }
                mime::TextPart::Html => self.html(bytes),
            }
        }) {
            Err(mime::RewriteError::Headers) => Ok(self.plain(raw, true).0),
            result => result.map_err(|e| e.to_string()),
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

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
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
        let mut overlong = qp_msg.clone();
        overlong.extend_from_slice(format!(" {}\r\n", tok.replace('=', "=3D")).as_bytes());
        assert!(
            prep.apply(&overlong).is_err(),
            "overlong quoted-printable line"
        );
        qp_msg.extend_from_slice(b" =\r\n");
        qp_msg.extend_from_slice(mime::quoted_printable(&format!("{tok}\r\n")).as_bytes());
        let unwrapped_qp = prep.apply(&qp_msg).unwrap();
        let sep = unwrapped_qp
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .unwrap();
        let decoded = setjoin_mime::decode_quoted_printable(&unwrapped_qp[sep + 4..]).unwrap();
        let decoded_str = String::from_utf8(decoded).unwrap();
        assert!(
            decoded_str.contains("Café https://external.test/img.png"),
            "raw high bytes in QP must survive unwrap: {decoded_str:?}"
        );

        // 3. Malformed QP escapes (e.g. `literal=ZZ`) must return Err so ForwardPreparation
        //    leaves malformed bodies untouched rather than rewriting them.
        let malformed_qp = format!(
            "From: a@test\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\nliteral=ZZ {}\r\n",
            mime::quoted_printable(&format!("\r\n{tok}"))
        );
        let err = prep
            .apply(malformed_qp.as_bytes())
            .expect_err("malformed QP escape =ZZ must return Err");
        assert_eq!(err, "invalid quoted-printable body");
    }
    #[test]
    fn encoded_forwarding_requires_a_well_formed_transfer_and_valid_html() {
        let key = b"forward-key";
        let prep = ForwardPreparation(TokenKeys::from_derived(key, &[], 1));
        let token = sign_token(key, "https://external.test/a");
        let encoded = base64::engine::general_purpose::STANDARD.encode(token);
        let raw = |field: &str, body: &str| {
            format!("Content-Type: text/plain\r\nContent-Transfer-Encoding: {field}\r\n\r\n{body}")
        };
        let valid = String::from_utf8(
            encoded
                .as_bytes()
                .chunks(76)
                .collect::<Vec<_>>()
                .join(&b"\r\n"[..]),
        )
        .unwrap();
        let output = prep.apply(raw("base64", &valid).as_bytes()).unwrap();
        assert_eq!(
            output,
            raw(
                "base64",
                &base64::engine::general_purpose::STANDARD.encode("https://external.test/a")
            )
            .as_bytes()
        );
        assert!(prep.apply(raw("base64", &encoded).as_bytes()).is_err());
        assert!(prep.apply(raw("base64 extra", &valid).as_bytes()).is_err());
        let mut html = b"Content-Type: text/html\r\n\r\n\xff".to_vec();
        html.extend_from_slice(
            format!(
                "<a href=\"{}\">go</a>",
                sign_token(key, "https://external.test/b")
            )
            .as_bytes(),
        );
        assert!(prep.apply(&html).is_err());
    }
}

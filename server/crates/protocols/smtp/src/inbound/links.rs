//! Inbound MIME-aware link protection, with ring's audited HMAC implementation.
use base64::Engine as _;
use regex::Regex;
use setjoin_mime as mime;
use std::sync::LazyLock;

#[derive(Clone)]
pub struct Config {
    /// Deployment supplies only the derived key, never the master secret.
    pub key: Vec<u8>,
    pub version: i64,
    /// Deterministic test clock. Production uses the system clock.
    pub clock_unix: Option<i64>,
}
/// Derive a version-specific HMAC key shared with the redirect verifier.
pub fn derive_key(secret: &[u8], version: i64) -> Vec<u8> {
    let secret = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, secret);
    let label = format!("link-protect-v{version}: link-protect token hmac key");
    ring::hmac::sign(&secret, label.as_bytes())
        .as_ref()
        .to_vec()
}
struct Rewrite<'a> {
    config: &'a Config,
    internal: &'a [String],
    message: &'a str,
    mailbox: i64,
}
impl Config {
    pub(crate) fn rewrite(
        &self,
        raw: &[u8],
        internal: &[String],
        message: &str,
        mailbox: i64,
    ) -> Result<(Vec<u8>, usize), String> {
        Rewrite {
            config: self,
            internal,
            message,
            mailbox,
        }
        .message(raw)
    }
}
#[derive(serde::Serialize)]
struct Claims<'a> {
    u: &'a str,
    m: &'a str,
    b: i64,
    e: i64,
}

impl Rewrite<'_> {
    fn url(&self, raw: &str) -> Option<String> {
        // URL parsers can repair missing authorities, backslashes and broken
        // escapes. Never sign an ambiguous destination.
        if raw
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || c == '\\')
            || raw.split('%').skip(1).any(|suffix| {
                !suffix
                    .as_bytes()
                    .get(..2)
                    .is_some_and(|digits| digits.iter().all(u8::is_ascii_hexdigit))
            })
        {
            return None;
        }
        let absolute;
        let input = if raw.starts_with("//") {
            absolute = format!("https:{raw}");
            &absolute
        } else {
            raw
        };
        let (scheme, rest) = input.split_once("://")?;
        if !(scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"))
            || rest.starts_with(['/', '?', '#'])
        {
            return None;
        }
        let parsed = reqwest::Url::parse(input).ok()?;
        let host = parsed.host_str()?.trim_end_matches('.');
        if host.is_empty()
            || self.internal.iter().any(|domain| {
                let domain = domain.trim_end_matches('.');
                !domain.is_empty()
                    && (host.eq_ignore_ascii_case(domain)
                        || host
                            .strip_suffix(&domain.to_ascii_lowercase())
                            .is_some_and(|head| head.ends_with('.')))
            })
        {
            return None;
        }
        let now = self
            .config
            .clock_unix
            .unwrap_or_else(|| jiff::Timestamp::now().as_second());
        let claims = Claims {
            u: raw,
            m: self.message,
            b: self.mailbox,
            e: now.checked_add(30 * 24 * 60 * 60)?,
        };
        let encoder = base64::engine::general_purpose::URL_SAFE;
        let payload = encoder.encode(serde_json::to_vec(&claims).ok()?);
        let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &self.config.key);
        let signature = encoder.encode(ring::hmac::sign(&key, payload.as_bytes()));
        Some(format!("/link-protect?token={payload}.{signature}"))
    }
    fn plain(&self, data: &str) -> (String, usize) {
        static URL: LazyLock<Regex> =
            LazyLock::new(|| Regex::new(r#"(?i:https?://)[^\s<>"'\]]+"#).unwrap());
        let mut count = 0;
        let output = URL.replace_all(data, |captures: &regex::Captures<'_>| {
            if let Some(url) = self.url(&captures[0]) {
                count += 1;
                url
            } else {
                captures[0].to_owned()
            }
        });
        (output.into_owned(), count)
    }
    fn css(&self, text: &str) -> (String, usize) {
        static URL: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"(?i)url\([ \t\n\r\x0c]*['"]?((?:https?:)?//[^)'" \t\n\r\x0c]*)['"]?[ \t\n\r\x0c]*\)"#).unwrap()
        });
        static IMPORT: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r#"(?i)@import[ \t\n\r\x0c]+["']((?:https?:)?//[^'" \t\n\r\x0c]+)["']"#)
                .unwrap()
        });
        let mut count = 0;
        let mut output = text.to_owned();
        for regex in [&*URL, &*IMPORT] {
            output = regex
                .replace_all(&output, |captures: &regex::Captures<'_>| {
                    if let Some(url) = self.url(&captures[1]) {
                        count += 1;
                        captures[0].replacen(&captures[1], &url, 1)
                    } else {
                        captures[0].to_owned()
                    }
                })
                .into_owned();
        }
        (output, count)
    }
    fn srcset(&self, text: &str) -> (String, usize) {
        let bytes = text.as_bytes();
        let (mut pos, mut last, mut count) = (0, 0, 0);
        let mut output = String::new();
        let space = |b: u8| matches!(b, b' ' | b'\t' | b'\n' | b'\x0c' | b'\r');
        while pos < bytes.len() {
            while pos < bytes.len() && (space(bytes[pos]) || bytes[pos] == b',') {
                pos += 1;
            }
            if pos == bytes.len() {
                break;
            }
            let start = pos;
            while pos < bytes.len() && !space(bytes[pos]) {
                pos += 1;
            }
            let mut end = pos;
            if bytes[end - 1] == b',' {
                while end > start && bytes[end - 1] == b',' {
                    end -= 1;
                }
            } else {
                while pos < bytes.len() && bytes[pos] != b',' {
                    pos += 1;
                }
            }
            output.push_str(&text[last..start]);
            let value = &text[start..end];
            if let Some(url) = self.url(value) {
                output.push_str(&url);
                count += 1;
            } else {
                output.push_str(value);
            }
            last = end;
        }
        output.push_str(&text[last..]);
        (output, count)
    }
    fn html(&self, text: &str) -> (String, usize) {
        let mut document = scraper::Html::parse_document(text);
        let mut count = 0;
        for node in document.tree.values_mut() {
            let scraper::Node::Element(element) = node else {
                continue;
            };
            for (name, value) in &mut element.attrs {
                let (replacement, n) = match name.local.as_ref() {
                    "style" => self.css(value),
                    "srcset" => self.srcset(value),
                    "href" | "src" | "action" | "formaction" | "poster" | "data" | "background"
                    | "cite" | "lowsrc" => {
                        let Some(url) = self.url(value) else { continue };
                        (url, 1)
                    }
                    _ => continue,
                };
                if n > 0 {
                    *value = replacement.into();
                    count += n;
                }
            }
        }
        let styles = document
            .tree
            .nodes()
            .filter_map(|node| {
                let text = node.value().as_text()?;
                if node.parent()?.value().as_element()?.name() != "style" {
                    return None;
                }
                let (output, n) = self.css(text);
                (n > 0).then_some((node.id(), output, n))
            })
            .collect::<Vec<_>>();
        for (id, output, n) in styles {
            if let Some(mut node) = document.tree.get_mut(id) {
                if let scraper::Node::Text(value) = node.value() {
                    value.text = output.into();
                    count += n;
                }
            }
        }
        if count == 0 {
            (String::new(), 0)
        } else {
            (document.html(), count)
        }
    }
    fn message(&self, raw: &[u8]) -> Result<(Vec<u8>, usize), String> {
        let mut count = 0;
        let message = mime::rewrite_text_parts(raw, &mut |kind, bytes| {
            let text = std::str::from_utf8(bytes).map_err(|_| mime::RewriteError::InvalidText)?;
            if text.contains('\0') {
                return Err(mime::RewriteError::InvalidText);
            }
            let (result, n) = match kind {
                mime::TextPart::Plain => self.plain(text),
                mime::TextPart::Html => self.html(text),
            };
            count += n;
            Ok((n > 0).then(|| result.into_bytes()))
        })
        .map_err(|error| error.to_string())?;
        Ok((message, count))
    }
}

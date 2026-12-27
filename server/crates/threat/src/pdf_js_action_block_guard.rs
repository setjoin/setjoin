//! Offline inspection of a complete transfer-decoded PDF. Only Ok(()) clears
//! this check. It grants no permission to fetch a URL or release quarantine.
//!
//! Use the same tenant limits and single-revision classic xref profile as
//! [`crate::pdf_js_action_guard`]. That guard rejects every URI and submission.
//! Here a destination must be direct, unambiguous and in the action's own
//! dictionary. Never rewrite the document or follow references to find a URL.
//! Names, literal strings and URLs use a conservative printable ASCII subset.
//! Stream data is opaque and must have an exact direct length.
#![forbid(unsafe_code)]

pub use crate::pdf_js_action_guard::{
    Denial, TenantPolicy, MAX_BYTES, MAX_DEPTH, MAX_OBJECTS, MAX_STREAMS,
};
use crate::url_detonation_quota_guard::MAX_URL_BYTES;
use reqwest::Url;

pub struct PdfJsActionBlockGuard {
    policy: TenantPolicy,
}

impl PdfJsActionBlockGuard {
    /// Validate the shared positive, inclusive budgets before reading any input.
    pub fn new(tenant_id: i64, policy: TenantPolicy) -> Result<Self, Denial> {
        crate::pdf_js_action_guard::PdfJsActionGuard::new(tenant_id, policy)?;
        Ok(Self { policy })
    }

    /// Pass the full immutable attachment, never a prefix or a repaired copy.
    pub fn inspect(&self, tenant_id: i64, pdf: &[u8]) -> Result<(), Denial> {
        let policy = self.policy;
        if policy.tenant_id != tenant_id {
            return Err(Denial::InvalidScope);
        }
        if pdf.len() > policy.max_bytes {
            return Err(Denial::ByteLimit);
        }
        let mut reader = Reader { rest: pdf };
        match reader.line() {
            Some(b"%PDF-2.0" | [b'%', b'P', b'D', b'F', b'-', b'1', b'.', b'0'..=b'7']) => {}
            _ => return Err(Denial::InvalidHeader),
        }

        let mut objects = Vec::new();
        let mut streams_left = policy.max_streams;
        loop {
            reader.skip_space();
            let offset = pdf
                .len()
                .checked_sub(reader.rest.len())
                .ok_or(Denial::Malformed)?;
            if reader.rest.starts_with(b"xref") {
                return reader.xref(&mut objects, offset, policy.max_depth);
            }
            if reader.rest.is_empty() {
                return Err(Denial::InvalidXref);
            }
            if objects.len() >= policy.max_objects {
                return Err(Denial::ObjectLimit);
            }
            let id = decimal(reader.word()).ok_or(Denial::Malformed)?;
            let generation = decimal(reader.word()).ok_or(Denial::Malformed)?;
            if id == 0 || generation >= 65_535 || reader.word() != b"obj" {
                return Err(Denial::Malformed);
            }
            let value = reader.value(policy.max_depth, Key::Other)?;
            let is_stream = reader.consume_word(b"stream");
            if is_stream {
                streams_left = streams_left.checked_sub(1).ok_or(Denial::StreamLimit)?;
                let Value::Dictionary(fields) = &value else {
                    return Err(Denial::Malformed);
                };
                reader.stream(fields.length.ok_or(Denial::Malformed)?)?;
            }
            if reader.word() != b"endobj" {
                return Err(Denial::Malformed);
            }
            objects.try_reserve(1).map_err(|_| Denial::Capacity)?;
            objects.push(Object {
                id,
                generation,
                offset,
                dictionary: !is_stream && matches!(value, Value::Dictionary(_)),
            });
        }
    }
}

struct Object {
    id: usize,
    generation: usize,
    offset: usize,
    dictionary: bool,
}

#[derive(Default)]
struct Fields {
    length: Option<usize>,
    size: Option<usize>,
    root: Option<(usize, usize)>,
    has_prev: bool,
    url_file_spec: bool,
}

enum Value {
    Integer(usize),
    Reference(usize, usize),
    Dictionary(Fields),
    Name(Key),
    Https,
    Other,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Key {
    Length,
    Size,
    Root,
    Prev,
    S,
    Uri,
    SubmitForm,
    File,
    FileSystem,
    Url,
    AlternateFile,
    Other,
}

fn whitespace(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\r' | b' ')
}

fn boundary(byte: u8) -> bool {
    whitespace(byte) || b"()<>[]{}/%".contains(&byte)
}

fn decimal(bytes: &[u8]) -> Option<usize> {
    if bytes.is_empty() {
        return None;
    }
    bytes.iter().try_fold(0usize, |n, &byte| {
        let digit = byte.checked_sub(b'0').filter(|d| *d < 10)?;
        n.checked_mul(10)?.checked_add(usize::from(digit))
    })
}

fn hex(byte: u8) -> Result<u8, Denial> {
    char::from(byte)
        .to_digit(16)
        .and_then(|digit| u8::try_from(digit).ok())
        .ok_or(Denial::Malformed)
}

// Copies of the cursor allow bounded lookahead for indirect references.
#[derive(Clone, Copy)]
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn byte(&mut self) -> Result<u8, Denial> {
        self.rest
            .split_off_first()
            .copied()
            .ok_or(Denial::Malformed)
    }

    fn consume(&mut self, prefix: &[u8]) -> bool {
        if let Some(rest) = self.rest.strip_prefix(prefix) {
            self.rest = rest;
            return true;
        }
        false
    }

    fn line(&mut self) -> Option<&'a [u8]> {
        let end = self.rest.iter().position(|b| matches!(b, b'\r' | b'\n'))?;
        let (line, rest) = self.rest.split_at_checked(end)?;
        self.rest = rest;
        self.consume(b"\r");
        self.consume(b"\n");
        Some(line)
    }

    fn skip_space(&mut self) {
        loop {
            while let Some((&byte, rest)) = self.rest.split_first() {
                if !whitespace(byte) {
                    break;
                }
                self.rest = rest;
            }
            if !self.rest.starts_with(b"%") {
                return;
            }
            if self.line().is_none() {
                self.rest = &[];
                return;
            }
        }
    }

    fn raw_word(&mut self) -> &'a [u8] {
        match self.rest.iter().position(|&b| boundary(b)) {
            Some(end) => self.rest.split_off(..end).unwrap_or_default(),
            None => std::mem::take(&mut self.rest),
        }
    }

    fn word(&mut self) -> &'a [u8] {
        self.skip_space();
        self.raw_word()
    }

    fn consume_word(&mut self, keyword: &[u8]) -> bool {
        let mut trial = *self;
        if trial.word() != keyword {
            return false;
        }
        *self = trial;
        true
    }

    // PDF names are case-sensitive byte strings. Split at *raw* delimiters
    // and decode exactly once. A decoded delimiter stays inside the name.
    fn name(&mut self) -> Result<Key, Denial> {
        if !self.consume(b"/") {
            return Err(Denial::Malformed);
        }
        let mut raw = self.raw_word().iter().copied();
        let mut decoded = [0u8; 127];
        let capacity = decoded.len();
        let mut slots = decoded.iter_mut();
        while let Some(byte) = raw.next() {
            let byte = if byte == b'#' {
                let high = hex(raw.next().ok_or(Denial::Malformed)?)?;
                let low = hex(raw.next().ok_or(Denial::Malformed)?)?;
                (high << 4) | low
            } else {
                byte
            };
            // Reject controls and invisible characters before classification.
            if !(b' '..=b'~').contains(&byte) {
                return Err(Denial::Malformed);
            }
            *slots.next().ok_or(Denial::Unsupported)? = byte;
        }
        let len = capacity.checked_sub(slots.len()).ok_or(Denial::Malformed)?;
        match decoded.get(..len).ok_or(Denial::Malformed)? {
            b"JavaScript" | b"JS" => Err(Denial::JavaScript),
            b"OpenAction" => Err(Denial::OpenAction),
            b"AA" => Err(Denial::AdditionalActions),
            b"Launch" => Err(Denial::Launch),
            b"S" => Ok(Key::S),
            b"URI" => Ok(Key::Uri),
            b"SubmitForm" => Ok(Key::SubmitForm),
            b"F" => Ok(Key::File),
            b"FS" => Ok(Key::FileSystem),
            b"URL" => Ok(Key::Url),
            b"UF" | b"DOS" | b"Mac" | b"Unix" | b"RF" => Ok(Key::AlternateFile),
            b"ImportData" => Err(Denial::ImportData),
            b"EmbeddedFile" | b"EmbeddedFiles" | b"EF" => Err(Denial::EmbeddedFile),
            b"RichMedia" => Err(Denial::RichMedia),
            b"XFA" => Err(Denial::Xfa),
            b"Encrypt" => Err(Denial::Encrypted),
            b"ObjStm" | b"XRef" | b"XRefStm" => Err(Denial::Unsupported),
            b"Prev" => Ok(Key::Prev),
            b"Length" => Ok(Key::Length),
            b"Size" => Ok(Key::Size),
            b"Root" => Ok(Key::Root),
            _ => Ok(Key::Other),
        }
    }

    fn value(&mut self, depth: usize, key: Key) -> Result<Value, Denial> {
        self.skip_space();
        match self.rest.first().copied() {
            Some(b'/') => match self.name()? {
                Key::Uri if key != Key::S => Err(Denial::Uri),
                Key::SubmitForm if key != Key::S => Err(Denial::SubmitForm),
                name => Ok(Value::Name(name)),
            },
            Some(b'<') if self.consume(b"<<") => {
                self.dictionary(depth.checked_sub(1).ok_or(Denial::DepthLimit)?)
            }
            Some(b'(' | b'<') => self.string(depth, key),
            Some(b'[') => {
                let inner = depth.checked_sub(1).ok_or(Denial::DepthLimit)?;
                self.byte()?;
                loop {
                    self.skip_space();
                    if self.consume(b"]") {
                        return Ok(Value::Other);
                    }
                    self.value(inner, Key::Other)?;
                }
            }
            _ => self.scalar(),
        }
    }

    // Resolve after the closing delimiter. /F may precede /S, and a nested
    // dictionary or another action must never supply the missing target.
    fn dictionary(&mut self, depth: usize) -> Result<Value, Denial> {
        let mut fields = Fields::default();
        let mut subtype = None;
        let mut uri = false;
        let mut submit = false;
        let mut file = None;
        let mut url_fs = false;
        let mut alternate = false;
        let mut pairs = 0usize;
        loop {
            self.skip_space();
            if self.consume(b">>") {
                break;
            }
            pairs = pairs.checked_add(1).ok_or(Denial::Malformed)?;
            let key = self.name()?;
            let value = self.value(depth, key)?;
            match (key, value) {
                (Key::S, value) if subtype.is_none() => {
                    subtype = Some(match value {
                        Value::Name(name) => name,
                        _ => Key::Other,
                    });
                }
                (Key::Uri, Value::Https) if !uri => uri = true,
                (Key::Uri, _) => return Err(Denial::Uri),
                (Key::SubmitForm, Value::Https) if !submit => submit = true,
                (Key::SubmitForm, _) => return Err(Denial::SubmitForm),
                (Key::File, value) if file.is_none() => file = Some(value),
                (Key::FileSystem, Value::Name(Key::Url)) if !url_fs => url_fs = true,
                (Key::AlternateFile, _) => alternate = true,
                (Key::Length, Value::Integer(n)) if fields.length.is_none() => {
                    fields.length = Some(n)
                }
                (Key::Size, Value::Integer(n)) if fields.size.is_none() => fields.size = Some(n),
                (Key::Root, Value::Reference(id, generation)) if fields.root.is_none() => {
                    fields.root = Some((id, generation));
                }
                (Key::Prev, _) => fields.has_prev = true,
                (Key::Other | Key::Url, _) => {}
                _ => return Err(Denial::Malformed),
            }
        }
        // Support an inline URL file specification only in its two-field form.
        let direct = matches!(file, Some(Value::Https));
        fields.url_file_spec = pairs == 2 && url_fs && direct;
        let inline = matches!(file, Some(Value::Dictionary(spec)) if spec.url_file_spec);
        match subtype {
            Some(Key::Uri) if !uri => return Err(Denial::Uri),
            Some(Key::SubmitForm) if alternate || !(direct || inline) => {
                return Err(Denial::SubmitForm);
            }
            _ => {}
        }
        Ok(Value::Dictionary(fields))
    }

    // Only destination candidates require storage. Decoding never feeds bytes
    // back into the PDF lexer. An odd final hex digit gets a zero low nibble.
    fn string(&mut self, depth: usize, key: Key) -> Result<Value, Denial> {
        let target = matches!(key, Key::Uri | Key::SubmitForm | Key::File);
        let literal = !self.consume(b"<");
        let mut bytes = Vec::new();
        let mut emit = |byte| {
            // Other hex strings can carry arbitrary binary data (e.g. /ID).
            if (literal || target || key == Key::AlternateFile) && !(b' '..=b'~').contains(&byte) {
                return Err(Denial::Malformed);
            }
            if target {
                if bytes.len() >= MAX_URL_BYTES {
                    return Err(Denial::Unsupported);
                }
                bytes.try_reserve(1).map_err(|_| Denial::Capacity)?;
                bytes.push(byte);
            }
            Ok(())
        };
        if !literal {
            let mut high = None;
            loop {
                match self.byte()? {
                    b'>' => {
                        if let Some(n) = high {
                            emit(n)?;
                        }
                        break;
                    }
                    b if whitespace(b) => {}
                    b => {
                        let digit = hex(b)?;
                        if let Some(n) = high.take() {
                            emit(n | digit)?;
                        } else {
                            high = Some(digit << 4);
                        }
                    }
                }
            }
        } else {
            self.byte()?;
            let mut nesting = 1usize;
            if depth == 0 {
                return Err(Denial::DepthLimit);
            }
            loop {
                let byte = match self.byte()? {
                    b'(' => {
                        nesting = nesting.checked_add(1).ok_or(Denial::DepthLimit)?;
                        if nesting > depth {
                            return Err(Denial::DepthLimit);
                        }
                        b'('
                    }
                    b')' => {
                        nesting = nesting.checked_sub(1).ok_or(Denial::Malformed)?;
                        if nesting == 0 {
                            break;
                        }
                        b')'
                    }
                    b'\\' => self.escape()?,
                    b => b,
                };
                emit(byte)?;
            }
        }
        if target && safe_https(&bytes) {
            Ok(Value::Https)
        } else {
            Ok(Value::Other)
        }
    }

    fn escape(&mut self) -> Result<u8, Denial> {
        match self.byte()? {
            b @ (b'(' | b')' | b'\\') => Ok(b),
            b @ b'0'..=b'7' => {
                let mut value = b & 7;
                for _ in 0..2 {
                    if !matches!(self.rest.first(), Some(b'0'..=b'7')) {
                        break;
                    }
                    let digit = self.byte()? & 7;
                    value = value
                        .checked_mul(8)
                        .and_then(|v| v.checked_add(digit))
                        .ok_or(Denial::Malformed)?;
                }
                Ok(value)
            }
            // No controls, line continuations or unknown reader-specific escapes.
            _ => Err(Denial::Malformed),
        }
    }

    fn scalar(&mut self) -> Result<Value, Denial> {
        let token = self.raw_word();
        if matches!(token, b"true" | b"false" | b"null") {
            return Ok(Value::Other);
        }
        if let Some(n) = decimal(token) {
            let mut trial = *self;
            if let Some(generation) = decimal(trial.word()) {
                if trial.word() == b"R" {
                    if n == 0 || generation >= 65_535 {
                        return Err(Denial::Malformed);
                    }
                    *self = trial;
                    return Ok(Value::Reference(n, generation));
                }
            }
            return Ok(Value::Integer(n));
        }
        // Other PDF numbers can have a sign and one decimal point. They
        // cannot serve as lengths, offsets or reference components.
        let digits = match token {
            [b'+' | b'-', rest @ ..] => rest,
            _ => token,
        };
        let mut dot = false;
        for byte in digits {
            if *byte == b'.' && !dot {
                dot = true;
            } else if !byte.is_ascii_digit() {
                return Err(Denial::Malformed);
            }
        }
        if digits.is_empty() || digits == b"." || (!dot && decimal(digits).is_none()) {
            return Err(Denial::Malformed);
        }
        Ok(Value::Other)
    }

    // Never search binary data for endstream. Require the declared boundary
    // and its closing keyword before resuming object parsing.
    fn stream(&mut self, length: usize) -> Result<(), Denial> {
        if !self.consume(b"\r\n") && !self.consume(b"\n") {
            return Err(Denial::Malformed);
        }
        self.rest = self.rest.get(length..).ok_or(Denial::Malformed)?;
        self.consume(b"\r");
        self.consume(b"\n");
        if self.raw_word() != b"endstream" {
            return Err(Denial::Malformed);
        }
        Ok(())
    }

    fn xref(&mut self, objects: &mut [Object], offset: usize, depth: usize) -> Result<(), Denial> {
        let size = objects.len().checked_add(1).ok_or(Denial::InvalidXref)?;
        if objects.is_empty() || self.line() != Some(b"xref") {
            return Err(Denial::InvalidXref);
        }
        let count = self
            .line()
            .and_then(|line| line.strip_prefix(b"0 "))
            .and_then(decimal);
        if count != Some(size) {
            return Err(Denial::InvalidXref);
        }

        // Charge rows against actual parsed objects, never an attacker-supplied
        // count. No offset may target bytes in a string, comment or stream.
        self.row(0, 65_535, b"f")?;
        objects.sort_unstable_by_key(|object| object.id);
        for (index, object) in objects.iter().enumerate() {
            if index.checked_add(1) != Some(object.id) {
                return Err(Denial::InvalidXref);
            }
            self.row(object.offset, object.generation, b"n")?;
        }
        if self.word() != b"trailer" {
            return Err(Denial::InvalidXref);
        }
        let Value::Dictionary(fields) = self.value(depth, Key::Other)? else {
            return Err(Denial::InvalidXref);
        };
        // /Prev is also a legitimate link between adjacent outline items.
        if fields.has_prev {
            return Err(Denial::Unsupported);
        }
        let (root, generation) = fields.root.ok_or(Denial::InvalidXref)?;
        let catalog = root.checked_sub(1).and_then(|i| objects.get(i));
        if fields.size != Some(size)
            || !catalog.is_some_and(|o| o.dictionary && o.generation == generation)
            || self.word() != b"startxref"
            || self.line() != Some(b"")
            || self.line().and_then(decimal) != Some(offset)
            || !self.consume(b"%%EOF")
            || !self.rest.iter().copied().all(whitespace)
        {
            return Err(Denial::InvalidXref);
        }
        Ok(())
    }

    fn row(&mut self, offset: usize, generation: usize, flag: &[u8]) -> Result<(), Denial> {
        let (row, rest) = self.rest.split_at_checked(20).ok_or(Denial::InvalidXref)?;
        let fields = row
            .strip_suffix(b" \n")
            .or_else(|| row.strip_suffix(b"\r\n"))
            .or_else(|| row.strip_suffix(b" \r"))
            .ok_or(Denial::InvalidXref)?;
        let mut parts = fields.split(|&byte| byte == b' ');
        if parts.next().filter(|n| n.len() == 10).and_then(decimal) != Some(offset)
            || parts.next().filter(|n| n.len() == 5).and_then(decimal) != Some(generation)
            || parts.next() != Some(flag)
            || parts.next().is_some()
        {
            return Err(Denial::InvalidXref);
        }
        self.rest = rest;
        Ok(())
    }
}

// Inspect the original authority before WHATWG parsing can discard empty
// userinfo or normalize slashes. No decoding of the authority is allowed.
fn safe_https(bytes: &[u8]) -> bool {
    let Ok(raw) = std::str::from_utf8(bytes) else {
        return false;
    };
    if !bytes.iter().all(u8::is_ascii_graphic)
        || raw.contains(['\\', '"', '<', '>', '^', '`', '{', '|', '}'])
    {
        return false;
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return false;
    };
    let Some(authority) = rest.split(['/', '?', '#']).next() else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("https")
        || authority.is_empty()
        || authority.contains(['@', '%'])
        || authority.ends_with(':')
    {
        return false;
    }
    // Require printable ASCII even in percent escapes. Do not reinterpret
    // the resulting byte as another escape or a new URL delimiter.
    for part in raw.split('%').skip(1) {
        let [a, b, ..] = part.as_bytes() else {
            return false;
        };
        let (Ok(hi), Ok(lo)) = (hex(*a), hex(*b)) else {
            return false;
        };
        let decoded = (hi << 4) | lo;
        if !(b' '..=b'~').contains(&decoded) || decoded == b'\\' {
            return false;
        }
    }

    // reqwest re-exports url::Url. HTTPS uses the same special-host parser
    // as url::Host::parse. domain() excludes IPv6 and every IPv4 spelling,
    // including integer, octal, hex and abbreviated forms.
    let Ok(url) = Url::parse(raw) else {
        return false;
    };
    let Some(domain) = url.domain() else {
        return false;
    };
    let original = authority
        .split_once(':')
        .map_or(authority, |(host, _)| host);
    url.as_str().len() <= MAX_URL_BYTES
        && domain.eq_ignore_ascii_case(original)
        && domain.len() <= 253
        && domain.contains('.')
        && domain.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: TenantPolicy = TenantPolicy {
        tenant_id: 7,
        max_bytes: MAX_BYTES,
        max_objects: MAX_OBJECTS,
        max_depth: MAX_DEPTH,
        max_streams: MAX_STREAMS,
    };
    const ROOT: &str = "<< /Type /Catalog >>";

    fn pdf(objects: &[&str]) -> String {
        let mut doc = String::from("%PDF-1.7\n");
        let mut rows = String::from("0000000000 65535 f \n");
        for (index, body) in objects.iter().enumerate() {
            rows.push_str(&format!("{:010} 00000 n \n", doc.len()));
            doc.push_str(&format!("{} 0 obj\n{body}\nendobj\n", index + 1));
        }
        let offset = doc.len();
        let size = objects.len() + 1;
        doc.push_str(&format!(
            "xref\n0 {size}\n{rows}trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{offset}\n%%EOF"
        ));
        doc
    }

    fn check(policy: TenantPolicy, input: &str) -> Result<(), Denial> {
        PdfJsActionBlockGuard::new(7, policy)?.inspect(7, input.as_bytes())
    }

    fn object(body: &str) -> Result<(), Denial> {
        check(POLICY, &pdf(&[ROOT, body]))
    }

    #[test]
    fn scope_and_policy_precede_input() {
        for id in [-1, 0, 8] {
            let policy = TenantPolicy {
                tenant_id: id,
                max_bytes: 0,
                ..POLICY
            };
            assert_eq!(check(policy, ""), Err(Denial::InvalidScope));
            if id <= 0 {
                assert_eq!(
                    PdfJsActionBlockGuard::new(id, policy).err(),
                    Some(Denial::InvalidScope)
                );
            }
        }
        let guard = PdfJsActionBlockGuard::new(7, POLICY).unwrap();
        assert_eq!(guard.inspect(8, b""), Err(Denial::InvalidScope));
        for n in [0, MAX_OBJECTS + 1, usize::MAX] {
            assert_eq!(
                check(
                    TenantPolicy {
                        max_objects: n,
                        ..POLICY
                    },
                    ""
                ),
                Err(Denial::InvalidPolicy)
            );
        }
        for n in [0, MAX_BYTES + 1, usize::MAX] {
            assert_eq!(
                check(
                    TenantPolicy {
                        max_bytes: n,
                        ..POLICY
                    },
                    ""
                ),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn charges_full_bytes_objects_streams_and_mixed_depth_inclusively() {
        let stream = "<< /Length 3 >>\nstream\n/JS\nendstream";
        let doc = pdf(&[ROOT, stream, "<< /Text [(x)] >>"]);
        let exact = TenantPolicy {
            max_objects: 3,
            max_bytes: doc.len(),
            max_depth: 3,
            max_streams: 1,
            ..POLICY
        };
        assert_eq!(check(exact, &doc), Ok(()));
        assert_eq!(
            check(
                TenantPolicy {
                    max_objects: 2,
                    ..exact
                },
                &doc
            ),
            Err(Denial::ObjectLimit)
        );
        assert_eq!(
            check(
                TenantPolicy {
                    max_bytes: doc.len() - 1,
                    ..exact
                },
                &doc
            ),
            Err(Denial::ByteLimit)
        );
        assert_eq!(
            check(
                TenantPolicy {
                    max_depth: 2,
                    ..exact
                },
                &doc
            ),
            Err(Denial::DepthLimit)
        );
        assert_eq!(
            check(
                TenantPolicy {
                    max_streams: 1,
                    ..POLICY
                },
                &pdf(&[ROOT, stream, stream])
            ),
            Err(Denial::StreamLimit)
        );
        assert_eq!(object(&"<< /K ".repeat(10_000)), Err(Denial::DepthLimit));
    }

    #[test]
    fn blocks_names_in_keys_and_values_even_when_fully_escaped() {
        for (name, reason) in [
            ("JS", Denial::JavaScript),
            ("JavaScript", Denial::JavaScript),
            ("OpenAction", Denial::OpenAction),
            ("AA", Denial::AdditionalActions),
            ("Launch", Denial::Launch),
            ("EmbeddedFiles", Denial::EmbeddedFile),
            ("RichMedia", Denial::RichMedia),
        ] {
            let escaped = name
                .bytes()
                .map(|b| format!("#{b:02x}"))
                .collect::<String>();
            for token in [name, &escaped] {
                assert_eq!(object(&format!("<</{token} null>>")), Err(reason));
                assert_eq!(object(&format!("[<</S/{token}>>]")), Err(reason));
            }
        }
        let doc = pdf(&[ROOT]).replace("/Root", "/#4Aava#53cript null /Root");
        assert_eq!(check(POLICY, &doc), Err(Denial::JavaScript));
    }

    #[test]
    fn no_second_name_decode_or_scanning_inert_text_as_names() {
        let data = "endstream\nendobj\n/AA /Launch";
        let stream = format!("<< /L#65ngth {} >>\nstream\n{data}\nendstream", data.len());
        let text = r"% /JS
        [/JSuffix /#234AS /Title#2FJS /aa (a \( /Launch \) (nested) /URI) <2f4a53>]";
        assert_eq!(check(POLICY, &pdf(&[ROOT, text, &stream])), Ok(()));
        assert_eq!(
            check(POLICY, &pdf(&[ROOT, &stream, "/J#53"])),
            Err(Denial::JavaScript)
        );
        for bad in [
            "/J#",
            "/J#5",
            "/J#5g",
            "/JS#00",
            "/#0C",
            "/#C2#80",
            "/#E2#80#AE",
        ] {
            assert_eq!(object(bad), Err(Denial::Malformed));
        }
    }

    #[test]
    fn permits_direct_https_links_and_form_destinations_in_either_order() {
        for good in [
            "<</S/U#52I /#55RI % target\n(HtTpS://EXAMPLE.org:443/a%20b?q=a@b#top)>>",
            "<</URI(https://example.org/path)/S/URI>>",
            "<</URI(https://example.org/a(b)c)>>",
            r"<</URI(htt\160s://example.org/\(a\))>>",
            "<</URI<68747470733a2f2f6578616d706c652e6f7267>>>",
            "<</SubmitForm(https://example.org)>>",
            "<</F(https://example.org/post)/S/Sub#6DitForm>>",
            "<</S/SubmitForm/F<</FS/URL/F(https://example.org/post)>>>>",
        ] {
            assert_eq!(object(good), Ok(()));
        }
    }

    #[test]
    fn raw_authority_and_parsed_host_must_both_be_safe() {
        for bad in [
            "http://example.org",
            "file:///example.org",
            "javascript:test",
            "//example.org",
            "https:///example.org",
            "https://example.org:",
            "https://example.org:65536",
            "https://@example.org",
            "https://a:b@example.org",
            "https://a%40example.org",
            "https://example..org",
            "https://-bad.example.org",
            "https://example.org/%",
            "https://192.0.2.1",
            "https://[2001:db8::1]",
            "https://[::ffff:192.0.2.1]",
            "https://192.0.2.1.",
            "https://192.1",
            "https://0300.0.2.1",
            "https://0xc0000201",
            "https://3221225985",
            "https://%31%39%32.0.2.1",
            "https://example.org/%5c",
            "https://example.org/%0c",
            "https://example.org/%E2%80%AE",
            "https://example.org/%EF%B8%8F",
            r"https://example.org\\@other.example",
            r"https://\100example.org",
        ] {
            assert_eq!(
                object(&format!("<</S/URI/U#52I({bad})>>")),
                Err(Denial::Uri)
            );
            assert_eq!(
                object(&format!("<</S/SubmitForm/#46({bad})>>")),
                Err(Denial::SubmitForm)
            );
            assert_eq!(
                object(&format!("<</SubmitForm({bad})>>")),
                Err(Denial::SubmitForm)
            );
        }
    }

    #[test]
    fn rejects_missing_ambiguous_indirect_and_cross_dictionary_targets() {
        for bad in [
            "/URI",
            "[/SubmitForm]",
            "<</S/URI>>",
            "<</S/SubmitForm>>",
            "<</S/URI/Other<</URI(https://example.org)>>>>",
            "[<</S/SubmitForm>><</F(https://example.org)>>]",
            "<</URI(https://example.org)/U#52I(https://other.example)>>",
            "<</S/SubmitForm/F(https://example.org)/#46(http://other.example)>>",
            "<</S/SubmitForm/F(https://example.org)/UF(http://other.example)>>",
            "<</S/SubmitForm/F<</FS/URL/F(http://example.org)>>>>",
            "<</S/SubmitForm/F<</FS/URL/F(https://example.org)/Unix(bad)>>>>",
            "<</S/SubmitForm/F 3 0 R>>",
            "<</URI 3 0 R>>",
            "<</URI(https://example.org)/S/URI/#53/SubmitForm>>",
            "<</S/URI/URI<687474703a2f2f6578616d706c652e6f7267>>>",
            "<</URI(https://example.org)/Next<</S/URI/URI(http://example.org)>>>>",
        ] {
            assert!(check(POLICY, &pdf(&[ROOT, bad, "(https://example.org)"])).is_err());
        }
    }

    #[test]
    fn rejects_controls_invisibles_and_oversized_destinations() {
        for c in [
            '\0',
            '\t',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert!(object(&format!("<</URI(https://example.org/{c})>>")).is_err());
            assert!(object(&format!("<</F(file{c}.pdf)>>")).is_err());
        }
        for bad in [
            "<</J\u{fe0f}S null>>",
            "<</K\u{c}null>>",
            r"<</URI(https://example.org/\014)>>",
        ] {
            assert!(object(bad).is_err());
        }
        let base = "https://example.org/";
        let exact = format!("{base}{}", "a".repeat(MAX_URL_BYTES - base.len()));
        assert_eq!(object(&format!("<</URI({exact})>>")), Ok(()));
        assert_eq!(
            object(&format!("<</URI({exact}a)>>")),
            Err(Denial::Unsupported)
        );
    }

    #[test]
    fn binary_identifiers_and_streams_are_opaque_but_hex_filenames_are_checked() {
        let doc = pdf(&[ROOT, "<< /Length 2 >>\nstream\n\0\x0c\nendstream"])
            .replace("/Root", "/ID [<0C00FF> <0C00FF>] /Root");
        assert_eq!(check(POLICY, &doc), Ok(()));
        for field in ["F", "UF"] {
            for hex in ["0c", "c285", "e280ae", "e1859f", "efb88f", "f3a08480"] {
                assert_eq!(
                    object(&format!("<</{field}<61{hex}2e706466>>>")),
                    Err(Denial::Malformed)
                );
            }
        }
    }

    #[test]
    fn refuses_truncation_bad_offsets_and_uninspectable_content() {
        let doc = pdf(&[ROOT, "<</S/URI/URI(https://example.org)>>"]);
        assert_eq!(check(POLICY, &doc), Ok(()));
        for end in 0..doc.len() {
            assert!(check(POLICY, &doc[..end]).is_err());
        }
        for bad in [
            doc.replace("0000000009", "0000000010"),
            doc.replace("/Root", "/Prev 9 /Root"),
            doc.replace("/Root", "/En#63rypt 2 0 R /Root"),
            doc.replace("%%EOF", "%%EOF\n3 0 obj /JS endobj"),
            doc.replace("0 3", "0 999999999999999999999999"),
        ] {
            assert!(check(POLICY, &bad).is_err());
        }
        for bad in [
            "<</Type/Obj#53tm>>",
            "<</Type/XRef>>",
            "<</Length 1>>\nstream\nabc\nendstream",
            "<</Length 999999999999999999999999>>",
            "<</K [ >>",
            "(unterminated",
            "<0g>",
            r"(\777)",
            r"(\)",
            "<</URI(https://example.org/\\\nfoo)>>",
        ] {
            assert!(object(bad).is_err());
        }
    }

    #[test]
    fn denials_never_carry_attachment_or_target_data() {
        let result =
            object("<</F(private.pdf)/Text(private body)/URI(http://example.org/private)>>");
        assert_eq!(format!("{result:?}"), "Err(Uri)");
    }
}

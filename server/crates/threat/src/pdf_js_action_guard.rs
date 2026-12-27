//! Offline preflight of one complete, transfer-decoded PDF. Only Ok(()) clears
//! this check. The caller still owns malware scanning and delivery policy.
//!
//! Accept one revision with a dense classic xref table and direct stream lengths.
//! Check names in every object and the trailer, including unreferenced objects.
//! Ordinary stream payloads are opaque. Object streams, alternate indexes and
//! encryption always fail closed, even when the tenant uses the maximum limits.
#![forbid(unsafe_code)]

// Match transport attachment screening. The other ceilings bound the object
// index, parser stack and number of independently framed stream payloads.
pub const MAX_BYTES: usize = 20 << 20;
pub const MAX_OBJECTS: usize = 65_536;
pub const MAX_DEPTH: usize = 64;
pub const MAX_STREAMS: usize = 8_192;

/// Trusted effective policy. All limits are positive and inclusive.
#[derive(Clone, Copy)]
pub struct TenantPolicy {
    pub tenant_id: i64,
    pub max_bytes: usize,
    pub max_objects: usize,
    /// Count dictionaries, arrays and nested literal parentheses together.
    pub max_depth: usize,
    pub max_streams: usize,
}

/// Fixed internal diagnostics. No filename, destination or document data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidPolicy,
    ByteLimit,
    ObjectLimit,
    DepthLimit,
    StreamLimit,
    Capacity,
    InvalidHeader,
    InvalidXref,
    Malformed,
    Unsupported,
    Encrypted,
    JavaScript,
    OpenAction,
    AdditionalActions,
    Launch,
    Uri,
    SubmitForm,
    ImportData,
    EmbeddedFile,
    RichMedia,
    Xfa,
}

pub struct PdfJsActionGuard {
    policy: TenantPolicy,
}

impl PdfJsActionGuard {
    /// Bind the policy to the independently authenticated tenant.
    pub fn new(tenant_id: i64, policy: TenantPolicy) -> Result<Self, Denial> {
        if tenant_id <= 0 || tenant_id != policy.tenant_id {
            return Err(Denial::InvalidScope);
        }
        if !(1..=MAX_BYTES).contains(&policy.max_bytes)
            || !(1..=MAX_OBJECTS).contains(&policy.max_objects)
            || !(1..=MAX_DEPTH).contains(&policy.max_depth)
            || !(1..=MAX_STREAMS).contains(&policy.max_streams)
        {
            return Err(Denial::InvalidPolicy);
        }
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
            let value = reader.value(policy.max_depth)?;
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
}

enum Value {
    Integer(usize),
    Reference(usize, usize),
    Dictionary(Fields),
    Other,
}

enum Key {
    Length,
    Size,
    Root,
    Prev,
    Other,
}

fn whitespace(byte: u8) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | 0x0c | b'\r' | b' ')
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
            if byte == 0 {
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
            b"URI" => Err(Denial::Uri),
            b"SubmitForm" => Err(Denial::SubmitForm),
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

    // Only a bounded dictionary or array can recurse. Literal strings use
    // the same remaining budget without consuming additional stack frames.
    fn value(&mut self, depth: usize) -> Result<Value, Denial> {
        self.skip_space();
        match self.rest.first().copied() {
            Some(b'/') => {
                self.name()?;
            }
            Some(b'(') => self.literal(depth)?,
            Some(b'<') if self.consume(b"<<") => {
                return self.dictionary(depth.checked_sub(1).ok_or(Denial::DepthLimit)?);
            }
            Some(b'<') => {
                self.byte()?;
                loop {
                    match self.byte()? {
                        b'>' => break,
                        b if whitespace(b) => {}
                        b => {
                            hex(b)?;
                        }
                    }
                }
            }
            Some(b'[') => {
                let inner = depth.checked_sub(1).ok_or(Denial::DepthLimit)?;
                self.byte()?;
                loop {
                    self.skip_space();
                    if self.consume(b"]") {
                        break;
                    }
                    self.value(inner)?;
                }
            }
            _ => return self.scalar(),
        }
        Ok(Value::Other)
    }

    fn dictionary(&mut self, depth: usize) -> Result<Value, Denial> {
        let mut fields = Fields::default();
        loop {
            self.skip_space();
            if self.consume(b">>") {
                return Ok(Value::Dictionary(fields));
            }
            let key = self.name()?;
            let value = self.value(depth)?;
            match (key, value) {
                (Key::Length, Value::Integer(n)) if fields.length.is_none() => {
                    fields.length = Some(n)
                }
                (Key::Size, Value::Integer(n)) if fields.size.is_none() => fields.size = Some(n),
                (Key::Root, Value::Reference(id, generation)) if fields.root.is_none() => {
                    fields.root = Some((id, generation));
                }
                (Key::Prev, _) => fields.has_prev = true,
                (Key::Other, _) => {}
                _ => return Err(Denial::Malformed),
            }
        }
    }

    fn literal(&mut self, depth: usize) -> Result<(), Denial> {
        let mut nesting = 0usize;
        loop {
            match self.byte()? {
                b'(' => {
                    nesting = nesting.checked_add(1).ok_or(Denial::DepthLimit)?;
                    if nesting > depth {
                        return Err(Denial::DepthLimit);
                    }
                }
                b')' => {
                    nesting = nesting.checked_sub(1).ok_or(Denial::Malformed)?;
                    if nesting == 0 {
                        return Ok(());
                    }
                }
                b'\\' => {
                    self.byte()?;
                }
                _ => {}
            }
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
        let Value::Dictionary(fields) = self.value(depth)? else {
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

    // Serialize fresh offsets so a change in the body tests that change alone.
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

    fn stream(data: &str) -> String {
        format!(
            "<< /L#65ngth {} >>\nstream\r\n{data}\nendstream",
            data.len()
        )
    }

    fn check(policy: TenantPolicy, pdf: &str) -> Result<(), Denial> {
        PdfJsActionGuard::new(7, policy)?.inspect(7, pdf.as_bytes())
    }

    #[test]
    fn scope_precedes_policy_and_input() {
        for id in [0, -1, 8] {
            let policy = TenantPolicy {
                tenant_id: id,
                max_bytes: 0,
                ..POLICY
            };
            assert_eq!(
                PdfJsActionGuard::new(7, policy).err(),
                Some(Denial::InvalidScope)
            );
            if id <= 0 {
                assert_eq!(
                    PdfJsActionGuard::new(id, policy).err(),
                    Some(Denial::InvalidScope)
                );
            }
        }
        let guard = PdfJsActionGuard::new(7, POLICY).unwrap();
        assert_eq!(guard.inspect(8, b""), Err(Denial::InvalidScope));
    }

    #[test]
    fn positive_limits_are_never_clamped() {
        assert_eq!(check(POLICY, &pdf(&[ROOT])), Ok(()));
        for policy in [
            TenantPolicy {
                max_bytes: 0,
                ..POLICY
            },
            TenantPolicy {
                max_objects: 0,
                ..POLICY
            },
            TenantPolicy {
                max_depth: 0,
                ..POLICY
            },
            TenantPolicy {
                max_streams: 0,
                ..POLICY
            },
            TenantPolicy {
                max_bytes: MAX_BYTES + 1,
                ..POLICY
            },
            TenantPolicy {
                max_objects: MAX_OBJECTS + 1,
                ..POLICY
            },
            TenantPolicy {
                max_depth: MAX_DEPTH + 1,
                ..POLICY
            },
            TenantPolicy {
                max_streams: MAX_STREAMS + 1,
                ..POLICY
            },
        ] {
            assert_eq!(check(policy, ""), Err(Denial::InvalidPolicy));
        }
    }

    #[test]
    fn limits_are_inclusive_and_reset_per_attachment() {
        let doc = pdf(&["<< /Data [ (abc) ] >>", &stream(""), &stream("abc")]);
        let exact = TenantPolicy {
            max_bytes: doc.len(),
            max_objects: 3,
            max_depth: 3,
            max_streams: 2,
            ..POLICY
        };
        let guard = PdfJsActionGuard::new(7, exact).unwrap();
        for _ in 0..2 {
            assert_eq!(guard.inspect(7, doc.as_bytes()), Ok(()));
        }
        for (policy, denial) in [
            (
                TenantPolicy {
                    max_bytes: doc.len() - 1,
                    ..exact
                },
                Denial::ByteLimit,
            ),
            (
                TenantPolicy {
                    max_objects: 2,
                    ..exact
                },
                Denial::ObjectLimit,
            ),
            (
                TenantPolicy {
                    max_depth: 2,
                    ..exact
                },
                Denial::DepthLimit,
            ),
            (
                TenantPolicy {
                    max_streams: 1,
                    ..exact
                },
                Denial::StreamLimit,
            ),
        ] {
            assert_eq!(check(policy, &doc), Err(denial));
        }
    }

    #[test]
    fn deep_or_mixed_nesting_cannot_reset_the_depth_budget() {
        for (open, close) in [("<< /K ", " >>"), ("[", "]"), ("(", ")")] {
            let exact = format!("{}null{}", open.repeat(MAX_DEPTH), close.repeat(MAX_DEPTH));
            assert_eq!(check(POLICY, &pdf(&[ROOT, &exact])), Ok(()));
            let deep = open.repeat(10_000);
            assert_eq!(check(POLICY, &pdf(&[ROOT, &deep])), Err(Denial::DepthLimit));
        }
        let mixed = pdf(&[ROOT, "[<< /K ((inner)) >>]"]);
        assert_eq!(
            check(
                TenantPolicy {
                    max_depth: 3,
                    ..POLICY
                },
                &mixed
            ),
            Err(Denial::DepthLimit)
        );
    }

    #[test]
    fn blocks_keys_and_values_even_when_every_byte_is_escaped() {
        for (name, denial) in [
            ("JavaScript", Denial::JavaScript),
            ("JS", Denial::JavaScript),
            ("OpenAction", Denial::OpenAction),
            ("AA", Denial::AdditionalActions),
            ("Launch", Denial::Launch),
            ("URI", Denial::Uri),
            ("SubmitForm", Denial::SubmitForm),
            ("ImportData", Denial::ImportData),
            ("EmbeddedFile", Denial::EmbeddedFile),
            ("EmbeddedFiles", Denial::EmbeddedFile),
            ("EF", Denial::EmbeddedFile),
            ("RichMedia", Denial::RichMedia),
            ("XFA", Denial::Xfa),
        ] {
            let escaped = name
                .bytes()
                .map(|b| format!("#{b:02x}"))
                .collect::<String>();
            for spelling in [name, escaped.as_str()] {
                let key = format!("<</{spelling}(private)>>");
                let value = format!("[<</S/{spelling}>>]");
                for body in [key, value] {
                    assert_eq!(check(POLICY, &pdf(&[ROOT, &body])), Err(denial));
                }
            }
        }
        let doc = pdf(&[ROOT, "<< /S /#4Aava#53cri#70t% note\r>>"]);
        assert_eq!(check(POLICY, &doc), Err(Denial::JavaScript));
    }

    #[test]
    fn harmless_text_and_binary_payloads_are_not_action_names() {
        let doc = pdf(&[
            "<< /Type/Catalog /Pages 2 0 R /Title (a \\( /JS \\) (nested) \\\\) >>",
            "<< /Type/Pages /Count 1 /Kids [3 0 R] >>",
            "<< /Type/Page /Parent 2 0 R /Contents 4 0 R /MediaBox [0 0 612 792] >>",
            &stream("endstream\nendobj\n9 0 obj /Launch \0 [ ( % /JS"),
            "% /AA /URI\r[ /JSuffix /Title#2FJS /#234AS <2F4A53> true false null -1.5 +2 .3 ]",
        ]);
        assert_eq!(check(POLICY, &doc), Ok(()));
        let mut binary = doc.into_bytes();
        let nul = binary.iter().position(|&b| b == 0).unwrap();
        binary[nul] = 0xff;
        assert_eq!(
            PdfJsActionGuard::new(7, POLICY)
                .unwrap()
                .inspect(7, &binary),
            Ok(())
        );
    }

    #[test]
    fn resumes_after_stream_and_ignores_no_real_object() {
        let doc = pdf(&[ROOT, &stream("stream\n/Title"), "<< /AA null >>"]);
        assert_eq!(check(POLICY, &doc), Err(Denial::AdditionalActions));
        for body in [
            "<< >>\nstream\nabc\nendstream",
            "<< /Length 3 0 R >>\nstream\nabc\nendstream",
            "<< /Length 3 /L#65ngth 3 >>\nstream\nabc\nendstream",
            "<< /Length 2 >>\nstream\nabc\nendstream",
            "<< /Length 999999999999999999999999 >>\nstream\nabc\nendstream",
            "<< /Length 3 >>\nstream abc\nendstream",
            "<< /Length 3 >>\nstream\nabc\nendstreamX",
        ] {
            assert_eq!(check(POLICY, &pdf(&[ROOT, body])), Err(Denial::Malformed));
        }
    }

    #[test]
    fn refuses_encryption_and_alternate_indexes() {
        let doc = pdf(&[ROOT]);
        for key in ["Encrypt", "En#63rypt"] {
            let encrypted = doc.replace("/Root", &format!("/{key} 1 0 R /Root"));
            assert_eq!(check(POLICY, &encrypted), Err(Denial::Encrypted));
        }
        for key in ["Prev", "XRefStm"] {
            let alternate = doc.replace("/Root", &format!("/{key} 9 /Root"));
            assert_eq!(check(POLICY, &alternate), Err(Denial::Unsupported));
        }
        for kind in ["ObjStm", "Obj#53tm", "XRef"] {
            let body = format!("<< /Type /{kind} /Length 0 >>\nstream\n\nendstream");
            assert_eq!(
                check(POLICY, &pdf(&[ROOT, &body])),
                Err(Denial::Unsupported)
            );
        }
    }

    #[test]
    fn validates_classic_table_and_trailer_against_actual_objects() {
        let doc = pdf(&[ROOT]);
        for (from, to) in [
            ("xref\n0 2", "xref\n0 0"),
            ("xref\n0 2", "xref\n1 2"),
            ("xref\n0 2", "xref\n0 99999999999999999999999"),
            ("xref\n0 2", "xref\n0 2junk"),
            ("65535 f", "65535 n"),
            ("0000000009", "0000000010"),
            ("00000 n", "00001 n"),
            ("00000 n", "00000 f"),
            ("/Size 2", "/Size 3"),
            ("/Root 1 0 R", "/Root 2 0 R"),
            ("startxref\n", "startxref\n-"),
            ("startxref\n", "startxref\n1"),
            ("%%EOF", "%%EOF\n2 0 obj /JS endobj"),
        ] {
            assert_eq!(
                check(POLICY, &doc.replacen(from, to, 1)),
                Err(Denial::InvalidXref)
            );
        }
        let duplicate = pdf(&[ROOT, "null"]).replace("2 0 obj", "1 0 obj");
        assert_eq!(check(POLICY, &duplicate), Err(Denial::InvalidXref));
        for body in ["null", "1 0 R", &stream("abc")] {
            assert_eq!(check(POLICY, &pdf(&[body])), Err(Denial::InvalidXref));
        }
    }

    #[test]
    fn binary_header_crlf_table_and_outline_links_are_supported() {
        let mut bytes = b"%PDF-1.5\r\n%\xe2\xe3\xcf\xd3\r\n".to_vec();
        let first = bytes.len();
        bytes.extend_from_slice(b"1 0 obj\r\n<< /Type /Catalog >>\r\nendobj\r\n");
        let second = bytes.len();
        bytes.extend_from_slice(b"2 0 obj\r\n<< /Prev 1 0 R >>\r\nendobj\r\n");
        let offset = bytes.len();
        let table = format!(
            "xref\r\n0 3\r\n0000000000 65535 f\r\n{first:010} 00000 n\r\n{second:010} 00000 n\r\n\
             trailer\r\n<< /Size 3 /Root 1 0 R >>\r\nstartxref\r\n{offset}\r\n%%EOF\r\n"
        );
        bytes.extend_from_slice(table.as_bytes());
        assert_eq!(
            PdfJsActionGuard::new(7, POLICY).unwrap().inspect(7, &bytes),
            Ok(())
        );
    }

    #[test]
    fn malformed_tokens_and_mismatched_delimiters_fail_closed() {
        for token in [
            "/J#",
            "/J#5",
            "/J#5g",
            "/JS#00",
            "<0g>",
            "([",
            "(dangling\\",
            "[]]",
            "[>>",
            "<< /A >>",
            "<< /A [ >>",
            "[)",
            "endobj",
            "+",
            ".",
            "1.2.3",
        ] {
            assert_eq!(check(POLICY, &pdf(&[ROOT, token])), Err(Denial::Malformed));
        }
        for input in [
            "",
            "prefix%PDF-1.5\n",
            "%PDF-1.99\n",
            "%PDF-2.1\n",
            "%PDF-1.7junk\n",
        ] {
            assert_eq!(check(POLICY, input), Err(Denial::InvalidHeader));
        }
    }

    #[test]
    fn every_truncation_of_a_complete_document_fails() {
        let doc = pdf(&[ROOT, &stream("abc"), "<< /Text (a\\)b) >>"]);
        assert_eq!(check(POLICY, &doc), Ok(()));
        for end in 0..doc.len() {
            assert!(check(POLICY, &doc[..end]).is_err());
        }
    }

    #[test]
    fn diagnostics_reveal_only_the_fixed_reason() {
        let doc = pdf(&["<< /F (private.pdf) /Text (private contents) /URI (https://example.invalid/private) >>"]);
        assert_eq!(format!("{:?}", check(POLICY, &doc)), "Err(Uri)");
    }
}

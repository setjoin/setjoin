//! Bounded WBXML 1.3 for ActiveSync. The header uses public ID 1 and UTF-8.
//! Tag dictionaries belong to the caller. Attributes, literals, entities,
//! processing instructions and extensions are outside this profile.
//!
//! Payloads borrow the input. STR_T offsets stay compact even when many nodes
//! reference the same long string. Encoding omits redundant page switches and
//! uses the short tag form for empty elements.

/// Maximum complete HTTP body, including the header and string table.
pub const MAX_BODY_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_STRING_TABLE_BYTES: usize = 64 * 1024;
/// Includes the root and every content node.
pub const MAX_NODES: usize = 65_536;
/// Element nesting, counting the root as level one.
pub const MAX_DEPTH: usize = 32;

const HEADER: [u8; 3] = [0x03, 0x01, 0x6a];
const SWITCH_PAGE: u8 = 0x00;
const END: u8 = 0x01;
const STR_I: u8 = 0x03;
const STR_T: u8 = 0x83;
const OPAQUE: u8 = 0xc3;
const CONTENT: u8 = 0x40;
const TAG_MASK: u8 = 0x3f;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Document<'a> {
    /// Empty or a sequence of NUL-terminated UTF-8 strings.
    pub string_table: &'a str,
    pub root: Element<'a>,
}

impl<'a> Document<'a> {
    /// Resolve an STR_T byte offset, which may point to a suffix of a string.
    pub fn table_string(&self, offset: u32) -> Result<&'a str, Error> {
        self.string_table
            .get(offset as usize..)
            .and_then(|suffix| suffix.split_once('\0'))
            .map(|(value, _)| value)
            .ok_or(Error::InvalidOffset)
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Element<'a> {
    pub page: u8,
    /// Page-local token in 0x05..=0x3f, without flags.
    pub tag: u8,
    pub children: Vec<Node<'a>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Node<'a> {
    Element(Element<'a>),
    Text(&'a str),
    TableString(u32),
    Opaque(&'a [u8]),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BodyTooLarge,
    TableTooLarge,
    TooManyNodes,
    TooDeep,
    Truncated,
    InvalidHeader,
    InvalidInteger,
    InvalidString,
    InvalidOffset,
    InvalidToken,
    TrailingData,
}

fn check_table_size(len: usize) -> Result<(), Error> {
    if len > MAX_STRING_TABLE_BYTES {
        return Err(Error::TableTooLarge);
    }
    Ok(())
}

fn check_table(table: &str) -> Result<(), Error> {
    if !table.is_empty() && !table.ends_with('\0') {
        return Err(Error::InvalidString);
    }
    Ok(())
}

// The validated table ends in NUL. Checking a reference needs no linear
// scan for its terminator, even for a large number of overlapping suffixes.
fn check_offset(table: &str, offset: u32) -> Result<(), Error> {
    let index = offset as usize;
    if index >= table.len() || !table.is_char_boundary(index) {
        return Err(Error::InvalidOffset);
    }
    Ok(())
}

fn check_element(tag: u8, depth: usize) -> Result<(), Error> {
    if depth > MAX_DEPTH {
        return Err(Error::TooDeep);
    }
    if !(0x05..=TAG_MASK).contains(&tag) {
        return Err(Error::InvalidToken);
    }
    Ok(())
}

// Both directions count the root once and charge each child before processing it.
#[derive(Default)]
struct State {
    page: u8,
    nodes: usize,
}

impl State {
    fn count_node(&mut self) -> Result<(), Error> {
        if self.nodes >= MAX_NODES {
            return Err(Error::TooManyNodes);
        }
        self.nodes += 1;
        Ok(())
    }
}

struct Decoder<'a> {
    rest: &'a [u8],
    state: State,
}

impl<'a> Decoder<'a> {
    fn byte(&mut self) -> Result<u8, Error> {
        let (&byte, rest) = self.rest.split_first().ok_or(Error::Truncated)?;
        self.rest = rest;
        Ok(byte)
    }

    fn take(&mut self, len: usize) -> Result<&'a [u8], Error> {
        let (bytes, rest) = self.rest.split_at_checked(len).ok_or(Error::Truncated)?;
        self.rest = rest;
        Ok(bytes)
    }

    fn mb_u_int32(&mut self) -> Result<u32, Error> {
        // Five seven-bit groups fit in u64. Check the high bits before narrowing.
        let mut value = 0_u64;
        for group in 0..5 {
            let byte = self.byte()?;
            if group == 0 && byte == 0x80 {
                return Err(Error::InvalidInteger);
            }
            value = (value << 7) | u64::from(byte & 0x7f);
            if byte & 0x80 == 0 {
                return u32::try_from(value).map_err(|_| Error::InvalidInteger);
            }
        }
        Err(Error::InvalidInteger)
    }

    fn token(&mut self) -> Result<u8, Error> {
        // Page changes persist across END, including changes made by descendants.
        loop {
            let token = self.byte()?;
            if token != SWITCH_PAGE {
                return Ok(token);
            }
            self.state.page = self.byte()?;
        }
    }

    fn inline(&mut self) -> Result<&'a str, Error> {
        let len = self
            .rest
            .iter()
            .position(|&b| b == 0)
            .ok_or(Error::Truncated)?;
        let text = self.take(len)?;
        self.byte()?;
        std::str::from_utf8(text).map_err(|_| Error::InvalidString)
    }

    fn element(&mut self, token: u8, table: &str, depth: usize) -> Result<Element<'a>, Error> {
        // Strip only the content flag so attribute-bearing tags fail validation.
        let tag = token & !CONTENT;
        check_element(tag, depth)?;
        let page = self.state.page;
        let mut children = Vec::new();
        if token & CONTENT != 0 {
            loop {
                let next = self.token()?;
                if next == END {
                    break;
                }
                self.state.count_node()?;
                children.push(match next {
                    STR_I => Node::Text(self.inline()?),
                    STR_T => {
                        let offset = self.mb_u_int32()?;
                        check_offset(table, offset)?;
                        Node::TableString(offset)
                    }
                    OPAQUE => {
                        let len = self.mb_u_int32()?;
                        Node::Opaque(self.take(len as usize)?)
                    }
                    _ => Node::Element(self.element(next, table, depth + 1)?),
                });
            }
        }
        Ok(Element {
            page,
            tag,
            children,
        })
    }
}

/// Decode exactly one document. No input length is used to reserve storage.
pub fn decode(bytes: &[u8]) -> Result<Document<'_>, Error> {
    if bytes.len() > MAX_BODY_BYTES {
        return Err(Error::BodyTooLarge);
    }
    let mut decoder = Decoder {
        rest: bytes,
        state: State::default(),
    };
    if decoder.take(HEADER.len())? != HEADER {
        return Err(Error::InvalidHeader);
    }
    let len = decoder.mb_u_int32()? as usize;
    check_table_size(len)?;
    let string_table = std::str::from_utf8(decoder.take(len)?).map_err(|_| Error::InvalidString)?;
    check_table(string_table)?;
    let token = decoder.token()?;
    decoder.state.count_node()?;
    let root = decoder.element(token, string_table, 1)?;
    if !decoder.rest.is_empty() {
        return Err(Error::TrailingData);
    }
    Ok(Document { string_table, root })
}

#[derive(Default)]
struct Encoder {
    bytes: Vec<u8>,
    state: State,
}

impl Encoder {
    fn append(&mut self, bytes: &[u8]) -> Result<(), Error> {
        if bytes.len() > MAX_BODY_BYTES - self.bytes.len() {
            return Err(Error::BodyTooLarge);
        }
        self.bytes.extend_from_slice(bytes);
        Ok(())
    }

    fn mb_u_int32(&mut self, value: u32) -> Result<(), Error> {
        for shift in [28, 21, 14, 7] {
            if value >> shift != 0 {
                self.append(&[((value >> shift) as u8) | 0x80])?;
            }
        }
        self.append(&[value as u8 & 0x7f])
    }

    fn element(&mut self, element: &Element<'_>, table: &str, depth: usize) -> Result<(), Error> {
        check_element(element.tag, depth)?;
        if element.page != self.state.page {
            self.append(&[SWITCH_PAGE, element.page])?;
            self.state.page = element.page;
        }
        if element.children.is_empty() {
            return self.append(&[element.tag]);
        }
        self.append(&[element.tag | CONTENT])?;
        for node in &element.children {
            self.state.count_node()?;
            match node {
                Node::Element(child) => self.element(child, table, depth + 1)?,
                Node::Text(text) => {
                    self.append(&[STR_I])?;
                    self.append(text.as_bytes())?;
                    if text.contains('\0') {
                        return Err(Error::InvalidString);
                    }
                    self.append(&[0])?;
                }
                Node::TableString(offset) => {
                    check_offset(table, *offset)?;
                    self.append(&[STR_T])?;
                    self.mb_u_int32(*offset)?;
                }
                Node::Opaque(data) => {
                    self.append(&[OPAQUE])?;
                    self.mb_u_int32(u32::try_from(data.len()).map_err(|_| Error::BodyTooLarge)?)?;
                    self.append(data)?;
                }
            }
        }
        self.append(&[END])
    }
}

/// Encode a document with the same size, tree and string limits as [`decode`].
pub fn encode(document: &Document<'_>) -> Result<Vec<u8>, Error> {
    let table = document.string_table;
    check_table_size(table.len())?;
    check_table(table)?;
    let mut encoder = Encoder::default();
    encoder.append(&HEADER)?;
    encoder.mb_u_int32(table.len() as u32)?;
    encoder.append(table.as_bytes())?;
    encoder.state.count_node()?;
    encoder.element(&document.root, table, 1)?;
    Ok(encoder.bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document<'a>(table: &'a str, children: Vec<Node<'a>>) -> Document<'a> {
        Document {
            string_table: table,
            root: Element {
                page: 0,
                tag: 5,
                children,
            },
        }
    }

    fn child(page: u8, tag: u8, children: Vec<Node<'_>>) -> Node<'_> {
        Node::Element(Element {
            page,
            tag,
            children,
        })
    }

    const MIXED: &[u8] = &[
        3, 1, 106, 5, b'a', 0, 0xc3, 0xa9, 0, 0x45, 0, 2, 0x46, 3, b'x', 0, 0, 17, 0x3f, 1, 0x07,
        0x83, 2, 0xc3, 4, 0, 1, 0xff, 0x83, 0, 0, 5, 1,
    ];

    #[test]
    fn mixed_content_and_page_state_across_end() {
        let expected = document(
            "a\0é\0",
            vec![
                child(2, 6, vec![Node::Text("x"), child(17, 63, vec![])]),
                child(17, 7, vec![]),
                Node::TableString(2),
                Node::Opaque(&[0, 1, 255, 0x83]),
                child(0, 5, vec![]),
            ],
        );
        assert_eq!(decode(MIXED), Ok(expected.clone()));
        assert_eq!(encode(&expected).unwrap(), MIXED);
        assert_eq!(expected.table_string(2), Ok("é"));
    }

    #[test]
    fn page_before_root_and_empty_content() {
        let bytes = [3, 1, 106, 0, 0, 7, 0x56, 1];
        let doc = decode(&bytes).unwrap();
        assert_eq!(doc.root.page, 7);
        assert_eq!(doc.root.tag, 0x16);
        assert!(doc.root.children.is_empty());
        assert_eq!(encode(&doc).unwrap(), [3, 1, 106, 0, 0, 7, 0x16]);
        let doc = document(
            "",
            vec![Node::Text(""), Node::Opaque(&[]), Node::Text("東京")],
        );
        let wire = encode(&doc).unwrap();
        assert_eq!(decode(&wire), Ok(doc));
    }

    #[test]
    fn mb_u_int32_boundaries() {
        for (value, bytes) in [
            (0, &[0][..]),
            (127, &[127]),
            (128, &[0x81, 0]),
            (16_383, &[0xff, 0x7f]),
            (16_384, &[0x81, 0x80, 0]),
            (1 << 21, &[0x81, 0x80, 0x80, 0]),
            (1 << 28, &[0x81, 0x80, 0x80, 0x80, 0]),
            (u32::MAX, &[0x8f, 0xff, 0xff, 0xff, 0x7f]),
        ] {
            let mut encoder = Encoder::default();
            encoder.mb_u_int32(value).unwrap();
            assert_eq!(encoder.bytes, bytes);
            let mut decoder = Decoder {
                rest: bytes,
                state: State::default(),
            };
            assert_eq!(decoder.mb_u_int32(), Ok(value));
            assert!(decoder.rest.is_empty());
        }
        for bytes in [
            &[0x80, 0][..],
            &[0x90, 0x80, 0x80, 0x80, 0],
            &[0x81, 0x80, 0x80, 0x80, 0x80, 0],
        ] {
            let mut decoder = Decoder {
                rest: bytes,
                state: State::default(),
            };
            assert_eq!(decoder.mb_u_int32(), Err(Error::InvalidInteger));
        }
    }

    #[test]
    fn rejects_incomplete_or_unsupported_input() {
        for len in 0..MIXED.len() {
            assert!(
                decode(&MIXED[..len]).is_err(),
                "accepted prefix of length {len}"
            );
        }
        for bytes in [
            &[2, 1, 106, 0, 5][..],
            &[3, 2, 106, 0, 5],
            &[3, 1, 4, 0, 5],
            &[3, 1, 106, 0x81],
            &[3, 1, 106, 0, 1],
            &[3, 1, 106, 0, 3, 0],
            &[3, 1, 106, 0, 5, 5],
            &[3, 1, 106, 0, 5, 1],
            &[3, 1, 106, 0, 0x45, 3, 0xff, 0, 1],
            &[3, 1, 106, 0, 0x45, 0xc3, 0x8f, 0xff, 0xff, 0xff, 0x7f, 1],
        ] {
            assert!(decode(bytes).is_err(), "accepted {bytes:?}");
        }
        for token in [
            2, 4, 0x40, 0x41, 0x42, 0x43, 0x44, 0x80, 0x84, 0x85, 0xc0, 0xc5,
        ] {
            assert_eq!(
                decode(&[3, 1, 106, 0, 0x45, token, 1]),
                Err(Error::InvalidToken)
            );
        }
    }

    #[test]
    fn validates_text_table_offsets_and_tag_bits() {
        assert_eq!(decode(&[3, 1, 106, 1, b'x', 5]), Err(Error::InvalidString));
        assert_eq!(
            decode(&[3, 1, 106, 2, 0xff, 0, 5]),
            Err(Error::InvalidString)
        );
        assert_eq!(encode(&document("x", vec![])), Err(Error::InvalidString));
        assert_eq!(
            encode(&document("", vec![Node::Text("a\0b")])),
            Err(Error::InvalidString)
        );
        for offset in [1, 3, 127] {
            let doc = document("é\0", vec![Node::TableString(offset)]);
            assert_eq!(doc.table_string(offset), Err(Error::InvalidOffset));
            assert_eq!(encode(&doc), Err(Error::InvalidOffset));
            assert_eq!(
                decode(&[3, 1, 106, 3, 0xc3, 0xa9, 0, 0x45, 0x83, offset as u8, 1]),
                Err(Error::InvalidOffset)
            );
        }
        for tag in [0, 4, 0x45, 0x85, 0xff] {
            assert_eq!(
                encode(&document("", vec![child(0, tag, vec![])])),
                Err(Error::InvalidToken)
            );
        }
    }

    #[test]
    fn depth_counts_empty_tags_but_not_text() {
        let mut doc = document("", vec![Node::Text("leaf")]);
        for _ in 1..32 {
            doc = document("", vec![Node::Element(doc.root)]);
        }
        let bytes = encode(&doc).unwrap();
        assert_eq!(decode(&bytes).unwrap(), doc);
        doc = document("", vec![Node::Element(doc.root)]);
        assert_eq!(encode(&doc), Err(Error::TooDeep));
        let mut bytes = vec![3, 1, 106, 0];
        bytes.extend([0x45; 32]);
        bytes.push(5);
        bytes.extend([1; 32]);
        assert_eq!(decode(&bytes), Err(Error::TooDeep));
    }

    #[test]
    fn node_limit_counts_root_and_each_kind_of_content() {
        let mut doc = document("x\0", vec![Node::TableString(0); MAX_NODES - 4]);
        doc.root
            .children
            .extend([Node::Text(""), Node::Opaque(&[]), child(0, 5, vec![])]);
        let mut bytes = encode(&doc).unwrap();
        assert_eq!(decode(&bytes).unwrap(), doc);
        doc.root.children.push(Node::Text(""));
        assert_eq!(encode(&doc), Err(Error::TooManyNodes));
        bytes.insert(bytes.len() - 1, 5);
        assert_eq!(decode(&bytes), Err(Error::TooManyNodes));
    }

    #[test]
    fn string_table_limit_and_multibyte_suffix_offset() {
        let mut table = "a".repeat(MAX_STRING_TABLE_BYTES - 1);
        table.push('\0');
        let doc = document(&table, vec![Node::TableString(65_533)]);
        let bytes = encode(&doc).unwrap();
        let decoded = decode(&bytes).unwrap();
        assert_eq!(decoded, doc);
        assert_eq!(decoded.table_string(65_533), Ok("aa"));
        table.push('\0');
        assert_eq!(encode(&document(&table, vec![])), Err(Error::TableTooLarge));
        assert_eq!(
            decode(&[3, 1, 106, 0x84, 0x80, 1]),
            Err(Error::TableTooLarge)
        );
    }

    #[test]
    fn body_limit_includes_framing() {
        // Header, root, OPAQUE, four length bytes and END cost eleven bytes.
        let data = vec![0xff; MAX_BODY_BYTES - 10];
        let doc = document("", vec![Node::Opaque(&data[1..])]);
        let mut bytes = encode(&doc).unwrap();
        assert_eq!(bytes.len(), MAX_BODY_BYTES);
        assert_eq!(decode(&bytes).unwrap(), doc);
        bytes.push(0);
        assert_eq!(decode(&bytes), Err(Error::BodyTooLarge));
        assert_eq!(
            encode(&document("", vec![Node::Opaque(&data)])),
            Err(Error::BodyTooLarge)
        );
    }

    #[test]
    fn every_single_byte_mutation_is_rejected_or_round_trips() {
        let mut bytes = MIXED.to_vec();
        for (index, &original) in MIXED.iter().enumerate() {
            for replacement in 0..=255 {
                bytes[index] = replacement;
                if let Ok(doc) = decode(&bytes) {
                    let canonical = encode(&doc).unwrap();
                    assert_eq!(decode(&canonical), Ok(doc));
                }
            }
            bytes[index] = original;
        }
    }
}

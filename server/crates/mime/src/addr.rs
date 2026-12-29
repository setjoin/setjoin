//! RFC 5322 address lists, comments and groups with UTF-8 display names.
//! Validate octets once before parsing. ASCII delimiters never split a
//! multibyte character, so the parser can retain validated name bytes.
use super::decode_header_word;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub name: Vec<u8>,
    pub address: Vec<u8>,
}

type Res<T> = Result<T, ()>;

struct Parser<'a> {
    s: &'a [u8],
}

fn valid_text(value: &[u8]) -> Res<()> {
    let text = std::str::from_utf8(value).map_err(|_| ())?;
    if text.chars().any(|c| c.is_control() && c != '\t') {
        return Err(());
    }
    Ok(())
}

pub fn parse_address(s: &[u8]) -> Res<Address> {
    valid_text(s)?;
    Parser { s }.parse_single()
}

pub fn parse_address_list(s: &[u8]) -> Res<Vec<Address>> {
    valid_text(s)?;
    Parser { s }.parse_list()
}

impl<'a> Parser<'a> {
    fn empty(&self) -> bool {
        self.s.is_empty()
    }
    fn peek(&self) -> u8 {
        self.s[0]
    }
    fn consume(&mut self, c: u8) -> bool {
        if self.empty() || self.peek() != c {
            return false;
        }
        self.s = &self.s[1..];
        true
    }
    fn skip_space(&mut self) {
        while let Some(&c) = self.s.first() {
            if c == b' ' || c == b'\t' {
                self.s = &self.s[1..];
            } else {
                break;
            }
        }
    }
    fn skip_cfws(&mut self) -> bool {
        self.skip_space();
        while self.consume(b'(') {
            if self.consume_comment().is_none() {
                return false;
            }
            self.skip_space();
        }
        true
    }
    /// `(` already consumed. `None` when the comment never closes.
    fn consume_comment(&mut self) -> Option<Vec<u8>> {
        let mut depth = 1;
        let mut comment = Vec::new();
        while !self.empty() && depth != 0 {
            if self.peek() == b'\\' && self.s.len() > 1 {
                self.s = &self.s[1..];
            } else if self.peek() == b'(' {
                depth += 1;
            } else if self.peek() == b')' {
                depth -= 1;
            }
            if depth > 0 {
                comment.push(self.s[0]);
            }
            self.s = &self.s[1..];
        }
        (depth == 0).then_some(comment)
    }

    fn parse_list(&mut self) -> Res<Vec<Address>> {
        let mut list = Vec::new();
        loop {
            self.skip_space();
            if self.consume(b',') {
                continue;
            }
            list.extend(self.parse_address(true)?);
            if !self.skip_cfws() {
                return Err(());
            }
            if self.empty() {
                break;
            }
            if self.peek() != b',' {
                return Err(());
            }
            while self.consume(b',') {
                self.skip_space();
            }
            if self.empty() {
                break;
            }
        }
        Ok(list)
    }

    fn parse_single(&mut self) -> Res<Address> {
        let mut addrs = self.parse_address(true)?;
        if !self.skip_cfws() || !self.empty() || addrs.len() != 1 {
            return Err(());
        }
        Ok(addrs.remove(0))
    }

    fn parse_address(&mut self, handle_group: bool) -> Res<Vec<Address>> {
        if !self.skip_cfws() || self.empty() {
            return Err(());
        }
        if let Ok(spec) = self.consume_addr_spec() {
            let mut name = Vec::new();
            self.skip_space();
            if !self.empty() && self.peek() == b'(' {
                name = self.consume_display_name_comment()?;
            }
            return Ok(vec![Address {
                name,
                address: spec,
            }]);
        }
        let mut name = Vec::new();
        if self.peek() != b'<' {
            name = self.consume_phrase()?;
        }
        self.skip_space();
        if handle_group && self.consume(b':') {
            return self.consume_group_list();
        }
        if !self.consume(b'<') {
            return Err(());
        }
        let spec = self.consume_addr_spec()?;
        if !self.consume(b'>') {
            return Err(());
        }
        Ok(vec![Address {
            name,
            address: spec,
        }])
    }

    fn consume_group_list(&mut self) -> Res<Vec<Address>> {
        let mut group = Vec::new();
        self.skip_space();
        if self.consume(b';') {
            if !self.skip_cfws() {
                return Err(());
            }
            return Ok(group);
        }
        loop {
            self.skip_space();
            group.extend(self.parse_address(false)?);
            if !self.skip_cfws() {
                return Err(());
            }
            if self.consume(b';') {
                if !self.skip_cfws() {
                    return Err(());
                }
                break;
            }
            if !self.consume(b',') {
                return Err(());
            }
        }
        Ok(group)
    }

    fn consume_addr_spec(&mut self) -> Res<Vec<u8>> {
        let orig = self.s;
        let result = self.addr_spec_inner();
        if result.is_err() {
            self.s = orig;
        }
        result
    }

    fn addr_spec_inner(&mut self) -> Res<Vec<u8>> {
        self.skip_space();
        if self.empty() {
            return Err(());
        }
        let local = if self.peek() == b'"' {
            let q = self.consume_quoted_string()?;
            if q.is_empty() {
                return Err(());
            }
            q
        } else {
            self.consume_atom(false)?
        };
        if !self.consume(b'@') {
            return Err(());
        }
        self.skip_space();
        if self.empty() {
            return Err(());
        }
        let domain = if self.peek() == b'[' {
            self.consume_domain_literal()?
        } else {
            self.consume_atom(false)?
        };
        let mut spec = local;
        spec.push(b'@');
        spec.extend_from_slice(&domain);
        Ok(spec)
    }

    fn word(bytes: Vec<u8>) -> Res<(Vec<u8>, bool)> {
        if !bytes.starts_with(b"=?") || !bytes.ends_with(b"?=") {
            return Ok((bytes, false));
        }
        let decoded = decode_header_word(&bytes).map_err(|_| ())?;
        valid_text(&decoded)?;
        Ok((decoded, true))
    }

    // RFC 2047 §6.2 elides whitespace between encoded words in phrases
    // and comments. Check the join for a marker split across two words.
    fn separate_words(out: &mut Vec<u8>, next: &[u8], adjacent_encoded: bool) -> Res<()> {
        if !adjacent_encoded {
            out.push(b' ');
        } else if out.ends_with(b"=") && next.starts_with(b"?") {
            return Err(());
        }
        Ok(())
    }

    fn consume_phrase(&mut self) -> Res<Vec<u8>> {
        let mut out = Vec::new();
        let mut last_encoded = false;
        let mut started = false;
        loop {
            if !self.skip_cfws() {
                return Err(());
            }
            if self.empty() || matches!(self.peek(), b'<' | b':') {
                break;
            }
            let (word, encoded) = if self.peek() == b'"' {
                (self.consume_quoted_string()?, false)
            } else {
                Self::word(self.consume_atom(true)?)?
            };
            if started {
                Self::separate_words(&mut out, &word, last_encoded && encoded)?;
            }
            out.extend(word);
            last_encoded = encoded;
            started = true;
        }
        if !started {
            return Err(());
        }
        Ok(out)
    }

    fn consume_quoted_string(&mut self) -> Res<Vec<u8>> {
        if !self.consume(b'"') {
            return Err(());
        }
        let mut out = Vec::new();
        while let Some((&byte, tail)) = self.s.split_first() {
            self.s = tail;
            match byte {
                b'"' => return Ok(out),
                b'\\' => {
                    let (&literal, tail) = self.s.split_first().ok_or(())?;
                    self.s = tail;
                    out.push(literal);
                }
                _ => out.push(byte),
            }
        }
        Err(())
    }

    fn consume_atom(&mut self, phrase: bool) -> Res<Vec<u8>> {
        let end = self
            .s
            .iter()
            .position(|byte| b" \t()<>[]:;@\\,\"".contains(byte))
            .unwrap_or(self.s.len());
        let (atom, rest) = self.s.split_at(end);
        if atom.is_empty()
            || (!phrase
                && (atom.starts_with(b".")
                    || atom.ends_with(b".")
                    || atom.windows(2).any(|w| w == b"..")))
        {
            return Err(());
        }
        self.s = rest;
        Ok(atom.to_vec())
    }

    fn consume_domain_literal(&mut self) -> Res<Vec<u8>> {
        let end = self.s.iter().position(|&b| b == b']').ok_or(())?;
        let address = std::str::from_utf8(&self.s[1..end]).map_err(|_| ())?;
        address.parse::<std::net::IpAddr>().map_err(|_| ())?;
        let (literal, rest) = self.s.split_at(end + 1);
        self.s = rest;
        Ok(literal.to_vec())
    }

    fn consume_display_name_comment(&mut self) -> Res<Vec<u8>> {
        if !self.consume(b'(') {
            return Err(());
        }
        let comment = self.consume_comment().ok_or(())?;
        let mut out = Vec::new();
        let mut last_encoded = false;
        for token in comment
            .split(|c| matches!(c, b' ' | b'\t'))
            .filter(|w| !w.is_empty())
        {
            let (word, encoded) = Self::word(token.to_vec())?;
            if !out.is_empty() {
                Self::separate_words(&mut out, &word, last_encoded && encoded)?;
            }
            out.extend(word);
            last_encoded = encoded;
        }
        Ok(out)
    }
}

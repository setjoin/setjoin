//! Comma-separated records for administrative imports and exports.

/// Prefix potentially executable spreadsheet cells with a literal apostrophe.
pub fn escape_formula(value: &str) -> String {
    if matches!(
        value.as_bytes().first(),
        Some(b'=' | b'+' | b'-' | b'@' | b'\t' | b'\r' | b'\'')
    ) {
        format!("'{value}")
    } else {
        value.to_owned()
    }
}
/// Default comma delimiter and LF records, including leading-space and
/// PostgreSQL terminator quoting. Metadata cells bypass formula escaping.
pub fn record(cells: &[String]) -> String {
    cells
        .iter()
        .map(|cell| {
            if cell == "\\."
                || cell.contains([',', '"', '\r', '\n'])
                || cell.chars().next().is_some_and(char::is_whitespace)
            {
                format!("\"{}\"", cell.replace('"', "\"\""))
            } else {
                cell.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(",")
        + "\n"
}

#[derive(Debug, PartialEq, Eq)]
pub enum Record {
    Fields(Vec<String>),
    /// The entire record is invalid. No partial fields are returned.
    Error,
    Eof,
}

/// Comma-delimited records with strict quoting and the width of the first record.
/// Skip blank lines and resume at the next record after a row error.
pub struct Reader<'a> {
    data: &'a [u8],
    at: usize,
    fields_per_record: usize,
}

impl<'a> Reader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            at: 0,
            fields_per_record: 0,
        }
    }

    /// The next line with a trailing `\n` (`\r\n` normalized),
    /// or `None` at end of input. A final `\r` before EOF is dropped.
    fn line(&mut self) -> Option<Vec<u8>> {
        if self.at >= self.data.len() {
            return None;
        }
        let rest = &self.data[self.at..];
        let mut line = match rest.iter().position(|b| *b == b'\n') {
            Some(i) => {
                self.at += i + 1;
                rest[..=i].to_vec()
            }
            None => {
                self.at = self.data.len();
                let mut l = rest.to_vec();
                if l.last() == Some(&b'\r') {
                    l.pop();
                }
                l
            }
        };
        let n = line.len();
        if n >= 2 && line[n - 2] == b'\r' && line[n - 1] == b'\n' {
            line[n - 2] = b'\n';
            line.pop();
        }
        Some(line)
    }

    /// Read one complete UTF-8 record, including any quoted line breaks.
    pub fn read(&mut self) -> Record {
        // Skip empty lines.
        let mut line = loop {
            match self.line() {
                None => return Record::Eof,
                Some(l) if l.len() == nl(&l) => continue,
                Some(l) => break l,
            }
        };
        let mut buffer: Vec<u8> = Vec::new();
        let mut ends: Vec<usize> = Vec::new();
        let mut failed = false;
        let mut off = 0usize; // consumed prefix of `line`
        'field: loop {
            let cur = &line[off..];
            if cur.is_empty() || cur[0] != b'"' {
                // Non-quoted field.
                let i = cur.iter().position(|b| *b == b',');
                let field = match i {
                    Some(i) => &cur[..i],
                    None => &cur[..cur.len() - nl(cur)],
                };
                if field.contains(&b'"') {
                    failed = true;
                    break 'field;
                }
                buffer.extend_from_slice(field);
                ends.push(buffer.len());
                match i {
                    Some(i) => {
                        off += i + 1;
                        continue 'field;
                    }
                    None => break 'field,
                }
            }
            // Quoted field.
            off += 1;
            loop {
                let cur = &line[off..];
                if let Some(i) = cur.iter().position(|b| *b == b'"') {
                    buffer.extend_from_slice(&cur[..i]);
                    off += i + 1;
                    let after = &line[off..];
                    if after.first() == Some(&b'"') {
                        buffer.push(b'"');
                        off += 1;
                    } else if after.first() == Some(&b',') {
                        off += 1;
                        ends.push(buffer.len());
                        continue 'field;
                    } else if after.len() == nl(after) {
                        ends.push(buffer.len());
                        break 'field;
                    } else {
                        failed = true;
                        break 'field;
                    }
                } else if !cur.is_empty() {
                    // End of line inside quotes: keep everything, read on.
                    buffer.extend_from_slice(cur);
                    match self.line() {
                        Some(next) => {
                            line = next;
                            off = 0;
                        }
                        None => {
                            line = Vec::new();
                            off = 0;
                        }
                    }
                } else {
                    // Abrupt end of input inside a quoted field.
                    failed = true;
                    break 'field;
                }
            }
        }
        if failed || (self.fields_per_record > 0 && ends.len() != self.fields_per_record) {
            return Record::Error;
        }
        let mut fields = Vec::with_capacity(ends.len());
        let mut previous = 0;
        for end in ends {
            let Ok(field) = std::str::from_utf8(&buffer[previous..end]) else {
                return Record::Error;
            };
            fields.push(field.to_owned());
            previous = end;
        }
        self.fields_per_record = fields.len();
        Record::Fields(fields)
    }
}

fn nl(b: &[u8]) -> usize {
    usize::from(b.last() == Some(&b'\n'))
}

/// Boolean spellings accepted by the user import commands.
pub fn parse_bool(text: &str) -> Option<bool> {
    match text {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all(text: &str) -> Vec<Record> {
        let mut r = Reader::new(text.as_bytes());
        let mut out = vec![];
        loop {
            match r.read() {
                Record::Eof => return out,
                x => out.push(x),
            }
        }
    }
    fn f(xs: &[&str]) -> Record {
        Record::Fields(xs.iter().map(|s| (*s).to_owned()).collect())
    }

    #[test]
    fn plain_quoted_and_blank_lines() {
        assert_eq!(
            all("a,b\r\n\r\n\"x,1\",\"he said \"\"hi\"\"\"\nlast,"),
            vec![
                f(&["a", "b"]),
                f(&["x,1", "he said \"hi\""]),
                f(&["last", ""])
            ]
        );
    }

    #[test]
    fn count_mismatch_and_bare_quote_are_row_errors_and_reading_resumes() {
        assert_eq!(
            all("a,b\nonly\nx\"y,z\n\"ok\",fine\n"),
            vec![
                f(&["a", "b"]),
                Record::Error,
                Record::Error,
                f(&["ok", "fine"])
            ]
        );
    }

    #[test]
    fn multiline_quotes_and_unterminated_quote() {
        assert_eq!(
            all("a,b\n\"one\ntwo\",3\n\"open,4"),
            vec![f(&["a", "b"]), f(&["one\ntwo", "3"]), Record::Error]
        );
    }

    #[test]
    fn junk_after_closing_quote_is_an_error() {
        assert_eq!(
            all("a\n\"x\"y\nz\n"),
            vec![f(&["a"]), Record::Error, f(&["z"])]
        );
    }

    #[test]
    fn utf8_cannot_continue_across_a_field_boundary() {
        let mut reader = Reader::new(b"a,b\n\xe2,\x82\xac\nok,\xe2\x82\xac");
        assert_eq!(reader.read(), f(&["a", "b"]));
        assert_eq!(reader.read(), Record::Error);
        assert_eq!(reader.read(), f(&["ok", "€"]));
        assert_eq!(reader.read(), Record::Eof);
    }

    #[test]
    fn parse_bool_accepts_explicit_spellings() {
        assert_eq!(parse_bool("T"), Some(true));
        assert_eq!(parse_bool("yes"), None);
        assert_eq!(parse_bool("False"), Some(false));
    }
}

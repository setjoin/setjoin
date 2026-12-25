//! B09-W01: strict bounded RFC-4180 CSV reader with explicit encoding.

use crate::mail_merge::{
    validate_headers, Cell, DataRow, DataSourceFormat, DataTable, DataVersion, MailMergeError,
    SourceEncoding, TableLimits,
};

/// Options for [`parse_csv`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CsvOptions {
    /// Explicit source encoding. Invalid bytes and unsupported encodings are
    /// rejected; no lossy decoding is attempted.
    pub encoding: SourceEncoding,
    /// Single ASCII delimiter byte (default `,`; `;` and `\t` are also common).
    /// Quote, CR, LF, NUL and non-ASCII bytes are rejected.
    pub delimiter: u8,
    /// Resource bounds.
    pub limits: TableLimits,
}

impl Default for CsvOptions {
    fn default() -> Self {
        Self {
            encoding: SourceEncoding::Utf8,
            delimiter: b',',
            limits: TableLimits::default(),
        }
    }
}

impl CsvOptions {
    /// Default options carrying an explicit encoding.
    pub fn with_encoding(encoding: SourceEncoding) -> Self {
        Self {
            encoding,
            ..Self::default()
        }
    }
}

/// Parse a CSV byte slice into the shared [`DataTable`] model.
///
/// The first record is the header row (source row 1). Data records are strict
/// RFC-4180: quoted fields may contain delimiters, CR/LF and `""` escapes; a
/// quote anywhere else or text after a closing quote is rejected. Field bytes
/// are preserved verbatim, so leading zeros (`00123`) and ISO date strings
/// (`2026-12-23`) stay text. Column-count mismatches are preserved as ragged
/// rows for per-row diagnostics instead of being silently repaired.
pub fn parse_csv(bytes: &[u8], options: &CsvOptions) -> Result<DataTable, MailMergeError> {
    let limits = &options.limits;
    if bytes.len() > limits.max_input_bytes {
        return Err(MailMergeError::InputTooLarge {
            bytes: bytes.len(),
            limit: limits.max_input_bytes,
        });
    }
    let delimiter = options.delimiter;
    if !delimiter.is_ascii()
        || delimiter == 0
        || delimiter == b'"'
        || delimiter == b'\r'
        || delimiter == b'\n'
    {
        return Err(MailMergeError::InvalidDelimiter(delimiter));
    }

    let decoded = match options.encoding {
        SourceEncoding::Utf8 => {
            if bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
                return Err(MailMergeError::InvalidEncoding {
                    encoding: options.encoding,
                    detail: "leading UTF-8 BOM; select Utf8Bom to strip it".to_string(),
                });
            }
            bytes
        }
        SourceEncoding::Utf8Bom => match bytes.strip_prefix(&[0xef, 0xbb, 0xbf]) {
            Some(rest) => rest,
            None => {
                return Err(MailMergeError::InvalidEncoding {
                    encoding: options.encoding,
                    detail: "missing required UTF-8 BOM".to_string(),
                });
            }
        },
    };
    let text = std::str::from_utf8(decoded).map_err(|error| MailMergeError::InvalidEncoding {
        encoding: options.encoding,
        detail: format!("invalid UTF-8 at byte {}", error.valid_up_to()),
    })?;
    let raw = text.as_bytes();

    let mut records: Vec<Vec<String>> = Vec::new();
    let mut cursor = 0usize;
    while cursor < raw.len() {
        let row_number = records.len() + 1;
        let mut fields: Vec<String> = Vec::new();
        let mut record_done = false;
        while !record_done {
            if fields.len() >= limits.max_columns {
                return Err(MailMergeError::TooManyColumns {
                    columns: fields.len() + 1,
                    limit: limits.max_columns,
                });
            }
            if cursor >= raw.len() {
                fields.push(String::new());
                record_done = true;
                continue;
            }
            let field_column = fields.len() + 1;
            if raw[cursor] == b'"' {
                cursor += 1;
                let mut value = String::new();
                loop {
                    if cursor >= raw.len() {
                        return Err(MailMergeError::MalformedCsv {
                            row: row_number,
                            column: field_column,
                            detail: "unterminated quoted field".to_string(),
                        });
                    }
                    if raw[cursor] == b'"' {
                        if raw.get(cursor + 1) == Some(&b'"') {
                            value.push('"');
                            cursor += 2;
                            if value.len() > limits.max_cell_bytes {
                                return Err(MailMergeError::CellTooLarge {
                                    row: row_number,
                                    column: field_column,
                                    bytes: value.len(),
                                    limit: limits.max_cell_bytes,
                                });
                            }
                        } else {
                            cursor += 1;
                            break;
                        }
                    } else {
                        let Some(character) = text[cursor..].chars().next() else {
                            return Err(MailMergeError::MalformedCsv {
                                row: row_number,
                                column: field_column,
                                detail: "unterminated UTF-8 sequence in quoted field".to_string(),
                            });
                        };
                        value.push(character);
                        cursor += character.len_utf8();
                        if value.len() > limits.max_cell_bytes {
                            return Err(MailMergeError::CellTooLarge {
                                row: row_number,
                                column: field_column,
                                bytes: value.len(),
                                limit: limits.max_cell_bytes,
                            });
                        }
                    }
                }
                if cursor < raw.len() {
                    match raw[cursor] {
                        byte if byte == delimiter => {
                            cursor += 1;
                            fields.push(value);
                        }
                        b'\r' => {
                            cursor += 1;
                            if raw.get(cursor) == Some(&b'\n') {
                                cursor += 1;
                            }
                            fields.push(value);
                            record_done = true;
                        }
                        b'\n' => {
                            cursor += 1;
                            fields.push(value);
                            record_done = true;
                        }
                        _ => {
                            return Err(MailMergeError::MalformedCsv {
                                row: row_number,
                                column: field_column,
                                detail: "unexpected character after closing quote".to_string(),
                            });
                        }
                    }
                } else {
                    fields.push(value);
                    record_done = true;
                }
            } else {
                let start = cursor;
                while cursor < raw.len() {
                    let byte = raw[cursor];
                    if byte == delimiter || byte == b'\r' || byte == b'\n' {
                        break;
                    }
                    if byte == b'"' {
                        return Err(MailMergeError::MalformedCsv {
                            row: row_number,
                            column: field_column,
                            detail: "quote inside an unquoted field".to_string(),
                        });
                    }
                    cursor += 1;
                }
                let value = &text[start..cursor];
                if value.len() > limits.max_cell_bytes {
                    return Err(MailMergeError::CellTooLarge {
                        row: row_number,
                        column: field_column,
                        bytes: value.len(),
                        limit: limits.max_cell_bytes,
                    });
                }
                let owned = value.to_string();
                if cursor >= raw.len() {
                    fields.push(owned);
                    record_done = true;
                } else if raw[cursor] == delimiter {
                    cursor += 1;
                    fields.push(owned);
                } else if raw[cursor] == b'\r' {
                    cursor += 1;
                    if raw.get(cursor) == Some(&b'\n') {
                        cursor += 1;
                    }
                    fields.push(owned);
                    record_done = true;
                } else {
                    cursor += 1;
                    fields.push(owned);
                    record_done = true;
                }
            }
        }
        records.push(fields);
        if records.len() > limits.max_rows.saturating_add(1) {
            return Err(MailMergeError::TooManyRows {
                rows: records.len() - 1,
                limit: limits.max_rows,
            });
        }
    }

    let Some(header_record) = records.first() else {
        return Err(MailMergeError::EmptyHeaders);
    };
    let headers = validate_headers(header_record.clone(), limits.max_columns)?;
    let rows = records
        .iter()
        .enumerate()
        .skip(1)
        .map(|(record_index, record)| DataRow {
            row_index: record_index + 1,
            cells: record
                .iter()
                .cloned()
                .map(|field| {
                    if field.is_empty() {
                        Cell::empty()
                    } else {
                        Cell::literal_text(field)
                    }
                })
                .collect::<Vec<_>>(),
        })
        .collect();
    Ok(DataTable {
        format: DataSourceFormat::Csv,
        version: DataVersion::from_bytes(bytes),
        encoding: options.encoding,
        sheet: None,
        headers,
        rows,
    })
}

#[cfg(test)]
mod tests {
    use super::{parse_csv, CsvOptions};
    use crate::mail_merge::{Cell, MailMergeError, SourceEncoding, TableLimits};

    #[test]
    fn trailing_delimiter_at_eof_produces_empty_final_cell() {
        let table = parse_csv(b"email,note\na@example.com,", &CsvOptions::default())
            .expect("parse trailing delimiter csv");
        assert_eq!(table.headers, vec!["email", "note"]);
        assert_eq!(table.rows.len(), 1);
        assert_eq!(
            table.rows[0].cells,
            vec![Cell::literal_text("a@example.com"), Cell::empty()]
        );
    }

    #[test]
    fn quoted_and_unquoted_line_endings_and_eof() {
        let opts = CsvOptions::default();

        // Quoted field followed by CRLF, and quoted field ending at EOF
        let crlf_quoted = b"a,b\n\"x\",\"y\"\r\n\"p\",\"q\"";
        let table = parse_csv(crlf_quoted, &opts).expect("parse quoted crlf and eof");
        assert_eq!(table.rows.len(), 2);
        assert_eq!(
            table.rows[0].cells,
            vec![Cell::literal_text("x"), Cell::literal_text("y")]
        );
        assert_eq!(
            table.rows[1].cells,
            vec![Cell::literal_text("p"), Cell::literal_text("q")]
        );

        // Unquoted field followed by CRLF, lone CR, and EOF
        let unquoted = b"a,b\n1,2\r\n3,4\r5,6";
        let table = parse_csv(unquoted, &opts).expect("parse unquoted line endings");
        assert_eq!(table.rows.len(), 3);
        assert_eq!(
            table.rows[0].cells,
            vec![Cell::literal_text("1"), Cell::literal_text("2")]
        );
        assert_eq!(
            table.rows[1].cells,
            vec![Cell::literal_text("3"), Cell::literal_text("4")]
        );
        assert_eq!(
            table.rows[2].cells,
            vec![Cell::literal_text("5"), Cell::literal_text("6")]
        );

        // Unquoted field ending with LF at EOF
        let lf = b"a,b\n7,8\n";
        let table = parse_csv(lf, &opts).expect("parse unquoted lf");
        assert_eq!(table.rows.len(), 1);
        assert_eq!(
            table.rows[0].cells,
            vec![Cell::literal_text("7"), Cell::literal_text("8")]
        );
    }

    #[test]
    fn quoted_field_cell_size_limits_on_escaped_quote_and_char() {
        let opts = CsvOptions {
            encoding: SourceEncoding::Utf8,
            delimiter: b',',
            limits: TableLimits {
                max_cell_bytes: 2,
                ..TableLimits::default()
            },
        };

        // Escaped quote pushes value length from 2 to 3 bytes
        let err = parse_csv(b"a\n\"xx\"\"\"", &opts).expect_err("escaped quote exceeds limit");
        assert_eq!(
            err,
            MailMergeError::CellTooLarge {
                row: 2,
                column: 1,
                bytes: 3,
                limit: 2,
            }
        );

        // Regular character pushes value length from 2 to 3 bytes
        let err = parse_csv(b"a\n\"abc\"", &opts).expect_err("quoted char exceeds limit");
        assert_eq!(
            err,
            MailMergeError::CellTooLarge {
                row: 2,
                column: 1,
                bytes: 3,
                limit: 2,
            }
        );

        // Multi-byte UTF-8 char pushing past limit
        let err = parse_csv("a\n\"éé\"".as_bytes(), &opts).expect_err("utf8 char exceeds limit");
        assert_eq!(
            err,
            MailMergeError::CellTooLarge {
                row: 2,
                column: 1,
                bytes: 4,
                limit: 2,
            }
        );
    }
}

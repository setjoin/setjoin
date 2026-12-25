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

//! A1 cell addresses bounded to the Excel grid.

use std::fmt;

use crate::error::{Error, Result};

/// A single cell address, 1-based row and column.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CellAddr {
    row: u32,
    column: u32,
}

impl CellAddr {
    /// Highest row accepted in an XLSX worksheet.
    pub const MAX_ROW: u32 = 1_048_576;
    /// Highest column accepted in an XLSX worksheet.
    pub const MAX_COLUMN: u32 = 16_384;

    /// Build an address from 1-based row and column numbers.
    pub fn new(row: u32, column: u32) -> Result<Self> {
        if row == 0 || row > Self::MAX_ROW {
            return Err(Error::Invalid(format!(
                "row {row} is outside 1..={}",
                Self::MAX_ROW
            )));
        }
        if column == 0 || column > Self::MAX_COLUMN {
            return Err(Error::Invalid(format!(
                "column {column} is outside 1..={}",
                Self::MAX_COLUMN
            )));
        }
        Ok(Self { row, column })
    }

    /// Parse a plain A1 address such as `B2` or `XFD1048576`.
    ///
    /// Sheet qualifiers and `$` markers are not accepted here; formula
    /// sheet references are handled by the formula scanner.
    pub fn from_a1(text: &str) -> Result<Self> {
        let bytes = text.as_bytes();
        let mut index = 0;
        let mut column: u32 = 0;
        let mut letters = 0u32;
        while index < bytes.len() && bytes[index].is_ascii_alphabetic() {
            if letters == 3 {
                return Err(Error::Invalid(format!("invalid A1 address {text:?}")));
            }
            let value = u32::from(bytes[index].to_ascii_uppercase() - b'A') + 1;
            column = column
                .checked_mul(26)
                .and_then(|value_so_far| value_so_far.checked_add(value))
                .ok_or_else(|| Error::Invalid(format!("invalid A1 address {text:?}")))?;
            index += 1;
            letters += 1;
        }
        if letters == 0 || index == bytes.len() {
            return Err(Error::Invalid(format!("invalid A1 address {text:?}")));
        }
        let mut row: u32 = 0;
        while index < bytes.len() {
            let byte = bytes[index];
            if !byte.is_ascii_digit() {
                return Err(Error::Invalid(format!("invalid A1 address {text:?}")));
            }
            row = row
                .checked_mul(10)
                .and_then(|value_so_far| value_so_far.checked_add(u32::from(byte - b'0')))
                .ok_or_else(|| Error::Invalid(format!("invalid A1 address {text:?}")))?;
            index += 1;
        }
        Self::new(row, column).map_err(|_| Error::Invalid(format!("invalid A1 address {text:?}")))
    }

    /// 1-based row number.
    pub fn row(self) -> u32 {
        self.row
    }

    /// 1-based column number.
    pub fn column(self) -> u32 {
        self.column
    }

    /// Render the address in A1 form.
    pub fn to_a1(self) -> String {
        let mut column = self.column;
        let mut letters = Vec::new();
        while column > 0 {
            let remainder = (column - 1) % 26;
            letters.push((b'A' + remainder as u8) as char);
            column = (column - 1) / 26;
        }
        letters.reverse();
        let prefix: String = letters.into_iter().collect();
        format!("{prefix}{}", self.row)
    }
}

impl fmt::Display for CellAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_a1())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a1_round_trips_at_the_grid_boundaries() {
        for (row, column) in [(1, 1), (2, 2), (1, 27), (1_048_576, 16_384), (42, 703)] {
            let addr = CellAddr::new(row, column);
            assert!(addr.is_ok(), "expected valid address for {row}/{column}");
            if let Ok(addr) = addr {
                assert_eq!(addr.row(), row);
                assert_eq!(addr.column(), column);
                assert_eq!(CellAddr::from_a1(&addr.to_a1()), Ok(addr));
            }
        }
        assert_eq!(
            CellAddr::from_a1("XFD1048576"),
            CellAddr::new(1_048_576, 16_384)
        );
        assert_eq!(
            CellAddr::from_a1("xfd1048576"),
            CellAddr::new(1_048_576, 16_384)
        );
    }

    #[test]
    fn a1_rejects_out_of_grid_and_malformed_addresses() {
        for bad in [
            "", "A", "1", "A0", "A1048577", "XFE1", "AAAA1", "$A$1", "A 1", "A-1",
        ] {
            assert!(CellAddr::from_a1(bad).is_err(), "{bad:?} must be rejected");
        }
        assert!(CellAddr::new(0, 1).is_err());
        assert!(CellAddr::new(1, 0).is_err());
    }

    #[test]
    fn a1_row_digit_overflow_is_reported_as_invalid() {
        let error = CellAddr::from_a1("A99999999999999999999")
            .expect_err("overflowing row digits must be rejected");
        assert!(error.is_invalid());
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: invalid A1 address \"A99999999999999999999\""
        );
        let error = CellAddr::new(1_048_577, 1).expect_err("row beyond grid");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: row 1048577 is outside 1..=1048576"
        );
        let error = CellAddr::new(1, 16_385).expect_err("column beyond grid");
        assert_eq!(
            error.to_string(),
            "invalid spreadsheet package: column 16385 is outside 1..=16384"
        );
    }
}

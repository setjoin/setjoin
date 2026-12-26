use super::{Aggregate, Expr, Field};
use crate::{print_pdf::sha256_hex, xlsx, Error, Limits, Workbook};

#[derive(Debug)]
pub enum Feature {
    BinaryModel {
        part: String,
    },
    /// Includes legacy PowerPivot streams. No custom XML is interpreted.
    CustomXml {
        part: String,
    },
    UnsupportedDax,
    Package(Error),
}

/// The digest covers the complete, unchanged source, including ZIP metadata.
/// Neither the bytes nor the receipt can be changed through this interface.
#[derive(Debug)]
pub struct Refusal<'a> {
    source: &'a [u8],
    sha256: String,
    pub feature: Feature,
}

impl<'a> Refusal<'a> {
    fn new(source: &'a [u8], feature: Feature) -> Self {
        Self {
            source,
            sha256: sha256_hex(source),
            feature,
        }
    }

    pub fn original(&self) -> &'a [u8] {
        self.source
    }

    pub fn sha256(&self) -> &str {
        &self.sha256
    }
}

/// Use the ordinary workbook admission boundary, retaining a structured
/// reason and source receipt on failure. No embedded model is refreshed.
pub fn open_xlsx(bytes: &[u8]) -> Result<Workbook, Refusal<'_>> {
    xlsx::read::read_checked(bytes, &Limits::default())
        .map_err(|feature| Refusal::new(bytes, feature))
}

/// Only a single aggregate of a simple Table[Column] is imported from text.
/// Compose more complex calculations explicitly through the typed API.
pub fn parse_dax(source: &str) -> Result<Expr, Refusal<'_>> {
    aggregate(source).ok_or_else(|| Refusal::new(source.as_bytes(), Feature::UnsupportedDax))
}

fn identifier(s: &str) -> bool {
    s.len() <= 128
        && s.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn aggregate(source: &str) -> Option<Expr> {
    if source.len() > 512 {
        return None;
    }
    let (function, argument) = source.trim().strip_suffix(')')?.split_once('(')?;
    let (table, column) = argument.trim().strip_suffix(']')?.split_once('[')?;
    if !identifier(table) || !identifier(column) {
        return None;
    }
    let op = match function.trim().to_ascii_uppercase().as_str() {
        "SUM" => Aggregate::Sum,
        "AVERAGE" => Aggregate::Average,
        "COUNT" => Aggregate::Count,
        "COUNTA" => Aggregate::CountA,
        "DISTINCTCOUNT" => Aggregate::DistinctCount,
        "MIN" => Aggregate::Min,
        "MAX" => Aggregate::Max,
        _ => return None,
    };
    Some(Expr::Aggregate(op, Field::new(table, column)))
}

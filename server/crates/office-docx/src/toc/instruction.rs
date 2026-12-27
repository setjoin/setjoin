use super::{Error, Result};
use std::collections::BTreeMap;

pub const MAX_INSTRUCTION_BYTES: usize = 4096;

/// A Word TOC instruction. Levels in switches and reports are one-based.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub code: String,
    pub range: Option<(u8, u8)>,
    pub hyperlinks: bool,
    pub use_outline: bool,
    pub hide_in_web: bool,
    pub styles: BTreeMap<String, u8>,
}

fn level(value: &str) -> Result<u8> {
    match value.trim().parse() {
        Ok(n @ 1..=9) => Ok(n),
        _ => Err(Error::Instruction),
    }
}

fn argument<'a>(rest: &mut &'a str) -> Result<&'a str> {
    let source = rest.trim_start();
    let (value, tail) = if let Some(quoted) = source.strip_prefix('"') {
        quoted.split_once('"').ok_or(Error::Instruction)?
    } else {
        source
            .split_once(char::is_whitespace)
            .unwrap_or((source, ""))
    };
    *rest = tail;
    Ok(value)
}

impl Instruction {
    /// Reject unsupported switches so refresh cannot silently broaden a field.
    pub fn parse(code: &str) -> Result<Self> {
        if code.len() > MAX_INSTRUCTION_BYTES {
            return Err(Error::Limit("instruction"));
        }
        let mut rest = code;
        if !argument(&mut rest)?.eq_ignore_ascii_case("TOC")
            || code
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\n'))
        {
            return Err(Error::Instruction);
        }
        let mut result = Self {
            code: code.to_owned(),
            range: None,
            hyperlinks: false,
            use_outline: false,
            hide_in_web: false,
            styles: BTreeMap::new(),
        };
        while !rest.trim().is_empty() {
            let switch = argument(&mut rest)?;
            match switch.to_ascii_lowercase().as_str() {
                "\\h" => result.hyperlinks = true,
                "\\u" => result.use_outline = true,
                "\\z" => result.hide_in_web = true,
                "\\o" if result.range.is_none() => {
                    let (lo, hi) = argument(&mut rest)?
                        .split_once('-')
                        .ok_or(Error::Instruction)?;
                    let range = (level(lo)?, level(hi)?);
                    if range.0 > range.1 {
                        return Err(Error::Instruction);
                    }
                    result.range = Some(range);
                }
                "\\t" => {
                    let mut pairs = argument(&mut rest)?.split(',');
                    while let Some(name) = pairs.next() {
                        let name = name.trim();
                        let value = level(pairs.next().ok_or(Error::Instruction)?)?;
                        if name.is_empty()
                            || name.len() > 256
                            || result.styles.insert(name.to_owned(), value).is_some()
                        {
                            return Err(Error::Instruction);
                        }
                    }
                }
                _ => return Err(Error::Instruction),
            }
        }
        Ok(result)
    }
}

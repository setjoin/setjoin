//! Workbook-scoped and worksheet-scoped defined names: decoding the preserved
//! `<definedNames>` fragment, validating and updating names, preserving
//! `localSheetId` across sheet edits, and serializing it back (C05, #1077).

use roxmltree::Node;

use crate::address::CellAddr;
use crate::error::{Error, Result};
use crate::formula::{normalize_formula, scan_sheet_references, sheet_names_equal};
use crate::model::MAX_FORMULA_CHARS;
use crate::value::is_xml_safe_text;
use crate::xml::{attr_value, escape_attr, escape_text, leaf_text, parse_xml, MAIN_NS};

const MAX_DEFINED_NAME_CHARS: usize = 255;
const FRAGMENT_OPEN_START: &str = "<setjoin-root xmlns=\"";
const FRAGMENT_OPEN_END: &str = "\">";
const FRAGMENT_CLOSE: &str = "</setjoin-root>";

/// Public read view of a workbook-scoped defined name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefinedName {
    /// Name as authored (lookups are case-insensitive).
    pub name: String,
    /// Formula text without a leading `=`.
    pub formula: String,
}

/// Public read view of a workbook- or worksheet-scoped defined name.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScopedDefinedName {
    /// Name as authored (lookups are case-insensitive).
    pub name: String,
    /// Formula text without a leading `=`.
    pub formula: String,
    /// Zero-based owning worksheet index, or `None` for workbook scope.
    pub local_sheet_id: Option<usize>,
}

impl From<DefinedNameEntry> for DefinedName {
    fn from(entry: DefinedNameEntry) -> Self {
        Self {
            name: entry.name,
            formula: entry.formula,
        }
    }
}

impl From<DefinedNameEntry> for ScopedDefinedName {
    fn from(entry: DefinedNameEntry) -> Self {
        Self {
            name: entry.name,
            formula: entry.formula,
            local_sheet_id: entry.local_sheet_id,
        }
    }
}

/// Decoded `definedName` element, retaining its unqualified attributes in
/// original order so unrelated attributes survive a name update.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct DefinedNameEntry {
    pub(crate) name: String,
    pub(crate) formula: String,
    pub(crate) local_sheet_id: Option<usize>,
    pub(crate) attrs: Vec<(String, String)>,
}

fn wrap_fragment(raw: &str) -> String {
    let mut wrapped = String::with_capacity(
        FRAGMENT_OPEN_START.len()
            + MAIN_NS.len()
            + FRAGMENT_OPEN_END.len()
            + raw.len()
            + FRAGMENT_CLOSE.len(),
    );
    wrapped.push_str(FRAGMENT_OPEN_START);
    wrapped.push_str(MAIN_NS);
    wrapped.push_str(FRAGMENT_OPEN_END);
    wrapped.push_str(raw);
    wrapped.push_str(FRAGMENT_CLOSE);
    wrapped
}

/// Decode the preserved `<definedNames>` fragment. `None` or an absent fragment
/// means no defined names.
pub(crate) fn parse_defined_names(raw: Option<&str>) -> Result<Vec<DefinedNameEntry>> {
    let Some(raw) = raw else {
        return Ok(Vec::new());
    };
    if raw.trim().is_empty() {
        return Ok(Vec::new());
    }
    let wrapped = wrap_fragment(raw);
    let document = parse_xml(&wrapped, "xl/workbook.xml definedNames fragment")?;
    let root = document.root_element();
    let mut children = root.children().filter(Node::is_element);
    let Some(container) = children.next() else {
        return Err(Error::Invalid(
            "xl/workbook.xml definedNames fragment has no <definedNames> element".to_owned(),
        ));
    };
    if children.next().is_some() {
        return Err(Error::Unsupported(
            "definedNames fragment has more than one root element".to_owned(),
        ));
    }
    if container.tag_name().name() != "definedNames" {
        return Err(Error::Unsupported(format!(
            "expected <definedNames>, found <{}>",
            container.tag_name().name()
        )));
    }
    let mut entries = Vec::new();
    for entry in container.children().filter(Node::is_element) {
        if entry.tag_name().name() != "definedName" {
            return Err(Error::Unsupported(format!(
                "definedNames child <{}> is outside the supported profile",
                entry.tag_name().name()
            )));
        }
        let local_sheet_id = match attr_value(entry, "localSheetId") {
            Some(raw_id) => Some(raw_id.trim().parse::<usize>().map_err(|_| {
                Error::Invalid(format!("definedName has invalid localSheetId {raw_id:?}"))
            })?),
            None => None,
        };
        let mut attrs = Vec::new();
        let mut name: Option<String> = None;
        for attribute in entry.attributes() {
            if attribute.namespace().is_some() {
                return Err(Error::Unsupported(format!(
                    "namespaced definedName attribute {:?} is not supported",
                    attribute.name()
                )));
            }
            if attribute.name() == "name" {
                name = Some(attribute.value().to_owned());
            }
            attrs.push((attribute.name().to_owned(), attribute.value().to_owned()));
        }
        let Some(name) = name else {
            return Err(Error::Invalid(
                "definedName element is missing its name attribute".to_owned(),
            ));
        };
        if attrs.is_empty() {
            attrs.push(("name".to_owned(), name.clone()));
        }
        let formula = leaf_text(entry, "definedName")?;
        entries.push(DefinedNameEntry {
            name,
            formula,
            local_sheet_id,
            attrs,
        });
    }
    Ok(entries)
}

/// Serialize entries back into a canonical `<definedNames>` fragment. Returns
/// `None` when there are no entries left so the caller can drop the element.
pub(crate) fn serialize_defined_names(entries: &[DefinedNameEntry]) -> Option<String> {
    if entries.is_empty() {
        return None;
    }
    let mut out = String::from("<definedNames>");
    for entry in entries {
        out.push_str("<definedName");
        let mut wrote_name = false;
        let mut wrote_scope = false;
        for (name, value) in &entry.attrs {
            if name == "name" {
                if wrote_name {
                    continue;
                }
                wrote_name = true;
            }
            if name == "localSheetId" {
                if wrote_scope {
                    continue;
                }
                let Some(scope) = entry.local_sheet_id else {
                    continue;
                };
                wrote_scope = true;
                out.push_str(" localSheetId=\"");
                out.push_str(&scope.to_string());
                out.push('"');
                continue;
            }
            out.push(' ');
            out.push_str(name);
            out.push_str("=\"");
            out.push_str(&escape_attr(value));
            out.push('"');
        }
        if !wrote_name {
            out.push_str(" name=\"");
            out.push_str(&escape_attr(&entry.name));
            out.push('"');
        }
        if !wrote_scope {
            if let Some(scope) = entry.local_sheet_id {
                out.push_str(" localSheetId=\"");
                out.push_str(&scope.to_string());
                out.push('"');
            }
        }
        out.push('>');
        out.push_str(&escape_text(&entry.formula));
        out.push_str("</definedName>");
    }
    out.push_str("</definedNames>");
    Some(out)
}

/// Update `localSheetId` attributes when inserting a sheet at `inserted_at`.
pub(crate) fn shift_defined_name_scopes(
    raw: Option<&str>,
    inserted_at: usize,
) -> Result<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    let mut entries = parse_defined_names(Some(raw))?;
    let mut changed = false;
    for entry in &mut entries {
        if let Some(scope) = entry.local_sheet_id.as_mut() {
            if *scope >= inserted_at {
                *scope += 1;
                changed = true;
            }
        }
    }
    if changed {
        Ok(serialize_defined_names(&entries))
    } else {
        Ok(Some(raw.to_owned()))
    }
}

/// Remap `localSheetId` attributes after `move_sheet(from, to)`.
pub(crate) fn remap_defined_name_scopes_for_move(
    raw: Option<&str>,
    from: usize,
    to: usize,
) -> Result<Option<String>> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if from == to {
        return Ok(Some(raw.to_owned()));
    }
    let mut entries = parse_defined_names(Some(raw))?;
    let mut changed = false;
    for entry in &mut entries {
        if let Some(scope) = entry.local_sheet_id.as_mut() {
            let s = *scope;
            let mapped = if s == from {
                to
            } else if from < s && s <= to {
                s - 1
            } else if to <= s && s < from {
                s + 1
            } else {
                s
            };
            if mapped != s {
                *scope = mapped;
                changed = true;
            }
        }
    }
    if changed {
        Ok(serialize_defined_names(&entries))
    } else {
        Ok(Some(raw.to_owned()))
    }
}

/// Drop names scoped to `deleted_sheet` and decrement higher `localSheetId` values.
/// Returns the updated fragment and the list of removed `(scope, name)` entries.
pub(crate) fn remove_defined_name_scope(
    raw: Option<&str>,
    deleted_sheet: usize,
) -> Result<(Option<String>, Vec<String>)> {
    let Some(raw) = raw else {
        return Ok((None, Vec::new()));
    };
    let entries = parse_defined_names(Some(raw))?;
    let mut kept = Vec::with_capacity(entries.len());
    let mut removed = Vec::new();
    let mut changed = false;
    for mut entry in entries {
        match entry.local_sheet_id {
            Some(scope) if scope == deleted_sheet => {
                removed.push(entry.name.to_lowercase());
                changed = true;
            }
            Some(scope) if scope > deleted_sheet => {
                entry.local_sheet_id = Some(scope - 1);
                changed = true;
                kept.push(entry);
            }
            _ => kept.push(entry),
        }
    }
    if changed {
        Ok((serialize_defined_names(&kept), removed))
    } else {
        Ok((Some(raw.to_owned()), removed))
    }
}

/// Validate a workbook-scoped defined name against Excel's naming rules.
pub fn validate_defined_name(name: &str) -> Result<()> {
    if name.is_empty() {
        return Err(Error::Invalid("defined name must not be empty".to_owned()));
    }
    if name.chars().count() > MAX_DEFINED_NAME_CHARS {
        return Err(Error::Invalid(format!(
            "defined name {name:?} exceeds {MAX_DEFINED_NAME_CHARS} characters"
        )));
    }
    let mut characters = name.chars();
    let Some(first) = characters.next() else {
        return Err(Error::Invalid("defined name must not be empty".to_owned()));
    };
    if !(first.is_alphabetic() || first == '_' || first == '\\') {
        return Err(Error::Invalid(format!(
            "defined name {name:?} must start with a letter, '_' or '\\'"
        )));
    }
    for character in characters {
        if !(character.is_alphanumeric() || matches!(character, '_' | '.' | '\\')) {
            return Err(Error::Invalid(format!(
                "defined name {name:?} contains a character Excel forbids"
            )));
        }
    }
    if name.eq_ignore_ascii_case("TRUE") || name.eq_ignore_ascii_case("FALSE") {
        return Err(Error::Invalid(format!(
            "defined name {name:?} conflicts with a boolean literal"
        )));
    }
    if CellAddr::from_a1(name).is_ok() {
        return Err(Error::Invalid(format!(
            "defined name {name:?} looks like a cell reference"
        )));
    }
    if !is_xml_safe_text(name) {
        return Err(Error::Invalid(format!(
            "defined name {name:?} contains an XML-unsafe character"
        )));
    }
    Ok(())
}

/// Validate and normalize a defined-name formula, checking sheet qualifiers
/// against the workbook's current sheet names.
pub(crate) fn validate_defined_name_formula(
    formula: &str,
    sheet_names: &[String],
) -> Result<String> {
    let normalized = normalize_formula(formula);
    if normalized.is_empty() {
        return Err(Error::Invalid(
            "defined name formula must not be empty".to_owned(),
        ));
    }
    if normalized.chars().count() > MAX_FORMULA_CHARS {
        return Err(Error::Unsupported(format!(
            "formula exceeds {MAX_FORMULA_CHARS} characters"
        )));
    }
    if !is_xml_safe_text(normalized) {
        return Err(Error::Unsupported(
            "formula contains a character XML 1.0 cannot represent".to_owned(),
        ));
    }
    for reference in scan_sheet_references(normalized)? {
        if !sheet_names
            .iter()
            .any(|name| sheet_names_equal(name, &reference.sheet))
        {
            return Err(Error::Unsupported(format!(
                "defined name formula references unknown worksheet {:?}",
                reference.sheet
            )));
        }
    }
    Ok(normalized.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_serialize_round_trips_entries_and_attributes() {
        let raw = "<definedNames><definedName name=\"Total\" hidden=\"1\">'Grid'!$B$2:$B$5</definedName><definedName name=\"Label\">&quot;Grid!A1&quot;</definedName></definedNames>";
        let entries = parse_defined_names(Some(raw)).expect("parse names");
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].name, "Total");
        assert_eq!(entries[0].formula, "'Grid'!$B$2:$B$5");
        assert!(entries[0]
            .attrs
            .contains(&("hidden".to_owned(), "1".to_owned())));
        assert_eq!(entries[1].formula, "\"Grid!A1\"");
        let serialized = serialize_defined_names(&entries).expect("serialized");
        let reparsed = parse_defined_names(Some(&serialized)).expect("reparse");
        assert_eq!(reparsed, entries);
        assert_eq!(serialize_defined_names(&[]), None);
        assert_eq!(parse_defined_names(None).expect("none"), Vec::new());
    }

    #[test]
    fn parse_accepts_sheet_scoped_and_rejects_malformed_names() {
        let scoped = parse_defined_names(Some(
            "<definedNames><definedName name=\"Rate\" localSheetId=\"1\">First!A1</definedName></definedNames>",
        ))
        .expect("sheet-scoped name");
        assert_eq!(scoped.len(), 1);
        assert_eq!(scoped[0].local_sheet_id, Some(1));
        let round_tripped = serialize_defined_names(&scoped).expect("xml");
        assert!(
            round_tripped.contains("localSheetId=\"1\""),
            "{round_tripped}"
        );
        assert_eq!(
            parse_defined_names(Some(&round_tripped)).expect("reparse"),
            scoped
        );

        for raw in [
            "<definedNames><definedName name=\"x\" localSheetId=\"abc\">First!A1</definedName></definedNames>",
            "<definedNames><other/></definedNames>",
            "<wrong/>",
            "<definedNames><definedName>A1</definedName></definedNames>",
        ] {
            assert!(
                parse_defined_names(Some(raw)).is_err(),
                "{raw:?} must be rejected"
            );
        }
        assert!(parse_defined_names(Some(
            "<definedNames><definedName name=\"x\">A1</definedName></definedNames>"
        ))
        .is_ok());
        assert!(parse_defined_names(Some("<definedNames>")).is_err());
    }

    #[test]
    fn name_validation_accepts_unicode_and_rejects_cell_like_or_bad_shapes() {
        for valid in [
            "Rate",
            "_Rate",
            "\\Rate",
            "Tax.Rate",
            "Résumé",
            "Total_2026",
        ] {
            assert!(validate_defined_name(valid).is_ok(), "{valid}");
        }
        let overlong = "x".repeat(256);
        for invalid in [
            "",
            "1Rate",
            "A1",
            "$A$1",
            "TRUE",
            "false",
            "has space",
            "bad-name",
            "bad:name",
            overlong.as_str(),
        ] {
            assert!(validate_defined_name(invalid).is_err(), "{invalid:?}");
        }
    }

    #[test]
    fn formula_validation_normalizes_and_checks_sheet_qualifiers() {
        let sheets = vec!["Summary".to_owned(), "Data Set".to_owned()];
        assert_eq!(
            validate_defined_name_formula("='Data Set'!$B$2", &sheets).expect("valid"),
            "'Data Set'!$B$2"
        );
        let overlong = "A".repeat(MAX_FORMULA_CHARS + 1);
        for (formula, expected) in [
            ("", "defined name formula must not be empty"),
            ("Missing!A1", "unknown worksheet"),
            (overlong.as_str(), "exceeds"),
        ] {
            let error = validate_defined_name_formula(formula, &sheets)
                .expect_err("formula must be rejected");
            assert!(error.to_string().contains(expected), "{formula:?}: {error}");
        }
    }

    #[test]
    fn parse_and_serialize_handle_whitespace_multiple_roots_namespaced_attrs_and_xml_safety() {
        assert_eq!(
            parse_defined_names(Some("   \n\t  ")).expect("whitespace fragment"),
            Vec::new()
        );
        for raw in [
            "<!-- comment only -->",
            "<definedNames/><definedNames/>",
            "<definedNames xmlns:x=\"urn:test\"><definedName name=\"a\" x:b=\"1\">A1</definedName></definedNames>",
        ] {
            assert!(
                parse_defined_names(Some(raw)).is_err(),
                "{raw:?} must be rejected"
            );
        }

        // Duplicate name attributes are deduplicated, and missing name attr is synthesized.
        let entries = vec![
            DefinedNameEntry {
                name: "Dup".to_owned(),
                formula: "A1".to_owned(),
                local_sheet_id: None,
                attrs: vec![
                    ("name".to_owned(), "Dup".to_owned()),
                    ("name".to_owned(), "Shadow".to_owned()),
                ],
            },
            DefinedNameEntry {
                name: "Synth".to_owned(),
                formula: "B2".to_owned(),
                local_sheet_id: Some(0),
                attrs: vec![("hidden".to_owned(), "1".to_owned())],
            },
        ];
        let xml = serialize_defined_names(&entries).expect("serialized");
        assert!(xml.contains("name=\"Dup\""), "{xml}");
        assert!(!xml.contains("Shadow"), "{xml}");
        assert!(
            xml.contains("hidden=\"1\" name=\"Synth\" localSheetId=\"0\""),
            "{xml}"
        );

        // XML-unsafe control characters are rejected in both names and formulas.
        let sheets = vec!["Sheet1".to_owned()];
        assert!(validate_defined_name("Bad\u{0007}Name").is_err());
        let err = validate_defined_name_formula("=\"bad\u{0007}text\"", &sheets)
            .expect_err("unsafe formula");
        assert!(err.is_unsupported(), "{err:?}");
    }
}

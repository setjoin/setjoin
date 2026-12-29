//! OPC/OOXML package reading and writing for the narrow XLSX slice.

pub(crate) mod read;
pub(crate) mod write;

pub(crate) use read::read_workbook;
pub(crate) use write::write_workbook;

pub(crate) const CONTENT_TYPES_PART: &str = "[Content_Types].xml";
pub(crate) const ROOT_RELS_PART: &str = "_rels/.rels";
pub(crate) const WORKBOOK_PART: &str = "xl/workbook.xml";
pub(crate) const WORKBOOK_RELS_PART: &str = "xl/_rels/workbook.xml.rels";
pub(crate) const STYLES_PART: &str = "xl/styles.xml";
pub(crate) const SHARED_STRINGS_PART: &str = "xl/sharedStrings.xml";
pub(crate) const CORE_PART: &str = "docProps/core.xml";
pub(crate) const APP_PART: &str = "docProps/app.xml";

pub(crate) const CONTENT_TYPE_WORKBOOK: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml";
pub(crate) const CONTENT_TYPE_WORKSHEET: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml";
pub(crate) const CONTENT_TYPE_STYLES: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml";
pub(crate) const CONTENT_TYPE_SHARED_STRINGS: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sharedStrings+xml";
pub(crate) const CONTENT_TYPE_THEME: &str =
    "application/vnd.openxmlformats-officedocument.theme+xml";
pub(crate) const CONTENT_TYPE_CORE: &str =
    "application/vnd.openxmlformats-package.core-properties+xml";
pub(crate) const CONTENT_TYPE_APP: &str =
    "application/vnd.openxmlformats-officedocument.extended-properties+xml";
pub(crate) const CONTENT_TYPE_TABLE: &str =
    "application/vnd.openxmlformats-officedocument.spreadsheetml.table+xml";

pub(crate) const REL_TYPE_OFFICE_DOCUMENT: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";
pub(crate) const REL_TYPE_CORE_PROPERTIES: &str =
    "http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties";
pub(crate) const REL_TYPE_EXTENDED_PROPERTIES: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties";
pub(crate) const REL_TYPE_WORKSHEET: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet";
pub(crate) const REL_TYPE_STYLES: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles";
pub(crate) const REL_TYPE_SHARED_STRINGS: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/sharedStrings";
pub(crate) const REL_TYPE_THEME: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/theme";
pub(crate) const REL_TYPE_TABLE: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/table";

/// Canonical worksheet part name shape accepted by this slice.
pub(crate) fn is_canonical_worksheet_part(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("xl/worksheets/sheet") else {
        return false;
    };
    let Some(number) = rest.strip_suffix(".xml") else {
        return false;
    };
    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
}

/// Canonical theme part name shape accepted by this slice.
pub(crate) fn is_theme_part(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("xl/theme/theme") else {
        return false;
    };
    let Some(number) = rest.strip_suffix(".xml") else {
        return false;
    };
    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
}

/// Canonical table part name shape accepted by C05 (`xl/tables/tableN.xml`).
pub(crate) fn is_table_part(path: &str) -> bool {
    let Some(rest) = path.strip_prefix("xl/tables/table") else {
        return false;
    };
    let Some(number) = rest.strip_suffix(".xml") else {
        return false;
    };
    !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
}

/// Relationship part path paired with a canonical worksheet part path.
pub(crate) fn sheet_rels_part(sheet_part: &str) -> Option<String> {
    let file_name = sheet_part.strip_prefix("xl/worksheets/")?;
    Some(format!("xl/worksheets/_rels/{file_name}.rels"))
}

/// Resolve a relationship target against a base part directory and normalise
/// `.`/`..` segments. Targets never escape the package root.
pub(crate) fn resolve_target(base_dir: &str, target: &str) -> crate::error::Result<String> {
    if target.contains('\\') {
        return Err(crate::error::Error::Unsupported(format!(
            "relationship target {target:?} uses backslashes"
        )));
    }
    if target.contains("//") || target.contains([':', '?', '#']) {
        return Err(crate::error::Error::Unsupported(format!(
            "relationship target {target:?} is not an internal part path"
        )));
    }
    let joined = if let Some(absolute) = target.strip_prefix('/') {
        absolute.to_owned()
    } else if base_dir.is_empty() {
        target.to_owned()
    } else {
        format!("{base_dir}/{target}")
    };
    let mut parts: Vec<&str> = Vec::new();
    for segment in joined.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(crate::error::Error::Invalid(format!(
                        "relationship target {target:?} escapes the package root"
                    )));
                }
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        return Err(crate::error::Error::Invalid(format!(
            "relationship target {target:?} is empty"
        )));
    }
    if matches!(target.rsplit('/').next(), Some("" | "." | "..")) {
        return Err(crate::error::Error::Invalid(format!(
            "relationship target {target:?} does not name a part"
        )));
    }
    Ok(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::Error;

    #[test]
    fn canonical_part_shapes_accept_digits_only() {
        assert!(is_canonical_worksheet_part("xl/worksheets/sheet1.xml"));
        assert!(is_canonical_worksheet_part("xl/worksheets/sheet12.xml"));
        assert!(!is_canonical_worksheet_part("xl/worksheets/sheet.xml"));
        assert!(!is_canonical_worksheet_part("xl/worksheets/sheet1"));
        assert!(!is_canonical_worksheet_part("xl/worksheets/sheet1.xml.bak"));
        assert!(!is_canonical_worksheet_part("sheets/sheet1.xml"));
        assert!(!is_canonical_worksheet_part("xl/worksheets/sheetA.xml"));

        assert!(is_theme_part("xl/theme/theme1.xml"));
        assert!(is_theme_part("xl/theme/theme12.xml"));
        assert!(!is_theme_part("xl/theme/theme.xml"));
        assert!(!is_theme_part("xl/theme/theme1"));
        assert!(!is_theme_part("theme/theme1.xml"));
        assert!(!is_theme_part("xl/theme/themeA.xml"));

        assert!(is_table_part("xl/tables/table1.xml"));
        assert!(is_table_part("xl/tables/table12.xml"));
        assert!(!is_table_part("xl/tables/table.xml"));
        assert!(!is_table_part("xl/tables/table1"));
        assert!(!is_table_part("tables/table1.xml"));
        assert_eq!(
            sheet_rels_part("xl/worksheets/sheet1.xml").as_deref(),
            Some("xl/worksheets/_rels/sheet1.xml.rels")
        );
        assert_eq!(sheet_rels_part("other/sheet1.xml"), None);
    }

    #[test]
    fn relationship_targets_cannot_alias_parts_through_uri_or_directory_syntax() {
        for target in [
            "//xl/workbook.xml",
            "xl//workbook.xml",
            "scheme:x/../xl/workbook.xml",
            "x?y/../xl/workbook.xml",
            "x#y/../xl/workbook.xml",
        ] {
            assert!(matches!(
                resolve_target("", target),
                Err(Error::Unsupported(_))
            ));
        }
        for target in [
            "xl/workbook.xml/",
            "xl/workbook.xml/.",
            "xl/workbook.xml/x/..",
        ] {
            assert!(matches!(resolve_target("", target), Err(Error::Invalid(_))));
        }
    }

    #[test]
    fn resolve_target_normalizes_segments_and_refuses_escapes() {
        assert_eq!(
            resolve_target("xl", "worksheets/sheet1.xml").expect("relative target"),
            "xl/worksheets/sheet1.xml"
        );
        assert_eq!(
            resolve_target("xl", "/xl/worksheets/sheet1.xml").expect("absolute target"),
            "xl/worksheets/sheet1.xml"
        );
        assert_eq!(
            resolve_target("", "xl/workbook.xml").expect("root target"),
            "xl/workbook.xml"
        );
        assert_eq!(
            resolve_target("xl", "./worksheets/./sheet1.xml").expect("dot segments"),
            "xl/worksheets/sheet1.xml"
        );
        assert_eq!(
            resolve_target("xl", "../workbook.xml").expect("parent inside package"),
            "workbook.xml"
        );

        let error = resolve_target("xl", "worksheets\\sheet1.xml")
            .expect_err("backslashes must be refused");
        assert!(error.is_unsupported());
        assert_eq!(
            error.to_string(),
            "unsupported spreadsheet content (keep the original): relationship target \"worksheets\\\\sheet1.xml\" uses backslashes"
        );
        let error = resolve_target("", "../escape.xml").expect_err("root escape must be refused");
        assert_eq!(
            error,
            Error::Invalid(
                "relationship target \"../escape.xml\" escapes the package root".to_owned()
            )
        );
        for empty in ["/", ".", "./", ""] {
            let error = resolve_target("", empty).expect_err("empty target must be refused");
            assert_eq!(
                error,
                Error::Invalid(format!("relationship target {empty:?} is empty"))
            );
        }
    }
}

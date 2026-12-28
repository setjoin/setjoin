//! Personal addressbook-query grammar. GAL has its own directory search.
use super::xml::{self, Input};
use crate::carddav::{ContactSearch, PropertyFilter};
use quick_xml::{events::Event, Reader};

const MAX_PROPERTY_FILTERS: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Error {
    Invalid,
    Unsupported,
    Collation,
}

// The shared DAV decoder keeps local attribute names and stops at the first
// document. Check the raw names before that information is lost, and bound
// depth before building the recursive tree.
pub(super) fn report_tree(bytes: &[u8]) -> Result<Input, ()> {
    let mut reader = Reader::from_str(std::str::from_utf8(bytes).map_err(|_| ())?);
    reader.config_mut().expand_empty_elements = true;
    let mut depth = 0usize;
    let mut complete = false;
    let mut query = false;
    let mut in_filter = false;
    let mut in_limit = false;
    loop {
        match reader.read_event().map_err(|_| ())? {
            Event::Start(e) => {
                if complete || depth >= 32 {
                    return Err(());
                }
                if depth == 0 {
                    query = e.local_name().as_ref() == b"addressbook-query";
                }
                depth += 1;
                if !query {
                    continue;
                }
                if depth == 2 {
                    in_filter = e.local_name().as_ref() == b"filter";
                    in_limit = e.local_name().as_ref() == b"limit";
                }
                let allowed: &[&str] = match e.local_name().as_ref() {
                    b"addressbook-query" if depth == 1 => &[],
                    b"filter" if depth == 2 => &["test"],
                    b"prop-filter" if in_filter && depth == 3 => &["name", "test"],
                    b"text-match" if in_filter && depth == 4 => {
                        &["match-type", "negate-condition", "collation"]
                    }
                    b"is-not-defined" if in_filter && depth == 4 => &[],
                    b"limit" if depth == 2 => &[],
                    b"nresults" if in_limit && depth == 3 => &[],
                    b"param-filter" if !in_filter => return Err(()),
                    b"filter" | b"prop-filter" | b"text-match" | b"is-not-defined" | b"limit"
                    | b"nresults" => return Err(()),
                    _ => continue,
                };
                for attr in e.attributes() {
                    let attr = attr.map_err(|_| ())?;
                    let key = std::str::from_utf8(attr.key.as_ref()).map_err(|_| ())?;
                    if let Some(prefix) = key.strip_prefix("xmlns:") {
                        // A declaration must not masquerade as an unqualified value.
                        if allowed.contains(&prefix) {
                            return Err(());
                        }
                    } else if key != "xmlns" && !allowed.contains(&key) {
                        return Err(());
                    }
                }
            }
            Event::End(_) => {
                depth = depth.checked_sub(1).ok_or(())?;
                complete = depth == 0;
            }
            Event::Text(t) if depth == 0 && !t.as_ref().iter().all(u8::is_ascii_whitespace) => {
                return Err(())
            }
            Event::DocType(_) => return Err(()),
            Event::CData(_) | Event::GeneralRef(_) | Event::Decl(_) if complete => return Err(()),
            Event::Eof if complete => return xml::parse(bytes),
            Event::Eof => return Err(()),
            _ => {}
        }
    }
}

fn attribute<'a>(node: &'a Input, name: &str, default: &'a str) -> &'a str {
    node.attrs
        .iter()
        .find(|(key, _)| key == name)
        .map_or(default, |(_, value)| value.as_str())
}

fn test_all(node: &Input) -> Result<bool, Error> {
    match attribute(node, "test", "anyof") {
        "anyof" => Ok(false),
        "allof" => Ok(true),
        _ => Err(Error::Invalid),
    }
}

fn property(node: &Input) -> Result<PropertyFilter<'_>, Error> {
    if node.ns != xml::CARD || node.name != "prop-filter" || !node.text.trim().is_empty() {
        return Err(Error::Invalid);
    }
    test_all(node)?;
    let property = node.attr("name").to_ascii_uppercase();
    match property.as_str() {
        "UID" | "FN" | "EMAIL" | "TEL" | "URL" | "ORG" | "TITLE" | "ROLE" | "NOTE"
        | "CATEGORIES" => {}
        "" => return Err(Error::Invalid),
        _ => return Err(Error::Unsupported),
    }
    let mut filter = PropertyFilter {
        property,
        mode: "present",
        needle: "",
        negate: false,
        mapping: "unicode",
    };
    let condition = match node.children.as_slice() {
        [] => return Ok(filter),
        [one] if one.ns == xml::CARD => one,
        [_] => return Err(Error::Invalid),
        _ => return Err(Error::Unsupported),
    };
    if !condition.children.is_empty() {
        return Err(Error::Unsupported);
    }
    match condition.name.as_str() {
        "is-not-defined" if condition.text.trim().is_empty() => {
            filter.mode = "absent";
            return Ok(filter);
        }
        "is-not-defined" => return Err(Error::Invalid),
        "text-match" => {}
        _ => return Err(Error::Unsupported),
    }
    filter.mode = attribute(condition, "match-type", "contains");
    if !matches!(
        filter.mode,
        "contains" | "equals" | "starts-with" | "ends-with"
    ) {
        return Err(Error::Unsupported);
    }
    filter.negate = match attribute(condition, "negate-condition", "no") {
        "yes" => true,
        "no" => false,
        _ => return Err(Error::Invalid),
    };
    filter.mapping = match attribute(condition, "collation", "i;unicode-casemap")
        .to_ascii_lowercase()
        .as_str()
    {
        "i;unicode-casemap" => "unicode",
        "i;ascii-casemap" => "ascii",
        "i;octet" => "octet",
        _ => return Err(Error::Collation),
    };
    if condition.text.is_empty() || condition.text.contains('\0') {
        return Err(Error::Invalid);
    }
    filter.needle = &condition.text;
    Ok(filter)
}

pub(super) fn compile(root: &Input) -> Result<ContactSearch<'_>, Error> {
    if root.ns != xml::CARD || root.name != "addressbook-query" || !root.text.trim().is_empty() {
        return Err(Error::Invalid);
    }
    let mut filter = None;
    let mut limit = None;
    let mut selection = false;
    for child in &root.children {
        match (child.ns.as_str(), child.name.as_str()) {
            ("DAV:", "prop" | "allprop" | "propname") if !selection => selection = true,
            (xml::CARD, "filter") if filter.is_none() => filter = Some(child),
            (xml::CARD, "limit") if limit.is_none() && child.text.trim().is_empty() => {
                let [n] = child.children.as_slice() else {
                    return Err(Error::Invalid);
                };
                if n.ns != xml::CARD || n.name != "nresults" || !n.children.is_empty() {
                    return Err(Error::Invalid);
                }
                let count = n.text.trim().parse::<u32>().map_err(|_| Error::Invalid)?;
                if count == 0 {
                    return Err(Error::Invalid);
                }
                limit = Some(i64::from(count));
            }
            _ => return Err(Error::Invalid),
        }
    }
    let mut search = ContactSearch {
        filters: Vec::new(),
        all: false,
        limit: limit.unwrap_or(1000),
    };
    if let Some(filter) = filter {
        if !filter.text.trim().is_empty() {
            return Err(Error::Invalid);
        }
        if filter.children.len() > MAX_PROPERTY_FILTERS {
            return Err(Error::Unsupported);
        }
        search.all = test_all(filter)?;
        search.filters = filter
            .children
            .iter()
            .map(property)
            .collect::<Result<_, _>>()?;
    }
    Ok(search)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tree(children: &str) -> Result<Input, ()> {
        let xml = format!(
            r#"<addressbook-query xmlns="{}" xmlns:d="DAV:">{children}</addressbook-query>"#,
            xml::CARD
        );
        report_tree(xml.as_bytes())
    }

    #[test]
    fn query_keeps_all_tests_and_exact_decoded_text() {
        let root = tree(
            r#"<d:prop><d:getetag/></d:prop><filter test="allof">
            <prop-filter name="email"><text-match match-type="ends-with" negate-condition="yes"
                collation="I;ASCII-CASEMAP"> %_\&amp;sync-collection </text-match></prop-filter>
            <prop-filter name="TEL"><is-not-defined/></prop-filter>
            <prop-filter name="FN"/>
            </filter><limit><nresults>3</nresults></limit>"#,
        )
        .unwrap();
        let search = compile(&root).unwrap();
        assert!(search.all);
        assert_eq!(search.limit, 3);
        assert_eq!(search.filters.len(), 3);
        let first = &search.filters[0];
        assert_eq!(first.property, "EMAIL");
        assert_eq!(first.mode, "ends-with");
        assert_eq!(first.mapping, "ascii");
        assert_eq!(first.needle, r" %_\&sync-collection ");
        assert!(first.negate);
        assert_eq!(search.filters[1].mode, "absent");
        assert_eq!(search.filters[2].mode, "present");
        let root = tree(
            r#"<filter><prop-filter name="FN"><text-match>abc</text-match></prop-filter></filter>"#,
        )
        .unwrap();
        let defaults = compile(&root).unwrap();
        assert!(!defaults.all);
        assert_eq!(defaults.limit, 1000);
        assert_eq!(defaults.filters[0].mode, "contains");
        assert_eq!(defaults.filters[0].mapping, "unicode");
        assert!(!defaults.filters[0].negate);
        for body in ["", "<filter/>"] {
            assert!(compile(&tree(body).unwrap()).unwrap().filters.is_empty());
        }
    }

    #[test]
    fn malformed_or_unsupported_filters_cannot_become_unfiltered_queries() {
        for body in [
            "<filter/><filter/>",
            "<d:filter/>",
            "<filter>not-a-test</filter>",
            r#"<filter test="bad"><prop-filter name="FN"/></filter>"#,
            r#"<filter><prop-filter/></filter>"#,
            r#"<filter><prop-filter name="FN" test="bad"/></filter>"#,
            r#"<filter><prop-filter name="FN"><text-match/></prop-filter></filter>"#,
            r#"<filter><prop-filter name="FN"><text-match negate-condition="true">a</text-match></prop-filter></filter>"#,
            r#"<filter><prop-filter name="FN"><is-not-defined>ignored</is-not-defined></prop-filter></filter>"#,
            r#"<limit><nresults>0</nresults></limit>"#,
            r#"<limit><d:nresults>9</d:nresults></limit>"#,
        ] {
            assert_eq!(
                compile(&tree(body).unwrap()).unwrap_err(),
                Error::Invalid,
                "{body}"
            );
        }
        for body in [
            r#"<filter><prop-filter name="EMAIL"><param-filter name="TYPE"/></prop-filter></filter>"#,
            r#"<filter><prop-filter name="FN"><text-match>a</text-match><is-not-defined/></prop-filter></filter>"#,
            r#"<filter><prop-filter name="FN"/><prop-filter name="X-PRIVATE"/></filter>"#,
        ] {
            assert_eq!(
                compile(&tree(body).unwrap()).unwrap_err(),
                Error::Unsupported,
                "{body}"
            );
        }
        let at_capacity = r#"<prop-filter name="FN"/>"#.repeat(MAX_PROPERTY_FILTERS);
        let root = tree(&format!("<filter>{at_capacity}</filter>")).unwrap();
        assert_eq!(compile(&root).unwrap().filters.len(), MAX_PROPERTY_FILTERS);
        let excess = tree(&format!(
            r#"<filter>{at_capacity}<prop-filter name="FN"/></filter>"#
        ))
        .unwrap();
        assert_eq!(compile(&excess).unwrap_err(), Error::Unsupported);
    }

    #[test]
    fn report_preflight_rejects_disguised_attributes_and_trailing_documents() {
        for body in [
            r#"<filter d:test="allof"/>"#,
            r#"<filter><prop-filter d:name="FN"/></filter>"#,
            r#"<filter><prop-filter xmlns:name="FN"/></filter>"#,
            r#"<filter><prop-filter name="FN"><text-match d:match-type="equals">x</text-match></prop-filter></filter>"#,
            r#"<filter><prop-filter name="FN"><text-match mode="equals">x</text-match></prop-filter></filter>"#,
            r#"<d:prop><filter/></d:prop>"#,
            r#"<d:prop><prop-filter name="FN"/></d:prop>"#,
            r#"<d:prop><param-filter name="TYPE"/></d:prop>"#,
        ] {
            assert!(tree(body).is_err(), "{body}");
        }
        assert!(report_tree(b"<one/><two/>").is_err());
        assert!(report_tree(b"<one/>garbage").is_err());
        assert!(report_tree(b"<!DOCTYPE one><one/>").is_err());
        assert!(tree(&format!("{}{}", "<x>".repeat(33), "</x>".repeat(33))).is_err());
    }
}

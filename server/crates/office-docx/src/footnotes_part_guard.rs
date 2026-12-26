//! Read-only admission of unpacked WordprocessingML document and note parts.
//!
//! Check the original UTF-8 byte budgets, XML declarations and characters
//! before handing borrowed parts to [crate::footnote_ref_guard]. That guard
//! owns both the pre-parse nesting limit and the independent depth check on
//! every parsed roxmltree element, including the root and empty leaves.

#![forbid(unsafe_code)]

pub use crate::footnote_ref_guard::{
    Counts, Error, NoteKind, MAX_NOTE_BYTES, MAX_NOTE_REFERENCES, MAX_TOTAL_BYTES, MAX_XML_BYTES,
    MAX_XML_DEPTH,
};

const XML_S: [char; 4] = [' ', '\t', '\r', '\n'];

/// Validate word/document.xml and its resolved footnotes.xml and endnotes.xml.
/// Use None only for absent parts. Each positive ID must occur exactly once
/// on each side within its kind. Both kinds share MAX_NOTE_REFERENCES.
/// Optional separator (-1) and continuation separator (0) records must have
/// matching types, are never targets and are excluded from the counts.
/// MAX_NOTE_BYTES covers each entire definition, including reserved records
/// and all markup. Failures disclose neither input text nor identifiers.
pub fn validate(
    document_xml: &str,
    footnotes_xml: Option<&str>,
    endnotes_xml: Option<&str>,
) -> Result<Counts, Error> {
    // Charge declarations and BOMs even when the parser won't see them.
    let mut remaining = MAX_TOTAL_BYTES;
    for part in std::iter::once(document_xml)
        .chain(footnotes_xml)
        .chain(endnotes_xml)
    {
        if part.len() > MAX_XML_BYTES {
            return Err(Error::Limit);
        }
        remaining = remaining.checked_sub(part.len()).ok_or(Error::Limit)?;
    }
    crate::footnote_ref_guard::validate(
        preflight(document_xml)?,
        footnotes_xml.map(preflight).transpose()?,
        endnotes_xml.map(preflight).transpose()?,
    )
}

// roxmltree 0.21 recognizes only a literal space after "<?xml" and does
// not validate the pseudo-attribute values. Consume one complete UTF-8
// declaration using XML 1.0 S, without allocating a normalized part.
fn declaration(pi: &str) -> Result<(), Error> {
    let mut rest = pi.strip_prefix("xml").ok_or(Error::InvalidMarkup)?;
    for name in ["version", "encoding", "standalone"] {
        let field = rest.trim_start_matches(XML_S);
        let Some(after) = field.strip_prefix(name) else {
            if name == "version" {
                return Err(Error::InvalidMarkup);
            }
            continue;
        };
        if field.len() == rest.len() {
            return Err(Error::InvalidMarkup);
        }
        let (value, tail) = quoted_value(
            after
                .trim_start_matches(XML_S)
                .strip_prefix('=')
                .ok_or(Error::InvalidMarkup)?,
        )?;
        match name {
            "version" if value == "1.0" => {}
            "encoding" if value.eq_ignore_ascii_case("UTF-8") => {}
            "standalone" if matches!(value, "yes" | "no") => {}
            _ => return Err(Error::InvalidMarkup),
        }
        rest = tail;
    }
    if !rest.trim_start_matches(XML_S).is_empty() {
        return Err(Error::InvalidMarkup);
    }
    Ok(())
}

fn quoted_value(input: &str) -> Result<(&str, &str), Error> {
    let mut chars = input.trim_start_matches(XML_S).chars();
    let quote = chars
        .next()
        .filter(|c| matches!(c, '\'' | '"'))
        .ok_or(Error::InvalidMarkup)?;
    chars.as_str().split_once(quote).ok_or(Error::InvalidMarkup)
}

fn forbidden(c: char) -> bool {
    (c.is_control() && !XML_S.contains(&c))
        || matches!(c, '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{180e}'
            | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fffe}' | '\u{ffff}'
            | '\u{e0000}'..='\u{e007f}')
}

// Check numeric references before roxmltree can replace an invalid Unicode
// scalar with U+FFFD. Named entities are left to the DTD-disabled parser.
fn check_char_refs(mut value: &str, attribute: bool) -> Result<(), Error> {
    while let Some((_, after)) = value.split_once("&#") {
        let (number, tail) = after.split_once(';').ok_or(Error::InvalidMarkup)?;
        let scalar = match number.strip_prefix('x') {
            Some(hex) => u32::from_str_radix(hex, 16),
            None => number.parse::<u32>(),
        };
        let c = scalar
            .ok()
            .and_then(char::from_u32)
            .ok_or(Error::InvalidMarkup)?;
        if forbidden(c) || (attribute && c.is_control()) {
            return Err(Error::InvalidMarkup);
        }
        value = tail;
    }
    Ok(())
}

// Cover namespace declarations too. They are absent from attributes() and
// the parser normalizes literal XML whitespace before exposing the value.
fn check_header(mut header: &str) -> Result<(), Error> {
    if header.len() > 16_384 {
        return Err(Error::Limit);
    }
    let mut default_ns = false;
    while let Some((key, after)) = header.split_once('=') {
        let (raw, tail) = quoted_value(after)?;
        if raw.contains(['\t', '\r', '\n']) {
            return Err(Error::InvalidMarkup);
        }
        check_char_refs(raw, true)?;
        let name = key
            .split_ascii_whitespace()
            .next_back()
            .ok_or(Error::InvalidMarkup)?;
        if name == "xmlns" {
            if default_ns {
                return Err(Error::InvalidMarkup);
            }
            default_ns = true;
        }
        if name.starts_with("xmlns:") && (name == "xmlns:xmlns" || raw.is_empty()) {
            return Err(Error::InvalidMarkup);
        }
        header = tail;
    }
    Ok(())
}

fn preflight(xml: &str) -> Result<&str, Error> {
    let start = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    if start.chars().any(forbidden) {
        return Err(Error::InvalidMarkup);
    }
    let mut body = start;
    let mut rest = start;
    while let Some((text, tag)) = rest.split_once('<') {
        check_char_refs(text, false)?;
        // Comments and CDATA contain literal text. Never let an opener's
        // bytes participate in its terminator, even for malformed input.
        if let Some(comment) = tag.strip_prefix("!--") {
            rest = comment.split_once("-->").ok_or(Error::InvalidMarkup)?.1;
        } else if let Some(cdata) = tag.strip_prefix("![CDATA[") {
            rest = cdata.split_once("]]>").ok_or(Error::InvalidMarkup)?.1;
        } else if let Some(instruction) = tag.strip_prefix('?') {
            let (pi, tail) = instruction.split_once("?>").ok_or(Error::InvalidMarkup)?;
            if rest.len() != start.len() || !text.is_empty() {
                return Err(Error::InvalidMarkup);
            }
            declaration(pi)?;
            body = tail;
            rest = tail;
        } else {
            if tag.starts_with('!') {
                return Err(Error::InvalidMarkup);
            }
            let header = crate::model::tag_header(tag).ok_or(Error::InvalidMarkup)?;
            check_header(header)?;
            rest = tag
                .strip_prefix(header)
                .and_then(|s| s.strip_prefix('>'))
                .ok_or(Error::InvalidMarkup)?;
        }
    }
    Ok(body)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::package::WML_NS as W;
    use proptest::prelude::*;
    use proptest::test_runner::RngSeed;
    use NoteKind::{Endnote, Footnote};

    const ANCHOR: &str = "<w:footnoteReference w:id='7'/>";
    const NOTE: &str = "<w:footnote w:id='7'/>";

    fn document(run: &str) -> String {
        format!(
            "<w:document xmlns:w='{W}'><w:body><w:p><w:r>{run}</w:r></w:p></w:body></w:document>"
        )
    }

    fn feet(notes: &str) -> String {
        format!("<w:footnotes xmlns:w='{W}'>{notes}</w:footnotes>")
    }

    fn ends(notes: &str) -> String {
        format!("<w:endnotes xmlns:w='{W}'>{notes}</w:endnotes>")
    }

    fn note(run: &str) -> String {
        format!("<w:footnote w:id='7'><w:p><w:r>{run}</w:r></w:p></w:footnote>")
    }

    #[test]
    fn counts_only_positive_ids_and_keeps_the_two_spaces_independent() {
        let doc = document(&format!("{ANCHOR}<w:endnoteReference w:id='07'/>"));
        let foot = feet(&format!(
            "<w:footnote w:id='-1' w:type='separator'><w:p><w:r><w:separator/></w:r></w:p></w:footnote>
             {}<w:footnote w:id='0' w:type='continuationSeparator'/>",
            note("<w:footnoteRef/><w:t xml:space='preserve'> a\tb\r\nc&#9;d</w:t>")
        ));
        let end = ends(
            "<w:endnote w:id='0' w:type='continuationSeparator'><w:p><w:r><w:continuationSeparator/></w:r></w:p></w:endnote>
             <w:endnote w:type='normal' w:id='7'/>
             <w:endnote w:id='-1' w:type='separator'/>"
        ).replace("w:", "x:").replace("xmlns:w", "xmlns:x");
        for s in [" ", "\t", "\n", "\r", "\r\n\t "] {
            let decl =
                format!("\u{feff}<?xml{s}version = '1.0'{s}encoding=\"utf-8\" standalone='yes'?>");
            assert_eq!(
                validate(
                    &format!("{decl}{doc}"),
                    Some(&format!("{decl}{foot}")),
                    Some(&format!("{decl}{end}"))
                ),
                Ok(Counts {
                    footnotes: 1,
                    endnotes: 1
                })
            );
        }
        assert_eq!(validate(&document(""), None, None), Ok(Counts::default()));
    }

    #[test]
    fn reserved_records_are_unique_typed_and_unreferenceable() {
        for (id, ty) in [("-1", "separator"), ("0", "continuationSeparator")] {
            let reserved = format!("<w:endnote w:id='{id}' w:type='{ty}'/>");
            let part = ends(&reserved);
            assert_eq!(
                validate(&document(""), None, Some(&part)),
                Ok(Counts::default())
            );
            assert_eq!(
                validate(&document(""), None, Some(&ends(&reserved.repeat(2)))),
                Err(Error::DuplicateDefinition(Endnote))
            );
            assert_eq!(
                validate(
                    &document(&format!("<w:endnoteReference w:id='{id}'/>")),
                    None,
                    Some(&part)
                ),
                Err(Error::ReservedReference(Endnote))
            );
            for wrong in [reserved.replace(ty, "normal"), reserved.replace(id, "1")] {
                assert_eq!(
                    validate(&document(""), None, Some(&ends(&wrong))),
                    Err(Error::InvalidType(Endnote))
                );
            }
        }
    }

    #[test]
    fn matching_is_numeric_unique_and_kind_specific() {
        let doc = document(ANCHOR);
        let foot = feet(NOTE);
        let end = ends("<w:endnote w:id='7'/>");
        assert_eq!(
            validate(&doc, None, Some(&end)),
            Err(Error::MissingDefinition(Footnote))
        );
        assert_eq!(
            validate(&doc, Some(&foot), Some(&end)),
            Err(Error::OrphanDefinition(Endnote))
        );
        assert_eq!(
            validate(&doc, Some(&feet("<w:footnote w:id='8'/>")), None),
            Err(Error::MissingDefinition(Footnote))
        );
        let dup = feet(&format!("{NOTE}<w:footnote w:id='&#48;7'/>"));
        assert_eq!(
            validate(&doc, Some(&dup), None),
            Err(Error::DuplicateDefinition(Footnote))
        );
        let dup = document(&format!("{ANCHOR}<w:footnoteReference w:id='07'/>"));
        assert_eq!(
            validate(&dup, Some(&foot), None),
            Err(Error::DuplicateReference(Footnote))
        );
        for edge in [ANCHOR, "<w:endnoteReference w:id='7'/>"] {
            assert_eq!(
                validate(&doc, Some(&feet(&note(edge))), None),
                Err(Error::NestedReference(Footnote))
            );
        }
    }

    #[test]
    fn refuses_ambiguous_namespaces_ids_and_structure() {
        for part in [
            ends(NOTE),
            feet("<w:footnote id='7'/>"),
            feet("<w:footnote w:id='-2'/>"),
            feet("<w:footnote w:id='2147483648'/>"),
            feet("<w:footnote w:id='7' xmlns='urn:a' xmlns='urn:b'/>"),
            feet("<w:footnote w:id='7' xmlns:w='urn:other'/>"),
            feet("<w:footnote w:id='7' xmlns:r='urn:other' r:id='7'/>"),
            feet(&note("<w:endnoteRef/>")),
            feet(&note("<w:footnote w:id='8'/>")),
            feet(&note("<w:hyperlink xmlns:r='urn:other' r:id='link'/>")),
        ] {
            assert!(validate(&document(ANCHOR), Some(&part), None).is_err());
        }
    }

    #[test]
    fn only_one_leading_utf8_declaration_is_allowed() {
        for prefix in [
            "<?xml?>",
            "<?xmlversion='1.0'?>",
            "<?xml\u{a0}version='1.0'?>",
            "<?xml version='1.1'?>",
            "<?xml version='1.0' encoding='utf-16'?>",
            "<?xml version='1.0'standalone='yes'?>",
            "<?xml version='1.0' standalone='maybe'?>",
            " <?xml version='1.0'?>",
            "<?xml version='1.0'?><?xml version='1.0'?>",
            "<?xml version='1.0'?>\u{feff}",
            "<?pi </w:r>?>",
            "<!DOCTYPE w:footnotes>",
        ] {
            let part = format!("{prefix}{}", feet(NOTE));
            assert_eq!(
                validate(&document(ANCHOR), Some(&part), None),
                Err(Error::InvalidMarkup)
            );
        }
    }

    #[test]
    fn delimiters_do_not_overlap_or_expose_fake_markup() {
        for incomplete in ["<!-->", "<!--->", "<![CDATA[>", "<?>"] {
            assert_eq!(preflight(incomplete), Err(Error::InvalidMarkup));
        }
        let content = "<!--></w:r>&#x34f;--><!--->--><w:t w:val='a>b=c'><![CDATA[</w:r>&#x34f;<w:footnoteReference/>]]></w:t>";
        assert!(validate(&document(ANCHOR), Some(&feet(&note(content))), None).is_ok());
        let open = "<w:p>".repeat(34);
        let close = "</w:p>".repeat(34);
        for prefix in ["<!-->", "<!--->"] {
            let deep = format!("{open}{prefix}{close}-->{open}{close}{prefix}{open}-->{close}");
            assert_eq!(validate(&document(&deep), None, None), Err(Error::Limit));
            assert_eq!(
                validate(&document(ANCHOR), Some(&feet(&note(&deep))), None),
                Err(Error::Limit)
            );
        }
    }

    #[test]
    fn depth_includes_the_root_and_self_closing_leaf() {
        for (depth, expected) in [
            (MAX_XML_DEPTH, Ok(())),
            (MAX_XML_DEPTH + 1, Err(Error::Limit)),
        ] {
            let n = depth - 5; // footnotes, footnote, p, r and br
            let run = format!("{}<w:br/>{}", "<w:p>".repeat(n), "</w:p>".repeat(n));
            let part = feet(&note(&run));
            assert_eq!(
                validate(&document(ANCHOR), Some(&part), None).map(|_| ()),
                expected
            );
        }
    }

    #[test]
    fn charges_original_part_and_aggregate_bytes_before_parsing() {
        let head = "<?xml\tversion='1.0'?>";
        let mut part = format!("{head}{}", feet(""));
        part.push_str(&" ".repeat(MAX_XML_BYTES - part.len()));
        assert_eq!(
            validate(&document(""), Some(&part), None),
            Ok(Counts::default())
        );
        assert_eq!(validate("x", Some(&part), Some(&part)), Err(Error::Limit));
        part.push(' ');
        assert_eq!(
            validate(&document(""), Some(&part), None),
            Err(Error::Limit)
        );
    }

    #[test]
    fn definition_byte_limit_includes_markup_and_reserved_notes() {
        for (attrs, run) in [
            ("w:id='7'", ANCHOR),
            ("w:id='-1' w:type='separator'", ""),
            ("w:id='0' w:type='continuationSeparator'", ""),
        ] {
            let make = |padding: &str| {
                format!("<w:footnote {attrs}><w:p><w:r><w:t>\u{6587}{padding}</w:t></w:r></w:p></w:footnote>")
            };
            let mut padding = "x".repeat(MAX_NOTE_BYTES - make("").len());
            assert!(validate(&document(run), Some(&feet(&make(&padding))), None).is_ok());
            padding.push('x');
            assert_eq!(
                validate(&document(run), Some(&feet(&make(&padding))), None),
                Err(Error::Limit)
            );
        }
    }

    #[test]
    fn both_kinds_share_one_inclusive_count_cap() {
        let refs: String = (1..MAX_NOTE_REFERENCES)
            .map(|i| format!("<w:footnoteReference w:id='{i}'/>"))
            .collect();
        let defs: String = (1..MAX_NOTE_REFERENCES)
            .map(|i| format!("<w:footnote w:id='{i}'/>"))
            .collect();
        let doc = document(&format!("{refs}<w:endnoteReference w:id='1'/>"));
        let part = feet(&defs);
        let end = ends("<w:endnote w:id='0' w:type='continuationSeparator'/><w:endnote w:id='1'/>");
        assert_eq!(
            validate(&doc, Some(&part), Some(&end)),
            Ok(Counts {
                footnotes: MAX_NOTE_REFERENCES - 1,
                endnotes: 1
            })
        );
        let extra = ends("<w:endnote w:id='1'/><w:endnote w:id='2'/>");
        assert_eq!(validate(&doc, Some(&part), Some(&extra)), Err(Error::Limit));
    }

    #[test]
    fn invisible_characters_and_parser_errors_never_reveal_text_or_ids() {
        for bad in [
            "\u{ad}",
            "\u{34f}",
            "&#847;",
            "\u{180e}",
            "&#x200b;",
            "\u{2028}",
            "\u{2029}",
            "&#x202e;",
            "\u{feff}",
            "\u{e0001}",
            "&#xE007F;",
            "&#xd800;",
            "&#x110000;",
        ] {
            for run in [format!("<w:t>{bad}</w:t>"), format!("<w:t w:val='{bad}'/>")] {
                assert_eq!(
                    validate(&document(ANCHOR), Some(&feet(&note(&run))), None),
                    Err(Error::InvalidMarkup)
                );
            }
        }
        for bad in ["\n", "\r", "\t", "&#9;", "&#xA;"] {
            assert!(validate(&document(&format!("<w:t w:val='a{bad}b'/>")), None, None).is_err());
        }
        for part in [
            feet(&note("<w:t>secret-text</w:t>")),
            feet("<w:footnote w:id='secret-text'/>"),
            feet("<w:footnote w:id='123456789'><w:secret-text></w:footnote>"),
        ] {
            let error = validate(&document(""), Some(&part), None).unwrap_err();
            let message = format!("{error:?} {error}");
            assert!(!message.contains("secret-text") && !message.contains("123456789"));
            assert!(std::error::Error::source(&error).is_none());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 256,
            max_shrink_iters: 1024,
            failure_persistence: None,
            rng_seed: RngSeed::Fixed(0x5E71_0054_0000_0004),
            ..ProptestConfig::default()
        })]

        #[test]
        fn numeric_references_follow_the_same_policy_as_literal_characters(
            code in prop_oneof![0u32..=159, 0x2000u32..=0x206f, 0xe0000u32..=0xe007f,
                                0xd800u32..=0xdfff, 0u32..=0x110000],
        ) {
            let doc = document(ANCHOR);
            let accepts = |text: &str| {
                let part = feet(&note(&format!("<w:t>{text}</w:t>")));
                validate(&doc, Some(&part), None).is_ok()
            };
            let literal = char::from_u32(code)
                .is_some_and(|c| accepts(&format!("<![CDATA[{c}]]>")));
            prop_assert_eq!(accepts(&format!("&#{code};")), literal);
            prop_assert_eq!(accepts(&format!("&#x{code:X};")), literal);
        }
    }
}

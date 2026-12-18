use setjoin_http_wire::{html_escape, json_line, json_string, json_text_line, xml_escape};

#[test]
fn json_and_html_escape_only_for_their_own_context() {
    let value = "<&>\"'\\\n\u{2028}\u{2029}";
    assert_eq!(
        html_escape(value),
        "&lt;&amp;&gt;&#34;&#39;\\\n\u{2028}\u{2029}"
    );
    assert_eq!(json_string(value), "\"<&>\\\"'\\\\\\n\u{2028}\u{2029}\"");
    assert_eq!(
        json_line(&serde_json::json!({"body":"<&>"})),
        "{\"body\":\"<&>\"}\n"
    );
}

#[test]
fn rendered_json_keeps_its_bytes_and_gets_one_more_line_feed() {
    let document = r#"{ "precise": 9007199254740993, "text": "\u0061<&>" }"#;
    assert_eq!(json_text_line(document.into()), format!("{document}\n"));
    assert_eq!(json_text_line("null\r\n".into()), "null\r\n\n");
    assert_eq!(json_text_line(String::new()), "\n");
}

#[test]
fn xml_text_preserves_whitespace_and_replaces_only_non_xml_characters() {
    // XML 1.0 Char production and the numeric references used in DAV and DMARC.
    assert_eq!(
        xml_escape("\"'&<>\t\n\r"),
        "&#34;&#39;&amp;&lt;&gt;&#x9;&#xA;&#xD;"
    );
    for byte in (0..=31u8).filter(|&c| !matches!(c, b'\t' | b'\n' | b'\r')) {
        assert_eq!(xml_escape(&char::from(byte).to_string()), "\u{fffd}");
    }
    assert_eq!(xml_escape("\u{fffe}\u{ffff}"), "\u{fffd}\u{fffd}");
    let valid = " +\u{7f}\u{80}\u{d7ff}\u{e000}\u{fffd}\u{10000}\u{10ffff}中文";
    assert_eq!(xml_escape(valid), valid);
}

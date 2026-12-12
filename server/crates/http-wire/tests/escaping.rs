use setjoin_http_wire::{html_escape, json_line, json_string};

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

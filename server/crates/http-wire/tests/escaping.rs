use setjoin_http_wire::{go_escape, go_json, go_string, html_escape};

#[test]
fn go_escapers_keep_their_distinct_wire_representations() {
    let value = "<&>\"'\\\n\u{2028}\u{2029}";
    assert_eq!(
        html_escape(value),
        "&lt;&amp;&gt;&#34;&#39;\\\n\u{2028}\u{2029}"
    );
    assert_eq!(
        go_string(value),
        r#""\u003c\u0026\u003e\"'\\\n\u2028\u2029""#
    );
    assert_eq!(
        go_escape(r#"{"body":"<&>"}"#),
        r#"{"body":"\u003c\u0026\u003e"}"#
    );
    assert_eq!(
        go_json(&serde_json::json!({"body":"<&>"})),
        "{\"body\":\"\\u003c\\u0026\\u003e\"}\n"
    );
}

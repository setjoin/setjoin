use setjoin_http_wire::query;

#[test]
fn parses_ordered_pairs_and_keeps_each_consumers_decoding_contract() {
    let raw = "flag&x=one+two&x=%2B&bad=%zz&list=a;b&eq=a=b&&=emptykey&raw=%ff%fe";
    let (pairs, malformed) = query::parse_query(Some(raw));
    assert!(malformed);
    assert_eq!(
        pairs,
        [
            ("flag".into(), "".into()),
            ("x".into(), "one two".into()),
            ("x".into(), "+".into()),
            ("eq".into(), "a=b".into()),
            ("".into(), "emptykey".into()),
            ("raw".into(), "\u{fffd}\u{fffd}".into())
        ]
    );
    assert_eq!(
        query::query_param(Some(raw), "x").as_deref(),
        Some("one two")
    );
    assert_eq!(query::query_param_bytes(raw, "raw"), Some(vec![0xff, 0xfe]));
    assert_eq!(query::decode_query_component_strict("%ff"), Err(()));
    assert_eq!(
        query::decode_query_component_strict("a%2bb+c"),
        Ok("a+b c".to_owned())
    );
    assert_eq!(query::unescape_percent("a+b%2Fc%zz%"), b"a+b/c%zz%");
    assert_eq!(query::parse_query(None), (vec![], false));
}

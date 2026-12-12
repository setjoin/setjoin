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
        ]
    );
    assert_eq!(
        query::query_param(Some(raw), "x").as_deref(),
        Some("one two")
    );
    assert_eq!(query::query_param(Some(raw), "raw"), None);
    assert_eq!(query::decode_query_component("%f0%9f%92"), None);
    assert_eq!(query::parse_query(Some("q=%ff")), (vec![], true));
    assert_eq!(query::query_param_bytes(raw, "raw"), Some(vec![0xff, 0xfe]));
    assert_eq!(query::decode_query_component_strict("%ff"), Err(()));
    assert_eq!(
        query::decode_query_component_strict("a%2bb+c"),
        Ok("a+b c".to_owned())
    );
    assert_eq!(query::unescape_percent("a+b%2Fc%zz%"), b"a+b/c%zz%");
    assert_eq!(query::parse_query(None), (vec![], false));
}

#[test]
fn path_segments_keep_mount_and_decoding_boundaries() {
    let path = "/api/admin/tags/a%2Fb+c/%E9%9B%AA";
    assert!(query::valid_url_text(path));
    assert!(!query::valid_url_text("/api/tag/%c3%c3"));
    assert!(!query::valid_url_text("tag=a%f0%9f%92"));
    assert!(!query::valid_url_text("q=%2"));
    assert_eq!(query::segment_path(path), "/admin/tags/a/b+c/雪");
    assert_eq!(query::segment(path, 4), "a/b+c");
    assert_eq!(query::segment(path, 5), "雪");
    assert_eq!(query::segment(path, 6), "");
    assert_eq!(query::segment_path("/apiary/path"), "/apiary/path");
    assert_eq!(query::segment_path("/api%2Foff"), "/api/off");
}

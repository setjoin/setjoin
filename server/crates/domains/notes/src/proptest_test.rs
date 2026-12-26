//! Deterministic property tests for the untrusted Notes document boundary.
//! Follows the repository convention: fixed rng_seed + cases and
//! `failure_persistence: None` so no `proptest-regressions/` drift is written.
use proptest::prelude::*;
use proptest::test_runner::RngSeed;
use serde_json::{json, Value};

use crate::canonical::{
    normalize_categories, normalize_title, search_text, validate_content, validate_href,
    NotesError, CATEGORY_MAX, CONTENT_DEPTH_MAX,
};

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: 256,
        max_shrink_iters: 1024,
        failure_persistence: None,
        rng_seed: RngSeed::Fixed(0x5E71_0713_00E0_0099),
        ..ProptestConfig::default()
    }
}

fn arbitrary_json(depth: usize) -> BoxedStrategy<Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        any::<i64>().prop_map(Value::from),
        any::<String>().prop_map(Value::String),
    ];
    if depth == 0 {
        return leaf.boxed();
    }
    prop_oneof![
        leaf.clone(),
        proptest::collection::vec(arbitrary_json(depth - 1), 0..5).prop_map(Value::Array),
        proptest::collection::vec(("[a-z_]{1,12}", arbitrary_json(depth - 1)), 0..5).prop_map(
            |pairs| {
                let mut map = serde_json::Map::new();
                for (key, value) in pairs {
                    map.insert(key, value);
                }
                Value::Object(map)
            }
        ),
    ]
    .boxed()
}

proptest! {
    #![proptest_config(cfg())]
    #[test]
    fn attachment_and_revision_parsers_are_strict(n in 0..=i64::MAX, raw in any::<String>()) {
        use crate::canonical::{decimal, valid_filename};
        prop_assert_eq!(decimal(&n.to_string()), Some(n));
        if let Some(parsed) = decimal(&raw) {
            prop_assert_eq!(parsed.to_string(),raw.clone());
        }
        for bad in ["/", "\\", "\r", "\n", "\0"] {
            let mut name=raw.clone();
            name.push_str(bad);
            prop_assert!(!valid_filename(&name));
        }
    }


    #[test]
    fn outlook_depth_and_controls_are_bounded(levels in 0usize..24, code in 0u8..32) {
        let mut value = json!("text");
        for _ in 0..levels { value = json!([value]); }
        prop_assert_eq!(crate::outlook_import::check_json(&value, 1).is_ok(), levels < 16);
        let unsafe_value = Value::String(char::from(code).to_string());
        prop_assert!(crate::outlook_import::check_json(&unsafe_value, 1).is_err());
    }

    #[test]
    fn validation_never_panics_on_arbitrary_json(value in arbitrary_json(3)) {
        let _ = validate_content(&value);
        let _ = search_text(&value);
    }

    #[test]
    fn text_nodes_are_bounded(
        text in proptest::collection::vec(any::<char>(), 0..24_000)
    ) {
        let raw: String = text.iter().collect();
        let has_nul = raw.contains('\u{0000}');
        let content = json!({
            "type": "doc",
            "content": [{
                "type": "paragraph",
                "content": [{ "type": "text", "text": raw }]
            }]
        });
        match validate_content(&content) {
            Ok(()) => {
                let derived = search_text(&content).expect("validated document derives text");
                prop_assert!(derived.len() <= 65_536);
            }
            Err(NotesError::DocumentTooLarge) => {}
            Err(error) => {
                prop_assert!(has_nul);
                prop_assert_eq!(error, NotesError::InvalidDocument);
            }
        }
    }

    #[test]
    fn titles_never_panic(raw in any::<String>()) {
        match normalize_title(&raw) {
            Ok(title) => prop_assert!(title.chars().count() <= 200),
            Err(error) => prop_assert_eq!(error, NotesError::InvalidTitle),
        }
    }

    #[test]
    fn categories_are_deduplicated_and_bounded(raw in proptest::collection::vec(any::<String>(), 0..24)) {
        match normalize_categories(&raw) {
            Ok(categories) => {
                prop_assert!(categories.len() <= CATEGORY_MAX);
                let mut lowered: Vec<String> = categories.iter().map(|c| c.to_lowercase()).collect();
                lowered.sort();
                lowered.dedup();
                prop_assert_eq!(lowered.len(), categories.len());
                prop_assert!(categories.iter().all(|c| !c.is_empty() && c.chars().count() <= 64));
            }
            Err(error) => prop_assert!(matches!(
                error,
                NotesError::InvalidCategory
            )),
        }
    }

    #[test]
    fn links_never_panic(raw in any::<String>()) {
        let _ = validate_href(&raw);
    }

    #[test]
    fn nesting_beyond_depth_limit_is_rejected(depth in 2usize..40) {
        let mut leaf = json!({
            "type": "bulletList",
            "content": [{
                "type": "listItem",
                "content": [{
                    "type": "paragraph",
                    "content": [{ "type": "text", "text": "x" }]
                }]
            }]
        });
        let mut node = leaf.clone();
        for _ in 0..depth {
            let mut map = serde_json::Map::new();
            map.insert("type".into(), Value::String("bulletList".into()));
            let mut item = serde_json::Map::new();
            item.insert("type".into(), Value::String("listItem".into()));
            item.insert("content".into(), Value::Array(vec![node.clone()]));
            map.insert("content".into(), Value::Array(vec![Value::Object(item)]));
            node = Value::Object(map);
        }
        leaf = json!({"type": "doc", "content": [node]});
        let result = validate_content(&leaf);
        if depth > CONTENT_DEPTH_MAX {
            prop_assert!(result.is_err());
        }
    }
}

/// Promoted fuzz/edge regressions: kept deterministic so fixes stay pinned.
mod fuzz_regressions {
    use super::*;

    #[test]
    fn protocol_relative_and_control_char_links_rejected() {
        assert_eq!(
            validate_href("//evil.example/path"),
            Err(NotesError::InvalidLink)
        );
        assert_eq!(
            validate_href("https://example.com/a\u{0000}b"),
            Err(NotesError::InvalidLink)
        );
    }

    #[test]
    fn oversized_document_rejected_not_panicked() {
        let big = "x".repeat(20_001);
        let content = json!({
            "type": "doc",
            "content": [{ "type": "paragraph", "content": [{ "type": "text", "text": big }] }]
        });
        assert_eq!(
            validate_content(&content),
            Err(NotesError::DocumentTooLarge)
        );
    }
}

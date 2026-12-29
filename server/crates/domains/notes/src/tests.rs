use super::*;
use crate::canonical::*;
use serde_json::{json, Value};

fn doc(paragraph: &str) -> Value {
    json!({
        "type": "doc",
        "content": [{
            "type": "paragraph",
            "content": [{ "type": "text", "text": paragraph }]
        }]
    })
}

#[test]
fn page_writes_check_derived_search_bytes_after_whitespace_collapse() -> Result<(), NotesError> {
    let mut text = "\u{1f4dd}".repeat(SEARCH_TEXT_BYTES_MAX / 4);
    text.push_str("  \n");
    validate_page_content(&doc(&text))?;
    let over = doc(&format!("{}x", text.trim_end()));
    validate_content(&over)?;
    assert_eq!(
        validate_page_content(&over),
        Err(NotesError::DocumentTooLarge)
    );
    Ok(())
}

#[test]
fn attached_page_checks_derived_search_bytes_before_publication() -> Result<(), NotesError> {
    use crate::sharing::{FileFacts, Upload, UploadTarget};

    let files = [FileFacts {
        filename: "note.txt".into(),
        content_type: "text/plain".into(),
        size_bytes: 1,
        sha256: "a".repeat(64),
    }];
    let upload = |content| {
        let target = UploadTarget::Section {
            title: "Attached".into(),
            content,
        };
        Upload::new(&uuid_text([1; 16]), target, &files)
    };
    let mut text = "\u{1f4dd}".repeat(SEARCH_TEXT_BYTES_MAX / 4);
    upload(doc(&text))?;
    text.push('x');
    let over = doc(&text);
    validate_content(&over)?;
    assert_eq!(upload(over).err(), Some(NotesError::DocumentTooLarge));
    Ok(())
}

#[test]
fn audit_actions_and_operation_catalogues_are_closed_and_unique() {
    let mut actions = AUDIT_ACTIONS.to_vec();
    actions.sort_unstable();
    actions.dedup();
    assert_eq!(actions.len(), AUDIT_ACTIONS.len());
    assert_eq!(AUDIT_ACTIONS.len(), 27);
    let mut kinds = OPERATION_KINDS.to_vec();
    kinds.sort_unstable();
    kinds.dedup();
    assert_eq!(kinds.len(), OPERATION_KINDS.len());
    assert_eq!(OPERATION_KINDS.len(), 27);
    let mut outcomes = RECEIPT_OUTCOMES.to_vec();
    outcomes.sort_unstable();
    outcomes.dedup();
    assert_eq!(outcomes.len(), RECEIPT_OUTCOMES.len());
    assert_eq!(RECEIPT_OUTCOMES.len(), 19);
    assert_eq!(FEATURE_KEY, "feature.notes");
}

#[test]
fn error_codes_slugs_and_statuses_are_stable() {
    let cases = [
        (
            NotesError::PreconditionFailed,
            "BZ344",
            "notes_precondition_failed",
            412,
        ),
        (
            NotesError::BlobUnavailable,
            "BZ345",
            "notes_blob_unavailable",
            503,
        ),
        (NotesError::NotFound, "BZ334", "notes_not_found", 404),
        (
            NotesError::InvalidRequest,
            "BZ335",
            "notes_invalid_request",
            400,
        ),
        (
            NotesError::InvalidTitle,
            "BZ335",
            "notes_invalid_title",
            400,
        ),
        (
            NotesError::InvalidCategory,
            "BZ335",
            "notes_invalid_category",
            400,
        ),
        (
            NotesError::InvalidColor,
            "BZ335",
            "notes_invalid_color",
            400,
        ),
        (
            NotesError::InvalidQuery,
            "BZ335",
            "notes_invalid_query",
            400,
        ),
        (NotesError::InvalidLink, "BZ335", "notes_invalid_link", 400),
        (
            NotesError::InvalidDocument,
            "BZ335",
            "notes_invalid_document",
            400,
        ),
        (NotesError::InvalidMove, "BZ335", "notes_invalid_move", 400),
        (
            NotesError::DocumentTooLarge,
            "BZ336",
            "notes_document_too_large",
            413,
        ),
        (
            NotesError::RevisionConflict,
            "BZ337",
            "notes_revision_conflict",
            409,
        ),
        (
            NotesError::TreeConflict,
            "BZ338",
            "notes_tree_conflict",
            409,
        ),
        (
            NotesError::IdempotencyConflict,
            "BZ339",
            "notes_idempotency_conflict",
            409,
        ),
        (
            NotesError::NotebookNotEmpty,
            "BZ340",
            "notes_notebook_not_empty",
            409,
        ),
        (
            NotesError::SectionNotEmpty,
            "BZ341",
            "notes_section_not_empty",
            409,
        ),
        (
            NotesError::QuickProtected,
            "BZ342",
            "notes_quick_container_protected",
            409,
        ),
        (
            NotesError::SubtreeLimit,
            "BZ343",
            "notes_subtree_limit",
            409,
        ),
    ];
    for (error, code, slug, status) in cases {
        assert_eq!(error.code(), code);
        assert_eq!(error.slug(), slug);
        assert_eq!(error.status(), status);
        let failure = error.failure("detail");
        assert_eq!(failure.sqlstate.as_deref(), Some(code));
        let hint: Value = serde_json::from_str(&failure.hint.unwrap()).unwrap();
        assert_eq!(hint["slug"], slug);
    }
}

#[test]
fn uuid_text_and_digest_are_deterministic() {
    let bytes = [
        0x91, 0x00, 0x01, 0x00, 0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x01,
    ];
    assert_eq!(uuid_text(bytes), "91000100-0000-4000-8000-000000000001");
    let digest = request_digest("page_save", &[("pageId", "a"), ("title", "b")]);
    assert_eq!(digest.len(), 64);
    assert!(digest.chars().all(|c| c.is_ascii_hexdigit()));
    assert_eq!(
        digest,
        request_digest("page_save", &[("pageId", "a"), ("title", "b")])
    );
    assert_ne!(
        digest,
        request_digest("page_save", &[("pageId", "a"), ("title", "c")])
    );
    assert_ne!(
        digest,
        request_digest("page_create", &[("pageId", "a"), ("title", "b")])
    );
    // Length prefixing prevents field-boundary collisions.
    assert_ne!(
        request_digest("x", &[("a", "bc")]),
        request_digest("x", &[("ab", "c")])
    );
}

#[test]
fn canonical_title_and_categories_match_sql_rules() {
    assert_eq!(normalize_title("  Hello  ").unwrap(), "Hello");
    assert_eq!(
        normalize_required_title("  ").unwrap_err(),
        NotesError::InvalidTitle
    );
    assert_eq!(
        normalize_title(&"a".repeat(201)).unwrap_err(),
        NotesError::InvalidTitle
    );
    assert_eq!(
        normalize_categories(&[
            " Work ".into(),
            "work".into(),
            "a  b".into(),
            "".into(),
            "设计".into()
        ])
        .unwrap(),
        vec!["Work", "a b", "设计"]
    );
    assert!(normalize_categories(&vec!["c1".to_string(); 21]).is_err());
    assert_eq!(
        normalize_categories(&["x".repeat(65)]).unwrap_err(),
        NotesError::InvalidCategory
    );
    assert_eq!(
        normalize_title("bad\u{0000}title").unwrap_err(),
        NotesError::InvalidTitle
    );
    assert_eq!(
        normalize_categories(&["bad\u{0000}category".to_string()]).unwrap_err(),
        NotesError::InvalidCategory
    );
    assert_eq!(
        validate_category_filter(Some("bad\u{0000}category")).unwrap_err(),
        NotesError::InvalidCategory
    );
    assert_eq!(
        normalize_search_query("bad\u{0000}query").unwrap_err(),
        NotesError::InvalidQuery
    );
    assert_eq!(
        validate_search_cursor(Some("v1|2026-01-01T00:00:00Z|\u{0000}")).unwrap_err(),
        NotesError::InvalidQuery
    );
    assert!(category_matches(
        &["Work".to_string(), "Design".to_string()],
        " work "
    ));
    assert!(!category_matches(&["Work".to_string()], "missing"));
    assert_eq!(
        validate_color(Some("yellow")).unwrap(),
        Some("yellow".into())
    );
    assert_eq!(validate_color(None).unwrap(), None);
    assert_eq!(
        validate_color(Some("red")).unwrap_err(),
        NotesError::InvalidColor
    );
    assert_eq!(normalize_search_query("  hello ").unwrap(), "hello");
    assert_eq!(
        normalize_search_query("   ").unwrap_err(),
        NotesError::InvalidQuery
    );
    assert_eq!(escape_like_pattern("100%_\\"), "%100\\%\\_\\\\%");
}

#[test]
fn canonical_document_accepts_the_v1_whitelist() {
    let complex = json!({
        "type": "doc",
        "content": [
            {
                "type": "paragraph",
                "content": [
                    { "type": "text", "text": "Hello " },
                    {
                        "type": "text",
                        "text": "World",
                        "marks": [
                            { "type": "bold" },
                            { "type": "link", "attrs": { "href": "https://example.com/a" } }
                        ]
                    }
                ]
            },
            {
                "type": "taskList",
                "content": [{
                    "type": "taskItem",
                    "attrs": { "checked": true },
                    "content": [{
                        "type": "paragraph",
                        "content": [{ "type": "text", "text": "Do it" }]
                    }]
                }]
            },
            {
                "type": "orderedList",
                "attrs": { "start": 2 },
                "content": [{
                    "type": "listItem",
                    "content": [{
                        "type": "paragraph",
                        "content": [{ "type": "text", "text": "Item" }]
                    }]
                }]
            }
        ]
    });
    validate_content(&complex).unwrap();
    assert_eq!(search_text(&complex).unwrap(), "Hello World Do it Item");
    assert_eq!(search_text(&empty_document()).unwrap(), "");
}

#[test]
fn canonical_document_rejects_unknown_or_dangerous_content() {
    let cases = [
        (
            json!({"type": "heading", "content": []}),
            NotesError::InvalidDocument,
        ),
        (
            json!({"type": "doc", "content": [{"type": "paragraph", "content": [], "evil": 1}]}),
            NotesError::InvalidDocument,
        ),
        (
            json!({"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "x", "marks": [{"type": "link", "attrs": {"href": "javascript:alert(1)"}}]}]}]}),
            NotesError::InvalidLink,
        ),
        (
            json!({"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "x", "marks": [{"type": "link", "attrs": {"href": "//evil.example"}}]}]}]}),
            NotesError::InvalidLink,
        ),
        (
            json!({"type": "doc", "content": [{"type": "orderedList", "attrs": {"start": 0}, "content": []}]}),
            NotesError::InvalidDocument,
        ),
        (
            json!({"type": "doc", "content": [{"type": "taskList", "content": [{"type": "taskItem", "attrs": {"checked": "yes"}, "content": [{"type": "paragraph", "content": []}]}]}]}),
            NotesError::InvalidDocument,
        ),
        (
            json!({"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "x".repeat(20_001)}]}]}),
            NotesError::DocumentTooLarge,
        ),
        (
            json!({"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "x", "marks": [{"type": "underline"}]}]}]}),
            NotesError::InvalidDocument,
        ),
        (
            json!({"type": "doc", "content": [{"type": "bulletList", "content": [{"type": "taskItem", "content": [{"type": "paragraph", "content": []}]}]}]}),
            NotesError::InvalidDocument,
        ),
        (
            json!({"type": "doc", "content": [{"type": "paragraph", "content": [{"type": "text", "text": "bad\u{0000}text"}]}]}),
            NotesError::InvalidDocument,
        ),
    ];
    for (content, expected) in cases {
        assert_eq!(validate_content(&content).unwrap_err(), expected);
    }
}

#[test]
fn link_validation_enforces_scheme_and_length_rules() {
    let prefix = "https://example.com/";
    let exact = format!("{prefix}{}", "a".repeat(LINK_MAX - prefix.len()));
    assert!(validate_href(&exact).is_ok());
    assert!(validate_href("https://example.com/path?q=1").is_ok());
    assert!(validate_href("https://example.com?q=1#part").is_ok());
    assert!(validate_href("http://example.com").is_ok());
    assert!(validate_href("mailto:user@example.com").is_ok());
    for bad in [
        "",
        "javascript:alert(1)",
        "data:text/html,hi",
        "vbscript:msgbox(1)",
        "file:///etc/passwd",
        "//example.com",
        "https://",
        "https://?q=1",
        "http://#part",
        "https://exa mple.com",
        " https://example.com",
        "mailto:user@example.com ",
        "https://example.com/a\u{00a0}b",
        &format!("{exact} "),
        "https://example.com/\u{0007}",
        &format!("https://example.com/{}", "a".repeat(2_048)),
    ] {
        assert_eq!(validate_href(bad).unwrap_err(), NotesError::InvalidLink);
    }
}

#[test]
fn sql_contract_catalog_is_unique_and_typed() {
    let mut ids: Vec<&str> = SQL_CONTRACTS.iter().map(|c| c.id).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), SQL_CONTRACTS.len());
    for contract in SQL_CONTRACTS {
        assert_eq!(contract.domain, "notes");
        assert!(contract.sql.starts_with("SELECT "));
        assert_eq!(contract.columns.len(), 1);
        assert!(contract.columns[0].name.is_none());
        assert!(contract.params.len() <= 13);
    }
    assert_eq!(SQL_CONTRACTS.len(), 44);
}

#[test]
fn empty_document_shape_is_stable() {
    assert_eq!(empty_document(), json!({"type":"doc","content":[]}));
    assert_eq!(search_text(&doc("hello")).unwrap(), "hello");
    assert_eq!(normalize_title("e\u{0301}").unwrap(), "\u{00e9}");
}

#[test]
fn canonical_edge_cases_cover_remaining_validation_branches() {
    // normalize_required_title happy path
    assert_eq!(normalize_required_title("  Title  ").unwrap(), "Title");
    // category_matches with blank/whitespace filter matches all
    assert!(category_matches(&["Work".to_string()], "   "));
    assert!(category_matches(&[], ""));
    // validate_category_filter None, valid normalized, and > CATEGORY_LEN_MAX
    assert_eq!(validate_category_filter(None).unwrap(), None);
    assert_eq!(validate_category_filter(Some("   \t\n ")).unwrap(), None);
    assert_eq!(
        validate_category_filter(Some("  Work   Items ")).unwrap(),
        Some("Work Items".into())
    );
    assert_eq!(normalize_optional_search_query("   ").unwrap(), "");
    assert_eq!(
        normalize_optional_search_query("bad\u{0000}").unwrap_err(),
        NotesError::InvalidQuery
    );
    assert_eq!(
        normalize_optional_search_query(&"a".repeat(SEARCH_QUERY_MAX + 1)).unwrap_err(),
        NotesError::InvalidQuery
    );
    assert_eq!(
        validate_mail_source(1, 2, "2024-06-15T09:00:00Z").unwrap(),
        "2024-06-15T09:00:00Z"
    );
    assert_eq!(
        validate_mail_source(0, 2, "2024-06-15T09:00:00Z").unwrap_err(),
        NotesError::InvalidRequest
    );
    assert_eq!(
        validate_mail_source(1, 0, "2024-06-15T09:00:00Z").unwrap_err(),
        NotesError::InvalidRequest
    );
    assert_eq!(
        validate_mail_source(1, 2, "not-a-date").unwrap_err(),
        NotesError::InvalidRequest
    );
    assert_eq!(
        validate_category_filter(Some(&"a".repeat(CATEGORY_LEN_MAX + 1))).unwrap_err(),
        NotesError::InvalidCategory
    );
    // validate_search_cursor None and valid
    assert_eq!(validate_search_cursor(None).unwrap(), None);
    assert_eq!(
        validate_search_cursor(Some(
            "v1|2026-01-01T00:00:00Z|00000000-0000-4000-8000-000000000001"
        ))
        .unwrap()
        .as_deref(),
        Some("v1|2026-01-01T00:00:00Z|00000000-0000-4000-8000-000000000001")
    );
    // validate_href: http/https missing "//" and empty mailto:
    assert_eq!(
        validate_href("https:example.com").unwrap_err(),
        NotesError::InvalidLink
    );
    assert_eq!(
        validate_href("http:example.com").unwrap_err(),
        NotesError::InvalidLink
    );
    assert_eq!(
        validate_href("mailto:").unwrap_err(),
        NotesError::InvalidLink
    );

    // Mark validation edge cases
    let mark_cases = [
        (
            json!({"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"x","marks":[{"type":"bold","extra":true}]}]}]}),
            NotesError::InvalidDocument,
        ),
        (
            json!({"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"x","marks":[{"type":"italic","attrs":{}}]}]}]}),
            NotesError::InvalidDocument,
        ),
        (
            json!({"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"x","marks":[{"type":"link","attrs":{"href":"https://example.com","title":"x"}}]}]}]}),
            NotesError::InvalidLink,
        ),
        (
            json!({"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"x","marks":[{"type":"link","attrs":{"notHref":"https://example.com"}}]}]}]}),
            NotesError::InvalidLink,
        ),
    ];
    for (content, expected) in mark_cases {
        assert_eq!(validate_content(&content).unwrap_err(), expected);
    }

    // Node parent/child and forbidden-field rules
    let node_cases = [
        // doc nested inside listItem (parent.is_some())
        json!({"type":"doc","content":[{"type":"bulletList","content":[{"type":"listItem","content":[{"type":"paragraph","content":[]},{"type":"doc","content":[]}]}]}]}),
        // non-doc at root
        json!({"type":"paragraph","content":[]}),
        // listItem inside listItem
        json!({"type":"doc","content":[{"type":"bulletList","content":[{"type":"listItem","content":[{"type":"paragraph","content":[]},{"type":"listItem","content":[{"type":"paragraph","content":[]}]}]}]}]}),
        // taskItem inside listItem
        json!({"type":"doc","content":[{"type":"bulletList","content":[{"type":"listItem","content":[{"type":"paragraph","content":[]},{"type":"taskItem","content":[{"type":"paragraph","content":[]}]}]}]}]}),
        // attrs on paragraph
        json!({"type":"doc","content":[{"type":"paragraph","attrs":{},"content":[]}]}),
        // marks on paragraph
        json!({"type":"doc","content":[{"type":"paragraph","marks":[],"content":[]}]}),
        // text field on paragraph
        json!({"type":"doc","content":[{"type":"paragraph","text":"bad","content":[]}]}),
        // content field on text
        json!({"type":"doc","content":[{"type":"paragraph","content":[{"type":"text","text":"x","content":[]}]}]}),
        // orderedList unknown attr
        json!({"type":"doc","content":[{"type":"orderedList","attrs":{"bad":1},"content":[]}]}),
        // taskItem unknown attr
        json!({"type":"doc","content":[{"type":"taskList","content":[{"type":"taskItem","attrs":{"bad":true},"content":[{"type":"paragraph","content":[]}]}]}]}),
        // doc direct child that is text (disallowed by doc child check)
        json!({"type":"doc","content":[{"type":"text","text":"oops"}]}),
        // doc missing content field
        json!({"type":"doc"}),
    ];
    for content in node_cases {
        assert_eq!(
            validate_content(&content).unwrap_err(),
            NotesError::InvalidDocument,
            "{content}"
        );
    }

    // Valid empty attrs objects for orderedList and taskItem
    validate_content(&json!({
        "type": "doc",
        "content": [
            {"type": "orderedList", "attrs": {}, "content": []},
            {"type": "taskList", "content": [
                {"type": "taskItem", "attrs": {}, "content": [{"type": "paragraph", "content": []}]}
            ]}
        ]
    }))
    .unwrap();

    // Node count > CONTENT_NODES_MAX (2000) while remaining under byte limit
    let many_texts: Vec<Value> = (0..CONTENT_NODES_MAX)
        .map(|_| json!({"type":"text","text":"a"}))
        .collect();
    let too_many_nodes = json!({
        "type": "doc",
        "content": [{"type": "paragraph", "content": many_texts}]
    });
    assert_eq!(
        validate_content(&too_many_nodes).unwrap_err(),
        NotesError::DocumentTooLarge
    );

    // Byte length > CONTENT_BYTES_MAX (262_144)
    let big_chunks: Vec<Value> = (0..15)
        .map(|_| json!({"type":"text","text":"a".repeat(TEXT_NODE_MAX)}))
        .collect();
    let too_many_bytes = json!({
        "type": "doc",
        "content": [{"type": "paragraph", "content": big_chunks}]
    });
    assert_eq!(
        validate_content(&too_many_bytes).unwrap_err(),
        NotesError::DocumentTooLarge
    );

    // search_text > SEARCH_TEXT_BYTES_MAX (65_536)
    let long_search = json!({
        "type": "doc",
        "content": [{
            "type": "paragraph",
            "content": [{"type": "text", "text": "a".repeat(SEARCH_TEXT_BYTES_MAX + 1)}]
        }]
    });
    assert_eq!(
        search_text(&long_search).unwrap_err(),
        NotesError::DocumentTooLarge
    );
}

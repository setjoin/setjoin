use super::*;
use serde_json::json;
use Decision::*;
use Origin::{PrivateOriginal, SharedCopy};

fn access() -> Access<'static> {
    Access {
        scope: Scope {
            tenant_id: 7,
            owner_id: 11,
        },
        actor_id: 11,
        owned_target: Some(Target::QuickNotes),
        private_originals: &[("A", "1"), ("B", "1"), ("A", "2")],
        shared_copies: &[],
    }
}

fn record(account: &str, item: &str) -> Value {
    json!({
        "sourceAccountKey": account, "sourceItemId": item,
        "title": " Same name ", "categories": [" Work ", "work", "To  do"],
        "color": "pink",
        "content": {"type":"doc","content":[{"type":"paragraph","content":[
            {"type":"text","text":"synthetic body"}
        ]}]},
        "sourceCreatedAt": "2024-02-29T10:00:00+08:00",
        "sourceModifiedAt": "2024-03-01T00:00:00Z"
    })
}

fn package(items: &[Value]) -> Vec<u8> {
    json!({"targetMode":"quick_notes", "items":items})
        .to_string()
        .into_bytes()
}

#[test]
fn same_title_distinct_sources_and_interrupted_retry() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let raw = package(&[
        record(" A ", "1"),
        record("B", "1"),
        record("A", "2"),
        record("A", "1 "),
    ]);
    let mut batch = ledger.stage(&access, PrivateOriginal, &raw)?;
    let planned = batch.plan(&access)?;
    let [Pending(first), Pending(second), Pending(third), WaitingFor(1)] = planned.as_slice()
    else {
        return Err(Error::NotPending);
    };
    assert_eq!(first.source.account, "A");
    assert_eq!(second.source.account, "B");
    assert_eq!(third.source.item, "2");
    assert_eq!(first.page.title, "Same name");
    assert_eq!(first.page.content, record("A", "1")["content"]);
    assert_eq!(first.page.categories, ["Work", "To do"]);
    assert_eq!(first.page.color.as_deref(), Some("pink"));
    assert_eq!(
        first.created_at.as_deref(),
        Some("2024-02-29T10:00:00+08:00")
    );
    assert_eq!(first.modified_at.as_deref(), Some("2024-03-01T00:00:00Z"));
    assert_eq!(batch.plan(&access)?, planned);
    assert_eq!(batch.record_committed(&access, 4), Err(Error::NotPending));
    batch.record_committed(&access, 1)?;
    assert_eq!(batch.record_committed(&access, 1), Err(Error::NotPending));
    assert!(matches!(
        batch.plan(&access)?.as_slice(),
        [Imported, Pending(_), Pending(_), Duplicate]
    ));

    let mut retry = ledger.stage(&access, PrivateOriginal, &raw)?;
    assert!(matches!(
        retry.plan(&access)?.as_slice(),
        [Duplicate, Pending(_), Pending(_), Duplicate]
    ));
    retry.record_committed(&access, 3)?;
    retry.record_committed(&access, 2)?;
    let replay = ledger.stage(&access, PrivateOriginal, &raw)?;
    assert_eq!(
        replay.plan(&access)?,
        [Duplicate, Duplicate, Duplicate, Duplicate]
    );
    Ok(())
}

#[test]
fn terminal_cr_survives_correction_and_matches_only_a_real_break() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let line = |text: &str| {
        let mut row = record("A", "1");
        row["content"]["content"][0]["content"][0]["text"] = json!(text);
        row
    };
    let raw = package(&[line("End\r"), line("End\n"), line("End"), json!({})]);
    let mut batch = ledger.stage(&access, PrivateOriginal, &raw)?;
    batch.correct(&access, 4, line("End\r").to_string().as_bytes())?;
    let plan = batch.plan(&access)?;
    let [Pending(first), WaitingFor(1), WaitingFor(1), WaitingFor(1)] = plan.as_slice() else {
        return Err(Error::NotPending);
    };
    assert_eq!(
        first.page.content["content"],
        json!([
            {"type":"paragraph","content":[{"type":"text","text":"End"}]},
            {"type":"paragraph","content":[]}
        ])
    );
    batch.record_committed(&access, 1)?;
    assert_eq!(
        batch.plan(&access)?,
        [
            Imported,
            Duplicate,
            Conflict(Diff {
                title: false,
                content: true,
                categories: false,
                color: false,
                modified: Some(Ordering::Equal),
            }),
            Duplicate,
        ]
    );
    Ok(())
}

#[test]
fn normalized_replay_and_field_diffs_never_overwrite_the_receipt() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let original = record("A", "1");
    let mut drift = original.clone();
    drift["title"] = json!("Same name");
    drift["categories"] = json!(["Work", "To do"]);
    drift["sourceCreatedAt"] = Value::Null;
    drift["sourceModifiedAt"] = json!("2025-01-01T00:00:00Z");
    let mut older = original.clone();
    older["sourceModifiedAt"] = json!("2024-03-01T01:00:00+02:00");
    older["content"] = canonical::empty_document();
    let mut newer = drift.clone();
    newer["color"] = json!("yellow");
    newer["categories"] = json!(["Revised"]);
    let mut untimed = original.clone();
    untimed["sourceModifiedAt"] = Value::Null;
    untimed["title"] = json!("Renamed");
    let raw = package(&[original, drift, older, newer, untimed]);
    let mut batch = ledger.stage(&access, PrivateOriginal, &raw)?;
    batch.record_committed(&access, 1)?;
    let expected = [
        Imported,
        Duplicate,
        Conflict(Diff {
            title: false,
            content: true,
            color: false,
            categories: false,
            modified: Some(Ordering::Less),
        }),
        Conflict(Diff {
            title: false,
            content: false,
            color: true,
            categories: true,
            modified: Some(Ordering::Greater),
        }),
        Conflict(Diff {
            title: true,
            content: false,
            color: false,
            categories: false,
            modified: None,
        }),
    ];
    assert_eq!(batch.plan(&access)?, expected);
    assert_eq!(batch.record_committed(&access, 3), Err(Error::NotPending));
    assert_eq!(batch.correct(&access, 3, b"{}"), Err(Error::NotCorrectable));
    assert_eq!(batch.plan(&access)?, expected);
    Ok(())
}

#[test]
fn tabbed_list_rows_keep_direct_text_on_stage_correction_and_replay() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    // Canonical v1 permits direct runs beside a paragraph. The nested text
    // values are at import depth 15, with no room for a paragraph wrapper.
    let rows = |separator: &str| {
        let task = json!({"type":"taskItem","attrs":{"checked":true},"content":[
            {"type":"text","text":format!("茶{separator}")},
            {"type":"text","text":"2"},
            {"type":"paragraph","content":[]},
            {"type":"text","text":"Total"}
        ]});
        let mut note = record("A", "1");
        note["content"]["content"] = json!([{"type":"orderedList","attrs":{"start":3},"content":[
            {"type":"listItem","content":[
                {"type":"paragraph","content":[{"type":"text","text":"Order"}]},
                {"type":"paragraph","content":[
                    {"type":"text","text":"品名    ","marks":[{"type":"bold"}]},
                    {"type":"text","text":"数量","marks":[{"type":"italic"}]}
                ]},
                {"type":"taskList","content":[task,task]}
            ]}
        ]}]);
        note
    };
    let source = rows("\t");
    let expanded = rows("    ");
    let mut table = record("A", "1");
    table["content"]["content"] = json!([{"type":"table","content":[
        {"type":"tableRow","content":[{"type":"tableCell","content":[
            {"type":"paragraph","content":[{"type":"text","text":"茶\t2\r\n茶\t2"}]}
        ]}]}
    ]}]);
    let raw = package(&[source.clone(), table]);
    let mut batch = ledger.stage(&access, PrivateOriginal, &raw)?;
    let planned = batch.plan(&access)?;
    let [Pending(note), Correct(Failure::InvalidRecord)] = planned.as_slice() else {
        return Err(Error::NotPending);
    };
    assert_eq!(note.page.content, expanded["content"]);
    assert_eq!(
        canonical::search_text(&note.page.content).as_deref(),
        Ok("Order 品名 数量 茶 2 Total 茶 2 Total")
    );
    batch.record_committed(&access, 1)?;
    batch.correct(&access, 2, source.to_string().as_bytes())?;
    assert_eq!(batch.plan(&access)?, [Imported, Duplicate]);

    let retry = ledger.stage(&access, PrivateOriginal, &package(&[expanded]))?;
    assert_eq!(retry.plan(&access)?, [Duplicate]);
    Ok(())
}

#[test]
fn tabbed_rows_match_historical_pages_and_keep_search_boundaries() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let mut historical = record("A", "1");
    // Frozen pre-upgrade output. A fresh batch must match this committed
    // page even though its input contains direct, tab-separated text.
    let wrapped = json!({"type":"paragraph","content":[
        {"type":"text","text":"Tea    ","marks":[{"type":"bold"}]},
        {"type":"text","text":"2","marks":[{"type":"italic"}]}
    ]});
    let total = json!({"type":"paragraph","content":[{"type":"text","text":"Total"}]});
    let blank = json!({"type":"paragraph","content":[]});
    historical["content"]["content"] = json!([{"type":"bulletList","content":[
        {"type":"listItem","content":[wrapped,total]},
        {"type":"listItem","content":[blank,wrapped]}
    ]}]);
    let prior = package(std::slice::from_ref(&historical));
    let mut imported = ledger.stage(&access, PrivateOriginal, &prior)?;
    imported.record_committed(&access, 1)?;

    let source = |account, id| {
        let mut note = record(account, id);
        let name = json!({"type":"text","text":"Tea\t","marks":[{"type":"bold"}]});
        let quantity = json!({"type":"text","text":"2","marks":[{"type":"italic"}]});
        note["content"]["content"] = json!([{"type":"bulletList","content":[
            {"type":"listItem","content":[name,quantity,total]},
            {"type":"listItem","content":[blank,name,quantity]}
        ]}]);
        note
    };
    let raw = package(&[source("A", "1"), source("A", "2"), json!({})]);
    let mut batch = ledger.stage(&access, PrivateOriginal, &raw)?;
    batch.correct(&access, 3, source("B", "1").to_string().as_bytes())?;
    let planned = batch.plan(&access)?;
    let [Duplicate, Pending(staged), Pending(corrected)] = planned.as_slice() else {
        return Err(Error::NotPending);
    };
    for note in [staged, corrected] {
        assert_eq!(note.page.content, historical["content"]);
        assert_eq!(
            canonical::search_text(&note.page.content).as_deref(),
            Ok("Tea 2 Total Tea 2")
        );
    }
    Ok(())
}

#[test]
fn nested_breaks_keep_blank_lines_and_never_join_across_a_list() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let nested = |children: Value| {
        let task = json!({"type":"taskItem","content":children});
        let mut note = record("A", "1");
        note["content"]["content"] = json!([{"type":"bulletList","content":[
            {"type":"listItem","content":[
                {"type":"paragraph","content":[]},
                {"type":"taskList","content":[task]}
            ]}
        ]}]);
        note
    };
    let blank = json!({"type":"paragraph","content":[]});
    let breaks = nested(json!([blank, {"type":"text","text":"\r\n"}]));
    let terminal_cr = nested(json!([blank, {"type":"text","text":"\r"}]));
    // A list with no items contributes no break to the search projection.
    let ambiguous = nested(json!([
        blank, {"type":"text","text":"Tea\t2"},
        {"type":"bulletList","content":[]}, {"type":"text","text":"Total"}
    ]));
    let raw = package(&[breaks, ambiguous, terminal_cr]);
    let mut batch = ledger.stage(&access, PrivateOriginal, &raw)?;
    let planned = batch.plan(&access)?;
    let [Pending(note), Correct(Failure::InvalidRecord), WaitingFor(1)] = planned.as_slice() else {
        return Err(Error::NotPending);
    };
    let expected = nested(json!([blank, blank, blank]));
    assert_eq!(note.page.content, expected["content"]);
    batch.record_committed(&access, 1)?;
    assert_eq!(
        batch.plan(&access)?,
        [Imported, Correct(Failure::InvalidRecord), Duplicate]
    );
    Ok(())
}

#[test]
fn repair_is_ordinal_local_atomic_and_reenters_deduplication() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let good = record("A", "1");
    let mut bad = record("A", "2");
    bad["sourceCreatedAt"] = json!("2025-02-29T00:00:00Z");
    let mut bad_offset = record("A", "2");
    bad_offset["sourceModifiedAt"] = json!("2024-01-01T12:00:00+16:00");
    let raw = package(&[
        good.clone(),
        record(" ", "2"),
        bad,
        json!({"mailRefs":["secret"]}),
    ]);
    let mut batch = ledger.stage(&access, PrivateOriginal, &raw)?;
    batch.record_committed(&access, 1)?;
    let replacement = good.to_string();
    assert_eq!(batch.correct(&access, 0, b"{}"), Err(Error::InvalidOrdinal));
    assert_eq!(batch.correct(&access, 5, b"{}"), Err(Error::InvalidOrdinal));
    assert_eq!(
        batch.correct(&access, 1, replacement.as_bytes()),
        Err(Error::NotCorrectable)
    );
    assert_eq!(
        batch.correct(&access, 2, b"{}"),
        Err(Error::BadReplacement(Failure::MissingIdentity))
    );
    assert_eq!(
        batch.correct(&access, 3, bad_offset.to_string().as_bytes()),
        Err(Error::BadReplacement(Failure::InvalidTimestamp))
    );
    assert_eq!(
        batch.correct(&access, 2, record("Z", "1").to_string().as_bytes()),
        Err(Error::Denied)
    );
    assert_eq!(
        batch.plan(&access)?,
        [
            Imported,
            Correct(Failure::MissingIdentity),
            Correct(Failure::InvalidTimestamp),
            Correct(Failure::MailReference),
        ]
    );
    batch.correct(&access, 2, replacement.as_bytes())?;
    batch.correct(&access, 3, record("A", "2").to_string().as_bytes())?;
    assert!(matches!(
        batch.plan(&access)?.as_slice(),
        [
            Imported,
            Duplicate,
            Pending(_),
            Correct(Failure::MailReference)
        ]
    ));
    Ok(())
}

#[test]
fn grants_are_live_and_cannot_cross_owner_tenant_origin_or_target() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let raw = package(&[record("A", "1")]);
    let mut batch = ledger.stage(&access, PrivateOriginal, &raw)?;
    let mut other = Access {
        private_originals: &[],
        shared_copies: access.private_originals,
        ..access
    };
    assert_eq!(batch.plan(&other)?, [Denied]);
    assert_eq!(batch.record_committed(&other, 1), Err(Error::NotPending));
    other.scope.tenant_id = 8;
    assert_eq!(batch.plan(&other), Err(Error::Denied));
    other.scope = access.scope;
    other.actor_id = 12;
    assert_eq!(batch.plan(&other), Err(Error::Denied));
    other.scope.owner_id = 12;
    assert_eq!(batch.plan(&other), Err(Error::Denied));
    other.scope = access.scope;
    other.actor_id = access.actor_id;
    other.owned_target = None;
    assert_eq!(batch.plan(&other), Err(Error::Denied));
    other.owned_target = access.owned_target;
    batch.record_committed(&access, 1)?;
    assert_eq!(batch.plan(&other)?, [Denied]);
    let mut shared = ledger.stage(
        &other,
        SharedCopy,
        &package(&[record("A", "1"), record("A", "2"), json!({})]),
    )?;
    assert_eq!(
        shared.correct(&other, 3, record("A", "1").to_string().as_bytes()),
        Err(Error::Denied)
    );
    assert!(matches!(
        shared.plan(&other)?.as_slice(),
        [Denied, Pending(_), Correct(Failure::MissingIdentity)]
    ));
    assert_eq!(
        shared.plan(&access)?,
        [Denied, Denied, Correct(Failure::MissingIdentity)]
    );
    Ok(())
}

#[test]
fn section_binding_requires_both_verified_ids() -> Result<(), Error> {
    let mut access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let raw = json!({
        "targetMode":"section", "targetNotebookId":uuid_text([1;16]),
        "targetSectionId":uuid_text([2;16]), "items":[record("A","1")]
    })
    .to_string();
    for (notebook, section) in [(1, 3), (3, 2)] {
        access.owned_target = Some(Target::Section {
            notebook: [notebook; 16],
            section: [section; 16],
        });
        assert!(matches!(
            ledger.stage(&access, PrivateOriginal, raw.as_bytes()),
            Err(Error::Denied)
        ));
    }
    access.owned_target = Some(Target::Section {
        notebook: [1; 16],
        section: [2; 16],
    });
    let batch = ledger.stage(&access, PrivateOriginal, raw.as_bytes())?;
    assert!(matches!(batch.plan(&access)?.as_slice(), [Pending(_)]));
    access.owned_target = Some(Target::QuickNotes);
    assert_eq!(batch.plan(&access), Err(Error::Denied));
    Ok(())
}

#[test]
fn malformed_envelopes_fail_closed_and_bad_records_stay_isolated() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    for raw in [
        package(&[]),
        package(&vec![Value::Null; 501]),
        package(&[json!("x".repeat(MAX_RECORD_BYTES))]),
        vec![b' '; IMPORT_BODY_LIMIT + 1],
        br#"{"targetMode":"quick_notes","items":[{"title":"x","title":"y"}]}"#.to_vec(),
        br#"{"targetMode":"quick_notes","items":[{"color":1e999}]}"#.to_vec(),
        br#"{"targetMode":"quick_notes","items":[{"title":"\u0000"}]}"#.to_vec(),
    ] {
        assert!(matches!(
            ledger.stage(&access, PrivateOriginal, &raw),
            Err(Error::InvalidPackage)
        ));
    }

    let mut items = vec![record("A", "1")];
    for (field, value) in [
        ("sourceItemId", json!("é".repeat(257))),
        ("title", json!("x".repeat(201))),
        ("content", json!({"type":"doc","content":[],"mailRefs":[]})),
        ("color", json!("orange")),
        ("categories", json!(vec!["a"; 21])),
        ("categories", json!(["<img>"])),
        ("attachments", json!([])),
        ("ownerId", json!(11)),
    ] {
        let mut invalid = record("A", "1");
        invalid[field] = value;
        items.push(invalid);
    }
    let batch = ledger.stage(&access, PrivateOriginal, &package(&items))?;
    let decisions = batch.plan(&access)?;
    assert_eq!(decisions.len(), items.len());
    assert!(matches!(decisions.first(), Some(Pending(_))));
    assert!(decisions
        .iter()
        .skip(1)
        .all(|d| *d == Correct(Failure::InvalidRecord)));
    Ok(())
}

#[test]
fn correction_counts_the_staged_envelope_and_separators() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let replacement = |text: &str| {
        let mut row = record("A", "1");
        row["content"]["content"][0]["content"][0]["text"] = json!(text);
        row
    };
    let mut items = vec![json!("x".repeat(MAX_RECORD_BYTES - 2)); 7];
    items.push(json!(""));
    items.push(replacement("    "));
    let padding = IMPORT_BODY_LIMIT - package(&items).len();
    items[7] = json!("x".repeat(padding));
    assert_eq!(package(&items).len(), IMPORT_BODY_LIMIT);

    items[8] = json!({});
    let mut batch = ledger.stage(&access, PrivateOriginal, &package(&items))?;
    assert_eq!(
        batch.correct(&access, 9, replacement("\t!").to_string().as_bytes()),
        Err(Error::InvalidPackage)
    );
    assert_eq!(
        batch.plan(&access)?.last(),
        Some(&Correct(Failure::MissingIdentity))
    );
    batch.correct(&access, 9, replacement("\t").to_string().as_bytes())?;
    assert_eq!(batch.bytes, IMPORT_BODY_LIMIT);
    assert!(matches!(batch.plan(&access)?.last(), Some(Pending(_))));
    Ok(())
}

#[test]
fn rejected_correction_does_not_consume_the_remaining_budget() -> Result<(), Error> {
    let access = access();
    let mut ledger = Ledger::new(access.scope)?;
    let mut items = vec![json!("x".repeat(MAX_RECORD_BYTES - 100)); 8];
    items.push(json!({}));
    let mut batch = ledger.stage(&access, PrivateOriginal, &package(&items))?;
    let mut large = record("A", "1");
    large["content"]["content"][0]["content"][0]["text"] = json!("x".repeat(1000));
    assert_eq!(
        batch.correct(&access, 9, large.to_string().as_bytes()),
        Err(Error::InvalidPackage)
    );
    batch.correct(&access, 9, record("A", "1").to_string().as_bytes())?;
    assert!(matches!(batch.plan(&access)?.last(), Some(Pending(_))));
    Ok(())
}

#[test]
fn capacity_never_evicts_a_completed_source() -> Result<(), Error> {
    let ids: Vec<_> = (1..=MAX_ITEMS).map(|n| n.to_string()).collect();
    let grants: Vec<_> = ids.iter().map(|id| ("A", id.as_str())).collect();
    let items: Vec<_> = ids.iter().map(|id| record("A", id)).collect();
    let access = Access {
        private_originals: &grants,
        ..access()
    };
    let mut ledger = Ledger::new(access.scope)?;
    let mut batch = ledger.stage(&access, PrivateOriginal, &package(&items))?;
    for ordinal in 1..=MAX_ITEMS {
        batch.record_committed(&access, ordinal)?;
    }
    let access = Access {
        private_originals: &[("A", "1"), ("A", "extra")],
        ..access
    };
    let raw = package(&[record("A", "extra"), record("A", "1")]);
    let mut batch = ledger.stage(&access, PrivateOriginal, &raw)?;
    assert_eq!(batch.plan(&access)?, [LedgerFull, Duplicate]);
    assert_eq!(batch.record_committed(&access, 1), Err(Error::NotPending));
    Ok(())
}

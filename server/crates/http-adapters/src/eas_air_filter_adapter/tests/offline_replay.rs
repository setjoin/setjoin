//! #1560, HTTP adapters DOX, ActiveSync folder and item synchronization.
//! Journal the exact requests. A client cannot read the host's SyncState to
//! discover which pages committed while the replies were in flight.

use super::*;

// Recover the key from the delivered WBXML and check the entire collection,
// independently of the adapter's response builder.
fn page_key(bytes: &[u8], id: &str, expected: &[Node<'_>]) -> TestResult<SyncKey> {
    let doc = wbxml::decode(bytes).map_err(diagnostic)?;
    assert_eq!((doc.root.page, doc.root.tag), (0, SYNC));
    let [Node::Element(collections)] = doc.root.children.as_slice() else {
        return Err("expected Collections".into());
    };
    assert_eq!((collections.page, collections.tag), (0, COLLECTIONS));
    let [Node::Element(collection)] = collections.children.as_slice() else {
        return Err("expected one Collection".into());
    };
    assert_eq!((collection.page, collection.tag), (0, COLLECTION));
    let [Node::Element(key), name, status, rest @ ..] = collection.children.as_slice() else {
        return Err("missing Sync fields".into());
    };
    assert_eq!((key.page, key.tag), (0, SYNC_KEY));
    let [Node::Text(decimal)] = key.children.as_slice() else {
        return Err("missing SyncKey".into());
    };
    assert_eq!(name, &value(COLLECTION_ID, id));
    assert_eq!(status, &value(STATUS, "1"));
    assert_eq!(rest, expected);
    let key = SyncKey(decimal.parse().map_err(diagnostic)?);
    assert_eq!(*decimal, key.0.to_string());
    Ok(key)
}

async fn baseline(ctx: &SyncContext, id: &str) -> TestResult<SyncKey> {
    let bytes = run(ctx, id, batch(id, SyncKey(0), vec![])?, 200).await?;
    page_key(&bytes, id, &[])
}

fn upload(key: SyncKey) -> TestResult<Vec<u8>> {
    let contact = add(vec![property(1, 0x1f, "Ada")]);
    batch("people", key, vec![node(0, COMMANDS, vec![contact])])
}

fn mail_options() -> Vec<Node<'static>> {
    // One day, server wins. The older message falls outside the date filter.
    vec![
        value(WINDOW_SIZE, "1"),
        node(0, OPTIONS, vec![value(0x18, "1"), value(0x1b, "1")]),
    ]
}

#[tokio::test]
async fn restarted_client_recovers_two_lost_replies_and_the_deferred_winner() -> TestResult {
    let (store, ctx) = fixture()?;
    let base = 1_u64 << 32;
    hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
    let (journal, lost_add, lost_page) = {
        let people = baseline(&ctx, "people").await?;
        let archive = baseline(&ctx, "archive").await?;
        assert_eq!(people, SyncKey(base + 2));
        assert_eq!(archive, SyncKey(base + 3));
        let add = upload(people)?;
        let mut fields = mail_options();
        fields.push(node(0, COMMANDS, vec![mark_read("shared")]));
        let mail = batch("archive", archive, fields)?;
        let saved = serde_json::to_vec(&[&add, &mail]).map_err(diagnostic)?;
        let first = run(&ctx, "people", add, 200).await?;
        let second = run(&ctx, "archive", mail, 200).await?;
        (saved, first, second)
    };

    // Only the serialized journal survives on the client. Recover the later
    // page first. Its device-wide key must not supersede the earlier Add.
    let loads = store.loads.load(Ordering::SeqCst);
    let [add, mail]: [Vec<u8>; 2] = serde_json::from_slice(&journal).map_err(diagnostic)?;
    let page = run(&ctx, "archive", mail.clone(), 200).await?;
    let added = run(&ctx, "people", add, 200).await?;
    assert_eq!(page, lost_page);
    assert_eq!(added, lost_add);
    assert_eq!(store.loads.load(Ordering::SeqCst), loads);
    assert_eq!(store.writes.load(Ordering::SeqCst), 1);
    assert_eq!(checkpoint(&ctx)?.high_water(), SyncKey(base + 5));

    let conflict = node(
        0,
        CHANGE,
        vec![value(SERVER_ID, "shared"), value(STATUS, "7")],
    );
    let gone = node(0, SOFT_DELETE, vec![value(SERVER_ID, "gone")]);
    let expected = [
        node(0, RESPONSES, vec![conflict]),
        node(0, MORE_AVAILABLE, vec![]),
        node(0, COMMANDS, vec![gone]),
    ];
    let archive = page_key(&page, "archive", &expected)?;
    assert_eq!(archive, SyncKey(base + 5));
    let correlation = node(
        0,
        ADD,
        vec![
            value(CLIENT_ID, "client"),
            value(SERVER_ID, "assigned"),
            value(STATUS, "1"),
        ],
    );
    let ack = [node(0, RESPONSES, vec![correlation])];
    let people = page_key(&added, "people", &ack)?;
    assert_eq!(people, SyncKey(base + 4));

    // A failed continuation must preserve the first page and its receipt.
    let next = batch("archive", archive, mail_options())?;
    store.fail.store(true, Ordering::SeqCst);
    run(&ctx, "archive", next.clone(), 503).await?;
    store.fail.store(false, Ordering::SeqCst);
    assert_eq!(run(&ctx, "archive", mail, 200).await?, page);

    // A current-key retry uses the committed Add correlation. Its successful
    // commit must leave the archive continuation intact.
    let retry = run(&ctx, "people", upload(people)?, 200).await?;
    assert_eq!(page_key(&retry, "people", &ack)?, SyncKey(base + 6));
    let last = run(&ctx, "archive", next, 200).await?;
    let winner = node(
        0,
        CHANGE,
        vec![
            value(SERVER_ID, "shared"),
            node(0, APPLICATION_DATA, vec![property(2, 0x14, "server")]),
        ],
    );
    let commands = [node(0, COMMANDS, vec![winner])];
    assert_eq!(page_key(&last, "archive", &commands)?, SyncKey(base + 7));
    let state = checkpoint(&ctx)?;
    assert_eq!(state.folder_key(), SyncKey(base + 1));
    assert_eq!(state.item_key("people"), SyncKey(base + 6));
    assert_eq!(state.item_key("archive"), SyncKey(base + 7));
    assert_eq!(store.writes.load(Ordering::SeqCst), 1);
    Ok(())
}

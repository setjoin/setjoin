use super::*;

#[test]
fn moved_occurrence_can_use_a_cancelled_slot_after_the_clock_change() {
    use base64::{engine::general_purpose::STANDARD, Engine};

    // The Tuesday 09:00 Eastern starts are 14:00 UTC on March 3, then
    // 13:00 UTC on March 10 and 17. Cancel the last and move the second
    // into its place with a longer duration. Exceptions name originals.
    let zone = STANDARD.encode(eastern_zone());
    let last = "20260317T130000Z";
    let replacement = moved("20260310T130000Z", last, "20260317T143000Z");
    for bound in [property(4, 0x1e, "3"), property(4, 0x1d, last)] {
        let rule = node(
            4,
            0x1b,
            vec![property(4, 0x1c, "1"), property(4, 0x20, "4"), bound],
        );
        for (edits, live) in [
            (vec![cancelled(last)], false),
            (vec![cancelled(last), replacement.clone()], true),
            (vec![replacement.clone(), cancelled(last)], true),
        ] {
            let fields = [
                property(4, 0x05, &zone),
                property(4, 0x27, "20260303T140000Z"),
                property(4, 0x12, "20260303T150000Z"),
                rule.clone(),
                node(4, 0x14, edits),
            ];
            // FilterType 4 looks back exactly two weeks. The replacement
            // still overlaps after the original appointment would have ended.
            for (now, expected) in [
                ("20260331T135959Z", live),
                ("20260331T142959Z", live),
                ("20260331T143000Z", false),
            ] {
                assert_eq!(
                    calendar_visible(&fields, "20260303T150000Z", now),
                    Ok(expected),
                    "{now} with {fields:?}"
                );
            }
        }
    }
}

#[tokio::test]
async fn cancelled_series_wins_a_stale_edit_even_after_a_failed_continuation() -> TestResult {
    // #1560 requires delivery of a server win outside the filter. With
    // all three slots cancelled, there is no live end to qualify this item.
    let mut series = tuesdays(property(4, 0x1e, "3"));
    series.push(property(4, 0x28, "weekly-1"));
    series.push(node(
        4,
        0x14,
        vec![
            cancelled("20261215T090000Z"),
            cancelled("20261201T090000Z"),
            cancelled("20261208T090000Z"),
        ],
    ));
    let (store, ctx) = fixture_with_fields(vec![], Some(series.clone()))?;
    hierarchy(&ctx, SyncKey(0), FOLDERS).await?;
    let key = initialize(&ctx, "cal").await?;
    let next = SyncKey(key.0 + 1);
    let last = SyncKey(key.0 + 2);
    let options = vec![
        value(WINDOW_SIZE, "1"),
        node(0, OPTIONS, vec![value(0x18, "4"), value(0x1b, "1")]),
    ];
    let mut fields = options.clone();
    let edit = server_event(CHANGE, "other", &[property(4, 0x26, "Renamed")]);
    fields.push(node(0, COMMANDS, vec![edit]));
    let first = batch("cal", key, fields)?;
    let reply = run(&ctx, "cal", first.clone(), 200).await?;
    let conflict = node(
        0,
        CHANGE,
        vec![value(SERVER_ID, "other"), value(STATUS, "7")],
    );
    let shared = server_event(ADD, "shared", &store.event);
    let extra = vec![
        node(0, RESPONSES, vec![conflict]),
        node(0, MORE_AVAILABLE, vec![]),
        node(0, COMMANDS, vec![shared]),
    ];
    assert_eq!(reply, encode("cal", next, "1", extra).map_err(diagnostic)?);

    let continuation = batch("cal", next, options)?;
    store.fail.store(true, Ordering::SeqCst);
    run(&ctx, "cal", continuation.clone(), 503).await?;
    store.fail.store(false, Ordering::SeqCst);
    assert_eq!(checkpoint(&ctx)?.item_key("cal"), next);
    assert_eq!(checkpoint(&ctx)?.high_water(), next);
    let loads = store.loads.load(Ordering::SeqCst);
    assert_eq!(run(&ctx, "cal", first, 200).await?, reply);
    assert_eq!(store.loads.load(Ordering::SeqCst), loads);

    // The winner is a Change with each cancellation intact, including
    // original order and UID. No whole-series Delete or client write.
    let winner = server_event(CHANGE, "other", &series);
    let extra = vec![node(0, COMMANDS, vec![winner])];
    let page = run(&ctx, "cal", continuation.clone(), 200).await?;
    assert_eq!(page, encode("cal", last, "1", extra).map_err(diagnostic)?);
    assert_eq!(run(&ctx, "cal", continuation, 200).await?, page);
    assert_eq!(store.loads.load(Ordering::SeqCst), loads + 1);
    assert_eq!(store.writes.load(Ordering::SeqCst), 0);
    assert_eq!(checkpoint(&ctx)?.item_key("cal"), last);
    assert_eq!(checkpoint(&ctx)?.high_water(), last);
    Ok(())
}

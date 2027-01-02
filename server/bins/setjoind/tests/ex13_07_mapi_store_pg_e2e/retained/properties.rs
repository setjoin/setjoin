//! MS-OXCROPS GetPropertiesSpecific and MS-OXCDATA StandardPropertyRow.
//! Construct the client's tag words and expected row bytes independently of
//! the server's typed codec. The private REPLID and GLOBCNT follow EX13-07.
use super::*;

const FID: u32 = 0x6748_0014;
const MID: u32 = 0x674a_0014;
const SUBJECT: u32 = 0x0037_001f;
const BODY: u32 = 0x1000_001f;
const READ: u32 = 0x0e69_000b;

fn get(index: u8, tags: &[u32]) -> Vec<u8> {
    let mut list = vec![0x07, LOGON, index, 0, 0, 1, 0];
    list.extend(u16::try_from(tags.len()).unwrap().to_le_bytes());
    list.extend(tags.iter().copied().flat_map(u32::to_le_bytes));
    list
}

fn utf16(value: &str) -> Vec<u8> {
    value
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn id_bytes(key: i64) -> [u8; 8] {
    let [0, 0, a, b, c, d, e, f] = key.to_be_bytes() else {
        panic!("private ID outside the 48-bit counter range")
    };
    [1, 0, a, b, c, d, e, f]
}

async fn sample(
    fx: &Fixture<'_>,
    subject: Option<&str>,
    body: Option<&str>,
) -> Result<i64, BoxError> {
    let owner = fx.own;
    let mid = fixture::message(fx.pg, owner.mailbox, owner.inbox, &[owner.inbox], true).await?;
    assert_eq!(
        fx.pg
            .execute(
                "UPDATE public.messages SET subject = $4, body_text = $5
              WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3 AND is_read",
                &[&owner.mailbox, &owner.inbox, &mid, &subject, &body],
            )
            .await?,
        1
    );
    Ok(mid)
}

// fixture::Snapshot covers flags, counters, email state and the change journal.
async fn baseline(fx: &Fixture<'_>) -> Result<([fixture::Snapshot; 2], Vec<String>), BoxError> {
    let content = fx
        .pg
        .query(
            "SELECT jsonb_build_array(mailbox_id, folder_id, id, received_at, message_id,
                                  subject, body_text, is_deleted, deleted_at)::text
           FROM public.messages WHERE mailbox_id IN ($1, $2)
          ORDER BY mailbox_id, id, received_at",
            &[&fx.own.mailbox, &fx.other.mailbox],
        )
        .await?;
    Ok((
        fx.snapshots().await?,
        content.iter().map(|row| row.get(0)).collect(),
    ))
}

async fn open_message(
    fx: &Fixture<'_>,
    transport: &mut RetainedMapiTransport<'_>,
    folder: u32,
    mid: i64,
    subject: &str,
) -> u32 {
    let list = private_message(private_id(fx.own.inbox), private_id(mid), false);
    let req = execute(fx.ticket(), &list, &[folder, EMPTY_HANDLE], 8192);
    message_with_subject(fx.post(transport, req).await, folder, subject).await
}

async fn check_row(
    fx: &Fixture<'_>,
    transport: &mut RetainedMapiTransport<'_>,
    list: &[u8],
    handles: &[u32],
    values: &[u8],
) {
    let mut expected = vec![0x07, list[2], 0, 0, 0, 0, 0];
    expected.extend_from_slice(values);
    let exact = 10 + 4 * handles.len() + expected.len();
    let rgb = fx.rop(transport, list, handles, exact as u32, 0).await;
    assert_eq!(rgb.len(), exact);
    let (row, returned) = mapi_rop::split_rgb(&rgb).unwrap();
    assert_eq!(row, expected);
    assert_eq!(returned, handles);
}

#[tokio::test]
async fn properties_follow_the_indexed_message_at_exact_fit_and_issuance_limit(
) -> Result<(), BoxError> {
    with_fixture("ex13_07_property_rows", async |fx| {
        let mut a = sample(fx, Some("甲🚀"), Some("A\r\nλ")).await?;
        if a == fx.own.inbox {
            // A swapped FID and MID must be observable even with coincident sequences.
            a = sample(fx, Some("甲🚀"), Some("A\r\nλ")).await?;
        }
        let b = sample(fx, Some("B"), Some("second")).await?;
        assert_ne!(a, b);
        let before = baseline(fx).await?;
        let store = fx.store();
        let mut t = store.transport();
        let (root, folder) = fx.inbox(&mut t).await;
        let first = open_message(fx, &mut t, folder, a, "甲🚀").await;
        let second = open_message(fx, &mut t, folder, b, "B").await;
        assert_ne!(first, second);
        let handles = [second, EMPTY_HANDLE, first, folder, root];
        let fid = id_bytes(fx.own.inbox);
        let mid = id_bytes(a);
        let subject = [0x32, 0x75, 0x3d, 0xd8, 0x80, 0xde, 0, 0];
        let body = [0x41, 0, 13, 0, 10, 0, 0xbb, 3, 0, 0];
        let list = get(2, &[BODY, MID, READ, SUBJECT, FID]);
        let values = [&body[..], &mid, &[1], &subject, &fid].concat();

        // RPC header + RopSize + table + six-byte failure or full success.
        let fixed = 10 + 4 * handles.len() + 6;
        let complete = fixed + 1 + values.len();
        for short in [fixed - 1, complete - 1] {
            assert!(fx
                .rop(&mut t, &list, &handles, short as u32, 0x047d)
                .await
                .is_empty());
        }
        check_row(fx, &mut t, &list, &handles, &values).await;
        for (tags, expected) in [
            (vec![READ], vec![1]),
            (vec![FID, MID], [&fid[..], &mid].concat()),
            (
                vec![SUBJECT, BODY, READ],
                [&subject[..], &body, &[1]].concat(),
            ),
            (
                vec![READ, MID, FID, BODY],
                [&[1][..], &mid, &fid, &body].concat(),
            ),
        ] {
            check_row(fx, &mut t, &get(2, &tags), &handles, &expected).await;
        }
        check_row(
            fx,
            &mut t,
            &get(0, &[MID, BODY]),
            &handles,
            &[&id_bytes(b)[..], &utf16("second")].concat(),
        )
        .await;

        // Logon, Inbox and two messages consumed four of 256 issuances.
        for _ in 4..256 {
            fx.open(&mut t, root).await;
        }
        for _ in 0..2 {
            check_row(fx, &mut t, &list, &handles, &values).await;
        }
        let released = fx.rop(&mut t, RELEASE, &handles, MAX_OUT, 0).await;
        let (records, table) = mapi_rop::split_rgb(&released).unwrap();
        assert!(records.is_empty());
        assert_eq!(table, [EMPTY_HANDLE, EMPTY_HANDLE, first, folder, root]);
        check_row(fx, &mut t, &list, &table, &values).await;
        refused(
            fx.post(&mut t, fx.read(folder)).await,
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

async fn inbox_message(fx: &Fixture<'_>, t: &mut RetainedMapiTransport<'_>) -> (u32, u32, u32) {
    let (root, folder) = fx.inbox(t).await;
    let handle = message(fx.post(t, fx.read(folder)).await, folder).await;
    (root, folder, handle)
}

#[tokio::test]
async fn property_profile_and_framing_precede_reply_budget() -> Result<(), BoxError> {
    with_fixture("ex13_07_property_profile", async |fx| {
        let before = baseline(fx).await?;
        let store = fx.store();
        let read = get(0, &[READ]);
        let altered = |offset: usize, byte| {
            let mut request = read.clone();
            request[offset] = byte;
            request
        };
        let bad = StatusCode::BAD_REQUEST;
        let cases = [
            (get(0, &[]), DENIED),
            (get(0, &[READ, READ]), DENIED),
            (get(0, &[SUBJECT, MID, READ, BODY, FID, MID]), DENIED),
            (get(0, &[0x0037_001e]), DENIED),
            (get(0, &[0x674a_0040]), DENIED),
            (get(0, &[READ, 0x1234_001f]), DENIED),
            (get(0, &[0x6851_1003, 0x6852_1102]), DENIED),
            (altered(1, LOGON + 1), DENIED),
            (altered(2, 1), bad),
            (altered(3, 1), DENIED),
            (altered(5, 0), DENIED),
            (altered(5, 2), bad),
            (altered(8, 4), StatusCode::PAYLOAD_TOO_LARGE), // 1025 tags
            (read[..read.len() - 1].to_vec(), bad),
            ([&read[..], &[0]].concat(), DENIED),
            ([&read[..], &read].concat(), DENIED),
            ([&read[..], SUBMIT].concat(), DENIED),
            ([SUBMIT, &read].concat(), DENIED),
            ([RELEASE, &read].concat(), DENIED),
            ([&read[..], RELEASE].concat(), DENIED),
            ([&[0xff][..], &read].concat(), DENIED),
        ];
        for max in [1, MAX_OUT] {
            for (list, status) in &cases {
                let mut t = store.transport();
                let (_, _, handle) = inbox_message(fx, &mut t).await;
                let req = execute(fx.ticket(), list, &[handle], max);
                let reply = fx.post(&mut t, req).await;
                assert_eq!(reply.status(), *status, "list {list:02x?}, MaxRopOut {max}");
                refused(reply, *status).await;
            }
            let mut t = store.transport();
            let (_, _, handle) = inbox_message(fx, &mut t).await;
            let req = request(
                fx.ticket(),
                http::Request::Execute {
                    flags: 1,
                    rop_buffer: &rgb_in(&read, &[handle]),
                    max_rop_out: max,
                },
            );
            refused(fx.post(&mut t, req).await, bad).await;
        }
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn property_handles_require_a_live_message_and_a_valid_entire_table() -> Result<(), BoxError>
{
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum InvalidTable {
        Root,
        Folder,
        Empty,
        Duplicate,
        Foreign,
        UnusedForeign,
        Released,
        UnusedReleased,
        ReleasedRoot,
        Disconnected,
    }
    use InvalidTable::*;

    with_fixture("ex13_07_property_handles", async |fx| {
        let before = baseline(fx).await?;
        let store = fx.store();
        let mut peer = store.transport();
        let (_, _, foreign) = inbox_message(fx, &mut peer).await;
        let read = get(0, &[READ]);
        check_row(fx, &mut peer, &read, &[foreign], &[0]).await;
        for max in [1, MAX_OUT] {
            for case in [
                Root,
                Folder,
                Empty,
                Duplicate,
                Foreign,
                UnusedForeign,
                Released,
                UnusedReleased,
                ReleasedRoot,
                Disconnected,
            ] {
                let mut t = store.transport();
                let (root, folder, handle) = inbox_message(fx, &mut t).await;
                let table = match case {
                    Root => vec![root],
                    Folder => vec![folder],
                    Empty => vec![EMPTY_HANDLE],
                    Duplicate => vec![handle, folder, folder],
                    Foreign => vec![foreign],
                    UnusedForeign => vec![handle, foreign],
                    Released | ReleasedRoot | UnusedReleased => {
                        let target = if case == ReleasedRoot { root } else { handle };
                        let rgb = fx.rop(&mut t, RELEASE, &[target], MAX_OUT, 0).await;
                        assert_eq!(
                            mapi_rop::split_rgb(&rgb).unwrap(),
                            (&[][..], vec![EMPTY_HANDLE])
                        );
                        if case == UnusedReleased {
                            let live =
                                message(fx.post(&mut t, fx.read(folder)).await, folder).await;
                            assert_ne!(handle, live);
                            vec![live, handle]
                        } else {
                            vec![handle]
                        }
                    }
                    Disconnected => {
                        let req = request(fx.ticket(), http::Request::Disconnect);
                        payload(fx.post(&mut t, req).await).await;
                        vec![handle]
                    }
                };
                let reply = fx
                    .post(&mut t, execute(fx.ticket(), &read, &table, max))
                    .await;
                assert_eq!(reply.status(), DENIED, "{case:?}, MaxRopOut {max}");
                refused(reply, DENIED).await;
            }
        }
        drop(peer);
        drop(store);
        let restarted = fx.store();
        let mut fresh = restarted.transport();
        let (_, _, handle) = inbox_message(fx, &mut fresh).await;
        assert_ne!(handle, foreign);
        check_row(fx, &mut fresh, &read, &[handle], &[0]).await;
        let stale = execute(fx.ticket(), &read, &[foreign], MAX_OUT);
        refused(fx.post(&mut fresh, stale).await, DENIED).await;
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn only_requested_text_must_be_present_and_fit_with_its_terminator() -> Result<(), BoxError> {
    with_fixture("ex13_07_property_text", async |fx| {
        let exact = format!("{}🚀", "界".repeat(2045));
        let over = format!("{exact}x");
        let huge = "x".repeat(8193);
        let store = fx.store();
        for (subject, body, denied) in [
            (Some(""), Some(""), None),
            (Some(exact.as_str()), Some(exact.as_str()), None),
            (None, Some("body"), Some(SUBJECT)),
            (Some(over.as_str()), Some("body"), Some(SUBJECT)),
            (Some("subject"), None, Some(BODY)),
            (Some("subject"), Some(over.as_str()), Some(BODY)),
            (Some("subject"), Some(huge.as_str()), Some(BODY)),
        ] {
            let mid = sample(fx, subject, body).await?;
            let before = baseline(fx).await?;
            let mut t = store.transport();
            let (_, folder) = fx.inbox(&mut t).await;
            let handle = open_message(fx, &mut t, folder, mid, subject.unwrap_or_default()).await;
            for (tag, value) in [(SUBJECT, subject), (BODY, body)] {
                if denied != Some(tag) {
                    check_row(
                        fx,
                        &mut t,
                        &get(0, &[tag]),
                        &[handle],
                        &utf16(value.unwrap()),
                    )
                    .await;
                }
            }
            if let Some(tag) = denied {
                let req = execute(fx.ticket(), &get(0, &[MID, tag]), &[handle], 16384);
                refused(fx.post(&mut t, req).await, DENIED).await;
            }
            assert_eq!(baseline(fx).await?, before);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn property_delivery_rechecks_the_exact_message_and_primary_membership(
) -> Result<(), BoxError> {
    with_fixture("ex13_07_property_changed", async |fx| {
        let store = fx.store();
        let edit = "UPDATE public.messages SET body_text = 'edited'
                     WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3";
        // A two-handle success is 40 bytes. The encoded short-buffer reply
        // must also be withheld if the observed row changes before delivery.
        for (change, max) in [
            (edit, MAX_OUT),
            (edit, 39),
            (
                "UPDATE public.messages SET is_read = false
               WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3 AND is_read",
                MAX_OUT,
            ),
            (
                "UPDATE public.messages SET is_deleted = true
               WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3 AND NOT is_deleted",
                MAX_OUT,
            ),
            (
                "UPDATE public.message_tags mt SET is_primary = false FROM public.messages m
               WHERE m.mailbox_id = $1 AND m.folder_id = $2 AND m.id = $3
                 AND mt.message_id = m.id AND mt.received_at = m.received_at
                 AND mt.tag_id = m.folder_id AND mt.is_primary",
                MAX_OUT,
            ),
        ] {
            let mid = sample(fx, Some("target"), Some("before")).await?;
            let mut t = store.transport();
            let (_, folder) = fx.inbox(&mut t).await;
            let handle = open_message(fx, &mut t, folder, mid, "target").await;
            let other = message(fx.post(&mut t, fx.read(folder)).await, folder).await;
            let list = get(1, &[BODY, READ]);
            let handles = [other, handle];
            check_row(
                fx,
                &mut t,
                &list,
                &handles,
                &[&utf16("before")[..], &[1]].concat(),
            )
            .await;
            let req = execute(fx.ticket(), &list, &handles, max);
            let mut changed = false;
            let reply = t
                .dispatch(req, &fx.ctx, async {
                    assert_eq!(
                        fx.pg
                            .execute(change, &[&fx.own.mailbox, &fx.own.inbox, &mid])
                            .await
                            .unwrap(),
                        1
                    );
                    changed = true;
                })
                .await;
            assert!(changed);
            refused(reply, DENIED).await;
            // A still-valid sibling distinguishes a closed binding from a stale row.
            let retry = execute(fx.ticket(), &get(0, &[READ]), &[other], MAX_OUT);
            refused(fx.post(&mut t, retry).await, DENIED).await;
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn cancelled_and_revoked_property_reads_discard_the_binding() -> Result<(), BoxError> {
    with_fixture("ex13_07_property_revocation", async |fx| {
        let mid = sample(fx, Some("A"), Some("secret")).await?;
        let before = baseline(fx).await?;
        let store = fx.store();
        let list = get(0, &[BODY]);
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let handle = open_message(fx, &mut t, folder, mid, "A").await;
        let read = || execute(fx.ticket(), &list, &[handle], MAX_OUT);
        let (sent, encoded) = tokio::sync::oneshot::channel();
        tokio::select! {
            ready = encoded => ready.unwrap(),
            _ = t.dispatch(read(), &fx.ctx, async move {
                sent.send(()).unwrap();
                std::future::pending::<()>().await;
            }) => panic!("delivered a suspended property row"),
        }
        refused(fx.post(&mut t, read()).await, DENIED).await;

        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let handle = open_message(fx, &mut t, folder, mid, "A").await;
        let read = || execute(fx.ticket(), &list, &[handle], MAX_OUT);
        // Complete encoding falls one byte short. The retry needs live authority.
        assert!(fx
            .rop(&mut t, &list, &[handle], 34, 0x047d)
            .await
            .is_empty());
        let reply = t
            .dispatch(read(), &fx.ctx, async {
                assert_eq!(
                    fx.pg
                        .execute(
                            "UPDATE public.oauth_tokens SET revoked_at = now()
                  WHERE user_id = $1 AND family_id = $2::text::uuid AND token_type = 'refresh'
                    AND revoked_at IS NULL AND rotated_at IS NULL",
                            &[&fx.own.user, &fx.ticket().family],
                        )
                        .await
                        .unwrap(),
                    1
                );
            })
            .await;
        refused(reply, StatusCode::UNAUTHORIZED).await;
        refused(fx.post(&mut t, read()).await, StatusCode::UNAUTHORIZED).await;
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

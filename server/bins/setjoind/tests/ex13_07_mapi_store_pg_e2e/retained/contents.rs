//! MS-OXCROPS table replies, MS-OXCDATA StandardPropertyRow and EX13-07
//! owner isolation. The client supplies literal tags and decodes the wire IDs.
use super::*;

const CONTENTS: &[u8] = &[0x05, LOGON, 0, 1, 0];
pub(super) const COLUMNS: &[u8] = &[
    0x12, LOGON, 0, 0, 3, 0, 0x14, 0, 0x48, 0x67, 0x14, 0, 0x4a, 0x67, 0x0b, 0, 0x69, 0x0e,
];
const ALL: &[u8] = &[0x15, LOGON, 0, 0, 1, 16, 0];

const PEEK: &[u8] = &[0x15, LOGON, 0, 1, 1, 1, 0];
pub(super) const ONE: &[u8] = &[0x15, LOGON, 0, 0, 1, 1, 0];
const READ_ONLY: &[u8] = &[0x12, LOGON, 0, 0, 1, 0, 0x0b, 0, 0x69, 0x0e];
const REORDERED: &[u8] = &[
    0x12, LOGON, 0, 0, 2, 0, 0x0b, 0, 0x69, 0x0e, 0x14, 0, 0x4a, 0x67,
];

async fn baseline(fx: &Fixture<'_>) -> Result<([fixture::Snapshot; 2], String), BoxError> {
    let rows = fx
        .pg
        .query_one(
            "SELECT jsonb_build_array(
            (SELECT jsonb_agg(m ORDER BY m.mailbox_id, m.id, m.received_at)
               FROM public.messages m WHERE m.mailbox_id IN ($1, $2)),
            (SELECT jsonb_agg(t ORDER BY t.id)
               FROM public.tags t WHERE t.mailbox_id IN ($1, $2)),
            (SELECT jsonb_agg(mt ORDER BY mt.tag_id, mt.message_id, mt.received_at)
               FROM public.message_tags mt JOIN public.tags t ON t.id = mt.tag_id
              WHERE t.mailbox_id IN ($1, $2)))::text",
            &[&fx.own.mailbox, &fx.other.mailbox],
        )
        .await?;
    Ok((fx.snapshots().await?, rows.try_get(0)?))
}

pub(super) async fn table(
    fx: &Fixture<'_>,
    t: &mut RetainedMapiTransport<'_>,
    folder: u32,
    count: u32,
) -> u32 {
    let rgb = fx.rop(t, CONTENTS, &[folder, EMPTY_HANDLE], 28, 0).await;
    assert_eq!(rgb.len(), 28);
    let (record, handles) = mapi_rop::split_rgb(&rgb).unwrap();
    assert_eq!(
        record,
        [&[0x05, 1, 0, 0, 0, 0][..], &count.to_le_bytes()].concat()
    );
    assert_eq!(handles[0], folder);
    assert!(![0, folder, EMPTY_HANDLE].contains(&handles[1]));
    handles[1]
}

pub(super) async fn columns(
    fx: &Fixture<'_>,
    t: &mut RetainedMapiTransport<'_>,
    handle: u32,
    list: &[u8],
) {
    let rgb = fx.rop(t, list, &[handle], 21, 0).await;
    assert_eq!(rgb.len(), 21);
    assert_eq!(
        mapi_rop::split_rgb(&rgb).unwrap(),
        (&[0x12, 0, 0, 0, 0, 0, 0][..], vec![handle])
    );
}

async fn rows(
    fx: &Fixture<'_>,
    t: &mut RetainedMapiTransport<'_>,
    handle: u32,
    list: &[u8],
    max: u32,
    origin: u8,
    count: u8,
) -> Vec<u8> {
    let rgb = fx.rop(t, list, &[handle], max, 0).await;
    let (record, handles) = mapi_rop::split_rgb(&rgb).unwrap();
    assert_eq!(handles, [handle]);
    assert_eq!(record[..9], [0x15, 0, 0, 0, 0, 0, origin, count, 0]);
    record[9..].to_vec()
}

fn expected_row(owner: &Account, mid: i64, read: bool) -> Vec<u8> {
    let mut row = vec![0];
    row.extend(private_id(owner.inbox).to_le_bytes());
    row.extend(private_id(mid).to_le_bytes());
    row.push(u8::from(read));
    row
}

#[tokio::test]
async fn discovers_and_reads_the_pre_read_inbox_message() -> Result<(), BoxError> {
    with_fixture("ex13_07_contents_discovery", async |fx| {
        let owner = fx.own;
        let target =
            fixture::message(fx.pg, owner.mailbox, owner.inbox, &[owner.inbox], true).await?;
        assert_eq!(
            fx.pg
                .execute(
                    "UPDATE public.messages SET subject = 'A', body_text = 'B'
              WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3 AND is_read",
                    &[&owner.mailbox, &owner.inbox, &target],
                )
                .await?,
            1
        );
        let before = baseline(fx).await?;
        let store = fx.store();
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let handle = table(fx, &mut t, folder, 3).await;
        columns(fx, &mut t, handle, COLUMNS).await;
        let page = rows(fx, &mut t, handle, ALL, MAX_OUT, 2, 3).await;
        assert_eq!(
            page,
            [
                expected_row(owner, owner.two_labels, false),
                expected_row(owner, owner.inbox_only, false),
                expected_row(owner, target, true),
            ]
            .concat()
        );
        let open = |row: &[u8]| {
            let fid = u64::from_le_bytes(row[1..9].try_into().unwrap());
            let mid = u64::from_le_bytes(row[9..17].try_into().unwrap());
            execute(
                fx.ticket(),
                &private_message(fid, mid, false),
                &[folder, EMPTY_HANDLE],
                MAX_OUT,
            )
        };
        let (entries, trailing) = page.as_chunks::<18>();
        assert!(trailing.is_empty());
        let selected = entries.iter().find(|row| row[17] == 1).unwrap();
        let handle = message_with_subject(fx.post(&mut t, open(selected)).await, folder, "A").await;
        let unread = entries.iter().find(|row| row[17] == 0).unwrap();
        let other = message(fx.post(&mut t, open(unread)).await, folder).await;
        assert_ne!(handle, other);
        let get = [
            0x07, LOGON, 0, 0, 0, 1, 0, 5, 0, 0x14, 0, 0x48, 0x67, 0x14, 0, 0x4a, 0x67, 0x0b, 0,
            0x69, 0x0e, 0x1f, 0, 0x37, 0, 0x1f, 0, 0, 0x10,
        ];
        let rgb = fx.rop(&mut t, &get, &[handle], MAX_OUT, 0).await;
        let (record, handles) = mapi_rop::split_rgb(&rgb).unwrap();
        assert_eq!(handles, [handle]);
        assert_eq!(
            record,
            [
                &[7, 0, 0, 0, 0, 0][..],
                selected,
                &[65, 0, 0, 0, 66, 0, 0, 0]
            ]
            .concat()
        );
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

async fn short(
    fx: &Fixture<'_>,
    t: &mut RetainedMapiTransport<'_>,
    list: &[u8],
    handles: &[u32],
    max: u32,
) {
    assert!(fx.rop(t, list, handles, max, 0x047d).await.is_empty());
}

#[tokio::test]
async fn exact_reply_budgets_preserve_independent_projections_and_gaps() -> Result<(), BoxError> {
    with_fixture("ex13_07_contents_budgets", async |fx| {
        let before = baseline(fx).await?;
        let store = fx.store();
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        short(fx, &mut t, CONTENTS, &[folder, EMPTY_HANDLE], 27).await;
        let a = table(fx, &mut t, folder, 2).await;
        let b = table(fx, &mut t, folder, 2).await;
        assert_ne!(a, b);
        short(fx, &mut t, COLUMNS, &[a], 20).await;
        columns(fx, &mut t, a, COLUMNS).await;
        columns(fx, &mut t, b, REORDERED).await;
        let first = expected_row(fx.own, fx.own.two_labels, false);
        let second = expected_row(fx.own, fx.own.inbox_only, false);
        for max in [1, 22, 40] {
            short(fx, &mut t, ALL, &[a], max).await;
        }
        assert_eq!(rows(fx, &mut t, a, PEEK, 41, 1, 1).await, first);
        assert_eq!(rows(fx, &mut t, a, ALL, 41, 1, 1).await, first);
        short(fx, &mut t, READ_ONLY, &[a], 20).await;
        assert_eq!(
            rows(fx, &mut t, b, ONE, 33, 1, 1).await,
            [&[0, 0][..], &first[9..17]].concat()
        );
        assert_eq!(rows(fx, &mut t, a, ALL, 41, 2, 1).await, second);
        columns(fx, &mut t, b, COLUMNS).await;
        assert_eq!(rows(fx, &mut t, b, ALL, 41, 2, 1).await, second);
        short(fx, &mut t, ALL, &[a], 22).await;
        assert!(rows(fx, &mut t, a, ALL, 23, 2, 0).await.is_empty());
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

async fn reject(
    fx: &Fixture<'_>,
    t: &mut RetainedMapiTransport<'_>,
    list: &[u8],
    handles: &[u32],
    max: u32,
    expected: StatusCode,
) {
    let req = execute(fx.ticket(), list, handles, max);
    let reply = t
        .dispatch(req, &fx.ctx, async {
            panic!("invalid input reached delivery")
        })
        .await;
    assert_eq!(
        reply.status(),
        expected,
        "list {list:02x?}, MaxRopOut {max}"
    );
    refused(reply, expected).await;
}

#[tokio::test]
async fn table_profile_and_framing_precede_reply_budget() -> Result<(), BoxError> {
    with_fixture("ex13_07_contents_profile", async |fx| {
        let before = baseline(fx).await?;
        let store = fx.store();
        let bad = StatusCode::BAD_REQUEST;
        let large = StatusCode::PAYLOAD_TOO_LARGE;
        let cases = [
            (vec![0x12, LOGON, 0, 0, 0, 0], DENIED),
            (vec![0x12, LOGON, 0, 0, 1, 0, 0x1f, 0, 0x37, 0], DENIED),
            (vec![0x12, LOGON, 0, 0, 1, 0, 3, 0x10, 0x51, 0x68], DENIED),
            (vec![0x12, LOGON, 0, 0, 1, 0, 3, 0, 0x4a, 0x67], DENIED),
            (
                vec![
                    0x12, LOGON, 0, 0, 2, 0, 0x0b, 0, 0x69, 0x0e, 0x0b, 0, 0x69, 0x0e,
                ],
                DENIED,
            ),
            (
                [
                    &[0x12, LOGON, 0, 0, 4, 0][..],
                    &COLUMNS[6..],
                    &READ_ONLY[6..],
                ]
                .concat(),
                DENIED,
            ),
            (vec![0x12, LOGON, 0, 0, 65, 0], large),
            (vec![0x12, LOGON, 0, 1, 0, 0], bad),
            (COLUMNS[..COLUMNS.len() - 1].to_vec(), bad),
            ([COLUMNS, ALL].concat(), bad),
            (vec![0x15, LOGON, 0, 0, 0, 1, 0], DENIED),
            (vec![0x15, LOGON, 0, 0, 1, 0, 0], DENIED),
            (vec![0x15, LOGON, 0, 0, 1, 17, 0], DENIED),
            (vec![0x15, LOGON, 0, 0, 1, 0, 1], DENIED),
            (vec![0x15, LOGON, 0, 0, 1, 1, 1], large),
            (vec![0x15, LOGON, 0, 2, 1, 1, 0], bad),
            (vec![0x15, LOGON, 0, 0, 2, 1, 0], bad),
            (vec![0x15, LOGON, 1, 0, 1, 1, 0], bad),
            (vec![0x15, LOGON + 1, 0, 0, 1, 1, 0], DENIED),
            (ALL[..6].to_vec(), bad),
            ([ALL, &[0]].concat(), bad),
            ([ALL, RELEASE].concat(), bad),
            ([ALL, COLUMNS].concat(), bad),
            (vec![0x13, LOGON, 0, 0, 0, 0, 0, 0, 0, 0], DENIED),
            (vec![0x14, LOGON, 0, 0, 0, 0], DENIED),
            (vec![0x1b, LOGON, 0], DENIED),
        ];
        for max in [1, MAX_OUT] {
            for (list, expected) in &cases {
                let mut t = store.transport();
                let (_, folder) = fx.inbox(&mut t).await;
                let handle = table(fx, &mut t, folder, 2).await;
                columns(fx, &mut t, handle, COLUMNS).await;
                reject(fx, &mut t, list, &[handle], max, *expected).await;
            }
            for incomplete in [false, true] {
                let mut t = store.transport();
                let (_, folder) = fx.inbox(&mut t).await;
                let handle = table(fx, &mut t, folder, 2).await;
                if incomplete {
                    short(fx, &mut t, COLUMNS, &[handle], 20).await;
                }
                reject(fx, &mut t, ALL, &[handle], max, DENIED).await;
            }
        }
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

async fn release(fx: &Fixture<'_>, t: &mut RetainedMapiTransport<'_>, handle: u32) {
    let rgb = fx.rop(t, RELEASE, &[handle], 14, 0).await;
    assert_eq!(
        mapi_rop::split_rgb(&rgb).unwrap(),
        (&[][..], vec![EMPTY_HANDLE])
    );
}

#[tokio::test]
async fn table_handles_require_the_issuing_transport_logon_and_owner() -> Result<(), BoxError> {
    with_fixture("ex13_07_contents_scope", async |fx| {
        let before = baseline(fx).await?;
        let store = fx.store();
        let mut peer = store.transport();
        let (_, foreign_folder) = fx.inbox(&mut peer).await;
        let foreign = table(fx, &mut peer, foreign_folder, 2).await;
        columns(fx, &mut peer, foreign, COLUMNS).await;
        enum Open {
            Store,
            Peer,
            Unassigned,
            Logon,
            Associated,
            Flags,
            Mixed,
            Occupied,
        }
        for max in [1, MAX_OUT] {
            use Open::*;
            for case in [
                Store, Peer, Unassigned, Logon, Associated, Flags, Mixed, Occupied,
            ] {
                let mut t = store.transport();
                let (root, folder) = fx.inbox(&mut t).await;
                let mut list = CONTENTS.to_vec();
                let mut slots = [folder, EMPTY_HANDLE];
                let mut expected = DENIED;
                match case {
                    Store => slots[0] = root,
                    Peer => slots[0] = foreign_folder,
                    Unassigned => slots[0] = EMPTY_HANDLE,
                    Logon => list[1] += 1,
                    Associated => list[4] = 0x10,
                    Flags => list[4] = 1,
                    Mixed => list.extend(RELEASE),
                    Occupied => {
                        slots[1] = root;
                        expected = StatusCode::BAD_REQUEST;
                    }
                }
                reject(fx, &mut t, &list, &slots, max, expected).await;
            }
        }
        #[derive(Clone, Copy, Debug)]
        enum Query {
            Root,
            Folder,
            Foreign,
            Empty,
            OtherToken,
            OtherOwner,
            Selector,
            Disconnected,
            RootGone,
            Released,
            Message,
            Extra,
        }
        use Query::*;
        for case in [
            Root,
            Folder,
            Foreign,
            Empty,
            OtherToken,
            OtherOwner,
            Selector,
            Disconnected,
            RootGone,
            Released,
            Message,
            Extra,
        ] {
            let mut t = store.transport();
            let (root, folder) = fx.inbox(&mut t).await;
            let handle = table(fx, &mut t, folder, 2).await;
            columns(fx, &mut t, handle, COLUMNS).await;
            let query = |ticket, target| execute(ticket, ALL, &[target], 41);
            let request = match case {
                Root => query(fx.ticket(), root),
                Folder => query(fx.ticket(), folder),
                Foreign => query(fx.ticket(), foreign),
                Empty => query(fx.ticket(), EMPTY_HANDLE),
                OtherToken => query(&fx.tickets.0[1], handle),
                OtherOwner => query(&fx.tickets.0[2], handle),
                Selector => {
                    let mut req = query(fx.ticket(), handle);
                    *req.uri_mut() = "/mapi/emsmdb/?MailboxId=foreign%40example.test".parse()?;
                    req
                }
                Disconnected => {
                    let disconnect = request(fx.ticket(), http::Request::Disconnect);
                    payload(fx.post(&mut t, disconnect).await).await;
                    query(fx.ticket(), handle)
                }
                RootGone | Released => {
                    let target = if matches!(case, RootGone) {
                        root
                    } else {
                        handle
                    };
                    release(fx, &mut t, target).await;
                    query(fx.ticket(), handle)
                }
                Message => {
                    let message = message(fx.post(&mut t, fx.read(folder)).await, folder).await;
                    query(fx.ticket(), message)
                }
                Extra => {
                    reject(fx, &mut t, ALL, &[handle, root], 1, StatusCode::BAD_REQUEST).await;
                    continue;
                }
            };
            let reply = fx.post(&mut t, request).await;
            assert_eq!(reply.status(), DENIED, "{case:?}");
            refused(reply, DENIED).await;
            refused(fx.post(&mut t, query(fx.ticket(), handle)).await, DENIED).await;
        }
        assert_eq!(
            rows(fx, &mut peer, foreign, ONE, 41, 1, 1).await,
            expected_row(fx.own, fx.own.two_labels, false)
        );
        drop(peer);
        drop(store);
        let restarted = fx.store();
        let mut t = restarted.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let fresh = table(fx, &mut t, folder, 2).await;
        assert_ne!(fresh, foreign);
        columns(fx, &mut t, fresh, COLUMNS).await;
        reject(fx, &mut t, ALL, &[foreign], MAX_OUT, DENIED).await;
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn four_live_tables_are_distinct_from_the_lifetime_handle_limit() -> Result<(), BoxError> {
    with_fixture("ex13_07_contents_handles", async |fx| {
        let before = baseline(fx).await?;
        let store = fx.store();
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let a = table(fx, &mut t, folder, 2).await;
        short(fx, &mut t, CONTENTS, &[folder, EMPTY_HANDLE], 27).await;
        for _ in 1..4 {
            table(fx, &mut t, folder, 2).await;
        }
        release(fx, &mut t, a).await;
        let replacement = table(fx, &mut t, folder, 2).await;
        assert_ne!(a, replacement);
        reject(fx, &mut t, CONTENTS, &[folder, EMPTY_HANDLE], 28, DENIED).await;
        refused(fx.post(&mut t, fx.read(folder)).await, DENIED).await;

        let mut t = store.transport();
        let (root, folder) = fx.inbox(&mut t).await;
        let handle = table(fx, &mut t, folder, 2).await;
        release(fx, &mut t, folder).await;
        columns(fx, &mut t, handle, COLUMNS).await;
        assert_eq!(
            rows(fx, &mut t, handle, ONE, 41, 1, 1).await,
            expected_row(fx.own, fx.own.two_labels, false)
        );
        release(fx, &mut t, root).await;
        reject(fx, &mut t, ALL, &[handle], MAX_OUT, DENIED).await;

        let mut t = store.transport();
        fx.connect(&mut t).await;
        let (root, _, fid) = fx.logon(&mut t).await;
        let folder = fx.open_fid(&mut t, root, fid).await;
        short(fx, &mut t, CONTENTS, &[folder, EMPTY_HANDLE], 27).await;
        let a = table(fx, &mut t, folder, 2).await;
        columns(fx, &mut t, a, COLUMNS).await;
        assert_eq!(
            rows(fx, &mut t, a, PEEK, 41, 1, 1).await,
            expected_row(fx.own, fx.own.two_labels, false)
        );
        for _ in 3..255 {
            fx.open_fid(&mut t, root, fid).await;
        }
        let last = table(fx, &mut t, folder, 2).await;
        assert_eq!(last, root + 255);
        columns(fx, &mut t, last, READ_ONLY).await;
        release(fx, &mut t, a).await;
        assert_eq!(rows(fx, &mut t, last, ALL, 27, 2, 2).await, [0; 4]);
        reject(
            fx,
            &mut t,
            CONTENTS,
            &[folder, EMPTY_HANDLE],
            28,
            StatusCode::PAYLOAD_TOO_LARGE,
        )
        .await;
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn only_live_primary_members_count_from_empty_through_sixteen() -> Result<(), BoxError> {
    with_fixture("ex13_07_contents_count", async |fx| {
        let owner = fx.own;
        let store = fx.store();
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let a = table(fx, &mut t, folder, 2).await;
        columns(fx, &mut t, a, COLUMNS).await;
        assert_eq!(
            fx.pg
                .execute(
                    "UPDATE public.message_tags mt SET is_primary = false FROM public.messages m
              WHERE m.mailbox_id = $1 AND m.folder_id = $2 AND m.id = $3
                AND mt.message_id = m.id AND mt.received_at = m.received_at
                AND mt.tag_id = m.folder_id AND mt.is_primary",
                    &[&owner.mailbox, &owner.inbox, &owner.inbox_only],
                )
                .await?,
            1
        );
        reject(fx, &mut t, ALL, &[a], 1, DENIED).await;
        assert_eq!(
            fx.pg
                .execute(
                    "UPDATE public.messages SET is_deleted = true
              WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3",
                    &[&owner.mailbox, &owner.inbox, &owner.two_labels],
                )
                .await?,
            1
        );
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let empty = table(fx, &mut t, folder, 0).await;
        columns(fx, &mut t, empty, COLUMNS).await;
        short(fx, &mut t, ALL, &[empty], 22).await;
        assert!(rows(fx, &mut t, empty, ALL, 23, 2, 0).await.is_empty());
        let mut expected = Vec::new();
        for n in 0..16 {
            let read = n % 2 == 0;
            let mid =
                fixture::message(fx.pg, owner.mailbox, owner.inbox, &[owner.inbox], read).await?;
            expected.extend(expected_row(owner, mid, read));
        }
        reject(fx, &mut t, COLUMNS, &[empty], 20, DENIED).await;
        let before = baseline(fx).await?;
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let full = table(fx, &mut t, folder, 16).await;
        columns(fx, &mut t, full, COLUMNS).await;
        assert_eq!(rows(fx, &mut t, full, ALL, 311, 2, 16).await, expected);
        assert_eq!(baseline(fx).await?, before);
        fixture::message(fx.pg, owner.mailbox, owner.inbox, &[owner.inbox], true).await?;
        let before = baseline(fx).await?;
        reject(fx, &mut t, ALL, &[full], 23, DENIED).await;
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        reject(fx, &mut t, CONTENTS, &[folder, EMPTY_HANDLE], 28, DENIED).await;
        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn no_table_for_an_ambiguous_or_unrepresentable_message_id() -> Result<(), BoxError> {
    with_fixture("ex13_07_contents_identity", async |fx| {
        let owner = fx.own;
        let store = fx.store();
        for mid in [0, 1_i64 << 48, owner.inbox_only] {
            assert_eq!(fx.pg.execute(
                "WITH extra AS (
                    INSERT INTO public.messages
                         (id, mailbox_id, folder_id, message_id, from_addr, thread_id, raw_ref, received_at)
                    SELECT $3, mailbox_id, folder_id, 'extra', from_addr, thread_id, raw_ref,
                           received_at + interval '1 microsecond'
                      FROM public.messages
                     WHERE mailbox_id = $1 AND folder_id = $2 AND id = $4
                    RETURNING id, received_at, folder_id
                 )
                 INSERT INTO public.message_tags (message_id, received_at, tag_id, is_primary)
                 SELECT id, received_at, folder_id, true FROM extra",
                &[&owner.mailbox, &owner.inbox, &mid, &owner.inbox_only],
            ).await?, 1);
            let before = baseline(fx).await?;
            let mut t = store.transport();
            let (_, folder) = fx.inbox(&mut t).await;
            reject(fx, &mut t, CONTENTS, &[folder, EMPTY_HANDLE], 28, DENIED).await;
            assert_eq!(baseline(fx).await?, before);
            assert_eq!(fx.pg.execute(
                "UPDATE public.messages SET is_deleted = true
                  WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3 AND message_id = 'extra'",
                &[&owner.mailbox, &owner.inbox, &mid],
            ).await?, 1);
        }
        Ok(())
    }).await
}

#[tokio::test]
async fn rechecks_off_page_rows_before_dispatch_and_delivery() -> Result<(), BoxError> {
    with_fixture("ex13_07_contents_changed", async |fx| {
        let store = fx.store();
        let flag = "UPDATE public.messages SET is_read = NOT is_read
                     WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3";
        let folder_version = "UPDATE public.tags t SET total_count = total_count
                               FROM public.messages m
                              WHERE m.mailbox_id = $1 AND m.folder_id = $2 AND m.id = $3
                                AND t.id = m.folder_id AND t.mailbox_id = m.mailbox_id";
        let version = "UPDATE public.messages SET subject = subject || '.'
                        WHERE mailbox_id = $1 AND folder_id = $2 AND id = $3";
        for (list, max, change) in [
            (CONTENTS, 28, flag),
            (READ_ONLY, 21, version),
            (READ_ONLY, 20, flag),
            (ONE, 41, flag),
            (PEEK, 41, version),
            (ONE, 41, folder_version),
            (ALL, 40, flag),
        ] {
            let mut t = store.transport();
            let (_, folder) = fx.inbox(&mut t).await;
            let handles = if list == CONTENTS {
                vec![folder, EMPTY_HANDLE]
            } else {
                let handle = table(fx, &mut t, folder, 2).await;
                columns(fx, &mut t, handle, COLUMNS).await;
                vec![handle]
            };
            let mut peer = store.transport();
            let (_, other) = fx.inbox(&mut peer).await;
            let observed = table(fx, &mut peer, other, 2).await;
            columns(fx, &mut peer, observed, COLUMNS).await;
            let req = execute(fx.ticket(), list, &handles, max);
            let mut changed = false;
            let reply = t
                .dispatch(req, &fx.ctx, async {
                    assert_eq!(
                        fx.pg
                            .execute(
                                change,
                                &[&fx.own.mailbox, &fx.own.inbox, &fx.own.inbox_only]
                            )
                            .await
                            .unwrap(),
                        1
                    );
                    changed = true;
                })
                .await;
            assert!(changed);
            refused(reply, DENIED).await;
            refused(fx.post(&mut t, fx.read(folder)).await, DENIED).await;
            reject(fx, &mut peer, PEEK, &[observed], 41, DENIED).await;
        }
        Ok(())
    })
    .await
}

pub(super) async fn dispatch_without_pool(
    fx: &Fixture<'_>,
    t: &mut RetainedMapiTransport<'_>,
    user: &setjoin_authz::principals::UserPrincipal,
    request: Request<Body>,
) -> Result<Response<Body>, BoxError> {
    use futures_util::{future::join_all, stream};
    use tokio::sync::oneshot;

    // The transport authenticates before polling Execute. If it refuses the
    // request earlier, dropping the body closes the first channel.
    let (poll, polled) = oneshot::channel();
    let (resume, resumed) = oneshot::channel();
    let request = request.map(|body| {
        http_body_util::StreamBody::new(stream::once(async move {
            poll.send(()).unwrap();
            resumed.await?;
            Ok(hyper::body::Frame::data(body.collect().await?.to_bytes()))
        }))
        .boxed()
    });
    let mut delivered = false;
    let (reply, (reads, sent)) = tokio::join!(
        t.dispatch(request, &fx.ctx, async { delivered = true }),
        async {
            polled.await.expect("Execute did not reach the body");
            // Hold all four connections of with_fixture's private app pool.
            let reads = join_all((0..4).map(|_| fx.factory.begin_user_read(user))).await;
            (reads, resume.send(()))
        }
    );
    // Finish every acquired read even if another checkout or finish failed.
    for result in join_all(
        reads
            .into_iter()
            .map(|read| async move { read?.finish().await }),
    )
    .await
    {
        result.map_err(|e| e.message)?;
    }
    sent.expect("Execute abandoned the body");
    assert!(!delivered);
    Ok(reply)
}

#[tokio::test]
async fn table_read_unavailability_takes_precedence_over_auth_refresh() -> Result<(), BoxError> {
    use setjoin_authz::policy_gate::ProtocolSurface;

    with_fixture("ex13_07_contents_unavailable", async |fx| {
        let before = baseline(fx).await?;
        let store = fx.store();
        let user = fx
            .gate
            .admit_http(
                &mut connect(fx.ticket(), fx.own),
                &fx.ctx,
                ProtocolSurface::Http,
                true,
            )
            .await
            .map_err(|_| "fixture admission denied")?
            .ok_or("missing fixture admission")?
            .mint_user(&fx.factory)
            .await?;

        let mut healthy = store.transport();
        let (_, folder) = fx.inbox(&mut healthy).await;
        let handle = table(fx, &mut healthy, folder, 2).await;
        columns(fx, &mut healthy, handle, COLUMNS).await;
        assert_eq!(
            rows(fx, &mut healthy, handle, ONE, 41, 1, 1).await,
            expected_row(fx.own, fx.own.two_labels, false)
        );
        reject(fx, &mut healthy, ONE, &[folder], 41, DENIED).await;

        enum Case {
            Open,
            Query,
            WrongHandle,
        }
        for case in [Case::Open, Case::Query, Case::WrongHandle] {
            let mut t = store.transport();
            let (_, folder) = fx.inbox(&mut t).await;
            let (request, status) = match case {
                Case::Open => (
                    execute(fx.ticket(), CONTENTS, &[folder, EMPTY_HANDLE], 28),
                    StatusCode::SERVICE_UNAVAILABLE,
                ),
                Case::Query => {
                    let handle = table(fx, &mut t, folder, 2).await;
                    columns(fx, &mut t, handle, COLUMNS).await;
                    (
                        execute(fx.ticket(), ONE, &[handle], 41),
                        StatusCode::SERVICE_UNAVAILABLE,
                    )
                }
                // A folder fails handle validation before any table read with
                // 403. Preserve that definitive refusal without letting a
                // subsequent pool-exhaustion refresh overwrite it with 503.
                Case::WrongHandle => (execute(fx.ticket(), ONE, &[folder], 41), DENIED),
            };
            let reply = dispatch_without_pool(fx, &mut t, &user, request).await?;
            refused(reply, status).await;
            refused(fx.post(&mut t, fx.read(folder)).await, DENIED).await;
            assert_eq!(baseline(fx).await?, before);
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn cancelled_page_drops_the_binding() -> Result<(), BoxError> {
    with_fixture("ex13_07_contents_cancel", async |fx| {
        let before = baseline(fx).await?;
        let store = fx.store();
        let mut t = store.transport();
        let (_, folder) = fx.inbox(&mut t).await;
        let handle = table(fx, &mut t, folder, 2).await;
        columns(fx, &mut t, handle, COLUMNS).await;
        let req = execute(fx.ticket(), ONE, &[handle], 41);
        let (sent, encoded) = tokio::sync::oneshot::channel();
        tokio::select! {
            ready = encoded => ready.unwrap(),
            _ = t.dispatch(req, &fx.ctx, async move {
                sent.send(()).unwrap();
                std::future::pending::<()>().await;
            }) => panic!("delivered a cancelled page"),
        }
        refused(fx.post(&mut t, fx.read(folder)).await, DENIED).await;

        assert_eq!(baseline(fx).await?, before);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn revocation_suppresses_rows_and_short_open_replies() -> Result<(), BoxError> {
    for (case, max) in [
        ("ex13_07_contents_revoke", 41),
        ("ex13_07_contents_preflight", 27),
    ] {
        with_fixture(case, async |fx| {
            let before = baseline(fx).await?;
            let store = fx.store();
            let mut t = store.transport();
            let (_, folder) = fx.inbox(&mut t).await;
            let req = if max == 27 {
                execute(fx.ticket(), CONTENTS, &[folder, EMPTY_HANDLE], max)
            } else {
                let handle = table(fx, &mut t, folder, 2).await;
                columns(fx, &mut t, handle, COLUMNS).await;
                execute(fx.ticket(), ONE, &[handle], max)
            };
            let mut revoked = false;
            let reply = t
                .dispatch(req, &fx.ctx, async {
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
                    revoked = true;
                })
                .await;
            assert!(revoked);
            refused(reply, StatusCode::UNAUTHORIZED).await;
            refused(
                fx.post(&mut t, fx.read(folder)).await,
                StatusCode::UNAUTHORIZED,
            )
            .await;
            assert_eq!(baseline(fx).await?, before);
            Ok(())
        })
        .await?;
    }
    Ok(())
}

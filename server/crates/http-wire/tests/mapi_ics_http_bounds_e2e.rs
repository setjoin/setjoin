//! Exercise Execute through the public HTTP and ROP codecs. The host keeps the
//! authorized folder snapshot and the ICS rollback floor outside the wire data.

use setjoin_http_wire::{
    mapi_emsmdb_rop_table::{self as table, Direction::Forward, Origin, Row, TableView},
    mapi_http::{self as http, Request, RequestType::Execute, Response},
    mapi_ics_sync_state::{self as ics, CounterRange, SyncScope, SyncState, WatermarkError},
    mapi_notification::Session,
    mapi_nspi::SessionContext,
    mapi_rop::{RopCode, EMPTY_HANDLE},
    mapi_rop_bounds::{preflight_rgb_in, Error as BoundsError},
    mapi_rop_codec::{PropertyTag, PropertyValue, PTYP_INTEGER32},
    mapi_session_engine::SessionScope,
};

const SCOPE: SyncScope = SyncScope {
    tenant_id: 7,
    mailbox_id: 31,
    folder_id: 82,
};
const REPLICA: [u8; 16] = [3; 16];

fn range(first: u64, last: u64) -> CounterRange {
    CounterRange {
        replica: REPLICA,
        first,
        last,
    }
}

// Both operations use the same folder in slot zero. The table and sync
// context each need a distinct output slot in the final handle table.
const REQUEST: &[u8] = &[
    0, 0, 0, 0, 43, 0, 0, 0, // Flags, RopBufferSize
    0, 0, 4, 0, 35, 0, 35, 0, 23, 0, // final RPC block, RopSize
    5, 1, 0, 1, 0, // GetContentsTable
    0x70, 1, 0, 2, 1, 0, 0, 0, // SyncConfigure
    0, 0, 0, 0, 0, 0, 0, 0, // no restriction, extra flags or tags
    42, 0, 0, 0, 255, 255, 255, 255, 255, 255, 255, 255, // handles
    38, 0, 0, 0, 16, 0, 0, 0, // MaxRopOut, AuxiliaryBufferSize
    0, 0, 4, 0, 8, 0, 8, 0, 8, 0, 1, 250, 4, 3, 2, 1,
];
const REPLY: &[u8] = &[
    0, 0, 0, 0, 0, 0, 0, 0, // StatusCode, ErrorCode
    0, 0, 0, 0, 38, 0, 0, 0, // Flags, RopBufferSize
    0, 0, 4, 0, 30, 0, 30, 0, 18, 0, // final RPC block, RopSize
    5, 1, 0, 0, 0, 0, 2, 0, 0, 0, // two rows
    0x70, 2, 0, 0, 0, 0, // sync context in slot two
    42, 0, 0, 0, 43, 0, 0, 0, 44, 0, 0, 0, // handles
    0, 0, 0, 0, // no auxiliary data
];

#[test]
fn execute_preserves_auxiliary_data_and_fits_both_replies_exactly() {
    let fields = [
        ("x-requesttype", " Execute\t"),
        ("X-ClientInfo", "{00112233-4455-6677-8899-aabbccddeeff}:1"),
        ("X-RequestId", "{00112233-4455-6677-8899-aabbccddeeff}:2"),
        ("X-ClientApplication", "Test/1.0.0.0"),
        ("Content-Type", "Application/MAPI-HTTP"),
    ];
    let kind = http::validate_headers(&fields).unwrap().request_type;
    assert_eq!(kind, Execute);
    let mut duplicate = fields.to_vec();
    duplicate.push(("X-RequestType", "Disconnect"));
    assert_eq!(
        http::validate_headers(&duplicate),
        Err(http::Error::DuplicateHeader("X-RequestType"))
    );

    let request = http::parse_request(kind, REQUEST).unwrap();
    assert_eq!(http::encode_request(&request).unwrap(), REQUEST);
    assert_eq!(
        request.auxiliary,
        [http::AuxBlock {
            version: 1,
            kind: 250,
            data: &[4, 3, 2, 1],
        }]
    );
    let Request::Execute {
        flags: 0,
        rop_buffer,
        max_rop_out,
    } = request.body
    else {
        panic!("expected an unflagged Execute request");
    };
    let chain = preflight_rgb_in(rop_buffer, max_rop_out).unwrap();
    let input = chain.input();
    assert_eq!(input.handles, [42, EMPTY_HANDLE, EMPTY_HANDLE]);
    assert_eq!(input.rops.len(), 2);
    assert_eq!(input.rops[0].opcode, RopCode::GetContentsTable);
    assert_eq!(input.rops[1].opcode, RopCode::SyncConfigure);

    let response = http::parse_response(kind, REPLY).unwrap();
    assert_eq!(http::encode_response(&response).unwrap(), REPLY);
    let Response::Execute {
        error_code: 0,
        flags: 0,
        rop_buffer: output,
    } = response.body
    else {
        panic!("expected a successful Execute reply");
    };
    assert_eq!(output.len(), usize::try_from(max_rop_out).unwrap());
    let reply = chain.preflight_rgb_out(output).unwrap();
    assert_eq!(reply.handles, [42, 43, 44]);
    assert_eq!(reply.rops[0].payload, 2u32.to_le_bytes());
    assert_eq!(reply.rops[1].return_value, 0);
    let short = preflight_rgb_in(rop_buffer, max_rop_out - 1).unwrap();
    assert_eq!(
        short.preflight_rgb_out(output),
        Err(BoundsError::OutputLimit)
    );
}

#[test]
fn execute_rejects_incomplete_frames_and_inconsistent_nested_sizes() {
    for end in 0..REQUEST.len() {
        assert_eq!(
            http::parse_request(Execute, &REQUEST[..end]),
            Err(http::Error::Truncated),
            "request prefix {end}"
        );
    }
    for end in 0..REPLY.len() {
        assert_eq!(
            http::parse_response(Execute, &REPLY[..end]),
            Err(http::Error::Truncated),
            "reply prefix {end}"
        );
    }
    let mut trailing = REPLY.to_vec();
    trailing.push(0);
    assert_eq!(
        http::parse_response(Execute, &trailing),
        Err(http::Error::TrailingBytes)
    );
    for (offset, value, error) in [
        (10, 0, http::Error::InvalidRpcBuffer),  // missing LAST
        (14, 34, http::Error::InvalidRpcBuffer), // SizeActual differs from Size
        (67, 3, http::Error::InvalidAuxiliary),  // shorter than AUX_HEADER
    ] {
        let mut bytes = REQUEST.to_vec();
        bytes[offset] = value;
        assert_eq!(http::parse_request(Execute, &bytes), Err(error));
    }
    let mut bytes = REQUEST.to_vec();
    let limit = u32::try_from(http::MAX_ROP_BYTES).unwrap();
    bytes[51..55].copy_from_slice(&limit.to_le_bytes());
    assert!(http::parse_request(Execute, &bytes).is_ok());
    bytes[51..55].copy_from_slice(&(limit + 1).to_le_bytes());
    assert_eq!(
        http::parse_request(Execute, &bytes),
        Err(http::Error::LimitExceeded)
    );
}

#[test]
fn checkpoint_preserves_gap_fill_and_highest_retired_id() -> Result<(), ics::Error> {
    let high = ics::MAX_GLOBCNT;
    let floor = SyncState::new(
        SCOPE,
        &[range(high - 2, high - 2), range(high, high)],
        &[range(10, 12)],
        &[],
    )?;
    let saved = floor.checkpoint()?;
    let mut live = SyncState::restore(SCOPE, &saved, &floor)?;
    assert!(!live.cnset_seen().contains(REPLICA, high - 1));
    let next = SyncState::new(
        SCOPE,
        &[range(high - 2, high)],
        &[range(10, 11)],
        &[range(12, 12)],
    )?;
    let delta = live.advance(next.clone(), &[])?;
    assert_eq!(delta.unseen_changes.ranges(), &[range(high - 1, high - 1)]);
    assert_eq!(delta.removed_ids.ranges(), &[range(12, 12)]);
    assert!(delta.added_ids.ranges().is_empty());
    let restored = SyncState::restore(SCOPE, &live.checkpoint()?, &next)?;
    assert_eq!(restored.cnset_seen().watermark(REPLICA), Some(high));
    assert_eq!(restored.idset_given().watermark(REPLICA), Some(11));
    assert_eq!(restored.id_watermark(REPLICA), Some(12));
    assert_eq!(
        SyncState::restore(SCOPE, &saved, &next),
        Err(ics::Error::InvalidWatermark(WatermarkError::FloorMismatch))
    );
    Ok(())
}

#[test]
fn rejected_watermarks_leave_the_saved_floor_intact() -> Result<(), ics::Error> {
    let ids = [range(10, 11)];
    let mut live = SyncState::new(SCOPE, &[range(1, 5)], &ids, &[])?;
    let saved = live.checkpoint()?;
    let other = SyncScope {
        folder_id: 83,
        ..SCOPE
    };
    for (next, reason) in [
        (live.clone(), WatermarkError::Replay),
        (
            SyncState::new(other, &[range(1, 6)], &ids, &[])?,
            WatermarkError::WrongScope,
        ),
        (
            SyncState::new(SCOPE, &[range(1, 2), range(4, 6)], &ids, &[])?,
            WatermarkError::CnRegression,
        ),
        (
            SyncState::new(SCOPE, &[range(1, 6)], &[range(11, 12)], &[])?,
            WatermarkError::IdRegression,
        ),
    ] {
        assert_eq!(
            live.advance(next, &[]),
            Err(ics::Error::InvalidWatermark(reason))
        );
        assert_eq!(live.checkpoint()?, saved);
    }
    let mut damaged = saved.clone();
    damaged[0] ^= 1;
    assert_eq!(
        SyncState::restore(SCOPE, &damaged, &live),
        Err(ics::Error::ResetRequired)
    );
    assert_eq!(SyncState::restore(SCOPE, &saved, &live)?, live);
    Ok(())
}

fn session(session_id: u64) -> SessionScope<'static> {
    SessionScope::new(
        SessionContext::new(SCOPE.tenant_id, "Sales", [1; 16]).unwrap(),
        Session {
            mailbox_id: SCOPE.mailbox_id,
            session_id,
        },
        "/o=Example/cn=Mailbox",
        [2; 16],
    )
    .unwrap()
}

const COLUMNS: [PropertyTag; 1] = [PropertyTag {
    property_type: PTYP_INTEGER32,
    property_id: 0x0e08, // PidTagMessageSize
}];

fn row<'a>(values: &'a [PropertyValue<'a>]) -> Row<'a> {
    Row {
        tenant_id: SCOPE.tenant_id,
        mailbox_id: SCOPE.mailbox_id,
        values,
    }
}

#[test]
fn maximum_snapshot_serves_a_full_page_at_the_exact_byte_budget() -> Result<(), table::Error> {
    let owner = session(1);
    let cells = [PropertyValue::PtypInteger32(10)];
    let rows: Vec<_> = (0..=table::MAX_ROWS).map(|_| row(&cells)).collect();
    assert!(matches!(
        TableView::new(owner, &COLUMNS, &rows),
        Err(table::Error::LimitExceeded)
    ));
    let mut view = TableView::new(owner, &COLUMNS, &rows[..table::MAX_ROWS])?;
    view.set_columns(owner, &COLUMNS)?;
    let count = usize::from(table::MAX_PAGE_ROWS);
    let page = view.query_rows(owner, Forward, table::MAX_PAGE_ROWS, false, count * 5)?;
    assert_eq!(page.rows.len(), count);
    assert_eq!(page.row_data_bytes, count * 5);
    assert_eq!(view.position(owner)?, (count, table::MAX_ROWS));
    Ok(())
}

#[test]
fn table_page_limits_and_session_errors_preserve_the_next_whole_row() -> Result<(), table::Error> {
    let owner = session(1);
    let cells = [
        [PropertyValue::PtypInteger32(10)],
        [PropertyValue::Unavailable],
    ];
    let rows = cells.each_ref().map(|values| row(values));
    let mut view = TableView::new(owner, &COLUMNS, &rows)?;
    view.set_columns(owner, &COLUMNS)?;
    let count = table::MAX_PAGE_ROWS;
    let budget = table::MAX_ROW_DATA_BYTES;
    for (current, requested, bytes, error) in [
        (session(2), count, budget, table::Error::WrongSession),
        (owner, count + 1, budget, table::Error::LimitExceeded),
        (owner, count, budget + 1, table::Error::LimitExceeded),
        (owner, count, 4, table::Error::BufferTooSmall),
    ] {
        assert_eq!(
            view.query_rows(current, Forward, requested, false, bytes),
            Err(error)
        );
        assert_eq!(view.position(owner)?, (0, 2));
    }

    // The integer needs five bytes. The missing value needs both flag bytes.
    let peek = view.query_rows(owner, Forward, count, true, 7)?;
    assert_eq!(peek.row_data_bytes, 7);
    assert_eq!(peek.origin, Origin::End);
    assert_eq!(view.position(owner)?, (0, 2));
    let first = view.query_rows(owner, Forward, count, false, 6)?;
    assert_eq!(first.origin, Origin::Current);
    assert_eq!(first.row_data_bytes, 5);
    assert_eq!(first.rows.len(), 1);
    assert_eq!(first.rows[0].values, cells[0]);
    assert!(!first.rows[0].flagged);
    assert_eq!(view.position(owner)?, (1, 2));
    let last = view.query_rows(owner, Forward, count, false, 2)?;
    assert_eq!(last.origin, Origin::End);
    assert_eq!(last.row_data_bytes, 2);
    assert_eq!(last.rows.len(), 1);
    assert_eq!(last.rows[0].values, cells[1]);
    assert!(last.rows[0].flagged);
    assert_eq!(view.position(owner)?, (2, 2));
    Ok(())
}

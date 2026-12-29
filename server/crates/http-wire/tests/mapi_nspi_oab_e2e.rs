//! Offline mailbox and address book refresh through the public wire APIs.
//! The host retains the ICS floor and supplies fresh directory authority separately.

use setjoin_http_wire::mapi_http::Frame;
use setjoin_http_wire::mapi_ics_sync_state::{
    self as ics, CounterRange, Error as SyncError, SyncScope, SyncState, WatermarkError,
};
use setjoin_http_wire::mapi_nspi::{
    self as nspi, DirectoryEntry, DirectoryPrincipal, Request, RequestType, Response, Row,
    SessionContext, SessionHandle, Value,
};
use setjoin_http_wire::oab_binpatch::{
    self as patch, Digest, DigestProvider, Error as PatchError, Manifest, Revision, Scope,
};
use setjoin_http_wire::oab_manifest_verifier::{
    self as oab, verify_manifest, BinPatch, CachedBook, Error as BookError, Plan,
};

const MAIL: SyncScope = SyncScope {
    tenant_id: 17,
    mailbox_id: 23,
    folder_id: 5,
};
const DIRECTORY: Scope = Scope {
    tenant_id: MAIL.tenant_id,
    abp_id: 9,
};
const ACTIVE: DirectoryPrincipal = DirectoryPrincipal::Active(DIRECTORY);
const DENIED: BookError = BookError::InvalidManifest(PatchError::WrongScope);
const REPLICA: [u8; 16] = [7; 16];

fn range(first: u64, last: u64) -> CounterRange {
    CounterRange {
        replica: REPLICA,
        first,
        last,
    }
}

#[test]
fn checkpoint_requires_the_exact_floor_and_advances_atomically() -> Result<(), SyncError> {
    let floor = SyncState::new(MAIL, &[range(1, 2), range(4, 4)], &[range(8, 10)], &[])?;
    let saved = floor.checkpoint()?;
    let mut state = SyncState::restore(MAIL, &saved, &floor)?;
    assert_eq!(state, floor);
    assert!(!state.cnset_seen().contains(REPLICA, 3));
    let next = SyncState::new(MAIL, &[range(1, 4)], &[range(7, 9)], &[range(10, 10)])?;
    for other in [
        SyncScope {
            tenant_id: 18,
            ..MAIL
        },
        SyncScope {
            mailbox_id: 24,
            ..MAIL
        },
        SyncScope {
            folder_id: 6,
            ..MAIL
        },
    ] {
        let foreign = SyncState::new(other, &[], &[], &[])?;
        assert_eq!(
            SyncState::restore(other, &saved, &foreign),
            Err(SyncError::InvalidWatermark(WatermarkError::WrongScope))
        );
    }
    let mut damaged = saved.clone();
    damaged[4] ^= 1;
    for bytes in [&damaged[..], &saved[..saved.len() - 1], &[]] {
        assert_eq!(
            SyncState::restore(MAIL, bytes, &floor),
            Err(SyncError::ResetRequired)
        );
    }
    for (bad, reason) in [
        (floor.clone(), WatermarkError::Replay),
        (
            SyncState::new(MAIL, &[range(2, 5)], &[range(8, 10)], &[])?,
            WatermarkError::CnRegression,
        ),
        (
            SyncState::new(MAIL, &[range(1, 4)], &[range(7, 9)], &[])?,
            WatermarkError::IdRegression,
        ),
    ] {
        assert_eq!(
            state.advance(bad, &[]),
            Err(SyncError::InvalidWatermark(reason))
        );
        assert_eq!(state.checkpoint()?, saved);
    }
    let item = ics::MessageId {
        replica: REPLICA,
        counter: 10,
    };
    let edit = ics::OstChange {
        item,
        operation: ics::OstOperation::Edit,
        base_key: &[7; 17],
        floor_key: &[7; 17],
        current_key: None,
    };
    assert_eq!(
        state.advance(next.clone(), &[edit]),
        Err(SyncError::ConflictDetected {
            item,
            kind: ics::ConflictKind::EditVsDelete
        })
    );
    assert_eq!(state.checkpoint()?, saved);
    let delta = state.advance(next, &[])?;
    assert_eq!(delta.unseen_changes.ranges(), &[range(3, 3)]);
    assert_eq!(delta.added_ids.ranges(), &[range(7, 7)]);
    assert_eq!(delta.removed_ids.ranges(), &[range(10, 10)]);
    assert_eq!(&delta.removed_ids, state.retired_ids());
    assert_eq!(state.id_watermark(REPLICA), Some(10));
    assert_eq!(
        SyncState::restore(MAIL, &state.checkpoint()?, &state)?,
        state
    );
    assert_eq!(
        SyncState::restore(MAIL, &saved, &state),
        Err(SyncError::InvalidWatermark(WatermarkError::FloorMismatch))
    );
    Ok(())
}

#[test]
fn counter_and_membership_budgets_are_independent() {
    let live = [range(1, ics::MAX_IDS - 1)];
    let seen = [range(1, ics::MAX_GLOBCNT)];
    let build = |last| SyncState::new(MAIL, &seen, &live, &[range(ics::MAX_IDS, last)]);
    assert!(build(ics::MAX_IDS).is_ok());
    assert_eq!(build(ics::MAX_IDS + 1), Err(SyncError::TooManyIds));
    assert_eq!(
        SyncState::new(MAIL, &seen, &live, &[range(1, 1)]),
        Err(SyncError::InvalidRange)
    );
    assert_eq!(
        SyncState::new(MAIL, &[range(1, ics::MAX_GLOBCNT + 1)], &[], &[]),
        Err(SyncError::InvalidRange)
    );
    assert_eq!(
        SyncState::new(MAIL, &[range(1, 2), range(2, 3)], &[], &[]),
        Err(SyncError::UnsortedOrOverlapping)
    );
    let sparse: Vec<_> = (0..=ics::MAX_RANGES)
        .map(|i| {
            let n = 2 * i as u64 + 1;
            range(n, n)
        })
        .collect();
    let (at_limit, extra) = sparse.split_at(ics::MAX_RANGES);
    assert!(SyncState::new(MAIL, at_limit, at_limit, &[]).is_ok());
    assert_eq!(
        SyncState::new(MAIL, &sparse, &[], &[]),
        Err(SyncError::TooManyRanges)
    );
    assert_eq!(
        SyncState::new(MAIL, &[], at_limit, extra),
        Err(SyncError::TooManyRanges)
    );
}

const DISPLAY_NAME: u32 = 0x3001_001f;
const SEGMENT: &str = "Team";

fn frame<T>(body: T) -> Frame<'static, T> {
    Frame {
        body,
        auxiliary: vec![],
    }
}

fn entry(name: &str) -> DirectoryEntry<'static> {
    DirectoryEntry {
        abp_id: DIRECTORY.abp_id,
        hidden_from_gal: false,
        row: Row {
            tenant_id: DIRECTORY.tenant_id,
            abp_segment: SEGMENT,
            values: vec![Value::Unicode(name.into())],
        },
    }
}

fn bound() -> (
    SessionContext<'static>,
    SessionHandle<'static>,
    SessionHandle<'static>,
) {
    let ctx = SessionContext::new(MAIL.tenant_id, SEGMENT, [1; 16])
        .unwrap()
        .with_principal(ACTIVE);
    let mut client = SessionHandle::new(ctx);
    let mut server = SessionHandle::new(ctx);
    let bind = frame(Request::Bind {
        flags: 0,
        state: None,
    });
    let bytes = client.encode_request(ctx, &bind).unwrap();
    assert_eq!(
        server
            .parse_request(ctx, RequestType::Bind, &bytes)
            .unwrap(),
        bind
    );
    let reply = frame(Response::Bind {
        error_code: 0,
        server_guid: [2; 16],
    });
    let bytes = server.encode_response(ctx, &reply).unwrap();
    assert_eq!(client.parse_response(ctx, &bytes).unwrap(), reply);
    (ctx, client, server)
}

fn query(row_count: u32) -> Frame<'static, Request> {
    frame(Request::QueryRows {
        flags: 0,
        state: None,
        explicit_table: Some(vec![42]),
        row_count,
        columns: Some(vec![DISPLAY_NAME]),
    })
}

#[test]
fn segment_bytes_and_name_counts_are_bounded_before_lookup() -> Result<(), nspi::Error> {
    let segment = "a".repeat(nspi::MAX_SEGMENT_BYTES);
    let session = [1; 16];
    let ctx = SessionContext::new(MAIL.tenant_id, &segment, session)?;
    assert_eq!(ctx.abp_segment(), segment);
    for invalid in ["", "*", "Team ", &format!("{segment}x")] {
        assert!(matches!(
            SessionContext::new(MAIL.tenant_id, invalid, session),
            Err(nspi::Error::InvalidScope)
        ));
    }
    let (ctx, mut client, mut server) = bound();
    let resolve = |count| {
        frame(Request::ResolveNames {
            reserved: 0,
            state: None,
            columns: None,
            names: vec!["Alice".into(); count],
        })
    };
    assert_eq!(
        client.encode_request(ctx, &resolve(nspi::MAX_NAMES + 1)),
        Err(nspi::Error::LimitExceeded)
    );
    let request = resolve(nspi::MAX_NAMES);
    let bytes = client.encode_request(ctx, &request)?;
    assert_eq!(
        server.parse_request(ctx, RequestType::ResolveNames, &bytes)?,
        request
    );
    assert_eq!(
        server.encode_lookup(ctx, vec![], vec![], 0),
        Err(nspi::Error::InvalidRow)
    );
    let misses = (0..nspi::MAX_NAMES).map(|_| None).collect();
    let bytes = server.encode_lookup(ctx, vec![], misses, 0)?;
    assert!(matches!(
        client.parse_response(ctx, &bytes)?.body,
        Response::ResolveNames { minimal_ids: Some(ids), .. } if ids == vec![0; nspi::MAX_NAMES]
    ));
    Ok(())
}

#[test]
fn query_bounds_apply_before_filtering_and_preserve_the_exchange() -> Result<(), nspi::Error> {
    let (ctx, mut client, mut server) = bound();
    let max = u32::try_from(nspi::MAX_ROWS).unwrap();
    let limit = nspi::Error::LimitExceeded;
    assert_eq!(client.encode_request(ctx, &query(max + 1)), Err(limit));
    let bytes = client.encode_request(ctx, &query(max))?;
    assert_eq!(
        server.parse_request(
            ctx,
            RequestType::QueryRows,
            &vec![0; nspi::MAX_FRAME_BYTES + 1]
        ),
        Err(limit)
    );
    assert_eq!(
        server.parse_request(ctx, RequestType::QueryRows, &bytes)?,
        query(max)
    );
    // The explicit table contains only one MID, even though the page allows more.
    assert_eq!(
        server.encode_lookup(ctx, vec![DISPLAY_NAME], vec![Some(entry("Alice")), None], 0),
        Err(limit)
    );
    assert_eq!(
        server.encode_lookup(ctx, vec![DISPLAY_NAME; nspi::MAX_COLUMNS + 1], vec![], 0),
        Err(limit)
    );
    let plain = frame(Response::QueryRows {
        error_code: 0,
        state: None,
        rows: None,
    });
    assert_eq!(
        server.encode_response(ctx, &plain),
        Err(nspi::Error::InvalidScope)
    );
    let reply = server.encode_lookup(ctx, vec![DISPLAY_NAME], vec![Some(entry("Alice"))], 0)?;
    assert_eq!(
        client.parse_response(ctx, &reply[..reply.len() - 1]),
        Err(nspi::Error::Truncated)
    );
    assert_eq!(
        client.parse_response(ctx, &reply)?.body,
        Response::QueryRows {
            error_code: 0,
            state: None,
            rows: Some(nspi::RowSet {
                columns: vec![DISPLAY_NAME],
                rows: vec![entry("Alice").row]
            }),
        }
    );
    Ok(())
}

// Each fixture is a 3.2 envelope, one block header and four payload bytes.
// The decoder callback supplies the corresponding synthetic book and CRC.
const FIRST: [u32; 12] = [3, 2, 32, 12, 16, 11, 22, 4, 16, 12, 22, 42];
const SECOND: [u32; 12] = [3, 2, 32, 16, 20, 22, 33, 4, 20, 16, 33, 43];
const BASE: CachedBook<'static> = CachedBook {
    scope: DIRECTORY,
    oal_id: "team",
    revision: Revision {
        seq: 1,
        size: 12,
        crc: 11,
    },
    bytes: b"directory: A",
};
const MIDDLE: &[u8] = b"directory: Alice";
const FINAL: &[u8] = b"directory: Alice Lin";
const MIDDLE_REVISION: Revision = Revision {
    seq: 2,
    size: 16,
    crc: 22,
};
const FULL_SHA: &str = "cd00e292c5970d3c5e2f0ffa5171e555bc46bfc4faddfb4a418b6840b86e79a3";
const FIRST_SHA: &str = "eff0508f6f9a3b477d9e63c260d0ed295f30e2024d49b55de162a260d4f5b80e";
const SECOND_SHA: &str = "2353c86b9a56c3176551bd768c9d70bf8d3ed397677d093ce98271a68e36170d";
const BASE_SHA: &str = "271c6b13c4136c2c88e86090a0069112ee206a902a38a51b87ddb3b9c9a6b9de";
const MIDDLE_SHA: &str = "108b0cfd307d250905dc30bf72d8c2f6ff0618329f81d2701b68eda68bc0a16c";
const FINAL_SHA: &str = "d7afccdb570ea6502c1c04e0fb06d44c65ab16c75e8d5d61f5961cea92d11684";

fn xml() -> String {
    format!(
        "<OAB><OAL id='team' dn='/o=Team' name='Team'>\
         <Full seq='3' ver='32' size='100' uncompressedsize='20' SHA='{FULL_SHA}'>full.lzx</Full>\
         <Diff seq='2' ver='32' size='48' uncompressedsize='16' SHA='{FIRST_SHA}'>2.binpatch</Diff>\
         <Diff seq='3' ver='32' size='48' uncompressedsize='20' SHA='{SECOND_SHA}'>3&amp;x.binpatch</Diff>\
         </OAL></OAB>"
    )
}

fn book() -> oab::VerifiedManifest {
    verify_manifest(xml().as_bytes(), DIRECTORY, ACTIVE).unwrap()
}

fn plans(book: &oab::VerifiedManifest) -> (patch::File<'_>, Vec<patch::File<'_>>) {
    let Plan::Full(full) = book.plan(ACTIVE, None).unwrap() else {
        panic!("expected a full download for a cold cache")
    };
    let Plan::Incremental(files) = book.plan(ACTIVE, Some(BASE)).unwrap() else {
        panic!("expected an incremental download from revision 1")
    };
    assert!(files
        .iter()
        .map(|file| (file.seq, file.filename))
        .eq([(2, "2.binpatch"), (3, "3&x.binpatch")]));
    (full, files)
}

fn wire(words: [u32; 12]) -> Vec<u8> {
    words.into_iter().flat_map(u32::to_le_bytes).collect()
}

fn sha256(hex: &str) -> [u8; 32] {
    let Digest::Sha256(value) = Digest::from_hex(hex).unwrap() else {
        panic!("expected a SHA-256 fixture")
    };
    value
}

// The crate delegates hashing to its caller. Only the exact byte strings
// registered by a test have a digest. Unknown inputs fail closed.
struct Hashes<'a>(Vec<(&'a [u8], &'static str)>);

impl DigestProvider for Hashes<'_> {
    fn sha1(&self, _: &[u8]) -> Option<[u8; 20]> {
        panic!("the strict manifest must never request SHA-1")
    }

    fn sha256(&self, bytes: &[u8]) -> Option<[u8; 32]> {
        self.0
            .iter()
            .find_map(|&(input, hex)| (input == bytes).then(|| sha256(hex)))
    }
}

fn downloads<'a>(first: &'a [u8], second: &'a [u8]) -> Hashes<'a> {
    Hashes(vec![
        (&[0; 100], FULL_SHA),
        (first, FIRST_SHA),
        (second, SECOND_SHA),
        (BASE.bytes, BASE_SHA),
        (MIDDLE, MIDDLE_SHA),
        (FINAL, FINAL_SHA),
    ])
}

fn patches<'a>(first: &'a [u8], second: &'a [u8]) -> [BinPatch<'a>; 2] {
    [
        BinPatch {
            base_seq: 1,
            target_seq: 2,
            url: "/OAB/17/9/2.binpatch",
            bytes: first,
            parent_sha256: sha256(BASE_SHA),
            patched_sha256: sha256(MIDDLE_SHA),
        },
        BinPatch {
            base_seq: 2,
            target_seq: 3,
            url: "/OAB/17/9/3&x.binpatch",
            bytes: second,
            parent_sha256: sha256(MIDDLE_SHA),
            patched_sha256: sha256(FINAL_SHA),
        },
    ]
}

fn decode(parent: &[u8], bytes: &[u8], output: &mut [u8]) -> Option<(usize, u32)> {
    let (book, crc) = if parent == BASE.bytes && bytes == wire(FIRST).as_slice() {
        (MIDDLE, 22)
    } else if parent == MIDDLE && bytes == wire(SECOND).as_slice() {
        (FINAL, 33)
    } else {
        return None;
    };
    output.copy_from_slice(book);
    Some((output.len(), crc))
}

#[test]
fn scoped_names_match_the_verified_offline_refresh() {
    let (ctx, mut client, mut server) = bound();
    let request = frame(Request::ResolveNames {
        reserved: 0,
        state: None,
        columns: Some(vec![DISPLAY_NAME]),
        names: [
            "Hidden",
            "Other tenant",
            "Alice Lin",
            "Other policy",
            "Other segment",
            "Missing",
        ]
        .into_iter()
        .map(String::from)
        .collect(),
    });
    let bytes = client.encode_request(ctx, &request).unwrap();
    assert_eq!(
        server
            .parse_request(ctx, RequestType::ResolveNames, &bytes)
            .unwrap(),
        request
    );
    let mut hidden = entry("Hidden");
    hidden.hidden_from_gal = true;
    let mut foreign = entry("Other tenant");
    foreign.row.tenant_id += 1;
    let mut other_policy = entry("Other policy");
    other_policy.abp_id += 1;
    let mut other_segment = entry("Other segment");
    other_segment.row.abp_segment = "Elsewhere";
    let candidates = vec![
        Some(hidden),
        Some(foreign),
        Some(entry("Alice Lin")),
        Some(other_policy),
        Some(other_segment),
        None,
    ];
    let reply = server
        .encode_lookup(ctx, vec![DISPLAY_NAME], candidates, 1252)
        .unwrap();
    let resolved = client.parse_response(ctx, &reply).unwrap();

    let manifest = book();
    let first = wire(FIRST);
    let second = wire(SECOND);
    let hashes = downloads(&first, &second);
    let (full, _) = plans(&manifest);
    assert_eq!(full.verify_download(&[0; 100], &hashes), Ok(()));
    assert_eq!(
        full.verify_download(&[0; 99], &hashes),
        Err(PatchError::InvalidSize)
    );
    let (revision, bytes) = manifest
        .verify_incremental(ACTIVE, BASE, &patches(&first, &second), &hashes, decode)
        .unwrap();
    assert_eq!(
        revision,
        Revision {
            seq: 3,
            size: 20,
            crc: 33
        }
    );
    assert_eq!(bytes, FINAL);
    let updated = CachedBook {
        revision,
        bytes: &bytes,
        ..BASE
    };
    assert_eq!(manifest.plan(ACTIVE, Some(updated)), Ok(Plan::Current));
    let name = std::str::from_utf8(bytes.strip_prefix(b"directory: ").unwrap()).unwrap();
    assert_eq!(
        resolved.body,
        Response::ResolveNames {
            error_code: 0,
            code_page: 1252,
            minimal_ids: Some(vec![0, 0, 2, 0, 0, 0]),
            rows: Some(nspi::RowSet {
                columns: vec![DISPLAY_NAME],
                rows: vec![entry(name).row]
            }),
        }
    );
}

#[test]
fn mailbox_floor_and_directory_authority_have_distinct_scopes() {
    let floor = SyncState::new(MAIL, &[range(1, 2)], &[range(1, 1)], &[]).unwrap();
    let saved = floor.checkpoint().unwrap();
    let manifest = book();
    for principal in [
        DirectoryPrincipal::Active(Scope {
            tenant_id: 18,
            ..DIRECTORY
        }),
        DirectoryPrincipal::Active(Scope {
            abp_id: 10,
            ..DIRECTORY
        }),
        DirectoryPrincipal::Disabled,
        DirectoryPrincipal::Revoked,
    ] {
        let (ctx, mut client, mut server) = bound();
        let bytes = client.encode_request(ctx, &query(1)).unwrap();
        server
            .parse_request(ctx, RequestType::QueryRows, &bytes)
            .unwrap();
        // A policy change within a tenant invalidates the directory binding
        // even when the authorized mailbox can still resume its checkpoint.
        let mut changed = ctx.with_principal(principal);
        if let Some(scope) = principal.scope() {
            changed = SessionContext::new(scope.tenant_id, SEGMENT, [1; 16])
                .unwrap()
                .with_principal(principal);
            let mail = SyncScope {
                tenant_id: changed.tenant_id(),
                ..MAIL
            };
            let restored = SyncState::restore(mail, &saved, &floor);
            if mail == MAIL {
                assert_eq!(restored.unwrap(), floor);
            } else {
                assert_eq!(
                    restored,
                    Err(SyncError::InvalidWatermark(WatermarkError::WrongScope))
                );
            }
        }
        assert_eq!(
            server.encode_lookup(changed, vec![DISPLAY_NAME], vec![Some(entry("Alice"))], 0),
            Err(nspi::Error::InvalidSession)
        );
        if principal.scope().is_none() {
            assert_eq!(
                server.encode_lookup(ctx, vec![], vec![], 0),
                Err(nspi::Error::InvalidSession)
            );
        }
        assert_eq!(
            verify_manifest(b"invalid", DIRECTORY, principal).unwrap_err(),
            DENIED
        );
        assert_eq!(manifest.plan(principal, Some(BASE)), Err(DENIED));
        assert_eq!(
            manifest.verify_incremental(principal, BASE, &[], &Hashes(vec![]), decode),
            Err(DENIED)
        );
    }
    for cache in [
        CachedBook {
            oal_id: "another",
            ..BASE
        },
        CachedBook {
            scope: Scope {
                abp_id: 10,
                ..DIRECTORY
            },
            ..BASE
        },
    ] {
        assert_eq!(manifest.plan(ACTIVE, Some(cache)), Err(DENIED));
    }
}

#[test]
fn resumed_refresh_checks_the_size_of_the_cached_revision() {
    let manifest = book();
    // Revision 1 is a 12-byte parent preceding the retained history.
    let (_, files) = plans(&manifest);
    let middle = CachedBook {
        bytes: MIDDLE,
        revision: MIDDLE_REVISION,
        ..BASE
    };
    assert_eq!(
        manifest.plan(ACTIVE, Some(middle)),
        Ok(Plan::Incremental(vec![files[1]]))
    );

    // Diff 2 produced 16 bytes. Even without a retained Diff for revision 1,
    // its source must fit the 12-byte OAB_HDR required by Manifest::next_patch.
    for (seq, bytes) in [
        (2, BASE.bytes),
        (2, FINAL),
        (1, &BASE.bytes[..11]),
        (1, &BASE.bytes[..0]),
    ] {
        let cache = CachedBook {
            revision: Revision {
                seq,
                size: u32::try_from(bytes.len()).unwrap(),
                ..BASE.revision
            },
            bytes,
            ..BASE
        };
        assert_eq!(
            manifest.plan(ACTIVE, Some(cache)),
            Err(BookError::FallbackToFullOab),
            "revision {seq}, {} bytes",
            bytes.len()
        );
    }
}

#[test]
fn manifest_plans_match_for_uppercase_and_lowercase_sha256() {
    let doc = xml().replace(FIRST_SHA, &FIRST_SHA.to_ascii_uppercase());
    let uppercase = verify_manifest(doc.as_bytes(), DIRECTORY, ACTIVE).unwrap();
    assert_eq!(plans(&uppercase), plans(&book()));
}

#[test]
fn manifest_rejects_ambiguous_downloads_and_broken_history() {
    let doc = xml();
    for (invalid, expected) in [
        (format!("<!DOCTYPE OAB>{doc}"), BookError::ForbiddenMarkup),
        (format!("{doc}<OAB/>"), BookError::InvalidXml),
        (doc.replace("seq='2'", "seq='02'"), BookError::InvalidNumber),
        (
            doc.replace("seq='2'", "seq='3'"),
            BookError::FallbackToFullOab,
        ),
        (
            doc.replace("2.binpatch", "../2.binpatch"),
            PatchError::InvalidFilename.into(),
        ),
        (
            doc.replace("2.binpatch", "FULL.LZX"),
            PatchError::InvalidFilename.into(),
        ),
        (
            doc.replace(FIRST_SHA, &FIRST_SHA[..40]),
            PatchError::InvalidDigest.into(),
        ),
        (
            doc.replace(
                "size='100'",
                &format!("size='{}'", patch::MAX_FILE_BYTES + 1),
            ),
            PatchError::LimitExceeded.into(),
        ),
        (
            doc.replace("uncompressedsize='16'", "uncompressedsize='4801'"),
            PatchError::ExpansionLimit.into(),
        ),
        (
            " ".repeat(oab::MAX_MANIFEST_BYTES + 1),
            PatchError::LimitExceeded.into(),
        ),
    ] {
        assert_eq!(
            verify_manifest(invalid.as_bytes(), DIRECTORY, ACTIVE).unwrap_err(),
            expected
        );
    }
    let tie = doc.replace("size='100'", "size='96'");
    let manifest = verify_manifest(tie.as_bytes(), DIRECTORY, ACTIVE).unwrap();
    assert!(matches!(
        manifest.plan(ACTIVE, Some(BASE)),
        Ok(Plan::Full(_))
    ));
    let ahead = CachedBook {
        revision: Revision {
            seq: 4,
            ..BASE.revision
        },
        ..BASE
    };
    assert_eq!(
        manifest.plan(ACTIVE, Some(ahead)),
        Err(PatchError::InvalidSequence.into())
    );
    assert_eq!(
        manifest.verify_incremental(ACTIVE, ahead, &[], &Hashes(vec![]), decode),
        Err(PatchError::InvalidSequence.into())
    );
}

#[test]
fn failed_second_patch_never_returns_a_partial_book() {
    let manifest = book();
    let first = wire(FIRST);
    let second = wire(SECOND);
    let mut damaged = second.clone();
    damaged[44] ^= 1; // Low byte of the little-endian payload word.
    let mut hashes = downloads(&first, &second);
    hashes.0.push((
        &damaged,
        "3ca16cf7aac2519e04f72868e6e2162b5c4779de2b67e63fea84813541be7798",
    ));
    let [start, end] = patches(&first, &second);
    let fallback = BookError::FallbackToFullOab;
    assert_eq!(
        manifest.verify_incremental(ACTIVE, BASE, &[start], &hashes, decode),
        Err(fallback)
    );
    let (_, files) = plans(&manifest);
    assert_eq!(
        files[1].verify_download(&damaged, &hashes),
        Err(PatchError::DigestMismatch)
    );
    for (bad, expected, calls) in [
        (
            BinPatch {
                url: "/OAB/17/10/3&x.binpatch",
                ..end
            },
            DENIED,
            1,
        ),
        (
            BinPatch {
                url: "/OAB/17/9/2.binpatch",
                ..end
            },
            DENIED,
            1,
        ),
        (BinPatch { base_seq: 1, ..end }, fallback, 1),
        (
            BinPatch {
                parent_sha256: sha256(BASE_SHA),
                ..end
            },
            fallback,
            1,
        ),
        (
            BinPatch {
                bytes: &damaged,
                ..end
            },
            fallback,
            1,
        ),
        (
            BinPatch {
                bytes: &second[..47],
                ..end
            },
            fallback,
            1,
        ),
        (
            BinPatch {
                patched_sha256: sha256(MIDDLE_SHA),
                ..end
            },
            fallback,
            2,
        ),
    ] {
        let mut decoded = 0;
        let result = manifest.verify_incremental(
            ACTIVE,
            BASE,
            &[start, bad],
            &hashes,
            |parent, bytes, out| {
                decoded += 1;
                decode(parent, bytes, out)
            },
        );
        assert_eq!(result, Err(expected));
        assert_eq!(decoded, calls);
    }
    let middle = CachedBook {
        bytes: MIDDLE,
        revision: MIDDLE_REVISION,
        ..BASE
    };
    for reported in [None, Some((19, 33)), Some((20, 34))] {
        let result =
            manifest.verify_incremental(ACTIVE, middle, &[end], &hashes, |parent, bytes, out| {
                // Keep the bytes correct to isolate the decoder's length and CRC.
                assert_eq!(decode(parent, bytes, out), Some((20, 33)));
                reported
            });
        assert_eq!(result, Err(fallback));
    }
    assert_eq!(
        manifest
            .verify_incremental(ACTIVE, middle, &[end], &hashes, decode)
            .unwrap()
            .1,
        FINAL
    );
}

#[test]
fn binary_patch_checks_the_bound_url_source_and_block_budgets() {
    let publication = book();
    let (full, files) = plans(&publication);
    let manifest = Manifest {
        scope: DIRECTORY,
        id: BASE.oal_id,
        dn: "/o=Team",
        name: "Team",
        full,
        diffs: &files,
    };
    let url = "/OAB/17/9/2.binpatch";
    let base = BASE.revision;
    for wrong in [
        "/OAB/18/9/2.binpatch",
        "/OAB/17/9/3&x.binpatch",
        "/OAB/17/9/2.binpatch?x",
    ] {
        assert_eq!(
            manifest.next_patch(DIRECTORY, base, wrong),
            Err(PatchError::WrongScope)
        );
    }
    // Model separately published malformed envelopes. Pin the provider to
    // each exact input so the tests reach framing after the digest check.
    let verify = |words| {
        let bytes = wire(words);
        let pinned = Hashes(vec![(&bytes, FIRST_SHA)]);
        manifest.verify_patch(DIRECTORY, base, url, &bytes, &pinned)
    };
    assert_eq!(verify(FIRST), Ok(MIDDLE_REVISION));
    for (word, value, error) in [
        (1, 1, PatchError::InvalidVersion),
        (2, 0, PatchError::InvalidBlock),
        (3, 13, PatchError::WrongSource),
        (4, 17, PatchError::InvalidSize),
        (5, 12, PatchError::WrongSource),
        (7, 5, PatchError::Truncated),
        (7, 3, PatchError::InvalidSize),
        (8, 33, PatchError::InvalidBlock),
        (9, 13, PatchError::InvalidSize),
    ] {
        let mut words = FIRST;
        words[word] = value;
        assert_eq!(verify(words), Err(error), "envelope word {word}");
    }

    // Four bytes of payload pay for expansion. Header bytes do not count.
    for size in [400, 401] {
        let mut diffs = files.clone();
        diffs[0].uncompressed_size = size;
        let manifest = Manifest {
            diffs: &diffs,
            ..manifest
        };
        let bytes = wire([3, 2, 512, 12, size, 11, 22, 4, size, 12, 22, 42]);
        let pinned = Hashes(vec![(&bytes, FIRST_SHA)]);
        let result = manifest.verify_patch(DIRECTORY, base, url, &bytes, &pinned);
        if size == 400 {
            assert_eq!(
                result,
                Ok(Revision {
                    seq: 2,
                    size,
                    crc: 22
                })
            );
        } else {
            assert_eq!(result, Err(PatchError::ExpansionLimit));
        }
    }
}

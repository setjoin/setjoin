//! OAB differential framing and cache verification, and MAPI notification delivery.
//! The host supplies digests and a bounded decoder. The wire crate owns admission.

use setjoin_http_wire::mapi_http::Frame;
use setjoin_http_wire::mapi_notification::{
    self as notify, Error as NotifyError, Event, Location, NotificationWaitResponse,
    PendingNotifications, Properties, RopNotify, RopRegisterNotification, Session, Target,
    MAX_PENDING_PER_HANDLE, MAX_PROPERTY_TAGS, OBJECT_MODIFIED, OBJECT_MOVED,
};
use setjoin_http_wire::mapi_nspi::DirectoryPrincipal;
use setjoin_http_wire::oab_binpatch::{
    Digest, DigestProvider, Error as PatchError, File, Manifest, Revision, Scope, MAX_FILE_BYTES,
    VERSION,
};
use setjoin_http_wire::oab_manifest_verifier::{
    verify_manifest, BinPatch, CachedBook, Error as BookError, Plan, VerifiedManifest,
};

const SCOPE: Scope = Scope {
    tenant_id: 31,
    abp_id: 5,
};
const ACTIVE: DirectoryPrincipal = DirectoryPrincipal::Active(SCOPE);
const URL: &str = "/OAB/31/5/8.binpatch";
const CACHE: CachedBook<'static> = CachedBook {
    scope: SCOPE,
    oal_id: "staff",
    revision: Revision {
        seq: 7,
        size: 16,
        crc: 11,
    },
    bytes: &[b'A'; 16],
};
const TARGET: Revision = Revision {
    seq: 8,
    size: 112,
    crc: 22,
};

// Only the exact registered byte strings have a digest. The framing tests
// pin one input at a time, while the cache tests use SHA-256 known answers.
struct FixtureHashes<'a, const N: usize>([(&'a [u8], [u8; 32]); N]);

impl<const N: usize> DigestProvider for FixtureHashes<'_, N> {
    fn sha1(&self, _: &[u8]) -> Option<[u8; 20]> {
        panic!("unexpected SHA-1 request")
    }

    fn sha256(&self, bytes: &[u8]) -> Option<[u8; 32]> {
        self.0
            .iter()
            .find_map(|&(input, digest)| (input == bytes).then_some(digest))
    }
}

fn words(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|word| word.to_le_bytes()).collect()
}

fn two_blocks(first_size: u32, second: [u32; 4]) -> Vec<u8> {
    let mut bytes = words(&[3, 2, 128, 16, 112, 11, 22]);
    bytes.extend(words(&[2, first_size, 8, 33]));
    bytes.extend([33, 34]);
    // The second header is unaligned. There is no padding between blocks.
    bytes.extend(words(&second));
    bytes.push(35);
    bytes
}

fn verify_framing(bytes: &[u8], size: u32) -> Result<Revision, PatchError> {
    let diff = File {
        filename: "8.binpatch",
        seq: 8,
        ver: VERSION,
        size: u32::try_from(bytes.len()).unwrap(),
        uncompressed_size: size,
        sha: Digest::Sha256([1; 32]),
    };
    let manifest = Manifest {
        scope: SCOPE,
        id: CACHE.oal_id,
        dn: "/o=Staff",
        name: "Staff",
        full: File {
            filename: "full.lzx",
            size: size.max(128),
            sha: Digest::Sha256([2; 32]),
            ..diff
        },
        diffs: &[diff],
    };
    let hashes = FixtureHashes([(bytes, [1; 32])]);
    manifest.verify_patch(SCOPE, CACHE.revision, URL, bytes, &hashes)
}

#[test]
fn second_block_has_its_own_expansion_limit_and_shares_remaining_byte_budgets() {
    let valid = two_blocks(12, [1, 100, 8, 44]);
    assert_eq!(verify_framing(&valid, 112), Ok(TARGET));
    // An encoded block at the 32 MiB cap still needs its payload.
    let block_cap = 32 << 20;
    for (first, second, error) in [
        // The total still fits and the first block has spare expansion capacity.
        (11, [1, 101, 8, 44], PatchError::ExpansionLimit),
        (12, [1, 100, 9, 44], PatchError::InvalidSize),
        (13, [1, 100, 8, 44], PatchError::InvalidSize),
        (12, [1, 99, 8, 44], PatchError::Truncated),
        (12, [2, 100, 8, 44], PatchError::Truncated),
        (12, [1, 100, 129, 44], PatchError::InvalidBlock),
        (12, [block_cap, 100, 8, 44], PatchError::Truncated),
        (12, [block_cap + 1, 100, 8, 44], PatchError::InvalidBlock),
        (12, [0, 100, 8, 44], PatchError::InvalidSize),
    ] {
        assert_eq!(
            verify_framing(&two_blocks(first, second), 112),
            Err(error),
            "first size {first}, second header {second:?}"
        );
    }
    // Re-pin each shorter download to exercise the reader past the size and digest gates.
    for end in 46..valid.len() {
        assert_eq!(
            verify_framing(&valid[..end], 112),
            Err(PatchError::Truncated),
            "end {end}"
        );
    }
    let mut padded = valid;
    padded.push(0);
    assert_eq!(verify_framing(&padded, 112), Err(PatchError::InvalidSize));
}

#[test]
fn block_count_is_bounded_even_when_every_payload_is_one_byte() {
    let mut block = words(&[1, 1, 0, 0]);
    block.push(7);
    for count in [65_536_u32, 65_537] {
        let mut bytes = words(&[3, 2, 1, 16, count, 11, 22]);
        bytes.extend(block.repeat(usize::try_from(count).unwrap()));
        let result = verify_framing(&bytes, count);
        if count == 65_536 {
            assert_eq!(
                result,
                Ok(Revision {
                    size: count,
                    ..TARGET
                })
            );
        } else {
            assert_eq!(result, Err(PatchError::LimitExceeded));
        }
    }
}

const FULL_SHA: &str = "38723a2e5e8a17aa7950dc008209944e898f69a7bd10a23c839d341e935fd5ca";
const WIRE_SHA: &str = "5363da919a8d51798980ecd4f4e4861dd365a6257aebe9fabdce4524b17acbad";
const BASE_SHA: &str = "991204fba2b6216d476282d375ab88d20e6108d109aecded97ef424ddd114706";
const TARGET_SHA: &str = "48c9c849759da6799420eab92cdb4f0aea21bb741e12237afaee4877d577d3de";

fn sha(hex: &str) -> [u8; 32] {
    let Digest::Sha256(value) = Digest::from_hex(hex).unwrap() else {
        panic!("expected a SHA-256 fixture")
    };
    value
}

fn publication() -> VerifiedManifest {
    let xml = format!(
        "<OAB><OAL id='staff' dn='/o=Staff' name='Staff'>\
         <Full seq='8' ver='32' size='128' uncompressedsize='112' SHA='{FULL_SHA}'>full.lzx</Full>\
         <Diff seq='8' ver='32' size='63' uncompressedsize='112' SHA='{WIRE_SHA}'>8.binpatch</Diff>\
         </OAL></OAB>"
    );
    verify_manifest(xml.as_bytes(), SCOPE, ACTIVE).unwrap()
}

fn patch(bytes: &[u8]) -> BinPatch<'_> {
    BinPatch {
        base_seq: 7,
        target_seq: 8,
        parent_sha256: sha(BASE_SHA),
        patched_sha256: sha(TARGET_SHA),
        url: URL,
        bytes,
    }
}

#[test]
fn cache_and_wire_tampering_stop_before_decode_and_scope_denial_is_final() {
    let book = publication();
    let wire = two_blocks(12, [1, 100, 8, 44]);
    let mut damaged = wire.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let stale = CachedBook {
        bytes: &[b'@'; 16],
        ..CACHE
    };
    let hashes = FixtureHashes([
        (CACHE.bytes, sha(BASE_SHA)),
        (
            stale.bytes,
            sha("ab14c52c7c67347827bcade42ec8b7469027573349849f360cd8024b1cc4f0e2"),
        ),
        (&wire, sha(WIRE_SHA)),
        (
            &damaged,
            sha("f7ae7a2ac1e3c43dbbcfc0d5667cfcc55e73190096297f9d0eb1fa2263ab5300"),
        ),
    ]);
    let Plan::Incremental(files) = book.plan(ACTIVE, Some(CACHE)).unwrap() else {
        panic!("expected one differential download")
    };
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].verify_download(&wire, &hashes), Ok(()));
    assert_eq!(
        files[0].verify_download(&damaged, &hashes),
        Err(PatchError::DigestMismatch)
    );
    assert_eq!(
        files[0].verify_download(&wire, &FixtureHashes([])),
        Err(PatchError::DigestUnavailable)
    );

    let good = patch(&wire);
    let foreign = BinPatch {
        url: "/OAB/31/6/8.binpatch",
        ..good
    };
    let denied = BookError::InvalidManifest(PatchError::WrongScope);
    let fallback = BookError::FallbackToFullOab;
    for (principal, cache, candidate, expected) in [
        (ACTIVE, stale, good, fallback),
        (ACTIVE, CACHE, patch(&damaged), fallback),
        (ACTIVE, CACHE, patch(&wire[..62]), fallback),
        (ACTIVE, CACHE, foreign, denied),
        (DirectoryPrincipal::Revoked, CACHE, good, denied),
    ] {
        assert_eq!(
            book.verify_incremental(principal, cache, &[candidate], &hashes, |_, _, _| {
                panic!("rejected input reached the decoder")
            }),
            Err(expected)
        );
    }
}

#[test]
fn a_matching_length_and_crc_cannot_publish_changed_output() {
    let book = publication();
    let wire = two_blocks(12, [1, 100, 8, 44]);
    let clean = [b'B'; 112];
    let mut changed = clean;
    changed[111] ^= 1;
    let hashes = FixtureHashes([
        (CACHE.bytes, sha(BASE_SHA)),
        (&wire, sha(WIRE_SHA)),
        (&clean, sha(TARGET_SHA)),
        (
            &changed,
            sha("34a80e89b3e808bf053512fe7009d048f994ac0a86eb10ac210d834baad926db"),
        ),
    ]);
    let verify = |decoded: &[u8]| {
        book.verify_incremental(
            ACTIVE,
            CACHE,
            &[patch(&wire)],
            &hashes,
            |parent, bytes, out| {
                assert_eq!(parent, CACHE.bytes);
                assert_eq!(bytes, wire.as_slice());
                assert_eq!(out.len(), 112);
                out.copy_from_slice(decoded);
                Some((out.len(), 22))
            },
        )
    };
    assert_eq!(verify(&changed), Err(BookError::FallbackToFullOab));
    let (revision, bytes) = verify(&clean).unwrap();
    assert_eq!(revision, TARGET);
    assert_eq!(bytes, clean);
    let refreshed = CachedBook {
        revision,
        bytes: &bytes,
        ..CACHE
    };
    assert_eq!(book.plan(ACTIVE, Some(refreshed)), Ok(Plan::Current));
}

#[test]
fn decoded_chain_budget_is_inclusive_and_charged_only_for_the_requested_suffix() {
    let half = MAX_FILE_BYTES / 2;
    for first in [half, half + 1] {
        let xml = format!(
            "<OAB><OAL id='staff' dn='/o=Staff' name='Staff'>\
             <Full seq='9' ver='32' size='1500000' uncompressedsize='{half}' SHA='{FULL_SHA}'>full.lzx</Full>\
             <Diff seq='7' ver='32' size='63' uncompressedsize='16' SHA='{WIRE_SHA}'>7.binpatch</Diff>\
             <Diff seq='8' ver='32' size='700000' uncompressedsize='{first}' SHA='{WIRE_SHA}'>8.binpatch</Diff>\
             <Diff seq='9' ver='32' size='700000' uncompressedsize='{half}' SHA='{WIRE_SHA}'>9.binpatch</Diff>\
             </OAL></OAB>"
        );
        let book = verify_manifest(xml.as_bytes(), SCOPE, ACTIVE).unwrap();
        let plan = book.plan(ACTIVE, Some(CACHE));
        if first == half {
            assert!(
                matches!(plan, Ok(Plan::Incremental(files)) if files.iter().map(|f| f.seq).eq([8, 9]))
            );
        } else {
            assert_eq!(plan, Err(BookError::FallbackToFullOab));
        }
    }
}

const OWNER: Session = Session {
    mailbox_id: 91,
    session_id: 17,
};
const HANDLE: u32 = 0x0102_0304;

fn subscribe(queue: &mut PendingNotifications, handle: u32) {
    // Register modifications and moves in folder 41, using output index 2.
    let mut bytes = vec![0x29, 7, 0, 2, 0x30, 0, 0];
    bytes.extend(41_u64.to_le_bytes());
    bytes.extend(0_u64.to_le_bytes());
    let registration = RopRegisterNotification::decode(&bytes).unwrap();
    assert_eq!(registration.target, Target::Folder(41));
    assert_eq!(registration.event_mask, OBJECT_MODIFIED | OBJECT_MOVED);
    assert_eq!(registration.encode().unwrap(), bytes);
    queue.register(OWNER, handle, registration).unwrap();
}

fn modified(id: u64) -> Event {
    Event::ObjectModified {
        folder_id: 41,
        message_id: Some(id),
        properties: Properties::Tags(Box::new([0x3001_001f])),
    }
}

fn check_wait(queue: &PendingNotifications, expected: bool) {
    let request = notify::decode_notification_wait(&[0; 8]).unwrap();
    let response = Frame {
        body: NotificationWaitResponse::Result {
            error_code: 0,
            pending: queue.has_pending(OWNER).unwrap(),
        },
        auxiliary: request.auxiliary,
    };
    let bytes = notify::encode_notification_wait_response(&response).unwrap();
    assert_eq!(bytes, words(&[0, 0, u32::from(expected), 0]));
    assert_eq!(
        notify::decode_notification_wait_response(&bytes),
        Ok(response)
    );
}

#[test]
fn waits_preserve_order_and_a_move_out_of_the_folder_breaks_duplicate_coalescing() {
    let mut queue = PendingNotifications::new(OWNER);
    subscribe(&mut queue, HANDLE);
    let old = Location::Message {
        folder_id: 41,
        message_id: 8,
    };
    let moved = Event::ObjectMoved {
        object: Location::Message {
            folder_id: 42,
            message_id: 9,
        },
        old,
    };
    let elsewhere = Event::ObjectModified {
        folder_id: 42,
        message_id: Some(8),
        properties: Properties::TooMany,
    };
    assert_eq!(queue.enqueue(OWNER, HANDLE, elsewhere), Ok(false));
    assert_eq!(
        queue.enqueue(OWNER, HANDLE, Event::ObjectDeleted { object: old }),
        Ok(false)
    );
    check_wait(&queue, false);
    assert_eq!(queue.enqueue(OWNER, HANDLE, modified(7)), Ok(true));
    assert_eq!(queue.enqueue(OWNER, HANDLE, modified(7)), Ok(false));
    assert_eq!(queue.enqueue(OWNER, HANDLE, moved.clone()), Ok(true));
    assert_eq!(queue.enqueue(OWNER, HANDLE, modified(7)), Ok(true));
    for other in [
        Session {
            mailbox_id: 92,
            ..OWNER
        },
        Session {
            session_id: 18,
            ..OWNER
        },
    ] {
        assert_eq!(queue.has_pending(other), Err(NotifyError::WrongSession));
        assert_eq!(queue.pop(other, HANDLE), Err(NotifyError::WrongSession));
        assert_eq!(queue.release(other, HANDLE), Err(NotifyError::WrongSession));
    }
    check_wait(&queue, true);
    for event in [modified(7), moved, modified(7)] {
        check_wait(&queue, true);
        let record = queue.pop(OWNER, HANDLE).unwrap().unwrap();
        let bytes = record.encode().unwrap();
        assert_eq!(&bytes[..6], &[0x2a, 4, 3, 2, 1, 7]);
        assert_eq!(
            RopNotify::decode(&bytes),
            Ok(RopNotify {
                notification_handle: HANDLE,
                logon_id: 7,
                event
            })
        );
    }
    check_wait(&queue, false);
}

#[test]
fn overflow_sends_one_reload_and_reusing_a_released_handle_drops_old_changes() {
    let mut queue = PendingNotifications::new(OWNER);
    subscribe(&mut queue, HANDLE);
    subscribe(&mut queue, HANDLE + 1);
    let limit = u64::try_from(MAX_PENDING_PER_HANDLE).unwrap();
    for id in 1..=limit {
        assert_eq!(queue.enqueue(OWNER, HANDLE, modified(id)), Ok(true));
    }
    assert_eq!(queue.enqueue(OWNER, HANDLE, modified(limit)), Ok(false));
    assert_eq!(
        queue.pop(OWNER, HANDLE).unwrap().unwrap().event,
        modified(1)
    );
    assert_eq!(queue.enqueue(OWNER, HANDLE, modified(limit + 1)), Ok(true));
    assert_eq!(queue.enqueue(OWNER, HANDLE, modified(limit + 2)), Ok(true));
    assert_eq!(queue.enqueue(OWNER, HANDLE, modified(limit + 3)), Ok(false));
    assert_eq!(queue.enqueue(OWNER, HANDLE + 1, modified(3)), Ok(true));
    let reload = queue.pop(OWNER, HANDLE).unwrap().unwrap();
    assert_eq!(reload.event, Event::TableReloadRequired);
    assert_eq!(reload.encode().unwrap(), [0x2a, 4, 3, 2, 1, 7, 0, 1, 9, 0]);
    assert_eq!(queue.pop(OWNER, HANDLE), Ok(None));
    check_wait(&queue, true);
    assert_eq!(queue.enqueue(OWNER, HANDLE, modified(4)), Ok(true));
    queue.release(OWNER, HANDLE).unwrap();
    assert_eq!(queue.pop(OWNER, HANDLE), Err(NotifyError::UnknownHandle));
    subscribe(&mut queue, HANDLE);
    assert_eq!(queue.pop(OWNER, HANDLE), Ok(None));
    assert_eq!(
        queue.pop(OWNER, HANDLE + 1).unwrap().unwrap().event,
        modified(3)
    );
    check_wait(&queue, false);
}

#[test]
fn notification_counts_distinguish_the_sentinel_from_oversize_or_truncated_tags() {
    let mut bytes = vec![0x2a, 4, 3, 2, 1, 7, 0x10, 0x80];
    bytes.extend(41_u64.to_le_bytes());
    bytes.extend(7_u64.to_le_bytes());
    let header_len = bytes.len();
    let limit = u16::try_from(MAX_PROPERTY_TAGS).unwrap();
    bytes.extend(limit.to_le_bytes());
    bytes.extend(words(&[0x3001_001f; MAX_PROPERTY_TAGS]));
    let record = RopNotify::decode(&bytes).unwrap();
    assert_eq!(record.encode().unwrap(), bytes);
    bytes.pop();
    assert_eq!(RopNotify::decode(&bytes), Err(NotifyError::Truncated));
    bytes.truncate(header_len);
    bytes.extend((limit + 1).to_le_bytes());
    assert_eq!(RopNotify::decode(&bytes), Err(NotifyError::LimitExceeded));
    bytes.truncate(header_len);
    bytes.extend(u16::MAX.to_le_bytes());
    assert_eq!(
        RopNotify::decode(&bytes).unwrap().event,
        Event::ObjectModified {
            folder_id: 41,
            message_id: Some(7),
            properties: Properties::TooMany,
        }
    );
    bytes.push(0);
    assert_eq!(RopNotify::decode(&bytes), Err(NotifyError::TrailingBytes));
    assert_eq!(
        notify::decode_notification_wait_response(&words(&[0, 0, 2, 0])),
        Err(NotifyError::InvalidFlags)
    );
}

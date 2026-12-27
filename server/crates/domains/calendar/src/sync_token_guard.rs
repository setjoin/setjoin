//! RFC 6578 collection sync preflight. Resolve live access and a consistent
//! journal snapshot on every REPORT. Tokens convey no authority. Only publish
//! a token once the corresponding read and resource projections have succeeded.
//!
//! The versioned URI authenticates generation, cursor, issue and expiry times.
//! Tenant, collection and DAV kind are implicit authenticated inputs, so even
//! equal numeric calendar and address book IDs cannot exchange tokens.
#![forbid(unsafe_code)]

use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use sha2::{digest::CtOutput, Digest, Sha256};
use std::fmt::Write;

const PREFIX: &str = "https://setjoin.invalid/ns/sync/v1/";
const TAG_BYTES: usize = 43; // Unpadded base64url of the full SHA-256 MAC.
/// Four nonnegative BIGINTs, each followed by a slash, then the tag.
pub const MAX_TOKEN_BYTES: usize = PREFIX.len() + 4 * (19 + 1) + TAG_BYTES;
pub const MAX_PAGE_SIZE: usize = 500;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CollectionKind {
    Calendar,
    AddressBook,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    pub tenant_id: i64,
    pub collection_id: i64,
    pub kind: CollectionKind,
    /// Positive epoch. Change on collection recreation or journal reset.
    pub generation: i64,
    /// Oldest cursor from which a complete delta is still possible, inclusive.
    pub min_cursor: i64,
    /// Current mailbox counter for this datatype, inclusive.
    pub head: i64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SyncError {
    InvalidScope,
    InvalidPolicy,
    InvalidPageSize,
    InvalidToken,
    FutureToken,
    /// Authenticated token with unusable history. Discard the cursor (410 equivalent).
    FullSyncRequired,
    InvalidDelta,
    EncodingFailed,
}

pub struct SyncTokenGuard<'a> {
    snapshot: Snapshot,
    key: &'a [u8; 32],
    now: i64,
    ttl_seconds: i64,
    expires: i64,
}

pub enum SyncPlan<'a> {
    /// An explicitly empty DAV:sync-token requests the initial listing.
    Initial,
    Delta(DeltaPage<'a>),
}

pub struct DeltaPage<'a> {
    guard: &'a SyncTokenGuard<'a>,
    after: i64,
    limit: usize,
}

impl<'a> SyncTokenGuard<'a> {
    /// Use a dedicated, randomly generated server key and trusted Unix seconds.
    /// Build a fresh guard per snapshot, including for initial sync.
    pub fn new(
        snapshot: Snapshot,
        key: &'a [u8; 32],
        now: i64,
        ttl_seconds: i64,
    ) -> Result<Self, SyncError> {
        if snapshot.tenant_id <= 0 || snapshot.collection_id <= 0 || snapshot.generation <= 0 {
            return Err(SyncError::InvalidScope);
        }
        if !(0..=snapshot.head).contains(&snapshot.min_cursor)
            || now < 0
            || ttl_seconds <= 0
            || key == &[0; 32]
        {
            return Err(SyncError::InvalidPolicy);
        }
        let expires = now
            .checked_add(ttl_seconds)
            .ok_or(SyncError::InvalidPolicy)?;
        Ok(Self {
            snapshot,
            key,
            now,
            ttl_seconds,
            expires,
        })
    }

    /// Issue only after a complete snapshot read. For partial deltas use
    /// [DeltaPage::finish] to avoid skipping undelivered changes.
    pub fn snapshot_token(&self) -> Result<String, SyncError> {
        self.issue(self.snapshot.head)
    }

    fn issue(&self, cursor: i64) -> Result<String, SyncError> {
        let mut token = String::new();
        token
            .try_reserve_exact(MAX_TOKEN_BYTES)
            .map_err(|_| SyncError::EncodingFailed)?;
        write!(
            token,
            "{PREFIX}{}/{cursor}/{}/{}",
            self.snapshot.generation, self.now, self.expires
        )
        .map_err(|_| SyncError::EncodingFailed)?;
        let mut tag = [0; TAG_BYTES];
        URL_SAFE_NO_PAD
            .encode_slice(self.mac(&token), &mut tag)
            .map_err(|_| SyncError::EncodingFailed)?;
        token.push('/');
        token.push_str(std::str::from_utf8(&tag).map_err(|_| SyncError::EncodingFailed)?);
        Ok(token)
    }

    // RFC 2104 HMAC-SHA256. The fixed key fits one 64-byte block. Use
    // fixed-width scope fields followed by the exact versioned URI bytes.
    fn mac(&self, signed: &str) -> [u8; 32] {
        let pad = |byte| {
            let mut block = [byte; 64];
            for (slot, k) in block.iter_mut().zip(self.key) {
                *slot ^= k;
            }
            block
        };
        let kind = match self.snapshot.kind {
            CollectionKind::Calendar => b'C',
            CollectionKind::AddressBook => b'A',
        };
        let inner = Sha256::new()
            .chain_update(pad(0x36))
            .chain_update([kind])
            .chain_update(self.snapshot.tenant_id.to_be_bytes())
            .chain_update(self.snapshot.collection_id.to_be_bytes())
            .chain_update(signed.as_bytes())
            .finalize();
        Sha256::new()
            .chain_update(pad(0x5c))
            .chain_update(inner)
            .finalize()
            .into()
    }

    /// Pass the exact element text without trimming or URI normalization.
    /// Reject a missing or duplicate element at the XML boundary.
    pub fn validate(&self, token: &str, page_size: usize) -> Result<SyncPlan<'_>, SyncError> {
        use SyncError::InvalidToken;
        if !(1..=MAX_PAGE_SIZE).contains(&page_size) {
            return Err(SyncError::InvalidPageSize);
        }
        if token.is_empty() {
            return Ok(SyncPlan::Initial);
        }
        if token.len() > MAX_TOKEN_BYTES || !token.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(InvalidToken);
        }
        let (signed, encoded) = token.rsplit_once('/').ok_or(InvalidToken)?;
        let fields = signed.strip_prefix(PREFIX).ok_or(InvalidToken)?;
        let mut tag = [0; 32];
        if encoded.len() != TAG_BYTES
            || URL_SAFE_NO_PAD.decode_slice(encoded, &mut tag) != Ok(tag.len())
            || CtOutput::<Sha256>::new(tag.into()) != CtOutput::new(self.mac(signed).into())
        {
            return Err(InvalidToken);
        }

        let mut parts = fields.split('/');
        let mut number = || {
            let raw = parts.next().ok_or(InvalidToken)?;
            if (raw.len() > 1 && raw.starts_with('0')) || !raw.bytes().all(|b| b.is_ascii_digit()) {
                return Err(InvalidToken);
            }
            raw.parse::<i64>().map_err(|_| InvalidToken)
        };
        let generation = number()?;
        let cursor = number()?;
        let issued = number()?;
        let expires = number()?;
        if parts.next().is_some() || generation == 0 || expires <= issued {
            return Err(InvalidToken);
        }
        let age = self.now.checked_sub(issued).ok_or(InvalidToken)?;
        if age < 0 {
            return Err(SyncError::FutureToken);
        }
        // A new generation may have restarted its counter at zero.
        if generation != self.snapshot.generation {
            return Err(SyncError::FullSyncRequired);
        }
        if cursor > self.snapshot.head {
            return Err(SyncError::FutureToken);
        }
        // Enforce both the original expiry and any subsequent TTL reduction.
        if self.now >= expires || age >= self.ttl_seconds || cursor < self.snapshot.min_cursor {
            return Err(SyncError::FullSyncRequired);
        }
        Ok(SyncPlan::Delta(DeltaPage {
            guard: self,
            after: cursor,
            limit: page_size,
        }))
    }
}

impl DeltaPage<'_> {
    /// Exclusive lower bound for the authorized journal read.
    pub fn after(&self) -> i64 {
        self.after
    }

    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Supply ordered change sequences from a successful read, keeping all
    /// changes at one sequence together. Only a complete read can advance to
    /// the head across gaps caused by changes in other collections.
    pub fn finish(self, sequences: &[i64], has_more: bool) -> Result<String, SyncError> {
        if sequences.len() > self.limit {
            return Err(SyncError::InvalidDelta);
        }
        let head = self.guard.snapshot.head;
        let mut last = self.after;
        for &seq in sequences {
            if seq <= last || seq > head {
                return Err(SyncError::InvalidDelta);
            }
            last = seq;
        }
        if has_more && (last == self.after || last == head) {
            return Err(SyncError::InvalidDelta);
        }
        self.guard.issue(if has_more { last } else { head })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: [u8; 32] = [
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24,
        25, 26, 27, 28, 29, 30, 31,
    ];
    const BASE: Snapshot = Snapshot {
        tenant_id: 7,
        collection_id: 11,
        kind: CollectionKind::Calendar,
        generation: 3,
        min_cursor: 0,
        head: 42,
    };

    fn guard(snapshot: Snapshot) -> SyncTokenGuard<'static> {
        SyncTokenGuard::new(snapshot, &KEY, 100, 60).unwrap()
    }

    fn page<'a>(guard: &'a SyncTokenGuard<'_>, token: &str, limit: usize) -> DeltaPage<'a> {
        let SyncPlan::Delta(page) = guard.validate(token, limit).unwrap() else {
            panic!("expected a delta");
        };
        page
    }

    #[test]
    fn empty_element_and_authenticated_zero_are_distinct() {
        let g = guard(Snapshot { head: 0, ..BASE });
        assert!(matches!(g.validate("", 1), Ok(SyncPlan::Initial)));
        let token = g.snapshot_token().unwrap();
        assert_eq!(page(&g, &token, 1).after(), 0);
        let pruned = guard(Snapshot {
            min_cursor: 1,
            ..BASE
        });
        assert_eq!(
            pruned.validate(&token, 1).err(),
            Some(SyncError::FullSyncRequired)
        );
    }

    #[test]
    fn matches_independent_hmac_sha256_vector_and_rejects_edits() {
        let g = guard(BASE);
        let token = g.snapshot_token().unwrap();
        // HMAC of C, two big-endian i64 IDs and the URI through the expiration.
        assert_eq!(token, "https://setjoin.invalid/ns/sync/v1/3/42/100/160/Kazf03uq7glCQr9_cPz98wiq4DDwPmdl54lP3gwQ7hU");
        for (from, to) in [
            ("v1", "v2"),
            ("/3/", "/2/"),
            ("42", "41"),
            ("100", "101"),
            ("160", "161"),
            ("Kaz", "Laz"),
            ("hU", "hY"),
            ("hU", "hV"),
        ] {
            assert_eq!(
                g.validate(&token.replace(from, to), 1).err(),
                Some(SyncError::InvalidToken)
            );
        }
    }

    #[test]
    fn wrong_scope_or_key_never_gets_a_reset_or_cursor() {
        let token = guard(BASE).snapshot_token().unwrap();
        for other in [
            Snapshot {
                tenant_id: 8,
                ..BASE
            },
            Snapshot {
                collection_id: 12,
                ..BASE
            },
            Snapshot {
                kind: CollectionKind::AddressBook,
                ..BASE
            },
        ] {
            let g = SyncTokenGuard::new(other, &KEY, 200, 60).unwrap();
            assert_eq!(g.validate(&token, 1).err(), Some(SyncError::InvalidToken));
        }
        let other = SyncTokenGuard::new(BASE, &[1; 32], 100, 60).unwrap();
        assert_eq!(
            other.validate(&token, 1).err(),
            Some(SyncError::InvalidToken)
        );
    }

    #[test]
    fn reset_at_expiry_below_floor_or_on_generation_change() {
        let token = guard(BASE).snapshot_token().unwrap();
        let retained = Snapshot {
            min_cursor: 42,
            head: 50,
            ..BASE
        };
        let g = SyncTokenGuard::new(retained, &KEY, 159, 60).unwrap();
        assert_eq!(page(&g, &token, 1).after(), 42);
        for g in [
            SyncTokenGuard::new(BASE, &KEY, 160, 120).unwrap(),
            SyncTokenGuard::new(BASE, &KEY, 130, 30).unwrap(),
            guard(Snapshot {
                min_cursor: 43,
                ..retained
            }),
            guard(Snapshot {
                generation: 4,
                head: 0,
                ..BASE
            }),
        ] {
            assert_eq!(
                g.validate(&token, 1).err(),
                Some(SyncError::FullSyncRequired)
            );
        }
    }

    #[test]
    fn future_cursor_and_issue_time_are_rejected() {
        let token = guard(BASE).snapshot_token().unwrap();
        for g in [
            guard(Snapshot { head: 41, ..BASE }),
            SyncTokenGuard::new(BASE, &KEY, 99, 60).unwrap(),
        ] {
            assert_eq!(g.validate(&token, 1).err(), Some(SyncError::FutureToken));
        }
    }

    #[test]
    fn policy_scope_and_size_checked_even_for_initial_sync() {
        for bad in [
            Snapshot {
                tenant_id: 0,
                ..BASE
            },
            Snapshot {
                collection_id: -1,
                ..BASE
            },
            Snapshot {
                generation: 0,
                ..BASE
            },
        ] {
            assert_eq!(
                SyncTokenGuard::new(bad, &KEY, 100, 60).err(),
                Some(SyncError::InvalidScope)
            );
        }
        for (snapshot, key, now, ttl) in [
            (
                Snapshot {
                    min_cursor: -1,
                    ..BASE
                },
                KEY,
                0,
                1,
            ),
            (
                Snapshot {
                    min_cursor: 43,
                    ..BASE
                },
                KEY,
                0,
                1,
            ),
            (BASE, [0; 32], 0, 1),
            (BASE, KEY, -1, 60),
            (BASE, KEY, 100, 0),
            (BASE, KEY, i64::MAX, 1),
        ] {
            assert_eq!(
                SyncTokenGuard::new(snapshot, &key, now, ttl).err(),
                Some(SyncError::InvalidPolicy)
            );
        }
        let g = guard(BASE);
        for size in [0, MAX_PAGE_SIZE + 1, usize::MAX] {
            assert_eq!(g.validate("", size).err(), Some(SyncError::InvalidPageSize));
        }
    }

    #[test]
    fn strict_wire_grammar_including_authenticated_fields() {
        let g = guard(BASE);
        let token = g.snapshot_token().unwrap();
        for raw in [
            "42",
            " ",
            PREFIX,
            "https://setjoin.invalid/ns/sync/42",
            &"a".repeat(MAX_TOKEN_BYTES + 1),
        ] {
            assert_eq!(g.validate(raw, 1).err(), Some(SyncError::InvalidToken));
        }
        for suffix in [
            " ", "\0", "\r", "\n", "\u{85}", "\u{2028}", "\u{2029}", "\u{202e}", "\u{2066}", "=",
            "/",
        ] {
            assert_eq!(
                g.validate(&format!("{token}{suffix}"), 1).err(),
                Some(SyncError::InvalidToken)
            );
        }
        for fields in [
            "3/42/100",
            "3/42/100/160/0",
            "0/42/100/160",
            "3/042/100/160",
            "3//100/160",
            "3/+42/100/160",
            "3/-1/100/160",
            "3/9223372036854775808/100/160",
            "3/42/100/100",
        ] {
            let signed = format!("{PREFIX}{fields}");
            let token = format!("{signed}/{}", URL_SAFE_NO_PAD.encode(g.mac(&signed)));
            assert_eq!(g.validate(&token, 1).err(), Some(SyncError::InvalidToken));
        }
    }

    #[test]
    fn bounded_sparse_pages_advance_only_over_complete_reads() {
        let book = Snapshot {
            kind: CollectionKind::AddressBook,
            ..BASE
        };
        let token = guard(book).snapshot_token().unwrap();
        let g = guard(Snapshot { head: 73, ..book });
        let first = page(&g, &token, 2);
        assert_eq!((first.after(), first.limit()), (42, 2));
        let next = first.finish(&[45, 51], true).unwrap();
        let second = page(&g, &next, MAX_PAGE_SIZE);
        assert_eq!(second.after(), 51);
        let end = second.finish(&[65], false).unwrap();
        assert_eq!(page(&g, &end, 1).after(), 73);
        assert_eq!(page(&g, &end, 1).finish(&[], false).unwrap(), end);
        assert_eq!(page(&g, &token, 1).finish(&[], false).unwrap(), end);
    }

    #[test]
    fn invalid_pages_cannot_issue_a_continuation() {
        let token = guard(BASE).snapshot_token().unwrap();
        let g = guard(Snapshot { head: 50, ..BASE });
        for (rows, more) in [
            (&[43, 44, 45][..], false),
            (&[42], false),
            (&[44, 44], false),
            (&[49, 48], false),
            (&[51], false),
            (&[], true),
            (&[50], true),
        ] {
            assert_eq!(
                page(&g, &token, 2).finish(rows, more),
                Err(SyncError::InvalidDelta)
            );
        }
    }

    #[test]
    fn maximum_width_cursor_needs_no_increment() {
        let snapshot = Snapshot {
            generation: i64::MAX,
            head: i64::MAX,
            ..BASE
        };
        let g = SyncTokenGuard::new(snapshot, &KEY, i64::MAX - 1, 1).unwrap();
        let token = g.snapshot_token().unwrap();
        assert_eq!(token.len(), MAX_TOKEN_BYTES);
        assert_eq!(page(&g, &token, 1).after(), i64::MAX);
    }
}

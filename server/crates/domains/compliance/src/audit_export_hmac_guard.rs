//! Detached HMAC-SHA256 manifest for one complete tenant audit snapshot.
//! Resolve the range and dedicated random key independently of the manifest.
//! Re-admit the caller for each operation. The caller owns snapshot freshness
//! and must supply the same canonical audit bytes when verifying.
//! No payload, action, per-row digest or key leaves the guard.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest, digest::Mac, Digest as _, Sha256};

pub use crate::audit_hash_chain::MAX_ENTRIES;
pub use crate::mailbox_audit_query::MAX_WINDOW_US;
pub const MAX_PAYLOAD_BYTES: usize = 64 * 1024;
/// Total UTF-8 action and payload bytes in one snapshot.
pub const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;

/// Half-open UTC Unix microseconds and inclusive, contiguous sequence bounds.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ExportRange {
    pub tenant_id: i64,
    pub start_us: i64,
    pub end_us: i64,
    pub first_sequence: i64,
    pub last_sequence: i64,
}

/// Action is a single server-defined code. Payload is the full, potentially
/// multiline audit body. Neither is trimmed or normalized before sealing.
#[derive(Clone, Copy)]
pub struct AuditEntry<'a> {
    pub tenant_id: i64,
    pub sequence: i64,
    pub occurred_at_us: i64,
    pub action: &'a str,
    pub payload: &'a str,
}

impl AuditEntry<'_> {
    // The export and the hash chain must accept exactly the same audit text.
    pub(super) fn has_valid_text(&self) -> bool {
        (1..=128).contains(&self.action.len())
            && (1..=MAX_PAYLOAD_BYTES).contains(&self.payload.len())
            && self
                .action
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
            && !self.payload.chars().any(forbidden_body_char)
    }
}

#[derive(Clone, Copy)]
pub struct Manifest {
    pub range: ExportRange,
    pub tag: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Forbidden,
    InvalidKey,
    InvalidWindow,
    InvalidSequence,
    InvalidCount,
    InvalidTimestamp,
    InvalidEntry,
    TooManyBytes,
    SealMismatch,
}

pub struct ExportGuard {
    range: ExportRange,
    count: usize,
    mac: HmacSha256,
}

fn authorize(
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonator: Option<ActorId>,
    agent_grant: Option<&str>,
    has_global: impl FnOnce(&[&str]) -> bool,
) -> Result<(), Error> {
    if guest
        || impersonator.is_some()
        || agent_grant.is_some()
        || user != admin
        || user.1 == Generation(0)
        || !has_global(&["audit.export"])
    {
        return Err(Error::Forbidden);
    }
    Ok(())
}

impl ExportGuard {
    /// Use principals from the same live request. Even a global grant is
    /// restricted to the authenticated user's own tenant for this export.
    pub fn new(
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        range: ExportRange,
        now_us: i64,
        key: &[u8; 32],
    ) -> Result<Self, Error> {
        authorize(
            (user.user(), user.generation()),
            (admin.actor(), admin.generation()),
            user.is_guest(),
            user.impersonator(),
            user.agent_grant_id(),
            |required| admin.require_global_permission(required).is_ok(),
        )?;
        Self::for_tenant(user.domain_id(), range, now_us, key)
    }

    fn for_tenant(
        tenant: Option<i64>,
        range: ExportRange,
        now_us: i64,
        key: &[u8; 32],
    ) -> Result<Self, Error> {
        if range.tenant_id <= 0 || tenant != Some(range.tenant_id) {
            return Err(Error::Forbidden);
        }
        if now_us < 0
            || range.start_us < 0
            || range.end_us > now_us
            || !range
                .end_us
                .checked_sub(range.start_us)
                .is_some_and(|width| (1..=MAX_WINDOW_US).contains(&width))
        {
            return Err(Error::InvalidWindow);
        }
        if range.first_sequence <= 0 || range.last_sequence < range.first_sequence {
            return Err(Error::InvalidSequence);
        }
        let count = range
            .last_sequence
            .checked_sub(range.first_sequence)
            .and_then(|delta| delta.checked_add(1))
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n <= MAX_ENTRIES)
            .ok_or(Error::InvalidCount)?;
        if digest::CtOutput::<Sha256>::new((*key).into()) == digest::CtOutput::new([0; 32].into()) {
            return Err(Error::InvalidKey);
        }
        Ok(Self {
            range,
            count,
            mac: HmacSha256::keyed(key),
        })
    }

    pub fn seal(self, entries: &[AuditEntry<'_>]) -> Result<Manifest, Error> {
        let tag = self.chain(entries)?.finalize().into_bytes().into();
        Ok(Manifest {
            range: self.range,
            tag,
        })
    }

    /// Replay every link from the expected range. Only the final, full-width
    /// tag is published, so there are no attacker-supplied intermediate links.
    pub fn verify(self, entries: &[AuditEntry<'_>], manifest: &Manifest) -> Result<(), Error> {
        if manifest.range != self.range {
            return Err(Error::SealMismatch);
        }
        self.chain(entries)?
            .verify_slice(&manifest.tag)
            .map_err(|_| Error::SealMismatch)
    }

    // V1 integers and byte lengths are eight bytes, big-endian. The header
    // commits to both ends before the first row, including the exact count
    // implied by the sequence range. No concatenated payload buffer is needed.
    fn chain(&self, entries: &[AuditEntry<'_>]) -> Result<HmacSha256, Error> {
        if entries.len() != self.count {
            return Err(Error::InvalidCount);
        }
        let range = self.range;
        let mut link = self
            .mac
            .clone()
            .chain_update(b"setjoin/compliance/audit-export/header/v1\0")
            .chain_update(range.tenant_id.to_be_bytes())
            .chain_update(range.start_us.to_be_bytes())
            .chain_update(range.end_us.to_be_bytes())
            .chain_update(range.first_sequence.to_be_bytes())
            .chain_update(range.last_sequence.to_be_bytes());

        let mut remaining = MAX_EXPORT_BYTES;
        let mut earliest = range.start_us;
        for (index, row) in entries.iter().enumerate() {
            if row.tenant_id != range.tenant_id {
                return Err(Error::Forbidden);
            }
            let offset = i64::try_from(index).map_err(|_| Error::InvalidSequence)?;
            if range.first_sequence.checked_add(offset) != Some(row.sequence) {
                return Err(Error::InvalidSequence);
            }
            if !(earliest..range.end_us).contains(&row.occurred_at_us) {
                return Err(Error::InvalidTimestamp);
            }
            remaining = remaining
                .checked_sub(row.action.len())
                .and_then(|n| n.checked_sub(row.payload.len()))
                .ok_or(Error::TooManyBytes)?;
            if !row.has_valid_text() {
                return Err(Error::InvalidEntry);
            }
            let action_len = u64::try_from(row.action.len()).map_err(|_| Error::TooManyBytes)?;
            let payload_len = u64::try_from(row.payload.len()).map_err(|_| Error::TooManyBytes)?;
            link = self
                .mac
                .clone()
                .chain_update(b"setjoin/compliance/audit-export/entry/v1\0")
                .chain_update(link.finalize().into_bytes())
                .chain_update(row.sequence.to_be_bytes())
                .chain_update(row.occurred_at_us.to_be_bytes())
                .chain_update(action_len.to_be_bytes())
                .chain_update(row.action.as_bytes())
                .chain_update(payload_len.to_be_bytes())
                .chain_update(row.payload.as_bytes());
            earliest = row.occurred_at_us;
        }
        Ok(link)
    }
}

fn forbidden_body_char(c: char) -> bool {
    (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
        || matches!(
            c,
            '\u{00ad}' | '\u{034f}' | '\u{061c}' | '\u{180e}' | '\u{200b}'
                | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}'
        )
}

// The compliance crate has sha2 directly. Its dependency graph enables
// RustCrypto's digest::Mac via hmac, but does not re-export hmac::Hmac.
// RFC 2104 with a fixed 32-byte key needs only one zero-padded SHA-256
// block per pad. Use the library Mac blanket impl for verify_slice.
#[derive(Clone)]
struct HmacSha256 {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    fn keyed(key: &[u8; 32]) -> Self {
        let padded = |pad| {
            let mut block = [pad; 64];
            for (slot, byte) in block.iter_mut().zip(key) {
                *slot ^= byte;
            }
            Sha256::new().chain_update(block)
        };
        Self {
            inner: padded(0x36),
            outer: padded(0x5c),
        }
    }
}

impl digest::MacMarker for HmacSha256 {}

impl digest::OutputSizeUser for HmacSha256 {
    type OutputSize = <Sha256 as digest::OutputSizeUser>::OutputSize;
}

impl digest::Update for HmacSha256 {
    fn update(&mut self, data: &[u8]) {
        digest::Update::update(&mut self.inner, data);
    }
}

impl digest::FixedOutput for HmacSha256 {
    fn finalize_into(self, out: &mut digest::Output<Self>) {
        *out = self.outer.chain_update(self.inner.finalize()).finalize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use setjoin_contracts::ids::Digest;

    const RANGE: ExportRange = ExportRange {
        tenant_id: 7,
        start_us: 0,
        end_us: 30,
        first_sequence: 41,
        last_sequence: 42,
    };
    const KEY: [u8; 32] = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25,
        26, 27, 28, 29, 30, 31, 32,
    ];
    const FIRST: AuditEntry<'_> = AuditEntry {
        tenant_id: 7,
        sequence: 41,
        occurred_at_us: 0,
        action: "mail.send",
        payload: "private\tdata\r\nline",
    };
    const LAST: AuditEntry<'_> = AuditEntry {
        sequence: 42,
        occurred_at_us: 29,
        action: "mail.read",
        payload: "private-body",
        ..FIRST
    };
    const ROWS: [AuditEntry<'_>; 2] = [FIRST, LAST];

    fn guard() -> ExportGuard {
        ExportGuard::for_tenant(Some(7), RANGE, 30, &KEY).unwrap()
    }

    fn reject(rows: &[AuditEntry<'_>], error: Error) {
        let manifest = guard().seal(&ROWS).unwrap();
        assert_eq!(guard().seal(rows).err(), Some(error));
        assert_eq!(guard().verify(rows, &manifest), Err(error));
    }

    #[test]
    fn only_direct_matching_sessions_with_the_exact_grant() {
        let actor = ActorId::new(11).unwrap();
        let user = (actor, Generation(3));
        let other = (ActorId::new(12).unwrap(), Generation(3));
        let stale = (actor, Generation(2));
        let granted = |wanted: &[&str]| wanted == ["audit.export"];
        assert_eq!(authorize(user, user, false, None, None, granted), Ok(()));
        let zero = (actor, Generation(0));
        assert_eq!(
            authorize(zero, zero, false, None, None, granted),
            Err(Error::Forbidden)
        );
        for (admin, guest, impersonator, agent) in [
            (user, true, None, None),
            (user, false, Some(actor), None),
            (user, false, None, Some("")),
            (other, false, None, None),
            (stale, false, None, None),
        ] {
            assert_eq!(
                authorize(user, admin, guest, impersonator, agent, granted),
                Err(Error::Forbidden)
            );
        }
        for perm in ["audit.read", "compliance.read", "compliance.write", ""] {
            assert_eq!(
                authorize(user, user, false, None, None, |required| required
                    .contains(&perm)),
                Err(Error::Forbidden)
            );
        }
    }

    #[test]
    fn rfc4231_and_independent_two_link_vector() {
        // RFC 4231 case 1, extended with zeros to the fixed key width.
        let mut key = [0; 32];
        key[..20].fill(0x0b);
        let expected =
            Digest::from_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
                .unwrap();
        HmacSha256::keyed(&key)
            .chain_update(b"Hi There")
            .verify_slice(&expected.0)
            .unwrap();

        // Independently generated with System.Security.Cryptography.HMACSHA256.
        let tag =
            Digest::from_hex("438623d3dffbaa7dfef8fd1bc9112b5ddb3127174b6c61852bc1c6fd31622ad3")
                .unwrap()
                .0;
        let manifest = guard().seal(&ROWS).unwrap();
        assert_eq!(manifest.tag, tag);
        assert_eq!(guard().verify(&ROWS, &manifest), Ok(()));
    }

    #[test]
    fn both_links_action_boundaries_times_and_every_tag_byte_are_authenticated() {
        let manifest = guard().seal(&ROWS).unwrap();
        for rows in [
            [
                AuditEntry {
                    payload: "private\tdata\nline",
                    ..FIRST
                },
                LAST,
            ],
            [
                FIRST,
                AuditEntry {
                    payload: "private-bodY",
                    ..LAST
                },
            ],
            [
                FIRST,
                AuditEntry {
                    action: "mail.rea",
                    payload: "dprivate-body",
                    ..LAST
                },
            ],
            [
                AuditEntry {
                    occurred_at_us: 1,
                    ..FIRST
                },
                LAST,
            ],
        ] {
            let error = guard().verify(&rows, &manifest).unwrap_err();
            assert_eq!(error, Error::SealMismatch);
            assert_eq!(format!("{error:?}"), "SealMismatch");
        }
        for i in 0..manifest.tag.len() {
            let mut altered = manifest;
            altered.tag[i] ^= 1;
            assert_eq!(guard().verify(&ROWS, &altered), Err(Error::SealMismatch));
        }
        let wrong = ExportGuard::for_tenant(Some(7), RANGE, 30, &[99; 32]).unwrap();
        assert_eq!(wrong.verify(&ROWS, &manifest), Err(Error::SealMismatch));
    }

    #[test]
    fn only_an_entirely_zero_key_is_rejected() {
        let mut key = [0; 32];
        assert_eq!(
            ExportGuard::for_tenant(Some(7), RANGE, 30, &key).err(),
            Some(Error::InvalidKey)
        );
        key[31] = 1;
        assert!(ExportGuard::for_tenant(Some(7), RANGE, 30, &key).is_ok());
    }

    #[test]
    fn scope_and_range_must_match_even_if_relabelled_together() {
        for tenant in [None, Some(0), Some(8)] {
            assert_eq!(
                ExportGuard::for_tenant(tenant, RANGE, 30, &KEY).err(),
                Some(Error::Forbidden)
            );
        }
        let invalid = ExportRange {
            tenant_id: 0,
            ..RANGE
        };
        assert_eq!(
            ExportGuard::for_tenant(Some(0), invalid, 30, &KEY).err(),
            Some(Error::Forbidden)
        );
        reject(
            &[
                FIRST,
                AuditEntry {
                    tenant_id: 8,
                    ..LAST
                },
            ],
            Error::Forbidden,
        );
        let manifest = guard().seal(&ROWS).unwrap();
        for range in [
            ExportRange {
                tenant_id: 8,
                ..RANGE
            },
            ExportRange {
                end_us: 31,
                ..RANGE
            },
        ] {
            let changed = Manifest { range, ..manifest };
            assert_eq!(guard().verify(&ROWS, &changed), Err(Error::SealMismatch));
            let rows = ROWS.map(|row| AuditEntry {
                tenant_id: range.tenant_id,
                ..row
            });
            let fresh = ExportGuard::for_tenant(Some(range.tenant_id), range, 31, &KEY).unwrap();
            assert_eq!(fresh.verify(&rows, &changed), Err(Error::SealMismatch));
        }
    }

    #[test]
    fn utc_window_is_nonnegative_bounded_and_half_open() {
        for (start_us, end_us, now) in [
            (0, 30, -1),
            (-1, 30, 30),
            (0, -1, 30),
            (1, 1, 30),
            (2, 1, 30),
            (0, 31, 30),
            (0, MAX_WINDOW_US + 1, i64::MAX),
            (i64::MIN, i64::MAX, i64::MAX),
        ] {
            let range = ExportRange {
                start_us,
                end_us,
                ..RANGE
            };
            assert_eq!(
                ExportGuard::for_tenant(Some(7), range, now, &KEY).err(),
                Some(Error::InvalidWindow)
            );
        }
        let capped = ExportRange {
            end_us: MAX_WINDOW_US,
            ..RANGE
        };
        assert!(ExportGuard::for_tenant(Some(7), capped, MAX_WINDOW_US, &KEY).is_ok());
        for occurred_at_us in [-1, 30, i64::MAX] {
            reject(
                &[
                    FIRST,
                    AuditEntry {
                        occurred_at_us,
                        ..LAST
                    },
                ],
                Error::InvalidTimestamp,
            );
        }
        let late = AuditEntry {
            occurred_at_us: 29,
            ..FIRST
        };
        reject(
            &[
                late,
                AuditEntry {
                    occurred_at_us: 28,
                    ..LAST
                },
            ],
            Error::InvalidTimestamp,
        );
        assert!(guard().seal(&[late, LAST]).is_ok());
    }

    #[test]
    fn reject_truncation_gaps_replays_and_wraparound() {
        reject(&[], Error::InvalidCount);
        reject(&[FIRST], Error::InvalidCount);
        reject(&[FIRST, LAST, LAST], Error::InvalidCount);
        reject(&[LAST, FIRST], Error::InvalidSequence);
        for sequence in [i64::MIN, 0, 40, 41, 43, i64::MAX] {
            reject(
                &[FIRST, AuditEntry { sequence, ..LAST }],
                Error::InvalidSequence,
            );
        }
        for (first_sequence, last_sequence, error) in [
            (0, 1, Error::InvalidSequence),
            (2, 1, Error::InvalidSequence),
            (1, i64::MAX, Error::InvalidCount),
            (
                1,
                i64::try_from(MAX_ENTRIES).unwrap() + 1,
                Error::InvalidCount,
            ),
        ] {
            let range = ExportRange {
                first_sequence,
                last_sequence,
                ..RANGE
            };
            assert_eq!(
                ExportGuard::for_tenant(Some(7), range, 30, &KEY).err(),
                Some(error)
            );
        }
        let range = ExportRange {
            first_sequence: i64::MAX,
            last_sequence: i64::MAX,
            ..RANGE
        };
        let single = ExportGuard::for_tenant(Some(7), range, 30, &KEY).unwrap();
        assert!(single
            .seal(&[AuditEntry {
                sequence: i64::MAX,
                ..FIRST
            }])
            .is_ok());
    }

    #[test]
    fn codes_are_single_line_and_bodies_allow_only_safe_multiline_text() {
        for action in ["", "a b", "a\t", "a\r", "a\n", &"a".repeat(129)] {
            reject(&[AuditEntry { action, ..FIRST }, LAST], Error::InvalidEntry);
        }
        for payload in [
            "",
            "x\0",
            "x\u{85}",
            "x\u{00ad}",
            "x\u{034f}",
            "x\u{61c}",
            "x\u{180e}",
            "x\u{200b}",
            "x\u{200e}",
            "x\u{202e}",
            "x\u{2060}",
            "x\u{2065}",
            "x\u{2066}",
            "x\u{206f}",
            "x\u{2028}",
            "x\u{2029}",
            "x\u{feff}",
            "x\u{e0000}",
            "x\u{e0001}",
            "x\u{e007f}",
            &"x".repeat(MAX_PAYLOAD_BYTES + 1),
        ] {
            reject(
                &[FIRST, AuditEntry { payload, ..LAST }],
                Error::InvalidEntry,
            );
        }
        let body = "x".repeat(MAX_PAYLOAD_BYTES);
        assert!(guard()
            .seal(&[
                FIRST,
                AuditEntry {
                    payload: &body,
                    ..LAST
                }
            ])
            .is_ok());
    }

    #[test]
    fn aggregate_budget_includes_action_bytes() {
        let count = MAX_EXPORT_BYTES / MAX_PAYLOAD_BYTES;
        let range = ExportRange {
            first_sequence: 1,
            last_sequence: i64::try_from(count).unwrap(),
            ..RANGE
        };
        let body = "x".repeat(MAX_PAYLOAD_BYTES - 1);
        let mut rows = Vec::new();
        rows.try_reserve_exact(count).unwrap();
        for sequence in 1..=range.last_sequence {
            rows.push(AuditEntry {
                sequence,
                action: "a",
                payload: &body,
                ..FIRST
            });
        }
        let bounded = || ExportGuard::for_tenant(Some(7), range, 30, &KEY).unwrap();
        assert!(bounded().seal(&rows).is_ok());
        rows.last_mut().unwrap().action = "ab";
        assert_eq!(bounded().seal(&rows).err(), Some(Error::TooManyBytes));
    }
}

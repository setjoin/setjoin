//! Verify a tenant's complete audit records, including the exact payload bytes.
//! Supply the authorized tenant and both checkpoints independently of the log.
//! The caller must protect their authenticity and freshness. A valid SHA-256
//! prefix alone cannot rule out truncation or a fully rehashed history.
#![forbid(unsafe_code)]

pub use crate::audit_export_hmac_guard::{
    AuditEntry, MAX_ENTRIES, MAX_EXPORT_BYTES, MAX_PAYLOAD_BYTES,
};
pub use crate::audit_hash_chain::VerificationSummary;
use setjoin_contracts::ids::Digest;
use sha2::{digest::CtOutput, Digest as _, Sha256};

const ZERO: Digest = Digest([0; 32]);

/// The genesis checkpoint has sequence, UTC Unix microseconds and digest
/// all zero. A retained range starts after its last trusted predecessor.
#[derive(Clone, Copy)]
pub struct Checkpoint {
    pub tenant_id: i64,
    pub sequence: i64,
    pub occurred_at_us: i64,
    pub digest: Digest,
}

/// V1 hashes the literal bytes `b"setjoin/compliance/audit-log/v1\0"`, the
/// raw parent digest, tenant ID, sequence, UTC Unix microseconds, action byte
/// length, action bytes, payload byte length and payload bytes, in that order.
/// Integers use eight big-endian bytes. Text is UTF-8 without normalization.
/// Stored records and checkpoints deliberately omit Debug.
#[derive(Clone, Copy)]
pub struct Link<'a> {
    pub entry: AuditEntry<'a>,
    pub parent_digest: Digest,
    pub digest: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidTenant,
    InvalidCheckpoint,
    EmptyRange,
    TooManyEntries,
    TooManyBytes,
    InvalidEntry,
    SequenceOverflow,
    SequenceRollback,
    Gap,
    InvalidTimestamp,
    TimestampRegression,
    ParentMismatch,
    DigestMismatch,
    Fork,
    Truncated,
    UnexpectedTail,
}

fn matches_digest(left: Digest, right: Digest) -> bool {
    CtOutput::<Sha256>::new(left.0.into()) == CtOutput::new(right.0.into())
}

impl Checkpoint {
    fn validate(self, tenant_id: i64) -> Result<(), Error> {
        if tenant_id <= 0 || self.tenant_id != tenant_id {
            return Err(Error::InvalidTenant);
        }
        if self.sequence < 0
            || self.occurred_at_us < 0
            || (self.sequence == 0) != matches_digest(self.digest, ZERO)
            || (self.sequence == 0 && self.occurred_at_us != 0)
        {
            return Err(Error::InvalidCheckpoint);
        }
        Ok(())
    }
}

/// Verify (start, end] in supplied order with constant auxiliary space.
/// Equal timestamps are allowed. Sequence numbers alone determine ordering.
/// Success reports only the number of records checked.
pub fn verify(
    tenant_id: i64,
    start: Checkpoint,
    end: Checkpoint,
    links: &[Link<'_>],
) -> Result<VerificationSummary, Error> {
    start.validate(tenant_id)?;
    end.validate(tenant_id)?;
    if end.sequence < start.sequence {
        return Err(Error::SequenceRollback);
    }
    if end.occurred_at_us < start.occurred_at_us {
        return Err(Error::TimestampRegression);
    }
    if links.len() > MAX_ENTRIES {
        return Err(Error::TooManyEntries);
    }

    let mut previous = start;
    let mut remaining = MAX_EXPORT_BYTES;
    for link in links {
        let row = link.entry;
        if row.tenant_id != tenant_id {
            return Err(Error::InvalidTenant);
        }
        let next = previous
            .sequence
            .checked_add(1)
            .ok_or(Error::SequenceOverflow)?;
        if row.sequence < next {
            if row.sequence > 0
                && row.sequence == previous.sequence
                && !matches_digest(link.digest, previous.digest)
            {
                return Err(Error::Fork);
            }
            return Err(Error::SequenceRollback);
        }
        if row.sequence > next {
            return Err(Error::Gap);
        }
        if next > end.sequence {
            return Err(Error::UnexpectedTail);
        }
        if row.occurred_at_us < 0 {
            return Err(Error::InvalidTimestamp);
        }
        if row.occurred_at_us < previous.occurred_at_us {
            return Err(Error::TimestampRegression);
        }
        if !matches_digest(link.parent_digest, previous.digest) {
            return Err(Error::ParentMismatch);
        }
        remaining = remaining
            .checked_sub(row.action.len())
            .and_then(|n| n.checked_sub(row.payload.len()))
            .ok_or(Error::TooManyBytes)?;
        let digest = entry_digest(previous.digest, row)?;
        if !matches_digest(link.digest, digest) || matches_digest(digest, ZERO) {
            return Err(Error::DigestMismatch);
        }
        previous = Checkpoint {
            tenant_id,
            sequence: next,
            occurred_at_us: row.occurred_at_us,
            digest,
        };
    }
    if previous.sequence < end.sequence {
        return Err(Error::Truncated);
    }
    if !matches_digest(previous.digest, end.digest) || previous.occurred_at_us != end.occurred_at_us
    {
        return Err(Error::Fork);
    }
    if links.is_empty() {
        return Err(Error::EmptyRange);
    }
    Ok(VerificationSummary {
        checked: links.len(),
    })
}

// Match the audit export's single-line action codes and multiline bodies.
fn entry_digest(parent: Digest, row: AuditEntry<'_>) -> Result<Digest, Error> {
    if !(1..=128).contains(&row.action.len())
        || !(1..=MAX_PAYLOAD_BYTES).contains(&row.payload.len())
        || !row
            .action
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        || row.payload.chars().any(|c| {
            (c.is_control() && !matches!(c, '\t' | '\r' | '\n'))
                || matches!(
                    c,
                    '\u{061c}' | '\u{200e}' | '\u{200f}'
                        | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{206f}'
                )
        })
    {
        return Err(Error::InvalidEntry);
    }
    let action_len = u64::try_from(row.action.len()).map_err(|_| Error::TooManyBytes)?;
    let payload_len = u64::try_from(row.payload.len()).map_err(|_| Error::TooManyBytes)?;
    let hash = Sha256::new()
        .chain_update(b"setjoin/compliance/audit-log/v1\0")
        .chain_update(parent.0)
        .chain_update(row.tenant_id.to_be_bytes())
        .chain_update(row.sequence.to_be_bytes())
        .chain_update(row.occurred_at_us.to_be_bytes())
        .chain_update(action_len.to_be_bytes())
        .chain_update(row.action.as_bytes())
        .chain_update(payload_len.to_be_bytes())
        .chain_update(row.payload.as_bytes())
        .finalize();
    Ok(Digest(hash.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOT: Checkpoint = Checkpoint {
        tenant_id: 7,
        sequence: 0,
        occurred_at_us: 0,
        digest: ZERO,
    };

    fn pin(link: Link<'_>) -> Checkpoint {
        Checkpoint {
            tenant_id: link.entry.tenant_id,
            sequence: link.entry.sequence,
            occurred_at_us: link.entry.occurred_at_us,
            digest: link.digest,
        }
    }

    // Independent SHA-256 vectors include a multibyte character, CRLF and a time tie.
    fn fixture() -> [Link<'static>; 3] {
        let first = Link {
            entry: AuditEntry {
                tenant_id: 7,
                sequence: 1,
                occurred_at_us: 0,
                action: "audit.read",
                payload: "first",
            },
            parent_digest: ZERO,
            digest: Digest::from_hex(
                "b6476a91f7bcf9de136ce8c92c37877365a60d17e460d2be94d06fe0a837f2ac",
            )
            .unwrap(),
        };
        let second = Link {
            entry: AuditEntry {
                sequence: 2,
                occurred_at_us: 15,
                action: "audit.export",
                payload: "A\tB\r\n\u{e9}",
                ..first.entry
            },
            parent_digest: first.digest,
            digest: Digest::from_hex(
                "869d308611395ef3502947d49acbd3e47ec48a14c4ab1e0f618e086855bfb8f5",
            )
            .unwrap(),
        };
        let third = Link {
            entry: AuditEntry {
                sequence: 3,
                occurred_at_us: 15,
                payload: "third",
                ..first.entry
            },
            parent_digest: second.digest,
            digest: Digest::from_hex(
                "6817ab51b76bee616a4a2dd36187f077f2f67f7f6ed01337eeecf01481c6b774",
            )
            .unwrap(),
        };
        [first, second, third]
    }

    #[test]
    fn accepts_complete_and_retained_ranges() {
        let [a, b, c] = fixture();
        assert_eq!(
            verify(7, ROOT, pin(c), &[a, b, c]),
            Ok(VerificationSummary { checked: 3 })
        );
        assert_eq!(
            verify(7, pin(a), pin(c), &[b, c]),
            Ok(VerificationSummary { checked: 2 })
        );
    }

    #[test]
    fn detects_missing_repeated_reordered_and_extra_records() {
        let [a, b, c] = fixture();
        let check = |links: &[Link<'_>]| verify(7, ROOT, pin(c), links);
        for sequence in [i64::MIN, 0] {
            let mut invalid = a;
            invalid.entry.sequence = sequence;
            assert_eq!(check(&[invalid]), Err(Error::SequenceRollback));
        }
        assert_eq!(check(&[b, c]), Err(Error::Gap));
        assert_eq!(check(&[a, c]), Err(Error::Gap));
        assert_eq!(check(&[a, a]), Err(Error::SequenceRollback));
        assert_eq!(check(&[a, b, a]), Err(Error::SequenceRollback));
        assert_eq!(check(&[a, b]), Err(Error::Truncated));
        assert_eq!(check(&[]), Err(Error::Truncated));
        assert_eq!(verify(7, ROOT, ROOT, &[]), Err(Error::EmptyRange));
        assert_eq!(verify(7, ROOT, pin(a), &[a, b]), Err(Error::UnexpectedTail));
        assert_eq!(verify(7, pin(b), pin(a), &[]), Err(Error::SequenceRollback));
    }

    #[test]
    fn rejects_splices_and_fully_rehashed_forks() {
        let [a, b, c] = fixture();
        let mut other = b;
        other.entry.payload = "changed";
        other.digest = entry_digest(a.digest, other.entry).unwrap();
        let rewritten = Link {
            parent_digest: other.digest,
            digest: entry_digest(other.digest, c.entry).unwrap(),
            ..c
        };
        let check = |links: &[Link<'_>]| verify(7, pin(a), pin(c), links);
        assert_eq!(check(&[b, other]), Err(Error::Fork));
        assert_eq!(check(&[other, c]), Err(Error::ParentMismatch));
        assert_eq!(check(&[other, rewritten]), Err(Error::Fork));
        assert_eq!(verify(7, pin(b), pin(other), &[]), Err(Error::Fork));
    }

    #[test]
    fn detects_tampered_fields_without_disclosing_input() {
        let [a, b, _] = fixture();
        let check = |link| verify(7, pin(a), pin(b), &[link]);
        let mut changed = b;
        changed.entry.payload = "private audit content";
        let error = check(changed).unwrap_err();
        assert_eq!(format!("{error:?}"), "DigestMismatch");
        changed = b;
        changed.entry.action = "audit.read";
        assert_eq!(check(changed), Err(Error::DigestMismatch));
        changed = b;
        changed.entry.occurred_at_us = 14;
        assert_eq!(check(changed), Err(Error::DigestMismatch));
        changed = b;
        changed.digest.0[31] ^= 1;
        assert_eq!(check(changed), Err(Error::DigestMismatch));
        changed = b;
        changed.parent_digest.0[0] ^= 1;
        assert_eq!(check(changed), Err(Error::ParentMismatch));
    }

    #[test]
    fn enforces_tenant_and_checkpoint_shape_even_for_empty_input() {
        let [a, b, _] = fixture();
        let foreign = Checkpoint {
            tenant_id: 8,
            ..ROOT
        };
        for (tenant, start, end) in [(0, ROOT, ROOT), (7, foreign, ROOT), (7, ROOT, foreign)] {
            assert_eq!(verify(tenant, start, end, &[]), Err(Error::InvalidTenant));
        }
        let mut changed = b;
        changed.entry.tenant_id = 8;
        assert_eq!(
            verify(7, pin(a), pin(b), &[changed]),
            Err(Error::InvalidTenant)
        );
        for invalid in [
            Checkpoint {
                sequence: -1,
                ..ROOT
            },
            Checkpoint {
                digest: a.digest,
                ..ROOT
            },
            Checkpoint {
                occurred_at_us: 1,
                ..ROOT
            },
            Checkpoint {
                occurred_at_us: -1,
                ..pin(a)
            },
            Checkpoint {
                digest: ZERO,
                ..pin(a)
            },
        ] {
            assert_eq!(
                verify(7, invalid, pin(b), &[]),
                Err(Error::InvalidCheckpoint)
            );
            assert_eq!(verify(7, ROOT, invalid, &[]), Err(Error::InvalidCheckpoint));
        }
    }

    #[test]
    fn tenant_is_bound_even_if_all_identifiers_are_rewritten() {
        let [mut a, _, _] = fixture();
        a.entry.tenant_id = 8;
        let root = Checkpoint {
            tenant_id: 8,
            ..ROOT
        };
        assert_eq!(verify(8, root, pin(a), &[a]), Err(Error::DigestMismatch));
    }

    #[test]
    fn enforces_time_across_boundaries_and_checked_sequences() {
        let [a, b, mut c] = fixture();
        let end = pin(c);
        c.entry.occurred_at_us = -1;
        assert_eq!(
            verify(7, ROOT, end, &[a, b, c]),
            Err(Error::InvalidTimestamp)
        );
        c.entry.occurred_at_us = 14;
        assert_eq!(
            verify(7, pin(b), end, &[c]),
            Err(Error::TimestampRegression)
        );
        let later = Checkpoint {
            occurred_at_us: 16,
            ..end
        };
        assert_eq!(verify(7, ROOT, later, &fixture()), Err(Error::Fork));
        let before_last = Checkpoint {
            sequence: i64::MAX - 1,
            ..end
        };
        let entry = AuditEntry {
            sequence: i64::MAX,
            occurred_at_us: i64::MAX,
            ..a.entry
        };
        let last = Link {
            entry,
            parent_digest: before_last.digest,
            digest: entry_digest(before_last.digest, entry).unwrap(),
        };
        assert_eq!(
            verify(7, before_last, pin(last), &[last]),
            Ok(VerificationSummary { checked: 1 })
        );
        assert_eq!(
            verify(7, before_last, pin(last), &[last, a]),
            Err(Error::SequenceOverflow)
        );
    }

    #[test]
    fn bounds_actions_payloads_and_total_work() {
        let [a, _, _] = fixture();
        let mut changed = a;
        for action in [
            "",
            "a\tb",
            "a\nb",
            "a\u{200b}",
            "a\u{e0001}",
            &"a".repeat(129),
        ] {
            changed.entry.action = action;
            assert_eq!(
                verify(7, ROOT, pin(a), &[changed]),
                Err(Error::InvalidEntry)
            );
        }
        changed = a;
        for payload in ["", "a\0b", "a\u{202e}", &"a".repeat(MAX_PAYLOAD_BYTES + 1)] {
            changed.entry.payload = payload;
            assert_eq!(
                verify(7, ROOT, pin(a), &[changed]),
                Err(Error::InvalidEntry)
            );
        }
        assert_eq!(
            verify(7, ROOT, pin(a), &vec![a; MAX_ENTRIES + 1]),
            Err(Error::TooManyEntries)
        );

        let body = "x".repeat(MAX_PAYLOAD_BYTES);
        let mut links = Vec::new();
        let mut head = ROOT;
        for _ in 0..MAX_EXPORT_BYTES / MAX_PAYLOAD_BYTES {
            let entry = AuditEntry {
                sequence: head.sequence + 1,
                payload: &body,
                ..a.entry
            };
            let link = Link {
                entry,
                parent_digest: head.digest,
                digest: entry_digest(head.digest, entry).unwrap(),
            };
            links.push(link);
            head = pin(link);
        }
        assert_eq!(verify(7, ROOT, head, &links), Err(Error::TooManyBytes));
    }
}

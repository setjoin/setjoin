//! Verify an ordered audit export manifest against an independently authenticated
//! seal. The caller obtains the authorized binding, range and seal from trusted
//! storage and checks the exported bytes against each entry's content digest.
//! A key ID identifies the signing key. SHA-256 alone cannot authenticate it.
//! Both digest fields require exactly 64 lowercase hex digits and reject zero.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::Digest;
use sha2::{Digest as _, Sha256};

pub const MAX_ENTRIES: usize = crate::audit_hash_chain::MAX_ENTRIES;
pub const MAX_KEY_ID_BYTES: usize = 128;

/// The key ID is case-sensitive ASCII. It starts with an alphanumeric byte
/// and may also contain '.', '-', '_' and ':' after that.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct KeyBinding<'a> {
    pub tenant_id: i64,
    pub key_id: &'a str,
}

/// Pin the complete half-open UTC Unix microsecond range, including for
/// retained exports whose first sequence is greater than one.
#[derive(Clone, Copy)]
pub struct SealPolicy<'a> {
    pub binding: KeyBinding<'a>,
    pub first_sequence: i64,
    pub start_us: i64,
    pub end_us: i64,
    pub max_entries: usize,
    pub expected_sha256: &'a str,
}

#[derive(Clone, Copy)]
pub struct ManifestEntry<'a> {
    pub binding: KeyBinding<'a>,
    pub sequence: i64,
    pub start_us: i64,
    pub end_us: i64,
    pub content_sha256: &'a str,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerificationSummary {
    pub checked: usize,
}

/// Diagnostics never contain identifiers, digests or other input values.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    InvalidPolicy,
    InvalidDigest,
    InvalidCount,
    BindingMismatch,
    SequenceMismatch,
    RangeMismatch,
    SealMismatch,
}

fn digest(hex: &str) -> Result<Digest, Error> {
    let value = Digest::from_hex(hex).map_err(|_| Error::InvalidDigest)?;
    // The audit chain reserves zero for genesis.
    if value == Digest([0; 32]) {
        return Err(Error::InvalidDigest);
    }
    Ok(value)
}

impl SealPolicy<'_> {
    fn validate(self) -> Result<Digest, Error> {
        let key = self.binding.key_id;
        if self.binding.tenant_id <= 0
            || !(1..=MAX_KEY_ID_BYTES).contains(&key.len())
            || !key.bytes().enumerate().all(|(i, b)| {
                b.is_ascii_alphanumeric() || (i != 0 && matches!(b, b'.' | b'-' | b'_' | b':'))
            })
            || self.first_sequence <= 0
            || self.start_us < 0
            || self.start_us >= self.end_us
            || !(1..=MAX_ENTRIES).contains(&self.max_entries)
        {
            return Err(Error::InvalidPolicy);
        }
        digest(self.expected_sha256)
    }
}

/// Check the entire manifest in supplied order with constant auxiliary space.
/// V1 hashes `b"setjoin/compliance/audit-seal/v1\0"`, tenant ID, key byte length,
/// key bytes and entry count, then each sequence, start, end and raw 32-byte
/// content digest. Integers occupy eight big-endian bytes. The common binding
/// is encoded once.
pub fn verify(
    policy: SealPolicy<'_>,
    entries: &[ManifestEntry<'_>],
) -> Result<VerificationSummary, Error> {
    let expected = policy.validate()?;
    if !(1..=policy.max_entries).contains(&entries.len()) {
        return Err(Error::InvalidCount);
    }
    let key = policy.binding.key_id;
    let key_len = u64::try_from(key.len()).map_err(|_| Error::InvalidPolicy)?;
    let count = u64::try_from(entries.len()).map_err(|_| Error::InvalidCount)?;
    let mut hash = Sha256::new()
        .chain_update(b"setjoin/compliance/audit-seal/v1\0")
        .chain_update(policy.binding.tenant_id.to_be_bytes())
        .chain_update(key_len.to_be_bytes())
        .chain_update(key.as_bytes())
        .chain_update(count.to_be_bytes());

    let mut next_start = policy.start_us;
    for (index, entry) in entries.iter().enumerate() {
        // Exact equality to the bounded, validated binding also checks key syntax.
        if entry.binding != policy.binding {
            return Err(Error::BindingMismatch);
        }
        let offset = i64::try_from(index).map_err(|_| Error::InvalidCount)?;
        if policy.first_sequence.checked_add(offset) != Some(entry.sequence) {
            return Err(Error::SequenceMismatch);
        }
        if entry.start_us != next_start
            || entry.end_us <= next_start
            || entry.end_us > policy.end_us
        {
            return Err(Error::RangeMismatch);
        }
        next_start = entry.end_us;
        hash.update(entry.sequence.to_be_bytes());
        hash.update(entry.start_us.to_be_bytes());
        hash.update(entry.end_us.to_be_bytes());
        hash.update(digest(entry.content_sha256)?.0);
    }
    if next_start != policy.end_us {
        return Err(Error::RangeMismatch);
    }
    if Digest(hash.finalize().into()) != expected {
        return Err(Error::SealMismatch);
    }
    Ok(VerificationSummary {
        checked: entries.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: KeyBinding<'_> = KeyBinding {
        tenant_id: 7,
        key_id: "Key-01",
    };
    // Independent SHA-256 vectors over the documented V1 byte layout.
    const POLICY: SealPolicy<'_> = SealPolicy {
        binding: BINDING,
        first_sequence: 41,
        start_us: 0,
        end_us: 30,
        max_entries: 2,
        expected_sha256: "cceb6fa0ed88a24e24b97d87d8b00617e4e31ef48377ad803b23adc8449abbcc",
    };
    const FIRST: ManifestEntry<'_> = ManifestEntry {
        binding: BINDING,
        sequence: 41,
        start_us: 0,
        end_us: 10,
        content_sha256: "abababababababababababababababababababababababababababababababab",
    };
    const SECOND: ManifestEntry<'_> = ManifestEntry {
        binding: BINDING,
        sequence: 42,
        start_us: 10,
        end_us: 30,
        content_sha256: "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
    };

    #[test]
    fn trusted_seal_covers_content_and_internal_boundaries() {
        let summary = verify(POLICY, &[FIRST, SECOND]).unwrap();
        assert_eq!(summary, VerificationSummary { checked: 2 });
        assert_eq!(format!("{summary:?}"), "VerificationSummary { checked: 2 }");
        let mut changed = [FIRST, SECOND];
        changed[1].content_sha256 = FIRST.content_sha256;
        assert_eq!(verify(POLICY, &changed), Err(Error::SealMismatch));
        let mut shifted = [FIRST, SECOND];
        shifted[0].end_us = 11;
        shifted[1].start_us = 11;
        assert_eq!(verify(POLICY, &shifted), Err(Error::SealMismatch));
        let mut shortened = POLICY;
        shortened.end_us = FIRST.end_us;
        assert_eq!(verify(shortened, &[FIRST]), Err(Error::SealMismatch));
    }

    #[test]
    fn validate_policy_before_empty_or_oversized_input() {
        for policy in [
            SealPolicy {
                max_entries: 0,
                ..POLICY
            },
            SealPolicy {
                max_entries: MAX_ENTRIES + 1,
                ..POLICY
            },
            SealPolicy {
                first_sequence: 0,
                ..POLICY
            },
            SealPolicy {
                start_us: -1,
                ..POLICY
            },
            SealPolicy {
                end_us: 0,
                ..POLICY
            },
            SealPolicy {
                end_us: -1,
                ..POLICY
            },
        ] {
            assert_eq!(verify(policy, &[]), Err(Error::InvalidPolicy));
            assert_eq!(verify(policy, &[FIRST; 3]), Err(Error::InvalidPolicy));
        }
        for tenant_id in [i64::MIN, 0] {
            let mut policy = POLICY;
            policy.binding.tenant_id = tenant_id;
            assert_eq!(verify(policy, &[]), Err(Error::InvalidPolicy));
        }
        assert_eq!(verify(POLICY, &[]), Err(Error::InvalidCount));
        assert_eq!(verify(POLICY, &[FIRST; 3]), Err(Error::InvalidCount));
    }

    #[test]
    fn reject_unsafe_or_ambiguous_key_ids_even_when_equal() {
        let long = "k".repeat(MAX_KEY_ID_BYTES + 1);
        for key_id in [
            "",
            " key",
            "key ",
            ".key",
            "k\0",
            "k\n",
            "k\u{85}",
            "k\u{61c}",
            "k\u{200f}",
            "k\u{202e}",
            "k\u{2066}",
            "k\u{2028}",
            "k\u{2029}",
            &long,
        ] {
            let binding = KeyBinding { key_id, ..BINDING };
            let policy = SealPolicy { binding, ..POLICY };
            let entries = [
                ManifestEntry { binding, ..FIRST },
                ManifestEntry { binding, ..SECOND },
            ];
            assert_eq!(verify(policy, &entries), Err(Error::InvalidPolicy));
            assert_eq!(verify(policy, &[]), Err(Error::InvalidPolicy));
        }
    }

    #[test]
    fn exact_binding_on_every_row_and_in_seal_with_redacted_errors() {
        for binding in [
            KeyBinding {
                tenant_id: 8,
                ..BINDING
            },
            KeyBinding {
                key_id: "key-01",
                ..BINDING
            },
            KeyBinding {
                key_id: "private-key-02",
                ..BINDING
            },
        ] {
            let first = ManifestEntry { binding, ..FIRST };
            let second = ManifestEntry { binding, ..SECOND };
            for entries in [[first, SECOND], [FIRST, second]] {
                let err = verify(POLICY, &entries).unwrap_err();
                assert_eq!(err, Error::BindingMismatch);
                assert_eq!(format!("{err:?}"), "BindingMismatch");
            }
            let policy = SealPolicy { binding, ..POLICY };
            assert_eq!(verify(policy, &[first, second]), Err(Error::SealMismatch));
        }
    }

    #[test]
    fn both_digest_fields_require_exact_nonzero_lowercase_hex() {
        for bad in [
            String::new(),
            "0".repeat(64),
            "a".repeat(63),
            "a".repeat(65),
            "A".repeat(64),
            "g".repeat(64),
            "a".repeat(63) + "\n",
            "a".repeat(61) + "\u{202e}",
            "a".repeat(61) + "\u{2028}",
            "a".repeat(61) + "\u{2029}",
        ] {
            let policy = SealPolicy {
                expected_sha256: &bad,
                ..POLICY
            };
            assert_eq!(verify(policy, &[]), Err(Error::InvalidDigest));
            let entry = ManifestEntry {
                content_sha256: &bad,
                ..SECOND
            };
            assert_eq!(verify(POLICY, &[FIRST, entry]), Err(Error::InvalidDigest));
        }
    }

    #[test]
    fn reject_missing_head_replay_regression_and_gap() {
        assert_eq!(verify(POLICY, &[SECOND]), Err(Error::SequenceMismatch));
        for sequence in [i64::MIN, 0, 40, 41, 43, i64::MAX] {
            let entry = ManifestEntry { sequence, ..SECOND };
            assert_eq!(
                verify(POLICY, &[FIRST, entry]),
                Err(Error::SequenceMismatch)
            );
        }
    }

    #[test]
    fn time_ranges_must_tile_the_entire_window() {
        assert_eq!(verify(POLICY, &[FIRST]), Err(Error::RangeMismatch));
        for (start_us, end_us) in [(-1, 10), (1, 10), (0, 0), (0, -1), (0, 9), (0, 11)] {
            let entry = ManifestEntry {
                start_us,
                end_us,
                ..FIRST
            };
            assert_eq!(verify(POLICY, &[entry, SECOND]), Err(Error::RangeMismatch));
        }
        for end_us in [i64::MIN, 10, 29, 31] {
            let entry = ManifestEntry { end_us, ..SECOND };
            assert_eq!(verify(POLICY, &[FIRST, entry]), Err(Error::RangeMismatch));
        }
    }

    #[test]
    fn last_representable_sequence_is_valid_but_cannot_wrap() {
        let policy = SealPolicy {
            first_sequence: i64::MAX,
            end_us: i64::MAX,
            expected_sha256: "5793a678c5949171830a087cc139dc9916341fcdb2bfeeee512339acfa8e806e",
            ..POLICY
        };
        let last = ManifestEntry {
            sequence: i64::MAX,
            end_us: i64::MAX,
            ..FIRST
        };
        assert_eq!(
            verify(policy, &[last]),
            Ok(VerificationSummary { checked: 1 })
        );
        let wrapped = ManifestEntry {
            sequence: i64::MIN,
            ..SECOND
        };
        assert_eq!(
            verify(policy, &[last, wrapped]),
            Err(Error::SequenceMismatch)
        );
    }

    #[test]
    fn maximum_manifest_and_key_lengths_are_inclusive() {
        let key = "K".repeat(MAX_KEY_ID_BYTES);
        let binding = KeyBinding {
            key_id: &key,
            ..BINDING
        };
        let policy = SealPolicy {
            binding,
            first_sequence: 1,
            start_us: 0,
            end_us: 65_536,
            max_entries: MAX_ENTRIES,
            expected_sha256: "53b0fec1c5a56bfb8f9780c7c128d110f6e9064b7f2e27e74117e054ec264c4d",
        };
        let mut entries = Vec::new();
        entries.try_reserve_exact(MAX_ENTRIES + 1).unwrap();
        for sequence in 1..=policy.end_us {
            entries.push(ManifestEntry {
                binding,
                sequence,
                start_us: sequence - 1,
                end_us: sequence,
                ..FIRST
            });
        }
        assert_eq!(
            verify(policy, &entries),
            Ok(VerificationSummary {
                checked: MAX_ENTRIES
            })
        );
        entries.push(FIRST);
        assert_eq!(verify(policy, &entries), Err(Error::InvalidCount));
    }
}

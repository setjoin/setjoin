//! Forensic watermark metadata for one Meet recording rendition.
//! The caller supplies an independently trusted binding, reserves a fresh
//! nonce per issuance and keeps the current epoch and nonce fenced through use.
//! This unkeyed commitment checks an extracted mark against that binding.
//! It cannot authenticate the extractor, prove embedding or grant media access.
#![forbid(unsafe_code)]

use setjoin_contracts::{
    command::request_digest_v1,
    ids::{Digest, RecordingId},
};
use std::fmt::{self, Write};

/// Keep the viewer pseudonym and nonce out of diagnostics and embedded data.
#[derive(Clone, Copy)]
pub struct WatermarkBinding {
    pub tenant_id: i64,
    pub recording: RecordingId,
    /// Nonzero, tenant-scoped digest supplied by the trusted identity layer.
    pub viewer_digest: Digest,
    /// Current positive BIGINT issuance generation.
    pub epoch: u64,
    pub nonce: [u8; 16],
}

/// Embed both fields and require both back from the extractor.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct WatermarkReceipt {
    pub epoch: u64,
    pub commitment: Digest,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatermarkError {
    InvalidTenant,
    InvalidViewerDigest,
    InvalidEpoch,
    InvalidNonce,
    ReceiptEncoding,
    EpochMismatch,
    CommitmentMismatch,
}

/// Plan the mark without accepting a viewer name, address or account ID.
pub fn plan_watermark_embedding(
    binding: WatermarkBinding,
) -> Result<WatermarkReceipt, WatermarkError> {
    if binding.tenant_id <= 0 {
        return Err(WatermarkError::InvalidTenant);
    }
    if binding.viewer_digest.0 == [0; 32] {
        return Err(WatermarkError::InvalidViewerDigest);
    }
    if !(1..=i64::MAX as u64).contains(&binding.epoch) {
        return Err(WatermarkError::InvalidEpoch);
    }
    if binding.nonce == [0; 16] {
        return Err(WatermarkError::InvalidNonce);
    }

    let encoded = encode(binding).map_err(|_| WatermarkError::ReceiptEncoding)?;
    let commitment = Digest::from_hex(&request_digest_v1(&encoded))
        .map_err(|_| WatermarkError::ReceiptEncoding)?;
    if commitment.0 == [0; 32] {
        return Err(WatermarkError::ReceiptEncoding);
    }
    Ok(WatermarkReceipt {
        epoch: binding.epoch,
        commitment,
    })
}

// Versioned ASCII with space-delimited decimal IDs and fixed-width lowercase
// hex. No character in this alphabet is escaped by request_digest_v1.
fn encode(binding: WatermarkBinding) -> Result<String, fmt::Error> {
    // Three positive BIGINTs (at most 19 digits each) and 96 hex digits.
    let mut out = String::with_capacity(192);
    writeln!(out, "setjoin/recording/watermark/v1")?;
    write!(out, "{} {} ", binding.tenant_id, binding.recording.get())?;
    for byte in binding.viewer_digest.0 {
        write!(out, "{byte:02x}")?;
    }
    write!(out, " {} ", binding.epoch)?;
    for byte in binding.nonce {
        write!(out, "{byte:02x}")?;
    }
    out.push('\n');
    Ok(out)
}

/// Recompute from live trusted facts, never from receipt claims. Rotate the
/// nonce on expiry or consumption to invalidate receipts within one epoch.
pub fn verify_watermark_receipt(
    current: WatermarkBinding,
    observed: WatermarkReceipt,
) -> Result<(), WatermarkError> {
    let expected = plan_watermark_embedding(current)?;
    if observed.epoch != expected.epoch {
        return Err(WatermarkError::EpochMismatch);
    }
    // Accumulate all 32 differences without an early exit on the first mismatch.
    let mut diff = 0u8;
    for (a, b) in observed.commitment.0.into_iter().zip(expected.commitment.0) {
        diff |= std::hint::black_box(a ^ b);
    }
    if diff != 0 {
        return Err(WatermarkError::CommitmentMismatch);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use WatermarkError::*;

    fn binding() -> WatermarkBinding {
        WatermarkBinding {
            tenant_id: 12,
            recording: RecordingId::new(345).unwrap(),
            viewer_digest: Digest([0x0a; 32]),
            epoch: 678,
            nonce: [0xbc; 16],
        }
    }

    #[test]
    fn v1_receipt_matches_independent_sha256_vector() -> Result<(), WatermarkError> {
        let current = binding();
        let receipt = plan_watermark_embedding(current)?;
        let WatermarkReceipt { epoch, commitment } = receipt;
        assert_eq!(epoch, 678);
        assert_eq!(
            commitment,
            Digest::from_hex("44af04718056e0a729a32dfefb13108ed43de24f95dcdc4acd159fdb06b959da")
                .unwrap()
        );
        verify_watermark_receipt(current, receipt)
    }

    #[test]
    fn rejects_rebinding_and_nonce_replay_within_epoch() -> Result<(), WatermarkError> {
        let current = binding();
        let receipt = plan_watermark_embedding(current)?;
        let mut viewer_digest = current.viewer_digest;
        viewer_digest.0[31] ^= 1;
        let mut nonce = current.nonce;
        nonce[15] ^= 1;
        for other in [
            WatermarkBinding {
                tenant_id: 13,
                ..current
            },
            WatermarkBinding {
                recording: RecordingId::new(346).unwrap(),
                ..current
            },
            // The same digits as 12 and 345 without field separators.
            WatermarkBinding {
                tenant_id: 123,
                recording: RecordingId::new(45).unwrap(),
                ..current
            },
            WatermarkBinding {
                viewer_digest,
                ..current
            },
            WatermarkBinding { nonce, ..current },
        ] {
            assert_eq!(
                verify_watermark_receipt(other, receipt),
                Err(CommitmentMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn rejects_stale_future_and_relabelled_receipts() -> Result<(), WatermarkError> {
        let current = binding();
        let receipt = plan_watermark_embedding(current)?;
        for epoch in [0, 677, 679, u64::MAX] {
            let edited = WatermarkReceipt { epoch, ..receipt };
            assert_eq!(
                verify_watermark_receipt(current, edited),
                Err(EpochMismatch)
            );
        }
        for epoch in [677, 679] {
            let mut other = plan_watermark_embedding(WatermarkBinding { epoch, ..current })?;
            assert_eq!(verify_watermark_receipt(current, other), Err(EpochMismatch));
            other.epoch = current.epoch;
            assert_eq!(
                verify_watermark_receipt(current, other),
                Err(CommitmentMismatch)
            );
        }
        Ok(())
    }

    #[test]
    fn detects_tampering_in_every_commitment_byte() -> Result<(), WatermarkError> {
        let current = binding();
        let receipt = plan_watermark_embedding(current)?;
        for index in 0..32 {
            let mut edited = receipt;
            edited.commitment.0[index] ^= 1;
            assert_eq!(
                verify_watermark_receipt(current, edited),
                Err(CommitmentMismatch)
            );
        }
        // Equal differences at opposite ends must never cancel each other.
        let mut edited = receipt;
        edited.commitment.0[0] ^= 0x80;
        edited.commitment.0[31] ^= 0x80;
        assert_eq!(
            verify_watermark_receipt(current, edited),
            Err(CommitmentMismatch)
        );
        let missing = WatermarkReceipt {
            commitment: Digest([0; 32]),
            ..receipt
        };
        assert_eq!(
            verify_watermark_receipt(current, missing),
            Err(CommitmentMismatch)
        );
        Ok(())
    }

    #[test]
    fn rejects_missing_or_out_of_range_facts_at_both_boundaries() -> Result<(), WatermarkError> {
        let current = binding();
        let receipt = plan_watermark_embedding(current)?;
        let reject = |invalid, error| {
            assert_eq!(plan_watermark_embedding(invalid).err(), Some(error));
            assert_eq!(verify_watermark_receipt(invalid, receipt), Err(error));
        };
        for tenant_id in [i64::MIN, -1, 0] {
            reject(
                WatermarkBinding {
                    tenant_id,
                    ..current
                },
                InvalidTenant,
            );
        }
        for epoch in [0, i64::MAX as u64 + 1, u64::MAX] {
            reject(WatermarkBinding { epoch, ..current }, InvalidEpoch);
        }
        reject(
            WatermarkBinding {
                viewer_digest: Digest([0; 32]),
                ..current
            },
            InvalidViewerDigest,
        );
        reject(
            WatermarkBinding {
                nonce: [0; 16],
                ..current
            },
            InvalidNonce,
        );
        Ok(())
    }

    #[test]
    fn preserves_full_positive_bigint_range() -> Result<(), WatermarkError> {
        for id in [1, i64::MAX] {
            let current = WatermarkBinding {
                tenant_id: id,
                recording: RecordingId::new(id).unwrap(),
                epoch: id as u64,
                ..binding()
            };
            verify_watermark_receipt(current, plan_watermark_embedding(current)?)?;
        }
        Ok(())
    }
}

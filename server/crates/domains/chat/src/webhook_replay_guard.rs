//! Incoming Chat webhooks. Share one guard across tenants and handlers. Its
//! replay history is process-local and lost on restart. Multiple receivers
//! need shared atomic replay storage before dispatch can be enabled.
//!
//! Resolve an enabled tenant and its dedicated HMAC key (at least 32 bytes)
//! from server configuration. Keep the same guard across key rotations.
//! Reject duplicate headers, cap the body while reading and pass the exact
//! bytes to admission before parsing. Never log bodies, IDs or signatures.
#![forbid(unsafe_code)]

use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_SKEW_SECS: u64 = 300;
pub const MAX_ID_BYTES: usize = 128;
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
pub const MAX_LIVE_DELIVERIES: usize = 4_096;
pub const MAX_TENANT_DELIVERIES: usize = MAX_LIVE_DELIVERIES / 4;

/// Trusted limits. A tenant may lower either hard cap.
#[derive(Clone, Copy)]
pub struct TenantPolicy {
    pub tenant_id: i64,
    pub max_payload_bytes: usize,
    pub max_live_deliveries: usize,
}

pub struct Delivery<'a> {
    pub unix_seconds: i64,
    pub nonce: &'a str,
    pub delivery_id: &'a str,
    pub body: &'a [u8],
    /// Decoded, full HMAC-SHA256 tag.
    pub signature: &'a [u8],
}

/// Internal reasons only. Return an opaque denial to the sender.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidPolicy,
    InvalidPayload,
    InvalidMetadata,
    InvalidTime,
    InvalidSignature,
    Replay,
    TenantCapacity,
    AtCapacity,
}

type Digest32 = CtOutput<Sha256>;

struct Receipt {
    tenant_id: i64,
    nonce: Digest32,
    delivery_id: Digest32,
    valid_through: i64,
}

#[derive(Default)]
pub struct WebhookReplayGuard {
    live: Vec<Receipt>,
    last_seconds: i64,
}

fn valid_id(id: &str) -> bool {
    (1..=MAX_ID_BYTES).contains(&id.len())
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

impl Delivery<'_> {
    fn authenticate(
        &self,
        tenant_id: i64,
        hmac_sha256: impl FnOnce(&[&[u8]]) -> Option<[u8; 32]>,
    ) -> Result<(), Denial> {
        let tag: [u8; 32] = self
            .signature
            .try_into()
            .map_err(|_| Denial::InvalidSignature)?;
        let expected = hmac_sha256(&[
            b"setjoin-chat-incoming-v1\0",
            &tenant_id.to_be_bytes(),
            &self.unix_seconds.to_be_bytes(),
            self.nonce.as_bytes(),
            b"\0",
            self.delivery_id.as_bytes(),
            b"\0",
            self.body,
        ])
        .ok_or(Denial::InvalidSignature)?;
        let supplied = Digest32::new(tag.into());
        let matches = supplied == Digest32::new(expected.into());
        let empty = supplied == Digest32::new([0; 32].into());
        if !matches | empty {
            return Err(Denial::InvalidSignature);
        }
        Ok(())
    }
}

impl WebhookReplayGuard {
    /// Use trusted UTC Unix seconds and a server HMAC-SHA256 provider keyed
    /// for this tenant. It must authenticate the concatenation of the supplied
    /// slices in order and return None on failure. Sign the literal prefix
    /// `setjoin-chat-incoming-v1\0`, big-endian i64 tenant and Unix seconds,
    /// NUL-terminated ASCII nonce, NUL-terminated ASCII delivery ID and raw
    /// body. The outbound timestamp/body signature cannot bind IDs.
    ///
    /// Success consumes both IDs even if downstream handling fails.
    pub fn admit(
        &mut self,
        policy: TenantPolicy,
        delivery: Delivery<'_>,
        now_seconds: i64,
        hmac_sha256: impl FnOnce(&[&[u8]]) -> Option<[u8; 32]>,
    ) -> Result<(), Denial> {
        if policy.tenant_id <= 0
            || !(1..=MAX_PAYLOAD_BYTES).contains(&policy.max_payload_bytes)
            || !(1..=MAX_TENANT_DELIVERIES).contains(&policy.max_live_deliveries)
        {
            return Err(Denial::InvalidPolicy);
        }
        if delivery.body.is_empty() || delivery.body.len() > policy.max_payload_bytes {
            return Err(Denial::InvalidPayload);
        }
        if !valid_id(delivery.nonce) || !valid_id(delivery.delivery_id) {
            return Err(Denial::InvalidMetadata);
        }
        let timestamp = delivery.unix_seconds;
        if now_seconds <= 0
            || now_seconds < self.last_seconds
            || timestamp <= 0
            || now_seconds.abs_diff(timestamp) > MAX_SKEW_SECS
        {
            return Err(Denial::InvalidTime);
        }
        // Keep a full window from receipt, and cover the last admissible
        // second of a future-dated delivery even when it arrives early.
        let valid_through = now_seconds
            .max(timestamp)
            .checked_add_unsigned(MAX_SKEW_SECS)
            .ok_or(Denial::InvalidTime)?;

        delivery.authenticate(policy.tenant_id, hmac_sha256)?;
        self.last_seconds = now_seconds;
        // Sender timestamps can arrive out of order. Only expired entries
        // may be removed, including when either capacity limit is hit.
        self.live.retain(|entry| entry.valid_through >= now_seconds);
        let nonce = Digest32::new(Sha256::digest(delivery.nonce.as_bytes()));
        let delivery_id = Digest32::new(Sha256::digest(delivery.delivery_id.as_bytes()));
        let mut count = 0_usize;
        let mut replay = false;
        for entry in &self.live {
            if entry.tenant_id == policy.tenant_id {
                count = count.checked_add(1).ok_or(Denial::AtCapacity)?;
                // Compare both fixed-size digests for every tenant entry.
                replay |= (entry.nonce == nonce) | (entry.delivery_id == delivery_id);
            }
        }
        if replay {
            return Err(Denial::Replay);
        }
        if count >= policy.max_live_deliveries {
            return Err(Denial::TenantCapacity);
        }
        if self.live.len() >= MAX_LIVE_DELIVERIES {
            return Err(Denial::AtCapacity);
        }
        self.live.try_reserve(1).map_err(|_| Denial::AtCapacity)?;
        self.live.push(Receipt {
            tenant_id: policy.tenant_id,
            nonce,
            delivery_id,
            valid_through,
        });
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: TenantPolicy = TenantPolicy {
        tenant_id: 1,
        max_payload_bytes: 2,
        max_live_deliveries: 2,
    };
    // HMAC-SHA256 of FRAME with the test key bytes 0 through 31.
    const FRAME: &[u8] = b"setjoin-chat-incoming-v1\0\x00\x00\x00\x00\x00\x00\x00\x01\
                           \x00\x00\x00\x00\x00\x00\x03\xe8nonce\0delivery\0{}";
    const TAG: [u8; 32] = [
        108, 18, 210, 84, 111, 93, 187, 218, 43, 114, 91, 93, 152, 186, 91, 70, 128, 234, 226, 38,
        191, 61, 94, 234, 131, 23, 156, 147, 106, 255, 135, 42,
    ];
    const DELIVERY: Delivery<'static> = Delivery {
        unix_seconds: 1_000,
        nonce: "nonce",
        delivery_id: "delivery",
        body: b"{}",
        signature: &TAG,
    };

    fn fixture_mac(parts: &[&[u8]]) -> Option<[u8; 32]> {
        (parts.concat() == FRAME).then_some(TAG)
    }

    // Simulate an authenticated delivery for the cache and limit tests.
    fn admit(
        guard: &mut WebhookReplayGuard,
        policy: TenantPolicy,
        nonce: &str,
        delivery_id: &str,
        timestamp: i64,
        now: i64,
    ) -> Result<(), Denial> {
        let delivery = Delivery {
            unix_seconds: timestamp,
            nonce,
            delivery_id,
            ..DELIVERY
        };
        guard.admit(policy, delivery, now, |_| Some(TAG))
    }

    #[test]
    fn signature_binds_the_exact_body_and_all_replay_metadata() {
        let mut guard = WebhookReplayGuard::default();
        for delivery in [
            Delivery {
                unix_seconds: 999,
                ..DELIVERY
            },
            Delivery {
                nonce: "Nonce",
                ..DELIVERY
            },
            Delivery {
                delivery_id: "other",
                ..DELIVERY
            },
            Delivery {
                body: b"[]",
                ..DELIVERY
            },
        ] {
            assert_eq!(
                guard.admit(POLICY, delivery, 1_000, fixture_mac),
                Err(Denial::InvalidSignature)
            );
        }
        let other = TenantPolicy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(
            guard.admit(other, DELIVERY, 1_000, fixture_mac),
            Err(Denial::InvalidSignature)
        );
        assert_eq!(guard.admit(POLICY, DELIVERY, 1_000, fixture_mac), Ok(()));
    }

    #[test]
    fn bad_tags_and_unavailable_signer_never_charge_or_advance_time() {
        let mut guard = WebhookReplayGuard::default();
        let mut first = TAG;
        let mut last = TAG;
        first[0] ^= 1;
        last[31] ^= 1;
        for signature in [&first[..], &last, &TAG[..31], &[1; 33], &[]] {
            let delivery = Delivery {
                signature,
                ..DELIVERY
            };
            assert_eq!(
                guard.admit(POLICY, delivery, 1_001, fixture_mac),
                Err(Denial::InvalidSignature)
            );
        }
        let zero = Delivery {
            signature: &[0; 32],
            ..DELIVERY
        };
        assert_eq!(
            guard.admit(POLICY, zero, 1_001, |_| Some([0; 32])),
            Err(Denial::InvalidSignature)
        );
        assert_eq!(
            guard.admit(POLICY, DELIVERY, 1_001, |_| None),
            Err(Denial::InvalidSignature)
        );
        assert_eq!(guard.admit(POLICY, DELIVERY, 1_000, fixture_mac), Ok(()));
        assert_eq!(
            guard.admit(POLICY, DELIVERY, 1_000, |_| None),
            Err(Denial::InvalidSignature)
        );
    }

    #[test]
    fn invalid_policy_body_and_ids_fail_before_signing() {
        let mut guard = WebhookReplayGuard::default();
        let never = |_: &[&[u8]]| panic!("unexpected signer call");
        for policy in [
            TenantPolicy {
                tenant_id: 0,
                ..POLICY
            },
            TenantPolicy {
                max_payload_bytes: 0,
                ..POLICY
            },
            TenantPolicy {
                max_payload_bytes: MAX_PAYLOAD_BYTES + 1,
                ..POLICY
            },
            TenantPolicy {
                max_live_deliveries: 0,
                ..POLICY
            },
            TenantPolicy {
                max_live_deliveries: MAX_TENANT_DELIVERIES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                guard.admit(policy, DELIVERY, 1_000, never),
                Err(Denial::InvalidPolicy)
            );
        }
        for body in [&b""[..], b"abc"] {
            let delivery = Delivery { body, ..DELIVERY };
            assert_eq!(
                guard.admit(POLICY, delivery, 1_000, never),
                Err(Denial::InvalidPayload)
            );
        }
        let long = "x".repeat(MAX_ID_BYTES + 1);
        for id in ["", " ", " x", "a\0b", "x\r\n", "x\u{202e}", &long] {
            for delivery in [
                Delivery {
                    nonce: id,
                    ..DELIVERY
                },
                Delivery {
                    delivery_id: id,
                    ..DELIVERY
                },
            ] {
                assert_eq!(
                    guard.admit(POLICY, delivery, 1_000, never),
                    Err(Denial::InvalidMetadata)
                );
            }
        }
        let policy = TenantPolicy {
            max_payload_bytes: MAX_PAYLOAD_BYTES,
            ..POLICY
        };
        let body = vec![0; MAX_PAYLOAD_BYTES];
        let id = "x".repeat(MAX_ID_BYTES);
        let delivery = Delivery {
            body: &body,
            nonce: &id,
            ..DELIVERY
        };
        assert_eq!(guard.admit(policy, delivery, 1_000, |_| Some(TAG)), Ok(()));
    }

    #[test]
    fn inclusive_skew_rejects_clock_rollback_and_overflow() {
        let mut guard = WebhookReplayGuard::default();
        for (timestamp, now) in [
            (0, 1),
            (1, 0),
            (-1, 1),
            (i64::MIN, 1),
            (699, 1_000),
            (1_301, 1_000),
            (i64::MAX, i64::MAX - 1),
            (i64::MAX - 300, i64::MAX),
        ] {
            assert_eq!(
                admit(&mut guard, POLICY, "n", "d", timestamp, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(admit(&mut guard, POLICY, "a", "b", 700, 1_000), Ok(()));
        assert_eq!(admit(&mut guard, POLICY, "c", "d", 1_300, 1_000), Ok(()));
        assert_eq!(
            admit(&mut guard, POLICY, "c", "d", 1_300, 1_600),
            Err(Denial::Replay)
        );
        assert_eq!(admit(&mut guard, POLICY, "c", "d", 1_601, 1_601), Ok(()));
        assert_eq!(
            admit(&mut guard, POLICY, "a", "b", 700, 1_000),
            Err(Denial::InvalidTime)
        );
    }

    #[test]
    fn either_id_blocks_replay_only_inside_its_tenant() {
        let mut guard = WebhookReplayGuard::default();
        assert_eq!(admit(&mut guard, POLICY, "n", "d", 1_000, 1_000), Ok(()));
        for (nonce, id) in [("n", "d"), ("n", "d2"), ("n2", "d")] {
            assert_eq!(
                admit(&mut guard, POLICY, nonce, id, 1_001, 1_001),
                Err(Denial::Replay)
            );
        }
        assert_eq!(admit(&mut guard, POLICY, "n2", "d2", 1_001, 1_001), Ok(()));
        assert_eq!(
            admit(&mut guard, POLICY, "n3", "d3", 1_001, 1_001),
            Err(Denial::TenantCapacity)
        );
        let other = TenantPolicy {
            tenant_id: 2,
            ..POLICY
        };
        assert_eq!(admit(&mut guard, other, "n", "d", 1_001, 1_001), Ok(()));
        assert_eq!(
            admit(&mut guard, POLICY, "n", "d", 1_000, 1_001),
            Err(Denial::Replay)
        );
    }

    #[test]
    fn global_pressure_reclaims_only_expired_entries_out_of_order() {
        let mut guard = WebhookReplayGuard::default();
        for tenant_id in 1..=MAX_LIVE_DELIVERIES as i64 {
            let policy = TenantPolicy {
                tenant_id,
                ..POLICY
            };
            let timestamp = if tenant_id == 1 { 1_300 } else { 1_000 };
            assert_eq!(
                admit(&mut guard, policy, "n", "d", timestamp, 1_000),
                Ok(())
            );
        }
        assert_eq!(
            admit(&mut guard, POLICY, "new", "id", 1_300, 1_300),
            Err(Denial::AtCapacity)
        );
        assert_eq!(admit(&mut guard, POLICY, "new", "id", 1_301, 1_301), Ok(()));
        assert_eq!(guard.live.len(), 2);
        assert_eq!(
            admit(&mut guard, POLICY, "n", "d", 1_300, 1_301),
            Err(Denial::Replay)
        );
    }
}

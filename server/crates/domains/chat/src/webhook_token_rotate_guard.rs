//! Process-local Chat webhook verifier. Serialize management and dispatch with
//! fresh server grants and a trusted monotonic clock in seconds. Persist rotations
//! and revocations in the owning service before enabling multiple receivers.
//! Replay protection and delivery deduplication are separate admission checks.
#![forbid(unsafe_code)]

pub use crate::thread_lock_acl_guard::{Actor, Membership, Origin, Role};
pub use crate::webhook_replay_guard::MAX_PAYLOAD_BYTES;
use sha2::{digest, digest::CtOutput, digest::Mac, Digest as _, Sha256};
use std::collections::HashMap;

pub const MAX_WEBHOOKS: usize = 4_096;
pub const MAX_TENANT_WEBHOOKS: usize = MAX_WEBHOOKS / 4;
pub const MAX_OVERLAP_SECS: i64 = 86_400;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub channel_id: i64,
    pub webhook_id: i64,
}

/// Independently resolved webhook and verified principal. Omit membership
/// for disabled, departed or unentitled users. Never deserialize grants.
#[derive(Clone, Copy)]
pub struct Access {
    pub scope: Scope,
    pub actor: Actor,
    pub origin: Origin,
    pub membership: Option<Membership>,
}

/// Internal reasons only. Return a uniform denial to webhook senders.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    Forbidden,
    InvalidTime,
    InvalidKey,
    InvalidOverlap,
    OverlapActive,
    AlreadyRegistered,
    Revoked,
    InvalidPayload,
    InvalidSignature,
    TenantCapacity,
    AtCapacity,
}

impl Scope {
    fn validate(self) -> Result<(), Denial> {
        if self.tenant_id <= 0 || self.channel_id <= 0 || self.webhook_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

impl Access {
    fn require_direct_user(self) -> Result<(), Denial> {
        if self.origin != Origin::DirectUser || self.actor.guest || self.actor.user_id <= 0 {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }

    fn authorize(self, scope: Scope) -> Result<(), Denial> {
        scope.validate()?;
        self.require_direct_user()?;
        let member = self.membership.ok_or(Denial::Forbidden)?;
        if self.scope != scope
            || self.actor.tenant_id != scope.tenant_id
            || member.channel.tenant_id != scope.tenant_id
            || member.channel.channel_id != scope.channel_id
            || member.user_id != self.actor.user_id
            || member.role != Role::Moderator
            || !member.can_post
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

// Keep only keyed hash states and constant-time key fingerprints. No secret
// material or supplied bytes in Debug, denial values or success receipts.
struct Active {
    current: HmacSha256,
    fingerprint: CtOutput<Sha256>,
    previous: Option<Previous>,
}

struct Previous {
    until: i64,
    // Retain the fingerprint after expiry to prevent immediate key recycling.
    fingerprint: CtOutput<Sha256>,
    mac: Option<HmacSha256>,
}

struct Record {
    last_seen: i64,
    active: Option<Active>,
}

#[derive(Default)]
pub struct WebhookTokenRotateGuard {
    records: HashMap<Scope, Record>,
}

fn fingerprint(key: &[u8; 32]) -> Result<CtOutput<Sha256>, Denial> {
    if CtOutput::<Sha256>::new((*key).into()) == CtOutput::new([0; 32].into()) {
        return Err(Denial::InvalidKey);
    }
    Ok(CtOutput::new(Sha256::digest(key)))
}

impl WebhookTokenRotateGuard {
    /// Register once with a dedicated random key from trusted configuration.
    /// Revoked IDs count against both limits and cannot be registered again.
    pub fn register(
        &mut self,
        scope: Scope,
        access: Access,
        key: &[u8; 32],
        now: i64,
    ) -> Result<(), Denial> {
        access.authorize(scope)?;
        if now < 0 {
            return Err(Denial::InvalidTime);
        }
        let fingerprint = fingerprint(key)?;
        if self.records.contains_key(&scope) {
            return Err(Denial::AlreadyRegistered);
        }
        if self.records.len() >= MAX_WEBHOOKS {
            return Err(Denial::AtCapacity);
        }
        let count = self
            .records
            .keys()
            .filter(|s| s.tenant_id == scope.tenant_id)
            .count();
        if count >= MAX_TENANT_WEBHOOKS {
            return Err(Denial::TenantCapacity);
        }
        self.records
            .try_reserve(1)
            .map_err(|_| Denial::AtCapacity)?;
        self.records.insert(
            scope,
            Record {
                last_seen: now,
                active: Some(Active {
                    current: HmacSha256::scoped(scope, key),
                    fingerprint,
                    previous: None,
                }),
            },
        );
        Ok(())
    }

    fn record(&mut self, scope: Scope, now: i64) -> Result<&mut Record, Denial> {
        scope.validate()?;
        let record = self.records.get_mut(&scope).ok_or(Denial::Forbidden)?;
        if now < 0 || now < record.last_seen {
            return Err(Denial::InvalidTime);
        }
        Ok(record)
    }

    /// Both keys verify from now until the returned exclusive deadline.
    /// No second rotation may shorten or extend that window.
    pub fn rotate(
        &mut self,
        scope: Scope,
        access: Access,
        key: &[u8; 32],
        overlap_secs: i64,
        now: i64,
    ) -> Result<i64, Denial> {
        access.authorize(scope)?;
        let record = self.record(scope, now)?;
        if !(1..=MAX_OVERLAP_SECS).contains(&overlap_secs) {
            return Err(Denial::InvalidOverlap);
        }
        let until = now.checked_add(overlap_secs).ok_or(Denial::InvalidTime)?;
        let active = record.active.as_mut().ok_or(Denial::Revoked)?;
        let next = fingerprint(key)?;
        let mut reused = active.fingerprint == next;
        if let Some(previous) = &active.previous {
            if now < previous.until {
                return Err(Denial::OverlapActive);
            }
            reused |= previous.fingerprint == next;
        }
        if reused {
            return Err(Denial::InvalidKey);
        }
        active.previous = Some(Previous {
            until,
            fingerprint: std::mem::replace(&mut active.fingerprint, next),
            mac: Some(std::mem::replace(
                &mut active.current,
                HmacSha256::scoped(scope, key),
            )),
        });
        record.last_seen = now;
        Ok(until)
    }

    /// Immediately drop both verifiers, even mid-overlap. Repeated calls
    /// still require current moderator authority and a valid clock.
    pub fn revoke(&mut self, scope: Scope, access: Access, now: i64) -> Result<(), Denial> {
        access.authorize(scope)?;
        let record = self.record(scope, now)?;
        record.active = None;
        record.last_seen = now;
        Ok(())
    }

    /// Verify the full binary HMAC-SHA256 of the literal prefix
    /// `setjoin-chat-webhook-v1\0`, then tenant, channel and webhook IDs as
    /// big-endian i64 values, then the exact message bytes. Resolve scope from
    /// the trusted route. Do not infer which key matched from the result.
    pub fn verify(
        &mut self,
        scope: Scope,
        message: &[u8],
        signature: &[u8],
        now: i64,
    ) -> Result<(), Denial> {
        let record = self.record(scope, now)?;
        let active = record.active.as_mut().ok_or(Denial::Revoked)?;
        if message.is_empty() || message.len() > MAX_PAYLOAD_BYTES {
            return Err(Denial::InvalidPayload);
        }
        if signature.len() != 32 {
            return Err(Denial::InvalidSignature);
        }

        let matches = |mac: &HmacSha256| {
            mac.clone()
                .chain_update(message)
                .verify_slice(signature)
                .is_ok()
        };
        let mut valid = matches(&active.current);
        if let Some(previous) = &mut active.previous {
            if now >= previous.until {
                // A failed old-key attempt at expiry must not leave a window
                // that can reopen if the clock subsequently goes backwards.
                previous.mac = None;
                record.last_seen = record.last_seen.max(previous.until);
            } else if let Some(mac) = &previous.mac {
                valid |= matches(mac);
            }
        }
        if !valid {
            return Err(Denial::InvalidSignature);
        }
        record.last_seen = now;
        Ok(())
    }
}

// Chat depends on sha2, with digest's Mac traits enabled via authz.
// RFC 2104 for a fixed 32-byte key. RustCrypto supplies Mac::verify_slice.
#[derive(Clone)]
struct HmacSha256 {
    inner: Sha256,
    outer: Sha256,
}

impl HmacSha256 {
    fn scoped(scope: Scope, key: &[u8; 32]) -> Self {
        let padded = |pad| {
            let mut block = [pad; 64];
            for (slot, byte) in block.iter_mut().zip(key) {
                *slot ^= byte;
            }
            Sha256::new().chain_update(block)
        };
        Self {
            inner: padded(0x36)
                .chain_update(b"setjoin-chat-webhook-v1\0")
                .chain_update(scope.tenant_id.to_be_bytes())
                .chain_update(scope.channel_id.to_be_bytes())
                .chain_update(scope.webhook_id.to_be_bytes()),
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
    use crate::reaction_pin_policy::Channel;
    use Denial::*;

    const SCOPE: Scope = Scope {
        tenant_id: 1,
        channel_id: 2,
        webhook_id: 3,
    };
    const MOD: Access = moderator(SCOPE);
    const BODY: &[u8] = b"{}";
    // Independent HMAC-SHA256 vectors for SCOPE and BODY with test keys
    // consisting of 32 copies of 1, 2 and 3 respectively.
    const FIRST: [u8; 32] = [
        131, 212, 251, 26, 0, 124, 53, 58, 125, 34, 155, 4, 68, 69, 168, 203, 7, 54, 45, 140, 14,
        64, 225, 213, 27, 134, 6, 2, 38, 229, 12, 133,
    ];
    const SECOND: [u8; 32] = [
        17, 229, 13, 82, 215, 54, 110, 6, 225, 220, 42, 68, 206, 188, 19, 177, 16, 83, 46, 117, 5,
        179, 75, 152, 53, 246, 106, 128, 63, 82, 222, 164,
    ];
    const THIRD: [u8; 32] = [
        160, 193, 208, 69, 70, 212, 71, 55, 114, 7, 215, 106, 171, 109, 74, 197, 238, 106, 132, 88,
        17, 234, 106, 163, 185, 149, 219, 200, 210, 142, 16, 99,
    ];

    const fn moderator(scope: Scope) -> Access {
        Access {
            scope,
            actor: Actor {
                tenant_id: scope.tenant_id,
                user_id: 4,
                guest: false,
            },
            origin: Origin::DirectUser,
            membership: Some(Membership {
                channel: Channel {
                    tenant_id: scope.tenant_id,
                    channel_id: scope.channel_id,
                },
                user_id: 4,
                role: Role::Moderator,
                can_post: true,
            }),
        }
    }

    fn registered() -> WebhookTokenRotateGuard {
        let mut guard = WebhookTokenRotateGuard::default();
        assert_eq!(guard.register(SCOPE, MOD, &[1; 32], 0), Ok(()));
        guard
    }

    #[test]
    fn overlap_is_mandatory_exclusive_and_cannot_be_truncated() {
        let mut guard = registered();
        for duration in [i64::MIN, -1, 0, MAX_OVERLAP_SECS + 1, i64::MAX] {
            assert_eq!(
                guard.rotate(SCOPE, MOD, &[2; 32], duration, 99),
                Err(InvalidOverlap)
            );
        }
        assert_eq!(guard.rotate(SCOPE, MOD, &[2; 32], 5, 10), Ok(15));
        for now in [10, 14] {
            assert_eq!(guard.verify(SCOPE, BODY, &SECOND, now), Ok(()));
            assert_eq!(guard.verify(SCOPE, BODY, &FIRST, now), Ok(()));
            assert_eq!(
                guard.rotate(SCOPE, MOD, &[3; 32], 5, now),
                Err(OverlapActive)
            );
        }

        assert_eq!(guard.verify(SCOPE, BODY, &FIRST, 15), Err(InvalidSignature));
        assert_eq!(guard.verify(SCOPE, BODY, &FIRST, 14), Err(InvalidTime));
        assert_eq!(guard.verify(SCOPE, BODY, &SECOND, 15), Ok(()));
        assert_eq!(guard.rotate(SCOPE, MOD, &[1; 32], 1, 15), Err(InvalidKey));
        assert_eq!(guard.rotate(SCOPE, MOD, &[3; 32], 1, 15), Ok(16));
        assert_eq!(guard.verify(SCOPE, BODY, &FIRST, 15), Err(InvalidSignature));
        assert_eq!(guard.verify(SCOPE, BODY, &SECOND, 15), Ok(()));
        assert_eq!(guard.verify(SCOPE, BODY, &THIRD, 15), Ok(()));
        assert_eq!(
            guard.verify(SCOPE, BODY, &SECOND, 16),
            Err(InvalidSignature)
        );
        assert_eq!(guard.verify(SCOPE, BODY, &THIRD, 16), Ok(()));
    }

    #[test]
    fn bad_time_overflow_and_invalid_keys_do_not_move_the_clock_or_drop_keys() {
        let mut guard = WebhookTokenRotateGuard::default();
        assert_eq!(guard.register(SCOPE, MOD, &[0; 32], 0), Err(InvalidKey));
        assert_eq!(guard.register(SCOPE, MOD, &[1; 32], -1), Err(InvalidTime));
        assert_eq!(guard.register(SCOPE, MOD, &[1; 32], 0), Ok(()));
        for key in [[0; 32], [1; 32]] {
            assert_eq!(guard.rotate(SCOPE, MOD, &key, 1, 100), Err(InvalidKey));
        }
        assert_eq!(guard.rotate(SCOPE, MOD, &[2; 32], 10, 1), Ok(11));
        for now in [i64::MIN, -1, 0] {
            assert_eq!(guard.rotate(SCOPE, MOD, &[3; 32], 1, now), Err(InvalidTime));
            assert_eq!(guard.revoke(SCOPE, MOD, now), Err(InvalidTime));
            assert_eq!(guard.verify(SCOPE, BODY, &SECOND, now), Err(InvalidTime));
        }
        assert_eq!(
            guard.rotate(SCOPE, MOD, &[3; 32], 2, i64::MAX - 1),
            Err(InvalidTime)
        );
        assert_eq!(guard.verify(SCOPE, BODY, &FIRST, 2), Ok(()));
        assert_eq!(guard.verify(SCOPE, BODY, &SECOND, 2), Ok(()));
        assert_eq!(
            guard.rotate(
                SCOPE,
                MOD,
                &[3; 32],
                MAX_OVERLAP_SECS,
                i64::MAX - MAX_OVERLAP_SECS
            ),
            Ok(i64::MAX)
        );
        assert_eq!(guard.verify(SCOPE, BODY, &SECOND, i64::MAX - 1), Ok(()));
        assert_eq!(guard.revoke(SCOPE, MOD, i64::MAX), Ok(()));
    }

    #[test]
    fn emergency_revoke_is_immediate_idempotent_and_terminal() {
        let mut guard = registered();
        assert_eq!(guard.rotate(SCOPE, MOD, &[2; 32], 60, 1), Ok(61));
        assert_eq!(guard.revoke(SCOPE, MOD, 1), Ok(()));
        assert_eq!(guard.revoke(SCOPE, MOD, 1), Ok(()));
        assert_eq!(guard.revoke(SCOPE, MOD, 0), Err(InvalidTime));
        let denied = Access {
            membership: None,
            ..MOD
        };
        assert_eq!(guard.revoke(SCOPE, denied, 2), Err(Forbidden));
        for tag in [&FIRST, &SECOND] {
            assert_eq!(guard.verify(SCOPE, BODY, tag, 1), Err(Revoked));
        }
        assert_eq!(guard.rotate(SCOPE, MOD, &[3; 32], 60, 2), Err(Revoked));
        assert_eq!(
            guard.register(SCOPE, MOD, &[1; 32], 2),
            Err(AlreadyRegistered)
        );
        assert_eq!(guard.verify(SCOPE, BODY, &FIRST, 62), Err(Revoked));
    }

    #[test]
    fn management_requires_a_current_direct_moderator_for_this_webhook() {
        let member = MOD.membership.unwrap();
        let with_member = |member| Access {
            membership: Some(member),
            ..MOD
        };
        let with_actor = |actor| Access { actor, ..MOD };
        let mut guard = registered();
        for access in [
            Access {
                membership: None,
                ..MOD
            },
            Access {
                origin: Origin::Agent,
                ..MOD
            },
            Access {
                origin: Origin::Impersonation,
                ..MOD
            },
            with_actor(Actor {
                guest: true,
                ..MOD.actor
            }),
            with_actor(Actor {
                tenant_id: 9,
                ..MOD.actor
            }),
            with_actor(Actor {
                user_id: 0,
                ..MOD.actor
            }),
            with_member(Membership {
                user_id: 5,
                ..member
            }),
            with_member(Membership {
                role: Role::Member,
                ..member
            }),
            with_member(Membership {
                can_post: false,
                ..member
            }),
            with_member(Membership {
                channel: Channel {
                    tenant_id: 9,
                    ..member.channel
                },
                ..member
            }),
            with_member(Membership {
                channel: Channel {
                    channel_id: 9,
                    ..member.channel
                },
                ..member
            }),
            moderator(Scope {
                webhook_id: 9,
                ..SCOPE
            }),
        ] {
            assert_eq!(guard.register(SCOPE, access, &[2; 32], 10), Err(Forbidden));
            assert_eq!(guard.rotate(SCOPE, access, &[2; 32], 5, 10), Err(Forbidden));
            assert_eq!(guard.revoke(SCOPE, access, 10), Err(Forbidden));
        }
        assert_eq!(guard.verify(SCOPE, BODY, &FIRST, 0), Ok(()));
    }

    #[test]
    fn every_scope_component_is_required_and_authenticated_even_with_equal_keys() {
        let mut guard = registered();
        for scope in [
            Scope {
                tenant_id: 0,
                ..SCOPE
            },
            Scope {
                channel_id: -1,
                ..SCOPE
            },
            Scope {
                webhook_id: 0,
                ..SCOPE
            },
        ] {
            assert_eq!(
                guard.register(scope, moderator(scope), &[1; 32], 1),
                Err(Forbidden)
            );
        }
        for scope in [
            Scope {
                tenant_id: 9,
                ..SCOPE
            },
            Scope {
                channel_id: 9,
                ..SCOPE
            },
            Scope {
                webhook_id: 9,
                ..SCOPE
            },
        ] {
            assert_eq!(guard.verify(scope, BODY, &FIRST, 1), Err(Forbidden));
            assert_eq!(guard.register(scope, moderator(scope), &[1; 32], 1), Ok(()));
            assert_eq!(guard.verify(scope, BODY, &FIRST, 1), Err(InvalidSignature));
            assert_eq!(guard.revoke(scope, MOD, 1), Err(Forbidden));
            assert_eq!(guard.revoke(scope, moderator(scope), i64::MAX), Ok(()));
        }
        assert_eq!(guard.verify(SCOPE, BODY, &FIRST, 0), Ok(()));
    }

    #[test]
    fn only_the_exact_message_and_full_tag_verify_and_errors_are_opaque() {
        let mut guard = registered();
        let mut first = FIRST;
        first[0] ^= 1;
        let mut last = FIRST;
        last[31] ^= 1;
        for tag in [&first[..], &last, &FIRST[..31], &[0; 32], &[1; 33], &[]] {
            assert_eq!(guard.verify(SCOPE, BODY, tag, 100), Err(InvalidSignature));
        }
        let error = guard
            .verify(SCOPE, b"private-body", &FIRST, 100)
            .unwrap_err();
        assert_eq!(format!("{error:?}"), "InvalidSignature");
        assert_eq!(guard.verify(SCOPE, b"", &FIRST, 100), Err(InvalidPayload));
        let oversized = vec![0; MAX_PAYLOAD_BYTES + 1];
        assert_eq!(
            guard.verify(SCOPE, &oversized, &FIRST, 100),
            Err(InvalidPayload)
        );
        assert_eq!(guard.verify(SCOPE, BODY, &FIRST, 0), Ok(()));
    }

    #[test]
    fn capacity_never_evicts_a_tombstone_or_blocks_management() {
        let mut guard = WebhookTokenRotateGuard::default();
        for tenant_id in 1..=(MAX_WEBHOOKS / MAX_TENANT_WEBHOOKS) as i64 {
            for webhook_id in 1..=MAX_TENANT_WEBHOOKS as i64 {
                let scope = Scope {
                    tenant_id,
                    webhook_id,
                    ..SCOPE
                };
                assert_eq!(guard.register(scope, moderator(scope), &[1; 32], 0), Ok(()));
            }
            if tenant_id == 1 {
                assert_eq!(guard.revoke(SCOPE, MOD, 1), Ok(()));
                let extra = Scope {
                    channel_id: 9,
                    ..SCOPE
                };
                assert_eq!(
                    guard.register(extra, moderator(extra), &[1; 32], 0),
                    Err(TenantCapacity)
                );
            }
        }
        let extra = Scope {
            tenant_id: 99,
            ..SCOPE
        };
        assert_eq!(
            guard.register(extra, moderator(extra), &[1; 32], 0),
            Err(AtCapacity)
        );
        assert_eq!(guard.verify(SCOPE, BODY, &FIRST, 1), Err(Revoked));
        let other = Scope {
            tenant_id: 2,
            ..SCOPE
        };
        assert_eq!(
            guard.rotate(other, moderator(other), &[2; 32], 10, 1),
            Ok(11)
        );
        assert_eq!(guard.revoke(other, moderator(other), 1), Ok(()));
    }
}

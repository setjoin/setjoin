//! Single-use LDAP DirSync / SyncRepl checkpoints for one authorized connector.
//! Serialize calls with connector changes. Supply live evidence from the source
//! owner, never from a cookie. Only seal bytes from a completed, authenticated
//! sync. The seal is local metadata and must never go on the LDAP wire.
//!
//! Keep one guard per connector. After reset, expiry or loss of this in-memory
//! state, require a full sync and fresh counters from the durable owner before
//! creating a replacement. A seal alone cannot restore a checkpoint.
#![forbid(unsafe_code)]

use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Digest, Sha256};

pub const MAX_COOKIE_BYTES: usize = 64 * 1024;
pub const MAX_TTL_SECONDS: i64 = 86_400;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Scope {
    pub tenant_id: i64,
    pub connector_id: i64,
}

/// Both counters are positive and must advance independently on every issue.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Version {
    pub generation: Generation,
    pub epoch: u64,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive limit on the opaque control value, before any encoding.
    pub max_cookie_bytes: usize,
    pub ttl_seconds: i64,
}

#[derive(Clone, Copy)]
pub enum ConnectorState {
    Active,
    Paused,
    Revoked,
    Reset,
}

/// A fresh, independently authorized snapshot for each operation. Revocation
/// and full resync invalidate the entire connector, including older versions.
#[derive(Clone, Copy)]
pub struct Live {
    pub scope: Scope,
    pub version: Version,
    pub state: ConnectorState,
    pub policy: Policy,
}

/// Store alongside the opaque cookie. No Debug or ordinary byte equality.
pub struct Seal {
    pub digest_sha256: [u8; 32],
    pub mac: [u8; 32],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidScope,
    InvalidKey,
    InvalidVersion,
    InvalidPolicy,
    InvalidClock,
    InvalidSize,
    InvalidSeal,
    Paused,
    Revoked,
    Reset,
    Expired,
    Replay,
    Outstanding,
    NoCheckpoint,
}

type Hash = CtOutput<Sha256>;

fn ct(bytes: [u8; 32]) -> Hash {
    Hash::new(bytes.into())
}

struct Pending {
    version: Version,
    issued_at: i64,
    expires_at: i64,
    digest: Hash,
}

enum State {
    Initial,
    Pending(Pending),
    Consumed(Version),
    Closed(Denial),
}

/// Fixed storage, with no connector registry, cookie bytes or peer identifiers.
pub struct Guard {
    scope: Scope,
    inner: Sha256,
    outer: Sha256,
    state: State,
    last_now: i64,
}

impl Guard {
    /// Use a dedicated random 32-byte key. Retain only keyed SHA-256 states.
    pub fn new(scope: Scope, key: &[u8; 32]) -> Result<Self, Denial> {
        if scope.tenant_id <= 0 || scope.connector_id <= 0 {
            return Err(Denial::InvalidScope);
        }
        if ct(*key) == ct([0; 32]) {
            return Err(Denial::InvalidKey);
        }
        // RFC 2104 with a fixed key shorter than the SHA-256 block size.
        let padded = |pad| {
            let mut block = [pad; 64];
            for (slot, byte) in block.iter_mut().zip(key) {
                *slot ^= byte;
            }
            Sha256::new().chain_update(block)
        };
        Ok(Self {
            scope,
            inner: padded(0x36)
                .chain_update(b"setjoin/ldap/delta-cookie/v1\0")
                .chain_update(scope.tenant_id.to_be_bytes())
                .chain_update(scope.connector_id.to_be_bytes()),
            outer: padded(0x5c),
            state: State::Initial,
            last_now: 0,
        })
    }

    // All fields following the domain separator have fixed widths.
    fn mac(&self, pending: &Pending) -> Hash {
        let inner = self
            .inner
            .clone()
            .chain_update(pending.version.generation.0.to_be_bytes())
            .chain_update(pending.version.epoch.to_be_bytes())
            .chain_update(pending.digest.clone().into_bytes())
            .chain_update(pending.issued_at.to_be_bytes())
            .chain_update(pending.expires_at.to_be_bytes())
            .finalize();
        Hash::new(self.outer.clone().chain_update(inner).finalize())
    }

    fn close(&mut self, reason: Denial) -> Result<(), Denial> {
        self.state = State::Closed(reason);
        Err(reason)
    }

    fn check(&mut self, live: Live, now: i64, size: usize) -> Result<(), Denial> {
        if live.scope != self.scope {
            return Err(Denial::InvalidScope);
        }
        if let State::Closed(reason) = self.state {
            return Err(reason);
        }
        match live.state {
            ConnectorState::Revoked => return self.close(Denial::Revoked),
            ConnectorState::Reset => return self.close(Denial::Reset),
            ConnectorState::Active | ConnectorState::Paused => {}
        }
        let version = live.version;
        if version.generation == Generation(0) || version.epoch == 0 {
            return Err(Denial::InvalidVersion);
        }
        if let State::Consumed(previous) = self.state {
            if version.generation <= previous.generation || version.epoch <= previous.epoch {
                return Err(Denial::Replay);
            }
        }
        if now < 0 || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        if let State::Pending(pending) = &self.state {
            if now >= pending.expires_at {
                return self.close(Denial::Expired);
            }
        }
        let policy = live.policy;
        if !(1..=MAX_COOKIE_BYTES).contains(&policy.max_cookie_bytes)
            || !(1..=MAX_TTL_SECONDS).contains(&policy.ttl_seconds)
        {
            return Err(Denial::InvalidPolicy);
        }
        if let State::Pending(pending) = &self.state {
            // A shorter live TTL can expire a cookie, a longer one cannot renew it.
            let age = now
                .checked_sub(pending.issued_at)
                .ok_or(Denial::InvalidClock)?;
            if age >= policy.ttl_seconds {
                return self.close(Denial::Expired);
            }
        }
        if matches!(live.state, ConnectorState::Paused) {
            return Err(Denial::Paused);
        }
        if !(1..=policy.max_cookie_bytes).contains(&size) {
            return Err(Denial::InvalidSize);
        }
        Ok(())
    }

    /// Seal the first checkpoint or the successor of a consumed checkpoint.
    /// Times are trusted Unix seconds. The expiration instant is exclusive.
    pub fn issue(&mut self, live: Live, cookie: &[u8], now: i64) -> Result<Seal, Denial> {
        self.check(live, now, cookie.len())?;
        if matches!(self.state, State::Pending(_)) {
            return Err(Denial::Outstanding);
        }
        let expires_at = now
            .checked_add(live.policy.ttl_seconds)
            .ok_or(Denial::InvalidClock)?;
        let pending = Pending {
            version: live.version,
            issued_at: now,
            expires_at,
            digest: Hash::new(Sha256::digest(cookie)),
        };
        let mac = self.mac(&pending);
        if (pending.digest == ct([0; 32])) | (mac == ct([0; 32])) {
            return Err(Denial::InvalidSeal);
        }
        let seal = Seal {
            digest_sha256: pending.digest.clone().into_bytes().into(),
            mac: mac.into_bytes().into(),
        };
        self.state = State::Pending(pending);
        self.last_now = now;
        Ok(seal)
    }

    /// Authenticate and spend the exact checkpoint before resuming the search.
    /// Invalid bytes or a foreign seal cannot spend a valid checkpoint.
    pub fn consume(
        &mut self,
        live: Live,
        seal: &Seal,
        cookie: &[u8],
        now: i64,
    ) -> Result<(), Denial> {
        self.check(live, now, cookie.len())?;
        let State::Pending(pending) = &self.state else {
            return Err(Denial::NoCheckpoint);
        };
        if live.version != pending.version {
            return Err(Denial::InvalidVersion);
        }
        let digest = ct(seal.digest_sha256);
        let tag = ct(seal.mac);
        let valid = (digest != ct([0; 32]))
            & (tag != ct([0; 32]))
            & (digest == pending.digest)
            & (digest == Hash::new(Sha256::digest(cookie)))
            & (tag == self.mac(pending));
        if !valid {
            return Err(Denial::InvalidSeal);
        }
        self.state = State::Consumed(live.version);
        self.last_now = now;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const KEY: [u8; 32] = [7; 32];
    const COOKIE: &[u8] = &[0, 255, 7, 2];
    const LIVE: Live = Live {
        scope: Scope {
            tenant_id: 11,
            connector_id: 22,
        },
        version: Version {
            generation: Generation(33),
            epoch: 44,
        },
        state: ConnectorState::Active,
        policy: Policy {
            max_cookie_bytes: 4,
            ttl_seconds: 60,
        },
    };

    fn guard() -> Guard {
        Guard::new(LIVE.scope, &KEY).unwrap()
    }

    fn pending() -> (Guard, Seal) {
        let mut guard = guard();
        let seal = guard.issue(LIVE, COOKIE, 100).unwrap();
        (guard, seal)
    }

    fn version(generation: u64, epoch: u64) -> Live {
        Live {
            version: Version {
                generation: Generation(generation),
                epoch,
            },
            ..LIVE
        }
    }

    #[test]
    fn independent_hmac_sha256_vector_and_binary_round_trip() {
        let (mut guard, seal) = pending();
        // Independently computed over the domain, four big-endian counters,
        // raw SHA-256 digest and the two big-endian timestamps.
        assert_eq!(
            seal.mac,
            [
                221, 49, 181, 248, 221, 50, 209, 14, 85, 159, 232, 93, 37, 240, 203, 4, 114, 76,
                96, 250, 48, 196, 153, 229, 244, 32, 132, 202, 193, 57, 49, 175,
            ]
        );
        assert_eq!(guard.consume(LIVE, &seal, COOKIE, 159), Ok(()));
        assert_eq!(guard.consume(LIVE, &seal, COOKIE, -1), Err(Replay));
    }

    #[test]
    fn positive_scope_version_and_nonzero_key_required() {
        for scope in [
            Scope {
                tenant_id: 0,
                ..LIVE.scope
            },
            Scope {
                connector_id: -1,
                ..LIVE.scope
            },
        ] {
            assert!(matches!(Guard::new(scope, &KEY), Err(InvalidScope)));
        }
        assert!(matches!(Guard::new(LIVE.scope, &[0; 32]), Err(InvalidKey)));
        let mut guard = guard();
        for invalid in [version(0, 1), version(1, 0)] {
            assert!(matches!(
                guard.issue(invalid, COOKIE, 0),
                Err(InvalidVersion)
            ));
        }
        let seal = guard.issue(LIVE, COOKIE, 0).unwrap();
        for invalid in [
            version(0, 44),
            version(33, 0),
            version(33, 45),
            version(34, 44),
        ] {
            assert_eq!(
                guard.consume(invalid, &seal, COOKIE, 0),
                Err(InvalidVersion)
            );
        }
        assert_eq!(guard.consume(LIVE, &seal, COOKIE, 0), Ok(()));
    }

    #[test]
    fn exact_size_at_both_boundaries_and_no_policy_clamping() {
        let mut guard = guard();
        let mut live = LIVE;
        for bytes in [0, MAX_COOKIE_BYTES + 1, usize::MAX] {
            live.policy.max_cookie_bytes = bytes;
            assert!(matches!(guard.issue(live, COOKIE, 0), Err(InvalidPolicy)));
        }
        live.policy.max_cookie_bytes = MAX_COOKIE_BYTES;
        for ttl in [-1, 0, MAX_TTL_SECONDS + 1, i64::MAX] {
            live.policy.ttl_seconds = ttl;
            assert!(matches!(guard.issue(live, COOKIE, 0), Err(InvalidPolicy)));
        }
        live.policy.ttl_seconds = MAX_TTL_SECONDS;
        let bytes = vec![1; MAX_COOKIE_BYTES];
        assert!(matches!(guard.issue(live, &[], 0), Err(InvalidSize)));
        assert!(matches!(
            guard.issue(live, &vec![1; MAX_COOKIE_BYTES + 1], 0),
            Err(InvalidSize)
        ));
        assert!(matches!(guard.issue(LIVE, b"12345", 0), Err(InvalidSize)));
        let seal = guard.issue(live, &bytes, 0).unwrap();
        assert_eq!(guard.consume(LIVE, &seal, &bytes, 1), Err(InvalidSize));
        assert_eq!(guard.consume(live, &seal, &[], 1), Err(InvalidSize));
        assert_eq!(guard.consume(live, &seal, &bytes, 1), Ok(()));
    }

    #[test]
    fn foreign_scope_cannot_invalidate_or_reuse_a_seal() {
        let (mut guard, seal) = pending();
        for scope in [
            Scope {
                tenant_id: 12,
                ..LIVE.scope
            },
            Scope {
                connector_id: 23,
                ..LIVE.scope
            },
        ] {
            let foreign = Live { scope, ..LIVE };
            let mut other = Guard::new(scope, &KEY).unwrap();
            other.issue(foreign, COOKIE, 100).unwrap();
            assert_eq!(other.consume(foreign, &seal, COOKIE, 100), Err(InvalidSeal));
            for state in [ConnectorState::Reset, ConnectorState::Revoked] {
                let wrong = Live { state, ..foreign };
                assert_eq!(guard.consume(wrong, &seal, COOKIE, -1), Err(InvalidScope));
            }
        }
        assert_eq!(guard.consume(LIVE, &seal, COOKIE, 100), Ok(()));
    }

    #[test]
    fn tampering_or_missing_state_never_spends_a_checkpoint() {
        let (mut active, seal) = pending();
        assert_eq!(guard().consume(LIVE, &seal, COOKIE, 100), Err(NoCheckpoint));
        let other = Guard::new(LIVE.scope, &[8; 32])
            .unwrap()
            .issue(LIVE, COOKIE, 100)
            .unwrap();
        for bad in [
            Seal {
                digest_sha256: [0; 32],
                ..seal
            },
            Seal {
                mac: [0; 32],
                ..seal
            },
            Seal {
                digest_sha256: [1; 32],
                ..seal
            },
            Seal {
                mac: [1; 32],
                ..seal
            },
            other,
        ] {
            assert_eq!(active.consume(LIVE, &bad, COOKIE, 100), Err(InvalidSeal));
        }
        assert_eq!(
            active.consume(LIVE, &seal, &[0, 255, 7, 3], 100),
            Err(InvalidSeal)
        );
        assert_eq!(active.consume(LIVE, &seal, COOKIE, 100), Ok(()));
    }

    #[test]
    fn both_counters_must_advance_and_cannot_wrap_or_relabel_old_bytes() {
        let (mut active, seal) = pending();
        assert!(matches!(active.issue(LIVE, COOKIE, 100), Err(Outstanding)));
        active.consume(LIVE, &seal, COOKIE, 100).unwrap();
        for stale in [
            LIVE,
            version(33, 45),
            version(34, 44),
            version(32, 46),
            version(35, 43),
        ] {
            assert!(matches!(active.issue(stale, COOKIE, 100), Err(Replay)));
        }
        let next = version(u64::MAX, u64::MAX);
        let successor = active.issue(next, COOKIE, 100).unwrap();
        assert_eq!(active.consume(next, &seal, COOKIE, 100), Err(InvalidSeal));
        assert_eq!(active.consume(next, &successor, COOKIE, 100), Ok(()));
        assert!(matches!(
            active.issue(version(1, 1), COOKIE, 100),
            Err(Replay)
        ));
    }

    #[test]
    fn checked_clock_and_terminal_expiry_survive_policy_changes() {
        let mut guard = guard();
        assert!(matches!(guard.issue(LIVE, COOKIE, -1), Err(InvalidClock)));
        assert!(matches!(
            guard.issue(LIVE, COOKIE, i64::MAX),
            Err(InvalidClock)
        ));
        let seal = guard.issue(LIVE, COOKIE, 100).unwrap();
        assert_eq!(guard.consume(LIVE, &seal, COOKIE, 99), Err(InvalidClock));
        let mut changed = LIVE;
        changed.policy.ttl_seconds = MAX_TTL_SECONDS;
        assert_eq!(guard.consume(changed, &seal, COOKIE, 160), Err(Expired));
        changed.state = ConnectorState::Revoked;
        assert!(matches!(guard.issue(changed, COOKIE, -1), Err(Expired)));
        assert_eq!(guard.consume(LIVE, &seal, COOKIE, 100), Err(Expired));

        let (mut guard, seal) = pending();
        changed.state = ConnectorState::Paused;
        changed.policy.ttl_seconds = 1;
        assert_eq!(guard.consume(changed, &seal, COOKIE, 101), Err(Expired));
        assert_eq!(guard.consume(LIVE, &seal, COOKIE, 102), Err(Expired));
    }

    #[test]
    fn invalid_policy_and_pause_do_not_spend_a_checkpoint() {
        let (mut guard, seal) = pending();
        let mut live = LIVE;
        for ttl in [0, MAX_TTL_SECONDS + 1] {
            live.policy.ttl_seconds = ttl;
            assert_eq!(guard.consume(live, &seal, COOKIE, 101), Err(InvalidPolicy));
        }
        live.policy = LIVE.policy;
        live.state = ConnectorState::Paused;
        assert_eq!(guard.consume(live, &seal, COOKIE, 101), Err(Paused));
        assert_eq!(guard.consume(LIVE, &seal, COOKIE, 159), Ok(()));
        assert!(matches!(
            guard.issue(version(34, 45), COOKIE, 158),
            Err(InvalidClock)
        ));
    }

    #[test]
    fn one_byte_one_second_at_the_clock_limit() {
        let mut guard = guard();
        let mut live = LIVE;
        live.policy = Policy {
            max_cookie_bytes: 1,
            ttl_seconds: 1,
        };
        let seal = guard.issue(live, &[0], i64::MAX - 1).unwrap();
        assert_eq!(guard.consume(live, &seal, &[0], i64::MAX), Err(Expired));
    }

    #[test]
    fn reset_and_revocation_latch_even_on_bad_clock_policy_and_payload() {
        for (state, reason) in [
            (ConnectorState::Revoked, Revoked),
            (ConnectorState::Reset, Reset),
        ] {
            for issue in [false, true] {
                let (mut guard, seal) = pending();
                let mut stop = Live {
                    state,
                    ..version(34, 45)
                };
                stop.policy.max_cookie_bytes = usize::MAX;
                stop.policy.ttl_seconds = -1;
                if issue {
                    assert_eq!(guard.issue(stop, &[], -1).err(), Some(reason));
                } else {
                    assert_eq!(guard.consume(stop, &seal, &[], -1), Err(reason));
                }
                let paused = Live {
                    state: ConnectorState::Paused,
                    ..LIVE
                };
                assert_eq!(guard.consume(paused, &seal, COOKIE, -1), Err(reason));
                assert_eq!(guard.consume(LIVE, &seal, COOKIE, 101), Err(reason));
                let another = Live {
                    state: ConnectorState::Reset,
                    ..LIVE
                };
                assert_eq!(guard.issue(another, COOKIE, 101).err(), Some(reason));
                assert_eq!(
                    guard.issue(version(35, 46), COOKIE, 101).err(),
                    Some(reason)
                );
            }
        }
    }
}

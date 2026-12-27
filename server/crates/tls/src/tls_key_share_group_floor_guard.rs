//! Opt-in TLS 1.3 listener policy for ClientHello key shares (RFC 8446 §4.2.8).
//! Serialize checks and lifecycle events through one guard per local listener
//! generation. Resolve the tenant and listener independently of peer input.
//! Reject the handshake on any error. Only trusted lifecycle events can stop
//! the listener generation.
//!
//! The TLS stack owns framing, supported_groups consistency, retry handling,
//! cryptographic key validation and transcript authentication. This additional
//! floor requires a nonempty offer and a fresh exchange even on resumption.
#![forbid(unsafe_code)]

use std::fmt;

pub const TLS13: u16 = 0x0304;
pub const SECP256R1: u16 = 0x0017;
pub const SECP384R1: u16 = 0x0018;
pub const X25519: u16 = 0x001d;
pub const X25519MLKEM768: u16 = 0x11ec;
/// At most one entry per allowed group, including the optional hybrid.
pub const MAX_OFFERED_SHARES: usize = 4;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    tenant_id: i64,
    listener_id: u64,
    generation: Generation,
}

impl Binding {
    pub fn new(tenant_id: i64, listener_id: u64, generation: Generation) -> Result<Self, Error> {
        if tenant_id <= 0 || listener_id == 0 || generation == Generation(0) {
            return Err(Error::InvalidBinding);
        }
        Ok(Self {
            tenant_id,
            listener_id,
            generation,
        })
    }
}

impl fmt::Debug for Binding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Binding([redacted])")
    }
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Disabled,
    Revoked,
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive limit in 1..=MAX_OFFERED_SHARES.
    pub max_offered_shares: usize,
    /// Supply the effective listener policy after applying the TLS_PQC switch.
    pub allow_hybrid: bool,
}

#[derive(Clone, Copy)]
pub struct KeyShare<'a> {
    /// IANA NamedGroup code point.
    pub group: u16,
    /// Exact ClientHello key_exchange bytes, excluding the length prefix.
    pub key_exchange: &'a [u8],
}

impl fmt::Debug for KeyShare<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("KeyShare([redacted])")
    }
}

pub struct Handshake<'a> {
    /// Effective protocol version, never ClientHello.legacy_version.
    pub version: u16,
    /// All entries from the final ClientHello, without filtering or deduplication.
    pub offered: &'a [KeyShare<'a>],
    /// The actual ServerHello key share group for this handshake.
    pub selected_group: Option<u16>,
}

/// Internal diagnostics only. Give peers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    BindingMismatch,
    Disabled,
    Revoked,
    InvalidPolicy,
    InvalidClock,
    VersionRejected,
    InvalidShareCount,
    GroupRejected,
    DuplicateGroup,
    InvalidKeyShare,
    InvalidSelection,
    Unavailable,
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Error>,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding) -> Self {
        Self {
            binding,
            terminal: None,
            last_now: 0,
        }
    }

    /// Report terminal events even without a usable clock or policy.
    /// The first matching denial persists for this generation.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Disabled => Error::Disabled,
            State::Revoked => Error::Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Check before admitting application I/O. Only a successful handshake
    /// check advances the listener's nondecreasing local clock.
    pub fn check(
        &mut self,
        binding: Binding,
        state: State,
        policy: Policy,
        handshake: Handshake<'_>,
        now: i64,
    ) -> Result<(), Error> {
        self.observe(binding, state)?;
        if !(1..=MAX_OFFERED_SHARES).contains(&policy.max_offered_shares) {
            return Err(Error::InvalidPolicy);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        if handshake.version != TLS13 {
            return Err(Error::VersionRejected);
        }
        if !(1..=policy.max_offered_shares).contains(&handshake.offered.len()) {
            return Err(Error::InvalidShareCount);
        }

        // Reserve only group IDs. Never copy or retain peer key material.
        let mut seen = Vec::new();
        seen.try_reserve(handshake.offered.len())
            .map_err(|_| Error::Unavailable)?;
        for share in handshake.offered {
            if seen.contains(&share.group) {
                return Err(Error::DuplicateGroup);
            }
            share.validate(policy.allow_hybrid)?;
            seen.push(share.group);
        }
        let selected = handshake.selected_group.ok_or(Error::InvalidSelection)?;
        if !seen.contains(&selected) {
            return Err(Error::InvalidSelection);
        }
        self.last_now = now;
        Ok(())
    }
}

impl KeyShare<'_> {
    fn validate(&self, allow_hybrid: bool) -> Result<(), Error> {
        let bytes = self.key_exchange;
        // RFC 8446 §4.2.8.2 requires uncompressed NIST points. The hybrid
        // client share is an ML-KEM-768 encapsulation key followed by X25519.
        let valid = match self.group {
            X25519 => bytes.len() == 32,
            SECP256R1 => bytes.len() == 65 && bytes.first() == Some(&4),
            SECP384R1 => bytes.len() == 97 && bytes.first() == Some(&4),
            X25519MLKEM768 if allow_hybrid => bytes.len() == 1184 + 32,
            _ => return Err(Error::GroupRejected),
        };
        if !valid {
            return Err(Error::InvalidKeyShare);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const POLICY: Policy = Policy {
        max_offered_shares: MAX_OFFERED_SHARES,
        allow_hybrid: true,
    };
    // Encoding fixtures only. The provider validates the actual public keys.
    const X: KeyShare<'static> = KeyShare {
        group: X25519,
        key_exchange: &[1; 32],
    };
    const P256: KeyShare<'static> = KeyShare {
        group: SECP256R1,
        key_exchange: &[4; 65],
    };
    const P384: KeyShare<'static> = KeyShare {
        group: SECP384R1,
        key_exchange: &[4; 97],
    };
    const HYBRID: KeyShare<'static> = KeyShare {
        group: X25519MLKEM768,
        key_exchange: &[2; 1216],
    };
    const ALL: &[KeyShare<'static>] = &[X, P256, P384, HYBRID];

    fn binding() -> Binding {
        Binding::new(1, 2, Generation(3)).unwrap()
    }

    fn hello<'a>(offered: &'a [KeyShare<'a>]) -> Handshake<'a> {
        Handshake {
            version: TLS13,
            offered,
            selected_group: Some(X25519),
        }
    }

    #[test]
    fn refuses_invalid_local_handles() {
        for (tenant, listener, generation) in [(0, 2, 3), (-1, 2, 3), (1, 0, 3), (1, 2, 0)] {
            assert_eq!(
                Binding::new(tenant, listener, Generation(generation)),
                Err(Error::InvalidBinding)
            );
        }
    }

    #[test]
    fn only_the_exact_iana_groups_pass_and_hybrid_requires_opt_in() {
        for group in 0..=u16::MAX {
            let share = match group {
                0x0017 => P256,
                0x0018 => P384,
                0x001d => X,
                0x11ec => HYBRID,
                _ => KeyShare { group, ..X },
            };
            assert_eq!(share.group, group);
            for allow_hybrid in [false, true] {
                let allowed =
                    matches!(group, 0x0017 | 0x0018 | 0x001d) || (allow_hybrid && group == 0x11ec);
                let expected = if allowed {
                    Ok(())
                } else {
                    Err(Error::GroupRejected)
                };
                assert_eq!(share.validate(allow_hybrid), expected);
            }
        }
    }

    #[test]
    fn selected_group_must_be_present_in_a_tls13_offer() {
        let mut guard = Guard::new(binding());
        for share in ALL {
            let mut handshake = hello(ALL);
            handshake.selected_group = Some(share.group);
            assert_eq!(
                guard.check(binding(), State::Active, POLICY, handshake, 0),
                Ok(())
            );
        }
        for selected in [None, Some(SECP256R1), Some(0x0100)] {
            let mut handshake = hello(&[X]);
            handshake.selected_group = selected;
            assert_eq!(
                guard.check(binding(), State::Active, POLICY, handshake, 0),
                Err(Error::InvalidSelection)
            );
        }
        for version in [0, 0x0303, 0x0305, u16::MAX] {
            let mut handshake = hello(ALL);
            handshake.version = version;
            assert_eq!(
                guard.check(binding(), State::Active, POLICY, handshake, 0),
                Err(Error::VersionRejected)
            );
        }
    }

    #[test]
    fn rejects_forbidden_and_duplicate_entries_even_after_a_valid_selection() {
        let mut guard = Guard::new(binding());
        // secp192r1, secp224r1, secp256k1, ffdhe2048, ffdhe8192 and GREASE.
        for group in [0x0013, 0x0015, 0x0016, 0x0100, 0x0104, 0x0a0a] {
            let shares = [X, KeyShare { group, ..X }];
            assert_eq!(
                guard.check(binding(), State::Active, POLICY, hello(&shares), 90),
                Err(Error::GroupRejected)
            );
        }
        let classical = Policy {
            allow_hybrid: false,
            ..POLICY
        };
        assert_eq!(
            guard.check(binding(), State::Active, classical, hello(ALL), 90),
            Err(Error::GroupRejected)
        );
        for key_exchange in [X.key_exchange, &[3; 32]] {
            let shares = [X, P256, KeyShare { key_exchange, ..X }];
            assert_eq!(
                guard.check(binding(), State::Active, POLICY, hello(&shares), 90),
                Err(Error::DuplicateGroup)
            );
        }
        assert_eq!(
            guard.check(binding(), State::Active, classical, hello(&[X]), 0),
            Ok(())
        );
    }

    #[test]
    fn exact_client_lengths_and_uncompressed_point_encoding_are_required() {
        let mut guard = Guard::new(binding());
        for &share in ALL {
            let len = share.key_exchange.len();
            for size in [0, len - 1, len + 1, 65_536] {
                let bytes = vec![4; size];
                let offered = [KeyShare {
                    key_exchange: &bytes,
                    ..share
                }];
                let mut handshake = hello(&offered);
                handshake.selected_group = Some(share.group);
                assert_eq!(
                    guard.check(binding(), State::Active, POLICY, handshake, 0),
                    Err(Error::InvalidKeyShare)
                );
            }
        }
        for bad in [
            KeyShare {
                key_exchange: &[2; 65],
                ..P256
            },
            KeyShare {
                key_exchange: &[3; 97],
                ..P384
            },
            KeyShare {
                // Server ciphertext and X25519 cannot serve as the client share.
                key_exchange: &[1; 1120],
                ..HYBRID
            },
        ] {
            assert_eq!(
                guard.check(binding(), State::Active, POLICY, hello(&[X, bad]), 0),
                Err(Error::InvalidKeyShare)
            );
        }
    }

    #[test]
    fn count_limits_are_inclusive_and_policy_is_never_clamped() {
        let mut guard = Guard::new(binding());
        for max_offered_shares in [0, MAX_OFFERED_SHARES + 1, usize::MAX] {
            let policy = Policy {
                max_offered_shares,
                ..POLICY
            };
            assert_eq!(
                guard.check(binding(), State::Active, policy, hello(&[X]), i64::MAX - 1),
                Err(Error::InvalidPolicy)
            );
        }
        let one = Policy {
            max_offered_shares: 1,
            ..POLICY
        };
        for offered in [&[][..], &[X, P256][..], &[X; 5][..]] {
            assert_eq!(
                guard.check(binding(), State::Active, one, hello(offered), 5),
                Err(Error::InvalidShareCount)
            );
        }
        assert_eq!(
            guard.check(binding(), State::Active, one, hello(&[X]), 0),
            Ok(())
        );
    }

    #[test]
    fn clock_is_monotonic_and_max_never_poisons_it() {
        let mut guard = Guard::new(binding());
        let mut check = |now| guard.check(binding(), State::Active, POLICY, hello(ALL), now);
        assert_eq!(check(-1), Err(Error::InvalidClock));
        assert_eq!(check(10), Ok(()));
        for now in [i64::MIN, 9, i64::MAX] {
            assert_eq!(check(now), Err(Error::InvalidClock));
        }
        assert_eq!(check(10), Ok(()));
        assert_eq!(check(i64::MAX - 1), Ok(()));
    }

    #[test]
    fn binding_precedes_latches_and_latches_precede_policy_clock_and_offer() {
        let foreign = [
            Binding::new(2, 2, Generation(3)).unwrap(),
            Binding::new(1, 3, Generation(3)).unwrap(),
            Binding::new(1, 2, Generation(4)).unwrap(),
        ];
        let invalid = Policy {
            max_offered_shares: 0,
            ..POLICY
        };
        for (state, reason) in [
            (State::Disabled, Error::Disabled),
            (State::Revoked, Error::Revoked),
        ] {
            for clockless in [true, false] {
                let mut guard = Guard::new(binding());
                for other in foreign {
                    assert_eq!(guard.observe(other, state), Err(Error::BindingMismatch));
                }
                assert_eq!(guard.observe(binding(), State::Active), Ok(()));
                let result = if clockless {
                    guard.observe(binding(), state)
                } else {
                    guard.check(binding(), state, invalid, hello(&[]), -1)
                };
                assert_eq!(result, Err(reason));
                for other in foreign {
                    assert_eq!(
                        guard.check(other, State::Active, invalid, hello(&[]), -1),
                        Err(Error::BindingMismatch)
                    );
                }
                assert_eq!(
                    guard.check(binding(), State::Active, invalid, hello(&[]), i64::MAX),
                    Err(reason)
                );
                assert_eq!(
                    guard.check(binding(), State::Active, POLICY, hello(ALL), 0),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn diagnostics_omit_listener_identity_and_peer_bytes() {
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        let share = KeyShare {
            key_exchange: b"private.example.test",
            ..X
        };
        assert_eq!(format!("{share:?}"), "KeyShare([redacted])");
        let result =
            Guard::new(binding()).check(binding(), State::Active, POLICY, hello(&[share]), 0);
        assert_eq!(format!("{result:?}"), "Err(InvalidKeyShare)");
    }
}

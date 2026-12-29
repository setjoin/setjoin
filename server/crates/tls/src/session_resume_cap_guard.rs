//! Opt-in, single-use TLS 1.3 resumption (RFC 8446 sections 4.2.10 and 8.1).
//! This does not enable early data on the listener. Serialize issuance and
//! admission through one guard per trusted tenant, shared by all acceptors.
//! Never rebuild from presented tickets. After state loss or exhaustion,
//! invalidate the entire ticket set before starting with fresh keys.
//!
//! The host verifies the PSK binder, negotiated parameters and application
//! context, and supplies authoritative epoch and generation evidence. Only
//! release data after admission. Return a uniform refusal to peers.
#![forbid(unsafe_code)]

use crate::cipher_suite_floor_guard::MAX_TICKET_LIFETIME_SECS;
use crate::tls_session_ticket_key_guard::Checks;

pub const MAX_TICKETS_PER_TENANT: usize = 4096;
pub const MAX_EARLY_DATA_BYTES: u32 = 16_384;
pub const MAX_CLOCK_SKEW_MS: u32 = 10_000;

/// Immutable limits for the lifetime of the replay filter.
#[derive(Clone, Copy)]
pub struct Policy {
    pub tenant_id: i64,
    pub max_tickets: usize,
    pub max_lifetime_secs: u32,
    pub max_clock_skew_ms: u32,
    /// Zero disables 0-RTT.
    pub max_early_data_bytes: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Generation(pub u64);

/// Derive independently at issuance and presentation. Never accept a
/// tenant identifier or a digest asserted by a peer.
#[derive(Clone, Copy)]
pub struct Binding {
    pub tenant_id: i64,
    pub ticket_epoch: u64,
    pub generation: Generation,
    pub ticket_id_sha256: [u8; 32],
}

/// Server-side NewSessionTicket parameters, fixed before release.
#[derive(Clone, Copy)]
pub struct Issuance {
    /// Effective total for this handshake, including RFC 9149 requests.
    pub ticket_count: usize,
    pub lifetime_secs: u32,
    pub ticket_age_add: u32,
    pub max_early_data_bytes: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Psk {
    /// Verified TLS 1.3 resumption with fresh ephemeral key exchange.
    VerifiedTls13Dhe,
    Unknown,
    /// Includes an older TLS version or a loss of required key exchange.
    Downgraded,
}

/// Keep terminal signals independent of verification failures.
#[derive(Clone, Copy)]
pub struct Evidence {
    pub psk: Psk,
    pub epoch_retired: bool,
    pub replayed: bool,
}

#[derive(Clone, Copy)]
pub enum Data<'a> {
    /// No early data offered.
    OneRtt,
    /// Exactly one complete request. Count all early plaintext bytes.
    Early {
        method: &'a str,
        /// Must account for route side effects and method overrides.
        route_replay_safe: bool,
        bytes: usize,
    },
}

/// Internal diagnostics only. Never include ticket or connection metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidPolicy,
    InvalidBinding,
    InvalidIssuance,
    Capacity,
    InvalidClock,
    Unverified,
    Replayed,
    RetiredEpoch,
    Downgraded,
    Expired,
    AgeSkew,
    UnsafeRequest,
    EarlyDataLimit,
}

struct Ticket {
    binding: Binding,
    issued_ms: i64,
    lifetime_ms: u32,
    age_add: u32,
    early_limit: u32,
    terminal: Option<Denial>,
    epoch_retired: bool,
}

/// An append-only allowlist is also the replay filter. No eviction can
/// restore a consumed ticket. Only issuance allocates memory.
pub struct Guard<C> {
    policy: Policy,
    checks: C,
    tickets: Vec<Ticket>,
    last_now_ms: i64,
}

impl<C: Checks> Guard<C> {
    /// Use [`crate::tls_session_ticket_key_checks!`] in the host for
    /// full-width RustCrypto `CtOutput<Sha256>` comparisons, including zero.
    pub fn new(policy: Policy, checks: C) -> Result<Self, Denial> {
        if policy.tenant_id <= 0
            || !(1..=MAX_TICKETS_PER_TENANT).contains(&policy.max_tickets)
            || !(1..=MAX_TICKET_LIFETIME_SECS).contains(&policy.max_lifetime_secs)
            || policy.max_clock_skew_ms > MAX_CLOCK_SKEW_MS
            || policy.max_early_data_bytes > MAX_EARLY_DATA_BYTES
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(Self {
            policy,
            checks,
            tickets: Vec::new(),
            last_now_ms: 0,
        })
    }

    fn validate_binding(&self, binding: &Binding) -> Result<(), Denial> {
        if binding.tenant_id != self.policy.tenant_id
            || binding.ticket_epoch == 0
            || binding.generation == Generation(0)
            || self.checks.same_digest(&binding.ticket_id_sha256, &[0; 32])
        {
            return Err(Denial::InvalidBinding);
        }
        Ok(())
    }

    fn clock(&self, now_ms: i64) -> Result<(), Denial> {
        if now_ms < 0 || now_ms < self.last_now_ms {
            return Err(Denial::InvalidClock);
        }
        Ok(())
    }

    /// Register one fresh ticket before sending it. Times are Unix milliseconds.
    pub fn issue(&mut self, binding: Binding, params: Issuance, now_ms: i64) -> Result<(), Denial> {
        self.validate_binding(&binding)?;
        self.clock(now_ms)?;
        // Match the listener's one-ticket ceiling. Never clamp the offer.
        if params.ticket_count != 1
            || !(1..=self.policy.max_lifetime_secs).contains(&params.lifetime_secs)
            || params.max_early_data_bytes > self.policy.max_early_data_bytes
        {
            return Err(Denial::InvalidIssuance);
        }
        let lifetime_ms = params
            .lifetime_secs
            .checked_mul(1000)
            .ok_or(Denial::InvalidIssuance)?;
        now_ms
            .checked_add(i64::from(lifetime_ms))
            .ok_or(Denial::InvalidClock)?;

        let mut reused = false;
        for ticket in &self.tickets {
            if ticket.binding.ticket_epoch == binding.ticket_epoch && ticket.epoch_retired {
                return Err(Denial::RetiredEpoch);
            }
            reused |= self
                .checks
                .same_digest(&ticket.binding.ticket_id_sha256, &binding.ticket_id_sha256);
        }
        if reused {
            return Err(Denial::InvalidBinding);
        }
        if self.tickets.len() >= self.policy.max_tickets {
            return Err(Denial::Capacity);
        }
        self.tickets.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.tickets.push(Ticket {
            binding,
            issued_ms: now_ms,
            lifetime_ms,
            age_add: params.ticket_age_add,
            early_limit: params.max_early_data_bytes,
            terminal: None,
            epoch_retired: false,
        });
        self.last_now_ms = now_ms;
        Ok(())
    }

    /// Observe authenticated evidence even outside a resumption attempt.
    /// Success only means there is no terminal denial.
    pub fn observe(&mut self, binding: &Binding, evidence: Evidence) -> Result<(), Denial> {
        self.observe_bound(binding, evidence).map(|_| ())
    }

    fn observe_bound(&mut self, binding: &Binding, evidence: Evidence) -> Result<usize, Denial> {
        self.validate_binding(binding)?;
        let mut found = None;
        for (index, ticket) in self.tickets.iter().enumerate() {
            let stored = &ticket.binding;
            if self
                .checks
                .same_digest(&stored.ticket_id_sha256, &binding.ticket_id_sha256)
                && stored.ticket_epoch == binding.ticket_epoch
                && stored.generation == binding.generation
            {
                found = Some(index);
            }
        }
        let index = found.ok_or(Denial::InvalidBinding)?;

        // Retirement covers sibling tickets and future issuance even when
        // the reporting ticket already has a different write-once denial.
        if evidence.epoch_retired {
            for ticket in &mut self.tickets {
                if ticket.binding.ticket_epoch == binding.ticket_epoch {
                    ticket.epoch_retired = true;
                    ticket.terminal.get_or_insert(Denial::RetiredEpoch);
                }
            }
        }
        let ticket = self.tickets.get_mut(index).ok_or(Denial::InvalidBinding)?;
        if evidence.replayed {
            ticket.terminal.get_or_insert(Denial::Replayed);
        }
        if evidence.psk == Psk::Downgraded {
            ticket.terminal.get_or_insert(Denial::Downgraded);
        }
        match ticket.terminal {
            Some(reason) => Err(reason),
            None => Ok(index),
        }
    }

    /// Consume before dispatch, including for 1-RTT. A later failure must
    /// never return the ticket to the pool.
    pub fn authorize(
        &mut self,
        binding: &Binding,
        evidence: Evidence,
        now_ms: i64,
        obfuscated_ticket_age: u32,
        data: Data<'_>,
    ) -> Result<(), Denial> {
        let index = self.observe_bound(binding, evidence)?;
        self.clock(now_ms)?;
        if evidence.psk != Psk::VerifiedTls13Dhe {
            return Err(Denial::Unverified);
        }
        let ticket = self.tickets.get_mut(index).ok_or(Denial::InvalidBinding)?;
        let elapsed = now_ms
            .checked_sub(ticket.issued_ms)
            .ok_or(Denial::InvalidClock)?;
        if elapsed >= i64::from(ticket.lifetime_ms) {
            ticket.terminal = Some(Denial::Expired);
            self.last_now_ms = now_ms;
            return Err(Denial::Expired);
        }
        let elapsed = u32::try_from(elapsed).map_err(|_| Denial::InvalidClock)?;
        // RFC 8446 section 4.2.11.1 defines this wire operation modulo 2^32.
        // Neither the server age nor the skew calculation may wrap.
        let reported = obfuscated_ticket_age.wrapping_sub(ticket.age_add);
        if reported >= ticket.lifetime_ms {
            return Err(Denial::Expired);
        }
        if reported.abs_diff(elapsed) > self.policy.max_clock_skew_ms {
            return Err(Denial::AgeSkew);
        }
        if let Data::Early {
            method,
            route_replay_safe,
            bytes,
        } = data
        {
            if !matches!(method, "GET" | "HEAD") || !route_replay_safe {
                return Err(Denial::UnsafeRequest);
            }
            let bytes = u32::try_from(bytes).map_err(|_| Denial::EarlyDataLimit)?;
            if bytes == 0 || bytes > ticket.early_limit {
                return Err(Denial::EarlyDataLimit);
            }
        }
        ticket.terminal = Some(Denial::Replayed);
        self.last_now_ms = now_ms;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestChecks;

    impl Checks for TestChecks {
        fn same_digest(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
            left == right
        }

        fn sha256(&self, _: &[u8]) -> [u8; 32] {
            unreachable!("only precomputed digests enter this guard")
        }
    }

    const POLICY: Policy = Policy {
        tenant_id: 7,
        max_tickets: 3,
        max_lifetime_secs: 30,
        max_clock_skew_ms: 10,
        max_early_data_bytes: 128,
    };
    const ID: Binding = Binding {
        tenant_id: 7,
        ticket_epoch: 4,
        generation: Generation(2),
        ticket_id_sha256: [1; 32],
    };
    const PARAMS: Issuance = Issuance {
        ticket_count: 1,
        lifetime_secs: 2,
        ticket_age_add: u32::MAX - 9,
        max_early_data_bytes: 64,
    };
    const GOOD: Evidence = Evidence {
        psk: Psk::VerifiedTls13Dhe,
        epoch_retired: false,
        replayed: false,
    };
    const UNKNOWN: Evidence = Evidence {
        psk: Psk::Unknown,
        ..GOOD
    };
    const RETIRED: Evidence = Evidence {
        epoch_retired: true,
        ..UNKNOWN
    };

    fn issued() -> Guard<TestChecks> {
        let mut guard = Guard::new(POLICY, TestChecks).unwrap();
        guard.issue(ID, PARAMS, 100).unwrap();
        guard
    }

    fn age(ms: u32) -> u32 {
        ms.wrapping_add(PARAMS.ticket_age_add)
    }

    fn early(method: &str, bytes: usize) -> Data<'_> {
        Data::Early {
            method,
            route_replay_safe: true,
            bytes,
        }
    }

    #[test]
    fn policy_and_issuance_limits_never_clamp() {
        let maximum = Policy {
            max_tickets: MAX_TICKETS_PER_TENANT,
            max_lifetime_secs: MAX_TICKET_LIFETIME_SECS,
            max_clock_skew_ms: MAX_CLOCK_SKEW_MS,
            max_early_data_bytes: MAX_EARLY_DATA_BYTES,
            ..POLICY
        };
        for policy in [
            Policy {
                tenant_id: 0,
                ..POLICY
            },
            Policy {
                max_tickets: 0,
                ..POLICY
            },
            Policy {
                max_tickets: MAX_TICKETS_PER_TENANT + 1,
                ..POLICY
            },
            Policy {
                max_lifetime_secs: 0,
                ..POLICY
            },
            Policy {
                max_lifetime_secs: MAX_TICKET_LIFETIME_SECS + 1,
                ..POLICY
            },
            Policy {
                max_clock_skew_ms: MAX_CLOCK_SKEW_MS + 1,
                ..POLICY
            },
            Policy {
                max_early_data_bytes: MAX_EARLY_DATA_BYTES + 1,
                ..POLICY
            },
        ] {
            assert!(matches!(
                Guard::new(policy, TestChecks),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut guard = Guard::new(maximum, TestChecks).unwrap();
        guard
            .issue(
                ID,
                Issuance {
                    lifetime_secs: MAX_TICKET_LIFETIME_SECS,
                    max_early_data_bytes: MAX_EARLY_DATA_BYTES,
                    ..PARAMS
                },
                0,
            )
            .unwrap();
        let mut guard = Guard::new(POLICY, TestChecks).unwrap();
        for params in [
            Issuance {
                ticket_count: 0,
                ..PARAMS
            },
            Issuance {
                ticket_count: 2,
                ..PARAMS
            },
            Issuance {
                ticket_count: usize::MAX,
                ..PARAMS
            },
            Issuance {
                lifetime_secs: 0,
                ..PARAMS
            },
            Issuance {
                lifetime_secs: 31,
                ..PARAMS
            },
            Issuance {
                lifetime_secs: u32::MAX,
                ..PARAMS
            },
            Issuance {
                max_early_data_bytes: 129,
                ..PARAMS
            },
        ] {
            assert_eq!(guard.issue(ID, params, 500), Err(Denial::InvalidIssuance));
        }
        for now in [-1, i64::MAX - 1999, i64::MAX] {
            assert_eq!(guard.issue(ID, PARAMS, now), Err(Denial::InvalidClock));
        }
        guard.issue(ID, PARAMS, 0).unwrap();
        guard.authorize(&ID, GOOD, 0, age(0), Data::OneRtt).unwrap();
    }

    #[test]
    fn full_binding_precedes_observation_and_existing_latches() {
        let mut changed = ID.ticket_id_sha256;
        changed[31] ^= 1;
        let mut guard = issued();
        let mut retired = issued();
        assert_eq!(retired.observe(&ID, RETIRED), Err(Denial::RetiredEpoch));
        let invalid = [
            Binding { tenant_id: 8, ..ID },
            Binding {
                ticket_epoch: 0,
                ..ID
            },
            Binding {
                generation: Generation(0),
                ..ID
            },
            Binding {
                ticket_id_sha256: [0; 32],
                ..ID
            },
        ];
        let mut empty = Guard::new(POLICY, TestChecks).unwrap();
        for wrong in invalid {
            assert_eq!(empty.issue(wrong, PARAMS, 100), Err(Denial::InvalidBinding));
        }
        for wrong in invalid.into_iter().chain([
            Binding {
                ticket_epoch: 5,
                ..ID
            },
            Binding {
                generation: Generation(3),
                ..ID
            },
            Binding {
                ticket_id_sha256: changed,
                ..ID
            },
        ]) {
            assert_eq!(guard.observe(&wrong, RETIRED), Err(Denial::InvalidBinding));
            assert_eq!(
                retired.authorize(&wrong, GOOD, -1, 0, Data::OneRtt),
                Err(Denial::InvalidBinding)
            );
        }
        guard
            .authorize(&ID, GOOD, 100, age(0), Data::OneRtt)
            .unwrap();
    }

    #[test]
    fn capacity_and_replay_are_tenant_local_and_zero_skew_is_exact() {
        let policy = Policy {
            max_tickets: 1,
            max_clock_skew_ms: 0,
            ..POLICY
        };
        let mut first = Guard::new(policy, TestChecks).unwrap();
        let mut second = Guard::new(
            Policy {
                tenant_id: 8,
                ..policy
            },
            TestChecks,
        )
        .unwrap();
        let other = Binding { tenant_id: 8, ..ID };
        first.issue(ID, PARAMS, 0).unwrap();
        first
            .authorize(&ID, GOOD, 10, age(10), Data::OneRtt)
            .unwrap();
        let next = Binding {
            ticket_id_sha256: [2; 32],
            ..ID
        };
        assert_eq!(first.issue(next, PARAMS, 3000), Err(Denial::Capacity));
        assert_eq!(first.observe(&ID, GOOD), Err(Denial::Replayed));
        second.issue(other, PARAMS, 0).unwrap();
        assert_eq!(second.observe(&ID, RETIRED), Err(Denial::InvalidBinding));
        assert_eq!(
            second.authorize(&other, GOOD, 10, age(11), early("GET", 1)),
            Err(Denial::AgeSkew)
        );
        second
            .authorize(&other, GOOD, 10, age(10), early("GET", 1))
            .unwrap();
    }

    #[test]
    fn terminal_evidence_survives_bad_clocks_unknown_psk_and_later_evidence() {
        for (evidence, reason) in [
            (
                Evidence {
                    replayed: true,
                    ..UNKNOWN
                },
                Denial::Replayed,
            ),
            (RETIRED, Denial::RetiredEpoch),
            (
                Evidence {
                    psk: Psk::Downgraded,
                    ..GOOD
                },
                Denial::Downgraded,
            ),
        ] {
            for now in [-1, 99, 100, i64::MAX] {
                let mut guard = issued();
                assert_eq!(
                    guard.authorize(&ID, evidence, now, 0, early("POST", usize::MAX)),
                    Err(reason)
                );
                assert_eq!(guard.observe(&ID, RETIRED), Err(reason));
                assert_eq!(
                    guard.authorize(&ID, UNKNOWN, -1, 0, Data::OneRtt),
                    Err(reason)
                );
                assert_eq!(
                    guard.authorize(&ID, GOOD, 100, age(0), Data::OneRtt),
                    Err(reason)
                );
            }
        }
    }

    #[test]
    fn retirement_reaches_siblings_even_after_consumption_and_at_capacity() {
        let mut guard = issued();
        let sibling = Binding {
            ticket_id_sha256: [2; 32],
            ..ID
        };
        let other = Binding {
            ticket_epoch: 5,
            ticket_id_sha256: [3; 32],
            ..ID
        };
        guard.issue(sibling, PARAMS, 100).unwrap();
        guard.issue(other, PARAMS, 100).unwrap();
        guard
            .authorize(&ID, GOOD, 100, age(0), early("GET", 64))
            .unwrap();
        assert_eq!(guard.observe(&ID, RETIRED), Err(Denial::Replayed));
        assert_eq!(guard.observe(&sibling, GOOD), Err(Denial::RetiredEpoch));
        let new = Binding {
            ticket_id_sha256: [4; 32],
            ..ID
        };
        assert_eq!(guard.issue(new, PARAMS, 200), Err(Denial::RetiredEpoch));
        assert_eq!(
            guard.issue(
                Binding {
                    ticket_epoch: 5,
                    ..new
                },
                PARAMS,
                200
            ),
            Err(Denial::Capacity)
        );
        guard
            .authorize(&other, GOOD, 101, age(1), Data::OneRtt)
            .unwrap();
        assert_eq!(guard.observe(&ID, GOOD), Err(Denial::Replayed));
    }

    #[test]
    fn only_wire_age_wraps_and_skew_never_extends_expiry() {
        for reported in [90, 110] {
            let mut guard = issued();
            for bad in [89, 111] {
                assert_eq!(
                    guard.authorize(&ID, GOOD, 200, age(bad), Data::OneRtt),
                    Err(Denial::AgeSkew)
                );
            }
            guard
                .authorize(&ID, GOOD, 200, age(reported), Data::OneRtt)
                .unwrap();
        }
        let mut guard = issued();
        for reported in [u32::MAX, 2000] {
            assert_eq!(
                guard.authorize(&ID, GOOD, 2099, age(reported), Data::OneRtt),
                Err(Denial::Expired)
            );
        }
        guard
            .authorize(&ID, GOOD, 2099, age(1999), Data::OneRtt)
            .unwrap();
        for now in [2100, 100 + (1_i64 << 32), i64::MAX] {
            let mut guard = issued();
            assert_eq!(
                guard.authorize(&ID, GOOD, now, age(1999), Data::OneRtt),
                Err(Denial::Expired)
            );
            assert_eq!(
                guard.authorize(&ID, GOOD, 100, age(0), Data::OneRtt),
                Err(Denial::Expired)
            );
        }
    }

    #[test]
    fn server_expiry_prevents_clock_rollback_for_sibling_tickets() {
        let mut guard = issued();
        let sibling = Binding {
            ticket_id_sha256: [2; 32],
            ..ID
        };
        guard.issue(sibling, PARAMS, 100).unwrap();
        assert_eq!(
            guard.authorize(&ID, GOOD, 2100, age(2000), Data::OneRtt),
            Err(Denial::Expired)
        );
        assert_eq!(
            guard.authorize(&sibling, GOOD, 2099, age(1999), Data::OneRtt),
            Err(Denial::InvalidClock)
        );
        let fresh = Binding {
            ticket_id_sha256: [3; 32],
            ..ID
        };
        assert_eq!(guard.issue(fresh, PARAMS, 2099), Err(Denial::InvalidClock));
        assert_eq!(
            guard.authorize(&sibling, GOOD, 2100, age(2000), Data::OneRtt),
            Err(Denial::Expired)
        );
        assert_eq!(guard.issue(fresh, PARAMS, 2100), Ok(()));
    }

    #[test]
    fn clock_rollback_and_unknown_proof_cannot_consume_or_reissue_a_ticket() {
        let mut guard = issued();
        for now in [-1, 99] {
            assert_eq!(
                guard.authorize(&ID, GOOD, now, age(0), Data::OneRtt),
                Err(Denial::InvalidClock)
            );
        }
        assert_eq!(
            guard.authorize(&ID, UNKNOWN, i64::MAX, 0, Data::OneRtt),
            Err(Denial::Unverified)
        );
        let next = Binding {
            ticket_id_sha256: [2; 32],
            ..ID
        };
        guard.issue(next, PARAMS, 200).unwrap();
        assert_eq!(
            guard.authorize(&ID, GOOD, 199, age(99), Data::OneRtt),
            Err(Denial::InvalidClock)
        );
        guard
            .authorize(&ID, GOOD, 200, age(100), Data::OneRtt)
            .unwrap();
        assert_eq!(
            guard.issue(
                Binding {
                    ticket_epoch: 5,
                    ..ID
                },
                PARAMS,
                200
            ),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            guard.authorize(&ID, GOOD, -1, 0, early("HEAD", 1)),
            Err(Denial::Replayed)
        );
    }

    #[test]
    fn early_data_requires_both_safe_method_and_safe_route() {
        let mut guard = issued();
        for method in [
            "POST", "PUT", "PATCH", "DELETE", "CONNECT", "TRACE", "get", "GET ", "HEAD\0", "",
            "UNKNOWN",
        ] {
            for bytes in [0, 1] {
                assert_eq!(
                    guard.authorize(&ID, GOOD, 100, age(0), early(method, bytes)),
                    Err(Denial::UnsafeRequest)
                );
            }
        }
        let mutating = Data::Early {
            method: "GET",
            route_replay_safe: false,
            bytes: 1,
        };
        assert_eq!(
            guard.authorize(&ID, GOOD, 100, age(0), mutating),
            Err(Denial::UnsafeRequest)
        );
        for bytes in [0, 65, usize::MAX] {
            assert_eq!(
                guard.authorize(&ID, GOOD, 100, age(0), early("GET", bytes)),
                Err(Denial::EarlyDataLimit)
            );
        }
        guard
            .authorize(&ID, GOOD, 110, 0, early("HEAD", 64))
            .unwrap();
        let replay = guard.authorize(&ID, GOOD, 111, age(11), early("GET", 1));
        assert_eq!(format!("{replay:?}"), "Err(Replayed)");
    }

    #[test]
    fn disabled_early_data_still_allows_verified_one_rtt_once() {
        let mut guard = Guard::new(
            Policy {
                max_early_data_bytes: 0,
                ..POLICY
            },
            TestChecks,
        )
        .unwrap();
        assert_eq!(guard.issue(ID, PARAMS, 100), Err(Denial::InvalidIssuance));
        guard
            .issue(
                ID,
                Issuance {
                    max_early_data_bytes: 0,
                    ..PARAMS
                },
                100,
            )
            .unwrap();
        assert_eq!(
            guard.authorize(&ID, GOOD, 100, age(0), early("GET", 1)),
            Err(Denial::EarlyDataLimit)
        );
        guard
            .authorize(&ID, GOOD, 100, age(0), Data::OneRtt)
            .unwrap();
        assert_eq!(
            guard.authorize(&ID, GOOD, 100, age(0), Data::OneRtt),
            Err(Denial::Replayed)
        );
    }
}

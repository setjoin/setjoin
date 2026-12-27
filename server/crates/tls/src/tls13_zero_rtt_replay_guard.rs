//! Opt-in TLS 1.3 early-data admission (RFC 8446 §§4.2.10, 8). This does
//! not enable 0-RTT. Serialize all acceptors for a tenant through one guard.
//! Bind tickets to one endpoint generation at issuance. After state loss,
//! invalidate outstanding tickets before accepting any more early data.
//!
//! The host authenticates the ticket, verifies the selected first PSK binder,
//! checks the negotiated parameters and application context, and supplies
//! trusted Unix milliseconds. Never use peer assertions for these facts.
//! Give peers a uniform refusal. Only dispatch after successful consumption.
#![forbid(unsafe_code)]

use crate::cipher_suite_floor_guard::MAX_TICKET_LIFETIME_SECS;
use crate::client_reneg_block_guard::TLS13;
use crate::session_resume_cap_guard::{
    Psk, MAX_CLOCK_SKEW_MS, MAX_EARLY_DATA_BYTES, MAX_TICKETS_PER_TENANT,
};
use crate::tls_session_ticket_key_guard::Checks;

pub const MAX_ENDPOINTS_PER_TENANT: usize = 128;
/// Local ceiling on ticket age for early data, independent of 1-RTT expiry.
pub const MAX_WINDOW_MS: u32 = 60_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding {
    pub tenant_id: i64,
    pub endpoint_id: u64,
    pub generation: Generation,
}

/// Live limits cannot change the retention window of a consumed ticket.
#[derive(Clone, Copy)]
pub struct Policy {
    /// Exclusive in both directions. One millisecond requires exact agreement.
    pub skew_window_ms: u32,
    /// Zero disables early data.
    pub max_early_data_bytes: u32,
}

/// Authenticated issuance metadata and independently computed SHA-256
/// digests of the selected ticket identity and its validated binder only.
#[derive(Clone, Copy)]
pub struct Ticket {
    pub binding: Binding,
    pub issued_ms: i64,
    pub lifetime_secs: u32,
    pub ticket_sha256: [u8; 32],
    pub binder_sha256: [u8; 32],
}

#[derive(Clone, Copy)]
pub enum Observation {
    Active,
    Unknown,
    /// Authoritative withdrawal of this endpoint generation.
    Revoked,
    /// Authoritative abort of this generation. Peer disconnects do not qualify.
    Aborted,
    /// Independent, authenticated replay evidence for one ticket.
    Replayed(Ticket),
}

/// One complete request with no trailing data. Use the negotiated IANA
/// version, never ClientHello.legacy_version or the record-layer version.
#[derive(Clone, Copy)]
pub struct EarlyData<'a> {
    pub ticket: Ticket,
    pub version: u16,
    pub psk: Psk,
    pub ticket_age_add: u32,
    pub obfuscated_ticket_age: u32,
    pub ticket_early_data_bytes: u32,
    pub bytes: usize,
    pub method: &'a str,
    /// Must account for method overrides, route side effects and retries.
    pub route_replay_safe: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    InvalidTicket,
    Revoked,
    Aborted,
    Unverified,
    VersionRejected,
    UnsafeRequest,
    EarlyDataLimit,
    Expired,
    AgeSkew,
    Replayed,
    Capacity,
}

struct Entry {
    ticket: [u8; 32],
    binder: [u8; 32],
    until: i64,
}

struct Endpoint {
    binding: Binding,
    terminal: Option<Denial>,
    entries: Vec<Entry>,
    sealed_until: Option<i64>,
    last_now: i64,
}

pub struct Guard<C> {
    tenant_id: i64,
    window_ms: u32,
    capacity: usize,
    endpoints: Vec<Endpoint>,
    checks: C,
}

impl<C: Checks> Guard<C> {
    /// Use [`crate::tls_session_ticket_key_checks!`] for RustCrypto
    /// `CtOutput<Sha256>` comparisons. Reserve independent quotas up front.
    pub fn new(
        tenant_id: i64,
        bindings: &[Binding],
        capacity_per_endpoint: usize,
        window_ms: u32,
        checks: C,
    ) -> Result<Self, Denial> {
        if tenant_id <= 0
            || !(1..=MAX_ENDPOINTS_PER_TENANT).contains(&bindings.len())
            || !(1..=MAX_WINDOW_MS).contains(&window_ms)
            || capacity_per_endpoint == 0
            || bindings
                .len()
                .checked_mul(capacity_per_endpoint)
                .ok_or(Denial::InvalidPolicy)?
                > MAX_TICKETS_PER_TENANT
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut endpoints = Vec::<Endpoint>::new();
        endpoints
            .try_reserve_exact(bindings.len())
            .map_err(|_| Denial::Capacity)?;
        for &binding in bindings {
            if binding.tenant_id != tenant_id
                || binding.endpoint_id == 0
                || binding.generation == Generation(0)
                || endpoints
                    .iter()
                    .any(|e| e.binding.endpoint_id == binding.endpoint_id)
            {
                return Err(Denial::InvalidBinding);
            }
            let mut entries = Vec::new();
            entries
                .try_reserve_exact(capacity_per_endpoint)
                .map_err(|_| Denial::Capacity)?;
            endpoints.push(Endpoint {
                binding,
                terminal: None,
                entries,
                sealed_until: None,
                last_now: 0,
            });
        }
        Ok(Self {
            tenant_id,
            window_ms,
            capacity: capacity_per_endpoint,
            endpoints,
            checks,
        })
    }

    /// Apply trusted evidence even without a clock, policy or usable request.
    /// Success only indicates an active generation. It never permits dispatch.
    pub fn observe(&mut self, binding: Binding, event: Observation) -> Result<(), Denial> {
        self.observe_bound(binding, event)?;
        event.require_active()
    }

    fn observe_bound(
        &mut self,
        binding: Binding,
        event: Observation,
    ) -> Result<(&C, &mut Endpoint), Denial> {
        if binding.tenant_id != self.tenant_id
            || binding.endpoint_id == 0
            || binding.generation == Generation(0)
            || matches!(event, Observation::Replayed(t) if t.binding != binding)
        {
            return Err(Denial::InvalidBinding);
        }
        let endpoint = self
            .endpoints
            .iter_mut()
            .find(|e| e.binding == binding)
            .ok_or(Denial::InvalidBinding)?;
        if let Some(reason) = endpoint.terminal {
            return Err(reason);
        }
        let reason = match event {
            Observation::Active | Observation::Unknown => return Ok((&self.checks, endpoint)),
            Observation::Revoked => Denial::Revoked,
            Observation::Aborted => Denial::Aborted,
            Observation::Replayed(ticket) => {
                let entry = ticket.entry(&self.checks, self.window_ms)?;
                if entry.until > endpoint.last_now
                    && !endpoint.seen(&self.checks, &entry, endpoint.last_now)
                {
                    if endpoint.entries.len() < self.capacity {
                        endpoint.entries.push(entry);
                    } else {
                        // Cannot forget an authoritative replay. Close only this
                        // endpoint until every unrecorded ticket is too old.
                        endpoint.sealed_until =
                            Some(entry.until.max(endpoint.sealed_until.unwrap_or(0)));
                    }
                }
                return Err(Denial::Replayed);
            }
        };
        endpoint.terminal = Some(reason);
        Err(reason)
    }

    /// Consume once, before any application side effect. A later failure must
    /// never release the slot. The listener binding is independent of the ticket.
    pub fn authorize(
        &mut self,
        binding: Binding,
        event: Observation,
        policy: Policy,
        now_ms: i64,
        data: &EarlyData<'_>,
    ) -> Result<(), Denial> {
        // Independent terminal evidence must survive even an unrelated
        // request. For presentations, bind the ticket before reading latches.
        if matches!(event, Observation::Active | Observation::Unknown)
            && data.ticket.binding != binding
        {
            return Err(Denial::InvalidBinding);
        }
        let window_ms = self.window_ms;
        let capacity = self.capacity;
        let (checks, endpoint) = self.observe_bound(binding, event)?;
        let valid_clock =
            now_ms >= endpoint.last_now && now_ms.checked_add(i64::from(window_ms)).is_some();
        // A failed clock cannot expire an existing replay fence. Only a
        // validated admission path below can actually recycle storage.
        let floor = if valid_clock {
            now_ms
        } else {
            endpoint.last_now
        };
        let entry = data.ticket.entry(checks, window_ms)?;
        if endpoint.seen(checks, &entry, floor) {
            return Err(Denial::Replayed);
        }
        event.require_active()?;
        if !(1..=MAX_CLOCK_SKEW_MS).contains(&policy.skew_window_ms)
            || policy.skew_window_ms > window_ms
            || policy.max_early_data_bytes > MAX_EARLY_DATA_BYTES
        {
            return Err(Denial::InvalidPolicy);
        }
        if !valid_clock {
            return Err(Denial::InvalidClock);
        }
        if data.version != TLS13 {
            return Err(Denial::VersionRejected);
        }
        if data.psk != Psk::VerifiedTls13Dhe {
            return Err(Denial::Unverified);
        }
        endpoint.advance(now_ms);
        data.validate(policy, now_ms, entry.until)?;
        if endpoint.sealed_until.is_some() || endpoint.entries.len() >= capacity {
            return Err(Denial::Capacity);
        }
        endpoint.entries.push(entry);
        Ok(())
    }
}

impl Observation {
    fn require_active(self) -> Result<(), Denial> {
        match self {
            Self::Active => Ok(()),
            _ => Err(Denial::Unverified),
        }
    }
}

impl Ticket {
    fn entry(&self, checks: &impl Checks, window_ms: u32) -> Result<Entry, Denial> {
        if self.issued_ms < 0
            || !(1..=MAX_TICKET_LIFETIME_SECS).contains(&self.lifetime_secs)
            || (checks.same_digest(&self.ticket_sha256, &[0; 32])
                | checks.same_digest(&self.binder_sha256, &[0; 32]))
        {
            return Err(Denial::InvalidTicket);
        }
        let lifetime = self
            .lifetime_secs
            .checked_mul(1000)
            .ok_or(Denial::InvalidTicket)?;
        let expiry = self
            .issued_ms
            .checked_add(i64::from(lifetime))
            .ok_or(Denial::InvalidTicket)?;
        let window_end = self
            .issued_ms
            .checked_add(i64::from(window_ms))
            .ok_or(Denial::InvalidTicket)?;
        let until = expiry.min(window_end);
        // Even a clockless overflow seal must be reachable by a valid clock.
        until
            .checked_add(i64::from(window_ms))
            .ok_or(Denial::InvalidTicket)?;
        Ok(Entry {
            ticket: self.ticket_sha256,
            binder: self.binder_sha256,
            until,
        })
    }
}

impl Endpoint {
    fn advance(&mut self, now: i64) {
        // Commit the watermark before reclaiming any fence. Rollback can
        // never reopen a window, even if this particular request is refused.
        self.last_now = now;
        self.entries.retain(|entry| entry.until > now);
        if self.sealed_until.is_some_and(|until| now >= until) {
            self.sealed_until = None;
        }
    }

    fn seen(&self, checks: &impl Checks, candidate: &Entry, floor: i64) -> bool {
        // Single-use tickets (§8.1). Also reject a repeated verified binder
        // (§8.2). Compare both full digests across every live slot.
        let mut seen = false;
        for entry in &self.entries {
            seen |= (entry.until > floor)
                & (checks.same_digest(&entry.ticket, &candidate.ticket)
                    | checks.same_digest(&entry.binder, &candidate.binder));
        }
        seen
    }
}

impl EarlyData<'_> {
    fn validate(&self, policy: Policy, now: i64, until: i64) -> Result<(), Denial> {
        // Only the RFC 8446 §4.2.11.1 wire subtraction is modulo 2^32.
        let reported = self.obfuscated_ticket_age.wrapping_sub(self.ticket_age_add);
        let lifetime = until
            .checked_sub(self.ticket.issued_ms)
            .ok_or(Denial::InvalidTicket)?;
        if now < self.ticket.issued_ms || now >= until || i64::from(reported) >= lifetime {
            return Err(Denial::Expired);
        }
        let elapsed = now
            .checked_sub(self.ticket.issued_ms)
            .ok_or(Denial::InvalidClock)?;
        if elapsed.abs_diff(i64::from(reported)) >= u64::from(policy.skew_window_ms) {
            return Err(Denial::AgeSkew);
        }
        if !matches!(self.method, "GET" | "HEAD") || !self.route_replay_safe {
            return Err(Denial::UnsafeRequest);
        }
        let bytes = u32::try_from(self.bytes).map_err(|_| Denial::EarlyDataLimit)?;
        if bytes == 0
            || self.ticket_early_data_bytes > MAX_EARLY_DATA_BYTES
            || bytes > self.ticket_early_data_bytes
            || bytes > policy.max_early_data_bytes
        {
            return Err(Denial::EarlyDataLimit);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Observation::*;

    struct TestChecks;

    impl Checks for TestChecks {
        fn same_digest(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
            left == right
        }

        fn sha256(&self, _: &[u8]) -> [u8; 32] {
            unreachable!("only precomputed digests enter the guard")
        }
    }

    const A: Binding = Binding {
        tenant_id: 7,
        endpoint_id: 1,
        generation: Generation(3),
    };
    const B: Binding = Binding {
        endpoint_id: 2,
        ..A
    };
    const POLICY: Policy = Policy {
        skew_window_ms: 10,
        max_early_data_bytes: 128,
    };
    const ADD: u32 = u32::MAX - 5;

    fn guard(capacity: usize) -> Guard<TestChecks> {
        Guard::new(A.tenant_id, &[A, B], capacity, 2_000, TestChecks).unwrap()
    }

    fn request(binding: Binding, id: u8, issued_ms: i64) -> EarlyData<'static> {
        EarlyData {
            ticket: Ticket {
                binding,
                issued_ms,
                lifetime_secs: 3,
                ticket_sha256: [id; 32],
                binder_sha256: [!id; 32],
            },
            version: TLS13,
            psk: Psk::VerifiedTls13Dhe,
            ticket_age_add: ADD,
            obfuscated_ticket_age: ADD.wrapping_add(100),
            ticket_early_data_bytes: 64,
            bytes: 64,
            method: "GET",
            route_replay_safe: true,
        }
    }

    #[test]
    fn bounded_tenant_registration_and_exact_binding() {
        for bindings in [
            &[A, A][..],
            &[
                A,
                Binding {
                    generation: Generation(4),
                    ..A
                },
            ],
            &[Binding {
                endpoint_id: 0,
                ..A
            }],
            &[Binding { tenant_id: 8, ..A }],
            &[Binding {
                generation: Generation(0),
                ..A
            }],
        ] {
            assert!(matches!(
                Guard::new(7, bindings, 1, 10, TestChecks),
                Err(Denial::InvalidBinding)
            ));
        }
        for (capacity, window) in [
            (0, 1),
            (usize::MAX, 1),
            (MAX_TICKETS_PER_TENANT, 1),
            (1, 0),
            (1, MAX_WINDOW_MS + 1),
        ] {
            assert!(matches!(
                Guard::new(7, &[A, B], capacity, window, TestChecks),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut g = guard(1);
        let data = request(A, 1, 0);
        assert_eq!(
            g.authorize(B, Active, POLICY, 100, &data),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(
            g.observe(B, Replayed(data.ticket)),
            Err(Denial::InvalidBinding)
        );
        for wrong in [
            Binding { tenant_id: 8, ..A },
            Binding {
                generation: Generation(0),
                ..A
            },
            Binding {
                generation: Generation(2),
                ..A
            },
            Binding {
                endpoint_id: 3,
                ..A
            },
        ] {
            assert_eq!(g.observe(wrong, Revoked), Err(Denial::InvalidBinding));
        }
        assert_eq!(g.authorize(A, Active, POLICY, 100, &data), Ok(()));
    }

    #[test]
    fn endpoint_terminal_evidence_precedes_clock_policy_and_transient_state() {
        let bad = Policy {
            skew_window_ms: 0,
            ..POLICY
        };
        for (event, reason) in [(Revoked, Denial::Revoked), (Aborted, Denial::Aborted)] {
            let mut g = guard(1);
            let data = request(A, 1, 0);
            assert_eq!(g.authorize(A, event, bad, -1, &data), Err(reason));
            assert_eq!(g.authorize(A, Unknown, bad, i64::MAX, &data), Err(reason));
            assert_eq!(g.observe(A, Active), Err(reason));
            assert_eq!(
                g.observe(Binding { tenant_id: 8, ..A }, event),
                Err(Denial::InvalidBinding)
            );
            assert_eq!(g.observe(B, Unknown), Err(Denial::Unverified));
            assert_eq!(
                g.authorize(B, Active, POLICY, 100, &request(B, 1, 0)),
                Ok(())
            );
            assert_eq!(g.observe(B, event), Err(reason));
            assert_eq!(g.observe(B, Active), Err(reason));
        }
    }

    #[test]
    fn requires_verified_tls13_and_one_bounded_replay_safe_request() {
        let mut g = guard(1);
        let data = request(A, 1, 0);
        let mut admit = |d| g.authorize(A, Active, POLICY, 100, &d);
        for version in [0, 0x0303, 0x0305] {
            assert_eq!(
                admit(EarlyData { version, ..data }),
                Err(Denial::VersionRejected)
            );
        }
        for psk in [Psk::Unknown, Psk::Downgraded] {
            assert_eq!(admit(EarlyData { psk, ..data }), Err(Denial::Unverified));
        }
        for method in [
            "POST",
            "AUTH",
            "MAIL",
            "DELETE",
            "APPEND",
            "PUT",
            "PATCH",
            "get",
            "GET\r\n",
            "GET\u{c}",
            "GET\u{fe0f}",
            "",
        ] {
            assert_eq!(
                admit(EarlyData { method, ..data }),
                Err(Denial::UnsafeRequest)
            );
        }
        assert_eq!(
            admit(EarlyData {
                route_replay_safe: false,
                ..data
            }),
            Err(Denial::UnsafeRequest)
        );
        for bytes in [0, 65, usize::MAX] {
            assert_eq!(
                admit(EarlyData { bytes, ..data }),
                Err(Denial::EarlyDataLimit)
            );
        }
        assert_eq!(
            admit(EarlyData {
                method: "HEAD",
                ..data
            }),
            Ok(())
        );
    }

    #[test]
    fn wire_age_wraps_but_skew_and_expiry_are_strict() {
        for reported in [91, 109] {
            let mut g = guard(1);
            let mut data = request(A, 1, 10);
            for bad in [90, 110] {
                data.obfuscated_ticket_age = ADD.wrapping_add(bad);
                assert_eq!(
                    g.authorize(A, Active, POLICY, 110, &data),
                    Err(Denial::AgeSkew)
                );
            }
            data.obfuscated_ticket_age = ADD.wrapping_add(reported);
            assert_eq!(g.authorize(A, Active, POLICY, 110, &data), Ok(()));
        }
        for (lifetime, end) in [(1, 1000u32), (3, 2000)] {
            let mut data = request(A, 1, 10);
            data.ticket.lifetime_secs = lifetime;
            for (now, age) in [
                (9, 0),
                (10, u32::MAX),
                (9 + i64::from(end), end),
                (10 + i64::from(end), end - 1),
                (110 + (1_i64 << 32), 100),
            ] {
                data.obfuscated_ticket_age = ADD.wrapping_add(age);
                assert_eq!(
                    guard(1).authorize(A, Active, POLICY, now, &data),
                    Err(Denial::Expired)
                );
            }
        }
    }

    #[test]
    fn invalid_inputs_cannot_age_out_the_cache_or_poison_the_clock() {
        let mut g = guard(2);
        let data = request(A, 1, 0);
        assert_eq!(g.authorize(A, Active, POLICY, 100, &data), Ok(()));
        let fresh = request(A, 2, 0);
        for now in [-1, 99, i64::MAX, i64::MAX - 1] {
            assert_eq!(
                g.authorize(A, Active, POLICY, now, &fresh),
                Err(Denial::InvalidClock)
            );
        }
        for policy in [
            Policy {
                skew_window_ms: 0,
                ..POLICY
            },
            Policy {
                skew_window_ms: 2001,
                ..POLICY
            },
            Policy {
                max_early_data_bytes: MAX_EARLY_DATA_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.authorize(A, Active, policy, 3000, &fresh),
                Err(Denial::InvalidPolicy)
            );
        }
        for max_early_data_bytes in [0, 63] {
            let policy = Policy {
                max_early_data_bytes,
                ..POLICY
            };
            assert_eq!(
                g.authorize(A, Active, policy, 100, &fresh),
                Err(Denial::EarlyDataLimit)
            );
        }
        assert_eq!(
            g.authorize(A, Active, POLICY, 100, &data),
            Err(Denial::Replayed)
        );
        assert_eq!(g.authorize(A, Active, POLICY, 100, &fresh), Ok(()));
    }

    #[test]
    fn replay_cannot_be_masked_by_a_bad_clock_policy_or_status() {
        let mut g = guard(1);
        let data = request(A, 1, 0);
        let bad = Policy {
            skew_window_ms: 0,
            ..POLICY
        };
        assert_eq!(g.authorize(A, Active, POLICY, 100, &data), Ok(()));
        for now in [-1, 99, 100, i64::MAX] {
            assert_eq!(
                g.authorize(A, Unknown, bad, now, &data),
                Err(Denial::Replayed)
            );
        }
        assert_eq!(
            g.authorize(A, Active, POLICY, 2000, &request(A, 2, 1900)),
            Ok(())
        );
        assert_eq!(
            g.authorize(A, Active, POLICY, 100, &data),
            Err(Denial::InvalidClock)
        );
    }

    #[test]
    fn rejects_zero_digests_and_reuse_of_either_digest() {
        let mut g = guard(2);
        let data = request(A, 1, 0);
        let t = data.ticket;
        for ticket in [
            Ticket {
                ticket_sha256: [0; 32],
                ..t
            },
            Ticket {
                binder_sha256: [0; 32],
                ..t
            },
            Ticket { issued_ms: -1, ..t },
            Ticket {
                issued_ms: i64::MAX,
                ..t
            },
            Ticket {
                issued_ms: i64::MAX - 3000,
                ..t
            },
            Ticket {
                lifetime_secs: 0,
                ..t
            },
            Ticket {
                lifetime_secs: MAX_TICKET_LIFETIME_SECS + 1,
                ..t
            },
        ] {
            assert_eq!(g.observe(A, Replayed(ticket)), Err(Denial::InvalidTicket));
            assert_eq!(
                g.authorize(A, Active, POLICY, 100, &EarlyData { ticket, ..data }),
                Err(Denial::InvalidTicket)
            );
        }
        assert_eq!(g.authorize(A, Active, POLICY, 100, &data), Ok(()));
        for ticket in [
            t,
            Ticket {
                ticket_sha256: [9; 32],
                ..t
            },
            Ticket {
                binder_sha256: [9; 32],
                ..t
            },
        ] {
            assert_eq!(
                g.authorize(A, Active, POLICY, 100, &EarlyData { ticket, ..data }),
                Err(Denial::Replayed)
            );
        }
        assert_eq!(
            g.authorize(A, Active, POLICY, 100, &request(A, 2, 0)),
            Ok(())
        );
    }

    #[test]
    fn clockless_replay_and_overflow_seal_expire_only_on_the_bound_endpoint() {
        let mut g = guard(1);
        let data = request(A, 1, 0);
        let bad = Policy {
            skew_window_ms: 0,
            ..POLICY
        };
        assert_eq!(
            g.authorize(A, Replayed(data.ticket), bad, i64::MAX, &data),
            Err(Denial::Replayed)
        );
        assert_eq!(
            g.authorize(A, Active, POLICY, 100, &data),
            Err(Denial::Replayed)
        );
        let overflow = request(A, 2, 500);
        assert_eq!(
            g.authorize(A, Active, POLICY, 600, &overflow),
            Err(Denial::Capacity)
        );
        assert_eq!(
            g.observe(A, Replayed(overflow.ticket)),
            Err(Denial::Replayed)
        );
        let later = request(A, 3, 2_000);
        assert_eq!(
            g.authorize(A, Active, POLICY, 2100, &later),
            Err(Denial::Capacity)
        );
        assert_eq!(
            g.authorize(B, Active, POLICY, 100, &request(B, 1, 0)),
            Ok(())
        );
        assert_eq!(
            g.authorize(A, Active, POLICY, 2500, &request(A, 4, 2400)),
            Ok(())
        );
        assert_eq!(
            g.authorize(A, Active, POLICY, 100, &data),
            Err(Denial::InvalidClock)
        );
        assert_eq!(
            g.authorize(A, Active, POLICY, 4400, &request(A, 5, 4300)),
            Ok(())
        );
    }
}

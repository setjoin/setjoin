//! Opt-in TLS 1.3 early-data admission (RFC 8446 §§4.2.10, 8). This leaves
//! the listener's 0-RTT setting unchanged. Serialize all acceptors for a
//! tenant through one guard. Invalidate outstanding tickets on state loss.
//!
//! The host authenticates issuance metadata, verifies the selected first PSK
//! binder, negotiated parameters and application context, and supplies trusted
//! Unix milliseconds. Never dispatch early bytes on error. Require a fresh
//! request over 1-RTT, using 425 Too Early for HTTP (RFC 8470 §5.2).
#![forbid(unsafe_code)]

use crate::tls13_zero_rtt_replay_guard as replay;
use crate::tls_session_ticket_key_guard::Checks;
pub use crate::{
    session_resume_cap_guard::Psk,
    tls13_zero_rtt_replay_guard::{
        Generation, MAX_ENDPOINTS_PER_TENANT as MAX_LISTENERS_PER_TENANT,
    },
};

/// Trusted local listener identity. Bind a ticket to exactly one generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub listener_id: u64,
    pub generation: Generation,
}

impl From<Binding> for replay::Binding {
    fn from(binding: Binding) -> Self {
        Self {
            tenant_id: binding.tenant_id,
            endpoint_id: binding.listener_id,
            generation: binding.generation,
        }
    }
}

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive byte limit through [`crate::session_resume_cap_guard::MAX_EARLY_DATA_BYTES`].
    /// Zero permits no early data. Report permanent disablement via [`State::Disabled`].
    pub max_early_data_size: u32,
    /// Exclusive in both directions. One millisecond requires exact agreement.
    /// Must fit both the fixed TTL and [`crate::session_resume_cap_guard::MAX_CLOCK_SKEW_MS`].
    pub skew_window_ms: u32,
}

/// Authenticated NewSessionTicket fields and locally computed digests.
/// Hash the selected ticket identity independently of the reported age so
/// changing the age or binder cannot bypass single use. The second digest
/// covers only the verified binder, which authenticates the obfuscated age.
#[derive(Clone, Copy)]
pub struct Ticket {
    pub binding: Binding,
    pub issued_ms: i64,
    pub lifetime_secs: u32,
    pub ticket_age_add: u32,
    pub max_early_data_size: u32,
    pub ticket_sha256: [u8; 32],
    pub binder_sha256: [u8; 32],
}

impl From<Ticket> for replay::Ticket {
    fn from(ticket: Ticket) -> Self {
        Self {
            binding: ticket.binding.into(),
            issued_ms: ticket.issued_ms,
            lifetime_secs: ticket.lifetime_secs,
            ticket_sha256: ticket.ticket_sha256,
            binder_sha256: ticket.binder_sha256,
        }
    }
}

/// Authoritative listener state or independently verified replay evidence.
#[derive(Clone, Copy)]
pub enum State {
    Active,
    Unknown,
    Disabled,
    Revoked,
    Replayed(Ticket),
}

impl From<State> for replay::Observation {
    fn from(state: State) -> Self {
        match state {
            State::Active => Self::Active,
            State::Unknown => Self::Unknown,
            // Disabling early data ends this generation permanently.
            State::Disabled => Self::Aborted,
            State::Revoked => Self::Revoked,
            State::Replayed(ticket) => Self::Replayed(ticket.into()),
        }
    }
}

/// One complete request with no trailing bytes. Only HTTP GET and HEAD
/// qualify, and only after checking route effects and method overrides.
#[derive(Clone, Copy)]
pub enum Operation<'a> {
    Http {
        method: &'a str,
        route_replay_safe: bool,
    },
    SmtpData,
    ImapAppend,
    Other,
}

#[derive(Clone, Copy)]
pub struct EarlyData<'a> {
    pub ticket: Ticket,
    /// Negotiated IANA version, never the record-layer version.
    pub version: u16,
    pub psk: Psk,
    pub obfuscated_ticket_age: u32,
    /// Total early plaintext, including request framing.
    pub bytes: usize,
    pub operation: Operation<'a>,
}

/// Internal diagnostics. Keep all refusal details private.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidPolicy,
    InvalidClock,
    InvalidTicket,
    Disabled,
    Revoked,
    Unverified,
    VersionRejected,
    RetryOneRtt,
    EarlyDataLimit,
    Expired,
    AgeSkew,
    Replayed,
    Capacity,
}

impl Denial {
    /// Uniform HTTP response. Never send HTTP status lines on mail protocols.
    pub const fn http_status(self) -> u16 {
        425
    }
}

impl From<replay::Denial> for Denial {
    fn from(reason: replay::Denial) -> Self {
        use replay::Denial as D;
        match reason {
            D::InvalidBinding => Self::InvalidBinding,
            D::InvalidPolicy => Self::InvalidPolicy,
            D::InvalidClock => Self::InvalidClock,
            D::InvalidTicket => Self::InvalidTicket,
            D::Aborted => Self::Disabled,
            D::Revoked => Self::Revoked,
            D::Unverified => Self::Unverified,
            D::VersionRejected => Self::VersionRejected,
            D::UnsafeRequest => Self::RetryOneRtt,
            D::EarlyDataLimit => Self::EarlyDataLimit,
            D::Expired => Self::Expired,
            D::AgeSkew => Self::AgeSkew,
            D::Replayed => Self::Replayed,
            D::Capacity => Self::Capacity,
        }
    }
}

/// One replay filter owns all clocks, terminal observations and strikes.
pub struct Guard<C> {
    filter: replay::Guard<C>,
}

impl<C: Checks> Guard<C> {
    /// Use [`crate::tls_session_ticket_key_checks!`] for full-width RustCrypto
    /// `CtOutput<Sha256>` comparisons, including zero checks. The filter reserves
    /// independent listener quotas within the tenant budget. Its fixed TTL
    /// bounds both admissible ticket age and strike retention from issuance.
    pub fn new(
        tenant_id: i64,
        bindings: &[Binding],
        capacity_per_listener: usize,
        ttl_ms: u32,
        checks: C,
    ) -> Result<Self, Denial> {
        if !(1..=MAX_LISTENERS_PER_TENANT).contains(&bindings.len()) {
            return Err(Denial::InvalidPolicy);
        }
        let mut endpoints = Vec::new();
        endpoints
            .try_reserve_exact(bindings.len())
            .map_err(|_| Denial::Capacity)?;
        endpoints.extend(bindings.iter().copied().map(replay::Binding::from));
        let filter =
            replay::Guard::new(tenant_id, &endpoints, capacity_per_listener, ttl_ms, checks)?;
        Ok(Self { filter })
    }

    /// Clockless evidence only. Disabled and revoked generations stay closed
    /// even after later active observations. Success never authorizes dispatch.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        self.filter
            .observe(binding.into(), state.into())
            .map_err(Into::into)
    }

    /// Consume before dispatch, even if the application subsequently fails.
    /// Resolve the listener independently of the authenticated ticket binding.
    pub fn authorize(
        &mut self,
        binding: Binding,
        state: State,
        policy: Policy,
        now_ms: i64,
        data: &EarlyData<'_>,
    ) -> Result<(), Denial> {
        // Independent terminal evidence survives even a malformed presentation.
        // For ordinary requests the filter checks both bindings and existing
        // strikes before transient status, policy or clock errors.
        if matches!(state, State::Disabled | State::Revoked | State::Replayed(_)) {
            self.observe(binding, state)?;
        }
        let (method, route_replay_safe) = match data.operation {
            Operation::Http {
                method,
                route_replay_safe,
            } => (method, route_replay_safe),
            Operation::SmtpData | Operation::ImapAppend | Operation::Other => ("", false),
        };
        let request = replay::EarlyData {
            ticket: data.ticket.into(),
            version: data.version,
            psk: data.psk,
            ticket_age_add: data.ticket.ticket_age_add,
            obfuscated_ticket_age: data.obfuscated_ticket_age,
            ticket_early_data_bytes: data.ticket.max_early_data_size,
            bytes: data.bytes,
            method,
            route_replay_safe,
        };
        let limits = replay::Policy {
            max_early_data_bytes: policy.max_early_data_size,
            skew_window_ms: policy.skew_window_ms,
        };
        self.filter
            .authorize(binding.into(), state.into(), limits, now_ms, &request)
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::client_reneg_block_guard::TLS13;
    use crate::session_resume_cap_guard::{
        MAX_CLOCK_SKEW_MS, MAX_EARLY_DATA_BYTES, MAX_TICKETS_PER_TENANT,
    };
    use State::*;

    struct TestChecks;

    impl Checks for TestChecks {
        fn same_digest(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
            left == right
        }

        fn sha256(&self, _: &[u8]) -> [u8; 32] {
            unreachable!("only digests are accepted")
        }
    }

    const A: Binding = Binding {
        tenant_id: 7,
        listener_id: 1,
        generation: Generation(2),
    };
    const B: Binding = Binding {
        listener_id: 2,
        ..A
    };
    const POLICY: Policy = Policy {
        max_early_data_size: 128,
        skew_window_ms: 10,
    };
    const BAD: Policy = Policy {
        skew_window_ms: 0,
        ..POLICY
    };
    const ADD: u32 = u32::MAX - 50;

    fn guard(capacity: usize) -> Guard<TestChecks> {
        Guard::new(A.tenant_id, &[A, B], capacity, 2000, TestChecks).unwrap()
    }

    fn http(method: &str) -> Operation<'_> {
        Operation::Http {
            method,
            route_replay_safe: true,
        }
    }

    fn request(binding: Binding, id: u8, issued_ms: i64) -> EarlyData<'static> {
        EarlyData {
            ticket: Ticket {
                binding,
                issued_ms,
                lifetime_secs: 3,
                ticket_age_add: ADD,
                max_early_data_size: 128,
                ticket_sha256: [id; 32],
                binder_sha256: [!id; 32],
            },
            version: TLS13,
            psk: Psk::VerifiedTls13Dhe,
            obfuscated_ticket_age: ADD.wrapping_add(100),
            bytes: 128,
            operation: http("GET"),
        }
    }

    #[test]
    fn registration_is_bounded_and_binding_precedes_latches() {
        for (capacity, ttl) in [
            (0, 1),
            (usize::MAX, 1),
            (MAX_TICKETS_PER_TENANT, 1),
            (1, 0),
            (1, replay::MAX_WINDOW_MS + 1),
        ] {
            assert!(matches!(
                Guard::new(7, &[A, B], capacity, ttl, TestChecks),
                Err(Denial::InvalidPolicy)
            ));
        }
        for bindings in [&[][..], &[A; MAX_LISTENERS_PER_TENANT + 1]] {
            assert!(matches!(
                Guard::new(7, bindings, 1, 1, TestChecks),
                Err(Denial::InvalidPolicy)
            ));
        }
        let mut g = guard(1);
        assert_eq!(g.observe(A, Revoked), Err(Denial::Revoked));
        for wrong in [
            Binding { tenant_id: 8, ..A },
            Binding {
                listener_id: 0,
                ..A
            },
            Binding {
                generation: Generation(0),
                ..A
            },
            Binding {
                generation: Generation(3),
                ..A
            },
        ] {
            assert!(matches!(
                Guard::new(7, &[wrong, A], 1, 1, TestChecks),
                Err(Denial::InvalidBinding)
            ));
            assert_eq!(g.observe(wrong, Disabled), Err(Denial::InvalidBinding));
            assert_eq!(
                g.authorize(A, Active, BAD, -1, &request(wrong, 1, 0)),
                Err(Denial::InvalidBinding)
            );
        }
        let data = request(B, 1, 0);
        assert_eq!(
            g.observe(A, Replayed(data.ticket)),
            Err(Denial::InvalidBinding)
        );
        assert_eq!(g.authorize(B, Active, POLICY, 100, &data), Ok(()));
    }

    #[test]
    fn terminal_evidence_survives_bad_inputs_and_transient_state() {
        let data = request(A, 1, 0);
        for (state, denial) in [(Disabled, Denial::Disabled), (Revoked, Denial::Revoked)] {
            let mut g = guard(1);
            assert_eq!(g.observe(A, Unknown), Err(Denial::Unverified));
            assert_eq!(g.observe(A, Active), Ok(()));
            assert_eq!(g.authorize(A, state, BAD, i64::MAX, &data), Err(denial));
            assert_eq!(g.authorize(A, Unknown, BAD, -1, &data), Err(denial));
            assert_eq!(g.authorize(A, Active, POLICY, 100, &data), Err(denial));
            assert_eq!(g.observe(B, Active), Ok(()));
            assert_eq!(g.observe(B, state), Err(denial));
            assert_eq!(g.observe(B, Active), Err(denial));
        }
    }

    #[test]
    fn authenticated_replay_evidence_survives_a_failed_presentation() {
        let mut g = guard(2);
        let data = request(A, 1, 0);
        let other = request(A, 2, 0);
        assert_eq!(
            g.authorize(A, Replayed(data.ticket), BAD, -1, &other),
            Err(Denial::Replayed)
        );
        assert_eq!(
            g.authorize(A, Active, POLICY, 100, &data),
            Err(Denial::Replayed)
        );
        assert_eq!(g.authorize(A, Active, POLICY, 100, &other), Ok(()));
    }

    #[test]
    fn only_safe_get_and_head_can_dispatch() {
        let mut g = guard(2);
        let mut data = request(A, 1, 0);
        for operation in [
            http("POST"),
            http("PUT"),
            http("DELETE"),
            http("PATCH"),
            http("get"),
            http("GET\r\n"),
            http("GET\u{c}"),
            http("HEAD\u{fe0f}"),
            http("private.invalid"),
            Operation::Http {
                method: "GET",
                route_replay_safe: false,
            },
            Operation::SmtpData,
            Operation::ImapAppend,
            Operation::Other,
        ] {
            data.operation = operation;
            let denial = g.authorize(A, Active, POLICY, 100, &data).unwrap_err();
            assert_eq!(denial, Denial::RetryOneRtt);
            assert_eq!(format!("{denial:?}"), "RetryOneRtt");
            assert_eq!(denial.http_status(), 425);
        }
        data.operation = http("HEAD");
        assert_eq!(g.authorize(A, Active, POLICY, 100, &data), Ok(()));
        assert_eq!(
            g.authorize(A, Active, POLICY, 100, &request(A, 2, 0)),
            Ok(())
        );
    }

    #[test]
    fn requires_verified_tls13_and_both_byte_limits() {
        let mut g = guard(1);
        let data = request(A, 1, 0);
        let mut check = |d| g.authorize(A, Active, POLICY, 100, &d);
        assert_eq!(
            check(EarlyData {
                version: 0x0303,
                ..data
            }),
            Err(Denial::VersionRejected)
        );
        for psk in [Psk::Unknown, Psk::Downgraded] {
            assert_eq!(check(EarlyData { psk, ..data }), Err(Denial::Unverified));
        }
        for bytes in [0, 129, usize::MAX] {
            assert_eq!(
                check(EarlyData { bytes, ..data }),
                Err(Denial::EarlyDataLimit)
            );
        }
        for max_early_data_size in [0, 127, MAX_EARLY_DATA_BYTES + 1] {
            let ticket = Ticket {
                max_early_data_size,
                ..data.ticket
            };
            assert_eq!(
                check(EarlyData { ticket, ..data }),
                Err(Denial::EarlyDataLimit)
            );
        }
        for max_early_data_size in [0, 127] {
            let limits = Policy {
                max_early_data_size,
                ..POLICY
            };
            assert_eq!(
                g.authorize(A, Active, limits, 100, &data),
                Err(Denial::EarlyDataLimit)
            );
        }
        assert_eq!(g.authorize(A, Active, POLICY, 100, &data), Ok(()));
    }

    #[test]
    fn invalid_policy_and_clocks_never_expire_strikes_or_advance_time() {
        let mut g = guard(2);
        let first = request(A, 1, 0);
        let next = request(A, 2, 0);
        assert_eq!(g.authorize(A, Active, POLICY, 100, &first), Ok(()));
        for now in [-1, 99, i64::MAX - 1, i64::MAX] {
            assert_eq!(
                g.authorize(A, Active, POLICY, now, &next),
                Err(Denial::InvalidClock)
            );
            assert_eq!(
                g.authorize(A, Unknown, BAD, now, &first),
                Err(Denial::Replayed)
            );
        }
        for policy in [
            BAD,
            Policy {
                skew_window_ms: 2001,
                ..POLICY
            },
            Policy {
                max_early_data_size: MAX_EARLY_DATA_BYTES + 1,
                ..POLICY
            },
        ] {
            assert_eq!(
                g.authorize(A, Active, policy, 3000, &next),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(
            g.authorize(A, Active, POLICY, 100, &first),
            Err(Denial::Replayed)
        );
        assert_eq!(g.authorize(A, Active, POLICY, 100, &next), Ok(()));
    }

    #[test]
    fn hard_ceilings_are_inclusive_and_independent_of_ttl() {
        let mut g = Guard::new(7, &[A], 1, replay::MAX_WINDOW_MS, TestChecks).unwrap();
        let limits = Policy {
            max_early_data_size: MAX_EARLY_DATA_BYTES,
            skew_window_ms: MAX_CLOCK_SKEW_MS,
        };
        let mut data = request(A, 1, 0);
        data.ticket.max_early_data_size = MAX_EARLY_DATA_BYTES;
        data.bytes = usize::try_from(MAX_EARLY_DATA_BYTES).unwrap();
        for policy in [
            Policy {
                skew_window_ms: MAX_CLOCK_SKEW_MS + 1,
                ..limits
            },
            Policy {
                max_early_data_size: MAX_EARLY_DATA_BYTES + 1,
                ..limits
            },
        ] {
            assert_eq!(
                g.authorize(A, Active, policy, 101, &data),
                Err(Denial::InvalidPolicy)
            );
        }
        assert_eq!(g.authorize(A, Active, limits, 100, &data), Ok(()));
    }

    #[test]
    fn only_wire_age_wraps_and_skew_is_symmetric() {
        let mut data = request(A, 1, 10);
        for age in [90, 110] {
            data.obfuscated_ticket_age = ADD.wrapping_add(age);
            assert_eq!(
                guard(1).authorize(A, Active, POLICY, 110, &data),
                Err(Denial::AgeSkew)
            );
        }
        for age in [91, 109] {
            data.obfuscated_ticket_age = ADD.wrapping_add(age);
            assert_eq!(guard(1).authorize(A, Active, POLICY, 110, &data), Ok(()));
        }
        for (now, age) in [
            (9, 0),
            (110 + (1_i64 << 32), 100),
            (2009, 2000),
            (2010, 1999),
        ] {
            data.obfuscated_ticket_age = ADD.wrapping_add(age);
            assert_eq!(
                guard(1).authorize(A, Active, POLICY, now, &data),
                Err(Denial::Expired)
            );
        }
    }

    #[test]
    fn strikes_ignore_age_changes_and_cannot_spill_to_another_key() {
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
            Ticket {
                issued_ms: i64::MAX,
                ..t
            },
        ] {
            assert_eq!(g.observe(A, Replayed(ticket)), Err(Denial::InvalidTicket));
        }
        assert_eq!(g.authorize(A, Active, POLICY, 100, &data), Ok(()));
        for ticket in [
            t,
            Ticket {
                ticket_sha256: [3; 32],
                ..t
            },
            Ticket {
                binder_sha256: [3; 32],
                ..t
            },
        ] {
            let replay = EarlyData {
                ticket,
                obfuscated_ticket_age: ADD.wrapping_add(101),
                ..data
            };
            let denial = g.authorize(A, Active, POLICY, 101, &replay).unwrap_err();
            assert_eq!(denial, Denial::Replayed);
            assert_eq!(denial.http_status(), 425);
        }
        assert_eq!(
            g.authorize(A, Active, POLICY, 101, &request(A, 2, 0)),
            Ok(())
        );
    }

    #[test]
    fn clockless_strikes_and_capacity_expire_per_listener_without_eviction() {
        for (lifetime_secs, expiry) in [(1, 1000), (3, 2000)] {
            let mut g = guard(1);
            let mut data = request(A, 1, 0);
            data.ticket.lifetime_secs = lifetime_secs;
            assert_eq!(g.observe(A, Replayed(data.ticket)), Err(Denial::Replayed));
            let next = request(A, 2, expiry - 100);
            assert_eq!(
                g.authorize(A, Active, POLICY, expiry - 1, &next),
                Err(Denial::Capacity)
            );
            assert_eq!(
                g.authorize(A, Active, POLICY, expiry - 1, &data),
                Err(Denial::Replayed)
            );
            assert_eq!(
                g.authorize(B, Active, POLICY, 100, &request(B, 1, 0)),
                Ok(())
            );
            assert_eq!(g.authorize(A, Active, POLICY, expiry, &next), Ok(()));
            assert_eq!(
                g.authorize(A, Active, POLICY, 100, &data),
                Err(Denial::InvalidClock)
            );
        }
    }
}

//! Server-side TLS 1.3 post-handshake authentication (RFC 8446 §4.6.2).
//! Serialize events through one guard per connection generation, including
//! resumed connections. Resolve the tenant and connection locally. Never
//! recreate the guard on a live connection or reuse it across connections.
//!
//! The transport owns framing, record protection and transcript verification.
//! Check before sending CertificateRequest and before processing Certificate.
//! A matching context only permits further verification. Require a valid chain,
//! CertificateVerify and Finished before granting client identity. On transport
//! or verification failure, abort and report it even without a usable clock.
#![forbid(unsafe_code)]

pub use crate::client_reneg_block_guard::{Binding, Generation, TLS13};
use crate::tls_session_ticket_key_guard::Checks;

/// Local lifetime ceiling, including answered requests. No history eviction.
pub const MAX_PHA_REQUESTS: usize = 16;

#[derive(Clone, Copy)]
pub struct Policy {
    /// Inclusive issuance limit in 1..=MAX_PHA_REQUESTS.
    pub max_pha_requests: usize,
}

/// Trusted transport evidence for this connection. Use the negotiated version
/// and the validated ClientHello extension from the completed handshake.
#[derive(Clone, Copy)]
pub enum State {
    BeforeFinished,
    Established {
        version: u16,
        post_handshake_auth: bool,
    },
    Aborted,
    Downgraded,
    Revoked,
    Replayed,
}

/// Supply only the exact certificate_request_context bytes, excluding the
/// length octet. Generate a fresh unpredictable context for every request.
#[derive(Clone, Copy)]
pub enum Message<'a> {
    /// Outbound, before releasing the request to the wire.
    CertificateRequest(&'a [u8]),
    /// Inbound, including a response with an empty certificate list.
    Certificate(&'a [u8]),
}

/// Internal diagnostics only. Give peers a uniform refusal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    BindingMismatch,
    Aborted,
    Downgraded,
    Revoked,
    Replayed,
    NotNegotiated,
    UnexpectedMessage,
    InvalidClock,
    InvalidPolicy,
    InvalidContext,
    UnsolicitedCertificate,
    RequestLimit,
    Unavailable,
}

struct Request {
    digest: [u8; 32],
    answered: bool,
}

pub struct Guard<C> {
    binding: Binding,
    checks: C,
    terminal: Option<Error>,
    last_now: i64,
    requests: Vec<Request>,
}

impl<C: Checks> Guard<C> {
    /// Use [`Binding::new`] and the host's [`crate::tls_session_ticket_key_checks!`]
    /// for SHA-256 and full-width `CtOutput<Sha256>` comparisons, including zero.
    pub fn new(binding: Binding, checks: C) -> Self {
        Self {
            binding,
            checks,
            terminal: None,
            last_now: 0,
            requests: Vec::new(),
        }
    }

    /// Record terminal evidence even without a message, clock or policy.
    /// Success only indicates the absence of a terminal denial.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Error> {
        if binding != self.binding {
            return Err(Error::BindingMismatch);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Aborted => Error::Aborted,
            State::Downgraded => Error::Downgraded,
            State::Revoked => Error::Revoked,
            State::Replayed => Error::Replayed,
            State::Established { version, .. } if version != TLS13 => Error::Downgraded,
            State::Established {
                post_handshake_auth: false,
                ..
            } => Error::NotNegotiated,
            State::BeforeFinished | State::Established { .. } => return Ok(()),
        };
        self.stop(reason)
    }

    /// Supply nondecreasing local seconds and the current issuance policy.
    /// Policy changes never replenish the budget by forgetting prior requests.
    /// Responses may arrive in any order. Consume the match exactly once,
    /// before further verification, even if the client declined to authenticate.
    pub fn authorize(
        &mut self,
        binding: Binding,
        state: State,
        policy: Policy,
        message: Message<'_>,
        now: i64,
    ) -> Result<(), Error> {
        self.observe(binding, state)?;
        if !(1..=MAX_PHA_REQUESTS).contains(&policy.max_pha_requests) {
            return Err(Error::InvalidPolicy);
        }
        if now < 0 || now == i64::MAX || now < self.last_now {
            return Err(Error::InvalidClock);
        }
        if matches!(state, State::BeforeFinished) {
            return self.stop(Error::UnexpectedMessage);
        }
        let (Message::CertificateRequest(context) | Message::Certificate(context)) = message;
        if context.is_empty() || context.len() > usize::from(u8::MAX) {
            return self.stop(Error::InvalidContext);
        }
        let digest = self.checks.sha256(context);
        if self.checks.same_digest(&digest, &[0; 32]) {
            return self.stop(Error::InvalidContext);
        }

        // Scan the entire bounded history, including consumed contexts.
        let mut matched = None;
        for request in &mut self.requests {
            if self.checks.same_digest(&request.digest, &digest) {
                matched = Some(request);
            }
        }
        match (message, matched) {
            (Message::CertificateRequest(_), Some(_)) => return self.stop(Error::Replayed),
            (Message::CertificateRequest(_), None) => {
                if self.requests.len() >= policy.max_pha_requests {
                    return Err(Error::RequestLimit);
                }
                if self.requests.try_reserve(1).is_err() {
                    return self.stop(Error::Unavailable);
                }
                self.requests.push(Request {
                    digest,
                    answered: false,
                });
            }
            (Message::Certificate(_), None) => return self.stop(Error::UnsolicitedCertificate),
            (Message::Certificate(_), Some(request)) => {
                if request.answered {
                    return self.stop(Error::Replayed);
                }
                request.answered = true;
            }
        }
        self.last_now = now;
        Ok(())
    }

    fn stop(&mut self, reason: Error) -> Result<(), Error> {
        Err(*self.terminal.get_or_insert(reason))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Message::{Certificate, CertificateRequest};

    const LIVE: State = State::Established {
        version: TLS13,
        post_handshake_auth: true,
    };
    const POLICY: Policy = Policy {
        max_pha_requests: 2,
    };
    const INVALID: Policy = Policy {
        max_pha_requests: 0,
    };

    // Production uses the host's RustCrypto adapter. Use the TLS provider
    // for fixtures and allow injection of a failed (zero) digest.
    #[derive(Default)]
    struct TestChecks {
        zero: bool,
        comparisons: std::cell::Cell<usize>,
    }

    impl Checks for TestChecks {
        fn sha256(&self, input: &[u8]) -> [u8; 32] {
            assert!((1..=255).contains(&input.len()));
            if self.zero {
                return [0; 32];
            }
            rustls::crypto::aws_lc_rs::cipher_suite::TLS13_AES_128_GCM_SHA256
                .tls13()
                .unwrap()
                .common
                .hash_provider
                .hash(input)
                .as_ref()
                .try_into()
                .unwrap()
        }

        fn same_digest(&self, left: &[u8; 32], right: &[u8; 32]) -> bool {
            self.comparisons.set(self.comparisons.get() + 1);
            left == right
        }
    }

    fn binding() -> Binding {
        Binding::new(7, 42, Generation(3)).unwrap()
    }

    fn guard() -> Guard<TestChecks> {
        Guard::new(binding(), TestChecks::default())
    }

    fn check(g: &mut Guard<TestChecks>, message: Message<'_>, now: i64) -> Result<(), Error> {
        g.authorize(binding(), LIVE, POLICY, message, now)
    }

    #[test]
    fn only_valid_redacted_bindings_can_create_guards() {
        for (tenant, conn, generation) in [(0, 42, 3), (-1, 42, 3), (7, 0, 3), (7, 42, 0)] {
            assert!(Binding::new(tenant, conn, Generation(generation)).is_err());
        }
        assert_eq!(format!("{:?}", binding()), "Binding([redacted])");
        let denial = check(&mut guard(), Certificate(b"a"), 0);
        assert_eq!(format!("{denial:?}"), "Err(UnsolicitedCertificate)");
    }

    #[test]
    fn foreign_binding_cannot_consume_a_request_or_set_or_read_a_latch() {
        for other in [
            Binding::new(8, 42, Generation(3)).unwrap(),
            Binding::new(7, 43, Generation(3)).unwrap(),
            Binding::new(7, 42, Generation(4)).unwrap(),
        ] {
            let mut g = guard();
            check(&mut g, CertificateRequest(b"a"), 1).unwrap();
            assert_eq!(
                g.observe(other, State::Aborted),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.authorize(other, State::Revoked, INVALID, Certificate(b"a"), -1),
                Err(Error::BindingMismatch)
            );
            assert_eq!(
                g.authorize(other, LIVE, POLICY, Certificate(b"a"), 50),
                Err(Error::BindingMismatch)
            );
            check(&mut g, Certificate(b"a"), 1).unwrap();
            assert_eq!(g.observe(binding(), State::Aborted), Err(Error::Aborted));
            assert_eq!(g.observe(other, LIVE), Err(Error::BindingMismatch));
            assert_eq!(g.observe(binding(), LIVE), Err(Error::Aborted));
        }
    }

    #[test]
    fn terminal_evidence_precedes_invalid_clock_policy_and_nonterminal_state() {
        for (state, reason) in [
            (State::Aborted, Error::Aborted),
            (State::Downgraded, Error::Downgraded),
            (State::Revoked, Error::Revoked),
            (State::Replayed, Error::Replayed),
            (
                State::Established {
                    version: 0x0303,
                    post_handshake_auth: true,
                },
                Error::Downgraded,
            ),
            (
                State::Established {
                    version: TLS13,
                    post_handshake_auth: false,
                },
                Error::NotNegotiated,
            ),
        ] {
            let mut direct = guard();
            assert_eq!(direct.observe(binding(), state), Err(reason));
            assert_eq!(check(&mut direct, CertificateRequest(b"a"), 0), Err(reason));
            for (policy, now) in [(POLICY, -1), (POLICY, 1), (INVALID, 5), (INVALID, i64::MAX)] {
                let mut g = guard();
                check(&mut g, CertificateRequest(b"a"), 2).unwrap();
                assert_eq!(
                    g.authorize(binding(), state, policy, Certificate(b"a"), now),
                    Err(reason)
                );
                assert_eq!(g.observe(binding(), State::Aborted), Err(reason));
                assert_eq!(
                    g.authorize(
                        binding(),
                        State::BeforeFinished,
                        INVALID,
                        Certificate(b""),
                        -1
                    ),
                    Err(reason)
                );
                assert_eq!(check(&mut g, Certificate(b"a"), 3), Err(reason));
                assert_eq!(g.last_now, 2);
            }
        }
    }

    #[test]
    fn requires_finished_and_exact_tls13_with_extension() {
        for message in [CertificateRequest(b"a"), Certificate(b"a")] {
            let mut g = guard();
            assert_eq!(g.observe(binding(), State::BeforeFinished), Ok(()));
            assert_eq!(
                g.authorize(binding(), State::BeforeFinished, POLICY, message, 0),
                Err(Error::UnexpectedMessage)
            );
            for version in [0, 0x0303, 0x0305, u16::MAX] {
                let state = State::Established {
                    version,
                    post_handshake_auth: true,
                };
                assert_eq!(
                    guard().authorize(binding(), state, POLICY, message, 0),
                    Err(Error::Downgraded)
                );
            }
            let absent = State::Established {
                version: TLS13,
                post_handshake_auth: false,
            };
            assert_eq!(
                guard().authorize(binding(), absent, POLICY, message, 0),
                Err(Error::NotNegotiated)
            );
        }
    }

    #[test]
    fn rejects_empty_oversized_and_zero_digest_on_either_path() {
        for context in [&[][..], &[1; 256], &[1; 1]] {
            for message in [CertificateRequest(context), Certificate(context)] {
                let mut g = guard();
                if matches!(message, Certificate(_)) {
                    check(&mut g, CertificateRequest(b"a"), 0).unwrap();
                }
                g.checks.zero = context.len() == 1;
                assert_eq!(check(&mut g, message, 1), Err(Error::InvalidContext));
                assert_eq!(g.last_now, 0);
                assert_eq!(g.observe(binding(), LIVE), Err(Error::InvalidContext));
            }
        }
    }

    #[test]
    fn unmatched_certificate_is_terminal_even_with_an_outstanding_request() {
        for pending in [false, true] {
            let mut g = guard();
            if pending {
                check(&mut g, CertificateRequest(b"ab"), 0).unwrap();
            }
            assert_eq!(
                check(&mut g, Certificate(b"a"), 1),
                Err(Error::UnsolicitedCertificate)
            );
            assert_eq!(
                check(&mut g, Certificate(b"ab"), 2),
                Err(Error::UnsolicitedCertificate)
            );
        }
    }

    #[test]
    fn out_of_order_responses_consume_only_their_own_context_and_scan_all_entries() {
        let mut g = guard();
        let long = &[9; 255];
        check(&mut g, CertificateRequest(b"a"), 0).unwrap();
        check(&mut g, CertificateRequest(long), 0).unwrap();
        for context in [long.as_slice(), b"a"] {
            g.checks.comparisons.set(0);
            check(&mut g, Certificate(context), 1).unwrap();
            assert_eq!(g.checks.comparisons.get(), 3); // zero and both requests
        }
        assert_eq!(check(&mut g, Certificate(long), 2), Err(Error::Replayed));
        assert_eq!(g.observe(binding(), LIVE), Err(Error::Replayed));
        assert_eq!(g.last_now, 1);
    }

    #[test]
    fn cannot_reissue_pending_or_answered_context_or_replay_against_a_new_one() {
        for answered in [false, true] {
            let mut g = guard();
            check(&mut g, CertificateRequest(b"a"), 0).unwrap();
            if answered {
                check(&mut g, Certificate(b"a"), 1).unwrap();
            }
            assert_eq!(
                check(&mut g, CertificateRequest(b"a"), 2),
                Err(Error::Replayed)
            );
            assert_eq!(
                check(&mut g, CertificateRequest(b"b"), 2),
                Err(Error::Replayed)
            );
        }
        let mut g = guard();
        check(&mut g, CertificateRequest(b"a"), 0).unwrap();
        check(&mut g, Certificate(b"a"), 1).unwrap();
        check(&mut g, CertificateRequest(b"b"), 2).unwrap();
        assert_eq!(check(&mut g, Certificate(b"a"), 3), Err(Error::Replayed));
        assert_eq!(check(&mut g, Certificate(b"b"), 4), Err(Error::Replayed));
    }

    #[test]
    fn invalid_limits_and_clocks_do_not_poison_time_or_consume_a_request() {
        let mut g = guard();
        check(&mut g, CertificateRequest(b"a"), 2).unwrap();
        for message in [CertificateRequest(b"b"), Certificate(b"a")] {
            for max_pha_requests in [0, MAX_PHA_REQUESTS + 1, usize::MAX] {
                let policy = Policy { max_pha_requests };
                assert_eq!(
                    g.authorize(binding(), LIVE, policy, message, 500),
                    Err(Error::InvalidPolicy)
                );
            }
            for now in [i64::MIN, -1, 1, i64::MAX] {
                assert_eq!(check(&mut g, message, now), Err(Error::InvalidClock));
            }
        }
        assert_eq!((g.last_now, g.requests.len()), (2, 1));
        check(&mut g, Certificate(b"a"), 2).unwrap();
        check(&mut g, CertificateRequest(b"b"), i64::MAX - 1).unwrap();
    }

    #[test]
    fn lifetime_limit_survives_responses_and_policy_changes() {
        let mut g = guard();
        let one = Policy {
            max_pha_requests: 1,
        };
        let max = Policy {
            max_pha_requests: MAX_PHA_REQUESTS,
        };
        let issue = CertificateRequest(b"a");
        g.authorize(binding(), LIVE, one, issue, 0).unwrap();
        assert_eq!(
            g.authorize(binding(), LIVE, one, CertificateRequest(b"b"), 10),
            Err(Error::RequestLimit)
        );
        check(&mut g, Certificate(b"a"), 0).unwrap();
        for i in 1..MAX_PHA_REQUESTS {
            let context = i.to_be_bytes();
            g.authorize(binding(), LIVE, max, CertificateRequest(&context), 1)
                .unwrap();
            g.authorize(binding(), LIVE, max, Certificate(&context), 1)
                .unwrap();
        }
        for policy in [max, one, POLICY] {
            assert_eq!(
                g.authorize(binding(), LIVE, policy, CertificateRequest(b"b"), 100),
                Err(Error::RequestLimit)
            );
        }
        assert_eq!((g.last_now, g.requests.len()), (1, MAX_PHA_REQUESTS));
        assert_eq!(check(&mut g, issue, 1), Err(Error::Replayed));
    }
}

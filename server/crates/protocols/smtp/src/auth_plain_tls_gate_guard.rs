//! Pre-verification gate for one SMTP submission connection. Keep it across
//! EHLO, STARTTLS, RSET and reauthentication. Serialize commands, challenges
//! and terminal observations. The listener owns framing and EHLO sequencing.
//! Only verify the exact exchange admitted here, then apply submission's
//! account, threat, authorization and cross-connection limits as usual.
#![forbid(unsafe_code)]

pub use crate::auth_mechanism_policy_guard::{
    Mechanism, MAX_ATTEMPTS_PER_SESSION, MAX_INITIAL_RESPONSE_BYTES,
};
use crate::receive_connector::MAX_TARPIT_INTERVAL;
pub use crate::tls_cipher_floor::MinimumVersion;
use base64::{engine::general_purpose::STANDARD, Engine};
use setjoin_contracts::ids::Generation;

const TLS12: u16 = 0x0303;
const TLS13: u16 = 0x0304;

/// Trusted listener identifiers. Never derive these from AUTH arguments.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub conn_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum State {
    Active,
    Aborted,
    Banned,
}

/// Prefer TLS 1.3 during negotiation. Only supply Verified after the TLS
/// stack completes verification, using the negotiated IANA protocol version.
#[derive(Clone, Copy)]
pub enum Transport {
    Cleartext,
    Unverified,
    Verified(u16),
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub minimum_version: MinimumVersion,
    pub max_attempts: u8,
    /// Encoded octets per response, including padding, excluding CRLF.
    pub max_response_bytes: usize,
    pub base_tarpit_ms: i64,
    pub max_tarpit_ms: i64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            minimum_version: MinimumVersion::Tls12,
            max_attempts: MAX_ATTEMPTS_PER_SESSION,
            max_response_bytes: MAX_INITIAL_RESPONSE_BYTES,
            base_tarpit_ms: 1_000,
            max_tarpit_ms: 30_000,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<(), Rejection> {
        if !(1..=MAX_ATTEMPTS_PER_SESSION).contains(&self.max_attempts)
            || !(4..=MAX_INITIAL_RESPONSE_BYTES).contains(&self.max_response_bytes)
            || !(1..=self.max_tarpit_ms).contains(&self.base_tarpit_ms)
            || u128::try_from(self.max_tarpit_ms).map_err(|_| Rejection::InvalidPolicy)?
                > MAX_TARPIT_INTERVAL.as_millis()
        {
            return Err(Rejection::InvalidPolicy);
        }
        Ok(())
    }

    fn deadline(self, now_ms: i64, attempts: u8) -> Result<i64, Rejection> {
        let factor = 1_i64
            .checked_shl(u32::from(attempts))
            .ok_or(Rejection::InvalidPolicy)?;
        let delay = self
            .base_tarpit_ms
            .checked_mul(factor)
            .ok_or(Rejection::InvalidPolicy)?
            .min(self.max_tarpit_ms);
        now_ms.checked_add(delay).ok_or(Rejection::InvalidTime)
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub transport: Transport,
    pub policy: Policy,
}

/// Pass untrimmed arguments after "AUTH " or one answer to a 334, without CRLF.
pub enum Input<'a> {
    Auth(&'a str),
    Response(&'a str),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Challenge {
    Plain,
    LoginUsername,
    LoginPassword,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Step {
    Challenge(Challenge),
    Verify(Mechanism),
}

/// Internal reasons only. Never include SASL input or decoder diagnostics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Rejection {
    InvalidBinding,
    Aborted,
    Banned,
    InvalidPolicy,
    InvalidTime,
    ClockRegression,
    AttemptsExhausted,
    Tarpitted { retry_at_ms: i64 },
    TlsRequired,
    UnsupportedMechanism,
    InvalidSequence,
    ResponseTooLong,
    InvalidResponse,
}

pub struct AuthPlainTlsGateGuard {
    binding: Binding,
    terminal: Option<Rejection>,
    last_now: i64,
    retry_at_ms: i64,
    attempts: u8,
    attempt_limit: u8,
    require_tls13: bool,
    pending: Option<Challenge>,
}

impl AuthPlainTlsGateGuard {
    pub fn new(binding: Binding) -> Result<Self, Rejection> {
        if binding.tenant_id <= 0 || binding.conn_id == 0 || binding.generation == Generation(0) {
            return Err(Rejection::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            last_now: 0,
            retry_at_ms: 0,
            attempts: 0,
            attempt_limit: MAX_ATTEMPTS_PER_SESSION,
            require_tls13: false,
            pending: None,
        })
    }

    /// Also call between commands, even when policy or time is unavailable.
    /// The first matching terminal observation closes this generation.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Rejection> {
        if self.binding != binding {
            return Err(Rejection::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Aborted => Rejection::Aborted,
            State::Banned => Rejection::Banned,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use monotonic milliseconds. Charge each new AUTH before parsing, even
    /// on TLS or syntax refusal. Early retries never extend the deadline.
    /// Discard staged fields on error and close on invalid time or policy.
    /// A challenge is part of the same attempt.
    pub fn admit(&mut self, live: Live, now_ms: i64, input: Input<'_>) -> Result<Step, Rejection> {
        self.observe(live.binding, live.state)?;
        if now_ms < 0 {
            return Err(Rejection::InvalidTime);
        }
        if now_ms < self.last_now {
            return Err(Rejection::ClockRegression);
        }
        let policy = live.policy;
        policy.validate()?;

        // Compute the entire charge before updating either floor. A policy
        // refresh may tighten the cap but never refill this connection.
        let new_attempt = matches!(input, Input::Auth(_));
        let limit = self.attempt_limit.min(policy.max_attempts);
        let attempts = self
            .attempts
            .checked_add(u8::from(new_attempt))
            .ok_or(Rejection::AttemptsExhausted)?;
        let early = new_attempt && now_ms < self.retry_at_ms;
        if !early && now_ms.checked_add(policy.base_tarpit_ms).is_none() {
            return Err(Rejection::InvalidTime);
        }
        if attempts <= limit && !new_attempt && self.pending.is_none() {
            return Err(Rejection::InvalidSequence);
        }
        if new_attempt && attempts <= limit && !early {
            self.retry_at_ms = policy.deadline(now_ms, self.attempts)?;
            self.attempts = attempts;
        }
        self.last_now = now_ms;
        self.attempt_limit = limit;
        self.require_tls13 |= policy.minimum_version == MinimumVersion::Tls13
            || matches!(live.transport, Transport::Verified(TLS13));
        let pending = self.pending.take();
        if attempts > limit {
            return Err(Rejection::AttemptsExhausted);
        }
        if early {
            return Err(Rejection::Tarpitted {
                retry_at_ms: self.retry_at_ms,
            });
        }
        match live.transport {
            Transport::Verified(TLS13) => {}
            Transport::Verified(TLS12) if !self.require_tls13 => {}
            _ => return Err(Rejection::TlsRequired),
        }

        let bytes = policy.max_response_bytes;
        let step = match (pending, input) {
            (None, Input::Auth(args)) => start(args, bytes)?,
            (Some(challenge), Input::Response(encoded)) => answer(challenge, encoded, bytes)?,
            _ => return Err(Rejection::InvalidSequence),
        };
        if let Step::Challenge(next) = step {
            self.pending = Some(next);
        }
        Ok(step)
    }
}

fn start(args: &str, limit: usize) -> Result<Step, Rejection> {
    if args.len() > b"PLAIN ".len() + MAX_INITIAL_RESPONSE_BYTES {
        return Err(Rejection::ResponseTooLong);
    }
    match args.split_once(' ') {
        None if args.eq_ignore_ascii_case("PLAIN") => Ok(Step::Challenge(Challenge::Plain)),
        None if args.eq_ignore_ascii_case("LOGIN") => Ok(Step::Challenge(Challenge::LoginUsername)),
        Some((name, encoded)) if name.eq_ignore_ascii_case("PLAIN") => {
            answer(Challenge::Plain, encoded, limit)
        }
        // Submission only supports LOGIN via the two 334 challenges.
        Some((name, _)) if name.eq_ignore_ascii_case("LOGIN") => Err(Rejection::InvalidResponse),
        _ => Err(Rejection::UnsupportedMechanism),
    }
}

fn answer(challenge: Challenge, encoded: &str, limit: usize) -> Result<Step, Rejection> {
    if encoded.len() > limit {
        return Err(Rejection::ResponseTooLong);
    }
    let mut buffer = [0_u8; MAX_INITIAL_RESPONSE_BYTES / 4 * 3];
    let len = STANDARD
        .decode_slice(encoded, &mut buffer)
        .map_err(|_| Rejection::InvalidResponse)?;
    let text = buffer
        .get(..len)
        .and_then(|bytes| std::str::from_utf8(bytes).ok())
        .ok_or(Rejection::InvalidResponse)?;

    match challenge {
        Challenge::Plain => {
            // RFC 4616 permits only authzid to be empty. Submission does not
            // support acting as a different identity.
            let mut fields = text.split('\0');
            let (Some(authzid), Some(authcid), Some(secret), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(Rejection::InvalidResponse);
            };
            if (!authzid.is_empty() && authzid != authcid)
                || !valid_field(authcid)
                || !valid_field(secret)
            {
                return Err(Rejection::InvalidResponse);
            }
            Ok(Step::Verify(Mechanism::Plain))
        }
        Challenge::LoginUsername if valid_field(text) => {
            Ok(Step::Challenge(Challenge::LoginPassword))
        }
        Challenge::LoginPassword if valid_field(text) => Ok(Step::Verify(Mechanism::Login)),
        _ => Err(Rejection::InvalidResponse),
    }
}

fn valid_field(text: &str) -> bool {
    !text.is_empty() && !text.chars().any(|c| {
        c.is_control()
            || (c != ' ' && c.is_whitespace())
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}' | '\u{06dd}'
                | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}' | '\u{115f}' | '\u{1160}'
                | '\u{17b4}'..='\u{17b5}' | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Input::{Auth, Response};
    use Rejection::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        conn_id: 2,
        generation: Generation(3),
    };

    fn live() -> Live {
        Live {
            binding: BINDING,
            state: State::Active,
            transport: Transport::Verified(TLS13),
            policy: Policy::default(),
        }
    }

    fn guard() -> AuthPlainTlsGateGuard {
        AuthPlainTlsGateGuard::new(BINDING).expect("valid connection")
    }

    fn plain(bytes: &[u8]) -> String {
        format!("pLaIn {}", STANDARD.encode(bytes))
    }

    #[test]
    fn binding_precedes_observation_and_existing_latches() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                tenant_id: -1,
                ..BINDING
            },
            Binding {
                conn_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert_eq!(
                AuthPlainTlsGateGuard::new(binding).err(),
                Some(InvalidBinding)
            );
        }
        for binding in [
            Binding {
                tenant_id: 4,
                ..BINDING
            },
            Binding {
                conn_id: 4,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            let mut gate = guard();
            let foreign = Live {
                binding,
                state: State::Banned,
                ..live()
            };
            assert_eq!(gate.admit(foreign, -1, Auth("")), Err(InvalidBinding));
            assert_eq!(gate.observe(BINDING, State::Active), Ok(()));
            assert_eq!(gate.observe(BINDING, State::Aborted), Err(Aborted));
            assert_eq!(gate.observe(binding, State::Banned), Err(InvalidBinding));
            assert_eq!(gate.observe(BINDING, State::Active), Err(Aborted));
        }
    }

    #[test]
    fn terminal_observations_outlive_bad_clocks_policies_and_challenges() {
        for (state, reason) in [(State::Banned, Banned), (State::Aborted, Aborted)] {
            let mut gate = guard();
            assert_eq!(gate.observe(BINDING, state), Err(reason));
            assert_eq!(gate.admit(live(), -1, Auth("PLAIN")), Err(reason));

            for now in [-1, 0, i64::MAX] {
                let mut gate = guard();
                assert!(gate.admit(live(), 1, Auth("LOGIN")).is_ok());
                let mut bad = Live {
                    state,
                    transport: Transport::Cleartext,
                    ..live()
                };
                bad.policy.max_attempts = 0;
                assert_eq!(gate.admit(bad, now, Response("")), Err(reason));
                assert_eq!(gate.admit(live(), 1, Response("YQ==")), Err(reason));
                assert_eq!(gate.admit(live(), 2_000, Auth("PLAIN")), Err(reason));
                assert!(guard().admit(live(), 0, Auth("LOGIN")).is_ok());
            }
        }
    }

    #[test]
    fn both_mechanisms_require_current_verified_modern_tls() {
        for transport in [
            Transport::Cleartext,
            Transport::Unverified,
            Transport::Verified(0),
            Transport::Verified(0x0301),
            Transport::Verified(0x0302),
            Transport::Verified(0x0305),
            Transport::Verified(u16::MAX),
        ] {
            let snapshot = Live {
                transport,
                ..live()
            };
            for args in ["PLAIN", "LOGIN", "PLAIN !", &plain(b"\0a\0b")] {
                assert_eq!(guard().admit(snapshot, 0, Auth(args)), Err(TlsRequired));
            }
            let mut gate = guard();
            assert!(gate.admit(live(), 0, Auth("LOGIN")).is_ok());
            assert_eq!(gate.admit(snapshot, 0, Response("YQ==")), Err(TlsRequired));
            assert_eq!(
                gate.admit(live(), 0, Response("YQ==")),
                Err(InvalidSequence)
            );
        }

        let mut older = Live {
            transport: Transport::Verified(TLS12),
            ..live()
        };
        let mut gate = guard();
        assert!(gate.admit(live(), 0, Auth(&plain(b"\0a\0b"))).is_ok());
        assert_eq!(gate.admit(older, 1_000, Auth("LOGIN")), Err(TlsRequired));
        older.policy.minimum_version = MinimumVersion::Tls13;
        assert_eq!(guard().admit(older, 0, Auth("PLAIN")), Err(TlsRequired));
        older.transport = Transport::Verified(TLS13);
        assert!(guard().admit(older, 0, Auth("LOGIN")).is_ok());
    }

    #[test]
    fn continuations_are_single_use_and_part_of_the_last_attempt() -> Result<(), Rejection> {
        for version in [TLS12, TLS13] {
            let mut snapshot = Live {
                transport: Transport::Verified(version),
                ..live()
            };
            snapshot.policy.max_attempts = 1;
            let mut gate = guard();
            assert_eq!(
                gate.admit(snapshot, 0, Auth("lOgIn"))?,
                Step::Challenge(Challenge::LoginUsername)
            );
            assert_eq!(
                gate.admit(snapshot, 0, Response("YQ=="))?,
                Step::Challenge(Challenge::LoginPassword)
            );
            assert_eq!(
                gate.admit(snapshot, 1, Response("Yg=="))?,
                Step::Verify(Mechanism::Login)
            );
            assert_eq!(
                gate.admit(snapshot, 1, Response("Yg==")),
                Err(InvalidSequence)
            );
            assert_eq!(
                gate.admit(live(), 30_000, Auth("PLAIN")),
                Err(AttemptsExhausted)
            );

            let mut gate = guard();
            assert_eq!(
                gate.admit(snapshot, 0, Auth("PLAIN"))?,
                Step::Challenge(Challenge::Plain)
            );
            let encoded = STANDARD.encode("\0a\0x y");
            assert_eq!(
                gate.admit(snapshot, 0, Response(&encoded))?,
                Step::Verify(Mechanism::Plain)
            );
            assert_eq!(
                guard().admit(snapshot, 0, Auth(&plain(b"a\0a\0b")))?,
                Step::Verify(Mechanism::Plain)
            );
        }
        Ok(())
    }

    #[test]
    fn tightening_the_cap_mid_login_stops_the_exchange_without_refilling() {
        let mut gate = guard();
        assert_eq!(gate.admit(live(), 0, Auth("PLAIN =")), Err(InvalidResponse));
        assert_eq!(
            gate.admit(live(), 1_000, Auth("LOGIN")),
            Ok(Step::Challenge(Challenge::LoginUsername))
        );
        assert_eq!(
            gate.admit(live(), 1_001, Response("YQ==")),
            Ok(Step::Challenge(Challenge::LoginPassword))
        );
        let mut tighter = live();
        tighter.policy.max_attempts = 1;
        assert_eq!(
            gate.admit(tighter, 1_002, Response("Yg==")),
            Err(AttemptsExhausted)
        );
        assert_eq!(
            gate.admit(live(), 1_003, Response("Yg==")),
            Err(AttemptsExhausted)
        );
        assert_eq!(
            gate.admit(live(), 5_000, Auth("PLAIN")),
            Err(AttemptsExhausted)
        );
    }

    #[test]
    fn refusals_and_mechanism_changes_share_one_capped_exponential_schedule() {
        let mut gate = guard();
        let mut snapshot = live();
        snapshot.policy.max_tarpit_ms = 2_500;
        let clear = Live {
            transport: Transport::Cleartext,
            ..snapshot
        };
        assert_eq!(gate.admit(clear, 0, Auth("LOGIN")), Err(TlsRequired));
        for now in [0, 1, 999] {
            assert_eq!(
                gate.admit(snapshot, now, Auth("PLAIN")),
                Err(Tarpitted { retry_at_ms: 1_000 })
            );
        }
        assert_eq!(
            gate.admit(snapshot, 998, Auth("LOGIN")),
            Err(ClockRegression)
        );
        assert_eq!(
            gate.admit(snapshot, 1_000, Auth("PLAIN =")),
            Err(InvalidResponse)
        );
        assert_eq!(
            gate.admit(snapshot, 2_999, Auth("LOGIN")),
            Err(Tarpitted { retry_at_ms: 3_000 })
        );
        assert_eq!(
            gate.admit(snapshot, 3_000, Auth("OTHER")),
            Err(UnsupportedMechanism)
        );
        assert_eq!(
            gate.admit(snapshot, 3_001, Auth("LOGIN")),
            Err(Tarpitted { retry_at_ms: 5_500 })
        );
        let cmd = plain(b"\0a\0b");
        assert_eq!(
            gate.admit(snapshot, 5_500, Auth(&cmd)),
            Ok(Step::Verify(Mechanism::Plain))
        );
        assert_eq!(
            gate.admit(snapshot, 7_999, Auth(&cmd)),
            Err(Tarpitted { retry_at_ms: 8_000 })
        );
        assert!(gate.admit(snapshot, 8_000, Auth("LOGIN")).is_ok());
        assert_eq!(
            gate.admit(snapshot, 8_000, Response("*")),
            Err(InvalidResponse)
        );
        assert_eq!(
            gate.admit(snapshot, 8_000, Response("YQ==")),
            Err(InvalidSequence)
        );
        assert_eq!(
            gate.admit(snapshot, 20_000, Auth("PLAIN")),
            Err(AttemptsExhausted)
        );
    }

    #[test]
    fn invalid_policy_cannot_advance_time_tls_floor_or_budget() {
        let default = Policy::default();
        for policy in [
            Policy {
                max_attempts: 0,
                ..default
            },
            Policy {
                max_attempts: MAX_ATTEMPTS_PER_SESSION + 1,
                ..default
            },
            Policy {
                max_response_bytes: 3,
                ..default
            },
            Policy {
                max_response_bytes: MAX_INITIAL_RESPONSE_BYTES + 1,
                ..default
            },
            Policy {
                base_tarpit_ms: 0,
                ..default
            },
            Policy {
                base_tarpit_ms: -1,
                ..default
            },
            Policy {
                max_tarpit_ms: 999,
                ..default
            },
            Policy {
                max_tarpit_ms: 600_001,
                ..default
            },
            Policy {
                max_tarpit_ms: i64::MAX,
                ..default
            },
        ] {
            let mut gate = guard();
            let bad = Live { policy, ..live() };
            let valid = Live {
                transport: Transport::Verified(TLS12),
                ..live()
            };
            let cmd = plain(b"\0a\0b");
            assert_eq!(gate.admit(bad, i64::MAX, Auth(&cmd)), Err(InvalidPolicy));
            assert!(gate.admit(valid, 0, Auth(&cmd)).is_ok());
            assert_eq!(gate.admit(bad, 100_000, Auth("LOGIN")), Err(InvalidPolicy));
            assert_eq!(
                gate.admit(valid, 0, Auth("LOGIN")),
                Err(Tarpitted { retry_at_ms: 1_000 })
            );
            assert!(gate.admit(valid, 1_000, Auth("LOGIN")).is_ok());
        }
    }

    #[test]
    fn invalid_time_and_overflow_are_atomic() {
        let mut gate = guard();
        let cmd = plain(b"\0a\0b");
        assert_eq!(gate.admit(live(), -1, Auth(&cmd)), Err(InvalidTime));
        assert_eq!(gate.admit(live(), i64::MAX, Auth(&cmd)), Err(InvalidTime));
        assert!(gate.admit(live(), 1, Auth(&cmd)).is_ok());
        assert_eq!(gate.admit(live(), 0, Auth(&cmd)), Err(ClockRegression));
        assert_eq!(
            gate.admit(live(), i64::MAX - 1_999, Auth(&cmd)),
            Err(InvalidTime)
        );
        assert_eq!(
            gate.admit(live(), 1, Auth(&cmd)),
            Err(Tarpitted { retry_at_ms: 1_001 })
        );
        assert!(gate.admit(live(), i64::MAX - 2_000, Auth(&cmd)).is_ok());
        assert_eq!(
            gate.admit(live(), i64::MAX - 1, Auth(&cmd)),
            Err(Tarpitted {
                retry_at_ms: i64::MAX
            })
        );
    }

    #[test]
    fn only_canonical_base64_and_exact_sasl_fields_pass() {
        for args in [
            "",
            " LOGIN",
            "PLAIN\t",
            "PLAIN-PLUS",
            "login=plain",
            "PLAIN\u{c}",
        ] {
            assert_eq!(
                guard().admit(live(), 0, Auth(args)),
                Err(UnsupportedMechanism)
            );
        }
        for args in [
            "PLAIN ",
            "PLAIN =",
            "PLAIN *",
            "PLAIN  AGEAYg==",
            "PLAIN AGEAYg== ",
            "PLAIN AGEAYg",
            "PLAIN AGEAYh==",
            "PLAIN AGEAYg==\r\n",
            "LOGIN YQ==",
        ] {
            assert_eq!(guard().admit(live(), 0, Auth(args)), Err(InvalidResponse));
        }
        for bytes in [
            b"".as_slice(),
            b"\0a",
            b"\0\0b",
            b"\0a\0",
            b"a\0b\0c",
            b"\0a\0b\0",
            b"\0a\0\xff",
        ] {
            assert_eq!(
                guard().admit(live(), 0, Auth(&plain(bytes))),
                Err(InvalidResponse)
            );
        }
        for encoded in ["", "=", "YQ", "YR==", "AA==", "/w==", "YQ== "] {
            let mut gate = guard();
            assert!(gate.admit(live(), 0, Auth("LOGIN")).is_ok());
            assert_eq!(
                gate.admit(live(), 0, Response(encoded)),
                Err(InvalidResponse)
            );
        }
    }

    #[test]
    fn response_limits_apply_before_decoding() {
        let mut snapshot = live();
        snapshot.policy.max_response_bytes = 8;
        assert!(guard().admit(snapshot, 0, Auth(&plain(b"\0a\0b"))).is_ok());
        assert_eq!(
            guard().admit(snapshot, 0, Auth("PLAIN !!!!!!!!!")),
            Err(ResponseTooLong)
        );
        let mut gate = guard();
        assert!(gate.admit(snapshot, 0, Auth("LOGIN")).is_ok());
        assert_eq!(
            gate.admit(snapshot, 0, Response("A23456789")),
            Err(ResponseTooLong)
        );

        let mut largest = plain(format!("\0a\0{}", "b".repeat(3060)).as_bytes());
        assert_eq!(largest.len(), "PLAIN ".len() + MAX_INITIAL_RESPONSE_BYTES);
        assert!(guard().admit(live(), 0, Auth(&largest)).is_ok());
        largest.push('A');
        assert_eq!(
            guard().admit(live(), 0, Auth(&largest)),
            Err(ResponseTooLong)
        );
    }

    #[test]
    fn controls_whitespace_bidi_fillers_and_selectors_are_rejected_in_each_field() {
        let forbidden = ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{9f}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
            .chain([
                '\u{a0}',
                '\u{ad}',
                '\u{34f}',
                '\u{61c}',
                '\u{115f}',
                '\u{1160}',
                '\u{180e}',
                '\u{200b}',
                '\u{200f}',
                '\u{2028}',
                '\u{202e}',
                '\u{2066}',
                '\u{2069}',
                '\u{3000}',
                '\u{3164}',
                '\u{feff}',
                '\u{ffa0}',
                '\u{e0001}',
                '\u{e007f}',
            ]);
        for c in forbidden {
            for text in [format!("\0a{c}\0b"), format!("\0a\0b{c}")] {
                assert_eq!(
                    guard().admit(live(), 0, Auth(&plain(text.as_bytes()))),
                    Err(InvalidResponse)
                );
            }
            let encoded = STANDARD.encode(format!("a{c}"));
            for challenge in [Challenge::LoginUsername, Challenge::LoginPassword] {
                assert_eq!(
                    answer(challenge, &encoded, MAX_INITIAL_RESPONSE_BYTES),
                    Err(InvalidResponse)
                );
            }
        }
    }

    #[test]
    fn diagnostics_contain_only_fixed_reasons_and_steps() {
        let bad = plain(b"marker\0different\0private");
        let ok = plain(b"\0marker\0private");
        assert_eq!(
            format!("{:?}", guard().admit(live(), 0, Auth(&bad))),
            "Err(InvalidResponse)"
        );
        assert_eq!(
            format!("{:?}", guard().admit(live(), 0, Auth(&ok))),
            "Ok(Verify(Plain))"
        );
    }
}

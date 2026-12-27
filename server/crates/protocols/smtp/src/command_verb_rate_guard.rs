//! Share one TenantBudget per routed tenant across listeners. Keep one
//! rate guard per accepted SMTP connection, including across greetings,
//! RSET, STARTTLS and AUTH. Feed complete command lines with CRLF in receive
//! order. Never feed message bytes, BDAT payloads or SASL continuations.
//!
//! Only Ok from admit permits further processing. Keep the listener's syntax,
//! sequencing, extension, authorization and anti-enumeration checks. For a
//! tarpit, delay the refusal and the next read outside the guard. Close on
//! other errors. No command text, envelope data or peer address is retained.
#![forbid(unsafe_code)]

use crate::ehlo_verb_allowlist_guard::MAX_WIRE_LINE;
use crate::receive_connector::MAX_TARPIT_INTERVAL;
use setjoin_contracts::ids::Generation;
use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub const MAX_SESSION_ATTEMPTS: usize = 1_000_000;
pub const MAX_WINDOW_ATTEMPTS: usize = 2048;
pub const MAX_WINDOW_MS: i64 = 86_400_000;
pub const MAX_TENANT_BUCKETS: usize = 16_384;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Budget {
    pub per_session: usize,
    pub per_window: usize,
    pub burst: usize,
}

impl Budget {
    fn valid(self) -> bool {
        (1..=MAX_SESSION_ATTEMPTS).contains(&self.per_session)
            && (1..=MAX_WINDOW_ATTEMPTS).contains(&self.per_window)
            && self.per_window <= self.per_session
            && (1..=self.per_window).contains(&self.burst)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub window_ms: i64,
    pub burst_ms: i64,
    pub tarpit_delay: Duration,
    pub errors: Budget,
    pub unknown: Budget,
    pub rset: Budget,
    pub noop: Budget,
    pub mail: Budget,
    pub rcpt: Budget,
    /// Each remaining recognized verb gets its own independent budget.
    pub other: Budget,
}

impl Policy {
    fn validate(&self) -> Result<(), Error> {
        if !(1..=MAX_WINDOW_MS).contains(&self.window_ms)
            || !(1..=self.window_ms).contains(&self.burst_ms)
            || self.tarpit_delay.is_zero()
            || self.tarpit_delay > MAX_TARPIT_INTERVAL
            || ![
                self.errors,
                self.unknown,
                self.rset,
                self.noop,
                self.mail,
                self.rcpt,
                self.other,
            ]
            .into_iter()
            .all(Budget::valid)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(())
    }

    fn budget(&self, verb: Verb) -> Budget {
        match verb {
            Verb::Unknown => self.unknown,
            Verb::Rset => self.rset,
            Verb::Noop => self.noop,
            Verb::Mail => self.mail,
            Verb::Rcpt => self.rcpt,
            _ => self.other,
        }
    }
}

/// Trusted listener routing and socket identity, independent of any SMTP
/// argument. This pre-authentication guard confers no user authority.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub session_id: u64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Snapshot {
    pub binding: Binding,
    pub disconnected: bool,
    pub banned: bool,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verb {
    Ehlo,
    Helo,
    StartTls,
    Auth,
    Mail,
    Rcpt,
    Data,
    Bdat,
    Rset,
    Noop,
    Vrfy,
    Expn,
    Help,
    Etrn,
    Quit,
    /// One bucket for every unrecognized or malformed token. Never admitted.
    Unknown,
}

const BUCKETS: usize = Verb::Unknown as usize + 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Refusal {
    Syntax,
    Unrecognized,
    Burst,
    Window,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disconnect {
    Banned,
    Disconnected,
    ErrorLimit,
    UnknownLimit,
    VerbLimit,
    UnsafeFraming,
    Capacity,
}

/// Internal diagnostics only. Use generic SMTP replies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidBinding,
    TenantLimit,
    InvalidPolicy,
    InvalidTime,
    ClockRegression,
    Tarpit { reason: Refusal, delay: Duration },
    Disconnect(Disconnect),
}

#[derive(Default)]
struct Usage {
    total: usize,
    // Keep the newest N attempts even across live changes of window width.
    // No valid threshold can need an older timestamp. Allocate on demand.
    recent: VecDeque<i64>,
}

impl Usage {
    fn full(&self, limit: usize, cutoff: i64) -> bool {
        self.recent
            .len()
            .checked_sub(limit)
            .and_then(|i| self.recent.get(i))
            .is_some_and(|&at| at > cutoff)
    }

    fn rate(&self, budget: Budget, clock: Clock) -> Option<Refusal> {
        if self.full(budget.burst, clock.burst_start) {
            Some(Refusal::Burst)
        } else if self.full(budget.per_window, clock.window_start) {
            Some(Refusal::Window)
        } else {
            None
        }
    }

    // Reserve and check both affected counters before committing either.
    fn prepare(&mut self) -> Result<usize, Disconnect> {
        let next = self.total.checked_add(1).ok_or(Disconnect::Capacity)?;
        if self.recent.len() < MAX_WINDOW_ATTEMPTS {
            self.recent
                .try_reserve(1)
                .map_err(|_| Disconnect::Capacity)?;
        }
        Ok(next)
    }

    fn charge_error(&mut self, budget: Budget, clock: Clock) -> Result<bool, Disconnect> {
        let next = self.prepare()?;
        let close = next >= budget.per_session || self.rate(budget, clock).is_some();
        self.commit(next, clock.now);
        Ok(close)
    }

    fn commit(&mut self, next: usize, now: i64) {
        if self.recent.len() == MAX_WINDOW_ATTEMPTS {
            self.recent.pop_front();
        }
        self.recent.push_back(now);
        self.total = next;
    }
}

#[derive(Clone, Copy)]
struct Clock {
    now: i64,
    window_start: i64,
    burst_start: i64,
}

/// A session reserves the complete bounded set of verb and error buckets
/// until drop, even when temporarily idle or waiting to close. Only the
/// slot count is shared. No peer or session registry is required.
pub struct TenantBudget {
    tenant_id: i64,
    available: AtomicUsize,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, sessions: usize) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidBinding);
        }
        if !(1..=MAX_TENANT_BUCKETS / (BUCKETS + 1)).contains(&sessions) {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            available: AtomicUsize::new(sessions),
        })
    }
}

pub struct CommandVerbRateGuard<'a> {
    tenant: &'a TenantBudget,
    binding: Binding,
    terminal: Option<Disconnect>,
    last_now: i64,
    verbs: [Usage; BUCKETS],
    errors: Usage,
}

impl Drop for CommandVerbRateGuard<'_> {
    fn drop(&mut self) {
        // Each guard owns exactly one slot. A failed update returns no credit.
        let _ = self
            .tenant
            .available
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1));
    }
}

impl<'a> CommandVerbRateGuard<'a> {
    pub fn new(tenant: &'a TenantBudget, binding: Binding) -> Result<Self, Error> {
        if binding.tenant_id != tenant.tenant_id
            || binding.session_id == 0
            || binding.generation == Generation(0)
        {
            return Err(Error::InvalidBinding);
        }
        tenant
            .available
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_sub(1))
            .map_err(|_| Error::TenantLimit)?;
        Ok(Self {
            tenant,
            binding,
            terminal: None,
            last_now: 0,
            verbs: std::array::from_fn(|_| Usage::default()),
            errors: Usage::default(),
        })
    }

    fn disconnect(&mut self, reason: Disconnect) -> Error {
        Error::Disconnect(*self.terminal.get_or_insert(reason))
    }

    /// Also call between commands when terminal evidence arrives. A foreign
    /// snapshot can neither discover nor set the connection's first fence.
    pub fn observe(&mut self, live: &Snapshot) -> Result<(), Error> {
        if live.binding != self.binding {
            return Err(Error::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(Error::Disconnect(reason));
        }
        if live.banned {
            return Err(self.disconnect(Disconnect::Banned));
        }
        if live.disconnected {
            return Err(self.disconnect(Disconnect::Disconnected));
        }
        Ok(())
    }

    fn check(&mut self, live: &Snapshot, now: i64) -> Result<Clock, Error> {
        self.observe(live)?;
        live.policy.validate()?;
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        if now < self.last_now {
            return Err(Error::ClockRegression);
        }
        // Both windows are open on the left. Negative cutoffs include time zero.
        let clock = Clock {
            now,
            window_start: now
                .checked_sub(live.policy.window_ms)
                .ok_or(Error::InvalidTime)?,
            burst_start: now
                .checked_sub(live.policy.burst_ms)
                .ok_or(Error::InvalidTime)?,
        };
        // A live policy may have lowered a disconnect threshold since the
        // last charge. Enforce it even if the next command is well formed.
        if self.errors.total >= live.policy.errors.per_session {
            return Err(self.disconnect(Disconnect::ErrorLimit));
        }
        if self
            .verbs
            .get(Verb::Unknown as usize)
            .is_none_or(|usage| usage.total >= live.policy.unknown.per_session)
        {
            return Err(self.disconnect(Disconnect::UnknownLimit));
        }
        Ok(clock)
    }

    /// Sample nondecreasing monotonic milliseconds. Every attempt costs one
    /// verb charge, including malformed arguments and rate refusals. Known
    /// verbs admit up to their session cap. Unknowns always cost an error
    /// and disconnect on the Nth unknown or earlier on a rolling overrun.
    pub fn admit(&mut self, live: &Snapshot, wire: &[u8], now: i64) -> Result<Verb, Error> {
        let clock = self.check(live, now)?;
        let (verb, syntax) = classify(wire);
        let result = self.charge(verb, syntax, &live.policy, clock);
        let refusal = result.map_err(|reason| self.disconnect(reason))?;
        if let Some(reason) = refusal {
            return Err(Error::Tarpit {
                reason,
                delay: live.policy.tarpit_delay,
            });
        }
        if verb == Verb::Quit {
            self.disconnect(Disconnect::Disconnected);
        }
        Ok(verb)
    }

    /// Charge a downstream protocol error once, only for a command previously
    /// admitted. The Nth error or a rolling error overrun ends the session.
    pub fn record_error(&mut self, live: &Snapshot, now: i64) -> Result<(), Error> {
        let clock = self.check(live, now)?;
        let close = self
            .errors
            .charge_error(live.policy.errors, clock)
            .map_err(|reason| self.disconnect(reason))?;
        self.last_now = clock.now;
        if close {
            return Err(self.disconnect(Disconnect::ErrorLimit));
        }
        Ok(())
    }

    fn charge(
        &mut self,
        verb: Verb,
        syntax: Syntax,
        policy: &Policy,
        clock: Clock,
    ) -> Result<Option<Refusal>, Disconnect> {
        let budget = policy.budget(verb);
        let usage = self
            .verbs
            .get_mut(verb as usize)
            .ok_or(Disconnect::Capacity)?;
        let next = usage.prepare()?;
        let rate = usage.rate(budget, clock);
        let refusal = match syntax {
            Syntax::Valid => rate,
            Syntax::Unknown => Some(Refusal::Unrecognized),
            Syntax::Invalid | Syntax::UnsafeFraming => Some(Refusal::Syntax),
        };
        let close = if syntax == Syntax::UnsafeFraming || (verb == Verb::Bdat && refusal.is_some())
        {
            // The next octets may be payload, never another command.
            Some(Disconnect::UnsafeFraming)
        } else if verb == Verb::Unknown && (next >= budget.per_session || rate.is_some()) {
            Some(Disconnect::UnknownLimit)
        } else if next > budget.per_session {
            Some(Disconnect::VerbLimit)
        } else {
            None
        };
        let error_limit = (refusal.is_some() || close.is_some())
            && self.errors.charge_error(policy.errors, clock)?;
        usage.commit(next, clock.now);
        self.last_now = clock.now;
        if let Some(reason) = close {
            return Err(reason);
        }
        if error_limit {
            return Err(Disconnect::ErrorLimit);
        }
        Ok(refusal)
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Syntax {
    Valid,
    Unknown,
    Invalid,
    UnsafeFraming,
}

fn classify(wire: &[u8]) -> (Verb, Syntax) {
    if wire.len() > MAX_WIRE_LINE {
        return (Verb::Unknown, Syntax::UnsafeFraming);
    }
    let Some(line) = wire.strip_suffix(b"\r\n") else {
        return (Verb::Unknown, Syntax::UnsafeFraming);
    };
    if line.contains(&b'\r') || line.contains(&b'\n') {
        return (Verb::Unknown, Syntax::UnsafeFraming);
    }
    let mut parts = line.splitn(2, |&b| b == b' ');
    let token = parts.next().unwrap_or_default();
    let verb = [
        (b"EHLO".as_slice(), Verb::Ehlo),
        (b"HELO", Verb::Helo),
        (b"STARTTLS", Verb::StartTls),
        (b"AUTH", Verb::Auth),
        (b"MAIL", Verb::Mail),
        (b"RCPT", Verb::Rcpt),
        (b"DATA", Verb::Data),
        (b"BDAT", Verb::Bdat),
        (b"RSET", Verb::Rset),
        (b"NOOP", Verb::Noop),
        (b"VRFY", Verb::Vrfy),
        (b"EXPN", Verb::Expn),
        (b"HELP", Verb::Help),
        (b"ETRN", Verb::Etrn),
        (b"QUIT", Verb::Quit),
    ]
    .into_iter()
    .find_map(|(name, verb)| token.eq_ignore_ascii_case(name).then_some(verb))
    .unwrap_or(Verb::Unknown);

    let args = match parts.next() {
        None => "",
        Some(raw) => {
            let Ok(text) = std::str::from_utf8(raw) else {
                return (verb, Syntax::Invalid);
            };
            if text.is_empty()
                || text.starts_with(' ')
                || text.ends_with(' ')
                || text.chars().any(forbidden)
                || (!text.is_ascii() && !matches!(verb, Verb::Mail | Verb::Rcpt))
            {
                return (verb, Syntax::Invalid);
            }
            text
        }
    };
    // Check the command boundary, leaving paths, SIZE, DSN, AUTH and chunk
    // arguments to their protocol parsers. SIZE is not itself an SMTP verb.
    let valid = match verb {
        Verb::Unknown => {
            let syntax = if token.len() == 4 && token.iter().all(u8::is_ascii_alphabetic) {
                Syntax::Unknown
            } else {
                Syntax::Invalid
            };
            return (verb, syntax);
        }
        Verb::Quit | Verb::Data | Verb::Rset | Verb::StartTls => args.is_empty(),
        Verb::Noop | Verb::Help => true,
        Verb::Mail => path_argument(args, "FROM"),
        Verb::Rcpt => path_argument(args, "TO"),
        Verb::Ehlo | Verb::Helo => !args.is_empty() && !args.contains(' '),
        Verb::Auth | Verb::Bdat | Verb::Vrfy | Verb::Expn | Verb::Etrn => !args.is_empty(),
    };
    (
        verb,
        if valid {
            Syntax::Valid
        } else {
            Syntax::Invalid
        },
    )
}

fn path_argument(args: &str, keyword: &str) -> bool {
    args.split_once(':').is_some_and(|(name, path)| {
        name.eq_ignore_ascii_case(keyword) && path.starts_with('<') && path.contains('>')
    })
}

fn forbidden(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
                | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
                | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}'
                | '\u{3164}' | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}'
                | '\u{fff0}'..='\u{fffb}' | '\u{110bd}' | '\u{110cd}'
                | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
                | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        session_id: 2,
        generation: Generation(3),
    };
    const NORMAL: Budget = Budget {
        per_session: 64,
        per_window: 16,
        burst: 8,
    };
    const POLICY: Policy = Policy {
        window_ms: 100,
        burst_ms: 10,
        tarpit_delay: Duration::from_millis(5),
        errors: NORMAL,
        unknown: Budget {
            per_session: 3,
            per_window: 3,
            burst: 2,
        },
        mail: NORMAL,
        rcpt: NORMAL,
        noop: NORMAL,
        rset: NORMAL,
        other: NORMAL,
    };
    const LIVE: Snapshot = Snapshot {
        binding: BINDING,
        banned: false,
        disconnected: false,
        policy: POLICY,
    };
    const NOOP: &[u8] = b"NOOP\r\n";
    const MAIL: &[u8] = b"mAiL FrOm:<> SIZE=0\r\n";
    const RCPT: &[u8] = b"RCPT to:<user@example.test>\r\n";
    const RSET: &[u8] = b"rSet\r\n";

    static TENANT: std::sync::LazyLock<TenantBudget> =
        std::sync::LazyLock::new(|| TenantBudget::new(1, 64).unwrap());

    fn guard() -> CommandVerbRateGuard<'static> {
        CommandVerbRateGuard::new(&TENANT, BINDING).unwrap()
    }

    fn tarpit(reason: Refusal) -> Error {
        Error::Tarpit {
            reason,
            delay: POLICY.tarpit_delay,
        }
    }

    #[test]
    fn exact_verbs_and_extension_boundaries() {
        let mut guard = guard();
        for (wire, verb) in [
            (b"ehlo mx.example.test\r\n".as_slice(), Verb::Ehlo),
            (b"HELO mx.example.test\r\n", Verb::Helo),
            (b"sTaRtTlS\r\n", Verb::StartTls),
            (b"AUTH PLAIN\r\n", Verb::Auth),
            (MAIL, Verb::Mail),
            (RCPT, Verb::Rcpt),
            ("RCPT TO:<\u{540d}@example.test>\r\n".as_bytes(), Verb::Rcpt),
            (b"DATA\r\n", Verb::Data),
            (b"BDAT 0 LAST\r\n", Verb::Bdat),
            (RSET, Verb::Rset),
            (b"NOOP \"some text\"\r\n", Verb::Noop),
            (b"VRFY user\r\n", Verb::Vrfy),
            (b"eXpN list\r\n", Verb::Expn),
            (b"HELP MAIL\r\n", Verb::Help),
            (b"ETRN example.test\r\n", Verb::Etrn),
            (b"quit\r\n", Verb::Quit),
        ] {
            assert_eq!(guard.admit(&LIVE, wire, 0), Ok(verb));
        }
        assert_eq!(
            guard.admit(&LIVE, NOOP, 1),
            Err(Error::Disconnect(Disconnect::Disconnected))
        );
    }

    #[test]
    fn strict_token_separator_and_argument_shape() {
        for wire in [
            b"\r\n".as_slice(),
            b" NOOP\r\n",
            b"NOOP \r\n",
            b"NOOP  arg\r\n",
            b"NOOP arg \r\n",
            b"NOOP\targ\r\n",
            b"NOOPX\r\n",
            b"NO0P\r\n",
            b"RSET x\r\n",
            b"STARTTLS x\r\n",
            b"QUIT x\r\n",
            b"DATA x\r\n",
            b"MAIL\r\n",
            b"MAIL FROM: <>\r\n",
            b"RCPT TO:\r\n",
            b"RCPT FROM:<>\r\n",
            b"AUTH\r\n",
            b"EHLO a b\r\n",
            b"VRFY\r\n",
            b"EXPN\r\n",
            b"NOOP \xff\r\n",
        ] {
            assert_eq!(guard().admit(&LIVE, wire, 0), Err(tarpit(Refusal::Syntax)));
        }
        let max = format!("NOOP {}\r\n", "x".repeat(MAX_WIRE_LINE - 7));
        assert_eq!(guard().admit(&LIVE, max.as_bytes(), 0), Ok(Verb::Noop));
    }

    #[test]
    fn forbidden_characters_in_token_and_smtputf8_arguments() {
        let controls = ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}');
        let invisibles = [
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{180e}',
            '\u{200b}',
            '\u{200f}',
            '\u{2028}',
            '\u{2029}',
            '\u{202e}',
            '\u{2066}',
            '\u{2069}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0001}',
            '\u{e0100}',
            '\u{e0fff}',
        ];
        for c in controls.chain(invisibles) {
            for wire in [
                format!("NO{c}OP\r\n"),
                format!("MAIL FROM:<a{c}b@example.test> SMTPUTF8\r\n"),
            ] {
                assert!(guard().admit(&LIVE, wire.as_bytes(), 0).is_err());
            }
        }
    }

    #[test]
    fn unsafe_frames_and_rejected_chunks_cannot_resume_at_payload() {
        let long = format!("NOOP {}\r\n", "x".repeat(MAX_WIRE_LINE));
        for wire in [
            b"NOOP".as_slice(),
            b"NOOP\n",
            b"NOOP\r\nQUIT\r\n",
            long.as_bytes(),
            b"BDAT \xff\r\n",
        ] {
            let mut g = guard();
            let closed = Err(Error::Disconnect(Disconnect::UnsafeFraming));
            assert_eq!(g.admit(&LIVE, wire, 0), closed);
            assert_eq!(g.admit(&LIVE, NOOP, 1), closed);
        }
        let mut live = LIVE;
        live.policy.other.burst = 1;
        let mut g = guard();
        assert_eq!(g.admit(&live, b"BDAT 1\r\n", 0), Ok(Verb::Bdat));
        assert_eq!(
            g.admit(&live, b"BDAT 1\r\n", 0),
            Err(Error::Disconnect(Disconnect::UnsafeFraming))
        );
    }

    #[test]
    fn unknown_spellings_share_tarpit_and_permanent_cap_across_resets() {
        let mut g = guard();
        assert_eq!(
            g.admit(&LIVE, b"SIZE 1\r\n", 0),
            Err(tarpit(Refusal::Unrecognized))
        );
        assert_eq!(g.admit(&LIVE, RSET, 1), Ok(Verb::Rset));
        assert_eq!(
            g.admit(&LIVE, b"X-1\r\n", 101),
            Err(tarpit(Refusal::Syntax))
        );
        assert_eq!(g.admit(&LIVE, b"STARTTLS\r\n", 102), Ok(Verb::StartTls));
        let closed = Err(Error::Disconnect(Disconnect::UnknownLimit));
        assert_eq!(g.admit(&LIVE, b"zzzz\r\n", 300), closed);
        assert_eq!(g.admit(&LIVE, NOOP, -1), closed);
        assert_eq!(g.errors.total, 3);
        assert_eq!(g.verbs[Verb::Unknown as usize].total, 3);
    }

    #[test]
    fn session_limits_are_independent_and_never_refunded() {
        let mut live = LIVE;
        let one = Budget {
            per_session: 1,
            per_window: 1,
            burst: 1,
        };
        live.policy.mail = one;
        live.policy.rcpt = one;
        live.policy.noop = one;
        live.policy.rset = one;
        for repeated in [MAIL, RCPT, NOOP, RSET] {
            let mut g = guard();
            for wire in [MAIL, RCPT, NOOP, RSET] {
                assert!(g.admit(&live, wire, 0).is_ok());
            }
            let closed = Err(Error::Disconnect(Disconnect::VerbLimit));
            assert_eq!(g.admit(&live, repeated, 1000), closed);
            assert_eq!(g.admit(&LIVE, NOOP, 2000), closed);
        }
    }

    #[test]
    fn exact_sliding_edges_include_refused_attempts_and_fence_rollback() {
        let mut live = LIVE;
        live.policy.noop = Budget {
            per_session: 10,
            per_window: 3,
            burst: 1,
        };
        let mut g = guard();
        assert_eq!(g.admit(&live, NOOP, 0), Ok(Verb::Noop));
        assert_eq!(g.admit(&live, b"nOoP\r\n", 9), Err(tarpit(Refusal::Burst)));
        assert_eq!(g.admit(&live, NOOP, 8), Err(Error::ClockRegression));
        assert_eq!(g.admit(&live, RCPT, 9), Ok(Verb::Rcpt));
        assert_eq!(g.admit(&live, NOOP, 19), Ok(Verb::Noop));
        assert_eq!(g.admit(&live, NOOP, 99), Err(tarpit(Refusal::Window)));
        assert_eq!(g.admit(&live, NOOP, 109), Ok(Verb::Noop));
        assert_eq!(g.verbs[Verb::Noop as usize].total, 5);
        assert_eq!(g.errors.total, 2);
    }

    #[test]
    fn rolling_unknown_and_error_caps_stop_early() {
        let mut live = LIVE;
        live.policy.unknown.burst = 1;
        let mut g = guard();
        assert_eq!(
            g.admit(&live, b"XXXX\r\n", 0),
            Err(tarpit(Refusal::Unrecognized))
        );
        assert_eq!(
            g.admit(&live, b"YYYY\r\n", 0),
            Err(Error::Disconnect(Disconnect::UnknownLimit))
        );
        let mut g = guard();
        live.policy.errors.burst = 1;
        assert_eq!(
            g.admit(&live, b"RSET arg\r\n", 1),
            Err(tarpit(Refusal::Syntax))
        );
        assert_eq!(g.admit(&live, MAIL, 1), Ok(Verb::Mail));
        assert_eq!(
            g.record_error(&live, 2),
            Err(Error::Disconnect(Disconnect::ErrorLimit))
        );
        assert_eq!(g.errors.total, 2);
    }

    #[test]
    fn downstream_and_syntax_errors_share_one_session_cap() {
        let mut live = LIVE;
        live.policy.errors = Budget {
            per_session: 2,
            per_window: 2,
            burst: 2,
        };
        let mut g = guard();
        assert_eq!(g.admit(&live, RCPT, 0), Ok(Verb::Rcpt));
        assert_eq!(g.record_error(&live, 0), Ok(()));
        assert_eq!(g.admit(&live, RSET, 1), Ok(Verb::Rset));
        assert_eq!(
            g.admit(&live, b"MAIL\r\n", 500),
            Err(Error::Disconnect(Disconnect::ErrorLimit))
        );
        assert_eq!(g.verbs[Verb::Mail as usize].total, 1);
        assert_eq!(g.errors.total, 2);
    }

    #[test]
    fn invalid_policy_and_time_leave_charges_and_clock_untouched() {
        let mut g = guard();
        assert_eq!(g.admit(&LIVE, NOOP, 5), Ok(Verb::Noop));
        for policy in [
            Policy {
                window_ms: MAX_WINDOW_MS + 1,
                ..POLICY
            },
            Policy {
                window_ms: 0,
                ..POLICY
            },
            Policy {
                burst_ms: -1,
                ..POLICY
            },
            Policy {
                burst_ms: 101,
                ..POLICY
            },
            Policy {
                tarpit_delay: Duration::ZERO,
                ..POLICY
            },
            Policy {
                tarpit_delay: MAX_TARPIT_INTERVAL + Duration::from_nanos(1),
                ..POLICY
            },
            Policy {
                errors: Budget {
                    per_session: usize::MAX,
                    ..NORMAL
                },
                ..POLICY
            },
            Policy {
                unknown: Budget { burst: 0, ..NORMAL },
                ..POLICY
            },
            Policy {
                mail: Budget {
                    per_window: 0,
                    ..NORMAL
                },
                ..POLICY
            },
            Policy {
                rcpt: Budget {
                    per_window: MAX_WINDOW_ATTEMPTS + 1,
                    per_session: MAX_SESSION_ATTEMPTS,
                    ..NORMAL
                },
                ..POLICY
            },
            Policy {
                rset: Budget {
                    burst: 17,
                    ..NORMAL
                },
                ..POLICY
            },
            Policy {
                noop: Budget {
                    per_session: 15,
                    ..NORMAL
                },
                ..POLICY
            },
            Policy {
                other: Budget {
                    per_session: 0,
                    ..NORMAL
                },
                ..POLICY
            },
        ] {
            let live = Snapshot { policy, ..LIVE };
            assert_eq!(g.admit(&live, NOOP, i64::MAX), Err(Error::InvalidPolicy));
            assert_eq!(g.record_error(&live, i64::MAX), Err(Error::InvalidPolicy));
        }
        assert_eq!(g.admit(&LIVE, NOOP, -1), Err(Error::InvalidTime));
        assert_eq!(g.record_error(&LIVE, 4), Err(Error::ClockRegression));
        assert_eq!(g.last_now, 5);
        assert_eq!(g.errors.total, 0);
        assert_eq!(g.verbs[Verb::Noop as usize].total, 1);
        assert_eq!(g.admit(&LIVE, NOOP, 6), Ok(Verb::Noop));
    }

    #[test]
    fn binding_precedes_reading_or_setting_any_fence() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                session_id: 0,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                CommandVerbRateGuard::new(&TENANT, binding),
                Err(Error::InvalidBinding)
            ));
        }
        let mut g = guard();
        for binding in [
            Binding {
                tenant_id: 2,
                ..BINDING
            },
            Binding {
                session_id: 3,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ] {
            let foreign = Snapshot {
                binding,
                banned: true,
                ..LIVE
            };
            assert_eq!(g.admit(&foreign, NOOP, -1), Err(Error::InvalidBinding));
        }
        assert_eq!(g.admit(&LIVE, NOOP, 1), Ok(Verb::Noop));
        let closed = Err(Error::Disconnect(Disconnect::Disconnected));
        assert_eq!(
            g.observe(&Snapshot {
                disconnected: true,
                ..LIVE
            }),
            closed
        );
        assert_eq!(
            g.observe(&Snapshot {
                banned: true,
                ..LIVE
            }),
            closed
        );
        let foreign = Snapshot {
            binding: Binding {
                tenant_id: 2,
                ..BINDING
            },
            ..LIVE
        };
        assert_eq!(g.observe(&foreign), Err(Error::InvalidBinding));
        assert_eq!(g.record_error(&LIVE, -1), closed);
    }

    #[test]
    fn tenant_capacity_is_reserved_until_drop_and_isolated() {
        for sessions in [0, MAX_TENANT_BUCKETS / (BUCKETS + 1) + 1, usize::MAX] {
            assert!(matches!(
                TenantBudget::new(1, sessions),
                Err(Error::InvalidPolicy)
            ));
        }
        assert!(matches!(
            TenantBudget::new(0, 1),
            Err(Error::InvalidBinding)
        ));
        let first = TenantBudget::new(1, 1).unwrap();
        let other = TenantBudget::new(2, 1).unwrap();
        let mut occupied = CommandVerbRateGuard::new(&first, BINDING).unwrap();
        assert_eq!(
            occupied.observe(&Snapshot {
                banned: true,
                ..LIVE
            }),
            Err(Error::Disconnect(Disconnect::Banned))
        );
        let next = Binding {
            session_id: 4,
            ..BINDING
        };
        let foreign = Binding {
            tenant_id: 2,
            ..next
        };
        assert!(matches!(
            CommandVerbRateGuard::new(&first, foreign),
            Err(Error::InvalidBinding)
        ));
        assert!(matches!(
            CommandVerbRateGuard::new(&first, next),
            Err(Error::TenantLimit)
        ));
        assert!(CommandVerbRateGuard::new(&other, foreign).is_ok());
        drop(occupied);
        assert!(CommandVerbRateGuard::new(&first, next).is_ok());
    }

    #[test]
    fn simultaneous_ban_wins_even_with_invalid_policy_and_time() {
        let mut g = guard();
        let live = Snapshot {
            disconnected: true,
            banned: true,
            policy: Policy {
                window_ms: 0,
                ..POLICY
            },
            ..LIVE
        };
        let closed = Err(Error::Disconnect(Disconnect::Banned));
        assert_eq!(g.admit(&live, b"", -1), closed);
        assert_eq!(g.admit(&LIVE, NOOP, 1), closed);
        assert_eq!(g.last_now, 0);
        assert_eq!(g.errors.total, 0);
        let mut g = guard();
        assert_eq!(
            g.record_error(&live, -1),
            Err(Error::Disconnect(Disconnect::Banned))
        );
        assert_eq!(g.admit(&LIVE, NOOP, 1), closed);
    }

    #[test]
    fn lowered_session_thresholds_apply_before_the_next_good_command() {
        let one = Budget {
            per_session: 1,
            per_window: 1,
            burst: 1,
        };
        for (policy, reason) in [
            (
                Policy {
                    unknown: one,
                    ..POLICY
                },
                Disconnect::UnknownLimit,
            ),
            (
                Policy {
                    errors: one,
                    ..POLICY
                },
                Disconnect::ErrorLimit,
            ),
        ] {
            let mut g = guard();
            assert_eq!(
                g.admit(&LIVE, b"WHAT\r\n", 0),
                Err(tarpit(Refusal::Unrecognized))
            );
            let closed = Err(Error::Disconnect(reason));
            assert_eq!(g.admit(&Snapshot { policy, ..LIVE }, NOOP, 1), closed);
            assert_eq!(g.admit(&LIVE, NOOP, 2), closed);
            assert_eq!(g.verbs[Verb::Noop as usize].total, 0);
        }
    }

    #[test]
    fn bounded_history_survives_live_window_changes_and_extreme_ticks() {
        let mut g = guard();
        let mut live = LIVE;
        live.policy.noop = Budget {
            per_session: MAX_SESSION_ATTEMPTS,
            per_window: MAX_WINDOW_ATTEMPTS,
            burst: 1,
        };
        for now in 0..=MAX_WINDOW_ATTEMPTS {
            assert_eq!(
                g.admit(&live, NOOP, i64::try_from(now).unwrap() * 100),
                Ok(Verb::Noop)
            );
        }
        let usage = &g.verbs[Verb::Noop as usize];
        assert_eq!(usage.total, MAX_WINDOW_ATTEMPTS + 1);
        assert_eq!(usage.recent.len(), MAX_WINDOW_ATTEMPTS);
        live.policy.window_ms = MAX_WINDOW_MS;
        assert_eq!(
            g.admit(&live, NOOP, g.last_now + 10),
            Err(tarpit(Refusal::Window))
        );
        // Cutoffs use subtraction, so even the final clock tick is representable.
        assert_eq!(g.admit(&live, NOOP, i64::MAX), Ok(Verb::Noop));
        assert_eq!(g.admit(&live, NOOP, i64::MAX), Err(tarpit(Refusal::Burst)));
    }

    #[test]
    fn counter_overflow_closes_without_a_partial_charge() {
        let mut g = guard();
        g.verbs[Verb::Mail as usize].total = usize::MAX;
        let closed = Err(Error::Disconnect(Disconnect::Capacity));
        assert_eq!(g.admit(&LIVE, b"MAIL\r\n", 100), closed);
        assert_eq!(g.last_now, 0);
        assert_eq!(g.errors.total, 0);
        assert_eq!(g.admit(&LIVE, NOOP, 0), closed);
    }

    #[test]
    fn public_results_contain_only_fixed_classifications_and_delay() {
        let mut g = guard();
        for (wire, expected) in [
            (
                b"MAIL FROM:<private@example.test>\r\n".as_slice(),
                "Ok(Mail)",
            ),
            (b"RCPT TO:<hidden@example.test>\r\n", "Ok(Rcpt)"),
            (b"EHLO [192.0.2.1]\r\n", "Ok(Ehlo)"),
            (b"AUTH PLAIN opaque\r\n", "Ok(Auth)"),
            (
                b"XXXX opaque\r\n",
                "Err(Tarpit { reason: Unrecognized, delay: 5ms })",
            ),
        ] {
            assert_eq!(format!("{:?}", g.admit(&LIVE, wire, 0)), expected);
        }
    }
}

//! RFC 7888 framing admission. Share one TenantBudget per trusted tenant
//! across listeners. Start a guard only for an authorized command that
//! accepts literals. This does not enable literal LOGIN or authorize APPEND.
//!
//! Check each marker before allocation, body reads or a continuation. On
//! refusal discard staged data and close the transport: a non-synchronizing
//! body may already be queued and must never be parsed as another command.
#![forbid(unsafe_code)]

use crate::appendlimit_guard::MAX_CHUNK_BYTES;
use crate::multiappend_batch_plan::{MAX_BATCH_BYTES, MAX_LITERAL_BYTES, MAX_MESSAGES};
use std::sync::Mutex;

pub const LITERAL_MINUS_BYTES: u64 = 4096;
pub const MAX_PRE_AUTH_LITERALS: usize = 4;
pub const WINDOW_SECONDS: i64 = 60;
// Allow four full MULTIAPPEND batches per tenant at the hard ceilings.
pub const MAX_TENANT_BYTES: u64 = 4 * MAX_BATCH_BYTES;
pub const MAX_TENANT_LITERALS: usize = 4 * MAX_MESSAGES;

/// The pre-auth ceiling applies to the entire command as well as each
/// literal. Tenant limits apply independently to active and recent work
/// in each authentication state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub max_pre_auth_bytes: u64,
    pub max_literal_bytes: u64,
    pub max_command_bytes: u64,
    pub max_command_literals: usize,
    pub max_tenant_bytes: u64,
    pub max_tenant_literals: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_pre_auth_bytes: LITERAL_MINUS_BYTES,
            max_literal_bytes: MAX_LITERAL_BYTES,
            max_command_bytes: MAX_BATCH_BYTES,
            max_command_literals: MAX_MESSAGES,
            max_tenant_bytes: MAX_TENANT_BYTES,
            max_tenant_literals: MAX_TENANT_LITERALS,
        }
    }
}

/// Server advertisement for this command. Both extensions use `{n+}`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Capability {
    Disabled,
    LiteralMinus,
    LiteralPlus,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuthState {
    PreAuth,
    Authenticated,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Error {
    InvalidPolicy,
    InvalidScope,
    InvalidTime,
    ClockRegressed,
    InvalidMarker,
    NotAdvertised,
    LiteralMinusLimit,
    PreAuthLimit,
    LiteralLimit,
    CountLimit,
    CommandLimit,
    TenantLimit,
    BudgetUnavailable,
    InvalidChunk,
    IncompleteLiteral,
    Overflow,
    Aborted,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    /// A synchronizing literal needs a continuation even for zero octets.
    pub send_continuation: bool,
    pub read_bound: usize,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Totals {
    pub literals: usize,
    pub bytes: u64,
}

impl Totals {
    fn checked_add(self, other: Self) -> Result<Self, Error> {
        Ok(Self {
            literals: self
                .literals
                .checked_add(other.literals)
                .ok_or(Error::Overflow)?,
            bytes: self.bytes.checked_add(other.bytes).ok_or(Error::Overflow)?,
        })
    }

    fn check_tenant(self, policy: Policy) -> Result<(), Error> {
        if self.literals > policy.max_tenant_literals || self.bytes > policy.max_tenant_bytes {
            return Err(Error::TenantLimit);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    expires_at: i64,
    totals: Totals,
}

struct Usage {
    active: Totals,
    last_now: i64,
    recent: [Bucket; WINDOW_SECONDS as usize],
}

impl Default for Usage {
    fn default() -> Self {
        Self {
            active: Totals::default(),
            last_now: 0,
            recent: [Bucket::default(); WINDOW_SECONDS as usize],
        }
    }
}

/// Constant storage per tenant, independent of peer count and marker sizes.
pub struct TenantBudget {
    tenant_id: i64,
    policy: Policy,
    pre_auth: Mutex<Usage>,
    authenticated: Mutex<Usage>,
}

impl TenantBudget {
    pub fn new(tenant_id: i64, policy: Policy) -> Result<Self, Error> {
        if tenant_id <= 0 {
            return Err(Error::InvalidScope);
        }
        if !(1..=LITERAL_MINUS_BYTES).contains(&policy.max_pre_auth_bytes)
            || policy.max_pre_auth_bytes >= policy.max_literal_bytes
            || policy.max_literal_bytes > MAX_LITERAL_BYTES
            || !(policy.max_literal_bytes..=MAX_BATCH_BYTES).contains(&policy.max_command_bytes)
            || !(1..=MAX_MESSAGES).contains(&policy.max_command_literals)
            || !(policy.max_command_bytes..=MAX_TENANT_BYTES).contains(&policy.max_tenant_bytes)
            || !(policy.max_command_literals..=MAX_TENANT_LITERALS)
                .contains(&policy.max_tenant_literals)
        {
            return Err(Error::InvalidPolicy);
        }
        Ok(Self {
            tenant_id,
            policy,
            pre_auth: Mutex::default(),
            authenticated: Mutex::default(),
        })
    }

    fn usage(&self, auth: AuthState) -> &Mutex<Usage> {
        match auth {
            AuthState::PreAuth => &self.pre_auth,
            AuthState::Authenticated => &self.authenticated,
        }
    }

    /// Pin trusted routing, authentication and capability facts for the whole
    /// command. Never derive a pre-auth tenant from a supplied login name.
    pub fn start(
        &self,
        tenant_id: i64,
        auth: AuthState,
        capability: Capability,
    ) -> Result<Guard<'_>, Error> {
        if tenant_id != self.tenant_id {
            return Err(Error::InvalidScope);
        }
        Ok(Guard {
            tenant: self,
            auth,
            capability,
            totals: Totals::default(),
            remaining: 0,
            aborted: false,
        })
    }

    fn reserve(&self, auth: AuthState, literal: Totals, now: i64) -> Result<(), Error> {
        let expires_at = now.checked_add(WINDOW_SECONDS).ok_or(Error::Overflow)?;
        let index = now
            .checked_rem(WINDOW_SECONDS)
            .and_then(|n| usize::try_from(n).ok())
            .ok_or(Error::Overflow)?;
        let mut usage = self
            .usage(auth)
            .lock()
            .map_err(|_| Error::BudgetUnavailable)?;
        if now < usage.last_now {
            return Err(Error::ClockRegressed);
        }
        let active = usage.active.checked_add(literal)?;
        active.check_tenant(self.policy)?;
        let recent = usage
            .recent
            .iter()
            .filter(|bucket| bucket.expires_at > now)
            .try_fold(literal, |sum, bucket| sum.checked_add(bucket.totals))?;
        recent.check_tenant(self.policy)?;

        // Only this second can still be live at this ring position.
        let slot = usage.recent.get_mut(index).ok_or(Error::Overflow)?;
        let totals = if slot.expires_at == expires_at {
            slot.totals.checked_add(literal)?
        } else {
            literal
        };
        *slot = Bucket { expires_at, totals };
        usage.active = active;
        usage.last_now = now;
        Ok(())
    }
}

/// One command, including every consecutive literal. Intervening atoms and
/// synchronizing markers cannot reset its count or cumulative byte charge.
pub struct Guard<'a> {
    tenant: &'a TenantBudget,
    auth: AuthState,
    capability: Capability,
    totals: Totals,
    remaining: usize,
    aborted: bool,
}

fn parse_marker(marker: &str) -> Result<(u64, bool), Error> {
    let inner = marker
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or(Error::InvalidMarker)?;
    let plus = inner.strip_suffix('+');
    let digits = plus.unwrap_or(inner);
    // Bound runs of leading zeros as well as the unsigned IMAP number.
    if digits.len() > 10 || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Error::InvalidMarker);
    }
    let bytes = digits.parse::<u32>().map_err(|_| Error::InvalidMarker)?;
    Ok((u64::from(bytes), plus.is_some()))
}

impl Guard<'_> {
    /// Supply the exact marker after verifying and removing the line CRLF.
    /// Use nondecreasing whole seconds from one monotonic origin per tenant.
    pub fn begin_literal(&mut self, marker: &str, now: i64) -> Result<Admission, Error> {
        let result = self.admit(marker, now);
        if result.is_err() {
            self.aborted = true;
        }
        result
    }

    fn admit(&mut self, marker: &str, now: i64) -> Result<Admission, Error> {
        if self.aborted {
            return Err(Error::Aborted);
        }
        if now < 0 {
            return Err(Error::InvalidTime);
        }
        if self.remaining != 0 {
            return Err(Error::IncompleteLiteral);
        }
        let (bytes, non_sync) = parse_marker(marker)?;
        if non_sync {
            match self.capability {
                Capability::Disabled => return Err(Error::NotAdvertised),
                Capability::LiteralMinus if bytes > LITERAL_MINUS_BYTES => {
                    return Err(Error::LiteralMinusLimit);
                }
                _ => {}
            }
        }
        let policy = self.tenant.policy;
        let literal = Totals { literals: 1, bytes };
        let next = self.totals.checked_add(literal)?;
        if self.auth == AuthState::PreAuth
            && (next.bytes > policy.max_pre_auth_bytes || next.literals > MAX_PRE_AUTH_LITERALS)
        {
            return Err(Error::PreAuthLimit);
        }
        if bytes > policy.max_literal_bytes {
            return Err(Error::LiteralLimit);
        }
        if next.literals > policy.max_command_literals {
            return Err(Error::CountLimit);
        }
        if next.bytes > policy.max_command_bytes {
            return Err(Error::CommandLimit);
        }
        let remaining = usize::try_from(bytes).map_err(|_| Error::Overflow)?;
        self.tenant.reserve(self.auth, literal, now)?;
        self.totals = next;
        self.remaining = remaining;
        Ok(Admission {
            send_continuation: !non_sync,
            read_bound: remaining.min(MAX_CHUNK_BYTES),
        })
    }

    /// Charge actual body octets before staging. Zero returned means complete.
    pub fn consume(&mut self, bytes: usize) -> Result<usize, Error> {
        if self.aborted {
            return Err(Error::Aborted);
        }
        let Some(remaining) = self
            .remaining
            .checked_sub(bytes)
            .filter(|_| (1..=MAX_CHUNK_BYTES).contains(&bytes))
        else {
            self.aborted = true;
            return Err(Error::InvalidChunk);
        };
        self.remaining = remaining;
        Ok(remaining.min(MAX_CHUNK_BYTES))
    }

    /// Consume only after the parser confirms the command terminator.
    pub fn finish(self) -> Result<Totals, Error> {
        if self.aborted {
            return Err(Error::Aborted);
        }
        if self.remaining != 0 {
            return Err(Error::IncompleteLiteral);
        }
        Ok(self.totals)
    }
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        // Release only active reservations. Disconnects, failed commands
        // and successful completions all leave recent admissions charged.
        if self.totals.literals == 0 {
            return;
        }
        if let Ok(mut usage) = self.tenant.usage(self.auth).lock() {
            let active = usage.active;
            if let (Some(literals), Some(bytes)) = (
                active.literals.checked_sub(self.totals.literals),
                active.bytes.checked_sub(self.totals.bytes),
            ) {
                usage.active = Totals { literals, bytes };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AuthState::*, Capability::*, *};

    const SMALL: Policy = Policy {
        max_pre_auth_bytes: 3,
        max_literal_bytes: 5,
        max_command_bytes: 7,
        max_command_literals: 2,
        max_tenant_bytes: 9,
        max_tenant_literals: 3,
    };

    #[test]
    fn invalid_scope_and_policy_are_rejected() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, SMALL)?;
        for id in [-1, 0, 2] {
            assert!(matches!(
                tenant.start(id, PreAuth, LiteralPlus),
                Err(Error::InvalidScope)
            ));
            if id <= 0 {
                assert!(matches!(
                    TenantBudget::new(id, SMALL),
                    Err(Error::InvalidScope)
                ));
            }
        }
        let p = Policy::default();
        for bad in [
            Policy {
                max_pre_auth_bytes: 0,
                ..p
            },
            Policy {
                max_pre_auth_bytes: 4097,
                ..p
            },
            Policy {
                max_literal_bytes: 4096,
                ..p
            },
            Policy {
                max_literal_bytes: MAX_LITERAL_BYTES + 1,
                ..p
            },
            Policy {
                max_command_bytes: MAX_LITERAL_BYTES - 1,
                ..p
            },
            Policy {
                max_command_bytes: MAX_BATCH_BYTES + 1,
                ..p
            },
            Policy {
                max_command_literals: 0,
                ..p
            },
            Policy {
                max_command_literals: MAX_MESSAGES + 1,
                ..p
            },
            Policy {
                max_tenant_bytes: MAX_BATCH_BYTES - 1,
                ..p
            },
            Policy {
                max_tenant_bytes: u64::MAX,
                ..p
            },
            Policy {
                max_tenant_literals: MAX_MESSAGES - 1,
                ..p
            },
            Policy {
                max_tenant_literals: usize::MAX,
                ..p
            },
        ] {
            assert!(matches!(
                TenantBudget::new(1, bad),
                Err(Error::InvalidPolicy)
            ));
        }
        Ok(())
    }

    #[test]
    fn minus_is_a_wire_limit_even_after_authentication() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, Policy::default())?;
        for auth in [PreAuth, Authenticated] {
            let mut command = tenant.start(1, auth, LiteralMinus)?;
            let admission = command.begin_literal("{4096+}", 0)?;
            assert!(!admission.send_continuation);
            assert_eq!(admission.read_bound, 4096);
            assert_eq!(command.consume(4096), Ok(0));
            assert_eq!(
                command.begin_literal("{4097+}", 0),
                Err(Error::LiteralMinusLimit)
            );
            assert_eq!(command.finish(), Err(Error::Aborted));
            let mut disabled = tenant.start(1, auth, Disabled)?;
            assert_eq!(disabled.begin_literal("{0+}", 0), Err(Error::NotAdvertised));
        }
        for capability in [Disabled, LiteralMinus, LiteralPlus] {
            let mut command = tenant.start(1, Authenticated, capability)?;
            assert!(command.begin_literal("{4097}", 0)?.send_continuation);
            assert_eq!(command.consume(4096), Ok(1));
            assert_eq!(command.consume(1), Ok(0));
            assert_eq!(command.finish()?.bytes, 4097);
        }
        let mut plus = tenant.start(1, Authenticated, LiteralPlus)?;
        assert_eq!(
            plus.begin_literal("{50000000+}", 0)?.read_bound,
            MAX_CHUNK_BYTES
        );
        assert_eq!(plus.finish(), Err(Error::IncompleteLiteral));
        let mut oversized = tenant.start(1, Authenticated, LiteralPlus)?;
        assert_eq!(
            oversized.begin_literal("{50000001+}", 0),
            Err(Error::LiteralLimit)
        );
        Ok(())
    }

    #[test]
    fn plus_cannot_bypass_pre_auth_or_split_the_allowance() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, Policy::default())?;
        for marker in ["{4097+}", "{4097}"] {
            let mut command = tenant.start(1, PreAuth, LiteralPlus)?;
            assert_eq!(command.begin_literal(marker, 0), Err(Error::PreAuthLimit));
        }
        let tenant = TenantBudget::new(1, SMALL)?;
        let mut command = tenant.start(1, PreAuth, LiteralPlus)?;
        command.begin_literal("{3+}", 0)?;
        command.consume(3)?;
        assert_eq!(command.begin_literal("{1}", 0), Err(Error::PreAuthLimit));
        assert_eq!(command.begin_literal("{0+}", 0), Err(Error::Aborted));
        Ok(())
    }

    #[test]
    fn empty_pre_auth_literals_cannot_starve_authenticated_commands() -> Result<(), Error> {
        let policy = Policy {
            max_command_literals: 5,
            max_tenant_literals: 5,
            ..SMALL
        };
        let tenant = TenantBudget::new(1, policy)?;
        let pre_auth = || tenant.start(1, PreAuth, LiteralPlus);
        let mut flood = pre_auth()?;
        for _ in 0..MAX_PRE_AUTH_LITERALS {
            flood.begin_literal("{0+}", 0)?;
        }
        assert_eq!(flood.begin_literal("{0+}", 0), Err(Error::PreAuthLimit));
        pre_auth()?.begin_literal("{0}", 0)?;
        assert_eq!(
            pre_auth()?.begin_literal("{0+}", 0),
            Err(Error::TenantLimit)
        );

        let mut authenticated = tenant.start(1, Authenticated, LiteralPlus)?;
        for _ in 0..policy.max_command_literals {
            authenticated.begin_literal("{0+}", 0)?;
        }
        drop(flood);
        assert_eq!(
            pre_auth()?.begin_literal("{0+}", 59),
            Err(Error::TenantLimit)
        );
        pre_auth()?.begin_literal("{0+}", 60)?;
        let mut next = tenant.start(1, Authenticated, LiteralPlus)?;
        assert_eq!(next.begin_literal("{0+}", 60), Err(Error::TenantLimit));
        assert_eq!(authenticated.finish()?.literals, 5);
        Ok(())
    }

    #[test]
    fn exact_marker_only_and_no_charge_on_refusal() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, SMALL)?;
        for marker in [
            "",
            "{}",
            "{+}",
            "{1-}",
            "{+1}",
            "{-1+}",
            "{1++}",
            "{1+} ",
            " {1+}",
            "{1+}\r\n",
            "{1\0+}",
            "{1\t+}",
            "{１+}",
            "{{1+}}",
            "{1+}{2+}",
            "~{1+}",
            "{4294967296+}",
            "{00000000001+}",
        ] {
            let mut command = tenant.start(1, Authenticated, LiteralPlus)?;
            assert_eq!(command.begin_literal(marker, 0), Err(Error::InvalidMarker));
            assert_eq!(command.finish(), Err(Error::Aborted));
        }
        let mut command = tenant.start(1, Authenticated, LiteralPlus)?;
        assert_eq!(command.begin_literal("{0000000001+}", 0)?.read_bound, 1);
        command.consume(1)?;
        assert_eq!(command.finish()?.bytes, 1);
        Ok(())
    }

    #[test]
    fn mixed_and_empty_literals_count_even_without_body_reads() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, SMALL)?;
        let mut command = tenant.start(1, Authenticated, LiteralPlus)?;
        assert!(command.begin_literal("{0}", 0)?.send_continuation);
        assert_eq!(command.begin_literal("{0+}", 0)?.read_bound, 0);
        assert_eq!(command.begin_literal("{0+}", 0), Err(Error::CountLimit));
        let mut second = tenant.start(1, Authenticated, LiteralPlus)?;
        second.begin_literal("{0+}", 0)?;
        assert_eq!(second.begin_literal("{0+}", 0), Err(Error::TenantLimit));
        drop(command);
        drop(second);
        let mut retry = tenant.start(1, Authenticated, LiteralPlus)?;
        assert_eq!(retry.begin_literal("{0+}", 59), Err(Error::TenantLimit));
        let mut renewed = tenant.start(1, Authenticated, LiteralPlus)?;
        renewed.begin_literal("{0+}", 60)?;
        assert_eq!(renewed.finish()?.literals, 1);
        Ok(())
    }

    #[test]
    fn cumulative_bytes_do_not_reset_between_markers() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, SMALL)?;
        let mut command = tenant.start(1, Authenticated, LiteralPlus)?;
        command.begin_literal("{5+}", 0)?;
        command.consume(5)?;
        assert_eq!(command.begin_literal("{3}", 60), Err(Error::CommandLimit));
        drop(command);
        let mut second = tenant.start(1, Authenticated, LiteralPlus)?;
        second.begin_literal("{5+}", 60)?;
        second.consume(5)?;
        second.begin_literal("{2+}", 60)?;
        second.consume(2)?;
        assert_eq!(
            second.finish()?,
            Totals {
                literals: 2,
                bytes: 7
            }
        );
        Ok(())
    }

    #[test]
    fn slow_readers_remain_charged_and_other_tenants_progress() -> Result<(), Error> {
        let a = TenantBudget::new(1, SMALL)?;
        let b = TenantBudget::new(2, SMALL)?;
        let mut slow = a.start(1, Authenticated, LiteralPlus)?;
        slow.begin_literal("{5+}", 0)?;
        let mut denied = a.start(1, Authenticated, LiteralPlus)?;
        assert_eq!(denied.begin_literal("{5+}", 60), Err(Error::TenantLimit));
        let mut other = b.start(2, Authenticated, LiteralPlus)?;
        other.begin_literal("{5+}", 60)?;
        let mut next = a.start(1, Authenticated, LiteralPlus)?;
        next.begin_literal("{4+}", 60)?;
        drop(slow);
        let mut last = a.start(1, Authenticated, LiteralPlus)?;
        last.begin_literal("{5+}", 60)?;
        Ok(())
    }

    #[test]
    fn finish_and_disconnect_do_not_refund_the_rolling_window() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, SMALL)?;
        let start = || tenant.start(1, Authenticated, LiteralPlus);
        let mut first = start()?;
        first.begin_literal("{5+}", 10)?;
        first.consume(5)?;
        first.finish()?;
        start()?.begin_literal("{4+}", 11)?;
        assert_eq!(start()?.begin_literal("{1+}", 69), Err(Error::TenantLimit));
        start()?.begin_literal("{5+}", 70)?;
        assert_eq!(start()?.begin_literal("{1+}", 70), Err(Error::TenantLimit));
        start()?.begin_literal("{4+}", 71)?;
        Ok(())
    }

    #[test]
    fn bad_time_and_overflow_cannot_spend_or_reset_budget() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, SMALL)?;
        let start = || tenant.start(1, Authenticated, LiteralPlus);
        start()?.begin_literal("{5+}", 10)?;
        for (now, error) in [
            (-1, Error::InvalidTime),
            (9, Error::ClockRegressed),
            (i64::MAX, Error::Overflow),
        ] {
            assert_eq!(start()?.begin_literal("{1+}", now), Err(error));
        }
        assert_eq!(start()?.begin_literal("{5+}", 10), Err(Error::TenantLimit));
        start()?.begin_literal("{4+}", 10)?;
        Ok(())
    }

    #[test]
    fn body_mismatch_is_terminal() -> Result<(), Error> {
        let tenant = TenantBudget::new(1, Policy::default())?;
        let mut short = tenant.start(1, Authenticated, LiteralPlus)?;
        short.begin_literal("{1+}", 0)?;
        assert_eq!(short.consume(2), Err(Error::InvalidChunk));
        for bytes in [0, 4097, 5001, usize::MAX] {
            let mut command = tenant.start(1, Authenticated, LiteralPlus)?;
            command.begin_literal("{5000+}", 0)?;
            assert_eq!(command.consume(bytes), Err(Error::InvalidChunk));
            assert_eq!(command.consume(1), Err(Error::Aborted));
            assert_eq!(command.finish(), Err(Error::Aborted));
        }
        let mut command = tenant.start(1, Authenticated, LiteralPlus)?;
        command.begin_literal("{2+}", 0)?;
        command.consume(1)?;
        assert_eq!(
            command.begin_literal("{0+}", 0),
            Err(Error::IncompleteLiteral)
        );
        Ok(())
    }
}

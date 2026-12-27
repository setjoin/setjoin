//! RFC 7208 §§4.5, 5.1 and 5.5. Check a complete TXT answer before SPF
//! evaluation, including each include and redirect answer before following it.
//! This local profile admits literal operands only. It never performs DNS,
//! authenticates a sender or grants access. The evaluator still owns lookup
//! budgets, matching and the final verdict.
//!
//! Keep one guard per trusted domain generation. Serialize authority events
//! with checks and persist terminal decisions and floors across restarts.
#![forbid(unsafe_code)]

use crate::spf_redirect_loop_guard::Verdict;
pub use crate::spf_redirect_loop_guard::MAX_TXT_BYTES as MAX_RECORD_BYTES;
use setjoin_contracts::ids::Generation;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const MAX_TXT_RECORDS: usize = 64;
/// Local syntax limit, distinct from the RFC limit on reached DNS terms.
pub const MAX_MECHANISMS: usize = 64;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Revoked,
    Disabled,
}

/// Ordered from least to most restrictive. Both strict floors require an
/// explicit fallback since falling off the end can produce Neutral.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum AllFloor {
    Any,
    SoftFail,
    Fail,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub all_floor: AllFloor,
    /// Count every mechanism, including all. Modifiers do not count.
    pub max_mechanisms: usize,
    /// Includes the version and all original spaces of the selected RR.
    pub max_record_bytes: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            all_floor: AllFloor::SoftFail,
            max_mechanisms: MAX_MECHANISMS,
            max_record_bytes: MAX_RECORD_BYTES,
        }
    }
}

impl Policy {
    fn validate(self, ceiling: Self) -> Result<(), Denial> {
        if self.all_floor < ceiling.all_floor
            || !(1..=ceiling.max_mechanisms).contains(&self.max_mechanisms)
            || !(1..=ceiling.max_record_bytes).contains(&self.max_record_bytes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// The resolver binds the answer to the job. Concatenate character strings
/// within each TXT RR without trimming or adding spaces. Keep RRs separate.
pub struct TxtAnswer<'a> {
    pub binding: Binding,
    pub records: &'a [&'a [u8]],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Revoked,
    Disabled,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    TooManyRecords,
    MissingRecord,
    DuplicateRecord,
    RecordTooLong,
    InvalidRecord,
    TooManyMechanisms,
    PtrForbidden,
    WeakAll,
    Capacity,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Summary {
    pub record_bytes: usize,
    pub mechanisms: usize,
    /// The all mechanism's qualifier, independent of any sender match.
    pub all: Option<Verdict>,
}

pub struct SpfPtrLookupBanGuard {
    binding: Binding,
    ceiling: Policy,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
}

impl SpfPtrLookupBanGuard {
    pub fn new(binding: Binding, ceiling: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        ceiling.validate(Policy {
            all_floor: AllFloor::Any,
            ..Policy::default()
        })?;
        Ok(Self {
            binding,
            ceiling,
            held_floor: ceiling,
            last_now: 0,
            terminal: None,
        })
    }

    /// Supply trusted stops even when there is no answer, policy or clock.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Revoked => Denial::Revoked,
            State::Disabled => Denial::Disabled,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use fresh authority evidence and trusted UTC Unix seconds. A failed
    /// DNS admission cannot undo a valid tightening for this generation.
    pub fn check(
        &mut self,
        live: Live,
        answer: TxtAnswer<'_>,
        now: i64,
    ) -> Result<Summary, Denial> {
        // A misrouted job must deliver matching stops without learning them.
        let observed = self.observe(live.binding, live.state);
        if answer.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        observed?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        let policy = live.policy;
        policy.validate(self.ceiling)?;
        let held = &mut self.held_floor;
        held.all_floor = held.all_floor.max(policy.all_floor);
        held.max_mechanisms = held.max_mechanisms.min(policy.max_mechanisms);
        held.max_record_bytes = held.max_record_bytes.min(policy.max_record_bytes);
        self.last_now = now;
        let record = select(answer.records, held.max_record_bytes)?;
        inspect(&record, *held)
    }
}

fn select(records: &[&[u8]], limit: usize) -> Result<String, Denial> {
    if records.len() > MAX_TXT_RECORDS {
        return Err(Denial::TooManyRecords);
    }
    let mut selected = None;
    for &bytes in records {
        if bytes.len() > MAX_RECORD_BYTES {
            return Err(Denial::RecordTooLong);
        }
        // Only SP can separate terms. Reject controls, DEL and every
        // non-ASCII byte before inspecting versions or ignored modifiers.
        if !bytes.iter().all(|b| (b' '..=b'~').contains(b)) {
            return Err(Denial::InvalidRecord);
        }
        let text = std::str::from_utf8(bytes).map_err(|_| Denial::InvalidRecord)?;
        let version = text.split_once(' ').map_or(text, |(v, _)| v);
        if version.eq_ignore_ascii_case("v=spf1") && selected.replace(text).is_some() {
            return Err(Denial::DuplicateRecord);
        }
    }
    let text = selected.ok_or(Denial::MissingRecord)?;
    if text.len() > limit {
        return Err(Denial::RecordTooLong);
    }
    let mut record = String::new();
    record
        .try_reserve_exact(text.len())
        .map_err(|_| Denial::Capacity)?;
    record.push_str(text);
    record.make_ascii_lowercase();
    Ok(record)
}

fn inspect(record: &str, policy: Policy) -> Result<Summary, Denial> {
    let mut mechanisms = 0usize;
    let mut all = None;
    let mut redirect = false;
    let mut exp = false;
    // Check even unreachable terms. Never accept a safe-looking suffix
    // after a permissive all or stop scanning before a later PTR.
    for token in record.split(' ').skip(1).filter(|s| !s.is_empty()) {
        if token.contains('%') {
            // In particular, %{p} could trigger reverse DNS without PTR.
            return Err(Denial::InvalidRecord);
        }
        if let Some((key, value)) = token.split_once('=') {
            match key {
                "v" if value == "spf1" => return Err(Denial::DuplicateRecord),
                "redirect" if !redirect => {
                    domain(value)?;
                    redirect = true;
                }
                "exp" if !exp => {
                    domain(value)?;
                    exp = true;
                }
                "redirect" | "exp" | "v" | "all" | "ptr" | "include" | "exists" | "ip4" | "ip6"
                | "a" | "mx" => return Err(Denial::InvalidRecord),
                // RFC 7208 §6 ignores syntactically valid extension modifiers.
                _ if key.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b)) => {}
                _ => return Err(Denial::InvalidRecord),
            }
            continue;
        }
        mechanisms = mechanisms
            .checked_add(1)
            .filter(|&n| n <= policy.max_mechanisms)
            .ok_or(Denial::TooManyMechanisms)?;
        if let Some(qualifier) = mechanism(token)? {
            if all.replace(qualifier).is_some() {
                return Err(Denial::InvalidRecord);
            }
        }
    }
    let strength = match all {
        Some(Verdict::Fail) => AllFloor::Fail,
        Some(Verdict::SoftFail) => AllFloor::SoftFail,
        _ => AllFloor::Any,
    };
    if strength < policy.all_floor {
        return Err(Denial::WeakAll);
    }
    Ok(Summary {
        record_bytes: record.len(),
        mechanisms,
        all,
    })
}

fn mechanism(token: &str) -> Result<Option<Verdict>, Denial> {
    let qualifier = match token.as_bytes().first() {
        Some(b'-') => Verdict::Fail,
        Some(b'~') => Verdict::SoftFail,
        Some(b'?') => Verdict::Neutral,
        _ => Verdict::Pass,
    };
    let body = token.strip_prefix(['+', '-', '~', '?']).unwrap_or(token);
    let (head, cidr) = body
        .split_once('/')
        .map_or((body, None), |(h, c)| (h, Some(c)));
    let (key, arg) = head
        .split_once(':')
        .map_or((head, None), |(k, a)| (k, Some(a)));
    match (key, arg, cidr) {
        ("ptr", _, _) => return Err(Denial::PtrForbidden),
        ("all", None, None) => return Ok(Some(qualifier)),
        ("include" | "exists", Some(name), None) => domain(name)?,
        ("a" | "mx", name, prefix) => {
            if let Some(name) = name {
                domain(name)?;
            }
            if let Some(raw) = prefix {
                if let Some(v6) = raw.strip_prefix('/') {
                    check_prefix(v6, 128)?;
                } else if let Some((v4, v6)) = raw.split_once("//") {
                    check_prefix(v4, 32)?;
                    check_prefix(v6, 128)?;
                } else {
                    check_prefix(raw, 32)?;
                }
            }
        }
        ("ip4", Some(ip), prefix) => {
            ip.parse::<Ipv4Addr>().map_err(|_| Denial::InvalidRecord)?;
            if let Some(raw) = prefix {
                check_prefix(raw, 32)?;
            }
        }
        ("ip6", Some(ip), prefix) => {
            ip.parse::<Ipv6Addr>().map_err(|_| Denial::InvalidRecord)?;
            if let Some(raw) = prefix {
                check_prefix(raw, 128)?;
            }
        }
        _ => return Err(Denial::InvalidRecord),
    }
    Ok(None)
}

fn check_prefix(raw: &str, max: u8) -> Result<(), Denial> {
    if raw.len() > 3
        || (raw.len() > 1 && raw.starts_with('0'))
        || !raw.bytes().all(|b| b.is_ascii_digit())
        || !raw.parse::<u8>().is_ok_and(|n| n <= max)
    {
        return Err(Denial::InvalidRecord);
    }
    Ok(())
}

fn domain(raw: &str) -> Result<(), Denial> {
    let name = raw.strip_suffix('.').unwrap_or(raw);
    if name.len() > 253
        || !matches!(name.rsplit_once('.'), Some((_, last)) if !last.starts_with('_'))
        || !name.split('.').all(|label| {
            let body = label.strip_prefix('_').unwrap_or(label);
            label.len() <= 63
                && !body.is_empty()
                && !body.starts_with('-')
                && !body.ends_with('-')
                && body.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
        || !matches!(url::Host::parse(name), Ok(url::Host::Domain(host)) if host == name)
    {
        return Err(Denial::InvalidRecord);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        domain_id: 11,
        generation: Generation(2),
    };
    const GOOD: &[&[u8]] = &[b"v=spf1 -all"];

    fn live(policy: Policy) -> Live {
        Live {
            binding: BINDING,
            state: State::Active,
            policy,
        }
    }

    fn answer<'a>(records: &'a [&'a [u8]]) -> TxtAnswer<'a> {
        TxtAnswer {
            binding: BINDING,
            records,
        }
    }

    fn check(records: &[&[u8]], policy: Policy) -> Result<Summary, Denial> {
        SpfPtrLookupBanGuard::new(BINDING, policy)?.check(live(policy), answer(records), 0)
    }

    #[test]
    fn counts_mechanisms_only_and_does_not_report_operands() -> Result<(), Denial> {
        let record = b"V=SpF1  +A/24//64 -mx:MX.example.//96 ?include:_spf.example \
                       exists:ptr.example IP4:192.0.2.0/24 ip6:2001:db8::/32 ~ALL \
                       exp=notice.example x-note=ptr  ";
        let summary = check(&[b"v=spf10 ptr", b"other=ptr", record], Policy::default())?;
        assert_eq!(
            summary,
            Summary {
                record_bytes: record.len(),
                mechanisms: 7,
                all: Some(Verdict::SoftFail)
            }
        );
        let failure = check(
            &[b"v=spf1 ip4:192.0.2.1 ptr:private.example -all"],
            Policy::default(),
        );
        assert_eq!(failure, Err(PtrForbidden));
        let diagnostics = format!("{summary:?} {failure:?}");
        for private in ["example", "192.0.2", "2001:db8", "spf1", "x-note"] {
            assert!(!diagnostics.contains(private));
        }
        Ok(())
    }

    #[test]
    fn every_ptr_form_is_forbidden_even_after_all_or_with_no_qualifier_floor() {
        for qualifier in ["", "+", "-", "~", "?"] {
            for mechanism in ["ptr", "PtR:mail.example.", "PTR:"] {
                let text = format!("v=spf1 -all {qualifier}{mechanism}");
                for all_floor in [AllFloor::Any, AllFloor::SoftFail, AllFloor::Fail] {
                    let policy = Policy {
                        all_floor,
                        ..Policy::default()
                    };
                    assert_eq!(check(&[text.as_bytes()], policy), Err(PtrForbidden));
                }
            }
        }
    }

    #[test]
    fn explicit_all_must_reach_the_floor() {
        let soft = Policy::default();
        let hard = Policy {
            all_floor: AllFloor::Fail,
            ..soft
        };
        let any = Policy {
            all_floor: AllFloor::Any,
            ..soft
        };
        for text in [
            "v=spf1 ALL",
            "v=spf1 +aLl",
            "v=spf1 ?all",
            "v=spf1 mx",
            "v=spf1 redirect=a.example",
        ] {
            assert_eq!(check(&[text.as_bytes()], soft), Err(WeakAll));
            assert_eq!(check(&[text.as_bytes()], hard), Err(WeakAll));
            assert!(check(&[text.as_bytes()], any).is_ok());
        }
        assert!(check(GOOD, hard).is_ok());
        assert_eq!(check(&[b"v=spf1 ~all"], hard), Err(WeakAll));
        assert_eq!(check(&[b"v=spf1 +all -all"], soft), Err(InvalidRecord));
        assert_eq!(check(&[b"v=spf1 -all ?all"], soft), Err(InvalidRecord));
    }

    #[test]
    fn version_selection_is_exact_and_unique() {
        let policy = Policy::default();
        assert_eq!(check(&[], policy), Err(MissingRecord));
        assert_eq!(
            check(&[b" v=spf1 -all", b"v=spf10 -all"], policy),
            Err(MissingRecord)
        );
        for second in ["V=SPF1", "v=spf1 -all", "V=SpF1 ptr"] {
            assert_eq!(
                check(&[b"v=spf1 -all", second.as_bytes()], policy),
                Err(DuplicateRecord)
            );
        }
        assert_eq!(
            check(&[b"v=spf1 -all V=SPF1"], policy),
            Err(DuplicateRecord)
        );
        assert_eq!(
            check(&[b"x".as_slice(); MAX_TXT_RECORDS + 1], policy),
            Err(TooManyRecords)
        );
    }

    #[test]
    fn malformed_terms_and_reverse_dns_macros_fail_closed() {
        for token in [
            "-",
            "??mx",
            "+-all",
            "++ptr",
            "-redirect=x.example",
            "all:example",
            "all/0",
            "ptrx",
            "ptr=x.example",
            "include:",
            "a:bad..example",
            "mx:127.1",
            "a:0xc0000201",
            "ip4:192.0.02.1",
            "ip4:192.0.2.1/33",
            "ip6:2001:db8::/129",
            "ip6:192.0.2.1",
            "mx/01",
            "a//",
            "a/2/3",
            "mx/24//129",
            "exists:%{P}.example",
            "x=%{p2r}",
            "redirect=a.example redirect=b.example",
            "exp=a.example exp=b.example",
            "exp:unused.example",
        ] {
            let text = format!("v=spf1 {token} -all");
            assert_eq!(
                check(&[text.as_bytes()], Policy::default()),
                Err(InvalidRecord)
            );
        }
    }

    #[test]
    fn only_printable_ascii_even_in_ignored_terms() {
        for byte in (0..=31u8).chain(127..=255) {
            let mut record = b"v=spf1 -all x=".to_vec();
            record.push(byte);
            assert_eq!(check(&[&record], Policy::default()), Err(InvalidRecord));
        }
        for code in [
            '\u{a0}',
            '\u{034f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let text = format!("v=spf1 p{code}tr -all");
            assert_eq!(
                check(&[text.as_bytes()], Policy::default()),
                Err(InvalidRecord)
            );
        }
    }

    #[test]
    fn exact_byte_and_mechanism_limits_include_all_spaces_and_all() {
        let record = b"v=spf1  a -all ";
        let policy = Policy {
            max_mechanisms: 2,
            max_record_bytes: record.len(),
            ..Policy::default()
        };
        assert!(check(&[record], policy).is_ok());
        assert_eq!(check(&[b"v=spf1  a -all  "], policy), Err(RecordTooLong));
        assert_eq!(check(&[b"v=spf1 a a -all"], policy), Err(TooManyMechanisms));
        let mut full = b"v=spf1 -all".to_vec();
        full.resize(MAX_RECORD_BYTES, b' ');
        assert!(check(&[&full], Policy::default()).is_ok());
        full.push(b' ');
        assert_eq!(check(&[&full], Policy::default()), Err(RecordTooLong));
    }

    #[test]
    fn invalid_binding_cannot_enroll_read_or_set_a_latch() -> Result<(), Denial> {
        let policy = Policy::default();
        let mut guard = SpfPtrLookupBanGuard::new(BINDING, policy)?;
        for binding in [
            Binding {
                tenant_id: 0,
                ..BINDING
            },
            Binding {
                domain_id: -1,
                ..BINDING
            },
            Binding {
                generation: Generation(0),
                ..BINDING
            },
        ] {
            assert!(matches!(
                SpfPtrLookupBanGuard::new(binding, policy),
                Err(InvalidBinding)
            ));
        }
        let foreign = [
            Binding {
                tenant_id: 8,
                ..BINDING
            },
            Binding {
                domain_id: 12,
                ..BINDING
            },
            Binding {
                generation: Generation(1),
                ..BINDING
            },
        ];
        for binding in foreign {
            assert_eq!(guard.observe(binding, State::Revoked), Err(InvalidBinding));
        }
        assert!(guard.check(live(policy), answer(GOOD), 0).is_ok());
        assert_eq!(guard.observe(BINDING, State::Disabled), Err(Disabled));
        for binding in foreign {
            assert_eq!(guard.observe(binding, State::Active), Err(InvalidBinding));
        }
        Ok(())
    }

    #[test]
    fn stops_precede_clock_policy_and_record_checks_and_survive_reactivation() -> Result<(), Denial>
    {
        let policy = Policy::default();
        for (state, reason) in [(State::Disabled, Disabled), (State::Revoked, Revoked)] {
            let mut guard = SpfPtrLookupBanGuard::new(BINDING, policy)?;
            let mut stopped = live(policy);
            stopped.state = state;
            stopped.policy.max_mechanisms = 0;
            assert_eq!(guard.check(stopped, answer(&[]), -1), Err(reason));
            assert_eq!(
                guard.check(live(policy), answer(GOOD), i64::MAX),
                Err(reason)
            );
            assert_eq!(guard.check(live(policy), answer(GOOD), 0), Err(reason));

            let mut other = SpfPtrLookupBanGuard::new(BINDING, policy)?;
            let mut job = answer(GOOD);
            job.binding.generation = Generation(0);
            assert_eq!(other.check(stopped, job, -1), Err(InvalidBinding));
            assert_eq!(other.observe(BINDING, State::Active), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn invalid_updates_do_not_poison_either_floor() -> Result<(), Denial> {
        let ceiling = Policy {
            max_mechanisms: 8,
            max_record_bytes: 128,
            ..Policy::default()
        };
        let mut guard = SpfPtrLookupBanGuard::new(BINDING, ceiling)?;
        let tight = Policy {
            all_floor: AllFloor::Fail,
            max_mechanisms: 1,
            max_record_bytes: 11,
        };
        for bad in [
            Policy {
                max_mechanisms: 0,
                ..tight
            },
            Policy {
                max_mechanisms: 9,
                ..tight
            },
            Policy {
                max_record_bytes: 0,
                ..tight
            },
            Policy {
                max_record_bytes: 129,
                ..tight
            },
            Policy {
                all_floor: AllFloor::Any,
                ..tight
            },
        ] {
            assert_eq!(guard.check(live(bad), answer(GOOD), 99), Err(InvalidPolicy));
        }
        for bad in [
            Policy {
                max_mechanisms: MAX_MECHANISMS + 1,
                ..ceiling
            },
            Policy {
                max_record_bytes: usize::MAX,
                ..ceiling
            },
        ] {
            assert!(matches!(
                SpfPtrLookupBanGuard::new(BINDING, bad),
                Err(InvalidPolicy)
            ));
        }
        for now in [-1, i64::MAX] {
            assert_eq!(
                guard.check(live(tight), answer(GOOD), now),
                Err(InvalidClock)
            );
        }
        assert_eq!(guard.held_floor, ceiling);
        assert!(guard
            .check(live(ceiling), answer(&[b"v=spf1 a ~all"]), 1)
            .is_ok());
        assert_eq!(
            guard.check(live(tight), answer(GOOD), 0),
            Err(ClockRegression)
        );
        assert_eq!(guard.held_floor, ceiling);
        Ok(())
    }

    #[test]
    fn valid_tightening_survives_rejected_answers_and_stale_snapshots() -> Result<(), Denial> {
        let ceiling = Policy::default();
        let mut guard = SpfPtrLookupBanGuard::new(BINDING, ceiling)?;
        let tight = Policy {
            all_floor: AllFloor::Fail,
            max_mechanisms: 1,
            max_record_bytes: 16,
        };
        assert_eq!(
            guard.check(live(tight), answer(&[b"v=spf1 ptr"]), 3),
            Err(PtrForbidden)
        );
        assert_eq!(
            guard.check(live(ceiling), answer(GOOD), 2),
            Err(ClockRegression)
        );
        for (text, reason) in [
            ("v=spf1 ~all", WeakAll),
            ("v=spf1 a -all", TooManyMechanisms),
            ("v=spf1 -all       ", RecordTooLong),
        ] {
            assert_eq!(
                guard.check(live(ceiling), answer(&[text.as_bytes()]), 3),
                Err(reason)
            );
        }
        assert!(guard.check(live(ceiling), answer(GOOD), 3).is_ok());
        Ok(())
    }
}

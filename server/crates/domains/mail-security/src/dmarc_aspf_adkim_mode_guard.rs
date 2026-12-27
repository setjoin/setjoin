//! RFC 7489 policy admission for one trusted tenant, domain and generation.
//! Supply the complete TXT answer for that binding after DNS discovery. Keep
//! one guard across retries and persist its floor, clock and stops upstream.
//! Only admitted policies may reach the message alignment evaluator. This
//! guard performs no DNS, reporting, user authorization or message processing.
#![forbid(unsafe_code)]

pub use crate::dmarc_align_policy_guard::{Alignment, Disposition};
pub use crate::dmarc_report_quota::MAX_RECORD_BYTES;
use setjoin_contracts::ids::Generation;

pub const MAX_RECORDS: usize = 32;
pub const MAX_TAGS: usize = 64;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Disabled,
    Revoked,
}

/// The caller binds the resolver answer to the enrolled domain. Concatenate
/// strings within each RR and preserve separate RRs, including duplicates.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub state: State,
    pub policy: &'a [&'a str],
}

/// Only enforcement fields survive parsing. Omitted sp inherits p.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    pub p: Disposition,
    pub sp: Option<Disposition>,
    pub pct: i64,
    pub aspf: Alignment,
    pub adkim: Alignment,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    Disabled,
    Revoked,
    InvalidClock,
    ClockRegression,
    InvalidPolicy,
    DuplicateTag,
    MultipleRecords,
    Downgrade,
}

fn strength(mode: Disposition) -> u8 {
    match mode {
        Disposition::None => 0,
        Disposition::Quarantine => 1,
        Disposition::Reject => 2,
    }
}

impl Policy {
    pub fn effective_sp(self) -> Disposition {
        self.sp.unwrap_or(self.p)
    }

    fn validate(self) -> Result<(), Denial> {
        // Local restriction beyond RFC 7489: even an explicit override
        // cannot give subdomains less protection than their parent.
        if !(0..=100).contains(&self.pct) || strength(self.effective_sp()) < strength(self.p) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }

    fn meets(self, floor: Self) -> bool {
        strength(self.p) >= strength(floor.p)
            && strength(self.effective_sp()) >= strength(floor.effective_sp())
            && self.pct >= floor.pct
            && (floor.aspf == Alignment::Relaxed || self.aspf == Alignment::Strict)
            && (floor.adkim == Alignment::Relaxed || self.adkim == Alignment::Strict)
    }
}

pub struct Guard {
    binding: Binding,
    held_floor: Policy,
    last_now: i64,
    terminal: Option<Denial>,
}

fn check_clock(now: i64, last_now: i64) -> Result<(), Denial> {
    if now < 0 || jiff::Timestamp::from_second(now).is_err() {
        return Err(Denial::InvalidClock);
    }
    if now < last_now {
        return Err(Denial::ClockRegression);
    }
    Ok(())
}

impl Guard {
    /// Provision the initial minimum independently of the DNS answer.
    pub fn new(binding: Binding, floor: Policy, now: i64) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        check_clock(now, 0)?;
        floor.validate()?;
        Ok(Self {
            binding,
            held_floor: floor,
            last_now: now,
            terminal: None,
        })
    }

    /// Deliver trusted stops even without a clock or usable TXT answer.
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

    /// Advance all five minima and the trusted Unix clock together. Changing
    /// generation is the only way to relax a previously accepted requirement.
    pub fn admit(&mut self, live: Live<'_>, now: i64) -> Result<Policy, Denial> {
        self.observe(live.binding, live.state)?;
        check_clock(now, self.last_now)?;
        let policy = discover(live.policy)?;
        if !policy.meets(self.held_floor) {
            return Err(Denial::Downgrade);
        }
        self.held_floor = policy;
        self.last_now = now;
        Ok(policy)
    }
}

fn discover(records: &[&str]) -> Result<Policy, Denial> {
    if records.len() > MAX_RECORDS {
        return Err(Denial::InvalidPolicy);
    }
    let mut candidate = None;
    for &record in records {
        // DNS TXT, not an unfolded message header. Check the entire answer
        // before trimming spaces, including unrelated and reporting data.
        if record.len() > MAX_RECORD_BYTES || !record.bytes().all(|b| (b' '..=b'~').contains(&b)) {
            return Err(Denial::InvalidPolicy);
        }
        let record = record.trim_matches(' ');
        let record = record.strip_suffix(';').unwrap_or(record);
        let (version, rest) = record.split_once(';').unwrap_or((record, ""));
        if is_version(version) && candidate.replace(rest).is_some() {
            return Err(Denial::MultipleRecords);
        }
    }
    parse(candidate.ok_or(Denial::InvalidPolicy)?)
}

fn is_version(tag: &str) -> bool {
    tag.split_once('=').is_some_and(|(key, value)| {
        key.trim_matches(' ').eq_ignore_ascii_case("v") && value.trim_matches(' ') == "DMARC1"
    })
}

fn disposition(value: &str) -> Result<Disposition, Denial> {
    if value.eq_ignore_ascii_case("none") {
        Ok(Disposition::None)
    } else if value.eq_ignore_ascii_case("quarantine") {
        Ok(Disposition::Quarantine)
    } else if value.eq_ignore_ascii_case("reject") {
        Ok(Disposition::Reject)
    } else {
        Err(Denial::InvalidPolicy)
    }
}

fn alignment(value: &str) -> Result<Alignment, Denial> {
    match value {
        "r" | "R" => Ok(Alignment::Relaxed),
        "s" | "S" => Ok(Alignment::Strict),
        _ => Err(Denial::InvalidPolicy),
    }
}

fn tag(field: &str) -> Result<(&str, &str), Denial> {
    let (key, value) = field.split_once('=').ok_or(Denial::InvalidPolicy)?;
    let key = key.trim_matches(' ');
    let value = value.trim_matches(' ');
    if !key.starts_with(|c: char| c.is_ascii_alphabetic())
        || !key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        || value.is_empty()
    {
        return Err(Denial::InvalidPolicy);
    }
    Ok((key, value))
}

fn parse(after_version: &str) -> Result<Policy, Denial> {
    let mut fields = after_version.split(';');
    let (name, value) = tag(fields.next().ok_or(Denial::InvalidPolicy)?)?;
    if !name.eq_ignore_ascii_case("p") {
        return Err(Denial::InvalidPolicy);
    }
    let mut policy = Policy {
        p: disposition(value)?,
        sp: None,
        pct: 100,
        aspf: Alignment::Relaxed,
        adkim: Alignment::Relaxed,
    };
    // Bounded borrowed names cover unknown extensions as well as known tags.
    let mut seen = [""; MAX_TAGS - 2];
    for (index, field) in fields.enumerate() {
        let (key, value) = tag(field)?;
        if key.eq_ignore_ascii_case("v")
            || key.eq_ignore_ascii_case("p")
            || seen.iter().any(|name| name.eq_ignore_ascii_case(key))
        {
            return Err(Denial::DuplicateTag);
        }
        *seen.get_mut(index).ok_or(Denial::InvalidPolicy)? = key;
        if key.eq_ignore_ascii_case("sp") {
            policy.sp = Some(disposition(value)?);
        } else if key.eq_ignore_ascii_case("aspf") {
            policy.aspf = alignment(value)?;
        } else if key.eq_ignore_ascii_case("adkim") {
            policy.adkim = alignment(value)?;
        } else if key.eq_ignore_ascii_case("pct") {
            if value.len() > 3 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Denial::InvalidPolicy);
            }
            policy.pct = value.parse().map_err(|_| Denial::InvalidPolicy)?;
        }
    }
    policy.validate()?;
    Ok(policy)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Alignment::{Relaxed, Strict};
    use Disposition::{Quarantine, Reject};

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_id: 2,
        generation: Generation(3),
    };
    const MINIMUM: Policy = Policy {
        p: Disposition::None,
        sp: None,
        pct: 0,
        aspf: Relaxed,
        adkim: Relaxed,
    };
    const STRONG: &str = "v=DMARC1; p=reject; aspf=s; adkim=s";
    const WEAK: &str = "v=DMARC1; p=none; pct=0";

    fn live<'a>(policy: &'a [&'a str]) -> Live<'a> {
        Live {
            binding: BINDING,
            state: State::Active,
            policy,
        }
    }

    #[test]
    fn defaults_and_case_insensitive_tags_preserve_independent_modes() {
        assert_eq!(
            discover(&["other=unrelated", "v=DMARC1; p=none;"]),
            Ok(Policy {
                pct: 100,
                ..MINIMUM
            })
        );
        for (tags, aspf, adkim) in [
            ("aspf=S", Strict, Relaxed),
            ("ADKIM = s", Relaxed, Strict),
            ("ASPf=r; adkim=R", Relaxed, Relaxed),
            ("Aspf=s; ADKIM=S", Strict, Strict),
        ] {
            let txt =
                format!(" V = DMARC1 ; P=Quarantine; Sp=REJECT; {tags}; PCT=007; x_test=a=b; ");
            assert_eq!(
                discover(&[&txt]),
                Ok(Policy {
                    p: Quarantine,
                    sp: Some(Reject),
                    pct: 7,
                    aspf,
                    adkim,
                })
            );
        }
    }

    #[test]
    fn refuses_missing_ambiguous_and_malformed_records() {
        assert_eq!(discover(&[]), Err(Denial::InvalidPolicy));
        for invalid in [
            "",
            "v=DMARC1",
            "p=reject; v=DMARC1",
            "v=dmarc1;p=none",
            "v=DMARC10;p=reject",
            "v=DMARC1; sp=reject; p=none",
            "v=DMARC1;p=",
            "v=DMARC1;p=discard",
            "v=DMARC1;p=none;;",
            "v=DMARC1;p=none;sp=",
            "v=DMARC1;p=none;sp=x",
            "v=DMARC1;p=none;aspf=strict",
            "v=DMARC1;p=none;adkim=x",
            "v=DMARC1;p=none;adkim=s=r",
            "v=DMARC1;p=none;malformed",
            "v=DMARC1;p=none;1x=y",
            "v=DMARC1;p=none;rua= ",
        ] {
            assert_eq!(discover(&[invalid]), Err(Denial::InvalidPolicy));
        }
        for second in [STRONG, WEAK, " V = DMARC1 ; p=invalid", "v=DMARC1;"] {
            assert_eq!(
                discover(&[STRONG, "unrelated", second]),
                Err(Denial::MultipleRecords)
            );
        }
        for duplicate in [
            "V=DMARC1",
            " P =reject",
            "sp=none; SP=reject",
            "pct=0;Pct=100",
            "aspf=s;ASPF=s",
            "adkim=r; AdKim=s",
            "rua=x; RUA=y",
            "x_ext=x; X_Ext=y",
        ] {
            let txt = format!("v=DMARC1;p=none;{duplicate}");
            assert_eq!(discover(&[&txt]), Err(Denial::DuplicateTag));
        }
    }

    #[test]
    fn pct_is_bounded_decimal_and_never_clamped() {
        for pct in 0..=100 {
            let txt = format!("v=DMARC1;p=none;pct={pct}");
            assert_eq!(discover(&[&txt]), Ok(Policy { pct, ..MINIMUM }));
        }
        for bad in [
            "",
            "-0",
            "-1",
            "+1",
            "0.5",
            "1 0",
            "100%",
            "101",
            "256",
            "0001",
            "99999999999999999999",
        ] {
            let txt = format!("v=DMARC1;p=reject;pct={bad}");
            assert_eq!(discover(&[&txt]), Err(Denial::InvalidPolicy));
        }
        for pct in [i64::MIN, -1, 101, i64::MAX] {
            assert_eq!(
                Guard::new(BINDING, Policy { pct, ..MINIMUM }, 0).err(),
                Some(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn each_minimum_is_independent_and_failure_is_atomic() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, MINIMUM, 0)?;
        assert_eq!(guard.admit(live(&[WEAK]), 0)?, MINIMUM);
        let first = "v=DMARC1;p=quarantine;sp=reject;pct=75;aspf=s;adkim=s";
        let held = guard.admit(live(&[first]), 1)?;
        for weaker in [
            "v=DMARC1;p=none;sp=reject;aspf=s;adkim=s",
            "v=DMARC1;p=quarantine;aspf=s;adkim=s",
            "v=DMARC1;p=quarantine;sp=quarantine;aspf=s;adkim=s",
            "v=DMARC1;p=reject;pct=74;aspf=s;adkim=s",
            "v=DMARC1;p=reject;aspf=r;adkim=s",
            "v=DMARC1;p=reject;aspf=s",
        ] {
            assert_eq!(guard.admit(live(&[weaker]), 99), Err(Denial::Downgrade));
            assert_eq!((guard.held_floor, guard.last_now), (held, 1));
        }
        assert_eq!(guard.admit(live(&[first]), 1)?, held);
        let upgraded = guard.admit(live(&[STRONG]), 2)?;
        assert_eq!(upgraded.sp, None);
        assert_eq!(upgraded.effective_sp(), Reject);
        assert_eq!(guard.admit(live(&[first]), 3), Err(Denial::Downgrade));
        Ok(())
    }

    #[test]
    fn tightening_one_alignment_cannot_replace_the_other() -> Result<(), Denial> {
        let spf = "v=DMARC1;p=reject;aspf=s";
        let dkim = "v=DMARC1;p=reject;adkim=s";
        for (first, swapped) in [(spf, dkim), (dkim, spf)] {
            let mut guard = Guard::new(BINDING, MINIMUM, 0)?;
            let held = guard.admit(live(&[first]), 1)?;
            assert_eq!(guard.admit(live(&[swapped]), 2), Err(Denial::Downgrade));
            assert_eq!(guard.admit(live(&[first]), 2)?, held);
            guard.admit(live(&[STRONG]), 3)?;
            assert_eq!(guard.admit(live(&[first]), 4), Err(Denial::Downgrade));
        }
        Ok(())
    }

    #[test]
    fn inherited_floor_applies_from_enrollment() -> Result<(), Denial> {
        let floor = Policy {
            p: Quarantine,
            sp: Some(Reject),
            ..MINIMUM
        };
        let mut guard = Guard::new(BINDING, floor, 0)?;
        assert_eq!(
            guard.admit(live(&["v=DMARC1;p=quarantine"]), 1),
            Err(Denial::Downgrade)
        );
        assert_eq!(
            guard.admit(live(&["v=DMARC1;p=reject"]), 1)?.effective_sp(),
            Reject
        );
        for txt in [
            "v=DMARC1;p=reject;sp=quarantine",
            "v=DMARC1;p=quarantine;sp=none",
        ] {
            assert_eq!(discover(&[txt]), Err(Denial::InvalidPolicy));
        }
        assert_eq!(
            Guard::new(
                BINDING,
                Policy {
                    p: Reject,
                    sp: Some(Quarantine),
                    ..MINIMUM
                },
                0
            )
            .err(),
            Some(Denial::InvalidPolicy)
        );
        Ok(())
    }

    #[test]
    fn invalid_policy_or_clock_cannot_poison_a_later_admission() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, MINIMUM, 5)?;
        for now in [-1, i64::MIN, i64::MAX] {
            assert_eq!(
                Guard::new(BINDING, MINIMUM, now).err(),
                Some(Denial::InvalidClock)
            );
            assert_eq!(guard.admit(live(&[STRONG]), now), Err(Denial::InvalidClock));
        }
        assert_eq!(guard.admit(live(&[]), 4), Err(Denial::ClockRegression));
        assert_eq!(
            guard.admit(live(&["v=DMARC1;p=reject;aspf=s;pct=101"]), 100),
            Err(Denial::InvalidPolicy)
        );
        assert_eq!(
            guard.admit(live(&[STRONG, STRONG]), 100),
            Err(Denial::MultipleRecords)
        );
        assert_eq!((guard.last_now, guard.held_floor), (5, MINIMUM));
        assert_eq!(guard.admit(live(&[WEAK]), 6)?, MINIMUM);
        Ok(())
    }

    #[test]
    fn binding_precedes_terminal_state_which_precedes_clock_and_policy() -> Result<(), Denial> {
        let foreign = [
            Binding {
                tenant_id: 4,
                ..BINDING
            },
            Binding {
                domain_id: 4,
                ..BINDING
            },
            Binding {
                generation: Generation(4),
                ..BINDING
            },
        ];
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
            assert_eq!(
                Guard::new(binding, MINIMUM, -1).err(),
                Some(Denial::InvalidBinding)
            );
        }
        for (state, reason) in [
            (State::Disabled, Denial::Disabled),
            (State::Revoked, Denial::Revoked),
        ] {
            let mut guard = Guard::new(BINDING, MINIMUM, 5)?;
            for binding in foreign {
                assert_eq!(guard.observe(binding, state), Err(Denial::InvalidBinding));
            }
            guard.observe(BINDING, State::Active)?;
            assert_eq!(
                guard.admit(Live { state, ..live(&[]) }, i64::MAX),
                Err(reason)
            );
            assert_eq!(guard.admit(live(&[STRONG]), 6), Err(reason));
            for binding in foreign {
                assert_eq!(
                    guard.observe(binding, State::Active),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!((guard.last_now, guard.held_floor), (5, MINIMUM));
            let mut other = Guard::new(BINDING, MINIMUM, 0)?;
            assert_eq!(other.observe(BINDING, state), Err(reason));
            assert_eq!(other.admit(live(&[]), -1), Err(reason));
        }
        Ok(())
    }

    #[test]
    fn rejects_controls_and_invisibles_even_outside_enforcement_tags() {
        for c in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{2028}',
            '\u{202e}',
            '\u{2066}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ]) {
            let txt = format!("{STRONG};rua=mailto:report@example.test{c}");
            assert_eq!(discover(&[&txt]), Err(Denial::InvalidPolicy));
            assert_eq!(
                discover(&[STRONG, &format!("{c}other")]),
                Err(Denial::InvalidPolicy)
            );
        }
    }

    #[test]
    fn reporting_data_is_never_returned_or_echoed() {
        let txt = format!("{WEAK};rua=mailto:report@example.test;ruf=https://other.test/private");
        assert_eq!(discover(&[&txt]), Ok(MINIMUM));
        let invalid = format!("{txt}; PCT=1");
        assert_eq!(format!("{:?}", discover(&[&invalid])), "Err(DuplicateTag)");
    }

    #[test]
    fn bounded_answers_and_tag_tables_are_never_truncated() {
        let mut txt = format!("{STRONG:<MAX_RECORD_BYTES$}");
        assert!(discover(&[&txt]).is_ok());
        txt.push(' ');
        assert_eq!(discover(&[&txt]), Err(Denial::InvalidPolicy));
        let mut records = vec!["other"; MAX_RECORDS - 1];
        records.push(STRONG);
        assert!(discover(&records).is_ok());
        records.push("other");
        assert_eq!(discover(&records), Err(Denial::InvalidPolicy));
        let mut txt = String::from("v=DMARC1;p=none");
        for i in 2..MAX_TAGS {
            txt.push_str(&format!(";x{i}=ok"));
        }
        assert!(discover(&[&txt]).is_ok());
        txt.push_str(";extra=ok");
        assert_eq!(discover(&[&txt]), Err(Denial::InvalidPolicy));
    }
}

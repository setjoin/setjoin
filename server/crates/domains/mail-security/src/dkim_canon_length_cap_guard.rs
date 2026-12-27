//! RFC 6376 signature policy for a trusted local domain. Serialize checks and
//! status changes per binding and preserve terminal status and floors across
//! restarts. The sender's d= and s= never select the local policy.
//!
//! Check all signatures before DNS or hashing. Admission still requires key,
//! body hash and signature verification on the same original message.
#![forbid(unsafe_code)]

use crate::dkim_body_hash_cap_guard as dkim;
use crate::dkim_canon_abuse_guard::{MAX_FIELDS, MAX_HEADER_BLOCK_BYTES, MAX_HEADER_BYTES};
pub use crate::dkim_header_oversign_guard::MAX_H_ENTRIES;
use crate::dkim_key_length_floor_guard::Scope;
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;

const REQUIRED: [&str; 5] = ["From", "Subject", "Date", "MIME-Version", "Content-Type"];

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub domain_id: i64,
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub enum State {
    Active,
    Quarantined,
    Disabled,
    Revoked,
}

/// Fresh evidence from the local policy authority, independent of mail.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Forbid any l=. Otherwise only a nonzero exact canonical length is eligible.
    pub strict: bool,
    /// Require explicit relaxed canonicalization of both headers and body.
    pub require_relaxed: bool,
    /// Per signature, including duplicates, oversigning and extension fields.
    pub max_h_entries: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            strict: true,
            require_relaxed: true,
            max_h_entries: MAX_H_ENTRIES,
        }
    }
}

impl Policy {
    fn validate(self, ceiling: usize) -> Result<(), Denial> {
        if !(REQUIRED.len()..=ceiling).contains(&self.max_h_entries) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidScope,
    Disabled,
    Revoked,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    HeaderLimit,
    InvalidHeader,
    Capacity,
    MissingRequiredHeader,
    UnsignedHeader,
    BodyLengthForbidden,
    CanonicalizationDowngrade,
    Signature(dkim::Denial),
}

pub struct Guard {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: Policy,
    last_now: i64,
}

impl Guard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(MAX_H_ENTRIES)?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy,
            last_now: 0,
        })
    }

    /// Feed trusted events even without a request, policy, principal or clock.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        if let Some(reason) = self.terminal {
            return Err(reason);
        }
        let reason = match state {
            State::Active => return Ok(()),
            State::Quarantined => return Err(Denial::Quarantined),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Supply trusted Unix seconds, every unfolded field in wire order
    /// (including duplicates) and the complete undecoded body. Never retry
    /// with a subset. A weaker policy requires a new generation.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        now: i64,
        headers: &[(&str, &str)],
        body: &[u8],
    ) -> Result<(), Denial> {
        self.admit(live, now, |tenant| {
            Scope::require_direct_user(user, tenant).is_ok()
        })?;
        check_message(self.held_floor, now, headers, body)
    }

    fn admit(
        &mut self,
        live: Live,
        now: i64,
        require_direct_user: impl FnOnce(i64) -> bool,
    ) -> Result<(), Denial> {
        self.observe(live.binding, live.state)?;
        if !require_direct_user(self.binding.tenant_id) {
            return Err(Denial::InvalidScope);
        }
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        live.policy.validate(self.held_floor.max_h_entries)?;
        if (self.held_floor.strict && !live.policy.strict)
            || (self.held_floor.require_relaxed && !live.policy.require_relaxed)
        {
            return Err(Denial::InvalidPolicy);
        }
        // A rejected message cannot undo trusted policy or clock updates.
        self.held_floor = live.policy;
        self.last_now = now;
        Ok(())
    }
}

#[derive(Default)]
struct Counts([usize; REQUIRED.len()]);

impl Counts {
    fn record(&mut self, name: &str) -> Result<(), Denial> {
        if name.len() > 998 {
            return Err(Denial::HeaderLimit);
        }
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_graphic() && b != b':') {
            return Err(Denial::InvalidHeader);
        }
        for (field, count) in REQUIRED.iter().zip(&mut self.0) {
            if name.eq_ignore_ascii_case(field) {
                *count = count.checked_add(1).ok_or(Denial::HeaderLimit)?;
            }
        }
        Ok(())
    }

    fn check_signed(&self, h: &str, cap: usize) -> Result<(), Denial> {
        let mut signed = Self::default();
        for (index, entry) in h.split(':').enumerate() {
            if index >= cap {
                return Err(Denial::HeaderLimit);
            }
            signed.record(entry.trim_matches([' ', '\t']))?;
        }
        // Each h= entry covers at most one occurrence, from the bottom up.
        if self.0.iter().zip(signed.0).any(|(&actual, n)| n < actual) {
            return Err(Denial::UnsignedHeader);
        }
        Ok(())
    }
}

fn check_message(
    policy: Policy,
    now: i64,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(), Denial> {
    if headers.len() > MAX_FIELDS {
        return Err(Denial::HeaderLimit);
    }
    let limits = dkim::Policy {
        // Even outside strict mode an explicit length must cover the body.
        reject_partial: true,
        ..dkim::Policy::default()
    };
    let mut signatures = Vec::new();
    signatures
        .try_reserve_exact(limits.max_signatures)
        .map_err(|_| Denial::Capacity)?;
    let mut actual = Counts::default();
    let mut remaining = MAX_HEADER_BLOCK_BYTES;
    for &(name, value) in headers {
        remaining = remaining
            .checked_sub(name.len())
            .and_then(|n| n.checked_sub(value.len()))
            .and_then(|n| n.checked_sub(3)) // colon and CRLF
            .filter(|_| value.len() <= MAX_HEADER_BYTES)
            .ok_or(Denial::HeaderLimit)?;
        actual.record(name)?;
        if name.eq_ignore_ascii_case("DKIM-Signature") {
            if signatures.len() >= limits.max_signatures {
                return Err(Denial::Signature(dkim::Denial::TooManySignatures));
            }
            signatures.push(value);
        } else if !safe_value(value) {
            return Err(Denial::InvalidHeader);
        }
    }
    if actual.0.contains(&0) {
        return Err(Denial::MissingRequiredHeader);
    }
    for &signature in &signatures {
        check_tags(policy, &actual, signature)?;
    }
    // The shared parser checks uniqueness, owner, algorithms, times and l=
    // against canonical octets, caching both lengths over the entire batch.
    dkim::preflight(limits, now, &signatures, body).map_err(Denial::Signature)?;
    Ok(())
}

fn check_tags(policy: Policy, actual: &Counts, signature: &str) -> Result<(), Denial> {
    if !signature.bytes().all(|b| matches!(b, b'\t' | b' '..=b'~')) {
        return Err(Denial::InvalidHeader);
    }
    let mut relaxed = false;
    for (index, pair) in signature.trim_ascii().split_terminator(';').enumerate() {
        let (key, value) = pair.split_once('=').ok_or(Denial::InvalidHeader)?;
        let key = key.trim_ascii();
        if index == 0 && key != "v" {
            return Err(Denial::InvalidHeader);
        }
        match key {
            "l" if policy.strict => return Err(Denial::BodyLengthForbidden),
            "h" => actual.check_signed(value, policy.max_h_entries)?,
            "c" => {
                // Omitted c= means simple/simple. A lone algorithm leaves
                // the body at simple, even for c=relaxed.
                relaxed = value.split_once('/').is_some_and(|(header, body)| {
                    header.trim_ascii() == "relaxed" && body.trim_ascii() == "relaxed"
                });
            }
            // The shared base64 decoder enforces padding and decoded sizes.
            "bh" | "b"
                if value
                    .bytes()
                    .all(|b| matches!(b, b'A' | b'=' | b' ' | b'\t')) =>
            {
                return Err(Denial::InvalidHeader);
            }
            _ => {}
        }
    }
    if policy.require_relaxed && !relaxed {
        return Err(Denial::CanonicalizationDowngrade);
    }
    Ok(())
}

fn safe_value(value: &str) -> bool {
    !value.chars().any(|c| {
        (c.is_control() && c != '\t')
            || (!c.is_ascii() && c.is_whitespace())
            || matches!(c,
                '\u{00ad}' | '\u{034f}' | '\u{0600}'..='\u{0605}' | '\u{061c}'
                | '\u{06dd}' | '\u{070f}' | '\u{0890}'..='\u{0891}' | '\u{08e2}'
                | '\u{115f}' | '\u{1160}' | '\u{17b4}'..='\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{3164}'
                | '\u{fe00}'..='\u{fe0f}' | '\u{feff}' | '\u{ffa0}' | '\u{fff9}'..='\u{fffb}'
                | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}'
                | '\u{1bca0}'..='\u{1bca3}' | '\u{1d173}'..='\u{1d17a}'
                | '\u{e0000}'..='\u{e0fff}'
            )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_id: 2,
        generation: Generation(3),
    };
    const BASE: Policy = Policy {
        strict: false,
        require_relaxed: false,
        max_h_entries: 8,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: BASE,
    };
    const H: &str = "fRoM:\tSubject :DATE:mime-version:Content-Type";
    const RELAXED: &str = "c=relaxed\t/ relaxed;";
    const SIG: &str = "DKIM-Signature";
    const FIELDS: [(&str, &str); 5] = [
        ("From", "Alice <alice@example.test>"),
        ("Subject", "Hello\t世界"),
        ("Date", "Mon, 1 Jun 2026 01:02:03 +0000"),
        ("MIME-Version", "1.0"),
        ("Content-Type", "text/plain"),
    ];

    fn signature(h: &str, extra: &str) -> String {
        let bh = STANDARD.encode([1; 32]);
        let b = STANDARD.encode([2; 64]);
        format!("v=1; a=ed25519-sha256; d=example.test; s=private; h={h}; bh={bh}; b={b}; {extra}")
    }

    fn one(policy: Policy, h: &str, extra: &str, body: &[u8]) -> Result<(), Denial> {
        let sig = signature(h, extra);
        let mut fields = FIELDS.to_vec();
        fields.push((SIG, &sig));
        check_message(policy, 0, &fields, body)
    }

    #[test]
    fn strict_refuses_even_exact_lengths_and_zero() {
        let policy = Policy::default();
        assert_eq!(one(policy, H, RELAXED, b"ok\r\n"), Ok(()));
        for length in ["0", "1", "0004", "5", ""] {
            let tags = format!("{RELAXED}\tl \t= {length};");
            assert_eq!(one(policy, H, &tags, b"ok\r\n"), Err(BodyLengthForbidden));
        }
    }

    #[test]
    fn exact_lengths_use_canonical_octets_and_never_a_prefix() {
        // Relaxed "a b\r\n" is five octets. Simple retains the extra WSP.
        let body = b"a \tb \r\n\r\n";
        for (canon, length) in [("relaxed/relaxed", 5), ("relaxed", 7), ("simple/simple", 7)] {
            let tags = format!("c={canon};l=00{length}");
            assert_eq!(one(BASE, H, &tags, body), Ok(()));
            assert_eq!(
                one(BASE, H, &tags, b"a \tb \r\n\r\nappended"),
                Err(Signature(dkim::Denial::PartialBody))
            );
        }
        assert_eq!(one(BASE, H, "l=2", b""), Ok(()));
        assert_eq!(one(BASE, H, "l=4", "é".as_bytes()), Ok(()));
        assert_eq!(
            one(BASE, H, "c=relaxed/relaxed;l=0", b""),
            Err(Signature(dkim::Denial::PartialBody))
        );
        for length in ["+4", "-1", "4 0", "5", "18446744073709551616"] {
            assert_eq!(
                one(BASE, H, &format!("l={length}"), b"ok"),
                Err(Signature(dkim::Denial::InvalidBodyLength))
            );
        }
        let too_long = format!("l={}4", "0".repeat(76));
        assert!(one(BASE, H, &too_long, b"ok").is_err());
        assert!(one(BASE, H, "", b"ok\rbad").is_err());
    }

    #[test]
    fn both_components_must_meet_the_floor_and_tags_must_be_unique() {
        for c in [
            "",
            "c=simple",
            "c=simple/simple",
            "c=relaxed",
            "c=simple/relaxed",
            "c=relaxed/simple",
        ] {
            assert_eq!(
                one(Policy::default(), H, c, b""),
                Err(CanonicalizationDowngrade)
            );
            assert_eq!(one(BASE, H, c, b""), Ok(()));
        }
        for extra in [
            "c=relaxed/relaxed/simple",
            "c=unknown",
            "c=relaxed;c=relaxed/relaxed",
            "L=0",
            "l=4;l=4",
            "h=From",
            "H=from",
            "b=AAA=",
            "c=relaxed;;",
        ] {
            assert!(one(BASE, H, extra, b"ok").is_err());
        }
    }

    #[test]
    fn a_good_signature_cannot_hide_a_second_weak_one() {
        let good = signature(H, RELAXED);
        let strict = Policy::default();
        let mut fields = FIELDS.to_vec();
        assert_eq!(
            check_message(strict, 0, &fields, b"ok"),
            Err(Signature(dkim::Denial::NoSignatures))
        );
        for (tags, denial) in [
            ("c=simple/simple", CanonicalizationDowngrade),
            ("c=relaxed/relaxed; l=1", BodyLengthForbidden),
        ] {
            let weak = signature(H, tags);
            for pair in [(&good, &weak), (&weak, &good)] {
                let mut batch = fields.clone();
                batch.extend([(SIG, pair.0.as_str()), (SIG, pair.1.as_str())]);
                assert_eq!(check_message(strict, 0, &batch, b"ok"), Err(denial));
            }
        }
        for _ in 0..dkim::Policy::default().max_signatures {
            fields.push((SIG, &good));
        }
        assert_eq!(check_message(strict, 0, &fields, b"ok"), Ok(()));
        fields.push((SIG, &good));
        assert_eq!(
            check_message(strict, 0, &fields, b"ok"),
            Err(Signature(dkim::Denial::TooManySignatures))
        );
    }

    #[test]
    fn every_required_occurrence_must_exist_and_be_covered_per_signature() {
        let good = signature(H, RELAXED);
        for field in REQUIRED {
            let others: Vec<_> = REQUIRED.iter().copied().filter(|&n| n != field).collect();
            let short = signature(&others.join(":"), RELAXED);
            let mut headers = FIELDS.to_vec();
            headers.push((SIG, &good));
            headers.push(("dkim-signature", &short));
            assert_eq!(check_message(BASE, 0, &headers, b""), Err(UnsignedHeader));
            headers.pop();
            headers.retain(|&(n, _)| n != field);
            assert_eq!(
                check_message(BASE, 0, &headers, b""),
                Err(MissingRequiredHeader)
            );

            let mut repeated = FIELDS.to_vec();
            repeated.push((field, "duplicate"));
            repeated.push((SIG, &good));
            assert_eq!(check_message(BASE, 0, &repeated, b""), Err(UnsignedHeader));
            let covered = signature(&format!("{H}:{field}"), RELAXED);
            repeated.pop();
            repeated.push((SIG, &covered));
            assert_eq!(check_message(BASE, 0, &repeated, b""), Ok(()));
        }
    }

    #[test]
    fn all_h_entries_consume_capacity_and_malformed_fields_fail_closed() {
        let five = Policy {
            max_h_entries: 5,
            ..BASE
        };
        assert_eq!(one(five, H, "", b""), Ok(()));
        for name in ["X-Extra", "From", "Subject"] {
            assert_eq!(one(five, &format!("{H}:{name}"), "", b""), Err(HeaderLimit));
        }
        let max = format!("{H}{}", ":x".repeat(MAX_H_ENTRIES - REQUIRED.len()));
        assert_eq!(one(Policy::default(), &max, RELAXED, b""), Ok(()));
        assert_eq!(
            one(Policy::default(), &format!("{max}:x"), RELAXED, b""),
            Err(HeaderLimit)
        );
        for bad in ["", " ", "a b", "f\trom", "\t", "X:"] {
            assert_eq!(
                one(BASE, &format!("{H}:{bad}"), "", b""),
                Err(InvalidHeader)
            );
        }
        assert_eq!(
            one(BASE, H, &" ".repeat(MAX_HEADER_BYTES), b""),
            Err(HeaderLimit)
        );
        assert_eq!(
            check_message(BASE, 0, &vec![("X", ""); MAX_FIELDS + 1], b""),
            Err(HeaderLimit)
        );
        let value = "x".repeat(MAX_HEADER_BYTES);
        let large = vec![("X", value.as_str()); MAX_HEADER_BLOCK_BYTES / MAX_HEADER_BYTES];
        assert_eq!(check_message(BASE, 0, &large, b""), Err(HeaderLimit));
    }

    #[test]
    fn reject_controls_and_invisibles_before_trimming() {
        let good = signature(H, RELAXED);
        for c in [
            '\0',
            '\r',
            '\n',
            '\u{b}',
            '\u{c}',
            '\u{1f}',
            '\u{7f}',
            '\u{85}',
            '\u{9f}',
            '\u{a0}',
            '\u{34f}',
            '\u{61c}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2066}',
            '\u{3000}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{feff}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            let bad = format!("X{c}");
            for field in [(bad.as_str(), "value"), ("X", bad.as_str())] {
                let mut headers = FIELDS.to_vec();
                headers.extend([(SIG, good.as_str()), field]);
                assert_eq!(check_message(BASE, 0, &headers, b""), Err(InvalidHeader));
            }
            assert_eq!(one(BASE, &format!("{H}{c}"), "", b""), Err(InvalidHeader));
        }
    }

    #[test]
    fn only_matching_terminal_evidence_can_set_or_read_the_latch() -> Result<(), Denial> {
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
            assert_eq!(Guard::new(binding, BASE).err(), Some(InvalidBinding));
        }
        for (state, reason) in [(State::Disabled, Disabled), (State::Revoked, Revoked)] {
            let mut guard = Guard::new(BINDING, BASE)?;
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
            for binding in foreign {
                assert_eq!(guard.observe(binding, state), Err(InvalidBinding));
            }
            assert_eq!(guard.observe(BINDING, State::Quarantined), Err(Quarantined));
            guard.admit(LIVE, 1, |tenant| tenant == BINDING.tenant_id)?;
            let bad = Live {
                state,
                policy: Policy {
                    max_h_entries: usize::MAX,
                    ..BASE
                },
                ..LIVE
            };
            assert_eq!(guard.admit(bad, -1, |_| false), Err(reason));
            for binding in foreign {
                assert_eq!(guard.observe(binding, State::Active), Err(InvalidBinding));
            }
            assert_eq!(guard.observe(BINDING, State::Quarantined), Err(reason));
            assert_eq!(guard.admit(LIVE, i64::MAX, |_| true), Err(reason));
            assert_eq!(guard.admit(LIVE, 2, |_| true), Err(reason));
            assert_eq!(guard.last_now, 1);
        }
        Ok(())
    }

    #[test]
    fn policy_and_clock_floors_advance_together_only_on_valid_authority() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, BASE)?;
        let tight = Policy {
            max_h_entries: 5,
            ..Policy::default()
        };
        let live = Live {
            policy: tight,
            ..LIVE
        };
        for cap in [0, 4, MAX_H_ENTRIES + 1, usize::MAX] {
            let policy = Policy {
                max_h_entries: cap,
                ..tight
            };
            assert_eq!(Guard::new(BINDING, policy).err(), Some(InvalidPolicy));
            assert_eq!(
                guard.admit(Live { policy, ..LIVE }, 200, |_| true),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(guard.admit(live, now, |_| true), Err(InvalidClock));
        }
        assert_eq!(guard.admit(live, 200, |_| false), Err(InvalidScope));
        assert_eq!(guard.held_floor, BASE);
        guard.admit(LIVE, 0, |_| true)?;
        guard.admit(live, 10, |_| true)?;
        for policy in [
            Policy {
                strict: false,
                ..tight
            },
            Policy {
                require_relaxed: false,
                ..tight
            },
            Policy {
                max_h_entries: 6,
                ..tight
            },
        ] {
            assert_eq!(
                guard.admit(Live { policy, ..LIVE }, 200, |_| true),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(guard.admit(live, 9, |_| true), Err(ClockRegression));
        assert_eq!(guard.held_floor, tight);
        guard.admit(live, 10, |_| true)
    }

    #[test]
    fn errors_never_include_mail_or_owner_values() {
        let denial = one(BASE, H, "l=1", b"private body");
        assert_eq!(format!("{denial:?}"), "Err(Signature(PartialBody))");
    }
}

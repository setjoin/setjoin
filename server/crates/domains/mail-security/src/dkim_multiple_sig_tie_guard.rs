//! RFC 6376 multi-signature admission and strict author alignment. Keep one
//! guard per local binding, serialize observations and checks, and preserve
//! terminal decisions and policy and clock floors across restarts.
//!
//! The local binding is independent of the sender. Count every signature,
//! including duplicates and third parties, before any DNS or verification.
//! Never retry a rejected message with a subset of its fields.
#![forbid(unsafe_code)]

use crate::dkim_body_hash_cap_guard as dkim;
pub use crate::dkim_canon_length_cap_guard::{Binding, State};
use crate::dkim_key_length_floor_guard::{Owner, Scope};
pub use dkim::{VerificationKey, MAX_SIGNATURES};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::Generation;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// May only decrease within a generation.
    pub max_signatures: usize,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_signatures: dkim::Policy::default().max_signatures,
        }
    }
}

impl Policy {
    fn validate(self, ceiling: usize) -> Result<(), Denial> {
        if !(1..=ceiling).contains(&self.max_signatures) {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

/// Fresh evidence from the local policy authority.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// All inputs must come from the same original message.
pub struct Message<'a> {
    /// One list of parsed author domains per RFC 5322 From field. Preserve
    /// empty fields and duplicates. Reject address parse errors upstream.
    pub from_headers: &'a [&'a [&'a str]],
    /// Every unfolded DKIM-Signature value in wire order, even malformed ones.
    pub signatures: &'a [&'a str],
    /// Complete undecoded message body.
    pub body: &'a [u8],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    InvalidScope,
    InvalidClock,
    ClockRegression,
    InvalidPolicy,
    Disabled,
    Revoked,
    Quarantined,
    InvalidFrom,
    Signature(dkim::Denial),
    NoAlignedSignature,
    AlignedVerificationFailed,
}

/// Zero-based position in the complete signature list. No sender data.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[must_use]
pub struct Decision {
    pub signature_index: usize,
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
        policy.validate(MAX_SIGNATURES)?;
        Ok(Self {
            binding,
            terminal: None,
            held_floor: policy,
            last_now: 0,
        })
    }

    /// Supply trusted status changes even without a request, policy or clock.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let reason = match (self.terminal, state) {
            (Some(Denial::Revoked), _) | (_, State::Revoked) => Denial::Revoked,
            (Some(reason), _) => return Err(reason),
            (None, State::Disabled) => Denial::Disabled,
            (None, State::Quarantined) => return Err(Denial::Quarantined),
            (None, State::Active) => return Ok(()),
        };
        self.terminal = Some(reason);
        Err(reason)
    }

    /// Use trusted Unix seconds. The receiver's verifier must return a key
    /// only after validating that exact signature, key and body hash against
    /// the original wire bytes. Never trust inbound Authentication-Results.
    /// Each callback receives the original signature index, at most once.
    pub fn check(
        &mut self,
        live: Live,
        user: &UserPrincipal,
        now: i64,
        message: Message<'_>,
        verify: impl FnMut(usize) -> Option<VerificationKey>,
    ) -> Result<Decision, Denial> {
        self.admit(live, now, |tenant| {
            Scope::require_direct_user(user, tenant).is_ok()
        })?;
        select(self.held_floor, now, message, verify)
    }

    fn admit(
        &mut self,
        live: Live,
        now: i64,
        require_direct_user: impl FnOnce(i64) -> bool,
    ) -> Result<(), Denial> {
        let quarantined = match self.observe(live.binding, live.state) {
            Ok(()) => false,
            Err(Denial::Quarantined) => true,
            Err(reason) => return Err(reason),
        };
        if !require_direct_user(self.binding.tenant_id) {
            return Err(Denial::InvalidScope);
        }
        if quarantined {
            return Err(Denial::Quarantined);
        }
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        live.policy.validate(self.held_floor.max_signatures)?;
        // Only trusted, valid updates survive a subsequent message denial.
        self.held_floor = live.policy;
        self.last_now = now;
        Ok(())
    }
}

fn select(
    policy: Policy,
    now: i64,
    message: Message<'_>,
    mut verify: impl FnMut(usize) -> Option<VerificationKey>,
) -> Result<Decision, Denial> {
    let &[&[author]] = message.from_headers else {
        return Err(Denial::InvalidFrom);
    };
    // An aligned author must have room for at least a one-byte selector.
    Owner::new(author, "s").map_err(|_| Denial::InvalidFrom)?;

    // Preflight checks the entire count before inspecting any signature,
    // uses try_reserve_exact for the bounded plan and charges body work per
    // field. It rejects duplicate tags (including a=, c= and h=), aliases,
    // non-ASCII bytes and controls other than unfolded horizontal tabs.
    let limits = dkim::Policy {
        max_signatures: policy.max_signatures,
        ..dkim::Policy::default()
    };
    let plan = dkim::preflight(limits, now, message.signatures, message.body)
        .map_err(Denial::Signature)?;
    for (candidate, header) in plan.iter().zip(message.signatures) {
        Owner::new(candidate.domain(), candidate.selector())
            .map_err(|_| Denial::Signature(dkim::Denial::InvalidSelector))?;
        check_tags(header)?;
    }

    // Third parties consume budget but can never authenticate the author.
    // Among independent aligned signatures the first verified one wins.
    let mut failure = Denial::NoAlignedSignature;
    for (signature_index, candidate) in plan.iter().enumerate() {
        if !candidate.domain().eq_ignore_ascii_case(author) {
            continue;
        }
        failure = Denial::AlignedVerificationFailed;
        if let Some(key) = verify(signature_index) {
            if candidate.admit_key(key) == Ok(dkim::Coverage::Full) {
                return Ok(Decision { signature_index });
            }
        }
    }
    Err(failure)
}

// The shared parser already checked tag grammar, base64 and decoded widths.
// Require v= first and reject zero digests/signatures even with embedded FWS.
fn check_tags(header: &str) -> Result<(), Denial> {
    let invalid = Denial::Signature(dkim::Denial::InvalidHeader);
    for (index, tag) in header.trim_ascii().split_terminator(';').enumerate() {
        let (name, value) = tag.split_once('=').ok_or(invalid)?;
        let name = name.trim_ascii();
        if index == 0 && name != "v" {
            return Err(invalid);
        }
        if matches!(name, "bh" | "b")
            && value
                .bytes()
                .all(|b| matches!(b, b'A' | b'=' | b' ' | b'\t'))
        {
            return Err(invalid);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine as _};
    use Denial::*;

    const BINDING: Binding = Binding {
        tenant_id: 7,
        domain_id: 11,
        generation: Generation(3),
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: Policy { max_signatures: 4 },
    };
    const ED: Option<VerificationKey> = Some(VerificationKey::Ed25519);

    fn signature(domain: &str) -> String {
        let bh = STANDARD.encode([1; 32]);
        let b = STANDARD.encode([2; 64]);
        format!(
            "v=1;\ta=ed25519-sha256; d={domain}; s=private.01; c=relaxed/simple; \
             h=From\t: Subject :from; bh={bh}; b={b};"
        )
    }

    fn message<'a>(signatures: &'a [&'a str]) -> Message<'a> {
        Message {
            from_headers: &[&["Author.test"]],
            signatures,
            body: b"private body\r\n",
        }
    }

    fn check(
        signatures: &[&str],
        verify: impl FnMut(usize) -> Option<VerificationKey>,
    ) -> Result<Decision, Denial> {
        select(LIVE.policy, 0, message(signatures), verify)
    }

    fn unexpected(_: usize) -> Option<VerificationKey> {
        panic!("verification must not run")
    }

    #[test]
    fn third_party_pass_cannot_mask_author_failure_in_either_order() {
        let author = signature("AUTHOR.test");
        for domain in [
            "relay.test",
            "sub.author.test",
            "author.test.invalid",
            "xauthor.test",
        ] {
            let other = signature(domain);
            assert_eq!(check(&[&other], unexpected), Err(NoAlignedSignature));
            let author = author.as_str();
            let other = other.as_str();
            for (list, aligned) in [([author, other], 0), ([other, author], 1)] {
                let mut calls = Vec::new();
                let result = check(&list, |index| {
                    calls.push(index);
                    (index != aligned).then_some(VerificationKey::Ed25519)
                });
                assert_eq!(result, Err(AlignedVerificationFailed));
                assert_eq!(calls, [aligned]);
                assert_eq!(
                    check(&list, |_| ED),
                    Ok(Decision {
                        signature_index: aligned
                    })
                );
            }
        }
    }

    #[test]
    fn first_independently_verified_aligned_field_wins_in_wire_order() {
        let author = signature("author.test");
        let relay = signature("relay.test");
        let list: [&str; 4] = [&author, &relay, &author, &author];
        let mut calls = Vec::new();
        let result = check(&list, |index| {
            calls.push(index);
            if index == 0 {
                Some(VerificationKey::Rsa { modulus_bits: 2048 })
            } else {
                ED
            }
        });
        assert_eq!(result, Ok(Decision { signature_index: 2 }));
        assert_eq!(calls, [0, 2]);
        assert_eq!(check(&list, |_| ED), Ok(Decision { signature_index: 0 }));
        assert_eq!(check(&list, |_| None), Err(AlignedVerificationFailed));
    }

    #[test]
    fn each_pass_requires_its_own_valid_key_time_and_full_body() {
        let rsa = signature("author.test")
            .replace("ed25519-sha256", "rsa-sha256")
            .replace(&STANDARD.encode([2; 64]), &STANDARD.encode([2; 256]));
        let key = Some(VerificationKey::Rsa { modulus_bits: 2048 });
        assert_eq!(check(&[&rsa], |_| key), Ok(Decision { signature_index: 0 }));
        assert_eq!(check(&[&rsa], |_| ED), Err(AlignedVerificationFailed));
        assert_eq!(
            check(&[&format!("{rsa} l=1;")], unexpected),
            Err(Signature(dkim::Denial::PartialBody))
        );
        let expired = format!("{rsa} x=10;");
        assert_eq!(
            select(LIVE.policy, 10, message(&[&expired]), unexpected),
            Err(Signature(dkim::Denial::Expired))
        );
    }

    #[test]
    fn enforce_total_cap_before_parsing_or_verifying_any_field() {
        let author = signature("author.test");
        let relay = signature("relay.test");
        let limit = Err(Signature(dkim::Denial::TooManySignatures));
        assert_eq!(
            check(&[], unexpected),
            Err(Signature(dkim::Denial::NoSignatures))
        );
        assert_eq!(check(&[author.as_str(); 5], unexpected), limit);
        assert_eq!(
            check(&["bad", &relay, &relay, &relay, &author], unexpected),
            limit
        );
        assert_eq!(
            check(&[&author, &relay, &relay, &relay, ""], unexpected),
            limit
        );
        let large = "x".repeat(dkim::MAX_HEADER_BYTES + 1);
        assert_eq!(
            check(&[&author, &large], unexpected),
            Err(Signature(dkim::Denial::HeaderTooLong))
        );
        let mut attempts = 0;
        let result = select(
            Policy {
                max_signatures: MAX_SIGNATURES,
            },
            0,
            message(&[author.as_str(); MAX_SIGNATURES]),
            |_| {
                attempts += 1;
                None
            },
        );
        assert_eq!(attempts, MAX_SIGNATURES);
        assert_eq!(result, Err(AlignedVerificationFailed));
    }

    #[test]
    fn duplicates_and_conflicts_in_late_signatures_reject_the_whole_batch() {
        let author = signature("author.test");
        let relay = signature("relay.test");
        for tag in [
            "a=ed25519-sha256",
            "a=rsa-sha256",
            "c=relaxed/simple",
            "c=simple",
            "h=From\t: Subject :from",
            "h=From",
            "d=author.test",
            "s=another",
        ] {
            assert_eq!(
                check(&[&author, &format!("{relay}\t{tag};")], unexpected),
                Err(Signature(dkim::Denial::DuplicateTag))
            );
        }
        for tag in ["A=rsa-sha256", "C=simple", "H=From"] {
            assert!(check(&[&author, &format!("{relay}{tag}")], unexpected).is_err());
        }
        for bad in [
            author.replace("h=From\t: Subject :from", "h=Sender"),
            author.replace("v=1;", "x_tag=1;v=1;"),
            author.replace("private.01", "bad..selector"),
            author.replace("author.test", "127.1"),
            author.replace("relaxed/simple", "relaxed/other"),
            author.replace(&STANDARD.encode([1; 32]), &STANDARD.encode([0; 32])),
            author.replace(&STANDARD.encode([2; 64]), &STANDARD.encode([0; 64])),
        ] {
            assert!(check(&[&author, &bad], unexpected).is_err());
        }
    }

    #[test]
    fn require_exactly_one_author_and_reject_invisibles_in_every_position() {
        let good = signature("author.test");
        let fields: [&str; 1] = [&good];
        let reject_from = |from_headers: &[&[&str]]| {
            let input = Message {
                from_headers,
                ..message(&fields)
            };
            assert_eq!(select(LIVE.policy, 0, input, unexpected), Err(InvalidFrom));
        };
        reject_from(&[]);
        reject_from(&[&[]]);
        reject_from(&[&["author.test"], &["author.test"]]);
        reject_from(&[&["author.test", "relay.test"]]);
        for domain in [
            "",
            "127.1",
            "0x7f000001",
            "127.0.0.1",
            "a..test",
            "author.test\t",
        ] {
            reject_from(&[&[domain]]);
        }
        for ch in [
            '\0',
            '\r',
            '\n',
            '\u{c}',
            '\u{7f}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
            '\u{202e}',
            '\u{2067}',
            '\u{3164}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{ffa0}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            reject_from(&[&[&format!("author.test{ch}")]]);
            let bad = format!("{good} ext=foo{ch}bar;");
            assert_eq!(
                check(&[&good, &bad], unexpected),
                Err(Signature(dkim::Denial::InvalidHeader))
            );
        }
    }

    #[test]
    fn binding_then_terminal_evidence_precede_all_other_checks() -> Result<(), Denial> {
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
            assert_eq!(Guard::new(binding, LIVE.policy).err(), Some(InvalidBinding));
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
                generation: Generation(4),
                ..BINDING
            },
        ];
        for (state, reason) in [(State::Disabled, Disabled), (State::Revoked, Revoked)] {
            let mut guard = Guard::new(BINDING, LIVE.policy)?;
            for binding in foreign {
                assert_eq!(guard.observe(binding, state), Err(InvalidBinding));
            }
            assert_eq!(guard.observe(BINDING, State::Quarantined), Err(Quarantined));
            guard.admit(LIVE, 1, |tenant| tenant == BINDING.tenant_id)?;
            let bad = Live {
                state,
                policy: Policy { max_signatures: 0 },
                ..LIVE
            };
            assert_eq!(guard.admit(bad, -1, |_| panic!("scope read")), Err(reason));
            for binding in foreign {
                assert_eq!(guard.observe(binding, State::Revoked), Err(InvalidBinding));
            }
            assert_eq!(guard.observe(BINDING, State::Quarantined), Err(reason));
            assert_eq!(guard.admit(LIVE, i64::MAX, |_| false), Err(reason));
            assert_eq!(guard.admit(LIVE, 2, |_| true), Err(reason));
            assert_eq!(guard.last_now, 1);
            assert_eq!(guard.observe(BINDING, State::Revoked), Err(Revoked));
            assert_eq!(guard.observe(BINDING, State::Active), Err(Revoked));
        }
        Ok(())
    }

    #[test]
    fn invalid_evidence_cannot_move_either_floor() -> Result<(), Denial> {
        let mut guard = Guard::new(BINDING, LIVE.policy)?;
        guard.admit(LIVE, 0, |_| true)?;
        let strict = Live {
            policy: Policy { max_signatures: 1 },
            ..LIVE
        };
        for cap in [0, MAX_SIGNATURES + 1, usize::MAX] {
            let policy = Policy {
                max_signatures: cap,
            };
            assert_eq!(Guard::new(BINDING, policy).err(), Some(InvalidPolicy));
            assert_eq!(
                guard.admit(Live { policy, ..LIVE }, 100, |_| true),
                Err(InvalidPolicy)
            );
        }
        for now in [-1, i64::MAX] {
            assert_eq!(guard.admit(strict, now, |_| true), Err(InvalidClock));
        }
        assert_eq!(guard.admit(strict, 100, |_| false), Err(InvalidScope));
        assert_eq!(guard.held_floor, LIVE.policy);
        assert_eq!(guard.last_now, 0);
        guard.admit(strict, 10, |_| true)?;
        assert_eq!(guard.admit(LIVE, 100, |_| true), Err(InvalidPolicy));
        assert_eq!(guard.admit(strict, 9, |_| true), Err(ClockRegression));
        assert_eq!(guard.held_floor, strict.policy);
        guard.admit(strict, 10, |_| true)
    }

    #[test]
    fn diagnostics_expose_only_fixed_reasons_or_an_index() {
        let good = signature("author.test");
        let denial = check(&[&format!("{good} d=private.test;")], unexpected);
        assert_eq!(format!("{denial:?}"), "Err(Signature(DuplicateTag))");
        let pass = check(&[&good], |_| ED);
        assert_eq!(format!("{pass:?}"), "Ok(Decision { signature_index: 0 })");
    }

    #[test]
    fn quarantined_state_does_not_leak_before_scope_authz() {
        let mut guard = Guard::new(BINDING, LIVE.policy).unwrap();
        let quarantined = Live {
            state: State::Quarantined,
            ..LIVE
        };
        assert_eq!(guard.admit(quarantined, 10, |_| false), Err(InvalidScope));
        assert_eq!(guard.admit(quarantined, 10, |_| true), Err(Quarantined));
    }
}

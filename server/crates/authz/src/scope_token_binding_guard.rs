//! Additional admission check for a single sender-constrained OAuth/API grant.
//! Use a trusted tenant and route policy. Verify the access token signature,
//! type and single audience before projecting its claims. Verify possession
//! for this request independently (for DPoP, including ath and replay checks).
//! Never fall back to bearer admission on denial.
//!
//! Serialize checks for one grant through the same guard. The caller owns
//! durable revocation, clock continuity across restarts and live resource
//! authorization. All times are integer Unix seconds.
#![forbid(unsafe_code)]

use sha2::{digest::CtOutput, Sha256};

pub const MAX_SKEW_SECS: i64 = 300;
pub const MAX_SCOPES: usize = 64;
pub const MAX_SCOPE_BYTES: usize = 128;
pub const MAX_IDENTIFIER_BYTES: usize = 512;

/// Issuer and audience are opaque, case-sensitive identifiers. No URL
/// resolution, prefix matching, normalization or audience list selection.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub audience: &'a str,
    pub issuer: &'a str,
    pub subject_id: i64,
    pub generation: u64,
}

impl Binding<'_> {
    fn supersedes(&self, previous: &Binding<'_>) -> bool {
        self.generation > previous.generation
            && self.tenant_id == previous.tenant_id
            && self.subject_id == previous.subject_id
            && self.audience == previous.audience
            && self.issuer == previous.issuer
    }

    fn valid(&self) -> bool {
        self.tenant_id > 0
            && self.subject_id > 0
            && self.generation > 0
            && [self.audience, self.issuer].iter().all(|id| {
                (1..=MAX_IDENTIFIER_BYTES).contains(&id.len())
                    && id.bytes().all(|b| b.is_ascii_graphic() && b != b'*')
            })
    }
}

/// The scheme and decoded SHA-256 key thumbprint are both mandatory.
/// A missing, unbound or unverified presentation is represented by None.
#[derive(Clone, Copy)]
pub enum ProofBinding {
    Pop([u8; 32]),
    Dpop([u8; 32]),
}

impl ProofBinding {
    fn thumbprint(self) -> CtOutput<Sha256> {
        let (Self::Pop(bytes) | Self::Dpop(bytes)) = self;
        CtOutput::new(bytes.into())
    }

    fn matches(self, other: Option<Self>) -> bool {
        match (self, other) {
            (Self::Pop(_), Some(proof @ Self::Pop(_)))
            | (Self::Dpop(_), Some(proof @ Self::Dpop(_))) => {
                self.thumbprint() == proof.thumbprint()
            }
            _ => false,
        }
    }
}

/// Verified claims only. No raw credentials are retained or formatted.
pub struct ScopeToken<'a> {
    pub binding: Binding<'a>,
    pub confirmation: Option<ProofBinding>,
    pub scopes: &'a [&'a str],
    pub nbf: i64,
    pub exp: i64,
}

/// Independent authority evidence for this check. Active requires a fresh
/// eligibility check for the subject and the current grant generation.
pub enum GrantStatus<'a> {
    Active(Binding<'a>),
    Revoked(Binding<'a>),
    Unavailable,
}

/// All refusals have the same external representation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Denied;

pub struct ScopeTokenBindingGuard<'a> {
    expected: Binding<'a>,
    proof: ProofBinding,
    allowed_scopes: &'a [&'a str],
    skew_secs: i64,
    last_now: i64,
    revoked: bool,
}

impl<'a> ScopeTokenBindingGuard<'a> {
    /// Any change in key, proof scheme or scope ceiling requires a fresh
    /// generation. Supply the policy independently of the presented token.
    pub fn new(
        expected: Binding<'a>,
        proof: ProofBinding,
        allowed_scopes: &'a [&'a str],
        skew_secs: i64,
    ) -> Result<Self, Denied> {
        if !(0..=MAX_SKEW_SECS).contains(&skew_secs)
            || !expected.valid()
            || !valid_scopes(allowed_scopes)
            || proof.thumbprint() == CtOutput::new([0; 32].into())
        {
            return Err(Denied);
        }
        Ok(Self {
            expected,
            proof,
            allowed_scopes,
            skew_secs,
            last_now: 0,
            revoked: false,
        })
    }

    /// Apply trusted revocation even without a request or a usable clock.
    pub fn revoke(&mut self, binding: Binding<'_>) {
        if binding == self.expected || binding.supersedes(&self.expected) {
            self.revoked = true;
        }
    }

    /// Check the complete signed grant as well as every scope the route
    /// requires. Success applies only to this particular operation.
    pub fn authorize(
        &mut self,
        status: GrantStatus<'_>,
        token: &ScopeToken<'_>,
        verified_proof: Option<ProofBinding>,
        required_scopes: &[&str],
        now: i64,
    ) -> Result<(), Denied> {
        // An authoritative generation advance retires the old grant even
        // if a later stale snapshot reports that grant as active again.
        match status {
            GrantStatus::Revoked(binding) => {
                self.revoke(binding);
                return Err(Denied);
            }
            GrantStatus::Active(live) if live.supersedes(&self.expected) => {
                self.revoked = true;
                return Err(Denied);
            }
            GrantStatus::Active(live) if live == self.expected => {}
            GrantStatus::Active(_) | GrantStatus::Unavailable => return Err(Denied),
        }
        if self.revoked {
            return Err(Denied);
        }

        if now < 0 || token.nbf < 0 || token.exp <= token.nbf {
            return Err(Denied);
        }
        let start = token.nbf.checked_sub(self.skew_secs).ok_or(Denied)?;
        let end = token.exp.checked_add(self.skew_secs).ok_or(Denied)?;

        if token.binding != self.expected
            || !valid_scopes(token.scopes)
            || !valid_scopes(required_scopes)
            || !token.scopes.iter().all(|s| self.allowed_scopes.contains(s))
            || !required_scopes.iter().all(|s| token.scopes.contains(s))
            || !(self.proof.matches(token.confirmation) & self.proof.matches(verified_proof))
            || now < self.last_now
        {
            return Err(Denied);
        }

        // Remember expiry observations too, so rollback cannot revive a token.
        self.last_now = now;
        if !(start..end).contains(&now) {
            return Err(Denied);
        }
        Ok(())
    }
}

// A bounded subset of OAuth scope tokens. No glob syntax, empty entries,
// duplicates, whitespace, Unicode lookalikes or implicit default scope.
fn valid_scopes(scopes: &[&str]) -> bool {
    if !(1..=MAX_SCOPES).contains(&scopes.len()) {
        return false;
    }
    let mut remaining = scopes;
    while let Some((scope, rest)) = remaining.split_first() {
        if !(1..=MAX_SCOPE_BYTES).contains(&scope.len())
            || !scope
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b':' | b'_' | b'-' | b'/'))
            || rest.contains(scope)
        {
            return false;
        }
        remaining = rest;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXPECTED: Binding<'static> = Binding {
        tenant_id: 7,
        audience: "mail-api",
        issuer: "https://issuer.example",
        subject_id: 31,
        generation: 4,
    };
    const DPOP: ProofBinding = ProofBinding::Dpop([9; 32]);
    const POP: ProofBinding = ProofBinding::Pop([9; 32]);
    const ALLOWED: &[&str] = &["mail.read", "mail.send"];
    const READ: &[&str] = &["mail.read"];
    const TOKEN: ScopeToken<'static> = ScopeToken {
        binding: EXPECTED,
        confirmation: Some(DPOP),
        scopes: READ,
        nbf: 100,
        exp: 200,
    };

    fn guard(skew: i64) -> ScopeTokenBindingGuard<'static> {
        ScopeTokenBindingGuard::new(EXPECTED, DPOP, ALLOWED, skew).unwrap()
    }

    fn check(
        guard: &mut ScopeTokenBindingGuard<'_>,
        token: &ScopeToken<'_>,
        now: i64,
    ) -> Result<(), Denied> {
        guard.authorize(GrantStatus::Active(EXPECTED), token, Some(DPOP), READ, now)
    }

    #[test]
    fn exact_tuple_on_both_token_and_authority() {
        for binding in [
            Binding {
                tenant_id: 8,
                ..EXPECTED
            },
            Binding {
                subject_id: 32,
                ..EXPECTED
            },
            Binding {
                audience: "Mail-api",
                ..EXPECTED
            },
            Binding {
                issuer: "https://issuer.example/",
                ..EXPECTED
            },
            Binding {
                generation: 3,
                ..EXPECTED
            },
            Binding {
                generation: 5,
                ..EXPECTED
            },
        ] {
            let mut g = guard(0);
            assert_eq!(
                check(&mut g, &ScopeToken { binding, ..TOKEN }, 150),
                Err(Denied)
            );
            assert_eq!(check(&mut g, &TOKEN, 100), Ok(()));
            assert_eq!(
                g.authorize(GrantStatus::Active(binding), &TOKEN, Some(DPOP), READ, 100),
                Err(Denied)
            );
        }
    }

    #[test]
    fn missing_swapped_or_unbound_proofs_never_fall_back() {
        let mut g = guard(0);
        let mut different = [9; 32];
        different[31] = 8;
        for proof in [
            None,
            Some(POP),
            Some(ProofBinding::Dpop(different)),
            Some(ProofBinding::Dpop([0; 32])),
        ] {
            let token = ScopeToken {
                confirmation: proof,
                ..TOKEN
            };
            assert_eq!(check(&mut g, &token, 150), Err(Denied));
            for claims in [&TOKEN, &token] {
                assert_eq!(
                    g.authorize(GrantStatus::Active(EXPECTED), claims, proof, READ, 150),
                    Err(Denied)
                );
            }
        }
        let mut pop = ScopeTokenBindingGuard::new(EXPECTED, POP, READ, 0).unwrap();
        let token = ScopeToken {
            confirmation: Some(POP),
            ..TOKEN
        };
        assert_eq!(
            pop.authorize(GrantStatus::Active(EXPECTED), &token, Some(POP), READ, 100),
            Ok(())
        );
    }

    #[test]
    fn required_subset_of_signed_subset_of_policy() {
        let mut g = guard(0);
        let active = || GrantStatus::Active(EXPECTED);
        let full = ScopeToken {
            scopes: ALLOWED,
            ..TOKEN
        };
        assert_eq!(check(&mut g, &full, 100), Ok(()));
        assert_eq!(
            g.authorize(active(), &full, Some(DPOP), ALLOWED, 100),
            Ok(())
        );
        assert_eq!(
            g.authorize(active(), &TOKEN, Some(DPOP), ALLOWED, 150),
            Err(Denied)
        );
        for extra in ["mail", "mail.Read", "mail.read.more", "audit.export"] {
            let scopes = ["mail.read", extra];
            let widened = ScopeToken {
                scopes: &scopes,
                ..TOKEN
            };
            assert_eq!(check(&mut g, &widened, 150), Err(Denied));
        }
        assert_eq!(check(&mut g, &TOKEN, 100), Ok(()));
    }

    #[test]
    fn malformed_scope_sets_denied_at_every_boundary() {
        let mut g = guard(0);
        let too_long = "a".repeat(MAX_SCOPE_BYTES + 1);
        let names: Vec<_> = (0..=MAX_SCOPES).map(|i| format!("scope.{i}")).collect();
        let oversized: Vec<_> = names.iter().map(String::as_str).collect();
        let cases: &[&[&str]] = &[
            &[],
            &[""],
            &["*"],
            &["mail.*"],
            &["mail.read", "*"],
            &["mail.read", "mail.read"],
            &["mail.read mail.send"],
            &["mail.read\t"],
            &["mail.\u{200b}read"],
            &[&too_long],
            &oversized,
        ];
        for &scopes in cases {
            assert!(ScopeTokenBindingGuard::new(EXPECTED, DPOP, scopes, 0).is_err());
            assert_eq!(
                check(&mut g, &ScopeToken { scopes, ..TOKEN }, 150),
                Err(Denied)
            );
            assert_eq!(
                g.authorize(
                    GrantStatus::Active(EXPECTED),
                    &TOKEN,
                    Some(DPOP),
                    scopes,
                    150
                ),
                Err(Denied)
            );
        }
    }

    #[test]
    fn exact_size_limits_are_accepted() {
        let id = "a".repeat(MAX_IDENTIFIER_BYTES);
        let binding = Binding {
            issuer: &id,
            ..EXPECTED
        };
        let names: Vec<_> = (0..MAX_SCOPES)
            .map(|i| format!("{i:0width$}", width = MAX_SCOPE_BYTES))
            .collect();
        let scopes: Vec<_> = names.iter().map(String::as_str).collect();
        let mut g = ScopeTokenBindingGuard::new(binding, DPOP, &scopes, 0).unwrap();
        let token = ScopeToken {
            binding,
            scopes: &scopes,
            ..TOKEN
        };
        assert_eq!(
            g.authorize(
                GrantStatus::Active(binding),
                &token,
                Some(DPOP),
                &scopes,
                100
            ),
            Ok(())
        );
    }

    #[test]
    fn skew_is_bounded_and_expiry_is_exclusive_even_after_rollback() {
        for skew in [0, 5, MAX_SKEW_SECS] {
            let mut g = guard(skew);
            let token = ScopeToken {
                nbf: 500,
                exp: 600,
                ..TOKEN
            };
            assert_eq!(check(&mut g, &token, 499 - skew), Err(Denied));
            assert_eq!(check(&mut g, &token, 500 - skew), Ok(()));
            assert_eq!(check(&mut g, &token, 500 - skew), Ok(()));
            assert_eq!(check(&mut g, &token, 599 + skew), Ok(()));
            assert_eq!(check(&mut g, &token, 598 + skew), Err(Denied));
            assert_eq!(check(&mut g, &token, 600 + skew), Err(Denied));
            assert_eq!(check(&mut g, &token, 599 + skew), Err(Denied));
        }
    }

    #[test]
    fn invalid_times_and_overflow_do_not_advance_the_clock() {
        let mut g = guard(5);
        let epoch = ScopeToken { nbf: 0, ..TOKEN };
        assert_eq!(check(&mut g, &epoch, -1), Err(Denied));
        assert_eq!(check(&mut g, &epoch, 0), Ok(()));
        for (nbf, exp) in [(-1, 200), (150, 150), (151, 150), (0, i64::MAX)] {
            assert_eq!(
                check(&mut g, &ScopeToken { nbf, exp, ..TOKEN }, 150),
                Err(Denied)
            );
        }
        assert_eq!(check(&mut g, &TOKEN, 100), Ok(()));
    }

    #[test]
    fn revocation_is_terminal_even_with_invalid_request_and_clock() {
        for now in [-1, 99, 150, i64::MAX] {
            let mut g = guard(0);
            assert_eq!(check(&mut g, &TOKEN, 100), Ok(()));
            assert_eq!(
                g.authorize(GrantStatus::Revoked(EXPECTED), &TOKEN, None, &[], now),
                Err(Denied)
            );
            assert_eq!(check(&mut g, &TOKEN, 151), Err(Denied));
        }
    }

    #[test]
    fn only_matching_authority_evidence_retires_a_generation() {
        let mut g = guard(0);
        g.revoke(Binding {
            generation: 3,
            ..EXPECTED
        });
        g.revoke(Binding {
            tenant_id: 8,
            ..EXPECTED
        });
        let other = Binding {
            tenant_id: 8,
            generation: 5,
            ..EXPECTED
        };
        for status in [GrantStatus::Unavailable, GrantStatus::Active(other)] {
            assert_eq!(
                g.authorize(status, &TOKEN, Some(DPOP), READ, 150),
                Err(Denied)
            );
        }
        assert_eq!(check(&mut g, &TOKEN, 100), Ok(()));
        let newer = Binding {
            generation: 5,
            ..EXPECTED
        };
        assert_eq!(
            g.authorize(GrantStatus::Active(newer), &TOKEN, Some(DPOP), READ, 150),
            Err(Denied)
        );
        assert_eq!(check(&mut g, &TOKEN, 151), Err(Denied));
    }

    #[test]
    fn invalid_policy_is_never_repaired() {
        for skew in [-1, MAX_SKEW_SECS + 1, i64::MAX] {
            assert!(ScopeTokenBindingGuard::new(EXPECTED, DPOP, READ, skew).is_err());
        }
        for proof in [ProofBinding::Dpop([0; 32]), ProofBinding::Pop([0; 32])] {
            assert!(ScopeTokenBindingGuard::new(EXPECTED, proof, READ, 0).is_err());
        }
        for binding in [
            Binding {
                tenant_id: 0,
                ..EXPECTED
            },
            Binding {
                subject_id: -1,
                ..EXPECTED
            },
            Binding {
                generation: 0,
                ..EXPECTED
            },
        ] {
            assert!(ScopeTokenBindingGuard::new(binding, DPOP, READ, 0).is_err());
        }
        let oversized = "a".repeat(MAX_IDENTIFIER_BYTES + 1);
        for id in [
            "",
            "*",
            "a b",
            "a\r\n",
            "a\u{202e}",
            "a\u{e0001}",
            &oversized,
        ] {
            for binding in [
                Binding {
                    audience: id,
                    ..EXPECTED
                },
                Binding {
                    issuer: id,
                    ..EXPECTED
                },
            ] {
                assert!(ScopeTokenBindingGuard::new(binding, DPOP, READ, 0).is_err());
            }
        }
        assert_eq!(format!("{Denied:?}"), "Denied");
    }
}

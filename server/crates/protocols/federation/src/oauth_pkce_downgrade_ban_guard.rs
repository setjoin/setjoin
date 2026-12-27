//! OAuth authorization codes with mandatory S256 (RFC 7636 and RFC 9700).
//! Reject duplicate parameters upstream. Pass exact once-decoded values after
//! client, redirect, consent and scope checks. Bind only fresh server-generated
//! codes. Never create a binding from a token request.
//!
//! Use `oidc_pkce_provider!` for sealed direct users and SHA-256 with
//! `CtOutput<Sha256>` equality. Clients must generate a fresh verifier with
//! 256 bits of randomness. The server can check syntax, not generator entropy.
//!
//! Serialize one guard per tenant and sample trusted Unix seconds under lock.
//! Persist burns, clock fences and terminal observations atomically across
//! replicas and restarts. Never log inputs. Map denials to uniform peer errors.
#![forbid(unsafe_code)]

pub use super::oidc_pkce_downgrade_guard::{
    Binding, CodeBinding, Denial, PkceProvider, Policy, MAX_CLIENTS_PER_TENANT, MAX_TENANT_CODES,
    MAX_TTL_SECS,
};
use super::oidc_pkce_downgrade_guard::{LiveClient, OidcPkceDowngradeGuard, State};

const MAX_CLIENT_BYTES: usize = 256;

/// Authoritative registration facts, independent of the request and clock.
/// Both flags can be set on the same observation.
#[derive(Clone, Copy)]
pub struct Observation<'a> {
    pub binding: Binding<'a>,
    pub compromised: bool,
    pub revoked: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub observation: Observation<'a>,
    pub quarantined: bool,
    pub policy: Policy,
}

// Share one trusted provider with the code cache without copying its state.
struct Checks<'a, P>(&'a P);

impl<P: PkceProvider> PkceProvider for Checks<'_, P> {
    type User = P::User;
    type Output = P::Output;

    fn require_direct_user(&self, user: &Self::User, code: &CodeBinding<'_>) -> bool {
        self.0.require_direct_user(user, code)
    }

    fn sha256(&self, value: &str) -> Self::Output {
        self.0.sha256(value)
    }

    fn output(&self, digest: [u8; 32]) -> Self::Output {
        self.0.output(digest)
    }
}

/// The shared PKCE cache pins one generation per client, owns per-client
/// quotas and rollback fences, and remembers the first terminal state.
/// Give it only compromise evidence so a prior revocation cannot mask a
/// subsequent compromise. Keep revoked client digests separately.
pub struct OAuthPkceDowngradeBanGuard<'a, P: PkceProvider> {
    codes: OidcPkceDowngradeGuard<Checks<'a, P>>,
    provider: &'a P,
    revocations: Vec<(P::Output, bool)>,
}

impl<'a, P: PkceProvider> OAuthPkceDowngradeBanGuard<'a, P> {
    pub fn new(
        tenant_id: i64,
        registrations: &[Binding<'_>],
        capacity_per_client: usize,
        provider: &'a P,
    ) -> Result<Self, Denial> {
        let codes = OidcPkceDowngradeGuard::new(
            tenant_id,
            registrations,
            capacity_per_client,
            Checks(provider),
        )?;
        // Every registered client can be revoked even when all code slots are full.
        let mut revocations = Vec::new();
        revocations
            .try_reserve_exact(registrations.len())
            .map_err(|_| Denial::Unavailable)?;
        for binding in registrations {
            revocations.push((provider.sha256(binding.client_id), false));
        }
        Ok(Self {
            codes,
            provider,
            revocations,
        })
    }

    /// Apply trusted evidence before authorization, quarantine, time or policy.
    /// Success here does not authorize a grant.
    pub fn observe(&mut self, evidence: Observation<'_>) -> Result<(), Denial> {
        let state = if evidence.compromised {
            State::Compromised
        } else {
            State::Active
        };
        // Validates the exact tenant, client and nonzero generation before
        // reading or writing either latch. A compromised client never passes.
        self.codes.observe(evidence.binding, state)?;
        let id = self.provider.sha256(evidence.binding.client_id);
        let (_, revoked) = self
            .revocations
            .iter_mut()
            .find(|(registered, _)| *registered == id)
            .ok_or(Denial::InvalidBinding)?;
        *revoked |= evidence.revoked;
        if *revoked {
            return Err(Denial::Revoked);
        }
        Ok(())
    }

    fn check_binding(
        &mut self,
        evidence: Observation<'_>,
        code: &CodeBinding<'_>,
    ) -> Result<(), Denial> {
        let binding = evidence.binding;
        if code.tenant_id != binding.tenant_id
            || code.client_id.len() > MAX_CLIENT_BYTES
            || code.client_id != binding.client_id
        {
            return Err(Denial::InvalidBinding);
        }
        self.observe(evidence)
    }

    /// Import authoritative consumption without a user or clock. The cache
    /// checks owner and user generation before burning just this code.
    pub fn observe_spent(
        &mut self,
        evidence: Observation<'_>,
        code: &CodeBinding<'_>,
    ) -> Result<(), Denial> {
        self.check_binding(evidence, code)?;
        self.codes.observe_spent(evidence.binding, code)
    }

    fn client<'b>(
        &mut self,
        live: &Live<'b>,
        code: &CodeBinding<'_>,
    ) -> Result<LiveClient<'b>, Denial> {
        self.check_binding(live.observation, code)?;
        Ok(LiveClient {
            binding: live.observation.binding,
            state: if live.quarantined {
                State::Quarantined
            } else {
                State::Active
            },
            policy: live.policy,
        })
    }

    /// Accept only explicit S256 and a canonical unpadded base64url encoding
    /// of a nonzero 32-byte digest. A second bind cannot replace a live proof.
    pub fn bind(
        &mut self,
        user: &P::User,
        live: &Live<'_>,
        code: &CodeBinding<'_>,
        code_challenge_method: Option<&str>,
        code_challenge: Option<&str>,
        now: i64,
    ) -> Result<(), Denial> {
        let client = self.client(live, code)?;
        self.codes.bind(
            user,
            &client,
            code,
            code_challenge_method,
            code_challenge,
            now,
        )
    }

    /// Check the exact 43..=128 unreserved ASCII verifier against the stored
    /// challenge and burn before releasing tokens. Revoke derived tokens on replay.
    pub fn redeem(
        &mut self,
        user: &P::User,
        live: &Live<'_>,
        code: &CodeBinding<'_>,
        code_verifier: Option<&str>,
        now: i64,
    ) -> Result<(), Denial> {
        let client = self.client(live, code)?;
        self.codes.redeem(user, &client, code, code_verifier, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    use setjoin_contracts::{
        command::request_digest_v1,
        ids::{ActorId, Digest, Generation},
    };

    // RFC 7636 Appendix B.
    const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
    const CLIENT: Binding<'static> = Binding {
        tenant_id: 7,
        client_id: "alpha",
        generation: Generation(5),
    };
    const OTHER: Binding<'static> = Binding {
        client_id: "beta",
        ..CLIENT
    };
    const ACTIVE: Observation<'static> = Observation {
        binding: CLIENT,
        compromised: false,
        revoked: false,
    };
    const LIVE: Live<'static> = Live {
        observation: ACTIVE,
        quarantined: false,
        policy: Policy { ttl_seconds: 60 },
    };
    type User = (Option<i64>, i64, Generation, bool);
    const USER: User = (Some(7), 3, Generation(9), true);
    const INDIRECT: User = (Some(7), 3, Generation(9), false);

    struct Provider;
    impl PkceProvider for Provider {
        type User = User;
        type Output = [u8; 32];

        fn require_direct_user(&self, user: &User, code: &CodeBinding<'_>) -> bool {
            *user
                == (
                    Some(code.tenant_id),
                    code.owner.get(),
                    code.generation,
                    true,
                )
        }

        fn sha256(&self, value: &str) -> Self::Output {
            if value == "zero" || value == "0".repeat(43) {
                return [0; 32];
            }
            // Fixtures use only characters hashed verbatim by this test helper.
            Digest::from_hex(&request_digest_v1(value)).unwrap().0
        }

        fn output(&self, digest: [u8; 32]) -> Self::Output {
            digest
        }
    }

    type Guard = OAuthPkceDowngradeBanGuard<'static, Provider>;

    fn guard(cap: usize) -> Guard {
        Guard::new(7, &[CLIENT, OTHER], cap, &Provider).unwrap()
    }

    fn code(id: &str) -> CodeBinding<'_> {
        CodeBinding {
            tenant_id: CLIENT.tenant_id,
            client_id: CLIENT.client_id,
            owner: ActorId::new(USER.1).unwrap(),
            generation: USER.2,
            auth_code_id: id,
        }
    }

    fn issue(g: &mut Guard, live: &Live<'_>, c: &CodeBinding<'_>, now: i64) -> Result<(), Denial> {
        g.bind(&USER, live, c, Some("S256"), Some(CHALLENGE), now)
    }

    #[test]
    fn downgrade_and_aliases_cannot_issue_or_replace_a_challenge() {
        let mut g = guard(1);
        let c = code("one");
        for method in [None, Some(""), Some("plain"), Some("s256"), Some("S256 ")] {
            assert_eq!(
                g.bind(&USER, &LIVE, &c, method, Some(VERIFIER), 10),
                Err(Denial::InvalidProof)
            );
        }
        for challenge in [
            None,
            Some(""),
            Some(&"A".repeat(43)),
            Some(&"B".repeat(42)),
            Some(&format!("{CHALLENGE}=")),
            Some(&CHALLENGE.replace('-', "+")),
            Some(&CHALLENGE.replace("cM", "cN")),
        ] {
            assert_eq!(
                g.bind(&USER, &LIVE, &c, Some("S256"), challenge, 10),
                Err(Denial::InvalidProof)
            );
        }
        assert_eq!(
            g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 0),
            Err(Denial::InvalidBinding)
        );
        issue(&mut g, &LIVE, &c, 0).unwrap();
        let wrong = VERIFIER.to_ascii_uppercase();
        let replacement = URL_SAFE_NO_PAD.encode(Provider.sha256(&wrong));
        assert_eq!(
            g.bind(&USER, &LIVE, &c, Some("S256"), Some(&replacement), 1),
            Err(Denial::InvalidBinding)
        );
        for proof in [
            None,
            Some(wrong.as_str()),
            Some(CHALLENGE),
            Some(&"0".repeat(43)),
        ] {
            assert_eq!(
                g.redeem(&USER, &LIVE, &c, proof, 1),
                Err(Denial::InvalidProof)
            );
        }
        g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 1).unwrap();
        assert_eq!(
            g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 1),
            Err(Denial::Replay)
        );
    }

    #[test]
    fn even_a_matching_hash_requires_unreserved_ascii_and_exact_lengths() {
        let check = |value: &str, allowed: bool| {
            let mut g = guard(1);
            let c = code("one");
            let challenge = URL_SAFE_NO_PAD.encode(Provider.sha256(value));
            g.bind(&USER, &LIVE, &c, Some("S256"), Some(&challenge), 0)
                .unwrap();
            let expected = if allowed {
                Ok(())
            } else {
                Err(Denial::InvalidProof)
            };
            assert_eq!(g.redeem(&USER, &LIVE, &c, Some(value), 0), expected);
        };
        for n in [42, 43, 128, 129] {
            let verifier: String = VERIFIER.chars().cycle().take(n).collect();
            check(&verifier, (43..=128).contains(&n));
        }
        for ch in [
            '.',
            '~',
            '_',
            '-',
            '9',
            'Z',
            '=',
            '+',
            '/',
            '%',
            ' ',
            '\t',
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{202e}',
            '\u{fe00}',
            '\u{e01ef}',
        ] {
            check(
                &format!("{VERIFIER}{ch}"),
                ch.is_ascii_alphanumeric() || ".~_-".contains(ch),
            );
        }
    }

    #[test]
    fn compromise_dominates_even_when_revocation_arrives_first() {
        let revoked = Observation {
            revoked: true,
            ..ACTIVE
        };
        let both = Observation {
            compromised: true,
            ..revoked
        };
        for evidence in [
            both,
            Observation {
                compromised: true,
                ..ACTIVE
            },
        ] {
            for revoke_first in [true, false] {
                let mut g = guard(1);
                let c = code("one");
                issue(&mut g, &LIVE, &c, 0).unwrap();
                if revoke_first {
                    assert_eq!(g.observe(revoked), Err(Denial::Revoked));
                    assert_eq!(g.observe(ACTIVE), Err(Denial::Revoked));
                }
                let bad = Live {
                    observation: evidence,
                    quarantined: true,
                    policy: Policy { ttl_seconds: 0 },
                };
                assert_eq!(
                    g.redeem(&INDIRECT, &bad, &c, None, i64::MAX),
                    Err(Denial::Compromised)
                );
                for stale in [ACTIVE, revoked, both] {
                    assert_eq!(g.observe(stale), Err(Denial::Compromised));
                }
                assert_eq!(issue(&mut g, &LIVE, &c, -1), Err(Denial::Compromised));
                assert_eq!(
                    g.observe(Observation {
                        binding: OTHER,
                        ..ACTIVE
                    }),
                    Ok(())
                );
            }
        }
    }

    #[test]
    fn only_matching_registration_evidence_can_read_or_write_fences() {
        let mut g = guard(1);
        let revoked = Live {
            observation: Observation {
                revoked: true,
                ..ACTIVE
            },
            policy: Policy {
                ttl_seconds: i64::MAX,
            },
            ..LIVE
        };
        for latched in [false, true] {
            for binding in [
                Binding {
                    tenant_id: 8,
                    ..CLIENT
                },
                Binding {
                    client_id: "Alpha",
                    ..CLIENT
                },
                Binding {
                    generation: Generation(0),
                    ..CLIENT
                },
                Binding {
                    generation: Generation(6),
                    ..CLIENT
                },
            ] {
                assert_eq!(
                    g.observe(Observation {
                        binding,
                        compromised: true,
                        revoked: true
                    }),
                    Err(Denial::InvalidBinding)
                );
            }
            for wrong in [
                CodeBinding {
                    client_id: OTHER.client_id,
                    ..code("one")
                },
                CodeBinding {
                    tenant_id: 8,
                    ..code("one")
                },
            ] {
                assert_eq!(
                    issue(&mut g, &revoked, &wrong, -1),
                    Err(Denial::InvalidBinding)
                );
            }
            assert_eq!(
                g.observe(ACTIVE),
                if latched {
                    Err(Denial::Revoked)
                } else {
                    Ok(())
                }
            );
            assert_eq!(
                g.bind(&INDIRECT, &revoked, &code("one"), None, None, -1),
                Err(Denial::Revoked)
            );
        }
    }

    #[test]
    fn invalid_time_policy_or_user_cannot_consume_or_advance_the_clock() {
        let mut g = guard(1);
        let c = code("one");
        issue(&mut g, &LIVE, &c, 10).unwrap();
        for ttl_seconds in [-1, 0, MAX_TTL_SECS + 1, i64::MAX] {
            let invalid = Live {
                policy: Policy { ttl_seconds },
                ..LIVE
            };
            assert_eq!(
                issue(&mut g, &invalid, &code("new"), 100),
                Err(Denial::InvalidPolicy)
            );
            assert_eq!(
                g.redeem(&USER, &invalid, &c, Some(VERIFIER), 100),
                Err(Denial::InvalidPolicy)
            );
        }
        for now in [-1, 9, i64::MAX] {
            assert_eq!(
                issue(&mut g, &LIVE, &code("new"), now),
                Err(Denial::InvalidTime)
            );
            assert_eq!(
                g.redeem(&USER, &LIVE, &c, Some(VERIFIER), now),
                Err(Denial::InvalidTime)
            );
        }
        let paused = Live {
            quarantined: true,
            ..LIVE
        };
        assert_eq!(
            g.redeem(&USER, &paused, &c, Some(VERIFIER), 15),
            Err(Denial::Ineligible)
        );
        for user in [
            INDIRECT,
            (None, 3, USER.2, true),
            (Some(8), 3, USER.2, true),
            (Some(7), 4, USER.2, true),
            (Some(7), 3, Generation(0), true),
        ] {
            assert_eq!(
                g.redeem(&user, &LIVE, &c, Some(VERIFIER), 15),
                Err(Denial::Ineligible)
            );
        }
        g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 10).unwrap();
    }

    #[test]
    fn authoritative_burn_is_scoped_and_replay_survives_a_clock_outage() {
        let mut g = guard(2);
        let c = code("one");
        let next = code("two");
        issue(&mut g, &LIVE, &c, 5).unwrap();
        issue(&mut g, &LIVE, &next, 5).unwrap();
        for wrong in [
            CodeBinding {
                owner: ActorId::new(4).unwrap(),
                ..c
            },
            CodeBinding {
                generation: Generation(0),
                ..c
            },
            CodeBinding {
                generation: Generation(10),
                ..c
            },
            code("unknown"),
        ] {
            assert_eq!(g.observe_spent(ACTIVE, &wrong), Err(Denial::InvalidBinding));
        }
        assert_eq!(g.observe_spent(ACTIVE, &c), Err(Denial::Replay));
        let bad = Live {
            quarantined: true,
            policy: Policy { ttl_seconds: 0 },
            ..LIVE
        };
        for now in [-1, 5, i64::MAX] {
            assert_eq!(
                g.redeem(&INDIRECT, &bad, &c, None, now),
                Err(Denial::Replay)
            );
            assert_eq!(issue(&mut g, &LIVE, &c, now), Err(Denial::Replay));
        }
        g.redeem(&USER, &LIVE, &next, Some(VERIFIER), 5).unwrap();
    }

    #[test]
    fn independent_quotas_reclaim_spent_and_pending_at_exclusive_expiry() {
        let mut g = guard(1);
        let c = code("one");
        let other = Live {
            observation: Observation {
                binding: OTHER,
                ..ACTIVE
            },
            ..LIVE
        };
        let foreign = CodeBinding {
            client_id: OTHER.client_id,
            ..c
        };
        issue(&mut g, &LIVE, &c, 10).unwrap();
        g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 11).unwrap();
        assert_eq!(
            issue(&mut g, &LIVE, &code("next"), 69),
            Err(Denial::AtCapacity)
        );
        assert_eq!(
            g.redeem(&USER, &other, &foreign, Some(VERIFIER), 0),
            Err(Denial::InvalidBinding)
        );
        issue(&mut g, &other, &foreign, 0).unwrap();
        issue(&mut g, &LIVE, &code("next"), 70).unwrap();
        assert_eq!(
            g.redeem(&USER, &LIVE, &c, Some(VERIFIER), 69),
            Err(Denial::InvalidTime)
        );
        assert_eq!(
            g.redeem(&USER, &other, &foreign, Some(VERIFIER), 60),
            Err(Denial::Expired)
        );
        let fresh = CodeBinding {
            auth_code_id: "fresh",
            ..foreign
        };
        issue(&mut g, &other, &fresh, 60).unwrap();
    }

    #[test]
    fn invalid_registration_capacity_and_zero_digests_fail_closed() {
        for cap in [0, MAX_TENANT_CODES / 2 + 1, usize::MAX] {
            assert!(matches!(
                Guard::new(7, &[CLIENT, OTHER], cap, &Provider),
                Err(Denial::InvalidPolicy)
            ));
        }
        for bad in [
            CLIENT,
            Binding {
                generation: Generation(0),
                ..OTHER
            },
            Binding {
                tenant_id: 8,
                ..OTHER
            },
            Binding {
                client_id: "zero",
                ..OTHER
            },
            Binding {
                client_id: "x\u{fe0f}",
                ..OTHER
            },
            Binding {
                client_id: &"x".repeat(257),
                ..OTHER
            },
        ] {
            assert!(matches!(
                Guard::new(7, &[CLIENT, bad], 1, &Provider),
                Err(Denial::InvalidBinding)
            ));
        }
        let mut g = guard(1);
        for bad in [
            code("zero"),
            code("x\u{c}"),
            code(&"x".repeat(2049)),
            CodeBinding {
                generation: Generation(0),
                ..code("one")
            },
        ] {
            assert_eq!(issue(&mut g, &LIVE, &bad, 0), Err(Denial::InvalidBinding));
        }
    }
}

//! Process-local consent admission. Serialize all observations and decisions
//! through one tenant roster. Restore fences and spent proofs on restart or
//! invalidate outstanding ceremonies before reuse. No route is registered.
//!
//! Use only server-owned registrations, live authority, saved requests and Unix
//! seconds. Bind the saved request to the authenticated browser session. Issue
//! only the approved scopes with the saved challenge. Client, redirect, resource,
//! step-up, durable single-use issuance and verifier checks remain OAuth duties.
#![forbid(unsafe_code)]

use crate::oauth::{is_valid_pkce_challenge_s256, ALL_SUPPORTED_SCOPES};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use setjoin_authz::principals::UserPrincipal;
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Sha256};

pub const MAX_TENANT_BINDINGS: usize = 256;
pub const MAX_NONCES_PER_AGENT: usize = 64;
pub const MAX_TTL_SECONDS: i64 = 600;

/// Exact registered client ID and the direct user's authority generation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding<'a> {
    pub tenant_id: i64,
    pub agent_id: &'a str,
    pub user_id: ActorId,
    pub generation: Generation,
}

impl Binding<'_> {
    fn validate(self, tenant_id: i64) -> Result<(), Denial> {
        if self.tenant_id != tenant_id
            || self.generation == Generation(0)
            || !(1..=512).contains(&self.agent_id.len())
            || !self
                .agent_id
                .bytes()
                .all(|b| b.is_ascii_graphic() && b != b'*')
        {
            return Err(Denial::WrongBinding);
        }
        Ok(())
    }
}

/// Require a nonempty, duplicate-free subset of an already validated set.
fn subset(scopes: &[&str], allowed: &[&str]) -> bool {
    if scopes.is_empty() || scopes.len() > allowed.len() {
        return false;
    }
    scopes.iter().enumerate().all(|(i, scope)| {
        scope.len() <= 32 && allowed.contains(scope) && !scopes.iter().take(i).any(|s| s == scope)
    })
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    pub allowed_scopes: &'a [&'a str],
    pub max_ttl_seconds: i64,
}

impl Policy<'_> {
    fn within(self, ceiling: Policy<'_>) -> Result<(), Denial> {
        if !(1..=ceiling.max_ttl_seconds).contains(&self.max_ttl_seconds)
            || !subset(self.allowed_scopes, ceiling.allowed_scopes)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub struct Registration<'a> {
    pub binding: Binding<'a>,
    pub ceiling: Policy<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Fence {
    KillSwitch,
    Revoked,
}

/// Supply a matching stop even if eligibility or policy cannot be determined.
#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding<'a>,
    pub fence: Option<Fence>,
    /// Both account and agent are active and eligible for this ceremony.
    pub eligible: bool,
    /// Current intersection of client, organization and user permissions.
    pub policy: Policy<'a>,
}

/// SHA-256 digests of independently generated state and nonce. Neither this
/// type nor any input or cache record is printable.
#[derive(Clone, Copy)]
pub struct Proof {
    pub state_digest: [u8; 32],
    pub nonce_digest: [u8; 32],
}

/// Immutable server snapshot of the original request, with exclusive expiry.
#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding<'a>,
    pub requested_scopes: &'a [&'a str],
    pub code_challenge_method: &'a str,
    pub code_challenge: &'a str,
    pub expected: Proof,
    pub issued_at: i64,
    pub expires_at: i64,
}

/// Affirmative browser decision. Hash the returned values before admission.
#[derive(Clone, Copy)]
pub struct Consent<'a> {
    pub granted_scopes: &'a [&'a str],
    pub presented: Proof,
}

/// Internal diagnostics only. Give the client a uniform denial.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    WrongBinding,
    Fenced(Fence),
    Forbidden,
    InvalidPolicy,
    InvalidTime,
    InvalidPkce,
    InvalidScope,
    InvalidProof,
    Replay,
    Capacity,
}

// Only a sealed user principal supplies this projection in production.
#[derive(Clone, Copy)]
struct Caller {
    user_id: ActorId,
    generation: Generation,
    domain_id: Option<i64>,
    guest: bool,
    impersonating: bool,
    agent_backed: bool,
}

impl Caller {
    fn require_direct_user(self, binding: Binding<'_>) -> Result<(), Denial> {
        if self.domain_id != Some(binding.tenant_id)
            || self.user_id != binding.user_id
            || self.generation != binding.generation
            || self.generation == Generation(0)
            || self.guest
            || self.impersonating
            || self.agent_backed
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

type Fingerprint = CtOutput<Sha256>;

fn digest(bytes: [u8; 32]) -> Fingerprint {
    Fingerprint::new(bytes.into())
}

struct Spent {
    state: Fingerprint,
    nonce: Fingerprint,
    expires_at: i64,
}

impl Request<'_> {
    fn verify(self, consent: Consent<'_>, policy: Policy<'_>, now: i64) -> Result<Spent, Denial> {
        let ttl = self
            .expires_at
            .checked_sub(self.issued_at)
            .ok_or(Denial::InvalidTime)?;
        if self.issued_at < 0
            || self.issued_at > now
            || !(1..=policy.max_ttl_seconds).contains(&ttl)
        {
            return Err(Denial::InvalidTime);
        }
        if !subset(self.requested_scopes, policy.allowed_scopes)
            || !subset(consent.granted_scopes, self.requested_scopes)
        {
            return Err(Denial::InvalidScope);
        }

        // Decode as well as checking the alphabet to reject noncanonical pad bits.
        let mut challenge = [0; 32];
        if self.code_challenge_method != "S256"
            || !is_valid_pkce_challenge_s256(self.code_challenge)
            || URL_SAFE_NO_PAD.decode_slice(self.code_challenge, &mut challenge) != Ok(32)
            || digest(challenge) == digest([0; 32])
        {
            return Err(Denial::InvalidPkce);
        }

        let state = digest(self.expected.state_digest);
        let nonce = digest(self.expected.nonce_digest);
        let zero = digest([0; 32]);
        // Equality to a nonzero expectation also excludes zero presentations.
        if (state == zero)
            | (nonce == zero)
            | (state == nonce)
            | (state != digest(consent.presented.state_digest))
            | (nonce != digest(consent.presented.nonce_digest))
        {
            return Err(Denial::InvalidProof);
        }
        Ok(Spent {
            state,
            nonce,
            expires_at: self.expires_at,
        })
    }
}

struct Slot<'a> {
    registration: Registration<'a>,
    fence: Option<Fence>,
    last_now: i64,
    sealed_until: Option<i64>,
    spent: Vec<Spent>,
}

impl Slot<'_> {
    fn consume(&mut self, proof: Spent, now: i64) -> Result<(), Denial> {
        // Even an expired, otherwise valid ceremony must stay expired on rollback.
        self.last_now = now;
        self.spent.retain(|entry| now < entry.expires_at);
        if now >= proof.expires_at {
            return Err(Denial::InvalidTime);
        }
        if self.sealed_until.is_some_and(|end| now < end) {
            return Err(Denial::Replay);
        }
        // Check both values across the entire live cache. A replay cannot
        // extend the seal using a new expiry or refresh it by retrying.
        self.sealed_until = self
            .spent
            .iter()
            .filter(|entry| (entry.state == proof.state) | (entry.nonce == proof.nonce))
            .map(|entry| entry.expires_at)
            .max();
        if self.sealed_until.is_some() {
            return Err(Denial::Replay);
        }
        if self.spent.len() >= MAX_NONCES_PER_AGENT {
            return Err(Denial::Capacity);
        }
        self.spent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.spent.push(proof);
        Ok(())
    }
}

pub struct AgentOAuthConsentGuard<'a> {
    tenant_id: i64,
    slots: Vec<Slot<'a>>,
}

impl<'a> AgentOAuthConsentGuard<'a> {
    /// Pin one generation per agent/user pair. Runtime traffic cannot create
    /// slots, evict another user's proof or exhaust space for revocations.
    pub fn new(tenant_id: i64, roster: &[Registration<'a>]) -> Result<Self, Denial> {
        if tenant_id <= 0 || roster.is_empty() {
            return Err(Denial::WrongBinding);
        }
        if roster.len() > MAX_TENANT_BINDINGS {
            return Err(Denial::Capacity);
        }
        let mut slots: Vec<Slot<'a>> = Vec::new();
        slots
            .try_reserve_exact(roster.len())
            .map_err(|_| Denial::Capacity)?;
        for &registration in roster {
            let key = registration.binding;
            key.validate(tenant_id)?;
            if slots.iter().any(|slot| {
                let other = slot.registration.binding;
                key.agent_id == other.agent_id && key.user_id == other.user_id
            }) {
                return Err(Denial::WrongBinding);
            }
            registration.ceiling.within(Policy {
                allowed_scopes: ALL_SUPPORTED_SCOPES,
                max_ttl_seconds: MAX_TTL_SECONDS,
            })?;
            slots.push(Slot {
                registration,
                fence: None,
                last_now: 0,
                sealed_until: None,
                spent: Vec::new(),
            });
        }
        Ok(Self { tenant_id, slots })
    }

    /// Clockless delivery of trusted authority events, even without a caller.
    /// A successful observation grants no rights.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        self.observe_binding(live, live.binding).map(|_| ())
    }

    fn observe_binding(
        &mut self,
        live: Live<'_>,
        expected: Binding<'_>,
    ) -> Result<&mut Slot<'a>, Denial> {
        live.binding.validate(self.tenant_id)?;
        let slot = self
            .slots
            .iter_mut()
            .find(|slot| slot.registration.binding == live.binding)
            .ok_or(Denial::WrongBinding)?;
        // A trusted stop applies to its exact registration even if paired
        // with a foreign request. Never disclose that latch to the other key.
        if let Some(fence) = live.fence {
            slot.fence.get_or_insert(fence);
        }
        if expected != live.binding {
            return Err(Denial::WrongBinding);
        }
        if let Some(fence) = slot.fence {
            return Err(Denial::Fenced(fence));
        }
        Ok(slot)
    }

    /// Consume the decision once, before issuance. Never refund a failed issue.
    pub fn authorize(
        &mut self,
        user: &UserPrincipal,
        live: Live<'_>,
        request: Request<'_>,
        consent: Consent<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let caller = Caller {
            user_id: user.user(),
            generation: user.generation(),
            domain_id: user.domain_id(),
            guest: user.is_guest(),
            impersonating: user.impersonator().is_some(),
            agent_backed: user.agent_grant_id().is_some(),
        };
        self.check(caller, live, request, consent, now)
    }

    fn check(
        &mut self,
        caller: Caller,
        live: Live<'_>,
        request: Request<'_>,
        consent: Consent<'_>,
        now: i64,
    ) -> Result<(), Denial> {
        let slot = self.observe_binding(live, request.binding)?;
        caller.require_direct_user(live.binding)?;
        if !live.eligible {
            return Err(Denial::Forbidden);
        }
        live.policy.within(slot.registration.ceiling)?;
        if now < 0 || now < slot.last_now || now.checked_add(MAX_TTL_SECONDS).is_none() {
            return Err(Denial::InvalidTime);
        }
        let proof = request.verify(consent, live.policy, now)?;
        slot.consume(proof, now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCOPES: &[&str] = &["mail:read", "drive:read"];
    const POLICY: Policy<'_> = Policy {
        allowed_scopes: SCOPES,
        max_ttl_seconds: 60,
    };

    fn binding() -> Binding<'static> {
        Binding {
            tenant_id: 7,
            agent_id: "assistant",
            user_id: ActorId::new(11).unwrap(),
            generation: Generation(3),
        }
    }

    fn guard() -> AgentOAuthConsentGuard<'static> {
        let key = binding();
        let roster = [
            key,
            Binding {
                agent_id: "second",
                ..key
            },
            Binding {
                user_id: ActorId::new(12).unwrap(),
                ..key
            },
        ]
        .map(|binding| Registration {
            binding,
            ceiling: POLICY,
        });
        AgentOAuthConsentGuard::new(7, &roster).unwrap()
    }

    fn ceremony(
        key: Binding<'static>,
        id: u8,
    ) -> (Caller, Live<'static>, Request<'static>, Consent<'static>) {
        let caller = Caller {
            user_id: key.user_id,
            generation: key.generation,
            domain_id: Some(key.tenant_id),
            guest: false,
            impersonating: false,
            agent_backed: false,
        };
        let live = Live {
            binding: key,
            eligible: true,
            fence: None,
            policy: POLICY,
        };
        let expected = Proof {
            state_digest: [id; 32],
            nonce_digest: [!id; 32],
        };
        let request = Request {
            binding: key,
            requested_scopes: SCOPES,
            code_challenge_method: "S256",
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
            expected,
            issued_at: 0,
            expires_at: 60,
        };
        let consent = Consent {
            granted_scopes: SCOPES,
            presented: expected,
        };
        (caller, live, request, consent)
    }

    #[test]
    fn roster_is_bounded_exact_and_has_one_generation_per_pair() {
        let key = binding();
        let reg = Registration {
            binding: key,
            ceiling: POLICY,
        };
        assert!(AgentOAuthConsentGuard::new(7, &[]).is_err());
        assert!(AgentOAuthConsentGuard::new(7, &[reg; MAX_TENANT_BINDINGS + 1]).is_err());
        let other = Registration {
            binding: Binding {
                generation: Generation(4),
                ..key
            },
            ..reg
        };
        assert!(AgentOAuthConsentGuard::new(7, &[reg, other]).is_err());
        for agent_id in [
            "",
            "*",
            "a b",
            "a\u{c}",
            "a\u{115f}",
            "a\u{e0100}",
            &"a".repeat(513),
        ] {
            let binding = Binding { agent_id, ..key };
            assert!(AgentOAuthConsentGuard::new(7, &[Registration { binding, ..reg }]).is_err());
        }
        for max_ttl_seconds in [0, MAX_TTL_SECONDS + 1, i64::MAX] {
            let ceiling = Policy {
                max_ttl_seconds,
                ..POLICY
            };
            assert!(AgentOAuthConsentGuard::new(7, &[Registration { ceiling, ..reg }]).is_err());
        }
    }

    #[test]
    fn only_matching_direct_eligible_users_can_consent() {
        let mut guard = guard();
        let (user, live, req, consent) = ceremony(binding(), 1);
        for caller in [
            Caller {
                domain_id: None,
                ..user
            },
            Caller {
                domain_id: Some(8),
                ..user
            },
            Caller {
                user_id: ActorId::new(12).unwrap(),
                ..user
            },
            Caller {
                generation: Generation(0),
                ..user
            },
            Caller {
                generation: Generation(2),
                ..user
            },
            Caller {
                guest: true,
                ..user
            },
            Caller {
                impersonating: true,
                ..user
            },
            Caller {
                agent_backed: true,
                ..user
            },
        ] {
            assert_eq!(
                guard.check(caller, live, req, consent, 1),
                Err(Denial::Forbidden)
            );
        }
        let inactive = Live {
            eligible: false,
            ..live
        };
        assert_eq!(
            guard.check(user, inactive, req, consent, 1),
            Err(Denial::Forbidden)
        );
        assert_eq!(guard.check(user, live, req, consent, 0), Ok(()));
    }

    #[test]
    fn both_terminal_fences_precede_auth_policy_and_time_but_require_the_full_key() {
        let (user, live, req, consent) = ceremony(binding(), 1);
        let key = live.binding;
        let foreign = [
            Binding {
                tenant_id: 8,
                ..key
            },
            Binding {
                agent_id: "different",
                ..key
            },
            Binding {
                user_id: ActorId::new(99).unwrap(),
                ..key
            },
            Binding {
                generation: Generation(0),
                ..key
            },
            Binding {
                generation: Generation(4),
                ..key
            },
        ];
        for fence in [Fence::KillSwitch, Fence::Revoked] {
            let mut fresh = guard();
            let mut guard = guard();
            let stopped = Live {
                fence: Some(fence),
                eligible: false,
                policy: Policy {
                    max_ttl_seconds: 0,
                    ..POLICY
                },
                ..live
            };
            for binding in foreign {
                assert_eq!(
                    guard.observe(Live { binding, ..stopped }),
                    Err(Denial::WrongBinding)
                );
                assert_eq!(
                    guard.check(user, live, Request { binding, ..req }, consent, 1),
                    Err(Denial::WrongBinding)
                );
            }
            assert_eq!(guard.observe(live), Ok(()));
            let agent = Caller {
                agent_backed: true,
                ..user
            };
            assert_eq!(
                guard.check(agent, stopped, req, consent, -1),
                Err(Denial::Fenced(fence))
            );
            assert_eq!(
                guard.check(user, live, req, consent, i64::MAX),
                Err(Denial::Fenced(fence))
            );
            assert_eq!(guard.observe(live), Err(Denial::Fenced(fence)));
            for binding in foreign {
                assert_eq!(
                    guard.check(user, live, Request { binding, ..req }, consent, 1),
                    Err(Denial::WrongBinding)
                );
                assert_eq!(
                    guard.observe(Live { binding, ..live }),
                    Err(Denial::WrongBinding)
                );
            }
            assert_eq!(fresh.observe(stopped), Err(Denial::Fenced(fence)));
            assert_eq!(
                fresh.check(user, live, req, consent, 0),
                Err(Denial::Fenced(fence))
            );
        }
    }

    #[test]
    fn pkce_requires_exact_method_and_canonical_nonzero_sha256_challenge() {
        let mut guard = guard();
        let (user, live, req, consent) = ceremony(binding(), 1);
        for code_challenge_method in ["", "plain", "s256", "S256 ", "S256\n"] {
            let bad = Request {
                code_challenge_method,
                ..req
            };
            assert_eq!(
                guard.check(user, live, bad, consent, 1),
                Err(Denial::InvalidPkce)
            );
        }
        for code_challenge in [
            "",
            &"A".repeat(43),
            &"B".repeat(43),
            &"_".repeat(44),
            &"=".repeat(43),
        ] {
            let bad = Request {
                code_challenge,
                ..req
            };
            assert_eq!(
                guard.check(user, live, bad, consent, 1),
                Err(Denial::InvalidPkce)
            );
        }
        assert_eq!(guard.check(user, live, req, consent, 0), Ok(()));
    }

    #[test]
    fn scope_sets_allow_equality_and_narrowing_only() {
        let mut guard = guard();
        let (user, live, req, consent) = ceremony(binding(), 1);
        for scopes in [
            &[][..],
            &["mail:read", "mail:read"],
            &["mail:*"],
            &["users.impersonate"],
            &["mail:read\n"],
            &["mail:read\u{fe00}"],
            &["MAIL:READ"],
            &["chat:act"],
            &["mail:read"; 12],
        ] {
            let bad = Request {
                requested_scopes: scopes,
                ..req
            };
            assert_eq!(
                guard.check(user, live, bad, consent, 1),
                Err(Denial::InvalidScope)
            );
            let bad = Consent {
                granted_scopes: scopes,
                ..consent
            };
            assert_eq!(
                guard.check(user, live, req, bad, 1),
                Err(Denial::InvalidScope)
            );
        }
        let read = Request {
            requested_scopes: &["mail:read"],
            ..req
        };
        for granted_scopes in [SCOPES, &["drive:read"]] {
            let wider = Consent {
                granted_scopes,
                ..consent
            };
            assert_eq!(
                guard.check(user, live, read, wider, 1),
                Err(Denial::InvalidScope)
            );
        }
        let narrowed = Consent {
            granted_scopes: &["drive:read"],
            ..consent
        };
        assert_eq!(guard.check(user, live, req, narrowed, 0), Ok(()));
        let (_, _, req, consent) = ceremony(binding(), 2);
        assert_eq!(guard.check(user, live, req, consent, 0), Ok(()));
    }

    #[test]
    fn both_digests_must_match_and_be_nonzero() {
        let mut guard = guard();
        let (user, live, req, consent) = ceremony(binding(), 1);
        let good = req.expected;
        for bad in [
            Proof {
                state_digest: [0; 32],
                ..good
            },
            Proof {
                nonce_digest: [0; 32],
                ..good
            },
            Proof {
                nonce_digest: good.state_digest,
                ..good
            },
        ] {
            let request = Request {
                expected: bad,
                ..req
            };
            let decision = Consent {
                presented: bad,
                ..consent
            };
            assert_eq!(
                guard.check(user, live, request, decision, 1),
                Err(Denial::InvalidProof)
            );
        }
        for presented in [
            Proof {
                state_digest: [0; 32],
                ..good
            },
            Proof {
                nonce_digest: [0; 32],
                ..good
            },
            Proof {
                state_digest: [2; 32],
                ..good
            },
            Proof {
                nonce_digest: [2; 32],
                ..good
            },
        ] {
            let bad = Consent {
                presented,
                ..consent
            };
            assert_eq!(
                guard.check(user, live, req, bad, 1),
                Err(Denial::InvalidProof)
            );
        }
        assert_eq!(guard.check(user, live, req, consent, 0), Ok(()));
    }

    #[test]
    fn malformed_times_and_policy_cannot_advance_the_clock_or_spend_a_proof() {
        let mut guard = guard();
        let (user, live, req, consent) = ceremony(binding(), 1);
        for policy in [
            Policy {
                max_ttl_seconds: 0,
                ..POLICY
            },
            Policy {
                max_ttl_seconds: 61,
                ..POLICY
            },
            Policy {
                allowed_scopes: &["chat:read"],
                ..POLICY
            },
            Policy {
                allowed_scopes: &["mail:read", "mail:read"],
                ..POLICY
            },
        ] {
            let bad = Live { policy, ..live };
            assert_eq!(
                guard.check(user, bad, req, consent, 59),
                Err(Denial::InvalidPolicy)
            );
        }
        for (issued_at, expires_at, now) in [
            (0, 60, -1),
            (0, 60, i64::MAX),
            (-1, 1, 0),
            (1, 60, 0),
            (0, 61, 1),
            (0, 0, 0),
            (i64::MIN, i64::MAX, 1),
            (i64::MAX - 1, i64::MAX, i64::MAX - 1),
        ] {
            let bad = Request {
                issued_at,
                expires_at,
                ..req
            };
            assert_eq!(
                guard.check(user, live, bad, consent, now),
                Err(Denial::InvalidTime)
            );
        }
        assert_eq!(guard.check(user, live, req, consent, 1), Ok(()));
        let (_, _, next, decision) = ceremony(binding(), 2);
        assert_eq!(
            guard.check(user, live, next, decision, 0),
            Err(Denial::InvalidTime)
        );
        assert_eq!(guard.check(user, live, next, decision, 1), Ok(()));
    }

    #[test]
    fn expired_ceremony_cannot_be_revived_by_clock_rollback() {
        let mut guard = guard();
        let (user, live, req, consent) = ceremony(binding(), 1);
        for now in [60, 59] {
            assert_eq!(
                guard.check(user, live, req, consent, now),
                Err(Denial::InvalidTime)
            );
        }
        let next = Request {
            issued_at: 60,
            expires_at: 120,
            ..req
        };
        assert_eq!(guard.check(user, live, next, consent, 60), Ok(()));
    }

    #[test]
    fn replay_of_either_value_seals_only_its_binding_until_original_expiry() {
        let key = binding();
        let (user, live, req, consent) = ceremony(key, 1);
        let (_, _, next, decision) = ceremony(key, 2);
        for expected in [
            req.expected,
            Proof {
                state_digest: [3; 32],
                ..req.expected
            },
            Proof {
                nonce_digest: [3; 32],
                ..req.expected
            },
        ] {
            let mut guard = guard();
            let short = Request {
                expires_at: 10,
                ..req
            };
            assert_eq!(guard.check(user, live, short, consent, 1), Ok(()));
            let replay = Request { expected, ..req };
            let repeated = Consent {
                presented: expected,
                ..consent
            };
            assert_eq!(
                guard.check(user, live, replay, repeated, 2),
                Err(Denial::Replay)
            );
            assert_eq!(
                guard.check(user, live, next, decision, 9),
                Err(Denial::Replay)
            );
            for other in [
                Binding {
                    agent_id: "second",
                    ..key
                },
                Binding {
                    user_id: ActorId::new(12).unwrap(),
                    ..key
                },
            ] {
                let (caller, active, request, approval) = ceremony(other, 1);
                assert_eq!(guard.check(caller, active, request, approval, 0), Ok(()));
            }
            assert_eq!(
                guard.check(user, live, short, consent, 10),
                Err(Denial::InvalidTime)
            );
            assert_eq!(guard.check(user, live, next, decision, 10), Ok(()));
            assert_eq!(
                guard.check(user, live, short, consent, 9),
                Err(Denial::InvalidTime)
            );
        }
    }

    #[test]
    fn full_cache_never_evicts_live_entries_and_recovers_at_expiry() {
        let mut guard = guard();
        for id in 1..=MAX_NONCES_PER_AGENT {
            let (user, live, mut req, consent) = ceremony(binding(), u8::try_from(id).unwrap());
            if id == 1 {
                req.expires_at = 5;
            }
            assert_eq!(guard.check(user, live, req, consent, 0), Ok(()));
        }
        let (user, live, req, consent) = ceremony(binding(), 90);
        assert_eq!(
            guard.check(user, live, req, consent, 4),
            Err(Denial::Capacity)
        );
        let other = Binding {
            agent_id: "second",
            ..binding()
        };
        let (caller, active, request, approval) = ceremony(other, 90);
        assert_eq!(guard.check(caller, active, request, approval, 4), Ok(()));
        assert_eq!(guard.check(user, live, req, consent, 5), Ok(()));
        let (_, _, older, decision) = ceremony(binding(), 2);
        assert_eq!(
            guard.check(user, live, older, decision, 5),
            Err(Denial::Replay)
        );
        let new = Request {
            issued_at: 60,
            expires_at: 120,
            ..req
        };
        assert_eq!(guard.check(user, live, new, consent, 60), Ok(()));
    }
}

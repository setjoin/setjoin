//! RFC 8617 order and policy checks on the complete parsed ARC inventory.
//! Serialize checks and authority updates per local domain generation. Preserve
//! the terminal state, policy and clock floors and live replay keys on restart.
//! Only the original message can proceed to AMS, body and seal verification.
//! Never retry with a repaired chain or infer sealer trust from these checks.
#![forbid(unsafe_code)]

use crate::arc_chain_validator::MAX_SETS;
pub use crate::arc_instance_chain_cap_guard::Binding;
pub use crate::dkim_key_bits_floor_guard::State;
use crate::dkim_key_length_floor_guard::Scope;
use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::Generation;
use sha2::{digest::CtOutput, Sha256};
use std::collections::BTreeSet;

const MAX_REPLAYS: usize = 1024;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Policy {
    /// Inclusive limit on complete ARC sets, from 1 through 50.
    pub max_chain: usize,
    /// When false, a final cv=fail may be reported as Outcome::Failed.
    pub require_pass_chain: bool,
    pub allow_rsa_sha256: bool,
    pub allow_ed25519_sha256: bool,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            max_chain: MAX_SETS,
            require_pass_chain: true,
            allow_rsa_sha256: true,
            allow_ed25519_sha256: true,
        }
    }
}

impl Policy {
    fn validate(self) -> Result<Self, Denial> {
        if !(1..=MAX_SETS).contains(&self.max_chain)
            || !(self.allow_rsa_sha256 || self.allow_ed25519_sha256)
        {
            return Err(Denial::InvalidPolicy);
        }
        Ok(self)
    }

    fn intersect(self, live: Self) -> Result<Self, Denial> {
        live.validate()?;
        Self {
            max_chain: self.max_chain.min(live.max_chain),
            require_pass_chain: self.require_pass_chain || live.require_pass_chain,
            allow_rsa_sha256: self.allow_rsa_sha256 && live.allow_rsa_sha256,
            allow_ed25519_sha256: self.allow_ed25519_sha256 && live.allow_ed25519_sha256,
        }
        .validate()
    }

    fn check_algorithm(self, algorithm: &str) -> Result<(), Denial> {
        match algorithm {
            "rsa-sha256" if self.allow_rsa_sha256 => Ok(()),
            "ed25519-sha256" if self.allow_ed25519_sha256 => Ok(()),
            _ => Err(Denial::UnsupportedAlgorithm),
        }
    }
}

/// Fresh authority snapshot. Report the strongest applicable state.
#[derive(Clone, Copy)]
pub struct Live {
    pub binding: Binding,
    pub state: State,
    pub policy: Policy,
}

/// One field per original header, with the exact unpadded tag tokens. The
/// parser must reject ambiguous, duplicate or missing tags before projection.
/// No signer names, selectors, results payloads or signature bytes are needed.
#[derive(Clone, Copy)]
pub enum Field<'a> {
    Seal { algorithm: &'a str, cv: &'a str },
    MessageSignature { algorithm: &'a str },
    AuthenticationResults,
}

#[derive(Clone, Copy)]
pub struct Header<'a> {
    /// Original decimal i= token, before numeric conversion.
    pub instance: &'a str,
    pub field: Field<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Trusted, unique message evaluation key and exclusive deadline. Keep
    /// both fixed across attempts, including after a rejected inventory.
    pub evaluation_sha256: [u8; 32],
    pub expires_at: i64,
    /// Oldest set first, retaining duplicates. Any order within a triplet.
    pub headers: &'a [Header<'a>],
}

#[must_use]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    ProceedToVerification {
        instances: usize,
    },
    /// A relaxed policy may report a failed final seal. Never authenticate,
    /// extend or otherwise rely on this chain.
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    ClockRegression,
    InvalidDigest,
    Expired,
    Replay,
    Capacity,
    MissingChain,
    DepthExceeded,
    IncompleteSet,
    DuplicateField,
    InvalidInstance,
    UnsupportedAlgorithm,
    InvalidCv,
    ChainFailed,
}

// Security column of admin-identity's private roles::PERM_CLASSES. The
// catalog test includes permissions shared with other classes.
const SECURITY_PERMISSIONS: &[&str] = &[
    "users.read",
    "users.suspend",
    "users.password_reset",
    "roles.manage",
    "security.write",
    "mail.security",
    "identity.write",
    "mam.write",
    "compliance.write",
    "compliance.read",
    "scope_sets.manage",
    "approvals.view",
    "approvals.manage",
    "sharing.read",
    "sharing.manage",
    "access.policy_read",
    "access.policy_write",
    "exchange.assessment.read",
    "exchange.assessment.decide",
    "exchange.assessment.publish",
];

fn require_security(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: bool,
) -> Result<(), Denial> {
    // Scope and OU reach aggregate across grants. Require one local role
    // so a second grant cannot supply the missing reach.
    if admin_scope != Some(tenant)
        || roles != 1
        || !unconfined
        || global_any
        || classes.is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || permissions.len() > SECURITY_PERMISSIONS.len()
        || !permissions.contains("mail.security")
        || permissions.contains("users.impersonate")
        || permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

fn authorize(tenant: i64, user: &UserPrincipal, admin: &AdminPrincipal) -> Result<(), Denial> {
    // Checks the sealed user.domain_id() == Some(tenant), nonzero session
    // generation and absence of guest, agent and impersonation authority.
    Scope::require_direct_user(user, tenant).map_err(|_| Denial::Forbidden)?;
    if user.user() != admin.actor() || user.generation() != admin.generation() {
        return Err(Denial::Forbidden);
    }
    require_security(
        tenant,
        admin.enforced_domain_scope(),
        admin.role_group_ids().len(),
        admin.is_unconfined(),
        admin.sod_enforced().then(|| admin.active_sod_classes()),
        admin.permissions(),
        admin.global_any(&crate::MAIL_SECURITY),
    )
}

type Key = CtOutput<Sha256>;

pub struct ArcChainOrderPinGuard {
    binding: Binding,
    terminal: State,
    held_floor: Policy,
    last_now: i64,
    replays: Vec<(Key, i64)>,
}

impl ArcChainOrderPinGuard {
    pub fn new(binding: Binding, policy: Policy) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.domain_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: State::Active,
            held_floor: policy.validate()?,
            last_now: 0,
            replays: Vec::new(),
        })
    }

    /// Clockless trusted status updates. Quarantine is reversible and only
    /// disclosed by an authorized check.
    pub fn observe(&mut self, binding: Binding, state: State) -> Result<(), Denial> {
        if binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let strongest = self.terminal.max(state);
        let reason = match strongest {
            State::Active | State::Quarantined => return Ok(()),
            State::Disabled => Denial::Disabled,
            State::Revoked => Denial::Revoked,
            State::Compromised => Denial::Compromised,
            State::Locked => Denial::Locked,
            State::Immutable => Denial::Immutable,
            State::LegalHold => Denial::LegalHold,
        };
        self.terminal = strongest;
        Err(reason)
    }

    /// Supply fresh sealed principals and trusted UTC Unix seconds.
    pub fn check(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        live: Live,
        request: Request<'_>,
        now: i64,
    ) -> Result<Outcome, Denial> {
        self.check_with(live, request, now, |tenant| authorize(tenant, user, admin))
    }

    fn check_with(
        &mut self,
        live: Live,
        request: Request<'_>,
        now: i64,
        authorize: impl FnOnce(i64) -> Result<(), Denial>,
    ) -> Result<Outcome, Denial> {
        if request.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live.binding, live.state)?;
        authorize(self.binding.tenant_id)?;
        if live.state == State::Quarantined {
            return Err(Denial::Quarantined);
        }
        let floor = self.held_floor.intersect(live.policy)?;
        if now < 0 || jiff::Timestamp::from_second(now).is_err() {
            return Err(Denial::InvalidClock);
        }
        if now < self.last_now {
            return Err(Denial::ClockRegression);
        }
        // A malformed message cannot undo valid authority evidence.
        self.held_floor = floor;
        self.last_now = now;
        self.consume(request.evaluation_sha256, request.expires_at, now)?;
        check_inventory(floor, request.headers)
    }

    fn consume(&mut self, digest: [u8; 32], expires_at: i64, now: i64) -> Result<(), Denial> {
        let key = Key::new(digest.into());
        if key == Key::new([0; 32].into()) {
            return Err(Denial::InvalidDigest);
        }
        if expires_at <= now || jiff::Timestamp::from_second(expires_at).is_err() {
            return Err(Denial::Expired);
        }
        self.replays.retain(|(_, end)| *end > now);
        if self.replays.iter().any(|(prior, _)| prior == &key) {
            return Err(Denial::Replay);
        }
        if self.replays.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.replays.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.replays.push((key, expires_at));
        Ok(())
    }
}

fn check_inventory(policy: Policy, headers: &[Header<'_>]) -> Result<Outcome, Denial> {
    if headers.is_empty() {
        return Err(Denial::MissingChain);
    }
    let limit = policy
        .max_chain
        .checked_mul(3)
        .ok_or(Denial::InvalidPolicy)?;
    if headers.len() > limit {
        return Err(Denial::DepthExceeded);
    }
    let (sets, remainder) = headers.as_chunks::<3>();
    if !remainder.is_empty() {
        return Err(Denial::IncompleteSet);
    }
    let instances = sets.len();
    for (expected, set) in (1..=instances).zip(sets) {
        let mut seal = None;
        let mut signature = false;
        let mut results = false;
        for header in set {
            let i = header.instance;
            if !(1..=2).contains(&i.len())
                || i.starts_with('0')
                || !i.bytes().all(|b| b.is_ascii_digit())
                || i.parse::<usize>() != Ok(expected)
            {
                return Err(Denial::InvalidInstance);
            }
            match header.field {
                Field::Seal { algorithm, cv } if seal.is_none() => {
                    policy.check_algorithm(algorithm)?;
                    seal = Some(cv);
                }
                Field::MessageSignature { algorithm } if !signature => {
                    policy.check_algorithm(algorithm)?;
                    signature = true;
                }
                Field::AuthenticationResults if !results => results = true,
                _ => return Err(Denial::DuplicateField),
            }
        }
        // Three distinct kinds in three slots guarantee one of each.
        let cv = seal.ok_or(Denial::IncompleteSet)?;
        if expected > 1 && cv.eq_ignore_ascii_case("fail") {
            if policy.require_pass_chain || expected != instances {
                return Err(Denial::ChainFailed);
            }
            return Ok(Outcome::Failed);
        }
        let required = if expected == 1 { "none" } else { "pass" };
        if !cv.eq_ignore_ascii_case(required) {
            return Err(Denial::InvalidCv);
        }
    }
    Ok(Outcome::ProceedToVerification { instances })
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Outcome::ProceedToVerification;

    const BINDING: Binding = Binding {
        tenant_id: 1,
        domain_id: 2,
        generation: Generation(3),
    };
    const RELAXED: Policy = Policy {
        max_chain: MAX_SETS,
        require_pass_chain: false,
        allow_rsa_sha256: true,
        allow_ed25519_sha256: true,
    };
    const LIVE: Live = Live {
        binding: BINDING,
        state: State::Active,
        policy: RELAXED,
    };
    const ED: &str = "ed25519-sha256";
    const RSA: &str = "rsa-sha256";

    fn set<'a>(instance: &'a str, cv: &'a str) -> [Header<'a>; 3] {
        [
            Field::Seal { algorithm: ED, cv },
            Field::MessageSignature { algorithm: ED },
            Field::AuthenticationResults,
        ]
        .map(|field| Header { instance, field })
    }

    fn request<'a>(key: u8, headers: &'a [Header<'a>]) -> Request<'a> {
        Request {
            binding: BINDING,
            evaluation_sha256: [key; 32],
            expires_at: 100,
            headers,
        }
    }

    fn allow(tenant: i64) -> Result<(), Denial> {
        assert_eq!(tenant, BINDING.tenant_id);
        Ok(())
    }

    #[test]
    fn accepts_one_through_fifty_complete_sets_only() {
        let numbers: Vec<_> = (1..=MAX_SETS).map(|n| n.to_string()).collect();
        let mut headers = Vec::new();
        let policy = Policy::default();
        assert_eq!(check_inventory(policy, &headers), Err(MissingChain));
        for (index, i) in numbers.iter().enumerate() {
            let mut fields = set(i, if index == 0 { "NoNe" } else { "PaSS" });
            fields.rotate_left(index % 3);
            headers.extend(fields);
            assert_eq!(
                check_inventory(policy, &headers),
                Ok(ProceedToVerification {
                    instances: index + 1
                })
            );
        }
        headers.extend(set("51", "pass"));
        assert_eq!(check_inventory(policy, &headers), Err(DepthExceeded));
    }

    #[test]
    fn no_seal_gaps_reordering_duplicates_or_partial_sets() {
        let chain = [set("1", "none"), set("2", "pass"), set("3", "pass")].concat();
        for index in 3..6 {
            let mut missing = chain.clone();
            missing.remove(index);
            assert_eq!(check_inventory(RELAXED, &missing), Err(IncompleteSet));
            let mut duplicate = chain.clone();
            duplicate[index] = chain[if index == 3 { 5 } else { index - 1 }];
            assert_eq!(check_inventory(RELAXED, &duplicate), Err(DuplicateField));
            let mut swapped = chain.clone();
            swapped.swap(index, index - 3);
            assert_eq!(check_inventory(RELAXED, &swapped), Err(InvalidInstance));
            for token in [
                "", "0", "1", "3", "02", "+2", "-0.0", " 2", "2;", "51", "2; i=2",
            ] {
                let mut bad = chain.clone();
                bad[index].instance = token;
                assert_eq!(check_inventory(RELAXED, &bad), Err(InvalidInstance));
            }
        }
        for i in ["1", "3"] {
            let gap = [set("1", "none"), set(i, "pass")].concat();
            assert_eq!(check_inventory(RELAXED, &gap), Err(InvalidInstance));
        }
    }

    #[test]
    fn failed_chain_cannot_recover_or_grant_verification() {
        for cv in ["pass", "fail", "", "none; cv=pass"] {
            assert_eq!(check_inventory(RELAXED, &set("1", cv)), Err(InvalidCv));
        }
        for cv in ["none", "unknown", "", "pass; cv=fail"] {
            let chain = [set("1", "none"), set("2", cv)].concat();
            assert_eq!(check_inventory(RELAXED, &chain), Err(InvalidCv));
        }
        let mut chain = [set("1", "none"), set("2", "FaIl")].concat();
        assert_eq!(check_inventory(RELAXED, &chain), Ok(Outcome::Failed));
        assert_eq!(check_inventory(Policy::default(), &chain), Err(ChainFailed));
        chain.extend(set("3", "pass"));
        assert_eq!(check_inventory(RELAXED, &chain), Err(ChainFailed));
    }

    #[test]
    fn tokens_are_exact_and_diagnostics_never_echo_them() {
        for ch in [
            '\u{c}',
            '\u{85}',
            '\u{a0}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{3164}',
            '\u{ffa0}',
            '\u{fe00}',
            '\u{fe0f}',
            '\u{e0100}',
            '\u{e01ef}',
        ] {
            assert_eq!(
                check_inventory(RELAXED, &set(&format!("1{ch}"), "none")),
                Err(InvalidInstance)
            );
            assert_eq!(
                check_inventory(RELAXED, &set("1", &format!("none{ch}"))),
                Err(InvalidCv)
            );
            let algorithm = format!("{ED}{ch}");
            let mut fields = set("1", "none");
            fields[1].field = Field::MessageSignature {
                algorithm: &algorithm,
            };
            assert_eq!(check_inventory(RELAXED, &fields), Err(UnsupportedAlgorithm));
        }
        for algorithm in [
            "rsa-sha1",
            "",
            "private._domainkey.relay.test",
            "a=ed25519-sha256",
        ] {
            let mut fields = set("1", "none");
            fields[0].field = Field::Seal {
                algorithm,
                cv: "none",
            };
            assert_eq!(
                format!("{:?}", check_inventory(RELAXED, &fields)),
                "Err(UnsupportedAlgorithm)"
            );
        }
    }

    #[test]
    fn both_bindings_precede_observation_and_disclosure() -> Result<(), Denial> {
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
                ArcChainOrderPinGuard::new(binding, RELAXED),
                Err(InvalidBinding)
            ));
        }
        for binding in [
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
        ] {
            let mut g = ArcChainOrderPinGuard::new(BINDING, RELAXED)?;
            let req = request(1, &[]);
            let stop = Live {
                state: State::LegalHold,
                ..LIVE
            };
            for state in [State::Active, State::Revoked] {
                let prior = g.observe(BINDING, state);
                assert_eq!(g.observe(binding, State::LegalHold), Err(InvalidBinding));
                for (live, request) in [
                    (Live { binding, ..stop }, req),
                    (stop, Request { binding, ..req }),
                    (
                        Live {
                            state: State::Quarantined,
                            ..LIVE
                        },
                        Request { binding, ..req },
                    ),
                ] {
                    assert_eq!(
                        g.check_with(live, request, -1, |_| unreachable!()),
                        Err(InvalidBinding)
                    );
                }
                assert_eq!(g.observe(BINDING, State::Active), prior);
            }
        }
        Ok(())
    }

    #[test]
    fn clockless_evidence_only_strengthens_even_without_authority() -> Result<(), Denial> {
        let mut g = ArcChainOrderPinGuard::new(BINDING, RELAXED)?;
        for (state, reason) in [
            (State::Disabled, Disabled),
            (State::Revoked, Revoked),
            (State::Compromised, Compromised),
            (State::Locked, Locked),
            (State::Immutable, Immutable),
            (State::LegalHold, LegalHold),
        ] {
            let live = Live {
                state,
                policy: Policy {
                    max_chain: 0,
                    ..RELAXED
                },
                ..LIVE
            };
            assert_eq!(
                g.check_with(live, request(0, &[]), i64::MAX, |_| unreachable!()),
                Err(reason)
            );
            assert_eq!(g.observe(BINDING, State::Active), Err(reason));
            assert_eq!(g.observe(BINDING, State::Disabled), Err(reason));
        }
        assert_eq!(g.observe(BINDING, State::Revoked), Err(LegalHold));
        let mut g = ArcChainOrderPinGuard::new(BINDING, RELAXED)?;
        assert_eq!(g.observe(BINDING, State::Compromised), Err(Compromised));
        assert_eq!(g.observe(BINDING, State::Revoked), Err(Compromised));
        Ok(())
    }

    #[test]
    fn authorize_before_quarantine_policy_clock_replay_and_inventory() -> Result<(), Denial> {
        let mut g = ArcChainOrderPinGuard::new(BINDING, RELAXED)?;
        let quarantine = Live {
            state: State::Quarantined,
            ..LIVE
        };
        let req = request(1, &[]);
        for live in [
            quarantine,
            Live {
                policy: Policy {
                    max_chain: 0,
                    ..RELAXED
                },
                ..LIVE
            },
            LIVE,
        ] {
            for now in [-1, 50] {
                assert_eq!(
                    g.check_with(live, req, now, |_| Err(Forbidden)),
                    Err(Forbidden)
                );
            }
        }
        assert_eq!(g.check_with(quarantine, req, -1, allow), Err(Quarantined));
        assert_eq!(
            g.check_with(LIVE, request(1, &set("1", "none")), 0, allow),
            Ok(ProceedToVerification { instances: 1 })
        );
        assert_eq!(
            g.check_with(LIVE, req, 0, |_| Err(Forbidden)),
            Err(Forbidden)
        );
        Ok(())
    }

    #[test]
    fn stale_policy_cannot_reopen_any_limit_after_a_rejected_message() -> Result<(), Denial> {
        let mut g = ArcChainOrderPinGuard::new(BINDING, RELAXED)?;
        let strict = Policy {
            max_chain: 2,
            require_pass_chain: true,
            allow_rsa_sha256: false,
            ..RELAXED
        };
        let failed = [set("1", "none"), set("2", "fail")].concat();
        let live = Live {
            policy: strict,
            ..LIVE
        };
        assert_eq!(
            g.check_with(live, request(1, &failed), 2, allow),
            Err(ChainFailed)
        );
        assert_eq!(
            g.check_with(LIVE, request(2, &failed), 2, allow),
            Err(ChainFailed)
        );
        let long = [set("1", "none"), set("2", "pass"), set("3", "pass")].concat();
        assert_eq!(
            g.check_with(LIVE, request(3, &long), 2, allow),
            Err(DepthExceeded)
        );
        for (key, index, field) in [
            (
                4,
                0,
                Field::Seal {
                    algorithm: RSA,
                    cv: "none",
                },
            ),
            (5, 1, Field::MessageSignature { algorithm: RSA }),
        ] {
            let mut chain = [set("1", "none"), set("2", "pass")].concat();
            chain[index].field = field;
            assert_eq!(
                g.check_with(LIVE, request(key, &chain), 2, allow),
                Err(UnsupportedAlgorithm)
            );
        }
        assert_eq!(
            g.check_with(LIVE, request(6, &long[..6]), 2, allow),
            Ok(ProceedToVerification { instances: 2 })
        );
        assert_eq!(g.held_floor, strict);
        Ok(())
    }

    #[test]
    fn both_signatures_must_stay_inside_the_algorithm_intersection() -> Result<(), Denial> {
        let rsa_only = Policy {
            allow_ed25519_sha256: false,
            ..RELAXED
        };
        let mut g = ArcChainOrderPinGuard::new(BINDING, rsa_only)?;
        let mut fields = set("1", "none");
        fields[0].field = Field::Seal {
            algorithm: RSA,
            cv: "none",
        };
        assert_eq!(
            g.check_with(LIVE, request(1, &fields), 0, allow),
            Err(UnsupportedAlgorithm)
        );
        fields[1].field = Field::MessageSignature { algorithm: RSA };
        assert_eq!(
            g.check_with(LIVE, request(2, &fields), 0, allow),
            Ok(ProceedToVerification { instances: 1 })
        );
        fields[0].field = Field::Seal {
            algorithm: ED,
            cv: "none",
        };
        assert_eq!(
            g.check_with(LIVE, request(3, &fields), 0, allow),
            Err(UnsupportedAlgorithm)
        );
        assert_eq!(g.held_floor, rsa_only);
        Ok(())
    }

    #[test]
    fn disjoint_or_invalid_snapshots_cannot_tighten_advance_or_expire_keys() -> Result<(), Denial> {
        let mut g = ArcChainOrderPinGuard::new(BINDING, RELAXED)?;
        let ed_only = Policy {
            allow_rsa_sha256: false,
            ..RELAXED
        };
        let strict = Policy {
            max_chain: 1,
            require_pass_chain: true,
            ..RELAXED
        };
        let disjoint = Policy {
            allow_ed25519_sha256: false,
            ..strict
        };
        assert_eq!(disjoint.validate(), Ok(disjoint));
        let fields = set("1", "none");
        let original = request(1, &fields);
        let next = request(2, &fields);
        let accepted = Ok(ProceedToVerification { instances: 1 });
        assert_eq!(
            g.check_with(
                Live {
                    policy: ed_only,
                    ..LIVE
                },
                original,
                7,
                allow
            ),
            accepted
        );
        for policy in [
            Policy {
                max_chain: 0,
                ..strict
            },
            Policy {
                max_chain: MAX_SETS + 1,
                ..strict
            },
            Policy {
                max_chain: usize::MAX,
                ..strict
            },
            Policy {
                allow_rsa_sha256: false,
                ..disjoint
            },
        ] {
            assert!(matches!(
                ArcChainOrderPinGuard::new(BINDING, policy),
                Err(InvalidPolicy)
            ));
            assert_eq!(
                g.check_with(Live { policy, ..LIVE }, next, 110, allow),
                Err(InvalidPolicy)
            );
        }
        let live = Live {
            policy: disjoint,
            ..LIVE
        };
        for now in [8, 110, i64::MAX] {
            assert_eq!(g.check_with(live, next, now, allow), Err(InvalidPolicy));
        }
        let live = Live {
            policy: strict,
            ..LIVE
        };
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(g.check_with(live, next, now, allow), Err(InvalidClock));
        }
        assert_eq!(g.check_with(live, next, 6, allow), Err(ClockRegression));
        assert_eq!(g.held_floor, ed_only);
        assert_eq!(g.last_now, 7);
        assert_eq!(g.replays.len(), 1);
        assert_eq!(g.check_with(LIVE, original, 7, allow), Err(Replay));
        assert_eq!(g.check_with(LIVE, next, 7, allow), accepted);
        Ok(())
    }

    #[test]
    fn replay_is_per_key_and_only_expired_entries_are_reclaimed() -> Result<(), Denial> {
        let mut g = ArcChainOrderPinGuard::new(BINDING, RELAXED)?;
        let fields = set("1", "none");
        let req = request(1, &fields);
        assert_eq!(
            g.check_with(LIVE, request(0, &fields), 0, allow),
            Err(InvalidDigest)
        );
        for expires_at in [0, i64::MAX] {
            assert_eq!(
                g.check_with(LIVE, Request { expires_at, ..req }, 0, allow),
                Err(Expired)
            );
        }
        assert_eq!(
            g.check_with(LIVE, request(1, &[]), 0, allow),
            Err(MissingChain)
        );
        assert_eq!(g.check_with(LIVE, req, 0, allow), Err(Replay));
        assert_eq!(
            g.check_with(LIVE, request(2, &fields), 0, allow),
            Ok(ProceedToVerification { instances: 1 })
        );
        for n in 2..MAX_REPLAYS {
            let mut digest = [0; 32];
            digest[..size_of::<usize>()].copy_from_slice(&n.to_be_bytes());
            g.consume(digest, if n == 2 { 1 } else { 100 }, 0)?;
        }
        assert_eq!(g.consume([3; 32], 10, 0), Err(Capacity));
        assert_eq!(g.consume([1; 32], 10, 0), Err(Replay));
        g.consume([3; 32], 10, 1)?;
        assert_eq!(g.replays.len(), MAX_REPLAYS);
        assert_eq!(g.consume([2; 32], 10, 1), Err(Replay));
        Ok(())
    }

    #[test]
    fn exact_security_catalog_and_one_local_unconfined_role() {
        let catalog = include_str!("../../admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap()
            .1
            .split_once("];")
            .unwrap()
            .0;
        let security: BTreeSet<_> = catalog
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(key, _)| key.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(
            security,
            SECURITY_PERMISSIONS.iter().map(|p| p.to_string()).collect()
        );
        let classes = BTreeSet::from([String::from("security")]);
        let mixed = BTreeSet::from([String::from("security"), String::from("audit")]);
        let grants = BTreeSet::from([String::from("mail.security")]);
        let local = Some(BINDING.tenant_id);
        let good = Some(&classes);
        let check = |scope, roles, unconfined, sod, perms: &BTreeSet<String>, global| {
            require_security(
                BINDING.tenant_id,
                scope,
                roles,
                unconfined,
                sod,
                perms,
                global,
            )
        };
        assert_eq!(check(local, 1, true, good, &grants, false), Ok(()));
        assert_eq!(check(local, 1, true, good, &security, false), Ok(()));
        for (scope, roles, unconfined, sod, global) in [
            (None, 1, true, good, false),
            (Some(2), 1, true, good, false),
            (local, 0, true, good, false),
            (local, 2, true, good, false),
            (local, 1, false, good, false),
            (local, 1, true, None, false),
            (local, 1, true, Some(&mixed), false),
            (local, 1, true, good, true),
        ] {
            assert_eq!(
                check(scope, roles, unconfined, sod, &grants, global),
                Err(Forbidden)
            );
        }
        assert_eq!(
            check(local, 1, true, good, &BTreeSet::new(), false),
            Err(Forbidden)
        );
        for extra in [
            "users.impersonate",
            "audit.read",
            "domains.write",
            "mail.security.extra",
        ] {
            let mut permissions = grants.clone();
            permissions.insert(extra.into());
            assert_eq!(
                check(local, 1, true, good, &permissions, false),
                Err(Forbidden)
            );
        }
    }
}

//! Receiver-side ARC gate. Serialize one guard per tenant and policy epoch,
//! including retries. Supply fresh authority and the local verifier's complete
//! result for the exact message before fanout. Never trust inbound results.
//! Errors stop admission. Eligibility still requires the independent DMARC
//! override checks and cannot lower any other scanner's disposition.
#![forbid(unsafe_code)]

pub use crate::arc_dmarc_override_guard::{Cv, MAX_ARC_I, MAX_FORWARDERS_PER_TENANT};
#[doc(hidden)]
pub use crate::spam_spf_helo_align_guard::Access;
pub use crate::spam_spf_helo_align_guard::{Binding, Generation, Status};
use std::net::IpAddr;

pub const MAX_REPLAYS: usize = 4096;
pub const MAX_REPLAY_SECONDS: i64 = 86_400;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;
type Digest = [u8; 32];

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// Require pinned intermediaries even for validation without an override.
    /// No mode permits a failed chain or an override through an untrusted hop.
    pub strict_cv: bool,
    pub max_seals: u8,
    pub max_replays: usize,
    pub replay_seconds: i64,
    /// SHA-256 of each exact lowercase ASCII ARC-Seal d= without a root dot.
    pub trusted_sealers: &'a [Digest],
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub status: Status,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request {
    pub binding: Binding,
    /// Receiver digest of all original message bytes including the ARC sets.
    pub message_sha256: Digest,
    pub override_requested: bool,
}

#[derive(Clone, Copy)]
pub struct Seal<'a> {
    pub arc_i: u8,
    pub cv: Cv,
    pub domain: &'a str,
}

/// The local verifier independently binds the message and checks all seals,
/// the newest AMS and unique, complete sets. Map inconclusive results to Fail.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub binding: Binding,
    pub message_sha256: Digest,
    pub cv: Cv,
    /// Every signed claim, oldest first.
    pub seals: &'a [Seal<'a>],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Decision {
    Validated,
    OverrideEligible,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Quarantined,
    Revoked,
    Disabled,
    Aborted,
    Forbidden,
    InvalidPolicy,
    InvalidClock,
    InvalidDigest,
    InvalidChain,
    CvFail,
    UntrustedSealer,
    Replay,
    Capacity,
}

// Exact security column of admin-identity roles::PERM_CLASSES.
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

fn require_direct_user(access: &Access<'_>) -> bool {
    // Compare the sealed actor and session generation independently of the
    // receiving tenant's policy generation.
    access.direct && access.user.0 > 0 && access.user.1 != 0 && access.user == access.admin
}

fn authorize(access: Access<'_>, tenant: i64) -> Result<(), Denial> {
    if !require_direct_user(&access)
        || access.admin_scope != Some(tenant)
        || access.roles != 1
        || !access.unconfined
        || access.global_any
        || access
            .classes
            .is_none_or(|c| c.len() != 1 || !c.contains("security"))
        || access.permissions.len() > SECURITY_PERMISSIONS.len()
        || access.permissions.contains("users.impersonate")
        || !access.permissions.contains("mail.security")
        || access
            .permissions
            .iter()
            .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
    {
        return Err(Denial::Forbidden);
    }
    Ok(())
}

/// Construct in the mail-security host with sealed principals, url 2 and
/// sha2 0.10 with digest/mac enabled by hmac.
#[macro_export]
macro_rules! spam_arc_cv_fail_reject_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_arc_cv_fail_reject_guard::SpamArcCvFailRejectGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                $crate::spam_arc_cv_fail_reject_guard::Access {
                    user: (user.user().get(), user.generation().0),
                    admin: (admin.actor().get(), admin.generation().0),
                    direct: user.domain_id() == Some(tenant_id)
                        && !user.is_guest()
                        && user.impersonator().is_none()
                        && user.agent_grant_id().is_none(),
                    admin_scope: admin.enforced_domain_scope(),
                    roles: admin.role_group_ids().len(),
                    unconfined: admin.is_unconfined() && admin.ou_reach().is_none(),
                    global_any: !admin.global_permissions().is_empty(),
                    classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                    permissions: admin.permissions(),
                }
            },
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host))
                    if host == name)
            },
            |name| {
                use ::sha2::{Digest, Sha256};
                Sha256::digest(name.as_bytes()).into()
            },
            |bytes| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(bytes.into()),
        )
    };
}

struct HeldPolicy<D> {
    strict_cv: bool,
    max_seals: u8,
    max_replays: usize,
    replay_seconds: i64,
    trusted_sealers: Vec<D>,
}

impl<D: Eq> HeldPolicy<D> {
    fn validated(policy: Policy<'_>, ct: fn(Digest) -> D) -> Result<Self, Denial> {
        if !(1..=MAX_ARC_I).contains(&policy.max_seals)
            || !(1..=MAX_REPLAYS).contains(&policy.max_replays)
            || !(1..=MAX_REPLAY_SECONDS).contains(&policy.replay_seconds)
            || !(1..=MAX_FORWARDERS_PER_TENANT).contains(&policy.trusted_sealers.len())
        {
            return Err(Denial::InvalidPolicy);
        }
        let mut trusted_sealers = Vec::new();
        trusted_sealers
            .try_reserve(policy.trusted_sealers.len())
            .map_err(|_| Denial::Capacity)?;
        let zero = ct([0; 32]);
        for &bytes in policy.trusted_sealers {
            let pin = ct(bytes);
            if pin == zero || trusted_sealers.contains(&pin) {
                return Err(Denial::InvalidPolicy);
            }
            trusted_sealers.push(pin);
        }
        Ok(Self {
            strict_cv: policy.strict_cv,
            max_seals: policy.max_seals,
            max_replays: policy.max_replays,
            replay_seconds: policy.replay_seconds,
            trusted_sealers,
        })
    }

    fn intersect(mut self, held: &Self) -> Result<Self, Denial> {
        self.trusted_sealers
            .retain(|pin| held.trusted_sealers.contains(pin));
        if self.trusted_sealers.is_empty() {
            return Err(Denial::InvalidPolicy);
        }
        self.strict_cv |= held.strict_cv;
        self.max_seals = self.max_seals.min(held.max_seals);
        self.max_replays = self.max_replays.min(held.max_replays);
        self.replay_seconds = self.replay_seconds.max(held.replay_seconds);
        Ok(self)
    }
}

type Project<U, A> = for<'a> fn(&'a U, &'a A, i64) -> Access<'a>;

pub struct SpamArcCvFailRejectGuard<U, A, D> {
    binding: Binding,
    terminal: Option<Denial>,
    held_floor: HeldPolicy<D>,
    last_now: i64,
    recent: Vec<(D, i64)>,
    access: Project<U, A>,
    is_domain: fn(&str) -> bool,
    sha256: fn(&str) -> Digest,
    ct_output: fn(Digest) -> D,
}

impl<U, A, D: Eq> SpamArcCvFailRejectGuard<U, A, D> {
    /// Trusted construction hook for the host macro. Never take adapters
    /// from a request.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy<'_>,
        access: Project<U, A>,
        is_domain: fn(&str) -> bool,
        sha256: fn(&str) -> Digest,
        ct_output: fn(Digest) -> D,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        Ok(Self {
            binding,
            terminal: None,
            held_floor: HeldPolicy::validated(policy, ct_output)?,
            last_now: 0,
            recent: Vec::new(),
            access,
            is_domain,
            sha256,
            ct_output,
        })
    }

    /// Clockless trusted status feed. Latch revocation even when a temporary
    /// quarantine takes precedence. Route all caller requests through evaluate.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let s = live.status;
        self.terminal = [
            (s.legal_hold, Denial::LegalHold),
            (s.immutable, Denial::Immutable),
            (s.locked, Denial::Locked),
            (s.compromised, Denial::Compromised),
            (s.revoked, Denial::Revoked),
            (s.disabled, Denial::Disabled),
            (s.aborted, Denial::Aborted),
        ]
        .into_iter()
        .find_map(|(active, reason)| (active || self.terminal == Some(reason)).then_some(reason));
        match self.terminal {
            None | Some(Denial::Revoked | Denial::Disabled | Denial::Aborted) if s.quarantined => {
                Err(Denial::Quarantined)
            }
            other => other.map_or(Ok(()), Err),
        }
    }

    pub fn evaluate(
        &mut self,
        user: &U,
        admin: &A,
        live: Live<'_>,
        request: Request,
        evidence: Evidence<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        if request.binding != self.binding || evidence.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let observed = self.observe(live);
        if matches!(observed, Ok(()) | Err(Denial::Quarantined)) {
            let tenant = self.binding.tenant_id;
            authorize((self.access)(user, admin, tenant), tenant)?;
        }
        observed?;

        let ct = self.ct_output;
        let policy = HeldPolicy::validated(live.policy, ct)?.intersect(&self.held_floor)?;
        if !(0..=MAX_UNIX_SECONDS).contains(&now) || now < self.last_now {
            return Err(Denial::InvalidClock);
        }
        let cutoff = now
            .checked_sub(policy.replay_seconds)
            .ok_or(Denial::InvalidClock)?;
        // Keep the original observation time so a longer window also protects
        // outstanding keys. A smaller cap never evicts a live entry.
        self.held_floor = policy;
        self.last_now = now;
        self.recent.retain(|(_, at)| *at > cutoff);

        if evidence.cv == Cv::Fail {
            return Err(Denial::CvFail);
        }
        let message = ct(request.message_sha256);
        if message == ct([0; 32]) || message != ct(evidence.message_sha256) {
            return Err(Denial::InvalidDigest);
        }
        self.validate_chain(request.override_requested, evidence)?;
        if !request.override_requested {
            return Ok(Decision::Validated);
        }
        if self.recent.iter().any(|(key, _)| *key == message) {
            return Err(Denial::Replay);
        }
        if self.recent.len() >= self.held_floor.max_replays {
            return Err(Denial::Capacity);
        }
        self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.recent.push((message, now));
        Ok(Decision::OverrideEligible)
    }

    fn validate_chain(
        &self,
        override_requested: bool,
        evidence: Evidence<'_>,
    ) -> Result<(), Denial> {
        let seals = evidence.seals;
        if evidence.cv != Cv::Pass
            || seals.is_empty()
            || seals.len() > usize::from(self.held_floor.max_seals)
            || (override_requested && seals.len() < 2)
        {
            return Err(Denial::InvalidChain);
        }
        if seals.iter().any(|s| s.cv == Cv::Fail) {
            return Err(Denial::CvFail);
        }
        for (i, seal) in (1..=MAX_ARC_I).zip(seals) {
            let expected = if i == 1 { Cv::None } else { Cv::Pass };
            if seal.arc_i != i || seal.cv != expected {
                return Err(Denial::InvalidChain);
            }
            let pin = self.domain_pin(seal.domain)?;
            if (self.held_floor.strict_cv
                || override_requested
                || i == 1
                || usize::from(i) == seals.len())
                && !self.held_floor.trusted_sealers.contains(&pin)
            {
                return Err(Denial::UntrustedSealer);
            }
        }
        Ok(())
    }

    fn domain_pin(&self, name: &str) -> Result<D, Denial> {
        // Check wire bytes before URL parsing can trim or normalize anything.
        if name.len() > 253
            || !name.contains('.')
            || !name.split('.').all(|label| {
                (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
            || name.parse::<IpAddr>().map(|ip| ip.to_canonical()).is_ok()
        {
            return Err(Denial::InvalidChain);
        }
        let mut canonical = String::new();
        canonical
            .try_reserve(name.len())
            .map_err(|_| Denial::Capacity)?;
        canonical.push_str(name);
        canonical.make_ascii_lowercase();
        if !(self.is_domain)(&canonical) {
            return Err(Denial::InvalidChain);
        }
        let pin = (self.ct_output)((self.sha256)(&canonical));
        if pin == (self.ct_output)([0; 32]) {
            return Err(Denial::InvalidDigest);
        }
        Ok(pin)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use Decision::*;
    use Denial::*;

    const KEY: Binding = Binding {
        tenant_id: 7,
        generation: Generation(5),
    };
    const ORIGIN: Digest = [1; 32];
    const RELAY: Digest = [2; 32];
    const OTHER: Digest = [3; 32];
    const POLICY: Policy<'static> = Policy {
        strict_cv: false,
        max_seals: MAX_ARC_I,
        max_replays: 3,
        replay_seconds: 10,
        trusted_sealers: &[ORIGIN, RELAY, OTHER],
    };
    const TIGHT: Policy<'static> = Policy {
        strict_cv: true,
        max_seals: 3,
        max_replays: 1,
        replay_seconds: 30,
        trusted_sealers: &[ORIGIN, RELAY],
    };
    const REQUEST: Request = Request {
        binding: KEY,
        message_sha256: [8; 32],
        override_requested: true,
    };
    const FIRST: Seal<'static> = Seal {
        arc_i: 1,
        cv: Cv::None,
        domain: "Origin.EXAMPLE",
    };
    const LAST: Seal<'static> = Seal {
        arc_i: 2,
        cv: Cv::Pass,
        domain: "relay.example",
    };
    const PROOF: Evidence<'static> = Evidence {
        binding: KEY,
        cv: Cv::Pass,
        message_sha256: REQUEST.message_sha256,
        seals: &[FIRST, LAST],
    };

    struct Admin {
        user: (i64, u64),
        actor: (i64, u64),
        scope: Option<i64>,
        roles: usize,
        global: bool,
        unconfined: bool,
        classes: Option<BTreeSet<String>>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            user: (42, 19),
            actor: (42, 19),
            scope: Some(KEY.tenant_id),
            roles: 1,
            global: false,
            unconfined: true,
            classes: Some(BTreeSet::from(["security".into()])),
            permissions: BTreeSet::from(["mail.security".into()]),
        }
    }

    type Guard = SpamArcCvFailRejectGuard<bool, Admin, Digest>;

    fn make(binding: Binding, policy: Policy<'_>) -> Result<Guard, Denial> {
        Guard::with_host(
            binding,
            policy,
            |direct, a, tenant| Access {
                user: a.user,
                admin: a.actor,
                direct: *direct && tenant == KEY.tenant_id,
                admin_scope: a.scope,
                roles: a.roles,
                global_any: a.global,
                unconfined: a.unconfined,
                classes: a.classes.as_ref(),
                permissions: &a.permissions,
            },
            |name| !matches!(name, "127.1" | "0x7f.1" | "xn--bad.example"),
            |name| match name {
                "origin.example" => ORIGIN,
                "relay.example" => RELAY,
                "other.example" => OTHER,
                "zero.example" => [0; 32],
                _ => [4; 32],
            },
            |bytes| bytes,
        )
    }

    fn guard() -> Guard {
        make(KEY, POLICY).unwrap()
    }

    fn live() -> Live<'static> {
        Live {
            binding: KEY,
            status: Status::default(),
            policy: POLICY,
        }
    }

    fn check(g: &mut Guard, state: Live<'_>, key: u8, now: i64) -> Result<Decision, Denial> {
        let message_sha256 = [key; 32];
        g.evaluate(
            &true,
            &admin(),
            state,
            Request {
                message_sha256,
                ..REQUEST
            },
            Evidence {
                message_sha256,
                ..PROOF
            },
            now,
        )
    }

    #[test]
    fn foreign_bindings_cannot_read_or_set_stops() {
        let mut stopped = live();
        stopped.status.legal_hold = true;
        stopped.status.quarantined = true;
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert!(matches!(make(binding, POLICY), Err(InvalidBinding)));
        }
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                generation: Generation(6),
                ..KEY
            },
        ] {
            let foreign = Live { binding, ..stopped };
            let mut g = guard();
            let request = Request { binding, ..REQUEST };
            let proof = Evidence { binding, ..PROOF };
            for expected in [Ok(()), Err(LegalHold)] {
                assert_eq!(g.observe(foreign), Err(InvalidBinding));
                assert_eq!(check(&mut g, foreign, 1, 0), Err(InvalidBinding));
                assert_eq!(
                    g.evaluate(&true, &admin(), stopped, request, PROOF, 0),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    g.evaluate(&true, &admin(), stopped, REQUEST, proof, 0),
                    Err(InvalidBinding)
                );
                assert_eq!(g.observe(live()), expected);
                assert_eq!(g.observe(stopped), Err(LegalHold));
            }
        }
    }

    #[test]
    fn clockless_stops_upgrade_and_quarantine_never_erases_revocation() {
        let mut g = guard();
        let mut state = live();
        state.policy.max_seals = 0;
        state.status.disabled = true;
        assert_eq!(
            g.evaluate(&false, &admin(), state, REQUEST, PROOF, -1),
            Err(Disabled)
        );
        state.status.revoked = true;
        state.status.quarantined = true;
        assert_eq!(g.observe(state), Err(Quarantined));
        assert_eq!(
            g.evaluate(&false, &admin(), state, REQUEST, PROOF, -1),
            Err(Forbidden)
        );
        assert_eq!(check(&mut g, state, 1, -1), Err(Quarantined));
        assert_eq!(g.observe(live()), Err(Revoked));
        state.status.compromised = true;
        assert_eq!(g.observe(state), Err(Compromised));
        state.status.locked = true;
        assert_eq!(g.observe(state), Err(Locked));
        state.status.immutable = true;
        assert_eq!(g.observe(state), Err(Immutable));
        state.status.legal_hold = true;
        assert_eq!(g.observe(state), Err(LegalHold));
        assert_eq!(check(&mut g, live(), 1, 0), Err(LegalHold));
    }

    #[test]
    fn security_permissions_match_the_authority_including_shared_reads() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (table, _) = source.split_once("];").unwrap();
        let permissions: BTreeSet<String> = table
            .lines()
            .filter_map(|line| line.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap().to_owned())
            .collect();
        assert_eq!(permissions.len(), SECURITY_PERMISSIONS.len());
        let a = Admin {
            permissions,
            ..admin()
        };
        assert_eq!(
            guard().evaluate(&true, &a, live(), REQUEST, PROOF, 0),
            Ok(OverrideEligible)
        );
    }

    #[test]
    fn authorize_before_quarantine_clock_policy_and_chain() {
        let mut g = guard();
        let mut bad = live();
        bad.policy.max_seals = 0;
        let failed = Evidence {
            cv: Cv::Fail,
            ..PROOF
        };
        for quarantined in [true, false] {
            bad.status.quarantined = quarantined;
            assert_eq!(
                g.evaluate(&false, &admin(), bad, REQUEST, failed, -1),
                Err(Forbidden)
            );
            for a in [
                Admin {
                    user: (42, 0),
                    actor: (42, 0),
                    ..admin()
                },
                Admin {
                    user: (0, 19),
                    actor: (0, 19),
                    ..admin()
                },
                Admin {
                    actor: (43, 19),
                    ..admin()
                },
                Admin {
                    actor: (42, 5),
                    ..admin()
                },
                Admin {
                    scope: None,
                    ..admin()
                },
                Admin {
                    scope: Some(8),
                    ..admin()
                },
                Admin {
                    roles: 0,
                    ..admin()
                },
                Admin {
                    roles: 2,
                    ..admin()
                },
                Admin {
                    global: true,
                    ..admin()
                },
                Admin {
                    unconfined: false,
                    ..admin()
                },
                Admin {
                    classes: None,
                    ..admin()
                },
                Admin {
                    classes: Some(BTreeSet::from(["audit".into()])),
                    ..admin()
                },
                Admin {
                    classes: Some(BTreeSet::from(["security".into(), "system".into()])),
                    ..admin()
                },
                Admin {
                    permissions: BTreeSet::from(["users.read".into()]),
                    ..admin()
                },
            ] {
                assert_eq!(
                    g.evaluate(&true, &a, bad, REQUEST, failed, -1),
                    Err(Forbidden)
                );
            }
            for extra in [
                "users.impersonate",
                "audit.read",
                "system.config",
                "mail.unknown",
            ] {
                let mut a = admin();
                a.permissions.insert(extra.into());
                assert_eq!(
                    g.evaluate(&true, &a, bad, REQUEST, failed, -1),
                    Err(Forbidden)
                );
            }
        }
        let mut transient = Live {
            policy: TIGHT,
            ..live()
        };
        transient.status.quarantined = true;
        assert_eq!(check(&mut g, transient, 1, 100), Err(Quarantined));
        assert_eq!(check(&mut g, live(), 1, 0), Ok(OverrideEligible));
        assert!(!g.held_floor.strict_cv);
    }

    #[test]
    fn local_failure_and_each_failed_seal_block_even_a_pinned_override() {
        for policy in [POLICY, TIGHT] {
            let mut g = make(KEY, policy).unwrap();
            for override_requested in [true, false] {
                let request = Request {
                    override_requested,
                    ..REQUEST
                };
                let failed = Evidence {
                    cv: Cv::Fail,
                    ..PROOF
                };
                assert_eq!(
                    g.evaluate(&true, &admin(), live(), request, failed, 0),
                    Err(CvFail)
                );
                for i in 1..=3 {
                    let mut chain = [FIRST, LAST, Seal { arc_i: 3, ..LAST }];
                    for seal in &mut chain {
                        if seal.arc_i == i {
                            seal.cv = Cv::Fail;
                        }
                    }
                    let proof = Evidence {
                        seals: &chain,
                        ..PROOF
                    };
                    assert_eq!(
                        g.evaluate(&true, &admin(), live(), request, proof, 0),
                        Err(CvFail)
                    );
                }
            }
            assert!(g.recent.is_empty());
            assert_eq!(check(&mut g, live(), 8, 0), Ok(OverrideEligible));
        }
    }

    #[test]
    fn complete_contiguous_chain_requires_none_then_pass_and_local_pass() {
        let mut g = guard();
        let missing = Evidence {
            cv: Cv::None,
            ..PROOF
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), REQUEST, missing, 0),
            Err(InvalidChain)
        );
        for seals in [
            &[] as &[Seal<'_>],
            &[FIRST],
            &[FIRST, FIRST],
            &[LAST, FIRST],
            &[FIRST, Seal { arc_i: 3, ..LAST }],
            &[
                Seal {
                    cv: Cv::Pass,
                    ..FIRST
                },
                LAST,
            ],
            &[
                FIRST,
                Seal {
                    cv: Cv::None,
                    ..LAST
                },
            ],
        ] {
            let proof = Evidence { seals, ..PROOF };
            assert_eq!(
                g.evaluate(&true, &admin(), live(), REQUEST, proof, 0),
                Err(InvalidChain)
            );
        }
        let mut seals = vec![FIRST];
        seals.extend((2..=MAX_ARC_I).map(|arc_i| Seal { arc_i, ..LAST }));
        seals.push(Seal { arc_i: 51, ..LAST });
        let proof = Evidence {
            seals: &seals,
            ..PROOF
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), REQUEST, proof, 0),
            Err(InvalidChain)
        );
        seals.pop();
        let proof = Evidence {
            seals: &seals,
            ..PROOF
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), REQUEST, proof, 0),
            Ok(OverrideEligible)
        );
    }

    #[test]
    fn digests_bind_the_exact_message_and_canonical_sealer() {
        let mut g = guard();
        assert_eq!(check(&mut g, live(), 0, 0), Err(InvalidDigest));
        for message_sha256 in [[0; 32], [7; 32]] {
            let proof = Evidence {
                message_sha256,
                ..PROOF
            };
            assert_eq!(
                g.evaluate(&true, &admin(), live(), REQUEST, proof, 0),
                Err(InvalidDigest)
            );
        }
        for domain in [
            "sub.relay.example",
            "relay.example.invalid",
            "badrelay.example",
            "zero.example",
        ] {
            let proof = Evidence {
                seals: &[FIRST, Seal { domain, ..LAST }],
                ..PROOF
            };
            let outcome = g.evaluate(&true, &admin(), live(), REQUEST, proof, 0);
            if domain == "zero.example" {
                assert_eq!(outcome, Err(InvalidDigest));
            } else {
                assert_eq!(outcome, Err(UntrustedSealer));
                assert_eq!(format!("{outcome:?}"), "Err(UntrustedSealer)");
            }
        }
        let proof = Evidence {
            seals: &[
                Seal {
                    domain: "foreign.example",
                    ..FIRST
                },
                LAST,
            ],
            ..PROOF
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), REQUEST, proof, 0),
            Err(UntrustedSealer)
        );
        assert_eq!(check(&mut g, live(), 8, 0), Ok(OverrideEligible));
    }

    #[test]
    fn reject_raw_controls_whitespace_invisibles_ip_forms_and_bad_labels() {
        let mut g = guard();
        let mut reject = |domain: &str| {
            let proof = Evidence {
                seals: &[FIRST, Seal { domain, ..LAST }],
                ..PROOF
            };
            assert_eq!(
                g.evaluate(&true, &admin(), live(), REQUEST, proof, 0),
                Err(InvalidChain)
            );
        };
        for domain in [
            "",
            "local",
            "a..b",
            "a.b.",
            "-a.b",
            "a.b-",
            "a b.example",
            "a@b.example",
            "a_b.example",
            "127.0.0.1",
            "127.1",
            "0x7f.1",
            "[::ffff:127.0.0.1]",
            "xn--bad.example",
            &format!("{}.example", "x".repeat(64)),
            &format!("{}ab", "a.".repeat(126)),
        ] {
            reject(domain);
        }
        for c in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{a0}')
            .chain([
                '\u{34f}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{2028}', '\u{202f}', '\u{3000}',
                '\u{3164}', '\u{ffa0}', '\u{feff}',
            ])
            .chain('\u{202a}'..='\u{202e}')
            .chain('\u{2066}'..='\u{2069}')
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            reject(&format!("re{c}lay.example"));
        }
    }

    #[test]
    fn stale_looser_policy_cannot_restore_a_removed_pin_or_any_limit() {
        let mut g = guard();
        let seals = [
            FIRST,
            Seal {
                domain: "other.example",
                ..LAST
            },
            Seal { arc_i: 3, ..LAST },
        ];
        let proof = Evidence {
            seals: &seals,
            ..PROOF
        };
        let validation = Request {
            override_requested: false,
            ..REQUEST
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), validation, proof, 0),
            Ok(Validated)
        );
        let tighter = Live {
            policy: TIGHT,
            ..live()
        };
        assert_eq!(
            g.evaluate(&true, &admin(), tighter, REQUEST, proof, 1),
            Err(UntrustedSealer)
        );
        assert_eq!(
            g.evaluate(&true, &admin(), live(), validation, proof, 2),
            Err(UntrustedSealer)
        );
        let long = [
            FIRST,
            LAST,
            Seal { arc_i: 3, ..LAST },
            Seal { arc_i: 4, ..LAST },
        ];
        let proof = Evidence {
            seals: &long,
            ..PROOF
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), REQUEST, proof, 2),
            Err(InvalidChain)
        );
        assert_eq!(check(&mut g, live(), 1, 2), Ok(OverrideEligible));
        assert_eq!(check(&mut g, live(), 1, 12), Err(Replay));
        assert_eq!(check(&mut g, live(), 2, 31), Err(Capacity));
        assert_eq!(check(&mut g, live(), 2, 32), Ok(OverrideEligible));
    }

    #[test]
    fn no_untrusted_intermediary_override_even_between_pinned_endpoints() {
        let mut g = guard();
        let proof = Evidence {
            seals: &[
                FIRST,
                Seal {
                    domain: "unknown.example",
                    ..LAST
                },
                Seal { arc_i: 3, ..LAST },
            ],
            ..PROOF
        };
        let validation = Request {
            override_requested: false,
            ..REQUEST
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), validation, proof, 0),
            Ok(Validated)
        );
        assert_eq!(
            g.evaluate(&true, &admin(), live(), REQUEST, proof, 0),
            Err(UntrustedSealer)
        );
        assert!(g.recent.is_empty());
    }

    #[test]
    fn disjoint_intersection_is_atomic_even_after_partial_overlap() {
        let mut g = guard();
        let overlap = Policy {
            trusted_sealers: &[ORIGIN, RELAY, [99; 32]],
            ..POLICY
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: overlap,
                    ..live()
                },
                1,
                1
            ),
            Ok(OverrideEligible)
        );
        assert_eq!(g.held_floor.trusted_sealers, [ORIGIN, RELAY]);
        let disjoint = Policy {
            trusted_sealers: &[OTHER, [99; 32]],
            ..TIGHT
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: disjoint,
                    ..live()
                },
                2,
                100
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(g.last_now, 1);
        assert_eq!(g.held_floor.trusted_sealers, [ORIGIN, RELAY]);
        assert!(!g.held_floor.strict_cv);
        assert_eq!(g.held_floor.max_seals, POLICY.max_seals);
        assert_eq!(g.held_floor.replay_seconds, POLICY.replay_seconds);
        assert_eq!(check(&mut g, live(), 1, 2), Err(Replay));
        assert_eq!(check(&mut g, live(), 2, 2), Ok(OverrideEligible));
    }

    #[test]
    fn invalid_policy_and_clock_cannot_poison_the_epoch() {
        let mut g = guard();
        assert_eq!(check(&mut g, live(), 1, 1), Ok(OverrideEligible));
        for now in [i64::MIN, -1, 0, MAX_UNIX_SECONDS + 1, i64::MAX] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: TIGHT,
                        ..live()
                    },
                    1,
                    now
                ),
                Err(InvalidClock)
            );
        }
        let excessive = [ORIGIN; MAX_FORWARDERS_PER_TENANT + 1];
        for policy in [
            Policy {
                max_seals: 0,
                ..TIGHT
            },
            Policy {
                max_seals: 51,
                ..TIGHT
            },
            Policy {
                max_replays: 0,
                ..TIGHT
            },
            Policy {
                max_replays: MAX_REPLAYS + 1,
                ..TIGHT
            },
            Policy {
                replay_seconds: 0,
                ..TIGHT
            },
            Policy {
                replay_seconds: i64::MAX,
                ..TIGHT
            },
            Policy {
                trusted_sealers: &[],
                ..TIGHT
            },
            Policy {
                trusted_sealers: &excessive,
                ..TIGHT
            },
            Policy {
                trusted_sealers: &[ORIGIN, [0; 32]],
                ..TIGHT
            },
            Policy {
                trusted_sealers: &[ORIGIN, ORIGIN],
                ..TIGHT
            },
        ] {
            assert!(matches!(make(KEY, policy), Err(InvalidPolicy)));
            assert_eq!(
                check(&mut g, Live { policy, ..live() }, 1, 100),
                Err(InvalidPolicy)
            );
        }
        assert!(!g.held_floor.strict_cv);
        assert_eq!(g.last_now, 1);
        assert_eq!(check(&mut g, live(), 1, 1), Err(Replay));
        assert_eq!(check(&mut g, live(), 2, 1), Ok(OverrideEligible));
    }

    #[test]
    fn replay_window_is_per_message_and_never_extends_on_retry() {
        let mut g = guard();
        assert_eq!(check(&mut g, live(), 1, 0), Ok(OverrideEligible));
        assert_eq!(check(&mut g, live(), 2, 5), Ok(OverrideEligible));
        let tighter = Live {
            policy: TIGHT,
            ..live()
        };
        assert_eq!(check(&mut g, tighter, 1, 10), Err(Replay));
        assert_eq!(check(&mut g, live(), 3, 29), Err(Capacity));
        assert_eq!(check(&mut g, live(), 2, 30), Err(Replay));
        assert_eq!(check(&mut g, live(), 1, 34), Err(Capacity));
        assert_eq!(check(&mut g, live(), 3, 35), Ok(OverrideEligible));
        assert_eq!(g.recent.len(), 1);
    }
}

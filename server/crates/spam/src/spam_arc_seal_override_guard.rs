//! One serialized guard per receiving tenant and policy generation. Keep the
//! clock, policy, stops and replay history across retries. Evaluate once per
//! received message before recipient fanout. Errors stop the operation. Enforce
//! the returned DMARC floor alongside every independent scanner disposition.
//!
//! The receiving host supplies fresh authority, an independent message hash
//! and the local ARC verifier's projection. Never populate verifier facts from
//! inbound Authentication-Results, a claimed cv or a request payload.
#![forbid(unsafe_code)]

pub use crate::arc_dmarc_override_guard::{
    Cv, Decision, Forwarder, MAX_ARC_I, MAX_FORWARDERS_PER_TENANT,
};
pub use crate::header_score_cap_guard::Floor;
use std::{collections::BTreeSet, net::IpAddr};

pub const MAX_REPLAYS: usize = 4096;
pub const REPLAY_SECONDS: i64 = 300;
const MAX_UNIX_SECONDS: i64 = 253_402_300_799;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Generation(pub u64);

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    /// Tenant policy epoch, independent of the administrator's session.
    pub generation: Generation,
}

#[derive(Clone, Copy)]
pub struct Policy<'a> {
    /// 2..=50. The first seal cannot itself assert a passing chain.
    pub min_seals: u8,
    /// Independent minimum disposition even on a successful override.
    pub floor: Floor,
    /// One exact d= and s= pair per domain. Both endpoints must be pinned.
    /// Removing a pin is irreversible until the next generation.
    pub trusted_forwarders: &'a [Forwarder<'a>],
}

#[derive(Clone, Copy, Default)]
pub struct Stops {
    pub legal_hold: bool,
    pub immutable: bool,
    pub locked: bool,
    pub compromised: bool,
    pub revoked: bool,
    pub aborted: bool,
    pub disabled: bool,
}

#[derive(Clone, Copy)]
pub struct Live<'a> {
    pub binding: Binding,
    pub stops: Stops,
    pub quarantined: bool,
    pub policy: Policy<'a>,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// SHA-256 over the complete received bytes before rewriting.
    pub message_sha256: [u8; 32],
    /// Single unambiguous RFC 5322 From domain resolved by the receiver.
    pub from_domain: &'a str,
    pub dmarc: Floor,
}

#[derive(Clone, Copy)]
pub struct Seal<'a> {
    pub arc_i: u8,
    pub signer: Forwarder<'a>,
    /// The seal's signed claim about the preceding sets.
    pub cv: Cv,
}

/// Only the verifier may project the unique signed original AAR. A pass must
/// include aligned authentication for its authenticated header.from domain.
#[derive(Clone, Copy)]
pub enum ArcAuthResults<'a> {
    Verified {
        arc_i: u8,
        from_domain: &'a str,
        dmarc_pass: bool,
    },
    AuthenticationResults,
    Unverified,
}

/// Local verification includes the newest AMS with full body and From
/// coverage, every seal over its complete prefix and exactly one AAR per set.
/// Missing, ambiguous or incomplete results must never be projected as Pass.
#[derive(Clone, Copy)]
pub struct Evidence<'a> {
    pub binding: Binding,
    /// Verifier's independent hash of the entire message, including ARC.
    pub message_sha256: [u8; 32],
    /// Local verification result, separate from the signed claims below.
    pub cv: Cv,
    /// Complete sets in ascending instance order, never a selected prefix.
    pub seals: &'a [Seal<'a>],
    pub arc_auth_results: ArcAuthResults<'a>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Denial {
    InvalidBinding,
    LegalHold,
    Immutable,
    Locked,
    Compromised,
    Revoked,
    Aborted,
    Disabled,
    Forbidden,
    Quarantined,
    InvalidPolicy,
    InvalidClock,
    Replay,
    Capacity,
}

// Security column of admin-identity roles::PERM_CLASSES, including shared
// reads. Unknown permissions and users.impersonate have no eligible class.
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

/// Borrowed only inside the sealed principal adapter.
#[doc(hidden)]
pub struct Grant<'a> {
    pub admin_scope: Option<i64>,
    pub roles: usize,
    pub unconfined: bool,
    pub global_any: bool,
    pub classes: Option<&'a BTreeSet<String>>,
    pub permissions: &'a BTreeSet<String>,
}

impl Grant<'_> {
    fn authorize(self, tenant: i64) -> Result<(), Denial> {
        // A second assignment could supply unconfined reach for an OU-only
        // grant. This operation never accepts global authority.
        if self.admin_scope != Some(tenant)
            || self.roles != 1
            || !self.unconfined
            || self.global_any
            || !self
                .classes
                .is_some_and(|c| c.len() == 1 && c.contains("security"))
            || self.permissions.len() > SECURITY_PERMISSIONS.len()
            || !self.permissions.contains("mail.security")
            || self
                .permissions
                .iter()
                .any(|p| !SECURITY_PERMISSIONS.contains(&p.as_str()))
        {
            return Err(Denial::Forbidden);
        }
        Ok(())
    }
}

/// Construct in the mail-security host with setjoin-authz, url 2 and sha2
/// 0.10 (digest's mac feature enabled by hmac).
#[macro_export]
macro_rules! spam_arc_seal_override_guard {
    ($binding:expr, $policy:expr $(,)?) => {
        $crate::spam_arc_seal_override_guard::SpamArcSealOverrideGuard::with_host(
            $binding,
            $policy,
            |user: &::setjoin_authz::principals::UserPrincipal,
             admin: &::setjoin_authz::principals::AdminPrincipal,
             tenant_id| {
                (user.domain_id() == Some(tenant_id)
                    && user.user() == admin.actor()
                    && user.generation().0 != 0
                    && user.generation() == admin.generation()
                    && !user.is_guest()
                    && user.impersonator().is_none()
                    && user.agent_grant_id().is_none())
                    .then(|| $crate::spam_arc_seal_override_guard::Grant {
                        admin_scope: admin.enforced_domain_scope(),
                        roles: admin.role_group_ids().len(),
                        unconfined: admin.is_unconfined() && admin.ou_reach().is_none(),
                        global_any: admin.global_any(&["mail.security"]),
                        classes: admin.sod_enforced().then(|| admin.active_sod_classes()),
                        permissions: admin.permissions(),
                    })
            },
            |name| {
                matches!(::url::Host::parse(name), Ok(::url::Host::Domain(host))
                    if host.eq_ignore_ascii_case(name))
            },
            |digest| ::sha2::digest::CtOutput::<::sha2::Sha256>::new(digest.into()),
        )
    };
}

fn labels(name: &str) -> bool {
    name.split('.').all(|label| {
        (1..=63).contains(&label.len())
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

fn domain(name: &str, is_domain: fn(&str) -> bool) -> bool {
    // Check the wire spelling before any parser can discard whitespace,
    // controls, invisible Unicode or map separators. Exclude all IP forms.
    name.len() <= 253
        && name.contains('.')
        && labels(name)
        && name.parse::<IpAddr>().map(|ip| ip.to_canonical()).is_err()
        && is_domain(name)
}

fn valid_signer(signer: Forwarder<'_>, is_domain: fn(&str) -> bool) -> bool {
    signer
        .domain
        .len()
        .checked_add("._domainkey.".len())
        .and_then(|n| n.checked_add(signer.selector.len()))
        .is_some_and(|n| n <= 253)
        && domain(signer.domain, is_domain)
        && labels(signer.selector)
        && signer.selector.split('.').all(|label| {
            !label
                .get(..4)
                .is_some_and(|s| s.eq_ignore_ascii_case("xn--"))
                || is_domain(label)
        })
}

fn same_signer(a: Forwarder<'_>, b: Forwarder<'_>) -> bool {
    // Validated ASCII makes this exact lowercase equality without allocating.
    a.domain.eq_ignore_ascii_case(b.domain) && a.selector.eq_ignore_ascii_case(b.selector)
}

impl Policy<'_> {
    fn validate(self, is_domain: fn(&str) -> bool) -> Result<(), Denial> {
        // RFC 8617 requires cv=none at i=1. Only a later seal can attest pass.
        if !(2..=MAX_ARC_I).contains(&self.min_seals)
            || self.trusted_forwarders.len() > MAX_FORWARDERS_PER_TENANT
        {
            return Err(Denial::InvalidPolicy);
        }
        for (i, &signer) in self.trusted_forwarders.iter().enumerate() {
            if !valid_signer(signer, is_domain)
                || self
                    .trusted_forwarders
                    .iter()
                    .take(i)
                    .any(|other| other.domain.eq_ignore_ascii_case(signer.domain))
            {
                return Err(Denial::InvalidPolicy);
            }
        }
        Ok(())
    }
}

struct HeldPolicy<'a> {
    min_seals: u8,
    floor: Floor,
    pins: Vec<Forwarder<'a>>,
}

impl HeldPolicy<'_> {
    fn trusts(&self, signer: Forwarder<'_>) -> bool {
        self.pins.iter().any(|&pin| same_signer(pin, signer))
    }

    fn tighten(&mut self, policy: Policy<'_>) -> Result<(), Denial> {
        let trusted = policy.trusted_forwarders;
        if trusted.len() > self.pins.len() || trusted.iter().any(|&pin| !self.trusts(pin)) {
            return Err(Denial::InvalidPolicy);
        }
        self.pins
            .retain(|&pin| trusted.iter().any(|&other| same_signer(pin, other)));
        self.min_seals = self.min_seals.max(policy.min_seals);
        self.floor = self.floor.max(policy.floor);
        Ok(())
    }
}

type DirectUser<User, Admin> = for<'a> fn(&User, &'a Admin, i64) -> Option<Grant<'a>>;

pub struct SpamArcSealOverrideGuard<'a, User, Admin, Digest> {
    binding: Binding,
    stops: Stops,
    require_direct_user: DirectUser<User, Admin>,
    is_domain: fn(&str) -> bool,
    ct_output: fn([u8; 32]) -> Digest,
    held_floor: HeldPolicy<'a>,
    last_now: i64,
    recent: Vec<(Digest, i64)>,
}

impl<'a, User, Admin, Digest: Eq> SpamArcSealOverrideGuard<'a, User, Admin, Digest> {
    /// Trusted provisioning hook for the host macro. Keep the enrolled list
    /// immutable for this generation. Never accept request-selected adapters.
    #[doc(hidden)]
    pub fn with_host(
        binding: Binding,
        policy: Policy<'a>,
        require_direct_user: DirectUser<User, Admin>,
        is_domain: fn(&str) -> bool,
        ct_output: fn([u8; 32]) -> Digest,
    ) -> Result<Self, Denial> {
        if binding.tenant_id <= 0 || binding.generation == Generation(0) {
            return Err(Denial::InvalidBinding);
        }
        policy.validate(is_domain)?;
        let mut pins = Vec::new();
        pins.try_reserve(policy.trusted_forwarders.len())
            .map_err(|_| Denial::Capacity)?;
        pins.extend_from_slice(policy.trusted_forwarders);
        Ok(Self {
            binding,
            stops: Stops::default(),
            require_direct_user,
            is_domain,
            ct_output,
            held_floor: HeldPolicy {
                min_seals: policy.min_seals,
                floor: policy.floor,
                pins,
            },
            last_now: 0,
            recent: Vec::new(),
        })
    }

    /// Record trusted terminal evidence even without usable policy or time.
    /// A later higher-priority stop supersedes the earlier reason.
    pub fn observe(&mut self, live: Live<'_>) -> Result<(), Denial> {
        if live.binding != self.binding {
            return Err(Denial::InvalidBinding);
        }
        let held = &mut self.stops;
        held.legal_hold |= live.stops.legal_hold;
        held.immutable |= live.stops.immutable;
        held.locked |= live.stops.locked;
        held.compromised |= live.stops.compromised;
        held.revoked |= live.stops.revoked;
        held.aborted |= live.stops.aborted;
        held.disabled |= live.stops.disabled;
        let reason = if held.legal_hold {
            Denial::LegalHold
        } else if held.immutable {
            Denial::Immutable
        } else if held.locked {
            Denial::Locked
        } else if held.compromised {
            Denial::Compromised
        } else if held.revoked {
            Denial::Revoked
        } else if held.aborted {
            Denial::Aborted
        } else if held.disabled {
            Denial::Disabled
        } else {
            return Ok(());
        };
        Err(reason)
    }

    /// Supply trusted Unix seconds and the complete local evidence, or None
    /// on verification failure. Only a successful reduction spends a pin.
    pub fn evaluate(
        &mut self,
        user: &User,
        admin: &Admin,
        live: Live<'_>,
        request: Request<'_>,
        evidence: Option<Evidence<'_>>,
        now: i64,
    ) -> Result<Decision, Denial> {
        if request.binding != self.binding || evidence.is_some_and(|e| e.binding != self.binding) {
            return Err(Denial::InvalidBinding);
        }
        self.observe(live)?;
        let tenant = self.binding.tenant_id;
        (self.require_direct_user)(user, admin, tenant)
            .ok_or(Denial::Forbidden)?
            .authorize(tenant)?;
        if live.quarantined {
            return Err(Denial::Quarantined);
        }
        live.policy.validate(self.is_domain)?;
        if !(self.last_now..=MAX_UNIX_SECONDS).contains(&now) {
            return Err(Denial::InvalidClock);
        }
        let expires = now
            .checked_add(REPLAY_SECONDS)
            .ok_or(Denial::InvalidClock)?;
        self.held_floor.tighten(live.policy)?;
        self.last_now = now;
        self.recent.retain(|(_, end)| *end > now);

        let floor = self.held_floor.floor;
        let message = (self.ct_output)(request.message_sha256);
        if request.dmarc <= floor
            || message == (self.ct_output)([0; 32])
            || !evidence.is_some_and(|e| {
                message == (self.ct_output)(e.message_sha256) && self.verified(request, e)
            })
        {
            return Ok(Decision {
                floor: floor.max(request.dmarc),
                overridden: false,
            });
        }
        if self.recent.iter().any(|(pin, _)| pin == &message) {
            return Err(Denial::Replay);
        }
        if self.recent.len() >= MAX_REPLAYS {
            return Err(Denial::Capacity);
        }
        self.recent.try_reserve(1).map_err(|_| Denial::Capacity)?;
        self.recent.push((message, expires));
        Ok(Decision {
            floor,
            overridden: true,
        })
    }

    fn verified(&self, request: Request<'_>, evidence: Evidence<'_>) -> bool {
        let ArcAuthResults::Verified {
            arc_i: 1,
            from_domain,
            dmarc_pass: true,
        } = evidence.arc_auth_results
        else {
            return false;
        };
        let seals = evidence.seals;
        if evidence.cv != Cv::Pass
            || seals.len() < usize::from(self.held_floor.min_seals)
            || seals.len() > usize::from(MAX_ARC_I)
            || !domain(from_domain, self.is_domain)
            || !domain(request.from_domain, self.is_domain)
            || !from_domain.eq_ignore_ascii_case(request.from_domain)
        {
            return false;
        }
        for (i, seal) in (1..=MAX_ARC_I).zip(seals) {
            let expected = if i == 1 { Cv::None } else { Cv::Pass };
            if seal.arc_i != i || seal.cv != expected || !valid_signer(seal.signer, self.is_domain)
            {
                return false;
            }
        }
        // A valid relay can carry an untrusted origin's fabricated pass.
        // Independently pin both the original assertion and the last hop.
        seals
            .first()
            .is_some_and(|s| self.held_floor.trusts(s.signer))
            && seals
                .last()
                .is_some_and(|s| self.held_floor.trusts(s.signer))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use Denial::*;
    use Floor::{Clear, Quarantine, Reject};

    const KEY: Binding = Binding {
        tenant_id: 9,
        generation: Generation(3),
    };
    const ORIGIN: Forwarder<'static> = Forwarder {
        domain: "origin.example",
        selector: "arc.key",
    };
    const RELAY: Forwarder<'static> = Forwarder {
        domain: "relay.example",
        selector: "key-2",
    };
    const POLICY: Policy<'static> = Policy {
        min_seals: 2,
        floor: Clear,
        trusted_forwarders: &[ORIGIN, RELAY],
    };
    const MAIL: Request<'static> = Request {
        binding: KEY,
        message_sha256: [11; 32],
        from_domain: "author.example",
        dmarc: Reject,
    };
    const FIRST: Seal<'static> = Seal {
        arc_i: 1,
        signer: ORIGIN,
        cv: Cv::None,
    };
    const LAST: Seal<'static> = Seal {
        arc_i: 2,
        signer: RELAY,
        cv: Cv::Pass,
    };
    const PROOF: Evidence<'static> = Evidence {
        binding: KEY,
        message_sha256: MAIL.message_sha256,
        cv: Cv::Pass,
        seals: &[FIRST, LAST],
        arc_auth_results: ArcAuthResults::Verified {
            arc_i: 1,
            from_domain: "AUTHOR.example",
            dmarc_pass: true,
        },
    };

    fn live() -> Live<'static> {
        Live {
            binding: KEY,
            policy: POLICY,
            stops: Stops::default(),
            quarantined: false,
        }
    }

    struct Admin {
        classes: BTreeSet<String>,
        permissions: BTreeSet<String>,
    }

    fn admin() -> Admin {
        Admin {
            classes: BTreeSet::from(["security".into()]),
            permissions: BTreeSet::from(["users.read".into(), "mail.security".into()]),
        }
    }

    fn grant(admin: &Admin) -> Grant<'_> {
        Grant {
            admin_scope: Some(KEY.tenant_id),
            roles: 1,
            unconfined: true,
            global_any: false,
            classes: Some(&admin.classes),
            permissions: &admin.permissions,
        }
    }

    type Guard<'a> = SpamArcSealOverrideGuard<'a, bool, Admin, [u8; 32]>;

    // Test substitutes for the sealed principal, URL and CtOutput adapters.
    fn make(binding: Binding, policy: Policy<'_>) -> Result<Guard<'_>, Denial> {
        Guard::with_host(
            binding,
            policy,
            |direct, admin, tenant| (*direct && tenant == KEY.tenant_id).then(|| grant(admin)),
            |name| !matches!(name, "127.1" | "0x7f.1" | "xn--bad.example"),
            std::convert::identity,
        )
    }

    fn guard() -> Guard<'static> {
        make(KEY, POLICY).unwrap()
    }

    const KEPT: Result<Decision, Denial> = Ok(Decision {
        floor: Reject,
        overridden: false,
    });
    const REDUCED: Result<Decision, Denial> = Ok(Decision {
        floor: Clear,
        overridden: true,
    });

    fn check(
        g: &mut Guard<'_>,
        live: Live<'_>,
        proof: Evidence<'_>,
        now: i64,
    ) -> Result<Decision, Denial> {
        g.evaluate(&true, &admin(), live, MAIL, Some(proof), now)
    }

    #[test]
    fn binding_checks_precede_observation_and_terminal_disclosure() {
        for binding in [
            Binding {
                tenant_id: 0,
                ..KEY
            },
            Binding {
                tenant_id: -1,
                ..KEY
            },
            Binding {
                generation: Generation(0),
                ..KEY
            },
        ] {
            assert!(matches!(make(binding, POLICY), Err(InvalidBinding)));
        }
        let stopped = Live {
            stops: Stops {
                revoked: true,
                aborted: true,
                ..Stops::default()
            },
            ..live()
        };
        for binding in [
            Binding {
                tenant_id: 8,
                ..KEY
            },
            Binding {
                generation: Generation(4),
                ..KEY
            },
        ] {
            let mut g = guard();
            for prior in [false, true] {
                if prior {
                    assert_eq!(g.observe(stopped), Err(Revoked));
                }
                let other = Live { binding, ..stopped };
                assert_eq!(g.observe(other), Err(InvalidBinding));
                assert_eq!(check(&mut g, other, PROOF, 10), Err(InvalidBinding));
                let foreign = Request { binding, ..MAIL };
                assert_eq!(
                    g.evaluate(&false, &admin(), stopped, foreign, None, -1),
                    Err(InvalidBinding)
                );
                assert_eq!(
                    check(&mut g, stopped, Evidence { binding, ..PROOF }, 10),
                    Err(InvalidBinding)
                );
                assert_eq!(g.observe(live()), if prior { Err(Revoked) } else { Ok(()) });
            }
        }
    }

    #[test]
    fn clockless_stops_persist_and_escalate_even_on_denied_attempts() {
        let mut g = guard();
        let base = Stops::default();
        for (stops, reason) in [
            (
                Stops {
                    disabled: true,
                    ..base
                },
                Disabled,
            ),
            (
                Stops {
                    aborted: true,
                    ..base
                },
                Aborted,
            ),
            (
                Stops {
                    revoked: true,
                    ..base
                },
                Revoked,
            ),
            (
                Stops {
                    compromised: true,
                    ..base
                },
                Compromised,
            ),
            (
                Stops {
                    locked: true,
                    ..base
                },
                Locked,
            ),
            (
                Stops {
                    immutable: true,
                    ..base
                },
                Immutable,
            ),
            (
                Stops {
                    legal_hold: true,
                    ..base
                },
                LegalHold,
            ),
        ] {
            let denied = Live {
                stops,
                policy: Policy {
                    min_seals: 0,
                    ..POLICY
                },
                ..live()
            };
            assert_eq!(
                g.evaluate(&false, &admin(), denied, MAIL, None, i64::MAX),
                Err(reason)
            );
            assert_eq!(g.observe(live()), Err(reason));
            assert_eq!(check(&mut g, live(), PROOF, 1), Err(reason));
        }
    }

    #[test]
    fn authorization_precedes_quarantine_policy_clock_and_evidence() {
        let mut g = guard();
        let quarantine = Live {
            quarantined: true,
            ..live()
        };
        let bad = Live {
            policy: Policy {
                min_seals: 0,
                ..POLICY
            },
            ..live()
        };
        for snapshot in [quarantine, bad, live()] {
            assert_eq!(
                g.evaluate(&false, &admin(), snapshot, MAIL, None, i64::MAX),
                Err(Forbidden)
            );
            let mut other = admin();
            other.permissions.insert("users.impersonate".into());
            assert_eq!(
                g.evaluate(&true, &other, snapshot, MAIL, Some(PROOF), -1),
                Err(Forbidden)
            );
        }
        assert_eq!(g.observe(quarantine), Ok(()));
        assert_eq!(check(&mut g, quarantine, PROOF, 100), Err(Quarantined));
        assert_eq!(check(&mut g, live(), PROOF, 0), REDUCED);
    }

    #[test]
    fn single_unconfined_tenant_role_and_exact_security_class_required() {
        let principal = admin();
        let tenant = KEY.tenant_id;
        let ok = || grant(&principal);
        assert_eq!(ok().authorize(tenant), Ok(()));
        let mixed = BTreeSet::from(["security".into(), "audit".into()]);
        let wrong = BTreeSet::from(["system".into()]);
        for bad in [
            Grant {
                admin_scope: None,
                ..ok()
            },
            Grant {
                admin_scope: Some(10),
                ..ok()
            },
            Grant { roles: 0, ..ok() },
            Grant { roles: 2, ..ok() },
            Grant {
                unconfined: false,
                ..ok()
            },
            Grant {
                global_any: true,
                ..ok()
            },
            Grant {
                classes: None,
                ..ok()
            },
            Grant {
                classes: Some(&mixed),
                ..ok()
            },
            Grant {
                classes: Some(&wrong),
                ..ok()
            },
        ] {
            assert_eq!(bad.authorize(tenant), Err(Forbidden));
        }
        let mut principal = admin();
        principal.permissions.remove("mail.security");
        assert_eq!(grant(&principal).authorize(tenant), Err(Forbidden));
        for extra in [
            "users.impersonate",
            "mail.security.extra",
            "domains.read",
            "audit.read",
            "*",
        ] {
            let mut principal = admin();
            principal.permissions.insert(extra.into());
            assert_eq!(grant(&principal).authorize(tenant), Err(Forbidden));
        }
    }

    #[test]
    fn security_subset_includes_the_whole_canonical_column() {
        let (_, source) = include_str!("../../domains/admin-identity/src/roles.rs")
            .split_once("const PERM_CLASSES:")
            .unwrap();
        let (rows, _) = source.split_once("];").unwrap();
        let permissions = rows
            .lines()
            .filter_map(|row| row.split_once(", &["))
            .filter(|(_, classes)| classes.contains("\"security\""))
            .map(|(name, _)| name.split('"').nth(1).unwrap().to_owned())
            .collect::<BTreeSet<_>>();
        assert_eq!(permissions.len(), SECURITY_PERMISSIONS.len());
        let principal = Admin {
            permissions,
            ..admin()
        };
        assert_eq!(grant(&principal).authorize(KEY.tenant_id), Ok(()));
    }

    #[test]
    fn only_verified_first_aar_for_this_sender_and_message_can_reduce_dmarc() {
        let mut g = guard();
        assert_eq!(g.evaluate(&true, &admin(), live(), MAIL, None, 0), KEPT);
        for arc_auth_results in [
            ArcAuthResults::AuthenticationResults,
            ArcAuthResults::Unverified,
            ArcAuthResults::Verified {
                arc_i: 0,
                from_domain: MAIL.from_domain,
                dmarc_pass: true,
            },
            ArcAuthResults::Verified {
                arc_i: 2,
                from_domain: MAIL.from_domain,
                dmarc_pass: true,
            },
            ArcAuthResults::Verified {
                arc_i: 1,
                from_domain: MAIL.from_domain,
                dmarc_pass: false,
            },
            ArcAuthResults::Verified {
                arc_i: 1,
                from_domain: "sub.author.example",
                dmarc_pass: true,
            },
        ] {
            assert_eq!(
                check(
                    &mut g,
                    live(),
                    Evidence {
                        arc_auth_results,
                        ..PROOF
                    },
                    0
                ),
                KEPT
            );
        }
        for message_sha256 in [[0; 32], [12; 32]] {
            let proof = Evidence {
                message_sha256,
                ..PROOF
            };
            assert_eq!(check(&mut g, live(), proof, 0), KEPT);
            let zero = Request {
                message_sha256: [0; 32],
                ..MAIL
            };
            assert_eq!(
                g.evaluate(&true, &admin(), live(), zero, Some(proof), 0),
                KEPT
            );
        }
        let clear = Request {
            dmarc: Clear,
            ..MAIL
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), clear, Some(PROOF), 0),
            Ok(Decision {
                floor: Clear,
                overridden: false
            })
        );
        assert_eq!(check(&mut g, live(), PROOF, 0), REDUCED);
    }

    #[test]
    fn local_pass_and_complete_contiguous_passing_seals_are_independent() {
        let mut g = guard();
        for cv in [Cv::None, Cv::Fail] {
            assert_eq!(check(&mut g, live(), Evidence { cv, ..PROOF }, 1), KEPT);
        }
        for seals in [
            &[][..],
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
            &[
                FIRST,
                Seal {
                    cv: Cv::Fail,
                    ..LAST
                },
            ],
            &[
                FIRST,
                Seal {
                    cv: Cv::Fail,
                    ..LAST
                },
                Seal { arc_i: 3, ..LAST },
            ],
        ] {
            assert_eq!(check(&mut g, live(), Evidence { seals, ..PROOF }, 1), KEPT);
        }
        let mut seals = vec![FIRST];
        seals.extend((2..=MAX_ARC_I).map(|arc_i| Seal { arc_i, ..LAST }));
        seals.push(Seal { arc_i: 51, ..LAST });
        assert_eq!(
            check(
                &mut g,
                live(),
                Evidence {
                    seals: &seals,
                    ..PROOF
                },
                1
            ),
            KEPT
        );
        seals.pop();
        assert_eq!(
            check(
                &mut g,
                live(),
                Evidence {
                    seals: &seals,
                    ..PROOF
                },
                1
            ),
            REDUCED
        );
    }

    #[test]
    fn both_endpoint_pins_are_exact_after_ascii_case_folding() {
        let mut g = guard();
        for signer in [
            Forwarder {
                domain: "sub.relay.example",
                ..RELAY
            },
            Forwarder {
                domain: "badrelay.example",
                ..RELAY
            },
            Forwarder {
                domain: "relay.example.invalid",
                ..RELAY
            },
            Forwarder {
                selector: "other",
                ..RELAY
            },
        ] {
            let seals = [FIRST, Seal { signer, ..LAST }];
            assert_eq!(
                check(
                    &mut g,
                    live(),
                    Evidence {
                        seals: &seals,
                        ..PROOF
                    },
                    0
                ),
                KEPT
            );
        }
        let forged = Forwarder {
            domain: "untrusted.example",
            ..ORIGIN
        };
        let seals = [
            Seal {
                signer: forged,
                ..FIRST
            },
            LAST,
        ];
        assert_eq!(
            check(
                &mut g,
                live(),
                Evidence {
                    seals: &seals,
                    ..PROOF
                },
                0
            ),
            KEPT
        );
        let signer = Forwarder {
            domain: "RELAY.Example",
            selector: "KEY-2",
        };
        let seals = [FIRST, Seal { signer, ..LAST }];
        let mail = Request {
            dmarc: Quarantine,
            ..MAIL
        };
        let proof = Evidence {
            seals: &seals,
            ..PROOF
        };
        assert_eq!(
            g.evaluate(&true, &admin(), live(), mail, Some(proof), 0),
            REDUCED
        );
    }

    #[test]
    fn policy_floor_and_removed_pins_cannot_be_rolled_back() {
        let mut g = guard();
        let strict = Policy {
            min_seals: 3,
            floor: Quarantine,
            ..POLICY
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: strict,
                    ..live()
                },
                PROOF,
                1
            ),
            KEPT
        );
        assert_eq!(check(&mut g, live(), PROOF, 2), KEPT);
        let proof = Evidence {
            seals: &[FIRST, LAST, Seal { arc_i: 3, ..LAST }],
            ..PROOF
        };
        assert_eq!(
            check(&mut g, live(), proof, 3),
            Ok(Decision {
                floor: Quarantine,
                overridden: true
            })
        );

        let mut g = guard();
        let narrower = Policy {
            trusted_forwarders: &[RELAY],
            ..POLICY
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: narrower,
                    ..live()
                },
                PROOF,
                1
            ),
            KEPT
        );
        let swapped = Policy {
            trusted_forwarders: &[ORIGIN],
            ..POLICY
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: swapped,
                    ..live()
                },
                PROOF,
                99
            ),
            Err(InvalidPolicy)
        );
        assert_eq!(check(&mut g, live(), PROOF, 99), Err(InvalidPolicy));
        let empty = Policy {
            trusted_forwarders: &[],
            ..POLICY
        };
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: empty,
                    ..live()
                },
                PROOF,
                2
            ),
            KEPT
        );
    }

    #[test]
    fn invalid_inventory_or_clock_never_changes_policy_or_time() {
        let mut g = guard();
        let strict = Policy {
            min_seals: MAX_ARC_I,
            floor: Reject,
            trusted_forwarders: &[],
        };
        for now in [i64::MIN, -1, i64::MAX] {
            assert_eq!(
                check(
                    &mut g,
                    Live {
                        policy: strict,
                        ..live()
                    },
                    PROOF,
                    now
                ),
                Err(InvalidClock)
            );
        }
        let duplicate = Forwarder {
            domain: "ORIGIN.EXAMPLE",
            ..RELAY
        };
        for policy in [
            Policy {
                min_seals: 0,
                ..strict
            },
            Policy {
                min_seals: 1,
                ..strict
            },
            Policy {
                min_seals: 51,
                ..strict
            },
            Policy {
                trusted_forwarders: &[ORIGIN, duplicate],
                ..strict
            },
            Policy {
                trusted_forwarders: &[
                    ORIGIN,
                    Forwarder {
                        selector: "",
                        ..RELAY
                    },
                ],
                ..strict
            },
        ] {
            assert_eq!(
                check(&mut g, Live { policy, ..live() }, PROOF, 80),
                Err(InvalidPolicy)
            );
        }
        assert_eq!(check(&mut g, live(), PROOF, 1), REDUCED);
        assert_eq!(
            check(
                &mut g,
                Live {
                    policy: strict,
                    ..live()
                },
                PROOF,
                0
            ),
            Err(InvalidClock)
        );
        assert_eq!(g.held_floor.min_seals, 2);
        assert_eq!(g.held_floor.floor, Clear);
        assert_eq!(g.held_floor.pins.len(), 2);
        assert_eq!(g.last_now, 1);
    }

    #[test]
    fn forwarder_limit_never_truncates() {
        let names: Vec<_> = (0..MAX_FORWARDERS_PER_TENANT)
            .map(|i| format!("f{i}.example"))
            .collect();
        let mut pins: Vec<_> = names
            .iter()
            .map(|domain| Forwarder { domain, ..RELAY })
            .collect();
        assert!(make(
            KEY,
            Policy {
                trusted_forwarders: &pins,
                ..POLICY
            }
        )
        .is_ok());
        pins.push(RELAY);
        let excessive = Policy {
            trusted_forwarders: &pins,
            ..POLICY
        };
        assert!(matches!(make(KEY, excessive), Err(InvalidPolicy)));
        assert_eq!(
            check(
                &mut guard(),
                Live {
                    policy: excessive,
                    ..live()
                },
                PROOF,
                0
            ),
            Err(InvalidPolicy)
        );
    }

    fn reject_name(value: &str) {
        for signer in [
            Forwarder {
                domain: value,
                ..RELAY
            },
            Forwarder {
                selector: value,
                ..RELAY
            },
        ] {
            let policy = Policy {
                trusted_forwarders: &[signer],
                ..POLICY
            };
            assert!(matches!(make(KEY, policy), Err(InvalidPolicy)));
            let seals = [FIRST, Seal { signer, ..LAST }];
            assert_eq!(
                check(
                    &mut guard(),
                    live(),
                    Evidence {
                        seals: &seals,
                        ..PROOF
                    },
                    0
                ),
                KEPT
            );
        }
        let mail = Request {
            from_domain: value,
            ..MAIL
        };
        let proof = Evidence {
            arc_auth_results: ArcAuthResults::Verified {
                arc_i: 1,
                from_domain: value,
                dmarc_pass: true,
            },
            ..PROOF
        };
        assert_eq!(
            guard().evaluate(&true, &admin(), live(), mail, Some(proof), 0),
            KEPT
        );
    }

    #[test]
    fn dns_and_sender_fields_are_bounded_and_never_sanitized() {
        for bad in [
            "",
            "a..b",
            "-a.b",
            "a.b-",
            "a.b.",
            "*.example",
            "a@b.example",
            "a b.example",
            "a_b.example",
            &format!("{}.example", "a".repeat(64)),
            &"abc.".repeat(65),
        ] {
            reject_name(bad);
        }
        for domain in [
            "local",
            "127.1",
            "127.0.0.1",
            "0x7f.1",
            "[::1]",
            "xn--bad.example",
        ] {
            let policy = Policy {
                trusted_forwarders: &[Forwarder { domain, ..RELAY }],
                ..POLICY
            };
            assert!(matches!(make(KEY, policy), Err(InvalidPolicy)));
        }
        for ch in ('\0'..='\u{1f}')
            .chain('\u{7f}'..='\u{a0}')
            .chain([
                '\u{34f}', '\u{115f}', '\u{1160}', '\u{200b}', '\u{2028}', '\u{202e}', '\u{2066}',
                '\u{3000}', '\u{3164}', '\u{ffa0}', '\u{feff}',
            ])
            .chain('\u{fe00}'..='\u{fe0f}')
            .chain('\u{e0100}'..='\u{e01ef}')
        {
            reject_name(&format!("a{ch}b.example"));
        }
    }

    #[test]
    fn per_message_replay_never_extends_or_spends_another_key() {
        let mut g = guard();
        assert_eq!(check(&mut g, live(), PROOF, 0), REDUCED);
        assert_eq!(
            check(&mut g, live(), PROOF, REPLAY_SECONDS - 1),
            Err(Replay)
        );
        let message_sha256 = [22; 32];
        let another = Request {
            message_sha256,
            ..MAIL
        };
        let proof = Evidence {
            message_sha256,
            ..PROOF
        };
        assert_eq!(
            g.evaluate(
                &true,
                &admin(),
                live(),
                another,
                Some(proof),
                REPLAY_SECONDS - 1
            ),
            REDUCED
        );
        assert_eq!(check(&mut g, live(), PROOF, REPLAY_SECONDS), REDUCED);
        assert_eq!(
            g.evaluate(
                &true,
                &admin(),
                live(),
                another,
                Some(proof),
                REPLAY_SECONDS
            ),
            Err(Replay)
        );
    }

    #[test]
    fn full_window_never_evicts_a_live_pin_and_reclaims_expired_capacity() {
        let mut g = guard();
        let principal = admin();
        for key in 1..=MAX_REPLAYS {
            let mut message_sha256 = [0; 32];
            for (byte, value) in message_sha256.iter_mut().zip(key.to_be_bytes()) {
                *byte = value;
            }
            let mail = Request {
                message_sha256,
                ..MAIL
            };
            let proof = Evidence {
                message_sha256,
                ..PROOF
            };
            assert_eq!(
                g.evaluate(&true, &principal, live(), mail, Some(proof), 0),
                REDUCED
            );
            assert_eq!(g.recent.len(), key);
        }
        assert_eq!(check(&mut g, live(), PROOF, 0), Err(Capacity));
        assert_eq!(
            check(&mut g, live(), PROOF, REPLAY_SECONDS - 1),
            Err(Capacity)
        );
        assert_eq!(check(&mut g, live(), PROOF, REPLAY_SECONDS), REDUCED);
        assert_eq!(g.recent.len(), 1);
    }

    #[test]
    fn diagnostics_only_expose_fixed_outcomes() {
        let mut g = guard();
        assert_eq!(
            format!("{:?}", check(&mut g, live(), PROOF, 0)),
            "Ok(Decision { floor: Clear, overridden: true })"
        );
        assert_eq!(
            format!("{:?}", check(&mut g, live(), PROOF, 0)),
            "Err(Replay)"
        );
    }
}

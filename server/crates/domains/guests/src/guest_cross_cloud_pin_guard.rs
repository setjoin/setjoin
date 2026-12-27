//! Administrative preflight for a guest federation connection. Serialize checks
//! and lifecycle notifications through one guard per host tenant. Restore pins
//! and revocations from authoritative state before serving after a restart.
//! Check each hop against fresh server evidence, including redirects. The
//! transport still owns DNS, TLS peer verification and egress restrictions.
#![forbid(unsafe_code)]

use setjoin_authz::principals::{AdminPrincipal, UserPrincipal};
use setjoin_contracts::ids::{ActorId, Generation};
use sha2::{digest::CtOutput, Digest as _, Sha256};
use std::collections::{BTreeSet, HashMap};

pub const MAX_PARTNERS_PER_TENANT: usize = 4_096;
const MAX_UTC_SECS: i64 = 253_402_300_799;
// Both B2B grants are exclusively "security" in admin-identity's PERM_CLASSES.
const B2B_PERMISSIONS: [&str; 2] = ["security.write", "sharing.manage"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Denied;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct Binding {
    pub tenant_id: i64,
    pub partner_tenant_id: i64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Cloud {
    Public,
    Gov,
    China,
    Isolated,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum State {
    Active,
    Quarantined,
    /// Includes all permanent withdrawals of trust for this binding.
    Revoked,
}

/// Committed directory evidence, independent of the proposed endpoint.
#[derive(Clone, Copy)]
pub struct LivePartner {
    pub binding: Binding,
    pub partner_cloud: Cloud,
    pub state: State,
}

#[derive(Clone, Copy)]
pub struct Request<'a> {
    pub binding: Binding,
    /// Bare DNS hostname of the actual next hop.
    pub endpoint: &'a str,
}

#[derive(Clone, Copy)]
pub struct EndpointPin<'a> {
    pub partner_cloud: Cloud,
    pub endpoint: &'a str,
}

/// Directional allowlist for exactly one tenant pair. Each destination
/// cloud needs its own explicit pin, even within the same cloud.
pub struct Policy<'a> {
    pub binding: Binding,
    pub tenant_cloud: Cloud,
    pub allowed: &'a [EndpointPin<'a>],
}

type HostDigest = CtOutput<Sha256>;

fn endpoint_digest(raw: &str) -> Result<HostDigest, Denied> {
    // Inspect raw labels before URL parsing can normalize away input. Only
    // ASCII LDH labels and valid IDNA A-labels can reach the host parser.
    if raw.len() > 253 || !raw.contains('.') {
        return Err(Denied);
    }
    for label in raw.split('.') {
        if !(1..=63).contains(&label.len())
            || label.starts_with('-')
            || label.ends_with('-')
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            || (label.get(2..4) == Some("--")
                && label.get(..2).is_none_or(|s| !s.eq_ignore_ascii_case("xn")))
        {
            return Err(Denied);
        }
    }
    // Host::parse also recognizes shortened, octal and hexadecimal IPv4.
    let Ok(url::Host::Domain(host)) = url::Host::parse(raw) else {
        return Err(Denied);
    };
    if !host.eq_ignore_ascii_case(raw) {
        return Err(Denied);
    }
    let digest = HostDigest::new(Sha256::digest(host.as_bytes()));
    if digest == HostDigest::new(Default::default()) {
        return Err(Denied);
    }
    Ok(digest)
}

impl Policy<'_> {
    fn check(&self, home: Cloud, live: LivePartner, endpoint: &HostDigest) -> Result<(), Denied> {
        if self.binding != live.binding
            || self.tenant_cloud != home
            || !(1..=4).contains(&self.allowed.len())
        {
            return Err(Denied);
        }
        let mut approved = false;
        for (i, pin) in self.allowed.iter().enumerate() {
            // Reject ambiguous or malformed policy even after finding a match.
            if self
                .allowed
                .iter()
                .take(i)
                .any(|p| p.partner_cloud == pin.partner_cloud)
            {
                return Err(Denied);
            }
            let digest = endpoint_digest(pin.endpoint)?;
            approved |= pin.partner_cloud == live.partner_cloud && digest == *endpoint;
        }
        approved.then_some(()).ok_or(Denied)
    }
}

fn require_direct_user(
    tenant: i64,
    domain: Option<i64>,
    user: (ActorId, Generation),
    admin: (ActorId, Generation),
    guest: bool,
    impersonated: bool,
    agent: bool,
) -> Result<(), Denied> {
    let (_, generation) = user;
    if domain != Some(tenant)
        || user != admin
        || generation == Generation(0)
        || i64::try_from(generation.0).is_err()
        || guest
        || impersonated
        || agent
    {
        return Err(Denied);
    }
    Ok(())
}

fn require_federation_role(
    tenant: i64,
    admin_scope: Option<i64>,
    roles: usize,
    unconfined: bool,
    classes: Option<&BTreeSet<String>>,
    permissions: &BTreeSet<String>,
    global_any: impl Fn(&[&str]) -> bool,
) -> Result<(), Denied> {
    let expected = "security";
    if admin_scope.is_some_and(|id| id != tenant)
        || roles == 0
        || !unconfined
        || classes.is_none()
        || classes.is_some_and(|c| c.len() != 1 || !c.contains(expected))
        || permissions.contains("users.impersonate")
    {
        return Err(Denied);
    }
    // Never combine another role's unrestricted scope with an OU grant.
    let single_domain_role = roles == 1 && admin_scope == Some(tenant);
    B2B_PERMISSIONS
        .iter()
        .any(|&key| permissions.contains(key) && (single_domain_role || global_any(&[key])))
        .then_some(())
        .ok_or(Denied)
}

enum Partner {
    Pinned {
        cloud: Cloud,
        endpoint: HostDigest,
        last_now: i64,
    },
    Revoked,
}

pub struct GuestCrossCloudPinGuard {
    tenant_id: i64,
    home: Cloud,
    capacity: usize,
    partners: HashMap<i64, Partner>,
    reject_untracked: bool,
}

impl GuestCrossCloudPinGuard {
    pub fn new(tenant_id: i64, home: Cloud, capacity: usize) -> Result<Self, Denied> {
        if tenant_id <= 0 || !(1..=MAX_PARTNERS_PER_TENANT).contains(&capacity) {
            return Err(Denied);
        }
        Ok(Self {
            tenant_id,
            home,
            capacity,
            partners: HashMap::new(),
            reject_untracked: false,
        })
    }

    fn reserve_partner(&mut self) -> Result<(), Denied> {
        if self.partners.len() >= self.capacity {
            return Err(Denied);
        }
        self.partners.try_reserve(1).map_err(|_| Denied)
    }

    /// Record authoritative revocations even without a principal, clock or
    /// policy. Success here alone grants no access and never enrolls a partner.
    pub fn observe(&mut self, binding: Binding, live: LivePartner) -> Result<(), Denied> {
        let id = binding.partner_tenant_id;
        if binding != live.binding
            || binding.tenant_id != self.tenant_id
            || id <= 0
            || id == self.tenant_id
        {
            return Err(Denied);
        }
        match self.partners.get_mut(&id) {
            Some(Partner::Revoked) => return Err(Denied),
            None if self.reject_untracked => return Err(Denied),
            Some(partner) if live.state == State::Revoked => *partner = Partner::Revoked,
            None if live.state == State::Revoked => {
                // A lost tombstone makes all unknown IDs suspect. Keep every
                // known pin and continue processing its lifecycle normally.
                if self.reserve_partner().is_err() {
                    self.reject_untracked = true;
                } else {
                    self.partners.insert(id, Partner::Revoked);
                }
            }
            _ => {}
        }
        (live.state == State::Active).then_some(()).ok_or(Denied)
    }

    /// Require a direct local admin with security.write or sharing.manage.
    /// Return None from lookup on missing, stale or ambiguous policy. A first
    /// success pins the approved cloud and host for the binding's lifetime.
    pub fn authorize<'a>(
        &mut self,
        user: &UserPrincipal,
        admin: &AdminPrincipal,
        request: Request<'_>,
        live: LivePartner,
        now: i64,
        lookup: impl FnOnce(Binding) -> Option<Policy<'a>>,
    ) -> Result<(), Denied> {
        self.check(request, live, now, lookup, |tenant| {
            require_direct_user(
                tenant,
                user.domain_id(),
                (user.user(), user.generation()),
                (admin.actor(), admin.generation()),
                user.is_guest(),
                user.impersonator().is_some(),
                user.agent_grant_id().is_some(),
            )?;
            require_federation_role(
                tenant,
                admin.enforced_domain_scope(),
                admin.role_group_ids().len(),
                admin.is_unconfined(),
                admin.sod_enforced().then(|| admin.active_sod_classes()),
                admin.permissions(),
                |keys| admin.global_any(keys),
            )
        })
    }

    fn check<'a>(
        &mut self,
        request: Request<'_>,
        live: LivePartner,
        now: i64,
        lookup: impl FnOnce(Binding) -> Option<Policy<'a>>,
        authorize: impl FnOnce(i64) -> Result<(), Denied>,
    ) -> Result<(), Denied> {
        self.observe(request.binding, live)?;
        if !(0..=MAX_UTC_SECS).contains(&now) {
            return Err(Denied);
        }
        authorize(self.tenant_id)?;
        let endpoint = endpoint_digest(request.endpoint)?;
        let id = request.binding.partner_tenant_id;
        let cloud = live.partner_cloud;
        let at_capacity = self.partners.len() >= self.capacity;
        let prior = match self.partners.get_mut(&id) {
            Some(Partner::Pinned {
                cloud: pinned,
                endpoint: host,
                last_now,
            }) if *pinned == cloud && *host == endpoint && now >= *last_now => Some(last_now),
            None if !self.reject_untracked && !at_capacity => None,
            _ => return Err(Denied),
        };
        lookup(request.binding)
            .ok_or(Denied)?
            .check(self.home, live, &endpoint)?;
        if let Some(last_now) = prior {
            *last_now = now;
            return Ok(());
        }
        self.reserve_partner()?;
        self.partners.insert(
            id,
            Partner::Pinned {
                cloud,
                endpoint,
                last_now: now,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOST: &str = "login.example.test";
    const PAIR: Binding = Binding {
        tenant_id: 7,
        partner_tenant_id: 11,
    };
    const OTHER: Binding = Binding {
        partner_tenant_id: 12,
        ..PAIR
    };
    const PIN: EndpointPin<'static> = EndpointPin {
        partner_cloud: Cloud::Gov,
        endpoint: HOST,
    };

    fn guard(capacity: usize) -> GuestCrossCloudPinGuard {
        GuestCrossCloudPinGuard::new(PAIR.tenant_id, Cloud::Public, capacity).unwrap()
    }

    fn live(binding: Binding, state: State) -> LivePartner {
        LivePartner {
            binding,
            partner_cloud: Cloud::Gov,
            state,
        }
    }

    fn request(binding: Binding) -> Request<'static> {
        Request {
            binding,
            endpoint: HOST,
        }
    }

    fn policy(binding: Binding) -> Policy<'static> {
        Policy {
            binding,
            tenant_cloud: Cloud::Public,
            allowed: &[PIN],
        }
    }

    fn admit(g: &mut GuestCrossCloudPinGuard, binding: Binding, now: i64) -> Result<(), Denied> {
        g.check(
            request(binding),
            live(binding, State::Active),
            now,
            |key| {
                assert!(key == binding);
                Some(policy(key))
            },
            |tenant| {
                assert_eq!(tenant, binding.tenant_id);
                Ok(())
            },
        )
    }

    #[test]
    fn binding_checked_before_observing_any_partner() {
        for (tenant, capacity) in [(0, 1), (-1, 1), (7, 0), (7, MAX_PARTNERS_PER_TENANT + 1)] {
            assert!(GuestCrossCloudPinGuard::new(tenant, Cloud::Public, capacity).is_err());
        }
        let mut g = guard(1);
        for pair in [
            Binding {
                tenant_id: 8,
                ..PAIR
            },
            Binding {
                partner_tenant_id: 0,
                ..PAIR
            },
            Binding {
                partner_tenant_id: -1,
                ..PAIR
            },
            Binding {
                partner_tenant_id: 7,
                ..PAIR
            },
        ] {
            assert_eq!(g.observe(pair, live(pair, State::Revoked)), Err(Denied));
        }
        assert_eq!(g.observe(PAIR, live(OTHER, State::Revoked)), Err(Denied));
        assert_eq!(g.observe(OTHER, live(PAIR, State::Revoked)), Err(Denied));
        assert!(g.partners.is_empty());
        assert_eq!(admit(&mut g, PAIR, 0), Ok(()));
    }

    #[test]
    fn every_cloud_pair_needs_exact_direction_and_pin() {
        let clouds = [Cloud::Public, Cloud::Gov, Cloud::China, Cloud::Isolated];
        for home in clouds {
            for partner_cloud in clouds {
                let mut g = GuestCrossCloudPinGuard::new(7, home, 1).unwrap();
                let partner = LivePartner {
                    partner_cloud,
                    ..live(PAIR, State::Active)
                };
                let pins = [EndpointPin {
                    partner_cloud,
                    ..PIN
                }];
                let approved = || Policy {
                    tenant_cloud: home,
                    allowed: &pins,
                    ..policy(PAIR)
                };
                let mut attempt = |p| g.check(request(PAIR), partner, 0, |_| Some(p), |_| Ok(()));
                let expected = if home == Cloud::Public && partner_cloud == Cloud::Gov {
                    Ok(())
                } else {
                    Err(Denied)
                };
                assert_eq!(attempt(policy(PAIR)), expected);
                assert_eq!(attempt(approved()), Ok(()));
                assert_eq!(
                    attempt(Policy {
                        allowed: &[],
                        ..approved()
                    }),
                    Err(Denied)
                );
            }
        }
    }

    #[test]
    fn policies_cannot_mix_clouds_hosts_or_partner_records() {
        let mut g = guard(1);
        let partner = live(PAIR, State::Active);
        let wrong_host = EndpointPin {
            endpoint: "other.example.test",
            ..PIN
        };
        let wrong_cloud = EndpointPin {
            partner_cloud: Cloud::China,
            ..PIN
        };
        let invalid = EndpointPin {
            endpoint: "127.1",
            ..wrong_cloud
        };
        let mut attempt =
            |p: Option<Policy<'_>>| g.check(request(PAIR), partner, 10, |_| p, |_| Ok(()));
        assert_eq!(attempt(None), Err(Denied));
        assert_eq!(attempt(Some(policy(OTHER))), Err(Denied));
        for allowed in [
            &[wrong_cloud, wrong_host][..],
            &[PIN, wrong_host],
            &[PIN, invalid],
            &[PIN; 5],
        ] {
            assert_eq!(
                attempt(Some(Policy {
                    allowed,
                    ..policy(PAIR)
                })),
                Err(Denied)
            );
        }
        assert_eq!(
            attempt(Some(Policy {
                allowed: &[wrong_cloud, PIN],
                ..policy(PAIR)
            })),
            Ok(())
        );
    }

    #[test]
    fn dns_accepts_case_and_valid_a_labels_within_wire_limits() {
        let digest = endpoint_digest("XN--BCHER-KVA.EXAMPLE").unwrap();
        assert!(digest == endpoint_digest("xn--bcher-kva.example").unwrap());
        let label = "a".repeat(63);
        let max = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(endpoint_digest(&max).is_ok());
        assert!(endpoint_digest(&format!("{max}b")).is_err());
        assert!(endpoint_digest(&format!("{label}a.test")).is_err());
    }

    #[test]
    fn rejects_literals_url_syntax_and_invisible_characters_before_normalization() {
        for bad in [
            "",
            ".",
            "localhost",
            ".example.test",
            "a..test",
            "a.test.",
            "-a.test",
            "a-.test",
            "a_b.test",
            "ab--cd.test",
            "xn--a.test",
            "bücher.test",
            "a。test",
            "*.test",
            "a.test:443",
            "https://a.test",
            "b@a.test",
            "a.test/path",
            "a.test#x",
            "a.test?x",
            "%61.test",
            "a.test ",
            "127.0.0.1",
            "127.1",
            "2130706433",
            "0177.0.0.1",
            "0x7f.0x1",
            "0x7f000001",
            "127.0.0.01",
            "::1",
            "[::ffff:127.0.0.1]",
        ] {
            assert!(endpoint_digest(bad).is_err());
        }
        for ch in ('\0'..='\u{1f}').chain('\u{7f}'..='\u{9f}').chain([
            '\u{a0}',
            '\u{ad}',
            '\u{34f}',
            '\u{115f}',
            '\u{1160}',
            '\u{200b}',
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
            assert!(endpoint_digest(&format!("log{ch}in.example.test")).is_err());
        }
    }

    #[test]
    fn failed_preflight_neither_enrolls_nor_discloses_the_endpoint() {
        let mut g = guard(1);
        let partner = live(PAIR, State::Active);
        let bad = Request {
            endpoint: "guest@login.example.test",
            ..request(PAIR)
        };
        let error = g
            .check(bad, partner, 0, |_| panic!("policy lookup"), |_| Ok(()))
            .unwrap_err();
        assert_eq!(format!("{error:?}"), "Denied");
        assert_eq!(g.observe(PAIR, partner), Ok(()));
        assert_eq!(g.observe(PAIR, live(PAIR, State::Quarantined)), Err(Denied));
        assert!(g.partners.is_empty());
        assert_eq!(admit(&mut g, OTHER, 0), Ok(()));
    }

    #[test]
    fn no_suffix_matching_or_repinning_through_a_changed_policy() {
        let mut g = guard(1);
        let partner = live(PAIR, State::Active);
        for endpoint in [
            "example.test",
            "sub.login.example.test",
            "login.example.test.evil",
        ] {
            assert_eq!(
                g.check(
                    Request {
                        binding: PAIR,
                        endpoint
                    },
                    partner,
                    4,
                    |_| Some(policy(PAIR)),
                    |_| Ok(())
                ),
                Err(Denied)
            );
        }
        let mixed = Request {
            endpoint: "Login.Example.Test",
            ..request(PAIR)
        };
        assert_eq!(
            g.check(mixed, partner, 4, |_| Some(policy(PAIR)), |_| Ok(())),
            Ok(())
        );
        let changed = Request {
            endpoint: "other.example.test",
            ..mixed
        };
        let moved = LivePartner {
            partner_cloud: Cloud::Public,
            ..partner
        };
        for (req, live) in [(changed, partner), (mixed, moved)] {
            assert_eq!(
                g.check(req, live, 5, |_| panic!("pin mismatch"), |_| Ok(())),
                Err(Denied)
            );
        }
        assert_eq!(admit(&mut g, PAIR, 4), Ok(()));
    }

    #[test]
    fn terminal_evidence_precedes_clock_actor_host_and_policy_even_before_first_use() {
        for tracked in [false, true] {
            let mut g = guard(2);
            if tracked {
                assert_eq!(admit(&mut g, PAIR, 2), Ok(()));
            }
            let bad = Request {
                endpoint: "",
                ..request(PAIR)
            };
            assert_eq!(
                g.check(
                    bad,
                    live(PAIR, State::Revoked),
                    -1,
                    |_| panic!("policy lookup"),
                    |_| panic!("actor check")
                ),
                Err(Denied)
            );
            assert_eq!(g.observe(PAIR, live(PAIR, State::Active)), Err(Denied));
            assert_eq!(admit(&mut g, PAIR, 3), Err(Denied));
            assert_eq!(admit(&mut g, OTHER, 1), Ok(()));
        }
    }

    #[test]
    fn tombstone_overflow_closes_only_untracked_partners() {
        let mut g = guard(1);
        assert_eq!(admit(&mut g, PAIR, 0), Ok(()));
        assert_eq!(admit(&mut g, OTHER, 0), Err(Denied));
        assert_eq!(g.observe(OTHER, live(OTHER, State::Revoked)), Err(Denied));
        assert!(g.reject_untracked);
        assert_eq!(g.partners.len(), 1);
        for key in [
            OTHER,
            Binding {
                partner_tenant_id: 13,
                ..PAIR
            },
        ] {
            assert_eq!(g.observe(key, live(key, State::Active)), Err(Denied));
            assert_eq!(admit(&mut g, key, 1), Err(Denied));
        }
        assert_eq!(g.observe(PAIR, live(PAIR, State::Active)), Ok(()));
        assert_eq!(admit(&mut g, PAIR, 1), Ok(()));
        assert_eq!(g.observe(PAIR, live(PAIR, State::Revoked)), Err(Denied));
        assert_eq!(admit(&mut g, PAIR, 2), Err(Denied));
        assert_eq!(admit(&mut guard(1), OTHER, 1), Ok(()));
    }

    #[test]
    fn only_success_advances_the_partner_clock() {
        let mut g = guard(2);
        let partner = live(PAIR, State::Active);
        assert_eq!(admit(&mut g, PAIR, 8), Ok(()));
        for now in [-1, 7, MAX_UTC_SECS + 1, i64::MAX] {
            assert_eq!(
                g.check(
                    request(PAIR),
                    partner,
                    now,
                    |_| panic!("policy lookup"),
                    |_| Ok(())
                ),
                Err(Denied)
            );
        }
        assert_eq!(g.observe(PAIR, live(PAIR, State::Quarantined)), Err(Denied));
        assert_eq!(
            g.check(
                request(PAIR),
                partner,
                99,
                |_| Some(policy(OTHER)),
                |_| Ok(())
            ),
            Err(Denied)
        );
        assert_eq!(
            g.check(
                request(PAIR),
                partner,
                99,
                |_| panic!("policy lookup"),
                |_| Err(Denied)
            ),
            Err(Denied)
        );
        assert_eq!(admit(&mut g, PAIR, 9), Ok(()));
        assert_eq!(admit(&mut g, PAIR, 8), Err(Denied));
        assert_eq!(admit(&mut g, OTHER, 0), Ok(()));
    }

    #[test]
    fn direct_actor_requires_same_domain_identity_and_valid_generation() {
        let actor = (ActorId::new(17).unwrap(), Generation(1));
        for domain in [None, Some(8)] {
            assert_eq!(
                require_direct_user(7, domain, actor, actor, false, false, false),
                Err(Denied)
            );
        }
        for generation in [Generation(0), Generation(u64::MAX)] {
            let bad = (actor.0, generation);
            assert_eq!(
                require_direct_user(7, Some(7), bad, bad, false, false, false),
                Err(Denied)
            );
        }
        for admin in [
            (actor.0, Generation(2)),
            (ActorId::new(18).unwrap(), actor.1),
        ] {
            assert_eq!(
                require_direct_user(7, Some(7), actor, admin, false, false, false),
                Err(Denied)
            );
        }
        for (guest, impersonated, agent) in [
            (true, false, false),
            (false, true, false),
            (false, false, true),
        ] {
            assert_eq!(
                require_direct_user(7, Some(7), actor, actor, guest, impersonated, agent),
                Err(Denied)
            );
        }
        assert_eq!(
            require_direct_user(7, Some(7), actor, actor, false, false, false),
            Ok(())
        );
    }

    #[test]
    fn exact_enforced_security_grant_cannot_borrow_scope() {
        let security = BTreeSet::from(["security".to_owned()]);
        let write = BTreeSet::from(["security.write".to_owned()]);
        for classes in [
            None,
            Some(BTreeSet::new()),
            Some(BTreeSet::from(["system".into()])),
            Some(BTreeSet::from(["security".into(), "audit".into()])),
        ] {
            assert_eq!(
                require_federation_role(7, Some(7), 1, true, classes.as_ref(), &write, |_| true),
                Err(Denied)
            );
        }
        for perms in [
            BTreeSet::from(["security.write.more".into(), "sharing.read".into()]),
            BTreeSet::from(["security.write".into(), "users.impersonate".into()]),
        ] {
            assert_eq!(
                require_federation_role(7, Some(7), 1, true, Some(&security), &perms, |_| true),
                Err(Denied)
            );
        }
        let sharing = BTreeSet::from(["sharing.manage".to_owned()]);
        let global_sharing = |keys: &[&str]| keys == ["sharing.manage"];
        assert_eq!(
            require_federation_role(7, Some(7), 2, true, Some(&security), &write, global_sharing),
            Err(Denied)
        );
        assert_eq!(
            require_federation_role(
                7,
                Some(7),
                2,
                true,
                Some(&security),
                &sharing,
                global_sharing
            ),
            Ok(())
        );
        let check = |scope, roles, unconfined, global: bool| {
            require_federation_role(
                7,
                scope,
                roles,
                unconfined,
                Some(&security),
                &write,
                |keys| global && keys == ["security.write"],
            )
        };
        assert_eq!(check(Some(8), 1, true, true), Err(Denied));
        assert_eq!(check(Some(7), 0, true, true), Err(Denied));
        assert_eq!(check(Some(7), 1, false, true), Err(Denied));
        assert_eq!(check(Some(7), 2, true, false), Err(Denied));
        assert_eq!(check(None, 1, true, false), Err(Denied));
        assert_eq!(check(Some(7), 1, true, false), Ok(()));
        assert_eq!(check(Some(7), 2, true, true), Ok(()));
        assert_eq!(check(None, 1, true, true), Ok(()));
    }
}
